"""Budget totals: one total for an agent's day and month, whichever verifier
object, budget renewal or clock it is asked through, and amounts with one
reading."""

import json
import threading
from datetime import datetime, timedelta, timezone
from decimal import Decimal

import pytest

from vouch import Signer, generate_identity
from vouch._corecall import WholeNumberError
from vouch.crypto import data_integrity
from vouch.limit_store import LimitStoreError, MemoryLimitStore
from vouch.profiles import budgets as bud

OWNER = generate_identity(domain="owner.example.com")
OWNER_SIGNER = Signer(private_key=OWNER.private_key_jwk, did=OWNER.did)
AGENT = "did:web:agent.example.com"
DAY5 = datetime(2027, 3, 5, 12, 0, tzinfo=timezone.utc)


def _signed(credential, signer=OWNER_SIGNER):
    credential = json.loads(json.dumps(credential))
    credential.pop("proof", None)
    credential["proof"] = data_integrity.build_proof(
        credential, bud._raw_priv(signer), signer.verification_method_id()
    )
    return credential


def _budget(start=None, days=1, **limits):
    """A budget signed by the owner, valid for ``days`` from ``start``."""
    options = {"subject_did": AGENT, "currency": "USD", **limits}
    credential = bud.build_budget_credential(OWNER_SIGNER, **options)
    if start is not None:
        credential["validFrom"] = start.strftime("%Y-%m-%dT%H:%M:%SZ")
        end = start + timedelta(days=days)
        credential["validUntil"] = end.strftime("%Y-%m-%dT%H:%M:%SZ")
    return _signed(credential)


def _verifier(credential, agent_did=AGENT, **options):
    return bud.BudgetVerifier(
        credential, public_key=OWNER.public_key_jwk, agent_did=agent_did, **options
    )


def _pay(verifier, amount, **options):
    return verifier.check_and_record(amount, **{"currency": "USD", **options})


# ---------------------------------------------------------------------------
# One total, whichever object asks
# ---------------------------------------------------------------------------


def test_a_new_verifier_carries_on_the_days_total():
    credential = _budget(daily=100)
    assert _pay(_verifier(credential), 100).allowed
    again = _pay(_verifier(credential), 100)
    assert not again.allowed and again.reasons == ["over_daily:100+100>100"]
    assert not _verifier(credential).check_payment(1, currency="USD").allowed


def test_a_renewed_budget_carries_on_the_months_total():
    allowed = 0
    for day in range(5):
        start = DAY5 + timedelta(days=day)
        verifier = _verifier(_budget(start, monthly=100))
        allowed += _pay(verifier, 100, now=start + timedelta(hours=1)).allowed
    assert allowed == 1


# ---------------------------------------------------------------------------
# A clock that moves back
# ---------------------------------------------------------------------------


def test_a_clock_that_moves_back_opens_no_old_day():
    verifier = _verifier(_budget(DAY5 - timedelta(days=4), days=10, daily=100))
    assert _pay(verifier, 100, now=DAY5).allowed
    behind = "clock_behind_last_payment:2027-03-05T12:00:00Z"
    for back in (1, 2, 3):
        moment = DAY5 - timedelta(days=back)
        assert _pay(verifier, 75, now=moment).reasons == ["over_daily:100+75>100", behind]
        assert not verifier.check_payment(1, currency="USD", now=moment).allowed
    # Earlier on the same day, the clock is not what refuses it.
    same_day = _pay(verifier, 75, now=DAY5 - timedelta(hours=3))
    assert same_day.reasons == ["over_daily:100+75>100"]
    assert _pay(verifier, 100, now=DAY5 + timedelta(days=1)).allowed


# ---------------------------------------------------------------------------
# A clock that was ahead
# ---------------------------------------------------------------------------

AHEAD = DAY5 + timedelta(days=40)  # in the next month
BEHIND = "clock_behind_last_payment:2027-04-14T12:00:00Z"


def _counted_ahead(store, **limits):
    """A budget with one payment of 100 counted while the clock was 40 days ahead."""
    verifier = _verifier(_budget(DAY5 - timedelta(days=1), days=90, **limits), store=store)
    assert _pay(verifier, 100, counterparty="vendor-a", now=AHEAD).allowed
    return verifier


def test_a_refusal_says_when_the_last_payment_is_later_than_the_clock():
    store = MemoryLimitStore()
    verifier = _counted_ahead(store, daily=100, monthly=100)
    over = ["over_daily:100+1>100", "over_monthly:100+1>100", BEHIND]
    assert _pay(verifier, 1, now=DAY5).reasons == over
    assert verifier.check_payment(1, currency="USD", now=DAY5).reasons == over
    # A renewed budget that ends before that time is refused, and the reason says why.
    renewed = _verifier(_budget(DAY5, days=1), store=store)
    ended = ["budget_credential_expired", BEHIND]
    assert _pay(renewed, 1, now=DAY5 + timedelta(hours=1)).reasons == ended
    # An hour behind, on the same day: the clock is not what refuses it.
    assert _pay(verifier, 1, now=AHEAD - timedelta(hours=1)).reasons == over[:2]
    # Once the clock is there, the day and the month are its own again.
    assert _pay(verifier, 1, now=AHEAD + timedelta(days=30)).allowed


def test_reset_totals_starts_again_from_this_clock():
    store = MemoryLimitStore()
    verifier = _counted_ahead(store, daily=100, per_counterparty={"vendor-a": 100})
    assert _pay(verifier, 1, counterparty="vendor-b", now=DAY5).reasons[-1] == BEHIND
    ((key, (before, _)),) = store._records.items()
    verifier.reset_totals(now=DAY5)
    after = json.loads(store._records[key][0])
    assert after["n"] == json.loads(before)["n"] + 1
    assert after["latest"] == "2027-03-05T12:00:00Z" and after["caps"] == {}
    assert after["day"] == after["month"] == "0"
    assert after["keepUntil"] == json.loads(before)["keepUntil"]
    assert _pay(verifier, 100, counterparty="vendor-a", now=DAY5).allowed
    assert _pay(verifier, 1, counterparty="vendor-b", now=DAY5).reasons == ["over_daily:100+1>100"]
    # What was spent can be put back.
    verifier.reset_totals(now=DAY5)
    verifier.record_payment(40, now=DAY5)
    assert _pay(verifier, 61, counterparty="vendor-b", now=DAY5).reasons == ["over_daily:40+61>100"]


def test_record_payment_takes_only_a_time_inside_the_budget():
    store = MemoryLimitStore()
    first = _verifier(_budget(DAY5, daily=10), store=store)
    far = datetime(2099, 1, 1, tzinfo=timezone.utc)
    for wrong in (far, DAY5 + timedelta(days=1, seconds=1), DAY5 - timedelta(seconds=1)):
        with pytest.raises(ValueError, match="outside this budget"):
            first.record_payment(1, now=wrong)
    assert store._records == {}  # nothing was written
    first.record_payment(1, now=DAY5 + timedelta(hours=1))
    # The renewal still pays, from its own start, and the totals carry on.
    renewed = _verifier(_budget(DAY5 + timedelta(days=1), days=30, daily=10), store=store)
    assert _pay(renewed, 10, now=DAY5 + timedelta(days=2)).allowed
    assert _pay(renewed, 1, now=DAY5 + timedelta(days=2)).reasons == ["over_daily:10+1>10"]
    # The last second of a budget is inside it; the first one after is not.
    end = DAY5 + timedelta(days=1)
    first.record_payment(1, now=end)
    with pytest.raises(ValueError, match="budget_credential_expired"):
        first.record_payment(1, now=end + timedelta(microseconds=1))


def test_reset_totals_takes_only_a_time_inside_the_budget():
    store = MemoryLimitStore()
    first = _verifier(_budget(DAY5, daily=100), store=store)
    assert _pay(first, 10, now=DAY5 + timedelta(hours=1)).allowed
    ((key, (before, _)),) = store._records.items()
    end = DAY5 + timedelta(days=1)
    far = datetime(2099, 1, 1, tzinfo=timezone.utc)
    for wrong, reason in (
        (far, "budget_credential_expired"),
        (end + timedelta(microseconds=1), "budget_credential_expired"),
        (DAY5 - timedelta(seconds=1), "budget_credential_not_yet_valid"),
    ):
        with pytest.raises(ValueError, match=f"outside this budget \\({reason}\\)"):
            first.reset_totals(now=wrong)
        assert store._records[key][0] == before  # nothing was written
    # Neither this budget nor its renewal is locked out.
    assert _pay(first, 10, now=DAY5 + timedelta(hours=2)).allowed
    renewed = _verifier(_budget(end, days=30, daily=100), store=store)
    assert _pay(renewed, 80, now=end - timedelta(hours=1) + timedelta(days=1)).allowed
    # The last second of the budget is inside it.
    first.reset_totals(now=end)
    assert json.loads(store._records[key][0])["latest"] == "2027-03-06T12:00:00Z"


def test_a_payee_cap_is_not_spent_again_in_the_last_second_of_a_budget():
    store = MemoryLimitStore()
    old = _verifier(_budget(DAY5, per_counterparty={"acme.com": 50}), store=store)
    new = _verifier(
        _budget(DAY5 + timedelta(hours=23), per_counterparty={"acme.com": 50}), store=store
    )
    end = DAY5 + timedelta(days=1)
    assert _pay(old, 50, counterparty="acme.com", now=end - timedelta(seconds=30)).allowed
    for _ in range(3):
        # A renewal pays inside the old budget's last second, then the old budget
        # is asked again by a clock a little behind.
        later = end + timedelta(milliseconds=300)
        assert _pay(new, "0.01", counterparty="acme.com", now=later).allowed
        again = _pay(old, 50, counterparty="acme.com", now=end - timedelta(seconds=10))
        assert again.reasons == ["over_counterparty:acme.com:50+50>50"]
    # One whole second later the old budget has ended by the record's time.
    assert _pay(new, "0.01", counterparty="acme.com", now=end + timedelta(seconds=1)).allowed
    after = _pay(old, 1, counterparty="acme.com", now=end - timedelta(seconds=10))
    assert not after.allowed and after.reasons[0] == "budget_credential_expired"


def test_reset_totals_replaces_a_record_that_cannot_be_read():
    store = MemoryLimitStore()
    verifier = _verifier(_budget(daily=100), store=store)
    assert _pay(verifier, 100).allowed
    (key,) = store._records
    store._records[key] = ("this is not a record", None)
    assert _pay(verifier, 1).reasons == ["limit_record_unreadable"]
    verifier.reset_totals()
    assert _pay(verifier, 100).allowed and not _pay(verifier, 1).allowed


def test_reset_totals_writes_only_where_there_is_a_record_and_a_good_budget():
    store = MemoryLimitStore()
    credential = _budget(daily=100)
    _verifier(credential, store=store).reset_totals()
    assert not store._records  # nothing was counted yet
    stranger = generate_identity(domain="owner.example.com")
    forged = bud.BudgetVerifier(
        credential, public_key=stranger.public_key_jwk, agent_did=AGENT, store=store
    )
    assert _pay(_verifier(credential, store=store), 100).allowed
    with pytest.raises(ValueError, match="failed its checks"):
        forged.reset_totals()
    assert not _pay(_verifier(credential, store=store), 1).allowed

    class Away(MemoryLimitStore):
        def read(self, key):
            raise ConnectionError("away")

    with pytest.raises(LimitStoreError):
        _verifier(credential, store=Away()).reset_totals()


# ---------------------------------------------------------------------------
# Who a budget is from
# ---------------------------------------------------------------------------


def test_a_budget_names_its_issuer():
    credential = _budget(daily=100)
    del credential["issuer"]
    verdict = _verifier(_signed(credential)).check_payment(1, currency="USD")
    assert verdict.reasons == ["budget_issuer_missing"]
    # An issuer written as an object is the same issuer.
    store = MemoryLimitStore()
    as_object = _budget(daily=100)
    as_object["issuer"] = {"id": OWNER.did}
    assert _pay(_verifier(_signed(as_object), store=store), 100).allowed
    assert not _pay(_verifier(_budget(daily=100), store=store), 1).allowed


def test_a_proof_that_is_not_the_issuers_reaches_no_total():
    store = MemoryLimitStore()
    assert _pay(_verifier(_budget(daily=100), store=store), 63).allowed
    other = generate_identity(domain="other-owner.example.com")
    other_signer = Signer(private_key=other.private_key_jwk, did=other.did)
    # It names the owner as its issuer, and another principal signed it.
    forged = _signed(_budget(daily=1_000_000), other_signer)
    verifier = bud.BudgetVerifier(
        forged, public_key=other.public_key_jwk, agent_did=AGENT, store=store
    )
    for verdict in (verifier.check_payment(1, currency="USD"), _pay(verifier, 1_000)):
        assert verdict.reasons == ["budget_issuer_mismatch"]  # and no word of the 63
    verifier.record_payment(1_000)
    assert _pay(_verifier(_budget(daily=100), store=store), 37).allowed


def test_a_did_key_issuer_is_the_key_that_checked_the_proof():
    owner, other = (Signer.from_keypair(generate_identity()) for _ in range(2))
    assert owner.did.startswith("did:key:")
    credential = bud.build_budget_credential(owner, subject_did=AGENT, currency="USD", daily=100)

    def verdict(shown, key):
        verifier = bud.BudgetVerifier(
            shown, public_key=key, agent_did=AGENT, store=MemoryLimitStore()
        )
        return verifier.check_payment(1, currency="USD")

    assert verdict(credential, owner.get_public_key_multikey()).allowed
    # Signed with another key, under the owner's name and the owner's key id.
    forged = json.loads(json.dumps(credential))
    del forged["proof"]
    forged["proof"] = data_integrity.build_proof(
        forged, bud._raw_priv(other), owner.verification_method_id()
    )
    assert verdict(forged, other.get_public_key_multikey()).reasons == ["budget_issuer_mismatch"]
    assert verdict(forged, owner.get_public_key_multikey()).reasons == [
        "budget_credential_proof_invalid"
    ]


def test_issuer_did_pins_who_the_budget_is_from():
    second = generate_identity(domain="second-owner.example.com")
    signer = Signer(private_key=second.private_key_jwk, did=second.did)
    theirs = bud.build_budget_credential(signer, subject_did=AGENT, currency="USD", daily=100)

    def verdict(issuer_did):
        verifier = bud.BudgetVerifier(
            theirs,
            public_key=second.public_key_jwk,
            agent_did=AGENT,
            issuer_did=issuer_did,
            store=MemoryLimitStore(),
        )
        return verifier.check_and_record(1, currency="USD")

    assert verdict(None).allowed and verdict(second.did).allowed
    assert verdict(OWNER.did).reasons == ["budget_issuer_mismatch"]
    assert verdict(second.did.upper()).reasons == ["budget_issuer_mismatch"]
    for bad in ("", 5, b"did:web:second-owner.example.com", ["did:web:x"]):
        with pytest.raises(ValueError, match="issuer_did"):
            verdict(bad)


# ---------------------------------------------------------------------------
# What shares a total, and what is kept apart
# ---------------------------------------------------------------------------


def test_two_budgets_for_one_agent_stay_apart_with_their_own_scope():
    fuel = _verifier(_budget(daily=500, scope=["fuel"]))
    tolls = _verifier(_budget(daily=100, scope=["tolls"]))
    assert _pay(fuel, 300, scope="fuel").allowed
    assert _pay(tolls, 100, scope="tolls").allowed
    assert _pay(tolls, 1, scope="tolls").reasons == ["over_daily:100+1>100"]
    # With one scope they share the day.
    assert _pay(_verifier(_budget(daily=500)), 300).allowed
    assert _pay(_verifier(_budget(daily=100)), 1).reasons == ["over_daily:300+1>100"]


def test_code_that_puts_earlier_payments_back_uses_a_store_of_its_own():
    credential = _budget(daily=100)
    paid = []
    for amount in (30, 30, 30, 10):
        verifier = _verifier(credential, store=MemoryLimitStore())
        for earlier in paid:
            verifier.record_payment(earlier)
        assert _pay(verifier, amount).allowed
        paid.append(amount)
    assert _pay(verifier, 1).reasons == ["over_daily:100+1>100"]
    # The shared store holds them already, so nothing is put back there.
    for amount in (30, 30, 30, 10):
        assert _pay(_verifier(credential), amount).allowed
    assert _pay(_verifier(credential), 1).reasons == ["over_daily:100+1>100"]


# ---------------------------------------------------------------------------
# Amounts with one reading
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "1_0",
        "1_000.5",
        "\uff11\uff10",  # fullwidth digits
        "\u0661\u0660",  # Arabic-Indic digits
        "\u096710",  # one Devanagari digit
        "1e1",
        "1E-3",
        "+10",
        "-10",
        "1.0.0",
        "1,000",
        "1 0",
        "\u00a010",
        "0x10",
        ".",
        "",
        " ",
        "10\x00",
        "10 USD",
        "\u2460",
        "\u00b2",
    ],
)
def test_an_amount_with_more_than_one_reading_is_refused(text):
    verifier = _verifier(_budget(daily=100))
    assert _pay(verifier, text).reasons == ["amount_invalid"]
    with pytest.raises(ValueError):
        verifier.record_payment(text)
    mandate = bud.verify_mandate_within_budget(
        _budget(daily=100),
        {"amount": text, "currency": "USD"},
        budget_public_key=OWNER.public_key_jwk,
        agent_did=AGENT,
    )
    assert mandate.reasons == ["amount_invalid"]


@pytest.mark.parametrize("text", ["10", "10.0", "10.", " 10 ", "010", "0.5", ".5", "99.99"])
def test_a_plain_amount_still_passes(text):
    assert _pay(_verifier(_budget(daily=100)), text).allowed


# ---------------------------------------------------------------------------
# A cap on one payee, and a day limit for all of them
# ---------------------------------------------------------------------------


def test_a_payee_cap_limits_that_payee_and_a_day_limit_limits_them_all():
    only_caps = _verifier(_budget(per_counterparty={"vendor-a": 80}))
    assert not _pay(only_caps, 81, counterparty="vendor-a").allowed
    assert _pay(only_caps, 10_000, counterparty="vendor-b").allowed
    other = "did:web:other-agent.example.com"
    both = _verifier(
        _budget(subject_did=other, daily=100, per_counterparty={"vendor-a": 80}), agent_did=other
    )
    assert _pay(both, 60, counterparty="vendor-b").allowed
    assert _pay(both, 60, counterparty="vendor-c").reasons == ["over_daily:60+60>100"]


# ---------------------------------------------------------------------------
# Large numbers are read as they were signed
# ---------------------------------------------------------------------------


def test_a_large_limit_is_read_as_the_number_that_was_signed():
    # A limit another signer wrote as a JSON number from 1e21 up is a double,
    # and it is read as the digits JSON writes for it.
    credential = _budget(daily=100)
    credential["credentialSubject"]["budget"]["daily"] = 2.0**70
    credential = _signed(credential)
    signed_limit = Decimal("1180591620717411300000")  # how JSON writes 2**70
    assert _verifier(credential).check_payment(signed_limit, currency="USD").allowed
    over = _verifier(credential).check_payment(signed_limit + 1, currency="USD")
    assert [r.split(":")[0] for r in over.reasons] == ["over_daily"]
    # A copy that holds a whole number outside the 64-bit range has no exact
    # JSON reading, so it is refused before any limit is read.
    higher = json.loads(json.dumps(credential))
    higher["credentialSubject"]["budget"]["daily"] = 2**70 + 1000
    refused = _verifier(higher).check_payment(signed_limit, currency="USD")
    assert not refused.allowed
    assert refused.reasons == ["budget_credential_proof_error:WholeNumberError"]
    # Signing such a number as a JSON number is refused.
    with pytest.raises(WholeNumberError):
        _signed({**credential, "extra": 2**70})


def test_a_large_limit_is_signed_exactly():
    limit = 123456789012345678901
    credential = _budget(daily=limit, per_counterparty={"vendor-a": limit})
    verifier = _verifier(json.loads(json.dumps(credential)))
    assert verifier.check_payment(limit, currency="USD", counterparty="vendor-a").allowed
    over = verifier.check_payment(limit + 1, currency="USD", counterparty="vendor-a")
    assert [r.split(":")[0] for r in over.reasons] == ["over_daily", "over_counterparty"]


def test_a_mandate_amount_too_long_for_a_json_number_is_refused():
    limit = 10**25
    credential = _budget(per_transaction=limit)

    def mandate(amount):
        return bud.verify_mandate_within_budget(
            credential,
            {"amount": amount, "currency": "USD"},
            budget_public_key=OWNER.public_key_jwk,
            agent_did=AGENT,
        )

    # A whole number outside the 64-bit range has no exact JSON reading, so
    # it is sent as text.
    assert mandate(limit).reasons == ["amount_invalid"] and mandate(str(limit)).allowed
    assert credential["credentialSubject"]["budget"]["perTransaction"] == str(limit)
    for over in (limit + 5 * 10**8, limit + 1, limit + 10**9 + 1):
        assert mandate(over).reasons == ["amount_invalid"]
        assert mandate(json.loads(str(over))).reasons == ["amount_invalid"]
        # As text it is exact, and it is over the limit.
        assert mandate(str(over)).reasons == [f"over_per_transaction:{over}>{limit}"]
        direct = _verifier(credential).check_payment(over, currency="USD")
        assert direct.reasons == [f"over_per_transaction:{over}>{limit}"]
    # Below the limit too: a number that JSON cannot hold is sent as text.
    assert mandate(limit - 1).reasons == ["amount_invalid"]
    assert mandate(str(limit - 1)).allowed
    # Up to 64 bits a whole number is written digit for digit.
    assert mandate(2**64 - 1).allowed and mandate(2**64 + 1).reasons == ["amount_invalid"]
    for odd in (10**400, True, False):
        assert mandate(odd).reasons == ["amount_invalid"]
    # A payee that is wrong is still said first.
    both = bud.verify_mandate_within_budget(
        credential,
        {"amount": limit + 1, "currency": "USD", "payee": 5},
        budget_public_key=OWNER.public_key_jwk,
        agent_did=AGENT,
    )
    assert both.reasons == ["counterparty_invalid"]


# ---------------------------------------------------------------------------
# Two calls at once
# ---------------------------------------------------------------------------


def _at_once(count, work):
    answers, ready = [], threading.Barrier(count)

    def one(i):
        ready.wait()
        answers.append(work(i))

    threads = [threading.Thread(target=one, args=(i,)) for i in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return answers


def test_a_hundred_threads_with_their_own_verifiers_never_pass_the_limit():
    credential = _budget(daily=37)
    verifiers = [_verifier(credential) for _ in range(100)]
    answers = _at_once(100, lambda i: _pay(verifiers[i], 1).allowed)
    assert len(answers) == 100 and answers.count(True) == 37
