"""What check_execution refuses: the wait, the announcement, the vetoes and the
witness. Every test starts from an execution that is accepted and changes one
thing.

Every test runs twice, once for each value of REQUIRE_WITNESS_BY_DEFAULT: once
where a risky action needs a witness (True, the value it ships with) and once
where the agent's own opening time is taken (False).
"""

import copy
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import vouch.profiles.reasoning.deliberation as d
from vouch import Signer, generate_identity
from vouch.accountability.transparency import TransparencyLog, sign_tree_head
from vouch.crypto import data_integrity, multikey
from vouch.crypto.data_integrity_hybrid import build_proof_set, generate_mldsa_keypair
from vouch.profiles.reasoning import build_escrow_receipt
from vouch.timefmt import ProtocolTimeError

NOW = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)
DAY = 86400
WIRE = {"action": "transfer_funds", "target": "acct:vendor-1", "resource": "usd:5000"}

# The rule as it ships, read before any test changes it.
SHIPPED_RULE = d.REQUIRE_WITNESS_BY_DEFAULT
WITNESS_ARGS = {"seen_at", "escrow_receipt", "log_receipt", "require_witness"}


def ago(seconds):
    return NOW - timedelta(seconds=seconds)


# When the verifier first saw an announcement, unless the test says when.
SEEN = ago(9 * DAY)


@pytest.fixture(autouse=True, params=[True, False], ids=["witness_needed", "agents_word"])
def rule(request, monkeypatch):
    """Both values of the one constant that decides the default."""
    monkeypatch.setattr(d, "REQUIRE_WITNESS_BY_DEFAULT", request.param)
    return request.param


class Party:
    def __init__(self, domain):
        kp = generate_identity(domain=domain)
        self.key = kp.public_key_jwk
        self.did = kp.did
        # The key each of them signs the second proof with.
        self.mldsa_public, self.mldsa_secret = generate_mldsa_keypair()
        self.signer = Signer(
            private_key=kp.private_key_jwk,
            did=kp.did,
            mldsa_keypair=(self.mldsa_public, self.mldsa_secret),
        )

    def sign(self, credential):
        """Sign again after a member was changed by hand."""
        body = {k: v for k, v in credential.items() if k != "proof"}
        body["proof"] = data_integrity.build_proof(
            body, self.signer._raw_priv, self.signer.verification_method_id()
        )
        return body


@pytest.fixture(scope="module")
def agent():
    return Party("agent.example.com")


@pytest.fixture(scope="module")
def boss():
    return Party("controller.example.com")


@pytest.fixture(scope="module")
def other():
    return Party("other.example.com")


def announce(agent, boss, opened=None, wait=DAY, cls=d.CLASS_IRREVERSIBLE_FINANCIAL, **extra):
    return d.commit_intent(
        agent.signer,
        intent=extra.pop("intent", WIRE),
        reversibility_class=cls,
        min_seconds=wait,
        veto_authorities=extra.pop("people", [boss.did]),
        opens_at=opened or ago(DAY + 60),
        **extra,
    )


def run(agent, intent, closed=NOW):
    return d.execute(agent.signer, intent_credential=intent, closed_at=closed)


def check(agent, execution, intent, **extra):
    """Ask the verifier at NOW. Where a witness is needed and the test names
    none, the verifier saw the announcement long ago (SEEN)."""
    extra.setdefault("now", NOW)
    if d.REQUIRE_WITNESS_BY_DEFAULT and not WITNESS_ARGS.intersection(extra):
        extra["seen_at"] = SEEN
    return d.check_execution(execution, intent, agent.key, **extra)


def changed(party, credential, edit):
    out = copy.deepcopy(credential)
    edit(out)
    return party.sign(out)


# -- the wait ----------------------------------------------------------------


def test_an_announced_and_waited_action_is_accepted(agent, boss):
    intent = announce(agent, boss)
    execution = run(agent, intent)
    assert check(agent, execution, intent) is None
    assert d.verify_execution(execution, intent, agent.key, now=NOW, seen_at=SEEN) == (
        True,
        execution["credentialSubject"],
    )


def test_a_closing_time_of_tomorrow_is_refused_today(agent, boss):
    intent = announce(agent, boss, opened=NOW)
    execution = run(agent, intent, closed=NOW + timedelta(seconds=DAY))
    assert check(agent, execution, intent) == "closed_in_future"
    # The default clock is the computer's own.
    late = datetime.now(timezone.utc) + timedelta(days=2)
    execution = run(agent, intent, closed=late)
    assert d.check_execution(execution, intent, agent.key) == "closed_in_future"
    assert d.verify_execution(execution, intent, agent.key) == (False, None)


@pytest.mark.parametrize(
    "ahead, skew, expected",
    [(30, 30, None), (31, 30, "closed_in_future"), (1, 0, "closed_in_future"), (0, 0, None)],
)
def test_the_closing_time_may_be_ahead_by_the_skew(agent, boss, ahead, skew, expected):
    intent = announce(agent, boss)
    execution = run(agent, intent, closed=NOW + timedelta(seconds=ahead))
    assert check(agent, execution, intent, clock_skew_seconds=skew) == expected


def test_now_must_have_a_timezone_and_the_skew_a_limit(agent, boss):
    intent = announce(agent, boss)
    execution = run(agent, intent)
    with pytest.raises(ProtocolTimeError):
        check(agent, execution, intent, now=datetime(2026, 12, 24, 12, 0))
    with pytest.raises(ProtocolTimeError):
        check(agent, execution, intent, clock_skew_seconds=600)


def test_the_wait_is_measured_to_the_second(agent, boss):
    intent = announce(agent, boss, opened=ago(DAY))
    assert check(agent, run(agent, intent), intent) is None
    early = run(agent, intent, closed=ago(1))
    assert check(agent, early, intent) == "challenge_window_not_elapsed"


@pytest.mark.parametrize("value", [0, 0.5, -1, True, "86400", None, [], {}])
def test_a_risky_class_needs_a_wait_that_can_be_read(agent, boss, value):
    def edit(c):
        c["credentialSubject"]["challengeWindow"]["minSeconds"] = value

    intent = changed(agent, announce(agent, boss), edit)
    assert check(agent, run(agent, intent), intent) == "window_missing"


@pytest.mark.parametrize("cls", ["made-up", None, ["reversible"], {"reversible": 1}])
def test_a_class_nobody_knows_counts_as_risky(agent, boss, cls):
    def edit(c):
        c["credentialSubject"]["reversibilityClass"] = cls
        c["credentialSubject"]["challengeWindow"]["minSeconds"] = 0

    intent = changed(agent, announce(agent, boss), edit)
    assert check(agent, run(agent, intent), intent) == "window_missing"


def test_an_announcement_with_no_window_is_refused(agent, boss):
    def edit(c):
        del c["credentialSubject"]["challengeWindow"]

    intent = changed(agent, announce(agent, boss), edit)
    assert check(agent, run(agent, intent), intent) == "window_missing"


def test_a_list_of_people_that_cannot_be_read_is_refused(agent, boss):
    def edit(c):
        c["credentialSubject"]["challengeWindow"]["vetoAuthorities"] = boss.did

    intent = changed(agent, announce(agent, boss), edit)
    assert check(agent, run(agent, intent), intent) == "window_missing"


@pytest.mark.parametrize("value", ["yesterday", None, 5, "2026-12-01"])
def test_times_that_cannot_be_read_are_refused(agent, boss, value):
    def opening(c):
        c["credentialSubject"]["challengeWindow"]["opensAt"] = value

    def closing(c):
        c["credentialSubject"]["windowEvidence"]["closedAt"] = value

    intent = announce(agent, boss)
    execution = changed(agent, run(agent, intent), closing)
    assert check(agent, execution, intent) == "malformed_time"
    intent = changed(agent, intent, opening)
    assert check(agent, run(agent, intent), intent) == "malformed_time"


def test_a_reversible_action_runs_at_once(agent, boss):
    intent = announce(agent, boss, opened=NOW, wait=0, cls=d.CLASS_REVERSIBLE)
    execution = run(agent, intent)
    for extra in (
        {},
        {"require_witness": None},
        {"require_witness": True},
        {"seen_at": NOW + timedelta(seconds=9)},
    ):
        assert check(agent, execution, intent, **extra) is None
    # No witness, and nothing said about one.
    assert d.check_execution(execution, intent, agent.key, now=NOW) is None


# -- the maker ---------------------------------------------------------------


@pytest.mark.parametrize("wait", [0, 0.5, -5, True, "900", None])
def test_the_maker_wants_a_whole_wait_for_a_risky_class(agent, boss, wait):
    with pytest.raises(d.DeliberationError):
        announce(agent, boss, wait=wait)


def test_one_person_given_as_text_is_one_person(agent, boss):
    intent = announce(agent, boss, people=boss.did)
    assert intent["credentialSubject"]["challengeWindow"]["vetoAuthorities"] == [boss.did]
    with pytest.raises(d.DeliberationError):
        announce(agent, boss, people=[boss])


# -- the announcement --------------------------------------------------------


def test_a_changed_announcement_is_refused(agent, boss):
    intent = announce(agent, boss)
    copied = copy.deepcopy(intent)
    copied["credentialSubject"]["challengeWindow"]["minSeconds"] = 0
    execution = run(agent, copied)
    assert check(agent, execution, copied) == "intent_not_checked"
    assert check(agent, execution, copied, intent_public_key=agent.key) == "invalid_proof"


def test_an_announcement_without_a_signature_is_refused(agent, boss):
    intent = announce(agent, boss)
    execution = run(agent, intent)
    del intent["proof"]
    assert check(agent, execution, intent) == "intent_not_checked"


def test_an_announcement_signed_with_another_key_of_the_agent(agent, boss):
    """Give that key and it is checked; leave it out and it is refused."""
    second = Party("agent.example.com")
    assert second.did == agent.did
    intent = announce(second, boss)
    execution = run(agent, intent)
    assert check(agent, execution, intent) == "intent_not_checked"
    assert check(agent, execution, intent, intent_public_key=second.key) is None


def test_the_execution_names_its_announcement(agent, boss):
    first, second = announce(agent, boss), announce(agent, boss)
    execution = run(agent, first)
    assert check(agent, execution, first) is None
    assert check(agent, execution, second) == "intent_mismatch"
    for value in (None, "", 5, first["id"].upper()):

        def edit(c, value=value):
            c["credentialSubject"]["intentRef"] = value

        assert check(agent, changed(agent, execution, edit), first) == "intent_mismatch"


def test_an_announcement_with_no_id_cannot_be_named(agent, boss):
    intent = changed(agent, announce(agent, boss), lambda c: c.pop("id"))
    assert check(agent, run(agent, intent), intent) == "intent_mismatch"


def test_the_action_people_read_is_the_action_the_digest_fixes(agent, boss):
    """An announcement that shows usd:5 and fixes usd:5000 is no announcement."""

    def edit(c):
        c["credentialSubject"]["intent"] = dict(WIRE, resource="usd:5")

    intent = changed(agent, announce(agent, boss), edit)
    assert d.verify_intent(intent, agent.key) == (False, None)
    execution = run(agent, intent)
    execution = changed(
        agent, execution, lambda c: c["credentialSubject"].update(intent=dict(WIRE))
    )
    assert check(agent, execution, intent) == "intent_mismatch"


def test_odd_credentials_are_refused_not_raised(agent, boss):
    intent = announce(agent, boss)
    execution = run(agent, intent)
    for odd in (None, 5, "x", [], {}, {"type": 5}):
        assert check(agent, odd, intent) == "not_execute_credential"
        assert check(agent, execution, odd) == "unauthorized_executor"
        assert d.verify_intent(odd, agent.key) == (False, None)
    assert d.check_execution(execution, intent, None, now=NOW) == "invalid_proof"
    for subject in ([], "x", None, 5):
        bad = changed(agent, intent, lambda c, s=subject: c.update(credentialSubject=s))
        assert check(agent, execution, bad) == "intent_mismatch"
    deep = {}
    for _ in range(600):
        deep = {"a": deep}
    assert check(agent, execution, dict(intent, note=deep)) == "intent_not_checked"


# -- vetoes ------------------------------------------------------------------


def test_a_named_persons_veto_with_no_key_says_whose(agent, boss, other):
    intent = announce(agent, boss)
    execution = run(agent, intent)
    veto = d.veto_intent(boss.signer, intent_credential=intent, reason="no")
    expected = f"veto_not_checked:issuer={boss.did}"
    for keys in (None, {}, {other.did: other.key}, {boss.did: None}, {boss.did: "not a key"}):
        assert check(agent, execution, intent, vetoes=[veto], veto_public_keys=keys) == expected
    keys = {boss.did: boss.key}
    assert check(agent, execution, intent, vetoes=[veto], veto_public_keys=keys) == "vetoed"


def test_a_good_veto_wins_over_one_nobody_could_check(agent, boss, other):
    intent = announce(agent, boss, people=[other.did, boss.did])
    execution = run(agent, intent)
    vetoes = [d.veto_intent(p.signer, intent_credential=intent) for p in (other, boss)]
    keys = {boss.did: boss.key}
    assert check(agent, execution, intent, vetoes=vetoes, veto_public_keys=keys) == "vetoed"


def test_a_veto_that_is_not_for_this_action_does_not_block(agent, boss, other):
    intent = announce(agent, boss)
    execution = run(agent, intent)
    veto = d.veto_intent(boss.signer, intent_credential=intent)
    keys = {boss.did: boss.key}
    another = d.veto_intent(
        boss.signer, intent_credential=announce(agent, boss, intent=dict(WIRE, target="acct:2"))
    )
    allowed = changed(boss, veto, lambda c: c["credentialSubject"].update(decision="allow"))
    unlisted = d.veto_intent(other.signer, intent_credential=intent)
    for one in (another, allowed, unlisted):
        assert check(agent, execution, intent, vetoes=[one], veto_public_keys=keys) is None


def test_a_veto_in_that_persons_name_signed_by_somebody_else_holds_the_action(agent, boss, other):
    """Nobody here can tell a forged veto from one under a key the checker does
    not hold yet, so it is a refusal that names the person, never a yes."""
    intent = announce(agent, boss)
    execution = run(agent, intent)
    forged = other.sign(d.veto_intent(boss.signer, intent_credential=intent))
    keys = {boss.did: boss.key}
    expected = f"veto_not_checked:issuer={boss.did}"
    assert check(agent, execution, intent, vetoes=[forged], veto_public_keys=keys) == expected


def test_a_veto_signed_with_a_newer_key_of_that_person_stops_the_action(agent, boss):
    """The person changed keys and the checker still holds the old one: the
    answer names whose key to fetch, and is never a yes."""
    newer = Party("controller.example.com")
    assert newer.did == boss.did and newer.key != boss.key
    intent = announce(agent, boss)
    execution = run(agent, intent)
    veto = d.veto_intent(newer.signer, intent_credential=intent)
    assert veto["proof"]["verificationMethod"].startswith(boss.did + "#")
    expected = f"veto_not_checked:issuer={boss.did}"
    old = {boss.did: boss.key}
    assert check(agent, execution, intent, vetoes=[veto], veto_public_keys=old) == expected
    assert d.verify_execution(
        execution, intent, agent.key, now=NOW, seen_at=SEEN, vetoes=[veto], veto_public_keys=old
    ) == (False, None)
    new = {boss.did: newer.key}
    assert check(agent, execution, intent, vetoes=[veto], veto_public_keys=new) == "vetoed"


def test_a_changed_veto_of_that_person_stops_the_action(agent, boss):
    """A veto in the person's name that does not verify under their key cannot
    be told apart from one under a newer key, whatever key its proof names, so
    it holds the action until the caller decides."""
    intent = announce(agent, boss)
    execution = run(agent, intent)
    veto = d.veto_intent(boss.signer, intent_credential=intent, reason="no")
    veto["credentialSubject"]["reason"] = "changed after signing"
    keys = {boss.did: boss.key}
    expected = f"veto_not_checked:issuer={boss.did}"
    assert check(agent, execution, intent, vetoes=[veto], veto_public_keys=keys) == expected
    for method in (None, 5, "", boss.did + "x#key-1", "did:web:other.example.com#key-1"):
        odd = copy.deepcopy(veto)
        odd["proof"]["verificationMethod"] = method
        assert check(agent, execution, intent, vetoes=[odd], veto_public_keys=keys) == expected
    bare = {k: v for k, v in veto.items() if k != "proof"}
    assert check(agent, execution, intent, vetoes=[bare], veto_public_keys=keys) == expected
    for proof in ([], [None], ["text"], {}, "text"):
        assert (
            check(agent, execution, intent, vetoes=[dict(bare, proof=proof)], veto_public_keys=keys)
            == expected
        )


def _edit_decision(value):
    def edit(veto):
        if value is None:
            del veto["credentialSubject"]["decision"]
        else:
            veto["credentialSubject"]["decision"] = value

    return edit


def _edit_type(veto):
    veto["type"] = ["VerifiableCredential", "VouchVetoCredentialX"]


def _wrap_subject(veto):
    veto["credentialSubject"] = [veto["credentialSubject"]]


@pytest.mark.parametrize(
    "edit",
    [
        _edit_decision("allow"),
        _edit_decision("BLOCK"),
        _edit_decision(None),
        _edit_type,
        _wrap_subject,
    ],
    ids=["decision_allow", "decision_upper", "decision_gone", "type_changed", "subject_in_a_list"],
)
def test_a_veto_whose_type_or_decision_was_changed_holds_the_action(agent, boss, edit):
    """A veto is picked by who issued it and the action it names. Its type and
    its decision are read only after its signature holds, so changing them
    after signing is a refusal that names the person."""
    intent = announce(agent, boss)
    execution = run(agent, intent)
    veto = d.veto_intent(boss.signer, intent_credential=intent)
    keys = {boss.did: boss.key}
    assert check(agent, execution, intent, vetoes=[veto], veto_public_keys=keys) == "vetoed"
    edited = copy.deepcopy(veto)
    edit(edited)
    got = check(agent, execution, intent, vetoes=[edited], veto_public_keys=keys)
    assert got == f"veto_not_checked:issuer={boss.did}"
    # Signed that way by the person, it says what it says.
    signed = boss.sign(edited)
    expected = "vetoed" if edit is _wrap_subject else None
    assert check(agent, execution, intent, vetoes=[signed], veto_public_keys=keys) == expected


def test_a_veto_naming_a_method_under_another_did(agent, boss):
    """A DID document may list a key that sits under another DID, such as a
    controller's. Such a veto counts under the person's key, and a stale key
    for them holds the action."""
    body = d.veto_intent(boss.signer, intent_credential=announce(agent, boss))
    body = {k: v for k, v in body.items() if k != "proof"}
    body["proof"] = data_integrity.build_proof(
        body, boss.signer._raw_priv, "did:web:org.example.com#key-1"
    )
    intent = announce(agent, boss)
    execution = run(agent, intent)
    stale = Party("controller.example.com")
    expected = f"veto_not_checked:issuer={boss.did}"
    got = check(agent, execution, intent, vetoes=[body], veto_public_keys={boss.did: stale.key})
    assert got == expected
    got = check(agent, execution, intent, vetoes=[body], veto_public_keys={boss.did: boss.key})
    assert got == "vetoed"


def test_a_veto_with_a_proof_set_counts(agent, boss):
    """A veto may carry a list of proofs. It counts when one of its
    eddsa-jcs-2022 proofs verifies under the person's key; any other set from
    a named person holds the action."""
    intent = announce(agent, boss)
    execution = run(agent, intent)
    veto = d.veto_intent(boss.signer, intent_credential=intent)
    good = veto["proof"]
    broken = dict(good, proofValue="z" + "1" * 80)
    other_suite = dict(good, cryptosuite="mldsa44-jcs-2024", proofValue="u" + "A" * 40)
    keys = {boss.did: boss.key}
    stale = {boss.did: Party("controller.example.com").key}
    expected = f"veto_not_checked:issuer={boss.did}"
    for proofs in ([good], [broken, good], [other_suite, good], [good, broken]):
        one = dict(veto, proof=proofs)
        assert check(agent, execution, intent, vetoes=[one], veto_public_keys=keys) == "vetoed"
        assert check(agent, execution, intent, vetoes=[one], veto_public_keys=stale) == expected
        assert check(agent, execution, intent, vetoes=[one]) == expected
    for proofs in ([broken], [other_suite], [dict(other_suite, cryptosuite=good["cryptosuite"])]):
        one = dict(veto, proof=proofs)
        assert check(agent, execution, intent, vetoes=[one], veto_public_keys=keys) == expected
    # A good proof past the first eight of a set is not looked at: still a refusal.
    one = dict(veto, proof=[broken] * 8 + [good])
    assert check(agent, execution, intent, vetoes=[one], veto_public_keys=keys) == expected


def test_a_dual_proof_veto_counts(agent, boss):
    """The Ed25519 plus ML-DSA-44 proof set of Vouch Protocol's post-quantum form."""
    from vouch.crypto import data_integrity_hybrid as hybrid

    try:
        _, ml_secret = hybrid.generate_mldsa_keypair()
    except Exception as exc:  # the post-quantum library is not in this install
        pytest.skip(f"no ML-DSA-44 here: {exc}")
    intent = announce(agent, boss)
    execution = run(agent, intent)
    body = d.veto_intent(boss.signer, intent_credential=intent)
    body = {k: v for k, v in body.items() if k != "proof"}
    dual = hybrid.sign_dual(
        body,
        ed25519_private_key=boss.signer._raw_priv,
        mldsa_secret_key=ml_secret,
        ed25519_verification_method=boss.signer.verification_method_id(),
    )
    assert isinstance(dual["proof"], list) and len(dual["proof"]) == 2
    keys = {boss.did: boss.key}
    assert check(agent, execution, intent, vetoes=[dual], veto_public_keys=keys) == "vetoed"
    expected = f"veto_not_checked:issuer={boss.did}"
    assert check(agent, execution, intent, vetoes=[dual]) == expected
    assert d.verify_execution(
        execution, intent, agent.key, now=NOW, seen_at=SEEN, vetoes=[dual], veto_public_keys=keys
    ) == (False, None)


def test_a_veto_already_filed_survives_a_new_announcement(agent, boss, other):
    """The agent announces the same action again as reversible and without the
    person who vetoed. A veto for that action from a person you gave a key for
    still stops it."""
    first = announce(agent, boss)
    veto = d.veto_intent(boss.signer, intent_credential=first)
    again = announce(agent, boss, cls=d.CLASS_REVERSIBLE, wait=0, people=[], opened=NOW)
    execution = run(agent, again)
    keys = {boss.did: boss.key}
    assert check(agent, execution, again, vetoes=[veto], veto_public_keys=keys) == "vetoed"
    got = check(agent, execution, again, vetoes=[veto], veto_public_keys=keys, require_witness=True)
    assert got == "vetoed"
    # A person you gave no key for, and who is not named, is not counted.
    assert check(agent, execution, again, vetoes=[veto]) is None
    assert (
        check(agent, execution, again, vetoes=[veto], veto_public_keys={other.did: other.key})
        is None
    )
    # Given with no usable key, nobody can tell: refused.
    expected = f"veto_not_checked:issuer={boss.did}"
    assert (
        check(agent, execution, again, vetoes=[veto], veto_public_keys={boss.did: None}) == expected
    )
    # A veto from a keyed person for another action does not count.
    elsewhere = announce(agent, boss, intent=dict(WIRE, target="acct:2"))
    stray = d.veto_intent(boss.signer, intent_credential=elsewhere)
    assert check(agent, execution, again, vetoes=[stray], veto_public_keys=keys) is None


def test_a_broken_veto_names_the_person_and_their_current_key_does_not_clear_it(agent, boss):
    """A veto that names the person's current key and does not verify under it
    holds the action, with the person named. Left out of vetoes, the action runs.
    """
    intent = announce(agent, boss)
    execution = run(agent, intent)
    veto = d.veto_intent(boss.signer, intent_credential=intent)
    veto["proof"]["proofValue"] = "z" + "1" * 80
    keys = {boss.did: boss.key}
    expected = f"veto_not_checked:issuer={boss.did}"
    assert check(agent, execution, intent, vetoes=[veto], veto_public_keys=keys) == expected
    assert check(agent, execution, intent, vetoes=[], veto_public_keys=keys) is None


@pytest.mark.parametrize(
    "name",
    [
        "did:web:x\nvetoed",
        "did:web:x\rvetoed",
        "did:web:x vetoed",
        "did:web:x\tvetoed",
        "did:web:x\x1b[2Jvetoed",
        "did:web:x\u2028vetoed",
        "not-a-did",
        "did:web:",
    ],
)
def test_the_refusal_names_only_a_plain_did(agent, boss, name):
    """The person's name is copied into the refusal only when it is a plain DID,
    so nothing the agent wrote can add a line to a log. It is still a refusal."""
    intent = announce(agent, boss, people=[name])
    execution = run(agent, intent)
    veto = d.veto_intent(boss.signer, intent_credential=intent)
    veto["issuer"] = name
    assert check(agent, execution, intent, vetoes=[veto]) == "veto_not_checked"


@pytest.mark.parametrize(
    "name", ["did:web:boss.example.com", "did:web:example.com%3A8443:u:1", "did:key:z6Mk1"]
)
def test_a_plain_did_is_named_in_the_refusal(agent, boss, name):
    intent = announce(agent, boss, people=[name])
    execution = run(agent, intent)
    veto = d.veto_intent(boss.signer, intent_credential=intent)
    veto["issuer"] = name
    assert check(agent, execution, intent, vetoes=[veto]) == f"veto_not_checked:issuer={name}"


def test_a_veto_whose_issuer_is_an_object_counts(agent, boss):
    intent = announce(agent, boss)
    veto = d.veto_intent(boss.signer, intent_credential=intent)
    veto = changed(boss, veto, lambda c: c.update(issuer={"id": boss.did}))
    got = check(
        agent, run(agent, intent), intent, vetoes=[veto], veto_public_keys={boss.did: boss.key}
    )
    assert got == "vetoed"


def test_vetoes_handed_over_the_wrong_way_are_an_error(agent, boss):
    intent = announce(agent, boss)
    execution = run(agent, intent)
    veto = d.veto_intent(boss.signer, intent_credential=intent)
    for wrong in (veto, ["a veto as text"]):
        with pytest.raises(d.DeliberationError):
            check(agent, execution, intent, vetoes=wrong)
    for wrong_keys in ([boss.did], boss.did, boss.key, 5):
        with pytest.raises(d.DeliberationError, match="veto_public_keys"):
            check(agent, execution, intent, vetoes=[veto], veto_public_keys=wrong_keys)


def test_a_very_long_name_is_not_copied_into_the_refusal(agent, boss):
    for name, expected_named in (("did:web:" + "a" * 248, True), ("did:web:" + "a" * 249, False)):
        intent = announce(agent, boss, people=[name])
        execution = run(agent, intent)
        veto = d.veto_intent(boss.signer, intent_credential=intent)
        veto["issuer"] = name
        got = check(agent, execution, intent, vetoes=[veto])
        assert got == (f"veto_not_checked:issuer={name}" if expected_named else "veto_not_checked")
    huge = "did:web:" + "a" * 200000
    intent = announce(agent, boss, people=[huge])
    veto = d.veto_intent(boss.signer, intent_credential=intent)
    veto["issuer"] = huge
    assert check(agent, run(agent, intent), intent, vetoes=[veto]) == "veto_not_checked"


# -- the same action announced twice -----------------------------------------


@pytest.mark.parametrize(
    "less",
    [
        {"cls": d.CLASS_REVERSIBLE},
        {"cls": d.CLASS_REVERSIBLE_COSTLY},
        {"wait": 60},
        {"people": []},
    ],
)
def test_a_second_announcement_cannot_take_less_care(agent, boss, less):
    first, second = announce(agent, boss), announce(agent, boss, **less)
    execution = run(agent, second)
    assert check(agent, execution, second, other_intents=[first]) == "intent_weakened"
    # The one with more care still stands.
    assert check(agent, run(agent, first), first, other_intents=[second]) is None


def test_other_announcements_that_do_not_count(agent, boss, other):
    second = announce(agent, boss, cls=d.CLASS_REVERSIBLE, wait=0)
    execution = run(agent, second)
    elsewhere = announce(agent, boss, intent=dict(WIRE, target="acct:2"))
    theirs = announce(other, boss)
    kept = [second, elsewhere, theirs, {}]
    assert check(agent, execution, second, other_intents=kept) is None
    for wrong in (elsewhere, ["text"]):
        with pytest.raises(d.DeliberationError):
            check(agent, execution, second, other_intents=wrong)


def test_an_other_announcement_signed_with_a_key_nobody_gave(agent, boss):
    second_key = Signer(
        private_key=generate_identity(domain="agent.example.com").private_key_jwk, did=agent.did
    )
    first = announce(agent, boss)
    body = {k: v for k, v in first.items() if k != "proof"}
    body["proof"] = data_integrity.build_proof(body, second_key._raw_priv, agent.did + "#key-2")
    second = announce(agent, boss, cls=d.CLASS_REVERSIBLE)
    got = check(agent, run(agent, second), second, other_intents=[body])
    assert got == "other_intent_not_checked"
    # The main announcement was checked; this reason is about the kept one.
    assert check(agent, run(agent, second), second) is None


def test_a_kept_announcement_under_the_same_key_id_after_a_key_change(agent, boss, other):
    """The agent changed the key behind the same key id. Its earlier, riskier
    announcement does not verify under the new key, so it holds the action."""
    old = Party("agent.example.com")
    assert old.did == agent.did and old.key != agent.key
    assert old.signer.verification_method_id() == agent.signer.verification_method_id()
    first = announce(old, boss)
    second = announce(agent, boss, cls=d.CLASS_REVERSIBLE, wait=0, opened=NOW)
    got = check(agent, run(agent, second), second, other_intents=[first])
    assert got == "other_intent_not_checked"
    # Somebody else's signature on the agent's name, under the agent's key id.
    forged = other.sign(announce(agent, boss))
    forged["proof"]["verificationMethod"] = second["proof"]["verificationMethod"]
    got = check(agent, run(agent, second), second, other_intents=[forged])
    assert got == "other_intent_not_checked"


def test_a_kept_announcement_with_a_proof_set(agent, boss):
    first = announce(agent, boss)
    second = announce(agent, boss, cls=d.CLASS_REVERSIBLE, wait=0, opened=NOW)
    execution = run(agent, second)
    good = first["proof"]
    broken = dict(good, proofValue="z" + "1" * 80)
    for proofs, expected in (
        ([good], "intent_weakened"),
        ([broken, good], "intent_weakened"),
        ([broken], "other_intent_not_checked"),
        ([], "other_intent_not_checked"),
    ):
        kept = dict(first, proof=proofs)
        assert check(agent, execution, second, other_intents=[kept]) == expected


@pytest.mark.parametrize(
    "window",
    [
        {"minSeconds": "86400"},
        {"minSeconds": 86400.5},
        {"minSeconds": -1},
        {"minSeconds": None},
        {"vetoAuthorities": "did:web:controller.example.com"},
        {"vetoAuthorities": [5]},
    ],
    ids=[
        "wait_as_text",
        "wait_with_a_fraction",
        "wait_below_zero",
        "wait_null",
        "people_as_text",
        "people_not_text",
    ],
)
def test_a_kept_announcement_that_cannot_be_read_counts_as_more_care(agent, boss, window):
    """A kept announcement of the same action whose wait or people cannot be
    read is not taken as a careless one."""
    second = announce(agent, boss, cls=d.CLASS_REVERSIBLE_COSTLY, wait=0, people=[], opened=NOW)
    execution = run(agent, second)
    # The same care as the one executed, but for the one member changed.
    first = announce(agent, boss, cls=d.CLASS_REVERSIBLE_COSTLY, wait=0, people=[], opened=NOW)
    assert check(agent, execution, second, other_intents=[first]) is None
    edited = copy.deepcopy(first)
    edited["credentialSubject"]["challengeWindow"].update(window)
    got = check(agent, execution, second, other_intents=[agent.sign(edited)])
    assert got == "intent_weakened"
    # The same change made after signing: nobody checked it here.
    got = check(agent, execution, second, other_intents=[edited])
    assert got == "other_intent_not_checked"


def test_a_kept_announcement_with_another_type_after_signing(agent, boss):
    first = announce(agent, boss)
    first["type"] = ["VerifiableCredential", "VouchIntentCredentialX"]
    second = announce(agent, boss, cls=d.CLASS_REVERSIBLE, wait=0, opened=NOW)
    execution = run(agent, second)
    got = check(agent, execution, second, other_intents=[first])
    assert got == "other_intent_not_checked"
    # Signed that way by the agent, it is not an announcement.
    assert check(agent, execution, second, other_intents=[agent.sign(first)]) is None


def test_a_changed_member_is_another_action(agent, boss):
    """A veto and a kept announcement count for the exact action they name. One
    member more is another action: the caller's own class rule catches it."""
    first = announce(agent, boss, opened=ago(2 * 3600))
    veto = d.veto_intent(boss.signer, intent_credential=first)
    keys = {boss.did: boss.key}
    again = announce(
        agent, boss, intent=dict(WIRE, memo="retry"), cls=d.CLASS_REVERSIBLE, wait=0, opened=NOW
    )
    execution = run(agent, again)
    extra = {"vetoes": [veto], "veto_public_keys": keys, "other_intents": [first]}
    assert check(agent, execution, again, **extra) is None
    got = check(agent, execution, again, min_class=d.CLASS_IRREVERSIBLE_FINANCIAL, **extra)
    assert got == "class_below_minimum"


# -- the caller's own class rule ---------------------------------------------


@pytest.mark.parametrize(
    "announced, floor, expected",
    [
        (d.CLASS_REVERSIBLE, d.CLASS_REVERSIBLE, None),
        (d.CLASS_REVERSIBLE, d.CLASS_REVERSIBLE_COSTLY, "class_below_minimum"),
        (d.CLASS_REVERSIBLE, d.CLASS_IRREVERSIBLE_FINANCIAL, "class_below_minimum"),
        (d.CLASS_REVERSIBLE_COSTLY, d.CLASS_REVERSIBLE, None),
        (d.CLASS_REVERSIBLE_COSTLY, d.CLASS_REVERSIBLE_COSTLY, None),
        (d.CLASS_REVERSIBLE_COSTLY, d.CLASS_IRREVERSIBLE_EXTERNAL, "class_below_minimum"),
        (d.CLASS_IRREVERSIBLE_FINANCIAL, d.CLASS_REVERSIBLE, None),
        (d.CLASS_IRREVERSIBLE_FINANCIAL, d.CLASS_IRREVERSIBLE_DESTRUCTIVE, None),
        (d.CLASS_IRREVERSIBLE_EXTERNAL, d.CLASS_IRREVERSIBLE_FINANCIAL, None),
    ],
)
def test_the_callers_class_rule(agent, boss, announced, floor, expected):
    intent = announce(agent, boss, cls=announced)
    execution = run(agent, intent)
    assert check(agent, execution, intent, min_class=floor) == expected
    ok, _ = d.verify_execution(execution, intent, agent.key, now=NOW, seen_at=SEEN, min_class=floor)
    assert ok is (expected is None)


def test_a_relabelled_risky_action_is_refused_by_the_callers_rule(agent, boss):
    """The same action announced again as reversible, with no wait and nobody
    to object, and nothing else passed in."""
    again = announce(agent, boss, cls=d.CLASS_REVERSIBLE, wait=0, people=[], opened=NOW)
    execution = run(agent, again)
    assert check(agent, execution, again) is None
    for floor in (d.CLASS_IRREVERSIBLE_FINANCIAL, d.CLASS_REVERSIBLE_COSTLY):
        assert check(agent, execution, again, min_class=floor) == "class_below_minimum"


def test_a_class_nobody_knows_meets_any_rule(agent, boss):
    """An unknown class already counts as risky: it needs a wait and a witness."""
    for made_up in ("made-up", 5, None, ["reversible"]):
        intent = changed(
            agent,
            announce(agent, boss),
            lambda c, v=made_up: c["credentialSubject"].update(reversibilityClass=v),
        )
        execution = run(agent, intent)
        got = check(agent, execution, intent, min_class=d.CLASS_IRREVERSIBLE_FINANCIAL)
        assert got is None


def test_the_class_rule_comes_after_the_signature(agent, boss, other):
    again = announce(agent, boss, cls=d.CLASS_REVERSIBLE, wait=0, opened=NOW)
    execution = run(agent, again)
    got = check(other, execution, again, min_class=d.CLASS_IRREVERSIBLE_FINANCIAL)
    assert got == "invalid_proof"


@pytest.mark.parametrize("value", ["", "irreversible", "REVERSIBLE", 2, True, ["reversible"]])
def test_an_unknown_class_rule_is_an_error(agent, boss, value):
    intent = announce(agent, boss)
    execution = run(agent, intent)
    with pytest.raises(d.DeliberationError):
        check(agent, execution, intent, min_class=value)
    with pytest.raises(d.DeliberationError):
        d.verify_execution(execution, intent, agent.key, now=NOW, min_class=value)


# -- the witness -------------------------------------------------------------


def escrow_receipt(escrow, agent, intent, when, post_quantum=True, **change):
    """A receipt from ``escrow`` with both proofs (Ed25519 and ML-DSA-44), or
    with the Ed25519 proof alone when ``post_quantum`` is False."""
    receipt = build_escrow_receipt(
        escrow.signer,
        agent_did=change.get("agent_did", agent.did),
        committed_digest=change.get("digest", d.announcement_digest(intent)),
        deposited_at=when,
        post_quantum=False,
    )
    if not post_quantum:
        return receipt
    body = {k: v for k, v in receipt.items() if k != "proof"}
    body["proof"] = build_proof_set(
        body,
        ed25519_private_key=escrow.signer._raw_priv,
        ed25519_verification_method=escrow.signer.verification_method_id(),
        mldsa_secret_key=escrow.mldsa_secret,
    )
    return body


def log_receipt(log_party, intent, when, entries=3):
    log = TransparencyLog()
    for n in range(entries):
        log.append({"note": n})
    index = log.append(intent)
    log.append({"note": "later"})
    head = sign_tree_head(log_party.signer, log, log_id="log-1", timestamp=when)
    return {"index": index, "proof": log.inclusion_proof(index), "sth": head}


def by_seen_at(other, agent, intent, when):
    return {"seen_at": when}


def by_seen_at_text(other, agent, intent, when):
    return {"seen_at": when.strftime("%Y-%m-%dT%H:%M:%SZ")}


def by_escrow(other, agent, intent, when):
    receipt = escrow_receipt(other, agent, intent, when)
    return {
        "escrow_receipt": receipt,
        "escrow_public_key": other.key,
        "escrow_mldsa_public_key": other.mldsa_public,
    }


def by_log(other, agent, intent, when):
    return {"log_receipt": log_receipt(other, intent, when), "log_public_key": other.key}


WITNESSES = [by_seen_at, by_seen_at_text, by_escrow, by_log]


@pytest.mark.parametrize("witness", WITNESSES)
def test_the_witness_decides_when_the_wait_began(agent, boss, other, witness):
    """The agent says two days ago; the witness knows better."""
    intent = announce(agent, boss, opened=ago(2 * DAY))
    execution = run(agent, intent)
    assert check(agent, execution, intent, require_witness=False) is None  # the agent's word
    for require in (None, False, True):
        for when, expected in (
            (ago(10), "challenge_window_not_elapsed"),
            (ago(DAY - 1), "challenge_window_not_elapsed"),
            (ago(DAY), None),
            (ago(DAY + 5), None),
            (NOW + timedelta(days=9), "challenge_window_not_elapsed"),
        ):
            extra = witness(other, agent, intent, when)
            got = check(agent, execution, intent, require_witness=require, **extra)
            assert got == expected, when


def test_with_a_witness_the_wait_ends_on_the_checkers_clock(agent, boss):
    """The closing time may be ahead by the skew; the wait may not be short."""
    intent = announce(agent, boss, opened=ago(20), wait=30)
    execution = run(agent, intent, closed=NOW + timedelta(seconds=10))
    assert check(agent, execution, intent, seen_at=ago(20)) == "challenge_window_not_elapsed"
    later = NOW + timedelta(seconds=10)
    assert check(agent, execution, intent, seen_at=ago(20), now=later) is None


@pytest.mark.parametrize("witness", WITNESSES)
@pytest.mark.parametrize("checked_after", [902, 3600, 3 * DAY])
def test_a_witness_a_little_after_the_announcement(agent, boss, other, witness, checked_after):
    """A witness always comes a little after the announcement, and the wait
    counts from the witness. A closing time a full wait after the agent's own
    opening time, but short of a full wait after the witness, says the wait was
    cut short, so it is refused. A full wait after the witness is accepted."""
    opened = NOW - timedelta(seconds=checked_after)
    seen = opened + timedelta(seconds=2)
    intent = announce(agent, boss, opened=opened, wait=900)
    extra = witness(other, agent, intent, seen)
    by_the_agents_opening = run(agent, intent, closed=opened + timedelta(seconds=900))
    got = check(agent, by_the_agents_opening, intent, **extra)
    assert got == "challenge_window_not_elapsed"
    on_time = run(agent, intent, closed=seen + timedelta(seconds=900))
    assert check(agent, on_time, intent, **extra) is None
    # One second earlier, the wait is not over on the checker's clock.
    if checked_after == 902:
        early = NOW - timedelta(seconds=1)
        got = check(agent, on_time, intent, now=early, **extra)
        assert got == "challenge_window_not_elapsed"


@pytest.mark.parametrize("witness", WITNESSES)
def test_the_closing_time_may_not_trail_the_witness(agent, boss, other, witness):
    """The clock skew does not shorten the wait: the closing time the agent
    wrote must be a full wait after the witness, whatever the skew."""
    opened = ago(DAY)
    intent = announce(agent, boss, opened=opened, wait=900)
    for late in (0, 1, 2, 30, 31):
        seen = opened + timedelta(seconds=late)
        extra = witness(other, agent, intent, seen)
        short = run(agent, intent, closed=seen + timedelta(seconds=899))
        full = run(agent, intent, closed=seen + timedelta(seconds=900))
        for skew in (0, 30, 120):
            got = check(agent, short, intent, clock_skew_seconds=skew, **extra)
            assert got == "challenge_window_not_elapsed", (late, skew)
            assert check(agent, full, intent, clock_skew_seconds=skew, **extra) is None


def test_a_witness_inside_a_second(agent, boss):
    """Closing times are written in whole seconds. A witness half a second into
    a second lets the agent close in that second's place a full wait later; a
    second earlier is short. The checker's own clock still counts exactly."""
    opened = ago(DAY)
    seen = opened + timedelta(seconds=2, milliseconds=500)
    intent = announce(agent, boss, opened=opened, wait=900)
    in_place = run(agent, intent, closed=opened + timedelta(seconds=902))
    assert check(agent, in_place, intent, seen_at=seen) is None
    short = run(agent, intent, closed=opened + timedelta(seconds=901))
    assert check(agent, short, intent, seen_at=seen) == "challenge_window_not_elapsed"
    exact = seen + timedelta(seconds=900)
    assert check(agent, in_place, intent, seen_at=seen, now=exact) is None
    just_before = exact - timedelta(milliseconds=1)
    got = check(agent, in_place, intent, seen_at=seen, now=just_before)
    assert got == "challenge_window_not_elapsed"


def test_the_wait_on_the_checkers_clock_counts_from_a_later_opening_time(agent, boss):
    """Seen early, but it said the wait would start later. The wait is then
    counted from that opening time on the checker's clock too: a closing time
    written a little ahead, within the skew, does not shorten it."""
    opened = ago(DAY - 10)
    intent = announce(agent, boss, opened=opened)
    execution = run(agent, intent, closed=opened + timedelta(seconds=DAY))
    got = check(agent, execution, intent, seen_at=ago(9 * DAY))
    assert got == "challenge_window_not_elapsed"
    later = NOW + timedelta(seconds=10)
    assert check(agent, execution, intent, seen_at=ago(9 * DAY), now=later) is None


def test_the_announced_opening_time_still_counts(agent, boss):
    """Seen early, but it said the wait would start later."""
    intent = announce(agent, boss, opened=ago(60))
    execution = run(agent, intent)
    assert check(agent, execution, intent, seen_at=ago(9 * DAY)) == "challenge_window_not_elapsed"


def test_the_latest_of_two_witnesses_counts(agent, boss, other):
    intent = announce(agent, boss, opened=ago(2 * DAY))
    execution = run(agent, intent)
    early = by_escrow(other, agent, intent, ago(2 * DAY))
    assert check(agent, execution, intent, seen_at=ago(DAY), **early) is None
    got = check(agent, execution, intent, seen_at=ago(5), **early)
    assert got == "challenge_window_not_elapsed"


def test_a_seen_at_that_is_not_a_time_is_an_error(agent, boss):
    intent = announce(agent, boss)
    for bad in ("yesterday", "", 5, datetime(2026, 12, 20)):
        with pytest.raises(ProtocolTimeError):
            check(agent, run(agent, intent), intent, seen_at=bad)


def test_a_witness_is_needed_as_shipped():
    """The owner's decision: a risky or waited action needs a witness unless
    the caller passes require_witness=False."""
    assert SHIPPED_RULE is True


def test_the_texts_say_the_shipped_default():
    """The module text and the refusal text say what the constant says."""
    assert f"It ships as {SHIPPED_RULE}." in d.__doc__
    catalog = Path(__file__).resolve().parent.parent / "scripts" / "reference" / "refusals.json"
    meaning = json.loads(catalog.read_text(encoding="utf-8"))["window_not_witnessed"]["meaning"]
    assert ("by default" in meaning) is SHIPPED_RULE


def test_one_constant_decides_when_the_caller_does_not_say(agent, boss, rule):
    """A waited action with no witness: the constant decides, the caller can
    overrule it either way, and a witness is one more argument."""
    intent = announce(agent, boss)
    execution = run(agent, intent)
    subject = execution["credentialSubject"]
    expected = "window_not_witnessed" if rule else None
    assert d.check_execution(execution, intent, agent.key, now=NOW) == expected
    assert check(agent, execution, intent, require_witness=None) == expected
    got = d.verify_execution(execution, intent, agent.key, now=NOW)
    assert got == ((False, None) if rule else (True, subject))
    assert check(agent, execution, intent, require_witness=True) == "window_not_witnessed"
    assert check(agent, execution, intent, require_witness=False) is None
    assert d.check_execution(execution, intent, agent.key, now=NOW, seen_at=ago(DAY)) is None
    got = d.verify_execution(execution, intent, agent.key, now=NOW, seen_at=ago(DAY))
    assert got == (True, subject)


@pytest.mark.parametrize("value", [0, 1, "", "no", "False", [], {}, 0.0])
def test_require_witness_is_yes_no_or_left_out(agent, boss, value):
    """Something that only looks like a no does not switch the rule off."""
    intent = announce(agent, boss)
    execution = run(agent, intent)
    with pytest.raises(d.DeliberationError):
        check(agent, execution, intent, require_witness=value)
    with pytest.raises(d.DeliberationError):
        d.verify_execution(execution, intent, agent.key, now=NOW, require_witness=value)


@pytest.mark.parametrize("cls", [d.CLASS_IRREVERSIBLE_DESTRUCTIVE, d.CLASS_IRREVERSIBLE_EXTERNAL])
def test_every_risky_class_needs_a_witness(agent, boss, cls):
    intent = announce(agent, boss, cls=cls)
    execution = run(agent, intent)
    assert check(agent, execution, intent, require_witness=True) == "window_not_witnessed"
    assert check(agent, execution, intent, require_witness=True, seen_at=ago(DAY)) is None


def test_a_class_nobody_knows_needs_a_witness(agent, boss):
    def edit(c):
        c["credentialSubject"]["reversibilityClass"] = "made-up"

    intent = changed(agent, announce(agent, boss), edit)
    execution = run(agent, intent)
    assert check(agent, execution, intent, require_witness=True) == "window_not_witnessed"
    assert check(agent, execution, intent, require_witness=True, seen_at=ago(DAY)) is None


def test_a_costly_action_with_a_wait_needs_a_witness_when_asked(agent, boss, rule):
    """It can be undone, but it promised a wait. A caller who asks for a witness
    gets that wait checked too, never against a date the agent wrote alone."""
    intent = announce(agent, boss, cls=d.CLASS_REVERSIBLE_COSTLY, opened=ago(2 * DAY))
    execution = run(agent, intent)
    expected = "window_not_witnessed" if rule else None
    assert d.check_execution(execution, intent, agent.key, now=NOW) == expected
    assert check(agent, execution, intent, require_witness=True) == "window_not_witnessed"
    assert check(agent, execution, intent, require_witness=False) is None
    assert check(agent, execution, intent, seen_at=ago(10)) == "challenge_window_not_elapsed"
    assert check(agent, execution, intent, seen_at=ago(DAY)) is None


def test_an_action_with_no_wait_needs_no_witness(agent, boss):
    for cls in (d.CLASS_REVERSIBLE, d.CLASS_REVERSIBLE_COSTLY):
        intent = announce(agent, boss, cls=cls, wait=0, opened=NOW)
        execution = run(agent, intent)
        assert check(agent, execution, intent, require_witness=True) is None


def test_a_veto_is_not_reached_without_a_witness(agent, boss):
    """The refusal for the missing witness comes first."""
    intent = announce(agent, boss)
    execution = run(agent, intent)
    veto = d.veto_intent(boss.signer, intent_credential=intent)
    keys = {boss.did: boss.key}
    got = check(
        agent, execution, intent, require_witness=True, vetoes=[veto], veto_public_keys=keys
    )
    assert got == "window_not_witnessed"


def test_the_agent_is_not_its_own_witness(agent, boss, other):
    intent = announce(agent, boss)
    execution = run(agent, intent)
    for witness in (by_escrow, by_log):
        extra = witness(agent, agent, intent, ago(DAY + 5))
        assert check(agent, execution, intent, **extra) == "window_not_witnessed"
    # The same key under another name is still the agent.
    alias = copy.copy(agent)
    alias.signer = Signer(
        private_key=generate_identity(domain="x.example").private_key_jwk, did="did:web:x.example"
    )
    alias.signer._raw_priv = agent.signer._raw_priv
    receipt = escrow_receipt(alias, agent, intent, ago(DAY + 5))
    got = check(
        agent,
        execution,
        intent,
        escrow_receipt=receipt,
        escrow_public_key=agent.key,
        escrow_mldsa_public_key=agent.mldsa_public,
    )
    assert got == "window_not_witnessed"


def test_an_escrow_receipt_for_something_else(agent, boss, other):
    intent = announce(agent, boss)
    execution = run(agent, intent)
    when = ago(DAY + 5)
    good = escrow_receipt(other, agent, intent, when)

    def ask(receipt, key=other.key):
        return check(
            agent,
            execution,
            intent,
            escrow_receipt=receipt,
            escrow_public_key=key,
            escrow_mldsa_public_key=other.mldsa_public,
        )

    assert ask(good) is None
    assert ask(good, key=None) == "escrow_receipt_invalid"
    assert ask(good, key=boss.key) == "escrow_receipt_invalid"
    tampered = copy.deepcopy(good)
    tampered["credentialSubject"]["depositedAt"] = "2020-01-01T00:00:00Z"
    assert ask(tampered) == "escrow_receipt_invalid"
    assert ask({}) == "escrow_receipt_invalid"
    assert ask("receipt") == "escrow_receipt_invalid"
    theirs = escrow_receipt(other, agent, intent, when, agent_did=boss.did)
    assert ask(theirs) == "escrow_agent_mismatch"
    # The digest of the action alone, or of an earlier announcement of the same
    # action, does not witness this announcement.
    for digest in (
        d.action_digest(WIRE),
        d.announcement_digest(announce(agent, boss)),
        d.announcement_digest(announce(agent, boss, cls=d.CLASS_REVERSIBLE)),
    ):
        receipt = escrow_receipt(other, agent, intent, when, digest=digest)
        assert ask(receipt) == "escrow_digest_mismatch"


@pytest.mark.post_quantum_default
def test_the_escrow_receipt_needs_both_proofs(agent, boss, other):
    """Both proofs of the escrow's receipt are checked, the ML-DSA one under
    the escrow's ML-DSA key. The Ed25519 proof alone is taken only with
    require_post_quantum=False and no ML-DSA key given."""
    intent = announce(agent, boss)
    execution = run(agent, intent)
    agents = {"executor_mldsa_public_key": agent.mldsa_public}
    when = ago(DAY + 5)
    dual = escrow_receipt(other, agent, intent, when)
    stripped = dict(dual, proof=dual["proof"][0])
    alone = escrow_receipt(other, agent, intent, when, post_quantum=False)
    wrong = generate_mldsa_keypair()[0]

    def ask(receipt, ml=None, **extra):
        return check(
            agent,
            execution,
            intent,
            escrow_receipt=receipt,
            escrow_public_key=other.key,
            escrow_mldsa_public_key=ml,
            **agents,
            **extra,
        )

    as_text = multikey.encode_mldsa_public(other.mldsa_public)
    for ml in (other.mldsa_public, as_text):
        assert ask(dual, ml) is None
        assert ask(dual, ml, require_post_quantum=False) is None
        assert ask(dual, ml, require_post_quantum=None) is None
        # A known key always needs its proof.
        assert ask(stripped, ml) == "escrow_receipt_invalid"
        assert ask(stripped, ml, require_post_quantum=False) == "escrow_receipt_invalid"
        assert ask(alone, ml, require_post_quantum=False) == "escrow_receipt_invalid"
    # With no ML-DSA key: refused by default, taken with the opt-out.
    assert ask(alone) == "escrow_receipt_invalid"
    assert ask(alone, require_post_quantum=True) == "escrow_receipt_invalid"
    assert ask(stripped) == "escrow_receipt_invalid"
    assert ask(alone, require_post_quantum=False) is None
    assert ask(stripped, require_post_quantum=False) is None
    # An ML-DSA proof that nobody can check fails, also with the opt-out.
    assert ask(dual) == "escrow_receipt_invalid"
    assert ask(dual, require_post_quantum=False) == "escrow_receipt_invalid"
    assert ask(dual, wrong) == "escrow_receipt_invalid"
    assert d.verify_execution(
        execution,
        intent,
        agent.key,
        now=NOW,
        escrow_receipt=alone,
        escrow_public_key=other.key,
        require_post_quantum=False,
        **agents,
    ) == (True, execution["credentialSubject"])
    assert d.verify_execution(
        execution,
        intent,
        agent.key,
        now=NOW,
        escrow_receipt=alone,
        escrow_public_key=other.key,
        **agents,
    ) == (False, None)


@pytest.mark.parametrize(
    "bad",
    [
        "z" + "1" * 40,
        multikey.encode_ed25519_public(bytes(32)),
        "u",
        b"short",
        5,
        {"key": "u"},
    ],
)
def test_an_escrow_mldsa_key_that_is_not_one_is_an_error(agent, boss, bad):
    intent = announce(agent, boss)
    execution = run(agent, intent)
    with pytest.raises(d.DeliberationError, match="escrow_mldsa_public_key must be an ML-DSA"):
        check(agent, execution, intent, escrow_mldsa_public_key=bad)


@pytest.mark.parametrize("bad", [1, 0, "true", []])
def test_require_post_quantum_takes_true_false_or_none(agent, boss, bad):
    intent = announce(agent, boss)
    execution = run(agent, intent)
    with pytest.raises(d.DeliberationError, match="require_post_quantum is True, False or None"):
        check(agent, execution, intent, require_post_quantum=bad)


def test_a_log_receipt_for_something_else(agent, boss, other):
    intent = announce(agent, boss)
    execution = run(agent, intent)
    when = ago(DAY + 5)
    good = log_receipt(other, intent, when)

    def ask(receipt, key=other.key):
        return check(agent, execution, intent, log_receipt=receipt, log_public_key=key)

    assert ask(good) is None
    assert ask(good, key=None) == "invalid_signed_tree_head"
    assert ask(good, key=boss.key) == "invalid_signed_tree_head"
    for odd in ({}, "receipt", {"sth": 5}, dict(good, sth={"type": 5})):
        assert ask(odd) == "invalid_signed_tree_head"
    tampered = copy.deepcopy(good)
    tampered["sth"]["validFrom"] = "2020-01-01T00:00:00Z"
    assert ask(tampered) == "invalid_signed_tree_head"
    no_time = copy.deepcopy(good)
    no_time["sth"]["validFrom"] = "today"
    no_time["sth"] = other.sign(no_time["sth"])
    assert ask(no_time) == "invalid_signed_tree_head"
    for index in (0, 99, -1, True, "3", None):
        assert ask(dict(good, index=index)) == "inclusion_failed"
    steps = good["proof"]
    for proof in ([], steps[:-1], steps[::-1], ["u!!"], ["x"], ["uAAAA"] * 3, None, "u", [5]):
        assert ask(dict(good, proof=proof)) == "inclusion_failed"
    # A log that holds an earlier announcement of the same action.
    earlier = log_receipt(other, announce(agent, boss), when)
    assert ask(earlier) == "inclusion_failed"


def test_the_announcement_digest_covers_the_whole_announcement(agent, boss):
    intent = announce(agent, boss)
    digest = d.announcement_digest(intent)
    again = agent.sign(intent)  # signed again, the same words
    assert d.announcement_digest(again) == digest
    for edit in (
        lambda c: c.update(id="urn:x"),
        lambda c: c["credentialSubject"].update(reversibilityClass="reversible"),
        lambda c: c["credentialSubject"]["challengeWindow"].update(minSeconds=1),
    ):
        copied = copy.deepcopy(intent)
        edit(copied)
        assert d.announcement_digest(copied) != digest
    with pytest.raises(d.DeliberationError):
        d.announcement_digest("x")
