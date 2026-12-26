"""
Reputation evidence: when a signed proof or snapshot counts.
"""

from datetime import datetime, timedelta, timezone

import pytest

from vouch import Signer, generate_identity
from vouch.crypto import data_integrity, multikey
from vouch.profiles.reputation import policy as policy_mod
from vouch.profiles.reputation import receipts as receipts_mod
from vouch.profiles.reputation.aggregate import ReputationScore
from vouch.profiles.reputation.ledger import (
    build_reputation_credential,
    verify_reputation_credential,
)
from vouch.profiles.reputation.policy import policy_for_stakes, evaluate_reputation
from vouch.profiles.reputation.portability import build_reputation_proof, verify_reputation_proof
from vouch.profiles.reputation.receipts import _in_force
from vouch.timefmt import ProtocolTimeError

AGENT = "did:web:agent.example.com"
T0 = datetime(2026, 9, 1, tzinfo=timezone.utc)
DAY = timedelta(days=1)
OVER_75 = {"path": "composite", "op": ">=", "value": 75}


def _id(domain):
    kp = generate_identity(domain=domain)
    return kp, Signer(private_key=kp.private_key_jwk, did=kp.did)


REGISTRY_KP, REGISTRY = _id("registry.example.com")
MARKET_KP, MARKET = _id("market.example.com")
SCORE = ReputationScore(version="1.0", dimensions={"reliability": 92.0}, composite=83.0, count=5)


def _sign(document, signer=MARKET):
    """Sign a document as it is, whatever it holds."""
    document = {k: v for k, v in document.items() if k != "proof"}
    document["proof"] = data_integrity.build_proof(
        document, signer._raw_priv, signer.verification_method_id()
    )
    return document


def _changed(receipt, signer=MARKET, subject=None, **members):
    """A receipt signed again with other members."""
    document = dict(receipt, **members)
    if subject is not None:
        document["credentialSubject"] = dict(receipt["credentialSubject"], **subject)
    return _sign({k: v for k, v in document.items() if v is not None}, signer)


# ---------------------------------------------------------------------------
# Dates of a signed proof and a signed snapshot
# ---------------------------------------------------------------------------


def _proof(**kwargs):
    return build_reputation_proof(REGISTRY, AGENT, SCORE, predicates=[OVER_75], **kwargs)


def _snapshot(**kwargs):
    return build_reputation_credential(REGISTRY, AGENT, SCORE, **kwargs)


@pytest.mark.parametrize(
    "build, verify",
    [(_proof, verify_reputation_proof), (_snapshot, verify_reputation_credential)],
    ids=["proof", "snapshot"],
)
class TestDates:
    KEY = REGISTRY_KP.public_key_jwk

    def test_an_ended_document_is_refused(self, build, verify):
        old = build(valid_from=datetime(2020, 1, 1, tzinfo=timezone.utc), valid_seconds=3600)
        assert verify(old, self.KEY) == (False, None)

    def test_a_document_that_has_not_started_is_refused(self, build, verify):
        early = build(valid_from=datetime.now(timezone.utc) + DAY)
        assert verify(early, self.KEY) == (False, None)

    def test_the_moment_can_be_chosen(self, build, verify):
        document = build(valid_from=T0, valid_seconds=86400)
        for at, wanted in (
            (T0 - timedelta(seconds=1), False),
            (T0 - timedelta(microseconds=1), False),
            (T0, True),
            (T0 + DAY, True),
            (T0 + DAY + timedelta(microseconds=1), False),
        ):
            assert verify(document, self.KEY, at=at, clock_skew_seconds=0)[0] is wanted, at

    def test_clocks_may_differ_a_little(self, build, verify):
        """The checker's clock may run a little behind or ahead of the issuer's."""
        document = build(valid_from=T0, valid_seconds=86400)
        second = timedelta(seconds=1)
        for at, wanted in (
            (T0 - 31 * second, False),
            (T0 - 30 * second, True),
            (T0 - timedelta(milliseconds=200), True),
            (T0 + DAY + 30 * second, True),
            (T0 + DAY + 31 * second, False),
        ):
            assert verify(document, self.KEY, at=at)[0] is wanted, at
        assert verify(document, self.KEY, at=T0 - 90 * second, clock_skew_seconds=120)[0] is True
        assert verify(document, self.KEY, at=T0 - 121 * second, clock_skew_seconds=120)[0] is False
        for skew in (-1, 121, 0.5, "30", None, True, float("nan")):
            with pytest.raises(ProtocolTimeError):
                verify(document, self.KEY, at=T0, clock_skew_seconds=skew)
        # The dates alone, to tell an early document from a bad signature.
        assert _in_force(document, T0 - second, clock_skew_seconds=0) is False
        assert _in_force(document, T0 - second, clock_skew_seconds=30) is True

    def test_a_fresh_document_verifies_on_a_clock_that_runs_behind(self, build, verify):
        document = build(valid_seconds=300)
        behind = datetime.now(timezone.utc) - timedelta(seconds=5)
        assert verify(document, self.KEY, at=behind)[0] is True
        assert verify(document, self.KEY, at=behind, clock_skew_seconds=0) == (False, None)

    def test_a_document_with_no_end_keeps_verifying(self, build, verify):
        document = build(valid_from=datetime(2020, 1, 1, tzinfo=timezone.utc))
        assert verify(document, self.KEY)[0] is True
        assert verify(build(), self.KEY)[0] is True

    def test_dates_that_cannot_be_read_are_refused(self, build, verify):
        document = build(valid_from=T0, valid_seconds=86400)
        for members in (
            {"validFrom": None},
            {"validFrom": "2026-09-01"},
            {"validFrom": 20260901},
            {"validUntil": "tomorrow"},
            {"validUntil": ["2026-09-02T00:00:00Z"]},
            {"validUntil": "2026-08-01T00:00:00Z"},  # ends before it starts
        ):
            changed = _changed(document, REGISTRY, **members)
            assert verify(changed, self.KEY, at=T0 + timedelta(hours=1)) == (False, None), members
        no_end = _sign(dict(document, validUntil=None), REGISTRY)
        assert verify(no_end, self.KEY, at=T0 + 400 * DAY)[0] is True

    def test_the_dates_are_part_of_what_is_signed(self, build, verify):
        document = build(valid_from=T0, valid_seconds=60)
        document["validUntil"] = "2099-01-01T00:00:00Z"
        assert verify(document, self.KEY) == (False, None)

    def test_a_moment_without_a_timezone_is_refused(self, build, verify):
        with pytest.raises(ProtocolTimeError):
            verify(build(), self.KEY, at=datetime(2026, 9, 1))

    def test_the_wrong_key_is_refused(self, build, verify):
        assert verify(build(), MARKET_KP.public_key_jwk) == (False, None)
        assert verify(build(), None) == (False, None)

    def test_something_else_is_refused(self, build, verify):
        for other in (None, "x", [], {}, {"type": 5}, {"type": [{}]}):
            assert verify(other, self.KEY) == (False, None)


def test_a_required_predicate_needs_a_plain_yes():
    proof = _proof()
    yes = dict(OVER_75, satisfied=True)
    for assertions, wanted in (
        ([yes], True),
        ([dict(yes, satisfied="false")], False),
        ([dict(yes, satisfied=1)], False),
        ([dict(yes, satisfied=False), yes], False),
        ([yes, dict(yes, satisfied=False)], False),
        ([yes, yes], True),
    ):
        changed = _changed(proof, REGISTRY, subject={"assertions": assertions})
        ok, _ = verify_reputation_proof(changed, REGISTRY_KP.public_key_jwk, require=[OVER_75])
        assert ok is wanted, assertions


def test_a_signed_proof_of_the_wrong_shape_shows_nothing():
    proof = _proof(audience="did:web:buyer.example.com")
    key = REGISTRY_KP.public_key_jwk
    yes = dict(OVER_75, satisfied=True)
    for assertions in (
        "yes",
        5,
        {"0": yes},
        [5],
        ["composite"],
        [[yes]],
        [{"path": "composite"}],
        [dict(yes, path=["composite"])],
        [dict(yes, path={"a": 1})],
        [5, None, "x", [], yes, {}],
    ):
        changed = _changed(proof, REGISTRY, subject={"assertions": assertions})
        ok, _ = verify_reputation_proof(changed, key, require=[OVER_75])
        assert ok is (assertions == [5, None, "x", [], yes, {}]), assertions
    for subject in ("x", 5, [], [{"audience": "did:web:buyer.example.com"}]):
        changed = _changed(proof, REGISTRY, credentialSubject=subject)
        assert verify_reputation_proof(changed, key, require=[OVER_75])[0] is False
        asked = verify_reputation_proof(changed, key, audience="did:web:buyer.example.com")
        assert asked == (False, None)
        # With nothing required, it is refused too, and gives nothing back.
        assert verify_reputation_proof(changed, key) == (False, None)
    for assertions in ("yes", 5, {"0": yes}):
        changed = _changed(proof, REGISTRY, subject={"assertions": assertions})
        assert verify_reputation_proof(changed, key) == (False, None), assertions


def test_a_signed_snapshot_of_the_wrong_shape_shows_nothing():
    snapshot = _snapshot()
    for subject in ("x", 5, [1]):
        changed = _changed(snapshot, REGISTRY, credentialSubject=subject)
        assert verify_reputation_credential(changed, REGISTRY_KP.public_key_jwk) == (False, None)


def test_the_policy_check_still_says_why_a_snapshot_is_refused():
    policy = policy_for_stakes("low")

    def failures(snapshot, at=None):
        return evaluate_reputation(
            snapshot, policy, subject=AGENT, public_key=REGISTRY_KP.public_key_jwk, at=at
        ).failures

    ended = _snapshot(valid_from=T0, valid_seconds=60)
    assert failures(ended, T0 + DAY) == ["snapshot has expired"]
    assert failures(ended, T0 - DAY) == ["snapshot is not yet valid"]
    assert failures(ended, T0) == []


def test_the_policy_check_and_the_verifier_agree_on_a_clock_that_runs_fast():
    """A snapshot from an issuer whose clock is 10 seconds ahead passes both."""
    policy = policy_for_stakes("low")
    key = REGISTRY_KP.public_key_jwk
    for ahead, wanted in ((10, True), (29, True), (31, False), (-60 - 29, True)):
        snapshot = _snapshot(valid_from=T0 + timedelta(seconds=ahead), valid_seconds=60)
        ok, _ = verify_reputation_credential(snapshot, key, at=T0)
        decision = evaluate_reputation(snapshot, policy, subject=AGENT, public_key=key, at=T0)
        assert ok is wanted, ahead
        assert (decision.failures == []) is wanted, (ahead, decision.failures)
    late = _snapshot(valid_from=T0 - timedelta(seconds=91), valid_seconds=60)
    decision = evaluate_reputation(late, policy, subject=AGENT, public_key=key, at=T0)
    assert decision.failures == ["snapshot has expired"]
    early = _snapshot(valid_from=T0 + timedelta(seconds=31), valid_seconds=60)
    decision = evaluate_reputation(early, policy, subject=AGENT, public_key=key, at=T0)
    assert decision.failures == ["snapshot is not yet valid"]


def test_the_date_helper_is_private():
    # The helper this version added is private, so no new public name appears.
    assert "_in_force" not in receipts_mod.__all__
    assert not hasattr(receipts_mod, "in_force")
    # The policy module adds no public name of its own.
    assert "verify_reputation_credential" not in policy_mod.__all__


def test_the_snapshot_check_still_imports_from_the_policy_module():
    """Code written against the old import path keeps working, with the same answers."""
    from vouch.profiles.reputation.policy import verify_reputation_credential as old_path

    assert old_path is verify_reputation_credential
    key = REGISTRY_KP.public_key_jwk
    fresh = _snapshot(valid_from=T0, valid_seconds=60)
    ended = _snapshot(valid_from=T0 - DAY, valid_seconds=60)
    for snapshot in (fresh, ended):
        assert old_path(snapshot, key, at=T0) == verify_reputation_credential(snapshot, key, at=T0)
    assert old_path(fresh, key, at=T0)[0] is True
    assert old_path(ended, key, at=T0) == (False, None)
    assert old_path(fresh, MARKET_KP.public_key_jwk, at=T0) == (False, None)
