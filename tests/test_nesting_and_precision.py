"""Deeply nested input refuses cleanly, and protocol times compare at nanoseconds."""

from datetime import datetime, timedelta, timezone

import pytest

from vouch import Signer, generate_identity
from vouch.crypto import data_integrity
from vouch.profiles import reasoning
from vouch.heartbeat import conformance as lc
from vouch.heartbeat.intent import TIER_HIGH, pulse_window, verify_intent_freshness
from vouch._limits import MAX_NESTING, too_deep

KP = generate_identity("p.example")
PK = KP.public_key_jwk
SIGNER = Signer(private_key=KP.private_key_jwk, did=KP.did)
AT = datetime(2026, 4, 26, 10, 0, tzinfo=timezone.utc)


def deep(n):
    root = cur = {}
    for _ in range(n):
        cur["a"] = {}
        cur = cur["a"]
    return root


def test_too_deep_counts_objects_and_arrays():
    assert not too_deep({"a": [1, {"b": 2}]})
    assert not too_deep(deep(MAX_NESTING - 1))
    assert too_deep(deep(MAX_NESTING + 1))
    assert too_deep([[[[1]]]], limit=3)
    assert not too_deep("x" * 100000)


@pytest.mark.parametrize("n", [900, 3000])
def test_deep_documents_refuse_without_recursion_error(n):
    proof = {
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022",
        "proofPurpose": "assertionMethod",
        "verificationMethod": KP.did + "#key-1",
        "proofValue": "z" + "1" * 80,
    }
    receipt = {
        "type": ["VerifiableCredential", lc.CONFORMANCE_RECEIPT_TYPE],
        "issuer": KP.did,
        "credentialSubject": {
            "id": "did:web:h",
            "result": "pass",
            "observedAt": "2026-01-01T00:00:00Z",
            "x": deep(n),
        },
        "proof": proof,
    }
    assert lc.verify_conformance_receipt(receipt, public_key=PK) == (False, {})
    kw = {"prober_public_key": PK, "holder": "did:web:h"}
    assert lc.consumable_trust([receipt], at_time=AT, **kw) == 0.0
    assert lc.should_revoke([receipt], at_time=AT, lapse_threshold_days=1, **kw) is True

    escrow = {
        "type": ["VerifiableCredential", reasoning.ESCROW_RECEIPT_TYPE],
        "issuer": KP.did,
        "credentialSubject": {
            "agent": KP.did,
            "committedDigest": "u",
            "depositedAt": "2026-01-01T00:00:00Z",
            "x": deep(n),
        },
        "proof": proof,
    }
    assert reasoning.verify_escrow_receipt(escrow, PK) == (False, None)
    cred = {
        "type": ["VerifiableCredential", reasoning.REASONED_ACTION_TYPE],
        "issuer": KP.did,
        "validFrom": "2026-01-01T00:00:00Z",
        "credentialSubject": {"x": deep(n)},
        "proof": proof,
    }
    assert reasoning.check_reasoned_action(cred, PK) == reasoning.REASON_INVALID_PROOF
    action = {
        "credentialSubject": {
            "justification": {"escrowReceipt": escrow, "commitment": {"digest": "u"}}
        },
        "issuer": KP.did,
        "validFrom": "2026-01-01T00:00:00Z",
    }
    out = verify_intent_freshness(
        action, TIER_HIGH, "2026-01-01T00:00:00Z", escrow_public_key=PK, now=AT
    )
    assert out == reasoning.REASON_ESCROW_INVALID


def test_receipt_type_that_is_not_a_list_is_no_type():
    receipt = lc.build_conformance_receipt(
        subject="did:web:h",
        surface="https://h",
        criteria="c",
        result="pass",
        private_key=KP.private_key_jwk,
        did=KP.did,
        observed_at=AT,
    )
    for bad in (7, None, {"t": 1}, True):
        receipt["type"] = bad
        assert lc.verify_conformance_receipt(receipt, public_key=PK) == (False, {})


# ---------------------------------------------------------------------------
# Nanosecond precision
# ---------------------------------------------------------------------------


def test_pulse_window_uses_nanoseconds_and_floors():
    w = pulse_window("2026-08-02T10:00:00Z", 60, "2026-08-02T09:59:59.5Z")
    assert not w.in_window and w.seconds_into_window == -1
    w = pulse_window("2026-08-02T10:00:00Z", 60, "2026-08-02T10:00:59.999999999Z")
    assert w.in_window and not w.in_gap and w.seconds_into_window == 59
    w = pulse_window("2026-08-02T10:00:00Z", 60, "2026-08-02T10:01:00Z")
    assert w.in_gap and not w.in_window
    w = pulse_window(
        datetime(2026, 8, 2, 10, tzinfo=timezone.utc),
        60,
        datetime(2026, 8, 2, 10, 0, 30, tzinfo=timezone.utc),
    )
    assert w.in_window and w.seconds_into_window == 30
    from vouch.timefmt import ProtocolTimeError

    with pytest.raises(ProtocolTimeError):
        pulse_window(datetime(2026, 8, 2, 10), 60, datetime(2026, 8, 2, 10, 0, 30))


def _resigned_receipt(observed_at: str):
    receipt = lc.build_conformance_receipt(
        subject="did:web:h",
        surface="https://h",
        criteria="c",
        result="pass",
        private_key=KP.private_key_jwk,
        did=KP.did,
        observed_at=AT,
    )
    receipt["credentialSubject"]["observedAt"] = observed_at
    unsigned = {k: v for k, v in receipt.items() if k != "proof"}
    unsigned["proof"] = data_integrity.build_proof(
        unsigned, SIGNER._raw_priv, SIGNER.verification_method_id()
    )
    return unsigned


def test_liveness_cutoff_is_exact_to_the_nanosecond():
    kw = {"prober_public_key": PK, "holder": "did:web:h", "clock_skew_seconds": 0}
    inside = _resigned_receipt("2026-04-26T10:00:00.000000000Z")
    just_after = _resigned_receipt("2026-04-26T10:00:00.000000001Z")
    assert lc.consumable_trust([inside], at_time=AT, **kw) == 100.0
    assert lc.consumable_trust([just_after], at_time=AT, **kw) == 0.0
    assert lc.should_revoke([just_after], at_time=AT, lapse_threshold_days=1, **kw) is True


def test_liveness_lapse_is_exact_to_the_nanosecond():
    kw = {"prober_public_key": PK, "holder": "did:web:h", "clock_skew_seconds": 0}
    one_day_before = AT - timedelta(days=1)
    exact = _resigned_receipt(one_day_before.strftime("%Y-%m-%dT%H:%M:%SZ"))
    assert lc.should_revoke([exact], at_time=AT, lapse_threshold_days=1, **kw) is False
    older = _resigned_receipt("2026-04-25T09:59:59.999999999Z")
    assert lc.should_revoke([older], at_time=AT, lapse_threshold_days=1, **kw) is True


def test_null_escrow_receipt_is_malformed_not_absent():
    anchor = reasoning.evidence_anchor("t", "urn:t", evidence=b"t")
    just = reasoning.build_justification({"action": "a", "target": "t", "resource": "r"}, [anchor])
    cred = reasoning.sign_reasoned_action(
        SIGNER,
        intent={"action": "a", "target": "t", "resource": "r"},
        justification=just,
        valid_from=AT,
    )
    cred["credentialSubject"]["justification"]["escrowReceipt"] = None
    unsigned = {k: v for k, v in cred.items() if k != "proof"}
    unsigned["proof"] = data_integrity.build_proof(
        unsigned, SIGNER._raw_priv, SIGNER.verification_method_id()
    )
    assert reasoning.check_reasoned_action(unsigned, PK, now=AT) == reasoning.REASON_ESCROW_INVALID
    out = verify_intent_freshness(
        unsigned, TIER_HIGH, "2026-04-26T09:59:00Z", escrow_public_key=PK, now=AT
    )
    assert out == reasoning.REASON_ESCROW_INVALID
