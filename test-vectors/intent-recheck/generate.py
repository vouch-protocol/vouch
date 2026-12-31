#!/usr/bin/env python3
"""
Generate the shared intent-recheck interop vector from the Python reference.

The vector pins deterministic Ed25519 keys (the agent and the escrow), a set of
signed `ReasonedActionCredential`s, and the expected verdicts for each, so every
SDK can prove four things against the SAME bytes:

  1. A seal built here (the credential's `eddsa-jcs-2022` proof) verifies in the
     other language (cross-language signature agreement).
  2. `justification_digest` recomputes to the pinned value (byte-exact JCS).
  3. `verify_intent_freshness(credential, tier, last_pulse, requirement,
     escrow_public_key, now, clock_skew_seconds)` returns the SAME reason string.
  4. `check_reasoned_action(credential, agent key, escrow key, now, skew)` returns
     the SAME reason string.

High and critical tiers need a seal an escrow witnessed: the seal time is the
escrow receipt's verified depositedAt, sealedAt <= depositedAt <= validFrom,
depositedAt <= now + skew, validFrom within now +/- skew, and the receipt's
agent is the credential's issuer.

Run: `PYTHONPATH=. python3 test-vectors/intent-recheck/generate.py`
"""

import base64
import json
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vouch import Signer
from vouch.crypto.data_integrity_hybrid import generate_mldsa_keypair
from vouch.crypto.record_proofs import sign_record
from vouch.heartbeat.intent import (
    TIER_CRITICAL,
    TIER_HIGH,
    TIER_ROUTINE,
    reference_requirement,
    verify_intent_freshness,
)
from vouch.profiles.reasoning import (
    artifact_digest,
    build_escrow_receipt,
    build_justification,
    check_reasoned_action,
    evidence_anchor,
    justification_digest,
    sign_reasoned_action,
)
from vouch.timefmt import parse_protocol_time

SEED = bytes([7] * 32)
ESCROW_SEED = bytes([9] * 32)
OTHER_ESCROW_SEED = bytes([11] * 32)
DID = "did:web:agent.example"
VM = "did:web:agent.example#key-1"
ESCROW_DID = "did:web:escrow.example"
SKEW = 30

INTENT = {
    "action": "transfer_funds",
    "target": "account:9911",
    "resource": "https://bank.example/v1/xfer",
}
USER_MSG = {"text": "please move $500 to savings"}
INTERVAL = 60
LAST_PULSE = "2026-08-02T10:00:00Z"


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _signer(seed: bytes, did: str):
    """A signer with a fixed Ed25519 key and a new ML-DSA-44 key (test
    material only): reasoned actions and receipts carry both proofs."""
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    raw_pub = priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    jwk = json.dumps({"kty": "OKP", "crv": "Ed25519", "d": _b64u(seed), "x": _b64u(raw_pub)})
    ml = generate_mldsa_keypair()
    return Signer(private_key=jwk, did=did, mldsa_keypair=ml), raw_pub


def _dt(s: str) -> datetime:
    return parse_protocol_time(s)


def _anchor():
    return evidence_anchor(
        "user asked", ref="urn:msg:42", evidence=USER_MSG, anchor_type="user_message"
    )


def _resign(doc, signer):
    """Sign `doc` again, with both proofs, after a field was written by hand."""
    unsigned = {k: v for k, v in doc.items() if k != "proof"}
    return sign_record(signer, unsigned, post_quantum=True)


AGENT, AGENT_PUB = _signer(SEED, DID)
ESCROW, ESCROW_PUB = _signer(ESCROW_SEED, ESCROW_DID)
OTHER_ESCROW, _ = _signer(OTHER_ESCROW_SEED, ESCROW_DID)


def _case(
    name,
    tier,
    exec_at,
    now,
    cred_id,
    *,
    sealed_at=None,
    deposited_at=None,
    receipt_agent=DID,
    receipt_digest=None,
    escrow=None,
    null_receipt=False,
    receipt_proof_context=False,
    receipt_post_quantum=True,
    agent_post_quantum=True,
    expected_freshness,
    expected_check,
):
    just = build_justification(INTENT, [_anchor()], commitment_level=tier)
    receipt = None
    if deposited_at is not None:
        receipt = build_escrow_receipt(
            escrow or ESCROW,
            agent_did=receipt_agent,
            committed_digest=receipt_digest or justification_digest(just),
            deposited_at=_dt(deposited_at),
            credential_id=cred_id + "-receipt",
            post_quantum=receipt_post_quantum,
        )
        if receipt["credentialSubject"]["depositedAt"] != deposited_at:
            # A fraction the builder rounds away: write it as given and re-sign.
            receipt["validFrom"] = deposited_at
            receipt["credentialSubject"]["depositedAt"] = deposited_at
            receipt = _resign(receipt, escrow or ESCROW)
        if receipt_proof_context == "absent":
            # The same signed receipt without the @context the escrow copies
            # into its proofs: the form written before proofs carried it.
            for member in receipt["proof"]:
                del member["@context"]
        elif receipt_proof_context == "partial":
            # A receipt whose proof @context is only the start of its own,
            # signed over that shorter context. General Data Integrity
            # verification takes it; the escrow receipt check takes only an
            # exact copy, so every SDK refuses it.
            from vouch.crypto import data_integrity
            from vouch.crypto.multikey import _b58encode

            unsigned = {k: v for k, v in receipt.items() if k != "proof"}
            ed, ml = receipt["proof"]
            proof = {k: v for k, v in ed.items() if k != "proofValue"}
            proof["@context"] = list(receipt["@context"])[:1]
            signer = escrow or ESCROW
            signature = signer._raw_priv.sign(data_integrity.hash_data(unsigned, proof))
            proof["proofValue"] = "z" + _b58encode(signature)
            receipt = dict(unsigned, proof=[proof, ml])
    cred = sign_reasoned_action(
        AGENT,
        intent=INTENT,
        justification=just,
        escrow_receipt=receipt,
        valid_from=_dt(exec_at),
        sealed_at=_dt(sealed_at) if sealed_at else None,
        credential_id=cred_id,
        post_quantum=agent_post_quantum,
    )
    jblock = cred["credentialSubject"]["justification"]
    changed = False
    if cred["validFrom"] != exec_at:
        cred["validFrom"] = exec_at
        changed = True
    if sealed_at and jblock.get("sealedAt") != sealed_at:
        jblock["sealedAt"] = sealed_at
        changed = True
    if null_receipt:
        jblock["escrowReceipt"] = None
        changed = True
    if changed:
        cred = _resign(cred, AGENT)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    escrow_pub = Ed25519PublicKey.from_public_bytes(ESCROW_PUB)
    agent_pub = Ed25519PublicKey.from_public_bytes(AGENT_PUB)
    moment = _dt(now)
    freshness = verify_intent_freshness(
        cred,
        tier,
        LAST_PULSE,
        reference_requirement(tier),
        escrow_public_key=escrow_pub,
        escrow_mldsa_public_key=ESCROW.public_key_mldsa(),
        now=moment,
        clock_skew_seconds=SKEW,
    )
    check = check_reasoned_action(
        cred,
        agent_pub,
        escrow_public_key=escrow_pub,
        now=moment,
        clock_skew_seconds=SKEW,
        mldsa_public_key=AGENT.public_key_mldsa(),
        escrow_mldsa_public_key=ESCROW.public_key_mldsa(),
    )
    if freshness != expected_freshness:
        raise SystemExit(f"{name}: freshness {freshness!r}, expected {expected_freshness!r}")
    if check != expected_check:
        raise SystemExit(f"{name}: check {check!r}, expected {expected_check!r}")
    return {
        "name": name,
        "tier": tier,
        "last_pulse": LAST_PULSE,
        "interval_seconds": INTERVAL,
        "now": now,
        "credential": cred,
        "expected_reason": freshness,  # null means accepted
        "expected_check_reason": check,  # check_reasoned_action; null means accepted
    }


def main():
    ref_just = build_justification(INTENT, [_anchor()], commitment_level=TIER_HIGH)
    stale = "intent_seal_stale:sealed_at=2026-08-02T09:59:50Z,last_pulse=2026-08-02T10:00:00Z"
    cases = [
        _case(
            "accept_fresh_seal_in_window",
            TIER_HIGH,
            "2026-08-02T10:00:20Z",
            "2026-08-02T10:00:20Z",
            "urn:uuid:00000000-0000-4000-8000-000000000001",
            sealed_at="2026-08-02T10:00:10Z",
            deposited_at="2026-08-02T10:00:10Z",
            expected_freshness=None,
            expected_check=None,
        ),
        _case(
            "reject_stale_seal_in_gap",
            TIER_HIGH,
            "2026-08-02T10:00:20Z",
            "2026-08-02T10:00:20Z",
            "urn:uuid:00000000-0000-4000-8000-000000000002",
            sealed_at="2026-08-02T09:59:50Z",
            deposited_at="2026-08-02T09:59:50Z",
            expected_freshness=stale,
            expected_check=None,
        ),
        _case(
            "accept_non_sensitive_tier",
            TIER_ROUTINE,
            "2026-08-02T10:00:20Z",
            "2026-08-02T10:00:20Z",
            "urn:uuid:00000000-0000-4000-8000-000000000003",
            sealed_at="2026-08-02T09:59:50Z",
            expected_freshness=None,
            expected_check=None,
        ),
        _case(
            "reject_missing_seal",
            TIER_HIGH,
            "2026-08-02T10:00:20Z",
            "2026-08-02T10:00:20Z",
            "urn:uuid:00000000-0000-4000-8000-000000000004",
            expected_freshness="intent_seal_missing:tier=3",
            expected_check=None,
        ),
        _case(
            "reject_agent_seal_without_escrow",
            TIER_HIGH,
            "2026-08-02T10:00:20Z",
            "2026-08-02T10:00:20Z",
            "urn:uuid:00000000-0000-4000-8000-000000000005",
            sealed_at="2026-08-02T10:00:10Z",
            expected_freshness="intent_seal_missing:tier=3",
            expected_check=None,
        ),
        _case(
            "reject_sealed_at_later_than_deposit",
            TIER_HIGH,
            "2026-08-02T10:00:20Z",
            "2026-08-02T10:00:20Z",
            "urn:uuid:00000000-0000-4000-8000-000000000006",
            sealed_at="2026-08-02T10:00:10Z",
            deposited_at="2026-08-02T09:59:50Z",
            expected_freshness="seal_after_deposit",
            expected_check="seal_after_deposit",
        ),
        _case(
            "reject_deposit_after_execution",
            TIER_HIGH,
            "2026-08-02T10:00:20Z",
            "2026-08-02T10:00:30Z",
            "urn:uuid:00000000-0000-4000-8000-000000000007",
            deposited_at="2026-08-02T10:00:30Z",
            expected_freshness="escrow_after_execution",
            expected_check="escrow_after_execution",
        ),
        _case(
            "reject_receipt_for_another_agent",
            TIER_HIGH,
            "2026-08-02T10:00:20Z",
            "2026-08-02T10:00:20Z",
            "urn:uuid:00000000-0000-4000-8000-000000000008",
            deposited_at="2026-08-02T10:00:10Z",
            receipt_agent="did:web:other-agent.example",
            expected_freshness="escrow_agent_mismatch",
            expected_check="escrow_agent_mismatch",
        ),
        _case(
            "reject_receipt_for_another_digest",
            TIER_HIGH,
            "2026-08-02T10:00:20Z",
            "2026-08-02T10:00:20Z",
            "urn:uuid:00000000-0000-4000-8000-000000000009",
            deposited_at="2026-08-02T10:00:10Z",
            receipt_digest="uAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            expected_freshness="escrow_digest_mismatch",
            expected_check="escrow_digest_mismatch",
        ),
        _case(
            "reject_receipt_signed_by_another_key",
            TIER_HIGH,
            "2026-08-02T10:00:20Z",
            "2026-08-02T10:00:20Z",
            "urn:uuid:00000000-0000-4000-8000-000000000010",
            deposited_at="2026-08-02T10:00:10Z",
            escrow=OTHER_ESCROW,
            expected_freshness="escrow_receipt_invalid",
            expected_check="escrow_receipt_invalid",
        ),
        _case(
            "reject_forward_dated_seal",
            TIER_HIGH,
            "2099-01-01T00:00:00Z",
            "2026-08-02T10:00:20Z",
            "urn:uuid:00000000-0000-4000-8000-000000000011",
            sealed_at="2099-01-01T00:00:00Z",
            deposited_at="2099-01-01T00:00:00Z",
            expected_freshness="intent_seal_future:sealed_at=2099-01-01T00:00:00Z",
            expected_check="seal_in_future",
        ),
        _case(
            "reject_execution_not_current",
            TIER_HIGH,
            "2026-08-02T10:00:20Z",
            "2026-08-02T10:05:00Z",
            "urn:uuid:00000000-0000-4000-8000-000000000012",
            deposited_at="2026-08-02T10:00:10Z",
            expected_freshness="intent_execution_not_current:valid_from=2026-08-02T10:00:20Z",
            expected_check=None,
        ),
        _case(
            "reject_expired_critical_seal",
            TIER_CRITICAL,
            "2026-08-02T10:01:30Z",
            "2026-08-02T10:01:30Z",
            "urn:uuid:00000000-0000-4000-8000-000000000013",
            deposited_at="2026-08-02T10:00:05Z",
            expected_freshness="intent_seal_expired:sealed_at=2026-08-02T10:00:05Z,max_age=60s",
            expected_check=None,
        ),
        _case(
            "reject_seal_after_execution_without_escrow",
            TIER_ROUTINE,
            "2026-08-02T10:00:20Z",
            "2026-08-02T10:00:20Z",
            "urn:uuid:00000000-0000-4000-8000-000000000014",
            sealed_at="2026-08-02T10:00:25Z",
            expected_freshness=None,
            expected_check="seal_after_execution",
        ),
        _case(
            "accept_deposit_one_nanosecond_after_pulse",
            TIER_HIGH,
            "2026-08-02T10:00:20Z",
            "2026-08-02T10:00:20Z",
            "urn:uuid:00000000-0000-4000-8000-000000000015",
            deposited_at="2026-08-02T10:00:00.000000001Z",
            expected_freshness=None,
            expected_check=None,
        ),
        _case(
            "reject_deposit_one_nanosecond_before_pulse",
            TIER_HIGH,
            "2026-08-02T10:00:20Z",
            "2026-08-02T10:00:20Z",
            "urn:uuid:00000000-0000-4000-8000-000000000016",
            deposited_at="2026-08-02T09:59:59.999999999Z",
            expected_freshness=(
                "intent_seal_stale:sealed_at=2026-08-02T09:59:59.999999999Z,"
                "last_pulse=2026-08-02T10:00:00Z"
            ),
            expected_check=None,
        ),
        _case(
            "reject_deposit_one_nanosecond_after_execution",
            TIER_HIGH,
            "2026-08-02T10:00:20.000000001Z",
            "2026-08-02T10:00:20Z",
            "urn:uuid:00000000-0000-4000-8000-000000000017",
            deposited_at="2026-08-02T10:00:20.000000002Z",
            expected_freshness="escrow_after_execution",
            expected_check="escrow_after_execution",
        ),
        _case(
            "reject_seal_age_over_by_one_nanosecond",
            TIER_CRITICAL,
            "2026-08-02T10:01:10.000000001Z",
            "2026-08-02T10:01:10Z",
            "urn:uuid:00000000-0000-4000-8000-000000000018",
            deposited_at="2026-08-02T10:00:10Z",
            expected_freshness="intent_seal_expired:sealed_at=2026-08-02T10:00:10Z,max_age=60s",
            expected_check=None,
        ),
        _case(
            "reject_sealed_at_one_nanosecond_after_deposit",
            TIER_HIGH,
            "2026-08-02T10:00:20Z",
            "2026-08-02T10:00:20Z",
            "urn:uuid:00000000-0000-4000-8000-000000000019",
            sealed_at="2026-08-02T10:00:10.000000001Z",
            deposited_at="2026-08-02T10:00:10Z",
            expected_freshness="seal_after_deposit",
            expected_check="seal_after_deposit",
        ),
        _case(
            "reject_null_escrow_receipt",
            TIER_HIGH,
            "2026-08-02T10:00:20Z",
            "2026-08-02T10:00:20Z",
            "urn:uuid:00000000-0000-4000-8000-000000000020",
            null_receipt=True,
            expected_freshness="escrow_receipt_invalid",
            expected_check="escrow_receipt_invalid",
        ),
        _case(
            "reject_receipt_with_partial_proof_context",
            TIER_HIGH,
            "2026-08-02T10:00:20Z",
            "2026-08-02T10:00:20Z",
            "urn:uuid:00000000-0000-4000-8000-000000000021",
            sealed_at="2026-08-02T10:00:10Z",
            deposited_at="2026-08-02T10:00:10Z",
            receipt_proof_context="partial",
            expected_freshness="escrow_receipt_invalid",
            expected_check="escrow_receipt_invalid",
        ),
        _case(
            "accept_receipt_without_proof_context",
            TIER_HIGH,
            "2026-08-02T10:00:20Z",
            "2026-08-02T10:00:20Z",
            "urn:uuid:00000000-0000-4000-8000-000000000022",
            sealed_at="2026-08-02T10:00:10Z",
            deposited_at="2026-08-02T10:00:10Z",
            receipt_proof_context="absent",
            expected_freshness=None,
            expected_check=None,
        ),
        _case(
            "reject_receipt_with_the_ed25519_proof_alone",
            TIER_HIGH,
            "2026-08-02T10:00:20Z",
            "2026-08-02T10:00:20Z",
            "urn:uuid:00000000-0000-4000-8000-000000000023",
            sealed_at="2026-08-02T10:00:10Z",
            deposited_at="2026-08-02T10:00:10Z",
            receipt_post_quantum=False,
            expected_freshness="escrow_receipt_invalid",
            expected_check="escrow_receipt_invalid",
        ),
        _case(
            "reject_action_with_the_ed25519_proof_alone",
            TIER_HIGH,
            "2026-08-02T10:00:20Z",
            "2026-08-02T10:00:20Z",
            "urn:uuid:00000000-0000-4000-8000-000000000024",
            sealed_at="2026-08-02T10:00:10Z",
            deposited_at="2026-08-02T10:00:10Z",
            agent_post_quantum=False,
            expected_freshness=None,
            expected_check="invalid_proof",
        ),
    ]
    vector = {
        "description": (
            "Event-triggered intent recheck. High and critical tiers need a seal an "
            "escrow witnessed: the seal time is the escrow receipt's verified depositedAt. "
            "Every record carries two proofs, Ed25519 and ML-DSA-44: the agent's keys are "
            "public_key_hex and mldsa_public_key (a Multikey), the escrow's are "
            "escrow_public_key_hex and escrow_mldsa_public_key. "
            "Every SDK must verify the agent's signature with public_key_hex, recompute "
            "justification_digest to expected_justification_digest, and for each case "
            "return expected_reason from verify_intent_freshness(credential, tier, "
            "last_pulse, default requirement, escrow key escrow_public_key_hex, now, "
            "clock_skew_seconds) and expected_check_reason from check_reasoned_action("
            "credential, agent key, escrow key, now, clock_skew_seconds); null means "
            "accepted. verify_intent_freshness order: no receipt -> "
            "intent_seal_missing:tier=<n>; receipt invalid -> escrow_receipt_invalid; "
            "receipt agent != issuer -> escrow_agent_mismatch; digest differs -> "
            "escrow_digest_mismatch; malformed validFrom/sealedAt/depositedAt -> "
            "malformed_time; sealedAt > depositedAt -> seal_after_deposit; depositedAt > "
            "validFrom -> escrow_after_execution; depositedAt > now + skew -> "
            "intent_seal_future:sealed_at=<depositedAt>; |validFrom - now| > skew -> "
            "intent_execution_not_current:valid_from=<validFrom>; then the seal-freshness "
            "rule with depositedAt (intent_seal_stale / intent_seal_expired). Every time "
            "comparison uses full nanosecond precision. An escrowReceipt that is present "
            "but null is escrow_receipt_invalid in both functions. An escrow receipt "
            "whose proof carries an @context is escrow_receipt_invalid in both functions."
        ),
        "module": "vouch.heartbeat.intent",
        "spec_reference": "Specification 11.9",
        "version": "3.0",
        "public_key_hex": AGENT_PUB.hex(),
        "escrow_public_key_hex": ESCROW_PUB.hex(),
        "mldsa_public_key": AGENT.public_key_mldsa_multikey(),
        "escrow_mldsa_public_key": ESCROW.public_key_mldsa_multikey(),
        "escrow_did": ESCROW_DID,
        "clock_skew_seconds": SKEW,
        "did": DID,
        "verification_method": VM,
        "reference_justification": ref_just,
        "expected_justification_digest": justification_digest(ref_just),
        "expected_artifact_digest": artifact_digest(USER_MSG),
        "cases": cases,
    }
    out = Path(__file__).parent / "vector.json"
    out.write_text(json.dumps(vector, indent=2, sort_keys=False) + "\n")
    print(f"wrote {out} ({out.stat().st_size} bytes)")
    for c in vector["cases"]:
        print(f"  {c['name']}: {c['expected_reason']!r} / {c['expected_check_reason']!r}")


if __name__ == "__main__":
    main()
