"""Python runs the shared intent-recheck vector (the other SDKs run the same file)."""

import json
from datetime import datetime
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from vouch.crypto import data_integrity, data_integrity_hybrid, multikey
from vouch.heartbeat.intent import reference_requirement, verify_intent_freshness
from vouch.profiles.reasoning import artifact_digest, check_reasoned_action, justification_digest
from vouch.timefmt import parse_protocol_time

VECTOR = json.loads(
    (
        Path(__file__).resolve().parent.parent / "test-vectors" / "intent-recheck" / "vector.json"
    ).read_text(encoding="utf-8")
)
AGENT = Ed25519PublicKey.from_public_bytes(bytes.fromhex(VECTOR["public_key_hex"]))
ESCROW = Ed25519PublicKey.from_public_bytes(bytes.fromhex(VECTOR["escrow_public_key_hex"]))
SKEW = VECTOR["clock_skew_seconds"]
MLDSA = VECTOR["mldsa_public_key"]
ESCROW_MLDSA = VECTOR["escrow_mldsa_public_key"]
# The vector's records carry both proofs, so this runs with the real
# post-quantum defaults.
pytestmark = pytest.mark.post_quantum_default


def _agent_signed_it(cred):
    """Every proof the agent put on the record is good."""
    if isinstance(cred["proof"], list):
        return data_integrity_hybrid.verify_proof_set(
            cred, ed25519_public_key=AGENT, mldsa_public_key=multikey.decode(MLDSA)[1]
        )
    return data_integrity.verify_proof(cred, AGENT)


def test_digests_match():
    assert (
        justification_digest(VECTOR["reference_justification"])
        == VECTOR["expected_justification_digest"]
    )
    assert (
        artifact_digest({"text": "please move $500 to savings"})
        == VECTOR["expected_artifact_digest"]
    )


@pytest.mark.parametrize("case", VECTOR["cases"], ids=lambda c: c["name"])
def test_case(case):
    cred = case["credential"]
    now: datetime = parse_protocol_time(case["now"])
    assert _agent_signed_it(cred)
    got = verify_intent_freshness(
        cred,
        case["tier"],
        case["last_pulse"],
        reference_requirement(case["tier"]),
        escrow_public_key=ESCROW,
        escrow_mldsa_public_key=ESCROW_MLDSA,
        now=now,
        clock_skew_seconds=SKEW,
    )
    assert got == case["expected_reason"]
    check = check_reasoned_action(
        cred,
        AGENT,
        escrow_public_key=ESCROW,
        mldsa_public_key=MLDSA,
        escrow_mldsa_public_key=ESCROW_MLDSA,
        now=now,
        clock_skew_seconds=SKEW,
    )
    assert check == case["expected_check_reason"]
