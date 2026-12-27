"""
The composite proof refusal vector, read by Python.

Reads the shared vector at test-vectors/hybrid-eddsa-mldsa44/vector.json
and asserts:
  1. JCS canonicalization of the signed credential (with proofValue
     stripped) produces the documented SHA-256 digest.
  2. The two signatures in the composite proof are valid for the published
     keys, so the refusal is for the cryptosuite and not for a signature.
  3. The Python verifier refuses the credential with the documented reason,
     with the ML-DSA-44 key and without it.

The TypeScript, Go, Rust and Swift suites have parallel tests against the
same vector.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest

pqcrypto = pytest.importorskip("pqcrypto.sign.ml_dsa_44")

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from vouch.crypto import data_integrity, data_integrity_hybrid, jcs, multikey


VECTOR_PATH = (
    Path(__file__).resolve().parent.parent / "test-vectors" / "hybrid-eddsa-mldsa44" / "vector.json"
)


def _load():
    return json.loads(VECTOR_PATH.read_text())


def test_hybrid_interop_canonical_digest():
    vec = _load()

    cred = json.loads(json.dumps(vec["signed_credential"]))
    proof = cred["proof"]
    proof.pop("proofValue", None)

    canonical = jcs.canonicalize(cred)
    digest = hashlib.sha256(canonical).digest()
    expected = base64.b64decode(vec["expected_canonical_sha256_b64"])

    assert digest == expected, (
        f"\n  expected: {vec['expected_canonical_sha256_b64']}\n"
        f"  got:      {base64.b64encode(digest).decode()}"
    )


def test_the_composite_credential_carries_two_valid_signatures():
    vec = _load()
    cred = vec["signed_credential"]
    proof = cred["proof"]
    assert proof["cryptosuite"] == "hybrid-eddsa-mldsa44-jcs-2026"

    ed_pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(vec["ed25519"]["public_key_b64"]))
    ml_pub = base64.b64decode(vec["mldsa44"]["public_key_b64"])
    unsigned = {k: v for k, v in proof.items() if k != "proofValue"}
    digest = data_integrity.legacy_proof_digest(cred, unsigned)
    combined = multikey._b58decode(proof["proofValue"][1:])
    assert len(combined) == 64 + 2420
    ed_pub.verify(combined[:64], digest)
    assert data_integrity_hybrid._mldsa44_verify(pqcrypto, ml_pub, digest, combined[64:])


def test_every_python_verifier_refuses_the_composite_credential():
    from datetime import datetime, timezone

    from vouch.profiles.robotics import pq as robot_pq
    from vouch.verifier import Verifier

    vec = _load()
    assert vec["expected"] == {
        "valid": False,
        "reason": data_integrity_hybrid.REASON_UNSUPPORTED_CRYPTOSUITE,
    }
    cred = vec["signed_credential"]
    ed_pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(vec["ed25519"]["public_key_b64"]))
    ml_pub = base64.b64decode(vec["mldsa44"]["public_key_b64"])
    now = datetime.strptime(vec["now"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)

    for keys in ({"mldsa44_public_key": ml_pub}, {}):
        outcome = Verifier.verify(cred, public_key=ed_pub, now=now, replay_store=False, **keys)
        assert outcome.valid is vec["expected"]["valid"]
        assert outcome.reason == vec["expected"]["reason"]

    with pytest.raises(ValueError):
        data_integrity_hybrid.verify_dual(
            cred, ed25519_public_key=ed_pub, mldsa44_public_key=ml_pub
        )
    with pytest.raises(ValueError):
        data_integrity.verify_proof(cred, ed_pub)
    assert robot_pq.is_post_quantum(cred) is False
    assert robot_pq.verify_robot_post_quantum(cred, ed_pub, ml_pub) is False
