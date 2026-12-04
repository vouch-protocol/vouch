"""Python against test-vectors/ed25519-strict/vector.json (strict Ed25519).

Keys and signatures follow ed25519-dalek's verify_strict, as the Rust core
does; every language runs the same file.
"""

import json
from datetime import datetime
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from vouch.crypto import ed25519_check as E
from vouch.crypto import multikey
from vouch.verifier import Verifier, _coerce_ed25519_public_key

VECTOR = json.loads(
    (
        Path(__file__).resolve().parent.parent / "test-vectors" / "ed25519-strict" / "vector.json"
    ).read_text(encoding="utf-8")
)


def _strict_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    try:
        E.check_public_key(public_key)
        E.check_signature(signature)
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    except (E.WeakKeyError, InvalidSignature, ValueError):
        return False
    return True


def test_the_vector_lists_every_small_order_encoding():
    listed = {bytes.fromhex(c["hex"]) for c in VECTOR["publicKeys"] if not c["valid"]}
    assert E.small_order_encodings() <= listed
    assert int(VECTOR["p"]) == E.P and int(VECTOR["l"]) == E.L


@pytest.mark.parametrize(
    "case", VECTOR["publicKeys"], ids=[c["name"] for c in VECTOR["publicKeys"]]
)
def test_public_key(case):
    raw = bytes.fromhex(case["hex"])
    mk = multikey.encode_ed25519_public(raw)
    if case["valid"]:
        E.check_public_key(raw)
        assert multikey.decode(mk) == ("Ed25519", raw)
        assert _coerce_ed25519_public_key(mk) is not None
    else:
        with pytest.raises(E.WeakKeyError):
            E.check_public_key(raw)
        with pytest.raises(ValueError):
            multikey.decode(mk)
        assert _coerce_ed25519_public_key(mk) is None
        assert _coerce_ed25519_public_key(Ed25519PublicKey.from_public_bytes(raw)) is None


@pytest.mark.parametrize(
    "case", VECTOR["signatures"], ids=[c["name"] for c in VECTOR["signatures"]]
)
def test_signature(case):
    got = _strict_verify(
        bytes.fromhex(case["publicKey"]),
        bytes.fromhex(case["message"]),
        bytes.fromhex(case["signature"]),
    )
    assert got is case["valid"]


@pytest.mark.parametrize(
    "case", VECTOR["credentials"], ids=[c["name"] for c in VECTOR["credentials"]]
)
def test_small_order_did_key_credential_is_refused(case):
    now = datetime.fromisoformat(case["now"].replace("Z", "+00:00"))
    outcome = Verifier.verify(case["credential"], now=now, allow_did_resolution=False)
    assert outcome[0] is case["valid"]
    assert outcome.reason == "no key to check the signature with"
    ok, _ = Verifier(allow_did_resolution=False).check_vouch_credential(case["credential"], now=now)
    assert ok is case["valid"]
