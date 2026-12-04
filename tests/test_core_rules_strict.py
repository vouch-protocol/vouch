"""Rules the Rust core applies the same way in every SDK: strict JWK padding
and the strict Ed25519 check of a live authority co-sign."""

import base64
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vouch.crypto import multikey
from vouch.status import authority
from vouch.verifier import _coerce_ed25519_public_key


def _raw(key) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _jwk(x: str) -> dict:
    return {"kty": "OKP", "crv": "Ed25519", "x": x}


def test_a_jwk_x_is_read_with_its_own_padding_only():
    raw = _raw(Ed25519PrivateKey.generate().public_key())
    x = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    assert len(x) == 43
    assert _raw(_coerce_ed25519_public_key(_jwk(x))) == raw
    assert _raw(_coerce_ed25519_public_key(_jwk(x + "="))) == raw
    for padding in ("==", "===", "===="):
        assert _coerce_ed25519_public_key(_jwk(x + padding)) is None


NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)


def _cosign(key: Ed25519PrivateKey) -> dict:
    return authority.build_live_authority_cosign(
        authority_did="did:web:authority.example",
        authority_epoch=3,
        sign=key.sign,
        nonce="challenge-1",
        created=NOW - timedelta(seconds=2),
    )


def _verify(cosign: dict, group_key) -> authority.LiveCosignResult:
    return authority.verify_live_authority_cosign(
        cosign, group_key, expected_nonce="challenge-1", now=NOW
    )


def test_a_live_cosign_verifies_under_its_group_key():
    key = Ed25519PrivateKey.generate()
    assert _verify(_cosign(key), key.public_key()).ok


def test_a_live_cosign_under_a_small_order_group_key_is_refused():
    key = Ed25519PrivateKey.generate()
    weak = multikey.encode_ed25519_public(bytes(32))
    result = _verify(_cosign(key), weak)
    assert not result.ok
    assert result.reason == "cosign_bad_key"


def test_a_live_cosign_whose_signature_r_is_not_canonical_is_refused():
    key = Ed25519PrivateKey.generate()
    cosign = _cosign(key)
    signature = multikey._b58decode(cosign["proofValue"][1:])
    # R written as y + p, a second spelling of the same point.
    y = int.from_bytes(signature[:32], "little") & ((1 << 255) - 1)
    if y + (2**255 - 19) < (1 << 255):
        sign_bit = signature[31] & 0x80
        r = (y + 2**255 - 19).to_bytes(32, "little")
        signature = bytes(r[:31]) + bytes([r[31] | sign_bit]) + signature[32:]
    else:
        signature = bytes(32) + signature[32:]
    cosign["proofValue"] = "z" + multikey._b58encode(signature)
    result = _verify(cosign, key.public_key())
    assert not result.ok
    assert result.reason == "cosign_signature_invalid"
