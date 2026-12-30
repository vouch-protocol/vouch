"""Tests for Multikey encoding (Controlled Identifiers)."""

import base64
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)

from vouch.crypto import multikey


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64u_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _fresh_ed25519_public_bytes() -> bytes:
    priv = Ed25519PrivateKey.generate()
    return priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def test_ed25519_round_trip():
    raw = _fresh_ed25519_public_bytes()
    encoded = multikey.encode_ed25519_public(raw)
    assert encoded.startswith("z6Mk")  # standard Ed25519 multikey prefix
    alg, decoded = multikey.decode(encoded)
    assert alg == "Ed25519"
    assert decoded == raw


def test_ed25519_known_vector():
    # The RFC 8032 test 1 public key encodes and decodes back to itself.
    raw = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    encoded = multikey.encode_ed25519_public(raw)
    alg, decoded = multikey.decode(encoded)
    assert alg == "Ed25519"
    assert decoded == raw


def test_zero_bytes_are_a_small_order_key_and_refused():
    # 32 zero bytes encode a point of order 4, which no signature check trusts.
    encoded = multikey.encode_ed25519_public(bytes(32))
    with pytest.raises(ValueError, match="small-order"):
        multikey.decode(encoded)


def test_invalid_length_rejected():
    with pytest.raises(ValueError):
        multikey.encode_ed25519_public(b"too short")


def test_unknown_prefix_rejected():
    # Forge a multibase string that has the right format but unknown multicodec
    bogus = "z" + multikey._b58encode(b"\xfa\xfb" + bytes(32))
    with pytest.raises(ValueError, match="Unknown multicodec prefix"):
        multikey.decode(bogus)


def test_non_base58btc_rejected():
    with pytest.raises(ValueError, match="base58btc"):
        multikey.decode("Q-not-a-multikey")


def test_random_round_trip_many():
    for _ in range(20):
        raw = _fresh_ed25519_public_bytes()
        encoded = multikey.encode_ed25519_public(raw)
        alg, decoded = multikey.decode(encoded)
        assert alg == "Ed25519"
        assert decoded == raw


# ---------------------------------------------------------------------------
# Strict decoding: public codecs only, exact lengths, bounded base58, and the
# registered ML-DSA-44 multicodec
# ---------------------------------------------------------------------------


def _varint(code: int) -> bytes:
    out = bytearray()
    while code > 0x7F:
        out.append((code & 0x7F) | 0x80)
        code >>= 7
    out.append(code)
    return bytes(out)


def test_mldsa44_uses_the_registered_multicodec():
    assert multikey.MLDSA44_PUB_PREFIX == _varint(0x1210)
    assert multikey.MLDSA44_PRIV_PREFIX == _varint(0x1317)
    raw = bytes(range(256)) * 5 + bytes(32)
    encoded = multikey.encode_mldsa_public(raw)
    # Written in base64url ("u"), as the W3C draft writes it.
    assert encoded.startswith("u")
    assert _b64u_decode(encoded[1:])[:2] == _varint(0x1210)
    assert multikey.decode(encoded) == ("ML-DSA-44", raw)


@pytest.mark.parametrize(
    "prefix,size",
    [
        (multikey.MLDSA44_PUB_PREFIX, 1312),
        (multikey.MLDSA65_PUB_PREFIX, 1952),
        (multikey.MLDSA87_PUB_PREFIX, 2592),
        (multikey.SLHDSA128_PUB_PREFIX, 32),
    ],
)
def test_a_post_quantum_key_in_base58_is_refused(prefix, size):
    with pytest.raises(ValueError) as refused:
        multikey.decode("z" + multikey._b58encode(prefix + bytes(size)))
    assert str(refused.value) == multikey.REASON_PQ_KEY_NOT_BASE64URL


@pytest.mark.parametrize("retired", [0x1207, 0x1208])
def test_the_retired_mldsa44_codes_do_not_decode(retired):
    with pytest.raises(ValueError, match="Unknown multicodec prefix"):
        multikey.decode("z" + multikey._b58encode(_varint(retired) + bytes(1312)))


@pytest.mark.parametrize(
    "prefix,size",
    [
        (multikey.ED25519_PRIV_PREFIX, 32),
        (multikey.MLDSA44_PRIV_PREFIX, 1312),
        (multikey.MLDSA44_PRIV_PREFIX, 2560),
    ],
)
def test_private_key_codecs_do_not_decode_as_keys(prefix, size):
    with pytest.raises(ValueError, match="private key"):
        multikey.decode("z" + multikey._b58encode(prefix + bytes(size)))


@pytest.mark.parametrize("size", [0, 31, 33, 64])
def test_ed25519_key_of_the_wrong_length_is_refused(size):
    with pytest.raises(ValueError, match="32 bytes"):
        multikey.decode("z" + multikey._b58encode(multikey.ED25519_PUB_PREFIX + bytes(size)))


@pytest.mark.parametrize("size", [0, 1311, 1313, 2560])
def test_mldsa44_key_of_the_wrong_length_is_refused(size):
    with pytest.raises(ValueError, match="1312 bytes"):
        multikey.decode("u" + _b64u_encode(multikey.MLDSA44_PUB_PREFIX + bytes(size)))


def test_overlong_base58_is_refused_before_decoding():
    hostile = "z" + "2" * 400_000
    started = time.perf_counter()
    with pytest.raises(ValueError, match="longer than 8192"):
        multikey.decode(hostile)
    with pytest.raises(ValueError, match="longer than 8192"):
        multikey._b58decode("2" * (multikey.MAX_BASE58_LEN + 1))
    assert time.perf_counter() - started < 0.5
    # The limit itself still decodes.
    multikey._b58decode("2" * multikey.MAX_BASE58_LEN)


def test_b58decode_exact_checks_the_length():
    body = multikey._b58encode(b"\x01" * 64)
    assert multikey.b58decode_exact(body, 64) == b"\x01" * 64
    with pytest.raises(ValueError):
        multikey.b58decode_exact(body, 63)
    # A leading "1" is a leading zero byte, so the length no longer matches.
    with pytest.raises(ValueError):
        multikey.b58decode_exact("1" + body, 64)


@pytest.mark.parametrize("value", [None, 7, b"z6Mk", ["z6Mk"]])
def test_non_text_is_refused(value):
    with pytest.raises(ValueError):
        multikey.decode(value)
