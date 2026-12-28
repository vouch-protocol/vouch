"""The ML-DSA key-pair check gives the same answer every time."""

import base64
import json
import os

import pytest

from vouch.crypto.mldsa_check import KEY_SIZES, mldsa_keys_match

pytest.importorskip("pqcrypto")

# The ML-DSA-44 sizes: the pair the default key generation makes.
PUBLIC_KEY_BYTES, SECRET_KEY_BYTES = KEY_SIZES[0]

from vouch.crypto.data_integrity_hybrid import generate_mldsa_keypair  # noqa: E402

VECTOR = os.path.join(
    os.path.dirname(__file__), "..", "test-vectors", "hybrid-eddsa-mldsa44", "vector.json"
)


@pytest.fixture(scope="module")
def pair():
    return generate_mldsa_keypair()


def _flip(data: bytes, at: int, mask: int = 1) -> bytes:
    out = bytearray(data)
    out[at] ^= mask
    return bytes(out)


def test_fresh_keys_match():
    for _ in range(10):
        pk, sk = generate_mldsa_keypair()
        assert mldsa_keys_match(pk, sk)


def test_vector_key_matches():
    with open(VECTOR) as f:
        keys = json.load(f)["mldsa"]
    pk = base64.b64decode(keys["public_key_b64"])
    sk = base64.b64decode(keys["secret_key_b64"])
    assert mldsa_keys_match(pk, sk)


def test_another_keys_private_half_is_refused(pair):
    other_pk, other_sk = generate_mldsa_keypair()
    assert not mldsa_keys_match(pair[0], other_sk)
    assert not mldsa_keys_match(other_pk, pair[1])


@pytest.mark.parametrize(
    "where",
    [0, 31, 64, 127, 128, 511, 512, 895, 896, 2000, 2559],
    ids=[
        "rho",
        "rho-end",
        "tr",
        "tr-end",
        "s1",
        "s1-end",
        "s2",
        "s2-end",
        "t0",
        "t0-mid",
        "t0-end",
    ],
)
def test_damage_anywhere_but_k_is_refused_every_time(pair, where):
    pk, sk = pair
    for bit in range(8):
        damaged = _flip(sk, where, 1 << bit)
        assert all(not mldsa_keys_match(pk, damaged) for _ in range(3))


def test_k_is_the_signing_seed_and_any_k_is_a_working_key(pair):
    pk, sk = pair
    assert mldsa_keys_match(pk, _flip(sk, 40, 0xFF))


def test_public_key_damage_is_refused(pair):
    pk, sk = pair
    for where in (0, 31, 32, 700, PUBLIC_KEY_BYTES - 1):
        assert not mldsa_keys_match(_flip(pk, where), sk)


def test_out_of_range_secret_coefficient_is_refused(pair):
    pk, sk = pair
    damaged = bytearray(sk)
    damaged[512] |= 0x07  # first s2 coefficient field becomes 7, above 2 * eta
    assert not mldsa_keys_match(pk, bytes(damaged))


@pytest.mark.parametrize(
    "pk_len, sk_len",
    [
        (0, SECRET_KEY_BYTES),
        (PUBLIC_KEY_BYTES - 1, SECRET_KEY_BYTES),
        # A public key of one level with a private key of another.
        (PUBLIC_KEY_BYTES, 4032),
        (1952, SECRET_KEY_BYTES),
        (2592, 4032),
    ],
)
def test_wrong_lengths_are_refused(pk_len, sk_len):
    assert not mldsa_keys_match(b"\x00" * pk_len, b"\x00" * sk_len)


def test_non_bytes_are_refused():
    assert not mldsa_keys_match("x" * PUBLIC_KEY_BYTES, b"\x00" * SECRET_KEY_BYTES)  # type: ignore[arg-type]
