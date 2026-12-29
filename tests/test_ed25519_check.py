"""Strict Ed25519 keys and signatures (vouch.crypto.ed25519_check).

The rules match ed25519-dalek's verify_strict, which the Rust core uses: a
public key must be a canonical encoding of a curve point that is not of small
order, and a signature's R must be canonical and not of small order.
"""

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vouch.crypto import ed25519_check as E
from vouch.crypto import multikey


def _public(sk: Ed25519PrivateKey) -> bytes:
    return E.raw_public_key(sk.public_key())


def test_the_small_order_encodings_are_computed_from_the_curve():
    found = E.small_order_encodings()
    # Eight points of order dividing 8, plus the sign-bit forms where x is zero
    # and the unreduced y + p forms that still fit: fourteen strings in all.
    assert len(found) == 14
    assert bytes(32) in found  # y = 0: order 4
    assert (1).to_bytes(32, "little") in found  # the identity
    assert (E.P - 1).to_bytes(32, "little") in found  # order 2
    for encoded in found:
        y = int.from_bytes(encoded, "little") & ((1 << 255) - 1)
        if y >= E.P:
            continue
        x = E._x_for(y, encoded[31] >> 7)
        point = (x if x is not None else 0, y)
        # Multiplying by 8 lands on the identity for every one of them.
        assert E._mul(8, point) == E._IDENTITY


@pytest.mark.parametrize("encoded", sorted(E.small_order_encodings()))
def test_every_small_order_encoding_is_refused_as_a_key(encoded):
    with pytest.raises(E.WeakKeyError):
        E.check_public_key(encoded)
    with pytest.raises(ValueError):
        multikey.decode(multikey.encode_ed25519_public(encoded))


def test_unreduced_y_is_refused():
    # y = p + 3 still fits in 255 bits and is not a reduced encoding.
    with pytest.raises(E.WeakKeyError, match="canonical"):
        E.check_public_key((E.P + 3).to_bytes(32, "little"))


def test_a_point_off_the_curve_is_refused():
    for y in range(2, 50):
        if E._x_for(y, 0) is None:
            with pytest.raises(E.WeakKeyError, match="not a point on the curve"):
                E.check_public_key(y.to_bytes(32, "little"))
            return
    pytest.fail("no off-curve y found")


def test_real_keys_and_signatures_pass():
    for i in range(50):
        sk = Ed25519PrivateKey.generate()
        E.check_public_key(_public(sk))
        E.check_signature(sk.sign(b"message %d" % i))
    # RFC 8032 test 1.
    E.check_public_key(
        bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    )


@pytest.mark.parametrize("r", sorted(E.small_order_encodings()))
def test_a_signature_with_a_small_order_or_unreduced_r_is_refused(r):
    with pytest.raises(E.WeakKeyError, match="signature R"):
        E.check_signature(r + bytes(32))


def test_a_signature_with_s_not_below_l_is_refused():
    sk = Ed25519PrivateKey.generate()
    sig = sk.sign(b"x")
    s = int.from_bytes(sig[32:], "little")
    with pytest.raises(E.WeakKeyError, match="S"):
        E.check_signature(sig[:32] + (s + E.L).to_bytes(32, "little"))


@pytest.mark.parametrize("value", [b"", bytes(31), bytes(33), "00" * 32, None])
def test_wrong_sizes_and_types_are_refused(value):
    with pytest.raises(E.WeakKeyError):
        E.check_public_key(value)
    with pytest.raises(E.WeakKeyError):
        E.check_signature(value)


def test_public_key_from_bytes_checks_first():
    sk = Ed25519PrivateKey.generate()
    key = E.public_key_from_bytes(_public(sk))
    key.verify(sk.sign(b"m"), b"m")
    with pytest.raises(E.WeakKeyError):
        E.public_key_from_bytes(bytes(32))


def test_a_weak_key_is_refused_in_the_core_words_alone():
    # The core gives the words without its "crypto error: " kind, the same
    # text every language shows.
    with pytest.raises(E.WeakKeyError) as refused:
        E.check_public_key((1).to_bytes(32, "little"))
    assert str(refused.value) == "Ed25519 public key is a small-order point"
