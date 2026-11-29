"""
Strict Ed25519 key and signature checks.

OpenSSL, which ``cryptography`` uses, accepts some Ed25519 public keys that the
Rust core refuses: an encoding whose y coordinate is not reduced (y >= p), a
point that is not on the curve, and the small-order points (the eight points
whose multiples never leave a group of size 8). A small-order key verifies
signatures that its holder never made, for many messages at once. The Rust
core uses ed25519-dalek's ``verify_strict``, which refuses all of these, so
this module gives Python the same rules:

  - a public key must be a canonical encoding of a point on the curve that is
    not of small order;
  - a signature's R must be a canonical encoding that is not of small order,
    and its S must be below the group order L (OpenSSL already checks S).

The small-order encodings are computed here from the curve itself, not copied
from a list: a point of order 8 is found by multiplying curve points by L, and
its multiples are encoded with every sign-bit and unreduced-y variant.

Pure Python integer arithmetic; no dependency.
"""

from __future__ import annotations

import functools
from typing import FrozenSet, List, Optional, Tuple

# Curve constants (RFC 8032 section 5.1).
P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)

PUBLIC_KEY_SIZE = 32
SIGNATURE_SIZE = 64

_IDENTITY = (0, 1)


class WeakKeyError(ValueError):
    """An Ed25519 public key or signature value the strict rules refuse."""


def _inv(x: int) -> int:
    return pow(x, P - 2, P)


def _add(a: Tuple[int, int], b: Tuple[int, int]) -> Tuple[int, int]:
    """Affine point addition on -x^2 + y^2 = 1 + d x^2 y^2. The formula is
    complete for edwards25519, so it also doubles."""
    x1, y1 = a
    x2, y2 = b
    t = D * x1 * x2 * y1 * y2 % P
    x3 = (x1 * y2 + y1 * x2) * _inv(1 + t) % P
    y3 = (y1 * y2 + x1 * x2) * _inv(1 - t) % P
    return x3, y3


def _mul(k: int, point: Tuple[int, int]) -> Tuple[int, int]:
    result = _IDENTITY
    addend = point
    while k:
        if k & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        k >>= 1
    return result


def _x_for(y: int, sign: int) -> Optional[int]:
    """The x coordinate for y with the given sign bit, or None when y is not
    the y coordinate of a curve point."""
    u = (y * y - 1) % P
    v = (D * y * y + 1) % P
    x = u * pow(v, 3, P) * pow(u * pow(v, 7, P), (P - 5) // 8, P) % P
    vxx = v * x * x % P
    if vxx == u:
        pass
    elif vxx == (-u) % P:
        x = x * SQRT_M1 % P
    else:
        return None
    if x & 1 != sign:
        x = (-x) % P
    return x


def _split(encoded: bytes) -> Tuple[int, int]:
    value = int.from_bytes(encoded, "little")
    return value & ((1 << 255) - 1), value >> 255


def _encode(y: int, sign: int) -> bytes:
    return (y | (sign << 255)).to_bytes(32, "little")


@functools.lru_cache(maxsize=1)
def small_order_encodings() -> FrozenSet[bytes]:
    """Every 32-byte string that decodes to a point of small order: the
    canonical encodings of the eight points of order 1, 2, 4 and 8, the same
    points with the sign bit set where x is zero, and the unreduced (y + p)
    forms where y + p still fits in 255 bits."""
    torsion: List[Tuple[int, int]] = []
    y = 2
    while not torsion:
        for sign in (0, 1):
            x = _x_for(y, sign)
            if x is None:
                continue
            t = _mul(L, (x, y))
            # [L]P lies in the torsion group; a generator has order exactly 8.
            if _mul(4, t) != _IDENTITY:
                torsion = [_mul(k, t) for k in range(8)]
                break
        y += 1
    found = set()
    for x, y in torsion:
        signs = (0, 1) if x == 0 else (x & 1,)
        for sign in signs:
            found.add(_encode(y, sign))
            if y + P < (1 << 255):
                found.add(_encode(y + P, sign))
    return frozenset(found)


def check_point_encoding(encoded: bytes, what: str = "Ed25519 point") -> None:
    """Refuse an encoding that is not 32 bytes, has y >= p, or decodes to a
    point of small order. (Whether it is on the curve is checked separately
    for public keys; for a signature's R a point off the curve simply fails
    to verify.)

    Raises:
      WeakKeyError: with the reason.
    """
    if not isinstance(encoded, (bytes, bytearray)) or len(encoded) != 32:
        raise WeakKeyError(f"{what} must be 32 bytes")
    y, _ = _split(bytes(encoded))
    if y >= P:
        raise WeakKeyError(f"{what} is not a canonical encoding")
    if bytes(encoded) in small_order_encodings():
        raise WeakKeyError(f"{what} is a small-order point")


@functools.lru_cache(maxsize=4096)
def _public_key_problem(raw: bytes) -> Optional[str]:
    try:
        check_point_encoding(raw, "Ed25519 public key")
    except WeakKeyError as e:
        return str(e)
    y, sign = _split(raw)
    x = _x_for(y, sign)
    if x is None:
        return "Ed25519 public key is not a point on the curve"
    if x == 0 and sign == 1:
        return "Ed25519 public key is not a canonical encoding"
    return None


def check_public_key(raw: bytes) -> None:
    """Refuse an Ed25519 public key that Rust's ``verify_strict`` refuses:
    not 32 bytes, y >= p, not on the curve, a sign bit set where x is zero,
    or a point of small order.

    Raises:
      WeakKeyError: with the reason.
    """
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != PUBLIC_KEY_SIZE:
        raise WeakKeyError("Ed25519 public key must be 32 bytes")
    problem = _public_key_problem(bytes(raw))
    if problem is not None:
        raise WeakKeyError(problem)


def check_signature(signature: bytes) -> None:
    """Refuse a 64-byte Ed25519 signature whose R is not canonical or is of
    small order, or whose S is not below L.

    Raises:
      WeakKeyError: with the reason.
    """
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != SIGNATURE_SIZE:
        raise WeakKeyError("Ed25519 signature must be 64 bytes")
    check_point_encoding(bytes(signature[:32]), "Ed25519 signature R")
    if int.from_bytes(bytes(signature[32:]), "little") >= L:
        raise WeakKeyError("Ed25519 signature S is not below the group order")


def public_key_from_bytes(raw: bytes):
    """An ``Ed25519PublicKey`` for ``raw``, after the strict checks.

    Raises:
      WeakKeyError: the key is one the strict rules refuse.
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    check_public_key(raw)
    return Ed25519PublicKey.from_public_bytes(bytes(raw))


def raw_public_key(public_key) -> bytes:
    """The 32 raw bytes of an ``Ed25519PublicKey``."""
    from cryptography.hazmat.primitives import serialization

    return public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


__all__ = [
    "WeakKeyError",
    "check_point_encoding",
    "check_public_key",
    "check_signature",
    "public_key_from_bytes",
    "raw_public_key",
    "small_order_encodings",
]
