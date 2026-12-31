"""
Additively homomorphic commitments for period compute accounting.

A device commits to a work magnitude without disclosing it. The commitments
multiply, so an operator can demonstrate a period total (or a per-workload
aggregate) by opening one aggregate value rather than every record, and a
verifier confirms the aggregate really is the sum of the committed parts.

The group is the 2048-bit MODP group of RFC 3526 (a safe prime ``p = 2q + 1``),
with commitments taken in the prime-order-``q`` subgroup of quadratic residues.
The generator ``g`` is a fixed quadratic residue; the second generator ``h`` is
derived by hashing a fixed domain string into the field and squaring, so no
party knows ``log_g h``, which is the binding requirement. Pure Python integer
arithmetic, no additional dependency.

Commit(m, r) = g^m * h^r mod p, and Commit(m1, r1) * Commit(m2, r2) =
Commit(m1 + m2, r1 + r2).

Exponents wrap around modulo the group order ``q``. A commitment to ``q - k``
therefore adds like ``-k``, and a device that committed to it would cancel
``k`` units of real work in any aggregate. Nothing in a commitment shows its
range, so :func:`commit` refuses any magnitude at or above
:data:`MAX_MAGNITUDE`. A verifier who sees only commitments still cannot tell
whether a device used this function, which is why the opening modes in
``restraint`` rely on that cap and a range proof is the only full answer.
"""

from __future__ import annotations

import hashlib
import secrets
from typing import Iterable, Tuple

from vouch.profiles.pacing._common import PacingError, mb64, strict_int, unmb64

# RFC 3526 MODP Group 14, a 2048-bit safe prime.
_P_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF"
)

P = int(_P_HEX, 16)
Q = (P - 1) // 2

# g = 2^2 mod p is a quadratic residue and therefore lies in the order-q subgroup.
G = 4

_H_DOMAIN = b"vouch-pacing-pedersen-h/v1"


def _derive_h() -> int:
    """Derive the second generator by hashing a domain string and squaring."""
    acc = b""
    material = b""
    counter = 0
    while len(material) < 256:
        acc = hashlib.sha512(_H_DOMAIN + counter.to_bytes(4, "big")).digest()
        material += acc
        counter += 1
    candidate = int.from_bytes(material[:256], "big") % P
    if candidate < 2:
        candidate = 2
    return pow(candidate, 2, P)


H = _derive_h()

# The largest per-record magnitude a commitment may carry, exclusive. It is the
# largest integer a JSON number carries exactly, and far below q, so a sum of
# capped records can never wrap around the group order.
MAX_MAGNITUDE = 2**53


def random_blinding() -> int:
    """A fresh blinding scalar in [1, q)."""
    return secrets.randbelow(Q - 1) + 1


def commit(magnitude: int, blinding: int) -> int:
    """
    Commit to one record's magnitude under a blinding scalar.

    The magnitude must be a non-negative int below :data:`MAX_MAGNITUDE`, so a
    value near the group order cannot be committed and later act as a negative
    number in an aggregate.
    """
    if not isinstance(magnitude, int) or isinstance(magnitude, bool):
        raise PacingError("magnitude must be an int")
    if magnitude < 0:
        raise PacingError("magnitude must be non-negative")
    if magnitude >= MAX_MAGNITUDE:
        raise PacingError("magnitude exceeds the per-record cap")
    return _commit(magnitude, blinding)


def _commit(magnitude: int, blinding: int) -> int:
    """The raw commitment, with the magnitude only bounded by the group order."""
    if not isinstance(magnitude, int) or isinstance(magnitude, bool):
        raise PacingError("magnitude must be an int")
    if not 0 <= magnitude < Q:
        raise PacingError("magnitude outside the group order")
    if not isinstance(blinding, int) or isinstance(blinding, bool) or not 0 < blinding < Q:
        raise PacingError("blinding must be an int in (0, q)")
    return (pow(G, magnitude, P) * pow(H, blinding, P)) % P


def aggregate(commitments: Iterable[int]) -> int:
    """Multiply commitments, yielding a commitment to the sum of their values."""
    product = 1
    for value in commitments:
        if not isinstance(value, int) or not 0 < value < P:
            raise PacingError("commitment out of range")
        product = (product * value) % P
    return product


def aggregate_blindings(blindings: Iterable[int]) -> int:
    """Sum blinding scalars modulo the group order, matching :func:`aggregate`."""
    total = 0
    for value in blindings:
        total = (total + strict_int(value)) % Q
    return total


def verify_opening(
    commitment: int, magnitude: int, blinding: int, *, record_count: int = 1
) -> bool:
    """
    Check that (magnitude, blinding) opens the commitment. Default-deny.

    ``record_count`` is how many record commitments were multiplied together to
    form ``commitment``. The opened magnitude may not exceed that many capped
    records, so an aggregate cannot be opened to a value no honest set of
    records could sum to.
    """
    if not isinstance(magnitude, int) or isinstance(magnitude, bool):
        return False
    if not isinstance(blinding, int) or isinstance(blinding, bool):
        return False
    if not isinstance(record_count, int) or record_count < 1:
        return False
    if not 0 <= magnitude <= record_count * (MAX_MAGNITUDE - 1):
        return False
    try:
        return _commit(magnitude, blinding) == strict_int(commitment)
    except (PacingError, TypeError, ValueError):
        return False


def encode(value: int) -> str:
    """Encode a group element or scalar as a multibase big-endian integer."""
    if not isinstance(value, int) or value < 0:
        raise PacingError("value must be a non-negative int")
    length = max(1, (value.bit_length() + 7) // 8)
    return mb64(value.to_bytes(length, "big"))


def decode(value: str) -> int:
    """
    Inverse of :func:`encode`. Only the form :func:`encode` writes is read: no
    padding, no leading zero byte and no stray low bits, so one number has one
    text, as in the Rust core.
    """
    number = int.from_bytes(unmb64(value), "big")
    if encode(number) != value:
        raise PacingError("a number must be written in its one shortest form")
    return number


def commit_encoded(magnitude: int, blinding: int) -> Tuple[str, str]:
    """Commit and return the (commitment, blinding) pair already encoded."""
    return encode(commit(magnitude, blinding)), encode(blinding)
