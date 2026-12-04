"""Check that an ML-DSA-44 private key belongs to a public key (FIPS 204).

A saved ML-DSA-44 key pair is two byte strings: a 1312-byte public key and a
2560-byte private key. This module answers one question about them, the same
way every time: is this exactly the private key that key generation makes for
this public key?

It recomputes what key generation would have made from the private key's own
parts and compares byte for byte:

1. The private key starts with rho, K and tr, then holds s1, s2 and t0.
2. Every s1 and s2 coefficient must be in range (a 3-bit field of at most 4).
3. t = A·s1 + s2, with A expanded from rho (FIPS 204 Algorithms 30, 32, 41, 42).
4. t splits into t1 and t0 (Power2Round, Algorithm 35).
5. rho and t1 must give the public key exactly, tr must be SHAKE256 of that
   public key, and the computed t0 must be the saved t0.

K is the private key's signing seed. Any K makes a working key, so it is not
checked. No signature is made, so the answer never changes between runs, and
the Rust core, Go and TypeScript readers follow these same steps.
"""

import hashlib
from typing import List, Optional

Q = 8380417
N = 256
K_ROWS = 4  # k
L_COLS = 4  # l
ETA = 2
D = 13

PUBLIC_KEY_BYTES = 32 + K_ROWS * 320
SECRET_KEY_BYTES = 32 + 32 + 64 + (L_COLS + K_ROWS) * 96 + K_ROWS * 416


def _bit_reverse_8(m: int) -> int:
    out = 0
    for _ in range(8):
        out = (out << 1) | (m & 1)
        m >>= 1
    return out


# zetas[m] = 1753^brv8(m) mod q, where 1753 is the 512th root of unity FIPS 204 uses.
_ZETAS = [pow(1753, _bit_reverse_8(m), Q) for m in range(N)]
_N_INVERSE = pow(N, Q - 2, Q)


def _ntt(w: List[int]) -> List[int]:
    w = list(w)
    m = 0
    length = 128
    while length >= 1:
        start = 0
        while start < N:
            m += 1
            z = _ZETAS[m]
            for j in range(start, start + length):
                t = (z * w[j + length]) % Q
                w[j + length] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
            start += 2 * length
        length //= 2
    return w


def _ntt_inverse(w: List[int]) -> List[int]:
    w = list(w)
    m = N
    length = 1
    while length < N:
        start = 0
        while start < N:
            m -= 1
            z = (-_ZETAS[m]) % Q
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % Q
                w[j + length] = (z * ((t - w[j + length]) % Q)) % Q
            start += 2 * length
        length *= 2
    return [(_N_INVERSE * x) % Q for x in w]


def _rej_ntt_poly(seed: bytes) -> List[int]:
    """RejNTTPoly: 256 coefficients below q, read 3 bytes at a time from SHAKE128."""
    out: List[int] = []
    size = 3 * 320
    while True:
        stream = hashlib.shake_128(seed).digest(size)
        out = []
        for i in range(0, size - 2, 3):
            z = stream[i] | (stream[i + 1] << 8) | ((stream[i + 2] & 0x7F) << 16)
            if z < Q:
                out.append(z)
                if len(out) == N:
                    return out
        size *= 2


def _unpack(data: bytes, bits: int, count: int) -> List[int]:
    value = int.from_bytes(data, "little")
    mask = (1 << bits) - 1
    return [(value >> (i * bits)) & mask for i in range(count)]


def _pack(values: List[int], bits: int) -> bytes:
    value = 0
    for i, v in enumerate(values):
        value |= v << (i * bits)
    return value.to_bytes(len(values) * bits // 8, "little")


def _public_and_t0(secret_key: bytes):
    """(public key, t0 encoding) recomputed from a secret key, or None for
    bytes key generation could not have produced."""
    rho = secret_key[0:32]
    offset = 128
    s_polys: List[List[int]] = []
    for _ in range(L_COLS + K_ROWS):
        fields = _unpack(secret_key[offset : offset + 96], 3, N)
        if any(f > 2 * ETA for f in fields):
            return None
        s_polys.append([(ETA - f) % Q for f in fields])
        offset += 96
    s1 = s_polys[:L_COLS]
    s2 = s_polys[L_COLS:]

    s1_hat = [_ntt(p) for p in s1]
    t1_bytes = b""
    t0_bytes = b""
    for r in range(K_ROWS):
        acc = [0] * N
        for s in range(L_COLS):
            a_hat = _rej_ntt_poly(rho + bytes([s, r]))
            b_hat = s1_hat[s]
            for i in range(N):
                acc[i] = (acc[i] + a_hat[i] * b_hat[i]) % Q
        t = _ntt_inverse(acc)
        t1: List[int] = []
        t0_fields: List[int] = []
        for i in range(N):
            value = (t[i] + s2[r][i]) % Q
            low = value % (1 << D)
            if low > 1 << (D - 1):
                low -= 1 << D
            t1.append((value - low) >> D)
            t0_fields.append((1 << (D - 1)) - low)
        t1_bytes += _pack(t1, 10)
        t0_bytes += _pack(t0_fields, 13)
    return rho + t1_bytes, t0_bytes


def mldsa44_keys_match(public_key: bytes, secret_key: bytes) -> bool:
    """Whether ``secret_key`` is the ML-DSA-44 private key of ``public_key``.

    Both are the raw FIPS 204 encodings. Returns False for any length, range
    or value that key generation could not have produced; never raises for
    bad bytes.
    """
    if not isinstance(public_key, (bytes, bytearray)) or not isinstance(
        secret_key, (bytes, bytearray)
    ):
        return False
    if len(public_key) != PUBLIC_KEY_BYTES or len(secret_key) != SECRET_KEY_BYTES:
        return False
    public_key = bytes(public_key)
    secret_key = bytes(secret_key)
    derived = _public_and_t0(secret_key)
    if derived is None:
        return False
    computed_public, t0_bytes = derived
    if computed_public != public_key:
        return False
    if hashlib.shake_256(public_key).digest(64) != secret_key[64:128]:
        return False
    return t0_bytes == secret_key[128 + 96 * (L_COLS + K_ROWS) :]


def mldsa44_public_from_secret(secret_key: bytes) -> Optional[bytes]:
    """The ML-DSA-44 public key that belongs to ``secret_key``, recomputed the
    same way :func:`mldsa44_keys_match` checks it, or None when the bytes are
    not a secret key generation could have produced."""
    if not isinstance(secret_key, (bytes, bytearray)) or len(secret_key) != SECRET_KEY_BYTES:
        return None
    derived = _public_and_t0(bytes(secret_key))
    if derived is None:
        return None
    public_key = derived[0]
    return public_key if mldsa44_keys_match(public_key, bytes(secret_key)) else None


__all__ = [
    "mldsa44_keys_match",
    "mldsa44_public_from_secret",
    "PUBLIC_KEY_BYTES",
    "SECRET_KEY_BYTES",
]
