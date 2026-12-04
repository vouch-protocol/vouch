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
checked. No signature is made, so the answer never changes between runs. The
steps run in the Rust core (``proof_rules``), the one copy every SDK uses.
"""

from typing import Optional

K_ROWS = 4  # k
L_COLS = 4  # l

PUBLIC_KEY_BYTES = 32 + K_ROWS * 320
SECRET_KEY_BYTES = 32 + 32 + 64 + (L_COLS + K_ROWS) * 96 + K_ROWS * 416


def mldsa44_keys_match(public_key: bytes, secret_key: bytes) -> bool:
    """Whether ``secret_key`` is the ML-DSA-44 private key of ``public_key``.

    Both are the raw FIPS 204 encodings. Returns False for any length, range
    or value that key generation could not have produced; never raises for
    bad bytes.
    """
    from vouch.crypto._proofcore import b64, proof_rules

    if not isinstance(public_key, (bytes, bytearray)) or not isinstance(
        secret_key, (bytes, bytearray)
    ):
        return False
    if len(public_key) != PUBLIC_KEY_BYTES or len(secret_key) != SECRET_KEY_BYTES:
        return False
    answer = proof_rules("mldsa44KeysMatch", publicKey=b64(public_key), secretKey=b64(secret_key))
    return bool(answer["match"])


def mldsa44_public_from_secret(secret_key: bytes) -> Optional[bytes]:
    """The ML-DSA-44 public key that belongs to ``secret_key``, recomputed the
    same way :func:`mldsa44_keys_match` checks it, or None when the bytes are
    not a secret key generation could have produced."""
    from vouch.crypto._proofcore import b64, proof_rules, unb64

    if not isinstance(secret_key, (bytes, bytearray)) or len(secret_key) != SECRET_KEY_BYTES:
        return None
    answer = proof_rules("mldsa44PublicFromSecret", secretKey=b64(secret_key))
    return None if answer["publicKey"] is None else unb64(answer["publicKey"])


__all__ = [
    "mldsa44_keys_match",
    "mldsa44_public_from_secret",
    "PUBLIC_KEY_BYTES",
    "SECRET_KEY_BYTES",
]
