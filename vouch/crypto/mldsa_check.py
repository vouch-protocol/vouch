"""Check that an ML-DSA private key belongs to a public key (FIPS 204).

A saved ML-DSA key pair is two byte strings: a public key and a private key,
of one level (ML-DSA-44: 1312 and 2560 bytes, ML-DSA-65: 1952 and 4032,
ML-DSA-87: 2592 and 4896). This module answers one question about them, the
same way every time: is this exactly the private key that key generation
makes for this public key?

It recomputes what key generation would have made from the private key's own
parts and compares byte for byte:

1. The private key starts with rho, K and tr, then holds s1, s2 and t0.
2. Every s1 and s2 coefficient must be in range for the level.
3. t = A·s1 + s2, with A expanded from rho (FIPS 204 Algorithms 30, 32, 41, 42).
4. t splits into t1 and t0 (Power2Round, Algorithm 35).
5. rho and t1 must give the public key exactly, tr must be SHAKE256 of that
   public key, and the computed t0 must be the saved t0.

K is the private key's signing seed. Any K makes a working key, so it is not
checked. No signature is made, so the answer never changes between runs. The
steps run in the Rust core (``proof_rules``), the one copy every SDK uses.
"""

from typing import Optional

# The (public, secret) key sizes of each level: ML-DSA-44, -65 and -87.
KEY_SIZES = ((1312, 2560), (1952, 4032), (2592, 4896))
PUBLIC_KEY_SIZES = tuple(public for public, _ in KEY_SIZES)
SECRET_KEY_SIZES = tuple(secret for _, secret in KEY_SIZES)


def mldsa_keys_match(public_key: bytes, secret_key: bytes) -> bool:
    """Whether ``secret_key`` is the ML-DSA private key of ``public_key``,
    at any of the three levels (both of one level).

    Both are the raw FIPS 204 encodings. Returns False for any length, range
    or value that key generation could not have produced; never raises for
    bad bytes.
    """
    from vouch.crypto._proofcore import b64, proof_rules

    if not isinstance(public_key, (bytes, bytearray)) or not isinstance(
        secret_key, (bytes, bytearray)
    ):
        return False
    if (len(public_key), len(secret_key)) not in KEY_SIZES:
        return False
    answer = proof_rules("mldsaKeysMatch", publicKey=b64(public_key), secretKey=b64(secret_key))
    return bool(answer["match"])


def mldsa_public_from_secret(secret_key: bytes) -> Optional[bytes]:
    """The ML-DSA public key that belongs to ``secret_key``, recomputed the
    same way :func:`mldsa_keys_match` checks it, or None when the bytes are
    not a secret key generation could have produced."""
    from vouch.crypto._proofcore import b64, proof_rules, unb64

    if not isinstance(secret_key, (bytes, bytearray)) or len(secret_key) not in SECRET_KEY_SIZES:
        return None
    answer = proof_rules("mldsaPublicFromSecret", secretKey=b64(secret_key))
    return None if answer["publicKey"] is None else unb64(answer["publicKey"])


__all__ = [
    "mldsa_keys_match",
    "mldsa_public_from_secret",
    "KEY_SIZES",
    "PUBLIC_KEY_SIZES",
    "SECRET_KEY_SIZES",
]
