"""
Multikey encoding for verification methods.

Per the Controlled Identifiers specification, public keys in DID Documents
are encoded as a `Multikey` with the format:

  publicKeyMultibase = base58btc( multicodec_prefix || raw_public_key_bytes )

The leading `z` character of the multibase output indicates base58btc.

Supported algorithms (Vouch Protocol Specification §13.5), with the codes of
the multicodec table:
  Ed25519            ed25519-pub           0xed     (32-byte key)
  ML-DSA-44          mldsa-44-pub          0x1210   (1312-byte key)
  SLH-DSA-SHA2-128s  slhdsa-sha2-128s-pub  0x1220   (32-byte key)

Each code is written as an unsigned varint in front of the key bytes.

An SLH-DSA-SHA2-128s key is written the way the W3C Quantum-Resistant
Cryptosuites draft writes it: base64url without padding, with a leading `u`.
Each algorithm has one spelling: an Ed25519 or ML-DSA-44 key under `u`, or an
SLH-DSA key under `z`, is refused.

Decoding is strict, the same way as the Rust core: only public-key codecs
decode as keys, each key must have exactly its algorithm's length, and a
base58 value longer than MAX_BASE58_LEN characters is refused before any
decoding work is done.

This module provides encode/decode helpers and is dependency-free.
"""

from __future__ import annotations

import base64
from typing import Tuple


def _varint(code: int) -> bytes:
    """The unsigned varint (LEB128) form of a multicodec code."""
    out = bytearray()
    while True:
        byte = code & 0x7F
        code >>= 7
        if code:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


# Multicodec codes, from the multicodec table.
ED25519_PUB_CODE = 0xED  # ed25519-pub
ED25519_PRIV_CODE = 0x1300  # ed25519-priv
MLDSA44_PUB_CODE = 0x1210  # mldsa-44-pub
MLDSA44_PRIV_CODE = 0x1317  # mldsa-44-priv
SLHDSA128_PUB_CODE = 0x1220  # slhdsa-sha2-128s-pub
SLHDSA128_PRIV_CODE = 0x131D  # slhdsa-sha2-128s-priv

# Multicodec prefixes: each code as a varint (two bytes for these codes).
ED25519_PUB_PREFIX = _varint(ED25519_PUB_CODE)
ED25519_PRIV_PREFIX = _varint(ED25519_PRIV_CODE)
MLDSA44_PUB_PREFIX = _varint(MLDSA44_PUB_CODE)
MLDSA44_PRIV_PREFIX = _varint(MLDSA44_PRIV_CODE)
SLHDSA128_PUB_PREFIX = _varint(SLHDSA128_PUB_CODE)
SLHDSA128_PRIV_PREFIX = _varint(SLHDSA128_PRIV_CODE)

# The algorithm name of an SLH-DSA-SHA2-128s key, as `decode` reports it.
SLHDSA128 = "SLH-DSA-SHA2-128s"

# Reverse lookup
_PREFIX_TO_ALG = {
    ED25519_PUB_PREFIX: ("Ed25519", "public"),
    ED25519_PRIV_PREFIX: ("Ed25519", "private"),
    MLDSA44_PUB_PREFIX: ("ML-DSA-44", "public"),
    MLDSA44_PRIV_PREFIX: ("ML-DSA-44", "private"),
    SLHDSA128_PUB_PREFIX: (SLHDSA128, "public"),
    SLHDSA128_PRIV_PREFIX: (SLHDSA128, "private"),
}

# The exact public key length for each algorithm.
PUBLIC_KEY_LENGTHS = {"Ed25519": 32, "ML-DSA-44": 1312, SLHDSA128: 32}

# The longest base58 text decoded anywhere (the Rust core's MAX_BASE58_LEN).
# Decoding base58 costs time that grows with the square of its length, so a
# longer value is refused before it is decoded.
MAX_BASE58_LEN = 8192


def _encode(algorithm: str, raw_key: bytes) -> str:
    from vouch.crypto._proofcore import b64, proof_rules

    return proof_rules("multikeyEncode", algorithm=algorithm, publicKey=b64(raw_key))["multikey"]


def encode_ed25519_public(raw_key: bytes) -> str:
    """Encode a 32-byte Ed25519 public key as a Multikey string (z-prefixed base58btc)."""
    return _encode("Ed25519", raw_key)


def encode_mldsa44_public(raw_key: bytes) -> str:
    """Encode an ML-DSA-44 public key (1312 bytes) as a Multikey string.

    Used in the hybrid post-quantum profile (Specification §13.2). The
    DID Document publishes this alongside an Ed25519 Multikey under a
    parallel `verificationMethod` slot.
    """
    return _encode("ML-DSA-44", raw_key)


def encode_slhdsa128_public(raw_key: bytes) -> str:
    """Encode an SLH-DSA-SHA2-128s public key (32 bytes) as a Multikey string:
    "u" plus base64url without padding, as the W3C Quantum-Resistant
    Cryptosuites draft writes it."""
    return _encode(SLHDSA128, raw_key)


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode(multikey: str) -> Tuple[str, bytes]:
    """
    Decode a public-key Multikey string. Returns (algorithm_name, raw_key_bytes).

    Only public-key multicodecs decode: a private-key codec is refused, so a
    secret can never be read as a verification key. The key must have exactly
    its algorithm's length (Ed25519 32 bytes, ML-DSA-44 1312 bytes,
    SLH-DSA-SHA2-128s 32 bytes), and an Ed25519 key must pass the strict checks
    of :mod:`vouch.crypto.ed25519_check`. An SLH-DSA-SHA2-128s key is base64url
    ("u"); the other two are base58btc ("z"). The Rust core decides.

    Raises ValueError if the format is unrecognized or the key is malformed.
    """
    from vouch.crypto._proofcore import proof_rules, unb64

    if not isinstance(multikey, str):
        raise ValueError(
            "Multikey must use base58btc encoding (z-prefix), or base64url (u-prefix) for SLH-DSA"
        )
    out = proof_rules("multikeyDecode", multikey=multikey)
    return out["algorithm"], unb64(out["publicKey"])


def algorithm_of(multikey: str) -> str:
    """Return the algorithm name encoded in `multikey` without exposing key bytes."""
    alg, _ = decode(multikey)
    return alg


# ---- base58btc (the Rust core reads and writes it) ----


def _b58encode(data: bytes) -> str:
    """base58btc text of ``data`` (the Rust core writes it)."""
    from vouch.crypto._proofcore import b64, proof_rules

    if not data:
        return ""
    return str(proof_rules("base58Encode", bytes=b64(data))["text"])


def b58decode_exact(s: str, size: int) -> bytes:
    """Decode base58btc text that must hold exactly ``size`` bytes.

    Raises ValueError for anything else, including text longer than
    MAX_BASE58_LEN.
    """
    decoded = _b58decode(s)
    if len(decoded) != size:
        raise ValueError(f"base58 value decodes to {len(decoded)} bytes, expected {size}")
    return decoded


def _b58decode(s: str) -> bytes:
    """The bytes of base58btc text (the Rust core reads it, refusing text
    longer than MAX_BASE58_LEN or with a character outside the alphabet)."""
    from vouch.crypto._proofcore import proof_rules, unb64

    if not isinstance(s, str):
        raise ValueError("base58 value must be text")
    return unb64(proof_rules("base58Decode", text=s)["bytes"])
