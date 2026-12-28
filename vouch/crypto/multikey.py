"""
Multikey encoding for verification methods.

Per the Controlled Identifiers specification, public keys in DID Documents
are encoded as a `Multikey` with the format:

  publicKeyMultibase = multibase( multicodec_prefix || raw_public_key_bytes )

Supported algorithms (Vouch Protocol Specification §13.5), with the codes of
the multicodec table:
  Ed25519            ed25519-pub           0xed     (32-byte key)
  ML-DSA-44          mldsa-44-pub          0x1210   (1312-byte key)
  ML-DSA-65          mldsa-65-pub          0x1211   (1952-byte key)
  ML-DSA-87          mldsa-87-pub          0x1212   (2592-byte key)
  SLH-DSA-SHA2-128s  slhdsa-sha2-128s-pub  0x1220   (32-byte key)

Each code is written as an unsigned varint in front of the key bytes.

An Ed25519 key is written in base58btc, with a leading `z`. A post-quantum
key (ML-DSA at any level, SLH-DSA-SHA2-128s) is written the way the W3C
Quantum-Resistant Cryptosuites draft writes it: base64url without padding,
with a leading `u`. Each algorithm has one spelling: an Ed25519 key under
`u` is refused, and an ML-DSA or SLH-DSA key under `z` is refused with
REASON_PQ_KEY_NOT_BASE64URL.

Decoding is strict, the same way as the Rust core: only public-key codecs
decode as keys, each key must have exactly its algorithm's length, and a
base58 value longer than MAX_BASE58_LEN characters is refused before any
decoding work is done.

This module provides encode/decode helpers and is dependency-free.
"""

from __future__ import annotations

import base64
from typing import Optional, Tuple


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
MLDSA65_PUB_CODE = 0x1211  # mldsa-65-pub
MLDSA65_PRIV_CODE = 0x1318  # mldsa-65-priv
MLDSA87_PUB_CODE = 0x1212  # mldsa-87-pub
MLDSA87_PRIV_CODE = 0x1319  # mldsa-87-priv
SLHDSA128_PUB_CODE = 0x1220  # slhdsa-sha2-128s-pub
SLHDSA128_PRIV_CODE = 0x131D  # slhdsa-sha2-128s-priv

# Multicodec prefixes: each code as a varint (two bytes for these codes).
ED25519_PUB_PREFIX = _varint(ED25519_PUB_CODE)
ED25519_PRIV_PREFIX = _varint(ED25519_PRIV_CODE)
MLDSA44_PUB_PREFIX = _varint(MLDSA44_PUB_CODE)
MLDSA44_PRIV_PREFIX = _varint(MLDSA44_PRIV_CODE)
MLDSA65_PUB_PREFIX = _varint(MLDSA65_PUB_CODE)
MLDSA65_PRIV_PREFIX = _varint(MLDSA65_PRIV_CODE)
MLDSA87_PUB_PREFIX = _varint(MLDSA87_PUB_CODE)
MLDSA87_PRIV_PREFIX = _varint(MLDSA87_PRIV_CODE)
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
    MLDSA65_PUB_PREFIX: ("ML-DSA-65", "public"),
    MLDSA65_PRIV_PREFIX: ("ML-DSA-65", "private"),
    MLDSA87_PUB_PREFIX: ("ML-DSA-87", "public"),
    MLDSA87_PRIV_PREFIX: ("ML-DSA-87", "private"),
    SLHDSA128_PUB_PREFIX: (SLHDSA128, "public"),
    SLHDSA128_PRIV_PREFIX: (SLHDSA128, "private"),
}

# The exact public key length for each algorithm.
PUBLIC_KEY_LENGTHS = {
    "Ed25519": 32,
    "ML-DSA-44": 1312,
    "ML-DSA-65": 1952,
    "ML-DSA-87": 2592,
    SLHDSA128: 32,
}

# The ML-DSA algorithm names, one per level.
MLDSA_ALGORITHMS = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")

# Why an ML-DSA or SLH-DSA key written in base58btc ("z") is refused (the
# Rust core's multikey::REASON_PQ_KEY_NOT_BASE64URL).
REASON_PQ_KEY_NOT_BASE64URL = (
    "ML-DSA and SLH-DSA keys are now written in base64url (u), as in the W3C draft"
)


def mldsa_algorithm_of_length(length: int) -> Optional[str]:
    """The ML-DSA algorithm whose public key is ``length`` bytes, or None."""
    for name in MLDSA_ALGORITHMS:
        if PUBLIC_KEY_LENGTHS[name] == length:
            return name
    return None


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


def encode_mldsa_public(raw_key: bytes) -> str:
    """Encode an ML-DSA public key as a Multikey string: "u" plus base64url
    without padding, as the W3C Quantum-Resistant Cryptosuites draft writes
    it. The level comes from the key's length (1312 bytes for ML-DSA-44,
    1952 for ML-DSA-65, 2592 for ML-DSA-87).

    The DID Document publishes this alongside an Ed25519 Multikey, in the
    `#key-2` slot.

    Raises:
      ValueError: the key is not of an ML-DSA length.
    """
    algorithm = (
        mldsa_algorithm_of_length(len(raw_key)) if isinstance(raw_key, (bytes, bytearray)) else None
    )
    if algorithm is None:
        raise ValueError(
            "the ML-DSA public key given is not an ML-DSA-44, ML-DSA-65 or ML-DSA-87 key"
        )
    return _encode(algorithm, bytes(raw_key))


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
    its algorithm's length (Ed25519 32 bytes, ML-DSA-44 1312, ML-DSA-65 1952,
    ML-DSA-87 2592, SLH-DSA-SHA2-128s 32), and an Ed25519 key must pass the
    strict checks of :mod:`vouch.crypto.ed25519_check`. An Ed25519 key is
    base58btc ("z"); a post-quantum key is base64url ("u"). The Rust core
    decides.

    Raises ValueError if the format is unrecognized or the key is malformed.
    """
    from vouch.crypto._proofcore import proof_rules, unb64

    if not isinstance(multikey, str):
        raise ValueError(
            "Multikey must use base58btc encoding (z-prefix) for Ed25519, or base64url "
            "(u-prefix) for a post-quantum key"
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
