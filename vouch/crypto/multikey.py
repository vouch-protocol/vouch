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
import re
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

# An SLH-DSA-SHA2-128s Multikey after its "u": 34 bytes (the 2-byte prefix and
# the 32-byte key) in base64url without padding.
_SLHDSA128_BODY = re.compile(r"[A-Za-z0-9_-]{46}", re.ASCII)

# The longest base58 text decoded anywhere (the Rust core's MAX_BASE58_LEN).
# Decoding base58 costs time that grows with the square of its length, so a
# longer value is refused before it is decoded.
MAX_BASE58_LEN = 8192

# base58btc alphabet (Bitcoin's standard alphabet)
_B58_ALPHABET = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {c: i for i, c in enumerate(_B58_ALPHABET)}


def encode_ed25519_public(raw_key: bytes) -> str:
    """Encode a 32-byte Ed25519 public key as a Multikey string (z-prefixed base58btc)."""
    if len(raw_key) != 32:
        raise ValueError(f"Ed25519 public key must be 32 bytes, got {len(raw_key)}")
    return "z" + _b58encode(ED25519_PUB_PREFIX + raw_key)


def encode_mldsa44_public(raw_key: bytes) -> str:
    """Encode an ML-DSA-44 public key (1312 bytes) as a Multikey string.

    Used in the hybrid post-quantum profile (Specification §13.2). The
    DID Document publishes this alongside an Ed25519 Multikey under a
    parallel `verificationMethod` slot.
    """
    if len(raw_key) != 1312:
        raise ValueError(f"ML-DSA-44 public key must be 1312 bytes, got {len(raw_key)}")
    return "z" + _b58encode(MLDSA44_PUB_PREFIX + raw_key)


def encode_slhdsa128_public(raw_key: bytes) -> str:
    """Encode an SLH-DSA-SHA2-128s public key (32 bytes) as a Multikey string:
    "u" plus base64url without padding, as the W3C Quantum-Resistant
    Cryptosuites draft writes it."""
    if len(raw_key) != 32:
        raise ValueError(f"SLH-DSA-SHA2-128s public key must be 32 bytes, got {len(raw_key)}")
    return "u" + _b64u_encode(SLHDSA128_PUB_PREFIX + raw_key)


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _decode_slhdsa128(body: str) -> Tuple[str, bytes]:
    """The key in a u-prefixed (base64url) Multikey body. Only an
    SLH-DSA-SHA2-128s public key has this spelling."""
    if not _SLHDSA128_BODY.fullmatch(body):
        raise ValueError("a base64url Multikey must be an SLH-DSA-SHA2-128s public key")
    decoded = base64.urlsafe_b64decode(body + "==")
    if _b64u_encode(decoded) != body:
        raise ValueError("Multikey is not canonical base64url")
    prefix = decoded[:2]
    if prefix == SLHDSA128_PRIV_PREFIX:
        raise ValueError(f"multicodec {prefix.hex()} is a private key, not a public key")
    if prefix != SLHDSA128_PUB_PREFIX:
        raise ValueError("a base64url Multikey must be an SLH-DSA-SHA2-128s public key")
    return SLHDSA128, decoded[2:]


def decode(multikey: str) -> Tuple[str, bytes]:
    """
    Decode a public-key Multikey string. Returns (algorithm_name, raw_key_bytes).

    Only public-key multicodecs decode: a private-key codec is refused, so a
    secret can never be read as a verification key. The key must have exactly
    its algorithm's length (Ed25519 32 bytes, ML-DSA-44 1312 bytes,
    SLH-DSA-SHA2-128s 32 bytes), and an Ed25519 key must pass the strict checks
    of :mod:`vouch.crypto.ed25519_check`. An SLH-DSA-SHA2-128s key is base64url
    ("u"); the other two are base58btc ("z").

    Raises ValueError if the format is unrecognized or the key is malformed.
    """
    if isinstance(multikey, str) and multikey.startswith("u"):
        return _decode_slhdsa128(multikey[1:])
    if not isinstance(multikey, str) or not multikey.startswith("z"):
        raise ValueError(
            "Multikey must use base58btc encoding (z-prefix), or base64url (u-prefix) for SLH-DSA"
        )
    decoded = _b58decode(multikey[1:])
    if len(decoded) < 2:
        raise ValueError("Multikey too short")
    prefix = decoded[:2]
    if prefix not in _PREFIX_TO_ALG:
        raise ValueError(f"Unknown multicodec prefix: {prefix.hex()}")
    alg, kind = _PREFIX_TO_ALG[prefix]
    if kind != "public":
        raise ValueError(f"multicodec {prefix.hex()} is a private key, not a public key")
    if alg == SLHDSA128:
        raise ValueError("an SLH-DSA-SHA2-128s Multikey is base64url (u-prefix)")
    raw = decoded[2:]
    if len(raw) != PUBLIC_KEY_LENGTHS[alg]:
        raise ValueError(
            f"{alg} public key must be {PUBLIC_KEY_LENGTHS[alg]} bytes, got {len(raw)}"
        )
    if alg == "Ed25519":
        # A non-canonical, off-curve or small-order key is refused here, as
        # the Rust core refuses it when decoding (vouch.crypto.ed25519_check).
        from vouch.crypto.ed25519_check import check_public_key

        check_public_key(raw)
    return alg, raw


def algorithm_of(multikey: str) -> str:
    """Return the algorithm name encoded in `multikey` without exposing key bytes."""
    alg, _ = decode(multikey)
    return alg


# ---- base58btc primitive (vendored to avoid a dependency) ----


def _b58encode(data: bytes) -> str:
    if not data:
        return ""
    n_zero = 0
    for byte in data:
        if byte == 0:
            n_zero += 1
        else:
            break
    num = int.from_bytes(data, "big")
    encoded = bytearray()
    while num > 0:
        num, rem = divmod(num, 58)
        encoded.append(_B58_ALPHABET[rem])
    encoded.extend(b"1" * n_zero)
    encoded.reverse()
    return encoded.decode("ascii")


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
    if not isinstance(s, str):
        raise ValueError("base58 value must be text")
    if len(s) > MAX_BASE58_LEN:
        raise ValueError(f"base58 value is longer than {MAX_BASE58_LEN} characters")
    if not s:
        return b""
    n_zero = 0
    for ch in s:
        if ch == "1":
            n_zero += 1
        else:
            break
    num = 0
    for ch in s:
        idx = _B58_INDEX.get(ord(ch))
        if idx is None:
            raise ValueError(f"Invalid base58 character: {ch!r}")
        num = num * 58 + idx
    body = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    return b"\x00" * n_zero + body
