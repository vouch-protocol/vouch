"""
Root-identity recovery by Shamir secret sharing (the OSS recovery path).

A root identity is the durable anchor that issues per-device grants (see
:mod:`vouch.fleet`). If every device is lost, the root must still be
recoverable. This module splits the root's keys into ``n`` shares so that any
``t`` of them reconstruct them, and none fewer reveal anything. Hand the
shares to guardians, a safe-deposit box, or separate locations; gather ``t`` only
during a deliberate recovery.

This is the recovery / escrow primitive. It is distinct from threshold signing
(FROST), where the key is never reassembled: here the seed IS reconstructed at
recovery time, so do it on a trusted device and re-seal afterwards. Use it for
cold recovery of a root, not for hot signing.

  shares = split_identity(keypair, threshold=2, shares=3)   # give one each to 3 guardians
  recovered = recover_identity(shares[:2])                   # any 2 rebuild the identity

The shares carry the whole identity: its DID, its Ed25519 key and any further
keys it has saved, such as the ML-DSA-44 key in "#key-2". A check value inside
the shares tells a wrong, damaged or missing share apart from a good recovery.

The arithmetic is textbook Shamir over GF(2^8) (the AES field). The byte-level
``split_secret`` and ``combine_shares`` carry no check value of their own.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from typing import Any, List, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vouch.jcs import canonicalize
from vouch.keys import (
    MLDSA44,
    MLDSA44_KEY_ID,
    IdentityError,
    KeyPair,
    StoredKey,
    _check_stored_key,
)

# ---------------------------------------------------------------------------
# GF(2^8) arithmetic (AES field, reducing polynomial 0x11b)
# ---------------------------------------------------------------------------

_EXP = [0] * 512
_LOG = [0] * 256


def _init_tables() -> None:
    # 3 (not 2) is a primitive element of GF(2^8) under 0x11b, so powers of 3
    # cycle through all 255 non-zero elements. Multiply by 3 = (x*2) XOR x.
    x = 1
    for i in range(255):
        _EXP[i] = x
        _LOG[x] = i
        x2 = x << 1
        if x2 & 0x100:
            x2 ^= 0x11B
        x = x2 ^ x
    for i in range(255, 512):
        _EXP[i] = _EXP[i - 255]


_init_tables()


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _gf_inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError("no inverse for 0 in GF(2^8)")
    return _EXP[255 - _LOG[a]]


def _eval_poly(coeffs: List[int], x: int) -> int:
    """Evaluate a polynomial (coeffs low-order first) at x in GF(2^8)."""
    result = 0
    for coeff in reversed(coeffs):
        result = _gf_mul(result, x) ^ coeff
    return result


def _interpolate_at_zero(points: List[tuple]) -> int:
    """Lagrange-interpolate the points and return the value at x = 0."""
    result = 0
    for i, (xi, yi) in enumerate(points):
        num = 1
        den = 1
        for j, (xj, _yj) in enumerate(points):
            if i == j:
                continue
            num = _gf_mul(num, xj)  # (0 - xj) == xj in GF(2^8)
            den = _gf_mul(den, xi ^ xj)  # (xi - xj) == xi ^ xj
        result ^= _gf_mul(yi, _gf_mul(num, _gf_inv(den)))
    return result


# ---------------------------------------------------------------------------
# Byte-level split / combine
# ---------------------------------------------------------------------------


def split_secret(secret: bytes, *, threshold: int, shares: int) -> List[bytes]:
    """Split `secret` into `shares` pieces; any `threshold` reconstruct it.

    Each returned share is ``bytes([index]) + share_body`` where index is in
    1..shares. Fewer than `threshold` shares reveal nothing about the secret.
    """
    if not isinstance(secret, (bytes, bytearray)) or len(secret) == 0:
        raise ValueError("secret must be non-empty bytes")
    if not (2 <= threshold <= shares <= 255):
        raise ValueError("require 2 <= threshold <= shares <= 255")

    out = [bytearray([x]) for x in range(1, shares + 1)]
    for byte in secret:
        coeffs = [byte] + [secrets.randbelow(256) for _ in range(threshold - 1)]
        for i, x in enumerate(range(1, shares + 1)):
            out[i].append(_eval_poly(coeffs, x))
    return [bytes(s) for s in out]


def combine_shares(shares: List[bytes]) -> bytes:
    """Reconstruct a secret from `threshold` (or more) shares.

    Shares are the byte strings returned by :func:`split_secret`. Supplying
    fewer than the original threshold returns a wrong value, not an error.
    """
    if not shares or len(shares) < 2:
        raise ValueError("need at least 2 shares")
    bodies = []
    xs = []
    for s in shares:
        if len(s) < 2:
            raise ValueError("malformed share")
        xs.append(s[0])
        bodies.append(s[1:])
    if len(set(xs)) != len(xs):
        raise ValueError("shares must have distinct indices")
    length = len(bodies[0])
    if any(len(b) != length for b in bodies):
        raise ValueError("shares have inconsistent length")

    secret = bytearray()
    for j in range(length):
        points = [(xs[k], bodies[k][j]) for k in range(len(shares))]
        secret.append(_interpolate_at_zero(points))
    return bytes(secret)


# ---------------------------------------------------------------------------
# Vouch identity recovery
# ---------------------------------------------------------------------------
#
# A recovery share is the text "vouch-recovery-2:" followed by the standard
# base64 of:
#
#   set_id (8 bytes) | threshold (1 byte) | index (1 byte) | share body
#
# All shares of one split carry the same random set_id, so shares from
# different splits are told apart before anything is combined. The share
# bodies are the Shamir split of the backup:
#
#   SHA-256(J) | J
#
# where J is the UTF-8 JSON object
#
#   {"v": 2, "did": <DID, left out when unknown>, "seed": <base64 Ed25519 seed>,
#    "keys": [{"id": "#key-2", "alg": "ML-DSA-44", "public_key": <Multikey>,
#              "private_key": <base64>}]}
#
# so one set of shares brings back every key of the identity, and the check
# value tells a wrong, damaged or missing share apart from a good recovery.
# Shares made before this format (plain base64 of index | 32-byte seed) still
# recover the Ed25519 key.

SHARE_PREFIX = "vouch-recovery-2:"
_SET_ID_BYTES = 8
_HEADER_BYTES = _SET_ID_BYTES + 2
_BACKUP_VERSION = 2


def _seed_from_private_jwk(private_key_jwk: str) -> bytes:
    from jwcrypto.common import base64url_decode

    data = json.loads(private_key_jwk)
    if data.get("kty") != "OKP" or data.get("crv") != "Ed25519" or not data.get("d"):
        raise ValueError("expected an Ed25519 private JWK with a 'd' seed")
    return base64url_decode(data["d"])


def _backup_bytes(seed: bytes, did: Optional[str], keys: List[StoredKey]) -> bytes:
    backup: dict = {
        "v": _BACKUP_VERSION,
        "seed": base64.b64encode(seed).decode("ascii"),
        "keys": [
            {
                "id": key.id,
                "alg": key.alg,
                "public_key": key.public_key,
                "private_key": base64.b64encode(key.private_key).decode("ascii"),
            }
            for key in keys
        ],
    }
    if did:
        backup["did"] = did
    body = canonicalize(backup)
    return hashlib.sha256(body).digest() + body


def split_identity(
    keypair: Any,
    *,
    threshold: int,
    shares: int,
) -> List[str]:
    """Split an identity into recovery shares, any `threshold` of which bring it back.

    Accepts a :class:`~vouch.keys.KeyPair`, an Agent (anything exposing
    ``private_key_jwk``), or a private JWK string. A KeyPair's DID and its
    further keys, such as the ML-DSA-44 key in "#key-2", go into the shares
    too, so a recovered identity keeps the post-quantum key its DID document
    publishes. Distribute the shares to separate guardians or locations.

    Returns `shares` strings, each starting with "vouch-recovery-2:".
    """
    if isinstance(keypair, str):
        private_jwk, did, keys = keypair, None, []
    else:
        private_jwk = getattr(keypair, "private_key_jwk", None)
        if private_jwk is None:
            raise TypeError("split_identity needs a KeyPair, Agent, or private JWK string")
        did = getattr(keypair, "did", None)
        keys = list(getattr(keypair, "additional_keys", None) or [])
    seed = _seed_from_private_jwk(private_jwk)
    if len(seed) != 32:
        raise ValueError("expected a 32-byte Ed25519 seed")
    for key in keys:
        _check_stored_key(key)
    set_id = secrets.token_bytes(_SET_ID_BYTES)
    pieces = split_secret(_backup_bytes(seed, did, keys), threshold=threshold, shares=shares)
    return [
        SHARE_PREFIX + base64.b64encode(set_id + bytes([threshold]) + piece).decode("ascii")
        for piece in pieces
    ]


def _keypair_from_seed(seed: bytes, did: Optional[str], keys: List[StoredKey]) -> KeyPair:
    from jwcrypto import jwk as jwk_mod

    # Rebuild the JWK through jwcrypto (as generate_identity does) so the
    # recovered key's serialization matches a freshly minted one byte for byte.
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    key = jwk_mod.JWK.from_pyca(priv)
    return KeyPair(
        private_key_jwk=key.export_private(),
        public_key_jwk=key.export_public(),
        did=did,
        additional_keys=keys,
    )


def _decode_share(share: str) -> tuple:
    """(set_id, threshold, index | body) of a "vouch-recovery-2:" share."""
    try:
        raw = base64.b64decode(share[len(SHARE_PREFIX) :].strip(), validate=True)
    except (ValueError, TypeError):
        raise ValueError("a recovery share is damaged: it is not base64") from None
    if len(raw) < _HEADER_BYTES + 2:
        raise ValueError("a recovery share is damaged: it is too short")
    return raw[:_SET_ID_BYTES], raw[_SET_ID_BYTES], raw[_SET_ID_BYTES + 1 :]


def _recover_backup(shares: List[str]) -> tuple:
    decoded = [_decode_share(s) for s in shares]
    set_ids = {d[0] for d in decoded}
    thresholds = {d[1] for d in decoded}
    if len(set_ids) != 1 or len(thresholds) != 1:
        raise ValueError("these shares come from different backups; use shares from one backup")
    threshold = thresholds.pop()
    if len({d[2][0] for d in decoded}) != len(decoded):
        raise ValueError("the same share was given twice")
    if len(decoded) < threshold:
        raise ValueError(
            f"this backup needs {threshold} shares to recover, and {len(decoded)} were given"
        )
    data = combine_shares([d[2] for d in decoded])
    digest, body = data[:32], data[32:]
    if len(data) < 33 or not hmac.compare_digest(digest, hashlib.sha256(body).digest()):
        raise ValueError("the shares do not recover a backup: one of them is damaged or altered")
    try:
        backup = json.loads(body.decode("utf-8"))
        if (
            not isinstance(backup, dict)
            or type(backup.get("v")) is not int
            or backup["v"] != _BACKUP_VERSION
        ):
            raise ValueError("unknown backup version")
        seed = base64.b64decode(backup["seed"], validate=True)
        did = backup.get("did")
        if did is not None and not isinstance(did, str):
            raise ValueError("bad DID")
        rows = backup["keys"]
        if not isinstance(rows, list):
            raise ValueError("bad key list")
        keys = [
            StoredKey(
                id=row["id"],
                alg=row["alg"],
                public_key=row["public_key"],
                private_key=base64.b64decode(row["private_key"], validate=True),
            )
            for row in rows
        ]
    except (ValueError, KeyError, TypeError, UnicodeDecodeError) as e:
        raise ValueError(f"the recovered backup cannot be read: {e}") from None
    if len(seed) != 32:
        raise ValueError("the recovered backup cannot be read: the seed is not 32 bytes")
    if len({k.id for k in keys}) != len(keys) or len({k.alg for k in keys}) != len(keys):
        raise ValueError("the recovered backup cannot be read: it repeats a key")
    for key in keys:
        if not all(isinstance(v, str) for v in (key.id, key.alg, key.public_key)):
            raise ValueError("the recovered backup cannot be read: a key entry is malformed")
        if (key.alg == MLDSA44) != (key.id == MLDSA44_KEY_ID):
            raise ValueError("the recovered backup cannot be read: a key entry is malformed")
        try:
            _check_stored_key(key)
        except IdentityError as e:
            raise ValueError(f"the recovered backup cannot be read: {e}") from None
    return seed, did, keys


def recover_identity(shares: List[str], *, did: Optional[str] = None) -> KeyPair:
    """Recover an identity from `threshold` recovery shares.

    Returns a :class:`~vouch.keys.KeyPair` with the original Ed25519 key, the
    DID the shares were made for, and any further keys the shares carry (such
    as the ML-DSA-44 key in "#key-2"). The rebuilt keys are identical to the
    originals. Pass ``did`` to name the identity when the shares do not; when
    they do, it must match.

    Raises:
      ValueError: too few shares, shares from different backups, a damaged or
        altered share, or a ``did`` that does not match the shares.
    """
    if not shares:
        raise ValueError("no recovery shares were given")
    new_format = [isinstance(s, str) and s.startswith(SHARE_PREFIX) for s in shares]
    if any(new_format) and not all(new_format):
        raise ValueError("these shares come from different backups; use shares from one backup")

    if all(new_format):
        seed, saved_did, keys = _recover_backup(shares)
        if did and saved_did and did != saved_did:
            raise ValueError(f"these shares are for {saved_did}, not {did}")
        return _keypair_from_seed(seed, saved_did or did, keys)

    # Shares made before the backup format carry the Ed25519 seed only, with
    # no check value: too few or wrong shares give a different key.
    raw = [base64.b64decode(s) for s in shares]
    seed = combine_shares(raw)
    if len(seed) != 32:
        raise ValueError("recovered seed is not 32 bytes; wrong or too few shares")
    return _keypair_from_seed(seed, did, [])


__all__ = [
    "SHARE_PREFIX",
    "split_secret",
    "combine_shares",
    "split_identity",
    "recover_identity",
]
