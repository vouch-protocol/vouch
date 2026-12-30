"""
Root-identity recovery by Shamir secret sharing (the OSS recovery path).

A root identity is the durable anchor that issues per-device grants (see
:mod:`vouch.identity.fleet`). If every device is lost, the root must still be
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
Fewer than the threshold of shares reveal nothing about the keys; the length
of a share does show roughly how long the DID is and whether a post-quantum
key is included.

The arithmetic is textbook Shamir over GF(2^8) (the AES field), done in the
Rust core (``recovery_rules``). The byte-level ``split_secret`` and
``combine_shares`` carry no check value of their own.
"""

from __future__ import annotations

import base64
import json
from typing import Any, List, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vouch.keys import (
    KeyPair,
    StoredKey,
    _ed25519_jwk_pair,
)


def _rules(request: dict) -> Any:
    """Run one recovery rule in the Rust core (``recovery_rules``); a refusal
    is a ValueError with the core's text."""
    from vouch import _corecall

    try:
        return _corecall.call_secret("recovery_rules", request)
    except _corecall.CoreError as exc:
        raise ValueError(_corecall.message(exc)) from None


def split_secret(secret: bytes, *, threshold: int, shares: int) -> List[bytes]:
    """Split `secret` into `shares` pieces; any `threshold` reconstruct it.

    Each returned share is ``bytes([index]) + share_body`` where index is in
    1..shares. Fewer than `threshold` shares reveal nothing about the secret.
    """
    if not isinstance(secret, (bytes, bytearray)) or len(secret) == 0:
        raise ValueError("secret must be non-empty bytes")
    if type(threshold) is not int or type(shares) is not int:
        raise ValueError("threshold and shares must be whole numbers")
    if not (2 <= threshold <= shares <= 255):
        raise ValueError("require 2 <= threshold <= shares <= 255")

    request = {
        "op": "splitSecret",
        "secret": base64.b64encode(bytes(secret)).decode("ascii"),
        "threshold": threshold,
        "shares": shares,
    }
    return [base64.b64decode(piece) for piece in _rules(request)["shares"]]


def combine_shares(shares: List[bytes]) -> bytes:
    """Reconstruct a secret from `threshold` (or more) shares.

    Shares are the byte strings returned by :func:`split_secret`. Supplying
    fewer than the original threshold returns a wrong value, not an error.
    """
    if not shares or len(shares) < 2:
        raise ValueError("need at least 2 shares")
    if any(not isinstance(s, (bytes, bytearray)) or len(s) < 2 for s in shares):
        raise ValueError("malformed share")
    request = {
        "op": "combineShares",
        "shares": [base64.b64encode(bytes(s)).decode("ascii") for s in shares],
    }
    return base64.b64decode(_rules(request)["secret"])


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


def _seed_from_private_jwk(private_key_jwk: str) -> bytes:
    from jwcrypto.common import base64url_decode

    data = json.loads(private_key_jwk)
    if data.get("kty") != "OKP" or data.get("crv") != "Ed25519" or not data.get("d"):
        raise ValueError("expected an Ed25519 private JWK with a 'd' seed")
    return base64url_decode(data["d"])


def split_identity(
    keypair: Any,
    *,
    threshold: int,
    shares: int,
) -> List[str]:
    """Split an identity into recovery shares, any `threshold` of which bring it back.

    Accepts a :class:`~vouch.keys.KeyPair`, an AgentIdentity made with
    ``allow_key_export=True``, or a private JWK string. The DID and the further
    keys, such as the ML-DSA-44 key in "#key-2", go into the shares too, so a
    recovered identity keeps the post-quantum key its DID document publishes.
    Distribute the shares to separate guardians or locations.

    Returns `shares` strings, each starting with "vouch-recovery-2:".

    Raises:
      ValueError: bad parameters, a key that does not check out, or an
        identity holding a key type this release does not know (it would be
        left out of the backup). The keys are checked without the
        post-quantum package, so a backup can be made where it is missing.
    """
    if isinstance(keypair, str):
        private_jwk, did, keys, others = keypair, None, [], []
    else:
        inner = getattr(keypair, "_keypair", None)
        if inner is not None and not isinstance(keypair, KeyPair):
            # An AgentIdentity: its KeyPair is behind the export gate.
            keypair = keypair.keypair
        private_jwk = getattr(keypair, "private_key_jwk", None)
        if private_jwk is None:
            raise TypeError("split_identity needs a KeyPair, AgentIdentity, or private JWK string")
        did = getattr(keypair, "did", None)
        keys = list(getattr(keypair, "additional_keys", None) or [])
        others = list(getattr(keypair, "other_keys", None) or [])
    if others:
        raise ValueError(
            "this identity holds a key type this release does not know, which a backup "
            "would leave out. Upgrade vouch-protocol before backing it up"
        )
    seed = _seed_from_private_jwk(private_jwk)
    if len(seed) != 32:
        raise ValueError("expected a 32-byte Ed25519 seed")

    def text(value: Any) -> str:
        # A field that is not text is sent empty: the core refuses it as a
        # malformed key entry, as the reference does.
        return value if isinstance(value, str) else ""

    def secret(value: Any) -> str:
        if isinstance(value, (bytes, bytearray)):
            return base64.b64encode(bytes(value)).decode("ascii")
        return ""

    identity: dict = {
        "seed": base64.b64encode(seed).decode("ascii"),
        "keys": [
            {
                "id": text(key.id),
                "alg": text(key.alg),
                "public_key": text(key.public_key),
                "private_key": secret(key.private_key),
            }
            for key in keys
        ],
    }
    if did:
        identity["did"] = did
    # The key rows are checked before the counts, as the reference does.
    counts_ok = type(threshold) is int and type(shares) is int
    request = {
        "op": "splitIdentity",
        "identity": identity,
        "threshold": threshold if counts_ok and 0 <= threshold <= 65535 else 0,
        "shares": shares if counts_ok and 0 <= shares <= 65535 else 0,
    }
    if not counts_ok:
        request["threshold"] = request["shares"] = 2
        _rules(request)  # refuses a bad key row first
        raise ValueError("threshold and shares must be whole numbers")
    return list(_rules(request)["shares"])


def _did_key_of(seed: bytes) -> str:
    from cryptography.hazmat.primitives import serialization

    from vouch.crypto.multikey import encode_ed25519_public

    raw = (
        Ed25519PrivateKey.from_private_bytes(seed)
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )
    return "did:key:" + encode_ed25519_public(raw)


def _keypair_from_seed(seed: bytes, did: str, keys: List[StoredKey]) -> KeyPair:
    # The same JWK text generate_identity writes, byte for byte, whichever
    # jwcrypto release is installed.
    private_jwk, public_jwk = _ed25519_jwk_pair(seed)
    return KeyPair(
        private_key_jwk=private_jwk,
        public_key_jwk=public_jwk,
        did=did,
        additional_keys=keys,
    )


def recover_identity(shares: List[str], *, did: Optional[str] = None) -> KeyPair:
    """Recover an identity from `threshold` recovery shares.

    Returns a :class:`~vouch.keys.KeyPair` with the original Ed25519 key, the
    DID the shares were made for, and any further keys the shares carry (such
    as the ML-DSA-44 key in "#key-2"). The rebuilt keys are identical to the
    originals. Pass ``did`` to name the identity when the shares do not; when
    they do, it must match. "vouch-recovery-2:" shares made without a DID give
    the did:key of the Ed25519 key. Shares from before that format hold only
    the Ed25519 key, so they need ``did``.

    Raises:
      ValueError: too few shares, shares from different backups, a damaged or
        altered share, a ``did`` that does not match the shares, or shares
        from before the backup format with no ``did``.
    """
    if not isinstance(shares, (list, tuple)) or not shares:
        raise ValueError("no recovery shares were given")
    if not all(isinstance(s, str) for s in shares):
        raise ValueError("each recovery share must be text")
    out = _rules({"op": "recoverIdentity", "shares": list(shares), "did": did or None})
    keys = [
        StoredKey(
            id=row["id"],
            alg=row["alg"],
            public_key=row["public_key"],
            private_key=base64.b64decode(row["private_key"]),
        )
        for row in out["keys"]
    ]
    return _keypair_from_seed(base64.b64decode(out["seed"]), out["did"], keys)


__all__ = [
    "SHARE_PREFIX",
    "split_secret",
    "combine_shares",
    "split_identity",
    "recover_identity",
]
