"""
``did:key`` helpers for identity-first (UDNA) routing.

Where ``did:web`` anchors trust in a domain, ``did:key`` anchors it in the key
itself: the DID *is* the public key, multibase-encoded. That makes it the
natural addressing primitive for UDNA, which routes to a cryptographic identity
rather than to a location. These helpers are pure functions over the same
Ed25519 + Multikey machinery the rest of Vouch already uses (see
:mod:`vouch.crypto.multikey`), so a UDNA address can be derived offline, with no
registry and no network.

Method spec: ``did:key`` for Ed25519 is ``did:key:z6Mk…`` where the suffix is
the ``Multikey`` encoding of the public key (multicodec ``0xed01`` || raw key,
base58btc, ``z`` prefix), identical to the ``publicKeyMultibase`` Vouch
publishes in DID Documents.
"""

from __future__ import annotations

import base64
import json
import re

from vouch.crypto import multikey

DID_KEY_PREFIX = "did:key:"


def is_did_key(did: str) -> bool:
    """True if ``did`` is a ``did:key`` identifier."""
    return isinstance(did, str) and did.startswith(DID_KEY_PREFIX)


def did_key_from_ed25519_public(raw_public_key: bytes) -> str:
    """
    Build a ``did:key`` from a 32-byte raw Ed25519 public key.

    >>> did_key_from_ed25519_public(public_key_bytes).startswith("did:key:z6Mk")
    True

    Raises:
      ValueError: if the key is not 32 bytes, or is a key the strict Ed25519
        rules refuse (see :mod:`vouch.crypto.ed25519_check`), since no signature made
        under such a DID could be checked.
    """
    from vouch.crypto.ed25519_check import check_public_key

    check_public_key(raw_public_key)
    return DID_KEY_PREFIX + multikey.encode_ed25519_public(raw_public_key)


def did_key_from_public_jwk(public_jwk: str) -> str:
    """
    Build a ``did:key`` from an Ed25519 public JWK (the JSON string form
    produced by :func:`vouch.generate_identity`).

    ``x`` is read as the core reads it: base64url only ("+" and "/" are
    refused), unpadded or with exactly the padding its length needs.

    Raises:
      ValueError: if the JWK is not an Ed25519 OKP key, or ``x`` is not
        base64url read that way.
    """
    jwk_dict = json.loads(public_jwk)
    if not isinstance(jwk_dict, dict):
        raise ValueError("did:key generation requires an Ed25519 OKP public JWK")
    if jwk_dict.get("kty") != "OKP" or jwk_dict.get("crv") != "Ed25519":
        raise ValueError("did:key generation requires an Ed25519 OKP public JWK")
    x = jwk_dict.get("x")
    if not isinstance(x, str) or not x:
        raise ValueError("public JWK is missing the 'x' coordinate")
    body = x.rstrip("=")
    if len(x) - len(body) not in (0, -len(body) % 4) or len(body) % 4 == 1:
        raise ValueError("public JWK 'x' has the wrong padding")
    if not re.fullmatch(r"[A-Za-z0-9_-]+", body, re.ASCII):
        raise ValueError("public JWK 'x' is not base64url")
    raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    return did_key_from_ed25519_public(raw)


def ed25519_public_from_did_key(did: str) -> bytes:
    """
    Recover the raw 32-byte Ed25519 public key from a ``did:key``.

    This is what lets a UDNA peer verify, with no registry lookup, that the
    party it established a Noise channel with actually owns the DID it claims -
    the key is right there in the identifier.

    The key is decoded strictly (:func:`vouch.crypto.multikey.decode`): a private-key
    codec, a wrong length, an over-long value or a weak Ed25519 key is refused.

    Raises:
      ValueError: if ``did`` is not an Ed25519 ``did:key``.
    """
    if not is_did_key(did):
        raise ValueError("not a did:key identifier")
    alg, raw = multikey.decode(did[len(DID_KEY_PREFIX) :])
    if alg != "Ed25519":
        raise ValueError(f"unsupported did:key algorithm: {alg}")
    return raw
