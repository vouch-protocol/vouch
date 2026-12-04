"""
Trusted starting points for delegation chains.

A delegation chain says "A let B act, and B let C act". It is only worth
something if A is someone you trust. So a verifier that is handed a chained
credential needs to know which starting points (trusted roots) you accept.

Say so in the call (``vouch.verify(credential, trusted_roots=["yourcompany.com"])``)
or in the policy file's ``trust.roots`` (see :mod:`vouch.policy`). The
command-line tools also read ``$VOUCH_DIR/policy.json``, which
``vouch trust yourcompany.com`` writes. A library verifier never reads a
personal list.

A bare domain is short for its did:web identifier: ``yourcompany.com`` means
``did:web:yourcompany.com``. Full DIDs (``did:web:...``, ``did:key:...``,
``did:webvh:...``) work too. A did:webvh root is always the exact DID, SCID
included; a domain never stands for one.
"""

from __future__ import annotations

import logging

logger = logging.getLogger(__name__)


class TrustedRootError(ValueError):
    """A trusted root is not a DID or a domain name."""


def normalize_root(value: str) -> str:
    """The DID a trusted root names.

    A full DID is kept as it is. A bare domain (``yourcompany.com``, or
    ``yourcompany.com:8443`` with a port) becomes its did:web identifier.

    Raises:
      TrustedRootError: ``value`` is neither.
    """
    from vouch.did import web as did_web

    if not isinstance(value, str) or not value or value != value.strip():
        raise TrustedRootError("a trusted root is a DID or a domain name")
    if value.startswith("did:"):
        parts = value.split(":", 2)
        if len(parts) != 3 or not parts[1] or not parts[2]:
            raise TrustedRootError(f"not a DID: {value[:80]!r}")
        if any(ch.isspace() for ch in value):
            raise TrustedRootError(f"not a DID: {value[:80]!r}")
        if value.startswith("did:web:"):
            try:
                did_web.parse_did_web(value)
            except ValueError as e:
                raise TrustedRootError(str(e)) from None
        if value.startswith("did:webvh:"):
            # A did:webvh root is that exact DID: its SCID pins one log, so
            # it is never widened to the domain or to the did:web DID there.
            from vouch.did import webvh as did_webvh

            try:
                did_webvh.parse_did_webvh(value)
            except did_webvh.DIDWebVHError as e:
                raise TrustedRootError(str(e)) from None
        return value
    try:
        return did_web.create_did_web(value)
    except ValueError:
        raise TrustedRootError(
            f"not a DID or a domain name: {value[:80]!r} (for example yourcompany.com)"
        ) from None


__all__ = [
    "TrustedRootError",
    "normalize_root",
]
