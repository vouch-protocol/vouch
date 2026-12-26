"""
Trusted starting points for delegation chains.

A delegation chain says "A let B act, and B let C act". It is only worth
something if A is someone you trust. So a verifier that is handed a chained
credential needs to know which starting points (trusted roots) you accept.

Say so in the call (``vouch.verify(credential, trusted_root="yourcompany.com")``:
one DID or domain, a list of them, or a map from DID to key;
``trusted_roots`` is the earlier name of the same option and keeps working)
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

    A full DID is kept as it is (a did:web DID must parse as one, and a
    did:webvh DID must carry its SCID). A bare domain (``yourcompany.com``,
    or ``yourcompany.com:8443`` with a port) becomes its did:web identifier.
    Text with spaces around it, an IP address, or a name that is not a
    domain is refused. The rule runs in the Rust core, as in every SDK.

    Raises:
      TrustedRootError: ``value`` is neither.
    """
    from vouch._corecall import CoreError, call, message

    if not isinstance(value, str) or not value:
        raise TrustedRootError("a trusted root is a DID or a domain name")
    try:
        return call("normalize_trusted_root", {"root": value})["did"]
    except CoreError as e:
        raise TrustedRootError(f"{message(e)}: {value[:80]!r}") from None
    except UnicodeError:
        raise TrustedRootError("a trusted root is a DID or a domain name") from None


__all__ = [
    "TrustedRootError",
    "normalize_root",
]
