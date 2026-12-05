"""
A2A Agent Card helpers shared by the signing side (:mod:`vouch.integrations.a2a`)
and the checking side (:mod:`vouch.guard.a2a`): the card field, the card digest,
and whether a did:web issuer speaks for a card's url.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote, urlsplit

# The additive field carrying the Vouch Credential on an Agent Card.
VOUCH_CARD_FIELD = "vouchCredential"


def card_digest(card: Dict[str, Any]) -> str:
    """``sha256:<hex>`` of the card's JCS form, without its vouchCredential.

    Raises:
      ValueError / TypeError: the card is not plain JSON.
    """
    import hashlib

    from vouch.crypto import jcs

    body = {k: v for k, v in card.items() if k != VOUCH_CARD_FIELD}
    return "sha256:" + hashlib.sha256(jcs.canonicalize(body)).hexdigest()


#: Where an a2a-sdk 1.x card (A2A 1.0) lists its endpoints, the first one
#: preferred: the card has no top-level ``url``.
_INTERFACE_FIELDS = ("supportedInterfaces", "supported_interfaces")


def card_url(card: Dict[str, Any]) -> Optional[str]:
    """The url an Agent Card speaks for: its ``url`` (A2A 0.x), else the url
    of the first entry of ``supportedInterfaces`` (A2A 1.0, as a2a-sdk 1.x
    writes it). None when the card names no url."""
    url = card.get("url")
    if isinstance(url, str) and url:
        return url
    for field in _INTERFACE_FIELDS:
        interfaces = card.get(field)
        if isinstance(interfaces, list) and interfaces:
            first = interfaces[0]
            if isinstance(first, dict):
                url = first.get("url")
                if isinstance(url, str) and url:
                    return url
            return None
    return None


def card_identity(card: Dict[str, Any]) -> str:
    """What a card's credential binds to (its ``intent.target``): the card's
    url (:func:`card_url`), else its name."""
    name = card.get("name")
    return card_url(card) or (name if isinstance(name, str) and name else "a2a:agent")


def _did_web_parts(did: Any) -> Optional[Tuple[str, List[str]]]:
    """The encoded host and the decoded path segments of a did:web.

    ``did:web:agents.acme.com:users:alice`` gives ``("agents.acme.com",
    ["users", "alice"])``. The host is returned as written (with a port as
    ``%3A`` followed by the port), so the caller can compare it exactly.
    """
    if not isinstance(did, str) or not did.startswith("did:web:"):
        return None
    host, *path = did[len("did:web:") :].split(":")
    if not host:
        return None
    segments = [unquote(segment) for segment in path]
    if any(s in ("", ".", "..") or "/" in s for s in segments):
        return None
    return host, segments


def _url_did_parts(url: Any) -> Optional[Tuple[str, List[str]]]:
    """The did:web host (as did:web encodes it) and path segments of an https url.

    ``https://agents.acme.com:8443/users/alice`` gives
    ``("agents.acme.com%3A8443", ["users", "alice"])``. The default port 443
    is left out, as did:web leaves it out.
    """
    if not isinstance(url, str):
        return None
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme != "https" or not parts.hostname:
        return None
    host = parts.hostname.lower()
    if port and port != 443:
        host = f"{host}%3A{port}"
    segments = [unquote(segment) for segment in parts.path.split("/")[1:]]
    if segments and segments[-1] == "":
        segments.pop()  # a trailing slash
    if any(s in ("", ".", "..") or "/" in s for s in segments):
        return None
    return host, segments


def _issuer_owns_url(issuer: Any, url: Any) -> bool:
    """True when the did:web ``issuer`` speaks for the https ``url``.

    The issuer must be ``did:web:<host of the url>`` exactly, or a did:web on
    that host whose path the url's path sits under
    (``did:web:agents.acme.com:billing`` for
    ``https://agents.acme.com/billing/v1``).
    """
    did = _did_web_parts(issuer)
    where = _url_did_parts(url)
    if did is None or where is None or did[0] != where[0]:
        return False
    did_path, url_path = did[1], where[1]
    return url_path[: len(did_path)] == did_path
