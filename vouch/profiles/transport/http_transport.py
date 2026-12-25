"""
HTTP transport, the location-first fallback.

This is the transport Vouch has always implicitly used: resolve a ``did:web``
to a domain via DNS/IP, then POST the sealed envelope to that domain's Vouch
inbox over TLS. It is the universal lowest common denominator, any peer that
publishes a ``did:web`` document and runs an HTTPS endpoint is reachable, and
so it serves as the graceful-fallback target when an identity-first transport
(UDNA) is unavailable or the peer does not support it.

Resolution path for ``did:web:example.com``:

  1. Fetch and parse the DID Document (reusing :func:`resolve_did_web`).
  2. Use the conventional well-known inbox,
     ``https://example.com/.well-known/vouch/inbox``. (A ``VouchInbox``
     service entry in the DID document is not read: the parsed document does
     not carry service entries, so the inbox is always the well-known path.)

Every outbound URL is checked by :mod:`vouch.net.ssrf` (https-only, public IPs
only, redirects disabled), and the request is then sent to one of the
addresses that check saw, not to a second DNS answer, because the target host
is derived from a potentially attacker-controlled DID.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, Optional
from urllib.parse import urlparse

import httpx

from vouch.net import ssrf
from vouch.did.web import did_web_to_url, is_did_web, resolve_did_web
from vouch.profiles.transport._pinned import request_pinned_capped
from vouch.profiles.transport.base import PeerAddress, Transport, TransportUnavailable
from vouch.profiles.transport.envelope import VouchEnvelope

#: Conventional inbox path when the DID Document declares no explicit service.
WELL_KNOWN_INBOX = "/.well-known/vouch/inbox"

DEFAULT_TIMEOUT = 10.0

#: The most bytes of a peer's answer that are read.
_MAX_ANSWER_BYTES = 1024 * 1024

logger = logging.getLogger(__name__)


class HttpTransport(Transport):
    """
    DNS/IP + HTTPS transport keyed on ``did:web``.

    Args:
      timeout: per-request timeout in seconds.
      verify_ssl: whether to verify TLS certificates (leave on in production).
      client: an optional pre-built ``httpx.AsyncClient`` (mainly for tests).
    """

    name = "http"

    def __init__(
        self,
        timeout: float = DEFAULT_TIMEOUT,
        verify_ssl: bool = True,
        client: Optional[httpx.AsyncClient] = None,
    ) -> None:
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self._client = client
        self._owns_client = client is None

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=self.timeout,
                verify=self.verify_ssl,
                follow_redirects=False,
            )
        return self._client

    async def can_route(self, did: str) -> bool:
        """HTTP can route any ``did:web``, that's the only location-bound DID."""
        return is_did_web(did)

    async def resolve(self, did: str) -> Optional[PeerAddress]:
        """
        Resolve ``did:web`` to a Vouch inbox URL.

        Returns ``None`` (→ fallback) for any non-``did:web`` identifier, since
        HTTP has no way to locate a location-independent DID. Raises
        :class:`TransportUnavailable` if the DID Document cannot be fetched,
        and ``vouch.net.ssrf.SSRFError`` if the inbox is at an unsafe address.
        The manager goes on to the next transport after either.
        """
        if not is_did_web(did):
            return None

        inbox = await self._discover_inbox(did)
        ssrf.validate_url(inbox)  # https-only, public IPs only
        # DNS does not bind the route to the DID's key, so this peer is reached
        # but not cryptographically *verified* at the transport layer.
        return PeerAddress(
            did=did,
            transport=self.name,
            locator=inbox,
            verified=False,
            metadata={"resolution": "did:web"},
        )

    async def _discover_inbox(self, did: str) -> str:
        """Find the inbox URL: the well-known path on the DID's domain."""
        try:
            await resolve_did_web(did, timeout=self.timeout, verify_ssl=self.verify_ssl)
        except Exception as exc:
            raise TransportUnavailable(f"did:web resolution failed for {did}: {exc}") from exc

        # Conventional well-known inbox derived from the DID's domain.
        doc_url = did_web_to_url(did)
        parsed = urlparse(doc_url)
        return f"{parsed.scheme}://{parsed.netloc}{WELL_KNOWN_INBOX}"

    async def send(self, envelope: VouchEnvelope, peer: PeerAddress) -> Dict[str, Any]:
        """
        POST the sealed envelope to the peer's inbox over TLS.

        At most 1 MiB of the answer is read, and it is
        asked for uncompressed. When the peer took the envelope (a 2xx status)
        and its answer is larger, compressed, not JSON, or still not whole
        after 30 seconds, the envelope is delivered and the reply is
        ``{"status": "accepted"}``.

        Raises:
          TransportUnavailable: the peer could not be reached, broke off,
            refused the envelope, or sent no status and headers within 30
            seconds.
          vouch.net.ssrf.SSRFError: the peer's address is not safe to reach.
        """
        if not peer.locator:
            raise TransportUnavailable("HTTP peer has no inbox locator")
        client = self._get_client()
        try:
            response, answer = await request_pinned_capped(
                client,
                "POST",
                peer.locator,
                max_bytes=_MAX_ANSWER_BYTES,
                json=envelope.to_wire(),
                headers={
                    "Content-Type": envelope.content_type,
                    "Accept": "application/json",
                },
            )
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            # Network-level failure → let the manager fall back.
            raise TransportUnavailable(f"HTTP delivery to {peer.locator} failed: {exc}") from exc

        # A redirect is not followed, so it is no delivery either.
        if not 200 <= response.status_code < 300:
            raise TransportUnavailable(
                f"HTTP inbox {peer.locator} rejected envelope: {response.status_code}"
            )

        if answer is None:
            logger.warning(
                "the answer of %s was too large, compressed or too slow, so it was not read",
                peer.did,
            )
            return {"status": "accepted"}
        if not answer:
            return {}
        try:
            return json.loads(answer)
        except (ValueError, RecursionError):
            return {"status": "accepted"}

    async def close(self) -> None:
        if self._client is not None and self._owns_client:
            await self._client.aclose()
            self._client = None
