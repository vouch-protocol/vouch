"""
A deployable HTTPS rendezvous for identity-first routing.

:mod:`vouch.profiles.transport.rendezvous` proves the announce-resolve-verify contract
with an in-memory registry. This module makes that contract real over commodity
infrastructure: a small HTTPS service any operator can run, plus a client that
resolves a DID to the agent's current endpoint without DNS and without a domain
of its own.

The point worth stressing is the trust model. The rendezvous is *untrusted*. It
stores signed :class:`RouteRecord` objects and serves them back, but it never
needs to be believed: the client re-verifies every record's signature locally
and checks that the record's DID is the one it asked for. A malicious or
compromised rendezvous can withhold a record or serve a stale one, but it cannot
forge a route, because it does not hold the agent's Ed25519 key. This is the
property that lets identity-first routing run on a host you do not control.

Three parts:

  * :class:`RendezvousService` is the server logic, free of any web framework so
    it can be tested directly and embedded anywhere. It verifies on write and on
    read, and serves records by fingerprint, so the DID never appears in a URL.
  * :func:`build_rendezvous_app` wraps the service in a FastAPI app for
    deployment. FastAPI is optional: the rest of this module (and the client) works
    without it installed.
  * :class:`HttpRendezvousResolver` is the client: announce a signed record,
    resolve a DID to an endpoint, re-verifying locally before trusting it.
  * :class:`HttpRendezvousChannel` completes the path. It resolves a ``udna://``
    address to an ``https://`` inbox and delivers the frame there over TLS, so
    the full identity-first round trip works today on plain HTTPS, with UDNA able
    to drop in behind the same :class:`UdnaChannel` seam later.

Wire contract:

  * ``POST {base}/vouch/rendezvous/records`` with a route-record JSON body
    announces a route. ``204`` on success, ``400`` if the record fails
    verification, ``413`` if the body is larger than :data:`MAX_RECORD_BYTES`,
    ``503`` if the rendezvous is full and the DID and facet are new to it,
    ``429`` if the client address (an IPv6 client counts by its /64) has
    added too many new DIDs and facets in the registry's rate window.
  * ``GET {base}/vouch/rendezvous/records/{fingerprint}?facet={facet}`` returns
    the current signed record as JSON, or ``404`` if there is none.
"""

from __future__ import annotations

import ipaddress
import json
import logging
from collections import OrderedDict
from typing import Any, Dict, Optional, Tuple

import httpx

try:  # FastAPI is optional; the routes below need these at module level
    from fastapi import FastAPI, Request, Response
    from fastapi.responses import JSONResponse
except ImportError:  # pragma: no cover - exercised only without FastAPI
    FastAPI = Request = Response = JSONResponse = None  # type: ignore[assignment,misc]

from vouch.profiles.transport._pinned import request_pinned_capped
from vouch.profiles.transport.http_transport import _MAX_ANSWER_BYTES
from vouch.profiles.transport.rendezvous import (
    RendezvousFullError,
    RendezvousRateLimitError,
    RendezvousRegistry,
    RouteRecord,
    route_fingerprint,
    route_record_size_problem,
)
from vouch.profiles.transport.udna import DEFAULT_FACET

logger = logging.getLogger(__name__)

#: Path prefix the service mounts its two routes under.
RECORDS_PATH = "/vouch/rendezvous/records"

DEFAULT_TIMEOUT = 10.0

#: The largest announce body the service reads. A signed route record is a
#: few hundred bytes; this leaves room for a long endpoint URL.
MAX_RECORD_BYTES = 16 * 1024

#: The largest record response a resolver reads. A larger one resolves to
#: nothing.
MAX_RESPONSE_BYTES = 16 * 1024

#: How many DID and facet pairs a resolver remembers the highest sequence
#: number for (the least recently used are forgotten first).
DEFAULT_MAX_REMEMBERED = 10_000


# --------------------------------------------------------------------------- #
# Server: framework-free core
# --------------------------------------------------------------------------- #
class RendezvousService:
    """
    The rendezvous server logic, with no web framework attached.

    It owns a :class:`RendezvousRegistry` and exposes the two operations a
    deployment needs as plain methods that return ``(status_code, body)``. Both
    verify the record: ``put`` rejects anything the DID holder did not sign, and
    ``get`` re-verifies before serving, so an expired or tampered entry is never
    returned.
    """

    def __init__(self, registry: Optional[RendezvousRegistry] = None) -> None:
        self._registry = registry if registry is not None else RendezvousRegistry()

    @property
    def registry(self) -> RendezvousRegistry:
        return self._registry

    def put(
        self, wire: Dict[str, Any], *, source: Optional[str] = None
    ) -> Tuple[int, Dict[str, Any]]:
        """
        Announce a route record. Returns ``(204, {})`` when stored,
        ``(400, {"error": ...})`` when the record is malformed, its endpoint
        is not an ``https://`` URL, a field is too long, or it fails
        verification, or ``(503, {"error": ...})`` when the registry is full
        and holds nothing for this DID and facet, or ``(429, {"error": ...})``
        when ``source`` (who is announcing) has added too many new DIDs and
        facets in the registry's rate window. The registry verifies, so a
        forged or expired record is never accepted.
        """
        try:
            record = RouteRecord.from_wire(wire)
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            return 400, {"error": f"malformed route record: {exc}"}
        # Senders deliver to the endpoint over TLS, so only an https URL is
        # worth storing.
        if not record.endpoint.lower().startswith("https://"):
            return 400, {"error": "the endpoint must be an https:// URL"}
        try:
            self._registry.announce(record, source=source)
        except RendezvousRateLimitError as exc:
            return 429, {"error": str(exc)}
        except RendezvousFullError as exc:
            return 503, {"error": str(exc)}
        except ValueError as exc:
            return 400, {"error": str(exc)}
        return 204, {}

    def get(self, fingerprint: str, facet: str = DEFAULT_FACET) -> Tuple[int, Dict[str, Any]]:
        """
        Resolve a fingerprint to its current signed record. Returns
        ``(200, record_wire)`` or ``(404, {"error": ...})``. The record is
        re-verified on read, so a stale entry returns ``404`` rather than a dead
        route.
        """
        record = self._registry.get(fingerprint, facet)
        if record is None:
            return 404, {"error": "no route record for fingerprint on this facet"}
        return 200, record.to_wire()


async def _read_capped(request: Any, limit: int) -> Optional[bytes]:
    """The request body, or ``None`` when it is (or says it is) over ``limit``."""
    declared = request.headers.get("content-length")
    if declared is not None:
        if not declared.isascii() or not declared.isdigit() or int(declared) > limit:
            return None
    received = bytearray()
    async for chunk in request.stream():
        received += chunk
        if len(received) > limit:
            return None
    return bytes(received)


def _source_of(request: Any) -> Optional[str]:
    """The announcing client's address for rate limiting. An IPv6 client
    counts by its /64, since one host usually holds a whole /64."""
    client = getattr(request, "client", None)
    host = getattr(client, "host", None) if client is not None else None
    if not host:
        return None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return str(host)
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return str(ip.ipv4_mapped)
        return str(ipaddress.ip_network(f"{ip}/64", strict=False))
    return str(ip)


def build_rendezvous_app(
    service: Optional[RendezvousService] = None,
    *,
    max_body_bytes: int = MAX_RECORD_BYTES,
) -> Any:
    """
    Build a FastAPI app exposing a :class:`RendezvousService`.

    FastAPI is imported when this module loads if it is installed; the client
    does not need it. Run the returned app
    under any ASGI server::

        uvicorn.run(build_rendezvous_app(), host="0.0.0.0", port=8080)

    Args:
      service: the service to expose (a new one with a default registry if
        omitted).
      max_body_bytes: the largest announce body read; a larger one gets
        ``413`` before it is parsed.
    """
    if FastAPI is None:  # pragma: no cover - exercised only without FastAPI
        raise RuntimeError(
            'build_rendezvous_app requires FastAPI: pip install "vouch-protocol[fastapi]"'
        )

    service = service or RendezvousService()
    app = FastAPI(title="Vouch Rendezvous", version="1")

    @app.post(RECORDS_PATH)
    async def _put(request: Request) -> Response:
        raw = await _read_capped(request, max_body_bytes)
        if raw is None:
            return JSONResponse(status_code=413, content={"error": "route record is too large"})
        try:
            body = json.loads(raw)
        except (ValueError, RecursionError):
            return JSONResponse(status_code=400, content={"error": "body is not JSON"})
        status, payload = service.put(body, source=_source_of(request))
        if status == 204:
            return Response(status_code=204)
        return JSONResponse(status_code=status, content=payload)

    @app.get(RECORDS_PATH + "/{fingerprint}")
    async def _get(fingerprint: str, facet: str = DEFAULT_FACET) -> Response:
        status, payload = service.get(fingerprint, facet)
        return JSONResponse(status_code=status, content=payload)

    return app


# --------------------------------------------------------------------------- #
# Client: announce and resolve over HTTPS, verifying locally
# --------------------------------------------------------------------------- #
class HttpRendezvousResolver:
    """
    Client for an HTTPS rendezvous.

    The resolver never trusts the rendezvous. It announces signed records and,
    on resolve, re-verifies the returned record's signature and confirms the
    record's DID and facet are the ones requested before handing back an
    endpoint. It also remembers the highest sequence number it has accepted
    for each DID and facet, and refuses a record with a lower one, so a
    rendezvous cannot roll a route back to an older record that has not
    expired yet. The fingerprint sent on the wire is ``sha256(did)``, so the
    DID itself never appears in the request path.

    Args:
      base_url: the rendezvous root, for example ``https://rv.example.com``.
        Validated against SSRF rules (https-only, public IPs) before each call.
      client: an optional pre-built ``httpx.AsyncClient`` (mainly for tests).
      timeout: per-request timeout in seconds.
      verify_ssl: whether to verify TLS certificates (leave on in production).
      validate_target: SSRF-validate ``base_url`` before each request. Leave on
        in production; tests against an in-process app turn it off.
      max_remembered: how many DID and facet pairs to remember the highest
        sequence number for.
    """

    def __init__(
        self,
        base_url: str,
        *,
        client: Optional[httpx.AsyncClient] = None,
        timeout: float = DEFAULT_TIMEOUT,
        verify_ssl: bool = True,
        validate_target: bool = True,
        max_remembered: int = DEFAULT_MAX_REMEMBERED,
    ) -> None:
        if max_remembered < 1:
            raise ValueError("max_remembered must be at least 1")
        self._base = base_url.rstrip("/")
        self._client = client
        self._owns_client = client is None
        self._timeout = timeout
        self._verify_ssl = verify_ssl
        self._validate_target = validate_target
        self._max_remembered = max_remembered
        # (did, facet) -> highest seq accepted, least recently used first
        self._highest_seq: "OrderedDict[Tuple[str, str], int]" = OrderedDict()

    def _accept_seq(self, record: RouteRecord, facet: str) -> bool:
        """Remember ``record``'s sequence number, or refuse it when it is
        lower than one already accepted for its DID and facet."""
        key = (record.did, facet)
        highest = self._highest_seq.get(key)
        if highest is not None and record.seq < highest:
            return False
        self._highest_seq[key] = record.seq if highest is None else max(highest, record.seq)
        self._highest_seq.move_to_end(key)
        while len(self._highest_seq) > self._max_remembered:
            self._highest_seq.popitem(last=False)
        return True

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=self._timeout,
                verify=self._verify_ssl,
                follow_redirects=False,
            )
        return self._client

    def _records_url(self, suffix: str = "") -> str:
        return f"{self._base}{RECORDS_PATH}{suffix}"

    async def announce(self, record: RouteRecord) -> None:
        """
        Publish a signed route record. Verifies the record locally first, so a
        caller never ships an unsigned or expired record, then POSTs it. Raises
        :class:`ValueError` if the record does not verify, or
        :class:`httpx.HTTPStatusError` if the rendezvous rejects it. At most
        :data:`MAX_RESPONSE_BYTES` of its answer are read, and only the status
        counts.
        """
        if not record.verify():
            raise ValueError("refusing to announce a route record that fails verification")
        client = self._get_client()
        response, _body = await request_pinned_capped(
            client,
            "POST",
            self._records_url(),
            max_bytes=MAX_RESPONSE_BYTES,
            validate=self._validate_target,
            json=record.to_wire(),
        )
        response.raise_for_status()

    async def resolve(self, did: str, facet: str = DEFAULT_FACET) -> Optional[str]:
        """
        Resolve ``did`` to its current endpoint, or ``None`` if the rendezvous
        has no live record. The returned record is re-verified locally and its
        DID and facet are checked against the request, so a rendezvous cannot
        substitute another agent's route, a route for another facet, an older
        route than one already seen, or a forged one.
        """
        record = await self.resolve_record(did, facet)
        return record.endpoint if record is not None else None

    async def resolve_record(self, did: str, facet: str = DEFAULT_FACET) -> Optional[RouteRecord]:
        """Resolve to the full verified :class:`RouteRecord`, or ``None``.

        ``None`` also covers a record that is not for ``did`` and ``facet``,
        has no sequence number, or has a lower sequence number than one this
        resolver already accepted for that DID and facet, a response body
        larger than :data:`MAX_RESPONSE_BYTES` or nested too deeply to read,
        and a record whose endpoint, facet or nonce is longer than a
        rendezvous stores.
        """
        fingerprint = route_fingerprint(did)
        client = self._get_client()
        response, body = await request_pinned_capped(
            client,
            "GET",
            self._records_url(f"/{fingerprint}"),
            max_bytes=MAX_RESPONSE_BYTES,
            validate=self._validate_target,
            params={"facet": facet},
        )
        if response.status_code == 404:
            return None
        response.raise_for_status()
        if body is None:
            return None

        try:
            record = RouteRecord.from_wire(json.loads(body))
        except (KeyError, TypeError, ValueError, RecursionError):
            return None
        if route_record_size_problem(record) is not None:
            return None
        # Trust the signature, not the server: the record must verify, and it
        # must be the DID and facet we asked for (a rendezvous cannot redirect
        # us to a different identity, or to a route the agent announced for
        # another purpose). Its sequence number must not be below one we have
        # already accepted, so an older record cannot be served back.
        if not record.verify() or record.did != did or record.facet != facet:
            return None
        if record.seq <= 0 or not self._accept_seq(record, facet):
            return None
        return record

    async def close(self) -> None:
        if self._client is not None and self._owns_client:
            await self._client.aclose()
            self._client = None


# --------------------------------------------------------------------------- #
# Channel: resolve a udna:// address, then deliver over HTTPS
# --------------------------------------------------------------------------- #
class HttpRendezvousChannel:
    """
    A :class:`UdnaChannel` that runs entirely on commodity HTTPS.

    It resolves a ``udna://`` address through an :class:`HttpRendezvousResolver`
    to the agent's announced ``https://`` inbox, then POSTs the frame there over
    TLS. No DNS binds the agent's identity to a location; the only fixed host is
    the rendezvous, and even that is not trusted, since the resolved record is
    verified before any byte is sent. This is the shippable identity-first path,
    and it sits behind the same seam UDNA will plug into.

    Args:
      resolver: the rendezvous client used to turn a DID into an endpoint.
      client: an optional ``httpx.AsyncClient`` for delivery (mainly for tests).
      timeout: per-request timeout in seconds.
      verify_ssl: whether to verify TLS certificates for delivery.
      validate_endpoint: SSRF-validate the resolved endpoint before POSTing.
        Leave on in production; tests against an in-process app turn it off.
    """

    def __init__(
        self,
        resolver: HttpRendezvousResolver,
        *,
        client: Optional[httpx.AsyncClient] = None,
        timeout: float = DEFAULT_TIMEOUT,
        verify_ssl: bool = True,
        validate_endpoint: bool = True,
    ) -> None:
        self._resolver = resolver
        self._client = client
        self._owns_client = client is None
        self._timeout = timeout
        self._verify_ssl = verify_ssl
        self._validate_endpoint = validate_endpoint

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=self._timeout,
                verify=self._verify_ssl,
                follow_redirects=False,
            )
        return self._client

    @staticmethod
    def _split(udna_address: str) -> Tuple[str, str]:
        body = udna_address.split("://", 1)[1] if "://" in udna_address else udna_address
        if "/" in body:
            did, facet = body.rsplit("/", 1)
            return did, facet
        return body, DEFAULT_FACET

    async def reachable(self, udna_address: str) -> bool:
        did, facet = self._split(udna_address)
        return await self._resolver.resolve(did, facet) is not None

    async def exchange(self, udna_address: str, frame: bytes) -> bytes:
        """
        POST a frame to the endpoint the DID announced, and return the answer.
        At most 1 MiB of it is read, uncompressed.
        The answer to a frame that was taken is empty when it is larger, or
        still not whole after 30 seconds.
        """
        did, facet = self._split(udna_address)
        endpoint = await self._resolver.resolve(did, facet)
        if endpoint is None:
            raise KeyError(f"no route record for {did} on facet {facet}")
        client = self._get_client()
        response, answer = await request_pinned_capped(
            client,
            "POST",
            endpoint,
            max_bytes=_MAX_ANSWER_BYTES,
            validate=self._validate_endpoint,
            content=frame,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
        )
        response.raise_for_status()
        if answer is None:
            logger.warning(
                "the answer of %s was too large, compressed or too slow, so it was not read", did
            )
            return b""
        return answer

    async def close(self) -> None:
        if self._client is not None and self._owns_client:
            await self._client.aclose()
            self._client = None
        await self._resolver.close()
