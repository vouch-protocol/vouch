"""Send an HTTP request to an address that was checked, never to a second DNS answer.

``ssrf.validate_url`` looks the host up and checks the answer, but httpx would
then look the host up again to connect. A DNS server that answers differently
the second time (DNS rebinding) could send the request to an internal address.

:func:`request_pinned_capped` looks the host up once, checks every address in that one
answer, and connects to those addresses only. The URL's host name is still used
for the ``Host`` header and for the TLS handshake (SNI and certificate
verification), so the certificate must still match the name.
"""

from __future__ import annotations

import asyncio
import ipaddress
from typing import Any, Optional, Tuple
from urllib.parse import urlparse

import httpx

from vouch.net import ssrf
from vouch.servers._connection import shown_address

#: How long the whole answer may take to arrive, in seconds: the address
#: lookup, the connection, the status line, the headers and the body
#: together. The client's own read timeout counts each read, so on its own it
#: would let an answer go on for as long as a little of it keeps coming.
MAX_ANSWER_SECONDS = 30.0


def _pinned_url(url: str, ip: str) -> str:
    parsed = urlparse(url)
    host = f"[{ip}]" if ":" in ip else ip
    netloc = f"{host}:{parsed.port}" if parsed.port else host
    return parsed._replace(netloc=netloc).geturl()


def _host_header(url: str) -> str:
    parsed = urlparse(url)
    host = parsed.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    return f"{host}:{parsed.port}" if parsed.port else host


async def _send(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    headers: Optional[dict],
    kwargs: dict,
) -> httpx.Response:
    extensions = kwargs.pop("extensions", None)
    request = client.build_request(method, url, headers=headers, extensions=extensions, **kwargs)
    return await client.send(request, stream=True)


async def request_pinned_capped(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    max_bytes: int,
    validate: bool = True,
    headers: Optional[dict] = None,
    **kwargs: Any,
) -> Tuple[httpx.Response, Optional[bytes]]:
    """Send one request, reading at most ``max_bytes`` of the answer's body.

    With ``validate`` (the default) the host is resolved once, every address
    must be public, and the connection goes to one of those addresses only
    (each is tried in turn on a connection failure).

    The body is streamed, so a larger one is never held in memory. Returns
    the response (its body already closed) and the body bytes, or None for
    the bytes when the body is (or says it is) larger than ``max_bytes``, or
    has not arrived whole within :data:`MAX_ANSWER_SECONDS` of the start.

    The whole exchange has :data:`MAX_ANSWER_SECONDS`. When the status and
    headers have not all arrived by then, :class:`httpx.ReadTimeout` is
    raised. When they have, the body gets only the time that is left.

    The request asks for an uncompressed body (``Accept-Encoding: identity``)
    and a response with any other ``Content-Encoding`` is refused (None for
    the bytes). The cap counts the bytes on the wire, so a small compressed
    body can never expand past it in memory.

    Raises:
      vouch.net.ssrf.SSRFError: the URL or an address it resolves to is not safe.
      httpx.HTTPError: every checked address failed, the read failed, or the
        status and headers did not arrive in time.
    """
    sent = {k: v for k, v in (headers or {}).items() if k.lower() != "accept-encoding"}
    sent["Accept-Encoding"] = "identity"
    loop = asyncio.get_running_loop()
    deadline = loop.time() + MAX_ANSWER_SECONDS
    try:
        response = await asyncio.wait_for(
            _send_pinned(client, method, url, validate, sent, kwargs), MAX_ANSWER_SECONDS
        )
    except asyncio.TimeoutError as exc:
        raise httpx.ReadTimeout(
            f"no answer from {shown_address(url)} within {MAX_ANSWER_SECONDS:g} seconds"
        ) from exc
    try:
        encoding = response.headers.get("content-encoding", "").strip().lower()
        if encoding not in ("", "identity"):
            return response, None
        declared = response.headers.get("content-length")
        if declared is not None:
            plain = declared.isascii() and declared.isdigit() and len(declared) < 20
            if not plain or int(declared) > max_bytes:
                return response, None
        left = max(0.0, deadline - loop.time())
        try:
            return response, await asyncio.wait_for(_body(response, max_bytes), left)
        except asyncio.TimeoutError:
            return response, None
    finally:
        await response.aclose()


async def _body(response: httpx.Response, max_bytes: int) -> Optional[bytes]:
    """The body of a streamed response, or None when it is larger than ``max_bytes``."""
    received = bytearray()
    async for chunk in response.aiter_bytes():
        received += chunk
        if len(received) > max_bytes:
            return None
    return bytes(received)


async def _send_pinned(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    validate: bool,
    headers: Optional[dict],
    kwargs: dict,
) -> httpx.Response:
    if not validate:
        return await _send(client, method, url, headers, kwargs)

    ips = await asyncio.to_thread(ssrf._checked_ips, url)
    host = urlparse(url).hostname or ""
    try:
        ipaddress.ip_address(host)
        literal = True
    except ValueError:
        literal = False

    sent = dict(headers or {})
    last: Optional[Exception] = None
    for ip in ips:
        if literal:
            target = url
        else:
            target = _pinned_url(url, ip)
            sent["Host"] = _host_header(url)
            ext = dict(kwargs.pop("extensions", None) or {})
            ext["sni_hostname"] = host
            kwargs["extensions"] = ext
        try:
            return await _send(client, method, target, sent, dict(kwargs))
        except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
            last = exc
    assert last is not None
    raise last
