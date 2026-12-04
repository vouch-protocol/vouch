# vouch/servers/media/auth.py
"""Who may call the media bridge, and for which DIDs it signs."""

import hmac
import re
from typing import Optional

from fastapi import HTTPException, Request

from vouch.servers.media.config import BridgeSettings, is_loopback_host

#: Host names a request to a bridge without a secret may carry.
_LOCAL_HOST_NAMES = ("127.0.0.1", "[::1]", "localhost")
_PORT = re.compile(r"[0-9]{1,5}")
#: Headers a proxy adds. A request carrying one was relayed, so its loopback
#: address says nothing about where it came from.
_PROXY_HEADERS = (
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-real-ip",
    "via",
)
#: Methods that carry no body and change nothing.
_SAFE_METHODS = ("GET", "HEAD", "OPTIONS")


def host_is_local(host: str, port: int) -> bool:
    """True when a Host header value names this machine on ``port``.

    Only ``127.0.0.1``, ``[::1]`` and ``localhost`` count, and the port must be
    the one the bridge listens on (a Host without a port means port 80).
    """
    value = host.strip().lower()
    if value.startswith("["):
        end = value.find("]")
        if end < 0:
            return False
        name, rest = value[: end + 1], value[end + 1 :]
    else:
        name, sep, digits = value.partition(":")
        rest = ":" + digits if sep else ""
    if name not in _LOCAL_HOST_NAMES:
        return False
    if not rest:
        return port == 80
    digits = rest[1:]
    return rest[0] == ":" and _PORT.fullmatch(digits) is not None and int(digits) == port


def _listening_port(request: Request, settings: BridgeSettings) -> int:
    """The port this request arrived on (the configured one if unknown)."""
    server = request.scope.get("server")
    if isinstance(server, (tuple, list)) and len(server) == 2 and isinstance(server[1], int):
        return server[1]
    return settings.bridge_port


def _refuse(status: int, detail: str) -> None:
    raise HTTPException(status_code=status, detail=detail)


def _check_local_request(request: Request, settings: BridgeSettings) -> None:
    """With no secret set, serve only a request made on this machine.

    A loopback address alone does not show that: a browser on this machine
    and a proxy on this machine also connect from 127.0.0.1. So the request
    must also name a local Host on the bridge's port, carry no Origin
    (browsers send one with every scripted or cross-site POST), carry no
    proxy headers, and send its POST body as JSON (which a web page can only
    do after a CORS preflight, and this bridge answers none).
    """
    client = request.client.host if request.client else ""
    if not is_loopback_host(client or ""):
        _refuse(403, "This bridge has no secret set, so it only serves this machine")
    if any(name in request.headers for name in _PROXY_HEADERS):
        _refuse(403, "This bridge has no secret set, so it does not serve relayed requests")
    hosts = request.headers.getlist("host")
    if len(hosts) != 1 or not (
        host_is_local(hosts[0], _listening_port(request, settings))
        or _host_name(hosts[0]) in settings.allowed_hosts
    ):
        _refuse(403, "This bridge has no secret set, so it only serves requests to localhost")
    origin = request.headers.get("origin")
    if origin is not None and origin not in settings.allowed_origins:
        _refuse(403, "This bridge has no secret set, so it does not serve web pages")
    if request.method.upper() not in _SAFE_METHODS:
        media_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if media_type != "application/json":
            _refuse(415, "Send the request body as application/json")


def _host_name(value: str) -> str:
    """The host name of a Host header, without its port."""
    value = value.strip().lower()
    if value.startswith("["):
        return value[: value.find("]") + 1] if "]" in value else value
    return value.split(":", 1)[0]


def _check_policy_network(request: Request, settings: BridgeSettings) -> None:
    """With a token set: when the policy lists ``network.allowedHosts``, the
    Host must be one of them; when it lists ``network.allowedOrigins``, a
    request that carries an Origin must come from one of them."""
    if settings.allowed_hosts:
        hosts = request.headers.getlist("host")
        if len(hosts) != 1 or _host_name(hosts[0]) not in settings.allowed_hosts:
            _refuse(403, "This server does not answer for that host name (network.allowedHosts)")
    origin = request.headers.get("origin")
    if origin is not None and settings.allowed_origins and origin not in settings.allowed_origins:
        _refuse(403, "This server does not serve that origin (network.allowedOrigins)")


def _check_bearer(authorization: Optional[str], settings: BridgeSettings) -> None:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid Authorization header")
    token = authorization[len("Bearer ") :]
    if not hmac.compare_digest(token.encode("utf-8"), settings.bridge_secret.encode("utf-8")):
        raise HTTPException(status_code=403, detail="Invalid bridge secret")


def check_auth(request: Request, authorization: Optional[str], settings: BridgeSettings) -> None:
    """Allow the request, or raise 401, 403 or 415.

    Every request must carry ``Authorization: Bearer <token>`` (compared in
    constant time). The token is VOUCH_MEDIA_BRIDGE_SECRET when it is set.
    Without it, the token is the one saved in the bridge's token file, and
    the request must also be made on this machine: from a loopback address,
    to a local Host on the bridge's port, with no Origin and no proxy
    headers, and with a JSON body on a POST. Only the request line and
    headers are read here, never the body.
    """
    if not settings.auth_enabled:
        _refuse(503, "This bridge has no token set")
    if settings.local_only:
        _check_local_request(request, settings)
    else:
        _check_policy_network(request, settings)
    _check_bearer(authorization, settings)


def held_key(settings: BridgeSettings, did: str) -> str:
    """The private JWK the bridge holds for ``did``, or raise 403."""
    key = settings.held_keys.get(did)
    if key is None:
        raise HTTPException(status_code=403, detail="This bridge holds no key for that DID")
    return key
