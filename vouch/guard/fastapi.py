"""FastAPI and Starlette adapter: a route runs only with a credential for it.

::

    from fastapi import Depends, FastAPI
    from vouch.guard import Guard, load_policy
    from vouch.guard.fastapi import RouteGuard

    app = FastAPI()
    route_guard = RouteGuard(Guard(load_policy()))      # one per app

    @app.post("/charge")
    async def charge(passport = Depends(route_guard(action="charge"))):
        return {"agent": passport.iss}

The credential comes in the ``Vouch-Credential`` header only (a SessionVoucher
in ``Vouch-Session-Voucher``). The call binds to the action (default: the
endpoint function's name) and the resource: by default the method and the
request URL (``METHOD scheme://host/path`` plus ``?query``), and for ``POST``,
``PUT`` and ``PATCH``, and ``DELETE`` with a body, the body too
(``METHOD <url>#sha256:<hex>``, see :func:`vouch.guard.http_resource`).
``bind_body=False`` leaves the body out; ``resource=`` gives a string or a
function of the request instead.

Scheme and host come from the ASGI scope, so put the app behind a proxy that
sets them (as Starlette's ``ProxyHeadersMiddleware`` does).

A refusal is an ``HTTPException`` with the refusal JSON as ``detail``: 401
when the caller is not established (no credential, untrusted issuer, did not
verify, already used, revoked or suspended), 403 when it is established but
not allowed (wrong call, the rules, freshness), 503 when the guard could not
answer (busy, status or replay store unavailable), and 413 for a header or
bound body over ``credential.maxBytes``.
"""

from __future__ import annotations

from typing import Any, Callable, Optional, Union

from vouch.guard._engine import (
    DETAIL_STORE_UNAVAILABLE,
    DETAIL_TOO_LARGE,
    REASON_ALREADY_USED,
    REASON_BUSY,
    REASON_BUSY_ISSUER,
    REASON_DID_NOT_VERIFY,
    REASON_GRANT_REVOKED,
    REASON_GRANT_STATUS_UNAVAILABLE,
    REASON_GRANT_SUSPENDED,
    REASON_NO_CREDENTIAL,
    REASON_REVOKED,
    REASON_STATUS_UNAVAILABLE,
    REASON_SUSPENDED,
    REASON_UNTRUSTED_ISSUER,
    Call,
    Decision,
    Guard,
)
from vouch.guard._resource import BODY_BOUND_METHODS, http_resource

try:
    from fastapi import HTTPException
    from starlette.requests import Request
except ImportError as exc:  # pragma: no cover - optional dependency
    raise ImportError(
        'vouch.guard.fastapi needs FastAPI: pip install "vouch-protocol[fastapi]"'
        f" (import error: {exc})"
    ) from exc

__all__ = ["RouteGuard", "status_for"]

_UNAUTHENTICATED = frozenset(
    (
        REASON_NO_CREDENTIAL,
        REASON_UNTRUSTED_ISSUER,
        REASON_DID_NOT_VERIFY,
        REASON_ALREADY_USED,
        REASON_REVOKED,
        REASON_SUSPENDED,
        REASON_GRANT_REVOKED,
        REASON_GRANT_SUSPENDED,
    )
)
_UNAVAILABLE = frozenset(
    (REASON_BUSY, REASON_BUSY_ISSUER, REASON_STATUS_UNAVAILABLE, REASON_GRANT_STATUS_UNAVAILABLE)
)

ResourceSpec = Union[None, str, Callable[[Request], str]]


def status_for(decision: Decision) -> int:
    """The HTTP status a refusal maps to."""
    if decision.reason in _UNAVAILABLE or decision.detail == DETAIL_STORE_UNAVAILABLE:
        return 503
    if decision.reason == REASON_NO_CREDENTIAL and decision.detail == DETAIL_TOO_LARGE:
        return 413
    if decision.reason in _UNAUTHENTICATED:
        return 401
    return 403


class RouteGuard:
    """Makes FastAPI dependencies from one :class:`Guard`.

    Args:
      guard: the guard that decides.
      header: the request header that carries the credential.
      voucher_header: the request header that carries a SessionVoucher.
      peer_certificate: a :class:`vouch.identity.spiffe.PeerCertificate`. With
        it, each request's mTLS peer SPIFFE ID is read from the verified client
        certificate the server reports in the ASGI ``tls`` extension (never from
        a header). The certificate must chain to the bundle of the trust domain
        its own SPIFFE ID names. The ID is then passed to the guard, which
        checks it when built with ``spiffe=``. Off unless given.
    """

    def __init__(
        self,
        guard: Guard,
        *,
        header: str = "Vouch-Credential",
        voucher_header: str = "Vouch-Session-Voucher",
        peer_certificate: Optional[Any] = None,
    ) -> None:
        if not isinstance(guard, Guard):
            raise TypeError("RouteGuard takes a vouch.guard.Guard")
        if peer_certificate is not None and not callable(
            getattr(peer_certificate, "read_or_none", None)
        ):
            raise TypeError("peer_certificate must be a vouch.identity.spiffe.PeerCertificate")
        self.peer_certificate = peer_certificate
        self.guard = guard
        self.header = header
        self.voucher_header = voucher_header

    def __call__(
        self,
        action: Optional[str] = None,
        resource: ResourceSpec = None,
        *,
        bind_body: bool = True,
    ) -> Callable[..., Any]:
        """A dependency: the verified passport, or an ``HTTPException``."""

        async def dependency(request: Request) -> Any:
            decision = await self.check_request(
                request, action=action, resource=resource, bind_body=bind_body
            )
            if not decision.allowed:
                name = action or _endpoint_name(request)
                raise HTTPException(status_code=status_for(decision), detail=decision.refusal(name))
            return decision.passport

        return dependency

    async def check_request(
        self,
        request: Request,
        *,
        action: Optional[str] = None,
        resource: ResourceSpec = None,
        bind_body: bool = True,
    ) -> Decision:
        """Decide one request (for a plain Starlette or ASGI app)."""
        limit = self.guard.policy.credential.max_bytes
        name = action or _endpoint_name(request)
        credential = request.headers.get(self.header)
        if credential is not None and len(credential.encode("utf-8", "surrogateescape")) > limit:
            return Decision(False, REASON_NO_CREDENTIAL, DETAIL_TOO_LARGE)
        voucher = _voucher(request.headers.get(self.voucher_header), limit)
        try:
            value = await self._resource(request, resource, bind_body, limit)
            error = None
        except _TooLarge:
            return Decision(False, REASON_NO_CREDENTIAL, DETAIL_TOO_LARGE)
        except Exception as exc:  # noqa: BLE001 - refused as not canonical
            value, error = "", type(exc).__name__
        call = Call(
            name,
            value,
            transport="http",
            session_voucher=voucher,
            log_resource=f"{request.method} {request.url.path}",
            resource_error=error,
            peer_spiffe_id=(
                self.peer_certificate.read_or_none(request.scope)
                if self.peer_certificate is not None
                else None
            ),
        )
        return await self.guard.acheck(credential, call)

    async def _resource(
        self, request: Request, resource: ResourceSpec, bind_body: bool, limit: int
    ) -> str:
        if isinstance(resource, str):
            return resource
        if resource is not None:
            value = resource(request)
            if not isinstance(value, str) or not value:
                raise ValueError("resource= must give a non-empty string")
            return value
        url = request.url
        base = f"{url.scheme}://{url.netloc}{url.path}" + (f"?{url.query}" if url.query else "")
        if not bind_body or request.method.upper() not in BODY_BOUND_METHODS:
            return f"{request.method.upper()} {base}"
        declared = request.headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > limit:
            raise _TooLarge()
        body = getattr(request, "_body", None)
        if body is None:
            chunks = []
            size = 0
            async for chunk in request.stream():
                size += len(chunk)
                if size > limit:
                    raise _TooLarge()
                chunks.append(chunk)
            body = b"".join(chunks)
            request._body = body  # the endpoint reads the same bytes
        if len(body) > limit:
            raise _TooLarge()
        return http_resource(request.method, base, body)


class _TooLarge(Exception):
    pass


def _endpoint_name(request: Request) -> str:
    endpoint = request.scope.get("endpoint")
    return getattr(endpoint, "__name__", None) or request.url.path


def _voucher(text: Optional[str], limit: int) -> Any:
    if not text or len(text) > limit:
        return None
    import json

    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None
