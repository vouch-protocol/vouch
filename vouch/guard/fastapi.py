"""FastAPI and Starlette adapter: a route runs only with a credential for it.

::

    from fastapi import Depends, FastAPI
    from vouch.guard.fastapi import RouteGuard

    app = FastAPI()
    route_guard = RouteGuard()      # one per app; reads vouch-policy.json

    @app.post("/charge")
    async def charge(passport = Depends(route_guard(action="charge"))):
        return {"agent": passport.issuer}

The credential comes in the ``Vouch-Credential`` header (a LivePass
in ``Vouch-Live-Pass``, and the session proof of a call under a card counted
at a vitals service in ``Vouch-Session-Proof``), and a request that sends two
credentials there is refused. Many web servers take no header over 8 or 16 KB,
and a call under a job card is larger than 8 KB. So a ``POST``, ``PUT``,
``PATCH`` or ``DELETE`` with a JSON body may carry all three there instead, as
objects in one member at the top::

    {"vouchProtocol": {"credential": {...}, "livePass": {...}, "sessionProof": {...}},
     "amount": 5}

The credential then signs the body without that member, in its canonical form
(give :func:`vouch.guard.http_resource` the body as a dict). The route's code
gets the body as it was sent, with that member in it. The whole body may be
``credential.maxBytes`` long. A request with ``vouchProtocol`` in its body and
one of the three headers too is refused.

On a route with ``resource=`` or ``bind_body=False`` the signature does not
cover the body, and the guard does not look in it: only the headers count, and
nobody has checked a ``vouchProtocol`` member in the body. The answer of
:meth:`RouteGuard.check_request` says so (``looked_in_body`` is False). Write
``body_credential=True`` to take a credential from the body there too. The
guard then reads every body to its end, and refuses one that is not plain JSON
or is over the limit, a body sent with a ``GET``, and a request that uses both
places.

The call binds to the action (default: the
endpoint function's name) and the resource: by default the method and the
request URL (``METHOD scheme://host/path`` plus ``?query``), and for ``POST``,
``PUT`` and ``PATCH``, and ``DELETE`` with a body, the body too
(``METHOD <url>#sha256:<hex>``, see :func:`vouch.guard.http_resource`).
``bind_body=False`` leaves the body out. ``resource=`` gives what the request
acts on instead: text such as ``"reports"``, a template filled from the route's
path parameters (``"reports/{name}"`` on ``/reports/{name}``), or a function of
the request.

The path and query are the ones the client sent (the ASGI scope's
``raw_path`` and ``query_string``), in one form that the TypeScript guard
signs too, and the path must decode to the one the router reads, so a
credential covers the route that runs. The path is the whole path the client
asked for, also under a mounted app or behind uvicorn's ``--root-path``
(uvicorn 0.26 or newer). In that form each escape is in upper case, an
escaped letter, digit, ``-``, ``.``, ``_`` or ``~`` is written plain, and a
space, a quote or a letter outside ASCII is escaped: a client that sends
``/files/my%20report``, ``/files/my%20%72eport`` or ``/files/my report``
signs ``GET https://api.example/files/my%20report``.
:func:`vouch.guard.http_resource` writes a URL that way.
The host is the ``Host`` header, which must be a plain host and an optional
port, such as ``api.example.com``, ``127.0.0.1:8080`` or ``[::1]:8080``. It
must be in the one form a URL parser writes: lower case, an IPv6 address in
its short form, an IPv4 address as four decimal numbers (``127.0.0.1``, not
``127.1``), and a port without leading zeros that leaves out the scheme's
default port (``api.example.com``, not ``api.example.com:443`` on https).
The guard signs the host as it was sent. The scheme comes from the ASGI
scope. Behind a proxy, have the proxy pass the client's Host
header through (in nginx, ``proxy_set_header Host $host;``), and run uvicorn
with ``--proxy-headers`` so that the scheme is the client's.

A request is refused as ``invalid resource`` before the route runs, whatever
the route's ``resource=``, when its Host header holds anything more than a
host and a port (or it has two), when its path holds an empty piece, or
when its path or query holds a piece that reads as ``.`` or ``..`` (also
escaped, with a space or control character around it, or cut at a ``;``).
On a route that signs the body for POST, PUT, PATCH and DELETE (the
default), a request with another method, such as GET, HEAD or OPTIONS, is
refused when it carries a body: its headers say so (a ``Content-Length``
other than 0, or a ``Transfer-Encoding``), or a byte of it arrives, as an
HTTP/2 server may send one with neither header. Its credential covers no
body; an empty one stays readable by the route.

The guard needs FastAPI 0.115.3 or newer (Starlette 0.40 or newer), where
the ASGI ``path`` is the whole path under a mount too, and a mount hands
its sub-app the rest of the path it matched. Building a :class:`RouteGuard`
on an older Starlette stops with the command to upgrade.

A refusal is an ``HTTPException`` with the refusal JSON as ``detail``: 401
when the caller is not established (no credential, one that cannot be read,
untrusted issuer, did not verify, already used, revoked or suspended), 403 when it is established but
not allowed (wrong call, the rules, freshness), 503 when the guard could not
answer (busy, status or replay store unavailable), and 413 for a header or
bound body over ``credential.maxBytes``. The refusal JSON ends with ``help``:
what the caller can do next, in one or two plain sentences (left out for a
reason the help table does not know). A refused chain of grants, or a credential
used again, has ``code`` right before it: one fixed word.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from concurrent.futures import Future
from concurrent.futures import TimeoutError as FutureTimeout
from copy import copy
from typing import Any, Callable, Dict, Optional, Set, Tuple, Union

from vouch import _corecall
from vouch._template import (
    TemplateError,
    check_resource,
    field_names,
    fill_template,
    names_no_argument,
    other_spelling,
)
from vouch.guard._engine import (
    REASON_AUDIT_NOT_WRITTEN,
    DETAIL_STORE_UNAVAILABLE,
    DETAIL_TOO_LARGE,
    REASON_ALREADY_USED,
    REASON_BODY_TOO_LARGE,
    REASON_BUSY,
    REASON_BUSY_ISSUER,
    REASON_DID_NOT_VERIFY,
    REASON_GRANT_REVOKED,
    REASON_GRANT_STATUS_UNAVAILABLE,
    REASON_GRANT_SUSPENDED,
    REASON_NO_CREDENTIAL,
    REASON_NOT_READABLE,
    REASON_REVOKED,
    REASON_STATUS_UNAVAILABLE,
    REASON_SUSPENDED,
    REASON_UNTRUSTED_ISSUER,
    Call,
    Decision,
    Guard,
)
from vouch.guard._headers import joined_value
from vouch.guard._peer import check_peer_reader
from vouch.guard._resource import (
    BODY_BOUND_METHODS,
    BROKEN_ESCAPE,
    DETAIL_BODY_MISSING,
    DETAIL_BODY_TYPE,
    DETAIL_METHOD_HEADER,
    DETAIL_TARGET,
    DETAIL_BODY_NOT_JSON,
    DETAIL_BODY_NOT_READ,
    DETAIL_TWO_PLACES,
    DETAIL_TOO_MANY,
    DETAIL_UNSIGNED_BODY,
    SESSION_PROOF_HEADER,
    STAR_FROM_FUNCTION,
    http_resource,
    names_another_method,
    request_url,
    resource_problem,
)
from vouch.policy.rules import REASON_INVALID_RESOURCE

try:
    from fastapi import HTTPException
    from starlette.requests import Request

    from vouch.guard._route_amount import (
        GUARD,
        MissingBody,
        Place,
        Reading,
        TooLarge,
        TooManyParts,
        UnreadableBody,
        amount_name,
        carries_body,
        find_place,
        read_json,
        too_many_parts,
    )
except ImportError as exc:  # pragma: no cover - optional dependency
    raise ImportError(
        'vouch.guard.fastapi needs FastAPI: pip install "vouch-protocol[fastapi]"'
        f" (import error: {exc})"
    ) from exc

__all__ = ["RouteGuard", "status_for"]

logger = logging.getLogger("vouch.guard")

#: How long, in seconds, a thread of the guard waits for a route's validators.
_LONGEST_READ = 60

_UNAUTHENTICATED = frozenset(
    (
        REASON_NO_CREDENTIAL,
        REASON_NOT_READABLE,
        REASON_UNTRUSTED_ISSUER,
        REASON_DID_NOT_VERIFY,
        REASON_ALREADY_USED,
        REASON_REVOKED,
        REASON_SUSPENDED,
        REASON_GRANT_REVOKED,
        REASON_GRANT_SUSPENDED,
    )
)
#: The server could not answer now (a refusal it would give again later may
#: pass), including a required audit entry it could not write.
_UNAVAILABLE = frozenset(
    (
        REASON_BUSY,
        REASON_BUSY_ISSUER,
        REASON_STATUS_UNAVAILABLE,
        REASON_GRANT_STATUS_UNAVAILABLE,
        REASON_AUDIT_NOT_WRITTEN,
    )
)

ResourceSpec = Union[None, str, Callable[[Request], str]]

#: The oldest Starlette whose ASGI ``path`` is the whole path the client
#: asked for, under a mount too, and whose mounts hand a sub-app the rest of
#: the path they matched. Before 0.35 a mount moved its prefix out of the
#: path, and before 0.39.1 a sub-app cut the prefix off by a pattern made
#: from it. FastAPI 0.115.3 is the first that asks for Starlette 0.40.
_OLDEST_STARLETTE = (0, 40)
_TOO_OLD = (
    "This version of Vouch Protocol needs FastAPI 0.115.3 or newer. "
    'Run: pip install -U "fastapi>=0.115.3"'
)


def _check_starlette() -> None:
    """Stop when the installed Starlette is older than 0.40, or its version
    cannot be read.

    Raises:
      RuntimeError: with the command that upgrades it.
    """
    import starlette

    found = re.match(r"(\d+)\.(\d+)", str(getattr(starlette, "__version__", "")))
    if found is None or (int(found.group(1)), int(found.group(2))) < _OLDEST_STARLETTE:
        raise RuntimeError(_TOO_OLD)


def status_for(decision: Decision) -> int:
    """The HTTP status a refusal maps to."""
    if decision.reason in _UNAVAILABLE or decision.detail == DETAIL_STORE_UNAVAILABLE:
        return 503
    if decision.reason == REASON_BODY_TOO_LARGE or (
        decision.reason == REASON_NOT_READABLE and decision.detail == DETAIL_TOO_LARGE
    ):
        return 413
    if decision.reason in _UNAUTHENTICATED:
        return 401
    return 403


class RouteGuard:
    """Makes FastAPI dependencies from one :class:`Guard`.

    Args:
      guard: the :class:`Guard` that decides. Leave it out to make one from the
        policy file (``VOUCH_POLICY``, else ``./vouch-policy.json``).
      header: the request header that carries the credential.
      live_pass_header: the request header that carries a LivePass.
      peer_certificate: a :class:`vouch.identity.spiffe.PeerCertificate`. With
        it, each request's mTLS peer SPIFFE ID is read from the verified client
        certificate the server reports in the ASGI ``tls`` extension (never from
        a header). The certificate must chain to the bundle of the trust domain
        its own SPIFFE ID names. The ID is then passed to the guard, which
        checks it when built with ``spiffe=``. Off unless given.

    Raises:
      RuntimeError: the installed Starlette is older than 0.40 (FastAPI
        older than 0.115.3). The message gives the command that upgrades it.
    """

    def __init__(
        self,
        guard: Optional[Guard] = None,
        *,
        header: str = "Vouch-Credential",
        live_pass_header: str = "Vouch-Live-Pass",
        peer_certificate: Optional[Any] = None,
    ) -> None:
        _check_starlette()
        if guard is None:
            guard = Guard()
        if not isinstance(guard, Guard):
            raise TypeError("RouteGuard takes a vouch.guard.Guard")
        guard._needs_target()
        self.peer_certificate = check_peer_reader(guard, peer_certificate)
        self.guard = guard
        self.header = header
        self.live_pass_header = live_pass_header
        self._advised: Set[Any] = set()

    def __call__(
        self,
        action: Optional[str] = None,
        resource: ResourceSpec = None,
        *,
        bind_body: bool = True,
        amount: Optional[str] = None,
        body_has_no_amount: bool = False,
        body_credential: bool = False,
    ) -> Callable[..., Any]:
        """A dependency: the verified passport, or an ``HTTPException``.

        ``resource`` says what a request acts on, as a template filled from the
        route's path parameters or a function of the request. Leave it out and
        a credential is for the whole request: method, URL and body. A
        function should read ``request.path_params`` or
        ``request.scope["path"]``. A request whose ``request.url`` reads
        another path or query than the router's (Starlette builds it from the
        decoded path, so an escaped ``?`` or ``#`` in the path moves what
        follows) is refused on such a route.
        ``amount`` names the path parameter, the query parameter or the member
        of the JSON body that holds what a request spends, so that a spending
        cap (``maxSpend``) in the caller's grant holds for it. The guard reads
        it where the route does, and refuses a request that does not say it
        there once, as a number, or that says it somewhere else too. A name
        that differs only in letter case counts as said too, and so does one
        such as ``order[total]`` or ``order.total``. For a route that takes the
        request itself and declares nothing, a plain name is the path parameter
        of that name, or else a member of the JSON body, or of the query for a
        method that carries no body, such as GET. To say the place
        yourself, write ``"path:total"``, ``"body:total"`` or ``"query:total"``.
        On such a route, the guard logs once for each action and place when it
        reads a plain name outside the path, with the line to write.
        A route that reads the query of a POST by hand needs the last one.
        Beside an amount in the URL, a body the guard cannot look into, such as
        an upload, is refused, as it could say another one. Write
        ``body_has_no_amount=True`` when the route never takes the amount from
        its body. A plain name is then never looked for there.
        To count what the route gets, it fills the argument that holds the
        amount with the route's own models, once more than FastAPI does, and
        only after the caller's signature and permission are checked. The
        amount is a member at the top of the body, not one inside another. One
        that a function in ``Depends()`` changes counts as the request says it.

        ``body_credential=True`` takes a credential from the JSON body on a
        route with ``resource`` or ``bind_body=False`` too, as any other route
        does. Such a route refuses a body that is not plain JSON. New in 5.1.0.

        A route that takes a form or an upload needs ``resource`` or
        ``bind_body=False``: FastAPI has read the body before the guard runs.

        Raises:
          ValueError: a ``resource`` template that could not work.
          TypeError: ``resource`` is not text or a function of the request, or
            ``amount`` is not a name.
        """
        check_resource(resource, None, action or "route")
        if amount is not None and (not isinstance(amount, str) or not amount_name(amount)):
            raise TypeError(
                "amount= takes the name of a path or query parameter, or of a JSON body member"
            )

        async def dependency(request: Request) -> Any:
            decision, spends = await self._check(
                request, action, resource, bind_body, amount, body_has_no_amount, body_credential
            )
            if not decision.allowed:
                if spends is not None and spends.problem is not None:
                    # Signed, but not a request this route takes: it says why, as
                    # it does without the guard.
                    raise spends.problem
                name = action or _endpoint_name(request)
                raise HTTPException(status_code=status_for(decision), detail=decision.refusal(name))
            return decision.passport

        setattr(dependency, GUARD, dependency)
        return dependency

    async def check_request(
        self,
        request: Request,
        *,
        action: Optional[str] = None,
        resource: ResourceSpec = None,
        bind_body: bool = True,
        amount: Optional[str] = None,
        body_has_no_amount: bool = False,
        body_credential: bool = False,
    ) -> Decision:
        """Decide one request (for a plain Starlette or ASGI app).

        ``looked_in_body`` in the answer says whether the guard looked for a
        credential in the body. See ``body_credential`` in :meth:`__call__`.

        ``amount`` says where the amount is: ``"path:total"``, ``"body:total"``
        or ``"query:total"``. A plain name is a path parameter, or else a member
        of the JSON body, or of the query for a method that carries no body,
        such as GET. The guard logs once when it reads one outside the path.

        Raises:
          ValueError: a ``resource`` template that could not work, or that
            names something the route has no path parameter for. Or ``amount``
            names something the route does not read, or reads in two places.
        """
        checked = await self._check(
            request, action, resource, bind_body, amount, body_has_no_amount, body_credential
        )
        return checked[0]

    async def _check(
        self,
        request: Request,
        action: Optional[str],
        resource: ResourceSpec,
        bind_body: bool,
        amount: Optional[str],
        body_has_no_amount: bool,
        body_credential: bool,
    ) -> Tuple[Decision, Optional[Reading]]:
        """The decision on one request, and how its amount was read."""
        name = action or _endpoint_name(request)
        check_resource(resource, request.path_params, name)

        def early(refused: Decision) -> Tuple[Decision, None]:
            # Refused before the guard is asked: recorded and logged all the
            # same, with nothing of the request's text.
            shown = Call(name, "", transport="http", log_args="")
            return self.guard._refused_early(refused, shown), None

        url, unreadable = request_url(request.scope)
        if url is None:
            return early(Decision(False, REASON_INVALID_RESOURCE, unreadable))
        if amount is not None and BROKEN_ESCAPE.search(request.scope.get("query_string") or b""):
            # The amount may be in the query, and readers differ about it.
            return early(Decision(False, REASON_INVALID_RESOURCE, DETAIL_TARGET))
        if names_another_method(request.scope):
            return early(Decision(False, REASON_INVALID_RESOURCE, DETAIL_METHOD_HEADER))
        if callable(resource) and not _url_reads_as_routed(request):
            # The function may read request.url, which Starlette builds from
            # the decoded path and reads again.
            return early(Decision(False, REASON_INVALID_RESOURCE, DETAIL_TARGET))
        in_body = request.method.upper() in BODY_BOUND_METHODS
        may_hold_one = amount is not None and not body_has_no_amount
        if amount is not None and too_many_parts(request.scope.get("query_string") or b""):
            return early(Decision(False, REASON_INVALID_RESOURCE, DETAIL_TOO_MANY))
        if (
            ((resource is None and bind_body) or may_hold_one or body_credential)
            and not in_body
            and await _has_body(request)
        ):
            # The credential for this method covers no body, while the route
            # may still read the one that came. Or many servers and libraries
            # drop it, so that nobody can tell what it says.
            return early(Decision(False, REASON_INVALID_RESOURCE, DETAIL_UNSIGNED_BODY))
        limit = self.guard.policy.credential.max_bytes
        credential = joined_value(request.headers.getlist(self.header))
        if credential is not None and len(credential.encode("utf-8", "surrogateescape")) > limit:
            return early(Decision(False, REASON_NOT_READABLE, DETAIL_TOO_LARGE))
        live_pass = _live_pass(joined_value(request.headers.getlist(self.live_pass_header)), limit)
        session_proof = _live_pass(
            joined_value(request.headers.getlist(SESSION_PROOF_HEADER)), limit
        )
        if resource is None and bind_body and in_body and _body_is_gone(request):
            self._say_gone(name)
        signs_body = resource is None and bind_body and in_body
        rest: Optional[bytes] = None
        # Where the signature does not cover the body, it may be an upload of
        # any size, which the route reads for itself. So there the guard looks
        # only when the route says so, and then at the whole body.
        whole = in_body and body_credential and not signs_body
        if in_body and not signs_body and not whole and credential is None:
            return early(Decision(False, REASON_NO_CREDENTIAL, DETAIL_BODY_NOT_READ))
        if whole and _body_is_gone(request):
            return early(Decision(False, REASON_INVALID_RESOURCE, DETAIL_BODY_MISSING))
        looks = whole or (signs_body and not _body_is_gone(request))
        if looks:
            try:
                sent_body = await _body(request, limit)
            except TooLarge:
                return early(Decision(False, REASON_BODY_TOO_LARGE))
            if whole and not sent_body and carries_body(request):
                return early(Decision(False, REASON_INVALID_RESOURCE, DETAIL_BODY_MISSING))
            packed = request.headers.get("content-encoding", "").strip(" \t").lower()
            if whole and packed not in ("", "identity"):
                return early(Decision(False, REASON_NOT_READABLE, DETAIL_BODY_NOT_JSON))
            found = _body_proofs(sent_body, whole)
            if found.get("problem") is not None:
                return early(Decision(False, REASON_NOT_READABLE, found["problem"]))
            proofs = found["proofs"]
            if proofs is not None:
                names = (self.header, self.live_pass_header, SESSION_PROOF_HEADER)
                if any(name in request.headers for name in names):
                    return early(Decision(False, REASON_NOT_READABLE, DETAIL_TWO_PLACES))
                credential = proofs.get("credential")
                live_pass, session_proof = proofs.get("livePass"), proofs.get("sessionProof")
                rest = found["rest"].encode("utf-8")
        try:
            value = await self._resource(request, url, resource, bind_body, limit, rest)
            error = None
        except TooLarge:
            return early(Decision(False, REASON_BODY_TOO_LARGE))
        except Exception as exc:  # noqa: BLE001 - refused as not canonical
            value, error = "", resource_problem(exc)
        if resource is None and bind_body and in_body and error is None:
            if not await _body(request, limit) and carries_body(request):
                # Something in front of the guard read it and passed none on.
                return early(Decision(False, REASON_INVALID_RESOURCE, DETAIL_BODY_MISSING))
        spends = None
        if amount is not None:
            place = find_place(request, amount, name)
            try:
                sent = await read_json(
                    request, place, lambda: _body(request, limit), body_has_no_amount
                )
            except TooLarge:
                return early(Decision(False, REASON_BODY_TOO_LARGE))
            except TooManyParts:
                return early(Decision(False, REASON_INVALID_RESOURCE, DETAIL_TOO_MANY))
            except MissingBody:
                return early(Decision(False, REASON_INVALID_RESOURCE, DETAIL_BODY_MISSING))
            except UnreadableBody:
                return early(Decision(False, REASON_INVALID_RESOURCE, DETAIL_BODY_TYPE))
            spends = Reading(request, amount, place, sent)
            self._say_where(name, amount_name(amount), place, spends)
        if resource is not None and bind_body and in_body:
            self._say_unsigned(name)
        if names_no_argument(resource, request.path_params):
            self._say_fixed(name, resource, sorted(request.path_params))
        call = Call(
            name,
            value,
            transport="http",
            live_pass=live_pass,
            session_proof=session_proof,
            log_resource=f"{request.method} {request.scope['path']}",
            resource_error=error,
            amount=None if spends is None else _in_this_loop(spends),
            peer_spiffe_id=(
                self.peer_certificate.read_or_none(request.scope)
                if self.peer_certificate is not None
                else None
            ),
        )
        decision = copy(await self.guard.acheck(credential, call))
        object.__setattr__(decision, "looked_in_body", looks)
        if spends is not None and spends.unsaid:
            self._say_unsaid(name, spends.unsaid)
        if spends is not None and spends.looked:
            self._say_looked(name, amount_name(amount or ""), spends.looked)
        if spends is not None and spends.found and not place.guessed:
            self._say_found(name, amount_name(amount or ""), spends.found)
        return decision, spends

    def _say_unsaid(self, name: str, why: str) -> None:
        """Tell the owner, once for each route, why an amount did not count."""
        if (name, why) not in self._advised and len(self._advised) < 1000:
            self._advised.add((name, why))
            logger.warning(
                "Vouch Protocol: a request for %s %s, so it is refused. The route also takes the "
                "Request, or a body of any shape, and may read it there in another way. Have "
                "callers send the amount as it is spent, or write the name they send in amount=",
                name,
                why,
            )

    def _say_unsigned(self, name: str) -> None:
        """Tell the owner, once for each route, what ``resource=`` leaves out."""
        if name not in self._advised and len(self._advised) < 1000:
            self._advised.add(name)
            logger.warning(
                "Vouch Protocol: a signature for %s covers its resource and not the request's "
                "body or query. Leave resource out, and it covers the whole request",
                name,
            )

    def _say_fixed(self, name: str, resource: str, params: Any) -> None:
        """Tell the owner, once for each route, that its template names none
        of the route's path parameters."""
        key = (name, "fixed", resource)
        if key not in self._advised and len(self._advised) < 1000:
            self._advised.add(key)
            first = params[0] if params else "name"
            logger.warning(
                "Vouch Protocol: the resource %r for %s names none of the route's path "
                "parameters (%s), so one signature covers the route whatever they hold. "
                "Name one in it, such as %r",
                resource,
                name,
                ", ".join(params),
                f"{resource}/{{{first}}}",
            )

    def _say_gone(self, name: str) -> None:
        """Tell the owner, once for each route, why a form is always refused."""
        if (name, "gone") not in self._advised and len(self._advised) < 1000:
            self._advised.add((name, "gone"))
            logger.warning(
                "Vouch Protocol: a request for %s is a form, which FastAPI reads before the guard "
                "can compare it with the signature, so it is refused. Say what a request acts on "
                "with resource=, or write bind_body=False to have the signature cover its method "
                "and URL",
                name,
            )

    def _say_found(self, name: str, amount: str, found: str) -> None:
        """Tell the owner, once for each action and place, where the guard read a
        plain name that the route does not declare, and how to say the place."""
        if (name, amount, found) in self._advised or len(self._advised) >= 1000:
            return
        self._advised.add((name, amount, found))
        here, other = ("query", "body") if found == "query" else ("body", "query")
        logger.warning(
            "Vouch Protocol: the guard reads %s for %s from the %s, because a plain name does not "
            'say where it is. If the route reads it there, write amount="%s:%s". If not, write '
            'amount="%s:%s" or amount="path:%s"',
            *(amount, name, found, here, amount, other, amount, amount),
        )

    def _say_where(self, name: str, amount: str, place: Place, spends: Reading) -> None:
        """Tell the owner, once for each route that reads the request by hand,
        where the guard looks for the amount, when that may be the wrong place."""
        found = spends.elsewhere
        if not (found or place.guessed) or (name, found) in self._advised:
            return
        if len(self._advised) >= 1000:
            return
        self._advised.add((name, found))
        here = f"the guard reads {amount} from the JSON body"
        if found == "form":
            said = f"a request for {name} is a form, and {here}. Put the amount in the URL"
        elif found is None:
            said = (
                f"{name} declares no argument called {amount}, so {here}, by that name. If the "
                f'route reads it there, write amount="body:{amount}". If not, write '
                f'amount="query:{amount}" or amount="path:{amount}"'
            )
        else:
            said = (
                f"a request for {name} says {amount} in its query, and {here}. If the route reads "
                f'the query, write amount="query:{amount}"'
            )
        logger.warning("Vouch Protocol: %s", said)

    def _say_looked(self, name: str, amount: str, looked: str) -> None:
        """Tell the owner, once for each route, where the guard looked for a
        plain name that it did not find."""
        if (name, looked) not in self._advised and len(self._advised) < 1000:
            self._advised.add((name, looked))
            logger.warning(
                "Vouch Protocol: a request for %s does not say %s once, as a number, where the "
                "guard looks, so it is refused. It looked in %s. Say where it is: write "
                'amount="path:%s", amount="query:%s" or amount="body:%s"',
                name,
                amount,
                looked,
                amount,
                amount,
                amount,
            )

    async def _resource(
        self,
        request: Request,
        url: str,
        resource: ResourceSpec,
        bind_body: bool,
        limit: int,
        rest: Optional[bytes] = None,
    ) -> str:
        """What the credential must name. By default the method and ``url``,
        the request's address as :func:`request_url` reads it, and the body
        for the methods that bind one. ``rest`` is the body without the proofs
        it carried."""
        if isinstance(resource, str):
            if not field_names(resource):
                return resource
            for field in field_names(resource):
                other = other_spelling(field, request.path_params)
                if other is not None:
                    raise TemplateError(
                        f"the argument '{other}' differs from {{{field}}} only in letter case"
                    )
            return fill_template(resource, dict(request.path_params))
        if resource is not None:
            value = resource(request)
            if not isinstance(value, str) or not value:
                raise ValueError("resource= must give a non-empty string")
            if "*" in value:
                # A function's result is one name, as a filled template is.
                raise TemplateError(STAR_FROM_FUNCTION)
            return value
        if not bind_body or request.method.upper() not in BODY_BOUND_METHODS:
            return f"{request.method.upper()} {url}"
        if rest is None:
            rest = await _body(request, limit)
        return http_resource(request.method, url, rest)


async def _has_body(request: Request) -> bool:
    """Whether a body came with the request: its headers say so, or a byte of
    it arrives. An HTTP/2 or HTTP/3 server may hand over a body with neither
    ``Content-Length`` nor ``Transfer-Encoding``, so it is read until its end
    or its first byte. An empty one stays readable by the route."""
    if carries_body(request):
        return True
    body = getattr(request, "_body", None)
    if body is not None:
        return bool(body)
    if getattr(request, "_stream_consumed", False):
        # Read before the guard, as FastAPI reads a form: what the route sees.
        return bool(getattr(request, "_form", None))
    async for chunk in request.stream():
        if chunk:
            return True
    request._body = b""  # the endpoint reads the same, empty body
    return False


def _body_is_gone(request: Request) -> bool:
    """Whether the body was read before the guard, as FastAPI does with a form."""
    return getattr(request, "_stream_consumed", False) and not hasattr(request, "_body")


def _in_this_loop(spends: Reading) -> Callable[[], Any]:
    """``spends`` for the guard's own threads, run where FastAPI runs a route's
    validators: in the event loop."""
    loop = asyncio.get_running_loop()

    def wait() -> Any:
        read: Future[Any] = Future()

        def run() -> None:
            try:
                read.set_result(spends())
            except BaseException as exc:  # noqa: BLE001 - raised in the thread that waits
                read.set_exception(exc)

        loop.call_soon_threadsafe(run)
        for _ in range(_LONGEST_READ):
            try:
                return read.result(1)
            except FutureTimeout:
                if read.done() or loop.is_closed():
                    raise
        raise TimeoutError("the route's validators take too long")

    return wait


async def _body(request: Request, limit: int) -> bytes:
    """The request's body, at most ``limit`` bytes of it."""
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > limit:
        raise TooLarge()
    body = getattr(request, "_body", None)
    if body is None:
        chunks = []
        size = 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > limit:
                raise TooLarge()
            chunks.append(chunk)
        body = b"".join(chunks)
        request._body = body  # the endpoint reads the same bytes
    if len(body) > limit:
        raise TooLarge()
    return body


def _body_proofs(body: bytes, whole: bool) -> Dict[str, Any]:
    """The proofs a request body carries, and the text its signature covers:
    the core's ``bodyProofs``. ``{"proofs": None}`` when it carries none. With
    ``whole``, a body that is not JSON is a problem."""
    # The core skips such a body too. This saves handing it over.
    if not whole and b"vouchProtocol" not in body and b"\\u" not in body:
        return {"proofs": None}
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return {"problem": DETAIL_BODY_NOT_JSON} if whole else {"proofs": None}
    return _corecall.call("policy_rules", {"fn": "bodyProofs", "body": text, "whole": whole})


def _url_reads_as_routed(request: Request) -> bool:
    """Whether ``request.url`` reads the same path and query as the router.

    Starlette builds ``request.url`` by writing the decoded path and the
    query into one text and reading it again, so a ``?`` or ``#`` that the
    client sent escaped in the path, or a ``#`` in the query, moves what
    follows it.
    """
    try:
        url = request.url
        query = bytes(request.scope.get("query_string") or b"").decode("utf-8")
        return url.path == request.scope["path"] and url.query == query
    except (KeyError, ValueError):
        return False


def _endpoint_name(request: Request) -> str:
    endpoint = request.scope.get("endpoint")
    return getattr(endpoint, "__name__", None) or str(request.scope.get("path", ""))


def _live_pass(text: Optional[str], limit: int) -> Any:
    if not text or len(text) > limit:
        return None
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None
