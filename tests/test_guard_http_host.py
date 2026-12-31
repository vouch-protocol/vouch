"""The FastAPI guard checks the address the router routes.

The checked path and query are the ones the router reads. The host comes from
a Host header that holds a host and an optional port and nothing else, and it
is written in one form. A request whose path or query the rules would read
differently from the router, or whose Host header holds anything more, is
refused before the route runs.
"""

from __future__ import annotations

import asyncio
import json
import socket
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

import pytest
from _guard_kit import identity, policy

from vouch._help import help_for
from vouch.guard import Guard, http_resource
from vouch.guard._resource import plain_host, request_url
from vouch.replay import MemoryReplayStore

pytest.importorskip("fastapi")

import starlette  # noqa: E402
from fastapi import Depends, FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from starlette.applications import Starlette  # noqa: E402
from starlette.requests import Request  # noqa: E402
from starlette.routing import Host, Mount  # noqa: E402

from vouch.guard.fastapi import RouteGuard  # noqa: E402

TARGET = "api"
INVALID = "invalid resource"
NOT_PLAIN_HOST = "the request's Host header is not a plain host and port"
HOST_CASE = "the request's Host header must be in lower case"
PORT_ZEROS = "the request's Host header must write its port without leading zeros"
DEFAULT_PORT = (
    "the request's Host header must leave out the default port, 80 for http and 443 for https"
)
NOT_PLAIN_TARGET = "the request target is not a plain path and query"
UNSIGNED_BODY = "a request with this method must be sent without a body"
TOO_OLD = (
    "This version of Vouch Protocol needs FastAPI 0.115.3 or newer. "
    'Run: pip install -U "fastapi>=0.115.3"'
)


@pytest.fixture(autouse=True)
def _temp_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))


def make_guard(did: str, *resources: str) -> Guard:
    allow = [{"action": "*", "resource": r} for r in (resources or ("**",))]
    return Guard(
        policy(
            {"issuers": [did]},
            [{"did": did, "allow": allow}],
            target=TARGET,
            checks={"revocation": False},
        ),
        replay_store=MemoryReplayStore(),
    )


def credential(signer: Any, resource: str, action: str = "call") -> str:
    return json.dumps(signer.sign({"action": action, "target": TARGET, "resource": resource}))


def build_app(guard: Guard, ran: List[str], **route: Any) -> FastAPI:
    """Routes behind one guard. ``ran`` records each route that ran."""
    route_guard = RouteGuard(guard)
    api = FastAPI()
    check = route_guard(action="call", **route)

    @api.get("/a/{rest:path}")
    async def read_a(rest: str, passport=Depends(check)):  # noqa: B008
        ran.append(f"a:{rest}")
        return {"route": "a", "rest": rest}

    @api.post("/a/{rest:path}")
    async def write_a(rest: str, passport=Depends(check)):  # noqa: B008
        ran.append(f"post a:{rest}")
        return {"route": "post a", "rest": rest}

    @api.get("/b/{rest:path}")
    async def read_b(rest: str, passport=Depends(check)):  # noqa: B008
        ran.append(f"b:{rest}")
        return {"route": "b", "rest": rest}

    @api.get("/items")
    async def items(page: Optional[str] = None, passport=Depends(check)):  # noqa: B008
        ran.append(f"items:{page}")
        return {"route": "items", "page": page}

    return api


def asgi_call(
    app: Any,
    path: str,
    headers: Sequence[Tuple[bytes, bytes]],
    *,
    method: str = "GET",
    query: bytes = b"",
    body: bytes = b"",
    scheme: str = "http",
    server: Optional[Tuple[str, Optional[int]]] = ("testserver", 80),
    http_version: str = "1.1",
    length: bool = True,
) -> Tuple[int, Any]:
    """Run one request through the app with an ASGI scope written by hand, so
    the path, query and headers are exactly what a server hands over. With
    ``length=False`` no Content-Length header is sent, as an HTTP/2 server
    may hand over a body."""
    scope: Dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": http_version,
        "method": method,
        "scheme": scheme,
        "path": path,
        "raw_path": path.encode("utf-8", "surrogateescape"),
        "query_string": query,
        "root_path": "",
        "headers": list(headers)
        + ([(b"content-length", str(len(body)).encode())] if length else []),
        "client": ("127.0.0.1", 50000),
        "server": server,
    }
    sent: List[Dict[str, Any]] = []

    async def receive() -> Dict[str, Any]:
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(message: Dict[str, Any]) -> None:
        sent.append(message)

    asyncio.run(app(scope, receive, send))
    answer = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return sent[0]["status"], json.loads(answer) if answer else None


def reason(answer: Any) -> Optional[str]:
    detail = answer.get("detail") if isinstance(answer, dict) else None
    return detail.get("reason") if isinstance(detail, dict) else None


def refusal_detail(answer: Any) -> Optional[str]:
    detail = answer.get("detail") if isinstance(answer, dict) else None
    return detail.get("detail") if isinstance(detail, dict) else None


def with_host(signer: Any, signed: str, host: str = "testserver") -> List[Tuple[bytes, bytes]]:
    return [(b"host", host.encode()), (b"vouch-credential", credential(signer, signed).encode())]


# ---------------------------------------------------------------------------
# A Host header that holds more than a host is refused (TestClient)
# ---------------------------------------------------------------------------


def test_a_route_outside_the_rule_is_refused():
    did, signer = identity()
    ran: List[str] = []
    client = TestClient(
        build_app(make_guard(did, "GET http://testserver/b/**"), ran),
        raise_server_exceptions=False,
    )
    r = client.get(
        "/a/x", headers={"Vouch-Credential": credential(signer, "GET http://testserver/a/x")}
    )
    assert (r.status_code, reason(r.json())) == (403, "resource outside scope")
    assert ran == []


def test_a_host_header_with_a_path_and_a_question_mark_is_refused():
    did, signer = identity()
    ran: List[str] = []
    client = TestClient(build_app(make_guard(did), ran), raise_server_exceptions=False)
    r = client.get(
        "/a/x",
        headers={
            "Host": "testserver/b/x?",
            "Vouch-Credential": credential(signer, "GET http://testserver/a/x"),
        },
    )
    assert r.status_code == 403
    assert r.json()["detail"] == {
        "error": "refused",
        "reason": INVALID,
        "tool": "call",
        "detail": NOT_PLAIN_HOST,
        "help": help_for(INVALID, NOT_PLAIN_HOST),
    }
    assert ran == []


def test_a_host_header_with_a_path_and_a_hash_is_refused():
    did, signer = identity()
    ran: List[str] = []
    client = TestClient(build_app(make_guard(did), ran), raise_server_exceptions=False)
    r = client.get(
        "/a/x",
        headers={
            "Host": "testserver/b/x#",
            "Vouch-Credential": credential(signer, "GET http://testserver/a/x"),
        },
    )
    assert (r.status_code, reason(r.json())) == (403, INVALID)
    assert ran == []


def test_a_host_header_that_ends_in_a_hash_is_refused():
    did, signer = identity()
    ran: List[str] = []
    client = TestClient(build_app(make_guard(did), ran), raise_server_exceptions=False)
    r = client.get(
        "/a/x",
        headers={
            "Host": "testserver#",
            "Vouch-Credential": credential(signer, "GET http://testserver/a/x"),
        },
    )
    assert (r.status_code, reason(r.json())) == (403, INVALID)
    assert ran == []


BAD_HOSTS = [
    "testserver/b/x?",
    "testserver/b/x#",
    "testserver/a",
    "testserver?x",
    "testserver#",
    "user@testserver",
    "testserver@other.example",
    "test\\server",
    "test server",
    "testserver ",
    "test%2eserver",
    "test%server",
    "testserver:abc",
    "testserver:80x",
    "testserver:",
    "testserver:99999",
    "testserver:0",
    "testserver:00",
    "testserver:+80",
    "",
    "[::1",
    "::1",
    "[fe80::1%25eth0]",
    "[::1]x",
    "[not-ipv6]",
    "a..b",
    ".testserver",
    "testserver, other.example",
    "testserver;other.example",
    "caf\u00e9.example",
]

#: Numbers that a URL parser reads as an IPv4 address, written in some other
#: way than four decimal numbers from 0 to 255, or not an address at all.
NOT_A_DOTTED_QUAD = [
    "127.1",
    "0x7f.1",
    "0x7f000001",
    "2130706433",
    "0177.0.0.1",
    "127.0.0.01",
    "09.1.1.1",
    "127.0.0.1.",
    "1.2.3.256",
    "1.2.3.4.5",
    "1.",
    "a.1",
    "a.0x",
    "a.0x1f",
]


#: Host headers with an upper-case letter. Both guards refuse them, with a
#: detail that says to send the host in lower case.
UPPER_CASE_HOSTS = [
    "TestServer",
    "API.example.com",
    "Api.Example.Com:80",
    "XN--CAF-DMA.example",
    "[2001:DB8::1]",
    "[::FFFF:7f00:1]",
]

#: Host headers that name a host in another form than the one a URL parser
#: writes: a long IPv6 form, or an ``xn--`` label that is not the encoded
#: form of an international name. Both guards refuse them.
NOT_ONE_FORM = [
    "[0:0::1]:8080",
    "[0:0:0:0:0:0:0:1]",
    "[2001:db8:0:0:0:0:0:1]",
    "[::ffff:127.0.0.1]",
    "[1:0:0:1:0:0:0:1]",
    "[1:0:0:2:0:0:3:4]",
    "[0:0:1:0:0:0:0:0]",
    "[::0]",
    "[0::]",
    "xn--a",
    "xn--",
    "xn--abc",
    "xn--abc-",
    "a.xn--a",
    "xn---abc",
    "xn--dca",
    "xn--e-xbb",
    "xn--ab-m1t",
    "xn--a-95a",
    "xn--jm6c",
]


@pytest.mark.parametrize("host", BAD_HOSTS + NOT_A_DOTTED_QUAD + NOT_ONE_FORM)
def test_a_host_header_that_is_not_a_plain_host_is_refused(host):
    did, signer = identity()
    ran: List[str] = []
    app = build_app(make_guard(did), ran)
    status, answer = asgi_call(
        app,
        "/a/x",
        [
            (b"host", host.encode("latin-1", "replace")),
            (b"vouch-credential", credential(signer, "GET http://testserver/a/x").encode()),
        ],
    )
    assert status == 403
    assert answer["detail"] == {
        "error": "refused",
        "reason": INVALID,
        "tool": "call",
        "detail": NOT_PLAIN_HOST,
        "help": help_for(INVALID, NOT_PLAIN_HOST),
    }
    assert ran == []


@pytest.mark.parametrize("host", UPPER_CASE_HOSTS)
def test_a_host_header_with_upper_case_is_refused_with_its_own_detail(host):
    did, signer = identity()
    ran: List[str] = []
    app = build_app(make_guard(did), ran)
    status, answer = asgi_call(app, "/a/x", with_host(signer, "GET http://testserver/a/x", host))
    assert (status, reason(answer), refusal_detail(answer)) == (403, INVALID, HOST_CASE)
    assert ran == []


def test_two_host_headers_are_refused():
    did, signer = identity()
    ran: List[str] = []
    app = build_app(make_guard(did), ran)
    cred = credential(signer, "GET http://testserver/a/x").encode()
    status, answer = asgi_call(
        app,
        "/a/x",
        [(b"host", b"testserver"), (b"host", b"other.example"), (b"vouch-credential", cred)],
    )
    assert (status, reason(answer)) == (403, INVALID)
    assert ran == []


def test_a_resource_function_route_refuses_a_host_header_with_a_path():
    did, signer = identity()
    ran: List[str] = []
    app = build_app(
        make_guard(did),
        ran,
        resource=lambda request: "app/" + request.url.path.strip("/"),
    )
    client = TestClient(app, raise_server_exceptions=False)
    r = client.get(
        "/a/x",
        headers={"Host": "testserver/b/x?", "Vouch-Credential": credential(signer, "app/a/x")},
    )
    assert (r.status_code, reason(r.json())) == (403, INVALID)
    assert ran == []


# ---------------------------------------------------------------------------
# The checked address is the routed path and query
# ---------------------------------------------------------------------------


def test_a_target_that_is_not_a_path_is_refused():
    """uvicorn with h11 hands an absolute-form target (``GET http://other/x``)
    over as the path. It is refused, whatever the Host header says."""
    did, signer = identity()
    route_guard = RouteGuard(make_guard(did))
    target = "http://other.example/a/x"
    request = Request(
        {
            "type": "http",
            "method": "GET",
            "scheme": "http",
            "path": target,
            "raw_path": target.encode(),
            "query_string": b"",
            "root_path": "",
            "headers": with_host(signer, f"GET {target}"),
            "server": ("testserver", 80),
        }
    )
    decision = asyncio.run(route_guard.check_request(request, action="call"))
    assert (decision.allowed, decision.reason, decision.detail) == (
        False,
        INVALID,
        NOT_PLAIN_TARGET,
    )


def test_a_hash_in_the_query_is_part_of_the_checked_query():
    did, signer = identity()
    ran: List[str] = []
    app = build_app(make_guard(did), ran)
    status, answer = asgi_call(
        app,
        "/items",
        with_host(signer, "GET http://testserver/items?page=2"),
        query=b"page=2#&page=3",
    )
    assert (status, reason(answer)) == (403, "credential does not match request")
    assert ran == []
    status, answer = asgi_call(
        app,
        "/items",
        with_host(signer, "GET http://testserver/items?page=2%23&page=3"),
        query=b"page=2#&page=3",
    )
    assert status == 200
    assert ran == ["items:3"]


def test_a_routed_path_with_a_hash_and_dot_pieces_is_refused():
    """The server decodes ``%23`` to ``#`` before the router reads the path."""
    did, signer = identity()
    ran: List[str] = []
    app = build_app(make_guard(did), ran)
    status, answer = asgi_call(app, "/a/x#/../b", with_host(signer, "GET http://testserver/a/x"))
    assert (status, refusal_detail(answer)) == (403, NOT_PLAIN_TARGET)
    assert ran == []


@pytest.mark.parametrize(
    "sent, signed, rest",
    [
        ("/a/100%25", "/a/100%25", "100%"),
        ("/a/my%20report", "/a/my%20report", "my report"),
        ("/a/caf%C3%A9", "/a/caf%C3%A9", "caf\u00e9"),
        ("/a/caf%c3%a9", "/a/caf%C3%A9", "caf\u00e9"),
        ("/a/caf\u00e9", "/a/caf%C3%A9", "caf\u00e9"),
        ("/a/it's", "/a/it%27s", "it's"),
        ("/a/%62%7E", "/a/b~", "b~"),
        ("/%61/x", "/a/x", "x"),
    ],
)
def test_the_signed_path_is_the_path_as_sent_in_one_form(sent, signed, rest):
    """The guard signs the path the client sent, in one form: escapes in
    upper case, an escaped letter, digit, "-", ".", "_" or "~" decoded, and
    a space, a letter outside ASCII or a quote escaped. The TypeScript guard
    signs the same text for the same request."""
    did, signer = identity()
    ran: List[str] = []
    client = TestClient(
        build_app(make_guard(did, "GET http://testserver/a/**"), ran),
        raise_server_exceptions=False,
    )
    r = client.get(
        sent, headers={"Vouch-Credential": credential(signer, f"GET http://testserver{signed}")}
    )
    assert r.status_code == 200, r.json()
    assert r.json()["rest"] == rest


@pytest.mark.parametrize("sent", ["/a/what%3F", "/a/a%23b", "/a/x%3Fy%23z%25", "/a/x%3fy"])
def test_a_path_with_an_escaped_question_mark_or_hash_is_refused(sent):
    """A ``?`` or ``#`` written escaped inside the path could be read as the
    start of the query or fragment, so no rule allows it and the call is
    refused before the route runs, signed as sent or decoded."""
    did, signer = identity()
    ran: List[str] = []
    client = TestClient(
        build_app(make_guard(did, "GET http://testserver/a/**"), ran),
        raise_server_exceptions=False,
    )
    decoded = sent.replace("%3F", "?").replace("%3f", "?").replace("%23", "#")
    as_checked = sent.replace("%3f", "%3F")  # the guard writes its escapes in upper case
    for signed, why in (
        (as_checked, "invalid resource"),
        (decoded, "credential does not match request"),
    ):
        r = client.get(
            sent, headers={"Vouch-Credential": credential(signer, f"GET http://testserver{signed}")}
        )
        assert (r.status_code, reason(r.json())) == (403, why), r.json()
    assert ran == []


def test_routes_match_with_case():
    """Starlette matches a route with case, and the guard checks the path as
    sent, so ``/A/x`` is not the ``/a/{rest}`` route."""
    did, signer = identity()
    ran: List[str] = []
    client = TestClient(build_app(make_guard(did), ran), raise_server_exceptions=False)
    r = client.get(
        "/A/x", headers={"Vouch-Credential": credential(signer, "GET http://testserver/A/x")}
    )
    assert r.status_code == 404
    assert ran == []


# ---------------------------------------------------------------------------
# Dot pieces and empty pieces
# ---------------------------------------------------------------------------


def test_a_query_with_dot_pieces_is_refused():
    did, signer = identity()
    ran: List[str] = []
    client = TestClient(build_app(make_guard(did), ran), raise_server_exceptions=False)
    target = "/items?x=/../b"
    r = client.get(
        target, headers={"Vouch-Credential": credential(signer, f"GET http://testserver{target}")}
    )
    assert (r.status_code, reason(r.json()), r.json()["detail"]["detail"]) == (
        403,
        INVALID,
        NOT_PLAIN_TARGET,
    )
    assert ran == []


def test_a_query_with_dot_pieces_is_refused_on_a_body_route():
    did, signer = identity()
    ran: List[str] = []
    client = TestClient(
        build_app(make_guard(did, "POST http://testserver/**"), ran),
        raise_server_exceptions=False,
    )
    target = "/a/x?y=/../b"
    signed = http_resource("POST", f"http://testserver{target}", b"{}")
    r = client.post(
        target,
        content=b"{}",
        headers={
            "Vouch-Credential": credential(signer, signed),
            "content-type": "application/json",
        },
    )
    assert (r.status_code, r.json()["detail"]["detail"]) == (403, NOT_PLAIN_TARGET)
    assert ran == []


@pytest.mark.parametrize("path", ["/a/../b", "/a/./b", "/a/x/..", "/a//b", "/a/x\\..\\b"])
def test_a_routed_path_with_dot_or_empty_pieces_is_refused(path):
    did, signer = identity()
    ran: List[str] = []
    app = build_app(make_guard(did), ran)
    status, answer = asgi_call(app, path, with_host(signer, f"GET http://testserver{path}"))
    assert (status, reason(answer), refusal_detail(answer)) == (403, INVALID, NOT_PLAIN_TARGET)
    assert ran == []


def test_an_escaped_dot_piece_in_the_path_is_refused():
    """TestClient decodes ``%2e`` into the routed path, as servers do."""
    did, signer = identity()
    ran: List[str] = []
    client = TestClient(build_app(make_guard(did), ran), raise_server_exceptions=False)
    target = "/a/%2e%2e/b"
    signed = "GET http://testserver/a/../b"
    r = client.get(target, headers={"Vouch-Credential": credential(signer, signed)})
    assert r.status_code == 403
    assert r.json()["detail"]["detail"] == NOT_PLAIN_TARGET
    assert ran == []


def test_a_path_with_dot_pieces_is_refused_on_a_body_route():
    did, signer = identity()
    ran: List[str] = []
    app = build_app(make_guard(did, "POST http://testserver/**"), ran)
    path = "/a/../b"
    signed = http_resource("POST", f"http://testserver{path}", b"{}")
    status, answer = asgi_call(app, path, with_host(signer, signed), method="POST", body=b"{}")
    assert (status, refusal_detail(answer)) == (403, NOT_PLAIN_TARGET)
    assert ran == []


def test_a_resource_function_sees_the_routed_path():
    """A route whose resource is a function of the request. The request's
    ``url.path`` must be the routed path, or the request is refused."""
    did, signer = identity()
    ran: List[str] = []
    route_guard = RouteGuard(make_guard(did, "files/a/**"))
    api = FastAPI()
    check = route_guard(action="call", resource=lambda r: "files" + r.url.path)

    @api.get("/a/{name:path}")
    async def by_url(name: str, passport=Depends(check)):  # noqa: B008
        ran.append(f"a:{name}")
        return {"name": name}

    status, answer = asgi_call(api, "/a/x?/../b", with_host(signer, "files/a/x"))
    assert (status, refusal_detail(answer)) == (403, NOT_PLAIN_TARGET)
    status, answer = asgi_call(api, "/a/x?y", with_host(signer, "files/a/x"))
    assert (status, refusal_detail(answer)) == (403, NOT_PLAIN_TARGET)
    assert ran == []
    status, answer = asgi_call(api, "/a/x", with_host(signer, "files/a/x"))
    assert status == 200
    assert ran == ["a:x"]


@pytest.mark.parametrize("path", ["/a/what?", "/a/x#y", "/a/x?/b"])
def test_a_resource_function_route_refuses_a_path_that_hides_a_query(path):
    """The server decodes ``%3F`` and ``%23`` before the router reads the path,
    so ``request.url`` would read a query or fragment the router never saw.
    The request is refused and the route does not run."""
    did, signer = identity()
    ran: List[str] = []
    api = FastAPI()
    check = RouteGuard(make_guard(did, "files/**"))(
        action="call", resource=lambda request: "files" + request.url.path
    )

    @api.get("/a/{name:path}")
    async def by_url(name: str, passport=Depends(check)):  # noqa: B008
        ran.append(name)
        return {}

    status, answer = asgi_call(api, path, with_host(signer, "files/a/ok"))
    assert (status, reason(answer), refusal_detail(answer)) == (403, INVALID, NOT_PLAIN_TARGET)
    assert ran == []


@pytest.mark.parametrize(
    "query",
    [
        b"x=/../b",
        b"x=/./a",
        b"x=..&y=/..",
        b"a=..\\..\\b",
        b"a=x%2f..%2fb",
        b"a=x%2F..%2Fb",
        b"a=x%5c..%5Cb",
        b"%2e%2e/b",
        b"a=/%2E%2e/b",
        b"a=/.%2e/b",
        b"a=/%2e/b",
        b"file=..%2Fsecret",
        b"file=../secret",
        b"file=%2e%2e%2Fsecret",
        b"path=..%2Fsecret",
        b"next=..%2F..&a=1",
        b"next=/..&a=1",
        b"next=/..%23x",
        b"next=%EF%BC%8E%EF%BC%8E%EF%BC%8Fx",
        b"next=%252e%252e%252fx",
        b"q=%C3%28",
        b"q=%FF",
        b"x=..&y=.",
        b"..",
        b"dir=..",
        b"dir=%2e%2e",
        b"dir=..%0d%0a/etc",
        b"dir=%20..",
        b"f=..;x",
        b"..=x",
    ],
)
def test_request_url_refuses_dot_pieces_in_the_query(query):
    scope = {
        "scheme": "http",
        "path": "/items",
        "query_string": query,
        "headers": [(b"host", b"h")],
    }
    assert request_url(scope) == (None, NOT_PLAIN_TARGET)


@pytest.mark.parametrize(
    "path",
    [
        "/a/../b",
        "/a/./b",
        "/..",
        "/.",
        "/a/..",
        "/a/.",
        "//a",
        "/a//b",
        "/a//",
        "/a\\..\\b",
        "/a/%2e%2e/b",
        "/a%2f..%2fb",
        "/a%5c.%5cb",
        "/files/..\n/secret",
        "/files/..\r\n/secret",
        "/files/..\x00/secret",
        "/files/..\x7f/secret",
        "/files/..\x85/secret",
        "/files/ ../secret",
        "/files/..\uff1b/secret",
        "/files/..%00/secret",
        "",
        "a/b",
        "*",
        "http://other/a",
    ],
)
def test_request_url_refuses_a_path_that_is_not_plain(path):
    scope = {"scheme": "http", "path": path, "query_string": b"", "headers": [(b"host", b"h")]}
    assert request_url(scope) == (None, NOT_PLAIN_TARGET)


@pytest.mark.parametrize(
    "path, query, expected",
    [
        ("/", b"", "http://h/"),
        ("/a/", b"", "http://h/a/"),
        ("/a/.b/c", b"", "http://h/a/.b/c"),
        ("/a/b..c/...", b"", "http://h/a/b..c/..."),
        ("/a/my report", b"q=a%20b", "http://h/a/my%20report?q=a%20b"),
        ("/items", b"next=/home", "http://h/items?next=/home"),
        ("/items", b"url=http://a.example/b//c", "http://h/items?url=http://a.example/b//c"),
        ("/items", b"v=1.2..3&w=...", "http://h/items?v=1.2..3&w=..."),
        ("/items", b"p=/a/.b/c", "http://h/items?p=/a/.b/c"),
        ("/a?b#c%d", b"", "http://h/a%3Fb%23c%25d"),
        ("/items", b"range=1..5", "http://h/items?range=1..5"),
        ("/items", b"q='x y'", "http://h/items?q=%27x%20y%27"),
        ("/items", b"q=caf\xc3\xa9&r=%c3%a9&s=%61", "http://h/items?q=caf%C3%A9&r=%C3%A9&s=a"),
    ],
)
def test_request_url_keeps_plain_paths_and_queries(path, query, expected):
    scope = {"scheme": "http", "path": path, "query_string": query, "headers": [(b"host", b"h")]}
    assert request_url(scope) == (expected, None)


@pytest.mark.parametrize(
    "raw_path, path, expected",
    [
        (b"/a/caf%c3%a9", "/a/caf\u00e9", "http://h/a/caf%C3%A9"),
        (b"/a/my%20report", "/a/my report", "http://h/a/my%20report"),
        (b"/a%3Bb", "/a;b", "http://h/a%3Bb"),
        (b"/%61/x", "/a/x", "http://h/a/x"),
        (b"/a/100%25", "/a/100%", "http://h/a/100%25"),
        # Behind a middleware that takes a prefix off, the whole path is signed.
        (b"/v2/a/x", "/a/x", "http://h/v2/a/x"),
    ],
)
def test_request_url_signs_the_path_as_sent_in_one_form(raw_path, path, expected):
    scope = {
        "scheme": "http",
        "path": path,
        "raw_path": raw_path,
        "query_string": b"",
        "headers": [(b"host", b"h")],
    }
    assert request_url(scope) == (expected, None)


@pytest.mark.parametrize(
    "raw_path, path",
    [
        (b"/files/%EF%BC%8E%EF%BC%8E", "/files/\uff0e\uff0e"),
        (b"/files/a%EF%BC%8F..%EF%BC%8Fetc", "/files/a\uff0f..\uff0fetc"),
        (b"/files/%E2%80%A5/x", "/files/\u2025/x"),
        (b"/files/%252e%252e", "/files/%2e%2e"),
        (b"/files/%252E%252E/x", "/files/%2E%2E/x"),
        (b"/files/%FF", "/files/\ufffd"),
        (b"/files/%C3x", "/files/\ufffdx"),
        (b"/files/..%3Fx", "/files/..?x"),
    ],
)
def test_request_url_refuses_a_path_that_reads_as_a_dot_part_once_decoded(raw_path, path):
    """A path that holds a "." or ".." part once the app decodes it, read as
    the rules read one (look-alikes count, and its escapes are decoded once
    more), or that holds an escape that is not UTF-8, is refused."""
    scope = {
        "scheme": "http",
        "path": path,
        "raw_path": raw_path,
        "query_string": b"",
        "headers": [(b"host", b"h")],
    }
    assert request_url(scope) == (None, NOT_PLAIN_TARGET)


# ---------------------------------------------------------------------------
# One form for each host
# ---------------------------------------------------------------------------

#: Host headers that pass, on http. The guard signs each one as it was sent.
#: The TypeScript tests hold the same list.
HOST_FORMS = [
    "testserver",
    "testserver:8000",
    "testserver:443",
    "api.example.com:443",
    "api.example.com.",
    "my_service:8080",
    "1.example",
    "example.com1",
    "127.0.0.1",
    "127.0.0.1:8080",
    "0.0.0.0",
    "255.255.255.255:8080",
    "[::1]",
    "[::1]:8080",
    "[::1]:443",
    "[::]",
    "[2001:db8::1]:443",
    "[::ffff:7f00:1]",
    "[1:0:0:1::1]",
    "[1::2:0:0:3:4]",
    "[1:2:3:4:5:6:7:0]",
    "[0:0:1::]",
    "xn--caf-dma.example",
    "api.xn--mnchen-3ya.example",
    "xn--80ak6aa92e.example",
    "xn--fiq228c.example",
    "xn--zca.example",
    "xn--ls8h.example",
    "testserver:65535",
]

#: A scheme, a Host header whose port is written in another way than the
#: URL parser writes it, and the refusal's detail. The TypeScript tests hold
#: the same table.
PORT_FORMS = [
    ("http", "testserver:80", DEFAULT_PORT),
    ("http", "[::1]:80", DEFAULT_PORT),
    ("https", "api.example.com:443", DEFAULT_PORT),
    ("https", "[2001:db8::1]:443", DEFAULT_PORT),
    ("http", "testserver:0080", PORT_ZEROS),
    ("http", "testserver:08000", PORT_ZEROS),
    ("http", "testserver:01", PORT_ZEROS),
    ("http", "[::1]:080", PORT_ZEROS),
    ("https", "api.example.com:0443", PORT_ZEROS),
    ("https", "api.example.com:080", PORT_ZEROS),
]


@pytest.mark.parametrize("host", HOST_FORMS)
def test_request_url_signs_the_host_as_sent(host):
    scope = {
        "scheme": "http",
        "path": "/items",
        "query_string": b"",
        "headers": [(b"host", host.encode())],
    }
    assert request_url(scope) == (f"http://{host}/items", None)


@pytest.mark.parametrize("scheme, host, detail", PORT_FORMS)
def test_request_url_refuses_a_port_written_another_way(scheme, host, detail):
    scope = {
        "scheme": scheme,
        "path": "/items",
        "query_string": b"",
        "headers": [(b"host", host.encode())],
    }
    assert request_url(scope) == (None, detail)


@pytest.mark.parametrize("host", UPPER_CASE_HOSTS)
def test_request_url_refuses_upper_case(host):
    scope = {
        "scheme": "http",
        "path": "/items",
        "query_string": b"",
        "headers": [(b"host", host.encode())],
    }
    assert request_url(scope) == (None, HOST_CASE)


@pytest.mark.parametrize("host", NOT_A_DOTTED_QUAD + NOT_ONE_FORM)
def test_request_url_refuses_a_host_in_another_form(host):
    scope = {
        "scheme": "http",
        "path": "/items",
        "query_string": b"",
        "headers": [(b"host", host.encode())],
    }
    assert request_url(scope) == (None, NOT_PLAIN_HOST)


@pytest.mark.parametrize("host", HOST_FORMS)
def test_a_plain_host_and_port_still_pass(host):
    did, signer = identity()
    ran: List[str] = []
    client = TestClient(build_app(make_guard(did), ran), raise_server_exceptions=False)
    r = client.get(
        "/items?page=2",
        headers={
            "Host": host,
            "Vouch-Credential": credential(signer, f"GET http://{host}/items?page=2"),
        },
    )
    assert r.status_code == 200, r.json()
    assert ran == ["items:2"]


def test_each_scheme_keeps_the_other_scheme_s_default_port():
    scope = {
        "scheme": "https",
        "path": "/items",
        "query_string": b"",
        "headers": [(b"host", b"api.example.com:80")],
    }
    assert request_url(scope) == ("https://api.example.com:80/items", None)
    scope = {**scope, "scheme": "http", "headers": [(b"host", b"api.example.com:443")]}
    assert request_url(scope) == ("http://api.example.com:443/items", None)


@pytest.mark.parametrize("scheme, host, detail", PORT_FORMS)
def test_a_port_written_another_way_is_refused_before_the_route_runs(scheme, host, detail):
    did, signer = identity()
    ran: List[str] = []
    app = build_app(make_guard(did), ran)
    signed = f"GET {scheme}://{host.rpartition(':')[0]}/items"
    status, answer = asgi_call(app, "/items", with_host(signer, signed, host), scheme=scheme)
    assert (status, reason(answer), refusal_detail(answer)) == (403, INVALID, detail)
    assert ran == []


# ---------------------------------------------------------------------------
# Ordinary requests still pass
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "target, signed",
    [
        ("/items?next=/home", "GET http://testserver/items?next=/home"),
        ("/items?url=http://a.example/b", "GET http://testserver/items?url=http://a.example/b"),
        ("/items?q=a%20b", "GET http://testserver/items?q=a%20b"),
        ("/items?path=a/b&redirect=/home", "GET http://testserver/items?path=a/b&redirect=/home"),
        ("/a/", "GET http://testserver/a/"),
        ("/a/.well-known/x", "GET http://testserver/a/.well-known/x"),
        ("/a/a..b", "GET http://testserver/a/a..b"),
        ("/a/report.v2..final.pdf", "GET http://testserver/a/report.v2..final.pdf"),
        ("/a/caf%C3%A9", "GET http://testserver/a/caf%C3%A9"),
        ("/items?v=1.2&range=1..5", "GET http://testserver/items?v=1.2&range=1..5"),
    ],
)
def test_ordinary_paths_and_queries_still_pass(target, signed):
    did, signer = identity()
    ran: List[str] = []
    client = TestClient(build_app(make_guard(did), ran), raise_server_exceptions=False)
    r = client.get(target, headers={"Vouch-Credential": credential(signer, signed)})
    assert r.status_code == 200, r.json()
    assert len(ran) == 1


@pytest.mark.parametrize(
    "server, expected",
    [
        (("testserver", 80), "GET http://testserver/items"),
        (("testserver", 8000), "GET http://testserver:8000/items"),
        (("::1", 8080), "GET http://[::1]:8080/items"),
        (("0:0::1", 8080), "GET http://[::1]:8080/items"),
    ],
)
def test_with_no_host_header_the_server_address_names_the_host(server, expected):
    did, signer = identity()
    ran: List[str] = []
    app = build_app(make_guard(did), ran)
    status, _ = asgi_call(
        app, "/items", [(b"vouch-credential", credential(signer, expected).encode())], server=server
    )
    assert status == 200
    assert ran == ["items:None"]


def test_with_no_host_header_and_no_server_address_it_is_refused():
    did, signer = identity()
    ran: List[str] = []
    app = build_app(make_guard(did), ran)
    cred = credential(signer, "GET http://testserver/items").encode()
    status, answer = asgi_call(app, "/items", [(b"vouch-credential", cred)], server=None)
    assert (status, reason(answer)) == (403, INVALID)
    assert ran == []


def test_a_scheme_other_than_http_or_https_is_refused():
    did, signer = identity()
    ran: List[str] = []
    app = build_app(make_guard(did), ran)
    signed = "GET http://testserver/a/x"
    status, answer = asgi_call(app, "/a/x", with_host(signer, signed), scheme="ftp")
    assert (status, reason(answer)) == (403, INVALID)
    assert ran == []


def test_https_still_passes():
    did, signer = identity()
    ran: List[str] = []
    app = build_app(make_guard(did), ran)
    status, _ = asgi_call(
        app,
        "/items",
        with_host(signer, "GET https://api.example.com/items?page=1", "api.example.com"),
        query=b"page=1",
        scheme="https",
    )
    assert status == 200
    assert ran == ["items:1"]


@pytest.mark.parametrize(
    "text, plain",
    [
        ("h", True),
        ("h:1", True),
        ("[::1]:65535", True),
        ("h:65536", False),
        ("h:0", False),
        ("[::1]:00", False),
        ("h:", False),
        ("[::1]:", False),
        ("[::1]]", False),
        ("h.", True),
        ("h..", False),
        ("-", True),
        ("a" * 64, False),
        ("10.0.0.1", True),
        ("1.example", True),
        ("example.0x7f", False),
        ("127.1", False),
        ("0x7f.0.0.1", False),
        ("API.example", False),
        ("h:080", True),
        ("[2001:DB8::1]", False),
        ("[0:0::1]", False),
        ("xn--a", False),
        ("xn--caf-dma", True),
    ],
)
def test_plain_host(text, plain):
    assert plain_host(text) is plain


# ---------------------------------------------------------------------------
# The whole path: Starlette versions, mounts and a root path
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "version",
    ["0.27.0", "0.32.0.post1", "0.34.0", "0.35.0", "0.38.6", "0.39.0", "0.39.2", "", "unknown"],
)
def test_an_older_starlette_stops_the_guard_from_starting(monkeypatch, version):
    did, _ = identity()
    monkeypatch.setattr(starlette, "__version__", version)
    with pytest.raises(RuntimeError) as raised:
        RouteGuard(make_guard(did))
    assert str(raised.value) == TOO_OLD


@pytest.mark.parametrize("version", ["0.40.0", "0.41.3", "0.50.0", "1.0.0"])
def test_a_current_starlette_lets_the_guard_start(monkeypatch, version):
    did, _ = identity()
    monkeypatch.setattr(starlette, "__version__", version)
    assert RouteGuard(make_guard(did)).guard is not None


def mounted_app(guard: Guard, ran: List[str]) -> FastAPI:
    """A guarded ``/x`` at the top, and a sub-app mounted at ``/sub`` with a
    guarded ``/x`` and a guarded ``/fn`` whose resource is a function."""
    route_guard = RouteGuard(guard)
    check = route_guard(action="call")
    by_path = route_guard(action="call", resource=lambda r: "route" + r.scope["path"])
    api = FastAPI()
    sub = FastAPI()

    @api.get("/x")
    async def top_x(passport=Depends(check)):  # noqa: B008
        ran.append("top x")
        return {}

    @sub.get("/x")
    async def sub_x(passport=Depends(check)):  # noqa: B008
        ran.append("sub x")
        return {}

    @sub.get("/fn")
    async def sub_fn(passport=Depends(by_path)):  # noqa: B008
        ran.append("sub fn")
        return {}

    api.mount("/sub", sub)
    return api


def test_a_mounted_app_checks_the_whole_path():
    did, signer = identity()
    ran: List[str] = []
    client = TestClient(
        mounted_app(make_guard(did, "GET http://testserver/sub/**", "route/sub/**"), ran),
        raise_server_exceptions=False,
    )
    r = client.get(
        "/sub/x", headers={"Vouch-Credential": credential(signer, "GET http://testserver/x")}
    )
    assert (r.status_code, reason(r.json())) == (403, "credential does not match request")
    r = client.get(
        "/sub/x", headers={"Vouch-Credential": credential(signer, "GET http://testserver/sub/x")}
    )
    assert r.status_code == 200, r.json()
    r = client.get("/sub/fn", headers={"Vouch-Credential": credential(signer, "route/sub/fn")})
    assert r.status_code == 200, r.json()
    assert ran == ["sub x", "sub fn"]


@pytest.mark.parametrize("tenant", ["acme", "a.b", "a+b", "a.*", "a{2}", "(a)", "[a]"])
def test_a_mount_with_a_path_parameter_routes_the_checked_path(tenant):
    """Under ``Mount("/{tenant}")`` the sub-app routes the rest of the path,
    whatever the tenant's name holds. The signer writes the path in the one
    form the guard signs, with ``http_resource``."""
    did, signer = identity()
    ran: List[str] = []
    route_guard = RouteGuard(make_guard(did))
    check = route_guard(action="call")
    sub = FastAPI()

    @sub.get("/files/{name}")
    async def files(name: str, passport=Depends(check)):  # noqa: B008
        ran.append(f"files:{name}")
        return {}

    @sub.get("/settings")
    async def settings(passport=Depends(check)):  # noqa: B008
        ran.append("settings")
        return {}

    api = Starlette(routes=[Mount("/{tenant}", app=sub)])
    for path, expected in ((f"/{tenant}/files/x", "files:x"), (f"/{tenant}/settings", "settings")):
        signed = http_resource("GET", f"http://testserver{path}")
        status, answer = asgi_call(api, path, with_host(signer, signed))
        assert status == 200, (path, answer)
        assert ran == [expected], path
        ran.clear()


def test_a_host_route_and_the_guard_read_the_host_the_same_way():
    """Starlette's ``Host`` route matches the Host header with case. The
    guard takes the header as sent, so a request that misses the ``Host``
    route is never checked as if it had matched it."""
    did, signer = identity()
    ran: List[str] = []
    route_guard = RouteGuard(
        make_guard(did, "GET http://api.example.com/**", "GET http://other.example/**")
    )
    check = route_guard(action="call")
    api, other = FastAPI(), FastAPI()

    @api.get("/data")
    async def api_data(passport=Depends(check)):  # noqa: B008
        ran.append("api")
        return {}

    @other.get("/data")
    async def other_data(passport=Depends(check)):  # noqa: B008
        ran.append("other")
        return {}

    app = Starlette(routes=[Host("api.example.com", app=api), Mount("/", app=other)])
    status, _ = asgi_call(
        app, "/data", with_host(signer, "GET http://api.example.com/data", "api.example.com")
    )
    assert (status, ran) == (200, ["api"])
    ran.clear()
    for host, detail in (
        ("API.example.com", HOST_CASE),
        ("Api.Example.Com:80", HOST_CASE),
        ("api.example.com:80", DEFAULT_PORT),
        ("api.example.com:080", PORT_ZEROS),
    ):
        status, answer = asgi_call(
            app, "/data", with_host(signer, "GET http://api.example.com/data", host)
        )
        assert (status, refusal_detail(answer)) == (403, detail), host
    assert ran == []


# ---------------------------------------------------------------------------
# A body on a method whose credential covers none
# ---------------------------------------------------------------------------


def methods_app(guard: Guard, ran: List[str], **route: Any) -> FastAPI:
    """One route for GET, HEAD, OPTIONS and POST behind ``guard``."""
    api = FastAPI()
    check = RouteGuard(guard)(action="call", **route)

    @api.api_route("/h/{name}", methods=["GET", "HEAD", "OPTIONS", "POST"])
    async def handle(name: str, request: Request, passport=Depends(check)):  # noqa: B008
        ran.append(f"{request.method} {name}")
        return {}

    return api


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS"])
def test_a_body_on_a_method_that_signs_none_is_refused(method):
    did, signer = identity()
    ran: List[str] = []
    app = methods_app(make_guard(did), ran)
    signed = f"{method} http://testserver/h/x"
    status, answer = asgi_call(app, "/h/x", with_host(signer, signed), method=method, body=b"{}")
    assert (status, reason(answer), refusal_detail(answer)) == (403, INVALID, UNSIGNED_BODY)
    chunked = with_host(signer, signed) + [(b"transfer-encoding", b"chunked")]
    status, answer = asgi_call(app, "/h/x", chunked, method=method)
    assert (status, refusal_detail(answer)) == (403, UNSIGNED_BODY)
    assert ran == []


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS"])
def test_a_body_with_no_length_header_is_refused(method):
    """An HTTP/2 or HTTP/3 server may hand over a body with neither
    Content-Length nor Transfer-Encoding, so the guard reads the body of a
    method that signs none, and refuses it when any bytes came."""
    did, signer = identity()
    ran: List[str] = []
    app = methods_app(make_guard(did), ran)
    signed = f"{method} http://testserver/h/x"
    for http_version in ("2", "3", "1.1"):
        status, answer = asgi_call(
            app,
            "/h/x",
            with_host(signer, signed),
            method=method,
            body=b'{"note":"a body"}',
            http_version=http_version,
            length=False,
        )
        assert (status, reason(answer), refusal_detail(answer)) == (403, INVALID, UNSIGNED_BODY)
    status, _ = asgi_call(
        app,
        "/h/y",
        with_host(signer, f"{method} http://testserver/h/y"),
        method=method,
        http_version="2",
        length=False,
    )
    assert status == 200
    assert ran == [f"{method} y"]


def test_the_route_still_reads_the_empty_body_of_a_get():
    did, signer = identity()
    api = FastAPI()
    check = RouteGuard(make_guard(did))(action="call")

    @api.get("/g")
    async def g(request: Request, passport=Depends(check)):  # noqa: B008
        return {"body": (await request.body()).decode()}

    status, answer = asgi_call(
        api, "/g", with_host(signer, "GET http://testserver/g"), http_version="2", length=False
    )
    assert (status, answer) == (200, {"body": ""})


def test_requests_without_a_body_still_pass_on_every_method():
    did, signer = identity()
    ran: List[str] = []
    app = methods_app(make_guard(did), ran)
    client = TestClient(app, raise_server_exceptions=False)
    for method in ("GET", "HEAD", "OPTIONS"):
        r = client.request(
            method,
            "/h/x",
            headers={"Vouch-Credential": credential(signer, f"{method} http://testserver/h/x")},
        )
        assert r.status_code == 200, (method, r.text)
    # A GET that says its body is empty, with Content-Length: 0.
    status, _ = asgi_call(app, "/h/y", with_host(signer, "GET http://testserver/h/y"))
    assert status == 200
    body = b'{"total":5}'
    signed = http_resource("POST", "http://testserver/h/z", body)
    r = client.post("/h/z", content=body, headers={"Vouch-Credential": credential(signer, signed)})
    assert r.status_code == 200, r.text
    assert ran == ["GET x", "HEAD x", "OPTIONS x", "GET y", "POST z"]


def test_a_route_that_names_its_own_resource_does_not_read_the_body():
    did, signer = identity()
    ran: List[str] = []
    app = methods_app(make_guard(did), ran, resource="files/{name}")
    status, _ = asgi_call(app, "/h/x", with_host(signer, "files/x"), body=b"{}")
    assert status == 200
    assert ran == ["GET x"]


# ---------------------------------------------------------------------------
# A real server on loopback: uvicorn with h11
# ---------------------------------------------------------------------------


class _Loopback:
    """A uvicorn server with h11 on 127.0.0.1, run in a thread of this process."""

    def __init__(self, app: Any, root_path: str = "") -> None:
        import uvicorn

        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        self.port = probe.getsockname()[1]
        probe.close()
        config = uvicorn.Config(
            app,
            host="127.0.0.1",
            port=self.port,
            log_level="critical",
            http="h11",
            lifespan="off",
            root_path=root_path,
        )
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self) -> "_Loopback":
        self.thread.start()
        deadline = time.monotonic() + 10
        while not self.server.started:
            if time.monotonic() > deadline:
                raise RuntimeError("uvicorn did not start")
            time.sleep(0.02)
        return self

    def __exit__(self, *exc: Any) -> None:
        self.server.should_exit = True
        self.thread.join(10)

    def send(
        self,
        target: str,
        headers: Sequence[Tuple[str, str]],
        method: str = "GET",
        body: bytes = b"",
        version: str = "1.1",
    ) -> Tuple[int, Any]:
        lines = [f"{method} {target} HTTP/{version}"] + [f"{k}: {v}" for k, v in headers]
        lines += [f"Content-Length: {len(body)}", "Connection: close"]
        raw = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body
        with socket.create_connection(("127.0.0.1", self.port), timeout=10) as conn:
            conn.sendall(raw)
            data = b""
            while True:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                data += chunk
        head, _, answer = data.partition(b"\r\n\r\n")
        status = int(head.split(b" ", 2)[1])
        try:
            return status, json.loads(answer)
        except ValueError:
            return status, answer


def signed_headers(signer: Any, resource: str, host: str = "testserver") -> List[Tuple[str, str]]:
    return [("Host", host), ("Vouch-Credential", credential(signer, resource))]


def test_host_headers_through_uvicorn_on_loopback():
    pytest.importorskip("uvicorn")
    pytest.importorskip("h11")
    did, signer = identity()
    ran: List[str] = []
    app = build_app(make_guard(did), ran)
    with _Loopback(app) as server:
        status, answer = server.send(
            "/a/x", signed_headers(signer, "GET http://testserver/a/x", "testserver/b/x?")
        )
        assert (status, reason(answer)) == (403, INVALID)
        status, answer = server.send(
            "/a/x", signed_headers(signer, "GET http://testserver/a/x", "testserver#")
        )
        assert (status, reason(answer)) == (403, INVALID)
        status, answer = server.send("/b/x", signed_headers(signer, "GET http://testserver/b/x"))
        assert status == 200, answer
        for host, detail in (
            ("127.1", NOT_PLAIN_HOST),
            ("[0:0::1]", NOT_PLAIN_HOST),
            ("TestServer", HOST_CASE),
            ("testserver:80", DEFAULT_PORT),
            ("testserver:080", PORT_ZEROS),
        ):
            status, answer = server.send(
                "/b/x", signed_headers(signer, f"GET http://{host}/b/x", host)
            )
            assert (status, refusal_detail(answer)) == (403, detail), host
    assert ran == ["b:x"]

    ran.clear()
    testserver_app = build_app(make_guard(did, "GET http://testserver/**"), ran)
    with _Loopback(testserver_app) as server:
        status, answer = server.send(
            "/a/x", signed_headers(signer, "GET http://testserver/a/x", "testserver/b/x#")
        )
        assert (status, reason(answer)) == (403, INVALID)
        host = f"127.0.0.1:{server.port}"
        status, answer = server.send("/b/x", signed_headers(signer, f"GET http://{host}/b/x", host))
        assert (status, reason(answer)) == (403, "resource outside scope")
        status, answer = server.send(
            "/a/x", signed_headers(signer, "GET http://testserver/a/x"), body=b'{"total":5}'
        )
        assert (status, refusal_detail(answer)) == (403, UNSIGNED_BODY)
    assert ran == []


def test_paths_and_queries_through_uvicorn_on_loopback():
    pytest.importorskip("uvicorn")
    did, signer = identity()
    ran: List[str] = []
    app = build_app(make_guard(did), ran)
    with _Loopback(app) as server:
        refused = [
            ("GET", "/items?page=2#&page=3", "GET http://testserver/items?page=2", b""),
            ("GET", "/items?x=/../b", "GET http://testserver/items?x=/../b", b""),
            (
                "POST",
                "/a/x?y=/../b",
                http_resource("POST", "http://testserver/a/x?y=/../b", b"{}"),
                b"{}",
            ),
            ("GET", "/a/../b", "GET http://testserver/a/../b", b""),
            ("GET", "/a/%2e%2e/b", "GET http://testserver/a/../b", b""),
            ("GET", "/a/%2e%2e/b", "GET http://testserver/b", b""),
            ("GET", "/a//b", "GET http://testserver/a//b", b""),
            ("GET", "/a/x%23/../b", "GET http://testserver/a/x", b""),
            ("POST", "/a/../b", http_resource("POST", "http://testserver/a/../b", b"{}"), b"{}"),
        ]
        for method, target, signed, body in refused:
            status, answer = server.send(target, signed_headers(signer, signed), method, body)
            if "#" in target:
                assert (status, reason(answer)) == (403, "credential does not match request")
            else:
                assert (status, reason(answer), refusal_detail(answer)) == (
                    403,
                    INVALID,
                    NOT_PLAIN_TARGET,
                ), target
            assert ran == [], target
        # Ordinary requests still run.
        for target, signed in [
            ("/b/y", "GET http://testserver/b/y"),
            ("/items?next=/home", "GET http://testserver/items?next=/home"),
            ("/b/my%20report", "GET http://testserver/b/my%20report"),
            ("/%62/z", "GET http://testserver/b/z"),
        ]:
            status, answer = server.send(target, signed_headers(signer, signed))
            assert status == 200, (target, answer)
        status, answer = server.send(
            "/b/old",
            [("Vouch-Credential", credential(signer, f"GET http://127.0.0.1:{server.port}/b/old"))],
            version="1.0",
        )
        assert status == 200, answer
    assert ran == ["b:y", "items:None", "b:my report", "b:z", "b:old"]


def test_a_root_path_from_uvicorn_checks_the_whole_path():
    """uvicorn's ``--root-path`` puts its prefix in front of the path, so the
    checked path is the whole one the client asked for through the proxy."""
    pytest.importorskip("uvicorn")
    did, signer = identity()
    ran: List[str] = []
    app = mounted_app(make_guard(did, "GET http://testserver/api/**", "route/api/**"), ran)
    with _Loopback(app, root_path="/api") as server:
        status, answer = server.send("/x", signed_headers(signer, "GET http://testserver/x"))
        assert (status, reason(answer)) == (403, "credential does not match request")
        status, answer = server.send("/x", signed_headers(signer, "GET http://testserver/api/x"))
        assert status == 200, answer
        status, answer = server.send(
            "/sub/x", signed_headers(signer, "GET http://testserver/api/sub/x")
        )
        assert status == 200, answer
        status, answer = server.send("/sub/fn", signed_headers(signer, "route/api/sub/fn"))
        assert status == 200, answer
    assert ran == ["top x", "sub x", "sub fn"]


def test_a_target_that_is_not_a_path_through_uvicorn_is_refused():
    """A plain ASGI app that asks the guard about every request. uvicorn with
    h11 hands an absolute-form target over as the path."""
    pytest.importorskip("uvicorn")
    did, signer = identity()
    route_guard = RouteGuard(make_guard(did))
    seen: List[Optional[str]] = []

    async def app(scope: Dict[str, Any], receive: Any, send: Any) -> None:
        request = Request(scope, receive)
        decision = await route_guard.check_request(request, action="call")
        seen.append(decision.reason)
        status = 200 if decision.allowed else 403
        await send({"type": "http.response.start", "status": status, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    target = "http://other.example/a/x"
    with _Loopback(app) as server:
        status, _ = server.send(target, signed_headers(signer, f"GET {target}"))
    assert status == 403
    assert seen == [INVALID]


# ---------------------------------------------------------------------------
# An except holds on every host the client may name in its Host header
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "host", ["api.example:8443", "evil.example:8443", "10.0.0.5", "testserver"]
)
def test_an_except_holds_whatever_host_the_client_names(host):
    did, signer = identity()
    entry = {"action": "*", "resource": "**", "except": ["https://api.example:8443/a/private"]}
    guard = Guard(
        policy(
            {"issuers": [did]},
            [{"did": did, "allow": [entry]}],
            target=TARGET,
            checks={"revocation": False},
        ),
        replay_store=MemoryReplayStore(),
    )
    ran: List[str] = []
    app = build_app(guard, ran)
    url = f"GET https://{host}/a/private/x"
    status, answer = asgi_call(
        app, "/a/private/x", with_host(signer, url, host), scheme="https", server=None
    )
    assert (status, reason(answer)) == (403, "resource outside scope")
    assert ran == []
    url = f"GET https://{host}/a/public/x"
    status, _ = asgi_call(
        app, "/a/public/x", with_host(signer, url, host), scheme="https", server=None
    )
    assert status == 200 and ran == ["a:public/x"]


@pytest.mark.parametrize(
    "fence", ["169.254.169.254", "admin.corp.example", "https://admin.corp.example"]
)
def test_an_except_that_names_only_a_host_refuses_every_request_of_its_entry(fence):
    """In a web guard the client picks the host, so an except that names a
    host and no path covers every path there. One on another action does not."""
    did, signer = identity()
    lists = [
        [{"action": "*", "resource": "**", "except": [fence]}],
        [
            {"action": "call", "resource": "**"},
            {"action": "fetch", "resource": "**", "except": [fence]},
        ],
    ]
    for allow, refused in zip(lists, (True, False)):
        guard = Guard(
            policy(
                {"issuers": [did]},
                [{"did": did, "allow": allow}],
                target=TARGET,
                checks={"revocation": False},
            ),
            replay_store=MemoryReplayStore(),
        )
        ran: List[str] = []
        app = build_app(guard, ran)
        host = "api.example"
        url = f"GET https://{host}/a/public/x"
        status, answer = asgi_call(
            app, "/a/public/x", with_host(signer, url, host), scheme="https", server=None
        )
        if refused:
            assert (status, reason(answer)) == (403, "resource outside scope")
            assert ran == []
        else:
            assert status == 200 and ran == ["a:public/x"]


@pytest.mark.parametrize(
    "raw_path, path, root_path, expected",
    [
        (b"/v2/a/x", "/v2/a/x", "/v2", "http://h/v2/a/x"),
        # A server started with a root path puts it in front of what it got.
        (b"/a/x", "/v2/a/x", "/v2", "http://h/v2/a/x"),
        (b"/public/x", "/admin/x", "", None),
        (b"/v2/../a/x", "/a/x", "", None),
    ],
)
def test_request_url_names_the_path_the_client_asked_for(raw_path, path, root_path, expected):
    scope = {
        "scheme": "http",
        "path": path,
        "raw_path": raw_path,
        "root_path": root_path,
        "query_string": b"",
        "headers": [(b"host", b"h")],
    }
    why = None if expected else "the request target is not a plain path and query"
    assert request_url(scope) == (expected, why)
