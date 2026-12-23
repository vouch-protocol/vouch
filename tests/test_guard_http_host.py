"""The FastAPI guard checks the address the router routes.

The checked path and query are the ones the router reads. The host comes from
a Host header that holds a host and an optional port and nothing else. A
request whose path or query the rules would read differently from the router,
or whose Host header holds anything more, is refused before the route runs.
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

from vouch.guard import Guard, http_resource
from vouch.guard._resource import plain_host, request_url
from vouch.replay import MemoryNonceTracker

pytest.importorskip("fastapi")

from fastapi import Depends, FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from starlette.datastructures import URL  # noqa: E402
from starlette.requests import Request  # noqa: E402

from vouch.guard.fastapi import RouteGuard  # noqa: E402

TARGET = "api"
INVALID = "invalid resource"
NOT_PLAIN_HOST = "the request's Host header is not a plain host and port"
NOT_PLAIN_TARGET = "the request target is not a plain path and query"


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
        replay_store=MemoryNonceTracker(),
    )


def credential(signer: Any, resource: str, action: str = "call") -> str:
    return json.dumps(signer.sign({"action": action, "target": TARGET, "resource": resource}))


def build_app(guard: Guard, ran: List[str], **route: Any) -> FastAPI:
    """Routes behind one guard. ``ran`` records each route that ran."""
    route_guard = RouteGuard(guard)
    api = FastAPI()
    check = route_guard(action="call", **route)

    @api.get("/public/{name}")
    async def public(name: str, passport=Depends(check)):  # noqa: B008
        ran.append(f"public:{name}")
        return {"route": "public"}

    @api.get("/admin/delete")
    async def admin_delete(passport=Depends(check)):  # noqa: B008
        ran.append("admin")
        return {"route": "admin"}

    @api.post("/admin/delete-all")
    async def admin_delete_all(passport=Depends(check)):  # noqa: B008
        ran.append("admin-delete-all")
        return {"route": "admin-delete-all"}

    @api.get("/admin/{rest:path}")
    async def admin_files(rest: str, passport=Depends(check)):  # noqa: B008
        ran.append(f"admin-files:{rest}")
        return {"route": "admin-files", "rest": rest}

    @api.get("/orgs/{org}/files/{path:path}")
    async def org_files(org: str, path: str, passport=Depends(check)):  # noqa: B008
        ran.append(f"org:{org}:{path}")
        return {"org": org, "path": path}

    @api.post("/proxy/{p:path}")
    async def proxy(p: str, passport=Depends(check)):  # noqa: B008
        ran.append(f"proxy:{p}")
        return {"route": "proxy"}

    @api.get("/files/{name:path}")
    async def files(name: str, passport=Depends(check)):  # noqa: B008
        ran.append(f"files:{name}")
        return {"route": "files", "name": name}

    @api.get("/items")
    async def items(page: Optional[str] = None, passport=Depends(check)):  # noqa: B008
        ran.append(f"items:{page}")
        return {"route": "items", "page": page}

    return api


def starlette_url_of(host: str, target: str) -> str:
    """The resource text that Starlette's ``request.url`` gives for this
    Host header and target."""
    url = URL(f"http://{host}{target}")
    return f"GET {url.scheme}://{url.netloc}{url.path}" + (f"?{url.query}" if url.query else "")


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
) -> Tuple[int, Any]:
    """Run one request through the app with an ASGI scope written by hand, so
    the path, query and headers are exactly what a server hands over."""
    scope: Dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": scheme,
        "path": path,
        "raw_path": path.encode("utf-8", "surrogateescape"),
        "query_string": query,
        "root_path": "",
        "headers": list(headers) + [(b"content-length", str(len(body)).encode())],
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
        build_app(make_guard(did, "GET http://testserver/public/**"), ran),
        raise_server_exceptions=False,
    )
    r = client.get(
        "/admin/delete",
        headers={"Vouch-Credential": credential(signer, "GET http://testserver/admin/delete")},
    )
    assert (r.status_code, reason(r.json())) == (403, "resource outside scope")
    assert ran == []


def test_a_host_header_that_holds_a_path_and_a_question_mark_is_refused():
    did, signer = identity()
    ran: List[str] = []
    client = TestClient(
        build_app(make_guard(did, "GET http://testserver/public/**"), ran),
        raise_server_exceptions=False,
    )
    r = client.get(
        "/admin/delete",
        headers={
            "Host": "testserver/public/x?",
            "Vouch-Credential": credential(signer, "GET http://testserver/public/x?/admin/delete"),
        },
    )
    assert r.status_code == 403
    assert r.json()["detail"] == {
        "error": "refused",
        "reason": INVALID,
        "tool": "call",
        "detail": NOT_PLAIN_HOST,
    }
    assert ran == []


def test_a_host_header_that_holds_a_path_and_a_hash_is_refused():
    did, signer = identity()
    ran: List[str] = []
    client = TestClient(
        build_app(make_guard(did, "GET http://testserver/public/x"), ran),
        raise_server_exceptions=False,
    )
    r = client.get(
        "/admin/delete",
        headers={
            "Host": "testserver/public/x#",
            "Vouch-Credential": credential(signer, "GET http://testserver/public/x"),
        },
    )
    assert (r.status_code, reason(r.json())) == (403, INVALID)
    assert ran == []


def test_a_host_header_that_ends_in_a_hash_is_refused():
    did, signer = identity()
    ran: List[str] = []
    client = TestClient(
        build_app(make_guard(did, "GET http://testserver/**"), ran),
        raise_server_exceptions=False,
    )
    r = client.get(
        "/admin/delete",
        headers={
            "Host": "testserver#",
            "Vouch-Credential": credential(signer, "GET http://testserver"),
        },
    )
    assert (r.status_code, reason(r.json())) == (403, INVALID)
    assert ran == []


BAD_HOSTS = [
    "testserver/public/x?",
    "testserver/public/x#",
    "testserver/admin",
    "testserver?x",
    "testserver#",
    "user@testserver",
    "testserver@evil.example",
    "test\\server",
    "test server",
    "testserver ",
    "test%2eserver",
    "test%server",
    "testserver:abc",
    "testserver:80x",
    "testserver:",
    "testserver:99999",
    "testserver:+80",
    "",
    "[::1",
    "::1",
    "[fe80::1%25eth0]",
    "[::1]x",
    "[not-ipv6]",
    "a..b",
    ".testserver",
    "testserver, evil.example",
    "testserver;evil.example",
    "caf\u00e9.example",
]


@pytest.mark.parametrize("host", BAD_HOSTS)
def test_a_host_header_that_is_not_a_plain_host_is_refused(host):
    did, signer = identity()
    ran: List[str] = []
    app = build_app(make_guard(did), ran)
    try:
        signed = starlette_url_of(host, "/admin/delete")
    except ValueError:  # Starlette cannot read it at all
        signed = "GET http://testserver/admin/delete"
    status, answer = asgi_call(
        app,
        "/admin/delete",
        [
            (b"host", host.encode("latin-1", "replace")),
            (b"vouch-credential", credential(signer, signed).encode()),
        ],
    )
    assert status == 403
    assert answer["detail"] == {
        "error": "refused",
        "reason": INVALID,
        "tool": "call",
        "detail": NOT_PLAIN_HOST,
    }
    assert ran == []


def test_two_host_headers_are_refused():
    did, signer = identity()
    ran: List[str] = []
    app = build_app(make_guard(did), ran)
    cred = credential(signer, "GET http://testserver/admin/delete").encode()
    status, answer = asgi_call(
        app,
        "/admin/delete",
        [(b"host", b"testserver"), (b"host", b"evil.example"), (b"vouch-credential", cred)],
    )
    assert (status, reason(answer)) == (403, INVALID)
    assert ran == []


def test_a_resource_function_route_refuses_a_host_header_that_holds_a_path():
    did, signer = identity()
    ran: List[str] = []
    app = build_app(
        make_guard(did, "app/public/**"),
        ran,
        resource=lambda request: "app/" + request.url.path.strip("/"),
    )
    client = TestClient(app, raise_server_exceptions=False)
    r = client.get(
        "/admin/delete",
        headers={
            "Host": "testserver/public/x?",
            "Vouch-Credential": credential(signer, "app/public/x"),
        },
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
    target = "http://other.example/admin/delete"
    request = Request(
        {
            "type": "http",
            "method": "GET",
            "scheme": "http",
            "path": target,
            "raw_path": target.encode(),
            "query_string": b"",
            "root_path": "",
            "headers": with_host(signer, starlette_url_of("testserver", target)),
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
    app = build_app(make_guard(did, "GET http://testserver/files/public/**"), ran)
    status, answer = asgi_call(
        app,
        "/files/public/x#/../../admin/secret",
        with_host(signer, "GET http://testserver/files/public/x"),
    )
    assert (status, refusal_detail(answer)) == (403, NOT_PLAIN_TARGET)
    assert ran == []


@pytest.mark.parametrize(
    "sent, signed, name",
    [
        ("/files/public/what%3F", "/files/public/what%3F", "public/what?"),
        ("/files/public/a%23b", "/files/public/a%23b", "public/a#b"),
        ("/files/public/100%25", "/files/public/100%25", "public/100%"),
        ("/files/public/x%3Fy%23z%25", "/files/public/x%3Fy%23z%25", "public/x?y#z%"),
        ("/files/public/my%20report", "/files/public/my report", "public/my report"),
        ("/files/public/caf%C3%A9", "/files/public/caf\u00e9", "public/caf\u00e9"),
    ],
)
def test_the_checked_path_is_the_decoded_path_with_percent_question_and_hash_escaped(
    sent, signed, name
):
    did, signer = identity()
    ran: List[str] = []
    client = TestClient(
        build_app(make_guard(did, "GET http://testserver/files/public/**"), ran),
        raise_server_exceptions=False,
    )
    r = client.get(
        sent, headers={"Vouch-Credential": credential(signer, f"GET http://testserver{signed}")}
    )
    assert r.status_code == 200, r.json()
    assert r.json()["name"] == name


# ---------------------------------------------------------------------------
# Dot pieces and empty pieces
# ---------------------------------------------------------------------------


def test_a_query_with_dot_pieces_is_refused():
    did, signer = identity()
    ran: List[str] = []
    client = TestClient(
        build_app(make_guard(did, "GET http://testserver/public/**"), ran),
        raise_server_exceptions=False,
    )
    target = "/admin/secret?x=/../../public/y"
    r = client.get(
        target, headers={"Vouch-Credential": credential(signer, f"GET http://testserver{target}")}
    )
    assert (r.status_code, reason(r.json()), r.json()["detail"]["detail"]) == (
        403,
        INVALID,
        NOT_PLAIN_TARGET,
    )
    assert ran == []


def test_a_query_with_dot_pieces_is_refused_with_a_bound_body():
    did, signer = identity()
    ran: List[str] = []
    client = TestClient(
        build_app(make_guard(did, "POST http://testserver/public/**"), ran),
        raise_server_exceptions=False,
    )
    target = "/admin/delete-all?x=/../../public/y"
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


@pytest.mark.parametrize(
    "path, rule",
    [
        ("/admin/x/../../public/y", "GET http://testserver/public/**"),
        ("/admin/x/./y", "GET http://testserver/admin/**"),
        ("/orgs/victim/files/../../../orgs/mine/files/x", "GET http://testserver/orgs/mine/**"),
        ("/orgs/mine/files//etc/passwd", "GET http://testserver/orgs/mine/**"),
        ("/admin/x\\..\\..\\public/y", "GET http://testserver/**"),
    ],
)
def test_a_routed_path_with_dot_or_empty_pieces_is_refused(path, rule):
    did, signer = identity()
    ran: List[str] = []
    app = build_app(make_guard(did, rule), ran)
    status, answer = asgi_call(app, path, with_host(signer, f"GET http://testserver{path}"))
    assert (status, reason(answer), refusal_detail(answer)) == (403, INVALID, NOT_PLAIN_TARGET)
    assert ran == []


def test_an_escaped_dot_piece_in_the_path_is_refused():
    """TestClient decodes ``%2e`` into the routed path, as servers do."""
    did, signer = identity()
    ran: List[str] = []
    client = TestClient(
        build_app(make_guard(did, "GET http://testserver/public/**"), ran),
        raise_server_exceptions=False,
    )
    target = "/admin/x/%2e%2e/%2e%2e/public/y"
    signed = "GET http://testserver/admin/x/../../public/y"
    r = client.get(target, headers={"Vouch-Credential": credential(signer, signed)})
    assert r.status_code == 403
    assert r.json()["detail"]["detail"] == NOT_PLAIN_TARGET
    assert ran == []


def test_dot_pieces_cannot_name_another_method():
    """A rule for GET only. The routed path holds a method and a URL after
    ``..`` pieces."""
    did, signer = identity()
    ran: List[str] = []
    app = build_app(make_guard(did, "GET http://testserver/**"), ran)
    path = "/proxy/../../../GET http:/testserver/x"
    signed = http_resource("POST", f"http://testserver{path}", b"{}")
    status, answer = asgi_call(app, path, with_host(signer, signed), method="POST", body=b"{}")
    assert (status, refusal_detail(answer)) == (403, NOT_PLAIN_TARGET)
    assert ran == []


def test_a_resource_function_sees_the_routed_path():
    """A route whose resource is a function of the request. The request's
    ``url.path`` must be the routed path, or the request is refused."""
    did, signer = identity()
    ran: List[str] = []
    route_guard = RouteGuard(make_guard(did, "files/public/**"))
    api = FastAPI()
    check = route_guard(action="call", resource=lambda r: "files" + r.url.path[len("/docs-like") :])

    @api.get("/docs-like/{name:path}")
    async def by_url(name: str, passport=Depends(check)):  # noqa: B008
        ran.append(f"docs:{name}")
        return {"name": name}

    status, answer = asgi_call(
        api, "/docs-like/public/x?/../../../secret/plan", with_host(signer, "files/public/x")
    )
    assert (status, refusal_detail(answer)) == (403, NOT_PLAIN_TARGET)
    status, answer = asgi_call(api, "/docs-like/public/x?y", with_host(signer, "files/public/x"))
    assert (status, refusal_detail(answer)) == (403, NOT_PLAIN_TARGET)
    assert ran == []
    status, answer = asgi_call(api, "/docs-like/public/x", with_host(signer, "files/public/x"))
    assert status == 200
    assert ran == ["docs:public/x"]


@pytest.mark.parametrize(
    "query",
    [
        b"x=/../../public/y",
        b"x=/./a",
        b"..",
        b"x=..&y=/..",
        b"a=..\\..\\b",
        b"a=x%2f..%2fb",
        b"a=x%2F..%2Fb",
        b"a=x%5c..%5Cb",
        b"%2e%2e/b",
        b"a=/%2E%2e/b",
        b"a=/.%2e/b",
        b"a=/%2e/b",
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
        ("/a/my report", b"q=a%20b", "http://h/a/my report?q=a%20b"),
        ("/items", b"next=/home", "http://h/items?next=/home"),
        ("/items", b"url=http://a.example/b//c", "http://h/items?url=http://a.example/b//c"),
        ("/items", b"v=1.2..3&w=...", "http://h/items?v=1.2..3&w=..."),
        ("/items", b"p=/a/.b/c", "http://h/items?p=/a/.b/c"),
        ("/a?b#c%d", b"", "http://h/a%3Fb%23c%25d"),
    ],
)
def test_request_url_keeps_plain_paths_and_queries(path, query, expected):
    scope = {"scheme": "http", "path": path, "query_string": query, "headers": [(b"host", b"h")]}
    assert request_url(scope) == (expected, None)


# ---------------------------------------------------------------------------
# Ordinary requests still pass
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "host, named",
    [
        ("testserver", "testserver"),
        ("testserver:8000", "testserver:8000"),
        ("testserver:80", "testserver"),
        ("testserver:0080", "testserver"),
        ("testserver:08000", "testserver:8000"),
        ("TestServer", "testserver"),
        ("API.Example.COM:443", "api.example.com:443"),
        ("api.example.com.", "api.example.com."),
        ("my_service:8080", "my_service:8080"),
        ("xn--caf-dma.example", "xn--caf-dma.example"),
        ("127.0.0.1", "127.0.0.1"),
        ("127.0.0.1:8080", "127.0.0.1:8080"),
        ("[::1]", "[::1]"),
        ("[::1]:8080", "[::1]:8080"),
        ("[::1]:80", "[::1]"),
        ("[2001:DB8::1]:443", "[2001:db8::1]:443"),
        ("[::ffff:127.0.0.1]", "[::ffff:127.0.0.1]"),
        ("testserver:65535", "testserver:65535"),
    ],
)
def test_a_plain_host_and_port_still_pass(host, named):
    did, signer = identity()
    ran: List[str] = []
    client = TestClient(build_app(make_guard(did), ran), raise_server_exceptions=False)
    r = client.get(
        "/items?page=2",
        headers={
            "Host": host,
            "Vouch-Credential": credential(signer, f"GET http://{named}/items?page=2"),
        },
    )
    assert r.status_code == 200, r.json()
    assert ran == ["items:2"]


def test_https_drops_its_own_default_port():
    scope = {
        "scheme": "https",
        "path": "/items",
        "query_string": b"",
        "headers": [(b"host", b"API.example.com:443")],
    }
    assert request_url(scope) == ("https://api.example.com/items", None)
    scope["headers"] = [(b"host", b"api.example.com:80")]
    assert request_url(scope) == ("https://api.example.com:80/items", None)


@pytest.mark.parametrize(
    "target, signed",
    [
        ("/items?next=/home", "GET http://testserver/items?next=/home"),
        ("/items?url=http://a.example/b", "GET http://testserver/items?url=http://a.example/b"),
        ("/items?q=a%20b", "GET http://testserver/items?q=a%20b"),
        ("/files/public/", "GET http://testserver/files/public/"),
        ("/files/public/.well-known/x", "GET http://testserver/files/public/.well-known/x"),
        ("/files/public/a..b", "GET http://testserver/files/public/a..b"),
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
    app = build_app(make_guard(did, "GET http://testserver/public/**"), ran)
    scheme = "http://testserver/public/x?"
    signed = starlette_url_of("testserver", "/admin/delete").replace("http", scheme, 1)
    status, answer = asgi_call(app, "/admin/delete", with_host(signer, signed), scheme=scheme)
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
        ("h:", False),
        ("[::1]:", False),
        ("[::1]]", False),
        ("h.", True),
        ("h..", False),
        ("-", True),
        ("a" * 64, False),
    ],
)
def test_plain_host(text, plain):
    assert plain_host(text) is plain


# ---------------------------------------------------------------------------
# A real server on loopback: uvicorn with h11
# ---------------------------------------------------------------------------


class _Loopback:
    """A uvicorn server with h11 on 127.0.0.1, run in a thread of this process."""

    def __init__(self, app: Any) -> None:
        import uvicorn

        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        self.port = probe.getsockname()[1]
        probe.close()
        config = uvicorn.Config(
            app, host="127.0.0.1", port=self.port, log_level="critical", http="h11", lifespan="off"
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
    ) -> Tuple[int, Any]:
        lines = [f"{method} {target} HTTP/1.1"] + [f"{k}: {v}" for k, v in headers]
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
    prefix_app = build_app(make_guard(did, "GET http://testserver/public/**"), ran)
    with _Loopback(prefix_app) as server:
        status, answer = server.send(
            "/admin/delete",
            signed_headers(
                signer, "GET http://testserver/public/x?/admin/delete", "testserver/public/x?"
            ),
        )
        assert (status, reason(answer)) == (403, INVALID)
        status, answer = server.send(
            "/admin/delete", signed_headers(signer, "GET http://testserver", "testserver#")
        )
        assert (status, reason(answer)) == (403, INVALID)
        status, answer = server.send(
            "/public/x", signed_headers(signer, "GET http://testserver/public/x")
        )
        assert status == 200, answer
    assert ran == ["public:x"]

    ran.clear()
    exact_app = build_app(make_guard(did, "GET http://testserver/public/x"), ran)
    with _Loopback(exact_app) as server:
        status, answer = server.send(
            "/admin/delete",
            signed_headers(signer, "GET http://testserver/public/x", "testserver/public/x#"),
        )
        assert (status, reason(answer)) == (403, INVALID)
        host = f"127.0.0.1:{server.port}"
        status, answer = server.send(
            "/public/x", signed_headers(signer, f"GET http://{host}/public/x", host)
        )
        assert (status, reason(answer)) == (403, "resource outside scope")
    assert ran == []


def test_paths_and_queries_through_uvicorn_on_loopback():
    pytest.importorskip("uvicorn")
    did, signer = identity()
    ran: List[str] = []
    app = build_app(
        make_guard(
            did,
            "GET http://testserver/public/**",
            "POST http://testserver/public/**",
            "GET http://testserver/orgs/mine/**",
            "GET http://testserver/items?next=/home",
        ),
        ran,
    )
    with _Loopback(app) as server:
        refused = [
            ("GET", "/items?page=2#&page=3", "GET http://testserver/items?page=2", b""),
            (
                "GET",
                "/admin/secret?x=/../../public/y",
                "GET http://testserver/admin/secret?x=/../../public/y",
                b"",
            ),
            (
                "POST",
                "/admin/delete-all?x=/../../public/y",
                http_resource(
                    "POST", "http://testserver/admin/delete-all?x=/../../public/y", b"{}"
                ),
                b"{}",
            ),
            ("GET", "/admin/x/../../public/y", "GET http://testserver/admin/x/../../public/y", b""),
            (
                "GET",
                "/admin/x/%2e%2e/%2e%2e/public/y",
                "GET http://testserver/admin/x/../../public/y",
                b"",
            ),
            ("GET", "/admin/x/%2e%2e/%2e%2e/public/y", "GET http://testserver/public/y", b""),
            (
                "GET",
                "/orgs/victim/files/../../../orgs/mine/files/x",
                "GET http://testserver/orgs/mine/files/x",
                b"",
            ),
            (
                "GET",
                "/orgs/mine/files//etc/passwd",
                "GET http://testserver/orgs/mine/files//etc/passwd",
                b"",
            ),
            (
                "GET",
                "/files/public/x%23/../../admin/secret",
                "GET http://testserver/files/public/x",
                b"",
            ),
            (
                "POST",
                "/proxy/../../../GET%20http:/testserver/public/x",
                http_resource(
                    "POST", "http://testserver/proxy/../../../GET http:/testserver/public/x", b"{}"
                ),
                b"{}",
            ),
        ]
        for method, target, signed, body in refused:
            status, answer = server.send(target, signed_headers(signer, signed), method, body)
            assert status == 403, (target, status, answer)
        # Ordinary requests still run.
        for target, signed in [
            ("/public/y", "GET http://testserver/public/y"),
            ("/items?next=/home", "GET http://testserver/items?next=/home"),
            ("/public/my%20report", "GET http://testserver/public/my report"),
        ]:
            status, answer = server.send(target, signed_headers(signer, signed))
            assert status == 200, (target, answer)
    assert ran == ["public:y", "items:None", "public:my report"]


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

    target = "http://other.example/admin/delete"
    with _Loopback(app) as server:
        status, _ = server.send(
            target, signed_headers(signer, starlette_url_of("testserver", target))
        )
    assert status == 403
    assert seen == [INVALID]
