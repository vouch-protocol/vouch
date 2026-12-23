"""The FastAPI guard reads the address the router uses.

The path and query come from the request line, as the router reads them. The
host comes from a Host header that holds a host and an optional port and
nothing else. Any other Host header is refused before the route runs.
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

from vouch.guard import Guard
from vouch.replay import MemoryNonceTracker

pytest.importorskip("fastapi")

from fastapi import Depends, FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from starlette.datastructures import URL  # noqa: E402
from starlette.requests import Request  # noqa: E402

from vouch.guard.fastapi import RouteGuard  # noqa: E402

TARGET = "api"
INVALID = "invalid resource"


@pytest.fixture(autouse=True)
def _temp_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))


def make_guard(did: str, resource: str = "**") -> Guard:
    rules = [{"did": did, "allow": [{"action": "*", "resource": resource}]}]
    return Guard(
        policy({"issuers": [did]}, rules, target=TARGET, checks={"revocation": False}),
        replay_store=MemoryNonceTracker(),
    )


def credential(signer: Any, resource: str, action: str = "call") -> str:
    return json.dumps(signer.sign({"action": action, "target": TARGET, "resource": resource}))


def build_app(guard: Guard, ran: List[str], **route: Any) -> FastAPI:
    """Three routes behind one guard. ``ran`` records each route that ran."""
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

    @api.get("/files/{name:path}")
    async def files(name: str, passport=Depends(check)):  # noqa: B008
        ran.append(f"files:{name}")
        return {"route": "files", "name": name}

    @api.get("/items")
    async def items(page: Optional[str] = None, passport=Depends(check)):  # noqa: B008
        ran.append(f"items:{page}")
        return {"route": "items", "page": page}

    return api


def as_main_read_it(host: str, target: str) -> str:
    """The resource the guard computed before this change: Starlette's
    ``request.url``, built from the Host header and read again."""
    url = URL(f"http://{host}{target}")
    return f"GET {url.scheme}://{url.netloc}{url.path}" + (f"?{url.query}" if url.query else "")


def asgi_get(
    app: Any,
    path: str,
    headers: Sequence[Tuple[bytes, bytes]],
    *,
    query: bytes = b"",
    scheme: str = "http",
    server: Optional[Tuple[str, Optional[int]]] = ("testserver", 80),
) -> Tuple[int, Any]:
    """Run one GET through the app with an ASGI scope written by hand, so the
    request line and headers are exactly what a server could hand over."""
    scope: Dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": scheme,
        "path": path,
        "raw_path": path.encode("utf-8", "surrogateescape"),
        "query_string": query,
        "root_path": "",
        "headers": list(headers),
        "client": ("127.0.0.1", 50000),
        "server": server,
    }
    sent: List[Dict[str, Any]] = []

    async def receive() -> Dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: Dict[str, Any]) -> None:
        sent.append(message)

    asyncio.run(app(scope, receive, send))
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return sent[0]["status"], json.loads(body) if body else None


def reason(answer: Any) -> Optional[str]:
    detail = answer.get("detail") if isinstance(answer, dict) else None
    return detail.get("reason") if isinstance(detail, dict) else None


# ---------------------------------------------------------------------------
# The two reproductions, through FastAPI's TestClient
# ---------------------------------------------------------------------------


def test_a_host_header_cannot_move_the_path_into_the_query():
    did, signer = identity()
    ran: List[str] = []
    client = TestClient(
        build_app(make_guard(did, "GET http://testserver/public/**"), ran),
        raise_server_exceptions=False,
    )
    # An honest call to the admin route is outside the rule.
    honest = client.get(
        "/admin/delete",
        headers={"Vouch-Credential": credential(signer, "GET http://testserver/admin/delete")},
    )
    assert honest.status_code == 403
    assert reason(honest.json()) == "resource outside scope"
    # The Host header ends in "/public/x?", so the real path would read as a query.
    r = client.get(
        "/admin/delete",
        headers={
            "Host": "testserver/public/x?",
            "Vouch-Credential": credential(signer, "GET http://testserver/public/x?/admin/delete"),
        },
    )
    assert r.status_code == 403
    assert r.json()["detail"]["reason"] == INVALID
    assert r.json()["detail"]["error"] == "refused"
    assert ran == []


def test_a_host_header_cannot_move_the_path_into_a_fragment():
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
    assert r.status_code == 403
    assert r.json()["detail"]["reason"] == INVALID
    assert ran == []


def test_a_host_header_cannot_drop_the_whole_path():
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
    assert r.status_code == 403
    assert r.json()["detail"]["reason"] == INVALID
    assert ran == []


# ---------------------------------------------------------------------------
# Host headers that are more than a host and a port
# ---------------------------------------------------------------------------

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
        signed = as_main_read_it(host, "/admin/delete")
    except ValueError:  # Starlette cannot read it at all
        signed = "GET http://testserver/admin/delete"
    status, answer = asgi_get(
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
        "detail": "the request's Host header is not a plain host and port",
    }
    assert ran == []


def test_two_host_headers_are_refused():
    did, signer = identity()
    ran: List[str] = []
    app = build_app(make_guard(did), ran)
    cred = credential(signer, "GET http://testserver/admin/delete").encode()
    status, answer = asgi_get(
        app,
        "/admin/delete",
        [(b"host", b"testserver"), (b"host", b"evil.example"), (b"vouch-credential", cred)],
    )
    assert (status, reason(answer)) == (403, INVALID)
    assert ran == []


def test_a_resource_function_reading_the_url_is_protected_too():
    """``request.url`` is still built from the Host header, so a route whose
    resource function reads it is protected by the same refusal."""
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
# The request line, as the router reads it
# ---------------------------------------------------------------------------


def test_a_host_header_that_disagrees_with_an_absolute_target_is_refused():
    """A server that keeps an absolute-form target (``GET http://other/...``)
    as the ASGI path, as uvicorn with h11 does, hands over a path that is not
    a path. The guard refuses it, whatever the Host header says."""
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
            "headers": [
                (b"host", b"testserver"),
                (
                    b"vouch-credential",
                    credential(signer, as_main_read_it("testserver", target)).encode(),
                ),
            ],
            "server": ("testserver", 80),
        }
    )
    decision = asyncio.run(route_guard.check_request(request, action="call"))
    assert (decision.allowed, decision.reason) == (False, INVALID)
    assert decision.detail == "the request target is not a plain path and query"


def test_a_fragment_mark_in_the_query_cannot_hide_query_parameters():
    """A ``#`` that reaches the server inside the query is part of what the
    route reads, so it is part of what the credential covers."""
    did, signer = identity()
    ran: List[str] = []
    app = build_app(make_guard(did), ran)
    cred = credential(signer, "GET http://testserver/items?page=2").encode()
    status, answer = asgi_get(
        app,
        "/items",
        [(b"host", b"testserver"), (b"vouch-credential", cred)],
        query=b"page=2#&page=3",
    )
    assert (status, reason(answer)) == (403, "credential does not match request")
    assert ran == []
    # Signed for the query as sent, it runs.
    cred = credential(signer, "GET http://testserver/items?page=2%23&page=3").encode()
    status, answer = asgi_get(
        app,
        "/items",
        [(b"host", b"testserver"), (b"vouch-credential", cred)],
        query=b"page=2#&page=3",
    )
    assert status == 200
    assert ran == ["items:3"]


def test_an_escaped_fragment_mark_in_the_path_stays_in_the_path():
    """``%23`` reaches the route as ``#``. The rules see it as part of the
    path, so the ``..`` after it counts."""
    did, signer = identity()
    ran: List[str] = []
    app = build_app(make_guard(did, "GET http://testserver/files/public/**"), ran)
    cred = credential(signer, "GET http://testserver/files/public/x").encode()
    # The server has decoded %23 already: this is the path the router reads.
    status, answer = asgi_get(
        app,
        "/files/public/x#/../../admin/secret",
        [(b"host", b"testserver"), (b"vouch-credential", cred)],
    )
    assert status == 403, answer
    assert ran == []


@pytest.mark.parametrize(
    "sent, name",
    [
        ("/files/public/what%3F", "public/what?"),
        ("/files/public/a%23b", "public/a#b"),
        ("/files/public/100%25", "public/100%"),
        ("/files/public/x%3Fy%23z%25", "public/x?y#z%"),
    ],
)
def test_escaped_marks_in_the_path_read_as_the_client_sent_them(sent, name):
    did, signer = identity()
    ran: List[str] = []
    client = TestClient(
        build_app(make_guard(did, "GET http://testserver/files/public/**"), ran),
        raise_server_exceptions=False,
    )
    r = client.get(
        sent, headers={"Vouch-Credential": credential(signer, f"GET http://testserver{sent}")}
    )
    assert r.status_code == 200, r.json()
    assert r.json()["name"] == name


# ---------------------------------------------------------------------------
# Ordinary requests still pass
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "host",
    [
        "testserver",
        "testserver:8000",
        "TestServer",
        "api.example.com",
        "api.example.com.",
        "my_service:8080",
        "xn--caf-dma.example",
        "127.0.0.1",
        "127.0.0.1:8080",
        "[::1]",
        "[::1]:8080",
        "[2001:db8::1]:443",
        "[::ffff:127.0.0.1]",
        "testserver:65535",
    ],
)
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
    status, _ = asgi_get(
        app, "/items", [(b"vouch-credential", credential(signer, expected).encode())], server=server
    )
    assert status == 200
    assert ran == ["items:None"]


def test_with_no_host_header_and_no_server_address_it_is_refused():
    did, signer = identity()
    ran: List[str] = []
    app = build_app(make_guard(did), ran)
    cred = credential(signer, "GET http://testserver/items").encode()
    status, answer = asgi_get(app, "/items", [(b"vouch-credential", cred)], server=None)
    assert (status, reason(answer)) == (403, INVALID)
    assert ran == []


def test_a_scheme_other_than_http_or_https_is_refused():
    did, signer = identity()
    ran: List[str] = []
    app = build_app(make_guard(did, "GET http://testserver/public/**"), ran)
    scheme = "http://testserver/public/x?"
    cred = credential(
        signer, as_main_read_it("testserver", "/admin/delete").replace("http", scheme, 1)
    )
    status, answer = asgi_get(
        app,
        "/admin/delete",
        [(b"host", b"testserver"), (b"vouch-credential", cred.encode())],
        scheme=scheme,
    )
    assert (status, reason(answer)) == (403, INVALID)
    assert ran == []


def test_https_still_passes():
    did, signer = identity()
    ran: List[str] = []
    app = build_app(make_guard(did), ran)
    cred = credential(signer, "GET https://api.example.com/items?page=1").encode()
    status, _ = asgi_get(
        app,
        "/items",
        [(b"host", b"api.example.com"), (b"vouch-credential", cred)],
        query=b"page=1",
        scheme="https",
    )
    assert status == 200
    assert ran == ["items:1"]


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

    def get(self, target: str, headers: Sequence[Tuple[str, str]]) -> Tuple[int, Any]:
        lines = [f"GET {target} HTTP/1.1"] + [f"{k}: {v}" for k, v in headers]
        lines.append("Connection: close")
        raw = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
        with socket.create_connection(("127.0.0.1", self.port), timeout=10) as conn:
            conn.sendall(raw)
            data = b""
            while True:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                data += chunk
        head, _, body = data.partition(b"\r\n\r\n")
        status = int(head.split(b" ", 2)[1])
        try:
            return status, json.loads(body)
        except ValueError:
            return status, body


def test_the_reproductions_through_uvicorn_on_loopback():
    pytest.importorskip("uvicorn")
    pytest.importorskip("h11")
    did, signer = identity()
    ran: List[str] = []
    prefix_app = build_app(make_guard(did, "GET http://testserver/public/**"), ran)
    with _Loopback(prefix_app) as server:
        # The server hands the Host header over as it came.
        status, answer = server.get(
            "/admin/delete",
            [
                ("Host", "testserver/public/x?"),
                (
                    "Vouch-Credential",
                    credential(signer, "GET http://testserver/public/x?/admin/delete"),
                ),
            ],
        )
        assert (status, reason(answer)) == (403, INVALID)
        status, answer = server.get(
            "/admin/delete",
            [
                ("Host", "testserver#"),
                ("Vouch-Credential", credential(signer, "GET http://testserver")),
            ],
        )
        assert (status, reason(answer)) == (403, INVALID)
        # An honest call still runs.
        status, answer = server.get(
            "/public/x",
            [
                ("Host", "testserver"),
                ("Vouch-Credential", credential(signer, "GET http://testserver/public/x")),
            ],
        )
        assert status == 200, answer
    assert ran == ["public:x"]

    ran.clear()
    exact_app = build_app(make_guard(did, "GET http://testserver/public/x"), ran)
    with _Loopback(exact_app) as server:
        status, answer = server.get(
            "/admin/delete",
            [
                ("Host", "testserver/public/x#"),
                ("Vouch-Credential", credential(signer, "GET http://testserver/public/x")),
            ],
        )
        assert (status, reason(answer)) == (403, INVALID)
        host = f"127.0.0.1:{server.port}"
        status, answer = server.get(
            "/public/x",
            [
                ("Host", host),
                ("Vouch-Credential", credential(signer, f"GET http://{host}/public/x")),
            ],
        )
        # The exact rule names testserver, so this one is outside it.
        assert (status, reason(answer)) == (403, "resource outside scope")
    assert ran == []


def test_a_fragment_mark_in_the_query_through_uvicorn():
    pytest.importorskip("uvicorn")
    did, signer = identity()
    ran: List[str] = []
    app = build_app(make_guard(did), ran)
    with _Loopback(app) as server:
        status, answer = server.get(
            "/items?page=2#&page=3",
            [
                ("Host", "testserver"),
                ("Vouch-Credential", credential(signer, "GET http://testserver/items?page=2")),
            ],
        )
        assert (status, reason(answer)) == (403, "credential does not match request")
        status, answer = server.get(
            "/files/public/x%23/../../admin/secret",
            [
                ("Host", "testserver"),
                ("Vouch-Credential", credential(signer, "GET http://testserver/files/public/x")),
            ],
        )
        assert status == 403, answer
    assert ran == []


def test_an_absolute_target_through_uvicorn_is_refused_by_a_guard_on_every_request():
    """A plain ASGI app that asks the guard about every request. uvicorn with
    h11 hands the absolute target over as the path."""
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
        status, _ = server.get(
            target,
            [
                ("Host", "testserver"),
                ("Vouch-Credential", credential(signer, as_main_read_it("testserver", target))),
            ],
        )
    assert status == 403
    assert seen == [INVALID]
