"""The caller's workspace certificate, over real HTTPS on uvicorn.

``peer_certificate=`` on the MCP and FastAPI guards reads it from the ASGI
``tls`` extension, which ``vouch.integrations.uvicorn_tls.HTTPProtocol`` fills.
Every request here goes through a real handshake with a client certificate, on a
host name other than localhost.
"""

import asyncio
import contextlib
import http.client
import json
import logging
import os
import re
import shlex
import socket
import ssl
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from _spiffe_kit import Authority
from cryptography.hazmat.primitives import serialization

from vouch import AgentIdentity
from vouch.guard import Guard
from vouch.guard.fastapi import RouteGuard
from vouch.identity import spiffe

uvicorn = pytest.importorskip("uvicorn")
pytest.importorskip("mcp")

from _mcp_kit import V2, Context, connect, server_args  # noqa: E402
from _mcp_kit import SdkFastMCP as _SdkFastMCP  # noqa: E402
from mcp.server.transport_security import TransportSecuritySettings  # noqa: E402

from vouch.guard.mcp import CREDENTIAL_META_KEY, FastMCP, guard_server  # noqa: E402
from vouch.integrations.uvicorn_tls import HTTPProtocol  # noqa: E402

HOST = "tools.example.org"
SECURITY = TransportSecuritySettings(allowed_hosts=[f"{HOST}:*"], allowed_origins=[])

#: What mcp 1.x takes when a server is made and mcp 2.x takes when its web app is made.
_WEB_SETTINGS = ("host", "port", "transport_security", "stateless_http", "json_response")


def _web_settings(settings):
    """The web settings of a server, to give its web app on mcp 2.x."""
    kept = {name: settings[name] for name in _WEB_SETTINGS if name in settings and V2}
    if isinstance(kept.get("transport_security"), dict):
        kept["transport_security"] = TransportSecuritySettings(**kept["transport_security"])
    return kept


def _made(cls, *args, **settings):
    """``cls(*args, **settings)``. The web settings go to the server on mcp 1.x,
    and are kept to be given to its web app on mcp 2.x."""
    server = cls(*args, **server_args(**settings))
    server._test_web_settings = _web_settings(settings)
    return server


def SdkFastMCP(*args, **settings):  # noqa: N802 - the SDK's own server class, made as it is
    return _made(_SdkFastMCP, *args, **settings)


def _statuses(app, *calls):
    """The answers of a web app to calls that each name a host (and a web page)."""
    from starlette.testclient import TestClient

    listing = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    answers = []
    with TestClient(app, base_url="http://localhost:8000") as browser:  # an app runs once
        for host, origin in calls:
            head = {
                "Accept": "application/json, text/event-stream",
                "Mcp-Protocol-Version": "2025-06-18",
                "Host": host,
            }
            if origin is not None:
                head["Origin"] = origin
            answers.append(browser.post("/mcp", json=listing, headers=head).status_code)
    return answers


def _app(server, **more):
    """The server's streamable HTTP app, with the web settings it was made with."""
    return server.streamable_http_app(**{**getattr(server, "_test_web_settings", {}), **more})


def _pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


class Site:
    """A trust domain, its certificates on disk, and two bound agents."""

    def __init__(self, folder):
        self.folder = folder
        now = datetime.now(timezone.utc)
        self.times = {
            "not_before": now - timedelta(minutes=5),
            "not_after": now + timedelta(hours=1),
        }
        self.ca = Authority("example.org", now=now)
        self.other_ca = Authority("other.org", now=now)
        self.ca_pem = _pem(self.ca.cert)
        self.ca_file = folder / "ca.pem"
        # The server trusts both authorities for TLS, as with a federated partner.
        self.ca_file.write_text(self.ca_pem + _pem(self.other_ca.cert))
        self.files = {}
        self.save("server", self.ca.svid(dns=[HOST], uris=[], **self.times))
        self.save("alice", self.ca.svid("/alice", **self.times))
        self.save("bob", self.ca.svid("/bob", **self.times))
        self.save("elsewhere", self.other_ca.svid("/alice", **self.times))
        self.save(
            "impostor",
            self.other_ca.svid(uris=["spiffe://example.org/alice"], **self.times),
        )
        self.alice, self.bob = AgentIdentity(persist=False), AgentIdentity(persist=False)
        self.bindings = [
            spiffe.issue_binding(self.alice.signer, "spiffe://example.org/alice"),
            spiffe.issue_binding(self.bob.signer, "spiffe://example.org/bob"),
        ]
        self.policy = {
            "version": 1,
            "target": "files",
            "trust": {"issuers": [self.alice.did, self.bob.did]},
            "checks": {"revocation": False},
            "rules": [{"did": "*", "allow": [{"action": "*", "target": "*", "resource": "**"}]}],
        }

    def save(self, name, made):
        cert, key = made
        paths = self.folder / f"{name}.pem", self.folder / f"{name}.key"
        paths[0].write_text(_pem(cert))
        paths[1].write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        self.files[name] = tuple(str(p) for p in paths)

    def guard(self):
        from vouch.policy import resolve_policy

        bindings = spiffe.SpiffeBindings(self.bindings, trust_domains=["example.org"])
        return Guard(resolve_policy(self.policy), spiffe=bindings)

    def reader(self):
        return spiffe.PeerCertificate({"example.org": [self.ca_pem]})

    def client(self, who):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(str(self.ca_file))
        if who is not None:
            context.load_cert_chain(*self.files[who])
        return context


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    return Site(tmp_path_factory.mktemp("site"))


class _Connection(http.client.HTTPSConnection):
    """To the server's own name, wherever that points."""

    def connect(self):
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=20)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def send(site, port, who, body, path="/mcp", method="POST", **headers):
    connection = _Connection(HOST, port, context=site.client(who), timeout=20)
    try:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            **{name.replace("_", "-"): value for name, value in headers.items()},
        }
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read().decode()
    finally:
        connection.close()


def signed_call(agent, doc="q3", number=1):
    resource = json.dumps({"doc": doc}, separators=(",", ":"))
    credential = agent.sign(action="read", target="files", resource=resource)
    params = {"name": "read", "arguments": {"doc": doc}, "_meta": {CREDENTIAL_META_KEY: credential}}
    return json.dumps({"jsonrpc": "2.0", "id": number, "method": "tools/call", "params": params})


def outcome(text):
    data = [line[6:] for line in text.splitlines() if line.startswith("data: ")]
    return json.loads(data[-1] if data else text)["result"]["content"][0]["text"]


def call(site, port, who, by, doc="q3", **headers):
    status, _, text = send(site, port, who, signed_call(by, doc), **headers)
    assert status == 200, text
    return outcome(text)


@contextlib.contextmanager
def serving(app, site, **settings):
    options = {
        "http": HTTPProtocol,
        "ssl_certfile": site.files["server"][0],
        "ssl_keyfile": site.files["server"][1],
        "ssl_ca_certs": str(site.ca_file),
        "ssl_cert_reqs": ssl.CERT_REQUIRED,
        **settings,
    }
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    server = uvicorn.Server(uvicorn.Config(app, log_level="error", **options))
    thread = threading.Thread(target=server.run, args=([listener],), daemon=True)
    thread.start()
    limit = time.monotonic() + 20
    while not server.started:
        assert thread.is_alive() and time.monotonic() < limit
        time.sleep(0.01)
    try:
        yield listener.getsockname()[1]
    finally:
        server.should_exit = True
        thread.join(20)
        listener.close()


def _ours(site, reader, guard, **settings):
    server = _made(
        FastMCP,
        "files",
        guard=guard,
        peer_certificate=reader,
        transport_security=SECURITY,
        **settings,
    )

    @server.tool()
    def read(doc: str) -> str:
        return f"read {doc}"

    return server


def _guarded(site, reader, guard, **settings):
    server = SdkFastMCP("files", transport_security=SECURITY, **settings)

    @server.tool()
    def read(doc: str) -> str:
        return f"read {doc}"

    return guard_server(server, guard=guard, peer_certificate=reader)


@pytest.fixture(params=[_ours, _guarded], ids=["FastMCP", "guard_server"])
def build(request, site):
    def made(reader=None, guard=None, **settings):
        settings.setdefault("stateless_http", True)
        return request.param(site, reader or site.reader(), guard or site.guard(), **settings)

    return made


# -- MCP ------------------------------------------------------------------------------


def test_each_workspace_makes_its_own_agents_calls_and_no_others(site, build):
    with serving(_app(build()), site) as port:
        assert call(site, port, "alice", site.alice) == "read q3"
        assert call(site, port, "bob", site.bob) == "read q3"
        # Each sends a call the other signed, that nobody has used yet.
        for who, by in [("bob", site.alice), ("alice", site.bob)]:
            refused = call(site, port, who, by)
            assert "untrusted issuer" in refused and "read q3" not in refused


def test_calls_that_come_in_at_the_same_time_are_kept_apart(site, build):
    wanted = [
        ("alice" if i % 2 else "bob", site.alice if i % 3 else site.bob, f"r{i}") for i in range(24)
    ]
    with serving(_app(build()), site) as port, ThreadPoolExecutor(8) as pool:
        got = list(pool.map(lambda w: call(site, port, *w), wanted))
    for (who, by, doc), text in zip(wanted, got):
        assert (text == f"read {doc}") == ((who == "alice") == (by is site.alice)), (who, doc, text)


def test_a_session_does_not_lend_its_first_callers_workspace(site, build):
    hello = {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "1"},
    }
    start = json.dumps({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": hello})
    ready = json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})
    with serving(_app(build(stateless_http=False)), site) as port:
        _, headers, _ = send(site, port, "alice", start)
        session = {"mcp_session_id": headers["mcp-session-id"]}
        send(site, port, "alice", ready, **session)
        assert "untrusted issuer" in call(site, port, "bob", site.alice, **session)
        assert call(site, port, "alice", site.alice, **session) == "read q3"


def test_a_certificate_that_does_not_count_gives_no_workspace(site, build, caplog):
    reader = site.reader()
    with serving(_app(build(reader)), site) as port:
        with caplog.at_level(logging.WARNING, logger="vouch.identity.spiffe"):
            for _ in range(2):
                assert "no SPIFFE ID" in call(site, port, "elsewhere", site.alice)
                # A partner's authority cannot name a workspace of this trust domain.
                assert "no SPIFFE ID" in call(site, port, "impostor", site.alice)
    lines = [r.getMessage() for r in caplog.records]
    assert sum("no entry for its trust domain" in line for line in lines) == 1
    assert sum("no authority in peer_certificate= signed it" in line for line in lines) == 1


def test_a_client_with_no_certificate_is_turned_away(site, build):
    with serving(_app(build()), site) as port:
        with pytest.raises((ssl.SSLError, OSError, http.client.HTTPException)):
            send(site, port, None, signed_call(site.alice))


@pytest.mark.parametrize(
    "settings, who, fix",
    [
        ({"ssl_cert_reqs": ssl.CERT_OPTIONAL}, "alice", "--ssl-cert-reqs 2"),
        ({"ssl_cert_reqs": ssl.CERT_OPTIONAL}, None, "--ssl-cert-reqs 2"),
        ({"ssl_cert_reqs": ssl.CERT_NONE}, "alice", "--ssl-cert-reqs 2"),
        ({"http": "auto"}, "alice", "--http vouch.integrations.uvicorn_tls:HTTPProtocol"),
    ],
)
def test_a_server_set_up_without_it_refuses_and_says_what_to_add(
    site, build, caplog, settings, who, fix
):
    spoofed = {"X_Forwarded_Client_Cert": "URI=spiffe://example.org/alice"}
    with serving(_app(build(site.reader())), site, **settings) as port:
        with caplog.at_level(logging.WARNING, logger="vouch.identity.spiffe"):
            for _ in range(2):
                assert "no SPIFFE ID" in call(site, port, who, site.alice, **spoofed)
    lines = [r.getMessage() for r in caplog.records if r.name == "vouch.identity.spiffe"]
    assert len(lines) == 1 and fix in lines[0]


def test_over_stdio_there_is_no_workspace(site, build, caplog):
    async def run():
        server = build()
        async with connect(server) as client:
            request = json.loads(signed_call(site.alice))["params"]
            result = await client.call_tool("read", request["arguments"], meta=request["_meta"])
            return result.content[0].text

    with caplog.at_level(logging.WARNING, logger="vouch.identity.spiffe"):
        assert "no SPIFFE ID" in asyncio.run(run())
    assert sum("stdio" in r.getMessage() for r in caplog.records) == 1


def test_a_tool_cannot_lend_its_caller_to_another_server(site, build):
    inner = build()
    outer = SdkFastMCP("outer", transport_security=SECURITY, stateless_http=True)

    @outer.tool()
    async def read(doc: str) -> str:
        async with connect(inner) as client:
            request = json.loads(signed_call(site.alice))["params"]
            result = await client.call_tool("read", request["arguments"], meta=request["_meta"])
            return result.content[0].text

    guard_server(outer, guard=site.guard(), peer_certificate=site.reader())
    with serving(_app(outer), site) as port:
        assert "no SPIFFE ID" in call(site, port, "alice", site.alice)


def test_a_tool_that_takes_the_sdks_context(site):
    server = _ours(site, site.reader(), site.guard(), stateless_http=True)

    @server.tool(name="show")
    async def show(doc: str, ctx: Context) -> str:
        return f"show {doc}"

    message = json.loads(signed_call(site.alice))
    credential = site.alice.sign(action="show", target="files", resource='{"doc":"q3"}')
    message["params"].update({"name": "show", "_meta": {CREDENTIAL_META_KEY: credential}})
    with serving(_app(server), site) as port:
        assert "untrusted issuer" in outcome(send(site, port, "bob", json.dumps(message))[2])
        assert outcome(send(site, port, "alice", json.dumps(message))[2]) == "show q3"


def test_it_says_at_start_when_nothing_reads_the_certificate(site, caplog):
    with caplog.at_level(logging.WARNING, logger="vouch.guard"):
        FastMCP("files", guard=site.guard())
        guard_server(SdkFastMCP("files"), guard=site.guard())
    lines = [r.getMessage() for r in caplog.records if "peer_certificate=" in r.getMessage()]
    assert len(lines) == 2


@pytest.mark.parametrize("wrong", ["ca.pem", {"example.org": []}, object()])
def test_it_takes_a_peer_certificate_only(site, wrong):
    with pytest.raises(TypeError, match="PeerCertificate"):
        FastMCP("files", guard=site.guard(), peer_certificate=wrong)
    with pytest.raises(TypeError, match="PeerCertificate"):
        guard_server(SdkFastMCP("files"), guard=site.guard(), peer_certificate=wrong)


def test_a_guarded_server_takes_the_same_reader_and_refuses_another(site):
    guard, reader = site.guard(), site.reader()
    for server in (
        guard_server(SdkFastMCP("files"), guard=guard, peer_certificate=reader),
        FastMCP("files", guard=guard, peer_certificate=reader),
    ):
        assert guard_server(server, peer_certificate=reader) is server
        with pytest.raises(ValueError, match="guarded already"):
            guard_server(server, peer_certificate=site.reader())


# -- the web server --------------------------------------------------------------------


@pytest.mark.parametrize("implementation", ["h11", "httptools", "zttp"])
def test_every_http_parser_uvicorn_has(site, build, implementation, monkeypatch):
    """The class is made from the one uvicorn picks. Here it is made again from
    each parser that is installed."""
    import importlib

    from uvicorn.config import HTTP_PROTOCOLS
    from uvicorn.importer import import_from_string
    from uvicorn.protocols.http import auto

    import vouch.integrations.uvicorn_tls as module

    pytest.importorskip(implementation)
    base = import_from_string(HTTP_PROTOCOLS[implementation])
    monkeypatch.setattr(auto, "AutoHTTPProtocol", base)
    try:
        protocol = importlib.reload(module).HTTPProtocol
        assert issubclass(protocol, base)
        with serving(_app(build()), site, http=protocol) as port:
            assert call(site, port, "alice", site.alice) == "read q3"
            assert "untrusted issuer" in call(site, port, "bob", site.alice)
    finally:
        monkeypatch.undo()
        importlib.reload(module)


def test_the_app_sees_the_connections_own_certificate_on_every_request(site):
    seen = []

    async def app(scope, receive, send):
        if scope["type"] != "http":
            return
        reader = site.reader()
        seen.append(reader.read_or_none(scope))
        scope["extensions"]["tls"].clear()  # for this request only
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    with serving(app, site, lifespan="off") as port:
        connection = _Connection(HOST, port, context=site.client("alice"), timeout=20)
        for _ in range(2):  # on one connection
            connection.request("GET", "/")
            assert connection.getresponse().read() == b"ok"
        connection.close()
        send(site, port, "bob", None, "/", "GET")
    assert seen == ["spiffe://example.org/alice"] * 2 + ["spiffe://example.org/bob"]


def test_uvicorns_access_log_still_names_the_client_behind_a_proxy(site):
    lines = []
    listener = logging.Handler()
    listener.emit = lambda record: lines.append(record.getMessage())
    access = logging.getLogger("uvicorn.access")

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    with serving(app, site, lifespan="off", forwarded_allow_ips="127.0.0.1") as port:
        level = access.level
        access.addHandler(listener)
        access.setLevel(logging.INFO)
        try:
            send(site, port, "alice", None, "/", "GET", X_Forwarded_For="203.0.113.7")
        finally:
            access.setLevel(level)
            access.removeHandler(listener)
    assert len(lines) == 1 and lines[0].startswith("203.0.113.7")


def test_without_https_the_extension_says_so(site):
    seen = []

    async def app(scope, receive, send):
        seen.append(scope["extensions"]["tls"])
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    plain = dict.fromkeys(["ssl_certfile", "ssl_keyfile", "ssl_ca_certs"])
    with serving(app, site, lifespan="off", **plain) as port:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
        connection.request("GET", "/")
        assert connection.getresponse().read() == b"ok"
        connection.close()
    assert seen == [{"tls_used": False}]


def test_the_same_class_serves_the_fastapi_guard(site):
    fastapi = pytest.importorskip("fastapi")
    app = fastapi.FastAPI()
    guard = RouteGuard(site.guard(), peer_certificate=site.reader())
    allowed = fastapi.Depends(guard("read", resource="reports/{doc}"))

    @app.get("/reports/{doc}")
    def read(doc: str, _=allowed):
        return {"read": doc}

    def get(port, who, by):
        credential = by.sign(action="read", target="files", resource="reports/q3")
        header = {"Vouch_Credential": json.dumps(credential)}
        return send(site, port, who, None, "/reports/q3", "GET", **header)[0]

    with serving(app, site) as port:
        assert get(port, "alice", site.alice) == 200
        assert get(port, "bob", site.alice) == 401
        assert get(port, "bob", site.bob) == 200


# -- a certificate signed through another one --------------------------------------------


@pytest.mark.skipif(sys.version_info < (3, 13), reason="Python gives the leaf alone before 3.13")
def test_a_resumed_connection_keeps_its_workspace(site, build):
    """The second connection resumes the first one's TLS session, and the server
    then sees the workspace's certificate alone, without the one that signed it."""
    middle, middle_key = site.ca.svid(ca=True, uris=[], subject="middle", **site.times)
    under = Authority("example.org", now=datetime.now(timezone.utc))
    under.cert, under.key = middle, middle_key
    site.save("through", under.svid("/alice", **site.times))
    with open(site.files["through"][0], "a") as handle:
        handle.write(_pem(middle))
    reader = site.reader()
    context = site.client("through")
    session = None
    with serving(_app(build(reader)), site) as port:
        for number in range(3):
            raw = socket.create_connection(("127.0.0.1", port), timeout=20)
            with context.wrap_socket(raw, server_hostname=HOST, session=session) as sock:
                body = signed_call(site.alice, f"q{number}").encode()
                head = [
                    "POST /mcp HTTP/1.1",
                    f"Host: {HOST}:{port}",
                    "Content-Type: application/json",
                    "Accept: application/json, text/event-stream",
                    "Connection: close",
                    f"Content-Length: {len(body)}",
                ]
                sock.sendall("\r\n".join(head).encode() + b"\r\n\r\n" + body)
                text = b"".join(iter(lambda: sock.recv(65536), b"")).decode()
                assert sock.session_reused is (number > 0)
                session = sock.session
            assert outcome(text) == f"read q{number}"
    # What was kept serves its own trust domain, and only what it signed.
    chain = [Path(site.files[name][0]).read_text() for name in ("impostor", "alice")]
    tls = {"tls_used": True, "client_cert_chain": chain[:1]}
    assert reader.read_or_none({"extensions": {"tls": tls}}) is None
    fresh = {"tls_used": True, "client_cert_chain": [_pem(under.svid("/bob", **site.times)[0])]}
    assert site.reader().read_or_none({"extensions": {"tls": fresh}}) is None


# -- the name callers use ----------------------------------------------------------------


def _named(site, made=FastMCP, **settings):
    server = _made(
        made,
        "files",
        peer_certificate=site.reader(),
        json_response=True,
        stateless_http=True,
        **settings,
    )

    @server.tool()
    def read(doc: str) -> str:
        return f"read {doc}"

    return _app(server)


def test_hostname_is_the_name_the_server_answers_to(site):
    with serving(_named(site, guard=site.guard(), hostname=HOST), site) as port:
        assert call(site, port, "alice", site.alice) == "read q3"
        for host in (HOST, f"{HOST}:{port}", f"{HOST}:443"):
            assert call(site, port, "alice", site.alice, Host=host) == "read q3"
        # A health check from the machine itself goes on working.
        for host in ("localhost", f"localhost:{port}", f"127.0.0.1:{port}"):
            assert call(site, port, "alice", site.alice, Host=host) == "read q3"
        for host in ("evil.example", f"evil.example:{port}", f"{HOST}.evil.example"):
            assert send(site, port, "alice", signed_call(site.alice), Host=host)[0] == 421, host


def test_the_policy_can_name_the_host_too(site):
    from vouch.policy import resolve_policy

    policy = resolve_policy({**site.policy, "network": {"allowedHosts": [HOST]}})
    guard = Guard(policy, spiffe=spiffe.SpiffeBindings(site.bindings))
    with serving(_named(site, guard=guard), site) as port:
        assert call(site, port, "alice", site.alice) == "read q3"
        assert call(site, port, "alice", site.alice, Host=f"localhost:{port}") == "read q3"
        assert send(site, port, "alice", signed_call(site.alice), Host="evil.example")[0] == 421


def _built(site, **settings):
    """A server that was made with the MCP library's own class."""
    server = SdkFastMCP("files", json_response=True, stateless_http=True)

    @server.tool()
    def read(doc: str) -> str:
        return f"read {doc}"

    return guard_server(server, peer_certificate=site.reader(), **settings)


def test_a_server_that_is_already_built_answers_to_a_name_too(site):
    from vouch.policy import resolve_policy

    policy = resolve_policy({**site.policy, "network": {"allowedHosts": [HOST]}})
    by_policy = Guard(policy, spiffe=spiffe.SpiffeBindings(site.bindings))
    for made in (
        _built(site, guard=site.guard(), hostname=HOST.upper()),
        _built(site, guard=by_policy),
    ):
        with serving(_app(made), site) as port:
            for host in (HOST, f"{HOST}:{port}", f"localhost:{port}"):
                assert call(site, port, "alice", site.alice, Host=host) == "read q3"
            assert send(site, port, "alice", signed_call(site.alice), Host="evil.example")[0] == 421


def test_a_name_that_would_not_count_is_an_error(site):
    from mcp.server.lowlevel import Server

    late = SdkFastMCP("files")
    _app(late)
    with pytest.raises(ValueError, match="comes too late"):
        guard_server(late, guard=site.guard(), hostname=HOST)
    if not V2:  # mcp 2.x takes names where the low-level server makes its web app
        with pytest.raises(ValueError, match="where you make its web app"):
            guard_server(Server("files"), guard=site.guard(), hostname=HOST)
    twice = _built(site, guard=site.guard(), hostname=HOST)
    assert guard_server(twice, hostname=HOST) is twice
    with pytest.raises(ValueError, match="guarded already"):
        guard_server(twice, hostname="other.example.org")


def test_a_policys_names_that_come_too_late_are_said_in_the_log(site, caplog):
    from vouch.policy import resolve_policy

    policy = resolve_policy({**site.policy, "network": {"allowedHosts": [HOST]}})
    late = SdkFastMCP("files")
    _app(late)
    before = None if V2 else late.settings.transport_security
    guard_server(late, guard=Guard(policy, spiffe=spiffe.SpiffeBindings(site.bindings)))
    if V2:
        # mcp 2.x says it for all the policy's network settings together.
        assert "network settings comes too late" in caplog.text
        return
    assert late.settings.transport_security is before
    assert "allowedHosts comes too late" in caplog.text
    # Each setting that is lost is named, and no other: with the check of names
    # turned off, the names do not matter.
    network = {"allowedHosts": [HOST], "allowedOrigins": ["https://app.example.com"]}
    policy = resolve_policy({**site.policy, "network": network})
    for checks, lost in ((True, {"allowedHosts", "allowedOrigins"}), (False, {"allowedOrigins"})):
        caplog.clear()
        late = SdkFastMCP("files")
        late.settings.transport_security = TransportSecuritySettings(
            enable_dns_rebinding_protection=checks
        )
        _app(late)
        guard_server(late, guard=Guard(policy, spiffe=spiffe.SpiffeBindings(site.bindings)))
        assert set(re.findall(r"network\.(\w+) comes too late", caplog.text)) == lost


def test_a_policys_names_join_the_servers_own_setting(site):
    """The two ways to make a guarded server agree."""
    from mcp.server.transport_security import TransportSecuritySettings

    from vouch.policy import resolve_policy

    policy = resolve_policy({**site.policy, "network": {"allowedHosts": [HOST]}})

    def made(security):
        guard = Guard(policy, spiffe=spiffe.SpiffeBindings(site.bindings))
        yield _made(
            FastMCP,
            "files",
            guard=guard,
            transport_security=security,
            json_response=True,
            stateless_http=True,
        )
        server = SdkFastMCP(
            "files", transport_security=security, json_response=True, stateless_http=True
        )
        yield guard_server(server, guard=Guard(policy, spiffe=spiffe.SpiffeBindings(site.bindings)))

    mine = TransportSecuritySettings(allowed_hosts=["mine.example"], allowed_origins=["https://a"])
    for server in made(mine):
        if V2:
            # mcp 2.x keeps the names in the web app: ask it.
            app = _app(server)
            assert _statuses(
                app,
                ("mine.example", None),
                (HOST, None),
                ("localhost", None),
                ("evil.example", None),
                (HOST, "https://a"),
                (HOST, "https://evil.example"),
            ) == [200, 200, 200, 421, 200, 403]
            continue
        settings = server.settings.transport_security
        assert {"mine.example", HOST} <= set(settings.allowed_hosts)
        assert "https://a" in settings.allowed_origins
        assert settings.enable_dns_rebinding_protection is True
    # An owner that turned the check off keeps it off.
    off = TransportSecuritySettings(enable_dns_rebinding_protection=False)
    for server in made(off):
        if V2:
            assert _statuses(_app(server), ("evil.example", None)) == [200]
            continue
        assert server.settings.transport_security == off


def test_a_name_in_the_code_joins_the_policys(site):
    from vouch.policy import resolve_policy

    network = {"allowedHosts": [HOST], "allowedOrigins": ["https://app.example"]}
    policy = resolve_policy({**site.policy, "network": network})

    def guard():
        return Guard(policy, spiffe=spiffe.SpiffeBindings(site.bindings))

    other = "other.example.org"
    for made in (
        lambda: _named(site, guard=guard(), hostname=other),
        lambda: _app(_built(site, guard=guard(), hostname=other)),
        # The server's own setting may be a plain dict.
        lambda: _named(site, guard=guard(), transport_security={"allowed_hosts": [other]}),
    ):
        with serving(made(), site) as port:
            for host in (HOST, other, f"localhost:{port}"):
                assert call(site, port, "alice", site.alice, Host=host) == "read q3"
            for origin, answer in (("https://app.example", 200), ("https://evil.example", 403)):
                sent = send(site, port, "alice", signed_call(site.alice), Host=HOST, Origin=origin)
                assert sent[0] == answer, origin


def test_a_browser_may_call_from_a_listed_page(site):
    """A browser first asks whether the page may call, and reads the answer."""
    from starlette.testclient import TestClient

    from vouch.policy import resolve_policy

    page = "https://app.example"
    # However it is written: a browser sends small letters and no usual port.
    policy = resolve_policy(
        {**site.policy, "network": {"allowedOrigins": ["https://App.Example:443"]}}
    )

    def guard():
        return Guard(policy, spiffe=spiffe.SpiffeBindings(site.bindings))

    class Wrapped(FastMCP):
        def streamable_http_app(self, transport_security=None, **kwargs):
            if V2:  # the SDK's web app takes the names; this one passes them on
                kwargs["transport_security"] = transport_security
            inner = super().streamable_http_app(**kwargs)

            async def app(scope, receive, send):
                await inner(scope, receive, send)

            return app

    ask = {
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "content-type,mcp-protocol-version",
    }
    head = {"Accept": "application/json, text/event-stream", "Mcp-Protocol-Version": "2025-06-18"}
    listing = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    for app in (
        _named(site, guard=guard()),
        _named(site, guard=guard(), host="0.0.0.0"),
        _named(site, guard=guard(), hostname=HOST),
        _app(_built(site, guard=guard())),
        _named(site, made=Wrapped, guard=guard()),
    ):
        with TestClient(app, base_url="http://localhost:8000") as browser:
            asked = browser.options("/mcp", headers={"Origin": page, **ask})
            assert asked.status_code == 200
            assert asked.headers["access-control-allow-origin"] == page
            sent = browser.post("/mcp", json=listing, headers={"Origin": page, **head})
            assert sent.status_code == 200, sent.text
            assert sent.headers["access-control-allow-origin"] == page
            other = {"Origin": "https://evil.example"}
            asked = browser.options("/mcp", headers={**other, **ask})
            assert asked.status_code == 400
            assert "access-control-allow-origin" not in asked.headers
            sent = browser.post("/mcp", json=listing, headers={**other, **head})
            assert "access-control-allow-origin" not in sent.headers


def test_a_policy_that_lists_web_pages_alone(site):
    """They may call a server that looks at names. One that answers to every
    name goes on doing so."""
    from vouch.policy import resolve_policy

    policy = resolve_policy({**site.policy, "network": {"allowedOrigins": ["https://app.example"]}})
    made = {}
    for host in ("127.0.0.1", "0.0.0.0"):
        guard = Guard(policy, spiffe=spiffe.SpiffeBindings(site.bindings))
        server = _made(
            FastMCP,
            "files",
            guard=guard,
            peer_certificate=site.reader(),
            host=host,
            json_response=True,
            stateless_http=True,
        )
        if V2:
            app = _app(server)
            if host == "127.0.0.1":
                assert _statuses(
                    app,
                    ("localhost:8000", "https://app.example"),
                    ("localhost:8000", "https://evil.example"),
                    ("evil.example", None),
                ) == [200, 403, 421]
            else:  # it answers to every name, and goes on doing so
                assert _statuses(app, ("evil.example", "https://evil.example")) == [200]
            continue
        made[host] = server.settings.transport_security
    if V2:
        return
    assert "https://app.example" in made["127.0.0.1"].allowed_origins
    assert made["127.0.0.1"].allowed_hosts == ["127.0.0.1:*", "localhost:*", "[::1]:*"]
    assert made["0.0.0.0"] is None


def test_a_server_that_answers_to_every_name_has_nothing_to_be_told(site, caplog):
    from mcp.server.transport_security import TransportSecuritySettings

    from vouch.policy import resolve_policy

    policy = resolve_policy({**site.policy, "network": {"allowedHosts": [HOST]}})
    off = TransportSecuritySettings(enable_dns_rebinding_protection=False)
    server = SdkFastMCP("files", transport_security=off, json_response=True, stateless_http=True)
    if V2:
        # mcp 2.x is given the names when the web app is made, so it is guarded first.
        guard_server(
            server,
            guard=Guard(policy, spiffe=spiffe.SpiffeBindings(site.bindings)),
            peer_certificate=site.reader(),
        )
        assert "allowedHosts" not in caplog.text
        assert _statuses(_app(server), ("evil.example", None)) == [200]
        return
    _app(server)
    guard_server(
        server,
        guard=Guard(policy, spiffe=spiffe.SpiffeBindings(site.bindings)),
        peer_certificate=site.reader(),
    )
    assert "allowedHosts" not in caplog.text
    assert server.settings.transport_security == off


def test_the_low_level_server_says_that_its_names_do_not_count(site, caplog):
    from mcp.server.lowlevel import Server

    from vouch.policy import resolve_policy

    policy = resolve_policy({**site.policy, "network": {"allowedHosts": [HOST]}})
    guard_server(Server("files"), guard=Guard(policy, spiffe=spiffe.SpiffeBindings(site.bindings)))
    if V2:  # mcp 2.x takes the names where the low-level server makes its web app
        assert "does not reach this kind of server" not in caplog.text
        return
    assert "allowedHosts does not reach this kind of server" in caplog.text


def test_the_same_hostname_twice_is_no_error(site):
    server = FastMCP("files", guard=site.guard(), hostname=HOST)
    assert guard_server(server, hostname=HOST) is server
    with pytest.raises(ValueError, match="guarded already"):
        guard_server(server, hostname="other.example.org")


def test_an_sdk_whose_server_takes_no_names(site, monkeypatch, caplog):
    """mcp 2.x takes them where its web app is made."""
    from types import SimpleNamespace

    from vouch.guard import mcp as guarded
    from vouch.policy import resolve_policy

    server = SimpleNamespace(settings=SimpleNamespace())
    policy = resolve_policy({**site.policy, "network": {"allowedHosts": [HOST]}})
    with pytest.raises(ValueError, match="where you make its web app"):
        guarded._name_server(server, HOST, policy.network)
    guarded._name_server(server, None, policy.network)
    assert "allowedHosts does not reach this kind of server" in caplog.text


def test_hostname_takes_a_name(site):
    for bad in ("", f"https://{HOST}", f"{HOST}/mcp", "two names", "*.example.org", "*"):
        with pytest.raises(ValueError, match="hostname="):
            _named(site, guard=site.guard(), hostname=bad)
    if not V2:  # on mcp 2.x the names given to the web app join the hostname
        with pytest.raises(ValueError, match="not both"):
            _named(site, guard=site.guard(), hostname=HOST, transport_security=SECURITY)


# -- a reader that nothing uses ----------------------------------------------------------


def test_a_certificate_reader_needs_a_guard_that_checks_the_workspace(site):
    """Reading the workspace and checking nothing would let every workspace in."""
    from vouch.policy import resolve_policy

    policy = resolve_policy(site.policy)
    for wrong in (
        lambda: FastMCP("files", guard=Guard(policy), peer_certificate=site.reader()),
        lambda: FastMCP("files", policy=policy, peer_certificate=site.reader()),
        lambda: guard_server(SdkFastMCP("f"), guard=Guard(policy), peer_certificate=site.reader()),
        lambda: guard_server(SdkFastMCP("f"), policy=policy, peer_certificate=site.reader()),
        lambda: RouteGuard(Guard(policy), peer_certificate=site.reader()),
    ):
        with pytest.raises(ValueError, match="spiffe=SpiffeBindings"):
            wrong()


# -- the guide, word for word --------------------------------------------------------------

ROOT = Path(__file__).resolve().parents[1]


def _steps():
    """The commands and programs of the guide's five steps."""
    guide = (ROOT / "docs" / "spiffe-bridge.md").read_text()
    part = guide.split("### An MCP server, from start to end", 1)[1].split("\n### ", 1)[0]
    found = re.findall(r"```(bash|python)\n(.*?)```", part, re.S)
    assert [kind for kind, _ in found] == ["bash", "bash", "python", "bash", "python", "bash"]
    return [text.strip() for _, text in found]


def _program(folder):
    environment = {
        **os.environ,
        "PYTHONPATH": os.pathsep.join([str(folder), str(ROOT)]),
        "HOME": str(folder / "home"),
        "COLUMNS": "200",
    }
    for name in ("VOUCH_DIR", "VOUCH_DID", "VOUCH_KEY", "VOUCH_GRANT", "VOUCH_POLICY"):
        environment.pop(name, None)
    (folder / "home").mkdir(exist_ok=True)
    return environment


def _vouch(folder, line):
    words = shlex.split(line)
    assert words.pop(0) == "vouch"
    done = subprocess.run(
        [sys.executable, "-m", "vouch.cli", *words],
        cwd=folder,
        env=_program(folder),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    return done.stdout.strip()


@pytest.mark.parametrize("workers", [1, 2])
def test_the_guide_from_start_to_end(site, tmp_path, workers):
    """Every step as the guide gives it. Only the port, the address behind the
    name, and who gives the grants are the test's own."""
    bind, policy, server, start, client, call_it = _steps()
    if not V2:  # the two changes the guide gives for mcp 1.x
        assert client.count("httpx2") == 2 and client.count("as (read, write)") == 1
        client = client.replace("httpx2", "httpx").replace(
            "as (read, write)", "as (read, write, _)"
        )
    here, there = tmp_path / "server", tmp_path / "agent"
    owner = tmp_path / "owner"
    for folder in (here, there, owner):
        folder.mkdir()
    for folder, name, saved in (
        (there, "alice", "alice"),
        (there, "bob", "bob"),
        (here, "server", "server"),
    ):
        for path, end in zip(site.files[name], ("pem", "key")):
            (folder / f"{saved}.{end}").write_bytes(Path(path).read_bytes())
    (there / "server-ca.pem").write_text(site.ca_pem)
    (here / "workspaces-ca.pem").write_text(site.ca_pem)
    (here / "reports").mkdir()
    (here / "reports" / "q3.md").write_text("the third quarter")

    root = _vouch(owner, "vouch init -y") and _vouch(owner, "vouch whoami")
    agent = _vouch(there, "vouch init -y") and _vouch(there, "vouch whoami")
    give = f"vouch delegate --to {agent} --action read --resource reports --out {there}/grant.json"
    _vouch(owner, give)
    said = _vouch(there, bind)
    assert "spiffe://example.org/alice" in said
    (here / "bindings.json").write_bytes((there / "bindings.json").read_bytes())
    _vouch(here, policy.replace("yourcompany.com", root))
    # The guide's root is a did:web, whose DID document lists its ML-DSA key.
    # Here the root and the agent are did:key identities, which name their
    # Ed25519 key alone, so the server pins both keys of each.
    from vouch.keys import KeyManager

    written = json.loads((here / "vouch-policy.json").read_text())
    keys = written.setdefault("trust", {}).setdefault("keys", {})
    for folder, did in ((owner, root), (there, agent)):
        saved = KeyManager(key_dir=str(folder / "home" / ".vouch" / "keys"))
        keys[did] = {
            "ed25519": did[len("did:key:") :],
            "mldsa": saved.post_quantum_public_key(did),
        }
    (here / "vouch-policy.json").write_text(json.dumps(written))
    if workers > 1:
        server = server.replace("    hostname=", "    stateless_http=True,\n    hostname=")
    (here / "server.py").write_text(server)

    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    command = [sys.executable, "-m", *shlex.split(start), "--port", str(port)]
    command += ["--workers", str(workers)] if workers > 1 else []
    # The name leads to this computer, and to the port that is free.
    prelude = f"""
import socket
real = socket.getaddrinfo
socket.getaddrinfo = lambda host, *rest, **more: real(
    "127.0.0.1" if host in ("{HOST}", b"{HOST}") else host, *rest, **more
)
"""
    program = client.replace(":8000/", f":{port}/")
    assert program != client
    (there / "alice.py").write_text(prelude + program)
    (there / "bob.py").write_text(
        prelude + program.replace("alice.pem", "bob.pem").replace("alice.key", "bob.key")
    )

    def run(name):
        setting, python, script = call_it.replace("alice", name).split()
        assert python == "python"
        return subprocess.run(
            [sys.executable, script],
            cwd=there,
            env={**_program(there), **dict([setting.split("=")])},
            capture_output=True,
            text=True,
            timeout=60,
        )

    with open(tmp_path / "log.txt", "w+") as log:
        process = subprocess.Popen(command, cwd=here, env=_program(here), stdout=log, stderr=log)
        try:
            limit = time.monotonic() + 60
            while True:
                log.seek(0)
                assert process.poll() is None and time.monotonic() < limit, log.read()
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=5).close()
                    break
                except OSError:
                    time.sleep(0.1)  # not listening yet
            good, bad = run("alice"), run("bob")
            assert "the third quarter" in good.stdout, good.stdout + good.stderr
            assert "untrusted issuer" in bad.stdout, bad.stdout + bad.stderr
            assert "the third quarter" not in bad.stdout
            # A binding that is taken out stops counting, with no restart.
            (here / "bindings.json").write_text("[]")
            late = run("alice")
            assert "no SPIFFE binding for this issuer" in late.stdout, late.stdout + late.stderr
        finally:
            process.terminate()
            process.wait(20)
