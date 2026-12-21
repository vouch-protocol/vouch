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
import socket
import ssl
import subprocess
import sys
import textwrap
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import pytest
from _spiffe_kit import Authority
from cryptography.hazmat.primitives import serialization

from vouch import Agent
from vouch.guard import Guard
from vouch.guard.fastapi import RouteGuard
from vouch.identity import spiffe

uvicorn = pytest.importorskip("uvicorn")
pytest.importorskip("mcp")

from mcp.server.fastmcp import FastMCP as SdkFastMCP  # noqa: E402
from mcp.server.transport_security import TransportSecuritySettings  # noqa: E402

from vouch.guard.mcp import CREDENTIAL_META_KEY, FastMCP, guard_server  # noqa: E402
from vouch.integrations.uvicorn_tls import HTTPProtocol  # noqa: E402

HOST = "tools.example.org"
SECURITY = TransportSecuritySettings(allowed_hosts=[f"{HOST}:*"], allowed_origins=[])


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
        self.alice, self.bob = Agent(persist=False), Agent(persist=False)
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
    server = FastMCP(
        "files", guard=guard, peer_certificate=reader, transport_security=SECURITY, **settings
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
    with serving(build().streamable_http_app(), site) as port:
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
    with serving(build().streamable_http_app(), site) as port, ThreadPoolExecutor(8) as pool:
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
    with serving(build(stateless_http=False).streamable_http_app(), site) as port:
        _, headers, _ = send(site, port, "alice", start)
        session = {"mcp_session_id": headers["mcp-session-id"]}
        send(site, port, "alice", ready, **session)
        assert "untrusted issuer" in call(site, port, "bob", site.alice, **session)
        assert call(site, port, "alice", site.alice, **session) == "read q3"


def test_a_certificate_that_does_not_count_gives_no_workspace(site, build, caplog):
    reader = site.reader()
    with serving(build(reader).streamable_http_app(), site) as port:
        with caplog.at_level(logging.WARNING, logger="vouch.identity.spiffe"):
            for _ in range(2):
                assert "no SPIFFE ID" in call(site, port, "elsewhere", site.alice)
                # A partner's authority cannot name a workspace of this trust domain.
                assert "no SPIFFE ID" in call(site, port, "impostor", site.alice)
    lines = [r.getMessage() for r in caplog.records]
    assert sum("trust_domain_not_accepted" in line for line in lines) == 1
    assert sum("svid_untrusted" in line for line in lines) == 1


def test_a_client_with_no_certificate_is_turned_away(site, build):
    with serving(build().streamable_http_app(), site) as port:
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
    with serving(build(site.reader()).streamable_http_app(), site, **settings) as port:
        with caplog.at_level(logging.WARNING, logger="vouch.identity.spiffe"):
            for _ in range(2):
                assert "no SPIFFE ID" in call(site, port, who, site.alice, **spoofed)
    lines = [r.getMessage() for r in caplog.records if r.name == "vouch.identity.spiffe"]
    assert len(lines) == 1 and fix in lines[0]


def test_over_stdio_there_is_no_workspace(site, build, caplog):
    from mcp.shared.memory import create_connected_server_and_client_session

    async def run():
        server = build()
        async with create_connected_server_and_client_session(server._mcp_server) as client:
            request = json.loads(signed_call(site.alice))["params"]
            result = await client.call_tool("read", request["arguments"], meta=request["_meta"])
            return result.content[0].text

    with caplog.at_level(logging.WARNING, logger="vouch.identity.spiffe"):
        assert "no SPIFFE ID" in asyncio.run(run())
    assert sum("stdio" in r.getMessage() for r in caplog.records) == 1


def test_a_tool_cannot_lend_its_caller_to_another_server(site, build):
    from mcp.shared.memory import create_connected_server_and_client_session

    inner = build()
    outer = SdkFastMCP("outer", transport_security=SECURITY, stateless_http=True)

    @outer.tool()
    async def read(doc: str) -> str:
        async with create_connected_server_and_client_session(inner._mcp_server) as client:
            request = json.loads(signed_call(site.alice))["params"]
            result = await client.call_tool("read", request["arguments"], meta=request["_meta"])
            return result.content[0].text

    guard_server(outer, guard=site.guard(), peer_certificate=site.reader())
    with serving(outer.streamable_http_app(), site) as port:
        assert "no SPIFFE ID" in call(site, port, "alice", site.alice)


def test_a_tool_that_takes_the_sdks_context(site):
    from mcp.server.fastmcp import Context

    server = _ours(site, site.reader(), site.guard(), stateless_http=True)

    @server.tool(name="show")
    async def show(doc: str, ctx: Context) -> str:
        return f"show {doc}"

    message = json.loads(signed_call(site.alice))
    credential = site.alice.sign(action="show", target="files", resource='{"doc":"q3"}')
    message["params"].update({"name": "show", "_meta": {CREDENTIAL_META_KEY: credential}})
    with serving(server.streamable_http_app(), site) as port:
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
        with serving(build().streamable_http_app(), site, http=protocol) as port:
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


def test_the_command_in_the_guide_with_two_workers(site, tmp_path):
    """The command line, as the guide gives it, plus ``--workers 2``. Each worker
    is a process of its own, so ``stateless_http=True``: a session would live in
    one of them."""
    (tmp_path / "policy.json").write_text(json.dumps(site.policy))
    (tmp_path / "bindings.json").write_text(json.dumps(site.bindings))
    (tmp_path / "server.py").write_text(
        textwrap.dedent(
            f"""
            import json, os
            from mcp.server.transport_security import TransportSecuritySettings
            from vouch.guard import Guard
            from vouch.guard.mcp import FastMCP
            from vouch.identity.spiffe import PeerCertificate, SpiffeBindings

            bindings = SpiffeBindings(json.load(open("bindings.json")), trust_domains=["example.org"])
            mcp = FastMCP(
                "files",
                guard=Guard("policy.json", spiffe=bindings),
                peer_certificate=PeerCertificate({{"example.org": [{site.ca_pem!r}]}}),
                transport_security=TransportSecuritySettings(allowed_hosts=["{HOST}:*"]),
                stateless_http=True,
            )

            @mcp.tool()
            def read(doc: str) -> str:
                return f"read {{doc}} {{os.getpid()}}"

            app = mcp.streamable_http_app()
            """
        )
    )
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    command = [sys.executable, "-m", "uvicorn", "server:app", "--workers", "2"]
    command += ["--http", "vouch.integrations.uvicorn_tls:HTTPProtocol", "--port", str(port)]
    command += ["--ssl-certfile", site.files["server"][0], "--ssl-keyfile", site.files["server"][1]]
    command += ["--ssl-ca-certs", str(site.ca_file), "--ssl-cert-reqs", "2"]
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    paths = [str(tmp_path), root, os.environ.get("PYTHONPATH", "")]
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(p for p in paths if p)}
    log = open(tmp_path / "log.txt", "w+")
    process = subprocess.Popen(command, cwd=tmp_path, env=env, stdout=log, stderr=log)
    try:
        workers, limit = set(), time.monotonic() + 60
        while len(workers) < 2:
            log.seek(0)
            assert process.poll() is None and time.monotonic() < limit, log.read()
            try:
                text = call(site, port, "alice", site.alice)
            except (OSError, http.client.HTTPException):
                time.sleep(0.1)  # not listening yet
                continue
            assert text.startswith("read q3 "), text
            workers.add(text.split()[-1])
        for _ in range(8):
            assert "untrusted issuer" in call(site, port, "bob", site.alice)
    finally:
        process.terminate()
        process.wait(20)
        log.close()
