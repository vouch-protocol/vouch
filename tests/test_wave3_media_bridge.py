"""Adversarial tests for the media server (vouch/servers/media).

Without a token the server serves only this machine; it signs only for the
identity VOUCH_KEY names; the badge is drawn before signing so the returned image
keeps its manifest; the secret is compared in constant time; and error
bodies do not echo internals.
"""

import base64
import hmac
import io
import json

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

import vouch.servers.media.audio_routes as audio_mod  # noqa: E402
import vouch.servers.media.config as media_config  # noqa: E402
import vouch.servers.media.server as bridge_mod  # noqa: E402
from vouch import generate_identity  # noqa: E402

SECRET = "wave3-bridge-secret"
AUTH = {"Authorization": f"Bearer {SECRET}"}
HELD = generate_identity()


def _png(color=(40, 90, 160), size=(128, 128)):
    from PIL import Image

    buf = io.BytesIO()
    Image.new("RGB", size, color).save(buf, "PNG")
    return base64.b64encode(buf.getvalue()).decode()


@pytest.fixture
def settings(monkeypatch, tmp_path):
    def configure(secret=SECRET, host=None, **options):
        import os

        for name in list(os.environ):
            if name.startswith(("VOUCH_MEDIA", "VOUCH_BRIDGE", "VOUCH_POLICY", "VOUCH_DID")):
                monkeypatch.delenv(name)
        monkeypatch.chdir(tmp_path)  # no ./vouch-policy.json here
        monkeypatch.setenv("VOUCH_KEY", HELD.private_key_jwk)
        monkeypatch.setenv("VOUCH_DID", HELD.did)
        monkeypatch.setenv("VOUCH_DIR", str(tmp_path))
        if secret is not None:
            monkeypatch.setenv("VOUCH_MEDIA_TOKEN", secret)
        if host is not None:
            monkeypatch.setenv("VOUCH_MEDIA_HOST", host)
        media_config.configure(**options)
        monkeypatch.setattr(bridge_mod, "_settings", None)
        monkeypatch.setattr(audio_mod, "_settings", None)

    return configure


def _media():
    pytest.importorskip("PIL")
    try:
        from vouch.profiles.media.c2pa import C2PA_AVAILABLE
    except (ImportError, SyntaxError):
        C2PA_AVAILABLE = False
    if not C2PA_AVAILABLE:
        pytest.skip("c2pa-python not available")


# --- M1: no secret means this machine only ------------------------------------


def test_the_default_bind_is_loopback(settings):
    from vouch.servers.media.config import load_settings

    settings(secret=None)
    assert load_settings().bridge_host == "127.0.0.1"


def test_no_secret_refuses_a_caller_from_another_host(settings):
    settings(secret=None)
    client = TestClient(bridge_mod.app)  # its client address is not loopback
    r = client.post("/sign", json={"image_base64": _png(), "did": HELD.did, "display_name": "x"})
    assert r.status_code == 403
    assert client.post("/verify", json={"image_base64": _png()}).status_code == 403
    assert client.post("/audio/detect", json={"audio_base64": "AAAA"}).status_code == 403


def test_no_secret_on_a_public_address_refuses_to_start(settings, monkeypatch):
    import sys

    import uvicorn

    started = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **kw: started.append(a))
    settings(secret=None, host="0.0.0.0")
    with pytest.raises(SystemExit) as stop:
        bridge_mod.main([])
    assert stop.value.code == 2
    assert started == []


def test_the_dockerfile_does_not_bypass_the_start_check():
    from pathlib import Path

    dockerfile = (Path(bridge_mod.__file__).parent / "Dockerfile").read_text()
    command = json.loads(dockerfile.split("\nCMD", 1)[1].strip())
    assert command[-1].endswith("exec vouch media serve")
    assert "uvicorn" not in dockerfile.split("\nCMD", 1)[1]


def test_a_did_the_bridge_holds_no_key_for_is_refused(settings):
    _media()
    settings()
    client = TestClient(bridge_mod.app)
    r = client.post(
        "/sign",
        json={"image_base64": _png(), "did": "did:web:reuters.com", "display_name": "Reuters"},
        headers=AUTH,
    )
    assert r.status_code == 403
    r = client.post(
        "/audio/sign",
        json={"audio_base64": base64.b64encode(b"RIFF" + b"\0" * 200).decode(), "did": "did:web:x"},
        headers=AUTH,
    )
    assert r.status_code == 403


def test_a_key_named_with_someone_elses_did_key_is_refused():
    from vouch.servers.media.config import BridgeConfigError, load_held_key

    other = generate_identity()
    env = {"VOUCH_KEY": HELD.private_key_jwk, "VOUCH_DID": other.did}
    with pytest.raises(BridgeConfigError):
        load_held_key(env)


def test_a_kms_key_is_refused_by_name():
    from vouch.servers.media.config import BridgeConfigError, load_held_key

    with pytest.raises(BridgeConfigError, match="kms"):
        load_held_key({"VOUCH_KEY": "kms:aws:arn:aws:kms:eu-west-1:1:key/x"})


# --- M9: the returned image keeps its manifest ---------------------------------


def test_the_badged_signed_image_keeps_a_valid_manifest_and_identity(
    settings, tmp_path, monkeypatch
):
    from _bridge_test_ca import BridgeRoots

    _media()
    settings()
    roots = BridgeRoots(monkeypatch, bridge_mod, audio_mod, tmp_path)
    client = TestClient(bridge_mod.app)
    r = client.post(
        "/sign",
        json={"image_base64": _png(), "did": HELD.did, "display_name": "Desk"},
        headers=AUTH,
    ).json()
    assert r["success"] is True, r
    path = tmp_path / "out.png"
    path.write_bytes(base64.b64decode(r["signed_image_base64"]))
    from vouch.profiles.media.c2pa import MediaVerifier

    result = MediaVerifier(trust_anchors=roots.anchors()).verify_image(path)
    assert result.is_valid is True
    assert result.identity_verified is True
    assert result.signer_identity.did == HELD.did
    if r["verify_url"]:  # the badge was drawn, and is inside what was signed
        from PIL import Image

        colors = Image.open(path).convert("RGB").getcolors(maxcolors=1_000_000)
        assert len(colors) > 1  # not the plain source any more
    v = client.post("/verify", json={"image_base64": r["signed_image_base64"]}, headers=AUTH).json()
    assert v["is_valid"] is True
    assert v["identity_verified"] is True
    assert v["signer_identity"]["did"] == HELD.did


def test_verify_does_not_report_a_claimed_identity_as_the_signer(settings, tmp_path):
    _media()
    settings()
    from vouch.profiles.media.c2pa import (
        MediaSigner,
        VouchIdentity,
        generate_self_signed_certificate,
    )
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from PIL import Image

    key = Ed25519PrivateKey.generate()
    src = tmp_path / "a.png"
    Image.new("RGB", (64, 64), (1, 2, 3)).save(src)
    out = tmp_path / "b.png"
    MediaSigner(
        key,
        generate_self_signed_certificate(key, "x"),
        VouchIdentity(did="did:web:reuters.com", display_name="Reuters"),
        tsa_url=None,
    ).sign_image(src, out)
    client = TestClient(bridge_mod.app)
    v = client.post(
        "/verify", json={"image_base64": base64.b64encode(out.read_bytes()).decode()}, headers=AUTH
    ).json()
    assert v["signer_identity"] is None
    assert v["identity_verified"] is False
    assert v["claimed_identity"]["did"] == "did:web:reuters.com"


# --- L9: constant-time secret, generic errors ------------------------------------


def test_the_secret_is_compared_in_constant_time(settings, monkeypatch):
    settings()
    calls = []
    real = hmac.compare_digest

    def spy(a, b):
        calls.append((a, b))
        return real(a, b)

    monkeypatch.setattr(hmac, "compare_digest", spy)
    client = TestClient(bridge_mod.app)
    r = client.post("/verify", json={"image_base64": "AAAA"}, headers={"Authorization": "Bearer x"})
    assert r.status_code == 403
    assert calls


def test_a_signing_error_does_not_echo_internals(settings, monkeypatch):
    _media()
    settings()

    def boom(common_name):
        raise RuntimeError("/srv/secret/path exploded")

    monkeypatch.setattr(bridge_mod, "_generate_cert_chain", boom)
    monkeypatch.setattr(bridge_mod, "_generate_cert_chain_with_root", boom)
    client = TestClient(bridge_mod.app)
    r = client.post(
        "/sign",
        json={"image_base64": _png(), "did": HELD.did, "display_name": "Desk"},
        headers=AUTH,
    ).json()
    assert r["success"] is False
    assert "/srv/secret/path" not in json.dumps(r)


# --- Its own command, port and variables -------------------------------------

REPO = __import__("pathlib").Path(__file__).resolve().parent.parent


def test_the_media_server_runs_as_vouch_media_serve(monkeypatch):
    from vouch import cli

    seen = []
    monkeypatch.setattr(bridge_mod, "main", lambda argv: seen.append(argv))
    cli.main(["media", "serve", "--port", "21009"])
    assert seen == [["--port", "21009"]]
    scripts = (REPO / "pyproject.toml").read_text().split("[project.scripts]", 1)[1]
    scripts = scripts.split("\n[", 1)[0]
    assert "vouch-media-bridge" not in scripts and "vouch-bridge =" not in scripts


def test_the_media_bridge_listens_on_its_own_port(settings, monkeypatch):
    from vouch.servers.media.config import DEFAULT_PORT, load_settings

    settings(secret=None)
    # The signing sidecar (which took over the old signing daemon) listens on 8877.
    assert load_settings().bridge_port == DEFAULT_PORT == 21001
    assert DEFAULT_PORT != 8877


def test_the_media_variables_and_flags_configure_the_server(settings, monkeypatch):
    from vouch.servers.media.config import load_settings

    settings(secret=None)
    monkeypatch.setenv("VOUCH_SIDECAR_PORT", "21000")
    monkeypatch.setenv("VOUCH_SIDECAR_TOKEN", "sidecar-side")
    loaded = load_settings()
    assert (loaded.bridge_host, loaded.bridge_port) == ("127.0.0.1", 21001)
    assert loaded.local_only is True
    assert loaded.bridge_secret != "sidecar-side"
    monkeypatch.setenv("VOUCH_MEDIA_PORT", "23456")
    monkeypatch.setenv("VOUCH_MEDIA_TOKEN", "media-side")
    loaded = load_settings()
    assert loaded.bridge_port == 23456
    assert loaded.bridge_secret == "media-side"
    media_config.configure(port=23457, host="127.0.0.2")
    loaded = load_settings()
    assert (loaded.bridge_host, loaded.bridge_port) == ("127.0.0.2", 23457)
    assert loaded.bridge_secret == "media-side"


def test_the_token_never_comes_from_the_command_line():
    from vouch.servers.media import config as media_config
    from vouch.servers.media.server import build_parser

    with pytest.raises(SystemExit):
        build_parser().parse_args(["--token", "x" * 40])
    with pytest.raises(TypeError):
        media_config.configure(token="x" * 40)


def test_a_short_token_is_refused_off_loopback(settings, monkeypatch):
    from vouch.servers.media import config as media_config
    from vouch.servers.media.config import BridgeConfigError, load_settings

    settings(secret=None)
    monkeypatch.setenv("VOUCH_MEDIA_TOKEN", "s" * 31)
    media_config.configure(host="0.0.0.0")
    with pytest.raises(BridgeConfigError, match="shorter than 32 characters") as e:
        load_settings()
    assert "s" * 31 not in str(e.value)
    monkeypatch.setenv("VOUCH_MEDIA_TOKEN", "s" * 32)
    assert load_settings().bridge_secret == "s" * 32
    # On loopback a short token is still accepted.
    monkeypatch.setenv("VOUCH_MEDIA_TOKEN", "short")
    media_config.configure(host="127.0.0.1")
    assert load_settings().bridge_secret == "short"


def test_a_policy_file_that_does_not_load_stops_the_start(settings, monkeypatch, tmp_path):
    import json
    import os

    from vouch.servers.media import config as media_config
    from vouch.servers.media.config import BridgeConfigError, load_settings

    settings(secret=None)
    policy = tmp_path / "vouch-policy.json"
    # A key that reads "no policy file" must not be mistaken for an absent file.
    policy.write_text(json.dumps({"version": 1, "no policy file": 1}))
    os.chmod(policy, 0o600)
    monkeypatch.setenv("VOUCH_POLICY", str(policy))
    media_config.configure()
    with pytest.raises(BridgeConfigError, match="unknown key"):
        load_settings()
    # A genuinely absent file means no policy.
    monkeypatch.delenv("VOUCH_POLICY")
    monkeypatch.chdir(tmp_path / "..")
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.chdir(empty)
    loaded = load_settings()
    assert (loaded.allowed_origins, loaded.allowed_hosts) == ([], [])


@pytest.mark.parametrize(
    "name", ["VOUCH_MEDIA_BRIDGE_SECRET", "VOUCH_MEDIA_BRIDGE_KEYS_FILE", "VOUCH_BRIDGE_SECRET"]
)
def test_a_removed_variable_stops_the_start_by_name(settings, monkeypatch, name):
    from vouch.servers.media.config import BridgeConfigError, load_settings

    settings()
    monkeypatch.setenv(name, "old-value")
    with pytest.raises(BridgeConfigError, match=name + " was removed in release 4.0") as e:
        load_settings()
    assert "old-value" not in str(e.value)


def test_a_port_that_is_not_a_number_stops_the_start(settings, monkeypatch):
    import sys

    import uvicorn

    started = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **kw: started.append(a))
    settings(secret=None)
    monkeypatch.setenv("VOUCH_MEDIA_PORT", "21001x")
    with pytest.raises(SystemExit) as stop:
        bridge_mod.main([])
    assert stop.value.code == 2
    assert started == []


def test_the_media_server_refuses_flags_it_does_not_have(settings, monkeypatch):
    import uvicorn

    started = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **kw: started.append(a))
    settings(secret=None)
    with pytest.raises(SystemExit) as stop:
        bridge_mod.main(["--did", HELD.did, "--port", "8877"])
    assert stop.value.code == 2
    assert started == []


def test_a_former_variable_stops_the_start_by_name(settings, monkeypatch, capsys):
    import uvicorn

    calls = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **kw: calls.append(kw))
    settings(secret=None)
    monkeypatch.setenv("VOUCH_BRIDGE_SECRET", "old-name")
    with pytest.raises(SystemExit):
        bridge_mod.main([])
    err = capsys.readouterr().err
    assert "VOUCH_BRIDGE_SECRET" in err and "VOUCH_MEDIA_TOKEN" in err
    assert calls == []


def test_the_server_does_not_take_the_caller_address_from_proxy_headers(settings, monkeypatch):
    import sys

    import uvicorn

    calls = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **kw: calls.append(kw))
    settings(secret=None)
    bridge_mod.main([])
    assert calls[0]["proxy_headers"] is False
    assert calls[0]["port"] == 21001


def _docker_host(env):
    """The VOUCH_MEDIA_HOST the Dockerfile's command hands the server."""
    import shutil
    import subprocess

    if shutil.which("sh") is None:
        pytest.skip("no POSIX shell")
    dockerfile = (REPO / "vouch/servers/media/Dockerfile").read_text()
    command = json.loads(dockerfile.split("\nCMD", 1)[1].strip())
    assert command[:2] == ["sh", "-c"]
    script = command[2].replace(
        "exec vouch media serve", 'printf "%s" "${VOUCH_MEDIA_HOST:-unset}"'
    )
    assert script != command[2]
    clean = {"PATH": "/usr/bin:/bin", **env}
    return subprocess.run(["sh", "-c", script], env=clean, capture_output=True, text=True).stdout


def test_the_container_binds_every_interface_only_with_a_secret():
    dockerfile = (REPO / "vouch/servers/media/Dockerfile").read_text()
    env_lines = [line for line in dockerfile.splitlines() if line.startswith("ENV")]
    assert not any("0.0.0.0" in line for line in env_lines)
    assert _docker_host({}) == "unset"  # the bridge then binds 127.0.0.1
    assert _docker_host({"VOUCH_MEDIA_TOKEN": ""}) == "unset"
    assert _docker_host({"VOUCH_MEDIA_TOKEN": "s3cret"}) == "0.0.0.0"
    explicit = {"VOUCH_MEDIA_TOKEN": "s3cret", "VOUCH_MEDIA_HOST": "10.0.0.5"}
    assert _docker_host(explicit) == "10.0.0.5"


# --- Without a secret: only requests made on this machine ---------------------

LOCAL = "http://127.0.0.1:21001"
BYTES = base64.b64encode(b"\0" * 256).decode()  # what is sent does not matter here


def _from_loopback(app):
    """The app as seen by a caller on 127.0.0.1."""

    async def wrapped(scope, receive, send):
        if scope["type"] == "http":
            scope = dict(scope, client=("127.0.0.1", 50123))
        await app(scope, receive, send)

    return wrapped


def _token():
    """The token a bridge without a secret saved in its token file."""
    return bridge_mod.get_settings().bridge_secret


def _local_client(token=True):
    headers = {"Authorization": f"Bearer {_token()}"} if token else {}
    return TestClient(_from_loopback(bridge_mod.app), base_url=LOCAL, headers=headers)


def _verify(client, headers=None, content_type="application/json"):
    sent = dict(headers or {})
    if content_type is not None:
        sent["Content-Type"] = content_type
    return client.post("/verify", content=json.dumps({"image_base64": "AAAA"}), headers=sent)


def test_a_local_json_request_without_a_secret_is_served(settings):
    settings(secret=None)
    client = _local_client()
    assert _verify(client).status_code == 200
    assert _verify(client, {"Host": "localhost:21001"}).status_code == 200
    assert _verify(client, {"Host": "LOCALHOST:21001"}).status_code == 200
    assert _verify(client, {"Host": "[::1]:21001"}).status_code == 200
    assert _verify(client, content_type="application/json; charset=utf-8").status_code == 200


@pytest.mark.parametrize(
    "host",
    [
        "page.example:21001",
        "127.0.0.1:21000",
        "127.0.0.1",
        "localhost",
        "localhost.:21001",
        "127.0.0.1:21001.other.example",
        "127.0.0.1:021001",
        "127.0.0.1:+21001",
        "[::1]",
        "127.0.0.2:21001",
        "0.0.0.0:21001",
        "",
    ],
)
def test_without_a_secret_a_request_to_another_host_name_is_refused(settings, host):
    settings(secret=None)
    response = _verify(_local_client(), {"Host": host})
    assert response.status_code == 403


def test_only_a_local_name_on_the_bridge_port_counts_as_a_local_host():
    from vouch.servers.media.auth import host_is_local

    for good in ("127.0.0.1:21001", "localhost:21001", "[::1]:21001", " Localhost:21001 "):
        assert host_is_local(good, 21001), good
    assert host_is_local("localhost", 80)
    for bad in (
        "[::1:21001",
        "[::1]x21001",
        "[::1]:",
        "localhost:",
        "localhost:21001:21001",
        "localhost:２１００１",
        "localhost:99999999",
        "localhost:-1",
        "localhost@other:21001",
        "other.example@localhost:21001",
        "127.0.0.1:21001",
    ):
        assert not host_is_local(bad, 21001 if bad != "127.0.0.1:21001" else 21000), bad


@pytest.mark.parametrize("origin", ["http://page.example:21001", "http://127.0.0.1:21001", "null"])
def test_without_a_secret_a_request_with_an_origin_is_refused(settings, origin):
    settings(secret=None)
    assert _verify(_local_client(), {"Origin": origin}).status_code == 403


@pytest.mark.parametrize(
    "header",
    [
        ("X-Forwarded-For", "127.0.0.1"),
        ("Forwarded", "for=127.0.0.1"),
        ("X-Real-IP", "127.0.0.1"),
        ("X-Forwarded-Host", "localhost:21001"),
        ("Via", "1.1 proxy"),
    ],
)
def test_without_a_secret_a_relayed_request_is_refused(settings, header):
    settings(secret=None)
    assert _verify(_local_client(), dict([header])).status_code == 403


@pytest.mark.parametrize(
    "content_type", [None, "text/plain", "application/x-www-form-urlencoded", "multipart/form-data"]
)
def test_without_a_secret_a_post_that_is_not_json_is_refused(settings, content_type):
    settings(secret=None)
    client = _local_client()
    assert _verify(client, content_type=content_type).status_code == 415
    sign = client.post(
        "/sign",
        content=json.dumps({"image_base64": BYTES, "did": HELD.did, "display_name": "x"}),
        headers={"Content-Type": content_type} if content_type else {},
    )
    assert sign.status_code == 415
    detect = client.post(
        "/audio/detect",
        content=json.dumps({"audio_base64": "AAAA"}),
        headers={"Content-Type": content_type} if content_type else {},
    )
    assert detect.status_code == 415


def test_with_a_secret_a_remote_caller_is_served_under_any_host_name(settings):
    settings()
    client = TestClient(bridge_mod.app, base_url="https://bridge.example")
    headers = dict(AUTH, Origin="https://app.example", **{"X-Forwarded-For": "203.0.113.9"})
    assert _verify(client, headers).status_code == 200


def test_a_browser_shaped_request_to_a_running_bridge_is_refused(settings):
    import socket
    import threading
    import time

    import uvicorn

    settings(secret=None)
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    config = uvicorn.Config(
        bridge_mod.app, host="127.0.0.1", port=port, log_level="error", proxy_headers=False
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        for _ in range(200):
            if server.started:
                break
            time.sleep(0.02)
        assert server.started

        def send(host, extra=""):
            body = json.dumps({"image_base64": BYTES, "did": HELD.did, "display_name": "x"})
            raw = (
                f"POST /sign HTTP/1.1\r\nHost: {host}\r\n{extra}"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}"
            ).encode()
            with socket.create_connection(("127.0.0.1", port), timeout=10) as conn:
                conn.sendall(raw)
                reply = b""
                while True:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    reply += chunk
            return int(reply.split(b" ", 2)[1])

        foreign = f"page.example:{port}"
        assert send(foreign, f"Origin: http://{foreign}\r\n") == 403
        assert send(f"127.0.0.1:{port}", f"Origin: http://{foreign}\r\n") == 403
        auth = f"Authorization: Bearer {_token()}\r\n"
        assert send(f"127.0.0.1:{port}", auth) == 415  # a page's "simple" POST
        assert send(f"127.0.0.1:{port}", "Content-Type: application/json\r\n") == 401
        assert send(f"127.0.0.1:{port}", "Content-Type: application/json\r\n" + auth) == 200
    finally:
        server.should_exit = True
        thread.join(timeout=10)


# --- The token is checked before the body is read, and the body is capped ------


def _call(app, path, headers, chunks, client=("203.0.113.9", 4000)):
    """Run one request through the ASGI app; returns (status, body read?)."""
    import asyncio

    sent = list(chunks)
    reads = []
    messages = []

    async def receive():
        reads.append(1)
        if sent:
            body = sent.pop(0)
            return {"type": "http.request", "body": body, "more_body": bool(sent)}
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        messages.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers],
        "client": client,
        "server": ("127.0.0.1", 21001),
    }
    asyncio.run(app(scope, receive, send))
    start = next(m for m in messages if m["type"] == "http.response.start")
    return start["status"], bool(reads)


@pytest.mark.parametrize(
    "path", ["/sign", "/verify", "/audio/sign", "/audio/embed", "/audio/detect"]
)
@pytest.mark.parametrize("authorization", [None, "Bearer wrong", "Basic abc"])
def test_with_a_secret_a_caller_without_the_token_is_refused_before_the_body_is_read(
    settings, path, authorization
):
    settings()
    headers = [("Content-Type", "application/json"), ("Content-Length", "1000")]
    if authorization:
        headers.append(("Authorization", authorization))
    status, read = _call(bridge_mod.app, path, headers, [b"{" + b" " * 998 + b"}"])
    assert status in (401, 403)
    assert read is False


def test_a_declared_body_over_the_cap_is_refused_before_it_is_read(settings, monkeypatch):
    settings(max_body_bytes=4096)
    headers = [
        ("Content-Type", "application/json"),
        ("Authorization", AUTH["Authorization"]),
        ("Content-Length", "5000"),
    ]
    status, read = _call(bridge_mod.app, "/verify", headers, [b"x" * 5000])
    assert (status, read) == (413, False)


@pytest.mark.parametrize("length", ["12x", "-1", "10, 10"])
def test_a_content_length_that_is_not_a_number_is_refused(settings, length):
    settings()
    headers = [("Authorization", AUTH["Authorization"]), ("Content-Length", length)]
    status, read = _call(bridge_mod.app, "/verify", headers, [b"{}"])
    assert (status, read) == (400, False)


def test_a_streamed_body_over_the_cap_is_cut_off(settings, monkeypatch):
    settings(max_body_bytes=4096)
    headers = [("Content-Type", "application/json"), ("Authorization", AUTH["Authorization"])]
    chunks = [b'{"image_base64":"'] + [b"A" * 1024] * 8 + [b'"}']
    status, _read = _call(bridge_mod.app, "/verify", headers, chunks)
    assert status == 413


def test_a_body_under_the_cap_is_served(settings):
    settings()
    client = TestClient(bridge_mod.app)
    r = client.post("/verify", json={"image_base64": "AAAA"}, headers=AUTH)
    assert r.status_code == 200


def test_the_body_cap_has_a_default_and_can_be_set(settings, monkeypatch):
    from vouch.servers.media.config import (
        DEFAULT_MAX_BODY_BYTES,
        BridgeConfigError,
        load_settings,
    )

    settings()
    assert load_settings().max_body_bytes == DEFAULT_MAX_BODY_BYTES == 32 * 1024 * 1024
    media_config.configure(max_body_bytes=1048576)
    assert load_settings().max_body_bytes == 1048576
    for bad in ("lots", 10):
        media_config.configure(max_body_bytes=bad)
        with pytest.raises(BridgeConfigError):
            load_settings()


# --- Without a secret: a token file only this account can read ------------------


def test_without_a_secret_a_local_request_without_the_token_is_refused(settings):
    settings(secret=None)
    client = _local_client(token=False)
    assert _verify(client).status_code == 401
    wrong = _verify(client, {"Authorization": "Bearer not-the-token"})
    assert wrong.status_code == 403
    assert _verify(_local_client()).status_code == 200


def test_without_a_secret_the_token_file_is_made_for_this_account_only(settings, tmp_path):
    import os
    import stat

    from vouch.servers.media.config import load_settings

    settings(secret=None)
    first = load_settings()
    path = tmp_path / "media-token"
    assert first.uses_token_file and first.token_file == str(path)
    assert path.read_text().strip() == first.bridge_secret
    assert len(first.bridge_secret) >= 32
    if os.name != "nt":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert load_settings().bridge_secret == first.bridge_secret  # kept across starts


def test_a_secret_takes_the_place_of_the_token_file(settings, tmp_path):
    from vouch.servers.media.config import load_settings

    settings()
    loaded = load_settings()
    assert loaded.bridge_secret == SECRET and loaded.uses_token_file is False
    assert not (tmp_path / "media-token").exists()


def test_a_token_file_other_accounts_can_read_stops_the_start(settings, tmp_path, monkeypatch):
    import os
    import sys

    import uvicorn

    if os.name == "nt":
        pytest.skip("POSIX file modes")
    path = tmp_path / "media-token"
    path.write_text("shared-token\n")
    path.chmod(0o644)
    started = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **kw: started.append(a))
    settings(secret=None)
    with pytest.raises(SystemExit) as stop:
        bridge_mod.main([])
    assert stop.value.code == 2
    assert started == []


def test_a_token_file_reached_through_somebody_elses_link_is_refused(
    settings, tmp_path, monkeypatch
):
    import os

    from vouch.servers.media.config import BridgeConfigError, load_settings

    if os.name != "posix":
        pytest.skip("whose a link is, is known on POSIX")
    target = tmp_path / "elsewhere"
    target.write_text("linked-token\n")
    target.chmod(0o600)
    (tmp_path / "media-token").symlink_to(target)
    settings(secret=None)
    assert load_settings().bridge_secret == "linked-token"  # one's own link
    real_lstat = os.lstat

    def lstat(path, *args, **kwargs):
        st = real_lstat(path, *args, **kwargs)
        if os.path.basename(os.fspath(path)) != "media-token":
            return st
        return os.stat_result(st[:4] + (os.geteuid() + 1,) + st[5:10])

    monkeypatch.setattr(os, "lstat", lstat)
    with pytest.raises(BridgeConfigError, match="link that belongs to another user"):
        load_settings()


def test_the_start_names_the_token_file(settings, tmp_path, monkeypatch, capsys):
    import sys

    import uvicorn

    monkeypatch.setattr(uvicorn, "run", lambda *a, **kw: None)
    settings(secret=None)
    bridge_mod.main([])
    out = capsys.readouterr().out
    assert str(tmp_path / "media-token") in out
    assert (tmp_path / "media-token").read_text().strip() not in out


# --- The start says what is missing ---------------------------------------------


def test_the_start_names_vouch_key_when_no_key_is_loaded(settings, monkeypatch, capsys):
    import sys

    import uvicorn

    monkeypatch.setattr(uvicorn, "run", lambda *a, **kw: None)
    settings()
    monkeypatch.delenv("VOUCH_KEY")
    bridge_mod.main([])
    out = capsys.readouterr().out
    assert "VOUCH_KEY" in out
    assert "image_base64" in out and "audio_base64" in out


def test_the_start_lists_the_dids_it_signs_for(settings, monkeypatch, capsys):
    import sys

    import uvicorn

    monkeypatch.setattr(uvicorn, "run", lambda *a, **kw: None)
    settings()
    bridge_mod.main([])
    out = capsys.readouterr().out
    assert HELD.did in out
    assert "No signing key" not in out


# --- The policy's network section ---------------------------------------------

APP_ORIGIN = "https://app.example.com"


def test_an_origin_the_policy_allows_is_served_without_a_token_set(settings):
    settings(secret=None, policy={"version": 1, "network": {"allowedOrigins": [APP_ORIGIN]}})
    client = _local_client()
    assert _verify(client, {"Origin": APP_ORIGIN}).status_code == 200
    assert _verify(client, {"Origin": "https://evil.example.com"}).status_code == 403


def test_with_a_token_the_policy_hosts_and_origins_are_enforced(settings):
    policy = {
        "version": 1,
        "network": {"allowedHosts": ["media.example.com"], "allowedOrigins": [APP_ORIGIN]},
    }
    settings(policy=policy)
    client = TestClient(bridge_mod.app, base_url="http://media.example.com", headers=AUTH)
    assert _verify(client).status_code == 200
    assert _verify(client, {"Origin": APP_ORIGIN}).status_code == 200
    assert _verify(client, {"Origin": "https://evil.example.com"}).status_code == 403
    other = TestClient(bridge_mod.app, base_url="http://other.example.com", headers=AUTH)
    assert _verify(other).status_code == 403


def test_a_policy_that_does_not_load_stops_the_start(settings, monkeypatch, tmp_path):
    import uvicorn

    started = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **kw: started.append(a))
    settings()
    bad = tmp_path / "vouch-policy.json"
    bad.write_text('{"version": 1, "network": {"allowedOrigins": ["*"]}}')
    bad.chmod(0o600)
    with pytest.raises(SystemExit) as stop:
        bridge_mod.main(["--policy", str(bad)])
    assert stop.value.code == 2
    assert started == []
