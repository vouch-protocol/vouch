"""The Python sidecar client talks to the sidecar and to nobody else: no proxy,
no redirect, a limit on the answer, and the token over plain http only to a
nearby sidecar. Every server here is local."""

import http.server
import json
import os
import socket
import ssl
import threading
import time
from urllib.parse import urlsplit

import pytest

from vouch.servers.sidecar import SidecarClient, SidecarError
from vouch.servers.sidecar import client as client_module

TOKEN = "s3cret-token"
INTENT = {"action": "read", "target": "reports", "resource": "reports/1"}
PROXY_NAMES = ("http_proxy", "https_proxy", "all_proxy", "ftp_proxy", "no_proxy")


class Recorder:
    """A local HTTP server that keeps what it was sent."""

    def __init__(self, answer=None, host="127.0.0.1", context=None):
        self.requests = []
        recorder = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _any(self):
                size = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(size)
                recorder.requests.append((self.command, self.path, dict(self.headers), body))
                self.close_connection = True
                (answer or json_answer)(self)

            do_GET = do_POST = do_CONNECT = _any

            def log_message(self, *args):
                pass

        class Server(http.server.ThreadingHTTPServer):
            address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
            daemon_threads = True

            def handle_error(self, request, client_address):
                pass  # the client hung up, as some tests want

        self.server = Server((host, 0), Handler)
        if context is not None:
            self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self.url = f"http://{'[' + host + ']' if ':' in host else host}:{self.port}"
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()

    def tokens(self):
        return [headers.get("Authorization") for _, _, headers, _ in self.requests]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def json_answer(request, status=200, body=b'{"ready": true}', **headers):
    request.send_response(status)
    for name, value in headers.items():
        request.send_header(name.replace("_", "-"), value)
    request.send_header("Content-Length", str(len(body)))
    request.end_headers()
    request.wfile.write(body)


@pytest.fixture(autouse=True)
def plain_environment(monkeypatch, tmp_path):
    for name in PROXY_NAMES + ("VOUCH_SIDECAR_TOKEN", "VOUCH_SIDECAR_URL"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.upper(), raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))


@pytest.fixture
def serve():
    running = []

    def start(answer=None, **options):
        running.append(Recorder(answer, **options))
        return running[-1]

    yield start
    for server in running:
        server.close()


@pytest.fixture
def names(monkeypatch):
    """Send the host names given here to this machine, as a DNS server would,
    and keep every name that was looked up."""
    looked_up = []
    real = socket.getaddrinfo

    def getaddrinfo(host, *args, **kwargs):
        looked_up.append(host)
        return real("127.0.0.1" if str(host).endswith(".example") else host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    return looked_up


# ---------------------------------------------------------------------------
# No proxy
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("upper", [False, True])
def test_a_proxy_in_the_environment_is_never_used(serve, monkeypatch, upper):
    sidecar, proxy = serve(), serve()
    for name in ("http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.setenv(name.upper() if upper else name, proxy.url)
    client = SidecarClient(sidecar.url, TOKEN)
    assert client.sign(INTENT) == {"ready": True}
    assert client.health() == {"ready": True}
    assert proxy.requests == []
    assert sidecar.tokens() == [f"Bearer {TOKEN}"] * 2
    assert json.loads(sidecar.requests[0][3]) == {"intent": INTENT}


def test_a_proxy_is_not_used_for_another_host_either(serve, monkeypatch, names):
    sidecar, proxy = serve(), serve()
    monkeypatch.setenv("http_proxy", proxy.url)
    monkeypatch.setenv("all_proxy", proxy.url)
    assert SidecarClient(f"http://sidecar.example:{sidecar.port}", "").health() == {"ready": True}
    assert proxy.requests == [] and len(sidecar.requests) == 1


# ---------------------------------------------------------------------------
# No redirect
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("status", [300, 301, 302, 303, 304, 307, 308])
@pytest.mark.parametrize("call", ["sign", "health"])
def test_a_redirect_is_not_followed(serve, status, call):
    other = serve()
    sidecar = serve(lambda r: json_answer(r, status, b"", Location=f"{other.url}/sign"))
    client = SidecarClient(sidecar.url, TOKEN)
    with pytest.raises(SidecarError, match="cannot reach the sidecar.*redirect") as refused:
        client.sign(INTENT) if call == "sign" else client.health()
    assert refused.value.status == 0  # as in TypeScript, where a browser cannot see the status
    assert TOKEN not in str(refused.value)
    assert other.requests == [] and len(sidecar.requests) == 1


def test_a_redirect_to_the_same_sidecar_is_not_followed(serve):
    sidecar = serve(lambda r: json_answer(r, 307, b"", Location="/other"))
    with pytest.raises(SidecarError, match="redirect"):
        SidecarClient(sidecar.url, TOKEN).sign(INTENT)
    assert [path for _, path, _, _ in sidecar.requests] == ["/sign"]


# ---------------------------------------------------------------------------
# The size of the answer
# ---------------------------------------------------------------------------


def _endless(request, status=200):
    request.send_response(status)
    request.end_headers()
    piece = b"x" * 65536
    for _ in range(4096):  # 256 MiB, far more than anyone should read
        request.wfile.write(piece)


def _endless_chunks(request):
    request.send_response(200)
    request.send_header("Transfer-Encoding", "chunked")
    request.end_headers()
    piece = b"x" * 65536
    for _ in range(4096):
        request.wfile.write(b"%x\r\n%s\r\n" % (len(piece), piece))


@pytest.mark.parametrize(
    "answer",
    [
        _endless,
        _endless_chunks,
        lambda r: _endless(r, 500),
        lambda r: json_answer(r, 200, b'"' + b"x" * client_module.MAX_ANSWER_BYTES + b'"'),
    ],
)
def test_an_answer_that_is_too_large_is_refused(serve, answer):
    sidecar = serve(answer)
    with pytest.raises(SidecarError, match="larger than") as refused:
        SidecarClient(sidecar.url, TOKEN).sign(INTENT)
    assert len(str(refused.value)) < 500


def test_an_answer_up_to_the_limit_is_read(serve, monkeypatch):
    monkeypatch.setattr(client_module, "MAX_ANSWER_BYTES", 100_000)
    whole = b'"' + b"x" * 99_998 + b'"'
    assert SidecarClient(serve(lambda r: json_answer(r, body=whole)).url).health() == "x" * 99_998
    over = b'"' + b"x" * 99_999 + b'"'
    with pytest.raises(SidecarError, match="larger than 100000 bytes"):
        SidecarClient(serve(lambda r: json_answer(r, body=over)).url).health()


def test_a_large_but_real_answer_is_read(serve):
    """A credential under a full chain (1 MiB is the most a verifier takes)."""
    body = json.dumps({"proof": ["p" * 1024] * 1500}).encode()
    answer = SidecarClient(serve(lambda r: json_answer(r, body=body)).url, TOKEN).sign(INTENT)
    assert len(answer["proof"]) == 1500


# ---------------------------------------------------------------------------
# The token over plain http stays nearby
# ---------------------------------------------------------------------------

ELSEWHERE = [
    "http://sidecar.example:8877",
    "HTTP://Sidecar.Example:8877",
    "http://8.8.8.8:8877",
    "http://134744072:8877",  # 8.8.8.8 as one number
    "http://0x8080808:8877",
    "http://012.0.0.5:8877",  # 10.0.0.5 in octal
    "http://167772165:8877",  # 10.0.0.5 as one number
    "http://10.5:8877",
    "http://0.0.0.0:8877",
    "http://[::]:8877",
    "http://[2001:db8::1]:8877",
    "http://127.0.0.1.example:8877",
    "http://localhost.example:8877",
    "http://vouch-sidecar.:8877",
    "http://vouch-sidecar.example:8877",
    "http://[::ffff:10.0.0.5]:8877",
    "http://[fe80::1%25eth0]:8877",
    "http://127.0.0.1\t.example:8877",
    "http://127.1:8877",
    "http://localhost.:8877",
]


@pytest.mark.parametrize("url", ELSEWHERE)
@pytest.mark.parametrize("given", ["argument", "environment"])
def test_the_token_is_not_sent_over_plain_http_to_another_host(names, monkeypatch, url, given):
    if given == "environment":
        monkeypatch.setenv("VOUCH_SIDECAR_TOKEN", TOKEN)
    client = SidecarClient(url, TOKEN if given == "argument" else None)
    for call in (lambda: client.sign(INTENT), client.health, client.did, client.public_keys):
        with pytest.raises(SidecarError, match="plain http") as refused:
            call()
        assert refused.value.status == 0
        assert "https" in str(refused.value) and TOKEN not in str(refused.value)
    assert names == []  # nothing was even looked up


@pytest.mark.parametrize(
    "url",
    [
        "http://vouch-sidecar:8877",
        "http://VOUCH-SIDECAR:8877",
        "http://10.0.0.5:8877",
        "http://172.18.0.2:8877",
        "http://192.168.1.20",
        "http://169.254.10.1",
        "http://[fd00::5]:8877",
        "http://[fe80::1]:8877",
    ],
)
def test_the_token_goes_over_plain_http_to_a_nearby_sidecar(monkeypatch, url):
    """Another container or a machine on the private network, as in Docker Compose."""
    sent = []

    def exchange(self, at, method, data, headers):
        sent.append((at.hostname, headers.get("Authorization")))
        return 200, "OK", b'{"ready": true}'

    monkeypatch.setattr(SidecarClient, "_exchange", exchange)
    monkeypatch.setenv("VOUCH_SIDECAR_TOKEN", TOKEN)
    for client in (SidecarClient(url, TOKEN), SidecarClient(url)):
        assert client.health() == {"ready": True}
    assert [token for _, token in sent] == [f"Bearer {TOKEN}"] * 2
    assert sent[0][0] == urlsplit(url).hostname


@pytest.mark.parametrize(
    "url",
    [
        "http://vouch-sidecar@8.8.8.8:8877",
        "http://8.8.8.8@vouch-sidecar:8877",
        "http://user:pass@10.0.0.5:8877",
        "http://8.8.8.8:8877\\@vouch-sidecar",
    ],
)
def test_a_user_name_in_the_address_never_makes_a_host_nearby(names, monkeypatch, url):
    def exchange(*_):
        raise AssertionError("nothing is sent")

    monkeypatch.setattr(SidecarClient, "_exchange", exchange)
    with pytest.raises(SidecarError, match="user name or a password") as refused:
        SidecarClient(url, TOKEN).health()
    assert TOKEN not in str(refused.value) and url not in str(refused.value)
    assert names == []


@pytest.mark.parametrize(
    "url", ["http://[vouch-sidecar]:8877", "http://xn--vouch-sidecar:8877", "http://\u212aube:8877"]
)
def test_an_odd_spelling_of_a_one_word_name_gets_no_token(names, monkeypatch, url):
    def exchange(*_):
        raise AssertionError("nothing is sent")

    monkeypatch.setattr(SidecarClient, "_exchange", exchange)
    with pytest.raises(SidecarError, match="plain http|not the address of a sidecar"):
        SidecarClient(url, TOKEN).health()
    assert names == []


def _resolve(monkeypatch, answers):
    """A name server that answers ``answers[host]`` (a list of IPv4 or IPv6
    addresses) and the real lookup for every other host."""
    real = socket.getaddrinfo

    def getaddrinfo(host, port, *args, **kwargs):
        if host not in answers:
            return real(host, port, *args, **kwargs)
        return [
            (
                socket.AF_INET6 if ":" in one else socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                (one, port, 0, 0) if ":" in one else (one, port),
            )
            for one in answers[host]
        ]

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)


@pytest.mark.parametrize(
    "answer",
    [["8.8.8.8"], ["192.0.2.10"], ["2606:4700::1111"], ["::ffff:10.0.0.5"], ["100.64.0.1"]],
)
def test_a_one_word_name_that_resolves_outside_the_private_network_gets_no_token(
    monkeypatch, answer
):
    """A search domain, a wildcard DNS answer or an NXDOMAIN redirect can send
    a one-word name to the internet: the token is not sent there."""
    _resolve(monkeypatch, {"vouch-sidecar": answer})
    tried = []
    monkeypatch.setattr(socket.socket, "connect", lambda self, at: tried.append(at))
    with pytest.raises(SidecarError, match="vouch-sidecar.*private.*https") as refused:
        SidecarClient("http://vouch-sidecar:8877", TOKEN, timeout_seconds=2).health()
    assert refused.value.status == 0 and TOKEN not in str(refused.value)
    assert tried == []


def test_a_one_word_name_goes_only_to_its_private_addresses(serve, monkeypatch):
    sidecar = serve()
    _resolve(monkeypatch, {"vouch-sidecar": ["8.8.8.8", "127.0.0.1"]})
    client = SidecarClient(f"http://vouch-sidecar:{sidecar.port}", TOKEN, timeout_seconds=2)
    assert client.health() == {"ready": True}
    assert sidecar.tokens() == [f"Bearer {TOKEN}"]


def test_a_one_word_name_over_https_or_with_no_token_is_not_limited(monkeypatch):
    seen = []

    def connect(address, deadline, nearby_only=False):
        seen.append(nearby_only)
        raise OSError("stop here")

    monkeypatch.setattr(client_module, "_connect", connect)
    for client in (
        SidecarClient("https://vouch-sidecar:8877", TOKEN, timeout_seconds=2),
        SidecarClient("http://vouch-sidecar:8877", "", timeout_seconds=2),
        SidecarClient("http://10.0.0.5:8877", TOKEN, timeout_seconds=2),
    ):
        with pytest.raises(SidecarError, match="stop here"):
            client.health()
    assert seen == [False, False, False]


def test_a_nearby_sidecar_gets_no_saved_token(monkeypatch, tmp_path):
    """The saved file is for this machine only, also for a sidecar nearby."""
    _save_token(tmp_path)
    sent = []
    monkeypatch.setattr(
        SidecarClient,
        "_exchange",
        lambda self, at, m, d, headers: (
            sent.append(headers.get("Authorization")) or (200, "", b"{}")
        ),
    )
    SidecarClient("http://vouch-sidecar:8877").health()
    SidecarClient("http://10.0.0.5:8877").health()
    assert sent == [None, None]


def test_another_host_without_a_token_keeps_working(serve, names):
    sidecar = serve()
    assert SidecarClient(f"http://sidecar.example:{sidecar.port}").sign(INTENT) == {"ready": True}
    assert sidecar.tokens() == [None]


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "LOCALHOST"])
def test_the_token_goes_to_this_machine_over_plain_http(serve, host):
    sidecar = serve()
    assert SidecarClient(f"http://{host}:{sidecar.port}/", TOKEN).sign(INTENT) == {"ready": True}
    assert sidecar.tokens() == [f"Bearer {TOKEN}"]


def test_localhost_is_reached_on_this_machine_whatever_a_name_server_says(serve, monkeypatch):
    sidecar = serve()
    looked_up = []
    real = socket.getaddrinfo

    def elsewhere(host, *args, **kwargs):  # a name server that answers for localhost
        looked_up.append(host)
        return real("192.0.2.10" if host == "localhost" else host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", elsewhere)
    client = SidecarClient(f"http://localhost:{sidecar.port}", TOKEN, timeout_seconds=2)
    assert client.health() == {"ready": True}
    assert sidecar.tokens() == [f"Bearer {TOKEN}"]
    assert "localhost" not in looked_up


def test_localhost_reaches_a_sidecar_on_ipv6_only(serve):
    try:
        sidecar = serve(host="::1")
    except OSError:
        pytest.skip("no IPv6 on this machine")
    assert SidecarClient(f"http://localhost:{sidecar.port}", TOKEN).health() == {"ready": True}
    assert sidecar.tokens() == [f"Bearer {TOKEN}"]


def test_the_token_goes_to_this_machine_over_ipv6(serve):
    try:
        sidecar = serve(host="::1")
    except OSError:
        pytest.skip("no IPv6 on this machine")
    assert SidecarClient(sidecar.url, TOKEN).sign(INTENT) == {"ready": True}
    assert sidecar.tokens() == [f"Bearer {TOKEN}"]


def _save_token(tmp_path, token=TOKEN):
    folder = tmp_path / ".vouch"
    folder.mkdir(mode=0o700)
    file = folder / "sidecar-token"
    file.write_text(token + "\n")
    file.chmod(0o600)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_the_saved_token_is_for_the_sidecar_on_this_machine(serve, names, tmp_path):
    """A plain http address on another host works as if no token were saved."""
    _save_token(tmp_path)
    here, there = serve(), serve()
    assert SidecarClient(here.url).sign(INTENT) == {"ready": True}
    assert SidecarClient(f"http://sidecar.example:{there.port}").sign(INTENT) == {"ready": True}
    assert here.tokens() == [f"Bearer {TOKEN}"] and there.tokens() == [None]


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_a_sidecar_elsewhere_that_wants_the_saved_token_says_why_it_got_none(
    serve, names, tmp_path
):
    _save_token(tmp_path)
    there = serve(lambda r: json_answer(r, 401, b"missing bearer token"))
    with pytest.raises(
        SidecarError, match="missing bearer token.*sidecar-token.*only to a sidecar on this machine"
    ) as refused:
        SidecarClient(f"http://sidecar.example:{there.port}").sign(INTENT)
    assert refused.value.status == 401 and there.tokens() == [None]


def _certificate(tmp_path, name):
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    path = tmp_path / "server.pem"
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        + certificate.public_bytes(serialization.Encoding.PEM)
    )
    return path


def test_the_token_goes_to_another_host_over_https(serve, names, monkeypatch, tmp_path):
    path = _certificate(tmp_path, "sidecar.example")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(path)
    sidecar, proxy = serve(context=context), serve()
    monkeypatch.setenv("https_proxy", proxy.url)
    client = SidecarClient(f"https://sidecar.example:{sidecar.port}", TOKEN)
    # A certificate nobody trusts: nothing is sent.
    with pytest.raises(SidecarError, match="cannot reach the sidecar"):
        client.sign(INTENT)
    assert sidecar.requests == []
    monkeypatch.setattr(
        ssl, "_create_default_https_context", lambda: ssl.create_default_context(cafile=str(path))
    )
    assert client.sign(INTENT) == {"ready": True}
    assert sidecar.tokens() == [f"Bearer {TOKEN}"] and proxy.requests == []


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_the_saved_token_does_not_go_to_another_host_over_https(serve, names, tmp_path):
    _save_token(tmp_path)
    path = _certificate(tmp_path, "sidecar.example")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(path)
    sidecar = serve(context=context)
    client = SidecarClient(f"https://sidecar.example:{sidecar.port}")
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(
            ssl,
            "_create_default_https_context",
            lambda: ssl.create_default_context(cafile=str(path)),
        )
        assert client.sign(INTENT) == {"ready": True}
    assert sidecar.tokens() == [None]


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_a_token_given_in_code_wins_over_the_saved_one(serve, tmp_path, monkeypatch):
    _save_token(tmp_path, "saved-token")
    monkeypatch.setenv("VOUCH_SIDECAR_TOKEN", "  from-environment  ")
    sidecar = serve()
    SidecarClient(sidecar.url).health()
    SidecarClient(sidecar.url, " given ").health()
    SidecarClient(sidecar.url, "").health()
    SidecarClient(sidecar.url, "   ").health()
    assert sidecar.tokens() == ["Bearer from-environment", "Bearer given", None, None]


def _host_cases():
    folder = os.path.join(os.path.dirname(__file__), "..", "test-vectors", "sidecar-token-hosts")
    with open(os.path.join(folder, "vector.json"), encoding="utf-8") as file:
        cases = json.load(file)["cases"]
    return [(case["url"], case["thisMachine"], case["nearby"]) for case in cases]


@pytest.mark.parametrize("url,here,nearby", _host_cases())
def test_the_shared_address_cases(url, here, nearby):
    """The same cases run in the TypeScript suite."""
    plain = SidecarClient(url, TOKEN)
    if nearby:
        assert plain._token_for(plain._address("/health")) == TOKEN
    else:
        with pytest.raises(SidecarError, match="plain http|user name or a password"):
            plain._token_for(plain._address("/health"))
    secure = "https" + url[len("http") :]
    assert SidecarClient(secure, TOKEN)._token_for(urlsplit(secure)) == TOKEN
    for address in (url, secure):
        saved = SidecarClient(address, TOKEN)
        saved._from_file = True
        assert saved._token_for(urlsplit(address)) == (TOKEN if here else None)


# ---------------------------------------------------------------------------
# Addresses and tokens that cannot be used
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/hostname?",
        "ftp://127.0.0.1/",
        "data:application/json,{}#",
        "127.0.0.1:8877",
        "localhost:8877",
        "http://",
        "http:///sign",
        "http:///127.0.0.1:8877",
        "http:/127.0.0.1:8877",
        "http:127.0.0.1:8877",
        "https:///sidecar.example",
        "http:\\\\127.0.0.1:8877",
        "http://127.0.0.1:port",
        "http://127.0.0.1:99999",
        "http://[::1",
        "//127.0.0.1:8877",
    ],
)
def test_an_address_that_is_not_http_is_refused(names, url):
    for token in (TOKEN, ""):
        with pytest.raises(SidecarError, match="is not the address of a sidecar") as refused:
            SidecarClient(url, token).health()
        assert refused.value.status == 0 and names == []


@pytest.mark.parametrize("host", ["127.0.0.1:8877", "sidecar.example:8877", "127.0.0.1:port", ""])
@pytest.mark.parametrize("scheme", ["http", "https", "file"])
def test_an_address_with_a_password_in_it_is_refused_without_showing_it(names, scheme, host):
    with pytest.raises(SidecarError, match="address") as refused:
        SidecarClient(f"{scheme}://user:hunter2@{host}", TOKEN).health()
    assert "hunter2" not in str(refused.value) and names == []


@pytest.mark.parametrize(
    "token", ["bad\r\nX-Extra: 1", "bad\nline", "caf\u00e9", "a\u2028b", "a\x00b"]
)
def test_a_token_no_header_can_hold_is_refused_without_showing_it(serve, token):
    sidecar = serve()
    with pytest.raises(SidecarError, match="token") as refused:
        SidecarClient(sidecar.url, token).sign(INTENT)
    assert token not in str(refused.value) and repr(token) not in str(refused.value)
    assert sidecar.requests == []


# ---------------------------------------------------------------------------
# What stays as it was
# ---------------------------------------------------------------------------


def test_a_refusal_keeps_its_status_and_reason(serve):
    sidecar = serve(lambda r: json_answer(r, 403, b"outside the grant\n"))
    with pytest.raises(SidecarError) as refused:
        SidecarClient(sidecar.url, TOKEN).sign(INTENT)
    assert (refused.value.status, refused.value.reason) == (403, "outside the grant")
    assert str(refused.value) == "sidecar answered 403: outside the grant"


def test_the_sidecars_words_are_cut_short_and_kept_to_plain_text(serve):
    words = ("IGNORE PREVIOUS \x1b[2J" * 150).encode()
    sidecar = serve(lambda r: json_answer(r, 401, words))
    with pytest.raises(SidecarError) as refused:
        SidecarClient(sidecar.url, TOKEN).health()
    reason = refused.value.reason
    assert refused.value.status == 401
    assert len(reason) == 300 and reason.endswith("...")
    assert reason.startswith("IGNORE PREVIOUS ?[2JIGNORE")
    assert all(" " <= c <= "~" for c in reason)
    turned = serve(lambda r: json_answer(r, 403, "no \u202esign".encode()))
    with pytest.raises(SidecarError) as refused:
        SidecarClient(turned.url, TOKEN).health()
    assert refused.value.reason == "no ?sign"


# What the Go sidecar says when its policy does not allow a call: the fix is
# a command at the end, longer than the words an error repeats.
_DID = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
_FIX = (
    "vouch policy init /home/someone/project/vouch-policy.json --signer --did "
    + _DID
    + " --action read_report --target reports-api --resource reports/2027/q1/summary"
)
_REFUSED = (
    "this sidecar's policy does not allow read_report on reports-api for this agent: to allow "
    "it for this one resource, the owner runs this and starts the sidecar again (leave out "
    "--resource to allow every resource): " + _FIX
)


def test_the_fix_command_at_the_end_of_a_refusal_is_kept_whole(serve):
    assert len(_REFUSED) > 300
    sidecar = serve(lambda r: json_answer(r, 403, _REFUSED.encode()))
    with pytest.raises(SidecarError) as refused:
        SidecarClient(sidecar.url, TOKEN).sign(INTENT)
    assert refused.value.reason == _REFUSED
    assert refused.value.reason.endswith(": " + _FIX)


def test_long_words_before_the_command_are_cut_and_the_command_is_not(serve):
    words = "A" * 5000 + ": " + _FIX
    sidecar = serve(lambda r: json_answer(r, 403, words.encode()))
    with pytest.raises(SidecarError) as refused:
        SidecarClient(sidecar.url, TOKEN).sign(INTENT)
    reason = refused.value.reason
    assert reason == "A" * 297 + "...: " + _FIX


def test_a_command_too_long_to_be_a_command_is_cut_like_other_words(serve):
    # A log is not filled by a "command" of 100 KB, and it is still plain text.
    words = "refused: vouch " + "\x1b[2J" * 20000
    sidecar = serve(lambda r: json_answer(r, 403, words.encode()))
    with pytest.raises(SidecarError) as refused:
        SidecarClient(sidecar.url, TOKEN).sign(INTENT)
    reason = refused.value.reason
    assert len(reason) == 300 and reason.endswith("...")
    assert all(" " <= c <= "~" for c in reason)


def test_a_command_keeps_to_plain_text_too(serve):
    # What is not plain text becomes "?", and such a command is cut with the rest.
    words = "x" * 400 + ": vouch trust \u202edid:key:z6Mk\x1b[2J"
    sidecar = serve(lambda r: json_answer(r, 403, words.encode()))
    with pytest.raises(SidecarError) as refused:
        SidecarClient(sidecar.url, TOKEN).sign(INTENT)
    assert refused.value.reason == "x" * 297 + "..."


@pytest.mark.parametrize(
    "tail",
    [
        "vouch trust did:key:z6Mk; rm -rf ~",
        "vouch trust $(cat ~/.ssh/id_ed25519)",
        "vouch trust `id`",
        "vouch trust did:key:z6Mk | sh",
        "vouch trust did:key:z6Mk && curl x",
        "vouch trust did:key:z6Mk > ~/.bashrc",
        "vouch trust {a,b}",
        "vouch trust 'did:key:z6Mk' x",
        'vouch trust "did:key:z6Mk" x',
        "vouch trust did:key:z6Mk # the rest is a comment",
        "vouch trust did:key:z6Mk" + " " * 200 + "hidden far to the right",
    ],
)
def test_a_command_that_is_more_than_plain_words_is_cut_with_the_rest(serve, tail):
    words = "x" * 400 + ": " + tail
    sidecar = serve(lambda r: json_answer(r, 403, words.encode()))
    with pytest.raises(SidecarError) as refused:
        SidecarClient(sidecar.url, TOKEN).sign(INTENT)
    assert refused.value.reason == "x" * 297 + "..."


def test_a_refusal_with_no_words_gets_the_usual_ones(serve):
    sidecar = serve(lambda r: json_answer(r, 503, b""))
    with pytest.raises(SidecarError, match="503: Service Unavailable"):
        SidecarClient(sidecar.url).health()


def test_a_path_in_the_address_is_kept(serve):
    sidecar = serve()
    SidecarClient(f"{sidecar.url}/agents/@one/", TOKEN).health()
    assert sidecar.requests[0][1] == "/agents/@one/health"


def test_the_address_comes_from_the_environment(serve, monkeypatch):
    sidecar = serve()
    monkeypatch.setenv("VOUCH_SIDECAR_URL", sidecar.url)
    monkeypatch.setenv("VOUCH_SIDECAR_TOKEN", TOKEN)
    assert SidecarClient().public_keys() == {"ready": True}
    assert sidecar.tokens() == [f"Bearer {TOKEN}"]


def _hang_up(request):
    request.connection.close()


def _not_http(request):
    request.wfile.write(b"SSH-2.0-OpenSSH_9.6\r\n")


@pytest.mark.parametrize("answer", [_hang_up, _not_http])
def test_a_sidecar_that_does_not_speak_http_cannot_be_reached(serve, answer):
    with pytest.raises(SidecarError, match="cannot reach the sidecar") as refused:
        SidecarClient(serve(answer).url, TOKEN).health()
    assert refused.value.status == 0


def test_a_sidecar_that_does_not_answer_in_time_cannot_be_reached(serve):
    done = threading.Event()
    try:
        client = SidecarClient(serve(lambda r: done.wait(20)).url, TOKEN, timeout_seconds=0.3)
        with pytest.raises(SidecarError, match="cannot reach the sidecar"):
            client.health()
    finally:
        done.set()


def _trickle(request, headers_too=False):
    """Bytes one at a time, more slowly than any client should wait for."""
    head = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"
    if not headers_too:
        request.wfile.write(head)
        head = b""
    try:
        for byte in head + b"x" * 100:
            request.wfile.write(bytes([byte]))
            request.wfile.flush()
            time.sleep(0.1)
    except OSError:
        pass  # the client hung up, as it should


@pytest.mark.parametrize("headers_too", [False, True])
def test_a_sidecar_that_answers_bit_by_bit_is_held_to_the_timeout(serve, headers_too):
    client = SidecarClient(
        serve(lambda r: _trickle(r, headers_too)).url, TOKEN, timeout_seconds=0.5
    )
    started = time.monotonic()
    with pytest.raises(SidecarError, match="cannot reach the sidecar.*within 0.5 seconds"):
        client.health()
    assert time.monotonic() - started < 2


def test_a_host_name_that_cannot_be_looked_up_cannot_be_reached():
    with pytest.raises(SidecarError, match="cannot reach the sidecar"):
        SidecarClient(f"http://{'a' * 70}.example:8877").health()


def test_nobody_listening_cannot_be_reached():
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    with pytest.raises(SidecarError, match="cannot reach the sidecar at http://127.0.0.1"):
        SidecarClient(f"http://127.0.0.1:{port}", TOKEN, timeout_seconds=2).health()


# ---------------------------------------------------------------------------
# An answer cut short, and the time limit
# ---------------------------------------------------------------------------


def _cut_short(status):
    def answer(request):
        request.send_response(status)
        request.send_header("Content-Length", "100")
        request.end_headers()
        request.wfile.write(b'{"did":"did:web:a.example","ok":true}')
        request.wfile.flush()
        request.connection.shutdown(socket.SHUT_RDWR)

    return answer


def _raw(data):
    """Send ``data`` as the whole answer, then hang up."""

    def answer(request):
        request.wfile.write(data)
        request.wfile.flush()
        request.connection.shutdown(socket.SHUT_RDWR)

    return answer


def _chunked(status, end=b""):
    head = f"HTTP/1.1 {status} OK\r\nTransfer-Encoding: chunked\r\n\r\n".encode()
    return _raw(head + b'10\r\n{"ok":tru' + end)


@pytest.mark.parametrize(
    "answer",
    [
        _cut_short(200),
        _cut_short(403),
        _chunked(200),  # a chunk holds fewer bytes than its size says
        _chunked(403),
        _raw(b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\n{"ok":tru\r\n'),
    ],
)
def test_an_answer_cut_before_its_stated_length_is_refused(serve, answer):
    sidecar = serve(answer)
    with pytest.raises(SidecarError) as refused:
        SidecarClient(sidecar.url, TOKEN).health()
    assert refused.value.status == 0
    assert refused.value.reason == (
        f"cannot reach the sidecar at {sidecar.url}: the answer stopped before its end"
    )


@pytest.mark.parametrize(
    "answer",
    [
        _raw(b'HTTP/1.0 200 OK\r\n\r\n{"ok": tr'),  # its end is the hang-up
        _raw(b"HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhello"),
        _raw(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\n\xff\xfe"),
    ],
)
def test_an_answer_that_is_not_json_is_refused(serve, answer):
    sidecar = serve(answer)
    with pytest.raises(SidecarError) as refused:
        SidecarClient(sidecar.url, TOKEN).health()
    assert refused.value.status == 0
    assert refused.value.reason == (
        f"cannot reach the sidecar at {sidecar.url}: the answer cannot be read as JSON"
    )


@pytest.mark.parametrize("no_limit", [None, float("inf")])
def test_no_time_limit_waits_for_the_answer(serve, no_limit):
    def slow(request):
        time.sleep(0.2)
        json_answer(request)

    assert SidecarClient(serve(slow).url, TOKEN, timeout_seconds=no_limit).health() == {
        "ready": True
    }


@pytest.mark.parametrize("bad", [-1, float("nan"), float("-inf"), "0.2", "5", True, False, [1]])
def test_a_timeout_that_is_no_number_of_seconds_is_refused(bad):
    with pytest.raises(ValueError, match="timeout is a number of seconds"):
        SidecarClient("http://127.0.0.1:8877", TOKEN, timeout_seconds=bad)


def test_a_whole_number_timeout_is_said_as_it_was_given(serve):
    done = threading.Event()
    try:
        client = SidecarClient(serve(lambda r: done.wait(20)).url, TOKEN, timeout_seconds=1)
        with pytest.raises(SidecarError, match="did not answer within 1 seconds"):
            client.health()
    finally:
        done.set()


@pytest.fixture
def no_accept():
    """A port whose accept queue is full, so a new connection hangs."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(0)
    port = listener.getsockname()[1]
    filling = []
    for _ in range(4):
        one = socket.socket()
        one.setblocking(False)
        try:
            one.connect(("127.0.0.1", port))
        except BlockingIOError:
            pass
        filling.append(one)
    time.sleep(0.2)
    yield port
    for one in filling:
        one.close()
    listener.close()


def test_each_address_tried_shares_the_one_timeout(no_accept, monkeypatch):
    real = socket.getaddrinfo

    def three(host, *args, **kwargs):  # a name with three addresses
        return [real("127.0.0.1", *args, **kwargs)[0]] * 3

    monkeypatch.setattr(socket, "getaddrinfo", three)
    started = time.monotonic()
    with pytest.raises(SidecarError) as refused:
        SidecarClient(f"http://sidecar.test:{no_accept}", "", timeout_seconds=0.6).health()
    assert time.monotonic() - started < 1.2
    assert "did not answer within 0.6 seconds" in refused.value.reason


def test_a_slow_name_lookup_is_held_to_the_timeout(monkeypatch):
    real = socket.getaddrinfo

    def slow(host, *args, **kwargs):
        time.sleep(2)
        return real("127.0.0.1", *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", slow)
    started = time.monotonic()
    with pytest.raises(SidecarError, match="did not answer within 0.4 seconds"):
        SidecarClient("http://sidecar.test:8877", "", timeout_seconds=0.4).health()
    assert time.monotonic() - started < 1.5


def _wait_for_lookups_to_end():
    stop = time.monotonic() + 10
    while client_module._lookups and time.monotonic() < stop:
        time.sleep(0.05)
    assert not client_module._lookups


def test_lookups_that_run_out_of_time_do_not_pile_up(monkeypatch):
    def hung(host, *args, **kwargs):  # a name server that answers late
        time.sleep(1)
        raise socket.gaierror("no answer")

    _wait_for_lookups_to_end()  # from tests before this one
    monkeypatch.setattr(socket, "getaddrinfo", hung)
    before = threading.active_count()
    try:
        for _ in range(20):
            with pytest.raises(SidecarError, match="did not answer within 0.02 seconds"):
                SidecarClient("http://slow.example:1", "", timeout_seconds=0.02).health()
        assert threading.active_count() <= before + 1  # the one lookup is shared
    finally:
        _wait_for_lookups_to_end()


def test_too_many_waiting_lookups_are_refused_at_once(monkeypatch):
    _wait_for_lookups_to_end()  # from tests before this one
    monkeypatch.setattr(client_module, "MAX_WAITING_LOOKUPS", 3)

    def hung(host, *args, **kwargs):
        time.sleep(1)
        raise socket.gaierror("no answer")

    monkeypatch.setattr(socket, "getaddrinfo", hung)
    try:
        for n in range(3):
            with pytest.raises(SidecarError, match="within 0.02 seconds"):
                SidecarClient(f"http://slow{n}.example:1", "", timeout_seconds=0.02).health()
        started = time.monotonic()
        with pytest.raises(SidecarError, match="3 earlier name lookups have not ended yet"):
            SidecarClient("http://slow9.example:1", "", timeout_seconds=5).health()
        assert time.monotonic() - started < 0.5
    finally:
        _wait_for_lookups_to_end()
    # Once they end, lookups start again.
    monkeypatch.setattr(socket, "getaddrinfo", _no_such_name)
    with pytest.raises(SidecarError, match="no such name"):
        SidecarClient("http://slow9.example:1", "", timeout_seconds=5).health()


def _no_such_name(*args, **kwargs):
    raise socket.gaierror("no such name")
