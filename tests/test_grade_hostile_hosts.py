"""The grader against hostile hosts, through the real guarded fetch: a host
that sends its answer slowly, one that redirects its DID document, one that
announces a huge body, and one that serves a huge or deeply nested one. Every
case ends in a grade, never an error, within the fetch deadline."""

import functools
import http.client
import json
import socket
import threading
import time
from datetime import datetime, timezone

import pytest

from vouch.net import ssrf
from vouch.profiles.reputation import grade as g

NOW = datetime(2026, 11, 11, tzinfo=timezone.utc)


class _Host:
    """Answers every request on a local port with fixed bytes, optionally one
    byte at a time."""

    def __init__(self, answer: bytes, drip: float = 0.0) -> None:
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.port = self.listener.getsockname()[1]
        self.answer = answer
        self.drip = drip
        self.requests = 0
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._answer, args=(conn,), daemon=True).start()

    def _answer(self, conn: socket.socket) -> None:
        try:
            conn.recv(4096)
            self.requests += 1
            if self.drip:
                for byte in self.answer:
                    conn.sendall(bytes([byte]))
                    time.sleep(self.drip)
            else:
                conn.sendall(self.answer)
        except OSError:
            pass
        finally:
            conn.close()

    def close(self) -> None:
        self.listener.close()


@pytest.fixture
def host(monkeypatch):
    """Point every guarded fetch at a local plain-HTTP host."""
    made = []

    def serve(answer: bytes, drip: float = 0.0) -> _Host:
        server = _Host(answer, drip)
        made.append(server)

        class Local(ssrf._StrictAnswers, http.client.HTTPConnection):
            def __init__(self, host, port, ip, timeout):
                super().__init__("127.0.0.1", server.port, timeout=timeout)

            def connect(self):
                super().connect()
                self._watch(self.sock)

        monkeypatch.setattr(
            ssrf,
            "_fetch",
            functools.partial(
                ssrf._fetch, lookup=lambda url, timeout: ["93.184.216.34"], connection=Local
            ),
        )
        return server

    yield serve
    for server in made:
        server.close()


def _ok(body: bytes, extra: str = "") -> bytes:
    return (
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n%sContent-Length: %d\r\n\r\n%s"
        % (
            extra.encode(),
            len(body),
            body,
        )
    )


DOC = json.dumps({"id": "did:web:grade.example"}).encode()


def test_a_host_that_answers_slowly_is_given_up_at_the_deadline(host):
    host(_ok(DOC), drip=0.05)
    start = time.monotonic()
    report = g.grade_domain("grade.example", timeout=0.3)
    assert time.monotonic() - start < 3 * 3 * 0.3 + 2  # three fetches, one deadline each
    assert (report.grade, report.signals["reasons"]["has_did"]) == ("F", "no DID document")


def test_a_redirected_did_document_is_not_followed(host):
    served = host(
        b"HTTP/1.1 302 Found\r\nLocation: https://www.grade.example/.well-known/did.json\r\n"
        b"Content-Length: 0\r\n\r\n"
    )
    report = g.grade_domain("grade.example", timeout=2)
    assert report.signals["reasons"]["has_did"] == "no DID document"
    # The DID document once, and each card with its two redirects.
    assert served.requests == 1 + 2 * (1 + g.MAX_REDIRECTS)


def test_a_huge_announced_body_is_not_read(host):
    host(b"HTTP/1.1 200 OK\r\nContent-Length: 999999999\r\n\r\n{")
    report = g.grade_domain("grade.example", timeout=2)
    assert report.signals["reasons"]["has_did"] == "DID document is larger than 32 KB"
    assert report.signals["reasons"]["card_identity"] == "agent card is larger than 32 KB"


def test_a_huge_body_is_refused(host):
    body = b'{"id": "did:web:grade.example", "pad": "' + b"x" * g.DID_DOCUMENT_MAX_BYTES + b'"}'
    host(_ok(body))
    report = g.grade_domain("grade.example", timeout=5)
    assert report.signals["reasons"]["has_did"] == "DID document is larger than 32 KB"
    assert report.signals["reasons"]["card_identity"] == "agent card is larger than 32 KB"


def test_a_body_of_too_many_values_is_refused(host):
    values = ",".join(["0"] * 1001)
    host(_ok(b'{"id": "did:web:grade.example", "pad": [' + values.encode() + b"]}"))
    report = g.grade_domain("grade.example", timeout=5)
    assert report.signals["reasons"]["has_did"] == "DID document holds more than 500 values"
    assert report.signals["reasons"]["card_identity"] == "agent card holds more than 500 values"


def test_a_body_just_under_the_limit_is_read(host):
    pad = g.DID_DOCUMENT_MAX_BYTES - len(b'{"id": "did:web:grade.example", "pad": ""}')
    host(_ok(b'{"id": "did:web:grade.example", "pad": "' + b"x" * pad + b'"}'))
    report = g.grade_domain("grade.example", timeout=5)
    assert report.signals["reasons"]["has_did"] == "DID document id is did:web:grade.example"


def test_a_deeply_nested_body_is_refused_before_it_is_parsed(host):
    # 600 levels are 600 values, past the value limit, so the body is never
    # parsed.
    host(_ok(b'{"id": "did:web:grade.example", "x": ' + b"[" * 600 + b"]" * 600 + b"}"))
    report = g.grade_domain("grade.example", timeout=2)
    assert report.signals["reasons"]["has_did"] == "DID document holds more than 500 values"


def test_a_body_that_is_not_json_is_said_so(host):
    host(_ok(b'{"id": "did:web:grade.example", "x": NaN}'))
    report = g.grade_domain("grade.example", timeout=2)
    assert report.signals["reasons"]["has_did"] == g.NOT_JSON_REASON


def test_a_document_served_plainly_is_read(host):
    host(_ok(DOC))
    report = g.grade_domain("grade.example", timeout=2)
    assert report.signals["reasons"]["has_did"] == "DID document id is did:web:grade.example"
    assert report.score == 60
