"""A did:webvh log and a status list are fetched only from an answer that says
where it ends (test-vectors/safe-fetch holds the answers themselves)."""

from __future__ import annotations

from typing import Any, Dict

from vouch.did import webvh
from vouch.net import fetch as net_fetch
from vouch.net import ssrf


def test_a_log_and_a_status_list_ask_for_a_stated_end(monkeypatch):
    seen: Dict[str, Any] = {}

    def fake(url: str, **named: Any) -> bytes:
        seen[url] = named.get("framed")
        return b"{}"

    monkeypatch.setattr(ssrf, "_fetch", fake)
    webvh._fetch_log("https://e.example/.well-known/did.jsonl", 10.0, 1024, True)
    net_fetch._ssrf_transport("https://e.example/status/1", 10.0, 1024)
    assert seen == {
        "https://e.example/.well-known/did.jsonl": True,
        "https://e.example/status/1": True,
    }


class _Socket:
    def __init__(self, answer: bytes) -> None:
        self.answer = answer

    def recv(self, size: int) -> bytes:
        out, self.answer = self.answer[:size], self.answer[size:]
        return out

    def settimeout(self, _seconds: Any) -> None:
        pass


def _body(answer: bytes, framed: bool) -> bytes:
    reader = ssrf._AnswerReader(_Socket(answer), None, 1 << 20)
    return ssrf._Answer(reader, 1024, framed).read()


def test_a_body_with_no_stated_end_is_refused_only_when_asked():
    plain = b"HTTP/1.1 200 OK\r\n\r\n{}"
    assert _body(plain, False) == b"{}"
    try:
        _body(plain, True)
    except ssrf.FetchError as e:
        assert str(e) == "the answer has no Content-Length and is not chunked"
    else:
        raise AssertionError("not refused")
    assert _body(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}", True) == b"{}"
    chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n"
    assert _body(chunked, True) == b"{}"
