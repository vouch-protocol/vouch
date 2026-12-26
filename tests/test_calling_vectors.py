"""The Python reference against the shared vectors for calls and fetches:
test-vectors/mcp-call, test-vectors/safe-fetch and test-vectors/sidecar-client.

Each case is run through Python again and must give what the file says. The
few lines where Python is known to answer otherwise are listed by name in the
files themselves, and are expected to fail here until Python changes.
"""

from __future__ import annotations

import base64
import importlib.util
import ipaddress
import json
import random
from pathlib import Path
from typing import Any, Dict

import pytest

VECTORS = Path(__file__).resolve().parents[1] / "test-vectors"


def _load(folder: str) -> Any:
    path = VECTORS / folder / "generate.py"
    spec = importlib.util.spec_from_file_location(f"vectors_{folder.replace('-', '_')}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _read(*parts: str) -> Dict[str, Any]:
    return json.loads(VECTORS.joinpath(*parts).read_text(encoding="utf-8"))


mcp = _load("mcp-call")
fetch = _load("safe-fetch")
sidecar = _load("sidecar-client")

CALLS = _read("mcp-call", "vector.json")
ADDRESSES = _read("safe-fetch", "addresses.json")
URLS = _read("safe-fetch", "urls.json")
ANSWERS = _read("safe-fetch", "answers.json")
REQUESTS = _read("sidecar-client", "requests.json")


def _by_name(cases: Any) -> Dict[str, Any]:
    return {case["name"]: case for case in cases}


@pytest.fixture(autouse=True)
def _nothing_reaches_the_network(monkeypatch):
    """Every case brings what it needs. A real connection is a bug."""
    import socket

    def refuse(*_given: Any, **_named: Any) -> None:
        raise AssertionError("a case reached for the network")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.delenv("VOUCH_GRANT", raising=False)
    monkeypatch.delenv("VOUCH_SIDECAR_TOKEN", raising=False)


# -- MCP tool calls ----------------------------------------------------------------------


def _without_library_words(said: Dict[str, Any]) -> Dict[str, Any]:
    """A refusal cut before the words Python's own JSON library adds."""
    out = dict(said)
    if "refusal" in out:
        out["refusal"] = out["refusal"].split(" (")[0]
    return out


@pytest.mark.parametrize("name", _by_name(CALLS["cases"]))
def test_a_call_is_signed_or_refused_as_the_vector_says(name):
    case = _by_name(CALLS["cases"])[name]
    got = mcp.run_case(case)
    want = [call["expect"] for call in case["calls"]]
    if case.get("freeWords"):
        got, want = (
            [_without_library_words(g) for g in got],
            [_without_library_words(w) for w in want],
        )
    assert got == want


def test_the_call_cases_are_the_ones_the_script_makes():
    assert [c["name"] for c in mcp.cases()] == [c["name"] for c in CALLS["cases"]]


def test_a_refused_call_never_carries_a_credential_or_arguments():
    for case in CALLS["cases"]:
        for call in case["calls"]:
            said = call["expect"]
            if "refusal" in said or "mistake" in said:
                assert "arguments" not in said, case["name"]
            else:
                assert said["sign"]["target"] == (call["target"] or said["sign"]["target"])
                assert said["sign"]["validSeconds"] == 60


def test_the_target_signed_is_never_one_the_server_names_alone():
    """Where the caller named no target and gave no grant, nothing is signed."""
    for case in CALLS["cases"]:
        for call in case["calls"]:
            if call["target"] is None and not call.get("parentCredential"):
                assert "sign" not in call["expect"], case["name"]


# -- addresses ---------------------------------------------------------------------------

_DIFFERS = set(ADDRESSES["pythonDiffers"])


@pytest.mark.parametrize("name", _by_name(ADDRESSES["cases"]))
def test_an_address_is_judged_as_the_vector_says(name, request):
    case = _by_name(ADDRESSES["cases"])[name]
    assert fetch.table_addresses(case["ips"]) == case["expect"]
    if name in _DIFFERS:
        request.applymarker(pytest.mark.xfail(reason="CPython's own table differs here"))
    assert fetch.python_addresses(case["ips"]) == case["expect"]


def _random_addresses(count: int) -> Any:
    """Addresses from everywhere, most of them near the edge of a range."""
    pick = random.Random(20261224)
    ranges = (
        fetch.V4_REFUSED
        + fetch.V6_REFUSED
        + fetch.V6_BY_IPV4
        + fetch.PYTHON_VARIES
        + ["0.0.0.0/0", "::/0", "2000::/3"]
    )
    for _ in range(count):
        net = ipaddress.ip_network(pick.choice(ranges))
        bits = net.max_prefixlen - net.prefixlen
        offset = (
            pick.choice([0, 1, 2**bits - 1, 2**bits - 2, pick.getrandbits(bits)]) if bits else 0
        )
        yield str(net.network_address + (offset % net.num_addresses))
        if net.version == 6 and pick.random() < 0.3:  # with an IPv4 address inside
            inside = ipaddress.IPv4Address(pick.getrandbits(32))
            yield str(ipaddress.IPv6Address((int(net.network_address) & ~0xFFFFFFFF) | int(inside)))


def test_the_table_refuses_everything_python_refuses():
    """Over many addresses: the one table is never looser than Python. It may
    say yes where Python says no only for an IPv6 address that carries a public
    IPv4 address: NAT64 (64:ff9b::/96), so that an IPv6-only network can reach
    an IPv4-only site, and IPv4-mapped, which CPython before 3.13 refuses."""
    from vouch.net import ssrf

    carriers = [ipaddress.ip_network(r) for r in fetch.V6_BY_IPV4]
    looser = [
        ip
        for ip in _random_addresses(20000)
        if fetch.table_public(ip)
        and not ssrf._ip_is_public(ip)
        and not any(ipaddress.ip_address(ip) in net for net in carriers)
    ]
    assert looser == []


# -- what is fetched ---------------------------------------------------------------------


@pytest.mark.parametrize("name", _by_name(URLS["cases"]))
def test_a_fetch_is_asked_for_as_the_vector_says(name):
    case = _by_name(URLS["cases"])[name]
    got, want = fetch.python_url(case), case["expect"]
    if case.get("freeWords"):
        assert "refusal" in got and got["stage"] == want["stage"]
    else:
        assert got == want


def test_every_request_names_its_host_and_nothing_else():
    for case in URLS["cases"]:
        said = case["expect"]
        if "request" not in said:
            continue
        lines = said["request"].split("\r\n")
        assert lines[-2:] == ["", ""], case["name"]
        method, path, version = lines[0].split(" ")
        assert (method, version) == ("GET", "HTTP/1.1") and path.startswith("/"), case["name"]
        host = said["host"] if ":" not in said["host"] else f"[{said['host']}]"
        host += "" if said["port"] == 443 else f":{said['port']}"
        assert f"Host: {host}" in lines, case["name"]
        assert said["request"].isascii() and "\n" not in path, case["name"]


# -- what comes back ---------------------------------------------------------------------


@pytest.mark.parametrize("name", _by_name(ANSWERS["answers"]))
def test_an_answer_is_read_as_the_vector_says(name):
    case = _by_name(ANSWERS["answers"])[name]
    assert fetch.python_answer(case) == {"expect": case["expect"], "beforeEnd": case["beforeEnd"]}


@pytest.mark.parametrize("name", _by_name(ANSWERS["bodies"]))
def test_a_body_is_read_as_the_vector_says(name):
    case = _by_name(ANSWERS["bodies"])[name]
    assert fetch.python_body(case) == case["expect"]


def test_the_fetch_cases_are_the_ones_the_script_makes():
    assert [n for n, _ in fetch.address_cases()] == [c["name"] for c in ADDRESSES["cases"]]
    assert [c["name"] for c in fetch.url_cases()] == [c["name"] for c in URLS["cases"]]
    assert [c["name"] for c in fetch.answer_cases()] == [c["name"] for c in ANSWERS["answers"]]
    assert [c["name"] for c in fetch.body_cases()] == [c["name"] for c in ANSWERS["bodies"]]


def test_a_shortened_answer_is_never_taken_for_a_whole_one():
    """Cut each good answer short: Python then asks for more, or refuses."""
    for case in ANSWERS["answers"]:
        if case["expect"].get("status") != 200 or case["beforeEnd"] != "same":
            continue
        raw = fetch.bytes_of(case["parts"])
        if len(raw) > 4096:
            continue
        for cut in range(len(raw) - 1, 0, -max(1, len(raw) // 7)):
            short = dict(case, parts=[{"b64": base64.b64encode(raw[:cut]).decode()}])
            got = fetch.python_answer(short)
            if got["beforeEnd"] == "same" and "status" in got["expect"]:
                # Only bytes after a complete answer may be cut.
                assert got["expect"] == case["expect"], (case["name"], cut)


# -- the sidecar client ------------------------------------------------------------------

_HERE = sidecar.in_tree()
#: This machine, as the cases write it.
_THIS_MACHINE = {"127.0.0.1", "127.5.6.7", "::1", "0:0:0:0:0:0:0:1", "localhost"}


@pytest.mark.parametrize("name", _by_name(REQUESTS["cases"]))
def test_a_sidecar_request_is_made_as_the_vector_says(name):
    case = _by_name(REQUESTS["cases"])[name]
    assert sidecar.python_request(_HERE, case) == case["expect"]


def test_a_token_never_goes_over_plain_http_to_a_far_machine():
    # Nearby is this machine, a private address, or one word with no dot.
    from vouch.servers.sidecar.client import _is_nearby

    for case in REQUESTS["cases"]:
        said = case["expect"]
        if "bytesB64" not in said or said["tls"] or _is_nearby(said["host"]):
            continue
        sent = base64.b64decode(said["bytesB64"])
        assert b"\r\nAuthorization:" not in sent, case["name"]


def test_a_saved_token_never_leaves_this_machine():
    for case in REQUESTS["cases"]:
        said = case["expect"]
        if not case.get("tokenSaved") or "bytesB64" not in said:
            continue
        if said["host"] not in _THIS_MACHINE:
            sent = base64.b64decode(said["bytesB64"])
            assert b"\r\nAuthorization:" not in sent, case["name"]


def test_the_sidecar_cases_cover_a_saved_token_over_https_to_another_host():
    assert any(
        case.get("tokenSaved")
        and case["expect"].get("tls")
        and case["expect"]["host"] not in _THIS_MACHINE
        for case in REQUESTS["cases"]
    )


def test_every_sidecar_request_ends_where_its_length_says():
    for case in REQUESTS["cases"]:
        if "bytesB64" not in case["expect"]:
            continue
        sent = base64.b64decode(case["expect"]["bytesB64"])
        head, _, body = sent.partition(b"\r\n\r\n")
        lengths = [line for line in head.split(b"\r\n") if line.startswith(b"Content-Length: ")]
        assert len(body) == (int(lengths[0].split(b": ")[1]) if lengths else 0), case["name"]
        if case["body"] is not None:
            assert json.loads(body) == case["body"], case["name"]


def test_the_sidecar_cases_are_the_ones_the_script_makes():
    assert [c["name"] for c in sidecar.cases()] == [c["name"] for c in REQUESTS["cases"]]
