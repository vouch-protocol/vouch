"""Checks of the key registry, metrics, tool gate, rate limiter and transports."""

from __future__ import annotations

import asyncio
import base64
import dataclasses
import json
import logging
import sys
import time
import types

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jwcrypto.common import base64url_decode

from vouch import Signer, generate_identity
from vouch.crypto import ed25519_check, jcs
from vouch.crypto.multikey import _b58decode, _b58encode, encode_ed25519_public
from vouch.did.key import did_key_from_public_jwk
from vouch.net import ssrf
from vouch.profiles.transport import (
    HttpRendezvousChannel,
    HttpRendezvousResolver,
    HttpTransport,
    PayloadIntegrityError,
    PeerAddress,
    TransportError,
    TransportManager,
    TransportUnavailable,
    VouchEnvelope,
    build_envelope,
    build_route_record,
)
from vouch.profiles.transport import http_rendezvous, http_transport
from vouch.profiles.transport.base import Transport
from vouch.tools import key_registry, metrics as metrics_module
from vouch.tools.key_registry import AgentInfo, KeyRegistry
from vouch.tools.ratelimit import CompositeRateLimiter, MemoryRateLimiter
from vouch.tools.tool_registry import ToolGate, sign_tool, verify_tool

DID = "did:web:agent.example.com"


# --------------------------------------------------------------------
# Key registry: trust can be taken away
# --------------------------------------------------------------------


def _registered(registry):
    return (
        registry.is_trusted(DID),
        DID in registry.export_for_verifier(),
        [a.did for a in registry.list_agents(trusted_only=True)] == [DID],
        registry.trusted_count == 1,
    )


def test_registering_again_as_untrusted_takes_the_trust_away():
    registry = KeyRegistry()
    registry.register_key(DID, "{}")
    assert _registered(registry) == (True,) * 4
    registry.register_key(DID, "{}", is_trusted=False)
    assert _registered(registry) == (False,) * 4
    assert registry.is_registered(DID)
    registry.register_key(DID, "{}")
    assert _registered(registry) == (True,) * 4
    assert registry.unregister(DID)
    assert _registered(registry) == (False,) * 4


def test_every_answer_follows_the_agent_that_is_held():
    registry = KeyRegistry()
    registry.register(AgentInfo(did=DID, public_key_jwk="{}"))
    registry.get_agent(DID).is_trusted = False
    assert _registered(registry) == (False,) * 4


@pytest.mark.parametrize("said", [False, None, 0, 1, 1.0, "false", "no", "true", [], [1], 2])
def test_only_true_in_a_file_is_trust(said, tmp_path):
    path = tmp_path / "agents.json"
    agents = [{"did": DID, "public_key_jwk": "{}", "is_trusted": True}]
    path.write_text(json.dumps({"agents": agents}), encoding="utf-8")
    registry = KeyRegistry()
    assert registry.load_from_file(str(path)) == 1 and registry.is_trusted(DID)
    agents[0]["is_trusted"] = said
    path.write_text(json.dumps({"agents": agents}), encoding="utf-8")
    assert registry.load_from_file(str(path)) == 1
    assert _registered(registry) == (False,) * 4


def test_a_did_that_was_never_registered_is_not_trusted():
    assert not key_registry.KeyRegistry().is_trusted(DID)


# --------------------------------------------------------------------
# Metrics: the Prometheus text holds our own counters
# --------------------------------------------------------------------


def _fake_prometheus():
    """The part of prometheus_client the module uses, so this runs without it."""

    class CollectorRegistry:
        def __init__(self):
            self.metrics = []

    default = CollectorRegistry()

    class Metric:
        def __init__(self, name, text, labels=(), registry=default, buckets=None):
            self.name, self.value = name, 0.0
            registry.metrics.append(self)

        def labels(self, **_):
            return self

        def inc(self):
            self.value += 1

        def observe(self, value):
            self.value += value

        set = observe

    def generate_latest(registry=default):
        return "".join(f"{m.name} {m.value}\n" for m in registry.metrics).encode()

    module = types.ModuleType("prometheus_client")
    module.CollectorRegistry, module.REGISTRY = CollectorRegistry, default
    module.Counter = module.Histogram = module.Gauge = Metric
    module.generate_latest = generate_latest
    return module


@pytest.fixture()
def prometheus(monkeypatch):
    module = _fake_prometheus()
    monkeypatch.setitem(sys.modules, "prometheus_client", module)
    for name in ("Counter", "Histogram", "Gauge", "CollectorRegistry", "generate_latest"):
        monkeypatch.setattr(metrics_module, name, getattr(module, name), raising=False)
    monkeypatch.setattr(metrics_module, "PROMETHEUS_AVAILABLE", True)
    return module


def test_prometheus_text_holds_our_counters(prometheus):
    prometheus.Counter("shop_orders_total", "the program's own").inc()
    ours = metrics_module.VouchMetrics()
    ours.record_signature()
    ours.record_signature()
    text = ours.get_prometheus_metrics().decode()
    assert "vouch_signatures_total 2.0" in text
    assert "shop_orders_total" not in text


def test_two_collectors_on_the_default_registry_and_their_own_repeat_nothing(prometheus):
    metrics_module.VouchMetrics(registry=prometheus.REGISTRY).record_signature()
    text = metrics_module.VouchMetrics().get_prometheus_metrics().decode()
    assert text.count("vouch_signatures_total") == 1


def test_prometheus_text_of_a_given_registry(prometheus):
    given = prometheus.CollectorRegistry()
    prometheus.Counter("shop_orders_total", "the program's own").inc()
    ours = metrics_module.VouchMetrics(registry=given)
    ours.record_verification(success=True)
    text = ours.get_prometheus_metrics().decode()
    assert "vouch_verifications_total 1.0" in text and "shop_orders_total" not in text


def test_prometheus_text_of_the_default_registry_is_written_once(prometheus):
    ours = metrics_module.VouchMetrics(registry=prometheus.REGISTRY)
    ours.record_signature()
    assert ours.get_prometheus_metrics().decode().count("vouch_signatures_total") == 1


def test_two_collectors_do_not_mix(prometheus):
    first, second = metrics_module.VouchMetrics(), metrics_module.VouchMetrics()
    first.record_signature()
    assert "vouch_signatures_total 1.0" in first.get_prometheus_metrics().decode()
    assert "vouch_signatures_total 0.0" in second.get_prometheus_metrics().decode()


def test_no_prometheus_text_without_it(prometheus):
    assert metrics_module.VouchMetrics(enable_prometheus=False).get_prometheus_metrics() is None


@pytest.mark.parametrize(
    "record, name",
    [
        ("record_verification_duration", "verification_durations"),
        ("record_did_resolution", "did_resolution_durations"),
    ],
)
def test_timings_are_counted_whole_and_kept_in_part(record, name):
    """A long run keeps the latest timings only. The count and the average
    are still of every timing."""
    ours = metrics_module.VouchMetrics(enable_prometheus=False)
    most = metrics_module._MAX_TIMINGS
    for _ in range(most):
        getattr(ours, record)(1.0)
    for _ in range(most):
        getattr(ours, record)(3.0)
    stats = ours.get_stats()
    assert stats[f"{name}_count"] == 2 * most
    assert stats[f"{name}_avg"] == 2.0
    assert stats[f"{name}_p99"] == 3.0
    assert len(ours._histograms[name]) == most


def test_a_few_timings_read_as_before():
    ours = metrics_module.VouchMetrics(enable_prometheus=False)
    assert "verification_durations_count" not in ours.get_stats()
    for seconds in (0.25, 0.5, 0.75):
        ours.record_verification_duration(seconds)
    stats = ours.get_stats()
    assert stats["verification_durations_count"] == 3
    assert stats["verification_durations_avg"] == 0.5
    assert stats["verification_durations_p99"] == 0.75


# --------------------------------------------------------------------
# Tool gate: a publisher's key in any form, and a reason for a bad one
# --------------------------------------------------------------------


@pytest.fixture(scope="module")
def publisher():
    pair = generate_identity("tools.example.com")
    signer = Signer(private_key=pair.private_key_jwk, did=pair.did)
    tool = {"name": "pay", "description": "Pay a bill", "inputSchema": {"type": "object"}}
    # A module fixture is made before each test's Ed25519-only defaults are set.
    return pair, sign_tool(signer, tool, post_quantum=False)


def _forms(pair):
    jwk = json.loads(pair.public_key_jwk)
    raw = base64url_decode(jwk["x"])
    return {
        "key object": ed25519_check.public_key_from_bytes(raw),
        "jwk text": pair.public_key_jwk,
        "jwk object": jwk,
        "multikey": encode_ed25519_public(raw),
        "did:key": "did:key:" + encode_ed25519_public(raw),
    }


@pytest.mark.parametrize("form", ["key object", "jwk text", "jwk object", "multikey", "did:key"])
def test_the_gate_takes_a_key_in_any_form(publisher, form):
    pair, tool = publisher
    key = _forms(pair)[form]
    gate = ToolGate({pair.did: key})
    assert gate.approve(tool).to_dict() == {"allowed": True, "reasons": []}
    assert gate.check(tool).allowed
    assert verify_tool(tool, key)
    changed = dict(tool, description="Pay a bill to me")
    assert gate.check(changed).reasons == [
        "invalid_signature",
        "description_changed_since_approval",
    ]


@pytest.mark.parametrize("form", ["jwk text", "jwk object", "multikey", "did:key", "key object"])
def test_another_publishers_key_still_refuses(publisher, form):
    pair, tool = publisher
    other = _forms(generate_identity("other.example.com"))[form]
    assert ToolGate({pair.did: other}).check(tool).reasons == ["invalid_signature"]
    assert not verify_tool(tool, other)


@pytest.mark.parametrize(
    "key",
    [
        "",
        "not a key",
        "{",
        "[]",
        "{}",
        b"\x01" * 32,
        7,
        {"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"},
        {"kty": "OKP", "crv": "Ed25519"},
        {"kty": "OKP", "crv": "Ed25519", "x": 5},
        "did:key:",
        "did:web:tools.example.com",
        "z6Mk",
        # The point of order one: it would check signatures nobody made.
        encode_ed25519_public(b"\x01" + bytes(31)),
        "did:key:" + encode_ed25519_public(b"\x01" + bytes(31)),
    ],
    ids=range(15),
)
def test_a_key_that_cannot_be_used_is_named_as_the_reason(publisher, key):
    pair, tool = publisher
    gate = ToolGate()
    gate.trust_publisher(pair.did, key)
    verdict = gate.check(tool)
    assert not verdict.allowed
    assert verdict.reasons == [f"unusable_publisher_key:{pair.did}"]
    assert not gate.approve(tool).allowed
    assert not verify_tool(tool, key)


@pytest.mark.parametrize("name", [None, 5, ["pay"], {"a": 1}])
@pytest.mark.parametrize("field", ["publisher", "name"])
def test_a_tool_with_an_odd_name_or_publisher_is_refused(publisher, field, name):
    pair, tool = publisher
    gate = ToolGate({pair.did: pair.public_key_jwk})
    odd = dict(tool, **{field: name})
    assert not gate.approve(odd).allowed
    assert not gate.check(odd).allowed


def test_a_signed_tool_with_no_name_is_not_approved():
    pair = generate_identity("tools.example.com")
    signer = Signer(private_key=pair.private_key_jwk, did=pair.did)
    unnamed = sign_tool(signer, {"description": "Pay a bill"})
    assert ToolGate({pair.did: pair.public_key_jwk}).approve(unnamed).reasons == ["no_name"]


# --------------------------------------------------------------------
# Rate limiter: a bound on what it holds
# --------------------------------------------------------------------


def _limiter(most):
    """A limiter that counts at most ``most`` keys."""
    limiter = MemoryRateLimiter()
    limiter._max_keys = most
    return limiter


def _check(limiter, key, limit=2, window=60):
    return asyncio.run(limiter.check_limit(key, limit, window))


@pytest.fixture()
def clock(monkeypatch):
    now = [1_000_000.0]
    monkeypatch.setattr("vouch.tools.ratelimit.time.time", lambda: now[0])
    return now


def test_made_up_keys_do_not_fill_memory(clock):
    limiter = _limiter(100)
    allowed = [_check(limiter, f"did:web:made-up-{i}.example").allowed for i in range(1000)]
    assert allowed.count(True) == 100
    assert len(limiter._buckets) == 100


def test_a_full_limiter_still_counts_the_keys_it_holds(clock):
    limiter = _limiter(2)
    assert _check(limiter, "a").allowed and _check(limiter, "b").allowed
    refused = _check(limiter, "c")
    assert not refused.allowed and refused.reason == "too_many_keys"
    assert refused.remaining == 0 and refused.retry_after > 0
    assert not asyncio.run(limiter.peek_limit("c", 2, 60)).allowed
    assert _check(limiter, "a").allowed
    # The flood does not give a key its count back.
    assert not _check(limiter, "a").allowed


def test_room_comes_back_when_windows_end(clock):
    limiter = _limiter(2)
    _check(limiter, "a", window=10)
    _check(limiter, "b", window=100)
    assert not _check(limiter, "c").allowed
    clock[0] += 11
    assert _check(limiter, "c").allowed
    assert not _check(limiter, "d").allowed
    assert set(limiter._buckets) == {"b", "c"}


def test_a_full_limiter_looks_for_room_at_most_once_a_second(clock, monkeypatch):
    limiter = _limiter(50)
    for i in range(50):
        _check(limiter, f"k{i}")
    swept = []
    drop = limiter._drop_ended
    monkeypatch.setattr(limiter, "_drop_ended", lambda now: swept.append(now) or drop(now))
    for i in range(500):
        assert not _check(limiter, f"new{i}").allowed
    assert len(swept) <= 1
    clock[0] += 61
    assert _check(limiter, "new").allowed


def test_a_long_key_is_held_as_its_digest(clock):
    limiter = MemoryRateLimiter()
    long = "did:web:" + "a" * 1_000_000
    assert _check(limiter, long).allowed and _check(limiter, long).allowed
    assert not _check(limiter, long).allowed
    assert _check(limiter, long + "b").allowed
    assert all(len(key) <= 256 for key in limiter._buckets)
    asyncio.run(limiter.reset(long))
    assert _check(limiter, long).allowed


def test_a_composite_limit_reports_a_full_limiter(clock):
    both = CompositeRateLimiter(_limiter(1))
    both.add_limit("per_did", 5, 60)
    assert asyncio.run(both.check_all({"per_did": "a"})).allowed
    assert asyncio.run(both.check_all({"per_did": "b"})).reason == "too_many_keys"


def test_a_composite_limit_with_room_for_one_key_counts_nothing(clock):
    both = CompositeRateLimiter(_limiter(1))
    both.add_limit("ip", 5, 60)
    both.add_limit("did", 5, 60)
    refused = asyncio.run(both.check_all({"ip": "1.2.3.4", "did": "did:x"}))
    assert not refused.allowed and refused.reason == "too_many_keys"
    assert both._limiter._buckets == {}


def test_a_composite_limit_counts_under_every_key_or_none(clock):
    limiter = _limiter(10)
    both = CompositeRateLimiter(limiter)
    both.add_limit("ip", 5, 60)
    both.add_limit("did", 1, 60)
    assert asyncio.run(both.check_all({"ip": "a", "did": "x"})).allowed
    assert not asyncio.run(both.check_all({"ip": "a", "did": "x"})).allowed
    assert len(limiter._buckets["ip:a"][0]) == 1
    with pytest.raises(ValueError):
        asyncio.run(limiter._check_together([("k", 0, 60)]))


def test_the_key_cap_is_a_constant_with_no_option():
    from vouch.tools import ratelimit

    assert MemoryRateLimiter()._max_keys == ratelimit._MAX_KEYS == 100_000
    with pytest.raises(TypeError):
        MemoryRateLimiter(max_keys=10)


# --------------------------------------------------------------------
# Envelope: what a peer sends is checked before it is opened
# --------------------------------------------------------------------


def _envelope(**changes):
    env = build_envelope(
        from_did=DID,
        to_did="did:web:peer.example.com",
        payload={"id": "urn:uuid:1", "n": 1},
        attestations=[{"type": "OutcomeCommitment"}],
        provenance={"contentHash": "sha256:00"},
    )
    return dataclasses.replace(env, **changes) if changes else env


def test_an_envelope_says_whether_it_came_sealed(caplog):
    wire = _envelope().to_wire()
    with caplog.at_level(logging.WARNING):
        opened = VouchEnvelope.from_wire(wire)
    assert opened.sealed_digest is not None and opened.verify_integrity() and not caplog.records
    for unsealed in (
        {k: v for k, v in wire.items() if k != "content_digest"},
        dict(wire, content_digest=None),
    ):
        caplog.clear()
        with caplog.at_level(logging.WARNING):
            opened = VouchEnvelope.from_wire(unsealed)
        assert opened.sealed_digest is None and not opened.verify_integrity()
        assert "content_digest" in caplog.text


@pytest.mark.parametrize("missing", ["to", "from", "payload"])
def test_a_missing_part_is_a_value_error(missing):
    wire = _envelope().to_wire()
    del wire[missing]
    with pytest.raises(ValueError, match=missing):
        VouchEnvelope.from_wire(wire)


@pytest.mark.parametrize(
    "part, value",
    [
        ("to", 7),
        ("to", ""),
        ("to", None),
        ("from", ["did:web:a.example"]),
        ("payload", None),
        ("payload", "text"),
        ("payload", [1]),
        ("attestations", {"type": "x"}),
        ("attestations", ["x"]),
        ("attestations", None),
        ("provenance", []),
        ("provenance", None),
        ("created", 5),
        ("envelope_id", {}),
        ("content_type", 1),
        ("content_digest", 5),
        ("content_digest", ["sha256:00"]),
        ("content_digest", True),
    ],
)
def test_a_part_of_the_wrong_kind_is_a_value_error(part, value):
    with pytest.raises(ValueError, match=part):
        VouchEnvelope.from_wire(dict(_envelope().to_wire(), **{part: value}))


@pytest.mark.parametrize("data", [None, [], "text", 5, {}])
def test_something_that_is_no_envelope_is_a_value_error(data):
    with pytest.raises(ValueError):
        VouchEnvelope.from_wire(data)


@pytest.mark.parametrize("digest", ["", "sha256:", "sha256:é", "\udcff", "sha256:" + "0" * 64])
def test_a_digest_that_does_not_match_is_an_integrity_error(digest):
    with pytest.raises(PayloadIntegrityError):
        VouchEnvelope.from_wire(dict(_envelope().to_wire(), content_digest=digest))
    assert _envelope().verify_integrity(digest) is False


@pytest.mark.parametrize("value", [float("nan"), "\udcff", 2**70])
def test_cargo_with_no_one_reading_does_not_open(value):
    wire = _envelope().to_wire()
    wire["payload"] = {"n": value}
    with pytest.raises((ValueError, PayloadIntegrityError)):
        VouchEnvelope.from_wire(wire)


def test_cargo_nested_too_deeply_is_a_value_error():
    deep = {}
    for _ in range(100_000):
        deep = {"a": deep}
    with pytest.raises(ValueError):
        VouchEnvelope.from_wire(dict(_envelope().to_wire(), payload=deep))


# --------------------------------------------------------------------
# Manager: one transport's failure does not end the dispatch
# --------------------------------------------------------------------


class _Failing(Transport):
    def __init__(self, error, step="send"):
        self.name, self.error, self.step = "failing", error, step

    async def can_route(self, did):
        if self.step == "can_route":
            raise self.error
        return True

    async def resolve(self, did):
        if self.step == "resolve":
            raise self.error
        return PeerAddress(did=did, transport=self.name, locator="x")

    async def send(self, envelope, peer):
        raise self.error


class _Working(Transport):
    name = "working"

    async def can_route(self, did):
        return True

    async def resolve(self, did):
        return PeerAddress(did=did, transport=self.name, locator="x")

    async def send(self, envelope, peer):
        return {"ok": True}


_ERRORS = [
    ssrf.SSRFError("a private address"),
    httpx.ReadError("cut"),
    httpx.InvalidURL("bad"),
    ValueError("bad"),
    KeyError("route"),
    OSError("no route"),
    RecursionError("deep"),
]


@pytest.mark.parametrize("step", ["can_route", "resolve", "send"])
@pytest.mark.parametrize("error", _ERRORS, ids=lambda e: type(e).__name__)
def test_dispatch_goes_on_to_the_next_transport(error, step):
    result = asyncio.run(
        TransportManager([_Failing(error, step), _Working()]).dispatch(_envelope())
    )
    assert result.ok and result.transport == "working"


@pytest.mark.parametrize("error", _ERRORS, ids=lambda e: type(e).__name__)
def test_dispatch_raises_the_error_it_promises(error):
    with pytest.raises(TransportError) as raised:
        asyncio.run(TransportManager([_Failing(error)]).dispatch(_envelope()))
    assert type(error).__name__ in str(raised.value)
    causes, cause = [], raised.value
    while cause is not None:
        causes.append(cause)
        cause = cause.__cause__
    assert error in causes


def test_dispatch_still_stops_at_a_broken_seal_and_when_it_is_cancelled():
    broken = PayloadIntegrityError("altered")
    with pytest.raises(PayloadIntegrityError):
        asyncio.run(TransportManager([_Failing(broken), _Working()]).dispatch(_envelope()))
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(
            TransportManager([_Failing(asyncio.CancelledError()), _Working()]).dispatch(_envelope())
        )


def test_dispatch_does_not_send_cargo_changed_after_sealing():
    env = _envelope()
    env.payload["n"] = 2
    with pytest.raises(PayloadIntegrityError):
        asyncio.run(TransportManager([_Working()]).dispatch(env))


# --------------------------------------------------------------------
# HTTP: the answer has a size limit, and is asked for uncompressed
# --------------------------------------------------------------------


@pytest.fixture()
def public_dns(monkeypatch):
    monkeypatch.setattr(ssrf, "_resolved_ips", lambda host, port: ["93.184.215.14"])


def _client(answer, seen=None):
    def handler(request):
        if seen is not None:
            seen.append(request)
        return answer(request) if callable(answer) else answer

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


_PEER = PeerAddress(did="did:web:x.example", transport="http", locator="https://x.example/inbox")


class _Endless(httpx.AsyncByteStream):
    """An answer that never ends, counting what was read of it."""

    def __init__(self):
        self.read = 0

    async def __aiter__(self):
        while True:
            self.read += 65536
            yield b"a" * 65536

    async def aclose(self):
        pass


def _send(answer, seen=None):
    transport = HttpTransport(client=_client(answer, seen))
    return asyncio.run(transport.send(_envelope(), _PEER))


def test_a_normal_answer_is_read(public_dns):
    seen = []
    assert _send(httpx.Response(200, json={"ok": True}), seen) == {"ok": True}
    assert seen[0].headers["accept-encoding"] == "identity"
    assert json.loads(seen[0].content)["to"] == "did:web:peer.example.com"
    assert _send(httpx.Response(200)) == {}
    assert _send(httpx.Response(200, content=b"thanks")) == {"status": "accepted"}


def test_an_endless_answer_is_not_held(public_dns):
    body = _Endless()
    assert _send(lambda _r: httpx.Response(200, stream=body)) == {"status": "accepted"}
    assert body.read <= http_transport._MAX_ANSWER_BYTES + 2 * 65536


class _Slow(httpx.AsyncByteStream):
    """An answer that comes a few bytes at a time, with no end."""

    def __init__(self):
        self.closed = False

    async def __aiter__(self):
        while True:
            await asyncio.sleep(0.01)
            yield b" "

    async def aclose(self):
        self.closed = True


def test_a_slow_answer_does_not_hold_the_delivery(public_dns, monkeypatch):
    from vouch.profiles.transport import _pinned

    monkeypatch.setattr(_pinned, "MAX_ANSWER_SECONDS", 0.2)
    body = _Slow()
    begun = time.monotonic()
    assert _send(lambda _r: httpx.Response(200, stream=body)) == {"status": "accepted"}
    assert time.monotonic() - begun < 10
    assert body.closed


def test_a_slow_refusal_is_still_a_refusal(public_dns, monkeypatch):
    from vouch.profiles.transport import _pinned

    monkeypatch.setattr(_pinned, "MAX_ANSWER_SECONDS", 0.2)
    with pytest.raises(TransportUnavailable, match="503"):
        _send(lambda _r: httpx.Response(503, stream=_Slow()))


def test_headers_that_never_come_do_not_hold_the_delivery(public_dns, monkeypatch):
    from vouch.profiles.transport import _pinned

    monkeypatch.setattr(_pinned, "MAX_ANSWER_SECONDS", 0.2)

    async def never(_request):
        await asyncio.sleep(60)
        return httpx.Response(200)

    begun = time.monotonic()
    with pytest.raises(TransportUnavailable):
        _send(never)
    assert time.monotonic() - begun < 10


def test_headers_sent_one_byte_at_a_time_do_not_hold_the_answer(monkeypatch):
    """A real peer that trickles its status line and headers runs out of time."""
    from vouch.profiles.transport import _pinned
    from vouch.profiles.transport._pinned import request_pinned_capped

    monkeypatch.setattr(_pinned, "MAX_ANSWER_SECONDS", 0.5)
    head = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n" + b"X-Pad: " + b"a" * 400 + b"\r\n\r\n{}"

    async def trickle(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            for i in range(len(head)):
                writer.write(head[i : i + 1])
                await writer.drain()
                await asyncio.sleep(0.02)
        except (ConnectionError, asyncio.CancelledError):
            pass
        finally:
            writer.close()

    async def go():
        server = await asyncio.start_server(trickle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        try:
            async with httpx.AsyncClient(timeout=1.0) as client:
                begun = time.monotonic()
                with pytest.raises(httpx.ReadTimeout):
                    await request_pinned_capped(
                        client, "GET", f"http://127.0.0.1:{port}/", max_bytes=64, validate=False
                    )
                return time.monotonic() - begun
        finally:
            server.close()

    assert asyncio.run(go()) < 5


def test_a_large_or_compressed_or_deep_answer_is_left_unread(public_dns):
    import gzip

    big = json.dumps({"a": "x" * (http_transport._MAX_ANSWER_BYTES + 1)}).encode()
    packed = gzip.compress(b'{"a":"' + b"x" * 5_000_000 + b'"}')
    for answer in (
        httpx.Response(200, content=big),
        httpx.Response(200, content=packed, headers={"content-encoding": "gzip"}),
        httpx.Response(200, content=b"[" * 200_000),
    ):
        assert _send(answer) == {"status": "accepted"}


@pytest.mark.parametrize("length", ["9" * 5000, "\xb2", "-1", "1e3", "", "1048577"])
def test_an_answer_with_an_odd_length_is_left_unread(public_dns, length):
    headers = {"content-length": length.encode("latin-1")}
    answer = httpx.Response(200, headers=headers, stream=httpx.ByteStream(b"{}"))
    assert _send(answer) == {"status": "accepted"}


def test_a_refused_delivery_is_unavailable(public_dns):
    with pytest.raises(TransportUnavailable, match="500"):
        _send(lambda _r: httpx.Response(500, stream=_Endless()))


@pytest.mark.parametrize("status", [300, 301, 302, 303, 304, 307, 308])
def test_a_redirect_is_no_delivery(public_dns, status):
    elsewhere = {"location": "https://elsewhere.example/inbox"}
    seen = []
    with pytest.raises(TransportUnavailable, match=str(status)):
        _send(httpx.Response(status, headers=elsewhere), seen)
    assert len(seen) == 1


@pytest.mark.parametrize("error", [httpx.ReadError("cut"), httpx.RemoteProtocolError("bad")])
def test_a_broken_read_is_unavailable(public_dns, error):
    def fail(_request):
        raise error

    with pytest.raises(TransportUnavailable):
        _send(fail)


def test_an_unsafe_address_is_an_ssrf_error_and_the_manager_goes_on(monkeypatch):
    monkeypatch.setattr(ssrf, "_resolved_ips", lambda host, port: ["127.0.0.1"])
    seen = []
    with pytest.raises(ssrf.SSRFError):
        _send(httpx.Response(200), seen)
    assert seen == []

    async def found(did, **_):
        return object()

    monkeypatch.setattr(http_transport, "resolve_did_web", found)
    with pytest.raises(ssrf.SSRFError):
        asyncio.run(HttpTransport().resolve("did:web:x.example"))
    assert not hasattr(http_transport, "UnsafeAddressError")

    unsafe = HttpTransport(client=_client(httpx.Response(200), seen))
    result = asyncio.run(TransportManager([unsafe, _Working()]).dispatch(_envelope()))
    assert result.ok and result.transport == "working" and seen == []


# --------------------------------------------------------------------
# Rendezvous: capped answers and the strict signature rules
# --------------------------------------------------------------------


def _key():
    pair = generate_identity()
    seed = base64url_decode(json.loads(pair.private_key_jwk)["d"])
    did = did_key_from_public_jwk(pair.public_key_jwk)
    return Ed25519PrivateKey.from_private_bytes(seed), did


def _record():
    key, did = _key()
    return build_route_record(did=did, endpoint="https://a.example/in", private_key=key)


def test_announce_does_not_hold_an_endless_answer():
    body = _Endless()
    resolver = HttpRendezvousResolver(
        "https://rv.example",
        client=_client(lambda _r: httpx.Response(200, stream=body)),
        validate_target=False,
    )
    asyncio.run(resolver.announce(_record()))
    assert body.read <= http_rendezvous.MAX_RESPONSE_BYTES + 2 * 65536


def test_announce_still_raises_on_a_refusal():
    resolver = HttpRendezvousResolver(
        "https://rv.example", client=_client(httpx.Response(429)), validate_target=False
    )
    with pytest.raises(httpx.HTTPStatusError):
        asyncio.run(resolver.announce(_record()))


def _exchange(answer):
    async def found(*_a, **_k):
        return "https://inbox.example/in"

    client = _client(answer)
    resolver = HttpRendezvousResolver("https://rv.example", client=client, validate_target=False)
    resolver.resolve = found
    channel = HttpRendezvousChannel(resolver, client=client, validate_endpoint=False)
    return asyncio.run(channel.exchange("udna://did:key:zA/vouch.message", b"{}"))


def test_the_channel_reads_a_normal_answer_and_refuses_an_endless_one():
    assert _exchange(httpx.Response(200, content=b'{"ok":true}')) == b'{"ok":true}'
    assert _exchange(httpx.Response(200)) == b""
    body = _Endless()
    assert _exchange(lambda _r: httpx.Response(200, stream=body)) == b""
    assert body.read <= http_transport._MAX_ANSWER_BYTES + 2 * 65536
    with pytest.raises(httpx.HTTPStatusError):
        _exchange(httpx.Response(500))


def test_a_route_record_is_checked_with_the_strict_rules():
    record = _record()
    assert record.verify()
    good = _b58decode(record.signature[1:])
    order = ed25519_check.L
    raised_s = int.from_bytes(good[32:], "little") + order
    small = (b"\x01" + bytes(31)) + good[32:]
    for signature in (
        good[:32] + raised_s.to_bytes(32, "little"),
        small,
        good[:-1],
        good + b"\0",
        bytes(64),
        b"",
    ):
        changed = dataclasses.replace(record, signature="z" + _b58encode(signature))
        assert not changed.verify()
    assert not dataclasses.replace(record, signature="z0OIl").verify()
    assert not dataclasses.replace(record, endpoint="https://b.example/in").verify()


def test_a_signature_under_a_small_order_part_is_refused():
    """The key's holder can make a signature that OpenSSL takes and the core
    does not: R moved by a point of small order, S made to match."""
    import hashlib

    key, did = _key()
    record = build_route_record(did=did, endpoint="https://a.example/in", private_key=key)
    message = jcs.canonicalize(record._unsigned())
    seed = key.private_bytes_raw()
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar = (scalar & ((1 << 254) - 8)) | (1 << 254)
    public = key.public_key().public_bytes_raw()
    small_r = b"\x01" + bytes(31)  # the point of order one
    k = int.from_bytes(hashlib.sha512(small_r + public + message).digest(), "little")
    s = k * scalar % ed25519_check.L
    signature = small_r + s.to_bytes(32, "little")
    key.public_key().verify(signature, message)  # OpenSSL takes it
    assert not dataclasses.replace(record, signature="z" + _b58encode(signature)).verify()
