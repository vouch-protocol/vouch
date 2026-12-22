"""Adversarial tests for the transports, rendezvous, envelope, UDNA and the small integrations."""

import asyncio
import json
import os
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vouch import generate_identity
from vouch.crypto import jcs
from vouch.net import ssrf
from vouch.crypto.multikey import _b58encode
from vouch.profiles.transport.base import PayloadIntegrityError, PeerAddress
from vouch.did.key import did_key_from_ed25519_public
from vouch.profiles.transport.envelope import VouchEnvelope, build_envelope
from vouch.profiles.transport.http_rendezvous import (
    RECORDS_PATH,
    HttpRendezvousChannel,
    HttpRendezvousResolver,
    RendezvousService,
    build_rendezvous_app,
)
from vouch.profiles.transport.http_transport import HttpTransport
from vouch.profiles.transport.manager import TransportManager
from vouch.profiles.transport.rendezvous import (
    RendezvousRegistry,
    RouteRecord,
    build_route_record,
    route_fingerprint,
)
from vouch.profiles.transport.udna import UdnaTransport


def _run(coro):
    return asyncio.run(coro)


def _agent():
    key = Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return key, did_key_from_ed25519_public(raw)


# --- M3: no second DNS lookup between check and connect ---------------------


class _Rebinding:
    """A DNS that answers with a public address once, then a private one."""

    def __init__(self):
        self.calls = 0

    def __call__(self, host, port):
        self.calls += 1
        return ["93.184.215.14"] if self.calls == 1 else ["127.0.0.1"]


def _capture_client():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"ok": True})

    return httpx.AsyncClient(transport=httpx.MockTransport(handler)), seen


def test_http_transport_connects_only_to_the_checked_address(monkeypatch):
    dns = _Rebinding()
    monkeypatch.setattr(ssrf, "_resolved_ips", dns)
    client, seen = _capture_client()
    transport = HttpTransport(client=client)
    env = build_envelope(from_did="did:key:zA", to_did="did:web:rebind.example", payload={"x": 1})
    peer = PeerAddress(
        did=env.to_did, transport="http", locator="https://rebind.example:8443/inbox"
    )
    _run(transport.send(env, peer))
    assert dns.calls == 1
    assert len(seen) == 1
    assert seen[0].url.host == "93.184.215.14"
    assert seen[0].headers["host"] == "rebind.example:8443"
    assert seen[0].extensions["sni_hostname"] == "rebind.example"


def test_http_transport_refuses_a_private_answer(monkeypatch):
    monkeypatch.setattr(ssrf, "_resolved_ips", lambda host, port: ["127.0.0.1"])
    client, seen = _capture_client()
    env = build_envelope(from_did="did:key:zA", to_did="did:web:x.example", payload={})
    peer = PeerAddress(did=env.to_did, transport="http", locator="https://x.example/inbox")
    with pytest.raises(ssrf.SSRFError):
        _run(HttpTransport(client=client).send(env, peer))
    assert seen == []


def test_rendezvous_channel_and_resolver_pin_the_address(monkeypatch):
    dns = _Rebinding()
    monkeypatch.setattr(ssrf, "_resolved_ips", dns)
    client, seen = _capture_client()
    resolver = HttpRendezvousResolver("https://rv.example", client=client)
    channel = HttpRendezvousChannel(resolver, client=client)

    async def go():
        monkeypatch.setattr(resolver, "resolve", _async_value("https://inbox.example/in"))
        await channel.exchange("udna://did:key:zA/vouch.message", b"{}")

    _run(go())
    assert seen[0].url.host == "93.184.215.14"
    assert seen[0].extensions["sni_hostname"] == "inbox.example"


def _async_value(value):
    async def f(*a, **k):
        return value

    return f


# --- M4 / L3: rendezvous rollback, TTL cap, 422 and 400 ---------------------


def test_older_record_cannot_be_posted_back():
    key, did = _agent()
    svc = RendezvousService()
    old = build_route_record(did=did, endpoint="https://old.example/in", private_key=key)
    assert svc.put(old.to_wire())[0] == 204
    new = build_route_record(did=did, endpoint="https://new.example/in", private_key=key)
    assert svc.put(new.to_wire())[0] == 204
    assert svc.put(old.to_wire())[0] == 400
    assert svc.put(new.to_wire())[0] == 400  # the same record again is not newer
    assert svc.get(route_fingerprint(did))[1]["endpoint"] == "https://new.example/in"


def test_registry_refuses_a_record_without_a_sequence_number():
    key, did = _agent()
    rec = RouteRecord(
        did=did,
        endpoint="https://x.example/in",
        expires=(datetime.now(timezone.utc) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        nonce="00",
    )
    rec.signature = "z" + _b58encode(key.sign(jcs.canonicalize(rec._unsigned())))
    with pytest.raises(ValueError):
        RendezvousRegistry().announce(rec)


def test_far_future_expiry_is_refused():
    key, did = _agent()
    far = RouteRecord(
        did=did, endpoint="https://x.example/in", expires="9999-12-31T23:59:59Z", nonce="00", seq=5
    )
    far.signature = "z" + _b58encode(key.sign(jcs.canonicalize(far._unsigned())))
    assert far.verify() is False
    assert RendezvousService().put(far.to_wire())[0] == 400
    with pytest.raises(ValueError):
        build_route_record(did=did, endpoint="https://x", private_key=key, ttl_seconds=10**9)


def test_app_post_works_and_bad_bodies_are_400():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    key, did = _agent()
    c = TestClient(build_rendezvous_app(), raise_server_exceptions=False)
    rec = build_route_record(did=did, endpoint="https://a.example/in", private_key=key)
    assert c.post(RECORDS_PATH, json=rec.to_wire()).status_code == 204
    assert c.post(RECORDS_PATH, json={"did": 1, "endpoint": "x", "signature": 5}).status_code == 400
    assert c.post(RECORDS_PATH, json=[]).status_code == 400
    assert c.post(RECORDS_PATH, content=b"not json").status_code == 400
    assert RendezvousService().put({"did": 1, "endpoint": "x", "signature": 5})[0] == 400


# --- L8: UDNA verified only after a handshake -------------------------------


class _Node:
    def __init__(self, proves):
        self.proves = proves

    async def resolve(self, address):
        return {"address": address}

    async def send_secure(self, address, data):
        return b""

    def handshake_verified(self, address):
        return self.proves

    async def close(self):
        pass


def test_udna_peer_is_unverified_until_the_handshake_proves_the_did():
    for proves in (False, True):
        transport = UdnaTransport(node=_Node(proves))
        peer = _run(transport.resolve("did:key:z6MkABC"))
        assert peer.verified is False
        env = build_envelope(from_did="did:key:zA", to_did="did:key:z6MkABC", payload={})
        _run(transport.send(env, peer))
        assert peer.verified is proves


# --- D1: the digest compares with what was sealed ---------------------------


def test_manager_catches_cargo_changed_after_sealing():
    env = build_envelope(from_did="did:key:zA", to_did="did:key:zB", payload={"amount": 1})
    env.payload["amount"] = 10000
    assert env.verify_integrity() is False
    with pytest.raises(PayloadIntegrityError):
        _run(TransportManager([UdnaTransport(node=None)]).dispatch(env))


def test_unsealed_envelope_is_not_reported_intact():
    env = VouchEnvelope(to_did="a", from_did="b", payload={})
    assert env.verify_integrity() is False


def test_the_digest_is_documented_as_corruption_only():
    import vouch.profiles.transport.envelope as envelope

    assert "accidental corruption only" in envelope.__doc__


# --- D2 ---------------------------------------------------------------------


def test_dead_inbox_discovery_claim_is_gone():
    import vouch.profiles.transport.http_transport as ht

    assert not hasattr(ht, "VOUCH_INBOX_SERVICE")
    assert "is not read" in ht.__doc__


# --- L5: n8n ----------------------------------------------------------------


def test_n8n_signs_a_valid_credential_and_raises_on_error(monkeypatch):
    from vouch import Verifier
    from vouch.integrations.n8n import N8NHelper

    kp = generate_identity()
    monkeypatch.setenv("VOUCH_KEY", kp.private_key_jwk)
    monkeypatch.setenv("VOUCH_DID", kp.did)
    token = N8NHelper.sign_workflow_item({"order": 1})
    credential = json.loads(token)
    ok, passport = Verifier.verify(credential, public_key=kp.public_key_jwk)
    assert ok and passport.intent["action"] == "n8n_workflow"

    bad = json.loads(kp.private_key_jwk)
    bad["d"] = "AAAA"
    monkeypatch.setenv("VOUCH_KEY", json.dumps(bad))
    with pytest.raises(ValueError):
        N8NHelper.sign_workflow_item({"order": 1})
    monkeypatch.delenv("VOUCH_KEY")
    with pytest.raises(RuntimeError):
        N8NHelper.sign_workflow_item({"order": 1})


# --- L6: Streamlit ----------------------------------------------------------


def test_streamlit_seal_escapes_name_and_did(monkeypatch):
    import vouch.integrations.streamlit.seal as seal

    shown = []

    class FakeSt:
        def success(self, text):
            shown.append(text)

        def error(self, text):
            shown.append(text)

        def caption(self, text):
            shown.append(text)

    monkeypatch.setattr(seal, "st", FakeSt())
    monkeypatch.setattr(seal, "STREAMLIT_AVAILABLE", True)
    seal.vouch_seal_component(
        is_verified=True,
        agent_name="[Pay here](http://evil.example) **bold** <img src=x>",
        agent_did="did:web:evil.example](javascript:alert(1))",
        show_details=True,
    )
    joined = "\n".join(shown)
    assert "[Pay here](" not in joined
    assert "\\<img" in joined
    assert "](javascript" not in joined
    assert "displays what the caller passes" in seal.vouch_seal_component.__doc__


# --- Round 2: the resolver checks facet and order; the service is bounded ----


class _Rendezvous:
    """A rendezvous that serves whatever record the test hands it."""

    def __init__(self):
        self.serving = {}  # facet -> wire record

    def __call__(self, request):
        facet = request.url.params.get("facet")
        if facet not in self.serving:
            return httpx.Response(404, json={"error": "none"})
        return httpx.Response(200, json=self.serving[facet])

    def resolver(self, **kwargs):
        client = httpx.AsyncClient(transport=httpx.MockTransport(self), base_url="http://rv")
        return HttpRendezvousResolver("http://rv", client=client, validate_target=False, **kwargs)


def test_resolver_refuses_a_record_announced_for_another_facet():
    key, did = _agent()
    rv = _Rendezvous()
    admin = build_route_record(
        did=did, endpoint="https://admin.example/in", private_key=key, facet="admin"
    )
    rv.serving["vouch.message"] = admin.to_wire()
    rv.serving["x"] = admin.to_wire()
    resolver = rv.resolver()
    assert _run(resolver.resolve(did)) is None
    assert _run(resolver.resolve_record(did, "x")) is None
    assert _run(resolver.resolve(did, "admin")) is None  # not served on that facet
    rv.serving["admin"] = admin.to_wire()
    assert _run(resolver.resolve(did, "admin")) == "https://admin.example/in"


def test_resolver_refuses_an_older_record_once_it_has_seen_a_newer_one():
    key, did = _agent()
    rv = _Rendezvous()
    old = build_route_record(did=did, endpoint="https://old.example/in", private_key=key)
    new = build_route_record(did=did, endpoint="https://new.example/in", private_key=key)
    assert old.seq < new.seq
    resolver = rv.resolver()
    rv.serving["vouch.message"] = old.to_wire()
    assert _run(resolver.resolve(did)) == "https://old.example/in"
    rv.serving["vouch.message"] = new.to_wire()
    assert _run(resolver.resolve(did)) == "https://new.example/in"
    assert _run(resolver.resolve(did)) == "https://new.example/in"  # the same record again
    rv.serving["vouch.message"] = old.to_wire()
    assert _run(resolver.resolve(did)) is None
    # another facet keeps its own order
    other = build_route_record(
        did=did, endpoint="https://t.example/in", private_key=key, facet="telemetry"
    )
    rv.serving["telemetry"] = other.to_wire()
    assert _run(resolver.resolve(did, "telemetry")) == "https://t.example/in"


def test_resolver_refuses_a_record_without_a_sequence_number():
    key, did = _agent()
    rec = RouteRecord(
        did=did,
        endpoint="https://x.example/in",
        expires=(datetime.now(timezone.utc) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        nonce="00",
    )
    rec.signature = "z" + _b58encode(key.sign(jcs.canonicalize(rec._unsigned())))
    assert rec.verify() is True
    rv = _Rendezvous()
    rv.serving["vouch.message"] = rec.to_wire()
    assert _run(rv.resolver().resolve(did)) is None


def test_resolver_memory_of_sequence_numbers_is_bounded():
    rv = _Rendezvous()
    resolver = rv.resolver(max_remembered=2)
    for _ in range(5):
        key, did = _agent()
        rv.serving["vouch.message"] = build_route_record(
            did=did, endpoint="https://a.example/in", private_key=key
        ).to_wire()
        assert _run(resolver.resolve(did)) == "https://a.example/in"
    assert len(resolver._highest_seq) == 2
    with pytest.raises(ValueError):
        HttpRendezvousResolver("http://rv", max_remembered=0)


def test_app_refuses_an_oversized_body_before_reading_it():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from vouch.profiles.transport.http_rendezvous import MAX_RECORD_BYTES

    c = TestClient(build_rendezvous_app(), raise_server_exceptions=False)
    big = b'{"did": "' + b"a" * MAX_RECORD_BYTES + b'"}'
    headers = {"Content-Type": "application/json"}
    assert c.post(RECORDS_PATH, content=big, headers=headers).status_code == 413

    def chunks():
        for _ in range(64):
            yield b" " * 1024

    assert c.post(RECORDS_PATH, content=chunks(), headers=headers).status_code == 413
    small = TestClient(build_rendezvous_app(max_body_bytes=64), raise_server_exceptions=False)
    key, did = _agent()
    rec = build_route_record(did=did, endpoint="https://a.example/in", private_key=key)
    assert small.post(RECORDS_PATH, json=rec.to_wire()).status_code == 413


def test_app_answers_deeply_nested_json_with_400(monkeypatch):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    import vouch.profiles.transport.http_rendezvous as module

    c = TestClient(build_rendezvous_app(), raise_server_exceptions=False)
    nested = b"[" * 6000 + b"]" * 6000  # too deep for the parser on older Pythons
    headers = {"Content-Type": "application/json"}
    assert c.post(RECORDS_PATH, content=nested, headers=headers).status_code == 400

    class TooDeep:
        @staticmethod
        def loads(raw):
            raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(module, "json", TooDeep)
    assert c.post(RECORDS_PATH, content=b"[[[]]]", headers=headers).status_code == 400


def test_a_full_registry_refuses_new_dids_but_takes_updates():
    from vouch.profiles.transport.rendezvous import RendezvousFullError

    registry = RendezvousRegistry(max_records=2)
    agents = [_agent() for _ in range(3)]
    for key, did in agents[:2]:
        registry.announce(
            build_route_record(did=did, endpoint="https://a.example/in", private_key=key)
        )
    key, did = agents[2]
    third = build_route_record(did=did, endpoint="https://c.example/in", private_key=key)
    with pytest.raises(RendezvousFullError):
        registry.announce(third)
    assert RendezvousService(registry).put(third.to_wire())[0] == 503
    key, did = agents[0]
    registry.announce(
        build_route_record(did=did, endpoint="https://moved.example/in", private_key=key)
    )
    assert registry.resolve(did) == "https://moved.example/in"
    assert len(registry) == 2
    with pytest.raises(ValueError):
        RendezvousRegistry(max_records=0)


def test_expired_records_are_dropped_without_letting_an_older_one_back():
    import time

    registry = RendezvousRegistry(max_records=2)
    key_a, did_a = _agent()
    key_b, did_b = _agent()
    key_c, did_c = _agent()
    long_lived = build_route_record(
        did=did_a, endpoint="https://old.example/in", private_key=key_a, ttl_seconds=3600
    )
    short = build_route_record(
        did=did_a, endpoint="https://new.example/in", private_key=key_a, ttl_seconds=2
    )
    registry.announce(long_lived)
    registry.announce(short)
    registry.announce(
        build_route_record(did=did_b, endpoint="https://b.example/in", private_key=key_b)
    )
    third = build_route_record(did=did_c, endpoint="https://c.example/in", private_key=key_c)
    from vouch.profiles.transport.rendezvous import RendezvousFullError

    with pytest.raises(RendezvousFullError):
        registry.announce(third)  # full while the short record lives
    time.sleep(3.1)  # a record for 2 seconds lasts until the second after that
    assert registry.resolve(did_a) is None
    assert len(registry) == 1  # the expired record was dropped on read
    registry.announce(third)
    assert registry.resolve(did_c) == "https://c.example/in"
    # the older, still valid record cannot come back after the newer one expired
    with pytest.raises(ValueError, match="not newer"):
        registry.announce(long_lived)
    assert registry.purge_expired() == 0
