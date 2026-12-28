"""Wave 3 round 4: rendezvous floor store and capped client reads."""

import asyncio
import gzip
import json
import time

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vouch.profiles.transport._pinned import request_pinned_capped
from vouch.did.key import did_key_from_ed25519_public
from vouch.profiles.transport.http_rendezvous import (
    RECORDS_PATH,
    HttpRendezvousResolver,
    RendezvousService,
    _source_of,
    build_rendezvous_app,
)
from vouch.profiles.transport.rendezvous import (
    MAX_TTL_SECONDS,
    RendezvousFullError,
    RendezvousRateLimitError,
    RendezvousRegistry,
    build_route_record,
    route_fingerprint,
)


def _agent():
    key = Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return key, did_key_from_ed25519_public(raw)


def _record(ttl=3600, agent=None, endpoint="https://a.example/in"):
    key, did = agent or _agent()
    return build_route_record(did=did, endpoint=endpoint, private_key=key, ttl_seconds=ttl)


# --- L3: the floor store ------------------------------------------------------


def test_a_did_that_holds_a_floor_can_replace_it_when_the_floor_store_is_full():
    registry = RendezvousRegistry(max_records=10, max_floors=2)
    victim = _agent()
    registry.announce(_record(ttl=1, agent=victim))
    registry.announce(_record(ttl=1))
    registry.announce(_record(ttl=1))
    time.sleep(2.1)  # a record for 1 second lasts until the second after that
    registry.purge_expired()
    key = (route_fingerprint(victim[1]), "vouch.message")
    assert key in registry._floors and len(registry._floors) == 2
    newer = _record(ttl=3600, agent=victim, endpoint="https://newest.example/in")
    registry.announce(newer)  # used to be refused: "rendezvous is full"
    assert registry.resolve(victim[1]) == "https://newest.example/in"
    assert key not in registry._floors and len(registry._floors) == 1


def test_a_floor_lives_from_when_the_record_was_stored_not_from_its_expiry():
    registry = RendezvousRegistry()
    rec = _record(ttl=MAX_TTL_SECONDS)
    before = time.time()
    registry.announce(rec)
    key = (route_fingerprint(rec.did), rec.facet)
    with registry._lock:
        assert registry._drop_locked(key, rec, time.time())
    until = registry._floors[key][1]
    # expiry + MAX_TTL would be about two days out; stored + MAX_TTL is one
    assert until <= time.time() + MAX_TTL_SECONDS + 61
    assert until >= before + MAX_TTL_SECONDS + 59


def test_one_source_cannot_flood_the_registry_with_new_dids():
    registry = RendezvousRegistry(max_new_per_source=2, source_window_seconds=0.3)
    mine = _agent()
    registry.announce(_record(agent=mine), source="203.0.113.7")
    registry.announce(_record(), source="203.0.113.7")
    with pytest.raises(RendezvousRateLimitError):
        registry.announce(_record(), source="203.0.113.7")
    # updates to a record already held are not counted
    registry.announce(
        _record(agent=mine, endpoint="https://moved.example/in"), source="203.0.113.7"
    )
    assert registry.resolve(mine[1]) == "https://moved.example/in"
    # another source, and in-process callers, are not affected
    registry.announce(_record(), source="198.51.100.1")
    registry.announce(_record())
    time.sleep(0.35)
    registry.announce(_record(), source="203.0.113.7")  # a new window
    for bad in ({"max_new_per_source": 0}, {"source_window_seconds": 0}):
        with pytest.raises(ValueError):
            RendezvousRegistry(**bad)


def test_the_app_answers_429_once_a_client_adds_too_many_new_dids():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    service = RendezvousService(RendezvousRegistry(max_new_per_source=2))
    c = TestClient(build_rendezvous_app(service), raise_server_exceptions=False)
    codes = [c.post(RECORDS_PATH, json=_record().to_wire()).status_code for _ in range(3)]
    assert codes == [204, 204, 429]


def test_ipv6_clients_are_counted_by_their_64():
    class _Req:
        def __init__(self, host):
            self.client = type("C", (), {"host": host})()

    assert _source_of(_Req("2001:db8:1:2::5")) == _source_of(_Req("2001:db8:1:2:ffff::9"))
    assert _source_of(_Req("2001:db8:1:3::5")) != _source_of(_Req("2001:db8:1:2::5"))
    assert _source_of(_Req("::ffff:192.0.2.4")) == "192.0.2.4"
    assert _source_of(_Req("192.0.2.4")) == "192.0.2.4"
    assert _source_of(type("R", (), {"client": None})()) is None


# --- L4: the capped read counts bytes on the wire -----------------------------


def _serving(record_wire, encoding):
    seen = []

    def handler(request):
        seen.append(request)
        body = json.dumps(record_wire).encode()
        headers = {"content-type": "application/json"}
        if encoding == "gzip":
            body = gzip.compress(body)
            headers["content-encoding"] = "gzip"
        return httpx.Response(200, content=body, headers=headers)

    return httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://rv"), seen


def test_capped_read_asks_for_identity_and_refuses_a_compressed_body():
    async def go():
        client, seen = _serving({"a": 1}, "gzip")
        response, body = await request_pinned_capped(
            client,
            "GET",
            "http://rv/x",
            max_bytes=1024,
            validate=False,
            headers={"accept-encoding": "gzip, zstd"},
        )
        assert body is None
        assert seen[0].headers["accept-encoding"] == "identity"
        await client.aclose()

        client, _ = _serving({"a": 1}, None)
        _, body = await request_pinned_capped(
            client, "GET", "http://rv/x", max_bytes=1024, validate=False
        )
        assert json.loads(body) == {"a": 1}
        await client.aclose()

    asyncio.run(go())


def test_capped_read_counts_wire_bytes_of_a_compression_bomb():
    bomb = gzip.compress(bytes(8 << 20))  # 8 MiB of zeros, a few KiB on the wire

    def handler(request):
        return httpx.Response(200, content=bomb, headers={"content-encoding": "gzip"})

    async def go():
        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        _, body = await request_pinned_capped(
            client, "GET", "http://rv/x", max_bytes=len(bomb) + 10, validate=False
        )
        assert body is None
        await client.aclose()

    asyncio.run(go())


def test_resolver_ignores_a_compressed_record():
    rec = _record()

    async def go():
        client, _ = _serving(rec.to_wire(), "gzip")
        resolver = HttpRendezvousResolver("http://rv", client=client, validate_target=False)
        assert await resolver.resolve(rec.did) is None
        client, _ = _serving(rec.to_wire(), None)
        resolver = HttpRendezvousResolver("http://rv", client=client, validate_target=False)
        assert await resolver.resolve(rec.did) == "https://a.example/in"

    asyncio.run(go())
