"""DID revocation registry: every store or fetch failure refuses, never reads as active."""

import asyncio
import json
import threading
import time

import pytest

from vouch.status import registry as rv
from vouch.status.registry import (
    HTTPRevocationStore,
    MemoryRevocationStore,
    RedisRevocationStore,
    RevocationRecord,
    RevocationRegistry,
    RevocationUnavailable,
)

REVOKED = "did:web:issuer.example:agents:bad"


def run(coro):
    return asyncio.run(coro)


class FakeRedis:
    def __init__(self):
        self.kv, self.sets, self.down = {}, {}, False

    def _chk(self):
        if self.down:
            raise ConnectionError("redis unreachable")

    async def set(self, k, v):
        self._chk()
        self.kv[k] = v.encode() if isinstance(v, str) else v

    async def get(self, k):
        self._chk()
        return self.kv.get(k)

    async def exists(self, k):
        self._chk()
        return int(k in self.kv)

    async def sadd(self, k, v):
        self._chk()
        self.sets.setdefault(k, set()).add(v)

    async def smembers(self, k):
        self._chk()
        return set(self.sets.get(k, set()))

    async def delete(self, *ks):
        self._chk()
        return sum(1 for k in ks if self.kv.pop(k, None) is not None)

    async def srem(self, k, v):
        self._chk()
        self.sets.get(k, set()).discard(v)


def _record(did=REVOKED, **kw):
    return RevocationRecord(did=did, revoked_at=int(time.time()), reason="leak", **kw)


# ---------------------------------------------------------------------------
# Redis
# ---------------------------------------------------------------------------


def test_redis_outage_refuses():
    r = FakeRedis()
    store = RedisRevocationStore(r)
    run(store.add_revocation(_record()))
    assert run(store.is_revoked(REVOKED)) is True
    r.down = True
    for call in (
        store.is_revoked(REVOKED),
        store.get_revocation(REVOKED),
        store.list_revocations(),
        store.remove_revocation(REVOKED),
    ):
        with pytest.raises(RevocationUnavailable):
            run(call)
    registry = RevocationRegistry(local_store=store, check_remote=False)
    with pytest.raises(RevocationUnavailable):
        run(registry.is_revoked(REVOKED))


def test_redis_malformed_record_refuses():
    r = FakeRedis()
    store = RedisRevocationStore(r)
    r.kv[store._key(REVOKED)] = b"{not json"
    with pytest.raises(RevocationUnavailable):
        run(store.is_revoked(REVOKED))
    r.kv[store._key(REVOKED)] = json.dumps({"did": REVOKED, "revoked_at": "yesterday"}).encode()
    with pytest.raises(RevocationUnavailable):
        run(store.is_revoked(REVOKED))


def test_redis_honours_effective_from():
    store = RedisRevocationStore(FakeRedis())
    run(store.add_revocation(_record(effective_from=int(time.time()) + 3600)))
    assert run(store.is_revoked(REVOKED)) is False


# ---------------------------------------------------------------------------
# HTTP registry
# ---------------------------------------------------------------------------


class Host:
    def __init__(self, answers):
        self.answers = answers  # list of bytes / None / Exception, popped in order
        self.seen = []
        self.lock = threading.Lock()

    def __call__(self, url, timeout, max_bytes):
        with self.lock:
            self.seen.append(url)
            answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(answer, BaseException):
            raise answer
        return answer


def _body(records):
    return json.dumps({"revocations": records}).encode()


GOOD = _body([{"did": REVOKED, "revoked_at": 1, "reason": "leak"}])


def test_http_failure_refuses_and_is_not_cached():
    host = Host([RuntimeError("HTTP 500 from host"), GOOD])
    store = HTTPRevocationStore(cache_ttl=300, transport=host)
    with pytest.raises(RevocationUnavailable):
        run(store.is_revoked(REVOKED))
    assert run(store.is_revoked(REVOKED)) is True  # the host recovered; nothing was cached
    assert len(host.seen) == 2


def test_http_404_means_no_revocations_published():
    store = HTTPRevocationStore(transport=Host([None]))
    assert run(store.is_revoked(REVOKED)) is False


@pytest.mark.parametrize(
    "body",
    [
        b"{not json",
        b"[]",
        json.dumps({"revocations": "none"}).encode(),
        json.dumps({}).encode(),
        _body([{"did": REVOKED, "revoked_at": "1", "reason": "x"}]),
        _body([{"revoked_at": 1, "reason": "x"}]),
        b"[" * 5000,
    ],
)
def test_http_malformed_list_refuses(body):
    store = HTTPRevocationStore(transport=Host([body]))
    with pytest.raises(RevocationUnavailable):
        run(store.is_revoked(REVOKED))


def test_extra_fields_do_not_hide_the_list():
    body = _body(
        [
            {
                "did": "did:web:issuer.example:agents:other",
                "revoked_at": 1,
                "reason": "x",
                "note": 1,
            },
            {"did": REVOKED, "revoked_at": 1, "reason": "leak"},
        ]
    )
    assert run(HTTPRevocationStore(transport=Host([body])).is_revoked(REVOKED)) is True


def test_did_web_port_reaches_the_right_host():
    host = Host([_body([{"did": "did:web:issuer.example%3A8443", "revoked_at": 1, "reason": "x"}])])
    store = HTTPRevocationStore(transport=host)
    assert run(store.is_revoked("did:web:issuer.example%3A8443")) is True
    assert host.seen == ["https://issuer.example:8443/.well-known/did-revocations.json"]


def test_effective_from_matches_the_memory_store():
    future = int(time.time()) + 86400
    body = _body([{"did": REVOKED, "revoked_at": 1, "reason": "x", "effective_from": future}])
    http_answer = run(HTTPRevocationStore(transport=Host([body])).is_revoked(REVOKED))
    mem = MemoryRevocationStore()
    run(mem.add_revocation(_record(effective_from=future)))
    assert http_answer is run(mem.is_revoked(REVOKED)) is False


@pytest.mark.parametrize(
    "did",
    ["did:web:169.254.169.254", "did:web:10.0.0.1", "did:web:127.0.0.1%3A80", "did:web:a..b"],
)
def test_odd_did_web_hosts_are_refused_without_a_fetch(did):
    host = Host([None])
    with pytest.raises(RevocationUnavailable):
        run(HTTPRevocationStore(transport=host).is_revoked(did))
    assert host.seen == []


def test_default_transport_goes_through_ssrf(monkeypatch):
    from vouch.net import ssrf

    calls = []

    def fake_fetch_bytes(url, **kw):
        calls.append((url, kw))
        raise ssrf.FetchError(f"HTTP 404 from {url}")

    monkeypatch.setattr(ssrf, "fetch_bytes", fake_fetch_bytes)
    assert run(HTTPRevocationStore().is_revoked("did:web:example.com")) is False
    assert calls and calls[0][1]["max_redirects"] == 0

    def unsafe(url, **kw):
        raise ssrf.SSRFError("not public")

    monkeypatch.setattr(ssrf, "fetch_bytes", unsafe)
    with pytest.raises(RevocationUnavailable):
        run(HTTPRevocationStore().is_revoked("did:web:example.com"))


def test_slow_domain_does_not_hold_up_another():
    gate = threading.Event()

    def transport(url, timeout, max_bytes):
        if "slow.example" in url:
            gate.wait(5)
        return None

    store = HTTPRevocationStore(transport=transport)

    async def scenario():
        slow = asyncio.ensure_future(store.is_revoked("did:web:slow.example"))
        await asyncio.sleep(0.05)
        started = time.monotonic()
        await store.is_revoked("did:web:fast.example")
        waited = time.monotonic() - started
        gate.set()
        await slow
        return waited

    assert run(scenario()) < 1.0


def test_non_did_web_has_no_registry():
    host = Host([GOOD])
    assert run(HTTPRevocationStore(transport=host).is_revoked("did:key:z6Mkabc")) is False
    assert host.seen == []


# ---------------------------------------------------------------------------
# Export
# ---------------------------------------------------------------------------


def test_export_works_inside_a_running_loop():
    registry = RevocationRegistry(check_remote=False)

    async def inside():
        await registry.revoke(did=REVOKED, reason="leak")
        return registry.export_for_wellknown()

    out = run(inside())
    assert [r["did"] for r in out["revocations"]] == [REVOKED]
    assert run(registry.export_for_wellknown_async())["revocations"][0]["did"] == REVOKED


def test_export_without_a_loop_for_another_store():
    store = RedisRevocationStore(FakeRedis())
    run(store.add_revocation(_record()))
    registry = RevocationRegistry(local_store=store, check_remote=False)
    assert registry.export_for_wellknown()["revocations"][0]["did"] == REVOKED

    async def inside():
        return registry.export_for_wellknown()

    assert run(inside())["revocations"][0]["did"] == REVOKED


def test_record_from_dict_ignores_unknown_fields_and_checks_types():
    rec = RevocationRecord.from_dict({"did": REVOKED, "revoked_at": 1, "reason": "x", "new": 1})
    assert rec.did == REVOKED
    for bad in (
        {"did": REVOKED, "revoked_at": True, "reason": "x"},
        {"did": REVOKED, "revoked_at": 1, "reason": 5},
        {"did": REVOKED, "revoked_at": 1, "reason": "x", "effective_from": "soon"},
        [],
    ):
        with pytest.raises(ValueError):
            RevocationRecord.from_dict(bad)


def test_module_exports_unavailable():
    assert issubclass(rv.RevocationUnavailable, Exception)


def test_one_fetch_per_domain_at_a_time():
    started = threading.Event()
    release = threading.Event()
    calls = []

    def transport(url, timeout, max_bytes):
        calls.append(url)
        started.set()
        release.wait(5)
        return GOOD

    store = HTTPRevocationStore(transport=transport)

    async def scenario():
        first = asyncio.ensure_future(store.is_revoked(REVOKED))
        await asyncio.sleep(0.05)
        others = [asyncio.ensure_future(store.is_revoked(REVOKED)) for _ in range(9)]
        await asyncio.sleep(0.05)
        release.set()
        return await asyncio.gather(first, *others)

    assert run(scenario()) == [True] * 10
    assert len(calls) == 1


def test_waiters_share_a_failure_and_nothing_is_cached():
    release = threading.Event()
    calls = []

    def transport(url, timeout, max_bytes):
        calls.append(url)
        release.wait(5)
        raise RuntimeError("down")

    store = HTTPRevocationStore(transport=transport)

    async def scenario():
        first = asyncio.ensure_future(store.is_revoked(REVOKED))
        await asyncio.sleep(0.05)
        second = asyncio.ensure_future(store.is_revoked(REVOKED))
        await asyncio.sleep(0.05)
        release.set()
        return await asyncio.gather(first, second, return_exceptions=True)

    results = run(scenario())
    assert all(isinstance(r, RevocationUnavailable) for r in results)
    assert len(calls) == 1
    assert store._inflight == {} and store._cache == {}


def test_waiters_from_another_thread_and_loop():
    release = threading.Event()
    calls = []

    def transport(url, timeout, max_bytes):
        calls.append(url)
        release.wait(5)
        return GOOD

    store = HTTPRevocationStore(transport=transport)
    out = {}

    def other_thread():
        out["v"] = asyncio.run(store.is_revoked(REVOKED))

    async def scenario():
        first = asyncio.ensure_future(store.is_revoked(REVOKED))
        await asyncio.sleep(0.05)
        t = threading.Thread(target=other_thread)
        t.start()
        await asyncio.sleep(0.05)
        release.set()
        value = await first
        t.join(5)
        return value

    assert run(scenario()) is True and out["v"] is True
    assert len(calls) == 1
