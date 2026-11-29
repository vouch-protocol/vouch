"""Replay store: atomic check_and_mark, fail closed, bounded, fixed-size keys."""

import asyncio
import threading
import time
import tracemalloc
from datetime import datetime, timedelta, timezone

import pytest

from vouch.nonce import (
    MemoryNonceTracker,
    NonceStoreError,
    NonceStoreFullError,
    NonceTrackerInterface,
    RedisNonceTracker,
    replay_expiry,
    replay_key,
)
from vouch.timefmt import ProtocolTimeError

FAR = time.time() + 3600


def test_check_and_mark_is_first_use_then_replay():
    t = MemoryNonceTracker()
    assert t.check_and_mark_sync("k", FAR) is True
    assert t.check_and_mark_sync("k", FAR) is False
    assert t.stats["replays_blocked"] == 1


def test_async_check_and_mark():
    t = MemoryNonceTracker()

    async def run():
        return await t.check_and_mark("k", FAR), await t.check_and_mark("k", FAR)

    assert asyncio.run(run()) == (True, False)


def test_concurrent_presentations_accept_exactly_one():
    t = MemoryNonceTracker()
    results = []
    barrier = threading.Barrier(16)

    def present():
        barrier.wait()
        results.append(t.check_and_mark_sync("same", FAR))

    threads = [threading.Thread(target=present) for _ in range(16)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    assert results.count(True) == 1 and results.count(False) == 15


def test_concurrent_async_presentations_accept_exactly_one():
    t = MemoryNonceTracker()

    async def present():
        await asyncio.sleep(0)
        return await t.check_and_mark("same", FAR)

    async def run():
        return await asyncio.gather(*(present() for _ in range(10)))

    assert sorted(asyncio.run(run())) == [False] * 9 + [True]


def test_live_entry_is_never_evicted_by_filler():
    t = MemoryNonceTracker(max_size=1000)
    assert t.check_and_mark_sync("victim", FAR)
    refused = 0
    for i in range(1500):
        try:
            t.check_and_mark_sync(f"junk-{i}", FAR)
        except NonceStoreFullError:
            refused += 1
    assert refused == 501
    assert t.check_and_mark_sync("victim", FAR) is False  # still a replay


def test_full_store_purges_expired_before_refusing():
    t = MemoryNonceTracker(max_size=2)
    now = 1_000_000.0
    t.check_and_mark_sync("a", now + 10, now=now)
    t.check_and_mark_sync("b", now + 100, now=now)
    # At now + 20, "a" has expired and makes room.
    assert t.check_and_mark_sync("c", now + 100, now=now + 20) is True
    with pytest.raises(NonceStoreFullError):
        t.check_and_mark_sync("d", now + 100, now=now + 20)
    assert t.check_and_mark_sync("b", now + 100, now=now + 20) is False


def test_expiry_follows_the_callers_clock():
    t = MemoryNonceTracker()
    now = 2_000_000.0
    assert t.check_and_mark_sync("k", now + 30, now=now)
    assert t.check_and_mark_sync("k", now + 30, now=now + 29.9) is False
    # At the keep-until time itself the window still accepts it: still a replay.
    assert t.check_and_mark_sync("k", now + 30, now=now + 30) is False
    assert t.check_and_mark_sync("k", now + 30, now=now + 30.5) is True


def test_already_expired_key_is_not_stored():
    t = MemoryNonceTracker()
    assert t.check_and_mark_sync("k", time.time() - 1) is True
    assert t.stats["active"] == 0


def test_keys_are_fixed_size_hashes():
    t = MemoryNonceTracker()
    tracemalloc.start()
    for i in range(200):
        t.check_and_mark_sync(f"{i:06d}" + "A" * 100_000, FAR)
    current, _ = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert current < 2_000_000  # 200 x 100 KB keys would be 20 MB
    assert all(len(k) == 64 for k in t._nonces)


@pytest.mark.parametrize("bad", ["", None, 7, b"k"])
def test_bad_keys_are_refused(bad):
    with pytest.raises(NonceStoreError):
        MemoryNonceTracker().check_and_mark_sync(bad, FAR)


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), "300", True, None])
def test_bad_expiry_is_refused(bad):
    with pytest.raises(NonceStoreError):
        MemoryNonceTracker().check_and_mark_sync("k", bad)


def test_replay_key_is_per_issuer_and_fixed_size():
    a = replay_key("did:web:a.example", "zSig")
    b = replay_key("did:web:b.example", "zSig")
    assert a != b and len(a) == 64 and len(b) == 64
    assert replay_key("did:web:a.example", "zSig") == a
    # Moving characters between the parts changes the key.
    assert replay_key("did:web:a.examplez", "Sig") != a
    with pytest.raises(NonceStoreError):
        replay_key("", "zSig")
    with pytest.raises(NonceStoreError):
        replay_key("did:web:a.example", None)  # type: ignore[arg-type]


def test_replay_key_matches_its_definition():
    import hashlib

    inner = hashlib.sha256(b"zSig").digest()
    expected = hashlib.sha256(b"did:web:a.example\x00" + inner).hexdigest()
    assert replay_key("did:web:a.example", "zSig") == expected


def test_replay_expiry_is_valid_until_plus_skew():
    until = datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert replay_expiry("2026-01-01T00:00:00Z", 30) == until.timestamp() + 30
    assert replay_expiry(until, 0) == until.timestamp()
    with pytest.raises(ProtocolTimeError):
        replay_expiry("2026-01-01T00:00:00", 30)
    with pytest.raises(ProtocolTimeError):
        replay_expiry(datetime(2026, 1, 1), 30)
    with pytest.raises(ProtocolTimeError):
        replay_expiry(until, 121)


def test_skew_tail_is_covered():
    """A credential accepted in its skew tail stays a replay until validUntil + skew."""
    t = MemoryNonceTracker()
    until = datetime.now(timezone.utc) - timedelta(seconds=10)
    expires = replay_expiry(until, 30)
    assert t.check_and_mark_sync("late", expires) is True
    assert t.check_and_mark_sync("late", expires) is False


class _CustomStore(NonceTrackerInterface):
    async def is_used(self, jti):
        return False

    async def mark_used(self, jti, expires_at):
        return None

    async def cleanup_expired(self):
        return 0


def test_store_without_atomic_api_fails_closed():
    store = _CustomStore()
    with pytest.raises(NonceStoreError):
        asyncio.run(store.check_and_mark("k", FAR))
    with pytest.raises(NonceStoreError):
        store.check_and_mark_sync("k", FAR)


# ---------------------------------------------------------------------------
# Redis
# ---------------------------------------------------------------------------


class _FakeRedis:
    """An in-process stand-in for Redis SET NX EX, with an optional yield."""

    def __init__(self, sync=False):
        self.data = {}
        self.calls = []
        self.sync = sync

    def _set(self, name, value, nx=False, ex=None):
        self.calls.append((name, ex))
        if nx and name in self.data:
            return None
        self.data[name] = value
        return True

    def set(self, name, value, nx=False, ex=None):
        if self.sync:
            return self._set(name, value, nx=nx, ex=ex)

        async def run():
            await asyncio.sleep(0)
            return self._set(name, value, nx=nx, ex=ex)

        return run()

    async def exists(self, name):
        return int(name in self.data)

    async def setex(self, name, ttl, value):
        self.data[name] = value


class _DownRedis:
    def set(self, *a, **k):
        raise ConnectionError("redis down")

    async def exists(self, *a):
        raise ConnectionError("redis down")

    async def setex(self, *a):
        raise ConnectionError("redis down")


def test_redis_two_instances_accept_once():
    shared = _FakeRedis()
    a, b = RedisNonceTracker(shared), RedisNonceTracker(shared)

    async def run():
        return await asyncio.gather(a.check_and_mark("id1", FAR), b.check_and_mark("id1", FAR))

    assert sorted(asyncio.run(run())) == [False, True]


def test_redis_ttl_covers_expiry_and_key_is_fixed_size():
    r = _FakeRedis()
    t = RedisNonceTracker(r, grace_period=0)
    asyncio.run(t.check_and_mark("x" * 10_000, 1000.5, now=900.0))
    name, ex = r.calls[0]
    assert ex == 101
    assert len(name) == len("vouch:nonce:") + 64


def test_redis_errors_fail_closed():
    t = RedisNonceTracker(_DownRedis())
    with pytest.raises(NonceStoreError):
        asyncio.run(t.check_and_mark("x", FAR))
    with pytest.raises(NonceStoreError):
        asyncio.run(t.is_used("x"))
    with pytest.raises(NonceStoreError):
        asyncio.run(t.mark_used("x", int(FAR)))
    with pytest.raises(NonceStoreError):
        t.check_and_mark_sync("x", FAR)


def test_redis_sync_client():
    t = RedisNonceTracker(_FakeRedis(sync=True))
    assert t.check_and_mark_sync("x", FAR) is True
    assert t.check_and_mark_sync("x", FAR) is False
    with pytest.raises(NonceStoreError):
        RedisNonceTracker(_FakeRedis()).check_and_mark_sync("x", FAR)


def test_redis_expired_key_is_not_written():
    r = _FakeRedis()
    assert asyncio.run(RedisNonceTracker(r).check_and_mark("x", 10.0, now=20.0)) is True
    assert r.calls == []


def test_a_full_store_refuses_quickly():
    t = MemoryNonceTracker(max_size=50_000)
    now = 1_000_000.0
    for i in range(50_000):
        t.check_and_mark_sync(f"k{i}", now + 3600, now=now)
    started = time.perf_counter()
    for i in range(2_000):
        with pytest.raises(NonceStoreFullError):
            t.check_and_mark_sync(f"new{i}", now + 3600, now=now + 1)
    assert time.perf_counter() - started < 2.0


def test_expired_entries_leave_in_expiry_order():
    t = MemoryNonceTracker(max_size=3)
    now = 1_000_000.0
    t.check_and_mark_sync("late", now + 300, now=now)
    t.check_and_mark_sync("soon", now + 10, now=now)
    t.check_and_mark_sync("mid", now + 100, now=now)
    # Full at now + 20: "soon" has expired and makes room, the others stay.
    assert t.check_and_mark_sync("new", now + 300, now=now + 20) is True
    assert t.check_and_mark_sync("late", now + 300, now=now + 20) is False
    assert t.check_and_mark_sync("mid", now + 100, now=now + 20) is False
    # An expired key recorded again is tracked under its new expiry.
    assert t.check_and_mark_sync("mid", now + 400, now=now + 150) is True
    assert t.check_and_mark_sync("mid", now + 400, now=now + 350) is False


def test_default_capacity_is_one_million_live_entries():
    from vouch.nonce import DEFAULT_MAX_LIVE_ENTRIES, NonceTrackerFactory

    assert DEFAULT_MAX_LIVE_ENTRIES == 1_000_000
    assert MemoryNonceTracker().stats["max_size"] == 1_000_000
    assert NonceTrackerFactory.create_memory().stats["max_size"] == 1_000_000


# ---------------------------------------------------------------------------
# The boundary: at validUntil + skew the window still accepts the credential
# ---------------------------------------------------------------------------


def test_second_presentation_at_until_plus_skew_is_a_replay():
    t = MemoryNonceTracker()
    now = 3_000_000.0
    until = now + 300  # validUntil + skew
    assert t.check_and_mark_sync("c", until, now=now) is True
    assert t.check_and_mark_sync("c", until, now=until) is False


def test_both_presentations_at_until_plus_skew_accept_once():
    t = MemoryNonceTracker()
    until = 3_000_300.0
    assert t.check_and_mark_sync("c", until, now=until) is True
    assert t.check_and_mark_sync("c", until, now=until) is False
    assert t.stats["active"] == 1


def test_skew_zero_both_at_valid_until_accept_once():
    t = MemoryNonceTracker()
    until = 3_000_000.0
    assert t.check_and_mark_sync("c", until, now=until) is True
    assert t.check_and_mark_sync("c", until, now=until) is False


def test_cleanup_judges_expiry_at_the_callers_clock():
    t = MemoryNonceTracker(cleanup_interval=0)
    old = 1_000_000.0  # far behind the wall clock
    assert t.check_and_mark_sync("c", old + 60, now=old) is True
    # A periodic cleanup on the wall clock would drop the entry; at the
    # caller's clock it is still live, so this is still a replay.
    assert t.check_and_mark_sync("c", old + 60, now=old + 1) is False


def test_redis_keeps_a_key_at_the_boundary_for_at_least_a_second():
    r = _FakeRedis()
    t = RedisNonceTracker(r, grace_period=0)
    assert asyncio.run(t.check_and_mark("x", 100.0, now=100.0)) is True
    assert r.calls[0][1] == 1
    assert asyncio.run(t.check_and_mark("x", 100.0, now=100.0)) is False


def test_replay_window_must_be_positive():
    from vouch.nonce import check_replay_window

    assert check_replay_window(43200) == 43200.0
    assert check_replay_window(0.5) == 0.5
    for bad in (0, -1, -0.5, float("nan"), float("inf"), True, "60", None):
        with pytest.raises(ValueError):
            check_replay_window(bad)


@pytest.mark.parametrize("bad", [0, -1, -60.0, float("nan"), True])
def test_verifiers_refuse_a_bad_replay_window(bad):
    from vouch.async_verifier import AsyncVerifier
    from vouch.keys import generate_identity
    from vouch.signer import Signer
    from vouch.verifier import Verifier

    with pytest.raises(ValueError):
        Verifier(max_replay_window=bad)
    with pytest.raises(ValueError):
        AsyncVerifier(max_replay_window=bad)
    kp = generate_identity("w.example")
    cred = Signer(private_key=kp.private_key_jwk, did=kp.did).sign(
        intent={"action": "a", "target": "t", "resource": "r"}
    )
    with pytest.raises(ValueError):
        Verifier.verify(cred, public_key=kp.public_key_jwk, max_replay_window=bad)
