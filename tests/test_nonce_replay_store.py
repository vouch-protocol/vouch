"""Replay store: atomic check_and_mark, fail closed, bounded, fixed-size keys."""

import asyncio
import threading
import time
import tracemalloc
from datetime import datetime, timedelta, timezone

import pytest

from vouch.replay import (
    MemoryNonceTracker,
    NonceStoreError,
    KEEP_ENDED_SECONDS,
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


def test_an_already_expired_key_is_kept_only_for_the_keep_time():
    t = MemoryNonceTracker(cleanup_interval=0)
    now = time.time()
    assert t.check_and_mark_sync("k", now - 1) is True
    assert t.stats["active"] == 1
    t._clock = lambda: now + KEEP_ENDED_SECONDS + 1
    assert t.check_and_mark_sync("other", now + 600, now=now + KEEP_ENDED_SECONDS + 1) is True
    assert t.stats["active"] == 1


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


def test_replay_expiry_is_valid_until_plus_the_largest_skew():
    until = datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert replay_expiry("2026-01-01T00:00:00Z", 30) == until.timestamp() + 120
    assert replay_expiry(until, 0) == until.timestamp() + 120
    assert replay_expiry(until, 120) == until.timestamp() + 120
    with pytest.raises(ProtocolTimeError):
        replay_expiry("2026-01-01T00:00:00", 30)
    with pytest.raises(ProtocolTimeError):
        replay_expiry(datetime(2026, 1, 1), 30)
    with pytest.raises(ProtocolTimeError):
        replay_expiry(until, 121)


def test_skew_tail_is_covered():
    """A credential accepted in its skew tail stays a replay until validUntil
    plus the largest skew."""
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
    from vouch.replay import DEFAULT_MAX_LIVE_ENTRIES, NonceTrackerFactory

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
    from vouch.replay import check_replay_window

    assert check_replay_window(43200) == 43200.0
    assert check_replay_window(0.5) == 0.5
    for bad in (0, -1, -0.5, float("nan"), float("inf"), True, "60", None):
        with pytest.raises(ValueError):
            check_replay_window(bad)


@pytest.mark.parametrize("bad", [0, -1, -60.0, float("nan"), True])
def test_verifiers_refuse_a_bad_replay_window(bad):
    from vouch.keys import generate_identity
    from vouch.signer import Signer
    from vouch.verifier import Verifier

    with pytest.raises(ValueError):
        Verifier(max_replay_window=bad)
    kp = generate_identity("w.example")
    cred = Signer(private_key=kp.private_key_jwk, did=kp.did).sign(
        intent={"action": "a", "target": "t", "resource": "r"}
    )
    with pytest.raises(ValueError):
        Verifier.verify(cred, public_key=kp.public_key_jwk, max_replay_window=bad)


# ---------------------------------------------------------------------------
# The clock jumps ahead, entries are dropped, and it is set back
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("interval, size", [(0, 100), (10**9, 1)])
def test_after_the_clock_is_set_back_the_store_does_not_guess(interval, size):
    """A store that cleans up each time, and one that does so when it is full."""
    t = MemoryNonceTracker(max_size=size, cleanup_interval=interval)
    now = 1_000_000.0
    assert t.check_and_mark_sync("used", now + 300, now=now) is True
    assert t.check_and_mark_sync("ahead", now + 7300, now=now + 7200) is True
    for moment in (now, now + 10, now + 300):
        with pytest.raises(NonceStoreError, match="clock"):
            t.check_and_mark_sync("used", now + 300, now=moment)
        with pytest.raises(NonceStoreError, match="clock"):
            t.check_and_mark_sync("new", now + 600, now=moment)
    # What it still holds, it knows.
    assert t.check_and_mark_sync("ahead", now + 7300, now=now + 10) is False
    # Once every entry it dropped has ended, it can say again.
    if size > 1:
        assert t.check_and_mark_sync("new", now + 600, now=now + 300.5) is True
        assert t.check_and_mark_sync("new", now + 600, now=now + 301) is False


def test_a_clock_that_is_set_back_a_little_changes_nothing():
    """Also a check that started a moment before another one ended."""
    t = MemoryNonceTracker(cleanup_interval=0)
    now = 1_000_000.0
    assert t.check_and_mark_sync("used", now + 30, now=now) is True
    assert t.check_and_mark_sync("other", now + 400, now=now + 60) is True
    assert t.check_and_mark_sync("used", now + 30, now=now + 29) is False
    assert t.check_and_mark_sync("third", now + 400, now=now + 29) is True


def test_a_key_shown_after_its_end_is_not_new_when_the_clock_is_set_back():
    t = MemoryNonceTracker()
    now = 1_000_000.0
    assert t.check_and_mark_sync("used", now + 300, now=now) is True
    assert t.check_and_mark_sync("used", now + 300, now=now + 7200) is True  # its window is over
    assert t.check_and_mark_sync("used", now + 300, now=now + 10) is False
    # One first shown after its window was over is kept for a while too.
    assert t.check_and_mark_sync("late", now + 300, now=now + 7200) is True
    assert t.check_and_mark_sync("late", now + 300, now=now + 10) is False


def test_an_ended_credential_does_not_stop_the_next_one():
    """One shown just after its end is kept like any other, so setting the
    clock back by a second changes nothing (the same as in every language)."""
    t = MemoryNonceTracker()
    now = 1_000_000.0
    assert t.check_and_mark_sync("a" * 64, now - 1, now=now) is True
    assert t.check_and_mark_sync("b" * 64, now + 300, now=now - 2) is True
    assert t.check_and_mark_sync("a" * 64, now - 1, now=now - 2) is False


def test_a_check_at_another_time_does_not_stop_live_ones():
    """A check at a moment far ahead drops nothing the store's own clock still
    holds, so the live checks after it go on."""
    t = MemoryNonceTracker(cleanup_interval=0)
    now = time.time()
    assert t.check_and_mark_sync("live", now + 3600) is True
    assert t.check_and_mark_sync("ahead", now + 86400 + 300, now=now + 86400) is True
    assert t.check_and_mark_sync("next", time.time() + 300) is True
    assert t.check_and_mark_sync("live", now + 3600) is False
    # A full store, too: it refuses rather than drop by the moment it is given.
    full = MemoryNonceTracker(max_size=1, cleanup_interval=10**9)
    assert full.check_and_mark_sync("live", now + 3600) is True
    with pytest.raises(NonceStoreFullError):
        full.check_and_mark_sync("ahead", now + 86400 + 300, now=now + 86400)
    assert full.check_and_mark_sync("live", now + 3600) is False


def test_the_two_step_form_does_not_guess_either(monkeypatch):
    t, real = MemoryNonceTracker(), time.time()
    moment = [real]
    monkeypatch.setattr("vouch.replay.time.time", lambda: moment[0])

    async def run():
        await t.mark_used("used", real + 300)
        moment[0] = real + 7200
        assert await t.is_used("used") is False
        assert await t.cleanup_expired() <= 1
        moment[0] = real + 10
        for jti in ("used", "new"):
            with pytest.raises(NonceStoreError, match="clock"):
                await t.is_used(jti)
        moment[0] = real + 301
        assert await t.is_used("new") is False

    asyncio.run(run())


def test_cleaning_up_goes_on_after_the_clock_is_set_back(monkeypatch):
    moment = [2_000_000.0]
    monkeypatch.setattr("vouch.replay.time.time", lambda: moment[0])
    t = MemoryNonceTracker(cleanup_interval=60)
    moment[0] += 10**7
    t.check_and_mark_sync("ahead", moment[0] + 1)
    moment[0] -= 10**7
    t.check_and_mark_sync("here", moment[0] + 1)
    for _ in range(3):
        moment[0] += 200
        t.check_and_mark_sync(f"later {moment[0]}", moment[0] + 1)
    assert t.stats["active"] <= 3


def test_a_used_credential_is_refused_when_the_clock_is_set_back():
    from _guard_kit import identity
    from vouch import Verifier

    (did, agent), store = identity(), MemoryNonceTracker(cleanup_interval=0)
    signed = agent.sign({"action": "read", "target": "files", "resource": "r"}, valid_seconds=300)
    real = datetime.now(timezone.utc)
    # The computer's clock jumps ahead with the verifier's, and is set back.
    store._clock = lambda: real.timestamp() + 7200

    def check(credential, moment):
        return Verifier.verify(
            credential,
            trusted_roots=[did],
            replay_store=store,
            now=moment,
            require_pinned_did_key=False,
        )

    assert check(signed, real).valid
    ahead = agent.sign(
        {"action": "read", "target": "files", "resource": "r"},
        valid_seconds=300,
        valid_from=real + timedelta(hours=2),
    )
    assert check(ahead, real + timedelta(hours=2, seconds=1)).valid
    again = check(signed, real + timedelta(seconds=5))
    assert not again.valid and again.reason == "the replay store could not answer"


def test_cleaning_up_by_hand_keeps_what_ended_a_moment_ago(monkeypatch):
    """Setting the clock back by a second after a clean-up changes nothing."""
    moment = [2_000_000.0]
    monkeypatch.setattr("vouch.replay.time.time", lambda: moment[0])
    t = MemoryNonceTracker()

    async def run():
        assert t.check_and_mark_sync("c", moment[0] + 1) is True
        moment[0] += 2
        assert await t.cleanup_expired() == 0
        assert await t._cleanup_internal() == 0
        moment[0] -= 1
        assert t.check_and_mark_sync("d", moment[0] + 300) is True
        assert t.check_and_mark_sync("c", moment[0] + 1) is False
        # Once it ended more than the keep time ago, it goes.
        moment[0] += KEEP_ENDED_SECONDS + 5
        assert await t.cleanup_expired() == 1

    asyncio.run(run())


def test_a_mark_the_guard_takes_back_can_be_made_again():
    redis = _FakeRedis(sync=True)
    redis.delete = lambda name: int(redis.data.pop(name, None) is not None)
    for store in (MemoryNonceTracker(), RedisNonceTracker(redis)):
        assert store.check_and_mark_sync("k", FAR) is True
        assert store.check_and_mark_sync("k", FAR) is False
        store._release_sync("k")
        assert store.check_and_mark_sync("k", FAR) is True
