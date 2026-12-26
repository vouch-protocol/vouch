"""
Reputation stores: a store that cannot answer never reads as a score, the
memory store counts every change, and a change must be a finite number.

The Redis tests run against a small stand-in, and against the real client over
a socket where the ``redis`` package is installed.
"""

import asyncio
import copy
import json
import sys
import threading
import time

import pytest

from _redis_stub import PlainClient, RedisStub
from vouch.exceptions import VouchError
from vouch.profiles.reputation.engine import (
    MemoryReputationStore,
    RedisReputationStore,
    ReputationEngine,
    ReputationEvent,
    ReputationStoreError,
)

DID = "did:web:agent.example.com"
DAY = 86400


async def _slash_together(engines, amount=5, times=5):
    await asyncio.gather(
        *(engines[i % len(engines)].slash(DID, amount, "r%d" % i) for i in range(times))
    )


# ---------------------------------------------------------------------------
# The memory store
# ---------------------------------------------------------------------------


async def test_changes_that_arrive_together_are_all_counted():
    store = MemoryReputationStore()
    engines = [ReputationEngine(store=store), ReputationEngine(store=store)]
    await _slash_together(engines)
    assert (await engines[0].get_score(DID)).score == 25
    assert len(await engines[0].get_history(DID)) == 5
    await asyncio.gather(*(engines[0].boost(DID, 1, "b") for _ in range(30)))
    assert (await engines[1].get_score(DID)).score == 55


def test_threads_with_their_own_event_loops_share_a_store():
    engine = ReputationEngine(store=MemoryReputationStore())
    interval = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    try:
        threads = [
            threading.Thread(target=lambda: asyncio.run(_slash_together([engine], 1, 5)))
            for _ in range(8)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
    finally:
        sys.setswitchinterval(interval)
    assert asyncio.run(engine.get_score(DID)).score == 10
    assert len(asyncio.run(engine.get_history(DID))) == 40


async def test_a_patched_method_is_used():
    store = MemoryReputationStore()
    seen = []
    original = store.add_event

    async def add_event(event):
        seen.append(event.reason)
        await original(event)

    store.add_event = add_event
    engine = ReputationEngine(store=store)
    for reason in ("r0", "r1", "r2"):
        await engine.slash(DID, 5, reason)
    assert seen == ["r0", "r1", "r2"]
    assert await store.get_score(DID) == 35


async def test_a_subclass_written_for_the_version_before_still_runs():
    class Old(MemoryReputationStore):
        """The way the class itself was written up to 4.4.1."""

        async def add_event(self, event):
            async with self._lock:
                self._events[event.did].append(event)
                self._stats[event.did]["last_action_at"] = event.timestamp

    store = Old()
    engine = ReputationEngine(store=store)
    for _ in range(5):
        await engine.slash(DID, 5, "r")
    assert (await engine.get_score(DID)).score == 25
    assert len(await engine.get_history(DID)) == 5
    twin = copy.deepcopy(store)
    await ReputationEngine(store=twin).slash(DID, 5, "r")
    assert (await store.get_score(DID), await twin.get_score(DID)) == (25, 20)


def test_a_memory_store_can_be_made_in_a_thread_with_no_event_loop():
    """Python 3.9 needs a running loop to make an asyncio.Lock, so none is made up front."""
    made = []

    def build():
        store = MemoryReputationStore()
        made.append((store._lock_obj, copy.copy(store)._lock_obj))

    worker = threading.Thread(target=build)
    worker.start()
    worker.join()
    assert made == [(None, None)]


async def test_a_memory_store_can_be_copied():
    store = MemoryReputationStore()
    await ReputationEngine(store=store).slash(DID, 5, "r")
    twin = copy.deepcopy(store)
    await ReputationEngine(store=twin).slash(DID, 5, "r")
    assert (await store.get_score(DID), await twin.get_score(DID)) == (45, 40)


async def test_fading_happens_once_and_before_the_change():
    engine = ReputationEngine()
    now = time.time()
    await engine._store.set_score(DID, 100)
    await engine._store.add_event(ReputationEvent(DID, "boost", 0, "old", int(now - 30 * DAY)))
    faded = (await engine.get_score(DID)).score
    assert 50 < faded < 60
    await _slash_together([engine])
    assert (await engine.get_score(DID)).score == faded - 25


# ---------------------------------------------------------------------------
# A change must be a finite number
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "amount",
    [float("nan"), float("inf"), float("-inf"), 10**400, -(10**400)],
    ids=["nan", "inf", "-inf", "huge", "-huge"],
)
async def test_slash_and_boost_refuse_a_change_that_is_not_finite(amount):
    engine = ReputationEngine()
    await engine.boost(DID, 10, "start")
    for change in (engine.slash, engine.boost):
        with pytest.raises(ValueError):
            await change(DID, amount, "r")
    # Nothing was saved or recorded.
    assert (await engine.get_score(DID)).score == 60
    assert [event.reason for event in await engine.get_history(DID)] == ["start"]


async def test_slash_and_boost_refuse_what_is_not_a_number():
    from decimal import Decimal
    from fractions import Fraction

    engine = ReputationEngine()
    # A Fraction would be saved in Redis as "1/3", which nobody reads back.
    for amount in ("5", None, [5], True, False, Fraction(1, 3), Decimal("1.5")):
        for change in (engine.slash, engine.boost):
            with pytest.raises(TypeError):
                await change(DID, amount, "r")
    assert (await engine.get_score(DID)).score == 50
    assert await engine.get_history(DID) == []


async def test_large_finite_changes_still_work():
    engine = ReputationEngine()
    assert await engine.slash(DID, 1e300, "all of it") == 0
    assert await engine.boost(DID, 10**300, "all of it back") == 100
    assert await engine.slash(DID, 2.5, "a little") == 97.5


@pytest.mark.parametrize(
    "amount", [float("nan"), float("inf"), 10**400], ids=["nan", "inf", "huge"]
)
async def test_a_store_of_your_own_never_sees_a_change_that_is_not_finite(amount):
    class Watching(MemoryReputationStore):
        seen = []

        async def set_score(self, did, score):
            self.seen.append(score)
            await super().set_score(did, score)

    engine = ReputationEngine(store=Watching())
    with pytest.raises(ValueError):
        await engine.slash(DID, amount, "r")
    assert Watching.seen == []


async def test_a_score_that_is_not_a_number_is_refused_by_the_store():
    store = MemoryReputationStore()
    with pytest.raises(ValueError):
        await store.set_score(DID, float("nan"))
    assert await store.get_score(DID) == 50


# ---------------------------------------------------------------------------
# Redis
# ---------------------------------------------------------------------------


@pytest.fixture(params=["bytes", "text", "redis-py bytes", "redis-py text"])
async def redis_kit(request):
    """A stub, and a way to make clients for it."""
    stub = RedisStub()
    text = request.param.endswith("text")
    if not request.param.startswith("redis-py"):
        yield stub, lambda: PlainClient(stub, decode_responses=text)
        return
    redis = pytest.importorskip("redis")
    from redis.asyncio.retry import Retry
    from redis.backoff import NoBackoff

    server, port = await stub.serve()
    clients = []

    def make():
        clients.append(
            redis.asyncio.Redis(
                host="127.0.0.1",
                port=port,
                decode_responses=text,
                retry=Retry(NoBackoff(), 2),
            )
        )
        return clients[-1]

    yield stub, make
    for client in clients:
        await client.aclose() if hasattr(client, "aclose") else await client.close()
    server.close()


def _redis_engine(client):
    return ReputationEngine(store=RedisReputationStore(client))


async def test_redis_keeps_its_keys_and_their_format(redis_kit):
    stub, make = redis_kit
    await _redis_engine(make()).record_success(DID, "ok", {"tx": 1})
    assert stub.data[b"vouch:reputation:score:" + DID.encode()] == b"51"
    stats = stub.data[b"vouch:reputation:stats:" + DID.encode()]
    assert set(stats) == {b"last_action_at", b"successes"}
    (event,) = stub.data[b"vouch:reputation:events:" + DID.encode()]
    assert set(json.loads(event)) == {
        "did",
        "action_type",
        "delta",
        "reason",
        "timestamp",
        "metadata",
    }
    assert set(stub.data) == {
        b"vouch:reputation:%s:%s" % (kind, DID.encode()) for kind in (b"score", b"stats", b"events")
    }


async def test_redis_counts_changes_one_after_another(redis_kit):
    stub, make = redis_kit
    engine = _redis_engine(make())
    for _ in range(15):
        await engine.slash(DID, 2, "r")
    for _ in range(6):
        await engine.record_success(DID, "ok")
    for _ in range(3):
        await engine.record_failure(DID, "no")
    score = await engine.get_score(DID)
    assert score.score == 20 + 6 - 6
    assert (score.total_actions, score.success_rate) == (9, 6 / 9)
    assert isinstance(score.score, int) and isinstance(score.last_action_at, int)
    assert len(await engine.get_history(DID, limit=50)) == 24


async def test_redis_history_and_fading_work_for_every_client(redis_kit):
    stub, make = redis_kit
    store = RedisReputationStore(make())
    engine = ReputationEngine(store=store)
    old = int(time.time()) - 30 * DAY
    await store.set_score(DID, 0)
    await store.add_event(ReputationEvent(DID, "failure", -2, "old", old))
    stats = await store.get_stats(DID)
    assert stats == {
        "total_actions": 1,
        "successes": 0,
        "failures": 1,
        "success_rate": 0.0,
        "last_action_at": old,
    }
    score = await engine.get_score(DID)
    assert 40 < score.score < 50 and score.decay_applied is True
    assert [event.reason for event in await engine.get_history(DID)] == ["old"]


async def test_redis_that_is_away_never_reads_as_a_score(redis_kit):
    stub, make = redis_kit
    store = RedisReputationStore(make())
    engine = ReputationEngine(store=store)
    await engine.slash(DID, 50, "r")
    stub.down = True
    for ask in (
        engine.get_score,
        engine.get_history,
        store.get_score,
        store.get_stats,
        store.get_events,
    ):
        with pytest.raises(ReputationStoreError) as caught:
            await ask(DID)
        assert isinstance(caught.value, VouchError)
        assert caught.value.__cause__ is not None
    # A change reads the score first, so it stops there and saves nothing.
    with pytest.raises(ReputationStoreError):
        await engine.slash(DID, 5, "r")
    stub.down = False
    assert (await engine.get_score(DID)).score == 0
    assert len(await engine.get_history(DID)) == 1


async def test_redis_values_that_cannot_be_read_are_not_a_score(redis_kit):
    stub, make = redis_kit
    store = RedisReputationStore(make())
    engine = ReputationEngine(store=store)
    score_key = b"vouch:reputation:score:" + DID.encode()
    for value in (b"", b"high", b"nan", b"inf", b"\xff"):
        stub.data[score_key] = value
        for ask in (engine.get_score(DID), store.get_score(DID)):
            with pytest.raises(ReputationStoreError):
                await ask
        with pytest.raises((ReputationStoreError, UnicodeDecodeError)):
            await engine.slash(DID, 1, "r")
        assert stub.data[score_key] == value
    # Only what the store itself writes is a score: plain digits, from 0 to 100.
    for value in (
        b"1e3",
        b"1e1",
        b"1_0",
        "\uff11\uff10".encode(),
        b" 10",
        b"10\n",
        b"+10",
        b".5",
        b"5.",
        b"0x10",
        b"1000",
        b"100.5",
        b"-1",
        b"-0.5",
        b"True",
        b"1" * 30,
    ):
        stub.data[score_key] = value
        with pytest.raises(ReputationStoreError):
            await engine.get_score(DID)
        with pytest.raises(ReputationStoreError):
            await engine.slash(DID, 1, "r")
        assert stub.data[score_key] == value
    stub.data[score_key] = b"0"
    assert (await engine.get_score(DID)).score == 0
    stub.data[score_key] = b"50.5"
    assert (await engine.get_score(DID)).score == 50.5
    for value, score in ((b"7.0", 7), (b"100", 100), (b"100.0", 100)):
        stub.data[score_key] = value
        got = (await engine.get_score(DID)).score
        assert (got, type(got)) == (score, int)
    await store.set_score("did:web:other", 7)
    stub.data[b"vouch:reputation:stats:did:web:other"] = {b"last_action_at": b"soon"}
    with pytest.raises(ReputationStoreError):
        await engine.get_score("did:web:other")
    # A count is a whole number, zero or more.
    for name in (b"successes", b"failures"):
        for value in (b"-3", b"1.5", b"1e2"):
            stub.data[b"vouch:reputation:stats:did:web:other"] = {name: value}
            with pytest.raises(ReputationStoreError):
                await engine.get_score("did:web:other")
        stub.data[b"vouch:reputation:stats:did:web:other"] = {name: b"4"}
        assert (await engine.get_score("did:web:other")).total_actions == 4


async def test_a_score_with_a_fraction_is_saved_in_plain_digits(redis_kit):
    stub, make = redis_kit
    store = RedisReputationStore(make())
    engine = ReputationEngine(store=store)
    score_key = b"vouch:reputation:score:" + DID.encode()
    assert await engine.slash(DID, 2.5, "r") == 47.5
    assert stub.data[score_key] == b"47.5"
    # A tiny rest would be written with an exponent, which nobody reads back.
    await engine.slash(DID, 47.49999, "r")
    assert stub.data[score_key] == b"0.00001"
    assert (await engine.get_score(DID)).score == pytest.approx(0.00001)
    await engine.slash(DID, 0.0000099999, "r")
    assert stub.data[score_key] == b"0"
    await store.set_score(DID, 99.5)
    assert stub.data[score_key] == b"99.5"
    assert (await engine.get_score(DID)).score == 99.5


async def test_one_unreadable_event_does_not_hide_the_history(redis_kit):
    stub, make = redis_kit
    engine = _redis_engine(make())
    await engine.slash(DID, 1, "one")
    events = stub.data[b"vouch:reputation:events:" + DID.encode()]
    newer = dict(json.loads(events[0]), reason="two")
    events[:0] = [b"{", b"[]", b"{}", json.dumps(newer).encode()]
    assert [event.reason for event in await engine.get_history(DID)] == ["two", "one"]
