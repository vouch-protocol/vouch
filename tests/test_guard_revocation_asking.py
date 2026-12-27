"""How a guard asks the cancelled-agent list: every kind of store, with and
without a running event loop, within the time budget, and after a fork."""

import asyncio
import contextvars
import json
import multiprocessing
import os
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

import pytest

from vouch import AgentIdentity, Call, Guard, Policy
from vouch.exceptions import PolicyError
from vouch.status import registry as rv
from vouch.status.registry import (
    HTTPRevocationStore,
    MemoryRevocationStore,
    RedisRevocationStore,
    RevocationRecord,
    RevocationRegistry,
    RevocationStoreInterface,
    RevocationUnavailable,
)

AGENT = AgentIdentity(persist=False)
CALL = Call(action="read", resource="r/x")


def _credential(agent=AGENT, **options):
    return agent.sign(action="read", target="files", resource="r/x", **options)


def _guard(registry, *, budget="20s", agent=AGENT, **network):
    return Guard(
        Policy.from_dict(
            {
                "version": 1,
                "target": "files",
                "trust": {"issuers": [agent.did]},
                "network": dict({"fetchBudget": budget}, **network),
                "rules": [{"did": "*", "allow": [{"action": "read", "resource": "**"}]}],
            }
        ),
        revocation_registry=registry,
    )


def _record(did=AGENT.did):
    return RevocationRecord(did=did, revoked_at=1, reason="test")


def _quick(guard, seconds):
    """The same guard with a shorter budget than a policy file may set."""
    import dataclasses

    guard._policy = dataclasses.replace(
        guard._policy, network=dataclasses.replace(guard._policy.network, fetch_budget=seconds)
    )
    return guard


# -- the ways a check runs ---------------------------------------------------


def _plain(guard, credential):
    return guard.check(credential, CALL)


def _inside_a_loop(guard, credential):
    async def main():
        return guard.check(credential, CALL)

    return asyncio.run(main())


def _awaited(guard, credential):
    async def main():
        return await guard.acheck(credential, CALL)

    return asyncio.run(main())


WAYS = [_plain, _inside_a_loop, _awaited]


# -- the stores --------------------------------------------------------------


class BlockingRedis:
    """A blocking client as a guard sees it, with the time limit readable."""

    class _Pool:
        connection_kwargs = {"socket_timeout": 2}

    connection_pool = _Pool()

    def __init__(self):
        self.kv, self.sets, self.down = {}, {}, False

    def _answer(self, value=None):
        if self.down:
            raise ConnectionError("redis unreachable")
        return value

    def get(self, k):
        return self._answer(self.kv.get(k))

    def set(self, k, v):
        self._answer()
        self.kv[k] = v.encode()

    def sadd(self, k, v):
        self._answer()
        self.sets.setdefault(k, set()).add(v)

    def smembers(self, k):
        return self._answer({v.encode() for v in self.sets.get(k, ())})

    def delete(self, k):
        self._answer()
        return int(self.kv.pop(k, None) is not None)

    def srem(self, k, v):
        self._answer()
        self.sets.get(k, set()).discard(v)


class CustomStore(RevocationStoreInterface):
    """A company's own store, written with async methods."""

    def __init__(self):
        self.revoked = set()

    async def add_revocation(self, record):
        self.revoked.add(record.did)

    async def is_revoked(self, did):
        await asyncio.sleep(0)
        return did in self.revoked

    async def get_revocation(self, did):
        return None

    async def list_revocations(self):
        return []

    async def remove_revocation(self, did):
        return False


class PlainStore(CustomStore):
    """The same, with a plain is_revoked."""

    def is_revoked(self, did):
        return did in self.revoked


@pytest.mark.parametrize("way", WAYS)
@pytest.mark.parametrize(
    "make",
    [
        MemoryRevocationStore,
        lambda: RedisRevocationStore(BlockingRedis()),
        CustomStore,
        PlainStore,
    ],
    ids=["memory", "redis", "custom", "plain"],
)
def test_a_cancelled_agent_is_refused_every_way(make, way):
    registry = RevocationRegistry(make(), check_remote=False)
    guard = _guard(registry)
    for _ in range(20):
        assert way(guard, _credential()).allowed
    asyncio.run(registry.revoke(AGENT.did, "test"))
    refused = way(guard, _credential())
    assert (refused.allowed, refused.reason) == (False, "credential revoked")
    asyncio.run(registry._local.remove_revocation(AGENT.did))


class Host:
    """A transport that answers with one published list."""

    def __init__(self, records=(), delay=0.0):
        self.records, self.delay, self.calls = list(records), delay, 0
        self.lock = threading.Lock()

    def __call__(self, url, timeout, max_bytes):
        with self.lock:
            self.calls += 1
        time.sleep(self.delay)
        return json.dumps({"revocations": [r.to_dict() for r in self.records]}).encode()


WEB = "did:web:agents.example:a"


def _ask(store, did=WEB, seconds=5.0):
    end = time.monotonic() + seconds
    return rv.ask_is_revoked(store, did, lambda: end - time.monotonic())


def test_the_published_list_is_asked_with_and_without_a_loop():
    for did, revoked in ((WEB, True), ("did:web:agents.example:b", False)):
        store = HTTPRevocationStore(transport=Host([_record(WEB)]))
        registry = RevocationRegistry()
        registry._remote = store

        async def inside(registry=registry, did=did):
            return _ask(registry, did), await registry.is_revoked(did)

        assert _ask(registry, did) is revoked
        assert asyncio.run(inside()) == (revoked, revoked)
        assert store._transport.calls == 1


# -- an is_revoked of the developer's own is always the one asked ------------


def _shapes():
    async def blocked(*args):
        return True

    def sub(base):
        class Sub(base):
            async def is_revoked(self, did):
                return True

        return Sub

    class Proxy:
        def __init__(self, inner):
            self._inner = inner

        async def is_revoked(self, did):
            return True

        def __getattr__(self, name):
            return getattr(self._inner, name)

    class Duck:
        async def is_revoked(self, did):
            return True

    class PlainDuck:
        def is_revoked(self, did):
            return True

    def registry(store=None):
        return RevocationRegistry(store, check_remote=False)

    patched = registry()
    patched.is_revoked = blocked
    patched_store = MemoryRevocationStore()
    patched_store.is_revoked = blocked
    yield "registry subclass", sub(RevocationRegistry)(check_remote=False)
    yield "memory subclass", registry(sub(MemoryRevocationStore)())
    yield "memory subclass on its own", sub(MemoryRevocationStore)()
    yield "redis subclass", registry(sub(RedisRevocationStore)(BlockingRedis()))
    yield "http subclass", registry(sub(HTTPRevocationStore)())
    yield "proxy", Proxy(registry())
    yield "patched registry", patched
    yield "patched store", registry(patched_store)
    yield "duck store", registry(Duck())
    yield "duck registry", Duck()
    yield "plain duck store", registry(PlainDuck())
    yield "plain duck registry", PlainDuck()


@pytest.mark.parametrize("way", WAYS)
@pytest.mark.parametrize(
    "name, registry", list(_shapes()), ids=lambda v: v if isinstance(v, str) else ""
)
def test_an_override_is_never_skipped(name, registry, way):
    refused = way(_guard(registry), _credential())
    assert (refused.allowed, refused.reason) == (False, "credential revoked")


@pytest.mark.parametrize("cls", [RevocationRegistry, MemoryRevocationStore])
def test_a_patched_class_is_never_skipped(cls):
    async def blocked(self, did):
        return True

    with mock.patch.object(cls, "is_revoked", blocked):
        refused = _guard(RevocationRegistry(check_remote=False)).check(_credential(), CALL)
    assert refused.reason == "credential revoked"


@pytest.mark.parametrize("answer", [None, 0, 1, "no", [], object()])
def test_an_answer_that_is_not_true_or_false_refuses(answer):
    class Odd(CustomStore):
        async def is_revoked(self, did):
            return answer

    class PlainOdd(CustomStore):
        def is_revoked(self, did):
            return answer

    for registry in (
        Odd(),
        PlainOdd(),
        RevocationRegistry(Odd(), check_remote=False),
        RevocationRegistry(PlainOdd(), check_remote=False),
    ):
        refused = _guard(registry).check(_credential(), CALL)
        assert refused.reason == "revocation status unavailable"
    with pytest.raises(RevocationUnavailable):
        asyncio.run(RevocationRegistry(Odd(), check_remote=False).is_revoked(AGENT.did))


# -- the tenant of the current request ---------------------------------------


@pytest.mark.parametrize("way", WAYS)
@pytest.mark.parametrize("plain", [False, True])
def test_a_store_sees_the_context_variables_of_the_caller(way, plain):
    tenant = contextvars.ContextVar("tenant", default="none")
    cancelled = {("acme", AGENT.did)}

    class Tenants(CustomStore):
        async def is_revoked(self, did):
            return (tenant.get(), did) in cancelled

    class PlainTenants(CustomStore):
        def is_revoked(self, did):
            return (tenant.get(), did) in cancelled

    guard = _guard(RevocationRegistry((PlainTenants if plain else Tenants)(), check_remote=False))
    for name, allowed in (("acme", False), ("other", True)):
        token = tenant.set(name)
        try:
            assert way(guard, _credential()).allowed is allowed
        finally:
            tenant.reset(token)


# -- Redis clients -----------------------------------------------------------


def test_a_guard_refuses_a_redis_client_it_cannot_wait_for():
    redis = pytest.importorskip("redis")
    import redis.asyncio as aio

    url = "redis://localhost:1"
    refused = [
        aio.Redis.from_url(url),
        aio.Redis.from_url(url, socket_timeout=2),
        redis.Redis.from_url(url, socket_timeout=None),
        redis.Redis(socket_timeout=None),
    ]
    accepted = [
        redis.Redis.from_url(url, socket_timeout=2),
        redis.Redis(socket_timeout=0.5),
        redis.Redis(connection_pool=redis.BlockingConnectionPool(socket_timeout=1)),
    ]
    # From redis 8 a client has a time limit of its own when you name none.
    unnamed = [
        redis.Redis.from_url(url),
        redis.Redis(),
        redis.Redis.from_url("unix:///nowhere.sock"),
        redis.Redis(connection_pool=redis.ConnectionPool.from_url(url), socket_timeout=2),
    ]
    (accepted if int(redis.__version__.split(".")[0]) >= 8 else refused).extend(unnamed)
    for client in refused:
        for registry in (
            RedisRevocationStore(client),
            RevocationRegistry(RedisRevocationStore(client), check_remote=False),
        ):
            with pytest.raises(PolicyError, match="socket_timeout=2"):
                _guard(registry)
    for client in accepted:
        _guard(RevocationRegistry(RedisRevocationStore(client), check_remote=False))


def test_a_client_whose_settings_cannot_be_read_is_warned_about(caplog):
    client = BlockingRedis()
    client.connection_pool = None
    with caplog.at_level("WARNING"):
        guard = _guard(RevocationRegistry(RedisRevocationStore(client), check_remote=False))
    assert "socket_timeout" in caplog.text
    assert guard.check(_credential(), CALL).allowed


def test_an_async_client_that_looks_blocking_refuses_calls(caplog):
    class Sneaky(BlockingRedis):
        def get(self, k):
            async def answer():
                return None

            return answer()

    guard = _guard(RevocationRegistry(RedisRevocationStore(Sneaky()), check_remote=False))
    with caplog.at_level("WARNING"):
        refused = guard.check(_credential(), CALL)
    assert refused.reason == "revocation status unavailable"
    assert "blocking Redis client" in caplog.text


def test_a_client_that_prefixes_its_keys_is_read_through_itself():
    class Prefixed(BlockingRedis):
        def get(self, k):
            return super().get("eu:" + k)

        def set(self, k, v):
            return super().set("eu:" + k, v)

    store = RedisRevocationStore(Prefixed())
    guard = _guard(RevocationRegistry(store, check_remote=False))
    assert guard.check(_credential(), CALL).allowed
    asyncio.run(store.add_revocation(_record()))
    assert guard.check(_credential(), CALL).reason == "credential revoked"


def test_redis_down_refuses_and_comes_back():
    client = BlockingRedis()
    guard = _guard(RevocationRegistry(RedisRevocationStore(client), check_remote=False))
    assert guard.check(_credential(), CALL).allowed
    client.down = True
    assert guard.check(_credential(), CALL).reason == "revocation status unavailable"
    client.down = False
    assert guard.check(_credential(), CALL).allowed


def test_a_blocking_client_is_not_waited_for_past_the_budget():
    """A Redis client has its own time limit and tries again, so it can take
    far longer than the guard may."""

    class Slow(BlockingRedis):
        def get(self, k):
            time.sleep(1.5)
            return super().get(k)

    store = RedisRevocationStore(Slow())
    guard = _quick(_guard(RevocationRegistry(store, check_remote=False)), 0.2)
    start = time.monotonic()
    assert guard.check(_credential(), CALL).reason == "revocation status unavailable"
    assert time.monotonic() - start < 1


def test_a_blocking_client_does_not_hold_up_the_apps_loop():
    class Slow(BlockingRedis):
        def get(self, k):
            time.sleep(0.3)
            return super().get(k)

    store = RedisRevocationStore(Slow())

    async def main():
        ticks = 0

        async def tick():
            nonlocal ticks
            while True:
                await asyncio.sleep(0.01)
                ticks += 1

        ticking = asyncio.ensure_future(tick())
        assert await store.is_revoked(AGENT.did) is False
        ticking.cancel()
        return ticks

    assert asyncio.run(main()) >= 5


# -- time --------------------------------------------------------------------


class Hangs(CustomStore):
    async def is_revoked(self, did):
        await asyncio.sleep(600)


class IgnoresCancel(CustomStore):
    """Keeps going after every cancel, until the test lets it end."""

    def __init__(self):
        super().__init__()
        self.over = False

    async def is_revoked(self, did):
        while not self.over:
            try:
                await asyncio.sleep(0.02)
            except asyncio.CancelledError:
                pass
        return False


def test_a_store_that_never_answers_refuses_at_the_budget():
    guard = _quick(_guard(RevocationRegistry(Hangs(), check_remote=False)), 0.3)
    other = _guard(RevocationRegistry(check_remote=False))
    with ThreadPoolExecutor(2) as pool:
        start = time.monotonic()
        stuck = pool.submit(guard.check, _credential(), CALL)
        assert other.check(_credential(), CALL).allowed
        assert time.monotonic() - start < 0.25
        refused = stuck.result()
        assert refused.reason == "revocation status unavailable"
        assert time.monotonic() - start < 2


def test_stuck_questions_do_not_pile_up():
    before = threading.active_count()
    guard = _quick(_guard(RevocationRegistry(Hangs(), check_remote=False)), 0.005)
    for _ in range(100):
        assert guard.check(_credential(), CALL).reason == "revocation status unavailable"
    deadline = time.monotonic() + 5
    while (threading.active_count() > before or rv._left_behind) and time.monotonic() < deadline:
        time.sleep(0.01)
    assert threading.active_count() <= before
    assert rv._left_behind == {}


def test_a_store_that_ignores_cancel_is_left_alone_until_it_ends(caplog):
    store = IgnoresCancel()
    before = threading.active_count()
    guard = _quick(_guard(RevocationRegistry(store, check_remote=False)), 0.01)
    with caplog.at_level("WARNING"):
        for _ in range(60):
            assert guard.check(_credential(), CALL).reason == "revocation status unavailable"
    assert threading.active_count() <= before + rv.MAX_LEFT_BEHIND
    assert caplog.text.count("unanswered past their deadline") == 1
    store.over = True
    deadline = time.monotonic() + 5
    while rv._left_behind and time.monotonic() < deadline:
        time.sleep(0.01)
    assert rv._left_behind == {}
    assert _quick(guard, 5).check(_credential(), CALL).allowed


def test_many_slow_questions_at_once_are_all_answered():
    class Slow(CustomStore):
        async def is_revoked(self, did):
            await asyncio.sleep(0.2)
            return False

    guard = _guard(RevocationRegistry(Slow(), check_remote=False))
    credentials = [_credential() for _ in range(50)]
    with ThreadPoolExecutor(50) as pool:
        start = time.monotonic()
        decisions = list(pool.map(lambda c: guard.check(c, CALL), credentials))
    assert all(d.allowed for d in decisions)
    assert time.monotonic() - start < 5


# -- one fetch for everyone --------------------------------------------------


def test_the_app_and_the_guard_share_a_fetch_without_blocking_each_other():
    store = HTTPRevocationStore(transport=Host(delay=0.2))

    async def main():
        app = asyncio.ensure_future(store.is_revoked(WEB))
        await asyncio.sleep(0.05)  # the app's coroutine started the fetch
        start = time.monotonic()
        assert _ask(store) is False  # a check on the same loop waits for it
        assert time.monotonic() - start < 1
        assert await app is False

    asyncio.run(main())
    assert store._transport.calls == 1


def test_an_app_that_gives_up_does_not_fail_the_others():
    store = HTTPRevocationStore(transport=Host(delay=0.2))

    async def main():
        app = asyncio.ensure_future(store.is_revoked(WEB))
        await asyncio.sleep(0.05)
        other = asyncio.ensure_future(store.is_revoked(WEB))
        await asyncio.sleep(0)
        app.cancel()
        assert await other is False

    asyncio.run(main())
    assert _ask(store) is False
    assert store._transport.calls == 1


def test_a_check_with_little_time_left_does_not_fail_the_others():
    store = HTTPRevocationStore(transport=Host(delay=0.3))
    with ThreadPoolExecutor(3) as pool:
        owner = pool.submit(_ask, store, WEB, 5.0)
        time.sleep(0.05)
        patient = pool.submit(_ask, store, WEB, 5.0)
        with pytest.raises(RevocationUnavailable):
            _ask(store, WEB, 0.05)
        assert owner.result() is False and patient.result() is False
    # And when the one that fetches is the one in a hurry.
    store = HTTPRevocationStore(transport=Host(delay=0.3))
    with ThreadPoolExecutor(2) as pool:
        owner = pool.submit(_ask, store, WEB, 0.01)
        time.sleep(0.05)
        assert _ask(store, WEB, 5.0) is False
        owner.exception()
    assert store._transport.calls == 1


def test_a_slow_domain_does_not_hold_up_a_caller_of_another():
    def transport(url, timeout, max_bytes):
        if "slow" in url:
            time.sleep(0.5)
        return None

    store = HTTPRevocationStore(transport=transport)
    with ThreadPoolExecutor(16) as pool:
        waiting = [pool.submit(_ask, store, f"did:web:slow{i % 4}.example") for i in range(16)]
        time.sleep(0.05)
        start = time.monotonic()
        assert _ask(store, "did:web:quick.example") is False
        assert time.monotonic() - start < 0.3
        assert [w.result() for w in waiting] == [False] * 16


# -- threads, files, forks ---------------------------------------------------


@pytest.mark.skipif(not os.path.isdir("/proc/self/fd"), reason="needs /proc")
def test_a_thread_per_request_leaves_nothing_open():
    registry = RevocationRegistry(CustomStore(), check_remote=False)
    guard = _guard(registry)
    results = []

    def request():
        results.append(guard.check(_credential(), CALL).allowed)

    def files():
        return len(os.listdir("/proc/self/fd"))

    before = files()
    for _ in range(200):
        worker = threading.Thread(target=request)
        worker.start()
        worker.join()
    assert results == [True] * 200
    assert files() <= before + 3


def _child(guard, stores, queue):
    out = [guard.check(_credential(), CALL).allowed for _ in range(3)]

    async def main():
        return (await guard.acheck(_credential(), CALL)).allowed

    out.append(asyncio.run(main()))
    out.append(_ask(stores[0]))
    queue.put(out)


@pytest.mark.skipif(sys.platform != "linux", reason="forks")
@pytest.mark.filterwarnings("ignore::DeprecationWarning")
def test_parent_and_child_both_answer_after_a_fork():
    http = HTTPRevocationStore(transport=Host(delay=0.2))
    guard = _guard(RevocationRegistry(CustomStore(), check_remote=False))
    assert _awaited(guard, _credential()).allowed  # its worker pool exists now
    rv._left_behind[id(guard)] = rv.MAX_LEFT_BEHIND
    context = multiprocessing.get_context("fork")
    queue = context.Queue()
    with ThreadPoolExecutor(1) as pool:
        fetching = pool.submit(_ask, http)
        time.sleep(0.05)
        with guard._executor_lock, http._lock, rv._left_behind_lock:
            # Another thread holds every lock at the moment of the fork.
            child = context.Process(target=_child, args=(guard, [http], queue))
            child.start()
        assert queue.get(timeout=20) == [True, True, True, True, False]
        child.join(10)
        assert child.exitcode == 0
        assert fetching.result() is False
    rv._left_behind.clear()
    for way in WAYS:
        assert way(guard, _credential()).allowed


@pytest.mark.parametrize("store", ["awaits", "blocks"])
def test_a_hanging_store_does_not_keep_the_process_alive(store, tmp_path):
    import subprocess

    script = tmp_path / "server.py"
    script.write_text(
        "import asyncio, threading, time\n"
        "from vouch.status import registry as rv\n"
        "class Store:\n"
        "    async def is_revoked(self, did):\n"
        + (
            "        await asyncio.sleep(600)\n"
            if store == "awaits"
            else "        time.sleep(600)\n"
        )
        + "end = time.monotonic() + 0.2\n"
        "try:\n"
        "    rv.ask_is_revoked(Store(), 'did:web:x.example', lambda: end - time.monotonic())\n"
        "except rv.RevocationUnavailable:\n"
        "    print('refused')\n"
    )
    done = subprocess.run([sys.executable, str(script)], capture_output=True, text=True, timeout=20)
    assert done.stdout.strip() == "refused"


# -- a check that could not be made never stands in the way of the next one --


def test_a_thread_that_does_not_start_is_tried_again(monkeypatch):
    store = HTTPRevocationStore(transport=Host([_record(WEB)]))
    start = threading.Thread.start

    def full(self):
        if self.name == "vouch-revocation-fetch":
            raise RuntimeError("can't start new thread")
        start(self)

    monkeypatch.setattr(threading.Thread, "start", full)
    with pytest.raises(RevocationUnavailable):
        asyncio.run(store.is_revoked(WEB))
    monkeypatch.setattr(threading.Thread, "start", start)
    assert asyncio.run(asyncio.wait_for(store.is_revoked(WEB), 5)) is True


def test_ctrl_c_during_a_fetch_reaches_the_program():
    def interrupted(url, timeout, max_bytes):
        raise KeyboardInterrupt

    store = HTTPRevocationStore(transport=interrupted)
    with pytest.raises(KeyboardInterrupt):
        _ask(store)
    store._transport = Host([_record(WEB)])
    assert _ask(store) is True


def test_a_store_that_raises_stop_iteration_answers():
    class Empty:
        def is_revoked(self, did):
            return next(iter([]))

    async def main():
        registry = RevocationRegistry(Empty(), check_remote=False)
        return await asyncio.wait_for(registry.is_revoked(WEB), 5)

    with pytest.raises(Exception) as caught:
        asyncio.run(main())
    assert not isinstance(caught.value, (asyncio.TimeoutError, TimeoutError))
