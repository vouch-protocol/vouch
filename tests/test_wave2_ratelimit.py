"""Wave 2 hardening: rate limiter findings M10 and M11."""

import asyncio

import pytest

from vouch.tools import ratelimit as RL
from vouch.tools.ratelimit import CompositeRateLimiter, MemoryRateLimiter, RedisRateLimiter


class FakeRedis:
    """Emulates the limiter script atomically; records every call."""

    def __init__(self, fail=False):
        self.z = {}
        self.evals = []
        self.other_calls = 0
        self.fail = fail

    async def eval(self, script, numkeys, key, now, window, mx, member, consume):
        if self.fail:
            raise ConnectionError("redis down")
        await asyncio.sleep(0)
        self.evals.append(member)
        now, window, mx = float(now), float(window), int(mx)
        z = self.z.setdefault(key, {})
        for m in [m for m, s in z.items() if s <= now - window]:
            del z[m]
        if len(z) < mx:
            if consume == "1":
                z[member] = now
            return [1, mx - len(z), "0"]
        return [0, 0, str(min(z.values()))]

    async def delete(self, key):
        self.z.pop(key, None)

    def pipeline(self):  # the old check-then-add path must not be used
        self.other_calls += 1
        raise AssertionError("non-atomic path used")


def test_m10_concurrent_requests_cannot_overshoot():
    async def run():
        lim = RedisRateLimiter(FakeRedis())
        res = await asyncio.gather(*[lim.check_limit("did:web:x", 5, 60) for _ in range(50)])
        return sum(r.allowed for r in res)

    assert asyncio.run(run()) == 5


def test_m10_members_are_unique_even_at_same_instant(monkeypatch):
    monkeypatch.setattr(RL.time, "time", lambda: 1000.0)
    fake = FakeRedis()

    async def run():
        lim = RedisRateLimiter(fake)
        await asyncio.gather(*[lim.check_limit("k", 10, 60) for _ in range(5)])

    asyncio.run(run())
    assert len(set(fake.evals)) == 5
    assert len(fake.z["vouch:ratelimit:k"]) == 5


def test_m10_fails_closed_by_default_and_open_on_request():
    async def run():
        closed = await RedisRateLimiter(FakeRedis(fail=True)).check_limit("k", 5, 60)
        opened = await RedisRateLimiter(FakeRedis(fail=True), fail_open=True).check_limit(
            "k", 5, 60
        )
        return closed, opened

    closed, opened = asyncio.run(run())
    assert closed.allowed is False and closed.reason == "redis_error_fail_closed"
    assert opened.allowed is True


@pytest.mark.parametrize("mx", [0, -1, 1.5, True, None])
def test_m11_bad_max_requests_refused(mx):
    with pytest.raises(ValueError):
        asyncio.run(MemoryRateLimiter().check_limit("k", mx, 60))
    with pytest.raises(ValueError):
        asyncio.run(RedisRateLimiter(FakeRedis()).check_limit("k", mx, 60))


@pytest.mark.parametrize("w", [0, -5, float("nan"), float("inf"), True, "60"])
def test_m11_bad_window_refused(w):
    with pytest.raises(ValueError):
        asyncio.run(MemoryRateLimiter().check_limit("k", 5, w))


def test_m11_memory_window_is_exact_not_double(monkeypatch):
    clock = [5000.0]
    monkeypatch.setattr(RL.time, "time", lambda: clock[0])

    async def run():
        lim = MemoryRateLimiter()
        a = sum([(await lim.check_limit("k", 10, 60)).allowed for _ in range(10)])
        clock[0] += 59
        b = sum([(await lim.check_limit("k", 10, 60)).allowed for _ in range(20)])
        clock[0] += 2  # the first ten are now out of the window
        c = sum([(await lim.check_limit("k", 10, 60)).allowed for _ in range(20)])
        return a, b, c

    a, b, c = asyncio.run(run())
    assert (a, b, c) == (10, 0, 10)


def test_m11_composite_refuses_missing_key():
    async def run():
        comp = CompositeRateLimiter(MemoryRateLimiter())
        comp.add_limit("per_did", 5, 60)
        comp.add_limit("per_ip", 5, 60)
        return await comp.check_all({"per_did": "did:web:a"}), await comp.check_all(
            {"per_did": "did:web:a", "per_ip": ""}
        )

    miss, empty = asyncio.run(run())
    assert miss.allowed is False and miss.reason == "missing_key:per_ip"
    assert empty.allowed is False


def test_m11_composite_does_not_debit_earlier_limit_on_deny():
    async def run():
        base = MemoryRateLimiter()
        comp = CompositeRateLimiter(base)
        comp.add_limit("per_did", 3, 60)
        comp.add_limit("per_ip", 1, 60)
        assert (await comp.check_all({"per_did": "a", "per_ip": "1.1.1.1"})).allowed
        # per_ip is now exhausted; five denied calls must not eat per_did
        for _ in range(5):
            assert not (await comp.check_all({"per_did": "a", "per_ip": "1.1.1.1"})).allowed
        # a different ip still has room, and per_did must still have 2 left
        assert (await comp.check_all({"per_did": "a", "per_ip": "2.2.2.2"})).allowed
        assert (await comp.check_all({"per_did": "a", "per_ip": "3.3.3.3"})).allowed
        return (await comp.check_all({"per_did": "a", "per_ip": "4.4.4.4"})).allowed

    assert asyncio.run(run()) is False


def test_m11_composite_validates_add_limit():
    comp = CompositeRateLimiter(MemoryRateLimiter())
    with pytest.raises(ValueError):
        comp.add_limit("x", 0, 60)
