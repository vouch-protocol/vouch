"""Guards and verifiers that share one replay store, each with its own clock skew.

A credential used at one of them stays used at every other one, for as long
as any of them could still accept it: the store keeps it until validUntil
plus the largest clock skew a verifier may allow (120 seconds), whatever
skew the one that marked it uses.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from _guard_kit import allow_all, identity, policy

from vouch import timefmt
from vouch.guard import Call, Guard
from vouch.replay import MemoryNonceTracker, RedisNonceTracker
from vouch.verifier import REASON_REPLAYED, Verifier, remember_once, replay_identity

ACTION, RESOURCE = "read_events", "calendar/work"


def _signed(signer, valid_seconds: int = 60) -> str:
    intent = {"action": ACTION, "target": "calendar", "resource": RESOURCE}
    return json.dumps(signer.sign(intent, valid_seconds=valid_seconds))


def _guard(did: str, skew: int, store, at: datetime) -> Guard:
    return Guard(
        policy(
            {"issuers": [did]},
            [allow_all()],
            checks={"revocation": False},
            credential={"clockSkew": f"{skew}s"},
        ),
        replay_store=store,
        clock=lambda: at,
    )


def _until(credential: str) -> datetime:
    return timefmt.parse_protocol_time(json.loads(credential)["validUntil"])


def _from(credential: str) -> datetime:
    return timefmt.parse_protocol_time(json.loads(credential)["validFrom"])


@pytest.mark.parametrize("late", [1, 30, 119, 120])
def test_a_credential_used_at_a_strict_guard_stays_used_at_a_lenient_one(late):
    did, signer = identity()
    store = MemoryNonceTracker()
    cred = _signed(signer)
    strict = _guard(did, 0, store, _from(cred) + timedelta(seconds=1))
    assert strict.check(cred, Call(ACTION, RESOURCE)).allowed
    lenient = _guard(did, 120, store, _until(cred) + timedelta(seconds=late))
    refused = lenient.check(cred, Call(ACTION, RESOURCE))
    assert (refused.allowed, refused.reason) == (False, "credential already used")


def test_the_order_of_the_guards_does_not_matter():
    did, signer = identity()
    store = MemoryNonceTracker()
    cred = _signed(signer)
    lenient = _guard(did, 120, store, _until(cred) + timedelta(seconds=90))
    assert lenient.check(cred, Call(ACTION, RESOURCE)).allowed
    for skew in (0, 30, 120):
        late = _guard(did, skew, store, _from(cred) + timedelta(seconds=1))
        assert late.check(cred, Call(ACTION, RESOURCE)).reason == "credential already used"


def test_past_the_largest_skew_every_guard_refuses_it_as_expired():
    did, signer = identity()
    store = MemoryNonceTracker()
    cred = _signed(signer)
    assert _guard(did, 0, store, _from(cred)).check(cred, Call(ACTION, RESOURCE)).allowed
    after = _guard(did, 120, store, _until(cred) + timedelta(seconds=121))
    refused = after.check(cred, Call(ACTION, RESOURCE))
    assert refused.allowed is False and refused.reason != "credential already used"


def test_verifiers_that_share_a_store_agree_across_skews():
    did, signer = identity()
    store = MemoryNonceTracker()
    cred = _signed(signer)
    first = Verifier.verify(
        cred, clock_skew_seconds=0, trusted_roots=[did], replay_store=store, now=_from(cred)
    )
    assert first.valid
    again = Verifier.verify(
        cred,
        clock_skew_seconds=120,
        trusted_roots=[did],
        replay_store=store,
        now=_until(cred) + timedelta(seconds=60),
    )
    assert (again.valid, again.reason) == (False, REASON_REPLAYED)


def test_remember_once_keeps_the_credential_for_the_largest_skew():
    did, signer = identity()
    store = MemoryNonceTracker()
    cred = _signed(signer)
    assert remember_once(json.loads(cred), store, clock_skew_seconds=0) is None
    later = Verifier.verify(
        cred,
        clock_skew_seconds=120,
        trusted_roots=[did],
        replay_store=store,
        now=_until(cred) + timedelta(seconds=100),
    )
    assert (later.valid, later.reason) == (False, REASON_REPLAYED)


@pytest.mark.parametrize("skew", [0, 1, 30, 119, 120])
def test_the_keep_until_time_is_the_same_for_every_skew(skew):
    _, signer = identity()
    cred = json.loads(_signed(signer))
    key, until = replay_identity(cred, skew, _from(json.dumps(cred)))
    assert until == _until(json.dumps(cred)).timestamp() + timefmt.MAX_CLOCK_SKEW_SECONDS
    assert key == replay_identity(cred, 0, _from(json.dumps(cred)))[0]


@pytest.mark.parametrize("skew", [-1, 121, 1.5, True, "30"])
def test_a_skew_out_of_range_is_still_refused(skew):
    _, signer = identity()
    cred = json.loads(_signed(signer))
    with pytest.raises(ValueError):
        replay_identity(cred, skew, _from(json.dumps(cred)))


class _FakeRedis:
    def __init__(self) -> None:
        self.ttl = {}

    def set(self, name, value, nx=False, ex=None):
        if nx and name in self.ttl:
            return None
        self.ttl[name] = ex
        return True


def test_a_shared_redis_store_is_told_to_keep_it_for_the_largest_skew():
    did, signer = identity()
    redis = _FakeRedis()
    store = RedisNonceTracker(redis, grace_period=0)
    cred = _signed(signer, valid_seconds=60)
    start = _from(cred)
    assert _guard(did, 0, store, start).check(cred, Call(ACTION, RESOURCE)).allowed
    (ttl,) = redis.ttl.values()
    assert 60 + 120 <= ttl <= 60 + 121  # whole seconds, rounded up
    lenient = _guard(did, 120, store, _until(cred) + timedelta(seconds=30))
    assert lenient.check(cred, Call(ACTION, RESOURCE)).reason == "credential already used"


def test_a_tampered_or_replayed_credential_is_still_refused_at_both():
    did, signer = identity()
    store = MemoryNonceTracker()
    cred = _signed(signer)
    strict = _guard(did, 0, store, _from(cred))
    lenient = _guard(did, 120, store, _from(cred))
    tampered = json.loads(cred)
    tampered["credentialSubject"]["intent"]["resource"] = "calendar/home"
    assert not strict.check(json.dumps(tampered), Call(ACTION, "calendar/home")).allowed
    assert strict.check(cred, Call(ACTION, RESOURCE)).allowed
    assert lenient.check(cred, Call(ACTION, RESOURCE)).reason == "credential already used"
    assert strict.check(cred, Call(ACTION, RESOURCE)).reason == "credential already used"
    _, other = identity()
    stranger = _signed(other)
    assert not lenient.check(stranger, Call(ACTION, RESOURCE)).allowed
