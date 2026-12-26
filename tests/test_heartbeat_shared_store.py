"""Heartbeat validators that share one session store, each with its own settings.

The store keeps a quiet session for the longest idle time any of them asks
for, whatever order they were built in. So a heartbeat replayed into a quiet
session is refused while any of them could still accept it.
"""

from __future__ import annotations

import base64
import copy
import json
from datetime import datetime, timedelta, timezone

import pytest

from vouch import Signer, generate_identity
from vouch.crypto import multikey
from vouch.heartbeat.session import HeartbeatSession
from vouch.heartbeat.validator import HeartbeatValidator, MemoryHeartbeatStore

T0 = datetime(2026, 11, 10, 17, 0, 0, tzinfo=timezone.utc)


class _Clock:
    def __init__(self, at: datetime) -> None:
        self.at = at

    def __call__(self) -> datetime:
        return self.at


def _agent() -> Signer:
    kp = generate_identity()
    raw = base64.urlsafe_b64decode(json.loads(kp.public_key_jwk)["x"] + "==")
    return Signer(
        private_key=kp.private_key_jwk, did="did:key:" + multikey.encode_ed25519_public(raw)
    )


def _validator(store, clock, skew: int, **kwargs) -> HeartbeatValidator:
    settings = {"interval_seconds": 1, "max_missed_intervals": 3}
    settings.update(kwargs)
    return HeartbeatValidator(
        validator_did="did:web:v.example",
        clock=clock,
        max_clock_skew_seconds=skew,
        store=store,
        **settings,
    )


def _build(order: str, store, clock):
    if order == "strict-first":
        strict = _validator(store, clock, 0)
        lenient = _validator(store, clock, 120)
    else:
        lenient = _validator(store, clock, 120)
        strict = _validator(store, clock, 0)
    return strict, lenient


@pytest.mark.parametrize("order", ["strict-first", "lenient-first"])
def test_store_keeps_the_longest_idle_time(order):
    store = MemoryHeartbeatStore()
    clock = _Clock(T0)
    strict, lenient = _build(order, store, clock)
    assert store._idle == lenient.session_idle_seconds()
    assert store._evict_idle == lenient.session_evict_seconds()
    assert store._idle > strict.session_idle_seconds()


@pytest.mark.parametrize("order", ["strict-first", "lenient-first"])
@pytest.mark.parametrize("later", [60, 150, 200, 230])
def test_replayed_heartbeat_is_refused_whatever_the_build_order(order, later):
    store = MemoryHeartbeatStore()
    clock = _Clock(T0)
    _strict, lenient = _build(order, store, clock)
    agent = _agent()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    beat = session.build_request(now=T0 + timedelta(seconds=110)).to_dict()
    assert lenient.validate(copy.deepcopy(beat)).ok
    clock.at = T0 + timedelta(seconds=later)
    again = lenient.validate(copy.deepcopy(beat))
    assert not again.ok


@pytest.mark.parametrize("order", ["strict-first", "lenient-first"])
def test_replay_into_the_strict_validator_is_refused_too(order):
    store = MemoryHeartbeatStore()
    clock = _Clock(T0)
    strict, lenient = _build(order, store, clock)
    agent = _agent()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    beat = session.build_request(now=T0 + timedelta(seconds=110)).to_dict()
    assert lenient.validate(copy.deepcopy(beat)).ok
    for later in (0, 150):
        clock.at = T0 + timedelta(seconds=later)
        assert not strict.validate(copy.deepcopy(beat)).ok


def test_a_tampered_heartbeat_is_still_refused():
    store = MemoryHeartbeatStore()
    clock = _Clock(T0)
    _strict, lenient = _build("strict-first", store, clock)
    agent = _agent()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    beat = session.build_request(now=T0).to_dict()
    tampered = copy.deepcopy(beat)
    tampered["interval_index"] = int(tampered.get("interval_index", 0)) + 1
    assert not lenient.validate(tampered).ok


def test_a_heartbeat_from_another_key_is_refused():
    store = MemoryHeartbeatStore()
    clock = _Clock(T0)
    _strict, lenient = _build("strict-first", store, clock)
    agent, stranger = _agent(), _agent()
    beat = HeartbeatSession(subject_did=stranger.did, signer=stranger).build_request(now=T0)
    forged = beat.to_dict()
    forged["subject_did"] = agent.did
    assert not lenient.validate(forged).ok


def test_times_given_to_the_store_are_kept_as_given():
    store = MemoryHeartbeatStore(idle_seconds=50.0, evict_idle_seconds=40.0)
    clock = _Clock(T0)
    _validator(store, clock, 0)
    _validator(store, clock, 120)
    assert store._idle == 50.0
    assert store._evict_idle == 40.0


def test_a_shorter_time_never_lowers_a_longer_one():
    store = MemoryHeartbeatStore()
    store.adopt_defaults(idle_seconds=300.0, clock=lambda: T0)
    store.adopt_defaults(idle_seconds=10.0, clock=lambda: T0)
    store.adopt_evict_seconds(200.0)
    store.adopt_evict_seconds(5.0)
    assert store._idle == 300.0
    assert store._evict_idle == 200.0


def test_one_validator_alone_is_unchanged():
    store = MemoryHeartbeatStore()
    v = _validator(store, _Clock(T0), 30)
    assert store._idle == v.session_idle_seconds()
    assert store._evict_idle == v.session_evict_seconds()
