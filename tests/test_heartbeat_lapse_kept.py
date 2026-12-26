"""
With `lapse_requires_reset` in enforce mode, a lapsed session is kept until
an operator resets it, for every agent.

Someone who holds the key of a lapsed agent must not get a new session for
it without that reset: not by filling the validator's room with other
agents that lapse, not by waiting, and not by piling up the agent's own
sessions. A validator under that pressure refuses new sessions of agents
that are not listed instead. Listed agents keep working as before.
"""

from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone
from typing import Any, List, Optional

import pytest

from vouch import Signer, generate_identity
from vouch.crypto import multikey
from vouch.heartbeat.lineage import LineageRegistry
from vouch.heartbeat.session import HeartbeatSession, SessionLimitError
from vouch.heartbeat.validator import (
    HeartbeatValidator,
    MemoryHeartbeatStore,
    session_key,
)

T0 = datetime(2026, 12, 26, 6, 0, 0, tzinfo=timezone.utc)
DAY = 24 * 3600.0


class Clock:
    def __init__(self, t: datetime = T0) -> None:
        self.t = t

    def __call__(self) -> datetime:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t = self.t + timedelta(seconds=seconds)


def did_key_signer() -> Signer:
    kp = generate_identity()
    raw = base64.urlsafe_b64decode(json.loads(kp.public_key_jwk)["x"] + "==")
    return Signer(
        private_key=kp.private_key_jwk, did="did:key:" + multikey.encode_ed25519_public(raw)
    )


def named_signer(did: str) -> Signer:
    kp = generate_identity()
    return Signer(private_key=kp.private_key_jwk, did=did)


class Keys:
    """Resolves the listed (non did:key) agents' keys."""

    def __init__(self) -> None:
        self.keys: dict = {}

    def add(self, signer: Signer) -> Signer:
        self.keys[signer.did] = signer.get_public_key_jwk()
        return signer

    def __call__(self, did: str) -> Any:
        return self.keys.get(did)


def validator(
    clock: Clock,
    *,
    store: Optional[MemoryHeartbeatStore] = None,
    lineage: Optional[LineageRegistry] = None,
    requires_reset: bool = True,
    keys: Optional[Keys] = None,
) -> HeartbeatValidator:
    kw: dict = {}
    if store is not None:
        kw["store"] = store
    if lineage is not None:
        kw["lineage"] = lineage
    if keys is not None:
        kw["key_resolver"] = keys
    return HeartbeatValidator(
        validator_did="did:web:v.example",
        clock=clock,
        session_lineage="enforce",
        lapse_requires_reset=requires_reset,
        **kw,
    )


def opening(session: HeartbeatSession, clock: Clock) -> dict:
    return session.build_request(now=clock()).to_dict()


def open_and_lapse(v: HeartbeatValidator, session: HeartbeatSession, clock: Clock) -> None:
    """Open a session, then send its next heartbeat too late: it lapses."""
    assert v.validate(opening(session, clock)).ok
    clock.advance(300)
    late = v.validate(session.build_request(now=clock()).to_dict())
    assert late.reasons and late.reasons[0].startswith("missed_heartbeats"), late.reasons


def follow(v: HeartbeatValidator, session: HeartbeatSession, clock: Clock) -> List[str]:
    """Start the agent's next session after its current one; the reasons."""
    session.start_new_session()
    clock.advance(1)
    return v.validate(opening(session, clock)).reasons


def lapsed_target(v: HeartbeatValidator, clock: Clock):
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    open_and_lapse(v, session, clock)
    return agent, session, session.session_id


def assert_needs_reset(v, agent, session, lapsed, clock) -> None:
    assert v.session_state(agent.did, lapsed)["lapsed"] is True
    assert follow(v, session, clock) == ["predecessor_lapsed"]
    assert v.reset_session(agent.did, lapsed) is True
    clock.advance(1)
    again = v.validate(session.retry_request(now=clock()).to_dict())
    assert again.ok, again.reasons


# ---------------------------------------------------------------------------
# Other agents that lapse never push the lapse out
# ---------------------------------------------------------------------------


def test_throwaway_agents_cannot_push_out_a_lapse():
    clock = Clock()
    store = MemoryHeartbeatStore(max_unlisted_latched=3)
    v = validator(clock, store=store)
    agent, session, lapsed = lapsed_target(v, clock)
    refused = []
    for _ in range(6):
        other = did_key_signer()
        s = HeartbeatSession(subject_did=other.did, signer=other)
        result = v.validate(opening(s, clock))
        if not result.ok:
            refused.append(result.reasons)
            continue
        clock.advance(300)
        v.validate(s.build_request(now=clock()).to_dict())
    # Two more lapses fill the room; every later new session is refused.
    assert refused == [["too_many_sessions"]] * 4
    assert session_key(agent.did, lapsed) in store.latched_sessions()
    assert_needs_reset(v, agent, session, lapsed, clock)


def test_a_full_room_still_takes_listed_agents():
    clock = Clock()
    keys = Keys()
    listed = keys.add(named_signer("did:web:listed.example"))
    store = MemoryHeartbeatStore(max_unlisted_latched=2, exempt=[listed.did])
    v = validator(clock, store=store, keys=keys)
    lapsed_target(v, clock)
    lapsed_target(v, clock)
    stranger = did_key_signer()
    s = HeartbeatSession(subject_did=stranger.did, signer=stranger)
    assert v.validate(opening(s, clock)).reasons == ["too_many_sessions"]
    mine = HeartbeatSession(subject_did=listed.did, signer=listed)
    assert v.validate(opening(mine, clock)).ok
    clock.advance(60)
    assert v.validate(mine.build_request(now=clock()).to_dict()).ok


def test_a_reset_makes_room_again():
    clock = Clock()
    store = MemoryHeartbeatStore(max_unlisted_latched=1)
    v = validator(clock, store=store)
    agent, _, lapsed = lapsed_target(v, clock)
    stranger = did_key_signer()
    s = HeartbeatSession(subject_did=stranger.did, signer=stranger)
    assert v.validate(opening(s, clock)).reasons == ["too_many_sessions"]
    v.reset_session(agent.did, lapsed)
    clock.advance(1)
    assert v.validate(s.retry_request(now=clock()).to_dict()).ok


# ---------------------------------------------------------------------------
# Waiting never clears a lapse
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("days", [1, 3, 30])
def test_waiting_never_clears_a_lapse(days):
    clock = Clock()
    v = validator(clock)
    agent, session, lapsed = lapsed_target(v, clock)
    clock.advance(days * DAY + 1)
    assert lapsed in [json.loads(k)[1] for k in v.store.latched_sessions()]
    assert_needs_reset(v, agent, session, lapsed, clock)


def test_a_broken_chain_is_kept_past_a_day_too():
    clock = Clock()
    store = MemoryHeartbeatStore(max_unlisted_latched=4)
    v = validator(clock, store=store)
    agent = did_key_signer()
    s = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert v.validate(opening(s, clock)).ok
    store.put(
        session_key(agent.did, s.session_id),
        dict(v.session_state(agent.did, s.session_id), canary_broken=True),
    )
    clock.advance(2 * DAY)
    assert v.session_state(agent.did, s.session_id)["canary_broken"] is True


# ---------------------------------------------------------------------------
# The agent's own sessions never push out its lapsed head
# ---------------------------------------------------------------------------


def test_own_sessions_never_push_out_the_lapsed_head():
    clock = Clock()
    store = MemoryHeartbeatStore(max_sessions_per_agent=2)
    v = validator(clock, store=store)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert v.validate(opening(session, clock)).ok
    for _ in range(4):  # each new session supersedes the one before
        assert follow(v, session, clock) == []
    clock.advance(300)
    late = v.validate(session.build_request(now=clock()).to_dict())
    assert late.reasons[0].startswith("missed_heartbeats")
    lapsed = session.session_id
    assert store.sessions_of(agent.did) == 2
    assert_needs_reset(v, agent, session, lapsed, clock)


def test_the_agent_cap_lets_a_superseded_latch_go_before_a_lapse():
    store = MemoryHeartbeatStore(max_sessions_per_agent=2)
    store.adopt_keep_lapses(True)
    did = "did:key:z6Mkexample"
    store.put(session_key(did, "a"), {"lapsed": True})
    store.put(session_key(did, "b"), {"superseded": True})
    store.put(session_key(did, "c"), {"lapsed": True})
    assert sorted(json.loads(k)[1] for k in store.latched_sessions()) == ["a", "c"]


# ---------------------------------------------------------------------------
# The lineage keeps the head of an agent with a kept lapse
# ---------------------------------------------------------------------------


def test_many_agents_never_push_out_the_lapsed_head():
    clock = Clock()
    lineage = LineageRegistry(max_heads=3)
    v = validator(clock, lineage=lineage)
    agent, session, lapsed = lapsed_target(v, clock)
    for _ in range(8):
        other = did_key_signer()
        s = HeartbeatSession(subject_did=other.did, signer=other)
        assert v.validate(opening(s, clock)).ok
        clock.advance(v.session_idle_seconds() + 1)  # its session is forgotten
    assert lineage.head(agent.did)["session"] == lapsed
    assert_needs_reset(v, agent, session, lapsed, clock)


# ---------------------------------------------------------------------------
# Fitting the store
# ---------------------------------------------------------------------------


def test_a_store_given_later_keeps_lapses_too():
    clock = Clock()
    v = validator(clock)
    v.store = MemoryHeartbeatStore(max_unlisted_latched=1, unlisted_latch_seconds=60)
    agent, session, lapsed = lapsed_target(v, clock)
    clock.advance(DAY)
    other = did_key_signer()
    s = HeartbeatSession(subject_did=other.did, signer=other)
    assert v.validate(opening(s, clock)).reasons == ["too_many_sessions"]
    assert_needs_reset(v, agent, session, lapsed, clock)


def test_the_usual_rules_hold_without_the_setting():
    clock = Clock()
    store = MemoryHeartbeatStore(max_unlisted_latched=1)
    v = validator(clock, store=store, requires_reset=False)
    agent, _, lapsed = lapsed_target(v, clock)
    other = did_key_signer()
    s = HeartbeatSession(subject_did=other.did, signer=other)
    open_and_lapse(v, s, clock)
    # The share holds one latch: the older one went.
    assert v.session_state(agent.did, lapsed) is None


def test_turning_the_setting_off_restores_the_usual_rules():
    clock = Clock()
    store = MemoryHeartbeatStore(max_unlisted_latched=4, unlisted_latch_seconds=60)
    v = validator(clock, store=store)
    agent, _, lapsed = lapsed_target(v, clock)
    clock.advance(120)
    assert v.session_state(agent.did, lapsed)["lapsed"] is True
    v.lapse_requires_reset = False
    v.validate({})  # fits the store again
    assert v.session_state(agent.did, lapsed) is None


def test_report_mode_keeps_the_usual_rules():
    clock = Clock()
    store = MemoryHeartbeatStore(max_unlisted_latched=1)
    v = HeartbeatValidator(
        validator_did="did:web:v.example",
        clock=clock,
        session_lineage="report",
        lapse_requires_reset=True,
        store=store,
    )
    lapsed_target(v, clock)
    other = did_key_signer()
    s = HeartbeatSession(subject_did=other.did, signer=other)
    assert v.validate(opening(s, clock)).ok


def test_the_store_refuses_new_unlisted_sessions_while_lapses_fill_their_share():
    store = MemoryHeartbeatStore(max_unlisted_latched=2)
    store.adopt_keep_lapses(True)
    for name in ("a", "b"):
        store.put(session_key("did:key:z" + name, "s"), {"lapsed": True})
    with pytest.raises(SessionLimitError):
        store.put(session_key("did:key:zc", "s"), {"lapsed": False})
    # With the usual rules, the oldest latch makes room.
    store.adopt_keep_lapses(False)
    store.put(session_key("did:key:zc", "s"), {"lapsed": False})
