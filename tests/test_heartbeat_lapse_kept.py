"""
With `lapse_requires_reset` in enforce mode, a lapsed session stays lapsed
until an operator resets it, for every agent.

A session lapses by the clock: once it has been quiet for too long, whether
or not a late heartbeat came. Someone who holds the key of a lapsed agent
must not get a new session for it without that reset: not by staying quiet,
not by waiting for the vitals service to forget, not across a restart, not by
filling the vitals service's room with other agents, and not through another
vitals service that shares its store or lineage. Interval numbers alone never
lapse a session, so they cannot fill the room. Listed agents keep working.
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
from vouch.heartbeat.session import HeartbeatSession
from vouch.heartbeat.vitals import (
    HeartbeatVitals,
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


def vitals(
    clock: Clock,
    *,
    store: Optional[MemoryHeartbeatStore] = None,
    lineage: Optional[LineageRegistry] = None,
    requires_reset: bool = True,
    keys: Optional[Keys] = None,
) -> HeartbeatVitals:
    kw: dict = {}
    if store is not None:
        kw["store"] = store
    if lineage is not None:
        kw["lineage"] = lineage
    if keys is not None:
        kw["key_resolver"] = keys
    return HeartbeatVitals(
        vitals_did="did:web:v.example",
        clock=clock,
        session_lineage="enforce",
        lapse_requires_reset=requires_reset,
        **kw,
    )


def opening(session: HeartbeatSession, clock: Clock) -> dict:
    return session.build_request(now=clock()).to_dict()


def open_and_lapse(v: HeartbeatVitals, session: HeartbeatSession, clock: Clock) -> None:
    """Open a session, then send its next heartbeat too late: it lapses."""
    assert v.validate(opening(session, clock)).ok
    clock.advance(300)
    late = v.validate(session.build_request(now=clock()).to_dict())
    assert late.reasons and late.reasons[0].startswith("missed_heartbeats"), late.reasons


def follow(v: HeartbeatVitals, session: HeartbeatSession, clock: Clock) -> List[str]:
    """Start the agent's next session after its current one; the reasons."""
    session.start_new_session()
    clock.advance(1)
    return v.validate(opening(session, clock)).reasons


def lapsed_target(v: HeartbeatVitals, clock: Clock):
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    open_and_lapse(v, session, clock)
    return agent, session, session.session_id


def assert_needs_reset(v, agent, session, lapsed, clock) -> None:
    assert follow(v, session, clock) == ["predecessor_lapsed"]
    assert v.reset_session(agent.did, lapsed) is True
    clock.advance(1)
    again = v.validate(session.retry_request(now=clock()).to_dict())
    assert again.ok, again.reasons


# ---------------------------------------------------------------------------
# A session lapses by the clock
# ---------------------------------------------------------------------------


def test_a_quiet_session_needs_a_reset_without_a_late_heartbeat():
    clock = Clock()
    v = vitals(clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert v.validate(opening(session, clock)).ok
    quiet = session.session_id
    clock.advance(v._lapse_seconds())
    assert_needs_reset(v, agent, session, quiet, clock)


def test_a_session_still_beating_may_be_followed():
    clock = Clock()
    v = vitals(clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert v.validate(opening(session, clock)).ok
    clock.advance(v._lapse_seconds() - 2)
    assert follow(v, session, clock) == []


def test_a_forgotten_session_needs_a_reset():
    clock = Clock()
    v = vitals(clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert v.validate(opening(session, clock)).ok
    first = session.session_id
    clock.advance(v.session_idle_seconds() + 10)
    assert v.session_state(agent.did, first) is None  # the store let it go
    # Neither the same session nor a next one goes on without a reset.
    resumed = v.validate(session.build_request(now=clock()).to_dict())
    assert resumed.reasons == ["session_lapsed"]
    assert follow(v, session, clock) == ["predecessor_lapsed"]
    assert v.reset_session(agent.did, first) is True
    clock.advance(1)
    assert v.validate(session.retry_request(now=clock()).to_dict()).ok


def test_a_restart_never_clears_a_lapse(tmp_path):
    clock = Clock()
    path = str(tmp_path / "lineage.jsonl")
    v = vitals(clock, lineage=LineageRegistry(path=path, background_compaction=False))
    agent, session, lapsed = lapsed_target(v, clock)
    # The vitals service restarts: its session store is gone, its lineage file is not.
    again = vitals(clock, lineage=LineageRegistry(path=path, background_compaction=False))
    assert follow(again, session, clock) == ["predecessor_lapsed"]
    again.reset_session(agent.did, lapsed)
    clock.advance(1)
    assert again.validate(session.retry_request(now=clock()).to_dict()).ok


def test_a_restart_lets_a_young_session_go_on(tmp_path):
    clock = Clock()
    path = str(tmp_path / "lineage.jsonl")
    v = vitals(clock, lineage=LineageRegistry(path=path, background_compaction=False))
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert v.validate(opening(session, clock)).ok
    clock.advance(60)
    again = vitals(clock, lineage=LineageRegistry(path=path, background_compaction=False))
    assert again.validate(session.build_request(now=clock()).to_dict()).ok


@pytest.mark.parametrize("days", [1, 3, 30])
def test_waiting_never_clears_a_lapse(days):
    clock = Clock()
    v = vitals(clock)
    agent, session, lapsed = lapsed_target(v, clock)
    clock.advance(days * DAY + 1)
    assert_needs_reset(v, agent, session, lapsed, clock)


# ---------------------------------------------------------------------------
# Interval numbers alone never lapse a session
# ---------------------------------------------------------------------------


def test_a_jump_in_interval_numbers_is_refused_and_lapses_nothing():
    clock = Clock()
    store = MemoryHeartbeatStore(max_unlisted_latched=2)
    v = vitals(clock, store=store)
    for _ in range(4):
        other = did_key_signer()
        s = HeartbeatSession(subject_did=other.did, signer=other)
        assert v.validate(opening(s, clock)).ok
        for _ in range(10):
            s.build_request(now=clock())  # numbers move on, the clock does not
        jump = v.validate(s.build_request(now=clock()).to_dict())
        assert jump.reasons == ["interval_index_ahead_of_clock:11"]
        assert v.session_state(other.did, s.session_id)["lapsed"] is False
    assert store.latched_sessions() == []
    honest = did_key_signer()
    hs = HeartbeatSession(subject_did=honest.did, signer=honest)
    assert v.validate(opening(hs, clock)).ok


def test_a_session_quiet_for_real_still_lapses():
    clock = Clock()
    v = vitals(clock)
    agent, _, lapsed = lapsed_target(v, clock)
    assert v.session_state(agent.did, lapsed)["lapsed"] is True


# ---------------------------------------------------------------------------
# Other agents never push a lapse out
# ---------------------------------------------------------------------------


def test_throwaway_agents_cannot_push_out_a_lapse():
    clock = Clock()
    store = MemoryHeartbeatStore(max_unlisted_latched=2)
    v = vitals(clock, store=store)
    agent, session, lapsed = lapsed_target(v, clock)
    for _ in range(4):
        other = did_key_signer()
        s = HeartbeatSession(subject_did=other.did, signer=other)
        open_and_lapse(v, s, clock)  # each one is taken
    assert session_key(agent.did, lapsed) not in store.latched_sessions()
    assert_needs_reset(v, agent, session, lapsed, clock)


def test_many_agents_never_push_out_a_lapsed_head():
    clock = Clock()
    lineage = LineageRegistry(max_heads=3)
    v = vitals(clock, lineage=lineage)
    agent, session, lapsed = lapsed_target(v, clock)
    for _ in range(8):
        other = did_key_signer()
        s = HeartbeatSession(subject_did=other.did, signer=other)
        v.validate(opening(s, clock))
        clock.advance(30)
    assert lineage.head(agent.did)["session"] == lapsed
    assert_needs_reset(v, agent, session, lapsed, clock)


def test_a_full_lineage_refuses_new_unlisted_agents_until_a_reset():
    clock = Clock()
    keys = Keys()
    listed = keys.add(named_signer("did:web:listed.example"))
    lineage = LineageRegistry(max_heads=2, exempt=[listed.did])
    v = vitals(clock, lineage=lineage, keys=keys)
    first, _, first_lapsed = lapsed_target(v, clock)
    lapsed_target(v, clock)
    stranger = did_key_signer()
    s = HeartbeatSession(subject_did=stranger.did, signer=stranger)
    assert v.validate(opening(s, clock)).reasons == ["too_many_sessions"]
    mine = HeartbeatSession(subject_did=listed.did, signer=listed)
    assert v.validate(opening(mine, clock)).ok
    v.reset_session(first.did, first_lapsed)
    clock.advance(1)
    assert v.validate(s.retry_request(now=clock()).to_dict()).ok


def test_agents_still_beating_make_room():
    clock = Clock()
    lineage = LineageRegistry(max_heads=2)
    v = vitals(clock, lineage=lineage)
    for _ in range(5):
        other = did_key_signer()
        s = HeartbeatSession(subject_did=other.did, signer=other)
        assert v.validate(opening(s, clock)).ok


def test_own_sessions_never_push_out_the_lapsed_head():
    clock = Clock()
    store = MemoryHeartbeatStore(max_sessions_per_agent=2)
    v = vitals(clock, store=store)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert v.validate(opening(session, clock)).ok
    for _ in range(4):  # each new session supersedes the one before
        assert follow(v, session, clock) == []
    clock.advance(300)
    late = v.validate(session.build_request(now=clock()).to_dict())
    assert late.reasons[0].startswith("missed_heartbeats")
    assert_needs_reset(v, agent, session, session.session_id, clock)


# ---------------------------------------------------------------------------
# Vitals services that share a store or a lineage
# ---------------------------------------------------------------------------


def test_a_shared_store_with_another_setting_changes_nothing():
    clock = Clock()
    store = MemoryHeartbeatStore(max_unlisted_latched=1, unlisted_latch_seconds=60)
    strict = vitals(clock, store=store)
    agent, session, lapsed = lapsed_target(strict, clock)
    loose = vitals(clock, store=store, requires_reset=False)
    other = did_key_signer()
    s = HeartbeatSession(subject_did=other.did, signer=other)
    open_and_lapse(loose, s, clock)
    clock.advance(120)
    assert strict.session_state(agent.did, lapsed) is None  # the store let it go
    assert_needs_reset(strict, agent, session, lapsed, clock)


def test_a_shared_lineage_keeps_the_heads_either_vitals_service_needs():
    clock = Clock()
    lineage = LineageRegistry(max_heads=3)
    strict = vitals(clock, lineage=lineage)
    agent, session, lapsed = lapsed_target(strict, clock)
    loose = vitals(clock, lineage=lineage, requires_reset=False)
    for _ in range(6):
        other = did_key_signer()
        s = HeartbeatSession(subject_did=other.did, signer=other)
        loose.validate(opening(s, clock))
    assert lineage.head(agent.did)["session"] == lapsed
    assert follow(strict, session, clock) == ["predecessor_lapsed"]


def test_keeping_heads_is_never_switched_off_for_a_registry():
    clock = Clock()
    lineage = LineageRegistry(max_heads=3)
    strict = vitals(clock, lineage=lineage)
    agent, session, lapsed = lapsed_target(strict, clock)
    strict.lapse_requires_reset = False
    strict.validate({})
    for _ in range(6):
        other = did_key_signer()
        s = HeartbeatSession(subject_did=other.did, signer=other)
        strict.validate(opening(s, clock))
    assert lineage.head(agent.did)["session"] == lapsed


def test_a_lineage_given_later_keeps_heads_too():
    clock = Clock()
    v = vitals(clock)
    v.lineage = LineageRegistry(max_heads=2)
    agent, session, lapsed = lapsed_target(v, clock)
    for _ in range(4):
        other = did_key_signer()
        s = HeartbeatSession(subject_did=other.did, signer=other)
        v.validate(opening(s, clock))
    assert v.lineage.head(agent.did)["session"] == lapsed


# ---------------------------------------------------------------------------
# Without the setting
# ---------------------------------------------------------------------------


def test_without_the_setting_a_quiet_session_may_be_followed():
    clock = Clock()
    v = vitals(clock, requires_reset=False)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert v.validate(opening(session, clock)).ok
    clock.advance(v.session_idle_seconds() + 10)
    assert follow(v, session, clock) == []


def test_report_mode_keeps_the_usual_rules():
    clock = Clock()
    v = HeartbeatVitals(
        vitals_did="did:web:v.example",
        clock=clock,
        session_lineage="report",
        lapse_requires_reset=True,
        lineage=LineageRegistry(max_heads=1),
    )
    for _ in range(3):
        other = did_key_signer()
        s = HeartbeatSession(subject_did=other.did, signer=other)
        open_and_lapse(v, s, clock)


# ---------------------------------------------------------------------------
# A restart keeps healthy sessions going
# ---------------------------------------------------------------------------


def restarted(v: HeartbeatVitals, clock: Clock, path: str, keys: Optional[Keys] = None):
    """The same vitals service after a restart: a new session store, the same
    lineage file."""
    store = MemoryHeartbeatStore(exempt=list(keys.keys) if keys else ())
    return vitals(
        clock,
        store=store,
        lineage=LineageRegistry(path=path, background_compaction=False),
        keys=keys,
    )


@pytest.mark.parametrize("listed", [True, False])
def test_a_restart_keeps_a_long_healthy_session_going(tmp_path, listed):
    clock = Clock()
    path = str(tmp_path / "lineage.jsonl")
    keys = Keys() if listed else None
    agent = keys.add(named_signer("did:web:a.example")) if keys else did_key_signer()
    store = MemoryHeartbeatStore(exempt=list(keys.keys) if keys else ())
    lineage = LineageRegistry(path=path, background_compaction=False)
    v = vitals(clock, store=store, lineage=lineage, keys=keys)
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert v.validate(opening(session, clock)).ok
    for _ in range(20):
        clock.advance(v.interval_seconds)
        assert v.validate(session.build_request(now=clock()).to_dict()).ok
    again = restarted(v, clock, path, keys)
    clock.advance(1)
    assert again.validate(session.build_request(now=clock()).to_dict()).ok
    assert follow(again, session, clock) == []


def test_a_session_that_had_lapsed_before_a_restart_stays_lapsed(tmp_path):
    clock = Clock()
    path = str(tmp_path / "lineage.jsonl")
    v = vitals(clock, lineage=LineageRegistry(path=path, background_compaction=False))
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert v.validate(opening(session, clock)).ok
    for _ in range(10):
        clock.advance(v.interval_seconds)
        assert v.validate(session.build_request(now=clock()).to_dict()).ok
    # Quiet: lapsed, with no late heartbeat. A restart allows the one
    # interval the journal's record of the last heartbeat may be behind.
    clock.advance(v._lapse_seconds() + v.interval_seconds)
    again = restarted(v, clock, path)
    clock.advance(1)
    assert again.validate(session.build_request(now=clock()).to_dict()).reasons == [
        "session_lapsed"
    ]
    assert follow(again, session, clock) == ["predecessor_lapsed"]


@pytest.mark.parametrize("listed", [True, False])
def test_turning_the_setting_on_keeps_beating_agents_going(tmp_path, listed):
    clock = Clock()
    path = str(tmp_path / "lineage.jsonl")
    keys = Keys() if listed else None
    agent = keys.add(named_signer("did:web:a.example")) if keys else did_key_signer()
    store = MemoryHeartbeatStore(exempt=list(keys.keys) if keys else ())
    lineage = LineageRegistry(path=path, background_compaction=False)
    v = vitals(clock, store=store, lineage=lineage, keys=keys, requires_reset=False)
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert v.validate(opening(session, clock)).ok
    for _ in range(20):
        clock.advance(v.interval_seconds)
        assert v.validate(session.build_request(now=clock()).to_dict()).ok
    again = restarted(v, clock, path, keys)  # the setting is now on
    clock.advance(1)
    assert again.validate(session.build_request(now=clock()).to_dict()).ok
    assert follow(again, session, clock) == []


def test_after_turning_the_setting_on_a_quiet_session_still_lapses(tmp_path):
    clock = Clock()
    path = str(tmp_path / "lineage.jsonl")
    lineage = LineageRegistry(path=path, background_compaction=False)
    v = vitals(clock, lineage=lineage, requires_reset=False)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert v.validate(opening(session, clock)).ok
    again = restarted(v, clock, path)
    clock.advance(again._lapse_seconds())
    assert follow(again, session, clock) == ["predecessor_lapsed"]


def test_after_a_restart_a_quiet_session_lapses_a_lapse_time_later(tmp_path):
    clock = Clock()
    path = str(tmp_path / "lineage.jsonl")
    v = vitals(clock, lineage=LineageRegistry(path=path, background_compaction=False))
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert v.validate(opening(session, clock)).ok
    clock.advance(v.interval_seconds)
    again = restarted(v, clock, path)
    clock.advance(again._lapse_seconds())
    assert follow(again, session, clock) == ["predecessor_lapsed"]


# ---------------------------------------------------------------------------
# Listed agents always have room, and one reset clears the rest
# ---------------------------------------------------------------------------


def fill_with_lapsed(v: HeartbeatVitals, clock: Clock, n: int) -> None:
    for _ in range(n):
        other = did_key_signer()
        assert v.validate(opening(HeartbeatSession(subject_did=other.did, signer=other), clock)).ok
    clock.advance(v._lapse_seconds() + 1)


def test_a_listed_agent_is_never_turned_away_by_a_full_room():
    clock = Clock()
    keys = Keys()
    listed = keys.add(named_signer("did:web:listed.example"))
    # Listed to the session store only: the lineage was not told.
    v = vitals(
        clock,
        store=MemoryHeartbeatStore(exempt=[listed.did]),
        lineage=LineageRegistry(max_heads=3),
        keys=keys,
    )
    fill_with_lapsed(v, clock, 3)
    stranger = did_key_signer()
    s = HeartbeatSession(subject_did=stranger.did, signer=stranger)
    assert v.validate(opening(s, clock)).reasons == ["too_many_sessions"]
    mine = HeartbeatSession(subject_did=listed.did, signer=listed)
    assert v.validate(opening(mine, clock)).ok
    clock.advance(v.interval_seconds)
    assert v.validate(mine.build_request(now=clock()).to_dict()).ok


def test_one_reset_clears_every_unlisted_lapse_and_nothing_else():
    clock = Clock()
    keys = Keys()
    listed = keys.add(named_signer("did:web:listed.example"))
    lineage = LineageRegistry(max_heads=3, exempt=[listed.did])
    v = vitals(clock, lineage=lineage, keys=keys)
    mine = HeartbeatSession(subject_did=listed.did, signer=listed)
    assert v.validate(opening(mine, clock)).ok
    fill_with_lapsed(v, clock, 2)
    beating = did_key_signer()
    bs = HeartbeatSession(subject_did=beating.did, signer=beating)
    assert v.validate(opening(bs, clock)).ok
    cleared = v.reset_unlisted_lapsed()
    assert len(cleared) == 2
    assert {did for did, _ in cleared}.isdisjoint({listed.did, beating.did})
    assert lineage.head(listed.did) is not None  # the listed agent's lapse waits
    assert lineage.head(beating.did) is not None  # a session still beating stays
    assert follow(v, mine, clock) == ["predecessor_lapsed"]
    # The room is free again for new agents.
    for _ in range(2):
        other = did_key_signer()
        assert v.validate(opening(HeartbeatSession(subject_did=other.did, signer=other), clock)).ok


def test_a_full_room_takes_new_agents_again_after_the_bulk_reset():
    clock = Clock()
    v = vitals(clock, lineage=LineageRegistry(max_heads=2))
    fill_with_lapsed(v, clock, 2)
    stranger = did_key_signer()
    s = HeartbeatSession(subject_did=stranger.did, signer=stranger)
    assert v.validate(opening(s, clock)).reasons == ["too_many_sessions"]
    assert len(v.reset_unlisted_lapsed()) == 2
    clock.advance(1)
    assert v.validate(s.retry_request(now=clock()).to_dict()).ok


def test_the_bulk_reset_does_nothing_without_the_setting():
    clock = Clock()
    v = vitals(clock, requires_reset=False)
    lapsed_target(v, clock)
    assert v.reset_unlisted_lapsed() == []


# ---------------------------------------------------------------------------
# Over HTTP
# ---------------------------------------------------------------------------

TOKEN = "test-only-operator-token"  # test value, not a secret


def http_vitals(tmp_path, monkeypatch, *flags):
    from fastapi.testclient import TestClient

    from _vitals_args import parse_vitals_args
    from vouch.keys import KeyManager
    from vouch.servers.vitals import server as vitals_server

    keys_dir = tmp_path / "keys"
    keys_dir.mkdir()
    orig = KeyManager.__init__
    monkeypatch.setattr(
        KeyManager, "__init__", lambda self, key_dir=str(keys_dir): orig(self, str(keys_dir))
    )
    for name in (
        "VOUCH_ED25519_SEED",
        "VOUCH_PRIVATE_KEY",
        "VOUCH_KEY_PASSPHRASE",
        "VOUCH_DID",
        vitals_server.VITALS_HOST_ENV,
        vitals_server.VITALS_DATA_DIR_ENV,
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(vitals_server.VITALS_REVOKE_TOKEN_ENV, TOKEN)
    args = parse_vitals_args(
        vitals_server.add_arguments,
        ["--dev", "--did", "did:web:v.example", "--data-dir", str(tmp_path / "data"), *flags],
    )
    app, _ = vitals_server.build_vitals(args)
    clock = Clock()
    app.state.coordinator.clock = clock
    return TestClient(app, base_url="http://127.0.0.1:8088"), app, clock


def test_the_bulk_reset_over_http(tmp_path, monkeypatch, caplog):
    import logging

    caplog.set_level(logging.WARNING, logger="vouch.vitals")
    client, app, clock = http_vitals(
        tmp_path, monkeypatch, "--session-lineage", "enforce", "--lapse-requires-reset"
    )
    assert "list the agents you trust" in caplog.text
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience="did:web:v.example")
    assert client.post("/heartbeat", json=session.build_request(now=clock()).to_dict()).json()["ok"]
    clock.advance(300)
    session.start_new_session()
    clock.advance(1)
    refused = client.post("/heartbeat", json=session.build_request(now=clock()).to_dict())
    assert refused.json()["reasons"] == ["predecessor_lapsed"]
    auth = {"Authorization": f"Bearer {TOKEN}"}
    body = {"unlisted_lapsed": True}
    assert client.post("/reset", json=body).status_code == 401
    for bad in ({"unlisted_lapsed": 1}, {"unlisted_lapsed": True, "did": agent.did}):
        assert client.post("/reset", json=bad, headers=auth).status_code == 400
    ok = client.post("/reset", json=body, headers=auth)
    assert ok.status_code == 200 and ok.json() == {"reset": True, "unlisted_lapsed": 1}
    clock.advance(1)
    again = client.post("/heartbeat", json=session.retry_request(now=clock()).to_dict())
    assert again.json()["ok"], again.json()


# ---------------------------------------------------------------------------
# A restart judges a session by its last heartbeat
# ---------------------------------------------------------------------------


def _beating(tmp_path, clock: Clock, max_missed: int):
    path = str(tmp_path / "lineage.jsonl")

    def start() -> HeartbeatVitals:
        return HeartbeatVitals(
            vitals_did="did:web:v.example",
            clock=clock,
            session_lineage="enforce",
            lapse_requires_reset=True,
            interval_seconds=60,
            max_missed_intervals=max_missed,
            store=MemoryHeartbeatStore(),
            lineage=LineageRegistry(path=path, background_compaction=False),
        )

    return start


@pytest.mark.parametrize("max_missed", [0, 2, 3])
@pytest.mark.parametrize("beats", [0, 1, 2, 3, 5])
def test_a_restart_never_lapses_a_session_that_kept_beating(tmp_path, max_missed, beats):
    clock = Clock()
    start = _beating(tmp_path, clock, max_missed)
    v = start()
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert v.validate(opening(session, clock)).ok
    for _ in range(beats):
        clock.advance(60)
        assert v.validate(session.build_request(now=clock()).to_dict()).ok
    lapse = v._lapse_seconds()
    # The vitals service is down for just under a lapse time, three times in
    # a row, with one heartbeat taken between restarts.
    for _ in range(3):
        clock.advance(lapse - 1)
        v = start()
        again = v.validate(session.build_request(now=clock()).to_dict())
        assert again.ok, again.reasons
    assert follow(v, session, clock) == []


@pytest.mark.parametrize("max_missed", [0, 2, 3])
@pytest.mark.parametrize("beats", [0, 1, 2, 5])
def test_a_restart_after_a_whole_lapse_time_still_needs_a_reset(tmp_path, max_missed, beats):
    clock = Clock()
    start = _beating(tmp_path, clock, max_missed)
    v = start()
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert v.validate(opening(session, clock)).ok
    for _ in range(beats):
        clock.advance(60)
        assert v.validate(session.build_request(now=clock()).to_dict()).ok
    lapsed = session.session_id
    # Quiet for a lapse time, plus the one interval the journal's record of
    # the last heartbeat may be behind it.
    clock.advance(v._lapse_seconds() + 60)
    v = start()
    assert v.validate(session.build_request(now=clock()).to_dict()).reasons == ["session_lapsed"]
    # Another restart changes nothing.
    clock.advance(1)
    v = start()
    assert follow(v, session, clock) == ["predecessor_lapsed"]
    assert v.reset_session(agent.did, lapsed) is True
    clock.advance(1)
    assert v.validate(session.retry_request(now=clock()).to_dict()).ok


def test_the_first_heartbeat_after_a_restart_is_written_down(tmp_path):
    clock = Clock()
    start = _beating(tmp_path, clock, 2)
    v = start()
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert v.validate(opening(session, clock)).ok
    clock.advance(200)
    v = start()
    assert v.validate(session.build_request(now=clock()).to_dict()).ok
    head = LineageRegistry(path=str(tmp_path / "lineage.jsonl")).head(agent.did)
    assert head is not None and head["seen"] == "2026-12-26T06:03:20Z"


# ---------------------------------------------------------------------------
# A full room answers each newcomer without asking about every head again
# ---------------------------------------------------------------------------


def _fill(lineage: LineageRegistry, n: int, prefix: str = "did:example:") -> None:
    from vouch.heartbeat.lineage import LineageDecision

    for i in range(n):
        did = f"{prefix}{i}"
        lineage.apply(did, None, LineageDecision(new_head=(f"urn:uuid:{did}", None)))


def test_a_full_room_answers_newcomers_in_flat_time():
    import time

    heads = 5_000
    lineage = LineageRegistry(max_heads=heads)
    _fill(lineage, heads)
    asked: List[str] = []

    def keep(did: str, head: dict) -> bool:
        asked.append(did)
        return True

    lineage.keep_heads_of(keep)
    took: List[float] = []
    for n in range(2_000):
        begun = time.perf_counter()
        assert lineage.room_for(f"did:example:new-{n}") is False
        took.append(time.perf_counter() - begun)
    # The first newcomer asks about each kept head once; the rest ask nothing.
    assert len(asked) == heads
    later = sorted(took[1:])
    assert later[len(later) // 2] < 0.001
    assert sum(took[1:]) < 1.0


def test_making_room_lets_go_of_the_same_head_as_before():
    from vouch.heartbeat.lineage import LineageDecision

    lineage = LineageRegistry(max_heads=50)
    _fill(lineage, 50)
    asked: List[str] = []
    beating = {f"did:example:{n}" for n in range(10, 50)}

    def keep(did: str, head: dict) -> bool:
        asked.append(did)
        return did not in beating

    lineage.keep_heads_of(keep)
    lineage.apply("did:example:new-0", None, LineageDecision(new_head=("urn:uuid:n0", None)))
    # Heads 0 to 9 are kept (lapsed); 10 is the oldest still beating.
    assert lineage.head("did:example:10") is None
    assert all(lineage.head(f"did:example:{n}") is not None for n in range(10))
    asked.clear()
    lineage.apply("did:example:new-1", None, LineageDecision(new_head=("urn:uuid:n1", None)))
    assert asked == ["did:example:11"]
    assert lineage.head("did:example:11") is None
    # A kept head that changes is asked about again when its turn comes.
    lineage.apply("did:example:0", None, LineageDecision(new_head=("urn:uuid:again", None)))
    beating.add("did:example:0")
    for n in range(12, 50):
        beating.discard(f"did:example:{n}")
    asked.clear()
    lineage.apply("did:example:new-2", None, LineageDecision(new_head=("urn:uuid:n2", None)))
    assert asked[-1] == "did:example:0"
    assert lineage.head("did:example:0") is None
    assert lineage.room_for("did:example:new-3") is False


def _journal_lines(tmp_path) -> List[dict]:
    with open(tmp_path / "lineage.jsonl", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


@pytest.mark.parametrize("spacing", [59, 45, 31])
def test_a_beating_agent_survives_a_restart_with_the_record_behind(tmp_path, spacing):
    """Heartbeats come a little faster than the interval, so the journal's
    record skips some and is up to an interval behind the last one."""
    clock = Clock()
    start = _beating(tmp_path, clock, 2)
    v = start()
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert v.validate(opening(session, clock)).ok
    for _ in range(7):
        clock.advance(spacing)
        assert v.validate(session.build_request(now=clock()).to_dict()).ok
    head = LineageRegistry(path=str(tmp_path / "lineage.jsonl")).head(agent.did)
    assert head is not None and head.get("seen") != _iso_of(clock())
    for _ in range(3):
        clock.advance(v._lapse_seconds() - 1)
        v = start()
        again = v.validate(session.build_request(now=clock()).to_dict())
        assert again.ok, again.reasons
    assert follow(v, session, clock) == []


def _iso_of(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.mark.parametrize("spacing", [1, 10, 30, 59, 60])
def test_the_journal_gets_at_most_one_line_per_agent_per_interval(tmp_path, spacing):
    clock = Clock()
    start = _beating(tmp_path, clock, 2)
    v = start()
    agents = []
    for _ in range(3):
        agent = did_key_signer()
        session = HeartbeatSession(subject_did=agent.did, signer=agent)
        assert v.validate(opening(session, clock)).ok
        agents.append((agent, session))
    before = len(_journal_lines(tmp_path))
    span = 600
    for _ in range(span // spacing):
        clock.advance(spacing)
        for _, session in agents:
            v.validate(session.build_request(now=clock()).to_dict())
    lines = _journal_lines(tmp_path)[before:]
    for agent, _ in agents:
        mine = [e for e in lines if e.get("did") == agent.did]
        assert len(mine) <= span // 60 + 1, (spacing, len(mine))
