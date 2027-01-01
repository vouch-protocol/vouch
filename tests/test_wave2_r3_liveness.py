"""Heartbeat liveness, round 3: a vitals service that missed heartbeats takes the
next one (and the scheduler moves a quorum on together), unlisted agents'
latches stay inside a bounded share for a bounded time, the scheduler learns
its vitals service only from a live pass that verifies, quorum members refuse
heartbeats dated ahead of their clock, session keys keep any two agents
apart, and the data directory lock tells "in use" from "cannot lock"."""

from __future__ import annotations

import argparse
import asyncio
import base64
import errno
import json
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import pytest

from vouch import Signer, generate_identity
from vouch.crypto import multikey
from vouch.heartbeat.session import HeartbeatError, HeartbeatRequest, HeartbeatSession
from vouch.heartbeat.scheduler import HeartbeatScheduler
from vouch.heartbeat.vitals import (
    HeartbeatStoreInterface,
    HeartbeatVitals,
    MemoryHeartbeatStore,
    session_key,
)
from vouch.heartbeat.live_pass import verify_live_pass_quorum
from vouch.credential import build_live_pass, sign_live_pass

T0 = datetime(2026, 12, 2, 6, 0, 0, tzinfo=timezone.utc)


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


def quorum_of(clock: Clock, n: int = 3, **kw: Any):
    """n vitals services run apart in quorum mode, sharing one clock."""
    signers = [did_key_signer() for _ in range(n)]
    members = [s.did for s in signers]
    vitals_services = [
        HeartbeatVitals(vitals_did=s.did, quorum_members=members, clock=clock, **kw)
        for s in signers
    ]
    return signers, vitals_services, members


def send_to(vitals_services, signers, heartbeat: Dict[str, Any], which) -> Dict[int, Any]:
    """Send one heartbeat to the vitals services at the indexes in `which`: each
    answer is a signed live pass copy, or the refusal reasons."""
    out: Dict[int, Any] = {}
    for i in which:
        result = vitals_services[i].validate(heartbeat)
        out[i] = sign_live_pass(result.live_pass, signers[i]) if result.ok else result.reasons
    return out


def beat(scheduler: HeartbeatScheduler) -> Any:
    try:
        return asyncio.run(scheduler.beat_once())
    except Exception as e:  # noqa: BLE001 - the test reads the refusal
        return str(e)


# ---------------------------------------------------------------------------
# A vitals service that missed heartbeats takes the next one
# ---------------------------------------------------------------------------


def test_a_quorum_member_that_missed_a_heartbeat_takes_the_next_one():
    clock = Clock()
    signers, vitals_services, members = quorum_of(clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=members)
    first = send_to(
        vitals_services, signers, session.build_request(now=clock()).to_dict(), (0, 1, 2)
    )
    assert all(isinstance(v, dict) for v in first.values())
    clock.advance(60)
    # Member 1 is down for this heartbeat.
    send_to(vitals_services, signers, session.build_request(now=clock()).to_dict(), (0, 2))
    clock.advance(60)
    third = send_to(
        vitals_services, signers, session.build_request(now=clock()).to_dict(), (0, 1, 2)
    )
    assert all(isinstance(v, dict) for v in third.values()), third
    # All three copies are the same live pass: the quorum counts every one.
    assert verify_live_pass_quorum(list(third.values()), members, 3, at_time=clock()) == (
        True,
        "live_pass_ok",
    )
    clock.advance(60)
    fourth = send_to(
        vitals_services, signers, session.build_request(now=clock()).to_dict(), (0, 1, 2)
    )
    assert all(isinstance(v, dict) for v in fourth.values()), fourth


def test_a_member_still_counts_the_heartbeats_it_missed():
    clock = Clock()
    signers, vitals_services, members = quorum_of(clock)
    agent = did_key_signer()
    session = HeartbeatSession(
        subject_did=agent.did, signer=agent, audience=members, earlier_reveals=4
    )
    send_to(vitals_services, signers, session.build_request(now=clock()).to_dict(), (0, 1, 2))
    for _ in range(3):  # member 1 misses three, more than max_missed_intervals (2)
        clock.advance(60)
        send_to(vitals_services, signers, session.build_request(now=clock()).to_dict(), (0, 2))
    clock.advance(60)
    late = send_to(
        vitals_services, signers, session.build_request(now=clock()).to_dict(), (0, 1, 2)
    )
    assert late[1] == ["missed_heartbeats:3>2"]
    assert isinstance(late[0], dict) and isinstance(late[2], dict)


def test_a_late_heartbeat_must_open_the_last_commitment_with_its_earlier_reveal():
    clock = Clock()
    vitals = HeartbeatVitals(vitals_did="did:web:v.example", clock=clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert vitals.validate(session.build_request(now=clock()).to_dict()).ok
    clock.advance(60)
    session.build_request(now=clock())  # built and never sent
    clock.advance(60)
    late = session.build_request(now=clock())
    assert late.canary_earlier_reveals is not None
    # The agent's own key signs an edited copy: only the canary check stands.
    edited = HeartbeatRequest.from_dict(late.to_dict())
    edited.canary_earlier_reveals = ["u" + "A" * 43]
    refused = vitals.validate(edited.to_dict(resign=agent))
    assert refused.reasons == ["canary_chain_broken"]
    # The chain stays broken: the genuine heartbeat no longer resumes it.
    assert vitals.validate(late.to_dict()).reasons == ["canary_chain_broken"]


def test_a_late_heartbeat_without_earlier_reveals_lapses_the_session():
    clock = Clock()
    vitals = HeartbeatVitals(vitals_did="did:web:v.example", clock=clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent, earlier_reveals=0)
    assert vitals.validate(session.build_request(now=clock()).to_dict()).ok
    session.build_request(now=clock())  # built and never sent
    clock.advance(60)
    late = session.build_request(now=clock())
    assert late.canary_earlier_reveals is None
    # The chain cannot be checked across the gap: a lapse, never a broken chain.
    assert vitals.validate(late.to_dict()).reasons == ["missed_heartbeats_unverifiable"]
    state = vitals.session_state(agent.did, session.session_id)
    assert state["lapsed"] is True and not state.get("canary_broken")


def test_a_single_vitals_takes_a_heartbeat_after_one_that_was_never_sent():
    clock = Clock()
    vitals = HeartbeatVitals(vitals_did="did:web:v.example", clock=clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert vitals.validate(session.build_request(now=clock()).to_dict()).ok
    clock.advance(60)
    session.build_request(now=clock())  # built and never sent
    clock.advance(60)
    assert vitals.validate(session.build_request(now=clock()).to_dict()).ok
    # With no missed interval allowed, the same skip lapses the session.
    strict = HeartbeatVitals(vitals_did="did:web:v.example", clock=clock, max_missed_intervals=0)
    other = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert strict.validate(other.build_request(now=clock()).to_dict()).ok
    other.build_request(now=clock())  # built and never sent
    clock.advance(30)
    assert strict.validate(other.build_request(now=clock()).to_dict()).reasons == [
        "missed_heartbeats:1>0"
    ]


@pytest.mark.parametrize(
    "earlier",
    [[], ["u" + "A" * 43] * 17, ["not-a-canary"], "u" + "A" * 43],
)
def test_earlier_reveals_must_be_a_short_list_of_canary_values(earlier):
    clock = Clock()
    vitals = HeartbeatVitals(vitals_did="did:web:v.example", clock=clock)
    agent = did_key_signer()
    req = HeartbeatSession(subject_did=agent.did, signer=agent).build_request(now=clock())
    req.canary_earlier_reveals = earlier
    result = vitals.validate(req.to_dict(resign=agent))
    assert not result.ok
    assert result.reasons[0].startswith("canary_chain_error:")


def test_earlier_reveals_setting_is_checked():
    agent = did_key_signer()
    for bad in (-1, 17, True, 1.5):
        with pytest.raises(HeartbeatError):
            HeartbeatSession(subject_did=agent.did, signer=agent, earlier_reveals=bad)


# ---------------------------------------------------------------------------
# The scheduler sends to every member and moves the quorum on together
# ---------------------------------------------------------------------------


class Fanout:
    """A submit callback that sends each heartbeat to every member and
    returns one answer per member (an exception for one that is down)."""

    def __init__(self, vitals_services, signers) -> None:
        self.vitals_services = vitals_services
        self.signers = signers
        self.down: set = set()
        self.sent: List[Dict[str, Any]] = []

    async def __call__(self, request: HeartbeatRequest) -> List[Any]:
        body = request.to_dict()
        self.sent.append(body)
        answers: List[Any] = []
        for i, v in enumerate(self.vitals_services):
            if i in self.down:
                answers.append(ConnectionError("member is down"))
                continue
            result = v.validate(body)
            if result.ok:
                live_pass = sign_live_pass(result.live_pass, self.signers[i])
                answers.append({"ok": True, "livePass": live_pass, "reasons": []})
            else:
                answers.append({"ok": False, "livePass": None, "reasons": result.reasons})
        return answers


def test_scheduler_moves_a_quorum_on_when_one_member_is_down():
    clock = Clock()
    signers, vitals_services, members = quorum_of(clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=members)
    fanout = Fanout(vitals_services, signers)
    sched = HeartbeatScheduler(
        session=session, interval_seconds=60, submit_callback=fanout, clock=clock
    )
    assert isinstance(beat(sched), dict)
    assert len(sched.latest_live_passes) == 3
    fanout.down = {1}
    for _ in range(2):
        clock.advance(60)
        assert isinstance(beat(sched), dict)
        assert len(sched.latest_live_passes) == 2
        # Each beat is a new heartbeat, never a resend of the last one.
        assert fanout.sent[-1]["interval_index"] == fanout.sent[-2]["interval_index"] + 1
    fanout.down = set()
    clock.advance(60)
    assert isinstance(beat(sched), dict)
    copies = sched.latest_live_passes
    assert len(copies) == 3
    assert verify_live_pass_quorum(copies, members, 3, at_time=clock()) == (
        True,
        "live_pass_ok",
    )


def test_scheduler_starts_a_new_session_at_every_member_when_one_latches():
    clock = Clock()
    signers, vitals_services, members = quorum_of(clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=members)
    fanout = Fanout(vitals_services, signers)
    sched = HeartbeatScheduler(
        session=session, interval_seconds=60, submit_callback=fanout, clock=clock
    )
    assert isinstance(beat(sched), dict)
    first_session = session.session_id
    fanout.down = {1}
    for _ in range(3):  # member 1 misses more than max_missed_intervals
        clock.advance(60)
        assert isinstance(beat(sched), dict)
    fanout.down = set()
    clock.advance(60)
    beat(sched)  # member 1 answers that the session lapsed there
    assert vitals_services[1].session_state(agent.did, first_session)["lapsed"] is True
    assert session.session_id != first_session
    clock.advance(60)
    assert isinstance(beat(sched), dict)
    assert fanout.sent[-1]["session_id"] == session.session_id
    assert fanout.sent[-1]["interval_index"] == 0
    copies = sched.latest_live_passes
    assert len(copies) == 3
    assert verify_live_pass_quorum(copies, members, 3, at_time=clock())[0]


def test_scheduler_resends_to_the_quorum_only_when_no_member_accepted():
    clock = Clock()
    signers, vitals_services, members = quorum_of(clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=members)
    fanout = Fanout(vitals_services, signers)
    sched = HeartbeatScheduler(
        session=session, interval_seconds=60, submit_callback=fanout, clock=clock
    )
    assert isinstance(beat(sched), dict)
    fanout.down = {0, 1, 2}
    clock.advance(60)
    assert "no vitals service accepted" in beat(sched)
    fanout.down = set()
    clock.advance(60)
    assert isinstance(beat(sched), dict)
    # The second send was the same heartbeat again.
    assert fanout.sent[-1]["interval_index"] == fanout.sent[-2]["interval_index"]


# ---------------------------------------------------------------------------
# Unlisted agents' latches: a bounded share, for a bounded time
# ---------------------------------------------------------------------------


def latch_one(vitals: HeartbeatVitals, clock: Clock, agent: Signer, sid: str) -> None:
    s = HeartbeatSession(subject_did=agent.did, signer=agent, session_id=sid)
    assert vitals.validate(s.build_request(now=clock()).to_dict()).ok
    s._interval_index = 5  # noqa: SLF001 - four intervals missed: the session lapses
    reasons = vitals.validate(s.build_request(now=clock()).to_dict()).reasons
    assert reasons[0].startswith("missed_heartbeats")


def test_unlisted_latches_take_at_most_a_quarter_of_the_room():
    clock = Clock()
    store = MemoryHeartbeatStore(max_sessions=8, clock=clock)
    vitals = HeartbeatVitals(vitals_did="did:web:v.example", clock=clock, store=store)
    agents = [did_key_signer() for _ in range(3)]
    for i, a in enumerate(agents):
        latch_one(vitals, clock, a, f"s{i}")
        clock.advance(1)
    # A quarter of 8 is 2: the oldest unlisted latch went first.
    assert len(store.latched_sessions()) == 2
    assert vitals.session_state(agents[0].did, "s0") is None
    assert vitals.session_state(agents[2].did, "s2")["lapsed"] is True


def test_many_unlisted_latches_never_lock_out_a_new_agent_or_a_listed_latch():
    clock = Clock()
    listed = did_key_signer()
    store = MemoryHeartbeatStore(max_sessions=40, clock=clock, exempt=[listed.did])
    vitals = HeartbeatVitals(vitals_did="did:web:v.example", clock=clock, store=store)
    latch_one(vitals, clock, listed, "kept")
    for i in range(60):
        latch_one(vitals, clock, did_key_signer(), f"f{i}")
    assert len(store.latched_sessions()) == 10 + 1
    newcomer = did_key_signer()
    fresh = HeartbeatSession(subject_did=newcomer.did, signer=newcomer)
    assert vitals.validate(fresh.build_request(now=clock()).to_dict()).ok
    assert vitals.session_state(listed.did, "kept")["lapsed"] is True


def test_unlisted_latches_run_out_after_a_day_and_listed_ones_never_do():
    clock = Clock()
    listed = did_key_signer()
    store = MemoryHeartbeatStore(clock=clock, exempt=[listed.did])
    vitals = HeartbeatVitals(vitals_did="did:web:v.example", clock=clock, store=store)
    unlisted = did_key_signer()
    latch_one(vitals, clock, unlisted, "u")
    latch_one(vitals, clock, listed, "l")
    clock.advance(24 * 3600 - 1)
    assert vitals.session_state(unlisted.did, "u")["lapsed"] is True
    clock.advance(1)
    assert vitals.session_state(unlisted.did, "u") is None
    again = HeartbeatSession(subject_did=unlisted.did, signer=unlisted, session_id="u")
    assert vitals.validate(again.build_request(now=clock()).to_dict()).ok
    clock.advance(30 * 24 * 3600)
    assert vitals.session_state(listed.did, "l")["lapsed"] is True
    assert store.latched_sessions() == [session_key(listed.did, "l")]


def test_store_settings_for_unlisted_latches_are_checked():
    for kw in (
        {"max_unlisted_latched": 0},
        {"max_unlisted_latched": True},
        {"unlisted_latch_seconds": 0},
    ):
        with pytest.raises(ValueError):
            MemoryHeartbeatStore(**kw)


# ---------------------------------------------------------------------------
# The scheduler learns its vitals service only from a live pass that verifies
# ---------------------------------------------------------------------------


def signed_live_pass(vitals: Signer, subject_did: str, at: datetime) -> Dict[str, Any]:
    body = build_live_pass(
        subject_did=subject_did,
        vitals_dids=[vitals.did],
        decay_lambda=0.01,
        initial_trust=1.0,
        max_ttl_seconds=3600,
        scope=["agent_actions"],
        valid_seconds=120,
        issued_at=at,
    )
    return sign_live_pass(body, vitals)


def scripted_scheduler(session: HeartbeatSession, clock: Clock, answers, **kw):
    sent: List[Dict[str, Any]] = []

    async def submit(request: HeartbeatRequest) -> Any:
        sent.append(request.to_dict())
        answer = answers[len(sent) - 1]
        return answer(request) if callable(answer) else answer

    sched = HeartbeatScheduler(
        session=session, interval_seconds=60, submit_callback=submit, clock=clock, **kw
    )
    return sched, sent


def test_scheduler_does_not_learn_from_a_live_pass_that_does_not_verify():
    clock = Clock()
    agent = did_key_signer()
    real = did_key_signer()
    stranger = did_key_signer()
    unsigned = {"type": ["VerifiableCredential", "LivePass"], "issuer": real.did}
    someone_else = signed_live_pass(real, stranger.did, clock())
    wrong_issuer = dict(signed_live_pass(stranger, agent.did, clock()), issuer=[real.did])
    for answer in (unsigned, someone_else, wrong_issuer):
        session = HeartbeatSession(subject_did=agent.did, signer=agent)
        sched, _ = scripted_scheduler(
            session, clock, [{"ok": True, "livePass": answer, "reasons": []}]
        )
        beat(sched)
        assert session.audience is None, answer


def test_scheduler_learns_from_a_live_pass_that_verifies_and_names_the_agent():
    clock = Clock()
    agent = did_key_signer()
    real = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    good = signed_live_pass(real, agent.did, clock())
    sched, _ = scripted_scheduler(session, clock, [{"ok": True, "livePass": good, "reasons": []}])
    assert isinstance(beat(sched), dict)
    assert session.audience == real.did


def test_an_ok_answer_without_a_live_pass_is_sent_again():
    # Accepted needs "ok": true and a live pass under its one name, livePass.
    clock = Clock()
    agent = did_key_signer()
    good = signed_live_pass(did_key_signer(), agent.did, clock())
    for answer in (
        {"ok": True},
        {"ok": True, "reasons": []},
        {"ok": True, "live_pass": good},
        {"ok": True, "livePass": "pass"},
        {"livePass": good},
    ):
        session = HeartbeatSession(subject_did=agent.did, signer=agent)
        sched, sent = scripted_scheduler(session, clock, [answer, answer])
        for _ in range(2):
            with pytest.raises(HeartbeatError, match="no .ok.: true with a live pass"):
                asyncio.run(sched.beat_once())
        same = [(h["session_id"], h["interval_index"]) for h in sent]
        assert same[0] == same[1], answer
        assert sched.latest_live_pass is None


def test_scheduler_learns_a_did_web_vitals_only_with_its_key():
    clock = Clock()
    agent = did_key_signer()
    web = named_signer("did:web:vitals.example.com")
    answer = {"ok": True, "livePass": signed_live_pass(web, agent.did, clock()), "reasons": []}
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    sched, _ = scripted_scheduler(session, clock, [answer])
    beat(sched)
    assert session.audience is None
    keys = {web.did: web.get_public_key_multikey()}
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    sched, _ = scripted_scheduler(session, clock, [answer], live_pass_key_resolver=keys.get)
    beat(sched)
    assert session.audience == web.did


def test_a_refused_learned_audience_is_dropped_and_the_same_heartbeat_is_resent():
    clock = Clock()
    agent = did_key_signer()
    first = did_key_signer()
    serving = HeartbeatVitals(vitals_did="did:web:serving.example", clock=clock)

    def to_serving(request: HeartbeatRequest) -> Dict[str, Any]:
        result = serving.validate(request.to_dict())
        return {
            "ok": result.ok,
            "livePass": result.live_pass,
            "reasons": result.reasons,
        }

    # The first answer comes from another vitals service (a misrouted send); every
    # later heartbeat reaches the serving vitals service.
    def misrouted(request: HeartbeatRequest) -> Dict[str, Any]:
        serving.validate(request.to_dict())
        return {
            "ok": True,
            "livePass": signed_live_pass(first, agent.did, clock()),
            "reasons": [],
        }

    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    sched, sent = scripted_scheduler(session, clock, [misrouted] + [to_serving] * 3)
    assert isinstance(beat(sched), dict)
    assert session.audience == first.did
    clock.advance(60)
    assert "audience_mismatch" in beat(sched)
    assert session.audience is None
    clock.advance(60)
    assert isinstance(beat(sched), dict)
    # The same heartbeat again, with no audience: same interval, same canary.
    assert "audience" not in sent[2]
    for name in ("interval_index", "canaryCommitment", "canaryReveal", "session_id"):
        assert sent[2][name] == sent[1][name], name


# ---------------------------------------------------------------------------
# Quorum members refuse a heartbeat dated ahead of their clock
# ---------------------------------------------------------------------------


def test_a_quorum_member_refuses_a_heartbeat_dated_more_than_two_seconds_ahead():
    clock = Clock()
    signers, vitals_services, members = quorum_of(clock, n=2)
    agent = did_key_signer()
    ahead = HeartbeatSession(subject_did=agent.did, signer=agent, audience=members)
    hb = ahead.build_request(now=clock() + timedelta(seconds=3)).to_dict()
    assert vitals_services[0].validate(hb).reasons == ["issued_at_in_future"]
    near = HeartbeatSession(subject_did=agent.did, signer=agent, audience=members)
    assert (
        vitals_services[0]
        .validate(near.build_request(now=clock() + timedelta(seconds=2)).to_dict())
        .ok
    )
    # A single vitals service keeps its own clock skew allowance.
    single = HeartbeatVitals(vitals_did="did:web:v.example", clock=clock)
    other = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert single.validate(other.build_request(now=clock() + timedelta(seconds=20)).to_dict()).ok


# ---------------------------------------------------------------------------
# Session keys keep any two agents apart
# ---------------------------------------------------------------------------


def test_agents_whose_dids_share_a_prefix_keep_their_own_sessions():
    clock = Clock()
    alice = named_signer("did:example:alice")
    other = named_signer("did:example:alice::x")
    keys = {s.did: s.get_public_key_multikey() for s in (alice, other)}
    vitals = HeartbeatVitals(
        vitals_did="did:web:v.example",
        key_resolver=keys.get,
        clock=clock,
        store=MemoryHeartbeatStore(max_sessions_per_agent=5, exempt=[alice.did, other.did]),
    )
    latch_one(vitals, clock, alice, "a1")
    for i in range(5):
        latch_one(vitals, clock, other, f"m{i}")
    assert vitals.session_state(alice.did, "a1")["lapsed"] is True
    for i in range(5):
        s = HeartbeatSession(subject_did=other.did, signer=other, session_id=f"live{i}")
        assert vitals.validate(s.build_request(now=clock()).to_dict()).ok
    s = HeartbeatSession(subject_did=alice.did, signer=alice, session_id="a2")
    assert vitals.validate(s.build_request(now=clock()).to_dict()).ok


class PlainStore(HeartbeatStoreInterface):
    """A durable-style store that keeps whatever keys it is given."""

    def __init__(self) -> None:
        self.data: Dict[str, Dict[str, Any]] = {}

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        value = self.data.get(key)
        return dict(value) if value is not None else None

    def put(self, key: str, state: Dict[str, Any]) -> None:
        self.data[key] = dict(state)

    def delete(self, key: str) -> None:
        self.data.pop(key, None)

    def known_sessions(self) -> List[str]:
        return list(self.data)


def test_a_session_kept_under_an_old_key_is_read_and_moved():
    clock = Clock()
    agent = did_key_signer()
    store = PlainStore()
    store.put(f"{agent.did}::s1", {"lapsed": True, "last_interval": 0})
    vitals = HeartbeatVitals(vitals_did="did:web:v.example", clock=clock, store=store)
    s = HeartbeatSession(subject_did=agent.did, signer=agent, session_id="s1")
    assert vitals.validate(s.build_request(now=clock()).to_dict()).reasons == ["session_lapsed"]
    assert store.known_sessions() == [session_key(agent.did, "s1")]
    assert vitals.reset_session(agent.did, "s1") is True
    assert store.known_sessions() == []


def test_an_old_key_that_could_name_two_sessions_is_never_read():
    clock = Clock()
    alice = named_signer("did:example:alice")
    store = PlainStore()
    # Written for agent "did:example:alice::x", session "s"; it reads the same
    # as agent "did:example:alice", session "x::s".
    store.put("did:example:alice::x::s", {"lapsed": True, "last_interval": 0})
    vitals = HeartbeatVitals(
        vitals_did="did:web:v.example",
        clock=clock,
        store=store,
        key_resolver={alice.did: alice.get_public_key_multikey()}.get,
    )
    s = HeartbeatSession(subject_did=alice.did, signer=alice, session_id="x::s")
    assert vitals.validate(s.build_request(now=clock()).to_dict()).ok
    assert "did:example:alice::x::s" in store.known_sessions()


# ---------------------------------------------------------------------------
# The data directory lock: "in use" only when another process holds it
# ---------------------------------------------------------------------------


@pytest.fixture
def vitals_server_module(tmp_path, monkeypatch):
    pytest.importorskip("fastapi", reason="fastapi not installed")
    from vouch.servers.vitals import server as vitals_server
    from vouch.keys import KeyManager

    keys = tmp_path / "keys"
    keys.mkdir()
    orig = KeyManager.__init__
    monkeypatch.setattr(
        KeyManager, "__init__", lambda self, key_dir=str(keys): orig(self, str(keys))
    )
    for name in (
        "VOUCH_ED25519_SEED",
        "VOUCH_PRIVATE_KEY",
        "VOUCH_KEY_PASSPHRASE",
        "VOUCH_DID",
        vitals_server.VITALS_HOST_ENV,
        vitals_server.VITALS_DATA_DIR_ENV,
        vitals_server.VITALS_REVOKE_TOKEN_ENV,
    ):
        monkeypatch.delenv(name, raising=False)
    return vitals_server


def parse(module, *argv):
    from _vitals_args import parse_vitals_args

    return parse_vitals_args(module.add_arguments, list(argv))


@pytest.mark.parametrize("code", [errno.ENOLCK, errno.EOPNOTSUPP, errno.EINVAL])
def test_a_data_dir_that_cannot_be_locked_is_refused_with_its_own_reason(
    vitals_server_module, tmp_path, monkeypatch, code
):
    import vouch.keys

    def cannot_lock(fd: int) -> None:
        raise OSError(code, "lock failed")

    monkeypatch.setattr(vouch.keys, "_try_lock", cannot_lock)
    folder = tmp_path / f"data-{code}"
    args = parse(
        vitals_server_module, "--dev", "--did", "did:web:v.example", "--data-dir", str(folder)
    )
    with pytest.raises(vitals_server_module.VitalsSetupError) as info:
        vitals_server_module.build_vitals(args)
    message = str(info.value)
    assert "cannot lock the data directory" in message
    assert "local disk" in message
    assert "in use" not in message


def test_a_data_dir_held_by_another_process_is_reported_in_use(
    vitals_server_module, tmp_path, monkeypatch
):
    import vouch.keys

    def busy(fd: int) -> None:
        raise BlockingIOError(errno.EWOULDBLOCK, "held")

    monkeypatch.setattr(vouch.keys, "_try_lock", busy)
    folder = tmp_path / "data-busy"
    args = parse(
        vitals_server_module, "--dev", "--did", "did:web:v.example", "--data-dir", str(folder)
    )
    with pytest.raises(
        vitals_server_module.VitalsSetupError,
        match="another program keeps the data directory .* locked",
    ):
        vitals_server_module.build_vitals(args)


def test_an_open_vitals_service_takes_new_agents_after_many_latches(
    vitals_server_module, tmp_path, monkeypatch
):
    from fastapi.testclient import TestClient

    monkeypatch.setattr(vitals_server_module, "_MAX_SESSIONS", 40)
    listed = did_key_signer()
    args = parse(
        vitals_server_module,
        "--dev",
        "--did",
        "did:web:v.example",
        "--accept-any-did-key",
        "--agent",
        listed.did,
        "--data-dir",
        str(tmp_path / "data-open"),
    )
    app, _ = vitals_server_module.build_vitals(args)
    clock = Clock()
    app.state.coordinator.clock = clock
    client = TestClient(app, base_url="http://127.0.0.1:8088")

    def latch_over_http(agent: Signer, sid: str) -> None:
        s = HeartbeatSession(subject_did=agent.did, signer=agent, session_id=sid)
        assert client.post("/heartbeat", json=s.build_request(now=clock()).to_dict()).json()["ok"]
        s._interval_index = 5  # noqa: SLF001
        body = client.post("/heartbeat", json=s.build_request(now=clock()).to_dict()).json()
        assert body["reasons"][0].startswith("missed_heartbeats")

    latch_over_http(listed, "kept")
    for i in range(10):
        other_agent = did_key_signer()
        for j in range(5):
            latch_over_http(other_agent, f"f{i}-{j}")
    newcomer = did_key_signer()
    fresh = HeartbeatSession(subject_did=newcomer.did, signer=newcomer)
    answer = client.post("/heartbeat", json=fresh.build_request(now=clock()).to_dict()).json()
    assert answer["ok"], answer
    status = client.get(f"/sessions/{listed.did}/kept").json()
    assert status["lapsed"] is True
