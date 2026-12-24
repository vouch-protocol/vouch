"""Heartbeat sessions recover by themselves after a pause.

- One validator follows the same rules as a quorum: a lapse, or more refusals
  in a row than `max_missed_intervals`, starts a new session.
- `lapse_requires_reset` counts a quiet session as lapsed, with or without a
  late heartbeat.
- A heartbeat names its key the way the key is published, and every freeze
  carries a proof that checks.
- A heartbeat carries at most 10,000 actions.
- A copied process never uses the session of the process it was copied from.
- An agent that names no validator is told what to do, and the scheduler can
  ask the validator for its name.

Every clock here is a fake one. No test waits.
"""

from __future__ import annotations

import asyncio
import base64
import http.server
import json
import logging
import os
import signal
import threading
import warnings
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional

import httpx
import pytest

from vouch import Signer, generate_identity
from vouch.credential import sign_session_voucher
from vouch.crypto import data_integrity, multikey
from vouch.crypto.merkle import _encode_multibase, hash_leaf
from vouch.heartbeat import scheduler as scheduler_module
from vouch.heartbeat.lineage import (
    AgentLineageStore,
    LineageError,
    verify_equivocation_proof,
)
from vouch.heartbeat.quorum import HeartbeatQuorum, QuorumValidator
from vouch.heartbeat.scheduler import HeartbeatScheduler
from vouch.heartbeat.session import (
    MAX_ACTIONS_PER_HEARTBEAT,
    HeartbeatAgentFrozen,
    HeartbeatChainBroken,
    HeartbeatError,
    HeartbeatKeyCopySuspected,
    HeartbeatRequest,
    HeartbeatSession,
)
from vouch.heartbeat.validator import (
    HeartbeatValidator,
    MemoryHeartbeatStore,
    session_key,
)
from vouch.keys import KeyManager

T0 = datetime(2026, 12, 24, 10, 0, 0, tzinfo=timezone.utc)
MINUTE = 60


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


def answers_of(validator: Any, key: Signer, sent: Optional[List[HeartbeatRequest]] = None):
    """A submit callback that asks `validator` in this process and returns
    the answer body the service would send."""
    from vouch.servers.validator.server import _normalize

    async def submit(request: HeartbeatRequest) -> Any:
        if sent is not None:
            sent.append(request)
        result = validator.validate(request.to_dict())
        out = _normalize(result)
        if result.ok:
            out["session_voucher"] = sign_session_voucher(result.session_voucher, key)
        return out

    return submit


def scheduler_for(session: HeartbeatSession, submit: Any, clock: Clock, **kw: Any):
    kw.setdefault("learn_audience", False)
    return HeartbeatScheduler(
        session=session, interval_seconds=60, submit_callback=submit, clock=clock, **kw
    )


def beat(scheduler: HeartbeatScheduler) -> Any:
    """One beat: the voucher, or the error."""
    try:
        return asyncio.run(scheduler.beat_once())
    except Exception as e:  # noqa: BLE001 - the test reads the error
        return e


class Setup:
    """One agent and one validator, each with a clock of its own."""

    def __init__(self, tmp_path: Any = None, mode: str = "enforce", **validator_options: Any):
        self.agent, self.key = did_key_signer(), did_key_signer()
        self.agent_clock, self.clock = Clock(), Clock()
        self.validator = HeartbeatValidator(
            validator_did=self.key.did,
            clock=self.clock,
            session_lineage=mode,
            **validator_options,
        )
        self.store = (
            AgentLineageStore(self.agent.did, str(tmp_path / "lineage"), create=True)
            if tmp_path is not None
            else None
        )
        self.session = HeartbeatSession(
            subject_did=self.agent.did, signer=self.agent, lineage_store=self.store
        )
        self.sent: List[HeartbeatRequest] = []
        self.scheduler = scheduler_for(
            self.session, answers_of(self.validator, self.key, self.sent), self.agent_clock
        )

    def advance(self, seconds: float) -> None:
        self.agent_clock.advance(seconds)
        self.clock.advance(seconds)

    def beat(self, then: float = MINUTE) -> Any:
        answer = beat(self.scheduler)
        self.advance(then)
        return answer


def is_voucher(answer: Any) -> bool:
    return isinstance(answer, dict) and "SessionVoucher" in answer["type"]


# ---------------------------------------------------------------------------
# One validator: a pause
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["off", "report", "enforce"])
@pytest.mark.parametrize("minutes", [4, 5, 9])
def test_one_validator_recovers_after_a_pause(tmp_path, mode, minutes):
    s = Setup(tmp_path, mode)
    for _ in range(3):
        assert is_voucher(s.beat())
    before = s.session.session_id
    s.advance((minutes - 1) * MINUTE)
    late = s.beat()
    assert isinstance(late, HeartbeatError)
    assert "missed_heartbeats" in str(late) and "a new session starts" in str(late)
    assert s.session.session_id != before
    again = s.beat()
    assert is_voucher(again)
    assert again["credentialSubject"]["sessionId"] == s.session.session_id
    assert s.sent[-1].interval_index == 0
    assert s.sent[-1].predecessor == {"session": before}
    assert is_voucher(s.beat())


def test_a_short_pause_keeps_the_session(tmp_path):
    s = Setup(tmp_path)
    assert is_voucher(s.beat())
    before = s.session.session_id
    s.advance(2 * MINUTE)
    assert is_voucher(s.beat())
    assert s.session.session_id == before


def test_a_session_the_validator_already_called_lapsed_is_followed(tmp_path):
    s = Setup(tmp_path)
    s.beat()
    key = session_key(s.agent.did, s.session.session_id)
    s.validator.store.put(key, dict(s.validator.store.get(key), lapsed=True))
    assert "session_lapsed" in str(s.beat())
    assert is_voucher(s.beat())


def test_a_lapse_the_validator_cannot_check_is_followed():
    s = Setup(max_missed_intervals=3)
    s.session.earlier_reveals = 0
    s.beat()
    s.session.build_request(now=s.agent_clock())  # built, never sent
    s.scheduler._retry_next = False
    assert "missed_heartbeats_unverifiable" in str(s.beat())
    assert is_voucher(s.beat())


def http_refusals(validator: HeartbeatValidator, key: Signer, **app_options: Any):
    """A submit callback that posts to the real service and raises the HTTP
    client's own error for a refusal."""
    from starlette.testclient import TestClient

    from vouch.servers.validator.server import create_validator_app

    client = TestClient(create_validator_app(validator, key, **app_options))

    async def submit(request: HeartbeatRequest) -> Any:
        answer = client.post("/heartbeat", json=request.to_dict())
        answer.raise_for_status()
        return answer.json()

    return submit


def test_a_lapse_is_read_from_an_http_error(tmp_path, caplog):
    s = Setup(tmp_path)
    s.scheduler.submit_callback = http_refusals(s.validator, s.key)
    assert is_voucher(s.beat())
    s.advance(4 * MINUTE)
    with caplog.at_level(logging.WARNING, logger="vouch.heartbeat"):
        late = s.beat()
    assert isinstance(late, httpx.HTTPStatusError)  # the callback's own error
    assert "a new session starts at the next heartbeat" in caplog.text
    assert is_voucher(s.beat())


def test_a_lapse_in_a_quorum_run_in_one_process_is_followed(tmp_path):
    s = Setup(tmp_path)
    others = [did_key_signer() for _ in range(2)]
    quorum = HeartbeatQuorum(
        validators=[QuorumValidator(s.validator)]
        + [QuorumValidator(HeartbeatValidator(validator_did=o.did, clock=s.clock)) for o in others],
        threshold=2,
    )
    s.scheduler.submit_callback = http_refusals(quorum, s.key)
    assert is_voucher(s.beat())
    s.advance(4 * MINUTE)
    late = s.beat()
    assert isinstance(late, httpx.HTTPStatusError)
    assert is_voucher(s.beat())


# ---------------------------------------------------------------------------
# One validator: refusals in a row
# ---------------------------------------------------------------------------


def test_a_clock_that_jumped_ahead_once_recovers(tmp_path):
    s = Setup(tmp_path)
    for _ in range(2):
        assert is_voucher(s.beat())
    before = s.session.session_id
    s.agent_clock.advance(86400)
    assert "issued_at_in_future" in str(beat(s.scheduler))
    s.agent_clock.advance(-86400)
    s.advance(MINUTE)
    second = s.beat()
    assert "issued_at_in_future" in str(second) and s.session.session_id == before
    third = s.beat()
    assert "a new session starts" in str(third) and s.session.session_id != before
    assert is_voucher(s.beat())
    assert s.sent[-1].issued_at == s.agent_clock() - timedelta(seconds=MINUTE)


@pytest.mark.parametrize("wrong_for", [1, 3, 25])
def test_a_first_heartbeat_sent_with_a_wrong_clock_recovers(tmp_path, wrong_for):
    s = Setup(tmp_path)
    assert is_voucher(s.beat())
    s.session.start_new_session()  # the agent starts again while its clock is wrong
    s.scheduler._retry_next = False
    s.agent_clock.advance(86400)
    for _ in range(wrong_for):
        assert "issued_at_in_future" in str(s.beat())
    s.agent_clock.advance(-86400)
    answers = [s.beat() for _ in range(4)]
    assert is_voucher(answers[-1]), answers


def test_a_clock_that_stays_wrong_does_not_use_up_sessions(tmp_path):
    s = Setup(tmp_path)
    assert is_voucher(s.beat())
    before = s.session.session_id
    s.clock.advance(-3600)  # the validator's clock is wrong, not the agent's
    for _ in range(6):
        assert "issued_at_in_future" in str(s.beat())
    # A new session would carry the same date, so none is started.
    assert s.session.session_id == before
    s.clock.advance(3600)
    assert "missed_heartbeats" in str(s.beat())
    assert is_voucher(s.beat())


def test_a_quorum_member_with_a_wrong_clock_uses_up_no_sessions():
    clock, behind = Clock(), Clock(T0 - timedelta(hours=1))
    keys = [did_key_signer() for _ in range(3)]
    members = [k.did for k in keys]
    asks = [
        answers_of(HeartbeatValidator(validator_did=k.did, quorum_members=members, clock=c), k)
        for k, c in zip(keys, (clock, clock, behind))
    ]
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=members)

    async def submit(request: HeartbeatRequest) -> Any:
        return [await ask(request) for ask in asks]

    scheduler = scheduler_for(session, submit, clock)
    first = session.session_id
    for _ in range(9):
        assert is_voucher(beat(scheduler))
        clock.advance(60)
        behind.advance(60)
    assert session.session_id == first and session.interval_index == 9


@pytest.mark.parametrize("missed", [0, 1, 2, 4])
def test_refusals_in_a_row_are_counted_to_the_limit(missed):
    s = Setup()
    s.scheduler.max_missed_intervals = missed
    first = s.session.session_id

    async def refuse(request: HeartbeatRequest) -> Any:
        return {"ok": False, "reasons": ["some_reason"]}

    s.scheduler.submit_callback = refuse
    for _ in range(missed):
        assert "a new session" not in str(s.beat())
        assert s.session.session_id == first
    assert "a new session starts" in str(s.beat())
    assert s.session.session_id != first


def test_an_accepted_heartbeat_starts_the_count_again():
    s = Setup()
    good = s.scheduler.submit_callback
    first = s.session.session_id

    async def refuse(request: HeartbeatRequest) -> Any:
        return {"ok": False, "reasons": ["some_reason"]}

    for _ in range(4):
        s.scheduler.submit_callback = refuse
        for _ in range(2):
            assert isinstance(s.beat(then=20), HeartbeatError)
        s.scheduler.submit_callback = good
        assert is_voucher(s.beat(then=20))
    assert s.session.session_id == first


@pytest.mark.parametrize("answer", ["raises", "timeout", "error_page"])
def test_a_validator_that_cannot_be_reached_is_not_a_refusal(answer):
    s = Setup()
    good = s.scheduler.submit_callback
    assert is_voucher(s.beat(then=1))
    first = s.session.session_id

    async def broken(request: HeartbeatRequest) -> Any:
        if answer == "raises":
            raise ConnectionError("no route")
        if answer == "timeout":
            raise asyncio.TimeoutError()
        page = httpx.Response(502, text="<html>bad gateway</html>")
        page.request = httpx.Request("POST", "https://validator.example/heartbeat")
        page.raise_for_status()

    s.scheduler.submit_callback = broken
    for _ in range(9):
        assert isinstance(s.beat(then=10), Exception)
    assert s.session.session_id == first
    s.scheduler.submit_callback = good
    assert is_voucher(s.beat())


@pytest.mark.parametrize("beats", [4, 12, 40])
@pytest.mark.parametrize("mode", ["report", "enforce"])
def test_the_session_chain_stays_whole_through_a_long_refusal(tmp_path, mode, beats):
    """However long a validator refuses, the next session it takes still
    links to the one it took last."""
    s = Setup(tmp_path, mode)
    good = s.scheduler.submit_callback
    assert is_voucher(s.beat())

    async def refuse(request: HeartbeatRequest) -> Any:
        return {"ok": False, "reasons": ["revocation_unavailable"]}

    s.scheduler.submit_callback = refuse
    for _ in range(beats):
        assert isinstance(s.beat(), HeartbeatError)
    s.scheduler.submit_callback = good
    answers = [s.beat() for _ in range(3)]
    assert is_voucher(answers[-1]), answers
    assert not s.validator.lineage.equivocations(s.agent.did)


# ---------------------------------------------------------------------------
# What must never start a new session by itself
# ---------------------------------------------------------------------------


def copy_of(session: HeartbeatSession, agent: Signer) -> HeartbeatSession:
    """A second holder of the key that continues the same session."""
    copy = HeartbeatSession(subject_did=agent.did, signer=agent, session_id=session.session_id)
    copy._interval_index = session.interval_index
    copy.chain._pending_secret = session.chain._pending_secret
    copy.chain._started = session.chain._started
    copy._sent_reveals = list(session._sent_reveals)
    return copy


def test_a_broken_chain_is_reported_and_never_restarted(tmp_path):
    s = Setup(tmp_path)
    assert is_voucher(s.beat())
    before = s.session.session_id
    other = copy_of(s.session, s.agent)
    assert s.validator.validate(other.build_request(now=s.clock()).to_dict()).ok
    for _ in range(6):
        assert isinstance(s.beat(), HeartbeatChainBroken)
    assert s.session.session_id == before


def test_a_broken_chain_in_a_quorum_run_in_one_process_is_never_restarted(tmp_path):
    s = Setup(tmp_path)
    second = did_key_signer()
    quorum = HeartbeatQuorum(
        validators=[
            QuorumValidator(s.validator),
            QuorumValidator(HeartbeatValidator(validator_did=second.did, clock=s.clock)),
        ],
        threshold=2,
    )
    s.scheduler.submit_callback = http_refusals(quorum, s.key)
    assert is_voucher(s.beat())
    before = s.session.session_id
    other = copy_of(s.session, s.agent)
    assert quorum.validate(other.build_request(now=s.clock()).to_dict()).ok
    for _ in range(6):
        answer = s.beat()
        assert isinstance(answer, HeartbeatError) and "canary chain is broken" in str(answer)
    assert s.session.session_id == before


def test_the_choice_to_restart_after_a_broken_chain_counts_for_one_validator(tmp_path):
    s = Setup(tmp_path, "report")
    s.scheduler.restart_on_broken_chain = True
    assert is_voucher(s.beat())
    other = copy_of(s.session, s.agent)
    assert s.validator.validate(other.build_request(now=s.clock()).to_dict()).ok
    assert "canary_chain_broken" in str(s.beat())
    assert is_voucher(s.beat())


@pytest.mark.parametrize("reason", ["stale_interval_index:1<= last=4", "agent_frozen"])
def test_an_answer_about_a_copied_key_never_starts_a_session(reason):
    s = Setup()
    before = s.session.session_id

    async def refuse(request: HeartbeatRequest) -> Any:
        return {"ok": False, "reasons": [reason]}

    s.scheduler.submit_callback = refuse
    for _ in range(8):
        assert isinstance(s.beat(), HeartbeatError)
    assert s.session.session_id == before


def test_a_frozen_agent_stays_frozen_through_the_scheduler(tmp_path):
    s = Setup(tmp_path)
    assert is_voucher(s.beat())
    first = s.session.session_id
    thief = HeartbeatSession(
        subject_did=s.agent.did, signer=s.agent, predecessor={"session": first}
    )
    assert s.validator.validate(thief.build_request(now=s.clock()).to_dict()).ok
    assert "session_superseded" in str(s.beat())
    for _ in range(8):
        answer = s.beat()
        assert isinstance(answer, HeartbeatAgentFrozen)
        assert answer.verdict == "key_copy_proven"


# ---------------------------------------------------------------------------
# lapse_requires_reset
# ---------------------------------------------------------------------------


def test_a_broken_chain_that_went_quiet_is_still_told_apart_from_a_lapse(tmp_path):
    """The agent hears of the second copy, whatever was sent in between."""
    s = reset_setup(tmp_path)
    assert is_voucher(s.beat())
    other = copy_of(s.session, s.agent)
    assert s.validator.validate(other.build_request(now=s.clock()).to_dict()).ok
    assert isinstance(s.beat(), HeartbeatChainBroken)
    s.advance(20 * MINUTE)
    stranger = HeartbeatSession(
        subject_did=s.agent.did, signer=s.agent, predecessor={"session": s.session.session_id}
    )
    opening = stranger.build_request(now=s.clock()).to_dict()
    assert s.validator.validate(opening).reasons == ["predecessor_lapsed"]
    assert isinstance(s.beat(), HeartbeatChainBroken)


def reset_setup(tmp_path: Any, **kw: Any) -> Setup:
    return Setup(tmp_path, lapse_requires_reset=True, **kw)


@pytest.mark.parametrize("minutes", [4, 5, 9, 10, 11, 20, 1440, 100_000])
@pytest.mark.parametrize("touch", [False, True])
def test_a_quiet_session_counts_as_lapsed(tmp_path, minutes, touch):
    s = reset_setup(tmp_path)
    s.validator.store = MemoryHeartbeatStore(exempt=[s.agent.did])
    s.validator.__post_init__()
    assert is_voucher(s.beat(then=0))
    first = s.session.session_id
    s.advance(minutes * MINUTE)
    if touch:
        late = s.session.build_request(now=s.agent_clock()).to_dict()
        reasons = s.validator.validate(late).reasons
        assert reasons[0].startswith("missed_heartbeats") or reasons == ["session_lapsed"]
    s.session.start_new_session()
    opening = s.session.build_request(now=s.agent_clock())
    assert s.validator.validate(opening.to_dict()).reasons == ["predecessor_lapsed"]
    # The same session, going on as if nothing happened, is refused too.
    assert s.validator.session_state(s.agent.did, first)["lapsed"] is True
    # Only the operator's reset opens the way.
    assert s.validator.reset_session(s.agent.did, first) is True
    again = s.session.retry_request(now=s.agent_clock())
    assert s.validator.validate(again.to_dict()).ok


def test_a_quiet_session_cannot_go_on_after_the_idle_time(tmp_path):
    s = reset_setup(tmp_path)
    assert is_voucher(s.beat(then=0))
    s.advance(20 * MINUTE)
    late = s.session.build_request(now=s.agent_clock()).to_dict()
    assert s.validator.validate(late).reasons == ["session_lapsed"]


@pytest.mark.parametrize("minutes", [1, 2, 3])
def test_a_session_that_is_not_yet_lapsed_may_be_followed(tmp_path, minutes):
    s = reset_setup(tmp_path)
    assert is_voucher(s.beat(then=0))
    s.advance(minutes * MINUTE)
    s.session.start_new_session()
    assert s.validator.validate(s.session.build_request(now=s.agent_clock()).to_dict()).ok


def test_without_the_setting_a_quiet_session_may_be_followed(tmp_path):
    for minutes in (5, 20):
        s = Setup(tmp_path / str(minutes))
        assert is_voucher(s.beat(then=0))
        s.advance(minutes * MINUTE)
        s.session.start_new_session()
        assert s.validator.validate(s.session.build_request(now=s.agent_clock()).to_dict()).ok


def test_the_scheduler_waits_for_the_operator_and_then_goes_on(tmp_path):
    s = reset_setup(tmp_path)
    assert is_voucher(s.beat())
    first = s.session.session_id
    s.advance(5 * MINUTE)
    assert "missed_heartbeats" in str(s.beat())
    follower = s.session.session_id
    for _ in range(15):
        text = str(s.beat())
        assert "predecessor_lapsed" in text and first in text and "POST /reset" in text
    assert s.session.session_id == follower
    s.validator.reset_session(s.agent.did, first)
    assert is_voucher(s.beat())


def test_a_link_past_a_quiet_session_is_refused_too(tmp_path):
    s = reset_setup(tmp_path)
    assert is_voucher(s.beat(then=0))
    s.advance(5 * MINUTE)
    s.session.start_new_session()
    s.session.build_request(now=s.agent_clock())  # an opening the validator never saw
    s.session.start_new_session()
    opening = s.session.build_request(now=s.agent_clock())
    assert opening.lineage
    assert s.validator.validate(opening.to_dict()).reasons == ["predecessor_lapsed"]


@pytest.mark.parametrize("quiet", [5, 20])
def test_other_heartbeats_in_a_quiet_session_do_not_change_that_it_lapsed(tmp_path, quiet):
    s = reset_setup(tmp_path)
    assert is_voucher(s.beat())
    assert is_voucher(s.beat(then=0))
    first = s.session.session_id
    s.advance(quiet * MINUTE)
    # Heartbeats for intervals the validator already has, dated now.
    for interval in (0, 1):
        other = HeartbeatSession(subject_did=s.agent.did, signer=s.agent, session_id=first)
        other.build_request(now=s.clock())
        other._interval_index = interval
        request = other.build_request(now=s.clock()).to_dict()
        assert not s.validator.validate(request).ok
    before = s.validator.session_state(s.agent.did, first)
    s.session.start_new_session()
    opening = s.session.build_request(now=s.agent_clock()).to_dict()
    assert s.validator.validate(opening).reasons == ["predecessor_lapsed"]
    # What the validator said of that session stays as it was.
    assert s.validator.session_state(s.agent.did, first) == before
    if quiet == 5:
        assert before["canary_broken"] is True and before["evidence"]


def test_report_mode_only_warns_about_a_quiet_session(tmp_path):
    s = reset_setup(tmp_path, mode="report")
    assert is_voucher(s.beat(then=0))
    s.advance(5 * MINUTE)
    s.session.start_new_session()
    result = s.validator.validate(s.session.build_request(now=s.agent_clock()).to_dict())
    assert result.ok and result.warnings == ["predecessor_lapsed"]


def test_an_agent_at_its_session_limit_cannot_push_its_lapse_out(tmp_path):
    s = reset_setup(
        tmp_path, store=MemoryHeartbeatStore(max_sessions_per_agent=1), interval_seconds=60
    )
    assert is_voucher(s.beat(then=0))
    first = s.session.session_id
    s.advance(20 * MINUTE)
    stranger = HeartbeatSession(subject_did=s.agent.did, signer=s.agent)
    for _ in range(3):
        stranger.start_new_session()
        opening = stranger.build_request(now=s.agent_clock()).to_dict()
        assert not s.validator.validate(opening).ok
    assert s.validator.session_state(s.agent.did, first)["lapsed"] is True


def test_the_store_turns_quiet_sessions_into_lapsed_ones_only_when_told():
    for keep in (False, True):
        clock = Clock()
        store = MemoryHeartbeatStore(idle_seconds=600, clock=clock, lapse_when_idle=keep)
        state = {"last_interval": 0, "lapsed": False}
        for name in ("a", "b"):
            store.put(session_key("did:web:x.example", name), dict(state))
        clock.advance(600)
        got = store.get(session_key("did:web:x.example", "a"))
        assert (got is not None and got["lapsed"] is True) is keep
        assert len(store.known_sessions()) == (2 if keep else 0)
        assert len(store.latched_sessions()) == (2 if keep else 0)


def test_agents_that_are_not_listed_share_the_room_for_lapsed_sessions():
    clock = Clock()
    store = MemoryHeartbeatStore(
        idle_seconds=600,
        clock=clock,
        lapse_when_idle=True,
        max_unlisted_latched=3,
        exempt=["did:web:listed.example"],
    )
    store.put(session_key("did:web:listed.example", "s"), {"lapsed": False})
    for i in range(10):
        store.put(session_key(f"did:web:a{i}.example", "s"), {"lapsed": False})
    clock.advance(601)
    assert len(store.latched_sessions()) == 4
    clock.advance(2 * 86400)
    assert store.latched_sessions() == [session_key("did:web:listed.example", "s")]


def test_the_service_passes_the_setting_to_its_store(tmp_path, monkeypatch):
    from _validator_args import parse_validator_args

    from vouch.servers.validator import server

    init = KeyManager.__init__
    monkeypatch.setattr(
        KeyManager, "__init__", lambda self, key_dir="": init(self, str(tmp_path / "keys"))
    )
    agent = did_key_signer()
    args = parse_validator_args(
        server.add_arguments,
        ["--dev", "--did", "did:web:validator.example.com", "--agent", agent.did]
        + ["--data-dir", str(tmp_path / "data")]
        + ["--session-lineage", "enforce", "--lapse-requires-reset"],
    )
    app, name = server.build_validator(args)
    validator = app.state.coordinator
    clock = Clock()
    validator.clock = clock
    session = HeartbeatSession(
        subject_did=agent.did, signer=agent, audience=name, predecessor="genesis"
    )
    assert validator.validate(session.build_request(now=clock()).to_dict()).ok
    first = session.session_id
    clock.advance(20 * MINUTE)
    session.start_new_session()
    opening = session.build_request(now=clock()).to_dict()
    assert validator.validate(opening).reasons == ["predecessor_lapsed"]
    assert validator.reset_session(agent.did, first) is True
    clock.advance(1)
    again = session.retry_request(now=clock()).to_dict()
    assert validator.validate(again).ok


# ---------------------------------------------------------------------------
# The published name of the key
# ---------------------------------------------------------------------------


def opening_under(agent: Signer, name: str, clock: Clock, predecessor: Any, **proof: Any):
    session = HeartbeatSession(subject_did=agent.did, signer=agent, predecessor=predecessor)
    request = session.build_request(now=clock())
    request.proof = data_integrity.build_proof(
        request.unsigned_dict(), agent._raw_priv, name, created=request.issued_at, **proof
    )
    return session, request.to_dict()


def names_of(did: str) -> Dict[str, str]:
    value = did.split(":", 2)[2]
    return {"value": f"{did}#{value}", "key-1": f"{did}#key-1"}


def test_a_heartbeat_under_a_published_name_is_taken():
    agent = did_key_signer()
    for name in names_of(agent.did).values():
        s = Setup()
        _, request = opening_under(agent, name, s.clock, "genesis")
        assert s.validator.validate(request).ok, name


@pytest.mark.parametrize("fragment", ["#x", "", "#", "#key-2", "#KEY-1", "#key-1#x", "#key-1 "])
def test_a_heartbeat_under_any_other_name_is_refused(fragment):
    s = Setup()
    _, request = opening_under(s.agent, s.agent.did + fragment, s.clock, "genesis")
    assert s.validator.validate(request).reasons == ["signature_invalid"]


def test_the_name_of_another_key_is_refused():
    s, other = Setup(), did_key_signer()
    for name in (
        f"{s.agent.did}#{other.did.split(':', 2)[2]}",
        names_of(other.did)["value"],
        names_of(other.did)["key-1"],
    ):
        _, request = opening_under(s.agent, name, s.clock, "genesis")
        assert s.validator.validate(request).reasons == ["signature_invalid"], name


def test_a_did_web_agent_keeps_the_names_of_its_document():
    kp = generate_identity()
    agent = Signer(private_key=kp.private_key_jwk, did="did:web:agent.example")
    validator = HeartbeatValidator(
        validator_did="did:web:v.example",
        clock=Clock(),
        key_resolver=lambda did: agent.get_public_key_multikey(),
    )
    _, good = opening_under(agent, "did:web:agent.example#key-1", Clock(), "genesis")
    assert validator.validate(good).ok
    _, bad = opening_under(agent, "did:web:other.example#key-1", Clock(), "genesis")
    assert validator.validate(bad).reasons == ["signature_invalid"]


@pytest.mark.parametrize("name", ["value", "key-1", "odd"])
def test_every_freeze_comes_with_a_proof_that_checks(name):
    s = Setup()
    first, opening = opening_under(s.agent, names_of(s.agent.did)["value"], s.clock, "genesis")
    assert s.validator.validate(opening).ok
    follow = {"session": first.session_id}
    _, second = opening_under(s.agent, names_of(s.agent.did)["key-1"], s.clock, follow)
    assert s.validator.validate(second).ok
    names = dict(names_of(s.agent.did), odd=s.agent.did + "#x")
    _, third = opening_under(s.agent, names[name], s.clock, follow)
    result = s.validator.validate(third)
    if name == "odd":
        assert result.reasons == ["signature_invalid"] and result.equivocation is None
        assert s.validator.lineage.frozen_keys(s.agent.did) == []
        return
    assert result.reasons == ["agent_frozen"]
    assert verify_equivocation_proof(result.equivocation, s.agent.did) == (
        True,
        "equivocation_proven",
    )


def test_a_did_web_agent_is_frozen_with_a_proof_that_checks():
    kp = generate_identity()
    agent = Signer(private_key=kp.private_key_jwk, did="did:web:agent.example")
    key = agent.get_public_key_multikey()
    clock = Clock()
    validator = HeartbeatValidator(
        validator_did="did:web:v.example",
        clock=clock,
        session_lineage="enforce",
        key_resolver=lambda did: key,
    )
    sessions = [
        HeartbeatSession(subject_did=agent.did, signer=agent, predecessor="genesis")
        for _ in range(3)
    ]
    for later in sessions[1:]:
        later.predecessor = {"session": sessions[0].session_id}
    results = [validator.validate(x.build_request(now=clock()).to_dict()) for x in sessions]
    assert [r.ok for r in results] == [True, True, False]
    assert results[2].reasons == ["agent_frozen"]
    assert verify_equivocation_proof(results[2].equivocation, "did:key:" + key)[0]


@pytest.mark.parametrize("how", ["odd name", "other purpose"])
def test_an_earlier_opening_that_would_not_check_links_nothing(how):
    s = Setup()
    first, opening = opening_under(s.agent, names_of(s.agent.did)["value"], s.clock, "genesis")
    assert s.validator.validate(opening).ok
    missed, link = opening_under(
        s.agent,
        s.agent.did + "#x" if how == "odd name" else names_of(s.agent.did)["value"],
        s.clock,
        {"session": first.session_id},
        **({} if how == "odd name" else {"proof_purpose": "authentication"}),
    )
    _, late = opening_under(
        s.agent, names_of(s.agent.did)["value"], s.clock, {"session": missed.session_id}
    )
    late["lineage"] = [link]
    assert s.validator.validate(late).reasons == ["predecessor_mismatch"]


def test_an_agent_still_reads_a_head_it_never_signed_under_any_name(tmp_path):
    """An earlier validator may show a head whose opening names the key in
    another way. The agent's key signed it, and the agent did not."""
    s = Setup(tmp_path)
    assert is_voucher(s.beat())
    _, foreign = opening_under(s.agent, s.agent.did + "#x", s.clock, "genesis")

    async def refuse(request: HeartbeatRequest) -> Any:
        head = {"session": foreign["session_id"], "opening": foreign}
        return {"ok": False, "reasons": ["predecessor_mismatch"], "lineage_head": head}

    s.scheduler.submit_callback = refuse
    assert isinstance(s.beat(), HeartbeatKeyCopySuspected)


def test_an_old_record_that_would_not_check_never_freezes_an_agent():
    """A registry may still hold an opening an earlier version took. A second
    opening beside it is refused, and nothing is frozen without a proof."""
    s = Setup()
    first, opening = opening_under(s.agent, names_of(s.agent.did)["value"], s.clock, "genesis")
    assert s.validator.validate(opening).ok
    follow = {"session": first.session_id}
    second, odd = opening_under(s.agent, s.agent.did + "#x", s.clock, follow)
    registry = s.validator.lineage
    mk = s.agent.did.split(":", 2)[2]
    text = json.dumps(odd)
    record = {"session": second.session_id, "key": mk, "opening": text}
    registry._write(
        [
            {
                "op": "succ",
                "did": s.agent.did,
                "pred": "session:" + first.session_id,
                "entry": record,
            },
            {"op": "head", "did": s.agent.did, "entry": record},
        ]
    )
    _, third = opening_under(s.agent, names_of(s.agent.did)["value"], s.clock, follow)
    result = s.validator.validate(third)
    assert result.reasons == ["predecessor_mismatch"] and result.equivocation is None
    assert registry.frozen_keys(s.agent.did) == []


# ---------------------------------------------------------------------------
# The shape of a first heartbeat
# ---------------------------------------------------------------------------


def test_a_first_heartbeat_reveals_nothing():
    s = Setup()
    request = s.session.build_request(now=s.clock())
    request.canary_reveal = request.canary_commitment
    result = s.validator.validate(request.to_dict(resign=s.agent))
    assert result.reasons[0].startswith("schema_invalid")


def test_only_a_first_heartbeat_names_a_predecessor():
    s = Setup()
    assert s.validator.validate(s.session.build_request(now=s.clock()).to_dict()).ok
    s.clock.advance(60)
    request = s.session.build_request(now=s.clock())
    request.predecessor = {"session": "urn:uuid:other"}
    result = s.validator.validate(request.to_dict(resign=s.agent))
    assert result.reasons[0].startswith("schema_invalid")


def test_a_validator_that_started_again_meets_a_session_in_the_middle():
    s = Setup()
    assert is_voucher(s.beat())
    assert is_voucher(s.beat())
    s.validator = HeartbeatValidator(
        validator_did=s.key.did,
        clock=s.clock,
        session_lineage="enforce",
        lineage=s.validator.lineage,
    )
    s.scheduler.submit_callback = answers_of(s.validator, s.key)
    assert is_voucher(s.beat())
    assert is_voucher(s.beat())


# ---------------------------------------------------------------------------
# Many actions
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "count", [MAX_ACTIONS_PER_HEARTBEAT, MAX_ACTIONS_PER_HEARTBEAT + 1, 25_001]
)
def test_many_actions_go_out_over_several_heartbeats(count):
    s = Setup()
    seen: List[str] = []
    post = http_refusals(s.validator, s.key)

    async def submit(request: HeartbeatRequest) -> Any:
        seen.extend(request.action_leaf_hashes)
        assert len(request.action_leaf_hashes) <= 10_000
        return await post(request)

    s.scheduler.submit_callback = submit
    assert is_voucher(s.beat())
    for i in range(count):
        s.session.record_action(b"action %d" % i)
    for _ in range(count // MAX_ACTIONS_PER_HEARTBEAT + 1):
        assert is_voucher(s.beat())
    assert seen == [_encode_multibase(hash_leaf(b"action %d" % i)) for i in range(count)]


def test_actions_recorded_while_it_beats_are_each_reported_once():
    s = Setup()
    threads, each = 20, 1_500

    def record(worker: int) -> None:
        for i in range(each):
            s.session.record_action(b"%d:%d" % (worker, i))

    workers = [threading.Thread(target=record, args=(n,)) for n in range(threads)]
    for worker in workers:
        worker.start()
    seen: List[str] = []
    while any(worker.is_alive() for worker in workers):
        seen.extend(s.session.build_request(now=s.clock()).action_leaf_hashes)
    for worker in workers:
        worker.join()
    while len(seen) < threads * each:
        more = s.session.build_request(now=s.clock()).action_leaf_hashes
        assert 0 < len(more) <= MAX_ACTIONS_PER_HEARTBEAT
        seen.extend(more)
    assert s.session.build_request(now=s.clock()).action_leaf_hashes == []
    assert len(set(seen)) == len(seen) == threads * each


def test_the_limit_is_the_one_the_service_has():
    from vouch.servers.validator.server import MAX_ACTION_LEAF_HASHES

    assert MAX_ACTIONS_PER_HEARTBEAT == MAX_ACTION_LEAF_HASHES


def test_a_failed_signature_keeps_every_action():
    s = Setup()
    for i in range(10_005):
        s.session.record_action(b"%d" % i)

    class Failing:
        did = s.agent.did

        def _sign_func(self, data: bytes) -> bytes:
            raise RuntimeError("the signer is away")

        def verification_method_id(self) -> str:
            return s.agent.verification_method_id()

    s.session.signer = Failing()
    with pytest.raises(RuntimeError, match="the signer is away"):
        s.session.build_request(now=s.clock())
    s.session.signer = s.agent
    assert len(s.session.build_request(now=s.clock()).action_leaf_hashes) == 10_000
    rest = s.session.build_request(now=s.clock())
    assert rest.action_leaf_hashes == [
        _encode_multibase(hash_leaf(b"%d" % i)) for i in range(10_000, 10_005)
    ]


# ---------------------------------------------------------------------------
# A copied process
# ---------------------------------------------------------------------------

needs_fork = pytest.mark.skipif(not hasattr(os, "fork"), reason="this system has no fork")


def in_a_copy(work: Callable[[], Any], meanwhile: Callable[[], Any] = lambda: None) -> Any:
    """What `work` returns, or its error as text, in a forked process. The
    first process runs `meanwhile` after the fork."""
    read, write = os.pipe()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        pid = os.fork()
    if pid == 0:  # pragma: no cover - runs in the copy
        signal.alarm(60)  # a copy that hangs ends
        try:
            try:
                out = {"ok": work()}
            except BaseException as e:  # noqa: BLE001 - sent to the test
                out = {"error": f"{type(e).__name__}: {e}"}
            os.write(write, json.dumps(out).encode())
        finally:
            os._exit(0)
    os.close(write)
    meanwhile()
    with os.fdopen(read, "rb") as handle:
        raw = handle.read()
    os.waitpid(pid, 0)
    assert raw, "the copy ended without an answer"
    return json.loads(raw)


@needs_fork
@pytest.mark.parametrize("call", ["build", "retry", "new", "beat", "opening", "drop"])
def test_a_copied_process_cannot_use_the_session(tmp_path, call):
    s = Setup(tmp_path)
    assert is_voucher(s.beat())
    before = s.session.session_id

    def work() -> Any:
        calls = {
            "build": lambda: s.session.build_request(now=s.agent_clock()),
            "retry": lambda: s.session.retry_request(now=s.agent_clock()),
            "new": s.session.start_new_session,
            "beat": lambda: asyncio.run(s.scheduler.beat_once()),
            "opening": lambda: s.session.take_opening_resend(now=s.agent_clock()),
            "drop": lambda: s.session.follow("urn:uuid:other"),
        }
        calls[call]()
        return "allowed"

    out = in_a_copy(work)
    assert out.get("error", "").startswith("HeartbeatError: this process is a copy"), out
    assert "new HeartbeatSession" in out["error"]
    # The first process goes on as if nothing happened.
    assert is_voucher(s.beat()) and s.session.session_id == before
    assert is_voucher(s.beat())


@needs_fork
def test_a_copy_refuses_even_when_a_lock_was_held_at_the_fork():
    s = Setup()
    s.session.build_request(now=s.agent_clock())
    with s.session._lock:
        out = in_a_copy(lambda: s.session.build_request(now=s.agent_clock()))
    assert out["error"].startswith("HeartbeatError: this process is a copy")


@needs_fork
def test_a_copy_with_the_same_process_id_refuses_too(monkeypatch):
    s = Setup()
    s.session.build_request(now=s.agent_clock())
    monkeypatch.setattr(os, "getpid", lambda: 1)
    session = HeartbeatSession(subject_did=s.agent.did, signer=s.agent)
    session.build_request(now=s.agent_clock())
    out = in_a_copy(lambda: session.build_request(now=s.agent_clock()))
    assert out["error"].startswith("HeartbeatError: this process is a copy")


@needs_fork
def test_a_copied_process_can_start_a_session_of_its_own():
    s = Setup(mode="report")
    assert is_voucher(s.beat())

    def work() -> Any:
        own = HeartbeatSession(subject_did=s.agent.did, signer=s.agent)
        return own.build_request(now=s.agent_clock()).session_id

    out = in_a_copy(work)
    assert out["ok"] != s.session.session_id


@needs_fork
def test_a_copied_process_cannot_write_or_release_the_history(tmp_path):
    s = Setup(tmp_path)
    assert is_voucher(s.beat())
    before = open(s.store.path, "rb").read()

    def write() -> Any:
        s.store.record_opening("urn:uuid:x", {"session_id": "urn:uuid:x"}, "d")
        return "written"

    def confirm() -> Any:
        s.store.data["pending"] = {"session_id": "urn:uuid:x"}
        s.store.confirm("urn:uuid:x")
        return "written"

    def release() -> Any:
        s.store.close()
        AgentLineageStore(s.agent.did, str(tmp_path / "lineage"))
        return "opened"

    for work in (write, confirm):
        out = in_a_copy(work)
        assert out["error"].startswith("LineageError: this process is a copy"), out
    assert "another process holds the lineage" in in_a_copy(release)["error"]
    assert open(s.store.path, "rb").read() == before
    # The first process still holds the lock.
    with pytest.raises(LineageError, match="another process holds"):
        AgentLineageStore(s.agent.did, str(tmp_path / "lineage"))


@needs_fork
def test_a_copy_goes_on_with_the_history_once_the_first_process_let_go(tmp_path):
    s = Setup(tmp_path)
    assert is_voucher(s.beat())
    head = s.session.session_id
    go_read, go_write = os.pipe()

    def work() -> Any:
        os.read(go_read, 1)  # until the first process closed its store
        store = AgentLineageStore(s.agent.did, str(tmp_path / "lineage"))
        own = HeartbeatSession(subject_did=s.agent.did, signer=s.agent, lineage_store=store)
        return own.build_request(now=s.agent_clock()).predecessor

    def let_go() -> None:
        s.store.close()
        os.write(go_write, b"x")

    result = in_a_copy(work, let_go)
    os.close(go_read)
    os.close(go_write)
    assert result == {"ok": {"session": head}}


# ---------------------------------------------------------------------------
# The validator's name
# ---------------------------------------------------------------------------


def test_a_missing_audience_says_what_to_do():
    s = Setup(require_audience=True)
    text = str(s.beat())
    assert "audience_missing" in text
    assert "GET /healthz" in text and "audience" in text and "validator_url" in text


def test_a_missing_audience_in_an_http_error_is_explained_once(caplog):
    s = Setup(require_audience=True)
    s.scheduler.submit_callback = http_refusals(s.validator, s.key)
    with caplog.at_level(logging.WARNING, logger="vouch.heartbeat"):
        for _ in range(2):
            assert isinstance(s.beat(), httpx.HTTPStatusError)
    assert caplog.text.count("GET /healthz") == 1


def test_the_service_says_which_name_to_use():
    from starlette.testclient import TestClient

    from vouch.servers.validator.server import create_validator_app

    s = Setup(require_audience=True)
    client = TestClient(create_validator_app(s.validator, s.key))
    body = s.session.build_request(now=s.agent_clock()).to_dict()
    answer = client.post("/heartbeat", json=body)
    assert answer.status_code == 422 and answer.json()["reasons"] == ["audience_missing"]
    assert s.key.did in answer.json()["help"]
    s.session.audience = s.key.did
    s.session.start_new_session()
    body = s.session.build_request(now=s.agent_clock()).to_dict()
    assert client.post("/heartbeat", json=body).status_code == 200


class Health:
    """A small web server that answers GET /healthz with `answer`."""

    def __init__(self, answer: Any, status: int = 200, headers: Optional[Dict[str, str]] = None):
        outer = self
        self.answer, self.status, self.headers = answer, status, headers or {}
        self.paths: List[str] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 - the name http.server calls
                outer.paths.append(self.path)
                raw = (
                    outer.answer
                    if isinstance(outer.answer, bytes)
                    else json.dumps(outer.answer).encode()
                )
                self.send_response(outer.status)
                for name, value in outer.headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                try:
                    self.wfile.write(raw)
                except OSError:
                    pass

            def log_message(self, *args: Any) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> "Health":
        self.thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.server.shutdown()
        self.server.server_close()


def named_setup(url: str, **kw: Any) -> Setup:
    s = Setup(require_audience=True, **kw)
    s.scheduler = scheduler_for(
        s.session,
        s.scheduler.submit_callback,
        s.agent_clock,
        learn_audience=True,
        validator_url=url,
    )
    return s


@pytest.mark.parametrize("suffix", ["", "/", "/heartbeat", "/healthz"])
def test_the_scheduler_asks_the_validator_for_its_name(suffix):
    with Health({}) as health:
        s = named_setup(health.url + suffix)
        health.answer = {"ok": True, "validator": s.key.did, "max_missed": 2}
        assert is_voucher(s.beat())
        assert is_voucher(s.beat())
    assert s.sent[0].audience == s.key.did
    assert health.paths == ["/healthz"]  # asked once


def test_the_scheduler_names_every_member_of_a_quorum():
    members = sorted(did_key_signer().did for _ in range(3))
    with Health({"ok": True, "validator": members[1], "quorum": members}) as health:
        s = named_setup(health.url)
        s.beat()
    assert s.sent[0].audience == members


def test_a_quorum_run_in_one_process_names_all_its_members():
    from starlette.testclient import TestClient

    from vouch.servers.validator.server import create_validator_app

    s, second = Setup(require_audience=True), did_key_signer()
    other = HeartbeatValidator(validator_did=second.did, clock=s.clock, require_audience=True)
    quorum = HeartbeatQuorum(
        validators=[QuorumValidator(s.validator), QuorumValidator(other)], threshold=2
    )
    body = TestClient(create_validator_app(quorum, s.key)).get("/healthz").json()
    assert body["quorum"] == [s.key.did, second.did]
    with Health(body) as health:
        scheduler = scheduler_for(
            s.session,
            http_refusals(quorum, s.key),
            s.agent_clock,
            learn_audience=True,
            validator_url=health.url,
        )
        assert "SessionVoucher" in beat(scheduler)["type"]


def test_a_name_learned_late_goes_into_the_waiting_heartbeat():
    with Health({"ok": True}, status=503) as health:
        s = named_setup(health.url)
        first = s.beat()
        assert "audience_missing" in str(first)
        commitment = s.sent[-1].canary_commitment
        health.answer, health.status = {"ok": True, "validator": s.key.did}, 200
        assert is_voucher(s.beat())
    assert s.sent[-1].canary_commitment == commitment and s.sent[-1].interval_index == 0


def test_a_name_the_validator_refused_is_not_used_again():
    wrong = did_key_signer().did
    with Health({"ok": True, "validator": wrong}) as health:
        s = named_setup(health.url)
        s.validator.require_audience = False
        assert "audience_mismatch" in str(s.beat())
        assert is_voucher(s.beat())
    assert s.sent[-1].audience is None


def test_a_validator_that_changed_its_name_is_asked_again():
    old = did_key_signer().did
    with Health({"ok": True, "validator": old}) as health:
        s = named_setup(health.url)
        assert "audience_mismatch" in str(s.beat())
        health.answer = {"ok": True, "validator": s.key.did}
        assert is_voucher(s.beat())


@pytest.mark.parametrize(
    "answer",
    [
        b"<html>hello</html>",
        b"",
        b"[" * 5000,
        b'{"ok": true, "validator": "did:web:a.example", "x": "' + b"x" * 200_000 + b'"}',
        [],
        {"ok": True, "validator": None},
        {"ok": True, "validator": "not a did"},
        {"ok": True, "validator": ["did:web:a.example"]},
        {"ok": True, "validator": "did:web:a.example", "quorum": []},
        {"ok": True, "validator": "did:web:a.example", "quorum": ["did:web:b.example"]},
        {"ok": True, "validator": "did:web:a.example", "quorum": ["did:web:a.example", 7]},
        {"ok": True, "validator": "did:web:a.example", "quorum": "did:web:a.example"},
        {"validator": "did:web:a.example"},
        {"ok": False, "validator": "did:web:a.example"},
        {
            "ok": True,
            "validator": "did:web:a.example",
            "quorum": ["did:web:a.example"] + [f"did:web:b{i}.example" for i in range(16)],
        },
    ],
)
def test_an_answer_that_names_no_validator_teaches_nothing(answer):
    with Health(answer) as health:
        s = named_setup(health.url)
        assert "audience_missing" in str(s.beat())
    assert s.session.audience is None and s.sent[0].audience is None


def test_a_redirect_is_not_followed():
    with Health({"ok": True, "validator": "did:web:elsewhere.example"}) as other:
        with Health({}, status=302, headers={"Location": other.url + "/healthz"}) as health:
            s = named_setup(health.url)
            s.beat()
        assert other.paths == []
    assert s.sent[0].audience is None


def test_a_validator_that_does_not_answer_stops_nothing():
    with Health({}) as health:
        url = health.url
    s = named_setup(url)  # nothing listens there any more
    assert "audience_missing" in str(s.beat())


@pytest.mark.parametrize(
    "url",
    [
        "http://validator.example:8088",
        "http://10.0.0.5:8088",
        "ftp://validator.example",
        "validator.example",
        "https://user:secret@validator.example",
        "https://validator.example/?a=1",
        "https://validator.example/#x",
        "https://",
        "http://127.0.0.1.example.com",
        "http://127.0.0.1:99999",
        "",
        7,
    ],
)
def test_an_address_that_cannot_be_trusted_is_refused(url):
    s = Setup()
    with pytest.raises(HeartbeatError, match="validator_url"):
        scheduler_for(s.session, s.scheduler.submit_callback, s.agent_clock, validator_url=url)


@pytest.mark.parametrize(
    "url",
    [
        "https://validator.example",
        "https://validator.example:8443/base/",
        "http://localhost:8088",
        "http://127.0.0.1:8088/heartbeat",
        "http://[::1]:8088",
        "HTTP://LOCALHOST:8088",
    ],
)
def test_the_addresses_it_takes(url):
    s = Setup()
    found = scheduler_for(
        s.session, s.scheduler.submit_callback, s.agent_clock, validator_url=url
    )._healthz
    assert found.endswith("/healthz") and found.count("/healthz") == 1
    assert "/heartbeat" not in found


def test_an_audience_of_your_own_is_never_replaced(monkeypatch):
    async def never(url: str, timeout: float) -> Any:
        raise AssertionError("asked for a name it already has")

    monkeypatch.setattr(scheduler_module, "_validator_names", never)
    s = Setup(require_audience=True)
    s.session.audience = s.key.did
    s.scheduler = scheduler_for(
        s.session,
        s.scheduler.submit_callback,
        s.agent_clock,
        learn_audience=True,
        validator_url="https://validator.example",
    )
    assert is_voucher(s.beat())
