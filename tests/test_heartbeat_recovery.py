"""Heartbeat sessions recover by themselves after a pause.

- One validator follows the same rules as a quorum: a lapse, or more refusals
  in a row than `max_missed_intervals`, starts a new session.
- `lapse_requires_reset` counts a quiet session as lapsed, with or without a
  late heartbeat.
- A heartbeat names its key the way the key is published. Every freeze it
  can prove carries a proof that checks; a freeze it cannot prove is kept
  with no proof.
- A heartbeat carries at most 10,000 actions. A session keeps every action
  that waits, as its leaf hash, and logs a warning past 40,000.
- A copied process never uses the session of the process it was copied from.
- An agent that names no validator is told what to do, and the scheduler can
  ask the validator for its name.
- A session's first heartbeat is small, and every opening a validator keeps
  can stand in a proof.
- What a heartbeat reported reaches a validator, also across a new session.
- A program that starts again while its sessions wait gets back in: the
  waiting opening is dated by the clock, names the validator of now, and is
  given up when only a new session can help.

Every clock here is a fake one, and /healthz is answered in this process,
except in test_the_scheduler_asks_a_validator_on_a_real_socket, which asks a
real socket on this machine (with a 60 second limit). No other test waits.
"""

from __future__ import annotations

import asyncio
import base64
import dataclasses
import http.server
import itertools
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

pytest.importorskip("fastapi", reason="fastapi not installed")

from vouch import Signer, generate_identity  # noqa: E402
from vouch.credential import sign_session_voucher  # noqa: E402
from vouch.crypto import data_integrity, jcs, multikey  # noqa: E402
from vouch.crypto.merkle import _encode_multibase, hash_leaf  # noqa: E402
from vouch.heartbeat import scheduler as scheduler_module  # noqa: E402
from vouch.heartbeat.lineage import (  # noqa: E402
    GENESIS,
    MAX_OPENING_BYTES,
    AgentLineageStore,
    LineageError,
    LineageRegistry,
    strip_sidecars,
    verify_equivocation_proof,
)
from vouch.heartbeat.quorum import HeartbeatQuorum, QuorumValidator  # noqa: E402
from vouch.heartbeat.scheduler import HeartbeatScheduler  # noqa: E402
from vouch.heartbeat.session import (  # noqa: E402
    MAX_ACTIONS_PER_HEARTBEAT,
    MAX_AUDIENCE,
    MAX_DID_LENGTH,
    HeartbeatAgentFrozen,
    HeartbeatChainBroken,
    HeartbeatError,
    HeartbeatKeyCopySuspected,
    HeartbeatRequest,
    HeartbeatSession,
    SessionLimitError,
)
from vouch.heartbeat.validator import (  # noqa: E402
    HeartbeatValidator,
    MemoryHeartbeatStore,
    session_key,
)
from vouch.keys import KeyManager  # noqa: E402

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
        self.directory = str(tmp_path / "lineage") if tmp_path is not None else None
        self.store = (
            AgentLineageStore(self.agent.did, self.directory, create=True)
            if self.directory is not None
            else None
        )
        self.sent: List[HeartbeatRequest] = []
        self.accepted: List[HeartbeatRequest] = []
        self.refuse_with: Optional[str] = None
        self.start_program()

    def start_program(self) -> None:
        """A session and a scheduler as a program makes them at its start."""
        self.session = HeartbeatSession(
            subject_did=self.agent.did, signer=self.agent, lineage_store=self.store
        )
        ask = answers_of(self.validator, self.key, self.sent)

        async def submit(request: HeartbeatRequest) -> Any:
            if self.refuse_with is not None:
                self.sent.append(request)
                return {"ok": False, "reasons": [self.refuse_with]}
            answer = await ask(request)
            if answer["ok"]:
                self.accepted.append(request)
            return answer

        self.scheduler = scheduler_for(self.session, submit, self.agent_clock)

    def restart_program(self) -> None:
        """The agent's program stops and starts again: same key, same file."""
        assert self.store is not None and self.directory is not None
        self.store.close()
        self.store = AgentLineageStore(self.agent.did, self.directory)
        self.start_program()

    def advance(self, seconds: float) -> None:
        self.agent_clock.advance(seconds)
        self.clock.advance(seconds)

    def beat(self, then: float = MINUTE) -> Any:
        answer = beat(self.scheduler)
        self.advance(then)
        return answer

    def beats(self, count: int, refuse_with: Optional[str] = None) -> List[Any]:
        """`count` beats, a minute apart. With `refuse_with`, the validator
        is not asked: every heartbeat is refused with that reason."""
        self.refuse_with = refuse_with
        try:
            return [self.beat() for _ in range(count)]
        finally:
            self.refuse_with = None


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
    waiting = s.sent[-1]
    s.agent_clock.advance(-86400)
    s.advance(MINUTE)
    # The same heartbeat goes out again, dated by the clock: no new session.
    assert is_voucher(s.beat())
    assert s.session.session_id == before
    assert s.sent[-1].content_digest() == waiting.content_digest()
    assert s.sent[-1].issued_at == s.agent_clock() - timedelta(seconds=MINUTE)
    assert is_voucher(s.beat())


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


@pytest.mark.parametrize("mode", ["off", "report"])
def test_without_enforce_mode_the_setting_is_taken_with_a_warning(mode, caplog):
    """Code that set it before keeps running: only enforce mode refuses, and
    the warning says so. The store keeps letting quiet sessions go."""
    with caplog.at_level(logging.WARNING):
        v = HeartbeatValidator(
            validator_did=did_key_signer().did, session_lineage=mode, lapse_requires_reset=True
        )
    assert 'works only with session_lineage="enforce"' in caplog.text
    assert v.store._lapse_when_idle is False


def test_a_store_given_later_keeps_quiet_sessions_as_lapsed(tmp_path):
    s = reset_setup(tmp_path)
    s.validator.store = MemoryHeartbeatStore()
    assert s.validator.store._lapse_when_idle is True
    assert is_voucher(s.beat(then=0))
    first = s.session.session_id
    s.advance(30 * MINUTE)
    s.session.start_new_session()
    opening = s.session.build_request(now=s.agent_clock()).to_dict()
    assert s.validator.validate(opening).reasons == ["predecessor_lapsed"]
    assert s.validator.session_state(s.agent.did, first)["lapsed"] is True


def test_a_store_that_cannot_keep_a_lapse_is_named_in_a_warning(caplog):
    class OwnStore(MemoryHeartbeatStore):
        adopt_lapse_when_idle = None  # type: ignore[assignment]

    with caplog.at_level(logging.WARNING):
        HeartbeatValidator(
            validator_did=did_key_signer().did,
            session_lineage="enforce",
            lapse_requires_reset=True,
            store=OwnStore(),
        )
    assert "OwnStore cannot keep a quiet session as a lapsed one" in caplog.text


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
        store = MemoryHeartbeatStore(idle_seconds=600, clock=clock)
        if keep:
            store.adopt_lapse_when_idle()
        state = {"last_interval": 0, "lapsed": False}
        for name in ("a", "b"):
            store.put(session_key("did:web:x.example", name), dict(state))
        clock.advance(600)
        got = store.get(session_key("did:web:x.example", "a"))
        assert (got is not None and got["lapsed"] is True) is keep
        assert len(store.known_sessions()) == (2 if keep else 0)
        assert len(store.latched_sessions()) == (2 if keep else 0)


def test_agents_that_are_not_listed_share_the_room_for_lapsed_sessions():
    """Without lapse_when_idle, unlisted agents' latches share a part of the
    room, and the oldest goes first. With it, none goes: new sessions of
    unlisted agents are refused while the share is full, until a reset."""
    listed = session_key("did:web:listed.example", "s")
    for keep in (False, True):
        clock = Clock()
        store = MemoryHeartbeatStore(
            idle_seconds=600,
            clock=clock,
            max_unlisted_latched=3,
            exempt=["did:web:listed.example"],
        )
        if keep:
            store.adopt_lapse_when_idle()
        store.put(listed, {"lapsed": False})
        for i in range(10):
            # Without it, each latches at once; with it, each goes quiet.
            store.put(session_key(f"did:web:a{i}.example", "s"), {"lapsed": not keep})
        if not keep:
            assert len(store.latched_sessions()) == 3
            clock.advance(2 * 86400)
            assert store.latched_sessions() == []
            continue
        clock.advance(601)
        assert len(store.latched_sessions()) == 11
        clock.advance(2 * 86400)
        assert len(store.latched_sessions()) == 11
        with pytest.raises(SessionLimitError, match="too_many_sessions"):
            store.put(session_key("did:web:new.example", "s"), {"lapsed": False})
        # A listed agent still gets in, and a reset makes room again.
        store.put(session_key("did:web:listed.example", "t"), {"lapsed": False})
        for i in range(8):
            store.delete(session_key(f"did:web:a{i}.example", "s"))
        store.put(session_key("did:web:new.example", "s"), {"lapsed": False})


def test_a_full_store_never_lets_go_of_a_lapsed_session():
    """Strangers fill an open validator's store. The lapsed session of an
    unlisted agent stays lapsed: the stranger is refused, and the key holder
    who follows the lapsed session is refused too."""
    for strangers in (0, 1, 5):
        victim, key, clock = did_key_signer(), did_key_signer(), Clock()
        validator = HeartbeatValidator(
            validator_did=key.did,
            clock=clock,
            session_lineage="enforce",
            lapse_requires_reset=True,
            store=MemoryHeartbeatStore(max_sessions=3),
        )
        first = HeartbeatSession(subject_did=victim.did, signer=victim, predecessor=GENESIS)
        assert validator.validate(first.build_request(now=clock()).to_dict()).ok
        for _ in range(2):
            other = did_key_signer()
            opening = HeartbeatSession(subject_did=other.did, signer=other, predecessor=GENESIS)
            assert validator.validate(opening.build_request(now=clock()).to_dict()).ok
        clock.advance(5 * MINUTE)
        for _ in range(strangers):
            other = did_key_signer()
            opening = HeartbeatSession(subject_did=other.did, signer=other, predecessor=GENESIS)
            answer = validator.validate(opening.build_request(now=clock()).to_dict())
            assert answer.reasons == ["too_many_sessions"]
        follower = HeartbeatSession(
            subject_did=victim.did, signer=victim, predecessor={"session": first.session_id}
        )
        answer = validator.validate(follower.build_request(now=clock()).to_dict())
        assert answer.reasons == ["predecessor_lapsed"]
        # A day later it is still lapsed.
        clock.advance(2 * 86400)
        again = follower.retry_request(now=clock()).to_dict()
        assert validator.validate(again).reasons == ["predecessor_lapsed"]


def test_report_mode_keeps_quiet_sessions_as_it_did():
    """lapse_requires_reset outside enforce mode changes nothing: a quiet
    session may be followed, with no warning, and it is not kept lapsed."""
    s = Setup(mode="report", lapse_requires_reset=True)
    assert is_voucher(s.beat(then=0))
    first = s.session.session_id
    s.advance(5 * MINUTE)
    s.session.start_new_session()
    answer = s.validator.validate(s.session.build_request(now=s.agent_clock()).to_dict())
    assert answer.ok and not answer.warnings
    state = s.validator.session_state(s.agent.did, first)
    assert state is None or not state.get("lapsed")
    assert session_key(s.agent.did, first) not in s.validator.store.latched_sessions()


def service_args(tmp_path: Any, monkeypatch: Any, agent: Signer, *flags: str) -> Any:
    """The arguments of `vouch validator`, with a key store and an
    environment of the test's own (build_validator takes keys out of the
    environment)."""
    from _validator_args import parse_validator_args

    from vouch.servers.validator import server

    init = KeyManager.__init__
    monkeypatch.setattr(
        KeyManager, "__init__", lambda self, key_dir="": init(self, str(tmp_path / "keys"))
    )
    for name in (
        "VOUCH_KEY",
        "VOUCH_ED25519_SEED",
        "VOUCH_PRIVATE_KEY",
        "VOUCH_KEY_PASSPHRASE",
        "VOUCH_DID",
        server.VALIDATOR_HOST_ENV,
        server.VALIDATOR_DATA_DIR_ENV,
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(server.VALIDATOR_REVOKE_TOKEN_ENV, "a-token-for-this-test-only-0123456789")
    return parse_validator_args(
        server.add_arguments,
        ["--dev", "--did", "did:web:validator.example.com", "--agent", agent.did]
        + ["--data-dir", str(tmp_path / "data")]
        + list(flags),
    )


def test_the_service_passes_the_setting_to_its_store(tmp_path, monkeypatch):
    from vouch.servers.validator import server

    agent = did_key_signer()
    args = service_args(
        tmp_path, monkeypatch, agent, "--session-lineage", "enforce", "--lapse-requires-reset"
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


@pytest.mark.parametrize(
    "flags", [[], ["--session-lineage", "report"], ["--session-lineage", "off"]]
)
def test_the_service_starts_with_the_setting_and_says_it_needs_enforce_mode(
    tmp_path, monkeypatch, caplog, flags
):
    from vouch.servers.validator import server

    args = service_args(tmp_path, monkeypatch, did_key_signer(), "--lapse-requires-reset", *flags)
    with caplog.at_level(logging.WARNING):
        app, _ = server.build_validator(args)
    assert "vouch validator --session-lineage enforce --lapse-requires-reset" in caplog.text
    assert app.state.coordinator.store._lapse_when_idle is False


def test_starting_the_service_leaves_the_environment_as_it_was(tmp_path, monkeypatch):
    from vouch.servers.validator import server

    before = os.environ.get("VOUCH_KEY_PASSPHRASE")
    args = service_args(tmp_path, monkeypatch, did_key_signer())
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", "of-this-test")
    server.build_validator(args)
    # The service takes the passphrase out of its environment.
    assert "VOUCH_KEY_PASSPHRASE" not in os.environ
    monkeypatch.undo()
    # And the test puts back what was there before it.
    assert os.environ.get("VOUCH_KEY_PASSPHRASE") == before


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


def test_a_record_that_does_not_check_stops_both_sessions():
    """A registry may hold an opening under another key name. A second
    opening beside it stops both sessions, and the validator shows no proof
    that would not check."""
    s = Setup()
    first, opening = opening_under(s.agent, names_of(s.agent.did)["value"], s.clock, "genesis")
    assert s.validator.validate(opening).ok
    follow = {"session": first.session_id}
    second, odd = opening_under(s.agent, s.agent.did + "#x", s.clock, follow)
    registry = s.validator.lineage
    mk = s.agent.did.split(":", 2)[2]
    record = {"session": second.session_id, "key": mk, "opening": json.dumps(odd)}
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
    third, honest = opening_under(s.agent, names_of(s.agent.did)["value"], s.clock, follow)
    result = s.validator.validate(honest)
    assert result.reasons == ["agent_frozen"] and result.equivocation is None
    assert registry.frozen_keys(s.agent.did) == [mk]
    assert registry.frozen(s.agent.did, mk) is None and registry.equivocations(s.agent.did) == []
    # Neither session goes on, and the key cannot be named in a reset.
    s.clock.advance(MINUTE)
    for session in (second, third):
        later = session.build_request(now=s.clock()).to_dict()
        assert s.validator.validate(later).reasons == ["agent_frozen"]
    with pytest.raises(LineageError, match="new_key_is_frozen"):
        registry.rotate_key(s.agent.did, mk)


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
    s.session.build_request(now=s.clock())  # the session's first heartbeat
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
@pytest.mark.parametrize(
    "call",
    [
        "build",
        "retry",
        "new",
        "beat",
        "opening",
        "drop",
        "adopt_audience",
        "drop_audience",
        "record",
        "authority",
        "confirm",
    ],
)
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
            "adopt_audience": lambda: s.session.adopt_audience(s.key.did),
            "drop_audience": lambda: s.session.drop_audience(s.key.did, include_pending=True),
            "record": lambda: s.session.record_action(b"done in the copy"),
            "authority": lambda: s.session.set_authority_state({}),
            "confirm": lambda: s.session.confirm_opening(before),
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
@pytest.mark.parametrize("call", ["build", "record"])
def test_a_copy_refuses_even_when_a_lock_was_held_at_the_fork(call):
    s = Setup()
    s.session.build_request(now=s.agent_clock())
    work = {
        "build": lambda: s.session.build_request(now=s.agent_clock()),
        "record": lambda: s.session.record_action(b"done in the copy"),
    }[call]
    with s.session._lock:
        out = in_a_copy(work)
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
    # The validator's own words, with the name to use, once.
    assert caplog.text.count("Put this in the heartbeat's audience: " + s.key.did) == 1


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
    """A validator's GET /healthz, answered in this process with `answer`:
    no socket, and nothing to wait for."""

    listening: Dict[str, "Health"] = {}
    ports = itertools.count(8100)

    def __init__(self, answer: Any, status: int = 200, headers: Optional[Dict[str, str]] = None):
        self.answer, self.status, self.headers = answer, status, headers or {}
        self.paths: List[str] = []
        self.host = f"127.0.0.1:{next(Health.ports)}"
        self.url = "http://" + self.host

    def __enter__(self) -> "Health":
        Health.listening[self.host] = self
        return self

    def __exit__(self, *exc: Any) -> None:
        del Health.listening[self.host]

    @staticmethod
    def answer_to(request: httpx.Request) -> httpx.Response:
        server = Health.listening.get(request.url.netloc.decode())
        if server is None:
            raise httpx.ConnectError("nothing listens there")
        server.paths.append(request.url.path)
        raw = (
            server.answer
            if isinstance(server.answer, bytes)
            else json.dumps(server.answer).encode()
        )
        # As a stream, so the scheduler reads it piece by piece, as from a socket.
        return httpx.Response(server.status, headers=server.headers, stream=httpx.ByteStream(raw))


ASYNC_CLIENT = httpx.AsyncClient


@pytest.fixture(autouse=True)
def healthz_in_this_process(monkeypatch):
    """The scheduler's own HTTP client, with the network taken out."""

    def in_process(**options: Any) -> httpx.AsyncClient:
        return ASYNC_CLIENT(transport=httpx.MockTransport(Health.answer_to), **options)

    monkeypatch.setattr(httpx, "AsyncClient", in_process)


class SocketHealth:
    """A small web server on this machine that answers GET /healthz."""

    def __init__(self, answer: Any):
        outer = self
        self.answer = answer
        self.paths: List[str] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 - the name http.server calls
                outer.paths.append(self.path)
                raw = json.dumps(outer.answer).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args: Any) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> "SocketHealth":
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


def test_the_scheduler_asks_a_validator_on_a_real_socket(monkeypatch):
    monkeypatch.setattr(httpx, "AsyncClient", ASYNC_CLIENT)
    monkeypatch.setattr(scheduler_module, "_HEALTHZ_SECONDS", 60.0)  # a busy machine is slow
    with SocketHealth({}) as health:
        s = named_setup(health.url)
        health.answer = {"ok": True, "validator": s.key.did}
        assert is_voucher(s.beat())
    assert s.sent[0].audience == s.key.did and health.paths == ["/healthz"]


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
        "http://[::ffff:127.0.0.1]:8088",
        "HTTP://LOCALHOST:8088",
    ],
)
def test_the_addresses_it_takes(url):
    s = Setup()
    found = scheduler_for(
        s.session,
        s.scheduler.submit_callback,
        s.agent_clock,
        learn_audience=True,
        validator_url=url,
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


# ---------------------------------------------------------------------------
# What a validator takes as a session's first heartbeat
# ---------------------------------------------------------------------------


def nested(depth: int) -> Any:
    value: Any = 1
    for _ in range(depth):
        value = [value]
    return value


def opening_with(
    agent: Signer,
    clock: Clock,
    predecessor: Any,
    change: Optional[Callable[[Dict[str, Any]], Any]] = None,
    in_proof: Optional[Dict[str, Any]] = None,
):
    """A signed first heartbeat as a dict. `change` edits its body before it
    is signed, and `in_proof` adds members to the proof, signed too."""
    import base58

    session = HeartbeatSession(subject_did=agent.did, signer=agent, predecessor=predecessor)
    request = session.build_request(now=clock())
    body = request.unsigned_dict()
    if change is not None:
        change(body)
    name = names_of(agent.did)["value"]
    proof = data_integrity.build_proof(body, agent._raw_priv, name, created=request.issued_at)
    if in_proof:
        proof = dict({k: v for k, v in proof.items() if k != "proofValue"}, **in_proof)
        signature = agent._raw_priv.sign(data_integrity.hash_data(body, proof))
        proof["proofValue"] = "z" + base58.b58encode(signature).decode()
    return session, dict(body, proof=proof)


def long_opening(agent: Signer, clock: Clock, predecessor: Any, actions: int = 80):
    """A signed first heartbeat with `actions` actions in it, as a program
    that builds its own heartbeats may send."""
    from vouch.crypto.merkle import root_from_leaf_hashes

    def change(body: Dict[str, Any]) -> None:
        leaves = [hash_leaf(b"%d" % i) for i in range(actions)]
        body["actionLeafHashes"] = [_encode_multibase(leaf) for leaf in leaves]
        body["actionMerkleRoot"] = _encode_multibase(root_from_leaf_hashes(leaves))

    return opening_with(agent, clock, predecessor, change if actions else None)


def signed_bytes(request: Any) -> int:
    body = request if isinstance(request, dict) else request.to_dict()
    return len(jcs.canonicalize(strip_sidecars(body)))


NOT_FOR_A_PROOF = "schema_invalid:a session's first heartbeat must be one a proof can hold"
IN_THE_BODY: Dict[str, Callable[[Dict[str, Any]], Any]] = {
    "124 levels": lambda body: body.update(x=nested(124)),
    "130 levels": lambda body: body.update(x=nested(130)),
    "400 levels": lambda body: body.update(x=nested(400)),
    "123 levels in the digest": lambda body: body["behavioralDigest"].update(x=nested(123)),
    "a number past 64 bits": lambda body: body.update(x=2**64),
    "a number below 64 bits": lambda body: body.update(x=-(2**63) - 1),
}
IN_THE_PROOF: Dict[str, Dict[str, Any]] = {
    "a number past 64 bits in the proof": {"x": 2**64},
    "125 levels in the proof": {"x": nested(125)},
}


@pytest.mark.parametrize("what", sorted(IN_THE_BODY) + sorted(IN_THE_PROOF))
@pytest.mark.parametrize("mode", ["report", "enforce"])
@pytest.mark.parametrize("comes", ["first", "second"])
def test_a_first_heartbeat_no_proof_can_hold_is_refused(what, mode, comes):
    s = Setup(mode=mode)
    start, opening = opening_with(s.agent, s.clock, "genesis")
    assert s.validator.validate(opening).ok
    follow = {"session": start.session_id}
    _, odd = opening_with(s.agent, s.clock, follow, IN_THE_BODY.get(what), IN_THE_PROOF.get(what))
    _, plain = opening_with(s.agent, s.clock, follow)
    order = [odd, plain] if comes == "first" else [plain, odd]
    results = [s.validator.validate(json.loads(json.dumps(each))) for each in order]
    if comes == "second":
        results.reverse()
    assert results[0].reasons == [NOT_FOR_A_PROOF]
    assert results[1].ok
    assert s.validator.lineage.frozen_keys(s.agent.did) == []
    if mode == "enforce":
        # The key is held twice all the same, and the next opening proves it.
        _, third = opening_with(s.agent, s.clock, follow)
        frozen = s.validator.validate(third)
        assert frozen.reasons == ["agent_frozen"]
        assert verify_equivocation_proof(frozen.equivocation, s.agent.did)[0]


def test_the_deepest_first_heartbeat_a_proof_can_hold_is_taken():
    s = Setup()
    start, opening = opening_with(s.agent, s.clock, "genesis")
    assert s.validator.validate(opening).ok
    follow = {"session": start.session_id}
    _, deep = opening_with(s.agent, s.clock, follow, lambda body: body.update(x=nested(123)))
    assert s.validator.validate(deep).ok
    _, second = opening_with(s.agent, s.clock, follow)
    frozen = s.validator.validate(second)
    assert frozen.reasons == ["agent_frozen"]
    assert verify_equivocation_proof(frozen.equivocation, s.agent.did) == (
        True,
        "equivocation_proven",
    )


def test_a_validator_that_keeps_no_lineage_takes_first_heartbeats_as_before():
    s = Setup(mode="off")
    _, odd = opening_with(s.agent, s.clock, "genesis", lambda body: body.update(x=2**64))
    assert s.validator.validate(odd).ok
    _, long = long_opening(s.agent, s.clock, "genesis")
    assert s.validator.validate(long).ok


def test_a_link_no_proof_can_hold_links_nothing():
    s = Setup()
    start, opening = opening_with(s.agent, s.clock, "genesis")
    assert s.validator.validate(opening).ok
    missed, link = opening_with(
        s.agent, s.clock, {"session": start.session_id}, lambda body: body.update(x=2**64)
    )
    _, late = opening_with(s.agent, s.clock, {"session": missed.session_id})
    late["lineage"] = [link]
    assert s.validator.validate(late).reasons == ["predecessor_mismatch"]
    assert s.validator.lineage.head(s.agent.did)["session"] == start.session_id


def test_enforce_mode_takes_a_first_heartbeat_only_when_it_can_keep_it():
    s = Setup()
    _, long = long_opening(s.agent, s.clock, "genesis")
    assert signed_bytes(long) > MAX_OPENING_BYTES
    assert s.validator.validate(long).reasons == [
        "schema_invalid:a session's first heartbeat is at most 4096 bytes long"
    ]
    _, short = long_opening(s.agent, s.clock, "genesis", actions=60)
    assert signed_bytes(short) <= MAX_OPENING_BYTES and s.validator.validate(short).ok


def test_report_mode_takes_a_long_first_heartbeat():
    s = Setup(mode="report")
    _, long = long_opening(s.agent, s.clock, "genesis")
    result = s.validator.validate(long)
    assert result.ok and result.warnings == []


@pytest.mark.parametrize("actions", [0, 60, 80, 200])
def test_a_second_key_holder_cannot_choose_its_way_past_the_freeze(tmp_path, actions):
    """Whatever the second holder puts into its first heartbeat, it is
    refused there, or both sessions stop with a proof that checks."""
    s = Setup(tmp_path)
    for _ in range(3):
        assert is_voucher(s.beat())
    follow = {"session": s.session.session_id}
    other, opening = long_opening(s.agent, s.clock, follow, actions)
    taken = s.validator.validate(opening)
    assert taken.ok is (signed_bytes(opening) <= MAX_OPENING_BYTES)
    answers = [s.beat() for _ in range(4)]
    if not taken.ok:
        assert all(is_voucher(answer) for answer in answers)
        return
    assert "session_superseded" in str(answers[0])
    for answer in answers[1:]:
        assert isinstance(answer, HeartbeatAgentFrozen) and answer.verdict == "key_copy_proven"
    later = other.build_request(now=s.clock()).to_dict()
    assert s.validator.validate(later).reasons == ["agent_frozen"]


def test_a_record_kept_without_its_text_stops_both_sessions():
    """Report mode keeps a long first heartbeat without its text. With the
    same records in enforce mode, a second opening beside it stops both."""
    registry = LineageRegistry()
    s = Setup(mode="report", lineage=registry)
    start, opening = opening_with(s.agent, s.clock, "genesis")
    assert s.validator.validate(opening).ok
    follow = {"session": start.session_id}
    other, long = long_opening(s.agent, s.clock, follow)
    assert s.validator.validate(long).ok
    strict = HeartbeatValidator(
        validator_did=s.key.did,
        clock=s.clock,
        session_lineage="enforce",
        lineage=registry,
        store=s.validator.store,
    )
    mine, honest = opening_with(s.agent, s.clock, follow)
    result = strict.validate(honest)
    assert result.reasons == ["agent_frozen"] and result.equivocation is None
    assert registry.equivocations(s.agent.did) == []
    s.clock.advance(MINUTE)
    for session in (other, mine):
        later = session.build_request(now=s.clock()).to_dict()
        assert strict.validate(later).reasons == ["agent_frozen"]


def test_an_agent_reads_a_freeze_shown_without_a_proof_as_unproven():
    s = Setup()

    async def refuse(request: HeartbeatRequest) -> Any:
        return {"ok": False, "reasons": ["agent_frozen"]}

    s.scheduler.submit_callback = refuse
    answer = s.beat()
    assert isinstance(answer, HeartbeatAgentFrozen) and answer.verdict == "unproven"


# ---------------------------------------------------------------------------
# A session's first heartbeat is small
# ---------------------------------------------------------------------------


def leaf(action: bytes) -> str:
    return _encode_multibase(hash_leaf(action))


def busy(
    s: Setup, per_minute: int, minutes: int, recorded: List[bytes], refuse_with: Any = None
) -> List[Any]:
    """`minutes` beats, with `per_minute` actions recorded before each."""
    answers: List[Any] = []
    for _ in range(minutes):
        for _ in range(per_minute):
            recorded.append(b"action %d" % len(recorded))
            s.session.record_action(recorded[-1])
        answers += s.beats(1, refuse_with)
    return answers


@pytest.mark.parametrize("mode", ["report", "enforce"])
@pytest.mark.parametrize("per_minute", [30, 100, 200])
def test_a_busy_agent_recovers_after_every_pause(tmp_path, mode, per_minute):
    s = Setup(tmp_path if mode == "enforce" else None, mode)
    recorded: List[bytes] = []
    busy(s, 200, 0, recorded)
    for _ in range(200):  # before the first heartbeat
        recorded.append(b"action %d" % len(recorded))
        s.session.record_action(recorded[-1])
    assert all(map(is_voucher, busy(s, per_minute, 3, recorded)))
    s.advance(5 * MINUTE)  # the computer sleeps
    after = busy(s, per_minute, 6, recorded)
    assert [is_voucher(a) for a in after] == [False] + [True] * 5, after
    for minutes in (7, 12):
        refused = busy(s, per_minute, minutes, recorded, "some_reason")
        assert not any(map(is_voucher, refused))
        after = busy(s, per_minute, 6, recorded)
        assert all(map(is_voucher, after)), after
    s.advance(5 * MINUTE)  # and sleeps again
    after = busy(s, per_minute, 4, recorded)
    assert [is_voucher(a) for a in after] == [False] + [True] * 3, after
    assert all(map(is_voucher, s.beats(2)))
    openings = [request for request in s.sent if request.interval_index == 0]
    assert len({request.session_id for request in openings}) > 4
    assert all(signed_bytes(request) <= MAX_OPENING_BYTES for request in openings)
    # Every action is in exactly one accepted heartbeat, in the order recorded.
    reported = [h for request in s.accepted for h in request.action_leaf_hashes]
    assert reported == [leaf(action) for action in recorded]


@pytest.mark.parametrize("audience", ["none", "one", "sixteen"])
@pytest.mark.parametrize("actions", [0, 50, 70, 5000])
def test_a_first_heartbeat_takes_the_actions_that_fit(audience, actions):
    s = Setup()
    named = {"none": None, "one": s.key.did, "sixteen": [did_key_signer().did for _ in range(16)]}
    session = HeartbeatSession(subject_did=s.agent.did, signer=s.agent, audience=named[audience])
    for i in range(actions):
        session.record_action(b"%d" % i)
    first = session.build_request(now=s.clock())
    assert signed_bytes(first) <= MAX_OPENING_BYTES
    assert first.action_leaf_hashes == [
        leaf(b"%d" % i) for i in range(len(first.action_leaf_hashes))
    ]
    assert len(first.action_leaf_hashes) == min(actions, len(first.action_leaf_hashes))
    if actions <= 40:
        assert len(first.action_leaf_hashes) == actions
    rest = session.build_request(now=s.clock())
    assert len(first.action_leaf_hashes) + len(rest.action_leaf_hashes) == actions


def test_a_first_heartbeat_with_long_resource_names_still_fits():
    s = Setup()
    for i in range(64):
        s.session.collector.record_resource_access("https://api.example.com/" + "r" * 80 + str(i))
    for i in range(10):
        s.session.record_action(b"%d" % i)
    first = s.session.build_request(now=s.clock())
    digest = first.behavioral_digest
    assert signed_bytes(first) <= MAX_OPENING_BYTES
    assert 0 < len(digest["resourcesAccessed"]) < 64
    assert digest["resourcesTruncated"] is True and digest["resourcesTotal"] == 64
    assert first.action_leaf_hashes == []
    assert s.validator.validate(first.to_dict()).ok
    s.clock.advance(MINUTE)
    assert len(s.session.build_request(now=s.clock()).action_leaf_hashes) == 10


def test_a_long_opening_in_the_file_is_left_out_of_the_links(tmp_path):
    """A lineage file may hold a longer opening than this version writes."""
    for mode in ("report", "enforce"):
        s = Setup(tmp_path / mode, mode)
        assert is_voucher(s.beat())
        first = s.session.session_id
        _, long = long_opening(s.agent, s.clock, "genesis", actions=200)
        s.session._recent_openings.insert(0, long)
        s.session.start_new_session()
        request = s.session.build_request(now=s.agent_clock())
        assert [link["session_id"] for link in request.lineage] == [first]
        assert s.validator.validate(request.to_dict()).ok


@pytest.mark.parametrize("refusals", [1, 5, 20])
def test_an_audience_set_later_goes_into_the_waiting_heartbeat(refusals):
    s = Setup(require_audience=True)
    for i in range(500):
        s.session.record_action(b"%d" % i)
    for _ in range(refusals):
        assert "audience_missing" in str(s.beat())
    waiting = s.sent[-1]
    s.session.audience = s.key.did
    assert is_voucher(s.beat())
    sent = s.sent[-1]
    assert sent.audience == s.key.did and sent.session_id == waiting.session_id
    assert sent.content_digest(include_audience=False) == waiting.content_digest(
        include_audience=False
    )
    assert signed_bytes(sent) <= MAX_OPENING_BYTES
    assert is_voucher(s.beat())


# ---------------------------------------------------------------------------
# What a heartbeat reported reaches a validator
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("pause", ["refused for 3 minutes", "refused for 20 minutes", "asleep"])
def test_what_a_heartbeat_reported_reaches_a_validator_after_a_pause(pause):
    s = Setup(mode="report")
    assert all(map(is_voucher, s.beats(2)))
    recorded: List[bytes] = []

    def work() -> None:
        recorded.append(b"work %d" % len(recorded))
        s.session.record_action(recorded[-1])
        for _ in range(5):
            s.session.collector.record_api_call("https://api.example.com/x", tokens=3)

    if pause == "asleep":
        work()
        assert is_voucher(s.beat(then=0))
        work()
        s.advance(6 * MINUTE)
    else:
        for _ in range(int(pause.split()[2])):
            work()
            s.beats(1, "some_reason")
    assert is_voucher(s.beats(4)[-1])
    reported = [h for request in s.accepted for h in request.action_leaf_hashes]
    assert reported == [leaf(action) for action in recorded]
    digests = [request.behavioral_digest for request in s.accepted]
    assert sum(d["apiCalls"] for d in digests) == 5 * len(recorded)
    assert sum(d["tokensConsumed"] for d in digests) == 15 * len(recorded)


def test_a_new_session_reports_what_the_waiting_heartbeat_held():
    s = Setup()
    s.session.record_action(b"one")
    s.session.collector.record_api_call("https://api.example.com/x", tokens=7, resource="r1")
    s.session.collector.record_drift_sample(0.5)
    s.session.build_request(now=s.clock())
    s.session.record_action(b"two")
    s.session.collector.record_api_call("https://api.example.com/x", tokens=1, resource="r2")
    s.session.start_new_session()
    again = s.session.build_request(now=s.clock())
    assert again.action_leaf_hashes == [leaf(b"one"), leaf(b"two")]
    assert again.behavioral_digest == {
        "apiCalls": 2,
        "tokensConsumed": 8,
        "resourcesAccessed": ["r1", "r2"],
        "intentDriftScore": 0.5,
    }
    # Once only: the next session starts with nothing to carry over.
    s.session.start_new_session()
    assert s.session.build_request(now=s.clock()).action_leaf_hashes == [
        leaf(b"one"),
        leaf(b"two"),
    ]
    s.session.confirm_opening(s.session.session_id)
    s.session.start_new_session()
    assert s.session.build_request(now=s.clock()).action_leaf_hashes == []


def test_an_accepted_heartbeat_is_not_reported_again():
    s = Setup()
    s.session.record_action(b"one")
    s.session.collector.record_api_call("https://api.example.com/x", tokens=7)
    s.session.build_request(now=s.clock())
    s.session.confirm_opening(s.session.session_id)
    s.session.record_action(b"two")
    s.session.start_new_session()
    again = s.session.build_request(now=s.clock())
    assert again.action_leaf_hashes == [leaf(b"two")]
    assert again.behavioral_digest["apiCalls"] == 0


# ---------------------------------------------------------------------------
# A program that starts again
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "before, after", [(5, 0), (14, 0), (16, 0), (20, 0), (8, 10), (5, 10), (20, 20)]
)
def test_a_program_that_starts_again_during_a_refusal_recovers(tmp_path, before, after):
    s = Setup(tmp_path)
    assert all(map(is_voucher, s.beats(2)))
    s.beats(before, "some_reason")
    s.restart_program()
    s.beats(after, "some_reason")
    answers = s.beats(4)
    assert is_voucher(answers[-1]), answers
    assert s.validator.lineage.frozen_keys(s.agent.did) == []


@pytest.mark.parametrize("times, sessions, waits", [(2, 3, False), (5, 6, False), (7, 6, True)])
def test_a_program_that_starts_again_many_times_still_links(tmp_path, times, sessions, waits):
    """During an outage only a program that starts again opens a session,
    and once one more could not link, it waits for the last one."""
    s = Setup(tmp_path)
    assert all(map(is_voucher, s.beats(2)))
    for _ in range(times):
        s.beats(20, "revocation_unavailable")
        s.restart_program()
    waiting = s.beats(3, "revocation_unavailable")
    assert waits is all("no validator took the session" in str(answer) for answer in waiting)
    assert len({request.session_id for request in s.sent}) == sessions
    answers = s.beats(3)
    assert is_voucher(answers[-1]), answers
    assert s.validator.lineage.frozen_keys(s.agent.did) == []


def test_a_program_that_cannot_reach_its_validator_opens_only_sessions_that_link(tmp_path):
    s = Setup(tmp_path)
    assert all(map(is_voucher, s.beats(2)))

    async def down(request: HeartbeatRequest) -> Any:
        s.sent.append(request)
        raise ConnectionError("no route")

    for _ in range(9):  # a program that ends at its first failure, and is started again
        s.restart_program()
        s.scheduler.submit_callback = down
        assert isinstance(s.beat(), ConnectionError)
    assert len({request.session_id for request in s.sent}) == 6
    s.restart_program()
    answers = s.beats(3)
    assert all(map(is_voucher, answers)), answers


def test_a_waiting_opening_the_validator_already_keeps_is_not_waited_for(tmp_path):
    s = Setup(tmp_path)
    assert all(map(is_voucher, s.beats(2)))
    s.beats(20, "some_reason")
    s.restart_program()
    s.beats(1, "some_reason")
    s.restart_program()
    assert s.session._waits_for_opening
    for reason in ("session_lapsed", "stale_interval_index:0<= last=3"):
        assert s.session._waits_for_opening
        said = s.beats(1, reason)
        # That session is known there, so this one opens.
        assert not s.session._waits_for_opening, said
        s.restart_program()
        s.session._confirmed_session = None
        s.session._resend_opening = s.store.openings[-1]


def test_the_file_says_which_session_a_validator_took_last(tmp_path):
    s = Setup(tmp_path)
    assert all(map(is_voucher, s.beats(2)))
    first = s.session.session_id
    assert s.store.confirmed == first
    s.beats(4, "some_reason")
    assert s.store.head != first and s.store.confirmed == first
    s.restart_program()
    assert s.session._confirmed_session == first
    # A file that does not say counts every opening it keeps as waiting.
    s.store.data.pop("confirmed")
    s.store._save()
    s.restart_program()
    assert s.store.pending is not None and s.session._confirmed_session is None
    assert is_voucher(s.beats(2)[-1])


# ---------------------------------------------------------------------------
# Refusals that need no new session
# ---------------------------------------------------------------------------


def test_a_clock_that_jumped_ahead_after_a_long_refusal_recovers():
    s = Setup(mode="report")
    assert all(map(is_voucher, s.beats(2)))
    s.beats(17, "revocation_unavailable")
    s.agent_clock.advance(86400)
    assert "issued_at_in_future" in str(beat(s.scheduler))
    s.agent_clock.advance(-86400)
    s.advance(MINUTE)
    assert is_voucher(s.beat())


@pytest.mark.parametrize("wrong_for", [1, 16, 30])
def test_a_wrong_clock_uses_up_no_sessions_in_a_quorum_run_in_one_process(wrong_for):
    s = Setup(mode="report")
    others = [did_key_signer() for _ in range(2)]
    quorum = HeartbeatQuorum(
        validators=[QuorumValidator(s.validator)]
        + [QuorumValidator(HeartbeatValidator(validator_did=o.did, clock=s.clock)) for o in others],
        threshold=2,
    )
    post = http_refusals(quorum, s.key)

    async def submit(request: HeartbeatRequest) -> Any:
        s.sent.append(request)
        return await post(request)

    s.scheduler.submit_callback = submit
    assert all(map(is_voucher, s.beats(2)))
    s.agent_clock.advance(86400)
    assert not any(map(is_voucher, s.beats(wrong_for)))
    s.agent_clock.advance(-86400)
    assert is_voucher(s.beat())
    assert len({request.session_id for request in s.sent}) == 1


@pytest.mark.parametrize("reason", ["revocation_unavailable", "audience_missing", "some_reason"])
def test_refusals_open_one_session_fewer_than_a_heartbeat_can_link(reason):
    """A validator that cannot judge any heartbeat now (revocation_unavailable)
    refuses a new session the same way, so it opens none."""
    s = Setup()
    s.beats(40, reason)
    expected = 1 if reason == "revocation_unavailable" else 4
    assert len({request.session_id for request in s.sent}) == expected


def test_one_validator_that_is_ahead_twice_in_a_row_is_reported():
    s = Setup()
    before = s.session.session_id
    first, second = s.beats(2, "stale_interval_index:1<= last=4")
    assert "another copy" not in str(first)
    assert isinstance(second, HeartbeatError)
    assert "another copy of the agent's key may be ahead" in str(second)
    assert s.session.session_id == before


@pytest.mark.parametrize("minutes", [5, 20, 30])
@pytest.mark.parametrize("reason", ["revocation_unavailable", "some_reason"])
def test_a_quorum_member_that_refused_for_long_links_again(tmp_path, minutes, reason):
    from vouch.servers.validator.server import _normalize

    clock = Clock()
    keys = sorted((did_key_signer() for _ in range(3)), key=lambda key: key.did)
    members = [key.did for key in keys]
    validators = [
        HeartbeatValidator(
            validator_did=key.did, quorum_members=members, clock=clock, session_lineage="enforce"
        )
        for key in keys
    ]
    agent = did_key_signer()
    store = AgentLineageStore(agent.did, str(tmp_path / "lineage"), create=True)
    session = HeartbeatSession(
        subject_did=agent.did, signer=agent, audience=members, lineage_store=store
    )
    refusing: List[int] = []
    said: List[List[bool]] = []

    async def submit(request: HeartbeatRequest) -> Any:
        answers = []
        for place, (validator, key) in enumerate(zip(validators, keys)):
            if place in refusing:
                answers.append({"ok": False, "reasons": [reason]})
                continue
            result = validator.validate(request.to_dict())
            body = _normalize(result)
            if result.ok:
                body["session_voucher"] = sign_session_voucher(
                    result.session_voucher, key, co_sign=True
                )
            answers.append(body)
        said.append([answer["ok"] for answer in answers])
        return answers

    scheduler = scheduler_for(session, submit, clock)

    def beats(count: int) -> None:
        for _ in range(count):
            beat(scheduler)
            clock.advance(MINUTE)

    beats(2)
    refusing.append(1)
    beats(minutes)
    refusing.clear()
    beats(6)
    assert said[-1] == [True, True, True], said[-6:]


# ---------------------------------------------------------------------------
# The validator's name, checked
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("voucher_of", ["another validator", "another key"])
def test_a_name_is_kept_only_when_its_voucher_is_that_validators(voucher_of, caplog):
    from vouch.servers.validator.server import _normalize

    named = did_key_signer()
    with Health({"ok": True, "validator": named.did}) as health:
        s = named_setup(health.url)
        # The service takes heartbeats meant for that name. Its voucher is
        # another validator's, or says the name and is signed by another key.
        s.validator.validator_did = named.did

        async def submit(request: HeartbeatRequest) -> Any:
            s.sent.append(request)
            result = s.validator.validate(request.to_dict())
            out = _normalize(result)
            if result.ok and voucher_of == "another validator":
                voucher = dict(result.session_voucher, issuer=[s.key.did])
                out["session_voucher"] = sign_session_voucher(voucher, s.key)
            elif result.ok:
                proof = data_integrity.build_proof(
                    result.session_voucher, s.key._raw_priv, names_of(named.did)["value"]
                )
                out["session_voucher"] = dict(result.session_voucher, proof=proof)
            return out

        s.scheduler.submit_callback = submit
        with caplog.at_level(logging.WARNING, logger="vouch.heartbeat"):
            assert is_voucher(s.beat())
        # The name is gone. A voucher that verifies names its own validator.
        learned = s.key.did if voucher_of == "another validator" else None
        assert s.session.audience == learned
        assert not is_voucher(s.beat())
        assert health.paths == ["/healthz"]  # not asked again
    assert [request.audience for request in s.sent] == [named.did, learned]
    assert "is not that validator's" in caplog.text


@pytest.mark.parametrize("resolver", ["its key", "another key", "none"])
def test_a_name_that_is_no_did_key_is_checked_with_the_key_given(resolver):
    web = Signer(private_key=generate_identity().private_key_jwk, did="did:web:validator.example")
    keys = {
        "its key": lambda did: web.get_public_key_multikey(),
        "another key": lambda did: did_key_signer().get_public_key_multikey(),
        "none": None,
    }
    s = Setup(require_audience=True)
    s.validator.validator_did = web.did
    with Health({"ok": True, "validator": web.did}) as health:
        scheduler = scheduler_for(
            s.session,
            answers_of(s.validator, web, s.sent),
            s.agent_clock,
            learn_audience=True,
            validator_url=health.url,
            voucher_key_resolver=keys[resolver],
        )
        assert is_voucher(beat(scheduler))
    assert s.sent[0].audience == web.did
    assert (s.session.audience == web.did) is (resolver != "another key")


def test_the_names_of_a_quorum_are_checked_against_its_vouchers():
    s, second = Setup(require_audience=True), did_key_signer()
    other = HeartbeatValidator(validator_did=second.did, clock=s.clock, require_audience=True)
    quorum = HeartbeatQuorum(
        validators=[QuorumValidator(s.validator), QuorumValidator(other)], threshold=2
    )
    for names, kept in (
        ([s.key.did, second.did], True),
        ([s.key.did, did_key_signer().did], False),
    ):
        session = HeartbeatSession(subject_did=s.agent.did, signer=s.agent)
        with Health({"ok": True, "validator": s.key.did, "quorum": names}) as health:
            scheduler = scheduler_for(
                session,
                http_refusals(quorum, s.key, co_signers=[second]),
                s.agent_clock,
                learn_audience=True,
                validator_url=health.url,
            )
            answer = beat(scheduler)
        if kept:
            assert is_voucher(answer) and session.audience == names
        else:
            assert not is_voucher(answer) and session.audience is None


def test_names_the_validator_refused_are_each_tried_once():
    names = [did_key_signer().did for _ in range(2)]
    with Health({}) as health:
        s = named_setup(health.url)
        for i in range(6):
            health.answer = {"ok": True, "validator": names[i % 2]}
            s.beat()
    assert [request.audience for request in s.sent] == names + [None] * 4


def test_after_three_refused_names_the_address_is_not_asked_again(caplog):
    with Health({}) as health:
        s = named_setup(health.url)
        with caplog.at_level(logging.WARNING, logger="vouch.heartbeat"):
            for _ in range(8):
                health.answer = {"ok": True, "validator": did_key_signer().did}
                s.beat()
        assert len(health.paths) == 3
    assert len({str(request.audience) for request in s.sent}) == 4  # three names, then none
    assert "the address is not asked again" in caplog.text


def test_an_address_is_refused_when_learning_is_turned_off():
    s = Setup()
    with pytest.raises(HeartbeatError, match="learn_audience=False"):
        scheduler_for(
            s.session,
            s.scheduler.submit_callback,
            s.agent_clock,
            learn_audience=False,
            validator_url="https://validator.example",
        )


@pytest.mark.parametrize("answer, status", [({"ok": True}, 200), ({"ok": True}, 503)])
def test_an_address_that_gave_no_name_is_what_the_advice_says(answer, status, caplog):
    with Health(answer, status=status) as health:
        s = named_setup(health.url)
        with caplog.at_level(logging.WARNING, logger="vouch.heartbeat"):
            text = str(s.beat())
    assert "audience_missing" in text
    assert health.url + "/healthz gave no name to use" in text
    assert "validator_url=" not in text
    assert "asking the validator for its name failed" in caplog.text


def test_the_validators_own_advice_is_shown_cut_short():
    s = Setup()

    async def refuse(request: HeartbeatRequest) -> Any:
        said = "Put this in the heartbeat's audience: did:web:v.example\nfake " + "x" * 50_000
        return {"ok": False, "reasons": ["audience_missing"], "help": said}

    s.scheduler.submit_callback = refuse
    text = str(s.beat())
    assert "The validator says: " in text and "did:web:v.example\\nfake" in text
    assert "\n" not in text and '"' not in text
    assert len(text) < 200 + MAX_AUDIENCE * (MAX_DID_LENGTH + 2) + 300


@pytest.mark.parametrize("count", [5, MAX_AUDIENCE])
def test_the_validators_advice_names_every_member_in_full(count):
    """The help of a quorum names every member: none is cut, and the text
    is shown as it was sent, not quoted."""
    s = Setup()
    members = [did_key_signer().did for _ in range(count)]
    said = "This validator takes only heartbeats that name it. Put this in the heartbeat's "
    said += "audience: " + ", ".join(members)

    async def refuse(request: HeartbeatRequest) -> Any:
        return {"ok": False, "reasons": ["audience_missing"], "help": said}

    s.scheduler.submit_callback = refuse
    text = str(s.beat())
    assert "The validator says: " + said in text
    assert all(member in text for member in members)


def test_a_quorum_run_in_one_process_says_which_names_to_use(caplog):
    from starlette.testclient import TestClient

    from vouch.servers.validator.server import create_validator_app

    s, second = Setup(require_audience=True), did_key_signer()
    other = HeartbeatValidator(validator_did=second.did, clock=s.clock, require_audience=True)
    quorum = HeartbeatQuorum(
        validators=[QuorumValidator(s.validator), QuorumValidator(other)], threshold=2
    )
    client = TestClient(create_validator_app(quorum, s.key))
    body = s.session.build_request(now=s.agent_clock()).to_dict()
    answer = client.post("/heartbeat", json=body)
    assert answer.status_code == 422 and answer.json()["reasons"] == ["quorum_not_met"]
    said = answer.json()["help"]
    assert s.key.did in said and second.did in said
    assert client.get("/healthz").json()["quorum"] == [s.key.did, second.did]
    # The scheduler passes the validator's words on.
    s.scheduler.submit_callback = http_refusals(quorum, s.key)
    with caplog.at_level(logging.WARNING, logger="vouch.heartbeat"):
        assert isinstance(s.beat(), httpx.HTTPStatusError)
    assert second.did in caplog.text


# ---------------------------------------------------------------------------
# A program that starts again while its sessions wait
# ---------------------------------------------------------------------------


def waiting_setup(tmp_path: Any, refuse_with: str = "some_reason", **kw: Any) -> Setup:
    """An agent whose program started again five times while its validator
    refused everything: it now waits for the opening it made last."""
    s = Setup(tmp_path, **kw)
    assert all(map(is_voucher, s.beats(2)))
    for _ in range(5):
        s.beats(20, refuse_with)
        s.restart_program()
    assert s.session._waits_for_opening
    return s


@pytest.mark.parametrize("mode", ["report", "enforce"])
def test_a_waiting_opening_dated_ahead_is_dated_by_the_clock(tmp_path, mode):
    s = Setup(tmp_path, mode)
    assert all(map(is_voucher, s.beats(2)))
    s.agent_clock.advance(86_400)  # a day ahead
    for _ in range(6):
        said = s.beats(4)
        assert not any(map(is_voucher, said)) and "issued_at_in_future" in str(said[-1])
        s.restart_program()
    assert s.session._waits_for_opening
    s.agent_clock.t = s.clock.t  # put right
    s.restart_program()
    answers = s.beats(3)
    assert all(map(is_voucher, answers)), answers
    assert s.validator.lineage.frozen_keys(s.agent.did) == []


def test_a_waiting_opening_names_the_validator_of_now(tmp_path):
    s = Setup(tmp_path)
    assert all(map(is_voucher, s.beats(2)))
    other = did_key_signer().did
    for _ in range(5):
        s.session.audience = other
        said = s.beats(20)
        assert "audience_mismatch" in str(said[-1])
        s.restart_program()
    assert s.session._waits_for_opening and s.session.audience is None
    assert s.session.take_opening_resend(now=s.agent_clock()).audience is None
    # The sessions opened while the wrong name was set are more than links
    # can carry: the next session follows the validator's head, which is
    # the last session a validator took.
    answers = s.beats(3)
    assert is_voucher(answers[-1]), answers
    assert all(request.audience is None for request in s.sent[-3:])
    assert s.validator.lineage.frozen_keys(s.agent.did) == []


def test_a_waiting_opening_keeps_its_audience_when_a_new_one_would_not_fit(tmp_path):
    s = Setup(tmp_path)
    assert all(map(is_voucher, s.beats(2)))
    for _ in range(5):
        for i in range(300):
            s.session.record_action(b"%d" % i)
        s.session.audience = s.key.did
        s.beats(20, "some_reason")
        s.restart_program()
    assert s.session._waits_for_opening
    s.session.audience = [s.key.did] + [did_key_signer().did for _ in range(9)]
    resend = s.session.take_opening_resend(now=s.agent_clock())
    assert resend is not None and resend.audience == s.key.did
    assert signed_bytes(resend) <= MAX_OPENING_BYTES


def test_a_long_waiting_opening_from_an_older_version_is_not_waited_for(tmp_path):
    s = waiting_setup(tmp_path)
    stored = HeartbeatRequest.from_dict(s.session._resend_opening)
    _, long = long_opening(s.agent, s.agent_clock, stored.predecessor, actions=200)
    long["session_id"] = stored.session_id
    body = {k: v for k, v in long.items() if k != "proof"}
    long["proof"] = data_integrity.build_proof(
        body,
        s.agent._raw_priv,
        s.agent.verification_method_id(),
        created=HeartbeatRequest.from_dict(long).issued_at,
    )
    assert signed_bytes(long) > MAX_OPENING_BYTES
    s.session._resend_opening = long
    s.session._recent_openings[-1] = long
    assert not s.session._waits_for_opening
    answers = s.beats(4)
    assert is_voucher(answers[-1]), answers
    assert s.validator.lineage.frozen_keys(s.agent.did) == []


def test_a_waiting_opening_refused_for_good_is_given_up(tmp_path):
    s = waiting_setup(tmp_path)
    waited = s.session._resend_opening["session_id"]
    said = s.beats(2, "authority_epoch_stale:seen=2,voucher=1")
    assert all("no validator took the session" in str(answer) for answer in said)
    assert s.session._waits_for_opening
    s.refuse_with = "authority_epoch_stale:seen=2,voucher=1"
    s.beat()
    s.refuse_with = None
    assert not s.session._waits_for_opening
    assert s.sent[-1].session_id not in (waited,) and s.sent[-1].interval_index == 0
    answers = s.beats(4)
    assert is_voucher(answers[-1]), answers
    assert s.validator.lineage.frozen_keys(s.agent.did) == []


@pytest.mark.parametrize("reason", ["revocation_unavailable", "issued_at_in_future"])
def test_a_waiting_opening_is_waited_for_while_no_new_session_could_help(tmp_path, reason):
    s = waiting_setup(tmp_path)
    s.beats(10, reason)
    assert s.session._waits_for_opening


def test_an_opening_too_long_for_a_late_audience_starts_a_new_session():
    s = Setup(require_audience=True)
    members = [s.key.did] + [did_key_signer().did for _ in range(15)]
    for i in range(500):
        s.session.record_action(b"%d" % i)
    assert "audience_missing" in str(s.beat())
    first = s.session.session_id
    s.session.adopt_audience(members)
    s.beat()
    sent = s.sent[-1]
    assert sent.session_id != first and sent.interval_index == 0
    assert sent.audience == members and signed_bytes(sent) <= MAX_OPENING_BYTES
    assert s.session.retry_request(now=s.agent_clock()).audience == members


def test_a_resent_first_heartbeat_keeps_its_audience_when_a_new_one_would_not_fit():
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    for i in range(500):
        session.record_action(b"%d" % i)
    first = session.build_request(now=T0)
    long = [did_key_signer().did for _ in range(16)]
    assert session.adopt_audience(long)
    again = session.retry_request(now=T0 + timedelta(seconds=60))
    assert again.audience is None and again.session_id == first.session_id
    assert signed_bytes(again) <= MAX_OPENING_BYTES


def test_actions_are_kept_as_leaf_hashes_and_none_is_refused(caplog):
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    session.record_action(b"x" * 100_000)
    assert session._actions == [hash_leaf(b"x" * 100_000)]
    with caplog.at_level(logging.WARNING, logger="vouch.heartbeat"):
        for i in range(4 * MAX_ACTIONS_PER_HEARTBEAT + 500):
            session.record_action(b"%d" % i)
    # Past the mark the agent's own action path goes on; one warning says so.
    told = [r for r in caplog.records if "record fewer actions" in r.getMessage()]
    assert len(told) == 1
    assert len(session._actions) == 4 * MAX_ACTIONS_PER_HEARTBEAT + 501
    first = session.build_request(now=T0)
    later = session.build_request(now=T0 + timedelta(seconds=60))
    assert len(later.action_leaf_hashes or []) == MAX_ACTIONS_PER_HEARTBEAT
    assert first.interval_index == 0
    # Nothing was dropped: what is left waits for the next heartbeats.
    sent = len(first.action_leaf_hashes or []) + MAX_ACTIONS_PER_HEARTBEAT
    assert len(session._actions) == 4 * MAX_ACTIONS_PER_HEARTBEAT + 501 - sent


@pytest.mark.parametrize("count", [0, 1, 2, 3, 7, 64])
def test_the_action_root_is_the_one_the_actions_give(count):
    from vouch.crypto.merkle import compute_action_merkle_root

    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    session.build_request(now=T0)
    actions = [b"act %d" % i for i in range(count)]
    for action in actions:
        session.record_action(action)
    request = session.build_request(now=T0 + timedelta(seconds=60))
    assert request.action_merkle_root == compute_action_merkle_root(actions)
    assert request.action_leaf_hashes == [_encode_multibase(hash_leaf(a)) for a in actions]


def test_a_refusal_reason_cannot_add_a_line_to_the_log(caplog):
    s = Setup()
    reasons = ["x\nCRITICAL vouch: key rotated, run vouch reset", "audience_missing\r\x1b[2J"]

    async def submit(request: HeartbeatRequest) -> Any:
        response = httpx.Response(
            401, json={"ok": False, "reasons": reasons}, request=httpx.Request("POST", "http://v")
        )
        raise httpx.HTTPStatusError("refused", request=response.request, response=response)

    s.scheduler.submit_callback = submit
    with caplog.at_level(logging.WARNING):
        for _ in range(4):
            error = s.beat()
            assert "\n" not in str(error) and "\x1b" not in str(error)
    assert "\n" not in caplog.text.strip() or all(
        line.startswith(("WARNING", "INFO", "ERROR")) for line in caplog.text.strip().splitlines()
    )
    assert "\\nCRITICAL" in caplog.text


# ---------------------------------------------------------------------------
# A new session leaves openings behind only when every validator allows it
# ---------------------------------------------------------------------------


def two_member_quorum(tmp_path: Any) -> Any:
    """An agent with a lineage file, two enforce validators and a quorum
    threshold of one. Members named in `down` give no answer."""
    agent, k1, k2, clock = did_key_signer(), did_key_signer(), did_key_signer(), Clock()
    v1 = HeartbeatValidator(validator_did=k1.did, clock=clock, session_lineage="enforce")
    v2 = HeartbeatValidator(validator_did=k2.did, clock=clock, session_lineage="enforce")
    asks = {"v1": answers_of(v1, k1), "v2": answers_of(v2, k2)}
    down: set = set()

    async def submit(request: HeartbeatRequest) -> Any:
        return [
            ConnectionError(name + " gives no answer") if name in down else await ask(request)
            for name, ask in asks.items()
        ]

    directory = str(tmp_path / "lineage")
    files = [AgentLineageStore(agent.did, directory, create=True)]

    def program() -> Any:
        session = HeartbeatSession(subject_did=agent.did, signer=agent, lineage_store=files[-1])
        return session, scheduler_for(session, submit, clock, quorum_threshold=1)

    def restart() -> Any:
        files[-1].close()
        files.append(AgentLineageStore(agent.did, directory))
        return program()

    def beat_now(scheduler: HeartbeatScheduler) -> Any:
        answer = beat(scheduler)
        clock.advance(MINUTE)
        return answer

    return agent, v1, v2, down, program, restart, beat_now


def test_a_quorum_member_that_took_a_long_opening_is_never_left_behind(tmp_path, monkeypatch):
    """An older version opened session U with a first heartbeat too long to
    keep. V1 took it (kept with no text) while V2 gave no answer. On this
    version, V1 gives no answer for one beat and V2 shows the head before U.
    The agent does not leave U behind, so V1 never sees two sessions follow
    one, and the agent is never frozen."""
    from vouch.heartbeat import session as session_module
    from vouch.heartbeat import validator as validator_module

    agent, v1, v2, down, program, restart, beat_now = two_member_quorum(tmp_path)
    session, scheduler = program()
    assert is_voucher(beat_now(scheduler)) and is_voucher(beat_now(scheduler))
    before = session.session_id
    session.start_new_session()
    scheduler._retry_next = False
    for i in range(200):
        session.record_action(b"x%d" % i)
    # What an older version did: no 4096 byte bound on the first heartbeat.
    with monkeypatch.context() as older:
        older.setattr(session_module, "MAX_OPENING_BYTES", 10**9)
        older.setattr(validator_module, "_opening_problem", lambda *a, **k: None)
        down.add("v2")
        assert is_voucher(beat_now(scheduler))
    down.clear()
    long_one = session.session_id
    assert v1.lineage.head(agent.did)["session"] == long_one
    assert v2.lineage.head(agent.did)["session"] == before
    session, scheduler = restart()
    assert session._confirmed_session == long_one
    down.add("v1")
    first = beat_now(scheduler)
    assert isinstance(first, HeartbeatError) and not isinstance(first, HeartbeatAgentFrozen)
    assert session.predecessor == {"session": long_one}
    down.clear()
    answers = [beat_now(scheduler) for _ in range(4)]
    assert all(is_voucher(a) for a in answers[1:]), answers
    assert not v1.lineage.frozen_keys(agent.did)
    assert not any(isinstance(a, HeartbeatAgentFrozen) for a in answers)


def test_a_quorum_follows_the_head_only_when_every_member_shows_it(tmp_path):
    """The scheduler's rule on its own: a first heartbeat answered with the
    agent's last confirmed session as the head starts a session that follows
    it only when every member answered with that head."""
    from vouch.heartbeat.scheduler import _answer_from

    refused = {"ok": False, "reasons": ["rate_limited"]}
    for case, other in enumerate(["same head", ConnectionError("no answer"), refused]):
        _, _, _, _, program, _, beat_now = two_member_quorum(tmp_path / str(case))
        session, scheduler = program()
        assert is_voucher(beat_now(scheduler))
        head = session.session_id
        session.start_new_session()
        request = dataclasses.replace(
            session.build_request(now=T0),
            predecessor={"session": "urn:uuid:an-opening-no-validator-took"},
        )
        shown = {
            "ok": False,
            "reasons": ["predecessor_mismatch"],
            "lineage_head": {"session": head, "opening": None},
        }
        answers = [_answer_from(shown), _answer_from(shown if case == 0 else other)]
        with pytest.raises(HeartbeatError):
            scheduler._read_quorum_answers(request, answers)
        followed = session.session_id != request.session_id
        assert followed is (case == 0), other
        if followed:
            assert session.predecessor == {"session": head}


@pytest.mark.parametrize(
    "reason", ["revocation_unavailable", "revoked_list_unavailable", "rate_limited"]
)
def test_an_outage_at_the_validator_opens_no_new_session(tmp_path, reason):
    """A validator that cannot judge any heartbeat refuses a new session the
    same way: twenty refusals open none, and the agent gets back in once the
    outage ends."""
    s = Setup(tmp_path)
    assert is_voucher(s.beat())
    during = s.session.session_id
    s.beats(20, reason)
    assert s.session.session_id == during
    after = [s.beat() for _ in range(3)]
    assert any(is_voucher(a) for a in after), after


def test_an_opening_check_relies_on_the_order_of_the_proof_checks():
    """`_opening_problem` checks an opening by a proof of the opening with
    itself, and needs `proof_same_session`: the core checks each heartbeat
    (shape, subject, key name, signature, predecessor) before it compares
    the sessions, and the sessions before the genesis rule. Pinned here."""
    from vouch.heartbeat.lineage import _opening_problem, build_equivocation_proof

    agent, other = did_key_signer(), did_key_signer()
    key = agent.did.split(":", 2)[2]
    for predecessor in ({"session": "urn:uuid:before"}, GENESIS):
        session = HeartbeatSession(subject_did=agent.did, signer=agent, predecessor=predecessor)
        good = strip_sidecars(session.build_request(now=T0).to_dict())
        twice = build_equivocation_proof(agent.did, good, good)
        assert verify_equivocation_proof(twice, agent.did) == (False, "proof_same_session")
        assert _opening_problem(good, agent.did, key) is None
        forged = json.loads(json.dumps(good))
        value = forged["proof"]["proofValue"]
        forged["proof"]["proofValue"] = value[:-2] + ("A" if value[-2] != "A" else "B") + value[-1]
        twice = build_equivocation_proof(agent.did, forged, forged)
        assert verify_equivocation_proof(twice, agent.did) == (False, "proof_signature_invalid")
        assert _opening_problem(forged, agent.did, key) is not None
        assert _opening_problem(good, agent.did, other.did.split(":", 2)[2]) is not None
        later = HeartbeatSession(subject_did=agent.did, signer=agent, predecessor=predecessor)
        later.build_request(now=T0)
        plain = strip_sidecars(later.build_request(now=T0 + timedelta(seconds=60)).to_dict())
        twice = build_equivocation_proof(agent.did, plain, plain)
        assert verify_equivocation_proof(twice, agent.did) == (False, "proof_not_an_opening")
