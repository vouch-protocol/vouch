"""Heartbeat sessions recover by themselves after a pause.

- One validator follows the same rule as a quorum for a lapse: the scheduler
  starts a new session that follows the lapsed one.
- A heartbeat names its key the way the key is published.
- A session's first heartbeat reveals no canary, and only that one names a
  predecessor.
- A heartbeat carries at most 10,000 actions. A session keeps every action
  that waits, as its leaf hash, and logs a warning past 40,000.
- A copied process never uses the session of the process it was copied from.
- An agent that names no validator is told what to do.

Every clock here is a fake one, and every validator answers in this
process. No test waits.
"""

from __future__ import annotations

import asyncio
import base64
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
from vouch.crypto import data_integrity, multikey  # noqa: E402
from vouch.crypto.merkle import _encode_multibase, hash_leaf  # noqa: E402
from vouch.heartbeat.lineage import (  # noqa: E402
    AgentLineageStore,
    LineageError,
    verify_equivocation_proof,
)
from vouch.heartbeat.quorum import HeartbeatQuorum, QuorumValidator  # noqa: E402
from vouch.heartbeat.scheduler import HeartbeatScheduler  # noqa: E402
from vouch.heartbeat.session import (  # noqa: E402
    _MAX_ACTIONS_PER_HEARTBEAT,
    HeartbeatAgentFrozen,
    HeartbeatChainBroken,
    HeartbeatError,
    HeartbeatKeyCopySuspected,
    HeartbeatRequest,
    HeartbeatSession,
)
from vouch.heartbeat.validator import (  # noqa: E402
    HeartbeatValidator,
    session_key,
)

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
    client's own error for a refusal. Each error it raises is kept in
    ``submit.raised``: the test client picks the HTTP client (httpx, or
    httpx2 where it is installed, as it is next to mcp 2.x), so the error's
    class is the test client's choice."""
    from starlette.testclient import TestClient

    from vouch.servers.validator.server import create_validator_app

    client = TestClient(create_validator_app(validator, key, **app_options))
    raised: List[Exception] = []

    async def submit(request: HeartbeatRequest) -> Any:
        answer = client.post("/heartbeat", json=request.to_dict())
        try:
            answer.raise_for_status()
        except Exception as e:  # noqa: BLE001 - kept, then raised as it is
            raised.append(e)
            raise
        return answer.json()

    submit.raised = raised  # type: ignore[attr-defined]
    return submit


def is_the_callbacks_error(answer: Any, submit: Any) -> bool:
    """Whether a beat ended with the HTTP error the callback raised."""
    return bool(submit.raised) and answer is submit.raised[-1]


def test_a_lapse_is_read_from_an_http_error(tmp_path, caplog):
    s = Setup(tmp_path)
    s.scheduler.submit_callback = submit = http_refusals(s.validator, s.key)
    assert is_voucher(s.beat())
    s.advance(4 * MINUTE)
    with caplog.at_level(logging.WARNING, logger="vouch.heartbeat"):
        late = s.beat()
    assert is_the_callbacks_error(late, submit)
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
    s.scheduler.submit_callback = submit = http_refusals(quorum, s.key)
    assert is_voucher(s.beat())
    s.advance(4 * MINUTE)
    late = s.beat()
    assert is_the_callbacks_error(late, submit)
    assert is_voucher(s.beat())


@pytest.mark.parametrize("minutes", [4, 6])
def test_a_first_heartbeat_whose_answer_was_lost_recovers_after_a_pause(tmp_path, minutes):
    """The validator took the session's first heartbeat, the answer was lost,
    and the computer slept. The resend is answered as lapsed, and the
    scheduler goes on in a new session that follows it."""
    s = Setup(tmp_path)
    ask = s.scheduler.submit_callback

    async def lost(request: HeartbeatRequest) -> Any:
        await ask(request)
        raise ConnectionError("the answer was lost")

    s.scheduler.submit_callback = lost
    assert isinstance(s.beat(), ConnectionError)
    first = s.session.session_id
    s.scheduler.submit_callback = ask
    s.advance(minutes * MINUTE)
    late = s.beat()
    assert isinstance(late, HeartbeatError) and "a new session starts" in str(late)
    opening = s.beat()
    assert is_voucher(opening)
    assert s.sent[-1].interval_index == 0 and s.sent[-1].predecessor == {"session": first}
    assert is_voucher(s.beat())


def test_every_lapse_is_followed_by_a_session_that_names_it(tmp_path):
    s = Setup(tmp_path)
    sessions = []
    for _ in range(3):
        assert is_voucher(s.beat())
        assert is_voucher(s.beat())
        sessions.append(s.session.session_id)
        s.advance(4 * MINUTE)
        assert "a new session starts" in str(s.beat())
    openings = [r for r in s.accepted if r.interval_index == 0]
    assert [o.predecessor for o in openings[1:]] == [{"session": x} for x in sessions[:-1]]


def test_a_lapse_with_a_quorum_starts_a_new_session_as_before():
    s = Setup()
    other = did_key_signer()
    second = HeartbeatValidator(validator_did=other.did, clock=s.clock)
    ask_first = answers_of(s.validator, s.key)
    ask_second = answers_of(second, other)

    async def both(request: HeartbeatRequest) -> Any:
        return [await ask_first(request), await ask_second(request)]

    s.scheduler.submit_callback = both
    assert is_voucher(s.beat())
    before = s.session.session_id
    s.advance(4 * MINUTE)
    assert "a new session starts" in str(s.beat())
    assert s.session.session_id != before
    assert is_voucher(s.beat())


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
    "count", [_MAX_ACTIONS_PER_HEARTBEAT, _MAX_ACTIONS_PER_HEARTBEAT + 1, 25_001]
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
    for _ in range(count // _MAX_ACTIONS_PER_HEARTBEAT + 1):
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
        assert 0 < len(more) <= _MAX_ACTIONS_PER_HEARTBEAT
        seen.extend(more)
    assert s.session.build_request(now=s.clock()).action_leaf_hashes == []
    assert len(set(seen)) == len(seen) == threads * each


def test_the_limit_is_the_one_the_service_has():
    from vouch.servers.validator.server import MAX_ACTION_LEAF_HASHES

    assert _MAX_ACTIONS_PER_HEARTBEAT == MAX_ACTION_LEAF_HASHES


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
    assert "GET /healthz" in text and "audience" in text and "validator_url" not in text


def test_a_missing_audience_in_an_http_error_is_explained_in_the_log(caplog):
    s = Setup(require_audience=True)
    s.scheduler.submit_callback = submit = http_refusals(s.validator, s.key)
    with caplog.at_level(logging.WARNING, logger="vouch.heartbeat"):
        assert is_the_callbacks_error(s.beat(), submit)
    assert "audience_missing" in caplog.text
    assert "Set audience on the HeartbeatSession" in caplog.text


def test_the_service_says_which_name_to_use():
    from starlette.testclient import TestClient

    from vouch.servers.validator.server import create_validator_app

    s = Setup(require_audience=True)
    client = TestClient(create_validator_app(s.validator, s.key))
    body = s.session.build_request(now=s.agent_clock()).to_dict()
    answer = client.post("/heartbeat", json=body)
    assert answer.status_code == 422 and answer.json()["reasons"] == ["audience_missing"]
    assert s.key.did in answer.json()["help"]
    # The names are for a person to read: the scheduler takes no names from
    # a refusal.
    assert "audience" not in answer.json()
    s.session.audience = s.key.did
    s.session.start_new_session()
    body = s.session.build_request(now=s.agent_clock()).to_dict()
    assert client.post("/heartbeat", json=body).status_code == 200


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
    # The scheduler reads each member's reasons, and says what to do.
    s.scheduler.submit_callback = submit = http_refusals(quorum, s.key)
    with caplog.at_level(logging.WARNING, logger="vouch.heartbeat"):
        assert is_the_callbacks_error(s.beat(), submit)
    assert "audience_missing" in caplog.text and "Set audience" in caplog.text
    assert s.session.audience is None


def test_actions_are_kept_as_leaf_hashes_and_none_is_refused(caplog):
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    session.record_action(b"x" * 100_000)
    assert session._actions == [hash_leaf(b"x" * 100_000)]
    with caplog.at_level(logging.WARNING, logger="vouch.heartbeat"):
        for i in range(4 * _MAX_ACTIONS_PER_HEARTBEAT + 500):
            session.record_action(b"%d" % i)
    # Past the mark the agent's own action path goes on; one warning says so.
    told = [r for r in caplog.records if "record fewer actions" in r.getMessage()]
    assert len(told) == 1
    assert len(session._actions) == 4 * _MAX_ACTIONS_PER_HEARTBEAT + 501
    first = session.build_request(now=T0)
    later = session.build_request(now=T0 + timedelta(seconds=60))
    assert len(later.action_leaf_hashes or []) == _MAX_ACTIONS_PER_HEARTBEAT
    assert first.interval_index == 0
    # Nothing was dropped: what is left waits for the next heartbeats.
    sent = len(first.action_leaf_hashes or []) + _MAX_ACTIONS_PER_HEARTBEAT
    assert len(session._actions) == 4 * _MAX_ACTIONS_PER_HEARTBEAT + 501 - sent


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
    reasons = ["x\nCRITICAL vouch: key rotated, run vouch reset\r\x1b[2J", "audience_missing"]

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
