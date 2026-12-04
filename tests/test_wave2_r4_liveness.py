"""Heartbeat liveness, round 4: an out-of-order heartbeat is told only that,
two chains in one session are reported (never hidden by a new session), the
scheduler reads a refusal carried by an HTTP error and counts the quorum, a
gap the earlier reveals cannot cover lapses the session, a failed signature
leaves the chain where it was, an audience refusal resends the same
heartbeat, quorum members refuse old heartbeats, subjects must be DIDs, and
the docs say how the scheduler names its validator and when to resend."""

from __future__ import annotations

import asyncio
import base64
import json
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import pytest

from vouch import Signer, generate_identity
from vouch.crypto import multikey
from vouch.heartbeat.session import (
    HeartbeatChainBroken,
    HeartbeatError,
    HeartbeatQuorumNotMet,
    HeartbeatRequest,
    HeartbeatSession,
)
from vouch.heartbeat.scheduler import HeartbeatScheduler
from vouch.heartbeat.validator import (
    HeartbeatStoreInterface,
    HeartbeatValidator,
    _legacy_session_key,
    session_key,
)
from vouch.heartbeat.voucher import verify_session_voucher_quorum
from vouch.credential import build_session_voucher, sign_session_voucher

T0 = datetime(2026, 12, 3, 6, 0, 0, tzinfo=timezone.utc)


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
    if did.startswith("did:"):
        return Signer(private_key=kp.private_key_jwk, did=did)
    # A hostile signer whose "DID" is not one: the Signer refuses to be made
    # with it, so it is made with a DID and then given the odd name.
    signer = Signer(private_key=kp.private_key_jwk, did="did:example:placeholder")
    signer.did = did
    return signer


def quorum_of(clock: Clock, n: int = 3, **kw: Any):
    signers = [did_key_signer() for _ in range(n)]
    members = [s.did for s in signers]
    validators = [
        HeartbeatValidator(validator_did=s.did, quorum_members=members, clock=clock, **kw)
        for s in signers
    ]
    return signers, validators, members


def same_session_twin(session: HeartbeatSession) -> HeartbeatSession:
    """A second agent process that holds the same key and the same canary
    state as `session` (a restored snapshot): from here on the two build
    their own heartbeats in the same session."""
    twin = HeartbeatSession(
        subject_did=session.subject_did,
        signer=session.signer,
        audience=session.audience,
        session_id=session.session_id,
    )
    twin.chain._pending_secret = session.chain._pending_secret
    twin.chain._started = session.chain._started
    twin._interval_index = session._interval_index
    twin._sent_reveals = list(session._sent_reveals)
    return twin


class Fanout:
    """A submit callback that sends each heartbeat to the members in `order`
    and returns one answer per member, in member order. A member in `down`
    answers with an error; one in `script` answers what the script says."""

    def __init__(self, validators, signers, order=None) -> None:
        self.validators = validators
        self.signers = signers
        self.order = list(order) if order is not None else list(range(len(validators)))
        self.down: set = set()
        self.script: Dict[int, Any] = {}
        self.sent: List[Dict[str, Any]] = []

    def answer(self, i: int, body: Dict[str, Any]) -> Any:
        if i in self.down:
            return ConnectionError("member is down")
        if i in self.script:
            return self.script[i]
        result = self.validators[i].validate(body)
        if result.ok:
            voucher = sign_session_voucher(result.session_voucher, self.signers[i])
            return {"ok": True, "session_voucher": voucher, "reasons": []}
        refusal = {"ok": False, "session_voucher": None, "reasons": result.reasons}
        if result.evidence:
            refusal["evidence"] = result.evidence  # as `vouch validator` answers
        return refusal

    async def __call__(self, request: HeartbeatRequest) -> List[Any]:
        body = request.to_dict()
        self.sent.append(body)
        answers: Dict[int, Any] = {}
        for i in self.order:
            answers[i] = self.answer(i, body)
        return [answers[i] for i in range(len(self.validators))]


def beat(scheduler: HeartbeatScheduler) -> Any:
    try:
        return asyncio.run(scheduler.beat_once())
    except Exception as e:  # noqa: BLE001 - the test reads the error
        return e


class FakeResponse:
    def __init__(self, status: int, body: Any) -> None:
        self.status_code = status
        self._body = body

    def json(self) -> Any:
        if isinstance(self._body, Exception):
            raise self._body
        return self._body


class FakeHTTPError(Exception):
    """Shaped like httpx.HTTPStatusError / requests.HTTPError: it keeps the
    response, whose json() reads the answer body."""

    def __init__(self, status: int, body: Any) -> None:
        super().__init__(f"{status} error")
        self.response = FakeResponse(status, body)


def raising(answer: Any) -> Any:
    """What `resp.raise_for_status()` turns a 4xx answer into."""
    if isinstance(answer, dict) and answer.get("ok") is False:
        return FakeHTTPError(422, answer)
    return answer


# ---------------------------------------------------------------------------
# M-R4-1 (validator): an out-of-order heartbeat is told only that, and a
# second heartbeat for the interval accepted last breaks the chain
# ---------------------------------------------------------------------------


def test_an_older_heartbeat_is_refused_as_out_of_order_only():
    clock = Clock()
    validator = HeartbeatValidator(validator_did="did:web:v.example", clock=clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    first = session.build_request(now=clock())
    assert validator.validate(first.to_dict()).ok
    clock.advance(60)
    assert validator.validate(session.build_request(now=clock()).to_dict()).ok
    clock.advance(5)
    older = validator.validate(first.to_dict(resign=agent))
    assert older.reasons == ["stale_interval_index:0<= last=1"]
    state = validator.session_state(agent.did, session.session_id)
    assert not state.get("canary_broken") and not state.get("lapsed")
    # The session goes on: the refusal named nothing it did not latch.
    clock.advance(55)
    assert validator.validate(session.build_request(now=clock()).to_dict()).ok


def test_a_second_heartbeat_for_the_last_interval_breaks_the_chain():
    clock = Clock()
    validator = HeartbeatValidator(validator_did="did:web:v.example", clock=clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert validator.validate(session.build_request(now=clock()).to_dict()).ok
    twin = same_session_twin(session)
    clock.advance(60)
    assert validator.validate(session.build_request(now=clock()).to_dict()).ok
    other = validator.validate(twin.build_request(now=clock()).to_dict())
    assert other.reasons == ["canary_chain_broken"]
    assert validator.session_state(agent.did, session.session_id)["canary_broken"] is True
    clock.advance(60)
    assert validator.validate(session.build_request(now=clock()).to_dict()).reasons == [
        "canary_chain_broken"
    ]


def test_a_copy_of_the_accepted_heartbeat_never_breaks_the_chain():
    clock = Clock()
    validator = HeartbeatValidator(validator_did="did:web:v.example", clock=clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    sent = session.build_request(now=clock()).to_dict()
    assert validator.validate(sent).ok
    assert validator.validate(sent).reasons == ["stale_interval_index:0<= last=0"]
    assert not validator.session_state(agent.did, session.session_id).get("canary_broken")


# ---------------------------------------------------------------------------
# M-R4-1 (scheduler): a broken chain is reported, never hidden by a restart
# ---------------------------------------------------------------------------


def test_two_copies_of_an_agent_in_one_quorum_session_are_both_reported():
    clock = Clock()
    signers, validators, members = quorum_of(clock)
    agent = did_key_signer()
    one = HeartbeatSession(subject_did=agent.did, signer=agent, audience=members)
    failures: Dict[str, List[BaseException]] = {"one": [], "two": []}

    def on_failure(name):
        async def record(exc: Exception) -> None:
            failures[name].append(exc)

        return record

    sched_one = HeartbeatScheduler(
        session=one,
        interval_seconds=60,
        submit_callback=Fanout(validators, signers, order=[0, 1, 2]),
        clock=clock,
        on_failure=on_failure("one"),
    )
    for _ in range(2):
        assert isinstance(beat(sched_one), dict)
        clock.advance(60)
    two = same_session_twin(one)
    sched_two = HeartbeatScheduler(
        session=two,
        interval_seconds=60,
        submit_callback=Fanout(validators, signers, order=[2, 0, 1]),
        clock=clock,
        on_failure=on_failure("two"),
    )
    first_session = one.session_id

    async def both() -> None:
        async def run(sched: HeartbeatScheduler) -> None:
            try:
                await sched.beat_once()
            except Exception as exc:  # noqa: BLE001 - as _run does
                await sched._handle_failure(exc)

        await asyncio.gather(run(sched_one), run(sched_two))

    for _ in range(3):
        asyncio.run(both())
        clock.advance(60)
    # Neither copy started a new session on its own, and both were reported.
    assert one.session_id == two.session_id == first_session
    for name in ("one", "two"):
        assert any(isinstance(e, HeartbeatChainBroken) for e in failures[name]), failures[name]
    for v in validators:
        assert v.session_state(agent.did, first_session)["canary_broken"] is True


def test_one_member_answering_a_broken_chain_waits_a_beat_then_is_reported():
    clock = Clock()
    signers, validators, members = quorum_of(clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=members)
    fanout = Fanout(validators, signers)
    fanout.script[2] = {"ok": False, "reasons": ["canary_chain_broken"]}
    sched = HeartbeatScheduler(
        session=session, interval_seconds=60, submit_callback=fanout, clock=clock
    )
    first_session = session.session_id
    assert isinstance(beat(sched), dict)  # one answer alone: wait
    for _ in range(4):
        clock.advance(60)
        error = beat(sched)
        # The answer shows nothing to check it with: reported, never as a key copy.
        assert isinstance(error, HeartbeatError), error
        assert not isinstance(error, HeartbeatChainBroken), error
        assert "validator 2 " in str(error) and "could not be checked" in str(error)
    # The session went on at the other members, reveals and all.
    assert session.session_id == first_session
    assert [b["interval_index"] for b in fanout.sent] == [0, 1, 2, 3, 4]
    assert all("canaryReveal" in b for b in fanout.sent[1:])
    assert verify_session_voucher_quorum(sched.latest_vouchers, members, 2, at_time=clock())[0]


def test_a_broken_chain_is_reported_at_once_when_the_rest_cannot_make_the_quorum():
    clock = Clock()
    signers, validators, members = quorum_of(clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=members)
    fanout = Fanout(validators, signers)
    sched = HeartbeatScheduler(
        session=session, interval_seconds=60, submit_callback=fanout, clock=clock
    )
    assert isinstance(beat(sched), dict)
    clock.advance(60)
    fanout.script[1] = {"ok": False, "reasons": ["canary_chain_broken"]}
    fanout.down = {2}
    error = beat(sched)
    assert isinstance(error, HeartbeatError) and not isinstance(error, HeartbeatChainBroken)
    assert "validator 1 " in str(error) and "could not be checked" in str(error)
    assert fanout.sent[-1]["session_id"] == session.session_id


def test_a_restart_on_a_broken_chain_is_opt_in():
    clock = Clock()
    signers, validators, members = quorum_of(clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=members)
    fanout = Fanout(validators, signers)
    fanout.script[2] = {"ok": False, "reasons": ["canary_chain_broken"]}
    sched = HeartbeatScheduler(
        session=session,
        interval_seconds=60,
        submit_callback=fanout,
        clock=clock,
        restart_on_broken_chain=True,
    )
    first_session = session.session_id
    assert isinstance(beat(sched), dict)
    assert session.session_id != first_session


def test_a_single_validator_reports_a_broken_chain_with_its_own_error():
    clock = Clock()
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)

    async def refuse(request: HeartbeatRequest) -> Dict[str, Any]:
        return {"ok": False, "reasons": ["canary_chain_broken"]}

    error = beat(
        HeartbeatScheduler(
            session=session, interval_seconds=60, submit_callback=refuse, clock=clock
        )
    )
    # Nothing in the answer can be checked: a plain error, never a key copy.
    assert isinstance(error, HeartbeatError) and not isinstance(error, HeartbeatChainBroken)
    assert "canary_chain_broken" in str(error) and "could not be checked" in str(error)

    async def refuse_http(request: HeartbeatRequest) -> Dict[str, Any]:
        raise FakeHTTPError(422, {"ok": False, "reasons": ["canary_chain_broken"]})

    other = HeartbeatSession(subject_did=agent.did, signer=agent)
    error = beat(
        HeartbeatScheduler(
            session=other, interval_seconds=60, submit_callback=refuse_http, clock=clock
        )
    )
    assert isinstance(error, HeartbeatError) and not isinstance(error, HeartbeatChainBroken)
    assert isinstance(error.__cause__, FakeHTTPError)


# ---------------------------------------------------------------------------
# M-R4-2: refusals carried by HTTP errors count, and so does the quorum
# ---------------------------------------------------------------------------


def test_a_refusal_carried_by_an_http_error_restarts_a_lapsed_member():
    clock = Clock()
    signers, validators, members = quorum_of(clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=members)
    inner = Fanout(validators, signers)

    async def raise_for_status(request: HeartbeatRequest) -> List[Any]:
        return [raising(a) for a in await inner(request)]

    sched = HeartbeatScheduler(
        session=session, interval_seconds=60, submit_callback=raise_for_status, clock=clock
    )
    assert isinstance(beat(sched), dict)
    first_session = session.session_id
    inner.down = {1}
    for _ in range(3):  # more than the members' max_missed_intervals
        clock.advance(60)
        assert isinstance(beat(sched), dict)
    inner.down = set()
    clock.advance(60)
    assert isinstance(beat(sched), dict)  # member 1 answers 422 missed_heartbeats
    assert session.session_id != first_session
    clock.advance(60)
    assert isinstance(beat(sched), dict)
    assert len(sched.latest_vouchers) == 3


def test_an_http_error_is_never_read_as_an_acceptance():
    clock = Clock()
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience="did:web:a.example")

    async def odd(request: HeartbeatRequest) -> List[Any]:
        return [
            FakeHTTPError(500, {"ok": True, "session_voucher": {"type": ["SessionVoucher"]}}),
            FakeHTTPError(502, ValueError("not json")),
        ]

    error = beat(
        HeartbeatScheduler(session=session, interval_seconds=60, submit_callback=odd, clock=clock)
    )
    assert isinstance(error, HeartbeatQuorumNotMet)
    assert "no validator accepted" in str(error)


def test_fewer_acceptances_than_the_quorum_threshold_raise_and_move_on():
    clock = Clock()
    signers, validators, members = quorum_of(clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=members)
    fanout = Fanout(validators, signers)
    sched = HeartbeatScheduler(
        session=session, interval_seconds=60, submit_callback=fanout, clock=clock
    )
    assert isinstance(beat(sched), dict)
    fanout.down = {1, 2}
    clock.advance(60)
    error = beat(sched)
    assert isinstance(error, HeartbeatQuorumNotMet) and "only 1 of 3" in str(error)
    clock.advance(60)
    beat(sched)
    # Member 0 accepted, so the scheduler moved on to a new heartbeat.
    assert fanout.sent[-1]["interval_index"] == fanout.sent[-2]["interval_index"] + 1
    # A threshold of one keeps going quietly with one member.
    quiet = HeartbeatScheduler(
        session=HeartbeatSession(subject_did=agent.did, signer=agent, audience=members),
        interval_seconds=60,
        submit_callback=fanout,
        clock=clock,
        quorum_threshold=1,
    )
    assert isinstance(beat(quiet), dict)


def test_a_member_that_keeps_refusing_starts_a_new_session():
    clock = Clock()
    signers, validators, members = quorum_of(clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=members)
    fanout = Fanout(validators, signers)
    fanout.script[2] = {"ok": False, "reasons": ["something_new"]}
    sched = HeartbeatScheduler(
        session=session, interval_seconds=60, submit_callback=fanout, clock=clock
    )
    first_session = session.session_id
    for _ in range(2):
        assert isinstance(beat(sched), dict)
        clock.advance(60)
    assert session.session_id == first_session
    assert isinstance(beat(sched), dict)  # the third refusal in a row
    assert session.session_id != first_session


def test_scheduler_settings_are_checked():
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)

    async def submit(request: HeartbeatRequest) -> None:
        return None

    for kw in (
        {"quorum_threshold": 0},
        {"quorum_threshold": True},
        {"quorum_threshold": 17},
        {"max_missed_intervals": -1},
        {"max_missed_intervals": 1.5},
    ):
        with pytest.raises(HeartbeatError):
            HeartbeatScheduler(session=session, interval_seconds=60, submit_callback=submit, **kw)


def test_the_documented_fanout_callback_returns_the_refusal_body():
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    copies = [
        root / "website/src/app/help/help-data.ts",
        root / "claude-skill/skills/vouch-protocol/reference/state-verifiability.md",
        root / "website-agent/backend/knowledge/state-verifiability.md",
        root / "openai-gpt/knowledge/vouch-knowledge.md",
        root / "gemini-gem/knowledge/vouch-knowledge.md",
    ]
    for path in copies:
        text = path.read_text(encoding="utf-8")
        start = text.index("URLS = [")
        snippet = text[start : text.index("return_exceptions=True", start)]
        # A refusal's body comes back as that member's answer; any other
        # error answer raises (the round 5 callback).
        assert "body = resp.json()" in snippet, path
        assert 'body.get("ok") is False' in snippet, path
        assert "return body" in snippet, path


# ---------------------------------------------------------------------------
# L-R4-1: a gap the earlier reveals cannot cover lapses the session
# ---------------------------------------------------------------------------


def test_a_gap_wider_than_the_earlier_reveals_lapses_instead_of_breaking():
    clock = Clock()
    signers, validators, members = quorum_of(clock, max_missed_intervals=5)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=members)
    fanout = Fanout(validators, signers)
    sched = HeartbeatScheduler(
        session=session, interval_seconds=60, submit_callback=fanout, clock=clock
    )
    assert isinstance(beat(sched), dict)
    first_session = session.session_id
    fanout.down = {1}
    for _ in range(3):  # within max_missed (5), more than earlier_reveals (2)
        clock.advance(60)
        assert isinstance(beat(sched), dict)
    fanout.down = set()
    clock.advance(60)
    answer = fanout.answer(1, session.build_request(now=clock()).to_dict())
    assert answer["reasons"] == ["missed_heartbeats_unverifiable"]
    state = validators[1].session_state(agent.did, first_session)
    assert state["lapsed"] is True and not state.get("canary_broken")


def test_the_scheduler_restarts_after_an_unverifiable_gap():
    clock = Clock()
    signers, validators, members = quorum_of(clock, max_missed_intervals=5)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=members)
    fanout = Fanout(validators, signers)
    sched = HeartbeatScheduler(
        session=session, interval_seconds=60, submit_callback=fanout, clock=clock
    )
    assert isinstance(beat(sched), dict)
    first_session = session.session_id
    fanout.down = {1}
    for _ in range(3):
        clock.advance(60)
        beat(sched)
    fanout.down = set()
    clock.advance(60)
    assert isinstance(beat(sched), dict)
    assert session.session_id != first_session
    clock.advance(60)
    assert isinstance(beat(sched), dict) and len(sched.latest_vouchers) == 3


def test_healthz_shows_how_many_heartbeats_may_be_missed():
    pytest.importorskip("fastapi", reason="fastapi not installed")
    from fastapi.testclient import TestClient

    from vouch.servers.validator.server import create_validator_app

    signer = did_key_signer()
    validator = HeartbeatValidator(validator_did=signer.did, max_missed_intervals=5)
    client = TestClient(create_validator_app(validator, signer), base_url="http://127.0.0.1:8088")
    assert client.get("/healthz").json()["max_missed"] == 5


# ---------------------------------------------------------------------------
# L-R4-2: a failed signature leaves the chain where it was
# ---------------------------------------------------------------------------


class FlakySigner:
    """A signer whose sign callback fails when told to (a remote signer that
    times out)."""

    def __init__(self, inner: Signer) -> None:
        self.did = inner.did
        self._raw_priv = None
        self._inner = inner
        self.fail = False

    def verification_method_id(self) -> str:
        return self._inner.verification_method_id()

    def _sign_func(self, data: bytes) -> bytes:
        if self.fail:
            self.fail = False
            raise TimeoutError("the signer timed out")
        return self._inner._raw_priv.sign(data)


def test_a_failed_signature_leaves_the_chain_where_it_was():
    clock = Clock()
    agent = did_key_signer()
    validator = HeartbeatValidator(validator_did="did:web:v.example", clock=clock)
    flaky = FlakySigner(agent)
    session = HeartbeatSession(subject_did=agent.did, signer=flaky, earlier_reveals=0)

    async def submit(request: HeartbeatRequest) -> Dict[str, Any]:
        result = validator.validate(request.to_dict())
        return {
            "ok": result.ok,
            "session_voucher": result.session_voucher,
            "reasons": result.reasons,
        }

    sched = HeartbeatScheduler(
        session=session, interval_seconds=60, submit_callback=submit, clock=clock
    )
    for step in range(5):
        flaky.fail = step == 2
        outcome = beat(sched)
        if step == 2:
            assert isinstance(outcome, TimeoutError)
            assert session.interval_index == 2
        else:
            assert isinstance(outcome, dict), outcome
        clock.advance(60)


# ---------------------------------------------------------------------------
# L-R4-3: an audience refusal resends the same heartbeat without it
# ---------------------------------------------------------------------------


def signed_voucher(validator: Signer, subject_did: str, at: datetime) -> Dict[str, Any]:
    body = build_session_voucher(
        subject_did=subject_did,
        validator_dids=[validator.did],
        decay_lambda=0.01,
        initial_trust=1.0,
        max_ttl_seconds=3600,
        scope=["agent_actions"],
        valid_seconds=120,
        issued_at=at,
    )
    return sign_session_voucher(body, validator)


@pytest.mark.parametrize("raise_for_status", [False, True])
def test_an_audience_refusal_keeps_the_chain_with_no_earlier_reveals(raise_for_status):
    clock = Clock()
    agent = did_key_signer()
    elsewhere = did_key_signer()
    serving = HeartbeatValidator(validator_did="did:web:serving.example", clock=clock)
    sent: List[Dict[str, Any]] = []

    async def submit(request: HeartbeatRequest) -> Dict[str, Any]:
        sent.append(request.to_dict())
        result = serving.validate(request.to_dict())
        if len(sent) == 1:
            # The first answer comes from another validator.
            return {"ok": True, "session_voucher": signed_voucher(elsewhere, agent.did, clock())}
        answer = {
            "ok": result.ok,
            "session_voucher": result.session_voucher,
            "reasons": result.reasons,
        }
        return _raise(raising(answer)) if raise_for_status else answer

    session = HeartbeatSession(subject_did=agent.did, signer=agent, earlier_reveals=0)
    sched = HeartbeatScheduler(
        session=session, interval_seconds=60, submit_callback=submit, clock=clock
    )
    assert isinstance(beat(sched), dict)
    assert session.audience == elsewhere.did
    clock.advance(60)
    assert not isinstance(beat(sched), dict)  # audience_mismatch
    assert session.audience is None
    for _ in range(3):
        clock.advance(60)
        assert isinstance(beat(sched), dict)
    assert sent[2]["interval_index"] == sent[1]["interval_index"]
    assert sent[2]["canaryCommitment"] == sent[1]["canaryCommitment"]
    assert "audience" not in sent[2]


def _raise(value: Any) -> Any:
    if isinstance(value, BaseException):
        raise value
    return value


# ---------------------------------------------------------------------------
# L-R4-4: quorum members refuse a heartbeat dated well before their clock
# ---------------------------------------------------------------------------


def test_a_quorum_member_refuses_a_heartbeat_more_than_fifteen_seconds_old():
    clock = Clock()
    signers, validators, members = quorum_of(clock, n=2)
    agent = did_key_signer()
    old = HeartbeatSession(subject_did=agent.did, signer=agent, audience=members)
    hb = old.build_request(now=clock() - timedelta(seconds=16)).to_dict()
    assert validators[0].validate(hb).reasons == ["issued_at_too_old"]
    near = HeartbeatSession(subject_did=agent.did, signer=agent, audience=members)
    assert (
        validators[0].validate(near.build_request(now=clock() - timedelta(seconds=15)).to_dict()).ok
    )
    # A resend carries a fresh time, so a lost answer can still be asked again.
    clock.advance(60)
    assert validators[0].validate(near.retry_request(now=clock()).to_dict()).ok
    # A single validator keeps its own window.
    single = HeartbeatValidator(validator_did="did:web:v.example", clock=clock)
    other = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert single.validate(other.build_request(now=clock() - timedelta(seconds=100)).to_dict()).ok


# ---------------------------------------------------------------------------
# L-R4-5: subjects are DIDs, and an old key never stands for a current one
# ---------------------------------------------------------------------------


class DictStore(HeartbeatStoreInterface):
    def __init__(self) -> None:
        self.d: Dict[str, Dict[str, Any]] = {}

    def get(self, session_key: str) -> Optional[Dict[str, Any]]:
        value = self.d.get(session_key)
        return dict(value) if value is not None else None

    def put(self, session_key: str, state: Dict[str, Any]) -> None:
        self.d[session_key] = dict(state)

    def delete(self, session_key: str) -> None:
        self.d.pop(session_key, None)

    def known_sessions(self) -> List[str]:
        return list(self.d)


def test_a_subject_that_is_not_a_did_is_refused_and_moves_no_other_state():
    clock = Clock()
    bob = named_signer("did:example:bob")
    odd_did = '["did:example:bob","a'
    odd = named_signer(odd_did)
    keys = {bob.did: bob.get_public_key_multikey(), odd_did: odd.get_public_key_multikey()}
    store = DictStore()
    validator = HeartbeatValidator(
        validator_did="did:web:v.example", key_resolver=keys.get, clock=clock, store=store
    )
    victim = HeartbeatSession(subject_did=bob.did, signer=bob, session_id="a::b")
    assert validator.validate(victim.build_request(now=clock()).to_dict()).ok
    key = session_key(bob.did, "a::b")
    store.d[key]["lapsed"] = True
    other = HeartbeatSession(
        subject_did=odd_did, signer=odd, session_id='b"]', allow_foreign_signer=True
    )
    result = validator.validate(other.build_request(now=clock()).to_dict())
    assert result.reasons == ["schema_invalid:subject_did must be a DID"]
    assert store.d[key]["lapsed"] is True
    # reset_session for such a subject leaves the other session alone too.
    validator.reset_session(odd_did, 'b"]')
    assert key in store.d


def test_an_old_style_key_is_never_read_when_it_looks_like_a_current_key():
    assert _legacy_session_key('["did:example:bob","a', 'b"]') is None
    assert _legacy_session_key("did:example:bob", "s1") == "did:example:bob::s1"


@pytest.mark.parametrize(
    "subject",
    [
        "agent-1",
        "did:",
        "did:example",
        "did:Example:x",
        "did:example:",
        "did:example:a b",
        "x did:example:a",
    ],
)
def test_subject_did_must_be_did_syntax(subject):
    clock = Clock()
    validator = HeartbeatValidator(validator_did="did:web:v.example", clock=clock)
    req = HeartbeatSession(subject_did=subject).build_request(now=clock())
    result = validator.validate(req.to_dict())
    assert result.reasons == ["schema_invalid:subject_did must be a DID"]


@pytest.mark.parametrize(
    "subject", ["did:example:alice", "did:web:localhost%3A8080:agents:a", "did:key:z6Mk.x-y_z"]
)
def test_did_syntax_accepts_ordinary_dids(subject):
    clock = Clock()
    validator = HeartbeatValidator(
        validator_did="did:web:v.example", clock=clock, require_signature=False
    )
    req = HeartbeatSession(subject_did=subject).build_request(now=clock())
    assert validator.validate(req.to_dict()).ok


# ---------------------------------------------------------------------------
# Doc-R4-1 and Doc-R4-2: how the scheduler names its validator, and when to
# resend
# ---------------------------------------------------------------------------


def test_require_audience_is_on_by_default_in_the_policy():
    from vouch.policy import Policy

    policy = Policy.from_dict({"version": 1, "heartbeat": {"validator": {}}}, env={})
    assert policy.heartbeat.validator.require_audience is True


def test_retry_request_says_to_resend_at_the_next_tick():
    doc = " ".join((HeartbeatSession.retry_request.__doc__ or "").split())
    assert "next scheduler tick" in doc and "tight loop" in doc
