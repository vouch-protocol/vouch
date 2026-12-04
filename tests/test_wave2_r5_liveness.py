"""Heartbeat liveness, round 5: a heartbeat for an older interval dated after
the newest one breaks the chain, a repeated out-of-order answer is reported
and never starts a new session on its own, a resend without its audience is
answered as a resend, a list answer counts only when it carries a voucher,
and a broken-chain answer carries the heartbeats that broke it, which the
scheduler checks before it calls the chain broken."""

from __future__ import annotations

import asyncio
import base64
import dataclasses
import json
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

import pytest

from vouch import Signer, generate_identity
from vouch.crypto import jcs, multikey
from vouch.heartbeat import session as hb_session
from vouch.heartbeat import validator as hb_validator
from vouch.heartbeat.session import (
    HeartbeatChainBroken,
    HeartbeatError,
    HeartbeatQuorumNotMet,
    HeartbeatRequest,
    HeartbeatSession,
)
from vouch.heartbeat.scheduler import HeartbeatScheduler, _answer_from
from vouch.heartbeat.validator import HeartbeatValidator
from vouch.credential import sign_session_voucher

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
    return Signer(private_key=kp.private_key_jwk, did=did)


def quorum_of(clock: Clock, n: int = 3):
    signers = [did_key_signer() for _ in range(n)]
    members = [s.did for s in signers]
    validators = [
        HeartbeatValidator(validator_did=s.did, quorum_members=members, clock=clock)
        for s in signers
    ]
    return signers, validators, members


def same_session_twin(session: HeartbeatSession) -> HeartbeatSession:
    """A second process with the same key and canary state as `session` (a
    restored snapshot): from here on the two build their own heartbeats."""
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


def answer_of(validator: HeartbeatValidator, signer: Signer, body: Dict[str, Any]) -> Any:
    """What `vouch validator` answers: a signed voucher, or the refusal with
    its reasons and, for a broken chain, its evidence."""
    result = validator.validate(body)
    if result.ok:
        voucher = sign_session_voucher(result.session_voucher, signer)
        return {"ok": True, "session_voucher": voucher, "reasons": []}
    refusal: Dict[str, Any] = {"ok": False, "session_voucher": None, "reasons": result.reasons}
    if result.evidence:
        refusal["evidence"] = result.evidence
    return refusal


class Fanout:
    """Sends each heartbeat to every member and returns one answer each. A
    member in `down` answers with an error; one in `script` answers what the
    script gives (a value, or a callable of the beat number)."""

    def __init__(self, validators, signers) -> None:
        self.validators = validators
        self.signers = signers
        self.down: set = set()
        self.script: Dict[int, Any] = {}
        self.sent: List[Dict[str, Any]] = []

    async def __call__(self, request: HeartbeatRequest) -> List[Any]:
        body = request.to_dict()
        self.sent.append(body)
        beat_no = len(self.sent)
        out: List[Any] = []
        for i, validator in enumerate(self.validators):
            if i in self.down:
                out.append(ConnectionError("member is down"))
            elif i in self.script:
                given = self.script[i]
                out.append(given(beat_no) if callable(given) else given)
            else:
                out.append(answer_of(validator, self.signers[i], body))
        return out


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
        return self._body


class FakeHTTPError(Exception):
    """Shaped like httpx.HTTPStatusError: it keeps the response."""

    def __init__(self, status: int, body: Any) -> None:
        super().__init__(f"{status} error")
        self.response = FakeResponse(status, body)


def canonical(value: Any) -> bytes:
    return jcs.canonicalize(value)


# ---------------------------------------------------------------------------
# M-R5-1 (validator): an older interval dated after the newest breaks it
# ---------------------------------------------------------------------------


def test_an_older_interval_dated_after_the_newest_breaks_the_chain():
    clock = Clock()
    validator = HeartbeatValidator(validator_did="did:web:v.example", clock=clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert validator.validate(session.build_request(now=clock()).to_dict()).ok
    snapshot = same_session_twin(session)  # its next heartbeat is interval 1
    for _ in range(3):
        clock.advance(60)
        assert validator.validate(session.build_request(now=clock()).to_dict()).ok
    clock.advance(1)
    behind = snapshot.build_request(now=clock()).to_dict()
    result = validator.validate(behind)
    assert result.reasons == ["canary_chain_broken"]
    assert validator.session_state(agent.did, session.session_id)["canary_broken"] is True
    clock.advance(59)
    later = validator.validate(session.build_request(now=clock()).to_dict())
    assert later.reasons == ["canary_chain_broken"]


def test_a_replayed_older_heartbeat_stays_out_of_order_only():
    clock = Clock()
    validator = HeartbeatValidator(validator_did="did:web:v.example", clock=clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    sent = []
    for _ in range(3):
        sent.append(session.build_request(now=clock()).to_dict())
        assert validator.validate(sent[-1]).ok
        clock.advance(30)
    for old in sent[:2]:
        result = validator.validate(old)
        assert result.ok is False and result.reasons[0].startswith("stale_interval_index")
        assert result.evidence == []
    assert not validator.session_state(agent.did, session.session_id).get("canary_broken")


def test_an_older_interval_dated_in_the_same_second_stays_out_of_order():
    clock = Clock()
    validator = HeartbeatValidator(validator_did="did:web:v.example", clock=clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert validator.validate(session.build_request(now=clock()).to_dict()).ok
    snapshot = same_session_twin(session)
    clock.advance(60)
    assert validator.validate(session.build_request(now=clock()).to_dict()).ok
    clock.advance(60)
    assert validator.validate(session.build_request(now=clock()).to_dict()).ok
    # Dated in the very second of the newest accepted heartbeat: it cannot be
    # told from a replay, so it is only out of order.
    same_second = snapshot.build_request(now=clock() + timedelta(microseconds=900_000))
    result = validator.validate(same_second.to_dict())
    assert result.reasons[0].startswith("stale_interval_index")
    assert not validator.session_state(agent.did, session.session_id).get("canary_broken")


def test_a_new_heartbeat_is_never_dated_before_the_last_send():
    clock = Clock()
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    session.build_request(now=clock())
    for _ in range(3):
        session.retry_request(now=clock())  # quick resends: each a second later
    last = session.pending_request.issued_at
    assert last == clock() + timedelta(seconds=3)
    nxt = session.build_request(now=clock())
    # So a late copy of an older resend is dated no later than the newest
    # heartbeat, and a validator only calls it out of order.
    assert nxt.issued_at.replace(microsecond=0) >= last


def test_late_copies_of_quick_resends_never_break_an_honest_chain():
    clock = Clock()
    validator = HeartbeatValidator(validator_did="did:web:v.example", clock=clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert validator.validate(session.build_request(now=clock()).to_dict()).ok
    clock.advance(60)
    session.build_request(now=clock())
    resends = [session.retry_request(now=clock()).to_dict() for _ in range(3)]
    assert validator.validate(resends[0]).ok
    nxt = session.build_request(now=clock())
    assert validator.validate(nxt.to_dict()).ok
    for late in resends[1:]:
        result = validator.validate(late)
        assert result.reasons[0].startswith("stale_interval_index"), result.reasons
    assert not validator.session_state(agent.did, session.session_id).get("canary_broken")


# ---------------------------------------------------------------------------
# M-R5-1 (scheduler): out-of-order answers are reported, never hidden
# ---------------------------------------------------------------------------


def stale_answer(beat_no: int) -> Dict[str, Any]:
    return {"ok": False, "reasons": [f"stale_interval_index:{beat_no}<= last=99"]}


def test_out_of_order_answers_never_start_a_new_session_on_their_own():
    clock = Clock()
    signers, validators, members = quorum_of(clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=members)
    fanout = Fanout(validators, signers)
    fanout.script[2] = stale_answer
    failures: List[BaseException] = []

    async def on_failure(exc: Exception) -> None:
        failures.append(exc)

    sched = HeartbeatScheduler(
        session=session,
        interval_seconds=60,
        submit_callback=fanout,
        clock=clock,
        on_failure=on_failure,
    )
    first_session = session.session_id
    assert isinstance(beat(sched), dict)  # one answer alone: wait
    for _ in range(6):  # well past max_missed_intervals
        clock.advance(60)
        error = beat(sched)
        assert isinstance(error, HeartbeatError) and not isinstance(error, HeartbeatQuorumNotMet)
        assert "validator 2 " in str(error) and "stale_interval_index" in str(error)
    assert session.session_id == first_session
    # The other members took every heartbeat, so the session went on there.
    assert [b["interval_index"] for b in fanout.sent] == list(range(7))


def test_repeated_out_of_order_answers_restart_only_when_asked():
    clock = Clock()
    signers, validators, members = quorum_of(clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=members)
    fanout = Fanout(validators, signers)
    fanout.script[2] = stale_answer
    sched = HeartbeatScheduler(
        session=session,
        interval_seconds=60,
        submit_callback=fanout,
        clock=clock,
        restart_on_broken_chain=True,
    )
    first_session = session.session_id
    assert isinstance(beat(sched), dict)
    assert session.session_id == first_session
    clock.advance(60)
    assert isinstance(beat(sched), dict)
    assert session.session_id != first_session


def test_a_copy_restored_from_an_older_snapshot_is_reported_at_both_copies():
    clock = Clock()
    signers, validators, members = quorum_of(clock)
    agent = did_key_signer()
    live = HeartbeatSession(subject_did=agent.did, signer=agent, audience=members)
    failures: Dict[str, List[BaseException]] = {"live": [], "restored": []}

    def record(name: str):
        async def on_failure(exc: Exception) -> None:
            failures[name].append(exc)

        return on_failure

    sched_live = HeartbeatScheduler(
        session=live,
        interval_seconds=60,
        submit_callback=Fanout(validators, signers),
        clock=clock,
        on_failure=record("live"),
    )
    assert isinstance(beat(sched_live), dict)
    clock.advance(60)
    restored = same_session_twin(live)  # the snapshot: next is interval 1
    for _ in range(4):
        assert isinstance(beat(sched_live), dict)
        clock.advance(60)
    sched_restored = HeartbeatScheduler(
        session=restored,
        interval_seconds=60,
        submit_callback=Fanout(validators, signers),
        clock=clock,
        on_failure=record("restored"),
    )
    first_session = live.session_id

    async def run(sched: HeartbeatScheduler) -> None:
        try:
            await sched.beat_once()
        except Exception as exc:  # noqa: BLE001 - as _run does
            await sched._handle_failure(exc)

    for _ in range(5):
        asyncio.run(run(sched_restored))
        asyncio.run(run(sched_live))
        clock.advance(60)
    assert live.session_id == restored.session_id == first_session
    for name in ("live", "restored"):
        assert failures[name], name
        assert all(isinstance(e, HeartbeatChainBroken) for e in failures[name]), failures[name]
    for v in validators:
        assert v.session_state(agent.did, first_session)["canary_broken"] is True


# ---------------------------------------------------------------------------
# M-R5-2: a resend without its audience is a resend
# ---------------------------------------------------------------------------


def test_a_resend_without_its_audience_is_answered_as_a_resend():
    clock = Clock()
    validator_key = did_key_signer()
    validator = HeartbeatValidator(validator_did=validator_key.did, clock=clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=validator_key.did)
    assert validator.validate(session.build_request(now=clock()).to_dict()).ok
    clock.advance(60)
    first = validator.validate(session.build_request(now=clock()).to_dict())
    assert first.ok  # ... and its answer is lost
    clock.advance(60)
    assert session.drop_audience(validator_key.did, include_pending=True)
    resend = session.retry_request(now=clock()).to_dict()
    assert "audience" not in resend
    again = validator.validate(resend)
    assert again.ok, again.reasons
    assert again.session_voucher["validFrom"] == first.session_voucher["validFrom"]
    assert not validator.session_state(agent.did, session.session_id).get("canary_broken")
    # Answered once: an exact copy is a replay.
    assert validator.validate(resend).reasons[0].startswith("stale_interval_index")
    clock.advance(60)
    assert validator.validate(session.build_request(now=clock()).to_dict()).ok


def test_other_content_with_another_audience_still_breaks_the_chain():
    clock = Clock()
    validator = HeartbeatValidator(validator_did="did:web:v.example", clock=clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience="did:web:v.example")
    assert validator.validate(session.build_request(now=clock()).to_dict()).ok
    twin = same_session_twin(session)
    twin.audience = None
    clock.advance(60)
    assert validator.validate(session.build_request(now=clock()).to_dict()).ok
    assert validator.validate(twin.build_request(now=clock()).to_dict()).reasons == [
        "canary_chain_broken"
    ]


def test_a_quorum_resend_without_its_audience_keeps_the_voucher():
    clock = Clock()
    signers, validators, members = quorum_of(clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=members)
    sent = session.build_request(now=clock())
    first = validators[0].validate(sent.to_dict())
    assert first.ok
    clock.advance(5)
    stripped = dataclasses.replace(sent, audience=None, proof=None, issued_at=clock())
    stripped.sign(agent)
    again = validators[0].validate(stripped.to_dict())
    assert again.ok, again.reasons
    assert again.session_voucher == first.session_voucher


def test_two_validators_behind_one_address_keep_the_chain():
    clock = Clock()
    x_key, y_key = did_key_signer(), did_key_signer()
    x = HeartbeatValidator(validator_did=x_key.did, clock=clock)
    y = HeartbeatValidator(validator_did=y_key.did, clock=clock)
    # Which validator each send reaches, and whether its answer is lost.
    plan = [("x", False), ("x", True), ("y", False), ("x", False), ("x", False)]
    step = {"n": 0}

    async def submit(request: HeartbeatRequest) -> Any:
        target, lose = plan[step["n"]]
        step["n"] += 1
        validator, key = (x, x_key) if target == "x" else (y, y_key)
        answer = answer_of(validator, key, request.to_dict())
        if lose:
            raise TimeoutError("read timed out")
        if answer["ok"] is False:
            raise FakeHTTPError(422, answer)
        return answer

    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    sched = HeartbeatScheduler(
        session=session, interval_seconds=60, submit_callback=submit, clock=clock
    )
    outcomes = []
    for _ in plan:
        outcomes.append(beat(sched))
        clock.advance(60)
    assert isinstance(outcomes[0], dict)
    assert isinstance(outcomes[1], TimeoutError)
    assert isinstance(outcomes[2], FakeHTTPError)  # audience_mismatch at y
    assert isinstance(outcomes[3], dict), outcomes[3]  # the resend, at x
    assert isinstance(outcomes[4], dict), outcomes[4]
    assert not x.session_state(agent.did, session.session_id).get("canary_broken")


def test_state_from_an_older_version_never_latches_on_a_changed_audience():
    clock = Clock()
    validator = HeartbeatValidator(validator_did="did:web:v.example", clock=clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience="did:web:v.example")
    assert validator.validate(session.build_request(now=clock()).to_dict()).ok
    key = hb_validator.session_key(agent.did, session.session_id)
    state = validator.store.get(key)
    for newer in ("last_chain_digest", "last_heartbeat"):
        state.pop(newer, None)
    validator.store.put(key, state)
    clock.advance(30)
    session.drop_audience("did:web:v.example", include_pending=True)
    result = validator.validate(session.retry_request(now=clock()).to_dict())
    assert result.reasons[0].startswith("stale_interval_index")
    assert not validator.session_state(agent.did, session.session_id).get("canary_broken")


# ---------------------------------------------------------------------------
# L-R5-1: in a list, only a voucher counts as an acceptance
# ---------------------------------------------------------------------------


def test_only_a_voucher_counts_as_an_acceptance_in_a_list():
    voucher = {"type": ["VerifiableCredential", "SessionVoucher"], "issuer": "did:web:a"}
    assert _answer_from(voucher).accepted
    assert _answer_from({"ok": True, "session_voucher": voucher}).accepted
    for body in (
        None,
        {},
        {"detail": "Not Found"},
        {"message": "Forbidden"},
        {"error": "rate limited"},
        {"ok": True},
        {"ok": True, "session_voucher": None},
        {"ok": "yes", "session_voucher": voucher},
        {"session_voucher": voucher},
        "ok",
    ):
        answer = _answer_from(body)
        assert not answer.accepted and not answer.refused, body
        assert isinstance(answer.error, HeartbeatError)
    refusal = _answer_from({"ok": False, "reasons": ["session_lapsed"]})
    assert refusal.refused and refusal.reasons == ["session_lapsed"]


def test_an_error_page_never_makes_up_the_quorum():
    clock = Clock()
    signers, validators, members = quorum_of(clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=members)
    fanout = Fanout(validators, signers)
    sched = HeartbeatScheduler(
        session=session, interval_seconds=60, submit_callback=fanout, clock=clock
    )
    assert isinstance(beat(sched), dict)
    fanout.script[2] = {"detail": "Not Found"}  # a mistyped member URL
    fanout.down = {1}
    first_session = session.session_id
    for _ in range(4):
        clock.advance(60)
        error = beat(sched)
        assert isinstance(error, HeartbeatQuorumNotMet), error
        assert "only 1 of 3" in str(error) and "not a validator's answer" in str(error)
    # No answer is not a refusal, so nothing restarted.
    assert session.session_id == first_session


def test_a_single_validator_callback_may_still_return_nothing():
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)

    async def submit(request: HeartbeatRequest) -> None:
        return None

    sched = HeartbeatScheduler(session=session, interval_seconds=60, submit_callback=submit)
    assert beat(sched) is None
    assert session.interval_index == 1 and not sched._retry_next


def test_the_documented_fanout_callback_raises_on_other_error_answers():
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
        assert "body = resp.json()" in snippet, path
        assert (
            'if resp.status_code >= 400 and not (isinstance(body, dict) and body.get("ok") is False):'
            in snippet
        ), path
        assert "resp.raise_for_status()" in snippet and "return body" in snippet, path
        assert "if resp.status_code >= 500:" not in snippet, path


# ---------------------------------------------------------------------------
# L-R5-2: a broken-chain answer carries evidence, and the scheduler checks it
# ---------------------------------------------------------------------------


def broken_three_ways():
    """Each kind of break: (validator, the session, the heartbeat accepted
    last, the heartbeat that broke the chain)."""
    cases = []
    for kind in ("same interval", "new interval", "older interval"):
        clock = Clock()
        validator = HeartbeatValidator(validator_did="did:web:v.example", clock=clock)
        agent = did_key_signer()
        session = HeartbeatSession(subject_did=agent.did, signer=agent)
        assert validator.validate(session.build_request(now=clock()).to_dict()).ok
        twin = same_session_twin(session)
        clock.advance(60)
        if kind == "older interval":
            accepted = session.build_request(now=clock()).to_dict()
            assert validator.validate(accepted).ok
            clock.advance(60)
            accepted = session.build_request(now=clock()).to_dict()
            assert validator.validate(accepted).ok
            clock.advance(1)
        else:
            accepted = session.build_request(now=clock()).to_dict()
            assert validator.validate(accepted).ok
        if kind == "new interval":
            twin.build_request(now=clock())  # never sent
        breaking = twin.build_request(now=clock()).to_dict()
        cases.append((kind, validator, session, accepted, breaking, clock))
    return cases


def test_every_kind_of_break_answers_with_the_heartbeats_that_broke_it():
    from vouch.servers.validator.server import _normalize

    for kind, validator, session, accepted, breaking, clock in broken_three_ways():
        result = validator.validate(breaking)
        assert "canary_chain_broken" in result.reasons, kind
        assert [canonical(e) for e in result.evidence] == [
            canonical(accepted),
            canonical(breaking),
        ], kind
        # Every later answer for the session shows the same evidence.
        clock.advance(60)
        later = validator.validate(session.build_request(now=clock()).to_dict())
        assert later.reasons == ["canary_chain_broken"], kind
        assert [canonical(e) for e in later.evidence] == [canonical(e) for e in result.evidence]
        assert [canonical(e) for e in _normalize(later)["evidence"]] == [
            canonical(e) for e in result.evidence
        ]


def test_evidence_is_kept_only_when_small():
    clock = Clock()
    validator = HeartbeatValidator(validator_did="did:web:v.example", clock=clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert validator.validate(session.build_request(now=clock()).to_dict()).ok
    twin = same_session_twin(session)
    for i in range(200):
        session.record_action(b"action-%d" % i)
    clock.advance(60)
    big = session.build_request(now=clock()).to_dict()
    assert len(canonical(big)) > hb_session.MAX_EVIDENCE_BYTES
    assert validator.validate(big).ok
    state = validator.session_state(agent.did, session.session_id)
    assert state.get("last_heartbeat") is None
    small = twin.build_request(now=clock()).to_dict()
    result = validator.validate(small)
    assert result.reasons == ["canary_chain_broken"]
    assert [canonical(e) for e in result.evidence] == [canonical(small)]
    for text in validator.session_state(agent.did, session.session_id)["evidence"]:
        assert len(text.encode("utf-8")) <= hb_session.MAX_EVIDENCE_BYTES


def single_scheduler(session, clock, answers):
    """A single-validator scheduler whose callback answers from `answers`
    (a function of the request)."""

    async def submit(request: HeartbeatRequest) -> Any:
        return answers(request)

    return HeartbeatScheduler(
        session=session,
        interval_seconds=60,
        submit_callback=submit,
        clock=clock,
        learn_audience=False,
    )


@pytest.mark.parametrize("via_http_error", [False, True])
def test_a_second_key_holder_is_reported_with_proof_by_a_single_validator(via_http_error):
    clock = Clock()
    validator_key = did_key_signer()
    validator = HeartbeatValidator(validator_did=validator_key.did, clock=clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)

    def answers(request: HeartbeatRequest) -> Any:
        answer = answer_of(validator, validator_key, request.to_dict())
        if via_http_error and answer["ok"] is False:
            raise FakeHTTPError(422, answer)
        return answer

    sched = single_scheduler(session, clock, answers)
    assert isinstance(beat(sched), dict)
    twin = same_session_twin(session)
    clock.advance(60)
    assert validator.validate(twin.build_request(now=clock()).to_dict()).ok
    error = beat(sched)
    assert isinstance(error, HeartbeatChainBroken), error
    assert error.session_id == session.session_id
    if via_http_error:
        assert isinstance(error.__cause__, FakeHTTPError)


def unchecked(session, clock, evidence: List[Any]) -> Any:
    """The scheduler's verdict on a broken-chain answer showing `evidence`."""
    sched = single_scheduler(
        session,
        clock,
        lambda request: {"ok": False, "reasons": ["canary_chain_broken"], "evidence": evidence},
    )
    return beat(sched)


def assert_plain(error: Any) -> None:
    assert isinstance(error, HeartbeatError), error
    assert not isinstance(error, HeartbeatChainBroken), error
    assert "could not be checked" in str(error)


def test_the_agents_own_heartbeat_proves_nothing():
    clock = Clock()
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    own = session.build_request(now=clock()).to_dict()
    clock.advance(60)
    session.retry_request(now=clock())
    resent = session.pending_request.to_dict()
    assert_plain(unchecked(session, clock, [own, resent]))


def test_a_heartbeat_signed_with_another_key_proves_nothing():
    clock = Clock()
    agent = named_signer("did:web:agent.example")
    forger = named_signer("did:web:agent.example")  # same DID, another key
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    session.build_request(now=clock())
    fake = HeartbeatSession(subject_did=agent.did, signer=forger, session_id=session.session_id)
    forged = fake.build_request(now=clock()).to_dict()
    clock.advance(60)
    assert_plain(unchecked(session, clock, [forged]))


def test_a_heartbeat_of_another_session_proves_nothing():
    clock = Clock()
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    session.build_request(now=clock())
    other = HeartbeatSession(subject_did=agent.did, signer=agent)
    elsewhere = other.build_request(now=clock()).to_dict()
    clock.advance(60)
    assert_plain(unchecked(session, clock, [elsewhere]))


def test_the_agents_heartbeat_dated_later_by_someone_else_is_proof():
    clock = Clock()
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    sent = session.build_request(now=clock())
    clock.advance(60)
    session.build_request(now=clock())
    # The same content, signed again with a time this agent never used.
    redated = dataclasses.replace(sent, issued_at=clock() + timedelta(seconds=7), proof=None)
    redated.sign(agent)
    error = unchecked(session, clock, [redated.to_dict()])
    assert isinstance(error, HeartbeatChainBroken), error


def test_the_scheduler_reads_only_a_few_small_evidence_items():
    clock = Clock()
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    session.build_request(now=clock())
    twin = same_session_twin(session)
    proof = twin.build_request(now=clock()).to_dict()
    filler = {"ok": "not a heartbeat"}
    clock.advance(60)
    # The heartbeat that would prove it sits past the items read.
    assert_plain(unchecked(session, clock, [filler] * hb_session.MAX_EVIDENCE_ITEMS + [proof]))
    # A large one is never parsed.
    for i in range(300):
        twin.record_action(b"action-%d" % i)
    big = twin.build_request(now=clock()).to_dict()
    assert len(canonical(big)) > 2 * hb_session.MAX_EVIDENCE_BYTES
    assert_plain(unchecked(session, clock, [big]))
    # The same small heartbeat inside the limits proves it.
    assert isinstance(unchecked(session, clock, [proof]), HeartbeatChainBroken)
    huge = {"actionLeafHashes": ["u" + "A" * 43] * 100_000}
    assert hb_session._fits(huge, 2 * hb_session.MAX_EVIDENCE_BYTES) is False
    deep: Any = []
    for _ in range(50):
        deep = [deep]
    assert hb_session._fits(deep, 2 * hb_session.MAX_EVIDENCE_BYTES) is False


def test_a_session_remembers_a_bounded_number_of_heartbeats():
    clock = Clock()
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    twin = same_session_twin(session)
    early = twin.build_request(now=clock())  # interval 0, by another holder
    for _ in range(hb_session.MAX_SIGNED_REMEMBERED + 6):
        session.build_request(now=clock())
        clock.advance(1)
    # Interval 0 is no longer remembered, so its heartbeat proves nothing.
    assert_plain(unchecked(session, clock, [early.to_dict()]))
    assert len(session._signed) == hb_session.MAX_SIGNED_REMEMBERED
    assert session._may_have_signed(early)
    session.start_new_session()
    assert len(session._signed) == 0


def test_an_unchecked_claim_from_a_quorum_member_is_a_plain_error():
    clock = Clock()
    signers, validators, members = quorum_of(clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=members)
    fanout = Fanout(validators, signers)

    def own_heartbeat(beat_no: int) -> Dict[str, Any]:
        # The member shows the agent's own last heartbeat as "evidence".
        return {"ok": False, "reasons": ["canary_chain_broken"], "evidence": [fanout.sent[-1]]}

    fanout.script[2] = own_heartbeat
    sched = HeartbeatScheduler(
        session=session, interval_seconds=60, submit_callback=fanout, clock=clock
    )
    first_session = session.session_id
    assert isinstance(beat(sched), dict)
    for _ in range(4):
        clock.advance(60)
        error = beat(sched)
        assert_plain(error)
        assert "validator 2 " in str(error)
    assert session.session_id == first_session


# ---------------------------------------------------------------------------
# Holding: a beat with no answer keeps what a member said last
# ---------------------------------------------------------------------------


def test_a_member_with_no_answer_in_between_keeps_its_last_answer():
    clock = Clock()
    signers, validators, members = quorum_of(clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=members)
    fanout = Fanout(validators, signers)

    def broken_or_silent(beat_no: int) -> Any:
        if beat_no % 2 == 0:
            return TimeoutError("member timed out")
        return {"ok": False, "reasons": ["canary_chain_broken"]}

    fanout.script[2] = broken_or_silent
    sched = HeartbeatScheduler(
        session=session, interval_seconds=60, submit_callback=fanout, clock=clock
    )
    assert isinstance(beat(sched), dict)  # broken: wait a beat
    clock.advance(60)
    assert isinstance(beat(sched), dict)  # no answer
    clock.advance(60)
    error = beat(sched)  # broken again, counted as two in a row
    assert_plain(error)
    assert "validator 2 " in str(error)


def test_an_answer_in_between_clears_what_a_member_said():
    clock = Clock()
    signers, validators, members = quorum_of(clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=members)
    fanout = Fanout(validators, signers)

    def broken_then_fine(beat_no: int) -> Any:
        if beat_no % 2 == 1:
            return {"ok": False, "reasons": ["canary_chain_broken"]}
        return {"ok": False, "reasons": ["something_else"]}

    fanout.script[2] = broken_then_fine
    sched = HeartbeatScheduler(
        session=session,
        interval_seconds=60,
        submit_callback=fanout,
        clock=clock,
        max_missed_intervals=10,
    )
    for _ in range(4):
        assert isinstance(beat(sched), dict)
        clock.advance(60)
