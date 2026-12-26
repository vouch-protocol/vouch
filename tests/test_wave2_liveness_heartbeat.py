"""Heartbeats: exact integers, a signed audience, retrying a lost heartbeat,
the scheduler's voucher, and bounded validator memory."""

from __future__ import annotations

import asyncio
import base64
import json
from datetime import datetime, timedelta, timezone

import pytest

from vouch import Signer, generate_identity
from vouch.crypto import multikey
from vouch.heartbeat.session import MAX_SAFE_INTEGER, HeartbeatError, HeartbeatSession
from vouch.heartbeat.scheduler import HeartbeatScheduler
from vouch.heartbeat.validator import HeartbeatValidator, MemoryHeartbeatStore
from vouch.heartbeat.quorum import HeartbeatQuorum, QuorumValidator

T0 = datetime(2026, 12, 2, 6, 0, 0, tzinfo=timezone.utc)
VA = "did:web:validator-a.example"
VB = "did:web:validator-b.example"


def did_key_signer() -> Signer:
    kp = generate_identity()
    raw = base64.urlsafe_b64decode(json.loads(kp.public_key_jwk)["x"] + "==")
    return Signer(
        private_key=kp.private_key_jwk, did="did:key:" + multikey.encode_ed25519_public(raw)
    )


class Clock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += timedelta(seconds=seconds)


@pytest.fixture
def agent():
    return did_key_signer()


@pytest.fixture
def clock():
    return Clock(T0)


def _validator(clock, did=VA, **kw):
    return HeartbeatValidator(validator_did=did, clock=clock, **kw)


# ---------------------------------------------------------------------------
# L6: integers are whole numbers from 0 to 2^53 - 1, never booleans
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "field,value",
    [
        ("interval_index", True),
        ("interval_index", 2**53),
        ("interval_index", -1),
        ("interval_index", 1.0),
        ("authority_epoch", 2**53 + 1),
        ("authority_epoch", 2**64),
        ("authority_epoch", True),
    ],
)
def test_out_of_range_integers_are_refused(agent, clock, field, value):
    req = HeartbeatSession(subject_did=agent.did, signer=agent).build_request(now=clock())
    setattr(req, field, value)
    if isinstance(value, int) and not isinstance(value, bool) and value >= 2**64:
        # A whole number past 64 bits cannot be signed at all. Put it into a
        # signed request afterwards: the validator still refuses it, without
        # an exception.
        with pytest.raises(ValueError, match="outside the 64-bit range"):
            req.to_dict(resign=agent)
        setattr(req, field, 7)
        signed = req.to_dict(resign=agent)
        signed["authorityEpoch"] = value
        result = _validator(clock).validate(signed)
        assert result.ok is False
        assert result.reasons[0].startswith(("schema_invalid:", "malformed"))
        return
    result = _validator(clock).validate(req.to_dict(resign=agent))
    assert result.ok is False
    assert result.reasons[0].startswith("schema_invalid:")


@pytest.mark.parametrize("counter,value", [("apiCalls", True), ("tokensConsumed", 2**53)])
def test_out_of_range_digest_counters_are_refused(agent, clock, counter, value):
    req = HeartbeatSession(subject_did=agent.did, signer=agent).build_request(now=clock())
    req.behavioral_digest = dict(req.behavioral_digest, **{counter: value})
    result = _validator(clock).validate(req.to_dict(resign=agent))
    assert result.ok is False and result.reasons[0].startswith("schema_invalid:")


def test_the_largest_safe_epoch_is_accepted(agent, clock):
    session = HeartbeatSession(
        subject_did=agent.did, signer=agent, authority_epoch=MAX_SAFE_INTEGER
    )
    result = _validator(clock).validate(session.build_request(now=clock()).to_dict())
    assert result.ok, result.reasons
    # Accepted on the wire, and never put in the voucher: it is the agent's claim.
    assert "authorityEpoch" not in result.session_voucher["credentialSubject"]


def test_the_agent_refuses_to_send_an_unsafe_epoch(agent):
    session = HeartbeatSession(subject_did=agent.did, signer=agent, authority_epoch=2**53)
    with pytest.raises(HeartbeatError):
        session.build_request()


# ---------------------------------------------------------------------------
# L2: a heartbeat names its validator inside the signed body
# ---------------------------------------------------------------------------


def test_a_heartbeat_for_one_validator_is_refused_by_another(agent, clock):
    a, b = _validator(clock, VA), _validator(clock, VB)
    beat = HeartbeatSession(subject_did=agent.did, signer=agent, audience=VA).build_request(
        now=clock()
    )
    assert beat.to_dict()["audience"] == VA
    assert a.validate(beat.to_dict()).ok
    stolen = b.validate(beat.to_dict())
    assert stolen.ok is False and stolen.reasons == ["audience_mismatch"]


def test_the_audience_is_covered_by_the_signature(agent, clock):
    beat = HeartbeatSession(subject_did=agent.did, signer=agent, audience=VA).build_request(
        now=clock()
    )
    edited = beat.to_dict()
    edited["audience"] = VB
    assert _validator(clock, VB).validate(edited).reasons == ["signature_invalid"]


def test_require_audience_refuses_a_heartbeat_without_one(agent, clock):
    beat = HeartbeatSession(subject_did=agent.did, signer=agent).build_request(now=clock())
    assert _validator(clock).validate(beat.to_dict()).ok  # older agents still work by default
    strict = _validator(clock, require_audience=True)
    other = HeartbeatSession(subject_did=agent.did, signer=agent).build_request(now=clock())
    assert strict.validate(other.to_dict()).reasons == ["audience_missing"]


def test_a_quorum_audience_names_every_validator(agent, clock):
    quorum = HeartbeatQuorum(
        validators=[QuorumValidator(validator=_validator(clock, d)) for d in (VA, VB)],
        threshold=2,
    )
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=[VA, VB])
    assert quorum.validate(session.build_request(now=clock()).to_dict()).ok
    only_a = HeartbeatSession(subject_did=agent.did, signer=agent, audience=[VA])
    result = quorum.validate(only_a.build_request(now=clock()).to_dict())
    assert result.ok is False and result.rejections[VB] == ["audience_mismatch"]


@pytest.mark.parametrize("audience", ["", [], [""], ["x"] * 17, 5, [5], ["a" * 1025]])
def test_a_malformed_audience_is_refused(agent, clock, audience):
    with pytest.raises(HeartbeatError):
        HeartbeatSession(subject_did=agent.did, signer=agent, audience=audience)
    req = HeartbeatSession(subject_did=agent.did, signer=agent).build_request(now=clock())
    req.audience = audience
    result = _validator(clock).validate(req.to_dict(resign=agent))
    assert result.ok is False and result.reasons[0].startswith("schema_invalid:audience")


# ---------------------------------------------------------------------------
# Journey B3: one lost heartbeat never kills the session
# ---------------------------------------------------------------------------


def test_a_skipped_send_is_recovered_by_retrying_it(agent, clock):
    validator = _validator(clock)
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=VA)
    assert validator.validate(session.build_request(now=clock()).to_dict()).ok
    clock.advance(60)
    session.build_request(now=clock())  # built, but the send never happened
    clock.advance(60)
    retried = validator.validate(session.retry_request(now=clock()).to_dict())
    assert retried.ok, retried.reasons
    clock.advance(60)
    assert validator.validate(session.build_request(now=clock()).to_dict()).ok


def test_a_lost_answer_is_recovered_by_retrying_it(agent, clock):
    validator = _validator(clock)
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert validator.validate(session.build_request(now=clock()).to_dict()).ok
    clock.advance(60)
    first = validator.validate(session.build_request(now=clock()).to_dict())
    assert first.ok  # delivered and accepted, but the answer is lost (a timeout)
    clock.advance(20)
    again = validator.validate(session.retry_request(now=clock()).to_dict())
    assert again.ok, again.reasons
    # The answer again is the same window: a resend never stretches the session.
    assert again.session_voucher["validFrom"] == first.session_voucher["validFrom"]
    assert again.session_voucher["validUntil"] == first.session_voucher["validUntil"]
    clock.advance(40)
    assert validator.validate(session.build_request(now=clock()).to_dict()).ok


def test_a_retry_in_the_same_second_is_still_dated_later(agent, clock):
    validator = _validator(clock)
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    sent = session.build_request(now=clock())
    assert validator.validate(sent.to_dict()).ok
    retried = session.retry_request(now=clock())
    assert retried.issued_at > sent.issued_at
    assert validator.validate(retried.to_dict()).ok


def test_an_exact_copy_is_still_a_refused_replay(agent, clock):
    validator = _validator(clock)
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    beat = session.build_request(now=clock()).to_dict()
    assert validator.validate(beat).ok
    clock.advance(30)
    replay = validator.validate(dict(beat))
    assert replay.ok is False and replay.reasons[0].startswith("stale_interval_index")


def test_a_resend_with_other_content_is_refused_and_breaks_the_chain(agent, clock):
    validator = _validator(clock)
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert validator.validate(session.build_request(now=clock()).to_dict()).ok
    clock.advance(5)
    changed = session.retry_request(now=clock())
    changed.behavioral_digest = dict(changed.behavioral_digest, apiCalls=9)
    result = validator.validate(changed.to_dict(resign=agent))
    # Two different heartbeats for one interval: the chain is broken there.
    assert result.ok is False and result.reasons == ["canary_chain_broken"]
    assert validator.session_state(agent.did, session.session_id)["canary_broken"] is True


def test_retry_needs_a_built_heartbeat(agent):
    with pytest.raises(HeartbeatError):
        HeartbeatSession(subject_did=agent.did, signer=agent).retry_request()


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def test_the_scheduler_resends_after_a_timeout_and_keeps_the_voucher(agent, clock):
    validator = _validator(clock)
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    calls = []

    async def submit(req):
        result = validator.validate(req.to_dict())
        calls.append(result.ok)
        if len(calls) == 2:
            raise TimeoutError("the answer was lost")  # delivered, then the wire broke
        clock.advance(1)
        return {"ok": result.ok, "session_voucher": result.session_voucher, "reasons": []}

    scheduler = HeartbeatScheduler(
        session=session, interval_seconds=60, submit_callback=submit, clock=clock
    )

    async def go():
        await scheduler.beat_once()
        clock.advance(60)
        with pytest.raises(TimeoutError):
            await scheduler.beat_once()
        clock.advance(60)
        voucher = await scheduler.beat_once()  # the same heartbeat, resent
        clock.advance(60)
        await scheduler.beat_once()
        return voucher

    voucher = _run(go())
    assert calls == [True, True, True, True]
    assert voucher is not None and "SessionVoucher" in voucher["type"]
    assert scheduler.latest_voucher is not None
    assert scheduler.latest_voucher["credentialSubject"]["id"] == agent.did


def test_the_scheduler_resends_a_heartbeat_that_never_left(agent, clock):
    validator = _validator(clock)
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    state = {"n": 0}

    async def submit(req):
        state["n"] += 1
        if state["n"] == 2:
            raise ConnectionError("no route")  # never reached the validator
        result = validator.validate(req.to_dict())
        return {"ok": result.ok, "session_voucher": result.session_voucher, "reasons": []}

    scheduler = HeartbeatScheduler(
        session=session, interval_seconds=60, submit_callback=submit, clock=clock
    )

    async def go():
        assert await scheduler.beat_once()
        clock.advance(60)
        with pytest.raises(ConnectionError):
            await scheduler.beat_once()
        clock.advance(60)
        assert await scheduler.beat_once()
        clock.advance(60)
        assert await scheduler.beat_once()

    _run(go())


def test_the_scheduler_counts_an_ok_false_body_as_a_failure(agent):
    session = HeartbeatSession(subject_did=agent.did, signer=agent)

    async def submit(req):
        return {"ok": False, "session_voucher": None, "reasons": ["canary_chain_broken"]}

    scheduler = HeartbeatScheduler(session=session, interval_seconds=60, submit_callback=submit)
    with pytest.raises(HeartbeatError, match="canary_chain_broken"):
        _run(scheduler.beat_once())
    assert scheduler.latest_voucher is None


# ---------------------------------------------------------------------------
# M3: the library validator's memory is bounded
# ---------------------------------------------------------------------------


def test_quiet_sessions_are_forgotten(agent, clock):
    validator = _validator(clock)
    assert validator.validate(
        HeartbeatSession(subject_did=agent.did, signer=agent).build_request(now=clock()).to_dict()
    ).ok
    assert len(validator.known_sessions()) == 1
    clock.advance(validator.session_idle_seconds())
    assert validator.known_sessions() == []


def test_sessions_per_agent_are_capped(agent, clock):
    store = MemoryHeartbeatStore(max_sessions_per_agent=3)
    validator = _validator(clock, store=store)
    for _ in range(3):
        session = HeartbeatSession(subject_did=agent.did, signer=agent)
        assert validator.validate(session.build_request(now=clock()).to_dict()).ok
    extra = HeartbeatSession(subject_did=agent.did, signer=agent)
    result = validator.validate(extra.build_request(now=clock()).to_dict())
    assert result.ok is False and result.reasons == ["too_many_sessions_for_agent"]
    other = did_key_signer()
    session = HeartbeatSession(subject_did=other.did, signer=other)
    assert validator.validate(session.build_request(now=clock()).to_dict()).ok


def test_the_default_store_caps_one_agent(agent, clock):
    validator = _validator(clock)
    for _ in range(100):
        session = HeartbeatSession(subject_did=agent.did, signer=agent)
        assert validator.validate(session.build_request(now=clock()).to_dict()).ok
    extra = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert validator.validate(extra.build_request(now=clock()).to_dict()).reasons == [
        "too_many_sessions_for_agent"
    ]


def test_total_sessions_are_capped(clock):
    validator = _validator(clock, store=MemoryHeartbeatStore(max_sessions=2))
    for _ in range(2):
        a = did_key_signer()
        s = HeartbeatSession(subject_did=a.did, signer=a)
        assert validator.validate(s.build_request(now=clock()).to_dict()).ok
    a = did_key_signer()
    s = HeartbeatSession(subject_did=a.did, signer=a)
    assert validator.validate(s.build_request(now=clock()).to_dict()).reasons == [
        "too_many_sessions"
    ]


def test_epochs_the_agent_reports_are_never_recorded(agent, clock):
    validator = _validator(clock)
    session = HeartbeatSession(subject_did=agent.did, signer=agent, authority_epoch=4)
    assert validator.validate(session.build_request(now=clock()).to_dict()).ok
    assert validator.highest_authority_epoch(agent.did) is None
