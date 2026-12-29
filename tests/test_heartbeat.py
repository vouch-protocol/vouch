"""
Unit tests for Heartbeat Protocol orchestration (Specification §11).
"""

import asyncio
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

import pytest

from vouch.heartbeat.session import (
    HEARTBEAT_PROTOCOL_VERSION,
    HEARTBEAT_REQUEST_TYPE,
    HeartbeatError,
    HeartbeatRequest,
    HeartbeatSession,
)
from vouch.heartbeat.scheduler import HeartbeatScheduler
from vouch.heartbeat.vitals import HeartbeatVitals
from _heartbeat_keys import resolve, signed_session  # noqa: E402


AGENT_DID = "did:web:agent.example.com"
VITALS_DID = "did:web:vitals.example.com"


class TestHeartbeatRequestSerialization:
    def test_to_dict_shape_matches_spec(self):
        session = signed_session(AGENT_DID)
        session.collector.record_api_call("/x", tokens=10)
        session.record_action(b"action_1")
        req = session.build_request()
        d = req.to_dict()
        assert d["version"] == HEARTBEAT_PROTOCOL_VERSION
        assert d["type"] == HEARTBEAT_REQUEST_TYPE
        assert d["subject_did"] == AGENT_DID
        assert "session_id" in d
        assert d["interval_index"] == 0
        assert "issued_at" in d
        assert d["actionMerkleRoot"].startswith("u")
        assert d["canaryCommitment"].startswith("u")
        assert "canaryReveal" not in d  # First interval has no reveal.
        assert d["behavioralDigest"]["apiCalls"] == 1
        assert d["behavioralDigest"]["tokensConsumed"] == 10

    def test_round_trip_through_dict(self):
        session = signed_session(AGENT_DID)
        session.record_action(b"a")
        original = session.build_request()
        encoded = original.to_dict()
        decoded = HeartbeatRequest.from_dict(encoded)
        assert decoded.subject_did == original.subject_did
        assert decoded.interval_index == original.interval_index
        assert decoded.action_merkle_root == original.action_merkle_root
        assert decoded.canary_commitment == original.canary_commitment

    def test_from_dict_rejects_wrong_version(self):
        session = signed_session(AGENT_DID)
        d = session.build_request().to_dict()
        d["version"] = "0.9"
        with pytest.raises(HeartbeatError):
            HeartbeatRequest.from_dict(d)

    def test_from_dict_rejects_wrong_type(self):
        session = signed_session(AGENT_DID)
        d = session.build_request().to_dict()
        d["type"] = "not_a_heartbeat"
        with pytest.raises(HeartbeatError):
            HeartbeatRequest.from_dict(d)

    def test_from_dict_rejects_missing_field(self):
        session = signed_session(AGENT_DID)
        d = session.build_request().to_dict()
        del d["actionMerkleRoot"]
        with pytest.raises(HeartbeatError):
            HeartbeatRequest.from_dict(d)


class TestHeartbeatSession:
    def test_interval_index_increments(self):
        session = signed_session(AGENT_DID)
        assert session.build_request().interval_index == 0
        assert session.build_request().interval_index == 1
        assert session.build_request().interval_index == 2

    def test_second_request_includes_canary_reveal(self):
        session = signed_session(AGENT_DID)
        first = session.build_request()
        second = session.build_request()
        assert first.canary_reveal is None
        assert second.canary_reveal is not None

    def test_actions_aggregate_into_merkle_root(self):
        session = signed_session(AGENT_DID)
        # Empty interval has a deterministic root (hash of empty leaf).
        empty_req = session.build_request()

        session2 = signed_session(AGENT_DID)
        session2.record_action(b"act_1")
        session2.record_action(b"act_2")
        nonempty_req = session2.build_request()

        assert empty_req.action_merkle_root != nonempty_req.action_merkle_root

    def test_action_must_be_bytes(self):
        session = signed_session(AGENT_DID)
        with pytest.raises(HeartbeatError):
            session.record_action("not bytes")  # type: ignore[arg-type]

    def test_collector_resets_between_intervals(self):
        session = signed_session(AGENT_DID)
        session.collector.record_api_call("/x", tokens=5)
        first = session.build_request()
        assert first.behavioral_digest["apiCalls"] == 1
        second = session.build_request()
        # Counters back to zero on the next interval.
        assert second.behavioral_digest["apiCalls"] == 0
        assert second.behavioral_digest["tokensConsumed"] == 0


class TestHeartbeatVitals:
    def test_first_heartbeat_validates_and_issues_live_pass(self):
        vitals = HeartbeatVitals(key_resolver=resolve, vitals_did=VITALS_DID)
        session = signed_session(AGENT_DID)
        req = session.build_request().to_dict()

        result = vitals.validate(req)
        assert result.ok is True
        assert result.reasons == []
        assert result.live_pass is not None
        assert result.live_pass["issuer"] == [VITALS_DID]
        assert "LivePass" in result.live_pass["type"]
        assert result.live_pass["credentialSubject"]["id"] == AGENT_DID

    def test_chain_of_heartbeats_validates(self):
        vitals = HeartbeatVitals(key_resolver=resolve, vitals_did=VITALS_DID)
        session = signed_session(AGENT_DID)
        for _ in range(5):
            req = session.build_request().to_dict()
            result = vitals.validate(req)
            assert result.ok is True

    def test_skipped_canary_reveal_breaks_chain(self):
        vitals = HeartbeatVitals(key_resolver=resolve, vitals_did=VITALS_DID)
        session = signed_session(AGENT_DID)
        vitals.validate(session.build_request().to_dict())

        # Build a second request and strip the reveal: simulating either
        # a malicious agent or a chain restart attempt. The agent re-signs its
        # own edited request, so only the canary check can catch it.
        req2 = session.build_request()
        req2.canary_reveal = None
        result = vitals.validate(req2.to_dict(resign=session.signer))
        assert result.ok is False
        assert any("canary_chain_broken" in r for r in result.reasons)

    def test_forged_reveal_rejected(self):
        vitals = HeartbeatVitals(key_resolver=resolve, vitals_did=VITALS_DID)
        session = signed_session(AGENT_DID)
        vitals.validate(session.build_request().to_dict())

        req2 = session.build_request()
        # Replace canaryReveal with a wrong-but-well-formatted multibase value,
        # re-signed by the agent itself, so only the canary check can catch it.
        req2.canary_reveal = "u" + "A" * 43
        result = vitals.validate(req2.to_dict(resign=session.signer))
        assert result.ok is False
        assert any("canary_chain_broken" in r for r in result.reasons)

    def test_stale_interval_index_rejected(self):
        vitals = HeartbeatVitals(key_resolver=resolve, vitals_did=VITALS_DID)
        session = signed_session(AGENT_DID)
        first = session.build_request().to_dict()
        second = session.build_request().to_dict()
        vitals.validate(first)
        vitals.validate(second)
        # Replay the first request -> interval_index already seen.
        result = vitals.validate(first)
        assert result.ok is False
        assert any("stale_interval_index" in r for r in result.reasons)

    def test_malformed_request_rejected(self):
        vitals = HeartbeatVitals(key_resolver=resolve, vitals_did=VITALS_DID)
        result = vitals.validate({"type": "garbage"})
        assert result.ok is False
        assert any("schema_invalid" in r for r in result.reasons)

    def test_live_pass_carries_configured_trust_parameters(self):
        vitals = HeartbeatVitals(
            key_resolver=resolve,
            vitals_did=VITALS_DID,
            initial_trust=0.9,
            decay_lambda=0.002,
            live_pass_valid_seconds=300,
            scope=["read", "write"],
        )
        session = signed_session(AGENT_DID)
        req = session.build_request().to_dict()
        result = vitals.validate(req)
        assert result.ok is True
        cs = result.live_pass["credentialSubject"]
        assert cs["initialTrust"] == 0.9
        assert cs["decayLambda"] == 0.002
        assert cs["scope"] == ["read", "write"]

    def test_session_isolation(self):
        """Two sessions for the same agent must not cross-contaminate canary state."""
        vitals = HeartbeatVitals(key_resolver=resolve, vitals_did=VITALS_DID)
        s1 = signed_session(AGENT_DID)
        s2 = signed_session(AGENT_DID)
        assert s1.session_id != s2.session_id
        assert vitals.validate(s1.build_request().to_dict()).ok
        assert vitals.validate(s2.build_request().to_dict()).ok
        # Both sessions can progress independently.
        assert vitals.validate(s1.build_request().to_dict()).ok
        assert vitals.validate(s2.build_request().to_dict()).ok


class TestHeartbeatScheduler:
    @pytest.mark.asyncio
    async def test_scheduler_fires_callback_repeatedly(self):
        session = signed_session(AGENT_DID)
        received = []
        fired = asyncio.Event()
        clock = datetime(2026, 12, 24, 10, 0, 0, tzinfo=timezone.utc)

        async def submit(req):
            received.append(req)
            if len(received) >= 3:
                fired.set()

        scheduler = HeartbeatScheduler(
            session=session,
            interval_seconds=0.01,
            submit_callback=submit,
            clock=lambda: clock,
        )
        scheduler.start()
        # Wait for the third heartbeat itself, not for a stretch of wall
        # time: a slow machine only takes longer.
        await asyncio.wait_for(fired.wait(), timeout=60)
        await scheduler.stop()
        assert [r.interval_index for r in received[:3]] == [0, 1, 2]

    @pytest.mark.asyncio
    async def test_scheduler_handles_callback_exceptions(self):
        session = signed_session(AGENT_DID)
        failures = []

        async def boom(req):
            raise RuntimeError("nope")

        async def on_failure(exc):
            failures.append(exc)

        scheduler = HeartbeatScheduler(
            session=session,
            interval_seconds=0.05,
            submit_callback=boom,
            on_failure=on_failure,
        )
        scheduler.start()
        await asyncio.sleep(0.15)
        await scheduler.stop()
        assert len(failures) >= 1
        assert isinstance(failures[0], RuntimeError)

    @pytest.mark.asyncio
    async def test_a_paused_agent_beats_again_within_seconds(self):
        """While the vitals service answers job_paused with its signed note,
        the next heartbeats come after 5, 10 and 20 seconds, then at the
        interval, so the owner's resume takes effect soon; once a heartbeat
        is taken, the interval is back. An answer without the note, or with
        one another key signed, is a plain refusal."""
        from vouch import AgentIdentity
        from vouch.heartbeat._paused_note import sign_paused_note
        from vouch.heartbeat.scheduler import RETRY_SECONDS

        signer = AgentIdentity(persist=False)._signer
        session = signed_session(AGENT_DID)
        session.audience = signer.did
        vitals = HeartbeatVitals(key_resolver=resolve, vitals_did=signer.did)
        answers: List[str] = []

        async def submit(req):
            said = answers.pop(0) if answers else "ok"
            if said == "ok":
                return {"ok": True, "livePass": vitals.validate(req.to_dict()).live_pass}
            body: Dict[str, Any] = {"ok": False, "reasons": ["job_paused"]}
            if said in ("signed", "forged"):
                by = signer if said == "signed" else AgentIdentity(persist=False)._signer
                note = sign_paused_note(by, req.subject_did, req.session_id)
                body["paused"] = dict(note, issuer=signer.did)
            return body

        scheduler = HeartbeatScheduler(session=session, interval_seconds=60, submit_callback=submit)
        assert scheduler._next_wait() == 60
        waits = []
        answers.extend(["signed"] * 4)
        for _ in range(4):
            with pytest.raises(HeartbeatError, match="job_paused"):
                await scheduler.beat_once()
            waits.append(scheduler._next_wait())
        assert RETRY_SECONDS == (5.0, 10.0, 20.0)
        assert waits == [5, 10, 20, 60]
        await scheduler.beat_once()
        assert scheduler._next_wait() == 60
        # Without the vitals service's signed word, the agent keeps its pace.
        for said in ("plain", "forged"):
            answers.append(said)
            with pytest.raises(HeartbeatError, match="job_paused"):
                await scheduler.beat_once()
            assert scheduler._next_wait() == 60
        # Never later than the interval itself.
        short = HeartbeatScheduler(session=session, interval_seconds=2, submit_callback=submit)
        short._paused = 1
        assert short._next_wait() == 2

    @pytest.mark.asyncio
    async def test_after_a_lapse_the_new_session_opens_within_seconds(self):
        """A lapse (after an outage, say) starts a new session, and its
        opening goes 5 seconds later, not a whole interval later."""
        session = signed_session(AGENT_DID)
        vitals = HeartbeatVitals(key_resolver=resolve, vitals_did=VITALS_DID)
        lapsed = [True]

        async def submit(req):
            if lapsed.pop() if lapsed else False:
                return {"ok": False, "reasons": ["session_lapsed"]}
            return {"ok": True, "livePass": vitals.validate(req.to_dict()).live_pass}

        scheduler = HeartbeatScheduler(session=session, interval_seconds=60, submit_callback=submit)
        before = session.session_id
        with pytest.raises(HeartbeatError, match="session_lapsed"):
            await scheduler.beat_once()
        assert session.session_id != before
        assert scheduler._next_wait() == 5
        await scheduler.beat_once()
        assert scheduler._next_wait() == 60

    @pytest.mark.asyncio
    async def test_scheduler_rejects_zero_interval(self):
        session = signed_session(AGENT_DID)

        async def submit(req):
            pass

        scheduler = HeartbeatScheduler(
            session=session,
            interval_seconds=0,
            submit_callback=submit,
        )
        with pytest.raises(HeartbeatError):
            scheduler.start()


class TestEndToEndFlow:
    def test_agent_vitals_flow_over_multiple_intervals(self):
        vitals = HeartbeatVitals(
            key_resolver=resolve,
            vitals_did=VITALS_DID,
            initial_trust=1.0,
            decay_lambda=0.01,
            live_pass_valid_seconds=60,
        )
        session = signed_session(AGENT_DID)

        live_passes = []
        for i in range(10):
            session.record_action(f"action_{i}".encode())
            session.collector.record_api_call(f"/op/{i}", tokens=5)
            req = session.build_request().to_dict()
            result = vitals.validate(req)
            assert result.ok, f"interval {i} failed: {result.reasons}"
            live_passes.append(result.live_pass)

        # Every live pass should have the agent as subject and vitals service as issuer.
        for v in live_passes:
            assert v["credentialSubject"]["id"] == AGENT_DID
            assert v["issuer"] == [VITALS_DID]


class TestPluggableStore:
    """
    Verifies that HeartbeatVitals supports custom storage backends via
    HeartbeatStoreInterface. Default MemoryHeartbeatStore preserves the
    pre-refactor behavior; production backends (Redis, Postgres, Kafka,
    S3) plug in here without touching vitals service code.
    """

    def test_default_uses_memory_store(self):
        from vouch.heartbeat.vitals import MemoryHeartbeatStore

        v = HeartbeatVitals(key_resolver=resolve, vitals_did=VITALS_DID)
        assert isinstance(v.store, MemoryHeartbeatStore)

    def test_vitals_survives_restart_when_state_is_persisted(self):
        """
        Simulate vitals service restart by creating a second vitals service that
        shares the same store. The second vitals service MUST continue the
        canary chain from where the first one left off.
        """
        from vouch.heartbeat.vitals import MemoryHeartbeatStore

        shared_store = MemoryHeartbeatStore()

        v1 = HeartbeatVitals(key_resolver=resolve, vitals_did=VITALS_DID, store=shared_store)
        session = signed_session(AGENT_DID)

        first = session.build_request().to_dict()
        assert v1.validate(first).ok

        # "Restart" the vitals service with the same backing store.
        v2 = HeartbeatVitals(key_resolver=resolve, vitals_did=VITALS_DID, store=shared_store)
        second = session.build_request().to_dict()
        result = v2.validate(second)
        assert result.ok, f"v2 rejected after restart: {result.reasons}"
        # v2 also rejects stale replays of intervals v1 already saw.
        assert v2.validate(first).ok is False

    def test_custom_store_can_be_a_dict_wrapper(self):
        """
        Any backend implementing HeartbeatStoreInterface works. This
        test wraps a plain dict, demonstrating that the contract is
        the small JSON-serializable state-dict shape.
        """
        from vouch.heartbeat.vitals import HeartbeatStoreInterface

        class DictStore(HeartbeatStoreInterface):
            def __init__(self):
                self.d = {}

            def get(self, key):
                return self.d.get(key)

            def put(self, key, state):
                self.d[key] = dict(state)

            def delete(self, key):
                self.d.pop(key, None)

            def known_sessions(self):
                return list(self.d.keys())

        store = DictStore()
        v = HeartbeatVitals(key_resolver=resolve, vitals_did=VITALS_DID, store=store)
        session = signed_session(AGENT_DID)

        for _ in range(3):
            assert v.validate(session.build_request().to_dict()).ok

        # State persisted to the custom store.
        assert len(store.d) == 1
        state = next(iter(store.d.values()))
        assert state["last_interval"] == 2
        assert state["expecting_reveal"] is True
        assert state["last_commitment"] is not None

    def test_reset_session_removes_state_from_store(self):
        v = HeartbeatVitals(key_resolver=resolve, vitals_did=VITALS_DID)
        session = signed_session(AGENT_DID)
        v.validate(session.build_request().to_dict())
        assert len(v.known_sessions()) == 1
        v.reset_session(AGENT_DID, session.session_id)
        assert v.known_sessions() == []

    def test_state_dict_is_json_serializable(self):
        """The state-dict contract must be JSON-serializable so production
        backends (Redis SET, Postgres jsonb column, S3 object) can store it."""
        import json
        from vouch.heartbeat.vitals import MemoryHeartbeatStore

        store = MemoryHeartbeatStore()
        v = HeartbeatVitals(key_resolver=resolve, vitals_did=VITALS_DID, store=store)
        session = signed_session(AGENT_DID)
        v.validate(session.build_request().to_dict())

        key = next(iter(store.known_sessions()))
        state = store.get(key)
        # MUST round-trip through JSON.
        round_tripped = json.loads(json.dumps(state))
        assert round_tripped == state
