"""A heartbeat past the size that is kept is never dropped without a word, and
a second holder of the key is still caught."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict

import pytest

from vouch import AgentIdentity
from vouch.heartbeat import lineage as lineage_module
from vouch.heartbeat.lineage import (
    MAX_OPENING_BYTES,
    LineageRegistry,
    opening_text,
    verify_equivocation_proof,
)
from vouch.heartbeat.session import MAX_EVIDENCE_BYTES, HeartbeatSession
from vouch.heartbeat.vitals import HeartbeatVitals, MemoryHeartbeatStore

T0 = datetime(2026, 12, 3, 6, 0, 0, tzinfo=timezone.utc)


def _agent() -> Any:
    return AgentIdentity(persist=False).signer


def _vitals(registry: LineageRegistry, **kw: Any) -> HeartbeatVitals:
    return HeartbeatVitals(
        vitals_did="did:web:v.example",
        clock=lambda: T0,
        session_lineage="enforce",
        lineage=registry,
        **kw,
    )


def _opening(agent: Any, name: str, after: Any, *, long: bool) -> Dict[str, Any]:
    session = HeartbeatSession(
        subject_did=agent.did, signer=agent, session_id=f"urn:uuid:{name}", predecessor=after
    )
    for i in range(500 if long else 0):
        session.record_action(b"action-%d" % i)
    request = session.build_request(now=T0).to_dict()
    assert (len(opening_text(request).encode()) > MAX_OPENING_BYTES) is long
    return request


def _two_after_one(vitals: HeartbeatVitals, agent: Any, first: bool, second: bool) -> Any:
    """Two openings that follow one session; `first` and `second` say which
    are long. The vitals service's answers to both."""
    assert vitals.validate(_opening(agent, "root", "genesis", long=False)).ok
    after = {"session": "urn:uuid:root"}
    return (
        vitals.validate(_opening(agent, "one", after, long=first)),
        vitals.validate(_opening(agent, "two", after, long=second)),
    )


@pytest.mark.parametrize("first, second", [(True, True), (True, False), (False, True)])
@pytest.mark.parametrize("listed", [True, False])
def test_two_long_openings_after_one_session_still_freeze_the_key(first, second, listed, caplog):
    agent = _agent()
    registry = LineageRegistry(exempt=[agent.did] if listed else ())
    vitals = _vitals(registry)
    with caplog.at_level(logging.WARNING, "vouch.heartbeat.lineage"):
        one, two = _two_after_one(vitals, agent, first, second)
    assert one.ok
    assert any(w.startswith("opening_too_long:") for w in one.warnings) is first
    if first:
        assert agent.did in caplog.text and "bytes" in caplog.text
    assert two.reasons == ["agent_frozen"]
    assert registry.frozen(agent.did, agent.get_public_key_multikey()) is not None
    proof = registry.equivocations(agent.did)[0]
    sessions = [b["session_id"] for b in proof["heartbeats"]]
    if listed or not first:
        # Both signed openings are there, and anyone can check them.
        assert sessions == ["urn:uuid:one", "urn:uuid:two"]
        assert verify_equivocation_proof(proof, agent.did) == (True, "equivocation_proven")
    else:
        assert sessions == ["urn:uuid:two"]
        assert proof["notKept"][0]["session"] == "urn:uuid:one"
        assert proof["notKept"][0]["bytes"] > MAX_OPENING_BYTES
        # One opening proves nothing to someone who did not see the other.
        assert verify_equivocation_proof(proof, agent.did)[0] is False
    # The freeze holds for the next heartbeat too.
    again = _opening(agent, "three", {"session": "urn:uuid:one"}, long=False)
    assert vitals.validate(again).reasons == ["agent_frozen"]


def test_a_long_opening_sent_again_is_no_second_key(tmp_path):
    agent = _agent()
    path = str(tmp_path / "lineage.jsonl")
    vitals = _vitals(LineageRegistry(path=path))
    assert vitals.validate(_opening(agent, "root", "genesis", long=False)).ok
    long = _opening(agent, "one", {"session": "urn:uuid:root"}, long=True)
    assert vitals.validate(long).ok
    # A new service that reads the same journal, and gets the same opening.
    restarted = LineageRegistry(path=path)
    assert _vitals(restarted).validate(long).ok
    assert restarted.equivocations(agent.did) == []
    # The size is in the journal, so a real second holder is caught after it.
    stray = _opening(agent, "two", {"session": "urn:uuid:root"}, long=False)
    assert _vitals(restarted).validate(stray).reasons == ["agent_frozen"]


def test_another_agents_long_opening_freezes_nobody_else():
    registry = LineageRegistry()
    vitals = _vitals(registry)
    honest, copied = _agent(), _agent()
    assert _two_after_one(vitals, copied, True, True)[1].reasons == ["agent_frozen"]
    assert vitals.validate(_opening(honest, "h", "genesis", long=True)).ok
    assert registry.equivocations(honest.did) == []


def test_the_freeze_stays_when_there_is_no_room_for_a_long_proof(monkeypatch, caplog):
    monkeypatch.setattr(lineage_module, "MAX_LONG_PROOFS", 1)
    registry = LineageRegistry()
    vitals = _vitals(registry)
    first, second = _agent(), _agent()
    for agent in (first, second):
        assert _two_after_one(vitals, agent, False, True)[1].reasons == ["agent_frozen"]
    assert len(registry.equivocations(first.did)[0]["heartbeats"]) == 2
    kept = registry.equivocations(second.did)[0]
    assert [b["session_id"] for b in kept["heartbeats"]] == ["urn:uuid:one"]
    assert kept["notKept"][0]["session"] == "urn:uuid:two"
    assert registry.frozen(second.did, second.get_public_key_multikey()) is not None
    assert second.did in caplog.text


def test_long_openings_take_none_of_the_room_of_other_agents():
    agent = _agent()
    registry = LineageRegistry(max_unlisted_bytes=MAX_OPENING_BYTES)
    vitals = _vitals(registry)
    assert vitals.validate(_opening(agent, "small", "genesis", long=False)).ok
    for i in range(3):
        assert vitals.validate(_opening(_agent(), f"big{i}", "genesis", long=True)).ok
    assert registry.head(agent.did) is not None


@pytest.mark.parametrize("listed", [True, False])
def test_a_long_heartbeat_that_breaks_the_chain_is_said_with_its_size(listed, caplog):
    clock = [T0]
    agent = _agent()
    store = MemoryHeartbeatStore(exempt=[agent.did] if listed else ())
    vitals = HeartbeatVitals(vitals_did="did:web:v.example", clock=lambda: clock[0], store=store)
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert vitals.validate(session.build_request(now=clock[0]).to_dict()).ok
    twin = HeartbeatSession(subject_did=agent.did, signer=agent, session_id=session.session_id)
    for i in range(500):
        twin.record_action(b"action-%d" % i)
    clock[0] = T0 + timedelta(seconds=60)
    breaking = dict(twin.build_request(now=clock[0]).to_dict())
    with caplog.at_level(logging.WARNING, "vouch.heartbeat.vitals"):
        result = vitals.validate(breaking)
    assert result.reasons == ["canary_chain_broken"]
    size = len(opening_text(breaking).encode())
    assert size > MAX_EVIDENCE_BYTES
    assert result.warnings == [f"evidence_too_long:{size}"]
    assert agent.did in caplog.text and str(size) in caplog.text
    state = vitals.session_state(agent.did, session.session_id)
    assert state.get("long_evidence") == (opening_text(breaking) if listed else None)
    # The one accepted before it is small, so the answer still carries it.
    assert len(result.evidence) == 1
