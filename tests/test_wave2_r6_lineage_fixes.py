"""Wave 2 round 6: session lineage, authority state and accountability fixes.

Each test here fails on the behaviour before round 6:

- an honest agent that starts again without its lineage file is never
  frozen: two "genesis" openings are no proof, the validator answers with its
  chain head, and the scheduler follows it;
- a key copy that reached a validator first is reported to the genuine agent
  (`HeartbeatKeyCopySuspected`);
- a single-mode scheduler recovers after a lineage refusal (openings ride on
  resends);
- junk pushes never keep a valid AuthorityState out;
- an empty trusted-authority list is a configuration error;
- equivocation proofs past the 16th, the journal, frozen keys, voucher
  epochs, chain members without a key, lineage growth, replica grants,
  payee spellings and the seed reveal.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import shutil
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict

import pytest

from vouch import Signer, generate_identity
from vouch.crypto import multikey
from vouch.heartbeat.session import (
    HeartbeatError,
    HeartbeatKeyCopySuspected,
    HeartbeatRequest,
    HeartbeatSession,
)
from vouch.heartbeat.scheduler import HeartbeatScheduler
from vouch.heartbeat.validator import HeartbeatValidator
from vouch.heartbeat.lineage import (
    MAX_PROOFS_CHECKED,
    AgentLineageStore,
    LineageError,
    LineageRegistry,
    build_equivocation_proof,
    freeze_verdict,
    proof_applies_to,
    verify_equivocation_proof,
)

T0 = datetime(2026, 12, 3, 6, 0, 0, tzinfo=timezone.utc)
VECTORS = os.path.join(os.path.dirname(__file__), "..", "test-vectors")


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


def single(validator: HeartbeatValidator, signer: Signer):
    from vouch.servers.validator.server import _normalize
    from vouch.credential import sign_session_voucher

    async def submit(request: HeartbeatRequest) -> Any:
        result = validator.validate(request.to_dict())
        out = _normalize(result)
        if result.ok:
            out["session_voucher"] = sign_session_voucher(result.session_voucher, signer)
        return out

    return submit


def beat(scheduler: HeartbeatScheduler) -> Any:
    try:
        return asyncio.run(scheduler.beat_once())
    except Exception as e:  # noqa: BLE001 - the test reads the error
        return e


def scheduler_for(session: HeartbeatSession, submit: Any, clock: Clock) -> HeartbeatScheduler:
    return HeartbeatScheduler(
        session=session,
        interval_seconds=60,
        submit_callback=submit,
        clock=clock,
        learn_audience=False,
    )


def enforce(clock: Clock, did: str = "did:web:v.example", **kw: Any) -> HeartbeatValidator:
    return HeartbeatValidator(validator_did=did, clock=clock, session_lineage="enforce", **kw)


# ---------------------------------------------------------------------------
# H-1: an honest restart without the lineage file
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("lost", ["no_store", "file_lost"])
def test_an_honest_restart_without_its_lineage_is_never_frozen(tmp_path, lost):
    clock, vkey, agent = Clock(), did_key_signer(), did_key_signer()
    v = enforce(clock, vkey.did)
    directory = str(tmp_path / "one")
    store = AgentLineageStore(agent.did, directory) if lost == "file_lost" else None
    first = HeartbeatSession(subject_did=agent.did, signer=agent, lineage_store=store)
    sched = scheduler_for(first, single(v, vkey), clock)
    assert isinstance(beat(sched), dict)
    clock.advance(60)
    assert isinstance(beat(sched), dict)
    if store is not None:
        store.close()
        shutil.rmtree(directory)
        store = AgentLineageStore(agent.did, directory)
    clock.advance(30)
    again = HeartbeatSession(subject_did=agent.did, signer=agent, lineage_store=store)
    sched2 = scheduler_for(again, single(v, vkey), clock)
    answer = beat(sched2)
    # Old: HeartbeatAgentFrozen with a proof that verifies under the key.
    assert isinstance(answer, HeartbeatError) and "follows the head" in str(answer)
    assert type(answer) is HeartbeatError
    clock.advance(60)
    assert isinstance(beat(sched2), dict)
    clock.advance(60)
    assert isinstance(beat(sched2), dict)
    assert v.lineage.equivocations(agent.did) == []
    assert v.lineage.frozen_keys(agent.did) == []


def test_a_genesis_opening_after_a_head_is_a_mismatch_with_the_head():
    clock, agent = Clock(), did_key_signer()
    v = enforce(clock)
    s1 = HeartbeatSession(subject_did=agent.did, signer=agent, predecessor="genesis")
    assert v.validate(s1.build_request(now=clock()).to_dict()).ok
    s2 = HeartbeatSession(subject_did=agent.did, signer=agent, predecessor="genesis")
    result = v.validate(s2.build_request(now=clock()).to_dict())
    assert result.reasons == ["predecessor_mismatch"]
    assert result.lineage_head["session"] == s1.session_id
    assert result.lineage_head["opening"]["session_id"] == s1.session_id
    assert v.lineage.equivocations(agent.did) == []
    # A session that names nothing gets the head too.
    s3 = HeartbeatSession(subject_did=agent.did, signer=agent)
    result = v.validate(s3.build_request(now=clock()).to_dict())
    assert result.reasons == ["lineage_required"]
    assert result.lineage_head["session"] == s1.session_id


def test_two_genesis_openings_are_no_proof():
    agent = did_key_signer()
    one = HeartbeatSession(subject_did=agent.did, signer=agent, predecessor="genesis")
    two = HeartbeatSession(subject_did=agent.did, signer=agent, predecessor="genesis")
    proof = build_equivocation_proof(
        agent.did, one.build_request(now=T0).to_dict(), two.build_request(now=T0).to_dict()
    )
    assert verify_equivocation_proof(proof, agent.did) == (False, "proof_genesis_openings")
    assert proof_applies_to([proof], agent.did, agent.did) is None


def test_a_real_copy_is_still_caught_at_its_next_succession():
    clock, agent = Clock(), did_key_signer()
    v = enforce(clock)
    a = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert v.validate(a.build_request(now=clock()).to_dict()).ok
    a.start_new_session()
    assert v.validate(a.build_request(now=clock()).to_dict()).ok
    followed = a.session_id
    # A second holder of the key, with no lineage of its own, follows the head.
    b = HeartbeatSession(subject_did=agent.did, signer=agent)
    b.follow(followed)
    assert v.validate(b.build_request(now=clock()).to_dict()).ok
    clock.advance(60)
    assert v.validate(a.build_request(now=clock()).to_dict()).reasons == ["session_superseded"]
    a.start_new_session()  # names its own last session, as b did
    result = v.validate(a.build_request(now=clock()).to_dict())
    assert result.reasons == ["agent_frozen"]
    assert verify_equivocation_proof(result.equivocation, agent.did)[0]


def test_the_store_never_makes_up_a_genesis(tmp_path):
    agent = did_key_signer()
    unknown = AgentLineageStore(agent.did, str(tmp_path / "a"))
    assert not unknown.known
    assert not os.path.exists(unknown.path)  # only the lock file
    session = HeartbeatSession(subject_did=agent.did, signer=agent, lineage_store=unknown)
    assert "predecessor" not in session.build_request(now=T0).to_dict()
    unknown.close()
    made = AgentLineageStore(agent.did, str(tmp_path / "b"), create=True)
    assert made.starts_at_genesis and os.path.exists(made.path)
    made.close()
    # Opened again later (without create), it still starts at genesis.
    again = AgentLineageStore(agent.did, str(tmp_path / "b"))
    assert again.starts_at_genesis
    session = HeartbeatSession(subject_did=agent.did, signer=agent, lineage_store=again)
    assert session.build_request(now=T0).to_dict()["predecessor"] == "genesis"
    assert not again.starts_at_genesis and again.known
    again.close()


def test_the_verdict_names_a_lost_lineage_when_no_digests_are_held():
    agent = did_key_signer()
    before = {"session": "urn:uuid:before"}
    h1 = HeartbeatSession(subject_did=agent.did, signer=agent, predecessor=before)
    h2 = HeartbeatSession(subject_did=agent.did, signer=agent, predecessor=before)
    proof = build_equivocation_proof(
        agent.did, h1.build_request(now=T0).to_dict(), h2.build_request(now=T0).to_dict()
    )
    # Old: key_copy_proven, with no record to tell the agent's openings apart.
    assert freeze_verdict(proof, agent.did, agent.did, []) == "key_copy_or_lineage_lost"


# ---------------------------------------------------------------------------
# M-2: a key copy that reached a validator first
# ---------------------------------------------------------------------------


def test_a_copy_that_got_there_first_is_reported(tmp_path):
    clock, vkey, okey, agent = Clock(), did_key_signer(), did_key_signer(), did_key_signer()
    other = enforce(clock, okey.did)
    store = AgentLineageStore(agent.did, str(tmp_path), create=True)
    genuine = HeartbeatSession(subject_did=agent.did, signer=agent, lineage_store=store)
    sched = scheduler_for(genuine, single(other, okey), clock)
    for _ in range(2):
        assert isinstance(beat(sched), dict)
        clock.advance(60)
    store.close()
    v = enforce(clock, vkey.did)
    copy_of = HeartbeatSession(
        subject_did=agent.did,
        signer=agent,
        session_id="urn:uuid:copy",
        predecessor={"session": "urn:uuid:made-up"},
    )
    assert isinstance(beat(scheduler_for(copy_of, single(v, vkey), clock)), dict)
    store = AgentLineageStore(agent.did, str(tmp_path))
    again = HeartbeatSession(subject_did=agent.did, signer=agent, lineage_store=store)
    answer = beat(scheduler_for(again, single(v, vkey), clock))
    # Old: a plain HeartbeatError on every beat, nothing said about the copy.
    assert isinstance(answer, HeartbeatKeyCopySuspected), answer
    assert answer.opening["session_id"] == "urn:uuid:copy"
    store.close()


# ---------------------------------------------------------------------------
# M-3: a single-mode scheduler recovers after a lineage refusal
# ---------------------------------------------------------------------------


def test_openings_ride_on_resends_after_a_lineage_refusal(tmp_path):
    clock, agent, ka, kb = Clock(), did_key_signer(), did_key_signer(), did_key_signer()
    a, b = enforce(clock, ka.did), enforce(clock, kb.did)
    target = {"v": b, "k": kb}

    async def submit(request: HeartbeatRequest) -> Any:
        return await single(target["v"], target["k"])(request)

    session = HeartbeatSession(
        subject_did=agent.did,
        signer=agent,
        lineage_store=AgentLineageStore(agent.did, str(tmp_path)),
    )
    sched = scheduler_for(session, submit, clock)
    assert isinstance(beat(sched), dict)  # first session at B
    target.update(v=a, k=ka)
    assert asyncio.run(submit(session.retry_request(now=clock())))["ok"]
    clock.advance(60)
    sched._restart()  # noqa: SLF001 - the next session opens at A only
    assert isinstance(beat(sched), dict)
    clock.advance(60)
    target.update(v=b, k=kb)
    first = beat(sched)
    assert isinstance(first, HeartbeatError) and "lineage_required" in str(first)
    clock.advance(60)
    # Old: the resend went without the openings, and every beat after was
    # the same refusal.
    assert isinstance(beat(sched), dict)
    session.lineage_store.close()


# ---------------------------------------------------------------------------
# M-4: junk pushes never keep a valid AuthorityState out
# ---------------------------------------------------------------------------


def test_junk_pushes_never_keep_a_suspension_out(monkeypatch):
    import time as real_time

    from fastapi.testclient import TestClient

    from vouch.servers.validator import server as validator_server
    from vouch.status.authority import sign_authority_state
    from vouch.servers.validator.server import create_validator_app

    class _StoppedClock:
        # The refused-push limit refills five a second; with its clock
        # stopped, a slow machine cannot refill it between the junk pushes.
        def __getattr__(self, name):
            return getattr(real_time, name)

        @staticmethod
        def monotonic():
            return 1000.0

    monkeypatch.setattr(validator_server, "time", _StoppedClock())

    now = datetime.now(timezone.utc).replace(microsecond=0)
    clock = Clock(now)
    vkey, authority, agent = did_key_signer(), did_key_signer(), did_key_signer()
    v = HeartbeatValidator(validator_did=vkey.did, clock=clock, trusted_authorities=[authority.did])
    client = TestClient(
        create_validator_app(v, vkey, revoke_token="t"), base_url="http://127.0.0.1:8088"
    )
    for _ in range(40):
        client.post("/authority-state", content=b"{}", headers={"content-type": "application/json"})
    junk = client.post(
        "/authority-state", content=b"{}", headers={"content-type": "application/json"}
    )
    assert junk.status_code == 429
    suspended = sign_authority_state(
        authority, 4, subject_did=agent.did, status="suspended", valid_from=clock()
    )
    # Old: 429, the same bucket the junk emptied.
    response = client.post("/authority-state", json=suspended)
    assert response.status_code == 200 and response.json()["kept"]


# ---------------------------------------------------------------------------
# M-5: an empty trusted-authority list is a configuration error
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("empty", [{}, []])
def test_an_empty_trusted_authority_list_is_an_error(empty):
    from vouch.status.authority import (
        EMPTY_TRUSTED_AUTHORITIES,
        sign_authority_state,
        trusted_authority_keys,
        verify_authority_state,
    )

    issuer = did_key_signer()
    state = sign_authority_state(issuer, 1, subject_did="did:web:agent.example", valid_from=T0)
    # Old: ({}, []) took any self-issued did:key state.
    with pytest.raises(ValueError, match="trusted-authority list is empty"):
        verify_authority_state(state, trusted_authorities=empty, at_time=T0)
    with pytest.raises(ValueError, match="trusted-authority list is empty"):
        trusted_authority_keys(empty)
    with pytest.raises(HeartbeatError, match="trusted-authority list is empty"):
        HeartbeatValidator(validator_did="did:web:v.example", trusted_authorities=empty)
    assert "empty" in EMPTY_TRUSTED_AUTHORITIES


def test_the_authority_vector_has_the_empty_list_cases():
    from vouch.status.authority import verify_authority_state

    with open(os.path.join(VECTORS, "authority-state", "vector.json"), encoding="utf-8") as f:
        group = json.load(f)["issuer_binding_cases"]
    cases = group["empty_trusted_cases"]
    assert [c["name"] for c in cases] == ["empty_map", "empty_list"]
    for case in cases:
        assert case["expected_error"] is True
        with pytest.raises(ValueError):
            verify_authority_state(
                case["credential_text"], trusted_authorities=case["trusted_authorities"]
            )


# ---------------------------------------------------------------------------
# M-1: proofs past the 16th
# ---------------------------------------------------------------------------


def test_proofs_for_other_dids_do_not_use_up_the_cap():
    agent = did_key_signer()
    before = {"session": "urn:uuid:before"}
    h1 = HeartbeatSession(subject_did=agent.did, signer=agent, predecessor=before)
    h2 = HeartbeatSession(subject_did=agent.did, signer=agent, predecessor=before)
    proof = build_equivocation_proof(
        agent.did, h1.build_request(now=T0).to_dict(), h2.build_request(now=T0).to_dict()
    )
    others = [dict(proof, agent=did_key_signer().did) for _ in range(MAX_PROOFS_CHECKED)]
    # Old: only the first 16 were looked at, before the DID filter.
    assert proof_applies_to(others + [proof], agent.did, agent.did) is proof
    bad = dict(proof, heartbeats=[proof["heartbeats"][0], proof["heartbeats"][0]])
    assert proof_applies_to([bad] * MAX_PROOFS_CHECKED + [proof], agent.did, agent.did) is None


# ---------------------------------------------------------------------------
# L-1: the validator's lineage journal
# ---------------------------------------------------------------------------


def _frozen_registry(path: str, clock: Clock, agent: Signer) -> HeartbeatValidator:
    v = enforce(clock, lineage=LineageRegistry(path=path))
    s = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert v.validate(s.build_request(now=clock()).to_dict()).ok
    return v, s.session_id


def test_a_torn_last_line_never_swallows_the_next_entry(tmp_path):
    path = str(tmp_path / "lineage.jsonl")
    clock, agent = Clock(), did_key_signer()
    v, first = _frozen_registry(path, clock, agent)
    a = HeartbeatSession(
        subject_did=agent.did, signer=agent, session_id="urn:uuid:a", predecessor={"session": first}
    )
    b = HeartbeatSession(
        subject_did=agent.did, signer=agent, session_id="urn:uuid:b", predecessor={"session": first}
    )
    clock.advance(5)
    assert v.validate(a.build_request(now=clock()).to_dict()).ok
    with open(path, "ab") as f:
        f.write(b'{"did":"did:key:zX","entry":{"key":null,"opening":null,"sess')
    v = enforce(clock, lineage=LineageRegistry(path=path))
    assert v.validate(b.build_request(now=clock()).to_dict()).reasons == ["agent_frozen"]
    # Old: the freeze was appended to the torn line and lost at the next start.
    again = LineageRegistry(path=path)
    assert len(again.equivocations(agent.did)) == 1


@pytest.mark.parametrize(
    "line",
    ['{"op":"head","did":"did:key:zQ"}', "[1,2]", "not json", '{"op":"nonsense"}'],
)
def test_a_damaged_line_inside_the_journal_stops_the_start(tmp_path, line):
    path = str(tmp_path / "lineage.jsonl")
    with open(path, "w", encoding="utf-8") as f:
        f.write(line + "\n")
        f.write('{"op":"drop_head","did":"did:key:zQ"}\n')
    # Old: KeyError / AttributeError, or the line silently skipped.
    with pytest.raises(LineageError, match="damaged at line 1"):
        LineageRegistry(path=path)


def test_compaction_runs_off_the_request_path_and_keeps_every_record(tmp_path):
    path = str(tmp_path / "lineage.jsonl")
    reg = LineageRegistry(path=path)
    gate = threading.Event()
    real = reg._finish_compaction  # noqa: SLF001

    def slow(text: str, count: int) -> None:
        gate.wait(5)
        real(text, count)

    reg._finish_compaction = slow  # type: ignore[method-assign]  # noqa: SLF001
    for i in range(1100):
        reg.put_authority("did:web:a.example", "did:web:s%d.example" % (i % 3), {"epoch": i})
    started = time.monotonic()
    reg.put_authority("did:web:a.example", "did:web:late.example", {"epoch": 1})
    assert time.monotonic() - started < 2  # the request never waits for it
    gate.set()
    reg.wait_for_compaction()
    again = LineageRegistry(path=path)
    assert again.authority_record("did:web:a.example", "did:web:late.example") == {"epoch": 1}
    assert again.authority_record("did:web:a.example", "did:web:s0.example")["epoch"] == 1098
    with open(path, encoding="utf-8") as f:
        assert sum(1 for _ in f) < 200


# ---------------------------------------------------------------------------
# L-2: a reset never unfreezes a frozen key
# ---------------------------------------------------------------------------


def _frozen(clock: Clock, agent: Signer, did: str = "did:web:v.example") -> HeartbeatValidator:
    v = enforce(clock, did)
    s = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert v.validate(s.build_request(now=clock()).to_dict()).ok
    before = {"session": s.session_id}
    one = HeartbeatSession(subject_did=agent.did, signer=agent, predecessor=before)
    two = HeartbeatSession(subject_did=agent.did, signer=agent, predecessor=before)
    clock.advance(5)
    assert v.validate(one.build_request(now=clock()).to_dict()).ok
    assert v.validate(two.build_request(now=clock()).to_dict()).reasons == ["agent_frozen"]
    return v


def test_a_reset_that_names_the_frozen_key_is_refused():
    from fastapi.testclient import TestClient

    from vouch.servers.validator.server import create_validator_app

    clock, agent, vkey = Clock(), did_key_signer(), did_key_signer()
    v = _frozen(clock, agent, vkey.did)
    frozen_key = agent.get_public_key_multikey()
    assert v.lineage.frozen(agent.did, frozen_key) is not None
    # Old: True, and the copied key was free again.
    with pytest.raises(LineageError, match="new_key_is_frozen"):
        v.rotate_agent_key(agent.did, frozen_key)
    assert v.lineage.frozen(agent.did, frozen_key) is not None
    client = TestClient(
        create_validator_app(v, vkey, revoke_token="t"), base_url="http://127.0.0.1:8088"
    )
    answer = client.post(
        "/reset",
        json={"did": agent.did, "new_key": frozen_key},
        headers={"authorization": "Bearer t"},
    )
    assert answer.status_code == 400 and answer.json() == {"error": "new_key_is_frozen"}
    # A real rotation still works, and the old key stays frozen.
    new_key = did_key_signer().get_public_key_multikey()
    assert v.rotate_agent_key(agent.did, new_key) is True
    assert v.lineage.frozen(agent.did, frozen_key) is not None
    assert v.lineage.frozen(agent.did, new_key) is None


def test_frozen_keys_are_a_set_per_did():
    reg = LineageRegistry()
    reg.freeze("did:web:a.example", "zKeyOne", {"p": 1})
    reg.freeze("did:web:a.example", "zKeyTwo", {"p": 2})
    assert reg.frozen_keys("did:web:a.example") == ["zKeyOne", "zKeyTwo"]
    assert reg.frozen("did:web:a.example", "zKeyOne") == {"p": 1}
    assert reg.frozen("did:web:a.example", "zKeyThree") is None
    assert len(reg.equivocations("did:web:a.example")) == 2


# ---------------------------------------------------------------------------
# L-3: a voucher epoch that is not a whole number
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad", ["3", -1, 2**53, 3.5, True])
def test_a_voucher_epoch_of_the_wrong_type_is_a_refusal_never_a_raise(bad):
    from vouch.heartbeat.voucher import voucher_authority
    from vouch.credential import build_session_voucher, sign_session_voucher

    agent, vkey = did_key_signer(), did_key_signer()
    voucher = build_session_voucher(
        subject_did=agent.did,
        validator_dids=[vkey.did],
        valid_seconds=120,
        decay_lambda=0.01,
        initial_trust=1.0,
        max_ttl_seconds=3600,
        scope=["agent_actions"],
    )
    voucher["credentialSubject"].update(
        {
            "authorityStateDigest": "uEi" + "A" * 44,
            "authorityEpoch": bad,
            "authorityStatus": "active",
            "authorityIssuer": "did:web:a.example",
        }
    )
    assert voucher_authority(voucher) is None
    # Old: the record carried the bad epoch on, and verify_agent_call raised
    # ValueError reading it.
    assert voucher_authority(voucher) is None


# ---------------------------------------------------------------------------
# L-5: lineage growth for agents that are not listed
# ---------------------------------------------------------------------------


def test_unlisted_lineage_keeps_little_text_and_stays_in_its_byte_budget():
    clock = Clock()
    reg = LineageRegistry(max_unlisted_bytes=15_000)
    v = enforce(clock, lineage=reg)
    agents = [did_key_signer() for _ in range(12)]
    for agent in agents:
        s = HeartbeatSession(subject_did=agent.did, signer=agent, predecessor="genesis")
        assert v.validate(s.build_request(now=clock()).to_dict()).ok
        for _ in range(4):
            s.start_new_session()
            assert v.validate(s.build_request(now=clock()).to_dict()).ok
    first = agents[-1].did
    texts = [r for r in reg._succ[first].values() if r.get("opening")]  # noqa: SLF001
    # Old: every succession kept its opening text.
    assert len(texts) == 1
    assert sum(reg._bytes.values()) <= 15_000  # noqa: SLF001
    assert reg.head(agents[0].did) is None  # the least recently used went first
    assert reg.head(agents[-1].did) is not None


# ---------------------------------------------------------------------------
# L-6: a replica grant cannot be handed on, in every verifier
# ---------------------------------------------------------------------------


def test_the_replica_vector_matches():
    from vouch.delegation.grants import chain_binding_problem, check_grant_chain

    with open(os.path.join(VECTORS, "delegation-chain", "replica.json"), encoding="utf-8") as f:
        vector = json.load(f)
    for case in vector["chain_binding_cases"]:
        assert chain_binding_problem(case["chain"]) == case["expected_reason"], case["name"]
    for case in vector["check_cases"]:
        if case["expected_error"]:
            with pytest.raises(ValueError) as caught:
                check_grant_chain(case["grants"], case["intent"])
            assert str(caught.value) == case["expected_message"]
        else:
            check_grant_chain(case["grants"], case["intent"])


# A fleet chain presented one by one must stop at a replica grant too; the
# shared core's presented-chain rule does not check it yet. Strict, so it
# fails once the core refuses it: then remove the mark and the knownFailure in
# tests/claims/claims.json.
@pytest.mark.xfail(
    strict=True, reason="the shared core's fleet rule does not yet stop at a replica grant"
)
def test_a_fleet_chain_past_a_replica_grant_is_refused():
    import importlib

    gc = importlib.import_module("vouch.delegation.grants")
    from vouch.crypto import data_integrity
    from vouch.delegation.replica import issue_replica_identity

    parent = did_key_signer()
    replica, grant = issue_replica_identity(
        parent, action="read", target="inbox", resource="https://mail.example/inbox"
    )
    third = did_key_signer()

    def bound(signer, intent, parent_grant):
        body = {k: v for k, v in signer.sign(intent=intent).items() if k != "proof"}
        body["credentialSubject"]["parentGrantDigest"] = gc.grant_digest(parent_grant)
        body["proof"] = data_integrity.build_proof(
            body, signer._raw_priv, signer.verification_method_id()
        )
        return body

    resource = "https://mail.example/inbox"
    sub = bound(
        replica,
        {"action": "read", "target": "inbox", "resource": resource, "delegatee": third.did},
        grant,
    )
    leaf = bound(third, {"action": "read", "target": "inbox", "resource": resource}, sub)
    problem = gc.presented_chain_problem([grant, sub, leaf])
    assert problem is not None and problem[1] == "replica_chain_too_long"


def test_a_chain_past_a_replica_grant_fails_plain_verification():
    import importlib

    gc = importlib.import_module("vouch.delegation.grants")
    from vouch.delegation.replica import issue_replica_identity
    from vouch.verifier import Verifier

    parent = did_key_signer()
    replica, grant = issue_replica_identity(
        parent, action="read", target="inbox", resource="https://mail.example/inbox"
    )
    third = did_key_signer()
    onward_intent = {
        "action": "read",
        "target": "inbox",
        "resource": "https://mail.example/inbox",
        "delegatee": third.did,
    }
    # Signing a grant under a replica grant is refused.
    with pytest.raises(ValueError, match="replica_chain_too_long"):
        replica.sign(intent=onward_intent, parent_credential=grant)
    # A signer without the rule (an older SDK) could make the onward chain
    # anyway. Build it by hand: a sub-grant that names the replica grant by
    # digest, then a credential carrying both grants as its links.
    from vouch.crypto import data_integrity

    root_like = replica.sign(intent=onward_intent)
    body = {k: v for k, v in root_like.items() if k != "proof"}
    body["credentialSubject"]["parentGrantDigest"] = gc.grant_digest(grant)
    body["proof"] = data_integrity.build_proof(
        body, replica._raw_priv, replica.verification_method_id()
    )
    sub = body
    onward_links = gc.chain_links(
        [grant, sub],
        {"action": "read", "target": "inbox", "resource": "https://mail.example/inbox/2"},
    )
    onward = third.sign(
        action="read",
        target="inbox",
        resource="https://mail.example/inbox/2",
        delegation_chain=onward_links,
    )
    links = onward["credentialSubject"]["delegationChain"]
    assert gc.chain_binding_problem(links) == "replica_chain_too_long"
    # Old: verified (only verify_agent_call looked at replica grants).
    ok, _ = Verifier.verify(
        onward, public_key=third.get_public_key_multikey(), trusted_roots=[parent.did]
    )
    assert not ok


# ---------------------------------------------------------------------------
# L-7: one payee, one cap, however it is spelled
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name,key",
    [
        ("acme.com/", "acme.com"),
        ("acme.com:443", "acme.com"),
        ("acme.com#", "acme.com"),
        ("acme.com?", "acme.com"),
        ("https://acme.com", "acme.com"),
        ("HTTPS://Acme.COM/pay?x=1", "acme.com"),
        ("did:web:acme.com", "acme.com"),
        ("did:web:acme.com:users:bob", "acme.com/users/bob"),
        ("bob@acme.com", "bob@acme.com"),
        ("acme.com@", None),
        ("@acme.com", None),
        ("acme.com\\", None),
        ("[acme.com]", None),
        ("ftp://acme.com", None),
        ("https://user@acme.com", None),
        ("did:key:z6Mk#frag", None),
    ],
)
def test_payee_spellings_share_one_key_or_are_refused(name, key):
    from vouch.profiles.budgets import _norm_cp

    # Old: each spelling was its own key, so each got its own cap.
    assert _norm_cp(name) == key


def test_payee_spellings_share_one_cap():
    from vouch.profiles.budgets import BudgetVerifier, build_budget_credential

    kp = generate_identity(domain="principal.example.com")
    principal = Signer(private_key=kp.private_key_jwk, did=kp.did)
    agent = "did:web:agent.example.com"
    credential = build_budget_credential(
        principal, subject_did=agent, currency="USD", daily=10**6, per_counterparty={"acme.com": 50}
    )
    verifier = BudgetVerifier(credential, public_key=kp.public_key_jwk, agent_did=agent)
    assert verifier.check_and_record(40, counterparty="acme.com", currency="USD").allowed
    assert not verifier.check_and_record(
        40, counterparty="https://acme.com/", currency="USD"
    ).allowed


# ---------------------------------------------------------------------------
# D-2: the seed stays secret while the period is not complete
# ---------------------------------------------------------------------------


def test_the_seed_reveal_refuses_an_incomplete_period():
    from vouch.profiles.pacing import restraint as R

    class View:
        period = "2026-Q4"

        def __init__(self, reasons):
            self._reasons = reasons

        def completeness_reasons(self):
            return list(self._reasons)

    seed = R.new_sample_seed()
    with pytest.raises(R.PacingError, match="not complete"):
        R.seed_reveal(seed, period="2026-Q4", view=View(["device_missing:did:key:z1"]))
    with pytest.raises(R.PacingError, match="another period"):
        R.seed_reveal(seed, period="2027-Q1", view=View([]))
    assert R.seed_reveal(seed, period="2026-Q4", view=View([]))["seed"] == seed


# ---------------------------------------------------------------------------
# An equal epoch replaces the held state only when it was issued later
# ---------------------------------------------------------------------------


def test_an_equal_epoch_is_kept_only_with_a_later_valid_from():
    from datetime import timedelta

    from fastapi.testclient import TestClient

    from vouch.status.authority import sign_authority_state
    from vouch.servers.validator.server import create_validator_app

    now = datetime.now(timezone.utc).replace(microsecond=0)
    clock = Clock(now)
    vkey, authority, agent = did_key_signer(), did_key_signer(), did_key_signer()
    v = HeartbeatValidator(validator_did=vkey.did, clock=clock, trusted_authorities=[authority.did])
    first = sign_authority_state(
        authority, 4, subject_did=agent.did, status="suspended", valid_from=clock()
    )
    assert v.push_authority_state(first) == (True, "kept")
    # The same epoch, issued earlier, or the same state again: stale.
    earlier = sign_authority_state(
        authority, 4, subject_did=agent.did, valid_from=clock() - timedelta(seconds=30)
    )
    assert v.push_authority_state(earlier) == (False, "authority_state_stale")
    assert v.push_authority_state(first) == (False, "authority_state_stale")
    held = v.lineage.authority_record(authority.did, agent.did)
    assert held["status"] == "suspended"
    # Issued later: it replaces the held record.
    later = sign_authority_state(
        authority, 4, subject_did=agent.did, valid_from=clock() + timedelta(seconds=1)
    )
    assert v.push_authority_state(later) == (True, "kept")
    assert v.lineage.authority_record(authority.did, agent.did)["status"] == "active"

    # Over HTTP a stale push is answered kept false and counts against the limit.
    client = TestClient(
        create_validator_app(v, vkey, revoke_token="t"), base_url="http://127.0.0.1:8088"
    )
    answer = client.post("/authority-state", json=earlier)
    assert answer.status_code == 422
    assert answer.json() == {"ok": False, "reasons": ["authority_state_stale"]}
    codes = [client.post("/authority-state", json=earlier).status_code for _ in range(40)]
    assert 429 in codes
