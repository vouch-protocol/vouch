"""Authority state by reference and session lineage.

Authority: a state verifies only under its own issuer's key, a heartbeat
signs the digest of the state it carries beside its body, the vitals service puts
only what it verified into the live pass (capped by the state's validUntil),
keeps the highest epoch per (issuer, subject) until an operator's reset, and
verifiers check the attached state themselves.

Lineage: each new session names the one it follows, a vitals service keeps one
chain head per agent, a newer session supersedes the head, and two openings
that follow the same session in different sessions are a proof anyone can
check, which freezes the agent's key.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import copy
import dataclasses
import json
import os
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

import pytest

from vouch import Signer, generate_identity
from vouch.crypto import data_integrity, jcs, multikey
from vouch.status.authority import (
    STATUS_SUSPENDED,
    authority_state_digest,
    parse_authority_state_text,
    sign_authority_state,
    verify_authority_state,
)
from vouch.heartbeat.session import (
    HeartbeatAgentFrozen,
    HeartbeatError,
    HeartbeatRequest,
    HeartbeatSession,
    HeartbeatSessionSuperseded,
)
from vouch.heartbeat.scheduler import HeartbeatScheduler
from vouch.heartbeat.vitals import HeartbeatVitals, MemoryHeartbeatStore
from vouch.heartbeat.lineage import (
    AgentLineageStore,
    LineageError,
    LineageRegistry,
    build_equivocation_proof,
    freeze_verdict,
    opening_digest,
    verify_equivocation_proof,
)
from _agent_call import agent_call as verify_agent_call  # noqa: E402
from vouch.heartbeat.live_pass import verify_live_pass, verify_live_pass_quorum
from vouch.credential import build_live_pass, sign_live_pass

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


def beat(scheduler: HeartbeatScheduler) -> Any:
    try:
        return asyncio.run(scheduler.beat_once())
    except Exception as e:  # noqa: BLE001 - the test reads the error
        return e


def answer_of(vitals: HeartbeatVitals, signer: Signer, body: Dict[str, Any]) -> Any:
    from vouch.servers.vitals.server import _normalize

    result = vitals.validate(body)
    out = _normalize(result)
    if result.ok:
        out["livePass"] = sign_live_pass(result.live_pass, signer)
    return out


# ---------------------------------------------------------------------------
# H1: a state verifies only under its own issuer's key
# ---------------------------------------------------------------------------


def test_a_state_signed_by_another_trusted_authority_is_refused():
    a, b = named_signer("did:web:a.example"), named_signer("did:web:b.example")
    agent = did_key_signer()
    trusted = {a.did: a.get_public_key_multikey(), b.did: b.get_public_key_multikey()}
    forged = sign_authority_state(b, 99, subject_did=agent.did)
    forged = {k: v for k, v in forged.items() if k != "proof"}
    forged["issuer"] = a.did  # claims A, signed with B's key
    forged["proof"] = data_integrity.build_proof(forged, b._raw_priv, a.did + "#key-1")
    assert verify_authority_state(forged, trusted_authorities=trusted)[0] is False
    assert verify_authority_state(forged, b.get_public_key_multikey(), issuer_did=b.did)[0] is False
    genuine = sign_authority_state(a, 3, subject_did=agent.did)
    ok, passport = verify_authority_state(genuine, trusted_authorities=trusted)
    assert ok and passport.issuer_did == a.did and passport.authority_epoch == 3
    # A state from an issuer nobody trusts.
    rogue = named_signer("did:web:rogue.example")
    assert (
        verify_authority_state(sign_authority_state(rogue, 1), trusted_authorities=trusted)[0]
        is False
    )


def test_a_did_key_issuer_verifies_only_under_its_own_key():
    authority, other = did_key_signer(), did_key_signer()
    state = {k: v for k, v in sign_authority_state(authority, 1).items() if k != "proof"}
    state["proof"] = data_integrity.build_proof(state, other._raw_priv, authority.did + "#key-1")
    assert verify_authority_state(state, other.get_public_key_multikey())[0] is False
    good = sign_authority_state(authority, 1)
    assert verify_authority_state(good, authority.get_public_key_multikey())[0] is True
    assert verify_authority_state(good, trusted_authorities=[authority.did])[0] is True


def test_the_state_digest_leaves_out_the_proof_and_refuses_duplicate_keys():
    authority = did_key_signer()
    state = sign_authority_state(authority, 2, subject_did=did_key_signer().did)
    digest = authority_state_digest(state)
    assert digest.startswith("uEi") and len(digest) == 47
    assert authority_state_digest({k: v for k, v in state.items() if k != "proof"}) == digest
    text = json.dumps(state)
    assert authority_state_digest(text) == digest
    doubled = text[:-1] + ', "issuer": "did:web:evil.example"}'
    with pytest.raises(ValueError):
        parse_authority_state_text(doubled)
    assert verify_authority_state(doubled, trusted_authorities=[authority.did])[0] is False


# ---------------------------------------------------------------------------
# H1: the vitals service records only what it verified
# ---------------------------------------------------------------------------


def authority_setup(clock: Clock, **kw: Any):
    authority = did_key_signer()
    agent = did_key_signer()
    vitals = HeartbeatVitals(
        vitals_did="did:web:v.example",
        clock=clock,
        trusted_authorities=[authority.did],
        **kw,
    )
    return authority, agent, vitals


def test_the_live_pass_records_the_verified_state_and_ends_with_it():
    clock = Clock()
    authority, agent, vitals = authority_setup(clock)
    state = sign_authority_state(
        authority, 7, subject_did=agent.did, valid_from=clock(), valid_seconds=60
    )
    session = HeartbeatSession(
        subject_did=agent.did, signer=agent, authority_state=state, authority_epoch=7
    )
    request = session.build_request(now=clock())
    body = request.to_dict()
    assert body["authorityStateDigest"] == authority_state_digest(state)
    assert "authorityState" in body
    result = vitals.validate(body)
    assert result.ok, result.reasons
    subject = result.live_pass["credentialSubject"]
    assert subject["authorityStateDigest"] == authority_state_digest(state)
    assert (subject["authorityEpoch"], subject["authorityStatus"]) == (7, "active")
    assert subject["authorityIssuer"] == authority.did
    assert subject["sessionId"] == session.session_id
    # The live pass's own window (120 s) is cut to the state's (60 s).
    assert result.live_pass["validUntil"] == state["validUntil"]
    assert vitals.highest_authority_epoch(agent.did) == 7


def test_the_sidecar_is_not_signed_but_must_match_the_signed_digest():
    clock = Clock()
    authority, agent, vitals = authority_setup(clock)
    state = sign_authority_state(authority, 7, subject_did=agent.did, valid_from=clock())
    other = sign_authority_state(authority, 8, subject_did=agent.did, valid_from=clock())
    body = (
        HeartbeatSession(subject_did=agent.did, signer=agent, authority_state=state)
        .build_request(now=clock())
        .to_dict()
    )
    swapped = dict(body, authorityState=other)
    # The proof still verifies (the sidecar is outside it); the digest does not.
    assert vitals.validate(swapped).reasons == ["authority_state_digest_mismatch"]
    no_digest = (
        HeartbeatSession(subject_did=agent.did, signer=agent).build_request(now=clock()).to_dict()
    )
    no_digest["authorityState"] = state
    assert vitals.validate(no_digest).reasons == ["authority_state_digest_mismatch"]


@pytest.mark.parametrize(
    "case,reason",
    [
        ("untrusted", "authority_issuer_untrusted"),
        ("other_subject", "authority_state_subject_mismatch"),
        ("too_long", "authority_state_lifetime_too_long"),
        ("suspended", "authority_status_not_active"),
        ("agent_epoch_differs", "authority_epoch_mismatch"),
    ],
)
def test_a_state_the_vitals_cannot_take_is_refused(case, reason):
    clock = Clock()
    authority, agent, vitals = authority_setup(clock, max_authority_state_seconds=600)
    kw: Dict[str, Any] = {"subject_did": agent.did, "valid_from": clock()}
    signer = authority
    session_kw: Dict[str, Any] = {}
    if case == "untrusted":
        signer = did_key_signer()
    elif case == "other_subject":
        kw["subject_did"] = did_key_signer().did
    elif case == "too_long":
        kw["valid_seconds"] = 601
    elif case == "suspended":
        kw["status"] = STATUS_SUSPENDED
    elif case == "agent_epoch_differs":
        session_kw["authority_epoch"] = 6
    state = sign_authority_state(signer, 5, **kw)
    session = HeartbeatSession(subject_did=agent.did, signer=agent, **session_kw)
    session.authority_state = state  # set past the agent-side check
    result = vitals.validate(session.build_request(now=clock()).to_dict())
    assert result.reasons == [reason]


def test_epochs_are_kept_per_issuer_and_subject_until_an_operator_resets_them():
    clock = Clock()
    authority, agent, vitals = authority_setup(clock)
    newer = sign_authority_state(authority, 9, subject_did=agent.did, valid_from=clock())
    older = sign_authority_state(authority, 8, subject_did=agent.did, valid_from=clock())
    assert vitals.validate(
        HeartbeatSession(subject_did=agent.did, signer=agent, authority_state=newer)
        .build_request(now=clock())
        .to_dict()
    ).ok
    # Long idle: the session is forgotten, the epoch is not.
    clock.advance(vitals.session_idle_seconds() + 60)
    vitals.store.known_sessions()
    stale = HeartbeatSession(subject_did=agent.did, signer=agent, authority_state=older)
    older_now = sign_authority_state(authority, 8, subject_did=agent.did, valid_from=clock())
    stale.authority_state = older_now
    assert vitals.validate(stale.build_request(now=clock()).to_dict()).reasons == [
        "authority_state_stale"
    ]
    # No state at all, once one was seen: refused.
    bare = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert vitals.validate(bare.build_request(now=clock()).to_dict()).reasons == [
        "authority_state_missing"
    ]
    assert vitals.reset_authority(agent.did) == 1
    assert vitals.validate(
        HeartbeatSession(subject_did=agent.did, signer=agent).build_request(now=clock()).to_dict()
    ).ok
    assert older is not None


def test_an_expired_state_counts_as_none_once_one_was_seen():
    clock = Clock()
    authority, agent, vitals = authority_setup(clock)
    state = sign_authority_state(
        authority, 1, subject_did=agent.did, valid_from=clock(), valid_seconds=60
    )
    session = HeartbeatSession(subject_did=agent.did, signer=agent, authority_state=state)
    assert vitals.validate(session.build_request(now=clock()).to_dict()).ok
    clock.advance(120)
    assert vitals.validate(session.build_request(now=clock()).to_dict()).reasons == [
        "authority_state_missing"
    ]


def test_a_pushed_suspension_refuses_every_live_pass():
    clock = Clock()
    authority, agent, vitals = authority_setup(clock)
    active = sign_authority_state(authority, 4, subject_did=agent.did, valid_from=clock())
    session = HeartbeatSession(subject_did=agent.did, signer=agent, authority_state=active)
    assert vitals.validate(session.build_request(now=clock()).to_dict()).ok
    suspended = sign_authority_state(
        authority, 5, subject_did=agent.did, status=STATUS_SUSPENDED, valid_from=clock()
    )
    assert vitals.push_authority_state(suspended) == (True, "kept")
    clock.advance(60)
    assert vitals.validate(session.build_request(now=clock()).to_dict()).reasons == [
        "authority_state_stale"
    ]
    # A state from an issuer nobody trusts is never kept.
    assert vitals.push_authority_state(sign_authority_state(did_key_signer(), 9))[0] is False


def test_the_authority_records_outlive_a_restart(tmp_path):
    clock = Clock()
    authority, agent = did_key_signer(), did_key_signer()
    path = str(tmp_path / "lineage.jsonl")

    def vitals() -> HeartbeatVitals:
        return HeartbeatVitals(
            vitals_did="did:web:v.example",
            clock=clock,
            trusted_authorities=[authority.did],
            lineage=LineageRegistry(path=path),
        )

    state = sign_authority_state(authority, 6, subject_did=agent.did, valid_from=clock())
    session = HeartbeatSession(subject_did=agent.did, signer=agent, authority_state=state)
    assert vitals().validate(session.build_request(now=clock()).to_dict()).ok
    restarted = vitals()
    assert restarted.highest_authority_epoch(agent.did) == 6
    bare = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert restarted.validate(bare.build_request(now=clock()).to_dict()).reasons == [
        "authority_state_missing"
    ]


def test_quorum_members_build_the_same_live_pass_from_the_carried_state():
    clock = Clock()
    authority, agent = did_key_signer(), did_key_signer()
    signers = [did_key_signer() for _ in range(3)]
    members = [s.did for s in signers]
    vitals_services = [
        HeartbeatVitals(
            vitals_did=s.did,
            quorum_members=members,
            clock=clock,
            trusted_authorities=[authority.did],
        )
        for s in signers
    ]
    state = sign_authority_state(authority, 2, subject_did=agent.did, valid_from=clock())
    body = (
        HeartbeatSession(
            subject_did=agent.did, signer=agent, audience=members, authority_state=state
        )
        .build_request(now=clock())
        .to_dict()
    )
    copies = []
    for v, s in zip(vitals_services, signers):
        result = v.validate(body)
        assert result.ok, result.reasons
        copies.append(sign_live_pass(result.live_pass, s))
    bodies = {json.dumps({k: c[k] for k in c if k != "proof"}, sort_keys=True) for c in copies}
    assert len(bodies) == 1
    assert verify_live_pass_quorum(copies, members, 2, at_time=clock())[0]
    assert copies[0]["credentialSubject"]["authorityEpoch"] == 2


# ---------------------------------------------------------------------------
# H1: verifiers check the attached state themselves
# ---------------------------------------------------------------------------


def verifier_setup():
    clock = Clock()
    authority, agent, vitals = authority_setup(clock)
    vitals_key = did_key_signer()
    vitals.vitals_did = vitals_key.did
    state = sign_authority_state(authority, 5, subject_did=agent.did, valid_from=clock())
    session = HeartbeatSession(subject_did=agent.did, signer=agent, authority_state=state)
    result = vitals.validate(session.build_request(now=clock()).to_dict())
    assert result.ok, result.reasons
    live_pass = sign_live_pass(result.live_pass, vitals_key)
    credential = agent.sign(
        action="pay", target="x", resource="https://bank.example/pay", valid_from=clock()
    )
    return clock, authority, agent, vitals_key, state, live_pass, credential


def call(setup, **kw: Any):
    clock, authority, agent, vitals_key, state, live_pass, credential = setup
    args: Dict[str, Any] = dict(
        public_key=agent.get_public_key_multikey(),
        live_pass=live_pass,
        live_pass_public_key=vitals_key.did,
        consequence="sensitive",
        trusted_authorities=[authority.did],
        authority_state=state,
        at_time=clock(),
        replay_store=False,
    )
    args.update(kw)
    return verify_agent_call(credential, **args)


def test_a_verifier_checks_the_attached_state_itself():
    setup = verifier_setup()
    clock, authority, agent, vitals_key, state, live_pass, credential = setup
    assert call(setup).ok
    missing = call(setup, authority_state=None)
    assert not missing.ok and "authority_state_missing" in missing.reasons
    rogue = sign_authority_state(did_key_signer(), 5, subject_did=agent.did, valid_from=clock())
    untrusted = call(setup, authority_state=rogue)
    assert "authority_issuer_untrusted" in untrusted.reasons
    newer = sign_authority_state(authority, 5, subject_did=agent.did, valid_from=clock())
    mismatch = call(setup, authority_state=newer)
    assert "authority_state_digest_mismatch" in mismatch.reasons
    # The verifier's own record of a newer epoch still collapses the window.
    stale = call(setup, last_seen_authority_epoch=6)
    assert "authority_epoch_stale:seen=6,live_pass=5" in stale.reasons


def test_live_pass_authority_fields_are_all_or_nothing():
    vitals_key = did_key_signer()
    agent = did_key_signer()
    body = build_live_pass(
        subject_did=agent.did,
        vitals_dids=[vitals_key.did],
        decay_lambda=0.01,
        initial_trust=1.0,
        max_ttl_seconds=3600,
        scope=["agent_actions"],
        issued_at=T0,
    )
    body["credentialSubject"]["authorityStateDigest"] = "uEiA" + "A" * 43
    body["credentialSubject"]["authorityEpoch"] = 3
    live_pass = sign_live_pass(body, vitals_key)
    ok, reason = verify_live_pass(live_pass, vitals_key.did, at_time=T0)
    assert not ok and reason.startswith("live_pass_malformed")


def test_a_lone_live_pass_epoch_is_never_trusted():
    vitals_key, agent = did_key_signer(), did_key_signer()
    live_pass = sign_live_pass(
        build_live_pass(
            subject_did=agent.did,
            vitals_dids=[vitals_key.did],
            decay_lambda=0.001,
            initial_trust=1.0,
            max_ttl_seconds=3600,
            scope=["agent_actions"],
            valid_seconds=300,
            authority_epoch=9,  # what vitals_services wrote from the agent's own claim
        ),
        vitals_key,
    )
    credential = agent.sign(action="pay", target="x", resource="https://bank.example/pay")
    verdict = verify_agent_call(
        credential,
        public_key=agent.get_public_key_multikey(),
        live_pass=live_pass,
        live_pass_public_key=vitals_key.did,
        consequence="sensitive",
        last_seen_authority_epoch=9,
        replay_store=False,
    )
    assert not verdict.ok
    assert "authority_epoch_unknown:live_pass=?,seen=9" in verdict.reasons


# ---------------------------------------------------------------------------
# M1: session lineage at the vitals service
# ---------------------------------------------------------------------------


def lineage_vitals(clock: Clock, mode: str = "enforce", **kw: Any) -> HeartbeatVitals:
    return HeartbeatVitals(vitals_did="did:web:v.example", clock=clock, session_lineage=mode, **kw)


def open_session(session: HeartbeatSession, clock: Clock) -> Dict[str, Any]:
    return session.build_request(now=clock()).to_dict()


def test_an_opening_names_genesis_then_the_session_before():
    agent = did_key_signer()
    # Without a lineage store the agent's history is not known: no predecessor.
    assert "predecessor" not in (
        HeartbeatSession(subject_did=agent.did, signer=agent).build_request().to_dict()
    )
    session = HeartbeatSession(subject_did=agent.did, signer=agent, predecessor="genesis")
    first = session.build_request().to_dict()
    assert first["predecessor"] == "genesis"
    old = session.session_id
    session.start_new_session()
    assert session.build_request().to_dict()["predecessor"] == {"session": old}
    assert "predecessor" not in session.build_request().to_dict()


def test_a_newer_session_supersedes_the_head():
    clock = Clock()
    vitals = lineage_vitals(clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert vitals.validate(open_session(session, clock)).ok
    first = session.session_id
    copy_of = HeartbeatSession(subject_did=agent.did, signer=agent, session_id="urn:uuid:x")
    copy_of.predecessor = {"session": first}
    clock.advance(10)
    assert vitals.validate(open_session(copy_of, clock)).ok
    clock.advance(50)
    assert vitals.validate(session.build_request(now=clock()).to_dict()).reasons == [
        "session_superseded"
    ]
    assert vitals.lineage.head(agent.did)["session"] == "urn:uuid:x"


def test_two_openings_after_one_session_freeze_the_key_with_a_proof():
    clock = Clock()
    vitals = lineage_vitals(clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert vitals.validate(open_session(session, clock)).ok
    first = session.session_id
    one = HeartbeatSession(subject_did=agent.did, signer=agent, session_id="urn:uuid:one")
    two = HeartbeatSession(subject_did=agent.did, signer=agent, session_id="urn:uuid:two")
    one.predecessor = two.predecessor = {"session": first}
    clock.advance(5)
    assert vitals.validate(open_session(one, clock)).ok
    refused = vitals.validate(open_session(two, clock))
    assert refused.reasons == ["agent_frozen"]
    proof = refused.equivocation
    assert verify_equivocation_proof(proof, agent.did) == (True, "equivocation_proven")
    assert verify_equivocation_proof(proof, did_key_signer().did)[0] is False
    # Every session of that key is refused from now on, with the proof.
    clock.advance(10)
    later = vitals.validate(one.build_request(now=clock()).to_dict())
    assert later.reasons == ["agent_frozen"] and later.equivocation == proof
    assert vitals.lineage.equivocations(agent.did) == [proof]
    # Time never clears it.
    clock.advance(30 * 24 * 3600)
    fresh = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert vitals.validate(open_session(fresh, clock)).reasons == ["agent_frozen"]


def test_a_freeze_is_cleared_only_by_a_new_key():
    clock = Clock()
    holder = {}
    agent = named_signer("did:web:agent.example")
    holder["key"] = agent.get_public_key_multikey()
    vitals = lineage_vitals(clock, key_resolver=lambda did: holder["key"])
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert vitals.validate(open_session(session, clock)).ok
    first = session.session_id
    for sid in ("urn:uuid:one", "urn:uuid:two"):
        s = HeartbeatSession(subject_did=agent.did, signer=agent, session_id=sid)
        s.predecessor = {"session": first}
        vitals.validate(open_session(s, clock))
    rotated = named_signer(agent.did)
    with pytest.raises(HeartbeatError):
        vitals.rotate_agent_key(agent.did, "not a key")
    assert vitals.rotate_agent_key(agent.did, rotated.get_public_key_multikey()) is True
    holder["key"] = rotated.get_public_key_multikey()
    new = HeartbeatSession(subject_did=agent.did, signer=rotated)
    assert vitals.validate(open_session(new, clock)).ok
    # The old key stays frozen.
    holder["key"] = agent.get_public_key_multikey()
    old = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert vitals.validate(open_session(old, clock)).reasons == ["agent_frozen"]


def test_an_unknown_predecessor_is_refused_and_lineage_links_place_it():
    clock = Clock()
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    a = lineage_vitals(clock)
    b = lineage_vitals(clock)
    opening = open_session(session, clock)
    assert a.validate(opening).ok and b.validate(opening).ok
    # B misses the next two sessions (it failed over).
    for _ in range(2):
        clock.advance(10)
        session.start_new_session()
        assert a.validate(open_session(session, clock)).ok
    clock.advance(10)
    session.start_new_session()
    third = session.build_request(now=clock())
    without = dict(third.to_dict())
    without.pop("lineage", None)
    assert b.validate(without).reasons == ["predecessor_mismatch"]
    assert len(third.lineage) >= 2
    assert b.validate(third.to_dict()).ok
    assert b.lineage.head(agent.did)["session"] == session.session_id


def test_a_later_heartbeat_can_carry_the_opening_a_vitals_missed():
    clock = Clock()
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    v = lineage_vitals(clock)
    assert v.validate(open_session(session, clock)).ok
    session.start_new_session()
    session.build_request(now=clock())  # the opening, which v never gets
    clock.advance(60)
    later = session.build_request(now=clock()).to_dict()
    assert v.validate(later).reasons == ["lineage_required"]
    session.attach_lineage = True
    clock.advance(1)
    retry = session.build_request(now=clock()).to_dict()
    assert v.validate(retry).ok


def test_first_use_takes_any_predecessor_and_a_resent_opening_is_a_resend():
    clock = Clock()
    v = lineage_vitals(clock)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    session.predecessor = {"session": "urn:uuid:elsewhere"}
    assert v.validate(open_session(session, clock)).ok
    clock.advance(5)
    again = v.validate(session.retry_request(now=clock()).to_dict())
    assert again.ok, again.reasons


@pytest.mark.parametrize("requires_reset", [False, True])
def test_a_lapsed_head_may_be_followed_unless_a_reset_is_asked_for(requires_reset):
    clock = Clock()
    v = lineage_vitals(clock, lapse_requires_reset=requires_reset)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert v.validate(open_session(session, clock)).ok
    clock.advance(300)
    assert (
        v.validate(session.build_request(now=clock()).to_dict())
        .reasons[0]
        .startswith("missed_heartbeats")
    )
    lapsed = session.session_id
    session.start_new_session()
    result = v.validate(open_session(session, clock))
    if requires_reset:
        assert result.reasons == ["predecessor_lapsed"]
        v.reset_session(agent.did, lapsed)
        clock.advance(1)
        result = v.validate(session.retry_request(now=clock()).to_dict())
    assert result.ok, result.reasons


def test_report_mode_refuses_nothing_and_keeps_no_freeze():
    clock = Clock()
    v = lineage_vitals(clock, mode="report")
    agent = did_key_signer()
    s1 = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert v.validate(open_session(s1, clock)).ok
    first = s1.session_id
    s1.start_new_session()
    assert v.validate(open_session(s1, clock)).ok
    # A second session that follows the same one: what enforce would freeze.
    s2 = HeartbeatSession(subject_did=agent.did, signer=agent, predecessor={"session": first})
    result = v.validate(open_session(s2, clock))
    assert result.ok and result.warnings == ["agent_frozen"]
    assert v.lineage.equivocations(agent.did) == []
    clock.advance(10)
    assert v.validate(s1.build_request(now=clock()).to_dict()).ok  # never superseded
    off = lineage_vitals(clock, mode="off")
    assert off.validate(
        open_session(HeartbeatSession(subject_did=agent.did, signer=agent), clock)
    ).ok
    assert off.lineage.head(agent.did) is None


def test_the_lineage_file_outlives_a_restart(tmp_path):
    clock = Clock()
    path = str(tmp_path / "lineage.jsonl")
    agent = did_key_signer()
    v = lineage_vitals(clock, lineage=LineageRegistry(path=path))
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert v.validate(open_session(session, clock)).ok
    first = session.session_id
    session.start_new_session()
    assert v.validate(open_session(session, clock)).ok
    # Written before the answer came back.
    assert session.session_id in open(path, encoding="utf-8").read()
    restarted = lineage_vitals(clock, lineage=LineageRegistry(path=path))
    stray = HeartbeatSession(subject_did=agent.did, signer=agent, predecessor={"session": first})
    assert restarted.validate(open_session(stray, clock)).reasons == ["agent_frozen"]
    again = LineageRegistry(path=path)
    assert again.equivocations(agent.did) and again.frozen(
        agent.did, agent.get_public_key_multikey()
    )


# ---------------------------------------------------------------------------
# M1: the equivocation proof, checked by anyone
# ---------------------------------------------------------------------------


def two_openings():
    agent = did_key_signer()
    before = {"session": "urn:uuid:before"}
    one = HeartbeatSession(subject_did=agent.did, signer=agent, predecessor=before)
    two = HeartbeatSession(subject_did=agent.did, signer=agent, predecessor=before)
    return agent, one.build_request(now=T0).to_dict(), two.build_request(now=T0).to_dict(), one


def test_the_proof_holds_only_for_two_sessions_after_one_predecessor():
    agent, h1, h2, one = two_openings()
    assert verify_equivocation_proof(build_equivocation_proof(agent.did, h1, h2), agent.did)[0]
    # Same session, the next interval.
    nxt = one.build_request(now=T0 + timedelta(seconds=60)).to_dict()
    assert not verify_equivocation_proof(build_equivocation_proof(agent.did, h1, nxt), agent.did)[0]
    # Same session, the audience changed only.
    req = HeartbeatRequest.from_dict(h1)
    other = dataclasses.replace(req, audience="did:web:v.example", proof=None)
    other.sign(agent)
    assert not verify_equivocation_proof(
        build_equivocation_proof(agent.did, h1, other.to_dict()), agent.did
    )[0]
    # Same session, re-dated.
    redated = dataclasses.replace(req, issued_at=T0 + timedelta(seconds=5), proof=None)
    redated.sign(agent)
    assert not verify_equivocation_proof(
        build_equivocation_proof(agent.did, h1, redated.to_dict()), agent.did
    )[0]
    # Different predecessors.
    after = HeartbeatSession(subject_did=agent.did, signer=agent)
    after.predecessor = {"session": "urn:uuid:z"}
    h3 = after.build_request(now=T0).to_dict()
    assert not verify_equivocation_proof(build_equivocation_proof(agent.did, h1, h3), agent.did)[0]
    # A tampered heartbeat.
    bad = copy.deepcopy(h2)
    bad["session_id"] = "urn:uuid:tampered"
    assert not verify_equivocation_proof(build_equivocation_proof(agent.did, h1, bad), agent.did)[0]


def test_an_agent_reads_a_freeze_before_acting():
    agent, h1, h2, one = two_openings()
    proof = build_equivocation_proof(agent.did, h1, h2)
    mine = [opening_digest(h1)]
    assert freeze_verdict(proof, agent.did, agent.did, mine) == "key_copy_proven"
    assert freeze_verdict(proof, agent.did, agent.did, mine + [opening_digest(h2)]) == "lineage_bug"
    assert freeze_verdict({"type": "x"}, agent.did, agent.did, mine) == "unproven"


def test_a_verifier_given_a_proof_refuses_the_agent():
    agent, h1, h2, _ = two_openings()
    proof = build_equivocation_proof(agent.did, h1, h2)
    credential = agent.sign(action="read", target="x", resource="https://x.example/r")
    refused = verify_agent_call(
        credential,
        public_key=agent.get_public_key_multikey(),
        equivocations=[proof],
        replay_store=False,
    )
    assert not refused.ok and "agent_equivocated" in refused.reasons
    other, o1, o2, _ = two_openings()
    fine = verify_agent_call(
        credential,
        public_key=agent.get_public_key_multikey(),
        equivocations=[build_equivocation_proof(other.did, o1, o2)],
        replay_store=False,
    )
    assert fine.ok, fine.reasons


# ---------------------------------------------------------------------------
# M1: the agent side
# ---------------------------------------------------------------------------


def single(vitals: HeartbeatVitals, signer: Signer):
    async def submit(request: HeartbeatRequest) -> Any:
        return answer_of(vitals, signer, request.to_dict())

    return submit


def test_the_scheduler_reports_a_superseded_session_and_follows_it():
    clock = Clock()
    vkey = did_key_signer()
    v = HeartbeatVitals(vitals_did=vkey.did, clock=clock, session_lineage="enforce")
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    sched = HeartbeatScheduler(
        session=session,
        interval_seconds=60,
        submit_callback=single(v, vkey),
        clock=clock,
        learn_audience=False,
    )
    assert isinstance(beat(sched), dict)
    first = session.session_id
    copy_of = HeartbeatSession(subject_did=agent.did, signer=agent)
    copy_of.predecessor = {"session": first}
    clock.advance(5)
    assert v.validate(copy_of.build_request(now=clock()).to_dict()).ok
    clock.advance(55)
    error = beat(sched)
    assert isinstance(error, HeartbeatSessionSuperseded) and error.session_id == first
    assert session.session_id != first and session.predecessor == {"session": first}
    # Its next opening follows the same session as the copy's: the key is frozen.
    clock.advance(60)
    frozen = beat(sched)
    assert isinstance(frozen, HeartbeatAgentFrozen)
    assert frozen.verdict == "key_copy_proven"


def test_the_lineage_file_is_written_before_the_opening_is_sent(tmp_path):
    clock = Clock()
    agent = did_key_signer()
    store = AgentLineageStore(agent.did, str(tmp_path))
    with pytest.raises(LineageError):
        AgentLineageStore(agent.did, str(tmp_path))  # one process per DID
    seen: List[Any] = []
    session = HeartbeatSession(subject_did=agent.did, signer=agent, lineage_store=store)

    async def submit(request: HeartbeatRequest) -> Any:
        seen.append(json.load(open(store.path, encoding="utf-8")))
        raise ConnectionError("down")

    sched = HeartbeatScheduler(
        session=session, interval_seconds=60, submit_callback=submit, clock=clock
    )
    beat(sched)
    assert seen[0]["head"] == session.session_id
    assert seen[0]["pending"]["session_id"] == session.session_id
    store.close()

    # A restart: the new process sends the unconfirmed opening first, then
    # opens a session that follows it.
    vkey = did_key_signer()
    v = HeartbeatVitals(vitals_did=vkey.did, clock=clock, session_lineage="enforce")
    restarted_store = AgentLineageStore(agent.did, str(tmp_path))
    restarted = HeartbeatSession(subject_did=agent.did, signer=agent, lineage_store=restarted_store)
    assert restarted.predecessor == {"session": session.session_id}
    sent: List[Dict[str, Any]] = []

    async def submit_ok(request: HeartbeatRequest) -> Any:
        sent.append(request.to_dict())
        return answer_of(v, vkey, request.to_dict())

    clock.advance(1)
    sched = HeartbeatScheduler(
        session=restarted,
        interval_seconds=60,
        submit_callback=submit_ok,
        clock=clock,
        learn_audience=False,
    )
    assert isinstance(beat(sched), dict)
    assert [b["session_id"] for b in sent] == [session.session_id, restarted.session_id]
    assert restarted_store.pending is None
    restarted_store.close()


def test_a_cold_start_follows_the_head_a_vitals_reports():
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    session.follow("urn:uuid:head")
    assert session.build_request().to_dict()["predecessor"] == {"session": "urn:uuid:head"}
    with pytest.raises(HeartbeatError):
        session.follow("urn:uuid:late")


# ---------------------------------------------------------------------------
# M1: replica identities
# ---------------------------------------------------------------------------


def test_an_agent_issues_replicas_as_its_signer_does():
    import vouch
    from vouch import AgentIdentity
    from vouch.delegation.replica import issue_replica_identity

    parent = AgentIdentity(persist=False)
    replica, grant = issue_replica_identity(
        parent, action="read", target="inbox", resource="https://mail.example/inbox"
    )
    assert grant["issuer"] == parent.did
    assert replica.did != parent.did
    call_cred = replica.sign(
        action="read",
        target="inbox",
        resource="https://mail.example/inbox/1",
        parent_credential=grant,
    )
    assert vouch.verify(call_cred, trusted_root=[parent.did]).valid
    # A copy that tries to do more than its grant is refused at signing.
    try:
        replica.sign(
            action="delete",
            target="inbox",
            resource="https://mail.example/inbox/1",
            parent_credential=grant,
        )
    except ValueError as no:
        assert "non-expansion" in str(no)
    else:
        raise AssertionError("a wider call was signed")


def test_replicas_act_under_one_grant_and_cannot_hand_it_on():
    from vouch.delegation.replica import issue_replica_identity

    parent = did_key_signer()
    replica, grant = issue_replica_identity(
        parent, action="read", target="inbox", resource="https://mail.example/inbox"
    )
    assert replica.did != parent.did
    call_cred = replica.sign(
        action="read",
        target="inbox",
        resource="https://mail.example/inbox/1",
        parent_credential=grant,
    )
    ok = verify_agent_call(
        call_cred,
        public_key=replica.signer.get_public_key_multikey(),
        replay_store=False,
        allow_did_resolution=False,
        trusted_root=[parent.did],
    )
    assert ok.ok, ok.reasons
    # A proof against the parent refuses the replica's call too.
    before = {"session": "urn:uuid:before"}
    one = HeartbeatSession(subject_did=parent.did, signer=parent, predecessor=before)
    two = HeartbeatSession(subject_did=parent.did, signer=parent, predecessor=before)
    one, two = one.build_request(now=T0).to_dict(), two.build_request(now=T0).to_dict()
    proof = build_equivocation_proof(parent.did, one, two)
    refused = verify_agent_call(
        call_cred,
        public_key=replica.signer.get_public_key_multikey(),
        replay_store=False,
        allow_did_resolution=False,
        trusted_root=[parent.did],
        equivocations=[proof],
    )
    assert "agent_equivocated" in refused.reasons
    # The replica hands its authority on: refused.
    from vouch.delegation.grants import grant_chain

    third = did_key_signer()
    try:
        sub = replica.sign(
            intent={
                "action": "read",
                "target": "inbox",
                "resource": "https://mail.example/inbox",
                "delegatee": third.did,
            },
            parent_credential=grant,
        )
    except ValueError as refused_at_signing:
        # The signer itself refuses to let a replica hand its authority on.
        assert "replica_chain_too_long" in str(refused_at_signing)
        return
    onward = third.sign(
        action="read",
        target="inbox",
        resource="https://mail.example/inbox/2",
        parent_credential=grant_chain(grant, sub),
    )
    verdict = verify_agent_call(
        onward,
        public_key=third.get_public_key_multikey(),
        replay_store=False,
        allow_did_resolution=False,
        trusted_root=[parent.did],
    )
    assert not verdict.ok and "replica_chain_too_long" in verdict.reasons


# ---------------------------------------------------------------------------
# The service
# ---------------------------------------------------------------------------


fastapi = pytest.importorskip("fastapi")


def service(vitals: HeartbeatVitals, signer: Signer, token: str = "test-only-token"):
    from fastapi.testclient import TestClient

    from vouch.servers.vitals.server import create_vitals_app

    app = create_vitals_app(vitals, signer, revoke_token=token)
    return TestClient(app, base_url="http://127.0.0.1:8088")


def test_what_a_revoked_authority_signed_counts_nowhere(tmp_path):
    """Not at the vitals service, and not at a guard that gets an earlier live pass."""
    from fastapi.testclient import TestClient

    from vouch import Call, Guard
    from vouch.policy import load_policy
    from vouch.policy._revoked import RevokedList
    from vouch.replay import MemoryReplayStore
    from vouch.servers.vitals.server import create_vitals_app
    from vouch.status.authority import AuthorityEpochs

    vkey, boss, agent = did_key_signer(), did_key_signer(), did_key_signer()
    other = did_key_signer()
    authorities = {one.did: one.get_public_key_multikey() for one in (boss, other)}
    trust = {"issuers": [agent.did]}
    rules = [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}]
    policy = {
        **{"version": 1, "target": "files", "trust": trust, "rules": rules},
        "heartbeat": {"vitals": [vkey.did]},
        "freshness": {"tiers": {"sensitive": {"authority": {"enforceEpoch": True}}}},
    }
    (tmp_path / "vouch-policy.json").write_text(json.dumps(policy))

    def revoke(*dids):
        entries = [{"did": did} for did in dids]
        list_ = tmp_path / "vouch-revoked.json"
        list_.write_text(json.dumps({"version": 1, "revoked": entries}))
        for file in tmp_path.iterdir():
            file.chmod(0o600)

    revoke()
    loaded = load_policy(str(tmp_path / "vouch-policy.json"), env={})
    v = HeartbeatVitals(vitals_did=vkey.did, trusted_authorities=authorities)
    app = create_vitals_app(v, vkey, revoked_list=RevokedList.of(loaded))
    client = TestClient(app, base_url="http://127.0.0.1:8088")
    epochs = AuthorityEpochs(authorities)
    guard = Guard(loaded, replay_store=MemoryReplayStore(), authority_source=epochs)

    def heartbeat(authority, epoch):
        state = sign_authority_state(authority, epoch, subject_did=agent.did)
        epochs.publish(state)
        session = HeartbeatSession(subject_did=agent.did, signer=agent, authority_state=state)
        answer = client.post("/heartbeat", json=session.build_request().to_dict())
        return answer, session.session_id, state

    def ask(live_pass):
        signed = agent.sign({"action": "read", "target": "files", "resource": "x"})
        call = Call("read", "x", tier="sensitive", live_pass=live_pass)
        decision = guard.check(signed, call)
        return "allowed" if decision.allowed else (decision.reason, decision.note)

    good, session, _ = heartbeat(boss, 3)
    live_pass = good.json()["livePass"]
    assert good.status_code == 200 and ask(live_pass) == "allowed"
    assert client.get(f"/live-passes/{agent.did}/{session}").status_code == 200
    revoke(boss.did)
    assert ask(live_pass) == ("authority not fresh", "authority_revoked")
    gone = client.get(f"/live-passes/{agent.did}/{session}")
    assert (gone.status_code, gone.json()) == (404, {"error": "authority_revoked"})
    status = client.get(f"/sessions/{agent.did}/{session}").json()
    assert status["has_active_live_pass"] is False and status["revoked"] is False
    refused, _, state = heartbeat(boss, 4)
    assert refused.status_code == 422 and refused.json()["reasons"] == ["authority_revoked"]
    pushed = client.post("/authority-state", json=state)
    assert pushed.status_code == 422 and pushed.json()["reasons"] == ["authority_revoked"]
    # On a tier that asks nothing of an authority, it is as if it said nothing.
    signed = agent.sign({"action": "read", "target": "files", "resource": "x"})
    decision = guard.check(signed, Call("read", "x", tier="routine", live_pass=live_pass))
    assert decision.allowed, decision.note
    # Another authority still counts, and a list that is damaged stops all.
    good, _, _ = heartbeat(other, 5)
    assert good.status_code == 200 and ask(good.json()["livePass"]) == "allowed"
    (tmp_path / "vouch-revoked.json").write_text("{")
    assert ask(good.json()["livePass"]) != "allowed"
    refused, session, state = heartbeat(other, 6)
    assert refused.status_code == 503
    pushed = client.post("/authority-state", json=state)
    assert (pushed.status_code, pushed.json()["reasons"]) == (503, ["revocation_unavailable"])
    status = client.get(f"/sessions/{agent.did}/{session}")
    assert (status.status_code, status.json()["error"]) == (200, "revocation_unavailable")


def test_what_a_stolen_authority_said_before_it_was_revoked(tmp_path):
    """It set an epoch nobody reaches, and suspended an agent. Once it is
    revoked, the word of the other authority is enough."""
    from fastapi.testclient import TestClient

    from vouch import Call, Guard
    from vouch.policy import load_policy
    from vouch.policy._revoked import RevokedList
    from vouch.replay import MemoryReplayStore
    from vouch.servers.vitals.server import create_vitals_app
    from vouch.status.authority import AuthorityEpochs

    vkey, rogue, good, agent = (did_key_signer() for _ in range(4))
    authorities = {one.did: one.get_public_key_multikey() for one in (rogue, good)}
    policy = {
        **{"version": 1, "target": "files", "trust": {"issuers": [agent.did]}},
        "rules": [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}],
        "heartbeat": {"vitals": [vkey.did]},
        "freshness": {"tiers": {"sensitive": {"authority": {"enforceEpoch": True}}}},
    }
    (tmp_path / "vouch-policy.json").write_text(json.dumps(policy))
    revoked = tmp_path / "vouch-revoked.json"
    revoked.write_text('{"version": 1, "revoked": []}')
    for file in tmp_path.iterdir():
        file.chmod(0o600)
    loaded = load_policy(str(tmp_path / "vouch-policy.json"), env={})
    mine = ["did:web:mine.example"]  # the caller's own answer goes on counting
    v = HeartbeatVitals(
        vitals_did=vkey.did, trusted_authorities=authorities, is_revoked=mine.__contains__
    )
    app = create_vitals_app(v, vkey, revoked_list=RevokedList.of(loaded))
    client = TestClient(app, base_url="http://127.0.0.1:8088")
    epochs = AuthorityEpochs(authorities)
    guard = Guard(loaded, replay_store=MemoryReplayStore(), authority_source=epochs)
    for status in ("active", "suspended"):
        epoch = {"active": 1000, "suspended": 1001}[status]
        state = sign_authority_state(rogue, epoch, subject_did=agent.did, status=status)
        epochs.publish(state)
        assert client.post("/authority-state", json=state).status_code == 200
    assert epochs.epoch(agent.did) == 1001

    def beat(**kwargs):
        session = HeartbeatSession(subject_did=agent.did, signer=agent, **kwargs)
        return client.post("/heartbeat", json=session.build_request().to_dict())

    state = sign_authority_state(good, 2, subject_did=agent.did)
    assert epochs.publish(state) == 1001  # the highest of all
    refused = beat(authority_state=state)
    assert refused.json()["reasons"] == ["authority_status_not_active"]
    revoked.write_text(json.dumps({"version": 1, "revoked": [{"did": rogue.did}]}))
    assert beat().status_code == 200  # nobody that counts has said a word yet
    assert v.highest_authority_epoch(agent.did) is None
    answer = beat(authority_state=state)
    assert answer.status_code == 200, answer.json()
    assert v.highest_authority_epoch(agent.did) == 2
    signed = agent.sign({"action": "read", "target": "files", "resource": "x"})
    live_pass = answer.json()["livePass"]
    decision = guard.check(signed, Call("read", "x", tier="sensitive", live_pass=live_pass))
    assert decision.allowed, decision.note
    assert v.is_revoked(mine[0]) and not v.is_revoked(good.did)
    # The caller's own answer counts for the live passes that are out, too.
    where = f"{agent.did}/{live_pass['credentialSubject']['sessionId']}"
    assert client.get(f"/live-passes/{where}").status_code == 200
    mine.append(good.did)
    gone = client.get(f"/live-passes/{where}")
    assert (gone.status_code, gone.json()) == (404, {"error": "authority_revoked"})
    assert client.get(f"/sessions/{where}").json()["has_active_live_pass"] is False


def test_an_authority_revoked_while_a_heartbeat_is_checked(tmp_path):
    from fastapi.testclient import TestClient

    from vouch.policy import Policy
    from vouch.policy._revoked import RevokedList
    from vouch.servers.vitals.server import create_vitals_app

    vkey, boss, agent = did_key_signer(), did_key_signer(), did_key_signer()
    held = tmp_path / "vouch-revoked.json"
    held.write_text('{"version": 1, "revoked": []}')
    held.chmod(0o600)
    policy = Policy.from_dict({"version": 1, "checks": {"revokedList": str(held)}}, env={})
    v = HeartbeatVitals(vitals_did=vkey.did, trusted_authorities=[boss.did])
    real = v.validate

    def slow(body):
        result = real(body)
        held.write_text(json.dumps({"version": 1, "revoked": [{"did": boss.did}]}))
        return result

    v.validate = slow
    app = create_vitals_app(v, vkey, revoked_list=RevokedList.of(policy))
    client = TestClient(app, base_url="http://127.0.0.1:8088")
    state = sign_authority_state(boss, 1, subject_did=agent.did)
    session = HeartbeatSession(subject_did=agent.did, signer=agent, authority_state=state)
    answer = client.post("/heartbeat", json=session.build_request().to_dict())
    assert (answer.status_code, answer.json()["reasons"]) == (422, ["authority_revoked"])


def test_the_service_publishes_proofs_heads_and_takes_states():
    clock = Clock()
    vkey, authority, agent = did_key_signer(), did_key_signer(), did_key_signer()
    v = HeartbeatVitals(
        vitals_did=vkey.did,
        clock=clock,
        session_lineage="enforce",
        trusted_authorities=[authority.did],
    )
    client = service(v, vkey)
    assert client.get("/healthz").json()["session_lineage"] == "enforce"
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert client.post("/heartbeat", json=open_session(session, clock)).json()["ok"]
    assert client.get(f"/lineage/{agent.did}").json()["head"] == {"session": session.session_id}
    one = HeartbeatSession(subject_did=agent.did, signer=agent)
    one.predecessor = {"session": session.session_id}
    two = HeartbeatSession(subject_did=agent.did, signer=agent)
    two.predecessor = {"session": session.session_id}
    assert client.post("/heartbeat", json=open_session(one, clock)).json()["ok"]
    refused = client.post("/heartbeat", json=open_session(two, clock))
    assert refused.status_code == 422 and refused.json()["reasons"] == ["agent_frozen"]
    proof = refused.json()["equivocation"]
    assert verify_equivocation_proof(proof, agent.did)[0]
    assert client.get(f"/equivocations/{agent.did}").json()["equivocations"] == [proof]
    # A newer state from anyone, a broken one refused.
    state = sign_authority_state(authority, 3, subject_did=agent.did, valid_from=clock())
    assert client.post("/authority-state", json=state).json() == {"ok": True, "kept": True}
    bad = client.post("/authority-state", json=sign_authority_state(did_key_signer(), 1))
    assert bad.status_code == 422
    doubled = json.dumps(state)[:-1] + ', "issuer": "x"}'
    assert (
        client.post(
            "/authority-state", content=doubled, headers={"content-type": "application/json"}
        ).status_code
        == 400
    )
    big = client.post(
        "/authority-state", content="x" * 20000, headers={"content-type": "application/json"}
    )
    assert big.status_code == 413
    # The operator's resets: the authority records, and the key after a freeze.
    reset = client.post(
        "/reset",
        json={"did": agent.did, "authority_issuer": "*"},
        headers={"authorization": "Bearer test-only-token"},
    )
    assert reset.json()["authority_records_dropped"] == 1
    rotated = client.post(
        "/reset",
        json={"did": agent.did, "new_key": did_key_signer().get_public_key_multikey()},
        headers={"authorization": "Bearer test-only-token"},
    )
    assert rotated.json()["was_frozen"] is True


def test_state_pushes_are_rate_limited():
    vkey = did_key_signer()
    client = service(HeartbeatVitals(vitals_did=vkey.did), vkey)
    codes = [client.post("/authority-state", json={"a": 1}).status_code for _ in range(40)]
    assert 429 in codes


def test_the_vitals_flags_set_authorities_and_lineage(tmp_path, monkeypatch):
    from vouch.servers.vitals import server as vitals_server
    from vouch.keys import KeyManager

    keys = tmp_path / "keys"
    keys.mkdir()
    orig = KeyManager.__init__
    monkeypatch.setattr(
        KeyManager, "__init__", lambda self, key_dir=str(keys): orig(self, str(keys))
    )
    authority = did_key_signer()
    web = named_signer("did:web:treasury.example")
    from _vitals_args import parse_vitals_args

    parser = argparse.ArgumentParser()
    vitals_server.add_arguments(parser)
    args = parse_vitals_args(
        vitals_server.add_arguments,
        [
            "--dev",
            "--did",
            "did:web:localhost",
            "--trusted-authority",
            authority.did,
            "--trusted-authority",
            f"{web.did}={web.get_public_key_multikey()}",
            "--session-lineage",
            "enforce",
            "--lapse-requires-reset",
            "--data-dir",
            str(tmp_path / "data"),
        ],
    )
    app, _ = vitals_server.build_vitals(args)
    v = app.state.coordinator
    assert set(v._trusted) == {authority.did, web.did}
    assert v.session_lineage == "enforce" and v.lapse_requires_reset is True
    assert os.path.dirname(v.lineage._path) == str(tmp_path / "data")
    bad = parse_vitals_args(
        vitals_server.add_arguments,
        [
            "--dev",
            "--did",
            "did:web:localhost",
            "--trusted-authority",
            "did:web:x.example",
            "--data-dir",
            str(tmp_path / "data2"),
        ],
    )
    with pytest.raises(vitals_server.VitalsSetupError):
        vitals_server.build_vitals(bad)


def test_memory_store_is_unchanged_by_lineage_latches():
    store = MemoryHeartbeatStore()
    store.put('["did:key:z","s"]', {"superseded": True})
    assert store.latched_sessions() == ['["did:key:z","s"]']


# ---------------------------------------------------------------------------
# Shared vectors
# ---------------------------------------------------------------------------

VECTORS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "test-vectors")


def test_the_equivocation_vector_matches():
    with open(
        os.path.join(VECTORS, "heartbeat-equivocation", "vector.json"), encoding="utf-8"
    ) as f:
        vector = json.load(f)
    raw = base64.b64decode(vector["ed25519"]["public_key_b64"])
    key = multikey.encode_ed25519_public(raw)
    assert "did:key:" + key == vector["agent_did"]
    for case in vector["cases"]:
        ok, reason = verify_equivocation_proof(case["proof"], key)
        assert (ok, reason) == (case["expected_valid"], case["expected_reason"]), case["name"]
    from vouch.heartbeat.lineage import MAX_PROOFS_CHECKED, proof_applies_to

    assert vector["max_proofs_checked"] == MAX_PROOFS_CHECKED
    assert len(vector["applies_cases"]) == 4
    for case in vector["applies_cases"]:
        found = proof_applies_to(case["proofs"], vector["agent_did"], key)
        index = None
        if found is not None:
            index = next(i for i, p in enumerate(case["proofs"]) if p is found)
        assert index == case["expected_index"], case["name"]


def test_the_authority_vector_binding_and_digest_cases_match():
    from vouch.status.authority import AuthorityStateError

    with open(os.path.join(VECTORS, "authority-state", "vector.json"), encoding="utf-8") as f:
        vector = json.load(f)
    group = vector["issuer_binding_cases"]
    trusted = {
        did: multikey.encode_ed25519_public(base64.b64decode(key))
        for did, key in group["trusted_authorities"].items()
    }
    now = datetime.fromisoformat(group["now"].replace("Z", "+00:00"))
    for case in group["cases"]:
        ok, _ = verify_authority_state(
            case["credential_text"], trusted_authorities=trusted, at_time=now, clock_skew_seconds=30
        )
        assert ok == case["expected_valid"], case["name"]
    for case in vector["digest_cases"]["cases"]:
        if case.get("expected_error"):
            with pytest.raises(AuthorityStateError):
                authority_state_digest(case["credential_text"])
        else:
            assert authority_state_digest(case["credential_text"]) == case["expected_digest"]
