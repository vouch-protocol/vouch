"""Canary values on the wire: exact shape before anything is stored, refusals
instead of exceptions, and a broken chain that stays broken."""

from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone

import pytest

from vouch import Signer, generate_identity
from vouch.crypto import data_integrity, multikey
from vouch.heartbeat.canary import (
    CanaryChain,
    CanaryChainError,
    CanaryVerifier,
    check_canary_value,
    compute_commitment,
    verify_reveal,
)
from vouch.heartbeat.session import HeartbeatSession
from vouch.heartbeat.validator import HeartbeatValidator, MemoryHeartbeatStore
from vouch.crypto.merkle import compute_action_merkle_root

T0 = datetime(2026, 12, 2, 6, 0, 0, tzinfo=timezone.utc)
DIGEST = {"apiCalls": 0, "tokensConsumed": 0, "resourcesAccessed": [], "intentDriftScore": 0.0}
GOOD = compute_commitment(b"x" * 32)


def did_key_signer() -> Signer:
    kp = generate_identity()
    raw = base64.urlsafe_b64decode(json.loads(kp.public_key_jwk)["x"] + "==")
    return Signer(
        private_key=kp.private_key_jwk, did="did:key:" + multikey.encode_ed25519_public(raw)
    )


def signed(d, signer):
    d = {k: v for k, v in d.items() if k != "proof"}
    d["proof"] = data_integrity.build_proof(d, signer._raw_priv, signer.verification_method_id())
    return d


def raw_beat(agent, session_id="urn:uuid:s1", interval=0, **over):
    d = {
        "version": "1.0",
        "type": "heartbeat_request",
        "subject_did": agent.did,
        "session_id": session_id,
        "interval_index": interval,
        "issued_at": "2026-12-02T06:00:00Z",
        "actionMerkleRoot": compute_action_merkle_root([]),
        "canaryCommitment": GOOD,
        "behavioralDigest": DIGEST,
        "actionLeafHashes": [],
    }
    d.update(over)
    return signed(d, agent)


class Clock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t


# ---------------------------------------------------------------------------
# H2: only well-formed canary values, checked before anything is stored
# ---------------------------------------------------------------------------

BAD_VALUES = [
    [0] * 1000,
    {"a": 1},
    12345,
    True,
    None,
    "",
    "u" + "A" * 42,
    "u" + "A" * 44,
    "u" + "A" * 2000,
    "z" + "A" * 43,
    "u" + "A" * 42 + "=",
    "u" + "A" * 42 + "!",
    "u" + "A" * 42 + "B",  # same bytes as ...A, but not the canonical spelling
]


@pytest.mark.parametrize("value", BAD_VALUES)
def test_a_malformed_commitment_is_refused_and_never_stored(value):
    agent = did_key_signer()
    store = MemoryHeartbeatStore()
    validator = HeartbeatValidator(validator_did="did:web:v.example", store=store, clock=lambda: T0)
    result = validator.validate(raw_beat(agent, canaryCommitment=value))
    assert result.ok is False
    assert result.reasons[0].startswith("canary_chain_error:")
    assert store.known_sessions() == []


@pytest.mark.parametrize("value", BAD_VALUES)
def test_the_verifier_itself_refuses_malformed_values(value):
    verifier = CanaryVerifier()
    with pytest.raises(CanaryChainError):
        verifier.observe(value)
    assert verifier.last_commitment is None
    verifier.observe(GOOD)
    with pytest.raises(CanaryChainError):
        verifier.observe(GOOD, value if value is not None else 7)
    assert verifier.last_commitment == GOOD


def test_check_canary_value_returns_the_32_bytes():
    assert check_canary_value(GOOD) == base64.urlsafe_b64decode(GOOD[1:] + "=")
    assert len(check_canary_value(GOOD)) == 32


def test_a_chain_with_another_secret_size_is_refused_up_front():
    with pytest.raises(CanaryChainError):
        CanaryChain(secret_bytes=16)
    with pytest.raises(CanaryChainError):
        CanaryChain(secret_bytes=4096)


# ---------------------------------------------------------------------------
# L1: a reveal that is not a string is a refusal, never an exception
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("reveal", [[1], 7, {"x": 1}, 1.5, None])
def test_a_non_string_reveal_is_canary_chain_error(reveal):
    agent = did_key_signer()
    clock = Clock(T0)
    validator = HeartbeatValidator(validator_did="did:web:v.example", clock=clock)
    assert validator.validate(raw_beat(agent)).ok
    clock.t = T0 + timedelta(seconds=60)
    beat = raw_beat(
        agent,
        interval=1,
        issued_at="2026-12-02T06:01:00Z",
        canaryCommitment=compute_commitment(b"y" * 32),
        canaryReveal=reveal,
    )
    result = validator.validate(beat)
    assert result.ok is False
    assert result.reasons[0].startswith("canary_chain_error:")


@pytest.mark.parametrize("reveal", [[1], 7, {"x": 1}])
def test_verify_reveal_refuses_non_strings(reveal):
    with pytest.raises(CanaryChainError):
        verify_reveal(reveal, GOOD)


# ---------------------------------------------------------------------------
# Accountability L2: a failed reveal latches the chain until reset
# ---------------------------------------------------------------------------


def test_the_verifier_stays_broken_after_a_failed_reveal():
    chain = CanaryChain()
    verifier = CanaryVerifier()
    first = chain.next_heartbeat()
    assert verifier.observe(first.commitment)
    second = chain.next_heartbeat()
    assert verifier.observe(compute_commitment(b"n" * 32), compute_commitment(b"w" * 32)) is False
    assert verifier.broken
    # The right reveal afterwards does not repair it.
    assert verifier.observe(second.commitment, second.reveal) is False
    verifier.reset()
    assert verifier.observe(chain.next_heartbeat().commitment) is True


def test_a_missing_reveal_also_latches():
    chain = CanaryChain()
    verifier = CanaryVerifier()
    verifier.observe(chain.next_heartbeat().commitment)
    second = chain.next_heartbeat()
    assert verifier.observe(second.commitment, None) is False
    assert verifier.observe(second.commitment, second.reveal) is False


def test_the_validator_latches_a_broken_chain_until_reset():
    agent = did_key_signer()
    clock = Clock(T0)
    validator = HeartbeatValidator(validator_did="did:web:v.example", clock=clock)
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert validator.validate(session.build_request(now=clock()).to_dict()).ok
    clock.t += timedelta(seconds=60)
    good = session.build_request(now=clock())
    forged = HeartbeatSession(subject_did=agent.did, signer=agent).build_request(now=clock())
    forged.session_id = session.session_id
    forged.interval_index = good.interval_index
    forged.canary_reveal = compute_commitment(b"wrong" * 8)
    bad = validator.validate(forged.to_dict(resign=agent))
    assert bad.ok is False and "canary_chain_broken" in bad.reasons
    # The genuine heartbeat with the right reveal no longer resumes the chain.
    again = validator.validate(good.to_dict())
    assert again.ok is False and again.reasons == ["canary_chain_broken"]
    clock.t += timedelta(seconds=60)
    assert validator.validate(session.build_request(now=clock()).to_dict()).reasons == [
        "canary_chain_broken"
    ]
    validator.reset_session(agent.did, session.session_id)
    fresh = HeartbeatSession(subject_did=agent.did, signer=agent, session_id=session.session_id)
    assert validator.validate(fresh.build_request(now=clock()).to_dict()).ok


def test_a_replayed_older_heartbeat_does_not_break_the_session():
    """Only a heartbeat for a new interval can latch the chain, so a captured
    old copy replayed by anyone cannot end the agent's session."""
    agent = did_key_signer()
    clock = Clock(T0)
    validator = HeartbeatValidator(validator_did="did:web:v.example", clock=clock)
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    first = session.build_request(now=clock()).to_dict()
    assert validator.validate(first).ok
    clock.t += timedelta(seconds=30)
    assert validator.validate(session.build_request(now=clock()).to_dict()).ok
    replay = validator.validate(first)
    assert replay.ok is False and any(r.startswith("stale_interval_index") for r in replay.reasons)
    clock.t += timedelta(seconds=30)
    assert validator.validate(session.build_request(now=clock()).to_dict()).ok
