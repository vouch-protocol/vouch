#!/usr/bin/env python3
"""
Heartbeats: trust is renewed only by a live, signed, in-order agent.

An agent renews its SessionVoucher by sending a signed heartbeat every 60
seconds. The validator checks the agent's signature, the time the beat was
made, its place in the sequence, the canary commit/reveal chain, and the
Merkle root of the actions it reports. Miss more than two intervals and the
session lapses. Separately, the authority's signed state rides in the
heartbeats and is recorded in the voucher, and a state change (a mandate
suspension) refuses a sensitive action even while decayed trust still passes. Time comes
from a fake clock, so the run is instant and repeatable.

Run: python3 examples/ccg_demo/03_heartbeat.py
"""

from __future__ import annotations

import base64
import json
import sys
from datetime import datetime, timedelta, timezone

from vouch import Signer, generate_identity
from vouch.crypto import multikey
from vouch.status.authority import STATUS_SUSPENDED, sign_authority_state, verify_authority_state
from vouch.heartbeat.session import HeartbeatSession
from vouch.heartbeat.validator import HeartbeatValidator
from vouch.status.list import CONSEQUENCE_ROUTINE, CONSEQUENCE_SENSITIVE
from vouch.guard import AuthorityFacts, Call, Guard
from vouch.replay import MemoryNonceTracker
from vouch.policy import Policy
from vouch.heartbeat.trust import compute_trust_at
from vouch.credential import sign_session_voucher

T0 = datetime(2026, 11, 10, 17, 0, 0, tzinfo=timezone.utc)  # fake clock
results = []


class Clock:
    def __init__(self) -> None:
        self.now = T0

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


def did_key_signer() -> Signer:
    kp = generate_identity()
    raw = base64.urlsafe_b64decode(json.loads(kp.public_key_jwk)["x"] + "==")
    return Signer(
        private_key=kp.private_key_jwk, did="did:key:" + multikey.encode_ed25519_public(raw)
    )


def report(case: str, expected: str, actual: str, detail: str) -> None:
    mark = "ok" if expected == actual else "UNEXPECTED"
    results.append(expected == actual)
    print(f"  {case:<48} {actual:<8} {detail}  [{mark}]")


def beat_verdict(validator, request):
    r = validator.validate(request)
    return ("ACCEPTED" if r.ok else "REJECTED"), (", ".join(r.reasons) or "voucher renewed"), r


validator_key = did_key_signer()


def check_call(credential, voucher, tier, at, facts=None):
    """The receiving service's guard: the agent and the validator are
    trusted, the voucher must come with the call, and (when ``facts`` is
    given) the authority state is checked for the tier."""
    intent = credential["credentialSubject"]["intent"]
    policy = Policy.from_dict(
        {
            "version": 1,
            "target": intent["target"],
            "trust": {"issuers": [credential["issuer"]]},
            "checks": {"revocation": False},
            "credential": {"maxLifetime": "12h"},
            "freshness": {"tiers": {tier: {"requireSession": True}}},
            "heartbeat": {"trustedValidators": [validator_key.did]},
            "rules": [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}],
        },
        env={},
    )
    guard = Guard(
        policy,
        replay_store=MemoryNonceTracker(),
        clock=lambda: at,
        authority_source=(lambda issuer, v: facts) if facts is not None else None,
    )
    call = Call(intent["action"], intent["resource"], tier=tier, session_voucher=voucher)
    return guard.check(credential, call)


def trust_of(voucher, at):
    return compute_trust_at(voucher, at)


def reason_of(decision):
    return decision.note or decision.reason or "allowed"


def fresh(**session_kw):
    clock = Clock()
    agent = did_key_signer()
    validator = HeartbeatValidator(
        validator_did=validator_key.did, clock=clock, interval_seconds=60, max_missed_intervals=2
    )
    session = HeartbeatSession(subject_did=agent.did, signer=agent, **session_kw)
    return clock, agent, validator, session


print("Renewal")
clock, agent, validator, session = fresh()
session.record_action(b"read:calendar")
first = session.build_request(now=clock()).to_dict()
actual, why, _ = beat_verdict(validator, first)
report("a1) first signed beat", "ACCEPTED", actual, why)
clock.advance(60)
session.record_action(b"read:calendar/events")
second = session.build_request(now=clock()).to_dict()
actual, why, _ = beat_verdict(validator, second)
report("a2) next beat, on time", "ACCEPTED", actual, why)

clock.advance(30)
actual, why, _ = beat_verdict(validator, second)
report("b) the same beat replayed", "REJECTED", actual, why)

clock.advance(30)
beat3 = session.build_request(now=clock())
beat4 = session.build_request(now=clock() + timedelta(seconds=1))
clock.advance(1)
# Beat 4 carries the reveal of the beat before it, so the validator checks the
# chain and counts beat 3 as missed. Beat 3, arriving after it, is out of order.
actual, why, _ = beat_verdict(validator, beat4.to_dict())
report("c1) beat 4 arrives first, beat 3 counts missed", "ACCEPTED", actual, why)
actual, why, _ = beat_verdict(validator, beat3.to_dict())
report("c2) beat 3 arrives after beat 4", "REJECTED", actual, why)

print("\nMissed beats")
clock, agent, validator, session = fresh()
_, _, accepted = beat_verdict(validator, session.build_request(now=clock()).to_dict())
last_voucher = sign_session_voucher(accepted.session_voucher, validator_key)
credential = agent.sign(
    action="read", target="calendar", resource="https://calendar.example.com/alice", valid_from=T0
)
clock.advance(60 * 4)  # three intervals missed; the limit is two
actual, why, _ = beat_verdict(validator, session.build_request(now=clock()).to_dict())
report("d1) beat after three missed intervals", "REJECTED", actual, why)
v = check_call(credential, last_voucher, CONSEQUENCE_ROUTINE, clock())
report(
    "d2) routine action on the last voucher",
    "DENIED",
    "ALLOWED" if v.allowed else "DENIED",
    reason_of(v),
)
clock.advance(60)
actual, why, _ = beat_verdict(validator, session.build_request(now=clock()).to_dict())
report("d3) an on-time beat after the lapse", "REJECTED", actual, why)

print("\nForged beats")
clock, agent, validator, session = fresh()
unsigned = HeartbeatSession(subject_did=agent.did).build_request(now=clock()).to_dict()
actual, why, _ = beat_verdict(validator, unsigned)
report("e1) unsigned beat", "REJECTED", actual, why)
tampered = session.build_request(now=clock()).to_dict()
tampered["behavioralDigest"]["apiCalls"] = 9999  # edited after the agent signed it
actual, why, _ = beat_verdict(validator, tampered)
report("e2) beat edited after signing", "REJECTED", actual, why)

print("\nAuthority state")
# The treasury issues the agent's AuthorityState. The agent carries it in its
# heartbeats (the heartbeat signs its digest); the validator trusts the
# treasury, verifies the state and records it in the voucher.
treasury = did_key_signer()
clock = Clock()
agent = did_key_signer()
validator = HeartbeatValidator(
    validator_did=validator_key.did,
    clock=clock,
    interval_seconds=60,
    max_missed_intervals=2,
    trusted_authorities=[treasury.did],
)
active = sign_authority_state(treasury, 5, subject_did=agent.did, valid_from=clock())
session = HeartbeatSession(subject_did=agent.did, signer=agent, authority_state=active)
_, _, accepted = beat_verdict(validator, session.build_request(now=clock()).to_dict())
voucher = sign_session_voucher(accepted.session_voucher, validator_key)
credential = agent.sign(
    action="transfer",
    target="vendor-1",
    resource="https://bank.example.com/transfers",
    valid_from=T0,
)


def sensitive(state, last_seen_epoch=None):
    # The verifier checks the state attached to the call itself; it never
    # takes an epoch from the voucher.
    facts = AuthorityFacts(
        state=state, trusted_authorities=[treasury.did], last_seen_epoch=last_seen_epoch
    )
    return check_call(credential, voucher, CONSEQUENCE_SENSITIVE, clock(), facts)


clock.advance(5)
v = sensitive(active)
report(
    "f1) transfer, voucher records epoch 5",
    "ALLOWED",
    "ALLOWED" if v.allowed else "DENIED",
    f"trust {trust_of(voucher, clock()):.4f}; {reason_of(v)}",
)
suspended = sign_authority_state(
    treasury, 6, status=STATUS_SUSPENDED, subject_did=agent.did, valid_from=clock()
)
ok, passport = verify_authority_state(
    suspended, trusted_authorities=[treasury.did], at_time=clock()
)
clock.advance(1)
v = sensitive(active, passport.authority_epoch if ok else None)
report(
    "f2) same transfer after epoch 6 (suspended)",
    "DENIED",
    "ALLOWED" if v.allowed else "DENIED",
    f"trust {trust_of(voucher, clock()):.4f} still passes; {reason_of(v)}",
)
rogue = did_key_signer()
forged = sign_authority_state(rogue, 99, subject_did=agent.did, valid_from=clock())
v = sensitive(forged)
report(
    "f3) a state from an authority nobody trusts",
    "DENIED",
    "ALLOWED" if v.allowed else "DENIED",
    reason_of(v),
)

passed = sum(results)
print(f"\n{passed}/{len(results)} cases matched the expected outcome")
sys.exit(0 if passed == len(results) else 1)
