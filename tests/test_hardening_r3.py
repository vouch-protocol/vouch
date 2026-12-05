"""Round-three refusals: a SPIFFE binding sent with a call does not stand in
for a post-quantum issuer, agent history never marks a proof set verified on
its Ed25519 proof alone, and the tool wrappers can sign with the post-quantum
proof set."""

from __future__ import annotations

import json

import vouch
from vouch import Signer, generate_identity
from vouch.guard import Call, Guard
from vouch.replay import MemoryNonceTracker


def _pq():
    k = generate_identity(post_quantum=True)
    return k, Signer.from_keypair(k)


def test_a_presented_binding_does_not_count_for_a_post_quantum_issuer():
    from _guard_kit import TARGET, allow_all, policy

    from vouch.identity import spiffe as sp

    k, s = _pq()
    pin = {"ed25519": s.get_public_key_multikey(), "mldsa44": s.public_key_mldsa44_multikey()}
    pol = policy({"keys": {k.did: pin}}, [allow_all()], checks={"revocation": False})
    other = "spiffe://example.org/agent/evil"
    intent = {"action": "read", "target": TARGET, "resource": "r/1"}
    g = Guard(
        pol, replay_store=MemoryNonceTracker(), spiffe=sp.SpiffeBindings([], accept_presented=True)
    )
    presented = sp.issue_binding(s, other)
    d = g.check(
        json.dumps(s.sign_hybrid(intent)),
        Call("read", "r/1", peer_spiffe_id=other, spiffe_binding=presented),
    )
    assert d.allowed is False
    # A configured binding still counts.
    mine = "spiffe://example.org/agent/a"
    g2 = Guard(
        pol,
        replay_store=MemoryNonceTracker(),
        spiffe=sp.SpiffeBindings([sp.issue_binding(s, mine)]),
    )
    assert g2.check(
        json.dumps(s.sign_hybrid(intent)), Call("read", "r/1", peer_spiffe_id=mine)
    ).allowed


def test_history_never_marks_a_proof_set_verified_on_its_ed25519_proof(tmp_path):
    from vouch.accountability.history import build_history

    k, s = _pq()
    other = generate_identity()
    grant = s.sign_hybrid(
        {"action": "read", "target": "t", "resource": "r/1", "delegatee": other.did},
        valid_seconds=3600,
    )
    bad = json.loads(json.dumps(grant))
    for p in bad["proof"]:
        if p["cryptosuite"] != "eddsa-jcs-2022":
            p["proofValue"] = p["proofValue"][:-8] + "AAAAAAAA"
    stripped = json.loads(json.dumps(grant))
    stripped["proof"] = [p for p in stripped["proof"] if p["cryptosuite"] == "eddsa-jcs-2022"]
    seen = {}
    for name, doc in (("good", grant), ("badpq", bad), ("stripped", stripped)):
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps(doc))
        seen[name] = [(r.status, r.reason) for r in build_history(k.did, grants=[str(path)])]
    for name in ("good", "badpq"):
        assert all(status != "verified" for status, _ in seen[name]), seen[name]
    assert seen["good"] == [("unverifiable", "post_quantum_proof_not_checked")]
    assert any(reason == "proof_malformed" for _, reason in seen["stripped"]), seen["stripped"]


def test_a_wrapper_can_sign_with_the_post_quantum_proof_set():
    from _wrapper_beats import guard

    from vouch.guard import call_resource
    from vouch.integrations._toolsign import CallSigner

    k, s = _pq()
    pin = {"ed25519": s.get_public_key_multikey(), "mldsa44": s.public_key_mldsa44_multikey()}
    g = guard({"keys": {k.did: pin}}, "calendar")
    classical = CallSigner("x", signer=s, target="calendar").sign("read_day", {"user": "alice"})
    assert (
        g.check(json.dumps(classical), Call("read_day", call_resource({"user": "alice"}))).allowed
        is False
    )
    hybrid = CallSigner("x", signer=s, target="calendar", post_quantum=True).sign(
        "read_day", {"user": "alice"}
    )
    assert isinstance(hybrid["proof"], list)
    assert (
        g.check(json.dumps(hybrid), Call("read_day", call_resource({"user": "alice"}))).allowed
        is True
    )


def test_sign_intent_takes_post_quantum():
    k, s = _pq()
    cred = vouch.sign_intent(
        "read", target="t", resource="r/1", signer=s, publish=False, post_quantum=True
    )
    assert isinstance(cred["proof"], list)
    assert isinstance(vouch.sign_intent("read", signer=s, publish=False)["proof"], dict)
