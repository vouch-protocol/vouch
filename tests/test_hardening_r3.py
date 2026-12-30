"""Round-three refusals: a SPIFFE binding sent with a call does not stand in
for a post-quantum issuer, agent history never marks a proof set verified on
its Ed25519 proof alone, and the tool wrappers can sign with the post-quantum
proof set."""

from __future__ import annotations

import json

import pytest

import vouch
from vouch import Signer, generate_identity
from vouch.guard import Call, Guard
from vouch.replay import MemoryReplayStore


def _pq():
    k = generate_identity(post_quantum=True)
    return k, Signer.from_keypair(k)


def test_a_binding_of_a_post_quantum_issuer_counts_with_both_proofs_alone():
    from _guard_kit import TARGET, allow_all, policy

    from vouch.identity import spiffe as sp

    k, s = _pq()
    pin = {"ed25519": s.get_public_key_multikey(), "mldsa": s.public_key_mldsa_multikey()}
    pol = policy({"keys": {k.did: pin}}, [allow_all()], checks={"revocation": False})
    other = "spiffe://example.org/agent/evil"
    intent = {"action": "read", "target": TARGET, "resource": "r/1"}
    g = Guard(
        pol, replay_store=MemoryReplayStore(), spiffe=sp.SpiffeBindings([], accept_presented=True)
    )
    # The Ed25519 proof alone does not count, sent with the call or kept.
    presented = sp.issue_binding(s, other, post_quantum=False)
    d = g.check(
        json.dumps(s.sign_post_quantum(intent)),
        Call("read", "r/1", peer_spiffe_id=other, spiffe_binding=presented),
    )
    assert d.allowed is False
    mine = "spiffe://example.org/agent/a"
    for post_quantum, counts in ((False, False), (True, True)):
        g2 = Guard(
            pol,
            replay_store=MemoryReplayStore(),
            spiffe=sp.SpiffeBindings([sp.issue_binding(s, mine, post_quantum=post_quantum)]),
        )
        call = Call("read", "r/1", peer_spiffe_id=mine)
        assert g2.check(json.dumps(s.sign_post_quantum(intent)), call).allowed is counts
    # Both proofs, checked with the pinned ML-DSA key, count when sent too.
    both = sp.issue_binding(s, other, post_quantum=True)
    d = g.check(
        json.dumps(s.sign_post_quantum(intent)),
        Call("read", "r/1", peer_spiffe_id=other, spiffe_binding=both),
    )
    assert d.allowed is True


def test_a_presented_binding_does_not_count_when_the_policy_requires_a_post_quantum_suite(
    monkeypatch,
):
    from _guard_kit import TARGET, allow_all, policy

    from vouch.did import web as did_web
    from vouch.identity import spiffe as sp

    k = generate_identity("agent.example", post_quantum=True)
    s = Signer.from_keypair(k)
    document = {
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
        "id": k.did,
        "verificationMethod": [
            {
                "id": k.did + "#key-1",
                "type": "Multikey",
                "controller": k.did,
                "publicKeyMultibase": s.get_public_key_multikey(),
            },
            {
                "id": k.did + "#key-2",
                "type": "Multikey",
                "controller": k.did,
                "publicKeyMultibase": s.public_key_mldsa_multikey(),
            },
        ],
        "assertionMethod": [k.did + "#key-1", k.did + "#key-2"],
    }
    monkeypatch.setattr(
        did_web,
        "resolve_did_web_sync",
        lambda did, *a, **kw: did_web.DIDDocument.from_json(json.loads(json.dumps(document))),
    )
    # The issuer's post-quantum key is not pinned and requirePostQuantum is
    # off: requireSuites alone asks for the post-quantum proof.
    pol = policy(
        {"issuers": [k.did]},
        [allow_all()],
        checks={"revocation": False},
        credential={"requireSuites": ["eddsa-jcs-2022", "mldsa44-jcs-2024"]},
    )
    peer = "spiffe://example.org/agent/evil"
    g = Guard(
        pol,
        replay_store=MemoryReplayStore(),
        spiffe=sp.SpiffeBindings(
            [], accept_presented=True, key_resolver=lambda did: s.get_public_key_multikey()
        ),
    )
    intent = {"action": "read", "target": TARGET, "resource": "r/1"}
    d = g.check(
        json.dumps(s.sign_post_quantum(intent)),
        Call("read", "r/1", peer_spiffe_id=peer, spiffe_binding=sp.issue_binding(s, peer)),
    )
    assert (d.allowed, d.reason) == (False, "untrusted issuer")


def test_history_never_marks_a_proof_set_verified_on_its_ed25519_proof(tmp_path):
    from vouch.accountability.history import build_history

    k, s = _pq()
    other = generate_identity()
    grant = s.sign_post_quantum(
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


@pytest.mark.post_quantum_default
def test_a_wrapper_can_sign_with_the_post_quantum_proof_set():
    """A wrapper signs with both proofs by default, and with post_quantum=True.
    With post_quantum=False it signs Ed25519 alone, which a guard that pins
    the ML-DSA key refuses."""
    from _wrapper_beats import guard

    from vouch.guard import call_resource
    from vouch.integrations._toolsign import CallSigner

    k, s = _pq()
    pin = {"ed25519": s.get_public_key_multikey(), "mldsa": s.public_key_mldsa_multikey()}
    g = guard({"keys": {k.did: pin}}, "calendar")
    call = Call("read_day", call_resource({"user": "alice"}))
    classical = CallSigner("x", signer=s, target="calendar", post_quantum=False).sign(
        "read_day", {"user": "alice"}
    )
    assert isinstance(classical["proof"], dict)
    assert g.check(json.dumps(classical), call).allowed is False
    for options in ({}, {"post_quantum": True}):
        hybrid = CallSigner("x", signer=s, target="calendar", **options).sign(
            "read_day", {"user": "alice"}
        )
        assert isinstance(hybrid["proof"], list)
        assert g.check(json.dumps(hybrid), call).allowed is True


def test_sign_intent_takes_post_quantum():
    k, s = _pq()
    cred = vouch.sign_intent(
        "read", target="t", resource="r/1", signer=s, publish=False, post_quantum=True
    )
    assert isinstance(cred["proof"], list)
    assert isinstance(vouch.sign_intent("read", signer=s, publish=False)["proof"], dict)
