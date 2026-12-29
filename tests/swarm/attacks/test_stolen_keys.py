"""Attack: a stolen key.

A thief has copied an agent's DID key (the lead's or a helper's), or a key
that is not the owner's but tries to act as one. Each test signs with the
stolen key exactly as the thief would and shows the real check refusing.
"""

from __future__ import annotations

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")

from _attack_world import (  # noqa: E402
    BODY,
    TARGET,
    Session,
    VitalsCardWorld,
    World,
    check,
    identity,
    resign,
    sign_call,
)


def test_the_lead_with_its_own_session_runs_a_call_under_a_vitals_card():
    """The control: the real lead, with its job pass and its session proof."""
    w = VitalsCardWorld()
    decision = w.call(w.lead, [w.card], "run_tests", {})
    assert decision.allowed, decision


def test_a_stolen_agent_key_with_no_session_key_is_refused():
    w = VitalsCardWorld()
    # The thief signs a perfectly good call with the stolen lead key, and
    # even shows the lead's job pass, read off the wire. It has no session
    # key, so it can make no session proof.
    decision = w.call(w.lead, [w.card], "run_tests", {}, proof_by=None)
    assert decision.code == "job_session_proof_missing", decision


def test_a_stolen_agent_key_with_a_session_key_of_its_own_is_refused():
    w = VitalsCardWorld()
    thief_session = Session()
    # The lead's pass names the lead's session key; the thief proves with
    # its own.
    decision = w.call(w.lead, [w.card], "run_tests", {}, proof_by=thief_session)
    assert decision.code == "job_session_proof_invalid", decision


def test_a_stolen_agent_key_with_no_pass_at_all_is_refused():
    w = VitalsCardWorld()
    decision = w.call(w.lead, [w.card], "run_tests", {}, live_pass=None)
    assert decision.code == "job_pass_missing", decision


def test_a_thief_cannot_mint_its_own_pass_for_the_stolen_key():
    """The thief signs a job pass itself, naming its own session key: only
    the card's vitals service issues job passes."""
    w = VitalsCardWorld()
    thief = identity()
    thief_session = Session()
    forged = w.pass_for(w.lead, thief_session, vitals=thief)
    decision = w.call(w.lead, [w.card], "run_tests", {}, live_pass=forged, proof_by=thief_session)
    assert decision.code == "job_pass_wrong_vitals", decision


def test_a_forged_pass_that_names_the_cards_vitals_but_is_signed_by_another_key():
    w = VitalsCardWorld()
    thief = identity()
    thief_session = Session()
    forged = w.pass_for(w.lead, thief_session, vitals=thief, issuer_did=w.vitals.did)
    decision = w.call(w.lead, [w.card], "run_tests", {}, live_pass=forged, proof_by=thief_session)
    assert decision.code == "job_pass_wrong_vitals", decision
    assert decision.note == "live_pass_signature_invalid", decision


def test_a_stolen_lead_key_cannot_sign_a_card_a_guard_trusts():
    """The lead's key signs a card of its own with wider lines: neither the
    guard nor the counter trusts it, because the lead is not a root."""
    from vouch.job._rules import issue_card

    with World() as w:
        guard = w.guard()
        wide = dict(BODY, lines=[{"action": "crm_lookup"}, {"action": "deploy"}])
        thief = identity()
        own_card = issue_card(w.lead, thief.did, wide, store_id=w.store.store_id, target=TARGET)
        credential = sign_call(thief, [own_card], own_card, "deploy", {"env": "prod"})
        decision = check(guard, credential, "deploy", {"env": "prod"})
        assert not decision.allowed, decision
        status, reply = w.post(
            "/count", {"credential": credential, "arguments": {"env": "prod"}, "nonce": "n" * 22}
        )
        assert status in (400, 422) and reply.get("ok") is False, reply
        assert w.counts() == 0


def test_a_call_written_by_hand_inside_the_grant_is_taken():
    """The control for the test below: the hand-signed call, unchanged."""
    with World() as w:
        helper, chain = w.helper(actions=("read_file", "crm_lookup"))
        arguments = {"customer_id": "C1"}
        honest = sign_call(helper, chain, w.card, "crm_lookup", arguments)
        again = resign(honest, helper, card=w.card)
        assert check(w.guard(), again, "crm_lookup", arguments).allowed


def test_a_stolen_helper_key_cannot_go_past_its_grant():
    """The helper may read and look up. The thief, holding its key, writes a
    send_email call by hand (the SDK would refuse to sign it) and signs it
    with the stolen key: the grant chain still says no."""
    with World() as w:
        guard = w.guard()
        helper, chain = w.helper(actions=("read_file", "crm_lookup"))
        email = {"to": "asha@acme.com"}
        honest = sign_call(helper, chain, w.card, "crm_lookup", {"customer_id": "C1"})
        credential = resign(honest, helper, action="send_email", arguments=email, card=w.card)
        decision = check(guard, credential, "send_email", email)
        assert not decision.allowed, decision
        assert w.counts() == 0


def test_a_revoked_agent_is_refused_at_the_counter():
    """The owner revokes the lead's DID after the key was stolen: the counter
    refuses its calls, whatever guard they come through."""
    import asyncio

    from vouch.status.registry import RevocationRegistry

    registry = RevocationRegistry()
    with World(revocation=registry) as w:
        guard = w.guard()
        before = check(
            guard,
            sign_call(w.lead, [w.card], w.card, "crm_lookup", {"customer_id": "C1"}),
            "crm_lookup",
            {"customer_id": "C1"},
        )
        assert before.allowed, before
        asyncio.run(registry.revoke(w.lead.did, reason="key stolen"))
        after = check(
            guard,
            sign_call(w.lead, [w.card], w.card, "crm_lookup", {"customer_id": "C2"}),
            "crm_lookup",
            {"customer_id": "C2"},
        )
        assert not after.allowed, after
        assert w.counts() == 1
