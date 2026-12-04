"""Smoke tests for vouch.integrations.a2a (pip install "vouch-protocol[a2a]")."""

from vouch import Signer, generate_identity
from vouch.guard import Guard
from vouch.policy import Policy
from vouch.replay import MemoryNonceTracker

CARD_RULE = {
    "did": "*",
    "allow": [{"action": "operate", "target": "*", "resource": "a2a:agent-card"}],
}


def _guard(trust):
    return Guard(
        Policy.from_dict({"version": 1, "trust": trust, "rules": [CARD_RULE]}, env={}),
        replay_store=MemoryNonceTracker(),
    )


def test_package_exports():
    from vouch.integrations import a2a as vouch_a2a

    assert vouch_a2a.sign_agent_card is not None
    from vouch.guard import a2a as guard_a2a

    assert guard_a2a.check_agent_card is not None


def test_sign_and_check_card():
    from vouch.integrations.a2a import VOUCH_CARD_FIELD, sign_agent_card
    from vouch.guard.a2a import check_agent_card

    kp = generate_identity()
    signer = Signer(private_key=kp.private_key_jwk, did="did:web:agents.acme.com")

    card = {"name": "BillingAgent", "url": "https://agents.acme.com/billing", "version": "1.0.0"}
    signed = sign_agent_card(signer, card)

    # input not mutated, credential added on the copy
    assert VOUCH_CARD_FIELD not in card
    assert VOUCH_CARD_FIELD in signed
    assert signed[VOUCH_CARD_FIELD]["proof"]["cryptosuite"] == "eddsa-jcs-2022"

    guard = _guard({"keys": {signer.did: signer.get_public_key_multikey()}})
    assert check_agent_card(guard, signed).allowed is True
    # A card is a published document: checking it again still passes.
    assert check_agent_card(guard, signed).allowed is True


def test_unsigned_card_fails_closed():
    from vouch.guard.a2a import check_agent_card

    kp = generate_identity()
    decision = check_agent_card(_guard({"issuers": [kp.did]}), {"name": "NoCred"})
    assert decision.allowed is False
    assert decision.reason == "no credential"
    assert decision.passport is None


def test_delegation_chain_on_card():
    from vouch.guard.a2a import check_agent_card
    from vouch.integrations.a2a import sign_agent_card

    org_kp = generate_identity()
    agent_kp = generate_identity()
    org = Signer(private_key=org_kp.private_key_jwk, did="did:web:acme.com")
    agent = Signer(private_key=agent_kp.private_key_jwk, did="did:web:agents.acme.com")

    # org issues a broad operate authority; agent narrows it onto its own card
    parent = org.sign(
        intent={
            "action": "operate",
            "target": "https://agents.acme.com/billing",
            "resource": "a2a:agent-card",
            "delegatee": agent.did,
        }
    )
    card = {"name": "BillingAgent", "url": "https://agents.acme.com/billing"}
    signed = sign_agent_card(agent, card, parent_credential=parent)

    guard = _guard(
        {
            "roots": [org.did],
            "keys": {
                org.did: org.get_public_key_multikey(),
                agent.did: agent.get_public_key_multikey(),
            },
        }
    )
    assert check_agent_card(guard, signed).allowed is True
