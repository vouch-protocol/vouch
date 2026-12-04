"""A2A adapter: check the Vouch Credential on an Agent Card.

::

    decision = check_agent_card(guard, card)
    if not decision.allowed:
        ...  # refuse the peer: decision.reason

The card's ``vouchCredential`` must name the action ``operate``, the card's
``url`` as its target and ``a2a:agent-card`` as its resource, and carry the
digest of the whole card (``intent.cardDigest``), so a credential lifted onto
another card, or a card edited after signing, is refused. Unless its issuer is
listed in ``trust.issuers`` or ``trust.keys``, the issuer must be the
``did:web`` of the card url's host (or a did:web path on that host the url
sits under), so a self-made did:key card for someone else's url is refused.

A card is a published document many peers check, so it is not marked used
(``single_use=True`` changes that). Its lifetime cap is
``credential.maxPresentationLifetime``.

For today's open behaviour, use ``trust.allowAnyIssuer`` and the rule
``{"did": "*", "allow": [{"action": "operate", "target": "*", "resource": "a2a:agent-card"}]}``.
Signing stays on the sending side: ``vouch.integrations.a2a.sign_agent_card``.
"""

from __future__ import annotations

from typing import Any, Dict

from vouch.guard._cards import VOUCH_CARD_FIELD, _issuer_owns_url, card_digest

from vouch.guard._engine import (
    DETAIL_RESOURCE,
    REASON_MISMATCH,
    REASON_NO_CREDENTIAL,
    REASON_UNTRUSTED_ISSUER,
    Call,
    Decision,
    Guard,
)

__all__ = ["check_agent_card", "CARD_ACTION", "CARD_RESOURCE"]

CARD_ACTION = "operate"
CARD_RESOURCE = "a2a:agent-card"


def check_agent_card(guard: Guard, card: Dict[str, Any], *, single_use: bool = False) -> Decision:
    """Decide whether an Agent Card's credential is good for this card."""
    if not isinstance(guard, Guard):
        raise TypeError("check_agent_card takes a vouch.guard.Guard")
    if not isinstance(card, dict):
        return Decision(False, REASON_NO_CREDENTIAL, "credential must be a JSON object")
    target = card.get("url") or card.get("name") or "a2a:agent"
    call = Call(
        CARD_ACTION,
        CARD_RESOURCE,
        target=target if isinstance(target, str) else "a2a:agent",
        transport="a2a",
        consume=single_use,
        log_resource=CARD_RESOURCE,
    )
    decision = guard.check(card.get(VOUCH_CARD_FIELD), call)
    if not decision.allowed:
        return decision
    passport = decision.passport
    try:
        digest = card_digest(card)
    except (TypeError, ValueError):
        digest = None
    if digest is None or passport.intent.get("cardDigest") != digest:
        return Decision(
            False, REASON_MISMATCH, DETAIL_RESOURCE, passport=passport, issuer=decision.issuer
        )
    trust = guard.policy.trust
    if passport.iss not in trust.issuers and passport.iss not in trust.keys:
        if not _issuer_owns_url(passport.iss, card.get("url")):
            return Decision(False, REASON_UNTRUSTED_ISSUER, decision.issuer, issuer=decision.issuer)
    return decision
