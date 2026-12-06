"""A2A adapter: check the Vouch Credential on an Agent Card.

::

    decision = check_agent_card(guard, card)
    if not decision.allowed:
        ...  # refuse the peer: decision.reason

The card's ``vouchCredential`` must name the action ``operate``, the card's
``url`` as its target (on an a2a-sdk 1.x card, which has no top-level url, the
url of its first ``supportedInterfaces`` entry) and ``a2a:agent-card`` as its
resource, and carry the
digest of the whole card (``intent.cardDigest``), so a credential lifted onto
another card, or a card edited after signing, is refused. The issuer must be
one of these:

- listed in ``trust.issuers``, ``trust.keys`` or ``trust.roots``;
- an agent whose credential carries a valid delegation chain from one of
  ``trust.roots``, when the policy accepts delegates (``trust.acceptDelegates``,
  on by default whenever roots are set), the same rule the guard applies to a
  call;
- the ``did:web`` of the card url's host (or a did:web path on that host the
  url sits under).

So a self-made did:key card for someone else's url is refused.

A card is a published document many peers check, so it is not marked used
(``single_use=True`` changes that). Its lifetime cap is
``credential.maxPresentationLifetime``.

For today's open behaviour, use ``trust.allowAnyIssuer`` and the rule
``{"did": "*", "allow": [{"action": "operate", "target": "*", "resource": "a2a:agent-card"}]}``.
Signing stays on the sending side: ``vouch.integrations.a2a.sign_agent_card``.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from vouch.guard._cards import (
    VOUCH_CARD_FIELD,
    _issuer_owns_url,
    card_digest,
    card_identity,
    card_url,
)

from vouch.guard._engine import (
    REASON_MISMATCH,
    REASON_NO_CREDENTIAL,
    REASON_UNTRUSTED_ISSUER,
    Call,
    Decision,
    Guard,
    _parse_credential,
)

__all__ = ["check_agent_card", "CARD_ACTION", "CARD_RESOURCE", "DETAIL_CARD_CHANGED"]

CARD_ACTION = "operate"
CARD_RESOURCE = "a2a:agent-card"

#: The refusal detail for a card whose content does not match its credential.
DETAIL_CARD_CHANGED = (
    "the card does not match its credential: it was changed after signing, or the "
    "credential was signed for another card"
)


def check_agent_card(guard: Guard, card: Dict[str, Any], *, single_use: bool = False) -> Decision:
    """Decide whether an Agent Card's credential is good for this card."""
    if not isinstance(guard, Guard):
        raise TypeError("check_agent_card takes a vouch.guard.Guard")
    if not isinstance(card, dict):
        return Decision(False, REASON_NO_CREDENTIAL, "credential must be a JSON object")
    call = Call(
        CARD_ACTION,
        CARD_RESOURCE,
        target=card_identity(card),
        transport="a2a",
        consume=False,
        log_resource=CARD_RESOURCE,
    )
    raw = card.get(VOUCH_CARD_FIELD)
    # The credential is checked without being used up: a card refused below
    # must leave it unused. It is marked used only after every check passed.
    decision = guard.check(raw, call)
    if not decision.allowed:
        return decision
    refusal = _card_refusal(guard, card, decision)
    if refusal is not None:
        return refusal
    if single_use:
        refusal = _mark_used(guard, raw, call, decision)
        if refusal is not None:
            return refusal
    return decision


def _mark_used(guard: Guard, raw: Any, call: Call, decision: Decision) -> Optional[Decision]:
    """Mark the accepted card credential used; a refusal when it was used
    before or the replay store cannot answer."""
    credential, problem = _parse_credential(raw, guard.policy.credential.max_bytes)
    if credential is None:
        refusal: Optional[Decision] = Decision(False, REASON_NO_CREDENTIAL, problem)
    else:
        refusal = guard._mark(credential, guard._now())
    if refusal is None:
        return None
    refusal = Decision(
        False,
        refusal.reason,
        refusal.detail,
        passport=decision.passport,
        issuer=decision.issuer,
        note=refusal.note,
    )
    guard._log(refusal, call)
    return refusal


def _card_refusal(guard: Guard, card: Dict[str, Any], decision: Decision) -> Optional[Decision]:
    """None when the verified credential is good for this card, else the
    refusal."""
    passport = decision.passport
    try:
        digest = card_digest(card)
    except (TypeError, ValueError):
        digest = None
    if digest is None or passport.intent.get("cardDigest") != digest:
        return Decision(
            False, REASON_MISMATCH, DETAIL_CARD_CHANGED, passport=passport, issuer=decision.issuer
        )
    trust = guard.policy.trust
    if (
        passport.iss in trust.issuers
        or passport.iss in trust.keys
        or passport.iss in trust.roots
        or _delegate_of_a_root(passport, trust)
        or _issuer_owns_url(passport.iss, card_url(card))
    ):
        return None
    return Decision(False, REASON_UNTRUSTED_ISSUER, decision.issuer, issuer=decision.issuer)


def _delegate_of_a_root(passport: Any, trust: Any) -> bool:
    """True when the policy accepts delegates and the credential, which the
    guard has verified, reached its issuer through a delegation chain whose
    first grant was issued by one of ``trust.roots``."""
    if not trust.delegates_accepted:
        return False
    chain = getattr(passport, "delegation_chain", None) or []
    if not chain:
        return False
    first = chain[0]
    root = first.get("issuer") if isinstance(first, dict) else getattr(first, "issuer", None)
    return isinstance(root, str) and root in trust.roots
