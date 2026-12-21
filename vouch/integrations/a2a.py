"""
Vouch Protocol A2A (Agent2Agent) Integration.

Bind an A2A Agent Card to a Vouch identity so two agents can establish trust
before they collaborate. The signed card carries a Vouch Credential
(eddsa-jcs-2022 Data Integrity proof) that proves which principal operates the
agent, optionally through a delegation chain to an accountable human or org.

A2A standardized how agents discover and talk to each other via Agent Cards.
It does not, on its own, prove who stands behind an agent. This module adds
that proof as an optional, additive field on the card. The receiving side
checks it with ``vouch.guard.a2a.check_agent_card``.
"""

from __future__ import annotations

import copy
from typing import Any, Dict, List, Optional, Tuple

from vouch import Signer
from vouch.signer import ParentCredential

from vouch.guard._cards import (  # noqa: F401  (one copy, shared with vouch.guard.a2a)
    VOUCH_CARD_FIELD,
    _issuer_owns_url,
    card_digest,
    card_identity,
    card_url,
)


def sign_agent_card(
    signer: Signer,
    card: Dict[str, Any],
    *,
    parent_credential: Optional[ParentCredential] = None,
    hybrid: bool = False,
    valid_seconds: Optional[int] = None,
) -> Dict[str, Any]:
    """Return a copy of an A2A Agent Card with a Vouch Credential attached.

    The credential binds to the card's ``url`` (the stable agent identity; on
    an a2a-sdk 1.x card, the url of its first ``supportedInterfaces`` entry), and
    when ``parent_credential`` is supplied, extends a delegation chain so the
    agent's authority traces back to an accountable principal.

    Args:
        signer: The operating agent or principal's Signer.
        card: An A2A Agent Card as a dict (name, url, version, capabilities, ...).
        parent_credential: Optional grant, or grant chain (a list of grants,
            root first), to sign under (delegation). Left out, it is signed
            under no grant: the one ``VOUCH_GRANT`` names is for tool calls.
        hybrid: Issue under the post-quantum hybrid profile when True.
        valid_seconds: Optional validity window override.

    Returns:
        A new card dict with a ``vouchCredential`` field. The input is not mutated.
    """
    url = _card_identity(card)
    intent = {
        "action": "operate",
        "target": url,
        "resource": "a2a:agent-card",
        # The whole card, as signed: any later change to it breaks the binding.
        "cardDigest": card_digest(card),
    }
    # An Agent signs with the signer it holds.
    signer = getattr(signer, "signer", signer)
    issue = signer.sign_hybrid if hybrid else signer.sign
    credential = issue(
        intent=intent,
        parent_credential=parent_credential,
        valid_seconds=valid_seconds,
    )
    signed = copy.deepcopy(card)
    signed[VOUCH_CARD_FIELD] = credential
    return signed


def _card_identity(card: Dict[str, Any]) -> str:
    """What a card's credential binds to: its url (a 1.x card's first
    ``supportedInterfaces`` url), else its name."""
    return card_identity(card)
