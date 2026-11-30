"""
Vouch Protocol A2A (Agent2Agent) Integration.

Bind an A2A Agent Card to a Vouch identity so two agents can establish trust
before they collaborate. The signed card carries a Vouch Credential
(eddsa-jcs-2022 Data Integrity proof) that proves which principal operates the
agent, optionally through a delegation chain to an accountable human or org.

A2A standardized how agents discover and talk to each other via Agent Cards.
It does not, on its own, prove who stands behind an agent. This module adds
that proof as an optional, additive field on the card, so a verifier can refuse
an unsigned or impostor peer.
"""

from __future__ import annotations

import copy
from typing import Any, Dict, Optional, Tuple

from vouch import Signer, Verifier
from vouch.signer import ParentCredential
from vouch.verifier import MissingMLDSA44KeyError

# The additive field carrying the Vouch Credential on an Agent Card.
VOUCH_CARD_FIELD = "vouchCredential"


def sign_agent_card(
    signer: Signer,
    card: Dict[str, Any],
    *,
    parent_credential: Optional[ParentCredential] = None,
    hybrid: bool = False,
    valid_seconds: Optional[int] = None,
) -> Dict[str, Any]:
    """Return a copy of an A2A Agent Card with a Vouch Credential attached.

    The credential binds to the card's ``url`` (the stable agent identity), and
    when ``parent_credential`` is supplied, extends a delegation chain so the
    agent's authority traces back to an accountable principal.

    Args:
        signer: The operating agent or principal's Signer.
        card: An A2A Agent Card as a dict (name, url, version, capabilities, ...).
        parent_credential: Optional grant, or grant chain (a list of grants,
            root first), to sign under (delegation).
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
    """What a card's credential binds to: its url, else its name."""
    return card.get("url") or card.get("name") or "a2a:agent"


def card_digest(card: Dict[str, Any]) -> str:
    """``sha256:<hex>`` of the card's JCS form, without its vouchCredential.

    Raises:
      ValueError / TypeError: the card is not plain JSON.
    """
    import hashlib

    from vouch import jcs

    body = {k: v for k, v in card.items() if k != VOUCH_CARD_FIELD}
    return "sha256:" + hashlib.sha256(jcs.canonicalize(body)).hexdigest()


def verify_agent_card(
    card: Dict[str, Any],
    public_key: Optional[Any] = None,
    *,
    trusted_roots: Optional[Any] = None,
    allow_did_resolution: bool = True,
    check_status: bool = True,
    replay_store: Optional[Any] = False,
) -> Tuple[bool, Optional[Any]]:
    """Verify the Vouch Credential embedded in an A2A Agent Card.

    The signature is always checked, and the credential must be bound to this
    card: its ``operate`` intent targets the card's url and carries the digest
    of the whole card (``cardDigest``), so a credential lifted onto another
    card, or a card edited after signing, does not verify. A card is a
    published document that many peers check, so it is not remembered as a
    one-time presentation unless you pass a ``replay_store``.

    Args:
        card: An Agent Card that may carry a ``vouchCredential`` field.
        public_key: The operating agent's public key (Ed25519PublicKey or
            Multikey string). If None, the key is found from the issuer's DID
            (did:key offline, did:web through its DID document); when it
            cannot be found, the card does not verify.
        trusted_roots: The trusted starting points when the credential
            extends a delegation chain (else ``VOUCH_TRUSTED_ROOTS`` or the
            list saved with ``vouch trust``).
        allow_did_resolution: Fetch did:web documents for the key.

    Returns:
        An ``(is_valid, passport)`` tuple. Returns ``(False, None)`` when no
        credential is present.
    """
    if not isinstance(card, dict):
        return False, None
    credential = card.get(VOUCH_CARD_FIELD)
    if not credential:
        return False, None
    try:
        ok, passport = Verifier.verify(
            credential,
            public_key=public_key,
            trusted_roots=trusted_roots,
            allow_did_resolution=allow_did_resolution,
            check_status=check_status,
            replay_store=replay_store,
        )
        if not ok:
            return False, None
        intent = passport.intent
        digest = card_digest(card)
    except (MissingMLDSA44KeyError, ValueError, TypeError, RecursionError):
        return False, None
    if (
        intent.get("action") != "operate"
        or intent.get("target") != _card_identity(card)
        or intent.get("resource") != "a2a:agent-card"
        or intent.get("cardDigest") != digest
    ):
        return False, None
    return True, passport
