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
    CardAddress,
    _issuer_owns_url,
    card_addresses,
    card_digest,
    card_identity,
    card_url,
    foreign_address,
    is_https_address,
    unreadable_address,
)
from vouch.guard._engine import _cut


def sign_agent_card(
    signer: Signer,
    card: Dict[str, Any],
    *,
    parent_credential: Optional[ParentCredential] = None,
    hybrid: bool = False,
    valid_seconds: Optional[int] = None,
    post_quantum: Optional[bool] = None,
) -> Dict[str, Any]:
    """Return a copy of an A2A Agent Card with a Vouch Credential attached.

    The credential binds to the card's ``url`` (the stable agent identity; on
    an a2a-sdk 1.x card, the url of its first ``supportedInterfaces`` entry), and
    when ``parent_credential`` is supplied, extends a delegation chain so the
    agent's authority traces back to an accountable principal.

    Every address in the card where the agent is called (its ``url``, the url
    of each interface, and the addresses in members A2A does not define) must
    belong to the signer. So when the signer's ``did:web`` speaks for the
    ``url`` or for an interface, it must speak for all of them, and under a
    grant each address must be in the grant's ``target`` (which may list
    several) or the signer's own. A signer whose DID names none of the places
    to call, such as a ``did:key`` or your organisation's DID, signs the card
    as it is, and whoever receives it lists that DID in its policy.

    Args:
        signer: The operating agent or principal's Signer.
        card: An A2A Agent Card as a dict (name, url, version, capabilities, ...).
        parent_credential: Optional grant, or grant chain (a list of grants,
            root first), to sign under (delegation). Left out, it is signed
            under no grant: the one ``VOUCH_GRANT`` names is for tool calls.
        post_quantum: With True, sign with post-quantum signatures too
            (:meth:`Signer.sign_post_quantum`): the credential carries a
            proof set, Ed25519 with ML-DSA-44, and SLH-DSA too when the
            signer holds that key. With False or left out, it carries one
            signature (Ed25519). This is the name every Vouch Protocol SDK
            uses.
        hybrid: The earlier name of ``post_quantum``. It means the same and
            keeps working. Give one of the two.
        valid_seconds: Optional validity window override.

    Returns:
        A new card dict with a ``vouchCredential`` field. The input is not mutated.

    Raises:
        ValueError: an address in the card is not a plain https address, an
            interface's tenant is not one plain name, or an address does not
            belong to the signer. The message says which one, and what to do.
        TypeError: ``hybrid`` is true and ``post_quantum`` is given too.
    """
    from vouch._names import switch_of

    hybrid = switch_of("post_quantum", post_quantum, "hybrid", hybrid)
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
    _check_addresses(card, getattr(signer, "did", None), parent_credential)
    issue = signer.sign_hybrid if hybrid else signer.sign
    credential = issue(
        intent=intent,
        parent_credential=parent_credential,
        valid_seconds=valid_seconds,
    )
    signed = copy.deepcopy(card)
    signed[VOUCH_CARD_FIELD] = credential
    return signed


def _check_addresses(
    card: Dict[str, Any], signer: Any, parent_credential: Optional[ParentCredential]
) -> None:
    """Refuse to sign a card with an address that is not plain, or not the
    signer's.

    Raises:
        ValueError: it holds one. The message says which.
    """
    addresses = card_addresses(card)
    unreadable = unreadable_address(addresses)
    if unreadable is not None:
        raise ValueError(_not_readable(unreadable))
    called = next((a for a in addresses if a.called), None)
    if called is not None and card_url(card) is None:
        # Every receiver reads this address, and none takes it for the url
        # the credential is bound to.
        raise ValueError(
            f"{_which(called)}, but the card has no url where A2A puts it: 'url', or the "
            "'url' of the first entry of 'supportedInterfaces'. Spell that member as A2A does"
        )
    if parent_credential is None:
        # A signer whose DID names none of the places to call signs the card
        # as it is: whoever receives it lists that DID.
        if not any(_issuer_owns_url(signer, a.value) for a in addresses if a.called):
            return
        foreign = foreign_address(addresses, signer)
        if foreign is None:
            return
        way_out = "or sign with a DID that receivers list, such as your organisation's"
        if is_https_address(foreign.value):
            raise ValueError(
                f"{_which(foreign)}, which does not belong to {signer}. Every address in a card "
                f"must belong to the agent that signs it. Take that address out, {way_out}"
            )
        raise ValueError(
            f"{_which(foreign)}, which is not a plain https address, so it cannot be shown to "
            f"belong to {signer}. Write it as a plain https address, take it out, {way_out}"
        )
    given = (
        parent_credential if isinstance(parent_credential, (list, tuple)) else (parent_credential,)
    )
    grants = [_intent_of(grant) for grant in given]
    if not grants or not all(isinstance(intent, dict) for intent in grants):
        return  # not a grant: the signer says so
    foreign = foreign_address(addresses, signer, grants)
    if foreign is not None:
        raise ValueError(
            f"{_which(foreign)}, which is outside the grant. Ask for a grant whose target lists "
            "every address in the card"
        )


def _not_readable(found: CardAddress) -> str:
    """Why the card cannot be signed with what callers read at ``found``."""
    if found.kind == "list":
        return (
            f"the card cannot be signed: its {_place(found)} is {_kind_of(found.value)}. It must "
            "be a list of interfaces, each with a url"
        )
    if found.kind == "tenant":
        return (
            f"{_which(found)}. Write the tenant as one plain name, with no slash, backslash, "
            "'%', ';', ':', '@', '?', '#' or blank in it"
        )
    return (
        f"{_which(found)}. Write each address as a plain https address, such as "
        "https://agents.example.com/a2a (http only for localhost)"
    )


def _which(address: CardAddress) -> str:
    return f"the card cannot be signed: its {_place(address)} is {_cut(ascii(address.value), 200)}"


def _place(address: CardAddress) -> str:
    """Where the address stands, on one line of visible ASCII."""
    return _cut(ascii(address.place)[1:-1], 100)


def _kind_of(value: Any) -> str:
    if isinstance(value, dict):
        return "an object"
    if isinstance(value, str):
        return "text"
    if isinstance(value, bool):
        return "true or false"
    return "a number" if isinstance(value, (int, float)) else "not a list"


def _intent_of(grant: Any) -> Any:
    subject = grant.get("credentialSubject") if isinstance(grant, dict) else None
    return subject.get("intent") if isinstance(subject, dict) else None


def _card_identity(card: Dict[str, Any]) -> str:
    """What a card's credential binds to: its url (a 1.x card's first
    ``supportedInterfaces`` url), else its name."""
    return card_identity(card)
