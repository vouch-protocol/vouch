"""
Vouch Protocol A2A (Agent2Agent) Integration.

Bind an A2A Agent Card to a Vouch identity so two agents can establish trust
before they collaborate. The signed card carries a Vouch Credential
(eddsa-jcs-2022 Data Integrity proof) that proves which principal operates the
agent, optionally through a delegation chain to an accountable human or org.

A2A standardized how agents discover and talk to each other via Agent Cards.
It does not, on its own, prove who stands behind an agent. This module adds
that proof to the card. The receiving side checks it with
``vouch.guard.a2a.check_agent_card``.

A card that declares the A2A extension ``A2A_EXTENSION_URI`` carries the
credential in the ``params`` of that declaration, as A2A asks of an extension
(docs/interop/a2a-extension-v1.md). Any other card carries it as a member of
its own, ``vouchCredential``.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from vouch import Signer
from vouch.signer import ParentCredential

from vouch.guard._cards import A2A_EXTENSION_URI, VOUCH_CARD_FIELD, ask

__all__ = ["A2A_EXTENSION_URI", "VOUCH_CARD_FIELD", "sign_agent_card"]


def sign_agent_card(
    signer: Signer,
    card: Dict[str, Any],
    *,
    parent_credential: Optional[ParentCredential] = None,
    post_quantum: bool = True,
    valid_seconds: Optional[int] = None,
) -> Dict[str, Any]:
    """Return a copy of an A2A Agent Card with a Vouch Credential attached.

    The credential binds to the card's ``url`` (the stable agent identity; on
    an a2a-sdk 1.x card, the url of its first ``supportedInterfaces`` entry), and
    when ``parent_credential`` is supplied, extends a delegation chain so the
    agent's authority traces back to an accountable principal.

    When the card declares the A2A extension ``A2A_EXTENSION_URI`` in
    ``capabilities.extensions``, the credential goes in the ``params`` of that
    declaration. Sign the card as it will be served: many A2A libraries leave
    out members that hold a default value, such as ``"required": false``, and
    that changes the card. A2A's own ``signatures`` are made over the
    credential, so add them after this. Any that the card has are left out,
    because they no longer fit.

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
            signature (Ed25519).
        valid_seconds: How long the credential lasts. Left out, 30 days for a
            card that declares the extension (the most a guard takes by default), and the
            signer's own default for any other card. A card that you replace
            still passes until its credential ends, so choose a shorter time
            when your addresses change often.

    Returns:
        A new card dict with the credential on it, as ``vouchCredential``. The
        input is not mutated.

    Raises:
        ValueError: an address in the card is not a plain https address, an
            interface's tenant is not one plain name, or an address does not
            belong to the signer. Or the card declares the extension twice.
            The message says which one, and what to do.
    """
    # An AgentIdentity signs with the signer it holds.
    signer = getattr(signer, "signer", signer)
    # The core says what the credential of this card is about, or why the card
    # cannot be signed.
    asked = ask("signCard", card, issuer=signer.did, parentCredential=parent_credential)
    credential = signer.sign(
        intent=asked["intent"],
        parent_credential=parent_credential,
        valid_seconds=asked["validSeconds"] if valid_seconds is None else valid_seconds,
        post_quantum=post_quantum,
    )
    return ask("signedCard", card, credential=credential)["card"]
