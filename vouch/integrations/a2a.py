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

from typing import Any, Callable, Dict, Optional, Tuple

from vouch import Signer
from vouch.crypto import jcs
from vouch.signer import ParentCredential

from vouch.guard._cards import A2A_EXTENSION_URI, VOUCH_CARD_FIELD, ask

__all__ = ["A2A_EXTENSION_URI", "VOUCH_CARD_FIELD", "sign_agent_card"]


def sign_agent_card(
    signer: Signer,
    card: Any,
    *,
    parent_credential: Optional[ParentCredential] = None,
    post_quantum: bool = True,
    valid_seconds: Optional[int] = None,
) -> Dict[str, Any]:
    """Return a copy of an A2A Agent Card with a Vouch Credential attached.

    Give it the ``AgentCard`` of A2A's own Python library (``a2a-sdk``), and it
    returns the JSON to serve. It signs the card just as that library serves
    it. Or give the card as a dict, or as its JSON text.

    The credential binds to the card's ``url`` (the stable agent identity; on
    an a2a-sdk 1.x card, the url of its first ``supportedInterfaces`` entry), and
    when ``parent_credential`` is supplied, extends a delegation chain so the
    agent's authority traces back to an accountable principal.

    When the card declares the A2A extension ``A2A_EXTENSION_URI`` in
    ``capabilities.extensions``, the credential goes in the ``params`` of that
    declaration. An ``AgentCard`` has to declare it, because it has no other
    place for the credential. Sign a dict as it will be served. A2A's own
    ``signatures`` are made over the credential, so add them after this. Any
    that the card has are left out, because they no longer fit.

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
        card: An A2A Agent Card: an ``AgentCard`` of ``a2a-sdk``, a dict (name,
            url, version, capabilities, ...), or its JSON text.
        parent_credential: Optional grant, or grant chain (a list of grants,
            root first), to sign under (delegation). Left out, it is signed
            under no grant: the one ``VOUCH_GRANT`` names is for tool calls.
        post_quantum: Left out, or True, the credential carries two
            signatures, Ed25519 and ML-DSA, and one with SLH-DSA too when the
            signer holds that key. With False it carries Ed25519 alone.
        valid_seconds: How long the credential lasts. Left out, 30 days for a
            card that declares the extension (the most a guard takes by
            default), and the signer's own default for any other card. A
            card that you replace still passes until its credential ends, so
            choose a shorter time when your addresses change often.

    Returns:
        A new card dict with the credential on it, as ``vouchCredential``. The
        input is not mutated.

    Raises:
        ValueError: an address in the card is not a plain https address, an
            interface's tenant is not one plain name, or an address does not
            belong to the signer. Or the card declares the extension twice.
            Or the library of an ``AgentCard`` would serve another card than the
            one that was signed.
            The message says which one, and what to do.
    """
    # An AgentIdentity signs with the signer it holds.
    signer = getattr(signer, "signer", signer)
    card_type = type(card)
    card, again = _as_served(card)
    # The core says what the credential of this card is about, or why the card
    # cannot be signed.
    asked = ask("signCard", card, issuer=signer.did, parentCredential=parent_credential)
    credential = signer.sign(
        intent=asked["intent"],
        parent_credential=parent_credential,
        valid_seconds=asked["validSeconds"] if valid_seconds is None else valid_seconds,
        post_quantum=post_quantum,
    )
    signed = ask("signedCard", card, credential=credential)["card"]
    if again is not None:
        if VOUCH_CARD_FIELD in signed:
            entry = "AgentExtension(uri=A2A_EXTENSION_URI)"
            how = f".append({entry})" if hasattr(card_type, "DESCRIPTOR") else f" = [{entry}]"
            raise ValueError(
                "the card cannot be signed: an a2a-sdk AgentCard holds the credential only in "
                "the Vouch Protocol extension. List it on the card first: "
                f"card.capabilities.extensions{how}"
            )
        if jcs.canonicalize(again(signed)) != jcs.canonicalize(signed):
            raise ValueError(
                "the card cannot be signed: a2a-sdk would not serve it as it was signed. Sign "
                "the JSON that your server sends, and serve what you get back: "
                "sign_agent_card(agent, json.loads(text))"
            )
    return signed


def _as_served(card: Any) -> Tuple[Any, Optional[Callable[[Dict[str, Any]], Dict[str, Any]]]]:
    """The JSON that ``a2a-sdk`` serves for its own ``AgentCard``, and what it
    serves once it has read a card from JSON. Any other card is given back as it
    is, with None."""
    kind = type(card)
    message = getattr(getattr(kind, "DESCRIPTOR", None), "full_name", None)
    if message == "lf.a2a.v1.AgentCard":  # a2a-sdk 1.x
        try:
            from a2a.server.request_handlers.response_helpers import agent_card_to_dict
            from google.protobuf.json_format import ParseDict
        except ImportError as exc:
            raise ValueError(
                "the card cannot be signed: this a2a-sdk does not say how it serves a card. Sign "
                "the JSON that your server sends, and serve what you get back: "
                "sign_agent_card(agent, json.loads(text))"
            ) from exc
        return agent_card_to_dict(card), lambda signed: agent_card_to_dict(
            ParseDict(signed, kind(), ignore_unknown_fields=True)
        )
    if any(k.__name__ == "AgentCard" and k.__module__.startswith("a2a.") for k in kind.__mro__):
        # a2a-sdk 0.3, whose cards are pydantic models.
        def write(model: Any) -> Dict[str, Any]:
            return model.model_dump(mode="json", exclude_none=True, by_alias=True)

        return write(card), lambda signed: write(kind.model_validate(signed))
    return card, None
