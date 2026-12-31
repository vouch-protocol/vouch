"""A2A adapter: check the Vouch Credential on an Agent Card.

::

    decision = check_agent_card(guard, card)
    if not decision.allowed:
        ...  # refuse the peer: decision.reason

The credential is the card's own ``vouchCredential``. When the card declares
the A2A extension ``A2A_EXTENSION_URI`` in ``capabilities.extensions``, it is
the ``vouchCredential`` in the ``params`` of that declaration, and nowhere else:
a card that declares the extension twice, or has a credential in the old place
too, is refused.

The credential must name the action ``operate``, the card's
``url`` as its target (on an a2a-sdk 1.x card, which has no top-level url, the
url of its first ``supportedInterfaces`` entry) and ``a2a:agent-card`` as its
resource, and carry the
digest of the whole card (``intent.cardDigest``), so a credential lifted onto
another card, or a card edited after signing, is refused.

On a card that declares the extension, the digest leaves out A2A's own
``signatures`` too. They are made over the credential, so they are added after
it. This check does not verify them, and nothing in them counts here. They must
be a list of A2A signatures, and nothing else.

Every address in the card must belong to the agent that signed it: its
``url``, the url of each entry of ``supportedInterfaces`` and
``additionalInterfaces``, and the addresses in members A2A does not define.
There, an address is text that starts as one does (a scheme such as
``https://`` or ``wss://``, or ``//``), a host and a port such as
``agents.acme.com:443``, and any text in a member whose name ends in url, uri
or endpoint. An issuer listed in ``trust.issuers``, ``trust.keys`` or
``trust.roots`` speaks for all of them. For any other issuer, each address is
one of these:

- an address on the host the issuer's ``did:web`` names (or under its path on
  that host);
- an address in the ``target`` of every grant the credential is signed under,
  when it carries a valid delegation chain from one of ``trust.roots`` and the
  policy accepts delegates (``trust.acceptDelegates``, on by default whenever
  roots are set), the same rule the guard applies to a call. A grant's
  ``target`` may list several addresses.

So a self-made did:key card for someone else's url is refused. The addresses of
others may stand in a card as they are: the provider's website, the documents,
the icon, the login service and the extensions.

The ``url`` and the interfaces must also be plain https addresses, whoever
signed the card: no user name, space or backslash, and a host written in ASCII.
A card for this computer may use ``http://localhost:4000`` (or ``127.0.0.1`` or
``[::1]``), and ``localhost:4001`` for gRPC. An interface's ``tenant`` is one
plain name, because a client writes it into the path it calls.

A card is a published document many peers check, so it is not marked used
and its lifetime cap is ``credential.maxPresentationLifetime``.
``single_use=True`` marks it used once every check passed, and holds it to
``credential.maxLifetime`` like any credential spent on use.

For today's open behaviour, use ``trust.allowAnyIssuer`` and the rule
``{"did": "*", "allow": [{"action": "operate", "target": "*", "resource": "a2a:agent-card"}]}``.
Signing stays on the sending side: ``vouch.integrations.a2a.sign_agent_card``.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from vouch.guard._cards import A2A_EXTENSION_URI, Card, ask

from vouch.guard._engine import (
    DETAIL_NOT_JSON,
    DETAIL_NOT_OBJECT,
    REASON_MISMATCH,
    REASON_NOT_READABLE,
    Call,
    Decision,
    Guard,
    add_fixed_words,
)

__all__ = [
    "A2A_EXTENSION_URI",
    "check_agent_card",
    "CARD_ACTION",
    "CARD_RESOURCE",
    "DETAIL_CARD_ADDRESS",
    "DETAIL_CARD_CHANGED",
    "DETAIL_CARD_FOREIGN",
    "DETAIL_CARD_PLACE",
    "DETAIL_CARD_SIGNATURES",
]

CARD_ACTION = "operate"
CARD_RESOURCE = "a2a:agent-card"

#: The refusal detail for a card whose content does not match its credential.
DETAIL_CARD_CHANGED = (
    "the card does not match its credential: it was changed after signing, or the "
    "credential was signed for another card"
)
#: The refusal details for the addresses in a card. The log says which one.
#: The first is for an address callers read (whoever signed the card), and for
#: any other address that is not https when the policy does not list the signer
#: and no grant covers the card.
DETAIL_CARD_ADDRESS = "an address in the card is not a plain https address"
DETAIL_CARD_FOREIGN = "an address in the card does not belong to the agent that signed it"
#: The refusal details for a card that declares the extension.
DETAIL_CARD_PLACE = (
    "the card must list the Vouch Protocol extension once, with its one credential in that "
    "entry's params.vouchCredential and none at the top"
)
DETAIL_CARD_SIGNATURES = "the card's signatures are not written the way A2A writes them"
add_fixed_words(
    DETAIL_CARD_CHANGED,
    DETAIL_CARD_ADDRESS,
    DETAIL_CARD_FOREIGN,
    DETAIL_CARD_PLACE,
    DETAIL_CARD_SIGNATURES,
)


def check_agent_card(guard: Guard, card: Card, *, single_use: bool = False) -> Decision:
    """Decide whether an Agent Card's credential is good for this card.

    Give the card as you received it: the text or bytes of the response, or the
    dict that ``json.loads`` makes of it. An object of an A2A library may write
    the card in another way, and then it is another card.
    """
    if not isinstance(guard, Guard):
        raise TypeError("check_agent_card takes a vouch.guard.Guard")
    read: Dict[str, Any] = {}
    problem = None if isinstance(card, (dict, str, bytes)) else DETAIL_NOT_OBJECT
    if problem is None:
        try:
            read = ask("readCard", card)
        except (TypeError, ValueError):
            problem = DETAIL_NOT_JSON
        else:
            problem = (read.get("refusal") or {}).get("detail")
    call = Call(
        CARD_ACTION,
        CARD_RESOURCE,
        target=read.get("target"),
        transport="a2a",
        consume=False,
        log_resource=CARD_RESOURCE,
    )
    if problem is not None:
        return guard._refused_early(Decision(False, REASON_NOT_READABLE, problem), call)
    # The card checks run after the guard's own and before the credential
    # is marked used, so a refused card leaves it unused, and the one log
    # line is the final answer. A single-use card is held to the single-use
    # lifetime cap (credential.maxLifetime).
    return guard._checked(
        read["credential"],
        call,
        single_use=single_use,
        then=lambda decision, _listed: _card_refusal(guard, card, decision),
    )


def _card_refusal(guard: Guard, card: Card, decision: Decision) -> Optional[Decision]:
    """None when the verified credential is good for this card, else the
    refusal. The core says which."""
    passport = decision.passport
    trust = guard.policy.trust
    chain = getattr(passport, "delegation_chain", None) or []
    refusal = ask(
        "cardRefusal",
        card,
        passport={
            "issuer": passport.issuer,
            "intent": {"cardDigest": passport.intent.get("cardDigest")},
            "delegationChain": [
                {name: _link_member(link, name) for name in ("issuer", "intent")} for link in chain
            ],
        },
        trust={
            "issuers": list(trust.issuers),
            "keys": list(trust.keys),
            "roots": list(trust.roots),
            "delegatesAccepted": trust.delegates_accepted,
        },
    )["refusal"]
    if refusal is None:
        return None
    # A card that was read is refused with its passport. A signer that may not
    # speak for the card is refused as any other untrusted issuer, without it.
    readable = refusal["reason"] in (REASON_MISMATCH, REASON_NOT_READABLE)
    return Decision(
        False,
        refusal["reason"],
        refusal["detail"] or decision.issuer,
        passport=passport if readable else None,
        issuer=decision.issuer,
        note=refusal["note"],
    )


def _link_member(link: Any, name: str) -> Any:
    return link.get(name) if isinstance(link, dict) else getattr(link, name, None)
