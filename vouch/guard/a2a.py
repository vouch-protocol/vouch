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
another card, or a card edited after signing, is refused.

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

from typing import Any, Dict, List, Optional

from vouch.guard._cards import (
    VOUCH_CARD_FIELD,
    _issuer_owns_url,
    card_addresses,
    card_digest,
    card_identity,
    card_url,
    foreign_address,
    is_https_address,
    unreadable_address,
)

from vouch.guard._engine import (
    DETAIL_NOT_OBJECT,
    REASON_MISMATCH,
    REASON_NOT_READABLE,
    REASON_UNTRUSTED_ISSUER,
    Call,
    Decision,
    Guard,
    add_fixed_words,
)

__all__ = [
    "check_agent_card",
    "CARD_ACTION",
    "CARD_RESOURCE",
    "DETAIL_CARD_ADDRESS",
    "DETAIL_CARD_CHANGED",
    "DETAIL_CARD_FOREIGN",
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
add_fixed_words(DETAIL_CARD_CHANGED, DETAIL_CARD_ADDRESS, DETAIL_CARD_FOREIGN)


def check_agent_card(guard: Guard, card: Dict[str, Any], *, single_use: bool = False) -> Decision:
    """Decide whether an Agent Card's credential is good for this card."""
    if not isinstance(guard, Guard):
        raise TypeError("check_agent_card takes a vouch.guard.Guard")
    if not isinstance(card, dict):
        return Decision(False, REASON_NOT_READABLE, DETAIL_NOT_OBJECT)
    call = Call(
        CARD_ACTION,
        CARD_RESOURCE,
        target=card_identity(card),
        transport="a2a",
        consume=False,
        log_resource=CARD_RESOURCE,
    )
    # The card checks run after the guard's own and before the credential
    # is marked used, so a refused card leaves it unused, and the one log
    # line is the final answer. A single-use card is held to the single-use
    # lifetime cap (credential.maxLifetime).
    return guard._checked(
        card.get(VOUCH_CARD_FIELD),
        call,
        single_use=single_use,
        then=lambda decision, _listed: _card_refusal(guard, card, decision),
    )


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
    addresses = card_addresses(card)
    unreadable = unreadable_address(addresses)
    if unreadable is not None:
        return Decision(
            False,
            REASON_NOT_READABLE,
            DETAIL_CARD_ADDRESS,
            passport=passport,
            issuer=decision.issuer,
            note=unreadable.place,
        )
    trust = guard.policy.trust
    if (
        passport.issuer in trust.issuers
        or passport.issuer in trust.keys
        or passport.issuer in trust.roots
    ):
        return None
    grants = _grants_of_a_root(passport, trust)
    foreign = foreign_address(addresses, passport.issuer, grants)
    if foreign is None and (grants or card_url(card) is not None):
        return None
    detail = decision.issuer
    if foreign is not None and (grants or _issuer_owns_url(passport.issuer, card_url(card))):
        # The issuer is fine, one more address is not: it is somebody else's or
        # outside the grant. Or, with no grant, it is not https, so nothing
        # shows whose it is.
        plain = bool(grants) or is_https_address(foreign.value)
        detail = DETAIL_CARD_FOREIGN if plain else DETAIL_CARD_ADDRESS
    return Decision(
        False,
        REASON_UNTRUSTED_ISSUER,
        detail,
        issuer=decision.issuer,
        note=foreign.place if foreign is not None else None,
    )


def _grants_of_a_root(passport: Any, trust: Any) -> List[Any]:
    """The intent of every grant the credential is signed under, when the
    policy accepts delegates and the credential, which the guard has verified,
    reached its issuer through a delegation chain whose first grant was issued
    by one of ``trust.roots``. Else none."""
    if not trust.delegates_accepted:
        return []
    chain = getattr(passport, "delegation_chain", None) or []
    if not chain:
        return []
    root = _link_member(chain[0], "issuer")
    if not (isinstance(root, str) and root in trust.roots):
        return []
    return [_link_member(link, "intent") for link in chain]


def _link_member(link: Any, name: str) -> Any:
    return link.get(name) if isinstance(link, dict) else getattr(link, name, None)
