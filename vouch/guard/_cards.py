"""
A2A Agent Cards, as the shared core reads them: the credential on a card, what
that credential must say, and whether the one who signed it may speak for every
address in the card. The rules are ``core/vouch-core/src/agent_card.rs``. The
signing side (:mod:`vouch.integrations.a2a`) and the checking side
(:mod:`vouch.guard.a2a`) both ask here, so they always agree.
"""

from __future__ import annotations

from typing import Any, Dict, Union

from vouch import _corecall

# The additive field carrying the Vouch Credential on an Agent Card.
VOUCH_CARD_FIELD = "vouchCredential"

#: The A2A extension a card declares in ``capabilities.extensions`` to hold its
#: credential in the ``params`` of that declaration. It counts when it is
#: written exactly so.
A2A_EXTENSION_URI = (
    "https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md"
)


#: An agent card: its JSON text, or that text as a dict.
Card = Union[Dict[str, Any], str, bytes]


def ask(rule: str, card: Card, **more: Any) -> Dict[str, Any]:
    """The answer of one of the core's card rules about ``card``.

    Raises:
      ValueError / TypeError: the card has no JSON form, or the rule refuses
        it. The message says what to do.
    """
    if isinstance(card, bytes):
        card = card.decode("utf-8")
    text = card if isinstance(card, str) else _corecall.json_text(card)
    return _corecall.call("guard_rules", {"fn": rule, "card": text, **more})


def read_card(card: Card) -> Dict[str, Any]:
    """The ``credential`` on a card (or None), with the ``target`` and the
    ``digest`` that it must name.

    The credential is in the ``params`` of the entry that declares the
    extension, else it is the card's own ``vouchCredential``. The target is the
    card's ``url`` (A2A 0.x), else the url of the first entry of
    ``supportedInterfaces`` (A2A 1.0), else its name. The digest is
    ``sha256:<hex>`` of the card's JCS form, without its credential, and
    without the ``signatures`` of a card that declares the extension.

    Raises:
      ValueError / TypeError: the card cannot be read. When the core says why,
        the message is the refusal detail.
    """
    read = ask("readCard", card)
    if read.get("refusal") is not None:
        raise ValueError(read["refusal"]["detail"])
    return read
