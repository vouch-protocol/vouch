"""Whether a card owner signed something, under the keys a vitals service knows.

One rule for the owner's word when it comes in (``VitalsCounter.owner_rules``)
and when it is read again from a file after a restart
(``vouch.heartbeat.job_freezes``).
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Mapping, Optional


def issuer_of(signed: Any) -> Optional[str]:
    """The DID that ``signed`` names as its issuer."""
    issuer = signed.get("issuer") if isinstance(signed, Mapping) else None
    issuer = issuer.get("id") if isinstance(issuer, Mapping) else issuer
    return issuer if isinstance(issuer, str) and issuer else None


def owner_pin(
    owner: str, pins: Mapping[str, Mapping[str, str]], card: Any
) -> Optional[Dict[str, str]]:
    """The keys to check ``owner`` with: its pin, else, for a did:key owner,
    its DID's key and the ML-DSA key its job card names. The card's own proofs
    must hold under that key before it counts for anything
    (:func:`proofs_hold`), and it never counts for lifting a freeze. None: the
    owner's DID says which keys it has."""
    from vouch.job._rules import job_of

    pin = pins.get(owner)
    if pin is not None:
        return dict(pin)
    if not owner.startswith("did:key:") or issuer_of(card) != owner:
        return None
    named = (job_of(card) or {}).get("mldsaPublicKey")
    if not isinstance(named, str):
        return None
    return {"ed25519": owner[len("did:key:") :], "mldsa": named}


def proofs_hold(
    signed: Any,
    owner: str,
    pin: Optional[Mapping[str, str]],
    require_post_quantum: bool,
    owner_key: Optional[Callable[[str], Any]] = None,
) -> bool:
    """True when the proofs of ``signed`` hold under ``pin`` (or, with none,
    ``owner_key`` and the owner's DID), by the full check. Its dates do not
    matter here: it is checked at the time it starts."""
    from vouch.timefmt import parse_protocol_time
    from vouch.verifier import Verifier

    if not isinstance(signed, Mapping):
        return False
    try:
        moment = parse_protocol_time(signed.get("validFrom"))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return False

    def finder(suite: str) -> Callable[[str], Any]:
        return lambda did: pin.get(suite) if pin is not None and did == owner else None

    outcome = Verifier.verify(
        dict(signed),
        as_grant=True,
        check_status=False,
        allow_did_resolution=True,
        key_resolver=owner_key if pin is None else finder("ed25519"),
        mldsa_key_resolver=finder("mldsa"),
        require_pinned_did_key=False,
        replay_store=False,
        now=moment,
        require_post_quantum=require_post_quantum,
    )
    return bool(outcome.valid)
