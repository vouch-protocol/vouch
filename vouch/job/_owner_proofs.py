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


def owner_pin(owner: str, pins: Mapping[str, Mapping[str, str]]) -> Optional[Dict[str, str]]:
    """The keys to check ``owner`` with: its pin, or None, and then the
    owner's DID says which keys it has. An ML-DSA key the owner's own job
    card names never counts: the card is signed with that key, so someone who
    can forge the Ed25519 proof could name a key of their own."""
    pin = pins.get(owner)
    return None if pin is None else dict(pin)


def pin_the_mldsa_key(owner: str) -> str:
    """What to do when the word of ``owner``, a did:key with no ML-DSA key
    pinned, is refused: the exact setting that pins it."""
    return (
        f"Vouch Protocol: the word of {owner} is refused, because no ML-DSA key is pinned for "
        "it and a did:key holds only its Ed25519 key. A key its job card names does not "
        "count. Pin the key that `vouch whoami --mldsa-key` prints for that owner: "
        f"vouch vitals --mldsa-key {owner}=KEY, or the owner's pin in owner_keys of VitalsCounter"
    )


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
    if pin is None and owner_key is not None:
        # A look-up may give both keys at once, as a pin is written.
        found = owner_key(owner)
        if isinstance(found, Mapping) and "mldsa" in found:
            pin = found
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
