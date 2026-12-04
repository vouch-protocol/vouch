"""
Physical custody handoff: an accountable chain for a task or object across actors.

A physical task or object passes across a chain of actors, human and robot: a
person picks an item, hands it to a robot, that robot hands it to another robot,
which places it. Each handoff is a signed custody transition, so a physical-world
incident (damage, loss, mis-delivery) traces to the exact hop and the actor
responsible.

A custody handoff credential records that a receiving actor accepted custody of a
task or object from a releasing actor, signed by the receiver. It carries a release
signed by the releasing actor, so neither side can later claim the handover never
happened or shift the blame onto the other. Linking each handoff to the previous
(by id, in time order, all for one task) forms a chain a verifier walks to
establish who held the task at any time. A condition attested at each handoff lets a physical state change be localized
to the specific hop whose holder was responsible.

This is the open layer: signed handoff credentials, chain verification, a
holder-at-time helper, and software condition localization. Managed logistics
custody orchestration and fleet-scale tracking are out of scope for the open layer.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Union

from vouch.profiles.robotics._signing import attach_proof
from vouch.profiles.robotics._verify import (
    WINDOW_FROM_REQUIRED,
    time_ns,
    verify_robotics_credential,
)
from vouch.profiles.robotics.identity import RoboticsError
from vouch._lifetime import check_valid_seconds

Now = Optional[Union[datetime, str]]

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
CUSTODY_HANDOFF_TYPE = "CustodyHandoffCredential"
CUSTODY_RELEASE_TYPE = "CustodyReleaseCredential"


# ---------------------------------------------------------------------------
# Handoff credential + custody chain
# ---------------------------------------------------------------------------


def build_release(
    releaser_signer: Any,
    *,
    task_id: str,
    to_actor: str,
    released_at: Optional[datetime] = None,
) -> Dict[str, Any]:
    """
    Build a signed custody release: the actor handing over `task_id` states that
    it releases custody to `to_actor`. The receiver embeds it in its handoff
    (see :func:`build_handoff`), so the handoff carries both signatures.
    """
    if not task_id or not to_actor:
        raise RoboticsError("task_id and to_actor are required")
    issued = (released_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    releaser = releaser_signer.get_did()
    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", CUSTODY_RELEASE_TYPE],
        "issuer": releaser,
        "validFrom": _iso(issued),
        "credentialSubject": {"id": task_id, "fromActor": releaser, "toActor": to_actor},
    }
    return attach_proof(credential, releaser_signer)


def build_handoff(
    receiver_signer: Any,
    *,
    task_id: str,
    from_actor: str,
    to_actor: str,
    condition: Optional[str] = None,
    handoff_at: Optional[datetime] = None,
    valid_seconds: Optional[int] = None,
    release: Optional[Dict[str, Any]] = None,
    prev_handoff_id: Optional[str] = None,
    credential_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Build a signed custody handoff: the receiving actor `to_actor` accepts custody
    of `task_id` from `from_actor`, signed by the receiver (the party taking
    responsibility). `condition` optionally attests the state of the task or object
    as received (for example a status, a quantity, or a hash of an inspection),
    which lets a later state change be localized to a hop. `from_actor` and
    `to_actor` may be human or robot DIDs.

    `release` is the releasing actor's signed :func:`build_release` credential;
    a chain verifier requires it. `prev_handoff_id` is the ``id`` of the
    previous handoff in the chain. `credential_id` sets this handoff's ``id``
    (a fresh urn:uuid by default).
    """
    check_valid_seconds(valid_seconds)
    if not task_id or not from_actor or not to_actor:
        raise RoboticsError("task_id, from_actor, and to_actor are required")
    issued = (handoff_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    subject: Dict[str, Any] = {
        "id": task_id,
        "fromActor": from_actor,
        "toActor": to_actor,
    }
    if condition is not None:
        subject["condition"] = condition
    if release is not None:
        subject["release"] = release
    if prev_handoff_id is not None:
        subject["prevHandoffId"] = prev_handoff_id

    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "id": credential_id or f"urn:uuid:{uuid.uuid4()}",
        "type": ["VerifiableCredential", CUSTODY_HANDOFF_TYPE],
        "issuer": to_actor,
        "validFrom": _iso(issued),
        "credentialSubject": subject,
    }
    if valid_seconds is not None:
        credential["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return attach_proof(credential, receiver_signer)


def _release_ok(
    subject: Dict[str, Any], releaser_keys: Any, at: Now, from_actor: Optional[str] = None
) -> bool:
    release = subject.get("release")
    res = verify_robotics_credential(
        release,
        releaser_keys,
        CUSTODY_RELEASE_TYPE,
        now=at,
        window=WINDOW_FROM_REQUIRED,
        issuer_did=from_actor,
    )
    if not res.ok:
        return False
    rs = res.subject
    return (
        res.issuer == subject.get("fromActor")
        and rs.get("fromActor") == res.issuer
        and rs.get("id") == subject.get("id")
        and rs.get("toActor") == subject.get("toActor")
    )


def verify_handoff(
    credential: Dict[str, Any],
    receiver_public_key: Any,
    *,
    task_id: Optional[str] = None,
    releaser_public_key: Any = None,
    require_release: bool = False,
    now: Now = None,
    from_actor: Optional[str] = None,
    to_actor: Optional[str] = None,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a custody handoff.

    Checks the receiver's proof, bound to the issuer, that the issuer is the
    receiving actor (a party attests its own acceptance of custody), and the
    validity window at ``now``. With ``require_release`` (or a
    ``releaser_public_key``), the embedded release must be signed by the
    fromActor and name the same task and receiver.

    Args:
        credential: The handoff credential.
        receiver_public_key: The receiver's key (``{did: key}`` map, resolver,
            or the bare key of a did:key receiver).
        task_id: When given, the handoff must be for this task.
        releaser_public_key: Key source for the releasing actor.
        require_release: Require the releasing actor's signed release.
        now: Moment to check the window at (defaults to the wall clock).
        from_actor: The releasing actor the caller expects. The release must
            be signed by it, and with no releaser key a did:key releaser
            verifies under its own key only when this names it.
        to_actor: The receiver the caller expects. With no receiver key, a
            did:key receiver verifies under its own key only when it is this
            DID or (with ``from_actor``) the receiver the pinned releaser's
            verified release names.

    Returns:
        (ok, subject).
    """
    releaser_keys = releaser_public_key if releaser_public_key is not None else receiver_public_key
    receiver_pin = to_actor
    if receiver_pin is None and from_actor is not None and isinstance(credential, dict):
        raw_subject = credential.get("credentialSubject")
        if isinstance(raw_subject, dict):
            rel = verify_robotics_credential(
                raw_subject.get("release"),
                releaser_keys,
                CUSTODY_RELEASE_TYPE,
                now=now,
                window=WINDOW_FROM_REQUIRED,
                issuer_did=from_actor,
            )
            if rel.ok and rel.subject.get("fromActor") == rel.issuer:
                named = rel.subject.get("toActor")
                receiver_pin = named if isinstance(named, str) else None
    res = verify_robotics_credential(
        credential,
        receiver_public_key,
        CUSTODY_HANDOFF_TYPE,
        now=now,
        window=WINDOW_FROM_REQUIRED,
        issuer_did=receiver_pin,
    )
    if not res.ok:
        return False, None
    subject = res.subject
    for field_name in ("id", "fromActor", "toActor"):
        if not isinstance(subject.get(field_name), str) or not subject.get(field_name):
            return False, None
    if res.issuer != subject.get("toActor"):
        return False, None
    if task_id is not None and subject.get("id") != task_id:
        return False, None
    if from_actor is not None and subject.get("fromActor") != from_actor:
        return False, None
    if require_release or releaser_public_key is not None or from_actor is not None:
        if not _release_ok(subject, releaser_keys, now, from_actor):
            return False, None
    return True, subject


def verify_handoff_chain(
    handoffs: List[Dict[str, Any]],
    public_keys: Dict[str, Any],
    *,
    task_id: str,
    origin_actor: Optional[str] = None,
    require_release: bool = True,
    now: Now = None,
) -> "tuple[bool, Optional[str]]":
    """
    Verify an ordered list of handoff credentials forms a valid custody chain.

    Every handoff must be for ``task_id``, verify under its receiver's key and
    carry a release signed by its releasing actor (keys for both come from
    ``public_keys``, a map keyed by actor DID, or a resolver). Each toActor must
    match the next link's fromActor, each link after the first must name the
    previous link's ``id`` as ``prevHandoffId``, links must be in time order,
    and the first fromActor must be `origin_actor`. Each earlier link must
    still have been valid when the next began, and the last at ``now``.

    ``origin_actor`` is required: with no known first holder, anyone could
    sign a first link handing the task from themselves. Without it the
    result is (False, None). Each link's releaser is pinned (``origin_actor``,
    then each toActor), so did:key actors verify under their own keys even
    when ``public_keys`` has no entry for them.

    Returns:
        (ok, current_holder).
    """
    if not isinstance(task_id, str) or not task_id or not isinstance(handoffs, list):
        return False, None
    if not isinstance(origin_actor, str) or not origin_actor:
        return False, None
    expected_from = origin_actor
    current_holder: Optional[str] = origin_actor
    prev_id: Optional[str] = None
    prev_time: Optional[int] = None
    for i, handoff in enumerate(handoffs):
        if not isinstance(handoff, dict):
            return False, None
        at: Now = now
        if i + 1 < len(handoffs):
            nxt = handoffs[i + 1]
            at = nxt.get("validFrom") if isinstance(nxt, dict) else None
            if time_ns(at) is None:
                return False, None
        ok, subject = verify_handoff(
            handoff,
            public_keys,
            task_id=task_id,
            releaser_public_key=public_keys if require_release else None,
            require_release=require_release,
            now=at,
            from_actor=expected_from if require_release else None,
        )
        if not ok:
            return False, None
        if subject.get("fromActor") != expected_from:
            return False, None
        this_time = time_ns(handoff.get("validFrom"))
        if this_time is None or (prev_time is not None and this_time < prev_time):
            return False, None
        if i > 0 and (prev_id is None or subject.get("prevHandoffId") != prev_id):
            return False, None
        this_id = handoff.get("id")
        prev_id = this_id if isinstance(this_id, str) and this_id else None
        prev_time = this_time
        current_holder = subject.get("toActor")
        expected_from = current_holder
    return True, current_holder


# ---------------------------------------------------------------------------
# Holder-at-time and condition localization
# ---------------------------------------------------------------------------


def holder_at(
    handoffs: List[Dict[str, Any]],
    at: str,
) -> Optional[str]:
    """
    Return the actor holding the task at ISO time `at`: the receiver (toActor) of
    the most recent handoff whose handoff time is at or before `at`. Returns None if
    no handoff had occurred yet. `handoffs` is assumed in chain order.
    """
    when = _parse_iso(at)
    if when is None:
        return None
    holder: Optional[str] = None
    for handoff in handoffs:
        start = _parse_iso(handoff.get("validFrom"))
        subject = handoff.get("credentialSubject") or {}
        if start is not None and start <= when:
            holder = subject.get("toActor")
    return holder


def locate_condition_change(
    handoffs: List[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    """
    Find the first hop where the attested condition differs from the previous
    handoff. The holder responsible for the change is the actor who held the task
    during it (the previous handoff's receiver). Returns a dict with
    responsibleHolder, fromCondition, and toCondition, or None if the condition
    never changed. Handoffs without a condition are skipped for the comparison.
    """
    prev_condition: Optional[str] = None
    prev_holder: Optional[str] = None
    for handoff in handoffs:
        subject = handoff.get("credentialSubject") or {}
        condition = subject.get("condition")
        if condition is None:
            continue
        if prev_condition is not None and condition != prev_condition:
            return {
                "responsibleHolder": prev_holder,
                "fromCondition": prev_condition,
                "toCondition": condition,
            }
        prev_condition = condition
        prev_holder = subject.get("toActor")
    return None


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(value: Any) -> Optional[int]:
    """A strict protocol time in ns (comparisons only), or None."""
    return time_ns(value)


__all__ = [
    "CUSTODY_HANDOFF_TYPE",
    "CUSTODY_RELEASE_TYPE",
    "build_release",
    "build_handoff",
    "verify_handoff",
    "verify_handoff_chain",
    "holder_at",
    "locate_condition_change",
]
