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
from typing import Any, Dict, List, Mapping, Optional, Union

from vouch.profiles.robotics import _core
from vouch.profiles.robotics._verify import (
    time_ns,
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
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Build a signed custody release: the actor handing over `task_id` states that
    it releases custody to `to_actor`. The receiver embeds it in its handoff
    (see :func:`build_handoff`), so the handoff carries both signatures.

    ``post_quantum`` (True by default) signs the release with two proofs,
    the Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA
    key. ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(releaser_signer, post_quantum)
    if not task_id or not to_actor:
        raise RoboticsError("task_id and to_actor are required")
    issued = (released_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    params = {
        "releaserDid": releaser_signer.get_did(),
        "taskId": task_id,
        "toActor": to_actor,
        "releasedAt": _iso(issued),
    }
    return _core.call(
        "build_release",
        {"releaserSeed": _core.seed_of(releaser_signer), "params": {**params, **how}},
    )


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
    post_quantum: bool = True,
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

    ``post_quantum`` (True by default) signs the handoff with two proofs,
    the Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA
    key. ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(receiver_signer, post_quantum)
    check_valid_seconds(valid_seconds)
    if not task_id or not from_actor or not to_actor:
        raise RoboticsError("task_id, from_actor, and to_actor are required")
    issued = (handoff_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    params: Dict[str, Any] = {
        "taskId": task_id,
        "fromActor": from_actor,
        "toActor": to_actor,
        "condition": condition,
        "handoffAt": _iso(issued),
        "release": release,
        "prevHandoffId": prev_handoff_id,
        "credentialId": credential_id or f"urn:uuid:{uuid.uuid4()}",
    }
    if valid_seconds is not None:
        params["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return _core.call(
        "build_handoff",
        {"receiverSeed": _core.seed_of(receiver_signer), "params": {**params, **how}},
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
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a custody handoff.

    Checks the receiver's proof, bound to the issuer, that the issuer is the
    receiving actor (a party attests its own acceptance of custody), and the
    validity window at ``now``. With ``require_release`` (or a
    ``releaser_public_key``), the embedded release must be signed by the
    fromActor and name the same task and receiver.

    The handoff, and its release when one is checked, must carry two proofs,
    Ed25519 and ML-DSA, by default: ``mldsa_keys`` (``{DID: ML-DSA public
    key}``) gives each signer's ML-DSA key. ``require_post_quantum=False``
    accepts the Ed25519 proof alone, unless that signer's ML-DSA key is in
    ``mldsa_keys``.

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
    check_release = bool(
        require_release or releaser_public_key is not None or from_actor is not None
    )
    subject_in = credential.get("credentialSubject") if isinstance(credential, dict) else None
    release = subject_in.get("release") if isinstance(subject_in, dict) else None
    releaser_map = _core.key_map(releaser_keys, _core.issuers_of([release]), issuer_did=from_actor)
    subject = _core.verify_params(
        "verify_handoff_params",
        credential,
        receiver_public_key,
        {
            "taskId": task_id,
            "releaserKeys": releaser_map if check_release else None,
            "requireRelease": check_release,
            "fromActor": from_actor,
        },
        now,
        issuer_did=to_actor,
        mldsa_keys=mldsa_keys,
        require_post_quantum=require_post_quantum,
    )
    if not isinstance(subject, dict):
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
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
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

    Every handoff and its release must carry two proofs, Ed25519 and ML-DSA,
    by default: ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives each
    signer's ML-DSA key. ``require_post_quantum=False`` accepts the Ed25519
    proof alone, unless that signer's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, current_holder).
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    if not isinstance(task_id, str) or not task_id or not isinstance(handoffs, list):
        return False, None
    if not isinstance(origin_actor, str) or not origin_actor:
        return False, None
    if type(require_release) is not bool:
        return False, None
    releases = [
        h["credentialSubject"].get("release")
        for h in handoffs
        if isinstance(h, dict) and isinstance(h.get("credentialSubject"), dict)
    ]
    dids = _core.issuers_of(handoffs) + _core.issuers_of(releases)
    res = _core.check(
        "verify_handoff_chain",
        {
            "params": {
                "handoffs": handoffs,
                "publicKeys": _core.key_map(public_keys, dids),
                "taskId": task_id,
                "originActor": origin_actor,
                "requireRelease": require_release,
            },
            **rule,
        },
        now,
    )
    if not isinstance(res, dict) or not res.get("ok"):
        return False, None
    return True, res.get("currentHolder")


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
    if not isinstance(at, str):
        return None
    return _core.call("holder_at", {"params": {"handoffs": list(handoffs), "at": at}})["holder"]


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
    return _core.call("locate_condition_change", {"params": {"handoffs": list(handoffs)}})["change"]


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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
