"""
Multi-robot swarm accountability.

Robots increasingly act as a group: a fleet of pickers, a formation of drones, a
team clearing a site. When the group takes a physical action together, two
questions follow. Which robots were members of the group with authority to act, and
which of them took part in a specific collective action. This module answers both
with credentials signed by the coordinator. The coordinator is the only signer, so
a collective action is attributable to the coordinator, which vouches for the
membership and for who took part. The members themselves do not sign the action
record; if each member's own consent matters, have each member sign its own
credential as well.

A swarm membership credential records that a coordinator admitted a robot to a
swarm, optionally with a role, signed by the coordinator. A collective action
attestation records a physical action taken by the swarm and the members that
participated, signed by the coordinator, and each participant can be checked against
its membership so the action ties only to admitted members.

This is the open layer: signed membership and collective-action credentials and
their verification. Managed swarm orchestration and formation control are out of
scope for the open layer.
"""

from __future__ import annotations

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
SWARM_MEMBERSHIP_TYPE = "SwarmMembershipCredential"
COLLECTIVE_ACTION_TYPE = "CollectiveActionAttestation"


def build_swarm_membership(
    coordinator_signer: Any,
    *,
    swarm_id: str,
    robot_did: str,
    role: Optional[str] = None,
    valid_seconds: Optional[int] = None,
    valid_from: Optional[datetime] = None,
) -> Dict[str, Any]:
    """
    Build a signed SwarmMembershipCredential: the coordinator admits `robot_did` to
    `swarm_id`, optionally with a `role`. Signed by the coordinator.
    """
    check_valid_seconds(valid_seconds)
    if not swarm_id or not robot_did:
        raise RoboticsError("swarm_id and robot_did are required")
    issued = (valid_from or datetime.now(timezone.utc)).astimezone(timezone.utc)
    subject: Dict[str, Any] = {"id": robot_did, "swarmId": swarm_id}
    if role is not None:
        subject["role"] = role
    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", SWARM_MEMBERSHIP_TYPE],
        "issuer": coordinator_signer.get_did(),
        "validFrom": _iso(issued),
        "credentialSubject": subject,
    }
    if valid_seconds is not None:
        credential["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return attach_proof(credential, coordinator_signer)


def verify_swarm_membership(
    credential: Dict[str, Any],
    coordinator_public_key: Any,
    *,
    swarm_id: Optional[str] = None,
    coordinator_did: Optional[str] = None,
    now: Now = None,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a SwarmMembershipCredential.

    Checks the coordinator's proof, bound to the issuer
    (``coordinator_public_key`` is a ``{did: key}`` map, a resolver, or the
    bare key of a did:key coordinator), the validity window at ``now``, and,
    when given, that the membership is for `swarm_id` and was issued by
    `coordinator_did`. With ``coordinator_public_key`` None, a did:key
    coordinator verifies under its own key only when ``coordinator_did``
    names it.

    Returns:
        (ok, subject).
    """
    res = verify_robotics_credential(
        credential,
        coordinator_public_key,
        SWARM_MEMBERSHIP_TYPE,
        now=now,
        window=WINDOW_FROM_REQUIRED,
        trusted_issuers={coordinator_did} if isinstance(coordinator_did, str) else None,
    )
    if not res.ok:
        return False, None
    subject = res.subject
    if not isinstance(subject.get("swarmId"), str) or not subject.get("swarmId"):
        return False, None
    if not isinstance(subject.get("id"), str) or not subject.get("id"):
        return False, None
    if swarm_id is not None and subject.get("swarmId") != swarm_id:
        return False, None
    if coordinator_did is not None and res.issuer != coordinator_did:
        return False, None
    return True, subject


def build_collective_action(
    coordinator_signer: Any,
    *,
    swarm_id: str,
    action: str,
    participants: List[str],
    action_at: Optional[datetime] = None,
    valid_seconds: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Build a signed CollectiveActionAttestation: the coordinator records that the
    members in `participants` took `action` together as `swarm_id`. Signed by the
    coordinator.
    """
    check_valid_seconds(valid_seconds)
    if not swarm_id or not action:
        raise RoboticsError("swarm_id and action are required")
    if not participants:
        raise RoboticsError("participants must be a non-empty list")
    issued = (action_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", COLLECTIVE_ACTION_TYPE],
        "issuer": coordinator_signer.get_did(),
        "validFrom": _iso(issued),
        "credentialSubject": {
            "swarmId": swarm_id,
            "action": action,
            "participants": list(participants),
        },
    }
    if valid_seconds is not None:
        credential["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return attach_proof(credential, coordinator_signer)


def verify_collective_action(
    credential: Dict[str, Any],
    coordinator_public_key: Any,
    *,
    memberships: Optional[List[Dict[str, Any]]] = None,
    now: Now = None,
    coordinator_did: Optional[str] = None,
) -> "tuple[bool, List[str]]":
    """
    Verify a CollectiveActionAttestation.

    Checks the coordinator's proof, bound to the issuer, and the validity
    window at ``now``. When `memberships` is given, every participant must hold
    a membership in the same swarm, issued by the same coordinator, that was
    valid at the moment of the action (the attestation's validFrom). With
    ``coordinator_public_key`` None, a did:key coordinator verifies under its
    own key only when ``coordinator_did`` names it.

    Returns:
        (ok, unverified), where `unverified` lists any participant without a
        valid membership.
    """
    res = verify_robotics_credential(
        credential,
        coordinator_public_key,
        COLLECTIVE_ACTION_TYPE,
        now=now,
        window=WINDOW_FROM_REQUIRED,
        trusted_issuers={coordinator_did} if isinstance(coordinator_did, str) else None,
    )
    if not res.ok:
        return False, []
    subject = res.subject
    swarm_id = subject.get("swarmId")
    participants = subject.get("participants")
    if not isinstance(swarm_id, str) or not swarm_id:
        return False, []
    if not isinstance(participants, list) or not participants:
        return False, []
    if not all(isinstance(p, str) and p for p in participants):
        return False, []

    if memberships is None:
        return True, []
    if not isinstance(memberships, list):
        return False, list(participants)

    action_at = credential.get("validFrom")
    if time_ns(action_at) is None:
        return False, []

    covered = set()
    for m in memberships:
        mok, msub = verify_swarm_membership(
            m,
            coordinator_public_key,
            swarm_id=swarm_id,
            coordinator_did=res.issuer,
            now=action_at,
        )
        if mok and msub is not None:
            covered.add(msub.get("id"))

    unverified: List[str] = [p for p in participants if p not in covered]
    return (not unverified), unverified


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = [
    "SWARM_MEMBERSHIP_TYPE",
    "COLLECTIVE_ACTION_TYPE",
    "build_swarm_membership",
    "verify_swarm_membership",
    "build_collective_action",
    "verify_collective_action",
]
