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
from typing import Any, Dict, List, Mapping, Optional, Union

from vouch.profiles.robotics import _core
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
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Build a signed SwarmMembershipCredential: the coordinator admits `robot_did` to
    `swarm_id`, optionally with a `role`. Signed by the coordinator.

    ``post_quantum`` (True by default) signs the credential with two proofs,
    the Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone. Raises ValueError
    when the signer holds no ML-DSA key (add one, or pass
    ``post_quantum=False``).
    """
    how = _core.signing_params(coordinator_signer, post_quantum)
    check_valid_seconds(valid_seconds)
    if not swarm_id or not robot_did:
        raise RoboticsError("swarm_id and robot_did are required")
    issued = (valid_from or datetime.now(timezone.utc)).astimezone(timezone.utc)
    params: Dict[str, Any] = {
        "coordinatorDid": coordinator_signer.get_did(),
        "swarmId": swarm_id,
        "robotDid": robot_did,
        "role": role,
        "validFrom": _iso(issued),
    }
    if valid_seconds is not None:
        params["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return _core.call(
        "build_swarm_membership",
        {"seed": _core.seed_of(coordinator_signer), "params": {**params, **how}},
    )


def verify_swarm_membership(
    credential: Dict[str, Any],
    coordinator_public_key: Any,
    *,
    swarm_id: Optional[str] = None,
    coordinator_did: Optional[str] = None,
    now: Now = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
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

    The credential must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the coordinator's
    ML-DSA key. ``require_post_quantum=False`` accepts the Ed25519 proof alone,
    unless the coordinator's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, subject).
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    keys = _core.key_map(
        coordinator_public_key, _core.issuers_of([credential]), issuer_did=coordinator_did
    )
    res = _core.check(
        "verify_swarm_membership",
        {
            "params": {
                "credential": credential,
                "publicKeys": keys,
                "swarmId": swarm_id,
                "coordinatorDid": coordinator_did,
            },
            **rule,
        },
        now,
    )
    if not isinstance(res, dict) or not res.get("ok"):
        return False, None
    return True, res["subject"]


def build_collective_action(
    coordinator_signer: Any,
    *,
    swarm_id: str,
    action: str,
    participants: List[str],
    action_at: Optional[datetime] = None,
    valid_seconds: Optional[int] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Build a signed CollectiveActionAttestation: the coordinator records that the
    members in `participants` took `action` together as `swarm_id`. Signed by the
    coordinator.

    ``post_quantum`` (True by default) signs the attestation with two proofs,
    the Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone. Raises ValueError
    when the signer holds no ML-DSA key (add one, or pass
    ``post_quantum=False``).
    """
    how = _core.signing_params(coordinator_signer, post_quantum)
    check_valid_seconds(valid_seconds)
    if not swarm_id or not action:
        raise RoboticsError("swarm_id and action are required")
    if not participants:
        raise RoboticsError("participants must be a non-empty list")
    issued = (action_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    params: Dict[str, Any] = {
        "coordinatorDid": coordinator_signer.get_did(),
        "swarmId": swarm_id,
        "action": action,
        "participants": list(participants),
        "validFrom": _iso(issued),
    }
    if valid_seconds is not None:
        params["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return _core.call(
        "build_collective_action",
        {"seed": _core.seed_of(coordinator_signer), "params": {**params, **how}},
    )


def verify_collective_action(
    credential: Dict[str, Any],
    coordinator_public_key: Any,
    *,
    memberships: Optional[List[Dict[str, Any]]] = None,
    now: Now = None,
    coordinator_did: Optional[str] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "tuple[bool, List[str]]":
    """
    Verify a CollectiveActionAttestation.

    Checks the coordinator's proof, bound to the issuer, and the validity
    window at ``now``. When `memberships` is given, every participant must hold
    a membership in the same swarm, issued by the same coordinator, that was
    valid at the moment of the action (the attestation's validFrom). With
    ``coordinator_public_key`` None, a did:key coordinator verifies under its
    own key only when ``coordinator_did`` names it.

    The attestation and each membership must carry two proofs, Ed25519 and
    ML-DSA, by default: ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the
    coordinator's ML-DSA key. ``require_post_quantum=False`` accepts the
    Ed25519 proof alone, unless the coordinator's ML-DSA key is in
    ``mldsa_keys``.

    Returns:
        (ok, unverified), where `unverified` lists any participant without a
        valid membership.
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    keys = _core.key_map(
        coordinator_public_key, _core.issuers_of([credential]), issuer_did=coordinator_did
    )
    bad_list = memberships is not None and not isinstance(memberships, list)
    res = _core.check(
        "verify_collective_action",
        {
            "params": {
                "credential": credential,
                "publicKeys": keys,
                "memberships": None if bad_list else memberships,
                "coordinatorDid": coordinator_did,
            },
            **rule,
        },
        now,
    )
    if not isinstance(res, dict):
        return False, []
    if bad_list:
        if not res.get("ok"):
            return False, []
        return False, list(credential["credentialSubject"]["participants"])
    return bool(res["ok"]), list(res.get("unverified") or [])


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
