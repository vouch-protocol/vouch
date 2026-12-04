"""
Robot delegation lease: short-lived, scope-bounded, offline-verifiable authority.

A robot often has to act where there is no connectivity (a warehouse aisle, a
field, a tunnel), so it cannot call home to check whether it is still allowed to
do something. A delegation lease is a self-contained grant of authority it can
verify and act on entirely offline: an authority issues the robot a credential
that bounds what it may physically do (a physical capability scope, including the
zones it may operate in), for a fixed, short window. The robot verifies the
lease's signature, that the window is current, and that a proposed action fits
the scope, with no network call.

Leases nest: an authority can grant a lease, and the holder can sub-grant a
narrower lease to another party, each link attenuating (never widening) the one
above it. That nesting is the open cross-vendor chain, a vendor leases to an
integrator, the integrator to an operator, the operator to the robot.
:func:`verify_lease_chain` checks the whole chain: each link names its parent
lease, is signed by the party the parent was granted to, sits inside the
parent's time window, and narrows the parent's scope. A single lease is checked
with :func:`verify_delegation_lease`, which always names the robot it expects,
so a lease is never a bearer token.

This is the open layer: a plain, offline-verifiable lease. Hosted lease issuance
and management are out of scope for the open layer.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set

from vouch.profiles.robotics.capability import (
    PhysicalAction,
    attenuates,
    check_physical_action,
    scope_problems,
)
from vouch.profiles.robotics.identity import RoboticsError
from vouch.profiles.robotics._signing import attach_proof
from vouch.profiles.robotics._verify import (
    WINDOW_REQUIRED,
    check_window,
    issuer_id,
    issuer_set,
    time_ns,
    verify_robotics_credential,
)

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
DELEGATION_LEASE_TYPE = "DelegationLeaseCredential"


def build_delegation_lease(
    signer: Any,
    *,
    robot_did: str,
    lease_id: str,
    scope: Dict[str, Any],
    valid_seconds: int,
    valid_from: Optional[datetime] = None,
    parent_lease_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Build a signed DelegationLeaseCredential granting `robot_did` a bounded
    physical `scope` for a fixed window. `scope` is a physicalScope object (the
    same shape as a PhysicalCapabilityScope credentialSubject.physicalScope).
    Leases are short-lived by design, so `valid_seconds` is required. Set
    `parent_lease_id` when sub-granting from another lease.
    """
    if type(valid_seconds) is not int or valid_seconds <= 0:
        raise RoboticsError("valid_seconds must be a positive integer")
    if not lease_id:
        raise RoboticsError("lease_id is required")
    if not isinstance(scope, dict):
        raise RoboticsError("scope must be a physicalScope object")

    issued = (valid_from or datetime.now(timezone.utc)).astimezone(timezone.utc)
    subject: Dict[str, Any] = {
        "id": robot_did,
        "leaseId": lease_id,
        "physicalScope": scope,
    }
    if parent_lease_id is not None:
        subject["parentLeaseId"] = parent_lease_id

    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", DELEGATION_LEASE_TYPE],
        "issuer": signer.get_did(),
        "validFrom": _iso(issued),
        "validUntil": _iso(issued + timedelta(seconds=valid_seconds)),
        "credentialSubject": subject,
    }
    return attach_proof(credential, signer)


def verify_delegation_lease(
    credential: Dict[str, Any],
    public_key: Any,
    *,
    expected_robot: str,
    now: Optional[datetime] = None,
    parent_scope: Optional[Dict[str, Any]] = None,
    trusted_issuers: Optional[Set[str]] = None,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a DelegationLeaseCredential offline.

    Checks the issuer's proof, bound to the issuer (`public_key` is a
    ``{did: key}`` map, a resolver, or the bare key of a did:key issuer;
    with None, a did:key issuer verifies only when it is in a non-empty
    `trusted_issuers` set), that validFrom and validUntil are both present strict times with `now`
    inside them, that the lease is for `expected_robot` (required), that the
    scope is well-formed, that the issuer is in `trusted_issuers` when given,
    and (when `parent_scope` is supplied) that this lease's scope attenuates
    the parent. No network call.

    Returns:
        (ok, credentialSubject).
    """
    if not isinstance(expected_robot, str) or not expected_robot:
        raise RoboticsError("expected_robot is required")
    res = verify_robotics_credential(
        credential,
        public_key,
        DELEGATION_LEASE_TYPE,
        now=now,
        window=WINDOW_REQUIRED,
        trusted_issuers=trusted_issuers,
    )
    if not res.ok:
        return False, None
    subject = res.subject
    if subject.get("id") != expected_robot:
        return False, None
    if not isinstance(subject.get("leaseId"), str) or not subject.get("leaseId"):
        return False, None
    scope = subject.get("physicalScope")
    if not isinstance(scope, dict) or scope_problems(scope):
        return False, None
    if parent_scope is not None and not attenuates(parent_scope, scope):
        return False, None
    return True, subject


def verify_lease_chain(
    leases: List[Dict[str, Any]],
    public_keys: Any,
    *,
    expected_robot: str,
    root_issuers: Set[str],
    now: Optional[datetime] = None,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a chain of leases from a trusted root down to `expected_robot`.

    `leases` runs from the root grant to the leaf. The root must be issued by
    one of `root_issuers`. Each later lease must name the previous lease's
    leaseId as its parentLeaseId, be issued by the party the previous lease
    was granted to (its subject id), have a window inside the previous
    lease's window, and attenuate the previous lease's scope. Every lease must
    verify and be current at `now`, and the leaf must be for `expected_robot`.
    `root_issuers` must be a set of DIDs (a plain string is refused). Since
    each issuer is pinned (the roots, then each holder), did:key parties
    verify under their own keys even with `public_keys` None.

    Returns:
        (ok, leaf_subject).
    """
    roots = issuer_set(root_issuers)
    if not isinstance(leases, list) or not leases or not roots:
        return False, None
    prev: Optional[Dict[str, Any]] = None
    prev_subject: Optional[Dict[str, Any]] = None
    for i, lease in enumerate(leases):
        if not isinstance(lease, dict):
            return False, None
        holder = (lease.get("credentialSubject") or {}).get("id")
        target = expected_robot if i == len(leases) - 1 else holder
        if not isinstance(target, str) or not target:
            return False, None
        ok, subject = verify_delegation_lease(
            lease,
            public_keys,
            expected_robot=target,
            now=now,
            parent_scope=prev_subject.get("physicalScope") if prev_subject else None,
            trusted_issuers=roots if prev is None else _holder_set(prev_subject),
        )
        if not ok or subject is None:
            return False, None
        if prev is not None and prev_subject is not None:
            if subject.get("parentLeaseId") != prev_subject.get("leaseId"):
                return False, None
            if issuer_id(lease.get("issuer")) != prev_subject.get("id"):
                return False, None
            if time_ns(lease["validFrom"]) < time_ns(prev["validFrom"]):
                return False, None
            if time_ns(lease["validUntil"]) > time_ns(prev["validUntil"]):
                return False, None
        elif "parentLeaseId" in subject:
            return False, None
        prev, prev_subject = lease, subject
    return True, prev_subject


def _holder_set(subject: Optional[Dict[str, Any]]) -> frozenset:
    holder = subject.get("id") if isinstance(subject, dict) else None
    return frozenset([holder]) if isinstance(holder, str) and holder else frozenset()


def lease_permits(
    subject: Dict[str, Any],
    action: PhysicalAction,
    credential: Optional[Dict[str, Any]] = None,
    *,
    public_key: Any,
    now: Optional[datetime] = None,
    trusted_issuers: Optional[Set[str]] = None,
) -> bool:
    """
    Decide whether a verified lease permits a proposed physical action.

    The full lease `credential` is required and is verified again here
    (`public_key` and `trusted_issuers` as in :func:`verify_delegation_lease`),
    so its window is read from signed data: a copy with a re-dated
    validUntil no longer verifies. Its subject must equal `subject`, its
    window must be current at `now`, and the action must fit the lease scope.
    """
    if not isinstance(credential, dict) or not isinstance(subject, dict):
        return False
    robot = subject.get("id")
    if not isinstance(robot, str) or not robot:
        return False
    ok, verified = verify_delegation_lease(
        credential, public_key, expected_robot=robot, now=now, trusted_issuers=trusted_issuers
    )
    if not ok or verified != subject:
        return False
    if check_window(credential, WINDOW_REQUIRED, now):
        return False
    scope = subject.get("physicalScope")
    if not isinstance(scope, dict):
        return False
    return check_physical_action(scope, action).ok


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = [
    "DELEGATION_LEASE_TYPE",
    "build_delegation_lease",
    "verify_delegation_lease",
    "verify_lease_chain",
    "lease_permits",
]
