"""
Robot-to-infrastructure bounded trust: authenticate a robot to physical resources.

A robot in a warehouse, hospital, or building needs to open doors, call elevators,
dock at chargers, and operate machines. This gives it a bounded, revocable,
auditable way to do so. The infrastructure operator issues an access grant naming a
resource, the permitted operations, an optional zone, and a time window, signed by
the operator. The robot presents a signed access request for a specific operation on
a specific resource, and the resource authorizes it offline: the grant must be valid
and operator-signed, the request valid and robot-signed, the operation permitted, and
the moment inside the window. The grant plus the request is a tamper-evident,
attributable record of the access.

This is the open layer: signed grants and requests, an offline authorize decision,
shrink-only attenuation, and the audit record. Hardware-enforced actuation in the
resource and managed fleet access-policy orchestration are out of scope for the open
layer.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set

from vouch.profiles.robotics._signing import attach_proof
from vouch.profiles.robotics._verify import (
    WINDOW_FROM_REQUIRED,
    WINDOW_REQUIRED,
    now_ns,
    time_ns,
    no_key_source,
    verify_robotics_credential,
)

# How old an access request may be when the resource decides on it.
DEFAULT_MAX_REQUEST_AGE_SECONDS = 60
from vouch.profiles.robotics.identity import RoboticsError
from vouch._lifetime import check_valid_seconds

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
ACCESS_GRANT_TYPE = "InfrastructureAccessGrant"
ACCESS_REQUEST_TYPE = "InfrastructureAccessRequest"


# ---------------------------------------------------------------------------
# Access grant (operator -> robot)
# ---------------------------------------------------------------------------


def build_access_grant(
    operator_signer: Any,
    *,
    robot_did: str,
    resource: str,
    operations: List[str],
    zone: Optional[str] = None,
    valid_seconds: int,
    granted_at: Optional[datetime] = None,
) -> Dict[str, Any]:
    """
    Build a signed access grant: the infrastructure operator grants `robot_did`
    permission to perform `operations` on `resource` (optionally within `zone`) for
    `valid_seconds`. Signed by the operator.
    """
    check_valid_seconds(valid_seconds)
    if not robot_did or not resource:
        raise RoboticsError("robot_did and resource are required")
    if not operations:
        raise RoboticsError("operations must be a non-empty list")
    issued = (granted_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    subject: Dict[str, Any] = {
        "id": robot_did,
        "resource": resource,
        "operations": list(operations),
    }
    if zone is not None:
        subject["zone"] = zone

    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", ACCESS_GRANT_TYPE],
        "issuer": operator_signer.get_did(),
        "validFrom": _iso(issued),
        "validUntil": _iso(issued + timedelta(seconds=valid_seconds)),
        "credentialSubject": subject,
    }
    return attach_proof(credential, operator_signer)


def verify_access_grant(
    grant: Dict[str, Any],
    operator_public_key: Any,
    *,
    now: Optional[datetime] = None,
    trusted_operators: Optional[Set[str]] = None,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify an access grant.

    Checks the operator's proof, bound to the issuer (``operator_public_key``
    is a ``{did: key}`` map, a resolver, or the bare key of a did:key
    operator; with None, a did:key operator verifies only when it is in a
    non-empty ``trusted_operators`` set), that validFrom and validUntil are present strict protocol
    times with `now` inside them (an unparseable time fails), that the grant
    names a resource and a non-empty list of operations, and (when given)
    that the operator is in `trusted_operators`.

    Returns:
        (ok, subject).
    """
    res = verify_robotics_credential(
        grant,
        operator_public_key,
        ACCESS_GRANT_TYPE,
        now=now,
        window=WINDOW_REQUIRED,
        trusted_issuers=trusted_operators,
    )
    if not res.ok:
        return False, None
    subject = res.subject
    if not isinstance(subject.get("resource"), str) or not subject.get("resource"):
        return False, None
    ops = subject.get("operations")
    if not isinstance(ops, list) or not ops or not all(isinstance(o, str) for o in ops):
        return False, None
    return True, subject


# ---------------------------------------------------------------------------
# Access request (robot) + authorize decision (resource, offline)
# ---------------------------------------------------------------------------


def build_access_request(
    robot_signer: Any,
    *,
    robot_did: str,
    resource: str,
    operation: str,
    requested_at: Optional[datetime] = None,
    nonce: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Build a signed access request: the robot requests to perform `operation` on
    `resource`. Signed by the robot, timestamped, and carrying a one-time
    `nonce` (a fresh random value by default) so the resource can refuse a replay.
    """
    if not robot_did or not resource or not operation:
        raise RoboticsError("robot_did, resource, and operation are required")
    issued = (requested_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    subject: Dict[str, Any] = {
        "id": robot_did,
        "resource": resource,
        "operation": operation,
        "nonce": nonce or uuid.uuid4().hex,
    }
    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", ACCESS_REQUEST_TYPE],
        "issuer": robot_did,
        "validFrom": _iso(issued),
        "credentialSubject": subject,
    }
    return attach_proof(credential, robot_signer)


class AuthorizeResult:
    """The outcome of an offline access authorization: ok plus any reasons it failed."""

    def __init__(self, ok: bool, reasons: List[str]):
        self.ok = ok
        self.reasons = reasons

    def __repr__(self) -> str:
        return f"AuthorizeResult(ok={self.ok}, reasons={self.reasons})"


def authorize_access(
    grant: Dict[str, Any],
    request: Dict[str, Any],
    operator_public_key: Any,
    robot_public_key: Any,
    *,
    seen_nonces: Set[str],
    now: Optional[datetime] = None,
    max_request_age_seconds: int = DEFAULT_MAX_REQUEST_AGE_SECONDS,
    clock_skew_seconds: int = 30,
    trusted_operators: Optional[Set[str]] = None,
) -> AuthorizeResult:
    """
    Decide, offline, whether to allow the requested access.

    The grant must verify under the operator's key and be in window. The
    request must verify under the robot's key with the robot as its issuer
    (keys are ``{did: key}`` maps, resolvers, or the bare key of a did:key
    party), be no older than `max_request_age_seconds` and not from the future
    (both with `clock_skew_seconds`), and carry a nonce that is not in
    `seen_nonces` (the resource's replay cache; the nonce is added when the
    access is allowed). The grant and request must name the same robot and
    resource, and the requested operation must be permitted by the grant.
    With no operator key, the grant verifies only when its did:key operator
    is in ``trusted_operators``. With no robot key, the request verifies only
    when its issuer is the robot the verified grant names.

    Returns:
        An AuthorizeResult with the reasons for any refusal.
    """
    reasons: List[str] = []

    grant_ok, grant_subject = verify_access_grant(
        grant, operator_public_key, now=now, trusted_operators=trusted_operators
    )
    if not grant_ok:
        reasons.append("grant invalid or out of window")
        return AuthorizeResult(False, reasons)

    granted_robot = grant_subject.get("id")
    req = verify_robotics_credential(
        request,
        robot_public_key,
        ACCESS_REQUEST_TYPE,
        now=now,
        window=WINDOW_FROM_REQUIRED,
        # With no robot key, only the robot the verified grant names may sign.
        issuer_did=(
            granted_robot
            if isinstance(granted_robot, str) and no_key_source(robot_public_key)
            else None
        ),
    )
    req_subject = req.subject
    if not req.ok or req_subject is None or req_subject.get("id") != req.issuer:
        reasons.append("request invalid")
        return AuthorizeResult(False, reasons)
    issued = time_ns(request.get("validFrom"))
    try:
        current = now_ns(now)
    except Exception:  # noqa: BLE001
        return AuthorizeResult(False, ["now is not acceptable"])
    second = 1_000_000_000
    if issued is None or issued > current + clock_skew_seconds * second:
        reasons.append("request is dated in the future")
    elif current - issued > (max_request_age_seconds + clock_skew_seconds) * second:
        reasons.append("request is too old")
    nonce = req_subject.get("nonce")
    if not isinstance(nonce, str) or not nonce:
        reasons.append("request carries no nonce")
    elif nonce in seen_nonces:
        reasons.append("request was already used (replay)")
    if reasons:
        return AuthorizeResult(False, reasons)

    if grant_subject.get("id") != req_subject.get("id"):
        reasons.append("grant and request name different robots")
    if grant_subject.get("resource") != req_subject.get("resource"):
        reasons.append("grant and request name different resources")
    if req_subject.get("operation") not in (grant_subject.get("operations") or []):
        reasons.append("operation not permitted by the grant")

    if not reasons:
        seen_nonces.add(nonce)
    return AuthorizeResult(not reasons, reasons)


# ---------------------------------------------------------------------------
# Attenuation (a sub-grant may only narrow)
# ---------------------------------------------------------------------------


def attenuates_grant(
    parent: Dict[str, Any],
    child: Dict[str, Any],
) -> bool:
    """
    Return True if `child` is a valid attenuation of `parent`: the same resource, a
    subset of the operations, and the same zone (or the parent had no zone). A
    sub-grant may only narrow, never widen, the access it inherits.
    """
    p = parent.get("credentialSubject") or {}
    c = child.get("credentialSubject") or {}
    if p.get("resource") != c.get("resource"):
        return False
    if not set(c.get("operations") or []).issubset(set(p.get("operations") or [])):
        return False
    if p.get("zone") is not None and c.get("zone") != p.get("zone"):
        return False
    return True


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = [
    "ACCESS_GRANT_TYPE",
    "ACCESS_REQUEST_TYPE",
    "AuthorizeResult",
    "build_access_grant",
    "verify_access_grant",
    "build_access_request",
    "authorize_access",
    "attenuates_grant",
]
