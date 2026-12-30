"""
Robot-to-infrastructure bounded trust: authenticate a robot to physical resources.

A robot in a warehouse, hospital, or building needs to open doors, call elevators,
dock at chargers, and operate machines. This gives it a bounded, revocable,
auditable way to do so. The infrastructure operator issues an access grant naming a
resource, the permitted operations, an optional zone, and a time window, signed by
the operator. The robot presents a signed access request for a specific operation on
a specific resource (from a named zone, when the grant has one), and the resource
authorizes it offline: the grant must be valid and operator-signed, the request
valid and robot-signed, the operation permitted, the zone the same as the grant's,
and the moment inside the window. The grant plus the request is a tamper-evident,
attributable record of the access.

This is the open layer: signed grants and requests, an offline authorize decision,
shrink-only attenuation, and the audit record. Hardware-enforced actuation in the
resource and managed fleet access-policy orchestration are out of scope for the open
layer.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional, Set

from vouch.profiles.robotics import _core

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
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Build a signed access grant: the infrastructure operator grants `robot_did`
    permission to perform `operations` on `resource` (optionally within `zone`) for
    `valid_seconds`. Signed by the operator. A grant with a zone authorizes only
    a request that names that same zone (see :func:`build_access_request`).

    ``post_quantum`` (True by default) signs the grant with two proofs, the
    Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(operator_signer, post_quantum)
    check_valid_seconds(valid_seconds)
    if not robot_did or not resource:
        raise RoboticsError("robot_did and resource are required")
    if not operations:
        raise RoboticsError("operations must be a non-empty list")
    if zone is not None and (not isinstance(zone, str) or not zone):
        raise RoboticsError("zone must be a non-empty string")
    issued = (granted_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    params = {
        "operatorDid": operator_signer.get_did(),
        "robotDid": robot_did,
        "resource": resource,
        "operations": list(operations),
        "zone": zone,
        "grantedAt": _iso(issued),
        "validUntil": _iso(issued + timedelta(seconds=valid_seconds)),
    }
    return _core.call(
        "build_access_grant",
        {"operatorSeed": _core.seed_of(operator_signer), "params": {**params, **how}},
    )


def verify_access_grant(
    grant: Dict[str, Any],
    operator_public_key: Any,
    *,
    now: Optional[datetime] = None,
    trusted_operators: Optional[Set[str]] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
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

    The grant must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the operator's
    ML-DSA key. ``require_post_quantum=False`` accepts the Ed25519 proof
    alone, unless the operator's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, subject).
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    trusted = _core.trusted_list(trusted_operators)
    if trusted is _core.NOT_A_SET:
        return False, None
    key = _core.issuer_key(grant, operator_public_key)
    if key is None:
        return False, None
    try:
        now_req = _core.now_field(now)
    except ValueError:
        return False, None
    subject = _core.check(
        "verify_access_grant",
        {
            "credential": {
                "grant": grant,
                "operatorDid": key[1],
                "trustedOperators": trusted,
                **now_req,
            },
            "operatorPublicKey": key[0],
            **rule,
        },
    )
    if not isinstance(subject, dict):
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
    zone: Optional[str] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Build a signed access request: the robot requests to perform `operation` on
    `resource`. Signed by the robot, timestamped, and carrying a one-time
    `nonce` (a fresh random value by default) so the resource can refuse a replay.
    `zone` is the zone the robot is in: a grant limited to a zone authorizes
    only a request that names that same zone.

    ``post_quantum`` (True by default) signs the request with two proofs,
    the Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA
    key. ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(robot_signer, post_quantum)
    if not robot_did or not resource or not operation:
        raise RoboticsError("robot_did, resource, and operation are required")
    if zone is not None and (not isinstance(zone, str) or not zone):
        raise RoboticsError("zone must be a non-empty string")
    issued = (requested_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    params = {
        "robotDid": robot_did,
        "resource": resource,
        "operation": operation,
        "requestedAt": _iso(issued),
        "nonce": nonce or uuid.uuid4().hex,
    }
    if zone is not None:
        params["zone"] = zone
    return _core.call(
        "build_access_request",
        {"robotSeed": _core.seed_of(robot_signer), "params": {**params, **how}},
    )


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
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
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
    resource, and the requested operation must be permitted by the grant. A
    grant limited to a zone needs a request that names that same zone; a
    request that names no zone is refused. With no operator key, the grant verifies only when its did:key operator
    is in ``trusted_operators``. With no robot key, the request verifies only
    when its issuer is the robot the verified grant names.

    The grant and the request must carry two proofs, Ed25519 and ML-DSA, by
    default: ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives each
    signer's ML-DSA key. ``require_post_quantum=False`` accepts the Ed25519
    proof alone, unless that signer's ML-DSA key is in ``mldsa_keys``.

    Returns:
        An AuthorizeResult with the reasons for any refusal.
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    trusted = _core.trusted_list(trusted_operators)
    if trusted is _core.NOT_A_SET:
        return AuthorizeResult(False, ["grant invalid or out of window"])
    if not isinstance(grant, dict) or not isinstance(request, dict):
        return AuthorizeResult(False, ["grant invalid or out of window"])
    operator = _core.issuer_key(grant, operator_public_key)
    if operator is None:
        return AuthorizeResult(False, ["grant invalid or out of window"])
    robot = _core.issuer_key(request, robot_public_key)
    if robot is None:
        return AuthorizeResult(False, ["request invalid"])
    robot_did = robot[1]
    if not robot[0]:
        # With no robot key, only the robot the grant names may sign.
        granted = grant.get("credentialSubject")
        named = granted.get("id") if isinstance(granted, dict) else None
        robot_did = named if isinstance(named, str) else None
    try:
        now_req = _core.now_field(now)
    except ValueError:
        return AuthorizeResult(False, ["now is not acceptable"])
    res = _core.check(
        "authorize_access",
        {
            "operatorPublicKey": operator[0],
            "robotPublicKey": robot[0],
            **rule,
            "params": {
                "grant": grant,
                "request": request,
                "operatorDid": operator[1],
                "robotDid": robot_did,
                "seenNonces": sorted(n for n in seen_nonces if isinstance(n, str)),
                "trustedOperators": trusted,
                "maxRequestAgeSeconds": max_request_age_seconds,
                "clockSkewSeconds": clock_skew_seconds,
                **now_req,
            },
        },
    )
    if not isinstance(res, dict):
        return AuthorizeResult(False, ["grant invalid or out of window"])
    if res["ok"] and isinstance(res.get("nonce"), str):
        seen_nonces.add(res["nonce"])
    return AuthorizeResult(bool(res["ok"]), list(res["reasons"]))


# ---------------------------------------------------------------------------
# Attenuation (a sub-grant may only narrow)
# ---------------------------------------------------------------------------


def attenuates_grant(
    parent: Dict[str, Any],
    child: Dict[str, Any],
) -> bool:
    """
    Return True if `child` is a valid attenuation of `parent`: the same resource, a
    subset of the operations, and the same zone (or the parent had no zone).
    Both must be grant credentials whose credentialSubject names a resource
    and a list of string operations (the child's not empty). A zone that is
    present but not a non-empty string is never an attenuation. A sub-grant
    may only narrow, never widen, the access it inherits.
    """
    if not isinstance(parent, dict) or not isinstance(child, dict):
        return False
    res = _core.check("attenuates_grant", {"params": {"parent": parent, "child": child}})
    return isinstance(res, dict) and res.get("ok") is True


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
