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
from typing import Any, Dict, List, Mapping, Optional, Set

from vouch.profiles.robotics import _core
from vouch.profiles.robotics.capability import PhysicalAction, scope_problems
from vouch.profiles.robotics.identity import RoboticsError
from vouch.profiles.robotics._verify import issuer_set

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
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Build a signed DelegationLeaseCredential granting `robot_did` a bounded
    physical `scope` for a fixed window. `scope` is a physicalScope object (the
    same shape as a PhysicalCapabilityScope credentialSubject.physicalScope).
    Leases are short-lived by design, so `valid_seconds` is required. Set
    `parent_lease_id` when sub-granting from another lease.

    ``post_quantum`` (True by default) signs the lease with two proofs, the
    Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(signer, post_quantum)
    if type(valid_seconds) is not int or valid_seconds <= 0:
        raise RoboticsError("valid_seconds must be a positive integer")
    if not lease_id:
        raise RoboticsError("lease_id is required")
    if not isinstance(scope, dict):
        raise RoboticsError("scope must be a physicalScope object")
    problems = scope_problems(scope)
    if problems:
        raise RoboticsError("; ".join(problems))
    issued = (valid_from or datetime.now(timezone.utc)).astimezone(timezone.utc)
    params = {
        "issuerDid": signer.get_did(),
        "robotDid": robot_did,
        "leaseId": lease_id,
        "scope": scope,
        "parentLeaseId": parent_lease_id,
        "validFrom": _iso(issued),
        "validUntil": _iso(issued + timedelta(seconds=valid_seconds)),
    }
    return _core.call(
        "build_delegation_lease", {"signerSeed": _core.seed_of(signer), "params": {**params, **how}}
    )


def verify_delegation_lease(
    credential: Dict[str, Any],
    public_key: Any,
    *,
    expected_robot: str,
    now: Optional[datetime] = None,
    parent_scope: Optional[Dict[str, Any]] = None,
    trusted_issuers: Optional[Set[str]] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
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

    The lease must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the issuer's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone,
    unless the issuer's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, credentialSubject).
    """
    if not isinstance(expected_robot, str) or not expected_robot:
        raise RoboticsError("expected_robot is required")
    trusted = _core.trusted_list(trusted_issuers)
    if trusted is _core.NOT_A_SET:
        return False, None
    subject = _core.verify_params(
        "verify_delegation_lease_params",
        credential,
        public_key,
        {"expectedRobot": expected_robot, "parentScope": parent_scope, "trustedIssuers": trusted},
        now,
        mldsa_keys=mldsa_keys,
        require_post_quantum=require_post_quantum,
    )
    if not isinstance(subject, dict):
        return False, None
    return True, subject


def verify_lease_chain(
    leases: List[Dict[str, Any]],
    public_keys: Any,
    *,
    expected_robot: str,
    root_issuers: Set[str],
    now: Optional[datetime] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a chain of sub-granted leases, root first, against `expected_robot`.

    `leases` runs from the root grant to the leaf. The root must be issued by
    one of `root_issuers`. Each later lease must name the previous lease's
    leaseId as its parentLeaseId, be issued by the party the previous lease
    was granted to (its subject id), have a window inside the previous
    lease's window, and attenuate the previous lease's scope. Every lease must
    verify at `now`, and the leaf must be granted to `expected_robot`.

    `root_issuers` must be a set of DIDs (a plain string is refused). Since
    each issuer is pinned (the roots, then each holder), did:key parties
    verify under their own keys with `public_keys` None.

    Every lease must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives each issuer's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone,
    unless that issuer's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, leaf_subject).
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    roots = issuer_set(root_issuers)
    if not isinstance(leases, list) or not leases or not roots:
        return False, None
    if not isinstance(expected_robot, str) or not expected_robot:
        return False, None
    keys = _core.key_map(public_keys, _core.issuers_of(leases))
    res = _core.check(
        "verify_lease_chain",
        {
            "params": {
                "leases": leases,
                "publicKeys": keys,
                "rootIssuers": sorted(roots),
                "expectedRobot": expected_robot,
            },
            **rule,
        },
        now,
    )
    if not isinstance(res, dict) or not res.get("ok"):
        return False, None
    return True, res["leaf"]


def lease_permits(
    subject: Dict[str, Any],
    action: PhysicalAction,
    credential: Optional[Dict[str, Any]] = None,
    *,
    public_key: Any,
    now: Optional[datetime] = None,
    trusted_issuers: Optional[Set[str]] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> bool:
    """
    True only if a verified, currently valid lease permits `action`.

    The full lease `credential` is required and is verified again here
    (`public_key` and `trusted_issuers` as in :func:`verify_delegation_lease`),
    so its window is read from signed data: a copy with a re-dated
    validUntil no longer verifies. Its subject must equal `subject`, its
    window must contain `now`, and the action must fall inside its scope.

    The lease must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the issuer's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone,
    unless the issuer's ML-DSA key is in ``mldsa_keys``.
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    if not isinstance(credential, dict) or not isinstance(subject, dict):
        return False
    trusted = _core.trusted_list(trusted_issuers)
    if trusted is _core.NOT_A_SET:
        return False
    request = _core.action_json(action)
    if request is None:
        return False
    keys = _core.key_map(public_key, _core.issuers_of([credential]))
    if not keys and not _no_keys(public_key):
        return False
    return (
        _core.check(
            "lease_permits",
            {
                "params": {
                    "subject": subject,
                    "action": request,
                    "credential": credential,
                    "publicKeys": None if _no_keys(public_key) else keys,
                    "trustedIssuers": trusted,
                },
                **rule,
            },
            now,
        )
        is True
    )


def _no_keys(keys: Any) -> bool:
    from vouch.profiles.robotics._verify import no_key_source

    return no_key_source(keys)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = [
    "DELEGATION_LEASE_TYPE",
    "build_delegation_lease",
    "verify_delegation_lease",
    "verify_lease_chain",
    "lease_permits",
]
