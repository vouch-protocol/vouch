"""
Ephemeris-scoped delegation authority (PAD-109).

A delegation lease bounded by a wall-clock window (PAD-076) assumes the holder
knows the current time. A node out of contact for a long period may have a drifted
or reset clock. This module expresses a grant's validity as a *geometric predicate*
over the holder's own navigation state — a bounding sphere, an axis-aligned box, or
an altitude band — evaluated offline by the holder against its measured position.
Authority is tied to *where the vehicle is*, which a disconnected node can decide
from onboard navigation, rather than to a clock it cannot trust.

Regions nest shrink-only: a sub-grant may only intersect (never enlarge) the
inherited region, so authority attenuates across regions down a chain, mirroring
the physical-scope attenuation of the delegation lease.

Region schema (credentialSubject.region):

  {"type": "sphere", "centerM": [x, y, z], "radiusM": <number>}
  {"type": "box",    "minM": [x, y, z], "maxM": [x, y, z]}
  {"type": "altitudeBand", "minM": <number>, "maxM": <number>}   # altitude = z

A region with a member its type does not define is refused: a misspelt bound
would otherwise limit nothing. A grant's physicalScope, when present, follows
the physical scope rules: a member the check does not know, or no limit at
all, means the grant permits nothing.

Positions are in one shared metric frame (meters); the caller is responsible for
using a consistent frame across the grant and the navigation solution.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from vouch.profiles.robotics.identity import RoboticsError
from vouch._corecall import message
from vouch.profiles.robotics import _core
from vouch.profiles.robotics.capability import scope_problems

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
GEOSCOPED_GRANT_TYPE = "EphemerisScopedGrantCredential"

Vec3 = Sequence[float]


def _region(name: str, params: Dict[str, Any]) -> bool:
    """A region predicate on the core; malformed input raises RoboticsError."""
    try:
        return _core.call(name, {"params": params}) is True
    except (_core.CoreError, TypeError, ValueError) as exc:
        raise RoboticsError(message(exc)) from None


def _vec(x: Any, name: str) -> "List[float]":
    if not isinstance(x, (list, tuple)) or len(x) != 3:
        raise RoboticsError(f"{name} must be a 3-vector [x, y, z] in meters")
    return list(x)


def region_contains(region: Dict[str, Any], position: Vec3) -> bool:
    """True if `position` lies inside the region predicate."""
    if not isinstance(region, dict):
        raise RoboticsError("region must be an object")
    return _region("region_contains", {"region": region, "position": _vec(position, "position")})


def region_attenuates(parent: Dict[str, Any], child: Dict[str, Any]) -> bool:
    """
    True if `child` is fully contained in `parent` (a valid shrink-only
    sub-region). Supported for matching region types; a type mismatch is not a
    valid attenuation and returns False.
    """
    if not isinstance(parent, dict) or not isinstance(child, dict):
        raise RoboticsError("regions must be objects")
    return _region("region_attenuates", {"parent": parent, "child": child})


def build_geoscoped_grant(
    signer: Any,
    *,
    holder_did: str,
    grant_id: str,
    region: Dict[str, Any],
    valid_seconds: int,
    physical_scope: Optional[Dict[str, Any]] = None,
    parent_grant_id: Optional[str] = None,
    valid_from: Optional[datetime] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Build a signed EphemerisScopedGrantCredential granting `holder_did` authority
    valid only while its navigation state satisfies `region`, and only for
    `valid_seconds` from `valid_from` (default now). Authority tied to a place
    also ends in time, so `valid_seconds` is required. Optionally bounded by a
    `physical_scope` (same shape as a lease scope). Set `parent_grant_id` when
    sub-granting.

    ``post_quantum`` (True by default) signs the grant with two proofs, the
    Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(signer, post_quantum)
    if not grant_id:
        raise RoboticsError("grant_id is required")
    if isinstance(valid_seconds, bool) or not isinstance(valid_seconds, int) or valid_seconds <= 0:
        raise RoboticsError("valid_seconds must be a positive whole number of seconds")
    # Validate the region shape up front (raises on malformed input).
    region_contains(region, [0.0, 0.0, 0.0])
    if physical_scope is not None:
        if not isinstance(physical_scope, dict):
            raise RoboticsError("physical_scope must be a physicalScope object")
        problems = scope_problems(physical_scope)
        if problems:
            raise RoboticsError("; ".join(problems))
    return _core.call(
        "build_geoscoped_grant",
        {
            "seed": _core.seed_of(signer),
            "params": {
                "issuerDid": signer.get_did(),
                "holderDid": holder_did,
                "grantId": grant_id,
                "region": region,
                "physicalScope": physical_scope,
                "parentGrantId": parent_grant_id,
                "validSeconds": valid_seconds,
                **({"created": _iso(valid_from)} if valid_from is not None else {}),
                **how,
            },
        },
    )


def verify_geoscoped_grant(
    credential: Dict[str, Any],
    public_key: Any,
    *,
    parent_region: Optional[Dict[str, Any]] = None,
    now: Optional[datetime] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "Tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify an EphemerisScopedGrantCredential offline: the issuer's proof, bound
    to the issuer (``public_key`` is a ``{did: key}`` map, a resolver, or the bare
    key of a did:key issuer), its validity window at ``now`` (a grant with no
    ``validUntil`` is refused), a credentialSubject with no member besides
    id, grantId, region, physicalScope and parentGrantId, and (when
    `parent_region` is supplied) that this grant's region lies inside it.
    Does NOT evaluate holder position; call `geoscope_permits` at each
    action. Returns (ok, credentialSubject). No network call.

    The grant must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the issuer's ML-DSA key.
    ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless
    the issuer's ML-DSA key is in ``mldsa_keys``.
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    subject = _core.check(
        "verify_geoscoped_grant",
        {
            "params": {
                "credential": credential,
                "publicKeys": _core.key_map(public_key, _core.issuers_of([credential])),
                "parentRegion": parent_region,
            },
            **rule,
        },
        now,
    )
    if not isinstance(subject, dict):
        return False, None
    return True, subject


def verify_geoscoped_sub_grant(
    credential: Dict[str, Any],
    parent: Dict[str, Any],
    *,
    root_keys: Any,
    holder_keys: Any = None,
    now: Optional[datetime] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "Tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a geoscoped sub-grant against its parent grant credential
    (`parent`, the signed parent grant).

    Two key sources, for two different jobs:

    - `root_keys` holds the parties you trust to issue a root grant. The
      parent must verify under it and must be a root grant itself (no
      parentGrantId of its own). Only the parent's issuer is looked up in it.
    - `holder_keys` (optional) holds the key of the party the parent grants
      to (its credentialSubject id). A did:key holder needs no entry: its key
      is inside its DID. A holder key is never used to check a root grant.

    The sub-grant must be signed by the parent's issuer or by the parent's
    holder. It must name the parent's grantId as its parentGrantId (with a
    grantId of its own), end no later than the parent, sit inside the
    parent's region, and, when the parent carries a physicalScope, carry one
    that is no broader (see
    :func:`vouch.profiles.robotics.capability.attenuates`).
    Returns (ok, credentialSubject). No network call.

    The sub-grant and its parent each must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives their issuer's ML-DSA key.
    ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless
    their issuer's ML-DSA key is in ``mldsa_keys``.
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    if not isinstance(credential, dict) or not isinstance(parent, dict):
        return False, None
    params: Dict[str, Any] = {
        "credential": credential,
        "parent": parent,
        "rootKeys": _core.key_map(root_keys, _core.issuers_of([parent])),
    }
    if holder_keys is not None:
        params["holderKeys"] = _core.key_map(holder_keys, _core.issuers_of([credential]))
    subject = _core.check("verify_geoscoped_sub_grant", {"params": params, **rule}, now)
    if not isinstance(subject, dict):
        return False, None
    return True, subject


def geoscope_permits(subject: Dict[str, Any], position: Vec3) -> bool:
    """
    Decide whether a verified geoscoped grant permits action at `position`: the
    holder's navigation state must satisfy the grant's region, and any
    physicalScope the grant carries must be one the scope check can read in
    full.
    """
    if not isinstance(subject, dict) or not isinstance(position, (list, tuple)):
        return False
    return (
        _core.check(
            "geoscope_permits", {"params": {"subject": subject, "position": list(position)}}
        )
        is True
    )


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = [
    "GEOSCOPED_GRANT_TYPE",
    "region_contains",
    "region_attenuates",
    "build_geoscoped_grant",
    "verify_geoscoped_grant",
    "verify_geoscoped_sub_grant",
    "geoscope_permits",
]
