"""
Operating-domain (ODD) conformance for robots.

An autonomous robot is certified to operate inside an operational design domain:
the zones it may work in, a speed regime, the environmental conditions it is rated
for, and the hours it may run. Acting outside that domain is where certification
stops applying and where incidents cluster. This module lets an operator certify a
robot's operating domain as a signed credential, lets the robot self-sign that it
stayed inside the domain over an interval, and provides a deterministic check that
compares observed operating parameters against the certified domain, so operating
out of domain is detectable and attributable.

An operating-domain credential names the allowed zones, a maximum speed, condition
bounds (for example a maximum wind speed and a minimum visibility), and the time
windows the robot is rated for, signed by the operator. An ODD conformance
attestation reports the parameters the robot observed over an interval and whether
they stayed inside the domain, signed by the robot.

This is the open layer: the signed domain credential, the conformance attestation,
and the deterministic in-domain check. Real-time prediction of an imminent
out-of-domain excursion and automatic safe-stop enforcement are out of scope for
the open layer.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional, Set

from vouch.profiles.robotics import _core
from vouch.profiles.robotics.identity import RoboticsError
from vouch._lifetime import check_valid_seconds

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
OPERATING_DOMAIN_TYPE = "OperatingDomainCredential"
ODD_CONFORMANCE_TYPE = "ODDConformanceAttestation"


@dataclass
class ODDResult:
    ok: bool
    reasons: List[str] = field(default_factory=list)


def build_odd_credential(
    operator_signer: Any,
    *,
    robot_did: str,
    allowed_zones: Optional[List[str]] = None,
    max_speed_mps: Optional[float] = None,
    conditions: Optional[Dict[str, float]] = None,
    time_windows: Optional[List[Dict[str, str]]] = None,
    valid_seconds: Optional[int] = None,
    valid_from: Optional[datetime] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Build a signed OperatingDomainCredential: the operator certifies `robot_did` to
    operate within the given domain. `conditions` carries upper or lower bounds keyed
    by name (for example maxWindMps or minVisibilityM). Signed by the operator.

    ``post_quantum`` (True by default) signs the credential with two proofs,
    the Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone. Raises ValueError
    when the signer holds no ML-DSA key (add one, or pass
    ``post_quantum=False``).
    """
    how = _core.signing_params(operator_signer, post_quantum)
    check_valid_seconds(valid_seconds)
    if not robot_did:
        raise RoboticsError("robot_did is required")
    domain: Dict[str, Any] = {}
    if allowed_zones is not None:
        domain["allowedZones"] = list(allowed_zones)
    if max_speed_mps is not None:
        domain["maxSpeedMps"] = max_speed_mps
    if conditions is not None:
        domain["conditions"] = dict(conditions)
    if time_windows is not None:
        domain["timeWindows"] = list(time_windows)
    issued = (valid_from or datetime.now(timezone.utc)).astimezone(timezone.utc)
    params: Dict[str, Any] = {
        "operatorDid": operator_signer.get_did(),
        "robotDid": robot_did,
        "domain": domain,
        "validFrom": _iso(issued),
    }
    if valid_seconds is not None:
        params["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return _core.call(
        "build_odd_credential",
        {"operatorSeed": _core.seed_of(operator_signer), "params": {**params, **how}},
    )


def verify_odd_credential(
    credential: Dict[str, Any],
    operator_public_key: Any,
    *,
    robot_did: Optional[str] = None,
    trusted_operators: Optional[Set[str]] = None,
    now: Optional[datetime] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify an OperatingDomainCredential.

    Checks the operator's proof, bound to the issuer
    (``operator_public_key`` is a ``{did: key}`` map, a resolver, or the bare
    key of a did:key operator), the validity window at ``now``, and, when
    given, that it certifies `robot_did` and comes from one of
    `trusted_operators`.

    The credential must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the operator's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless
    the operator's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, operatingDomain).
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    trusted = _core.trusted_list(trusted_operators)
    if trusted is _core.NOT_A_SET:
        return False, None
    res = _core.check(
        "verify_odd_credential",
        {
            "params": {
                "credential": credential,
                "publicKeys": _core.key_map(operator_public_key, _core.issuers_of([credential])),
                "robotDid": robot_did,
                "trustedOperators": trusted,
            },
            **rule,
        },
        now,
    )
    if not isinstance(res, dict) or not res.get("ok"):
        return False, None
    return True, res["domain"]


# The domain dimensions check_in_domain evaluates. Anything else is refused.
ODD_DIMENSIONS = frozenset({"maxSpeedMps", "allowedZones", "conditions", "timeWindows"})


def check_in_domain(domain: Dict[str, Any], observed: Dict[str, Any]) -> ODDResult:
    """
    Check observed operating parameters against a certified domain.

    `observed` may carry maxSpeedMps, zones (a list visited), conditions
    (observed values keyed by the same names), and timeHm ("HH:MM"). A
    condition key named max followed by an uppercase letter, a digit or ``_``
    (maxWindMps) is an upper bound, and min by the same rule (minVisibilityM)
    a lower bound.

    Every dimension the domain constrains must be observed: a constrained
    dimension with no observation is out of domain (``not_observed``), never
    skipped. A domain or observation value that is malformed (not a finite
    number, not a list of strings, not a strict HH:MM, a condition key that is
    neither, such as minutesAloft) is out of domain too. An empty observed zone list
    counts as not observed. An empty time-window list allows no time. An absent domain dimension is unconstrained, but a domain
    must limit at least one thing: an empty domain is out of domain.

    A domain dimension this checker does not know (for example a misspelt
    ``maxSpeedMPS`` or a ``maxPayloadKg`` it cannot measure) is out of domain
    (``unknown_dimension``): a limit that is silently ignored limits nothing.
    """
    if not isinstance(domain, dict) or not isinstance(observed, dict):
        return ODDResult(ok=False, reasons=["malformed: domain and observed must be objects"])
    try:
        res = _core.call("check_in_domain", {"params": {"domain": domain, "observed": observed}})
    except (TypeError, ValueError):
        # A value with no JSON form (NaN, infinity, bytes) is malformed.
        return ODDResult(ok=False, reasons=["malformed: a domain or observed value is not JSON"])
    return ODDResult(ok=bool(res["ok"]), reasons=list(res["reasons"]))


def build_odd_conformance(
    robot_signer: Any,
    *,
    robot_did: str,
    domain: Dict[str, Any],
    observed: Dict[str, Any],
    interval_index: int,
    attested_at: Optional[datetime] = None,
    valid_seconds: Optional[int] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Build a signed ODDConformanceAttestation: the robot reports the `observed`
    operating parameters over interval `interval_index` and whether they stayed
    inside `domain`. The in-domain verdict is computed here and carried in the
    attestation. Signed by the robot.

    ``post_quantum`` (True by default) signs the attestation with two proofs,
    the Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone. Raises ValueError
    when the signer holds no ML-DSA key (add one, or pass
    ``post_quantum=False``).
    """
    how = _core.signing_params(robot_signer, post_quantum)
    check_valid_seconds(valid_seconds)
    if not robot_did:
        raise RoboticsError("robot_did is required")
    issued = (attested_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    params: Dict[str, Any] = {
        "robotDid": robot_did,
        "domain": domain,
        "observed": dict(observed),
        "intervalIndex": interval_index,
        "validFrom": _iso(issued),
    }
    if valid_seconds is not None:
        params["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return _core.call(
        "build_odd_conformance",
        {"robotSeed": _core.seed_of(robot_signer), "params": {**params, **how}},
    )


def verify_odd_conformance(
    credential: Dict[str, Any],
    robot_public_key: Any,
    *,
    domain: Dict[str, Any],
    now: Optional[datetime] = None,
    robot_did: Optional[str] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify an ODDConformanceAttestation.

    `domain` (the certified operating domain, normally from a verified
    OperatingDomainCredential) is required: without it the robot's own
    `inDomain` verdict would be taken on trust.

    Checks the robot's proof, bound to the robot as issuer (it must also be
    ``credentialSubject.id``), the validity window at ``now`` and, when
    `domain` is supplied, that recomputing the in-domain check over the
    attested observations reproduces the attested `inDomain` verdict, so the
    robot cannot claim it stayed in domain when its own reported
    observations say otherwise.

    The attestation must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the robot's ML-DSA key.
    ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless the
    robot's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, subject).
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    if not isinstance(domain, dict):
        return False, None
    keys = _core.key_map(robot_public_key, _core.issuers_of([credential]), issuer_did=robot_did)
    res = _core.check(
        "verify_odd_conformance",
        {"params": {"credential": credential, "publicKeys": keys, "domain": domain}, **rule},
        now,
    )
    if not isinstance(res, dict) or not res.get("ok"):
        return False, None
    return True, res["subject"]


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = [
    "OPERATING_DOMAIN_TYPE",
    "ODD_CONFORMANCE_TYPE",
    "ODD_DIMENSIONS",
    "ODDResult",
    "build_odd_credential",
    "verify_odd_credential",
    "check_in_domain",
    "build_odd_conformance",
    "verify_odd_conformance",
]
