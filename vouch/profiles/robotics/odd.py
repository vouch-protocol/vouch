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
from typing import Any, Dict, List, Optional, Set

from vouch.profiles.robotics._signing import attach_proof
from vouch.profiles.robotics.capability import (
    finite_number,
    parse_hm,
    parse_windows,
    parse_zones,
    valid_cap,
)
from vouch.profiles.robotics._verify import WINDOW_FROM_REQUIRED, verify_robotics_credential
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
) -> Dict[str, Any]:
    """
    Build a signed OperatingDomainCredential: the operator certifies `robot_did` to
    operate within the given domain. `conditions` carries upper or lower bounds keyed
    by name (for example maxWindMps or minVisibilityM). Signed by the operator.
    """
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
    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", OPERATING_DOMAIN_TYPE],
        "issuer": operator_signer.get_did(),
        "validFrom": _iso(issued),
        "credentialSubject": {"id": robot_did, "operatingDomain": domain},
    }
    if valid_seconds is not None:
        credential["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return attach_proof(credential, operator_signer)


def verify_odd_credential(
    credential: Dict[str, Any],
    operator_public_key: Any,
    *,
    robot_did: Optional[str] = None,
    trusted_operators: Optional[Set[str]] = None,
    now: Optional[datetime] = None,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify an OperatingDomainCredential.

    Checks the operator's proof, bound to the issuer
    (``operator_public_key`` is a ``{did: key}`` map, a resolver, or the bare
    key of a did:key operator), the validity window at ``now``, and, when
    given, that it certifies `robot_did` and comes from one of
    `trusted_operators`.

    Returns:
        (ok, operatingDomain).
    """
    res = verify_robotics_credential(
        credential,
        operator_public_key,
        OPERATING_DOMAIN_TYPE,
        now=now,
        window=WINDOW_FROM_REQUIRED,
        trusted_issuers=trusted_operators,
    )
    if not res.ok:
        return False, None
    subject = res.subject
    if robot_did is not None and subject.get("id") != robot_did:
        return False, None
    domain = subject.get("operatingDomain")
    if domain is None:
        domain = {}
    if not isinstance(domain, dict):
        return False, None
    return True, domain


# The domain dimensions check_in_domain evaluates. Anything else is refused.
ODD_DIMENSIONS = frozenset({"maxSpeedMps", "allowedZones", "conditions", "timeWindows"})


def check_in_domain(domain: Dict[str, Any], observed: Dict[str, Any]) -> ODDResult:
    """
    Check observed operating parameters against a certified domain.

    `observed` may carry maxSpeedMps, zones (a list visited), conditions
    (observed values keyed by the same names), and timeHm ("HH:MM"). A
    condition key prefixed max* is an upper bound, min* a lower bound.

    Every dimension the domain constrains must be observed: a constrained
    dimension with no observation is out of domain (``not_observed``), never
    skipped. A domain or observation value that is malformed (not a finite
    number, not a list of strings, not a strict HH:MM, a condition key that is
    neither max* nor min*) is out of domain too. An empty time-window list
    allows no time. An absent domain dimension is unconstrained.

    A domain dimension this checker does not know (for example a misspelt
    ``maxSpeedMPS`` or a ``maxPayloadKg`` it cannot measure) is out of domain
    (``unknown_dimension``): a limit that is silently ignored limits nothing.
    """
    if not isinstance(domain, dict) or not isinstance(observed, dict):
        return ODDResult(ok=False, reasons=["malformed: domain and observed must be objects"])
    reasons: List[str] = []
    for key in sorted((k for k in domain if k not in ODD_DIMENSIONS), key=str):
        reasons.append(f"unknown_dimension: {key}")

    if "maxSpeedMps" in domain:
        cap, val = domain["maxSpeedMps"], observed.get("maxSpeedMps")
        if not valid_cap(cap):
            reasons.append("domain_malformed: maxSpeedMps")
        elif val is None:
            reasons.append("not_observed: maxSpeedMps")
        elif not valid_cap(val):
            reasons.append("observed_malformed: maxSpeedMps")
        elif val > cap:
            reasons.append(f"speed_out_of_domain: {val} > {cap}")

    if "allowedZones" in domain:
        allowed = parse_zones(domain["allowedZones"])
        zones = observed.get("zones")
        if allowed is None:
            reasons.append("domain_malformed: allowedZones")
        elif zones is None:
            reasons.append("not_observed: zones")
        elif parse_zones(zones) is None:
            reasons.append("observed_malformed: zones")
        else:
            outside = [z for z in zones if z not in set(allowed)]
            if outside:
                reasons.append(f"zone_out_of_domain: {outside}")

    if "conditions" in domain:
        bounds = domain["conditions"]
        seen = observed.get("conditions")
        if not isinstance(bounds, dict):
            reasons.append("domain_malformed: conditions")
        elif not isinstance(seen, dict):
            reasons.append("not_observed: conditions")
        else:
            for key, bound in bounds.items():
                if not isinstance(key, str) or not (key.startswith("max") or key.startswith("min")):
                    reasons.append(f"domain_malformed: condition {key!r}")
                    continue
                if not finite_number(bound):
                    reasons.append(f"domain_malformed: condition {key}")
                    continue
                val = seen.get(key)
                if val is None:
                    reasons.append(f"not_observed: condition {key}")
                elif not finite_number(val):
                    reasons.append(f"observed_malformed: condition {key}")
                elif key.startswith("max") and val > bound:
                    reasons.append(f"condition_out_of_domain: {key} {val} > {bound}")
                elif key.startswith("min") and val < bound:
                    reasons.append(f"condition_out_of_domain: {key} {val} < {bound}")

    if "timeWindows" in domain:
        windows = parse_windows(domain["timeWindows"])
        t = observed.get("timeHm")
        if windows is None:
            reasons.append("domain_malformed: timeWindows")
        elif t is None:
            reasons.append("not_observed: timeHm")
        elif parse_hm(t) is None:
            reasons.append("observed_malformed: timeHm")
        elif not any(s <= parse_hm(t) <= e for s, e in windows):
            reasons.append(f"time_out_of_domain: {t}")

    return ODDResult(ok=not reasons, reasons=reasons)


def build_odd_conformance(
    robot_signer: Any,
    *,
    robot_did: str,
    domain: Dict[str, Any],
    observed: Dict[str, Any],
    interval_index: int,
    attested_at: Optional[datetime] = None,
    valid_seconds: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Build a signed ODDConformanceAttestation: the robot reports the `observed`
    operating parameters over interval `interval_index` and whether they stayed
    inside `domain`. The in-domain verdict is computed here and carried in the
    attestation. Signed by the robot.
    """
    check_valid_seconds(valid_seconds)
    if not robot_did:
        raise RoboticsError("robot_did is required")
    result = check_in_domain(domain, observed)
    issued = (attested_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    subject: Dict[str, Any] = {
        "id": robot_did,
        "intervalIndex": interval_index,
        "observed": dict(observed),
        "inDomain": result.ok,
        "reasons": list(result.reasons),
    }
    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", ODD_CONFORMANCE_TYPE],
        "issuer": robot_did,
        "validFrom": _iso(issued),
        "credentialSubject": subject,
    }
    if valid_seconds is not None:
        credential["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return attach_proof(credential, robot_signer)


def verify_odd_conformance(
    credential: Dict[str, Any],
    robot_public_key: Any,
    *,
    domain: Dict[str, Any],
    now: Optional[datetime] = None,
    robot_did: Optional[str] = None,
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

    Returns:
        (ok, subject).
    """
    res = verify_robotics_credential(
        credential,
        robot_public_key,
        ODD_CONFORMANCE_TYPE,
        now=now,
        window=WINDOW_FROM_REQUIRED,
        issuer_did=robot_did,
    )
    if not res.ok:
        return False, None
    subject = res.subject
    if subject.get("id") != res.issuer:
        return False, None
    if type(subject.get("inDomain")) is not bool:
        return False, None
    observed = subject.get("observed")
    if not isinstance(domain, dict) or not isinstance(observed, dict):
        return False, None
    try:
        recomputed = check_in_domain(domain, observed)
    except (TypeError, ValueError, AttributeError, KeyError):
        return False, None
    if recomputed.ok != subject.get("inDomain"):
        return False, None
    return True, subject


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
