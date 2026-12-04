"""
Robot wear and degradation attestation with capability auto-attenuation.

A robot does not stay as capable as it left the factory. Actuators wear, joints
develop backlash, sensors drift out of calibration, and error rates creep up. This
module lets a robot sign its own degradation state, bound to its identity and
hash-linked over time so the history is tamper-evident, and it derives a narrowed
physical capability scope from that state, so a worn robot operates inside a
tighter, verifiable envelope instead of trusting the static limit it shipped with.

A wear attestation carries a normalized wear level (0 for as-new, 1 for fully worn)
and optional detailed metrics (actuator wear, calibration drift, cycle count, fault
rate), signed by the robot. Linking each attestation to the previous one by its
proof forms a chain a verifier walks to see how the robot degraded over its life.
`attenuate_for_wear` derives a physical scope whose numeric caps are scaled down by
the wear level, and the result is a valid attenuation of the original scope, so the
same attenuation rule the rest of Vouch uses carries the derating.

This is the open layer: the robot signs its wear state and derives the narrowed
scope credential in software. Firmware-level enforcement of the narrowed envelope
and managed predictive-maintenance modeling are out of scope for the open layer.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Union

from vouch.profiles.robotics._signing import attach_proof
from vouch.profiles.robotics.capability import scope_problems
from vouch.profiles.robotics._verify import (
    WINDOW_FROM_REQUIRED,
    is_finite_number,
    time_ns,
    verify_robotics_credential,
)
from vouch.profiles.robotics.identity import RoboticsError
from vouch._lifetime import check_valid_seconds

Now = Optional[Union[datetime, str]]

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
WEAR_ATTESTATION_TYPE = "RobotWearAttestation"

# Numeric caps that scale down with wear. Zones and shift windows are preserved
# unchanged, so the derived scope stays a valid attenuation of the original.
_DERATED_CAPS = ("maxForceN", "maxSpeedMps", "maxSpeedNearHumansMps")


def build_wear_attestation(
    signer: Any,
    *,
    robot_did: str,
    wear_level: float,
    metrics: Optional[Dict[str, Any]] = None,
    prev_proof: Optional[str] = None,
    attested_at: Optional[datetime] = None,
    valid_seconds: Optional[int] = None,
    valid_from: Optional[datetime] = None,
) -> Dict[str, Any]:
    """
    Build a signed RobotWearAttestation: the robot attests its own degradation as a
    normalized `wear_level` in [0, 1], optionally with detailed `metrics`. When
    `prev_proof` is the proof value of the previous attestation, the new attestation
    links to it, forming a tamper-evident wear history. Signed by the robot.
    """
    check_valid_seconds(valid_seconds)
    if not robot_did:
        raise RoboticsError("robot_did is required")
    if wear_level < 0.0 or wear_level > 1.0:
        raise RoboticsError("wear_level must be between 0.0 and 1.0")

    issued = (valid_from or datetime.now(timezone.utc)).astimezone(timezone.utc)
    attested = (attested_at or issued).astimezone(timezone.utc)
    subject: Dict[str, Any] = {
        "id": robot_did,
        "wearLevel": wear_level,
        "attestedAt": _iso(attested),
    }
    if metrics is not None:
        subject["metrics"] = dict(metrics)
    if prev_proof is not None:
        subject["prevProof"] = prev_proof

    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", WEAR_ATTESTATION_TYPE],
        "issuer": robot_did,
        "validFrom": _iso(issued),
        "credentialSubject": subject,
    }
    if valid_seconds is not None:
        credential["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return attach_proof(credential, signer)


def verify_wear_attestation(
    credential: Dict[str, Any],
    public_key: Any,
    *,
    now: Now = None,
    robot_did: Optional[str] = None,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a RobotWearAttestation.

    Checks the robot's proof, bound to the robot as issuer (it must also be
    ``credentialSubject.id``; ``public_key`` is a ``{did: key}`` map, a
    resolver, or the bare key of a did:key robot), the validity window at
    ``now``, and that the wear level is a finite number in [0, 1].

    Returns:
        (ok, credentialSubject).
    """
    res = verify_robotics_credential(
        credential,
        public_key,
        WEAR_ATTESTATION_TYPE,
        now=now,
        window=WINDOW_FROM_REQUIRED,
        issuer_did=robot_did,
    )
    if not res.ok:
        return False, None
    subject = res.subject
    if subject.get("id") != res.issuer:
        return False, None
    level = subject.get("wearLevel")
    if not is_finite_number(level) or level < 0.0 or level > 1.0:
        return False, None
    return True, subject


def verify_wear_chain(
    attestations: List[Dict[str, Any]],
    public_key: Any,
    *,
    now: Now = None,
    robot_did: Optional[str] = None,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify an ordered wear history.

    Each attestation must verify under the same robot, each one after the
    first must link to the previous by its proof value, and they must be in
    time order. Each earlier attestation must still have been valid when the
    next was made, and the last at ``now``. ``robot_did`` pins the robot
    (with ``public_key`` None, a did:key robot verifies only when named).

    Returns:
        (ok, latest_subject).
    """
    if not isinstance(attestations, list) or not attestations:
        return False, None
    prev_proof: Optional[str] = None
    prev_time: Optional[int] = None
    robot: Optional[str] = None
    latest: Optional[Dict[str, Any]] = None
    for i, att in enumerate(attestations):
        if not isinstance(att, dict):
            return False, None
        at: Now = now
        if i + 1 < len(attestations):
            nxt = attestations[i + 1]
            at = nxt.get("validFrom") if isinstance(nxt, dict) else None
            if time_ns(at) is None:
                return False, None
        ok, subject = verify_wear_attestation(att, public_key, now=at, robot_did=robot_did)
        if not ok or subject is None:
            return False, None
        if robot is None:
            robot = subject.get("id")
        elif subject.get("id") != robot:
            return False, None
        if prev_proof is not None and subject.get("prevProof") != prev_proof:
            return False, None
        this_time = time_ns(att.get("validFrom"))
        if this_time is None or (prev_time is not None and this_time < prev_time):
            return False, None
        prev_time = this_time
        prev_proof = (att.get("proof") or {}).get("proofValue")
        latest = subject
    return True, latest


def attenuate_for_wear(
    scope: Dict[str, Any],
    wear_level: float,
) -> Dict[str, Any]:
    """
    Derive a physical scope narrowed for the given wear level: each numeric cap is
    scaled by (1 - wear_level), and the allowed zones and shift windows are carried
    through unchanged. The result is a valid attenuation of `scope` (never broader
    on any dimension), so the same attenuation check the rest of Vouch uses accepts
    it. A wear level of 0 returns the caps unchanged.
    """
    if not is_finite_number(wear_level) or wear_level < 0.0 or wear_level > 1.0:
        raise RoboticsError("wear_level must be a finite number between 0.0 and 1.0")
    problems = scope_problems(scope)
    if problems:
        raise RoboticsError("; ".join(problems))
    factor = 1.0 - wear_level
    narrowed: Dict[str, Any] = {}
    for key, value in scope.items():
        if key in _DERATED_CAPS:
            narrowed[key] = value * factor
        elif key == "allowedZones":
            narrowed[key] = list(value)
        elif key == "shiftWindows":
            narrowed[key] = [dict(w) for w in value]
        else:
            narrowed[key] = value
    return narrowed


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = [
    "WEAR_ATTESTATION_TYPE",
    "build_wear_attestation",
    "verify_wear_attestation",
    "verify_wear_chain",
    "attenuate_for_wear",
]
