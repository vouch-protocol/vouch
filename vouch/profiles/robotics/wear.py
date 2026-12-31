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
from typing import Any, Dict, List, Mapping, Optional, Union

from vouch.profiles.robotics import _core
from vouch.profiles.robotics.capability import scope_problems
from vouch.profiles.robotics._verify import (
    is_finite_number,
)
from vouch.profiles.robotics.identity import RoboticsError
from vouch._lifetime import check_valid_seconds

Now = Optional[Union[datetime, str]]

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
WEAR_ATTESTATION_TYPE = "RobotWearAttestation"

# Numeric caps that scale down with wear. Zones and shift windows are preserved
# unchanged, so the derived scope stays a valid attenuation of the original.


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
    challenge: Optional[str] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Build a signed RobotWearAttestation: the robot attests its own degradation as a
    normalized `wear_level` in [0, 1], optionally with detailed `metrics`. When
    `prev_proof` is the reference of the previous attestation (its
    :func:`~vouch.profiles.robotics.proof_reference`), the new attestation
    links to it, forming a tamper-evident wear history. Signed by the robot.
    `challenge` echoes a verifier's challenge, so a reading made for one buyer
    can't be shown to another later.

    ``post_quantum`` (True by default) signs the attestation with two
    proofs, the Ed25519 one and an ML-DSA one, so the signer must hold an
    ML-DSA key. ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(signer, post_quantum)
    check_valid_seconds(valid_seconds)
    if not robot_did:
        raise RoboticsError("robot_did is required")
    if wear_level < 0.0 or wear_level > 1.0:
        raise RoboticsError("wear_level must be between 0.0 and 1.0")

    issued = (valid_from or datetime.now(timezone.utc)).astimezone(timezone.utc)
    attested = (attested_at or issued).astimezone(timezone.utc)
    params: Dict[str, Any] = {
        "robotDid": robot_did,
        "wearLevel": wear_level,
        "metrics": None if metrics is None else dict(metrics),
        "prevProof": prev_proof,
        "attestedAt": _iso(attested),
        "validFrom": _iso(issued),
        "challenge": challenge,
    }
    if valid_seconds is not None:
        params["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return _core.call(
        "build_wear_attestation", {"robotSeed": _core.seed_of(signer), "params": {**params, **how}}
    )


def verify_wear_attestation(
    credential: Dict[str, Any],
    public_key: Any,
    *,
    now: Now = None,
    robot_did: Optional[str] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a RobotWearAttestation.

    Checks the robot's proof, bound to the robot as issuer (it must also be
    ``credentialSubject.id``; ``public_key`` is a ``{did: key}`` map, a
    resolver, or the bare key of a did:key robot), the validity window at
    ``now``, and that the wear level is a finite number in [0, 1].

    The attestation must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the robot's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone,
    unless the robot's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, credentialSubject).
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    key = _core.issuer_key(credential, public_key, issuer_did=robot_did)
    if key is None:
        return False, None
    subject = _core.check(
        "verify_wear_attestation",
        {"credential": credential, "publicKey": key[0], "issuerDid": key[1], **rule},
        now,
    )
    if not isinstance(subject, dict):
        return False, None
    return True, subject


def verify_wear_chain(
    attestations: List[Dict[str, Any]],
    public_key: Any,
    *,
    now: Now = None,
    robot_did: Optional[str] = None,
    max_age_seconds: Optional[int] = None,
    from_proof: Optional[str] = None,
    challenge: Optional[str] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify an ordered wear history, whole at both ends.

    Each attestation must verify under the same robot, each one after the
    first must link to the previous by its proof value, and they must be in
    time order. Each earlier attestation must still have been valid when the
    next was made, and the last at ``now``. ``robot_did`` pins the robot
    (with ``public_key`` None, a did:key robot verifies only when named).

    The history can't be cut short. The first reading must start it (no
    ``prevProof``), or link to ``from_proof`` when you already hold the
    earlier part (``from_proof`` is the last held reading's
    :func:`~vouch.profiles.robotics.proof_reference`). The newest reading must be no older than
    ``max_age_seconds`` (one day by default) and, when ``challenge`` is given,
    carry it. Ask the robot for a fresh reading, with your challenge, before
    you rely on its wear level.

    Every attestation must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the robot's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone,
    unless the robot's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, latest_subject).
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    if not isinstance(attestations, list) or not attestations:
        return False, None
    key = _core.issuer_key(attestations[0], public_key, issuer_did=robot_did)
    if key is None:
        return False, None
    res = _core.check(
        "verify_wear_chain",
        {
            "params": {
                "attestations": attestations,
                "robotDid": key[1],
                "maxAgeSeconds": max_age_seconds,
                "fromProof": from_proof,
                "challenge": challenge,
            },
            "publicKey": key[0],
            **rule,
        },
        now,
    )
    if not isinstance(res, dict) or not res.get("ok"):
        return False, None
    return True, res["latest"]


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
    return _core.call("attenuate_for_wear", {"params": {"scope": scope, "wearLevel": wear_level}})


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = [
    "WEAR_ATTESTATION_TYPE",
    "build_wear_attestation",
    "verify_wear_attestation",
    "verify_wear_chain",
    "attenuate_for_wear",
]
