"""
Physics-bound trust primitives:

  - PAD-113: distributed proof of location. Independent observers each sign a
    measured range to a target; a claimed position is confirmed only if a
    threshold of independent observations are consistent with it.
  - PAD-114: kinematic-plausibility filtering. Reject a position claim that is
    physically unreachable from a prior attested state within the elapsed time,
    given a declared motion envelope (surface speed, or velocity + delta-v budget).
  - PAD-121: narrow-beam optical alignment as an implicit presence factor. A signed
    exchange over a narrow beam evidences the peer occupied the pointed direction.

Positions are 3-vectors in one shared metric frame (meters); velocities m/s;
angles radians. Acquisition (ranging, attitude) is platform-specific; this module
provides the signed formats and the deterministic predicates.
"""

from __future__ import annotations

import math
from datetime import datetime
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from vouch.profiles.robotics.identity import RoboticsError
from vouch.profiles.robotics._signing import attach_proof
from vouch.profiles.robotics._verify import (
    WINDOW_IF_PRESENT,
    VerifiedPair,
    is_finite_number,
    iter_pairs,
    verify_robotics_credential,
    verify_typed_credential,
)

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
RANGE_OBSERVATION_TYPE = "RangeObservationCredential"
PROOF_OF_LOCATION_TYPE = "ProofOfLocationCredential"
BEAM_PRESENCE_TYPE = "BeamPresenceAttestation"
# The widest beam a verifier accepts by default, whatever the attestation claims.
DEFAULT_MAX_BEAMWIDTH_RAD = math.radians(10)

Vec3 = Sequence[float]


def _v3(x: Any, name: str) -> "List[float]":
    if not isinstance(x, (list, tuple)) or len(x) != 3:
        raise RoboticsError(f"{name} must be a 3-vector [x, y, z]")
    return [float(v) for v in x]


def _dist(a: Vec3, b: Vec3) -> float:
    return math.sqrt(sum((float(a[i]) - float(b[i])) ** 2 for i in range(3)))


# --------------------------------------------------------------------------- #
# PAD-113: distributed proof of location
# --------------------------------------------------------------------------- #


def build_range_observation(
    observer_signer: Any,
    *,
    target_did: str,
    observer_position: Vec3,
    measured_range_m: float,
    nonce: str,
    epoch: int,
) -> Dict[str, Any]:
    """One observer signs its measured range to the target, with its own attested position."""
    if not nonce:
        raise RoboticsError("nonce is required")
    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", RANGE_OBSERVATION_TYPE],
        "issuer": observer_signer.get_did(),
        "credentialSubject": {
            "id": target_did,
            "observer": observer_signer.get_did(),
            "observerPosition": _v3(observer_position, "observer_position"),
            "measuredRangeM": float(measured_range_m),
            "nonce": nonce,
            "epoch": int(epoch),
        },
    }
    return attach_proof(credential, observer_signer)


def verify_range_observation(
    observation: Dict[str, Any],
    observer_public_key: Any,
    *,
    observer_did: Optional[str] = None,
    now: Optional[datetime] = None,
) -> "Tuple[bool, Optional[Dict[str, Any]]]":
    """Verify one observation, bound to its issuer, whose ``observer`` is that issuer.

    With ``observer_public_key`` None, a did:key observer verifies under its
    own key only when ``observer_did`` names it. ``now`` is the verifier's
    clock for any validity window (default: the wall clock).
    """
    res = verify_robotics_credential(
        observation,
        observer_public_key,
        RANGE_OBSERVATION_TYPE,
        now=now,
        window=WINDOW_IF_PRESENT,
        issuer_did=observer_did,
    )
    if not res.ok or res.subject.get("observer") != res.issuer:
        return False, None
    return True, res.subject


def _consistent(s: Dict[str, Any], p: "List[float]", tolerance_m: float) -> bool:
    obs_pos = s.get("observerPosition")
    measured = s.get("measuredRangeM")
    if not isinstance(obs_pos, list) or len(obs_pos) != 3:
        return False
    if not all(is_finite_number(v) for v in obs_pos) or not is_finite_number(measured):
        return False
    gap = abs(float(measured) - _dist(obs_pos, p))
    return math.isfinite(gap) and gap <= tolerance_m


def count_consistent(
    verified: List[VerifiedPair],
    claimed_position: Vec3,
    *,
    tolerance_m: float,
    target_did: Optional[str] = None,
) -> int:
    """
    Count the DISTINCT observers whose range observation is consistent with
    `claimed_position`, i.e. |measured_range - dist(observer, claimed)| <= tolerance.

    `verified` is the list :func:`~vouch.profiles.robotics._verify.collect_verified`
    returns for ``RangeObservationCredential`` credentials (any other item is
    ignored). An observation counts for its verified
    issuer only, when it names that issuer as ``observer``, and each observer
    counts at most once however many observations it signed. When
    `target_did` is given, only observations of that target count.
    """
    if not is_finite_number(tolerance_m) or tolerance_m < 0:
        raise RoboticsError("tolerance_m must be a finite non-negative number")
    p = _v3(claimed_position, "claimed_position")
    if not all(math.isfinite(v) for v in p):
        raise RoboticsError("claimed_position must be finite")
    observers = set()
    for issuer, s in iter_pairs(verified):
        if s.get("observer") != issuer:
            continue
        if target_did is not None and s.get("id") != target_did:
            continue
        if _consistent(s, p, tolerance_m):
            observers.add(issuer)
    return len(observers)


def location_confirmed(
    verified: List[VerifiedPair],
    claimed_position: Vec3,
    *,
    tolerance_m: float,
    threshold: int,
    target_did: Optional[str] = None,
) -> bool:
    """True if at least `threshold` distinct observers are consistent with the claimed position."""
    if type(threshold) is not int or threshold <= 0:
        raise RoboticsError("threshold must be a positive integer")
    return (
        count_consistent(verified, claimed_position, tolerance_m=tolerance_m, target_did=target_did)
        >= threshold
    )


def build_proof_of_location(
    combiner_signer: Any,
    *,
    target_did: str,
    position: Vec3,
    observer_dids: List[str],
    epoch: int,
) -> Dict[str, Any]:
    """A combiner issues a proof-of-location binding the target, the solved position, and the observers."""
    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", PROOF_OF_LOCATION_TYPE],
        "issuer": combiner_signer.get_did(),
        "credentialSubject": {
            "id": target_did,
            "position": _v3(position, "position"),
            "observers": list(observer_dids),
            "epoch": int(epoch),
        },
    }
    return attach_proof(credential, combiner_signer)


# --------------------------------------------------------------------------- #
# PAD-114: kinematic-plausibility filtering
# --------------------------------------------------------------------------- #


def kinematically_reachable(
    *,
    prior_position: Vec3,
    claimed_position: Vec3,
    elapsed_seconds: float,
    envelope: Dict[str, Any],
    prior_velocity: Optional[Vec3] = None,
    tolerance_m: float = 0.0,
) -> bool:
    """
    True if `claimed_position` is reachable from `prior_position` within
    `elapsed_seconds` given the motion `envelope`:

      surface/aerial: {"maxSpeedMps": v}                 -> reach <= v * t
      orbital (ball): {"maxDeltaVMps": dv} with prior_velocity
                      -> reach <= (|v0| + dv) * t         (conservative delta-v ball)
      orbital (two-body): {"model": "two-body", "maxDeltaVMps": dv, "muM3S2": mu?}
                      with prior_velocity -> propagate the coasting orbit precisely,
                      then allow a dv * t maneuver ball around the propagated position.

    The two-body model is the tight, physically-grounded bound for spacecraft; the
    ball models remain for surface/aerial nodes and as a dependency-free fallback.
    """
    if elapsed_seconds < 0:
        raise RoboticsError("elapsed_seconds must be non-negative")

    if envelope.get("model") == "two-body":
        if prior_velocity is None:
            raise RoboticsError("two-body model requires prior_velocity")
        from vouch.profiles.robotics.orbital import MU_EARTH, reachable_two_body

        return reachable_two_body(
            prior_position=prior_position,
            prior_velocity=prior_velocity,
            claimed_position=claimed_position,
            elapsed_seconds=elapsed_seconds,
            mu=float(envelope.get("muM3S2", MU_EARTH)),
            max_delta_v_mps=float(envelope.get("maxDeltaVMps", 0.0)),
            tolerance_m=tolerance_m,
        )

    d = _dist(prior_position, claimed_position)
    max_speed = float(envelope.get("maxSpeedMps", 0.0))
    if "maxDeltaVMps" in envelope:
        v0 = 0.0
        if prior_velocity is not None:
            v0 = math.sqrt(sum(float(c) ** 2 for c in prior_velocity))
        reach = (v0 + float(envelope["maxDeltaVMps"])) * elapsed_seconds
    else:
        reach = max_speed * elapsed_seconds
    return d <= reach + tolerance_m


# --------------------------------------------------------------------------- #
# PAD-121: narrow-beam optical alignment presence
# --------------------------------------------------------------------------- #


def within_beam(pointing: Vec3, peer_direction: Vec3, beamwidth_rad: float) -> bool:
    """True if `peer_direction` lies within half the beamwidth of the `pointing` axis."""
    if beamwidth_rad < 0:
        raise RoboticsError("beamwidth_rad must be non-negative")
    a = _v3(pointing, "pointing")
    b = _v3(peer_direction, "peer_direction")
    na = math.sqrt(sum(c * c for c in a))
    nb = math.sqrt(sum(c * c for c in b))
    if na == 0 or nb == 0:
        return False
    cos = max(-1.0, min(1.0, sum(a[i] * b[i] for i in range(3)) / (na * nb)))
    return math.acos(cos) <= beamwidth_rad / 2.0


def build_beam_presence(
    signer: Any,
    *,
    peer_did: str,
    nonce: str,
    pointing: Vec3,
    beamwidth_rad: float,
) -> Dict[str, Any]:
    """Bind narrow-beam pointing geometry and a handshake nonce into a signed presence factor."""
    if not nonce:
        raise RoboticsError("nonce is required")
    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", BEAM_PRESENCE_TYPE],
        "issuer": signer.get_did(),
        "credentialSubject": {
            "id": peer_did,
            "nonce": nonce,
            "pointing": _v3(pointing, "pointing"),
            "beamwidthRad": float(beamwidth_rad),
        },
    }
    return attach_proof(credential, signer)


def verify_beam_presence(
    attestation: Dict[str, Any],
    public_key: Any,
    *,
    peer_direction: Vec3,
    expected_nonce: Optional[str] = None,
    seen_nonces: Optional[Set[str]] = None,
    max_beamwidth_rad: float = DEFAULT_MAX_BEAMWIDTH_RAD,
    issuer_did: Optional[str] = None,
) -> "Tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify the bound proof, the handshake nonce (equal to `expected_nonce` or not
    in `seen_nonces`; one is required), and that the peer's direction lies within
    the beam. The beamwidth used is the smaller of the signed ``beamwidthRad``
    and the verifier's `max_beamwidth_rad`, so an attestation cannot widen its
    own beam. Malformed geometry returns (False, None).
    """
    from vouch.profiles.robotics.freshness import nonce_acceptable, require_nonce_rule

    require_nonce_rule(expected_nonce, seen_nonces)
    subject = verify_typed_credential(
        attestation, public_key, BEAM_PRESENCE_TYPE, issuer_did=issuer_did
    )
    if subject is None:
        return False, None
    if not nonce_acceptable(
        subject.get("nonce"), expected_nonce=expected_nonce, seen_nonces=seen_nonces
    ):
        return False, None
    pointing = subject.get("pointing")
    beamwidth = subject.get("beamwidthRad")
    if not isinstance(pointing, list) or not all(is_finite_number(c) for c in pointing):
        return False, None
    if not is_finite_number(beamwidth) or beamwidth < 0:
        return False, None
    if not isinstance(peer_direction, (list, tuple)) or not all(
        is_finite_number(c) for c in peer_direction
    ):
        return False, None
    try:
        inside = within_beam(pointing, peer_direction, min(float(beamwidth), max_beamwidth_rad))
    except RoboticsError:
        return False, None
    if not inside:
        return False, None
    if seen_nonces is not None:
        seen_nonces.add(subject["nonce"])
    return True, subject


__all__ = [
    "RANGE_OBSERVATION_TYPE",
    "PROOF_OF_LOCATION_TYPE",
    "BEAM_PRESENCE_TYPE",
    "build_range_observation",
    "verify_range_observation",
    "count_consistent",
    "location_confirmed",
    "build_proof_of_location",
    "kinematically_reachable",
    "within_beam",
    "build_beam_presence",
    "verify_beam_presence",
]
