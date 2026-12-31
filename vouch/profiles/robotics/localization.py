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
from typing import Any, Collection, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from vouch.profiles.robotics.identity import RoboticsError
from vouch._corecall import message
from vouch.profiles.robotics import _core
from vouch.profiles.robotics._verify import (
    is_finite_number,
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
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """One observer signs its measured range to the target, with its own attested position.

    ``post_quantum`` (True by default) signs the observation with two proofs, the
    Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(observer_signer, post_quantum)
    if not nonce:
        raise RoboticsError("nonce is required")
    return _core.call(
        "build_range_observation",
        {
            "seed": _core.seed_of(observer_signer),
            "params": {
                "observerDid": observer_signer.get_did(),
                "targetDid": target_did,
                "observerPosition": _v3(observer_position, "observer_position"),
                "measuredRangeM": float(measured_range_m),
                "nonce": nonce,
                "epoch": int(epoch),
                **how,
            },
        },
    )


def verify_range_observation(
    observation: Dict[str, Any],
    observer_public_key: Any,
    *,
    observer_did: Optional[str] = None,
    now: Optional[datetime] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "Tuple[bool, Optional[Dict[str, Any]]]":
    """Verify one observation, bound to its issuer, whose ``observer`` is that issuer.

    With ``observer_public_key`` None, a did:key observer verifies under its
    own key only when ``observer_did`` names it. ``now`` is the verifier's
    clock for any validity window (default: the wall clock).

    The observation must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the observer's ML-DSA key.
    ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless
    the observer's ML-DSA key is in ``mldsa_keys``.
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    keys = _core.key_map(
        observer_public_key, _core.issuers_of([observation]), issuer_did=observer_did
    )
    subject = _core.check(
        "verify_range_observation",
        {"params": {"credential": observation, "publicKeys": keys}, **rule},
        now,
    )
    if not isinstance(subject, dict):
        return False, None
    return True, subject


def count_consistent(
    observations: List[Dict[str, Any]],
    claimed_position: Vec3,
    *,
    tolerance_m: float,
    target_did: Optional[str] = None,
    public_keys: Any = None,
    trusted_issuers: Optional[Collection[str]] = None,
    now: Optional[datetime] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> int:
    """
    Count distinct observers whose signed range is consistent with
    `claimed_position`, i.e. |measured_range - dist(observer, claimed)| <= tolerance.

    `observations` are signed ``RangeObservationCredential`` credentials. An
    observation counts for its verified issuer only, when it names that issuer
    as ``observer``, and each observer counts at most once however many
    observations it signed. When `target_did` is given, only observations of
    that target count.
    Each credential is verified here: `public_keys` is a ``{did: key}`` map
    or a resolver for the signers, `trusted_issuers` a set of member DIDs
    (with no keys, its did:key members verify under the keys inside their
    DIDs). With neither, nothing counts. `now` is the verifier's clock.

    Each observation must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives its observer's ML-DSA key.
    ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless
    its observer's ML-DSA key is in ``mldsa_keys``.
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    if not is_finite_number(tolerance_m) or tolerance_m < 0:
        raise RoboticsError("tolerance_m must be a finite non-negative number")
    p = _v3(claimed_position, "claimed_position")
    if not all(math.isfinite(v) for v in p):
        raise RoboticsError("claimed_position must be finite")
    keys = _core.pair_params(observations, public_keys, trusted_issuers)
    if keys is None:
        return 0
    res = _core.check(
        "count_consistent",
        {
            "params": {
                "observations": list(observations),
                "claimedPosition": p,
                "toleranceM": tolerance_m,
                "targetDid": target_did,
                **keys,
            },
            **rule,
        },
        now,
    )
    return res if isinstance(res, int) else 0


def location_confirmed(
    observations: List[Dict[str, Any]],
    claimed_position: Vec3,
    *,
    tolerance_m: float,
    threshold: int,
    target_did: Optional[str] = None,
    public_keys: Any = None,
    trusted_issuers: Optional[Collection[str]] = None,
    now: Optional[datetime] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> bool:
    """True if at least `threshold` distinct observers corroborate the claimed
    position (see :func:`count_consistent` for the inputs).

    Each observation must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives its observer's ML-DSA key.
    ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless
    its observer's ML-DSA key is in ``mldsa_keys``.
    """
    if type(threshold) is not int or threshold <= 0:
        raise RoboticsError("threshold must be a positive integer")
    return (
        count_consistent(
            observations,
            claimed_position,
            tolerance_m=tolerance_m,
            target_did=target_did,
            public_keys=public_keys,
            trusted_issuers=trusted_issuers,
            now=now,
            mldsa_keys=mldsa_keys,
            require_post_quantum=require_post_quantum,
        )
        >= threshold
    )


def build_proof_of_location(
    combiner_signer: Any,
    *,
    target_did: str,
    position: Vec3,
    observer_dids: List[str],
    epoch: int,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """A combiner issues a proof-of-location binding the target, the solved position, and the observers.

    ``post_quantum`` (True by default) signs the proof of location with two proofs, the
    Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(combiner_signer, post_quantum)
    return _core.call(
        "build_proof_of_location",
        {
            "seed": _core.seed_of(combiner_signer),
            "params": {
                "combinerDid": combiner_signer.get_did(),
                "targetDid": target_did,
                "position": _v3(position, "position"),
                "observerDids": list(observer_dids),
                "epoch": int(epoch),
                **how,
            },
        },
    )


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

    An envelope the check cannot read in full raises RoboticsError: a member
    its form does not define, another model, a ball or surface envelope with
    no limit or with both limits, or a limit that is not a finite
    non-negative number.
    """
    if elapsed_seconds < 0:
        raise RoboticsError("elapsed_seconds must be non-negative")
    if envelope.get("model") == "two-body" and prior_velocity is None:
        raise RoboticsError("two-body model requires prior_velocity")
    return _geometry(
        "kinematically_reachable",
        {
            "priorPosition": _v3(prior_position, "prior_position"),
            "claimedPosition": _v3(claimed_position, "claimed_position"),
            "elapsedSeconds": float(elapsed_seconds),
            "envelope": envelope,
            "priorVelocity": None
            if prior_velocity is None
            else _v3(prior_velocity, "prior_velocity"),
            "toleranceM": float(tolerance_m),
        },
    )


def _geometry(name: str, params: Dict[str, Any]) -> bool:
    """A geometric predicate on the core; malformed input raises RoboticsError."""
    try:
        return _core.call(name, {"params": params}) is True
    except (_core.CoreError, TypeError, ValueError) as exc:
        raise RoboticsError(message(exc)) from None


# --------------------------------------------------------------------------- #
# PAD-121: narrow-beam optical alignment presence
# --------------------------------------------------------------------------- #


def within_beam(pointing: Vec3, peer_direction: Vec3, beamwidth_rad: float) -> bool:
    """True if `peer_direction` lies within half the beamwidth of the `pointing` axis."""
    if beamwidth_rad < 0:
        raise RoboticsError("beamwidth_rad must be non-negative")
    return _geometry(
        "within_beam",
        {
            "pointing": _v3(pointing, "pointing"),
            "peerDirection": _v3(peer_direction, "peer_direction"),
            "beamwidthRad": float(beamwidth_rad),
        },
    )


def build_beam_presence(
    signer: Any,
    *,
    peer_did: str,
    nonce: str,
    pointing: Vec3,
    beamwidth_rad: float,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """Bind narrow-beam pointing geometry and a handshake nonce into a signed presence factor.

    ``post_quantum`` (True by default) signs the attestation with two proofs, the
    Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(signer, post_quantum)
    if not nonce:
        raise RoboticsError("nonce is required")
    return _core.call(
        "build_beam_presence",
        {
            "seed": _core.seed_of(signer),
            "params": {
                "issuerDid": signer.get_did(),
                "peerDid": peer_did,
                "nonce": nonce,
                "pointing": _v3(pointing, "pointing"),
                "beamwidthRad": float(beamwidth_rad),
                **how,
            },
        },
    )


def verify_beam_presence(
    attestation: Dict[str, Any],
    public_key: Any,
    *,
    peer_direction: Vec3,
    expected_nonce: Optional[str] = None,
    seen_nonces: Optional[Set[str]] = None,
    max_beamwidth_rad: float = DEFAULT_MAX_BEAMWIDTH_RAD,
    issuer_did: Optional[str] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "Tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify the bound proof, the handshake nonce (equal to `expected_nonce` or not
    in `seen_nonces`; one is required), and that the peer's direction lies within
    the beam. The beamwidth used is the smaller of the signed ``beamwidthRad``
    and the verifier's `max_beamwidth_rad`, so an attestation cannot widen its
    own beam. Malformed geometry returns (False, None).

    The attestation must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the issuer's ML-DSA key.
    ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless
    the issuer's ML-DSA key is in ``mldsa_keys``.
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    from vouch.profiles.robotics.freshness import require_nonce_rule

    require_nonce_rule(expected_nonce, seen_nonces)
    if not isinstance(peer_direction, (list, tuple)) or not all(
        is_finite_number(c) for c in peer_direction
    ):
        return False, None
    if not is_finite_number(max_beamwidth_rad):
        return False, None
    keys = _core.key_map(public_key, _core.issuers_of([attestation]), issuer_did=issuer_did)
    subject = _core.check(
        "verify_beam_presence",
        {
            "params": {
                "credential": attestation,
                "publicKeys": keys,
                "peerDirection": list(peer_direction),
                "maxBeamwidthRad": max_beamwidth_rad,
                "expectedNonce": expected_nonce,
                "seenNonces": None if seen_nonces is None else sorted(seen_nonces),
            },
            **rule,
        },
    )
    if not isinstance(subject, dict):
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
