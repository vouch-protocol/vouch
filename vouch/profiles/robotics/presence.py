"""
Channel-geometry proof of presence (PAD-108).

A DID handshake proves *who* a peer is, not *where* it is. At the disconnected
edge (inter-satellite links, subsea acoustic, through-rock RF) a captured, valid
credential can be replayed from another platform. This module fuses a measured
physical-channel geometry predicate into the signed exchange, so a credential
presented from a location inconsistent with the committed geometry is rejected,
with no shared secret and no live authority.

The physics here is real and deterministic: given the verifier's position and the
peer's *claimed* position, the expected one-way range is the Euclidean distance;
the verifier's *measured* range (from its ranging instrument) must agree within a
tolerance. A Doppler variant compares a measured carrier shift against the shift
predicted from the claimed relative velocity along the line of sight.

This is the open layer: the commitment format and the verifier predicate.
Acquiring the measurement (the radio, laser terminal, or acoustic modem) is the
platform's concern. Positions are in a shared metric frame (meters); velocities in
m/s; the caller is responsible for using one consistent frame.
"""

from __future__ import annotations

import math
from typing import Any, Dict, Optional, Sequence, Set, Tuple

from vouch.profiles.robotics.identity import RoboticsError
from vouch.profiles.robotics._signing import attach_proof
from vouch.profiles.robotics._verify import WINDOW_IF_PRESENT, verify_robotics_credential

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
PRESENCE_ATTESTATION_TYPE = "ChannelGeometryPresenceAttestation"

# Speed of light in vacuum (m/s); callers on a slower medium (acoustic) pass their
# own propagation speed to the Doppler helper.
SPEED_OF_LIGHT_MPS = 299_792_458.0

# The widest range error a verifier accepts by default, whatever the attestation
# claims (meters). A verifier with a better or worse instrument passes its own.
DEFAULT_MAX_TOLERANCE_M = 10.0

Vec3 = Sequence[float]


def expected_range_m(a: Vec3, b: Vec3) -> float:
    """Euclidean distance between two positions in the same metric frame."""
    if not _finite_vec3(a) or not _finite_vec3(b):
        raise RoboticsError("positions must be finite 3-vectors [x, y, z] in meters")
    return math.sqrt(sum((float(a[i]) - float(b[i])) ** 2 for i in range(3)))


def radial_velocity_mps(verifier_pos: Vec3, peer_pos: Vec3, peer_velocity: Vec3) -> float:
    """
    Component of the peer's velocity along the line of sight from the verifier,
    positive when the peer is receding. Zero range returns 0 (undefined LoS).
    """
    los = [float(peer_pos[i]) - float(verifier_pos[i]) for i in range(3)]
    dist = math.sqrt(sum(c * c for c in los))
    if dist == 0:
        return 0.0
    unit = [c / dist for c in los]
    return sum(unit[i] * float(peer_velocity[i]) for i in range(3))


def expected_doppler_hz(
    verifier_pos: Vec3,
    peer_pos: Vec3,
    peer_velocity: Vec3,
    carrier_hz: float,
    propagation_mps: float = SPEED_OF_LIGHT_MPS,
) -> float:
    """
    Predicted Doppler shift (Hz) of the peer's carrier as seen by the verifier.
    A receding peer (positive radial velocity) shifts the carrier down, so the
    returned shift is negative when receding.
    """
    vr = radial_velocity_mps(verifier_pos, peer_pos, peer_velocity)
    return -(vr / propagation_mps) * float(carrier_hz)


def _finite_vec3(v: Any) -> bool:
    return (
        isinstance(v, (list, tuple))
        and len(v) == 3
        and all(type(x) in (int, float) and math.isfinite(x) for x in v)
    )


def check_presence(
    *,
    verifier_position: Vec3,
    claimed_peer_position: Vec3,
    measured_range_m: float,
    tolerance_m: float,
) -> "Tuple[bool, float]":
    """
    Decide whether a measured range agrees with the peer's claimed position
    relative to the verifier, within tolerance. Returns (ok, residual_m) where
    residual is |measured - expected|. Any non-finite input is never in agreement.
    """
    if type(tolerance_m) not in (int, float) or not math.isfinite(tolerance_m):
        raise RoboticsError("tolerance_m must be a finite number")
    if tolerance_m < 0:
        raise RoboticsError("tolerance_m must be non-negative")
    if not _finite_vec3(verifier_position) or not _finite_vec3(claimed_peer_position):
        raise RoboticsError("positions must be finite 3-vectors [x, y, z] in meters")
    if type(measured_range_m) not in (int, float) or not math.isfinite(measured_range_m):
        return False, math.inf
    predicted = expected_range_m(verifier_position, claimed_peer_position)
    residual = abs(float(measured_range_m) - predicted)
    return math.isfinite(residual) and residual <= tolerance_m, residual


def build_presence_attestation(
    signer: Any,
    *,
    peer_did: str,
    nonce: str,
    claimed_position: Vec3,
    measured_range_m: float,
    tolerance_m: float,
    claimed_velocity: Optional[Vec3] = None,
) -> Dict[str, Any]:
    """
    Build a signed attestation binding a handshake `nonce`, the peer's claimed
    position (and optional velocity), and the verifier's measured range and
    tolerance. Signed by the verifying node, so the record is attributable and
    location-committed.
    """
    if not nonce:
        raise RoboticsError("nonce is required (binds the attestation to one handshake)")
    if len(claimed_position) != 3:
        raise RoboticsError("claimed_position must be a 3-vector [x, y, z]")

    geometry: Dict[str, Any] = {
        "claimedPosition": [float(x) for x in claimed_position],
        "measuredRangeM": float(measured_range_m),
        "toleranceM": float(tolerance_m),
    }
    if claimed_velocity is not None:
        if len(claimed_velocity) != 3:
            raise RoboticsError("claimed_velocity must be a 3-vector [vx, vy, vz]")
        geometry["claimedVelocity"] = [float(v) for v in claimed_velocity]

    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", PRESENCE_ATTESTATION_TYPE],
        "issuer": signer.get_did(),
        "credentialSubject": {
            "id": peer_did,
            "nonce": nonce,
            "geometry": geometry,
        },
    }
    return attach_proof(credential, signer)


def verify_presence_attestation(
    attestation: Dict[str, Any],
    public_key: Any,
    *,
    verifier_position: Vec3,
    expected_nonce: Optional[str] = None,
    seen_nonces: Optional[Set[str]] = None,
    max_tolerance_m: float = DEFAULT_MAX_TOLERANCE_M,
    issuer_did: Optional[str] = None,
) -> "Tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a presence attestation offline.

    Checks the issuer's proof, bound to the issuer (`public_key` is a
    ``{did: key}`` map, a resolver, or the bare key of a did:key issuer), the
    handshake nonce (equal to `expected_nonce` or not in `seen_nonces`; one is
    required, and the nonce is added to `seen_nonces` on success), and that
    the measured range agrees with the claimed position relative to
    `verifier_position`. The tolerance used is the smaller of the signed
    ``toleranceM`` and the verifier's own `max_tolerance_m`, so an attestation
    cannot widen its own error bar. Malformed geometry returns (False, None).
    No network call.

    Returns:
        (ok, credentialSubject).
    """
    from vouch.profiles.robotics.freshness import nonce_acceptable, require_nonce_rule

    if type(max_tolerance_m) not in (int, float) or not math.isfinite(max_tolerance_m):
        raise RoboticsError("max_tolerance_m must be a finite number")
    require_nonce_rule(expected_nonce, seen_nonces)
    res = verify_robotics_credential(
        attestation,
        public_key,
        PRESENCE_ATTESTATION_TYPE,
        window=WINDOW_IF_PRESENT,
        issuer_did=issuer_did,
    )
    if not res.ok:
        return False, None
    subject = res.subject
    if not nonce_acceptable(
        subject.get("nonce"), expected_nonce=expected_nonce, seen_nonces=seen_nonces
    ):
        return False, None

    geometry = subject.get("geometry")
    if not isinstance(geometry, dict):
        return False, None
    claimed = geometry.get("claimedPosition")
    measured = geometry.get("measuredRangeM")
    tolerance = geometry.get("toleranceM")
    if not _finite_vec3(claimed) or not _finite_vec3(verifier_position):
        return False, None
    if type(tolerance) not in (int, float) or not math.isfinite(tolerance) or tolerance < 0:
        return False, None

    try:
        ok, _residual = check_presence(
            verifier_position=verifier_position,
            claimed_peer_position=claimed,
            measured_range_m=measured,
            tolerance_m=min(float(tolerance), float(max_tolerance_m)),
        )
    except RoboticsError:
        return False, None
    if not ok:
        return False, None
    if seen_nonces is not None:
        seen_nonces.add(subject["nonce"])
    return True, subject


__all__ = [
    "PRESENCE_ATTESTATION_TYPE",
    "SPEED_OF_LIGHT_MPS",
    "DEFAULT_MAX_TOLERANCE_M",
    "expected_range_m",
    "radial_velocity_mps",
    "expected_doppler_hz",
    "check_presence",
    "build_presence_attestation",
    "verify_presence_attestation",
]
