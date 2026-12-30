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
from typing import Any, Dict, Mapping, Optional, Sequence, Set, Tuple

from vouch.profiles.robotics.identity import RoboticsError
from vouch._corecall import message
from vouch.profiles.robotics import _core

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
    return float(_core.call("expected_range_m", {"params": {"a": list(a), "b": list(b)}}))


def radial_velocity_mps(verifier_pos: Vec3, peer_pos: Vec3, peer_velocity: Vec3) -> float:
    """
    Component of the peer's velocity along the line of sight from the verifier,
    positive when the peer is receding. Zero range returns 0 (undefined LoS).
    """
    return float(
        _geometry(
            "radial_velocity_mps",
            {"verifier": verifier_pos, "peer": peer_pos, "peerVel": peer_velocity},
        )
    )


def _geometry(name: str, params: Dict[str, Any]) -> Any:
    """A geometric computation on the core; malformed input raises RoboticsError."""
    try:
        request = {
            k: [float(c) for c in v] if isinstance(v, (list, tuple)) else v
            for k, v in params.items()
        }
        return _core.call(name, {"params": request})
    except (_core.CoreError, TypeError, ValueError) as exc:
        raise RoboticsError(message(exc)) from None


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
    return float(
        _geometry(
            "expected_doppler_hz",
            {
                "verifier": verifier_pos,
                "peer": peer_pos,
                "peerVel": peer_velocity,
                "carrierHz": float(carrier_hz),
                "propagationMps": float(propagation_mps),
            },
        )
    )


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
    res = _core.call(
        "check_presence",
        {
            "params": {
                "verifierPosition": list(verifier_position),
                "claimedPeerPosition": list(claimed_peer_position),
                "measuredRangeM": measured_range_m,
                "toleranceM": tolerance_m,
            }
        },
    )
    return bool(res["ok"]), float(res["residualM"])


def build_presence_attestation(
    signer: Any,
    *,
    peer_did: str,
    nonce: str,
    claimed_position: Vec3,
    measured_range_m: float,
    tolerance_m: float,
    claimed_velocity: Optional[Vec3] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Build a signed attestation binding a handshake `nonce`, the peer's claimed
    position (and optional velocity), and the verifier's measured range and
    tolerance. Signed by the verifying node, so the record is attributable and
    location-committed.

    ``post_quantum`` (True by default) signs the attestation with two proofs, the
    Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(signer, post_quantum)
    if not nonce:
        raise RoboticsError("nonce is required (binds the attestation to one handshake)")
    if len(claimed_position) != 3:
        raise RoboticsError("claimed_position must be a 3-vector [x, y, z]")
    if claimed_velocity is not None and len(claimed_velocity) != 3:
        raise RoboticsError("claimed_velocity must be a 3-vector [vx, vy, vz]")
    return _core.call(
        "build_presence_attestation",
        {
            "seed": _core.seed_of(signer),
            "params": {
                "issuerDid": signer.get_did(),
                "peerDid": peer_did,
                "nonce": nonce,
                "claimedPosition": [float(x) for x in claimed_position],
                "measuredRangeM": float(measured_range_m),
                "toleranceM": float(tolerance_m),
                "claimedVelocity": None
                if claimed_velocity is None
                else [float(v) for v in claimed_velocity],
                **how,
            },
        },
    )


def verify_presence_attestation(
    attestation: Dict[str, Any],
    public_key: Any,
    *,
    verifier_position: Vec3,
    expected_nonce: Optional[str] = None,
    seen_nonces: Optional[Set[str]] = None,
    max_tolerance_m: float = DEFAULT_MAX_TOLERANCE_M,
    issuer_did: Optional[str] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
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

    The attestation must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the issuer's ML-DSA key.
    ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless
    the issuer's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, credentialSubject).
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    from vouch.profiles.robotics.freshness import require_nonce_rule

    if type(max_tolerance_m) not in (int, float) or not math.isfinite(max_tolerance_m):
        raise RoboticsError("max_tolerance_m must be a finite number")
    require_nonce_rule(expected_nonce, seen_nonces)
    if not _finite_vec3(verifier_position):
        return False, None
    keys = _core.key_map(public_key, _core.issuers_of([attestation]), issuer_did=issuer_did)
    subject = _core.check(
        "verify_presence_attestation",
        {
            "params": {
                "credential": attestation,
                "publicKeys": keys,
                "verifierPosition": list(verifier_position),
                "maxToleranceM": max_tolerance_m,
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
