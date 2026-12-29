"""
Safe robot-to-human handover.

A robot handing a physical object to a person is one of the most safety-sensitive
things it does, because a human hand is inside the robot's working envelope at the
moment of release. Custody handoff covers a task passing between actors; this covers
the physical safety of the release itself. A human handover credential records that
a robot released an object to a recipient, with the force and speed of the robot at
the moment of handover and whether those stayed inside the near-human safety
envelope, signed by the robot. The recipient can sign an acknowledgement bound to
that one handover, so receipt is mutual and non-repudiable.

This is the open layer: the signed handover credential with its envelope
attestation, the near-human safety check, and the recipient acknowledgement.
Hardware-sensed grip-release safety confirmation is out of scope for the open layer.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Mapping, Optional

from vouch.profiles.robotics import _core
from vouch.profiles.robotics.identity import RoboticsError
from vouch._lifetime import check_valid_seconds

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
HUMAN_HANDOVER_TYPE = "HumanHandoverCredential"
HANDOVER_ACK_TYPE = "HandoverAcknowledgement"


def build_human_handover(
    robot_signer: Any,
    *,
    robot_did: str,
    recipient: str,
    object_id: str,
    force_n: float,
    speed_mps: float,
    scope: Optional[Dict[str, Any]] = None,
    handover_at: Optional[datetime] = None,
    valid_seconds: Optional[int] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Build a signed HumanHandoverCredential: the robot released `object_id` to
    `recipient` with the given `force_n` and `speed_mps` at the moment of handover.
    When `scope` is given, whether the handover stayed inside the near-human safety
    envelope is computed and carried. The scope counts as an envelope only when
    it is well-formed and sets both a force cap (maxForceN) and a speed cap
    (maxSpeedNearHumansMps or maxSpeedMps): a scope that leaves force or speed
    open never puts a handover inside the envelope. Signed by the robot.

    ``post_quantum`` (True by default) signs the credential with two proofs,
    the Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone. Raises ValueError
    when the signer holds no ML-DSA key (add one, or pass
    ``post_quantum=False``).
    """
    how = _core.signing_params(robot_signer, post_quantum)
    check_valid_seconds(valid_seconds)
    if not robot_did or not recipient or not object_id:
        raise RoboticsError("robot_did, recipient, and object_id are required")
    issued = (handover_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    params: Dict[str, Any] = {
        "robotDid": robot_did,
        "recipient": recipient,
        "objectId": object_id,
        "forceN": force_n,
        "speedMps": speed_mps,
        "scope": scope,
        "validFrom": _iso(issued),
    }
    if valid_seconds is not None:
        params["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return _core.call(
        "build_human_handover",
        {"robotSeed": _core.seed_of(robot_signer), "params": {**params, **how}},
    )


def verify_human_handover(
    credential: Dict[str, Any],
    robot_public_key: Any,
    *,
    scope: Optional[Dict[str, Any]] = None,
    now: Optional[datetime] = None,
    robot_did: Optional[str] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a HumanHandoverCredential: the robot's proof, bound to the robot as
    issuer (``robot_public_key`` is a ``{did: key}`` map, a resolver, or the bare
    key of a did:key robot), the validity window at ``now`` and, when `scope` is given,
    that recomputing the near-human envelope check over the attested force and speed
    reproduces the attested `inEnvelope` verdict. Returns (ok, subject).

    The credential must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the robot's ML-DSA key.
    ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless the
    robot's ML-DSA key is in ``mldsa_keys``.
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    keys = _core.key_map(robot_public_key, _core.issuers_of([credential]), issuer_did=robot_did)
    res = _core.check(
        "verify_human_handover",
        {"params": {"credential": credential, "publicKeys": keys, "scope": scope}, **rule},
        now,
    )
    if not isinstance(res, dict) or not res.get("ok"):
        return False, None
    return True, res["subject"]


def build_handover_ack(
    recipient_signer: Any,
    *,
    recipient_did: str,
    handover: Dict[str, Any],
    acknowledged_at: Optional[datetime] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Build a signed HandoverAcknowledgement: the recipient confirms receiving the
    object of a specific handover, bound to that handover by its proof value so the
    acknowledgement cannot be reused for another. Signed by the recipient.

    ``post_quantum`` (True by default) signs the acknowledgement with two
    proofs, the Ed25519 one and an ML-DSA one, so the signer must hold an
    ML-DSA key. ``post_quantum=False`` signs with the Ed25519 key alone. Raises
    ValueError when the signer holds no ML-DSA key (add one, or pass
    ``post_quantum=False``).
    """
    how = _core.signing_params(recipient_signer, post_quantum)
    ref = _core.proof_reference(handover)
    if not recipient_did or not ref:
        raise RoboticsError("recipient_did and a signed handover are required")
    issued = (acknowledged_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    params = {"recipientDid": recipient_did, "handover": handover, "validFrom": _iso(issued)}
    return _core.call(
        "build_handover_ack",
        {"recipientSeed": _core.seed_of(recipient_signer), "params": {**params, **how}},
    )


def verify_handover_ack(
    ack: Dict[str, Any],
    recipient_public_key: Any,
    *,
    handover: Dict[str, Any],
    now: Optional[datetime] = None,
    recipient_did: Optional[str] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a HandoverAcknowledgement: the recipient's proof, bound to the issuer,
    that the issuer is the recipient the handover names, the validity window at
    ``now``, and that it is bound to the given handover by its proof value. Returns
    (ok, subject).

    The acknowledgement must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the recipient's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless
    the recipient's ML-DSA key is in ``mldsa_keys``.
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    if not isinstance(handover, dict):
        return False, None
    keys = _core.key_map(recipient_public_key, _core.issuers_of([ack]), issuer_did=recipient_did)
    res = _core.check(
        "verify_handover_ack",
        {"params": {"credential": ack, "publicKeys": keys, "handover": handover}, **rule},
        now,
    )
    if not isinstance(res, dict) or not res.get("ok"):
        return False, None
    return True, res["subject"]


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = [
    "HUMAN_HANDOVER_TYPE",
    "HANDOVER_ACK_TYPE",
    "build_human_handover",
    "verify_human_handover",
    "build_handover_ack",
    "verify_handover_ack",
]
