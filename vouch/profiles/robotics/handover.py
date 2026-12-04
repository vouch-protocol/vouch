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
from typing import Any, Dict, Optional

from vouch.profiles.robotics._signing import attach_proof
from vouch.profiles.robotics.capability import finite_number, scope_problems
from vouch.profiles.robotics._verify import WINDOW_FROM_REQUIRED, verify_robotics_credential
from vouch.profiles.robotics.identity import RoboticsError
from vouch._lifetime import check_valid_seconds

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
HUMAN_HANDOVER_TYPE = "HumanHandoverCredential"
HANDOVER_ACK_TYPE = "HandoverAcknowledgement"


def _in_envelope(force_n: float, speed_mps: float, scope: Dict[str, Any]) -> bool:
    """A handover is in envelope if force and near-human speed are within the scope.

    A non-finite or negative force or speed, or a scope that cannot be read, is
    out of envelope (fail closed).
    """
    if scope_problems(scope):
        return False
    for value in (force_n, speed_mps):
        if not finite_number(value) or value < 0:
            return False
    if "maxForceN" in scope and force_n > scope["maxForceN"]:
        return False
    caps = [scope[k] for k in ("maxSpeedNearHumansMps", "maxSpeedMps") if k in scope]
    if caps and speed_mps > min(caps):
        return False
    return True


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
) -> Dict[str, Any]:
    """
    Build a signed HumanHandoverCredential: the robot released `object_id` to
    `recipient` with the given `force_n` and `speed_mps` at the moment of handover.
    When `scope` is given, whether the handover stayed inside the near-human safety
    envelope is computed and carried. Signed by the robot.
    """
    check_valid_seconds(valid_seconds)
    if not robot_did or not recipient or not object_id:
        raise RoboticsError("robot_did, recipient, and object_id are required")
    issued = (handover_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    subject: Dict[str, Any] = {
        "id": robot_did,
        "recipient": recipient,
        "objectId": object_id,
        "envelope": {"forceN": force_n, "speedMps": speed_mps},
    }
    if scope is not None:
        subject["inEnvelope"] = _in_envelope(force_n, speed_mps, scope)

    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", HUMAN_HANDOVER_TYPE],
        "issuer": robot_did,
        "validFrom": _iso(issued),
        "credentialSubject": subject,
    }
    if valid_seconds is not None:
        credential["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return attach_proof(credential, robot_signer)


def verify_human_handover(
    credential: Dict[str, Any],
    robot_public_key: Any,
    *,
    scope: Optional[Dict[str, Any]] = None,
    now: Optional[datetime] = None,
    robot_did: Optional[str] = None,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a HumanHandoverCredential: the robot's proof, bound to the robot as
    issuer (``robot_public_key`` is a ``{did: key}`` map, a resolver, or the bare
    key of a did:key robot), the validity window at ``now`` and, when `scope` is given,
    that recomputing the near-human envelope check over the attested force and speed
    reproduces the attested `inEnvelope` verdict. Returns (ok, subject).
    """
    res = verify_robotics_credential(
        credential,
        robot_public_key,
        HUMAN_HANDOVER_TYPE,
        now=now,
        window=WINDOW_FROM_REQUIRED,
        issuer_did=robot_did,
    )
    if not res.ok:
        return False, None
    subject = res.subject
    if subject.get("id") != res.issuer:
        return False, None
    env = subject.get("envelope")
    if not isinstance(env, dict):
        return False, None
    if "forceN" not in env or "speedMps" not in env:
        return False, None
    if not finite_number(env["forceN"]) or not finite_number(env["speedMps"]):
        return False, None
    if scope is not None:
        # Always recompute against the verifier's scope. A credential that states
        # a verdict must state the right one; one that states none must be inside.
        recomputed = _in_envelope(env["forceN"], env["speedMps"], scope)
        claimed = subject.get("inEnvelope", True)
        if type(claimed) is not bool or recomputed != claimed:
            return False, None
    return True, subject


def build_handover_ack(
    recipient_signer: Any,
    *,
    recipient_did: str,
    handover: Dict[str, Any],
    acknowledged_at: Optional[datetime] = None,
) -> Dict[str, Any]:
    """
    Build a signed HandoverAcknowledgement: the recipient confirms receiving the
    object of a specific handover, bound to that handover by its proof value so the
    acknowledgement cannot be reused for another. Signed by the recipient.
    """
    ref = (handover.get("proof") or {}).get("proofValue")
    if not recipient_did or not ref:
        raise RoboticsError("recipient_did and a signed handover are required")
    subject_id = (handover.get("credentialSubject") or {}).get("objectId")
    issued = (acknowledged_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", HANDOVER_ACK_TYPE],
        "issuer": recipient_did,
        "validFrom": _iso(issued),
        "credentialSubject": {"id": recipient_did, "handoverRef": ref, "objectId": subject_id},
    }
    return attach_proof(credential, recipient_signer)


def verify_handover_ack(
    ack: Dict[str, Any],
    recipient_public_key: Any,
    *,
    handover: Dict[str, Any],
    now: Optional[datetime] = None,
    recipient_did: Optional[str] = None,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a HandoverAcknowledgement: the recipient's proof, bound to the issuer,
    that the issuer is the recipient the handover names, the validity window at
    ``now``, and that it is bound to the given handover by its proof value. Returns
    (ok, subject).
    """
    res = verify_robotics_credential(
        ack,
        recipient_public_key,
        HANDOVER_ACK_TYPE,
        now=now,
        window=WINDOW_FROM_REQUIRED,
        issuer_did=recipient_did,
    )
    if not res.ok or not isinstance(handover, dict):
        return False, None
    subject = res.subject
    if subject.get("id") != res.issuer:
        return False, None
    handover_subject = handover.get("credentialSubject")
    if not isinstance(handover_subject, dict) or handover_subject.get("recipient") != res.issuer:
        return False, None
    proof = handover.get("proof")
    ref = proof.get("proofValue") if isinstance(proof, dict) else None
    if not ref or subject.get("handoverRef") != ref:
        return False, None
    return True, subject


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
