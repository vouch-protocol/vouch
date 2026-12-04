"""
Model-and-config provenance attestation for robots (Phase 5.2).

A signed, verifiable record of the Vision-Language-Action (VLA) model, weights
hash, safety policy, and configuration running on a robot. It is re-signable on
an over-the-air (OTA) update: the new attestation references the one it
supersedes by :func:`provenance_attestation_id` (the hash of the whole signed
attestation), and :func:`verify_provenance_chain` checks every link, forming a
tamper-evident chain of what software the robot ran and when.

A ModelProvenanceAttestation is an eddsa-jcs-2022 VC. `weightsHash` is the
multibase SHA-256 of the model weights (supplied by the caller, since the robot
or builder computes it over the artifact); `configHash` is computed here over the
JCS-canonical config so any verifier reproduces it.
"""

from __future__ import annotations

import base64
import hashlib
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from vouch.crypto.jcs import canonicalize
from vouch.profiles.robotics._signing import attach_proof
from vouch.profiles.robotics._verify import (
    WINDOW_FROM_REQUIRED,
    time_ns,
    verify_robotics_credential,
)
from vouch._lifetime import check_valid_seconds

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
MODEL_PROVENANCE_TYPE = "ModelProvenanceAttestation"


def config_hash(config: Dict[str, Any]) -> str:
    """Multibase SHA-256 of the JCS-canonical config object."""
    digest = hashlib.sha256(canonicalize(config)).digest()
    return "u" + base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def provenance_attestation_id(attestation: Dict[str, Any]) -> str:
    """The reference a superseding attestation uses: multibase SHA-256 of the JCS form
    of the whole signed attestation (proof included)."""
    digest = hashlib.sha256(canonicalize(attestation)).digest()
    return "u" + base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def build_provenance_attestation(
    signer: Any,
    *,
    robot_did: str,
    model_name: str,
    weights_hash: str,
    safety_policy: str,
    config: Optional[Dict[str, Any]] = None,
    version: Optional[str] = None,
    supersedes: Optional[str] = None,
    valid_seconds: Optional[int] = None,
    valid_from: Optional[datetime] = None,
) -> Dict[str, Any]:
    """
    Build a signed ModelProvenanceAttestation for the software on a robot.

    Args:
      weights_hash: Multibase SHA-256 of the model weights artifact.
      safety_policy: An identifier or multibase hash of the active safety policy.
      config: The runtime config; its JCS SHA-256 is recorded as configHash.
      supersedes: :func:`provenance_attestation_id` of the attestation this OTA
        update replaces.
    """
    check_valid_seconds(valid_seconds)
    issued = (valid_from or datetime.now(timezone.utc)).astimezone(timezone.utc)
    vla: Dict[str, Any] = {
        "modelName": model_name,
        "weightsHash": weights_hash,
        "safetyPolicy": safety_policy,
    }
    if version is not None:
        vla["version"] = version
    if config is not None:
        vla["configHash"] = config_hash(config)

    subject: Dict[str, Any] = {"id": robot_did, "vla": vla}
    if supersedes is not None:
        subject["supersedes"] = supersedes

    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", MODEL_PROVENANCE_TYPE],
        "issuer": signer.get_did(),
        "validFrom": _iso(issued),
        "credentialSubject": subject,
    }
    if valid_seconds is not None:
        credential["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return attach_proof(credential, signer)


def verify_provenance_attestation(
    attestation: Dict[str, Any],
    public_key: Any,
    *,
    config: Optional[Dict[str, Any]] = None,
    now: Optional[datetime] = None,
    issuer_did: Optional[str] = None,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a ModelProvenanceAttestation.

    The proof must be bound to the issuer (`public_key` is a ``{did: key}``
    map, a resolver, or the bare key of a did:key issuer) and the attestation
    must be inside its validity window at ``now``. When `config` is supplied,
    its hash must match the recorded configHash.

    Returns:
        (ok, subject).
    """
    res = verify_robotics_credential(
        attestation,
        public_key,
        MODEL_PROVENANCE_TYPE,
        now=now,
        window=WINDOW_FROM_REQUIRED,
        issuer_did=issuer_did,
    )
    if not res.ok:
        return False, None
    subject = res.subject
    if config is not None:
        vla = subject.get("vla")
        recorded = vla.get("configHash") if isinstance(vla, dict) else None
        try:
            expected = config_hash(config)
        except Exception:  # noqa: BLE001 - an unhashable config simply does not match
            return False, None
        if recorded != expected:
            return False, None
    return True, subject


def verify_provenance_chain(
    attestations: List[Dict[str, Any]],
    public_key: Any,
    *,
    robot_did: str,
    now: Optional[datetime] = None,
    issuer_did: Optional[str] = None,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify an ordered OTA history of provenance attestations for `robot_did`.

    Every attestation must verify and be about `robot_did`; each one after
    the first must name the previous one by :func:`provenance_attestation_id`
    as ``supersedes`` and be dated no earlier than it. Each earlier
    attestation must still have been valid when the next was made, and the
    last at `now`. `issuer_did` pins the signer of every attestation (with
    `public_key` None, a did:key signer verifies only when it is named).

    Returns:
        (ok, latest_subject).
    """
    if not isinstance(attestations, list) or not attestations or not robot_did:
        return False, None
    prev: Optional[Dict[str, Any]] = None
    latest: Optional[Dict[str, Any]] = None
    for i, att in enumerate(attestations):
        if not isinstance(att, dict):
            return False, None
        at: Any = now
        if i + 1 < len(attestations):
            nxt = attestations[i + 1]
            at = nxt.get("validFrom") if isinstance(nxt, dict) else None
            if time_ns(at) is None:
                return False, None
        ok, subject = verify_provenance_attestation(att, public_key, now=at, issuer_did=issuer_did)
        if not ok or subject is None or subject.get("id") != robot_did:
            return False, None
        if prev is not None:
            try:
                if subject.get("supersedes") != provenance_attestation_id(prev):
                    return False, None
            except Exception:  # noqa: BLE001
                return False, None
            if time_ns(att.get("validFrom")) < time_ns(prev.get("validFrom")):
                return False, None
        prev, latest = att, subject
    return True, latest


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = [
    "MODEL_PROVENANCE_TYPE",
    "config_hash",
    "build_provenance_attestation",
    "verify_provenance_attestation",
    "provenance_attestation_id",
    "verify_provenance_chain",
]
