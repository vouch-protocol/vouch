"""
Fused-sensor provenance: signed provenance for a robot's fused world model.

Perception provenance signs individual sensor frames. A robot rarely acts on one
frame, though: it fuses many frames, from cameras, lidar, radar, and other
sensors, into a single world model, an object set, an occupancy grid, or a pose
estimate, and acts on that. This module binds a fused output to the exact set of
input frames that produced it and the fusion method that produced it, signed by
the robot, so a manipulated fusion result or a silently dropped or substituted
input is detectable at the provenance layer.

A fused-perception attestation carries the hash of the fused output, an ordered
list of the input frame hashes, a digest over those inputs, and a fusion method
identifier, signed by the robot. A verifier reproduces the input digest from the
listed inputs and, when it holds the raw fused output, reproduces its hash, so the
attestation commits to exactly those inputs and that output. Checking each listed
input against the robot's perception log (:func:`verify_fusion_inputs`) confirms
every fused input appears in that log. That says the input was logged, which is
only as strong as the log itself: check the log against the robot's signed head
(vouch.profiles.robotics.perception.verify_perception_segment) first.

The fused output and the frames themselves are not carried here, only their
hashes, so the attestation stays small and the raw data can live wherever the
deployment keeps it. This is the open layer: the robot signs the binding of a
fused output to its inputs in software, reusing the perception frame hashes.
Hardware sensor attestation and managed sensor-fusion orchestration are out of
scope for the open layer.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from vouch.crypto.jcs import canonicalize

from vouch.profiles.robotics.blackbox import _mb64
from vouch.profiles.robotics.identity import RoboticsError
from vouch.profiles.robotics._signing import attach_proof
from vouch.profiles.robotics._verify import WINDOW_FROM_REQUIRED, verify_robotics_credential
from vouch._lifetime import check_valid_seconds

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
FUSED_PERCEPTION_TYPE = "FusedPerceptionAttestation"


def hash_fused_output(output: bytes) -> str:
    """Return the multibase (base64url) SHA-256 of a raw fused output."""
    if not isinstance(output, (bytes, bytearray)):
        raise RoboticsError("output must be bytes")
    return _mb64(hashlib.sha256(bytes(output)).digest())


# Digest versions for the ordered input list. "1" (the original, also assumed
# when a credential carries no version) joins the hashes with "\n"; "2" hashes
# the JCS form of the JSON array, so no choice of hash strings can collide.
INPUTS_DIGEST_V1 = "1"
INPUTS_DIGEST_V2 = "2"
INPUTS_DIGEST_VERSIONS = (INPUTS_DIGEST_V1, INPUTS_DIGEST_V2)


def fusion_inputs_digest(input_frame_hashes: List[str], *, version: str = INPUTS_DIGEST_V2) -> str:
    """
    Return a deterministic multibase digest over an ordered list of input frame
    hashes. The digest commits to the exact inputs and their order, so adding,
    removing, or reordering an input changes it. Reproduced byte-identically
    across language SDKs.

    Version "2" (the default) is SHA-256 of the JCS JSON array of the hashes.
    Version "1" is SHA-256 of the hashes joined by "\n"; it is kept so older
    attestations still verify, and it refuses any hash that contains "\n"
    (otherwise two different lists could give the same digest).
    """
    if not isinstance(input_frame_hashes, list) or not input_frame_hashes:
        raise RoboticsError("input_frame_hashes must be a non-empty list")
    for h in input_frame_hashes:
        if not h or not isinstance(h, str):
            raise RoboticsError("each input frame hash must be a non-empty string")
    if version == INPUTS_DIGEST_V2:
        return _mb64(hashlib.sha256(canonicalize(list(input_frame_hashes))).digest())
    if version == INPUTS_DIGEST_V1:
        if any("\n" in h for h in input_frame_hashes):
            raise RoboticsError("a version 1 input digest cannot carry a hash containing a newline")
        joined = "\n".join(input_frame_hashes).encode("utf-8")
        return _mb64(hashlib.sha256(joined).digest())
    raise RoboticsError(f"unknown inputs digest version {version!r}")


def build_fused_attestation(
    signer: Any,
    *,
    robot_did: str,
    fusion_method: str,
    input_frame_hashes: List[str],
    fused_output: Optional[bytes] = None,
    fused_output_hash: Optional[str] = None,
    captured_at: Optional[datetime] = None,
    valid_seconds: Optional[int] = None,
    valid_from: Optional[datetime] = None,
) -> Dict[str, Any]:
    """
    Build a signed FusedPerceptionAttestation: the robot attests that a fused
    output was produced by `fusion_method` from the frames named in
    `input_frame_hashes`. Provide either the raw `fused_output` (it is hashed) or a
    precomputed `fused_output_hash`. The attestation carries a digest over the
    ordered inputs, so the set of inputs is tamper-evident.
    """
    check_valid_seconds(valid_seconds)
    if not robot_did:
        raise RoboticsError("robot_did is required")
    if not fusion_method:
        raise RoboticsError("fusion_method is required")
    if not input_frame_hashes:
        raise RoboticsError("input_frame_hashes must be a non-empty list")
    if fused_output is not None and fused_output_hash is not None:
        raise RoboticsError("provide either fused_output or fused_output_hash, not both")
    if fused_output is not None:
        fused_output_hash = hash_fused_output(fused_output)
    if not fused_output_hash:
        raise RoboticsError("fused_output or fused_output_hash is required")

    issued = (valid_from or datetime.now(timezone.utc)).astimezone(timezone.utc)
    captured = (captured_at or issued).astimezone(timezone.utc)
    subject: Dict[str, Any] = {
        "id": robot_did,
        "fusionMethod": fusion_method,
        "fusedOutputHash": fused_output_hash,
        "inputFrameHashes": list(input_frame_hashes),
        "inputsDigest": fusion_inputs_digest(input_frame_hashes),
        "inputsDigestVersion": INPUTS_DIGEST_V2,
        "capturedAt": _iso(captured),
    }

    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", FUSED_PERCEPTION_TYPE],
        "issuer": robot_did,
        "validFrom": _iso(issued),
        "credentialSubject": subject,
    }
    if valid_seconds is not None:
        credential["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return attach_proof(credential, signer)


def verify_fused_attestation(
    credential: Dict[str, Any],
    public_key: Any,
    *,
    fused_output: Optional[bytes] = None,
    now: Optional[datetime] = None,
    robot_did: Optional[str] = None,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a FusedPerceptionAttestation: the robot's proof, bound to the robot as
    issuer (it must also be ``credentialSubject.id``; ``public_key`` is a
    ``{did: key}`` map, a resolver, or the bare key of a did:key robot), the
    validity window at ``now``, that the digest over
    the listed inputs reproduces the attested `inputsDigest` (so the inputs are
    internally consistent and tamper-evident), and, when the raw `fused_output` is
    supplied, that its hash reproduces the attested `fusedOutputHash`. Returns
    (ok, credentialSubject).
    """
    res = verify_robotics_credential(
        credential,
        public_key,
        FUSED_PERCEPTION_TYPE,
        now=now,
        window=WINDOW_FROM_REQUIRED,
        issuer_did=robot_did,
    )
    if not res.ok:
        return False, None
    subject = res.subject
    if subject.get("id") != res.issuer:
        return False, None
    inputs = subject.get("inputFrameHashes")
    if not isinstance(subject.get("fusedOutputHash"), str) or not subject.get("fusedOutputHash"):
        return False, None
    if not isinstance(inputs, list) or not inputs:
        return False, None
    try:
        version = subject.get("inputsDigestVersion", INPUTS_DIGEST_V1)
        if version not in INPUTS_DIGEST_VERSIONS:
            return False, None
        if fusion_inputs_digest(inputs, version=version) != subject.get("inputsDigest"):
            return False, None
    except (RoboticsError, TypeError):
        return False, None

    if fused_output is not None:
        try:
            if hash_fused_output(fused_output) != subject.get("fusedOutputHash"):
                return False, None
        except RoboticsError:
            return False, None

    return True, subject


def verify_fusion_inputs(
    credential: Dict[str, Any],
    log_entries: List[Dict[str, Any]],
) -> "tuple[bool, List[str]]":
    """
    Confirm every input frame the attestation names appears in the given
    perception log entries. Returns (ok, missing), where `missing` lists the input
    frame hashes that do not appear as a logged frame, so a dropped or substituted
    fused input is named rather than hidden. Verify the attestation and check the
    log against the robot's signed head first; this only compares the two.
    """
    if not isinstance(log_entries, list) or not isinstance(credential, dict):
        return False, []
    recorded = {
        e.get("frameHash") for e in log_entries if isinstance(e, dict) and e.get("frameHash")
    }
    subject = credential.get("credentialSubject")
    inputs = subject.get("inputFrameHashes") if isinstance(subject, dict) else None
    if not isinstance(inputs, list) or not inputs:
        return False, []
    missing = [h for h in inputs if h not in recorded]
    return (not missing), missing


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = [
    "FUSED_PERCEPTION_TYPE",
    "hash_fused_output",
    "fusion_inputs_digest",
    "INPUTS_DIGEST_V1",
    "INPUTS_DIGEST_V2",
    "build_fused_attestation",
    "verify_fused_attestation",
    "verify_fusion_inputs",
]
