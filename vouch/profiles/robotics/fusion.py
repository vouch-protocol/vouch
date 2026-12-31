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

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional


from vouch.profiles.robotics.blackbox import _mb64
from vouch.profiles.robotics.identity import RoboticsError
from vouch._corecall import message
from vouch.profiles.robotics import _core
from vouch._lifetime import check_valid_seconds

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
FUSED_PERCEPTION_TYPE = "FusedPerceptionAttestation"


def hash_fused_output(output: bytes) -> str:
    """Return the multibase (base64url) SHA-256 of a raw fused output."""
    if not isinstance(output, (bytes, bytearray)):
        raise RoboticsError("output must be bytes")
    return _core.call("hash_fused_output", {"output": _core.b64(bytes(output))})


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
    if not isinstance(version, str):
        raise RoboticsError(f"unknown inputs digest version {version!r}")
    try:
        return _core.call(
            "fusion_inputs_digest",
            {"params": {"inputFrameHashes": list(input_frame_hashes), "version": version}},
        )
    except _core.CoreError as exc:
        raise RoboticsError(message(exc)) from None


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
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Build a signed FusedPerceptionAttestation: the robot attests that a fused
    output was produced by `fusion_method` from the frames named in
    `input_frame_hashes`. Provide either the raw `fused_output` (it is hashed) or a
    precomputed `fused_output_hash`. The attestation carries a digest over the
    ordered inputs, so the set of inputs is tamper-evident.

    ``post_quantum`` (True by default) signs the attestation with two
    proofs, the Ed25519 one and an ML-DSA one, so the signer must hold an
    ML-DSA key. ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(signer, post_quantum)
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
    fusion_inputs_digest(list(input_frame_hashes))
    issued = (valid_from or datetime.now(timezone.utc)).astimezone(timezone.utc)
    captured = (captured_at or issued).astimezone(timezone.utc)
    params: Dict[str, Any] = {
        "robotDid": robot_did,
        "fusionMethod": fusion_method,
        "inputFrameHashes": list(input_frame_hashes),
        "fusedOutputHash": fused_output_hash,
        "capturedAt": _iso(captured),
        "validFrom": _iso(issued),
    }
    if valid_seconds is not None:
        params["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return _core.call(
        "build_fused_attestation", {"robotSeed": _core.seed_of(signer), "params": {**params, **how}}
    )


def verify_fused_attestation(
    credential: Dict[str, Any],
    public_key: Any,
    *,
    fused_output: Optional[bytes] = None,
    now: Optional[datetime] = None,
    robot_did: Optional[str] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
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

    The attestation must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the robot's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone,
    unless the robot's ML-DSA key is in ``mldsa_keys``.
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    if fused_output is not None and not isinstance(fused_output, (bytes, bytearray)):
        return False, None
    key = _core.issuer_key(credential, public_key, issuer_did=robot_did)
    if key is None:
        return False, None
    subject = _core.check(
        "verify_fused_attestation",
        {
            "credential": credential,
            "publicKey": key[0],
            "issuerDid": key[1],
            **rule,
            "fusedOutputMb": None if fused_output is None else _mb64(bytes(fused_output)),
        },
        now,
    )
    if not isinstance(subject, dict):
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
    res = _core.check(
        "verify_fusion_inputs", {"params": {"credential": credential, "logEntries": log_entries}}
    )
    if not isinstance(res, dict):
        return False, []
    return bool(res["ok"]), list(res["missing"])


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
