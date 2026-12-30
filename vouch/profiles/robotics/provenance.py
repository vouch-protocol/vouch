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

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional

from vouch.profiles.robotics import _core
from vouch._lifetime import check_valid_seconds

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
MODEL_PROVENANCE_TYPE = "ModelProvenanceAttestation"


def config_hash(config: Dict[str, Any]) -> str:
    """Multibase SHA-256 of the JCS-canonical config object."""
    return _core.call("config_hash", {"config": config})


def provenance_attestation_id(attestation: Dict[str, Any]) -> str:
    """The reference a superseding attestation uses: multibase SHA-256 of the JCS form
    of the whole signed attestation (proof included)."""
    return _core.call("provenance_attestation_id", {"params": {"attestation": attestation}})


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
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Build a signed ModelProvenanceAttestation for the software on a robot.

    ``post_quantum`` (True by default) signs it with two proofs, the Ed25519
    one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone.

    Args:
      weights_hash: Multibase SHA-256 of the model weights artifact.
      safety_policy: An identifier or multibase hash of the active safety policy.
      config: The runtime config; its JCS SHA-256 is recorded as configHash.
      supersedes: :func:`provenance_attestation_id` of the attestation this OTA
        update replaces.
    """
    how = _core.signing_params(signer, post_quantum)
    check_valid_seconds(valid_seconds)
    issued = (valid_from or datetime.now(timezone.utc)).astimezone(timezone.utc)
    params: Dict[str, Any] = {
        "issuerDid": signer.get_did(),
        "robotDid": robot_did,
        "modelName": model_name,
        "weightsHash": weights_hash,
        "safetyPolicy": safety_policy,
        "config": config,
        "version": version,
        "supersedes": supersedes,
        "validFrom": _iso(issued),
    }
    if valid_seconds is not None:
        params["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return _core.call(
        "build_provenance_attestation",
        {"signerSeed": _core.seed_of(signer), "params": {**params, **how}},
    )


def verify_provenance_attestation(
    attestation: Dict[str, Any],
    public_key: Any,
    *,
    config: Optional[Dict[str, Any]] = None,
    now: Optional[datetime] = None,
    issuer_did: Optional[str] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a ModelProvenanceAttestation.

    The proof must be bound to the issuer (`public_key` is a ``{did: key}``
    map, a resolver, or the bare key of a did:key issuer) and the attestation
    must be inside its validity window at ``now``. When `config` is supplied,
    its hash must match the recorded configHash.

    The attestation must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the issuer's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone,
    unless the issuer's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, subject).
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    key = _core.issuer_key(attestation, public_key, issuer_did=issuer_did)
    if key is None:
        return False, None
    subject = _core.check(
        "verify_provenance_attestation",
        {
            "attestation": attestation,
            "publicKey": key[0],
            "issuerDid": key[1],
            "config": config,
            **rule,
        },
        now,
    )
    if not isinstance(subject, dict):
        return False, None
    return True, subject


def verify_provenance_chain(
    attestations: List[Dict[str, Any]],
    public_key: Any,
    *,
    robot_did: str,
    now: Optional[datetime] = None,
    issuer_did: Optional[str] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify an ordered OTA history of provenance attestations for `robot_did`.

    Every attestation must verify and be about `robot_did`; each one after
    the first must name the previous one by :func:`provenance_attestation_id`
    as ``supersedes`` and be dated no earlier than it. Each earlier
    attestation must still have been valid when the next was made, and the
    last at `now`. `issuer_did` pins the signer of every attestation (with
    `public_key` None, a did:key signer verifies only when it is named).

    Each attestation must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the issuer's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone,
    unless the issuer's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, latest_subject).
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    if not isinstance(attestations, list) or not attestations or not robot_did:
        return False, None
    keys = _core.key_map(public_key, _core.issuers_of(attestations), issuer_did=issuer_did)
    latest = _core.check(
        "verify_provenance_chain",
        {
            "params": {"attestations": attestations, "publicKeys": keys, "robotDid": robot_did},
            **rule,
        },
        now,
    )
    if not isinstance(latest, dict):
        return False, None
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
