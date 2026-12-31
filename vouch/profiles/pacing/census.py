"""
Attested device census for period compute accounting (PAD-125).

The unit of accounting is the enrolled device population, not the list of
workloads an operator chooses to disclose. Each accelerator is enrolled by a
signed credential binding its own device key to a hardware attestation, the set
of enrollments is accumulated into a Merkle tree, and the root together with the
cardinality forms the census commitment for a period.

The census is a chained quantity. The population for a period is derived from
the previous census plus signed enrollment and decommission records, so a device
cannot appear or disappear without a dated, attributable credential saying so.
A decommission counts only for the period it names, and the prior census root is
recomputed from the prior enrollments, so neither an old record nor a restated
prior population can change the count.

What this module proves is that the census is consistent with the operator's
own signed records. It does not check device keys or hardware attestations: the
attestation is carried opaquely, and a device record is signed by whatever key
the operator enrolled. So the census is complete over what the operator
enrolled. Whether every real accelerator was enrolled rests on checking that
attestation evidence, which is outside this module.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from vouch.profiles.pacing._common import (
    PacingError,
    Proofs,
    base_credential,
    content_digest_bytes,
    digest_bytes,
    mb64,
    merkle_root,
    subject_of,
)

ENROLLMENT_TYPE = "VouchDeviceEnrollmentCredential"
DECOMMISSION_TYPE = "VouchDeviceDecommissionCredential"

REASON_INVALID_PROOF = "invalid_proof"
REASON_DUPLICATE_DEVICE = "duplicate_device"
REASON_UNKNOWN_DEVICE = "unknown_device"
REASON_OPERATOR_MISMATCH = "operator_mismatch"
REASON_CENSUS_MISMATCH = "census_mismatch"
REASON_WRONG_PERIOD = "wrong_period"


def enroll_device(
    operator_signer: Any,
    *,
    device_did: str,
    device_id: str,
    hardware_attestation: Dict[str, Any],
    device_class: str = "accelerator",
    post_quantum: bool = False,
) -> Dict[str, Any]:
    """
    Issue an enrollment credential binding a device key to the operator.

    Args:
        operator_signer: The operator's ``Signer``.
        device_did: The device's own decentralized identifier.
        device_id: A stable device identifier such as a serial number.
        hardware_attestation: The device's hardware attestation evidence, carried
            opaquely and bound by the credential's canonical digest.
        device_class: The class of device being enrolled.

    With ``post_quantum=True`` the record gets two proofs, Ed25519 and ML-DSA,
    and a signer with no ML-DSA key is refused. By default the Ed25519 key
    signs alone.
    """
    if not device_did or not isinstance(device_did, str):
        raise PacingError("device_did is required")
    if not device_id or not isinstance(device_id, str):
        raise PacingError("device_id is required")
    if not isinstance(hardware_attestation, dict):
        raise PacingError("hardware_attestation must be a JSON object")
    return base_credential(
        operator_signer,
        ENROLLMENT_TYPE,
        {
            "id": device_did,
            "deviceId": device_id,
            "deviceClass": device_class,
            "operator": operator_signer.get_did(),
            "hardwareAttestation": dict(hardware_attestation),
        },
        post_quantum=post_quantum,
    )


def decommission_device(
    operator_signer: Any,
    *,
    device_did: str,
    period: str,
    reason: str,
    census_commitment: Optional[str] = None,
    post_quantum: bool = False,
) -> Dict[str, Any]:
    """
    Issue a decommission or maintenance record explaining a device's absence.

    A device that contributes no work record for a period must be covered by one
    of these, otherwise the period accounting is incomplete and the restraint
    attestation over it does not verify.

    With ``post_quantum=True`` the record gets two proofs, Ed25519 and ML-DSA,
    and a signer with no ML-DSA key is refused. By default the Ed25519 key
    signs alone.
    """
    if not device_did or not isinstance(device_did, str):
        raise PacingError("device_did is required")
    if not period or not isinstance(period, str):
        raise PacingError("period is required")
    if not reason or not isinstance(reason, str):
        raise PacingError("reason is required")
    subject: Dict[str, Any] = {
        "id": device_did,
        "operator": operator_signer.get_did(),
        "period": period,
        "reason": reason,
    }
    if census_commitment:
        subject["censusCommitment"] = census_commitment
    return base_credential(operator_signer, DECOMMISSION_TYPE, subject, post_quantum=post_quantum)


def _enrollment_leaf(credential: Dict[str, Any]) -> bytes:
    """
    The census leaf value for an enrollment credential: its content digest.

    The SHA-256 of the credential's canonical JSON without its proof, so the
    same signed enrollment in any form gives the same census root.
    """
    return content_digest_bytes(credential)


@dataclass(frozen=True)
class Census:
    """An operator's enrolled device population for a period."""

    operator: str
    root: str
    cardinality: int
    device_dids: Tuple[str, ...] = field(default_factory=tuple)

    @property
    def commitment(self) -> Dict[str, Any]:
        """The published census commitment: root plus cardinality."""
        return {"operator": self.operator, "root": self.root, "cardinality": self.cardinality}

    @property
    def commitment_digest(self) -> str:
        """A single string identifying this census, used to bind records to it."""
        return mb64(digest_bytes(self.commitment))

    def contains(self, device_did: str) -> bool:
        """True if the device is in this census."""
        return device_did in self.device_dids


def build_census(
    operator_did: str,
    enrollments: Sequence[Dict[str, Any]],
    device_public_keys: Dict[str, Any],
    *,
    mldsa_keys: Optional[Dict[str, Any]] = None,
    require_post_quantum: Optional[bool] = None,
) -> Tuple[Optional[Census], List[str]]:
    """
    Build a census from verified enrollment credentials.

    Every enrollment must carry a valid proof from the operator, name the same
    operator, and name a device exactly once. Returns ``(census, reasons)``; the
    census is None when any reason is present. The census root is built over
    each enrollment's content digest (without its proof).

    Args:
        operator_did: The operator whose census this is.
        enrollments: Enrollment credentials.
        device_public_keys: Map of operator DID to public key, used to verify the
            issuer proof on each enrollment.

    ``mldsa_keys`` maps each signer's DID to its ML-DSA public key, and a record
    from one of those DIDs needs both proofs. With no keys given, a record with
    the Ed25519 proof alone is checked by it, and the log says so.
    ``require_post_quantum=True`` refuses such a record.
    """
    proofs = Proofs(mldsa_keys, require_post_quantum)
    reasons: List[str] = []
    seen: Dict[str, Dict[str, Any]] = {}
    operator_key = device_public_keys.get(operator_did)
    for credential in enrollments:
        refusal = proofs.refusal(credential, operator_key, ENROLLMENT_TYPE, signer=operator_did)
        if refusal is not None:
            reasons.append(refusal)
            continue
        subject = subject_of(credential)
        if subject.get("operator") != operator_did or credential.get("issuer") != operator_did:
            reasons.append(REASON_OPERATOR_MISMATCH)
            continue
        device_did = subject.get("id")
        if not isinstance(device_did, str) or not device_did:
            reasons.append(REASON_UNKNOWN_DEVICE)
            continue
        if device_did in seen:
            reasons.append(REASON_DUPLICATE_DEVICE)
            continue
        seen[device_did] = credential
    if reasons:
        return None, reasons

    ordered = sorted(seen.items(), key=lambda item: item[0])
    leaves = [_enrollment_leaf(credential) for _, credential in ordered]
    census = Census(
        operator=operator_did,
        root=mb64(merkle_root(leaves)),
        cardinality=len(leaves),
        device_dids=tuple(did for did, _ in ordered),
    )
    return census, []


def _census_root(credentials: Dict[str, Dict[str, Any]]) -> Tuple[str, Tuple[str, ...]]:
    """The census root and ordered device list over a device-to-enrollment map."""
    ordered = sorted(credentials.items(), key=lambda item: item[0])
    leaves = [_enrollment_leaf(credential) for _, credential in ordered]
    return mb64(merkle_root(leaves)), tuple(did for did, _ in ordered)


def chain_census(
    prior: Census,
    *,
    period: str,
    enrollments: Sequence[Dict[str, Any]],
    decommissions: Sequence[Dict[str, Any]],
    prior_enrollments: Sequence[Dict[str, Any]],
    public_keys: Dict[str, Any],
    mldsa_keys: Optional[Dict[str, Any]] = None,
    require_post_quantum: Optional[bool] = None,
) -> Tuple[Optional[Census], List[str]]:
    """
    Derive the next period's census from the prior one plus signed changes.

    An enrollment for a device already present, or a decommission for a device
    not present, is a reason rather than a silent no-op, so the population is an
    accumulated quantity that cannot be restated freely from period to period.

    Args:
        prior: The prior period's census.
        period: The period the new census is for. Every decommission must name
            this period, so an old record cannot remove a device later.
        enrollments: New enrollment credentials for this period.
        decommissions: Decommission credentials for this period.
        prior_enrollments: The enrollments behind ``prior``. Their root and count
            are recomputed and must match ``prior``.
        public_keys: Map of operator DID to public key.

    ``mldsa_keys`` maps each signer's DID to its ML-DSA public key, and a record
    from one of those DIDs needs both proofs. With no keys given, a record with
    the Ed25519 proof alone is checked by it, and the log says so.
    ``require_post_quantum=True`` refuses such a record.
    """
    proofs = Proofs(mldsa_keys, require_post_quantum)
    if not period or not isinstance(period, str):
        raise PacingError("period is required")
    reasons: List[str] = []
    operator = prior.operator
    operator_key = public_keys.get(operator)
    surviving: Dict[str, Dict[str, Any]] = {}

    def from_operator(credential: Dict[str, Any]) -> bool:
        subject = credential.get("credentialSubject") or {}
        return credential.get("issuer") == operator and subject.get("operator") == operator

    for credential in prior_enrollments:
        refusal = proofs.refusal(credential, operator_key, ENROLLMENT_TYPE, signer=operator)
        if refusal is not None:
            reasons.append(refusal)
            continue
        if not from_operator(credential):
            reasons.append(REASON_OPERATOR_MISMATCH)
            continue
        device_did = subject_of(credential).get("id")
        if not isinstance(device_did, str) or not prior.contains(device_did):
            continue
        if device_did in surviving:
            reasons.append(REASON_DUPLICATE_DEVICE)
            continue
        surviving[device_did] = credential
    prior_root, prior_devices = _census_root(surviving)
    if (
        set(surviving) != set(prior.device_dids)
        or prior_root != prior.root
        or len(surviving) != prior.cardinality
        or prior_devices != tuple(sorted(prior.device_dids))
    ):
        reasons.append(REASON_CENSUS_MISMATCH)

    for credential in decommissions:
        refusal = proofs.refusal(credential, operator_key, DECOMMISSION_TYPE, signer=operator)
        if refusal is not None:
            reasons.append(refusal)
            continue
        if not from_operator(credential):
            reasons.append(REASON_OPERATOR_MISMATCH)
            continue
        subject = subject_of(credential)
        if subject.get("period") != period:
            reasons.append(REASON_WRONG_PERIOD)
            continue
        bound = subject.get("censusCommitment")
        if bound is not None and bound != prior.commitment_digest:
            reasons.append(REASON_CENSUS_MISMATCH)
            continue
        device_did = subject.get("id")
        if not isinstance(device_did, str) or device_did not in surviving:
            reasons.append(REASON_UNKNOWN_DEVICE)
            continue
        del surviving[device_did]

    for credential in enrollments:
        refusal = proofs.refusal(credential, operator_key, ENROLLMENT_TYPE, signer=operator)
        if refusal is not None:
            reasons.append(refusal)
            continue
        if not from_operator(credential):
            reasons.append(REASON_OPERATOR_MISMATCH)
            continue
        subject = subject_of(credential)
        device_did = subject.get("id")
        if not isinstance(device_did, str) or not device_did:
            reasons.append(REASON_UNKNOWN_DEVICE)
            continue
        if device_did in surviving:
            reasons.append(REASON_DUPLICATE_DEVICE)
            continue
        surviving[device_did] = credential

    if reasons:
        return None, reasons

    root, devices = _census_root(surviving)
    census = Census(operator=operator, root=root, cardinality=len(devices), device_dids=devices)
    return census, []


def census_device_dids(enrollments: Iterable[Dict[str, Any]]) -> List[str]:
    """Device identifiers named by a set of enrollment credentials, in order."""
    dids: List[str] = []
    for credential in enrollments:
        subject = credential.get("credentialSubject") or {}
        device_did = subject.get("id")
        if isinstance(device_did, str) and device_did:
            dids.append(device_did)
    return dids
