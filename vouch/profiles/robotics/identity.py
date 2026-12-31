"""
Hardware-rooted robot identity and lifecycle credential profile (Phase 5.1).

A documented profile for a robot's verifiable identity, bound to a hardware root
of trust (a TPM or a secure element), plus a reference implementation. It is the
open, vendor-neutral alternative to closed or state-run robot-ID schemes.

A RobotIdentityCredential is an eddsa-jcs-2022 VC whose subject carries the
robot's make, model, and serial, a lifecycle history, and a `hardwareRoot` block.
The hardware root signs a binding over (robot DID, robot key). A verifier checks
both the credential proof (the robot key) and the hardware attestation (the root
key).

The credential is self-issued, so the hardware-root key inside it is only a
claim until something the verifier trusts names that same key: a manufacturer
credential (see vouch.profiles.robotics.root_identity) or a key the verifier pinned and
passes as ``hardware_root_key``. Without such a pin, a passing check shows that
some key signed the binding, not that the key lives in genuine hardware.

The hardware root is pluggable. `SoftwareRootOfTrust` is the reference; a real
deployment substitutes a TPM- or secure-element-backed implementation that signs
with a hardware-resident attestation key. The interface is the contract such a
backend satisfies.
"""

from __future__ import annotations

import base64
from abc import ABC, abstractmethod
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from vouch.crypto import data_integrity_hybrid, multikey
from vouch.crypto.jcs import canonicalize
from vouch.profiles.robotics._signing import attach_proof
from vouch.profiles.robotics import _core
from vouch.profiles.robotics._verify import raw_key_bytes
from vouch._lifetime import check_valid_seconds

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
ROBOT_IDENTITY_TYPE = "RobotIdentityCredential"


class RoboticsError(Exception):
    """Raised on malformed robot-identity input."""


# ---------------------------------------------------------------------------
# Hardware root of trust
# ---------------------------------------------------------------------------


class HardwareRootOfTrust(ABC):
    """
    A hardware-resident key that attests the robot's software identity key.

    A TPM backend signs with an Attestation Key (AK) derived from the
    Endorsement Key; a secure-element backend signs with a device key fused at
    manufacture. Both satisfy this interface.
    """

    @abstractmethod
    def public_key_raw(self) -> bytes:
        """The 32-byte Ed25519 public key of the hardware root."""

    @abstractmethod
    def sign(self, data: bytes) -> bytes:
        """Sign `data` with the hardware-resident key."""

    @property
    def kind(self) -> str:
        return "Software"

    def public_key_multibase(self) -> str:
        return multikey.encode_ed25519_public(self.public_key_raw())


class SoftwareRootOfTrust(HardwareRootOfTrust):
    """
    Reference root of trust backed by a local Ed25519 key. Stands in for a TPM
    or secure element in development and tests. NOT a hardware root: a real
    deployment MUST use a hardware-backed implementation.
    """

    def __init__(self, seed: Optional[bytes] = None, kind: str = "Software") -> None:
        self._sk = (
            Ed25519PrivateKey.from_private_bytes(seed) if seed else Ed25519PrivateKey.generate()
        )
        self._kind = kind

    def public_key_raw(self) -> bytes:
        return self._sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    def sign(self, data: bytes) -> bytes:
        return self._sk.sign(data)

    @property
    def kind(self) -> str:
        return self._kind


# ---------------------------------------------------------------------------
# Binding and minting
# ---------------------------------------------------------------------------


def _binding_bytes(robot_did: str, robot_key_multibase: str) -> bytes:
    """Canonical bytes the hardware root signs to bind the identity key."""
    return canonicalize({"key": robot_key_multibase, "robotDid": robot_did})


def _mb64(b: bytes) -> str:
    return "u" + base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def mint_robot_identity(
    robot_signer: Any,
    root: HardwareRootOfTrust,
    *,
    make: str,
    model: str,
    serial: str,
    owner: Optional[str] = None,
    lifecycle: Optional[List[Dict[str, Any]]] = None,
    valid_seconds: Optional[int] = None,
    valid_from: Optional[datetime] = None,
    created: Optional[datetime] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Mint a hardware-attested RobotIdentityCredential. The robot self-issues the
    credential with its Vouch key (`robot_signer`); the hardware root signs a
    binding over the robot DID and key, embedded as `hardwareRoot.attestation`.
    `created` overrides the proof timestamp for reproducible test vectors.

    ``post_quantum`` (True by default) signs it with two proofs, the Ed25519
    one and an ML-DSA one, so the robot must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone.

    Raises:
        ValueError: The robot holds no ML-DSA key (add one, or pass
            ``post_quantum=False``).
    """
    how = _core.signing_params(robot_signer, post_quantum)
    check_valid_seconds(valid_seconds)
    robot_did = robot_signer.get_did()
    robot_key_mb = robot_signer.get_public_key_multikey()
    attestation = root.sign(_binding_bytes(robot_did, robot_key_mb))

    issued = (valid_from or datetime.now(timezone.utc)).astimezone(timezone.utc)
    params: Dict[str, Any] = {
        "robotDid": robot_did,
        "make": make,
        "model": model,
        "serial": serial,
        "owner": owner,
        "rootKind": root.kind,
        "rootPublicMultibase": root.public_key_multibase(),
        "attestation": _mb64(attestation),
        "lifecycle": lifecycle or None,
        "validFrom": _iso(issued),
    }
    if valid_seconds is not None:
        params["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    credential = _core.call(
        "mint_robot_identity",
        {"robotSeed": _core.seed_of(robot_signer), "params": {**params, **how}},
    )
    if created is not None:
        credential.pop("proof", None)
        if post_quantum:
            return data_integrity_hybrid.sign_proof_set(
                credential,
                ed25519_private_key=robot_signer._raw_priv,
                ed25519_verification_method=robot_signer.verification_method_id(),
                mldsa_secret_key=robot_signer._mldsa_secret,
                mldsa_verification_method=robot_signer.mldsa_verification_method_id(),
                created=created,
            )
        attach_proof(credential, robot_signer, created=created)
    return credential


def verify_robot_identity(
    credential: Dict[str, Any],
    robot_public_key: Any,
    *,
    hardware_root_key: Any = None,
    now: Optional[datetime] = None,
    robot_did: Optional[str] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a RobotIdentityCredential.

    Checks the credential proof, bound to the issuer (see
    :func:`vouch.profiles.robotics._verify.verify_robotics_credential`), that the
    issuer is the robot itself (``credentialSubject.id``), the validity
    window at ``now``, and the hardware-root attestation binding the robot
    key to the hardware-root key.

    Args:
        credential: The RobotIdentityCredential.
        robot_public_key: The robot's key: a ``{robot_did: key}`` map, a
            resolver, or (for a did:key robot) the bare key.
        hardware_root_key: When given, the credential's hardware-root key must
            be exactly this key (a pin from a manufacturer or a registry).
        now: Moment to check the window at (defaults to the wall clock).
        mldsa_keys: The ML-DSA public keys you know, ``{DID: key}``. The
            credential's ML-DSA proof must hold under the robot's key.
        require_post_quantum: True (the default) refuses a credential with
            the Ed25519 proof alone. False accepts it, unless the robot's
            ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, credentialSubject).
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    key = _core.issuer_key(credential, robot_public_key, issuer_did=robot_did)
    if key is None:
        return False, None
    pin = None
    if hardware_root_key is not None:
        pinned = raw_key_bytes(hardware_root_key)
        if pinned is None:
            return False, None
        pin = multikey.encode_ed25519_public(pinned)
    subject = _core.check(
        "verify_robot_identity",
        {
            "credential": credential,
            "robotPub": key[0],
            "issuerDid": key[1],
            "hardwareRootMb": pin,
            **rule,
        },
        now,
    )
    if not isinstance(subject, dict):
        return False, None
    return True, subject


def lifecycle_event(
    event: str,
    *,
    actor: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
    timestamp: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Build a lifecycle history entry (manufactured, commissioned, transferred, decommissioned, ...)."""
    entry: Dict[str, Any] = {
        "event": event,
        "timestamp": _iso(timestamp or datetime.now(timezone.utc)),
    }
    if actor is not None:
        entry["actor"] = actor
    if details is not None:
        entry["details"] = details
    return entry


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = [
    "ROBOT_IDENTITY_TYPE",
    "RoboticsError",
    "HardwareRootOfTrust",
    "SoftwareRootOfTrust",
    "mint_robot_identity",
    "verify_robot_identity",
    "lifecycle_event",
]
