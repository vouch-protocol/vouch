"""
Root of Trust for robot identity: bind a hardware-rooted robot to a recognized
manufacturer, anchored to one pinned Vouch Protocol root.

The Root of Trust for Machine Identity lets a pinned Vouch root recognize issuers,
and a recognized issuer bind a subject DID to attributes, verified offline against
the one pinned root. This extends that to robots. A recognized manufacturer (an
issuer the root granted the ``issueRobotIdentity`` action) issues an identity that
binds a robot's DID and its hardware-rooted key to attributes such as make, model,
serial, and owner. The robot separately holds a hardware-attested RobotIdentityCredential
(vouch.profiles.robotics.identity) proving its key is bound to a secure element.

`verify_robot_identity_chain` closes the loop: from one pinned root, a verifier
confirms that the robot is a legitimate robot from a recognized manufacturer
(the authority chain), that the robot's own credential names the same robot and
the same key, and, when the manufacturer also bound the hardware-root key, that
the secure-element attestation comes from that exact hardware key. Only then is
the result marked ``hardware_rooted``. A hardware-root key that only the robot
itself names proves nothing about hardware, so it never sets that flag. It follows the anchor-once model and the reason-code style
of the underlying root_of_trust.

This is the open layer: a single recognized manufacturer issues the identity and a
single pinned root anchors it. Quorum issuance across multiple recognized
manufacturers and continuous behavioral binding of the robot to its identity are
out of scope for the open layer.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Dict, Optional

from vouch.identity import root_of_trust
from vouch.verifier import _coerce_ed25519_public_key


ACTION_ISSUE_ROBOT_IDENTITY = root_of_trust.ACTION_ISSUE_ROBOT_IDENTITY


@dataclass
class RobotIdentityChainResult:
    """
    Outcome of :func:`verify_robot_identity_chain`.

      ok: True only if the authority chain verified against the pinned root AND the
        robot's own credential names the same robot and the vouched key.
      reason: Structured failure reason when ok is False, else None.
      robot_did: The robot the identity describes.
      issuer_did: The recognized manufacturer that issued the identity.
      root_did: The pinned Vouch root the chain anchored to.
      attributes: The identity attributes the manufacturer bound.
      hardware_rooted: True only when the manufacturer bound the hardware-root key
        (``hardwareRootKey``) and the robot's secure-element attestation was made by
        exactly that key.
    """

    ok: bool
    reason: Optional[str] = None
    robot_did: Optional[str] = None
    issuer_did: Optional[str] = None
    root_did: Optional[str] = None
    attributes: Optional[Dict[str, Any]] = field(default=None)
    hardware_rooted: bool = False


def build_robot_identity(
    issuer_signer: Any,
    *,
    robot_did: str,
    hardware_key_multibase: str,
    attributes: Dict[str, Any],
    valid_seconds: Optional[int] = None,
    valid_from: Optional[datetime] = None,
    created: Optional[datetime] = None,
    credential_status: Optional[Dict[str, Any]] = None,
    credential_id: Optional[str] = None,
    hardware_root_key_multibase: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Issue an authority robot identity: a recognized manufacturer binds `robot_did`,
    its hardware-rooted key (`hardware_key_multibase`, the robot's Ed25519 key as a
    multikey), and identity `attributes` (make, model, serial, owner). The manufacturer
    must be a recognized issuer for the ``issueRobotIdentity`` action. The credential is
    an AgentIdentityCredential so the shared identity-chain verification applies, with the
    hardware key and a robot marker carried in the bound identity attributes.

    `hardware_root_key_multibase` is the public key of the robot's secure element
    (TPM or SE attestation key) as the manufacturer recorded it at production. Bind
    it so a verifier can tell the robot's hardware attestation comes from genuine
    hardware; without it, the chain verifies but is never marked hardware-rooted.
    """
    credential = root_of_trust._build(
        "robotIdentity",
        issuer_did=issuer_signer.did,
        valid_seconds=valid_seconds,
        valid_from=valid_from,
        credential_id=credential_id,
        credential_status=credential_status,
        robotDid=robot_did,
        hardwareKeyMultibase=hardware_key_multibase,
        attributes=attributes,
        hardwareRootKeyMultibase=hardware_root_key_multibase,
    )
    return root_of_trust._sign(issuer_signer, credential, created=created)


#: :func:`build_robot_identity` by its shared name
#: (``buildRobotIdentityCredential``), like ``build_agent_identity_credential``.
#: A maker signs it about a robot. It is a different call from
#: :func:`vouch.profiles.robotics.identity.mint_robot_identity`, where the robot
#: signs for itself. The same function under a second name.
build_robot_identity_credential = build_robot_identity

#: The refusal when the keys you hold are given under both names.
PINNED_KEYS_TWICE = "give this once, as pinned_keys or trusted_roots, not both"


def verify_robot_identity_chain(
    authority_identity: Dict[str, Any],
    recognized_issuer_credential: Dict[str, Any],
    robot_hardware_credential: Dict[str, Any],
    *,
    trusted_root: str,
    robot_public_key: Any,
    root_credential: Optional[Dict[str, Any]] = None,
    allow_did_resolution: bool = False,
    trusted_roots: Optional[Dict[str, str]] = None,
    clock_skew_seconds: int = 30,
    is_revoked: Optional[Callable[[Dict[str, Any]], bool]] = None,
    pinned_keys: Optional[Dict[str, str]] = None,
) -> RobotIdentityChainResult:
    """
    Verify a robot's identity against a single pinned Vouch root, confirming both
    provenance and hardware-rooting.

    From `trusted_root`, the pinned root DID:

    1. The authority chain: the recognized manufacturer must be recognized by the
       pinned root for the ``issueRobotIdentity`` action, and the authority identity
       must be signed by that manufacturer (via the shared identity-chain verify).
    2. The vouched key: the authority identity must carry a hardware key.
    3. The robot credential: the robot's own RobotIdentityCredential must verify
       under the key the manufacturer vouched for (`robot_public_key` must be that
       same key), name the same robot, and carry a valid secure-element attestation.
    4. The hardware root: when the manufacturer bound a ``hardwareRootKey``, the
       attestation's hardware key must be exactly that key (else
       ``hardware_root_mismatch``), and only then is ``hardware_rooted`` True.

    `pinned_keys` gives keys you already hold: a map from a DID to its key, so
    nothing is fetched for that DID. Use it for an issuer whose DID is not a
    did:key. `trusted_roots` is its earlier name and keeps working. Give the
    map under one of the two names, never both. It is a different thing from
    `trusted_root`, the one root you trust, so those two go together.

    Returns a :class:`RobotIdentityChainResult` with a reason code on any failure,
    matching the anchor-once, reason-code style of the underlying root_of_trust.

    Raises:
        TypeError: `pinned_keys` and `trusted_roots` are both given.
    """
    import base64

    from vouch import timefmt
    from vouch.crypto.ed25519_check import raw_public_key

    # Checked first, before any credential is read.
    if pinned_keys is not None and trusted_roots is not None:
        raise TypeError(PINNED_KEYS_TWICE)
    keys = trusted_roots if pinned_keys is None else pinned_keys
    # A caller error, not a verdict: a skew outside 0..120 is refused outright.
    timefmt.check_clock_skew(clock_skew_seconds)
    resolved = (
        _coerce_ed25519_public_key(robot_public_key) if robot_public_key is not None else None
    )
    result = root_of_trust.walk_chain(
        {
            "op": "verifyRobotChain",
            "authorityIdentity": authority_identity,
            "recognized": recognized_issuer_credential,
            "hardwareCredential": robot_hardware_credential,
            "robotPublicKey": None
            if resolved is None
            else base64.b64encode(raw_public_key(resolved)).decode("ascii"),
            "trustedRoot": root_of_trust.root_of_trust_pin(trusted_root),
            "root": root_credential,
            "clockSkewSeconds": clock_skew_seconds,
        },
        credentials={"recognized": recognized_issuer_credential, "identity": authority_identity},
        trusted_roots=keys,
        allow_did_resolution=allow_did_resolution,
        is_revoked=is_revoked,
    )
    return RobotIdentityChainResult(
        ok=bool(result["ok"]),
        reason=result["reason"],
        robot_did=result["robotDid"],
        issuer_did=result["issuerDid"],
        root_did=result["rootDid"],
        attributes=result["attributes"],
        hardware_rooted=bool(result["hardwareRooted"]),
    )


__all__ = [
    "ACTION_ISSUE_ROBOT_IDENTITY",
    "RobotIdentityChainResult",
    "build_robot_identity",
    "build_robot_identity_credential",
    "verify_robot_identity_chain",
    "PINNED_KEYS_TWICE",
]
