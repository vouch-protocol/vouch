"""
Robot lifecycle: ownership transfer, key rotation, and decommissioning.

A robot outlives its first owner. It is commissioned, resold, repurposed, and
eventually scrapped, and each of those transitions needs to be cryptographically
accountable so the chain of custody, the key history, and the end of life are
verifiable.

  - Ownership transfer: the current owner signs a transfer of the robot to a new
    owner. Linking each transfer to the previous one forms a chain of custody.
  - Key rotation: the robot's current key authorizes a new key, forming a key
    history (for a routine rotation or after a compromise).
  - Decommission: an owner or authority signs the retirement of the robot, after
    which a verifier should refuse to trust it.

This is the open layer: plain, signed lifecycle credentials. Hosted ownership
registries, managed rotation pipelines, and fleet decommissioning services are
out of scope for the open layer.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional, Set, Union

from vouch.profiles.robotics.identity import RoboticsError
from vouch.profiles.robotics import _core
from vouch.profiles.robotics._verify import (
    issuer_id,
    raw_key_bytes,
)
from vouch._lifetime import check_valid_seconds

Now = Optional[Union[datetime, str]]

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
OWNERSHIP_TRANSFER_TYPE = "RobotOwnershipTransferCredential"
KEY_ROTATION_TYPE = "RobotKeyRotationCredential"
DECOMMISSION_TYPE = "RobotDecommissionCredential"


# ---------------------------------------------------------------------------
# Ownership transfer (chain of custody)
# ---------------------------------------------------------------------------


def build_ownership_transfer(
    current_owner_signer: Any,
    *,
    robot_did: str,
    to_owner: str,
    from_owner: Optional[str] = None,
    prev_transfer_id: Optional[str] = None,
    transferred_at: Optional[datetime] = None,
    credential_id: Optional[str] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Build a signed transfer of `robot_did` from the current owner to `to_owner`.
    The signer is the current owner; `from_owner` defaults to the signer's DID.
    `prev_transfer_id` links this transfer to the previous one, forming a chain:
    it must be the previous transfer's ``id``. `credential_id` sets this
    transfer's ``id`` (a fresh urn:uuid by default).

    ``post_quantum`` (True by default) signs the transfer with two proofs,
    the Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA
    key. ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(current_owner_signer, post_quantum)
    if not robot_did or not to_owner:
        raise RoboticsError("robot_did and to_owner are required")
    issued = (transferred_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    params = {
        "issuerDid": current_owner_signer.get_did(),
        "robotDid": robot_did,
        "toOwner": to_owner,
        "fromOwner": from_owner or current_owner_signer.get_did(),
        "prevTransferId": prev_transfer_id,
        "credentialId": credential_id or f"urn:uuid:{uuid.uuid4()}",
        "validFrom": _iso(issued),
    }
    return _core.call(
        "build_ownership_transfer",
        {"currentOwnerSeed": _core.seed_of(current_owner_signer), "params": {**params, **how}},
    )


def verify_ownership_transfer(
    credential: Dict[str, Any],
    current_owner_public_key: Any,
    *,
    robot_did: Optional[str] = None,
    now: Now = None,
    from_owner: Optional[str] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a transfer: the current owner's proof, and that the verified issuer
    is the fromOwner (only the current owner can transfer the robot).

    The transfer must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the owner's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone,
    unless the owner's ML-DSA key is in ``mldsa_keys``.

    Args:
        credential: The transfer credential.
        current_owner_public_key: The owner's key: a ``{owner_did: key}`` map,
            a resolver, or (for a did:key owner) the bare key.
        robot_did: When given, the transfer must be for this robot.
        now: Moment to check validFrom against (defaults to the wall clock).
        from_owner: The owner the caller expects to have signed. With no
            key, a did:key owner verifies under its own key only when this
            names it.

    Returns:
        (ok, credentialSubject).
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    key = _core.issuer_key(credential, current_owner_public_key, issuer_did=from_owner)
    if key is None:
        return False, None
    subject = _core.check(
        "verify_ownership_transfer",
        {
            "credential": credential,
            "publicKey": key[0],
            "issuerDid": key[1],
            "robotDid": robot_did,
            **rule,
        },
        now,
    )
    if not isinstance(subject, dict):
        return False, None
    return True, subject


def build_ownership_head(
    robot_signer: Any,
    *,
    robot_did: str,
    owner: str,
    head_transfer_id: Optional[str] = None,
    challenge: Optional[str] = None,
    attested_at: Optional[datetime] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Build a ``RobotCustodyHead``: the robot signs who owns it now and which
    transfer it follows.

    The robot signs this when it accepts a transfer, and again whenever a
    verifier asks (pass the verifier's ``challenge`` so the answer can't be
    replayed). A former owner no longer holds the robot, so it can't get a
    fresh head that names itself after a sale.

    ``post_quantum`` (True by default) signs the head with two proofs, the
    Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone.

    Args:
        robot_signer: The robot's own signer.
        robot_did: The robot's DID.
        owner: The ``toOwner`` of the newest transfer the robot accepted, or
            the origin owner before any transfer.
        head_transfer_id: The ``id`` of that newest transfer (None before any).
        challenge: A verifier's challenge to echo.
        attested_at: When the statement is made (defaults to now).

    Returns:
        The signed credential.
    """
    how = _core.signing_params(robot_signer, post_quantum)
    if not robot_did or not owner:
        raise RoboticsError("robot_did and owner are required")
    params: Dict[str, Any] = {
        "robotDid": robot_did,
        "owner": owner,
        "headTransferId": head_transfer_id,
        "challenge": challenge,
    }
    if attested_at is not None:
        params["attestedAt"] = _iso(attested_at)
    return _core.call(
        "build_custody_head",
        {"robotSeed": _core.seed_of(robot_signer), "params": {**params, **how}},
    )


def verify_ownership_chain(
    transfers: List[Dict[str, Any]],
    public_keys: Dict[str, Any],
    *,
    robot_did: str,
    origin_owner: Optional[str] = None,
    custody_head: Optional[Dict[str, Any]] = None,
    challenge: Optional[str] = None,
    max_age_seconds: Optional[int] = None,
    history_only: bool = False,
    now: Now = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "tuple[bool, Optional[str]]":
    """
    Verify a chain of custody and who owns the robot now.

    The links: every transfer must be for ``robot_did``, verify under the
    owner who signed it (keys from ``public_keys``, a map keyed by DID), name
    the previous transfer's ``id`` as its ``prevTransferId``, and be dated no
    earlier than the previous one. Each toOwner must be the next transfer's
    fromOwner, and the first fromOwner must be ``origin_owner`` (required:
    anyone can sign a first transfer of any robot from themselves).

    The end: a chain cut short still links, so the robot's own
    ``custody_head`` (see :func:`build_ownership_head`) must confirm it. The head
    must verify under the robot's key (from ``public_keys``, or a did:key
    robot's own), name the last transfer and its toOwner, be no older than
    ``max_age_seconds`` (one day by default) and, when ``challenge`` is given,
    carry it.

    ``history_only=True`` checks the links alone, for an audit of past sales.
    The result then names no current owner.

    Every transfer and the custody head must carry two proofs, Ed25519 and
    ML-DSA, by default: ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives
    each signer's ML-DSA key. ``require_post_quantum=False`` accepts the
    Ed25519 proof alone, unless that signer's ML-DSA key is in
    ``mldsa_keys``.

    Returns:
        (ok, current_owner). With ``history_only``, (ok, None).
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    if not isinstance(robot_did, str) or not robot_did or not isinstance(transfers, list):
        return False, None
    if not isinstance(origin_owner, str) or not origin_owner:
        return False, None
    if custody_head is not None and not isinstance(custody_head, dict):
        return False, None
    signed = list(transfers) + ([custody_head] if custody_head is not None else [])
    keys = _core.key_map(public_keys, _core.issuers_of(signed))
    res = _core.check(
        "verify_custody_chain",
        {
            "params": {
                "transfers": transfers,
                "publicKeys": keys,
                "originOwner": origin_owner,
                "robotDid": robot_did,
                "custodyHead": custody_head,
                "challenge": challenge,
                "maxAgeSeconds": max_age_seconds,
                "historyOnly": bool(history_only),
            },
            **rule,
        },
        now,
    )
    if not isinstance(res, dict) or not res.get("ok"):
        return False, None
    return True, res.get("currentOwner")


# ---------------------------------------------------------------------------
# Key rotation (key history)
# ---------------------------------------------------------------------------


def build_key_rotation(
    old_key_signer: Any,
    *,
    robot_did: str,
    new_key_multibase: str,
    reason: Optional[str] = None,
    rotated_at: Optional[datetime] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Build a key-rotation credential in which the robot's current (old) key
    authorizes a new key. Signed by the old key, so anyone trusting the old key
    can trust the new one.

    ``post_quantum`` (True by default) signs the rotation with two proofs,
    the Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA
    key. ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(old_key_signer, post_quantum)
    if not new_key_multibase:
        raise RoboticsError("new_key_multibase is required")
    issued = (rotated_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    params = {
        "robotDid": robot_did,
        "newKey": new_key_multibase,
        "reason": reason,
        "validFrom": _iso(issued),
    }
    return _core.call(
        "build_key_rotation",
        {"oldKeySeed": _core.seed_of(old_key_signer), "params": {**params, **how}},
    )


def _trusted_entry(keys: Any, issuer: str) -> Any:
    """The caller's trusted key for ``issuer``: from a ``{did: key}`` map or resolver, or bare."""
    if isinstance(keys, dict) and "kty" not in keys:
        return keys.get(issuer)
    if callable(keys) and not hasattr(keys, "public_bytes"):
        try:
            return keys(issuer)
        except Exception:  # noqa: BLE001
            return None
    return keys


def verify_key_rotation(
    credential: Dict[str, Any],
    old_public_key: Any,
    *,
    robot_did: Optional[str] = None,
    now: Now = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a key rotation: the robot's OLD key signed it, binding the new key.

    The rotation is a self-attestation: the issuer must be the robot
    (``credentialSubject.id``), and ``previousKey`` must decode to exactly
    the key the caller trusts as the robot's current key (``old_public_key``).
    The proof is checked under that key.

    The rotation must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the robot's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone,
    unless the robot's ML-DSA key is in ``mldsa_keys``.

    Args:
        credential: The rotation credential.
        old_public_key: The key the caller already trusts as this robot's
            current key: a bare key, or a ``{robot_did: key}`` map / resolver.
        robot_did: When given, the rotation must be for this robot.
        now: Moment to check validFrom against (defaults to the wall clock).

    Returns:
        (ok, credentialSubject) with ``newKey`` the authorized successor.
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    if not isinstance(credential, dict):
        return False, None
    issuer = issuer_id(credential.get("issuer"))
    if issuer is None:
        return False, None
    trusted_raw = raw_key_bytes(_trusted_entry(old_public_key, issuer))
    if trusted_raw is None:
        return False, None
    subject = _core.check(
        "verify_key_rotation",
        {
            "credential": credential,
            "oldPublicKey": _core.b64(trusted_raw),
            "robotDid": robot_did,
            **rule,
        },
        now,
    )
    if not isinstance(subject, dict):
        return False, None
    return True, subject


def verify_key_history(
    rotations: List[Dict[str, Any]],
    origin_key_multibase: str,
    public_keys: Optional[Dict[str, Any]] = None,
    *,
    robot_did: Optional[str] = None,
    now: Now = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "tuple[bool, Optional[str]]":
    """
    Verify an ordered list of key rotations forms one linear key history.

    The history starts at ``origin_key_multibase``. Each rotation must be
    signed by the key it rotates from, and that key is decoded from the
    multibase itself (``public_keys`` is accepted for compatibility and
    ignored). Every rotation must be for the same robot (``robot_did`` when
    given, else the first rotation's robot) and dated no earlier than the
    one before. A key that appears twice (a fork or a cycle back to an
    earlier key) is refused.

    A robot whose DID is a did:key cannot rotate more than once in a way a
    verifier accepts: the rotation credential's issuer is the robot DID, and
    a did:key issuer's key is the key inside the DID, so only the origin key
    can sign. The second rotation is refused (fail closed). Robots that need
    repeated rotation use a DID method whose key can change (did:web,
    did:webvh) with the history checked here.

    Every rotation must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the robot's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone,
    unless the robot's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, current_key).
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    del public_keys  # keys come from the multibase values, never a caller label map
    if not isinstance(rotations, list) or not isinstance(origin_key_multibase, str):
        return False, None
    res = _core.check(
        "verify_key_history",
        {
            "params": {
                "rotations": rotations,
                "originKey": origin_key_multibase,
                "robotDid": robot_did,
            },
            **rule,
        },
        now,
    )
    if not isinstance(res, dict) or not res.get("ok"):
        return False, None
    return True, res.get("currentKey")


# ---------------------------------------------------------------------------
# Decommission (retirement)
# ---------------------------------------------------------------------------


def build_decommission(
    signer: Any,
    *,
    robot_did: str,
    reason: str,
    final_disposition: Optional[str] = None,
    decommissioned_at: Optional[datetime] = None,
    valid_seconds: Optional[int] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Build a signed decommission credential retiring `robot_did`. After
    decommissioning, a verifier should refuse to trust the robot. `signer` is the
    owner or an authority; `final_disposition` records the outcome (for example
    recycled, destroyed, or transferred to parts).

    ``post_quantum`` (True by default) signs the credential with two proofs,
    the Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA
    key. ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(signer, post_quantum)
    check_valid_seconds(valid_seconds)
    if not reason:
        raise RoboticsError("reason is required")
    issued = (decommissioned_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    params: Dict[str, Any] = {
        "issuerDid": signer.get_did(),
        "robotDid": robot_did,
        "reason": reason,
        "finalDisposition": final_disposition,
        "validFrom": _iso(issued),
    }
    if valid_seconds is not None:
        params["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return _core.call(
        "build_decommission", {"signerSeed": _core.seed_of(signer), "params": {**params, **how}}
    )


def verify_decommission(
    credential: Dict[str, Any],
    public_key: Any,
    *,
    trusted_authorities: Optional[Set[str]] = None,
    robot_did: Optional[str] = None,
    now: Now = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a decommission credential.

    The proof must be bound to the issuer (see
    :func:`vouch.profiles.robotics._verify.verify_robotics_credential`), and
    ``decommissionedBy`` must be that issuer. When ``trusted_authorities`` is
    supplied, the verified issuer DID must be in it, so only an attested
    authority can retire the robot.

    The credential must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the issuer's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone,
    unless the issuer's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, credentialSubject).
    """
    trusted = _core.trusted_list(trusted_authorities)
    if trusted is _core.NOT_A_SET:
        return False, None
    subject = _core.verify_params(
        "verify_decommission_params",
        credential,
        public_key,
        {"trustedAuthorities": trusted, "robotDid": robot_did},
        now,
        mldsa_keys=mldsa_keys,
        require_post_quantum=require_post_quantum,
    )
    if not isinstance(subject, dict):
        return False, None
    return True, subject


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = [
    "OWNERSHIP_TRANSFER_TYPE",
    "KEY_ROTATION_TYPE",
    "DECOMMISSION_TYPE",
    "build_ownership_transfer",
    "verify_ownership_transfer",
    "build_ownership_head",
    "verify_ownership_chain",
    "build_key_rotation",
    "verify_key_rotation",
    "verify_key_history",
    "build_decommission",
    "verify_decommission",
]
