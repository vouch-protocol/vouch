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
from typing import Any, Dict, List, Optional, Set, Union

from vouch.profiles.robotics.identity import RoboticsError
from vouch.profiles.robotics._signing import attach_proof
from vouch.profiles.robotics._verify import (
    WINDOW_FROM_REQUIRED,
    issuer_id,
    raw_key_bytes,
    time_ns,
    verify_robotics_credential,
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
) -> Dict[str, Any]:
    """
    Build a signed transfer of `robot_did` from the current owner to `to_owner`.
    The signer is the current owner; `from_owner` defaults to the signer's DID.
    `prev_transfer_id` links this transfer to the previous one, forming a chain:
    it must be the previous transfer's ``id``. `credential_id` sets this
    transfer's ``id`` (a fresh urn:uuid by default).
    """
    if not robot_did or not to_owner:
        raise RoboticsError("robot_did and to_owner are required")
    issued = (transferred_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    seller = from_owner or current_owner_signer.get_did()
    subject: Dict[str, Any] = {
        "id": robot_did,
        "fromOwner": seller,
        "toOwner": to_owner,
    }
    if prev_transfer_id is not None:
        subject["prevTransferId"] = prev_transfer_id

    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "id": credential_id or f"urn:uuid:{uuid.uuid4()}",
        "type": ["VerifiableCredential", OWNERSHIP_TRANSFER_TYPE],
        "issuer": current_owner_signer.get_did(),
        "validFrom": _iso(issued),
        "credentialSubject": subject,
    }
    return attach_proof(credential, current_owner_signer)


def verify_ownership_transfer(
    credential: Dict[str, Any],
    current_owner_public_key: Any,
    *,
    robot_did: Optional[str] = None,
    now: Now = None,
    from_owner: Optional[str] = None,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a transfer: the current owner's proof, and that the verified issuer
    is the fromOwner (only the current owner can transfer the robot).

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
    res = verify_robotics_credential(
        credential,
        current_owner_public_key,
        OWNERSHIP_TRANSFER_TYPE,
        now=now,
        window=WINDOW_FROM_REQUIRED,
        issuer_did=from_owner,
    )
    if not res.ok:
        return False, None
    subject = res.subject
    if not isinstance(subject.get("toOwner"), str) or not subject.get("toOwner"):
        return False, None
    if not isinstance(subject.get("fromOwner"), str) or not subject.get("fromOwner"):
        return False, None
    if res.issuer != subject.get("fromOwner"):
        return False, None
    if not isinstance(subject.get("id"), str) or not subject.get("id"):
        return False, None
    if robot_did is not None and subject.get("id") != robot_did:
        return False, None
    return True, subject


def verify_custody_chain(
    transfers: List[Dict[str, Any]],
    public_keys: Dict[str, Any],
    *,
    robot_did: str,
    origin_owner: Optional[str] = None,
    now: Now = None,
) -> "tuple[bool, Optional[str]]":
    """
    Verify an ordered list of transfer credentials forms a valid chain of custody.

    Every link must be for ``robot_did``, verify under the owner who signed it
    (keys from ``public_keys``, a map keyed by owner DID), name the previous
    link's ``id`` as its ``prevTransferId``, and be dated no earlier than the
    previous link. Each toOwner must be the next link's fromOwner, and the
    first fromOwner must be ``origin_owner``.

    ``origin_owner`` is required: a chain with no known starting owner proves
    nothing, since anyone can sign a first transfer of any robot from
    themselves to themselves. Without it the result is (False, None).

    Each link's issuer is pinned (``origin_owner``, then each toOwner), so a
    did:key owner verifies under its own key even when ``public_keys`` has no
    entry for it.

    Returns:
        (ok, current_owner).
    """
    if not isinstance(robot_did, str) or not robot_did or not isinstance(transfers, list):
        return False, None
    if not isinstance(origin_owner, str) or not origin_owner:
        return False, None
    expected_from = origin_owner
    current_owner: Optional[str] = origin_owner
    prev_id: Optional[str] = None
    prev_time: Optional[int] = None
    for i, transfer in enumerate(transfers):
        if not isinstance(transfer, dict):
            return False, None
        ok, subject = verify_ownership_transfer(
            transfer, public_keys, robot_did=robot_did, now=now, from_owner=expected_from
        )
        if not ok:
            return False, None
        if subject.get("fromOwner") != expected_from:
            return False, None
        this_time = time_ns(transfer.get("validFrom"))
        if this_time is None or (prev_time is not None and this_time < prev_time):
            return False, None
        if i > 0:
            if prev_id is None or subject.get("prevTransferId") != prev_id:
                return False, None
        this_id = transfer.get("id")
        prev_id = this_id if isinstance(this_id, str) and this_id else None
        prev_time = this_time
        current_owner = subject.get("toOwner")
        expected_from = current_owner
    return True, current_owner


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
) -> Dict[str, Any]:
    """
    Build a key-rotation credential in which the robot's current (old) key
    authorizes a new key. Signed by the old key, so anyone trusting the old key
    can trust the new one.
    """
    if not new_key_multibase:
        raise RoboticsError("new_key_multibase is required")
    issued = (rotated_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    subject: Dict[str, Any] = {
        "id": robot_did,
        "previousKey": old_key_signer.get_public_key_multikey(),
        "newKey": new_key_multibase,
    }
    if reason is not None:
        subject["reason"] = reason

    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", KEY_ROTATION_TYPE],
        "issuer": robot_did,
        "validFrom": _iso(issued),
        "credentialSubject": subject,
    }
    return attach_proof(credential, old_key_signer)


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


def _multikey_raw(value: Any) -> Optional[bytes]:
    if not isinstance(value, str) or not value.startswith("z"):
        return None
    return raw_key_bytes(value)


def verify_key_rotation(
    credential: Dict[str, Any],
    old_public_key: Any,
    *,
    robot_did: Optional[str] = None,
    now: Now = None,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a key rotation: the robot's OLD key signed it, binding the new key.

    The rotation is a self-attestation: the issuer must be the robot
    (``credentialSubject.id``), and ``previousKey`` must decode to exactly
    the key the caller trusts as the robot's current key (``old_public_key``).
    The proof is checked under that key.

    Args:
        credential: The rotation credential.
        old_public_key: The key the caller already trusts as this robot's
            current key: a bare key, or a ``{robot_did: key}`` map / resolver.
        robot_did: When given, the rotation must be for this robot.
        now: Moment to check validFrom against (defaults to the wall clock).

    Returns:
        (ok, credentialSubject) with ``newKey`` the authorized successor.
    """
    if not isinstance(credential, dict):
        return False, None
    issuer = issuer_id(credential.get("issuer"))
    if issuer is None:
        return False, None
    trusted_raw = raw_key_bytes(_trusted_entry(old_public_key, issuer))
    if trusted_raw is None:
        return False, None
    subject = credential.get("credentialSubject")
    if not isinstance(subject, dict):
        return False, None
    if _multikey_raw(subject.get("previousKey")) != trusted_raw:
        return False, None
    res = verify_robotics_credential(
        credential,
        {issuer: subject.get("previousKey")},
        KEY_ROTATION_TYPE,
        now=now,
        window=WINDOW_FROM_REQUIRED,
    )
    if not res.ok:
        return False, None
    subject = res.subject
    if subject.get("id") != res.issuer:
        return False, None
    if robot_did is not None and res.issuer != robot_did:
        return False, None
    new_raw = _multikey_raw(subject.get("newKey"))
    if new_raw is None or new_raw == trusted_raw:
        return False, None
    return True, subject


def verify_key_history(
    rotations: List[Dict[str, Any]],
    origin_key_multibase: str,
    public_keys: Optional[Dict[str, Any]] = None,
    *,
    robot_did: Optional[str] = None,
    now: Now = None,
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

    Returns:
        (ok, current_key).
    """
    del public_keys  # keys come from the multibase values, never a caller label map
    if not isinstance(rotations, list) or not isinstance(origin_key_multibase, str):
        return False, None
    origin_raw = _multikey_raw(origin_key_multibase)
    if origin_raw is None:
        return False, None
    current_key = origin_key_multibase
    seen = {origin_raw}
    pinned = robot_did
    prev_time: Optional[int] = None
    for rotation in rotations:
        ok, verified = verify_key_rotation(rotation, current_key, robot_did=pinned, now=now)
        if not ok:
            return False, None
        if pinned is None:
            pinned = verified.get("id")
        this_time = time_ns(rotation.get("validFrom"))
        if this_time is None or (prev_time is not None and this_time < prev_time):
            return False, None
        prev_time = this_time
        new_raw = _multikey_raw(verified.get("newKey"))
        if new_raw is None or new_raw in seen:
            return False, None
        seen.add(new_raw)
        current_key = verified.get("newKey")
    return True, current_key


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
) -> Dict[str, Any]:
    """
    Build a signed decommission credential retiring `robot_did`. After
    decommissioning, a verifier should refuse to trust the robot. `signer` is the
    owner or an authority; `final_disposition` records the outcome (for example
    recycled, destroyed, or transferred to parts).
    """
    check_valid_seconds(valid_seconds)
    if not reason:
        raise RoboticsError("reason is required")
    issued = (decommissioned_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    subject: Dict[str, Any] = {
        "id": robot_did,
        "reason": reason,
        "decommissionedBy": signer.get_did(),
    }
    if final_disposition is not None:
        subject["finalDisposition"] = final_disposition

    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", DECOMMISSION_TYPE],
        "issuer": signer.get_did(),
        "validFrom": _iso(issued),
        "credentialSubject": subject,
    }
    if valid_seconds is not None:
        credential["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return attach_proof(credential, signer)


def verify_decommission(
    credential: Dict[str, Any],
    public_key: Any,
    *,
    trusted_authorities: Optional[Set[str]] = None,
    robot_did: Optional[str] = None,
    now: Now = None,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a decommission credential.

    The proof must be bound to the issuer (see
    :func:`vouch.profiles.robotics._verify.verify_robotics_credential`), and
    ``decommissionedBy`` must be that issuer. When ``trusted_authorities`` is
    supplied, the verified issuer DID must be in it, so only an attested
    authority can retire the robot.

    Returns:
        (ok, credentialSubject).
    """
    res = verify_robotics_credential(
        credential,
        public_key,
        DECOMMISSION_TYPE,
        now=now,
        window=WINDOW_FROM_REQUIRED,
        trusted_issuers=trusted_authorities,
    )
    if not res.ok:
        return False, None
    subject = res.subject
    if subject.get("decommissionedBy", res.issuer) != res.issuer:
        return False, None
    if robot_did is not None and subject.get("id") != robot_did:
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
    "verify_custody_chain",
    "build_key_rotation",
    "verify_key_rotation",
    "verify_key_history",
    "build_decommission",
    "verify_decommission",
]
