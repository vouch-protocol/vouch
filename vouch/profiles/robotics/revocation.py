"""
Revocation for robot credentials.

Robot identity, provenance, and capability credentials need the same two-level
revocation the rest of Vouch already provides, applied to physical machines:

  - Whole-DID kill (key compromise): a robot whose identity key is leaked or
    whose hardware is captured is revoked at the DID level through the existing
    `vouch.status.registry.RevocationRegistry`. A robot DID is an ordinary DID, so the
    registry and the `.well-known/did-revocations.json` distribution path work
    unchanged. This is re-exported here for discoverability.

  - Surgical per-credential revocation: a single capability grant, a superseded
    provenance attestation, or one identity credential is retired without killing
    the robot's whole identity, by carrying a BitstringStatusList entry. This
    module adds the ergonomics for putting that entry on any robot credential and
    checking it, over the existing `vouch.status.list` primitives.

The fleet-scale operation of these (SLA'd propagation, dashboards, cross-fleet
aggregation) is a service concern layered on top; the formats and the verifier
here are the open, free protocol surface.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from vouch.status import list as _status_list
from vouch.status.registry import RevocationRegistry
from vouch.status.list import (
    STATUS_PURPOSE_REVOCATION,
    StatusListError,
    build_status_list_credential,
    build_status_list_entry,
)
from vouch.profiles.robotics.identity import RoboticsError
from vouch.profiles.robotics import _core
from vouch.profiles.robotics._verify import issuer_id


def attach_credential_status(
    credential: Dict[str, Any],
    signer: Any,
    *,
    status_list_credential: str,
    status_list_index: int,
    status_purpose: str = STATUS_PURPOSE_REVOCATION,
    entry_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Add a BitstringStatusList `credentialStatus` entry to a robot credential and
    (re)sign it, so the credential can later be revoked or suspended surgically.

    The entry references a bit index in a published status list credential. The
    credential is signed after the entry is added, so the proof covers the status
    binding. Any pre-existing proof is replaced. If the credential already
    carries a credentialStatus, the new entry is appended (the field becomes a
    list), matching the Verifiable Credentials data model.

    Returns the signed credential.
    """
    signed = _core.call(
        "attach_credential_status",
        {
            "credential": credential,
            "signerSeed": _core.seed_of(signer),
            "params": {
                "statusListCredential": status_list_credential,
                "statusListIndex": status_list_index,
                "statusPurpose": status_purpose,
                "entryId": entry_id,
                "created": _core.time_text(datetime.now(timezone.utc).replace(microsecond=0)),
            },
        },
    )
    # The caller's object is updated in place, as before.
    credential.clear()
    credential.update(signed)
    return credential


def _status_entries(credential: Dict[str, Any]) -> List[Dict[str, Any]]:
    raw = credential.get("credentialStatus")
    if raw is None:
        return []
    if isinstance(raw, list):
        return [e for e in raw if isinstance(e, dict)]
    if isinstance(raw, dict):
        return [raw]
    raise RoboticsError("credentialStatus must be a dict or a list of dicts")


def check_credential_status(
    credential: Dict[str, Any],
    status_list_credential: Dict[str, Any],
    *,
    status_purpose: str = STATUS_PURPOSE_REVOCATION,
    key_resolver: Optional[Any] = None,
) -> bool:
    """
    Return True if the robot credential's status bit for `status_purpose` is set
    (for example, the credential has been revoked) in the supplied status list.

    Returns False only when the credential carries no status entry for that
    purpose, or when every entry for that purpose that references this list
    has its bit clear.

    Raises:
        StatusListError: The credential has an entry for this purpose but none
            references the supplied list (the list cannot answer, so "not
            revoked" would be a guess); the list's issuer is not the
            credential's issuer; or, when `key_resolver` is given, the list's
            signature does not verify. Without `key_resolver` the caller MUST
            verify the list's proof first (or use
            :func:`vouch.status.list.check_credential_status`).
    """
    if not isinstance(credential, dict) or not isinstance(status_list_credential, dict):
        raise StatusListError("credential and status list must be objects")
    entries = [e for e in _status_entries(credential) if e.get("statusPurpose") == status_purpose]
    if not entries:
        return False
    referenced_id = status_list_credential.get("id")
    matching = [e for e in entries if e.get("statusListCredential") == referenced_id]
    if not matching:
        raise StatusListError(
            "the credential has a status entry for this purpose, but none references this list"
        )
    if issuer_id(status_list_credential.get("issuer")) != issuer_id(credential.get("issuer")):
        raise StatusListError("the status list is not from the credential's issuer")
    if key_resolver is not None and not _status_list.verify_status_list_signature(
        status_list_credential, key_resolver=key_resolver
    ):
        raise StatusListError("the status list signature does not verify")
    return any(
        _status_list.verify_status(
            credential_status=e, status_list_credential=status_list_credential
        )
        for e in matching
    )


__all__ = [
    "RevocationRegistry",
    "StatusListError",
    "build_status_list_credential",
    "build_status_list_entry",
    "attach_credential_status",
    "check_credential_status",
]
