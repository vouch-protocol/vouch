"""
Robot black-box log and kill-switch credential (Phase 5.5).

The black box is an append-only, signed, encrypted event log: the robot flight
recorder. Each entry's payload is encrypted with AES-256-GCM and hash-linked to
the previous entry. The entry header (version, sequence number, time, event
label, previous hash) is bound into the encryption as associated data, so a
label cannot be swapped onto another entry's ciphertext. Only a holder of the
black-box key can read the payloads; anyone can check the links.

A hash chain on its own shows the entries were not edited in place, but someone
who holds the whole log can cut entries off the end or rebuild it from scratch.
So the robot signs the chain head (entry count plus last hash) with
:func:`build_blackbox_head`, and :func:`verify_blackbox_head` checks a log
against that signed head. Only a log anchored to a signed head is tamper-evident.

The kill-switch credential is a verifiable record of an emergency stop: it proves
who issued the stop and what it targets. The proof is bound to the issuer DID,
and when an authority allowlist is supplied only an issuer on that list can
trigger it.

This ships the formats and reference libraries. Hosted black-box storage and
fleet-scale kill-switch infrastructure are out of scope.
"""

from __future__ import annotations

import base64
import hashlib
import os
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set, Union

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from vouch.crypto.jcs import canonicalize
from vouch.profiles.robotics._signing import attach_proof
from vouch.profiles.robotics._verify import (
    WINDOW_FROM_REQUIRED,
    input_too_large,
    is_strict_int,
    verify_robotics_credential,
)
from vouch._lifetime import check_valid_seconds

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
KILLSWITCH_TYPE = "KillSwitchCredential"
BLACKBOX_HEAD_TYPE = "BlackBoxHeadCredential"
# 1.1 entries bind their header as AES-GCM associated data; 1.0 entries do not.
BLACKBOX_VERSION = "1.1"
BLACKBOX_LEGACY_VERSION = "1.0"
GENESIS_PREV_HASH = "u" + base64.urlsafe_b64encode(b"\x00" * 32).rstrip(b"=").decode("ascii")
EMERGENCY_STOP = "emergency_stop"
# Size cap for a log handed to a verifier (before canonicalization).
MAX_LOG_BYTES = 64 * 1024 * 1024


class BlackBoxError(Exception):
    """Raised on black-box log or kill-switch errors."""


def _mb64(b: bytes) -> str:
    return "u" + base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _unmb64(s: str) -> bytes:
    if not s.startswith("u"):
        raise BlackBoxError("expected multibase 'u' prefix")
    payload = s[1:]
    return base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))


def _entry_hash(body: Dict[str, Any]) -> str:
    clean = {k: v for k, v in body.items() if k != "entryHash"}
    return _mb64(hashlib.sha256(canonicalize(clean)).digest())


def _entry_aad(entry: Dict[str, Any]) -> bytes:
    """The entry header bound into AES-GCM: every field but the ciphertext and hash."""
    header = {k: v for k, v in entry.items() if k not in ("ciphertext", "entryHash")}
    return canonicalize(header)


@dataclass
class BlackBoxLog:
    """Append-only, encrypted, hash-linked event log. `key` is 32 bytes (AES-256)."""

    key: bytes
    genesis_prev_hash: str = GENESIS_PREV_HASH
    _entries: List[Dict[str, Any]] = field(default_factory=list, init=False)
    _head: str = field(default="", init=False)

    def __post_init__(self) -> None:
        if len(self.key) != 32:
            raise BlackBoxError("key must be 32 bytes (AES-256)")
        self._head = self.genesis_prev_hash

    def append(
        self,
        event: str,
        payload: Dict[str, Any],
        *,
        timestamp: Optional[str] = None,
    ) -> Dict[str, Any]:
        nonce = os.urandom(12)
        plaintext = canonicalize(payload)
        body: Dict[str, Any] = {
            "version": BLACKBOX_VERSION,
            "seq": len(self._entries),
            "timestamp": timestamp or _iso(datetime.now(timezone.utc)),
            "event": event,
            "prevHash": self._head,
        }
        ciphertext = AESGCM(self.key).encrypt(nonce, plaintext, _entry_aad(body))
        body["ciphertext"] = _mb64(nonce + ciphertext)
        body["entryHash"] = _entry_hash(body)
        self._entries.append(body)
        self._head = body["entryHash"]
        return body

    def head(self) -> str:
        return self._head

    def count(self) -> int:
        return len(self._entries)

    def entries(self) -> List[Dict[str, Any]]:
        return [dict(e) for e in self._entries]

    def open_entry(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        """Decrypt one entry's payload with this log's key."""
        return open_entry(entry, self.key)


def open_entry(entry: Dict[str, Any], key: bytes) -> Dict[str, Any]:
    """Decrypt a black-box entry payload. Returns the original payload dict.

    Version 1.1 entries are opened with their header as associated data, so a
    changed label, time, sequence number or link fails to decrypt. Version 1.0
    entries (written before the header was bound) still open, with a
    warning that their header is not authenticated by the encryption.

    Raises:
        BlackBoxError: Malformed entry, wrong key, or tampered entry.
    """
    import json
    import warnings

    if not isinstance(entry, dict) or not isinstance(entry.get("ciphertext"), str):
        raise BlackBoxError("entry has no ciphertext")
    version = entry.get("version")
    if version == BLACKBOX_VERSION:
        aad: Optional[bytes] = _entry_aad(entry)
    elif version == BLACKBOX_LEGACY_VERSION:
        warnings.warn(
            "black-box entry version 1.0: its header is not bound to the ciphertext",
            UserWarning,
            stacklevel=2,
        )
        aad = None
    else:
        raise BlackBoxError(f"unsupported black-box entry version {version!r}")
    try:
        blob = _unmb64(entry["ciphertext"])
    except (ValueError, TypeError) as exc:
        raise BlackBoxError("ciphertext is not valid multibase") from exc
    if len(blob) < 12 + 16:
        raise BlackBoxError("ciphertext too short")
    nonce, ciphertext = blob[:12], blob[12:]
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
    except Exception as exc:  # noqa: BLE001 - decryption failure (wrong key/tampered)
        raise BlackBoxError(f"decryption failed: {exc}") from exc
    return json.loads(plaintext.decode("utf-8"))


def verify_blackbox_chain(
    entries: List[Dict[str, Any]],
    genesis_prev_hash: str = GENESIS_PREV_HASH,
) -> "tuple[bool, Optional[str]]":
    """Verify the hash links over (encrypted) entries.

    This shows no entry was edited in place and none was removed from the
    middle. It cannot see entries cut off the end or a log rebuilt from
    scratch: check the log against a signed head
    (:func:`verify_blackbox_head` or :func:`verify_chain_against_head`) for
    that. Malformed input returns (False, reason) and never raises.
    """
    if not isinstance(entries, list):
        return False, "entries is not a list"
    big = input_too_large(entries, MAX_LOG_BYTES)
    if big:
        return False, big
    prev = genesis_prev_hash
    for i, entry in enumerate(entries):
        if not isinstance(entry, dict):
            return False, f"entry {i} is not an object"
        seq = entry.get("seq")
        if not is_strict_int(seq) or seq != i:
            return False, f"entry {i} seq mismatch"
        if entry.get("prevHash") != prev:
            return False, f"entry {i} prevHash does not link"
        try:
            expected = _entry_hash(entry)
        except Exception:  # noqa: BLE001 - an entry JCS refuses cannot be valid
            return False, f"entry {i} cannot be canonicalized"
        if not isinstance(entry.get("entryHash"), str) or entry.get("entryHash") != expected:
            return False, f"entry {i} entryHash mismatch (tampered)"
        prev = entry["entryHash"]
    return True, None


def verify_chain_against_head(
    entries: List[Dict[str, Any]],
    *,
    head: Any,
    count: Any,
    genesis_prev_hash: str = GENESIS_PREV_HASH,
) -> "tuple[bool, Optional[str]]":
    """Verify the hash links AND that the log ends at a known head.

    ``head`` and ``count`` come from something signed (a head credential, a
    safety-record summary, a perception attestation). A log cut short, extended
    or rebuilt does not end at that head with that many entries.
    """
    ok, why = verify_blackbox_chain(entries, genesis_prev_hash)
    if not ok:
        return False, why
    if not is_strict_int(count) or count < 0:
        return False, "anchored count is not a non-negative integer"
    if len(entries) != count:
        return False, f"log has {len(entries)} entries, the signed head says {count}"
    last = entries[-1]["entryHash"] if entries else genesis_prev_hash
    if not isinstance(head, str) or last != head:
        return False, "log does not end at the signed head"
    return True, None


def build_blackbox_head(
    robot_signer: Any,
    log: Optional["BlackBoxLog"] = None,
    *,
    head: Optional[str] = None,
    entry_count: Optional[int] = None,
    valid_from: Optional[datetime] = None,
    valid_seconds: Optional[int] = None,
) -> Dict[str, Any]:
    """Sign the current head of a black-box log (entry count plus last hash).

    Pass the ``log``, or both ``head`` and ``entry_count``. The robot is the
    issuer and the subject.
    """
    check_valid_seconds(valid_seconds)
    if log is not None:
        head, entry_count = log.head(), log.count()
    if not isinstance(head, str) or not is_strict_int(entry_count) or entry_count < 0:
        raise BlackBoxError("pass a log, or a head string and a non-negative entry_count")
    issued = (valid_from or datetime.now(timezone.utc)).astimezone(timezone.utc)
    robot_did = robot_signer.get_did()
    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", BLACKBOX_HEAD_TYPE],
        "issuer": robot_did,
        "validFrom": _iso(issued),
        "credentialSubject": {"id": robot_did, "logHead": head, "entryCount": entry_count},
    }
    if valid_seconds is not None:
        credential["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return attach_proof(credential, robot_signer)


def verify_blackbox_head(
    credential: Dict[str, Any],
    robot_public_key: Any,
    *,
    entries: List[Dict[str, Any]],
    genesis_prev_hash: str = GENESIS_PREV_HASH,
    now: Optional[Union[datetime, str]] = None,
    robot_did: Optional[str] = None,
) -> "tuple[bool, Optional[str]]":
    """Verify a log against the robot's signed head.

    The head credential must verify, bound to the robot as issuer and
    subject, and the log must link correctly and end at the signed head with
    exactly the signed number of entries. ``robot_did`` pins the robot: the
    head must be its own. With ``robot_public_key`` None, a did:key robot
    verifies under its own key only when ``robot_did`` names it.

    Returns:
        (ok, reason).
    """
    res = verify_robotics_credential(
        credential,
        robot_public_key,
        BLACKBOX_HEAD_TYPE,
        now=now,
        window=WINDOW_FROM_REQUIRED,
        issuer_did=robot_did,
    )
    if not res.ok:
        return False, res.reason
    if res.subject.get("id") != res.issuer:
        return False, "head is not issued by the robot it describes"
    return verify_chain_against_head(
        entries,
        head=res.subject.get("logHead"),
        count=res.subject.get("entryCount"),
        genesis_prev_hash=genesis_prev_hash,
    )


# ---------------------------------------------------------------------------
# Kill-switch credential
# ---------------------------------------------------------------------------


def build_killswitch_credential(
    authority_signer: Any,
    *,
    target: str,
    reason: str,
    command: str = EMERGENCY_STOP,
    scope: Optional[List[str]] = None,
    valid_seconds: Optional[int] = None,
    valid_from: Optional[datetime] = None,
) -> Dict[str, Any]:
    """
    Build a signed KillSwitchCredential proving who issued an emergency stop.

    Args:
      target: The robot DID, fleet id, or zone the stop applies to.
      command: The action (default emergency_stop).
    """
    check_valid_seconds(valid_seconds)
    issued = (valid_from or datetime.now(timezone.utc)).astimezone(timezone.utc)
    subject: Dict[str, Any] = {
        "id": target,
        "command": command,
        "reason": reason,
        "issuedBy": authority_signer.get_did(),
    }
    if scope is not None:
        subject["scope"] = list(scope)
    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", KILLSWITCH_TYPE],
        "issuer": authority_signer.get_did(),
        "validFrom": _iso(issued),
        "credentialSubject": subject,
    }
    if valid_seconds is not None:
        credential["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return attach_proof(credential, authority_signer)


def verify_killswitch_credential(
    credential: Dict[str, Any],
    public_key: Any,
    *,
    trusted_authorities: Optional[Set[str]] = None,
    now: Optional[Union[datetime, str]] = None,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a KillSwitchCredential.

    The proof must be bound to the issuer: ``proofPurpose`` assertionMethod,
    a verification method of the issuer DID, and a key that belongs to that
    DID (``public_key`` as a ``{did: key}`` map or resolver, or the bare key
    of a did:key authority). ``issuedBy`` must be the issuer, and the
    credential must be inside its validity window at ``now``. When
    ``trusted_authorities`` is supplied, the verified issuer must be in it, so
    only an attested authority can trigger the stop. With ``public_key``
    None, a did:key authority verifies under its own key only when it is in
    a non-empty ``trusted_authorities`` set: otherwise anyone could mint a
    did:key and stop the robot.

    Returns:
        (ok, credentialSubject).
    """
    res = verify_robotics_credential(
        credential,
        public_key,
        KILLSWITCH_TYPE,
        now=now,
        window=WINDOW_FROM_REQUIRED,
        trusted_issuers=trusted_authorities,
    )
    if not res.ok:
        return False, None
    if res.subject.get("issuedBy", res.issuer) != res.issuer:
        return False, None
    return True, res.subject


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = [
    "KILLSWITCH_TYPE",
    "BLACKBOX_HEAD_TYPE",
    "BLACKBOX_VERSION",
    "EMERGENCY_STOP",
    "GENESIS_PREV_HASH",
    "BlackBoxError",
    "BlackBoxLog",
    "open_entry",
    "verify_blackbox_chain",
    "verify_chain_against_head",
    "build_blackbox_head",
    "verify_blackbox_head",
    "build_killswitch_credential",
    "verify_killswitch_credential",
]
