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
import os
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional, Set, Union


from vouch.profiles.robotics import _core
from vouch.profiles.robotics._verify import is_strict_int, issuer_set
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
        body = _core.call(
            "blackbox_append",
            {
                "key": _core.b64(self.key),
                # The host draws the nonce, so a host RNG (or a test) supplies it.
                "nonce": _core.b64(os.urandom(12)),
                "params": {
                    "seq": len(self._entries),
                    "event": event,
                    "payload": payload,
                    "timestamp": timestamp or _iso(datetime.now(timezone.utc)),
                    "prevHash": self._head,
                },
            },
        )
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
    import warnings

    if not isinstance(entry, dict) or not isinstance(entry.get("ciphertext"), str):
        raise BlackBoxError("entry has no ciphertext")
    if entry.get("version") == BLACKBOX_LEGACY_VERSION:
        warnings.warn(
            "black-box entry version 1.0: its header is not bound to the ciphertext",
            UserWarning,
            stacklevel=2,
        )
    try:
        return _core.call("blackbox_open_entry", {"entry": entry, "key": _core.b64(key)})
    except (_core.CoreError, TypeError, ValueError) as exc:
        raise BlackBoxError(_message(exc)) from exc


def verify_blackbox_chain(
    entries: List[Dict[str, Any]],
    genesis_prev_hash: str = GENESIS_PREV_HASH,
    *,
    limits: Any = None,
) -> "tuple[bool, Optional[str]]":
    """Verify the hash links over (encrypted) entries.

    This shows no entry was edited in place and none was removed from the
    middle. It cannot see entries cut off the end or a log rebuilt from
    scratch: check the log against a signed head
    (:func:`verify_blackbox_head` or :func:`verify_chain_against_head`) for
    that. Malformed input returns (False, reason) and never raises.

    ``limits`` (a :class:`vouch.policy.Policy` or its ``robotics`` section)
    raises or lowers the input limit (64 MiB and 1,000,000 entries by
    default); for a longer log use :mod:`vouch.profiles.robotics.segments`.
    """
    if not isinstance(entries, list):
        return False, "entries is not a list"
    return _verdict(
        "verify_blackbox_chain",
        {"entries": entries, "genesisPrevHash": genesis_prev_hash},
        limits=limits,
    )


def verify_chain_against_head(
    entries: List[Dict[str, Any]],
    *,
    head: Any,
    count: Any,
    genesis_prev_hash: str = GENESIS_PREV_HASH,
    limits: Any = None,
) -> "tuple[bool, Optional[str]]":
    """Verify the hash links AND that the log ends at a known head.

    ``head`` and ``count`` come from something signed (a head credential, a
    safety-record summary, a perception attestation). A log cut short, extended
    or rebuilt does not end at that head with that many entries.

    ``limits`` (a :class:`vouch.policy.Policy` or its ``robotics`` section)
    raises or lowers the input limit (64 MiB and 1,000,000 entries by
    default); for a longer log use :mod:`vouch.profiles.robotics.segments`.
    """
    if not isinstance(entries, list):
        return False, "entries is not a list"
    return _verdict(
        "verify_chain_against_head",
        {
            "params": {
                "entries": entries,
                "head": head,
                "count": count,
                "genesisPrevHash": genesis_prev_hash,
            }
        },
        limits=limits,
    )


def _message(exc: BaseException) -> str:
    from vouch._corecall import message

    return message(exc)


def _verdict(
    name: str, request: Dict[str, Any], now: Any = None, limits: Any = None
) -> "tuple[bool, Optional[str]]":
    """An ``{ok, reason}`` answer of the core as ``(ok, reason)``; a request the
    core refuses is ``(False, why)``."""
    try:
        res = _core.call(name, {**request, **_core.now_field(now)}, limits)
    except (_core.CoreError, TypeError, ValueError, RecursionError) as exc:
        return False, _message(exc)
    return bool(res["ok"]), res.get("reason")


def build_blackbox_head(
    robot_signer: Any,
    log: Optional["BlackBoxLog"] = None,
    *,
    head: Optional[str] = None,
    entry_count: Optional[int] = None,
    valid_from: Optional[datetime] = None,
    valid_seconds: Optional[int] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """Sign the current head of a black-box log (entry count plus last hash).

    Pass the ``log``, or both ``head`` and ``entry_count``. The robot is the
    issuer and the subject.

    ``post_quantum`` (True by default) signs the head with two proofs, the
    Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(robot_signer, post_quantum)
    check_valid_seconds(valid_seconds)
    if log is not None:
        head, entry_count = log.head(), log.count()
    if not isinstance(head, str) or not is_strict_int(entry_count) or entry_count < 0:
        raise BlackBoxError("pass a log, or a head string and a non-negative entry_count")
    issued = (valid_from or datetime.now(timezone.utc)).astimezone(timezone.utc)
    params: Dict[str, Any] = {
        "robotDid": robot_signer.get_did(),
        "logHead": head,
        "entryCount": entry_count,
        "validFrom": _iso(issued),
    }
    if valid_seconds is not None:
        params["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return _core.call(
        "build_blackbox_head",
        {"robotSeed": _core.seed_of(robot_signer), "params": {**params, **how}},
    )


def verify_blackbox_head(
    credential: Dict[str, Any],
    robot_public_key: Any,
    *,
    entries: List[Dict[str, Any]],
    genesis_prev_hash: str = GENESIS_PREV_HASH,
    now: Optional[Union[datetime, str]] = None,
    robot_did: Optional[str] = None,
    limits: Any = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "tuple[bool, Optional[str]]":
    """Verify a log against the robot's signed head.

    The head credential must verify, bound to the robot as issuer and
    subject, and the log must link correctly and end at the signed head with
    exactly the signed number of entries. ``robot_did`` pins the robot: the
    head must be its own. With ``robot_public_key`` None, a did:key robot
    verifies under its own key only when ``robot_did`` names it.

    The head credential must carry two proofs, Ed25519 and ML-DSA, by
    default: ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the robot's
    ML-DSA key. ``require_post_quantum=False`` accepts the Ed25519 proof
    alone, unless the robot's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, reason).
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    key = _core.issuer_key(credential, robot_public_key, issuer_did=robot_did)
    if key is None:
        return False, "no usable key for the robot"
    if not isinstance(entries, list):
        return False, "entries is not a list"
    try:
        now_req = _core.now_field(now)
    except ValueError:
        return False, "now or clock skew is not acceptable"
    return _verdict(
        "verify_blackbox_head",
        {
            "params": {
                "head": credential,
                "entries": entries,
                "genesisPrevHash": genesis_prev_hash,
            },
            "robotPub": key[0],
            "issuerDid": key[1],
            **now_req,
            **rule,
        },
        limits=limits,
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
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Build a signed KillSwitchCredential proving who issued an emergency stop.

    ``post_quantum`` (True by default) signs it with two proofs, the Ed25519
    one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone.

    Args:
      target: The robot DID, fleet id, or zone the stop applies to.
      command: The action (default emergency_stop).
    """
    how = _core.signing_params(authority_signer, post_quantum)
    check_valid_seconds(valid_seconds)
    issued = (valid_from or datetime.now(timezone.utc)).astimezone(timezone.utc)
    params: Dict[str, Any] = {
        "issuerDid": authority_signer.get_did(),
        "target": target,
        "reason": reason,
        "command": command,
        "scope": None if scope is None else list(scope),
        "validFrom": _iso(issued),
    }
    if valid_seconds is not None:
        params["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return _core.call(
        "build_killswitch_credential",
        {"authoritySeed": _core.seed_of(authority_signer), "params": {**params, **how}},
    )


def verify_killswitch_credential(
    credential: Dict[str, Any],
    public_key: Any,
    *,
    trusted_authorities: Optional[Set[str]] = None,
    now: Optional[Union[datetime, str]] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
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

    The credential must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the issuer's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone,
    unless the issuer's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, credentialSubject).
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    trusted = None
    if trusted_authorities is not None:
        members = issuer_set(trusted_authorities)
        if members is None:
            return False, None
        trusted = sorted(members)
    key = _core.issuer_key(credential, public_key)
    if key is None:
        return False, None
    subject = _core.check(
        "verify_killswitch_credential",
        {
            "credential": credential,
            "publicKey": key[0],
            "issuerDid": key[1],
            "trustedAuthorities": trusted,
            **rule,
        },
        now,
    )
    if not isinstance(subject, dict):
        return False, None
    return True, subject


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
