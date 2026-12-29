"""
Robot accountable safety record: an incident and near-miss ledger plus a
portable safety-record credential.

Where the black box is an encrypted flight recorder for confidential telemetry,
the safety ledger is its accountable, readable counterpart: an append-only,
hash-linked log of the safety-relevant events in a robot's life (incidents,
near-misses, manual overrides, kill-switch triggers, envelope breaches). The
entries are plaintext on purpose, because their value is that an owner, an
insurer, or a regulator can read and trust them. The links show that no entry
was edited in place or removed from the middle. Checked against a signed
record's head and count (``verify_safety_record(..., entries=...)``), they also
show that nothing was cut off the end and the log was not rebuilt.

A RobotSafetyRecordCredential is an eddsa-jcs-2022 VC that summarizes a stretch
of the ledger (counts by event type and by severity, the period covered, and the
ledger head hash that anchors it) into one portable, signed artifact that travels
with the robot across owners and across organizations. The summary reports the
event and severity counts directly.

The ledger reuses the black-box chain semantics so the two logs verify the same
way. Hosted safety-record registries, cross-fleet aggregation, and insurer feeds
are out of scope for the open layer.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional, Set

from vouch._corecall import message
from vouch.profiles.robotics import _core
from vouch.profiles.robotics.blackbox import GENESIS_PREV_HASH
from vouch.profiles.robotics.identity import RoboticsError
from vouch._lifetime import check_valid_seconds

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
SAFETY_RECORD_TYPE = "RobotSafetyRecordCredential"
SAFETY_LOG_VERSION = "1.0"

# Standard safety event types. Implementers MAY use additional types, but these
# are the interoperable set a verifier and an insurer can rely on.
EVENT_TYPES = frozenset(
    {
        "incident",
        "near_miss",
        "manual_override",
        "kill_switch",
        "envelope_breach",
        "maintenance",
    }
)

# Severity bands, ordered from least to most serious.
SEVERITIES = ("info", "low", "medium", "high", "critical")


@dataclass
class SafetyEventLog:
    """
    Append-only, plaintext, hash-linked safety event ledger.

    Each appended entry carries a sequence number, a timestamp, the event type,
    a severity, optional details, and the hash of the previous entry, so the log
    is tamper-evident. Unlike the black box, entries are not encrypted: a safety
    record is meant to be read and trusted by third parties.
    """

    genesis_prev_hash: str = GENESIS_PREV_HASH
    _entries: List[Dict[str, Any]] = field(default_factory=list, init=False)
    _head: str = field(default="", init=False)

    def __post_init__(self) -> None:
        self._head = self.genesis_prev_hash

    def append(
        self,
        event_type: str,
        *,
        severity: str = "info",
        details: Optional[Dict[str, Any]] = None,
        actor: Optional[str] = None,
        timestamp: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Append one safety event and return the new entry."""
        if event_type not in EVENT_TYPES:
            raise RoboticsError(
                f"event_type must be one of {sorted(EVENT_TYPES)}, got {event_type!r}"
            )
        if severity not in SEVERITIES:
            raise RoboticsError(f"severity must be one of {SEVERITIES}, got {severity!r}")

        out = _core.call(
            "safety_append_entry",
            {
                "params": {
                    "eventType": event_type,
                    "severity": severity,
                    "details": details,
                    "actor": actor,
                    "seq": len(self._entries),
                    "prevHash": self._head,
                    "timestamp": timestamp or _iso(datetime.now(timezone.utc)),
                }
            },
        )
        body = out["entry"]
        self._entries.append(body)
        self._head = body["entryHash"]
        return body

    def head(self) -> str:
        return self._head

    def entries(self) -> List[Dict[str, Any]]:
        return [dict(e) for e in self._entries]

    def summarize(self) -> Dict[str, Any]:
        """Produce a summary object for embedding in a safety-record credential."""
        return summarize_entries(self._entries, head=self._head)


def verify_safety_log(
    entries: List[Dict[str, Any]],
    genesis_prev_hash: str = GENESIS_PREV_HASH,
    *,
    limits: Any = None,
) -> "tuple[bool, Optional[str]]":
    """Verify the hash links over the ledger entries.

    This catches entries edited in place or removed from the middle. Pass the
    entries to :func:`verify_safety_record` to also check them against the
    signed head and count.
    ``limits`` (a :class:`vouch.policy.Policy` or its ``robotics`` section)
    raises or lowers the input limit (64 MiB and 1,000,000 entries by
    default); for a longer log use :mod:`vouch.profiles.robotics.segments`.
    """
    if not isinstance(entries, list):
        return False, "entries is not a list"
    try:
        res = _core.call(
            "verify_safety_log",
            {"entries": entries, "genesisPrevHash": genesis_prev_hash},
            limits,
        )
    except (_core.CoreError, TypeError, ValueError, RecursionError) as exc:
        return False, message(exc)
    return bool(res["ok"]), res.get("reason")


def summarize_entries(
    entries: List[Dict[str, Any]],
    *,
    head: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Summarize ledger entries into counts by event type and by severity, the total
    event count, and (when supplied) the ledger head hash that anchors the
    summary to a specific chain state.
    """
    return _core.call("summarize_entries", {"entries": list(entries), "head": head})


def build_safety_record(
    signer: Any,
    *,
    robot_did: str,
    summary: Dict[str, Any],
    period_start: Optional[datetime] = None,
    period_end: Optional[datetime] = None,
    valid_seconds: Optional[int] = None,
    valid_from: Optional[datetime] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Build a signed RobotSafetyRecordCredential summarizing a robot's safety
    ledger. The issuer (an owner, an auditor, or the robot itself) attests the
    summary; `summary` is produced by SafetyEventLog.summarize or summarize_entries.

    ``post_quantum`` (True by default) signs the record with two proofs, the
    Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(signer, post_quantum)
    check_valid_seconds(valid_seconds)
    validate_safety_summary(summary)
    issued = (valid_from or datetime.now(timezone.utc)).astimezone(timezone.utc)
    params: Dict[str, Any] = {
        "issuerDid": signer.get_did(),
        "robotDid": robot_did,
        "summary": summary,
        "periodStart": None if period_start is None else _iso(period_start),
        "periodEnd": None if period_end is None else _iso(period_end),
        "validFrom": _iso(issued),
    }
    if valid_seconds is not None:
        params["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return _core.call(
        "build_safety_record", {"signerSeed": _core.seed_of(signer), "params": {**params, **how}}
    )


def validate_safety_summary(summary: Dict[str, Any]) -> None:
    """Structural validation of a safety summary. Raises RoboticsError if malformed."""
    if not isinstance(summary, dict):
        raise RoboticsError("summary must be a dict")
    try:
        res = _core.call("validate_safety_summary", {"params": {"summary": summary}})
    except (_core.CoreError, TypeError, ValueError) as exc:
        raise RoboticsError(message(exc)) from None
    if not res["ok"]:
        raise RoboticsError(res["reason"])


def verify_safety_record(
    credential: Dict[str, Any],
    public_key: Any,
    *,
    entries: Optional[List[Dict[str, Any]]] = None,
    robot_did: Optional[str] = None,
    trusted_issuers: Optional[Set[str]] = None,
    now: Optional[datetime] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a RobotSafetyRecordCredential.

    Checks the issuer's proof, bound to the issuer (``public_key`` is a
    ``{did: key}`` map, a resolver, or the bare key of a did:key issuer), the
    validity window at ``now``, and the structure of the embedded summary.
    When `entries` are given, the ledger must link correctly, end at the
    summary's ``logHead`` with exactly ``totalEvents`` entries, and reproduce
    the summary's counts. When given, the record must be about `robot_did`
    and the issuer must be in `trusted_issuers`.

    A summary is its issuer's own count. Without `entries` to recount it, the
    record is accepted only when `trusted_issuers` names its issuer.

    The record must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the issuer's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone,
    unless the issuer's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, credentialSubject).
    """
    _core.post_quantum_rule(mldsa_keys, require_post_quantum)  # bad input raises, not "no"
    trusted = _core.trusted_list(trusted_issuers)
    if trusted is _core.NOT_A_SET:
        return False, None
    if entries is not None and not isinstance(entries, list):
        return False, None
    subject = _core.verify_params(
        "verify_safety_record_params",
        credential,
        public_key,
        {"entries": entries, "robotDid": robot_did, "trustedIssuers": trusted},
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
    "SAFETY_RECORD_TYPE",
    "EVENT_TYPES",
    "SEVERITIES",
    "SafetyEventLog",
    "verify_safety_log",
    "summarize_entries",
    "build_safety_record",
    "verify_safety_record",
    "validate_safety_summary",
]
