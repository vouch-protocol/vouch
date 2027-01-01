"""
Reputation receipts and normalization (reputation Phase 1).

Reputation is computed from signed receipts about an agent DID. This module
defines the two new receipt types that the agent cannot self-issue, the
relying-party `StateReceipt` and the authority `PenaltyReceipt`, and a
`normalize_receipt` that turns any of the four receipt types (these two plus the
existing OutcomeAttestation and ReviewCredential) into dimensioned `Signal`s for
the aggregation function in Phase 2.

A receipt is an eddsa-jcs-2022 Verifiable Credential whose subject is the agent
being rated and which is tied to an `interactionId`. Normalization is read-only:
it inspects the credential `type` and shape, so it does not import the modules
that mint the other two types.
"""

from __future__ import annotations

import base64
import hashlib
import math
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Union
from urllib.parse import unquote

from vouch.crypto.jcs import canonicalize
from vouch.crypto.record_proofs import issuer_problem, sign_record
from vouch import timefmt

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"

STATE_RECEIPT_TYPE = "StateReceipt"
PENALTY_RECEIPT_TYPE = "PenaltyReceipt"
OUTCOME_ATTESTATION_TYPE = "OutcomeAttestationCredential"
REVIEW_CREDENTIAL_TYPE = "ReviewCredential"

RELIABILITY = "reliability"
PERFORMANCE = "performance"
COMPLIANCE = "compliance"
SATISFACTION = "satisfaction"
KNOWN_DIMENSIONS = {RELIABILITY, PERFORMANCE, COMPLIANCE, SATISFACTION}


class ReceiptError(Exception):
    """Raised on malformed receipt input."""


#: Why a receipt is refused, in the words of the core and the other languages.
REPUTATION_POST_QUANTUM_REQUIRED = "reputation_post_quantum_required"
REPUTATION_MLDSA_KEY_MISSING = "reputation_mldsa_key_missing"
_REASONS = {
    "post_quantum_required": REPUTATION_POST_QUANTUM_REQUIRED,
    "mldsa_key_missing": REPUTATION_MLDSA_KEY_MISSING,
    "proof_not_by_party": "reputation_issuer_mismatch",
}


class ReceiptCheck(tuple):
    """The answer of a receipt check: unpacks as ``(ok, subject)``, and
    carries ``reason``, None when it holds. A refusal for the second
    signature is ``reputation_post_quantum_required`` (one signature, and
    both are asked for) or ``reputation_mldsa_key_missing`` (two, and no
    ML-DSA key to check one), as in the other languages."""

    reason: Optional[str]

    def __new__(cls, ok: bool, subject: Optional[Dict[str, Any]], reason: Optional[str] = None):
        made = super().__new__(cls, (ok, subject))
        made.reason = reason
        return made


def _checked(receipt: Any, type_name: str, public_key: Any, mldsa: Any, both: bool) -> ReceiptCheck:
    if type_name not in _type_list(receipt):
        return ReceiptCheck(False, None, "reputation_record_malformed")
    problem = issuer_problem(
        receipt,
        public_key,
        mldsa_public_key=mldsa,
        require_post_quantum=both,
        lone_names_party=False,
    )
    if problem is not None:
        return ReceiptCheck(False, None, _REASONS.get(problem, "reputation_proof_invalid"))
    return ReceiptCheck(True, receipt.get("credentialSubject") or {})


@dataclass
class Signal:
    """A single normalized reputation contribution. `value` is in [-1, 1]."""

    dimension: str
    value: float
    source_type: str
    issuer: str
    interaction_id: str
    timestamp: datetime


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _iso(dt: datetime) -> str:
    return timefmt.format_protocol_time(dt)


def _parse_iso(s: str) -> datetime:
    """Parse a protocol time with the one strict grammar (vouch.timefmt)."""
    return timefmt.parse_protocol_time(s)


def _clamp(x: float, lo: float = -1.0, hi: float = 1.0) -> float:
    return max(lo, min(hi, x))


def _type_list(credential: Any) -> List[str]:
    t = credential.get("type") if isinstance(credential, dict) else None
    if isinstance(t, str):
        return [t]
    return [item for item in t if isinstance(item, str)] if isinstance(t, (list, tuple)) else []


def _subject(credential: Any) -> Dict[str, Any]:
    subject = credential.get("credentialSubject") if isinstance(credential, dict) else None
    return subject if isinstance(subject, dict) else {}


# Number text is plain digits with at most one point, here and in the
# reputation engine's stored values.
_DECIMAL = re.compile(r"[0-9]{1,20}(\.[0-9]{1,20})?")


def _number(value: Any) -> Optional[float]:
    """
    A finite number, or plain decimal text such as "0.5", as a float. None for
    the rest, bytes and bools included.
    """
    if isinstance(value, str):
        if not _DECIMAL.fullmatch(value):
            return None
    elif isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        number = float(value)
    except OverflowError:
        return None
    return number if math.isfinite(number) else None


def _in_force(
    credential: Any, at: Optional[datetime] = None, clock_skew_seconds: Union[int, float] = 30
) -> bool:
    """
    True when ``at`` (an aware datetime, default now) lies between a signed
    document's ``validFrom`` and ``validUntil``, both included.

    A document with no ``validUntil`` has no end. False when ``validFrom`` is
    missing, when a date cannot be read, and when the end is before the start.
    ``clock_skew_seconds`` (a whole number from 0 to 120) widens the window at
    both ends, for an issuer whose clock is not quite the checker's.

    Raises:
        vouch.timefmt.ProtocolTimeError: ``at`` is a naive datetime, or the
            clock skew is not allowed.
    """
    at = timefmt.resolve_now(at, "at")
    return _window(credential, at, timefmt.check_clock_skew(clock_skew_seconds)) == "ok"


def _window(credential: Any, at: datetime, clock_skew_seconds: int = 0) -> Optional[str]:
    """Where ``at`` lies in a document's dates (``timefmt.window_state``), or
    None when the dates cannot be read."""
    if not isinstance(credential, dict) or not isinstance(credential.get("validFrom"), str):
        return None
    try:
        return timefmt.window_state(
            at, credential["validFrom"], credential.get("validUntil"), clock_skew_seconds
        )
    except timefmt.ProtocolTimeError:
        return None


def _base(issuer: str, type_name: str, valid_from: Optional[datetime]) -> Dict[str, Any]:
    issued = timefmt.resolve_now(valid_from, "valid_from")
    return {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", type_name],
        "id": f"urn:uuid:{uuid.uuid4()}",
        "issuer": issuer,
        "validFrom": _iso(issued),
    }


# ---------------------------------------------------------------------------
# StateReceipt: the relying party attests the result of an agent's action
# ---------------------------------------------------------------------------


def build_state_receipt(
    relying_party_signer: Any,
    *,
    agent: str,
    interaction_id: str,
    action: str,
    result: str,
    sla_met: Optional[bool] = None,
    valid_from: Optional[datetime] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Issue a StateReceipt signed by the relying party the agent acted on. `result`
    is "success" or "failure". The agent cannot mint this, so it is an admissible
    objective signal.

    ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    if result not in ("success", "failure"):
        raise ReceiptError("result must be 'success' or 'failure'")
    cred = _base(relying_party_signer.get_did(), STATE_RECEIPT_TYPE, valid_from)
    subject: Dict[str, Any] = {
        "id": agent,
        "interactionId": interaction_id,
        "action": action,
        "result": result,
    }
    if sla_met is not None:
        subject["slaMet"] = sla_met
    cred["credentialSubject"] = subject
    return sign_record(relying_party_signer, cred, post_quantum=post_quantum, error=ReceiptError)


def verify_state_receipt(
    receipt: Dict[str, Any],
    public_key: Any,
    *,
    mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
) -> ReceiptCheck:
    """Check a StateReceipt. Returns (ok, subject).

    ``public_key`` is the issuer's Ed25519 key. With its ML-DSA key in
    ``mldsa_public_key`` (raw bytes or a "u" Multikey) both proofs must be good.
    ``require_post_quantum=False`` checks the Ed25519 proof alone, for a record
    made with an older version. ``reason`` says why it is refused."""
    return _checked(receipt, STATE_RECEIPT_TYPE, public_key, mldsa_public_key, require_post_quantum)


# ---------------------------------------------------------------------------
# PenaltyReceipt: an authority records a violation
# ---------------------------------------------------------------------------


def build_penalty_receipt(
    authority_signer: Any,
    *,
    agent: str,
    interaction_id: str,
    kind: str,
    severity: float = 1.0,
    dimension: str = COMPLIANCE,
    valid_from: Optional[datetime] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Issue a PenaltyReceipt signed by a vitals service or authority. `kind` is a label
    (revocation, slash, heartbeat-lapse, kill-switch, policy-violation);
    `severity` in [0, 1] sets the magnitude of the negative signal.

    ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    cred = _base(authority_signer.get_did(), PENALTY_RECEIPT_TYPE, valid_from)
    cred["credentialSubject"] = {
        "id": agent,
        "interactionId": interaction_id,
        "kind": kind,
        "severity": float(severity),
        "dimension": dimension,
    }
    return sign_record(authority_signer, cred, post_quantum=post_quantum, error=ReceiptError)


def verify_penalty_receipt(
    receipt: Dict[str, Any],
    public_key: Any,
    *,
    mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
) -> ReceiptCheck:
    """Check a PenaltyReceipt. Returns (ok, subject).

    ``public_key`` is the issuer's Ed25519 key. With its ML-DSA key in
    ``mldsa_public_key`` (raw bytes or a "u" Multikey) both proofs must be good.
    ``require_post_quantum=False`` checks the Ed25519 proof alone, for a record
    made with an older version. ``reason`` says why it is refused."""
    return _checked(
        receipt, PENALTY_RECEIPT_TYPE, public_key, mldsa_public_key, require_post_quantum
    )


# ---------------------------------------------------------------------------
# Subject and normalization
# ---------------------------------------------------------------------------


def receipt_subject(credential: Dict[str, Any]) -> Optional[str]:
    """The agent DID a receipt is about. Callers group receipts by this."""
    return (credential.get("credentialSubject") or {}).get("id")


def _bare(did: Any) -> str:
    """
    A DID without its key, query or path, percent-decoded, in lower case. An
    issuer given as an object counts by its ``id``. Anything else is empty.
    """
    if isinstance(did, dict):
        did = did.get("id")
    if not isinstance(did, str):
        return ""
    return unquote(re.split(r"[/?#]", did.strip(), maxsplit=1)[0]).lower()


def _claim(credential: Dict[str, Any]) -> bytes:
    """
    What a receipt says, whatever its id, dates or signature: who issued it,
    whom it is about, its type and what it rates. That is the interaction (with
    a state receipt's action or a penalty's kind and dimension), or an
    outcome's commitment. A receipt that names neither is known by its whole
    subject.
    """
    subject = _subject(credential)
    types = _type_list(credential)
    kind = next(
        (
            name
            for name in (
                STATE_RECEIPT_TYPE,
                OUTCOME_ATTESTATION_TYPE,
                PENALTY_RECEIPT_TYPE,
                REVIEW_CREDENTIAL_TYPE,
            )
            if name in types
        ),
        None,
    )
    interaction = subject.get("interactionId")
    rated: Any = None
    if interaction not in (None, ""):
        rated = [interaction]
        if kind == STATE_RECEIPT_TYPE:
            rated.append(subject.get("action"))
        elif kind == PENALTY_RECEIPT_TYPE:
            rated += [subject.get("kind"), subject.get("dimension")]
    elif kind == OUTCOME_ATTESTATION_TYPE:
        rated = subject.get("commitment")
    return canonicalize(
        [
            _bare(credential.get("issuer")),
            _bare(subject.get("id")),
            kind,
            subject if rated is None else {"rates": rated},
        ]
    )


def _claim_digest(credential: Dict[str, Any]) -> str:
    """
    What a receipt says, as multibase SHA-256 text: the same for a copy signed
    again under a new id or date, by the same issuer, about the same
    interaction. A dispute names it, so a ledger leaves such a copy out even
    when it never held the disputed receipt.
    """
    raw = hashlib.sha256(_claim(credential)).digest()
    return "u" + base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def normalize_receipt(credential: Dict[str, Any]) -> List[Signal]:
    """Turn one receipt into zero or more dimensioned Signals."""
    types = _type_list(credential)
    issuer = credential.get("issuer") or ""
    subject = credential.get("credentialSubject") or {}
    try:
        ts = _parse_iso(credential.get("validFrom"))
    except (TypeError, ValueError):
        ts = datetime.now(timezone.utc)
    iid = subject.get("interactionId") or credential.get("id") or ""

    def sig(dim: str, value: float, source: str) -> Signal:
        return Signal(dim, _clamp(value), source, issuer, iid, ts)

    if STATE_RECEIPT_TYPE in types:
        out: List[Signal] = []
        result = subject.get("result")
        if result == "success":
            out.append(sig(RELIABILITY, 1.0, STATE_RECEIPT_TYPE))
        elif result == "failure":
            out.append(sig(RELIABILITY, -1.0, STATE_RECEIPT_TYPE))
        sla = subject.get("slaMet")
        if sla is True:
            out.append(sig(PERFORMANCE, 1.0, STATE_RECEIPT_TYPE))
        elif sla is False:
            out.append(sig(PERFORMANCE, -1.0, STATE_RECEIPT_TYPE))
        return out

    if OUTCOME_ATTESTATION_TYPE in types:
        matches = (subject.get("outcome") or {}).get("matchesCommitment")
        if matches is True:
            return [sig(RELIABILITY, 1.0, OUTCOME_ATTESTATION_TYPE)]
        if matches is False:
            return [sig(RELIABILITY, -1.0, OUTCOME_ATTESTATION_TYPE)]
        return []

    if PENALTY_RECEIPT_TYPE in types:
        dim = subject.get("dimension") or COMPLIANCE
        # A severity that cannot be read counts in full.
        severity = _number(subject.get("severity", 1.0))
        sev = 1.0 if severity is None else _clamp(severity, 0.0, 1.0)
        return [sig(dim, -sev, PENALTY_RECEIPT_TYPE)]

    if REVIEW_CREDENTIAL_TYPE in types:
        out = []
        ratings = subject.get("ratings")
        if ratings is None:
            return out
        if not isinstance(ratings, dict):
            raise ReceiptError("a review's ratings must be an object of numbers")
        for k, r in ratings.items():
            dim = k if k in KNOWN_DIMENSIONS else SATISFACTION
            rating = _number(r)
            if rating is None:
                raise ReceiptError(
                    f"the review's {k!r} rating must be a number; true, false and other "
                    "values are refused"
                )
            out.append(sig(dim, (rating - 3.0) / 2.0, REVIEW_CREDENTIAL_TYPE))
        return out

    return []


__all__ = [
    "STATE_RECEIPT_TYPE",
    "PENALTY_RECEIPT_TYPE",
    "OUTCOME_ATTESTATION_TYPE",
    "REVIEW_CREDENTIAL_TYPE",
    "RELIABILITY",
    "PERFORMANCE",
    "COMPLIANCE",
    "SATISFACTION",
    "KNOWN_DIMENSIONS",
    "ReceiptError",
    "ReceiptCheck",
    "REPUTATION_POST_QUANTUM_REQUIRED",
    "REPUTATION_MLDSA_KEY_MISSING",
    "Signal",
    "build_state_receipt",
    "verify_state_receipt",
    "build_penalty_receipt",
    "verify_penalty_receipt",
    "receipt_subject",
    "normalize_receipt",
]
