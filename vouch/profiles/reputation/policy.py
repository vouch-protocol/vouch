"""
Reputation policy and token attachment (reputation Phase 4).

The consumer side. `evaluate_reputation` takes a ReputationScore or a signed
ReputationCredential snapshot and a `ReputationPolicy` (minimum composite,
per-dimension minimums, optional freshness) and returns an allow or deny
decision with reasons. A snapshot is refused unless the issuer key verifies it,
it is about the named subject and it is inside its validity window. This is
the check a verifier runs after it has verified the Vouch token itself, so trust becomes "authentic AND has standing."

`reputation_pointer` builds the small reference object an issuer embeds in a
token (at build time, before signing) to point at the agent's reputation record.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Union

from vouch import timefmt
from vouch.profiles.reputation.aggregate import ReputationScore
from vouch.profiles.reputation.ledger import (
    REPUTATION_CREDENTIAL_TYPE,
    verify_reputation_credential,
)


@dataclass
class ReputationPolicy:
    min_composite: float = 0.0
    min_dimensions: Dict[str, float] = field(default_factory=dict)
    max_age_seconds: Optional[int] = None


STAKES: Dict[str, ReputationPolicy] = {
    "high": ReputationPolicy(min_composite=75.0, min_dimensions={"compliance": 60.0}),
    "medium": ReputationPolicy(min_composite=60.0),
    "low": ReputationPolicy(min_composite=50.0),
}


def policy_for_stakes(level: str) -> ReputationPolicy:
    """A sensible default policy for high, medium, or low stakes decisions."""
    if level not in STAKES:
        raise ValueError(f"unknown stakes level: {level!r}")
    return STAKES[level]


@dataclass
class ReputationDecision:
    allowed: bool
    composite: float
    failures: List[str] = field(default_factory=list)


def _finite(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _coerce(
    value: Union[ReputationScore, Dict[str, Any]],
    public_key: Any,
    policy: ReputationPolicy,
    at: datetime,
    subject: str,
    allow_unsigned: bool,
) -> "tuple[Optional[float], Dict[str, float], List[str]]":
    """Return (composite, dimensions, failures-from-snapshot-checks)."""
    if isinstance(value, ReputationScore):
        return value.composite, dict(value.dimensions), []

    if not isinstance(value, dict):
        return None, {}, ["unrecognized reputation value"]

    types = value.get("type")
    is_snapshot = isinstance(types, list) and REPUTATION_CREDENTIAL_TYPE in types
    if is_snapshot:
        if public_key is None:
            return None, {}, ["snapshot needs the issuer public_key to be trusted"]
        try:
            ok, _ = verify_reputation_credential(value, public_key)
        except Exception as exc:
            return None, {}, [f"snapshot signature check failed: {type(exc).__name__}"]
        if not ok:
            return None, {}, ["snapshot signature did not verify"]
        failures: List[str] = []
        cs = value.get("credentialSubject")
        if not isinstance(cs, dict) or cs.get("id") != subject:
            return None, {}, ["snapshot is about a different subject"]
        try:
            issued = timefmt.parse_protocol_time(value.get("validFrom"))
        except timefmt.ProtocolTimeError:
            failures.append("snapshot has no usable validFrom")
        else:
            if issued > at:
                failures.append("snapshot is not yet valid")
            elif policy.max_age_seconds is not None and (
                (at - issued).total_seconds() > policy.max_age_seconds
            ):
                failures.append("snapshot is stale")
        if value.get("validUntil") is not None:
            try:
                until = timefmt.parse_protocol_time(value.get("validUntil"))
            except timefmt.ProtocolTimeError:
                failures.append("snapshot has an unusable validUntil")
            else:
                if until < at:
                    failures.append("snapshot has expired")
        score = cs.get("score")
        score = score if isinstance(score, dict) else {}
        dims = score.get("dimensions")
        return score.get("composite"), dict(dims) if isinstance(dims, dict) else {}, failures

    # plain {composite, dimensions}: nothing signs it, so it is refused by default
    if not allow_unsigned:
        return None, {}, ["unsigned reputation dict refused (use a signed snapshot)"]
    dims = value.get("dimensions")
    return value.get("composite"), dict(dims) if isinstance(dims, dict) else {}, []


def evaluate_reputation(
    value: Union[ReputationScore, Dict[str, Any]],
    policy: ReputationPolicy,
    *,
    subject: str,
    public_key: Any = None,
    at: Optional[datetime] = None,
    allow_unsigned: bool = False,
) -> ReputationDecision:
    """Decide whether a reputation meets a policy for one subject.

    Args:
        value: A ReputationScore (the caller computed it for ``subject``; it
            carries no subject to check) or a signed ReputationCredential
            snapshot.
        policy: The thresholds.
        subject: The DID the decision is about. A snapshot for any other DID is
            refused. Required.
        public_key: The snapshot issuer's key. A snapshot is refused without it.
        at: The moment to judge freshness at (aware datetime), default now.
            The snapshot's validFrom / validUntil and the policy's
            max_age_seconds are always checked against it.
        allow_unsigned: Accept a plain ``{"composite": ..., "dimensions": ...}``
            dict. Off by default because nothing signs such a dict.

    Raises:
        vouch.timefmt.ProtocolTimeError: ``at`` is a naive datetime.
    """
    if not isinstance(subject, str) or not subject:
        raise ValueError("subject is required")
    at = timefmt.resolve_now(at, "at")
    composite, dimensions, failures = _coerce(
        value, public_key, policy, at, subject, allow_unsigned
    )
    failures = list(failures)

    if not _finite(policy.min_composite) or not all(
        _finite(m) for m in policy.min_dimensions.values()
    ):
        failures.append("policy thresholds are not finite numbers")

    if composite is None:
        failures.append("no composite score available")
        return ReputationDecision(allowed=False, composite=0.0, failures=failures)
    if not _finite(composite):
        failures.append("composite is not a finite number")
        return ReputationDecision(allowed=False, composite=0.0, failures=failures)

    if composite < policy.min_composite:
        failures.append(f"composite {composite} < required {policy.min_composite}")
    for dim, minimum in policy.min_dimensions.items():
        got = dimensions.get(dim, 0.0)
        if not _finite(got):
            failures.append(f"{dim} is not a finite number")
        elif got < minimum:
            failures.append(f"{dim} {got} < required {minimum}")

    return ReputationDecision(allowed=not failures, composite=composite, failures=failures)


def reputation_pointer(
    *,
    registry: str,
    record: Optional[str] = None,
    subject: Optional[str] = None,
    evidence_root: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Build an AccountabilityRecord pointer to an agent's reputation record, for
    embedding in a token's subject at build time (before signing).
    """
    if not registry:
        raise ValueError("registry is required")
    pointer: Dict[str, Any] = {
        "type": "AccountabilityRecord",
        "kind": "reputation",
        "ledger": registry,
    }
    if record is not None:
        pointer["record"] = record
    if subject is not None:
        pointer["subject"] = subject
    if evidence_root is not None:
        pointer["evidenceRoot"] = evidence_root
    return pointer


__all__ = [
    "ReputationPolicy",
    "ReputationDecision",
    "STAKES",
    "policy_for_stakes",
    "evaluate_reputation",
    "reputation_pointer",
]
