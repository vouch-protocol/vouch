"""
Physical quorum: a cryptographic two-person rule for high-consequence robot acts.

Some physical actions are serious enough that no single authority should be able
to order them alone: applying large force near a person, entering a restricted
area, an irreversible cut or weld. A physical quorum requires M independent
approvals out of an attested set of N approvers before the action is authorized.
Each approver signs an approval over the same action, and the action is
authorized only when at least the threshold number of distinct, valid approvers
from the attested set have approved it.

Approvers are counted by their verified signing key, so two DIDs that share one
key count once. Approvals are short-lived (a few minutes by default), and an
approver whose latest decision is a rejection vetoes the action.

This is the open layer: a plain M-of-N over distinct approvers. A hosted approval
workflow is out of scope for the open layer.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set

from vouch.verifier import _resolve_did_key
from vouch.profiles.robotics.identity import RoboticsError
from vouch.profiles.robotics._signing import attach_proof
from vouch.profiles.robotics._verify import (
    WINDOW_REQUIRED,
    is_strict_int,
    issuer_set,
    raw_key_bytes,
    time_ns,
    verify_robotics_credential,
)
from vouch._lifetime import check_valid_seconds

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
ACTION_APPROVAL_TYPE = "PhysicalActionApprovalCredential"
APPROVE = "approve"
REJECT = "reject"
# Default and maximum lifetime of one approval, in seconds.
DEFAULT_APPROVAL_SECONDS = 300
MAX_APPROVAL_SECONDS = 900


def build_action_approval(
    approver_signer: Any,
    *,
    action_id: str,
    robot_did: str,
    decision: str = APPROVE,
    valid_seconds: Optional[int] = None,
    valid_from: Optional[datetime] = None,
) -> Dict[str, Any]:
    """
    Build a signed approval (or rejection) by one approver for a specific
    physical action, identified by `action_id`, that `robot_did` would perform.
    The approval is valid for `valid_seconds` (default 300).
    """
    check_valid_seconds(valid_seconds)
    if decision not in (APPROVE, REJECT):
        raise RoboticsError(f"decision must be {APPROVE!r} or {REJECT!r}, got {decision!r}")
    if not action_id:
        raise RoboticsError("action_id is required")
    if valid_seconds is None:
        valid_seconds = DEFAULT_APPROVAL_SECONDS

    issued = (valid_from or datetime.now(timezone.utc)).astimezone(timezone.utc)
    subject: Dict[str, Any] = {
        "id": approver_signer.get_did(),
        "actionId": action_id,
        "robotDid": robot_did,
        "decision": decision,
    }
    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", ACTION_APPROVAL_TYPE],
        "issuer": approver_signer.get_did(),
        "validFrom": _iso(issued),
        "credentialSubject": subject,
    }
    if valid_seconds is not None:
        credential["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return attach_proof(credential, approver_signer)


def verify_action_authorization(
    approvals: List[Dict[str, Any]],
    *,
    action_id: str,
    robot_did: str,
    approver_keys: Dict[str, Any],
    threshold: int,
    approver_set: Optional[Set[str]] = None,
    now: Optional[datetime] = None,
    max_approval_seconds: int = MAX_APPROVAL_SECONDS,
) -> "tuple[bool, List[str]]":
    """
    Verify that a high-consequence physical action is authorized by a quorum.

    Each approval must be the right type, carry a proof bound to its issuer
    and verified with the issuer's key from `approver_keys` (a map keyed by
    approver DID), name the issuer as its subject, match `action_id` and
    `robot_did`, and carry both validFrom and validUntil with `now` inside
    and a lifetime of at most `max_approval_seconds`. When `approver_set` is
    supplied, the approver must be in it.

    The approvers must be known: `approver_keys` maps each approver DID to
    its key. An empty map verifies nothing unless a non-empty `approver_set`
    is given, in which case its did:key members verify under the keys inside
    their DIDs. A freshly minted did:key is never an approver by itself.

    Each approver's latest valid decision counts. If any approver's latest
    decision is a rejection, the action is vetoed. A rejection that verifies
    but is dated slightly ahead of the verifier's clock (not yet valid) still
    vetoes: clocks drift, and a lost veto is worse than a delayed action.
    Otherwise the action is authorized when at least `threshold` approvers
    with DISTINCT signing keys approve: two DIDs mapped to the same key count
    once.

    Returns:
        (authorized, sorted list of the distinct approving DIDs).
    """
    if not is_strict_int(threshold) or threshold < 1:
        raise RoboticsError("threshold must be an integer of at least 1")
    if not isinstance(approvals, list) or not isinstance(approver_keys, dict):
        return False, []
    members = None
    if approver_set is not None:
        members = issuer_set(approver_set)
        if members is None:
            raise RoboticsError("approver_set must be a set of DIDs")

    latest: Dict[str, "tuple[int, str]"] = {}
    for approval in approvals:
        res = verify_robotics_credential(
            approval,
            approver_keys,
            ACTION_APPROVAL_TYPE,
            now=now,
            window=WINDOW_REQUIRED,
            trusted_issuers=members,
        )
        early_reject = False
        if not res.ok and res.reason == "credential window: not_yet_valid":
            # Re-check everything else at the approval's own start. Only a
            # rejection is kept: an early approval never counts.
            res = verify_robotics_credential(
                approval,
                approver_keys,
                ACTION_APPROVAL_TYPE,
                now=approval.get("validFrom"),
                window=WINDOW_REQUIRED,
                trusted_issuers=members,
            )
            early_reject = True
        if not res.ok:
            continue
        subject = res.subject
        issuer = res.issuer
        if subject.get("id") != issuer:
            continue
        if subject.get("actionId") != action_id or subject.get("robotDid") != robot_did:
            continue
        decision = subject.get("decision")
        if decision not in (APPROVE, REJECT):
            continue
        if early_reject and decision != REJECT:
            continue
        start = time_ns(approval.get("validFrom"))
        end = time_ns(approval.get("validUntil"))
        if start is None or end is None or end - start > max_approval_seconds * 1_000_000_000:
            continue
        prior = latest.get(issuer)
        # Later decisions win; at the same instant a rejection wins.
        if prior is None or start > prior[0] or (start == prior[0] and decision == REJECT):
            latest[issuer] = (start, decision)

    if any(decision == REJECT for _, decision in latest.values()):
        return False, []

    approvers: List[str] = []
    seen_keys: Set[bytes] = set()
    for issuer in sorted(latest):
        raw = raw_key_bytes(approver_keys.get(issuer))
        if raw is None and issuer.startswith("did:key:"):
            raw = raw_key_bytes(_resolve_did_key(issuer))
        if raw is None or raw in seen_keys:
            continue
        seen_keys.add(raw)
        approvers.append(issuer)

    return len(approvers) >= threshold, sorted(approvers)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = [
    "ACTION_APPROVAL_TYPE",
    "APPROVE",
    "REJECT",
    "DEFAULT_APPROVAL_SECONDS",
    "MAX_APPROVAL_SECONDS",
    "build_action_approval",
    "verify_action_authorization",
]
