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
from typing import Any, Dict, List, Mapping, Optional, Set

from vouch.profiles.robotics.identity import RoboticsError
from vouch.profiles.robotics import _core
from vouch.profiles.robotics._verify import (
    is_strict_int,
    issuer_set,
    raw_key_bytes,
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
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Build a signed approval (or rejection) by one approver for a specific
    physical action, identified by `action_id`, that `robot_did` would perform.
    The approval is valid for `valid_seconds` (default 300).

    ``post_quantum`` (True by default) signs the approval with two proofs,
    the Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA
    key. ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(approver_signer, post_quantum)
    check_valid_seconds(valid_seconds)
    if decision not in (APPROVE, REJECT):
        raise RoboticsError(f"decision must be {APPROVE!r} or {REJECT!r}, got {decision!r}")
    if not action_id:
        raise RoboticsError("action_id is required")
    if valid_seconds is None:
        valid_seconds = DEFAULT_APPROVAL_SECONDS

    issued = (valid_from or datetime.now(timezone.utc)).astimezone(timezone.utc)
    params = {
        "approverDid": approver_signer.get_did(),
        "actionId": action_id,
        "robotDid": robot_did,
        "decision": decision,
        "validFrom": _iso(issued),
        "validUntil": _iso(issued + timedelta(seconds=valid_seconds)),
    }
    return _core.call(
        "build_action_approval",
        {"approverSeed": _core.seed_of(approver_signer), "params": {**params, **how}},
    )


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
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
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

    Each approval must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the approver's
    ML-DSA key. ``require_post_quantum=False`` accepts the Ed25519 proof
    alone, unless the approver's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (authorized, sorted list of the distinct approving DIDs).
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    if not is_strict_int(threshold) or threshold < 1:
        raise RoboticsError("threshold must be an integer of at least 1")
    if not isinstance(approvals, list) or not isinstance(approver_keys, dict):
        return False, []
    members = None
    if approver_set is not None:
        members = issuer_set(approver_set)
        if members is None:
            raise RoboticsError("approver_set must be a set of DIDs")
    keys = {}
    for did, value in approver_keys.items():
        raw = raw_key_bytes(value)
        if isinstance(did, str) and raw is not None:
            keys[did] = _core.b64u(raw)
    res = _core.check(
        "verify_action_authorization",
        {
            "params": {
                "approvals": approvals,
                "actionId": action_id,
                "robotDid": robot_did,
                "approverKeys": keys,
                "threshold": threshold,
                "approverSet": None if members is None else sorted(members),
                "maxApprovalSeconds": max_approval_seconds,
            },
            **rule,
        },
        now,
    )
    if not isinstance(res, dict):
        return False, []
    return bool(res["authorized"]), sorted(res["approvers"])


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
