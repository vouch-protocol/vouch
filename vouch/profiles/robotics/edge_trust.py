"""
Edge trust-conditioning primitives:

  - PAD-115: attested time-quality as a trust input. A node signs its clock source
    and a bounded time uncertainty; a verifier admits a time-dependent decision only
    when the attested uncertainty is within a consequence-scaled budget.
  - PAD-117: connectivity-scaled autonomy envelope. A node's permitted authority
    envelope narrows as its time since last trusted contact grows, selected offline
    from a signed, attenuating decay schedule.
  - PAD-118: radiation/fault-aware key attestation. A node attests cumulative
    integrity risk to its key store; crossing thresholds narrows authority or flags
    the key as suspect for re-attestation.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Dict, List, Mapping, Optional, Set, Tuple

from vouch.status.list import (
    CONSEQUENCE_CRITICAL,
    CONSEQUENCE_ROUTINE,
    CONSEQUENCE_SENSITIVE,
    VALID_CONSEQUENCE_TIERS,
)

from vouch.profiles.robotics.capability import (
    PhysicalAction,
)
from vouch.profiles.robotics.freshness import (
    check_replay_args,
    replay_fields,
    require_nonce_rule,
)
from vouch.profiles.robotics.identity import RoboticsError
from vouch.profiles.robotics import _core
from vouch.profiles.robotics._verify import is_finite_number, is_strict_int

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
TIME_QUALITY_TYPE = "TimeQualityAttestation"
AUTONOMY_SCHEDULE_TYPE = "AutonomyDecaySchedule"
INTEGRITY_RISK_TYPE = "IntegrityRiskAttestation"


def _non_negative(value: Any) -> bool:
    return is_finite_number(value) and value >= 0


def _check_epoch(epoch: Any) -> int:
    if not is_strict_int(epoch) or epoch < 0:
        raise RoboticsError("epoch must be a non-negative integer")
    return epoch


def _verify_node_attestation(
    name: str,
    attestation: Dict[str, Any],
    public_key: Any,
    *,
    verifier_epoch: int,
    expected_nonce: Optional[str],
    seen_nonces: Optional[Set[str]],
    tier: str,
    max_epoch_gap: Any,
    seen_epoch: Optional[int],
    expected_subject: Optional[str],
    now: Optional[datetime] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> Optional[Dict[str, Any]]:
    """Run the core's check of a node's self-attestation (binding, self-subject,
    epoch, nonce, value ranges). With ``public_key`` None, a did:key node
    verifies under its own key only when ``expected_subject`` names it. The
    nonce is added to ``seen_nonces`` on success.
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    require_nonce_rule(expected_nonce, seen_nonces)
    check_replay_args(verifier_epoch, seen_epoch)
    keys = _core.key_map(public_key, _core.issuers_of([attestation]), issuer_did=expected_subject)
    subject = _core.check(
        name,
        {
            "params": {
                "credential": attestation,
                "publicKeys": keys,
                "expectedSubject": expected_subject,
                **replay_fields(
                    verifier_epoch, tier, max_epoch_gap, seen_epoch, expected_nonce, seen_nonces
                ),
            },
            **rule,
        },
        now,
    )
    if not isinstance(subject, dict):
        return None
    if seen_nonces is not None:
        seen_nonces.add(subject["nonce"])
    return subject


# --------------------------------------------------------------------------- #
# PAD-115: attested time-quality
# --------------------------------------------------------------------------- #

# Default maximum acceptable time uncertainty (seconds) per consequence tier.
DEFAULT_TIME_UNCERTAINTY_BUDGET: Dict[str, float] = {
    CONSEQUENCE_ROUTINE: 3600.0,
    CONSEQUENCE_SENSITIVE: 60.0,
    CONSEQUENCE_CRITICAL: 1.0,
}


def build_time_quality_attestation(
    signer: Any,
    *,
    source_class: str,
    since_discipline_s: float,
    uncertainty_s: float,
    epoch: int,
    nonce: Optional[str] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """A node attests its clock source class and a bounded time uncertainty at network
    `epoch`, with an anti-replay `nonce`, bound to its identity.

    ``post_quantum`` (True by default) signs it with two proofs, the
    Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(signer, post_quantum)
    if not _non_negative(uncertainty_s) or not _non_negative(since_discipline_s):
        raise RoboticsError("uncertainty_s and since_discipline_s must be finite and non-negative")
    return _core.call(
        "build_time_quality_attestation",
        {
            "seed": _core.seed_of(signer),
            "params": {
                "signerDid": signer.get_did(),
                "sourceClass": source_class,
                "sinceDisciplineS": float(since_discipline_s),
                "uncertaintyS": float(uncertainty_s),
                "epoch": _check_epoch(epoch),
                "nonce": nonce or uuid.uuid4().hex,
                **how,
            },
        },
    )


def verify_time_quality_attestation(
    attestation: Dict[str, Any],
    public_key: Any,
    *,
    verifier_epoch: int,
    expected_nonce: Optional[str] = None,
    seen_nonces: Optional[Set[str]] = None,
    tier: str = CONSEQUENCE_CRITICAL,
    max_epoch_gap: Any = None,
    seen_epoch: Optional[int] = None,
    expected_subject: Optional[str] = None,
    now: Optional[datetime] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "Tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a time-quality attestation: bound to the node it describes, epoch
    within the tier's gap of `verifier_epoch` and not older than `seen_epoch`,
    nonce equal to `expected_nonce` or not in `seen_nonces` (one required; the
    nonce is added on success), and finite non-negative numbers. With
    `public_key` None, a did:key node verifies only when `expected_subject`
    names it. `now` is the verifier's clock for any validity window.

    The attestation must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the node's ML-DSA key.
    ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless
    the node's ML-DSA key is in ``mldsa_keys``.
    """
    subject = _verify_node_attestation(
        "verify_time_quality_attestation",
        attestation,
        public_key,
        verifier_epoch=verifier_epoch,
        expected_nonce=expected_nonce,
        seen_nonces=seen_nonces,
        tier=tier,
        max_epoch_gap=max_epoch_gap,
        seen_epoch=seen_epoch,
        expected_subject=expected_subject,
        now=now,
        mldsa_keys=mldsa_keys,
        require_post_quantum=require_post_quantum,
    )
    if subject is None:
        return False, None
    return True, subject


def time_quality_permits(
    subject: Dict[str, Any],
    *,
    tier: str = CONSEQUENCE_CRITICAL,
    budgets: Optional[Dict[str, float]] = None,
) -> bool:
    """
    Admit a time-dependent decision only if the attested uncertainty is within the
    consequence-scaled budget. Unknown tier is treated as critical (fail-closed).
    A non-finite or negative uncertainty or budget never admits.
    When this returns False the caller should fall back to epoch-based checks.
    """
    if not isinstance(subject, dict):
        return False
    if not isinstance(tier, str) or tier not in VALID_CONSEQUENCE_TIERS:
        tier = CONSEQUENCE_CRITICAL
    budget = None
    if budgets is not None:
        budget = budgets.get(tier, DEFAULT_TIME_UNCERTAINTY_BUDGET[CONSEQUENCE_CRITICAL])
        if not _non_negative(budget):
            return False
    return (
        _core.check(
            "time_quality_permits",
            {"params": {"subject": subject, "tier": tier, "budgetOverride": budget}},
        )
        is True
    )


# --------------------------------------------------------------------------- #
# PAD-117: connectivity-scaled autonomy envelope
# --------------------------------------------------------------------------- #


def schedule_problem(steps: Any) -> Optional[str]:
    """Why a decay schedule's steps are invalid, or None.

    Steps must be a non-empty list of {"maxStalenessEpochs": int >= 0,
    "physicalScope": well-formed scope}, thresholds strictly ascending, and
    each scope an attenuation of the one before (narrow only).
    """
    try:
        return _core.call("schedule_problem", {"params": {"steps": steps}})
    except (TypeError, ValueError):
        return "each step needs a well-formed physicalScope object"


def build_autonomy_schedule(
    authority_signer: Any,
    *,
    subject_did: str,
    steps: List[Dict[str, Any]],
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    A signed decay schedule: `steps` is a list of
    {"maxStalenessEpochs": int, "physicalScope": {...}} ordered by ascending
    staleness, each scope attenuating the previous (widest first). Validated on
    build, and again on every verify and use.

    ``post_quantum`` (True by default) signs the schedule with two proofs, the
    Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(authority_signer, post_quantum)
    problem = schedule_problem(steps)
    if problem:
        raise RoboticsError(problem)
    if not subject_did:
        raise RoboticsError("subject_did is required")
    return _core.call(
        "build_autonomy_schedule",
        {
            "seed": _core.seed_of(authority_signer),
            "params": {
                "authorityDid": authority_signer.get_did(),
                "subjectDid": subject_did,
                "steps": steps,
                **how,
            },
        },
    )


def verify_autonomy_schedule(
    schedule: Dict[str, Any],
    authority_public_key: Any,
    *,
    expected_subject: str,
    now: Optional[datetime] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "Tuple[bool, Optional[Dict[str, Any]]]":
    """Verify a decay schedule: the authority's bound proof, that it governs
    `expected_subject` (required), and that its steps still validate.

    `authority_public_key` is a ``{did: key}`` map, a resolver, or the bare
    key of a did:key authority; None is refused (a schedule signed by a
    freshly minted did:key would otherwise widen the robot's limits). `now`
    is the verifier's clock for any validity window.

    The schedule must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the authority's ML-DSA key.
    ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless
    the authority's ML-DSA key is in ``mldsa_keys``.
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    if not isinstance(expected_subject, str) or not expected_subject:
        raise RoboticsError("expected_subject is required")
    subject = _core.check(
        "verify_autonomy_schedule",
        {
            "params": {
                "credential": schedule,
                "publicKeys": _core.key_map(authority_public_key, _core.issuers_of([schedule])),
                "expectedSubject": expected_subject,
            },
            **rule,
        },
        now,
    )
    if not isinstance(subject, dict):
        return False, None
    return True, subject


def select_envelope(
    schedule_subject: Dict[str, Any],
    staleness_epochs: int,
    *,
    hold_last: bool = False,
) -> Optional[Dict[str, Any]]:
    """
    Select the applicable physical scope for the current staleness: the first step
    whose maxStalenessEpochs >= staleness.

    The steps are re-validated here. A malformed schedule, a staleness that is
    not a non-negative integer, or a staleness past the last step returns None
    (no authority). Pass `hold_last=True` to keep the tightest step's scope
    past the end of the schedule instead.
    """
    if not isinstance(schedule_subject, dict):
        return None
    if not is_strict_int(staleness_epochs) or staleness_epochs < 0 or type(hold_last) is not bool:
        return None
    return _core.check(
        "select_envelope",
        {
            "params": {
                "subject": schedule_subject,
                "stalenessEpochs": staleness_epochs,
                "holdLast": hold_last,
            }
        },
    )


def autonomy_permits(
    schedule_subject: Dict[str, Any],
    staleness_epochs: int,
    action: PhysicalAction,
    *,
    hold_last: bool = False,
) -> bool:
    """Admit an action only if it fits the envelope selected for the current staleness."""
    request = _core.action_json(action)
    if request is None or not isinstance(schedule_subject, dict):
        return False
    if not is_strict_int(staleness_epochs) or staleness_epochs < 0 or type(hold_last) is not bool:
        return False
    return (
        _core.check(
            "autonomy_permits",
            {
                "params": {
                    "subject": schedule_subject,
                    "stalenessEpochs": staleness_epochs,
                    "action": request,
                    "holdLast": hold_last,
                }
            },
        )
        is True
    )


# --------------------------------------------------------------------------- #
# PAD-118: radiation/fault-aware key attestation
# --------------------------------------------------------------------------- #

INTEGRITY_FULL = "full"
INTEGRITY_NARROWED = "narrowed"
INTEGRITY_SUSPECT = "suspect"


def integrity_attestation_hash(attestation: Dict[str, Any]) -> str:
    """Multibase SHA-256 of the JCS form of a signed integrity attestation (the prevHash link)."""
    return _core.call("integrity_attestation_hash", {"params": {"attestation": attestation}})


def build_integrity_risk_attestation(
    signer: Any,
    *,
    cumulative_risk: float,
    epoch: int,
    nonce: Optional[str] = None,
    metrics: Optional[Dict[str, Any]] = None,
    prev_hash: Optional[str] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    A node signs its cumulative key-store integrity risk (a normalized scalar) at
    network `epoch` with an anti-replay `nonce`, hash-linked to the prior
    attestation (`prev_hash` = :func:`integrity_attestation_hash` of it).

    ``post_quantum`` (True by default) signs it with two proofs, the
    Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(signer, post_quantum)
    if not _non_negative(cumulative_risk):
        raise RoboticsError("cumulative_risk must be finite and non-negative")
    return _core.call(
        "build_integrity_risk_attestation",
        {
            "seed": _core.seed_of(signer),
            "params": {
                "signerDid": signer.get_did(),
                "cumulativeRisk": float(cumulative_risk),
                "epoch": _check_epoch(epoch),
                "nonce": nonce or uuid.uuid4().hex,
                "metrics": metrics,
                "prevHash": prev_hash,
                **how,
            },
        },
    )


def verify_integrity_risk_attestation(
    attestation: Dict[str, Any],
    public_key: Any,
    *,
    verifier_epoch: int,
    expected_nonce: Optional[str] = None,
    seen_nonces: Optional[Set[str]] = None,
    tier: str = CONSEQUENCE_CRITICAL,
    max_epoch_gap: Any = None,
    seen_epoch: Optional[int] = None,
    expected_subject: Optional[str] = None,
    now: Optional[datetime] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "Tuple[bool, Optional[Dict[str, Any]]]":
    """Verify an integrity-risk attestation with the same binding, epoch and nonce
    rules as :func:`verify_time_quality_attestation`; the risk must be finite and
    non-negative.

    The attestation must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the node's ML-DSA key.
    ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless
    the node's ML-DSA key is in ``mldsa_keys``.
    """
    subject = _verify_node_attestation(
        "verify_integrity_risk_attestation",
        attestation,
        public_key,
        verifier_epoch=verifier_epoch,
        expected_nonce=expected_nonce,
        seen_nonces=seen_nonces,
        tier=tier,
        max_epoch_gap=max_epoch_gap,
        seen_epoch=seen_epoch,
        expected_subject=expected_subject,
        now=now,
        mldsa_keys=mldsa_keys,
        require_post_quantum=require_post_quantum,
    )
    if subject is None:
        return False, None
    return True, subject


def verify_integrity_chain(
    attestations: List[Dict[str, Any]],
    public_key: Any,
    *,
    verifier_epoch: int,
    expected_subject: str,
    tier: str = CONSEQUENCE_CRITICAL,
    max_epoch_gap: Any = None,
    prior_head: Optional[str] = None,
    seen_epoch: Optional[int] = None,
    now: Optional[datetime] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "Tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify an ordered history of integrity attestations from one node.

    Every link must verify, be about `expected_subject`, carry a strictly
    increasing epoch and a non-decreasing cumulative risk (risk to a key store
    only accumulates), and each link after the first must name the previous
    one by :func:`integrity_attestation_hash` as its ``prevHash``. The newest
    link must meet the epoch-gap rule against `verifier_epoch`.

    A chain alone cannot show it is the whole history: a node could present
    a fresh one-link chain with zero risk. A verifier that has seen this node
    before passes what it remembers: `prior_head` (the
    :func:`integrity_attestation_hash` of the last link it accepted) makes
    the chain start at that link, so the risk can only carry on from there,
    and `seen_epoch` (that link's epoch) refuses any link older than it.
    Record ``integrity_attestation_hash(attestations[-1])`` and the latest
    epoch after a success.

    Each attestation must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the node's ML-DSA key.
    ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless
    the node's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, latest_subject).
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    if not isinstance(attestations, list) or not attestations:
        return False, None
    if prior_head is not None and (not isinstance(prior_head, str) or not prior_head):
        return False, None
    if seen_epoch is not None and (not is_strict_int(seen_epoch) or seen_epoch < 0):
        return False, None
    if not isinstance(expected_subject, str) or not is_strict_int(verifier_epoch):
        return False, None
    replay = replay_fields(verifier_epoch, tier, max_epoch_gap, seen_epoch)
    subject = _core.check(
        "verify_integrity_chain",
        {
            "params": {
                "attestations": attestations,
                "publicKeys": _core.key_map(
                    public_key, _core.issuers_of(attestations), issuer_did=expected_subject
                ),
                "verifierEpoch": verifier_epoch,
                "expectedSubject": expected_subject,
                "tier": replay["tier"],
                "maxEpochGap": replay["maxEpochGap"],
                "priorHead": prior_head,
                "seenEpoch": seen_epoch,
            },
            **rule,
        },
        now,
    )
    if not isinstance(subject, dict):
        return False, None
    return True, subject


def integrity_authority_level(
    cumulative_risk: float,
    *,
    narrow_threshold: float = 0.3,
    suspect_threshold: float = 0.7,
) -> str:
    """
    Deterministic risk-to-authority mapping: below `narrow_threshold` full authority;
    below `suspect_threshold` a narrowed envelope; at or above it the key is suspect
    and should be re-attested or rotated (PAD-116). A non-finite or negative risk
    is suspect (fail closed).
    """
    if not _non_negative(cumulative_risk):
        return INTEGRITY_SUSPECT
    if cumulative_risk >= suspect_threshold:
        return INTEGRITY_SUSPECT
    if cumulative_risk >= narrow_threshold:
        return INTEGRITY_NARROWED
    return INTEGRITY_FULL


__all__ = [
    "TIME_QUALITY_TYPE",
    "AUTONOMY_SCHEDULE_TYPE",
    "INTEGRITY_RISK_TYPE",
    "DEFAULT_TIME_UNCERTAINTY_BUDGET",
    "INTEGRITY_FULL",
    "INTEGRITY_NARROWED",
    "INTEGRITY_SUSPECT",
    "build_time_quality_attestation",
    "verify_time_quality_attestation",
    "time_quality_permits",
    "schedule_problem",
    "build_autonomy_schedule",
    "verify_autonomy_schedule",
    "select_envelope",
    "autonomy_permits",
    "integrity_attestation_hash",
    "build_integrity_risk_attestation",
    "verify_integrity_risk_attestation",
    "verify_integrity_chain",
    "integrity_authority_level",
]
