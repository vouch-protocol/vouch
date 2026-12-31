"""
DTN freshness: presenter-side proof of freshness and graded trust decay.

Implements the open layer of:

  - PAD-107: a relay-issued FreshnessToken bound to a monotonic network epoch,
    which a disconnected verifier requires to be within a consequence-scaled
    epoch gap of its own last-known epoch. Recency is measured in epochs, not
    wall-clock, so it survives clock drift on a long-disconnected node.
  - PAD-119: a continuously-decaying trust weight as a function of elapsed epochs
    since last trusted contact, admitted against a consequence-scaled threshold.

Epochs are plain non-negative integers advanced by relays; this module does not
advance them (that is a relay/deployment concern), it only builds and checks the
signed artifacts and computes the deterministic predicates.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Dict, Mapping, Optional, Set, Tuple

from vouch import _steady_math
from vouch.status.list import (
    CONSEQUENCE_CRITICAL,
    CONSEQUENCE_ROUTINE,
    CONSEQUENCE_SENSITIVE,
    VALID_CONSEQUENCE_TIERS,
)
from vouch.profiles.robotics.identity import RoboticsError
from vouch.profiles.robotics import _core
from vouch.profiles.robotics._verify import is_finite_number, is_strict_int

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
FRESHNESS_TOKEN_TYPE = "FreshnessToken"

# Default acceptable epoch gap per consequence tier (PAD-107). Deployment policy;
# the tightest tier tolerates no drift.
DEFAULT_MAX_EPOCH_GAP: Dict[str, int] = {
    CONSEQUENCE_ROUTINE: 100,
    CONSEQUENCE_SENSITIVE: 10,
    CONSEQUENCE_CRITICAL: 1,
}


def build_freshness_token(
    relay_signer: Any,
    *,
    subject_did: str,
    epoch: int,
    nonce: Optional[str] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    A relay (freshness anchor) issues `subject_did` a token proving recent contact,
    bound to the current monotonic network `epoch` and an anti-replay nonce.

    ``post_quantum`` (True by default) signs the token with two proofs, the
    Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(relay_signer, post_quantum)
    if not is_strict_int(epoch) or epoch < 0:
        raise RoboticsError("epoch must be a non-negative integer")
    if not subject_did:
        raise RoboticsError("subject_did is required")
    return _core.call(
        "build_freshness_token",
        {
            "seed": _core.seed_of(relay_signer),
            "params": {
                "relayDid": relay_signer.get_did(),
                "subjectDid": subject_did,
                "epoch": epoch,
                "nonce": nonce or uuid.uuid4().hex,
                **how,
            },
        },
    )


def epoch_gap_budget(tier: str, max_epoch_gap: Any = None) -> int:
    """The allowed epoch gap for `tier` (unknown tier = critical).

    `max_epoch_gap` may be an int (used as is) or a ``{tier: gap}`` map that
    overrides the defaults.
    """
    if is_strict_int(max_epoch_gap):
        if max_epoch_gap < 0:
            raise RoboticsError("max_epoch_gap must be non-negative")
        return max_epoch_gap
    if tier not in VALID_CONSEQUENCE_TIERS:
        tier = CONSEQUENCE_CRITICAL
    table = max_epoch_gap if isinstance(max_epoch_gap, dict) else DEFAULT_MAX_EPOCH_GAP
    budget = table.get(tier, DEFAULT_MAX_EPOCH_GAP[CONSEQUENCE_CRITICAL])
    if not is_strict_int(budget) or budget < 0:
        raise RoboticsError("epoch gap budgets must be non-negative integers")
    return budget


def epoch_acceptable(
    epoch: Any,
    *,
    verifier_epoch: int,
    tier: str = CONSEQUENCE_CRITICAL,
    max_epoch_gap: Any = None,
    seen_epoch: Optional[int] = None,
) -> bool:
    """Shared epoch rule for signed edge artifacts.

    The artifact's epoch must be a non-negative integer (never a bool), not
    ahead of `verifier_epoch`, at most the tier's gap behind it, and not
    older than `seen_epoch` (the newest epoch already accepted from this
    source), so an older artifact cannot be rolled back in.
    """
    if not is_strict_int(verifier_epoch) or verifier_epoch < 0:
        raise RoboticsError("verifier_epoch must be a non-negative integer")
    if seen_epoch is not None and not is_strict_int(seen_epoch):
        raise RoboticsError("seen_epoch must be an integer")
    request = {
        "epoch": epoch if is_strict_int(epoch) else None,
        **replay_fields(verifier_epoch, tier, max_epoch_gap, seen_epoch),
    }
    if not is_strict_int(epoch):
        return False
    return _core.call("epoch_acceptable", {"params": request}) is True


def check_replay_args(verifier_epoch: Any, seen_epoch: Any) -> None:
    """Refuse a verifier epoch or remembered epoch that is not an integer."""
    if not is_strict_int(verifier_epoch) or verifier_epoch < 0:
        raise RoboticsError("verifier_epoch must be a non-negative integer")
    if seen_epoch is not None and not is_strict_int(seen_epoch):
        raise RoboticsError("seen_epoch must be an integer")


def replay_fields(
    verifier_epoch: Any,
    tier: Any,
    max_epoch_gap: Any,
    seen_epoch: Any,
    expected_nonce: Optional[str] = None,
    seen_nonces: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    """The replay members of a core request. A ``{tier: gap}`` override map is
    resolved to the tier's gap here (see :func:`epoch_gap_budget`)."""
    if not isinstance(tier, str):
        tier = CONSEQUENCE_CRITICAL
    gap = max_epoch_gap
    if isinstance(max_epoch_gap, dict):
        gap = epoch_gap_budget(tier, max_epoch_gap)
    elif max_epoch_gap is not None and not is_strict_int(max_epoch_gap):
        gap = None
    return {
        "verifierEpoch": verifier_epoch,
        "tier": tier,
        "maxEpochGap": gap,
        "seenEpoch": seen_epoch,
        "expectedNonce": expected_nonce,
        "seenNonces": None if seen_nonces is None else sorted(seen_nonces),
    }


def nonce_acceptable(
    nonce: Any,
    *,
    expected_nonce: Optional[str] = None,
    seen_nonces: Optional[Set[str]] = None,
) -> bool:
    """Shared nonce rule: a string nonce that equals `expected_nonce` (when given)
    and is not in `seen_nonces` (when given). At least one of the two is required.

    The caller adds the nonce to `seen_nonces` only after every other check passed.
    """
    if expected_nonce is None and seen_nonces is None:
        raise RoboticsError("pass expected_nonce or a seen_nonces set (replay protection)")
    if not isinstance(nonce, str) or not nonce:
        return False
    if expected_nonce is not None and nonce != expected_nonce:
        return False
    if seen_nonces is not None and nonce in seen_nonces:
        return False
    return True


def require_nonce_rule(expected_nonce: Optional[str], seen_nonces: Optional[Set[str]]) -> None:
    """Raise unless the caller chose a replay rule (checked before any verification)."""
    if expected_nonce is None and seen_nonces is None:
        raise RoboticsError("pass expected_nonce or a seen_nonces set (replay protection)")


def verify_freshness_token(
    token: Dict[str, Any],
    relay_public_key: Any,
    *,
    verifier_epoch: int,
    expected_subject: str,
    expected_nonce: Optional[str] = None,
    seen_nonces: Optional[Set[str]] = None,
    tier: str = CONSEQUENCE_CRITICAL,
    max_epoch_gap: Any = None,
    seen_epoch: Optional[int] = None,
    now: Optional[datetime] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "Tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a FreshnessToken offline.

    Checks the relay's proof, bound to the relay as issuer (`relay_public_key`
    is a ``{did: key}`` map, a resolver, or the bare key of a did:key relay),
    that the token is for `expected_subject` (required: a token is not a
    bearer pass), that its nonce matches `expected_nonce` or is not in
    `seen_nonces` (one is required; on success the nonce is added to
    `seen_nonces`), and the epoch rule of :func:`epoch_acceptable`: within
    the consequence-scaled gap of `verifier_epoch` (unknown tier = critical)
    and not older than `seen_epoch`.

    `relay_public_key` None is refused: the relay is an authority over the
    subject's freshness, so a token signed by any freshly minted did:key must
    not count. `now` is the verifier's clock for any validity window.

    The token must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the relay's ML-DSA key.
    ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless
    the relay's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, credentialSubject).
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    if not isinstance(expected_subject, str) or not expected_subject:
        raise RoboticsError("expected_subject is required")
    require_nonce_rule(expected_nonce, seen_nonces)
    if not is_strict_int(verifier_epoch) or verifier_epoch < 0:
        raise RoboticsError("verifier_epoch must be a non-negative integer")
    if seen_epoch is not None and not is_strict_int(seen_epoch):
        raise RoboticsError("seen_epoch must be an integer")
    subject = _core.check(
        "verify_freshness_token",
        {
            "params": {
                "credential": token,
                "publicKeys": _core.key_map(relay_public_key, _core.issuers_of([token])),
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
        return False, None
    if seen_nonces is not None:
        seen_nonces.add(subject["nonce"])
    return True, subject


def decay_weight(
    *,
    elapsed_epochs: int,
    half_life_epochs: float,
    form: str = "exponential",
) -> float:
    """
    Continuously-decaying trust weight in [0, 1] (PAD-119). `exponential` uses a
    half-life; `linear` ramps to zero at `2 * half_life_epochs`. Deterministic, so
    every disconnected verifier computes the same weight.
    """
    if not is_strict_int(elapsed_epochs) or elapsed_epochs < 0:
        raise RoboticsError("elapsed_epochs must be a non-negative integer")
    if not is_finite_number(half_life_epochs) or half_life_epochs <= 0:
        raise RoboticsError("half_life_epochs must be a positive finite number")
    if form == "exponential":
        # Exact, not the system's pow, so a weight near a threshold gets
        # the same answer on every machine and in every language.
        return _steady_math.pow(0.5, elapsed_epochs / half_life_epochs)
    if form == "linear":
        return max(0.0, 1.0 - elapsed_epochs / (2.0 * half_life_epochs))
    raise RoboticsError(f"unknown decay form: {form!r}")


# Default minimum remaining trust weight required per consequence tier (PAD-119).
DEFAULT_WEIGHT_THRESHOLD: Dict[str, float] = {
    CONSEQUENCE_ROUTINE: 0.1,
    CONSEQUENCE_SENSITIVE: 0.5,
    CONSEQUENCE_CRITICAL: 0.9,
}


def decay_permits(
    *,
    elapsed_epochs: int,
    half_life_epochs: float,
    tier: str = CONSEQUENCE_CRITICAL,
    form: str = "exponential",
    thresholds: Optional[Dict[str, float]] = None,
) -> bool:
    """Admit an action only if the decayed weight meets the consequence-scaled threshold."""
    if tier not in VALID_CONSEQUENCE_TIERS:
        tier = CONSEQUENCE_CRITICAL
    weight = decay_weight(
        elapsed_epochs=elapsed_epochs, half_life_epochs=half_life_epochs, form=form
    )
    need = (thresholds or DEFAULT_WEIGHT_THRESHOLD).get(
        tier, DEFAULT_WEIGHT_THRESHOLD[CONSEQUENCE_CRITICAL]
    )
    return weight >= need


__all__ = [
    "FRESHNESS_TOKEN_TYPE",
    "DEFAULT_MAX_EPOCH_GAP",
    "DEFAULT_WEIGHT_THRESHOLD",
    "build_freshness_token",
    "verify_freshness_token",
    "epoch_gap_budget",
    "epoch_acceptable",
    "nonce_acceptable",
    "decay_weight",
    "decay_permits",
]
