"""
Trust Entropy decay computation for SessionVoucher consumption.

Implements the verifier-side computation of time-decaying trust per
Specification §11.5. A SessionVoucher carries `initialTrust` and
`decayLambda` parameters; verifiers compute the current trust at the
moment of verification and compare against operation-specific
thresholds.

Formula (Specification §11.5):

  trust(t) = initialTrust * exp(-decayLambda * (t - issuedAt))

where t is the verification time, issuedAt is the SessionVoucher's
`validFrom`, and elapsed time is measured in seconds.

Typical threshold profile for a regulated-sector deployment:
- High-stakes operations (e.g., financial transfers): trust >= 0.9
- Medium-stakes operations (e.g., PHI reads): trust >= 0.75
- Low-stakes operations (e.g., status queries): trust >= 0.5

A SessionVoucher whose computed trust falls below the operation
threshold MUST be rejected, even if the credential's `validUntil` has
not yet passed. This is the "untrusted until renewed" half of the
Heartbeat Protocol contract.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Dict, List, Mapping, Optional, Tuple

from vouch import timefmt

# Threshold band conventions described in Specification §11.5. Implementers MAY
# substitute their own per-operation thresholds; these are reference values.
TRUST_THRESHOLD_HIGH_STAKES = 0.9
TRUST_THRESHOLD_MEDIUM_STAKES = 0.75
TRUST_THRESHOLD_LOW_STAKES = 0.5

SESSION_VOUCHER_TYPE = "SessionVoucher"


class TrustEntropyError(Exception):
    """Raised when trust computation cannot proceed."""


@dataclass
class TrustEvaluation:
    """
    Result of evaluating a SessionVoucher's current trust value.

    Attributes:
      trust: Computed trust value in [0, initialTrust].
      threshold: Threshold the caller compared against.
      passed: True if trust >= threshold.
      elapsed_seconds: Seconds since the voucher's validFrom.
      initial_trust: The voucher's initialTrust parameter.
      decay_lambda: The voucher's decayLambda parameter.
      evaluated_at: UTC datetime of the evaluation.
    """

    trust: float
    threshold: float
    passed: bool
    elapsed_seconds: float
    initial_trust: float
    decay_lambda: float
    evaluated_at: datetime

    def to_dict(self) -> Dict[str, Any]:
        return {
            "trust": self.trust,
            "threshold": self.threshold,
            "passed": self.passed,
            "elapsed_seconds": self.elapsed_seconds,
            "initial_trust": self.initial_trust,
            "decay_lambda": self.decay_lambda,
            "evaluated_at": self.evaluated_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        }


def _evaluate(session_voucher: Any, threshold: float, at_time: datetime) -> Dict[str, Any]:
    """The core's trust evaluation (vouch._core): the voucher must be a
    SessionVoucher whose credentialSubject carries non-negative numeric
    initialTrust and decayLambda, and whose validFrom is a protocol time.

    Raises:
      TrustEntropyError: the voucher or the threshold is not usable (the
        core's text).
    """
    from vouch._corecall import CoreError, call, message

    if not isinstance(session_voucher, dict):
        raise TrustEntropyError("session_voucher must be a dict")
    if isinstance(threshold, float) and not math.isfinite(threshold):
        # Named here, so the refusal blames the threshold and not the voucher.
        raise TrustEntropyError("the threshold is not a finite number")
    request = {"voucher": session_voucher, "threshold": threshold, "now": _micro(at_time)}
    try:
        found = call("evaluate_trust", request)
    except CoreError as e:
        raise TrustEntropyError(message(e)) from None
    except (TypeError, ValueError, RecursionError) as e:
        raise TrustEntropyError(f"the voucher is not plain JSON ({type(e).__name__})") from None
    for name in ("trust", "elapsedSeconds", "initialTrust", "decayLambda"):
        value = found.get(name)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise TrustEntropyError(f"{name} is not a finite number")
        if not math.isfinite(value):
            raise TrustEntropyError(f"{name} is not a finite number")
    return found


def compute_trust_at(
    session_voucher: Dict[str, Any],
    at_time: Optional[datetime] = None,
) -> float:
    """
    Compute the current trust value of `session_voucher` at `at_time`:
    ``initialTrust * exp(-decayLambda * elapsed)``, elapsed being the seconds
    since validFrom (none before it), computed in the Rust core.

    Args:
      session_voucher: A signed or unsigned SessionVoucher VC dict.
        MUST have credentialSubject.initialTrust, credentialSubject.decayLambda,
        and the top-level validFrom field.
      at_time: Evaluation moment. Defaults to current UTC.

    Returns:
      Trust value in [0, initialTrust].

    Raises:
      TrustEntropyError: if the voucher is malformed or required fields are missing.
    """
    at_time = timefmt.resolve_now(at_time, "at_time")
    return float(_evaluate(session_voucher, 0.0, at_time)["trust"])


def evaluate_trust(
    session_voucher: Dict[str, Any],
    threshold: float,
    at_time: Optional[datetime] = None,
) -> TrustEvaluation:
    """
    Compute the current trust and return a structured evaluation result.

    Convenience wrapper around `compute_trust_at` that also captures the
    parameters that produced the result, for logging and audit trails. A
    negative threshold is refused.

    Example:
      ```python
      from vouch import AgentIdentity, evaluate_trust, HeartbeatSession, HeartbeatValidator
      from vouch.credential import sign_session_voucher

      agent = AgentIdentity(persist=False)
      validator_identity = AgentIdentity(persist=False)
      session = HeartbeatSession(subject_did=agent.did, signer=agent.signer)
      validator = HeartbeatValidator(validator_did=validator_identity.did, interval_seconds=60)
      result = validator.validate(session.build_request().to_dict())
      voucher = sign_session_voucher(result.session_voucher, validator_identity.signer)
      print(evaluate_trust(voucher, threshold=0.5).passed)  # True
      ```
    """
    eval_time = timefmt.resolve_now(at_time, "at_time")
    found = _evaluate(session_voucher, threshold, eval_time)
    return TrustEvaluation(
        trust=float(found["trust"]),
        threshold=threshold,
        passed=bool(found["passed"]),
        elapsed_seconds=float(found["elapsedSeconds"]),
        initial_trust=float(found["initialTrust"]),
        decay_lambda=float(found["decayLambda"]),
        evaluated_at=eval_time,
    )


def check_trust_threshold(
    session_voucher: Dict[str, Any],
    threshold: float,
    at_time: Optional[datetime] = None,
) -> bool:
    """
    Return True if the SessionVoucher's current trust >= threshold.

    Shorthand for `evaluate_trust(...).passed`.
    """
    return evaluate_trust(session_voucher, threshold, at_time).passed


def half_life_seconds(decay_lambda: float) -> float:
    """
    Return the half-life (in seconds) of a SessionVoucher with the given decayLambda.

    Useful for operators sizing heartbeat intervals: the heartbeat interval
    SHOULD be < half-life so renewal happens before trust degrades below
    the medium-stakes threshold.

    Half-life formula: t_half = ln(2) / decayLambda
    """
    if decay_lambda <= 0:
        raise TrustEntropyError(
            f"decayLambda must be positive to have a finite half-life, got {decay_lambda}"
        )
    return math.log(2) / decay_lambda


def time_until_threshold(
    session_voucher: Dict[str, Any],
    threshold: float,
    from_time: Optional[datetime] = None,
) -> Optional[timedelta]:
    """
    Return the timedelta until the SessionVoucher's trust decays to `threshold`.

    Solves: threshold = initialTrust * exp(-decayLambda * t)
    -> t = ln(initialTrust / threshold) / decayLambda

    Returns None if trust will never decay to the threshold (e.g., threshold
    is above initialTrust, or decayLambda is 0). Returns a zero timedelta
    if the threshold has already been crossed.
    """
    if not isinstance(session_voucher, dict):
        raise TrustEntropyError("session_voucher must be a dict")

    subject = session_voucher.get("credentialSubject") or {}
    try:
        initial_trust = float(subject["initialTrust"])
        decay_lambda = float(subject["decayLambda"])
    except (KeyError, TypeError, ValueError) as exc:
        raise TrustEntropyError(
            f"credentialSubject.initialTrust and .decayLambda required: {exc}"
        ) from exc

    if threshold <= 0:
        return None  # trust never reaches zero
    if threshold > initial_trust:
        return timedelta(0)  # already below threshold from t=0
    if decay_lambda == 0:
        return None  # constant trust

    seconds_to_threshold = math.log(initial_trust / threshold) / decay_lambda

    from_time = timefmt.resolve_now(from_time, "from_time")

    issued_at = _parse_iso_utc(session_voucher["validFrom"])
    elapsed = max(0.0, (from_time - issued_at).total_seconds())
    remaining = seconds_to_threshold - elapsed
    if remaining <= 0:
        return timedelta(0)
    return timedelta(seconds=remaining)


def _micro(moment: datetime) -> str:
    from vouch.verifier import _micro as micro

    return micro(moment)


def _parse_iso_utc(iso_str: str) -> datetime:
    """Parse a protocol time with the one strict grammar (vouch.timefmt)."""
    return timefmt.parse_protocol_time(iso_str)


__all__ = [
    "TRUST_THRESHOLD_HIGH_STAKES",
    "TRUST_THRESHOLD_MEDIUM_STAKES",
    "TRUST_THRESHOLD_LOW_STAKES",
    "SESSION_VOUCHER_TYPE",
    "TrustEntropyError",
    "TrustEvaluation",
    "compute_trust_at",
    "evaluate_trust",
    "check_trust_threshold",
    "half_life_seconds",
    "time_until_threshold",
]
