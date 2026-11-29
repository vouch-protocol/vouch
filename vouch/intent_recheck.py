"""
Event-triggered intent recheck: bind seal freshness to the action, not the interval.

The Heartbeat Protocol (:mod:`vouch.heartbeat`) proves an agent is alive across an
interval. It does not prove the agent's *intent* is current at the moment of a
sensitive action. A justification sealed early in an interval still passes for an
action executed much later in the same interval, so a sophisticated actor can time
a sensitive action to land after a pulse boundary while reusing an intent sealed
before it. The heartbeat says "still here"; it does not say "still meaning this".

This module closes that gap. It composes with :mod:`vouch.reasoning` and reuses its
justification and escrow primitives, adding no new cryptography:

1. **Pulse-window awareness** (:func:`pulse_window`): given the last heartbeat
   boundary and an action's execution time, say whether the action falls inside the
   current window or in the gap past it.
2. **Intent-freshness policy** (:func:`default_requirement`, :class:`FreshnessRequirement`):
   a consequence-tier -> requirement map. A sensitive tier requires a seal made
   after the last pulse boundary and within a configurable max age, not merely a
   seal made before execution.
3. **Verify rule** (:func:`verify_intent_freshness`, :func:`check_seal_freshness`):
   reject a stale seal with a stable, structured reason string, following the
   convention in :mod:`vouch.reasoning`.
4. **Execution-time reseal** (:func:`reseal_intent`): a helper an agent calls right
   before a sensitive action to produce a fresh seal at that moment, so correct
   adoption is a one-liner.

The stable reason strings, the tier policy, the seal-timestamp resolution, and the
pulse-window arithmetic match the Rust core (``core/vouch-core/src/reasoning.rs``)
byte for byte, so a seal built in one language verifies in another and a stale-seal
case is rejected identically everywhere. This is the adversarial mirror of the
authority-freshness work, which approached the same interval gap from the
principal's side.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, List, Optional, Union

from . import reasoning, timefmt
from .reasoning import ReasonedActionError

# Intent-recheck reasons (stable prefixes; carry a structured suffix).
_NS = 1_000_000_000

REASON_INTENT_SEAL_STALE = "intent_seal_stale"
REASON_INTENT_SEAL_EXPIRED = "intent_seal_expired"
REASON_INTENT_SEAL_MISSING = "intent_seal_missing"
REASON_INTENT_SEAL_FUTURE = "intent_seal_future"
REASON_INTENT_EXECUTION_NOT_CURRENT = "intent_execution_not_current"

# Consequence tiers, aligned with PAD-017 commitment levels (0..4) and the
# trust-entropy stakes bands. Higher tiers demand a fresher seal.
TIER_ROUTINE = 0
TIER_LOW = 1
TIER_MEDIUM = 2
TIER_HIGH = 3
TIER_CRITICAL = 4


@dataclass(frozen=True)
class PulseWindow:
    """Where an execution time falls relative to ``[last_pulse, last_pulse + interval)``."""

    in_window: bool
    in_gap: bool
    seconds_into_window: int


def _time_ns(value: Union[str, datetime], name: str) -> int:
    if isinstance(value, datetime):
        return timefmt.datetime_to_ns(timefmt.require_aware(value, name))
    return reasoning._ns(value)


def pulse_window(
    last_pulse: Union[str, datetime],
    interval_seconds: float,
    exec_time: Union[str, datetime],
) -> PulseWindow:
    """
    Classify an action's execution time against the pulse schedule.

    The times may be aware datetimes or protocol-time strings, and are compared
    at full (nanosecond) precision.

    Args:
        last_pulse: Issue time of the most recent heartbeat.
        interval_seconds: The heartbeat period.
        exec_time: When the action executes.

    Returns:
        A :class:`PulseWindow`. ``in_window`` is true when execution is inside the
        current window (no pulse is yet due); ``in_gap`` is true when execution is
        past the window's end (the next pulse is overdue). ``seconds_into_window``
        is the whole seconds since the pulse, rounded down (so an execution half a
        second before the pulse is -1, and outside the window).
    """
    delta_ns = _time_ns(exec_time, "exec_time") - _time_ns(last_pulse, "last_pulse")
    interval_ns = int(round(interval_seconds * _NS))
    return PulseWindow(
        in_window=0 <= delta_ns < interval_ns,
        in_gap=delta_ns >= interval_ns,
        seconds_into_window=delta_ns // _NS,
    )


@dataclass(frozen=True)
class FreshnessRequirement:
    """The freshness a consequence tier imposes on an intent seal."""

    require_fresh_seal: bool
    max_age_seconds: Optional[int]  # None means no age bound.


#: The tier that imposes no freshness requirement.
REQUIREMENT_NONE = FreshnessRequirement(require_fresh_seal=False, max_age_seconds=None)


def default_requirement(tier: int) -> FreshnessRequirement:
    """
    Reference intent-freshness policy: routine, low, and medium tiers inherit the
    last pulse's assurance; high and critical tiers require a seal made after the
    last pulse boundary, within a tightening max age. Deployments substitute their
    own thresholds; these are reference values that match the Rust core.
    """
    if tier >= TIER_CRITICAL:
        return FreshnessRequirement(require_fresh_seal=True, max_age_seconds=60)
    if tier == TIER_HIGH:
        return FreshnessRequirement(require_fresh_seal=True, max_age_seconds=300)
    return REQUIREMENT_NONE


def _jblock(credential: Dict[str, Any]) -> Dict[str, Any]:
    subject = credential.get("credentialSubject") if isinstance(credential, dict) else None
    jblock = subject.get("justification") if isinstance(subject, dict) else None
    return jblock if isinstance(jblock, dict) else {}


def seal_timestamp(credential: Dict[str, Any]) -> Optional[str]:
    """
    Read the seal timestamp from a reasoned-action credential: the attached
    escrow receipt's ``depositedAt`` (a time a party other than the agent
    witnessed) when there is a receipt, else the agent's own ``sealedAt``.

    This only reads the field. :func:`verify_intent_freshness` verifies the
    receipt before it relies on ``depositedAt``.
    """
    jblock = _jblock(credential)
    receipt = jblock.get("escrowReceipt")
    if isinstance(receipt, dict):
        rsubject = receipt.get("credentialSubject")
        deposited = rsubject.get("depositedAt") if isinstance(rsubject, dict) else None
        return deposited if isinstance(deposited, str) and deposited else None
    sealed = jblock.get("sealedAt")
    return sealed if isinstance(sealed, str) and sealed else None


def check_seal_freshness(
    sealed_at: str,
    exec_time: str,
    last_pulse: str,
    requirement: FreshnessRequirement,
) -> Optional[str]:
    """
    The core intent-recheck rule. Return ``None`` if the seal is fresh enough for
    the requirement, else a stable reason string:

    - ``intent_seal_stale:sealed_at=<t>,last_pulse=<t>`` when a pulse boundary
      elapsed between sealing and execution (the action inherited a prior pulse's
      assurance). This is the timing-the-gap case.
    - ``intent_seal_expired:sealed_at=<t>,max_age=<n>s`` when the seal is within the
      current window but older than the tier's max age.
    """
    if not requirement.require_fresh_seal:
        return None
    sealed = reasoning._ns(sealed_at)
    executed = reasoning._ns(exec_time)
    pulse = reasoning._ns(last_pulse)
    if sealed < pulse:
        return f"{REASON_INTENT_SEAL_STALE}:sealed_at={sealed_at},last_pulse={last_pulse}"
    if requirement.max_age_seconds is not None:
        if executed - sealed > requirement.max_age_seconds * _NS:
            return f"{REASON_INTENT_SEAL_EXPIRED}:sealed_at={sealed_at},max_age={requirement.max_age_seconds}s"
    return None


def verify_intent_freshness(
    credential: Dict[str, Any],
    tier: int,
    last_pulse: str,
    requirement: Optional[FreshnessRequirement] = None,
    *,
    escrow_public_key: Any = None,
    now: Optional[datetime] = None,
    clock_skew_seconds: Union[int, float] = 30,
) -> Optional[str]:
    """
    Verify intent freshness for a reasoned-action credential at a given tier.

    Returns ``None`` when the tier does not require a fresh seal or the seal is
    fresh; else a stable reason string. ``requirement`` defaults to
    :func:`default_requirement` for the tier.

    A tier that requires a fresh seal (high and critical by default) requires
    an escrow receipt, because the agent's own ``sealedAt`` is only its word.
    The seal time is the receipt's verified ``depositedAt``. The checks run in
    this order, and the first failure is returned:

    1. No escrow receipt -> ``intent_seal_missing:tier=<n>`` (a receipt that
       is present but null is malformed: ``escrow_receipt_invalid``).
    2. The receipt does not verify under ``escrow_public_key`` ->
       ``escrow_receipt_invalid``; it names another agent than the credential's
       issuer -> ``escrow_agent_mismatch``; it commits to another digest ->
       ``escrow_digest_mismatch``.
    3. ``validFrom`` or ``sealedAt`` is malformed -> ``malformed_time``.
    4. ``sealedAt`` is later than ``depositedAt`` -> ``seal_after_deposit``;
       ``depositedAt`` is later than ``validFrom`` -> ``escrow_after_execution``.
    5. ``depositedAt`` is later than ``now`` + skew ->
       ``intent_seal_future:sealed_at=<depositedAt>``.
    6. ``validFrom`` (the execution time) is not within ``now`` +/- skew ->
       ``intent_execution_not_current:valid_from=<validFrom>``.
    7. :func:`check_seal_freshness` with ``depositedAt`` as the seal time
       (``intent_seal_stale`` / ``intent_seal_expired``).

    Times are compared at full (nanosecond) precision. This checks the escrow
    receipt's signature but not the agent's own proof;
    run :func:`vouch.reasoning.check_reasoned_action` for that.

    Raises:
        ReasonedActionError: ``last_pulse`` is malformed.
        vouch.timefmt.ProtocolTimeError: ``now`` is naive or the skew is
            outside 0..120.
    """
    req = requirement if requirement is not None else default_requirement(tier)
    if not req.require_fresh_seal:
        return None
    now_ns = timefmt.datetime_to_ns(timefmt.resolve_now(now))
    skew_ns = timefmt.check_clock_skew(clock_skew_seconds) * _NS
    reasoning._ns(last_pulse)

    jblock = _jblock(credential)
    # A present escrowReceipt that is null is malformed, not "no seal".
    if "escrowReceipt" not in jblock:
        return f"{REASON_INTENT_SEAL_MISSING}:tier={tier}"
    receipt = jblock["escrowReceipt"]

    ok, rsubject = reasoning.verify_escrow_receipt(receipt, escrow_public_key)
    if not ok or rsubject is None:
        return reasoning.REASON_ESCROW_INVALID
    if rsubject.get("agent") != reasoning._issuer_id(credential.get("issuer")):
        return reasoning.REASON_ESCROW_AGENT_MISMATCH
    commitment = jblock.get("commitment")
    digest = commitment.get("digest") if isinstance(commitment, dict) else None
    if not digest or rsubject.get("committedDigest") != digest:
        return reasoning.REASON_ESCROW_DIGEST_MISMATCH

    exec_time = credential.get("validFrom")
    deposited_at = rsubject["depositedAt"]
    try:
        executed = reasoning._ns(exec_time)
        deposited = reasoning._ns(deposited_at)
        sealed = reasoning._ns(jblock["sealedAt"]) if "sealedAt" in jblock else None
    except ReasonedActionError:
        return reasoning.REASON_MALFORMED_TIME
    if sealed is not None and sealed > deposited:
        return reasoning.REASON_SEAL_AFTER_DEPOSIT
    if deposited > executed:
        return reasoning.REASON_ESCROW_AFTER_EXECUTION
    if deposited > now_ns + skew_ns:
        return f"{REASON_INTENT_SEAL_FUTURE}:sealed_at={deposited_at}"
    if abs(executed - now_ns) > skew_ns:
        return f"{REASON_INTENT_EXECUTION_NOT_CURRENT}:valid_from={exec_time}"
    return check_seal_freshness(deposited_at, exec_time, last_pulse, req)


def reseal_intent(
    signer: Any,
    *,
    intent: Dict[str, Any],
    anchors: List[Dict[str, Any]],
    commitment_level: Optional[int] = None,
    now: Optional[datetime] = None,
    credential_id: Optional[str] = None,
    include_reasoning: bool = True,
    escrow: Any = None,
) -> Dict[str, Any]:
    """
    Execution-time reseal helper: seal the intent right now and issue a fresh
    ``ReasonedActionCredential`` whose ``sealedAt`` and ``validFrom`` are both
    ``now``, so a sensitive action carries a seal made in the current pulse window.

    High and critical tiers only accept a seal an escrow witnessed, so pass
    ``escrow`` (a :class:`vouch.reasoning.LocalEscrow`, or anything with the
    same ``deposit`` method): the justification digest is deposited at ``now``
    and the receipt attached.

    Call this immediately before a sensitive action. It reuses
    :func:`vouch.reasoning.build_justification` and
    :func:`vouch.reasoning.sign_reasoned_action`; no new cryptography.
    """
    stamped = timefmt.resolve_now(now)
    justification = reasoning.build_justification(
        intent, anchors, commitment_level=commitment_level
    )
    receipt = None
    if escrow is not None:
        receipt = escrow.deposit(
            agent_did=signer.get_did(),
            committed_digest=reasoning.justification_digest(justification),
            deposited_at=stamped,
        )
    return reasoning.sign_reasoned_action(
        signer,
        intent=intent,
        justification=justification,
        escrow_receipt=receipt,
        include_reasoning=include_reasoning,
        valid_from=stamped,
        sealed_at=stamped,
        credential_id=credential_id,
    )


__all__ = [
    "REASON_INTENT_SEAL_STALE",
    "REASON_INTENT_SEAL_EXPIRED",
    "REASON_INTENT_SEAL_MISSING",
    "REASON_INTENT_SEAL_FUTURE",
    "REASON_INTENT_EXECUTION_NOT_CURRENT",
    "TIER_ROUTINE",
    "TIER_LOW",
    "TIER_MEDIUM",
    "TIER_HIGH",
    "TIER_CRITICAL",
    "PulseWindow",
    "pulse_window",
    "FreshnessRequirement",
    "REQUIREMENT_NONE",
    "default_requirement",
    "seal_timestamp",
    "check_seal_freshness",
    "verify_intent_freshness",
    "reseal_intent",
]
