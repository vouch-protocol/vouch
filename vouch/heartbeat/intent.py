"""
Event-triggered intent recheck: bind seal freshness to the action, not the interval.

The Heartbeat Protocol (:mod:`vouch.heartbeat`) proves an agent is alive across an
interval. It does not prove the agent's *intent* is current at the moment of a
sensitive action. A justification sealed early in an interval still passes for an
action executed much later in the same interval, so a sophisticated actor can time
a sensitive action to land after a pulse boundary while reusing an intent sealed
before it. The heartbeat says "still here"; it does not say "still meaning this".

This module closes that gap. It composes with :mod:`vouch.profiles.reasoning` and reuses its
justification and escrow primitives, adding no new cryptography:

1. **Pulse-window awareness** (:func:`pulse_window`): given the last heartbeat
   boundary and an action's execution time, say whether the action falls inside the
   current window or in the gap past it.
2. **Intent-freshness policy** (:func:`default_requirement`, :class:`FreshnessRequirement`):
   a consequence-tier -> requirement map. A sensitive tier requires a seal made
   after the last pulse boundary, not merely a seal made before execution, and,
   when the deployment sets one, within a max age (:func:`reference_requirement`
   gives the reference values).
3. **Verify rule** (:func:`verify_intent_freshness`, :func:`check_seal_freshness`):
   reject a stale seal with a stable, structured reason string, following the
   convention in :mod:`vouch.profiles.reasoning`.
4. **Execution-time reseal** (:func:`vouch.profiles.reasoning.reseal_intent`): a helper an agent calls right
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
from typing import Any, Dict, Optional, Tuple, Union

from vouch.crypto import data_integrity
from vouch import timefmt

ESCROW_RECEIPT_TYPE = "JustificationEscrowReceipt"
REASON_ESCROW_INVALID = "escrow_receipt_invalid"
REASON_ESCROW_DIGEST_MISMATCH = "escrow_digest_mismatch"
REASON_ESCROW_AFTER_EXECUTION = "escrow_after_execution"
REASON_ESCROW_AGENT_MISMATCH = "escrow_agent_mismatch"
REASON_SEAL_AFTER_DEPOSIT = "seal_after_deposit"
REASON_MALFORMED_TIME = "malformed_time"


class ReasonedActionError(Exception):
    """Raised on malformed reasoned-action input (also raised by
    :mod:`vouch.profiles.reasoning`, which uses this class)."""


def _ns(value: Any) -> int:
    """A protocol time in exact nanoseconds (comparisons use every digit)."""
    try:
        return timefmt.parse_protocol_time_ns(value)
    except timefmt.ProtocolTimeError as exc:
        raise ReasonedActionError(f"malformed timestamp: {str(value)[:64]!r}") from exc


# Intent-recheck reasons (stable prefixes; carry a structured suffix).
_NS = 1_000_000_000

REASON_INTENT_SEAL_STALE = "intent_seal_stale"
REASON_INTENT_SEAL_EXPIRED = "intent_seal_expired"
REASON_INTENT_SEAL_MISSING = "intent_seal_missing"
REASON_INTENT_SEAL_FUTURE = "intent_seal_future"
REASON_INTENT_EXECUTION_NOT_CURRENT = "intent_execution_not_current"
# Python-only, opt-in (see ``consumed_receipts``): not part of the cross-language set.
REASON_INTENT_SEAL_REUSED = "intent_seal_reused"
REASON_INTENT_TIER_INVALID = "intent_tier_invalid"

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
    return _ns(value)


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


def _check_tier(tier: Any) -> None:
    if isinstance(tier, bool) or not isinstance(tier, int):
        raise ReasonedActionError(f"{REASON_INTENT_TIER_INVALID}:tier={str(tier)[:32]!r}")


def default_requirement(tier: int) -> FreshnessRequirement:
    """
    The intent-freshness policy a verifier applies when its deployment sets
    none, matching the Rust core: routine, low, and medium tiers inherit the
    last pulse's assurance; high and critical tiers require a seal made after
    the last pulse boundary. A max age is opt-in: none applies unless the
    deployment sets one (for example :func:`reference_requirement`).

    Raises:
        ReasonedActionError: ``tier`` is not an integer (a bool or a string is
            refused rather than compared).
    """
    _check_tier(tier)
    if tier >= TIER_HIGH:
        return FreshnessRequirement(require_fresh_seal=True, max_age_seconds=None)
    return REQUIREMENT_NONE


def reference_requirement(tier: int) -> FreshnessRequirement:
    """
    Reference max ages a deployment may choose explicitly, matching the Rust
    core; never applied unless asked for. The high tier allows a seal up to
    300 seconds old and the critical tier up to 60 seconds, each made after
    the last pulse boundary; lower tiers have no requirement.

    Raises:
        ReasonedActionError: ``tier`` is not an integer.
    """
    _check_tier(tier)
    if tier >= TIER_CRITICAL:
        return FreshnessRequirement(require_fresh_seal=True, max_age_seconds=60)
    if tier == TIER_HIGH:
        return FreshnessRequirement(require_fresh_seal=True, max_age_seconds=300)
    return REQUIREMENT_NONE


def _issuer_id(value: Any) -> Optional[str]:
    if isinstance(value, str) and value:
        return value
    if isinstance(value, dict) and isinstance(value.get("id"), str) and value["id"]:
        return value["id"]
    return None


def _type_list(credential: Dict[str, Any]) -> list:
    t = credential.get("type") or []
    if isinstance(t, str):
        return [t]
    return list(t) if isinstance(t, list) else []


def verify_escrow_receipt(
    receipt: Dict[str, Any],
    escrow_public_key: Any,
    *,
    escrow_mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
) -> Tuple[bool, Optional[Dict[str, Any]]]:
    """Verify an escrow receipt's proof and structure. Returns (ok, subject).

    A receipt carries two proofs: Ed25519 (eddsa-jcs-2022) under
    ``escrow_public_key`` and ML-DSA under ``escrow_mldsa_public_key`` (raw
    bytes or a "u" Multikey). A receipt with the Ed25519 proof alone is
    refused, unless ``require_post_quantum=False`` and no ML-DSA key is given:
    a known ML-DSA key always needs its proof.

    The proof must use ``proofPurpose: assertionMethod`` with a key of the
    receipt issuer's DID and verify under ``escrow_public_key``. The subject
    must name the ``agent`` and carry the ``committedDigest`` and a
    ``depositedAt`` in the strict protocol time grammar. A proof ``@context``
    must be an exact copy of the receipt's own (the form an escrow writes);
    any other proof ``@context`` is refused. A receipt signed before proofs
    carried it has none and is checked as before.
    """
    from vouch._limits import too_deep

    if not isinstance(receipt, dict) or too_deep(receipt):
        return False, None
    request: Dict[str, Any] = {
        "fn": "verifyEscrowReceipt",
        "receipt": receipt,
        "escrowPublicKey": _raw_key_b64(escrow_public_key),
    }
    request.update(
        post_quantum_rule(
            require_post_quantum, escrowMldsaPublicKey=escrow_mldsa_public_key
        )
    )
    answer = reasoning_rules(request)
    if answer is None or not answer["valid"]:
        return False, None
    return True, receipt.get("credentialSubject")


def post_quantum_rule(require_post_quantum: bool, **keys: Any) -> Dict[str, Any]:
    """The post-quantum members of a reasoning rule request:
    ``requirePostQuantum`` and each ML-DSA key given (raw bytes or a "u"
    Multikey), as a "u" Multikey under its request name.

    Raises:
      ValueError: ``require_post_quantum`` is not True or False, or a key is
        not an ML-DSA public key.
    """
    from vouch.crypto import multikey
    from vouch.verifier import _coerce_mldsa_public_key

    if require_post_quantum is not True and require_post_quantum is not False:
        raise ValueError("require_post_quantum is True or False")
    members: Dict[str, Any] = {"requirePostQuantum": require_post_quantum}
    for name, key in keys.items():
        if key is None:
            continue
        raw = _coerce_mldsa_public_key(key)
        if raw is None:
            raise ValueError(f"{name} is not an ML-DSA public key (raw bytes or a 'u' Multikey)")
        members[name] = multikey.encode_mldsa_public(raw)
    return members


def _raw_key_b64(public_key: Any) -> str:
    """An Ed25519 public key in any form the SDK reads, as base64 raw bytes for
    the core; a key that is not usable is sent as no bytes (it verifies
    nothing)."""
    import base64

    from vouch.crypto.ed25519_check import raw_public_key
    from vouch.verifier import _coerce_ed25519_public_key

    resolved = _coerce_ed25519_public_key(public_key) if public_key is not None else None
    raw = b"" if resolved is None else raw_public_key(resolved)
    return base64.b64encode(raw).decode("ascii")


def strict_rules(request: Dict[str, Any]) -> Dict[str, Any]:
    """Run one reasoned-action rule in the Rust core; a refusal is a
    :class:`ReasonedActionError` with the core's text."""
    from vouch import _corecall

    try:
        return _corecall.call_secret("reasoning_rules", _readable_request(request))
    except _corecall.CoreError as exc:
        text = _corecall.message(exc)
        raise ReasonedActionError(_corecall.message(ValueError(text))) from None


def _requirement_json(requirement: "FreshnessRequirement") -> Dict[str, Any]:
    max_age = requirement.max_age_seconds
    if isinstance(max_age, int) and not isinstance(max_age, bool):
        # The core reads whole numbers of 64 bits. A longer age limit is a
        # local setting, so it goes over as the nearest such number: no seal
        # is older than 2^63 - 1 seconds, so the answer is the same.
        max_age = max(-(2**63), min(max_age, 2**63 - 1))
    return {
        "requireFreshSeal": bool(requirement.require_fresh_seal),
        "maxAgeSeconds": max_age,
    }


def _micro_text(moment: datetime) -> str:
    """An aware datetime as a protocol time, to the microsecond."""
    return (
        f"{moment.year:04d}-{moment.month:02d}-{moment.day:02d}T{moment.hour:02d}:"
        f"{moment.minute:02d}:{moment.second:02d}.{moment.microsecond:06d}Z"
    )


def reasoning_rules(request: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Run one reasoned-action rule in the Rust core (``reasoning_rules``).
    None when the core cannot read the request (a value with no JSON form)."""
    from vouch import _corecall

    try:
        return _corecall.call_secret("reasoning_rules", _readable_request(request))
    except (TypeError, ValueError, RecursionError):
        return None


def _readable_request(request: Dict[str, Any]) -> Dict[str, Any]:
    """The request as the core can read it, without ever handing a changed
    copy of signed data to a rule that checks a signature:

    - ``sealTimestamp`` only reads fields: it gets a readable view;
    - ``checkReasonedAction`` checks the credential's proof: an unreadable
      credential goes as a view with ``credentialUnreadable`` (the core
      answers without a signature check, as the reference finds it cannot
      compute the signing input);
    - ``recheckIntentFreshness`` checks the escrow receipt's proof: the
      receipt goes exactly as given, or, when it is unreadable, the core is
      told so (``receiptUnreadable``) and never verifies it; the rest of the
      credential is only read.
    """
    from vouch import _corecall

    if "credential" not in request:
        return request
    credential = request["credential"]
    fn = request.get("fn")
    if fn == "sealTimestamp":
        return dict(request, credential=_corecall.json_view(credential))
    if _corecall.readable(credential):
        return request
    view = _corecall.json_view(credential)
    if fn == "checkReasonedAction":
        return dict(request, credential=view, credentialUnreadable=True)
    if fn == "recheckIntentFreshness":
        out = dict(request, credential=view)
        jblock = _jblock(credential)
        view_block = _jblock(view)
        if (
            "escrowReceipt" in jblock
            and _corecall.readable(jblock["escrowReceipt"])
            and "escrowReceipt" in view_block
        ):
            # The receipt itself is verified: it goes as given.
            view_block["escrowReceipt"] = jblock["escrowReceipt"]
        else:
            # A receipt that cannot be read, or cannot be found in the
            # credential as given, is never verified from the view.
            out["receiptUnreadable"] = True
        return out
    return request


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
    answer = reasoning_rules({"fn": "sealTimestamp", "credential": credential})
    return None if answer is None else answer["sealedAt"]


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
    for value in (sealed_at, exec_time, last_pulse):
        _ns(value)  # a malformed time is a ReasonedActionError
    answer = strict_rules(
        {
            "fn": "checkSealFreshness",
            "sealedAt": sealed_at,
            "execTime": exec_time,
            "lastPulse": last_pulse,
            "requirement": _requirement_json(requirement),
        }
    )
    return answer["reason"]


def verify_intent_freshness(
    credential: Dict[str, Any],
    tier: int,
    last_pulse: str,
    requirement: Optional[FreshnessRequirement] = None,
    *,
    escrow_public_key: Any = None,
    escrow_mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
    now: Optional[datetime] = None,
    clock_skew_seconds: Union[int, float] = 30,
    consumed_receipts: Optional[set] = None,
) -> Optional[str]:
    """
    Verify intent freshness for a reasoned-action credential at a given tier.

    An escrow receipt witnesses a justification digest, not one credential, so
    one receipt can back several credentials (executions) carrying the same
    justification while it stays within max age. To make a receipt single-use,
    pass a caller-owned ``consumed_receipts`` set: a receipt already in it is
    refused with ``intent_seal_reused``, and an accepted receipt is added. A
    receipt is known by its content digest (the hex SHA-256 of its canonical
    JSON without its proof), so the same signed receipt cannot be used again
    in another form. (Without the set, reuse within max age is allowed. The set
    lives in the caller's process; persist it yourself for a multi-process
    verifier.) A
    non-integer ``tier`` returns ``intent_tier_invalid:tier=<value>``.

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

    The receipt needs both of its proofs, Ed25519 under ``escrow_public_key``
    and ML-DSA under ``escrow_mldsa_public_key``, as
    :func:`verify_escrow_receipt` says; ``require_post_quantum=False`` takes
    a receipt with the Ed25519 proof alone while no ML-DSA key is given.

    Times are compared at full (nanosecond) precision. This checks the escrow
    receipt's signature but not the agent's own proof;
    run :func:`vouch.profiles.reasoning.check_reasoned_action` for that.

    Raises:
        ReasonedActionError: ``last_pulse`` is malformed.
        vouch.timefmt.ProtocolTimeError: ``now`` is naive or the skew is
            outside 0..120.
    """
    try:
        _check_tier(tier)
    except ReasonedActionError as exc:
        return str(exc)
    req = requirement if requirement is not None else default_requirement(tier)
    if not req.require_fresh_seal:
        return None
    moment = timefmt.resolve_now(now)
    skew = timefmt.check_clock_skew(clock_skew_seconds)
    _ns(last_pulse)
    # The receipt is found as the reference finds it: in a credential, a
    # subject and a justification that are dicts. Anything else carries no
    # seal (and a receipt in some other mapping is never read).
    if "escrowReceipt" not in _jblock(credential):
        return f"{REASON_INTENT_SEAL_MISSING}:tier={tier}"
    request: Dict[str, Any] = {
        "fn": "recheckIntentFreshness",
        "credential": credential,
        "tier": tier,
        "lastPulse": last_pulse,
        "requirement": _requirement_json(req),
        "now": _micro_text(moment),
        "clockSkewSeconds": skew,
    }
    if escrow_public_key is not None:
        request["escrowPublicKey"] = _raw_key_b64(escrow_public_key)
    request.update(
        post_quantum_rule(require_post_quantum, escrowMldsaPublicKey=escrow_mldsa_public_key)
    )
    answer = reasoning_rules(request)
    if answer is None:
        return REASON_ESCROW_INVALID
    reason = answer["reason"]
    if reason is not None:
        return reason
    if consumed_receipts is not None:
        receipt = _jblock(credential)["escrowReceipt"]
        receipt_id = data_integrity.content_digest(receipt).hex()
        if receipt_id in consumed_receipts:
            return f"{REASON_INTENT_SEAL_REUSED}:receipt={receipt_id[:16]}"
        consumed_receipts.add(receipt_id)
    return None


__all__ = [
    "ESCROW_RECEIPT_TYPE",
    "verify_escrow_receipt",
    "REASON_INTENT_SEAL_STALE",
    "REASON_INTENT_SEAL_EXPIRED",
    "REASON_INTENT_SEAL_MISSING",
    "REASON_INTENT_SEAL_FUTURE",
    "REASON_INTENT_EXECUTION_NOT_CURRENT",
    "REASON_INTENT_SEAL_REUSED",
    "REASON_INTENT_TIER_INVALID",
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
    "reference_requirement",
    "seal_timestamp",
    "check_seal_freshness",
    "verify_intent_freshness",
]
