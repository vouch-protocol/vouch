"""
Graduated Multilateral Pace Control (PAD-129).

Coordination proposals offer a switch: run or halt. A switch nobody dares pull
is not a control. This module supplies the dial. A quorum of holders endorses a
pace epoch: a small state record carrying a monotonically increasing epoch
number, a continuous decay rate, an effective time, and a scope. The quorum
counts distinct holder DIDs named in the verifier's policy. Drawing those holders
from different governance domains is the policy author's job, and nothing here
checks it.

Consumers already evaluate authority as a decaying function of time since a
grant was anchored. The epoch sets the rate in that function, so raising the
rate shortens the half-life of every outstanding grant inside the scope at once.
Autonomy contracts smoothly everywhere without any grant being revoked, without
enumerating the systems affected, and without any message having to reach them.

The quorum endorses a state transition and not an identity credential. The
record carries no subject, so the quorum's authority is confined to modifying
how standing is evaluated.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, List, Optional, Sequence, Tuple

from vouch import _steady_math, timefmt
from vouch.profiles.pacing._common import (
    PacingError,
    Proofs,
    REASON_INVALID_PROOF,
    base_credential,
    content_digest_of,
    finite_non_negative,
    iso,
    parse_iso,
    strict_float,
    strict_int,
    subject_of,
)

ENDORSEMENT_TYPE = "VouchPaceEpochEndorsement"

CLASS_ROUTINE = "routine"
CLASS_ELEVATED = "elevated"
CLASS_CONSEQUENTIAL = "consequential"
CLASS_IRREVERSIBLE = "irreversible"

# Ordered from least to most consequential. Contraction runs in reverse.
CONSEQUENCE_ORDER: Tuple[str, ...] = (
    CLASS_ROUTINE,
    CLASS_ELEVATED,
    CLASS_CONSEQUENTIAL,
    CLASS_IRREVERSIBLE,
)

DEFAULT_THRESHOLDS: Dict[str, float] = {
    CLASS_ROUTINE: 0.20,
    CLASS_ELEVATED: 0.50,
    CLASS_CONSEQUENTIAL: 0.75,
    CLASS_IRREVERSIBLE: 0.90,
}

REASON_INVALID_ENDORSEMENT = "invalid_endorsement"
REASON_QUORUM_NOT_MET = "quorum_not_met"
REASON_DUPLICATE_HOLDER = "duplicate_holder"
REASON_NOT_A_HOLDER = "not_a_holder"
REASON_EPOCH_REGRESSION = "epoch_regression"
REASON_DIGEST_MISMATCH = "epoch_digest_mismatch"


def pace_epoch(
    *,
    epoch: int,
    pace_lambda: float,
    effective_from: Optional[datetime] = None,
    scope: Optional[Sequence[str]] = None,
    class_overrides: Optional[Dict[str, float]] = None,
    statement: str = "",
) -> Dict[str, Any]:
    """
    Build the unsigned pace epoch record.

    Args:
        epoch: A monotonically increasing epoch number.
        pace_lambda: The decay rate applied to authority standing, per second.
            Larger values contract authority faster.
        effective_from: When the epoch takes effect. Defaults to now.
        scope: Activity classes the epoch governs. Empty means all activity.
        class_overrides: Per-class rate overrides.
        statement: A short human-readable note carried with the record.
    """
    if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 0:
        raise PacingError("epoch must be a non-negative int")
    if not isinstance(pace_lambda, (int, float)) or pace_lambda < 0:
        raise PacingError("pace_lambda must be a non-negative number")
    effective = timefmt.resolve_now(effective_from, "effective_from")
    record: Dict[str, Any] = {
        "type": "VouchPaceEpoch",
        "epoch": strict_int(epoch),
        "paceLambda": strict_float(pace_lambda),
        "effectiveFrom": iso(effective),
        "scope": list(scope or []),
    }
    if class_overrides:
        record["classOverrides"] = {str(k): strict_float(v) for k, v in class_overrides.items()}
    if statement:
        record["statement"] = statement
    return record


def epoch_digest(record: Dict[str, Any]) -> str:
    """
    Canonical digest of a pace epoch record, which endorsements bind to.

    It is taken over the record without any ``proof`` member, so a record that
    someone signs later keeps the digest its endorsements name.
    """
    return content_digest_of(record)


def endorse_epoch(
    holder_signer: Any,
    record: Dict[str, Any],
    *,
    post_quantum: bool = False,
) -> Dict[str, Any]:
    """One quorum holder's endorsement of a pace epoch record.

    With ``post_quantum=True`` the record gets two proofs, Ed25519 and ML-DSA,
    and a signer with no ML-DSA key is refused. By default the Ed25519 key
    signs alone.
    """
    return base_credential(
        holder_signer,
        ENDORSEMENT_TYPE,
        {
            "id": epoch_digest(record),
            "holder": holder_signer.get_did(),
            "epoch": strict_int(record.get("epoch", -1)),
        },
        post_quantum=post_quantum,
    )


@dataclass(frozen=True)
class QuorumPolicy:
    """Who holds shares of the pace control, and how many must agree."""

    holders: Tuple[str, ...]
    minimum: int

    def __post_init__(self) -> None:
        if self.minimum < 1:
            raise PacingError("quorum minimum must be at least 1")
        if self.minimum > len(self.holders):
            raise PacingError("quorum minimum exceeds the number of holders")
        if len(set(self.holders)) != len(self.holders):
            raise PacingError("holders must be distinct")


def verify_epoch(
    record: Dict[str, Any],
    endorsements: Sequence[Dict[str, Any]],
    policy: QuorumPolicy,
    holder_public_keys: Dict[str, Any],
    *,
    mldsa_keys: Optional[Dict[str, Any]] = None,
    require_post_quantum: Optional[bool] = None,
) -> List[str]:
    """
    Check that a quorum of distinct holders endorsed this exact record.

    Returns the reasons the epoch is not in force. An empty list means the
    quorum is met by valid endorsements from distinct named holders over this
    record's digest.

    ``mldsa_keys`` maps each signer's DID to its ML-DSA public key, and a record
    from one of those DIDs needs both proofs. With no keys given, a record with
    the Ed25519 proof alone is checked by it, and the log says so.
    ``require_post_quantum=True`` refuses such a record.
    """
    proofs = Proofs(mldsa_keys, require_post_quantum)
    reasons: List[str] = []
    digest = epoch_digest(record)
    seen: set = set()
    for endorsement in endorsements:
        subject = endorsement.get("credentialSubject") or {}
        holder = subject.get("holder")
        if holder not in policy.holders:
            reasons.append(REASON_NOT_A_HOLDER)
            continue
        refusal = proofs.refusal(
            endorsement, holder_public_keys.get(holder), ENDORSEMENT_TYPE, signer=holder
        )
        if refusal is not None:
            reasons.append(
                REASON_INVALID_ENDORSEMENT if refusal == REASON_INVALID_PROOF else refusal
            )
            continue
        if endorsement.get("issuer") != holder:
            reasons.append(REASON_INVALID_ENDORSEMENT)
            continue
        if subject.get("id") != digest:
            reasons.append(REASON_DIGEST_MISMATCH)
            continue
        if holder in seen:
            reasons.append(REASON_DUPLICATE_HOLDER)
            continue
        seen.add(holder)
    if len(seen) < policy.minimum:
        reasons.append(REASON_QUORUM_NOT_MET)
    return reasons


def select_epoch(
    records: Sequence[Dict[str, Any]],
    *,
    at_time: Optional[datetime] = None,
    floor_epoch: int = -1,
    last_accepted: Optional[Dict[str, Any]] = None,
) -> Optional[Dict[str, Any]]:
    """
    Choose the epoch in force: the highest effective one, never regressing.

    A verifier that has already observed epoch N will not accept an older,
    slower epoch, so a prior rate cannot be replayed to restore authority. Epoch
    N itself stays acceptable. A verifier should keep the last record this
    function gave it and pass it as ``last_accepted``: it stays in force until a
    higher epoch replaces it, so withholding records, or moving the verifier's
    clock back before the record's start, cannot drop the rate back to none.

    When several records carry one number, the faster rate applies, for each
    consequence class on its own, over the wider scope. If one of them is the
    strictest in everything, it is the answer. If not, the answer is a new
    record that takes the strictest part of each: its other members come from
    the same one of them whatever the order, its scope is sorted, and its
    ``classOverrides`` name only the classes whose rate differs from the base
    rate. So the same set of records gives the same record in any order.

    A rate that cannot be read stays on the refusing side. When one of the
    records with that number has a base rate or a class rate that is not a
    finite number, zero or more, the answer carries no rate there, and
    :func:`effective_lambda` raises for that class as it does for that record
    alone.

    Check every record with :func:`verify_epoch` before you pass it here. A
    joined record is not one that the holders endorsed, so ``verify_epoch``
    cannot check it again. Keep the originals and their endorsements if you
    want to check again later, for example after a restart, and pass the
    joined record back as ``last_accepted``: it stays the answer.

    Raises:
        PacingError: ``last_accepted`` is not a pace epoch record.
    """
    moment = timefmt.resolve_now(at_time, "at_time")
    floor = floor_epoch
    top: Optional[int] = None
    in_force: List[Dict[str, Any]] = []  # every record that carries the top number
    if last_accepted is not None:
        accepted_number = last_accepted.get("epoch") if isinstance(last_accepted, dict) else None
        if not isinstance(accepted_number, int) or isinstance(accepted_number, bool):
            raise PacingError("last_accepted is not a pace epoch record")
        if accepted_number >= floor:
            in_force = [last_accepted]
            top = floor = accepted_number
    for record in records:
        if not isinstance(record, dict):
            continue
        try:
            effective = parse_iso(str(record.get("effectiveFrom")))
        except PacingError:
            continue
        number = record.get("epoch")
        if not isinstance(number, int) or isinstance(number, bool) or number < floor:
            continue
        if effective > moment:
            continue
        if top is None or number > top:
            in_force, top = [record], number
        elif number == top:
            in_force.append(record)
    return _joined(in_force) if in_force else None


def _overrides(record: Dict[str, Any]) -> Dict[Any, Any]:
    """A record's rates by class, as :func:`effective_lambda` reads them."""
    overrides = record.get("classOverrides")
    return overrides if isinstance(overrides, dict) else {}


def _rate_for(record: Dict[str, Any], name: Any) -> Any:
    """The rate a record gives one class, as it is written: its own, or the base rate."""
    overrides = _overrides(record)
    return overrides[name] if name in overrides else record.get("paceLambda")


def _strictest(values: Sequence[Any]) -> Optional[float]:
    """
    The fastest of some rates, or None when one of them cannot be read: then
    nobody knows how fast the strictest one is, and the answer must not be a
    rate.
    """
    rates = [finite_non_negative(value) for value in values]
    return None if None in rates else max(rate for rate in rates if rate is not None)


def _joined(records: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """
    The one record that stands for all the records that carry one epoch number.

    It is one of them when that one is the strictest in everything, and a new
    record with the strictest part of each when none is. The answer is the
    same for every order of ``records``.
    """
    ordered = sorted(records, key=_sort_text)
    if len({_sort_text(record) for record in ordered}) == 1:
        return ordered[0]  # one record, however often it was given
    names = sorted({name for record in ordered for name in _overrides(record)}, key=repr)
    base = _strictest([record.get("paceLambda") for record in ordered])
    by_class = {name: _strictest([_rate_for(record, name) for record in ordered]) for name in names}
    scopes = [_scope(record) for record in ordered]
    scope = set().union(*scopes) if all(scopes) else set()
    for record in ordered:
        # A record with no base rate at all would be read with the caller's
        # default rate, which may be slower than another record's.
        if (
            "paceLambda" in record
            and finite_non_negative(record["paceLambda"]) == base
            and all(
                finite_non_negative(_rate_for(record, name)) == by_class[name] for name in names
            )
            and _scope(record) == scope
        ):
            return record
    # The other members come from the first of them, the same one in any order.
    merged = dict(ordered[0], paceLambda=base, scope=sorted(scope))
    merged["classOverrides"] = {name: rate for name, rate in by_class.items() if rate != base}
    if not merged["classOverrides"]:
        del merged["classOverrides"]
    return merged


def _sort_text(record: Dict[str, Any]) -> str:
    """A record as text that is the same for the same content, to put records in order."""
    try:
        return json.dumps(record, sort_keys=True, default=repr)
    except (TypeError, ValueError, RecursionError):
        return repr(record)


def _scope(record: Dict[str, Any]) -> set:
    """The activity classes a record governs. An empty set means all activity."""
    scope = record.get("scope")
    return {str(item) for item in scope} if isinstance(scope, list) else set()


def effective_lambda(
    record: Optional[Dict[str, Any]],
    *,
    consequence_class: str = CLASS_ROUTINE,
    default_lambda: Optional[float] = None,
    last_observed: Optional[datetime] = None,
    max_age_seconds: Optional[int] = None,
    stale_lambda: Optional[float] = None,
    at_time: Optional[datetime] = None,
) -> float:
    """
    The decay rate a verifier should apply right now.

    Silence contracts authority. A verifier that has not observed a current
    epoch within ``max_age_seconds`` applies the more conservative of the last
    known rate and the declared stale rate, so a failure of the coordination
    channel is not the same as permission to continue at full authority. An
    observation more than ``max_age_seconds`` later than ``at_time`` counts as
    stale too, because its real age is not known.

    With no record, the rate is ``default_lambda`` or the stale rate, whichever
    is higher. With neither, this raises instead of returning zero, because no
    epoch in force must never read as "no decay".
    """
    if record is None:
        if default_lambda is None and stale_lambda is None:
            raise PacingError("no pace epoch in force and no default or stale rate given")
        base = strict_float(default_lambda) if default_lambda is not None else 0.0
        if stale_lambda is not None:
            base = max(base, strict_float(stale_lambda))
    else:
        value = record.get("paceLambda", default_lambda)
        overrides = record.get("classOverrides") or {}
        if isinstance(overrides, dict) and consequence_class in overrides:
            value = overrides[consequence_class]
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            raise PacingError("pace epoch record carries no numeric rate")
        if finite_non_negative(value) is None:
            raise PacingError("pace epoch rate must be finite and non-negative")
        base = float(value)
    if max_age_seconds is not None and stale_lambda is not None:
        moment = timefmt.resolve_now(at_time, "at_time")
        if last_observed is None:
            return max(base, float(stale_lambda))
        age = (moment - timefmt.require_aware(last_observed, "last_observed")).total_seconds()
        if abs(age) > max_age_seconds:
            return max(base, float(stale_lambda))
    return base


def effective_standing(
    *,
    anchored_at: datetime,
    initial_standing: float,
    pace_lambda: float,
    at_time: Optional[datetime] = None,
) -> float:
    """
    Standing of a grant under the prevailing rate.

    ``standing(t) = initial * exp(-lambda * elapsed_seconds)``, the same decay
    model the protocol already uses for session trust, with the rate supplied by
    the pace epoch rather than by the grant. Before ``anchored_at`` the standing
    is 0.0, because the grant has not started yet. To decide whether a load
    may run, use ``check_load``: it refuses a load before the start, whatever
    the threshold table says.
    """
    if initial_standing < 0:
        raise PacingError("initial_standing must be non-negative")
    if pace_lambda < 0:
        raise PacingError("pace_lambda must be non-negative")
    moment = timefmt.resolve_now(at_time, "at_time")
    elapsed = (moment - timefmt.require_aware(anchored_at, "anchored_at")).total_seconds()
    if elapsed < 0:
        return 0.0
    if elapsed == 0:
        return strict_float(initial_standing)
    rate = strict_float(pace_lambda)
    return strict_float(initial_standing) * _steady_math.exp(-rate * elapsed)


def permitted_classes(standing: float, thresholds: Optional[Dict[str, float]] = None) -> List[str]:
    """
    Which consequence classes remain available at this standing.

    Contraction is ordered by consequence as a consequence of the thresholds:
    raising the rate removes irreversible operations first, then consequential
    ones, and so on down.
    """
    table = thresholds or DEFAULT_THRESHOLDS
    return [name for name in CONSEQUENCE_ORDER if standing >= table.get(name, 1.0)]


def permits(
    consequence_class: str, standing: float, thresholds: Optional[Dict[str, float]] = None
) -> bool:
    """True if an operation of this class may proceed at this standing."""
    table = thresholds or DEFAULT_THRESHOLDS
    if consequence_class not in table:
        raise PacingError(f"unknown consequence class: {consequence_class!r}")
    return standing >= table[consequence_class]


def half_life_seconds(pace_lambda: float) -> float:
    """How long a grant takes to lose half its standing at this rate."""
    if pace_lambda <= 0:
        return float("inf")
    return _steady_math.log(2.0) / float(pace_lambda)
