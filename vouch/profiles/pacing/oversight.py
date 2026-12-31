"""
Oversight Ratio Bound (PAD-132).

The worry most often stated about the pace of autonomous system development is
that oversight does not grow with capability. This module gives that worry an
enforceable form: a step is authorized only when the accumulated oversight
measure bound to that step's own artifacts stands in at least a committed ratio
to the step's compute measure.

Two rules give the predicate force. A receipt names the digests of the artifacts
the work examined and is consumed by its performer and nonce, so oversight
applied to one artifact set cannot be re-spent against another, and a receipt
presented twice counts once. And the ratio is committed in advance in a
tamper-evident record, so it cannot be lowered once a step fails the check.

The work class and the independence label are written by the performer, and
nothing here checks them. An "external" receipt weighs more, so a verifier
should accept that label only from performers it knows to be independent, for
example by passing its own ``independence_weights``. A label the weight table
does not know weighs nothing.

Which receipts are spent is kept in a :class:`NonceLedger`, in the memory of one
process. Save its ``remaining`` and ``consumed``, and pass them to the new
ledger before it accepts receipts. Then a receipt spent before a restart stays
spent, because a new ledger starts empty.

The rule states in one line and verifies mechanically: capability may not scale
faster than the verified oversight bound to it.
"""

from __future__ import annotations

import contextlib
import math
from dataclasses import dataclass, field, replace
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from vouch.profiles.pacing._common import (
    LockedState,
    PacingError,
    Proofs,
    base_credential,
    finite_non_negative,
    strict_float,
    subject_of,
)

RECEIPT_TYPE = "VouchOversightReceipt"
AUTHORIZATION_TYPE = "VouchOversightAuthorization"

WORK_INTERPRETABILITY = "interpretability"
WORK_ADVERSARIAL = "adversarial-evaluation"
WORK_COVERAGE = "coverage-evaluation"
WORK_HUMAN_REVIEW = "human-review"

INDEPENDENCE_INTERNAL = "internal"
INDEPENDENCE_EXTERNAL = "external"

DEFAULT_CLASS_WEIGHTS: Dict[str, float] = {
    WORK_INTERPRETABILITY: 1.0,
    WORK_ADVERSARIAL: 1.0,
    WORK_COVERAGE: 0.75,
    WORK_HUMAN_REVIEW: 1.0,
}

DEFAULT_INDEPENDENCE_WEIGHTS: Dict[str, float] = {
    INDEPENDENCE_INTERNAL: 1.0,
    INDEPENDENCE_EXTERNAL: 1.5,
}

REASON_INVALID_PROOF = "invalid_proof"
REASON_NO_ARTIFACT_OVERLAP = "no_artifact_overlap"
REASON_RECEIPT_CONSUMED = "receipt_already_consumed"
REASON_RATIO_NOT_MET = "oversight_ratio_not_met"
REASON_FLOOR_NOT_MET = "class_floor_not_met"
REASON_WRONG_PERIOD = "wrong_period"
REASON_UNKNOWN_CLASS = "unknown_work_class"
REASON_UNKNOWN_INDEPENDENCE = "unknown_independence_label"
REASON_DUPLICATE_RECEIPT = "duplicate_receipt"
REASON_MALFORMED_RECEIPT = "malformed_receipt"
REASON_WRONG_STEP = "wrong_step"


def receipt_key(performer: str, nonce: str) -> str:
    """
    The ledger key for one receipt: its performer and its nonce together.

    Two performers may pick the same nonce, so the nonce alone does not name a
    receipt.
    """
    return f"{performer}\x00{nonce}"


def oversight_receipt(
    signer: Any,
    *,
    work_class: str,
    measure: float,
    period: str,
    artifact_digests: Sequence[str],
    nonce: str,
    independence: str = INDEPENDENCE_INTERNAL,
    unit: str = "reviewer-hours",
    post_quantum: bool = False,
) -> Dict[str, Any]:
    """
    Record oversight work as a signed, artifact-bound, non-reusable receipt.

    Args:
        signer: The party that performed the work.
        work_class: One of the module's work classes.
        measure: The measure in the unit declared for the class.
        period: The period the work belongs to.
        artifact_digests: The exact artifacts this work examined.
        nonce: A unique receipt identifier, consumed when relied upon.
        independence: The performing party's independence relative to the operator.
        unit: The unit the measure is expressed in.

    With ``post_quantum=True`` the record gets two proofs, Ed25519 and ML-DSA,
    and a signer with no ML-DSA key is refused. By default the Ed25519 key
    signs alone.
    """
    if measure < 0:
        raise PacingError("measure must be non-negative")
    if not artifact_digests:
        raise PacingError("a receipt must name the artifacts it examined")
    if not nonce or not isinstance(nonce, str):
        raise PacingError("nonce is required")
    return base_credential(
        signer,
        RECEIPT_TYPE,
        {
            "id": nonce,
            "performedBy": signer.get_did(),
            "workClass": work_class,
            "independence": independence,
            "measure": strict_float(measure),
            "unit": unit,
            "period": period,
            "artifacts": sorted(str(digest) for digest in artifact_digests),
        },
        post_quantum=post_quantum,
    )


@dataclass
class NonceLedger(LockedState):
    """
    Which receipts have been spent, and how much of each remains.

    Partial consumption lets a receipt whose measure exceeds one step's
    requirement carry its remainder to a later step, while preventing the same
    measure from being counted twice. Entries are keyed by :func:`receipt_key`.

    Threads may share one ledger: each change takes its turn, and
    :func:`authorize_step` checks and spends the receipts of a step in one turn.

    The ledger lives in this object only. After a restart a new ledger knows
    nothing: every receipt that was spent, in part or in full, counts at its
    full measure again. To keep what was spent, save ``remaining`` and
    ``consumed`` after each step and pass them back:
    ``NonceLedger(remaining=saved_remaining, consumed=saved_consumed)``. Two
    processes with a ledger each do not see each other's spending.

    A saved amount never counts for more than the receipt's own measure.

    Raises:
        PacingError: Saved state passed in is of the wrong kind: an amount
            that is not a finite number, zero or more, or spent receipts that
            are not a list or a set of keys.
    """

    remaining: Dict[str, float] = field(default_factory=dict)
    consumed: Set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        # Saved state may come back from JSON, where a set is a list. One
        # string is not a list of keys: it would be read letter by letter.
        if not isinstance(self.consumed, (set, frozenset, list, tuple)) or not all(
            isinstance(key, str) for key in self.consumed
        ):
            raise PacingError("the spent receipts must be a list or a set of keys")
        self.consumed = set(self.consumed)
        if not isinstance(self.remaining, dict):
            raise PacingError("the saved amounts must be a mapping from key to amount")
        for key, left in self.remaining.items():
            if not isinstance(key, str):
                raise PacingError("a saved amount must be filed under a receipt key")
            if finite_non_negative(left) is None:
                raise PacingError("a saved amount must be a finite number, zero or more")

    def register(self, nonce: str, measure: float) -> None:
        """
        Record a receipt's full measure as available.

        An amount the ledger holds already stays, cut down to the measure when
        it is larger: a receipt never backs more than it states.
        """
        full = strict_float(measure)
        with self._lock:
            self.remaining[nonce] = min(float(self.remaining.get(nonce, full)), full)

    def available(self, nonce: str, measure: float) -> float:
        """How much of this receipt's measure is still unspent."""
        with self._lock:
            if nonce in self.consumed:
                return 0.0
            return min(float(self.remaining.get(nonce, measure)), float(measure))

    def spend(self, nonce: str, amount: float) -> None:
        """
        Spend part or all of a receipt's measure.

        Raises:
            PacingError: ``amount`` is negative or not a finite number.
        """
        spent = finite_non_negative(amount)
        if spent is None:
            raise PacingError("a spent amount must be a finite number, zero or more")
        with self._lock:
            left = self.remaining.get(nonce, 0.0) - spent
            if left <= 1e-9:
                self.remaining[nonce] = 0.0
                self.consumed.add(nonce)
            else:
                self.remaining[nonce] = left


@dataclass(frozen=True)
class Accumulation:
    """
    The weighted oversight measure available to one step.

    ``reasons`` holds blocking findings, which today means a receipt whose proof
    does not verify, because presenting a forged receipt in support of a step is
    a finding in its own right. ``skipped`` holds receipts that simply do not
    apply to this step: a different period, no artifact overlap, an unknown work
    class or independence label, a duplicate, or a measure already spent
    elsewhere.

    ``receipts_used`` lists the nonces relied on. ``receipt_keys`` lists the
    matching ledger keys, and ``weights`` maps each key to the weight applied to
    it, so :func:`authorize_step` debits each receipt by what it contributed.
    ``classes`` maps each key to its work class, so :func:`authorize_step` can
    add the classes up again from what the ledger holds at that moment. A key
    with no class there counts toward the total and toward no class floor.
    """

    total: float
    by_class: Dict[str, float]
    receipts_used: List[str]
    reasons: List[str]
    skipped: List[str] = field(default_factory=list)
    receipt_keys: List[str] = field(default_factory=list)
    weights: Dict[str, float] = field(default_factory=dict)
    classes: Dict[str, str] = field(default_factory=dict)


def accumulate(
    receipts: Sequence[Dict[str, Any]],
    *,
    step_artifacts: Sequence[str],
    period: str,
    public_keys: Dict[str, Any],
    ledger: Optional[NonceLedger] = None,
    class_weights: Optional[Dict[str, float]] = None,
    independence_weights: Optional[Dict[str, float]] = None,
    mldsa_keys: Optional[Dict[str, Any]] = None,
    require_post_quantum: Optional[bool] = None,
) -> Accumulation:
    """
    Sum the weighted oversight measure bound to a step's own artifacts.

    A receipt counts only where its artifact set intersects the step's, so work
    performed on a different version of an artifact does not carry over. Each
    receipt counts once: a second copy with the same performer and nonce is
    skipped as a duplicate. An independence label missing from the weight table
    weighs nothing, so the receipt is skipped.

    ``mldsa_keys`` maps each signer's DID to its ML-DSA public key, and a record
    from one of those DIDs needs both proofs. With no keys given, a record with
    the Ed25519 proof alone is checked by it, and the log says so.
    ``require_post_quantum=True`` refuses such a record.
    """
    proofs = Proofs(mldsa_keys, require_post_quantum)
    class_table = dict(DEFAULT_CLASS_WEIGHTS)
    class_table.update(class_weights or {})
    independence_table = dict(DEFAULT_INDEPENDENCE_WEIGHTS)
    independence_table.update(independence_weights or {})
    book = ledger if ledger is not None else NonceLedger()
    wanted = set(str(digest) for digest in step_artifacts)

    total = 0.0
    by_class: Dict[str, float] = {}
    used: List[str] = []
    keys: List[str] = []
    weights: Dict[str, float] = {}
    classes: Dict[str, str] = {}
    reasons: List[str] = []
    skipped: List[str] = []
    counted: Set[str] = set()

    for receipt in receipts:
        if not isinstance(receipt, dict):
            reasons.append(REASON_INVALID_PROOF)
            continue
        subject = receipt.get("credentialSubject") or {}
        performer = subject.get("performedBy")
        if not isinstance(performer, str):
            reasons.append(REASON_INVALID_PROOF)
            continue
        refusal = proofs.refusal(
            receipt, public_keys.get(performer), RECEIPT_TYPE, signer=performer
        )
        if refusal is not None:
            reasons.append(refusal)
            continue
        if receipt.get("issuer") != performer:
            reasons.append(REASON_INVALID_PROOF)
            continue
        nonce = subject.get("id")
        raw = subject.get("measure")
        if not isinstance(nonce, str) or not nonce or finite_non_negative(raw) is None:
            reasons.append(REASON_MALFORMED_RECEIPT)
            continue
        key = receipt_key(performer, nonce)
        if key in counted:
            skipped.append(REASON_DUPLICATE_RECEIPT)
            continue
        if subject.get("period") != period:
            skipped.append(REASON_WRONG_PERIOD)
            continue
        artifacts = set(str(item) for item in subject.get("artifacts") or [])
        if not artifacts & wanted:
            skipped.append(REASON_NO_ARTIFACT_OVERLAP)
            continue
        work_class = str(subject.get("workClass"))
        if work_class not in class_table:
            skipped.append(REASON_UNKNOWN_CLASS)
            continue
        independence = str(subject.get("independence"))
        if independence not in independence_table:
            skipped.append(REASON_UNKNOWN_INDEPENDENCE)
            continue
        book.register(key, strict_float(raw))
        spendable = book.available(key, float(raw))
        if spendable <= 0:
            skipped.append(REASON_RECEIPT_CONSUMED)
            continue
        weight = strict_float(class_table[work_class]) * strict_float(
            independence_table[independence]
        )
        if not math.isfinite(weight) or weight <= 0:
            skipped.append(REASON_UNKNOWN_CLASS)
            continue
        counted.add(key)
        contribution = spendable * weight
        total += contribution
        by_class[work_class] = by_class.get(work_class, 0.0) + contribution
        used.append(nonce)
        keys.append(key)
        weights[key] = weight
        classes[key] = work_class

    return Accumulation(
        total=total,
        by_class=by_class,
        receipts_used=used,
        reasons=reasons,
        skipped=skipped,
        receipt_keys=keys,
        weights=weights,
        classes=classes,
    )


def check_ratio(
    *,
    compute_measure: float,
    accumulation: Accumulation,
    ratio: float,
    class_floors: Optional[Dict[str, float]] = None,
) -> List[str]:
    """
    Evaluate the authorization predicate.

    Returns the reasons the step is refused. An empty list means the accumulated
    oversight stands in at least the committed ratio to the compute measure, and
    every declared per-class floor is met.
    """
    reasons: List[str] = list(accumulation.reasons)
    for value in (compute_measure, ratio):
        if finite_non_negative(value) is None:
            raise PacingError("compute_measure and ratio must be finite and non-negative")
    required = float(ratio) * float(compute_measure)
    if accumulation.total + 1e-9 < required:
        reasons.append(REASON_RATIO_NOT_MET)
    for work_class, floor in (class_floors or {}).items():
        if accumulation.by_class.get(work_class, 0.0) + 1e-9 < strict_float(floor):
            reasons.append(REASON_FLOOR_NOT_MET)
    return reasons


def authorize_step(
    signer: Any,
    *,
    step_id: str,
    compute_measure: float,
    accumulation: Accumulation,
    ratio: float,
    policy_reference: Optional[str] = None,
    class_floors: Optional[Dict[str, float]] = None,
    ledger: Optional[NonceLedger] = None,
    post_quantum: bool = False,
) -> Dict[str, Any]:
    """
    Issue the step's oversight authorization and consume the receipts relied on.

    Consumption happens at issuance, so a subsequent step must be supported by
    oversight work that has not already been spent. Each receipt is debited by
    the raw measure that covers its weighted share of the requirement. The
    ``ledger`` must be the one passed to :func:`accumulate`.

    The ratio and the class floors are checked against what the ledger holds
    at the moment of issuance, in the same turn as the spending. So when
    another step has spent part of the same receipts since the accumulation
    was made, this step is judged on what is left, and the authorization
    states what was left: ``oversightMeasure``, ``oversightByClass`` and
    ``receipts`` are the live figures.

    Raises:
        PacingError: The predicate is not satisfied, or the ledger no longer
            holds enough unspent oversight for the ratio or for a class floor.
            Nothing is spent then.

    With ``post_quantum=True`` the record gets two proofs, Ed25519 and ML-DSA,
    and a signer with no ML-DSA key is refused. By default the Ed25519 key
    signs alone.
    """
    refusals = check_ratio(
        compute_measure=compute_measure,
        accumulation=accumulation,
        ratio=ratio,
        class_floors=class_floors,
    )
    if refusals:
        raise PacingError(f"oversight predicate not satisfied: {sorted(set(refusals))}")
    if ledger is None:
        raise PacingError("authorize_step needs the ledger the receipts were accumulated against")
    required = float(ratio) * float(compute_measure)
    # A ledger class of the caller's own may have no lock.
    with getattr(ledger, "_lock", None) or contextlib.nullcontext():
        live = _backed_now(ledger, accumulation)
        short = check_ratio(
            compute_measure=compute_measure,
            accumulation=live,
            ratio=ratio,
            class_floors=class_floors,
        )
        if short:
            raise PacingError(
                "the ledger no longer holds enough unspent oversight for this step: "
                f"{sorted(set(short))}"
            )
        _spend_for_step(ledger, live, required)
    subject: Dict[str, Any] = {
        "id": step_id,
        "operator": signer.get_did(),
        "computeMeasure": strict_float(compute_measure),
        "oversightMeasure": float(live.total),
        "requiredRatio": strict_float(ratio),
        "receipts": list(live.receipts_used),
        "oversightByClass": dict(live.by_class),
    }
    if policy_reference:
        subject["policyReference"] = policy_reference
    if class_floors:
        subject["classFloors"] = {str(k): strict_float(v) for k, v in class_floors.items()}
    return base_credential(signer, AUTHORIZATION_TYPE, subject, post_quantum=post_quantum)


def _backed_now(book: NonceLedger, accumulation: Accumulation) -> Accumulation:
    """
    An accumulation with its totals worked out again from what the ledger
    holds now. The caller holds the ledger's lock.
    """
    nonces = dict(zip(accumulation.receipt_keys, accumulation.receipts_used))
    total = 0.0
    by_class: Dict[str, float] = {}
    used: List[str] = []
    keys: List[str] = []
    for key in accumulation.receipt_keys:
        weight = float(accumulation.weights.get(key, 0.0))
        left = float(book.remaining.get(key, 0.0))
        if not math.isfinite(weight) or weight <= 0 or left <= 0 or key in book.consumed:
            continue
        total += left * weight
        work_class = accumulation.classes.get(key)
        if work_class is not None:
            by_class[work_class] = by_class.get(work_class, 0.0) + left * weight
        keys.append(key)
        used.append(nonces.get(key, key))
    return replace(
        accumulation, total=total, by_class=by_class, receipts_used=used, receipt_keys=keys
    )


def _spend_for_step(book: NonceLedger, accumulation: Accumulation, required: float) -> None:
    """
    Debit the receipts that cover ``required``, or raise with nothing debited.

    Every debit is planned before any is made, so a ledger that no longer backs
    the accumulation refuses the step instead of leaving it half spent.
    """
    plan: List[Any] = []
    outstanding = required
    for key in accumulation.receipt_keys:
        if outstanding <= 1e-9:
            break
        weight = float(accumulation.weights.get(key, 0.0))
        if weight <= 0 or key in book.consumed:
            continue
        available = float(book.remaining.get(key, 0.0))
        spend = min(available, outstanding / weight)
        if spend <= 0:
            continue
        plan.append((key, spend))
        outstanding -= spend * weight
    if outstanding > 1e-9:
        raise PacingError("the ledger no longer holds enough unspent oversight for this step")
    for key, spend in plan:
        book.spend(key, spend)


def authorization_figures(subject: Dict[str, Any]) -> Optional[Tuple[float, float, float]]:
    """The oversight measure, compute measure and required ratio of an authorization.

    None when any figure is missing, or is not a plain number that is finite
    and zero or more: text such as "5.0" or "nan", a boolean, null, NaN, an
    infinity or a negative number.
    """
    oversight = finite_non_negative(subject.get("oversightMeasure"))
    compute_measure = finite_non_negative(subject.get("computeMeasure"))
    ratio = finite_non_negative(subject.get("requiredRatio"))
    if oversight is None or compute_measure is None or ratio is None:
        return None
    return oversight, compute_measure, ratio


def verify_authorization(
    authorization: Dict[str, Any],
    operator_public_key: Any,
    *,
    expected_ratio: Optional[float] = None,
    expected_step: Optional[str] = None,
    mldsa_keys: Optional[Dict[str, Any]] = None,
    require_post_quantum: Optional[bool] = None,
) -> List[str]:
    """Re-check a published authorization against the ratio in force.

    Each figure must be a plain number, finite and zero or more, and so must
    ``expected_ratio`` when given. Anything else (text, a boolean, null, NaN,
    an infinity or a negative number) cannot show the ratio is met, so the
    authorization is refused.

    A missing figure is refused too, and so is a record that does not reach the
    ``classFloors`` it sets for itself. ``expected_step`` is the step the caller
    is asking about: an authorization for another step gets ``wrong_step``.

    ``mldsa_keys`` maps each signer's DID to its ML-DSA public key, and a record
    from one of those DIDs needs both proofs. With no keys given, a record with
    the Ed25519 proof alone is checked by it, and the log says so.
    ``require_post_quantum=True`` refuses such a record.
    """
    proofs = Proofs(mldsa_keys, require_post_quantum)
    if expected_step is not None and not isinstance(expected_step, str):
        raise PacingError("expected_step must be text")
    refusal = proofs.refusal(authorization, operator_public_key, AUTHORIZATION_TYPE)
    if refusal is not None:
        return [refusal]
    subject = subject_of(authorization)
    if expected_step is not None and subject.get("id") != expected_step:
        return [REASON_WRONG_STEP]
    figures = authorization_figures(subject)
    if figures is None:
        return [REASON_RATIO_NOT_MET]
    oversight, compute_measure, ratio = figures
    if expected_ratio is not None:
        expected = finite_non_negative(expected_ratio)
        if expected is None or abs(ratio - expected) > 1e-9:
            return [REASON_RATIO_NOT_MET]
    if oversight + 1e-9 < ratio * compute_measure:
        return [REASON_RATIO_NOT_MET]
    if not _own_floors_met(subject):
        return [REASON_FLOOR_NOT_MET]
    return []


def _own_floors_met(subject: Dict[str, Any]) -> bool:
    """Whether the record's ``oversightByClass`` reaches every floor its own
    ``classFloors`` sets. A floor that is not a plain number is not met."""
    if "classFloors" not in subject:
        return True
    floors, by_class = subject["classFloors"], subject.get("oversightByClass")
    if not isinstance(floors, dict):
        return False
    given_by_class = by_class if isinstance(by_class, dict) else {}
    for work_class, floor in floors.items():
        given = finite_non_negative(given_by_class.get(work_class, 0.0))
        if isinstance(floor, bool) or not isinstance(floor, (int, float)):
            return False
        try:
            reached = given is not None and given + 1e-9 >= float(floor)
        except OverflowError:
            return False
        if not reached:
            return False
    return True


def receipt_nonces(receipts: Iterable[Dict[str, Any]]) -> List[str]:
    """The nonces a set of receipts carries, in order."""
    return [str((r.get("credentialSubject") or {}).get("id")) for r in receipts]
