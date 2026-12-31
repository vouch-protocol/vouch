"""
Double-Entry Compute Custody (PAD-128).

Every account of how much compute an operator used is written by the operator.
This module adds the second book. A workload is admitted only against a signed
compute mandate, and the provider that admits it countersigns an allocation
receipt binding the mandate, the workload, the period, and the magnitude. At
period close the operator publishes its declared ledger, the provider publishes
its allocation ledger, and reconciliation over the two produces typed,
attributable divergences.

Neither book is trusted. The check is that two books kept by parties with
different interests agree, which is the discipline that made large-scale
commerce auditable.

A provider can only enforce what it can see. When a mandate names
per-provider sub-envelopes, each provider admits only up to its own share, and
a provider the mandate does not name admits nothing. A mandate without
sub-envelopes lets each provider admit up to the whole envelope, so it suits a
single provider, and a breach across several providers shows up only at
reconciliation.

A provider's running total lives in its :class:`AdmissionController`, in the
memory of one process. A restart loses it, and so does making a second
controller for the same mandate: each starts again from zero. Save ``tally``
and ``admitted`` after each admission and pass them back when the controller
is made again.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from vouch.profiles.pacing._common import (
    REASON_MLDSA_KEY_MISSING,
    LockedState,
    PacingError,
    Proofs,
    base_credential,
    strict_int,
    subject_of,
)

MANDATE_TYPE = "VouchComputeMandateCredential"
RECEIPT_TYPE = "VouchAllocationReceiptCredential"
LEDGER_TYPE = "VouchDeclaredLedgerCredential"
AGGREGATE_TYPE = "VouchProviderAggregateAttestation"

DIVERGENCE_UNBACKED_DECLARATION = "unbacked_declaration"
DIVERGENCE_UNDECLARED_ALLOCATION = "undeclared_allocation"
DIVERGENCE_MAGNITUDE_MISMATCH = "magnitude_mismatch"
DIVERGENCE_ENVELOPE_BREACH = "envelope_breach"
DIVERGENCE_INVALID_ENTRY = "invalid_entry"

REASON_INVALID_PROOF = "invalid_proof"
REASON_ENVELOPE_EXCEEDED = "envelope_exceeded"
REASON_CEILING_EXCEEDED = "per_workload_ceiling_exceeded"
REASON_WRONG_PERIOD = "wrong_period"
REASON_WRONG_OPERATOR = "wrong_operator"
REASON_UNKNOWN_MANDATE = "unknown_mandate"
REASON_PROVIDER_NOT_IN_MANDATE = "provider_not_in_mandate"
REASON_PROVIDER_ENVELOPE_EXCEEDED = "provider_envelope_exceeded"
REASON_INVALID_MAGNITUDE = "invalid_magnitude"
REASON_MALFORMED_MANDATE = "malformed_mandate"


def compute_mandate(
    signer: Any,
    *,
    operator_did: str,
    period: str,
    envelope: int,
    per_workload_ceiling: Optional[int] = None,
    provider_envelopes: Optional[Dict[str, int]] = None,
    post_quantum: bool = False,
) -> Dict[str, Any]:
    """
    Issue the authority under which workloads may be admitted for a period.

    Args:
        signer: The principal issuing the mandate, often the operator itself.
        operator_did: The operator the mandate authorizes.
        period: The period identifier.
        envelope: The total magnitude the operator may consume in the period.
        per_workload_ceiling: Optional maximum for any single workload.
        provider_envelopes: Optional per-provider sub-envelopes.

    With ``post_quantum=True`` the record gets two proofs, Ed25519 and ML-DSA,
    and a signer with no ML-DSA key is refused. By default the Ed25519 key
    signs alone.
    """
    if envelope < 0:
        raise PacingError("envelope must be non-negative")
    if per_workload_ceiling is not None and strict_int(per_workload_ceiling) < 0:
        raise PacingError("per_workload_ceiling must be non-negative")
    if provider_envelopes:
        if any(strict_int(value) < 0 for value in provider_envelopes.values()):
            raise PacingError("provider envelopes must be non-negative")
        if sum(strict_int(value) for value in provider_envelopes.values()) > envelope:
            raise PacingError("provider envelopes must not sum to more than the envelope")
    subject: Dict[str, Any] = {
        "id": operator_did,
        "period": period,
        "envelope": strict_int(envelope),
        "issuedBy": signer.get_did(),
    }
    if per_workload_ceiling is not None:
        subject["perWorkloadCeiling"] = strict_int(per_workload_ceiling)
    if provider_envelopes:
        subject["providerEnvelopes"] = {
            str(k): strict_int(v) for k, v in provider_envelopes.items()
        }
    return base_credential(signer, MANDATE_TYPE, subject, post_quantum=post_quantum)


def mandate_id(mandate: Dict[str, Any]) -> str:
    """The mandate's credential identifier, used to bind receipts to it."""
    identifier = mandate.get("id")
    if not isinstance(identifier, str) or not identifier:
        raise PacingError("mandate has no credential id")
    return identifier


def allocation_receipt(
    provider_signer: Any,
    *,
    mandate: Dict[str, Any],
    workload_id: str,
    period: str,
    magnitude: int,
    magnitude_commitment: Optional[str] = None,
    post_quantum: bool = False,
) -> Dict[str, Any]:
    """Countersign an admitted workload, creating the second book's entry.

    With ``post_quantum=True`` the record gets two proofs, Ed25519 and ML-DSA,
    and a signer with no ML-DSA key is refused. By default the Ed25519 key
    signs alone.
    """
    if not workload_id or not isinstance(workload_id, str):
        raise PacingError("workload_id is required")
    if magnitude < 0:
        raise PacingError("magnitude must be non-negative")
    subject: Dict[str, Any] = {
        "id": workload_id,
        "mandate": mandate_id(mandate),
        "operator": subject_of(mandate).get("id"),
        "provider": provider_signer.get_did(),
        "period": period,
        "magnitude": strict_int(magnitude),
    }
    if magnitude_commitment:
        subject["magnitudeCommitment"] = magnitude_commitment
    return base_credential(provider_signer, RECEIPT_TYPE, subject, post_quantum=post_quantum)


def _count(value: Any) -> bool:
    """True for a non-negative int that is not a bool."""
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _provider_envelopes(subject: Dict[str, Any]) -> Tuple[Optional[Dict[str, int]], bool]:
    """
    A mandate's per-provider sub-envelopes, and whether they are well formed.

    Returns ``(None, True)`` when the mandate declares none.
    """
    raw = subject.get("providerEnvelopes")
    if raw is None:
        return None, True
    envelope = subject.get("envelope")
    if not isinstance(raw, dict) or not _count(envelope):
        return None, False
    if not all(isinstance(key, str) and _count(value) for key, value in raw.items()):
        return None, False
    if sum(raw.values()) > envelope:
        return None, False
    return dict(raw), True


@dataclass
class AdmissionController(LockedState):
    """
    A provider's running tally against one mandate.

    The envelope is enforced at the point the resource is granted, so a breach
    is refused rather than reported later. When the mandate names per-provider
    sub-envelopes, this provider's own sub-envelope is the limit.

    ``tally`` is everything admitted so far, and ``admitted`` is the total for
    each workload. Admissions take turns, so threads may share one controller.

    Both live in this object only. After a restart, or in a second controller
    for the same mandate, the count starts from zero again. To carry on, save
    both and pass them back:
    ``AdmissionController(..., tally=saved_tally, admitted=saved_admitted)``.
    Use one controller per mandate; two processes do not see each other's
    tally.

    ``mldsa_keys`` maps the DID that signed the mandate to its ML-DSA public
    key, and the mandate then needs both proofs. With no key given, a mandate
    with the Ed25519 proof alone is checked by it, and the log says so.
    ``require_post_quantum=True`` refuses such a mandate.

    Raises:
        PacingError: The mandate does not verify, or the saved totals passed in
            are not whole numbers that add up.
    """

    mandate: Dict[str, Any]
    mandate_public_key: Any
    provider_did: str
    tally: int = 0
    admitted: Dict[str, int] = field(default_factory=dict)
    mldsa_keys: Optional[Dict[str, Any]] = None
    require_post_quantum: Optional[bool] = None

    def __post_init__(self) -> None:
        proofs = Proofs(self.mldsa_keys, self.require_post_quantum)
        refusal = proofs.refusal(self.mandate, self.mandate_public_key, MANDATE_TYPE)
        if refusal is not None:
            why = "" if refusal == REASON_INVALID_PROOF else f": {refusal}"
            if refusal == REASON_MLDSA_KEY_MISSING:
                why += " (give the ML-DSA key of its issuer)"
            raise PacingError(f"mandate does not verify{why}")
        # Saved totals may come back from JSON in another shape.
        if not isinstance(self.admitted, dict) or not all(
            isinstance(key, str) for key in self.admitted
        ):
            raise PacingError("saved totals must be a mapping from workload id to amount")
        if not _count(self.tally) or not all(_count(v) for v in self.admitted.values()):
            raise PacingError("saved totals must be whole numbers, zero or more")
        if sum(self.admitted.values()) > self.tally:
            raise PacingError("tally is less than the workloads in admitted add up to")

    @property
    def envelope(self) -> int:
        """The mandate's total envelope for the period."""
        value = subject_of(self.mandate).get("envelope", 0)
        return int(value) if _count(value) else 0

    @property
    def ceiling(self) -> Optional[int]:
        """
        The mandate's per-workload ceiling, or None when it declares none.

        A ceiling that is not a whole number, zero or more, reads as 0, and
        such a mandate admits nothing (see :meth:`limit`).
        """
        value = subject_of(self.mandate).get("perWorkloadCeiling")
        if value is None:
            return None
        return int(value) if _count(value) else 0

    def limit(self) -> Tuple[Optional[int], Optional[str]]:
        """This provider's limit under the mandate, or the reason it has none."""
        subject = subject_of(self.mandate)
        if not _count(subject.get("envelope")):
            return None, REASON_MALFORMED_MANDATE
        ceiling = subject.get("perWorkloadCeiling")
        if ceiling is not None and not _count(ceiling):
            return None, REASON_MALFORMED_MANDATE
        shares, well_formed = _provider_envelopes(subject)
        if not well_formed:
            return None, REASON_MALFORMED_MANDATE
        if shares is None:
            return self.envelope, None
        if self.provider_did not in shares:
            return None, REASON_PROVIDER_NOT_IN_MANDATE
        return shares[self.provider_did], None

    def admit(
        self,
        provider_signer: Any,
        *,
        workload_id: str,
        period: str,
        magnitude: int,
        post_quantum: bool = False,
    ) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        """
        Admit a workload and issue its receipt, or refuse with a reason.

        A workload may be admitted in parts: the per-workload ceiling covers
        all the parts admitted under one ``workload_id`` together.

        Returns ``(receipt, None)`` on admission and ``(None, reason)`` on refusal.

        With ``post_quantum=True`` the record gets two proofs, Ed25519 and ML-DSA,
        and a signer with no ML-DSA key is refused. By default the Ed25519 key
        signs alone.
        """
        with self._lock:
            return self._admit(
                provider_signer,
                workload_id=workload_id,
                period=period,
                magnitude=magnitude,
                post_quantum=post_quantum,
            )

    def _admit(
        self,
        provider_signer: Any,
        *,
        workload_id: str,
        period: str,
        magnitude: int,
        post_quantum: bool,
    ) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        subject = subject_of(self.mandate)
        if subject.get("period") != period:
            return None, REASON_WRONG_PERIOD
        if not _count(magnitude):
            return None, REASON_INVALID_MAGNITUDE
        limit, refusal = self.limit()
        if refusal is not None or limit is None:
            return None, refusal or REASON_MALFORMED_MANDATE
        ceiling = self.ceiling
        admitted_before = self.admitted.get(workload_id, 0) if isinstance(workload_id, str) else 0
        workload_total = admitted_before + magnitude
        if ceiling is not None and workload_total > ceiling:
            return None, REASON_CEILING_EXCEEDED
        if self.tally + magnitude > self.envelope:
            return None, REASON_ENVELOPE_EXCEEDED
        if self.tally + magnitude > limit:
            return None, REASON_PROVIDER_ENVELOPE_EXCEEDED
        receipt = allocation_receipt(
            provider_signer,
            mandate=self.mandate,
            workload_id=workload_id,
            period=period,
            magnitude=magnitude,
            post_quantum=post_quantum,
        )
        self.tally += int(magnitude)
        self.admitted[workload_id] = int(workload_total)
        return receipt, None


def declared_ledger(
    operator_signer: Any,
    *,
    period: str,
    entries: Sequence[Dict[str, Any]],
    mandate: Optional[Dict[str, Any]] = None,
    post_quantum: bool = False,
) -> Dict[str, Any]:
    """
    Publish the operator's own account of the period.

    Each entry names a workload identifier and a magnitude, and optionally the
    provider it ran with.

    With ``post_quantum=True`` the record gets two proofs, Ed25519 and ML-DSA,
    and a signer with no ML-DSA key is refused. By default the Ed25519 key
    signs alone.
    """
    normalized: List[Dict[str, Any]] = []
    for entry in entries:
        workload_id = entry.get("workload")
        magnitude = entry.get("magnitude")
        if not isinstance(workload_id, str) or not isinstance(magnitude, int):
            raise PacingError("each ledger entry needs a workload string and an int magnitude")
        item: Dict[str, Any] = {"workload": workload_id, "magnitude": strict_int(magnitude)}
        if entry.get("provider"):
            item["provider"] = str(entry["provider"])
        normalized.append(item)
    subject: Dict[str, Any] = {
        "id": operator_signer.get_did(),
        "period": period,
        "entries": sorted(normalized, key=lambda item: item["workload"]),
    }
    if mandate is not None:
        subject["mandate"] = mandate_id(mandate)
    return base_credential(operator_signer, LEDGER_TYPE, subject, post_quantum=post_quantum)


@dataclass(frozen=True)
class Divergence:
    """One typed, attributable disagreement between the two books."""

    kind: str
    workload: Optional[str]
    declared_magnitude: Optional[int]
    allocated_magnitude: Optional[int]
    operator: Optional[str]
    provider: Optional[str]
    period: str

    def to_dict(self) -> Dict[str, Any]:
        """The divergence as a plain JSON object."""
        return {
            "kind": self.kind,
            "workload": self.workload,
            "declaredMagnitude": self.declared_magnitude,
            "allocatedMagnitude": self.allocated_magnitude,
            "operator": self.operator,
            "provider": self.provider,
            "period": self.period,
        }


def reconcile(
    *,
    ledger: Dict[str, Any],
    receipts: Sequence[Dict[str, Any]],
    operator_public_key: Any,
    provider_public_keys: Dict[str, Any],
    mandate: Optional[Dict[str, Any]] = None,
    mandate_public_key: Any = None,
    tolerance: int = 0,
    mldsa_keys: Optional[Dict[str, Any]] = None,
    require_post_quantum: Optional[bool] = None,
) -> List[Divergence]:
    """
    Reconcile the operator's declared ledger against the provider receipts.

    Returns the typed divergences. An empty list means the two books agree
    within tolerance and no envelope was breached.

    When a ``mandate`` is given it must verify under ``mandate_public_key``, and
    it binds the reconciliation: its period and operator must match the
    ledger's, the ledger must name it, and every receipt must name it. Anything
    that does not is an ``invalid_entry`` divergence. Its total envelope and any
    per-provider sub-envelopes are then checked against both books.

    ``mldsa_keys`` maps each signer's DID to its ML-DSA public key, and a record
    from one of those DIDs needs both proofs. With no keys given, a record with
    the Ed25519 proof alone is checked by it, and the log says so.
    ``require_post_quantum=True`` refuses such a record.
    """
    proofs = Proofs(mldsa_keys, require_post_quantum)
    if proofs.refusal(ledger, operator_public_key, LEDGER_TYPE) is not None:
        return [
            Divergence(
                DIVERGENCE_INVALID_ENTRY, None, None, None, None, None, str(ledger.get("id"))
            )
        ]
    ledger_subject = subject_of(ledger)
    period = str(ledger_subject.get("period"))
    operator = str(ledger_subject.get("id"))
    if ledger.get("issuer") != operator:
        return [Divergence(DIVERGENCE_INVALID_ENTRY, None, None, None, operator, None, period)]

    divergences: List[Divergence] = []
    bound_mandate: Optional[str] = None
    mandate_subject: Dict[str, Any] = {}
    if mandate is not None:
        valid = proofs.refusal(mandate, mandate_public_key, MANDATE_TYPE) is None
        mandate_subject = (mandate.get("credentialSubject") or {}) if valid else {}
        identifier = mandate.get("id") if valid else None
        if (
            not valid
            or not isinstance(identifier, str)
            or mandate_subject.get("period") != period
            or mandate_subject.get("id") != operator
            or ledger_subject.get("mandate") != identifier
            or not _count(mandate_subject.get("envelope"))
            or not _provider_envelopes(mandate_subject)[1]
        ):
            return [Divergence(DIVERGENCE_INVALID_ENTRY, None, None, None, operator, None, period)]
        bound_mandate = identifier

    declared: Dict[str, int] = {}
    for entry in ledger_subject.get("entries") or []:
        workload = entry.get("workload")
        magnitude = entry.get("magnitude")
        if isinstance(workload, str) and _count(magnitude):
            declared[workload] = declared.get(workload, 0) + magnitude
        else:
            divergences.append(
                Divergence(DIVERGENCE_INVALID_ENTRY, None, None, None, operator, None, period)
            )

    allocated: Dict[str, int] = {}
    providers: Dict[str, str] = {}
    by_provider: Dict[str, int] = {}

    for receipt in receipts:
        subject = receipt.get("credentialSubject") or {}
        provider = subject.get("provider")
        key = provider_public_keys.get(provider)
        refusal = proofs.refusal(receipt, key, RECEIPT_TYPE, signer=str(provider))
        if refusal is not None or receipt.get("issuer") != provider:
            divergences.append(
                Divergence(
                    DIVERGENCE_INVALID_ENTRY,
                    subject.get("id"),
                    None,
                    None,
                    operator,
                    provider,
                    period,
                )
            )
            continue
        if (
            subject.get("period") != period
            or subject.get("operator") != operator
            or (bound_mandate is not None and subject.get("mandate") != bound_mandate)
        ):
            divergences.append(
                Divergence(
                    DIVERGENCE_INVALID_ENTRY,
                    subject.get("id"),
                    None,
                    None,
                    operator,
                    provider,
                    period,
                )
            )
            continue
        workload = subject.get("id")
        magnitude = subject.get("magnitude")
        if not isinstance(workload, str) or not _count(magnitude):
            divergences.append(
                Divergence(DIVERGENCE_INVALID_ENTRY, None, None, None, operator, provider, period)
            )
            continue
        allocated[workload] = allocated.get(workload, 0) + magnitude
        providers[workload] = str(provider)
        by_provider[str(provider)] = by_provider.get(str(provider), 0) + magnitude

    for workload in sorted(set(declared) | set(allocated)):
        left = declared.get(workload)
        right = allocated.get(workload)
        provider = providers.get(workload)
        if right is None:
            divergences.append(
                Divergence(
                    DIVERGENCE_UNBACKED_DECLARATION, workload, left, None, operator, None, period
                )
            )
        elif left is None:
            divergences.append(
                Divergence(
                    DIVERGENCE_UNDECLARED_ALLOCATION,
                    workload,
                    None,
                    right,
                    operator,
                    provider,
                    period,
                )
            )
        elif abs(left - right) > tolerance:
            divergences.append(
                Divergence(
                    DIVERGENCE_MAGNITUDE_MISMATCH,
                    workload,
                    left,
                    right,
                    operator,
                    provider,
                    period,
                )
            )

    if mandate is not None:
        envelope = strict_int(mandate_subject.get("envelope", 0))
        total = max(sum(declared.values()), sum(allocated.values()))
        if total > envelope:
            divergences.append(
                Divergence(
                    DIVERGENCE_ENVELOPE_BREACH,
                    None,
                    sum(declared.values()),
                    sum(allocated.values()),
                    operator,
                    None,
                    period,
                )
            )
        shares, _ = _provider_envelopes(mandate_subject)
        if shares is not None:
            for provider, amount in sorted(by_provider.items()):
                if amount > shares.get(provider, 0):
                    divergences.append(
                        Divergence(
                            DIVERGENCE_ENVELOPE_BREACH,
                            None,
                            None,
                            amount,
                            operator,
                            provider,
                            period,
                        )
                    )

    return divergences


def provider_aggregate(
    provider_signer: Any,
    *,
    counterparty_did: str,
    period: str,
    total_magnitude: int,
    workload_count: Optional[int] = None,
    post_quantum: bool = False,
) -> Dict[str, Any]:
    """
    Attest a period aggregate for a counterparty that has not enrolled.

    The arrangement therefore produces a signal proportional to the
    participation of the providers rather than of the counterparties, without
    disclosing any workload-level detail.

    With ``post_quantum=True`` the record gets two proofs, Ed25519 and ML-DSA,
    and a signer with no ML-DSA key is refused. By default the Ed25519 key
    signs alone.
    """
    if total_magnitude < 0:
        raise PacingError("total_magnitude must be non-negative")
    subject: Dict[str, Any] = {
        "id": counterparty_did,
        "provider": provider_signer.get_did(),
        "period": period,
        "totalMagnitude": strict_int(total_magnitude),
    }
    if workload_count is not None:
        subject["workloadCount"] = strict_int(workload_count)
    return base_credential(provider_signer, AGGREGATE_TYPE, subject, post_quantum=post_quantum)
