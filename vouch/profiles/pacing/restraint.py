"""
Proof of Restraint: census-complete compute ceiling attestation (PAD-125).

An operator that has committed to a compute ceiling can produce an artifact
demonstrating it held to one. Every enrolled device emits a signed work record
per period carrying an additively homomorphic commitment to its magnitude. The
records accumulate into a period tree, and the operator publishes an attestation
of two predicates: that no single workload exceeded a declared ceiling, and that
the period total stayed within a declared quota.

What makes the attestation mean anything is completeness. Every device in the
census must contribute exactly one record, or be covered by a signed
decommission record for that period, so omitting work requires omitting a device
and omitting a device is itself a dated, attributable event. Completeness here
is over the enrolled census. Whether the census holds every real device rests on
the enrollment and hardware attestation evidence, which ``census`` carries but
does not verify.

Every mode opens the period total, the aggregate of every record commitment, so
the quota is always checked against an opened value and never against the
operator's word. The modes differ in what else they disclose:

``MODE_AGGREGATE_TOTAL``
    The operator opens the aggregate of every workload. The verifier learns the
    period total and the per-workload aggregates, and learns nothing about the
    distribution within a workload.

``MODE_SAMPLED``
    The sample is drawn from a one-time seed the verifier picks for the period
    and keeps to itself until the period's records and the log head that closes
    the period are fixed. Before the period's first record, the verifier appends
    a commitment to its trusted log (:func:`seed_commitment`: the period and a
    hash of the seed). Once it holds the head that closes the period, and has
    checked that every census device has its record or absence below that head,
    it reveals the seed by appending a reveal entry to the same log
    (:func:`seed_reveal`). The operator samples from :func:`sample_seed_for`
    over the seed, the period and the period root. :func:`verify_restraint`
    reads the verifier's own scan of the log, builds the period's records from
    it, checks that the commitment sits before the period's first record, that
    the same seed was not committed for an earlier period, and that every record
    and absence of the period sits below the reveal entry
    (``record_after_seed_reveal`` otherwise), and draws the sample again. Every
    record that counts was logged before the seed was public, and the period
    root comes from the verifier's scan, so as long as the verifier keeps its
    side the operator cannot pick records to suit the sample. That side is: a
    fresh random seed for every period (:func:`new_sample_seed`), a scan that
    holds every log entry in full (``log_scan_incomplete`` otherwise), and the
    seed revealed only through the reveal entry, after the period is complete
    below the head. A seed fixed in the verifier's policy
    is refused (``sample_seed_static``), and a verifier with no seed of its own
    refuses sampled mode, unless its policy says it accepts an operator-chosen
    seed, and the result then says so. The verifier learns the period total and
    the sampled aggregates. The verifier's policy sets the smallest sample it
    accepts, as a count and as a fraction of the period's workloads, so
    splitting the work into many small workloads does not shrink the share that
    is opened. By default every workload must be opened.

``MODE_EXTERNAL_PROOF``
    A registered range-proof backend supplies and checks a proof over the
    committed values, so for the ceiling the verifier learns the truth of the
    predicate and nothing else. The registry is the extension point for a
    proving system. The verifier's policy names the backends it accepts, and a
    proof from any other backend is refused.

The ceiling and quota are written by the operator, so the verifier's policy can
set the largest values it accepts, and an attestation above them is refused.

The two opening modes have no range proof. A record commitment does not show
that its magnitude is small, and a magnitude near the group order adds like a
negative number. ``work_record`` and the commitment function refuse any
magnitude at or above a fixed cap, and these modes rely on devices committing
through them. Only ``MODE_EXTERNAL_PROOF`` with a range proof removes that
reliance.
"""

from __future__ import annotations

import base64
import hashlib
import math
import secrets
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Sequence, Tuple

from vouch.crypto.jcs import canonicalize
from vouch.profiles.pacing import _pedersen as pedersen
from vouch.profiles.pacing import ordering as _ordering
from vouch.profiles.pacing._common import (
    PacingError,
    Proofs,
    ed25519_signed,
    base_credential,
    content_digest_bytes,
    mb64,
    merkle_root,
    strict_int,
    subject_of,
    type_list,
)
from vouch.profiles.pacing.census import Census, DECOMMISSION_TYPE

WORK_RECORD_TYPE = "VouchWorkUnitRecord"
RESTRAINT_TYPE = "VouchRestraintAttestation"

MODE_AGGREGATE_TOTAL = "aggregate-total"
MODE_SAMPLED = "sampled-opening"
MODE_EXTERNAL_PROOF = "external-proof"

KNOWN_MODES = frozenset({MODE_AGGREGATE_TOTAL, MODE_SAMPLED, MODE_EXTERNAL_PROOF})

REASON_INVALID_PROOF = "invalid_proof"
REASON_NOT_IN_CENSUS = "device_not_in_census"
REASON_WRONG_CENSUS = "wrong_census_commitment"
REASON_WRONG_PERIOD = "wrong_period"
REASON_DUPLICATE_RECORD = "duplicate_device_record"
REASON_INCOMPLETE_CENSUS = "incomplete_census"
REASON_UNEXPLAINED_ABSENCE = "unexplained_device_absence"
REASON_PERIOD_ROOT_MISMATCH = "period_root_mismatch"
REASON_CEILING_EXCEEDED = "ceiling_exceeded"
REASON_QUOTA_EXCEEDED = "quota_exceeded"
REASON_BAD_OPENING = "bad_commitment_opening"
REASON_SAMPLE_MISMATCH = "sample_mismatch"
REASON_UNKNOWN_MODE = "unknown_disclosure_mode"
REASON_CHAIN_BROKEN = "device_continuity_chain_broken"
REASON_NO_PROOF_BACKEND = "no_proof_backend_registered"
REASON_PROOF_REJECTED = "predicate_proof_rejected"
REASON_MODE_NOT_ALLOWED = "disclosure_mode_not_allowed"
REASON_SAMPLE_TOO_SMALL = "sample_below_policy_minimum"
REASON_BAD_TOTAL_OPENING = "bad_total_opening"
REASON_SEED_NOT_SUPPLIED = "sample_seed_not_supplied"
REASON_SEED_MISMATCH = "sample_seed_mismatch"
REASON_SEED_NOT_BOUND = "sample_seed_not_bound"
"""A verifier seed came without the verifier's trusted log and its own scan of it."""
REASON_SEED_STATIC = "sample_seed_static"
"""The only verifier seed is the one fixed in ``RestraintPolicy.sample_seed``."""
REASON_SEED_NOT_COMMITTED = "sample_seed_not_committed"
"""No commitment to the verifier's seed for this period is in the scanned log."""
REASON_SEED_COMMITTED_LATE = "sample_seed_committed_late"
"""The seed commitment sits at or after the period's first record."""
REASON_SEED_REUSED = "sample_seed_reused"
"""The same seed was committed for another period earlier in the log."""
REASON_SEED_REVEAL_MISSING = "sample_seed_reveal_not_logged"
"""No reveal entry for the verifier's seed and this period is in the scanned log."""
REASON_RECORD_AFTER_REVEAL = "record_after_seed_reveal"
"""A record or absence of the period was first logged at or after the seed's reveal entry."""
REASON_CEILING_ABOVE_POLICY = "ceiling_above_policy"
REASON_QUOTA_ABOVE_POLICY = "quota_above_policy"
REASON_BACKEND_NOT_ALLOWED = "proof_backend_not_allowed"

SEED_VERIFIER = "verifier-supplied"
"""The sample seed came from the verifier (policy or argument)."""

SEED_OPERATOR = "operator-chosen"
"""The sample seed is the operator's own, accepted under ``allow_operator_seed``."""

SEED_COMMITMENT_TYPE = "VouchRestraintSeedCommitment"
"""The ``type`` of the log entry that commits a verifier to its seed for a period."""

SEED_REVEAL_TYPE = "VouchRestraintSeedReveal"
"""The ``type`` of the log entry with which a verifier reveals its seed for a period."""

MIN_SEED_LENGTH = 32
"""
The fewest random bytes a verifier seed carries.

A seed is written in unpadded base64url, and it must decode to at least this
many bytes. :func:`new_sample_seed` gives 32 random bytes (43 characters).
"""

_SEED_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


# ---------------------------------------------------------------------------
# Work records
# ---------------------------------------------------------------------------


def workload_commitment(workload_id: str, salt: bytes) -> str:
    """
    A blinded, stable handle for a workload.

    Records belonging to the same workload carry the same handle so their
    magnitudes aggregate, while the workload identifier itself is not disclosed
    by the record.
    """
    if not workload_id or not isinstance(workload_id, str):
        raise PacingError("workload_id is required")
    if not isinstance(salt, (bytes, bytearray)) or len(salt) < 16:
        raise PacingError("workload salt must be at least 16 bytes")
    payload = b"vouch-pacing-workload\x00" + bytes(salt) + b"\x00" + workload_id.encode("utf-8")
    return mb64(hashlib.sha256(payload).digest())


def work_record(
    device_signer: Any,
    *,
    census_commitment: str,
    period: str,
    workload: str,
    magnitude: int,
    blinding: Optional[int] = None,
    chain_commitment: Optional[str] = None,
    chain_reveal: Optional[str] = None,
    post_quantum: bool = False,
) -> Tuple[Dict[str, Any], int]:
    """
    Emit one device's signed work record for a period.

    The magnitude is carried only as a homomorphic commitment. Returns the
    credential and the blinding scalar, which the operator retains in order to
    open aggregates later.

    Args:
        device_signer: The device's own ``Signer``, keyed from its hardware root.
        census_commitment: The census commitment digest this record is bound to.
        period: The period identifier.
        workload: The blinded workload handle from :func:`workload_commitment`.
        magnitude: The work units to commit to, a non-negative integer below
            ``_pedersen.MAX_MAGNITUDE``.
        blinding: An optional blinding scalar; a fresh one is drawn if omitted.
        chain_commitment: Commitment to this device's next continuity secret.
        chain_reveal: The previous period's continuity secret, revealed now.

    With ``post_quantum=True`` the record gets two proofs, Ed25519 and ML-DSA,
    and a signer with no ML-DSA key is refused. By default the Ed25519 key
    signs alone.
    """
    if not census_commitment or not isinstance(census_commitment, str):
        raise PacingError("census_commitment is required")
    if not period or not isinstance(period, str):
        raise PacingError("period is required")
    if not workload or not isinstance(workload, str):
        raise PacingError("workload handle is required")
    if not isinstance(magnitude, int) or isinstance(magnitude, bool):
        raise PacingError("magnitude must be an int")
    if not 0 <= magnitude < pedersen.MAX_MAGNITUDE:
        raise PacingError("magnitude must be non-negative and below the per-record cap")
    scalar = pedersen.random_blinding() if blinding is None else strict_int(blinding)
    commitment = pedersen.commit(magnitude, scalar)
    subject: Dict[str, Any] = {
        "id": device_signer.get_did(),
        "censusCommitment": census_commitment,
        "period": period,
        "workload": workload,
        "magnitudeCommitment": pedersen.encode(commitment),
    }
    if chain_commitment:
        subject["chainCommitment"] = chain_commitment
    if chain_reveal:
        subject["chainReveal"] = chain_reveal
    credential = base_credential(
        device_signer, WORK_RECORD_TYPE, subject, post_quantum=post_quantum
    )
    return credential, scalar


# ---------------------------------------------------------------------------
# Period accounting
# ---------------------------------------------------------------------------


def _same_content(first: Dict[str, Any], second: Dict[str, Any]) -> bool:
    """True when two credentials are forms of one signed record."""
    try:
        return content_digest_bytes(first) == content_digest_bytes(second)
    except PacingError:
        return False


@dataclass
class PeriodAccounting:
    """
    The verified set of records and absences for one operator period.

    Both the operator and any verifier build one of these from the same
    published records, so the attestation is checked against an independently
    constructed view rather than against the operator's own summary. A verifier
    reads them from its own scan of the log with :meth:`from_log`.

    Records are told apart by their content (the credential without its proof),
    so the same signed record given twice, in any form, counts once, and a
    second, different record for a device that already has one is refused with
    ``duplicate_device_record``.

    ``mldsa_keys`` maps the DIDs of the devices and the operator to their
    ML-DSA public keys, and their records then need both proofs. With no keys
    given, a record with the Ed25519 proof alone is checked by it, and the log
    says so. ``require_post_quantum=True`` refuses such a record.
    """

    census: Census
    period: str
    records: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    absences: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    reasons: List[str] = field(default_factory=list)
    scan: Optional[_ordering.LogScan] = None
    mldsa_keys: Optional[Dict[str, Any]] = None
    require_post_quantum: Optional[bool] = None

    @classmethod
    def from_log(
        cls,
        census: Census,
        period: str,
        scan: _ordering.LogScan,
        *,
        device_public_keys: Dict[str, Any],
        operator_public_key: Any,
        mldsa_keys: Optional[Dict[str, Any]] = None,
        require_post_quantum: Optional[bool] = None,
    ) -> "PeriodAccounting":
        """
        Build the period's view from the verifier's own scan of its trusted log.

        Every work record in the scan that verifies under the key of the census
        device it names, and names this period, is admitted, and so is every
        decommission record for this period signed by the operator. Each record
        is read in its signed form (``ordering.signed_form``), so every entry
        that gives a record its place in the log counts. An entry the scan
        holds only by its digest, or as JSON text that is not canonical, could
        be a record of this period, so the view then carries
        ``log_scan_incomplete``. Entries that
        are not records of this period (other periods, other devices, anything
        that does not verify) are not part of it and are passed over. A record
        of a census device for this period that is bound to another census is
        refused with ``wrong_census_commitment``. Two different records for one
        device are refused with ``duplicate_device_record``.

        Args:
            census: The census the period is accounted over.
            period: The period identifier.
            scan: The verifier's scan (``ordering.read_log``).
            device_public_keys: Map of device DID to its public key.
            operator_public_key: The operator's public key, for decommission records.

        ``mldsa_keys`` maps each signer's DID to its ML-DSA public key, and a record
        from one of those DIDs needs both proofs. With no keys given, a record with
        the Ed25519 proof alone is checked by it, and the log says so.
        ``require_post_quantum=True`` refuses such a record.
        """
        if not isinstance(device_public_keys, dict):
            raise PacingError("device_public_keys must map device DIDs to keys")
        view = cls(
            census=census,
            period=period,
            scan=scan,
            mldsa_keys=mldsa_keys,
            require_post_quantum=require_post_quantum,
        )
        if scan.opaque:
            view.reasons.append(_ordering.REASON_LOG_SCAN_INCOMPLETE)
        for _, record in scan.records():
            types = type_list(record)
            subject = record.get("credentialSubject")
            if not isinstance(subject, dict) or subject.get("period") != period:
                continue
            device_did = subject.get("id")
            if not isinstance(device_did, str) or not census.contains(device_did):
                continue
            if WORK_RECORD_TYPE in types:
                # A record its device signed is never passed over: without its
                # second proof, the period is refused.
                if record.get("issuer") != device_did or not ed25519_signed(
                    record, device_public_keys.get(device_did), WORK_RECORD_TYPE
                ):
                    continue
                view.add_record(record, device_public_keys.get(device_did))
            elif DECOMMISSION_TYPE in types:
                if not ed25519_signed(record, operator_public_key, DECOMMISSION_TYPE):
                    continue
                view.add_absence(record, operator_public_key)
        return view

    def first_record_index(self) -> Optional[int]:
        """The lowest scan index of any record or absence in this view, or None."""
        if self.scan is None:
            return None
        found = [
            self.scan.first_index(entry)
            for entry in list(self.records.values()) + list(self.absences.values())
        ]
        indexes = [index for index in found if index is not None]
        return min(indexes) if indexes else None

    def last_record_index(self) -> Optional[int]:
        """
        The highest first-index of any record or absence in this view, or None.

        Each record counts at the first index of its signed form, so this is the
        index by which the last record of the period had been logged.
        """
        if self.scan is None:
            return None
        found = [
            self.scan.first_index(entry)
            for entry in list(self.records.values()) + list(self.absences.values())
        ]
        indexes = [index for index in found if index is not None]
        return max(indexes) if indexes else None

    def _refused(self, record: Dict[str, Any], public_key: Any, kind: str) -> bool:
        """Note why a record's proofs do not hold. False when they do."""
        proofs = Proofs(self.mldsa_keys, self.require_post_quantum)
        refusal = proofs.refusal(record, public_key, kind)
        if refusal is not None:
            self.reasons.append(refusal)
        return refusal is not None

    def add_record(self, record: Dict[str, Any], device_public_key: Any) -> bool:
        """
        Verify and admit one device work record. Returns True when admitted.

        The same signed record admitted before, in any form, is accepted again
        without change. A different record for a device that already has one
        is refused with ``duplicate_device_record``.
        """
        if self._refused(record, device_public_key, WORK_RECORD_TYPE):
            return False
        subject = subject_of(record)
        device_did = subject.get("id")
        if not isinstance(device_did, str) or not self.census.contains(device_did):
            self.reasons.append(REASON_NOT_IN_CENSUS)
            return False
        if record.get("issuer") != device_did:
            self.reasons.append(REASON_INVALID_PROOF)
            return False
        if subject.get("censusCommitment") != self.census.commitment_digest:
            self.reasons.append(REASON_WRONG_CENSUS)
            return False
        if subject.get("period") != self.period:
            self.reasons.append(REASON_WRONG_PERIOD)
            return False
        if device_did in self.records:
            if _same_content(self.records[device_did], record):
                return True
            self.reasons.append(REASON_DUPLICATE_RECORD)
            return False
        self.records[device_did] = record
        return True

    def add_absence(self, decommission: Dict[str, Any], operator_public_key: Any) -> bool:
        """
        Verify and admit a decommission or maintenance record for the period.

        The same signed record admitted before is accepted again without change.
        A different absence for a device that already has one is refused with
        ``duplicate_device_record``.
        """
        if self._refused(decommission, operator_public_key, DECOMMISSION_TYPE):
            return False
        subject = subject_of(decommission)
        if (
            decommission.get("issuer") != self.census.operator
            or subject.get("operator") != self.census.operator
        ):
            self.reasons.append(REASON_INVALID_PROOF)
            return False
        device_did = subject.get("id")
        if not isinstance(device_did, str) or not self.census.contains(device_did):
            self.reasons.append(REASON_NOT_IN_CENSUS)
            return False
        if subject.get("period") != self.period:
            self.reasons.append(REASON_WRONG_PERIOD)
            return False
        if device_did in self.absences:
            if _same_content(self.absences[device_did], decommission):
                return True
            self.reasons.append(REASON_DUPLICATE_RECORD)
            return False
        self.absences[device_did] = decommission
        return True

    def check_continuity(self, prior_commitments: Dict[str, str]) -> List[str]:
        """
        Check each device's continuity chain against the prior period.

        A device whose record reveals a secret that does not hash to the
        commitment it made last period is discontinuous, which is what a device
        parked outside the census and later returned looks like.
        """
        from vouch.heartbeat.canary import verify_reveal

        broken: List[str] = []
        for device_did, prior in prior_commitments.items():
            record = self.records.get(device_did)
            if record is None:
                continue
            revealed = subject_of(record).get("chainReveal")
            if not isinstance(revealed, str) or not verify_reveal(revealed, prior):
                broken.append(device_did)
        return broken

    def completeness_reasons(self) -> List[str]:
        """
        Reasons why the period is not complete over its census.

        Empty means every enrolled device either contributed a record or is
        covered by a signed absence, and no device did both.
        """
        found: List[str] = []
        for device_did in self.census.device_dids:
            has_record = device_did in self.records
            has_absence = device_did in self.absences
            if has_record and has_absence:
                found.append(REASON_DUPLICATE_RECORD)
            elif not has_record and not has_absence:
                found.append(REASON_UNEXPLAINED_ABSENCE)
        covered = len(self.records) + len(self.absences)
        if covered != self.census.cardinality:
            found.append(REASON_INCOMPLETE_CENSUS)
        return found

    def leaves(self) -> List[bytes]:
        """
        Period tree leaves: every record and every absence, in device order.

        Each leaf is the record's content digest (without its proof), so the
        period root does not depend on which form of a record was logged.
        """
        ordered: List[bytes] = []
        for device_did in self.census.device_dids:
            entry = self.records.get(device_did) or self.absences.get(device_did)
            if entry is not None:
                ordered.append(content_digest_bytes(entry))
        return ordered

    def period_root(self) -> str:
        """The period accumulation root over records and absences."""
        return mb64(merkle_root(self.leaves()))

    def _buckets(self) -> Dict[str, List[int]]:
        """Record commitments grouped by blinded workload handle."""
        buckets: Dict[str, List[int]] = {}
        for record in self.records.values():
            subject = subject_of(record)
            handle = subject.get("workload")
            encoded = subject.get("magnitudeCommitment")
            if not isinstance(handle, str) or not isinstance(encoded, str):
                continue
            buckets.setdefault(handle, []).append(pedersen.decode(encoded))
        return buckets

    def workload_aggregates(self) -> Dict[str, int]:
        """Per-workload aggregate commitments, keyed by blinded workload handle."""
        return {
            handle: pedersen.aggregate(values) for handle, values in sorted(self._buckets().items())
        }

    def workload_record_counts(self) -> Dict[str, int]:
        """How many records each workload aggregate combines."""
        return {handle: len(values) for handle, values in sorted(self._buckets().items())}

    def total_commitment(self) -> int:
        """The aggregate commitment over every record in the period."""
        return pedersen.aggregate(self.workload_aggregates().values())

    def total_record_count(self) -> int:
        """How many record commitments the period total combines."""
        return sum(self.workload_record_counts().values())


# ---------------------------------------------------------------------------
# Deterministic sampling
# ---------------------------------------------------------------------------


def new_sample_seed() -> str:
    """
    A fresh one-time verifier seed: 256 random bits, base64url (43 characters).

    Use this, or another source of at least 32 random bytes from a
    cryptographic generator. The seed's digest is public in the log, so a seed
    that can be guessed can be found offline before it is revealed.
    """
    return secrets.token_urlsafe(32)


def _check_seed(seed: Any) -> str:
    """
    Return a verifier seed in the :func:`new_sample_seed` format, or raise PacingError.

    The seed must be unpadded base64url that decodes to at least
    :data:`MIN_SEED_LENGTH` bytes and encodes back to the same text. The format
    cannot show that the bytes are random; the verifier must draw them from a
    cryptographic generator.
    """
    message = (
        f"a verifier seed must be unpadded base64url of at least {MIN_SEED_LENGTH} "
        "random bytes; use new_sample_seed()"
    )
    if not isinstance(seed, str) or len(seed) > 1024 or not set(seed) <= _SEED_ALPHABET:
        raise PacingError(message)
    if len(seed) % 4 == 1:
        raise PacingError(message)
    try:
        raw = base64.urlsafe_b64decode(seed + "=" * (-len(seed) % 4))
    except (ValueError, TypeError) as exc:
        raise PacingError(message) from exc
    if len(raw) < MIN_SEED_LENGTH:
        raise PacingError(message)
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != seed:
        raise PacingError(message)
    return seed


def seed_digest(seed: str) -> str:
    """
    The public hash of a verifier seed, as it appears in a seed commitment.

    It depends on the seed alone, so the same seed committed for two periods
    shows up as the same digest in the log.

    Raises:
        PacingError: When the seed is not in the :func:`new_sample_seed` format.
    """
    _check_seed(seed)
    return mb64(hashlib.sha256(b"vouch-pacing-restraint-seed\x00" + seed.encode("utf-8")).digest())


def seed_commitment(seed: str, *, period: str) -> Dict[str, Any]:
    """
    The log entry that commits the verifier to its seed for one period.

    The verifier appends it to its trusted log before the period's first record
    and keeps the seed to itself until it holds the head that closes the
    period. It names the period and :func:`seed_digest`, so it reveals nothing
    about the seed.

    Raises:
        PacingError: When the seed is not in the :func:`new_sample_seed` format
            or the period is empty.
    """
    if not isinstance(period, str) or not period:
        raise PacingError("period must be a non-empty string")
    return {"type": SEED_COMMITMENT_TYPE, "period": period, "seedDigest": seed_digest(seed)}


def seed_reveal(
    seed: str, *, period: str, view: Optional["PeriodAccounting"] = None
) -> Dict[str, Any]:
    """
    The log entry with which the verifier reveals its seed for one period.

    Append it to the trusted log once you hold the head that closes the period
    and have checked that every census device has its record or absence below
    that head. Pass that check in: ``view`` is the period's
    ``PeriodAccounting.from_log`` at the closing head, and the reveal is
    refused while its ``completeness_reasons`` is not empty (a device whose
    record is still missing could otherwise be logged after the seed is
    public, picked to miss the sample). Appending it is the reveal: hand the
    seed to nobody before. A record or absence of the period first logged at
    or after this entry is refused by :func:`verify_restraint` with
    ``record_after_seed_reveal``, because it was logged when the seed was
    already public.

    Raises:
        PacingError: When the seed is not in the :func:`new_sample_seed` format,
            the period is empty, ``view`` is for another period, or ``view``
            shows the period is not complete.
    """
    _check_seed(seed)
    if not isinstance(period, str) or not period:
        raise PacingError("period must be a non-empty string")
    if view is not None:
        if getattr(view, "period", None) != period:
            raise PacingError("the view is for another period than the seed reveal")
        missing = view.completeness_reasons()
        if missing:
            raise PacingError(
                "the period is not complete, so the seed stays secret: "
                + ", ".join(sorted(set(missing)))
            )
    return {"type": SEED_REVEAL_TYPE, "period": period, "seed": seed}


def _is_seed_reveal(record: Any) -> bool:
    """True for a well-formed seed reveal entry."""
    return (
        isinstance(record, dict)
        and set(record) == {"type", "period", "seed"}
        and record.get("type") == SEED_REVEAL_TYPE
        and isinstance(record.get("period"), str)
        and isinstance(record.get("seed"), str)
    )


def _is_seed_commitment(record: Any) -> bool:
    """True for a well-formed seed commitment entry."""
    return (
        isinstance(record, dict)
        and set(record) == {"type", "period", "seedDigest"}
        and record.get("type") == SEED_COMMITMENT_TYPE
        and isinstance(record.get("period"), str)
        and isinstance(record.get("seedDigest"), str)
    )


def sample_seed_for(verifier_seed: str, *, period: str, period_root: str) -> str:
    """
    The seed a sampled attestation draws its sample from.

    It is the SHA-256 of the verifier's one-time seed, the period and the period
    root. The verifier reveals its seed with :func:`seed_reveal` once the period
    is complete below the head that closes it, and the operator passes the result to
    ``attest_restraint(seed_root=...)``.

    Args:
        verifier_seed: The verifier's one-time seed for this period
            (:func:`new_sample_seed`), committed with :func:`seed_commitment`.
        period: The period identifier.
        period_root: The period's ``periodRoot`` (``PeriodAccounting.period_root()``).

    Raises:
        PacingError: When an input is missing or the seed is not in the
            :func:`new_sample_seed` format.
    """
    _check_seed(verifier_seed)
    if not isinstance(period, str) or not period:
        raise PacingError("period must be a non-empty string")
    if not isinstance(period_root, str) or not period_root:
        raise PacingError("period_root must be a non-empty string")
    payload = {"verifierSeed": verifier_seed, "period": period, "periodRoot": period_root}
    return mb64(hashlib.sha256(b"vouch-pacing-sample-seed\x00" + canonicalize(payload)).digest())


def sample_workloads(seed_root: str, handles: Sequence[str], sample_size: int) -> List[str]:
    """
    Select which workloads must be opened, deterministically from a seed.

    The selection is only as fair as the seed. The operator cannot aim it when
    it could not know the seed while it chose its workloads and which records
    to log, which is what the committed one-time seed of :func:`sample_seed_for`
    gives, together with :func:`verify_restraint` refusing every record logged
    at or after the verifier's reveal entry. A seed known in advance, the
    operator's own or a verifier seed reused from period to period, can be
    ground against by choosing workload salts, or which records to log, until
    the sample misses a chosen workload.
    """
    if not isinstance(seed_root, str) or not seed_root:
        raise PacingError("seed_root is required")
    ordered = sorted(set(handles))
    if sample_size <= 0:
        return []
    if sample_size >= len(ordered):
        return ordered
    scored = []
    for handle in ordered:
        payload = b"vouch-pacing-sample\x00" + seed_root.encode() + b"\x00" + handle.encode()
        scored.append((hashlib.sha256(payload).digest(), handle))
    scored.sort()
    return sorted(handle for _, handle in scored[:sample_size])


# ---------------------------------------------------------------------------
# Predicate proof backends (extension point for a proving system)
# ---------------------------------------------------------------------------

ProofVerifier = Callable[[Dict[str, Any], Dict[str, Any]], bool]

_PROOF_BACKENDS: Dict[str, ProofVerifier] = {}


def register_proof_backend(name: str, verifier: ProofVerifier) -> None:
    """
    Register a range-proof backend for ``MODE_EXTERNAL_PROOF``.

    The verifier receives the proof object and the predicate parameters
    (commitments, ceiling, quota) and returns whether the predicates hold.
    """
    if not name or not callable(verifier):
        raise PacingError("a proof backend needs a name and a callable verifier")
    _PROOF_BACKENDS[name] = verifier


def clear_proof_backends() -> None:
    """Remove every registered backend. Used by tests and by re-configuration."""
    _PROOF_BACKENDS.clear()


# ---------------------------------------------------------------------------
# Attestation
# ---------------------------------------------------------------------------


def _is_count(value: Any) -> bool:
    """True for a non-negative int that is not a bool."""
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


@dataclass(frozen=True)
class RestraintPolicy:
    """
    What a verifier is willing to accept from a restraint attestation.

    The operator picks the disclosure mode, the sample size, the sample seed,
    the proof backend, the ceiling and the quota, so the verifier states its own
    terms here instead of taking the operator's. The default accepts every
    mode, but requires a sampled attestation to open every workload, refuses a
    sampled attestation unless the verifier supplies a one-time seed it
    committed in its log before the period, and refuses an external proof
    unless its backend is named here.

    Attributes:
        allowed_modes: The disclosure modes this verifier accepts.
        min_sample_size: The smallest sample the verifier accepts in sampled mode.
            When the period has fewer workloads than this, every workload must be
            opened.
        min_sample_fraction: The smallest share of the period's workloads the
            sample must open, above 0 and at most 1. The sample must reach both
            this share (rounded up) and ``min_sample_size``. The default is 1,
            every workload, so a verifier that has not chosen a share is never
            diluted by an operator that splits its work into many small
            workloads. A verifier that accepts a share ``f`` accepts that one
            over-ceiling workload escapes a given period with a chance of about
            ``1 - f``.
        sample_seed: Kept so older configurations still load, and no longer
            used to draw a sample. A seed fixed in the policy is the same every
            period, so the operator knows it after the first period it is
            revealed for. When it is the only seed, a sampled attestation is
            refused with ``sample_seed_static``. Pass a one-time seed for each
            period as ``verify_restraint(sample_seed=...)`` instead.
        allow_operator_seed: With no verifier seed, accept the operator's own
            ``seedRoot``. Off by default, because an operator that picks the seed
            can choose which workloads are opened. When it is used, the result's
            ``seed_basis`` is ``"operator-chosen"``.
        allowed_backends: The external-proof backends this verifier accepts by
            name. Empty by default, so ``MODE_EXTERNAL_PROOF`` is refused until
            the verifier names a backend it trusts.
        max_ceiling: The largest per-workload ceiling the verifier accepts. An
            attestation that declares a higher ceiling is refused.
        max_quota: The largest period quota the verifier accepts.
    """

    allowed_modes: FrozenSet[str] = KNOWN_MODES
    min_sample_size: int = 1
    sample_seed: Optional[str] = None
    allow_operator_seed: bool = False
    allowed_backends: FrozenSet[str] = frozenset()
    max_ceiling: Optional[int] = None
    max_quota: Optional[int] = None
    min_sample_fraction: float = 1.0

    def __post_init__(self) -> None:
        if (
            not isinstance(self.min_sample_size, int)
            or isinstance(self.min_sample_size, bool)
            or self.min_sample_size < 1
        ):
            raise PacingError("min_sample_size must be an int of at least 1")
        fraction = self.min_sample_fraction
        if (
            not isinstance(fraction, (int, float))
            or isinstance(fraction, bool)
            or not math.isfinite(fraction)
            or not 0 < fraction <= 1
        ):
            raise PacingError("min_sample_fraction must be a number above 0 and at most 1")
        unknown = set(self.allowed_modes) - set(KNOWN_MODES)
        if unknown:
            raise PacingError(f"unknown disclosure modes in policy: {sorted(unknown)}")
        if self.sample_seed is not None and (
            not isinstance(self.sample_seed, str) or not self.sample_seed
        ):
            raise PacingError("sample_seed must be a non-empty string")
        if isinstance(self.allowed_backends, str) or not all(
            isinstance(name, str) and name for name in self.allowed_backends
        ):
            raise PacingError("allowed_backends must be a set of backend names")
        for label, value in (("max_ceiling", self.max_ceiling), ("max_quota", self.max_quota)):
            if value is not None and not _is_count(value):
                raise PacingError(f"{label} must be a non-negative int")


class RestraintReasons(list):
    """
    The reasons a restraint attestation fails, plus where its sample seed came from.

    It compares equal to a plain list, so an empty result still means "no
    reasons". ``seed_basis`` is :data:`SEED_VERIFIER`, :data:`SEED_OPERATOR`,
    or None when the attestation is not in sampled mode.
    """

    def __init__(self, items: Sequence[str] = (), seed_basis: Optional[str] = None) -> None:
        super().__init__(items)
        self.seed_basis = seed_basis


DEFAULT_POLICY = RestraintPolicy()


def required_sample_size(policy: RestraintPolicy, workload_count: int) -> int:
    """
    The smallest sample ``policy`` accepts for a period with ``workload_count`` workloads.

    The larger of ``min_sample_size`` and ``min_sample_fraction`` of the
    workloads (rounded up), and never more than the workloads there are.
    """
    if workload_count <= 0:
        return 0
    share = Decimal(repr(float(policy.min_sample_fraction))) * workload_count
    by_share = int(share.to_integral_value(rounding="ROUND_CEILING"))
    return min(workload_count, max(policy.min_sample_size, by_share))


def attest_restraint(
    operator_signer: Any,
    accounting: PeriodAccounting,
    *,
    ceiling: int,
    quota: int,
    mode: str = MODE_AGGREGATE_TOTAL,
    openings: Optional[Dict[str, Tuple[int, int]]] = None,
    seed_root: Optional[str] = None,
    sample_size: int = 0,
    external_proof: Optional[Dict[str, Any]] = None,
    total_opening: Optional[Tuple[int, int]] = None,
    post_quantum: bool = False,
) -> Dict[str, Any]:
    """
    Publish the period's ceiling and quota attestation.

    Args:
        operator_signer: The operator's ``Signer``.
        accounting: The operator's own view of the period.
        ceiling: Maximum permitted aggregate for any single workload.
        quota: Maximum permitted period total.
        mode: One of the module's disclosure modes.
        openings: For the opening modes, ``{workload_handle: (magnitude, blinding)}``
            giving the aggregate opening of each workload that must be disclosed.
        seed_root: The seed to sample from: :func:`sample_seed_for` over the
            verifier's one-time seed, this period and its period root. The
            verifier reveals its seed once it holds the head that closes the
            period. A verifier refuses any other seed.
        sample_size: How many workloads the sample opens.
        external_proof: The proof object for ``MODE_EXTERNAL_PROOF``.
        total_opening: ``(magnitude, blinding)`` opening the period total. When
            omitted it is summed from ``openings``, which then must cover every
            workload. Every mode publishes it, so the quota is always checked.

    With ``post_quantum=True`` the record gets two proofs, Ed25519 and ML-DSA,
    and a signer with no ML-DSA key is refused. By default the Ed25519 key
    signs alone.
    """
    if mode not in KNOWN_MODES:
        raise PacingError(f"unknown disclosure mode: {mode!r}")
    if ceiling < 0 or quota < 0:
        raise PacingError("ceiling and quota must be non-negative")

    subject: Dict[str, Any] = {
        "id": operator_signer.get_did(),
        "period": accounting.period,
        "censusCommitment": accounting.census.commitment_digest,
        "censusCardinality": accounting.census.cardinality,
        "periodRoot": accounting.period_root(),
        "recordCount": len(accounting.records),
        "absenceCount": len(accounting.absences),
        "ceiling": strict_int(ceiling),
        "quota": strict_int(quota),
        "disclosureMode": mode,
    }

    if mode == MODE_AGGREGATE_TOTAL:
        if not openings:
            raise PacingError("aggregate-total mode requires openings for every workload")
        subject["openings"] = _encode_openings(openings)
    elif mode == MODE_SAMPLED:
        if not seed_root:
            raise PacingError("sampled mode requires a seed_root")
        if not isinstance(sample_size, int) or sample_size < 1:
            raise PacingError("sampled mode requires a sample_size of at least 1")
        selected = sample_workloads(
            seed_root, list(accounting.workload_aggregates().keys()), sample_size
        )
        missing = [handle for handle in selected if handle not in (openings or {})]
        if missing:
            raise PacingError(f"sampled mode is missing openings for {missing}")
        subject["seedRoot"] = seed_root
        subject["sampleSize"] = strict_int(sample_size)
        subject["openings"] = _encode_openings(
            {handle: (openings or {})[handle] for handle in selected}
        )
    else:
        if not isinstance(external_proof, dict) or not external_proof.get("backend"):
            raise PacingError("external-proof mode requires a proof object naming a backend")
        subject["predicateProof"] = dict(external_proof)

    if accounting.records:
        if total_opening is None:
            handles = set(accounting.workload_aggregates())
            if not openings or not handles <= set(openings):
                raise PacingError(
                    "a total_opening is required when openings do not cover every workload"
                )
            total_opening = (
                sum(strict_int(openings[handle][0]) for handle in handles),
                pedersen.aggregate_blindings(strict_int(openings[handle][1]) for handle in handles),
            )
        magnitude, blinding = total_opening
        subject["totalOpening"] = {
            "magnitude": strict_int(magnitude),
            "blinding": pedersen.encode(strict_int(blinding)),
        }

    return base_credential(operator_signer, RESTRAINT_TYPE, subject, post_quantum=post_quantum)


def build_openings(
    accounting: PeriodAccounting, per_record: Dict[str, Tuple[int, int]]
) -> Dict[str, Tuple[int, int]]:
    """
    Aggregate per-record magnitudes and blindings into per-workload openings.

    The operator holds each device record's magnitude and blinding scalar. This
    sums them per workload so a single opening covers every record in that
    workload, which is what the ceiling predicate is evaluated over.

    Args:
        accounting: The operator's period view.
        per_record: ``{device_did: (magnitude, blinding)}`` for every record.
    """
    magnitudes: Dict[str, int] = {}
    blindings: Dict[str, List[int]] = {}
    for device_did, record in accounting.records.items():
        if device_did not in per_record:
            raise PacingError(f"missing magnitude and blinding for {device_did}")
        handle = subject_of(record).get("workload")
        if not isinstance(handle, str):
            raise PacingError("record has no workload handle")
        magnitude, blinding = per_record[device_did]
        magnitudes[handle] = magnitudes.get(handle, 0) + strict_int(magnitude)
        blindings.setdefault(handle, []).append(strict_int(blinding))
    return {
        handle: (magnitudes[handle], pedersen.aggregate_blindings(blindings[handle]))
        for handle in magnitudes
    }


def _encode_openings(openings: Dict[str, Tuple[int, int]]) -> List[Dict[str, Any]]:
    """Encode workload aggregate openings for the wire, in stable handle order."""
    encoded: List[Dict[str, Any]] = []
    for handle in sorted(openings):
        magnitude, blinding = openings[handle]
        encoded.append(
            {
                "workload": handle,
                "magnitude": strict_int(magnitude),
                "blinding": pedersen.encode(strict_int(blinding)),
            }
        )
    return encoded


def verify_restraint(
    attestation: Dict[str, Any],
    operator_public_key: Any,
    accounting: PeriodAccounting,
    *,
    policy: Optional[RestraintPolicy] = None,
    sample_seed: Optional[str] = None,
    log: Optional[_ordering.TrustedLog] = None,
    log_entries: Optional[Sequence[Any]] = None,
    device_public_keys: Optional[Dict[str, Any]] = None,
    mldsa_keys: Optional[Dict[str, Any]] = None,
    require_post_quantum: Optional[bool] = None,
) -> RestraintReasons:
    """
    Check a restraint attestation against an independently built period view.

    Returns the reasons the attestation fails. An empty result means the census
    was complete for the period, the period root matches, the mode, sample size,
    sample seed, proof backend, ceiling and quota meet the verifier's policy,
    the opened period total is within the quota, and the ceiling predicate
    holds under the attestation's mode.

    With ``log`` and ``log_entries``, the period view is built here from the
    verifier's own scan of its trusted log (:meth:`PeriodAccounting.from_log`),
    whatever the mode, and ``accounting`` supplies only the census and the
    period. Sampled mode with a verifier seed always needs that scan.

    Args:
        attestation: The operator's restraint attestation.
        operator_public_key: The operator's public key.
        accounting: The verifier's own view of the period, or, with a log scan,
            just its census and period.
        policy: The verifier's terms. Defaults to :data:`DEFAULT_POLICY`, which
            requires a sampled attestation to open every workload, refuses one
            whose seed the verifier did not supply and commit, and refuses every
            external-proof backend.
        sample_seed: The verifier's one-time seed for this period, which it
            committed with :func:`seed_commitment` before the period's first
            record and revealed only after its head was fixed. The commitment
            must be in the scan below every record of the period
            (``sample_seed_not_committed``, ``sample_seed_committed_late``), and
            the same seed must not have been committed for another period
            earlier in the log (``sample_seed_reused``). The verifier's reveal
            entry (:func:`seed_reveal`) must be in the scan above the commitment
            (``sample_seed_reveal_not_logged``), and every record and absence of
            the period must sit below it (``record_after_seed_reveal``), so the
            period is judged on the records logged before the seed was public.
            The sample is drawn from :func:`sample_seed_for` over the seed, the
            period and the period root of the scanned view, and the
            attestation's ``seedRoot`` must equal it.
        log: The verifier's trusted log, with a ``head`` that covers the
            verifier's reveal entry.
        log_entries: Every entry of the log from index 0, as the verifier read
            it. Its first ``treeSize`` entries must hash to the head's root
            (``log_scan_mismatch``), and each must be held in full: an entry held
            only by its digest, or as JSON text that is not canonical, refuses
            with ``log_scan_incomplete``. Without ``log`` and ``log_entries`` a
            verifier seed is refused with ``sample_seed_not_bound``.
        device_public_keys: With a log scan: map of each census device's DID to
            its public key, to verify the work records read from the log.

    Raises:
        PacingError: When ``sample_seed`` is not in the :func:`new_sample_seed`
            format, or a log scan is given without ``device_public_keys``.

    ``mldsa_keys`` maps each signer's DID to its ML-DSA public key, and a record
    from one of those DIDs needs both proofs. With no keys given, a record with
    the Ed25519 proof alone is checked by it, and the log says so.
    ``require_post_quantum=True`` refuses such a record.
    """
    proofs = Proofs(mldsa_keys, require_post_quantum)
    terms = policy or DEFAULT_POLICY
    if sample_seed is not None:
        _check_seed(sample_seed)
    reasons = RestraintReasons()
    refusal = proofs.refusal(attestation, operator_public_key, RESTRAINT_TYPE)
    if refusal is not None:
        return RestraintReasons([refusal])
    subject = subject_of(attestation)

    scan: Optional[_ordering.LogScan] = None
    view = accounting
    if log is not None and log_entries is not None:
        if device_public_keys is None:
            raise PacingError("reading the period from the log needs device_public_keys")
        scan, failure = _ordering.read_log(log, log_entries)
        if scan is None:
            return RestraintReasons([failure or _ordering.REASON_LOG_SCAN_MISMATCH])
        view = PeriodAccounting.from_log(
            accounting.census,
            accounting.period,
            scan,
            device_public_keys=device_public_keys,
            operator_public_key=operator_public_key,
            mldsa_keys=mldsa_keys,
            require_post_quantum=require_post_quantum,
        )

    if subject.get("censusCommitment") != view.census.commitment_digest:
        reasons.append(REASON_WRONG_CENSUS)
    if subject.get("period") != view.period:
        reasons.append(REASON_WRONG_PERIOD)
    if subject.get("periodRoot") != view.period_root():
        reasons.append(REASON_PERIOD_ROOT_MISMATCH)

    reasons.extend(view.completeness_reasons())
    reasons.extend(view.reasons)

    ceiling = subject.get("ceiling")
    quota = subject.get("quota")
    if not _is_count(ceiling) or not _is_count(quota):
        reasons.append(REASON_UNKNOWN_MODE)
        return reasons
    if terms.max_ceiling is not None and ceiling > terms.max_ceiling:
        reasons.append(REASON_CEILING_ABOVE_POLICY)
    if terms.max_quota is not None and quota > terms.max_quota:
        reasons.append(REASON_QUOTA_ABOVE_POLICY)

    mode = subject.get("disclosureMode")
    if mode not in KNOWN_MODES:
        reasons.append(REASON_UNKNOWN_MODE)
        return reasons
    if mode not in terms.allowed_modes:
        reasons.append(REASON_MODE_NOT_ALLOWED)
        return reasons

    aggregates = view.workload_aggregates()
    counts = view.workload_record_counts()

    reasons.extend(_verify_total(subject, view, quota))

    if mode == MODE_AGGREGATE_TOTAL:
        reasons.extend(_verify_openings(subject, aggregates, counts, ceiling, require_all=True))
    elif mode == MODE_SAMPLED:
        seed_root = subject.get("seedRoot")
        sample_size = subject.get("sampleSize")
        drawn_from: Optional[str] = None
        if sample_seed is not None:
            reasons.seed_basis = SEED_VERIFIER
            failure, derived = _committed_seed(sample_seed, view, scan)
            if failure is not None:
                if failure not in reasons:
                    reasons.append(failure)
            else:
                drawn_from = derived
                if seed_root != derived:
                    reasons.append(REASON_SEED_MISMATCH)
        elif terms.sample_seed is not None:
            reasons.append(REASON_SEED_STATIC)
        elif terms.allow_operator_seed:
            reasons.seed_basis = SEED_OPERATOR
            drawn_from = seed_root if isinstance(seed_root, str) and seed_root else None
        else:
            reasons.append(REASON_SEED_NOT_SUPPLIED)
        if drawn_from is None or not _is_count(sample_size):
            reasons.append(REASON_SAMPLE_MISMATCH)
        else:
            if sample_size < required_sample_size(terms, len(aggregates)):
                reasons.append(REASON_SAMPLE_TOO_SMALL)
            expected = sample_workloads(drawn_from, list(aggregates.keys()), sample_size)
            entries = subject.get("openings")
            if not isinstance(entries, list):
                entries = []
                reasons.append(REASON_BAD_OPENING)
            opened = sorted(
                str(entry.get("workload")) for entry in entries if isinstance(entry, dict)
            )
            if opened != expected:
                reasons.append(REASON_SAMPLE_MISMATCH)
            reasons.extend(
                _verify_openings(subject, aggregates, counts, ceiling, require_all=False)
            )
    else:
        proof = subject.get("predicateProof")
        name = (proof or {}).get("backend", "") if isinstance(proof, dict) else ""
        backend = _PROOF_BACKENDS.get(name) if isinstance(name, str) else None
        if not isinstance(name, str) or name not in terms.allowed_backends:
            reasons.append(REASON_BACKEND_NOT_ALLOWED)
        elif backend is None:
            reasons.append(REASON_NO_PROOF_BACKEND)
        else:
            params = {
                "aggregates": {k: pedersen.encode(v) for k, v in aggregates.items()},
                "ceiling": ceiling,
                "quota": quota,
            }
            try:
                accepted = bool(backend(dict(proof or {}), params))
            except Exception:
                accepted = False
            if not accepted:
                reasons.append(REASON_PROOF_REJECTED)

    return reasons


def _committed_seed(
    seed: str,
    view: PeriodAccounting,
    scan: Optional[_ordering.LogScan],
) -> Tuple[Optional[str], Optional[str]]:
    """
    Check the verifier's seed against its commitment and reveal in the scanned log.

    Returns ``(reason, None)`` when the seed cannot be used, else
    ``(None, derived_seed)``. The scan must hold every entry in full. The
    commitment for this period must sit below the period's first record, no
    commitment to the same seed for another period may sit below it, the
    reveal entry for this period must sit above it, and every record and
    absence of the period must sit below the reveal.
    """
    if scan is None:
        return REASON_SEED_NOT_BOUND, None
    if scan.opaque:
        return _ordering.REASON_LOG_SCAN_INCOMPLETE, None
    digest = seed_digest(seed)
    mine: Optional[int] = None
    revealed: Optional[int] = None
    others: List[int] = []
    for index, record in scan.records():
        if _is_seed_reveal(record):
            if revealed is None and record["period"] == view.period and record["seed"] == seed:
                revealed = index
            continue
        if not _is_seed_commitment(record) or record["seedDigest"] != digest:
            continue
        if record["period"] == view.period:
            if mine is None:
                mine = index
        else:
            others.append(index)
    if mine is None:
        return REASON_SEED_NOT_COMMITTED, None
    if any(index < mine for index in others):
        return REASON_SEED_REUSED, None
    first_record = view.first_record_index()
    if first_record is not None and mine >= first_record:
        return REASON_SEED_COMMITTED_LATE, None
    if revealed is None:
        return REASON_SEED_REVEAL_MISSING, None
    if revealed <= mine:
        return REASON_SEED_COMMITTED_LATE, None
    if view.last_record_index() is not None and view.last_record_index() >= revealed:
        return REASON_RECORD_AFTER_REVEAL, None
    derived = sample_seed_for(seed, period=view.period, period_root=view.period_root())
    return None, derived


def _verify_total(subject: Dict[str, Any], accounting: PeriodAccounting, quota: int) -> List[str]:
    """
    Check the quota by opening the period total commitment.

    The total commitment is rebuilt from the verifier's own view of the records,
    so the opened value is the sum of every committed record, whatever the
    disclosure mode opened for the ceiling.
    """
    count = accounting.total_record_count()
    if count == 0:
        return []
    entry = subject.get("totalOpening")
    if not isinstance(entry, dict):
        return [REASON_BAD_TOTAL_OPENING]
    magnitude = entry.get("magnitude")
    if not _is_count(magnitude):
        return [REASON_BAD_TOTAL_OPENING]
    try:
        scalar = pedersen.decode(str(entry.get("blinding")))
    except PacingError:
        return [REASON_BAD_TOTAL_OPENING]
    if not pedersen.verify_opening(
        accounting.total_commitment(), magnitude, scalar, record_count=count
    ):
        return [REASON_BAD_TOTAL_OPENING]
    return [REASON_QUOTA_EXCEEDED] if magnitude > quota else []


def _verify_openings(
    subject: Dict[str, Any],
    aggregates: Dict[str, int],
    counts: Dict[str, int],
    ceiling: int,
    *,
    require_all: bool,
) -> List[str]:
    """Check each disclosed workload aggregate opening against the ceiling."""
    reasons: List[str] = []
    entries = subject.get("openings")
    if not isinstance(entries, list):
        return [REASON_BAD_OPENING]
    seen = set()
    for entry in entries:
        if not isinstance(entry, dict):
            reasons.append(REASON_BAD_OPENING)
            continue
        handle = entry.get("workload")
        magnitude = entry.get("magnitude")
        blinding = entry.get("blinding")
        if not isinstance(handle, str) or handle not in aggregates or handle in seen:
            reasons.append(REASON_BAD_OPENING)
            continue
        if not _is_count(magnitude):
            reasons.append(REASON_BAD_OPENING)
            continue
        try:
            scalar = pedersen.decode(str(blinding))
        except PacingError:
            reasons.append(REASON_BAD_OPENING)
            continue
        if not pedersen.verify_opening(
            aggregates[handle], magnitude, scalar, record_count=counts.get(handle, 1)
        ):
            reasons.append(REASON_BAD_OPENING)
            continue
        if magnitude > ceiling:
            reasons.append(REASON_CEILING_EXCEEDED)
        seen.add(handle)
    if require_all and seen != set(aggregates):
        reasons.append(REASON_BAD_OPENING)
    return reasons
