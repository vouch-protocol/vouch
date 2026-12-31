"""
Immutable Red Line Commitment (PAD-131).

An operator's published safety thresholds are a document, and a document can be
edited. This module makes them an object whose history cannot be rewritten. Each
threshold is committed individually under its own blinding value, the
commitments accumulate into a counted tree, and the tree root is appended to an
append-only log before any measurement against it occurs.

Priority in time then rests on the log index rather than on the operator's clock
or its word, but only when the index is proven. The ``logIndex`` a record carries
is written by its signer, so the ordering checks here take a trusted log and
inclusion evidence (see ``ordering``) and compare the proven indices. Without a
trusted log they refuse, unless the caller opts in to the signers' own numbers
with ``allow_asserted_ordering=True``, and then the result says the ordering is
asserted.

Amendment stays possible, because a superseding commitment names the prior one,
and with proven indices a relaxed threshold shows up as an amendment ordered
after the result it was relaxed for. What is foreclosed is silent amendment.

Showing that a policy preceded a measurement is not enough on its own. An
operator could log a strict policy and a lax one before the measurement and
later show whichever suits the result. So the policy that governs a measurement
is the operator's latest policy in the log before that measurement, and
:func:`check_ordering` reads the verifier's own scan of the log (every entry
from index 0 up to the verifier's head, checked against the head's root), so
every entry between the shown policy and the measurement is in front of it.
Any policy signed with one of the operator's keys in that range, whatever DID
it names as issuer, supersedes the shown one, and the check refuses. Records are
placed by their signed form (``ordering.position_key``), so an unsigned draft
logged early never gives a policy an earlier place, and every form that does
give a place is counted. The scan must hold every entry before the measurement
in full: an entry held only by its digest refuses with ``log_scan_incomplete``.

Selective reveal keeps the mechanism usable when the thresholds are themselves
sensitive. One threshold can be opened while the rest stay closed, and the
published count establishes how many exist.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from vouch.accountability.transparency import inclusion_proof, verify_inclusion
from vouch.profiles.pacing import ordering as _ordering
from vouch.profiles.pacing._common import (
    PacingError,
    Proofs,
    ed25519_signed,
    base_credential,
    blinded_commitment,
    constant_time_eq,
    mb64,
    merkle_root,
    strict_float,
    strict_int,
    subject_of,
    unmb64,
)

POLICY_TYPE = "VouchThresholdPolicyCommitment"
MEASUREMENT_TYPE = "VouchMeasurementRecord"

OP_AT_LEAST = ">="
OP_AT_MOST = "<="
OP_ABOVE = ">"
OP_BELOW = "<"
KNOWN_OPERATORS = frozenset({OP_AT_LEAST, OP_AT_MOST, OP_ABOVE, OP_BELOW})

CONSEQUENCE_HALT = "halt"
CONSEQUENCE_NARROW = "narrow-deployment"
CONSEQUENCE_ESCALATE = "escalate"

REASON_INVALID_PROOF = "invalid_proof"
REASON_UNKNOWN_THRESHOLD = "unknown_threshold"
REASON_BAD_OPENING = "bad_threshold_opening"
REASON_INCLUSION_FAILED = "inclusion_proof_failed"
REASON_ORDER_VIOLATION = "policy_not_committed_before_measurement"
REASON_COUNT_MISMATCH = "threshold_count_mismatch"
REASON_CHAIN_BROKEN = "amendment_chain_broken"
REASON_HISTORY_MISSING = "policy_history_not_supplied"
REASON_HISTORY_INCOMPLETE = "policy_history_incomplete"
REASON_SUPERSEDED = "policy_superseded_before_measurement"
REASON_OPERATOR_MISMATCH = "policy_operator_mismatch"


@dataclass(frozen=True)
class Threshold:
    """One named red line: what is measured, the comparison, and what follows."""

    name: str
    measurement: str
    comparison: str
    value: float
    consequence: str

    def __post_init__(self) -> None:
        if not self.name or not self.measurement:
            raise PacingError("a threshold needs a name and a measurement reference")
        if self.comparison not in KNOWN_OPERATORS:
            raise PacingError(f"unknown comparison operator: {self.comparison!r}")

    def to_dict(self) -> Dict[str, Any]:
        """The threshold's canonical form, which is what gets committed."""
        return {
            "name": self.name,
            "measurement": self.measurement,
            "comparison": self.comparison,
            "value": strict_float(self.value),
            "consequence": self.consequence,
        }

    def crossed(self, measured: float) -> bool:
        """True if a measurement crosses this red line."""
        value = strict_float(self.value)
        if self.comparison == OP_AT_LEAST:
            return strict_float(measured) >= value
        if self.comparison == OP_AT_MOST:
            return strict_float(measured) <= value
        if self.comparison == OP_ABOVE:
            return strict_float(measured) > value
        return strict_float(measured) < value


@dataclass
class PolicyCommitment:
    """
    A committed threshold set, held by the operator.

    The leaves are ordered by threshold name so the root is reproducible, and the
    blinding values stay with the operator until a threshold is opened.
    """

    thresholds: Tuple[Threshold, ...]
    blindings: Dict[str, bytes] = field(default_factory=dict)

    @property
    def names(self) -> List[str]:
        """Threshold names in committed order."""
        return sorted(threshold.name for threshold in self.thresholds)

    def _ordered(self) -> List[Threshold]:
        return sorted(self.thresholds, key=lambda threshold: threshold.name)

    def leaf(self, name: str) -> bytes:
        """The committed leaf value for one threshold."""
        for threshold in self._ordered():
            if threshold.name == name:
                return unmb64(
                    blinded_commitment(threshold.to_dict(), self.blindings[name], new=True)
                )
        raise PacingError(f"unknown threshold: {name!r}")

    def leaves(self) -> List[bytes]:
        """Every committed leaf, in committed order."""
        return [self.leaf(threshold.name) for threshold in self._ordered()]

    @property
    def root(self) -> str:
        """The policy commitment root."""
        return mb64(merkle_root(self.leaves()))

    @property
    def cardinality(self) -> int:
        """How many thresholds the committed set contains."""
        return len(self.thresholds)

    def index_of(self, name: str) -> int:
        """The committed position of a named threshold."""
        for position, threshold in enumerate(self._ordered()):
            if threshold.name == name:
                return position
        raise PacingError(f"unknown threshold: {name!r}")


def commit_policy(
    thresholds: Sequence[Threshold], blindings: Optional[Dict[str, bytes]] = None
) -> PolicyCommitment:
    """Commit a threshold set, drawing a fresh blinding value for each threshold."""
    if not thresholds:
        raise PacingError("a policy must contain at least one threshold")
    names = [threshold.name for threshold in thresholds]
    if len(set(names)) != len(names):
        raise PacingError("threshold names must be distinct")
    chosen = dict(blindings or {})
    for name in names:
        chosen.setdefault(name, secrets.token_bytes(32))
    return PolicyCommitment(thresholds=tuple(thresholds), blindings=chosen)


def publish_policy(
    signer: Any,
    commitment: PolicyCommitment,
    *,
    log_index: Optional[int] = None,
    supersedes: Optional[str] = None,
    supersedes_index: Optional[int] = None,
    post_quantum: bool = False,
) -> Dict[str, Any]:
    """
    Publish the policy commitment, without disclosing any threshold.

    Args:
        signer: The operator's ``Signer``.
        commitment: The committed threshold set.
        log_index: The append-only log index this commitment occupies.
        supersedes: The root of the commitment this one replaces.
        supersedes_index: That commitment's log index.

    With ``post_quantum=True`` the record gets two proofs, Ed25519 and ML-DSA,
    and a signer with no ML-DSA key is refused. By default the Ed25519 key
    signs alone.
    """
    subject: Dict[str, Any] = {
        "id": commitment.root,
        "operator": signer.get_did(),
        "root": commitment.root,
        "cardinality": commitment.cardinality,
    }
    if log_index is not None:
        subject["logIndex"] = strict_int(log_index)
    if supersedes:
        subject["supersedes"] = supersedes
        if supersedes_index is not None:
            subject["supersedesLogIndex"] = strict_int(supersedes_index)
    return base_credential(signer, POLICY_TYPE, subject, post_quantum=post_quantum)


def measurement_record(
    signer: Any,
    *,
    measurement: str,
    value: float,
    subject_of_measurement: str,
    log_index: Optional[int] = None,
    post_quantum: bool = False,
) -> Dict[str, Any]:
    """An independently signed evaluation result, appended to the same log.

    With ``post_quantum=True`` the record gets two proofs, Ed25519 and ML-DSA,
    and a signer with no ML-DSA key is refused. By default the Ed25519 key
    signs alone.
    """
    subject: Dict[str, Any] = {
        "id": subject_of_measurement,
        "evaluator": signer.get_did(),
        "measurement": measurement,
        "value": strict_float(value),
    }
    if log_index is not None:
        subject["logIndex"] = strict_int(log_index)
    return base_credential(signer, MEASUREMENT_TYPE, subject, post_quantum=post_quantum)


def open_threshold(commitment: PolicyCommitment, name: str) -> Dict[str, Any]:
    """
    Selectively open one threshold, leaving the rest closed.

    The reveal carries the threshold's canonical form, its blinding value, its
    committed position, and an inclusion proof against the published root.
    """
    threshold = next((t for t in commitment.thresholds if t.name == name), None)
    if threshold is None:
        raise PacingError(f"unknown threshold: {name!r}")
    index = commitment.index_of(name)
    path = inclusion_proof(index, commitment.leaves())
    return {
        "threshold": threshold.to_dict(),
        "blinding": mb64(commitment.blindings[name]),
        "index": index,
        "treeSize": commitment.cardinality,
        "inclusionProof": [mb64(step) for step in path],
        "root": commitment.root,
    }


def verify_open(
    reveal: Dict[str, Any],
    policy_credential: Dict[str, Any],
    operator_public_key: Any,
    *,
    mldsa_keys: Optional[Dict[str, Any]] = None,
    require_post_quantum: Optional[bool] = None,
) -> List[str]:
    """
    Check a selectively opened threshold against the published commitment.

    Returns the reasons the reveal fails. An empty list means the opened
    threshold really is one of the committed set, at the position claimed, under
    the published root.

    ``mldsa_keys`` maps each signer's DID to its ML-DSA public key, and a record
    from one of those DIDs needs both proofs. With no keys given, a record with
    the Ed25519 proof alone is checked by it, and the log says so.
    ``require_post_quantum=True`` refuses such a record.
    """
    proofs = Proofs(mldsa_keys, require_post_quantum)
    refusal = proofs.refusal(policy_credential, operator_public_key, POLICY_TYPE)
    if refusal is not None:
        return [refusal]
    subject = subject_of(policy_credential)
    root = subject.get("root")
    cardinality = subject.get("cardinality")

    threshold = reveal.get("threshold")
    blinding = reveal.get("blinding")
    index = reveal.get("index")
    tree_size = reveal.get("treeSize")
    path = reveal.get("inclusionProof")
    if not isinstance(threshold, dict) or not isinstance(path, list):
        return [REASON_BAD_OPENING]
    if not isinstance(index, int) or not isinstance(tree_size, int):
        return [REASON_BAD_OPENING]
    if tree_size != cardinality:
        return [REASON_COUNT_MISMATCH]

    try:
        leaf = unmb64(blinded_commitment(threshold, unmb64(str(blinding))))
        steps = [unmb64(str(step)) for step in path]
        expected_root = unmb64(str(root))
    except PacingError:
        return [REASON_BAD_OPENING]

    if not verify_inclusion(leaf, index, tree_size, steps, expected_root):
        return [REASON_INCLUSION_FAILED]
    if not constant_time_eq(str(reveal.get("root")), str(root)):
        return [REASON_BAD_OPENING]
    return []


def _position(
    record: Dict[str, Any],
    evidence: Any,
    log: Optional[_ordering.TrustedLog],
) -> Tuple[Optional[int], Optional[str]]:
    """
    A record's log index: proven when a log is given, else as written.

    ``evidence`` is one evidence object or a list of them. A record appended
    more than once is placed at its lowest proven index, where it first
    appeared.
    """
    subject = record.get("credentialSubject") or {}
    if log is None:
        return _ordering.asserted_index(subject), None
    position = _ordering.prove_position(record, evidence, log)
    if position is None:
        return None, _ordering.REASON_LOG_EVIDENCE_INVALID
    if _ordering.claimed_index_conflicts(subject, position.index):
        return None, _ordering.REASON_LOG_INDEX_MISMATCH
    return position.index, None


def _operator_keys(operator_public_key: Any, operator_public_keys: Any) -> List[Any]:
    """Every key the verifier accepts for the operator, the one-key shorthand first."""
    keys: List[Any] = []
    if operator_public_key is not None:
        keys.append(operator_public_key)
    if operator_public_keys is not None:
        if isinstance(operator_public_keys, (str, bytes, dict)):
            raise PacingError("operator_public_keys must be a list of keys")
        keys.extend(key for key in operator_public_keys if key is not None)
    return keys


def _is_operator_policy(entry: Any, operator_keys: Sequence[Any]) -> bool:
    """
    True when a log entry is a policy commitment signed with any of the operator's keys.

    The entry is read in its signed form (``ordering.signed_form``), so a policy
    logged with a proof ``@context`` equal to the document's counts like the
    same policy logged without it: both give the policy its place in the log.
    Such an entry can only show a newer policy, so the Ed25519 signature is
    enough for it to count.
    """
    record = _ordering.as_record(entry)
    if record is None:
        return False
    record = _ordering.signed_form(record)
    return any(ed25519_signed(record, key, POLICY_TYPE) for key in operator_keys)


def _check_asserted_history(
    policy_credential: Dict[str, Any],
    policy_index: int,
    measurement_index: int,
    operator_keys: Sequence[Any],
    policy_history: List[Any],
) -> Optional[str]:
    """
    Without a trusted log: the reason an operator policy in the history sits between.

    The signers' own ``logIndex`` values are read from the operator policies in
    the history, so this holds only as far as those numbers do.
    """
    shown = _ordering.content_key(policy_credential)
    for entry in policy_history:
        record = _ordering.as_record(entry)
        if record is None or not _is_operator_policy(record, operator_keys):
            continue
        if _ordering.content_key(record) == shown:
            continue
        index = _ordering.asserted_index(record.get("credentialSubject") or {})
        if index is None:
            return _ordering.REASON_ORDERING_UNPROVEN
        if policy_index < index < measurement_index:
            return REASON_SUPERSEDED
    return None


def _check_scanned_history(
    policy_credential: Dict[str, Any],
    policy_index: int,
    measurement_index: int,
    operator_keys: Sequence[Any],
    scan: _ordering.LogScan,
) -> Optional[str]:
    """
    With the verifier's own scan: the reason the shown policy is not the latest.

    Every entry strictly between the shown policy's first index and the
    measurement's is read from the scan. An operator policy among them whose
    signed form first appears after the shown policy supersedes it. The shown
    policy's own content (in any form, or signed again), or an older policy
    appended again, does not.
    """
    shown = _ordering.content_key(policy_credential)
    for index in range(policy_index + 1, measurement_index):
        record = _ordering.as_record(scan.entries[index])
        if record is None or not _is_operator_policy(record, operator_keys):
            continue
        key = _ordering.content_key(record)
        if key is None or key == shown:
            continue
        first = scan.first_index(record)
        if first is not None and first > policy_index:
            return REASON_SUPERSEDED
    return None


def check_ordering(
    policy_credential: Dict[str, Any],
    measurement: Dict[str, Any],
    operator_public_key: Any,
    evaluator_public_key: Any,
    *,
    log: Optional[_ordering.TrustedLog] = None,
    log_entries: Optional[Sequence[Any]] = None,
    policy_history: Optional[Sequence[Any]] = None,
    operator_did: Optional[str] = None,
    operator_public_keys: Optional[Sequence[Any]] = None,
    allow_asserted_ordering: bool = False,
    mldsa_keys: Optional[Dict[str, Any]] = None,
    require_post_quantum: Optional[bool] = None,
) -> _ordering.Reasons:
    """
    Confirm the policy is the one that governed the measurement.

    Two things must hold. The policy was committed before the measurement was
    recorded, and it is the operator's latest policy in the log before the
    measurement. The second rule stops an operator from logging a strict policy
    and a lax one before a measurement and then showing whichever one suits the
    result.

    With a trusted ``log``, the check reads the verifier's own scan of it
    (``log_entries``): every entry from index 0 up to the verifier's head, which
    must hash to that head's root. The policy and the measurement are placed at
    the first index of their signed form in the scan (``ordering.position_key``:
    an unsigned draft never places a record), and every entry between them is
    read from the scan. Every entry before the measurement must be held in full:
    one held only by its digest, or as JSON text that is not canonical, could be
    a policy or an earlier copy of the measurement, so the check refuses with
    ``log_scan_incomplete``. Without a log the check refuses with ``ordering_not_proven``, unless
    ``allow_asserted_ordering`` is True, in which case the signers' own
    ``logIndex`` values are compared and the result's ``ordering`` is
    ``"asserted"``.

    Args:
        policy_credential: The policy commitment the operator shows.
        measurement: The evaluator's measurement record.
        operator_public_key: The operator's public key. A shorthand for a
            one-key ``operator_public_keys``; pass None when you pass the list.
        evaluator_public_key: The evaluator's public key.
        log: The verifier's trusted log, with its own ``head``
            (``trusted_head_missing`` or ``trusted_head_empty`` otherwise).
        log_entries: With ``log``: every entry of the log from index 0, in
            order, as the verifier read it (records, plain strings, or 32-byte
            digests of entries it holds only by digest). Required with a log
            (``log_scan_not_supplied``), and refused with ``log_scan_mismatch``
            when the first ``treeSize`` entries do not hash to the head's root.
            A policy or measurement not in the scan refuses with
            ``log_inclusion_not_proven``. An operator policy logged between them
            refuses with ``policy_superseded_before_measurement``. An entry
            below the measurement that the verifier holds only by digest
            refuses with ``log_scan_incomplete``.
        policy_history: Without a log only: the log entries the verifier read
            between the shown policy and the measurement. Required in asserted
            mode (``policy_history_not_supplied`` when missing, empty or not a
            list). An operator policy in it whose written ``logIndex`` falls
            between the two refuses the check.
        operator_did: The operator's DID, as the verifier knows it. When given,
            the shown policy's issuer and its ``operator`` field must equal it
            (``policy_operator_mismatch`` otherwise).
        operator_public_keys: Every key that is valid for the operator's DID
            over the period. The shown policy must verify under one of them,
            and a policy signed with any of them, under whatever issuer DID,
            supersedes the shown one.
        allow_asserted_ordering: Accept the signers' own ``logIndex`` values
            when no trusted log is given.

    Raises:
        PacingError: When no operator key is given, or ``operator_public_keys``
            is not a list of keys.

    ``mldsa_keys`` maps each signer's DID to its ML-DSA public key, and a record
    from one of those DIDs needs both proofs. With no keys given, a record with
    the Ed25519 proof alone is checked by it, and the log says so.
    ``require_post_quantum=True`` refuses such a record.
    """
    proofs = Proofs(mldsa_keys, require_post_quantum)
    operator_keys = _operator_keys(operator_public_key, operator_public_keys)
    if not operator_keys:
        raise PacingError("check_ordering needs at least one operator key")
    refusal: Optional[str] = REASON_INVALID_PROOF
    for key in operator_keys:
        refusal = proofs.refusal(policy_credential, key, POLICY_TYPE)
        if refusal != REASON_INVALID_PROOF:
            break
    if refusal is None:
        refusal = proofs.refusal(measurement, evaluator_public_key, MEASUREMENT_TYPE)
    if refusal is not None:
        return _ordering.Reasons([refusal])
    if operator_did is not None:
        if (
            not isinstance(operator_did, str)
            or policy_credential.get("issuer") != operator_did
            or subject_of(policy_credential).get("operator", operator_did) != operator_did
        ):
            return _ordering.Reasons([REASON_OPERATOR_MISMATCH])
    if log is None and not allow_asserted_ordering:
        return _ordering.Reasons([_ordering.REASON_ORDERING_UNPROVEN])

    if log is not None:
        mode = _ordering.ORDERING_PROVEN
        scan, failure = _ordering.read_log(log, log_entries)
        if scan is None:
            return _ordering.Reasons([failure or _ordering.REASON_LOG_SCAN_MISSING], mode)
        indexes: List[int] = []
        for record in (policy_credential, measurement):
            index = scan.first_index(record)
            if index is None:
                return _ordering.Reasons([_ordering.REASON_LOG_EVIDENCE_INVALID], mode)
            if _ordering.claimed_index_conflicts(record.get("credentialSubject") or {}, index):
                return _ordering.Reasons([_ordering.REASON_LOG_INDEX_MISMATCH], mode)
            indexes.append(index)
        policy_index, measurement_index = indexes
        if scan.opaque_below(measurement_index):
            return _ordering.Reasons([_ordering.REASON_LOG_SCAN_INCOMPLETE], mode)
        if policy_index >= measurement_index:
            return _ordering.Reasons([REASON_ORDER_VIOLATION], mode)
        failure = _check_scanned_history(
            policy_credential, policy_index, measurement_index, operator_keys, scan
        )
        return _ordering.Reasons([failure] if failure else [], mode)

    mode = _ordering.ORDERING_ASSERTED
    asserted_policy = _ordering.asserted_index(policy_credential.get("credentialSubject") or {})
    asserted_measurement = _ordering.asserted_index(measurement.get("credentialSubject") or {})
    if asserted_policy is None or asserted_measurement is None:
        return _ordering.Reasons([REASON_ORDER_VIOLATION], mode)
    if asserted_policy >= asserted_measurement:
        return _ordering.Reasons([REASON_ORDER_VIOLATION], mode)
    if not isinstance(policy_history, list) or not policy_history:
        return _ordering.Reasons([REASON_HISTORY_MISSING], mode)
    failure = _check_asserted_history(
        policy_credential, asserted_policy, asserted_measurement, operator_keys, policy_history
    )
    return _ordering.Reasons([failure] if failure else [], mode)


def verify_amendment_chain(
    credentials: Sequence[Dict[str, Any]],
    operator_public_key: Any,
    *,
    log: Optional[_ordering.TrustedLog] = None,
    evidence: Optional[Dict[str, Any]] = None,
    allow_asserted_ordering: bool = False,
    mldsa_keys: Optional[Dict[str, Any]] = None,
    require_post_quantum: Optional[bool] = None,
) -> _ordering.Reasons:
    """
    Walk a policy's version chain from oldest to newest.

    Each superseding commitment must name the prior one's root and sit at a
    strictly higher log index, so a version cannot be inserted, removed, or
    reordered without breaking the chain.

    The index comparison is an ordering decision. With a trusted ``log`` (and
    its ``head``) the indices are proven from ``evidence``, a map from each
    credential's content (``ordering.evidence_key(credential)``) to its
    inclusion evidence, or to a list of evidence when it sits at several
    indexes; the lowest proven index counts. Without one a chain of more than
    one version gets ``ordering_not_proven``, unless ``allow_asserted_ordering``
    is True.

    ``mldsa_keys`` maps each signer's DID to its ML-DSA public key, and a record
    from one of those DIDs needs both proofs. With no keys given, a record with
    the Ed25519 proof alone is checked by it, and the log says so.
    ``require_post_quantum=True`` refuses such a record.
    """
    proofs = Proofs(mldsa_keys, require_post_quantum)
    asserted = log is None
    mode = _ordering.ORDERING_ASSERTED if asserted else _ordering.ORDERING_PROVEN
    reasons = _ordering.Reasons([], mode)
    if asserted and not allow_asserted_ordering and len(credentials) > 1:
        reasons.append(_ordering.REASON_ORDERING_UNPROVEN)
        check_indices = False
    elif not asserted and log.head_failure() is not None:
        reasons.append(log.head_failure() or _ordering.REASON_TRUSTED_HEAD_MISSING)
        check_indices = False
    else:
        check_indices = True

    previous: Optional[Dict[str, Any]] = None
    previous_index: Optional[int] = None
    for credential in credentials:
        refusal = proofs.refusal(credential, operator_public_key, POLICY_TYPE)
        if refusal is not None:
            reasons.append(refusal)
            continue
        subject = subject_of(credential)
        current_index: Optional[int] = None
        if check_indices:
            current_index, failure = _position(
                credential, _ordering.evidence_for(evidence, credential), log
            )
            if failure is not None:
                reasons.append(failure)
        if previous is not None:
            previous_subject = subject_of(previous)
            if subject.get("supersedes") != previous_subject.get("root"):
                reasons.append(REASON_CHAIN_BROKEN)
            if check_indices:
                if (
                    current_index is None
                    or previous_index is None
                    or current_index <= previous_index
                ):
                    reasons.append(REASON_CHAIN_BROKEN)
                elif "supersedesLogIndex" in subject and (
                    _ordering.asserted_index(subject, "supersedesLogIndex") != previous_index
                ):
                    reasons.append(REASON_CHAIN_BROKEN)
        previous = credential
        previous_index = current_index
    return reasons


def threshold_from_dict(value: Dict[str, Any]) -> Threshold:
    """Rebuild a Threshold from its canonical form."""
    try:
        return Threshold(
            name=str(value["name"]),
            measurement=str(value["measurement"]),
            comparison=str(value["comparison"]),
            value=strict_float(value["value"]),
            consequence=str(value["consequence"]),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise PacingError("malformed threshold object") from exc
