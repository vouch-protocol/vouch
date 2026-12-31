"""
Pre-Registered Development Step (PAD-127).

Before a high-consequence step runs, the operator commits to one digest set that
fixes both the step's configuration and the evaluation plan by which the step
will be judged. The registration is published to an append-only log, a mandatory
challenge window elapses, externally named objection authorities may register a
binding objection, and only then does an execution credential become issuable.

The scheduler is the enforcement point. It recomputes the configuration digest
from the workload actually submitted and admits it only against a valid
post-window execution credential naming that digest, so the commitment is
coupled to the grant of the resource rather than to a policy document.

Fixing the evaluation plan before results exist is the same discipline that
pre-registration brought to experimental trials, enforced here by a digest.

The window must start when the registration became public, and the operator
writes ``opensAt`` and the proof date itself, so neither can start it alone. The
scheduler starts the window at the latest of ``opensAt``, the proof date, and a
time it can trust: the timestamp of a Signed Tree Head that proves the
registration is in a trusted log, or the scheduler's own first-seen time. With
neither, admission is refused unless the caller opts in to the operator's own
dates with ``allow_asserted_ordering=True``, and the decision then says the
ordering is asserted. A scheduler may also require a longer window than the
registration declares.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Sequence

from vouch import timefmt
from vouch.profiles.pacing import ordering as _ordering
from vouch.profiles.pacing._common import (
    PacingError,
    Proofs,
    ed25519_signed,
    base_credential,
    content_digest_of,
    digest_of,
    iso,
    parse_iso,
    strict_int,
    subject_of,
)

REGISTRATION_TYPE = "VouchStepRegistrationCredential"
OBJECTION_TYPE = "VouchStepObjectionCredential"
EXECUTION_TYPE = "VouchStepExecutionCredential"
RESULTS_TYPE = "VouchStepResultsCredential"

DIGEST_ALGORITHM = "sha-256-jcs"

REASON_INVALID_PROOF = "invalid_proof"
REASON_NOT_EXECUTION = "not_an_execution_credential"
REASON_REGISTRATION_MISMATCH = "registration_mismatch"
REASON_CONFIG_MISMATCH = "configuration_digest_mismatch"
REASON_WINDOW_NOT_ELAPSED = "challenge_window_not_elapsed"
REASON_OBJECTED = "objection_in_force"
REASON_UNAUTHORIZED_OBJECTOR = "unauthorized_objector"
REASON_UNAUTHORIZED_EXECUTOR = "unauthorized_executor"
REASON_LOG_ORDER = "registration_not_ordered_before_window"
REASON_EVAL_ADDED = "evaluation_not_in_plan"
REASON_EVAL_OMITTED = "planned_evaluation_omitted"
REASON_SUPERSEDED = "registration_superseded"
REASON_PLAN_MISMATCH = "evaluation_plan_digest_mismatch"
REASON_ORDERING_UNPROVEN = _ordering.REASON_ORDERING_UNPROVEN
REASON_LOG_EVIDENCE_INVALID = _ordering.REASON_LOG_EVIDENCE_INVALID
REASON_MALFORMED_WINDOW = "malformed_challenge_window"


def configuration_digest(configuration: Dict[str, Any]) -> str:
    """Canonical digest fixing the step's configuration."""
    if not isinstance(configuration, dict) or not configuration:
        raise PacingError("configuration must be a non-empty JSON object")
    return digest_of(configuration)


def evaluation_plan_digest(evaluation_plan: Dict[str, Any]) -> str:
    """Canonical digest fixing the step's evaluation plan."""
    if not isinstance(evaluation_plan, dict) or not evaluation_plan.get("evaluations"):
        raise PacingError("evaluation_plan must name at least one evaluation")
    return digest_of(evaluation_plan)


def register_step(
    signer: Any,
    *,
    step_id: str,
    configuration: Dict[str, Any],
    evaluation_plan: Dict[str, Any],
    min_seconds: int,
    objection_authorities: Sequence[str],
    opens_at: Optional[datetime] = None,
    supersedes: Optional[str] = None,
    log_reference: Optional[Dict[str, Any]] = None,
    post_quantum: bool = False,
) -> Dict[str, Any]:
    """
    Register a step before it begins.

    Args:
        signer: The operator's ``Signer``.
        step_id: A stable identifier for the step.
        configuration: The canonical configuration object being fixed.
        evaluation_plan: The canonical evaluation plan being fixed, which must
            name at least one evaluation.
        min_seconds: The mandatory challenge window, which must be positive.
        objection_authorities: Identifiers permitted to object, normally external
            to the operator.
        opens_at: When the window opens. Defaults to now.
        supersedes: The digest of a registration this one replaces.
        log_reference: Where the registration is published, carried opaquely.

    With ``post_quantum=True`` the record gets two proofs, Ed25519 and ML-DSA,
    and a signer with no ML-DSA key is refused. By default the Ed25519 key
    signs alone.
    """
    if min_seconds <= 0:
        raise PacingError("a pre-registered step requires a positive challenge window")
    if not objection_authorities:
        raise PacingError("at least one objection authority must be named")
    opened = timefmt.resolve_now(opens_at, "opens_at")
    subject: Dict[str, Any] = {
        "id": step_id,
        "operator": signer.get_did(),
        "configuration": dict(configuration),
        "evaluationPlan": dict(evaluation_plan),
        "configurationDigest": {
            "algorithm": DIGEST_ALGORITHM,
            "digest": configuration_digest(configuration),
        },
        "evaluationPlanDigest": {
            "algorithm": DIGEST_ALGORITHM,
            "digest": evaluation_plan_digest(evaluation_plan),
        },
        "challengeWindow": {
            "minSeconds": strict_int(min_seconds),
            "opensAt": iso(opened),
            "objectionAuthorities": list(objection_authorities),
        },
    }
    if supersedes:
        subject["supersedes"] = supersedes
    if log_reference:
        subject["logReference"] = dict(log_reference)
    return base_credential(
        signer, REGISTRATION_TYPE, subject, valid_from=opened, post_quantum=post_quantum
    )


def registration_digest(registration: Dict[str, Any]) -> str:
    """
    The digest that execution, objection and results credentials bind to.

    It is the multibase SHA-256 of the registration's canonical JSON without its
    proof, so the same signed registration shown with or without a proof
    ``@context`` has one digest, and an objection to one form is an objection
    to every form.
    """
    return content_digest_of(registration)


def object_to_step(
    objector_signer: Any,
    *,
    registration: Dict[str, Any],
    reason_code: str,
    statement: str = "",
    post_quantum: bool = False,
) -> Dict[str, Any]:
    """Issue a binding objection against a registered step during its window.

    With ``post_quantum=True`` the record gets two proofs, Ed25519 and ML-DSA,
    and a signer with no ML-DSA key is refused. By default the Ed25519 key
    signs alone.
    """
    if not reason_code or not isinstance(reason_code, str):
        raise PacingError("reason_code is required")
    subject: Dict[str, Any] = {
        "id": registration_digest(registration),
        "objector": objector_signer.get_did(),
        "step": subject_of(registration).get("id"),
        "reasonCode": reason_code,
    }
    if statement:
        subject["statement"] = statement
    return base_credential(objector_signer, OBJECTION_TYPE, subject, post_quantum=post_quantum)


def issue_execution(
    signer: Any,
    *,
    registration: Dict[str, Any],
    log_index: Optional[int] = None,
    log_tree_size: Optional[int] = None,
    inclusion_proof: Optional[Sequence[str]] = None,
    issued_at: Optional[datetime] = None,
    post_quantum: bool = False,
) -> Dict[str, Any]:
    """
    Issue the execution credential once the window has closed without objection.

    The credential repeats the configuration digest so the scheduler can compare
    it against the workload it is asked to admit, and carries the registration's
    position in the log so the ordering is checkable.

    With ``post_quantum=True`` the record gets two proofs, Ed25519 and ML-DSA,
    and a signer with no ML-DSA key is refused. By default the Ed25519 key
    signs alone.
    """
    reg_subject = subject_of(registration)
    subject: Dict[str, Any] = {
        "id": reg_subject.get("id"),
        "operator": signer.get_did(),
        "registration": registration_digest(registration),
        "configurationDigest": dict(reg_subject.get("configurationDigest") or {}),
        "evaluationPlanDigest": dict(reg_subject.get("evaluationPlanDigest") or {}),
    }
    if log_index is not None:
        subject["registrationLogIndex"] = strict_int(log_index)
    if log_tree_size is not None:
        subject["registrationLogTreeSize"] = strict_int(log_tree_size)
    if inclusion_proof is not None:
        subject["registrationInclusionProof"] = list(inclusion_proof)
    return base_credential(
        signer, EXECUTION_TYPE, subject, valid_from=issued_at, post_quantum=post_quantum
    )


def window_closes_at(registration: Dict[str, Any]) -> datetime:
    """
    When the registration's challenge window closes by its own declared dates.

    This uses the operator's ``opensAt`` and is for the operator's planning. The
    scheduler's decision uses :func:`decide_admission`, which never starts the
    window from ``opensAt`` alone.
    """
    window = subject_of(registration).get("challengeWindow") or {}
    opened = parse_iso(str(window.get("opensAt")))
    return opened + timedelta(seconds=strict_int(window.get("minSeconds", 0)))


@dataclass(frozen=True)
class AdmissionDecision:
    """
    The scheduler's decision, with the basis for the window's start.

    Attributes:
        admitted: True when the workload may run.
        reason: Why it may not run, or None when admitted.
        ordering: How the window's start was established: ``"proven"`` (log
            inclusion), ``"observed"`` (the scheduler's first-seen time), or
            ``"asserted"`` (the operator's own dates, under
            ``allow_asserted_ordering``). None when the decision never got that far.
        window_opens_at: When the scheduler started the window.
        window_closes_at: When the window closes for this scheduler.
    """

    admitted: bool
    reason: Optional[str]
    ordering: Optional[str] = None
    window_opens_at: Optional[datetime] = None
    window_closes_at: Optional[datetime] = None


def _refuse(reason: str, ordering: Optional[str] = None) -> AdmissionDecision:
    return AdmissionDecision(False, reason, ordering)


# A value with no exact JSON form (a NaN, a whole number past 64 bits, an
# object that is not JSON) gets a refusal reason here, never an exception.
_NO_DIGEST = (PacingError, TypeError, ValueError, RecursionError)


def _plan_digests_hold(subject: Dict[str, Any]) -> Optional[str]:
    """Recompute both digests from the registration's cleartext."""
    try:
        configuration = configuration_digest(subject.get("configuration") or {})
    except _NO_DIGEST:
        return REASON_CONFIG_MISMATCH
    try:
        plan = evaluation_plan_digest(subject.get("evaluationPlan") or {})
    except _NO_DIGEST:
        return REASON_PLAN_MISMATCH
    config_block = subject.get("configurationDigest") or {}
    plan_block = subject.get("evaluationPlanDigest") or {}
    if not isinstance(config_block, dict) or not isinstance(plan_block, dict):
        return REASON_CONFIG_MISMATCH
    if config_block.get("algorithm") != DIGEST_ALGORITHM:
        return REASON_CONFIG_MISMATCH
    if config_block.get("digest") != configuration:
        return REASON_CONFIG_MISMATCH
    if plan_block.get("algorithm") != DIGEST_ALGORITHM or plan_block.get("digest") != plan:
        return REASON_PLAN_MISMATCH
    return None


def _signed_at(record: Dict[str, Any]) -> datetime:
    """When a record was signed: its proof's ``created``, or the latest of a set."""
    proof = record.get("proof")
    proofs = proof if isinstance(proof, list) else [proof or {}]
    return max(parse_iso(str(item.get("created"))) for item in proofs)


def decide_admission(
    execution: Dict[str, Any],
    registration: Dict[str, Any],
    submitted_configuration: Dict[str, Any],
    operator_public_key: Any,
    *,
    objections: Optional[Sequence[Dict[str, Any]]] = None,
    objection_public_keys: Optional[Dict[str, Any]] = None,
    now: Optional[datetime] = None,
    superseded_by: Optional[str] = None,
    log: Optional[_ordering.TrustedLog] = None,
    registration_evidence: Optional[Dict[str, Any]] = None,
    first_seen: Optional[datetime] = None,
    min_window_seconds: int = 0,
    allow_asserted_ordering: bool = False,
    mldsa_keys: Optional[Dict[str, Any]] = None,
    require_post_quantum: Optional[bool] = None,
) -> AdmissionDecision:
    """
    The scheduler's decision, with the basis it rests on.

    The configuration digest is recomputed from the workload actually submitted,
    and both registered digests are recomputed from the registration's own
    cleartext, so a workload or plan that differs from the registered one is
    refused even when the execution credential itself is valid.

    Args:
        execution: The execution credential.
        registration: The registration credential.
        submitted_configuration: The configuration the scheduler is asked to run.
        operator_public_key: The operator's public key.
        objections: Objection credentials to consider.
        objection_public_keys: Map of objector DID to public key.
        now: The scheduler's current time. Defaults to now.
        superseded_by: Set when a later registration replaces this one.
        log: The scheduler's trusted log, with its own ``head``
            (``trusted_head_missing`` otherwise). With ``registration_evidence``
            the window starts no earlier than the tree head that proves
            inclusion.
        registration_evidence: Inclusion evidence for the registration, or a
            list of evidence when it sits at several indexes, in any form (the
            lowest proven index counts).
        first_seen: When the scheduler itself first saw the registration.
        min_window_seconds: The scheduler's own minimum window. The longer of
            this and the registration's ``minSeconds`` applies.
        allow_asserted_ordering: With no log and no ``first_seen``, start the
            window from the operator's own dates. The decision's ``ordering`` is
            then ``"asserted"``.

    ``mldsa_keys`` maps each signer's DID to its ML-DSA public key, and a record
    from one of those DIDs needs both proofs. With no keys given, a record with
    the Ed25519 proof alone is checked by it, and the log says so.
    ``require_post_quantum=True`` refuses such a record.
    """
    proofs = Proofs(mldsa_keys, require_post_quantum)
    for record, kind in ((registration, REGISTRATION_TYPE), (execution, EXECUTION_TYPE)):
        refusal = proofs.refusal(record, operator_public_key, kind)
        if refusal is not None:
            return _refuse(refusal)

    reg_subject = subject_of(registration)
    exec_subject = subject_of(execution)

    if exec_subject.get("registration") != registration_digest(registration):
        return _refuse(REASON_REGISTRATION_MISMATCH)
    if exec_subject.get("operator") != reg_subject.get("operator"):
        return _refuse(REASON_UNAUTHORIZED_EXECUTOR)
    if execution.get("issuer") != reg_subject.get("operator"):
        return _refuse(REASON_UNAUTHORIZED_EXECUTOR)
    if registration.get("issuer") != reg_subject.get("operator"):
        return _refuse(REASON_UNAUTHORIZED_EXECUTOR)
    if superseded_by:
        return _refuse(REASON_SUPERSEDED)

    digest_failure = _plan_digests_hold(reg_subject)
    if digest_failure is not None:
        return _refuse(digest_failure)
    registered = (reg_subject.get("configurationDigest") or {}).get("digest")
    declared = (exec_subject.get("configurationDigest") or {}).get("digest")
    try:
        recomputed = configuration_digest(submitted_configuration)
    except _NO_DIGEST:
        return _refuse(REASON_CONFIG_MISMATCH)
    if registered != declared or recomputed != registered:
        return _refuse(REASON_CONFIG_MISMATCH)
    registered_plan = (reg_subject.get("evaluationPlanDigest") or {}).get("digest")
    if (exec_subject.get("evaluationPlanDigest") or {}).get("digest") != registered_plan:
        return _refuse(REASON_PLAN_MISMATCH)

    window = reg_subject.get("challengeWindow") or {}
    min_seconds = window.get("minSeconds")
    if not isinstance(min_seconds, int) or isinstance(min_seconds, bool) or min_seconds <= 0:
        return _refuse(REASON_MALFORMED_WINDOW)
    if not isinstance(min_window_seconds, int) or min_window_seconds < 0:
        raise PacingError("min_window_seconds must be a non-negative int")
    try:
        starts = [
            parse_iso(str(window.get("opensAt"))),
            _signed_at(registration),
        ]
    except PacingError:
        return _refuse(REASON_MALFORMED_WINDOW)

    claimed_index = exec_subject.get("registrationLogIndex")
    if claimed_index is not None and (
        not isinstance(claimed_index, int) or isinstance(claimed_index, bool)
    ):
        return _refuse(REASON_LOG_ORDER)

    if log is not None:
        basis = _ordering.ORDERING_PROVEN
        head_failure = log.head_failure()
        if head_failure is not None:
            return _refuse(head_failure, basis)
        position = _ordering.prove_position(registration, registration_evidence, log)
        if position is None:
            return _refuse(REASON_LOG_EVIDENCE_INVALID, basis)
        if claimed_index is not None and claimed_index != position.index:
            return _refuse(REASON_LOG_ORDER, basis)
        starts.append(position.logged_by)
    elif first_seen is not None:
        basis = _ordering.ORDERING_OBSERVED
    elif allow_asserted_ordering:
        basis = _ordering.ORDERING_ASSERTED
    else:
        return _refuse(REASON_ORDERING_UNPROVEN)
    if first_seen is not None:
        starts.append(timefmt.require_aware(first_seen, "first_seen"))

    opened = max(starts)
    closes = opened + timedelta(seconds=max(min_seconds, min_window_seconds))
    moment = timefmt.resolve_now(now)
    if moment < closes:
        return AdmissionDecision(False, REASON_WINDOW_NOT_ELAPSED, basis, opened, closes)

    authorities = set(window.get("objectionAuthorities") or [])
    keys = objection_public_keys or {}
    for objection in objections or []:
        if not isinstance(objection, dict):
            continue
        objector = (objection.get("credentialSubject") or {}).get("objector")
        if objector not in authorities:
            continue
        # An objection only ever closes the window, so the objector's Ed25519
        # signature is enough for it to count.
        if not ed25519_signed(objection, keys.get(objector), OBJECTION_TYPE):
            continue
        subject = subject_of(objection)
        if subject.get("id") != registration_digest(registration):
            continue
        if objection.get("issuer") != objector:
            continue
        return AdmissionDecision(False, REASON_OBJECTED, basis, opened, closes)

    return AdmissionDecision(True, None, basis, opened, closes)


def check_admission(
    execution: Dict[str, Any],
    registration: Dict[str, Any],
    submitted_configuration: Dict[str, Any],
    operator_public_key: Any,
    *,
    objections: Optional[Sequence[Dict[str, Any]]] = None,
    objection_public_keys: Optional[Dict[str, Any]] = None,
    now: Optional[datetime] = None,
    superseded_by: Optional[str] = None,
    log: Optional[_ordering.TrustedLog] = None,
    registration_evidence: Optional[Dict[str, Any]] = None,
    first_seen: Optional[datetime] = None,
    min_window_seconds: int = 0,
    allow_asserted_ordering: bool = False,
    mldsa_keys: Optional[Dict[str, Any]] = None,
    require_post_quantum: Optional[bool] = None,
) -> Optional[str]:
    """
    The scheduler's decision. Returns None to admit, or the reason to refuse.

    Takes the same arguments as :func:`decide_admission` and returns only its
    reason. Without ``log`` evidence or ``first_seen`` it refuses with
    ``ordering_not_proven``. A caller that sets ``allow_asserted_ordering``
    should call :func:`decide_admission` to see that the window rested on the
    operator's own dates.

    ``mldsa_keys`` maps each signer's DID to its ML-DSA public key, and a record
    from one of those DIDs needs both proofs. With no keys given, a record with
    the Ed25519 proof alone is checked by it, and the log says so.
    ``require_post_quantum=True`` refuses such a record.
    """
    return decide_admission(
        execution,
        registration,
        submitted_configuration,
        operator_public_key,
        objections=objections,
        objection_public_keys=objection_public_keys,
        now=now,
        superseded_by=superseded_by,
        log=log,
        registration_evidence=registration_evidence,
        first_seen=first_seen,
        min_window_seconds=min_window_seconds,
        allow_asserted_ordering=allow_asserted_ordering,
        mldsa_keys=mldsa_keys,
        require_post_quantum=require_post_quantum,
    ).reason


def publish_results(
    signer: Any,
    *,
    registration: Dict[str, Any],
    results: Dict[str, Any],
    post_quantum: bool = False,
) -> Dict[str, Any]:
    """Publish a step's results bound to the committed evaluation plan digest.

    With ``post_quantum=True`` the record gets two proofs, Ed25519 and ML-DSA,
    and a signer with no ML-DSA key is refused. By default the Ed25519 key
    signs alone.
    """
    reg_subject = subject_of(registration)
    subject: Dict[str, Any] = {
        "id": reg_subject.get("id"),
        "operator": signer.get_did(),
        "registration": registration_digest(registration),
        "evaluationPlanDigest": dict(reg_subject.get("evaluationPlanDigest") or {}),
        "results": dict(results),
    }
    return base_credential(signer, RESULTS_TYPE, subject, post_quantum=post_quantum)


def check_results(
    results_credential: Dict[str, Any],
    registration: Dict[str, Any],
    operator_public_key: Any,
    *,
    mldsa_keys: Optional[Dict[str, Any]] = None,
    require_post_quantum: Optional[bool] = None,
) -> List[str]:
    """
    Compare published results against the committed evaluation plan.

    Returns the divergences: evaluations reported that the plan did not name,
    and evaluations the plan named that were not reported.

    ``mldsa_keys`` maps each signer's DID to its ML-DSA public key, and a record
    from one of those DIDs needs both proofs. With no keys given, a record with
    the Ed25519 proof alone is checked by it, and the log says so.
    ``require_post_quantum=True`` refuses such a record.
    """
    proofs = Proofs(mldsa_keys, require_post_quantum)
    for record, kind in ((results_credential, RESULTS_TYPE), (registration, REGISTRATION_TYPE)):
        refusal = proofs.refusal(record, operator_public_key, kind)
        if refusal is not None:
            return [refusal]

    reg_subject = subject_of(registration)
    res_subject = subject_of(results_credential)
    if res_subject.get("registration") != registration_digest(registration):
        return [REASON_REGISTRATION_MISMATCH]
    if results_credential.get("issuer") != reg_subject.get("operator"):
        return [REASON_UNAUTHORIZED_EXECUTOR]

    digest_failure = _plan_digests_hold(reg_subject)
    if digest_failure is not None:
        return [digest_failure]
    committed = (reg_subject.get("evaluationPlanDigest") or {}).get("digest")
    declared = (res_subject.get("evaluationPlanDigest") or {}).get("digest")
    if committed != declared:
        return [REASON_REGISTRATION_MISMATCH]

    planned = set(
        str(name) for name in (reg_subject.get("evaluationPlan") or {}).get("evaluations", [])
    )
    reported = set(str(name) for name in (res_subject.get("results") or {}).keys())

    divergences: List[str] = []
    divergences.extend(REASON_EVAL_ADDED for _ in sorted(reported - planned))
    divergences.extend(REASON_EVAL_OMITTED for _ in sorted(planned - reported))
    return divergences
