"""
The Pacing Profile: verification primitives for a coordinated pace of
autonomous system development (PAD-125 to PAD-135).

Everything here is an ordinary Vouch Protocol credential secured with an
``eddsa-jcs-2022`` Data Integrity proof, so a pacing artifact verifies through
the same path as any other credential and needs no new proof type.

The modules answer a set of questions that a coordinated pace requires and that
no party can answer on its own word. Each answer below says what is checked and
what is still taken on someone's word.

``census`` and ``restraint``
    Did anyone exceed a ceiling? Proved over the operator's enrolled device
    census without disclosing workload magnitudes, and the period total is
    always opened against the quota. Completeness is over what the operator
    enrolled: device keys and hardware attestations are carried, not verified,
    so whether every real device is in the census rests on checking that
    evidence elsewhere.

``recursion``
    How many autonomous steps sit between an artifact and the nearest human
    decision? Computed as a graph metric over signed authorship credentials, with
    the bound as the pacing control. The author and custody classes are the
    signer's own claims.

``prereg``
    What was this step meant to do, and how was it going to be judged? Both fixed
    in one commitment before the step runs, and enforced by the scheduler. The
    challenge window starts from a proven log time or the scheduler's own
    first-seen time, never from the operator's date alone.

``custody``
    Does the operator's account of its compute agree with the account kept by the
    party that granted it? Reconciled into typed, attributable divergences.

``pace``
    How does a multilateral body slow things down without stopping them? A
    quorum-endorsed decay rate that contracts every outstanding grant in order of
    consequence, without revoking any of them. The quorum counts distinct holder
    DIDs from the verifier's policy.

``fuse``
    How long must the world have to look at a capability step? An interval that
    scales with the size of the step and cannot be shortened by buying more
    parallel compute. The increment is the operator's own figure unless the
    verifier supplies the one it expects.

``redline``
    Were the safety thresholds fixed before the results were known? Established
    by proven log index when the verifier supplies a trusted log, with selective
    reveal.

``oversight``
    Did oversight scale with capability? A committed ratio between compute and
    artifact-bound, non-reusable attested oversight work. Work class and
    independence are the performer's own labels.

``load_auth``
    May these exact parameters still be run? An authorization issued to an
    identifier derived from the tensors, which decays and is re-checked while
    they stay resident.

``dissent``
    Can someone establish that they raised a concern, without paying the cost of
    raising it today? A sealed, dated registration with declared release
    conditions and blind corroboration.

``disclosure``
    How do rivals compare measurements when neither will go first? A round whose
    close is a log index, so no party can condition its disclosure on another's,
    when every position is proven against a trusted log.

``ordering``
    The shared piece behind every "which came first" check: a trusted log, and
    inclusion evidence that turns a record's log index into a proven one.
    Without a trusted log those checks refuse, unless the caller opts in with
    ``allow_asserted_ordering=True`` and accepts the signers' own numbers.
"""

from vouch.profiles.pacing._common import PACING_CONTEXT_V1, PacingError
from vouch.profiles.pacing.census import (
    Census,
    build_census,
    chain_census,
    decommission_device,
    enroll_device,
)
from vouch.profiles.pacing.custody import (
    AdmissionController,
    Divergence,
    allocation_receipt,
    compute_mandate,
    declared_ledger,
    provider_aggregate,
    reconcile,
)
from vouch.profiles.pacing.disclosure import (
    RoundState,
    closure_record,
    collect_round,
    commit_measurement,
    evaluate_predicate,
    open_round,
    reveal_measurement,
)
from vouch.profiles.pacing.dissent import (
    LivenessChain,
    Registration,
    concern_object,
    escrow_keypair,
    evaluate_release,
    register_concern,
    seal_concern,
    subject_tag,
    unseal_concern,
    verify_release,
)
from vouch.profiles.pacing.fuse import (
    CheckpointedHashChain,
    SequentialFunction,
    advancement_credential,
    check_advancement,
    derive_seed,
    required_steps,
    stage_unlock,
)
from vouch.profiles.pacing.ordering import (
    ORDERING_ASSERTED,
    ORDERING_OBSERVED,
    ORDERING_PROVEN,
    LogPosition,
    LogScan,
    Reasons,
    TrustedLog,
    content_key,
    evidence_key,
    log_evidence,
    position_key,
    prove_position,
    proven_positions,
    read_log,
    scan_evidence,
    signed_form,
)
from vouch.profiles.pacing.load_auth import (
    LoadDecision,
    attenuate_envelope,
    canonical_tensor_digest,
    check_load,
    derive_weight_identifier,
    endorse_authorization,
    identifier_for,
    is_attenuation,
    load_authorization,
    runtime_attestation,
)
from vouch.profiles.pacing.oversight import (
    Accumulation,
    NonceLedger,
    accumulate,
    receipt_key,
    authorize_step,
    check_ratio,
    oversight_receipt,
    verify_authorization,
)
from vouch.profiles.pacing.pace import (
    QuorumPolicy,
    effective_lambda,
    effective_standing,
    endorse_epoch,
    half_life_seconds,
    pace_epoch,
    permits,
    permitted_classes,
    select_epoch,
    verify_epoch,
)
from vouch.profiles.pacing.prereg import (
    AdmissionDecision,
    check_admission,
    decide_admission,
    check_results,
    issue_execution,
    object_to_step,
    publish_results,
    register_step,
    registration_digest,
)
from vouch.profiles.pacing.recursion import (
    AuthorshipGraph,
    authorship_credential,
    check_step,
    human_review,
    max_human_distance,
    step_credential,
)
from vouch.profiles.pacing.redline import (
    PolicyCommitment,
    Threshold,
    check_ordering,
    commit_policy,
    measurement_record,
    open_threshold,
    publish_policy,
    verify_amendment_chain,
    verify_open,
)
from vouch.profiles.pacing.restraint import (
    PeriodAccounting,
    RestraintPolicy,
    RestraintReasons,
    attest_restraint,
    build_openings,
    new_sample_seed,
    register_proof_backend,
    required_sample_size,
    sample_seed_for,
    sample_workloads,
    seed_commitment,
    seed_reveal,
    verify_restraint,
    work_record,
    workload_commitment,
)

__all__ = [
    "PACING_CONTEXT_V1",
    "PacingError",
    # census and restraint
    "Census",
    "build_census",
    "chain_census",
    "decommission_device",
    "enroll_device",
    "PeriodAccounting",
    "RestraintPolicy",
    "RestraintReasons",
    "attest_restraint",
    "build_openings",
    "new_sample_seed",
    "register_proof_backend",
    "required_sample_size",
    "sample_seed_for",
    "sample_workloads",
    "seed_commitment",
    "seed_reveal",
    "verify_restraint",
    "work_record",
    "workload_commitment",
    # recursion
    "AuthorshipGraph",
    "authorship_credential",
    "check_step",
    "human_review",
    "max_human_distance",
    "step_credential",
    # pre-registration
    "AdmissionDecision",
    "check_admission",
    "decide_admission",
    "check_results",
    "issue_execution",
    "object_to_step",
    "publish_results",
    "register_step",
    "registration_digest",
    # compute custody
    "AdmissionController",
    "Divergence",
    "allocation_receipt",
    "compute_mandate",
    "declared_ledger",
    "provider_aggregate",
    "reconcile",
    # pace control
    "QuorumPolicy",
    "effective_lambda",
    "effective_standing",
    "endorse_epoch",
    "half_life_seconds",
    "pace_epoch",
    "permits",
    "permitted_classes",
    "select_epoch",
    "verify_epoch",
    # sequential delay
    "CheckpointedHashChain",
    "SequentialFunction",
    "advancement_credential",
    "check_advancement",
    "derive_seed",
    "required_steps",
    "stage_unlock",
    # red lines
    "PolicyCommitment",
    "Threshold",
    "check_ordering",
    "commit_policy",
    "measurement_record",
    "open_threshold",
    "publish_policy",
    "verify_amendment_chain",
    "verify_open",
    # oversight
    "Accumulation",
    "NonceLedger",
    "accumulate",
    "receipt_key",
    "authorize_step",
    "check_ratio",
    "oversight_receipt",
    "verify_authorization",
    # proven ordering
    "ORDERING_ASSERTED",
    "ORDERING_OBSERVED",
    "ORDERING_PROVEN",
    "LogPosition",
    "LogScan",
    "Reasons",
    "TrustedLog",
    "content_key",
    "evidence_key",
    "log_evidence",
    "position_key",
    "prove_position",
    "proven_positions",
    "read_log",
    "scan_evidence",
    "signed_form",
    # load authorization
    "LoadDecision",
    "attenuate_envelope",
    "canonical_tensor_digest",
    "check_load",
    "derive_weight_identifier",
    "endorse_authorization",
    "identifier_for",
    "is_attenuation",
    "load_authorization",
    "runtime_attestation",
    # sealed dissent
    "LivenessChain",
    "Registration",
    "concern_object",
    "escrow_keypair",
    "evaluate_release",
    "register_concern",
    "seal_concern",
    "subject_tag",
    "unseal_concern",
    "verify_release",
    # comparative disclosure
    "RoundState",
    "closure_record",
    "collect_round",
    "commit_measurement",
    "evaluate_predicate",
    "open_round",
    "reveal_measurement",
]
