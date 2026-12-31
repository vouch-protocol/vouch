//! Every case of test-vectors/pacing/<part>.json played through the Rust SDK.

#![cfg(feature = "sdk")]

#[path = "common/pacing.rs"]
mod support;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::json;
use support::*;
use vouch_core::sdk::*;

fn play_ordering(rule: &str, r: &Args) -> Played {
    Ok(match rule {
        "headFailure" => {
            let log = r.value("log")?;
            r.all_read()?;
            json!({"reason": log_head_failure(&log)?})
        }
        "currentSize" => {
            let log = r.value("log")?;
            r.all_read()?;
            json!({"size": log_current_size(&log)?})
        }
        "verifiedHead" => {
            let log = r.value("log")?;
            let tree_head = r.value("treeHead")?;
            r.all_read()?;
            json!({"subject": verified_log_head(&log, &tree_head)?})
        }
        "consistentWithHead" => {
            let log = r.value("log")?;
            let tree_head = r.value("treeHead")?;
            let proof = r.value("proof")?;
            r.all_read()?;
            json!({"consistent": consistent_with_log_head(&log, &tree_head, &proof)?})
        }
        "logEvidence" => {
            let log_digests = r.texts("logDigests")?;
            let index = r.value("index")?;
            let tree_head = r.value("treeHead")?;
            let trusted_head = r.opt_value("trustedHead")?;
            let entry = r.opt_value("entry")?;
            r.all_read()?;
            json!({"evidence": log_evidence(&strs(&log_digests), index, &tree_head, trusted_head.as_ref(), entry.as_ref())?})
        }
        "scanEvidence" => {
            let log_digests = r.texts("logDigests")?;
            let entries = r.list("entries")?;
            let tree_head = r.value("treeHead")?;
            let trusted_head = r.opt_value("trustedHead")?;
            let every_index = r.opt_flag("everyIndex")?;
            r.all_read()?;
            json!({"evidence": scan_evidence(&strs(&log_digests), &entries, &tree_head, trusted_head.as_ref(), every_index)?})
        }
        "asRecord" => {
            let entry = r.value("entry")?;
            r.all_read()?;
            json!({"record": record_from_entry(&entry)?})
        }
        "isOpaque" => {
            let entry = r.value("entry")?;
            r.all_read()?;
            json!({"opaque": is_opaque_entry(&entry)?})
        }
        "signedForm" => {
            let record = r.value("record")?;
            r.all_read()?;
            json!({"record": signed_form(&record)?})
        }
        "positionKey" => {
            let record = r.value("record")?;
            r.all_read()?;
            json!({"key": position_key(&record)?})
        }
        "contentKey" => {
            let record = r.value("record")?;
            r.all_read()?;
            json!({"key": content_key(&record)?})
        }
        "provenPositions" => {
            let log = r.value("log")?;
            let entry = r.value("entry")?;
            let evidence = r.value("evidence")?;
            r.all_read()?;
            json!({"positions": proven_positions(&log, &entry, &evidence)?})
        }
        "provePosition" => {
            let log = r.value("log")?;
            let record = r.value("record")?;
            let evidence = r.value("evidence")?;
            r.all_read()?;
            json!({"position": prove_position(&log, &record, &evidence)?})
        }
        "readLog" => {
            let log = r.value("log")?;
            let entries = r.opt_value("entries")?;
            let digest_entries = r.opt_value("digestEntries")?;
            r.all_read()?;
            read_log(&log, entries.as_ref(), digest_entries.as_ref())?
        }
        "assertedIndex" => {
            let subject = r.value("subject")?;
            let field = r.opt_text("field")?;
            r.all_read()?;
            json!({"index": asserted_index(&subject, field.as_deref())?})
        }
        "claimedIndexConflicts" => {
            let subject = r.value("subject")?;
            let proven = r.value("proven")?;
            let field = r.opt_text("field")?;
            r.all_read()?;
            json!({"conflicts": claimed_index_conflicts(&subject, proven, field.as_deref())?})
        }
        "evidenceFor" => {
            let evidence = r.value("evidence")?;
            let record = r.value("record")?;
            r.all_read()?;
            json!({"evidence": evidence_for(&evidence, &record)?})
        }
        other => return Err(format!("no wrapper for {other}").into()),
    })
}

#[test]
fn the_ordering_vectors() {
    play(
        "ordering",
        include_str!("../../../test-vectors/pacing/ordering.json"),
        play_ordering,
    );
}

fn play_recursion(rule: &str, r: &Args) -> Played {
    Ok(match rule {
        "authorshipCredential" => {
            let signer = r.signer("author")?;
            let artifact_digest = r.text("artifactDigest")?;
            let author_class = r.text("authorClass")?;
            let custody_class = r.opt_text("custodyClass")?;
            let authorized_by = r.opt_text("authorizedBy")?;
            let derived_from = r.opt_value("derivedFrom")?;
            let artifact_class = r.opt_text("artifactClass")?;
            let id = r.opt_text("id")?;
            let at = r.opt_time("validFrom")?;
            r.all_read()?;
            json!({"credential": unsigned(authorship_credential(&signer, &artifact_digest, &author_class, &AuthorshipCredentialOptions { custody_class: custody_class.as_deref(), authorized_by: authorized_by.as_deref(), derived_from: derived_from.as_ref(), artifact_class: artifact_class.as_deref(), id: id.as_deref() }, at)?)?})
        }
        "humanReview" => {
            let signer = r.signer("reviewer")?;
            let artifact_digest = r.text("artifactDigest")?;
            let custody_class = r.opt_text("custodyClass")?;
            let statement = r.opt_text("statement")?;
            let id = r.opt_text("id")?;
            let at = r.opt_time("validFrom")?;
            r.all_read()?;
            json!({"credential": unsigned(human_review(&signer, &artifact_digest, &HumanReviewOptions { custody_class: custody_class.as_deref(), statement: statement.as_deref(), id: id.as_deref() }, at)?)?})
        }
        "distances" => {
            let graph = r.value("graph")?;
            let artifacts = r.texts("artifacts")?;
            let pq = r.post_quantum()?;
            r.all_read()?;
            pq.check().human_distances(&graph, &strs(&artifacts))?
        }
        "stepCredential" => {
            let signer = r.signer("operator")?;
            let step_id = r.text("stepId")?;
            let inputs = r.texts("inputs")?;
            let graph = r.value("graph")?;
            let bound = r.value("bound")?;
            let class_bounds = r.opt_value("classBounds")?;
            let policy_reference = r.opt_value("policyReference")?;
            let id = r.opt_text("id")?;
            let at = r.opt_time("validFrom")?;
            let pq = r.post_quantum()?;
            r.all_read()?;
            json!({"credential": unsigned(pq.check().pipeline_step_credential(&signer, &step_id, &strs(&inputs), &graph, bound, &PipelineStepCredentialOptions { class_bounds: class_bounds.as_ref(), policy_reference: policy_reference.as_ref(), id: id.as_deref() }, at)?)?})
        }
        "checkStep" => {
            let step = r.value("step")?;
            let operator_public_key = r.value("operatorPublicKey")?;
            let graph = r.value("graph")?;
            let bound = r.opt_value("bound")?;
            let class_bounds = r.opt_value("classBounds")?;
            let pq = r.post_quantum()?;
            r.all_read()?;
            json!({"reasons": pq.check().check_pipeline_step(&step, &operator_public_key, &graph, bound, class_bounds.as_ref())?})
        }
        other => return Err(format!("no wrapper for {other}").into()),
    })
}

#[test]
fn the_recursion_vectors() {
    play(
        "recursion",
        include_str!("../../../test-vectors/pacing/recursion.json"),
        play_recursion,
    );
}

fn play_fuse(rule: &str, r: &Args) -> Played {
    Ok(match rule {
        "requiredSteps" => {
            let increment = r.value("increment")?;
            let parameters = r.opt_value("parameters")?;
            r.all_read()?;
            json!({"steps": required_delay_steps(increment, parameters.as_ref())?})
        }
        "deriveSeed" => {
            let log_root = r.text("logRoot")?;
            let registration_digest = r.text("registrationDigest")?;
            r.all_read()?;
            json!({"seed": derive_delay_seed(&log_root, &registration_digest)?})
        }
        "evaluate" => {
            let seed = r.text("seed")?;
            let steps = r.value("steps")?;
            let checkpoint_interval = r.opt_value("checkpointInterval")?;
            r.all_read()?;
            json!({"proof": evaluate_delay(&seed, steps, checkpoint_interval)?})
        }
        "verify" => {
            let seed = r.text("seed")?;
            let steps = r.value("steps")?;
            let proof = r.value("proof")?;
            r.all_read()?;
            json!({"valid": verify_delay(&seed, steps, &proof)?})
        }
        "advancementCredential" => {
            let signer = r.signer("operator")?;
            let step_id = r.text("stepId")?;
            let increment = r.value("increment")?;
            let reference_point = r.value("referencePoint")?;
            let measurement = r.value("measurement")?;
            let log_root = r.text("logRoot")?;
            let registration_digest = r.text("registrationDigest")?;
            let parameters = r.opt_value("parameters")?;
            let checkpoint_interval = r.opt_value("checkpointInterval")?;
            let deployment_class = r.opt_text("deploymentClass")?;
            let id = r.opt_text("id")?;
            let at = r.opt_time("validFrom")?;
            r.all_read()?;
            json!({"credential": unsigned(advancement_credential(&signer, &step_id, increment, &reference_point, &measurement, &log_root, &registration_digest, &AdvancementCredentialOptions { parameters: parameters.as_ref(), checkpoint_interval, deployment_class: deployment_class.as_deref(), id: id.as_deref() }, at)?)?})
        }
        "checkAdvancement" => {
            let credential = r.value("credential")?;
            let operator_public_key = r.value("operatorPublicKey")?;
            let log_root = r.text("logRoot")?;
            let registration_digest = r.text("registrationDigest")?;
            let parameters = r.opt_value("parameters")?;
            let expected_increment = r.opt_value("expectedIncrement")?;
            let max_checkpoint_interval = r.opt_value("maxCheckpointInterval")?;
            let pq = r.post_quantum()?;
            r.all_read()?;
            json!({"reasons": pq.check().check_advancement(&credential, &operator_public_key, &log_root, &registration_digest, &CheckAdvancementOptions { parameters: parameters.as_ref(), expected_increment, max_checkpoint_interval })?})
        }
        "stageUnlock" => {
            let cumulative_steps = r.value("cumulativeSteps")?;
            let stages = r.value("stages")?;
            r.all_read()?;
            json!({"unlocked": stage_unlock(cumulative_steps, &stages)?})
        }
        other => return Err(format!("no wrapper for {other}").into()),
    })
}

#[test]
fn the_fuse_vectors() {
    play(
        "fuse",
        include_str!("../../../test-vectors/pacing/fuse.json"),
        play_fuse,
    );
}

fn play_dissent(rule: &str, r: &Args) -> Played {
    Ok(match rule {
        "concernObject" => {
            let subject_descriptor = r.text("subjectDescriptor")?;
            let statement = r.text("statement")?;
            let evidence_anchors = r.opt_value("evidenceAnchors")?;
            let release_conditions = r.opt_value("releaseConditions")?;
            let time_lock = r.opt_time("timeLock")?;
            let corroboration_threshold = r.opt_value("corroborationThreshold")?;
            let max_gap_seconds = r.opt_value("maxGapSeconds")?;
            r.all_read()?;
            json!({"concern": concern_object(&subject_descriptor, &statement, &ConcernObjectOptions { evidence_anchors: evidence_anchors.as_ref(), release_conditions: release_conditions.as_ref(), time_lock, corroboration_threshold, max_gap_seconds })?})
        }
        "subjectTag" => {
            let subject_descriptor = r.text("subjectDescriptor")?;
            let registry_salt = r.text("registrySalt")?;
            r.all_read()?;
            json!({"subjectTag": subject_tag(&subject_descriptor, &registry_salt)?})
        }
        "sealConcern" => {
            let concern = r.value("concern")?;
            let escrow_public_key = r.text("escrowPublicKey")?;
            r.all_read()?;
            json!({"sealed": seal_concern(&concern, &escrow_public_key)?})
        }
        "unsealConcern" => {
            let sealed = r.value("sealed")?;
            let escrow_private_key = r.text("escrowPrivateKey")?;
            r.all_read()?;
            json!({"concern": unseal_concern(&sealed, &escrow_private_key)?})
        }
        "escrowKeypair" => {
            r.all_read()?;
            escrow_keypair()?
        }
        "registerConcern" => {
            let concern = r.value("concern")?;
            let escrow_public_key = r.text("escrowPublicKey")?;
            let registry_salt = r.text("registrySalt")?;
            let blinding = r.opt_text("blinding")?;
            r.all_read()?;
            register_concern(
                &concern,
                &escrow_public_key,
                &registry_salt,
                blinding.as_deref(),
            )?
        }
        "corroborationCount" => {
            let entries = r.list("entries")?;
            let tag = r.text("tag")?;
            let authors = r.opt_value("authors")?;
            r.all_read()?;
            json!({"count": corroboration_count(&entries, &tag, authors.as_ref())?})
        }
        "livenessChain" => {
            let commitment = r.opt_text("commitment")?;
            let last_seen = r.opt_time("lastSeen")?;
            let now = r.opt_time("now")?;
            r.all_read()?;
            json!({"chain": liveness_chain(commitment.as_deref(), last_seen, now)?})
        }
        "pulse" => {
            let chain = r.value("chain")?;
            let secret = r.text("secret")?;
            let next_secret = r.text("nextSecret")?;
            let at_time = r.opt_time("atTime")?;
            let now = r.opt_time("now")?;
            r.all_read()?;
            pulse_liveness_chain(&chain, &secret, &next_secret, at_time, now)?
        }
        "lapsed" => {
            let chain = r.value("chain")?;
            let max_gap_seconds = r.value("maxGapSeconds")?;
            let at_time = r.time("atTime")?;
            r.all_read()?;
            json!({"lapsed": liveness_lapsed(&chain, max_gap_seconds, at_time)?})
        }
        "evaluateRelease" => {
            let concern = r.value("concern")?;
            let at_time = r.time("atTime")?;
            let author_released = r.opt_flag("authorReleased")?;
            let escrow_quorum_released = r.opt_flag("escrowQuorumReleased")?;
            let registry_entries = r.opt_list("registryEntries")?;
            let tag = r.opt_text("tag")?;
            let liveness = r.opt_value("liveness")?;
            let max_gap_seconds = r.opt_value("maxGapSeconds")?;
            let registry_authors = r.opt_value("registryAuthors")?;
            r.all_read()?;
            evaluate_concern_release(
                &concern,
                at_time,
                &EvaluateConcernReleaseOptions {
                    author_released,
                    escrow_quorum_released,
                    registry_entries: registry_entries.as_deref(),
                    tag: tag.as_deref(),
                    liveness: liveness.as_ref(),
                    max_gap_seconds,
                    registry_authors: registry_authors.as_ref(),
                },
            )?
        }
        "verifyRelease" => {
            let revealed_concern = r.value("revealedConcern")?;
            let blinding = r.text("blinding")?;
            let registration_entry = r.value("registrationEntry")?;
            r.all_read()?;
            json!({"reasons": verify_concern_release(&revealed_concern, &blinding, &registration_entry)?})
        }
        other => return Err(format!("no wrapper for {other}").into()),
    })
}

#[test]
fn the_dissent_vectors() {
    play(
        "dissent",
        include_str!("../../../test-vectors/pacing/dissent.json"),
        play_dissent,
    );
}

fn play_prereg(rule: &str, r: &Args) -> Played {
    Ok(match rule {
        "configurationDigest" => {
            let configuration = r.value("configuration")?;
            r.all_read()?;
            json!({"digest": configuration_digest(&configuration)?})
        }
        "evaluationPlanDigest" => {
            let evaluation_plan = r.value("evaluationPlan")?;
            r.all_read()?;
            json!({"digest": evaluation_plan_digest(&evaluation_plan)?})
        }
        "registrationDigest" => {
            let registration = r.value("registration")?;
            r.all_read()?;
            json!({"digest": step_registration_digest(&registration)?})
        }
        "registerStep" => {
            let signer = r.signer("operator")?;
            let step_id = r.text("stepId")?;
            let configuration = r.value("configuration")?;
            let evaluation_plan = r.value("evaluationPlan")?;
            let min_seconds = r.value("minSeconds")?;
            let objection_authorities = r.texts("objectionAuthorities")?;
            let supersedes = r.opt_text("supersedes")?;
            let log_reference = r.opt_value("logReference")?;
            let id = r.opt_text("id")?;
            let at = r.opt_time("opensAt")?;
            r.all_read()?;
            json!({"credential": unsigned(register_step(&signer, &step_id, &configuration, &evaluation_plan, min_seconds, &strs(&objection_authorities), &RegisterStepOptions { supersedes: supersedes.as_deref(), log_reference: log_reference.as_ref(), id: id.as_deref() }, at)?)?})
        }
        "objectToStep" => {
            let signer = r.signer("objector")?;
            let registration = r.value("registration")?;
            let reason_code = r.text("reasonCode")?;
            let statement = r.opt_text("statement")?;
            let id = r.opt_text("id")?;
            let at = r.opt_time("validFrom")?;
            r.all_read()?;
            json!({"credential": unsigned(object_to_step(&signer, &registration, &reason_code, statement.as_deref(), id.as_deref(), at)?)?})
        }
        "issueExecution" => {
            let signer = r.signer("operator")?;
            let registration = r.value("registration")?;
            let log_index = r.opt_value("logIndex")?;
            let log_tree_size = r.opt_value("logTreeSize")?;
            let inclusion_proof = r.opt_value("inclusionProof")?;
            let id = r.opt_text("id")?;
            let at = r.opt_time("validFrom")?;
            r.all_read()?;
            json!({"credential": unsigned(issue_execution(&signer, &registration, &IssueExecutionOptions { log_index, log_tree_size, inclusion_proof: inclusion_proof.as_ref(), id: id.as_deref() }, at)?)?})
        }
        "windowClosesAt" => {
            let registration = r.value("registration")?;
            r.all_read()?;
            json!({"closesAt": objection_window_closes_at(&registration)?})
        }
        "decideAdmission" => {
            let execution = r.value("execution")?;
            let registration = r.value("registration")?;
            let submitted_configuration = r.value("submittedConfiguration")?;
            let operator_public_key = r.value("operatorPublicKey")?;
            let now = r.time("now")?;
            let objections = r.opt_list("objections")?;
            let objection_public_keys = r.opt_value("objectionPublicKeys")?;
            let superseded_by = r.opt_text("supersededBy")?;
            let log = r.opt_value("log")?;
            let registration_evidence = r.opt_value("registrationEvidence")?;
            let first_seen = r.opt_time("firstSeen")?;
            let min_window_seconds = r.opt_value("minWindowSeconds")?;
            let allow_asserted_ordering = r.opt_flag("allowAssertedOrdering")?;
            let pq = r.post_quantum()?;
            r.all_read()?;
            pq.check().decide_step_admission(
                &execution,
                &registration,
                &submitted_configuration,
                &operator_public_key,
                now,
                &DecideStepAdmissionOptions {
                    objections: objections.as_deref(),
                    objection_public_keys: objection_public_keys.as_ref(),
                    superseded_by: superseded_by.as_deref(),
                    log: log.as_ref(),
                    registration_evidence: registration_evidence.as_ref(),
                    first_seen,
                    min_window_seconds,
                    allow_asserted_ordering,
                },
            )?
        }
        "publishResults" => {
            let signer = r.signer("operator")?;
            let registration = r.value("registration")?;
            let results = r.value("results")?;
            let id = r.opt_text("id")?;
            let at = r.opt_time("validFrom")?;
            r.all_read()?;
            json!({"credential": unsigned(publish_step_results(&signer, &registration, &results, id.as_deref(), at)?)?})
        }
        "checkResults" => {
            let results = r.value("results")?;
            let registration = r.value("registration")?;
            let operator_public_key = r.value("operatorPublicKey")?;
            let pq = r.post_quantum()?;
            r.all_read()?;
            json!({"divergences": pq.check().check_step_results(&results, &registration, &operator_public_key)?})
        }
        other => return Err(format!("no wrapper for {other}").into()),
    })
}

#[test]
fn the_prereg_vectors() {
    play(
        "prereg",
        include_str!("../../../test-vectors/pacing/prereg.json"),
        play_prereg,
    );
}

fn play_redline(rule: &str, r: &Args) -> Played {
    Ok(match rule {
        "threshold" => {
            let threshold = r.value("threshold")?;
            r.all_read()?;
            json!({"threshold": redline_threshold(&threshold)?})
        }
        "thresholdFromDict" => {
            let value = r.value("value")?;
            r.all_read()?;
            json!({"threshold": redline_threshold_from_value(&value)?})
        }
        "crossed" => {
            let threshold = r.value("threshold")?;
            let measured = r.value("measured")?;
            r.all_read()?;
            json!({"crossed": threshold_crossed(&threshold, measured)?})
        }
        "commitPolicy" => {
            let thresholds = r.list("thresholds")?;
            let blindings = r.opt_value("blindings")?;
            r.all_read()?;
            json!({"policy": commit_redline_policy(&thresholds, blindings.as_ref())?})
        }
        "policyRoot" => {
            let policy = r.value("policy")?;
            r.all_read()?;
            redline_policy_root(&policy)?
        }
        "openThreshold" => {
            let policy = r.value("policy")?;
            let name = r.text("name")?;
            r.all_read()?;
            json!({"reveal": open_threshold(&policy, &name)?})
        }
        "verifyOpen" => {
            let reveal = r.value("reveal")?;
            let policy = r.value("policy")?;
            let operator_public_key = r.value("operatorPublicKey")?;
            let pq = r.post_quantum()?;
            r.all_read()?;
            json!({"reasons": pq.check().verify_opened_threshold(&reveal, &policy, &operator_public_key)?})
        }
        "publishPolicy" => {
            let signer = r.signer("operator")?;
            let policy = r.value("policy")?;
            let log_index = r.opt_value("logIndex")?;
            let supersedes = r.opt_text("supersedes")?;
            let supersedes_index = r.opt_value("supersedesIndex")?;
            let id = r.opt_text("id")?;
            let at = r.opt_time("validFrom")?;
            r.all_read()?;
            json!({"credential": unsigned(publish_redline_policy(&signer, &policy, &PublishRedlinePolicyOptions { log_index, supersedes: supersedes.as_deref(), supersedes_index, id: id.as_deref() }, at)?)?})
        }
        "measurementRecord" => {
            let signer = r.signer("evaluator")?;
            let measurement = r.text("measurement")?;
            let value = r.value("value")?;
            let subject_of_measurement = r.text("subjectOfMeasurement")?;
            let log_index = r.opt_value("logIndex")?;
            let id = r.opt_text("id")?;
            let at = r.opt_time("validFrom")?;
            r.all_read()?;
            json!({"credential": unsigned(measurement_record(&signer, &measurement, value, &subject_of_measurement, log_index, id.as_deref(), at)?)?})
        }
        "checkOrdering" => {
            let policy = r.value("policy")?;
            let measurement = r.value("measurement")?;
            let evaluator_public_key = r.value("evaluatorPublicKey")?;
            let operator_public_key = r.opt_value("operatorPublicKey")?;
            let operator_public_keys = r.opt_value("operatorPublicKeys")?;
            let operator_did = r.opt_value("operatorDid")?;
            let log = r.opt_value("log")?;
            let log_entries = r.opt_value("logEntries")?;
            let digest_entries = r.opt_value("digestEntries")?;
            let policy_history = r.opt_value("policyHistory")?;
            let allow_asserted_ordering = r.opt_flag("allowAssertedOrdering")?;
            let pq = r.post_quantum()?;
            r.all_read()?;
            pq.check().check_redline_ordering(
                &policy,
                &measurement,
                &evaluator_public_key,
                &CheckRedlineOrderingOptions {
                    operator_public_key: operator_public_key.as_ref(),
                    operator_public_keys: operator_public_keys.as_ref(),
                    operator_did,
                    log: log.as_ref(),
                    log_entries: log_entries.as_ref(),
                    digest_entries: digest_entries.as_ref(),
                    policy_history: policy_history.as_ref(),
                    allow_asserted_ordering,
                },
            )?
        }
        "verifyAmendmentChain" => {
            let credentials = r.list("credentials")?;
            let operator_public_key = r.value("operatorPublicKey")?;
            let log = r.opt_value("log")?;
            let evidence = r.opt_value("evidence")?;
            let allow_asserted_ordering = r.opt_flag("allowAssertedOrdering")?;
            let pq = r.post_quantum()?;
            r.all_read()?;
            pq.check().verify_policy_amendments(
                &credentials,
                &operator_public_key,
                &VerifyPolicyAmendmentsOptions {
                    log: log.as_ref(),
                    evidence: evidence.as_ref(),
                    allow_asserted_ordering,
                },
            )?
        }
        other => return Err(format!("no wrapper for {other}").into()),
    })
}

#[test]
fn the_redline_vectors() {
    play(
        "redline",
        include_str!("../../../test-vectors/pacing/redline.json"),
        play_redline,
    );
}

fn play_disclosure(rule: &str, r: &Args) -> Played {
    Ok(match rule {
        "openRound" => {
            let signer = r.signer("convenor")?;
            let round_id = r.text("roundId")?;
            let participants = r.texts("participants")?;
            let schema = r.value("schema")?;
            let closing_index = r.value("closingIndex")?;
            let reveal_index = r.value("revealIndex")?;
            let predicate = r.value("predicate")?;
            let mode = r.opt_text("mode")?;
            let reference_value = r.opt_value("referenceValue")?;
            let id = r.opt_text("id")?;
            let at = r.opt_time("validFrom")?;
            r.all_read()?;
            json!({"credential": unsigned(open_disclosure_round(&signer, &round_id, &strs(&participants), &schema, closing_index, reveal_index, &predicate, &OpenDisclosureRoundOptions { mode: mode.as_deref(), reference_value, id: id.as_deref() }, at)?)?})
        }
        "descriptorDigest" => {
            let descriptor = r.value("descriptor")?;
            r.all_read()?;
            json!({"digest": descriptor_digest(&descriptor)?})
        }
        "commitmentPayload" => {
            let round = r.text("round")?;
            let participant = r.text("participant")?;
            let descriptor = r.text("descriptor")?;
            let value = r.value("value")?;
            r.all_read()?;
            json!({"payload": measurement_commitment_payload(&round, &participant, &descriptor, value)?})
        }
        "commitMeasurement" => {
            let signer = r.signer("participant")?;
            let descriptor = r.value("descriptor")?;
            let value = r.value("value")?;
            let blinding = r.text("blinding")?;
            let log_index = r.opt_value("logIndex")?;
            let id = r.opt_text("id")?;
            let at = r.opt_time("validFrom")?;
            r.all_read()?;
            json!({"credential": unsigned(commit_measurement(&signer, &descriptor, value, &blinding, log_index, id.as_deref(), at)?)?})
        }
        "revealMeasurement" => {
            let signer = r.signer("participant")?;
            let descriptor = r.value("descriptor")?;
            let value = r.value("value")?;
            let blinding = r.text("blinding")?;
            let log_index = r.opt_value("logIndex")?;
            let id = r.opt_text("id")?;
            let at = r.opt_time("validFrom")?;
            r.all_read()?;
            json!({"credential": unsigned(reveal_measurement(&signer, &descriptor, value, &blinding, log_index, id.as_deref(), at)?)?})
        }
        "isClosed" => {
            let descriptor = r.value("descriptor")?;
            let log_size = r.value("logSize")?;
            r.all_read()?;
            json!({"closed": disclosure_round_closed(&descriptor, log_size)?})
        }
        "collectRound" => {
            let descriptor = r.value("descriptor")?;
            let commitments = r.list("commitments")?;
            let reveals = r.list("reveals")?;
            let participant_public_keys = r.value("participantPublicKeys")?;
            let convenor_public_key = r.value("convenorPublicKey")?;
            let log_size = r.opt_value("logSize")?;
            let log = r.opt_value("log")?;
            let evidence = r.opt_value("evidence")?;
            let allow_asserted_ordering = r.opt_flag("allowAssertedOrdering")?;
            let pq = r.post_quantum()?;
            r.all_read()?;
            pq.check().collect_disclosure_round(
                &descriptor,
                &commitments,
                &reveals,
                &participant_public_keys,
                &convenor_public_key,
                &CollectDisclosureRoundOptions {
                    log_size,
                    log: log.as_ref(),
                    evidence: evidence.as_ref(),
                    allow_asserted_ordering,
                },
            )?
        }
        "closureRecord" => {
            let signer = r.signer("signer")?;
            let descriptor = r.value("descriptor")?;
            let state = r.value("state")?;
            let log_size = r.value("logSize")?;
            let id = r.opt_text("id")?;
            let at = r.opt_time("validFrom")?;
            r.all_read()?;
            json!({"credential": unsigned(disclosure_closure_record(&signer, &descriptor, &state, log_size, id.as_deref(), at)?)?})
        }
        "evaluatePredicate" => {
            let descriptor = r.value("descriptor")?;
            let state = r.value("state")?;
            let threshold = r.opt_value("threshold")?;
            r.all_read()?;
            json!({"evaluation": evaluate_disclosure_predicate(&descriptor, &state, threshold)?})
        }
        "absoluteFromOrdinal" => {
            let descriptor = r.value("descriptor")?;
            let difference = r.value("difference")?;
            r.all_read()?;
            json!({"value": absolute_from_ordinal(&descriptor, difference)?})
        }
        other => return Err(format!("no wrapper for {other}").into()),
    })
}

#[test]
fn the_disclosure_vectors() {
    play(
        "disclosure",
        include_str!("../../../test-vectors/pacing/disclosure.json"),
        play_disclosure,
    );
}

fn play_oversight(rule: &str, r: &Args) -> Played {
    Ok(match rule {
        "receiptKey" => {
            let performer = r.text("performer")?;
            let nonce = r.text("nonce")?;
            r.all_read()?;
            json!({"key": oversight_receipt_key(&performer, &nonce)?})
        }
        "oversightReceipt" => {
            let signer = r.signer("performer")?;
            let work_class = r.text("workClass")?;
            let measure = r.value("measure")?;
            let period = r.text("period")?;
            let artifact_digests = r.list("artifactDigests")?;
            let nonce = r.text("nonce")?;
            let independence = r.opt_text("independence")?;
            let unit = r.opt_text("unit")?;
            let id = r.opt_text("id")?;
            let at = r.opt_time("validFrom")?;
            r.all_read()?;
            json!({"credential": unsigned(oversight_receipt(&signer, &work_class, measure, &period, &artifact_digests, &nonce, &OversightReceiptOptions { independence: independence.as_deref(), unit: unit.as_deref(), id: id.as_deref() }, at)?)?})
        }
        "register" => {
            let key = r.text("key")?;
            let measure = r.value("measure")?;
            let ledger = r.opt_value("ledger")?;
            r.all_read()?;
            json!({"ledger": register_oversight_measure(&key, measure, ledger.as_ref())?})
        }
        "available" => {
            let key = r.text("key")?;
            let measure = r.value("measure")?;
            let ledger = r.opt_value("ledger")?;
            r.all_read()?;
            json!({"available": available_oversight(&key, measure, ledger.as_ref())?})
        }
        "spend" => {
            let key = r.text("key")?;
            let amount = r.value("amount")?;
            let ledger = r.opt_value("ledger")?;
            r.all_read()?;
            json!({"ledger": spend_oversight(&key, amount, ledger.as_ref())?})
        }
        "accumulate" => {
            let receipts = r.list("receipts")?;
            let step_artifacts = r.list("stepArtifacts")?;
            let period = r.text("period")?;
            let public_keys = r.value("publicKeys")?;
            let ledger = r.opt_value("ledger")?;
            let class_weights = r.opt_value("classWeights")?;
            let independence_weights = r.opt_value("independenceWeights")?;
            let pq = r.post_quantum()?;
            r.all_read()?;
            pq.check().accumulate_oversight(
                &receipts,
                &step_artifacts,
                &period,
                &public_keys,
                &AccumulateOversightOptions {
                    ledger: ledger.as_ref(),
                    class_weights: class_weights.as_ref(),
                    independence_weights: independence_weights.as_ref(),
                },
            )?
        }
        "checkRatio" => {
            let compute_measure = r.value("computeMeasure")?;
            let accumulation = r.value("accumulation")?;
            let ratio = r.value("ratio")?;
            let class_floors = r.opt_value("classFloors")?;
            r.all_read()?;
            json!({"reasons": check_oversight_ratio(compute_measure, &accumulation, ratio, class_floors.as_ref())?})
        }
        "authorizeStep" => {
            let signer = r.signer("operator")?;
            let step_id = r.text("stepId")?;
            let compute_measure = r.value("computeMeasure")?;
            let accumulation = r.value("accumulation")?;
            let ratio = r.value("ratio")?;
            let ledger = r.value("ledger")?;
            let policy_reference = r.opt_value("policyReference")?;
            let class_floors = r.opt_value("classFloors")?;
            let id = r.opt_text("id")?;
            let at = r.opt_time("validFrom")?;
            r.all_read()?;
            unsigned_member(
                authorize_oversight_step(
                    &signer,
                    &step_id,
                    compute_measure,
                    &accumulation,
                    ratio,
                    &ledger,
                    &AuthorizeOversightStepOptions {
                        policy_reference: policy_reference.as_ref(),
                        class_floors: class_floors.as_ref(),
                        id: id.as_deref(),
                    },
                    at,
                )?,
                "credential",
            )?
        }
        "verifyAuthorization" => {
            let authorization = r.value("authorization")?;
            let public_key = r.value("publicKey")?;
            let expected_ratio = r.opt_value("expectedRatio")?;
            let expected_step = r.opt_text("expectedStep")?;
            let pq = r.post_quantum()?;
            r.all_read()?;
            json!({"reasons": pq.check().verify_oversight_authorization(&authorization, &public_key, expected_ratio, expected_step.as_deref())?})
        }
        "receiptNonces" => {
            let receipts = r.list("receipts")?;
            r.all_read()?;
            json!({"nonces": receipt_nonces(&receipts)?})
        }
        other => return Err(format!("no wrapper for {other}").into()),
    })
}

#[test]
fn the_oversight_vectors() {
    play(
        "oversight",
        include_str!("../../../test-vectors/pacing/oversight.json"),
        play_oversight,
    );
}

fn play_custody(rule: &str, r: &Args) -> Played {
    Ok(match rule {
        "computeMandate" => {
            let signer = r.signer("issuer")?;
            let operator = r.text("operator")?;
            let period = r.text("period")?;
            let envelope = r.value("envelope")?;
            let per_workload_ceiling = r.opt_value("perWorkloadCeiling")?;
            let provider_envelopes = r.opt_value("providerEnvelopes")?;
            let id = r.opt_text("id")?;
            let at = r.opt_time("validFrom")?;
            r.all_read()?;
            json!({"credential": unsigned(compute_mandate(&signer, &operator, &period, envelope, &ComputeMandateOptions { per_workload_ceiling, provider_envelopes: provider_envelopes.as_ref(), id: id.as_deref() }, at)?)?})
        }
        "mandateId" => {
            let mandate = r.value("mandate")?;
            r.all_read()?;
            json!({"mandateId": mandate_id(&mandate)?})
        }
        "allocationReceipt" => {
            let signer = r.signer("signerDid")?;
            let mandate = r.value("mandate")?;
            let workload_id = r.text("workloadId")?;
            let period = r.text("period")?;
            let magnitude = r.value("magnitude")?;
            let magnitude_commitment = r.opt_text("magnitudeCommitment")?;
            let id = r.opt_text("id")?;
            let at = r.opt_time("validFrom")?;
            r.all_read()?;
            json!({"credential": unsigned(allocation_receipt(&signer, &mandate, &workload_id, &period, magnitude, magnitude_commitment.as_deref(), id.as_deref(), at)?)?})
        }
        "admissionLimit" => {
            let mandate = r.value("mandate")?;
            let mandate_public_key = r.value("mandatePublicKey")?;
            let provider_did = r.text("providerDid")?;
            let tally = r.opt_value("tally")?;
            let admitted = r.opt_value("admitted")?;
            let pq = r.post_quantum()?;
            r.all_read()?;
            pq.check().admission_limit(
                &mandate,
                &mandate_public_key,
                &provider_did,
                tally.as_ref(),
                admitted.as_ref(),
            )?
        }
        "admit" => {
            let signer = r.signer("signerDid")?;
            let mandate = r.value("mandate")?;
            let mandate_public_key = r.value("mandatePublicKey")?;
            let provider_did = r.text("providerDid")?;
            let workload_id = r.text("workloadId")?;
            let period = r.text("period")?;
            let magnitude = r.value("magnitude")?;
            let tally = r.opt_value("tally")?;
            let admitted = r.opt_value("admitted")?;
            let id = r.opt_text("id")?;
            let at = r.opt_time("validFrom")?;
            let pq = r.post_quantum()?;
            r.all_read()?;
            unsigned_member(
                pq.check().admit_workload(
                    &signer,
                    &mandate,
                    &mandate_public_key,
                    &provider_did,
                    &workload_id,
                    &period,
                    magnitude,
                    &AdmitWorkloadOptions {
                        tally: tally.as_ref(),
                        admitted: admitted.as_ref(),
                        id: id.as_deref(),
                    },
                    at,
                )?,
                "receipt",
            )?
        }
        "declaredLedger" => {
            let signer = r.signer("operator")?;
            let period = r.text("period")?;
            let entries = r.value("entries")?;
            let mandate = r.opt_value("mandate")?;
            let id = r.opt_text("id")?;
            let at = r.opt_time("validFrom")?;
            r.all_read()?;
            json!({"credential": unsigned(declared_compute_ledger(&signer, &period, &entries, mandate.as_ref(), id.as_deref(), at)?)?})
        }
        "reconcile" => {
            let ledger = r.value("ledger")?;
            let receipts = r.list("receipts")?;
            let operator_public_key = r.value("operatorPublicKey")?;
            let provider_public_keys = r.value("providerPublicKeys")?;
            let mandate = r.opt_value("mandate")?;
            let mandate_public_key = r.opt_value("mandatePublicKey")?;
            let tolerance = r.opt_value("tolerance")?;
            let pq = r.post_quantum()?;
            r.all_read()?;
            json!({"divergences": pq.check().reconcile_compute(&ledger, &receipts, &operator_public_key, &provider_public_keys, &ReconcileComputeOptions { mandate: mandate.as_ref(), mandate_public_key: mandate_public_key.as_ref(), tolerance })?})
        }
        "providerAggregate" => {
            let signer = r.signer("signerDid")?;
            let counterparty = r.text("counterparty")?;
            let period = r.text("period")?;
            let total_magnitude = r.value("totalMagnitude")?;
            let workload_count = r.opt_value("workloadCount")?;
            let id = r.opt_text("id")?;
            let at = r.opt_time("validFrom")?;
            r.all_read()?;
            json!({"credential": unsigned(provider_aggregate(&signer, &counterparty, &period, total_magnitude, workload_count, id.as_deref(), at)?)?})
        }
        other => return Err(format!("no wrapper for {other}").into()),
    })
}

#[test]
fn the_custody_vectors() {
    play(
        "custody",
        include_str!("../../../test-vectors/pacing/custody.json"),
        play_custody,
    );
}

fn play_restraint(rule: &str, r: &Args) -> Played {
    Ok(match rule {
        "workloadCommitment" => {
            let workload_id = r.text("workloadId")?;
            let salt = r.text("salt")?;
            r.all_read()?;
            json!({"workload": workload_commitment(&workload_id, &salt)?})
        }
        "workRecord" => {
            let signer = r.signer("device")?;
            let census_commitment = r.value("censusCommitment")?;
            let period = r.text("period")?;
            let workload = r.value("workload")?;
            let magnitude = r.value("magnitude")?;
            let blinding = r.opt_text("blinding")?;
            let chain_commitment = r.opt_text("chainCommitment")?;
            let chain_reveal = r.opt_text("chainReveal")?;
            let id = r.opt_text("id")?;
            let at = r.opt_time("validFrom")?;
            r.all_read()?;
            unsigned_member(
                work_record(
                    &signer,
                    &census_commitment,
                    &period,
                    &workload,
                    magnitude,
                    &WorkRecordOptions {
                        blinding: blinding.as_deref(),
                        chain_commitment: chain_commitment.as_deref(),
                        chain_reveal: chain_reveal.as_deref(),
                        id: id.as_deref(),
                    },
                    at,
                )?,
                "credential",
            )?
        }
        "periodAccounting" => {
            let census = r.value("census")?;
            let period = r.text("period")?;
            let records = r.opt_value("records")?;
            let absences = r.opt_value("absences")?;
            let prior_commitments = r.opt_value("priorCommitments")?;
            let log = r.opt_value("log")?;
            let log_entries = r.opt_value("logEntries")?;
            let digest_entries = r.opt_value("digestEntries")?;
            let device_public_keys = r.opt_value("devicePublicKeys")?;
            let operator_public_key = r.opt_value("operatorPublicKey")?;
            let pq = r.post_quantum()?;
            r.all_read()?;
            pq.check().period_accounting(
                &census,
                &period,
                &PeriodAccountingOptions {
                    records: records.as_ref(),
                    absences: absences.as_ref(),
                    prior_commitments: prior_commitments.as_ref(),
                    log: log.as_ref(),
                    log_entries: log_entries.as_ref(),
                    digest_entries: digest_entries.as_ref(),
                    device_public_keys: device_public_keys.as_ref(),
                    operator_public_key: operator_public_key.as_ref(),
                },
            )?
        }
        "newSampleSeed" => {
            r.all_read()?;
            json!({"seed": new_sample_seed()?})
        }
        "seedDigest" => {
            let seed = r.text("seed")?;
            r.all_read()?;
            json!({"seedDigest": sample_seed_digest(&seed)?})
        }
        "seedCommitment" => {
            let seed = r.text("seed")?;
            let period = r.text("period")?;
            r.all_read()?;
            json!({"entry": sample_seed_commitment(&seed, &period)?})
        }
        "seedReveal" => {
            let seed = r.text("seed")?;
            let period = r.text("period")?;
            let accounting = r.opt_value("accounting")?;
            let pq = r.post_quantum()?;
            r.all_read()?;
            json!({"entry": pq.check().sample_seed_reveal(&seed, &period, accounting.as_ref())?})
        }
        "sampleSeedFor" => {
            let verifier_seed = r.text("verifierSeed")?;
            let period = r.text("period")?;
            let period_root = r.text("periodRoot")?;
            r.all_read()?;
            json!({"seedRoot": sample_seed_for(&verifier_seed, &period, &period_root)?})
        }
        "sampleWorkloads" => {
            let seed_root = r.text("seedRoot")?;
            let handles = r.value("handles")?;
            let sample_size = r.value("sampleSize")?;
            r.all_read()?;
            json!({"selected": sample_workloads(&seed_root, &handles, sample_size)?})
        }
        "requiredSampleSize" => {
            let workload_count = r.value("workloadCount")?;
            let policy = r.opt_value("policy")?;
            r.all_read()?;
            json!({"sampleSize": required_sample_size(workload_count, policy.as_ref())?})
        }
        "buildOpenings" => {
            let accounting = r.value("accounting")?;
            let per_record = r.value("perRecord")?;
            let pq = r.post_quantum()?;
            r.all_read()?;
            json!({"openings": pq.check().build_restraint_openings(&accounting, &per_record)?})
        }
        "attestRestraint" => {
            let signer = r.signer("operator")?;
            let accounting = r.value("accounting")?;
            let ceiling = r.value("ceiling")?;
            let quota = r.value("quota")?;
            let mode = r.opt_text("mode")?;
            let openings = r.opt_value("openings")?;
            let seed_root = r.opt_text("seedRoot")?;
            let sample_size = r.opt_value("sampleSize")?;
            let external_proof = r.opt_value("externalProof")?;
            let total_opening = r.opt_value("totalOpening")?;
            let id = r.opt_text("id")?;
            let at = r.opt_time("validFrom")?;
            let pq = r.post_quantum()?;
            r.all_read()?;
            json!({"credential": unsigned(pq.check().attest_restraint(&signer, &accounting, ceiling, quota, &AttestRestraintOptions { mode: mode.as_deref(), openings: openings.as_ref(), seed_root: seed_root.as_deref(), sample_size, external_proof: external_proof.as_ref(), total_opening: total_opening.as_ref(), id: id.as_deref() }, at)?)?})
        }
        "verifyRestraint" => {
            let attestation = r.value("attestation")?;
            let operator_public_key = r.value("operatorPublicKey")?;
            let accounting = r.value("accounting")?;
            let policy = r.opt_value("policy")?;
            let sample_seed = r.opt_text("sampleSeed")?;
            let log = r.opt_value("log")?;
            let log_entries = r.opt_value("logEntries")?;
            let digest_entries = r.opt_value("digestEntries")?;
            let device_public_keys = r.opt_value("devicePublicKeys")?;
            let proof_results = r.opt_value("proofResults")?;
            let pq = r.post_quantum()?;
            r.all_read()?;
            pq.check().verify_restraint(
                &attestation,
                &operator_public_key,
                &accounting,
                &VerifyRestraintOptions {
                    policy: policy.as_ref(),
                    sample_seed: sample_seed.as_deref(),
                    log: log.as_ref(),
                    log_entries: log_entries.as_ref(),
                    digest_entries: digest_entries.as_ref(),
                    device_public_keys: device_public_keys.as_ref(),
                    proof_results: proof_results.as_ref(),
                },
            )?
        }
        other => return Err(format!("no wrapper for {other}").into()),
    })
}

#[test]
fn the_restraint_vectors() {
    play(
        "restraint",
        include_str!("../../../test-vectors/pacing/restraint.json"),
        play_restraint,
    );
}

/// These two draw fresh random bytes, so no vector holds their answers.
#[test]
fn fresh_keys_and_seeds() {
    let pair = escrow_keypair().unwrap();
    let concern = concern_object("model", "statement", &ConcernObjectOptions::default()).unwrap();
    let sealed = seal_concern(&concern, pair["publicKey"].as_str().unwrap()).unwrap();
    let key = pair["privateKey"].as_str().unwrap();
    assert_eq!(unseal_concern(&sealed, key).unwrap(), concern);

    let seed = new_sample_seed().unwrap();
    assert_ne!(seed, new_sample_seed().unwrap());
    sample_seed_digest(&seed).unwrap();
}

fn play_quorum_and_census(rule: &str, r: &Args) -> Played {
    let pq = r.post_quantum()?;
    let answer = |made: CensusAnswer| {
        let census = made.census.map(|c| {
            json!({
                "operator": c.operator, "root": c.root, "cardinality": c.cardinality,
                "deviceDids": c.device_dids, "commitment": c.commitment(),
                "commitmentDigest": c.commitment_digest,
            })
        });
        json!({"census": census, "reasons": made.reasons})
    };
    Ok(match rule {
        "buildCensus" => {
            let operator = r.text("operator")?;
            let enrollments = r.list("enrollments")?;
            let keys = r.value("publicKeys")?;
            r.all_read()?;
            answer(pq.check().build_census(&operator, &enrollments, &keys)?)
        }
        "chainCensus" => {
            let prior = r.value("prior")?;
            let whole = |name: &str| prior[name].as_str().unwrap().to_owned();
            let prior = Census {
                operator: whole("operator"),
                root: whole("root"),
                cardinality: prior["cardinality"].as_u64().unwrap(),
                device_dids: prior["deviceDids"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|d| d.as_str().unwrap().to_owned())
                    .collect(),
                commitment_digest: whole("commitmentDigest"),
            };
            let period = r.text("period")?;
            let enrollments = r.list("enrollments")?;
            let decommissions = r.list("decommissions")?;
            let before = r.list("priorEnrollments")?;
            let keys = r.value("publicKeys")?;
            r.all_read()?;
            answer(pq.check().chain_census(
                &prior,
                &period,
                &enrollments,
                &decommissions,
                &before,
                &keys,
            )?)
        }
        "verifyEpoch" => {
            let record = r.value("record")?;
            let endorsements = r.list("endorsements")?;
            let policy = r.value("policy")?;
            let keys = r.value("holderPublicKeys")?;
            r.all_read()?;
            let holders: Vec<&str> = policy["holders"]
                .as_array()
                .unwrap()
                .iter()
                .map(|h| h.as_str().unwrap())
                .collect();
            let policy = QuorumPolicy::new(&holders, policy["minimum"].as_u64().unwrap())?;
            json!({"reasons": pq.check().verify_epoch(&record, &endorsements, &policy, &keys)?})
        }
        "checkLoad" => {
            let tensors: Vec<(String, Vec<u8>)> = r
                .list("tensors")?
                .iter()
                .map(|t| {
                    let bytes = STANDARD.decode(t["bytes"].as_str().unwrap()).unwrap();
                    (t["name"].as_str().unwrap().to_owned(), bytes)
                })
                .collect();
            let mut params = json!({});
            for name in [
                "record",
                "endorsements",
                "policy",
                "holderPublicKeys",
                "deploymentClass",
                "at",
                "mldsaKeys",
                "requirePostQuantum",
            ] {
                if let Some(value) = r.opt_value(name)? {
                    params[name] = value;
                }
            }
            r.all_read()?;
            let tensors: Vec<(&str, &[u8])> =
                tensors.iter().map(|(n, b)| (n.as_str(), &b[..])).collect();
            check_load(&params, &tensors)?
        }
        other => return Err(format!("no wrapper for {other}").into()),
    })
}

fn play_any(rule: &str, r: &Args) -> Played {
    match rule {
        "headFailure" | "provenPositions" => play_ordering(rule, r),
        "admissionLimit" | "admit" | "reconcile" => play_custody(rule, r),
        "collectRound" => play_disclosure(rule, r),
        "checkAdvancement" => play_fuse(rule, r),
        "accumulate" | "verifyAuthorization" => play_oversight(rule, r),
        "decideAdmission" | "checkResults" => play_prereg(rule, r),
        "distances" | "stepCredential" | "checkStep" => play_recursion(rule, r),
        "verifyOpen" | "checkOrdering" | "verifyAmendmentChain" => play_redline(rule, r),
        "periodAccounting" | "seedReveal" | "buildOpenings" | "attestRestraint"
        | "verifyRestraint" => play_restraint(rule, r),
        _ => play_quorum_and_census(rule, r),
    }
}

/// Records with both proofs, and the same with either one missing or wrong.
#[test]
fn the_vectors_with_two_proofs() {
    play(
        "post_quantum",
        include_str!("../../../test-vectors/pacing/post_quantum.json"),
        play_any,
    );
}

/// Records made by the published 5.0.0.
#[test]
fn the_records_of_5_0_0() {
    play(
        "released_5_0_0",
        include_str!("../../../test-vectors/pacing/released_5_0_0.json"),
        play_any,
    );
}
