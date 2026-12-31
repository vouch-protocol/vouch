// The call of each pacing rule through its public function, for test_pacing_rules.cpp.
// `in` reads the request's members as the function's types. A request those types
// cannot hold (a wrong kind of value, say) is left to the plain rule call.

static std::optional<Json> call_ordering_headFailure(Read& in) {
  const auto a0 = in.json("log");
  if (!in.fits()) return std::nullopt;
  return as_maybe_text("reason", vouch::pacing::log_head_failure(a0));
}

static std::optional<Json> call_ordering_currentSize(Read& in) {
  const auto a0 = in.json("log");
  if (!in.fits()) return std::nullopt;
  return as_maybe_whole("size", vouch::pacing::log_current_size(a0));
}

static std::optional<Json> call_ordering_verifiedHead(Read& in) {
  const auto a0 = in.json("log");
  const auto a1 = in.json("treeHead");
  if (!in.fits()) return std::nullopt;
  return as_maybe_json("subject", vouch::pacing::verified_log_head(a0, a1));
}

static std::optional<Json> call_ordering_consistentWithHead(Read& in) {
  const auto a0 = in.json("log");
  const auto a1 = in.json("treeHead");
  const auto a2 = in.json("proof");
  if (!in.fits()) return std::nullopt;
  return as_flag("consistent", vouch::pacing::consistent_with_log_head(a0, a1, a2));
}

static std::optional<Json> call_ordering_logEvidence(Read& in) {
  const auto a0 = in.texts("logDigests");
  const auto a1 = in.whole("index");
  const auto a2 = in.json("treeHead");
  const auto a3 = in.maybe_json("trustedHead");
  const auto a4 = in.maybe_json("entry");
  if (!in.fits()) return std::nullopt;
  return as_json("evidence", vouch::pacing::log_evidence(a0, a1, a2, a3, a4));
}

static std::optional<Json> call_ordering_scanEvidence(Read& in) {
  const auto a0 = in.texts("logDigests");
  const auto a1 = in.records("entries");
  const auto a2 = in.json("treeHead");
  const auto a3 = in.maybe_json("trustedHead");
  const auto a4 = in.maybe_flag("everyIndex");
  if (!in.fits()) return std::nullopt;
  return as_json("evidence", vouch::pacing::scan_evidence(a0, a1, a2, a3, a4));
}

static std::optional<Json> call_ordering_asRecord(Read& in) {
  const auto a0 = in.json("entry");
  if (!in.fits()) return std::nullopt;
  return as_maybe_json("record", vouch::pacing::record_from_entry(a0));
}

static std::optional<Json> call_ordering_isOpaque(Read& in) {
  const auto a0 = in.json("entry");
  if (!in.fits()) return std::nullopt;
  return as_flag("opaque", vouch::pacing::is_opaque_entry(a0));
}

static std::optional<Json> call_ordering_signedForm(Read& in) {
  const auto a0 = in.json("record");
  if (!in.fits()) return std::nullopt;
  return as_json("record", vouch::pacing::signed_form(a0));
}

static std::optional<Json> call_ordering_positionKey(Read& in) {
  const auto a0 = in.json("record");
  if (!in.fits()) return std::nullopt;
  return as_maybe_text("key", vouch::pacing::position_key(a0));
}

static std::optional<Json> call_ordering_contentKey(Read& in) {
  const auto a0 = in.json("record");
  if (!in.fits()) return std::nullopt;
  return as_maybe_text("key", vouch::pacing::content_key(a0));
}

static std::optional<Json> call_ordering_provenPositions(Read& in) {
  const auto a0 = in.json("log");
  const auto a1 = in.json("entry");
  const auto a2 = in.json("evidence");
  if (!in.fits()) return std::nullopt;
  return as_json("positions", vouch::pacing::proven_positions(a0, a1, a2));
}

static std::optional<Json> call_ordering_provePosition(Read& in) {
  const auto a0 = in.json("log");
  const auto a1 = in.json("record");
  const auto a2 = in.json("evidence");
  if (!in.fits()) return std::nullopt;
  return as_maybe_json("position", vouch::pacing::prove_position(a0, a1, a2));
}

static std::optional<Json> call_ordering_readLog(Read& in) {
  const auto a0 = in.json("log");
  const auto a1 = in.maybe_records("entries");
  const auto a2 = in.maybe_wholes("digestEntries");
  if (!in.fits()) return std::nullopt;
  return Json::parse(vouch::pacing::read_log(a0, a1, a2));
}

static std::optional<Json> call_ordering_assertedIndex(Read& in) {
  const auto a0 = in.json("subject");
  const auto a1 = in.maybe_text("field");
  if (!in.fits()) return std::nullopt;
  return as_maybe_whole("index", vouch::pacing::asserted_index(a0, a1));
}

static std::optional<Json> call_ordering_claimedIndexConflicts(Read& in) {
  const auto a0 = in.json("subject");
  const auto a1 = in.whole("proven");
  const auto a2 = in.maybe_text("field");
  if (!in.fits()) return std::nullopt;
  return as_flag("conflicts", vouch::pacing::claimed_index_conflicts(a0, a1, a2));
}

static std::optional<Json> call_ordering_evidenceFor(Read& in) {
  const auto a0 = in.json("evidence");
  const auto a1 = in.json("record");
  if (!in.fits()) return std::nullopt;
  return as_maybe_json("evidence", vouch::pacing::evidence_for(a0, a1));
}

static std::optional<Json> call_recursion_authorshipCredential(Read& in) {
  const vouch::RecordSigner signer = signer_for(in.text("author"));
  const auto a0 = in.text("artifactDigest");
  const auto a1 = in.text("authorClass");
  const auto a2 = in.maybe_text("custodyClass");
  const auto a3 = in.maybe_text("authorizedBy");
  const auto a4 = in.maybe_texts("derivedFrom");
  const auto a5 = in.maybe_text("artifactClass");
  const auto a6 = in.stamped("validFrom");
  const auto a7 = in.maybe_text("id");
  vouch::pacing::AuthorshipCredentialOptions options;
  options.custody_class = a2;
  options.authorized_by = a3;
  options.derived_from = a4;
  options.artifact_class = a5;
  options.valid_from = a6;
  options.credential_id = a7;
  if (!in.fits()) return std::nullopt;
  return as_record(vouch::pacing::authorship_credential(signer, a0, a1, options));
}

static std::optional<Json> call_recursion_humanReview(Read& in) {
  const vouch::RecordSigner signer = signer_for(in.text("reviewer"));
  const auto a0 = in.text("artifactDigest");
  const auto a1 = in.maybe_text("custodyClass");
  const auto a2 = in.maybe_text("statement");
  const auto a3 = in.stamped("validFrom");
  const auto a4 = in.maybe_text("id");
  vouch::pacing::HumanReviewOptions options;
  options.custody_class = a1;
  options.statement = a2;
  options.valid_from = a3;
  options.credential_id = a4;
  if (!in.fits()) return std::nullopt;
  return as_record(vouch::pacing::human_review(signer, a0, options));
}

static std::optional<Json> call_recursion_distances(Read& in) {
  const auto a0 = in.records("graph");
  const auto a1 = in.texts("artifacts");
  const auto proofs = in.post_quantum();
  if (!in.fits()) return std::nullopt;
  return Json::parse(vouch::pacing::human_distances(a0, a1, proofs));
}

static std::optional<Json> call_recursion_stepCredential(Read& in) {
  const vouch::RecordSigner signer = signer_for(in.text("operator"));
  const auto a0 = in.text("stepId");
  const auto a1 = in.texts("inputs");
  const auto a2 = in.records("graph");
  const auto a3 = in.whole("bound");
  const auto a4 = in.maybe_json("classBounds");
  const auto a5 = in.maybe_text("policyReference");
  const auto a6 = in.stamped("validFrom");
  const auto a7 = in.maybe_text("id");
  vouch::pacing::PipelineStepCredentialOptions options;
  options.class_bounds_json = a4;
  options.policy_reference = a5;
  options.valid_from = a6;
  options.credential_id = a7;
  options.post_quantum_json = in.post_quantum();
  if (!in.fits()) return std::nullopt;
  return as_record(vouch::pacing::pipeline_step_credential(signer, a0, a1, a2, a3, options));
}

static std::optional<Json> call_recursion_checkStep(Read& in) {
  const auto a0 = in.json("step");
  const auto a1 = in.text("operatorPublicKey");
  const auto a2 = in.records("graph");
  const auto a3 = in.maybe_whole("bound");
  const auto a4 = in.maybe_json("classBounds");
  const auto proofs = in.post_quantum();
  if (!in.fits()) return std::nullopt;
  return as_texts("reasons", vouch::pacing::check_pipeline_step(a0, a1, a2, a3, a4, proofs));
}

static std::optional<Json> call_fuse_requiredSteps(Read& in) {
  const auto a0 = in.number("increment");
  const auto a1 = in.maybe_json("parameters");
  if (!in.fits()) return std::nullopt;
  return as_whole("steps", vouch::pacing::required_delay_steps(a0, a1));
}

static std::optional<Json> call_fuse_deriveSeed(Read& in) {
  const auto a0 = in.text("logRoot");
  const auto a1 = in.text("registrationDigest");
  if (!in.fits()) return std::nullopt;
  return as_text("seed", vouch::pacing::derive_delay_seed(a0, a1));
}

static std::optional<Json> call_fuse_evaluate(Read& in) {
  const auto a0 = in.text("seed");
  const auto a1 = in.whole("steps");
  const auto a2 = in.maybe_whole("checkpointInterval");
  if (!in.fits()) return std::nullopt;
  return as_json("proof", vouch::pacing::evaluate_delay(a0, a1, a2));
}

static std::optional<Json> call_fuse_verify(Read& in) {
  const auto a0 = in.text("seed");
  const auto a1 = in.whole("steps");
  const auto a2 = in.json("proof");
  if (!in.fits()) return std::nullopt;
  return as_flag("valid", vouch::pacing::verify_delay(a0, a1, a2));
}

static std::optional<Json> call_fuse_advancementCredential(Read& in) {
  const vouch::RecordSigner signer = signer_for(in.text("operator"));
  const auto a0 = in.text("stepId");
  const auto a1 = in.number("increment");
  const auto a2 = in.number("referencePoint");
  const auto a3 = in.number("measurement");
  const auto a4 = in.text("logRoot");
  const auto a5 = in.text("registrationDigest");
  const auto a6 = in.maybe_json("parameters");
  const auto a7 = in.maybe_whole("checkpointInterval");
  const auto a8 = in.maybe_text("deploymentClass");
  const auto a9 = in.stamped("validFrom");
  const auto a10 = in.maybe_text("id");
  vouch::pacing::AdvancementCredentialOptions options;
  options.parameters_json = a6;
  options.checkpoint_interval = a7;
  options.deployment_class = a8;
  options.valid_from = a9;
  options.credential_id = a10;
  if (!in.fits()) return std::nullopt;
  return as_record(vouch::pacing::advancement_credential(signer, a0, a1, a2, a3, a4, a5, options));
}

static std::optional<Json> call_fuse_checkAdvancement(Read& in) {
  const auto a0 = in.json("credential");
  const auto a1 = in.text("operatorPublicKey");
  const auto a2 = in.text("logRoot");
  const auto a3 = in.text("registrationDigest");
  const auto a4 = in.maybe_json("parameters");
  const auto a5 = in.maybe_number("expectedIncrement");
  const auto a6 = in.maybe_whole("maxCheckpointInterval");
  vouch::pacing::CheckAdvancementOptions options;
  options.parameters_json = a4;
  options.expected_increment = a5;
  options.max_checkpoint_interval = a6;
  options.post_quantum_json = in.post_quantum();
  if (!in.fits()) return std::nullopt;
  return as_texts("reasons", vouch::pacing::check_advancement(a0, a1, a2, a3, options));
}

static std::optional<Json> call_fuse_stageUnlock(Read& in) {
  const auto a0 = in.whole("cumulativeSteps");
  const auto a1 = in.records("stages");
  if (!in.fits()) return std::nullopt;
  return as_texts("unlocked", vouch::pacing::stage_unlock(a0, a1));
}

static std::optional<Json> call_dissent_concernObject(Read& in) {
  const auto a0 = in.text("subjectDescriptor");
  const auto a1 = in.text("statement");
  const auto a2 = in.maybe_json("evidenceAnchors");
  const auto a3 = in.maybe_json("releaseConditions");
  const auto a4 = in.maybe_time("timeLock");
  const auto a5 = in.maybe_whole("corroborationThreshold");
  const auto a6 = in.maybe_whole("maxGapSeconds");
  vouch::pacing::ConcernObjectOptions options;
  options.evidence_anchors_json = a2;
  options.release_conditions_json = a3;
  options.time_lock = a4;
  options.corroboration_threshold = a5;
  options.max_gap_seconds = a6;
  if (!in.fits()) return std::nullopt;
  return as_json("concern", vouch::pacing::concern_object(a0, a1, options));
}

static std::optional<Json> call_dissent_subjectTag(Read& in) {
  const auto a0 = in.text("subjectDescriptor");
  const auto a1 = in.text("registrySalt");
  if (!in.fits()) return std::nullopt;
  return as_text("subjectTag", vouch::pacing::subject_tag(a0, a1));
}

static std::optional<Json> call_dissent_sealConcern(Read& in) {
  const auto a0 = in.json("concern");
  const auto a1 = in.text("escrowPublicKey");
  if (!in.fits()) return std::nullopt;
  return as_json("sealed", vouch::pacing::seal_concern(a0, a1));
}

static std::optional<Json> call_dissent_unsealConcern(Read& in) {
  const auto a0 = in.json("sealed");
  const auto a1 = in.text("escrowPrivateKey");
  if (!in.fits()) return std::nullopt;
  return as_json("concern", vouch::pacing::unseal_concern(a0, a1));
}

static std::optional<Json> call_dissent_escrowKeypair(Read& in) {
  if (!in.fits()) return std::nullopt;
  return Json::parse(vouch::pacing::escrow_keypair());
}

static std::optional<Json> call_dissent_registerConcern(Read& in) {
  const auto a0 = in.json("concern");
  const auto a1 = in.text("escrowPublicKey");
  const auto a2 = in.text("registrySalt");
  const auto a3 = in.maybe_text("blinding");
  if (!in.fits()) return std::nullopt;
  return Json::parse(vouch::pacing::register_concern(a0, a1, a2, a3));
}

static std::optional<Json> call_dissent_corroborationCount(Read& in) {
  const auto a0 = in.records("entries");
  const auto a1 = in.text("tag");
  const auto a2 = in.maybe_json("authors");
  if (!in.fits()) return std::nullopt;
  return as_whole("count", vouch::pacing::corroboration_count(a0, a1, a2));
}

static std::optional<Json> call_dissent_livenessChain(Read& in) {
  const auto a0 = in.maybe_text("commitment");
  const auto a1 = in.maybe_time("lastSeen");
  const auto a2 = in.stamped("now");
  vouch::pacing::LivenessChainOptions options;
  options.commitment = a0;
  options.last_seen = a1;
  options.now = a2;
  if (!in.fits()) return std::nullopt;
  return as_json("chain", vouch::pacing::liveness_chain(options));
}

static std::optional<Json> call_dissent_pulse(Read& in) {
  const auto a0 = in.json("chain");
  const auto a1 = in.text("secret");
  const auto a2 = in.text("nextSecret");
  const auto a3 = in.maybe_time("atTime");
  const auto a4 = in.stamped("now");
  if (!in.fits()) return std::nullopt;
  return Json::parse(vouch::pacing::pulse_liveness_chain(a0, a1, a2, a3, a4));
}

static std::optional<Json> call_dissent_lapsed(Read& in) {
  const auto a0 = in.json("chain");
  const auto a1 = in.whole("maxGapSeconds");
  const auto a2 = in.stamped("atTime");
  if (!in.fits()) return std::nullopt;
  return as_flag("lapsed", vouch::pacing::liveness_lapsed(a0, a1, a2));
}

static std::optional<Json> call_dissent_evaluateRelease(Read& in) {
  const auto a0 = in.json("concern");
  const auto a1 = in.maybe_flag("authorReleased");
  const auto a2 = in.maybe_flag("escrowQuorumReleased");
  const auto a3 = in.maybe_records("registryEntries");
  const auto a4 = in.maybe_text("tag");
  const auto a5 = in.maybe_json("liveness");
  const auto a6 = in.maybe_whole("maxGapSeconds");
  const auto a7 = in.stamped("atTime");
  const auto a8 = in.maybe_json("registryAuthors");
  vouch::pacing::EvaluateConcernReleaseOptions options;
  options.author_released = a1;
  options.escrow_quorum_released = a2;
  options.registry_entries_json = a3;
  options.tag = a4;
  options.liveness_json = a5;
  options.max_gap_seconds = a6;
  options.at_time = a7;
  options.registry_authors_json = a8;
  if (!in.fits()) return std::nullopt;
  return Json::parse(vouch::pacing::evaluate_concern_release(a0, options));
}

static std::optional<Json> call_dissent_verifyRelease(Read& in) {
  const auto a0 = in.json("revealedConcern");
  const auto a1 = in.text("blinding");
  const auto a2 = in.json("registrationEntry");
  if (!in.fits()) return std::nullopt;
  return as_texts("reasons", vouch::pacing::verify_concern_release(a0, a1, a2));
}

static std::optional<Json> call_prereg_configurationDigest(Read& in) {
  const auto a0 = in.json("configuration");
  if (!in.fits()) return std::nullopt;
  return as_text("digest", vouch::pacing::configuration_digest(a0));
}

static std::optional<Json> call_prereg_evaluationPlanDigest(Read& in) {
  const auto a0 = in.json("evaluationPlan");
  if (!in.fits()) return std::nullopt;
  return as_text("digest", vouch::pacing::evaluation_plan_digest(a0));
}

static std::optional<Json> call_prereg_registrationDigest(Read& in) {
  const auto a0 = in.json("registration");
  if (!in.fits()) return std::nullopt;
  return as_text("digest", vouch::pacing::step_registration_digest(a0));
}

static std::optional<Json> call_prereg_registerStep(Read& in) {
  const vouch::RecordSigner signer = signer_for(in.text("operator"));
  const auto a0 = in.text("stepId");
  const auto a1 = in.json("configuration");
  const auto a2 = in.json("evaluationPlan");
  const auto a3 = in.whole("minSeconds");
  const auto a4 = in.texts("objectionAuthorities");
  const auto a5 = in.stamped("opensAt");
  const auto a6 = in.maybe_text("supersedes");
  const auto a7 = in.maybe_json("logReference");
  const auto a8 = in.maybe_text("id");
  vouch::pacing::RegisterStepOptions options;
  options.opens_at = a5;
  options.supersedes = a6;
  options.log_reference_json = a7;
  options.credential_id = a8;
  if (!in.fits()) return std::nullopt;
  return as_record(vouch::pacing::register_step(signer, a0, a1, a2, a3, a4, options));
}

static std::optional<Json> call_prereg_objectToStep(Read& in) {
  const vouch::RecordSigner signer = signer_for(in.text("objector"));
  const auto a0 = in.json("registration");
  const auto a1 = in.text("reasonCode");
  const auto a2 = in.maybe_text("statement");
  const auto a3 = in.stamped("validFrom");
  const auto a4 = in.maybe_text("id");
  vouch::pacing::ObjectToStepOptions options;
  options.statement = a2;
  options.valid_from = a3;
  options.credential_id = a4;
  if (!in.fits()) return std::nullopt;
  return as_record(vouch::pacing::object_to_step(signer, a0, a1, options));
}

static std::optional<Json> call_prereg_issueExecution(Read& in) {
  const vouch::RecordSigner signer = signer_for(in.text("operator"));
  const auto a0 = in.json("registration");
  const auto a1 = in.maybe_whole("logIndex");
  const auto a2 = in.maybe_whole("logTreeSize");
  const auto a3 = in.maybe_texts("inclusionProof");
  const auto a4 = in.stamped("validFrom");
  const auto a5 = in.maybe_text("id");
  vouch::pacing::IssueExecutionOptions options;
  options.log_index = a1;
  options.log_tree_size = a2;
  options.inclusion_proof = a3;
  options.valid_from = a4;
  options.credential_id = a5;
  if (!in.fits()) return std::nullopt;
  return as_record(vouch::pacing::issue_execution(signer, a0, options));
}

static std::optional<Json> call_prereg_windowClosesAt(Read& in) {
  const auto a0 = in.json("registration");
  if (!in.fits()) return std::nullopt;
  return as_text("closesAt", vouch::pacing::objection_window_closes_at(a0));
}

static std::optional<Json> call_prereg_decideAdmission(Read& in) {
  const auto a0 = in.json("execution");
  const auto a1 = in.json("registration");
  const auto a2 = in.json("submittedConfiguration");
  const auto a3 = in.text("operatorPublicKey");
  const auto a4 = in.stamped("now");
  const auto a5 = in.maybe_records("objections");
  const auto a6 = in.maybe_json("objectionPublicKeys");
  const auto a7 = in.maybe_text("supersededBy");
  const auto a8 = in.maybe_json("log");
  const auto a9 = in.maybe_json("registrationEvidence");
  const auto a10 = in.maybe_time("firstSeen");
  const auto a11 = in.maybe_whole("minWindowSeconds");
  const auto a12 = in.maybe_flag("allowAssertedOrdering");
  vouch::pacing::DecideStepAdmissionOptions options;
  options.now = a4;
  options.objections_json = a5;
  options.objection_public_keys_json = a6;
  options.superseded_by = a7;
  options.log_json = a8;
  options.registration_evidence_json = a9;
  options.first_seen = a10;
  options.min_window_seconds = a11;
  options.allow_asserted_ordering = a12;
  options.post_quantum_json = in.post_quantum();
  if (!in.fits()) return std::nullopt;
  return Json::parse(vouch::pacing::decide_step_admission(a0, a1, a2, a3, options));
}

static std::optional<Json> call_prereg_publishResults(Read& in) {
  const vouch::RecordSigner signer = signer_for(in.text("operator"));
  const auto a0 = in.json("registration");
  const auto a1 = in.json("results");
  const auto a2 = in.stamped("validFrom");
  const auto a3 = in.maybe_text("id");
  if (!in.fits()) return std::nullopt;
  return as_record(vouch::pacing::publish_step_results(signer, a0, a1, a2, a3));
}

static std::optional<Json> call_prereg_checkResults(Read& in) {
  const auto a0 = in.json("results");
  const auto a1 = in.json("registration");
  const auto a2 = in.text("operatorPublicKey");
  const auto proofs = in.post_quantum();
  if (!in.fits()) return std::nullopt;
  return as_texts("divergences", vouch::pacing::check_step_results(a0, a1, a2, proofs));
}

static std::optional<Json> call_redline_threshold(Read& in) {
  const auto a0 = in.json("threshold");
  if (!in.fits()) return std::nullopt;
  return as_json("threshold", vouch::pacing::redline_threshold(a0));
}

static std::optional<Json> call_redline_thresholdFromDict(Read& in) {
  const auto a0 = in.json("value");
  if (!in.fits()) return std::nullopt;
  return as_json("threshold", vouch::pacing::redline_threshold_from_value(a0));
}

static std::optional<Json> call_redline_crossed(Read& in) {
  const auto a0 = in.json("threshold");
  const auto a1 = in.number("measured");
  if (!in.fits()) return std::nullopt;
  return as_flag("crossed", vouch::pacing::threshold_crossed(a0, a1));
}

static std::optional<Json> call_redline_commitPolicy(Read& in) {
  const auto a0 = in.records("thresholds");
  const auto a1 = in.maybe_json("blindings");
  if (!in.fits()) return std::nullopt;
  return as_json("policy", vouch::pacing::commit_redline_policy(a0, a1));
}

static std::optional<Json> call_redline_policyRoot(Read& in) {
  const auto a0 = in.json("policy");
  if (!in.fits()) return std::nullopt;
  return Json::parse(vouch::pacing::redline_policy_root(a0));
}

static std::optional<Json> call_redline_openThreshold(Read& in) {
  const auto a0 = in.json("policy");
  const auto a1 = in.text("name");
  if (!in.fits()) return std::nullopt;
  return as_json("reveal", vouch::pacing::open_threshold(a0, a1));
}

static std::optional<Json> call_redline_verifyOpen(Read& in) {
  const auto a0 = in.json("reveal");
  const auto a1 = in.json("policy");
  const auto a2 = in.text("operatorPublicKey");
  const auto proofs = in.post_quantum();
  if (!in.fits()) return std::nullopt;
  return as_texts("reasons", vouch::pacing::verify_opened_threshold(a0, a1, a2, proofs));
}

static std::optional<Json> call_redline_publishPolicy(Read& in) {
  const vouch::RecordSigner signer = signer_for(in.text("operator"));
  const auto a0 = in.json("policy");
  const auto a1 = in.maybe_whole("logIndex");
  const auto a2 = in.maybe_text("supersedes");
  const auto a3 = in.maybe_whole("supersedesIndex");
  const auto a4 = in.stamped("validFrom");
  const auto a5 = in.maybe_text("id");
  vouch::pacing::PublishRedlinePolicyOptions options;
  options.log_index = a1;
  options.supersedes = a2;
  options.supersedes_index = a3;
  options.valid_from = a4;
  options.credential_id = a5;
  if (!in.fits()) return std::nullopt;
  return as_record(vouch::pacing::publish_redline_policy(signer, a0, options));
}

static std::optional<Json> call_redline_measurementRecord(Read& in) {
  const vouch::RecordSigner signer = signer_for(in.text("evaluator"));
  const auto a0 = in.text("measurement");
  const auto a1 = in.number("value");
  const auto a2 = in.text("subjectOfMeasurement");
  const auto a3 = in.maybe_whole("logIndex");
  const auto a4 = in.stamped("validFrom");
  const auto a5 = in.maybe_text("id");
  vouch::pacing::MeasurementRecordOptions options;
  options.log_index = a3;
  options.valid_from = a4;
  options.credential_id = a5;
  if (!in.fits()) return std::nullopt;
  return as_record(vouch::pacing::measurement_record(signer, a0, a1, a2, options));
}

static std::optional<Json> call_redline_checkOrdering(Read& in) {
  const auto a0 = in.json("policy");
  const auto a1 = in.json("measurement");
  const auto a2 = in.maybe_text("operatorPublicKey");
  const auto a3 = in.text("evaluatorPublicKey");
  const auto a4 = in.maybe_texts("operatorPublicKeys");
  const auto a5 = in.maybe_text("operatorDid");
  const auto a6 = in.maybe_json("log");
  const auto a7 = in.maybe_records("logEntries");
  const auto a8 = in.maybe_wholes("digestEntries");
  const auto a9 = in.maybe_records("policyHistory");
  const auto a10 = in.maybe_flag("allowAssertedOrdering");
  vouch::pacing::CheckRedlineOrderingOptions options;
  options.operator_public_key = a2;
  options.operator_public_keys = a4;
  options.operator_did = a5;
  options.log_json = a6;
  options.log_entries_json = a7;
  options.digest_entries = a8;
  options.policy_history_json = a9;
  options.allow_asserted_ordering = a10;
  options.post_quantum_json = in.post_quantum();
  if (!in.fits()) return std::nullopt;
  return Json::parse(vouch::pacing::check_redline_ordering(a0, a1, a3, options));
}

static std::optional<Json> call_redline_verifyAmendmentChain(Read& in) {
  const auto a0 = in.records("credentials");
  const auto a1 = in.text("operatorPublicKey");
  const auto a2 = in.maybe_json("log");
  const auto a3 = in.maybe_json("evidence");
  const auto a4 = in.maybe_flag("allowAssertedOrdering");
  vouch::pacing::VerifyPolicyAmendmentsOptions options;
  options.log_json = a2;
  options.evidence_json = a3;
  options.allow_asserted_ordering = a4;
  options.post_quantum_json = in.post_quantum();
  if (!in.fits()) return std::nullopt;
  return Json::parse(vouch::pacing::verify_policy_amendments(a0, a1, options));
}

static std::optional<Json> call_disclosure_openRound(Read& in) {
  const vouch::RecordSigner signer = signer_for(in.text("convenor"));
  const auto a0 = in.text("roundId");
  const auto a1 = in.texts("participants");
  const auto a2 = in.json("schema");
  const auto a3 = in.whole("closingIndex");
  const auto a4 = in.whole("revealIndex");
  const auto a5 = in.text("predicate");
  const auto a6 = in.maybe_text("mode");
  const auto a7 = in.maybe_number("referenceValue");
  const auto a8 = in.stamped("validFrom");
  const auto a9 = in.maybe_text("id");
  vouch::pacing::OpenDisclosureRoundOptions options;
  options.mode = a6;
  options.reference_value = a7;
  options.valid_from = a8;
  options.credential_id = a9;
  if (!in.fits()) return std::nullopt;
  return as_record(vouch::pacing::open_disclosure_round(signer, a0, a1, a2, a3, a4, a5, options));
}

static std::optional<Json> call_disclosure_descriptorDigest(Read& in) {
  const auto a0 = in.json("descriptor");
  if (!in.fits()) return std::nullopt;
  return as_text("digest", vouch::pacing::descriptor_digest(a0));
}

static std::optional<Json> call_disclosure_commitmentPayload(Read& in) {
  const auto a0 = in.text("round");
  const auto a1 = in.text("participant");
  const auto a2 = in.text("descriptor");
  const auto a3 = in.number("value");
  if (!in.fits()) return std::nullopt;
  return as_json("payload", vouch::pacing::measurement_commitment_payload(a0, a1, a2, a3));
}

static std::optional<Json> call_disclosure_commitMeasurement(Read& in) {
  const vouch::RecordSigner signer = signer_for(in.text("participant"));
  const auto a0 = in.json("descriptor");
  const auto a1 = in.number("value");
  const auto a2 = in.text("blinding");
  const auto a3 = in.maybe_whole("logIndex");
  const auto a4 = in.stamped("validFrom");
  const auto a5 = in.maybe_text("id");
  vouch::pacing::CommitMeasurementOptions options;
  options.log_index = a3;
  options.valid_from = a4;
  options.credential_id = a5;
  if (!in.fits()) return std::nullopt;
  return as_record(vouch::pacing::commit_measurement(signer, a0, a1, a2, options));
}

static std::optional<Json> call_disclosure_revealMeasurement(Read& in) {
  const vouch::RecordSigner signer = signer_for(in.text("participant"));
  const auto a0 = in.json("descriptor");
  const auto a1 = in.number("value");
  const auto a2 = in.text("blinding");
  const auto a3 = in.maybe_whole("logIndex");
  const auto a4 = in.stamped("validFrom");
  const auto a5 = in.maybe_text("id");
  vouch::pacing::RevealMeasurementOptions options;
  options.log_index = a3;
  options.valid_from = a4;
  options.credential_id = a5;
  if (!in.fits()) return std::nullopt;
  return as_record(vouch::pacing::reveal_measurement(signer, a0, a1, a2, options));
}

static std::optional<Json> call_disclosure_isClosed(Read& in) {
  const auto a0 = in.json("descriptor");
  const auto a1 = in.whole("logSize");
  if (!in.fits()) return std::nullopt;
  return as_flag("closed", vouch::pacing::disclosure_round_closed(a0, a1));
}

static std::optional<Json> call_disclosure_collectRound(Read& in) {
  const auto a0 = in.json("descriptor");
  const auto a1 = in.records("commitments");
  const auto a2 = in.records("reveals");
  const auto a3 = in.json("participantPublicKeys");
  const auto a4 = in.text("convenorPublicKey");
  const auto a5 = in.maybe_whole("logSize");
  const auto a6 = in.maybe_json("log");
  const auto a7 = in.maybe_json("evidence");
  const auto a8 = in.maybe_flag("allowAssertedOrdering");
  vouch::pacing::CollectDisclosureRoundOptions options;
  options.log_size = a5;
  options.log_json = a6;
  options.evidence_json = a7;
  options.allow_asserted_ordering = a8;
  options.post_quantum_json = in.post_quantum();
  if (!in.fits()) return std::nullopt;
  return Json::parse(vouch::pacing::collect_disclosure_round(a0, a1, a2, a3, a4, options));
}

static std::optional<Json> call_disclosure_closureRecord(Read& in) {
  const vouch::RecordSigner signer = signer_for(in.text("signer"));
  const auto a0 = in.json("descriptor");
  const auto a1 = in.json("state");
  const auto a2 = in.whole("logSize");
  const auto a3 = in.stamped("validFrom");
  const auto a4 = in.maybe_text("id");
  if (!in.fits()) return std::nullopt;
  return as_record(vouch::pacing::disclosure_closure_record(signer, a0, a1, a2, a3, a4));
}

static std::optional<Json> call_disclosure_evaluatePredicate(Read& in) {
  const auto a0 = in.json("descriptor");
  const auto a1 = in.json("state");
  const auto a2 = in.maybe_number("threshold");
  if (!in.fits()) return std::nullopt;
  return as_json("evaluation", vouch::pacing::evaluate_disclosure_predicate(a0, a1, a2));
}

static std::optional<Json> call_disclosure_absoluteFromOrdinal(Read& in) {
  const auto a0 = in.json("descriptor");
  const auto a1 = in.number("difference");
  if (!in.fits()) return std::nullopt;
  return as_number("value", vouch::pacing::absolute_from_ordinal(a0, a1));
}

static std::optional<Json> call_oversight_receiptKey(Read& in) {
  const auto a0 = in.text("performer");
  const auto a1 = in.text("nonce");
  if (!in.fits()) return std::nullopt;
  return as_text("key", vouch::pacing::oversight_receipt_key(a0, a1));
}

static std::optional<Json> call_oversight_oversightReceipt(Read& in) {
  const vouch::RecordSigner signer = signer_for(in.text("performer"));
  const auto a0 = in.text("workClass");
  const auto a1 = in.number("measure");
  const auto a2 = in.text("period");
  const auto a3 = in.texts("artifactDigests");
  const auto a4 = in.text("nonce");
  const auto a5 = in.maybe_text("independence");
  const auto a6 = in.maybe_text("unit");
  const auto a7 = in.stamped("validFrom");
  const auto a8 = in.maybe_text("id");
  vouch::pacing::OversightReceiptOptions options;
  options.independence = a5;
  options.unit = a6;
  options.valid_from = a7;
  options.credential_id = a8;
  if (!in.fits()) return std::nullopt;
  return as_record(vouch::pacing::oversight_receipt(signer, a0, a1, a2, a3, a4, options));
}

static std::optional<Json> call_oversight_register(Read& in) {
  const auto a0 = in.maybe_json("ledger");
  const auto a1 = in.text("key");
  const auto a2 = in.number("measure");
  if (!in.fits()) return std::nullopt;
  return as_json("ledger", vouch::pacing::register_oversight_measure(a1, a2, a0));
}

static std::optional<Json> call_oversight_available(Read& in) {
  const auto a0 = in.maybe_json("ledger");
  const auto a1 = in.text("key");
  const auto a2 = in.number("measure");
  if (!in.fits()) return std::nullopt;
  return as_number("available", vouch::pacing::available_oversight(a1, a2, a0));
}

static std::optional<Json> call_oversight_spend(Read& in) {
  const auto a0 = in.maybe_json("ledger");
  const auto a1 = in.text("key");
  const auto a2 = in.number("amount");
  if (!in.fits()) return std::nullopt;
  return as_json("ledger", vouch::pacing::spend_oversight(a1, a2, a0));
}

static std::optional<Json> call_oversight_accumulate(Read& in) {
  const auto a0 = in.records("receipts");
  const auto a1 = in.texts("stepArtifacts");
  const auto a2 = in.text("period");
  const auto a3 = in.json("publicKeys");
  const auto a4 = in.maybe_json("ledger");
  const auto a5 = in.maybe_json("classWeights");
  const auto a6 = in.maybe_json("independenceWeights");
  vouch::pacing::AccumulateOversightOptions options;
  options.ledger_json = a4;
  options.class_weights_json = a5;
  options.independence_weights_json = a6;
  options.post_quantum_json = in.post_quantum();
  if (!in.fits()) return std::nullopt;
  return Json::parse(vouch::pacing::accumulate_oversight(a0, a1, a2, a3, options));
}

static std::optional<Json> call_oversight_checkRatio(Read& in) {
  const auto a0 = in.number("computeMeasure");
  const auto a1 = in.json("accumulation");
  const auto a2 = in.number("ratio");
  const auto a3 = in.maybe_json("classFloors");
  if (!in.fits()) return std::nullopt;
  return as_texts("reasons", vouch::pacing::check_oversight_ratio(a0, a1, a2, a3));
}

static std::optional<Json> call_oversight_authorizeStep(Read& in) {
  const vouch::RecordSigner signer = signer_for(in.text("operator"));
  const auto a0 = in.text("stepId");
  const auto a1 = in.number("computeMeasure");
  const auto a2 = in.json("accumulation");
  const auto a3 = in.number("ratio");
  const auto a4 = in.json("ledger");
  const auto a5 = in.maybe_text("policyReference");
  const auto a6 = in.maybe_json("classFloors");
  const auto a7 = in.stamped("validFrom");
  const auto a8 = in.maybe_text("id");
  vouch::pacing::AuthorizeOversightStepOptions options;
  options.policy_reference = a5;
  options.class_floors_json = a6;
  options.valid_from = a7;
  options.credential_id = a8;
  if (!in.fits()) return std::nullopt;
  return unsigned_within(vouch::pacing::authorize_oversight_step(signer, a0, a1, a2, a3, a4, options), "credential");
}

static std::optional<Json> call_oversight_verifyAuthorization(Read& in) {
  const auto a0 = in.json("authorization");
  const auto a1 = in.text("publicKey");
  const auto a2 = in.maybe_number("expectedRatio");
  const auto a3 = in.maybe_text("expectedStep");
  const auto proofs = in.post_quantum();
  if (!in.fits()) return std::nullopt;
  return as_texts("reasons", vouch::pacing::verify_oversight_authorization(a0, a1, a2, a3, proofs));
}

static std::optional<Json> call_oversight_receiptNonces(Read& in) {
  const auto a0 = in.records("receipts");
  if (!in.fits()) return std::nullopt;
  return as_texts("nonces", vouch::pacing::receipt_nonces(a0));
}

static std::optional<Json> call_custody_computeMandate(Read& in) {
  const vouch::RecordSigner signer = signer_for(in.text("issuer"));
  const auto a0 = in.text("operator");
  const auto a1 = in.text("period");
  const auto a2 = in.whole("envelope");
  const auto a3 = in.maybe_whole("perWorkloadCeiling");
  const auto a4 = in.maybe_json("providerEnvelopes");
  const auto a5 = in.stamped("validFrom");
  const auto a6 = in.maybe_text("id");
  vouch::pacing::ComputeMandateOptions options;
  options.per_workload_ceiling = a3;
  options.provider_envelopes_json = a4;
  options.valid_from = a5;
  options.credential_id = a6;
  if (!in.fits()) return std::nullopt;
  return as_record(vouch::pacing::compute_mandate(signer, a0, a1, a2, options));
}

static std::optional<Json> call_custody_mandateId(Read& in) {
  const auto a0 = in.json("mandate");
  if (!in.fits()) return std::nullopt;
  return as_text("mandateId", vouch::pacing::mandate_id(a0));
}

static std::optional<Json> call_custody_allocationReceipt(Read& in) {
  const vouch::RecordSigner signer = signer_for(in.text("signerDid"));
  const auto a0 = in.json("mandate");
  const auto a1 = in.text("workloadId");
  const auto a2 = in.text("period");
  const auto a3 = in.whole("magnitude");
  const auto a4 = in.maybe_text("magnitudeCommitment");
  const auto a5 = in.stamped("validFrom");
  const auto a6 = in.maybe_text("id");
  vouch::pacing::AllocationReceiptOptions options;
  options.magnitude_commitment = a4;
  options.valid_from = a5;
  options.credential_id = a6;
  if (!in.fits()) return std::nullopt;
  return as_record(vouch::pacing::allocation_receipt(signer, a0, a1, a2, a3, options));
}

static std::optional<Json> call_custody_admissionLimit(Read& in) {
  const auto a0 = in.json("mandate");
  const auto a1 = in.text("mandatePublicKey");
  const auto a2 = in.text("providerDid");
  const auto a3 = in.maybe_whole("tally");
  const auto a4 = in.maybe_json("admitted");
  const auto proofs = in.post_quantum();
  if (!in.fits()) return std::nullopt;
  return Json::parse(vouch::pacing::admission_limit(a0, a1, a2, a3, a4, proofs));
}

static std::optional<Json> call_custody_admit(Read& in) {
  const vouch::RecordSigner signer = signer_for(in.text("signerDid"));
  const auto a0 = in.json("mandate");
  const auto a1 = in.text("mandatePublicKey");
  const auto a2 = in.text("providerDid");
  const auto a3 = in.text("workloadId");
  const auto a4 = in.text("period");
  const auto a5 = in.whole("magnitude");
  const auto a6 = in.maybe_whole("tally");
  const auto a7 = in.maybe_json("admitted");
  const auto a8 = in.stamped("validFrom");
  const auto a9 = in.maybe_text("id");
  vouch::pacing::AdmitWorkloadOptions options;
  options.tally = a6;
  options.admitted_json = a7;
  options.valid_from = a8;
  options.credential_id = a9;
  options.post_quantum_json = in.post_quantum();
  if (!in.fits()) return std::nullopt;
  return unsigned_within(vouch::pacing::admit_workload(signer, a0, a1, a2, a3, a4, a5, options), "receipt");
}

static std::optional<Json> call_custody_declaredLedger(Read& in) {
  const vouch::RecordSigner signer = signer_for(in.text("operator"));
  const auto a0 = in.text("period");
  const auto a1 = in.records("entries");
  const auto a2 = in.maybe_json("mandate");
  const auto a3 = in.stamped("validFrom");
  const auto a4 = in.maybe_text("id");
  vouch::pacing::DeclaredComputeLedgerOptions options;
  options.mandate_json = a2;
  options.valid_from = a3;
  options.credential_id = a4;
  if (!in.fits()) return std::nullopt;
  return as_record(vouch::pacing::declared_compute_ledger(signer, a0, a1, options));
}

static std::optional<Json> call_custody_reconcile(Read& in) {
  const auto a0 = in.json("ledger");
  const auto a1 = in.records("receipts");
  const auto a2 = in.text("operatorPublicKey");
  const auto a3 = in.json("providerPublicKeys");
  const auto a4 = in.maybe_json("mandate");
  const auto a5 = in.maybe_text("mandatePublicKey");
  const auto a6 = in.maybe_whole("tolerance");
  vouch::pacing::ReconcileComputeOptions options;
  options.mandate_json = a4;
  options.mandate_public_key = a5;
  options.tolerance = a6;
  options.post_quantum_json = in.post_quantum();
  if (!in.fits()) return std::nullopt;
  return as_json("divergences", vouch::pacing::reconcile_compute(a0, a1, a2, a3, options));
}

static std::optional<Json> call_custody_providerAggregate(Read& in) {
  const vouch::RecordSigner signer = signer_for(in.text("signerDid"));
  const auto a0 = in.text("counterparty");
  const auto a1 = in.text("period");
  const auto a2 = in.whole("totalMagnitude");
  const auto a3 = in.maybe_whole("workloadCount");
  const auto a4 = in.stamped("validFrom");
  const auto a5 = in.maybe_text("id");
  vouch::pacing::ProviderAggregateOptions options;
  options.workload_count = a3;
  options.valid_from = a4;
  options.credential_id = a5;
  if (!in.fits()) return std::nullopt;
  return as_record(vouch::pacing::provider_aggregate(signer, a0, a1, a2, options));
}

static std::optional<Json> call_restraint_workloadCommitment(Read& in) {
  const auto a0 = in.text("workloadId");
  const auto a1 = in.text("salt");
  if (!in.fits()) return std::nullopt;
  return as_text("workload", vouch::pacing::workload_commitment(a0, a1));
}

static std::optional<Json> call_restraint_workRecord(Read& in) {
  const vouch::RecordSigner signer = signer_for(in.text("device"));
  const auto a0 = in.text("censusCommitment");
  const auto a1 = in.text("period");
  const auto a2 = in.text("workload");
  const auto a3 = in.whole("magnitude");
  const auto a4 = in.maybe_text("blinding");
  const auto a5 = in.maybe_text("chainCommitment");
  const auto a6 = in.maybe_text("chainReveal");
  const auto a7 = in.stamped("validFrom");
  const auto a8 = in.maybe_text("id");
  vouch::pacing::WorkRecordOptions options;
  options.blinding = a4;
  options.chain_commitment = a5;
  options.chain_reveal = a6;
  options.valid_from = a7;
  options.credential_id = a8;
  if (!in.fits()) return std::nullopt;
  return unsigned_within(vouch::pacing::work_record(signer, a0, a1, a2, a3, options), "credential");
}

static std::optional<Json> call_restraint_periodAccounting(Read& in) {
  const auto a0 = in.json("census");
  const auto a1 = in.text("period");
  const auto a2 = in.maybe_records("records");
  const auto a3 = in.maybe_records("absences");
  const auto a4 = in.maybe_json("priorCommitments");
  const auto a5 = in.maybe_json("log");
  const auto a6 = in.maybe_records("logEntries");
  const auto a7 = in.maybe_wholes("digestEntries");
  const auto a8 = in.maybe_json("devicePublicKeys");
  const auto a9 = in.maybe_text("operatorPublicKey");
  vouch::pacing::PeriodAccountingOptions options;
  options.records_json = a2;
  options.absences_json = a3;
  options.prior_commitments_json = a4;
  options.log_json = a5;
  options.log_entries_json = a6;
  options.digest_entries = a7;
  options.device_public_keys_json = a8;
  options.operator_public_key = a9;
  options.post_quantum_json = in.post_quantum();
  if (!in.fits()) return std::nullopt;
  return Json::parse(vouch::pacing::period_accounting(a0, a1, options));
}

static std::optional<Json> call_restraint_newSampleSeed(Read& in) {
  if (!in.fits()) return std::nullopt;
  return as_text("seed", vouch::pacing::new_sample_seed());
}

static std::optional<Json> call_restraint_seedDigest(Read& in) {
  const auto a0 = in.text("seed");
  if (!in.fits()) return std::nullopt;
  return as_text("seedDigest", vouch::pacing::sample_seed_digest(a0));
}

static std::optional<Json> call_restraint_seedCommitment(Read& in) {
  const auto a0 = in.text("seed");
  const auto a1 = in.text("period");
  if (!in.fits()) return std::nullopt;
  return as_json("entry", vouch::pacing::sample_seed_commitment(a0, a1));
}

static std::optional<Json> call_restraint_seedReveal(Read& in) {
  const auto a0 = in.text("seed");
  const auto a1 = in.text("period");
  const auto a2 = in.maybe_json("accounting");
  const auto proofs = in.post_quantum();
  if (!in.fits()) return std::nullopt;
  return as_json("entry", vouch::pacing::sample_seed_reveal(a0, a1, a2, proofs));
}

static std::optional<Json> call_restraint_sampleSeedFor(Read& in) {
  const auto a0 = in.text("verifierSeed");
  const auto a1 = in.text("period");
  const auto a2 = in.text("periodRoot");
  if (!in.fits()) return std::nullopt;
  return as_text("seedRoot", vouch::pacing::sample_seed_for(a0, a1, a2));
}

static std::optional<Json> call_restraint_sampleWorkloads(Read& in) {
  const auto a0 = in.text("seedRoot");
  const auto a1 = in.texts("handles");
  const auto a2 = in.whole("sampleSize");
  if (!in.fits()) return std::nullopt;
  return as_texts("selected", vouch::pacing::sample_workloads(a0, a1, a2));
}

static std::optional<Json> call_restraint_requiredSampleSize(Read& in) {
  const auto a0 = in.maybe_json("policy");
  const auto a1 = in.whole("workloadCount");
  if (!in.fits()) return std::nullopt;
  return as_whole("sampleSize", vouch::pacing::required_sample_size(a1, a0));
}

static std::optional<Json> call_restraint_buildOpenings(Read& in) {
  const auto a0 = in.json("accounting");
  const auto a1 = in.json("perRecord");
  const auto proofs = in.post_quantum();
  if (!in.fits()) return std::nullopt;
  return as_json("openings", vouch::pacing::build_restraint_openings(a0, a1, proofs));
}

static std::optional<Json> call_restraint_attestRestraint(Read& in) {
  const vouch::RecordSigner signer = signer_for(in.text("operator"));
  const auto a0 = in.json("accounting");
  const auto a1 = in.whole("ceiling");
  const auto a2 = in.whole("quota");
  const auto a3 = in.maybe_text("mode");
  const auto a4 = in.maybe_records("openings");
  const auto a5 = in.maybe_text("seedRoot");
  const auto a6 = in.maybe_whole("sampleSize");
  const auto a7 = in.maybe_json("externalProof");
  const auto a8 = in.maybe_json("totalOpening");
  const auto a9 = in.stamped("validFrom");
  const auto a10 = in.maybe_text("id");
  vouch::pacing::AttestRestraintOptions options;
  options.mode = a3;
  options.openings_json = a4;
  options.seed_root = a5;
  options.sample_size = a6;
  options.external_proof_json = a7;
  options.total_opening_json = a8;
  options.valid_from = a9;
  options.credential_id = a10;
  options.post_quantum_json = in.post_quantum();
  if (!in.fits()) return std::nullopt;
  return as_record(vouch::pacing::attest_restraint(signer, a0, a1, a2, options));
}

static std::optional<Json> call_restraint_verifyRestraint(Read& in) {
  const auto a0 = in.json("attestation");
  const auto a1 = in.text("operatorPublicKey");
  const auto a2 = in.json("accounting");
  const auto a3 = in.maybe_json("policy");
  const auto a4 = in.maybe_text("sampleSeed");
  const auto a5 = in.maybe_json("log");
  const auto a6 = in.maybe_records("logEntries");
  const auto a7 = in.maybe_wholes("digestEntries");
  const auto a8 = in.maybe_json("devicePublicKeys");
  const auto a9 = in.maybe_json("proofResults");
  vouch::pacing::VerifyRestraintOptions options;
  options.policy_json = a3;
  options.sample_seed = a4;
  options.log_json = a5;
  options.log_entries_json = a6;
  options.digest_entries = a7;
  options.device_public_keys_json = a8;
  options.proof_results_json = a9;
  options.post_quantum_json = in.post_quantum();
  if (!in.fits()) return std::nullopt;
  return Json::parse(vouch::pacing::verify_restraint(a0, a1, a2, options));
}

static const std::map<std::string, std::optional<Json> (*)(Read&)> kCalls = {
    {"pacing.ordering.headFailure", call_ordering_headFailure},
    {"pacing.ordering.currentSize", call_ordering_currentSize},
    {"pacing.ordering.verifiedHead", call_ordering_verifiedHead},
    {"pacing.ordering.consistentWithHead", call_ordering_consistentWithHead},
    {"pacing.ordering.logEvidence", call_ordering_logEvidence},
    {"pacing.ordering.scanEvidence", call_ordering_scanEvidence},
    {"pacing.ordering.asRecord", call_ordering_asRecord},
    {"pacing.ordering.isOpaque", call_ordering_isOpaque},
    {"pacing.ordering.signedForm", call_ordering_signedForm},
    {"pacing.ordering.positionKey", call_ordering_positionKey},
    {"pacing.ordering.contentKey", call_ordering_contentKey},
    {"pacing.ordering.provenPositions", call_ordering_provenPositions},
    {"pacing.ordering.provePosition", call_ordering_provePosition},
    {"pacing.ordering.readLog", call_ordering_readLog},
    {"pacing.ordering.assertedIndex", call_ordering_assertedIndex},
    {"pacing.ordering.claimedIndexConflicts", call_ordering_claimedIndexConflicts},
    {"pacing.ordering.evidenceFor", call_ordering_evidenceFor},
    {"pacing.recursion.authorshipCredential", call_recursion_authorshipCredential},
    {"pacing.recursion.humanReview", call_recursion_humanReview},
    {"pacing.recursion.distances", call_recursion_distances},
    {"pacing.recursion.stepCredential", call_recursion_stepCredential},
    {"pacing.recursion.checkStep", call_recursion_checkStep},
    {"pacing.fuse.requiredSteps", call_fuse_requiredSteps},
    {"pacing.fuse.deriveSeed", call_fuse_deriveSeed},
    {"pacing.fuse.evaluate", call_fuse_evaluate},
    {"pacing.fuse.verify", call_fuse_verify},
    {"pacing.fuse.advancementCredential", call_fuse_advancementCredential},
    {"pacing.fuse.checkAdvancement", call_fuse_checkAdvancement},
    {"pacing.fuse.stageUnlock", call_fuse_stageUnlock},
    {"pacing.dissent.concernObject", call_dissent_concernObject},
    {"pacing.dissent.subjectTag", call_dissent_subjectTag},
    {"pacing.dissent.sealConcern", call_dissent_sealConcern},
    {"pacing.dissent.unsealConcern", call_dissent_unsealConcern},
    {"pacing.dissent.escrowKeypair", call_dissent_escrowKeypair},
    {"pacing.dissent.registerConcern", call_dissent_registerConcern},
    {"pacing.dissent.corroborationCount", call_dissent_corroborationCount},
    {"pacing.dissent.livenessChain", call_dissent_livenessChain},
    {"pacing.dissent.pulse", call_dissent_pulse},
    {"pacing.dissent.lapsed", call_dissent_lapsed},
    {"pacing.dissent.evaluateRelease", call_dissent_evaluateRelease},
    {"pacing.dissent.verifyRelease", call_dissent_verifyRelease},
    {"pacing.prereg.configurationDigest", call_prereg_configurationDigest},
    {"pacing.prereg.evaluationPlanDigest", call_prereg_evaluationPlanDigest},
    {"pacing.prereg.registrationDigest", call_prereg_registrationDigest},
    {"pacing.prereg.registerStep", call_prereg_registerStep},
    {"pacing.prereg.objectToStep", call_prereg_objectToStep},
    {"pacing.prereg.issueExecution", call_prereg_issueExecution},
    {"pacing.prereg.windowClosesAt", call_prereg_windowClosesAt},
    {"pacing.prereg.decideAdmission", call_prereg_decideAdmission},
    {"pacing.prereg.publishResults", call_prereg_publishResults},
    {"pacing.prereg.checkResults", call_prereg_checkResults},
    {"pacing.redline.threshold", call_redline_threshold},
    {"pacing.redline.thresholdFromDict", call_redline_thresholdFromDict},
    {"pacing.redline.crossed", call_redline_crossed},
    {"pacing.redline.commitPolicy", call_redline_commitPolicy},
    {"pacing.redline.policyRoot", call_redline_policyRoot},
    {"pacing.redline.openThreshold", call_redline_openThreshold},
    {"pacing.redline.verifyOpen", call_redline_verifyOpen},
    {"pacing.redline.publishPolicy", call_redline_publishPolicy},
    {"pacing.redline.measurementRecord", call_redline_measurementRecord},
    {"pacing.redline.checkOrdering", call_redline_checkOrdering},
    {"pacing.redline.verifyAmendmentChain", call_redline_verifyAmendmentChain},
    {"pacing.disclosure.openRound", call_disclosure_openRound},
    {"pacing.disclosure.descriptorDigest", call_disclosure_descriptorDigest},
    {"pacing.disclosure.commitmentPayload", call_disclosure_commitmentPayload},
    {"pacing.disclosure.commitMeasurement", call_disclosure_commitMeasurement},
    {"pacing.disclosure.revealMeasurement", call_disclosure_revealMeasurement},
    {"pacing.disclosure.isClosed", call_disclosure_isClosed},
    {"pacing.disclosure.collectRound", call_disclosure_collectRound},
    {"pacing.disclosure.closureRecord", call_disclosure_closureRecord},
    {"pacing.disclosure.evaluatePredicate", call_disclosure_evaluatePredicate},
    {"pacing.disclosure.absoluteFromOrdinal", call_disclosure_absoluteFromOrdinal},
    {"pacing.oversight.receiptKey", call_oversight_receiptKey},
    {"pacing.oversight.oversightReceipt", call_oversight_oversightReceipt},
    {"pacing.oversight.register", call_oversight_register},
    {"pacing.oversight.available", call_oversight_available},
    {"pacing.oversight.spend", call_oversight_spend},
    {"pacing.oversight.accumulate", call_oversight_accumulate},
    {"pacing.oversight.checkRatio", call_oversight_checkRatio},
    {"pacing.oversight.authorizeStep", call_oversight_authorizeStep},
    {"pacing.oversight.verifyAuthorization", call_oversight_verifyAuthorization},
    {"pacing.oversight.receiptNonces", call_oversight_receiptNonces},
    {"pacing.custody.computeMandate", call_custody_computeMandate},
    {"pacing.custody.mandateId", call_custody_mandateId},
    {"pacing.custody.allocationReceipt", call_custody_allocationReceipt},
    {"pacing.custody.admissionLimit", call_custody_admissionLimit},
    {"pacing.custody.admit", call_custody_admit},
    {"pacing.custody.declaredLedger", call_custody_declaredLedger},
    {"pacing.custody.reconcile", call_custody_reconcile},
    {"pacing.custody.providerAggregate", call_custody_providerAggregate},
    {"pacing.restraint.workloadCommitment", call_restraint_workloadCommitment},
    {"pacing.restraint.workRecord", call_restraint_workRecord},
    {"pacing.restraint.periodAccounting", call_restraint_periodAccounting},
    {"pacing.restraint.newSampleSeed", call_restraint_newSampleSeed},
    {"pacing.restraint.seedDigest", call_restraint_seedDigest},
    {"pacing.restraint.seedCommitment", call_restraint_seedCommitment},
    {"pacing.restraint.seedReveal", call_restraint_seedReveal},
    {"pacing.restraint.sampleSeedFor", call_restraint_sampleSeedFor},
    {"pacing.restraint.sampleWorkloads", call_restraint_sampleWorkloads},
    {"pacing.restraint.requiredSampleSize", call_restraint_requiredSampleSize},
    {"pacing.restraint.buildOpenings", call_restraint_buildOpenings},
    {"pacing.restraint.attestRestraint", call_restraint_attestRestraint},
    {"pacing.restraint.verifyRestraint", call_restraint_verifyRestraint},
};
