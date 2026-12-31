// Registering a step before it runs (header only, C++17). The core's pacing.prereg rules.
//
// Records and nested values are JSON text, named as in the Python SDK. An option left empty
// or unset is left out. A thrown VouchError is a refusal.
//
// New in 5.0.0.

#ifndef VOUCH_PACING_PREREG_HPP
#define VOUCH_PACING_PREREG_HPP

#include "vouch_pacing.hpp"

namespace vouch {
namespace pacing {

// The digest of a configuration.
inline std::string configuration_digest(const std::string& configuration_json) {
  pacing_detail::Request request;
  request.json("configuration", configuration_json);
  const auto answer = request.ask("pacing.prereg.configurationDigest");
  return pacing_detail::text_member(answer, "digest");
}

// The digest of an evaluation plan.
inline std::string evaluation_plan_digest(const std::string& evaluation_plan_json) {
  pacing_detail::Request request;
  request.json("evaluationPlan", evaluation_plan_json);
  const auto answer = request.ask("pacing.prereg.evaluationPlanDigest");
  return pacing_detail::text_member(answer, "digest");
}

// The digest of a registered step.
inline std::string step_registration_digest(const std::string& registration_json) {
  pacing_detail::Request request;
  request.json("registration", registration_json);
  const auto answer = request.ask("pacing.prereg.registrationDigest");
  return pacing_detail::text_member(answer, "digest");
}

// The optional inputs of register_step.
struct RegisterStepOptions {
  std::optional<std::chrono::system_clock::time_point> opens_at;
  std::optional<std::string> supersedes;
  std::string log_reference_json;
  std::optional<std::string> credential_id;
  // True adds the signer's ML-DSA proof. New in 5.1.0.
  bool post_quantum = false;
};

// Register a step before it begins, signed by the operator.
inline std::string register_step(
    const RecordSigner& operator_signer,
    const std::string& step_id,
    const std::string& configuration_json,
    const std::string& evaluation_plan_json,
    int64_t min_seconds,
    const std::vector<std::string>& objection_authorities,
    const RegisterStepOptions& options = {}) {
  const auto when = std::chrono::system_clock::now();
  pacing_detail::Request request;
  request.text("operator", operator_signer.did());
  request.text("stepId", step_id);
  request.json("configuration", configuration_json);
  request.json("evaluationPlan", evaluation_plan_json);
  request.whole("minSeconds", min_seconds);
  request.texts("objectionAuthorities", objection_authorities);
  request.time_or_now("opensAt", options.opens_at);
  request.maybe_text("supersedes", options.supersedes);
  request.maybe_json("logReference", options.log_reference_json);
  request.maybe_text("id", options.credential_id);
  const auto answer = request.ask("pacing.prereg.registerStep");
  return pacing_detail::signed_record(operator_signer, answer, when, options.post_quantum);
}

// The optional inputs of object_to_step.
struct ObjectToStepOptions {
  std::optional<std::string> statement;
  std::optional<std::chrono::system_clock::time_point> valid_from;
  std::optional<std::string> credential_id;
  // True adds the signer's ML-DSA proof. New in 5.1.0.
  bool post_quantum = false;
};

// An objection to a registered step, signed by the objector.
inline std::string object_to_step(
    const RecordSigner& objector,
    const std::string& registration_json,
    const std::string& reason_code,
    const ObjectToStepOptions& options = {}) {
  const auto when = options.valid_from.value_or(std::chrono::system_clock::now());
  pacing_detail::Request request;
  request.text("objector", objector.did());
  request.json("registration", registration_json);
  request.text("reasonCode", reason_code);
  request.maybe_text("statement", options.statement);
  request.time("validFrom", when);
  request.maybe_text("id", options.credential_id);
  const auto answer = request.ask("pacing.prereg.objectToStep");
  return pacing_detail::signed_record(objector, answer, when, options.post_quantum);
}

// The optional inputs of issue_execution.
struct IssueExecutionOptions {
  std::optional<int64_t> log_index;
  std::optional<int64_t> log_tree_size;
  std::optional<std::vector<std::string>> inclusion_proof;
  std::optional<std::chrono::system_clock::time_point> valid_from;
  std::optional<std::string> credential_id;
  // True adds the signer's ML-DSA proof. New in 5.1.0.
  bool post_quantum = false;
};

// The execution record of a step, signed by the operator.
inline std::string issue_execution(
    const RecordSigner& operator_signer,
    const std::string& registration_json,
    const IssueExecutionOptions& options = {}) {
  const auto when = options.valid_from.value_or(std::chrono::system_clock::now());
  pacing_detail::Request request;
  request.text("operator", operator_signer.did());
  request.json("registration", registration_json);
  request.maybe_whole("logIndex", options.log_index);
  request.maybe_whole("logTreeSize", options.log_tree_size);
  request.maybe_texts("inclusionProof", options.inclusion_proof);
  request.time("validFrom", when);
  request.maybe_text("id", options.credential_id);
  const auto answer = request.ask("pacing.prereg.issueExecution");
  return pacing_detail::signed_record(operator_signer, answer, when, options.post_quantum);
}

// When the objection window closes by the registration's own dates.
inline std::string objection_window_closes_at(const std::string& registration_json) {
  pacing_detail::Request request;
  request.json("registration", registration_json);
  const auto answer = request.ask("pacing.prereg.windowClosesAt");
  return pacing_detail::text_member(answer, "closesAt");
}

// The optional inputs of decide_step_admission.
struct DecideStepAdmissionOptions {
  std::optional<std::chrono::system_clock::time_point> now;
  std::optional<std::vector<std::string>> objections_json;
  std::string objection_public_keys_json;
  std::optional<std::string> superseded_by;
  std::string log_json;
  std::string registration_evidence_json;
  std::optional<std::chrono::system_clock::time_point> first_seen;
  std::optional<int64_t> min_window_seconds;
  std::optional<bool> allow_asserted_ordering;
  // {"mldsaKeys": {DID: ML-DSA Multikey}, "requirePostQuantum": bool}. New in 5.1.0.
  std::string post_quantum_json;
};

// May a registered step run now?
inline std::string decide_step_admission(
    const std::string& execution_json,
    const std::string& registration_json,
    const std::string& submitted_configuration_json,
    const std::string& operator_public_key,
    const DecideStepAdmissionOptions& options = {}) {
  pacing_detail::Request request;
  request.json("execution", execution_json);
  request.json("registration", registration_json);
  request.json("submittedConfiguration", submitted_configuration_json);
  request.text("operatorPublicKey", operator_public_key);
  request.time_or_now("now", options.now);
  request.maybe_records("objections", options.objections_json);
  request.maybe_json("objectionPublicKeys", options.objection_public_keys_json);
  request.maybe_text("supersededBy", options.superseded_by);
  request.maybe_json("log", options.log_json);
  request.maybe_json("registrationEvidence", options.registration_evidence_json);
  request.maybe_time("firstSeen", options.first_seen);
  request.maybe_whole("minWindowSeconds", options.min_window_seconds);
  request.maybe_flag("allowAssertedOrdering", options.allow_asserted_ordering);
  request.proofs(options.post_quantum_json);
  const auto answer = request.ask("pacing.prereg.decideAdmission");
  return pacing_detail::whole_answer(answer, {"admitted", "reason", "ordering", "windowOpensAt", "windowClosesAt"});
}

// The results of a step, signed by the operator.
inline std::string publish_step_results(
    const RecordSigner& operator_signer,
    const std::string& registration_json,
    const std::string& results_json,
    const std::optional<std::chrono::system_clock::time_point>& valid_from = std::nullopt,
    const std::optional<std::string>& credential_id = std::nullopt,
    bool post_quantum = false) {
  const auto when = valid_from.value_or(std::chrono::system_clock::now());
  pacing_detail::Request request;
  request.text("operator", operator_signer.did());
  request.json("registration", registration_json);
  request.json("results", results_json);
  request.time("validFrom", when);
  request.maybe_text("id", credential_id);
  const auto answer = request.ask("pacing.prereg.publishResults");
  return pacing_detail::signed_record(operator_signer, answer, when, post_quantum);
}

// How the results differ from what was registered; empty when they do not.
inline std::vector<std::string> check_step_results(
    const std::string& results_json,
    const std::string& registration_json,
    const std::string& operator_public_key,
    const std::string& post_quantum_json = "") {
  pacing_detail::Request request;
  request.json("results", results_json);
  request.json("registration", registration_json);
  request.text("operatorPublicKey", operator_public_key);
  request.proofs(post_quantum_json);
  const auto answer = request.ask("pacing.prereg.checkResults");
  return pacing_detail::texts_member(answer, "divergences");
}

}  // namespace pacing
}  // namespace vouch

#endif  // VOUCH_PACING_PREREG_HPP
