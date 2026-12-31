// Thresholds fixed before they are measured (header only, C++17). The core's pacing.redline
// rules.
//
// Records and nested values are JSON text, named as in the Python SDK. An option left empty
// or unset is left out. A thrown VouchError is a refusal.
//
// New in 5.0.0.

#ifndef VOUCH_PACING_REDLINE_HPP
#define VOUCH_PACING_REDLINE_HPP

#include "vouch_pacing.hpp"

namespace vouch {
namespace pacing {

// A threshold, checked and written in one form.
inline std::string redline_threshold(const std::string& threshold_json) {
  pacing_detail::Request request;
  request.json("threshold", threshold_json);
  const auto answer = request.ask("pacing.redline.threshold");
  return pacing_detail::json_member(answer, "threshold");
}

// Read a threshold an operator holds.
inline std::string redline_threshold_from_value(const std::string& value_json) {
  pacing_detail::Request request;
  request.json("value", value_json);
  const auto answer = request.ask("pacing.redline.thresholdFromDict");
  return pacing_detail::json_member(answer, "threshold");
}

// Whether a measured value crosses a threshold.
inline bool threshold_crossed(const std::string& threshold_json, double measured) {
  pacing_detail::Request request;
  request.json("threshold", threshold_json);
  request.number("measured", measured);
  const auto answer = request.ask("pacing.redline.crossed");
  return pacing_detail::yes_member(answer, "crossed");
}

// Commit a set of thresholds, with a fresh blinding for each that has none. Keep it secret.
inline std::string commit_redline_policy(
    const std::vector<std::string>& thresholds_json,
    const std::string& blindings_json = "") {
  pacing_detail::Request request;
  request.records("thresholds", thresholds_json);
  request.maybe_json("blindings", blindings_json);
  const auto answer = request.secret("pacing.redline.commitPolicy");
  return pacing_detail::json_member(answer, "policy");
}

// The root of a committed policy.
inline std::string redline_policy_root(const std::string& policy_json) {
  pacing_detail::Request request;
  request.json("policy", policy_json);
  const auto answer = request.secret("pacing.redline.policyRoot");
  return pacing_detail::whole_answer(answer, {"names", "leaves", "root", "cardinality"});
}

// Open one threshold of a policy.
inline std::string open_threshold(const std::string& policy_json, const std::string& name) {
  pacing_detail::Request request;
  request.json("policy", policy_json);
  request.text("name", name);
  const auto answer = request.secret("pacing.redline.openThreshold");
  return pacing_detail::json_member(answer, "reveal");
}

// Why an opened threshold is not in the policy; empty when it is.
inline std::vector<std::string> verify_opened_threshold(
    const std::string& reveal_json,
    const std::string& policy_json,
    const std::string& operator_public_key,
    const std::string& post_quantum_json = "") {
  pacing_detail::Request request;
  request.json("reveal", reveal_json);
  request.json("policy", policy_json);
  request.text("operatorPublicKey", operator_public_key);
  request.proofs(post_quantum_json);
  const auto answer = request.secret("pacing.redline.verifyOpen");
  return pacing_detail::texts_member(answer, "reasons");
}

// The optional inputs of publish_redline_policy.
struct PublishRedlinePolicyOptions {
  std::optional<int64_t> log_index;
  std::optional<std::string> supersedes;
  std::optional<int64_t> supersedes_index;
  std::optional<std::chrono::system_clock::time_point> valid_from;
  std::optional<std::string> credential_id;
  // True adds the signer's ML-DSA proof. New in 5.1.0.
  bool post_quantum = false;
};

// The policy commitment, which shows no threshold, signed by the operator.
inline std::string publish_redline_policy(
    const RecordSigner& operator_signer,
    const std::string& policy_json,
    const PublishRedlinePolicyOptions& options = {}) {
  const auto when = options.valid_from.value_or(std::chrono::system_clock::now());
  pacing_detail::Request request;
  request.text("operator", operator_signer.did());
  request.json("policy", policy_json);
  request.maybe_whole("logIndex", options.log_index);
  request.maybe_text("supersedes", options.supersedes);
  request.maybe_whole("supersedesIndex", options.supersedes_index);
  request.time("validFrom", when);
  request.maybe_text("id", options.credential_id);
  const auto answer = request.secret("pacing.redline.publishPolicy");
  return pacing_detail::signed_record(operator_signer, answer, when, options.post_quantum);
}

// The optional inputs of measurement_record.
struct MeasurementRecordOptions {
  std::optional<int64_t> log_index;
  std::optional<std::chrono::system_clock::time_point> valid_from;
  std::optional<std::string> credential_id;
  // True adds the signer's ML-DSA proof. New in 5.1.0.
  bool post_quantum = false;
};

// A measurement, signed by the evaluator.
inline std::string measurement_record(
    const RecordSigner& evaluator,
    const std::string& measurement,
    double value,
    const std::string& subject_of_measurement,
    const MeasurementRecordOptions& options = {}) {
  const auto when = options.valid_from.value_or(std::chrono::system_clock::now());
  pacing_detail::Request request;
  request.text("evaluator", evaluator.did());
  request.text("measurement", measurement);
  request.number("value", value);
  request.text("subjectOfMeasurement", subject_of_measurement);
  request.maybe_whole("logIndex", options.log_index);
  request.time("validFrom", when);
  request.maybe_text("id", options.credential_id);
  const auto answer = request.ask("pacing.redline.measurementRecord");
  return pacing_detail::signed_record(evaluator, answer, when, options.post_quantum);
}

// The optional inputs of check_redline_ordering.
struct CheckRedlineOrderingOptions {
  std::optional<std::string> operator_public_key;
  std::optional<std::vector<std::string>> operator_public_keys;
  std::optional<std::string> operator_did;
  std::string log_json;
  std::optional<std::vector<std::string>> log_entries_json;
  std::optional<std::vector<int64_t>> digest_entries;
  std::optional<std::vector<std::string>> policy_history_json;
  std::optional<bool> allow_asserted_ordering;
  // {"mldsaKeys": {DID: ML-DSA Multikey}, "requirePostQuantum": bool}. New in 5.1.0.
  std::string post_quantum_json;
};

// Whether a threshold was fixed before the measurement.
inline std::string check_redline_ordering(
    const std::string& policy_json,
    const std::string& measurement_json,
    const std::string& evaluator_public_key,
    const CheckRedlineOrderingOptions& options = {}) {
  pacing_detail::Request request;
  request.json("policy", policy_json);
  request.json("measurement", measurement_json);
  request.maybe_text("operatorPublicKey", options.operator_public_key);
  request.text("evaluatorPublicKey", evaluator_public_key);
  request.maybe_texts("operatorPublicKeys", options.operator_public_keys);
  request.maybe_text("operatorDid", options.operator_did);
  request.maybe_json("log", options.log_json);
  request.maybe_records("logEntries", options.log_entries_json);
  request.maybe_wholes("digestEntries", options.digest_entries);
  request.maybe_records("policyHistory", options.policy_history_json);
  request.maybe_flag("allowAssertedOrdering", options.allow_asserted_ordering);
  request.proofs(options.post_quantum_json);
  const auto answer = request.ask("pacing.redline.checkOrdering");
  return pacing_detail::whole_answer(answer, {"reasons", "ordering"});
}

// The optional inputs of verify_policy_amendments.
struct VerifyPolicyAmendmentsOptions {
  std::string log_json;
  std::string evidence_json;
  std::optional<bool> allow_asserted_ordering;
  // {"mldsaKeys": {DID: ML-DSA Multikey}, "requirePostQuantum": bool}. New in 5.1.0.
  std::string post_quantum_json;
};

// Check the versions of a policy, oldest first.
inline std::string verify_policy_amendments(
    const std::vector<std::string>& credentials_json,
    const std::string& operator_public_key,
    const VerifyPolicyAmendmentsOptions& options = {}) {
  pacing_detail::Request request;
  request.records("credentials", credentials_json);
  request.text("operatorPublicKey", operator_public_key);
  request.maybe_json("log", options.log_json);
  request.maybe_json("evidence", options.evidence_json);
  request.maybe_flag("allowAssertedOrdering", options.allow_asserted_ordering);
  request.proofs(options.post_quantum_json);
  const auto answer = request.ask("pacing.redline.verifyAmendmentChain");
  return pacing_detail::whole_answer(answer, {"reasons", "ordering"});
}

}  // namespace pacing
}  // namespace vouch

#endif  // VOUCH_PACING_REDLINE_HPP
