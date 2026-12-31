// How many steps an artifact is from a person (header only, C++17). The core's
// pacing.recursion rules.
//
// Records and nested values are JSON text, named as in the Python SDK. An option left empty
// or unset is left out. A thrown VouchError is a refusal.
//
// New in 5.0.0.

#ifndef VOUCH_PACING_RECURSION_HPP
#define VOUCH_PACING_RECURSION_HPP

#include "vouch_pacing.hpp"

namespace vouch {
namespace pacing {

// The optional inputs of authorship_credential.
struct AuthorshipCredentialOptions {
  std::optional<std::string> custody_class;
  std::optional<std::string> authorized_by;
  std::optional<std::vector<std::string>> derived_from;
  std::optional<std::string> artifact_class;
  std::optional<std::chrono::system_clock::time_point> valid_from;
  std::optional<std::string> credential_id;
  // True adds the signer's ML-DSA proof. New in 5.1.0.
  bool post_quantum = false;
};

// An authorship record, signed by its author.
inline std::string authorship_credential(
    const RecordSigner& author,
    const std::string& artifact_digest,
    const std::string& author_class,
    const AuthorshipCredentialOptions& options = {}) {
  const auto when = options.valid_from.value_or(std::chrono::system_clock::now());
  pacing_detail::Request request;
  request.text("author", author.did());
  request.text("artifactDigest", artifact_digest);
  request.text("authorClass", author_class);
  request.maybe_text("custodyClass", options.custody_class);
  request.maybe_text("authorizedBy", options.authorized_by);
  request.maybe_texts("derivedFrom", options.derived_from);
  request.maybe_text("artifactClass", options.artifact_class);
  request.time("validFrom", when);
  request.maybe_text("id", options.credential_id);
  const auto answer = request.ask("pacing.recursion.authorshipCredential");
  return pacing_detail::signed_record(author, answer, when, options.post_quantum);
}

// The optional inputs of human_review.
struct HumanReviewOptions {
  std::optional<std::string> custody_class;
  std::optional<std::string> statement;
  std::optional<std::chrono::system_clock::time_point> valid_from;
  std::optional<std::string> credential_id;
  // True adds the signer's ML-DSA proof. New in 5.1.0.
  bool post_quantum = false;
};

// A person's review of an artifact, signed by the reviewer.
inline std::string human_review(
    const RecordSigner& reviewer,
    const std::string& artifact_digest,
    const HumanReviewOptions& options = {}) {
  const auto when = options.valid_from.value_or(std::chrono::system_clock::now());
  pacing_detail::Request request;
  request.text("reviewer", reviewer.did());
  request.text("artifactDigest", artifact_digest);
  request.maybe_text("custodyClass", options.custody_class);
  request.maybe_text("statement", options.statement);
  request.time("validFrom", when);
  request.maybe_text("id", options.credential_id);
  const auto answer = request.ask("pacing.recursion.humanReview");
  return pacing_detail::signed_record(reviewer, answer, when, options.post_quantum);
}

// How many steps each artifact is from a person.
inline std::string human_distances(
    const std::vector<std::string>& graph_json,
    const std::vector<std::string>& artifacts,
    const std::string& post_quantum_json = "") {
  pacing_detail::Request request;
  request.records("graph", graph_json);
  request.texts("artifacts", artifacts);
  request.proofs(post_quantum_json);
  const auto answer = request.ask("pacing.recursion.distances");
  return pacing_detail::whole_answer(answer, {"admitted", "reasons", "distances", "reviewed", "maxHumanDistance"});
}

// The optional inputs of pipeline_step_credential.
struct PipelineStepCredentialOptions {
  std::string class_bounds_json;
  std::optional<std::string> policy_reference;
  std::optional<std::chrono::system_clock::time_point> valid_from;
  std::optional<std::string> credential_id;
  // {"mldsaKeys": {DID: ML-DSA Multikey}, "requirePostQuantum": bool}. New in 5.1.0.
  std::string post_quantum_json;
  // True adds the signer's ML-DSA proof. New in 5.1.0.
  bool post_quantum = false;
};

// A pipeline step holding the distances measured from the graph, signed by the operator.
inline std::string pipeline_step_credential(
    const RecordSigner& operator_signer,
    const std::string& step_id,
    const std::vector<std::string>& inputs,
    const std::vector<std::string>& graph_json,
    int64_t bound,
    const PipelineStepCredentialOptions& options = {}) {
  const auto when = options.valid_from.value_or(std::chrono::system_clock::now());
  pacing_detail::Request request;
  request.text("operator", operator_signer.did());
  request.text("stepId", step_id);
  request.texts("inputs", inputs);
  request.records("graph", graph_json);
  request.whole("bound", bound);
  request.maybe_json("classBounds", options.class_bounds_json);
  request.maybe_text("policyReference", options.policy_reference);
  request.time("validFrom", when);
  request.maybe_text("id", options.credential_id);
  request.proofs(options.post_quantum_json);
  const auto answer = request.ask("pacing.recursion.stepCredential");
  return pacing_detail::signed_record(operator_signer, answer, when, options.post_quantum);
}

// Why a pipeline step may not run; empty when it may.
inline std::vector<std::string> check_pipeline_step(
    const std::string& step_json,
    const std::string& operator_public_key,
    const std::vector<std::string>& graph_json,
    const std::optional<int64_t>& bound = std::nullopt,
    const std::string& class_bounds_json = "",
    const std::string& post_quantum_json = "") {
  pacing_detail::Request request;
  request.json("step", step_json);
  request.text("operatorPublicKey", operator_public_key);
  request.records("graph", graph_json);
  request.maybe_whole("bound", bound);
  request.maybe_json("classBounds", class_bounds_json);
  request.proofs(post_quantum_json);
  const auto answer = request.ask("pacing.recursion.checkStep");
  return pacing_detail::texts_member(answer, "reasons");
}

}  // namespace pacing
}  // namespace vouch

#endif  // VOUCH_PACING_RECURSION_HPP
