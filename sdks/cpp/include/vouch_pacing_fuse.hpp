// The sequential delay between capability steps (header only, C++17). The core's
// pacing.fuse rules.
//
// Records and nested values are JSON text, named as in the Python SDK. An option left empty
// or unset is left out. A thrown VouchError is a refusal.
//
// New in 5.0.0.

#ifndef VOUCH_PACING_FUSE_HPP
#define VOUCH_PACING_FUSE_HPP

#include "vouch_pacing.hpp"

namespace vouch {
namespace pacing {

// How many delay steps an increment needs.
inline uint64_t required_delay_steps(double increment, const std::string& parameters_json = "") {
  pacing_detail::Request request;
  request.number("increment", increment);
  request.maybe_json("parameters", parameters_json);
  const auto answer = request.ask("pacing.fuse.requiredSteps");
  return pacing_detail::whole_member(answer, "steps");
}

// The seed of a delay.
inline std::string derive_delay_seed(const std::string& log_root, const std::string& registration_digest) {
  pacing_detail::Request request;
  request.text("logRoot", log_root);
  request.text("registrationDigest", registration_digest);
  const auto answer = request.ask("pacing.fuse.deriveSeed");
  return pacing_detail::text_member(answer, "seed");
}

// Run the delay and give its proof.
inline std::string evaluate_delay(
    const std::string& seed,
    int64_t steps,
    const std::optional<int64_t>& checkpoint_interval = std::nullopt) {
  pacing_detail::Request request;
  request.text("seed", seed);
  request.whole("steps", steps);
  request.maybe_whole("checkpointInterval", checkpoint_interval);
  const auto answer = request.ask("pacing.fuse.evaluate");
  return pacing_detail::json_member(answer, "proof");
}

// Check a delay proof.
inline bool verify_delay(const std::string& seed, int64_t steps, const std::string& proof_json) {
  pacing_detail::Request request;
  request.text("seed", seed);
  request.whole("steps", steps);
  request.json("proof", proof_json);
  const auto answer = request.ask("pacing.fuse.verify");
  return pacing_detail::yes_member(answer, "valid");
}

// The optional inputs of advancement_credential.
struct AdvancementCredentialOptions {
  std::string parameters_json;
  std::optional<int64_t> checkpoint_interval;
  std::optional<std::string> deployment_class;
  std::optional<std::chrono::system_clock::time_point> valid_from;
  std::optional<std::string> credential_id;
  // True adds the signer's ML-DSA proof. New in 5.1.0.
  bool post_quantum = false;
};

// Run the delay and sign the advancement record.
inline std::string advancement_credential(
    const RecordSigner& operator_signer,
    const std::string& step_id,
    double increment,
    double reference_point,
    double measurement,
    const std::string& log_root,
    const std::string& registration_digest,
    const AdvancementCredentialOptions& options = {}) {
  const auto when = options.valid_from.value_or(std::chrono::system_clock::now());
  pacing_detail::Request request;
  request.text("operator", operator_signer.did());
  request.text("stepId", step_id);
  request.number("increment", increment);
  request.number("referencePoint", reference_point);
  request.number("measurement", measurement);
  request.text("logRoot", log_root);
  request.text("registrationDigest", registration_digest);
  request.maybe_json("parameters", options.parameters_json);
  request.maybe_whole("checkpointInterval", options.checkpoint_interval);
  request.maybe_text("deploymentClass", options.deployment_class);
  request.time("validFrom", when);
  request.maybe_text("id", options.credential_id);
  const auto answer = request.ask("pacing.fuse.advancementCredential");
  return pacing_detail::signed_record(operator_signer, answer, when, options.post_quantum);
}

// The optional inputs of check_advancement.
struct CheckAdvancementOptions {
  std::string parameters_json;
  std::optional<double> expected_increment;
  std::optional<int64_t> max_checkpoint_interval;
  // {"mldsaKeys": {DID: ML-DSA Multikey}, "requirePostQuantum": bool}. New in 5.1.0.
  std::string post_quantum_json;
};

// Why a step may not go ahead; empty when it may.
inline std::vector<std::string> check_advancement(
    const std::string& credential_json,
    const std::string& operator_public_key,
    const std::string& log_root,
    const std::string& registration_digest,
    const CheckAdvancementOptions& options = {}) {
  pacing_detail::Request request;
  request.json("credential", credential_json);
  request.text("operatorPublicKey", operator_public_key);
  request.text("logRoot", log_root);
  request.text("registrationDigest", registration_digest);
  request.maybe_json("parameters", options.parameters_json);
  request.maybe_number("expectedIncrement", options.expected_increment);
  request.maybe_whole("maxCheckpointInterval", options.max_checkpoint_interval);
  request.proofs(options.post_quantum_json);
  const auto answer = request.ask("pacing.fuse.checkAdvancement");
  return pacing_detail::texts_member(answer, "reasons");
}

// The classes the delay run so far unlocks.
inline std::vector<std::string> stage_unlock(
    int64_t cumulative_steps,
    const std::vector<std::string>& stages_json) {
  pacing_detail::Request request;
  request.whole("cumulativeSteps", cumulative_steps);
  request.records("stages", stages_json);
  const auto answer = request.ask("pacing.fuse.stageUnlock");
  return pacing_detail::texts_member(answer, "unlocked");
}

}  // namespace pacing
}  // namespace vouch

#endif  // VOUCH_PACING_FUSE_HPP
