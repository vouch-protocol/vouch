// Review work measured against compute (header only, C++17). The core's pacing.oversight
// rules.
//
// Records and nested values are JSON text, named as in the Python SDK. An option left empty
// or unset is left out. A thrown VouchError is a refusal.
//
// New in 5.0.0.

#ifndef VOUCH_PACING_OVERSIGHT_HPP
#define VOUCH_PACING_OVERSIGHT_HPP

#include "vouch_pacing.hpp"

namespace vouch {
namespace pacing {

// The ledger key of one receipt.
inline std::string oversight_receipt_key(const std::string& performer, const std::string& nonce) {
  pacing_detail::Request request;
  request.text("performer", performer);
  request.text("nonce", nonce);
  const auto answer = request.ask("pacing.oversight.receiptKey");
  return pacing_detail::text_member(answer, "key");
}

// The optional inputs of oversight_receipt.
struct OversightReceiptOptions {
  std::optional<std::string> independence;
  std::optional<std::string> unit;
  std::optional<std::chrono::system_clock::time_point> valid_from;
  std::optional<std::string> credential_id;
  // True adds the signer's ML-DSA proof. New in 5.1.0.
  bool post_quantum = false;
};

// A receipt for review work, signed by the person who did it.
inline std::string oversight_receipt(
    const RecordSigner& performer,
    const std::string& work_class,
    double measure,
    const std::string& period,
    const std::vector<std::string>& artifact_digests,
    const std::string& nonce,
    const OversightReceiptOptions& options = {}) {
  const auto when = options.valid_from.value_or(std::chrono::system_clock::now());
  pacing_detail::Request request;
  request.text("performer", performer.did());
  request.text("workClass", work_class);
  request.number("measure", measure);
  request.text("period", period);
  request.texts("artifactDigests", artifact_digests);
  request.text("nonce", nonce);
  request.maybe_text("independence", options.independence);
  request.maybe_text("unit", options.unit);
  request.time("validFrom", when);
  request.maybe_text("id", options.credential_id);
  const auto answer = request.ask("pacing.oversight.oversightReceipt");
  return pacing_detail::signed_record(performer, answer, when, options.post_quantum);
}

// Make a receipt's measure available in the ledger.
inline std::string register_oversight_measure(
    const std::string& key,
    double measure,
    const std::string& ledger_json = "") {
  pacing_detail::Request request;
  request.maybe_json("ledger", ledger_json);
  request.text("key", key);
  request.number("measure", measure);
  const auto answer = request.ask("pacing.oversight.register");
  return pacing_detail::json_member(answer, "ledger");
}

// How much of a receipt's measure is still unspent.
inline double available_oversight(
    const std::string& key,
    double measure,
    const std::string& ledger_json = "") {
  pacing_detail::Request request;
  request.maybe_json("ledger", ledger_json);
  request.text("key", key);
  request.number("measure", measure);
  const auto answer = request.ask("pacing.oversight.available");
  return pacing_detail::number_member(answer, "available");
}

// Spend from a receipt in the ledger.
inline std::string spend_oversight(
    const std::string& key,
    double amount,
    const std::string& ledger_json = "") {
  pacing_detail::Request request;
  request.maybe_json("ledger", ledger_json);
  request.text("key", key);
  request.number("amount", amount);
  const auto answer = request.ask("pacing.oversight.spend");
  return pacing_detail::json_member(answer, "ledger");
}

// The optional inputs of accumulate_oversight.
struct AccumulateOversightOptions {
  std::string ledger_json;
  std::string class_weights_json;
  std::string independence_weights_json;
  // {"mldsaKeys": {DID: ML-DSA Multikey}, "requirePostQuantum": bool}. New in 5.1.0.
  std::string post_quantum_json;
};

// Add up the oversight that receipts show for a step.
inline std::string accumulate_oversight(
    const std::vector<std::string>& receipts_json,
    const std::vector<std::string>& step_artifacts,
    const std::string& period,
    const std::string& public_keys_json,
    const AccumulateOversightOptions& options = {}) {
  pacing_detail::Request request;
  request.records("receipts", receipts_json);
  request.texts("stepArtifacts", step_artifacts);
  request.text("period", period);
  request.json("publicKeys", public_keys_json);
  request.maybe_json("ledger", options.ledger_json);
  request.maybe_json("classWeights", options.class_weights_json);
  request.maybe_json("independenceWeights", options.independence_weights_json);
  request.proofs(options.post_quantum_json);
  const auto answer = request.ask("pacing.oversight.accumulate");
  return pacing_detail::whole_answer(answer, {"accumulation", "ledger"});
}

// Why there is not enough oversight; empty when there is.
inline std::vector<std::string> check_oversight_ratio(
    double compute_measure,
    const std::string& accumulation_json,
    double ratio,
    const std::string& class_floors_json = "") {
  pacing_detail::Request request;
  request.number("computeMeasure", compute_measure);
  request.json("accumulation", accumulation_json);
  request.number("ratio", ratio);
  request.maybe_json("classFloors", class_floors_json);
  const auto answer = request.ask("pacing.oversight.checkRatio");
  return pacing_detail::texts_member(answer, "reasons");
}

// The optional inputs of authorize_oversight_step.
struct AuthorizeOversightStepOptions {
  std::optional<std::string> policy_reference;
  std::string class_floors_json;
  std::optional<std::chrono::system_clock::time_point> valid_from;
  std::optional<std::string> credential_id;
  // True adds the signer's ML-DSA proof. New in 5.1.0.
  bool post_quantum = false;
};

// Sign the authorization of a step. Keep the new ledger.
inline std::string authorize_oversight_step(
    const RecordSigner& operator_signer,
    const std::string& step_id,
    double compute_measure,
    const std::string& accumulation_json,
    double ratio,
    const std::string& ledger_json,
    const AuthorizeOversightStepOptions& options = {}) {
  const auto when = options.valid_from.value_or(std::chrono::system_clock::now());
  pacing_detail::Request request;
  request.text("operator", operator_signer.did());
  request.text("stepId", step_id);
  request.number("computeMeasure", compute_measure);
  request.json("accumulation", accumulation_json);
  request.number("ratio", ratio);
  request.json("ledger", ledger_json);
  request.maybe_text("policyReference", options.policy_reference);
  request.maybe_json("classFloors", options.class_floors_json);
  request.time("validFrom", when);
  request.maybe_text("id", options.credential_id);
  const auto answer = request.ask("pacing.oversight.authorizeStep");
  return pacing_detail::signed_within(operator_signer, answer, "credential", {"credential", "ledger"}, when, options.post_quantum);
}

// Why an authorization does not hold; empty when it does.
inline std::vector<std::string> verify_oversight_authorization(
    const std::string& authorization_json,
    const std::string& public_key,
    const std::optional<double>& expected_ratio = std::nullopt,
    const std::optional<std::string>& expected_step = std::nullopt,
    const std::string& post_quantum_json = "") {
  pacing_detail::Request request;
  request.json("authorization", authorization_json);
  request.text("publicKey", public_key);
  request.maybe_number("expectedRatio", expected_ratio);
  request.maybe_text("expectedStep", expected_step);
  request.proofs(post_quantum_json);
  const auto answer = request.ask("pacing.oversight.verifyAuthorization");
  return pacing_detail::texts_member(answer, "reasons");
}

// The nonces the receipts carry, in order.
inline std::vector<std::string> receipt_nonces(const std::vector<std::string>& receipts_json) {
  pacing_detail::Request request;
  request.records("receipts", receipts_json);
  const auto answer = request.ask("pacing.oversight.receiptNonces");
  return pacing_detail::texts_member(answer, "nonces");
}

}  // namespace pacing
}  // namespace vouch

#endif  // VOUCH_PACING_OVERSIGHT_HPP
