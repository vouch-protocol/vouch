// Proving a period stayed within its limits (header only, C++17). The core's
// pacing.restraint rules.
//
// Records and nested values are JSON text, named as in the Python SDK. An option left empty
// or unset is left out. A thrown VouchError is a refusal.
//
// New in 5.0.0.

#ifndef VOUCH_PACING_RESTRAINT_HPP
#define VOUCH_PACING_RESTRAINT_HPP

#include "vouch_pacing.hpp"

namespace vouch {
namespace pacing {

// The blinded handle of a workload.
inline std::string workload_commitment(const std::string& workload_id, const std::string& salt) {
  pacing_detail::Request request;
  request.text("workloadId", workload_id);
  request.text("salt", salt);
  const auto answer = request.secret("pacing.restraint.workloadCommitment");
  return pacing_detail::text_member(answer, "workload");
}

// The optional inputs of work_record.
struct WorkRecordOptions {
  std::optional<std::string> blinding;
  std::optional<std::string> chain_commitment;
  std::optional<std::string> chain_reveal;
  std::optional<std::chrono::system_clock::time_point> valid_from;
  std::optional<std::string> credential_id;
  // True adds the signer's ML-DSA proof. New in 5.1.0.
  bool post_quantum = false;
};

// One device's signed work record, and the blinding the operator keeps.
inline std::string work_record(
    const RecordSigner& device,
    const std::string& census_commitment,
    const std::string& period,
    const std::string& workload,
    int64_t magnitude,
    const WorkRecordOptions& options = {}) {
  const auto when = options.valid_from.value_or(std::chrono::system_clock::now());
  pacing_detail::Request request;
  request.text("device", device.did());
  request.text("censusCommitment", census_commitment);
  request.text("period", period);
  request.text("workload", workload);
  request.whole("magnitude", magnitude);
  request.maybe_text("blinding", options.blinding);
  request.maybe_text("chainCommitment", options.chain_commitment);
  request.maybe_text("chainReveal", options.chain_reveal);
  request.time("validFrom", when);
  request.maybe_text("id", options.credential_id);
  const auto answer = request.secret("pacing.restraint.workRecord");
  return pacing_detail::signed_within(device, answer, "credential", {"credential", "blinding"}, when, options.post_quantum);
}

// The optional inputs of period_accounting.
struct PeriodAccountingOptions {
  std::optional<std::vector<std::string>> records_json;
  std::optional<std::vector<std::string>> absences_json;
  std::string prior_commitments_json;
  std::string log_json;
  std::optional<std::vector<std::string>> log_entries_json;
  std::optional<std::vector<int64_t>> digest_entries;
  std::string device_public_keys_json;
  std::optional<std::string> operator_public_key;
  // {"mldsaKeys": {DID: ML-DSA Multikey}, "requirePostQuantum": bool}. New in 5.1.0.
  std::string post_quantum_json;
};

// Admit a period's records and add them up.
inline std::string period_accounting(
    const std::string& census_json,
    const std::string& period,
    const PeriodAccountingOptions& options = {}) {
  pacing_detail::Request request;
  request.json("census", census_json);
  request.text("period", period);
  request.maybe_records("records", options.records_json);
  request.maybe_records("absences", options.absences_json);
  request.maybe_json("priorCommitments", options.prior_commitments_json);
  request.maybe_json("log", options.log_json);
  request.maybe_records("logEntries", options.log_entries_json);
  request.maybe_wholes("digestEntries", options.digest_entries);
  request.maybe_json("devicePublicKeys", options.device_public_keys_json);
  request.maybe_text("operatorPublicKey", options.operator_public_key);
  request.proofs(options.post_quantum_json);
  const auto answer = request.ask("pacing.restraint.periodAccounting");
  return pacing_detail::whole_answer(answer, {"admitted", "records", "absences", "reasons", "completenessReasons", "brokenContinuity", "periodRoot", "workloadAggregates", "workloadRecordCounts", "totalCommitment", "totalRecordCount", "firstRecordIndex", "lastRecordIndex"});
}

// A fresh secret seed for one period.
inline std::string new_sample_seed() {
  pacing_detail::Request request;
  const auto answer = request.secret("pacing.restraint.newSampleSeed");
  return pacing_detail::text_member(answer, "seed");
}

// The digest of a seed.
inline std::string sample_seed_digest(const std::string& seed) {
  pacing_detail::Request request;
  request.text("seed", seed);
  const auto answer = request.secret("pacing.restraint.seedDigest");
  return pacing_detail::text_member(answer, "seedDigest");
}

// The log entry that commits the verifier to its seed.
inline std::string sample_seed_commitment(const std::string& seed, const std::string& period) {
  pacing_detail::Request request;
  request.text("seed", seed);
  request.text("period", period);
  const auto answer = request.secret("pacing.restraint.seedCommitment");
  return pacing_detail::json_member(answer, "entry");
}

// The log entry that reveals a seed.
inline std::string sample_seed_reveal(
    const std::string& seed,
    const std::string& period,
    const std::string& accounting_json = "",
    const std::string& post_quantum_json = "") {
  pacing_detail::Request request;
  request.text("seed", seed);
  request.text("period", period);
  request.maybe_json("accounting", accounting_json);
  request.proofs(post_quantum_json);
  const auto answer = request.secret("pacing.restraint.seedReveal");
  return pacing_detail::json_member(answer, "entry");
}

// The seed a period's sample is drawn from.
inline std::string sample_seed_for(
    const std::string& verifier_seed,
    const std::string& period,
    const std::string& period_root) {
  pacing_detail::Request request;
  request.text("verifierSeed", verifier_seed);
  request.text("period", period);
  request.text("periodRoot", period_root);
  const auto answer = request.secret("pacing.restraint.sampleSeedFor");
  return pacing_detail::text_member(answer, "seedRoot");
}

// Which workloads must be opened.
inline std::vector<std::string> sample_workloads(
    const std::string& seed_root,
    const std::vector<std::string>& handles,
    int64_t sample_size) {
  pacing_detail::Request request;
  request.text("seedRoot", seed_root);
  request.texts("handles", handles);
  request.whole("sampleSize", sample_size);
  const auto answer = request.ask("pacing.restraint.sampleWorkloads");
  return pacing_detail::texts_member(answer, "selected");
}

// How many workloads a verifier asks to see opened.
inline uint64_t required_sample_size(int64_t workload_count, const std::string& policy_json = "") {
  pacing_detail::Request request;
  request.maybe_json("policy", policy_json);
  request.whole("workloadCount", workload_count);
  const auto answer = request.ask("pacing.restraint.requiredSampleSize");
  return pacing_detail::whole_member(answer, "sampleSize");
}

// One opening for each workload.
inline std::string build_restraint_openings(
    const std::string& accounting_json,
    const std::string& per_record_json,
    const std::string& post_quantum_json = "") {
  pacing_detail::Request request;
  request.json("accounting", accounting_json);
  request.json("perRecord", per_record_json);
  request.proofs(post_quantum_json);
  const auto answer = request.secret("pacing.restraint.buildOpenings");
  return pacing_detail::json_member(answer, "openings");
}

// The optional inputs of attest_restraint.
struct AttestRestraintOptions {
  std::optional<std::string> mode;
  std::optional<std::vector<std::string>> openings_json;
  std::optional<std::string> seed_root;
  std::optional<int64_t> sample_size;
  std::string external_proof_json;
  std::string total_opening_json;
  std::optional<std::chrono::system_clock::time_point> valid_from;
  std::optional<std::string> credential_id;
  // {"mldsaKeys": {DID: ML-DSA Multikey}, "requirePostQuantum": bool}. New in 5.1.0.
  std::string post_quantum_json;
  // True adds the signer's ML-DSA proof. New in 5.1.0.
  bool post_quantum = false;
};

// The attestation that a period stayed within its limits, signed by the operator.
inline std::string attest_restraint(
    const RecordSigner& operator_signer,
    const std::string& accounting_json,
    int64_t ceiling,
    int64_t quota,
    const AttestRestraintOptions& options = {}) {
  const auto when = options.valid_from.value_or(std::chrono::system_clock::now());
  pacing_detail::Request request;
  request.text("operator", operator_signer.did());
  request.json("accounting", accounting_json);
  request.whole("ceiling", ceiling);
  request.whole("quota", quota);
  request.maybe_text("mode", options.mode);
  request.maybe_records("openings", options.openings_json);
  request.maybe_text("seedRoot", options.seed_root);
  request.maybe_whole("sampleSize", options.sample_size);
  request.maybe_json("externalProof", options.external_proof_json);
  request.maybe_json("totalOpening", options.total_opening_json);
  request.time("validFrom", when);
  request.maybe_text("id", options.credential_id);
  request.proofs(options.post_quantum_json);
  const auto answer = request.secret("pacing.restraint.attestRestraint");
  return pacing_detail::signed_record(operator_signer, answer, when, options.post_quantum);
}

// The optional inputs of verify_restraint.
struct VerifyRestraintOptions {
  std::string policy_json;
  std::optional<std::string> sample_seed;
  std::string log_json;
  std::optional<std::vector<std::string>> log_entries_json;
  std::optional<std::vector<int64_t>> digest_entries;
  std::string device_public_keys_json;
  std::string proof_results_json;
  // {"mldsaKeys": {DID: ML-DSA Multikey}, "requirePostQuantum": bool}. New in 5.1.0.
  std::string post_quantum_json;
};

// Check a restraint attestation. In external-proof mode the answer's
// proofCheck holds backend, proof, params and key: run the backend on proof
// and params, then call again with proof_results_json mapping key to what it
// answered. An answer under any other key is not counted.
inline std::string verify_restraint(
    const std::string& attestation_json,
    const std::string& operator_public_key,
    const std::string& accounting_json,
    const VerifyRestraintOptions& options = {}) {
  pacing_detail::Request request;
  request.json("attestation", attestation_json);
  request.text("operatorPublicKey", operator_public_key);
  request.json("accounting", accounting_json);
  request.maybe_json("policy", options.policy_json);
  request.maybe_text("sampleSeed", options.sample_seed);
  request.maybe_json("log", options.log_json);
  request.maybe_records("logEntries", options.log_entries_json);
  request.maybe_wholes("digestEntries", options.digest_entries);
  request.maybe_json("devicePublicKeys", options.device_public_keys_json);
  request.maybe_json("proofResults", options.proof_results_json);
  request.proofs(options.post_quantum_json);
  const auto answer = request.secret("pacing.restraint.verifyRestraint");
  return pacing_detail::whole_answer(answer, {"reasons", "seedBasis", "proofCheck"});
}

}  // namespace pacing
}  // namespace vouch

#endif  // VOUCH_PACING_RESTRAINT_HPP
