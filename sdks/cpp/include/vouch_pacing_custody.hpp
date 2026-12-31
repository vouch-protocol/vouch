// Compute mandates, receipts and ledgers (header only, C++17). The core's pacing.custody
// rules.
//
// Records and nested values are JSON text, named as in the Python SDK. An option left empty
// or unset is left out. A thrown VouchError is a refusal.
//
// New in 5.0.0.

#ifndef VOUCH_PACING_CUSTODY_HPP
#define VOUCH_PACING_CUSTODY_HPP

#include "vouch_pacing.hpp"

namespace vouch {
namespace pacing {

// The optional inputs of compute_mandate.
struct ComputeMandateOptions {
  std::optional<int64_t> per_workload_ceiling;
  std::string provider_envelopes_json;
  std::optional<std::chrono::system_clock::time_point> valid_from;
  std::optional<std::string> credential_id;
  // True adds the signer's ML-DSA proof. New in 5.1.0.
  bool post_quantum = false;
};

// A mandate for how much compute may be used, signed by its issuer.
inline std::string compute_mandate(
    const RecordSigner& issuer,
    const std::string& operator_did,
    const std::string& period,
    int64_t envelope,
    const ComputeMandateOptions& options = {}) {
  const auto when = options.valid_from.value_or(std::chrono::system_clock::now());
  pacing_detail::Request request;
  request.text("issuer", issuer.did());
  request.text("operator", operator_did);
  request.text("period", period);
  request.whole("envelope", envelope);
  request.maybe_whole("perWorkloadCeiling", options.per_workload_ceiling);
  request.maybe_json("providerEnvelopes", options.provider_envelopes_json);
  request.time("validFrom", when);
  request.maybe_text("id", options.credential_id);
  const auto answer = request.ask("pacing.custody.computeMandate");
  return pacing_detail::signed_record(issuer, answer, when, options.post_quantum);
}

// The id of a mandate.
inline std::string mandate_id(const std::string& mandate_json) {
  pacing_detail::Request request;
  request.json("mandate", mandate_json);
  const auto answer = request.ask("pacing.custody.mandateId");
  return pacing_detail::text_member(answer, "mandateId");
}

// The optional inputs of allocation_receipt.
struct AllocationReceiptOptions {
  std::optional<std::string> magnitude_commitment;
  std::optional<std::chrono::system_clock::time_point> valid_from;
  std::optional<std::string> credential_id;
  // True adds the signer's ML-DSA proof. New in 5.1.0.
  bool post_quantum = false;
};

// A receipt for compute given to a workload, signed by the provider.
inline std::string allocation_receipt(
    const RecordSigner& signer,
    const std::string& mandate_json,
    const std::string& workload_id,
    const std::string& period,
    int64_t magnitude,
    const AllocationReceiptOptions& options = {}) {
  const auto when = options.valid_from.value_or(std::chrono::system_clock::now());
  pacing_detail::Request request;
  request.text("signerDid", signer.did());
  request.json("mandate", mandate_json);
  request.text("workloadId", workload_id);
  request.text("period", period);
  request.whole("magnitude", magnitude);
  request.maybe_text("magnitudeCommitment", options.magnitude_commitment);
  request.time("validFrom", when);
  request.maybe_text("id", options.credential_id);
  const auto answer = request.ask("pacing.custody.allocationReceipt");
  return pacing_detail::signed_record(signer, answer, when, options.post_quantum);
}

// How much a provider may still admit.
inline std::string admission_limit(
    const std::string& mandate_json,
    const std::string& mandate_public_key,
    const std::string& provider_did,
    const std::optional<int64_t>& tally = std::nullopt,
    const std::string& admitted_json = "",
    const std::string& post_quantum_json = "") {
  pacing_detail::Request request;
  request.json("mandate", mandate_json);
  request.text("mandatePublicKey", mandate_public_key);
  request.text("providerDid", provider_did);
  request.maybe_whole("tally", tally);
  request.maybe_json("admitted", admitted_json);
  request.proofs(post_quantum_json);
  const auto answer = request.ask("pacing.custody.admissionLimit");
  return pacing_detail::whole_answer(answer, {"limit", "reason", "envelope", "ceiling"});
}

// The optional inputs of admit_workload.
struct AdmitWorkloadOptions {
  std::optional<int64_t> tally;
  std::string admitted_json;
  std::optional<std::chrono::system_clock::time_point> valid_from;
  std::optional<std::string> credential_id;
  // {"mldsaKeys": {DID: ML-DSA Multikey}, "requirePostQuantum": bool}. New in 5.1.0.
  std::string post_quantum_json;
  // True adds the signer's ML-DSA proof. New in 5.1.0.
  bool post_quantum = false;
};

// Admit a workload and sign its receipt, or say why not. Keep the new totals.
inline std::string admit_workload(
    const RecordSigner& signer,
    const std::string& mandate_json,
    const std::string& mandate_public_key,
    const std::string& provider_did,
    const std::string& workload_id,
    const std::string& period,
    int64_t magnitude,
    const AdmitWorkloadOptions& options = {}) {
  const auto when = options.valid_from.value_or(std::chrono::system_clock::now());
  pacing_detail::Request request;
  request.text("signerDid", signer.did());
  request.json("mandate", mandate_json);
  request.text("mandatePublicKey", mandate_public_key);
  request.text("providerDid", provider_did);
  request.text("workloadId", workload_id);
  request.text("period", period);
  request.whole("magnitude", magnitude);
  request.maybe_whole("tally", options.tally);
  request.maybe_json("admitted", options.admitted_json);
  request.time("validFrom", when);
  request.maybe_text("id", options.credential_id);
  request.proofs(options.post_quantum_json);
  const auto answer = request.ask("pacing.custody.admit");
  return pacing_detail::signed_within(signer, answer, "receipt", {"receipt", "reason", "tally", "admitted"}, when, options.post_quantum);
}

// The optional inputs of declared_compute_ledger.
struct DeclaredComputeLedgerOptions {
  std::string mandate_json;
  std::optional<std::chrono::system_clock::time_point> valid_from;
  std::optional<std::string> credential_id;
  // True adds the signer's ML-DSA proof. New in 5.1.0.
  bool post_quantum = false;
};

// The operator's own ledger for a period, signed by the operator.
inline std::string declared_compute_ledger(
    const RecordSigner& operator_signer,
    const std::string& period,
    const std::vector<std::string>& entries_json,
    const DeclaredComputeLedgerOptions& options = {}) {
  const auto when = options.valid_from.value_or(std::chrono::system_clock::now());
  pacing_detail::Request request;
  request.text("operator", operator_signer.did());
  request.text("period", period);
  request.records("entries", entries_json);
  request.maybe_json("mandate", options.mandate_json);
  request.time("validFrom", when);
  request.maybe_text("id", options.credential_id);
  const auto answer = request.ask("pacing.custody.declaredLedger");
  return pacing_detail::signed_record(operator_signer, answer, when, options.post_quantum);
}

// The optional inputs of reconcile_compute.
struct ReconcileComputeOptions {
  std::string mandate_json;
  std::optional<std::string> mandate_public_key;
  std::optional<int64_t> tolerance;
  // {"mldsaKeys": {DID: ML-DSA Multikey}, "requirePostQuantum": bool}. New in 5.1.0.
  std::string post_quantum_json;
};

// Where the operator's ledger and the providers' receipts differ.
inline std::string reconcile_compute(
    const std::string& ledger_json,
    const std::vector<std::string>& receipts_json,
    const std::string& operator_public_key,
    const std::string& provider_public_keys_json,
    const ReconcileComputeOptions& options = {}) {
  pacing_detail::Request request;
  request.json("ledger", ledger_json);
  request.records("receipts", receipts_json);
  request.text("operatorPublicKey", operator_public_key);
  request.json("providerPublicKeys", provider_public_keys_json);
  request.maybe_json("mandate", options.mandate_json);
  request.maybe_text("mandatePublicKey", options.mandate_public_key);
  request.maybe_whole("tolerance", options.tolerance);
  request.proofs(options.post_quantum_json);
  const auto answer = request.ask("pacing.custody.reconcile");
  return pacing_detail::json_member(answer, "divergences");
}

// The optional inputs of provider_aggregate.
struct ProviderAggregateOptions {
  std::optional<int64_t> workload_count;
  std::optional<std::chrono::system_clock::time_point> valid_from;
  std::optional<std::string> credential_id;
  // True adds the signer's ML-DSA proof. New in 5.1.0.
  bool post_quantum = false;
};

// A provider's total for one party, signed by the provider.
inline std::string provider_aggregate(
    const RecordSigner& signer,
    const std::string& counterparty,
    const std::string& period,
    int64_t total_magnitude,
    const ProviderAggregateOptions& options = {}) {
  const auto when = options.valid_from.value_or(std::chrono::system_clock::now());
  pacing_detail::Request request;
  request.text("signerDid", signer.did());
  request.text("counterparty", counterparty);
  request.text("period", period);
  request.whole("totalMagnitude", total_magnitude);
  request.maybe_whole("workloadCount", options.workload_count);
  request.time("validFrom", when);
  request.maybe_text("id", options.credential_id);
  const auto answer = request.ask("pacing.custody.providerAggregate");
  return pacing_detail::signed_record(signer, answer, when, options.post_quantum);
}

}  // namespace pacing
}  // namespace vouch

#endif  // VOUCH_PACING_CUSTODY_HPP
