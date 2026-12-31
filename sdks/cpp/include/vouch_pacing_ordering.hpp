// Which record came first, shown by a public log (header only, C++17). The core's
// pacing.ordering rules.
//
// Records and nested values are JSON text, named as in the Python SDK. An option left empty
// or unset is left out. A thrown VouchError is a refusal.
//
// A log is {"publicKey", "logId", "head"}. Give it "mldsaPublicKey", the log's ML-DSA key as a
// "u" Multikey, and its heads need both signatures. "requirePostQuantum" is read as for a
// check. Both are new in 5.1.0.
//
// New in 5.0.0.

#ifndef VOUCH_PACING_ORDERING_HPP
#define VOUCH_PACING_ORDERING_HPP

#include "vouch_pacing.hpp"

namespace vouch {
namespace pacing {

// Why the log's head cannot be used, or nothing.
inline std::optional<std::string> log_head_failure(const std::string& log_json) {
  pacing_detail::Request request;
  request.json("log", log_json);
  const auto answer = request.ask("pacing.ordering.headFailure");
  return pacing_detail::maybe_text_member(answer, "reason");
}

// The size of the verifier's own head, or nothing.
inline std::optional<uint64_t> log_current_size(const std::string& log_json) {
  pacing_detail::Request request;
  request.json("log", log_json);
  const auto answer = request.ask("pacing.ordering.currentSize");
  return pacing_detail::maybe_whole_member(answer, "size");
}

// The subject of a tree head this log signed, or nothing.
inline std::optional<std::string> verified_log_head(
    const std::string& log_json,
    const std::string& tree_head_json) {
  pacing_detail::Request request;
  request.json("log", log_json);
  request.json("treeHead", tree_head_json);
  const auto answer = request.ask("pacing.ordering.verifiedHead");
  return pacing_detail::maybe_json_member(answer, "subject");
}

// Whether a tree head is consistent with the verifier's own head.
inline bool consistent_with_log_head(
    const std::string& log_json,
    const std::string& tree_head_json,
    const std::string& proof_json) {
  pacing_detail::Request request;
  request.json("log", log_json);
  request.json("treeHead", tree_head_json);
  request.json("proof", proof_json);
  const auto answer = request.ask("pacing.ordering.consistentWithHead");
  return pacing_detail::yes_member(answer, "consistent");
}

// The inclusion evidence for the entry at an index.
inline std::string log_evidence(
    const std::vector<std::string>& log_digests,
    int64_t index,
    const std::string& tree_head_json,
    const std::string& trusted_head_json = "",
    const std::string& entry_json = "") {
  pacing_detail::Request request;
  request.texts("logDigests", log_digests);
  request.whole("index", index);
  request.json("treeHead", tree_head_json);
  request.maybe_json("trustedHead", trusted_head_json);
  request.maybe_json("entry", entry_json);
  const auto answer = request.ask("pacing.ordering.logEvidence");
  return pacing_detail::json_member(answer, "evidence");
}

// The evidence for every entry, filed by position key.
inline std::string scan_evidence(
    const std::vector<std::string>& log_digests,
    const std::vector<std::string>& entries_json,
    const std::string& tree_head_json,
    const std::string& trusted_head_json = "",
    const std::optional<bool>& every_index = std::nullopt) {
  pacing_detail::Request request;
  request.texts("logDigests", log_digests);
  request.records("entries", entries_json);
  request.json("treeHead", tree_head_json);
  request.maybe_json("trustedHead", trusted_head_json);
  request.maybe_flag("everyIndex", every_index);
  const auto answer = request.ask("pacing.ordering.scanEvidence");
  return pacing_detail::json_member(answer, "evidence");
}

// The record a log entry holds, or nothing.
inline std::optional<std::string> record_from_entry(const std::string& entry_json) {
  pacing_detail::Request request;
  request.json("entry", entry_json);
  const auto answer = request.ask("pacing.ordering.asRecord");
  return pacing_detail::maybe_json_member(answer, "record");
}

// Whether a log entry could be anything.
inline bool is_opaque_entry(const std::string& entry_json) {
  pacing_detail::Request request;
  request.json("entry", entry_json);
  const auto answer = request.ask("pacing.ordering.isOpaque");
  return pacing_detail::yes_member(answer, "opaque");
}

// The record in the form that was signed.
inline std::string signed_form(const std::string& record_json) {
  pacing_detail::Request request;
  request.json("record", record_json);
  const auto answer = request.ask("pacing.ordering.signedForm");
  return pacing_detail::any_member(answer, "record");
}

// The key that gives a record its place in the log.
inline std::optional<std::string> position_key(const std::string& record_json) {
  pacing_detail::Request request;
  request.json("record", record_json);
  const auto answer = request.ask("pacing.ordering.positionKey");
  return pacing_detail::maybe_text_member(answer, "key");
}

// The digest of a record without its proof.
inline std::optional<std::string> content_key(const std::string& record_json) {
  pacing_detail::Request request;
  request.json("record", record_json);
  const auto answer = request.ask("pacing.ordering.contentKey");
  return pacing_detail::maybe_text_member(answer, "key");
}

// Every place in the log the evidence proves for an entry.
inline std::string proven_positions(
    const std::string& log_json,
    const std::string& entry_json,
    const std::string& evidence_json) {
  pacing_detail::Request request;
  request.json("log", log_json);
  request.json("entry", entry_json);
  request.json("evidence", evidence_json);
  const auto answer = request.ask("pacing.ordering.provenPositions");
  return pacing_detail::json_member(answer, "positions");
}

// The first proven place of a record, or nothing.
inline std::optional<std::string> prove_position(
    const std::string& log_json,
    const std::string& record_json,
    const std::string& evidence_json) {
  pacing_detail::Request request;
  request.json("log", log_json);
  request.json("record", record_json);
  request.json("evidence", evidence_json);
  const auto answer = request.ask("pacing.ordering.provePosition");
  return pacing_detail::maybe_json_member(answer, "position");
}

// The verifier's own read of the whole log.
inline std::string read_log(
    const std::string& log_json,
    const std::optional<std::vector<std::string>>& entries_json = std::nullopt,
    const std::optional<std::vector<int64_t>>& digest_entries = std::nullopt) {
  pacing_detail::Request request;
  request.json("log", log_json);
  request.maybe_records("entries", entries_json);
  request.maybe_wholes("digestEntries", digest_entries);
  const auto answer = request.ask("pacing.ordering.readLog");
  return pacing_detail::whole_answer(answer, {"reason", "index", "size", "loggedBy", "opaque", "firstIndexes"});
}

// The log index a signer wrote, or nothing.
inline std::optional<uint64_t> asserted_index(
    const std::string& subject_json,
    const std::optional<std::string>& field = std::nullopt) {
  pacing_detail::Request request;
  request.json("subject", subject_json);
  request.maybe_text("field", field);
  const auto answer = request.ask("pacing.ordering.assertedIndex");
  return pacing_detail::maybe_whole_member(answer, "index");
}

// True when a record names a log index that is not the proven one.
inline bool claimed_index_conflicts(
    const std::string& subject_json,
    int64_t proven,
    const std::optional<std::string>& field = std::nullopt) {
  pacing_detail::Request request;
  request.json("subject", subject_json);
  request.whole("proven", proven);
  request.maybe_text("field", field);
  const auto answer = request.ask("pacing.ordering.claimedIndexConflicts");
  return pacing_detail::yes_member(answer, "conflicts");
}

// A record's evidence in a map filed by position key, or nothing.
inline std::optional<std::string> evidence_for(
    const std::string& evidence_json,
    const std::string& record_json) {
  pacing_detail::Request request;
  request.json("evidence", evidence_json);
  request.json("record", record_json);
  const auto answer = request.ask("pacing.ordering.evidenceFor");
  return pacing_detail::maybe_json_member(answer, "evidence");
}

}  // namespace pacing
}  // namespace vouch

#endif  // VOUCH_PACING_ORDERING_HPP
