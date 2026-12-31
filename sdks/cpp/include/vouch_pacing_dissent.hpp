// Sealed concerns and their release (header only, C++17). The core's pacing.dissent rules.
//
// Records and nested values are JSON text, named as in the Python SDK. An option left empty
// or unset is left out. A thrown VouchError is a refusal.
//
// New in the next release.

#ifndef VOUCH_PACING_DISSENT_HPP
#define VOUCH_PACING_DISSENT_HPP

#include "vouch_pacing.hpp"

namespace vouch {
namespace pacing {

// The optional inputs of concern_object.
struct ConcernObjectOptions {
  std::string evidence_anchors_json;
  std::string release_conditions_json;
  std::optional<std::chrono::system_clock::time_point> time_lock;
  std::optional<int64_t> corroboration_threshold;
  std::optional<int64_t> max_gap_seconds;
};

// A concern, ready to be sealed.
inline std::string concern_object(
    const std::string& subject_descriptor,
    const std::string& statement,
    const ConcernObjectOptions& options = {}) {
  pacing_detail::Request request;
  request.text("subjectDescriptor", subject_descriptor);
  request.text("statement", statement);
  request.maybe_json("evidenceAnchors", options.evidence_anchors_json);
  request.maybe_json("releaseConditions", options.release_conditions_json);
  request.maybe_time("timeLock", options.time_lock);
  request.maybe_whole("corroborationThreshold", options.corroboration_threshold);
  request.maybe_whole("maxGapSeconds", options.max_gap_seconds);
  const auto answer = request.secret("pacing.dissent.concernObject");
  return pacing_detail::json_member(answer, "concern");
}

// The tag that groups concerns about one subject.
inline std::string subject_tag(const std::string& subject_descriptor, const std::string& registry_salt) {
  pacing_detail::Request request;
  request.text("subjectDescriptor", subject_descriptor);
  request.text("registrySalt", registry_salt);
  const auto answer = request.secret("pacing.dissent.subjectTag");
  return pacing_detail::text_member(answer, "subjectTag");
}

// Seal a concern to the escrow's key.
inline std::string seal_concern(const std::string& concern_json, const std::string& escrow_public_key) {
  pacing_detail::Request request;
  request.json("concern", concern_json);
  request.text("escrowPublicKey", escrow_public_key);
  const auto answer = request.secret("pacing.dissent.sealConcern");
  return pacing_detail::json_member(answer, "sealed");
}

// Open a sealed concern.
inline std::string unseal_concern(const std::string& sealed_json, const std::string& escrow_private_key) {
  pacing_detail::Request request;
  request.json("sealed", sealed_json);
  request.text("escrowPrivateKey", escrow_private_key);
  const auto answer = request.secret("pacing.dissent.unsealConcern");
  return pacing_detail::json_member(answer, "concern");
}

// A new escrow key pair.
inline std::string escrow_keypair() {
  pacing_detail::Request request;
  const auto answer = request.secret("pacing.dissent.escrowKeypair");
  return pacing_detail::whole_answer(answer, {"privateKey", "publicKey"});
}

// Seal a concern and make its registry entry. Keep the blinding secret.
inline std::string register_concern(
    const std::string& concern_json,
    const std::string& escrow_public_key,
    const std::string& registry_salt,
    const std::optional<std::string>& blinding = std::nullopt) {
  pacing_detail::Request request;
  request.json("concern", concern_json);
  request.text("escrowPublicKey", escrow_public_key);
  request.text("registrySalt", registry_salt);
  request.maybe_text("blinding", blinding);
  const auto answer = request.secret("pacing.dissent.registerConcern");
  return pacing_detail::whole_answer(answer, {"commitment", "sealed", "subjectTag", "blinding", "entryDigest"});
}

// How many distinct registrations carry one subject tag.
inline uint64_t corroboration_count(
    const std::vector<std::string>& entries_json,
    const std::string& tag,
    const std::string& authors_json = "") {
  pacing_detail::Request request;
  request.records("entries", entries_json);
  request.text("tag", tag);
  request.maybe_json("authors", authors_json);
  const auto answer = request.ask("pacing.dissent.corroborationCount");
  return pacing_detail::whole_member(answer, "count");
}

// The optional inputs of liveness_chain.
struct LivenessChainOptions {
  std::optional<std::string> commitment;
  std::optional<std::chrono::system_clock::time_point> last_seen;
  std::optional<std::chrono::system_clock::time_point> now;
};

// A saved liveness chain checked, or a new one.
inline std::string liveness_chain(const LivenessChainOptions& options = {}) {
  pacing_detail::Request request;
  request.maybe_text("commitment", options.commitment);
  request.maybe_time("lastSeen", options.last_seen);
  request.time_or_now("now", options.now);
  const auto answer = request.ask("pacing.dissent.livenessChain");
  return pacing_detail::json_member(answer, "chain");
}

// A sign of life: open the last commitment and make the next.
inline std::string pulse_liveness_chain(
    const std::string& chain_json,
    const std::string& secret,
    const std::string& next_secret,
    const std::optional<std::chrono::system_clock::time_point>& at_time = std::nullopt,
    const std::optional<std::chrono::system_clock::time_point>& now = std::nullopt) {
  pacing_detail::Request request;
  request.json("chain", chain_json);
  request.text("secret", secret);
  request.text("nextSecret", next_secret);
  request.maybe_time("atTime", at_time);
  request.time_or_now("now", now);
  const auto answer = request.secret("pacing.dissent.pulse");
  return pacing_detail::whole_answer(answer, {"ok", "chain"});
}

// Whether the author has been silent for too long.
inline bool liveness_lapsed(
    const std::string& chain_json,
    int64_t max_gap_seconds,
    const std::optional<std::chrono::system_clock::time_point>& at_time = std::nullopt) {
  pacing_detail::Request request;
  request.json("chain", chain_json);
  request.whole("maxGapSeconds", max_gap_seconds);
  request.time_or_now("atTime", at_time);
  const auto answer = request.ask("pacing.dissent.lapsed");
  return pacing_detail::yes_member(answer, "lapsed");
}

// The optional inputs of evaluate_concern_release.
struct EvaluateConcernReleaseOptions {
  std::optional<bool> author_released;
  std::optional<bool> escrow_quorum_released;
  std::optional<std::vector<std::string>> registry_entries_json;
  std::optional<std::string> tag;
  std::string liveness_json;
  std::optional<int64_t> max_gap_seconds;
  std::optional<std::chrono::system_clock::time_point> at_time;
  std::string registry_authors_json;
};

// Which release conditions of a concern are met.
inline std::string evaluate_concern_release(
    const std::string& concern_json,
    const EvaluateConcernReleaseOptions& options = {}) {
  pacing_detail::Request request;
  request.json("concern", concern_json);
  request.maybe_flag("authorReleased", options.author_released);
  request.maybe_flag("escrowQuorumReleased", options.escrow_quorum_released);
  request.maybe_records("registryEntries", options.registry_entries_json);
  request.maybe_text("tag", options.tag);
  request.maybe_json("liveness", options.liveness_json);
  request.maybe_whole("maxGapSeconds", options.max_gap_seconds);
  request.time_or_now("atTime", options.at_time);
  request.maybe_json("registryAuthors", options.registry_authors_json);
  const auto answer = request.secret("pacing.dissent.evaluateRelease");
  return pacing_detail::whole_answer(answer, {"released", "conditionsMet"});
}

// Why a revealed concern is not the one registered; empty when it is.
inline std::vector<std::string> verify_concern_release(
    const std::string& revealed_concern_json,
    const std::string& blinding,
    const std::string& registration_entry_json) {
  pacing_detail::Request request;
  request.json("revealedConcern", revealed_concern_json);
  request.text("blinding", blinding);
  request.json("registrationEntry", registration_entry_json);
  const auto answer = request.secret("pacing.dissent.verifyRelease");
  return pacing_detail::texts_member(answer, "reasons");
}

}  // namespace pacing
}  // namespace vouch

#endif  // VOUCH_PACING_DISSENT_HPP
