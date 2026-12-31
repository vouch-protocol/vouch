// Two sided disclosure rounds (header only, C++17). The core's pacing.disclosure rules.
//
// Records and nested values are JSON text, named as in the Python SDK. An option left empty
// or unset is left out. A thrown VouchError is a refusal.
//
// New in 5.0.0.

#ifndef VOUCH_PACING_DISCLOSURE_HPP
#define VOUCH_PACING_DISCLOSURE_HPP

#include "vouch_pacing.hpp"

namespace vouch {
namespace pacing {

// The optional inputs of open_disclosure_round.
struct OpenDisclosureRoundOptions {
  std::optional<std::string> mode;
  std::optional<double> reference_value;
  std::optional<std::chrono::system_clock::time_point> valid_from;
  std::optional<std::string> credential_id;
  // True adds the signer's ML-DSA proof. New in 5.1.0.
  bool post_quantum = false;
};

// The descriptor of a disclosure round, signed by the convenor.
inline std::string open_disclosure_round(
    const RecordSigner& convenor,
    const std::string& round_id,
    const std::vector<std::string>& participants,
    const std::string& schema_json,
    int64_t closing_index,
    int64_t reveal_index,
    const std::string& predicate,
    const OpenDisclosureRoundOptions& options = {}) {
  const auto when = options.valid_from.value_or(std::chrono::system_clock::now());
  pacing_detail::Request request;
  request.text("convenor", convenor.did());
  request.text("roundId", round_id);
  request.texts("participants", participants);
  request.json("schema", schema_json);
  request.whole("closingIndex", closing_index);
  request.whole("revealIndex", reveal_index);
  request.text("predicate", predicate);
  request.maybe_text("mode", options.mode);
  request.maybe_number("referenceValue", options.reference_value);
  request.time("validFrom", when);
  request.maybe_text("id", options.credential_id);
  const auto answer = request.ask("pacing.disclosure.openRound");
  return pacing_detail::signed_record(convenor, answer, when, options.post_quantum);
}

// The digest of a round's descriptor.
inline std::string descriptor_digest(const std::string& descriptor_json) {
  pacing_detail::Request request;
  request.json("descriptor", descriptor_json);
  const auto answer = request.ask("pacing.disclosure.descriptorDigest");
  return pacing_detail::text_member(answer, "digest");
}

// What a measurement commitment is made over.
inline std::string measurement_commitment_payload(
    const std::string& round,
    const std::string& participant,
    const std::string& descriptor,
    double value) {
  pacing_detail::Request request;
  request.text("round", round);
  request.text("participant", participant);
  request.text("descriptor", descriptor);
  request.number("value", value);
  const auto answer = request.ask("pacing.disclosure.commitmentPayload");
  return pacing_detail::json_member(answer, "payload");
}

// The optional inputs of commit_measurement.
struct CommitMeasurementOptions {
  std::optional<int64_t> log_index;
  std::optional<std::chrono::system_clock::time_point> valid_from;
  std::optional<std::string> credential_id;
  // True adds the signer's ML-DSA proof. New in 5.1.0.
  bool post_quantum = false;
};

// A commitment to a measurement, signed by the participant.
inline std::string commit_measurement(
    const RecordSigner& participant,
    const std::string& descriptor_json,
    double value,
    const std::string& blinding,
    const CommitMeasurementOptions& options = {}) {
  const auto when = options.valid_from.value_or(std::chrono::system_clock::now());
  pacing_detail::Request request;
  request.text("participant", participant.did());
  request.json("descriptor", descriptor_json);
  request.number("value", value);
  request.text("blinding", blinding);
  request.maybe_whole("logIndex", options.log_index);
  request.time("validFrom", when);
  request.maybe_text("id", options.credential_id);
  const auto answer = request.secret("pacing.disclosure.commitMeasurement");
  return pacing_detail::signed_record(participant, answer, when, options.post_quantum);
}

// The optional inputs of reveal_measurement.
struct RevealMeasurementOptions {
  std::optional<int64_t> log_index;
  std::optional<std::chrono::system_clock::time_point> valid_from;
  std::optional<std::string> credential_id;
  // True adds the signer's ML-DSA proof. New in 5.1.0.
  bool post_quantum = false;
};

// The reveal that opens a commitment, signed by the participant.
inline std::string reveal_measurement(
    const RecordSigner& participant,
    const std::string& descriptor_json,
    double value,
    const std::string& blinding,
    const RevealMeasurementOptions& options = {}) {
  const auto when = options.valid_from.value_or(std::chrono::system_clock::now());
  pacing_detail::Request request;
  request.text("participant", participant.did());
  request.json("descriptor", descriptor_json);
  request.number("value", value);
  request.text("blinding", blinding);
  request.maybe_whole("logIndex", options.log_index);
  request.time("validFrom", when);
  request.maybe_text("id", options.credential_id);
  const auto answer = request.secret("pacing.disclosure.revealMeasurement");
  return pacing_detail::signed_record(participant, answer, when, options.post_quantum);
}

// Whether a round has closed at a log size.
inline bool disclosure_round_closed(const std::string& descriptor_json, int64_t log_size) {
  pacing_detail::Request request;
  request.json("descriptor", descriptor_json);
  request.whole("logSize", log_size);
  const auto answer = request.ask("pacing.disclosure.isClosed");
  return pacing_detail::yes_member(answer, "closed");
}

// The optional inputs of collect_disclosure_round.
struct CollectDisclosureRoundOptions {
  std::optional<int64_t> log_size;
  std::string log_json;
  std::string evidence_json;
  std::optional<bool> allow_asserted_ordering;
  // {"mldsaKeys": {DID: ML-DSA Multikey}, "requirePostQuantum": bool}. New in 5.1.0.
  std::string post_quantum_json;
};

// The state of a round from its commitments and reveals.
inline std::string collect_disclosure_round(
    const std::string& descriptor_json,
    const std::vector<std::string>& commitments_json,
    const std::vector<std::string>& reveals_json,
    const std::string& participant_public_keys_json,
    const std::string& convenor_public_key,
    const CollectDisclosureRoundOptions& options = {}) {
  pacing_detail::Request request;
  request.json("descriptor", descriptor_json);
  request.records("commitments", commitments_json);
  request.records("reveals", reveals_json);
  request.json("participantPublicKeys", participant_public_keys_json);
  request.text("convenorPublicKey", convenor_public_key);
  request.maybe_whole("logSize", options.log_size);
  request.maybe_json("log", options.log_json);
  request.maybe_json("evidence", options.evidence_json);
  request.maybe_flag("allowAssertedOrdering", options.allow_asserted_ordering);
  request.proofs(options.post_quantum_json);
  const auto answer = request.ask("pacing.disclosure.collectRound");
  return pacing_detail::whole_answer(answer, {"roundId", "committed", "revealed", "states", "reasons", "ordering", "nonCommitters", "unrevealed", "disqualified"});
}

// The signed closure of a round, naming who did not commit.
inline std::string disclosure_closure_record(
    const RecordSigner& signer,
    const std::string& descriptor_json,
    const std::string& state_json,
    int64_t log_size,
    const std::optional<std::chrono::system_clock::time_point>& valid_from = std::nullopt,
    const std::optional<std::string>& credential_id = std::nullopt,
    bool post_quantum = false) {
  const auto when = valid_from.value_or(std::chrono::system_clock::now());
  pacing_detail::Request request;
  request.text("signer", signer.did());
  request.json("descriptor", descriptor_json);
  request.json("state", state_json);
  request.whole("logSize", log_size);
  request.time("validFrom", when);
  request.maybe_text("id", credential_id);
  const auto answer = request.ask("pacing.disclosure.closureRecord");
  return pacing_detail::signed_record(signer, answer, when, post_quantum);
}

// The comparison the descriptor fixed, over the revealed values.
inline std::string evaluate_disclosure_predicate(
    const std::string& descriptor_json,
    const std::string& state_json,
    const std::optional<double>& threshold = std::nullopt) {
  pacing_detail::Request request;
  request.json("descriptor", descriptor_json);
  request.json("state", state_json);
  request.maybe_number("threshold", threshold);
  const auto answer = request.ask("pacing.disclosure.evaluatePredicate");
  return pacing_detail::json_member(answer, "evaluation");
}

// An absolute value from a difference to the reference.
inline double absolute_from_ordinal(const std::string& descriptor_json, double difference) {
  pacing_detail::Request request;
  request.json("descriptor", descriptor_json);
  request.number("difference", difference);
  const auto answer = request.ask("pacing.disclosure.absoluteFromOrdinal");
  return pacing_detail::number_member(answer, "value");
}

}  // namespace pacing
}  // namespace vouch

#endif  // VOUCH_PACING_DISCLOSURE_HPP
