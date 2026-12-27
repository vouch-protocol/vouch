// Pacing records and their checks for Vouch Protocol (header only, C++17).
//
// A pace epoch says how fast permission fades. A quorum of holders signs it,
// and every verifier applies it. The same fading decides whether a set of model
// weights may be loaded, and how far. PaceKeeper keeps the pace in force in a
// LimitStore, so an older or slower pace never comes back after a restart.
//
// Records are JSON text. The names are those of the Python SDK. A thrown
// VouchError is a refusal.
//
// New in the next release.

#ifndef VOUCH_PACING_HPP
#define VOUCH_PACING_HPP

#include <limits>

#include "vouch_limits.hpp"

namespace vouch {
namespace pacing {

namespace pacing_detail {

using limits_detail::Json;
using limits_detail::Time;

inline Json ask(const char* name, Json request, const char* member) {
  const Json answer = limits_detail::rule(std::string("pacing.") + name, std::move(request));
  return limits_detail::at(answer, member);
}

inline std::string text_of(const Json& value) {
  return limits_detail::checked([&] { return value.as_text(); });
}
inline double number_of(const Json& value) {
  return limits_detail::checked([&] { return value.as_number(); });
}
inline bool yes_of(const Json& value) {
  return limits_detail::checked([&] { return value.as_boolean(); });
}

inline Json object() { return Json::object(); }
inline Json number(double value) {
  return limits_detail::checked([&] { return Json::number(value); });
}
inline Json time_of(const std::optional<Time>& time) { return limits_detail::text(limits_detail::time_text(time)); }
inline Json list_of(const std::vector<std::string>& json_values) {
  Json out = Json::array();
  for (const std::string& one : json_values) out.push(limits_detail::parsed(one));
  return out;
}
// A request with one member, JSON given as text.
inline Json with(const char* name, const std::string& json) {
  Json request = object();
  request.set(name, limits_detail::parsed(json));
  return request;
}
inline void thresholds_into(Json& request, const std::string& thresholds_json) {
  if (!thresholds_json.empty()) request.set("thresholds", limits_detail::parsed(thresholds_json));
}

inline std::string endorsed(const char* name, const RecordSigner& holder, const std::string& record_json,
                            const std::optional<Time>& now) {
  Json request = object();
  request.set("holder", limits_detail::text(holder.did()));
  request.set("record", limits_detail::parsed(record_json));
  request.set("validFrom", time_of(now));
  return limits_detail::with_proof(holder, ask(name, std::move(request), "credential"), now).dump();
}

}  // namespace pacing_detail

// -- pace epochs -------------------------------------------------------------------

// An unsigned pace epoch from {"epoch", "paceLambda", "effectiveFrom", ...}.
inline std::string pace_epoch(const std::string& params_json) {
  return pacing_detail::ask("pace.paceEpoch", limits_detail::request_of(params_json), "record").dump();
}

inline std::string epoch_digest(const std::string& record_json) {
  using namespace pacing_detail;
  return text_of(ask("pace.epochDigest", with("record", record_json), "digest"));
}

inline std::string endorse_epoch(const RecordSigner& holder, const std::string& record_json,
                                 const std::optional<std::chrono::system_clock::time_point>& now = std::nullopt) {
  return pacing_detail::endorsed("pace.endorseEpoch", holder, record_json, now);
}

// Who may endorse, and how many of them it takes.
class QuorumPolicy {
 public:
  QuorumPolicy(const std::vector<std::string>& holders, uint64_t minimum) {
    using limits_detail::Json;
    Json request = Json::object();
    request.set("holders", limits_detail::strings(holders));
    request.set("minimum", Json::integer(static_cast<int64_t>(
                               std::min<uint64_t>(minimum, std::numeric_limits<int64_t>::max()))));
    const Json checked = limits_detail::rule("pacing.pace.quorumPolicy", std::move(request));
    holders_ = limits_detail::strings_of(limits_detail::at(checked, "holders"));
    minimum_ = static_cast<uint64_t>(pacing_detail::number_of(limits_detail::at(checked, "minimum")));
  }

  const std::vector<std::string>& holders() const { return holders_; }
  uint64_t minimum() const { return minimum_; }

 private:
  friend class PaceKeeper;
  friend std::vector<std::string> verify_epoch(const std::string&, const std::vector<std::string>&,
                                               const QuorumPolicy&, const std::string&);

  limits_detail::Json json() const {
    limits_detail::Json out = limits_detail::Json::object();
    out.set("holders", limits_detail::strings(holders_));
    out.set("minimum", limits_detail::Json::integer(static_cast<int64_t>(minimum_)));
    return out;
  }

  std::vector<std::string> holders_;
  uint64_t minimum_ = 0;
};

// Why the endorsements do not carry the record; empty when they do.
// `holder_public_keys_json` is {holder DID: public key}.
inline std::vector<std::string> verify_epoch(const std::string& record_json,
                                             const std::vector<std::string>& endorsements_json,
                                             const QuorumPolicy& policy,
                                             const std::string& holder_public_keys_json) {
  using namespace pacing_detail;
  Json request = with("record", record_json);
  request.set("endorsements", list_of(endorsements_json));
  request.set("policy", policy.json());
  request.set("holderPublicKeys", limits_detail::parsed(holder_public_keys_json));
  return limits_detail::strings_of(ask("pace.verifyEpoch", std::move(request), "reasons"));
}

// The record in force at `at`, or nothing.
inline std::optional<std::string> select_epoch(
    const std::vector<std::string>& records_json,
    const std::optional<std::chrono::system_clock::time_point>& at = std::nullopt,
    const std::optional<int64_t>& floor_epoch = std::nullopt,
    const std::optional<std::string>& last_accepted_json = std::nullopt) {
  using namespace pacing_detail;
  Json request = object();
  request.set("records", list_of(records_json));
  request.set("at", time_of(at));
  if (floor_epoch) request.set("floorEpoch", Json::integer(*floor_epoch));
  if (last_accepted_json) request.set("lastAccepted", limits_detail::parsed(*last_accepted_json));
  const Json record = ask("pace.selectEpoch", std::move(request), "record");
  if (record.is_null()) return std::nullopt;
  return record.dump();
}

inline double effective_lambda(const std::string& params_json) {
  using namespace pacing_detail;
  return number_of(ask("pace.effectiveLambda", limits_detail::request_of(params_json), "lambda"));
}

inline double effective_standing(std::chrono::system_clock::time_point anchored_at, double initial_standing,
                                 double pace_lambda,
                                 const std::optional<std::chrono::system_clock::time_point>& at = std::nullopt) {
  using namespace pacing_detail;
  Json request = object();
  request.set("anchoredAt", time_of(anchored_at));
  request.set("initialStanding", number(initial_standing));
  request.set("paceLambda", number(pace_lambda));
  request.set("at", time_of(at));
  return number_of(ask("pace.effectiveStanding", std::move(request), "standing"));
}

inline std::vector<std::string> permitted_classes(double standing, const std::string& thresholds_json = "") {
  using namespace pacing_detail;
  Json request = object();
  request.set("standing", number(standing));
  thresholds_into(request, thresholds_json);
  return limits_detail::strings_of(ask("pace.permittedClasses", std::move(request), "classes"));
}

inline bool permits(const std::string& consequence_class, double standing, const std::string& thresholds_json = "") {
  using namespace pacing_detail;
  Json request = object();
  request.set("consequenceClass", limits_detail::text(consequence_class));
  request.set("standing", number(standing));
  thresholds_into(request, thresholds_json);
  return yes_of(ask("pace.permits", std::move(request), "permits"));
}

// How long until standing halves; infinity when it never does.
inline double half_life_seconds(double pace_lambda) {
  using namespace pacing_detail;
  Json request = object();
  request.set("paceLambda", number(pace_lambda));
  const Json seconds = ask("pace.halfLifeSeconds", std::move(request), "seconds");
  return seconds.is_null() ? std::numeric_limits<double>::infinity() : number_of(seconds);
}

// -- the pace in force -------------------------------------------------------------

struct PaceAnswer {
  bool allowed = false;
  std::vector<std::string> reasons;
  std::string pace_json;         // the pace in force, or empty
  std::string stored_pace_json;  // the pace kept in the store, or empty
  bool changed = false;
  std::vector<std::vector<std::string>> candidates;  // why each candidate was refused

  explicit operator bool() const noexcept { return allowed; }
};

// Keeps the pace in force for one quorum.
class PaceKeeper {
 public:
  PaceKeeper(QuorumPolicy policy, std::string holder_public_keys_json)
      : policy_(std::move(policy)), keys_(std::move(holder_public_keys_json)), store_(default_limit_store()) {}

  PaceKeeper& store(std::shared_ptr<LimitStore> own) {
    if (!own) throw VouchError("a pace keeper needs a store");
    store_ = std::move(own);
    return *this;
  }
  // No epoch below this one is accepted.
  PaceKeeper& floor_epoch(int64_t epoch) {
    floor_epoch_ = epoch;
    return *this;
  }
  // This keeper has never kept a pace, so an empty store is expected.
  PaceKeeper& new_keeper() {
    new_keeper_ = true;
    return *this;
  }

  // Take in candidates, each {"record", "endorsements"} as JSON, and say which
  // pace is in force now.
  PaceAnswer accept(const std::vector<std::string>& candidates_json,
                    const std::optional<std::chrono::system_clock::time_point>& at = std::nullopt,
                    const std::optional<std::vector<std::string>>& scope = std::nullopt) const {
    using namespace pacing_detail;
    Json request = object();
    request.set("policy", policy_.json());
    request.set("holderPublicKeys", limits_detail::parsed(keys_));
    Json& candidates = request.set("candidates", Json::array());
    for (const std::string& one : candidates_json) candidates.push(limits_detail::text(one));
    request.set("at", time_of(at));
    if (scope) request.set("scope", limits_detail::strings(*scope));
    if (floor_epoch_) request.set("floorEpoch", Json::integer(*floor_epoch_));
    if (new_keeper_) request.set("newKeeper", Json::boolean(true));
    const Json answer = limits_detail::run(*store_, "pacing.pace.accept", request);

    PaceAnswer out;
    out.allowed = limits_detail::allowed(answer);
    out.reasons = limits_detail::reasons_of(answer);
    out.pace_json = limits_detail::member_json(answer, "pace");
    out.stored_pace_json = limits_detail::member_json(answer, "storedPace");
    out.changed = limits_detail::member_json(answer, "changed") == "true";
    limits_detail::checked([&] {
      for (const Json& one : answer.at("candidates").as_list()) {
        out.candidates.push_back(limits_detail::strings_of(one));
      }
      return 0;
    });
    return out;
  }

 private:
  QuorumPolicy policy_;
  std::string keys_;
  std::shared_ptr<LimitStore> store_;
  std::optional<int64_t> floor_epoch_;
  bool new_keeper_ = false;
};

// -- permission to load a model ----------------------------------------------------

struct Tensor {
  std::string name;
  std::vector<uint8_t> bytes;
};

namespace pacing_detail {

inline Json tensors_json(const std::vector<Tensor>& tensors) {
  Json out = Json::array();
  for (const Tensor& tensor : tensors) {
    Json& one = out.push(Json::object());
    one.set("name", limits_detail::text(tensor.name));
    one.set("bytes", limits_detail::text(detail::base64_encode(tensor.bytes)));
  }
  return out;
}

}  // namespace pacing_detail

inline std::string canonical_tensor_digest(const std::vector<Tensor>& tensors) {
  using namespace pacing_detail;
  Json request = object();
  request.set("tensors", tensors_json(tensors));
  return text_of(ask("loadAuth.canonicalTensorDigest", std::move(request), "digest"));
}

inline std::string derive_weight_identifier(const std::string& tensor_digest) {
  using namespace pacing_detail;
  Json request = object();
  request.set("tensorDigest", limits_detail::text(tensor_digest));
  return text_of(ask("loadAuth.deriveWeightIdentifier", std::move(request), "identifier"));
}

inline std::string identifier_for(const std::vector<Tensor>& tensors) {
  using namespace pacing_detail;
  Json request = object();
  request.set("tensors", tensors_json(tensors));
  return text_of(ask("loadAuth.identifierFor", std::move(request), "identifier"));
}

inline std::string load_authorization(const std::string& params_json) {
  return pacing_detail::ask("loadAuth.loadAuthorization", limits_detail::request_of(params_json), "record").dump();
}

inline std::string authorization_digest(const std::string& record_json) {
  using namespace pacing_detail;
  return text_of(ask("loadAuth.authorizationDigest", with("record", record_json), "digest"));
}

inline std::string endorse_authorization(
    const RecordSigner& holder, const std::string& record_json,
    const std::optional<std::chrono::system_clock::time_point>& now = std::nullopt) {
  return pacing_detail::endorsed("loadAuth.endorseAuthorization", holder, record_json, now);
}

// What the runtime says about itself, signed by it.
inline std::string runtime_attestation(
    const RecordSigner& runtime, const std::string& runtime_class, const std::string& configuration_json,
    const std::optional<std::chrono::system_clock::time_point>& now = std::nullopt) {
  using namespace pacing_detail;
  Json request = object();
  request.set("runtime", limits_detail::text(runtime.did()));
  request.set("runtimeClass", limits_detail::text(runtime_class));
  request.set("configuration", limits_detail::parsed(configuration_json));
  request.set("validFrom", time_of(now));
  const Json unsigned_one = ask("loadAuth.runtimeAttestation", std::move(request), "credential");
  return limits_detail::with_proof(runtime, unsigned_one, now).dump();
}

// The envelope cut down to what `standing` still permits.
inline std::string attenuate_envelope(const std::string& envelope_json, double standing,
                                      const std::string& thresholds_json = "") {
  using namespace pacing_detail;
  Json request = with("envelope", envelope_json);
  request.set("standing", number(standing));
  thresholds_into(request, thresholds_json);
  return ask("loadAuth.attenuateEnvelope", std::move(request), "envelope").dump();
}

inline bool is_attenuation(const std::string& derived_json, const std::string& authorized_json) {
  using namespace pacing_detail;
  Json request = with("derived", derived_json);
  request.set("authorized", limits_detail::parsed(authorized_json));
  return yes_of(ask("loadAuth.isAttenuation", std::move(request), "attenuation"));
}

// May these weights be loaded, and how far? The answer is the core's, as JSON.
inline std::string check_load(const std::string& params_json, const std::vector<Tensor>& tensors) {
  pacing_detail::Json request = limits_detail::request_of(params_json);
  request.set("tensors", pacing_detail::tensors_json(tensors));
  return limits_detail::rule("pacing.loadAuth.checkLoad", std::move(request)).dump();
}

}  // namespace pacing
}  // namespace vouch

#endif  // VOUCH_PACING_HPP
