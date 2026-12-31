// Pacing records and their checks for Vouch Protocol (header only, C++17).
//
// A pace epoch says how fast permission fades. A quorum of holders signs it,
// and every verifier applies it. The same fading decides whether a set of model
// weights may be loaded, and how far. PaceKeeper keeps the pace in force in a
// LimitStore, so an older or slower pace never comes back after a restart.
//
// The operator's device census is here too, and the other pacing parts are in
// the vouch_pacing_<part>.hpp headers this one includes.
//
// Records are JSON text. The names are those of the Python SDK. A thrown
// VouchError is a refusal.
//
// A record is signed with Ed25519. With `post_quantum` true a builder adds the signer's
// ML-DSA proof. A check takes `post_quantum_json`, {"mldsaKeys": {DID: ML-DSA Multikey},
// "requirePostQuantum": bool}. A record from a DID in "mldsaKeys" needs both proofs, and
// "requirePostQuantum": true needs both of every record. With neither, a record with one
// proof is taken, and standard error says so.
//
// New in 5.0.0. Two proofs: new in 5.1.0.

#ifndef VOUCH_PACING_HPP
#define VOUCH_PACING_HPP

#include <algorithm>
#include <initializer_list>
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
                            const std::optional<Time>& now, bool post_quantum) {
  Json request = object();
  request.set("holder", limits_detail::text(holder.did()));
  request.set("record", limits_detail::parsed(record_json));
  request.set("validFrom", time_of(now));
  return limits_detail::with_proofs(holder, ask(name, std::move(request), "credential"), now, post_quantum).dump();
}


// -- one rule of the core -----------------------------------------------------------

// How a check reads the proofs: {"mldsaKeys", "requirePostQuantum"} as JSON text, put
// among the members of its request.
inline void proofs_into(Json& request, const std::string& post_quantum_json) {
  if (post_quantum_json.empty()) return;
  limits_detail::checked([&] {
    const Json given = Json::parse(post_quantum_json);
    for (const std::string& name : given.names()) {
      if (name != "mldsaKeys" && name != "requirePostQuantum") {
        throw VouchError("post_quantum_json takes mldsaKeys and requirePostQuantum");
      }
      request.set(name, given.at(name));
    }
    return 0;
  });
}

// A text that held a secret is written over once the call is done.
struct Wiped {
  std::string& text;
  ~Wiped() { std::fill(text.begin(), text.end(), '\0'); }
};

// A time as a rule takes it, and as Python writes it: no fraction when there is none.
inline std::string rule_time(const Time& time) {
  std::string out = guard_detail::protocol_time(time);
  const size_t zero = out.find(".000000Z");
  if (zero != std::string::npos) out.replace(zero, std::string::npos, "Z");
  return out;
}

inline Json ask_rule(const char* rule, Json request) { return limits_detail::rule(rule, std::move(request)); }

// The members of one request. A "maybe" member that is unset is left out.
class Request {
 public:
  void text(const char* name, const std::string& value) { request_.set(name, limits_detail::text(value)); }
  void json(const char* name, const std::string& value) { request_.set(name, limits_detail::parsed(value)); }
  void records(const char* name, const std::vector<std::string>& value) { request_.set(name, list_of(value)); }
  void texts(const char* name, const std::vector<std::string>& value) {
    request_.set(name, limits_detail::strings(value));
  }
  void wholes(const char* name, const std::vector<int64_t>& value) {
    Json out = Json::array();
    for (const int64_t one : value) out.push(Json::integer(one));
    request_.set(name, std::move(out));
  }
  void whole(const char* name, int64_t value) { request_.set(name, Json::integer(value)); }
  void number(const char* name, double value) { request_.set(name, pacing_detail::number(value)); }
  void flag(const char* name, bool value) { request_.set(name, Json::boolean(value)); }
  void time(const char* name, const Time& value) { text(name, rule_time(value)); }
  void time_or_now(const char* name, const std::optional<Time>& value) {
    time(name, value ? *value : std::chrono::system_clock::now());
  }
  void maybe_time(const char* name, const std::optional<Time>& value) {
    if (value) time(name, *value);
  }
  void maybe_json(const char* name, const std::string& value) {
    if (!value.empty()) json(name, value);
  }
  void maybe_text(const char* name, const std::optional<std::string>& value) {
    if (value) text(name, *value);
  }
  void maybe_records(const char* name, const std::optional<std::vector<std::string>>& value) {
    if (value) records(name, *value);
  }
  void maybe_texts(const char* name, const std::optional<std::vector<std::string>>& value) {
    if (value) texts(name, *value);
  }
  void maybe_wholes(const char* name, const std::optional<std::vector<int64_t>>& value) {
    if (value) wholes(name, *value);
  }
  void maybe_whole(const char* name, const std::optional<int64_t>& value) {
    if (value) whole(name, *value);
  }
  void maybe_number(const char* name, const std::optional<double>& value) {
    if (value) number(name, *value);
  }
  void maybe_flag(const char* name, const std::optional<bool>& value) {
    if (value) flag(name, *value);
  }

  void proofs(const std::string& post_quantum_json) { proofs_into(request_, post_quantum_json); }

  Json ask(const char* rule) { return ask_rule(rule, std::move(request_)); }

  // For a request or an answer that holds a secret: both texts are wiped.
  Json secret(const char* rule) {
    return limits_detail::checked([&] {
      request_.set("fn", Json::text(std::string(limits_detail::kNoted) + rule));
      std::string sent = request_.dump();
      const Wiped wipe_sent{sent};
      char* err = nullptr;
      std::string got = detail::take(vouch_limits_rules(sent.c_str(), &err), err);
      const Wiped wipe_got{got};
      return limits_detail::logged(Json::parse(got));
    });
  }

 private:
  Json request_ = Json::object();
};

// -- reading an answer --------------------------------------------------------------
// A member that is missing or of another kind is a VouchError, so nothing is read
// as a yes or as "no reasons".

inline const Json& member(const Json& answer, const char* name) { return limits_detail::at(answer, name); }
inline std::string any_member(const Json& answer, const char* name) { return member(answer, name).dump(); }
inline std::string json_member(const Json& answer, const char* name) {
  const Json& found = member(answer, name);
  if (found.is_null()) throw VouchError(limits_detail::kNoAnswer);
  return found.dump();
}
inline std::optional<std::string> maybe_json_member(const Json& answer, const char* name) {
  const Json& found = member(answer, name);
  if (found.is_null()) return std::nullopt;
  return found.dump();
}
inline std::string text_member(const Json& answer, const char* name) { return text_of(member(answer, name)); }
inline std::optional<std::string> maybe_text_member(const Json& answer, const char* name) {
  const Json& found = member(answer, name);
  if (found.is_null()) return std::nullopt;
  return text_of(found);
}
inline bool yes_member(const Json& answer, const char* name) { return yes_of(member(answer, name)); }
inline uint64_t whole_member(const Json& answer, const char* name) {
  return limits_detail::whole(member(answer, name));
}
inline std::optional<uint64_t> maybe_whole_member(const Json& answer, const char* name) {
  const Json& found = member(answer, name);
  if (found.is_null()) return std::nullopt;
  return limits_detail::whole(found);
}
inline double number_member(const Json& answer, const char* name) { return number_of(member(answer, name)); }
inline std::vector<std::string> texts_member(const Json& answer, const char* name) {
  return limits_detail::strings_of(member(answer, name));
}

// The whole answer as JSON text, when it holds every member it should.
inline std::string whole_answer(const Json& answer, std::initializer_list<const char*> members) {
  for (const char* name : members) {
    const Json& found = member(answer, name);
    if (std::string(name) == "reasons") limits_detail::strings_of(found);
  }
  return answer.dump();
}

// The answer's unsigned credential, signed.
inline std::string signed_record(const RecordSigner& signer, const Json& answer, const Time& when,
                                 bool post_quantum) {
  return limits_detail::with_proofs(signer, member(answer, "credential"), when, post_quantum).dump();
}

// The whole answer, with its unsigned record signed. A null record stays null.
inline std::string signed_within(const RecordSigner& signer, Json answer, const char* name,
                                 std::initializer_list<const char*> members, const Time& when, bool post_quantum) {
  whole_answer(answer, members);
  const Json& record = member(answer, name);
  if (!record.is_null()) answer.set(name, limits_detail::with_proofs(signer, record, when, post_quantum));
  return answer.dump();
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
                                 const std::optional<std::chrono::system_clock::time_point>& now = std::nullopt,
                                 bool post_quantum = false) {
  return pacing_detail::endorsed("pace.endorseEpoch", holder, record_json, now, post_quantum);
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
    minimum_ = limits_detail::whole(limits_detail::at(checked, "minimum"));
  }

  const std::vector<std::string>& holders() const { return holders_; }
  uint64_t minimum() const { return minimum_; }

 private:
  friend class PaceKeeper;
  friend std::vector<std::string> verify_epoch(const std::string&, const std::vector<std::string>&,
                                               const QuorumPolicy&, const std::string&, const std::string&);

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
// `holder_public_keys_json` is {holder DID: public key}. `post_quantum_json` is
// {"mldsaKeys": {DID: ML-DSA Multikey}, "requirePostQuantum": bool}.
inline std::vector<std::string> verify_epoch(const std::string& record_json,
                                             const std::vector<std::string>& endorsements_json,
                                             const QuorumPolicy& policy,
                                             const std::string& holder_public_keys_json,
                                             const std::string& post_quantum_json = "") {
  using namespace pacing_detail;
  Json request = with("record", record_json);
  request.set("endorsements", list_of(endorsements_json));
  request.set("policy", policy.json());
  request.set("holderPublicKeys", limits_detail::parsed(holder_public_keys_json));
  proofs_into(request, post_quantum_json);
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

  // How the holders' proofs are read, as in verify_epoch. New in 5.1.0.
  PaceKeeper& post_quantum(std::string json) {
    post_quantum_json_ = std::move(json);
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
    proofs_into(request, post_quantum_json_);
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
  std::string post_quantum_json_;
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
    const std::optional<std::chrono::system_clock::time_point>& now = std::nullopt, bool post_quantum = false) {
  return pacing_detail::endorsed("loadAuth.endorseAuthorization", holder, record_json, now, post_quantum);
}

// What the runtime says about itself, signed by it.
inline std::string runtime_attestation(
    const RecordSigner& runtime, const std::string& runtime_class, const std::string& configuration_json,
    const std::optional<std::chrono::system_clock::time_point>& now = std::nullopt, bool post_quantum = false) {
  using namespace pacing_detail;
  Json request = object();
  request.set("runtime", limits_detail::text(runtime.did()));
  request.set("runtimeClass", limits_detail::text(runtime_class));
  request.set("configuration", limits_detail::parsed(configuration_json));
  request.set("validFrom", time_of(now));
  const Json unsigned_one = ask("loadAuth.runtimeAttestation", std::move(request), "credential");
  return limits_detail::with_proofs(runtime, unsigned_one, now, post_quantum).dump();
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
// `params_json` may hold "mldsaKeys" and "requirePostQuantum".
inline std::string check_load(const std::string& params_json, const std::vector<Tensor>& tensors) {
  pacing_detail::Json request = limits_detail::request_of(params_json);
  request.set("tensors", pacing_detail::tensors_json(tensors));
  return limits_detail::rule("pacing.loadAuth.checkLoad", std::move(request)).dump();
}

// -- the device census ---------------------------------------------------------------

// An operator's enrolled devices for one period.
struct Census {
  std::string operator_did;
  std::string root;
  uint64_t cardinality = 0;
  std::vector<std::string> device_dids;
  std::string commitment_digest;

  // What is published: the operator, the root and the number of devices.
  std::string commitment_json() const {
    limits_detail::Json out = limits_detail::Json::object();
    out.set("operator", limits_detail::text(operator_did));
    out.set("root", limits_detail::text(root));
    out.set("cardinality", limits_detail::Json::integer(static_cast<int64_t>(cardinality)));
    return out.dump();
  }
  // True when the device is in this census.
  bool contains(const std::string& device_did) const {
    for (const std::string& one : device_dids) {
      if (one == device_did) return true;
    }
    return false;
  }
};

// A census, or why there is none. With any reason there is no census.
struct CensusAnswer {
  std::optional<Census> census;
  std::vector<std::string> reasons;
};

namespace pacing_detail {

inline Json census_members(const Census& census) {
  Json out = object();
  out.set("operator", limits_detail::text(census.operator_did));
  out.set("root", limits_detail::text(census.root));
  out.set("cardinality", Json::integer(static_cast<int64_t>(census.cardinality)));
  out.set("deviceDids", limits_detail::strings(census.device_dids));
  out.set("commitmentDigest", limits_detail::text(census.commitment_digest));
  return out;
}

inline CensusAnswer census_answer(const char* name, Json request) {
  const Json answer = limits_detail::rule(std::string("pacing.") + name, std::move(request));
  CensusAnswer out;
  out.reasons = limits_detail::reasons_of(answer);
  const Json census = limits_detail::at(answer, "census");
  if (!census.is_null()) {
    Census made;
    made.operator_did = limits_detail::member_text(census, "operator");
    made.root = limits_detail::member_text(census, "root");
    made.cardinality = limits_detail::whole(limits_detail::at(census, "cardinality"));
    made.device_dids = limits_detail::strings_of(limits_detail::at(census, "deviceDids"));
    made.commitment_digest = limits_detail::member_text(census, "commitmentDigest");
    out.census = std::move(made);
  }
  if (out.census.has_value() != out.reasons.empty()) throw VouchError(limits_detail::kNoAnswer);
  return out;
}

inline std::string signed_record(const char* name, const RecordSigner& operator_key, Json request,
                                 const std::optional<Time>& now, bool post_quantum) {
  request.set("operator", limits_detail::text(operator_key.did()));
  request.set("validFrom", time_of(now));
  return limits_detail::with_proofs(operator_key, ask(name, std::move(request), "credential"), now, post_quantum)
      .dump();
}

}  // namespace pacing_detail

// The operator's signed record that a device joins its census. The hardware
// attestation (a JSON object) is carried as given. An empty device class is
// "accelerator".
inline std::string enroll_census_device(
    const RecordSigner& operator_key, const std::string& device_did, const std::string& device_id,
    const std::string& hardware_attestation_json, const std::string& device_class = "",
    const std::optional<std::chrono::system_clock::time_point>& now = std::nullopt, bool post_quantum = false) {
  using namespace pacing_detail;
  Json request = object();
  request.set("deviceDid", limits_detail::text(device_did));
  request.set("deviceId", limits_detail::text(device_id));
  request.set("hardwareAttestation", limits_detail::parsed(hardware_attestation_json));
  if (!device_class.empty()) request.set("deviceClass", limits_detail::text(device_class));
  return signed_record("census.enrollDevice", operator_key, std::move(request), now, post_quantum);
}

// The operator's signed record of why a device does no work in a period. A
// census commitment digest ties it to that census.
inline std::string decommission_census_device(
    const RecordSigner& operator_key, const std::string& device_did, const std::string& period,
    const std::string& reason, const std::string& census_commitment = "",
    const std::optional<std::chrono::system_clock::time_point>& now = std::nullopt, bool post_quantum = false) {
  using namespace pacing_detail;
  Json request = object();
  request.set("deviceDid", limits_detail::text(device_did));
  request.set("period", limits_detail::text(period));
  request.set("reason", limits_detail::text(reason));
  if (!census_commitment.empty()) request.set("censusCommitment", limits_detail::text(census_commitment));
  return signed_record("census.decommissionDevice", operator_key, std::move(request), now, post_quantum);
}

// The census over enrollments the operator signed. `public_keys_json` is
// {operator DID: public key}.
inline CensusAnswer build_census(const std::string& operator_did,
                                 const std::vector<std::string>& enrollments_json,
                                 const std::string& public_keys_json,
                                 const std::string& post_quantum_json = "") {
  using namespace pacing_detail;
  Json request = object();
  request.set("operator", limits_detail::text(operator_did));
  request.set("enrollments", list_of(enrollments_json));
  request.set("publicKeys", limits_detail::parsed(public_keys_json));
  proofs_into(request, post_quantum_json);
  return census_answer("census.buildCensus", std::move(request));
}

// The next period's census, from the last one and the signed changes.
// `prior_enrollments_json` are the records behind `prior`.
inline CensusAnswer chain_census(const Census& prior, const std::string& period,
                                 const std::vector<std::string>& enrollments_json,
                                 const std::vector<std::string>& decommissions_json,
                                 const std::vector<std::string>& prior_enrollments_json,
                                 const std::string& public_keys_json,
                                 const std::string& post_quantum_json = "") {
  using namespace pacing_detail;
  Json request = object();
  request.set("prior", census_members(prior));
  request.set("period", limits_detail::text(period));
  request.set("enrollments", list_of(enrollments_json));
  request.set("decommissions", list_of(decommissions_json));
  request.set("priorEnrollments", list_of(prior_enrollments_json));
  request.set("publicKeys", limits_detail::parsed(public_keys_json));
  proofs_into(request, post_quantum_json);
  return census_answer("census.chainCensus", std::move(request));
}

// The devices a set of enrollments names, in order.
inline std::vector<std::string> census_device_dids(const std::vector<std::string>& enrollments_json) {
  using namespace pacing_detail;
  Json request = object();
  request.set("enrollments", list_of(enrollments_json));
  return limits_detail::strings_of(ask("census.censusDeviceDids", std::move(request), "deviceDids"));
}

}  // namespace pacing
}  // namespace vouch

// The other parts of the pacing profile.
#include "vouch_pacing_custody.hpp"
#include "vouch_pacing_disclosure.hpp"
#include "vouch_pacing_dissent.hpp"
#include "vouch_pacing_fuse.hpp"
#include "vouch_pacing_ordering.hpp"
#include "vouch_pacing_oversight.hpp"
#include "vouch_pacing_prereg.hpp"
#include "vouch_pacing_recursion.hpp"
#include "vouch_pacing_redline.hpp"
#include "vouch_pacing_restraint.hpp"

#endif  // VOUCH_PACING_HPP
