// An agent's score for Vouch Protocol, from signed receipts (header only,
// C++17).
//
// ReputationLedger collects receipts that others signed about an agent and
// works out the same score everyone else would from them. ReputationEngine
// keeps a simple score of your own in a LimitStore: it goes up with success and
// down with failure. A store that cannot answer is an error, never a middle
// score.
//
// Records are JSON text, and keys are a Multikey, a JWK or 32 bytes in base64.
// The rules are those of the Python SDK. A thrown VouchError is a refusal.
//
// New in the next release.

#ifndef VOUCH_REPUTATION_HPP
#define VOUCH_REPUTATION_HPP

#include <algorithm>
#include <cmath>
#include <functional>
#include <set>
#include <tuple>

#include "vouch_limits.hpp"

namespace vouch {
namespace reputation {

namespace reputation_detail {

using limits_detail::Json;
using limits_detail::Time;

inline Json time_of(const std::optional<Time>& time) { return limits_detail::text(limits_detail::time_text(time)); }
inline double number_of(const Json& value) {
  return limits_detail::checked([&] { return value.as_number(); });
}
inline Json ask(const char* name, Json request) {
  return limits_detail::rule(std::string("reputation.") + name, std::move(request));
}
// Fill in who and when, have the core make the record, and sign it.
inline std::string signed_record(const char* name, const RecordSigner& issuer, Json request,
                                 const std::optional<Time>& now) {
  request.set("issuer", limits_detail::text(issuer.did()));
  request.set("now", time_of(now));
  const Json made = ask(name, std::move(request));
  return limits_detail::with_proof(issuer, limits_detail::at(made, "credential"), now).dump();
}
inline std::string receipt(const char* kind, const RecordSigner& issuer, const std::string& params_json,
                           const std::optional<Time>& now) {
  Json request = limits_detail::request_of(params_json);
  request.set("kind", limits_detail::text(kind));
  return signed_record("receipt", issuer, std::move(request), now);
}

}  // namespace reputation_detail

// -- the kept score ----------------------------------------------------------------

struct ReputationScore {
  double score = 0;
  uint64_t total_actions = 0;
  double success_rate = 0;
  std::optional<int64_t> last_action_at;  // seconds since 1970
  bool decay_applied = false;
  std::string tier;
};

class ReputationEngine {
 public:
  using Clock = std::function<std::chrono::system_clock::time_point()>;

  ReputationEngine() : store_(default_limit_store()) {}

  ReputationEngine& store(std::shared_ptr<LimitStore> own) {
    if (!own) throw VouchError("a reputation engine needs a store");
    store_ = std::move(own);
    return *this;
  }
  ReputationEngine& config(std::string config_json) {
    config_ = std::move(config_json);
    return *this;
  }
  ReputationEngine& clock(Clock now) {
    clock_ = std::move(now);
    return *this;
  }

  ReputationScore record_success(const std::string& did) const { return change("success", did); }
  ReputationScore record_failure(const std::string& did) const { return change("failure", did); }
  ReputationScore slash(const std::string& did, double amount) const { return change("slash", did, amount); }
  ReputationScore boost(const std::string& did, double amount) const { return change("boost", did, amount); }
  ReputationScore get_score(const std::string& did) const { return change("read", did); }
  ReputationScore reset(const std::string& did) const { return change("reset", did); }

 private:
  ReputationScore change(const char* op, const std::string& did,
                         const std::optional<double>& amount = std::nullopt) const {
    using limits_detail::Json;
    Json request = Json::object();
    request.set("op", limits_detail::text(op));
    request.set("did", limits_detail::text(did));
    std::optional<reputation_detail::Time> now;
    if (clock_) now = clock_();
    request.set("now", reputation_detail::time_of(now));
    if (amount) request.set("amount", limits_detail::checked([&] { return Json::number(*amount); }));
    if (!config_.empty()) request.set("config", limits_detail::parsed(config_));
    const Json answer = limits_detail::run(*store_, "reputation.standing", request);
    limits_detail::must_allow(answer);
    return limits_detail::checked([&] {
      const Json& numbers = answer.at("numbers");
      ReputationScore out;
      out.score = numbers.at("score").as_number();
      out.total_actions = limits_detail::whole(numbers.at("totalActions"));
      out.success_rate = numbers.at("successRate").as_number();
      const Json& last = numbers.at("lastActionAt");
      if (!last.is_null()) out.last_action_at = static_cast<int64_t>(last.as_number());
      out.decay_applied = numbers.at("decayApplied").as_boolean();
      out.tier = answer.at("tier").as_text();
      return out;
    });
  }

  std::shared_ptr<LimitStore> store_;
  std::string config_;
  Clock clock_;
};

// -- signed records ----------------------------------------------------------------

using Moment = std::optional<std::chrono::system_clock::time_point>;

inline std::string build_state_receipt(const RecordSigner& issuer, const std::string& params_json,
                                       const Moment& now = std::nullopt) {
  return reputation_detail::receipt("state", issuer, params_json, now);
}
inline std::string build_penalty_receipt(const RecordSigner& issuer, const std::string& params_json,
                                         const Moment& now = std::nullopt) {
  return reputation_detail::receipt("penalty", issuer, params_json, now);
}

inline std::string build_dispute(const RecordSigner& challenger, const std::string& receipt_json,
                                 const std::string& reason, const Moment& now = std::nullopt) {
  using limits_detail::Json;
  Json request = Json::object();
  request.set("receipt", limits_detail::text(receipt_json));
  request.set("reason", limits_detail::text(reason));
  return reputation_detail::signed_record("dispute", challenger, std::move(request), now);
}

inline std::string build_dispute_resolution(const RecordSigner& arbiter, const std::string& dispute_json,
                                            bool upheld, const std::optional<std::string>& rationale = std::nullopt,
                                            const Moment& now = std::nullopt) {
  using limits_detail::Json;
  Json request = Json::object();
  request.set("dispute", limits_detail::text(dispute_json));
  request.set("upheld", Json::boolean(upheld));
  if (rationale) request.set("rationale", limits_detail::text(*rationale));
  return reputation_detail::signed_record("resolution", arbiter, std::move(request), now);
}

inline std::string build_reputation_credential(const RecordSigner& issuer, const std::string& params_json,
                                               const Moment& now = std::nullopt) {
  return reputation_detail::signed_record("snapshot", issuer, limits_detail::request_of(params_json), now);
}
inline std::string build_reputation_proof(const RecordSigner& issuer, const std::string& params_json,
                                          const Moment& now = std::nullopt) {
  return reputation_detail::signed_record("proof", issuer, limits_detail::request_of(params_json), now);
}

inline std::string reputation_pointer(const std::string& registry,
                                      const std::optional<std::string>& record = std::nullopt,
                                      const std::optional<std::string>& subject = std::nullopt,
                                      const std::optional<std::string>& evidence_root = std::nullopt) {
  using limits_detail::Json;
  Json request = Json::object();
  request.set("registry", limits_detail::text(registry));
  if (record) request.set("record", limits_detail::text(*record));
  if (subject) request.set("subject", limits_detail::text(*subject));
  if (evidence_root) request.set("evidenceRoot", limits_detail::text(*evidence_root));
  const Json made = reputation_detail::ask("pointer", std::move(request));
  return limits_detail::at(made, "pointer").dump();
}

// The digest that names a receipt: "u" and the base64url SHA-256 of it without
// its proof.
inline std::string receipt_digest(const std::string& receipt_json) {
  using limits_detail::Json;
  return limits_detail::checked([&] {
    Json request = Json::object();
    request.set("op", Json::text("contentDigest"));
    request.set("document", Json::parse(receipt_json));
    char* err = nullptr;
    const std::string out = detail::take(vouch_proof_rules(detail::cstr(request.dump()), &err), err);
    std::string digest = "u";
    const Json answer = Json::parse(out);
    for (const char c : answer.at("digest").as_text()) {
      if (c != '=') digest += c == '+' ? '-' : c == '/' ? '_' : c;
    }
    return digest;
  });
}

// What a check of one record came to.
struct RecordCheck {
  bool allowed = false;
  std::vector<std::string> reasons;
  std::string subject_json;     // empty when there is none
  std::string assertions_json;  // empty when there is none

  explicit operator bool() const noexcept { return allowed; }
};

namespace reputation_detail {

inline RecordCheck verify(const char* type, const std::string& record_json, const std::string& public_key,
                          Json request = Json::object()) {
  request.set("type", limits_detail::text(type));
  request.set("record", limits_detail::text(record_json));
  request.set("publicKey", limits_detail::text(public_key));
  const Json answer = ask("verify", std::move(request));
  return RecordCheck{limits_detail::allowed(answer), limits_detail::reasons_of(answer),
                     limits_detail::member_json(answer, "subject"),
                     limits_detail::member_json(answer, "assertions")};
}

}  // namespace reputation_detail

inline RecordCheck verify_state_receipt(const std::string& receipt_json, const std::string& public_key) {
  return reputation_detail::verify("state", receipt_json, public_key);
}
inline RecordCheck verify_penalty_receipt(const std::string& receipt_json, const std::string& public_key) {
  return reputation_detail::verify("penalty", receipt_json, public_key);
}
inline RecordCheck verify_dispute(const std::string& dispute_json, const std::string& public_key) {
  return reputation_detail::verify("dispute", dispute_json, public_key);
}
inline RecordCheck verify_dispute_resolution(const std::string& resolution_json, const std::string& public_key) {
  return reputation_detail::verify("resolution", resolution_json, public_key);
}

inline RecordCheck verify_reputation_credential(const std::string& credential_json, const std::string& public_key,
                                                const std::optional<std::string>& subject = std::nullopt,
                                                const Moment& at = std::nullopt) {
  using limits_detail::Json;
  Json request = Json::object();
  if (subject) request.set("subject", limits_detail::text(*subject));
  request.set("at", reputation_detail::time_of(at));
  return reputation_detail::verify("snapshot", credential_json, public_key, std::move(request));
}

inline RecordCheck verify_reputation_proof(const std::string& proof_json, const std::string& public_key,
                                           const std::optional<std::string>& subject = std::nullopt,
                                           const std::optional<std::string>& require_json = std::nullopt,
                                           const std::optional<std::string>& audience = std::nullopt,
                                           const Moment& at = std::nullopt) {
  using limits_detail::Json;
  Json request = Json::object();
  if (subject) request.set("subject", limits_detail::text(*subject));
  if (require_json) request.set("require", limits_detail::parsed(*require_json));
  if (audience) request.set("audience", limits_detail::text(*audience));
  request.set("at", reputation_detail::time_of(at));
  return reputation_detail::verify("proof", proof_json, public_key, std::move(request));
}

// -- deciding ----------------------------------------------------------------------

// What a score must reach. Give either `stakes` (a level's name) or the
// thresholds.
struct ReputationPolicy {
  std::string stakes;
  double min_composite = 0;
  std::map<std::string, double> min_dimensions;
  std::optional<uint64_t> max_age_seconds;
};

inline ReputationPolicy policy_for_stakes(const std::string& level) {
  ReputationPolicy out;
  out.stakes = level;
  return out;
}

struct ReputationDecision {
  bool allowed = false;
  std::vector<std::string> reasons;
  std::optional<double> composite;
  std::string below_json = "[]";  // the dimensions that fell short

  explicit operator bool() const noexcept { return allowed; }
};

namespace reputation_detail {

inline Json policy_request(const ReputationPolicy& policy, const std::string& subject, const Moment& at) {
  Json request = Json::object();
  request.set("subject", limits_detail::text(subject));
  request.set("at", time_of(at));
  if (!policy.stakes.empty()) {
    request.set("stakes", limits_detail::text(policy.stakes));
    return request;
  }
  // Json refuses a number it cannot hold, so it never reads as no threshold.
  limits_detail::checked([&] {
    Json& out = request.set("policy", Json::object());
    out.set("minComposite", Json::number(policy.min_composite));
    Json& dimensions = out.set("minDimensions", Json::object());
    for (const auto& [name, least] : policy.min_dimensions) dimensions.set(name, Json::number(least));
    if (policy.max_age_seconds) {
      out.set("maxAgeSeconds", Json::integer(static_cast<int64_t>(*policy.max_age_seconds)));
    }
    return 0;
  });
  return request;
}

inline ReputationDecision decided(Json request) {
  const Json answer = ask("evaluate", std::move(request));
  ReputationDecision out;
  out.allowed = limits_detail::allowed(answer);
  out.reasons = limits_detail::reasons_of(answer);
  limits_detail::checked([&] {
    const Json* numbers = answer.find("numbers");
    if (numbers == nullptr || numbers->is_null()) return 0;
    const Json* composite = numbers->find("composite");
    if (composite != nullptr && !composite->is_null()) out.composite = composite->as_number();
    const Json* below = numbers->find("below");
    if (below != nullptr && !below->is_null()) out.below_json = below->dump();
    return 0;
  });
  return out;
}

}  // namespace reputation_detail

// Judge a signed score (a reputation credential and its issuer's key).
inline ReputationDecision evaluate_reputation(const std::string& credential_json, const std::string& public_key,
                                              const ReputationPolicy& policy, const std::string& subject,
                                              const Moment& at = std::nullopt) {
  auto request = reputation_detail::policy_request(policy, subject, at);
  request.set("snapshot", limits_detail::text(credential_json));
  request.set("publicKey", limits_detail::text(public_key));
  return reputation_detail::decided(std::move(request));
}

// Judge a score you worked out yourself: the answer of ReputationLedger::score,
// or its "score" member. Nothing signs it, so never fill it from what someone
// else sent.
inline ReputationDecision evaluate_computed_reputation(const std::string& score_json,
                                                       const ReputationPolicy& policy, const std::string& subject,
                                                       const Moment& at = std::nullopt) {
  auto request = reputation_detail::policy_request(policy, subject, at);
  limits_detail::Json score = limits_detail::parsed(score_json);
  limits_detail::checked([&] {
    if (const limits_detail::Json* inner = score.find("score")) {
      limits_detail::Json only = *inner;
      score = std::move(only);
    }
    return 0;
  });
  request.set("computedScore", std::move(score));
  return reputation_detail::decided(std::move(request));
}

// -- the ledger --------------------------------------------------------------------

// Receipts about agents. Not for use from many threads at once.
class ReputationLedger {
 public:
  // The public key of a DID, or nothing when you do not know it.
  using KeyOf = std::function<std::optional<std::string>(const std::string& did)>;

  explicit ReputationLedger(KeyOf key_of) : key_of_(std::move(key_of)) {}

  // Admit a receipt. False when the ledger had it already; a thrown VouchError
  // holds why it was not admitted.
  bool append(const std::string& receipt_json) {
    using limits_detail::Json;
    std::optional<std::string> key;
    try {
      const Json receipt = Json::parse(receipt_json);
      const Json* issuer = receipt.find("issuer");
      // The issuer is its DID, or an object whose "id" is the DID.
      if (issuer != nullptr && !issuer->is_text()) issuer = issuer->find("id");
      if (issuer != nullptr && issuer->is_text() && !issuer->as_text().empty()) key = key_for(issuer->as_text());
    } catch (const JsonError&) {
      // The core refuses it below.
    }
    Json request = Json::object();
    request.set("receipt", limits_detail::text(receipt_json));
    request.set("publicKey", key ? limits_detail::text(*key) : Json());
    const Json admitted = reputation_detail::ask("admit", std::move(request));
    limits_detail::must_allow(admitted);
    const std::string agent = limits_detail::member_text(admitted, "agent");
    Held held{receipt_json, limits_detail::member_text(admitted, "issuer"),
              limits_detail::member_text(admitted, "digest"),
              limits_detail::member_text(admitted, "wholeDigest")};
    // A digest and an issuer's id never look alike: one is a list.
    const std::string id_key = limits_detail::member_json(admitted, "idKey");
    const std::string by_id = id_key.empty() ? std::string() : "[" + id_key + "]";
    if (seen_.count(held.digest) != 0 || (!by_id.empty() && seen_.count(by_id) != 0)) return false;
    seen_.insert(held.digest);
    if (!by_id.empty()) seen_.insert(by_id);
    receipts_[agent].push_back(std::move(held));
    return true;
  }

  // The agent's score from what the ledger holds, as JSON.
  std::string score(const std::string& agent, const Moment& at = std::nullopt) const {
    return scored(agent, at).dump();
  }

  size_t count(const std::string& agent) const {
    const limits_detail::Json score = scored(agent, std::nullopt);
    const size_t left_out = limits_detail::checked([&] { return score.at("leftOut").as_list().size(); });
    const auto held = receipts_.find(agent);
    const size_t all = held == receipts_.end() ? 0 : held->second.size();
    return all > left_out ? all - left_out : 0;
  }

  std::optional<std::string> root(const std::string& agent) const {
    const limits_detail::Json score = scored(agent, std::nullopt);
    return limits_detail::checked([&]() -> std::optional<std::string> {
      const limits_detail::Json* found = score.find("evidenceRoot");
      if (found == nullptr || found->is_null()) return std::nullopt;
      return found->as_text();
    });
  }

  void exclude(const std::string& receipt_id) { excluded_ids_.insert(receipt_id); }
  void exclude_digest(const std::string& digest) { excluded_digests_.insert(digest); }

  // Leave out the receipt an arbiter's upheld resolution names. False when the
  // resolution changes nothing; a thrown VouchError when it does not verify.
  bool apply_resolution(const std::string& resolution_json, const std::string& arbiter_public_key) {
    using limits_detail::Json;
    const RecordCheck check = verify_dispute_resolution(resolution_json, arbiter_public_key);
    if (!check.allowed || check.subject_json.empty()) {
      std::string why;
      for (const std::string& one : check.reasons) why += (why.empty() ? "" : ", ") + one;
      throw VouchError(why);
    }
    const Json subject = limits_detail::parsed(check.subject_json);
    if (limits_detail::member_json(subject, "upheld") != "true") return false;
    const auto [id, digest, claim] = limits_detail::checked([&] {
      const Json& receipt = subject.at("receipt");
      const auto text_of = [&](const char* name) {
        const Json* found = receipt.find(name);
        return found != nullptr && found->is_text() ? found->as_text() : std::string();
      };
      return std::make_tuple(receipt.at("id").as_text(), text_of("digest"), text_of("claim"));
    });
    if (id.empty()) throw VouchError("the resolution names no receipt");
    // What the receipt says: a copy signed again is left out too, also when
    // this ledger never held the disputed receipt.
    if (!claim.empty()) excluded_claims_.insert(claim);
    if (digest.empty()) {
      exclude(id);
      return true;
    }
    exclude_digest(digest);
    for (const auto& [agent, all] : receipts_) {
      for (const Held& one : all) {
        if (one.digest == digest || one.whole_digest == digest) return true;
      }
    }
    return false;
  }

  // A signed score of the agent as the ledger has it now.
  std::string snapshot(const RecordSigner& issuer, const std::string& agent, const Moment& at = std::nullopt,
                       const std::optional<int64_t>& valid_seconds = std::nullopt) const {
    using limits_detail::Json;
    const Json score = scored(agent, at);
    Json request = Json::object();
    request.set("agent", limits_detail::text(agent));
    request.set("score", limits_detail::at(score, "score"));
    const Json root = limits_detail::at(score, "evidenceRoot");
    if (!root.is_null()) request.set("evidenceRoot", root);
    request.set("receiptCount", Json::integer(static_cast<int64_t>(count(agent))));
    if (valid_seconds) request.set("validSeconds", Json::integer(*valid_seconds));
    return reputation_detail::signed_record("snapshot", issuer, std::move(request), at);
  }

 private:
  struct Held {
    std::string text, issuer, digest, whole_digest;
  };

  std::optional<std::string> key_for(const std::string& did) const {
    try {
      return key_of_(did);
    } catch (...) {
      return std::nullopt;
    }
  }

  limits_detail::Json scored(const std::string& agent, const Moment& at) const {
    using limits_detail::Json;
    Json request = Json::object();
    request.set("agent", limits_detail::text(agent));
    Json texts = Json::array();
    Json keys = Json::object();
    const auto held = receipts_.find(agent);
    if (held != receipts_.end()) {
      for (const Held& one : held->second) {
        texts.push(limits_detail::text(one.text));
        if (const auto key = key_for(one.issuer)) keys.set(one.issuer, limits_detail::text(*key));
      }
    }
    request.set("receipts", std::move(texts));
    request.set("publicKeys", std::move(keys));
    request.set("at", reputation_detail::time_of(at));
    request.set("excludedIds", limits_detail::strings({excluded_ids_.begin(), excluded_ids_.end()}));
    request.set("excludedDigests", limits_detail::strings({excluded_digests_.begin(), excluded_digests_.end()}));
    request.set("excludedClaims", limits_detail::strings({excluded_claims_.begin(), excluded_claims_.end()}));
    return reputation_detail::ask("score", std::move(request));
  }

  KeyOf key_of_;
  std::map<std::string, std::vector<Held>> receipts_;
  std::set<std::string> seen_;
  std::set<std::string> excluded_ids_;
  std::set<std::string> excluded_digests_;
  std::set<std::string> excluded_claims_;
};

}  // namespace reputation
}  // namespace vouch

#endif  // VOUCH_REPUTATION_HPP
