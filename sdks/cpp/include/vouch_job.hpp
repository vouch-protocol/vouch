// Job cards: one owner-signed grant for a whole job.
//
// You give your agent one prompt. A job card says what the agent, and every
// helper it makes, is free to do, may do only so many times, and must ask you
// about first. You sign it once, with AgentIdentity::job_card. Every call goes through
// a guard (GuardOptions::job_store), which checks it against the card and
// counts it in one place, so the whole family shares one set of limits.
//
//   auto store = std::make_shared<vouch::job::MemoryJobStore>();
//   vouch::JobCardOptions options;
//   options.to = agent.did();
//   options.tools_json = R"([{"name": "crm_lookup", "arguments": ["customer_id"]}])";
//   options.target = "acme-dev";
//   options.store = store;
//   options.approve = [](const std::string& screen, const std::string&) { std::cout << screen; return true; };
//   std::string card = owner.job_card("Look up 20 customers", options);
//
// Every rule is the Rust core's (vouch_job_rules), so C++ decides exactly as
// Python, TypeScript, Go and the other SDKs do: the suggester, the card's
// screen, the call resource, the guard's job step, the counter's take and the
// owner's approval. This file only turns C++ values into the core's requests,
// and keeps a counter in memory or in a folder.

#ifndef VOUCH_JOB_HPP
#define VOUCH_JOB_HPP

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "vouch.hpp"
#include "vouch_core.h"
#include "vouch_trust.hpp"  // multikey

namespace vouch {
namespace job {

namespace detail {

using vouch::detail::Json;

// Run the core's job rule `fn` on `request`. A refusal throws VouchError with
// the core's words. The request text is wiped once it was read: it can hold
// the owner's seed.
inline Json ask(const char* fn, Json request) {
  request.set("fn", Json::text(fn));
  std::string text = request.dump();
  char* err = nullptr;
  char* answer = vouch_job_rules(text.c_str(), &err);
  std::fill(text.begin(), text.end(), '\0');
  request.wipe();
  return Json::parse(vouch::detail::take(answer, err));
}

inline Json parsed(const std::string& text, const char* what) {
  try {
    return Json::parse(text);
  } catch (const JsonError&) {
    throw VouchError(std::string(what) + " is not JSON");
  }
}

// A protocol time (YYYY-MM-DDTHH:MM:SSZ).
inline std::string protocol_time(std::chrono::system_clock::time_point moment) {
  const std::time_t t = std::chrono::system_clock::to_time_t(moment);
  std::tm tm_utc{};
#if defined(_WIN32)
  gmtime_s(&tm_utc, &t);
#else
  gmtime_r(&t, &tm_utc);
#endif
  char buf[32];
  std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm_utc);
  return std::string(buf);
}

inline std::string now_or(const std::string& now) {
  return now.empty() ? protocol_time(std::chrono::system_clock::now()) : now;
}

inline std::string text_member(const Json& value, const char* name) {
  const Json* found = value.is_null() ? nullptr : value.find(name);
  return found != nullptr && found->is_text() ? found->as_text() : std::string();
}

// The store a check is counted at: a device's own store when it counts on its
// own, else the card's hub.
inline std::string counting_store(const Json& check) {
  const std::string own = text_member(check, "countStore");
  return own.empty() ? text_member(check, "cardStore") : own;
}

inline Json answer_only(const char* answer) {
  Json out = Json::object();
  out.set("answer", Json::text(answer));
  return out;
}

inline Json unavailable(const std::string& why) {
  Json out = answer_only("unavailable");
  out.set("why", Json::text(why));
  return out;
}

// 32 seed bytes, as standard base64, as the 64 hex digits the core signs with.
inline std::string seed_hex(const std::string& b64) {
  static const std::string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string bytes;
  unsigned value = 0;
  int bits = 0;
  for (char c : b64) {
    if (c == '=') break;
    const size_t at = alphabet.find(c);
    if (at == std::string::npos) throw VouchError("the identity's seed is not base64");
    value = (value << 6) | static_cast<unsigned>(at);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      bytes.push_back(static_cast<char>((value >> bits) & 0xff));
    }
  }
  static const char* hex = "0123456789abcdef";
  std::string out;
  for (unsigned char b : bytes) {
    out.push_back(hex[b >> 4]);
    out.push_back(hex[b & 0xf]);
  }
  std::fill(bytes.begin(), bytes.end(), '\0');
  return out;
}

// Whether an identity's post-quantum keys hold an ML-DSA-44 pair.
inline bool has_mldsa(const Json& keys) {
  return !text_member(keys, "mldsaSecretKey").empty() && !text_member(keys, "mldsaPublicKey").empty();
}

}  // namespace detail

// Run one of the core's job rules on a JSON request ({"fn": ...} is set for
// you), such as rule("job.check", ...). Returns the answer as JSON. A refusal
// throws VouchError with the core's words.
inline std::string rule(const std::string& fn, const std::string& request_json) {
  return detail::ask(fn.c_str(), detail::parsed(request_json, "the request")).dump();
}

// A call under a card counted at a vitals service must come with a job pass (a
// LivePass from that service, naming the agent's session key and the card) and
// a session proof by that key over the signed call. Give both to the guard as
// Call::live_pass and Call::session_proof.

// Where the session proof travels in an MCP tool call's _meta.
inline constexpr const char* SESSION_PROOF_META_KEY = "com.vouch-protocol/session-proof";

namespace detail {

// {sessionProof, sessionKey} for `call` by the session key with this seed, and
// the ML-DSA pair (base64) for the second proof; both empty for one proof.
inline Json session_proof_build(Json call, const std::vector<uint8_t>& seed, const std::string& created,
                                const std::string& mldsa_secret_b64 = std::string(),
                                const std::string& mldsa_public_b64 = std::string()) {
  if (seed.size() != 32) throw VouchError("the session seed must be 32 bytes");
  static const char* digits = "0123456789abcdef";
  std::string hex;
  hex.reserve(64);
  for (uint8_t b : seed) {
    hex.push_back(digits[b >> 4]);
    hex.push_back(digits[b & 0xf]);
  }
  Json request = Json::object();
  request.set("call", std::move(call));
  request.set("sessionSeed", Json::text(hex));
  request.set("created", Json::text(created));
  std::fill(hex.begin(), hex.end(), '\0');
  if (mldsa_secret_b64.empty() && mldsa_public_b64.empty()) {
    request.set("postQuantum", Json::boolean(false));
  } else {
    request.set("mldsaSecretKey", Json::text(mldsa_secret_b64));
    request.set("mldsaPublicKey", Json::text(mldsa_public_b64));
  }
  return ask("job.sessionProofBuild", std::move(request));
}

}  // namespace detail

// What the guard's session step needs of a call under a card counted at a
// vitals service, as JSON: {"vitals", "cardDigest", "cardUntil"}. Empty text for
// any other call.
inline std::string job_pass_context(const std::string& credential_json) {
  detail::Json request = detail::Json::object();
  request.set("credential", detail::parsed(credential_json, "the credential"));
  const detail::Json answer = detail::ask("job.passContext", std::move(request));
  const detail::Json* found = answer.find("job");
  return found == nullptr || found->is_null() ? std::string() : found->dump();
}

// The post-quantum keys of the vitals service that `card_json` is counted at, as
// JSON: {"vitals", "keys", "namedBy"}, or {"problem": "job_vitals_key_mismatch"}
// when the card names another key than the one you gave. Then refuse the call.
//
// Give it a job card that you have verified. A key you give stands first. A key
// the card names counts only when its owner signed the card with an ML-DSA key
// you already had: `owner_mldsa_public_key`, as a Multikey (empty: none). Take
// no key for the service from anywhere else: not from a pass, not from its own
// answers. `given_json` holds the keys you have for the service itself
// ({"mldsa", "slhdsa128"}, one or both; empty: none).
inline std::string job_vitals_keys(const std::string& card_json,
                                   const std::string& owner_mldsa_public_key = std::string(),
                                   const std::string& given_json = std::string()) {
  detail::Json request = detail::Json::object();
  request.set("card", detail::parsed(card_json, "the card"));
  if (!owner_mldsa_public_key.empty()) request.set("ownerMldsaPublicKey", detail::Json::text(owner_mldsa_public_key));
  if (!given_json.empty()) request.set("given", detail::parsed(given_json, "the given keys"));
  return detail::ask("job.vitalsKeys", std::move(request)).dump();
}

// The session proof (JSON) of `call_json`, the signed call credential, by the
// session keys: the Ed25519 key with this 32-byte seed, and the session's own
// ML-DSA key pair (base64, new in 5.1.0; make one with vouch::generate_mldsa()
// for each session, and keep it in memory). It is made at `created` (a
// protocol time; empty: now) and is a list of two proofs. post_quantum = false
// gives the Ed25519 proof alone, for a guard on an older version. Throws
// VouchError when the seed is not 32 bytes, or the ML-DSA pair is missing.
inline std::string session_proof(const std::string& call_json, const std::vector<uint8_t>& seed,
                                 const std::string& created = std::string(),
                                 const std::string& mldsa_secret_b64 = std::string(),
                                 const std::string& mldsa_public_b64 = std::string(), bool post_quantum = true) {
  if (post_quantum && (mldsa_secret_b64.empty() || mldsa_public_b64.empty())) {
    throw VouchError(
        "a session proof has two signatures: give the session's ML-DSA key pair (vouch::generate_mldsa()), "
        "or set post_quantum = false to sign with the Ed25519 key alone");
  }
  return detail::session_proof_build(detail::parsed(call_json, "the call"), seed, detail::now_or(created),
                                     post_quantum ? mldsa_secret_b64 : std::string(),
                                     post_quantum ? mldsa_public_b64 : std::string())
      .at("sessionProof")
      .dump();
}

// The session key (an Ed25519 Multikey) of a 32-byte session seed. The vitals
// service names it in each job pass it signs for the agent.
inline std::string session_key_of(const std::vector<uint8_t>& seed) {
  return detail::session_proof_build(detail::Json::object(), seed, "1970-01-01T00:00:00Z").at("sessionKey").as_text();
}

// Why `proof_json` is not the session keys' proof of `call_json` at `now` (a
// protocol time; empty: now). Empty text when it holds. Both signatures are
// needed: `session_mldsa_key` (new in 5.1.0) is the sessionMldsaKey the
// verified job pass names. require_post_quantum = false checks the Ed25519
// one alone.
inline std::string session_proof_problem(const std::string& proof_json, const std::string& call_json,
                                         const std::string& session_key, const std::string& now = std::string(),
                                         const std::string& session_mldsa_key = std::string(),
                                         bool require_post_quantum = true) {
  detail::Json request = detail::Json::object();
  request.set("sessionProof", detail::parsed(proof_json, "the session proof"));
  request.set("call", detail::parsed(call_json, "the call"));
  request.set("sessionKey", detail::Json::text(session_key));
  if (!session_mldsa_key.empty()) request.set("sessionMldsaKey", detail::Json::text(session_mldsa_key));
  request.set("requirePostQuantum", detail::Json::boolean(require_post_quantum));
  request.set("now", detail::Json::text(detail::now_or(now)));
  return detail::text_member(detail::ask("job.sessionProofVerify", std::move(request)), "problem");
}

// The resource a call under a card signs: job:<card id>/sha256:<hex>, the hex
// being SHA-256 of the JCS of the call's arguments (a JSON object, without
// the credential). The card id is what follows "job:" in the card's resource.
inline std::string call_resource(const std::string& card_id, const std::string& arguments_json) {
  detail::Json request = detail::Json::object();
  request.set("cardId", detail::Json::text(card_id));
  request.set("arguments", detail::parsed(arguments_json, "the arguments"));
  return detail::ask("job.callResource", std::move(request)).at("resource").as_text();
}

// Where job counters live on this computer: $VOUCH_DIR/jobs, by default
// ~/.vouch/jobs. Every guard on the computer, in any language, shares a store
// there, and `vouch job` reads it.
inline std::string jobs_folder() {
  const char* dir = std::getenv("VOUCH_DIR");
  std::string base = dir != nullptr ? dir : "";
  const size_t start = base.find_first_not_of(" \t\r\n");
  base = start == std::string::npos ? std::string() : base.substr(start, base.find_last_not_of(" \t\r\n") - start + 1);
  const char* home = std::getenv("HOME");
#ifdef _WIN32
  if (home == nullptr || *home == '\0') home = std::getenv("USERPROFILE");
#endif
  if (home == nullptr || *home == '\0') {
    throw VouchError("there is no home folder to keep job counters in. Set VOUCH_DIR to a folder");
  }
  if (base.empty()) base = std::string(home) + "/.vouch";
  // Only "~" and "~/..." mean the home folder; "~bob" is a name like any other.
  if (base == "~" || base.rfind("~/", 0) == 0 || base.rfind("~\\", 0) == 0) base = std::string(home) + base.substr(1);
  return (std::filesystem::path(base) / "jobs").string();
}

// What a guard needs from a job counter. Every answer and argument is JSON
// text. store_id() is the id a card's countedAt.store names (or one of
// countedAt.alone, for a device that counts on its own).
class JobStore {
 public:
  virtual ~JobStore() = default;
  virtual const std::string& store_id() const = 0;
  // Take what one limited or ask-first call needs, in one step, at `now` (a
  // protocol time; empty: the clock): {answer, full?, request?}. A store that
  // cannot answer says {"answer": "unavailable"}, and the call is refused.
  virtual std::string take(const std::string& check_json, const std::string& arguments_json,
                           const std::string& now = std::string()) = 0;
  // For a free call: allowed, or stopped.
  virtual std::string free(const std::string& check_json) = 0;
  // Stop every card counted here, free lines too. With `stop_json`, the
  // owner's signed stop file, the store stops only when it checks out against
  // the card at `now` and the card is counted here. Throws VouchError when it
  // does not.
  virtual void stop(const std::string& stop_json = std::string(), const std::string& card_json = std::string(),
                    const std::string& now = std::string()) = 0;
  // The counts, the requests and the family.
  virtual std::string read() const = 0;
  // Keep the owner's yes to request n, once the core has checked it is the
  // card owner's yes to that very call. Throws VouchError when it is not.
  virtual void approve(int64_t n, const std::string& approval_json, const std::string& card_json,
                       const std::string& now = std::string()) = 0;
};

// A job store that counts signed calls somewhere else, such as a vitals
// service (VitalsJobStore, in vouch_job_vitals.hpp). The guard hands it the
// signed call in place of take and free, and takes a last look there right
// before it allows a call it counted. Every argument and answer is JSON text;
// an empty pass or proof is none.
class SignedCallCounter {
 public:
  virtual ~SignedCallCounter() = default;
  // {answer, full?, request?}, as take (or free) says it.
  virtual std::string count(const std::string& credential_json, const std::string& arguments_json,
                            const std::string& live_pass_json, const std::string& session_proof_json,
                            const std::string& now) = 0;
  // "allowed", "stopped", "paused" or "unavailable".
  virtual std::string last_look(const std::string& credential_json, const std::string& now) = 0;
};

// A job store that takes reports of tries: a VitalsJobStore. A guard with an
// identity (GuardOptions::identity) sends its reports here.
class ReportTaker {
 public:
  virtual ~ReportTaker() = default;
  // Send a signed report (job.reportBuild) with its card: {counted, pause?}
  // as JSON text. Throws VouchError when it is refused, cannot be sent, or
  // the answer does not check out.
  virtual std::string report(const std::string& report_json, const std::string& card_json) = 0;
};

// A counter elsewhere whose signed answers carry two signatures (new in
// 5.1.0). A guard that was given no ML-DSA key for it takes the key from its
// policy or from a job card, with a copy of the store that holds the key.
class VitalsKeyed {
 public:
  virtual ~VitalsKeyed() = default;
  // The counter's did:key.
  virtual const std::string& vitals_did() const = 0;
  // Its ML-DSA key as a Multikey, or "" when nobody named it.
  virtual const std::string& mldsa_key() const = 0;
  virtual std::shared_ptr<JobStore> with_mldsa_key(const std::string& key) const = 0;
};

// The job counter in this process: one lock around the core's decision
// (job.takeStep), which makes every decision: the counts, which request a call
// waits on, and whether an owner's yes still checks out. It only keeps what
// the core says to keep, so it decides exactly as the folder store and every
// other language's counter do.
class MemoryJobStore : public JobStore {
 public:
  // The counter of store `store_id`, or of a new store when it is empty.
  //
  // A store in memory forgets everything when the process ends (its counts,
  // its stops and the yeses it used), so each start gets its own boot text,
  // and it goes into the id of every request filed at a device on its own: a
  // yes signed before a restart names an id that no longer exists, and is no
  // yes. Give `boot` only when what the store holds is kept across restarts
  // some other way ("" is no boot text). Apply the owner's stop files again
  // when the process starts.
  explicit MemoryJobStore(std::string store_id = std::string(), std::optional<std::string> boot = std::nullopt)
      : store_id_(std::move(store_id)) {
    if (store_id_.empty()) store_id_ = detail::ask("job.newIds", Json::object()).at("storeId").as_text();
    boot_ = boot.has_value() ? *boot : detail::ask("job.newIds", Json::object()).at("cardId").as_text();
  }

  const std::string& store_id() const override { return store_id_; }

  std::string take(const std::string& check_json, const std::string& arguments_json,
                   const std::string& now = std::string()) override {
    const Json check = detail::parsed(check_json, "the check");
    if (detail::counting_store(check) != store_id_) return detail::answer_only("wrong_store").dump();
    const Json arguments = arguments_json.empty() ? Json::object() : detail::parsed(arguments_json, "the arguments");
    const std::string key = check.at("requestKey").dump();
    const std::string credential_key = check.at("credentialKey").dump();
    std::lock_guard<std::mutex> lock(mutex_);
    try {
      Json stored = Json::object();
      const Json* takes = check.find("takes");
      for (const Json& take : takes != nullptr && !takes->is_null() ? takes->as_list() : std::vector<Json>()) {
        const std::string& key_hex = take.at("keyHex").as_text();
        const auto line = lines_.find(key_hex);
        Json entry = Json::object();
        entry.set("n", line != lines_.end() ? line->second.n : Json::integer(0));
        entry.set("total", line != lines_.end() ? line->second.total : Json::integer(0));
        const std::string digest = detail::text_member(take, "valueDigest");
        if (!digest.empty()) {
          entry.set("valueSeen", Json::boolean(line != lines_.end() && line->second.values.count(digest) > 0));
        }
        stored.set(key_hex, std::move(entry));
      }
      Json request = Json::object();
      request.set("check", check);
      request.set("arguments", arguments);
      request.set("stored", std::move(stored));
      request.set("credentialSeen", Json::boolean(creds_.count(credential_key) > 0));
      Json open, approval;
      const auto call = calls_.find(key);
      if (call != calls_.end()) {
        const Json& kept = requests_[call->second - 1];
        const std::string id = kept.at("requestId").as_text();
        if (used_.count(id) == 0) {
          open = kept;
          const auto yes = approvals_.find(id);
          if (yes != approvals_.end()) approval = yes->second;
        }
      }
      request.set("request", open);
      request.set("approval", approval);
      request.set("stopped", Json::boolean(stopped_for(check)));
      request.set("now", Json::text(detail::now_or(now)));
      const Json step = detail::ask("job.takeStep", std::move(request));
      Json out = Json::object();
      out.set("answer", step.at("answer"));
      if (const Json* full = step.find("full")) out.set("full", *full);
      const std::string answer = step.at("answer").as_text();
      if (answer == "allowed") {
        const std::string used = detail::text_member(step, "useApproval");
        if (!used.empty()) {
          used_.insert(used);
          calls_.erase(key);
          out.set("usedApproval", Json::text(used));
        }
        for (const Json& write : step.at("writes").as_list()) {
          Line& line = lines_[write.at("keyHex").as_text()];
          line.n = write.at("n");
          line.total = write.at("total");
          const std::string value = detail::text_member(write, "value");
          if (!value.empty()) line.values.insert(value);
        }
        creds_.insert(credential_key);
      } else if (const Json* made = step.find("newRequest"); made != nullptr && !made->is_null()) {
        const int64_t n = static_cast<int64_t>(requests_.size()) + 1;
        std::string request_id;
        const std::string store = detail::text_member(*made, "store");
        if (!store.empty()) {
          // At a device on its own the id comes from the request itself.
          Json named = Json::object();
          named.set("cardDigest", made->at("cardDigest"));
          named.set("store", Json::text(store));
          named.set("requestKey", check.at("requestKey"));
          named.set("n", Json::integer(n));
          named.set("boot", Json::text(boot_));
          request_id = detail::ask("job.requestId", std::move(named)).at("requestId").as_text();
        } else {
          request_id = detail::ask("job.newIds", Json::object()).at("cardId").as_text();
        }
        Json kept = *made;
        kept.set("n", Json::integer(n));
        kept.set("requestId", Json::text(request_id));
        requests_.push_back(std::move(kept));
        calls_[key] = n;
        out.set("request", Json::integer(n));
      } else if (const Json* waiting = step.find("request"); waiting != nullptr && !waiting->is_null()) {
        out.set("request", *waiting);
      }
      record_members(check);
      return out.dump();
    } catch (const std::exception& e) {
      return detail::unavailable(e.what()).dump();
    }
  }

  std::string free(const std::string& check_json) override {
    const Json check = detail::parsed(check_json, "the check");
    if (detail::counting_store(check) != store_id_) return detail::answer_only("wrong_store").dump();
    std::lock_guard<std::mutex> lock(mutex_);
    if (stopped_for(check)) return detail::answer_only("stopped").dump();
    record_members(check);
    return detail::answer_only("allowed").dump();
  }

  void stop(const std::string& stop_json = std::string(), const std::string& card_json = std::string(),
            const std::string& now = std::string()) override {
    if (!stop_json.empty()) {
      Json request = Json::object();
      request.set("stop", detail::parsed(stop_json, "the stop"));
      request.set("card", card_json.empty() ? Json::object() : detail::parsed(card_json, "the card"));
      request.set("storeId", Json::text(store_id_));
      request.set("now", Json::text(detail::now_or(now)));
      // A signed stop ends the card it was signed for, and no other.
      const std::string digest = detail::text_member(detail::ask("job.stopVerify", std::move(request)), "cardDigest");
      if (digest.empty()) throw VouchError("the core named no card for this stop");
      std::lock_guard<std::mutex> lock(mutex_);
      stopped_cards_.insert(digest);
      return;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    stopped_ = true;
  }

  std::string read() const override {
    std::lock_guard<std::mutex> lock(mutex_);
    Json lines = Json::array();
    for (const auto& entry : lines_) {  // a std::map: sorted by key
      Json line = Json::object();
      line.set("keyHex", Json::text(entry.first));
      line.set("n", entry.second.n);
      line.set("total", entry.second.total);
      line.set("values", Json::integer(static_cast<int64_t>(entry.second.values.size())));
      lines.push(std::move(line));
    }
    Json requests = Json::array();
    for (const Json& kept : requests_) {
      Json copy = kept;
      const std::string id = kept.at("requestId").as_text();
      copy.set("approved", Json::boolean(approvals_.count(id) > 0));
      copy.set("used", Json::boolean(used_.count(id) > 0));
      requests.push(std::move(copy));
    }
    Json members = Json::array();
    for (const auto& member : members_) members.push(member.second);
    Json out = Json::object();
    out.set("storeId", Json::text(store_id_));
    out.set("stopped", Json::boolean(stopped_));
    out.set("lines", std::move(lines));
    out.set("requests", std::move(requests));
    out.set("members", std::move(members));
    if (!stopped_cards_.empty()) {
      Json cards = Json::array();
      for (const std::string& digest : stopped_cards_) cards.push(Json::text(digest));  // a std::set: sorted
      out.set("stoppedCards", std::move(cards));
    }
    return out.dump();
  }

  void approve(int64_t n, const std::string& approval_json, const std::string& card_json,
               const std::string& now = std::string()) override {
    const Json approval = detail::parsed(approval_json, "the approval");
    const Json card = detail::parsed(card_json, "the card");
    const std::string when = detail::now_or(now);
    std::lock_guard<std::mutex> lock(mutex_);
    if (n < 1 || n > static_cast<int64_t>(requests_.size())) {
      throw VouchError("there is no request " + std::to_string(n));
    }
    const Json& request = requests_[n - 1];
    if (stopped_for(request)) throw VouchError("this job was stopped, so nothing can be approved");
    const auto verify = [&](const Json& yes) {
      Json ask = Json::object();
      ask.set("approval", yes);
      ask.set("card", card);
      ask.set("request", request);
      ask.set("now", Json::text(when));
      detail::ask("approval.verify", std::move(ask));
    };
    verify(approval);
    const std::string id = request.at("requestId").as_text();
    if (used_.count(id) > 0) throw VouchError("request " + std::to_string(n) + " was approved and used already");
    const auto kept = approvals_.find(id);
    if (kept != approvals_.end()) {
      bool still_good = true;
      try {
        verify(kept->second);
      } catch (const VouchError&) {
        still_good = false;  // it ran out: the new yes takes its place
      }
      if (still_good) throw VouchError("request " + std::to_string(n) + " is approved already");
    }
    approvals_[id] = approval;
  }

 private:
  using Json = detail::Json;
  struct Line {
    Json n = Json::integer(0);
    Json total = Json::integer(0);
    std::set<std::string> values;
  };

  // Whether calls under the card of `check` (or a request) may not run here.
  bool stopped_for(const Json& check) const {
    const std::string digest = detail::text_member(check, "cardDigest");
    return stopped_ || (!digest.empty() && stopped_cards_.count(digest) > 0);
  }

  void record_members(const Json& check) {
    const Json* family = check.find("family");
    if (family == nullptr || family->is_null()) return;
    for (const Json& member : family->as_list()) {
      const std::string did = detail::text_member(member, "did");
      if (!did.empty() && members_.count(did) == 0) members_[did] = member;
    }
  }

  std::string store_id_;
  mutable std::mutex mutex_;
  std::map<std::string, Line> lines_;
  std::set<std::string> creds_;
  std::vector<Json> requests_;
  std::map<std::string, int64_t> calls_;
  std::map<std::string, Json> approvals_;
  std::set<std::string> used_;
  std::map<std::string, Json> members_;
  bool stopped_ = false;
  std::set<std::string> stopped_cards_;
  std::string boot_;
};

// The job counter in one folder on this computer, by default
// $VOUCH_DIR/jobs/<store id>. Every guard on the computer shares it, whatever
// language it is written in, and `vouch job` shows it. The core takes each
// count in one locked step.
class FileJobStore : public JobStore {
 public:
  // The counter of store `store_id` in `folder` (empty: jobs_folder()/<id>).
  // With `create` it makes the store; without it, a store that is not there
  // refuses every job call.
  explicit FileJobStore(std::string store_id, std::string folder = std::string(), bool create = false)
      : store_id_(std::move(store_id)) {
    std::filesystem::path where = folder.empty() ? std::filesystem::path(jobs_folder()) / store_id_
                                                 : std::filesystem::path(folder);
    folder_ = std::filesystem::absolute(where).string();
    if (create) {
      std::filesystem::create_directories(std::filesystem::path(folder_).parent_path());
      Json request = Json::object();
      request.set("folder", Json::text(folder_));
      request.set("storeId", Json::text(store_id_));
      request.set("create", Json::boolean(true));
      detail::ask("job.storeOpen", std::move(request));
    }
  }

  const std::string& store_id() const override { return store_id_; }
  const std::string& folder() const { return folder_; }

  std::string take(const std::string& check_json, const std::string& arguments_json,
                   const std::string& now = std::string()) override {
    try {
      Json request = in_folder();
      request.set("check", detail::parsed(check_json, "the check"));
      request.set("arguments", arguments_json.empty() ? Json::object() : detail::parsed(arguments_json, "the arguments"));
      request.set("now", Json::text(detail::now_or(now)));
      return detail::ask("job.storeTake", std::move(request)).dump();
    } catch (const std::exception& e) {
      return detail::unavailable(e.what()).dump();
    }
  }

  std::string free(const std::string& check_json) override {
    try {
      Json request = in_folder();
      request.set("check", detail::parsed(check_json, "the check"));
      return detail::ask("job.storeFree", std::move(request)).dump();
    } catch (const std::exception& e) {
      return detail::unavailable(e.what()).dump();
    }
  }

  void stop(const std::string& stop_json = std::string(), const std::string& card_json = std::string(),
            const std::string& now = std::string()) override {
    Json request = in_folder();
    request.set("storeId", Json::text(store_id_));
    if (!stop_json.empty()) {
      request.set("stop", detail::parsed(stop_json, "the stop"));
      request.set("card", card_json.empty() ? Json::object() : detail::parsed(card_json, "the card"));
      request.set("now", Json::text(detail::now_or(now)));
    }
    detail::ask("job.storeStop", std::move(request));
  }

  std::string read() const override {
    Json request = in_folder();
    request.set("storeId", Json::text(store_id_));
    return detail::ask("job.storeRead", std::move(request)).dump();
  }

  void approve(int64_t n, const std::string& approval_json, const std::string& card_json,
               const std::string& now = std::string()) override {
    Json request = in_folder();
    request.set("storeId", Json::text(store_id_));
    request.set("n", Json::integer(n));
    request.set("approval", detail::parsed(approval_json, "the approval"));
    request.set("card", detail::parsed(card_json, "the card"));
    request.set("now", Json::text(detail::now_or(now)));
    detail::ask("job.storeApprove", std::move(request));
  }

  // Keep the signed card beside its counts (card.json), for `vouch job` to
  // show and for `vouch job approve`. Returns where.
  std::string keep_card(const std::string& card_json) const {
    detail::parsed(card_json, "the card");
    const std::string path = (std::filesystem::path(folder_) / "card.json").string();
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out << card_json;
    if (!out) throw VouchError("the card could not be written to " + path);
    return path;
  }

 private:
  using Json = detail::Json;
  Json in_folder() const {
    Json out = Json::object();
    out.set("folder", Json::text(folder_));
    return out;
  }

  std::string store_id_;
  std::string folder_;
};

}  // namespace job

// What AgentIdentity::job_card needs to know.
struct JobCardOptions {
  // The agent's line (agent_line(), or what `vouch whoami --keys` prints). The
  // card then names its ML-DSA key, so no guard has to pin it. A DID alone
  // works too: a guard must then have that key.
  std::string to;
  std::string tools_json;  // the agent's tools, as a JSON list: [{"name", "label"?, "group"?, "arguments"?, "hints"?}]
  std::string target;      // the guard's target
  // The counter. Give the guard the same one (GuardOptions::job_store).
  // Empty: a new folder under job::jobs_folder(), where `vouch job` finds it,
  // with the card kept beside its counts.
  std::shared_ptr<job::JobStore> store;
  // Gets the card's screen and its body (JSON), and returns true on yes. Only
  // a yes signs.
  std::function<bool(const std::string& screen, const std::string& body_json)> approve;
  // Your own model, proposing the card body ({title, endsIn, lines}, as JSON)
  // for a request ({prompt, tools, contacts?, workspace?}). The core puts back
  // anything it loosens. Empty: the core's suggester, with no model.
  std::function<std::string(const std::string& request_json)> suggest;
  std::string contacts_json;  // the owner's contacts: [{"name", "values"}], or empty
  int64_t ends_in = 0;        // seconds the card lasts (60 to 86400); 0: as the prompt says
  std::string workspace;      // the folder file tools stay inside, or empty
  // Your guard's policy, as JSON text, or empty. A draft never goes past it: a
  // tool it does not allow is left off, a critical tier asks first, and a
  // sensitive tier is at most limited.
  std::string policy_json;
  bool key_locked = false;    // the owner's key is locked with a passphrase
};

inline std::string AgentIdentity::job_card(const std::string& prompt, const JobCardOptions& options) const {
  using job::detail::Json;
  // The card is signed first, then a folder store keeps it beside its counts.
  std::shared_ptr<job::JobStore> store = options.store;
  const std::string card = sign_job_card(prompt, options, store);
  if (const auto* files = dynamic_cast<const job::FileJobStore*>(store.get())) files->keep_card(card);
  return card;
}

inline std::string AgentIdentity::sign_job_card(const std::string& prompt, const JobCardOptions& options,
                                        std::shared_ptr<job::JobStore>& store) const {
  using job::detail::Json;
  if (!options.approve) {
    throw VouchError(
        "nobody can say yes to this job card here. Set approve (a function that shows the card and returns "
        "true on yes), or run: vouch job");
  }
  const Json tools = options.tools_json.empty() ? Json::array() : job::detail::parsed(options.tools_json, "tools_json");
  Json request = Json::object();
  request.set("prompt", Json::text(prompt));
  request.set("tools", tools);
  if (!options.contacts_json.empty()) request.set("contacts", job::detail::parsed(options.contacts_json, "contacts_json"));
  if (!options.workspace.empty()) request.set("workspace", Json::text(options.workspace));
  if (!options.policy_json.empty()) {
    request.set("policy", Json::text(options.policy_json));
    request.set("agentDid", Json::text(options.to));
    request.set("target", Json::text(options.target));
  }
  Json body;
  if (options.suggest) {
    Json review = request;
    review.set("proposal", job::detail::parsed(options.suggest(request.dump()), "the proposal"));
    body = job::detail::ask("job.review", std::move(review)).at("body");
  } else {
    body = job::detail::ask("job.suggest", request).at("body");
  }
  if (options.ends_in != 0) body.set("endsIn", Json::integer(options.ends_in));
  Json labels = Json::object();
  for (const Json& tool : tools.as_list()) {
    const std::string label = job::detail::text_member(tool, "label");
    if (!label.empty()) labels.set(tool.at("name").as_text(), Json::text(label));
  }
  Json show = Json::object();
  show.set("body", body);
  show.set("agentDid", Json::text(options.to));
  show.set("labels", std::move(labels));
  show.set("fence", Json::text("off"));
  show.set("keyLocked", Json::boolean(options.key_locked));
  const std::string screen = job::detail::ask("job.show", std::move(show)).at("text").as_text();
  if (!options.approve(screen, body.dump())) throw VouchError("the owner said no, so no job card was signed");
  if (!store) {
    store = std::make_shared<job::FileJobStore>(job::detail::ask("job.newIds", Json::object()).at("storeId").as_text(),
                                                std::string(), true);
  }

  Json issue = Json::object();
  issue.set("body", body);
  issue.set("cardId", job::detail::ask("job.newIds", Json::object()).at("cardId"));
  issue.set("storeId", Json::text(store->store_id()));
  issue.set("nowIso", Json::text(detail::iso_now()));
  issue.set("ownerDid", Json::text(did_));
  issue.set("agentDid", Json::text(options.to));
  issue.set("target", Json::text(options.target));
  // With an ML-DSA key of its own, the owner names it on the card, and the
  // card carries two proofs. A key held elsewhere signs with Ed25519 alone.
  const bool post_quantum = !backend_ && job::detail::has_mldsa(*extra_);
  if (post_quantum) {
    const std::vector<uint8_t> key = detail::base64_bytes(extra_->at("mldsaPublicKey").as_text());
    issue.set("mldsaPublicKey", Json::text(multikey::encode_mldsa_public(key)));
  }
  const Json issued = job::detail::ask("job.issue", std::move(issue));

  // Signed by this identity alone: a card is the first grant of a chain.
  Json sign = Json::object();
  sign.set("issuer", Json::text(did_));
  sign.set("intent", issued.at("intent"));
  sign.set("now", Json::text(detail::iso_now()));
  sign.set("validFrom", issued.at("validFrom"));
  sign.set("validSeconds", issued.at("validSeconds"));
  if (backend_) {
    sign.set("prepare", Json::boolean(true));
    char* err = nullptr;
    const Json prepared = Json::parse(detail::take(vouch_issue_credential(sign.dump().c_str(), &err), err));
    Json made = Json::object();
    made.set("credential", prepared.at("credential"));
    made.set("proof", prepared.at("proof"));
    Json attach = Json::object();
    attach.set("fn", Json::text("attach"));
    attach.set("prepared", std::move(made));
    attach.set("publicKey", Json::text(public_b64_));
    attach.set("signature", Json::text(backend_(prepared.at("signingInput").as_text())));
    return rules(attach).at("credential").dump();
  }
  sign.set("ed25519Seed", Json::text(seed_b64_));
  if (post_quantum) {
    // The core makes one proof per key given, so an SLH-DSA key stays out.
    sign.set("postQuantum", Json::boolean(true));
    sign.set("mldsaSecretKey", extra_->at("mldsaSecretKey"));
    sign.set("mldsaPublicKey", extra_->at("mldsaPublicKey"));
  }
  std::string text = sign.dump();
  char* err = nullptr;
  char* answer = vouch_issue_credential(text.c_str(), &err);
  std::fill(text.begin(), text.end(), '\0');
  return detail::take(answer, err);
}

inline std::string AgentIdentity::sign_job_approval(const std::string& card_json, const std::string& request_json,
                                            int64_t seconds) const {
  using job::detail::Json;
  if (backend_) {
    throw IdentityError("the key of " + did_ + " is held elsewhere, so this identity cannot sign the owner's yes here");
  }
  Json request = Json::object();
  request.set("card", job::detail::parsed(card_json, "the card"));
  request.set("request", job::detail::parsed(request_json, "the request"));
  request.set("now", Json::text(detail::iso_now()));
  if (seconds != 0) request.set("seconds", Json::integer(seconds));
  std::string seed = job::detail::seed_hex(seed_b64_);
  request.set("seed", Json::text(seed));
  std::fill(seed.begin(), seed.end(), '\0');
  // The core uses this only when the card names the owner's ML-DSA key.
  if (job::detail::has_mldsa(*extra_)) request.set("mldsaSecretKey", extra_->at("mldsaSecretKey"));
  return job::detail::ask("approval.build", std::move(request)).at("approval").dump();
}

inline std::string AgentIdentity::sign_job_stop(const std::string& card_json) const {
  using job::detail::Json;
  if (backend_) {
    throw IdentityError("the key of " + did_ + " is held elsewhere, so this identity cannot sign the owner's stop here");
  }
  Json request = Json::object();
  request.set("card", job::detail::parsed(card_json, "the card"));
  std::string seed = job::detail::seed_hex(seed_b64_);
  request.set("seed", Json::text(seed));
  std::fill(seed.begin(), seed.end(), '\0');
  if (job::detail::has_mldsa(*extra_)) request.set("mldsaSecretKey", extra_->at("mldsaSecretKey"));
  return job::detail::ask("job.stopBuild", std::move(request)).at("stop").dump();
}

}  // namespace vouch

#endif  // VOUCH_JOB_HPP
