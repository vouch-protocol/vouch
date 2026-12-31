// Budgets for Vouch Protocol, and the store every limit keeps its totals in
// (header only, C++17).
//
// A budget credential caps what an agent may spend per payment, day, month and
// payee. The person with the money signs it, and whoever takes the payment
// checks it and counts what was spent:
//
//   vouch::NewBudget budget(agent.did(), "USD");
//   budget.daily = "100";
//   std::string credential = vouch::build_budget_credential(boss, budget);
//
//   vouch::BudgetVerifier verifier(credential, boss_public_key, agent.did());
//   vouch::BudgetVerdict first = verifier.check_and_record({"60", "USD"});   // allowed
//   vouch::BudgetVerdict second = verifier.check_and_record({"60", "USD"});  // over_daily
//
// The Rust core works out every total and every reason. This header reads and
// swaps the stored text, and signs. When anything goes wrong on the way, the
// answer is no: a verdict that is not allowed, or a thrown VouchError.
//
// New in 5.0.0.
//
// New in 5.1.0: signed records carry two signatures, Ed25519 and ML-DSA, and a
// check asks for both. A signer that cannot make both is refused. post_quantum
// = false signs with the Ed25519 key alone, and require_post_quantum = false
// reads a record with one signature, made with 5.0.0 or older.

#ifndef VOUCH_LIMITS_HPP
#define VOUCH_LIMITS_HPP

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "vouch_guard.hpp"

namespace vouch {

// -- the store ---------------------------------------------------------------------

// A limit store could not say. The limit refuses.
class LimitStoreError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// Keeps one text record under each key.
//
// What a store must promise:
//
// 1. swap writes `value` only when the stored text is exactly `old` (no `old`:
//    no record may exist). One step for every process that shares the store.
// 2. It says true only once the write would survive a restart (the memory
//    store cannot promise this).
// 3. It throws when it cannot tell. It never guesses.
// 4. It keeps a record until `keep_until`, or for good. When full it throws.
//    It never drops a live record.
// 5. It never reads or changes the text.
//
// A missing record means "nothing spent yet", so never put a cache that drops
// entries behind this. For several computers, write your own over the database
// you have: in SQL the swap is
// UPDATE limits SET record = :new WHERE key = :key AND record = :old, and one
// changed row means true.
class LimitStore {
 public:
  virtual ~LimitStore() = default;
  // The text stored under `key`, or nothing.
  virtual std::optional<std::string> read(const std::string& key) = 0;
  // Write `value` if the stored text is still `old`. True only when it was
  // written, false when someone else wrote first. `keep_until` is in seconds
  // since 1970; without it the record is kept for good. Both are called from
  // many threads at once.
  virtual bool swap(const std::string& key, const std::optional<std::string>& old,
                    const std::string& value, std::optional<double> keep_until) = 0;
};

// A store in this program's memory. It is empty again after a restart, and no
// other program sees it.
class MemoryLimitStore : public LimitStore {
 public:
  explicit MemoryLimitStore(size_t capacity = 100000) : capacity_(capacity) {}

  std::optional<std::string> read(const std::string& key) override {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto found = records_.find(key);
    if (found == records_.end()) return std::nullopt;
    return found->second.text;
  }

  bool swap(const std::string& key, const std::optional<std::string>& old,
            const std::string& value, std::optional<double> keep_until) override {
    std::lock_guard<std::mutex> lock(mutex_);
    auto found = records_.find(key);
    const bool is_new = found == records_.end();
    if (is_new ? old.has_value() : !old || *old != found->second.text) return false;
    const size_t before = is_new ? 0 : key.size() + found->second.text.size();
    const auto full = [&] {
      return (is_new && records_.size() >= capacity_) ||
             bytes_ - before + key.size() + value.size() > kMaxBytes;
    };
    const double now = wall();
    if (full()) {
      for (auto one = records_.begin(); one != records_.end();) {
        if (one->first != key && one->second.ended(now)) {
          bytes_ -= one->first.size() + one->second.text.size();
          one = records_.erase(one);
        } else {
          ++one;
        }
      }
      if (full()) throw LimitStoreError("the limit store is full of live records");
    }
    // A rewrite carries the time on, so a clock set ahead since never ends it
    // early.
    const auto kept = records_.find(key);
    const double at = kept == records_.end() ? now : kept->second.clock(now);
    Record record{value, keep_until, at, std::chrono::steady_clock::now()};
    records_.insert_or_assign(key, std::move(record));
    bytes_ = bytes_ - before + key.size() + value.size();
    return true;
  }

 private:
  static constexpr size_t kMaxBytes = size_t{256} * 1024 * 1024;

  struct Record {
    std::string text;
    std::optional<double> keep_until;
    // The clock when it was written, and the running time at that moment, so a
    // clock set ahead never makes a record go early.
    double written;
    std::chrono::steady_clock::time_point since;

    // The clock, but never later than the time it was written plus the time
    // run since.
    double clock(double now) const {
      const std::chrono::duration<double> ran = std::chrono::steady_clock::now() - since;
      return std::min(now, written + std::max(0.0, ran.count()));
    }

    bool ended(double now) const { return keep_until && *keep_until < clock(now); }
  };

  static double wall() {
    const std::chrono::duration<double> now = std::chrono::system_clock::now().time_since_epoch();
    return now.count();
  }

  const size_t capacity_;
  std::mutex mutex_;
  std::map<std::string, Record> records_;
  size_t bytes_ = 0;
};

// The store every limit in this program shares, unless it is given its own.
inline std::shared_ptr<LimitStore> default_limit_store() {
  static const std::shared_ptr<LimitStore> one = std::make_shared<MemoryLimitStore>();
  return one;
}

namespace limits_detail {

using detail::Json;
using Time = std::chrono::system_clock::time_point;

inline constexpr int kMaxSwaps = 20;  // swaps that may say false before a limit gives up
inline constexpr const char* kNoAnswer = "the core gave no answer";

// Run `work`. A value that cannot be read is a VouchError like any refusal.
template <class Work>
auto checked(Work&& work) -> decltype(work()) {
  try {
    return work();
  } catch (const JsonError&) {
    throw VouchError("a value that should be JSON cannot be read");
  }
}

// One request to the core's limit rules. Any error of the core is thrown.
inline Json rule(const std::string& name, Json request) {
  return checked([&] { return guard_detail::ask_core(vouch_limits_rules, name.c_str(), std::move(request)); });
}

inline Json parsed(const std::string& text) {
  return checked([&] { return Json::parse(text); });
}
inline Json text(const std::string& value) {
  return checked([&] { return Json::text(value); });
}
inline Json strings(const std::vector<std::string>& values) {
  Json out = Json::array();
  for (const std::string& one : values) out.push(text(one));
  return out;
}
inline std::vector<std::string> strings_of(const Json& list) {
  return checked([&] {
    std::vector<std::string> out;
    for (const Json& one : list.as_list()) out.push_back(one.as_text());
    return out;
  });
}

// An object given as JSON text, as the start of a request.
inline Json request_of(const std::string& json) {
  Json request = parsed(json);
  checked([&] {
    if (request.find("fn") != nullptr) throw VouchError("the request holds a member \"fn\"");
    return 0;
  });
  return request;
}

inline const Json& at(const Json& from, const std::string& name) {
  return checked([&]() -> const Json& { return from.at(name); });
}
// A member as JSON text, or empty text when it is null or not there.
inline std::string member_json(const Json& from, const std::string& name) {
  return checked([&] {
    const Json* found = from.find(name);
    return found == nullptr || found->is_null() ? std::string() : found->dump();
  });
}
inline std::string member_text(const Json& from, const std::string& name) {
  return checked([&] { return from.at(name).as_text(); });
}

// Only a plain true is yes.
inline bool allowed(const Json& answer) {
  return checked([&] { return answer.at("allowed").dump() == "true"; });
}
inline std::vector<std::string> reasons_of(const Json& answer) { return strings_of(at(answer, "reasons")); }

// An error holding the reason codes, unless the answer allows.
inline void must_allow(const Json& answer) {
  if (allowed(answer)) return;
  std::string why;
  for (const std::string& one : reasons_of(answer)) why += (why.empty() ? "" : ", ") + one;
  throw VouchError(why.empty() ? kNoAnswer : why);
}

// A whole number of zero or more that the core wrote, read digit for digit.
// Anything else (1.5, -1, 1e3, a number too large) is a VouchError, never a
// rounded guess.
inline uint64_t whole(const Json& value) {
  return checked([&] {
    value.as_number();  // a number, or a JsonError
    const std::string digits = value.dump();
    if (digits.empty() || digits.size() > 19 || digits.find_first_not_of("0123456789") != std::string::npos ||
        (digits.size() > 1 && digits[0] == '0')) {
      throw VouchError(kNoAnswer);
    }
    return static_cast<uint64_t>(std::stoull(digits));
  });
}

// `time` (or now) as a rule takes it, to the microsecond.
inline std::string time_text(const std::optional<Time>& time) {
  if (time.has_value()) return guard_detail::protocol_time(time.value());
  return guard_detail::protocol_time(std::chrono::system_clock::now());
}

// A time the core wrote (UTC, ending in Z), in seconds since 1970.
inline std::optional<double> seconds_of(const std::string& time) {
  int year, month, day, hour, minute, used = 0;
  double second;
  if (std::sscanf(time.c_str(), "%4d-%2d-%2dT%2d:%2d:%lfZ%n", &year, &month, &day, &hour, &minute, &second,
                  &used) != 6 ||
      used == 0 || static_cast<size_t>(used) != time.size() || month < 1 || month > 12) {
    return std::nullopt;
  }
  // Days since 1970 of a date (the civil calendar).
  const int y = year - (month <= 2 ? 1 : 0);
  const int era = (y >= 0 ? y : y - 399) / 400;
  const unsigned yoe = static_cast<unsigned>(y - era * 400);
  const unsigned doy = (153u * static_cast<unsigned>(month > 2 ? month - 3 : month + 9) + 2) / 5 +
                       static_cast<unsigned>(day) - 1;
  const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  const long long days = era * 146097LL + static_cast<long long>(doe) - 719468;
  return static_cast<double>(days * 86400 + hour * 3600 + minute * 60) + second;
}

// -- the loop ----------------------------------------------------------------------

// The record under `key`, as the request's `stored` member. Nothing when the
// store cannot say.
inline std::optional<Json> read_stored(LimitStore& store, const Json& key) {
  try {
    const std::optional<std::string> found = store.read(key.as_text());
    Json out = Json::object();
    out.set(key.as_text(), found ? Json::text(*found) : Json());
    return out;
  } catch (...) {
    return std::nullopt;
  }
}

// What the store said of a swap. Nothing when it could not say, or the step
// does not say what to write.
inline std::optional<bool> swap_step(LimitStore& store, const Json& step) {
  try {
    std::optional<std::string> old;
    const Json& before = step.at("old");
    if (!before.is_null()) old = before.as_text();
    std::optional<double> keep_until;
    const Json* until = step.find("keepUntil");
    if (until != nullptr && !until->is_null()) {
      keep_until = seconds_of(until->as_text());
      if (!keep_until) return std::nullopt;
    }
    return store.swap(step.at("key").as_text(), old, step.at("new").as_text(), keep_until);
  } catch (...) {
    return std::nullopt;
  }
}

// Run a rule that keeps a record, and give its finished answer. A store that
// cannot answer gets the refusal the core made ready.
inline Json run(LimitStore& store, const std::string& name, const Json& request) {
  std::optional<Json> stored;
  int swaps = 0;
  for (;;) {
    Json sent = request;
    if (stored) sent.set("stored", *stored);
    const Json step = rule(name, std::move(sent));
    const std::string next = member_text(step, "next");
    if (next == "done") return at(step, "answer");
    if (next == "read" && !stored) {
      stored = read_stored(store, at(step, "key"));
      if (!stored) return at(step, "ifFailed");
      continue;
    }
    if (next != "swap") throw VouchError(kNoAnswer);
    const std::optional<bool> written = swap_step(store, step);
    if (!written) return at(step, "ifFailed");
    if (*written) return at(step, "ifSwapped");
    if (++swaps >= kMaxSwaps) return at(step, "ifBusy");
    stored.reset();
  }
}

}  // namespace limits_detail

// The records in one file, so they survive a restart. Several programs on one
// computer can share it. Give its full path. It keeps every record.
// A program keeps to the file it used: one that went away, another file or
// folder put in its place, or one in which a count is missing or went back,
// is refused. On Windows the owner and
// access list are checked, and a new file is for your user alone.
// A change waits up to wait_seconds (ten when not given, from 0 to 86400) for
// another program that is changing the file, and then fails, writing nothing,
// which a limit answers with a refusal. The wait is new in 5.1.0.
class FileLimitStore : public LimitStore {
 public:
  explicit FileLimitStore(std::string path, double wait_seconds = 10) : path_(std::move(path)), wait_(wait_seconds) {
    if (!(wait_seconds >= 0 && wait_seconds <= 86400)) {
      throw std::invalid_argument("\"waitSeconds\" must be a number of seconds, from 0 to 86400");
    }
  }

  std::optional<std::string> read(const std::string& key) override {
    using limits_detail::Json;
    Json request = base(key);
    const Json answer = limits_detail::rule("limits.fileRead", std::move(request));
    return limits_detail::checked([&]() -> std::optional<std::string> {
      const Json& found = answer.at("stored");
      if (found.is_null()) return std::nullopt;
      return found.as_text();
    });
  }

  bool swap(const std::string& key, const std::optional<std::string>& old, const std::string& value,
            std::optional<double>) override {
    using limits_detail::Json;
    Json request = base(key);
    request.set("old", old ? limits_detail::text(*old) : Json());
    request.set("new", limits_detail::text(value));
    request.set("waitSeconds", Json::number(wait_));
    const Json answer = limits_detail::rule("limits.fileSwap", std::move(request));
    return limits_detail::checked([&] { return limits_detail::at(answer, "swapped").as_boolean(); });
  }

 private:
  limits_detail::Json base(const std::string& key) const {
    limits_detail::Json request = limits_detail::Json::object();
    request.set("path", limits_detail::text(path_));
    request.set("key", limits_detail::text(key));
    return request;
  }

  std::string path_;
  double wait_;
};

// -- signing -----------------------------------------------------------------------

namespace detail {
struct RecordSignerAccess;
}  // namespace detail

// Who signs a record a limit makes. An AgentIdentity is one, so you can pass it where
// this is asked for.
class RecordSigner {
 public:
  RecordSigner(const AgentIdentity& agent)  // NOLINT: an AgentIdentity is a signer
      : did_(agent.did_), public_b64_(agent.public_b64_), sign_(agent.backend_) {
    if (!agent.backend_) seed_b64_ = agent.seed_b64_;
    const detail::Json* secret = agent.extra_->find("mldsaSecretKey");
    const detail::Json* public_key = agent.extra_->find("mldsaPublicKey");
    if (secret != nullptr && public_key != nullptr && secret->is_text() && public_key->is_text()) {
      mldsa_ = std::make_pair(secret->as_text(), public_key->as_text());
    }
    if (!sign_) {
      sign_ = [seed = agent.seed_b64_](const std::string& input_b64) {
        char* err = nullptr;
        return detail::take(vouch_ed25519_sign(detail::cstr(seed), detail::cstr(input_b64), &err), err);
      };
    }
  }
  // For a key held elsewhere: `sign` gets the bytes to sign and gives back the
  // 64-byte Ed25519 signature, both base64. `public_key_b64` is the raw key.
  RecordSigner(std::string did, std::string public_key_b64, AgentIdentity::SignFunction sign)
      : did_(std::move(did)), public_b64_(std::move(public_key_b64)), sign_(std::move(sign)) {}

  const std::string& did() const { return did_; }
  const std::string& public_key_b64() const { return public_b64_; }
  static std::string new_credential_id() { return "urn:uuid:" + AgentIdentity::new_uuid(); }

  std::string sign(const std::string& input_b64) const {
    try {
      if (sign_) return sign_(input_b64);
    } catch (...) {
    }
    throw VouchError("the signing key did not sign");
  }

 private:
  std::string did_;
  std::string public_b64_;
  AgentIdentity::SignFunction sign_;
  // The Ed25519 seed, base64. Empty for a key held elsewhere.
  std::string seed_b64_;
  // The ML-DSA key pair (secret, public), base64, when this signer holds one:
  // it makes the second signature of a record. A signer made from an
  // AgentIdentity takes the identity's.
  std::optional<std::pair<std::string, std::string>> mldsa_;
  friend struct detail::RecordSignerAccess;
};

namespace detail {
struct RecordSignerAccess {
  static RecordSigner with_mldsa(RecordSigner signer, std::string secret_b64, std::string public_b64,
                                 std::string seed_b64 = std::string()) {
    signer.mldsa_ = std::make_pair(std::move(secret_b64), std::move(public_b64));
    if (!seed_b64.empty()) signer.seed_b64_ = std::move(seed_b64);
    return signer;
  }
  static const std::optional<std::pair<std::string, std::string>>& mldsa_keys(const RecordSigner& signer) {
    return signer.mldsa_;
  }
  static const std::string& seed(const RecordSigner& signer) { return signer.seed_b64_; }
};
}  // namespace detail

namespace limits_detail {

// A time to the second, as a signed record says it.
inline std::string whole_seconds(Time time) {
  std::string out = guard_detail::protocol_time(std::chrono::floor<std::chrono::seconds>(time));
  const size_t dot = out.find('.');
  if (dot != std::string::npos) out.erase(dot, out.size() - dot - 1);
  return out;
}

// `document` with the eddsa-jcs-2022 proof of `signer`.
inline Json with_proof(const RecordSigner& signer, Json document, const std::optional<Time>& now) {
  return checked([&] {
    const auto ask = [](Json request) {
      char* err = nullptr;
      const std::string out = detail::take(vouch_proof_rules(detail::cstr(request.dump()), &err), err);
      return Json::parse(out);
    };
    Json prepare = Json::object();
    prepare.set("op", Json::text("prepare"));
    prepare.set("document", document);
    prepare.set("verificationMethod", Json::text(detail::signer_method(signer.did())));
    prepare.set("created", Json::text(whole_seconds(now ? *now : std::chrono::system_clock::now())));
    const Json prepared = ask(std::move(prepare));
    Json attach = Json::object();
    attach.set("op", Json::text("attach"));
    attach.set("proof", prepared.at("proof"));
    attach.set("signature", Json::text(signer.sign(prepared.at("signingInput").as_text())));
    document.set("proof", ask(std::move(attach)).at("proof"));
    return document;
  });
}

// Why a signer cannot make both signatures, and what to do about it.
[[noreturn]] inline void refuse_one_key(const RecordSigner& signer) {
  const std::string alone = "set post_quantum = false (NewBudget::post_quantum, CallSigning::post_quantum, "
                            "IssuingEpochs::post_quantum(false) or the call's post_quantum argument)";
  if (detail::RecordSignerAccess::seed(signer).empty()) {
    throw VouchError("the key of " + signer.did() + " is held elsewhere, so it cannot make both signatures. "
                     "To sign with the Ed25519 key alone, " + alone);
  }
  throw VouchError(signer.did() + " holds no ML-DSA key, so it cannot make both signatures. Run `vouch init --did " +
                   signer.did() + " --add-post-quantum-key` and open the identity again with AgentIdentity::load. "
                   "To sign with the Ed25519 key alone, " + alone);
}

// The ML-DSA key pair of a signer, or a refusal.
inline const std::pair<std::string, std::string>& second_key(const RecordSigner& signer) {
  const auto& keys = detail::RecordSignerAccess::mldsa_keys(signer);
  if (!keys) refuse_one_key(signer);
  return *keys;
}

// `document` with both signatures, Ed25519 and ML-DSA, or with the Ed25519 one
// alone when post_quantum is false. Never with one by itself.
inline Json sign_record(const RecordSigner& signer, const Json& document, const std::optional<Time>& now,
                        bool post_quantum) {
  if (!post_quantum) return with_proof(signer, document, now);
  const auto& keys = second_key(signer);
  const std::string& seed = detail::RecordSignerAccess::seed(signer);
  if (seed.empty()) refuse_one_key(signer);
  return checked([&] {
    return Json::parse(vouch::sign_dual(document.dump(), seed, keys.first, keys.second,
                                        detail::signer_method(signer.did()), signer.did() + "#key-2",
                                        whole_seconds(now ? *now : std::chrono::system_clock::now())));
  });
}

// The credential of a step that answered `prepared` and `signingInput`, with
// both signatures unless post_quantum is false.
inline Json attach(const RecordSigner& signer, const Json& step, bool post_quantum) {
  const std::pair<std::string, std::string>* keys = post_quantum ? &second_key(signer) : nullptr;
  return checked([&] {
    Json request = Json::object();
    request.set("prepared", step.at("prepared"));
    request.set("publicKey", Json::text(signer.public_key_b64()));
    request.set("signature", Json::text(signer.sign(step.at("signingInput").as_text())));
    if (keys != nullptr) {
      request.set("mldsaSecretKey", Json::text(keys->first));
      request.set("mldsaPublicKey", Json::text(keys->second));
    }
    const Json answer = guard_detail::ask_core(vouch_identity_rules, "attach", std::move(request));
    return answer.at("credential");
  });
}

}  // namespace limits_detail

// -- budgets -----------------------------------------------------------------------

// The limits of a new budget. Each limit is decimal text, such as "49.90", and
// only the ones given are enforced.
struct NewBudget {
  NewBudget(std::string subject, std::string currency_code)
      : subject_did(std::move(subject)), currency(std::move(currency_code)) {}

  std::string subject_did;  // the agent that may spend
  std::string currency;
  std::optional<std::string> per_transaction;
  std::optional<std::string> daily;
  std::optional<std::string> monthly;
  // A cap for each payee named here. Anyone else can be paid up to the other
  // limits, so set daily too.
  std::map<std::string, std::string> per_counterparty;
  std::vector<std::string> scope;        // what it may be spent on; empty: "payments"
  std::optional<int64_t> valid_seconds;  // how long it lasts; one day when left out
  // Two signatures, Ed25519 and ML-DSA. false signs with the Ed25519 key alone.
  // New in 5.1.0.
  bool post_quantum = true;
};

// A budget credential signed by `issuer`, as JSON text.
inline std::string build_budget_credential(
    const RecordSigner& issuer, const NewBudget& budget,
    const std::optional<std::chrono::system_clock::time_point>& now = std::nullopt) {
  using namespace limits_detail;
  Json request = Json::object();
  request.set("issuer", limits_detail::text(issuer.did()));
  request.set("subjectDid", limits_detail::text(budget.subject_did));
  request.set("currency", limits_detail::text(budget.currency));
  request.set("now", limits_detail::text(time_text(now)));
  const auto limit = [&](const char* name, const std::optional<std::string>& value) {
    if (value) request.set(name, limits_detail::text(*value));
  };
  limit("perTransaction", budget.per_transaction);
  limit("daily", budget.daily);
  limit("monthly", budget.monthly);
  if (!budget.per_counterparty.empty()) {
    Json& caps = request.set("perCounterparty", Json::object());
    for (const auto& [who, cap] : budget.per_counterparty) caps.set(who, limits_detail::text(cap));
  }
  if (!budget.scope.empty()) request.set("scope", strings(budget.scope));
  if (budget.valid_seconds) request.set("validSeconds", Json::integer(*budget.valid_seconds));
  const Json made = rule("budget.build", std::move(request));
  return sign_record(issuer, at(made, "credential"), now, budget.post_quantum).dump();
}

// One payment.
struct Payment {
  // A check needs the currency, and it must be the budget's.
  Payment(std::string amount_text, std::string currency_code)
      : amount(std::move(amount_text)), currency(std::move(currency_code)) {}

  std::string amount;  // decimal text, such as "49.90"
  std::optional<std::string> currency;
  std::optional<std::string> counterparty;  // who is paid
  std::optional<std::string> scope;         // what it is for; left out: "payments"
  std::optional<std::chrono::system_clock::time_point> now;  // left out: now
};

// Whether a payment is within the budget.
struct BudgetVerdict {
  bool allowed = false;
  std::vector<std::string> reasons;  // why not, as codes such as "over_daily"
  std::string numbers_json;          // the figures behind the first limit passed, or empty

  explicit operator bool() const noexcept { return allowed; }
};

namespace limits_detail {

inline BudgetVerdict verdict(const Json& answer) {
  return BudgetVerdict{allowed(answer), reasons_of(answer), member_json(answer, "numbers")};
}

}  // namespace limits_detail

// Checks payments against one budget credential, and counts them.
class BudgetVerifier {
 public:
  // `credential` is the budget as JSON text, and `public_key` the issuer's key,
  // as a Multikey or a JWK. Totals go in the store that everything in this
  // program shares, until you give one with store().
  BudgetVerifier(std::string credential, std::string public_key, std::string agent_did)
      : credential_(std::move(credential)),
        public_key_(std::move(public_key)),
        agent_did_(std::move(agent_did)),
        store_(default_limit_store()) {}

  // Keep the totals in your own store.
  BudgetVerifier& store(std::shared_ptr<LimitStore> own) {
    if (!own) throw VouchError("a budget needs a store");
    store_ = std::move(own);
    return *this;
  }
  // The issuer you looked the key up for. A credential from any other is
  // refused.
  BudgetVerifier& issuer_did(std::string did) {
    issuer_did_ = std::move(did);
    return *this;
  }

  // The issuer's ML-DSA key, a "u" Multikey, from a place you trust. A budget
  // is refused without it unless require_post_quantum(false). New in 5.1.0.
  BudgetVerifier& mldsa_public_key(std::string key) {
    mldsa_public_key_ = std::move(key);
    return *this;
  }
  // false reads a budget with one signature, made with 5.0.0 or older. New in
  // 5.1.0.
  BudgetVerifier& require_post_quantum(bool both) {
    require_post_quantum_ = both;
    return *this;
  }

  // Whether a payment would be allowed. Nothing is counted: use
  // check_and_record for real spending.
  BudgetVerdict check_payment(const Payment& payment) const { return judged("budget.check", payment); }
  // Check a payment and count it, in one step.
  BudgetVerdict check_and_record(const Payment& payment) const { return judged("budget.spend", payment); }

  // Count a payment that was already made. Its currency and scope are not read.
  // A thrown VouchError holds the reasons it was not counted.
  void record_payment(const Payment& payment) const {
    using limits_detail::Json;
    Json request = base(payment.now);
    request.set("payment", amounts(payment));
    limits_detail::must_allow(limits_detail::run(*store_, "budget.record", request));
  }

  // Start the totals again at zero. For the person who runs the verifier,
  // after a wrong clock or a record that cannot be read.
  void reset_totals(const std::optional<std::chrono::system_clock::time_point>& now = std::nullopt) const {
    limits_detail::must_allow(limits_detail::run(*store_, "budget.reset", base(now)));
  }

 private:
  limits_detail::Json base(const std::optional<std::chrono::system_clock::time_point>& now) const {
    using limits_detail::Json;
    using limits_detail::text;
    Json request = Json::object();
    request.set("credential", text(credential_));
    request.set("publicKey", text(public_key_));
    if (mldsa_public_key_) request.set("mldsaPublicKey", text(*mldsa_public_key_));
    request.set("requirePostQuantum", Json::boolean(require_post_quantum_));
    request.set("agentDid", text(agent_did_));
    request.set("now", text(limits_detail::time_text(now)));
    if (issuer_did_) request.set("issuerDid", text(*issuer_did_));
    return request;
  }

  static limits_detail::Json amounts(const Payment& payment) {
    limits_detail::Json out = limits_detail::Json::object();
    out.set("amount", limits_detail::text(payment.amount));
    if (payment.counterparty) out.set("counterparty", limits_detail::text(*payment.counterparty));
    return out;
  }

  BudgetVerdict judged(const char* name, const Payment& payment) const {
    using limits_detail::Json;
    Json request = base(payment.now);
    Json paid = amounts(payment);
    if (payment.currency) paid.set("currency", limits_detail::text(*payment.currency));
    if (payment.scope) paid.set("scope", limits_detail::text(*payment.scope));
    request.set("payment", std::move(paid));
    return limits_detail::verdict(limits_detail::run(*store_, name, request));
  }

  std::string credential_;
  std::string public_key_;
  std::string agent_did_;
  std::optional<std::string> issuer_did_;
  std::optional<std::string> mldsa_public_key_;
  bool require_post_quantum_ = true;
  std::shared_ptr<LimitStore> store_;
};

// Whether one payment that a mandate states is within the limits alone.
// Nothing is read from a store or counted. `mandate_json` is {"amount",
// "currency", "payee"?, "counterparty"?, "payer"?, "agent"?}.
inline BudgetVerdict verify_mandate_within_budget(
    const std::string& credential, const std::string& mandate_json, const std::string& budget_public_key,
    const std::string& agent_did, const std::optional<std::chrono::system_clock::time_point>& now = std::nullopt,
    const std::optional<std::string>& scope = std::nullopt,
    const std::optional<std::string>& budget_mldsa_public_key = std::nullopt, bool require_post_quantum = true) {
  using namespace limits_detail;
  Json request = Json::object();
  if (budget_mldsa_public_key) request.set("mldsaPublicKey", limits_detail::text(*budget_mldsa_public_key));
  request.set("requirePostQuantum", Json::boolean(require_post_quantum));
  request.set("credential", limits_detail::text(credential));
  request.set("mandate", parsed(mandate_json));
  request.set("publicKey", limits_detail::text(budget_public_key));
  request.set("agentDid", limits_detail::text(agent_did));
  request.set("now", limits_detail::text(time_text(now)));
  if (scope) request.set("scope", limits_detail::text(*scope));
  return verdict(rule("budget.mandate", std::move(request)));
}

}  // namespace vouch

#endif  // VOUCH_LIMITS_HPP
