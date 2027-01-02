// The governor of one task, for Vouch Protocol (header only, C++17).
//
// A governor decides what a worker agent may do for one request, and hands it
// grants that hold only that: these tools, these arguments, this many calls.
// The tool checks every call again with a TaskGrantGuard, and IssuingEpochs
// ends a worker's tasks at once.
//
// The pieces, in the order they are used:
//
// 1. InputLevels says which parts of a request may be acted on.
// 2. compile_task turns the task policy into signed grants.
// 3. The worker signs each call with sign_governed_call.
// 4. The tool checks it with TaskGrantGuard::check.
// 5. The governor records what it decided (build_decision_record).
//
// The rules are those of the Python SDK, under the same names. Records are JSON
// text. A thrown VouchError is a refusal.
//
// New in 5.0.0.
//
// New in 5.1.0: what is signed here carries two signatures, Ed25519 and ML-DSA.
// A signer that cannot make both is refused; post_quantum = false signs with
// the Ed25519 key alone.

#ifndef VOUCH_GOVERNOR_HPP
#define VOUCH_GOVERNOR_HPP

#include <algorithm>
#include <atomic>
#include <cmath>
#include <functional>
#include <set>

#include "vouch_audit.hpp"
#include "vouch_limits.hpp"

namespace vouch {

// What the task governor uses of a guard.
namespace guard_detail {
struct GuardAccess {
  using LastCheck = Guard::LastCheck;
  using TakeLast = Guard::TakeLast;

  static Decision check(const Guard& guard, const std::string& credential, const Call& call,
                        const LastCheck& last, const TakeLast* take = nullptr) {
    return guard.checked(credential, call, nullptr, &last, take);
  }
  static Decision refuse(const Guard& guard, const Call& call, const Decision& refusal) {
    return guard.refuse_call(call, refusal);
  }
  static Decision denied(const std::string& reason, const std::string& detail = std::string(),
                         const std::string& note = std::string()) {
    return Decision::denied(reason, detail, note);
  }
  // A refusal in the name of the DID whose credential was being checked.
  static Decision named(Decision refusal, const Decision& of) {
    refusal.issuer_ = of.issuer_;
    refusal.passport_ = of.passport_;
    return refusal;
  }
  static void set_tool(Decision& decision, const std::string& tool, const std::string& arguments) {
    decision.tool_ = tool;
    decision.arguments_ = arguments;
  }
  static std::chrono::system_clock::time_point now(const Guard& guard) { return guard.now(); }
  static int64_t clock_skew_seconds(const Guard& guard) {
    const detail::Json policy = detail::Json::parse(guard.policy_.to_json());
    return guard_detail::duration_of(policy.at("credential").at("clockSkew").as_text()).count();
  }
  static ReplayStore& replay_store(const Guard& guard) { return *guard.options_.replay_store; }
};
}  // namespace guard_detail

namespace governor {

namespace governor_detail {

using limits_detail::Json;
using limits_detail::Time;
using limits_detail::kNoAnswer;

inline Json object() { return Json::object(); }
inline Json time_of(const std::optional<Time>& time) { return limits_detail::text(limits_detail::time_text(time)); }
// A record given as JSON text, as the text the core reads.
inline Json text_of(const std::string& value) { return limits_detail::text(value); }

inline Json input(const char* kind, Json request) {
  request.set("kind", text_of(kind));
  return limits_detail::rule("governor.request", std::move(request));
}

inline std::string signed_input(const char* kind, const RecordSigner& signer, Json request,
                                const std::optional<Time>& now, bool post_quantum) {
  request.set("did", text_of(signer.did()));
  request.set("now", time_of(now));
  return limits_detail::attach(signer, input(kind, std::move(request)), post_quantum).dump();
}

inline Policy policy_from(const Json& answer) {
  return Policy::from_json(limits_detail::at(answer, "policy").dump());
}

}  // namespace governor_detail

// -- the owner's and a peer's side -------------------------------------------------

// The policy of the governor's guard for InputLevels: the owner is the root,
// and others speak only under the owner's grant. A credential needs both
// proofs, Ed25519 and ML-DSA. `keys_json` pins keys by DID, as trust.keys
// ({did: {"ed25519": ..., "mldsa": ...}}, each a Multikey): a did:key names
// only its Ed25519 key, so the guard finds a did:key's ML-DSA key there.
inline Policy input_policy(const std::string& owner_did, const std::string& governor_did,
                           const std::optional<std::string>& max_lifetime = std::nullopt,
                           const std::optional<std::string>& keys_json = std::nullopt) {
  using namespace governor_detail;
  Json request = object();
  request.set("owner", text_of(owner_did));
  request.set("governor", text_of(governor_did));
  if (max_lifetime) request.set("maxLifetime", text_of(*max_lifetime));
  if (keys_json) request.set("keys", limits_detail::parsed(*keys_json));
  return policy_from(input("inputPolicy", std::move(request)));
}

// The policy of a tool's guard: {"owner", "target", "tools": {tool: "routine",
// "sensitive" or "critical"}, "vitals"?, "sealMaxAge"?, "keys"?}. A credential
// needs both proofs; "keys" pins keys by DID as in input_policy.
inline Policy tool_policy(const std::string& params_json) {
  using namespace governor_detail;
  return policy_from(input("toolPolicy", limits_detail::request_of(params_json)));
}

// The SHA-256 of a request's content, in hex. `content_json` is text, an object
// or a list, written as JSON.
inline std::string content_hash(const std::string& content_json) {
  using namespace governor_detail;
  Json request = object();
  request.set("content", limits_detail::parsed(content_json));
  return limits_detail::member_text(input("hash", std::move(request)), "sha256");
}

// The resource a credential for this content names.
inline std::string input_resource(const std::string& content_json) {
  using namespace governor_detail;
  Json request = object();
  request.set("content", limits_detail::parsed(content_json));
  return limits_detail::member_text(input("hash", std::move(request)), "resource");
}

// The owner's credential for a request.
inline std::string sign_owner_request(const RecordSigner& owner, const std::string& content_json,
                                      const std::string& governor_did, int64_t valid_seconds = 300,
                                      const std::optional<std::chrono::system_clock::time_point>& now = std::nullopt, bool post_quantum = true) {
  using namespace governor_detail;
  Json request = object();
  request.set("content", limits_detail::parsed(content_json));
  request.set("governor", text_of(governor_did));
  request.set("validSeconds", Json::integer(valid_seconds));
  return signed_input("ownerRequest", owner, std::move(request), now, post_quantum);
}

// The owner's grant that lets a peer speak to the governor in these scopes.
inline std::string peer_grant(const RecordSigner& owner, const std::string& peer_did,
                              const std::vector<std::string>& scopes, const std::string& governor_did,
                              int64_t valid_seconds,
                              const std::optional<std::chrono::system_clock::time_point>& now = std::nullopt, bool post_quantum = true) {
  using namespace governor_detail;
  Json request = object();
  request.set("peer", text_of(peer_did));
  request.set("scopes", limits_detail::strings(scopes));
  request.set("governor", text_of(governor_did));
  request.set("validSeconds", Json::integer(valid_seconds));
  return signed_input("peerGrant", owner, std::move(request), now, post_quantum);
}

// A peer's credential for one message, under its grant, saying what it read.
inline std::string sign_peer_message(const RecordSigner& peer, const std::string& content_json,
                                     const std::string& scope, const std::string& governor_did,
                                     const std::string& anchors_json,
                                     const std::optional<std::string>& grant_json = std::nullopt,
                                     int64_t valid_seconds = 300,
                                     const std::optional<std::chrono::system_clock::time_point>& now = std::nullopt, bool post_quantum = true) {
  using namespace governor_detail;
  Json request = object();
  request.set("content", limits_detail::parsed(content_json));
  request.set("scope", text_of(scope));
  request.set("governor", text_of(governor_did));
  request.set("anchors", limits_detail::parsed(anchors_json));
  if (grant_json) request.set("grant", text_of(*grant_json));
  request.set("validSeconds", Json::integer(valid_seconds));
  return signed_input("peerMessage", peer, std::move(request), now, post_quantum);
}

// -- input levels ------------------------------------------------------------------

// Says the level of every part of a request: the owner's word, vouched data, or
// anything else.
class InputLevels {
 public:
  // `guard` is built from input_policy, and must live as long as this does.
  InputLevels(const Guard& guard, std::string owner_did) : guard_(guard), owner_did_(std::move(owner_did)) {}

  // The governed agent: whatever it signs is level 0.
  InputLevels& worker_did(std::string did) {
    worker_did_ = std::move(did);
    return *this;
  }
  // "strict" (the default) refuses an unsigned owner request; "compatible"
  // accepts it and records that it was unsigned.
  InputLevels& owner_mode(std::string mode) {
    owner_mode_ = std::move(mode);
    return *this;
  }
  // The most bytes of vouched data one request may carry.
  InputLevels& level1_budget_bytes(uint64_t bytes) {
    budget_ = bytes;
    return *this;
  }

  // The assignment of a request {"owner_policy", "owner_signature"?,
  // "peer_inputs"?, "untrusted_inputs"?, "worker_outputs"?}, as JSON
  // {"spans", "denied", ...}.
  std::string assign(const std::string& request_json) const {
    using namespace governor_detail;
    Json ask = object();
    ask.set("request", limits_detail::parsed(request_json));
    ask.set("owner", text_of(owner_did_));
    if (worker_did_) ask.set("worker", text_of(*worker_did_));
    if (owner_mode_) ask.set("ownerMode", text_of(*owner_mode_));
    if (budget_) ask.set("level1BudgetBytes", Json::integer(static_cast<int64_t>(*budget_)));
    Json results = Json::array();
    // Each round judges one more part, so this is far past any request.
    for (int round = 0; round < 100000; round++) {
      ask.set("results", results);
      const Json step = limits_detail::rule("governor.levels", ask);
      const std::string next = limits_detail::member_text(step, "next");
      if (next == "done") return limits_detail::at(step, "assignment").dump();
      if (next != "check") break;
      results.push(checked(ask, step));
    }
    throw VouchError(kNoAnswer);
  }

 private:
  // One envelope, through the guard. The level is judged after every guard
  // check and before the credential is marked used.
  governor_detail::Json checked(const governor_detail::Json& ask, const governor_detail::Json& step) const {
    using namespace governor_detail;
    const Call call(limits_detail::member_text(step, "action"), limits_detail::member_text(step, "resource"));
    const guard_detail::GuardAccess::LastCheck judge = [&](const Decision& first) -> std::optional<Decision> {
      std::string why;
      try {
        Json again = ask;
        Json judged_from = object();
        judged_from.set("passport", first.passport_json().empty() ? Json() : Json::parse(first.passport_json()));
        again.set("judge", std::move(judged_from));
        const Json judged = limits_detail::rule("governor.levels", std::move(again));
        if (limits_detail::allowed(judged)) return std::nullopt;
        const Json* reason = judged.find("reason");
        if (reason != nullptr && reason->is_text()) why = reason->as_text();
      } catch (...) {
        // No judgment is a refusal.
      }
      return guard_detail::GuardAccess::named(guard_detail::GuardAccess::denied("not a trusted input", why), first);
    };
    const Json credential = limits_detail::at(step, "credential");
    const Decision decision = guard_detail::GuardAccess::check(
        guard_, credential.is_text() ? credential.as_text() : credential.dump(), call, judge);
    Json out = object();
    out.set("allowed", Json::boolean(decision.allowed()));
    out.set("reason", Json::text_or_null(decision.reason()));
    out.set("detail", Json::text_or_null(decision.detail()));
    out.set("issuer", Json::text_or_null(decision.issuer()));
    out.set("passport",
            decision.passport_json().empty() ? Json() : limits_detail::parsed(decision.passport_json()));
    return out;
  }

  const Guard& guard_;
  std::string owner_did_;
  std::optional<std::string> worker_did_;
  std::optional<std::string> owner_mode_;
  std::optional<uint64_t> budget_;
};

// -- compiling a task --------------------------------------------------------------

// A compiled task: the grant chain for each tool, where each argument came
// from, and the hash of the policy.
struct TaskPlan {
  std::map<std::string, std::string> grants;  // tool to grant chain, as JSON
  std::string sources_json;
  std::string policy_hash;
  int64_t valid_seconds = 0;
};

// Check a task policy against the levels of its request, and sign a grant for
// each tool. `params_json` is {"tools", "assignment", "standing", "worker",
// "target", "validSeconds"?, "workerEpoch"?, "documents"?}: `tools` is what your
// policy compiler returned, `assignment` what InputLevels::assign said, and
// `standing` the grant (or chain) the governor holds.
inline TaskPlan compile_task(const RecordSigner& governor, const std::string& params_json,
                             const std::optional<std::chrono::system_clock::time_point>& now = std::nullopt, bool post_quantum = true) {
  using namespace governor_detail;
  Json request = limits_detail::request_of(params_json);
  const Json* held = request.find("standing");
  if (held == nullptr) throw VouchError("standing is required");
  const std::string standing_text =
      held->is_text() ? held->as_text() : held->dump();
  const Json standing = limits_detail::parsed(standing_text);
  request.set("standing", text_of(standing_text));
  request.set("governor", text_of(governor.did()));
  request.set("now", time_of(now));
  const Json out = limits_detail::rule("governor.compile", std::move(request));
  TaskPlan plan;
  limits_detail::checked([&] {
    const Json& grants = out.at("grants");
    for (const std::string& tool : grants.names()) {
      Json chain = object();
      chain.set("fn", text_of("grantChain"));
      chain.set("parent", standing);
      chain.set("grant", limits_detail::attach(governor, grants.at(tool), post_quantum));
      char* err = nullptr;
      const std::string answer = detail::take(vouch_grant_chain_rules(detail::cstr(chain.dump()), &err), err);
      const Json made = Json::parse(answer);
      if (const Json* error = made.find("error")) throw VouchError(error->as_text());
      plan.grants[tool] = made.at("ok").dump();
    }
    plan.sources_json = out.at("sources").dump();
    plan.policy_hash = out.at("policyHash").as_text();
    plan.valid_seconds = static_cast<int64_t>(limits_detail::whole(out.at("validSeconds")));
    return 0;
  });
  return plan;
}

// -- the worker's side -------------------------------------------------------------

// A signed call and its Reasoned Action Proof.
struct GovernedCall {
  std::string credential;
  std::string reasoned_action;
};

struct CallSigning {
  // Seals the reason before the call is signed, as a critical tool needs: it is
  // given the agent's DID and the digest of the reason, and gives back the
  // escrow's receipt as JSON.
  std::function<std::string(const std::string& agent_did, const std::string& digest)> escrow;
  std::optional<int64_t> valid_seconds;  // 60 seconds when left out
  std::optional<std::chrono::system_clock::time_point> now;
  // Two signatures, Ed25519 and ML-DSA. false signs with the Ed25519 key alone.
  // New in 5.1.0.
  bool post_quantum = true;
};

// The worker signs one call under `grant_json`, the chain issued for `tool`.
// `arguments_json` is an object, and `anchors_json` says why.
inline GovernedCall sign_governed_call(const RecordSigner& worker, const std::string& grant_json,
                                       const std::string& tool, const std::string& arguments_json,
                                       const std::string& target, const std::string& anchors_json,
                                       const CallSigning& options = CallSigning()) {
  using namespace governor_detail;
  // A worker that cannot sign is refused before the reason is sealed.
  if (options.post_quantum) limits_detail::second_key(worker);
  Json request = object();
  request.set("grant", text_of(grant_json));
  request.set("tool", text_of(tool));
  request.set("arguments", text_of(arguments_json));
  request.set("target", text_of(target));
  request.set("anchors", limits_detail::parsed(anchors_json));
  request.set("did", text_of(worker.did()));
  request.set("now", time_of(options.now));
  if (options.valid_seconds) request.set("validSeconds", Json::integer(*options.valid_seconds));
  if (options.escrow) request.set("sealed", Json::boolean(true));
  Json step = limits_detail::rule("governor.prepareCall", request);
  const Json* next = step.find("next");
  if (next != nullptr && next->is_text() && next->as_text() == "seal") {
    if (!options.escrow) throw VouchError(kNoAnswer);
    std::string receipt;
    try {
      receipt = options.escrow(limits_detail::member_text(step, "agentDid"),
                               limits_detail::member_text(step, "committedDigest"));
    } catch (...) {
      throw VouchError("the escrow did not seal the reason");
    }
    request.set("escrowReceipt", text_of(receipt));
    request.set("signNow", time_of(options.now));
    step = limits_detail::rule("governor.prepareCall", std::move(request));
  }
  GovernedCall out;
  out.credential = limits_detail::attach(worker, step, options.post_quantum).dump();
  out.reasoned_action =
      limits_detail::attach(worker, limits_detail::at(step, "reasonedAction"), options.post_quantum).dump();
  return out;
}

// -- the check at the tool ---------------------------------------------------------

// The check at the tool, for calls made under task grants.
class TaskGrantGuard {
 public:
  // The current epoch of a worker, or nothing when you do not know it. Throw
  // when the source cannot answer.
  using EpochOf = std::function<std::optional<uint64_t>(const std::string& did)>;

  // `guard` is the tool's guard, usually built from tool_policy.
  TaskGrantGuard(Guard guard, std::string governor_did)
      : guard_(std::move(guard)), governor_did_(std::move(governor_did)) {}

  // The longest task grant accepted.
  TaskGrantGuard& max_task_seconds(int64_t seconds) {
    max_task_seconds_ = seconds;
    return *this;
  }
  // This tool spends what the argument `argument` says, whatever the task grant
  // says.
  TaskGrantGuard& amount(const std::string& tool, const std::string& argument) {
    amounts_[tool] = argument;
    return *this;
  }
  // A call is then refused unless its grant holds exactly the worker's epoch.
  TaskGrantGuard& epochs(EpochOf epoch_of) {
    epochs_ = std::move(epoch_of);
    return *this;
  }

  // Decide one call. `arguments_json` is the tool's arguments alone. Run the
  // tool with the arguments of the decision. A call refused here uses none of
  // the grant's calls, and one refused before the guard marks its credential
  // used can be sent again.
  Decision check(const std::string& credential, const std::string& tool,
                 const std::string& arguments_json) const {
    using namespace governor_detail;
    std::string resource;
    try {
      Json request = object();
      request.set("tool", text_of(tool));
      request.set("arguments", text_of(arguments_json));
      const Json first = limits_detail::rule("governor.task", std::move(request));
      if (limits_detail::member_text(first, "next") != "call") {
        return guard_detail::GuardAccess::refuse(guard_, Call(tool, ""), answered(limits_detail::at(first, "answer")));
      }
      resource = limits_detail::member_text(first, "resource");
    } catch (const std::exception&) {
      return guard_detail::GuardAccess::refuse(guard_, Call(tool, ""), guard_detail::GuardAccess::denied(REASON_MISMATCH));
    }
    // The grant's rule is asked in the guard's last check, and one of its calls
    // is taken in the guard's take, after the credential is marked used and
    // checked again: a call refused at any step takes no call.
    std::optional<Json> counting;
    bool taken = false;
    const guard_detail::GuardAccess::LastCheck last = [&](const Decision& first) -> std::optional<Decision> {
      std::optional<Decision> refusal = refused(credential, tool, arguments_json, counting);
      if (refusal) return guard_detail::GuardAccess::named(std::move(*refusal), first);
      return std::nullopt;
    };
    const guard_detail::GuardAccess::TakeLast take = [&]() -> std::optional<Decision> {
      if (!counting) return unavailable(kNoAnswer);
      std::optional<Decision> refusal;
      try {
        refusal = count(*counting);
      } catch (const std::exception&) {
        refusal = guard_detail::GuardAccess::denied(REASON_DID_NOT_VERIFY, DETAIL_FAILED);
      }
      taken = !refusal;
      return refusal;
    };
    // A task grant counts for who signed it, so the guard checks the governor
    // with a key it knows, wherever in the chain it stands.
    Call call(tool, resource);
    call.callers_by_name = {governor_did_};
    Decision decision = guard_detail::GuardAccess::check(guard_, credential, call, last, &take);
    if (decision.allowed() && !taken) {
      // Never a yes that did not take one of the grant's calls.
      return guard_detail::GuardAccess::named(unavailable(kNoAnswer), decision);
    }
    if (decision.allowed()) guard_detail::GuardAccess::set_tool(decision, tool, arguments_json);
    return decision;
  }

 private:
  using Json = governor_detail::Json;

  // A refusal as the core words it.
  static Decision answered(const Json& answer) {
    const auto text = [&](const char* name) {
      const Json* found = answer.find(name);
      return found != nullptr && found->is_text() ? found->as_text() : std::string();
    };
    const std::string reason = text("reason");
    return guard_detail::GuardAccess::denied(reason.empty() ? REASON_DID_NOT_VERIFY : reason, text("detail"), text("note"));
  }
  static Decision unavailable(const char* note) {
    return guard_detail::GuardAccess::denied(REASON_DID_NOT_VERIFY, "replay store unavailable", note);
  }

  // What the task grant says of a call the guard would allow: a refusal, or
  // nothing when it may run, and then `counting` holds the core's counting
  // step. The step is counted later, in the guard's take.
  std::optional<Decision> refused(const std::string& credential, const std::string& tool,
                                  const std::string& arguments_json, std::optional<Json>& counting) const {
    using namespace governor_detail;
    try {
      Json request = object();
      request.set("tool", text_of(tool));
      request.set("arguments", text_of(arguments_json));
      request.set("credential", text_of(credential));
      request.set("governor", text_of(governor_did_));
      request.set("now", time_of(guard_detail::GuardAccess::now(guard_)));
      request.set("clockSkewSeconds", Json::integer(guard_detail::GuardAccess::clock_skew_seconds(guard_)));
      Json& amounts = request.set("amounts", object());
      for (const auto& [name, argument] : amounts_) amounts.set(name, text_of(argument));
      if (max_task_seconds_) request.set("maxTaskSeconds", Json::integer(*max_task_seconds_));
      if (epochs_) request.set("epochs", object());
      Json step = limits_detail::rule("governor.task", request);
      if (limits_detail::member_text(step, "next") == "epochs") {
        if (!epochs_) throw VouchError(kNoAnswer);
        Json known = object();
        for (const std::string& did : limits_detail::strings_of(limits_detail::at(step, "dids"))) {
          Json said = Json::boolean(false);  // the source cannot answer
          try {
            const std::optional<uint64_t> epoch = epochs_(did);
            said = epoch ? Json::integer(static_cast<int64_t>(*epoch)) : Json();
          } catch (...) {
          }
          known.set(did, std::move(said));
        }
        request.set("epochs", std::move(known));
        step = limits_detail::rule("governor.task", std::move(request));
      }
      const std::string next = limits_detail::member_text(step, "next");
      if (next == "done") return answered(limits_detail::at(step, "answer"));
      if (next != "mark") return unavailable(kNoAnswer);
      counting = std::move(step);
      return std::nullopt;
    } catch (const std::exception&) {
      return guard_detail::GuardAccess::denied(REASON_DID_NOT_VERIFY, DETAIL_FAILED);
    }
  }

  enum class Marked { kFirst, kUsed, kFailed, kEnded };

  // Note the credential, then use one of the grant's calls.
  std::optional<Decision> count(const Json& step) const {
    const auto then = [&](const char* name) { return answered(limits_detail::at(step, name)); };
    const std::optional<double> ends = limits_detail::seconds_of(limits_detail::member_text(step, "endsAt"));
    if (!ends) return then("ifFailed");
    const auto clock = [&] {
      const std::chrono::duration<double> since = guard_detail::GuardAccess::now(guard_).time_since_epoch();
      return since.count();
    };
    const auto mark = [&](const Json& slot) {
      try {
        const std::string key = limits_detail::member_text(slot, "key");
        const double until = limits_detail::at(slot, "expiresAt").as_number();
        const double now = clock();
        if (key.empty()) return Marked::kFailed;
        if (now > until) return Marked::kEnded;
        if (!guard_detail::GuardAccess::replay_store(guard_).check_and_mark(key, until, now)) return Marked::kUsed;
        return clock() <= until ? Marked::kFirst : Marked::kEnded;
      } catch (...) {
        return Marked::kFailed;
      }
    };
    if (clock() > *ends) return then("ifEnded");
    switch (mark(limits_detail::at(step, "counted"))) {
      case Marked::kFirst:
        break;
      case Marked::kUsed:
        return then("ifReplayed");
      case Marked::kEnded:
        return then("ifEnded");
      case Marked::kFailed:
        return then("ifFailed");
    }
    const Json slots = limits_detail::at(step, "slots");
    for (const Json& slot : slots.as_list()) {
      switch (mark(slot)) {
        case Marked::kFirst:
          if (clock() > *ends) return then("ifEnded");
          return std::nullopt;
        case Marked::kUsed:
          break;
        case Marked::kEnded:
          return then("ifEnded");
        case Marked::kFailed:
          return then("ifFailed");
      }
    }
    return then("ifUsedUp");
  }

  Guard guard_;
  std::string governor_did_;
  std::optional<int64_t> max_task_seconds_;
  std::map<std::string, std::string> amounts_;
  EpochOf epochs_;
};

// -- the worker's epoch ------------------------------------------------------------

// A `publish` function gets a signed state (JSON) and gives the epoch each tool
// holds.
using Publish = std::function<std::vector<uint64_t>(const std::string& state_json)>;

// For tools this program can call: every tool gets the state.
inline Publish publish_to(std::vector<std::shared_ptr<AuthorityEpochs>> tools) {
  if (tools.empty()) throw VouchError("publish_to needs at least one tool");
  return [tools](const std::string& state_json) {
    std::vector<uint64_t> told;
    bool failed = false;
    // Every tool gets it, even when an earlier one did not take it.
    for (const auto& tool : tools) {
      try {
        told.push_back(static_cast<uint64_t>(tool->publish(state_json)));
      } catch (...) {
        failed = true;
      }
    }
    if (failed) throw VouchError("a tool did not take the state");
    return told;
  };
}

// The worker's next authority state, at `after_epoch + 1`, signed by the
// governor.
inline std::string end_worker_authority(
    const RecordSigner& governor, const std::string& worker_did, uint64_t after_epoch,
    uint32_t valid_seconds = 300, const std::optional<std::chrono::system_clock::time_point>& now = std::nullopt, bool post_quantum = true) {
  using namespace governor_detail;
  if (worker_did.empty()) throw VouchError("worker_did is required");
  if (after_epoch >= (uint64_t{1} << 53) - 1) throw VouchError("after_epoch is too large");
  const Time from = now ? *now : std::chrono::system_clock::now();
  Json request = object();
  request.set("fn", text_of("build"));
  request.set("issuerDid", text_of(governor.did()));
  request.set("credentialId", text_of(RecordSigner::new_credential_id()));
  request.set("authorityEpoch", Json::integer(static_cast<int64_t>(after_epoch + 1)));
  request.set("status", text_of("active"));
  request.set("validFrom", text_of(limits_detail::whole_seconds(from)));
  request.set("validUntil",
              text_of(limits_detail::whole_seconds(from + std::chrono::seconds(valid_seconds))));
  request.set("subjectDid", text_of(worker_did));
  const Json state = limits_detail::checked(
      [&] { return Json::parse(authority_state_rules(request.dump())); });
  return limits_detail::sign_record(governor, state, now, post_quantum).dump();
}

// The governor's side of each worker's epoch: stored, published to every tool,
// and only then used. A cancel succeeds only when the tools confirm the new
// epoch. Give it a store that outlives the program, so a restart carries on.
class IssuingEpochs {
 public:
  IssuingEpochs(RecordSigner governor, Publish publish)
      : governor_(std::move(governor)), publish_(std::move(publish)), store_(default_limit_store()) {}

  IssuingEpochs& store(std::shared_ptr<LimitStore> own) {
    if (!own) throw VouchError("the epochs need a store");
    store_ = std::move(own);
    return *this;
  }
  // Each state carries two signatures. false signs with the Ed25519 key alone.
  // New in 5.1.0.
  IssuingEpochs& post_quantum(bool both) {
    post_quantum_ = both;
    return *this;
  }
  // How long each published state lasts. 300 seconds when left out.
  IssuingEpochs& valid_seconds(int64_t seconds) {
    valid_seconds_ = seconds;
    return *this;
  }

  // Publish the worker's epoch and give the one to issue under. A second start
  // of one worker is refused: raise its epoch with cancel.
  uint64_t start(const std::string& worker_did) {
    if (was_started(worker_did)) {
      throw VouchError("this worker was already started; raise its epoch with cancel");
    }
    const bool unsure = is_unsure(worker_did);
    if (unsure) {
      // Finish the cancel that was not stored, so the epoch it was meant to
      // end is never published as open again.
      try {
        const uint64_t epoch = cancel(worker_did);
        note_started(worker_did);
        return epoch;
      } catch (const VouchError& e) {
        if (std::string(e.what()).find("worker_unknown") == std::string::npos) throw;
      }
    }
    const uint64_t number = ++cancels();
    const uint64_t epoch = epoch_of(drive("start", worker_did, unsure));
    if (unsure) through(worker_did, number);
    note_started(worker_did);
    return epoch;
  }

  // End the worker's tasks, and give its new epoch once every tool has it.
  uint64_t cancel(const std::string& worker_did) {
    const uint64_t number = ++cancels();
    std::optional<Json> answer;
    try {
      answer = drive("cancel", worker_did, is_unsure(worker_did));
    } catch (...) {
      mark_unsure(worker_did, number);
      throw;
    }
    if (limits_detail::member_json(*answer, "unstored") == "true") mark_unsure(worker_did, number);
    const uint64_t epoch = epoch_of(*answer);
    through(worker_did, number);
    return epoch;
  }

  // The epoch to issue this worker's grants under. An error when it has none:
  // never started, or its newest state is not yet everywhere.
  uint64_t read(const std::string& worker_did) {
    return epoch_of(drive("read", worker_did, is_unsure(worker_did)));
  }

 private:
  using Json = governor_detail::Json;
  using Mark = std::pair<std::string, std::string>;  // governor, worker

  // Cancels that could not be stored, for every object in this program: the
  // number of the latest one.
  struct Unstored {
    std::mutex mutex;
    std::map<Mark, uint64_t> marks;
  };
  static Unstored& unstored() {
    static Unstored one;
    return one;
  }
  static std::atomic<uint64_t>& cancels() {
    static std::atomic<uint64_t> one{0};
    return one;
  }
  Mark mark_of(const std::string& worker) const { return {governor_.did(), worker}; }
  bool is_unsure(const std::string& worker) const {
    std::lock_guard<std::mutex> lock(unstored().mutex);
    return unstored().marks.count(mark_of(worker)) != 0;
  }
  void mark_unsure(const std::string& worker, uint64_t number) const {
    std::lock_guard<std::mutex> lock(unstored().mutex);
    uint64_t& mark = unstored().marks[mark_of(worker)];
    mark = std::max(mark, number);
  }
  // Take away the mark of a cancel that failed before `number` was taken.
  void through(const std::string& worker, uint64_t number) const {
    std::lock_guard<std::mutex> lock(unstored().mutex);
    const auto found = unstored().marks.find(mark_of(worker));
    if (found != unstored().marks.end() && found->second < number) unstored().marks.erase(found);
  }

  bool was_started(const std::string& worker) {
    std::lock_guard<std::mutex> lock(mutex_);
    return started_.count(worker) != 0;
  }
  void note_started(const std::string& worker) {
    std::lock_guard<std::mutex> lock(mutex_);
    started_.insert(worker);
  }

  static uint64_t epoch_of(const Json& answer) {
    limits_detail::must_allow(answer);
    return limits_detail::whole(limits_detail::checked([&]() -> const Json& { return answer.at("numbers").at("epoch"); }));
  }

  // The loop of governor.epoch.
  Json drive(const char* op, const std::string& worker, bool unsure) {
    using namespace governor_detail;
    Json base = object();
    base.set("op", text_of(op));
    base.set("governor", text_of(governor_.did()));
    base.set("worker", text_of(worker));
    base.set("cancelUnsure", Json::boolean(unsure));
    if (valid_seconds_) base.set("validSeconds", Json::integer(*valid_seconds_));
    std::optional<Json> state, published, stored;
    int swaps = 0;
    // The rule bounds its own rounds; this is far past them.
    for (int round = 0; round < 200; round++) {
      Json request = base;
      request.set("now", time_of(std::nullopt));
      {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto found = seen_.find(worker);
        if (found != seen_.end()) request.set("seen", Json::integer(static_cast<int64_t>(found->second)));
      }
      if (state) request.set("state", *state);
      if (published) request.set("published", *published);
      if (stored) request.set("stored", *stored);
      const Json step = limits_detail::rule("governor.epoch", std::move(request));
      if (const Json* heard = step.find("heard")) {
        // The rule took the tools' answer: remember the highest epoch.
        const uint64_t high = limits_detail::whole(*heard);
        std::lock_guard<std::mutex> lock(mutex_);
        uint64_t& seen = seen_[worker];
        seen = std::max(seen, high);
      }
      const std::string next = limits_detail::member_text(step, "next");
      if (next == "done") return limits_detail::at(step, "answer");
      if (next == "read" && !stored) {
        stored = limits_detail::read_stored(*store_, limits_detail::at(step, "key"));
        if (!stored) return limits_detail::at(step, "ifFailed");
      } else if (next == "publish") {
        const Json signed_state = limits_detail::attach(governor_, step, post_quantum_);
        published = told(signed_state.dump());
        state = limits_detail::at(step, "state");
        stored.reset();
      } else if (next == "swap") {
        stored.reset();
        const std::optional<bool> written = limits_detail::swap_step(*store_, step);
        if (!written) return limits_detail::at(step, "ifFailed");
        if (!*written) {
          if (++swaps >= limits_detail::kMaxSwaps) return limits_detail::at(step, "ifBusy");
        } else if (const Json* then = step.find("then")) {
          state = *then;
          published.reset();
        } else {
          return limits_detail::at(step, "ifSwapped");
        }
      } else {
        break;
      }
    }
    throw VouchError(kNoAnswer);
  }

  // Publish a state. The rule checks what the tools answered and says which
  // epoch to remember (heard).
  Json told(const std::string& state_json) {
    using namespace governor_detail;
    Json out = object();
    try {
      const std::vector<uint64_t> epochs = publish_(state_json);
      Json list = Json::array();
      for (const uint64_t epoch : epochs) {
        list.push(Json::integer(static_cast<int64_t>(epoch)));
      }
      out.set("told", epochs.empty() ? Json() : std::move(list));
    } catch (...) {
      out.set("failed", Json::boolean(true));
    }
    return out;
  }

  RecordSigner governor_;
  Publish publish_;
  std::shared_ptr<LimitStore> store_;
  std::optional<int64_t> valid_seconds_;
  bool post_quantum_ = true;
  std::mutex mutex_;
  std::set<std::string> started_;
  std::map<std::string, uint64_t> seen_;  // the highest epoch the tools answered this object
};

// -- the decision record -----------------------------------------------------------

// The unsigned record of one decision: {"assignment", "requestId", "governor",
// "verdict": "allow" or "deny", "reasons"?, "tools"?, "argumentSources"?,
// "grants"?, "weightsDigest"?, "configHash"?, "checks"?, "timestamp"?}.
inline std::string build_decision_record(const std::string& params_json) {
  using namespace governor_detail;
  Json request = limits_detail::request_of(params_json);
  if (request.find("timestamp") == nullptr) request.set("now", time_of(std::nullopt));
  return limits_detail::at(limits_detail::rule("governor.record", std::move(request)), "record").dump();
}

// The record signed by the governor: two signatures, or with post_quantum false
// the Ed25519 one alone.
inline std::string sign_decision_record(const std::string& record_json, const RecordSigner& governor,
                                        bool post_quantum = true) {
  using namespace governor_detail;
  const Json record = limits_detail::parsed(record_json);
  limits_detail::checked([&] {
    if (record.find("proof") != nullptr) throw VouchError("the record is signed already");
    if (record.at("governor").as_text() != governor.did()) {
      throw VouchError("the signer is not the record's governor");
    }
    return 0;
  });
  return limits_detail::sign_record(governor, record, std::nullopt, post_quantum).dump();
}

struct RecordVerdict {
  bool ok = false;
  std::string reason;  // why not

  explicit operator bool() const noexcept { return ok; }
};

// Whether a record is well formed and has the governor's own signatures. The
// Ed25519 key is `public_key`, or the one a did:key governor names, and the
// ML-DSA key is `mldsa_public_key`. require_post_quantum = false reads a record
// with one signature, made with 5.0.0 or older.
inline RecordVerdict verify_decision_record(const std::string& record_json, const std::string& governor_did,
                                            const std::optional<std::string>& public_key = std::nullopt,
                                            const std::optional<std::string>& mldsa_public_key = std::nullopt,
                                            bool require_post_quantum = true) {
  using namespace governor_detail;
  Json request = object();
  request.set("record", text_of(record_json));
  request.set("governor", text_of(governor_did));
  if (public_key) request.set("publicKey", text_of(*public_key));
  if (mldsa_public_key) request.set("mldsaPublicKey", text_of(*mldsa_public_key));
  request.set("requirePostQuantum", Json::boolean(require_post_quantum));
  const Json answer = limits_detail::rule("governor.verifyRecord", std::move(request));
  return limits_detail::checked([&] {
    const Json* reason = answer.find("reason");
    return RecordVerdict{answer.at("ok").as_boolean(),
                         reason != nullptr && reason->is_text() ? reason->as_text() : std::string()};
  });
}

// Add a signed record to a hash-chained audit trail.
inline std::string append_decision_record(AuditTrail& trail, const std::string& record_json) {
  using namespace governor_detail;
  const Json record = limits_detail::parsed(record_json);
  Json metadata = object();
  metadata.set("requestId", limits_detail::at(record, "requestId"));
  metadata.set("record", record);
  return trail.append("tool_governor.decision", limits_detail::member_text(record, "governor"),
                      limits_detail::member_text(record, "requestId"),
                      limits_detail::member_text(record, "verdict"), metadata.dump(),
                      limits_detail::member_text(record, "timestamp"));
}

}  // namespace governor
}  // namespace vouch

#endif  // VOUCH_GOVERNOR_HPP
