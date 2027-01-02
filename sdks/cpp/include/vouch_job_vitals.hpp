// Count a job card at a vitals service, for guards on many servers.
//
// A job card's limits hold for the whole family of agents, so every guard
// must count in one place. When the guards run on different servers, that
// place is the vitals service the card counts at (vouch vitals --counter).
// Give each guard a VitalsJobStore:
//
//   vouch::GuardOptions options;
//   options.job_store = std::make_shared<vouch::job::VitalsJobStore>("http://127.0.0.1:8088", vitals_did, store_id);
//
// Each answer carries two signatures, Ed25519 and ML-DSA (new in 5.1.0). The
// guard takes the service's ML-DSA key from the store (mldsa_key), from the
// policy's trust.keys, or from a card whose owner the policy pins.
//
// For each call under the card, the guard sends the signed call to the
// vitals service (POST /count). The vitals service checks the call again
// itself, counts it in its own store, and signs its answer. The guard takes
// the answer only when it is that vitals service's answer to this very call
// and this very request (the core's job.countVerify).
//
// Once the count says yes, the guard takes a last look (POST /still-allowed)
// as its last step before it allows the call. A stop that landed after the
// count, or a counter that cannot answer at that moment, refuses the call;
// the slot it took stays used, so a limit is never passed.
//
// When no answer comes within the timeout (2 seconds by default), the guard
// sends the very same request once more: the vitals service keeps each
// answer for 30 seconds and gives a request sent again the same answer,
// counted once, so a slow counter is waited for and not taken for a missing
// one. When the second try gets no answer either, or an answer does not
// check out, the call is refused as job_store_unavailable, free calls too.
//
// A slot can be used by a call that never runs, and this is the only way the
// count and the calls that ran can differ: the counter counted the call, and
// then the guard refused it, because neither answer came back in time, or
// because the last look found the job stopped or got no answer. A call never
// runs without its slot, so a limit is never passed.
//
// Plain http goes only to this machine; https to any other needs a TLS
// function (Network::tls, see vouch_fetch.hpp). The rules are the core's
// (vitalsRequest, httpAnswer, job.countRequest and job.countVerify), so this
// is the same store as Python's vouch.job.vitals.VitalsJobStore and the
// TypeScript, Go, .NET, Java and Swift ones.

#ifndef VOUCH_JOB_VITALS_HPP
#define VOUCH_JOB_VITALS_HPP

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "vouch_fetch.hpp"
#include "vouch_heartbeat.hpp"
#include "vouch_job.hpp"

namespace vouch {
namespace job {

class VitalsJobStore : public JobStore, public SignedCallCounter, public ReportTaker, public VitalsKeyed {
 public:
  // The counter at the vitals service at `url`, whose did:key is `vitals`,
  // counting the store `store_id` (the card's countedAt.store, or the vitals
  // DID when the card names countedAt.vitals). `token` is the count token
  // (VOUCH_VITALS_COUNT_TOKEN), sent as Authorization: Bearer, or "". Throws
  // VouchError for an address a count may not go to.
  //
  // New in 5.1.0: `mldsa_key` is the service's ML-DSA key ("u...", `vouch
  // vitals` prints it when it starts), which checks the second signature of
  // its answers. require_post_quantum = false takes an answer on its Ed25519
  // signature alone, for a vitals service on an older version.
  VitalsJobStore(std::string url, std::string vitals, std::string store_id, std::string token = std::string(),
                 std::chrono::milliseconds timeout = std::chrono::milliseconds(2000), Network network = Network(),
                 std::string mldsa_key = std::string(), bool require_post_quantum = true)
      : url_(std::move(url)),
        vitals_(std::move(vitals)),
        store_id_(std::move(store_id)),
        token_(std::move(token)),
        timeout_(timeout),
        network_(std::move(network)),
        mldsa_key_(std::move(mldsa_key)),
        require_post_quantum_(require_post_quantum) {
    if (!mldsa_key_.empty() && multikey::algorithm_of(mldsa_key_).rfind("ML-DSA", 0) != 0) {
      throw VouchError("mldsa_key must be the vitals service's ML-DSA key (u...)");
    }
    if (vitals_.rfind("did:key:", 0) != 0) throw VouchError("vitals must be the vitals service's did:key");
    if (store_id_.empty()) throw VouchError("store_id must be the store the card counts at");
    if (timeout_.count() <= 0 || timeout_.count() > 30000) {
      throw VouchError("timeout must be more than 0 and at most 30 seconds");
    }
    request("/count", detail::Json::object());  // refuses an address a count may not go to
  }

  const std::string& store_id() const override { return store_id_; }

  const std::string& vitals_did() const override { return vitals_; }
  const std::string& mldsa_key() const override { return mldsa_key_; }
  std::shared_ptr<JobStore> with_mldsa_key(const std::string& key) const override {
    auto copy = std::make_shared<VitalsJobStore>(*this);
    copy->mldsa_key_ = key;
    return copy;
  }

  // Count one call at the vitals service: {answer, full?, request?} as JSON
  // text, as a store's take (or free) says it. An answer that cannot be had
  // or does not check out is unavailable, free calls too.
  std::string count(const std::string& credential_json, const std::string& arguments_json,
                    const std::string& live_pass_json, const std::string& session_proof_json,
                    const std::string& now) override {
    using detail::Json;
    try {
      Json ask = Json::object();
      ask.set("credential", detail::parsed(credential_json, "the credential"));
      ask.set("arguments", arguments_json.empty() ? Json::object() : detail::parsed(arguments_json, "arguments"));
      ask.set("livePass", object_or_null(live_pass_json));
      ask.set("sessionProof", proof_or_null(session_proof_json));
      const Json made = detail::ask("job.countRequest", std::move(ask));
      const Json& body = made.at("request");
      const auto asked = std::chrono::steady_clock::now();
      const Json reply = post_once_more("/count", body);
      const Json* signed_answer = reply.find("answer");
      if (signed_answer == nullptr || !signed_answer->is_object()) {
        const Json* reasons = reply.find("reasons");
        std::string said = "no answer";
        if (reasons != nullptr && reasons->is_list() && !reasons->as_list().empty() &&
            reasons->as_list()[0].is_text()) {
          said = reasons->as_list()[0].as_text();
        }
        return unavailable("the vitals service did not count the call: " + said);
      }
      return verified("count", body, *signed_answer, now, asked).dump();
    } catch (const std::exception& e) {
      return unavailable(e.what());
    }
  }

  // The counter's word on the call's card right now: "allowed", "stopped",
  // "paused" (the caller, or an agent above it), or "unavailable" when it cannot be had or does not check out. Nothing is
  // counted. The guard asks this itself before it allows a call.
  std::string last_look(const std::string& credential_json, const std::string& now) override {
    using detail::Json;
    try {
      Json ask = Json::object();
      ask.set("credential", detail::parsed(credential_json, "the credential"));
      ask.set("arguments", Json::object());
      const Json made = detail::ask("job.countRequest", std::move(ask));
      Json look = Json::object();
      look.set("credential", detail::parsed(credential_json, "the credential"));
      look.set("nonce", made.at("nonce"));
      const auto asked = std::chrono::steady_clock::now();
      const Json reply = post_once_more("/still-allowed", look);
      const Json* signed_answer = reply.find("answer");
      if (signed_answer == nullptr || !signed_answer->is_object()) return "unavailable";
      const Json said = verified("look", look, *signed_answer, now, asked);
      const std::string answer = said.at("answer").as_text_or_empty();
      return answer == "allowed" || answer == "stopped" || answer == "paused" ? answer : "unavailable";
    } catch (...) {
      return "unavailable";
    }
  }

  // Send a signed report of tries (job.reportBuild) to the vitals service:
  // {counted, pause?} as JSON text, how many of its tries were new real ones,
  // and the pause id when they paused the agent. A guard with an identity
  // (GuardOptions::identity) sends these itself. Throws VouchError when the
  // vitals service refused it, could not be reached, or sent no signed
  // answer to it.
  std::string report(const std::string& report_json, const std::string& card_json) override {
    using detail::Json;
    Json body = Json::object();
    body.set("report", detail::parsed(report_json, "the report"));
    body.set("card", detail::parsed(card_json, "the card"));
    const Json reply = post_once_more("/report", body);
    const Json* ok = reply.find("ok");
    if (ok == nullptr || ok->dump() != "true") {
      const Json* reasons = reply.find("reasons");
      std::string said = "refused";
      if (reasons != nullptr && reasons->is_list() && !reasons->as_list().empty() && reasons->as_list()[0].is_text()) {
        said = reasons->as_list()[0].as_text();
      }
      throw VouchError("the vitals service said " + said);
    }
    const Json* signed_answer = reply.find("answer");
    if (signed_answer == nullptr || !signed_answer->is_object()) {
      throw VouchError("the vitals service sent no signed answer");
    }
    const Json said = verified("report", body, *signed_answer, std::string(), std::chrono::steady_clock::now());
    if (said.at("answer").as_text_or_empty() != "read") {
      throw VouchError("the vitals service did not say it read the report");
    }
    Json out = Json::object();
    out.set("counted", said.at("counted"));
    const Json* pause = said.find("pause");
    if (pause != nullptr && pause->is_text()) out.set("pause", *pause);
    return out.dump();
  }

  // True only when the counter says, signed for this call, that calls under
  // its card may still run.
  bool still_allowed(const std::string& credential_json, const std::string& now = std::string()) {
    return last_look(credential_json, now) == "allowed";
  }

  // A vitals counter needs the signed call, which a Guard given this store
  // hands it: take and free alone cannot answer.
  std::string take(const std::string&, const std::string&, const std::string& = std::string()) override {
    return unavailable("a vitals counter needs the signed call: give this store to a Guard");
  }
  std::string free(const std::string&) override { return take(std::string(), std::string()); }

  void stop(const std::string& = std::string(), const std::string& = std::string(),
            const std::string& = std::string()) override {
    throw VouchError("stop the job at the vitals service with the owner's key: vouch revoke <card file> --vitals <url>");
  }
  std::string read() const override {
    throw VouchError(
        "the counts are at the vitals service; the owner reads them there: vouch job approve <n> --vitals <url> "
        "--card <card file>");
  }
  void approve(int64_t, const std::string&, const std::string&, const std::string& = std::string()) override {
    throw VouchError("approve the request at the vitals service: vouch job approve <n> --vitals <url> --card <card file>");
  }

  // One POST to the vitals service, for this package.
  vouch::detail::Json send(const char* path, const vouch::detail::Json& body) const { return post(path, body); }

 private:
  // Nothing came back in time: down, slow or cut off. Only such a request
  // is sent once more.
  struct NoReply : VouchError {
    explicit NoReply(const std::string& why) : VouchError(why) {}
  };

  static std::string unavailable(const std::string& why) {
    detail::Json out = detail::Json::object();
    out.set("answer", detail::Json::text("unavailable"));
    out.set("why", detail::Json::text(why));
    return out.dump();
  }

  static detail::Json object_or_null(const std::string& text) {
    if (text.empty()) return detail::Json();
    try {
      detail::Json read = detail::Json::parse(text);
      return read.is_object() ? read : detail::Json();
    } catch (const JsonError&) {
      return detail::Json();
    }
  }

  // A session proof as it goes in a request: one proof, or the list of two.
  static detail::Json proof_or_null(const std::string& text) {
    if (text.empty()) return detail::Json();
    try {
      detail::Json read = detail::Json::parse(text);
      return read.is_object() || read.is_list() ? read : detail::Json();
    } catch (const JsonError&) {
      return detail::Json();
    }
  }

  // The most seconds of waiting an answer's check counts (the core's
  // MOST_WAITED_SECONDS): two tries at the longest wait, 30 seconds.
  static constexpr int64_t kMostWaitedSeconds = 120;

  // What the vitals service said in `signed_answer`: its answer of `kind`
  // (count or look) to the very body `sent`, from this store, fresh. Throws
  // for anything else, such as an answer to another route or another body.
  // With no `now`, the time is the time now. `asked` is when the body was
  // sent: an answer that came slowly, but within this store's wait, is
  // checked as fresh when it came, `now` plus the seconds waited.
  detail::Json verified(const char* kind, const detail::Json& sent, const detail::Json& signed_answer,
                        const std::string& now, std::chrono::steady_clock::time_point asked) const {
    using detail::Json;
    int64_t waited = 0;
    if (!now.empty()) {
      const auto took = std::chrono::steady_clock::now() - asked;
      const int64_t ms = std::chrono::duration_cast<std::chrono::milliseconds>(took).count();
      waited = std::min(kMostWaitedSeconds, std::max<int64_t>(0, (ms + 999) / 1000));
    }
    if (require_post_quantum_ && mldsa_key_.empty()) {
      throw VouchError("mldsa_key_missing: the ML-DSA key of the vitals service " + vitals_ +
                       " is not known, so the second signature of its answer cannot be checked. Give the one "
                       "`vouch vitals` prints when it starts: mldsa_key. For a service on an older version, set "
                       "require_post_quantum = false");
    }
    Json ask = Json::object();
    ask.set("answer", signed_answer);
    ask.set("vitals", Json::text(vitals_));
    if (!mldsa_key_.empty()) ask.set("mldsaPublicKey", Json::text(mldsa_key_));
    ask.set("requirePostQuantum", Json::boolean(require_post_quantum_));
    ask.set("kind", Json::text(kind));
    ask.set("request", sent);
    ask.set("store", Json::text(store_id_));
    ask.set("now", Json::text(now.empty() ? detail::protocol_time(std::chrono::system_clock::now()) : now));
    ask.set("waited", Json::integer(waited));
    return detail::ask("job.countVerify", std::move(ask)).at("said");
  }

  // The core's request for one POST: where to, and its bytes.
  vouch::detail::Json request(const char* path, const detail::Json& body) const {
    using vouch::detail::Json;
    Json ask = Json::object();
    ask.set("fn", Json::text("vitalsRequest"));
    ask.set("url", Json::text(url_));
    ask.set("path", Json::text(path));
    ask.set("body", body);
    ask.set("token", Json::text_or_null(token_));
    Json at = vouch::detail::net_rule(ask);
    if (const Json* why = at.find("refusal")) throw VouchError(why->as_text());
    return at;
  }

  detail::Json post_once_more(const char* path, const detail::Json& body) const {
    try {
      return post(path, body);
    } catch (const NoReply&) {
      return post(path, body);
    }
  }

  detail::Json post(const char* path, const detail::Json& body) const {
    using vouch::detail::Json;
    const Json at = request(path, body);
    const std::string host = at.at("host").as_text();
    const auto port = static_cast<std::uint16_t>(at.at("port").as_number());
    std::string bytes = vouch::detail::net_base64_decode(at.at("bytesB64").as_text());
    vouch::detail::Answer answer;
    try {
      const vouch::detail::Deadline deadline = std::chrono::steady_clock::now() + timeout_;
      std::vector<std::string> found;
      const Json* given = at.find("addresses");
      if (given != nullptr && !given->is_null()) {
        for (const Json& address : given->as_list()) found.push_back(address.as_text());
      } else {
        found = vouch::detail::net_addresses(network_, host, port, deadline);
      }
      const vouch::detail::Watched open =
          vouch::detail::net_open(network_, found, port, host, at.at("tls").as_boolean(), deadline);
      answer = vouch::detail::net_exchange(*open.stream, bytes, "vitals", deadline);
    } catch (const std::exception& e) {
      std::fill(bytes.begin(), bytes.end(), '\0');  // they hold the count token
      throw NoReply(std::string("the vitals service could not be reached: ") + e.what());
    }
    std::fill(bytes.begin(), bytes.end(), '\0');
    if (!answer.got) throw VouchError(answer.text);
    try {
      Json reply = Json::parse(answer.text);
      if (!reply.is_object()) throw VouchError("the vitals service's answer is not a JSON object");
      return reply;
    } catch (const JsonError&) {
      throw VouchError("the vitals service's answer is not JSON");
    }
  }

  std::string url_, vitals_, store_id_, token_;
  std::chrono::milliseconds timeout_;
  Network network_;
  std::string mldsa_key_;
  bool require_post_quantum_ = true;
};

}  // namespace job

// What AgentIdentity::start_heartbeats_at can also say. New in 5.1.0.
struct HeartbeatsAtOptions {
  std::string card;   // the job card, as JSON; empty: the one the agent holds
  double every = 60;  // seconds
  std::function<void(const std::string&)> on_problem;  // hears each refusal or failed send
  Network network;    // an https address needs Network::tls
};

namespace detail {

struct JobPassAccess {
  static std::string ask(const AgentIdentity& agent, JobBeats& job, const std::string& session_id) {
    const auto rule = [](const char* fn, std::initializer_list<std::pair<const char*, Json>> members) {
      Json request = Json::object();
      for (const auto& [name, value] : members) request.set(name, value);
      return vouch::job::detail::ask(fn, std::move(request));
    };
    const Json asked = rule("job.passAsk", {{"agent", Json::text(agent.did())},
                                            {"sessionId", Json::text(session_id)},
                                            {"key", job.key},
                                            {"card", job.card},
                                            {"held", job.held},
                                            {"vitals", Json::text(job.vitals)},
                                            {"now", Json::text(heartbeat_now())}});
    const Json* input = asked.find("signingInput");
    if (input == nullptr) return asked.at("jobPass").is_object() ? asked.at("jobPass").dump() : std::string();
    Json send = Json::object();
    send.set("request", asked.at("request"));
    send.set("signature", Json::text(HeartbeatAccess::sign(agent, input->as_text())));
    send.set("card", job.card);
    // A session with an ML-DSA session key asks with both signatures.
    const Json* second = asked.at("request").find("sessionMldsaKey");
    if (second != nullptr && second->is_text()) HeartbeatAccess::add_mldsa_keys(agent, send);
    const Json sent = vouch::job::detail::ask("job.passSend", std::move(send));
    const Json answer = job.post("/job-pass", sent.at("body"));
    const Json pass =
        rule("job.passTake",
             {{"answer", answer}, {"agent", Json::text(agent.did())}, {"key", job.key}, {"card", job.card}})
            .at("jobPass");
    if (!pass.is_object()) {
      const std::vector<std::string> reasons = text_list(answer.find("reasons"));
      throw VouchError(reasons.empty() ? "its answer holds no pass for this agent" : reasons.front());
    }
    job.held = pass;
    return pass.dump();
  }

  // The card the agent works under: the first grant of the chain it holds.
  static Json card_of(const AgentIdentity& agent, const std::string& given) {
    return agent.held_chain(given).as_list().front();
  }

  // Nothing for a call under no card that a vitals service counts, and for an
  // agent whose heartbeats do not run under one.
  static std::pair<std::string, std::string> passes(const AgentIdentity& agent, const std::string& credential) {
    if (!HeartbeatBeats::find(agent.did()) || vouch::job::job_pass_context(credential).empty()) return {};
    return {agent.job_pass(), agent.session_proof(credential)};
  }
};

}  // namespace detail

inline void AgentIdentity::start_heartbeats_at(const std::string& url) const {
  start_heartbeats_at(url, HeartbeatsAtOptions());
}

inline void AgentIdentity::start_heartbeats_at(const std::string& url, const HeartbeatsAtOptions& options) const {
  auto beats = std::make_unique<detail::JobBeats>();
  beats->card = detail::JobPassAccess::card_of(*this, options.card);
  const std::string context = vouch::job::job_pass_context(beats->card.dump());
  if (context.empty()) {
    throw IdentityError("the job card is not counted at a vitals service (countedAt.vitals)");
  }
  const std::string vitals = detail::Json::parse(context).at("vitals").as_text();
  // The key the card names beside its vitals service checks the second
  // signature of that service's answers, as the card's DID names it.
  detail::Json held_ask = detail::Json::object();
  held_ask.set("card", beats->card);
  const detail::Json held = vouch::job::detail::ask("job.heldVitalsKeys", std::move(held_ask));
  std::string key;
  const detail::Json* keys = held.find("keys");
  if (keys != nullptr && keys->is_object()) {
    const detail::Json* mldsa = keys->find("mldsa");
    if (mldsa != nullptr && mldsa->is_text()) key = mldsa->as_text();
  }
  const auto store = std::make_shared<const job::VitalsJobStore>(url, vitals, vitals, std::string(),
                                                                 std::chrono::seconds(10), options.network, key);
  beats->vitals = vitals;
  beats->on_problem = options.on_problem;
  beats->post = [store](const char* path, const detail::Json& body) { return store->send(path, body); };
  const auto send = [store](const std::string& heartbeat) {
    return store->send("/heartbeat", detail::Json::parse(heartbeat, detail::kHeartbeatDepth)).dump();
  };
  detail::HeartbeatBeats::start(*this, vitals, send, options.every, options.on_problem, std::nullopt,
                                std::move(beats));
  detail::call_passes() = &detail::JobPassAccess::passes;
}

inline std::string AgentIdentity::job_pass() const {
  const std::shared_ptr<detail::HeartbeatBeats> beats = detail::HeartbeatBeats::find(did_);
  if (!beats) return std::string();
  std::string problem;
  std::function<void(const std::string&)> on_problem;
  {
    std::lock_guard<std::mutex> lock(beats->job_mutex);
    if (!beats->job || !beats->job->key.is_object()) return std::string();
    try {
      return detail::JobPassAccess::ask(*this, *beats->job, beats->session->session_id());
    } catch (const std::exception& e) {
      problem = std::string("the vitals service gave no job pass: ") + e.what();
      on_problem = beats->job->on_problem;
    }
  }
  detail::HeartbeatBeats::tell(on_problem, problem);
  return std::string();
}

inline std::string AgentIdentity::session_proof(const std::string& credential) const {
  const std::shared_ptr<detail::HeartbeatBeats> beats = detail::HeartbeatBeats::find(did_);
  if (!beats) return std::string();
  detail::Json request = detail::Json::object();
  {
    std::lock_guard<std::mutex> lock(beats->job_mutex);
    if (!beats->job || !beats->job->key.is_object()) return std::string();
    const detail::Json& key = beats->job->key;
    request.set("sessionSeed", key.at("sessionSeed"));
    // A session with an ML-DSA session key signs its proofs with both keys.
    const detail::Json* second = key.find("sessionMldsaSecretKey");
    const bool both = second != nullptr && second->is_text();
    request.set("postQuantum", detail::Json::boolean(both));
    if (both) {
      request.set("mldsaSecretKey", *second);
      request.set("mldsaPublicKey", key.at("sessionMldsaPublicKey"));
    }
  }
  request.set("call", job::detail::parsed(credential, "the credential"));
  request.set("created", detail::Json::text(detail::heartbeat_now()));
  return job::detail::ask("job.sessionProofBuild", std::move(request)).at("sessionProof").dump();
}

}  // namespace vouch

#endif  // VOUCH_JOB_VITALS_HPP
