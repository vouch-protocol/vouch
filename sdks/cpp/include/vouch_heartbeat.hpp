// Vouch Protocol C++: heartbeats (Specification §11).
//
// An agent proves every interval that it is still running and still itself,
// and a vitals service answers with a short-lived live pass that the agent
// sends with each call.
//
//   vouch::AgentIdentity agent = vouch::AgentIdentity::create();
//   vouch::Vitals vitals(vouch::AgentIdentity::create());
//   std::string live_pass = vitals.check(agent.heartbeat(vitals.did()));
//   agent.stop_heartbeats();
//
// Every rule runs in the shared Rust core, so the answers are the ones every
// other SDK gives. This header keeps the host's jobs: the clock, randomness,
// signing with the agent's key, and the timer. Heartbeats, live passes and
// answers are JSON text. Build with -pthread.
#ifndef VOUCH_HEARTBEAT_HPP
#define VOUCH_HEARTBEAT_HPP

#include <chrono>
#include <algorithm>
#include <cmath>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "vouch.hpp"
#include "vouch_job.hpp"
#include "vouch_json.hpp"
#include "vouch_trust.hpp"

namespace vouch {

// A vitals service refused a heartbeat. what() says why in plain words,
// reasons() holds the codes, answer() the service's whole answer.
class HeartbeatRefused : public VouchError {
 public:
  HeartbeatRefused(const std::string& message, std::vector<std::string> reasons, std::string answer)
      : VouchError(message), reasons_(std::move(reasons)), answer_(std::move(answer)) {}
  const std::vector<std::string>& reasons() const noexcept { return reasons_; }
  const std::string& answer() const noexcept { return answer_; }

 private:
  std::vector<std::string> reasons_;
  std::string answer_;
};

class Vitals;
class HeartbeatSession;

namespace detail {

struct HeartbeatBeats;

// The most nesting read in an answer of the core, which takes 512 levels.
constexpr int kHeartbeatDepth = 600;

inline Json heartbeat_rules(const Json& request) {
  char* err = nullptr;
  std::string out;
  try {
    out = take(vouch_heartbeat_rules(cstr(request.dump()), &err), err);
  } catch (const VouchError& e) {
    std::string said = e.what();
    const std::string prefix = "json error: ";
    if (said.compare(0, prefix.size(), prefix) == 0) said.erase(0, prefix.size());
    throw VouchError(said);
  }
  return Json::parse(out, kHeartbeatDepth);
}

inline std::string heartbeat_now() {
  const auto since = std::chrono::system_clock::now().time_since_epoch();
  return format_protocol_time(std::chrono::duration_cast<std::chrono::seconds>(since).count());
}

inline std::string new_session_uuid() {
  std::random_device random;
  uint8_t b[16];
  for (int i = 0; i < 16; i += 4) {
    const uint32_t word = random();
    for (int j = 0; j < 4; j++) b[i + j] = static_cast<uint8_t>(word >> (8 * j));
  }
  b[6] = static_cast<uint8_t>((b[6] & 0x0f) | 0x40);
  b[8] = static_cast<uint8_t>((b[8] & 0x3f) | 0x80);
  std::string out = "urn:uuid:";
  for (int i = 0; i < 16; i++) {
    if (i == 4 || i == 6 || i == 8 || i == 10) out += '-';
    char hex[3];
    std::snprintf(hex, sizeof(hex), "%02x", b[i]);
    out += hex;
  }
  return out;
}

struct HeartbeatAccess {
  static std::string multikey(const AgentIdentity& agent) {
    return vouch::multikey::encode_ed25519_public(base64_bytes(agent.public_b64_));
  }
  // The Ed25519 signature (base64) of the bytes (base64) a rule hands back.
  static std::string sign(const AgentIdentity& agent, const std::string& input) {
    if (agent.backend_) return agent.backend_(input);
    char* err = nullptr;
    return take(vouch_ed25519_sign(cstr(agent.seed_b64_), cstr(input), &err), err);
  }
};

inline std::vector<std::string> text_list(const Json* list) {
  std::vector<std::string> out;
  if (list == nullptr || list->is_null()) return out;
  try {
    for (const Json& item : list->as_list()) {
      if (item.is_text()) out.push_back(item.as_text());
    }
  } catch (const JsonError&) {
    // Not a list: no codes to give.
  }
  return out;
}

// The live pass in a service's answer (livePass) when it is an object, else "".
inline std::string live_pass_in(const Json& answer) {
  const Json* pass = answer.find("livePass");
  if (pass == nullptr) return std::string();
  try {
    pass->names();
  } catch (const JsonError&) {
    return std::string();
  }
  return pass->dump();
}

// The longest wait a timer keeps (about 30 years): a longer one would wrap
// around and fire at once.
constexpr double kLongestWait = 1e9;

inline Json json_texts(const std::vector<std::string>& texts) {
  Json list = Json::array();
  for (const std::string& t : texts) list.push(Json::text(t));
  return list;
}

inline void check_every(double every) {
  if (!(std::isfinite(every) && every > 0)) {
    throw VouchError("every must be a number of seconds above 0");
  }
}

}  // namespace detail

// One step of the canary chain: the commitment to send, and the secret shown
// (empty on the first heartbeat of a session). fresh is what keep() takes.
struct CanaryStep {
  std::string commitment;
  std::string reveal;
  std::string fresh;
};

// The agent's side of the canary chain: each heartbeat promises a fresh secret
// (its commitment) and shows the secret promised the heartbeat before. A second
// copy of the agent's key breaks the chain at once.
class CanaryChain {
 public:
  // The next step, without moving the chain. keep(fresh) once it was sent.
  CanaryStep peek() const {
    char* err = nullptr;
    std::string fresh = detail::take(vouch_canary_secret(&err), err);
    std::string commitment = detail::take(vouch_canary_commitment(detail::cstr(fresh), &err), err);
    return {std::move(commitment), pending_, std::move(fresh)};
  }
  // Keep fresh as the secret the next heartbeat shows.
  void keep(const std::string& fresh) { pending_ = fresh; }
  // Move the chain one heartbeat on.
  CanaryStep next() {
    CanaryStep step = peek();
    keep(step.fresh);
    step.fresh.clear();
    return step;
  }
  // True when the next heartbeat shows a secret.
  bool has_pending_reveal() const { return !pending_.empty(); }

 private:
  std::string pending_;
};

// One agent's heartbeat session: it makes each heartbeat, signs it with the
// agent's key and keeps the canary chain going. A signer that fails moves
// nothing: the next build() makes the same heartbeat.
class HeartbeatSession {
 public:
  // to: the vitals service's DID, or the DIDs of several (a quorum). follow:
  // the session this one follows, when it is known.
  HeartbeatSession(const AgentIdentity& agent, const std::vector<std::string>& to,
                   const std::string& follow = std::string())
      : agent_(agent) {
    detail::Json start = detail::Json::object();
    start.set("fn", detail::Json::text("agentStart"));
    start.set("did", detail::Json::text(agent.did()));
    start.set("publicKey", detail::Json::text(detail::HeartbeatAccess::multikey(agent)));
    start.set("sessionId", detail::Json::text(detail::new_session_uuid()));
    start.set("to", detail::json_texts(to));
    start.set("asText", detail::Json::boolean(true));
    if (!follow.empty()) {
      detail::Json before = detail::Json::object();
      before.set("session", detail::Json::text(follow));
      start.set("predecessor", std::move(before));
    }
    state_ = detail::heartbeat_rules(start).at("agent").as_text();
  }
  HeartbeatSession(const AgentIdentity& agent, const std::string& to, const std::string& follow = std::string())
      : HeartbeatSession(agent, std::vector<std::string>{to}, follow) {}

  std::string session_id() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return view().at("sessionId").as_text();
  }
  // The number of the next heartbeat in this session, from 0.
  int64_t interval_index() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return static_cast<int64_t>(view().at("intervalIndex").as_number());
  }

  // Record one action the agent took. The next heartbeat reports it.
  void record_action(const std::string& action) {
    detail::Json event = event_of("record");
    event.set("actions", detail::json_texts({action}));
    std::lock_guard<std::mutex> lock(mutex_);
    keep_step(std::move(event));
  }
  // Record one call the agent made, for the activity summary. The next
  // heartbeat's lastCallAt is now.
  void record_api_call(const std::string& endpoint, uint64_t tokens = 0,
                       const std::string& resource = std::string()) {
    detail::Json call = detail::Json::object();
    call.set("endpoint", detail::Json::text(endpoint));
    call.set("tokens", detail::Json::parse(std::to_string(tokens)));
    if (!resource.empty()) call.set("resource", detail::Json::text(resource));
    detail::Json calls = detail::Json::array();
    calls.push(std::move(call));
    detail::Json event = event_of("record");
    event.set("calls", std::move(calls));
    event.set("now", detail::Json::text(detail::heartbeat_now()));
    std::lock_guard<std::mutex> lock(mutex_);
    keep_step(std::move(event));
  }

  // The next heartbeat, signed. Send it to the vitals service.
  std::string build() { return build_next(false); }

  // The last heartbeat again, dated at least a second later. Send it after a
  // failed send or a lost answer.
  std::string retry() {
    std::lock_guard<std::mutex> lock(mutex_);
    detail::Json event = event_of("resend");
    event.set("now", detail::Json::text(detail::heartbeat_now()));
    return finish(run(std::move(event)));
  }

  // Start a new session that follows this one (or follow). Returns its id.
  std::string start_new_session(const std::string& follow = std::string()) {
    detail::Json event = event_of("newSession");
    event.set("sessionId", detail::Json::text(detail::new_session_uuid()));
    if (!follow.empty()) event.set("follow", detail::Json::text(follow));
    std::lock_guard<std::mutex> lock(mutex_);
    keep_step(std::move(event));
    chain_ = CanaryChain();
    return view().at("sessionId").as_text();
  }

  // A vitals service accepted a heartbeat of session_id.
  void confirm(const std::string& session_id) {
    detail::Json event = event_of("confirm");
    event.set("sessionId", detail::Json::text(session_id));
    std::lock_guard<std::mutex> lock(mutex_);
    keep_step(std::move(event));
  }

  // Refuse other vitals services than this session's.
  void check_to(const std::vector<std::string>& to) const {
    detail::Json event = event_of("to");
    event.set("to", detail::json_texts(to));
    std::lock_guard<std::mutex> lock(mutex_);
    run(std::move(event));
  }

 private:
  friend struct detail::HeartbeatAccess;
  friend class AgentIdentity;
  friend struct detail::HeartbeatBeats;

  // With end, the session's last heartbeat.
  std::string build_next(bool end) {
    std::lock_guard<std::mutex> lock(mutex_);
    const CanaryStep step = chain_.peek();
    detail::Json event = event_of("build");
    event.set("now", detail::Json::text(detail::heartbeat_now()));
    event.set("commitment", detail::Json::text(step.commitment));
    event.set("reveal", detail::Json::text_or_null(step.reveal));
    if (end) event.set("end", detail::Json::boolean(true));
    std::string heartbeat = finish(run(std::move(event)));
    chain_.keep(step.fresh);
    return heartbeat;
  }

  // Give a session that opens under a job card its key, before its first
  // heartbeat is built. `key` is the last one, and becomes the session's.
  void key_for(const detail::Json& card, detail::Json& key) {
    std::lock_guard<std::mutex> lock(mutex_);
    detail::Json request = detail::Json::object();
    request.set("agent", detail::Json::text(state_));
    request.set("card", card);
    request.set("last", key);
    const detail::Json made = job::detail::ask("job.sessionKeyFor", std::move(request));
    if (made.at("event").is_null()) return;
    keep_step(made.at("event"));
    key = made.at("key");
  }

  struct Read {
    std::string outcome;
    bool resend;
    std::string problem;
  };

  // What the timer does about the service's answer to the heartbeat sent
  // last, decided by the core.
  Read read_answer(const std::string& answer) {
    detail::Json event = event_of("answer");
    event.set("answer", detail::Json::parse(answer, detail::kHeartbeatDepth));
    event.set("newSessionId", detail::Json::text(detail::new_session_uuid()));
    std::lock_guard<std::mutex> lock(mutex_);
    const detail::Json out = keep_step(std::move(event));
    Read read{out.at("outcome").as_text(), out.at("resend").as_boolean(),
              out.at("problem").as_text_or_empty()};
    if (read.outcome == "newSession") chain_ = CanaryChain();
    return read;
  }

  static detail::Json event_of(const char* type) {
    detail::Json event = detail::Json::object();
    event.set("type", detail::Json::text(type));
    return event;
  }
  detail::Json view() const { return detail::Json::parse(state_, detail::kHeartbeatDepth); }
  detail::Json run(detail::Json event) const { return step_of(state_, std::move(event)); }
  static detail::Json step_of(const std::string& state, detail::Json event) {
    detail::Json request = detail::Json::object();
    request.set("fn", detail::Json::text("agentStep"));
    request.set("agent", detail::Json::text(state));
    request.set("event", std::move(event));
    return detail::heartbeat_rules(request);
  }
  detail::Json keep_step(detail::Json event) {
    detail::Json out = run(std::move(event));
    state_ = out.at("agent").as_text();
    return out;
  }
  // Sign the heartbeat a step made, and keep the state only once that worked.
  std::string finish(const detail::Json& out) {
    const detail::Json* sign = out.find("sign");
    if (sign == nullptr || sign->is_null()) throw VouchError("no heartbeat waits for a signature");
    detail::Json event = event_of("signed");
    event.set("signature", detail::Json::text(detail::HeartbeatAccess::sign(
                               agent_, sign->at("signingInput").as_text())));
    const detail::Json done = step_of(out.at("agent").as_text(), std::move(event));
    state_ = done.at("agent").as_text();
    return done.at("request").dump();
  }

  AgentIdentity agent_;
  std::string state_;
  CanaryChain chain_;
  mutable std::mutex mutex_;
};

// A vitals service: it checks heartbeats and signs live passes with its own
// identity. It never gives a live pass to a heartbeat from its own DID or its
// own key, so an agent cannot vouch for itself. Copies share one service.
class Vitals {
 public:
  struct Options {
    // The heartbeat interval in seconds (60 by default).
    std::optional<double> every;
    // Other settings as a JSON object, by name: maxMissed,
    // livePassValidity, sessionLineage, agents and the rest.
    std::string settings = "{}";
  };

  explicit Vitals(const AgentIdentity& identity) : Vitals(identity, Options()) {}
  Vitals(const AgentIdentity& identity, const Options& options) {
    detail::Json settings = detail::Json::parse(options.settings, detail::kHeartbeatDepth);
    for (const char* own : {"did", "ownKey", "refuseOwn", "verificationMethod"}) {
      if (settings.find(own) != nullptr) {
        throw VouchError(std::string("a vitals service takes ") + own + " from its identity: leave it out");
      }
    }
    if (options.every) {
      detail::check_every(*options.every);
      settings.set("interval", detail::Json::number(*options.every));
    }
    if (settings.find("requireAudience") == nullptr) {
      settings.set("requireAudience", detail::Json::boolean(true));
    }
    settings.set("did", detail::Json::text(identity.did()));
    settings.set("ownKey", detail::Json::text(detail::HeartbeatAccess::multikey(identity)));
    settings.set("refuseOwn", detail::Json::boolean(true));
    detail::Json start = detail::Json::object();
    start.set("fn", detail::Json::text("vitalsStart"));
    start.set("settings", std::move(settings));
    start.set("now", detail::Json::text(detail::heartbeat_now()));
    start.set("asText", detail::Json::boolean(true));
    held_ = std::make_shared<Held>(identity, detail::heartbeat_rules(start).at("vitals").as_text());
  }

  // The service's DID: what agents name in agent.heartbeat(to).
  const std::string& did() const { return held_->identity.did(); }

  // The service's answer to one heartbeat: {"ok": true, "livePass": <signed>}
  // or {"ok": false, "reasons": [...], "words": ...}.
  std::string answer(const std::string& heartbeat) const {
    detail::Json event = event_of("heartbeat");
    event.set("request", detail::Json::text(heartbeat));
    detail::Json answer = step(std::move(event));
    const detail::Json* sign = answer.find("sign");
    const bool passed = answer.at("ok").as_boolean() && sign != nullptr && !sign->is_null();
    std::string signature;
    if (passed) {
      signature = detail::HeartbeatAccess::sign(held_->identity, sign->at("signingInput").as_text());
    }
    detail::Json out = detail::Json::object();
    for (const std::string& name : answer.names()) {
      if (name != "sign") out.set(name, answer.at(name));
    }
    if (passed) {
      detail::Json signed_event = event_of("signed");
      signed_event.set("livePass", answer.at("livePass"));
      signed_event.set("proof", sign->at("proof"));
      signed_event.set("signature", detail::Json::text(signature));
      out.set("livePass", step(std::move(signed_event)).at("livePass"));
    }
    return out.dump();
  }

  // Check one heartbeat and give back the signed live pass. Throws
  // HeartbeatRefused, which says why.
  std::string check(const std::string& heartbeat) const {
    const std::string text = answer(heartbeat);
    const detail::Json said = detail::Json::parse(text, detail::kHeartbeatDepth);
    if (accepted(said)) return said.at("livePass").dump();
    throw refused(said, text);
  }

  // Take a newer authority state about an agent. Says whether it was kept, and why.
  std::pair<bool, std::string> push_authority_state(const std::string& state) const {
    detail::Json event = event_of("authorityState");
    event.set("state", detail::Json::parse(state, detail::kHeartbeatDepth));
    const detail::Json out = step(std::move(event));
    const detail::Json* reason = out.find("reason");
    return {out.at("kept").as_boolean(), reason ? reason->as_text_or_empty() : std::string()};
  }

  // The operator's reset of one session. True when it was latched.
  bool reset_session(const std::string& agent_did, const std::string& session_id) const {
    detail::Json event = about("reset", agent_did);
    event.set("sessionId", detail::Json::text(session_id));
    const detail::Json out = step(std::move(event));
    const detail::Json* was = out.find("wasLatched");
    return was != nullptr && was->as_boolean();
  }

  // The operator's reset after an agent rotated its key (an Ed25519
  // multikey). True when the agent was frozen.
  bool rotate_agent_key(const std::string& agent_did, const std::string& new_key) const {
    detail::Json event = about("reset", agent_did);
    event.set("newKey", detail::Json::text(new_key));
    const detail::Json out = step(std::move(event));
    if (const detail::Json* error = out.find("error")) throw VouchError(error->as_text());
    const detail::Json* was = out.find("wasFrozen");
    return was != nullptr && was->as_boolean();
  }

  // The operator's reset of the authority records kept for an agent (of one
  // issuer, or all). Says how many went.
  int reset_authority(const std::string& agent_did, const std::string& issuer = std::string()) const {
    detail::Json event = about("reset", agent_did);
    event.set("authorityIssuer", detail::Json::text(issuer.empty() ? "*" : issuer));
    return static_cast<int>(step(std::move(event)).at("dropped").as_number());
  }

  // What the service keeps of one session as JSON, or "" for none.
  std::string session_state(const std::string& agent_did, const std::string& session_id) const {
    detail::Json event = about("session", agent_did);
    event.set("sessionId", detail::Json::text(session_id));
    const detail::Json out = step(std::move(event));
    const detail::Json* session = out.find("session");
    return session == nullptr || session->is_null() ? std::string() : session->dump();
  }

  // The sessions the service keeps.
  std::vector<std::string> known_sessions() const {
    const detail::Json out = step(event_of("sessions"));
    return detail::text_list(out.find("sessions"));
  }

  // An agent's lineage records: its chain head, frozen keys and proofs.
  std::string lineage(const std::string& agent_did) const {
    return step(about("lineage", agent_did)).dump();
  }

 private:
  friend struct detail::HeartbeatBeats;

  struct Held {
    Held(const AgentIdentity& identity, std::string state) : identity(identity), state(std::move(state)) {}
    AgentIdentity identity;
    std::string state;
    std::mutex mutex;
  };

  static bool accepted(const detail::Json& said) {
    const detail::Json* ok = said.find("ok");
    return ok != nullptr && ok->dump() == "true" && !detail::live_pass_in(said).empty();
  }
  static HeartbeatRefused refused(const detail::Json& said, const std::string& text) {
    const detail::Json* words = said.find("words");
    return HeartbeatRefused(words != nullptr && words->is_text()
                                ? words->as_text()
                                : "The vitals service refused this heartbeat.",
                            detail::text_list(said.find("reasons")), text);
  }
  static detail::Json event_of(const char* type) {
    detail::Json event = detail::Json::object();
    event.set("type", detail::Json::text(type));
    return event;
  }
  static detail::Json about(const char* type, const std::string& agent_did) {
    detail::Json event = event_of(type);
    event.set("did", detail::Json::text(agent_did));
    return event;
  }
  detail::Json step(detail::Json event) const {
    std::lock_guard<std::mutex> lock(held_->mutex);
    detail::Json request = detail::Json::object();
    request.set("fn", detail::Json::text("vitalsStep"));
    request.set("vitals", detail::Json::text(held_->state));
    request.set("now", detail::Json::text(detail::heartbeat_now()));
    request.set("event", std::move(event));
    const detail::Json out = detail::heartbeat_rules(request);
    held_->state = out.at("vitals").as_text();
    return out.at("answer");
  }

  std::shared_ptr<Held> held_;
};

namespace detail {

// What the heartbeats keep for the job card they run under, in memory only.
struct JobBeats {
  Json card;
  std::string vitals;
  std::function<Json(const char* path, const Json& body)> post;
  std::function<void(const std::string&)> on_problem;
  Json key;   // the session's key, as job.sessionKeyFor gives it
  Json held;  // the latest job pass
};

// The heartbeats of one agent DID in this program. Internal.
struct HeartbeatBeats {
  using Send = std::function<std::string(const std::string&)>;
  using OnProblem = std::function<void(const std::string&)>;

  explicit HeartbeatBeats(std::shared_ptr<HeartbeatSession> session) : session(std::move(session)) {}

  std::shared_ptr<HeartbeatSession> session;
  std::mutex mutex;  // guards what follows
  std::condition_variable changed;
  std::string live_pass;
  bool timed = false;
  bool stopped = false;
  bool finished = false;
  std::thread::id timer;
  std::atomic<bool> resending{false};  // the next beat sends the last one again
  std::mutex job_mutex;  // guards job; taken before the session's own lock
  std::unique_ptr<JobBeats> job;

  struct Table {
    std::mutex mutex;
    std::map<std::string, std::shared_ptr<HeartbeatBeats>> by_did;
    // The last session of each DID whose heartbeats were stopped.
    std::map<std::string, std::string> ended;
    // The key of each of those that had one.
    std::map<std::string, Json> ended_keys;
  };
  // Never destroyed, so a timer still running at exit finds it.
  static Table& table() {
    static Table* all = new Table();
    return *all;
  }

  static std::shared_ptr<HeartbeatBeats> of(const AgentIdentity& agent, const std::vector<std::string>& to) {
    Table& all = table();
    std::lock_guard<std::mutex> lock(all.mutex);
    auto found = all.by_did.find(agent.did());
    if (found != all.by_did.end()) {
      found->second->session->check_to(to);
      return found->second;
    }
    auto session = std::make_shared<HeartbeatSession>(agent, to, all.ended[agent.did()]);
    auto beats = std::make_shared<HeartbeatBeats>(std::move(session));
    all.by_did.emplace(agent.did(), beats);
    return beats;
  }

  static std::shared_ptr<HeartbeatBeats> find(const std::string& did) {
    Table& all = table();
    std::lock_guard<std::mutex> lock(all.mutex);
    auto found = all.by_did.find(did);
    return found == all.by_did.end() ? nullptr : found->second;
  }

  // One beat: build (or resend), send, and read the answer. Returns what went
  // wrong in plain words, or "".
  std::string beat(const Send& send, bool& resend) {
    std::string heartbeat;
    std::string answer;
    try {
      if (!resend) {
        std::lock_guard<std::mutex> lock(job_mutex);
        if (job) session->key_for(job->card, job->key);
      }
      heartbeat = resend ? session->retry() : session->build();
    } catch (const std::exception& e) {
      return e.what();
    } catch (...) {
      return "the heartbeat could not be made";
    }
    try {
      answer = send(heartbeat);
    } catch (const std::exception& e) {
      resend = true;
      return std::string("the heartbeat was not delivered: ") + e.what();
    } catch (...) {
      resend = true;
      return "the heartbeat was not delivered";
    }
    try {
      // Until the answer is read as accepted, the next beat sends this one again.
      resend = true;
      const HeartbeatSession::Read read = session->read_answer(answer);
      resend = read.resend;
      if (read.outcome != "pass") return read.problem;
      const detail::Json said = detail::Json::parse(answer, detail::kHeartbeatDepth);
      const std::string pass = live_pass_in(said);
      if (pass.empty()) return "the answer carries no live pass";
      std::lock_guard<std::mutex> lock(mutex);
      live_pass = pass;
      return std::string();
    } catch (const std::exception& e) {
      return e.what();
    } catch (...) {
      return "the vitals service's answer could not be read";
    }
  }

  static void tell(const OnProblem& on_problem, const std::string& problem) {
    if (problem.empty() || !on_problem) return;
    try {
      on_problem(problem);
    } catch (...) {
      // A failing handler must not stop the heartbeats.
    }
  }

  static void start(const AgentIdentity& agent, const std::string& did, Send send, double every,
                    OnProblem on_problem, std::unique_ptr<JobBeats> job = nullptr) {
    detail::check_every(every);
    std::shared_ptr<HeartbeatBeats> beats = of(agent, {did});
    {
      std::lock_guard<std::mutex> lock(beats->mutex);
      if (beats->timed) throw VouchError("This agent's heartbeats already run on a timer");
      beats->timed = true;
      // The first beat runs here: a handler that stops the heartbeats from it
      // must not wait for this very call.
      beats->timer = std::this_thread::get_id();
    }
    if (job) {
      {
        std::lock_guard<std::mutex> lock(table().mutex);
        job->key = table().ended_keys[agent.did()];
      }
      std::lock_guard<std::mutex> lock(beats->job_mutex);
      beats->job = std::move(job);
    }
    bool resend = false;
    tell(on_problem, beats->beat(send, resend));
    beats->resending = resend;
    const auto wait = std::chrono::duration<double>(std::min(every, kLongestWait));
    std::lock_guard<std::mutex> lock(beats->mutex);
    if (beats->stopped) {
      beats->finished = true;
      beats->changed.notify_all();
      return;
    }
    std::thread thread;
    try {
      thread = std::thread([beats, send, on_problem, wait, resend]() mutable {
        std::unique_lock<std::mutex> held(beats->mutex);
        while (!beats->changed.wait_for(held, wait, [&] { return beats->stopped; })) {
          held.unlock();
          tell(on_problem, beats->beat(send, resend));
    beats->resending = resend;
          held.lock();
        }
        beats->finished = true;
        beats->changed.notify_all();
      });
    } catch (...) {
      // No thread: no timer runs, so the agent may start one again.
      beats->timed = false;
      throw VouchError("cannot start the heartbeat thread");
    }
    beats->timer = thread.get_id();
    thread.detach();
  }

  static void stop(const std::string& did) {
    std::shared_ptr<HeartbeatBeats> beats;
    Table& all = table();
    {
      std::lock_guard<std::mutex> lock(all.mutex);
      auto found = all.by_did.find(did);
      if (found == all.by_did.end()) return;
      beats = found->second;
      all.by_did.erase(found);
    }
    {
      std::unique_lock<std::mutex> lock(beats->mutex);
      beats->stopped = true;
      beats->changed.notify_all();
      // Wait for a beat in flight, unless this call comes from the timer.
      if (beats->timed && beats->timer != std::this_thread::get_id()) {
        beats->changed.wait(lock, [&] { return beats->finished; });
      }
    }
    const std::string last = beats->session->session_id();
    Json key;
    {
      std::lock_guard<std::mutex> lock(beats->job_mutex);
      if (beats->job && beats->job->key.is_object() && beats->job->key.at("sessionId").as_text() == last) {
        key = beats->job->key;
        try {
          // The session's signed last heartbeat, best effort: without it the
          // session lapses as before.
          if (beats->session->interval_index() > 0 && !beats->resending) {
            beats->job->post("/heartbeat", Json::parse(beats->session->build_next(true), kHeartbeatDepth));
          }
        } catch (const std::exception&) {
        }
      }
      beats->job.reset();
    }
    std::lock_guard<std::mutex> lock(all.mutex);
    all.ended[did] = last;
    if (!key.is_null()) all.ended_keys[did] = key;
  }
};

}  // namespace detail

inline std::string AgentIdentity::heartbeat(const std::string& to, bool retry) const {
  return heartbeat_to({to}, retry);
}

inline std::string AgentIdentity::heartbeat_to(const std::vector<std::string>& to, bool retry) const {
  std::shared_ptr<detail::HeartbeatBeats> beats = detail::HeartbeatBeats::of(*this, to);
  {
    std::lock_guard<std::mutex> lock(beats->mutex);
    if (beats->timed) {
      throw VouchError(
          "This agent's heartbeats run on a timer. Read agent.live_pass(), or call "
          "agent.stop_heartbeats() first.");
    }
  }
  return retry ? beats->session->retry() : beats->session->build();
}

inline void AgentIdentity::start_heartbeats(const Vitals& vitals, double every,
                                    std::function<void(const std::string&)> on_problem) const {
  const Vitals service = vitals;
  detail::HeartbeatBeats::start(
      *this, service.did(), [service](const std::string& hb) { return service.answer(hb); }, every,
      std::move(on_problem));
}

inline void AgentIdentity::start_heartbeats(const std::string& did,
                                    std::function<std::string(const std::string&)> send, double every,
                                    std::function<void(const std::string&)> on_problem) const {
  if (!send) throw VouchError("start_heartbeats needs a function that sends");
  detail::HeartbeatBeats::start(*this, did, std::move(send), every, std::move(on_problem));
}

inline void AgentIdentity::stop_heartbeats() const { detail::HeartbeatBeats::stop(did_); }

inline std::string AgentIdentity::live_pass() const {
  std::shared_ptr<detail::HeartbeatBeats> beats = detail::HeartbeatBeats::find(did_);
  if (!beats) return std::string();
  std::string pass;
  {
    std::lock_guard<std::mutex> lock(beats->mutex);
    pass = beats->live_pass;
  }
  if (pass.empty()) return pass;
  try {
    const detail::Json read = detail::Json::parse(pass, detail::kHeartbeatDepth);
    const int64_t until = parse_protocol_time(read.at("validUntil").as_text()).epoch_seconds;
    if (until > parse_protocol_time(detail::heartbeat_now()).epoch_seconds) return pass;
  } catch (const std::exception&) {
    // A pass that cannot be read is no pass.
  }
  return std::string();
}

}  // namespace vouch

#endif  // VOUCH_HEARTBEAT_HPP
