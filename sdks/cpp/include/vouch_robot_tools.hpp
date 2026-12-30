// The Vouch Protocol guard for a robot's tools (Gemini Robotics-ER 2 function
// calls), header only, C++17.
//
// Gemini Robotics-ER 2 plans a task and asks for robot tools with function
// calls. RobotTools sits between that call and the hardware. It checks each
// call in the Vouch Protocol core (no emergency stop, a fresh heartbeat, a
// grant that covers the tool and still holds, the point inside the signed
// work area, force and speed inside the signed limits, the call rate, a
// person's signed approval when the tool needs one) and runs the tool only
// when every check passes. A refused call never reaches the hardware: the
// model gets the refusal in plain words, so it can plan another step. Every
// decision goes into a hash-chained audit trail.
//
// Every grant, signed call, approval and hand-over carries two proofs,
// Ed25519 and ML-DSA-44, and both must hold, so each trusted key is a pin with
// both public keys: {"ed25519": key, "mldsa": "u..." Multikey}.
// post_quantum = false is the opt-out, and it is logged. An emergency stop
// counts with its Ed25519 proof alone.
//
//   vouch::robotics::RobotToolsOptions options;
//   options.mldsa_secret_b64 = robot_mldsa_secret_b64;
//   options.mldsa_public_b64 = robot_mldsa_public_b64;
//   vouch::robotics::RobotTools tools(std::move(list), robot_did, robot_seed_b64, grant, trust, options);
//   vouch::Json response = tools.call("move_arm", arguments, call_id);
//
// Vouch Protocol is the permission and record layer. It is not collision
// avoidance and not a safety-rated controller: keep the robot's own
// emergency stop, limits and safety controller in place.

#ifndef VOUCH_ROBOT_TOOLS_HPP
#define VOUCH_ROBOT_TOOLS_HPP

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdint>
#include <ctime>
#include <deque>
#include <functional>
#include <iostream>
#include <locale>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "vouch.hpp"
#include "vouch_json.hpp"
#include "vouch_replay.hpp"

namespace vouch {

using detail::Json;

namespace robotics {

// What a tool function gets: the arguments it runs with (read and checked,
// defaults filled in), the function call id and, for a hand-off tool, the
// signed order to hand the robot's own controller with the instruction (see
// check_motor_command). The order is null for any other tool.
struct RobotCall {
  Json arguments;
  std::string call_id;
  Json order;
};

// One robot tool: how its arguments map to the physical checks, and the
// function that drives the hardware.
//
// spec is {"name", "parameters": {name: "number" | "integer" | "boolean" |
// "string" | anything else for plain JSON}, "defaults"?: {name: value},
// "robotTool"?: {"position"?: [x, y, z names], "force"?, "speed"?, "zone"?,
// "needsApproval"?, "imagePoints"?, "instruction"?}}. A force or speed is an
// argument name, a fixed number, or a list of argument names whose vector size
// is checked. Left out, x, y, z, force_n, speed_mps and zone are read by name.
// run gives the tool's result; when it throws, the call failed.
struct RobotTool {
  Json spec;
  std::function<Json(const RobotCall&)> run;
};

// Where a tool's image points are in the world: the point [x, y, z] in meters,
// and the force and speed the move needs, when the resolver knows them.
struct RobotWorld {
  std::vector<double> point;
  std::optional<double> force_n;
  std::optional<double> speed_mps;
};

// One call waiting for a person's approval. The person signs a physical-action
// approval for action_id and robot_did (build_action_approval), and the approve
// function returns it.
struct RobotApprovalRequest {
  std::string tool;
  Json arguments;
  std::string action_id;
  std::string robot_did;
  std::string call_id;
  std::string expires;
  // The place in meters the image points were turned into (null when none).
  Json world;
};

// What a guard can also be given. Every function the guard calls may throw: a
// failure counts against the call.
struct RobotToolsOptions {
  // The robot's position [x, y, z] in meters, for a tool with no point.
  std::function<std::vector<double>()> where;
  // Whether a person is near. No answer counts as a person near.
  std::function<std::optional<bool>()> near_humans;
  // The zone the robot is in.
  std::function<std::optional<std::string>()> zone;
  // Turns a tool's image points into meters. No answer is no real place.
  std::function<std::optional<RobotWorld>(const std::string& tool, const Json& arguments)> resolve;
  // Asks a person and returns the signed approvals (one, or a list), or null.
  std::function<Json(const RobotApprovalRequest&)> approve;
  // The DIDs of the people who may approve, each mapped to its pin,
  // {"ed25519": key, "mldsa": Multikey}.
  Json approvers;
  // How many of them must approve (0 is the default, 1).
  int threshold = 0;
  // How long to wait for a person (0 is the default, 60 seconds; at most
  // 300 seconds, how long the robot's signed call holds).
  std::chrono::milliseconds approval_timeout{0};
  // The emergency stops seen so far (a list).
  std::function<Json()> stops;
  // The DIDs that may stop this robot, each mapped to its pin. A stop counts
  // with its Ed25519 proof alone.
  Json stop_authorities;
  // The fleets this robot answers to.
  std::optional<std::vector<std::string>> fleet;
  // Fetches a signed status list by its URL (null when it has none).
  std::function<Json(const std::string& url)> status_lists;
  // The robot's latest signed heartbeat (null when it has none).
  std::function<Json()> heartbeat;
  // The DIDs of robots that may message this one, each mapped to its pin.
  Json peers;
  // Keeps the messages already read (in memory when not given).
  std::shared_ptr<ReplayStore> peer_replay_store;
  // How long the same call, sent again, is not run again.
  std::chrono::milliseconds repeat_window{0};
  // The time now (the system clock when not given).
  std::function<std::chrono::system_clock::time_point()> clock;
  // Gets each line of the audit trail (without the newline) as it is written,
  // before the tool runs, to keep the trail in a file or send it away. When it
  // throws, the line is not kept and the record fails: an allowed call is
  // refused and the robot does not move, and a peer message is refused. It
  // must not call back into the guard.
  std::function<void(const std::string& line)> on_record;
  // The robot's ML-DSA-44 key pair in standard base64 (vouch::generate_mldsa
  // makes one). The robot signs its calls and hand-overs with it beside its
  // Ed25519 seed. The guard wipes its copy of the secret when it is destroyed.
  std::string mldsa_secret_b64;
  std::string mldsa_public_b64;
  // Both proofs, Ed25519 and ML-DSA. False is the opt-out, and it is logged:
  // the robot signs with its Ed25519 key alone, and a signer pinned by its
  // Ed25519 key alone is accepted. A pinned ML-DSA key still needs its proof.
  bool post_quantum = true;
};

namespace robot_detail {

inline bool seed_text_ok(const std::string& seed) {
  static const std::string letters =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  if (seed.size() != 44 || seed[43] != '=') return false;
  return seed.find_first_not_of(letters) == 43;
}

inline bool base64_text_ok(const std::string& value) {
  static const std::string letters =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";
  return value.find_first_not_of(letters) == std::string::npos;
}

// An ML-DSA key pair is given whole or not at all, in base64 letters.
inline void check_mldsa_pair(const std::string& secret_b64, const std::string& public_b64) {
  if (secret_b64.empty() != public_b64.empty() || !base64_text_ok(secret_b64) || !base64_text_ok(public_b64)) {
    throw VouchError("give the ML-DSA secret key and public key together, each in standard base64");
  }
}

// Logs the sentence the core gives about an opt-out, when it gives one.
inline void log_warning(const Json& answer) {
  const Json* words = answer.is_object() ? answer.find("warning") : nullptr;
  if (words != nullptr && words->is_text()) std::clog << words->as_text() << std::endl;
}

// A text that holds a key, written over with zero bytes when it goes. The
// writes are volatile, so the compiler cannot remove them.
struct Secret {
  std::string text;
  ~Secret() {
    volatile char* bytes = text.data();
    for (size_t i = 0; i < text.size(); i++) bytes[i] = '\0';
  }
};

inline Json run_rules(const std::string& text) {
  char* err = nullptr;
  return Json::parse(detail::take(vouch_robot_tools_rules(detail::cstr(text), &err), err));
}

// Runs one robot-tools rule of the core that signs nothing, and reads the answer.
inline Json rules(const Json& request) { return run_rules(request.dump()); }

// Runs a rule that signs: check, signedRecord, readPeer, peerMessage and
// issueGrant. The request gets the member who: {"did", "seed"} and, when
// given, "mldsaSecretKey" and "mldsaPublicKey". The seed and the ML-DSA keys
// (base64 letters, see seed_text_ok and check_mldsa_pair) are written straight
// into the request text, which is made at its full size once and written over
// after use, so no JSON value or outgrown buffer keeps a copy.
inline Json signing_rules(const Json& request, const char* who, const std::string& did,
                          const std::string& seed_b64, const std::string& mldsa_secret_b64 = std::string(),
                          const std::string& mldsa_public_b64 = std::string()) {
  const std::string head = std::string("{\"") + who + "\":{\"did\":" + Json::text(did).dump() + ",\"seed\":\"";
  const std::string secret_name = "\",\"mldsaSecretKey\":\"";
  const std::string public_name = "\",\"mldsaPublicKey\":\"";
  const std::string tail = "\"}," + request.dump().substr(1);  // a request is never empty
  const bool both = !mldsa_secret_b64.empty();
  Secret body;
  body.text.reserve(head.size() + seed_b64.size() + tail.size() +
                    (both ? secret_name.size() + mldsa_secret_b64.size() + public_name.size() + mldsa_public_b64.size()
                          : 0));
  body.text += head;
  body.text += seed_b64;
  if (both) {
    body.text += secret_name;
    body.text += mldsa_secret_b64;
    body.text += public_name;
    body.text += mldsa_public_b64;
  }
  body.text += tail;
  return run_rules(body.text);
}

inline const Json* member(const Json& value, const std::string& name) {
  return value.is_object() ? value.find(name) : nullptr;
}

inline Json get(const Json& value, const std::string& name) {
  const Json* found = robot_detail::member(value, name);
  return found == nullptr ? Json() : *found;
}

inline bool is_true(const Json& value, const std::string& name) {
  const Json* found = robot_detail::member(value, name);
  return found != nullptr && found->is_boolean() && found->as_boolean();
}

inline std::string text(const Json& value, const std::string& name) {
  const Json* found = robot_detail::member(value, name);
  return found != nullptr && found->is_text() ? found->as_text() : std::string();
}

inline bool is(const Json& value, const std::string& name, const std::string& expected) {
  const Json* found = robot_detail::member(value, name);
  return found != nullptr && found->is_text() && found->as_text() == expected;
}

// A number as JSON: one that is not finite is null.
inline Json finite(double value) { return std::isfinite(value) ? Json::number(value) : Json(); }

// A position as JSON: a number that is not finite is null.
inline Json finite_list(const std::vector<double>& point) {
  Json out = Json::array();
  for (double v : point) out.push(robot_detail::finite(v));
  return out;
}

inline Json text_list(const std::vector<std::string>& texts) {
  Json out = Json::array();
  for (const auto& t : texts) out.push(Json::text(t));
  return out;
}

// A number's digits read as a double, or nothing when they do not fit one.
inline std::optional<double> read_double(const std::string& digits) {
  std::istringstream in(digits);
  in.imbue(std::locale::classic());
  double value = 0;
  if (!(in >> value) || !std::isfinite(value)) return std::nullopt;
  return value;
}

// v as the core takes it: a number past what a double holds is null, and a
// whole number past 64 bits is read as a float (the core takes no whole number
// it cannot hold exactly).
inline Json plain(const Json& v) {
  if (v.is_number()) {
    const std::string& digits = v.number_text();
    if (digits.find_first_of(".eE") == std::string::npos) {
      const char* first = digits.data();
      const char* last = first + digits.size();
      int64_t signed_value = 0;
      uint64_t unsigned_value = 0;
      if (std::from_chars(first, last, signed_value).ec == std::errc()) return v;
      if (std::from_chars(first, last, unsigned_value).ec == std::errc()) return v;
      const auto value = read_double(digits);
      return value ? Json::number(*value) : Json();
    }
    return read_double(digits) ? v : Json();
  }
  if (v.is_list()) {
    Json out = Json::array();
    for (const Json& item : v.as_list()) out.push(robot_detail::plain(item));
    return out;
  }
  if (v.is_object()) {
    Json out = Json::object();
    for (const std::string& name : v.names()) out.set(name, robot_detail::plain(v.at(name)));
    return out;
  }
  return v;
}

inline int64_t unix_ms(std::chrono::system_clock::time_point at) {
  return std::chrono::duration_cast<std::chrono::milliseconds>(at.time_since_epoch()).count();
}

// The offset from UTC of the local time zone at that moment, for the grant's
// local time windows.
inline int64_t utc_offset_minutes(std::chrono::system_clock::time_point at) {
  const std::time_t t = std::chrono::system_clock::to_time_t(at);
  std::tm local{};
#if defined(_WIN32)
  localtime_s(&local, &t);
  return static_cast<int64_t>(_mkgmtime(&local) - t) / 60;
#else
  localtime_r(&t, &local);
  return static_cast<int64_t>(local.tm_gmtoff) / 60;
#endif
}

inline Json seconds(std::chrono::milliseconds span) {
  return Json::number(static_cast<double>(span.count()) / 1000.0);
}

inline Json error_answer(Json words) {
  Json out = Json::object();
  out.set("error", std::move(words));
  return out;
}

}  // namespace robot_detail

// The guarded tools. Build them with the robot's DID and its Ed25519 seed
// (standard base64), its ML-DSA key pair in the options (both sign each call
// under the grant), the robot's grant (a RobotToolGrant), and trust: the DIDs
// of the operators whose grants the robot accepts, each mapped to its pin,
// {"ed25519": key, "mldsa": Multikey}. A guard that cannot be built throws
// VouchError, saying what to fix.
class RobotTools {
 public:
  RobotTools(std::vector<RobotTool> tools, std::string robot_did, std::string robot_seed_b64,
             Json grant, Json trust, RobotToolsOptions options = {})
      : robot_did_(std::move(robot_did)),
        seed_{std::move(robot_seed_b64)},
        grant_(std::move(grant)),
        trust_(std::move(trust)),
        options_(std::move(options)),
        mldsa_secret_{std::move(options_.mldsa_secret_b64)} {
    namespace rd = robot_detail;
    if (!rd::seed_text_ok(seed_.text)) {
      throw VouchError("robot_seed_b64 must be the robot's Ed25519 seed: 32 bytes in standard base64");
    }
    options_.mldsa_secret_b64.clear();
    rd::check_mldsa_pair(mldsa_secret_.text, options_.mldsa_public_b64);
    if (!options_.post_quantum) {
      // The opt-out signs with the Ed25519 key alone, so the secret is not kept.
      rd::Secret unused{std::move(mldsa_secret_.text)};
      mldsa_secret_.text.clear();
      options_.mldsa_public_b64.clear();
    }
    Json specs = Json::array();
    for (const RobotTool& tool : tools) {
      if (!tool.run) {
        throw VouchError("each tool needs a run function");
      }
      specs.push(tool.spec);
    }
    Json request = Json::object();
    request.set("fn", Json::text("start"));
    Json robot = Json::object();
    robot.set("did", Json::text(robot_did_));
    if (!options_.mldsa_public_b64.empty()) robot.set("mldsaPublicKey", Json::text(options_.mldsa_public_b64));
    request.set("robot", robot);
    request.set("postQuantum", Json::boolean(options_.post_quantum));
    request.set("grant", grant_);
    request.set("trust", trust_);
    request.set("tools", specs);
    request.set("where", Json::boolean(static_cast<bool>(options_.where)));
    request.set("approve", Json::boolean(static_cast<bool>(options_.approve)));
    request.set("stops", Json::boolean(static_cast<bool>(options_.stops)));
    if (!options_.approvers.is_null()) request.set("approvers", options_.approvers);
    if (options_.threshold != 0) request.set("threshold", Json::integer(options_.threshold));
    if (options_.approval_timeout.count() != 0) {
      request.set("approvalTimeoutSeconds", rd::seconds(options_.approval_timeout));
    }
    if (!options_.stop_authorities.is_null()) request.set("stopAuthorities", options_.stop_authorities);
    if (options_.fleet) request.set("fleet", rd::text_list(*options_.fleet));
    if (options_.repeat_window.count() != 0) {
      request.set("repeatWindowSeconds", rd::seconds(options_.repeat_window));
    }
    const Json started = rd::rules(request);
    rd::log_warning(started);
    declarations_ = rd::get(started, "declarations");
    resource_ = rd::get(started, "resource");
    peer_store_ = options_.peer_replay_store;
    if (!peer_store_) peer_store_ = std::make_shared<MemoryReplayStore>();
    const Json normalized = rd::get(started, "tools");
    if (normalized.is_list()) {
      const auto& list = normalized.as_list();
      for (size_t i = 0; i < list.size() && i < tools.size(); i++) {
        const std::string name = rd::text(list[i], "name");
        specs_[name] = list[i];
        tools_[name] = tools[i];
      }
    }
    const Json urls = rd::get(started, "statusUrls");
    if (urls.is_list()) {
      for (const Json& url : urls.as_list()) {
        if (url.is_text()) status_urls_.push_back(url.as_text());
      }
    }
  }

  RobotTools(const RobotTools&) = delete;
  RobotTools& operator=(const RobotTools&) = delete;

  // The robot's DID.
  const std::string& robot_did() const { return robot_did_; }

  // The Gemini function declarations for the tools, to give the model
  // ({"functionDeclarations": ...} in a tool): the same JSON the Python and
  // TypeScript guards give.
  Json declarations() const { return declarations_; }

  // Marks calls that have not reached the robot yet as replaced. Call it
  // whenever the app sends new text or speech to a Live session, and after a
  // reconnect: a call still waiting (for a person, for example) is then
  // refused, and an approval that comes later does not move the robot. With
  // call ids, only those calls are replaced.
  void supersede(const std::vector<std::string>& call_ids = {}) {
    std::lock_guard<std::mutex> lock(mu_);
    if (call_ids.empty()) {
      generation_++;
    } else {
      for (const auto& id : call_ids) cancelled_.push_back(id);
      while (cancelled_.size() > 1024) cancelled_.pop_front();
    }
    ran_.notify_all();
  }

  // Checks one function call and runs it when it is allowed. The answer is the
  // function response: {"output": result} when the tool ran (or had already
  // run), {"error": words} when it was refused or failed. call_id may be empty
  // (the guard makes one).
  Json call(const std::string& name, const Json& arguments, const std::string& call_id = "") {
    uint64_t generation;
    {
      std::lock_guard<std::mutex> lock(mu_);
      generation = generation_;
    }
    return call_at(name, arguments, call_id, generation);
  }

  // Answers one Live API tool call message: {"functionCalls": [{"id", "name",
  // "args"}]} gives one {"id", "name", "response"} for each call, in order. A
  // cancellation ({"ids": [...]}) replaces those calls and gives none.
  std::vector<Json> respond(const Json& tool_call) {
    namespace rd = robot_detail;
    if (const Json* ids = rd::member(tool_call, "ids"); ids != nullptr && ids->is_list()) {
      std::vector<std::string> names;
      for (const Json& id : ids->as_list()) {
        if (id.is_text()) names.push_back(id.as_text());
      }
      if (!names.empty()) supersede(names);
      return {};
    }
    std::vector<Json> calls;
    const Json* given = rd::member(tool_call, "functionCalls");
    if (given != nullptr && given->is_list()) {
      calls = given->as_list();
    } else {
      calls.push_back(tool_call);
    }
    uint64_t generation;
    {
      std::lock_guard<std::mutex> lock(mu_);
      generation = generation_;
    }
    std::vector<Json> out;
    for (const Json& fc : calls) {
      Json response = call_at(rd::text(fc, "name"), rd::get(fc, "args"), rd::text(fc, "id"), generation);
      Json answer = Json::object();
      answer.set("id", rd::get(fc, "id"));
      answer.set("name", rd::get(fc, "name"));
      answer.set("response", std::move(response));
      out.push_back(std::move(answer));
    }
    return out;
  }

  // The text of a signed message from another robot, or nothing. It is
  // accepted only from a robot in peers, addressed to this robot, signed in the
  // last two minutes, not seen before and its text unchanged. Every message,
  // accepted or not, goes into the audit trail. Throws VouchError when the core
  // cannot read the request.
  std::optional<std::string> read_peer_message(const Json& message) {
    namespace rd = robot_detail;
    Json request = request_for("readPeer");
    request.set("peers", options_.peers);
    request.set("message", message);
    const Json answer = signing(request);
    bool accepted = rd::is_true(answer, "ok");
    if (accepted) {
      try {
        const Json* until = rd::member(answer, "until");
        const double until_seconds = until != nullptr && until->is_number() ? until->as_number() : 0;
        accepted = peer_store_->check_and_mark(rd::text(answer, "replayKey"), until_seconds,
                                               static_cast<double>(now_ms()) / 1000.0);
      } catch (...) {
        accepted = false;
      }
    }
    Json peer = Json::object();
    peer.set("sender", rd::get(answer, "sender"));
    peer.set("decision", Json::text(accepted ? "accepted" : "refused"));
    peer.set("textSha256", rd::get(answer, "textSha256"));
    {
      std::lock_guard<std::mutex> lock(mu_);
      try {
        record_locked(Json(), nullptr, &peer);
      } catch (...) {
        // A message whose record is not taken is refused.
        accepted = false;
      }
    }
    if (!accepted) return std::nullopt;
    return rd::text(answer, "text");
  }

  // Every entry of the audit trail so far.
  std::vector<Json> entries() const {
    std::lock_guard<std::mutex> lock(mu_);
    return entries_;
  }

  // The audit trail's text, one JSON line for each entry.
  std::string trail_text() const {
    std::lock_guard<std::mutex> lock(mu_);
    return trail_text_;
  }

  // The whole audit trail, signed by the robot (a VouchAuditTrailExport).
  Json signed_record() {
    Json request = request_for("signedRecord");
    request.set("text", Json::text(trail_text()));
    // The record is signed with the Ed25519 key alone.
    return robot_detail::get(robot_detail::signing_rules(request, "robot", robot_did_, seed_.text), "export");
  }

 private:
  struct LastRun {
    std::string key;
    std::string call_id;
    bool done = false;
    bool ok = false;
    Json result;
    int64_t finished_ms = 0;

    Json json() const {
      Json out = Json::object();
      out.set("key", Json::text(key));
      out.set("callId", Json::text(call_id));
      out.set("done", Json::boolean(done));
      out.set("ok", Json::boolean(ok));
      out.set("finishedMs", Json::integer(finished_ms));
      return out;
    }
  };

  struct Approval {
    Json who;
    Json refused;
    bool ok = false;
  };

  std::chrono::system_clock::time_point now() const {
    return options_.clock ? options_.clock() : std::chrono::system_clock::now();
  }

  int64_t now_ms() const { return robot_detail::unix_ms(now()); }

  // A request without the robot, for signing() to add it with the seed.
  Json request_for(const char* fn) const {
    const auto at = now();
    Json request = Json::object();
    request.set("fn", Json::text(fn));
    request.set("grant", grant_);
    request.set("trust", trust_);
    request.set("postQuantum", Json::boolean(options_.post_quantum));
    request.set("nowMs", Json::integer(robot_detail::unix_ms(at)));
    request.set("utcOffsetMinutes", Json::integer(robot_detail::utc_offset_minutes(at)));
    return request;
  }

  // A request for a rule that signs nothing: the robot's DID, no seed.
  Json base(const char* fn) const {
    Json request = request_for(fn);
    Json robot = Json::object();
    robot.set("did", Json::text(robot_did_));
    request.set("robot", robot);
    return request;
  }

  // Runs a rule that signs, with the robot's seed and ML-DSA key pair.
  Json signing(const Json& request) const {
    return robot_detail::signing_rules(request, "robot", robot_did_, seed_.text, mldsa_secret_.text,
                                       options_.mldsa_public_b64);
  }

  bool replaced_locked(uint64_t generation, const std::string& cid) const {
    if (generation_ != generation) return true;
    return std::find(cancelled_.begin(), cancelled_.end(), cid) != cancelled_.end();
  }

  // Runs the standing checks on a call (again, after a wait, with what the
  // first check found).
  Json check(const std::string& name, const Json& args, const std::string& cid, const Json* earlier) {
    namespace rd = robot_detail;
    Json request = request_for("check");
    request.set("name", Json::text(name));
    const auto spec = specs_.find(name);
    request.set("tool", spec == specs_.end() ? Json() : spec->second);
    request.set("arguments", args);
    if (!cid.empty()) request.set("callId", Json::text(cid));
    const RobotToolsOptions& o = options_;
    if (o.stops) {
      Json got;
      try {
        got = rd::plain(o.stops());
      } catch (...) {
        got = Json::boolean(false);
      }
      request.set("stops", got);
      request.set("stopAuthorities", o.stop_authorities);
      request.set("fleet", o.fleet ? rd::text_list(*o.fleet) : Json());
    }
    if (o.heartbeat) {
      Json beat;
      try {
        beat = o.heartbeat();
      } catch (...) {
        beat = Json();
      }
      request.set("heartbeat", beat);
    }
    if (o.status_lists) {
      Json lists = Json::object();
      for (const auto& url : status_urls_) {
        Json got;
        try {
          got = o.status_lists(url);
        } catch (...) {
          got = Json();
        }
        lists.set(url, got);
      }
      request.set("statusLists", lists);
    }
    if (o.where) {
      Json where;
      try {
        where = rd::finite_list(o.where());
      } catch (...) {
        where = Json();
      }
      request.set("where", where);
    }
    if (o.near_humans) {
      Json near;
      try {
        const auto got = o.near_humans();
        if (got) near = Json::boolean(*got);
      } catch (...) {
        near = Json();
      }
      request.set("nearHumans", near);
    }
    if (o.zone) {
      Json zone;
      try {
        const auto got = o.zone();
        if (got) zone = Json::text(*got);
      } catch (...) {
        zone = Json();
      }
      request.set("zone", zone);
    }
    request.set("resolver", Json::boolean(static_cast<bool>(o.resolve)));
    if (earlier != nullptr) {
      request.set("signed", rd::get(*earlier, "signed"));
      const Json world = rd::get(*earlier, "world");
      if (!world.is_null()) request.set("world", world);
    }
    Json answer = signing(request);
    if (rd::is(answer, "next", "resolve")) {
      // The resolver gets a copy, so what it changes cannot change what the robot gets.
      const Json arguments = rd::get(answer, "arguments");
      Json world;
      try {
        const auto got = o.resolve(name, arguments);
        if (got) {
          world = Json::object();
          world.set("point", rd::finite_list(got->point));
          if (got->force_n) world.set("forceN", rd::finite(*got->force_n));
          if (got->speed_mps) world.set("speedMps", rd::finite(*got->speed_mps));
        }
      } catch (...) {
        world = Json();
      }
      request.set("world", world);
      request.set("signed", rd::get(answer, "signed"));
      request.set("callId", rd::get(answer, "callId"));
      return signing(request);
    }
    return answer;
  }

  void record_locked(const Json& decision, const Json* checked, const Json* peer) {
    namespace rd = robot_detail;
    Json request = Json::object();
    request.set("fn", Json::text("record"));
    Json robot = Json::object();
    robot.set("did", Json::text(robot_did_));
    request.set("robot", robot);
    request.set("nowMs", Json::integer(now_ms()));
    request.set("state", trail_state_);
    if (peer != nullptr) {
      request.set("peer", *peer);
    } else {
      request.set("resource", resource_);
      request.set("decision", decision);
    }
    if (checked != nullptr) {
      const Json world = rd::get(*checked, "world");
      if (!world.is_null()) request.set("world", world);
      const Json order = rd::get(*checked, "order");
      const Json order_id = rd::get(order, "id");
      if (!order_id.is_null()) request.set("orderId", order_id);
    }
    const Json answer = rd::rules(request);
    const std::string line = rd::text(answer, "line");
    // A line the sink does not take is not kept: what it throws goes on up.
    if (options_.on_record) options_.on_record(line);
    trail_text_ += line;
    trail_text_ += '\n';
    trail_state_ = rd::get(answer, "state");
    const Json entry = rd::get(answer, "entry");
    if (entry.is_object()) entries_.push_back(entry);
  }

  void record(const Json& decision, const Json* checked) {
    std::lock_guard<std::mutex> lock(mu_);
    record_locked(decision, checked, nullptr);
  }

  // Records a refusal (it stands even when it is not written) and gives the
  // model its words.
  Json refuse(const Json& decision) {
    try {
      record(decision, nullptr);
    } catch (...) {
    }
    return robot_detail::error_answer(robot_detail::get(decision, "words"));
  }

  static Json refusal(const std::string& tool, const char* code, const std::string& cid, const Json& args) {
    try {
      Json request = Json::object();
      request.set("fn", Json::text("refusal"));
      request.set("tool", Json::text(tool));
      request.set("code", Json::text(code));
      request.set("callId", Json::text(cid));
      request.set("arguments", args);
      return robot_detail::get(robot_detail::rules(request), "decision");
    } catch (...) {
      Json d = Json::object();
      d.set("tool", Json::text(tool));
      d.set("decision", Json::text("refused"));
      Json reasons = Json::array();
      reasons.push(Json::text(code));
      d.set("reasons", reasons);
      d.set("words", Json::text(""));
      d.set("callId", Json::text(cid));
      return d;
    }
  }

  bool same_as_last_locked(const std::string& key) {
    Json request = base("sameAsLast");
    request.set("key", Json::text(key));
    request.set("lastRun", last_ ? last_->json() : Json());
    request.set("repeatWindowSeconds", robot_detail::seconds(options_.repeat_window));
    try {
      return robot_detail::is_true(robot_detail::rules(request), "same");
    } catch (...) {
      return false;
    }
  }

  void wait_done_locked(std::unique_lock<std::mutex>& lock) {
    ran_.wait(lock, [&] { return !last_ || last_->done; });
  }

  Json call_at(const std::string& name, const Json& raw_in, const std::string& call_id, uint64_t generation) {
    // A name or id that is not UTF-8 text cannot be checked, so it is refused.
    if (!detail::is_utf8(name) || !detail::is_utf8(call_id)) {
      return refuse(refusal("a tool", "grant_not_verified", "", Json()));
    }
    try {
      return checked_call(name, raw_in, call_id, generation);
    } catch (...) {
      return refuse(refusal(name.empty() ? "a tool" : name, "grant_not_verified", call_id, Json()));
    }
  }

  Json checked_call(const std::string& name, const Json& raw_in, const std::string& call_id, uint64_t generation) {
    namespace rd = robot_detail;
    const Json raw = rd::plain(raw_in);
    Json checked;
    try {
      checked = check(name, raw, call_id, nullptr);
    } catch (...) {
      return refuse(refusal(name.empty() ? "a tool" : name, "grant_not_verified", call_id, raw));
    }
    if (!rd::is_true(checked, "ok")) return refuse(rd::get(checked, "decision"));
    const auto tool = tools_.find(name);
    if (tool == tools_.end()) return rd::error_answer(Json::text("unknown tool"));
    const Json& spec = specs_.at(name);
    const std::string cid = rd::text(checked, "callId");
    const Json args = rd::get(checked, "arguments");
    const std::string key = rd::text(checked, "repeatKey");

    // The same call, still running or done a moment ago?
    bool waited = false;
    {
      std::unique_lock<std::mutex> lock(mu_);
      if (same_as_last_locked(key)) {
        waited = last_ && !last_->done;
        wait_done_locked(lock);
        if (last_ && last_->ok && last_->key == key) return repeat_locked(name, cid, args, *last_);
      }
    }

    Json approvers;
    if (rd::is_true(rd::get(spec, "robotTool"), "needsApproval")) {
      Approval got = ask_approval(name, checked, cid, generation);
      if (!got.ok) return refuse(got.refused);
      approvers = got.who;
    }
    if (waited || rd::is_true(rd::get(spec, "robotTool"), "needsApproval")) {
      // Time passed: check again, at this moment, before the robot moves, on
      // the arguments the first check read.
      Json again;
      try {
        again = check(name, args, cid, &checked);
      } catch (...) {
        return refuse(refusal(name, "grant_not_verified", cid, args));
      }
      if (!rd::is_true(again, "ok")) return refuse(rd::get(again, "decision"));
    }

    // The last check, made at once with marking the call as running.
    {
      std::unique_lock<std::mutex> lock(mu_);
      Json request = base("gate");
      request.set("tool", Json::text(name));
      request.set("callId", Json::text(cid));
      request.set("arguments", args);
      request.set("replaced", Json::boolean(replaced_locked(generation, cid)));
      request.set("key", Json::text(key));
      request.set("lastRun", last_ ? last_->json() : Json());
      request.set("repeatWindowSeconds", rd::seconds(options_.repeat_window));
      request.set("usedMs", used_ms_);
      Json gate;
      try {
        gate = rd::rules(request);
      } catch (...) {
        const Json d = refusal(name, "rate_limited", cid, args);
        try {
          record_locked(d, nullptr, nullptr);
        } catch (...) {
        }
        return rd::error_answer(rd::get(d, "words"));
      }
      if (rd::is(gate, "next", "run")) {
        used_ms_ = rd::get(gate, "usedMs");
        last_ = LastRun{key, cid, false, false, Json(), 0};
      } else if (rd::is(gate, "next", "repeat")) {
        wait_done_locked(lock);
        if (!last_) return rd::error_answer(Json::text("no earlier run"));
        return repeat_locked(name, cid, args, *last_);
      } else {
        const Json d = rd::get(gate, "decision");
        try {
          record_locked(d, nullptr, nullptr);
        } catch (...) {
        }
        return rd::error_answer(rd::get(d, "words"));
      }
    }

    try {
      Json request = Json::object();
      request.set("fn", Json::text("allowed"));
      request.set("tool", Json::text(name));
      request.set("callId", Json::text(cid));
      request.set("arguments", args);
      request.set("approvers", approvers);
      const Json allowed = rd::rules(request);
      record(rd::get(allowed, "decision"), &checked);
    } catch (...) {
      // A decision that is not recorded does not run.
      finish(key, false, Json());
      return rd::error_answer(rd::get(refusal(name, "not_recorded", cid, args), "words"));
    }
    RobotCall run_call{args, cid, Json()};
    const Json order = rd::get(checked, "order");
    if (order.is_object()) run_call.order = order;
    Json result;
    std::string failure;
    bool failed = false;
    try {
      result = tool->second.run(run_call);
    } catch (const std::exception& e) {
      failed = true;
      failure = e.what();
    } catch (...) {
      failed = true;
      failure = "an unknown error";
    }
    if (failed) {
      std::string words = name + " failed: " + failure;
      if (!detail::is_utf8(words)) words = name + " failed";
      Json d = Json::object();
      d.set("tool", Json::text(name));
      d.set("decision", Json::text("failed"));
      d.set("callId", Json::text(cid));
      d.set("words", Json::text(words));
      try {
        record(d, nullptr);
      } catch (...) {
      }
      finish(key, false, Json());
      return rd::error_answer(Json::text(words));
    }
    finish(key, true, result);
    Json out = Json::object();
    out.set("output", result);
    return out;
  }

  void finish(const std::string& key, bool ok, const Json& result) {
    const int64_t at = now_ms();
    std::lock_guard<std::mutex> lock(mu_);
    if (last_ && last_->key == key && !last_->done) {
      last_->done = true;
      last_->ok = ok;
      last_->result = result;
      last_->finished_ms = at;
    }
    ran_.notify_all();
  }

  Json repeat_locked(const std::string& name, const std::string& cid, const Json& args, const LastRun& last) {
    namespace rd = robot_detail;
    Json request = Json::object();
    request.set("fn", Json::text("repeat"));
    request.set("tool", Json::text(name));
    request.set("callId", Json::text(cid));
    request.set("arguments", args);
    Json last_run = Json::object();
    last_run.set("callId", Json::text(last.call_id));
    last_run.set("ok", Json::boolean(last.ok));
    last_run.set("finishedMs", Json::integer(last.finished_ms));
    request.set("lastRun", last_run);
    Json answer;
    try {
      answer = rd::rules(request);
    } catch (...) {
      return rd::error_answer(Json::text("the repeat could not be answered"));
    }
    const Json d = rd::get(answer, "decision");
    try {
      record_locked(d, nullptr, nullptr);
    } catch (...) {
    }
    if (!rd::is(d, "decision", "already_done")) return rd::error_answer(rd::get(d, "words"));
    Json output = Json::object();
    output.set("repeat", rd::get(answer, "note"));
    output.set("firstResult", last.result);
    Json out = Json::object();
    out.set("output", output);
    return out;
  }

  struct ApprovalBox {
    std::mutex mu;
    std::condition_variable cv;
    bool done = false;
    Json answer;
  };

  Approval ask_approval(const std::string& name, const Json& checked, const std::string& cid, uint64_t generation) {
    namespace rd = robot_detail;
    const Json args = rd::get(checked, "arguments");
    const std::chrono::milliseconds timeout =
        options_.approval_timeout.count() != 0 ? options_.approval_timeout : std::chrono::milliseconds(60000);
    Json request = base("approvalRequest");
    request.set("tool", Json::text(name));
    request.set("arguments", args);
    request.set("world", rd::get(checked, "world"));
    request.set("callId", Json::text(cid));
    request.set("timeoutSeconds", rd::seconds(timeout));
    Json made;
    try {
      made = rd::rules(request);
    } catch (...) {
      return {Json(), refusal(name, "no_approval", cid, args), false};
    }
    if (!options_.approve) return {Json(), refusal(name, "no_approval", cid, args), false};
    RobotApprovalRequest asked;
    asked.tool = name;
    asked.robot_did = robot_did_;
    asked.call_id = cid;
    asked.action_id = rd::text(made, "actionId");
    asked.expires = rd::text(made, "expires");
    asked.arguments = rd::get(made, "arguments");
    const Json world = rd::get(made, "world");
    if (world.is_object()) asked.world = world;

    // The person answers on another thread; this one checks every 20 ms
    // whether the call was replaced or the time is up.
    auto box = std::make_shared<ApprovalBox>();
    std::function<Json(const RobotApprovalRequest&)> approve = options_.approve;
    std::thread([approve, asked, box] {
      Json answer;
      try {
        answer = approve(asked);
      } catch (...) {
        answer = Json();
      }
      std::lock_guard<std::mutex> lock(box->mu);
      box->answer = std::move(answer);
      box->done = true;
      box->cv.notify_all();
    }).detach();
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    Json answer;
    bool answered = false;
    while (!answered) {
      bool replaced;
      {
        std::lock_guard<std::mutex> lock(mu_);
        replaced = replaced_locked(generation, cid);
      }
      const auto left = deadline - std::chrono::steady_clock::now();
      if (replaced || left <= std::chrono::steady_clock::duration::zero()) break;
      const auto step = std::min<std::chrono::steady_clock::duration>(std::chrono::milliseconds(20), left);
      std::unique_lock<std::mutex> lock(box->mu);
      if (box->cv.wait_for(lock, step, [&] { return box->done; })) {
        answer = box->answer;
        answered = true;
      }
    }
    std::lock_guard<std::mutex> lock(mu_);
    if (replaced_locked(generation, cid)) return {Json(), refusal(name, "superseded", cid, args), false};
    if (!answered || std::chrono::steady_clock::now() > deadline) answer = Json();
    Json verdict_request = base("approval");
    verdict_request.set("actionId", Json::text(asked.action_id));
    verdict_request.set("tool", Json::text(name));
    verdict_request.set("callId", Json::text(cid));
    verdict_request.set("arguments", args);
    verdict_request.set("answer", answer);
    verdict_request.set("expires", Json::text(asked.expires));
    verdict_request.set("used", Json::boolean(used_actions_.count(asked.action_id) > 0));
    verdict_request.set("approvers", options_.approvers);
    verdict_request.set("threshold", Json::integer(options_.threshold != 0 ? options_.threshold : 1));
    Json verdict;
    try {
      verdict = rd::rules(verdict_request);
    } catch (...) {
      return {Json(), refusal(name, "approval_not_valid", cid, args), false};
    }
    if (!rd::is_true(verdict, "ok")) {
      const Json decision = rd::get(verdict, "decision");
      if (decision.is_object()) return {Json(), decision, false};
      return {Json(), refusal(name, "approval_not_valid", cid, args), false};
    }
    used_actions_.insert(asked.action_id);
    return {rd::get(verdict, "approvers"), Json(), true};
  }

  std::string robot_did_;
  robot_detail::Secret seed_;
  Json grant_;
  Json trust_;
  RobotToolsOptions options_;
  robot_detail::Secret mldsa_secret_;
  std::map<std::string, RobotTool> tools_;
  std::map<std::string, Json> specs_;
  Json resource_;
  std::vector<std::string> status_urls_;
  Json declarations_;
  std::shared_ptr<ReplayStore> peer_store_;

  mutable std::mutex mu_;
  std::condition_variable ran_;
  uint64_t generation_ = 0;
  std::deque<std::string> cancelled_;
  std::set<std::string> used_actions_;
  Json used_ms_ = Json::array();
  std::optional<LastRun> last_;
  Json trail_state_;
  std::string trail_text_;
  std::vector<Json> entries_;
};

// A signed message from the robot sender_did (its Ed25519 seed and ML-DSA key
// pair in standard base64) to the robot whose DID is to, read with
// RobotTools::read_peer_message. It carries both proofs.
inline Json robot_peer_message(const std::string& sender_did, const std::string& sender_seed_b64,
                               const std::string& sender_mldsa_secret_b64,
                               const std::string& sender_mldsa_public_b64, const std::string& to,
                               const std::string& text) {
  if (!robot_detail::seed_text_ok(sender_seed_b64)) {
    throw VouchError("sender_seed_b64 must be an Ed25519 seed: 32 bytes in standard base64");
  }
  robot_detail::check_mldsa_pair(sender_mldsa_secret_b64, sender_mldsa_public_b64);
  Json request = Json::object();
  request.set("fn", Json::text("peerMessage"));
  request.set("to", Json::text(to));
  request.set("text", Json::text(text));
  request.set("nowMs", Json::integer(robot_detail::unix_ms(std::chrono::system_clock::now())));
  return robot_detail::signing_rules(request, "sender", sender_did, sender_seed_b64, sender_mldsa_secret_b64,
                                     sender_mldsa_public_b64);
}

// What issue_robot_grant is given beside the operator.
struct RobotGrantOptions {
  // The robot's DID (any DID, did:web included).
  std::string robot;
  // The tools the robot may call.
  std::vector<std::string> tools;
  // The work area: a box, sphere or altitude band in meters, for example
  // {"type": "box", "minM": [0, 0, 0], "maxM": [1, 1, 1]}.
  Json area;
  // How long both grants hold (whole seconds).
  std::chrono::seconds valid{0};
  // The physical limits (maxForceN, maxSpeedMps, maxSpeedNearHumansMps,
  // allowedZones, shiftWindows); null leaves them out.
  Json limits;
  // The call rate, for example {"limit": 30, "window": "PT1M"}; null leaves it out.
  Json rate;
  // The tools that need a person's approval, for example ["grip"]. Every
  // guard under the grant asks a person before they run, and a step handed
  // to the robot's controller may then do only what the other tools may do.
  std::vector<std::string> needs_approval;
  // The resource (empty is robot/<robot DID>).
  std::string resource;
  // The work area's grant id (empty is a fresh urn:uuid).
  std::string grant_id;
  // The operator's ML-DSA-44 key pair in standard base64. Both grants carry
  // an ML-DSA proof beside the Ed25519 one.
  std::string mldsa_secret_b64;
  std::string mldsa_public_b64;
  // False signs both grants with the Ed25519 key alone, which a robot accepts
  // only when its guard runs with post_quantum false too.
  bool post_quantum = true;
};

// A robot's grant for its tools (a RobotToolGrant), signed by the operator
// whose DID is operator_did and whose Ed25519 seed is operator_seed_b64
// (standard base64) and ML-DSA key pair (in the options): a tool grant naming
// the tools the robot may call and a work area grant with its area and
// physical limits. Give it to RobotTools; the robot trusts the operator's pin.
inline Json issue_robot_grant(const std::string& operator_did, const std::string& operator_seed_b64,
                              const RobotGrantOptions& options) {
  if (!robot_detail::seed_text_ok(operator_seed_b64)) {
    throw VouchError("operator_seed_b64 must be the operator's Ed25519 seed: 32 bytes in standard base64");
  }
  robot_detail::check_mldsa_pair(options.mldsa_secret_b64, options.mldsa_public_b64);
  Json request = Json::object();
  request.set("fn", Json::text("issueGrant"));
  request.set("postQuantum", Json::boolean(options.post_quantum));
  request.set("robot", Json::text(options.robot));
  request.set("tools", robot_detail::text_list(options.tools));
  request.set("area", options.area);
  request.set("validSeconds", Json::integer(options.valid.count()));
  request.set("nowMs", Json::integer(robot_detail::unix_ms(std::chrono::system_clock::now())));
  if (!options.limits.is_null()) request.set("limits", options.limits);
  if (!options.rate.is_null()) request.set("rate", options.rate);
  if (!options.needs_approval.empty()) {
    request.set("needsApproval", robot_detail::text_list(options.needs_approval));
  }
  if (!options.resource.empty()) request.set("resource", Json::text(options.resource));
  if (!options.grant_id.empty()) request.set("grantId", Json::text(options.grant_id));
  const std::string none;
  return robot_detail::signing_rules(request, "operator", operator_did, operator_seed_b64,
                                     options.post_quantum ? options.mldsa_secret_b64 : none,
                                     options.post_quantum ? options.mldsa_public_b64 : none);
}

// What check_motor_command is given beside the order.
struct MotorCommand {
  // Where the command moves to, [x, y, z] in meters.
  std::vector<double> point;
  std::optional<double> force_n;
  std::optional<double> speed_mps;
  // No answer counts as a person near.
  std::optional<bool> near_humans;
  std::optional<std::string> zone;
  // The emergency stops seen so far (a list), with stop_authorities (who may
  // stop the robot) and fleet. Null checks none.
  Json stops;
  Json stop_authorities;
  std::optional<std::vector<std::string>> fleet;
  // The robot's pin, {"ed25519": key, "mldsa": Multikey}: the order carries two
  // proofs, and the pin's ML-DSA key checks the second. A did:key robot carries
  // its Ed25519 key in its DID, and its pin still names its ML-DSA key. Any
  // other robot (did:web, for example) is refused with robot_key_needed
  // without it. Take it from the controller's own configuration, never from
  // the order or a message: it is what ties the order to the robot. It only
  // checks the robot's own signature: it never lets the robot start a grant.
  Json robot_key;
  // The time to check at (the system clock when not given).
  std::optional<std::chrono::system_clock::time_point> now;
  // Both proofs. False is the opt-out, for a robot whose guard runs with it,
  // and it is logged: an order or grant signed with the Ed25519 key alone is
  // accepted when its signer's pin names no ML-DSA key.
  bool post_quantum = true;
};

// What check_motor_command found: send the command only when ok.
struct MotorCheck {
  bool ok = false;
  std::vector<std::string> reasons;
  std::string instruction;
};

// Checks one motor command on the robot's side against a signed order from a
// hand-off tool (RobotCall::order): no trusted stop, the order signed by
// robot_did under a grant from someone in trust ({did: pin}) and holding now,
// both proofs checked, no revocation (status_lists fetches a list by URL; when not given it fetches
// none), the point inside the signed work area and the force, speed,
// people-near flag and zone inside the signed limits. When the order carries
// handOffLimits (another tool needs a person's approval), the command must
// fit them too, and those reasons start with "hand_off_limits: ". A hand-off
// order with no such limits, under a grant that names tools needing approval,
// is refused as order_not_verified, unless its own tool is on that list.
// Throws VouchError when the core cannot read the request.
inline MotorCheck check_motor_command(const Json& order, const std::string& robot_did, const Json& trust,
                                      const MotorCommand& command,
                                      const std::function<Json(const std::string& url)>& status_lists = nullptr) {
  namespace rd = robot_detail;
  const auto at = command.now ? *command.now : std::chrono::system_clock::now();
  Json request = Json::object();
  request.set("fn", Json::text("motorCheck"));
  request.set("order", order);
  request.set("robot", Json::text(robot_did));
  request.set("trust", trust);
  request.set("point", rd::finite_list(command.point));
  request.set("nowMs", Json::integer(rd::unix_ms(at)));
  request.set("utcOffsetMinutes", Json::integer(rd::utc_offset_minutes(at)));
  request.set("statusFetch", Json::boolean(static_cast<bool>(status_lists)));
  if (!command.robot_key.is_null()) request.set("robotKey", command.robot_key);
  request.set("postQuantum", Json::boolean(command.post_quantum));
  if (command.force_n) request.set("forceN", rd::finite(*command.force_n));
  if (command.speed_mps) request.set("speedMps", rd::finite(*command.speed_mps));
  if (command.near_humans) request.set("nearHumans", Json::boolean(*command.near_humans));
  if (command.zone) request.set("zone", Json::text(*command.zone));
  if (!command.stops.is_null()) {
    request.set("stops", rd::plain(command.stops));
    request.set("stopAuthorities", command.stop_authorities);
    request.set("fleet", command.fleet ? rd::text_list(*command.fleet) : Json());
  }
  Json lists = Json::object();
  for (int round = 0; round < 8; round++) {
    request.set("statusLists", lists);
    const Json answer = rd::rules(request);
    if (rd::is(answer, "next", "fetch")) {
      const Json urls = rd::get(answer, "urls");
      if (urls.is_list()) {
        for (const Json& url : urls.as_list()) {
          const std::string where = url.is_text() ? url.as_text() : std::string();
          Json got;
          try {
            if (status_lists) got = status_lists(where);
          } catch (...) {
            got = Json();
          }
          lists.set(where, got);
        }
      }
      continue;
    }
    rd::log_warning(answer);
    MotorCheck check;
    check.ok = rd::is_true(answer, "ok");
    check.instruction = rd::text(answer, "instruction");
    const Json reasons = rd::get(answer, "reasons");
    if (reasons.is_list()) {
      for (const Json& r : reasons.as_list()) {
        if (r.is_text()) check.reasons.push_back(r.as_text());
      }
    }
    return check;
  }
  MotorCheck unknown;
  unknown.reasons.push_back("status_unknown");
  return unknown;
}

}  // namespace robotics
}  // namespace vouch

#endif  // VOUCH_ROBOT_TOOLS_HPP
