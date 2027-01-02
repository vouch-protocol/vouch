// Tests for heartbeats (vouch_heartbeat.hpp), against the real core: the shared
// vectors, what the timer does with a service's answer, and what an attacker
// would send.
//   make test_heartbeat && LD_LIBRARY_PATH=../lib ./test_heartbeat
// The vectors are found next to this program: ../../../test-vectors.

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "vouch_heartbeat.hpp"
#include "vouch_trust.hpp"

using vouch::detail::Json;
using Ms = std::chrono::milliseconds;

static int passed = 0, failures = 0;
static std::string vectors;

static void check(bool cond, const std::string& name) {
  if (cond) {
    passed++;
  } else {
    std::printf("  FAIL %s\n", name.c_str());
    failures++;
  }
}

static bool has(const std::string& text, const std::string& part) {
  return text.find(part) != std::string::npos;
}

// True when fn throws an error whose text holds part.
template <class F>
static bool throws(F fn, const std::string& part) {
  try {
    fn();
  } catch (const std::exception& e) {
    return has(e.what(), part);
  }
  return false;
}

// The SHA-256 of a text, in hex: the vectors keep some texts as their digest.
static std::string sha256(const std::string& in) {
  static const uint32_t k[64] = {
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
  uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
  std::string data = in;
  data += '\x80';
  while (data.size() % 64 != 56) data += '\0';
  const uint64_t bits = static_cast<uint64_t>(in.size()) * 8;
  for (int i = 7; i >= 0; i--) data += static_cast<char>(bits >> (8 * i));
  const auto rot = [](uint32_t x, int n) { return (x >> n) | (x << (32 - n)); };
  for (size_t at = 0; at < data.size(); at += 64) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
      w[i] = 0;
      for (int j = 0; j < 4; j++) w[i] = (w[i] << 8) | static_cast<unsigned char>(data[at + 4 * i + j]);
    }
    for (int i = 16; i < 64; i++) {
      const uint32_t s0 = rot(w[i - 15], 7) ^ rot(w[i - 15], 18) ^ (w[i - 15] >> 3);
      const uint32_t s1 = rot(w[i - 2], 17) ^ rot(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t v[8];
    for (int i = 0; i < 8; i++) v[i] = h[i];
    for (int i = 0; i < 64; i++) {
      const uint32_t s1 = rot(v[4], 6) ^ rot(v[4], 11) ^ rot(v[4], 25);
      const uint32_t ch = (v[4] & v[5]) ^ (~v[4] & v[6]);
      const uint32_t first = v[7] + s1 + ch + k[i] + w[i];
      const uint32_t s0 = rot(v[0], 2) ^ rot(v[0], 13) ^ rot(v[0], 22);
      const uint32_t maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
      for (int j = 7; j > 0; j--) v[j] = v[j - 1];
      v[4] += first;
      v[0] = first + s0 + maj;
    }
    for (int i = 0; i < 8; i++) h[i] += v[i];
  }
  char out[65];
  for (int i = 0; i < 8; i++) std::snprintf(out + 8 * i, 9, "%08x", h[i]);
  return std::string(out, 64);
}

// -- JSON helpers --------------------------------------------------------------

static Json parse(const std::string& text) { return Json::parse(text, vouch::detail::kHeartbeatDepth); }
static Json str(const std::string& s) { return Json::text(s); }
static Json obj(std::vector<std::pair<std::string, Json>> members = {}) {
  Json out = Json::object();
  for (auto& m : members) out.set(m.first, std::move(m.second));
  return out;
}
static Json list(std::vector<Json> items = {}) {
  Json out = Json::array();
  for (auto& item : items) out.push(std::move(item));
  return out;
}
static Json get(const Json& value, const std::string& name) {
  const Json* found = value.find(name);
  return found ? *found : Json();
}
static Json without(const Json& value, const std::string& name) {
  Json out = Json::object();
  for (const std::string& n : value.names()) {
    if (n != name) out.set(n, value.at(n));
  }
  return out;
}
static bool is_object(const Json& value) {
  try {
    value.names();
    return true;
  } catch (const vouch::JsonError&) {
    return false;
  }
}
// One spelling for equal values: an object's names sorted. The core's own
// canonical form stops at 128 levels, and some vectors go deeper.
static std::string canonical(const Json& value) {
  if (is_object(value)) {
    std::vector<std::string> names = value.names();
    std::sort(names.begin(), names.end());
    std::string out = "{";
    for (const std::string& name : names) out += str(name).dump() + ":" + canonical(value.at(name)) + ",";
    return out + "}";
  }
  try {
    std::string out = "[";
    for (const Json& item : value.as_list()) out += canonical(item) + ",";
    return out + "]";
  } catch (const vouch::JsonError&) {
  }
  try {
    char out[32];
    std::snprintf(out, sizeof(out), "%.17g", value.as_number());
    return out;
  } catch (const vouch::JsonError&) {
    return value.dump();
  }
}
static Json rules(const Json& request) { return vouch::detail::heartbeat_rules(request); }

static Json load(const std::string& name) {
  std::ifstream in(vectors + "/" + name, std::ios::binary);
  std::stringstream text;
  text << in.rdbuf();
  if (text.str().empty()) throw std::runtime_error("cannot read " + vectors + "/" + name);
  return parse(text.str());
}

static std::string seed_b64(const Json& keys, const std::string& name) {
  const std::string hex = keys.at(name).at("seed").as_text();
  std::vector<uint8_t> raw;
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    raw.push_back(static_cast<uint8_t>(std::stoi(hex.substr(i, 2), nullptr, 16)));
  }
  return vouch::detail::base64_encode(raw);
}
static std::string sign_b64(const std::string& seed, const std::string& input) {
  char* err = nullptr;
  return vouch::detail::take(
      vouch_ed25519_sign(vouch::detail::cstr(seed), vouch::detail::cstr(input), &err), err);
}
static std::string commitment(const std::string& secret) {
  char* err = nullptr;
  return vouch::detail::take(vouch_canary_commitment(vouch::detail::cstr(secret), &err), err);
}
static std::string new_secret() {
  char* err = nullptr;
  return vouch::detail::take(vouch_canary_secret(&err), err);
}

// -- The vitals service vectors ------------------------------------------------

static std::string reason_kind(const std::string& reason) {
  for (const char* prefix :
       {"schema_invalid:", "canary_chain_error:", "behavioral_digest_invalid:"}) {
    if (reason.rfind(prefix, 0) == 0) return prefix;
  }
  return reason;
}
static Json kinds(const Json& reasons) {
  Json out = Json::array();
  for (const Json& r : reasons.as_list()) out.push(str(reason_kind(r.as_text())));
  return out;
}
static Json sha(const Json& value) { return value.is_text() ? str(sha256(value.as_text())) : value; }
static Json session_view(const Json& state) {
  if (!is_object(state)) return Json();
  Json out = Json::object();
  for (const std::string& name : state.names()) {
    if (name == "last_heartbeat") {
      out.set("last_heartbeat_sha256", sha(state.at(name)));
    } else if (name == "evidence") {
      Json digests = Json::array();
      if (!state.at(name).is_null()) {
        for (const Json& item : state.at(name).as_list()) digests.push(sha(item));
      }
      out.set("evidence_sha256", std::move(digests));
    } else {
      out.set(name, state.at(name));
    }
  }
  return out;
}
static Json lineage_view(const Json& view) {
  const Json head = get(view, "head");
  Json shown = head.is_null() ? Json()
                              : obj({{"session", head.at("session")},
                                     {"key", head.at("key")},
                                     {"opening_sha256", sha(get(head, "opening"))}});
  Json out = obj({{"head", shown}, {"frozenKeys", view.at("frozenKeys")}});
  const Json authority = get(view, "authority");
  if (!authority.is_null() && !authority.as_list().empty()) out.set("authority", authority);
  return out;
}
static Json without_pass_id(Json answer, bool quorum) {
  const Json pass = get(answer, "livePass");
  if (!quorum && is_object(pass)) answer.set("livePass", without(pass, "id"));
  return answer;
}
static Json answer_view(const Json& answer, bool quorum) {
  Json evidence = Json::array();
  for (const Json& item : answer.at("evidenceText").as_list()) evidence.push(item);
  Json out = Json::object();
  for (const char* name : {"ok", "warnings", "equivocation", "lineageHead", "livePass"}) {
    out.set(name, get(answer, name));
  }
  out.set("reasons", kinds(answer.at("reasons")));
  out.set("evidence", std::move(evidence));
  return without_pass_id(out, quorum);
}

static std::string play_vitals(const Json& c) {
  const Json& steps = c.at("steps");
  Json settings = c.at("settings");
  const Json members = get(settings, "quorumMembers");
  const bool quorum = !members.is_null() && !members.as_list().empty();
  settings.set("agentKeys", get(c, "agentKeys"));
  settings.set("revoked", get(c, "revoked"));
  Json start = obj({{"fn", str("vitalsStart")},
                    {"settings", settings},
                    {"now", steps.as_list().front().at("now")},
                    {"asText", Json::boolean(true)}});
  if (c.find("journal")) start.set("journal", c.at("journal"));
  Json vitals = rules(start).at("vitals");
  int number = 0;
  for (const Json& step : steps.as_list()) {
    const auto run = [&](const Json& event) {
      const Json out = rules(obj({{"fn", str("vitalsStep")},
                                  {"vitals", vitals},
                                  {"now", step.at("now")},
                                  {"event", event}}));
      vitals = out.at("vitals");
      return out.at("answer");
    };
    const auto lineage_of = [&](const Json& did) {
      return lineage_view(run(obj({{"type", str("lineage")}, {"did", did}})));
    };
    const auto session_of = [&](const Json& did, const Json& sid) {
      const Json out = run(obj({{"type", str("session")}, {"did", did}, {"sessionId", sid}}));
      return session_view(get(out, "session"));
    };
    const Json& event = step.at("event");
    const std::string type = event.at("type").as_text();
    Json got = Json::object();
    if (type == "heartbeat") {
      got.set("expect", answer_view(run(event), quorum));
      Json body;
      try {
        body = parse(event.at("request").as_text());
      } catch (const vouch::JsonError&) {
      }
      if (is_object(body)) {
        const Json did = get(body, "subject_did");
        const Json sid = get(body, "session_id");
        if (did.is_text() && sid.is_text()) {
          got.set("session", session_of(did, sid));
          got.set("lineage", lineage_of(did));
        }
      }
    } else if (type == "authorityState") {
      got.set("expect", run(event));
    } else if (type == "reset") {
      got.set("expect", run(event));
      if (get(event, "sessionId").is_text()) {
        got.set("session", session_of(event.at("did"), event.at("sessionId")));
      }
      got.set("lineage", lineage_of(event.at("did")));
    } else {
      return "unknown event " + type;
    }
    Json want = Json::object();
    for (const char* name : {"expect", "session", "lineage"}) {
      if (step.find(name)) want.set(name, step.at(name));
    }
    if (step.find("session") && is_object(step.at("session"))) {
      // What the service keeps for the job pass, which the view leaves out.
      Json shown = step.at("session");
      for (const char* own : {"session_key", "session_mldsa_key", "job_restart_commitment", "job_clean"}) {
        shown = without(shown, own);
      }
      want.set("session", shown);
    }
    if (type == "heartbeat") {
      Json expect = step.at("expect");
      expect.set("reasons", kinds(expect.at("reasons")));
      want.set("expect", without_pass_id(expect, quorum));
    }
    if (canonical(got) != canonical(want)) {
      return "step " + std::to_string(number) + "\n got: " + canonical(got) + "\nwant: " + canonical(want);
    }
    number++;
  }
  return "";
}

// -- The agent vectors -----------------------------------------------------------

struct Host {
  Json agent;
  std::string seed;
  std::string kept;  // the canary secret the next heartbeat shows

  Json run(const Json& event) const {
    return rules(obj({{"fn", str("agentStep")}, {"agent", agent}, {"event", event}}));
  }
  // A step that may ask for a signature: sign, and keep the session only when
  // it all worked. The request to send, or null when there is nothing to sign.
  Json signed_step(const Json& event, bool good = true) {
    const Json out = run(event);
    const Json sign = get(out, "sign");
    if (sign.is_null()) {
      agent = out.at("agent");
      return Json();
    }
    std::string signature = sign_b64(seed, sign.at("signingInput").as_text());
    if (!good) signature = vouch::detail::base64_encode(std::vector<uint8_t>(64, 0));
    const Json done = rules(obj({{"fn", str("agentStep")},
                                 {"agent", out.at("agent")},
                                 {"event", obj({{"type", str("signed")}, {"signature", str(signature)}})}}));
    agent = done.at("agent");
    return done.at("request");
  }
};

static Json build_event(const Json& now, const std::string& fresh, const std::string& kept) {
  return obj({{"type", str("build")},
              {"now", now},
              {"commitment", str(commitment(fresh))},
              {"reveal", Json::text_or_null(kept)}});
}

static std::string play_agent(const Json& v, const Json& c) {
  const Json& spec = c.at("agent");
  const std::string key = spec.at("key").as_text();
  Json start = obj({{"fn", str("agentStart")},
                    {"did", spec.at("did")},
                    {"publicKey", v.at("keys").at(key).at("publicKey")},
                    {"sessionId", spec.at("sessionId")},
                    {"audience", get(spec, "audience")},
                    {"earlierReveals", get(spec, "earlierReveals")},
                    {"predecessor", get(spec, "predecessor")},
                    {"authorityState", get(spec, "authorityState")},
                    {"postQuantum", get(spec, "postQuantum")}});
  const Json store = get(c, "lineageStore");
  if (store.is_text()) {
    const std::string kind = store.as_text();
    const Json file = kind == "file" ? get(c, "lineageFileAtStart") : Json();
    start.set("lineage", obj({{"file", file}, {"create", Json::boolean(kind == "create")}}));
  }
  start.set("asText", Json::boolean(true));
  Host host{rules(start).at("agent"), seed_b64(v.at("keys"), key), ""};
  const auto& secrets = c.at("secrets").as_list();
  size_t used = 0;
  int number = 0;
  for (const Json& step : c.at("steps").as_list()) {
    const std::string what = step.at("do").as_text();
    Json expect;
    try {
      if (what == "record") {
        host.agent = host.run(obj({{"type", str("record")},
                                   {"actions", get(step, "actions")},
                                   {"calls", get(step, "calls")},
                                   {"now", get(step, "now")}}))
                         .at("agent");
        number++;
        continue;
      }
      if (what == "build") {
        const std::string fresh = secrets.at(used++).as_text();
        const Json request = host.signed_step(build_event(step.at("now"), fresh, host.kept));
        host.kept = fresh;
        expect = obj({{"request", request}});
      } else if (what == "buildFails") {
        const std::string fresh = secrets.at(used++).as_text();
        bool failed = false;
        try {
          host.signed_step(build_event(step.at("now"), fresh, host.kept), false);
        } catch (const vouch::VouchError&) {
          failed = true;
        }
        expect = obj({{"error", Json::boolean(failed)}});
      } else if (what == "resend" || what == "openingResend") {
        expect = obj({{"request", host.signed_step(obj({{"type", str(what)}, {"now", step.at("now")}}))}});
      } else if (what == "newSession") {
        Json event = obj({{"type", str("newSession")}, {"sessionId", step.at("sessionId")}});
        if (step.find("follow")) event.set("follow", step.at("follow"));
        const Json out = host.run(event);
        host.agent = out.at("agent");
        host.kept.clear();
        expect = obj({{"sessionId", out.at("sessionId")}});
      } else if (what == "follow" || what == "confirm") {
        host.agent = host.run(obj({{"type", str(what)}, {"sessionId", step.at("sessionId")}})).at("agent");
        expect = obj({{"error", Json::boolean(false)}});
      } else if (what == "dropAudience" || what == "adoptAudience") {
        const Json out = host.run(obj({{"type", str(what)}, {"audience", step.at("audience")}}));
        host.agent = out.at("agent");
        expect = obj({{"changed", out.at("changed")}});
      } else if (what == "authorityState") {
        host.agent = host.run(obj({{"type", str(what)}, {"state", step.at("state")}})).at("agent");
        expect = obj({{"error", Json::boolean(false)}});
      } else {
        return "unknown step " + what;
      }
    } catch (const vouch::VouchError& e) {
      expect = obj({{"error", Json::boolean(true)}, {"message", str(e.what())}});
    }
    Json got = obj({{"expect", expect}});
    const Json state = parse(host.agent.as_text());
    if (store.is_text()) got.set("lineageFile", get(get(state, "lineage"), "text"));
    got.set("intervalIndex", state.at("intervalIndex"));
    Json want = Json::object();
    for (const char* name : {"expect", "lineageFile", "intervalIndex"}) {
      if (step.find(name)) want.set(name, step.at(name));
    }
    if (canonical(got) != canonical(want)) {
      return "step " + std::to_string(number) + " (" + what + ")\n got: " + canonical(got) +
             "\nwant: " + canonical(want);
    }
    number++;
  }
  return used == secrets.size() ? "" : "not every secret was used";
}

static void shared_vectors() {
  for (const char* file :
       {"heartbeat-vitals/vector.json", "heartbeat-vitals/random.json", "heartbeat-vitals/both-signatures.json"}) {
    const Json v = load(file);
    for (const Json& c : v.at("cases").as_list()) {
      std::string problem;
      try {
        problem = play_vitals(c);
      } catch (const std::exception& e) {
        problem = e.what();
      }
      check(problem.empty(), std::string(file) + " " + c.at("name").as_text() + " " + problem);
    }
  }
  const Json v = load("heartbeat-agent/vector.json");
  for (const Json& c : v.at("cases").as_list()) {
    std::string problem;
    try {
      problem = play_agent(v, c);
    } catch (const std::exception& e) {
      problem = e.what();
    }
    check(problem.empty(), "agent " + c.at("name").as_text() + " " + problem);
  }
}

// -- What a timer does with an answer (core/vouch-core/tests/heartbeat_answer.rs) --

static const char* const kVitals = "did:web:vitals.example.com";

static std::string sid(int n) {
  char out[64];
  std::snprintf(out, sizeof(out), "urn:uuid:00000000-0000-4000-8000-%012x", n);
  return out;
}

struct Keys {
  std::string did, multikey, seed;
};
static Keys keys_of(const std::string& name) {
  const Json v = load("heartbeat-agent/vector.json");
  const Json& k = v.at("keys").at(name);
  return {k.at("did").as_text(), k.at("publicKey").as_text(), seed_b64(v.at("keys"), name)};
}

// follow: a session id, "genesis", or "" for none.
static Json start(const std::string& session, const std::string& follow = "") {
  const Keys k = keys_of("agent-1");
  Json request = obj({{"fn", str("agentStart")},
                      {"did", str(k.did)},
                      {"publicKey", str(k.multikey)},
                      {"sessionId", str(session)},
                      {"audience", str(kVitals)},
                      {"postQuantum", Json::boolean(false)}});
  if (follow == "genesis") request.set("predecessor", str(follow));
  else if (!follow.empty()) request.set("predecessor", obj({{"session", str(follow)}}));
  return rules(request).at("agent");
}

// The agent after it built and signed its next heartbeat, and that heartbeat.
static std::pair<Json, Json> beat(const Json& agent, const std::string& seed = keys_of("agent-1").seed) {
  Host host{agent, seed, ""};
  const Json request =
      host.signed_step(build_event(str("2026-03-01T12:00:00Z"), new_secret(), ""));
  return {host.agent, request};
}

static Json answer(const Json& agent, const Json& given) {
  Host host{agent, "", ""};
  return host.run(obj({{"type", str("answer")}, {"answer", given}, {"newSessionId", str(sid(99))}}));
}
static Json refusal(std::vector<std::string> reasons, std::vector<std::pair<std::string, Json>> more = {}) {
  Json out = obj({{"ok", Json::boolean(false)}, {"reasons", vouch::detail::json_texts(reasons)}});
  for (auto& m : more) out.set(m.first, m.second);
  return out;
}
static std::string text(const Json& value, const std::string& name) { return value.at(name).as_text_or_empty(); }
static bool is(const Json& out, const std::string& outcome, bool resend, const std::string& session) {
  return text(out, "outcome") == outcome && out.at("resend").as_boolean() == resend &&
         text(out, "sessionId") == session;
}

static void answer_cases() {
  const Json first = beat(start(sid(1))).first;
  check(is(answer(first, obj({{"ok", Json::boolean(true)}, {"livePass", obj()}})), "pass", false, sid(1)),
        "an accepted heartbeat is a pass");
  check(is(answer(first, obj({{"ok", Json::boolean(true)}})), "refused", true, sid(1)),
        "an ok answer with no live pass is not a pass");
  check(is(answer(first, obj({{"ok", Json::boolean(true)}, {"live_pass", obj()}})), "refused", true, sid(1)),
        "a live pass under another name is not a pass");
  for (const auto& [reason, outcome] : std::vector<std::pair<std::string, std::string>>{
           {"canary_chain_broken", "chainBroken"}, {"agent_frozen", "frozen"}}) {
    const Json out = answer(first, refusal({reason}));
    check(is(out, outcome, true, sid(1)) && has(text(out, "problem"), reason),
          "a broken chain or a frozen agent starts nothing: " + reason);
  }
  for (const char* reason : {"session_lapsed", "missed_heartbeats:3>2", "missed_heartbeats_unverifiable",
                             "session_superseded"}) {
    const Json out = answer(first, refusal({reason}));
    check(is(out, "newSession", false, sid(99)) &&
              canonical(get(beat(out.at("agent")).second, "predecessor")) ==
                  canonical(obj({{"session", str(sid(1))}})),
          std::string("a new session follows this one: ") + reason);
  }
  {
    const Json out = answer(first, refusal({"request_too_old"}, {{"words", str("Too old.")}}));
    check(is(out, "refused", true, sid(1)) && text(out, "problem") == "Too old.",
          "another refusal sends the same heartbeat again");
  }
  {
    const Json head = obj({{"session", str(sid(5))}});
    const Json out = answer(first, refusal({"lineage_required"}, {{"lineageHead", head}}));
    check(text(out, "outcome") == "newSession" &&
              canonical(get(beat(out.at("agent")).second, "predecessor")) == canonical(head),
          "a session with no predecessor follows the chain head");
    const Json named = beat(start(sid(2), sid(1))).first;
    const Json again = answer(named, refusal({"lineage_required"}, {{"lineageHead", head}}));
    check(is(again, "refused", true, sid(2)) && again.at("agent").at("attachLineage").as_boolean(),
          "a session that named its predecessor sends its openings");
  }
  for (const char* reason : {"lineage_required", "predecessor_mismatch", "predecessor_lapsed"}) {
    const Json out = answer(first, refusal({reason}));
    check(is(out, "refused", true, sid(1)) && out.at("agent").at("attachLineage").as_boolean(),
          std::string("a lineage refusal with no head sends the openings: ") + reason);
  }
  const auto mismatch = [](const Json& agent, const std::string& session, const Json& opening) {
    const Json head = obj({{"session", str(session)}, {"opening", opening}});
    return text(answer(agent, refusal({"predecessor_mismatch"}, {{"lineageHead", head}})), "outcome");
  };
  {
    const Json theirs = beat(start(sid(7), "genesis")).second;
    const Json agent = beat(start(sid(1), "genesis")).first;
    check(mismatch(agent, sid(7), theirs) == "keyCopy", "a head this agent never signed is a key copy");
    const auto own = beat(start(sid(8), "genesis"));
    check(mismatch(own.first, sid(8), own.second) != "keyCopy", "its own opening as the head is no key copy");

    const Keys other = keys_of("agent-2");
    const Json stranger = rules(obj({{"fn", str("agentStart")},
                                     {"did", str("did:web:agent.example.com")},
                                     {"publicKey", str(other.multikey)},
                                     {"sessionId", str(sid(7))},
                                     {"audience", str(kVitals)},
                                     {"predecessor", str("genesis")},
                                     {"postQuantum", Json::boolean(false)}}))
                              .at("agent");
    check(mismatch(agent, sid(7), beat(stranger, other.seed).second) != "keyCopy",
          "a head signed by an unknown key is no key copy");

    const Keys mine = keys_of("agent-1");
    const std::string renamed = vouch::attach_proof(without(theirs, "proof").dump(), mine.seed,
                                                    mine.did + "#second", "2026-03-01T12:00:00Z");
    check(mismatch(agent, sid(7), parse(renamed)) == "keyCopy",
          "a head signed under another key name is a key copy");
  }
  {
    const auto proof = [](const Json& a, const Json& b) {
      return obj({{"type", str("VouchHeartbeatEquivocation")},
                  {"agent", str(keys_of("agent-1").did)},
                  {"heartbeats", list({a, b})}});
    };
    const auto frozen = [](const Json& agent, const Json& shown) {
      return text(answer(agent, refusal({"agent_frozen"}, {{"equivocation", shown}})), "problem");
    };
    const auto mine = beat(start(sid(1), sid(0)));
    const Json a = beat(start(sid(7), sid(0))).second;
    const Json b = beat(start(sid(8), sid(0))).second;
    std::string said = frozen(mine.first, proof(a, b));
    check(has(said, "(proven): rotate the key"), "a proven copy says to rotate the key: " + said);

    Host host{mine.first, "", ""};
    const Json next = host.run(obj({{"type", str("newSession")}, {"sessionId", str(sid(2))},
                                    {"follow", str(sid(0))}}));
    const auto two = beat(next.at("agent"));
    said = frozen(two.first, proof(mine.second, two.second));
    check(has(said, "both openings in the proof are this agent's own"), "a lineage bug: " + said);
    said = frozen(start(sid(3)), proof(a, b));
    check(has(said, "keeps no record of the openings") && !has(said, "rotate"), "lineage lost: " + said);
    for (const Json& bad : {Json(), proof(a, a), obj({{"agent", str(keys_of("agent-1").did)}})}) {
      said = frozen(two.first, bad);
      check(has(said, "shows no proof that holds under this agent's key"), "unproven: " + said);
    }
  }
  {
    const auto own = beat(start(sid(1)));
    const Json theirs = beat(start(sid(1))).second;
    const auto broken = [&](const Json& evidence) {
      const Json out = answer(own.first, refusal({"canary_chain_broken"}, {{"evidence", evidence}}));
      return text(out, "outcome") == "chainBroken" ? text(out, "problem") : std::string();
    };
    check(has(broken(list({theirs})), "never signed: a second copy"), "a proven broken chain says so");
    Json changed = own.second;
    changed.set("interval_index", Json::integer(5));
    for (const Json& unchecked : {list({own.second}), list({changed}), list(), Json(), list({str("x")})}) {
      check(has(broken(unchecked), "could not be checked"), "an unchecked broken chain says so");
    }
  }
  {
    Json out = answer(first, refusal({"a\nb\xe2\x80\xae"}, {{"words", str(std::string(500, 'x'))}}));
    check(text(out, "problem") == std::string(200, 'x'), "what a service says is cut");
    out = answer(first, refusal({"canary_chain_broken", "a\nb\xe2\x80\xae"}));
    check(has(text(out, "problem"), "canary_chain_broken, a\\nb\\u202e"), "and escaped");
  }
}

// -- Through the SDK -------------------------------------------------------------

static std::string edited(const std::string& heartbeat, const std::string& name, Json value) {
  Json out = parse(heartbeat);
  out.set(name, std::move(value));
  return out.dump();
}
static std::string field(const std::string& heartbeat, const std::string& name) {
  return canonical(get(parse(heartbeat), name));
}
static std::string refused(const vouch::Vitals& v, const std::string& heartbeat) {
  try {
    v.check(heartbeat);
  } catch (const vouch::HeartbeatRefused& e) {
    std::string out = e.what();
    for (const std::string& r : e.reasons()) out += " " + r;
    return out;
  }
  return "";
}

static void sdk_and_attacks() {
  {
    vouch::AgentIdentity agent = vouch::AgentIdentity::create();
    vouch::Vitals v(vouch::AgentIdentity::create());
    v.trust_agent(agent);
    const std::string hb = agent.heartbeat(v.did());
    check(has(v.check(hb), "LivePass"), "a heartbeat gives a live pass");
    check(has(refused(v, hb), "replay") || !refused(v, hb).empty(), "a replayed heartbeat is refused");
    check(v.known_sessions().size() == 1, "the service knows the session");
    check(throws([&] { agent.heartbeat("did:web:other.example.com"); }, "heartbeats"),
          "one agent's heartbeats go to one service");
    agent.stop_heartbeats();
    const std::string next = agent.heartbeat(v.did());
    check(field(next, "predecessor").find(parse(hb).at("session_id").as_text()) != std::string::npos,
          "the next session follows the stopped one");
    agent.stop_heartbeats();
  }
  {
    vouch::AgentIdentity agent = vouch::AgentIdentity::create(), stranger = vouch::AgentIdentity::create();
    vouch::Vitals v(vouch::AgentIdentity::create()), elsewhere(vouch::AgentIdentity::create());
    v.trust_agent(agent);
    elsewhere.trust_agent(agent);
    const std::string hb = agent.heartbeat(v.did());
    check(!refused(v, edited(hb, "interval_index", Json::integer(3))).empty(), "a changed heartbeat");
    check(!refused(v, edited(hb, "subject_did", str(stranger.did()))).empty(), "another agent's name");
    check(!refused(elsewhere, hb).empty(), "a heartbeat for another service");
    check(refused(v, hb).empty(), "the unchanged heartbeat still passes");
    agent.stop_heartbeats();
  }
  {
    vouch::AgentIdentity agent = vouch::AgentIdentity::create();
    vouch::Vitals self(agent);
    check(throws([&] { agent.heartbeat(agent.did()); }, "itself") ||
              throws([&] { agent.heartbeat(agent.did()); }, "own"),
          "a heartbeat to itself is refused");
    vouch::HeartbeatSession session(agent, "did:web:vitals.example.com");
    vouch::Vitals::Options open;
    open.settings = "{\"requireAudience\": false}";
    vouch::Vitals own(agent, open);
    own.trust_agent(agent);
    vouch::HeartbeatSession unnamed(agent, "did:web:other.example.com");
    check(has(refused(own, unnamed.build()), "subject_is_vitals"),
          "a service never passes its own identity");
    check(throws([&] { vouch::Vitals::Options o; o.settings = "{\"ownKey\": \"x\"}";
                       vouch::Vitals bad(agent, o); }, "leave it out"),
          "a service's identity settings cannot be given");
  }
  {
    vouch::AgentIdentity agent = vouch::AgentIdentity::create();
    vouch::Vitals v(vouch::AgentIdentity::create());
    v.trust_agent(agent);
    vouch::HeartbeatSession session(agent, v.did());
    session.record_action("submit_claim:HC-001");
    session.record_api_call("https://api.example.com/orders", 120, "urn:x");
    const std::string one = session.build();
    check(one.find("\"lastCallAt\":\"") != std::string::npos && one.find("intentDriftScore") == std::string::npos,
          "the digest says when the last call was and carries no drift score");
    check(refused(v, one).empty(), "a session's first heartbeat passes");
    const std::string two = session.build();
    const std::string three = session.build();
    check(refused(v, three).empty(), "a skipped heartbeat within the limit passes");
    check(!refused(v, two).empty(), "an earlier heartbeat after a later one is refused");
    check(refused(v, session.retry()).empty() || session.interval_index() == 3, "a retry keeps the interval");
  }
  {
    vouch::AgentIdentity agent = vouch::AgentIdentity::create();
    vouch::Vitals::Options quick;
    quick.every = 0.2;
    quick.settings = "{\"maxMissed\": 1}";
    vouch::Vitals v(vouch::AgentIdentity::create(), quick);
    v.trust_agent(agent);
    vouch::HeartbeatSession session(agent, v.did());
    check(refused(v, session.build()).empty(), "a first heartbeat");
    std::this_thread::sleep_for(Ms(2500));
    const std::string late = refused(v, session.build());
    check(has(late, "lapsed") || has(late, "missed_heartbeats"), "a lapsed session is refused: " + late);
  }
  {
    const Keys k = keys_of("agent-1");
    std::atomic<bool> broken{true};
    vouch::AgentIdentity agent = vouch::AgentIdentity::from_backend(k.did, k.multikey, [&](const std::string& input) {
      if (broken) throw vouch::VouchError("the key service is down");
      return sign_b64(k.seed, input);
    });
    check(throws([&] { vouch::HeartbeatSession refused(agent, "did:web:vitals.example.com"); }, "post_quantum = false"),
          "a key held elsewhere is refused, naming the opt-out");
    vouch::HeartbeatSession session(agent, "did:web:vitals.example.com", "", false);
    check(throws([&] { session.build(); }, "key service is down"), "a signer that fails is said");
    check(session.interval_index() == 0, "a signer that fails moves nothing");
    broken = false;
    const std::string hb = session.build();
    check(field(hb, "interval_index") == "0" && field(hb, "canaryReveal") == "null",
          "the next call makes the same heartbeat");
  }
  {
    vouch::CanaryChain chain;
    const vouch::CanaryStep one = chain.next();
    const vouch::CanaryStep two = chain.next();
    check(one.reveal.empty() && commitment(two.reveal) == one.commitment && chain.has_pending_reveal(),
          "each step shows the secret promised before");
    const Keys k = keys_of("agent-1");
    Host host{start(sid(1)), k.seed, ""};
    const Json now = str("2026-03-01T12:00:00Z");
    const std::string first = new_secret(), other = new_secret(), next = new_secret();
    check(throws([&] { host.signed_step(build_event(now, first, other)); }, "shows no canary secret"),
          "a first heartbeat shows no secret");
    host.signed_step(build_event(now, first, ""));
    check(throws([&] { host.signed_step(build_event(now, next, "")); }, "must show the canary secret"),
          "a later one must show the secret");
    check(throws([&] { host.signed_step(build_event(now, next, other)); }, "does not open the commitment"),
          "and no other secret");
    host.seed = keys_of("agent-2").seed;
    check(throws([&] { host.signed_step(build_event(now, next, first)); }, "does not verify"),
          "a signature by another key is refused");
  }
  {
    vouch::AgentIdentity agent = vouch::AgentIdentity::create();
    vouch::Vitals v(vouch::AgentIdentity::create());
    std::vector<std::string> said;
    v.trust_agent(agent);
    agent.start_heartbeats(v, 60);
    check(has(agent.live_pass(), "LivePass"), "the timer keeps a live pass");
    check(throws([&] { agent.heartbeat(v.did()); }, "run on a timer"), "no hand-made beat beside a timer");
    check(throws([&] { agent.start_heartbeats(v, 60); }, "already run on a timer"), "one timer");
    agent.stop_heartbeats();
    check(agent.live_pass().empty(), "a stopped agent has no live pass");
    check(throws([&] { agent.start_heartbeats(v, 0); }, "above 0"), "every must be above 0");
  }
  // Against a sender of our own: the session id and interval of each heartbeat.
  const auto beats_against = [](const std::string& given, int& problems) {
    vouch::AgentIdentity agent = vouch::AgentIdentity::create();
    std::mutex mutex;
    std::vector<std::pair<std::string, std::string>> seen;
    std::atomic<int> told{0};
    agent.start_heartbeats(
        "did:web:vitals.example.com",
        [&](const std::string& hb) -> std::string {
          std::lock_guard<std::mutex> lock(mutex);
          seen.emplace_back(field(hb, "session_id"), field(hb, "interval_index"));
          if (given.empty()) throw std::runtime_error("no network here");
          return given;
        },
        0.03,
        [&](const std::string&) {
          told++;
          throw std::runtime_error("a failing handler");
        });
    std::this_thread::sleep_for(Ms(160));
    agent.stop_heartbeats();
    problems = told;
    return seen;
  };
  const auto same = [](const std::vector<std::pair<std::string, std::string>>& seen) {
    for (const auto& s : seen) {
      if (s != seen.front()) return false;
    }
    return seen.size() >= 3;
  };
  int problems = 0;
  for (const char* given : {"{\"ok\": false, \"reasons\": [\"canary_chain_broken\"]}",
                            "{\"ok\": false, \"reasons\": [\"request_too_old\"]}", "not an answer", ""}) {
    const auto seen = beats_against(given, problems);
    check(same(seen) && problems == static_cast<int>(seen.size()),
          std::string("the same heartbeat is sent again, and each problem told: ") + given);
  }
  for (const char* given : {"{\"ok\": true, \"words\": {\"toString\": 1}}",
                            "{\"ok\": false, \"words\": [1], \"reasons\": {\"a\": 1}}"}) {
    check(same(beats_against(given, problems)), std::string("an odd answer stops nothing: ") + given);
  }
  {
    vouch::AgentIdentity agent = vouch::AgentIdentity::create();
    agent.start_heartbeats(
        "did:web:vitals.example.com",
        [](const std::string&) -> std::string { return "{\"ok\": true, \"livePass\": {\"id\": \"p\", \"validUntil\": \"2999-01-01T00:00:00Z\"}}"; },
        1e300);
    check(has(agent.live_pass(), "\"p\""), "a live pass is kept");
    agent.stop_heartbeats();
    agent.start_heartbeats(
        "did:web:vitals.example.com", [](const std::string&) -> std::string { throw 1; }, 60);
    agent.stop_heartbeats();
    check(true, "an odd error from the sender ends nothing");
  }
  {
    // A handler that stops the heartbeats, on the first beat (the caller's
    // thread) and on a later one (the timer's thread), ends them at once.
    vouch::AgentIdentity agent = vouch::AgentIdentity::create();
    std::atomic<int> sent{0};
    agent.start_heartbeats(
        "did:web:vitals.example.com",
        [&](const std::string&) -> std::string {
          sent++;
          throw std::runtime_error("no network here");
        },
        60, [&](const std::string&) { agent.stop_heartbeats(); });
    check(sent == 1 && agent.live_pass().empty(), "stopping from the first beat's handler ends the timer");
    std::atomic<int> beats{0};
    agent.start_heartbeats(
        "did:web:vitals.example.com",
        [&](const std::string&) -> std::string { throw std::runtime_error("no network here"); }, 0.02,
        [&](const std::string&) {
          if (++beats == 2) agent.stop_heartbeats();
        });
    std::this_thread::sleep_for(Ms(200));
    check(beats == 2, "stopping from the timer's handler ends the timer");
    agent.stop_heartbeats();
  }
  const auto lapsed = beats_against("{\"ok\": false, \"reasons\": [\"session_lapsed\"]}", problems);
  check(lapsed.size() >= 2 && lapsed[0].first != lapsed[1].first, "a lapsed session is followed by a new one");
}

static void both_signatures() {
  vouch::AgentIdentity agent = vouch::AgentIdentity::create();
  vouch::AgentIdentity service = vouch::AgentIdentity::create();
  {
    vouch::Vitals v(service);
    v.trust_agent(agent.agent_line());
    const std::string hb = agent.heartbeat(v.did());
    check(parse(hb).at("proof").as_list().size() == 2, "a heartbeat has two signatures");
    Json one = parse(hb);
    one.set("proof", parse(hb).at("proof").as_list().at(0));
    check(has(refused(v, one.dump()), "post_quantum_required"), "a heartbeat with one signature is refused");
    Json second = parse(hb).at("proof").as_list().at(1);
    std::string value = second.at("proofValue").as_text();
    value[10] = value[10] == '2' ? '3' : '2';
    second.set("proofValue", str(value));
    Json changed = parse(hb);
    changed.set("proof", list({parse(hb).at("proof").as_list().at(0), second}));
    check(!refused(v, changed.dump()).empty(), "a changed second signature is refused");
    const Json answer = parse(v.answer(hb));
    check(answer.at("ok").as_boolean(), "both signatures pass");
    const Json pass = answer.at("livePass");
    check(pass.at("proof").as_list().size() == 2, "a live pass has two signatures");
    const std::string key = vouch::detail::HeartbeatAccess::mldsa_multikey(service), ed = v.did();
    check(vouch::LivePass::verify(pass.dump(), ed, "", 30, false, "", key).ok, "the live pass checks with both");
    check(vouch::LivePass::verify(pass.dump(), ed).reason.find("mldsa_key_missing") != std::string::npos,
          "without the second key it is refused");
    check(!vouch::LivePass::verify(pass.dump(), ed, "", 30, false, "", vouch::detail::HeartbeatAccess::mldsa_multikey(agent)).ok, "a wrong second key");
    check(vouch::LivePass::verify_quorum(pass.dump(), {ed}, 1, "", 30, "", {{ed, key}}).ok, "a quorum of one");
    agent.stop_heartbeats();
  }
  {
    vouch::Vitals unknown(service);
    check(has(refused(unknown, agent.heartbeat(unknown.did())), "mldsa_key_missing"), "no second key is known");
    agent.stop_heartbeats();
    vouch::Vitals wrong(service);
    wrong.trust_agent(agent.did(), vouch::detail::HeartbeatAccess::mldsa_multikey(service));
    check(!refused(wrong, agent.heartbeat(wrong.did())).empty(), "a wrong second key is refused");
    agent.stop_heartbeats();
  }
  {
    vouch::Vitals::Options options;
    options.agent_keys = {agent.agent_line()};
    vouch::Vitals v(service, options);
    check(refused(v, agent.heartbeat(v.did())).empty(), "an agent given by its line");
    check(throws([&] { agent.heartbeat(v.did(), false, false); }, "stop_heartbeats"),
          "an open session keeps its signatures");
    agent.stop_heartbeats();
  }
  {
    vouch::Vitals::Options options;
    options.post_quantum = false;
    options.require_post_quantum = false;
    vouch::Vitals v(service, options);
    const std::string hb = agent.heartbeat(v.did(), false, false);
    check(parse(hb).at("proof").find("cryptosuite") != nullptr, "one signature when asked");
    const Json pass = parse(v.check(hb));
    check(pass.at("proof").find("cryptosuite") != nullptr, "a live pass with one signature when asked");
    check(vouch::LivePass::verify(pass.dump(), v.did(), "", 30, false, "", "", false).ok, "checked on one");
    agent.stop_heartbeats();
  }
  {
    // An identity loaded from the Ed25519 keys alone.
    const Keys k = keys_of("agent-1");
    const std::string public_b64 = vouch::detail::base64_encode(vouch::multikey::decode(k.multikey).public_key);
    const vouch::AgentIdentity bare = vouch::AgentIdentity::load(k.did, k.seed, public_b64);
    check(throws([&] { bare.heartbeat(service.did()); }, "vouch init --add-post-quantum-key"),
          "an agent with no ML-DSA key is refused, naming the fix");
    check(throws([&] { vouch::Vitals v(bare); }, "vouch init --add-post-quantum-key"),
          "a service with no ML-DSA key is refused, naming the fix");
  }
}

int main(int, char** argv) {
  const std::string self = argv[0];
  const size_t slash = self.find_last_of('/');
  vectors = (slash == std::string::npos ? std::string(".") : self.substr(0, slash)) + "/../../../test-vectors";
  try {
    shared_vectors();
    answer_cases();
    sdk_and_attacks();
    both_signatures();
  } catch (const std::exception& e) {
    check(false, std::string("stopped: ") + e.what());
  }
  std::printf("heartbeat: %d passed, %d failed\n", passed, failures);
  return failures == 0 ? 0 : 1;
}
