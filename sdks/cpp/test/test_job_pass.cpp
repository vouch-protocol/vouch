// Job passes and session proofs in C++: the shared vectors
// (test-vectors/job/job-pass.json and session-proof.json) and the guard.
//
// A call under a card counted at a vitals service needs that card's job pass
// and a proof by the session key the pass names. The rules are the core's.
//
//   make test_job_pass && LD_LIBRARY_PATH=../lib ./test_job_pass [the test-vectors folder]

#include <chrono>
#include <cstdio>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include "vouch_guard.hpp"
#include "vouch_job.hpp"

using vouch::detail::Json;

static int passed = 0, failures = 0;
static std::string vectors = "../../../test-vectors/job";

static void check(bool cond, const std::string& name) {
  if (cond) {
    passed++;
  } else {
    std::printf("  FAIL %s\n", name.c_str());
    failures++;
  }
}

static Json load(const std::string& name) {
  std::ifstream in(vectors + "/" + name, std::ios::binary);
  std::stringstream text;
  text << in.rdbuf();
  return Json::parse(text.str());
}

static bool same(const std::string& a, const Json& b) {
  return vouch::canonicalize(a) == vouch::canonicalize(b.dump());
}

static std::vector<uint8_t> from_hex(const std::string& hex) {
  std::vector<uint8_t> out;
  for (size_t i = 0; i + 1 < hex.size(); i += 2) out.push_back(static_cast<uint8_t>(std::stoi(hex.substr(i, 2), nullptr, 16)));
  return out;
}

static Json request_of(const Json& cases, const std::string& what) {
  for (const Json& c : cases.as_list()) {
    if (c.at("what").as_text() == what) return c.at("request");
  }
  check(false, "no vector case: " + what);
  return Json();
}

static void pass_vectors(const Json& cases) {
  check(!cases.as_list().empty(), "there are job pass cases");
  for (const Json& c : cases.as_list()) {
    const std::string name = c.at("what").as_text();
    const Json answer = Json::parse(vouch::guard_session_refusal(c.at("request").dump()));
    const Json& refusal = answer.at("refusal");
    if (c.at("code").is_null()) {
      check(refusal.is_null(), name);
    } else {
      check(!refusal.is_null() && refusal.at("code").as_text() == c.at("code").as_text(), name);
    }
  }
}

static void proof_vectors() {
  const Json v = load("session-proof.json");
  const std::vector<uint8_t> seed = from_hex(v.at("sessionSeed").as_text());
  const std::string call = v.at("call").dump();
  const std::string secret = v.at("mldsaSecretKey").as_text();
  const std::string public_key = v.at("mldsaPublicKey").as_text();
  const std::string second_key = v.at("sessionMldsaKey").as_text();
  // An ML-DSA signature differs from run to run, so the second proof is checked
  // by verifying it.
  const Json made = Json::parse(vouch::job::session_proof(call, seed, v.at("created").as_text(), secret, public_key));
  check(made.as_list().size() == 2 && same(made.as_list().at(0).dump(), v.at("sessionProof").as_list().at(0)),
        "the Ed25519 proof is the vector's");
  check(vouch::job::session_proof_problem(made.dump(), call, v.at("sessionKey").as_text(), v.at("created").as_text(),
                                          second_key)
            .empty(),
        "both proofs hold");
  check(same(vouch::job::session_proof(call, seed, v.at("created").as_text(), "", "", false), v.at("oneSignature")),
        "one signature, as the vector says");
  bool named = false;
  try {
    vouch::job::session_proof(call, seed);
  } catch (const vouch::VouchError& e) {
    named = std::string(e.what()).find("post_quantum = false") != std::string::npos;
  }
  check(named, "a session proof with no ML-DSA key is refused, naming the opt-out");
  check(vouch::job::session_key_of(seed) == v.at("sessionKey").as_text(), "the session key is the vector's");
  const std::vector<uint8_t> short_seed(seed.begin(), seed.end() - 1);
  for (int which = 0; which < 2; which++) {
    bool refused = false;
    try {
      which == 0 ? vouch::job::session_proof(call, short_seed, "", secret, public_key)
                 : vouch::job::session_key_of(short_seed);
    } catch (const vouch::VouchError&) {
      refused = true;
    }
    check(refused, "a 31 byte seed is refused");
  }
  for (const Json& c : v.at("checks").as_list()) {
    const Json* named_key = c.find("sessionMldsaKey");
    const Json* required = c.find("requirePostQuantum");
    const std::string problem = vouch::job::session_proof_problem(
        c.at("sessionProof").dump(), c.at("call").dump(), v.at("sessionKey").as_text(), c.at("now").as_text(),
        named_key == nullptr ? second_key : named_key->is_null() ? std::string() : named_key->as_text(),
        required == nullptr || required->as_boolean());
    check(problem.empty() == c.at("ok").as_boolean(), "session proof check: " + c.at("what").as_text());
  }
  // A proof made with another ML-DSA key is not this session's.
  const Json other = Json::parse(vouch::generate_mldsa());
  const std::string theirs = vouch::job::session_proof(call, seed, v.at("created").as_text(),
                                                       other.at("secret_b64").as_text(), other.at("public_b64").as_text());
  check(!vouch::job::session_proof_problem(theirs, call, v.at("sessionKey").as_text(), v.at("created").as_text(),
                                           second_key)
             .empty(),
        "a proof by another ML-DSA key is refused");
}

struct Sent {
  Json credential, live_pass, session_proof;  // a null one is not sent
};

// A guard of its own each time, so no check is a replay of another. The shared
// vectors sign with the Ed25519 key alone.
static std::unique_ptr<vouch::Guard> new_guard(const std::string& owner) {
  Json policy = Json::parse(R"({"version": 1, "target": "acme-dev", "audit": false, "checks": {"revocation": false},
    "rules": [{"did": "*", "allow": [{"action": "run_tests", "resource": "job:*/*"}]}],
    "credential": {"requirePostQuantum": false}})");
  Json roots = Json::array();
  roots.push(Json::text(owner));
  Json trust = Json::object();
  trust.set("roots", std::move(roots));
  policy.set("trust", std::move(trust));
  vouch::GuardOptions options;
  options.replay_store = std::make_shared<vouch::MemoryReplayStore>();
  options.job_store = std::make_shared<vouch::job::MemoryJobStore>();
  options.log = [](const std::string&) {};
  // 2026-12-28T10:00:00Z, the vectors' time.
  options.clock = [] { return std::chrono::system_clock::from_time_t(1798452000); };
  return std::make_unique<vouch::Guard>(vouch::Policy::from_json(policy.dump()), options);
}

static std::string owner_of(const Json& credential) {
  const Json& issuer =
      credential.at("credentialSubject").at("delegationChain").as_list().at(0).at("parentCredential").at("issuer");
  return issuer.is_text() ? issuer.as_text() : issuer.at("id").as_text();
}

static std::string guard_code(const Sent& sent) {
  vouch::Call call("run_tests", sent.credential.at("credentialSubject").at("intent").at("resource").as_text());
  call.arguments = "{}";
  if (!sent.live_pass.is_null()) call.live_pass = sent.live_pass.dump();
  if (!sent.session_proof.is_null()) call.session_proof = sent.session_proof.dump();
  const vouch::Decision d = new_guard(owner_of(sent.credential))->check(sent.credential.dump(), call);
  return d.allowed() ? "allowed" : d.code();
}

static std::string tool_code(const Sent& sent) {
  Json meta = Json::object();
  meta.set("com.vouch-protocol/credential", sent.credential);
  if (!sent.live_pass.is_null()) meta.set("com.vouch-protocol/live-pass", sent.live_pass);
  if (!sent.session_proof.is_null()) meta.set(vouch::job::SESSION_PROOF_META_KEY, sent.session_proof);
  Json params = Json::object();
  params.set("name", Json::text("run_tests"));
  params.set("arguments", Json::object());
  params.set("_meta", std::move(meta));
  const vouch::Decision d = new_guard(owner_of(sent.credential))->check_tool_call(params.dump());
  return d.allowed() ? "allowed" : d.code();
}

// The same call as check_call takes it: the signed call, with the pass and
// the proof beside it.
static std::string call_code(const Sent& sent) {
  Json signed_call = Json::object();
  signed_call.set("action", Json::text("run_tests"));
  signed_call.set("arguments", Json::object());
  signed_call.set("credential", sent.credential);
  vouch::CheckCallOptions with;
  if (!sent.live_pass.is_null()) with.live_pass = sent.live_pass.dump();
  if (!sent.session_proof.is_null()) with.session_proof = sent.session_proof.dump();
  const vouch::Decision d = new_guard(owner_of(sent.credential))->check_call(signed_call.dump(), with);
  return d.allowed() ? "allowed" : d.code();
}

static void guard_wants_the_pass_and_the_proof(const Json& cases) {
  const Json request = request_of(cases, "the call has its job pass and a session proof");
  const Sent good{request.at("call"), request.at("livePass"), request.at("sessionProof")};

  const Json context = Json::parse(vouch::job::job_pass_context(good.credential.dump()));
  check(context.at("vitals").as_text() == request.at("job").at("vitals").as_text(), "the pass context names the vitals");
  check(context.at("cardDigest").as_text() == request.at("job").at("cardDigest").as_text(),
        "the pass context names the card");
  check(vouch::job::job_pass_context("{}").empty(), "another credential needs no job pass");

  // With both, the session step passes, and the job step goes on to the
  // counter: here a memory store, not the card's vitals.
  check(guard_code(good) == "job_wrong_store", "with the pass and the proof");
  Sent sent = good;
  sent.session_proof = Json();
  check(guard_code(sent) == "job_session_proof_missing", "without the session proof");
  sent = good;
  sent.live_pass = Json();
  check(guard_code(sent) == "job_pass_missing", "without the job pass");
  sent = good;
  sent.live_pass = request_of(cases, "a pass from another vitals service").at("livePass");
  check(guard_code(sent) == "job_pass_wrong_vitals", "a pass from another vitals service");
  sent = good;
  sent.session_proof = request_of(cases, "a session proof by another key").at("sessionProof");
  check(guard_code(sent) == "job_session_proof_invalid", "a session proof by another key");

  check(std::string(vouch::job::SESSION_PROOF_META_KEY) == "com.vouch-protocol/session-proof", "the meta key");
  check(tool_code(good) == "job_wrong_store", "a tool call with the pass and the proof");
  sent = good;
  sent.session_proof = Json();
  check(tool_code(sent) == "job_session_proof_missing", "a tool call without the session proof");

  check(call_code(good) == "job_wrong_store", "check_call with the pass and the proof");
  sent = good;
  sent.session_proof = Json();
  check(call_code(sent) == "job_session_proof_missing", "check_call without the session proof");
  sent = good;
  sent.live_pass = Json();
  check(call_code(sent) == "job_pass_missing", "check_call without the job pass");
  sent = good;
  sent.live_pass = request_of(cases, "a pass from another vitals service").at("livePass");
  check(call_code(sent) == "job_pass_wrong_vitals", "check_call with a pass from another vitals service");
  sent = good;
  sent.session_proof = request_of(cases, "a session proof by another key").at("sessionProof");
  check(call_code(sent) == "job_session_proof_invalid", "check_call with a session proof by another key");
}

int main(int argc, char** argv) {
  if (argc > 1) vectors = std::string(argv[1]) + "/job";
  const Json cases = load("job-pass.json").at("cases");
  pass_vectors(cases);
  proof_vectors();
  guard_wants_the_pass_and_the_proof(cases);
  std::printf("job passes: %d passed, %d failed\n", passed, failures);
  return failures == 0 ? 0 : 1;
}
