// C++ guards on two servers count one job card at one vitals service (a
// Python vouch vitals --counter), the way Python, TypeScript and Go guards do:
// one limit across guards, one use of each signed call, one stop, every call
// refused while the counter is down, and only the vitals service's own signed
// answer to this very request believed. A Python guard shares the card.
//
//   make test_job_vitals && LD_LIBRARY_PATH=../lib ./test_job_vitals
//
// It runs packages/sdk-ts/tests/helpers/vitals_counter.py with $VOUCH_PYTHON
// (default python3) and PYTHONPATH at the repository. On CI (CI=true) a
// missing Python package is a failure; elsewhere the test says so and skips.

#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <thread>

#include "vouch_call.hpp"
#include "vouch_guard.hpp"
#include "vouch_job.hpp"
#include "vouch_job_vitals.hpp"
#include "vouch_heartbeat.hpp"
#include "vouch_media.hpp"  // the keys of a test identity

namespace fs = std::filesystem;
using vouch::detail::Json;

static int passed = 0, failures = 0;

static void check(bool cond, const std::string& name) {
  if (cond) {
    passed++;
  } else {
    std::printf("  FAIL %s\n", name.c_str());
    failures++;
  }
}

static const fs::path kRepo = fs::absolute(fs::path("..") / ".." / "..");

static std::string python() {
  const char* p = std::getenv("VOUCH_PYTHON");
  return p != nullptr && *p != '\0' ? p : "python3";
}

// The Python vitals service: one JSON command per line in, one answer out.
class PythonVitals {
 public:
  // With `both`, `owner` is an agent line and the service signs and asks for
  // both signatures.
  explicit PythonVitals(const std::string& owner, bool both = false) {
    int in[2], out[2];
    if (::pipe(in) != 0 || ::pipe(out) != 0) throw std::runtime_error("no pipe");
    home_ = fs::temp_directory_path() / ("vouch-vitals-cpp-" + std::to_string(::getpid()));
    fs::create_directories(home_);
    pid_ = ::fork();
    if (pid_ == 0) {
      ::dup2(in[0], 0);
      ::dup2(out[1], 1);
      ::close(in[1]);
      ::close(out[0]);
      ::setenv("PYTHONPATH", kRepo.c_str(), 1);
      ::setenv("HOME", home_.c_str(), 1);
      ::setenv("VOUCH_DIR", (home_ / ".vouch").c_str(), 1);
      for (const char* name : {"VOUCH_KEY", "VOUCH_DID", "VOUCH_GRANT", "VOUCH_POLICY"}) ::unsetenv(name);
      const std::string script = (kRepo / "packages" / "sdk-ts" / "tests" / "helpers" / "vitals_counter.py").string();
      const std::string py = python();
      ::execlp(py.c_str(), py.c_str(), script.c_str(), owner.c_str(), both ? "--both-signatures" : static_cast<char*>(nullptr),
               static_cast<char*>(nullptr));
      std::_Exit(127);
    }
    ::close(in[0]);
    ::close(out[1]);
    to_ = ::fdopen(in[1], "w");
    from_ = ::fdopen(out[0], "r");
    const Json started = Json::parse(line());
    url = started.at("url").as_text();
    vitals = started.at("vitals").as_text();
    store_id = started.at("storeId").as_text();
    const Json* second = started.find("mldsa");
    if (second != nullptr) mldsa = second->as_text_or_empty();
  }
  ~PythonVitals() {
    if (to_ != nullptr) std::fclose(to_);
    int status = 0;
    for (int i = 0; i < 150 && ::waitpid(pid_, &status, WNOHANG) == 0; i++) ::usleep(100000);
    ::kill(pid_, SIGKILL);
    ::waitpid(pid_, &status, 0);
    if (from_ != nullptr) std::fclose(from_);
    std::error_code ignored;
    fs::remove_all(home_, ignored);
  }

  Json send(const Json& command) {
    const std::string text = command.dump() + "\n";
    std::fwrite(text.data(), 1, text.size(), to_);
    std::fflush(to_);
    return Json::parse(line());
  }

  std::string url, vitals, store_id, mldsa;

 private:
  std::string line() {
    std::string out;
    for (int c = std::fgetc(from_); c != EOF && c != '\n'; c = std::fgetc(from_)) out.push_back(static_cast<char>(c));
    if (out.empty()) throw std::runtime_error("the Python vitals service said nothing");
    return out;
  }

  pid_t pid_ = -1;
  FILE* to_ = nullptr;
  FILE* from_ = nullptr;
  fs::path home_;
};

// Most of these tests are about counting at a vitals service, so their agents
// hold the Ed25519 key alone and their guards take that alone. The tests with
// both signatures are below them.
static vouch::AgentIdentity new_agent() {
  char* err = nullptr;
  const std::string kp = vouch::detail::take(vouch_generate_ed25519(&err), err);
  return vouch::AgentIdentity::load(vouch::detail::json_string(kp, "did_key"), vouch::detail::json_string(kp, "seed_b64"),
                            vouch::detail::json_string(kp, "public_b64"));
}

static const char* kTools =
    R"([{"name": "crm_lookup", "arguments": ["customer_id"]}, {"name": "run_tests"},)"
    R"( {"name": "deploy", "arguments": ["env"]}, {"name": "send_email", "arguments": ["to", "body"]}])";
static const char* kPrompt = "Look up 2 customers, run the tests, deploy, and email asha@acme.com when done";
static const char* kTarget = "acme-dev";

struct Family {
  vouch::AgentIdentity owner = new_agent();
  vouch::AgentIdentity agent = new_agent();
  PythonVitals vitals{owner.did()};
  std::string card, card_id;

  Family() {
    vouch::JobCardOptions options;
    options.to = agent.did();
    options.tools_json = kTools;
    options.target = kTarget;
    options.store = store();
    options.approve = [](const std::string&, const std::string&) { return true; };
    card = owner.job_card(kPrompt, options);
    card_id = Json::parse(card).at("credentialSubject").at("intent").at("resource").as_text().substr(4);
  }

  std::shared_ptr<vouch::job::VitalsJobStore> store(const std::string& url = std::string(),
                                                     const std::string& did = std::string(),
                                                     const std::string& id = std::string(),
                                                     std::chrono::milliseconds wait = std::chrono::milliseconds(2000)) {
    return std::make_shared<vouch::job::VitalsJobStore>(url.empty() ? vitals.url : url, did.empty() ? vitals.vitals : did,
                                                        id.empty() ? vitals.store_id : id, "", wait,
                                                        vouch::Network(), "", false);
  }

  std::unique_ptr<vouch::Guard> server(std::shared_ptr<vouch::job::JobStore> at,
                                       const std::string& root = std::string()) const {
    Json policy = Json::parse(R"({"version": 1, "target": "acme-dev", "audit": false, "checks": {"revocation": false},
      "credential": {"requirePostQuantum": false},
      "rules": [{"did": "*", "allow": [{"action": "*", "target": "*", "resource": "**"}]}]})");
    Json trust = Json::object();
    Json roots = Json::array();
    roots.push(Json::text(root.empty() ? owner.did() : root));
    trust.set("roots", roots);
    policy.set("trust", trust);
    vouch::GuardOptions options;
    options.replay_store = std::make_shared<vouch::MemoryReplayStore>();
    options.job_store = std::move(at);
    return std::make_unique<vouch::Guard>(vouch::Policy::from_json(policy.dump()), options);
  }

  std::string sign(const std::string& action, const std::string& arguments) const {
    vouch::SignOptions options;
    options.parent_credential = card;
    options.post_quantum = false;
    return agent.sign(action, kTarget, vouch::job::call_resource(card_id, arguments), options);
  }

  std::string at(const vouch::Guard& guard, const std::string& credential, const std::string& action,
                 const std::string& arguments) const {
    vouch::Call call(action, vouch::job::call_resource(card_id, arguments));
    call.arguments = arguments;
    const vouch::Decision d = guard.check(credential, call);
    if (d.allowed()) return "allowed";
    return d.code().empty() ? d.reason() : d.code();
  }

  std::string call(const vouch::Guard& guard, const std::string& action, const std::string& arguments = "{}") const {
    return at(guard, sign(action, arguments), action, arguments);
  }

  std::string python(const std::string& credential, const std::string& action, const std::string& arguments = "{}") {
    Json command = Json::object();
    command.set("op", Json::text("check"));
    command.set("credential", Json::parse(credential));
    command.set("action", Json::text(action));
    command.set("arguments", Json::parse(arguments));
    const Json said = vitals.send(command);
    if (said.at("allowed").as_boolean()) return "allowed";
    return said.at("code").as_text_or_empty();
  }

  void stop() {
    Json command = Json::object();
    command.set("op", Json::text("stop"));
    command.set("stop", Json::parse(owner.sign_job_stop(card)));
    command.set("card", Json::parse(card));
    check(vitals.send(command).at("ok").as_boolean(), "the owner's stop is taken");
  }

  size_t counted() {
    Json command = Json::object();
    command.set("op", Json::text("counts"));
    return vitals.send(command).at("lines").as_list().size();
  }

  void op(const char* what) {
    Json command = Json::object();
    command.set("op", Json::text(what));
    vitals.send(command);
  }
};

static void one_limit_one_use_one_stop() {
  Family f;
  auto a = f.server(f.store());
  auto b = f.server(f.store());
  const std::string c1 = R"({"customer_id": "C1"})";
  check(f.call(*a, "crm_lookup", c1) == "allowed", "C1 at the first server");
  const std::string c2 = R"({"customer_id": "C2"})";
  check(f.python(f.sign("crm_lookup", c2), "crm_lookup", c2) == "allowed", "C2 at the Python server");
  check(f.call(*b, "crm_lookup", c1) == "allowed", "C1 again at the second server");
  check(f.call(*b, "crm_lookup", R"({"customer_id": "C3"})") == "job_full", "a third customer is full");
  check(f.call(*a, "crm_lookup", R"({"customer_id": "C4"})") == "job_full", "and full at the first server too");
  const std::string credential = f.sign("crm_lookup", c1);
  check(f.at(*a, credential, "crm_lookup", c1) == "allowed", "a signed call at one server");
  check(f.at(*b, credential, "crm_lookup", c1) == "job_already_used", "is used at the other");
  check(f.python(credential, "crm_lookup", c1) == "job_already_used", "and at the Python one");
  check(f.call(*a, "deploy", R"({"env": "prod"})") == "job_ask", "a deploy asks the owner");
  check(f.call(*b, "run_tests") == "allowed", "a free call runs");
  f.stop();
  check(f.call(*a, "run_tests") == "job_stopped", "after the stop, free calls are refused");
  check(f.call(*b, "crm_lookup", c1) == "job_stopped", "and limited ones, at every server");
  check(f.python(f.sign("run_tests", "{}"), "run_tests") == "job_stopped", "and at the Python one");
  check(!f.store()->still_allowed(f.sign("run_tests", "{}")), "the last look says stopped");
}

// After the owner's stop, a call with no job pass says the job was stopped,
// the refusal every guard gives: the guard asks the counter's signed look
// first. Before the stop it is the missing pass.
static void after_a_stop_no_pass_says_stopped() {
  Family f;
  Json command = Json::object();
  command.set("op", Json::text("vitalsCard"));
  command.set("agent", Json::text(f.agent.did()));
  const Json made = f.vitals.send(command);
  const std::string card = made.at("card").dump();
  const std::string vitals = made.at("vitals").as_text();
  Json policy = Json::parse(R"({"version": 1, "target": "acme-dev", "audit": false, "checks": {"revocation": false},
      "credential": {"requirePostQuantum": false},
    "rules": [{"did": "*", "allow": [{"action": "*", "target": "*", "resource": "**"}]}]})");
  Json trust = Json::object();
  Json roots = Json::array();
  roots.push(made.at("owner"));
  trust.set("roots", roots);
  policy.set("trust", trust);
  vouch::GuardOptions options;
  options.replay_store = std::make_shared<vouch::MemoryReplayStore>();
  options.job_store = f.store(made.at("url").as_text(), vitals, vitals);
  vouch::Guard guard(vouch::Policy::from_json(policy.dump()), options);
  const std::string card_id = made.at("card").at("credentialSubject").at("intent").at("resource").as_text().substr(4);
  const auto run_tests = [&]() {
    vouch::SignOptions signing;
    signing.parent_credential = card;
    signing.post_quantum = false;
    const std::string credential = f.agent.sign("run_tests", kTarget, vouch::job::call_resource(card_id, "{}"), signing);
    vouch::Call call("run_tests", vouch::job::call_resource(card_id, "{}"));
    call.arguments = "{}";
    const vouch::Decision d = guard.check(credential, call);
    return d.allowed() ? std::string("allowed") : d.code();
  };
  check(run_tests() == "job_pass_missing", "before the stop, a call with no job pass is refused for it");
  Json stop = Json::object();
  stop.set("op", Json::text("stopVitalsCard"));
  check(f.vitals.send(stop).at("ok").as_boolean(), "the owner's stop of the vitals card is taken");
  check(run_tests() == "job_stopped", "after the stop, the same refusal says the job was stopped");
}

// A call under a card that a vitals service counts carries the job pass and
// session proof of the agent's heartbeats. Without them the guard refuses it.
static void a_vitals_card_call_carries_its_pass_and_proof() {
  Family f;
  Json command = Json::object();
  command.set("op", Json::text("vitalsCard"));
  command.set("agent", Json::text(f.agent.did()));
  const Json made = f.vitals.send(command);
  const std::string url = made.at("url").as_text();
  const std::string vitals = made.at("vitals").as_text();
  const auto guard = f.server(f.store(url, vitals, vitals), made.at("owner").as_text());
  vouch::HelperOptions under;
  under.parent_credential = made.at("card").dump();
  // The family's agent holds the Ed25519 key alone, so its helper and its calls sign with that key alone.
  under.post_quantum = false;
  const vouch::AgentIdentity helper = f.agent.helper({"run_tests"}, under);
  std::string code;
  vouch::McpSession session(
      [](const std::string&) {
        return std::string(R"({"tools": [{"name": "run_tests", "inputSchema": {"type": "object"},)"
                           R"( "_meta": {"com.vouch-protocol/intent": {"arguments": "all"}}}]})");
      },
      [&](const vouch::ToolRequest& request) {
        Json params = Json::object();
        params.set("name", Json::text(request.name));
        params.set("arguments", Json::parse(request.arguments));
        params.set("_meta", Json::parse(request.meta));
        const vouch::Decision d =
            guard->check_tool_call(params.dump(), std::string(), std::string(), R"({"type": "object"})");
        code = d.allowed() ? std::string("allowed") : d.code();
        return std::string("{}");
      });
  const auto call = [&] {
    code = "not sent";
    vouch::CallOptions one;
    one.post_quantum = false;
    helper.call(session, "run_tests", "{}", one);
    return code;
  };
  check(call() == "job_pass_missing", "with no heartbeats the call has no job pass");
  check(helper.job_pass().empty(), "no job pass before the heartbeats");
  std::vector<std::string> problems;
  vouch::HeartbeatsAtOptions at;
  at.every = 3600;
  at.on_problem = [&](const std::string& why) { problems.push_back(why); };
  helper.start_heartbeats_at(url, at);
  std::string said = call();
  check(said == "allowed", "the call carries its job pass and session proof: " + said);
  check(!helper.job_pass().empty() && helper.job_pass() == helper.job_pass(), "the job pass is kept");
  helper.stop_heartbeats();
  helper.start_heartbeats_at(url, at);
  said = call();
  check(said == "allowed", "the next session goes on at once: " + said);
  helper.stop_heartbeats();
  check(problems.empty(), "no problems: " + (problems.empty() ? std::string() : problems.front()));
  bool refused = false;
  try {
    vouch::HeartbeatsAtOptions other;
    other.card = f.card;
    f.owner.start_heartbeats_at(url, other);
  } catch (const vouch::VouchError&) {
    refused = true;
  }
  check(refused, "a card that no vitals service counts has no such heartbeats");
}

// A guard the card names in watchedBy reports each try outside the card to
// the vitals service, in the background: its answer comes at once, and the
// vitals service, checking each try again itself, pauses the agent after
// three. A guard with a key but no vitals store does not start.
static void a_watching_guard_reports_tries_in_the_background() {
  Family f;
  auto watcher = std::make_shared<const vouch::AgentIdentity>(new_agent());
  Json command = Json::object();
  command.set("op", Json::text("watchedTries"));
  command.set("guard", Json::text(watcher->did()));
  command.set("n", Json::integer(3));
  const Json made = f.vitals.send(command);
  const auto& tries = made.at("tries").as_list();
  check(tries.size() == 3, "the helper made three tries outside the card");
  const std::string vitals = made.at("vitals").as_text();
  Json policy = Json::parse(R"({"version": 1, "target": "acme-dev", "audit": false, "checks": {"revocation": false},
      "credential": {"requirePostQuantum": false},
    "rules": [{"did": "*", "allow": [{"action": "*", "target": "*", "resource": "**"}]}]})");
  Json trust = Json::object();
  Json roots = Json::array();
  roots.push(made.at("owner"));
  trust.set("roots", roots);
  policy.set("trust", trust);
  // The watcher holds no ML-DSA key, so it signs its reports with one.
  policy.set("signing", Json::parse(R"({"hybrid": false})"));
  vouch::GuardOptions alone;
  alone.replay_store = std::make_shared<vouch::MemoryReplayStore>();
  alone.identity = watcher;
  bool refused = false;
  try {
    vouch::Guard no_store(vouch::Policy::from_json(policy.dump()), alone);
  } catch (const vouch::PolicyError&) {
    refused = true;
  }
  check(refused, "a guard with a key and no vitals store does not start");
  vouch::GuardOptions options;
  options.replay_store = std::make_shared<vouch::MemoryReplayStore>();
  options.job_store = f.store(made.at("url").as_text(), vitals, vitals);
  options.identity = watcher;
  // The guard's clock stands still, 2 seconds back: each report it sends
  // carries that time.
  const auto fixed = std::chrono::time_point_cast<std::chrono::seconds>(std::chrono::system_clock::now()) -
                     std::chrono::seconds(2);
  options.clock = [fixed] { return std::chrono::system_clock::time_point(fixed); };
  vouch::Guard guard(vouch::Policy::from_json(policy.dump()), options);
  int outside = 0;
  for (const Json& t : tries) {
    const Json& credential = t.at("credential");
    vouch::Call call("read_file", credential.at("credentialSubject").at("intent").at("resource").as_text());
    call.arguments = t.at("arguments").dump();
    call.live_pass = t.at("livePass").dump();
    call.session_proof = t.at("sessionProof").dump();
    const vouch::Decision d = guard.check(credential.dump(), call);
    if (!d.allowed() && d.code() == "job_outside") outside++;
  }
  check(outside == 3, "each try is refused as outside the card");
  const std::string agent = made.at("agent").as_text();
  bool paused = false;
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
  while (!paused && std::chrono::steady_clock::now() < deadline) {
    Json ask = Json::object();
    ask.set("op", Json::text("watchedPaused"));
    const Json said = f.vitals.send(ask);
    const auto& list = said.at("paused").as_list();
    paused = list.size() == 1 && list[0].as_text() == agent;
    if (!paused) std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  check(paused, "the vitals service paused the agent after three reported tries");
  check(guard.reports_sent() >= 1, "the guard says it sent a report the vitals service read");
  Json times_ask = Json::object();
  times_ask.set("op", Json::text("watchedReportTimes"));
  const Json times = f.vitals.send(times_ask);
  const std::string want = vouch::job::detail::protocol_time(fixed);
  bool all_fixed = !times.at("times").as_list().empty();
  for (const Json& at : times.at("times").as_list()) all_fixed = all_fixed && at.as_text() == want;
  check(all_fixed, "each report carries the guard's own time, not the computer's");
}

static void down_and_back() {
  Family f;
  auto a = f.server(f.store());
  check(f.call(*a, "run_tests") == "allowed", "a free call runs");
  f.op("down");
  check(f.call(*a, "run_tests") == "job_store_unavailable", "while the counter is down, free calls are refused");
  check(f.call(*a, "crm_lookup", R"({"customer_id": "C1"})") == "job_store_unavailable", "and limited ones");
  f.op("up");
  check(f.counted() == 0, "nothing was counted while it was down");
  check(f.call(*a, "crm_lookup", R"({"customer_id": "C1"})") == "allowed", "back up, calls run");
}

static void only_its_vitals() {
  Family f;
  const vouch::AgentIdentity other = new_agent();
  auto wrong_did = f.server(f.store("", other.did()));
  check(f.call(*wrong_did, "run_tests") == "job_store_unavailable", "an answer from another DID does not check out");
  auto wrong_store = f.server(f.store("", "", "st_other"));
  check(f.call(*wrong_store, "run_tests") != "allowed", "a guard counting at another store refuses");
  check(f.counted() == 0, "nothing was counted");
}

// The policy of a guard that asks for both signatures, the default.
static Json both_policy(const std::string& owner_did, const std::string& owner_mldsa, const std::string& vitals_did = "",
                        const std::string& vitals_mldsa = "") {
  Json policy = Json::parse(R"({"version": 1, "target": "acme-dev", "audit": false, "checks": {"revocation": false},
      "rules": [{"did": "*", "allow": [{"action": "*", "target": "*", "resource": "**"}]}]})");
  Json keys = Json::object();
  const auto pin = [&keys](const std::string& did, const std::string& mldsa) {
    Json one = Json::object();
    one.set("ed25519", Json::text(did.substr(8)));
    one.set("mldsa", Json::text(mldsa));
    keys.set(did, one);
  };
  pin(owner_did, owner_mldsa);
  if (!vitals_did.empty()) pin(vitals_did, vitals_mldsa);
  Json roots = Json::array();
  roots.push(Json::text(owner_did));
  Json trust = Json::object();
  trust.set("roots", roots);
  trust.set("keys", keys);
  policy.set("trust", trust);
  return policy;
}

static std::string second_key_of(const vouch::AgentIdentity& identity) {
  return vouch::detail::HeartbeatAccess::mldsa_multikey(identity);
}

static void both_signatures() {
  const vouch::AgentIdentity owner = vouch::AgentIdentity::create();
  const vouch::AgentIdentity agent = vouch::AgentIdentity::create();
  PythonVitals vitals(owner.agent_line(), true);
  check(!vitals.mldsa.empty(), "the service says its ML-DSA key");
  const auto store = [&](const std::string& mldsa, bool require = true) {
    return std::make_shared<vouch::job::VitalsJobStore>(vitals.url, vitals.vitals, vitals.store_id, "",
                                                        std::chrono::milliseconds(2000),
                                                        vouch::Network(), mldsa, require);
  };
  vouch::JobCardOptions card_options;
  // The card names the agent's two keys.
  card_options.to = agent.agent_line();
  card_options.tools_json = kTools;
  card_options.target = kTarget;
  card_options.store = store(vitals.mldsa);
  card_options.approve = [](const std::string&, const std::string&) { return true; };
  const std::string card = owner.job_card(kPrompt, card_options);
  const std::string card_id = Json::parse(card).at("credentialSubject").at("intent").at("resource").as_text().substr(4);
  const std::string owner_key = second_key_of(owner);
  const auto call = [&](std::shared_ptr<vouch::job::JobStore> at, const Json& policy) {
    vouch::GuardOptions options;
    options.replay_store = std::make_shared<vouch::MemoryReplayStore>();
    options.job_store = std::move(at);
    vouch::Guard guard(vouch::Policy::from_json(policy.dump()), options);
    vouch::SignOptions signing;
    signing.parent_credential = card;
    const std::string resource = vouch::job::call_resource(card_id, "{}");
    vouch::Call one("run_tests", resource);
    one.arguments = "{}";
    const vouch::Decision d = guard.check(agent.sign("run_tests", kTarget, resource, signing), one);
    return d.allowed() ? std::string("allowed") : d.code().empty() ? d.reason() : d.code();
  };
  const Json plain = both_policy(owner.did(), owner_key);
  check(call(store(vitals.mldsa), plain) == "allowed", "both signatures, the service's key given to the store");
  check(call(store(""), plain) == "job_store_unavailable", "with no second key for the service, refused");
  check(call(store(""), both_policy(owner.did(), owner_key, vitals.vitals, vitals.mldsa)) == "allowed",
        "the service's key pinned in the policy");
  check(call(store(owner_key), plain) == "job_store_unavailable", "a wrong second key is refused");
  check(call(store("", false), plain) == "allowed", "the opt-out takes the Ed25519 signature alone");
}

// A guard signs its reports with both signatures, so one with no ML-DSA key
// does not start.
static void a_reporting_guard_needs_both_keys() {
  const vouch::AgentIdentity owner = vouch::AgentIdentity::create();
  Json policy = both_policy(owner.did(), second_key_of(owner));
  const std::string did = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
  vouch::GuardOptions options;
  options.replay_store = std::make_shared<vouch::MemoryReplayStore>();
  options.job_store = std::make_shared<vouch::job::VitalsJobStore>("http://127.0.0.1:1", did, "st_1");
  options.identity = std::make_shared<const vouch::AgentIdentity>(new_agent());
  std::string said;
  try {
    vouch::Guard guard(vouch::Policy::from_json(policy.dump()), options);
  } catch (const vouch::PolicyError& e) {
    said = e.what();
  }
  check(said.find("vouch init --add-post-quantum-key") != std::string::npos, "refused, naming the fix: " + said);
  policy.set("signing", Json::parse(R"({"hybrid": false})"));
  vouch::Guard one_signature(vouch::Policy::from_json(policy.dump()), options);
  options.identity = std::make_shared<const vouch::AgentIdentity>(vouch::AgentIdentity::create());
  vouch::Guard both(vouch::Policy::from_json(both_policy(owner.did(), second_key_of(owner)).dump()), options);
}

// The guard takes the vitals service's ML-DSA key from the job card only when
// its policy pins the card's owner.
static void the_card_names_the_counters_key() {
  const vouch::AgentIdentity owner = vouch::AgentIdentity::create();
  const vouch::AgentIdentity agent = vouch::AgentIdentity::create();
  const vouch::AgentIdentity counter = vouch::AgentIdentity::create();
  const std::string counter_key = second_key_of(counter);
  const std::string now = vouch::job::detail::protocol_time(std::chrono::system_clock::now());
  Json body = Json::parse(R"({"title": "Run the tests", "endsIn": 3600, "lines": [{"action": "run_tests"}]})");
  body.set("vitals", Json::text(counter.did() + "=" + counter_key));
  Json ask = Json::object();
  ask.set("body", body);
  ask.set("cardId", vouch::job::detail::ask("job.newIds", Json::object()).at("cardId"));
  ask.set("storeId", vouch::job::detail::ask("job.newIds", Json::object()).at("storeId"));  // the vitals takes its place
  ask.set("nowIso", Json::text(now));
  ask.set("ownerDid", Json::text(owner.did()));
  ask.set("agentDid", Json::text(agent.agent_line()));
  ask.set("target", Json::text(kTarget));
  ask.set("mldsaPublicKey", Json::text(second_key_of(owner)));
  const Json issued = vouch::job::detail::ask("job.issue", std::move(ask));
  const Json keys = vouch::detail::MediaAccess::keys(owner);
  Json grant = Json::object();
  grant.set("issuer", Json::text(owner.did()));
  grant.set("intent", issued.at("intent"));
  grant.set("now", Json::text(now));
  grant.set("validFrom", issued.at("validFrom"));
  grant.set("validSeconds", issued.at("validSeconds"));
  grant.set("postQuantum", Json::boolean(true));
  for (const char* name : {"ed25519Seed", "mldsaSecretKey", "mldsaPublicKey"}) grant.set(name, keys.at(name));
  const Json card = Json::parse(vouch::issue_credential(grant.dump()));
  const auto store = std::make_shared<vouch::job::VitalsJobStore>("http://127.0.0.1:1", counter.did(), "st_1");

  const auto key_read = [&](const Json& pins) {
    const auto keyed = vouch::guard_detail::keyed_store(store, pins, card, false);
    return dynamic_cast<const vouch::job::VitalsKeyed&>(*keyed).mldsa_key();
  };
  const Json pins = both_policy(owner.did(), second_key_of(owner)).at("trust").at("keys");
  check(key_read(pins) == counter_key, "the key the card names is read, the owner being pinned");
  check(key_read(Json::object()).empty(), "with the owner not pinned the card's key is not taken");
}

static void addresses() {
  const std::string did = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
  for (const char* bad : {"http://vitals.example.com", "ftp://127.0.0.1", "http://user:pw@127.0.0.1:1", "x"}) {
    bool refused = false;
    try {
      vouch::job::VitalsJobStore store(bad, did, "st_1");
    } catch (const std::exception&) {
      refused = true;
    }
    check(refused, std::string(bad) + " is refused");
  }
  bool refused = false;
  try {
    vouch::job::VitalsJobStore store("https://vitals.example.com", "did:web:x", "st_1");
  } catch (const std::exception&) {
    refused = true;
  }
  check(refused, "a vitals DID that is no did:key is refused");
  vouch::job::VitalsJobStore store("http://127.0.0.1:1", did, "st_1");
  check(Json::parse(store.take("{}", "{}")).at("answer").as_text() == "unavailable", "take without the call");
  check(Json::parse(store.count("{}", "{}", "", "", "")).at("answer").as_text() == "unavailable",
        "nothing answers: unavailable");
  bool threw = false;
  try {
    store.stop();
  } catch (const std::exception&) {
    threw = true;
  }
  check(threw, "the owner's stop is not taken here");
}

// A counter elsewhere that counts every call and then says `look` at the last
// look: the guard runs the call only when the last look says allowed.
class TwoAnswers : public vouch::job::JobStore, public vouch::job::SignedCallCounter {
 public:
  explicit TwoAnswers(std::string look) : look_(std::move(look)) {}
  const std::string& store_id() const override { return id_; }
  std::string count(const std::string&, const std::string&, const std::string&, const std::string&,
                    const std::string&) override {
    counted++;
    return R"({"answer": "allowed"})";
  }
  std::string last_look(const std::string&, const std::string&) override {
    looks++;
    return look_;
  }
  std::string take(const std::string&, const std::string&, const std::string&) override { return "{}"; }
  std::string free(const std::string&) override { return "{}"; }
  void stop(const std::string&, const std::string&, const std::string&) override {}
  std::string read() const override { return "{}"; }
  void approve(int64_t, const std::string&, const std::string&, const std::string&) override {}
  int counted = 0, looks = 0;

 private:
  std::string id_ = vouch::job::MemoryJobStore().store_id(), look_;
};

static void the_last_look_decides() {
  for (const char* look : {"allowed", "stopped", "unavailable", "something else"}) {
    const vouch::AgentIdentity owner = new_agent();
    const vouch::AgentIdentity agent = new_agent();
    auto store = std::make_shared<TwoAnswers>(look);
    vouch::JobCardOptions options;
    options.to = agent.did();
    options.tools_json = kTools;
    options.target = kTarget;
    options.store = store;
    options.approve = [](const std::string&, const std::string&) { return true; };
    const std::string card = owner.job_card(kPrompt, options);
    const std::string card_id =
        Json::parse(card).at("credentialSubject").at("intent").at("resource").as_text().substr(4);
    Json policy = Json::parse(R"({"version": 1, "target": "acme-dev", "audit": false, "checks": {"revocation": false},
      "credential": {"requirePostQuantum": false},
      "rules": [{"did": "*", "allow": [{"action": "*", "target": "*", "resource": "**"}]}]})");
    Json trust = Json::object();
    Json roots = Json::array();
    roots.push(Json::text(owner.did()));
    trust.set("roots", roots);
    policy.set("trust", trust);
    vouch::GuardOptions guard_options;
    guard_options.replay_store = std::make_shared<vouch::MemoryReplayStore>();
    guard_options.job_store = store;
    vouch::Guard guard(vouch::Policy::from_json(policy.dump()), guard_options);
    const std::string args = R"({"customer_id": "C1"})";
    vouch::SignOptions sign;
    sign.parent_credential = card;
    sign.post_quantum = false;
    vouch::Call call("crm_lookup", vouch::job::call_resource(card_id, args));
    call.arguments = args;
    const vouch::Decision d =
        guard.check(agent.sign("crm_lookup", kTarget, vouch::job::call_resource(card_id, args), sign), call);
    const std::string said = d.allowed() ? "allowed" : d.code();
    const std::string want = std::string(look) == "allowed"   ? "allowed"
                             : std::string(look) == "stopped" ? "job_stopped"
                                                              : "job_store_unavailable";
    check(said == want, std::string("a last look of ") + look + " gives " + want + ", not " + said);
    check(store->counted == 1 && store->looks == 1, std::string("counted once and looked once: ") + look);
  }
}

int main() {
  addresses();
  the_last_look_decides();
  a_reporting_guard_needs_both_keys();
  the_card_names_the_counters_key();
  const std::string probe = python() + " -c 'import uvicorn, vouch.servers.vitals.count, vouch.job.vitals' 2>/dev/null";
  ::setenv("PYTHONPATH", kRepo.c_str(), 1);
  if (std::system(probe.c_str()) != 0) {
    const char* ci = std::getenv("CI");
    std::printf("%s cannot run a vitals counter: install the Python package with pip install -e \".[vitals]\"\n",
                python().c_str());
    if (ci != nullptr && std::string(ci) == "true") return 1;
    std::printf("job vitals: %d passed, %d failed (the Python counter tests were skipped)\n", passed, failures);
    return failures == 0 ? 0 : 1;
  }
  one_limit_one_use_one_stop();
  after_a_stop_no_pass_says_stopped();
  a_vitals_card_call_carries_its_pass_and_proof();
  a_watching_guard_reports_tries_in_the_background();
  down_and_back();
  both_signatures();
  only_its_vitals();
  std::printf("job vitals: %d passed, %d failed\n", passed, failures);
  return failures == 0 ? 0 : 1;
}
