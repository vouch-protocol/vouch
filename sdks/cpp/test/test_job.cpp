// Job cards in C++: the shared vectors (test-vectors/job/) and the guard.
//
// The suggester gives the same bytes as Rust, Python, TypeScript and Go; the
// card text round trips; the card, call resource, call digest and job step
// are the core's; a memory counter and a folder counter play counter.json
// and edge.json step by step; and the guard counts calls under a card, with
// the adversarial cases: a call that is not on the card, a call over its
// limit, a yes used twice and a card changed after the owner signed it.
//
//   make test_job && LD_LIBRARY_PATH=../lib ./test_job [the test-vectors folder]

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <map>
#include <fstream>
#include <sstream>
#include <string>

#include "vouch_call.hpp"
#include "vouch_governor.hpp"
#include "vouch_guard.hpp"
#include "pinned_keys.hpp"
#include "vouch_job.hpp"
#include "vouch_media.hpp"  // the keys of a test identity

namespace fs = std::filesystem;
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

template <class Work>
static std::string thrown(Work&& work) {
  try {
    work();
  } catch (const std::exception& e) {
    return *e.what() != '\0' ? e.what() : "(no text)";
  }
  return "";
}

static Json load(const std::string& name) {
  std::ifstream in(vectors + "/" + name, std::ios::binary);
  std::stringstream text;
  text << in.rdbuf();
  return Json::parse(text.str());
}

// Two values hold the same JSON.
static bool same(const Json& a, const Json& b) { return vouch::canonicalize(a.dump()) == vouch::canonicalize(b.dump()); }
static bool same(const std::string& a, const Json& b) { return same(Json::parse(a), b); }

static Json rule(const char* fn, const Json& request) {
  return Json::parse(vouch::job::rule(fn, request.dump()));
}

static Json without(const Json& value, std::initializer_list<const char*> names) {
  Json out = Json::object();
  for (const std::string& name : value.names()) {
    if (std::find_if(names.begin(), names.end(), [&](const char* n) { return name == n; }) == names.end()) {
      out.set(name, value.at(name));
    }
  }
  return out;
}

static std::string what(const Json& step, size_t i) {
  return "step " + std::to_string(i) + " (" + step.at("what").as_text() + ")";
}

static void suggester() {
  const Json vector = load("suggest.json");
  size_t i = 0;
  for (const Json& c : vector.at("cases").as_list()) {
    const Json got = rule("job.suggest", c.at("request"));
    const std::string name = "suggest case " + std::to_string(i++);
    check(same(got.at("body"), c.at("body")), name + " body");
    check(same(got.at("why"), c.at("why")), name + " why");
    Json text = Json::object();
    text.set("body", c.at("body"));
    check(rule("job.toText", text).at("text").as_text() == c.at("text").as_text(), name + " text");
  }
  // The same bytes every time, and in any tool order.
  const Json request = vector.at("cases").as_list().at(0).at("request");
  const std::string first = vouch::canonicalize(rule("job.suggest", request).dump());
  std::vector<Json> tools = request.at("tools").as_list();
  for (size_t round = 0; round < tools.size() * 2; round++) {
    std::rotate(tools.begin(), tools.begin() + 1, tools.end());
    Json turned = request;
    Json list = Json::array();
    for (const Json& tool : tools) list.push(tool);
    turned.set("tools", list);
    check(vouch::canonicalize(rule("job.suggest", turned).dump()) == first, "the same bytes in any tool order");
  }
}

static void card_text() {
  const Json vector = load("text.json");
  size_t i = 0;
  for (const Json& c : vector.at("cases").as_list()) {
    const std::string name = "text case " + std::to_string(i++);
    Json ask = Json::object();
    ask.set("body", c.at("body"));
    if (const Json* target = c.find("target")) ask.set("target", *target);
    check(rule("job.toText", ask).at("text").as_text() == c.at("text").as_text(), name + " writes the text");
    Json read = Json::object();
    read.set("text", c.at("text"));
    check(same(rule("job.fromText", read).at("body"), c.at("body")), name + " reads it back");
  }
  for (const Json& c : vector.at("refused").as_list()) {
    Json read = Json::object();
    read.set("text", c.at("text"));
    const std::string why = thrown([&] { rule("job.fromText", read); });
    check(!why.empty(), "a text that is no card is refused");
    if (const Json* line = c.find("line")) {
      check(why.find("line " + line->dump()) != std::string::npos, "the refusal names line " + line->dump());
    }
  }
}

static void wire() {
  const Json vector = load("wire.json");
  for (const Json& c : vector.at("issue").as_list()) {
    check(same(rule("job.issue", c.at("request")), c.at("answer")), "job.issue gives the vector's card");
  }
  for (const Json& c : vector.at("callResource").as_list()) {
    check(vouch::job::call_resource(c.at("cardId").as_text(), c.at("arguments").dump()) == c.at("resource").as_text(),
          "the call resource of " + c.at("arguments").dump());
  }
  for (const Json& c : vector.at("callDigest").as_list()) {
    Json ask = Json::object();
    for (const char* name : {"action", "target", "resource"}) ask.set(name, c.at(name));
    check(rule("job.callDigest", ask).at("callDigest").as_text() == c.at("callDigest").as_text(), "the call digest");
  }
  size_t i = 0;
  for (const Json& c : vector.at("check").as_list()) {
    Json ask = Json::object();
    for (const char* name : {"credential", "call", "storeId"}) ask.set(name, c.at(name));
    check(same(rule("job.check", ask), c.at("check")), "job.check case " + std::to_string(i++));
  }
  check(!thrown([] { vouch::job::call_resource("CsFXbjXghw9E3bxgTZwZkQ", R"({"credential": "x"})"); }).empty(),
        "arguments that hold the credential name make no resource");
}

static Json by_did(const Json& members) {
  std::vector<Json> out = members.as_list();
  std::sort(out.begin(), out.end(), [](const Json& a, const Json& b) { return a.at("did").as_text() < b.at("did").as_text(); });
  Json list = Json::array();
  for (const Json& m : out) list.push(m);
  return list;
}

// Play counter.json on a store: every step's answer at its time, the owner's
// yes, the stop and the end.
static void play_counter(vouch::job::JobStore& store, const std::string& kind) {
  const Json vector = load("counter.json");
  const std::string card = vector.at("card").dump();
  const std::vector<Json>& steps = vector.at("steps").as_list();
  for (size_t i = 0; i < steps.size(); i++) {
    const Json& step = steps[i];
    for (const Json& event : vector.at("events").as_list()) {
      if (event.at("after").dump() != std::to_string(i)) continue;
      if (event.at("kind").as_text() == "stop") {
        store.stop();
        continue;
      }
      const auto n = static_cast<int64_t>(event.at("n").as_number());
      const Json request = without(Json::parse(store.read()).at("requests").as_list().at(n - 1), {"approved", "used"});
      Json build = Json::object();
      build.set("card", vector.at("card"));
      build.set("request", request);
      for (const char* name : {"now", "seconds", "seed", "mldsaSecretKey"}) {
        if (const Json* value = event.find(name)) build.set(name, *value);
      }
      const Json approval = rule("approval.build", build).at("approval");
      check(thrown([&] { store.approve(n, approval.dump(), card, event.at("now").as_text()); }).empty(),
            kind + " " + what(step, i) + ": the owner's yes is kept");
    }
    const Json& check_json = step.at("check");
    const std::string taken = check_json.at("kind").as_text() == "free"
                                  ? store.free(check_json.dump())
                                  : store.take(check_json.dump(), step.at("arguments").dump(), step.at("now").as_text());
    check(same(without(Json::parse(taken), {"usedApproval"}), step.at("taken")), kind + " " + what(step, i) + " taken");
    Json answer = Json::object();
    answer.set("check", check_json);
    answer.set("taken", Json::parse(taken));
    check(same(rule("job.answer", answer), step.at("answer")), kind + " " + what(step, i) + " answer");
  }
  const Json held = Json::parse(store.read());
  const Json& end = vector.at("end");
  check(same(held.at("lines"), end.at("lines")), kind + ": the counts at the end");
  Json requests = Json::array();
  for (const Json& r : held.at("requests").as_list()) requests.push(without(r, {"requestId"}));
  check(same(requests, end.at("requests")), kind + ": the requests at the end");
  check(same(by_did(held.at("members")), by_did(end.at("members"))), kind + ": the family at the end");
  Json family = Json::object();
  family.set("members", held.at("members"));
  check(same(rule("job.family", family), end.at("family")), kind + ": the family tree");
}

static void counter(const fs::path& folder) {
  const std::string id = load("counter.json").at("storeId").as_text();
  vouch::job::MemoryJobStore memory(id);
  play_counter(memory, "memory");
  vouch::job::FileJobStore file(id, (folder / "counter" / id).string(), true);
  play_counter(file, "folder");
}

// Play edge.json on counters made by `open`, one for each store.
template <class Open>
static void play_edge(Open&& open, const std::string& kind) {
  const Json vector = load("edge.json");
  const std::string card = vector.at("card").dump();
  std::map<std::string, std::unique_ptr<vouch::job::JobStore>> stores;
  const auto at = [&](const std::string& id) -> vouch::job::JobStore& {
    auto& slot = stores[id];
    if (!slot) slot = open(id);
    return *slot;
  };
  const std::vector<Json>& steps = vector.at("steps").as_list();
  for (size_t i = 0; i < steps.size(); i++) {
    const Json& step = steps[i];
    for (const Json& event : vector.at("events").as_list()) {
      if (event.at("after").dump() != std::to_string(i)) continue;
      vouch::job::JobStore& store = at(event.at("store").as_text());
      const std::string now = event.at("now").as_text();
      const std::string why = event.at("kind").as_text() == "approve"
                                  ? thrown([&] {
                                      store.approve(static_cast<int64_t>(event.at("n").as_number()),
                                                    event.at("approval").dump(), card, now);
                                    })
                                  : thrown([&] {
                                      // A stop is checked against the event's own card, when it has one.
                                      const Json* own = event.find("card");
                                      store.stop(event.at("stop").dump(), own != nullptr ? own->dump() : card, now);
                                    });
      check(why.empty(), kind + " " + what(step, i) + ": " + event.at("kind").as_text() + " " + why);
    }
    Json ask = Json::object();
    ask.set("credential", step.at("credential"));
    ask.set("call", step.at("call"));
    ask.set("storeId", step.at("store"));
    const Json checked = rule("job.check", ask);
    check(same(checked, step.at("check")), kind + " " + what(step, i) + " check");
    std::string taken;
    if (checked.find("refusal") != nullptr) {
      taken = R"({"answer": "unavailable"})";
    } else if (checked.at("kind").as_text() == "free") {
      taken = at(step.at("store").as_text()).free(checked.dump());
    } else {
      taken = without(Json::parse(at(step.at("store").as_text())
                                      .take(checked.dump(), step.at("call").at("arguments").dump(),
                                            step.at("now").as_text())),
                      {"usedApproval"})
                  .dump();
    }
    check(same(taken, step.at("taken")), kind + " " + what(step, i) + " taken");
    Json answer = Json::object();
    answer.set("check", checked);
    answer.set("taken", Json::parse(taken));
    check(same(rule("job.answer", answer), step.at("answer")), kind + " " + what(step, i) + " answer");
  }
  const Json& end = vector.at("end");
  for (const Json& id : vector.at("alone").as_list()) {
    check(same(at(id.as_text()).read(), end.at(id.as_text())), kind + ": the end at " + id.as_text());
  }
  const std::string hub = vector.at("hub").as_text();
  check(same(Json::parse(at(hub).read()).at("lines"), end.at(hub).at("lines")), kind + ": the end at the hub");
}

static void edge(const fs::path& folder) {
  // Boot text "": the vector's request ids are the ones with no boot text.
  play_edge([](const std::string& id) { return std::make_unique<vouch::job::MemoryJobStore>(id, ""); }, "memory");
  play_edge(
      [&](const std::string& id) {
        return std::make_unique<vouch::job::FileJobStore>(id, (folder / "edge" / id).string(), true);
      },
      "folder");

  // A stop file that is not the owner's, or is for a card not counted here.
  const Json vector = load("edge.json");
  Json stop;
  Json stranger;  // a stop a stranger signed for a card of their own
  for (const Json& e : vector.at("events").as_list()) {
    if (e.at("kind").as_text() != "stop") continue;
    if (e.find("card") == nullptr) {
      stop = e.at("stop");
    } else {
      stranger = e;
    }
  }
  Json forged = stop;
  Json subject = forged.at("credentialSubject");
  subject.set("job", Json::text("uEiAnother"));
  forged.set("credentialSubject", subject);
  vouch::job::MemoryJobStore device(vector.at("alone").as_list().at(0).as_text());
  const std::string card = vector.at("card").dump();
  check(!thrown([&] { device.stop(forged.dump(), card, "2026-12-28T10:30:00Z"); }).empty(), "a forged stop is refused");
  vouch::job::MemoryJobStore other(vector.at("other").as_text());
  check(!thrown([&] { other.stop(stop.dump(), card, "2026-12-28T10:30:00Z"); }).empty(),
        "a stop for a card not counted here is refused");
  check(!Json::parse(device.read()).at("stopped").as_boolean(), "the device did not stop");

  // The stranger's stop ends only the stranger's card, at a memory store and
  // at a folder store.
  const std::string device_id = vector.at("alone").as_list().at(0).as_text();
  std::vector<std::unique_ptr<vouch::job::JobStore>> devices;
  devices.push_back(std::make_unique<vouch::job::MemoryJobStore>(device_id, ""));
  devices.push_back(std::make_unique<vouch::job::FileJobStore>(device_id, (folder / "stranger").string(), true));
  for (auto& at : devices) {
    check(thrown([&] { at->stop(stranger.at("stop").dump(), stranger.at("card").dump(), stranger.at("now").as_text()); })
              .empty(),
          "a stranger's stop for their own card checks out");
    const Json held = Json::parse(at->read());
    check(!held.at("stopped").as_boolean() && held.at("stoppedCards").as_list().size() == 1,
          "it stops that one card, and the store goes on");
    for (const Json& each : vector.at("steps").as_list()) {
      if (each.at("what").as_text() != "device B, a free line") continue;
      Json ask = Json::object();
      ask.set("credential", each.at("credential"));
      ask.set("call", each.at("call"));
      ask.set("storeId", Json::text(device_id));
      check(same(at->free(rule("job.check", ask).dump()), Json::parse(R"({"answer": "allowed"})")),
            "the owner's card goes on after a stranger's stop");
    }
    check(!thrown([&] { at->stop(stranger.at("stop").dump(), card, stranger.at("now").as_text()); }).empty(),
          "a stranger's stop does not check out against the owner's card");
  }

  // Each start of a memory store gives its own request ids.
  std::vector<std::string> ids;
  for (int i = 0; i < 2; i++) {
    for (const Json& each : vector.at("steps").as_list()) {
      if (each.at("what").as_text() != "device A asks the owner") continue;
      vouch::job::MemoryJobStore fresh(device_id);
      fresh.take(each.at("check").dump(), each.at("call").at("arguments").dump(), each.at("now").as_text());
      ids.push_back(Json::parse(fresh.read()).at("requests").as_list().at(0).at("requestId").as_text());
    }
  }
  check(ids.size() == 2 && ids[0] != ids[1], "a restart gives new request ids");

  // A call counted at another store.
  const Json step = load("counter.json").at("steps").as_list().at(0);
  vouch::job::MemoryJobStore elsewhere;
  check(same(elsewhere.take(step.at("check").dump(), step.at("arguments").dump()), Json::parse(R"({"answer": "wrong_store"})")),
        "a call counted at another store is refused");
}

// The two-proof cases: an owner who signs with Ed25519 and ML-DSA-44.
static void post_quantum_vector() {
  const Json vector = load("edge.json");
  const std::vector<Json>& cases = vector.at("postQuantum").at("cases").as_list();
  check(cases.size() >= 20, "at least 20 post-quantum cases");
  for (size_t i = 0; i < cases.size(); i++) {
    const Json& c = cases[i];
    const Json& request = c.at("request");
    const std::string name = "post-quantum case " + std::to_string(i) + " (" + c.at("what").as_text() + ")";
    std::string answer;
    const std::string why =
        thrown([&] { answer = vouch::job::rule(request.at("fn").as_text(), request.dump()); });
    if (const Json* error = c.find("error")) {
      check(!why.empty() && why.find(error->as_text()) != std::string::npos, name + " fails: " + why);
    } else {
      check(why.empty() && same(answer, c.at("answer")), name + " " + why);
    }
  }
}

// -- the guard ----------------------------------------------------------------------

// A new identity with its two keys.
static vouch::AgentIdentity new_agent() { return vouch::AgentIdentity::create(); }

// `bare` signed with the agent's own two keys, as `honest` was: what a
// dishonest agent can make by hand.
static std::string signed_again(const std::string& honest, const Json& bare, const vouch::AgentIdentity& agent) {
  const Json proofs = Json::parse(honest).at("proof");
  const Json keys = vouch::detail::MediaAccess::keys(agent);
  return vouch::sign_dual(bare.dump(), keys.at("ed25519Seed").as_text(), keys.at("mldsaSecretKey").as_text(),
                          keys.at("mldsaPublicKey").as_text(),
                          proofs.as_list().at(0).at("verificationMethod").as_text(),
                          proofs.as_list().at(1).at("verificationMethod").as_text(),
                          proofs.as_list().at(0).at("created").as_text());
}

static const char* kTools =
    R"([{"name": "crm_lookup", "arguments": ["customer_id"]}, {"name": "run_tests"},)"
    R"( {"name": "deploy", "arguments": ["env"]}, {"name": "send_email", "arguments": ["to", "body"]}])";
static const char* kPrompt = "Look up 2 customers, run the tests, deploy, and email asha@acme.com when done";

struct Family {
  vouch::AgentIdentity owner = new_agent();
  vouch::AgentIdentity agent = new_agent();
  std::shared_ptr<vouch::job::MemoryJobStore> store = std::make_shared<vouch::job::MemoryJobStore>();
  std::string card, card_id;
  std::unique_ptr<vouch::Guard> guard;

  // The card names the lead's ML-DSA key, and each helper's grant names the
  // helper's, so the owner's keys are all a guard has to pin. Without helpers it
  // pins the lead's too.
  explicit Family(bool with_store = true, const Json& audit = Json::boolean(false), bool helpers = false) {
    vouch::JobCardOptions options;
    options.to = agent.agent_line();
    options.tools_json = kTools;
    options.target = "files";
    options.store = store;
    options.approve = [](const std::string&, const std::string&) { return true; };
    card = owner.job_card(kPrompt, options);
    card_id = Json::parse(card).at("credentialSubject").at("intent").at("resource").as_text().substr(4);
    Json policy = Json::parse(R"({"version": 1, "target": "files", "audit": false, "checks": {"revocation": false},
      "rules": [{"did": "*", "allow": [{"action": "*", "target": "*", "resource": "**"}]}]})");
    Json trust = Json::object();
    Json roots = Json::array();
    roots.push(Json::text(owner.did()));
    trust.set("roots", roots);
    // A did:key names only its Ed25519 key, so the ML-DSA keys are pinned.
    trust.set("keys", Json::parse(helpers ? pinned_keys({&owner}) : pinned_keys({&owner, &agent})));
    policy.set("trust", trust);
    policy.set("audit", audit);
    vouch::GuardOptions guard_options;
    guard_options.replay_store = std::make_shared<vouch::MemoryReplayStore>();
    if (with_store) guard_options.job_store = store;
    guard = std::make_unique<vouch::Guard>(vouch::Policy::from_json(policy.dump()), guard_options);
  }

  std::string sign(const std::string& action, const std::string& arguments) const {
    vouch::SignOptions options;
    options.parent_credential = card;
    return agent.sign(action, "files", vouch::job::call_resource(card_id, arguments), options);
  }

  std::string run(const std::string& action, const std::string& arguments) const {
    return check_call(sign(action, arguments), action, arguments);
  }

  std::string check_call(const std::string& credential, const std::string& action, const std::string& arguments) const {
    vouch::Call call(action, vouch::job::call_resource(card_id, arguments));
    call.arguments = arguments;
    const vouch::Decision d = guard->check(credential, call);
    if (d.allowed()) return "allowed";
    return d.code().empty() ? d.reason() : d.code();
  }

  Json lines() const { return Json::parse(store->read()).at("lines"); }
};

static void guard_counts() {
  Family f;
  for (const char* id : {"C1", "C2", "C1"}) {
    check(f.run("crm_lookup", std::string(R"({"customer_id": ")") + id + "\"}") == "allowed",
          std::string("customer ") + id + " is looked up");
  }
  // Over the limit.
  check(f.run("crm_lookup", R"({"customer_id": "C3"})") == "job_full", "the third customer is refused: job_full");
  check(f.lines().as_list().size() == 1 && f.lines().as_list().at(0).at("values").dump() == "2",
        "two customers are counted");

  // A replay takes no slot: the call is marked before it is counted.
  const std::string args = R"({"customer_id": "C2"})";
  const std::string credential = f.sign("crm_lookup", args);
  check(f.check_call(credential, "crm_lookup", args) == "allowed", "a repeat customer runs");
  check(f.check_call(credential, "crm_lookup", args) == "nonce_replay", "its replay is refused");
}

static void guard_refuses_what_is_not_on_the_card() {
  Family f;
  check(f.run("send_email", R"({"to": "eve@evil.example", "body": "hi"})") == "job_outside",
        "an email to someone the card does not name is refused: job_outside");
  check(!thrown([&] { f.sign("delete_everything", "{}"); }).empty(), "a tool the card does not list is not signed");
  check(f.lines().as_list().empty(), "nothing refused is counted");
  // Arguments the credential did not sign.
  const std::string credential = f.sign("crm_lookup", R"({"customer_id": "C1"})");
  vouch::Call call("crm_lookup", vouch::job::call_resource(f.card_id, R"({"customer_id": "C1"})"));
  call.arguments = R"({"customer_id": "C2"})";
  check(f.guard->check(credential, call).code() == "job_arguments_mismatch", "other arguments are refused");
}

static void guard_asks_and_a_yes_is_used_once() {
  Family f;
  const std::string prod = R"({"env": "prod"})";
  check(f.run("deploy", prod) == "job_ask", "deploy waits for the owner: job_ask");
  const Json request = Json::parse(f.store->read()).at("requests").as_list().at(0);
  const std::string approval = f.owner.sign_job_approval(f.card, request.dump());
  f.store->approve(1, approval, f.card);
  check(f.run("deploy", prod) == "allowed", "deploy runs after the owner's yes");
  // The same yes again.
  check(f.run("deploy", prod) == "job_ask", "a used yes lets nothing more run");
  check(thrown([&] { f.store->approve(1, approval, f.card); }).find("used already") != std::string::npos,
        "a used yes is not kept again");
  check(!thrown([&] { f.agent.sign_job_approval(f.card, request.dump()); }).empty(), "the agent cannot sign the owner's yes");
}

static void guard_refuses_a_tampered_card() {
  Family f;
  const std::string args = R"({"customer_id": "C1"})";
  const std::string honest = f.sign("crm_lookup", args);
  // The agent raises its own limit in the card it carries, and signs its call
  // again around the changed chain.
  Json credential = Json::parse(honest);
  Json subject = credential.at("credentialSubject");
  Json chain = subject.at("delegationChain");
  Json link = chain.as_list().at(0);
  Json card = link.at("parentCredential");
  Json card_subject = card.at("credentialSubject");
  Json intent = card_subject.at("intent");
  Json policy = intent.at("policy");
  Json job = policy.at("job");
  Json lines = Json::array();
  for (Json line : job.at("lines").as_list()) {
    if (line.find("max") != nullptr) line.set("max", Json::integer(1000));
    lines.push(line);
  }
  job.set("lines", lines);
  policy.set("job", job);
  intent.set("policy", policy);
  card_subject.set("intent", intent);
  card.set("credentialSubject", card_subject);
  link.set("parentCredential", card);
  Json new_chain = Json::array();
  new_chain.push(link);
  subject.set("delegationChain", new_chain);
  credential.set("credentialSubject", subject);
  Json bare = Json::object();
  for (const std::string& name : credential.names()) {
    if (name != "proof") bare.set(name, credential.at(name));
  }
  // Signed again with the agent's own keys, which the agent has.
  const std::string forged = signed_again(honest, bare, f.agent);
  check(f.check_call(forged, "crm_lookup", args) != "allowed", "a call under a tampered card is refused");
  check(f.lines().as_list().empty(), "a call under a tampered card is not counted");
  check(f.check_call(honest, "crm_lookup", args) == "allowed", "the honest call still runs");
}

static void guard_without_a_store_and_after_a_stop() {
  // No store, and no folder store for the card's store id on this computer.
  Family none(false);
  check(none.run("crm_lookup", R"({"customer_id": "C1"})") == "job_store_unavailable",
        "a counted call with no job store is refused");
  check(none.run("run_tests", "{}") == "job_store_unavailable", "a free call with no job store is refused");
  Family f;
  check(f.run("run_tests", "{}") == "allowed", "a free call runs");
  f.store->stop();
  check(f.run("run_tests", "{}") == "job_stopped", "after the stop: job_stopped");
}

static void guard_counts_a_tool_call() {
  Family f;
  const std::string credential = f.sign("crm_lookup", R"({"customer_id": "C9"})");
  Json arguments = Json::object();
  arguments.set("customer_id", Json::text("C9"));
  arguments.set("credential", Json::text(credential));
  Json params = Json::object();
  params.set("name", Json::text("crm_lookup"));
  params.set("arguments", arguments);
  const vouch::Decision d = f.guard->check_tool_call(params.dump());
  check(d.allowed(), "a tool call under the card runs: " + d.reason() + " " + d.detail());
  check(f.lines().as_list().size() == 1, "the tool call is counted");
}

// A last check (the hook a governor gives the guard) that refuses runs before
// any job store is asked: nothing is counted and no request is filed.
static void guard_last_check_refusal_uses_no_slot() {
  Family f;
  int asked = 0;
  bool saw_the_call = true;
  const vouch::guard_detail::GuardAccess::LastCheck refuse =
      [&](const vouch::Decision& first) -> std::optional<vouch::Decision> {
    asked++;
    saw_the_call = saw_the_call && first.allowed() && first.issuer() == f.agent.did() && !first.passport_json().empty();
    return vouch::guard_detail::GuardAccess::named(vouch::guard_detail::GuardAccess::denied("not a trusted input"),
                                                    first);
  };
  const auto hooked = [&](const std::string& action, const std::string& arguments) {
    vouch::Call call(action, vouch::job::call_resource(f.card_id, arguments));
    call.arguments = arguments;
    return vouch::guard_detail::GuardAccess::check(*f.guard, f.sign(action, arguments), call, refuse);
  };
  const auto requests = [&]() { return Json::parse(f.store->read()).at("requests").as_list().size(); };
  const std::string args = R"({"customer_id": "C1"})";
  const vouch::Decision d = hooked("crm_lookup", args);
  check(!d.allowed() && d.reason() == "not a trusted input", "the last check refuses the lookup: " + d.reason());
  check(asked == 1, "the last check runs once");
  check(saw_the_call, "the last check sees the would-be yes, its issuer and passport");
  check(f.lines().as_list().empty() && requests() == 0, "a refused lookup uses nothing of the store");
  // A later good call, with a fresh credential, still gets the slot.
  check(f.run("crm_lookup", args) == "allowed", "a later good lookup runs");
  check(f.lines().as_list().size() == 1 && f.lines().as_list().at(0).at("n").dump() == "1",
        "the good lookup takes the slot: n = 1");
  // A refused call on an ask line files no request.
  const vouch::Decision deploy = hooked("deploy", R"({"env": "prod"})");
  check(!deploy.allowed() && deploy.reason() == "not a trusted input", "the last check refuses the deploy");
  check(requests() == 0, "a refused deploy files no request");
  check(asked == 2, "the last check ran once for each call");
}

static void a_job_card_draft_never_goes_past_the_owners_policy() {
  const vouch::AgentIdentity owner = new_agent();
  const vouch::AgentIdentity agent = new_agent();
  vouch::JobCardOptions options;
  options.to = agent.did();
  options.tools_json = R"([{"name":"run_sql"},{"name":"read_sales"},{"name":"read_salaries"},{"name":"deploy"}])";
  options.target = "acme";
  options.store = std::make_shared<vouch::job::MemoryJobStore>();
  options.policy_json = R"({"version":1,"target":"acme","trust":{"issuers":["did:web:acme.com"]},"rules":[{"did":"*","allow":[{"action":"read_sales","resource":"**"},{"action":"read_salaries","resource":"**","tier":"critical"}]}]})";
  std::string drafted;
  options.approve = [&](const std::string&, const std::string& body) {
    drafted = body;
    return true;
  };
  owner.job_card("Compare sales and salaries this year", options);
  std::map<std::string, std::string> groups;
  const Json read = Json::parse(drafted);
  for (const Json& line : read.at("lines").as_list()) {
    const Json* ask = line.find("ask");
    groups[line.at("action").as_text()] = ask != nullptr && ask->is_boolean() && ask->as_boolean() ? "ask"
                                          : line.find("max") != nullptr || line.find("total") != nullptr ? "limited"
                                                                                                        : "free";
  }
  check(groups == std::map<std::string, std::string>{{"read_sales", "free"}, {"read_salaries", "ask"}},
        "the draft stays under the owner's policy");
  // Adversarial: a policy that does not load is refused, not ignored.
  options.policy_json = R"({"version":9})";
  check(!thrown([&] { owner.job_card("Compare sales", options); }).empty(), "a policy that does not load is refused");
}

static void job_card_signs_only_on_a_yes() {
  const vouch::AgentIdentity owner = new_agent();
  const vouch::AgentIdentity agent = new_agent();
  vouch::JobCardOptions options;
  options.to = agent.did();
  options.tools_json = kTools;
  options.target = "files";
  options.store = std::make_shared<vouch::job::MemoryJobStore>();
  check(thrown([&] { owner.job_card(kPrompt, options); }).find("run: vouch job") != std::string::npos,
        "with nobody to say yes, nothing is signed");
  options.approve = [](const std::string&, const std::string&) { return false; };
  check(thrown([&] { owner.job_card(kPrompt, options); }).find("said no") != std::string::npos, "a no signs nothing");
  std::string shown;
  options.approve = [&](const std::string& screen, const std::string&) {
    shown = screen;
    return true;
  };
  const std::string card = owner.job_card(kPrompt, options);
  check(shown.find("Your key is not locked") != std::string::npos, "the screen says the key is not locked");
  const Json read = Json::parse(card);
  check(read.at("issuer").as_text() == owner.did(), "the owner signs the card");
  check(read.at("credentialSubject").at("intent").at("policy").at("job").at("countedAt").at("store").as_text() ==
            options.store->store_id(),
        "the card names the store");
  check(owner.verify(card, vouch::AgentVerifyOptions()).valid, "the card verifies");
  // The owner's stop, for devices that count on their own.
  const std::string stop = owner.sign_job_stop(card);
  check(Json::parse(stop).at("credentialSubject").find("job") != nullptr, "the owner signs a stop of the card");
}

// The cryptosuites of a document's proofs, in order.
static std::string suites(const std::string& document) {
  const Json proof = Json::parse(document).at("proof");
  if (proof.dump().front() != '[') return proof.at("cryptosuite").as_text();
  std::string out;
  for (const Json& each : proof.as_list()) out += (out.empty() ? "" : ",") + each.at("cryptosuite").as_text();
  return out;
}

static void post_quantum_owner_signs_twice() {
  const std::string both = "eddsa-jcs-2022,mldsa44-jcs-2024";
  Family f;
  // An owner with the Ed25519 key alone.
  const vouch::AgentIdentity classical = vouch::AgentIdentity::create("", 300, "");
  vouch::JobCardOptions alone;
  alone.to = f.agent.did();
  alone.tools_json = kTools;
  alone.target = "files";
  alone.store = f.store;
  alone.approve = [](const std::string&, const std::string&) { return true; };
  check(suites(classical.job_card(kPrompt, alone)) == "eddsa-jcs-2022", "an Ed25519 owner signs one proof");
  // An owner who holds an ML-DSA key too.
  f.owner = vouch::AgentIdentity::create();
  vouch::JobCardOptions options;
  options.to = f.agent.did();
  options.tools_json = kTools;
  options.target = "files";
  options.store = f.store;
  options.approve = [](const std::string&, const std::string&) { return true; };
  f.card = f.owner.job_card(kPrompt, options);
  const Json intent = Json::parse(f.card).at("credentialSubject").at("intent");
  f.card_id = intent.at("resource").as_text().substr(4);
  check(suites(f.card) == both, "the card carries two proofs: " + suites(f.card));
  const Json* named = intent.at("policy").at("job").find("mldsaPublicKey");
  check(named != nullptr && vouch::multikey::algorithm_of(named->as_text()) == "ML-DSA-44",
        "the card names the owner's ML-DSA key");
  Json policy = Json::parse(R"({"version": 1, "target": "files", "audit": false, "checks": {"revocation": false},
    "rules": [{"did": "*", "allow": [{"action": "*", "target": "*", "resource": "**"}]}]})");
  Json trust = Json::object();
  Json roots = Json::array();
  roots.push(Json::text(f.owner.did()));
  trust.set("roots", roots);
  trust.set("keys", Json::parse(pinned_keys({&f.owner, &f.agent})));
  policy.set("trust", trust);
  vouch::GuardOptions guard_options;
  guard_options.replay_store = std::make_shared<vouch::MemoryReplayStore>();
  guard_options.job_store = f.store;
  f.guard = std::make_unique<vouch::Guard>(vouch::Policy::from_json(policy.dump()), guard_options);

  // A limited call is allowed and counted.
  check(f.run("crm_lookup", R"({"customer_id": "C1"})") == "allowed", "a limited call runs");
  check(f.lines().as_list().size() == 1 && f.lines().as_list().at(0).at("n").dump() == "1", "and is counted");
  // An ask line files a request, and the owner's yes lets it go once.
  const std::string prod = R"({"env": "prod"})";
  check(f.run("deploy", prod) == "job_ask", "deploy waits for the owner");
  const Json request = Json::parse(f.store->read()).at("requests").as_list().at(0);
  const std::string yes = f.owner.sign_job_approval(f.card, request.dump());
  check(suites(yes) == both, "the yes carries two proofs: " + suites(yes));
  f.store->approve(1, yes, f.card);
  check(f.run("deploy", prod) == "allowed", "deploy runs after the yes");
  check(f.run("deploy", prod) == "job_ask", "a used yes lets nothing more run");

  // The same card with its ML-DSA proof removed.
  const std::string honest = f.sign("run_tests", "{}");
  Json stripped = Json::parse(f.card);
  const Json first = stripped.at("proof").as_list().at(0);
  stripped.set("proof", first);
  // The agent refuses to sign under it, so it builds the chain by hand.
  const auto by_hand = [&](const Json& card) {
    Json credential = Json::parse(honest);
    Json subject = credential.at("credentialSubject");
    Json link = subject.at("delegationChain").as_list().at(0);
    link.set("parentCredential", card);
    Json chain = Json::array();
    chain.push(link);
    subject.set("delegationChain", chain);
    credential.set("credentialSubject", subject);
    Json bare = Json::object();
    for (const std::string& name : credential.names()) {
      if (name != "proof") bare.set(name, credential.at(name));
    }
    // A new id, so that neither copy is taken for a replay of the other.
    bare.set("id", Json::text("urn:uuid:by-hand-" + std::to_string(card.dump().size())));
    return signed_again(honest, bare, f.agent);
  };
  const std::string refused = f.check_call(by_hand(stripped), "run_tests", "{}");
  check(refused == "link_signature_invalid", "a card without its ML-DSA proof is refused: " + refused);
  // The same hand-built call with the whole card runs, so only the proof matters.
  const std::string whole = f.check_call(by_hand(Json::parse(f.card)), "run_tests", "{}");
  check(whole == "allowed", "the whole card runs: " + whole);
  check(f.check_call(honest, "run_tests", "{}") == "allowed", "the honest call runs");

  // The owner's stop, with both proofs, stops the job.
  const std::string stop = f.owner.sign_job_stop(f.card);
  check(suites(stop) == both, "the stop carries two proofs: " + suites(stop));
  f.store->stop(stop, f.card);
  check(f.run("run_tests", "{}") == "job_stopped", "after the owner's stop: job_stopped");
}

// With no store, a card is counted in a new folder store, kept beside its
// counts, and a guard with no store of its own finds it there.
static void job_card_without_a_store_uses_the_folder() {
  vouch::AgentIdentity owner = new_agent();
  vouch::AgentIdentity agent = new_agent();
  vouch::JobCardOptions options;
  options.to = agent.did();
  options.tools_json = kTools;
  options.target = "files";
  options.approve = [](const std::string&, const std::string&) { return true; };
  const std::string card = owner.job_card(kPrompt, options);
  const Json intent = Json::parse(card).at("credentialSubject").at("intent");
  const std::string store_id = intent.at("policy").at("job").at("countedAt").at("store").as_text();
  check(fs::exists(fs::path(vouch::job::jobs_folder()) / store_id / "card.json"), "the card is kept beside its counts");
  Json policy = Json::parse(R"({"version": 1, "target": "files", "audit": false, "checks": {"revocation": false},
    "rules": [{"did": "*", "allow": [{"action": "*", "target": "*", "resource": "**"}]}]})");
  Json trust = Json::object();
  Json roots = Json::array();
  roots.push(Json::text(owner.did()));
  trust.set("roots", roots);
  trust.set("keys", Json::parse(pinned_keys({&owner, &agent})));
  policy.set("trust", trust);
  vouch::GuardOptions guard_options;
  guard_options.replay_store = std::make_shared<vouch::MemoryReplayStore>();
  vouch::Guard guard(vouch::Policy::from_json(policy.dump()), guard_options);
  const std::string card_id = intent.at("resource").as_text().substr(4);
  const std::string arguments = R"({"customer_id": "C1"})";
  vouch::SignOptions sign;
  sign.parent_credential = card;
  const std::string credential = agent.sign("crm_lookup", "files", vouch::job::call_resource(card_id, arguments), sign);
  vouch::Call call("crm_lookup", vouch::job::call_resource(card_id, arguments));
  call.arguments = arguments;
  const vouch::Decision d = guard.check(credential, call);
  check(d.allowed(), "a guard with no store counts in the card's folder store: " + d.reason() + " " + d.detail());
  vouch::job::FileJobStore counted(store_id);
  check(Json::parse(counted.read()).at("lines").as_list().size() == 1, "the call is counted in the folder");
}

// A call whose required audit entry cannot be written takes no slot, and the
// same credential goes through once the trail can be written.
static void guard_takes_no_slot_without_the_audit_entry(const fs::path& folder) {
  if (::geteuid() == 0) return;  // root writes anywhere
  const fs::path trail_folder = folder / "audit";
  fs::create_directories(trail_folder);
  Json audit = Json::object();
  audit.set("file", Json::text((trail_folder / "audit.jsonl").string()));
  audit.set("required", Json::boolean(true));
  Family f(true, audit);
  const std::string args = R"({"to": "asha@acme.com"})";
  const std::string credential = f.sign("send_email", args);
  fs::remove(trail_folder / "audit.jsonl");
  fs::permissions(trail_folder, fs::perms::owner_read | fs::perms::owner_exec);
  const std::string first = f.check_call(credential, "send_email", args);
  fs::permissions(trail_folder, fs::perms::owner_all);
  check(first == vouch::REASON_AUDIT_NOT_WRITTEN, "with no trail the call is refused: " + first);
  check(f.lines().as_list().empty(), "and takes no slot");
  check(f.check_call(credential, "send_email", args) == "allowed", "the same credential goes through later");
  check(f.lines().as_list().size() == 1, "and is counted once");
}

// A tool call signed on the arguments as sent, with a default the server
// lists left out, is counted on the arguments it signed.
static void guard_takes_a_tool_call_signed_as_sent() {
  Family f;
  const std::string sent = R"({"to": "asha@acme.com"})";
  const std::string credential = f.sign("send_email", sent);
  Json arguments = Json::parse(sent);
  arguments.set("credential", Json::text(credential));
  Json params = Json::object();
  params.set("name", Json::text("send_email"));
  params.set("arguments", arguments);
  const std::string schema =
      R"({"type": "object", "properties": {"to": {"type": "string"}, "body": {"type": "string", "default": "hi"}}})";
  const vouch::Decision d = f.guard->check_tool_call(params.dump(), std::string(), std::string(), schema);
  check(d.allowed(), "a tool call signed as sent runs: " + d.reason() + " " + d.detail());
}

// Only "~" and "~/..." in VOUCH_DIR mean the home folder.
static void jobs_folder_expands_only_the_home_folder(const fs::path& folder) {
  const char* was = std::getenv("VOUCH_DIR");
  const std::string kept = was != nullptr ? was : "";
  const std::string home = std::getenv("HOME");
  ::setenv("VOUCH_DIR", "~/x", 1);
  check(vouch::job::jobs_folder() == (fs::path(home + "/x") / "jobs").string(), "~/x is in the home folder");
  ::setenv("VOUCH_DIR", "~bob/x", 1);
  check(vouch::job::jobs_folder() == (fs::path("~bob/x") / "jobs").string(), "~bob/x is a name like any other");
  if (was != nullptr) {
    ::setenv("VOUCH_DIR", kept.c_str(), 1);
  } else {
    ::setenv("VOUCH_DIR", (folder / "vouch").string().c_str(), 1);
  }
}

// How many proofs a signed grant or credential carries.
static size_t proof_count(const Json& document) {
  const Json& proof = document.at("proof");
  return proof.is_list() ? proof.as_list().size() : 1;
}

static void helper_and_sign_call_sign_with_both_keys_unless_told_otherwise() {
  for (const bool post_quantum : {false, true}) {
    Family f;
    vouch::HelperOptions under;
    under.parent_credential = f.card;
    vouch::SignCallOptions call;
    if (!post_quantum) {
      under.post_quantum = false;
      call.post_quantum = false;
    }
    const vouch::AgentIdentity helper = f.agent.helper({"crm_lookup"}, under);
    const Json credential =
        Json::parse(helper.sign_call("crm_lookup", R"({"customer_id": "C1"})", call)).at("credential");
    const size_t want = post_quantum ? 2 : 1;
    const std::string how = post_quantum ? "by default" : "with post_quantum false";
    check(proof_count(credential) == want, "a signed call carries " + std::to_string(want) + " proofs " + how);
    const Json& links = credential.at("credentialSubject").at("delegationChain");
    check(proof_count(links.as_list().back().at("parentCredential")) == want,
          "the helper's grant carries " + std::to_string(want) + " proofs " + how);
  }
}

// Under the default policy, with only the owner pinned, the calls of the lead, a
// helper and a helper's helper run with both signatures. A call or a grant with
// one is refused, and the log says what to do.
static void the_default_policy_asks_for_both_signatures() {
  Family f(true, Json::boolean(false), true);
  const std::string args = R"({"customer_id": "C1"})";
  vouch::HelperOptions under;
  under.parent_credential = f.card;
  vouch::SignCallOptions one;
  one.post_quantum = false;
  const std::string asks = "this policy asks for two signatures, Ed25519 and ML-DSA, and ";
  const auto refused = [&](const vouch::Decision& d, const std::string& note, const std::string& what) {
    check(!d.allowed() && d.note().rfind(note, 0) == 0, what + ": " + d.note());
  };
  const vouch::AgentIdentity helper = f.agent.helper({"crm_lookup"}, under);
  const vouch::AgentIdentity below = helper.helper({"crm_lookup"});
  for (const vouch::AgentIdentity* agent : std::initializer_list<const vouch::AgentIdentity*>{&f.agent, &helper, &below}) {
    const vouch::Decision d = f.guard->check_call(agent->sign_call("crm_lookup", args));
    check(d.allowed() && d.note().empty(), "a call with both signatures runs: " + d.reason() + " " + d.note());
  }
  refused(f.guard->check_call(helper.sign_call("crm_lookup", args, one)), asks + "the call", "a call with one signature");
  under.post_quantum = false;
  const vouch::AgentIdentity old = f.agent.helper({"crm_lookup"}, under);
  refused(f.guard->check_call(old.sign_call("crm_lookup", args)), asks + "a grant in its chain",
          "a helper's grant with one signature");

  // A card for a DID alone names no key: the call is refused, and the note
  // says which key is missing.
  const vouch::AgentIdentity lead = new_agent();
  vouch::JobCardOptions options;
  options.to = lead.did();
  options.tools_json = kTools;
  options.target = "files";
  options.store = f.store;
  options.approve = [](const std::string&, const std::string&) { return true; };
  vouch::SignCallOptions with;
  with.parent_credential = f.owner.job_card(kPrompt, options);
  const vouch::Decision alone = f.guard->check_call(lead.sign_call("crm_lookup", args, with));
  refused(alone, "a grant does not name the ML-DSA key of " + lead.did(), "a card that names no key");
}

// helper, sign_call and check_call: a lead makes a helper under its card, the
// helper signs one call, and the guard reads and counts it. Then the
// adversarial cases: a changed argument, requests that are not signed calls,
// a helper wider than its grant, an action off the card, and copies.
// Twenty helpers: the C++ guard logs only to a log function of your own, so it
// prints no line of its own for each helper, and your log gets every line.
static void twenty_helpers_and_your_log_gets_every_line() {
  Family f(true, Json::boolean(false), true);
  std::vector<std::string> lines;
  vouch::GuardOptions options;
  options.replay_store = std::make_shared<vouch::MemoryReplayStore>();
  options.job_store = f.store;
  options.log = [&](const std::string& line) { lines.push_back(line); };
  Json policy = Json::parse(R"({"version": 1, "target": "files", "audit": false, "checks": {"revocation": false},
      "rules": [{"did": "*", "allow": [{"action": "*", "target": "*", "resource": "**"}]}]})");
  Json trust = Json::object();
  Json roots = Json::array();
  roots.push(Json::text(f.owner.did()));
  trust.set("roots", roots);
  trust.set("keys", Json::parse(pinned_keys({&f.owner})));
  policy.set("trust", trust);
  vouch::Guard guard(vouch::Policy::from_json(policy.dump()), options);
  vouch::HelperOptions under;
  under.parent_credential = f.card;
  int allowed = 0;
  for (int i = 0; i < 20; ++i) {
    const vouch::AgentIdentity helper = f.agent.helper({"crm_lookup"}, under);
    const std::string args = R"({"customer_id": "C)" + std::to_string(i) + R"("})";
    if (guard.check_call(helper.sign_call("crm_lookup", args)).allowed()) ++allowed;
  }
  check(allowed == 2, "the card allows two customers");
  check(lines.size() == 20, "your log gets every line: " + std::to_string(lines.size()));
  int denies = 0;
  for (const std::string& line : lines) {
    if (line.rfind("DENY ", 0) == 0) ++denies;
    check(line.find("minted identity") == std::string::npos, "no line per helper");
  }
  check(denies == 18, "each refusal is a line of its own");
}

static void helper_signs_calls_the_guard_checks() {
  Family f(true, Json::boolean(false), true);
  vouch::HelperOptions under;
  under.parent_credential = f.card;
  const vouch::AgentIdentity helper = f.agent.helper({"crm_lookup"}, under);
  check(helper.did() != f.agent.did(), "a helper has a DID of its own");
  const std::string request = helper.sign_call("crm_lookup", R"({"customer_id": "C1"})");
  const Json read = Json::parse(request);
  check(read.at("action").as_text() == "crm_lookup" && read.at("arguments").at("customer_id").as_text() == "C1" &&
            read.at("credential").is_object(),
        "a signed call is its action, its arguments and its credential");
  const vouch::Decision first = f.guard->check_call(request);
  check(first.allowed(), "the helper's call runs: " + first.reason() + " " + first.detail());
  check(f.lines().as_list().size() == 1, "the helper's call is counted on the card");
  check(!f.guard->check_call(request).allowed(), "the same signed call again is refused");

  // A helper of the helper needs no parent credential: it remembers its chain.
  const vouch::AgentIdentity grand = helper.helper({"crm_lookup"});
  check(f.guard->check_call(grand.sign_call("crm_lookup", R"({"customer_id": "C2"})")).allowed(),
        "a helper's helper signs a call that runs");
  check(!f.lines().as_list().empty() && f.lines().as_list().at(0).at("values").dump() == "2",
        "the whole family counts on one card");
  check(f.guard->check_call(grand.sign_call("crm_lookup", R"({"customer_id": "C3"})")).code() == "job_full",
        "a third customer is over the card's limit for the whole family");

  // Arguments other than the ones signed.
  const std::string honest = helper.sign_call("crm_lookup", R"({"customer_id": "C1"})");
  std::string tampered = honest;
  const size_t at = tampered.find("\"C1\"");
  check(at != std::string::npos, "the request names the customer");
  if (at != std::string::npos) tampered.replace(at, 4, "\"C2\"");
  const vouch::Decision changed = f.guard->check_call(tampered);
  check(!changed.allowed() && changed.detail() == "intent.resource does not match these arguments",
        "a changed argument is refused: " + changed.detail());
  check(f.guard->check_call(honest).allowed(), "the honest call still runs");

  // Requests that are not signed calls: refused, and nothing is thrown.
  for (const char* garbage : {"not json", "", "[]", "{}", "null", R"({"action": "crm_lookup"})",
                              R"({"action": "crm_lookup", "arguments": {}, "credential": "text"})",
                              R"({"action": "crm_lookup", "arguments": {}, "credential": {}, "more": 1})",
                              R"({"action": "a", "action": "b", "arguments": {}, "credential": {}})"}) {
    const vouch::Decision d = f.guard->check_call(garbage);
    check(!d.allowed() && !d.reason().empty(), std::string("a request that is not a signed call is refused: ") + garbage);
  }
  const vouch::Decision not_json = f.guard->check_call("not json");
  check(not_json.reason() == "credential does not match request" &&
            not_json.detail() == "a signed call holds a tool name, its arguments and a credential, and nothing else" &&
            !not_json.help().empty(),
        "text that is not JSON gets the signed call's words and help");
  Json no_credential = Json::parse(honest);
  no_credential.set("credential", Json());
  check(f.guard->check_call(no_credential.dump()).reason() == "no credential", "a request with no credential is refused");

  // Wider than the grant, off the card, another target, no card at all.
  check(!thrown([&] { helper.helper({"send_email"}); }).empty(), "a helper wider than its own grant is refused");
  check(thrown([&] { helper.helper({}); }) == "actions must be a list of tool names", "a helper needs actions");
  check(thrown([&] { helper.sign_call("send_email", R"({"to": "a@b.c", "body": "hi"})"); })
                .rfind("cannot sign 'send_email': ", 0) == 0,
        "a call outside the helper's grant is not signed");
  check(thrown([&] {
          vouch::SignCallOptions card;
          card.parent_credential = f.card;
          f.agent.sign_call("delete_everything", "{}", card);
        }).find("is not on this job card") != std::string::npos,
        "a call off the card is not signed, in words that say so");
  vouch::SignCallOptions prod;
  prod.target = "prod";
  check(!thrown([&] { helper.sign_call("crm_lookup", R"({"customer_id": "C1"})", prod); }).empty(),
        "a call for another target is not signed");
  check(thrown([&] { f.owner.sign_call("crm_lookup", "{}"); }).find("holds no job card") != std::string::npos,
        "an identity with no card cannot sign a call");
  check(!thrown([&] { helper.sign_call("crm_lookup", "not json"); }).empty(), "arguments that are not JSON are refused");

  // A copy of the helper is an identity that signs under the same card, may
  // make a helper there, and never another copy.
  const std::string resource = "job:" + f.card_id;
  vouch::ReplicaOptions replica;
  std::pair<vouch::AgentIdentity, std::string> made =
      helper.issue_replica("crm_lookup", "files", resource, replica);
  const vouch::AgentIdentity& copy = made.first;
  check(Json::parse(made.second).is_list() && Json::parse(made.second).as_list().size() == 3,
        "under a card the replica's grant comes back as the whole chain");
  check(f.guard->check_call(copy.sign_call("crm_lookup", R"({"customer_id": "C2"})")).allowed(),
        "a copy signs a call with no parent credential, and it runs");
  check(f.guard->check_call(copy.helper({"crm_lookup"})
            .sign_call("crm_lookup", R"({"customer_id": "C1"})")).allowed(),
        "a copy under a card may make a helper");
  check(!thrown([&] { copy.issue_replica("crm_lookup", "files", resource); }).empty(),
        "a copy cannot make another copy");
}

// check_call takes what else came with the call: here the live pass, for a
// guard whose policy needs a live session.
static void check_call_takes_the_live_pass() {
  Family f;
  const vouch::AgentIdentity vitals = new_agent();
  Json policy = Json::parse(R"({"version": 1, "target": "files", "audit": false, "checks": {"revocation": false},
    "rules": [{"did": "*", "allow": [{"action": "*", "target": "*", "resource": "**"}]}],
    "freshness": {"tiers": {"routine": {"requireSession": true}}}})");
  Json trust = Json::object();
  Json roots = Json::array();
  roots.push(Json::text(f.owner.did()));
  trust.set("roots", roots);
  // The policy pins the vitals service's two keys beside the others.
  trust.set("keys", Json::parse(pinned_keys({&f.owner, &f.agent, &vitals})));
  policy.set("trust", trust);
  Json heartbeat = Json::object();
  Json services = Json::array();
  services.push(Json::text(vitals.did()));
  heartbeat.set("vitals", services);
  heartbeat.set("quorum", Json::integer(1));
  policy.set("heartbeat", heartbeat);
  vouch::GuardOptions options;
  options.replay_store = std::make_shared<vouch::MemoryReplayStore>();
  options.job_store = f.store;
  const vouch::Guard guard(vouch::Policy::from_json(policy.dump()), options);
  vouch::SignCallOptions card;
  card.parent_credential = f.card;
  const vouch::Decision none = guard.check_call(f.agent.sign_call("crm_lookup", R"({"customer_id": "C1"})", card));
  check(!none.allowed() && none.reason() == "no live session" && none.detail() == "no live pass came with the call" &&
            !none.help().empty(),
        "with no live pass the call is refused: " + none.detail());
  vouch::CheckCallOptions with;
  with.live_pass = R"({"type": "LivePass"})";
  const vouch::Decision bad = guard.check_call(f.agent.sign_call("crm_lookup", R"({"customer_id": "C1"})"), with);
  check(!bad.allowed() && bad.reason() == "no live session" && bad.detail() == "the live pass did not verify",
        "the live pass given reaches the check: " + bad.detail());
  check(f.lines().as_list().empty(), "a call with no live session is not counted");
}

// The lead keeps the card it was given once; it remembers it only after the
// call worked; and a helper is made only under a job card.
static void the_lead_keeps_the_card() {
  Family f(true, Json::boolean(false), true);
  vouch::HelperOptions under;
  under.parent_credential = f.card;
  f.agent.helper({"crm_lookup"}, under);
  const vouch::AgentIdentity second = f.agent.helper({"crm_lookup"});
  check(f.guard->check_call(second.sign_call("crm_lookup", R"({"customer_id": "C1"})")).allowed(),
        "a second helper needs no card, and its call runs");
  check(f.guard->check_call(f.agent.sign_call("run_tests", "{}")).allowed(), "the lead signs its own call with no card");

  Family failed(true, Json::boolean(false), true);
  vouch::SignCallOptions card;
  card.parent_credential = failed.card;
  check(!thrown([&] { failed.agent.sign_call("delete_everything", "{}", card); }).empty(), "a call off the card fails");
  check(thrown([&] { failed.agent.sign_call("run_tests", "{}"); }).find("holds no job card") != std::string::npos,
        "a card is not remembered from a call that failed");
  vouch::HelperOptions its_card;
  its_card.parent_credential = failed.card;
  check(!thrown([&] { failed.agent.helper({"delete_everything"}, its_card); }).empty(), "a helper off its card fails");
  check(thrown([&] { failed.agent.helper({"run_tests"}); }).find("holds no job card") != std::string::npos,
        "a card is not remembered from a helper that failed");
  check(f.guard->check_call(failed.agent.sign_call("run_tests", "{}", card)).allowed() == false,
        "another family's card is checked by its own guard only");
  check(failed.guard->check_call(failed.agent.sign_call("run_tests", "{}")).allowed(),
        "after a call that worked, the card is remembered");

  // A plain grant is not a job card.
  const std::string grant = f.owner.delegate(f.agent.did(), "crm_lookup", "files", "customers");
  vouch::HelperOptions plain;
  plain.parent_credential = grant;
  check(thrown([&] { f.agent.helper({"crm_lookup"}, plain); }) ==
            "this agent holds no job card: the first grant of its chain is not one. A helper is made under a job card "
            "(vouch job, or owner.job_card(...))",
        "a helper under a plain grant is refused");
}

// Wrapped tools and MCP calls under a job card, against a guard with its
// default settings that pins the owner alone. Mirrors
// tests/test_job_card_wrappers.py.
struct ToolJob : Family {
  ToolJob() : Family(true, Json::boolean(false), true) {}

  vouch::AgentIdentity helper() const {
    vouch::HelperOptions under;
    under.parent_credential = card;
    return agent.helper({"crm_lookup"}, under);
  }

  std::string check_request(const std::string& name, const std::string& arguments, const std::string& credential) const {
    return code(guard->check_call("{\"action\":\"" + name + "\",\"arguments\":" + arguments +
                                  ",\"credential\":" + credential + "}"));
  }

  static std::string code(const vouch::Decision& d) {
    if (d.allowed()) return "allowed";
    if (!d.code().empty()) return d.code();
    return d.detail().empty() ? d.reason() : d.detail();
  }
};

// Run one wrapped tool: the credential it was given.
static std::string run_tool(const vouch::AgentIdentity& agent, const std::string& name, const std::string& arguments,
                            const vouch::SignToolsOptions& options = vouch::SignToolsOptions()) {
  return vouch::sign_tools(agent, {{name, [](const std::string&, const std::string& credential) { return credential; }}},
                           options)
      .at(name)(arguments);
}

static std::string customer(const std::string& id) { return "{\"customer_id\":\"" + id + "\"}"; }

static std::string intent_of(const std::string& credential, const char* name) {
  return Json::parse(credential).at("credentialSubject").at("intent").at(name).as_text();
}

static void says(const std::string& said, const std::string& why, const std::string& name) {
  check(said.find(why) != std::string::npos, name + ": " + said);
}

// What a guard that pins the card's owner and checks the caller's workload says
// to a lead's call. `known` is how it knows the lead's ML-DSA key: "no",
// "pinned" or "published". The binding and the call each carry both proofs, or
// the Ed25519 one alone.
static std::string at_workload(const std::string& known, bool both_on_binding, bool both_on_call,
                               const std::string& workload) {
  const vouch::AgentIdentity owner = new_agent();
  const vouch::AgentIdentity lead = vouch::AgentIdentity::create(known == "published" ? "lead.example.com" : "");
  const auto store = std::make_shared<vouch::job::MemoryJobStore>();
  vouch::JobCardOptions made;
  made.to = known == "named" ? lead.agent_line() : lead.did();
  made.tools_json = kTools;
  made.target = "files";
  made.store = store;
  made.approve = [](const std::string&, const std::string&) { return true; };
  const std::string card = owner.job_card(kPrompt, made);

  const std::string args = customer("C1");
  vouch::SignToolsOptions under;
  under.parent_credential = card;
  const std::string honest = run_tool(lead, "crm_lookup", args, under);
  const Json proofs = Json::parse(honest).at("proof");
  check(proofs.as_list().size() == 2, "the lead signs with both keys");
  Json call = Json::parse(honest);
  if (!both_on_call) call.set("proof", proofs.as_list().at(0));

  Json bare = Json::parse(R"({"@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
    "type": ["VerifiableCredential", "VouchSpiffeBinding"], "id": "urn:uuid:5f0c6f5e-8d2a-4f7e-9a51-0b6f2c1d7e42"})");
  bare.set("issuer", Json::text(lead.did()));
  for (const char* name : {"validFrom", "validUntil"}) bare.set(name, Json::parse(honest).at(name));
  Json subject = Json::parse(R"({"spiffeId": "spiffe://example.org/lead", "trustDomain": "example.org"})");
  subject.set("id", Json::text(lead.did()));
  bare.set("credentialSubject", subject);
  Json binding = Json::parse(signed_again(honest, bare, lead));
  if (!both_on_binding) binding.set("proof", Json(binding.at("proof").as_list().at(0)));

  Json policy = Json::parse(R"({"version": 1, "target": "files", "audit": false, "checks": {"revocation": false},
    "rules": [{"did": "*", "allow": [{"action": "*", "target": "*", "resource": "**"}]}]})");
  Json trust = Json::object();
  Json roots = Json::array();
  roots.push(Json::text(owner.did()));
  trust.set("roots", roots);
  trust.set("keys", Json::parse(known == "pinned" ? pinned_keys({&owner, &lead}) : pinned_keys({&owner})));
  policy.set("trust", trust);
  vouch::GuardOptions options;
  options.replay_store = std::make_shared<vouch::MemoryReplayStore>();
  options.job_store = store;
  options.spiffe = vouch::SpiffeBindings({binding.dump()});
  if (known == "published") {
    Json methods = Json::array(), ids = Json::array();
    const auto multikey = [](const std::string& algorithm, const std::string& key) {
      return vouch::detail::json_member_string(
          vouch::detail::json_call(vouch_proof_rules, "{\"op\":\"multikeyEncode\",\"algorithm\":\"" + algorithm +
                                                          "\",\"publicKey\":\"" + key + "\"}"),
          "multikey");
    };
    const std::string keys[] = {multikey("Ed25519", lead.public_key_b64()),
                                multikey("ML-DSA-44", lead.mldsa_public_key_b64())};
    for (size_t i = 0; i < 2; ++i) {
      const Json id = proofs.as_list().at(i).at("verificationMethod");
      Json method = Json::object();
      method.set("id", id);
      method.set("type", Json::text("Multikey"));
      method.set("controller", Json::text(lead.did()));
      method.set("publicKeyMultibase", Json::text(keys[i]));
      methods.push(method);
      ids.push(id);
    }
    Json document = Json::object();
    document.set("id", Json::text(lead.did()));
    document.set("verificationMethod", methods);
    document.set("assertionMethod", ids);
    const std::string text = document.dump();
    options.fetch_document = [text](const std::string&) { return text; };
  }
  const vouch::Guard guard(vouch::Policy::from_json(policy.dump()), options);
  vouch::CheckCallOptions from;
  from.peer_spiffe_id = "spiffe://example.org/" + workload;
  return ToolJob::code(guard.check_call(
      "{\"action\":\"crm_lookup\",\"arguments\":" + args + ",\"credential\":" + call.dump() + "}", from));
}

// The binding is held to the rule the call was checked under: both proofs, with
// the lead's ML-DSA key named by the card, pinned, or published in its DID
// document. A lead whose ML-DSA key nothing names is refused.
static void a_call_under_a_pinned_card_is_checked_against_its_workload() {
  check(at_workload("no", true, true, "lead") == "signature, issuer binding, or validity window failed",
        "key not known");
  check(at_workload("named", true, true, "other") == "the mTLS peer SPIFFE ID does not match the binding",
        "another workload");
  for (const std::string known : {"named", "pinned", "published"}) {
    check(at_workload(known, true, true, "lead") == "allowed", "key " + known);
    check(at_workload(known, false, true, "lead") == "the SPIFFE binding did not verify",
          "key " + known + ", one proof on the binding");
    check(at_workload(known, true, false, "lead") == "signature, issuer binding, or validity window failed",
          "key " + known + ", one proof on the call");
  }
}

static void wrapped_tools_work_under_a_job_card() {
  const ToolJob f;
  vouch::SignToolsOptions under;
  under.parent_credential = f.card;
  std::string call = run_tool(f.agent, "crm_lookup", customer("C1"), under);
  check(intent_of(call, "target") == "files", "the target comes from the card");
  check(intent_of(call, "resource") == vouch::job::call_resource(f.card_id, customer("C1")),
        "the call signs the hash of its own arguments");
  check(proof_count(Json::parse(call)) == 2, "a lead's call under its card is signed with both keys");
  check(f.check_request("crm_lookup", customer("C1"), call) == "allowed", "the lead's call runs");
  // A template says nothing under a card: the call signs its own arguments.
  vouch::SignToolsOptions templated;
  templated.resource = "customers/{customer_id}";
  call = run_tool(f.helper(), "crm_lookup", customer("C2"), templated);
  check(f.check_request("crm_lookup", customer("C2"), call) == "allowed", "the helper's call runs");
  call = run_tool(f.helper(), "crm_lookup", customer("C3"));
  check(f.check_request("crm_lookup", customer("C3"), call) == "job_full", "the family shares one limit");

  const std::string mail = R"({"to": "asha@acme.com"})";
  const vouch::AgentIdentity helper = f.helper();
  const auto refused = [](const vouch::AgentIdentity& agent, const std::string& name, const std::string& arguments,
                          const vouch::SignToolsOptions& options) {
    return thrown([&] { run_tool(agent, name, arguments, options); });
  };
  says(refused(f.agent, "wire_money", "{}", under), "outside the job card", "a tool the card does not list");
  says(refused(f.agent, "send_email", R"({"to": "eve@evil.com"})", under), "outside the job card", "another address");
  const std::string not_granted = "it cannot be signed under the grant";
  says(refused(helper, "send_email", mail, {}), not_granted, "a tool outside the helper's grant");
  // Adversarial: the lead's own, wider grant is for the lead alone.
  says(refused(helper, "send_email", mail, under), not_granted, "the lead's grant in a helper's hands");
  vouch::SignToolsOptions elsewhere;
  elsewhere.target = "prod";
  says(refused(helper, "crm_lookup", customer("C1"), elsewhere), not_granted, "another target");

  call = run_tool(helper, "crm_lookup", customer("C1"));
  check(f.check_request("crm_lookup", customer("C9"), call) == "intent.resource does not match these arguments",
        "a changed argument is refused");
  check(proof_count(Json::parse(call)) == 2, "a helper signs with both by default");
  vouch::SignToolsOptions alone;
  alone.post_quantum = false;
  check(proof_count(Json::parse(run_tool(helper, "crm_lookup", customer("C1"), alone))) == 1, "one proof when told to");
  const std::string ordinary = run_tool(f.owner, "crm_lookup", R"({"id": "r/1"})");
  check(proof_count(Json::parse(ordinary)) == 2 && intent_of(ordinary, "target") == "agent:tool-call" &&
            intent_of(ordinary, "resource") == "r/1",
        "an agent with no card signs as before");
}

static void the_grant_held_comes_before_the_one_vouch_grant_names(const fs::path& folder) {
  const ToolJob f;
  const vouch::AgentIdentity helper = f.helper();
  const std::string other = f.owner.delegate(helper.did(), "crm_lookup", "elsewhere", "db");
  const fs::path file = folder / "grant.json";
  std::ofstream(file) << other;
  fs::permissions(file, fs::perms::owner_read | fs::perms::owner_write);
  ::setenv("VOUCH_GRANT", file.string().c_str(), 1);
  const std::string held = run_tool(helper, "crm_lookup", customer("C1"));
  vouch::SignToolsOptions options;
  options.parent_credential = other;
  options.resource = "db/{customer_id}";
  const std::string given = run_tool(helper, "crm_lookup", customer("C1"), options);
  // An agent with no card signs under the grant VOUCH_GRANT names, and that grant names its key.
  const vouch::AgentIdentity worker = new_agent();
  const auto grant_to = [&](const std::string& line) {
    ::unsetenv("VOUCH_GRANT");  // the owner signs under no grant
    const std::string grant = f.owner.delegate(line, "crm_lookup", "elsewhere", "db");
    std::ofstream(file, std::ios::trunc) << grant;
    ::setenv("VOUCH_GRANT", file.string().c_str(), 1);
  };
  options = vouch::SignToolsOptions();
  options.resource = "db/{customer_id}";
  grant_to(worker.agent_line());
  const std::string named = run_tool(worker, "crm_lookup", customer("C1"), options);
  check(named.find("delegateeKeys") != std::string::npos && proof_count(Json::parse(named)) == 2,
        "a grant that names the key signs the call");
  // Adversarial: the grant names the owner's key as the agent's own.
  const std::string of_owner = f.owner.agent_line();
  grant_to(worker.did() + of_owner.substr(of_owner.find('=')));
  says(thrown([&] { run_tool(worker, "crm_lookup", customer("C1"), options); }),
       "it cannot be signed under the grant VOUCH_GRANT names", "a grant that names another key");
  ::unsetenv("VOUCH_GRANT");
  check(f.check_request("crm_lookup", customer("C1"), held) == "allowed", "a helper signs under the grant it holds");
  check(intent_of(given, "resource") == "db/C1" && proof_count(Json::parse(given)) == 2, "the grant given comes first");
}

// A card is signed under the grant given or none: never under the chain an
// identity holds, nor the one VOUCH_GRANT names, which are for calls.
static void an_agent_card_is_signed_under_no_grant_it_holds(const fs::path& folder) {
  const ToolJob f;
  const vouch::AgentIdentity helper = f.helper();
  const fs::path file = folder / "card-grant.json";
  std::ofstream(file) << f.owner.delegate(helper.did(), "operate", "elsewhere", "a2a:agent-card");
  fs::permissions(file, fs::perms::owner_read | fs::perms::owner_write);
  ::setenv("VOUCH_GRANT", file.string().c_str(), 1);
  const std::string card = helper.sign_agent_card(R"({"name":"Billing","url":"https://agents.acme.example/a2a"})");
  ::unsetenv("VOUCH_GRANT");
  const std::string credential = Json::parse(card).at("vouchCredential").dump();
  check(credential.find("parentGrantDigest") == std::string::npos &&
            credential.find("delegationChain") == std::string::npos,
        "a card is signed under no grant held or named by VOUCH_GRANT");
}

static void a_helpers_mcp_and_openai_calls_are_counted() {
  const ToolJob f;
  const vouch::AgentIdentity helper = f.helper();
  const std::string schema =
      R"({"type":"object","properties":{"customer_id":{"type":"string"},"fields":{"type":"string","default":"all"}}})";
  std::vector<std::string> codes;
  size_t signatures = 0;
  const auto session = [&](const std::string& name) {
    return vouch::McpSession(
        [&schema, name](const std::string&) {
          return R"({"tools":[{"name":")" + name + R"(","inputSchema":)" + schema +
                 R"(,"_meta":{"com.vouch-protocol/intent":{"resource":"customers/{customer_id}"}}}]})";
        },
        [&](const vouch::ToolRequest& request) {
          signatures = proof_count(Json::parse(request.meta).at("com.vouch-protocol/credential"));
          codes.push_back(ToolJob::code(f.guard->check_tool_call(
              "{\"name\":\"" + request.name + "\",\"arguments\":" + request.arguments + ",\"_meta\":" + request.meta + "}",
              "customers/{customer_id}", "", schema)));
          return std::string("{}");
        });
  };
  const std::vector<std::string> wanted = {"allowed", "allowed", "job_full"};
  // The target comes from the card, so nobody has to say it.
  for (const char* id : {"C1", "C2", "C3"}) {
    vouch::McpSession one = session("crm_lookup");
    helper.call(one, "crm_lookup", customer(id));
  }
  check(codes == wanted && signatures == 2, "a helper's MCP calls are counted under its card");
  vouch::CallOptions one;
  one.post_quantum = false;
  vouch::McpSession again = session("crm_lookup");
  helper.call(again, "crm_lookup", customer("C1"), one);
  check(signatures == 1, "an MCP call with one proof when asked for");
  codes.clear();
  vouch::McpSession mail = session("send_email");
  says(thrown([&] { helper.call(mail, "send_email", customer("C1")); }), "was not sent", "a tool outside the grant");
  check(codes.empty(), "a call outside the helper's grant is not sent");

  const ToolJob other;
  const vouch::AgentIdentity second = other.helper();
  for (const char* id : {"C1", "C2", "C3"}) {
    Json function = Json::object();
    function.set("name", Json::text("crm_lookup"));
    function.set("arguments", Json::text(customer(id)));
    Json asked = Json::object();
    asked.set("function", function);
    codes.push_back(ToolJob::code(
        other.guard->check_openai_tool_call(asked.dump(), run_tool(second, "crm_lookup", customer(id)))));
  }
  check(codes == wanted, "a helper's OpenAI calls are counted under its card");
}

static void a_wrapped_tool_signs_what_it_runs() {
  const ToolJob f;
  const std::map<std::string, vouch::ToolFunction> tools = {
      {"crm_lookup", [](const std::string&, const std::string& credential) { return credential; }}};
  vouch::SignToolsOptions options;
  options.parent_credential = f.card;
  const auto first = vouch::sign_tools(f.agent, tools, options);
  options.parent_credential.clear();
  const auto second = vouch::sign_tools(f.owner, tools, options);
  check(Json::parse(second.at("crm_lookup")(customer("C1"))).at("issuer").as_text() == f.owner.did(),
        "a tool wrapped again signs for the second agent");
  const std::string call = first.at("crm_lookup")(customer("C1"));
  check(Json::parse(call).at("issuer").as_text() == f.agent.did() &&
            f.check_request("crm_lookup", customer("C1"), call) == "allowed",
        "the first wrapper keeps its signer and its grant");

  const vouch::AgentIdentity helper = f.helper();
  const std::string arguments = R"({"_private":"p","customer_id":"C1","self":"s","target":"t"})";
  std::string given = arguments;
  std::string got, credential;
  vouch::SignToolsOptions changing;
  // Adversarial: the caller's own text changes while the call is signed.
  changing.on_signed = [&given](const std::string&, const std::string&) { given = customer("C9"); };
  vouch::sign_tools(helper, {{"crm_lookup",
                              [&](const std::string& passed, const std::string& signed_as) {
                                got = passed;
                                credential = signed_as;
                                return std::string();
                              }}},
                    changing)
      .at("crm_lookup")(given);
  check(Json::parse(got).dump() == Json::parse(arguments).dump(), "the tool runs with every argument given: " + got);
  check(intent_of(credential, "resource") == vouch::job::call_resource(f.card_id, got),
        "the tool runs with the arguments that were signed");
  for (const char* bad : {R"("credential":"x")", R"("n":1e300)", R"("Customer_ID":"C2")"}) {
    says(thrown([&] { run_tool(helper, "crm_lookup", std::string(R"({"customer_id":"C1",)") + bad + "}"); }),
         "was not run", "an argument that cannot be signed");
  }
}

// A lead keeps the card it made its helpers under. Its tools sign a call the
// card names under it, and any other call without it.
static void a_lead_keeps_its_own_tool_calls() {
  const ToolJob f;
  f.helper();
  const std::string own = run_tool(f.agent, "write_note", R"({"id":"r/1"})");
  check(intent_of(own, "resource") == "r/1" && proof_count(Json::parse(own)) == 2, "the lead's own tool signs as before");
  check(Json::parse(own).at("credentialSubject").find("delegationChain") == nullptr, "and names no grant");
  vouch::SignToolsOptions elsewhere;
  elsewhere.target = "elsewhere";
  check(intent_of(run_tool(f.agent, "crm_lookup", R"({"id":"r/1"})", elsewhere), "resource") == "r/1",
        "the same action at another server is not one for the card");
  const std::string call = run_tool(f.agent, "crm_lookup", customer("C1"));
  check(proof_count(Json::parse(call)) == 2 && f.check_request("crm_lookup", customer("C1"), call) == "allowed",
        "what the card is for is signed under it");
  check(!thrown([&] { f.agent.sign("read", "db", "r/1"); }).empty(), "sign stays under the card");
  check(!thrown([&] { f.agent.delegate(f.owner.did(), "read", "db", "r"); }).empty(), "and so does delegate");
  f.agent.helper({"crm_lookup"});
  check(f.guard->check_call(f.agent.sign_call("crm_lookup", customer("C1"))).allowed(),
        "its next helper and signed call need no card");
}

// A replica with no job card signs its tools as on 5.0.0, without its grant
// unless that is given. A helper's replica signs under the card.
static void a_replica_signs_its_tools_under_a_card_or_the_grant_given() {
  const auto [replica, grant] = vouch::AgentIdentity::create().issue_replica("read", "crm", "customers");
  const std::string id = R"({"id":"customers/7"})";
  const Json plain = Json::parse(run_tool(replica, "note", id));
  check(plain.at("credentialSubject").find("delegationChain") == nullptr && proof_count(plain) == 2,
        "a replica's tool signs without its grant");
  vouch::SignToolsOptions under;
  under.parent_credential = grant;
  const std::string call = run_tool(replica, "read", id, under);
  check(intent_of(call, "target") == "crm" && Json::parse(call).at("credentialSubject").find("delegationChain") != nullptr,
        "and under it when it is given");
  const vouch::AgentIdentity& who = replica;
  says(thrown([&] { run_tool(who, "delete", id, under); }), "was not run", "another action");

  const ToolJob f;
  const vouch::AgentIdentity copy = f.helper().issue_replica("crm_lookup", "files", "job:" + f.card_id).first;
  check(f.check_request("crm_lookup", customer("C1"), run_tool(copy, "crm_lookup", customer("C1"))) == "allowed",
        "a helper's replica signs under the card");
  says(thrown([&] { run_tool(copy, "deploy", id); }), "was not run", "a call outside the card");
  // The helper's own grant names its second key, so a grant it signs with one signature is refused.
  vouch::ReplicaOptions one;
  one.post_quantum = false;
  const vouch::AgentIdentity half = f.helper().issue_replica("crm_lookup", "files", "job:" + f.card_id, one).first;
  check(f.check_request("crm_lookup", customer("C2"), run_tool(half, "crm_lookup", customer("C2"))) != "allowed",
        "a replica's grant with one signature is refused");
}

static void a_call_under_a_card_fits_the_tool_the_server_lists() {
  const ToolJob f;
  const vouch::AgentIdentity helper = f.helper();
  const std::string extra = R"({"customer_id":"C1","note":"n"})";
  const std::string not_taken = "the call has an argument this tool does not take";
  const std::string not_listed =
      "this tool takes any argument, and the call has one that the tool does not list";
  const auto schema = [](const std::vector<std::string>& names) {
    Json properties = Json::object();
    for (const std::string& name : names) properties.set(name.c_str(), Json::object());
    Json out = Json::object();
    out.set("type", Json::text("object"));
    out.set("properties", properties);
    return out.dump();
  };
  const auto send = [&](const std::string& arguments, const std::string& takes) {
    vouch::McpSession session(
        [&](const std::string&) {
          return R"({"tools":[{"name":"crm_lookup","inputSchema":)" + takes +
                 R"(,"_meta":{"com.vouch-protocol/intent":{"arguments":"all"}}}]})";
        },
        [](const vouch::ToolRequest&) { return std::string("{}"); });
    helper.call(session, "crm_lookup", arguments);
  };
  says(thrown([&] { send(extra, schema({"customer_id"})); }), not_taken, "an argument the tool does not take");
  says(thrown([&] { send(R"({"client":"C1"})", schema({"client", "note"})); }), "the call has no 'customer_id', which the job card rules on",
       "a card for another argument");
  check(thrown([&] { send(extra, schema({"customer_id", "note"})); }).empty(), "a call that fits its tool is sent");
  // The guard holds a call signed elsewhere to the same.
  const auto checked = [&](const std::string& takes) {
    const Json request = Json::parse(helper.sign_call("crm_lookup", extra));
    return f.guard->check_tool_call(R"({"name":"crm_lookup","arguments":)" + extra +
                                        R"(,"_meta":{"com.vouch-protocol/credential":)" +
                                        request.at("credential").dump() + "}}",
                                    "", "", takes);
  };
  // A tool that takes any argument gets only what it lists.
  const auto open = [&](const std::string& others) {
    return "{\"additionalProperties\":" + others + "," + schema({"customer_id"}).substr(1);
  };
  for (const auto& [takes, detail] : std::vector<std::pair<std::string, std::string>>{
           {schema({"customer_id"}), not_taken},
           {schema({"client", "note"}), not_taken},
           {schema({}), not_taken},
           {R"({"type":"object"})", not_taken},
           {open("true"), not_listed},
           {open("{}"), not_listed},
           {"", not_listed}}) {
    const vouch::Decision decision = checked(takes);
    check(ToolJob::code(decision) == "job_outside", "refused at the guard: " + ToolJob::code(decision));
    says(decision.detail(), detail, "refused at the guard");
  }
  check(checked(schema({"customer_id", "note"})).allowed(), "a call that fits its tool runs");
}

// A helper, and the lead that keeps its card, hand on a part of it: the whole
// chain comes back, and the worker signs with it.
static void a_part_of_a_card_is_handed_on_as_a_chain() {
  const ToolJob f;
  const vouch::AgentIdentity helper = f.helper();
  const std::string on_card = "job:" + f.card_id;
  for (const vouch::AgentIdentity& who : {helper, f.agent}) {
    const vouch::AgentIdentity worker = vouch::AgentIdentity::create();
    const std::string chain = who.delegate(worker.agent_line(), "crm_lookup", "files", on_card);
    check(proof_count(Json::parse(chain).as_list().back()) == 2, "a part of a card is signed with both keys");
    vouch::SignCallOptions under;
    under.parent_credential = chain;
    const vouch::Decision decision = f.guard->check_call(worker.sign_call("crm_lookup", customer("C1"), under));
    check(decision.allowed(), "the worker signs with the chain: " + ToolJob::code(decision));
  }
  check(!thrown([&] { helper.delegate(f.owner.did(), "send_email", "files", on_card); }).empty(),
        "an action the helper does not have is not handed on");
}

int main(int argc, char** argv) {
  if (argc > 1) vectors = std::string(argv[1]) + "/job";
  const fs::path folder = fs::temp_directory_path() / ("vouch-job-test-" + std::to_string(::getpid()));
  fs::create_directories(folder);
  // Job counters of this run stay in this run's folder.
  ::setenv("VOUCH_DIR", (folder / "vouch").string().c_str(), 1);
  suggester();
  card_text();
  wire();
  counter(folder);
  edge(folder);
  post_quantum_vector();
  guard_counts();
  post_quantum_owner_signs_twice();
  the_default_policy_asks_for_both_signatures();
  guard_refuses_what_is_not_on_the_card();
  guard_asks_and_a_yes_is_used_once();
  guard_refuses_a_tampered_card();
  guard_without_a_store_and_after_a_stop();
  guard_counts_a_tool_call();
  guard_last_check_refusal_uses_no_slot();
  job_card_signs_only_on_a_yes();
  a_job_card_draft_never_goes_past_the_owners_policy();
  job_card_without_a_store_uses_the_folder();
  guard_takes_no_slot_without_the_audit_entry(folder);
  guard_takes_a_tool_call_signed_as_sent();
  helper_and_sign_call_sign_with_both_keys_unless_told_otherwise();
  helper_signs_calls_the_guard_checks();
  twenty_helpers_and_your_log_gets_every_line();
  check_call_takes_the_live_pass();
  the_lead_keeps_the_card();
  wrapped_tools_work_under_a_job_card();
  a_call_under_a_pinned_card_is_checked_against_its_workload();
  the_grant_held_comes_before_the_one_vouch_grant_names(folder);
  an_agent_card_is_signed_under_no_grant_it_holds(folder);
  a_helpers_mcp_and_openai_calls_are_counted();
  a_wrapped_tool_signs_what_it_runs();
  a_lead_keeps_its_own_tool_calls();
  a_replica_signs_its_tools_under_a_card_or_the_grant_given();
  a_call_under_a_card_fits_the_tool_the_server_lists();
  a_part_of_a_card_is_handed_on_as_a_chain();
  jobs_folder_expands_only_the_home_folder(folder);
  fs::remove_all(folder);
  std::printf("job cards: %d passed, %d failed\n", passed, failures);
  return failures == 0 ? 0 : 1;
}
