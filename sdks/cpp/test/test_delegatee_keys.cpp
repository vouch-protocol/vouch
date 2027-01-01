// Grants that name the post-quantum keys of the agent they are for, through the
// identity, the guard, a replica and a helper. The shared vector is
// test-vectors/delegatee-keys.
#include <chrono>
#include <cstdio>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include "pinned_keys.hpp"
#include "vouch.hpp"
#include "vouch_guard.hpp"
#include "vouch_job.hpp"

using vouch::AgentIdentity;
using vouch::detail::Json;

static int failures = 0, checks = 0;
static void check(bool ok, const std::string& what) {
  ++checks;
  if (!ok) {
    ++failures;
    std::printf("FAIL %s\n", what.c_str());
  }
}

static std::string say(const vouch::Decision& d) { return d.reason() + " (" + d.detail() + ") " + d.note(); }

static Json load() {
  std::ifstream in("../../../test-vectors/delegatee-keys/vector.json");
  std::ostringstream text;
  text << in.rdbuf();
  return Json::parse(text.str());
}

// A guard that shares nothing with the other checks here.
static vouch::GuardOptions alone() {
  vouch::GuardOptions options;
  options.replay_store = std::make_shared<vouch::MemoryReplayStore>();
  options.log = [](const std::string&) {};
  return options;
}

static std::string named_by(const vouch::Decision& d) {
  const Json passport = Json::parse(d.passport_json());
  const Json* by = passport.find("keyNamedBy");
  return by != nullptr && by->is_text() ? by->as_text() : std::string();
}

// Most of these are under a job card, where the core answers without the names:
// a guard that forgets to send them allows a call it must refuse.
static void shared_guards() {
  const Json v = load();
  check(!v.at("guards").as_list().empty(), "the vector has guards");
  for (const Json& c : v.at("guards").as_list()) {
    const std::string name = c.at("name").as_text();
    Json policy = c.at("policy");
    policy.set("audit", Json::boolean(false));
    vouch::GuardOptions options = alone();
    options.job_store = std::make_shared<vouch::job::MemoryJobStore>(c.at("storeId").as_text());
    const auto at = vouch::parse_protocol_time(c.at("now").as_text()).epoch_seconds;
    options.clock = [at] { return std::chrono::system_clock::from_time_t(static_cast<std::time_t>(at)); };
    if (const Json* documents = c.find("documents")) {
      options.fetch_document = [answers = *documents](const std::string& did) { return answers.at(did).dump(); };
    }
    if (const Json* bodies = c.find("bodies")) {
      options.fetch_document = [answers = *bodies](const std::string& did) { return answers.at(did).as_text(); };
    }
    if (const Json* logs = c.find("logs")) {
      options.fetch_did_log = [answers = *logs](const std::string& did) {
        if (!answers.at(did).is_text()) throw std::runtime_error("offline");
        return answers.at(did).as_text();
      };
    }
    const vouch::Guard guard(vouch::Policy::from_json(policy.dump()), options);
    Json request = Json::object();
    for (const char* member : {"action", "arguments", "credential"}) request.set(member, c.at(member));
    vouch::CheckCallOptions with;
    for (const Json& did : c.at("callersByName").as_list()) with.callers_by_name.push_back(did.as_text());
    const vouch::Decision d = guard.check_call(request.dump(), with);
    const Json& expect = c.at("expect");
    check(d.allowed() == expect.at("allowed").as_boolean(), name + ": " + say(d));
    if (d.allowed()) {
      const Json& by = expect.at("keyNamedBy");
      check(named_by(d) == (by.is_text() ? by.as_text() : std::string()), name + ": who named the key");
    } else {
      check(d.reason() == expect.at("reason").as_text(), name + ": the reason");
    }
  }
}

// The keys of the vitals service a card is counted at.
static void shared_vitals_keys() {
  const Json v = load();
  check(!v.at("vitalsKeys").as_list().empty(), "the vector has vitals keys");
  for (const Json& c : v.at("vitalsKeys").as_list()) {
    const std::string name = c.at("name").as_text();
    const Json& request = c.at("request");
    const Json& expect = c.at("expect");
    const Json* owner = request.find("ownerMldsaPublicKey");
    const Json* given = request.find("given");
    Json got = Json::object();
    bool refused = false;
    try {
      got = Json::parse(vouch::job::job_vitals_keys(
          request.at("card").dump(), owner != nullptr && owner->is_text() ? owner->as_text() : std::string(),
          given != nullptr && !given->is_null() ? given->dump() : std::string()));
    } catch (const std::exception&) {
      refused = true;
    }
    check(refused == (expect.find("error") != nullptr), name + ": refused or not");
    if (refused) continue;
    const auto text = [](const Json* in) { return in != nullptr && in->is_text() ? in->as_text() : std::string(); };
    for (const char* member : {"vitals", "namedBy", "problem"}) {
      check(text(got.find(member)) == text(expect.find(member)), name + ": " + member);
    }
    const Json *ours = got.find("keys"), *theirs = expect.find("keys");
    const auto key = [&](const Json* keys, const char* kind) {
      return keys == nullptr || keys->is_null() ? std::string() : text(keys->find(kind));
    };
    for (const char* kind : {"mldsa", "slhdsa128"}) {
      check(key(ours, kind) == key(theirs, kind), name + ": " + kind);
    }
  }
}

// A DID with a role is one the server names itself: the webhook tells the core.
static void shared_webhooks() {
  const Json v = load();
  check(!v.at("webhooks").as_list().empty(), "the vector has webhooks");
  for (const Json& c : v.at("webhooks").as_list()) {
    const std::string name = c.at("name").as_text();
    Json policy = c.at("policy");
    policy.set("audit", Json::boolean(false));
    vouch::GuardOptions options = alone();
    const auto at = vouch::parse_protocol_time(c.at("now").as_text()).epoch_seconds;
    options.clock = [at] { return std::chrono::system_clock::from_time_t(static_cast<std::time_t>(at)); };
    const vouch::HasuraWebhook webhook(vouch::Guard(vouch::Policy::from_json(policy.dump()), options),
                                       c.at("resource").as_text(), c.at("roles").dump());
    std::vector<std::pair<std::string, std::string>> headers;
    for (const Json& line : c.at("headers").as_list()) {
      headers.emplace_back(line.as_list().at(0).as_text(), line.as_list().at(1).as_text());
    }
    const vouch::HasuraResponse got = webhook.authenticate(headers);
    const Json& expect = c.at("expect");
    check(got.allowed == expect.at("allowed").as_boolean(), name + ": " + got.body);
    const Json body = Json::parse(got.body);
    const Json* role = body.find("X-Hasura-Role");
    const Json& wanted = expect.at("role");
    check((role != nullptr ? role->as_text() : std::string()) == (wanted.is_text() ? wanted.as_text() : std::string()),
          name + ": the role");
  }
}

// A policy that trusts `boss` with both keys; `ruled` has rules of its own.
static vouch::Guard guard_for(const AgentIdentity& boss, const std::vector<const AgentIdentity*>& pinned = {},
                              const std::string& ruled = "") {
  std::vector<const AgentIdentity*> all = {&boss};
  all.insert(all.end(), pinned.begin(), pinned.end());
  const std::string allow = R"(,"allow":[{"action":"read","resource":"**"}]})";
  std::string rules = R"({"did":"*")" + allow;
  if (!ruled.empty()) rules += R"(,{"did":")" + ruled + "\"" + allow;
  return vouch::Guard(vouch::Policy::from_json(R"({"version":1,"target":"acme","audit":false,"trust":{"roots":[")" +
                                               boss.did() + R"("],"keys":)" + pinned_keys(all) + R"(},"rules":[)" +
                                               rules + "]}"),
                      alone());
}

static std::string read_docs(const AgentIdentity& agent, const std::string& grant, bool post_quantum = true) {
  vouch::SignOptions options;
  options.parent_credential = grant;
  options.post_quantum = post_quantum;
  return agent.sign("read", "acme", "docs/q3", options);
}

static void a_named_key_needs_only_the_owners_pin() {
  const AgentIdentity boss = AgentIdentity::create(), helper = AgentIdentity::create();
  const std::string line = helper.agent_line();
  check(line.rfind(helper.did() + "=u", 0) == 0, "the line is the DID, = and the key");
  const std::string grant = boss.delegate(line, "read", "acme", "docs");
  const Json intent = Json::parse(grant).at("credentialSubject").at("intent");
  check(intent.at("delegatee").as_text() == helper.did(), "the grant is for the DID alone");
  check(line == helper.did() + "=" + intent.at("delegateeKeys").at("mldsa").as_text(), "the grant names the key");
  const vouch::Guard guard = guard_for(boss);
  const vouch::Call call("read", "docs/q3");
  const vouch::Decision d = guard.check(read_docs(helper, grant), call);
  check(d.allowed() && named_by(d) == boss.did(), "only the owner is pinned: " + say(d));
  check(!guard.check(read_docs(helper, grant, false), call).allowed(), "one signature alone is refused");
  const std::string bare = boss.delegate(helper.did(), "read", "acme", "docs");
  check(!guard.check(read_docs(helper, bare), call).allowed(), "a grant that names no key is refused");
}

// Below the owner's grant, an agent the server names itself needs a pinned key.
static void an_agent_the_server_names_needs_its_own_pin() {
  const AgentIdentity boss = AgentIdentity::create(), lead = AgentIdentity::create();
  const AgentIdentity helper = AgentIdentity::create();
  const std::string first = boss.delegate(lead.agent_line(), "read", "acme", "docs");
  vouch::DelegateOptions under;
  under.parent_credential = first;
  const std::string second = lead.delegate(helper.agent_line(), "read", "acme", "docs", under);
  const std::string chain = second[0] == '[' ? second : "[" + first + "," + second + "]";
  const vouch::Call call("read", "docs/q3");
  check(guard_for(boss).check(read_docs(helper, chain), call).allowed(), "a helper nobody names");
  vouch::Call by_code = call;
  by_code.callers_by_name = {helper.did()};
  check(!guard_for(boss).check(read_docs(helper, chain), by_code).allowed(), "a name from the server's own code");
  check(!guard_for(boss, {}, helper.did()).check(read_docs(helper, chain), call).allowed(), "rules of its own");
  check(guard_for(boss, {&helper}, helper.did()).check(read_docs(helper, chain), by_code).allowed(), "with a pin");

  // An identity that checks the same call itself has no policy to name anybody.
  AgentIdentity server = AgentIdentity::create();
  server.trust(boss.did(), boss.public_key_b64(), boss.mldsa_public_key_b64());
  vouch::AgentVerifyOptions options;
  options.trusted_root = {boss.did()};
  const vouch::VerifyOutcome outcome = server.verify(read_docs(helper, chain), options);
  check(outcome.valid, "an identity's own check: " + outcome.reason);
}

static void a_replicas_grant_names_its_key() {
  const AgentIdentity agent = AgentIdentity::create();
  const auto made = agent.issue_replica("read", "acme", "docs");
  check(made.second.find("\"delegateeKeys\"") != std::string::npos, "the replica's grant names its key");
  const vouch::Decision d = guard_for(agent).check(read_docs(made.first, made.second), vouch::Call("read", "docs/q3"));
  check(d.allowed(), "the replica's call: " + say(d));
  vouch::ReplicaOptions classical;
  classical.post_quantum = false;
  const std::string grant = agent.issue_replica("read", "acme", "docs", classical).second;
  check(grant.find("\"delegateeKeys\"") == std::string::npos, "an Ed25519 grant names no key");
}

int main() {
  shared_guards();
  shared_webhooks();
  shared_vitals_keys();
  a_named_key_needs_only_the_owners_pin();
  an_agent_the_server_names_needs_its_own_pin();
  a_replicas_grant_names_its_key();
  std::printf("%d checks, %d failures\n", checks, failures);
  return failures == 0 ? 0 : 1;
}
