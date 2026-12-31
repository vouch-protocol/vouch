// Tests for the guard's audit trail (new in 5.0.0): one entry for each
// decision, written before the answer goes back, against the real core.
//   g++ -std=c++17 -I../include test_guard_audit.cpp -o test_guard_audit -L../lib -lvouch_core_uniffi -pthread
//   LD_LIBRARY_PATH=../lib ./test_guard_audit [the test-vectors folder]

#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "vouch_audit.hpp"
#include "pinned_keys.hpp"
#include "vouch_guard.hpp"

namespace fs = std::filesystem;
using vouch::detail::Json;

static int passed = 0, failures = 0, skipped = 0;

static void check(bool cond, const std::string& name) {
  if (cond) {
    passed++;
  } else {
    std::printf("  FAIL %s\n", name.c_str());
    failures++;
  }
}

static const char* const kTrail = "vouch-audit.jsonl";

class Folder {
 public:
  Folder() {
    std::string name = (fs::temp_directory_path() / "vouch-audit-XXXXXX").string();
    if (mkdtemp(&name[0]) == nullptr) std::abort();
    path = fs::canonical(name).string();
  }
  ~Folder() {
    chmod(path.c_str(), 0700);
    fs::remove_all(path);
  }
  std::string write(const std::string& name, const std::string& text, mode_t mode = 0600) const {
    const std::string file = path + "/" + name;
    std::ofstream(file, std::ios::binary) << text;
    chmod(file.c_str(), mode);
    return file;
  }
  std::string trail() const { return path + "/" + kTrail; }
  std::string path;
};

static std::string read_file(const std::string& file) {
  std::ifstream in(file, std::ios::binary);
  return std::string(std::istreambuf_iterator<char>(in), {});
}

static bool contains(const std::string& text, const std::string& part) { return text.find(part) != std::string::npos; }

static bool is_root() { return geteuid() == 0; }

// The entries of a trail, once every line is checked to be chained to the one
// before. Nothing when the trail does not verify.
static std::vector<Json> entries(const std::string& file) {
  std::vector<Json> out;
  try {
    vouch::AuditTrail checked(file);
    std::istringstream lines(read_file(file));
    std::string line;
    while (std::getline(lines, line)) {
      if (!line.empty()) out.push_back(Json::parse(line));
    }
  } catch (const std::exception& e) {
    check(false, std::string("the trail verifies: ") + e.what());
  }
  return out;
}

// What std::clog says while `work` runs.
template <class Work>
static std::string said(Work&& work) {
  std::ostringstream out;
  std::streambuf* before = std::clog.rdbuf(out.rdbuf());
  try {
    work();
  } catch (...) {
    std::clog.rdbuf(before);
    throw;
  }
  std::clog.rdbuf(before);
  return out.str();
}

template <class Work>
static std::string refused(Work&& work) {
  try {
    work();
  } catch (const vouch::PolicyError& e) {
    return e.what();
  }
  return "";
}

static std::string policy_for(const vouch::AgentIdentity& agent, const std::string& audit = "") {
  const std::string did = agent.did();
  return "{\n  \"version\": 1,\n  \"target\": \"crm\",\n  \"trust\": {\"keys\": " + pinned_keys({&agent}) +
         ", \"issuers\": [\"" + did + "\"]},\n" +
         (audit.empty() ? "" : "  \"audit\": " + audit + ",\n") + "  \"rules\": [{\"did\": \"" + did +
         "\", \"allow\": [{\"action\": \"read\", \"resource\": \"customers/**\"}, "
         "{\"action\": \"pay\", \"resource\": \"**\"}]}]\n}\n";
}

static vouch::GuardOptions with(std::optional<vouch::Audit> audit = std::nullopt) {
  vouch::GuardOptions options;
  options.audit = std::move(audit);
  return options;
}

static const vouch::Call kRead("read", "customers/7");

// -- the default place ------------------------------------------------------------

static void test_default_place() {
  const vouch::AgentIdentity agent = vouch::AgentIdentity::create();
  const Folder folder;
  const std::string policy = folder.write("vouch-policy.json", policy_for(agent));
  std::optional<vouch::Guard> made;
  const std::string words = said([&] { made.emplace(vouch::Policy::load(policy)); });
  const vouch::Guard& gate = *made;
  check(gate.audit_path() == folder.trail(), "the trail is next to the policy file");
  check(contains(words, "Vouch Protocol records every decision in " + folder.trail()), "the start says where: " + words);
  check(gate.check(agent.sign("read", "crm", "customers/7"), kRead).allowed(), "an allowed call");
  check(!gate.check("", kRead).allowed(), "a refused call");
  const std::vector<Json> got = entries(folder.trail());
  check(got.size() == 2, "two entries");
  if (got.size() == 2) {
    check(got[0].at("decision").as_text() == "allowed" && got[0].at("actor").as_text() == agent.did() &&
              got[0].at("action").as_text() == "read" && got[0].at("resource").as_text() == "customers/7",
          "the allowed entry: " + got[0].dump());
    const Json& meta = got[1].at("metadata");
    check(got[1].at("decision").as_text() == "denied" && meta.at("reason").as_text() == vouch::REASON_NO_CREDENTIAL &&
              !meta.at("verified").as_boolean(),
          "the refused entry: " + got[1].dump());
    check(meta.at("policyId").as_text().rfind("sha256:", 0) == 0 &&
              meta.at("policyId").as_text() == got[0].at("metadata").at("policyId").as_text(),
          "the policy's id");
  }
  // Once for each file in this process.
  check(!contains(said([&] { vouch::Guard again(vouch::Policy::load(policy)); }), "records every decision"),
        "said once");
}

// Rules in code record in the current folder, under the id the core gives
// those rules.
static void test_rules_in_code() {
  const vouch::AgentIdentity agent = vouch::AgentIdentity::create();
  const Folder folder;
  const fs::path before = fs::current_path();
  fs::current_path(folder.path);
  const vouch::Rules rules =
      vouch::Rules::from_json("{\"version\":1,\"target\":\"crm\",\"trust\":{\"keys\":" + pinned_keys({&agent}) + "},\"rules\":[]}")
          .issuers({agent.did()})
          .allow("read", "customers/**");
  std::optional<vouch::Guard> gate;
  said([&] { gate.emplace(rules); });
  fs::current_path(before);
  check(gate->audit_path() == folder.trail(), "rules in code: the current folder");
  gate->check("", kRead);
  const std::vector<Json> got = entries(folder.trail());
  char* err = nullptr;
  Json request = Json::object();
  request.set("fn", Json::text("place"));
  request.set("policy", Json::text(gate->policy().to_json()));
  request.set("folder", Json::text(folder.path));
  const Json place = Json::parse(vouch::detail::take(vouch_guard_audit(request.dump().c_str(), &err), err));
  check(got.size() == 1 && got[0].at("metadata").at("policyId").as_text() == place.at("policyId").as_text(),
        "the core's policy id");
}

// -- when it cannot write ------------------------------------------------------------

static void test_cannot_write() {
  if (is_root()) {
    skipped += 3;
    return;
  }
  const vouch::AgentIdentity agent = vouch::AgentIdentity::create();
  {
    const Folder folder;
    const std::string policy = folder.write("vouch-policy.json", policy_for(agent));
    chmod(folder.path.c_str(), 0500);
    std::optional<vouch::Guard> gate;
    const std::string words = said([&] { gate.emplace(vouch::Policy::load(policy)); });
    check(contains(words, "Vouch Protocol cannot record decisions in " + folder.trail()) &&
              contains(words, "\"audit\": false"),
          "a warning with the fix: " + words);
    check(gate->check(agent.sign("read", "crm", "customers/7"), kRead).allowed(), "it keeps serving");
  }
  {
    const Folder folder;
    const std::string policy = folder.write("vouch-policy.json", policy_for(agent));
    fs::create_directory(folder.path + "/locked");
    chmod((folder.path + "/locked").c_str(), 0500);
    const std::string error = refused(
        [&] { vouch::Guard gate(vouch::Policy::load(policy), with(vouch::Audit::file("locked/audit.jsonl"))); });
    check(contains(error, "cannot record decisions in " + folder.path + "/locked/audit.jsonl"),
          "a named file stops the start: " + error);
    const std::string named = folder.write("named.json", policy_for(agent, "{\"file\": \"locked/a.jsonl\"}"));
    check(contains(refused([&] { vouch::Guard gate(vouch::Policy::load(named)); }), "cannot record decisions"),
          "named in the policy: the same");
    chmod((folder.path + "/locked").c_str(), 0700);
  }
  {
    const Folder folder;
    const std::string policy = folder.write("vouch-policy.json", policy_for(agent, "{\"required\": true}"));
    chmod(folder.path.c_str(), 0500);
    std::optional<vouch::Guard> gate;
    said([&] { gate.emplace(vouch::Policy::load(policy)); });
    const vouch::Decision no = gate->check(agent.sign("read", "crm", "customers/7"), kRead);
    chmod(folder.path.c_str(), 0700);
    check(!no.allowed() && no.reason() == vouch::REASON_AUDIT_NOT_WRITTEN && no.detail().empty() &&
              no.code().empty() && contains(no.help(), "audit trail"),
          "required: refused, " + no.reason());
    check(gate->check(agent.sign("read", "crm", "customers/7"), kRead).allowed(), "works again once it can write");
    const std::vector<Json> got = entries(folder.trail());
    check(got.size() == 1 && got[0].at("decision").as_text() == "allowed", "one entry, the allowed one");
    // Required in code, with the default place.
    const Folder other;
    const std::string plain = other.write("vouch-policy.json", policy_for(agent));
    chmod(other.path.c_str(), 0500);
    std::optional<vouch::Guard> strict;
    said([&] { strict.emplace(vouch::Policy::load(plain), with(vouch::Audit::default_place().required())); });
    const vouch::Decision also = strict->check(agent.sign("read", "crm", "customers/7"), kRead);
    chmod(other.path.c_str(), 0700);
    check(also.reason() == vouch::REASON_AUDIT_NOT_WRITTEN, "required in code");
  }
}

// -- what an entry holds -------------------------------------------------------------

static void test_no_secrets() {
  const vouch::AgentIdentity agent = vouch::AgentIdentity::create();
  const Folder folder;
  const std::string policy = folder.write("vouch-policy.json", policy_for(agent));
  std::optional<vouch::Guard> made;
  said([&] { made.emplace(vouch::Policy::load(policy)); });
  const vouch::Guard& gate = *made;
  const std::string secret = "4111-1111-1111-1111";
  const std::string arguments = "{\"amount\":5,\"card\":\"" + secret + "\"}";
  const std::string credential = agent.sign("pay", "crm", vouch::canonicalize(arguments));
  Json meta = Json::object();
  meta.set("com.vouch-protocol/credential", Json::text(credential));
  Json params = Json::object();
  params.set("name", Json::text("pay"));
  params.set("arguments", Json::parse(arguments));
  params.set("_meta", meta);
  const vouch::Decision yes = gate.check_tool_call(params.dump());
  check(yes.allowed(), "a tool call: " + yes.reason() + " " + yes.note());
  check(!gate.check_tool_call(params.dump()).allowed(), "the same again");
  // With a template, the resource it made is shown.
  const std::string report = "{\"name\":\"read\",\"arguments\":{\"name\":\"7\",\"token\":\"" + secret + "\"}}";
  gate.check_tool_call(report, "customers/{name}");
  // A credential sent as the resource of a plain call is never kept either:
  // the policy's own resource is what a refused entry shows.
  const std::string text = read_file(folder.trail());
  const Json signed_credential = Json::parse(credential);
  bool shows_a_proof = false;
  for (const Json& proof : signed_credential.at("proof").as_list()) {
    shows_a_proof = shows_a_proof || contains(text, proof.at("proofValue").as_text());
  }
  check(signed_credential.at("proof").as_list().size() == 2, "the credential carries both proofs");
  check(!contains(text, secret) && !shows_a_proof && !contains(text, "card"),
        "no argument or credential in the trail");
  const std::vector<Json> got = entries(folder.trail());
  check(got.size() == 3, "three entries");
  if (got.size() == 3) {
    check(got[0].find("resource") == nullptr && got[0].at("action").as_text() == "pay" &&
              got[0].at("metadata").at("credentialId").is_text(),
          "a tool call with no template: " + got[0].dump());
    check(got[1].find("resource") == nullptr, "refused, with no template");
    check(got[2].at("resource").as_text() == "customers/7", "the template's resource");
  }
}

// -- every door: one entry and one log line for each answer ---------------------------

static void test_every_door() {
  const vouch::AgentIdentity agent = vouch::AgentIdentity::create();
  const Folder folder;
  const std::string did = agent.did();
  const std::string policy = folder.write(
      "vouch-policy.json",
      "{\"version\": 1, \"target\": \"crm\", \"trust\": {\"keys\": " + pinned_keys({&agent}) + ", \"issuers\": [\"" +
          did + "\"]}, \"rules\": [{\"did\": \"" +
          did + "\", \"allow\": [{\"action\": \"read\", \"resource\": \"customers/**\"}, {\"action\": "
                "\"hasura.request\", \"resource\": \"graphql/orders\"}]}]}");
  std::vector<std::string> lines;
  vouch::GuardOptions options;
  options.log = [&](const std::string& line) { lines.push_back(line); };
  std::optional<vouch::Guard> made;
  said([&] { made.emplace(vouch::Policy::load(policy), options); });
  const vouch::Guard& gate = *made;
  const std::string secret = "4111-1111-1111-1111";
  const std::string tool = "{\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"id\\\":7,\\\"card\\\":\\\"" +
                           secret + "\\\"}\"}}";
  const vouch::Decision openai = gate.check_openai_tool_call(tool, agent.sign("read", "crm", "customers/7"),
                                                             "customers/{id}");
  check(openai.allowed(), "an openai call: " + openai.reason() + " " + openai.note());
  check(!gate.check_openai_tool_call(tool, ""), "an openai call with no credential");
  check(!gate.check_openai_tool_call("[", ""), "an openai call that cannot be read");
  check(!gate.check_agent_card("{}"), "a card that is no card");
  vouch::HasuraWebhook webhook(gate, "graphql/orders");
  check(webhook.authenticate({{"Vouch-Credential", agent.sign("hasura.request", "crm", "graphql/orders")}}).allowed,
        "a hasura request");
  check(!webhook.authenticate({}).allowed, "a hasura request with no credential");
  check(!gate.check_with_amount("", kRead, [] { return std::optional<double>(1); }), "check with amount");
  const std::vector<Json> got = entries(folder.trail());
  check(got.size() == 7 && lines.size() == 7, "one entry and one line each: " + std::to_string(got.size()) + " " +
                                                  std::to_string(lines.size()));
  check(!contains(read_file(folder.trail()), secret), "no argument of an openai call in the trail");
  if (got.size() == 7) {
    check(got[0].at("action").as_text() == "read" && got[0].at("decision").as_text() == "allowed" &&
              got[0].find("resource") == nullptr,
          "the openai call shows no resource: the core sets none: " + got[0].dump());
    const Json* unread = got[2].find("action");
    check(unread != nullptr && unread->as_text() == "-", "a call not read shows no action: " + got[2].dump());
    check(got[3].at("action").as_text() == "operate", "the card's action: " + got[3].dump());
    check(got[4].at("action").as_text() == "hasura.request" && got[4].at("decision").as_text() == "allowed",
          "the hasura request: " + got[4].dump());
    check(got[6].at("action").as_text() == "read" && got[6].at("resource").as_text() == "customers/7",
          "check with amount: " + got[6].dump());
  }
}

// -- required: the refusal's note and its one line ----------------------------------

static void test_required_refusal_line() {
  if (is_root()) {
    std::printf("  skip: running as root, a read-only folder can still be written\n");
    skipped++;
    return;
  }
  const vouch::AgentIdentity agent = vouch::AgentIdentity::create();
  const Folder folder;
  const std::string policy = folder.write("vouch-policy.json", policy_for(agent, "{\"required\": true}"));
  std::vector<std::string> lines;
  vouch::GuardOptions options;
  options.log = [&](const std::string& line) { lines.push_back(line); };
  std::optional<vouch::Guard> gate;
  said([&] { gate.emplace(vouch::Policy::load(policy), options); });
  chmod(folder.path.c_str(), 0500);
  const vouch::Decision no = gate->check(agent.sign("read", "crm", "customers/7"), kRead);
  const vouch::Decision tool = gate->check_tool_call("{\"name\":\"read\",\"arguments\":{}}");
  chmod(folder.path.c_str(), 0700);
  check(!no.allowed() && no.reason() == vouch::REASON_AUDIT_NOT_WRITTEN && no.note() == "audit_not_written",
        "the note: " + no.note());
  check(tool.reason() == vouch::REASON_AUDIT_NOT_WRITTEN && tool.note() == "audit_not_written",
        "a tool call: the same note");
  check(lines.size() == 2, "one line for each refusal: " + std::to_string(lines.size()));
  for (const std::string& line : lines) {
    check(contains(line, "audit not written") && !contains(line, "ALLOW"), "only the refusal's line: " + line);
  }
}

// -- a current folder that was removed -----------------------------------------------

static void test_removed_folder() {
  const vouch::AgentIdentity agent = vouch::AgentIdentity::create();
  const Folder folder;
  const std::string policy = folder.write("vouch-policy.json", policy_for(agent));
  const fs::path back = fs::current_path();
  std::string gone = (fs::temp_directory_path() / "vouch-gone-XXXXXX").string();
  if (mkdtemp(&gone[0]) == nullptr) std::abort();
  fs::current_path(gone);
  fs::remove(gone);
  std::string error;
  try {
    std::optional<vouch::Guard> gate;
    said([&] { gate.emplace(vouch::Policy::load(policy)); });
    check(gate->audit_path() == folder.trail(), "a policy file: its own folder");
    check(gate->check(agent.sign("read", "crm", "customers/7"), kRead).allowed(), "it serves");
  } catch (const std::exception& e) {
    error = e.what();
  }
  fs::current_path(back);
  check(error.empty(), "a guard from a policy file starts with the current folder removed: " + error);
  check(entries(folder.trail()).size() == 1, "and records");
}

// -- planted files ------------------------------------------------------------------

static void test_planted() {
  const vouch::AgentIdentity agent = vouch::AgentIdentity::create();
  {
    const Folder folder, elsewhere;
    const std::string policy = folder.write("vouch-policy.json", policy_for(agent));
    const std::string target = elsewhere.write("elsewhere.jsonl", "");
    fs::create_symlink(target, folder.trail());
    std::optional<vouch::Guard> gate;
    said([&] { gate.emplace(vouch::Policy::load(policy)); });
    gate->check(agent.sign("read", "crm", "customers/7"), kRead);
    check(read_file(target).empty(), "a planted link is never followed");
    check(contains(refused([&] { vouch::Guard named(vouch::Policy::load(policy), with(vouch::Audit::file(kTrail))); }),
                   "cannot record decisions"),
          "a link named on purpose stops the start");
  }
  {
    const Folder folder;
    const std::string policy = folder.write("vouch-policy.json", policy_for(agent));
    const std::string shared = folder.write("shared.jsonl", "", 0666);
    check(!refused([&] { vouch::Guard named(vouch::Policy::load(policy), with(vouch::Audit::file("shared.jsonl"))); })
               .empty(),
          "a file others can write is refused when named");
    check(read_file(shared).empty(), "and nothing is written to it");
  }
}

// -- off --------------------------------------------------------------------------------

static void test_off() {
  const vouch::AgentIdentity agent = vouch::AgentIdentity::create();
  const Folder in_policy, in_code;
  const vouch::Guard off(vouch::Policy::load(in_policy.write("vouch-policy.json", policy_for(agent, "false"))));
  off.check(agent.sign("read", "crm", "customers/7"), kRead);
  check(!off.audit_path(), "off in the policy: no path");
  const vouch::Guard off_too(
      vouch::Policy::load(in_code.write("vouch-policy.json", policy_for(agent, "{\"required\": true}"))),
      with(vouch::Audit::off()));
  off_too.check("", kRead);
  check(!off_too.audit_path(), "off in code: no path");
  check(!fs::exists(fs::symlink_status(in_policy.trail())) && !fs::exists(fs::symlink_status(in_code.trail())),
        "nothing written");
  // The code wins: a file named in code, next to the policy file.
  const Folder named;
  std::optional<vouch::Guard> gate;
  said([&] {
    gate.emplace(vouch::Policy::load(named.write("vouch-policy.json", policy_for(agent, "false"))),
                 with(vouch::Audit::file("logs/audit.jsonl").required()));
  });
  check(gate->audit_path() == named.path + "/logs/audit.jsonl", "a file in code, next to the policy");
  gate->check("", kRead);
  check(entries(named.path + "/logs/audit.jsonl").size() == 1, "recorded there");
}

// -- two writers at once ------------------------------------------------------------

static void test_two_writers() {
  const vouch::AgentIdentity agent = vouch::AgentIdentity::create();
  const Folder folder;
  const std::string policy = folder.write("vouch-policy.json", policy_for(agent));
  std::optional<vouch::Guard> one, two;
  said([&] {
    one.emplace(vouch::Policy::load(policy));
    two.emplace(vouch::Policy::load(policy));
  });
  const int each = 25;
  std::vector<std::thread> threads;
  for (const vouch::Guard* gate : {&*one, &*two}) {
    for (int i = 0; i < each; i++) threads.emplace_back([gate] { gate->check("", kRead); });
  }
  for (std::thread& t : threads) t.join();
  check(entries(folder.trail()).size() == 2 * each, "N decisions, N entries");
}

// -- the shared vector: test-vectors/guard-audit -------------------------------------

static Json ask(Json request) {
  char* err = nullptr;
  return Json::parse(vouch::detail::take(vouch_guard_audit(request.dump().c_str(), &err), err));
}

static void test_vector(const Json& vector) {
  for (const Json& c : vector.at("entries").as_list()) {
    const std::string name = c.at("name").as_text();
    Json request = Json::object();
    for (const char* member : {"now", "policyId", "call", "decision"}) request.set(member, c.at(member));
    Json entry = request;
    entry.set("fn", Json::text("entry"));
    check(ask(entry).at("entry").dump() == c.at("entry").dump(), "entry: " + name);
    const Folder folder;
    const std::string trail = folder.write(kTrail, "");
    request.set("fn", Json::text("record"));
    request.set("path", Json::text(trail));
    check(ask(request).at("written").as_boolean(), "recorded: " + name);
    check(read_file(trail) == c.at("line").as_text() + "\n", "the line: " + name);
  }
  for (const Json& c : vector.at("places").as_list()) {
    const std::string name = c.at("name").as_text();
    Json request = Json::object();
    request.set("fn", Json::text("place"));
    for (const char* member : {"policy", "policyFile", "folder", "given"}) request.set(member, c.at(member));
    const Json got = ask(request);
    check(got.at("path").dump() == c.at("path").dump() && got.at("required").dump() == c.at("required").dump() &&
              got.at("named").dump() == c.at("named").dump() && got.at("policyId").dump() == c.at("policyId").dump(),
          "place: " + name + " " + got.dump());
    // The C++ guard hands the core the policy's text: the id is the same.
    try {
      const vouch::Policy policy = vouch::Policy::from_json(c.at("policy").as_text());
      Json again = request;
      again.set("policy", Json::text(policy.to_json()));
      again.set("given", Json());
      const Json* id = c.find("policyId");
      if (id != nullptr && !id->is_null()) {
        check(ask(again).at("policyId").dump() == id->dump(), "the same id from the policy read here: " + name);
      }
    } catch (const std::exception& e) {
      check(false, "place: " + name + ": " + e.what());
    }
  }
}

int main(int argc, char** argv) {
  const std::string vectors = argc > 1 ? argv[1] : "../../../test-vectors";
  unsetenv("VOUCH_POLICY");
  unsetenv("VOUCH_REPLAY_STORE");
  std::ifstream in(vectors + "/guard-audit/vector.json", std::ios::binary);
  if (!in) {
    std::printf("guard audit: the vector is not in %s\n", vectors.c_str());
    return 1;
  }
  const Json vector = Json::parse(std::string(std::istreambuf_iterator<char>(in), {}));
  test_vector(vector);
  test_default_place();
  test_rules_in_code();
  test_cannot_write();
  test_no_secrets();
  test_planted();
  test_off();
  test_two_writers();
  test_every_door();
  test_required_refusal_line();
  test_removed_folder();
  std::printf("guard audit: %d passed, %d failed, %d skipped\n", passed, failures, skipped);
  return failures == 0 ? 0 : 1;
}
