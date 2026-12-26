// Tests for Guard::revoke, unrevoke and revoked, and the script functions
// vouch::revoke, unrevoke and revoked (new in 4.5.0), against the real core.
//   g++ -std=c++17 -I../include test_revoke.cpp -o test_revoke -L../lib -lvouch_core_uniffi -pthread
//   LD_LIBRARY_PATH=../lib ./test_revoke [the test-vectors folder]

#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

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

template <class Work>
static std::string refused(Work&& work) {
  try {
    work();
  } catch (const vouch::PolicyError& e) {
    return e.what();
  }
  return "";
}

static const char* const kInMemory =
    "This guard's policy is in memory, so it has no revoked list. Give the policy as a file, or name a list "
    "with checks.revokedList.";

class Folder {
 public:
  Folder() {
    std::string name = (fs::temp_directory_path() / "vouch-revoke-XXXXXX").string();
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
  std::string path;
};

static std::optional<std::string> read_file(const std::string& file) {
  std::ifstream in(file, std::ios::binary);
  if (!in) return std::nullopt;
  return std::string(std::istreambuf_iterator<char>(in), {});
}

static bool contains(const std::string& text, const std::string& part) { return text.find(part) != std::string::npos; }

// -- the shared vector: test-vectors/revoked-list-edit -------------------------------

// The case's folder, as test-vectors/revoked-list-edit/README.md says.
static void set_up(const Folder& folder, const Json& c) {
  folder.write("vouch-policy.json", c.at("policy").as_text());
  const std::string list = folder.path + "/vouch-revoked.json";
  const Json* link = c.find("listLink");
  const std::string linked = link != nullptr ? link->as_text_or_empty() : "";
  if (linked == "nowhere") {
    fs::create_symlink(folder.path + "/gone.json", list);
  } else if (linked == "file") {
    folder.write("real-list.json", c.at("list").as_text());
    fs::create_symlink("real-list.json", list);
  } else if (!c.at("list").is_null()) {
    const Json* mode = c.find("listMode");
    const std::string octal = mode != nullptr && !mode->is_null() ? mode->as_text() : "0600";
    folder.write("vouch-revoked.json", c.at("list").as_text(), static_cast<mode_t>(std::stoul(octal, nullptr, 8)));
  }
}

static void test_vector(const Json& vector) {
  const std::vector<Json>& cases = vector.at("cases").as_list();
  check(cases.size() >= 15, "the vector has its cases");
  for (const Json& c : cases) {
    const std::string name = c.at("name").as_text();
    const Folder folder;
    set_up(folder, c);
    const std::string policy = folder.path + "/vouch-policy.json";
    Json request = Json::object();
    request.set("fn", Json::text(c.at("undo").as_boolean() ? "unrevoke" : "revoke"));
    request.set("policy", Json::text(policy));
    request.set("what", c.at("what"));
    request.set("new", c.at("new"));
    request.set("now", vector.at("now"));
    char* err = nullptr;
    const Json answer = Json::parse(vouch::detail::take(vouch_revoked_list_file(request.dump().c_str(), &err), err));
    const Json& expect = c.at("expect");
    const Json* error = answer.find("error");
    if (!expect.at("error").is_null()) {
      const std::string kind = expect.at("error").as_text();
      const std::string words = kind == "gone"   ? "is not there"
                                : kind == "link" ? "leads nowhere"
                                                 : "can be changed by other users";
      check(error != nullptr && contains(error->as_text(), words), name + ": refused with \"" + words + "\"");
    } else {
      check(error == nullptr, name + ": no error " + (error != nullptr ? error->as_text() : ""));
      if (error == nullptr) {
        check(answer.at("changed").as_boolean() == expect.at("changed").as_boolean(), name + ": changed");
        check(vouch::guard_detail::revoked_entry(answer.at("entry")) == vouch::guard_detail::revoked_entry(c.at("entry")),
              name + ": the entry");
      }
    }
    const std::optional<std::string> list = read_file(folder.path + "/vouch-revoked.json");
    const Json& wanted = expect.at("list");
    check(wanted.is_null() ? !list : list && *list == wanted.as_text(), name + ": the list's bytes");
    check(read_file(policy) == expect.at("policy").as_text(), name + ": the policy's bytes");
  }
}

// -- a guard ---------------------------------------------------------------------------

static std::string policy_for(const std::string& did, const std::string& checks = "") {
  return "{\n  \"version\": 1,\n  \"target\": \"crm\",\n  \"trust\": {\"issuers\": [\"" + did + "\"]},\n" + checks +
         "  \"rules\": [{\"did\": \"" + did +
         "\", \"allow\": [{\"action\": \"read\", \"resource\": \"customers/**\"}]}]\n}\n";
}

static void test_guard_flow(const Json& vector) {
  const vouch::AgentIdentity agent = vouch::AgentIdentity::create();
  const Folder folder;
  const std::string policy = folder.write("vouch-policy.json", policy_for(agent.did()));
  const vouch::Guard gate(vouch::Policy::load(policy));
  const vouch::Call call("read", "customers/7");
  const auto signed_call = [&] { return agent.sign("read", "crm", "customers/7"); };
  check(gate.check(signed_call(), call).allowed(), "allowed before");

  const vouch::RevokeResult done = gate.revoke(agent.did());
  check(done.changed, "revoke changes the list");
  check(done.stopped == agent.did(), "it says who is stopped");
  check(done.undo == "guard.unrevoke(\"" + agent.did() + "\")", "the undo is a C++ call: " + done.undo.value_or(""));
  check(done.message.rfind("Revoked: " + agent.did(), 0) == 0, "the message: " + done.message);
  check(done.path == folder.path + "/vouch-revoked.json", "the list beside the policy");
  check(done.entry.at("did") == agent.did() && done.entry.count("at") == 1, "the entry");
  check(gate.check(signed_call(), call).reason() == vouch::REASON_REVOKED, "the next check is refused");
  const vouch::Guard other(vouch::Policy::load(policy));
  check(other.check(signed_call(), call).reason() == vouch::REASON_REVOKED, "a new guard refuses too");
  const std::vector<vouch::RevokedEntry> listed = gate.revoked();
  check(listed.size() == 1 && listed[0].at("did") == agent.did(), "revoked() lists it");
  check(contains(read_file(policy).value_or(""), "\"revokedList\""), "the policy now names its list");

  check(gate.unrevoke(agent.did()).changed, "unrevoke changes the list");
  check(gate.check(signed_call(), call).allowed(), "allowed again");
  const vouch::RevokeResult again = gate.unrevoke(agent.did());
  check(!again.changed, "undo of what is not on the list changes nothing");
  check(gate.revoked().empty(), "nothing is listed");

  // A script with no guard.
  const vouch::RevokeResult script = vouch::revoke(agent.did(), policy);
  check(script.changed && script.undo.value_or("").rfind("vouch::unrevoke(\"" + agent.did() + "\", ", 0) == 0,
        "a script's undo names the policy: " + script.undo.value_or(""));
  check(vouch::revoked(policy).size() == 1, "vouch::revoked lists it");
  check(vouch::unrevoke(agent.did(), policy).changed, "vouch::unrevoke");
  check(contains(refused([] { vouch::revoke("did:web:a.example", ""); }), "give the policy file"),
        "a script needs the policy file");

  // A grant, given as its JSON text.
  for (const Json& c : vector.at("cases").as_list()) {
    if (c.at("name").as_text() != "add a grant") continue;
    const vouch::RevokeResult grant = gate.revoke("\n " + c.at("what").dump());
    check(grant.entry.at("grant") == c.at("entry").at("grant").as_text(), "a grant's JSON text is sent as JSON");
    check(contains(grant.stopped, "the grant"), "it says which grant: " + grant.stopped);
    check(contains(refused([&] { gate.revoke("{\"issuer\": "); }), "not JSON"), "a grant's text that is not JSON");
  }
}

static void test_in_memory() {
  const vouch::AgentIdentity agent = vouch::AgentIdentity::create();
  const vouch::Guard gate(vouch::Rules("crm").issuers({agent.did()}).allow("read", "customers/**"));
  check(refused([&] { gate.revoke(agent.did()); }) == kInMemory, "a policy in memory: revoke");
  check(refused([&] { gate.unrevoke(agent.did()); }) == kInMemory, "a policy in memory: unrevoke");
  check(refused([&] { gate.revoked(); }) == kInMemory, "a policy in memory: revoked");
}

static void test_adversarial() {
  const vouch::AgentIdentity agent = vouch::AgentIdentity::create();
  {
    const Folder folder;
    const std::string policy = folder.write("vouch-policy.json", policy_for(agent.did()));
    const vouch::Guard gate(vouch::Policy::load(policy));
    check(contains(refused([&] { gate.revoke("did:key:zNotAKey"); }), "is not a whole did:key"), "a malformed DID");
    check(contains(refused([&] { gate.revoke(""); }), "not a DID or a domain name"), "an empty value");
    const std::string notes = folder.write("notes.json", "{\"hello\": 1}");
    const std::string problem = refused([&] { gate.revoke(notes); });
    const std::string ending = "notes.json holds no grant";
    check(problem.size() > ending.size() && problem.compare(problem.size() - ending.size(), ending.size(), ending) == 0,
          "a file that is not a grant: " + problem);
    check(!fs::exists(folder.path + "/vouch-revoked.json"), "a refusal writes no list");
    check(!gate.unrevoke("did:web:never.example").changed, "undo of what is not on the list");
  }
  {
    // A list that is a link leading nowhere.
    const Folder folder;
    const std::string policy = folder.write("vouch-policy.json", policy_for(agent.did()));
    fs::create_symlink(folder.path + "/gone.json", folder.path + "/vouch-revoked.json");
    check(contains(refused([&] { vouch::revoke(agent.did(), policy); }), "leads nowhere"), "a dangling link");
  }
  {
    // A policy with no list yet gets checks.revokedList.
    const Folder folder;
    const std::string policy =
        folder.write("vouch-policy.json", policy_for(agent.did(), "  \"checks\": {\"chain\": \"optional\"},\n"));
    const vouch::RevokeResult done = vouch::revoke(agent.did(), policy);
    const std::string text = read_file(policy).value_or("");
    check(done.changed && contains(text, "\"revokedList\": \"vouch-revoked.json\"") && contains(text, "\"chain\": \"optional\""),
          "a policy with no list yet names it now: " + text);
    check(fs::exists(folder.path + "/vouch-revoked.json"), "and the list is there");
  }
  {
    // Two writers at once lose no entry.
    const Folder folder;
    const std::string policy = folder.write("vouch-policy.json", policy_for(agent.did()));
    folder.write("vouch-revoked.json", "{\n  \"version\": 1,\n  \"revoked\": []\n}\n");
    const vouch::Guard gate(vouch::Policy::load(policy));
    std::vector<std::thread> writers;
    std::atomic<int> changed{0};
    for (int n = 0; n < 12; n++) {
      writers.emplace_back([&, n] {
        if (gate.revoke("did:web:agent" + std::to_string(n) + ".example").changed) changed++;
      });
    }
    for (std::thread& each : writers) each.join();
    const std::string text = read_file(folder.path + "/vouch-revoked.json").value_or("");
    bool all = changed == 12;
    for (int n = 0; n < 12; n++) all = all && contains(text, "did:web:agent" + std::to_string(n) + ".example");
    check(all && gate.revoked().size() == 12, "12 threads at once lose no entry");
  }
  if (geteuid() == 0) {
    std::printf("  skip a folder this user cannot change: root may write anywhere\n");
    skipped++;
    return;
  }
  {
    const Folder folder;
    const std::string policy = folder.write("vouch-policy.json", policy_for(agent.did()));
    const std::string list = "{\n  \"version\": 1,\n  \"revoked\": [\n    {\"did\": \"" + agent.did() +
                             "\", \"at\": \"2026-12-20T08:00:00Z\"}\n  ]\n}\n";
    folder.write("vouch-revoked.json", list);
    chmod(folder.path.c_str(), 0555);
    const std::string problem = refused([&] { vouch::unrevoke(agent.did(), policy); });
    chmod(folder.path.c_str(), 0700);
    check(problem == "cannot change " + folder.path + ": Permission denied", "an unwritable folder: " + problem);
    check(read_file(folder.path + "/vouch-revoked.json") == list, "and the list is as it was");
  }
}

int main(int argc, char** argv) {
  const std::string vectors = argc > 1 ? argv[1] : "../../../test-vectors";
  unsetenv("VOUCH_POLICY");
  unsetenv("VOUCH_REPLAY_STORE");
  Json vector;
  std::ifstream in(vectors + "/revoked-list-edit/vector.json", std::ios::binary);
  if (!in) {
    std::printf("revoke: the vector is not in %s\n", vectors.c_str());
    return 1;
  }
  vector = Json::parse(std::string(std::istreambuf_iterator<char>(in), {}));
  test_vector(vector);
  test_guard_flow(vector);
  test_in_memory();
  test_adversarial();
  std::printf("revoke: %d passed, %d failed, %d skipped\n", passed, failures, skipped);
  return failures == 0 ? 0 : 1;
}
