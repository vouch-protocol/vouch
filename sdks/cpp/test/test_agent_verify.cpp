// What AgentIdentity::load and AgentIdentity::verify answer, from the cases every SDK runs
// (test-vectors/agent-verify/vector.json). Build and run:
//   g++ -std=c++17 -I../include test_agent_verify.cpp -o test_agent_verify -L../lib -lvouch_core_uniffi
//   LD_LIBRARY_PATH=../lib ./test_agent_verify

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "vouch.hpp"

static int failures = 0;
static int checks = 0;

static void check(bool cond, const std::string& name) {
  checks++;
  if (!cond) {
    std::printf("  FAIL %s\n", name.c_str());
    failures++;
  }
}

// A small JSON reader for the vector file.
struct Json {
  enum Kind { Null, Bool, Number, Text, Array, Object } kind = Null;
  bool flag = false;
  std::string text;
  std::vector<Json> items;
  std::vector<std::pair<std::string, Json>> members;

  const Json* find(const std::string& name) const {
    for (const auto& m : members)
      if (m.first == name) return &m.second;
    return nullptr;
  }
  const Json& at(const std::string& name) const {
    const Json* found = find(name);
    if (found == nullptr) {
      std::printf("the vector has no %s\n", name.c_str());
      std::exit(1);
    }
    return *found;
  }
};

struct Reader {
  const std::string& s;
  size_t i = 0;

  void space() {
    while (i < s.size() && std::string(" \n\r\t").find(s[i]) != std::string::npos) i++;
  }
  std::string quoted() {
    std::string out;
    for (i++; s[i] != '"'; i++) {
      if (s[i] != '\\') {
        out.push_back(s[i]);
        continue;
      }
      char c = s[++i];
      if (c == 'u') {  // The file only writes control characters this way.
        out.push_back(static_cast<char>(std::stoi(s.substr(i + 1, 4), nullptr, 16)));
        i += 4;
      } else {
        out.push_back(c == 'n' ? '\n' : c == 't' ? '\t' : c == 'r' ? '\r' : c);
      }
    }
    i++;
    return out;
  }
  Json value() {
    Json v;
    space();
    if (s[i] == '"') {
      v.kind = Json::Text;
      v.text = quoted();
    } else if (s[i] == '{' || s[i] == '[') {
      const bool object = s[i] == '{';
      v.kind = object ? Json::Object : Json::Array;
      i++;
      for (space(); s[i] != '}' && s[i] != ']'; space()) {
        if (s[i] == ',') i++;
        space();
        if (object) {
          std::string name = quoted();
          space();
          i++;
          v.members.emplace_back(name, value());
        } else {
          v.items.push_back(value());
        }
      }
      i++;
    } else {
      size_t start = i;
      while (i < s.size() && std::string(",]} \n\r\t").find(s[i]) == std::string::npos) i++;
      v.text = s.substr(start, i - start);
      v.kind = v.text == "null" ? Json::Null : v.text == "true" || v.text == "false" ? Json::Bool : Json::Number;
      v.flag = v.text == "true";
    }
    return v;
  }
};

// Sign with the Ed25519 key alone: an identity loaded from its seed holds no
// ML-DSA key.
static vouch::SignOptions classical() {
  vouch::SignOptions options;
  options.post_quantum = false;
  return options;
}

static std::string issue(const std::string& did, const std::string& seed, const std::string& extra) {
  return vouch::issue_credential(
      "{\"issuer\":\"" + did + "\",\"intent\":{\"action\":\"read\",\"target\":\"t\",\"resource\":\"r\"},\"now\":\"" +
      vouch::detail::iso_now() + "\",\"validSeconds\":300,\"ed25519Seed\":\"" + seed + "\"" + extra + "}");
}

int main() {
  std::ifstream in("../../../test-vectors/agent-verify/vector.json", std::ios::binary);
  std::stringstream file;
  file << in.rdbuf();
  const std::string raw = file.str();
  if (raw.empty()) {
    std::printf("the vector file is missing\n");
    return 1;
  }
  const Json vector = Reader{raw}.value();

  // Which DID, seed and public key make an identity.
  for (const Json& c : vector.at("load").items) {
    bool loads = true;
    try {
      vouch::AgentIdentity agent =
          vouch::AgentIdentity::load(c.at("did").text, c.at("seedB64").text, c.at("publicKeyB64").text);
      // Its credential verifies under its public key. (The core does not take
      // every DID as a trusted name, so verify is not asked here, and it signs
      // nothing for a DID no verifier takes.)
      std::string made;
      try {
        made = agent.sign("read", "t", "r", classical());
      } catch (const vouch::VouchError& e) {
        check(std::string(e.what()).find("the identity's DID is not one a verifier takes") != std::string::npos,
              "load: " + c.at("name").text + ": signs, or says the DID is not one to sign with");
      }
      if (!made.empty()) {
        // Signed with Ed25519 alone, so it checks with the opt-out.
        vouch::VerifyOptions opt_out;
        opt_out.public_key_b64 = agent.public_key_b64();
        opt_out.require_post_quantum = false;
        check(vouch::detail::json_member(vouch::verify_with_keys(made, opt_out), "valid") == "true",
              "load: " + c.at("name").text + ": signs with its own key");
      }
    } catch (const vouch::VouchError& e) {
      loads = false;
      check(std::string(e.what()) == "the DID, the seed and the public key do not belong together",
            "load: " + c.at("name").text + ": the message");
    }
    check(loads == c.at("loads").flag, "load: " + c.at("name").text);
  }

  // What verify says about a credential that names a status list.
  for (const Json& c : vector.at("status").items) {
    const std::string name = "status: " + c.at("name").text;
    vouch::AgentIdentity agent = vouch::AgentIdentity::create();
    for (const auto& issuer : vector.at("trusted").members) agent.trust(issuer.first, issuer.second.text);
    const std::string credential = c.at("credential").text;
    const std::string how = c.at("check").text;
    std::map<std::string, std::string> lists;
    if (how == "lists")
      for (const auto& list : c.at("statusLists").members) lists[list.first] = list.second.text;
    // The credentials carry the Ed25519 proof alone; each case says whether
    // verify requires the post-quantum proof (left out: it does).
    const Json* said = c.find("requirePostQuantum");
    const bool require_pq = said == nullptr || said->flag;
    const vouch::VerifyOutcome outcome = agent.verify(
        credential, how == "byCaller" ? vouch::StatusCheck::by_caller() : vouch::StatusCheck::lists(lists), require_pq);
    check(outcome.valid == c.at("expect").at("valid").flag, name);
    check(outcome.reason == (c.at("expect").at("reason").kind == Json::Null ? "" : c.at("expect").at("reason").text),
          name + ": the reason, not " + outcome.reason);
    if (how == "none" && require_pq) {
      check(agent.verify(credential) == c.at("expect").at("valid").flag, name + ": one argument");
    } else if (how == "none") {
      check(!agent.verify(credential), name + ": one argument requires the post-quantum proof");
    }
  }

  // Which answers of the core are a yes.
  for (const Json& c : vector.at("answers").items) {
    const std::string name = "answer: " + c.at("name").text;
    vouch::detail::ReplayMemory seen;
    std::mutex mutex;
    const vouch::VerifyOutcome outcome = vouch::detail::accept_answer(c.at("answer").text, seen, mutex);
    check(outcome.valid == c.at("valid").flag, name);
    const Json* reason = c.find("reason");
    if (!outcome.valid)
      check(outcome.reason == (reason ? reason->text : "credential did not verify"), name + ": the reason");
    check(outcome.valid || seen.empty(), name + ": a refusal marks nothing");
  }

  const std::string keys = vouch::detail::json_call(
      [](const char*, char** err) { return vouch_generate_ed25519(err); }, "");
  const std::string did = vouch::detail::json_string(keys, "did_key");
  const std::string seed = vouch::detail::json_string(keys, "seed_b64");
  const std::string pub = vouch::detail::json_string(keys, "public_b64");

  // A short-lived credential that was refused over its status is not used up,
  // and one that was accepted is, whichever way verify is called next.
  {
    vouch::AgentIdentity agent = vouch::AgentIdentity::load(did, seed, pub);
    const std::string named = issue(
        did, seed,
        ",\"credentialStatus\":{\"id\":\"https://a.example/1#7\",\"type\":\"BitstringStatusListEntry\","
        "\"statusPurpose\":\"revocation\",\"statusListIndex\":\"7\","
        "\"statusListCredential\":\"https://a.example/1\"}");
    check(!agent.verify(named), "short-lived: refused when nobody looked at its status");
    check(!agent.verify(named, vouch::StatusCheck::by_caller()).valid, "short-lived: the Ed25519 proof alone is refused");
    check(agent.verify(named, vouch::StatusCheck::by_caller(), false).valid, "short-lived: then accepted once");
    const vouch::VerifyOutcome again = agent.verify(named, vouch::StatusCheck::by_caller(), false);
    check(!again.valid && again.reason == "this credential was already used", "short-lived: used");
    vouch::AgentIdentity copy = agent;
    check(!copy.verify(named, vouch::StatusCheck::by_caller(), false).valid, "short-lived: a copy knows it was used");
  }

  // Many threads, one credential: one of them gets a yes.
  {
    vouch::AgentIdentity agent = vouch::AgentIdentity::load(did, seed, pub);
    const std::string credential = agent.sign("read", "t", "r", classical());
    std::vector<int> yes(8, 0);
    std::vector<std::thread> threads;
    for (size_t n = 0; n < yes.size(); n++)
      threads.emplace_back([&, n] { yes[n] = agent.verify(credential, vouch::StatusCheck::lists({}), false).valid ? 1 : 0; });
    for (std::thread& t : threads) t.join();
    int total = 0;
    for (int y : yes) total += y;
    check(total == 1, "one yes for eight threads");
  }

  // The public key in base64url, as the core reads it, still loads.
  {
    std::string url = pub;
    for (char& ch : url) ch = ch == '+' ? '-' : ch == '/' ? '_' : ch;
    while (!url.empty() && url.back() == '=') url.pop_back();
    vouch::AgentIdentity agent = vouch::AgentIdentity::load(did, seed, url);
    check(agent.public_key_b64() == url, "the public key stays as it was given");
    check(agent.verify(agent.sign("read", "t", "r", classical()), vouch::StatusCheck::lists({}), false).valid,
          "a base64url public key verifies");
  }

  // trust takes a DID and a 32-byte key in base64, and nothing else.
  {
    vouch::AgentIdentity agent = vouch::AgentIdentity::create();
    for (const std::string& key : {std::string(), std::string("AAAA"), pub + "\",\"use\":\"sig",
                                   pub.substr(0, 42) + "!", pub + "==",
                                   pub.substr(0, 42) + "B="}) {
      bool refused = false;
      try {
        agent.trust("did:web:other.example", key);
      } catch (const vouch::VouchError&) {
        refused = true;
      }
      check(refused, "trust refuses a key that is not base64");
    }
    bool refused = false;
    try {
      agent.trust("", pub);
    } catch (const vouch::VouchError&) {
      refused = true;
    }
    check(refused, "trust refuses an empty DID");
    // The ML-DSA key: any level, and nothing else.
    const vouch::AgentIdentity other = vouch::AgentIdentity::create();
    for (const std::string& key : {std::string("AAAA"), pub, other.mldsa_public_key_b64() + "AAAA",
                                   std::string("not base64!")}) {
      bool bad = false;
      try {
        agent.trust(other.did(), other.public_key_b64(), key);
      } catch (const vouch::VouchError&) {
        bad = true;
      }
      check(bad, "trust refuses an ML-DSA key that is not one");
    }
    agent.trust("did:web:other.example", pub);
    check(agent.verify(agent.sign("read", "t", "r")), "a good trust leaves verify working");
  }

  // Text that is not a credential is a refusal, never an exception.
  {
    vouch::AgentIdentity agent = vouch::AgentIdentity::create();
    for (const std::string& text : {std::string(), std::string("null"), std::string("[]"), std::string("{"),
                                    std::string("\0", 1), std::string("\"},\"checkStatus\":false,\"x\":\"")}) {
      check(!agent.verify(text), "not a credential");
      const vouch::VerifyOutcome outcome = agent.verify(text, vouch::StatusCheck::by_caller());
      check(!outcome.valid && !outcome.reason.empty(), "not a credential, with a reason");
    }
  }

  // An ML-DSA key pinned for the identity's own DID counts: a credential of
  // that DID with the Ed25519 proof alone is refused, under
  // require_post_quantum false too.
  {
    vouch::AgentIdentity agent = vouch::AgentIdentity::create("", 300, "");
    check(agent.mldsa_public_key_b64().empty(), "self pin: no ML-DSA key of its own");
    const auto none = vouch::StatusCheck::lists({});
    vouch::AgentVerifyOptions loose;
    loose.require_post_quantum = false;
    check(agent.verify(agent.sign("read", "t", "r", classical()), none, false).valid, "self pin: none yet");
    check(agent.verify(agent.sign("read", "t", "r", classical()), loose).valid, "self pin: none yet, options");
    const std::string pinned = Reader{vouch::generate_mldsa()}.value().at("public_b64").text;
    agent.trust(agent.did(), agent.public_key_b64(), pinned);
    check(!agent.verify(agent.sign("read", "t", "r", classical()), none, false).valid, "self pin: refused");
    check(!agent.verify(agent.sign("read", "t", "r", classical()), loose).valid, "self pin: refused, options");
    // An identity with an ML-DSA key of its own checks with that key.
    vouch::AgentIdentity both = vouch::AgentIdentity::create();
    both.trust(both.did(), both.public_key_b64(), pinned);
    check(both.verify(both.sign("read", "t", "r"), none, true).valid, "self pin: its own key first");
    check(both.verify(both.sign("read", "t", "r"), vouch::AgentVerifyOptions()).valid,
          "self pin: its own key first, options");
  }

  if (failures == 0) {
    std::printf("ALL %d C++ AGENT VERIFY CHECKS PASSED\n", checks);
    return 0;
  }
  std::printf("%d OF %d CHECKS FAILED\n", failures, checks);
  return 1;
}
