// AgentIdentity: the saved identity, a key held elsewhere, spending, delegating
// and checking from a trusted root. Build and run:
//   g++ -std=c++17 -I../include test_identity.cpp -o test_identity -L../lib -lvouch_core_uniffi
//   LD_LIBRARY_PATH=../lib ./test_identity

#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>

#include "vouch.hpp"

using vouch::AgentIdentity;

static int failures = 0;
static int checks = 0;

static void check(bool cond, const std::string& name) {
  checks++;
  if (!cond) {
    std::printf("  FAIL %s\n", name.c_str());
    failures++;
  }
}

template <class F>
static bool throws(F run) {
  try {
    run();
  } catch (const vouch::VouchError&) {
    return true;
  }
  return false;
}

static std::string swapped(std::string text, const std::string& from, const std::string& to) {
  const size_t at = text.find(from);
  if (at != std::string::npos) text.replace(at, from.size(), to);
  return text;
}

// The identity signs post-quantum, and the proofs verify against its own keys.
static void signs_post_quantum(const AgentIdentity& agent, const char* who) {
  vouch::SignOptions pq;
  pq.post_quantum = true;
  vouch::AgentVerifyOptions need;
  need.require_post_quantum = true;
  check(agent.verify(agent.sign("read", "files", "a", pq), need).valid, who);
}

// A file the Python reference saved opens here and signs post-quantum.
static void python_file(const std::string& folder) {
  std::ifstream in("../../../test-vectors/saved-identity/vector.json");
  std::stringstream text;
  text << in.rdbuf();
  const vouch::detail::Json vector = vouch::detail::Json::parse(text.str());
  for (const auto& scenario : vector.at("scenarios").as_list()) {
    if (scenario.at("name").as_text() != "one saved identity, with its post-quantum key") continue;
    const auto& file = scenario.at("files").as_list().front();
    const std::string path = folder + "/" + file.at("path").as_text().substr(7);
    mkdir((folder + "/keys").c_str(), 0700);
    std::ofstream(path) << file.at("text").as_text();
    chmod(path.c_str(), 0600);
    setenv("VOUCH_DIR", folder.c_str(), 1);
    const AgentIdentity theirs = AgentIdentity::load();
    check(theirs.did() == scenario.at("expect").at("did").as_text(), "Python's file opens");
    signs_post_quantum(theirs, "and signs post-quantum");
    return;
  }
  check(false, "the vector holds Python's file");
}

static void saved_identity() {
  char folder[] = "/tmp/vouch-cpp-XXXXXX";
  check(mkdtemp(folder) != nullptr, "a folder");
  for (const char* name : {"VOUCH_KEY", "VOUCH_DID", "VOUCH_GRANT", "VOUCH_KEY_PASSPHRASE"}) unsetenv(name);
  setenv("VOUCH_DIR", folder, 1);
  check(throws([] { AgentIdentity::load(); }), "nothing saved is an error");
  const AgentIdentity me = AgentIdentity::create();
  me.save("pass");
  check(throws([] { AgentIdentity::load(); }), "locked needs the passphrase");
  setenv("VOUCH_KEY_PASSPHRASE", "wrong", 1);
  check(throws([] { AgentIdentity::load(); }), "a wrong passphrase");
  setenv("VOUCH_KEY_PASSPHRASE", "pass", 1);
  const AgentIdentity again = AgentIdentity::load();
  check(again.did() == me.did() && again.public_key_b64() == me.public_key_b64(), "the same identity opens");
  check(me.verify(again.sign("read", "files", "a"), vouch::AgentVerifyOptions()).valid, "it signs as itself");
  signs_post_quantum(me, "post-quantum straight after create");
  signs_post_quantum(again, "post-quantum after save and load");
  check(throws([] { AgentIdentity::load("did:web:other.example"); }), "another DID is never opened");
  AgentIdentity::create().save("pass");
  check(throws([] { AgentIdentity::load(); }), "several, none chosen");
  check(AgentIdentity::load(me.did()).did() == me.did(), "the one chosen");
  unsetenv("VOUCH_KEY_PASSPHRASE");
  char python[] = "/tmp/vouch-cpp-py-XXXXXX";
  check(mkdtemp(python) != nullptr, "another folder");
  python_file(python);
  check(std::system((std::string("rm -rf ") + python).c_str()) == 0, "cleaned up");
  unsetenv("VOUCH_DIR");
  std::string rm = std::string("rm -rf ") + folder;
  check(std::system(rm.c_str()) == 0, "cleaned up");
}

// With no passphrase the lock goes to the OS vault, here the stand-in
// secret-tool of test-vectors/fake-vault, and the identity opens again with
// nothing to type. With no vault and no passphrase nothing is saved.
static void vault_locked() {
  char folder[] = "/tmp/vouch-cpp-vault-XXXXXX";
  check(mkdtemp(folder) != nullptr, "a folder");
  const std::string tools = std::string(folder) + "/tools";
  const std::string copy = "mkdir -p " + tools + " && cp ../../../test-vectors/fake-vault/secret-tool ../../../test-vectors/fake-vault/systemd-creds " + tools + " && chmod 700 " + tools + "/*";
  check(std::system(copy.c_str()) == 0, "the stand-in vault");
  const char* path = getenv("PATH");
  const std::string before = path ? path : "";
  setenv("PATH", (tools + ":" + before).c_str(), 1);
  setenv("VOUCH_VAULT", "secret-service", 1);
  setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent-test-bus", 1);
  setenv("VOUCH_DIR", (std::string(folder) + "/vouch").c_str(), 1);
  const AgentIdentity me = AgentIdentity::create();
  check(me.save().find("locked by the Secret Service") != std::string::npos, "the lock goes to the vault");
  check(AgentIdentity::load().did() == me.did(), "it opens with nothing to type");
  setenv("VOUCH_VAULT", "none", 1);
  bool refused = false;
  try {
    AgentIdentity::create().save("", std::string(folder) + "/other");
  } catch (const std::exception& e) {
    refused = std::string(e.what()).find("--no-passphrase") != std::string::npos;
  }
  check(refused, "no vault and no passphrase: nothing is saved");
  setenv("PATH", before.c_str(), 1);
  unsetenv("DBUS_SESSION_BUS_ADDRESS");
  unsetenv("VOUCH_DIR");
  check(std::system((std::string("rm -rf ") + folder).c_str()) == 0, "cleaned up");
}

static void key_held_elsewhere() {
  // The key service stands in as another identity's own signature.
  const std::string pair = [] {
    char* err = nullptr;
    return vouch::detail::take(vouch_generate_ed25519(&err), err);
  }();
  const std::string seed = vouch::detail::json_string(pair, "seed_b64");
  const std::string did = vouch::detail::json_string(pair, "did_key");
  const std::string multikey = did.substr(8);
  auto sign = [seed](const std::string& input_b64) {
    char* err = nullptr;
    return vouch::detail::take(vouch_ed25519_sign(seed.c_str(), input_b64.c_str(), &err), err);
  };
  const AgentIdentity held = AgentIdentity::from_backend(did, multikey, sign);
  // Post-quantum by default: a key held elsewhere signs with post_quantum false.
  check(throws([&] { held.sign("read", "files", "a"); }), "no post-quantum, so the default is refused");
  vouch::SignOptions classical;
  classical.post_quantum = false;
  const std::string credential = held.sign("read", "files", "a", classical);
  check(!held.verify(credential), "the Ed25519 proof alone is refused by default");
  check(held.verify(credential, vouch::StatusCheck::lists({}), false).valid, "what it signs verifies, with the opt-out");
  check(throws([&] { held.save(); }), "it cannot be saved");
  vouch::SignOptions pq;
  pq.post_quantum = true;
  check(throws([&] { held.sign("read", "files", "a", pq); }), "no post-quantum");
  const AgentIdentity helper = AgentIdentity::create();
  check(throws([&] { held.delegate(helper.did(), "read", "files", "reports"); }), "no post-quantum grant");
  vouch::DelegateOptions classical_grant;
  classical_grant.post_quantum = false;
  check(!held.delegate(helper.did(), "read", "files", "reports", classical_grant).empty(), "it delegates");

  const AgentIdentity other = AgentIdentity::create();
  const AgentIdentity wrong = AgentIdentity::from_backend(
      "did:web:a.example", other.did().substr(8), sign);
  check(throws([&] { wrong.sign("read", "files", "a", classical); }), "another key's signature is refused");
  const AgentIdentity broken = AgentIdentity::from_backend(
      did, multikey, [](const std::string&) -> std::string { throw vouch::VouchError("down"); });
  check(throws([&] { broken.sign("read", "files", "a", classical); }), "a signer that fails");
  check(throws([&] { AgentIdentity::from_backend("did:web:a.example", "nonsense", sign); }), "no key");
}

static void chains() {
  const AgentIdentity boss = AgentIdentity::create();
  const AgentIdentity helper = AgentIdentity::create();
  AgentIdentity checker = AgentIdentity::create();
  // A did:key names only its Ed25519 key: the checker pins each ML-DSA key.
  checker.trust(boss.did(), boss.public_key_b64(), boss.mldsa_public_key_b64());
  checker.trust(helper.did(), helper.public_key_b64(), helper.mldsa_public_key_b64());
  vouch::DelegateOptions cap;
  cap.max_spend = 50;
  const std::string grant = boss.delegate(helper.did(), "pay", "bank", "accounts/7", cap);
  vouch::SignOptions pay;
  pay.parent_credential = grant;
  pay.amount = 80;
  check(throws([&] { helper.sign("pay", "bank", "accounts/7", pay); }), "over the cap");
  pay.amount = 20;
  const std::string credential = helper.sign("pay", "bank", "accounts/7", pay);
  check(throws([&] { helper.sign("pay", "bank", "accounts/8", pay); }), "outside the grant");
  vouch::AgentVerifyOptions from;
  from.trusted_root = {checker.did()};
  check(!checker.verify(credential, from).valid, "a stranger's chain");
  from.trusted_root = {boss.did()};
  check(!checker.verify(swapped(credential, "accounts/7", "accounts/8"), from).valid, "tampered");
  check(checker.verify(credential, from).valid, "from the root");
  check(checker.verify(credential, from).reason == "this credential was already used", "once");
  pay.post_quantum = false;
  const std::string classical_pay = helper.sign("pay", "bank", "accounts/7", pay);
  check(!checker.verify(classical_pay, from).valid, "no post-quantum proof");
  from.require_post_quantum = false;
  check(!checker.verify(classical_pay, from).valid, "no post-quantum proof, and the ML-DSA key is known");
  check(!checker.verify("not json", from).valid, "not a credential");
}

int main() {
  // No test reaches this computer's real OS vault unless it asks for the
  // stand-in one.
  const char* real = getenv("VOUCH_TEST_REAL_VAULT");
  if (!real || std::string(real) != "1") setenv("VOUCH_VAULT", "none", 1);
  saved_identity();
  vault_locked();
  key_held_elsewhere();
  chains();
  std::printf("%d checks, %d failed\n", checks, failures);
  return failures == 0 ? 0 : 1;
}
