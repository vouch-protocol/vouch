// Replica identities, live authority co-signs and making a did:webvh log,
// against the shared answers, and what each refuses.
#include <cstdio>
#include <fstream>
#include <memory>
#include <sstream>
#include <stdexcept>

#include "vouch.hpp"
#include "vouch_did_webvh.hpp"
#include "vouch_live_cosign.hpp"
#include "vouch_trust.hpp"

using vouch::detail::Json;

static int failures = 0, checks = 0;
#define CHECK(x)                                               \
  do {                                                         \
    checks++;                                                  \
    if (!(x)) {                                                \
      failures++;                                              \
      std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #x); \
    }                                                          \
  } while (0)

template <typename F>
static std::string refusal(F run) {
  try {
    run();
  } catch (const std::exception& e) {
    return e.what();
  }
  return "(no refusal)";
}

static Json load(const std::string& name) {
  std::ifstream in("../../../test-vectors/" + name);
  std::ostringstream text;
  text << in.rdbuf();
  return Json::parse(text.str());
}

static std::string same(const Json& value) { return vouch::canonicalize(value.dump()); }

// A raw call into the core, so the vector's requests go in as they are.
static Json raw(char* (*fn)(const char*, char**), const Json& request) {
  char* err = nullptr;
  return Json::parse(vouch::detail::take(fn(request.dump().c_str(), &err), err));
}

static void replica_vector() {
  const Json v = load("replica-identity/vector.json");
  CHECK(v.at("replicaOf").as_text() == "replicaOf");
  int ran = 0;
  for (const char* group : {"issue", "act"}) {
    for (const Json& c : v.at(group).as_list()) {
      const Json& expect = c.at("expect");
      if (const Json* error = expect.find("error")) {
        const std::string got = refusal([&] { raw(vouch_identity_rules, c.at("request")); });
        CHECK(got == error->as_text());
        if (got != error->as_text()) std::printf("  %s: %s\n", c.at("name").as_text().c_str(), got.c_str());
      } else {
        Json credential = raw(vouch_identity_rules, c.at("request")).at("credential");
        CHECK(credential.at("id").as_text().rfind("urn:uuid:", 0) == 0);
        credential.set("id", Json());
        Json proof = credential.at("proof");
        proof.set("proofValue", Json());
        credential.set("proof", proof);
        CHECK(same(credential) == same(expect.at("credential")));
      }
      ran++;
    }
  }
  CHECK(ran == 8);
}

static void replica_api() {
  using vouch::AgentIdentity;
  AgentIdentity parent = AgentIdentity::create();
  const std::pair<vouch::AgentIdentity, std::string> made = parent.issue_replica("read", "crm", "customers");
  const AgentIdentity& copy = made.first;
  const std::string& made_grant = made.second;
  CHECK(copy.did() != parent.did());
  const Json grant = Json::parse(made_grant);
  const Json& intent = grant.at("credentialSubject").at("intent");
  CHECK(intent.at("replicaOf").as_text() == parent.did());
  CHECK(intent.at("delegatee").as_text() == copy.did());
  // The grant carries both proofs, Ed25519 and ML-DSA.
  CHECK(!vouch::AgentIdentity::verify_with(made_grant, parent.public_key_b64()));
  CHECK(vouch::AgentIdentity::verify_with(made_grant, parent.public_key_b64(), parent.mldsa_public_key_b64()));

  vouch::SignOptions under;
  under.parent_credential = made_grant;
  const std::string action = copy.sign("read", "crm", "customers/7", under);
  vouch::AgentVerifyOptions roots;
  roots.trusted_root = {parent.did()};
  // The copy's DID names only its Ed25519 key: its ML-DSA key is pinned.
  CHECK(!parent.verify(action, roots).valid);
  parent.trust(copy.did(), copy.public_key_b64(), copy.mldsa_public_key_b64());
  const vouch::VerifyOutcome outcome = parent.verify(action, roots);
  CHECK(outcome.valid);
  if (!outcome.valid) std::printf("  replica action: %s\n", outcome.reason.c_str());
  // The replica remembers its grant: it signs with no parent credential.
  const std::string remembered = copy.sign("read", "crm", "customers/8");
  CHECK(parent.verify(remembered, roots).valid);
  CHECK(Json::parse(remembered).at("credentialSubject").find("delegationChain") != nullptr);
  CHECK(refusal([&] { copy.sign("read", "crm", "salaries/8"); }) != "(no refusal)");

  // Wider than the grant.
  CHECK(refusal([&] { copy.sign("read", "crm", "salaries/7", under); }) != "(no refusal)");
  CHECK(refusal([&] { copy.sign("delete", "crm", "customers/7", under); }) != "(no refusal)");
  // A replica cannot hand its grant on.
  const AgentIdentity other = AgentIdentity::create();
  vouch::DelegateOptions on;
  on.parent_credential = made_grant;
  const std::string handed = refusal([&] { copy.delegate(other.did(), "read", "crm", "customers", on); });
  CHECK(handed.find("replica_chain_too_long") != std::string::npos);
  // Nor with the grant it remembers, and with no job card it makes no helper.
  CHECK(refusal([&] { copy.delegate(other.did(), "read", "crm", "customers"); }).find("replica_chain_too_long") !=
        std::string::npos);
  CHECK(refusal([&] { copy.helper({"read"}); }) != "(no refusal)");
  // Someone else cannot sign under it.
  CHECK(refusal([&] { other.sign("read", "crm", "customers/7", under); }) != "(no refusal)");
  // A changed grant, or the wrong key, does not verify.
  Json changed = grant;
  Json subject = changed.at("credentialSubject");
  Json wider = subject.at("intent");
  wider.set("resource", Json::text("salaries"));
  subject.set("intent", wider);
  changed.set("credentialSubject", subject);
  CHECK(!vouch::AgentIdentity::verify_with(changed.dump(), parent.public_key_b64(), parent.mldsa_public_key_b64()));
  CHECK(!vouch::AgentIdentity::verify_with(made_grant, copy.public_key_b64(), parent.mldsa_public_key_b64()));
  CHECK(!vouch::AgentIdentity::verify_with(made_grant, parent.public_key_b64(), copy.mldsa_public_key_b64()));
  // The parent's own DID.
  vouch::ReplicaOptions self;
  self.replica = std::make_shared<AgentIdentity>(parent);
  CHECK(refusal([&] { parent.issue_replica("read", "crm", "customers", self); }) ==
        "a replica needs a DID of its own");
  // Lifetime and status.
  vouch::ReplicaOptions status;
  status.valid_seconds = 600;
  status.credential_status =
      "{\"id\":\"https://s.example.com/l#1\",\"type\":\"BitstringStatusListEntry\",\"statusPurpose\":"
      "\"revocation\",\"statusListIndex\":\"1\",\"statusListCredential\":\"https://s.example.com/l\"}";
  const Json with = Json::parse(parent.issue_replica("read", "crm", "customers", status).second);
  CHECK(with.at("credentialStatus").at("statusListIndex").as_text() == "1");
  CHECK(with.at("proof").as_list().size() == 2);
  // post_quantum false: the Ed25519 proof alone.
  vouch::ReplicaOptions classical;
  classical.post_quantum = false;
  const Json one = Json::parse(parent.issue_replica("read", "crm", "customers", classical).second);
  CHECK(one.at("proof").at("cryptosuite").as_text() == "eddsa-jcs-2022");
  status.credential_status = "{not json";
  CHECK(refusal([&] { parent.issue_replica("read", "crm", "customers", status); }) != "(no refusal)");
}

static vouch::CosignSignFunction seed_signer(const std::string& seed_b64) {
  return [seed_b64](const std::vector<uint8_t>& message) {
    char* err = nullptr;
    const std::string signature = vouch::detail::take(
        vouch_ed25519_sign(seed_b64.c_str(), vouch::detail::base64_encode(message).c_str(), &err), err);
    return vouch::detail::base64_bytes(signature);
  };
}

static void cosign_vector() {
  const Json v = load("live-cosign/vector.json");
  for (const char* group : {"prepare", "verify"}) {
    for (const Json& c : v.at(group).as_list()) {
      const Json& expect = c.at("expect");
      if (const Json* error = expect.find("error")) {
        CHECK(refusal([&] { raw(vouch_authority_state_rules, c.at("request")); }) == error->as_text());
      } else {
        CHECK(same(raw(vouch_authority_state_rules, c.at("request"))) == same(expect));
      }
    }
  }
  for (const Json& c : v.at("build").as_list()) {
    vouch::LiveCosignOptions options;
    options.authority_did = c.at("authority").as_text();
    options.authority_epoch = static_cast<int64_t>(c.at("authorityEpoch").as_number());
    options.status = c.at("status").as_text();
    options.nonce = c.at("nonce").as_text();
    options.created = c.at("created").as_text();
    const std::string got = vouch::build_live_authority_cosign(options, seed_signer(c.at("seed").as_text()));
    CHECK(vouch::canonicalize(got) == same(c.at("expect")));
  }
  int ran = 0;
  for (const Json& c : v.at("verify").as_list()) {
    const Json& r = c.at("request");
    const vouch::LiveCosignResult got = vouch::verify_live_authority_cosign(
        r.at("cosign").dump(), vouch::detail::base64_bytes(r.at("groupPublicKey").as_text()),
        r.at("expectedNonce").as_text(), r.at("maxAgeSeconds").as_number(), r.at("now").as_text());
    CHECK(got.ok == c.at("expect").at("ok").as_boolean());
    CHECK(got.reason == c.at("expect").at("reason").as_text());
    if (got.reason != c.at("expect").at("reason").as_text()) {
      std::printf("  %s: %s\n", c.at("name").as_text().c_str(), got.reason.c_str());
    }
    ran++;
  }
  CHECK(ran >= 20);
}

static void cosign_api() {
  char* err = nullptr;
  const Json group = Json::parse(vouch::detail::take(vouch_generate_ed25519(&err), err));
  const Json outsider = Json::parse(vouch::detail::take(vouch_generate_ed25519(&err), err));
  const std::string group_seed = group.at("seed_b64").as_text();
  const std::vector<uint8_t> group_key = vouch::detail::base64_bytes(group.at("public_b64").as_text());
  vouch::LiveCosignOptions options;
  options.authority_did = "did:web:a.example";
  options.authority_epoch = 4;
  options.nonce = "action-1";
  options.created = "2026-08-02T10:00:00Z";
  const std::string cosign = vouch::build_live_authority_cosign(options, seed_signer(group_seed));
  const auto at = [&](const char* now, const std::string& nonce, const std::vector<uint8_t>& key) {
    return vouch::verify_live_authority_cosign(cosign, key, nonce, 30, now);
  };
  const vouch::LiveCosignResult fresh = at("2026-08-02T10:00:01Z", "action-1", group_key);
  CHECK(fresh.ok);
  CHECK(fresh.authority_epoch && *fresh.authority_epoch == 4);
  CHECK(fresh.status && *fresh.status == "active");
  CHECK(at("2026-08-02T10:00:01Z", "action-2", group_key).reason == "cosign_nonce_mismatch");
  CHECK(at("2026-08-02T10:00:31Z", "action-1", group_key).reason.rfind("cosign_stale", 0) == 0);
  const vouch::LiveCosignResult wrong =
      at("2026-08-02T10:00:01Z", "action-1", vouch::detail::base64_bytes(outsider.at("public_b64").as_text()));
  CHECK(!wrong.ok && wrong.reason == "cosign_signature_invalid" && !wrong.authority_epoch);
  // Signed by a key outside the group.
  const std::string not_member =
      vouch::build_live_authority_cosign(options, seed_signer(outsider.at("seed_b64").as_text()));
  CHECK(!vouch::verify_live_authority_cosign(not_member, group_key, "action-1", 30, "2026-08-02T10:00:01Z").ok);
  // Changed after signing.
  Json changed = Json::parse(cosign);
  changed.set("authorityEpoch", Json::integer(5));
  CHECK(!vouch::verify_live_authority_cosign(changed.dump(), group_key, "action-1", 30, "2026-08-02T10:00:01Z").ok);
  Json resigned = Json::parse(cosign);
  std::string signature = resigned.at("proofValue").as_text();
  signature[5] = signature[5] == 'A' ? 'B' : 'A';
  resigned.set("proofValue", Json::text(signature));
  CHECK(!vouch::verify_live_authority_cosign(resigned.dump(), group_key, "action-1", 30, "2026-08-02T10:00:01Z").ok);
  // Malformed is a no, never an exception.
  CHECK(vouch::verify_live_authority_cosign("{not json", group_key, "action-1").reason == "cosign_malformed");
  CHECK(!vouch::verify_live_authority_cosign(cosign, std::vector<uint8_t>(31, 1), "action-1", 30,
                                             "2026-08-02T10:00:01Z")
             .ok);
  // A signer that fails, gives 10 bytes, or is missing.
  CHECK(refusal([&] {
          vouch::build_live_authority_cosign(options, [](const std::vector<uint8_t>&) -> std::vector<uint8_t> {
            throw std::runtime_error("no quorum");
          });
        }).find("the signing function did not sign") == 0);
  CHECK(refusal([&] {
          vouch::build_live_authority_cosign(
              options, [](const std::vector<uint8_t>&) { return std::vector<uint8_t>(10, 0); });
        }) == "the signing function gave no Ed25519 signature");
  CHECK(refusal([&] { vouch::build_live_authority_cosign(options, nullptr); }) != "(no refusal)");
  vouch::LiveCosignOptions bad = options;
  bad.status = "paused";
  CHECK(refusal([&] { vouch::build_live_authority_cosign(bad, seed_signer(group_seed)); }) != "(no refusal)");
  bad = options;
  bad.authority_epoch = -1;
  CHECK(refusal([&] { vouch::build_live_authority_cosign(bad, seed_signer(group_seed)); }) != "(no refusal)");
  // An age limit that is not finite is refused before it reaches a cast;
  // one past 64 bits goes to the core as a number and still checks.
  for (const double limit : {std::nan(""), HUGE_VAL, -HUGE_VAL}) {
    CHECK(refusal([&] {
            vouch::verify_live_authority_cosign(cosign, group_key, "action-1", limit, "2026-08-02T10:00:01Z");
          }) == "max_age_seconds must be finite");
  }
  CHECK(vouch::verify_live_authority_cosign(cosign, group_key, "action-1", 1e20, "2026-08-02T10:00:01Z").ok);
  CHECK(!vouch::verify_live_authority_cosign(cosign, group_key, "action-1", -1e20, "2026-08-02T10:00:01Z").ok);
  // A fresh nonce when none is given.
  vouch::LiveCosignOptions fresh_nonce = options;
  fresh_nonce.nonce.clear();
  const Json made = Json::parse(vouch::build_live_authority_cosign(fresh_nonce, seed_signer(group_seed)));
  CHECK(made.at("nonce").as_text().size() == 32);
  CHECK(made.at("type").as_text() == vouch::kLiveCosignType);
}

static std::vector<uint8_t> seed_of(int64_t n) {
  std::vector<uint8_t> seed(32, 0);
  for (int i = 0; i < 8; i++) seed[31 - i] = static_cast<uint8_t>((n >> (8 * i)) & 0xff);
  return seed;
}

static bool log_verifies(const std::string& did, const std::string& log, const std::string& now) {
  const Json answer = Json::parse(vouch::verify_did_webvh_log(did, log, now));
  return answer.find("error") == nullptr && answer.find("document") != nullptr;
}

static void webvh_create() {
  const Json v = load("did-webvh/vector.json");
  int ran = 0;
  for (const Json& c : v.at("create").as_list()) {
    std::vector<std::string> path;
    for (const Json& p : c.at("path").as_list()) path.push_back(p.as_text());
    const vouch::DidWebvhCreated got = vouch::create_did_webvh_log(
        seed_of(static_cast<int64_t>(c.at("seed").as_number())), c.at("domain").as_text(), path,
        c.at("now").as_text());
    const Json& want = c.at("expected");
    CHECK(got.did == want.at("did").as_text());
    CHECK(got.log == want.at("log").as_text());
    CHECK(got.url == want.at("url").as_text());
    CHECK(log_verifies(got.did, got.log, c.at("now").as_text()));
    ran++;
  }
  CHECK(ran >= 3);

  const std::string now = "2026-01-01T00:00:00Z";
  const vouch::DidWebvhCreated made = vouch::create_did_webvh_log(seed_of(7), "example.com", {}, now);
  const std::string line = made.log.substr(0, made.log.find('\n'));
  // A changed entry hash.
  Json entry = Json::parse(line);
  std::string vid = entry.at("versionId").as_text();
  vid.back() = vid.back() == 'a' ? 'b' : 'a';
  entry.set("versionId", Json::text(vid));
  CHECK(!log_verifies(made.did, entry.dump() + "\n", now));
  // A broken chain: a second entry that does not chain to the first.
  Json second = Json::parse(line);
  second.set("versionId", Json::text("2-QmUni12HE8NGkk9eSmijWiRnJKQqRh7A3mCQQanpKCa6hq"));
  second.set("versionTime", Json::text("2026-01-01T00:00:01Z"));
  CHECK(!log_verifies(made.did, made.log + second.dump() + "\n", "2026-01-01T00:00:02Z"));
  // Another key's log under this DID.
  CHECK(!log_verifies(made.did, vouch::create_did_webvh_log(seed_of(8), "example.com", {}, now).log, now));
  // Bad domains and paths.
  for (const char* domain : {"localhost", "127.0.0.1", "example", "exa/mple.com", "a.com:1:2"}) {
    std::string code;
    try {
      vouch::create_did_webvh_log(seed_of(1), domain, {}, now);
    } catch (const vouch::DidWebvhError& e) {
      code = e.code();
    } catch (const std::exception&) {
    }
    CHECK(!code.empty());
    if (code.empty()) std::printf("  domain %s was not refused as did:webvh\n", domain);
  }
  CHECK(refusal([&] { vouch::create_did_webvh_log(seed_of(1), "example.com", {"..", "x"}, now); }) !=
        "(no refusal)");
  CHECK(refusal([&] { vouch::create_did_webvh_log(std::vector<uint8_t>(31, 1), "example.com", {}, now); }) ==
        "the seed must be 32 bytes");
}

// Runs one part; an exception fails it, and the other parts still run.
static void part(const char* name, void (*run)()) {
  try {
    run();
  } catch (const std::exception& e) {
    checks++;
    failures++;
    std::printf("FAIL %s: %s\n", name, e.what());
  }
}

int main() {
  part("replica vector", replica_vector);
  part("replica", replica_api);
  part("live co-sign vector", cosign_vector);
  part("live co-sign", cosign_api);
  part("did:webvh create", webvh_create);
  std::printf("%d checks, %d failures\n", checks, failures);
  return failures == 0 ? 0 : 1;
}
