// The trust data calls against the shared answers, and what they refuse.
#include <cstdio>
#include <fstream>
#include <sstream>

#include "vouch_trust.hpp"

using vouch::detail::Json;

static int failures = 0, checks = 0;
#define CHECK(x)                                                  \
  do {                                                            \
    checks++;                                                     \
    if (!(x)) {                                                   \
      failures++;                                                 \
      std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #x);    \
    }                                                             \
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

static std::vector<uint8_t> bytes(const Json& v) { return vouch::detail::base64_bytes(v.as_text()); }
static int64_t whole(const Json& v) { return std::stoll(v.dump()); }

static void keys_and_times(const Json& v) {
  const Json& mk = v.at("multikey");
  for (const char* name : {"ed25519", "mldsa", "slhdsa128"}) {
    const Json& c = mk.at(name);
    const std::string text = std::string(name) == "ed25519" ? vouch::multikey::encode_ed25519_public(bytes(c.at("publicKey")))
                             : std::string(name) == "mldsa"
                                 ? vouch::multikey::encode_mldsa_public(bytes(c.at("publicKey")))
                                 : vouch::multikey::encode_slhdsa128_public(bytes(c.at("publicKey")));
    CHECK(text == c.at("text").as_text());
    CHECK(vouch::multikey::decode(text).public_key == bytes(c.at("publicKey")));
  }
  for (const Json& c : mk.at("refused").as_list()) {
    CHECK(refusal([&] { vouch::multikey::decode(c.at("text").as_text()); }) == c.at("error").as_text());
  }
  const Json& dk = v.at("did_key");
  CHECK(vouch::did_key_from_ed25519_public(bytes(dk.at("publicKey"))) == dk.at("did").as_text());
  CHECK(vouch::ed25519_public_from_did_key(dk.at("did").as_text()) == bytes(dk.at("publicKey")));
  CHECK(refusal([] { vouch::did_key_from_ed25519_public(std::vector<uint8_t>(32, 0)); }) != "(no refusal)");
  CHECK(refusal([] { vouch::did_key_from_ed25519_public(std::vector<uint8_t>(31, 1)); }) ==
        "Ed25519 public key must be 32 bytes");
  CHECK(refusal([] { vouch::ed25519_public_from_did_key("did:web:a.example"); }) == "not a did:key identifier");

  const Json t = load("time/vector.json");
  for (const Json& c : t.at("parse").as_list()) {
    const std::string input = c.at("input").as_text();
    CHECK(vouch::is_protocol_time(input) == c.at("valid").as_boolean());
    if (c.at("valid").as_boolean() && vouch::is_protocol_time(input)) {
      const auto got = vouch::parse_protocol_time(input);
      CHECK(got.epoch_seconds == whole(c.at("epoch_seconds")));
      CHECK(got.nanos == whole(c.at("nanos")));
    }
  }
  for (const Json& c : t.at("window").as_list()) {
    const auto bound = [&](const char* name) {
      const Json* found = c.find(name);
      return found == nullptr || found->is_null() ? std::string() : found->as_text();
    };
    const Json* skew = c.find("clockSkewSeconds");
    CHECK(vouch::window_state(c.at("now").as_text(), bound("validFrom"), bound("validUntil"),
                              skew ? whole(*skew) : 0) == c.at("expected").as_text());
  }
  CHECK(vouch::format_protocol_time(0) == "1970-01-01T00:00:00Z");
  CHECK(refusal([] { vouch::check_clock_skew(121); }) != "(no refusal)");
}

static void status_lists(const Json& vectors) {
  const Json& v = vectors.at("status_list");
  const std::string id = v.at("id").as_text();
  vouch::StatusList list(id);
  for (const Json& i : v.at("set").as_list()) list.revoke(whole(i));
  for (const Json& i : v.at("allocated").as_list()) CHECK(list.allocate_index() == whole(i));
  CHECK(Json::parse(list.to_state_dict()).at("encoded_list").as_text() == v.at("state").at("encoded_list").as_text());
  const std::string issuer = v.at("credential").at("issuer").as_text();
  const Json built = Json::parse(vouch::build_status_list_credential(issuer, list, 30 * 24 * 60 * 60,
                                                                    v.at("validFrom").as_text()));
  for (const char* name : {"id", "issuer", "validFrom", "validUntil"}) {
    CHECK(built.at(name).as_text() == v.at("credential").at(name).as_text());
  }
  CHECK(built.at("credentialSubject").at("encodedList").as_text() ==
        v.at("credential").at("credentialSubject").at("encodedList").as_text());
  const std::string entry = vouch::build_status_list_entry(id, 7);
  CHECK(Json::parse(entry).at("id").as_text() == v.at("entry").at("id").as_text());
  CHECK(vouch::verify_status(entry, built.dump()));
  CHECK(!vouch::verify_status(vouch::build_status_list_entry(id, 9), built.dump()));
  CHECK(refusal([&] { vouch::verify_status(vouch::build_status_list_entry(id, 9, "suspension"), built.dump()); }) !=
        "(no refusal)");

  auto again = vouch::StatusList::from_state_dict(v.at("state").dump());
  CHECK(again.is_set(131071) && !again.is_set(131070) && again.allocate_index() == 3);
  again.reinstate(0);
  CHECK(!again.get_status(0));

  const Json& e = v.at("errors");
  CHECK(refusal([&] { vouch::StatusList(id, "other"); }) == e.at("purpose").as_text());
  CHECK(refusal([&] { vouch::StatusList(id, "revocation", 8); }) == e.at("short").as_text());
  CHECK(refusal([&] { vouch::StatusList(id, "revocation", 131073); }) == e.at("odd").as_text());
  CHECK(refusal([&] { vouch::StatusList(""); }) == e.at("noId").as_text());
  CHECK(refusal([&] { list.revoke(131072); }) == e.at("index").as_text());
  CHECK(refusal([&] { list.revoke(-1); }) == e.at("negative").as_text());
  CHECK(refusal([&] { vouch::build_status_list_entry(id, -1); }) == e.at("entryIndex").as_text());
  CHECK(refusal([&] { vouch::build_status_list_entry("", 1); }) == e.at("entryUrl").as_text());
  CHECK(refusal([&] { vouch::build_status_list_credential(issuer, list, 0); }) == e.at("validSeconds").as_text());
  CHECK(refusal([&] { vouch::StatusList::decode("junk", id); }) != "(no refusal)");
  CHECK(refusal([&] { vouch::StatusList::from_state_dict("[]"); }) == "state must be a dict");
  CHECK(refusal([&] { vouch::StatusList::from_state_dict("{"); }) != "(no refusal)");

  // The same bits as the older shared list vector.
  const Json old = load("bitstring-status-list/vector.json");
  vouch::StatusList shared(old.at("status_list_id").as_text());
  for (const Json& i : old.at("revoked_indices").as_list()) shared.revoke(whole(i));
  CHECK(shared.encode() == old.at("expected_encoded_list").as_text());
}

static void live_passes(const Json& vectors) {
  const Json& v = vectors.at("livePass");
  for (const Json& c : v.at("cases").as_list()) {
    // The vectors carry the Ed25519 signature alone.
    const auto got = vouch::LivePass::verify(c.at("livePass").dump(), c.at("key").as_text(), c.at("now").as_text(), 30,
                                             false, "", "", false);
    CHECK(got.ok == c.at("ok").as_boolean());
    CHECK(got.reason == c.at("reason").as_text());
  }
  const Json& q = v.at("quorum");
  std::vector<std::string> dids;
  for (const Json& d : q.at("vitals").as_list()) dids.push_back(d.as_text());
  const auto got =
      vouch::LivePass::verify_quorum(q.at("livePass").dump(), dids, 2, q.at("now").as_text(), 30, "", {}, false);
  CHECK(!got.ok && got.reason == q.at("reason").as_text());
  CHECK(vouch::LivePass::verify_quorum(q.at("livePass").dump(), dids, 1, q.at("now").as_text(), 30, "", {}, false).ok);
  // By default both signatures are needed.
  CHECK(!vouch::LivePass::verify_quorum(q.at("livePass").dump(), dids, 1, q.at("now").as_text()).ok);
  CHECK(refusal([&] { vouch::LivePass::verify_quorum(q.at("livePass").dump(), dids, 3); }) ==
        "threshold must be a whole number from 1 to 2");
  CHECK(vouch::LivePass::verify("{", dids[0]).reason == "live_pass_malformed:not plain JSON");

  const Json& t = v.at("trust");
  const auto trust = vouch::LivePass::evaluate_trust(t.at("livePass").dump(), 0.5, t.at("now").as_text());
  CHECK(std::fabs(trust.trust - t.at("trust").as_number()) < 1e-12 && trust.passed == t.at("passed").as_boolean());
  CHECK(refusal([&] { vouch::LivePass::evaluate_trust("{}", 0.5); }) != "(no refusal)");
  CHECK(refusal([&] { vouch::LivePass::evaluate_trust(t.at("livePass").dump(), -1); }) != "(no refusal)");
}

static void narrowing() {
  const Json v = load("delegation-attenuation/vector.json");
  for (const Json& c : v.at("cases").as_list()) {
    if (c.find("inflate") != nullptr) continue;
    const Json* text = c.find("requestJson");
    const Json got = Json::parse(vouch::attenuation::validate_chain_json(text ? text->as_text() : c.at("request").dump()));
    const Json& want = c.at("expect");
    for (const std::string& name : want.names()) {
      CHECK(got.find(name) != nullptr && got.at(name).dump() == want.at(name).dump());
    }
  }
  vouch::attenuation::Options options;
  options.now_iso = "2026-07-01T00:00:00Z";
  CHECK(!vouch::attenuation::validate_chain({}, options).valid);
  CHECK(vouch::attenuation::validate_chain({"{\"a\":1},{\"b\":2}"}, options).code == "malformed_delegation");
  CHECK(vouch::attenuation::validate_chain({"{\"issuer\":\"a\",\"issuer\":\"b\"}"}, options).code ==
        "malformed_delegation");
}

static void fleets() {
  vouch::VouchFleet::DeviceRegistry registry;
  registry.enroll("did:key:a", "{}");
  registry.enroll("did:key:b", "{}");
  registry.revoke("did:key:a");
  CHECK(registry.is_revoked("did:key:a") && !registry.is_revoked("did:key:b"));
  CHECK(registry.active_devices() == std::vector<std::string>{"did:key:b"});
  registry.enroll("did:key:a", "{}");
  CHECK(!registry.is_revoked("did:key:a"));
}

// The action an agent signs with both proofs, through the core's identity rules.
static std::string dual_action(const vouch::TrustSigner& agent) {
  Json keys = Json::object();
  keys.set("did", Json::text(agent.did));
  keys.set("ed25519Seed", Json::text(agent.seed_b64));
  keys.set("mldsaSecretKey", Json::text(agent.mldsa_secret_b64));
  keys.set("mldsaPublicKey", Json::text(agent.mldsa_public_b64));
  Json what = Json::object();
  what.set("action", Json::text("read"));
  what.set("target", Json::text("crm"));
  what.set("resource", Json::text("customers/1"));
  Json request = Json::object();
  request.set("fn", Json::text("sign"));
  request.set("keys", keys);
  request.set("now", Json::text(vouch::detail::iso_now()));
  request.set("sign", what);
  return vouch::detail::ask<vouch::VouchError>(vouch_identity_rules, request).at("credential").dump();
}

static size_t proofs(const std::string& credential) {
  const Json proof = Json::parse(credential).at("proof");
  return proof.dump()[0] == '[' ? proof.as_list().size() : 1;
}

static void roots() {
  namespace rot = vouch::root_of_trust;
  const Json v = load("root-of-trust/vector.json");
  const std::string root = v.at("trustedRoot").as_text();
  const std::string identity = v.at("agentIdentity").dump(), recognized = v.at("recognizedIssuer").dump();
  // The shared chain carries the Ed25519 proof alone.
  vouch::IdentityChainOptions classical;
  classical.require_post_quantum = false;
  const auto got = rot::verify_identity_chain(identity, recognized, root, classical);
  CHECK(got.ok && got.root_did == root);
  CHECK(rot::verify_identity_chain(identity, recognized, root).reason == "recognized_issuer_post_quantum_required");
  CHECK(!rot::verify_identity_chain(identity, recognized, "did:key:z6Mkother", classical).ok);
  CHECK(!rot::verify_identity_chain(identity, recognized, "", classical).ok);
  CHECK(!rot::verify_identity_chain(recognized, identity, root, classical).ok);
  CHECK(rot::verify_identity_chain("{", recognized, root, classical).reason == "malformed_request");
  std::string forged = identity;
  forged.replace(forged.find("shopping"), 8, "shipping");
  if (forged != identity) CHECK(!rot::verify_identity_chain(forged, recognized, root, classical).ok);

  // Build the whole chain here, with both proofs, act under it, and use the
  // action once.
  const auto root_key = rot::generate_did_key_identity();
  const auto issuer = rot::generate_did_key_identity();
  const auto agent = rot::generate_did_key_identity();
  const std::string root_credential = rot::build_root_of_trust(root_key, "Test root");
  CHECK(proofs(root_credential) == 2);
  const std::string rec = rot::build_recognized_issuer(root_key, issuer.did);
  const std::string id = rot::build_agent_identity_credential(issuer, agent.did, "{\"owner\":\"Acme\"}");
  CHECK(proofs(rec) == 2 && proofs(id) == 2);
  // A did:key names only its Ed25519 key: the ML-DSA keys are pinned.
  vouch::IdentityChainOptions pinned;
  pinned.mldsa_keys = {{root_key.did, root_key.mldsa_public_b64},
                       {issuer.did, issuer.mldsa_public_b64},
                       {agent.did, agent.mldsa_public_b64}};
  pinned.root_credential = root_credential;
  const auto first = rot::verify_identity_chain(id, rec, root_key.did, pinned);
  CHECK(first.ok && first.agent_did == agent.did && first.issuer_did == issuer.did);
  // No pins: the ML-DSA proofs cannot be checked, so the chain is refused,
  // with the opt-out too.
  CHECK(rot::verify_identity_chain(id, rec, root_key.did).reason == "recognized_issuer_mldsa_key_missing");
  CHECK(rot::verify_identity_chain(id, rec, root_key.did, classical).reason == "recognized_issuer_mldsa_key_missing");
  // The wrong ML-DSA key for the issuer.
  vouch::IdentityChainOptions wrong = pinned;
  wrong.mldsa_keys[issuer.did] = agent.mldsa_public_b64;
  CHECK(rot::verify_identity_chain(id, rec, root_key.did, wrong).reason == "identity_proof_invalid");
  // The ML-DSA proof stripped from the identity: refused while its key is
  // pinned, even with the opt-out.
  Json cut = Json::parse(id);
  cut.set("proof", cut.at("proof").as_list()[0]);
  CHECK(rot::verify_identity_chain(cut.dump(), rec, root_key.did, pinned).reason == "identity_post_quantum_required");
  vouch::IdentityChainOptions pinned_classical = pinned;
  pinned_classical.require_post_quantum = false;
  CHECK(rot::verify_identity_chain(cut.dump(), rec, root_key.did, pinned_classical).reason ==
        "identity_post_quantum_required");
  // A pin that is not an ML-DSA key is the caller's mistake.
  vouch::IdentityChainOptions broken = pinned;
  broken.mldsa_keys[issuer.did] = "AAAA";
  CHECK(refusal([&] { rot::verify_identity_chain(id, rec, root_key.did, broken); }) != "(no refusal)");

  // The opt-out builds Ed25519-only credentials, which the opt-out accepts.
  vouch::TrustBuildOptions ed25519_only;
  ed25519_only.post_quantum = false;
  const std::string rec1 = rot::build_recognized_issuer(root_key, issuer.did, {}, ed25519_only);
  const std::string id1 = rot::build_agent_identity_credential(issuer, agent.did, "{\"owner\":\"Acme\"}", ed25519_only);
  CHECK(proofs(rec1) == 1 && proofs(id1) == 1);
  CHECK(rot::verify_identity_chain(id1, rec1, root_key.did, classical).ok);
  CHECK(rot::verify_identity_chain(id1, rec1, root_key.did).reason == "recognized_issuer_post_quantum_required");
  // A signer with no ML-DSA key: refused by default, and told how to opt out.
  const vouch::TrustSigner plain{root_key.did, root_key.seed_b64, "", ""};
  const std::string said = refusal([&] { rot::build_recognized_issuer(plain, issuer.did); });
  CHECK(said.find("holds no post-quantum key") != std::string::npos &&
        said.find("post_quantum = false") != std::string::npos);
  CHECK(proofs(rot::build_recognized_issuer(plain, issuer.did, {}, ed25519_only)) == 1);

  // The action: checked as verify checks a credential, post-quantum by
  // default, with the agent's pinned ML-DSA key.
  const std::string now = vouch::detail::iso_now(), later = vouch::detail::iso_now(120);
  const std::string unsigned_action = vouch::build_credential(agent.did, "read", "crm", "customers/1", now, later,
                                                              "urn:uuid:55555555-5555-5555-5555-555555555555");
  vouch::IdentityChainOptions options = pinned;
  options.action_credential = vouch::attach_proof(unsigned_action, agent.seed_b64,
                                                  vouch::detail::signer_method(agent.did), now);
  CHECK(rot::verify_identity_chain(id, rec, root_key.did, options).reason == "action_proof_invalid");
  options.action_credential = dual_action(agent);
  const auto acted = rot::verify_identity_chain(id, rec, root_key.did, options);
  CHECK(acted.ok && !acted.action_json.empty());
  CHECK(rot::verify_identity_chain(id, rec, root_key.did, options).reason == "this credential was already used");
  vouch::IdentityChainOptions unpinned_agent = pinned;
  unpinned_agent.mldsa_keys.erase(agent.did);
  unpinned_agent.action_credential = dual_action(agent);
  CHECK(rot::verify_identity_chain(id, rec, root_key.did, unpinned_agent).reason == "action_proof_invalid");
  options.action_credential = vouch::attach_proof(unsigned_action, issuer.seed_b64,
                                                  vouch::detail::signer_method(issuer.did), now);
  CHECK(!rot::verify_identity_chain(id, rec, root_key.did, options).ok);
  vouch::IdentityChainOptions revoked = pinned;
  revoked.is_revoked = [&](const std::string& credential) { return credential == id; };
  CHECK(!rot::verify_identity_chain(id, rec, root_key.did, revoked).ok);
  CHECK(!rot::verify_identity_chain(id, rec, agent.did, pinned).ok);
  vouch::TrustBuildOptions none;
  none.valid_seconds = 0;
  CHECK(refusal([&] { rot::build_recognized_issuer(root_key, issuer.did, {}, none); }) != "(no refusal)");
  CHECK(refusal([&] { rot::build_agent_identity_credential(issuer, issuer.did, "{\"a\":1}"); }) != "(no refusal)");
  CHECK(refusal([&] { rot::build_agent_identity_credential(issuer, agent.did, "{}"); }) != "(no refusal)");
}

// The shared identity-chain pinned-keys vector: a pinned key finds a DID's
// key and never makes that DID a starting point for the action's grants.
static void pinned_keys_vector() {
  namespace rot = vouch::root_of_trust;
  const Json v = load("identity-chain-pins/vector.json");
  vouch::IdentityChainOptions options;
  options.require_post_quantum = false;
  options.replay = false;
  for (const auto& did : {"did:web:pinned.example", "did:web:agent.example", "did:web:root.example"}) {
    options.pinned_keys[did] = v.at("pinnedKeysBase64").at(did).as_text();
  }
  int seen = 0;
  for (const Json& c : v.at("cases").as_list()) {
    seen++;
    const std::string root = c.at("trustedRoot").as_text();
    const std::string recognized = c.at("recognized").dump();
    vouch::IdentityChainOptions run = options;
    run.action_credential = c.at("action").dump();
    const auto got = rot::verify_identity_chain(c.at("identity").dump(), recognized, root, run);
    const Json& reason = c.at("expected").at("reason");
    CHECK(got.ok == c.at("expected").at("ok").as_boolean());
    CHECK(got.reason == (reason.dump() == "null" ? std::string() : reason.as_text()));
    if (c.at("name").as_text() == "did_web_agent_pinned_key_no_chain_passes") {
      vouch::IdentityChainOptions unpinned = run;
      unpinned.pinned_keys.erase("did:web:agent.example");
      CHECK(!rot::verify_identity_chain(c.at("identity").dump(), recognized, root, unpinned).ok);
      vouch::IdentityChainOptions wrong = run;
      wrong.pinned_keys["did:web:agent.example"] = options.pinned_keys["did:web:pinned.example"];
      CHECK(!rot::verify_identity_chain(c.at("identity").dump(), recognized, root, wrong).ok);
    }
    if (c.at("name").as_text() == "pinned_did_web_root_named_as_trusted_root_passes") {
      vouch::IdentityChainOptions unpinned = run;
      unpinned.pinned_keys.erase("did:web:root.example");
      CHECK(!rot::verify_identity_chain(c.at("identity").dump(), recognized, root, unpinned).ok);
    }
  }
  CHECK(seen == 5);
}

int main() {
  const Json vectors = load("trust-wrappers/vector.json");
  pinned_keys_vector();
  keys_and_times(vectors);
  status_lists(vectors);
  live_passes(vectors);
  narrowing();
  fleets();
  roots();
  std::printf("%d checks, %d failures\n", checks, failures);
  return failures == 0 ? 0 : 1;
}
