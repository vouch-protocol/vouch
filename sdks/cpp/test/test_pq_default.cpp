// Copyright 2026 Ramprasad Gaddam. Licensed under the Apache License, Version 2.0.
//
// Post-quantum by default, through the public C++ API: the shared vector
// test-vectors/pq-default/vector.json, then attacks on real credentials.
//   make test_pq_default && LD_LIBRARY_PATH=../lib ./test_pq_default

#include <cstdio>
#include <fstream>
#include <functional>
#include <sstream>
#include <string>
#include <vector>

#include "vouch.hpp"
#include "vouch_guard.hpp"
#include "vouch_trust.hpp"

using vouch::AgentIdentity;
using vouch::detail::Json;

static int checks = 0, failures = 0;

static void check(bool ok, const std::string& name) {
  checks++;
  if (!ok) {
    failures++;
    std::printf("  FAIL %s\n", name.c_str());
  }
}

static std::string slurp(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  std::stringstream text;
  text << in.rdbuf();
  return text.str();
}

// The byte length of a standard base64 text.
static size_t bytes_of(const std::string& b64) {
  size_t pad = 0;
  while (pad < b64.size() && b64[b64.size() - 1 - pad] == '=') pad++;
  return b64.size() / 4 * 3 - pad;
}

static bool throws(const std::function<void()>& work, const std::string& part = "") {
  try {
    work();
  } catch (const vouch::VouchError& e) {
    return part.empty() || std::string(e.what()).find(part) != std::string::npos;
  }
  return false;
}

// The core's verdict on one vector case, in the vector's shape.
static Json verdict(const Json& c, bool opt_out) {
  Json request = Json::object();
  request.set("credential", Json::text(c.at("credential").dump()));
  request.set("now", c.at("now"));
  request.set("publicKey", c.at("keys").at("ed25519"));
  const Json& ml = c.at("keys").at("mldsa");
  if (!ml.is_null()) request.set("mldsaPublicKey", ml);
  if (opt_out) request.set("requirePostQuantum", Json::boolean(false));
  Json out = Json::object();
  try {
    const Json answer = Json::parse(vouch::verify_decision(request.dump()));
    out.set("valid", answer.at("valid"));
    if (!answer.at("valid").as_boolean()) out.set("reason", answer.at("reason"));
  } catch (const vouch::VouchError& e) {
    const std::string said = e.what();
    out.set("error", Json::text(said.find("missing_mldsa_key") != std::string::npos ? "missing_mldsa_key" : said));
  }
  return out;
}

static void replay_vector(const std::string& vectors) {
  const std::string text = slurp(vectors + "/pq-default/vector.json");
  check(!text.empty(), "the pq-default vector is found");
  if (text.empty()) return;
  const Json vector = Json::parse(text);
  size_t ran = 0;
  for (const Json& c : vector.at("cases").as_list()) {
    for (const char* which : {"default", "optOut"}) {
      const Json got = verdict(c, std::string(which) == "optOut");
      const Json& want = c.at("expect").at(which);
      if (got.dump() != want.dump()) {
        std::printf("    %s (%s): got %s, want %s\n", c.at("name").as_text().c_str(), which, got.dump().c_str(),
                    want.dump().c_str());
      }
      check(got.dump() == want.dump(), "pq-default: " + c.at("name").as_text() + " (" + which + ")");
    }
    ran++;
  }
  check(ran >= 23, "pq-default: every case ran");
}

// The proofs of a credential, and a copy of it with other proofs.
static const std::vector<Json>& proofs_of(const Json& credential) { return credential.at("proof").as_list(); }
static std::string with_proof(const Json& credential, const Json& proof) {
  Json out = credential;
  out.set("proof", proof);
  return out.dump();
}
static Json list_of(const std::vector<Json>& items) {
  Json out = Json::array();
  for (const Json& item : items) out.push(item);
  return out;
}
static Json relabel(Json proof, const std::string& suite) {
  proof.set("cryptosuite", Json::text(suite));
  return proof;
}

static void attacks() {
  AgentIdentity issuer = AgentIdentity::create();
  AgentIdentity checker = AgentIdentity::create();
  const AgentIdentity other = AgentIdentity::create();
  checker.trust(issuer.did(), issuer.public_key_b64(), issuer.mldsa_public_key_b64());
  // Each check asks a new verifier that pinned these keys, so no refusal is
  // only the replay check: a verify uses a credential up.
  std::vector<const AgentIdentity*> pinned = {&issuer};
  const auto ok = [&](const std::string& credential) {
    AgentIdentity fresh = AgentIdentity::create();
    for (const AgentIdentity* each : pinned) fresh.trust(each->did(), each->public_key_b64(), each->mldsa_public_key_b64());
    const vouch::VerifyOutcome said = fresh.verify(credential, vouch::StatusCheck::lists({}));
    if (said.reason == "this credential was already used") std::printf("    a replay refusal, not the check\n");
    return said.valid;
  };

  // By default a credential carries two proofs, Ed25519 and ML-DSA-44.
  const std::string good = issuer.sign("read", "files", "a");
  const Json credential = Json::parse(good);
  check(proofs_of(credential).size() == 2 &&
            proofs_of(credential)[0].at("cryptosuite").as_text() == "eddsa-jcs-2022" &&
            proofs_of(credential)[1].at("cryptosuite").as_text() == "mldsa44-jcs-2024",
        "sign makes an Ed25519 proof and an ML-DSA-44 proof by default");
  check(ok(good), "both proofs verify");
  const Json& ed = proofs_of(credential)[0];
  const Json& ml = proofs_of(credential)[1];

  // Strip a proof, as a list of one and as one object.
  check(!ok(with_proof(credential, list_of({ed}))), "the ML-DSA proof stripped is refused");
  check(!ok(with_proof(credential, ed)), "the ML-DSA proof stripped to one object is refused");
  check(!ok(with_proof(credential, list_of({ml}))), "the Ed25519 proof stripped is refused");
  check(!ok(with_proof(credential, ml)), "the Ed25519 proof stripped to one object is refused");

  // Swap proofs between two credentials of the same issuer.
  const Json second = Json::parse(issuer.sign("read", "files", "b"));
  check(!ok(with_proof(credential, list_of({ed, proofs_of(second)[1]}))), "an ML-DSA proof from another credential");
  check(!ok(with_proof(credential, list_of({proofs_of(second)[0], ml}))), "an Ed25519 proof from another credential");

  // A tampered byte, in the document or in either proof.
  std::string changed = good;
  changed.replace(changed.find("\"files\""), 7, "\"filez\"");
  check(!ok(changed), "a changed document is refused");
  for (size_t at : {size_t{0}, size_t{1}}) {
    Json proof = proofs_of(credential)[at];
    std::string value = proof.at("proofValue").as_text();
    value[value.size() / 2] = value[value.size() / 2] == 'A' ? 'B' : 'A';
    proof.set("proofValue", Json::text(value));
    std::vector<Json> both = proofs_of(credential);
    both[at] = proof;
    check(!ok(with_proof(credential, list_of(both))), at == 0 ? "a changed Ed25519 proof" : "a changed ML-DSA proof");
  }

  // The wrong ML-DSA key pinned.
  AgentIdentity misled = AgentIdentity::create();
  misled.trust(issuer.did(), issuer.public_key_b64(), other.mldsa_public_key_b64());
  check(!misled.verify(good, vouch::StatusCheck::lists({})).valid, "another identity's ML-DSA key is refused");
  check(!vouch::AgentIdentity::verify_with(good, issuer.public_key_b64(), other.mldsa_public_key_b64()),
        "verify_with: another ML-DSA key is refused");
  check(vouch::AgentIdentity::verify_with(good, issuer.public_key_b64(), issuer.mldsa_public_key_b64()),
        "verify_with: the issuer's two keys");

  // The old composite suite, in the set and alone.
  check(!ok(with_proof(credential, list_of({ed, relabel(ml, "hybrid-eddsa-mldsa44-jcs-2026")}))),
        "the composite suite in a proof set is refused");
  check(!ok(with_proof(credential, relabel(ml, "hybrid-eddsa-mldsa44-jcs-2026"))), "the composite suite alone is refused");

  // ML-DSA-87 is off: as a label, and as a level to make.
  check(!ok(with_proof(credential, list_of({ed, relabel(ml, "mldsa87-jcs-2024")}))), "an mldsa87-jcs-2024 proof is refused");
  check(throws([] { AgentIdentity::create("", 300, "mldsa87-jcs-2024"); }), "an identity at ML-DSA-87 is refused");
  check(throws([] { AgentIdentity::create("", 300, "hybrid-eddsa-mldsa44-jcs-2026"); }),
        "an identity on the composite suite is refused");

  // ML-DSA-65: an identity made at that level signs with it.
  AgentIdentity strong = AgentIdentity::create("", 300, "mldsa65-jcs-2024");
  const std::string sixty_five = strong.sign("read", "files", "a");
  const Json high = Json::parse(sixty_five);
  check(proofs_of(high).size() == 2 && proofs_of(high)[1].at("cryptosuite").as_text() == "mldsa65-jcs-2024",
        "an identity made at ML-DSA-65 signs mldsa65-jcs-2024");
  check(bytes_of(strong.mldsa_public_key_b64()) == 1952, "its ML-DSA key is 1952 bytes");
  check(strong.verify(sixty_five), "it verifies its own ML-DSA-65 credential");
  pinned.push_back(&strong);
  check(ok(sixty_five), "a checker that pinned its keys accepts it");

  // A level mismatch, both ways.
  check(!ok(with_proof(high, list_of({proofs_of(high)[0], relabel(proofs_of(high)[1], "mldsa44-jcs-2024")}))),
        "an ML-DSA-65 proof labelled mldsa44-jcs-2024 is refused");
  check(!ok(with_proof(credential, list_of({ed, relabel(ml, "mldsa65-jcs-2024")}))),
        "an ML-DSA-44 proof labelled mldsa65-jcs-2024 is refused");
  AgentIdentity crossed = AgentIdentity::create();
  crossed.trust(issuer.did(), issuer.public_key_b64(), strong.mldsa_public_key_b64());
  check(!crossed.verify(good, vouch::StatusCheck::lists({})).valid, "an ML-DSA-44 proof under a pinned ML-DSA-65 key");

  // Keys of each level, and keys that are none.
  check(bytes_of(vouch::detail::json_string(vouch::generate_mldsa(), "public_b64")) == 1312,
        "generate_mldsa makes ML-DSA-44 by default");
  check(bytes_of(vouch::detail::json_string(vouch::generate_mldsa("ML-DSA-65"), "public_b64")) ==
            1952,
        "generate_mldsa makes ML-DSA-65 when asked");
  // An ML-DSA-87 key can be made; signing with it stays off (above).
  check(bytes_of(vouch::detail::json_string(vouch::generate_mldsa("ML-DSA-87"), "public_b64")) == 2592,
        "generate_mldsa makes an ML-DSA-87 key when asked");
  check(throws([] { vouch::generate_mldsa("ML-DSA-12"); }), "generate_mldsa refuses a level that does not exist");
  AgentIdentity picky = AgentIdentity::create();
  check(throws([&] { picky.trust(issuer.did(), issuer.public_key_b64(), "AAAA"); }), "a short ML-DSA key is refused");
  check(throws([&] { picky.trust(issuer.did(), issuer.public_key_b64(), issuer.public_key_b64()); }),
        "an Ed25519 key given as the ML-DSA key is refused");

  // An Ed25519-only credential: refused by default; the opt-out accepts it only
  // while no ML-DSA key is known for the issuer.
  vouch::SignOptions classical;
  classical.post_quantum = false;
  const std::string plain = issuer.sign("read", "files", "c", classical);
  check(Json::parse(plain).at("proof").at("cryptosuite").as_text() == "eddsa-jcs-2022", "post_quantum = false signs Ed25519 alone");
  // The stranger trusts the issuer's Ed25519 key alone: it knows no ML-DSA key.
  AgentIdentity stranger = AgentIdentity::create();
  stranger.trust(issuer.did(), issuer.public_key_b64());
  check(!stranger.verify(plain, vouch::StatusCheck::lists({})).valid, "Ed25519 alone is refused by default");
  check(stranger.verify(plain, vouch::StatusCheck::lists({}), false).valid, "the opt-out accepts it, with no ML-DSA key known");
  check(!checker.verify(plain, vouch::StatusCheck::lists({}), false).valid,
        "the opt-out still refuses it once the issuer's ML-DSA key is known");
  check(!issuer.verify(plain, vouch::StatusCheck::lists({}), false).valid, "its own key counts as known");
  vouch::AgentVerifyOptions loose;
  loose.require_post_quantum = false;
  // Each verify uses a credential up, so these use new ones.
  check(stranger.verify(issuer.sign("read", "files", "d", classical), loose).valid,
        "AgentVerifyOptions: the opt-out, no key known");
  check(!checker.verify(issuer.sign("read", "files", "e", classical), loose).valid,
        "AgentVerifyOptions: the opt-out, the key known");
  check(!stranger.verify(issuer.sign("read", "files", "f", classical), vouch::AgentVerifyOptions()).valid,
        "AgentVerifyOptions: refused by default");

  // An identity with no ML-DSA key signs nothing by default, and says so.
  AgentIdentity old = AgentIdentity::create("", 300, "");
  check(old.mldsa_public_key_b64().empty(), "an identity made with no post-quantum suite holds no ML-DSA key");
  check(throws([&] { old.sign("read", "files", "a"); }, "post_quantum = false"), "it refuses the default and says what to do");
  check(throws([&] { old.delegate(issuer.did(), "read", "files", "a"); }, "post_quantum = false"), "and when it delegates");
}

// A fleet chain needs both proofs by default, checked with the pinned ML-DSA
// keys, and a known key always needs its proof.
static void fleets() {
  const AgentIdentity fleet = AgentIdentity::create();
  const AgentIdentity device = AgentIdentity::create();
  const std::string grant = fleet.delegate(device.did(), "read", "depot", "shelves");
  vouch::SignOptions under;
  under.parent_credential = grant;
  const std::string action = device.sign("read", "depot", "shelves/3", under);
  const auto chain = [](const std::string& a, const std::string& b) {
    Json out = Json::array();
    out.push(Json::text(a));
    out.push(Json::text(b));
    return out.dump();
  };
  const std::string roots = "{\"" + fleet.did() + "\":\"" + fleet.public_key_b64() + "\"}";
  const auto mldsa = [](const AgentIdentity& who) {
    return vouch::multikey::encode_mldsa_public(vouch::detail::base64_bytes(who.mldsa_public_key_b64()));
  };
  Json pins = Json::object();
  pins.set(fleet.did(), Json::text(mldsa(fleet)));
  pins.set(device.did(), Json::text(mldsa(device)));
  const auto run = [&](const std::string& credentials, const Json& pinned, const char* require) {
    Json options = Json::object();
    options.set("nowIso", Json::text(vouch::detail::iso_now()));
    if (!pinned.is_null()) options.set("mldsaKeys", pinned);
    if (require != nullptr) options.set("requirePostQuantum", Json::parse(require));
    return Json::parse(vouch::verify_delegated_chain(credentials, roots, options.dump()));
  };
  const Json good = run(chain(grant, action), pins, nullptr);
  check(good.at("ok").as_boolean(), "a dual fleet chain verifies with its ML-DSA keys pinned: " + good.dump());
  const Json none = run(chain(grant, action), Json(), nullptr);
  check(!none.at("ok").as_boolean() && none.at("reason").as_text() == "credential 0 needs an ML-DSA key",
        "with no ML-DSA key pinned the chain is refused: " + none.dump());
  // The ML-DSA proof stripped from the action: refused while the device's key
  // is known, with the opt-out too.
  Json cut = Json::parse(action);
  cut.set("proof", cut.at("proof").as_list()[0]);
  for (const char* require : {"true", "false"}) {
    check(!run(chain(grant, cut.dump()), pins, require).at("ok").as_boolean(),
          std::string("a stripped proof is refused, requirePostQuantum ") + require);
  }
  // The wrong ML-DSA key for the device.
  Json wrong = pins;
  wrong.set(device.did(), Json::text(mldsa(fleet)));
  check(!run(chain(grant, action), wrong, nullptr).at("ok").as_boolean(), "the wrong ML-DSA key is refused");
  // A chain signed with the Ed25519 key alone: refused by default, accepted
  // with the opt-out.
  vouch::DelegateOptions classical_grant;
  classical_grant.post_quantum = false;
  const std::string grant1 = fleet.delegate(device.did(), "read", "depot", "shelves", classical_grant);
  vouch::SignOptions classical;
  classical.post_quantum = false;
  classical.parent_credential = grant1;
  const std::string action1 = device.sign("read", "depot", "shelves/3", classical);
  check(!run(chain(grant1, action1), Json(), nullptr).at("ok").as_boolean(), "Ed25519 alone is refused by default");
  check(run(chain(grant1, action1), Json(), "false").at("ok").as_boolean(), "Ed25519 alone with the opt-out");
  // Options that are not well formed are refused.
  for (const char* bad : {"{\"requirePostQuantum\":\"no\"}", "{\"mldsaKeys\":[]}", "{\"mldsaKeys\":{\"x\":\"zAbc\"}}"}) {
    Json options = Json::parse(bad);
    options.set("nowIso", Json::text(vouch::detail::iso_now()));
    check(throws([&] { vouch::verify_delegated_chain(chain(grant, action), roots, options.dump()); }),
          std::string("refused: ") + bad);
  }
}

// Rules pin a DID's ML-DSA key in trust.keys, once.
static void rules_pin_keys() {
  const AgentIdentity boss = AgentIdentity::create();
  const AgentIdentity helper = AgentIdentity::create();
  const std::string ml = vouch::multikey::encode_mldsa_public(vouch::detail::base64_bytes(boss.mldsa_public_key_b64()));
  const std::string ed = boss.did().substr(8);
  const Json written = Json::parse(vouch::Rules("crm").trust_key(boss.did(), ed, ml).to_json());
  const Json& pin = written.at("trust").at("keys").at(boss.did());
  check(pin.at("ed25519").as_text() == ed && pin.at("mldsa").as_text() == ml, "trust_key writes trust.keys");
  check(Json::parse(vouch::Rules("crm").trust_key(boss).to_json()).at("trust").at("keys").at(boss.did()).dump() ==
            pin.dump(),
        "trust_key(identity) writes the same keys");
  check(Json::parse(vouch::Rules("crm").trust_key(boss.did(), ed).to_json())
                .at("trust").at("keys").at(boss.did()).find("mldsa") == nullptr,
        "an Ed25519 key alone");
  std::string said;
  try {
    (void)vouch::Rules("crm").trust_key(boss.did(), ed, ml).trust_key(boss);
  } catch (const vouch::PolicyError& e) {
    said = e.what();
  }
  check(said == "the keys of " + boss.did() + " are pinned twice: pin them once", "a DID is pinned once: " + said);

  // The README's first sample: delegate, sign under the grant, guard the call.
  const std::string grant = boss.delegate(helper.did(), "read_customer", "crm", "customers");
  vouch::SignOptions under;
  under.parent_credential = grant;
  const auto asked = [&] { return helper.sign("read_customer", "crm", "customers/7", under); };
  const vouch::Rules base = vouch::Rules("crm").trusted_root(boss.did());
  const vouch::Guard gate(base.trust_key(boss).trust_key(helper).allow("read_customer", "customers/**"));
  const std::string row = gate.run(asked(), vouch::Call("read_customer", "customers/7"),
                                   [] { return std::string("customer 7"); });
  check(row == "customer 7", "the README sample runs with both ML-DSA keys pinned");
  // Without the pins the post-quantum proofs cannot be checked: refused.
  const vouch::Guard bare(base.allow("read_customer", "customers/**"));
  check(!bare.check(asked(), vouch::Call("read_customer", "customers/7")).allowed(),
        "without the ML-DSA keys pinned the call is refused");
  // The helper's key pinned with the root's ML-DSA key wrong: refused.
  const vouch::Guard crossed(base.trust_key(boss.did(), ed, vouch::multikey::encode_mldsa_public(
                                                                vouch::detail::base64_bytes(helper.mldsa_public_key_b64())))
                                 .trust_key(helper)
                                 .allow("read_customer", "customers/**"));
  check(!crossed.check(asked(), vouch::Call("read_customer", "customers/7")).allowed(),
        "the wrong ML-DSA key for the root is refused");
}

int main(int argc, char** argv) {
  const std::string vectors = argc > 1 ? argv[1] : "../../../test-vectors";
  replay_vector(vectors);
  attacks();
  fleets();
  rules_pin_keys();
  std::printf("pq default: %d checks, %d failed\n", checks, failures);
  return failures == 0 ? 0 : 1;
}
