// Tests for the C++ ergonomic layer (vouch.hpp). Build and run:
//   g++ -std=c++17 -I../include test_agent.cpp -o test_agent -L../lib -lvouch_core_uniffi
//   LD_LIBRARY_PATH=../lib ./test_agent

#include <cassert>
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <type_traits>

#include "vouch.hpp"

static int failures = 0;

static void check(bool cond, const char* name) {
  if (cond) {
    std::printf("  ok   %s\n", name);
  } else {
    std::printf("  FAIL %s\n", name);
    failures++;
  }
}

int main() {
  // did:web mint, sign, self-verify, and read back the intent.
  {
    vouch::Agent agent = vouch::Agent::create("agent.example");
    check(agent.did() == "did:web:agent.example", "did:web identity");
    std::string signed_cred = agent.sign("read", "did:web:files", "https://files/x");
    check(agent.verify(signed_cred), "self verify");
    vouch::Credential c(signed_cred);
    check(c.action() == "read", "credential action");
    check(c.target() == "did:web:files", "credential target");
    check(c.resource() == "https://files/x", "credential resource");
    check(c.issuer() == "did:web:agent.example", "credential issuer");
  }

  // did:key when no domain, and offline verification.
  {
    vouch::Agent agent = vouch::Agent::create();
    check(agent.did().rfind("did:key:", 0) == 0, "did:key identity");
    std::string signed_cred = agent.sign("write", "t", "r");
    check(agent.verify(signed_cred), "did:key self verify");
    std::string mb = agent.did().substr(8);
    check(signed_cred.find("\"verificationMethod\":\"" + agent.did() + "#" + mb + "\"") !=
              std::string::npos,
          "did:key names its key by its value");
    check(signed_cred.find("\"proof\":{\"@context\":") != std::string::npos,
          "the proof carries the document's @context");
  }

  // did:key resolution across issuers.
  {
    vouch::Agent a = vouch::Agent::create();
    vouch::Agent b = vouch::Agent::create();
    std::string signed_by_b = b.sign("read", "t", "https://x/y");
    // A did:key carries its key, but carrying a key is not being trusted:
    // b is refused until a names it.
    check(!a.verify(signed_by_b), "unpinned did:key refused");
    a.trust(b.did(), b.public_key_b64());
    check(a.verify(signed_by_b), "pinned did:key accepted");
    check(!a.verify(signed_by_b), "the same credential is refused the second time");
  }

  // Wrong key fails.
  {
    vouch::Agent a = vouch::Agent::create("a.example");
    vouch::Agent b = vouch::Agent::create("b.example");
    std::string signed_cred = a.sign("read", "t", "https://x/y");
    check(!vouch::Agent::verify_with(signed_cred, b.public_key_b64()), "wrong key rejected");
  }

  // Missing intent field throws.
  {
    bool threw = false;
    try {
      vouch::build_credential("did:web:a", "", "t", "https://x/y",
                              "2026-01-01T00:00:00Z", "2026-01-01T00:05:00Z", "urn:uuid:1");
    } catch (const vouch::VouchError&) {
      threw = true;
    }
    check(threw, "missing intent field throws");
  }

  // Grant digests: over the JCS form, so key order does not matter, and only a
  // JSON object has one.
  {
    vouch::Agent root = vouch::Agent::create();
    std::string grant = root.sign("read", "t", "https://x/y");
    std::string digest = vouch::grant_digest(grant);
    check(digest.size() == 47 && digest.rfind("uEi", 0) == 0, "grant digest shape");
    check(vouch::grant_digest("{\"b\":1,\"a\":2}") == vouch::grant_digest("{\"a\":2,\"b\":1}"),
          "grant digest is over the JCS form");
    bool threw = false;
    try {
      vouch::grant_digest("[]");
    } catch (const vouch::VouchError&) {
      threw = true;
    }
    check(threw, "grant digest refuses a non-object");

    // A sub-grant must name the credential before it.
    std::string bound = "{\"credentialSubject\":{\"parentGrantDigest\":\"" + digest + "\"}}";
    std::string wrong = "{\"credentialSubject\":{\"parentGrantDigest\":\"" + digest + "x\"}}";
    check(vouch::presented_chain_problem({grant, bound}) == "null", "bound sub-grant passes");
    check(vouch::presented_chain_problem({grant, wrong}).find(
              "\"reason\":\"credential 1: delegation_parent_mismatch\"") != std::string::npos,
          "unbound sub-grant refused");
    check(vouch::presented_chain_problem({bound, grant}).find(
              "\"reason\":\"credential 0: delegation_parent_mismatch\"") != std::string::npos,
          "first credential naming a parent refused");

    // An older nested sub-grant ends its embedded chain at the credential
    // before it; anything else is unbound.
    std::string nested = "{\"credentialSubject\":{\"delegationChain\":[{\"parentCredential\":" +
                         grant + "}]}}";
    std::string elsewhere =
        "{\"credentialSubject\":{\"delegationChain\":[{\"parentCredential\":{}}]}}";
    check(vouch::presented_chain_problem({grant, nested}) == "null", "nested sub-grant passes");
    check(vouch::presented_chain_problem({grant, elsewhere}).find(
              "\"reason\":\"credential 1: delegation_parent_mismatch\"") != std::string::npos,
          "nested sub-grant from elsewhere refused");
    check(vouch::presented_chain_problem({nested, grant}).find(
              "\"reason\":\"credential 0: delegation_parent_mismatch\"") != std::string::npos,
          "nested sub-grant as credential 0 refused");
    // A digest together with a chain, or a text that is not a JSON object.
    std::string both = "{\"credentialSubject\":{\"parentGrantDigest\":\"" + digest +
                       "\",\"delegationChain\":[{\"parentCredential\":" + grant + "}]}}";
    check(vouch::presented_chain_problem({grant, both}).find(
              "\"reason\":\"credential 1: malformed_delegation\"") != std::string::npos,
          "digest and chain together refused");
    check(vouch::presented_chain_problem({grant, "[]"}).find(
              "\"reason\":\"credential 1: malformed_delegation\"") != std::string::npos,
          "credential that is not a JSON object refused");
  }

  // json_escape: every control character becomes a JSON escape, so any text
  // reaches the core as a well-formed JSON string.
  {
    std::string raw = std::string("a\x01") + "b" + '\0' + "\x1f\"\\\n\r\t\x7f" + "\xc3\xa9";
    std::string want = std::string("a\\u0001b\\u0000\\u001f\\\"\\\\\\n\\r\\t\x7f") + "\xc3\xa9";
    check(vouch::detail::json_escape(raw) == want, "json_escape escapes every control character");
    std::string got;
    bool threw = false;
    try {
      got = vouch::presented_chain_problem({"{}", std::string("\x01\x02 not json\x1b")});
    } catch (const vouch::VouchError&) {
      threw = true;
    }
    check(!threw && got.find("\"reason\":\"credential 1: malformed_delegation\"") !=
                        std::string::npos,
          "a text with control characters reaches the core intact");
  }

  // did:webvh: parse a DID, and verify a log from the did:webvh test suite
  // offline, as it is.
  {
    std::string parsed = vouch::parse_did_webvh(
        "did:webvh:QmUy89VrfryQ254CeHZzQfmcKqByPoKNGqYykP3SeXuegQ:example.com%3A3000:dids:issuer");
    check(parsed.find("\"url\":\"https://example.com:3000/dids/issuer/did.jsonl\"") !=
              std::string::npos,
          "did:webvh DID to its log URL");
    check(vouch::parse_did_webvh("did:web:example.com").find("\"code\":\"invalidDid\"") !=
              std::string::npos,
          "a did:web DID is not a did:webvh DID");

    std::ifstream in("../../../test-vectors/did-webvh/suite/basic-create--python.jsonl",
                     std::ios::binary);
    std::stringstream log;
    log << in.rdbuf();
    const std::string did = "did:webvh:QmXhVjFG6EBTosDastaaHMRypm2qSv4SMGctADsx878Yux:example.com";
    std::string resolved = vouch::verify_did_webvh_log(did, log.str(), "2026-11-30T00:00:00Z");
    check(resolved.find("\"latestVersionId\":\"1-QmWFwGhwjwRBMcQRzHHSQwpebk7iQ8CKd8rihrzbU1BGRt\"") !=
              std::string::npos,
          "did:webvh log verifies");
    std::string tampered = log.str();
    size_t at = tampered.find("2000-01-01T00:00:00Z");
    if (at != std::string::npos) tampered.replace(at, 20, "2000-01-01T00:00:01Z");
    check(vouch::verify_did_webvh_log(did, tampered, "2026-11-30T00:00:00Z")
                  .find("\"code\":\"invalidDid\"") != std::string::npos,
          "a changed did:webvh log is refused");
    bool threw = false;
    try {
      vouch::verify_did_webvh_log(did, log.str(), "not a time");
    } catch (const vouch::VouchError&) {
      threw = true;
    }
    check(threw, "a malformed did:webvh request throws");

    // The log is refused before the form of seenVersionId is read, as in the
    // reference; limits cannot be raised past their caps.
    std::string empty = vouch::verify_did_webvh_log(
        "{\"did\":\"" + did + "\",\"log\":\"\",\"now\":\"2026-11-30T00:00:00Z\","
        "\"options\":{\"seenVersionId\":\"garbage\"}}");
    check(empty.find("the DID log is empty") != std::string::npos,
          "the log is checked before seenVersionId");
    threw = false;
    try {
      vouch::verify_did_webvh_log(
          "{\"did\":\"" + did + "\",\"log\":\"\",\"now\":\"2026-11-30T00:00:00Z\","
          "\"options\":{\"limits\":{\"maxEntries\":1001}}}");
    } catch (const vouch::VouchError&) {
      threw = true;
    }
    check(threw, "maxEntries cannot be raised past 1000");
  }

  // One verify request with the issuer's key, grant keys kept apart from the
  // trusted roots.
  {
    vouch::Agent agent = vouch::Agent::create();
    std::string cred = agent.sign("read", "did:web:files", "https://files/x");
    std::string out = vouch::verify_credential_request(
        "{\"credential\":" + cred + ",\"publicKey\":\"" + agent.public_key_b64() +
        "\",\"now\":\"" + vouch::detail::iso_now() + "\",\"clockSkewSeconds\":30}");
    check(out.find("\"valid\":true") != std::string::npos &&
              out.find("\"grantVersionIds\":{}") != std::string::npos,
          "verify_credential_request verifies with the issuer's key");
    vouch::Agent other = vouch::Agent::create();
    std::string wrong = vouch::verify_credential_request(
        "{\"credential\":" + cred + ",\"publicKey\":\"" + other.public_key_b64() +
        "\",\"now\":\"" + vouch::detail::iso_now() + "\",\"clockSkewSeconds\":30}");
    check(wrong.find("\"valid\":false") != std::string::npos,
          "verify_credential_request refuses another key");
    bool threw = false;
    try {
      vouch::verify_credential_request("{}");
    } catch (const vouch::VouchError&) {
      threw = true;
    }
    check(threw, "a malformed verify request throws");
  }

  // Agent::verify decides on the core: a pinned key that is not the issuer's
  // own, a tampered credential, a credential whose "valid":true sits only in
  // a nested value, and an expired one are all refused.
  {
    vouch::Agent a = vouch::Agent::create();
    vouch::Agent b = vouch::Agent::create("b.example");
    vouch::Agent mallory = vouch::Agent::create("b.example");
    a.trust(b.did(), b.public_key_b64());
    std::string forged = mallory.sign("read", "t", "https://x/y");
    check(!a.verify(forged), "same DID, another key refused");
    std::string good = b.sign("read", "t", "https://x/y");
    std::string tampered = good;
    size_t at = tampered.find("https://x/y");
    tampered.replace(at, 11, "https://x/z");
    check(!a.verify(tampered), "tampered credential refused");
    std::string trick = b.sign("read", "t", "{\"valid\":true}");
    check(a.verify(trick), "a value holding \"valid\":true is only a value");
    std::string expired = b.sign("read", "t", "https://x/old", -120);
    check(!a.verify(expired), "expired credential refused");
    check(!a.verify("not json"), "malformed credential refused");
    check(!a.verify("{}"), "empty object refused");
  }

  // The JSON entry points: decision, issuer, replay identity, authority
  // state, reasoning, and the post-quantum proof set.
  {
    vouch::Agent agent = vouch::Agent::create();
    std::string cred = agent.sign("read", "t", "https://x/y");
    std::string now = vouch::detail::iso_now();
    std::string decision = vouch::verify_decision(
        "{\"credential\":" + cred + ",\"now\":\"" + now + "\",\"clockSkewSeconds\":30}");
    check(vouch::detail::json_member(decision, "valid") == "true", "verify_decision on a did:key");
    std::string plan = vouch::verify_inputs_needed(
        "{\"credential\":" + cred + ",\"now\":\"" + now + "\",\"phase\":\"documents\"}");
    check(vouch::detail::json_member(plan, "refusal") == "null", "verify_inputs_needed");
    std::string replay = vouch::replay_identity(
        "{\"credential\":" + cred + ",\"now\":\"" + now + "\",\"clockSkewSeconds\":30}");
    check(!vouch::detail::json_member_string(replay, "key").empty(), "replay_identity");
    bool threw = false;
    try {
      vouch::verify_decision("{\"now\": 1}");
    } catch (const vouch::VouchError&) {
      threw = true;
    }
    check(threw, "a malformed decision request throws");

    std::string ml = vouch::generate_mldsa44();
    std::string secret = vouch::detail::json_member_string(ml, "secret_b64");
    std::string pub = vouch::detail::json_member_string(ml, "public_b64");
    std::string sig = vouch::mldsa44_sign(secret, pub, "aGVsbG8=");
    check(vouch::mldsa44_verify(pub, "aGVsbG8=", sig), "ML-DSA-44 sign and verify");
    check(!vouch::mldsa44_verify(pub, "aGVsbG8h", sig), "ML-DSA-44 refuses another message");
    bool bad_b64 = false;
    try {
      vouch::mldsa44_verify(pub, "aGVsbG9=", sig);
    } catch (const vouch::VouchError& e) {
      bad_b64 = std::string(e.what()).rfind("base64", 0) == 0;
    }
    check(bad_b64, "a core error reaches the caller with its message");

    std::string pulse = vouch::reasoning_rules(
        "{\"fn\":\"pulseWindow\",\"lastPulse\":\"2026-12-04T00:00:00Z\",\"intervalSeconds\":60,"
        "\"execTime\":\"2026-12-04T00:00:30Z\"}");
    check(vouch::detail::json_member(pulse, "inWindow") == "true", "reasoning_rules pulseWindow");
    // A justification is signed only for the action it names.
    vouch::Agent payer = vouch::Agent::create();
    auto sign_reasoned = [&payer](const std::string& named) {
      return vouch::reasoning_rules(
          "{\"fn\":\"signReasonedAction\",\"issuerDid\":\"" + payer.did() +
          "\",\"verificationMethod\":\"" + payer.did() + "#key-1\",\"validFrom\":\"2026-12-24T10:00:00Z\"," +
          "\"credentialId\":\"urn:uuid:1\",\"intent\":{\"action\":\"pay\",\"target\":\"acme\",\"resource\":\"i/7\"}," +
          "\"justification\":{\"intent\":" + named + ",\"evidenceAnchors\":[{\"claim\":\"it is due\"}]}}");
    };
    check(!sign_reasoned("{\"resource\":\"i/7\",\"target\":\"acme\",\"action\":\"pay\"}").empty(),
          "a justification for the action is signed");
    for (const char* named : {"{\"action\":\"read\",\"target\":\"acme\",\"resource\":\"i/7\"}",
                              "{\"action\":\"pay\",\"target\":\"acme\",\"resource\":\"i/8\"}",
                              "{\"action\":\"pay\",\"target\":\"acme\"}"}) {
      bool refused = false;
      try {
        sign_reasoned(named);
      } catch (const vouch::VouchError& e) {
        refused = std::string(e.what()).find("justification_intent_mismatch") != std::string::npos;
      }
      check(refused, "a justification for another action is refused");
    }
    std::string problem = vouch::voucher_authority_problem("{\"authorityStatus\":\"active\"}");
    check(vouch::detail::json_member(problem, "problem") != "null", "voucher_authority_problem");
  }

  // The rest of the core: canonical JSON, proofs, roots, fleet chains,
  // threshold signing and recovery.
  {
    check(!vouch::version().empty(), "version");
    check(vouch::canonicalize("{\"b\":1,\"a\":2}") == "{\"a\":2,\"b\":1}", "canonicalize");
    bool dup = false;
    try {
      vouch::check_json_no_duplicates("{\"a\":1,\"a\":2}");
    } catch (const vouch::VouchError&) {
      dup = true;
    }
    check(dup, "a repeated key is refused");

    vouch::Agent agent = vouch::Agent::create();
    std::string cred = agent.sign("read", "t", "https://x/y");
    check(vouch::verify_proof(cred, agent.public_key_b64()), "verify_proof");
    vouch::Agent other = vouch::Agent::create();
    check(!vouch::verify_proof(cred, other.public_key_b64()), "verify_proof refuses another key");
    std::string now = vouch::detail::iso_now();
    check(vouch::detail::json_member(vouch::verify_with_roots(cred, agent.public_key_b64(), now, 30, "[]"),
                                     "valid") == "true",
          "verify_with_roots");
    check(vouch::detail::json_member(vouch::verify_with_root_keys(cred, agent.public_key_b64(), now, 30, "{}"),
                                     "valid") == "true",
          "verify_with_root_keys");
    check(vouch::detail::json_member(
              vouch::verify_with_keys(cred, agent.public_key_b64(), "", now, 30, "[]", false), "valid") == "true",
          "verify_with_keys");
    check(vouch::detail::json_member(
              vouch::verify_with_keys(cred, other.public_key_b64(), "", now, 30, "[]", false), "valid") != "true",
          "verify_with_keys refuses another key");

    // The same check under the names every SDK shares (test_names.cpp has
    // the full set).
    vouch::VerifyOptions options;
    options.public_key_b64 = agent.public_key_b64();
    options.now = now;
    check(vouch::verify_with_keys(cred, options) ==
              vouch::verify_with_keys(cred, agent.public_key_b64(), "", now, 30, "[]", false),
          "verify_with_keys with options gives the same answer");
    options.public_key_b64 = other.public_key_b64();
    check(vouch::detail::json_member(vouch::verify_with_keys(cred, options), "valid") != "true",
          "verify_with_keys with options refuses another key");
    check(vouch::generate_slhdsa128().find("\"publicKeyMultibase\"") != std::string::npos, "generate_slhdsa128");
    bool bad_seed = false;
    try {
      vouch::attach_proof(cred, "AAAA", agent.did() + "#key-1", now);
    } catch (const vouch::VouchError&) {
      bad_seed = true;
    }
    check(bad_seed, "attach_proof refuses a seed of the wrong length");

    std::string root = vouch::detail::json_member_string(
        vouch::normalize_trusted_root("{\"root\":\"example.com\"}"), "did");
    check(root == "did:web:example.com", "normalize_trusted_root");
    check(vouch::fleet_revocation_candidates("[]") == "[]", "fleet_revocation_candidates");
    std::string fleet = vouch::verify_delegated_chain("[\"null\"]", "{}", "{\"nowIso\":\"" + now + "\"}");
    check(vouch::detail::json_member_string(fleet, "reason") == "credential 0 is not a JSON object",
          "verify_delegated_chain refuses a non-object");
    check(vouch::replay_key("did:key:x", "zabc").size() == 64, "replay_key");

    std::string shares = vouch::recovery_split_secret("YSBzZWNyZXQgb2YgdGhpcnR5LXR3byBieXRlcyEhISE=", 2, 3);
    check(vouch::recovery_combine_shares(shares) == "YSBzZWNyZXQgb2YgdGhpcnR5LXR3byBieXRlcyEhISE=",
          "recovery split and combine");
    bool bad_split = false;
    try {
      vouch::recovery_split_secret("YQ==", 1, 3);
    } catch (const vouch::VouchError&) {
      bad_split = true;
    }
    check(bad_split, "recovery refuses threshold 1");

    std::string key = vouch::threshold_generate_key(2, 3);
    check(key.find("group") != std::string::npos || key.size() > 10, "threshold_generate_key");

    std::string session = vouch::verify_session_voucher(
        "{\"voucher\":{},\"validators\":[\"" + agent.did() + "\"],\"now\":\"" + now + "\"}");
    check(vouch::detail::json_member(session, "ok") == "false", "verify_session_voucher refuses an empty voucher");
  }

  // SLH-DSA-SHA2-128s (the slhdsa128-jcs-2024 cryptosuite): generate, sign,
  // verify, a changed message, and a secret key that does not hold its own
  // public key.
  {
    auto field = [](const std::string& json, const std::string& key) {
      const std::string mark = "\"" + key + "\":\"";
      const auto start = json.find(mark) + mark.size();
      return json.substr(start, json.find('"', start) - start);
    };
    const std::string made = vouch::slhdsa128_generate();
    const std::string secret = field(made, "secretKey");
    const std::string pub = field(made, "publicKey");
    check(field(made, "publicKeyMultibase").rfind("u", 0) == 0, "SLH-DSA Multikey is base64url");
    const std::string again = vouch::slhdsa128_public_key("{\"secretKey\":\"" + secret + "\"}");
    check(field(again, "publicKey") == pub, "SLH-DSA public key from the secret key");
    const std::string signature =
        field(vouch::slhdsa128_sign("{\"secretKey\":\"" + secret + "\",\"message\":\"aGVsbG8=\"}"), "signature");
    auto verify = [&](const std::string& message) {
      return vouch::slhdsa128_verify("{\"publicKey\":\"" + pub + "\",\"message\":\"" + message +
                                     "\",\"signature\":\"" + signature + "\"}");
    };
    check(verify("aGVsbG8=") == "{\"valid\":true}", "SLH-DSA signature verifies");
    check(verify("aGVsbHA=") == "{\"valid\":false}", "SLH-DSA signature over another message is refused");
    bool threw = false;
    try {
      // 64 zero bytes: not a key that key generation makes.
      vouch::slhdsa128_public_key(
          "{\"secretKey\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\"}");
    } catch (const vouch::VouchError&) {
      threw = true;
    }
    check(threw, "an SLH-DSA secret key that does not hold its public key throws");
  }

  // A parent grant is checked with the keys at hand, as signing under it does.
  {
    bool threw = false;
    try {
      vouch::check_parent_grants("not json");
    } catch (const vouch::VouchError&) {
      threw = true;
    }
    check(threw, "a parent check that is not JSON throws");
    const std::string bare =
        vouch::check_parent_grants("{\"parentCredential\":{\"issuer\":\"did:web:a.example\"},\"now\":\"2026-01-01T00:00:00Z\"}");
    check(bare.find("Delegation refused: the parent grant") != std::string::npos, "a grant with no proof is refused");
  }

  // AgentIdentity is the clearer name for Agent: the same class (a type
  // alias), so code written with Agent keeps working unchanged.
  {
    static_assert(std::is_same<vouch::AgentIdentity, vouch::Agent>::value,
                  "AgentIdentity is Agent");
    char* err = nullptr;
    std::string kp = vouch::detail::take(vouch_generate_ed25519(&err), err);
    std::string did = vouch::detail::json_string(kp, "did_key");
    std::string seed = vouch::detail::json_string(kp, "seed_b64");
    std::string pub = vouch::detail::json_string(kp, "public_b64");
    vouch::AgentIdentity made = vouch::AgentIdentity::load(did, seed, pub);
    vouch::Agent old = vouch::Agent::load(did, seed, pub);
    check(made.did() == old.did(), "AgentIdentity and Agent load the same identity");
    check(made.public_key_b64() == old.public_key_b64(), "the same public key under both names");
    check(made.verify(old.sign("read", "reports-api", "reports/q3")),
          "AgentIdentity verifies what Agent signed");
    check(old.verify(made.sign("read", "reports-api", "reports/q3")),
          "Agent verifies what AgentIdentity signed");
    vouch::Agent fresh = vouch::AgentIdentity::create();
    check(fresh.did().rfind("did:key:", 0) == 0, "AgentIdentity::create gives an Agent");
    check(vouch::Agent::verify_with(made.sign("write", "t", "r"), old.public_key_b64()),
          "a credential from AgentIdentity checks with Agent's key");
  }

  // Two identities, one under each name, verify each other once trusted, and
  // the usual refusals still hold.
  {
    vouch::AgentIdentity new_name = vouch::AgentIdentity::create("new.example");
    vouch::Agent old_name = vouch::Agent::create("old.example");
    std::string from_new = new_name.sign("read", "t", "https://x/new");
    std::string from_old = old_name.sign("read", "t", "https://x/old");
    check(!old_name.verify(from_new), "Agent refuses an AgentIdentity it does not trust");
    check(!new_name.verify(from_old), "AgentIdentity refuses an Agent it does not trust");
    old_name.trust(new_name.did(), new_name.public_key_b64());
    new_name.trust(old_name.did(), old_name.public_key_b64());
    check(old_name.verify(from_new), "Agent verifies a trusted AgentIdentity");
    check(new_name.verify(from_old), "AgentIdentity verifies a trusted Agent");
    check(!old_name.verify(from_new), "a short-lived AgentIdentity credential is accepted once");
    check(!new_name.verify(from_old), "a short-lived Agent credential is accepted once");
    std::string again = new_name.sign("read", "t", "https://x/a");
    std::string tampered = again;
    tampered.replace(tampered.find("https://x/a"), 11, "https://x/b");
    check(!old_name.verify(tampered), "a changed AgentIdentity credential is refused");
    vouch::AgentIdentity impostor = vouch::AgentIdentity::create("new.example");
    check(!old_name.verify(impostor.sign("read", "t", "https://x/c")),
          "the same DID under another key is refused");
    check(!vouch::AgentIdentity::verify_with(again, old_name.public_key_b64()),
          "an AgentIdentity credential fails under another key");
  }

  if (failures == 0) {
    std::printf("ALL C++ AGENT TESTS PASSED\n");
    return 0;
  }
  std::printf("%d FAILURE(S)\n", failures);
  return 1;
}
