// Tests for the C++ ergonomic layer (vouch.hpp). Build and run:
//   g++ -std=c++17 -I../include test_agent.cpp -o test_agent -L../lib -lvouch_core_uniffi
//   LD_LIBRARY_PATH=../lib ./test_agent

#include <cassert>
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>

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
  }

  // did:key resolution across issuers.
  {
    vouch::Agent a = vouch::Agent::create();
    vouch::Agent b = vouch::Agent::create();
    std::string signed_by_b = b.sign("read", "t", "https://x/y");
    check(a.verify(signed_by_b), "did:key cross-issuer resolution");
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

  if (failures == 0) {
    std::printf("ALL C++ AGENT TESTS PASSED\n");
    return 0;
  }
  std::printf("%d FAILURE(S)\n", failures);
  return 1;
}
