// Tests for the C++ ergonomic layer (vouch.hpp). Build and run:
//   g++ -std=c++17 -I../include test_agent.cpp -o test_agent -L../lib -lvouch_core_uniffi
//   LD_LIBRARY_PATH=../lib ./test_agent

#include <cassert>
#include <cstdio>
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

  if (failures == 0) {
    std::printf("ALL C++ AGENT TESTS PASSED\n");
    return 0;
  }
  std::printf("%d FAILURE(S)\n", failures);
  return 1;
}
