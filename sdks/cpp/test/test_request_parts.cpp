// A credential or other caller text goes into a core request only as one JSON
// value: text with more after it is refused, never read as more members.
// Build and run:
//   g++ -std=c++17 -I../include test_request_parts.cpp -o test_request_parts -L../lib -lvouch_core_uniffi
//   LD_LIBRARY_PATH=../lib ./test_request_parts

#include <cstdio>
#include <map>
#include <string>

#include "vouch.hpp"

using namespace vouch;

static int failures = 0;
static int checks = 0;

static void check(bool cond, const std::string& name) {
  checks++;
  if (!cond) {
    std::printf("  FAIL %s\n", name.c_str());
    failures++;
  }
}

// True when the answer is a verdict with "valid":true.
static bool says_valid(const std::string& answer) {
  return answer.find("\"valid\":true") != std::string::npos;
}

// The verdict for text, or "refused" when the call throws.
static std::string verdict(const std::string& text, const VerifyOptions& options) {
  try {
    return verify_with_keys(text, options);
  } catch (const VouchError&) {
    return "refused";
  }
}

int main() {
  AgentIdentity root = AgentIdentity::create("root.example");
  AgentIdentity agent = AgentIdentity::create("agent.example");
  const std::string grant = root.delegate(agent.did(), "read", "did:web:files", "https://files/x");
  SignOptions so;
  so.parent_credential = grant;
  const std::string cred = agent.sign("read", "did:web:files", "https://files/x", so);

  VerifyOptions options;
  options.public_key_b64 = agent.public_key_b64();
  options.mldsa_public_key_b64 = agent.mldsa_public_key_b64();
  options.trusted_root = TrustedRoot(root.did());
  // The root's pinned ML-DSA key, so the request form is used.
  options.mldsa_keys = {{root.did(), root.mldsa_public_key_b64()}};

  // The honest credential: the root's grant cannot be checked with no key for
  // it, so it is not valid.
  check(!says_valid(verdict(cred, options)), "the credential alone is not valid without the root's key");

  const std::string tails[] = {
      ",\"grantKeys\":{\"" + root.did() + "\":\"" + root.public_key_b64() + "\"}",
      ",\"logNow\":\"2026-01-01T00:00:00Z\"",
      ",\"limits\":{}",
      ",\"requirePostQuantum\":false",
      " {}",
      "]",
  };
  for (const std::string& tail : tails) {
    const std::string answer = verdict(cred + tail, options);
    check(answer == "refused", "text after the credential is refused: " + tail);
    check(!says_valid(answer), "text after the credential is never valid: " + tail);
  }

  // With a keyed root the wrapper sends grantKeys itself.
  VerifyOptions keyed = options;
  keyed.trusted_root = TrustedRoot(std::map<std::string, std::string>{{root.did(), root.public_key_b64()}});
  check(says_valid(verdict(cred, keyed)), "the honest keyed form is valid");
  check(verdict(cred + ",\"mldsaPublicKey\":null", keyed) == "refused", "an extra member is refused in the keyed form");
  check(verdict("[" + cred + "]", keyed) == "refused", "an array is refused");
  check(verdict("\"x\"", keyed) == "refused", "a string is refused");

  std::printf("%d checks, %d failed\n", checks, failures);
  return failures == 0 ? 0 : 1;
}
