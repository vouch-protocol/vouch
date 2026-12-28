// Tests for the C++ ergonomic layer (vouch.hpp). Build and run:
//   g++ -std=c++17 -I../include test_agent.cpp -o test_agent -L../lib -lvouch_core_uniffi
//   LD_LIBRARY_PATH=../lib ./test_agent

#include <cassert>
#include <cctype>
#include <clocale>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <functional>
#include <iterator>
#include <regex>
#include <sstream>
#include <string>
#include <utility>
#include <vector>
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

// -- The text guard ----------------------------------------------------------
// The core reads text up to its first zero character, so every text must
// reach it through detail::cstr, which refuses text that holds one. These
// helpers read vouch.hpp as source and list every place that could hand the
// core text another way.

// The source with comments removed and the inside of every string and
// character literal emptied, so only code is left to read.
static std::string code_only(const std::string& in) {
  std::string out;
  size_t i = 0;
  const size_t n = in.size();
  while (i < n) {
    if (in.compare(i, 2, "//") == 0) {
      while (i < n && in[i] != '\n') i++;
    } else if (in.compare(i, 2, "/*") == 0) {
      const size_t end = in.find("*/", i + 2);
      i = end == std::string::npos ? n : end + 2;
      out += ' ';
    } else if (in.compare(i, 2, "R\"") == 0 && (i == 0 || !(std::isalnum(static_cast<unsigned char>(in[i - 1])) || in[i - 1] == '_'))) {
      const size_t open = in.find('(', i + 2);
      if (open == std::string::npos) return out;
      const std::string close = ")" + in.substr(i + 2, open - i - 2) + "\"";
      const size_t end = in.find(close, open);
      i = end == std::string::npos ? n : end + close.size();
      out += "\"\"";
    } else if (in[i] == '"' || in[i] == '\'') {
      const char quote = in[i++];
      while (i < n && in[i] != quote) i += in[i] == '\\' ? 2 : 1;
      i++;
      out += quote;
      out += quote;
    } else {
      out += in[i++];
    }
  }
  return out;
}

// Where the body of the function whose definition starts with `head` begins
// and ends, or npos for both when there is none.
static std::pair<size_t, size_t> body_of(const std::string& code, const std::string& head) {
  const size_t none = std::string::npos;
  const size_t at = code.find(head);
  if (at == none) return {none, none};
  const size_t open = code.find('{', at);
  if (open == none) return {none, none};
  int depth = 0;
  for (size_t i = open; i < code.size(); i++) {
    if (code[i] == '{') depth++;
    if (code[i] == '}' && --depth == 0) return {open, i};
  }
  return {none, none};
}

static std::string squeeze(const std::string& s) {
  std::string out;
  for (char c : s) {
    if (std::isspace(static_cast<unsigned char>(c))) {
      if (!out.empty() && out.back() != ' ') out += ' ';
    } else {
      out += c;
    }
  }
  while (!out.empty() && out.back() == ' ') out.pop_back();
  return out;
}

// Whether `arg` is one call to `name`, from its first character to its last.
static bool one_call(const std::string& arg, const std::string& name) {
  if (arg.compare(0, name.size(), name) != 0 || arg.size() <= name.size() || arg[name.size()] != '(') return false;
  int depth = 0;
  for (size_t i = name.size(); i < arg.size(); i++) {
    if (arg[i] == '(') depth++;
    if (arg[i] == ')' && --depth == 0) return i + 1 == arg.size();
  }
  return false;
}

static bool checked_text(const std::string& arg) {
  for (const char* name : {"detail::cstr", "cstr", "detail::opt_cstr", "opt_cstr", "opt"}) {
    if (one_call(arg, name)) return true;
  }
  static const std::regex optional(R"(^[A-Za-z_][A-Za-z0-9_.]* ?\. ?empty ?\( ?\) ?\? ?nullptr ?: ?)");
  std::smatch m;
  return std::regex_search(arg, m, optional) && checked_text(m.suffix().str());
}

// Every place in `header` that could hand the core text without the check.
static std::vector<std::string> text_guard_problems(const std::string& header) {
  std::vector<std::string> problems;
  const std::string code = code_only(header);
  const size_t none = std::string::npos;
  const auto helper = body_of(code, "inline const char* text_or_null(");
  if (helper.first == none) return {"text_or_null is missing"};
  auto inside = [](size_t at, std::pair<size_t, size_t> body) {
    return body.first != std::string::npos && at > body.first && at < body.second;
  };

  // 1. A raw pointer to a string's characters is taken in text_or_null only.
  static const std::regex raw(
      R"((\.|->)\s*(c_str|data)\s*\()"
      R"(|\bstd\s*::\s*(data|addressof)\s*\()"
      R"(|(^|[^&])&\s*\*)"
      R"(|(^|[^&])&\s*\(*\s*[A-Za-z_][A-Za-z0-9_.:>-]*\s*\)*\s*(\[|(\.|->)\s*(front|back|at|operator)\b))");
  int in_helper = 0;
  for (auto it = std::sregex_iterator(code.begin(), code.end(), raw); it != std::sregex_iterator(); ++it) {
    const size_t at = static_cast<size_t>(it->position());
    if (inside(at, helper)) {
      in_helper++;
    } else {
      problems.push_back("a raw pointer to text: " + squeeze(it->str()));
    }
  }
  if (in_helper != 1) problems.push_back("text_or_null should hold the one raw pointer");

  // 2. text_or_null gives nullptr for text that holds a zero character, and
  // the core reads nullptr as "not given". So only cstr, which turns nullptr
  // into a VouchError, may call it. Add a function here by name only when it
  // never passes the result to the core (the VouchError constructor, say).
  const std::vector<std::string> may_call_text_or_null = {"inline const char* cstr("};
  static const std::regex call_text_or_null(R"(\btext_or_null\s*\()");
  for (auto it = std::sregex_iterator(code.begin(), code.end(), call_text_or_null); it != std::sregex_iterator(); ++it) {
    const size_t at = static_cast<size_t>(it->position());
    if (at == code.find("inline const char* text_or_null(") + std::strlen("inline const char* ")) continue;
    bool allowed = false;
    for (const auto& head : may_call_text_or_null) allowed = allowed || inside(at, body_of(code, head));
    if (!allowed) problems.push_back("text_or_null used outside cstr");
  }

  // 3. Every argument of every call into the core is checked text, a number,
  // or &err. The core's functions are named vouch_*; a helper that takes one
  // of them as a function pointer calls it through that pointer's name.
  std::vector<std::string> names = {"vouch_[A-Za-z0-9_]+"};
  static const std::regex pointer_param(R"(\(\s*\*\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*\()");
  for (auto it = std::sregex_iterator(code.begin(), code.end(), pointer_param); it != std::sregex_iterator(); ++it) {
    names.push_back((*it)[1].str());
  }
  static const std::regex number(R"(^-?[0-9]+[uUlL]*$)");
  static const std::regex cast(
      R"(^static_cast ?< ?(std::)?(u?int(8|16|32|64)_t|size_t|int|long|long long|unsigned|unsigned int|unsigned long|bool|double) ?> ?\(.*\)$)");
  static const std::regex flag(R"(^[A-Za-z_][A-Za-z0-9_.]* \? 1 : 0$)");
  static const std::regex name_only(R"(^[A-Za-z_][A-Za-z0-9_]*$)");
  for (const auto& name : names) {
    const std::regex call("(^|[^A-Za-z0-9_])(" + name + R"()\s*\()");
    for (auto it = std::sregex_iterator(code.begin(), code.end(), call); it != std::sregex_iterator(); ++it) {
      const std::string callee = (*it)[2].str();
      std::vector<std::string> args;
      std::string arg;
      int depth = 1;
      for (size_t i = static_cast<size_t>(it->position() + it->length()); i < code.size() && depth > 0; i++) {
        const char c = code[i];
        if (c == '(' || c == '[' || c == '{') depth++;
        if (c == ')' || c == ']' || c == '}') depth--;
        if (depth == 0 || (depth == 1 && c == ',')) {
          args.push_back(squeeze(arg));
          arg.clear();
        } else {
          arg += c;
        }
      }
      for (const auto& a : args) {
        bool ok = checked_text(a) || a == "&err" || a == "nullptr" || a == "\"\"" || a.empty() ||
                  std::regex_match(a, number) || std::regex_match(a, cast) || std::regex_match(a, flag);
        if (!ok && std::regex_match(a, name_only)) {
          // A name is a number, unless the header holds a char pointer by
          // that name. What the core gave back is freed by name.
          const std::regex char_pointer(R"(\bchar\s*(const\s*)?\*\s*(const\s*)?)" + a + R"(\b)");
          ok = callee == "vouch_string_free" || !std::regex_search(code, char_pointer);
        }
        if (!ok) problems.push_back(callee + " takes " + a);
      }
    }
  }
  return problems;
}

int main() {
  // did:web mint, sign, self-verify, and read back the intent.
  {
    vouch::AgentIdentity agent = vouch::AgentIdentity::create("agent.example");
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
    vouch::AgentIdentity agent = vouch::AgentIdentity::create();
    check(agent.did().rfind("did:key:", 0) == 0, "did:key identity");
    std::string signed_cred = agent.sign("write", "t", "r");
    check(agent.verify(signed_cred), "did:key self verify");
    std::string mb = agent.did().substr(8);
    check(signed_cred.find("\"verificationMethod\":\"" + agent.did() + "#" + mb + "\"") !=
              std::string::npos,
          "did:key names its key by its value");
    check(signed_cred.find("\"proof\":[{\"@context\":") != std::string::npos,
          "each proof of the set carries the document's @context");
    check(signed_cred.find("\"cryptosuite\":\"mldsa44-jcs-2024\"") != std::string::npos,
          "a new identity signs with ML-DSA-44 too");
  }

  // did:key resolution across issuers.
  {
    vouch::AgentIdentity a = vouch::AgentIdentity::create();
    vouch::AgentIdentity b = vouch::AgentIdentity::create();
    std::string signed_by_b = b.sign("read", "t", "https://x/y");
    // A did:key carries its key, but carrying a key is not being trusted:
    // b is refused until a names it.
    check(!a.verify(signed_by_b), "unpinned did:key refused");
    // A did:key names only its Ed25519 key: pinned without its ML-DSA key,
    // b's post-quantum credential has no key for its ML-DSA proof.
    a.trust(b.did(), b.public_key_b64());
    check(!a.verify(signed_by_b), "pinned without the ML-DSA key, refused");
    a.trust(b.did(), b.public_key_b64(), b.mldsa_public_key_b64());
    check(a.verify(signed_by_b), "pinned did:key accepted");
    check(!a.verify(signed_by_b), "the same credential is refused the second time");
  }

  // A credential that ends while it is being checked is refused and not kept.
  {
    vouch::AgentIdentity agent = vouch::AgentIdentity::create();
    std::string signed_cred = agent.sign("read", "t", "https://x/y");
    // The mark reads a clock past the end: 300 s of life and 30 s of skew.
    std::function<double()> real = vouch::detail::mark_clock();
    vouch::detail::mark_clock() = [] { return static_cast<double>(std::time(nullptr)) + 400; };
    check(!agent.verify(signed_cred), "a credential that ended at the mark is refused");
    vouch::detail::mark_clock() = real;
    check(agent.verify(signed_cred), "it was not kept as used");
    check(!agent.verify(signed_cred), "a short-lived credential is accepted once");
    // The mark clock reads the part of a second, as the other languages do.
    bool part = false;
    for (int i = 0; i < 5 && !part; ++i) {
      double t = vouch::detail::mark_clock()();
      part = t != static_cast<double>(static_cast<int64_t>(t));
    }
    check(part, "the mark clock reads the part of a second");
  }

  // Wrong key fails.
  {
    vouch::AgentIdentity a = vouch::AgentIdentity::create("a.example");
    vouch::AgentIdentity b = vouch::AgentIdentity::create("b.example");
    std::string signed_cred = a.sign("read", "t", "https://x/y");
    check(!vouch::AgentIdentity::verify_with(signed_cred, b.public_key_b64(), a.mldsa_public_key_b64()),
          "wrong key rejected");
    check(!vouch::AgentIdentity::verify_with(signed_cred, a.public_key_b64(), b.mldsa_public_key_b64()),
          "wrong ML-DSA key rejected");
    check(!vouch::AgentIdentity::verify_with(signed_cred, a.public_key_b64()), "no ML-DSA key, not valid");
    check(vouch::AgentIdentity::verify_with(signed_cred, a.public_key_b64(), a.mldsa_public_key_b64()),
          "both keys, valid");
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
    vouch::AgentIdentity root = vouch::AgentIdentity::create();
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
    vouch::AgentIdentity agent = vouch::AgentIdentity::create();
    std::string cred = agent.sign("read", "did:web:files", "https://files/x");
    std::string out = vouch::verify_credential_request(
        "{\"credential\":" + cred + ",\"publicKey\":\"" + agent.public_key_b64() + "\",\"mldsaPublicKey\":\"" +
        agent.mldsa_public_key_b64() + "\",\"now\":\"" + vouch::detail::iso_now() + "\",\"clockSkewSeconds\":30}");
    check(out.find("\"valid\":true") != std::string::npos &&
              out.find("\"grantVersionIds\":{}") != std::string::npos,
          "verify_credential_request verifies with the issuer's key");
    vouch::AgentIdentity other = vouch::AgentIdentity::create();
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

  // AgentIdentity::verify decides on the core: a pinned key that is not the issuer's
  // own, a tampered credential, a credential whose "valid":true sits only in
  // a nested value, and an expired one are all refused.
  {
    vouch::AgentIdentity a = vouch::AgentIdentity::create();
    vouch::AgentIdentity b = vouch::AgentIdentity::create("b.example");
    vouch::AgentIdentity mallory = vouch::AgentIdentity::create("b.example");
    a.trust(b.did(), b.public_key_b64(), b.mldsa_public_key_b64());
    std::string forged = mallory.sign("read", "t", "https://x/y");
    check(!a.verify(forged), "same DID, another key refused");
    std::string good = b.sign("read", "t", "https://x/y");
    std::string tampered = good;
    size_t at = tampered.find("https://x/y");
    tampered.replace(at, 11, "https://x/z");
    check(!a.verify(tampered), "tampered credential refused");
    std::string trick = b.sign("read", "t", "{\"valid\":true}");
    check(a.verify(trick), "a value holding \"valid\":true is only a value");
    // An expired credential, with both proofs: signed an hour ago for a minute.
    const std::string ed = vouch::detail::json_call([](const char*, char** err) { return vouch_generate_ed25519(err); }, "");
    const std::string ml = vouch::generate_mldsa();
    const std::string old_did = vouch::detail::json_string(ed, "did_key");
    auto issued = [&](const std::string& now) {
      return vouch::issue_credential(
          "{\"issuer\":\"" + old_did + "\",\"intent\":{\"action\":\"read\",\"target\":\"t\",\"resource\":"
          "\"https://x/old\"},\"now\":\"" + now + "\",\"validSeconds\":60,\"ed25519Seed\":\"" +
          vouch::detail::json_string(ed, "seed_b64") + "\",\"postQuantum\":true,\"mldsaSecretKey\":\"" +
          vouch::detail::json_string(ml, "secret_b64") + "\",\"mldsaPublicKey\":\"" +
          vouch::detail::json_string(ml, "public_b64") + "\"}");
    };
    a.trust(old_did, vouch::detail::json_string(ed, "public_b64"), vouch::detail::json_string(ml, "public_b64"));
    check(!a.verify(issued(vouch::detail::iso_now(-3600))), "expired credential refused");
    check(a.verify(issued(vouch::detail::iso_now())), "the same keys sign one that is not expired");
    check(!a.verify("not json"), "malformed credential refused");
    check(!a.verify("{}"), "empty object refused");
  }

  // The JSON entry points: decision, issuer, replay identity, authority
  // state, reasoning, and the post-quantum proof set.
  {
    vouch::AgentIdentity agent = vouch::AgentIdentity::create();
    std::string cred = agent.sign("read", "t", "https://x/y");
    std::string now = vouch::detail::iso_now();
    // A did:key names only the Ed25519 key: the ML-DSA key is handed over.
    const std::string no_key =
        vouch::verify_decision("{\"credential\":" + cred + ",\"now\":\"" + now + "\",\"clockSkewSeconds\":30}");
    check(vouch::detail::json_member(no_key, "valid") == "false" &&
              vouch::detail::json_member_string(no_key, "reason") == "no ML-DSA key to check the post-quantum proof with",
          "verify_decision with no ML-DSA key refuses");
    const std::string ml_multikey =
        vouch::detail::json_member_string(vouch::detail::json_call(vouch_proof_rules, "{\"op\":\"multikeyEncode\",\"algorithm\":\"ML-DSA-44\","
                                                             "\"publicKey\":\"" + agent.mldsa_public_key_b64() + "\"}"),
                                          "multikey");
    std::string decision = vouch::verify_decision("{\"credential\":" + cred + ",\"now\":\"" + now +
                                                  "\",\"clockSkewSeconds\":30,\"mldsaPublicKey\":\"" + ml_multikey + "\"}");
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

    std::string ml = vouch::generate_mldsa();
    std::string secret = vouch::detail::json_member_string(ml, "secret_b64");
    std::string pub = vouch::detail::json_member_string(ml, "public_b64");
    std::string sig = vouch::mldsa_sign(secret, pub, "aGVsbG8=");
    check(vouch::mldsa_verify(pub, "aGVsbG8=", sig), "ML-DSA-44 sign and verify");
    check(!vouch::mldsa_verify(pub, "aGVsbG8h", sig), "ML-DSA-44 refuses another message");
    bool bad_b64 = false;
    try {
      vouch::mldsa_verify(pub, "aGVsbG9=", sig);
    } catch (const vouch::VouchError& e) {
      bad_b64 = std::string(e.what()).rfind("base64", 0) == 0;
    }
    check(bad_b64, "a core error reaches the caller with its message");

    std::string pulse = vouch::reasoning_rules(
        "{\"fn\":\"pulseWindow\",\"lastPulse\":\"2026-12-04T00:00:00Z\",\"intervalSeconds\":60,"
        "\"execTime\":\"2026-12-04T00:00:30Z\"}");
    check(vouch::detail::json_member(pulse, "inWindow") == "true", "reasoning_rules pulseWindow");
    // A justification is signed only for the action it names.
    vouch::AgentIdentity payer = vouch::AgentIdentity::create();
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
    std::string problem = vouch::live_pass_authority_problem("{\"authorityStatus\":\"active\"}");
    check(vouch::detail::json_member(problem, "problem") != "null", "live_pass_authority_problem");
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

    vouch::AgentIdentity agent = vouch::AgentIdentity::create();
    // verify_proof checks the one eddsa-jcs-2022 proof of a credential signed
    // with the Ed25519 key alone.
    vouch::SignOptions classical;
    classical.post_quantum = false;
    std::string one = agent.sign("read", "t", "https://x/z", classical);
    check(vouch::verify_proof(one, agent.public_key_b64()), "verify_proof");
    vouch::AgentIdentity other = vouch::AgentIdentity::create();
    check(!vouch::verify_proof(one, other.public_key_b64()), "verify_proof refuses another key");
    std::string cred = agent.sign("read", "t", "https://x/y");
    std::string now = vouch::detail::iso_now();
    vouch::VerifyOptions options;
    options.public_key_b64 = agent.public_key_b64();
    options.now = now;
    check(vouch::detail::json_member(vouch::verify_with_keys(cred, options), "valid") == "false",
          "verify_with_keys with no ML-DSA key refuses a proof set");
    options.mldsa_public_key_b64 = agent.mldsa_public_key_b64();
    check(vouch::detail::json_member(vouch::verify_with_keys(cred, options), "valid") == "true",
          "verify_with_keys");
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

    std::string session = vouch::verify_live_pass(
        "{\"livePass\":{},\"vitals\":[\"" + agent.did() + "\"],\"now\":\"" + now + "\"}");
    check(vouch::detail::json_member(session, "ok") == "false", "verify_live_pass refuses an empty live pass");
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
    const std::string made = vouch::generate_slhdsa128();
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

  // The clock jumps ahead, entries are dropped, and it is set back. The replay
  // memory cannot say what was used before, so it refuses, the same as in
  // every language.
  {
    const double t = 1796389509;
    vouch::detail::ReplayMemory memory;
    check(memory.remember("used", t + 300, t), "a first use is accepted");
    check(memory.remember("ahead", t + 3900, t + 3600), "the clock jumps ahead");
    bool refused = true;
    for (double moment : {t, t + 10, t + 300}) {
      refused = refused && !memory.remember("used", t + 300, moment) && !memory.remember("new", t + 600, moment);
    }
    check(refused, "after the clock is set back, it refuses");
    check(memory.remember("new", t + 600, t + 301), "once what it dropped has ended, it can say again");
    check(!memory.remember("new", t + 600, t + 302), "and a replay is refused");

    vouch::detail::ReplayMemory little;
    little.remember("used", t + 30, t);
    little.remember("other", t + 400, t + 60);
    check(!little.remember("used", t + 30, t + 29) && little.remember("third", t + 400, t + 29),
          "a clock set back a little changes nothing");
  }

  // A number reads the same whatever the computer's region (a region with a
  // decimal comma, when this computer has one installed).
  {
    const char* region = nullptr;
    for (const char* name : {"fi_FI.UTF-8", "de_DE.UTF-8", "fr_FR.UTF-8", "ru_RU.UTF-8"}) {
      if (std::setlocale(LC_ALL, name) != nullptr) {
        region = name;
        break;
      }
    }
    std::printf("  (region for the number test: %s)\n", region ? region : "none installed, C only");
    check(vouch::detail::json_number("1767225630.123456") == 1767225630.123456, "a number keeps its fraction");
    bool threw = false;
    try {
      vouch::detail::json_number("1767225630,5");
    } catch (const vouch::VouchError&) {
      threw = true;
    }
    check(threw, "a decimal comma is not a JSON number");
    std::setlocale(LC_ALL, "C");
  }

  // Text that holds a zero character is refused with a clear error, so the
  // core never checks only the part before it.
  {
    vouch::AgentIdentity agent = vouch::AgentIdentity::create("agent.example");
    const std::string signed_cred = agent.sign("read", "t", "https://x/y");
    const std::string pub = agent.public_key_b64();
    const std::string tail = std::string(1, '\0') + ",\"more\":true}";
    auto refused = [](const std::function<void()>& call) {
      try {
        call();
      } catch (const vouch::VouchError& e) {
        return std::string(e.what()).find("zero character") != std::string::npos;
      }
      return false;
    };
    check(refused([&] { vouch::AgentIdentity::verify_with(signed_cred + tail, pub); }),
          "verify_with refuses a credential with a zero character");
    check(refused([&] { vouch::AgentIdentity::verify_with(signed_cred, pub + tail); }),
          "verify_with refuses a key with a zero character");
    check(refused([&] { vouch::canonicalize("{\"a\":1}" + tail); }), "canonicalize refuses a zero character");
    check(refused([&] { vouch::robotics::config_hash("{\"a\":1}" + tail); }),
          "a robotics call refuses a zero character");
    check(refused([&] { vouch::verify_decision("{}" + tail); }), "a JSON request with a zero character is refused");
    check(!agent.verify(signed_cred + tail), "verify refuses a credential with a zero character");
    check(vouch::AgentIdentity::verify_with(signed_cred, pub, agent.mldsa_public_key_b64()),
          "the same credential without it still verifies");

    check(vouch::detail::text_or_null(std::string("a\0b", 3)) == nullptr, "text_or_null gives nullptr for a zero character");
    check(vouch::detail::text_or_null("ab") != nullptr, "text_or_null gives the text without one");

    // Every text reaches the core through one check. text_guard_problems
    // reads the header and lists each place that could get past it.
    std::ifstream header("../include/vouch.hpp");
    std::stringstream source;
    source << header.rdbuf();
    const std::string text = source.str();
    const auto problems = text_guard_problems(text);
    for (const auto& p : problems) std::printf("       %s\n", p.c_str());
    check(!text.empty() && problems.empty(), "every text reaches the core through one check");

    // The guard finds each of these ways around the check.
    const std::string before = "\ninline void probe(const std::string& text, const std::string& issuer_did, size_t i) {\n"
                               "  char* err = nullptr;\n  ";
    const std::string after = "\n}\n";
    int found = 0;
    // Each spelling is shown twice: as the argument, and through a local
    // name that hides it from the argument check.
    const std::vector<std::string> spellings = {
        "text.c_str()",         "text . data ( )",          "(&text)->c_str()",
        "&text.front()",        "&*text.begin()",           "&text.at(0)",
        "&(text)[0]",           "&text[ i ]",               "std::addressof(text[0])",
        "std::data(text)",      "&text.operator[](0)",      "text.empty() ? nullptr : text.c_str()",
    };
    std::vector<std::string> ways;
    for (const auto& s : spellings) {
      ways.push_back("vouch_x(" + s + ", &err);");
      ways.push_back("auto p = " + s + "; vouch_x(p, &err);");
    }
    ways.push_back("vouch_x(detail::text_or_null(issuer_did), &err);");
    ways.push_back("auto p = detail::text_or_null(text); vouch_x(p, &err);");
    ways.push_back("const char* p = detail::cstr(text); vouch_x(p, &err);");
    ways.push_back("vouch_x(reinterpret_cast<const char*>(&text), &err);");
    ways.push_back("vouch_x(detail::cstr(text), detail::cstr(issuer_did).substr(0), &err);");
    for (const auto& way : ways) {
      if (text_guard_problems(text + before + way + after).size() > problems.size()) {
        found++;
      } else {
        std::printf("       not found: %s\n", way.c_str());
      }
    }
    check(found == static_cast<int>(ways.size()), "the guard finds every way around the check it is shown");
    const std::string fine =
        "vouch_x(detail::cstr(text), opt_cstr(issuer_did), issuer_did.empty() ? nullptr : detail::cstr(issuer_did),"
        " 30, i, static_cast<uint16_t>(i), i ? 1 : 0, \"{}\", &err); vouch_string_free(err);";
    check(text_guard_problems(text + before + fine + after).size() == problems.size(),
          "the guard lets checked text and numbers through");
    check(text_guard_problems(text + "\ninline const char* cstr2(const std::string& t) { return detail::text_or_null(t); }\n")
                  .size() > problems.size(),
          "the guard finds text_or_null outside cstr");
  }

  // Loading by the three key texts gives the same identity each time.
  {
    char* err = nullptr;
    std::string kp = vouch::detail::take(vouch_generate_ed25519(&err), err);
    std::string did = vouch::detail::json_string(kp, "did_key");
    std::string seed = vouch::detail::json_string(kp, "seed_b64");
    std::string pub = vouch::detail::json_string(kp, "public_b64");
    vouch::AgentIdentity first = vouch::AgentIdentity::load(did, seed, pub);
    vouch::AgentIdentity second = vouch::AgentIdentity::load(did, seed, pub);
    check(first.did() == second.did(), "the same keys load the same identity");
    check(first.public_key_b64() == second.public_key_b64(), "the same public key each time");
    // Loaded from its seed alone, it holds no ML-DSA key: it signs only with
    // post_quantum false, and the verifier opts out of the post-quantum proof.
    vouch::SignOptions classical;
    classical.post_quantum = false;
    bool no_key = false;
    try {
      second.sign("read", "reports-api", "reports/q3");
    } catch (const vouch::IdentityError& e) {
      no_key = std::string(e.what()).find("holds no post-quantum key, so it cannot sign with one. To sign with the "
                                          "Ed25519 key alone, set post_quantum = false") != std::string::npos;
    }
    check(no_key, "an identity with no ML-DSA key refuses to sign by default, and says what to do");
    const std::string twin = second.sign("read", "reports-api", "reports/q3", classical);
    check(!first.verify(twin), "the Ed25519 proof alone is refused by default");
    check(first.verify(twin, vouch::StatusCheck::lists({}), false).valid,
          "an identity verifies what its twin signed, with the opt-out");
    vouch::AgentIdentity fresh = vouch::AgentIdentity::create();
    check(fresh.did().rfind("did:key:", 0) == 0, "AgentIdentity::create with no domain gives a did:key");
    const std::string ed25519_alone = first.sign("write", "t", "r", classical);
    check(!vouch::AgentIdentity::verify_with(ed25519_alone, second.public_key_b64()),
          "a credential with the Ed25519 proof alone is refused by default");
    vouch::VerifyOptions opt_out;
    opt_out.public_key_b64 = second.public_key_b64();
    opt_out.require_post_quantum = false;
    check(vouch::detail::json_member(vouch::verify_with_keys(ed25519_alone, opt_out), "valid") == "true",
          "a credential checks with the identity's key, with the opt-out");
  }

  // Two identities verify each other once trusted, and the usual refusals
  // hold.
  {
    vouch::AgentIdentity one_name = vouch::AgentIdentity::create("new.example");
    vouch::AgentIdentity other_name = vouch::AgentIdentity::create("old.example");
    std::string from_one = one_name.sign("read", "t", "https://x/new");
    std::string from_other = other_name.sign("read", "t", "https://x/old");
    check(!other_name.verify(from_one), "an identity refuses one it does not trust");
    check(!one_name.verify(from_other), "and the other way round");
    other_name.trust(one_name.did(), one_name.public_key_b64(), one_name.mldsa_public_key_b64());
    one_name.trust(other_name.did(), other_name.public_key_b64(), other_name.mldsa_public_key_b64());
    check(other_name.verify(from_one), "a trusted identity is verified");
    check(one_name.verify(from_other), "and the other way round, once trusted");
    check(!other_name.verify(from_one), "a short-lived credential is accepted once");
    check(!one_name.verify(from_other), "the other short-lived credential is accepted once");
    std::string again = one_name.sign("read", "t", "https://x/a");
    std::string tampered = again;
    tampered.replace(tampered.find("https://x/a"), 11, "https://x/b");
    check(!other_name.verify(tampered), "a changed credential is refused");
    vouch::AgentIdentity impostor = vouch::AgentIdentity::create("new.example");
    check(!other_name.verify(impostor.sign("read", "t", "https://x/c")),
          "the same DID under another key is refused");
    check(!vouch::AgentIdentity::verify_with(again, other_name.public_key_b64(), one_name.mldsa_public_key_b64()),
          "a credential fails under another key");
  }

  if (failures == 0) {
    std::printf("ALL C++ AGENT TESTS PASSED\n");
    return 0;
  }
  std::printf("%d FAILURE(S)\n", failures);
  return 1;
}
