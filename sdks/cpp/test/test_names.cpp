// Tests for the names every Vouch Protocol SDK shares. The list of names is
// test-vectors/names/names.json. Build and run from this folder:
//   g++ -std=c++17 -I../include test_names.cpp -o test_names -L../lib -lvouch_core_uniffi
//   LD_LIBRARY_PATH=../lib ./test_names

#include <cstdio>
#include <fstream>
#include <functional>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include "vouch.hpp"

static int failures = 0;

static void check(bool cond, const std::string& name) {
  if (cond) {
    std::printf("  ok   %s\n", name.c_str());
  } else {
    std::printf("  FAIL %s\n", name.c_str());
    failures++;
  }
}

static std::string slurp(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  std::stringstream text;
  text << in.rdbuf();
  return text.str();
}

// The raw text of each element of a JSON array.
static std::vector<std::string> elements(const std::string& json) {
  std::vector<std::string> out;
  size_t i = 0, n = json.size();
  while (i < n && json[i] != '[') i++;
  if (i >= n) return out;
  size_t start = ++i;
  int depth = 0;
  bool in_string = false;
  auto push = [&](size_t end) {
    size_t a = start, b = end;
    while (a < b && (json[a] == ' ' || json[a] == '\n' || json[a] == '\r' || json[a] == '\t')) a++;
    while (b > a && (json[b - 1] == ' ' || json[b - 1] == '\n' || json[b - 1] == '\r' || json[b - 1] == '\t')) b--;
    if (b > a) out.push_back(json.substr(a, b - a));
  };
  for (; i < n; i++) {
    char c = json[i];
    if (in_string) {
      if (c == '\\') i++;
      else if (c == '"') in_string = false;
      continue;
    }
    if (c == '"') {
      in_string = true;
    } else if (c == '{' || c == '[') {
      depth++;
    } else if (c == '}' || c == ']') {
      if (depth == 0) {
        push(i);
        return out;
      }
      depth--;
    } else if (c == ',' && depth == 0) {
      push(i);
      start = i + 1;
    }
  }
  return out;
}

static std::string member(const std::string& json, const std::string& key) {
  return vouch::detail::json_member(json, key);
}

static std::string text_of(const std::string& json, const std::string& key) {
  return vouch::detail::json_member_string(json, key);
}

// A JSON string's value, for the plain strings these vectors hold.
static std::string unquote(const std::string& raw) {
  return raw.size() >= 2 && raw.front() == '"' ? raw.substr(1, raw.size() - 2) : raw;
}

static bool threw(const std::function<void()>& call, const std::string& must_say = "") {
  try {
    call();
  } catch (const vouch::VouchError& e) {
    return must_say.empty() || std::string(e.what()).find(must_say) != std::string::npos;
  }
  return false;
}

// What a check answered: its JSON, or the refusal it threw.
static std::string answer(const std::function<std::string()>& call) {
  try {
    return call();
  } catch (const vouch::VouchError& e) {
    return std::string("refused: ") + e.what();
  }
}

static const std::string kVectors = "../../../test-vectors/";

// The cryptosuite of each proof on a credential, in order.
static std::vector<std::string> suites_of(const std::string& credential_json) {
  std::string proof = member(credential_json, "proof");
  std::vector<std::string> out;
  if (!proof.empty() && proof.front() == '[') {
    for (const std::string& p : elements(proof)) out.push_back(text_of(p, "cryptosuite"));
  } else if (!proof.empty()) {
    out.push_back(text_of(proof, "cryptosuite"));
  }
  return out;
}

int main() {
  // names.json: every C++ name it lists is here, and this test knows no name
  // the list does not have. Each entry below uses the name, so the test only
  // builds when the name exists.
  {
    const std::string doc = slurp(kVectors + "names/names.json");
    check(!doc.empty(), "names.json is found");

    std::map<std::string, std::function<bool()>> known = {
        {"type|vouch|VerifyOptions", [] { return sizeof(vouch::VerifyOptions) > 0; }},
        {"call|vouch|verify_with_keys",
         [] {
           std::string (*shared)(const std::string&, const vouch::VerifyOptions&) = &vouch::verify_with_keys;
           return shared != nullptr;
         }},
        {"option|vouch::VerifyOptions|public_key_b64", [] { return vouch::VerifyOptions().public_key_b64.empty(); }},
        {"option|vouch::VerifyOptions|mldsa44_public_key_b64",
         [] { return vouch::VerifyOptions().mldsa44_public_key_b64.empty(); }},
        {"option|vouch::VerifyOptions|slhdsa128_public_key_b64",
         [] { return vouch::VerifyOptions().slhdsa128_public_key_b64.empty(); }},
        {"option|vouch::VerifyOptions|now", [] { return vouch::VerifyOptions().now.empty(); }},
        {"option|vouch::VerifyOptions|clock_skew_seconds",
         [] { return vouch::VerifyOptions().clock_skew_seconds == 30; }},
        {"option|vouch::VerifyOptions|trusted_root",
         [] {
           vouch::VerifyOptions o;
           return !o.trusted_root.has_keys() && o.trusted_root.dids_json() == "[]";
         }},
        {"option|vouch::VerifyOptions|require_post_quantum",
         [] { return !vouch::VerifyOptions().require_post_quantum; }},
        {"call|vouch|generate_slhdsa128", [] { return !vouch::generate_slhdsa128().empty(); }},
        {"call|vouch|attach_proof",
         [] {
           std::string (*shared)(const std::string&, const std::string&, const std::string&, const std::string&) =
               &vouch::attach_proof;
           return shared != nullptr;
         }},
        {"type|vouch|VouchError", [] { return threw([] { vouch::canonicalize("{"); }); }},
    };
    // The earlier names keep working.
    std::map<std::string, std::function<bool()>> earlier = {
        {"verify_with_keys",
         [] {
           std::string (*old)(const std::string&, const std::string&, const std::string&, const std::string&, int64_t,
                              const std::string&, bool, const std::string&) = &vouch::verify_with_keys;
           return old != nullptr;
         }},
        {"verify_with_roots",
         [] {
           std::string (*old)(const std::string&, const std::string&, const std::string&, int64_t,
                              const std::string&) = &vouch::verify_with_roots;
           return old != nullptr;
         }},
        {"verify_with_root_keys",
         [] {
           std::string (*old)(const std::string&, const std::string&, const std::string&, int64_t,
                              const std::string&) = &vouch::verify_with_root_keys;
           return old != nullptr;
         }},
        {"slhdsa128_generate", [] { return !vouch::slhdsa128_generate().empty(); }},
    };

    std::set<std::string> listed;
    size_t rows = 0;
    for (const std::string& row : elements(member(doc, "linked"))) {
      rows++;
      const std::string entries = member(row, "cpp");
      if (entries.empty()) continue;
      for (const std::string& entry : elements(entries)) {
        const std::string name = text_of(entry, "name");
        const std::string key = text_of(entry, "kind") + "|" + text_of(entry, "of") + "|" + name;
        listed.insert(key);
        auto found = known.find(key);
        check(found != known.end() && found->second(), "names.json: " + key);
        std::string old = text_of(entry, "old");
        const size_t note = old.find(" (");
        if (note != std::string::npos) old = old.substr(0, note);
        std::stringstream names(old);
        std::string one;
        while (std::getline(names, one, ',')) {
          while (!one.empty() && one.front() == ' ') one.erase(0, 1);
          if (one.empty()) continue;
          auto before = earlier.find(one);
          check(before != earlier.end() && before->second(), "names.json: the earlier name " + one + " still works");
        }
      }
    }
    check(rows >= 19, "names.json holds the linked rows");
    for (const auto& entry : known) {
      check(listed.count(entry.first) == 1, "this test's name is in names.json: " + entry.first);
    }

    // The defaults names.json states for the options.
    std::map<std::string, std::string> defaults;
    for (const std::string& row : elements(member(doc, "linked"))) {
      if (text_of(row, "shared") != "verifyWithKeys") continue;
      for (const std::string& option : elements(member(row, "options"))) {
        defaults[text_of(option, "name")] = text_of(option, "default");
      }
    }
    vouch::VerifyOptions fresh;
    check(defaults.size() == 7, "names.json lists seven options");
    check(defaults["publicKeyB64"] == "required" && fresh.public_key_b64.empty(), "public_key_b64 has no default");
    check(defaults["mldsa44PublicKeyB64"] == "none" && fresh.mldsa44_public_key_b64.empty(),
          "mldsa44_public_key_b64 defaults to none");
    check(defaults["slhdsa128PublicKeyB64"] == "none" && fresh.slhdsa128_public_key_b64.empty(),
          "slhdsa128_public_key_b64 defaults to none");
    check(defaults["now"] == "the current time" && fresh.now.empty(), "now defaults to the current time");
    check(defaults["clockSkewSeconds"] == std::to_string(fresh.clock_skew_seconds), "clock_skew_seconds defaults to 30");
    check(defaults["trustedRoot"] == "nobody" && fresh.trusted_root.dids_json() == "[]", "trusted_root defaults to nobody");
    check(defaults["requirePostQuantum"] == "false" && !fresh.require_post_quantum, "require_post_quantum defaults to false");
  }

  // The options form gives the same answer as each earlier call, on the shared
  // chain vectors: good chains and refused ones.
  {
    const std::string doc = slurp(kVectors + "delegation-chain/flat.json");
    std::vector<std::string> cases = elements(member(doc, "cases"));
    const std::vector<std::string> wider = elements(member(slurp(kVectors + "delegation-chain/vector.json"), "cases"));
    check(cases.size() >= 30 && wider.size() >= 70, "the shared chain vectors are found");
    cases.insert(cases.end(), wider.begin(), wider.end());
    size_t good = 0, bad = 0, same = 0, one_did = 0;
    std::string good_credential, good_key, good_now, good_root;
    for (const std::string& c : cases) {
      const std::string name = text_of(c, "name");
      const std::string credential = member(c, "credential");
      const std::string now = text_of(c, "now");
      const std::string roots_json = member(c, "trustedRoots");
      const std::string key = vouch::detail::public_b64_for_did_key(text_of(credential, "issuer"));
      if (key.empty()) continue;
      std::vector<std::string> roots;
      std::map<std::string, std::string> root_keys;
      for (const std::string& raw : elements(roots_json)) {
        roots.push_back(unquote(raw));
        root_keys[unquote(raw)] = vouch::detail::public_b64_for_did_key(unquote(raw));
      }

      const std::string with_roots = answer([&] { return vouch::verify_with_roots(credential, key, now, 30, roots_json); });
      const std::string positional =
          answer([&] { return vouch::verify_with_keys(credential, key, "", now, 30, roots_json, false); });
      vouch::VerifyOptions o;
      o.public_key_b64 = key;
      o.now = now;
      o.trusted_root = roots;
      const std::string with_options = answer([&] { return vouch::verify_with_keys(credential, o); });
      bool agree = with_options == with_roots && with_options == positional;

      // A map from DID to key gives the same answer as verify_with_root_keys.
      // A root that is not a did:key has no key in these vectors.
      bool every_root_has_a_key = true;
      for (const auto& entry : root_keys) every_root_has_a_key = every_root_has_a_key && !entry.second.empty();
      if (every_root_has_a_key) {
        vouch::VerifyOptions m = o;
        m.trusted_root = root_keys;
        agree = agree && answer([&] { return vouch::verify_with_keys(credential, m); }) == answer([&] {
                  return vouch::verify_with_root_keys(credential, key, now, 30, m.trusted_root.keys_json());
                });
      }

      // One DID gives the same answer as a list of one.
      if (roots.size() == 1) {
        vouch::VerifyOptions single = o;
        single.trusted_root = roots[0];
        agree = agree && answer([&] { return vouch::verify_with_keys(credential, single); }) == with_options;
        one_did++;
      }
      if (!agree) check(false, "the options form and the earlier calls agree: " + name);
      if (agree) same++;

      // A case the core refuses outright has no JSON answer.
      const bool valid = with_options.rfind("refused: ", 0) != 0 && member(with_options, "valid") == "true";
      const bool expected_valid = member(c, "expected") == "null";
      if (valid != expected_valid) check(false, "the answer is the vector's: " + name);
      if (valid) {
        good++;
        if (good_credential.empty() && roots.size() == 1) {
          good_credential = credential;
          good_key = key;
          good_now = now;
          good_root = roots[0];
        }
      } else {
        bad++;
      }
    }
    check(same == cases.size(), "every shared case gives one answer under both spellings");
    check(good >= 10 && bad >= 60, "the shared cases hold accepted and refused chains");
    check(one_did >= 5, "one DID was checked against a list of one");

    // An empty list trusts nobody, and so does no trusted root at all.
    check(!good_credential.empty(), "an accepted chain to test with");
    vouch::VerifyOptions o;
    o.public_key_b64 = good_key;
    o.now = good_now;
    o.trusted_root = good_root;
    check(member(vouch::verify_with_keys(good_credential, o), "valid") == "true", "the chain is accepted under its root");
    vouch::VerifyOptions nobody = o;
    nobody.trusted_root = std::vector<std::string>{};
    const std::string refused = vouch::verify_with_keys(good_credential, nobody);
    check(member(refused, "valid") == "false" && text_of(refused, "chainReason") == "untrusted_principal",
          "an empty list trusts nobody");
    check(refused == vouch::verify_with_roots(good_credential, good_key, good_now, 30, "[]"),
          "an empty list answers as the earlier call does");
    vouch::VerifyOptions unset;
    unset.public_key_b64 = good_key;
    unset.now = good_now;
    check(vouch::verify_with_keys(good_credential, unset) == refused, "no trusted root trusts nobody");
    vouch::VerifyOptions no_keys = o;
    no_keys.trusted_root = std::map<std::string, std::string>{};
    check(member(vouch::verify_with_keys(good_credential, no_keys), "valid") == "false", "an empty map trusts nobody");
    vouch::VerifyOptions other = o;
    other.trusted_root = "did:web:someone-else.example";
    check(text_of(vouch::verify_with_keys(good_credential, other), "chainReason") == "untrusted_principal",
          "another root is refused");
    vouch::VerifyOptions null_root = o;
    null_root.trusted_root = static_cast<const char*>(nullptr);
    check(vouch::verify_with_keys(good_credential, null_root) == refused, "a missing DID trusts nobody");
    // Text that is not a DID is answered as the earlier call answers it, and
    // never accepted.
    for (const char* odd : {"", " ", "not a did", "did:web:", "example.com"}) {
      vouch::VerifyOptions odd_root = o;
      odd_root.trusted_root = odd;
      const std::string with_options = answer([&] { return vouch::verify_with_keys(good_credential, odd_root); });
      const std::string earlier = answer([&] {
        return vouch::verify_with_roots(good_credential, good_key, good_now, 30, "[\"" + std::string(odd) + "\"]");
      });
      check(with_options == earlier && with_options.find("\"valid\":true") == std::string::npos,
            std::string("a root that is not the chain's is never accepted: [") + odd + "]");
    }

    // A map of keys cannot be mixed with a post-quantum option.
    vouch::VerifyOptions mixed = o;
    mixed.trusted_root = std::map<std::string, std::string>{{good_root, vouch::detail::public_b64_for_did_key(good_root)}};
    check(member(vouch::verify_with_keys(good_credential, mixed), "valid") == "true", "a map of keys is accepted on its own");
    vouch::VerifyOptions with_pq = mixed;
    with_pq.require_post_quantum = true;
    check(threw([&] { vouch::verify_with_keys(good_credential, with_pq); }, "grantKeys"),
          "a map of keys with require_post_quantum is refused");
    with_pq = mixed;
    with_pq.mldsa44_public_key_b64 = "AAAA";
    check(threw([&] { vouch::verify_with_keys(good_credential, with_pq); }, "verify_credential_request"),
          "a map of keys with an ML-DSA-44 key is refused");
    with_pq = mixed;
    with_pq.slhdsa128_public_key_b64 = "AAAA";
    check(threw([&] { vouch::verify_with_keys(good_credential, with_pq); }, "grantKeys"),
          "a map of keys with an SLH-DSA key is refused");

    // The issuer's key is required, and a wrong one or a changed credential is refused.
    vouch::VerifyOptions keyless;
    keyless.now = good_now;
    keyless.trusted_root = good_root;
    check(threw([&] { vouch::verify_with_keys(good_credential, keyless); }, "public_key_b64 is required"),
          "the public key is required");
    vouch::VerifyOptions wrong_key = o;
    wrong_key.public_key_b64 = vouch::Agent::create().public_key_b64();
    check(member(vouch::verify_with_keys(good_credential, wrong_key), "proofValid") == "false", "another key is refused");
    std::string changed = good_credential;
    const size_t at = changed.find("calendar");
    if (at != std::string::npos) changed.replace(at, 8, "calendaR");
    check(at != std::string::npos && member(vouch::verify_with_keys(changed, o), "proofValid") == "false",
          "a changed credential is refused");
    check(threw([&] { vouch::verify_with_keys("not json", o); }), "text that is not JSON is refused");

    // The clock: 30 seconds unless told, and never more than 120.
    vouch::VerifyOptions skew = o;
    skew.clock_skew_seconds = 30;
    check(vouch::verify_with_keys(good_credential, skew) == vouch::verify_with_keys(good_credential, o),
          "clock_skew_seconds is 30 unless told");
    skew.clock_skew_seconds = 121;
    check(threw([&] { vouch::verify_with_keys(good_credential, skew); }), "a clock skew over 120 is refused");
    vouch::VerifyOptions late = o;
    late.now = "2126-01-01T00:00:00Z";
    check(member(vouch::verify_with_keys(good_credential, late), "timeValid") == "false", "a later time is outside the dates");

    // The fleet check: the trusted root is a map from DID to key, and an empty
    // one trusts nobody.
    for (const std::string& c : elements(member(doc, "fleet"))) {
      if (text_of(c, "name") != "fleet_valid") continue;
      const std::vector<std::string> presented = elements(member(c, "credentials"));
      std::string credentials = "[";
      for (const std::string& credential : presented) {
        if (credentials.size() > 1) credentials.push_back(',');
        credentials += "\"" + vouch::detail::json_escape(credential) + "\"";
      }
      credentials.push_back(']');
      const std::string root = text_of(presented.at(0), "issuer");
      const std::string options = "{\"nowIso\":\"" + vouch::detail::iso_now() + "\"}";
      vouch::TrustedRoot trusted_root = std::map<std::string, std::string>{{root, vouch::detail::public_b64_for_did_key(root)}};
      check(member(vouch::verify_delegated_chain(credentials, trusted_root.keys_json(), options), "ok") == "true",
            "the fleet chain is accepted under its root");
      check(member(vouch::verify_delegated_chain(credentials, "{}", options), "ok") == "false",
            "the fleet check with no trusted root trusts nobody");
    }
  }

  // now defaults to the current time.
  {
    vouch::Agent agent = vouch::Agent::create();
    const std::string credential = agent.sign("read", "t", "https://x/y");
    vouch::VerifyOptions o;
    o.public_key_b64 = agent.public_key_b64();
    const std::string answer = vouch::verify_with_keys(credential, o);
    check(member(answer, "valid") == "true", "a fresh credential verifies with only the key given");
    check(answer == vouch::verify_with_keys(credential, agent.public_key_b64(), "", vouch::detail::iso_now(), 30, "[]", false),
          "the same answer as the earlier call at the current time");
  }

  // The three signatures, by name: Ed25519, ML-DSA-44 and SLH-DSA.
  {
    const std::string all = slurp(kVectors + "proof-set/all-suites.json");
    const std::string hybrid = slurp(kVectors + "hybrid-eddsa-mldsa44/vector.json");
    const std::string slh = slurp(kVectors + "slhdsa128-jcs-2024/vector.json");
    const std::string credential = member(all, "credential");
    const std::string now = text_of(all, "now");
    const std::string ed = text_of(member(hybrid, "ed25519"), "public_key_b64");
    const std::string ml = text_of(member(hybrid, "mldsa44"), "public_key_b64");
    const std::string slh_key = text_of(member(slh, "keys"), "publicKey_b64");
    const std::string slh_other = text_of(member(slh, "otherKeys"), "publicKey_b64");
    const std::vector<std::string> suites = suites_of(credential);
    check(suites == std::vector<std::string>{"eddsa-jcs-2022", "mldsa44-jcs-2024", "slhdsa128-jcs-2024"},
          "the vector carries Ed25519, ML-DSA-44 and SLH-DSA signatures");

    vouch::VerifyOptions o;
    o.public_key_b64 = ed;
    o.mldsa44_public_key_b64 = ml;
    o.slhdsa128_public_key_b64 = slh_key;
    o.now = now;
    const std::string three = vouch::verify_with_keys(credential, o);
    check(member(three, "valid") == "true", "all three signatures verify with their keys");
    check(three == vouch::verify_with_keys(credential, ed, ml, now, 30, "[]", false, slh_key),
          "the same answer as the earlier call with three keys");
    vouch::VerifyOptions no_slh = o;
    no_slh.slhdsa128_public_key_b64.clear();
    check(member(vouch::verify_with_keys(credential, no_slh), "proofValid") == "false",
          "an SLH-DSA signature with no key to check it is refused");
    check(vouch::verify_with_keys(credential, no_slh) == vouch::verify_with_keys(credential, ed, ml, now, 30, "[]", false),
          "the same answer as the earlier call without the SLH-DSA key");
    vouch::VerifyOptions no_ml = o;
    no_ml.mldsa44_public_key_b64.clear();
    check(member(vouch::verify_with_keys(credential, no_ml), "proofValid") == "false",
          "an ML-DSA-44 signature with no key to check it is refused");
    vouch::VerifyOptions wrong_slh = o;
    wrong_slh.slhdsa128_public_key_b64 = slh_other;
    check(member(vouch::verify_with_keys(credential, wrong_slh), "proofValid") == "false", "another SLH-DSA key is refused");
    vouch::VerifyOptions required = o;
    required.require_post_quantum = true;
    check(member(vouch::verify_with_keys(credential, required), "valid") == "true",
          "require_post_quantum accepts a credential that has post-quantum signatures");

    // attach_proof makes one signature, Ed25519, whatever keys exist.
    vouch::Agent agent = vouch::Agent::create("names.example");
    const std::string unsigned_credential = vouch::build_credential(
        "did:web:names.example", "read", "t", "https://x/y", "2026-12-01T10:00:00Z", "2026-12-01T10:05:00Z", "urn:uuid:1");
    const std::string keys = vouch::generate_slhdsa128();
    check(text_of(keys, "publicKey").size() == 44 && text_of(keys, "secretKey").size() == 88 &&
              text_of(keys, "publicKeyMultibase").rfind("u", 0) == 0,
          "generate_slhdsa128 makes a 32-byte public key and a 64-byte secret key");
    const std::string old_keys = vouch::slhdsa128_generate();
    const std::string signature = text_of(
        vouch::slhdsa128_sign("{\"secretKey\":\"" + text_of(keys, "secretKey") + "\",\"message\":\"aGVsbG8=\"}"), "signature");
    auto slh_verify = [&](const std::string& public_key) {
      return vouch::slhdsa128_verify("{\"publicKey\":\"" + public_key + "\",\"message\":\"aGVsbG8=\",\"signature\":\"" +
                                     signature + "\"}");
    };
    check(slh_verify(text_of(keys, "publicKey")) == "{\"valid\":true}", "a key pair from generate_slhdsa128 signs and verifies");
    check(slh_verify(text_of(old_keys, "publicKey")) == "{\"valid\":false}", "another SLH-DSA key refuses that signature");

    // The seed behind an identity is not readable, so sign with fresh keys.
    char* err = nullptr;
    const std::string pair = vouch::detail::take(vouch_generate_ed25519(&err), err);
    const std::string seed = text_of(pair, "seed_b64");
    const std::string pub = text_of(pair, "public_b64");
    const std::string vm = "did:web:names.example#key-1";
    const std::string created = "2026-12-01T10:00:00Z";
    const std::string one = vouch::attach_proof(unsigned_credential, seed, vm, created);
    check(suites_of(one) == std::vector<std::string>{"eddsa-jcs-2022"}, "attach_proof makes one signature, Ed25519");
    check(text_of(member(one, "proof"), "proofValue") ==
              text_of(vouch::build_proof(unsigned_credential, seed, vm, created), "proofValue"),
          "attach_proof and build_proof make the same signature");
    check(vouch::verify_proof(one, pub), "the signature verifies under its key");
    check(!vouch::verify_proof(one, agent.public_key_b64()), "the signature is refused under another key");
    vouch::VerifyOptions single;
    single.public_key_b64 = pub;
    single.now = "2026-12-01T10:01:00Z";
    check(member(vouch::verify_with_keys(one, single), "valid") == "true", "one Ed25519 signature verifies");
    vouch::VerifyOptions needs_pq = single;
    needs_pq.require_post_quantum = true;
    check(member(vouch::verify_with_keys(one, needs_pq), "proofValid") == "false",
          "require_post_quantum refuses a credential with only an Ed25519 signature");
    vouch::VerifyOptions needs_ml = single;
    needs_ml.mldsa44_public_key_b64 = ml;
    check(member(vouch::verify_with_keys(one, needs_ml), "proofValid") == "false",
          "giving the ML-DSA-44 key makes that signature required");
    vouch::VerifyOptions needs_slh = single;
    needs_slh.slhdsa128_public_key_b64 = slh_key;
    check(member(vouch::verify_with_keys(one, needs_slh), "proofValid") == "false",
          "giving the SLH-DSA key makes that signature required");

    // An earlier proof is replaced, on a one-signature credential and on a set.
    err = nullptr;
    const std::string second = vouch::detail::take(vouch_generate_ed25519(&err), err);
    const std::string again = vouch::attach_proof(one, text_of(second, "seed_b64"), vm, created);
    check(suites_of(again) == std::vector<std::string>{"eddsa-jcs-2022"}, "signing again leaves one signature");
    check(vouch::verify_proof(again, text_of(second, "public_b64")) && !vouch::verify_proof(again, pub),
          "the new signature replaces the earlier one");
    const std::string over_set = vouch::attach_proof(credential, seed, "did:web:pq.example#key-1", created);
    check(suites_of(over_set) == std::vector<std::string>{"eddsa-jcs-2022"}, "signing a proof set leaves one Ed25519 signature");
    check(threw([&] { vouch::attach_proof(unsigned_credential, "AAAA", vm, created); }), "a seed of the wrong length is refused");
    check(threw([&] { vouch::attach_proof("not json", seed, vm, created); }), "attach_proof refuses text that is not JSON");
  }

  std::printf(failures ? "FAILED\n" : "all ok\n");
  return failures ? 1 : 0;
}
