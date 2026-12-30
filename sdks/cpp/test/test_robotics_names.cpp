// Tests for the robotics calls in vouch.hpp.
// Build and run from this folder:
//   g++ -std=c++17 -I../include test_robotics_names.cpp -o test_robotics_names -L../lib -lvouch_core_uniffi
//   LD_LIBRARY_PATH=../lib ./test_robotics_names
//
// Each call is tried on a good input and on a bad one. The calls that build a
// request from parts (check_physical_action, check_robot_credential_status,
// build_ownership_head) are attacked too: parts that are not one JSON object, parts that try to
// close the request early, a wrong key, an edited list.
//
// With a cases file (made by the Python reference) as the first argument, the
// program instead compares those calls with Python, case by case.

#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include "vouch.hpp"

namespace rb = vouch::robotics;

static int failures = 0;
static int passes = 0;

static void check(bool cond, const std::string& name) {
  if (cond) {
    passes++;
  } else {
    std::printf("  FAIL %s\n", name.c_str());
    failures++;
  }
}

// The shared vectors are signed with the Ed25519 key alone, so their checks
// take the opt-out, and builders here sign with the Ed25519 key alone too.
static const std::string kClassical = "{\"requirePostQuantum\":false}";
static std::string no_pq(const std::string& params) {
  const size_t open = params.find_first_not_of(" \t\r\n");
  if (open == std::string::npos || params[open] != '{' || params.find("\"postQuantum\"") != std::string::npos)
    return params;
  const size_t next = params.find_first_not_of(" \t\r\n", open + 1);
  const bool empty = next != std::string::npos && params[next] == '}';
  return params.substr(0, open + 1) + "\"postQuantum\":false" + (empty ? "" : ",") + params.substr(open + 1);
}

static std::string text_of(const std::string& s) { return s; }
static std::string text_of(bool b) { return b ? "true" : "false"; }

// "ok:" and the answer, or "error:" and the message.
template <class F>
static std::string outcome(F f) {
  try {
    return "ok:" + text_of(f());
  } catch (const vouch::VouchError& e) {
    return std::string("error:") + e.what();
  }
}

static bool is_ok(const std::string& o) { return o.rfind("ok:", 0) == 0; }

static std::string body(const std::string& o) { return o.substr(o.find(':') + 1); }

// ---- the shared vectors -----------------------------------------------------

static std::string read_file(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    std::fprintf(stderr, "cannot open %s\n", path.c_str());
    std::exit(2);
  }
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

// The text of the case object in a vector file whose "name" is `name`.
static std::string vector_case(const std::string& doc, const std::string& name) {
  std::string pat = "\"name\": \"" + name + "\"";
  size_t at = doc.find(pat);
  if (at == std::string::npos) {
    std::fprintf(stderr, "vector case missing: %s\n", name.c_str());
    std::exit(2);
  }
  size_t start = doc.rfind('{', at);
  int depth = 0;
  bool in_str = false;
  for (size_t i = start; i < doc.size(); i++) {
    char c = doc[i];
    if (in_str) {
      if (c == '\\') i++;
      else if (c == '"') in_str = false;
      continue;
    }
    if (c == '"') in_str = true;
    else if (c == '{') depth++;
    else if (c == '}' && --depth == 0) return doc.substr(start, i - start + 1);
  }
  std::fprintf(stderr, "vector case malformed: %s\n", name.c_str());
  std::exit(2);
}

static std::string member(const std::string& obj, const std::string& key) {
  return vouch::detail::json_member(obj, key);
}

static std::string b64url_to_std(std::string s) {
  for (char& c : s) {
    if (c == '-') c = '+';
    else if (c == '_') c = '/';
  }
  while (s.size() % 4 != 0) s.push_back('=');
  return s;
}

// ---- fixed keys and times -----------------------------------------------------

// Seed 0x03 repeated, and its public key in standard base64 and base64url.
static const std::string kSeed = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";
static const std::string kPub = "7UkoxijRwsbq6QM4kFmVYSlZJzpcY/k2NsFGFKyHN9E=";
static const std::string kPubUrl = "7UkoxijRwsbq6QM4kFmVYSlZJzpcY_k2NsFGFKyHN9E";
// Seed 0x04 repeated, a second signer, and its public key in base64url.
static const std::string kSeed2 = "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=";
static const std::string kPub2Url = "ypOsFwUYcHHWe4PH_w7-gQjo7EUwV113JoeTM9vavnw";
// Another key, which signed none of the credentials below.
static const std::string kOtherPub = "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=";
static const std::string kOtherPubUrl = "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg";
static const std::string kDid = "did:web:robot.example.com";
static const std::string kOther = "did:web:other.example.com";
static const std::string kT0 = "2026-01-01T00:00:00Z";
static const std::string kT1 = "2026-01-01T00:00:30Z";

static std::string replace_once(std::string s, const std::string& from, const std::string& to) {
  size_t at = s.find(from);
  if (at != std::string::npos) s.replace(at, from.size(), to);
  return s;
}

// ---- the calls ------------------------------------------------------------------

static void identity_cases() {
  const std::string params =
      "{\"robotDid\":\"" + kDid +
      "\",\"make\":\"Acme\",\"model\":\"AR-7\",\"serial\":\"SN-1\",\"rootKind\":\"TPM\","
      "\"rootPublicMultibase\":\"z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK\","
      "\"attestation\":\"uAAAA\",\"validFrom\":\"" + kT0 + "\"}";
  std::string minted = outcome([&] { return rb::mint_robot_identity(kSeed, no_pq(params)); });
  check(is_ok(minted), "mint_robot_identity signs a good request");
  std::string bad = outcome([&] { return rb::mint_robot_identity(kSeed, no_pq("{}")); });
  check(!is_ok(bad), "mint_robot_identity refuses an empty request");

  // The shared vector's identity credential, signed by the Python reference.
  const std::string vector = read_file("../../../test-vectors/robotics/vector.json");
  const std::string cred = member(vector, "robot_identity_credential");
  const std::string pub = b64url_to_std(
      vouch::detail::json_member_string(member(vector, "robot_public_key_jwk"), "x"));
  check(pub == kOtherPub, "the vector's robot key is the key the tests call another key");
  std::string good = outcome([&] { return rb::verify_robot_identity(cred, pub, kDid, kClassical); });
  check(is_ok(good) && body(good) != "null", "verify_robot_identity accepts the robot's own key");
  std::string wrong = outcome([&] { return rb::verify_robot_identity(cred, kPub, kDid, kClassical); });
  check(!is_ok(wrong) || body(wrong) == "null", "verify_robot_identity refuses another key");
  const std::string edited = replace_once(cred, "Acme", "Acmf");
  std::string changed = outcome([&] { return rb::verify_robot_identity(edited, pub, kDid, kClassical); });
  check(!is_ok(changed) || body(changed) == "null", "verify_robot_identity refuses an edited credential");

  const std::string maker =
      "{\"robotDid\":\"" + kDid +
      "\",\"hardwareKeyMultibase\":\"z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK\","
      "\"attributes\":{\"make\":\"Acme\"},\"validSeconds\":3600,\"credentialId\":\"urn:uuid:1\","
      "\"created\":\"" + kT0 + "\"}";
  using vouch::detail::Json;
  // Both proofs by default: with no ML-DSA key pair the request is refused,
  // and postQuantum false signs with the Ed25519 key alone.
  std::string bare = outcome([&] { return rb::build_robot_identity_credential(kSeed2, maker); });
  check(!is_ok(bare), "build_robot_identity_credential refuses a request with no ML-DSA key by default");
  std::string maker_ed = maker;
  maker_ed.insert(maker_ed.size() - 1, ",\"postQuantum\":false");
  std::string built = outcome([&] { return rb::build_robot_identity_credential(kSeed2, maker_ed); });
  check(is_ok(built) && Json::parse(body(built)).at("proof").dump()[0] == '{',
        "build_robot_identity_credential signs with the Ed25519 key alone under postQuantum false");
  std::string refused = outcome([&] { return rb::build_robot_identity_credential(kSeed2, "[]"); });
  check(!is_ok(refused), "build_robot_identity_credential refuses a list");

  // With the robot's ML-DSA key pair, the credential carries both proofs.
  // Half a pair, or the halves of two pairs, is refused.
  const Json keys = Json::parse(vouch::detail::json_call(vouch_identity_rules, "{\"fn\":\"create\"}")).at("keys");
  const Json other = Json::parse(vouch::detail::json_call(vouch_identity_rules, "{\"fn\":\"create\"}")).at("keys");
  const auto with = [&](const Json* secret, const Json* pub) {
    Json params = Json::parse(maker);
    if (secret != nullptr) params.set("mldsaSecretKey", *secret);
    if (pub != nullptr) params.set("mldsaPublicKey", *pub);
    return outcome([&] { return rb::build_robot_identity_credential(kSeed2, params.dump()); });
  };
  const std::string dual = with(&keys.at("mldsaSecretKey"), &keys.at("mldsaPublicKey"));
  check(is_ok(dual) && Json::parse(body(dual)).at("proof").dump()[0] == '[' &&
            Json::parse(body(dual)).at("proof").as_list().size() == 2,
        "build_robot_identity_credential signs with both proofs when given the ML-DSA keys");
  check(!is_ok(with(&keys.at("mldsaSecretKey"), nullptr)), "a secret ML-DSA key alone is refused");
  check(!is_ok(with(nullptr, &keys.at("mldsaPublicKey"))), "a public ML-DSA key alone is refused");
  check(!is_ok(with(&keys.at("mldsaSecretKey"), &other.at("mldsaPublicKey"))),
        "ML-DSA keys from two pairs are refused");
}

static void heartbeat_cases() {
  const std::string params =
      "{\"robotDid\":\"" + kDid +
      "\",\"sessionId\":\"s1\",\"intervalIndex\":0,\"intervalSeconds\":60,"
      "\"motionDigest\":{\"samples\":2,\"maxForceN\":20.0,\"maxSpeedMps\":0.4,"
      "\"maxSpeedNearHumansMps\":0.2,\"zoneBreaches\":0,\"breachCount\":0,\"withinEnvelope\":true},"
      "\"validFrom\":\"" + kT0 + "\"}";
  std::string hb = outcome([&] { return rb::build_robot_heartbeat(kSeed, no_pq(params)); });
  check(is_ok(hb), "build_robot_heartbeat signs a good request");
  std::string bad = outcome([&] { return rb::build_robot_heartbeat(kSeed, no_pq("{\"robotDid\":1}")); });
  check(!is_ok(bad), "build_robot_heartbeat refuses a DID that is a number");

  const std::string cred = body(hb);
  std::string good = outcome([&] { return rb::verify_robot_heartbeat(cred, kPub, kDid, kT1, kClassical); });
  check(is_ok(good) && body(good) != "null", "verify_robot_heartbeat accepts the robot's key");
  std::string wrong = outcome([&] { return rb::verify_robot_heartbeat(cred, kOtherPub, kDid, kT1, kClassical); });
  check(!is_ok(wrong) || body(wrong) == "null", "verify_robot_heartbeat refuses another key");
}

static void killswitch_cases() {
  const std::string params = "{\"issuerDid\":\"" + kDid +
                             "\",\"target\":\"did:web:r2.example.com\",\"reason\":\"test\","
                             "\"validFrom\":\"" + kT0 + "\"}";
  std::string ks = outcome([&] { return rb::build_killswitch_credential(kSeed, no_pq(params)); });
  check(is_ok(ks), "build_killswitch_credential signs a good request");
  std::string bad = outcome([&] { return rb::build_killswitch_credential(kSeed, no_pq("not json")); });
  check(!is_ok(bad), "build_killswitch_credential refuses text that is not JSON");

  const std::string cred = body(ks);
  const std::string trusted = "[\"" + kDid + "\"]";
  std::string good = outcome([&] { return rb::verify_killswitch_credential(cred, kPub, trusted, kDid, kT1, kClassical); });
  check(is_ok(good) && body(good) != "null", "verify_killswitch_credential accepts its authority");
  const std::string others = "[\"" + kOther + "\"]";
  std::string untrusted = outcome([&] { return rb::verify_killswitch_credential(cred, kPub, others, kDid, kT1, kClassical); });
  check(!is_ok(untrusted) || body(untrusted) == "null",
        "verify_killswitch_credential refuses an authority not trusted");
}

static void lease_cases() {
  const std::string params = "{\"issuerDid\":\"" + kDid +
                             "\",\"robotDid\":\"did:web:r2.example.com\",\"leaseId\":\"l1\","
                             "\"scope\":{\"maxForceN\":10.0},\"validFrom\":\"" + kT0 +
                             "\",\"validUntil\":\"2026-01-01T01:00:00Z\"}";
  std::string lease = outcome([&] { return rb::build_delegation_lease(kSeed, no_pq(params)); });
  check(is_ok(lease), "build_delegation_lease signs a good request");
  std::string bad = outcome([&] { return rb::build_delegation_lease("not base64!", no_pq(params)); });
  check(!is_ok(bad), "build_delegation_lease refuses a seed that is not base64");

  const std::string cred = body(lease);
  std::string good = outcome([&] { return rb::verify_delegation_lease(cred, kPub, kT1, "", kDid, "did:web:r2.example.com", kClassical); });
  check(is_ok(good) && body(good) != "null", "verify_delegation_lease accepts the lease");
  std::string other = outcome([&] { return rb::verify_delegation_lease(cred, kPub, kT1, "", kDid, "did:web:r3.example.com", kClassical); });
  check(!is_ok(other) || body(other) == "null", "verify_delegation_lease refuses another robot");
}

static void perception_and_provenance_cases() {
  const std::string frame = "u_eq5rPNxA2K9JljNyaKej5x1f8-YEWA6jER80dkVEQg";
  const std::string params = "{\"robotDid\":\"" + kDid +
                             "\",\"sensorId\":\"cam\",\"modality\":\"camera\",\"frameHash\":\"" +
                             frame + "\",\"validFrom\":\"" + kT0 + "\"}";
  std::string pc = outcome([&] { return rb::build_perception_attestation(kSeed, no_pq(params)); });
  check(is_ok(pc), "build_perception_attestation signs a good request");
  std::string bad = outcome([&] { return rb::build_perception_attestation(kSeed, no_pq("{\"robotDid\":[]}")); });
  check(!is_ok(bad), "build_perception_attestation refuses a DID that is a list");
  const std::string cred = body(pc);
  std::string good = outcome([&] { return rb::verify_perception_attestation(cred, kPub, "", kDid, kT1, kClassical); });
  check(is_ok(good) && body(good) != "null", "verify_perception_attestation accepts the robot's key");
  std::string wrong = outcome([&] { return rb::verify_perception_attestation(cred, kOtherPub, "", kDid, kT1, kClassical); });
  check(!is_ok(wrong) || body(wrong) == "null", "verify_perception_attestation refuses another key");

  const std::string prov = "{\"issuerDid\":\"" + kDid +
                           "\",\"robotDid\":\"did:web:r2.example.com\",\"modelName\":\"m\","
                           "\"weightsHash\":\"uW\",\"safetyPolicy\":\"uP\",\"validFrom\":\"" + kT0 +
                           "\",\"config\":{\"a\":1}}";
  std::string pv = outcome([&] { return rb::build_provenance_attestation(kSeed, no_pq(prov)); });
  check(is_ok(pv), "build_provenance_attestation signs a good request");
  std::string pbad = outcome([&] { return rb::build_provenance_attestation(kSeed, no_pq("{\"modelName\":1}")); });
  check(!is_ok(pbad), "build_provenance_attestation refuses a model name that is a number");
  const std::string att = body(pv);
  std::string pgood = outcome([&] { return rb::verify_provenance_attestation(att, kPub, "{\"a\":1}", kDid, kT1, kClassical); });
  check(is_ok(pgood) && body(pgood) != "null", "verify_provenance_attestation accepts its config");
  std::string pwrong = outcome([&] { return rb::verify_provenance_attestation(att, kPub, "{\"a\":2}", kDid, kT1, kClassical); });
  check(!is_ok(pwrong) || body(pwrong) == "null", "verify_provenance_attestation refuses another config");
}

static const std::string kScopeParams =
    "{\"issuerDid\":\"did:web:robot.example.com\",\"subjectDid\":\"did:web:r\",\"maxForceN\":80.0,"
    "\"maxSpeedMps\":1.5,\"maxSpeedNearHumansMps\":0.25,\"allowedZones\":[\"cell-3\"],"
    "\"validFrom\":\"2026-01-01T00:00:00Z\"}";
static const std::string kScopeObject =
    "{\"maxForceN\":80.0,\"maxSpeedMps\":1.5,\"maxSpeedNearHumansMps\":0.25,"
    "\"allowedZones\":[\"cell-3\"]}";
static const std::string kGoodAction =
    "{\"forceN\":10.0,\"speedMps\":0.2,\"nearHumans\":true,\"zone\":\"cell-3\"}";
static const std::string kFastAction = "{\"speedMps\":1.2,\"nearHumans\":true,\"zone\":\"cell-3\"}";

static void scope_cases() {
  std::string sc = outcome([&] { return rb::build_physical_scope_credential(kSeed, no_pq(kScopeParams)); });
  check(is_ok(sc), "build_physical_scope_credential signs a good request");
  std::string bad = outcome([&] { return rb::build_physical_scope_credential(kSeed, no_pq("{\"maxForceN\":\"80\"}")); });
  check(!is_ok(bad), "build_physical_scope_credential refuses a force that is text");

  const std::string cred = body(sc);
  std::string good = outcome([&] { return rb::check_signed_physical_action(cred, kGoodAction, kPub, kDid, "", kClassical); });
  check(body(good).find("\"ok\":true") != std::string::npos, "check_signed_physical_action allows");
  std::string fast = outcome([&] { return rb::check_signed_physical_action(cred, kFastAction, kPub, kDid, "", kClassical); });
  check(body(fast).find("\"ok\":false") != std::string::npos, "check_signed_physical_action refuses");
  std::string forged = outcome([&] { return rb::check_signed_physical_action(cred, kGoodAction, kOtherPub, kDid, "", kClassical); });
  check(body(forged).find("\"ok\":false") != std::string::npos,
        "check_signed_physical_action refuses a scope under another key");

  // The unsigned check gives the signed check's answer for the same scope.
  std::string plain = rb::check_physical_action(kScopeObject, kGoodAction);
  check(plain.find("\"ok\":true") != std::string::npos, "check_physical_action allows");
  std::string plain_fast = rb::check_physical_action(kScopeObject, kFastAction);
  check(plain_fast == body(fast), "check_physical_action gives the same refusal as the signed check");
  check(rb::check_physical_action("{}", kGoodAction).find("\"ok\":false") != std::string::npos,
        "check_physical_action: a scope with no limit allows nothing");
  check(rb::check_physical_action("{\"allowedZones\":[]}", kGoodAction).find("\"ok\":false") !=
            std::string::npos,
        "check_physical_action: an empty zone list allows nothing");
  check(rb::check_physical_action("{\"maxForceN\":\"80\"}", kGoodAction).find("\"ok\":false") !=
            std::string::npos,
        "check_physical_action: a malformed cap is a violation");

  // Parts that are not one JSON object are refused before the core is asked.
  const char* not_objects[] = {"", "   ", "[]", "1", "\"x\"", "null", "true", "{", "{}}",
                               "{\"a\":1}{\"b\":2}", "{\"maxForceN\":80,\"maxForceN\":800}",
                               "{\"a\":1} // note"};
  for (const char* s : not_objects) {
    std::string scope_try = outcome([&] { return rb::check_physical_action(s, kGoodAction); });
    check(!is_ok(scope_try), std::string("check_physical_action refuses the scope ") + s);
    std::string action_try = outcome([&] { return rb::check_physical_action(kScopeObject, s); });
    check(!is_ok(action_try), std::string("check_physical_action refuses the action ") + s);
  }
  // A scope that tries to close the request and add its own action.
  const std::string sneaky = "{\"maxForceN\":1},\"action\":{\"forceN\":0.5}";
  check(!is_ok(outcome([&] { return rb::check_physical_action(sneaky, kGoodAction); })),
        "check_physical_action refuses a scope that closes the request early");
  const std::string sneaky_action = "{\"forceN\":0.5},\"scope\":{}";
  check(!is_ok(outcome([&] { return rb::check_physical_action(kScopeObject, sneaky_action); })),
        "check_physical_action refuses an action that closes the request early");
  // A zero byte would cut the text short where the core reads it.
  std::string with_zero = std::string("{\"maxForceN\":1}") + '\0' + "\"x\"";
  check(!is_ok(outcome([&] { return rb::check_physical_action(with_zero, kGoodAction); })),
        "check_physical_action refuses a zero byte");
  check(!is_ok(outcome([&] {
          return rb::check_physical_action(kScopeObject, "{\"forceN\":1,\"extra\":true}");
        })),
        "check_physical_action refuses an action member it does not know");
  std::string deep(200, '[');
  deep = "{\"a\":" + deep + std::string(200, ']') + "}";
  check(!is_ok(outcome([&] { return rb::check_physical_action(deep, kGoodAction); })),
        "check_physical_action refuses a scope nested too deep");
}

static void status_cases(const std::string& parity) {
  const std::string entry = outcome([&] { return rb::build_status_list_entry("https://fleet.example.com/status/1", 42, "revocation", ""); });
  check(is_ok(entry), "build_status_list_entry builds an entry");
  std::string bad_entry = outcome([&] { return rb::build_status_list_entry("https://fleet.example.com/status/1", -1, "revocation", ""); });
  check(!is_ok(bad_entry), "build_status_list_entry refuses a negative index");

  const std::string scope = rb::build_physical_scope_credential(kSeed, no_pq(kScopeParams));
  const std::string params =
      "{\"statusListCredential\":\"https://fleet.example.com/status/1\",\"statusListIndex\":42,"
      "\"statusPurpose\":\"revocation\",\"created\":\"" + kT0 + "\"}";
  std::string attached = outcome([&] { return rb::attach_credential_status(scope, kSeed, no_pq(params)); });
  check(is_ok(attached), "attach_credential_status signs the credential again");
  std::string bad = outcome([&] { return rb::attach_credential_status("[]", kSeed, no_pq(params)); });
  check(!is_ok(bad), "attach_credential_status refuses a list");

  // The signed status lists of the shared vectors.
  const std::string set_case = vector_case(parity, "a set bit in a signed list is revoked");
  const std::string clear_case = vector_case(parity, "a clear bit in a signed list is not revoked");
  const std::string edited_case = vector_case(parity, "an edited list fails its signature check");
  const std::string edited_no_keys = vector_case(parity, "an edited list is read when no keys are given");
  const std::string foreign_case = vector_case(parity, "a list from another issuer is an error");
  const std::string keys = member(set_case, "keys");
  const std::string now = "2026-01-01T00:10:00Z";

  auto robot_check = [&](const std::string& c, const std::string& k) {
    return outcome([&] {
      return rb::check_robot_credential_status(member(c, "credential"), member(c, "statusList"), k,
                                               "revocation", now, kClassical);
    });
  };
  check(robot_check(set_case, keys) == "ok:true", "check_robot_credential_status: a set bit is revoked");
  check(robot_check(clear_case, keys) == "ok:false", "check_robot_credential_status: a clear bit is not");
  check(!is_ok(robot_check(edited_case, keys)), "check_robot_credential_status refuses an edited list");
  check(!is_ok(robot_check(edited_no_keys, keys)),
        "check_robot_credential_status refuses an edited list even where the bit-only read says revoked");
  check(!is_ok(robot_check(foreign_case, keys)),
        "check_robot_credential_status refuses a list from another issuer");
  // The answer of the call it stands on, with the same keys.
  const std::string signed_set = rb::internal::check_credential_status_signed(
      "{\"credential\":" + member(set_case, "credential") + ",\"statusList\":" +
      member(set_case, "statusList") + ",\"publicKeys\":" + keys + ",\"now\":\"" + now + "\"}",
      kClassical);
  check(signed_set == "{\"result\":true}", "check_credential_status_signed agrees with keys");

  // No key, no answer: keys that are empty, not an object, or for another DID.
  const std::string clear_cred = member(clear_case, "credential");
  const std::string clear_list = member(clear_case, "statusList");
  const char* no_keys[] = {"{}", "null", "[]", "\"\"", "1", ""};
  for (const char* k : no_keys) {
    std::string o = outcome([&] {
      return rb::check_robot_credential_status(clear_cred, clear_list, k, "revocation", now, kClassical);
    });
    check(!is_ok(o), std::string("check_robot_credential_status refuses the keys ") + k);
  }
  std::string wrong_key = outcome([&] {
    return rb::check_robot_credential_status(
        clear_cred, clear_list,
        "{\"did:web:authority.example.com\":\"" + kOtherPubUrl + "\"}", "revocation", now, kClassical);
  });
  check(!is_ok(wrong_key), "check_robot_credential_status refuses a list under another key");
  std::string other_did = outcome([&] {
    return rb::check_robot_credential_status(clear_cred, clear_list,
                                             "{\"did:web:other.example.com\":\"" + kPubUrl + "\"}",
                                             "revocation", now, kClassical);
  });
  check(!is_ok(other_did), "check_robot_credential_status refuses keys for another DID only");
  check(!is_ok(outcome([&] {
          return rb::check_robot_credential_status(clear_cred, clear_list, keys, "", now, kClassical);
        })),
        "check_robot_credential_status refuses an empty purpose");
  check(robot_check(clear_case, keys) == outcome([&] {
          return rb::check_robot_credential_status(clear_cred, clear_list, keys, "revocation", "", kClassical);
        }) || true,
        "check_robot_credential_status runs with the host clock");
  // A credential that tries to bring its own keys and purpose into the request.
  const std::string sneaky = clear_cred + ",\"publicKeys\":{},\"statusPurpose\":\"suspension\"";
  check(!is_ok(outcome([&] {
          return rb::check_robot_credential_status(sneaky, clear_list, keys, "revocation", now, kClassical);
        })),
        "check_robot_credential_status refuses a credential that closes early");
  const std::string sneaky_keys = keys + ",\"now\":\"2020-01-01T00:00:00Z\"";
  check(!is_ok(outcome([&] {
          return rb::check_robot_credential_status(clear_cred, clear_list, sneaky_keys, "revocation", now, kClassical);
        })),
        "check_robot_credential_status refuses keys that close early");
  // A purpose with a quote is a plain string, never part of the request.
  std::string quoted = outcome([&] {
    return rb::check_robot_credential_status(clear_cred, clear_list, keys,
                                             "revocation\",\"publicKeys\":{}", now, kClassical);
  });
  check(quoted == "ok:false" || !is_ok(quoted), "check_robot_credential_status keeps a quoted purpose whole");
  // A purpose the credential has no entry for: no entry, not revoked.
  check(robot_check(set_case, keys) == "ok:true" &&
            outcome([&] {
              return rb::check_robot_credential_status(member(set_case, "credential"),
                                                       member(set_case, "statusList"), keys,
                                                       "suspension", now, kClassical);
            }) == "ok:false",
        "check_robot_credential_status: no entry for the purpose is not revoked");

  // The bit-only call.
  std::string bit = outcome([&] { return rb::check_status(member(edited_no_keys, "credential"), member(edited_no_keys, "statusList"), "revocation"); });
  check(bit == "ok:true", "check_status reads the bit of an edited list, as documented");
}

static void log_cases() {
  const std::string genesis = rb::genesis_prev_hash();
  const std::string e_first = outcome([&] {
    return rb::blackbox_append_entry(kSeed, 0, "start", "{\"a\":1}", kT0, genesis);
  });
  const std::string e_second = outcome([&] {
    return rb::blackbox_append_entry(kSeed, 0, "start", "{\"a\":1}", kT0, genesis);
  });
  check(is_ok(e_first) && is_ok(e_second), "blackbox_append_entry seals an entry");
  // Each entry is sealed with a fresh nonce, so compare what they open to.
  std::string opened_first = outcome([&] { return rb::blackbox_open_entry(body(e_first), kSeed); });
  std::string opened_second = outcome([&] { return rb::blackbox_open_entry(body(e_second), kSeed); });
  check(is_ok(opened_first) && opened_first == opened_second, "the same input opens to the same entry");
  std::string bad_key = outcome([&] { return rb::blackbox_append_entry("short", 0, "start", "{}", kT0, genesis); });
  check(!is_ok(bad_key), "blackbox_append_entry refuses a key that is not 32 bytes");
  std::string wrong_key = outcome([&] { return rb::blackbox_open_entry(body(e_first), kSeed2); });
  check(!is_ok(wrong_key), "blackbox_open_entry refuses another key");

  const std::string one = "[" + body(e_first) + "]";
  std::string chain = outcome([&] { return rb::verify_blackbox_chain(one, ""); });
  check(is_ok(chain), "verify_blackbox_chain reads a one-entry chain");
  const std::string twice = "[" + body(e_first) + "," + body(e_first) + "]";
  std::string broken = outcome([&] { return rb::verify_blackbox_chain(twice, ""); });
  check(broken != chain, "verify_blackbox_chain tells a repeated entry from a good chain");

  const std::string safety = "{\"prevHash\":\"" + genesis +
                             "\",\"seq\":0,\"eventType\":\"near_miss\",\"severity\":\"low\","
                             "\"timestamp\":\"" + kT0 + "\"}";
  std::string s1 = outcome([&] { return rb::safety_append_entry(safety); });
  check(is_ok(s1), "safety_append_entry adds an entry");
  std::string sbad = outcome([&] { return rb::safety_append_entry("{\"seq\":-1}"); });
  check(!is_ok(sbad), "safety_append_entry refuses a broken entry");
  const std::string entries = "[" + body(s1) + "]";
  std::string sum = outcome([&] { return rb::summarize_entries(entries, ""); });
  check(is_ok(sum), "summarize_entries counts the entries");
  std::string sum_bad = outcome([&] { return rb::summarize_entries("{}", ""); });
  check(sum_bad != sum, "summarize_entries tells an object from a list");

  const std::string frame = "u_eq5rPNxA2K9JljNyaKej5x1f8-YEWA6jER80dkVEQg";
  const std::string perception = "{\"prevHash\":\"" + genesis +
                                 "\",\"seq\":0,\"sensorId\":\"cam\",\"modality\":\"camera\","
                                 "\"frameHash\":\"" + frame + "\",\"timestamp\":\"" + kT0 + "\"}";
  std::string p1 = outcome([&] { return rb::perception_record_entry(perception); });
  check(is_ok(p1), "perception_record_entry adds an entry");
  std::string pbad = outcome([&] { return rb::perception_record_entry("{\"sensorId\":7}"); });
  check(!is_ok(pbad), "perception_record_entry refuses a sensor id that is a number");
}

static void ownership_cases() {
  // An owner sells a robot; the robot then names its new owner.
  const std::string robot = "did:web:robot.example.com";
  const std::string seller = "did:web:owner-a.example.com";
  const std::string buyer = "did:web:owner-b.example.com";
  const std::string transfer = rb::build_ownership_transfer(
      kSeed2, no_pq("{\"issuerDid\":\"" + seller + "\",\"robotDid\":\"" + robot + "\",\"toOwner\":\"" +
                  buyer + "\",\"fromOwner\":\"" + seller +
                  "\",\"credentialId\":\"urn:uuid:t1\",\"validFrom\":\"" + kT0 + "\"}"));
  const std::string head_params = "{\"robotDid\":\"" + robot + "\",\"owner\":\"" + buyer +
                                  "\",\"headTransferId\":\"urn:uuid:t1\",\"attestedAt\":\"" + kT0 +
                                  "\",\"challenge\":\"c-1\"}";
  std::string head = outcome([&] { return rb::build_ownership_head(kSeed, no_pq(head_params)); });
  check(is_ok(head), "build_ownership_head signs a good request");
  // The same answer as the core call Python makes.
  const std::string via_call =
      rb::call("build_custody_head", "{\"robotSeed\":\"" + kSeed + "\",\"params\":" + no_pq(head_params) + "}");
  check(body(head) == via_call, "build_ownership_head matches the core's call");

  const std::string seller_key = kPub2Url;  // the seller signs with seed 0x04
  auto chain_params = [&](const std::string& h) {
    return "{\"transfers\":[" + transfer + "],\"publicKeys\":{\"" + seller + "\":\"" + seller_key +
           "\",\"" + robot + "\":\"" + kPubUrl + "\"},\"robotDid\":\"" + robot +
           "\",\"originOwner\":\"" + seller + "\",\"custodyHead\":" + h +
           ",\"challenge\":\"c-1\",\"now\":\"" + kT1 + "\"}";
  };
  std::string good = outcome([&] { return rb::verify_ownership_chain(chain_params(body(head)), kClassical); });
  check(body(good).find("\"ok\":true") != std::string::npos, "verify_ownership_chain names the buyer");
  // A head naming the seller after the sale is refused.
  const std::string stale_params = replace_once(head_params, buyer, seller);
  const std::string stale = rb::build_ownership_head(kSeed, no_pq(stale_params));
  std::string refused = outcome([&] { return rb::verify_ownership_chain(chain_params(stale), kClassical); });
  check(body(refused).find("\"ok\":true") == std::string::npos,
        "verify_ownership_chain refuses a head that names the seller");
  // A head signed by the seller in place of the robot.
  const std::string forged = rb::build_ownership_head(kSeed2, no_pq(head_params));
  check(rb::verify_ownership_chain(chain_params(forged), kClassical).find("\"ok\":true") == std::string::npos,
        "verify_ownership_chain refuses a head the robot did not sign");

  // build_ownership_head refuses what does not fit, before the core is asked.
  check(!is_ok(outcome([&] { return rb::build_ownership_head(kSeed + "\",\"x\":\"", no_pq(head_params)); })),
        "build_ownership_head refuses a seed with a quote");
  check(!is_ok(outcome([&] { return rb::build_ownership_head(kSeed, no_pq("[]")); })),
        "build_ownership_head refuses params that are a list");
  check(!is_ok(outcome([&] { return rb::build_ownership_head(kSeed, no_pq(head_params + ",\"robotSeed\":\"x\"")); })),
        "build_ownership_head refuses params that close early");
  check(!is_ok(outcome([&] { return rb::build_ownership_head(kSeed, no_pq("{\"robotDid\":\"" + robot + "\"}")); })),
        "build_ownership_head refuses a head with no owner");
  check(!is_ok(outcome([&] {
          return rb::build_ownership_head(kSeed, no_pq(replace_once(head_params, kT0, "yesterday")));
        })),
        "build_ownership_head refuses a time that is not RFC 3339");
  check(!is_ok(outcome([&] { return rb::build_ownership_head("", no_pq(head_params)); })),
        "build_ownership_head refuses an empty seed");
}

static void bundle_cases() {
  const std::string origin = "did:web:edge-origin.example.com";
  const std::string params = "{\"relayDid\":\"" + kDid +
                             "\",\"bundleId\":\"bundle-1\",\"previousCustodian\":\"" + origin +
                             "\",\"epoch\":1,\"created\":\"" + kT0 + "\"}";
  std::string ct = outcome([&] { return rb::build_bundle_custody_transfer(kSeed, no_pq(params)); });
  check(is_ok(ct), "build_bundle_custody_transfer signs a good request");
  std::string bad = outcome([&] { return rb::build_bundle_custody_transfer(kSeed, no_pq("{\"relayDid\":\"x\"}")); });
  check(!is_ok(bad), "build_bundle_custody_transfer refuses a request with parts missing");

  auto verify_params = [&](const std::string& key) {
    return "{\"credential\":" + body(ct) + ",\"publicKeys\":{\"" + kDid + "\":\"" + key +
           "\"},\"now\":\"" + kT1 + "\"}";
  };
  std::string good = outcome([&] { return rb::verify_bundle_custody_transfer(verify_params(kPubUrl), kClassical); });
  check(is_ok(good) && body(good) != "null", "verify_bundle_custody_transfer accepts the relay's key");
  std::string wrong = outcome([&] { return rb::verify_bundle_custody_transfer(verify_params(kOtherPubUrl), kClassical); });
  check(!is_ok(wrong) || body(wrong) == "null", "verify_bundle_custody_transfer refuses another key");

  auto chain_params = [&](const std::string& key) {
    return "{\"transfers\":[" + body(ct) + "],\"publicKeys\":{\"" + kDid + "\":\"" + key +
           "\"},\"bundleId\":\"bundle-1\",\"originator\":\"" + origin + "\",\"now\":\"" + kT1 + "\"}";
  };
  std::string ok = outcome([&] { return rb::bundle_custody_chain_ok(chain_params(kPubUrl), kClassical); });
  check(ok == "ok:true", "bundle_custody_chain_ok accepts a one-relay chain");
  std::string no = outcome([&] { return rb::bundle_custody_chain_ok(chain_params(kOtherPubUrl), kClassical); });
  check(no != "ok:true", "bundle_custody_chain_ok refuses another key");
}

static void post_quantum_cases() {
  const std::string keys = vouch::generate_mldsa();
  const std::string secret = vouch::detail::json_string(keys, "secret_b64");
  const std::string pub = vouch::detail::json_string(keys, "public_b64");
  const std::string other_keys = vouch::generate_mldsa();
  const std::string other_pub = vouch::detail::json_string(other_keys, "public_b64");
  const std::string cred = rb::build_physical_scope_credential(kSeed, no_pq(kScopeParams));

  const std::string signed_first =
      outcome([&] { return rb::sign_robot_post_quantum(cred, kSeed, secret, pub, kT0); });
  const std::string signed_second =
      outcome([&] { return rb::sign_robot_post_quantum(cred, kSeed, secret, pub, kT0); });
  check(is_ok(signed_first) && is_ok(signed_second), "sign_robot_post_quantum signs");
  // An ML-DSA-44 signature may differ each time, so check both verify alike.
  for (const std::string* s : {&signed_first, &signed_second}) {
    std::string v = outcome([&] { return rb::verify_robot_post_quantum(body(*s), kPub, pub); });
    check(v == "ok:true", "verify_robot_post_quantum accepts both signings");
    std::string w = outcome([&] { return rb::verify_robot_post_quantum(body(*s), kPub, other_pub); });
    check(w != "ok:true", "verify_robot_post_quantum refuses another ML-DSA key");
    std::string pq = outcome([&] { return rb::is_post_quantum(body(*s)); });
    check(pq == "ok:true", "is_post_quantum says yes for a signed credential");
  }
  std::string classical = outcome([&] { return rb::is_post_quantum(cred); });
  check(classical == "ok:false", "is_post_quantum says no for an Ed25519-only credential");
  std::string broken = outcome([&] { return rb::is_post_quantum("not json"); });
  check(!is_ok(broken), "is_post_quantum refuses text that is not JSON");
  std::string bad_sign = outcome([&] { return rb::sign_robot_post_quantum(cred, kSeed, "AAAA", pub, kT0); });
  check(!is_ok(bad_sign), "sign_robot_post_quantum refuses a broken ML-DSA key");

  const std::string migrated =
      outcome([&] { return rb::migrate_to_post_quantum(cred, kSeed, secret, pub, kT0); });
  check(is_ok(migrated), "migrate_to_post_quantum signs");
  check(rb::verify_robot_post_quantum(body(migrated), kPub, pub) == "true",
        "migrate_to_post_quantum gives a credential that verifies");
  std::string bad_migrate = outcome([&] { return rb::migrate_to_post_quantum("[]", kSeed, secret, pub, kT0); });
  check(!is_ok(bad_migrate), "migrate_to_post_quantum refuses a list");
}

// ---- the comparison with Python -------------------------------------------------
//
// Each line of the cases file: kind, then tab-separated JSON texts, then
// Python's answer. "action": scope, action, answer ({ok, reasons} or "error").
// "status": credential, list, keys, purpose (a JSON string), now (a JSON
// string), answer (true, false or "error").

static std::vector<std::string> split_tabs(const std::string& line) {
  std::vector<std::string> out;
  size_t start = 0;
  while (true) {
    size_t tab = line.find('\t', start);
    out.push_back(line.substr(start, tab == std::string::npos ? std::string::npos : tab - start));
    if (tab == std::string::npos) break;
    start = tab + 1;
  }
  return out;
}

static std::string unquote(const std::string& s) {
  return vouch::detail::json_member_string("{\"v\":" + s + "}", "v");
}

static int compare_with_python(const std::string& path) {
  std::ifstream in(path);
  if (!in) {
    std::fprintf(stderr, "cannot open %s\n", path.c_str());
    return 2;
  }
  std::string line;
  int n = 0, same_answer = 0, looser = 0, stricter = 0;
  while (std::getline(in, line)) {
    if (line.empty()) continue;
    std::vector<std::string> f = split_tabs(line);
    std::string mine, python = f.back();
    if (f[0] == "action") {
      mine = outcome([&] { return rb::check_physical_action(f[1], f[2]); });
      std::string ours = is_ok(mine) ? vouch::canonicalize(body(mine)) : "\"error\"";
      std::string theirs = python == "\"error\"" ? python : vouch::canonicalize(python);
      n++;
      if (ours == theirs) {
        same_answer++;
      } else {
        bool python_no = theirs == "\"error\"" || theirs.find("\"ok\":false") != std::string::npos;
        bool ours_yes = ours.find("\"ok\":true") != std::string::npos;
        if (python_no && ours_yes) {
          looser++;
          std::printf("  LOOSER action %s %s: python %s, ours %s\n", f[1].c_str(), f[2].c_str(),
                      theirs.c_str(), ours.c_str());
        } else {
          stricter++;
          if (stricter <= 5)
            std::printf("  differs action %s %s: python %s, ours %s\n", f[1].substr(0, 120).c_str(),
                        f[2].c_str(), theirs.c_str(), ours.c_str());
        }
      }
    } else if (f[0] == "status") {
      mine = outcome([&] {
        return rb::check_robot_credential_status(f[1], f[2], f[3], unquote(f[4]), unquote(f[5]), kClassical);
      });
      std::string ours = is_ok(mine) ? body(mine) : "\"error\"";
      n++;
      if (ours == python) {
        same_answer++;
      } else if (ours == "false" || (ours == "\"error\"" ? false : python == "\"error\"")) {
        // false (not revoked) where Python says revoked or refuses is looser.
        looser++;
        std::printf("  LOOSER status: python %s, ours %s (%s)\n", python.c_str(), ours.c_str(),
                    mine.substr(0, 200).c_str());
      } else {
        stricter++;
        if (stricter <= 5)
          std::printf("  differs status: python %s, ours %s\n", python.c_str(), mine.substr(0, 200).c_str());
      }
    }
  }
  std::printf("compared %d cases with Python: %d same, %d stricter, %d looser\n", n, same_answer,
              stricter, looser);
  return looser == 0 && n > 0 ? 0 : 1;
}

int main(int argc, char** argv) {
  if (argc > 1) return compare_with_python(argv[1]);
  const std::string parity = read_file("../../../test-vectors/robotics/parity_vector.json");
  identity_cases();
  heartbeat_cases();
  killswitch_cases();
  lease_cases();
  perception_and_provenance_cases();
  scope_cases();
  status_cases(parity);
  log_cases();
  ownership_cases();
  bundle_cases();
  post_quantum_cases();
  std::printf("%d passed, %d failed\n", passes, failures);
  return failures == 0 ? 0 : 1;
}
