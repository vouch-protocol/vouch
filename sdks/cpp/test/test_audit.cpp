// The audit trail, outcomes, history, limits on a permission and actions that
// wait, against the shared vectors and with damaged input. Run from this
// folder: make test_audit && LD_LIBRARY_PATH=../lib ./test_audit

#include <cstdio>
#include <fstream>
#include <functional>
#include <sstream>
#include <set>
#include <string>

#include "vouch_audit.hpp"

using vouch::detail::Json;

static int failures = 0;

static void check(bool cond, const std::string& name) {
  if (!cond) {
    std::printf("  FAIL %s\n", name.c_str());
    failures++;
  }
}

static bool refused(const std::function<void()>& run) {
  try {
    run();
  } catch (const std::exception&) {
    return true;
  }
  return false;
}

static const std::string kVectors = "../../../test-vectors/";

static std::string slurp(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) throw std::runtime_error("cannot read " + path);
  std::stringstream text;
  text << in.rdbuf();
  return text.str();
}

static std::string replaced(std::string text, const std::string& from, const std::string& to) {
  const size_t at = text.find(from);
  if (at == std::string::npos) throw std::runtime_error("no " + from + " to replace");
  return text.replace(at, from.size(), to);
}

static const std::string kDid = "did:web:agent.example";
static const std::string kKey = "1UIH2hlJd9z0atv+wrwudbUtWopCGE/t/cAAJPDj6No=";
// The tests that use this signer are about other rules: its records carry one
// signature, and are checked with requirePostQuantum false.
static const std::string kSigner =
    "{\"postQuantum\":false,\"did\":\"did:web:agent.example\",\"verificationMethod\":\"did:web:agent.example#key-1\","
    "\"created\":\"2026-01-01T00:00:00Z\",\"seed\":\"FRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRU=\"}";
static const std::string kOtherKey = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=";

static std::string quoted(const std::string& text) { return Json::text(text).dump(); }
static std::string document(const std::string& answer) {
  const Json got = Json::parse(answer);
  const Json& doc = got.at("document");
  return doc.is_text() ? doc.as_text() : doc.dump();
}
static bool ok(const std::string& answer) { return Json::parse(answer).at("ok").as_boolean(); }

static void history_vector() {
  const std::string folder = kVectors + "agent-history/";
  const Json vector = Json::parse(slurp(folder + "vector.json"));
  const std::map<std::string, std::string> names = {
      {"audit_trails", "auditTrails"},   {"audit_heads", "auditHeads"},
      {"audit_head_key", "auditHeadKey"}, {"flight_recorders", "flightRecorders"},
      {"vitals_dirs", "vitalsDirs"}, {"live_passes", "livePasses"},
      {"log_public_key", "logPublicKey"}};
  for (const Json& item : vector.at("cases").as_list()) {
    const std::string name = item.at("name").as_text();
    Json request = Json::object();
    request.set("did", vector.at("did"));
    // The vector's records carry one signature.
    request.set("requirePostQuantum", Json::boolean(false));
    const Json& args = item.at("args");
    for (const std::string& arg : args.names()) {
      const auto renamed = names.find(arg);
      const std::string key = renamed == names.end() ? arg : renamed->second;
      const Json& value = args.at(arg);
      if (arg != "keys" && arg != "audit_head_key" && arg != "log_public_key") {
        Json paths = Json::array();
        for (const Json& path : value.as_list()) paths.push(Json::text(folder + path.as_text()));
        request.set(key, paths);
      } else {
        request.set(key, value);
      }
    }
    std::string got = vouch::build_history(request.dump());
    for (size_t at; (at = got.find(folder)) != std::string::npos;) got.erase(at, folder.size());
    check(vouch::canonicalize(got) == vouch::canonicalize(item.at("answer").dump()),
          "history: " + name);
    const Json answer = Json::parse(got);
    Json table = Json::object();
    table.set("did", answer.at("did"));
    table.set("records", answer.at("records"));
    check(Json::parse(vouch::render_table(table.dump())).at("table").as_text() ==
              item.at("table").as_text(),
          "history table: " + name);
  }
  check(refused([] { vouch::build_history("{\"did\":\"nobody\"}"); }), "history needs a DID");
  check(refused([] { vouch::build_history("{\"did\":\"did:key:z\",\"fn\":\"open\"}"); }),
        "history takes no fn");
}

// The vector writes records as objects; the rules take their JSON text.
static Json record_text(const std::string& name, const Json& value) {
  const std::set<std::string> records = {"executeCredential", "intentCredential", "escrowReceipt",
                                         "logReceipt", "credential"};
  const auto text = [](const Json& v) {
    return v.is_null() || v.is_text() ? v : Json::text(v.dump());
  };
  if (records.count(name)) return text(value);
  if ((name == "vetoes" || name == "otherIntents") && !value.is_null()) {
    Json out = Json::array();
    for (const Json& item : value.as_list()) out.push(text(item));
    return out;
  }
  return value;
}

static void deliberation_and_justification_vectors() {
  const Json deliberation = Json::parse(slurp(kVectors + "deliberation/vector.json"));
  for (const Json& item : deliberation.at("cases").as_list()) {
    const Json& given = item.at("request");
    Json params = Json::object();
    for (const std::string& name : given.names()) {
      if (name != "fn") params.set(name, record_text(name, given.at(name)));
    }
    std::string reason = "<refused to run>";
    try {
      const Json got = Json::parse(vouch::check_execution(params.dump()));
      reason = got.at("reason").is_null() ? "" : got.at("reason").as_text();
    } catch (const vouch::VouchError&) {
    }
    const Json& expected = item.at("expected");
    check(expected.is_null() ? reason.empty() : reason == expected.as_text(),
          "deliberation: " + item.at("name").as_text() + " got " + reason);
  }

  const Json justification = Json::parse(slurp(kVectors + "justification/vector.json"));
  for (const Json& item : justification.at("verify").as_list()) {
    Json params = Json::object();
    params.set("justification", Json::text(item.at("justification").dump()));
    params.set("credential", Json::text(item.at("credential").dump()));
    params.set("publicKey", justification.at("public_key_b64"));
    params.set("mldsaPublicKey", justification.at("mldsa_public_multikey"));
    const Json* records = item.find("records");
    if (records != nullptr && !records->is_null()) {
      Json artifacts = Json::object();
      for (const std::string& ref : records->names()) {
        const Json& record = records->at(ref);
        Json form = record;
        if (!record.is_null()) {
          form = Json::object();
          form.set(record.is_text() ? "text" : "json", record);
        }
        artifacts.set(ref, form);
      }
      params.set("artifacts", artifacts);
    }
    std::string reason = "<refused to run>";
    try {
      Json got = Json::parse(vouch::verify_justification(params.dump()));
      reason = got.find("ask") != nullptr ? "<ask>"
               : got.at("reason").is_null() ? ""
                                            : got.at("reason").as_text();
    } catch (const vouch::VouchError&) {
    }
    const Json& expected = item.at("expected_reason");
    check(expected.is_null() ? reason.empty() : reason == expected.as_text(),
          "justification: " + item.at("name").as_text() + " got " + reason);
  }
}

// The event-triggered intent recheck, each record with its two proofs.
static void intent_recheck_vector() {
  const Json vector = Json::parse(slurp(kVectors + "intent-recheck/vector.json"));
  const auto base64_of_hex = [](const std::string& hex) {
    std::vector<uint8_t> raw;
    for (size_t i = 0; i + 1 < hex.size(); i += 2)
      raw.push_back(static_cast<uint8_t>(std::stoi(hex.substr(i, 2), nullptr, 16)));
    return vouch::detail::base64_encode(raw);
  };
  const std::string agent = base64_of_hex(vector.at("public_key_hex").as_text());
  const std::string escrow = base64_of_hex(vector.at("escrow_public_key_hex").as_text());
  for (const Json& item : vector.at("cases").as_list()) {
    const std::string name = item.at("name").as_text();
    const int tier = static_cast<int>(item.at("tier").as_number());
    Json recheck = Json::object();
    recheck.set("fn", Json::text("recheckIntentFreshness"));
    recheck.set("credential", item.at("credential"));
    recheck.set("tier", item.at("tier"));
    recheck.set("lastPulse", item.at("last_pulse"));
    recheck.set("now", item.at("now"));
    recheck.set("clockSkewSeconds", Json::parse("30"));
    recheck.set("escrowPublicKey", Json::text(escrow));
    recheck.set("escrowMldsaPublicKey", vector.at("escrow_mldsa_public_key"));
    // The vector's ages are the reference ones, opted into.
    if (tier == 3 || tier == 4) {
      recheck.set("requirement", Json::parse(vouch::reasoning_rules(
                                     "{\"fn\":\"referenceRequirement\",\"tier\":" +
                                     std::to_string(tier) + "}")));
    }
    const Json fresh = Json::parse(vouch::reasoning_rules(recheck.dump()));
    check(fresh.at("reason").dump() == item.at("expected_reason").dump(), "recheck: " + name);

    Json params = Json::object();
    params.set("credential", item.at("credential"));
    params.set("publicKey", Json::text(agent));
    params.set("escrowPublicKey", Json::text(escrow));
    params.set("mldsaPublicKey", vector.at("mldsa_public_key"));
    params.set("escrowMldsaPublicKey", vector.at("escrow_mldsa_public_key"));
    params.set("requireEscrow", Json::boolean(false));
    params.set("now", item.at("now"));
    params.set("clockSkewSeconds", Json::parse("30"));
    const Json got = Json::parse(vouch::check_reasoned_action(params.dump()));
    check(got.at("reason").dump() == item.at("expected_check_reason").dump(),
          "recheck, checked: " + name);
  }
}

// Whether a signed record's "proof" is a list of proofs.
static bool is_proof_set(const std::string& record) {
  return !refused([&] { Json::parse(record).at("proof").as_list(); });
}

// Reasoned actions and escrow receipts carry two proofs, Ed25519 and
// ML-DSA-44, unless the caller opts out on both sides.
static void reasoned_records_need_both_proofs() {
  const Json vector = Json::parse(slurp(kVectors + "justification/vector.json"));
  const Json& first = vector.at("sign").as_list()[0];
  const auto text_of = [&vector](const char* name) { return vector.at(name).as_text(); };
  const auto with_keys = [&](Json request) {
    request.set("mldsaSecretKey", vector.at("mldsa_secret_key_b64"));
    request.set("mldsaPublicKey", vector.at("mldsa_public_key_b64"));
    return request;
  };
  const auto classical = [](Json request) {
    request.set("postQuantum", Json::boolean(false));
    return request;
  };
  const auto lacks_key = [](const std::function<void()>& run) {
    try {
      run();
    } catch (const vouch::VouchError& e) {
      return std::string(e.what()).find("holds no post-quantum key") != std::string::npos;
    }
    return false;
  };
  // The Ed25519 proof of a record with two, as someone who strips one leaves it.
  const auto stripped = [](const std::string& record) {
    Json out = Json::parse(record);
    out.set("proof", Json(out.at("proof").as_list()[0]));
    return out.dump();
  };

  Json action = Json::object();
  action.set("seed", vector.at("seed_b64"));
  action.set("issuerDid", vector.at("did"));
  action.set("verificationMethod", vector.at("verification_method"));
  action.set("intent", first.at("intent"));
  action.set("justification", first.at("justification"));
  action.set("validFrom", vector.at("signed_at"));
  action.set("credentialId", Json::text("urn:uuid:1"));
  check(lacks_key([&] { vouch::sign_reasoned_action(action.dump()); }),
        "signReasonedAction needs an ML-DSA key");
  Json half = action;
  half.set("mldsaPublicKey", vector.at("mldsa_public_key_b64"));
  check(refused([&] { vouch::sign_reasoned_action(half.dump()); }), "half an ML-DSA key");
  const std::string both = vouch::sign_reasoned_action(with_keys(action).dump());
  check(Json::parse(both).at("proof").as_list().size() == 2, "a reasoned action has two proofs");
  const std::string one = vouch::sign_reasoned_action(classical(action).dump());
  check(!is_proof_set(one), "postQuantum false signs one proof");

  const auto reason = [&](const std::string& credential, bool known, bool required) {
    Json params = Json::object();
    params.set("credential", Json::parse(credential));
    params.set("publicKey", vector.at("public_key_b64"));
    params.set("requireEscrow", Json::boolean(false));
    if (known) params.set("mldsaPublicKey", vector.at("mldsa_public_multikey"));
    if (!required) params.set("requirePostQuantum", Json::boolean(false));
    const Json got = Json::parse(vouch::check_reasoned_action(params.dump()));
    return got.at("reason").is_null() ? std::string() : got.at("reason").as_text();
  };
  check(reason(both, true, true).empty(), "both proofs are accepted");
  for (const std::string& alone : {one, stripped(both)}) {
    check(reason(alone, false, true) == "invalid_proof", "Ed25519 alone is refused by default");
    check(reason(alone, false, false).empty(), "Ed25519 alone when the caller allows it");
    check(reason(alone, true, false) == "invalid_proof",
          "Ed25519 alone is refused when the ML-DSA key is known");
  }
  check(reason(both, false, false) == "invalid_proof", "a proof set needs the ML-DSA key");

  Json shown = Json::object();
  shown.set("justification", Json::text(first.at("justification").dump()));
  shown.set("credential", Json::text(stripped(both)));
  shown.set("publicKey", vector.at("public_key_b64"));
  const auto why = [&] {
    const Json got = Json::parse(vouch::verify_justification(shown.dump()));
    return got.find("reason") && !got.at("reason").is_null() ? got.at("reason").as_text()
                                                             : std::string();
  };
  check(why() == "invalid_proof", "verify_justification refuses Ed25519 alone by default");
  shown.set("requirePostQuantum", Json::boolean(false));
  check(why() != "invalid_proof", "verify_justification when the caller allows Ed25519 alone");
  shown.set("mldsaPublicKey", vector.at("mldsa_public_multikey"));
  check(why() == "invalid_proof", "verify_justification with the ML-DSA key known");

  Json reseal = Json::object();
  reseal.set("fn", Json::text("resealIntent"));
  reseal.set("seed", vector.at("seed_b64"));
  reseal.set("issuerDid", vector.at("did"));
  reseal.set("verificationMethod", vector.at("verification_method"));
  reseal.set("intent", first.at("intent"));
  reseal.set("anchors", first.at("justification").at("evidenceAnchors"));
  reseal.set("now", vector.at("signed_at"));
  reseal.set("credentialId", Json::text("urn:uuid:2"));
  check(lacks_key([&] { vouch::reasoning_rules(reseal.dump()); }),
        "resealIntent needs an ML-DSA key");
  check(is_proof_set(vouch::reasoning_rules(with_keys(reseal).dump())),
        "resealIntent signs two proofs");
  check(!is_proof_set(vouch::reasoning_rules(classical(reseal).dump())),
        "resealIntent with postQuantum false");

  // The vector's keys stand in for the escrow's.
  Json receipt = Json::object();
  receipt.set("fn", Json::text("buildEscrowReceipt"));
  receipt.set("escrowSeed", vector.at("seed_b64"));
  receipt.set("escrowDid", vector.at("did"));
  receipt.set("escrowVerificationMethod", vector.at("verification_method"));
  receipt.set("agentDid", vector.at("did"));
  receipt.set("committedDigest", first.at("expected_digest"));
  receipt.set("depositedAt", vector.at("signed_at"));
  receipt.set("credentialId", Json::text("urn:uuid:3"));
  check(lacks_key([&] { vouch::reasoning_rules(receipt.dump()); }),
        "buildEscrowReceipt needs an ML-DSA key");
  const std::string full = vouch::reasoning_rules(with_keys(receipt).dump());
  const auto valid = [&](const std::string& signed_receipt, bool known, bool required) {
    Json params = Json::object();
    params.set("fn", Json::text("verifyEscrowReceipt"));
    params.set("receipt", Json::parse(signed_receipt));
    params.set("escrowPublicKey", vector.at("public_key_b64"));
    if (known) params.set("escrowMldsaPublicKey", vector.at("mldsa_public_multikey"));
    if (!required) params.set("requirePostQuantum", Json::boolean(false));
    return Json::parse(vouch::reasoning_rules(params.dump())).at("valid").as_boolean();
  };
  check(valid(full, true, true), "a receipt with both proofs is valid");
  for (const std::string& alone :
       {vouch::reasoning_rules(classical(receipt).dump()), stripped(full)}) {
    check(!valid(alone, false, true), "an Ed25519 receipt is refused by default");
    check(valid(alone, false, false), "an Ed25519 receipt when the caller allows it");
    check(!valid(alone, true, false), "an Ed25519 receipt with the ML-DSA key known");
  }
  check(!text_of("mldsa_public_multikey").empty() && text_of("mldsa_public_multikey")[0] == 'u',
        "the ML-DSA key is a u Multikey");
}

static void audit_trail() {
  const std::string path = "audit-test.jsonl";
  std::remove(path.c_str());
  {
    vouch::AuditTrail trail(path);
    const Json vector = Json::parse(slurp(kVectors + "audit-trail/vectors.json"));
    for (const Json& entry : vector.at("entries").as_list()) {
      const Json got = Json::parse(trail.append(
          entry.at("action").as_text(), entry.at("actor").as_text(),
          entry.at("resource").as_text(),
          entry.find("decision") ? entry.at("decision").as_text() : "", "",
          entry.at("timestamp").as_text()));
      check(got.at("entryHash").as_text() == entry.at("entry_hash").as_text(),
            "audit trail hash matches the vector");
    }
    const std::string before = slurp(path);
    for (const char* big : {"{\"n\":1e20}", "{\"n\":18446744073709551616}", "{\"a\":1,\"a\":2}",
                            "[1]", "{},\"actor\":\"x\""}) {
      check(refused([&] { trail.append("x", "", "", "", big); }),
            std::string("audit trail refuses metadata ") + big);
    }
    check(slurp(path) == before, "a refused entry writes nothing");

    const std::string head = document(trail.signed_head(kSigner));
    check(ok(trail.verify(head, kKey, "", false)), "trail matches its head");
    check(!ok(trail.verify(head, kOtherKey, "", false)), "a head is refused under another key");
    check(vouch::AuditTrail(path, head, kKey, "", false).proven_count() == 2, "head covers two entries");

    const std::string exported = document(trail.signed_export(kSigner));
    const auto verify_export = [&](const std::string& text, const std::string& key) {
      return ok(vouch::verify_export("{\"requirePostQuantum\":false,\"document\":" + quoted(text) + ",\"publicKey\":" +
                                     quoted(key) + "}"));
    };
    check(verify_export(exported, kKey), "export verifies");
    check(!verify_export(exported, kOtherKey), "export refused under another key");
    check(!verify_export(replaced(exported, "read_file", "rm_file"), kKey),
          "changed export refused");

    const std::string whole = slurp(path);
    std::ofstream(path, std::ios::binary) << replaced(whole, "read_file", "rm_file");
    check(!ok(vouch::AuditTrail::read(path)), "a changed line shows");
    check(refused([&] { vouch::AuditTrail broken(path); }), "a changed trail does not open");
    std::ofstream(path, std::ios::binary) << whole.substr(0, whole.find('\n') + 1);
    check(ok(vouch::AuditTrail::read(path)), "a cut chain is still a chain");
    check(!ok(vouch::AuditTrail::read(path, head, kKey, "", false)), "the head shows the cut");
  }
  std::remove(path.c_str());
}

static void outcomes() {
  const std::string commit = vouch::commit_outcome(
      "{\"signer\":" + kSigner +
      ",\"claim\":{\"price\":10},\"settlement\":{\"method\":\"oracle\","
      "\"resolutionCriteria\":\"close\"}}");
  const std::string commitment = document(commit);
  const std::string secret = Json::parse(commit).at("secret").as_text();
  const auto holds = [&](const std::string& text, const std::string& key) {
    return ok(vouch::verify_commitment("{\"requirePostQuantum\":false,\"commitment\":" + quoted(text) +
                                       ",\"publicKey\":" + quoted(key) + "}"));
  };
  check(holds(commitment, kKey), "commitment verifies");
  check(!holds(commitment, kOtherKey), "commitment refused under another key");
  check(!holds(replaced(commitment, "oracle", "friend"), kKey), "changed commitment refused");

  const std::string attest = vouch::attest_outcome(
      "{\"signer\":" + kSigner + ",\"commitment\":" + quoted(commitment) +
      ",\"outcome\":{\"price\":11},\"secret\":" + quoted(secret) + "}");
  const auto attested = [&](const std::string& text) {
    return ok(vouch::verify_attestation(
        "{\"requirePostQuantum\":false,\"attestation\":" + quoted(text) + ",\"publicKey\":" + quoted(kKey) +
        ",\"commitment\":" + quoted(commitment) + ",\"committerPublicKey\":" + quoted(kKey) + "}"));
  };
  check(attested(document(attest)), "attestation verifies");
  check(!attested(replaced(document(attest), "11", "12")), "changed attestation refused");
  check(refused([&] {
          vouch::attest_outcome("{\"signer\":" + kSigner + ",\"commitment\":" + quoted(commitment) +
                                ",\"outcome\":{},\"claim\":{\"price\":99}}");
        }),
        "a claim that was not committed is not attested");
}

static void capabilities() {
  const std::string link = document(vouch::build_capability(
      "{\"signer\":" + kSigner + ",\"to\":\"did:web:helper.example\",\"attenuation\":" +
      quoted("{\"action\":[\"pay\"]}") + ",\"caveats\":[" +
      quoted("{\"id\":\"c1\",\"type\":\"value_ceiling\",\"params\":{\"field\":\"amount\",\"max\":100}}") +
      "],\"validFrom\":\"2026-01-01T00:00:00Z\",\"now\":\"2026-01-01T00:00:00Z\"}"));
  const auto ask = [&](const std::string& text, const char* amount) {
    return "{\"requirePostQuantum\":false,\"chain\":[" + quoted(text) + "],\"context\":" +
           quoted(std::string("{\"action\":\"pay\",\"amount\":") + amount + "}") +
           ",\"rootIssuer\":" + quoted(kDid) + ",\"now\":\"2026-01-01T00:10:00Z\"}";
  };
  const auto key = [](const std::string&) {
    return std::string("z6MktojHN9D8obak7C9wjpTzCRrdE5zC6cxt5ANUFnQskgbs");
  };
  const auto verdict = [](const std::string& answer) {
    const Json got = Json::parse(answer);
    return got.at("reason").is_null() ? std::string() : got.at("reason").as_text();
  };
  check(ok(vouch::verify_capability(ask(link, "50"), key)), "a limited permission allows");
  check(!ok(vouch::verify_capability(ask(link, "101"), key)), "over the limit is refused");
  check(!ok(vouch::verify_capability(ask(link, "50"))), "no key for the issuer refuses");
  check(!ok(vouch::verify_capability(ask(replaced(link, "helper.example", "thief.example"), "50"), key)),
        "a changed link breaks the signature");
  check(verdict(vouch::verify_capability(ask(link, "50"), key,
                                         [](const std::string&) { return true; })) ==
            "capability_revoked",
        "a revoked link is refused");
  check(!ok(vouch::verify_capability(ask(link, "50"), key,
                                     [](const std::string&) -> bool {
                                       throw std::runtime_error("down");
                                     })),
        "a lookup that fails refuses");
}

int main() {
  history_vector();
  deliberation_and_justification_vectors();
  intent_recheck_vector();
  reasoned_records_need_both_proofs();
  audit_trail();
  outcomes();
  capabilities();
  std::printf("%s (%d failures)\n", failures == 0 ? "PASS" : "FAIL", failures);
  return failures == 0 ? 0 : 1;
}
