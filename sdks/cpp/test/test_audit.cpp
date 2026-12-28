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
static const std::string kSigner =
    "{\"did\":\"did:web:agent.example\",\"verificationMethod\":\"did:web:agent.example#key-1\","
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
    check(ok(trail.verify(head, kKey)), "trail matches its head");
    check(!ok(trail.verify(head, kOtherKey)), "a head is refused under another key");
    check(vouch::AuditTrail(path, head, kKey).proven_count() == 2, "head covers two entries");

    const std::string exported = document(trail.signed_export(kSigner));
    const auto verify_export = [&](const std::string& text, const std::string& key) {
      return ok(vouch::verify_export("{\"document\":" + quoted(text) + ",\"publicKey\":" +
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
    check(!ok(vouch::AuditTrail::read(path, head, kKey)), "the head shows the cut");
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
    return ok(vouch::verify_commitment("{\"commitment\":" + quoted(text) +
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
        "{\"attestation\":" + quoted(text) + ",\"publicKey\":" + quoted(kKey) +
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
    return "{\"chain\":[" + quoted(text) + "],\"context\":" +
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
  audit_trail();
  outcomes();
  capabilities();
  std::printf("%s (%d failures)\n", failures == 0 ? "PASS" : "FAIL", failures);
  return failures == 0 ? 0 : 1;
}
