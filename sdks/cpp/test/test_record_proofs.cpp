// Signed records carry two signatures, Ed25519 and ML-DSA, and a check asks
// for both. Plays test-vectors/record-proofs through the public functions, and
// reads the records of 5.0.0. Run from this folder:
// make test_record_proofs && LD_LIBRARY_PATH=../lib ./test_record_proofs

#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <unistd.h>

#include "vouch_governor.hpp"
#include "vouch_media.hpp"
#include "vouch_reputation.hpp"

using vouch::detail::Json;
namespace fs = std::filesystem;
namespace rep = vouch::reputation;
namespace gov = vouch::governor;
using Maybe = std::optional<std::string>;

static int failures = 0;
#define CHECK(what)                                                          \
  do {                                                                       \
    if (!(what)) {                                                           \
      std::cerr << "FAIL " << __FILE__ << ":" << __LINE__ << ": " #what "\n"; \
      failures++;                                                            \
    }                                                                        \
  } while (0)

static const std::string kAgent = "did:web:agent.example";
static fs::path vectors;
static fs::path scratch;

static std::string slurp(const fs::path& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) throw std::runtime_error("cannot read " + path.string());
  std::stringstream text;
  text << in.rdbuf();
  return text.str();
}

static std::string key_of(const vouch::AgentIdentity& who) { return who.did().substr(8); }
static std::string mldsa_of(const vouch::AgentIdentity& who) {
  return vouch::multikey::encode_mldsa_public(vouch::detail::base64_bytes(who.mldsa_public_key_b64()));
}

static size_t proofs(const std::string& record) {
  const Json proof = Json::parse(record).at("proof");
  return proof.dump()[0] == '[' ? proof.as_list().size() : 1;
}

// The record with its first proof alone, and with the second proof's value
// changed.
static std::string one_proof(const std::string& record) {
  Json out = Json::parse(record);
  const Json first = out.at("proof").as_list()[0];
  out.set("proof", first);
  return out.dump();
}
static std::string second_changed(const std::string& record) {
  Json out = Json::parse(record);
  Json first = out.at("proof").as_list()[0], second = out.at("proof").as_list()[1];
  std::string value = second.at("proofValue").as_text();
  value[10] = value[10] == 'A' ? 'B' : 'A';
  second.set("proofValue", Json::text(value));
  Json both = Json::array();
  both.push(first);
  both.push(second);
  out.set("proof", both);
  return out.dump();
}

// Whether check(record, ML-DSA key, both) is a yes. A thrown refusal is a no.
using Check = std::function<bool(const std::string&, const Maybe&, bool)>;

static void needs_both(int line, const std::string& record, const std::string& mldsa, const Check& check) {
  const auto yes = [&](const std::string& text, const Maybe& key) {
    try {
      return check(text, key, true);
    } catch (const vouch::VouchError&) {
      return false;
    }
  };
  const std::string other = mldsa_of(vouch::AgentIdentity::create());
  if (proofs(record) != 2 || !yes(record, mldsa) || yes(one_proof(record), mldsa) ||
      yes(second_changed(record), mldsa) || yes(record, std::nullopt) || yes(record, other)) {
    std::cerr << "FAIL needs_both, line " << line << "\n";
    failures++;
  }
}

// An identity with its Ed25519 key alone, and one whose key is held elsewhere,
// are both refused, and told what to do.
static void refuses_to_sign(int line, const std::function<void(const vouch::AgentIdentity&)>& sign) {
  const vouch::AgentIdentity plain = vouch::AgentIdentity::create("", 300, "");
  const vouch::AgentIdentity held = vouch::AgentIdentity::from_backend(
      "did:web:held.example", key_of(vouch::AgentIdentity::create()),
      [](const std::string&) -> std::string { throw std::runtime_error("signed"); });
  for (const vouch::AgentIdentity* who : {&plain, &held}) {
    std::string said;
    try {
      sign(*who);
    } catch (const vouch::VouchError& e) {
      said = e.what();
    }
    const char* fix = who == &plain ? "--add-post-quantum-key" : "held elsewhere";
    if (said.find(fix) == std::string::npos || said.find("post_quantum = false") == std::string::npos) {
      std::cerr << "FAIL refuses_to_sign, line " << line << ": " << said << "\n";
      failures++;
    }
  }
}

static std::string params(std::initializer_list<std::pair<const char*, std::string>> members) {
  Json out = Json::object();
  for (const auto& [name, value] : members) out.set(name, Json::text(value));
  return out.dump();
}

static vouch::BudgetVerdict spend_check(const std::string& credential, const std::string& key,
                                        const std::string& agent, const Maybe& mldsa, bool both) {
  vouch::BudgetVerifier verifier(credential, key, agent);
  verifier.store(std::make_shared<vouch::MemoryLimitStore>()).require_post_quantum(both);
  if (mldsa) verifier.mldsa_public_key(*mldsa);
  return verifier.check_payment({"5", "USD"});
}

static void budgets() {
  const vouch::AgentIdentity boss = vouch::AgentIdentity::create();
  vouch::NewBudget budget(kAgent, "USD");
  budget.daily = "100";
  const std::string signed_budget = vouch::build_budget_credential(boss, budget);
  needs_both(__LINE__, signed_budget, mldsa_of(boss), [&](const std::string& r, const Maybe& m, bool b) {
    return spend_check(r, key_of(boss), kAgent, m, b).allowed;
  });
  needs_both(__LINE__, signed_budget, mldsa_of(boss), [&](const std::string& r, const Maybe& m, bool b) {
    return vouch::verify_mandate_within_budget(r, params({{"amount", "5"}, {"currency", "USD"}}), key_of(boss), kAgent,
                                               std::nullopt, std::nullopt, m, b)
        .allowed;
  });
  refuses_to_sign(__LINE__, [&](const vouch::AgentIdentity& who) { vouch::build_budget_credential(who, budget); });
  budget.post_quantum = false;
  const std::string one = vouch::build_budget_credential(boss, budget);
  CHECK(proofs(one) == 1);
  CHECK(spend_check(one, key_of(boss), kAgent, std::nullopt, false).allowed);
  CHECK(!spend_check(one, key_of(boss), kAgent, mldsa_of(boss), true).allowed);
}

static void reputation_records() {
  const vouch::AgentIdentity bank = vouch::AgentIdentity::create();
  const std::string key = key_of(bank), second = mldsa_of(bank);
  const std::string state = params({{"agent", kAgent}, {"interactionId", "i-1"}, {"action", "pay"},
                                    {"result", "success"}});
  const std::string penalty = params({{"agent", kAgent}, {"interactionId", "i-2"}, {"penaltyKind", "sla_breach"}});
  Json asked = Json::parse(params({{"agent", kAgent}}));
  asked.set("score", Json::parse("{\"version\":\"1\",\"composite\":72,\"dimensions\":{}}"));
  const std::string snapshot_params = asked.dump();
  asked.set("predicates", Json::parse("[{\"path\":\"composite\",\"op\":\">=\",\"value\":70}]"));
  const std::string proof_params = asked.dump();

  const std::string receipt = rep::build_state_receipt(bank, state);
  needs_both(__LINE__, receipt, second, [&](const std::string& r, const Maybe& m, bool b) {
    return rep::verify_state_receipt(r, key, m, b).allowed;
  });
  needs_both(__LINE__, rep::build_penalty_receipt(bank, penalty), second,
             [&](const std::string& r, const Maybe& m, bool b) {
               return rep::verify_penalty_receipt(r, key, m, b).allowed;
             });
  const std::string dispute = rep::build_dispute(bank, receipt, "not so");
  needs_both(__LINE__, dispute, second, [&](const std::string& r, const Maybe& m, bool b) {
    return rep::verify_dispute(r, key, m, b).allowed;
  });
  const std::string resolution = rep::build_dispute_resolution(bank, dispute, true);
  needs_both(__LINE__, resolution, second, [&](const std::string& r, const Maybe& m, bool b) {
    return rep::verify_dispute_resolution(r, key, m, b).allowed;
  });
  const std::string snapshot = rep::build_reputation_credential(bank, snapshot_params);
  needs_both(__LINE__, snapshot, second, [&](const std::string& r, const Maybe& m, bool b) {
    return rep::verify_reputation_credential(r, key, std::nullopt, std::nullopt, m, b).allowed;
  });
  needs_both(__LINE__, snapshot, second, [&](const std::string& r, const Maybe& m, bool b) {
    return rep::evaluate_reputation(r, key, rep::ReputationPolicy(), kAgent, std::nullopt, m, b).allowed;
  });
  needs_both(__LINE__, rep::build_reputation_proof(bank, proof_params), second,
             [&](const std::string& r, const Maybe& m, bool b) {
               return rep::verify_reputation_proof(r, key, std::nullopt, std::nullopt, std::nullopt, std::nullopt, m, b)
                   .allowed;
             });

  const rep::ReputationLedger::KeyOf keys = [&](const std::string&) { return Maybe(key); };
  const rep::ReputationLedger::KeyOf mldsa_keys = [&](const std::string&) { return Maybe(second); };
  const auto refused = [](const std::function<void()>& run) {
    try {
      run();
    } catch (const vouch::VouchError&) {
      return true;
    }
    return false;
  };
  CHECK(refused([&] { rep::ReputationLedger(keys).append(receipt); }));
  CHECK(refused([&] { rep::ReputationLedger(keys, mldsa_keys).append(one_proof(receipt)); }));
  CHECK(refused([&] { rep::ReputationLedger(keys, mldsa_keys).append(second_changed(receipt)); }));
  rep::ReputationLedger ledger(keys, mldsa_keys);
  CHECK(ledger.append(receipt));
  CHECK(ledger.count(kAgent) == 1);
  CHECK(proofs(ledger.snapshot(bank, kAgent)) == 2);
  CHECK(refused([&] { ledger.apply_resolution(resolution, key); }));
  CHECK(ledger.apply_resolution(resolution, key, second));
  CHECK(proofs(ledger.snapshot(bank, kAgent, std::nullopt, std::nullopt, false)) == 1);

  refuses_to_sign(__LINE__, [&](const vouch::AgentIdentity& who) { rep::build_state_receipt(who, state); });
  refuses_to_sign(__LINE__, [&](const vouch::AgentIdentity& who) { rep::build_penalty_receipt(who, penalty); });
  refuses_to_sign(__LINE__, [&](const vouch::AgentIdentity& who) { rep::build_dispute(who, receipt, "not so"); });
  refuses_to_sign(__LINE__,
                  [&](const vouch::AgentIdentity& who) { rep::build_dispute_resolution(who, dispute, true); });
  refuses_to_sign(__LINE__,
                  [&](const vouch::AgentIdentity& who) { rep::build_reputation_credential(who, snapshot_params); });
  refuses_to_sign(__LINE__,
                  [&](const vouch::AgentIdentity& who) { rep::build_reputation_proof(who, proof_params); });
  refuses_to_sign(__LINE__, [&](const vouch::AgentIdentity& who) { ledger.snapshot(who, kAgent); });
  CHECK(proofs(rep::build_state_receipt(bank, state, std::nullopt, false)) == 1);
}

static void governor_records() {
  const vouch::AgentIdentity governor = vouch::AgentIdentity::create();
  const std::string anchors =
      "[" +
      vouch::reasoning_rules("{\"fn\":\"evidenceAnchor\",\"claim\":\"asked\",\"reference\":\"urn:msg:1\","
                             "\"evidence\":{\"text\":\"hi\"},\"anchorType\":\"record\"}") +
      "]";
  const std::string hello = "\"hello\"";
  refuses_to_sign(__LINE__, [&](const vouch::AgentIdentity& who) { gov::sign_owner_request(who, hello, kAgent, 60); });
  refuses_to_sign(__LINE__,
                  [&](const vouch::AgentIdentity& who) { gov::peer_grant(who, kAgent, {"data"}, kAgent, 60); });
  refuses_to_sign(__LINE__, [&](const vouch::AgentIdentity& who) {
    gov::sign_peer_message(who, hello, "data", kAgent, anchors, std::nullopt, 60);
  });
  CHECK(proofs(gov::sign_owner_request(governor, hello, kAgent, 60)) == 2);
  CHECK(proofs(gov::sign_owner_request(governor, hello, kAgent, 60, std::nullopt, false)) == 1);
  refuses_to_sign(__LINE__, [&](const vouch::AgentIdentity& who) { gov::end_worker_authority(who, kAgent, 0); });

  const auto record = [](const std::string& did) {
    Json asked = Json::parse(params({{"requestId", "request-1"}, {"governor", did}, {"verdict", "deny"}}));
    asked.set("assignment", Json::parse("{\"spans\":[],\"denied\":[]}"));
    asked.set("reasons", Json::parse("[\"not_asked_for\"]"));
    return gov::build_decision_record(asked.dump());
  };
  needs_both(__LINE__, gov::sign_decision_record(record(governor.did()), governor), mldsa_of(governor),
             [&](const std::string& r, const Maybe& m, bool b) {
               return gov::verify_decision_record(r, governor.did(), std::nullopt, m, b).ok;
             });
  refuses_to_sign(__LINE__,
                  [&](const vouch::AgentIdentity& who) { gov::sign_decision_record(record(who.did()), who); });
  const std::string one = gov::sign_decision_record(record(governor.did()), governor, false);
  CHECK(proofs(one) == 1);
  CHECK(gov::verify_decision_record(one, governor.did(), std::nullopt, std::nullopt, false).ok);
}

static std::string pins(const std::string& did, const Maybe& ed25519, const Maybe& mldsa) {
  Json out = Json::object();
  Json& pin = out.set(did, Json::object());
  pin.set("ed25519", ed25519 ? Json::text(*ed25519) : Json());
  if (mldsa) pin.set("mldsa", Json::text(*mldsa));
  return out.dump();
}

static void worker_epochs() {
  const vouch::AgentIdentity governor = vouch::AgentIdentity::create();
  const std::string worker = "did:web:w.example";
  std::string state;
  const gov::Publish keep = [&](const std::string& published) {
    state = published;
    return std::vector<uint64_t>{0};
  };
  gov::IssuingEpochs epochs(governor, keep);
  epochs.store(std::make_shared<vouch::MemoryLimitStore>());
  CHECK(epochs.start(worker) == 0);
  needs_both(__LINE__, state, mldsa_of(governor), [&](const std::string& r, const Maybe& m, bool b) {
    vouch::AuthorityEpochs tool(pins(governor.did(), std::nullopt, m), b);
    return tool.publish(r) == 0;
  });

  const vouch::AgentIdentity plain = vouch::AgentIdentity::create("", 300, "");
  state.clear();
  gov::IssuingEpochs refused(plain, keep);
  refused.store(std::make_shared<vouch::MemoryLimitStore>());
  std::string said;
  try {
    refused.start(worker);
  } catch (const vouch::VouchError& e) {
    said = e.what();
  }
  CHECK(said.find("--add-post-quantum-key") != std::string::npos);
  CHECK(state.empty());

  gov::IssuingEpochs single(plain, keep);
  single.store(std::make_shared<vouch::MemoryLimitStore>()).post_quantum(false);
  CHECK(single.start(worker) == 0);
  CHECK(proofs(state) == 1);
  const std::string list = "[\"" + plain.did() + "\"]";
  CHECK(vouch::AuthorityEpochs(list, false).publish(state) == 0);
  bool read = true;
  try {
    vouch::AuthorityEpochs(list).publish(state);
  } catch (const vouch::VouchError&) {
    read = false;
  }
  CHECK(!read);
}

// -- the shared vector -------------------------------------------------------------

// The request of one case, with its "$name" values filled in.
static Json filled(const Json& value, const Json& given) {
  const std::string shape = value.dump();
  if (shape[0] == '{') {
    Json out = Json::object();
    for (const std::string& name : value.names()) out.set(name, filled(value.at(name), given));
    return out;
  }
  if (shape[0] == '[') {
    Json out = Json::array();
    for (const Json& one : value.as_list()) out.push(filled(one, given));
    return out;
  }
  if (value.is_text() && given.find(value.as_text()) != nullptr) return given.at(value.as_text());
  return value;
}

static Maybe maybe(const Json& request, const char* name) {
  const Json* found = request.find(name);
  if (found == nullptr || found->is_null()) return std::nullopt;
  return found->as_text();
}
static std::string text(const Json& request, const char* name) { return maybe(request, name).value_or(""); }
static bool both_of(const Json& request) {
  const Json* found = request.find("requirePostQuantum");
  return found == nullptr || found->is_null() || found->as_boolean();
}
static std::optional<std::chrono::system_clock::time_point> time_of(const Json& request, const char* name) {
  const Maybe at = maybe(request, name);
  if (!at) return std::nullopt;
  return std::chrono::system_clock::time_point(
      std::chrono::seconds(static_cast<long long>(*vouch::limits_detail::seconds_of(*at))));
}

static std::string joined(const std::vector<std::string>& values) {
  std::string out;
  for (const std::string& one : values) out += (out.empty() ? "" : ",") + one;
  return out;
}

static Json without(const Json& request, const std::string& left_out) {
  Json out = Json::object();
  for (const std::string& name : request.names()) {
    if (name != left_out) out.set(name, request.at(name));
  }
  return out;
}

// One request through the public function for it. Nothing: this SDK has no
// call for that record.
static std::optional<Json> answer(const std::string& kind, const Json& request) {
  const std::string fn = request.at("fn").as_text();
  // The accountability and reasoning calls name the rule themselves.
  const Json bare = without(request, "fn");
  const std::string asked = bare.dump();
  const Maybe mldsa = maybe(request, "mldsaPublicKey");
  const std::string key = text(request, "publicKey");
  if (fn == "verifyExport") return Json::parse(vouch::verify_export(asked));
  if (fn == "verifyOversight") return Json::parse(vouch::verify_oversight(asked));
  if (fn == "verifyCommitment") return Json::parse(vouch::verify_commitment(asked));
  if (fn == "verifyAttestation") return Json::parse(vouch::verify_attestation(asked));
  if (fn == "verifyTreeHead") return Json::parse(vouch::verify_tree_head(asked));
  if (fn == "verifyIntent") return Json::parse(vouch::verify_intent(asked));
  if (fn == "trailRead") {
    const std::string path = (scratch / "case-trail.jsonl").string();
    std::ofstream(path, std::ios::binary) << text(request, "text");
    return Json::parse(vouch::AuditTrail::read(path, text(request, "signedHead"), key, mldsa.value_or(""),
                                               both_of(request)));
  }
  if (fn == "verifyCapability") {
    const Json keys = request.at("answers").at("keys");
    return Json::parse(vouch::verify_capability(
        without(bare, "answers").dump(),
        [&](const std::string& did) {
          const Json* found = keys.find(did);
          return found == nullptr || found->is_null() ? std::string()
                 : found->is_text()                   ? found->as_text()
                                                      : found->dump();
        },
        [](const std::string&) { return false; }));
  }
  Json out = Json::object();
  if (fn == "budget.check") {
    const Json& paid = request.at("payment");
    vouch::BudgetVerifier verifier(text(request, "credential"), key, text(request, "agentDid"));
    verifier.store(std::make_shared<vouch::MemoryLimitStore>()).require_post_quantum(both_of(request));
    if (mldsa) verifier.mldsa_public_key(*mldsa);
    vouch::Payment payment(paid.at("amount").as_text(), paid.at("currency").as_text());
    payment.now = time_of(request, "now");
    const vouch::BudgetVerdict verdict = verifier.check_payment(payment);
    out.set("next", Json::text(verdict.allowed ? "read" : "done"));
    out.set("reasons", Json::text(joined(verdict.reasons)));
    return out;
  }
  if (fn == "reputation.verify") {
    const std::string record = text(request, "record"), type = text(request, "type");
    const bool both = both_of(request);
    const rep::RecordCheck check =
        type == "state"        ? rep::verify_state_receipt(record, key, mldsa, both)
        : type == "penalty"    ? rep::verify_penalty_receipt(record, key, mldsa, both)
        : type == "dispute"    ? rep::verify_dispute(record, key, mldsa, both)
        : type == "resolution" ? rep::verify_dispute_resolution(record, key, mldsa, both)
        : type == "snapshot"
            ? rep::verify_reputation_credential(record, key, std::nullopt, time_of(request, "at"), mldsa, both)
            : rep::verify_reputation_proof(record, key, std::nullopt, std::nullopt, maybe(request, "audience"),
                                           time_of(request, "at"), mldsa, both);
    out.set("allowed", Json::boolean(check.allowed));
    out.set("reasons", Json::text(joined(check.reasons)));
    return out;
  }
  if (fn == "governor.verifyRecord") {
    const gov::RecordVerdict verdict = gov::verify_decision_record(
        text(request, "record"), text(request, "governor"), maybe(request, "publicKey"), mldsa, both_of(request));
    out.set("ok", Json::boolean(verdict.ok));
    out.set("reason", Json::text(verdict.reason));
    return out;
  }
  if (fn == "provenanceVerify") return vouch::media::verify_inference_provenance(bare);
  if (fn == "attributionVerify") return vouch::media::verify_attribution_manifest(bare);
  if (fn == "toolCheck") return vouch::tools::check_tool(bare);
  if (fn == "verify" && kind == "authorityState") {
    return Json::parse(vouch::authority_state_rules(request.dump()));
  }
  if (fn == "integrationVerify") return std::nullopt;
  throw std::runtime_error("no call for " + fn);
}

static void the_shared_vector() {
  const Json vector = Json::parse(slurp(vectors / "record-proofs/vector.json"));
  const Json& signer = vector.at("keys").at("signer");
  const Json& stranger = vector.at("keys").at("stranger");
  int cases = 0, kinds = 0;
  for (const std::string& kind : vector.at("records").names()) {
    const Json& record = vector.at("records").at(kind);
    const Json& check = record.at("check");
    if (check.at("door").is_null() || kind == "integrationResponse") continue;
    kinds++;
    for (const Json& one : vector.at("cases").as_list()) {
      const Json& signatures = record.at("proofs");
      Json document = record.at("document");
      const Json& named = one.at("proof");
      if (named.dump()[0] == '[') {
        Json set = Json::array();
        for (const Json& name : named.as_list()) set.push(signatures.at(name.as_text()));
        document.set("proof", set);
      } else {
        document.set("proof", signatures.at(named.as_text()));
      }
      const std::string held = one.at("keys").as_text();
      Json given = Json::object();
      given.set("$document", Json::text(document.dump()));
      given.set("$key", signer.at("ed25519"));
      given.set("$keyBase64", signer.at("ed25519Base64"));
      given.set("$mldsa", held == "both" ? signer.at("mldsa") : held == "wrongMldsa" ? stranger.at("mldsa") : Json());
      const Json* both = one.find("requirePostQuantum");
      given.set("$both", both == nullptr ? Json() : *both);
      const Json request = filled(check.at("request"), given);
      std::optional<Json> got;
      try {
        got = answer(kind, request);
      } catch (const vouch::VouchError& e) {
        got = Json::object();
        got->set("error", Json::text(e.what()));
      }
      if (!got) throw std::runtime_error("no call for " + kind);
      bool yes = true;
      for (const std::string& name : check.at("yes").names()) {
        const Json* found = got->find(name);
        yes = yes && found != nullptr && found->dump() == check.at("yes").at(name).dump();
      }
      const Json* reason = one.find("reason");
      const bool told = reason == nullptr || reason->is_null() || !check.at("reasons").as_boolean() ||
                        got->dump().find(reason->as_text()) != std::string::npos;
      if (yes != one.at("ok").as_boolean() || !told) {
        std::cerr << "FAIL " << kind << ": " << one.at("name").as_text() << ": " << got->dump() << "\n";
        failures++;
      }
      cases++;
    }
  }
  CHECK(kinds == 20);
  CHECK(cases == 720);
}

// -- the records of 5.0.0 ------------------------------------------------------------

static void records_of_500_are_read_with_the_opt_out_alone() {
  const Json vector = Json::parse(slurp(vectors / "records-5.0.0/vector.json"));
  const Json& records = vector.at("records");
  const Json& issuer = vector.at("keys").at("issuer");
  const std::string did = issuer.at("did").as_text(), key = issuer.at("ed25519").as_text(),
                    mldsa = issuer.at("mldsa").as_text();
  const auto record = [&](const char* name) { return records.at(name).dump(); };
  const auto opt_out_alone = [](int line, const std::function<bool(bool)>& check) {
    const auto yes = [&](bool both) {
      try {
        return check(both);
      } catch (const vouch::VouchError&) {
        return false;
      }
    };
    if (!yes(false) || yes(true)) {
      std::cerr << "FAIL 5.0.0 record, line " << line << "\n";
      failures++;
    }
  };
  opt_out_alone(__LINE__, [&](bool both) {
    return rep::verify_state_receipt(record("stateReceipt"), key, mldsa, both).allowed;
  });
  opt_out_alone(__LINE__, [&](bool both) {
    return rep::verify_penalty_receipt(record("penaltyReceipt"), key, mldsa, both).allowed;
  });
  opt_out_alone(__LINE__, [&](bool both) {
    const auto at = std::chrono::system_clock::time_point(
        std::chrono::seconds(static_cast<long long>(*vouch::limits_detail::seconds_of("2026-12-01T09:05:00Z"))));
    return rep::verify_reputation_credential(record("reputationSnapshot"), key, std::nullopt, at, mldsa, both).allowed;
  });
  opt_out_alone(__LINE__, [&](bool both) {
    return gov::verify_decision_record(record("governorDecision"), did, key, mldsa, both).ok;
  });
  opt_out_alone(__LINE__, [&](bool both) {
    return spend_check(record("budget"), key, "did:web:agent.example.com", mldsa, both).allowed;
  });
  const std::string raw = vouch::detail::base64_encode(vouch::multikey::decode(key).public_key);
  opt_out_alone(__LINE__, [&](bool both) {
    vouch::AuthorityEpochs tool(pins(did, raw, mldsa), both);
    tool.publish(record("workerEpoch"));
    return true;
  });

  const Json& head = records.at("auditHead");
  const std::string path = (scratch / "old-trail.jsonl").string();
  {
    std::ofstream lines(path, std::ios::binary);
    for (const Json& entry : head.at("entries").as_list()) {
      // Each line as a trail writer writes it.
      std::string line;
      for (const std::string& name : entry.names()) {
        line += (line.empty() ? "{" : ", ") + Json::text(name).dump() + ": " + entry.at(name).dump();
      }
      lines << line << "}\n";
    }
  }
  const std::string signed_head = head.at("head").dump();
  opt_out_alone(__LINE__, [&](bool both) {
    return Json::parse(vouch::AuditTrail::read(path, signed_head, key, mldsa, both)).at("ok").as_boolean();
  });
  opt_out_alone(__LINE__, [&](bool both) {
    return vouch::AuditTrail(path, signed_head, key, mldsa, both).proven_count() == 3;
  });
}

int main(int argc, char** argv) {
  vectors = argc > 1 ? fs::path(argv[1])
                     : (fs::absolute(argv[0]).parent_path() / "../../../test-vectors").lexically_normal();
  std::string made = (fs::temp_directory_path() / "vouch-records-XXXXXX").string();
  if (mkdtemp(&made[0]) == nullptr) return 1;
  scratch = made;
  try {
    budgets();
    reputation_records();
    governor_records();
    worker_epochs();
    the_shared_vector();
    records_of_500_are_read_with_the_opt_out_alone();
  } catch (const std::exception& e) {
    std::cerr << "FAIL " << e.what() << "\n";
    failures++;
  }
  fs::remove_all(scratch);
  std::cout << "record proofs: " << failures << " failed\n";
  return failures == 0 ? 0 : 1;
}
