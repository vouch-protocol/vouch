// Budgets, pacing, reputation and the task governor, against the real core and
// the shared vectors in test-vectors/.

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <thread>

#include "vouch_governor.hpp"
#include "vouch_pacing.hpp"
#include "vouch_reputation.hpp"
#include "vouch_trust.hpp"

using vouch::detail::Json;
namespace fs = std::filesystem;

static int failures = 0;

#define CHECK(what)                                                        \
  do {                                                                     \
    if (!(what)) {                                                         \
      std::cerr << "FAIL " << __FILE__ << ":" << __LINE__ << ": " #what "\n"; \
      failures++;                                                          \
    }                                                                      \
  } while (0)

#define CHECK_THROWS(what)          \
  do {                              \
    bool threw = false;             \
    try {                           \
      (void)(what);                 \
    } catch (const std::exception&) { \
      threw = true;                 \
    }                               \
    CHECK(threw);                   \
  } while (0)

static fs::path vectors;  // test-vectors/, found from where this program is
static fs::path scratch;  // a folder of its own for the files a test writes

static Json vector_of(const std::string& name) {
  std::ifstream in(vectors / name, std::ios::binary);
  std::stringstream text;
  text << in.rdbuf();
  return Json::parse(text.str());
}

static std::string text_of(const Json& value) { return value.is_text() ? value.as_text() : value.dump(); }
static std::string member(const Json& from, const char* name, const std::string& otherwise = "") {
  const Json* found = from.find(name);
  return found == nullptr || found->is_null() ? otherwise : text_of(*found);
}

static std::chrono::system_clock::time_point at_time(const std::string& time) {
  const double seconds = *vouch::limits_detail::seconds_of(time);
  return std::chrono::system_clock::time_point(std::chrono::duration_cast<std::chrono::system_clock::duration>(
      std::chrono::microseconds(static_cast<long long>(seconds * 1e6 + 0.5))));
}

// A store that cannot answer.
struct Down : vouch::LimitStore {
  std::optional<std::string> read(const std::string&) override { throw vouch::LimitStoreError("down"); }
  bool swap(const std::string&, const std::optional<std::string>&, const std::string&,
            std::optional<double>) override {
    throw vouch::LimitStoreError("down");
  }
};

static std::string multikey_of(const std::string& did) { return did.substr(std::string("did:key:").size()); }
static std::string mldsa_of(const vouch::AgentIdentity& who) {
  return vouch::multikey::encode_mldsa_public(vouch::detail::base64_bytes(who.mldsa_public_key_b64()));
}

// -- budgets -----------------------------------------------------------------------

static void the_shared_budget_vectors_hold() {
  const Json vector = vector_of("limits/budget.json");
  const std::string agent = vector.at("agentDid").as_text();
  int steps = 0;
  for (const Json& scenario : vector.at("scenarios").as_list()) {
    const auto store = std::make_shared<vouch::MemoryLimitStore>();
    const std::string key = text_of(scenario.at("publicKey"));
    std::map<std::pair<int, int>, vouch::BudgetVerifier> verifiers;
    for (const Json& step : scenario.at("steps").as_list()) {
      const int credential = step.find("credential") ? static_cast<int>(step.at("credential").as_number()) : 0;
      const int which = step.find("verifier") ? static_cast<int>(step.at("verifier").as_number()) : 0;
      auto found = verifiers.find({credential, which});
      if (found == verifiers.end()) {
        vouch::BudgetVerifier made(text_of(scenario.at("credentials").as_list().at(credential)), key, agent);
        // The vectors hold budgets with one signature.
        made.store(store).require_post_quantum(false);
        const std::string issuer = member(scenario, "issuerDid");
        if (!issuer.empty()) made.issuer_did(issuer);
        found = verifiers.emplace(std::make_pair(credential, which), std::move(made)).first;
      }
      const vouch::BudgetVerifier& verifier = found->second;
      const std::string op = member(step, "op", "spend");
      const std::string now = member(step, "now");
      vouch::Payment payment(member(step, "amount"), member(step, "currency"));
      if (payment.currency->empty()) payment.currency.reset();
      if (step.find("counterparty")) payment.counterparty = member(step, "counterparty");
      if (step.find("scope")) payment.scope = member(step, "scope");
      if (!now.empty()) payment.now = at_time(now);
      const Json* wanted = step.find("expect") ? step.find("expect") : &step;
      vouch::BudgetVerdict got;
      if (op == "record" || op == "reset") {
        got.allowed = true;
        try {
          if (op == "record") {
            verifier.record_payment(payment);
          } else {
            verifier.reset_totals(payment.now);
          }
        } catch (const vouch::VouchError& e) {
          got.allowed = false;
          std::stringstream why(e.what());
          for (std::string one; std::getline(why, one, ',');) {
            got.reasons.push_back(one.substr(one.find_first_not_of(' ')));
          }
        }
      } else {
        got = op == "check" ? verifier.check_payment(payment) : verifier.check_and_record(payment);
      }
      std::vector<std::string> reasons;
      if (const Json* list = wanted->find("reasons")) {
        for (const Json& one : list->as_list()) reasons.push_back(one.as_text());
      }
      CHECK(got.allowed == wanted->at("allowed").as_boolean());
      CHECK(got.reasons == reasons);
      steps++;
    }
  }
  CHECK(steps > 0);
}

struct Money {
  vouch::AgentIdentity boss = vouch::AgentIdentity::create();
  vouch::AgentIdentity agent = vouch::AgentIdentity::create();
  std::string key = multikey_of(boss.did());
  std::string credential;

  Money() {
    vouch::NewBudget budget(agent.did(), "USD");
    budget.daily = "100";
    credential = vouch::build_budget_credential(boss, budget);
  }
  vouch::BudgetVerifier verifier(std::shared_ptr<vouch::LimitStore> store) const {
    vouch::BudgetVerifier out(credential, key, agent.did());
    out.mldsa_public_key(mldsa_of(boss));
    out.store(std::move(store));
    return out;
  }
};

static void a_budget_cannot_be_passed() {
  const Money money;
  const auto verifier = money.verifier(std::make_shared<vouch::MemoryLimitStore>());
  vouch::Payment payment("60", "USD");
  CHECK(verifier.check_payment(payment).allowed);
  CHECK(verifier.check_and_record(payment).allowed);
  const vouch::BudgetVerdict second = verifier.check_and_record(payment);
  CHECK(!second.allowed);
  CHECK(second.reasons == std::vector<std::string>{"over_daily"});
  CHECK_THROWS(verifier.record_payment(vouch::Payment("not a number", "USD")));
  CHECK(!verifier.check_and_record({"-60", "USD"}).allowed);
  CHECK(!verifier.check_and_record({"1", "EUR"}).allowed);
}

static void a_total_survives_a_new_store_on_the_same_file() {
  const Money money;
  const std::string path = (scratch / "limits.json").string();
  CHECK(money.verifier(std::make_shared<vouch::FileLimitStore>(path)).check_and_record({"60", "USD"}).allowed);
  CHECK(!money.verifier(std::make_shared<vouch::FileLimitStore>(path)).check_and_record({"60", "USD"}).allowed);
}

static void a_limit_file_that_went_away_refuses() {
  const Money money;
  const fs::path path = scratch / "gone.json";
  const auto verifier = money.verifier(std::make_shared<vouch::FileLimitStore>(path.string()));
  CHECK(verifier.check_and_record({"60", "USD"}).allowed);
  fs::remove(path);
  CHECK(!verifier.check_and_record({"60", "USD"}).allowed);
  CHECK(!fs::exists(path));
}

// Another program holds the folder: a change waits as long as it was told,
// then fails and writes nothing.
static void a_file_store_waits_as_long_as_it_is_told() {
  const fs::path folder = scratch / "waits";
  fs::create_directory(folder);
  const std::string path = (folder / "limits.json").string();
  CHECK_THROWS(vouch::FileLimitStore(path, -1));
  CHECK_THROWS(vouch::FileLimitStore(path, 86401));
  vouch::FileLimitStore quick(path, 0.2);
  CHECK(quick.swap("k", std::nullopt, "one", std::nullopt));
  const fs::path held = folder / ".vouch-revoked.lock";
  std::ofstream(held) << "held";
  const auto started = std::chrono::steady_clock::now();
  CHECK_THROWS(quick.swap("k", std::string("one"), "two", std::nullopt));
  CHECK(std::chrono::steady_clock::now() - started < std::chrono::seconds(5));
  fs::remove(held);
  CHECK(quick.swap("k", std::string("one"), "two", std::nullopt));
}

static void a_store_that_cannot_answer_refuses() {
  const Money money;
  const auto refuses = [&](std::shared_ptr<vouch::LimitStore> store) {
    const auto verifier = money.verifier(std::move(store));
    CHECK(!verifier.check_and_record({"1", "USD"}).allowed);
    CHECK_THROWS(verifier.record_payment({"1", "USD"}));
  };
  refuses(std::make_shared<Down>());
  const fs::path corrupt = scratch / "corrupt.json";
  std::ofstream(corrupt) << "{not json";
  refuses(std::make_shared<vouch::FileLimitStore>(corrupt.string()));
}

static void spends_at_the_same_time_never_pass_the_limit() {
  const Money money;
  const auto store = std::make_shared<vouch::MemoryLimitStore>();
  std::atomic<int> paid{0};
  std::vector<std::thread> threads;
  for (int n = 0; n < 8; n++) {
    threads.emplace_back([&] {
      const auto verifier = money.verifier(store);
      for (int i = 0; i < 5; i++) {
        if (verifier.check_and_record({"10", "USD"}).allowed) paid++;
      }
    });
  }
  for (std::thread& one : threads) one.join();
  CHECK(paid > 0 && paid <= 10);
}

// Many threads spend 10 against a daily 100 until the day is full, each asking
// again while the store is busy. Exactly ten spends get through, in memory and
// in one file that every thread opens for itself.
static void many_spenders_at_once_spend_exactly_the_cap() {
  const Money money;
  const std::string path = (scratch / "race.json").string();
  const auto memory = std::make_shared<vouch::MemoryLimitStore>();
  for (const bool in_file : {false, true}) {
    std::atomic<int> paid{0}, over{0}, other{0};
    std::vector<std::thread> threads;
    for (int n = 0; n < 24; n++) {
      threads.emplace_back([&] {
        std::shared_ptr<vouch::LimitStore> store = memory;
        if (in_file) store = std::make_shared<vouch::FileLimitStore>(path);
        const auto verifier = money.verifier(store);
        for (int tries = 0; tries < 2000; tries++) {
          const vouch::BudgetVerdict verdict = verifier.check_and_record({"10", "USD"});
          if (verdict.allowed) {
            paid++;
            continue;
          }
          if (verdict.reasons == std::vector<std::string>{"limit_store_busy"}) continue;
          if (verdict.reasons == std::vector<std::string>{"over_daily"}) {
            over++;
          } else {
            other++;
          }
          return;
        }
        other++;
      });
    }
    for (std::thread& one : threads) one.join();
    CHECK(paid == 10);
    CHECK(over == 24);
    CHECK(other == 0);
    std::shared_ptr<vouch::LimitStore> store = memory;
    if (in_file) store = std::make_shared<vouch::FileLimitStore>(path);
    CHECK(!money.verifier(store).check_and_record({"0.01", "USD"}).allowed);
  }
}

// A store whose first `losses` swaps say someone else wrote first.
struct Loses : vouch::LimitStore {
  explicit Loses(int losses) : left(losses) {}
  std::optional<std::string> read(const std::string& key) override { return inner.read(key); }
  bool swap(const std::string& key, const std::optional<std::string>& old, const std::string& value,
            std::optional<double> keep_until) override {
    swaps++;
    if (left > 0) {
      left--;
      return false;
    }
    return inner.swap(key, old, value, keep_until);
  }
  vouch::MemoryLimitStore inner;
  int left;
  int swaps = 0;
};

static void a_store_that_keeps_losing_is_busy_after_twenty_swaps() {
  const Money money;
  const auto nineteen = std::make_shared<Loses>(19);
  CHECK(money.verifier(nineteen).check_and_record({"10", "USD"}).allowed);
  CHECK(nineteen->swaps == 20);
  const auto always = std::make_shared<Loses>(1000);
  const vouch::BudgetVerdict busy = money.verifier(always).check_and_record({"10", "USD"});
  CHECK(!busy.allowed);
  CHECK(busy.reasons == std::vector<std::string>{"limit_store_busy"});
  CHECK(always->swaps == 20);
  CHECK(!always->inner.read("anything").has_value());
}

// A whole number from the core is read digit for digit, and nothing else
// passes for one.
static void a_whole_number_from_the_core_is_exact() {
  using vouch::limits_detail::whole;
  CHECK(whole(Json::parse("0")) == 0);
  CHECK(whole(Json::parse("9007199254740993")) == 9007199254740993ULL);
  for (const char* wrong : {"1.5", "-1", "1e3", "1.0", "01", "\"7\"", "true", "null", "99999999999999999999"}) {
    CHECK_THROWS(whole(Json::parse(wrong)));
  }
}

// -- pacing ------------------------------------------------------------------------

struct Holders {
  std::vector<vouch::AgentIdentity> all;
  std::vector<std::string> dids;
  std::string keys;

  Holders() {
    Json by = Json::object();
    for (int n = 0; n < 3; n++) {
      all.push_back(vouch::AgentIdentity::create());
      dids.push_back(all.back().did());
      by.set(dids.back(), Json::text(multikey_of(dids.back())));
    }
    keys = by.dump();
  }

  // A candidate that the first two holders endorse.
  std::string candidate(int epoch, double rate) const {
    Json params = Json::object();
    params.set("epoch", Json::integer(epoch));
    params.set("paceLambda", Json::number(rate));
    params.set("effectiveFrom", Json::text("2026-01-01T00:00:00Z"));
    const std::string record = vouch::pacing::pace_epoch(params.dump());
    Json out = Json::object();
    out.set("record", Json::parse(record));
    Json& endorsements = out.set("endorsements", Json::array());
    for (int n = 0; n < 2; n++) {
      endorsements.push(Json::parse(vouch::pacing::endorse_epoch(all[n], record)));
    }
    return out.dump();
  }
};

static void a_stricter_pace_stays_after_a_restart() {
  const Holders holders;
  const vouch::pacing::QuorumPolicy policy(holders.dids, 2);
  const std::string path = (scratch / "pace.json").string();
  const std::string older = holders.candidate(1, 0.001);
  const std::string stricter = holders.candidate(2, 0.5);
  const auto keeper = [&] {
    vouch::pacing::PaceKeeper out(policy, holders.keys);
    out.store(std::make_shared<vouch::FileLimitStore>(path));
    return out;
  };
  const auto first = keeper().new_keeper().accept({stricter});
  CHECK(first.allowed);
  CHECK(first.changed);

  const auto replayed = keeper().accept({older});
  CHECK(!replayed.changed);
  CHECK(replayed.stored_pace_json.find("\"paceLambda\":0.5") != std::string::npos);

  // A newer, slower epoch with one endorsement copied over the other.
  Json forged = Json::parse(holders.candidate(3, 0.0001));
  Json copied = forged.at("endorsements").as_list()[1];
  copied.set("proof", forged.at("endorsements").as_list()[0].at("proof"));
  Json endorsements = Json::array();
  endorsements.push(forged.at("endorsements").as_list()[0]);
  endorsements.push(copied);
  forged.set("endorsements", endorsements);
  const auto refused = keeper().accept({forged.dump()});
  CHECK(!refused.changed);
  CHECK(refused.stored_pace_json.find("\"paceLambda\":0.5") != std::string::npos);

  vouch::pacing::PaceKeeper down(policy, holders.keys);
  down.store(std::make_shared<Down>());
  CHECK(!down.accept({stricter}).allowed);
}

static void the_pacing_sums_come_from_the_core() {
  using namespace vouch::pacing;
  CHECK(half_life_seconds(0.0) == std::numeric_limits<double>::infinity());
  CHECK(half_life_seconds(0.001) > 0);
  const std::vector<Tensor> weights{{"w", {1, 2, 3, 4}}};
  CHECK(identifier_for(weights) == derive_weight_identifier(canonical_tensor_digest(weights)));
  CHECK_THROWS(pace_epoch("{}"));
  CHECK_THROWS(pace_epoch("not json"));
}

// -- reputation --------------------------------------------------------------------

// Every member `want` names is in `got`; numbers agree within 1e-12.
static bool holds(const Json& want, const Json& got) {
  const std::string a = want.dump(), b = got.dump();
  if (a == b) return true;
  if (a[0] == '{') {
    if (b[0] != '{') return false;
    for (const std::string& name : want.names()) {
      const Json* found = got.find(name);
      if (found == nullptr || !holds(want.at(name), *found)) return false;
    }
    return true;
  }
  if (a[0] == '[') {
    if (b[0] != '[' || want.as_list().size() != got.as_list().size()) return false;
    for (size_t i = 0; i < want.as_list().size(); i++) {
      if (!holds(want.as_list()[i], got.as_list()[i])) return false;
    }
    return true;
  }
  if (a[0] == '-' || std::isdigit(static_cast<unsigned char>(a[0]))) {
    return (b[0] == '-' || std::isdigit(static_cast<unsigned char>(b[0]))) &&
           std::abs(want.as_number() - got.as_number()) <= 1e-12;
  }
  return false;
}

static void the_shared_reputation_vectors_hold() {
  std::map<std::string, vouch::MemoryLimitStore> stores;
  int cases = 0;
  const Json vector = vector_of("reputation/vector.json");
  for (const Json& one : vector.at("cases").as_list()) {
    Json request = one.at("request");
    const std::string fn = request.at("fn").as_text();
    // The vectors hold records with one signature.
    if (fn == "reputation.verify" || fn == "reputation.admit" || fn == "reputation.score" ||
        (fn == "reputation.evaluate" && request.find("snapshot") != nullptr)) {
      if (request.find("requirePostQuantum") == nullptr) request.set("requirePostQuantum", Json::boolean(false));
    }
    Json got = Json::object();
    try {
      got = one.find("store") ? vouch::limits_detail::run(stores[one.at("store").as_text()], fn, request)
                              : vouch::limits_detail::rule(fn, request);
    } catch (const vouch::VouchError& e) {
      got.set("error", Json::text(e.what()));
    }
    if (!holds(one.at("expect"), got)) {
      std::cerr << "FAIL reputation " << one.at("name").as_text() << ": " << got.dump() << "\n";
      failures++;
    }
    cases++;
  }
  CHECK(cases > 0);
}

static void a_score_and_a_ledger_work() {
  namespace rep = vouch::reputation;
  const vouch::AgentIdentity bank = vouch::AgentIdentity::create(), agent = vouch::AgentIdentity::create();
  const std::string path = (scratch / "scores.json").string();
  const auto engine = [&] {
    rep::ReputationEngine out;
    out.store(std::make_shared<vouch::FileLimitStore>(path));
    return out;
  };
  const double before = engine().get_score(agent.did()).score;
  CHECK(engine().record_success(agent.did()).score > before);
  CHECK(engine().get_score(agent.did()).total_actions == 1);
  rep::ReputationEngine down;
  down.store(std::make_shared<Down>());
  CHECK_THROWS(down.get_score(agent.did()));

  const std::string key = multikey_of(bank.did());
  Json params = Json::object();
  params.set("agent", Json::text(agent.did()));
  params.set("interactionId", Json::text("i-1"));
  params.set("action", Json::text("pay"));
  params.set("result", Json::text("success"));
  const std::string receipt = rep::build_state_receipt(bank, params.dump());
  const std::string banks = mldsa_of(bank);
  CHECK(rep::verify_state_receipt(receipt, key, banks).allowed);
  CHECK(!rep::verify_state_receipt(receipt, multikey_of(agent.did()), banks).allowed);

  rep::ReputationLedger ledger(
      [&](const std::string& did) -> std::optional<std::string> {
        if (did != bank.did()) return std::nullopt;
        return key;
      },
      [&](const std::string& did) -> std::optional<std::string> {
        if (did != bank.did()) return std::nullopt;
        return banks;
      });
  CHECK(ledger.append(receipt));
  CHECK(!ledger.append(receipt));
  CHECK_THROWS(ledger.append("{}"));
  CHECK(ledger.count(agent.did()) == 1);
  CHECK(ledger.root(agent.did()).has_value());
  const std::string snapshot = ledger.snapshot(bank, agent.did());
  CHECK(rep::verify_reputation_credential(snapshot, key, agent.did(), std::nullopt, banks).allowed);
  rep::ReputationPolicy strict;
  // High stakes also ask for a compliance score, which this agent has none of.
  CHECK(!rep::evaluate_reputation(snapshot, key, rep::policy_for_stakes("high"), agent.did(),
                                  std::nullopt, banks).allowed);
  CHECK(rep::evaluate_reputation(snapshot, key, strict, agent.did(), std::nullopt, banks).allowed);
  CHECK(rep::evaluate_computed_reputation(ledger.score(agent.did()), strict, agent.did()).allowed);

  const std::string dispute = rep::build_dispute(agent, receipt, "it did not happen");
  // The digest is the one the core puts in a dispute.
  CHECK(Json::parse(dispute).at("credentialSubject").at("receipt").at("digest").as_text() ==
        rep::receipt_digest(receipt));
  const std::string upheld = rep::build_dispute_resolution(bank, dispute, true);
  CHECK(ledger.apply_resolution(upheld, key, banks));
  CHECK(ledger.count(agent.did()) == 0);
}

// An issuer written as {"id": DID} gets its key looked up like a plain DID, as
// the Rust ledger does.
static void a_receipt_whose_issuer_is_an_object_is_admitted() {
  namespace rep = vouch::reputation;
  const vouch::AgentIdentity bank = vouch::AgentIdentity::create(), agent = vouch::AgentIdentity::create();
  const std::string key = multikey_of(bank.did());
  Json params = Json::object();
  params.set("agent", Json::text(agent.did()));
  params.set("interactionId", Json::text("i-2"));
  params.set("action", Json::text("pay"));
  params.set("result", Json::text("success"));
  Json receipt = Json::parse(rep::build_state_receipt(bank, params.dump()));
  Json unsigned_receipt = Json::object();
  for (const std::string& name : receipt.names()) {
    if (name != "proof") unsigned_receipt.set(name, receipt.at(name));
  }
  Json issuer = Json::object();
  issuer.set("id", Json::text(bank.did()));
  unsigned_receipt.set("issuer", std::move(issuer));
  const std::string signed_receipt = vouch::limits_detail::sign_record(bank, unsigned_receipt, std::nullopt, true).dump();
  int asked = 0;
  rep::ReputationLedger ledger(
      [&](const std::string& did) -> std::optional<std::string> {
        asked++;
        if (did != bank.did()) return std::nullopt;
        return key;
      },
      [&](const std::string& did) -> std::optional<std::string> {
        if (did != bank.did()) return std::nullopt;
        return mldsa_of(bank);
      });
  CHECK(ledger.append(signed_receipt));
  CHECK(asked > 0);
  CHECK(ledger.count(agent.did()) == 1);
}

// A copy of a disputed receipt signed again under a new id, here with its
// issuer written as {"id": DID}, is left out even where the ledger never held
// the disputed receipt. Another issuer's receipt about the same interaction,
// and another interaction from the same issuer, still count.
static void a_disputed_receipt_signed_again_is_left_out_where_the_original_never_arrived() {
  namespace rep = vouch::reputation;
  const vouch::AgentIdentity bank = vouch::AgentIdentity::create(), shop = vouch::AgentIdentity::create(), arbiter = vouch::AgentIdentity::create();
  const std::string agent = "did:web:agent.example";
  const auto receipt = [&](const vouch::AgentIdentity& by, const char* interaction) {
    Json params = Json::object();
    params.set("agent", Json::text(agent));
    params.set("interactionId", Json::text(interaction));
    params.set("action", Json::text("pay"));
    params.set("result", Json::text("failure"));
    return rep::build_state_receipt(by, params.dump());
  };
  const std::string original = receipt(bank, "i-1");
  const std::string upheld =
      rep::build_dispute_resolution(arbiter, rep::build_dispute(arbiter, original, "not so"), true);
  Json again = Json::parse(receipt(bank, "i-1"));
  Json unsigned_again = Json::object();
  for (const std::string& name : again.names()) {
    if (name != "proof") unsigned_again.set(name, again.at(name));
  }
  Json issuer = Json::object();
  issuer.set("id", Json::text(bank.did()));
  unsigned_again.set("issuer", std::move(issuer));
  const std::string copy = vouch::limits_detail::sign_record(bank, unsigned_again, std::nullopt, true).dump();
  rep::ReputationLedger ledger(
      [&](const std::string& did) -> std::optional<std::string> {
        if (did == bank.did() || did == shop.did()) return multikey_of(did);
        return std::nullopt;
      },
      [&](const std::string& did) -> std::optional<std::string> {
        if (did == bank.did()) return mldsa_of(bank);
        if (did == shop.did()) return mldsa_of(shop);
        return std::nullopt;
      });
  CHECK(ledger.append(copy));
  CHECK(ledger.append(receipt(bank, "i-2")));
  CHECK(ledger.append(receipt(shop, "i-1")));
  CHECK(ledger.count(agent) == 3);
  CHECK(!ledger.apply_resolution(upheld, multikey_of(arbiter.did()), mldsa_of(arbiter)));
  CHECK(ledger.count(agent) == 2);
}

// -- the governor ------------------------------------------------------------------

namespace gov = vouch::governor;
using Clock = std::chrono::system_clock::time_point;

static vouch::RecordSigner person(const Json& vector, const char* name) {
  const Json& one = vector.at("people").at(name);
  const std::string did = one.at("did").as_text();
  const std::string hex = one.at("seed").as_text();
  std::vector<uint8_t> seed;
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    seed.push_back(static_cast<uint8_t>(std::stoi(hex.substr(i, 2), nullptr, 16)));
  }
  Json ask = Json::object();
  ask.set("text", Json::text(multikey_of(did)));
  const Json read = vouch::guard_detail::ask_core(vouch_identity_rules, "publicKey", std::move(ask));
  return vouch::detail::RecordSignerAccess::with_mldsa(
      vouch::RecordSigner(did, read.at("publicKey").as_text(),
                             [b64 = vouch::detail::base64_encode(seed)](const std::string& input) {
                               char* err = nullptr;
                               return vouch::detail::take(
                                   vouch_ed25519_sign(b64.c_str(), input.c_str(), &err), err);
                             }),
      one.at("mldsaSecretKey").as_text(), one.at("mldsaPublicKey").as_text(), vouch::detail::base64_encode(seed));
}

// The trust.keys pins of identities: a did:key names only its Ed25519 key, so
// the ML-DSA key is pinned beside it.
static std::string pins_of(std::initializer_list<const vouch::AgentIdentity*> people) {
  Json pins = Json::object();
  for (const vouch::AgentIdentity* one : people) {
    Json& pin = pins.set(one->did(), Json::object());
    pin.set("ed25519", Json::text(multikey_of(one->did())));
    pin.set("mldsa", Json::text(vouch::multikey::encode_mldsa_public(
                         vouch::detail::base64_bytes(one->mldsa_public_key_b64()))));
  }
  return pins.dump();
}

// A guard whose clock the test moves.
static vouch::Guard guard_at(vouch::Policy policy, std::shared_ptr<Clock> now) {
  vouch::GuardOptions options;
  options.clock = [now] { return *now; };
  options.audit = vouch::Audit::off();
  options.log = [](const std::string&) {};
  options.replay_store = std::make_shared<vouch::MemoryReplayStore>();
  return vouch::Guard(std::move(policy), std::move(options));
}

static vouch::Policy bank_policy(const Json& vector) {
  Json params = Json::object();
  params.set("owner", Json::text(person(vector, "owner").did()));
  params.set("target", Json::text("bank-tool"));
  Json& tools = params.set("tools", Json::object());
  tools.set("send_email", Json::text("routine"));
  tools.set("transfer", Json::text("routine"));
  params.set("keys", vector.at("pins"));
  return gov::tool_policy(params.dump());
}

static void the_task_cases_of_the_shared_vector_hold() {
  const Json vector = vector_of("governor/vector.json");
  for (const Json& one : vector.at("task").as_list()) {
    const auto now = std::make_shared<Clock>(std::chrono::system_clock::now());
    gov::TaskGrantGuard check(guard_at(bank_policy(vector), now), person(vector, "governor").did());
    if (one.find("maxTaskSeconds")) {
      check.max_task_seconds(static_cast<int64_t>(one.at("maxTaskSeconds").as_number()));
    }
    if (const Json* amounts = one.find("amounts")) {
      for (const std::string& tool : amounts->names()) check.amount(tool, amounts->at(tool).as_text());
    }
    if (const Json* epochs = one.find("epochs")) {
      check.epochs([epochs = *epochs](const std::string& did) -> std::optional<uint64_t> {
        const Json* found = epochs.find(did);
        if (found == nullptr || found->is_null()) return std::nullopt;
        return static_cast<uint64_t>(found->as_number());  // false throws: no answer
      });
    }
    for (const Json& step : one.at("steps").as_list()) {
      *now = at_time(step.at("now").as_text());
      const vouch::Decision got = check.check(step.at("credential").as_text(), step.at("tool").as_text(),
                                              step.at("arguments").as_text());
      const Json& want = step.at("expect");
      bool same = got.allowed() == want.at("allowed").as_boolean();
      if (!got.allowed()) {
        same = same && got.reason() == member(want, "reason");
        if (!member(want, "detail").empty()) same = same && got.detail() == member(want, "detail");
      }
      if (!same) {
        std::cerr << "FAIL task " << one.at("name").as_text() << ": " << got.reason() << " / " << got.detail()
                  << " / " << got.note() << "\n";
        failures++;
      }
    }
  }
}

static std::string canonical(const Json& value) {
  char* err = nullptr;
  return vouch::detail::take(vouch_canonicalize(value.dump().c_str(), &err), err);
}

static void compiling_signing_and_checking_a_task() {
  const Json vector = vector_of("governor/vector.json");
  const Json& compile = vector.at("compile");
  const std::string when = compile.at("request").at("now").as_text();
  const auto governor = person(vector, "governor");
  const auto worker = person(vector, "worker");
  Json params = Json::object();
  for (const std::string& name : compile.at("request").names()) {
    if (name != "governor" && name != "now") params.set(name, compile.at("request").at(name));
  }
  const gov::TaskPlan plan = gov::compile_task(governor, params.dump(), at_time(when));
  CHECK(canonical(Json::parse(plan.sources_json)) == canonical(compile.at("sources")));
  CHECK(plan.policy_hash == compile.at("policyHash").as_text());

  const auto now = std::make_shared<Clock>(at_time(when));
  gov::TaskGrantGuard check(guard_at(bank_policy(vector), now), governor.did());
  const std::string anchors = vector.at("signing").at("call").at("anchors").dump();
  const std::string arguments = "{\"to_account\": \"LANDLORD-7\", \"amount\": 1200}";
  gov::CallSigning options;
  options.now = at_time(when);
  const auto sign = [&](const std::string& with) {
    return gov::sign_governed_call(worker, plan.grants.at("transfer"), "transfer", with, "bank-tool", anchors,
                                   options)
        .credential;
  };
  CHECK_THROWS(sign("{\"to_account\": \"LANDLORD-7\", \"amount\": 1201}"));
  const std::string call = sign(arguments);
  CHECK(Json::parse(call).at("proof").as_list().size() == 2);  // both proofs
  CHECK(!check.check(call, "transfer", "{\"to_account\": \"EVE\", \"amount\": 1200}").allowed());
  const vouch::Decision first = check.check(call, "transfer", arguments);
  CHECK(first.allowed());
  CHECK(first.tool() == "transfer" && first.arguments_json() == arguments);
  CHECK(!check.check(call, "transfer", arguments).allowed());
  vouch::Decision next = first;
  for (int used = 0; used < 100 && next.allowed(); used++) next = check.check(sign(arguments), "transfer", arguments);
  CHECK(!next.allowed());
  CHECK(next.detail() == "the task grant's calls are used up");

  const Json& signing = vector.at("signing").at("call");
  gov::CallSigning at_vector;
  at_vector.now = at_time(signing.at("now").as_text());
  const gov::GovernedCall made = gov::sign_governed_call(
      worker, signing.at("grant").is_text() ? signing.at("grant").as_text() : signing.at("grant").dump(),
      signing.at("tool").as_text(), signing.at("arguments").as_text(), signing.at("target").as_text(), anchors,
      at_vector);
  CHECK(canonical(Json::parse(made.credential).at("credentialSubject")) ==
        canonical(signing.at("credentialSubject")));
  CHECK(canonical(Json::parse(made.reasoned_action).at("credentialSubject")) ==
        canonical(signing.at("reasonedSubject")));
}

// The vector's transfer grant of two calls, checked by a tool whose guard keeps
// its marks in `store`, and a way to sign a fresh call.
static const char* const kTransfer = "{\"to_account\": \"LANDLORD-7\", \"amount\": 1200}";

struct TransferTool {
  std::shared_ptr<vouch::MemoryReplayStore> store = std::make_shared<vouch::MemoryReplayStore>();
  std::shared_ptr<Clock> now;
  std::unique_ptr<gov::TaskGrantGuard> check;
  std::function<std::string()> sign;

  TransferTool() {
    const Json vector = vector_of("governor/vector.json");
    const Json& compile = vector.at("compile");
    const std::string when = compile.at("request").at("now").as_text();
    const auto governor = person(vector, "governor");
    const auto worker = person(vector, "worker");
    Json params = Json::object();
    for (const std::string& name : compile.at("request").names()) {
      if (name != "governor" && name != "now") params.set(name, compile.at("request").at(name));
    }
    const gov::TaskPlan plan = gov::compile_task(governor, params.dump(), at_time(when));
    now = std::make_shared<Clock>(at_time(when));
    vouch::GuardOptions options;
    options.clock = [now = now] { return *now; };
    options.audit = vouch::Audit::off();
    options.log = [](const std::string&) {};
    options.replay_store = store;
    check = std::make_unique<gov::TaskGrantGuard>(vouch::Guard(bank_policy(vector), std::move(options)),
                                                  governor.did());
    const std::string anchors = vector.at("signing").at("call").at("anchors").dump();
    const std::string grant = plan.grants.at("transfer");
    sign = [worker, grant, anchors, when] {
      gov::CallSigning at_when;
      at_when.now = at_time(when);
      return gov::sign_governed_call(worker, grant, "transfer", kTransfer, "bank-tool", anchors, at_when)
          .credential;
    };
  }

  // The calls the tool still lets through, one fresh credential each.
  int calls_left() {
    int left = 0;
    while (left < 100 && check->check(sign(), "transfer", kTransfer).allowed()) left++;
    return left;
  }
};

// The replay key the guard marks for `credential`.
static std::string replay_key_of(const std::string& credential) {
  const Json read = Json::parse(credential);
  const Json& issuer = read.at("issuer");
  for (const Json& proof : read.at("proof").as_list()) {
    if (proof.at("cryptosuite").as_text() != "eddsa-jcs-2022") continue;
    return vouch::replay_key(issuer.is_text() ? issuer.as_text() : issuer.at("id").as_text(),
                             proof.at("proofValue").as_text());
  }
  throw vouch::VouchError("no eddsa-jcs-2022 proof");
}

static void a_call_refused_after_the_grant_rule_takes_no_call() {
  TransferTool tool;
  // This credential was used already, elsewhere on the same store: the guard's
  // mark refuses it, after the grant's rule said yes.
  const std::string used = tool.sign();
  const std::chrono::duration<double> since = tool.now->time_since_epoch();
  CHECK(tool.store->check_and_mark(replay_key_of(used), since.count() + 3600, since.count()));
  const vouch::Decision refused = tool.check->check(used, "transfer", kTransfer);
  CHECK(!refused.allowed());
  CHECK(refused.reason() == vouch::REASON_ALREADY_USED);
  // A credential that does not verify is refused too.
  Json wrong = Json::parse(tool.sign());
  Json subject = wrong.at("credentialSubject");
  Json intent = subject.at("intent");
  intent.set("target", Json::text("other-tool"));
  subject.set("intent", std::move(intent));
  wrong.set("credentialSubject", std::move(subject));
  CHECK(!tool.check->check(wrong.dump(), "transfer", kTransfer).allowed());
  // The grant still has both of its calls.
  CHECK(tool.calls_left() == 2);
}

static void many_calls_at_once_never_run_past_the_grant() {
  TransferTool tool;
  std::vector<std::string> credentials;
  for (int i = 0; i < 24; i++) credentials.push_back(tool.sign());
  std::atomic<int> allowed{0};
  std::atomic<bool> start{false};
  std::vector<std::thread> threads;
  for (const std::string& credential : credentials) {
    threads.emplace_back([&tool, &allowed, &start, &credential] {
      while (!start.load()) std::this_thread::yield();
      if (tool.check->check(credential, "transfer", kTransfer).allowed()) allowed++;
    });
  }
  start = true;
  for (std::thread& thread : threads) thread.join();
  CHECK(allowed.load() == 2);
}

static void every_input_of_the_shared_vector_gets_its_level() {
  const Json vector = vector_of("governor/vector.json");
  const auto owner = person(vector, "owner");
  const auto governor = person(vector, "governor");
  const auto worker = person(vector, "worker");
  for (const Json& one : vector.at("levels").as_list()) {
    std::string from = vector.at("compile").at("request").at("now").as_text();
    if (const Json* signed_one = one.at("request").find("owner_signature")) {
      from = member(signed_one->at("credential"), "validFrom", from);
    }
    const auto now = std::make_shared<Clock>(at_time(from));
    const vouch::Guard guard =
        guard_at(gov::input_policy(owner.did(), governor.did(), std::nullopt, vector.at("pins").dump()), now);
    gov::InputLevels levels(guard, owner.did());
    levels.worker_did(worker.did());
    const std::string got = levels.assign(one.at("request").dump());
    if (canonical(Json::parse(got)) != canonical(one.at("assignment"))) {
      std::cerr << "FAIL levels " << one.at("name").as_text() << ": " << got << "\n";
      failures++;
    }
  }
}

static void an_owner_request_counts_once() {
  const vouch::AgentIdentity owner = vouch::AgentIdentity::create(), governor = vouch::AgentIdentity::create();
  const auto now = std::make_shared<Clock>(std::chrono::system_clock::now());
  const std::string content = "\"pay the rent\"";
  Json request = Json::object();
  request.set("owner_policy", Json::text("pay the rent"));
  request.set("owner_signature", Json::object())
      .set("credential", Json::parse(gov::sign_owner_request(owner, content, governor.did())));
  const vouch::Guard guard =
      guard_at(gov::input_policy(owner.did(), governor.did(), std::nullopt, pins_of({&owner})), now);
  *now = std::chrono::system_clock::now();
  const gov::InputLevels levels(guard, owner.did());
  CHECK(Json::parse(levels.assign(request.dump())).at("denied").dump() == "[]");
  CHECK(Json::parse(levels.assign(request.dump())).at("denied").dump() != "[]");
}

// One tool that can also misbehave.
struct Tool {
  std::optional<uint64_t> held;
  std::string mode = "ok";
  std::vector<uint64_t> published;

  std::vector<uint64_t> take(const std::string& state) {
    const auto epoch =
        static_cast<uint64_t>(Json::parse(state).at("credentialSubject").at("authorityEpoch").as_number());
    published.push_back(epoch);
    if (mode == "fail") throw std::runtime_error("down");
    if (mode == "deaf") return {};
    if (mode != "stuck") held = held ? std::max(*held, epoch) : epoch;
    if (!held) return {};
    return {*held};
  }
};

// A store a test can copy, put back and wipe.
struct Kept : vouch::LimitStore {
  std::map<std::string, std::string> all;
  std::optional<std::string> read(const std::string& key) override {
    const auto found = all.find(key);
    if (found == all.end()) return std::nullopt;
    return found->second;
  }
  bool swap(const std::string& key, const std::optional<std::string>& old, const std::string& value,
            std::optional<double>) override {
    if (read(key) != old) return false;
    all[key] = value;
    return true;
  }
};

static void the_epoch_cases_of_the_shared_vector_hold() {
  const Json vector = vector_of("governor/vector.json");
  const auto governor = person(vector, "governor");
  const std::string worker = person(vector, "worker").did();
  for (const Json& one : vector.at("epoch").as_list()) {
    const auto store = std::make_shared<Kept>();
    Tool tool;
    std::map<std::string, std::string> saved;
    const auto open = [&] {
      auto out = std::make_unique<gov::IssuingEpochs>(
          governor, [&](const std::string& state) { return tool.take(state); });
      out->store(store);
      return out;
    };
    auto issuing = open();
    int at = 0;
    for (const Json& step : one.at("steps").as_list()) {
      const std::string op = step.at("op").as_text();
      if (op == "new") {
        issuing = open();
      } else if (op == "mode") {
        tool.mode = step.at("mode").as_text();
      } else if (op == "save") {
        saved = store->all;
      } else if (op == "restore") {
        store->all = saved;
      } else if (op == "wipe") {
        store->all.clear();
      } else {
        const size_t before = tool.published.size();
        std::optional<uint64_t> epoch;
        std::string why;
        try {
          epoch = op == "start"    ? issuing->start(worker)
                  : op == "cancel" ? issuing->cancel(worker)
                                   : issuing->read(worker);
        } catch (const vouch::VouchError& e) {
          why = e.what();
        }
        Json published = Json::array();
        for (size_t i = before; i < tool.published.size(); i++) {
          published.push(Json::integer(static_cast<int64_t>(tool.published[i])));
        }
        const std::string stored = store->all.empty() ? "" : store->all.begin()->second;
        const bool same = epoch.has_value() == step.at("ok").as_boolean() &&
                          (!epoch || std::to_string(*epoch) == step.at("epoch").dump()) &&
                          published.dump() == step.at("published").dump() && stored == member(step, "stored");
        if (!same) {
          std::cerr << "FAIL epoch " << one.at("name").as_text() << ", step " << at << ": " << why << " published "
                    << published.dump() << " stored " << stored << "\n";
          failures++;
        }
      }
      at++;
    }
  }
}

static void a_cancel_after_a_restart_reaches_the_tools_and_a_wrong_key_does_not() {
  const vouch::AgentIdentity governor = vouch::AgentIdentity::create(), other = vouch::AgentIdentity::create();
  const std::string worker = "did:web:worker.example";
  // The governor's pin with both keys; its did:key names the Ed25519 one.
  Json trusted = Json::object();
  Json& pin = trusted.set(governor.did(), Json::object());
  pin.set("ed25519", Json());
  pin.set("mldsa", Json::text(mldsa_of(governor)));
  const auto tool = std::make_shared<vouch::AuthorityEpochs>(trusted.dump());
  const std::string path = (scratch / "epochs.json").string();
  const auto open = [&](const vouch::AgentIdentity& signer) {
    auto out = std::make_unique<gov::IssuingEpochs>(signer, gov::publish_to({tool}));
    out->store(std::make_shared<vouch::FileLimitStore>(path));
    return out;
  };
  const auto first = open(governor);
  CHECK(first->start(worker) == 0);
  CHECK_THROWS(first->start(worker));
  const auto restarted = open(governor);
  CHECK(restarted->cancel(worker) == 1);
  CHECK(restarted->read(worker) == 1);
  CHECK(tool->epoch(worker) == 1);
  const auto wrong = open(other);
  CHECK_THROWS(wrong->start(worker));
  CHECK_THROWS(wrong->read(worker));
  CHECK(tool->epoch(worker) == 1);
  CHECK(tool->publish(gov::end_worker_authority(governor, worker, 1)) == 2);
  CHECK_THROWS(tool->publish(gov::end_worker_authority(other, worker, 5)));
}

static void the_decision_record_is_the_shared_one() {
  const Json vector = vector_of("governor/vector.json");
  const Json& record = vector.at("record").at("record");
  CHECK(canonical(Json::parse(gov::build_decision_record(vector.at("record").at("request").dump()))) ==
        canonical(record));
  const auto governor = person(vector, "governor");
  CHECK_THROWS(gov::sign_decision_record(record.dump(), person(vector, "mallory")));
  const std::string signed_record = gov::sign_decision_record(record.dump(), governor);
  const std::string governors = vouch::multikey::encode_mldsa_public(vouch::detail::base64_bytes(
      vector.at("people").at("governor").at("mldsaPublicKey").as_text()));
  CHECK(gov::verify_decision_record(signed_record, governor.did(), std::nullopt, governors).ok);
  Json changed = Json::parse(signed_record);
  changed.set("verdict", Json::text("deny"));
  CHECK(!gov::verify_decision_record(changed.dump(), governor.did(), std::nullopt, governors).ok);
  vouch::AuditTrail trail((scratch / "trail.jsonl").string());
  CHECK(!gov::append_decision_record(trail, signed_record).empty());
}

static std::vector<std::string> texts_of(const Json& list) {
  std::vector<std::string> out;
  for (const Json& one : list.as_list()) out.push_back(one.as_text());
  return out;
}
static std::vector<std::string> dumps_of(const Json& list) {
  std::vector<std::string> out;
  for (const Json& one : list.as_list()) out.push_back(one.dump());
  return out;
}
static uint64_t uint_of(const Json& value) { return std::stoull(value.dump()); }

static vouch::pacing::Census census_of(const Json& from) {
  return {from.at("operator").as_text(), from.at("root").as_text(), uint_of(from.at("cardinality")),
          texts_of(from.at("deviceDids")), from.at("commitmentDigest").as_text()};
}

static void check_census(const Json& one, const vouch::pacing::CensusAnswer& got) {
  CHECK(got.reasons == texts_of(one.at("reasons")));
  CHECK(got.census.has_value() == !one.at("census").is_null());
  if (!got.census) return;
  const vouch::pacing::Census wanted = census_of(one.at("census"));
  CHECK(got.census->operator_did == wanted.operator_did);
  CHECK(got.census->root == wanted.root);
  CHECK(got.census->cardinality == wanted.cardinality);
  CHECK(got.census->device_dids == wanted.device_dids);
  CHECK(got.census->commitment_digest == wanted.commitment_digest);
  CHECK(Json::parse(got.census->commitment_json()).at("root").as_text() == wanted.root);
}

static void the_shared_census_vectors_hold() {
  const Json file = vector_of("pacing/vector.json");
  const Json& vector = file.at("census");
  const std::string keys = vector.at("publicKeys").dump();
  for (const Json& one : vector.at("build").as_list()) {
    check_census(one, vouch::pacing::build_census(one.at("operator").as_text(), dumps_of(one.at("enrollments")), keys));
  }
  for (const Json& one : vector.at("chain").as_list()) {
    check_census(one, vouch::pacing::chain_census(
                          census_of(one.at("prior")), one.at("period").as_text(), dumps_of(one.at("enrollments")),
                          dumps_of(one.at("decommissions")), dumps_of(one.at("priorEnrollments")), keys));
    CHECK(vouch::pacing::census_device_dids(dumps_of(one.at("enrollments"))) == texts_of(one.at("deviceDids")));
  }

  const vouch::AgentIdentity owner = vouch::AgentIdentity::create();
  Json own = Json::object();
  own.set(owner.did(), Json::text(multikey_of(owner.did())));
  const std::string record =
      vouch::pacing::enroll_census_device(owner, "did:web:gpu.example", "serial-1", "{\"quote\":\"q\"}");
  const auto built = vouch::pacing::build_census(owner.did(), {record}, own.dump());
  CHECK(built.census.has_value() && built.census->contains("did:web:gpu.example"));
  const std::string gone = vouch::pacing::decommission_census_device(
      owner, "did:web:gpu.example", "2027-01", "retired", built.census.value().commitment_digest);
  const auto next = vouch::pacing::chain_census(built.census.value(), "2027-01", {}, {gone}, {record}, own.dump());
  CHECK(next.census.has_value() && next.census->cardinality == 0);
}

int main(int, char** argv) {
  std::error_code problem;
  const fs::path here = fs::canonical(argv[0], problem).parent_path();
  vectors = here / ".." / ".." / ".." / "test-vectors";
  char pattern[] = "/tmp/vouch-limits-XXXXXX";
  const char* made = mkdtemp(pattern);
  if (made == nullptr) return 2;
  scratch = made;

  const std::pair<const char*, void (*)()> tests[] = {
      {"the_shared_budget_vectors_hold", the_shared_budget_vectors_hold},
      {"a_budget_cannot_be_passed", a_budget_cannot_be_passed},
      {"a_total_survives_a_new_store_on_the_same_file", a_total_survives_a_new_store_on_the_same_file},
      {"a_limit_file_that_went_away_refuses", a_limit_file_that_went_away_refuses},
      {"a_file_store_waits_as_long_as_it_is_told", a_file_store_waits_as_long_as_it_is_told},
      {"a_store_that_cannot_answer_refuses", a_store_that_cannot_answer_refuses},
      {"spends_at_the_same_time_never_pass_the_limit", spends_at_the_same_time_never_pass_the_limit},
      {"many_spenders_at_once_spend_exactly_the_cap", many_spenders_at_once_spend_exactly_the_cap},
      {"a_store_that_keeps_losing_is_busy_after_twenty_swaps", a_store_that_keeps_losing_is_busy_after_twenty_swaps},
      {"a_whole_number_from_the_core_is_exact", a_whole_number_from_the_core_is_exact},
      {"a_receipt_whose_issuer_is_an_object_is_admitted", a_receipt_whose_issuer_is_an_object_is_admitted},
      {"a_disputed_receipt_signed_again_is_left_out_where_the_original_never_arrived",
       a_disputed_receipt_signed_again_is_left_out_where_the_original_never_arrived},
      {"a_stricter_pace_stays_after_a_restart", a_stricter_pace_stays_after_a_restart},
      {"the_pacing_sums_come_from_the_core", the_pacing_sums_come_from_the_core},
      {"the_shared_census_vectors_hold", the_shared_census_vectors_hold},
      {"the_shared_reputation_vectors_hold", the_shared_reputation_vectors_hold},
      {"a_score_and_a_ledger_work", a_score_and_a_ledger_work},
      {"the_task_cases_of_the_shared_vector_hold", the_task_cases_of_the_shared_vector_hold},
      {"compiling_signing_and_checking_a_task", compiling_signing_and_checking_a_task},
      {"a call refused after the grant rule takes no call", a_call_refused_after_the_grant_rule_takes_no_call},
      {"many calls at once never run past the grant", many_calls_at_once_never_run_past_the_grant},
      {"every_input_of_the_shared_vector_gets_its_level", every_input_of_the_shared_vector_gets_its_level},
      {"an_owner_request_counts_once", an_owner_request_counts_once},
      {"the_epoch_cases_of_the_shared_vector_hold", the_epoch_cases_of_the_shared_vector_hold},
      {"a_cancel_after_a_restart_reaches_the_tools_and_a_wrong_key_does_not", a_cancel_after_a_restart_reaches_the_tools_and_a_wrong_key_does_not},
      {"the_decision_record_is_the_shared_one", the_decision_record_is_the_shared_one},
  };
  for (const auto& [name, test] : tests) {
    try {
      test();
    } catch (const std::exception& e) {
      std::cerr << "FAIL " << name << ": " << e.what() << "\n";
      failures++;
    }
  }
  fs::remove_all(scratch, problem);
  std::cout << (failures == 0 ? "all limit tests passed" : "limit tests failed") << "\n";
  return failures == 0 ? 0 : 1;
}
