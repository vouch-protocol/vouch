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

#include "vouch_limits.hpp"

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
        made.store(store);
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
  vouch::Agent boss = vouch::Agent::create();
  vouch::Agent agent = vouch::Agent::create();
  std::string key = multikey_of(boss.did());
  std::string credential;

  Money() {
    vouch::NewBudget budget(agent.did(), "USD");
    budget.daily = "100";
    credential = vouch::build_budget_credential(boss, budget);
  }
  vouch::BudgetVerifier verifier(std::shared_ptr<vouch::LimitStore> store) const {
    vouch::BudgetVerifier out(credential, key, agent.did());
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

int main(int, char** argv) {
  std::error_code problem;
  const fs::path here = fs::canonical(argv[0], problem).parent_path();
  vectors = here / ".." / ".." / ".." / "test-vectors";
  char pattern[] = "/tmp/vouch-limits-XXXXXX";
  const char* made = mkdtemp(pattern);
  if (made == nullptr) return 2;
  scratch = made;

  try {
    the_shared_budget_vectors_hold();
    a_budget_cannot_be_passed();
    a_total_survives_a_new_store_on_the_same_file();
    a_store_that_cannot_answer_refuses();
    spends_at_the_same_time_never_pass_the_limit();
  } catch (const std::exception& e) {
    std::cerr << "FAIL: " << e.what() << "\n";
    failures++;
  }
  fs::remove_all(scratch, problem);
  std::cout << (failures == 0 ? "all limit tests passed" : "limit tests failed") << "\n";
  return failures == 0 ? 0 : 1;
}
