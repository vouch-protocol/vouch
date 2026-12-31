// The shared cases in test-vectors/http-call, played through vouch::HttpGuard.
//   make test_http_guard && LD_LIBRARY_PATH=../lib ./test_http_guard

#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "pinned_keys.hpp"
#include "vouch_http_guard.hpp"

namespace fs = std::filesystem;
using vouch::detail::Json;

static int failures = 0;

static void check(bool ok, const std::string& name) {
  if (!ok) {
    std::printf("  FAIL %s\n", name.c_str());
    failures++;
  }
}

static std::string text_of(const Json& from, const char* name) {
  const Json* found = from.find(name);
  return found != nullptr && !found->is_null() ? found->as_text() : std::string();
}

static std::string iso(std::time_t at) {
  char text[32];
  std::tm parts{};
  gmtime_r(&at, &parts);
  std::strftime(text, sizeof text, "%Y-%m-%dT%H:%M:%SZ", &parts);
  return text;
}

// A guard that checks the caller's workload: the signer binds itself to
// peer.spiffeId, and the guard reads certificates with peer.bundles.
static void check_workload(vouch::GuardOptions& options, const std::string& did, const std::string& seed,
                           const Json& peer) {
  const std::time_t now = std::time(nullptr);
  const std::string binding = vouch::attach_proof(
      "{\"@context\":[\"https://www.w3.org/ns/credentials/v2\",\"https://vouch-protocol.com/contexts/v1\"],"
      "\"type\":[\"VerifiableCredential\",\"VouchSpiffeBinding\"],"
      "\"id\":\"urn:uuid:5f0c6f5e-8d2a-4f7e-9a51-0b6f2c1d7e42\",\"issuer\":\"" +
          did + "\",\"validFrom\":\"" + iso(now - 60) + "\",\"validUntil\":\"" + iso(now + 3600) +
          "\",\"credentialSubject\":{\"id\":\"" + did + "\",\"spiffeId\":\"" + peer.at("spiffeId").as_text() +
          "\",\"trustDomain\":\"example.org\"}}",
      seed, did + "#" + did.substr(std::string("did:key:").size()), iso(now));
  std::map<std::string, std::string> bundles;
  for (const std::string& domain : peer.at("bundles").names()) {
    for (const Json& pem : peer.at("bundles").at(domain).as_list()) bundles[domain] += pem.as_text();
  }
  options.spiffe = vouch::SpiffeBindings(std::vector<std::string>{binding});
  options.peer_certificate = std::make_shared<const vouch::PeerCertificate>(bundles);
}

// A guard for one agent. With `agent`, the guard pins both of its keys and
// asks for both proofs. With `peer`, it checks the caller's workload; the
// binding there carries the Ed25519 proof alone, so the guard takes that
// alone, as in test_guard_calls.cpp.
static vouch::Guard guard_for(const std::string& did, const Json& allow, const std::string& target,
                              int64_t max_bytes, const vouch::AgentIdentity* agent, const std::string& seed = "",
                              const Json* peer = nullptr) {
  Json rules_allowed = Json::array();
  for (const Json& resource : allow.as_list()) {
    Json one = Json::object();
    one.set("action", Json::text("*"));
    one.set("resource", resource);
    rules_allowed.push(std::move(one));
  }
  Json rule = Json::object();
  rule.set("did", Json::text(did));
  rule.set("allow", std::move(rules_allowed));
  Json rules = Json::array();
  rules.push(std::move(rule));
  Json issuers = Json::array();
  issuers.push(Json::text(did));
  Json trust = Json::object();
  trust.set("issuers", std::move(issuers));
  if (agent != nullptr) trust.set("keys", Json::parse(pinned_keys({agent})));
  Json checks = Json::object();
  checks.set("revocation", Json::boolean(false));
  Json limits = Json::object();
  limits.set("maxBytes", Json::integer(max_bytes));
  if (peer != nullptr) limits.set("requirePostQuantum", Json::boolean(false));
  Json policy = Json::object();
  policy.set("version", Json::integer(1));
  policy.set("target", Json::text(target));
  policy.set("trust", std::move(trust));
  policy.set("rules", std::move(rules));
  policy.set("checks", std::move(checks));
  policy.set("credential", std::move(limits));
  vouch::GuardOptions options;
  options.audit = vouch::Audit::off();
  options.log = [](const std::string&) {};
  options.replay_store = std::make_shared<vouch::MemoryReplayStore>();
  if (peer != nullptr) check_workload(options, did, seed, *peer);
  return vouch::Guard(vouch::Policy::from_json(policy.dump()), options);
}

int main(int argc, char** argv) {
  const fs::path vectors =
      argc > 1 ? fs::path(argv[1]) : fs::absolute(argv[0]).parent_path() / "../../../test-vectors";
  std::ifstream in(vectors / "http-call" / "vector.json", std::ios::binary);
  std::stringstream all;
  all << in.rdbuf();
  const Json vector = Json::parse(all.str());
  const std::string action = vector.at("action").as_text(), target = vector.at("target").as_text();
  const auto max_bytes = static_cast<int64_t>(vector.at("maxBytes").as_number());
  int cases = 0, workload_cases = 0;
  for (const Json& c : vector.at("cases").as_list()) {
    const std::string name = c.at("name").as_text();
    const Json& peer = c.at("peer");
    std::string credential;
    std::unique_ptr<vouch::Guard> made;
    if (peer.is_null()) {
      // Both keys, both pinned, both proofs.
      const vouch::AgentIdentity agent = vouch::AgentIdentity::create();
      vouch::SignOptions stated;
      if (const Json* amount = c.find("amount")) stated.amount = amount->as_number();
      credential = agent.sign(action, target, c.at("sign").as_text(), stated);
      made = std::make_unique<vouch::Guard>(guard_for(agent.did(), c.at("allow"), target, max_bytes, &agent));
    } else {
      // The workload binding is signed with the Ed25519 seed alone.
      char* err = nullptr;
      const Json key = Json::parse(vouch::detail::take(vouch_generate_ed25519(&err), err));
      const std::string did = key.at("did_key").as_text(), seed = key.at("seed_b64").as_text();
      const vouch::AgentIdentity agent = vouch::AgentIdentity::load(did, seed, key.at("public_b64").as_text());
      vouch::SignOptions ed25519_alone;
      ed25519_alone.post_quantum = false;
      credential = agent.sign(action, target, c.at("sign").as_text(), ed25519_alone);
      made = std::make_unique<vouch::Guard>(
          guard_for(did, c.at("allow"), target, max_bytes, nullptr, seed, &vector.at("peer")));
    }
    const vouch::Guard& gate = *made;
    const Json& request = c.at("request");
    const Json& route_of = c.at("route");

    vouch::HttpCall call;
    call.method = request.at("method").as_text();
    call.scheme = request.at("scheme").as_text();
    call.target = request.at("target").as_text();
    for (const Json& line : request.at("headers").as_list()) {
      call.headers.emplace_back(line.as_list()[0].as_text(), line.as_list()[1].as_text());
    }
    const std::string copies = c.at("credential").as_text();
    for (int i = 0; i < (copies == "header" ? 1 : copies == "twice" ? 2 : 0); i++) {
      call.headers.emplace_back("Vouch-Credential", credential);
    }
    if (copies == "long") {
      call.headers.emplace_back("Vouch-Credential", std::string(static_cast<size_t>(max_bytes) + 1, 'x'));
    }
    if (const Json* seen = request.find("routePath")) call.route_path = seen->as_text();
    const bool fails = request.find("bodyFails") != nullptr;
    const Json& server = request.at("server");
    call.server = {server.at("host").as_text(), static_cast<int>(server.at("port").as_number())};
    std::string body = text_of(request, "body");
    const std::string marker = "@credential@";
    const size_t at = body.find(marker);
    if (at != std::string::npos) body.replace(at, marker.size(), credential);
    call.read_body = [body, fails](size_t max) {
      if (fails) throw std::runtime_error("the client went away");
      return std::optional<std::vector<uint8_t>>(
          std::vector<uint8_t>(body.begin(), body.begin() + static_cast<long>(std::min(body.size(), max + 1))));
    };

    if (!peer.is_null()) {
      workload_cases++;
      if (!peer.at("chain").is_null()) {
        std::vector<std::string> chain;
        for (const Json& pem : peer.at("chain").as_list()) chain.push_back(pem.as_text());
        call.peer_certificate = chain;
      }
    }

    vouch::HttpRoute route;
    route.action = action;
    route.resource = text_of(route_of, "resource");
    route.bind_body = route_of.at("bindBody").as_boolean();
    for (const std::string& key : route_of.at("params").names()) {
      route.params[key] = route_of.at("params").at(key).as_text();
    }

    route.amount = text_of(route_of, "amount");
    if (const Json* none = route_of.find("bodyHasNoAmount")) route.body_has_no_amount = none->as_boolean();
    if (const Json* looks = route_of.find("bodyCredential")) route.body_credential = looks->as_boolean();
    const vouch::HttpGuard once(gate);
    const Json* sent = c.find("sent");
    for (int i = 1; i < (sent == nullptr ? 1 : static_cast<int>(sent->as_number())); i++) {
      check(once.check(call, route).allowed(), name + ": the first time");
    }
    const vouch::HttpDecision got = once.check(call, route);
    const Json& want = c.at("expect");
    cases++;
    check(got.allowed() == want.at("allowed").as_boolean(),
          name + ": " + got.decision.reason() + " " + got.decision.detail() + " " + got.decision.note());
    if (got.allowed()) check(got.looked_in_body == want.at("lookedInBody").as_boolean(), name + ": looked in the body");
    if (got.allowed() || want.find("reason") == nullptr) continue;
    check(got.decision.reason() == want.at("reason").as_text(), name + ": " + got.decision.reason());
    check(got.decision.detail() == text_of(want, "detail"), name + ": " + got.decision.detail());
    check(got.status == static_cast<int>(want.at("status").as_number()), name + ": status");
    check(got.body.rfind("{\"error\":\"refused\",\"reason\":", 0) == 0, name + ": body " + got.body);
  }
  check(cases >= 60, "the cases are there");
  check(workload_cases >= 6, "the cases with a client certificate");

  for (const Json& c : vector.at("templates").as_list()) {
    bool made = true;
    try {
      vouch::HttpRoute route;
      route.resource = c.at("resource").as_text();
    } catch (const vouch::VouchError&) {
      made = false;
    }
    check(made == c.at("works").as_boolean(), "a route with " + c.at("resource").as_text());
  }

  // Beyond the shared cases: what only a C++ host can hand over, and many threads.
  const vouch::AgentIdentity agent = vouch::AgentIdentity::create();
  Json all_allowed = Json::array();
  all_allowed.push(Json::text("**"));
  const vouch::Guard gate = guard_for(agent.did(), all_allowed, target, max_bytes, &agent);
  const vouch::HttpGuard http(gate);
  vouch::HttpRoute route;
  route.action = action;
  {
    // A byte that is not UTF-8 is not read as a Latin-1 letter.
    vouch::HttpCall call{"GET", "https", "/caf\xe9", std::nullopt, {{"Host", "api.example"}}, std::nullopt, nullptr, std::nullopt};
    call.headers.emplace_back("Vouch-Credential", agent.sign(action, target, "GET https://api.example/caf%C3%A9"));
    const vouch::HttpDecision got = http.check(call, route);
    check(!got.allowed() && got.decision.detail() == "the request target is not a plain path and query",
          "a target that is not UTF-8: " + got.decision.detail());
  }
  {
    // A POST with no way to read its body is refused, not taken as empty.
    vouch::HttpCall call{"POST", "https", "/items", std::nullopt, {{"Host", "api.example"}}, std::nullopt, nullptr, std::nullopt};
    call.headers.emplace_back(
        "Vouch-Credential",
        agent.sign(action, target,
                   "POST https://api.example/items#sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    const vouch::HttpDecision got = http.check(call, route);
    check(!got.allowed() && got.decision.detail() == "the request's body did not reach the guard",
          "a POST with no body reader: " + got.decision.detail());
  }
  for (const bool throws : {false, true}) {
    // A body that cannot be read is refused, also for a GET.
    vouch::HttpCall call{"GET", "https", "/items", std::nullopt, {{"Host", "api.example"}}, std::nullopt,
                         [throws](size_t) -> std::optional<std::vector<uint8_t>> {
                           if (throws) throw std::runtime_error("the client went away");
                           return std::nullopt;
                         },
                         std::nullopt};
    call.headers.emplace_back("Vouch-Credential", agent.sign(action, target, "GET https://api.example/items"));
    check(!http.check(call, route).allowed(), "a GET whose body cannot be read");
  }
  {
    // One HttpGuard from many threads: each fresh credential once, each replay refused.
    std::vector<std::string> credentials;
    for (int i = 0; i < 32; i++) credentials.push_back(agent.sign(action, target, "GET https://api.example/items"));
    std::vector<int> allowed(credentials.size() * 2, -1);
    std::vector<std::thread> threads;
    for (size_t t = 0; t < 8; t++) {
      threads.emplace_back([&, t] {
        for (size_t i = t; i < allowed.size(); i += 8) {
          vouch::HttpCall call{"GET", "https", "/items", std::nullopt, {{"Host", "api.example"}}, std::nullopt,
                               [](size_t) { return std::optional<std::vector<uint8_t>>(std::vector<uint8_t>()); }, std::nullopt};
          call.headers.emplace_back("Vouch-Credential", credentials[i / 2]);
          allowed[i] = http.check(call, route).allowed() ? 1 : 0;
        }
      });
    }
    for (std::thread& one : threads) one.join();
    int yes = 0;
    for (const int one : allowed) yes += one;
    check(yes == static_cast<int>(credentials.size()), "each credential is let through once across threads");
  }
  std::printf("%d cases, %d failed\n", cases, failures);
  return failures == 0 ? 0 : 1;
}
