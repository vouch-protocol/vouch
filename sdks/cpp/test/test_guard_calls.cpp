// What a call must name as its resource, the guard's reasons, and the caller's
// workload read from its client certificate.
//
//   make test_guard_calls && LD_LIBRARY_PATH=../lib ./test_guard_calls
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include "vouch_guard.hpp"

namespace fs = std::filesystem;
using vouch::guard_detail::Json;

static int failures = 0;
static void check(bool ok, const std::string& what) {
  if (!ok) {
    ++failures;
    std::printf("FAILED: %s\n", what.c_str());
  }
}

static const char* AGENT = "spiffe://example.org/ns/prod/sa/agent";

static Json read_json(const fs::path& path) {
  std::ifstream in(path);
  std::stringstream text;
  text << in.rdbuf();
  return Json::parse(text.str());
}

static std::vector<std::string> chain_of(const Json& vector, const std::string& name) {
  for (const Json& each : vector.at("cases").as_list()) {
    if (each.at("name").as_text() != name) continue;
    std::vector<std::string> out;
    for (const Json& pem : each.at("chain").as_list()) out.push_back(pem.as_text());
    return out;
  }
  std::printf("no case %s\n", name.c_str());
  std::exit(1);
}

static std::map<std::string, std::string> bundles_of(const Json& vector) {
  std::map<std::string, std::string> out;
  const Json& bundles = vector.at("bundles");
  for (const std::string& domain : bundles.names()) {
    for (const Json& pem : bundles.at(domain).as_list()) out[domain] += pem.as_text();
  }
  return out;
}

static std::string reason_of(const vouch::PeerCertificate& reader,
                             const std::vector<std::string>& chain,
                             std::chrono::system_clock::time_point at) {
  try {
    reader.read(chain, at);
    return "";
  } catch (const vouch::PeerCertificateError& e) {
    return e.reason();
  }
}

static std::string iso(std::time_t at) {
  char text[32];
  std::tm parts{};
  gmtime_r(&at, &parts);
  std::strftime(text, sizeof text, "%Y-%m-%dT%H:%M:%SZ", &parts);
  return text;
}

static void call_resource_vectors(const fs::path& vectors) {
  const Json vector = read_json(vectors / "call-resource/vector.json");
  for (const Json& each : vector.at("cases").as_list()) {
    const std::string name = each.at("name").as_text();
    const std::string resource_template = each.at("template").as_text_or_empty();
    std::string made;
    bool refused = false;
    try {
      made = vouch::call_resource(each.at("arguments").as_text(), resource_template);
    } catch (const vouch::VouchError&) {
      refused = true;
    }
    if (each.at("resource").is_null()) {
      check(refused, "call_resource refuses: " + name);
    } else {
      check(!refused && made == each.at("resource").as_text(), "call_resource: " + name);
    }
  }
}

static void certificate_vectors(const fs::path& vectors) {
  const Json vector = read_json(vectors / "spiffe/peer-certificates.json");
  // 2026-12-01T12:00:00Z, the time the certificates were made for.
  const auto now = std::chrono::system_clock::from_time_t(1796126400);
  int checked = 0;
  for (const Json& each : vector.at("cases").as_list()) {
    if (each.find("needsSignatureCheck") != nullptr) continue;
    const std::string name = each.at("name").as_text();
    // A reader of its own: it remembers the intermediates it has seen.
    const vouch::PeerCertificate yes(bundles_of(vector), [](const vouch::SignatureCheck&) { return true; });
    std::vector<std::string> chain;
    for (const Json& pem : each.at("chain").as_list()) chain.push_back(pem.as_text());
    if (each.at("spiffeId").is_null()) {
      check(reason_of(yes, chain, now) == each.at("reason").as_text(), "certificate: " + name);
    } else {
      check(reason_of(yes, chain, now).empty() && yes.read(chain, now) == each.at("spiffeId").as_text(),
            "certificate: " + name);
    }
    ++checked;
  }
  check(checked > 20, "the certificate cases ran");

  // Without a signature check of yours, the core checks Ed25519 and ECDSA
  // P-256, and names what it does not take.
  const vouch::PeerCertificate plain(bundles_of(vector));
  check(plain.read(chain_of(vector, "a long-lived workload")) == AGENT, "Ed25519 needs no check");
  check(plain.read(chain_of(vector, "a long-lived ECDSA workload"), now) == AGENT, "ECDSA P-256 needs no check");
  try {
    plain.read(chain_of(vector, "a long-lived RSA workload"), now);
    check(false, "RSA needs a check of yours");
  } catch (const vouch::PeerCertificateError& e) {
    check(e.reason() == "svid_untrusted" && std::string(e.what()).find("RSA (rsa-sha256)") != std::string::npos,
          "the refusal names RSA");
  }
  for (const char* name : {"a long-lived ECDSA workload", "a long-lived RSA workload"}) {
    int asked = 0;
    const vouch::PeerCertificate counted(bundles_of(vector), [&asked](const vouch::SignatureCheck& q) {
      ++asked;
      check(!q.public_key.empty() && !q.message.empty() && !q.signature.empty(), "the question is whole");
      return false;
    });
    check(reason_of(counted, chain_of(vector, name), now) == "svid_untrusted" && asked > 0,
          std::string("a no refuses: ") + name);
  }

  const Json p256 = read_json(vectors / "spiffe/p256-certificates.json");
  int p256_checked = 0;
  for (const Json& each : p256.at("cases").as_list()) {
    const std::string name = each.at("name").as_text();
    const Json* differs = each.find("builtIn");
    const Json& expected = differs != nullptr ? *differs : each;
    const vouch::PeerCertificate reader(bundles_of(p256));
    std::vector<std::string> chain;
    for (const Json& pem : each.at("chain").as_list()) chain.push_back(pem.as_text());
    std::string id, reason, said;
    try {
      id = reader.read(chain, now);
    } catch (const vouch::PeerCertificateError& e) {
      reason = e.reason();
      said = e.what();
    }
    if (expected.at("spiffeId").is_null()) {
      check(id.empty() && reason == expected.at("reason").as_text(), "p256: " + name);
      if (differs != nullptr) {
        check(said.find("is signed with " + differs->at("names").as_text() + ".") != std::string::npos,
              "p256 names it: " + name);
      }
    } else {
      check(id == expected.at("spiffeId").as_text(), "p256: " + name);
    }
    ++p256_checked;
  }
  check(p256_checked >= 15, "the P-256 cases ran");

  check(reason_of(plain, {}, now) == "svid_unavailable", "no certificate");
  check(!plain.read_or_none({"junk"}).has_value(), "junk is no certificate");
  try {
    vouch::PeerCertificate broken({{"example.org", "junk"}});
    check(false, "a broken bundle stops the start");
  } catch (const vouch::VouchError&) {
  }
}

static void guard_reads_certificates(const fs::path& vectors) {
  const Json vector = read_json(vectors / "spiffe/peer-certificates.json");
  char* err = nullptr;
  const std::string keys = vouch::detail::take(vouch_generate_ed25519(&err), err);
  const Json key = Json::parse(keys);
  const std::string did = key.at("did_key").as_text();
  const std::string seed = key.at("seed_b64").as_text();
  const std::string method = did + "#" + did.substr(std::string("did:key:").size());
  const std::time_t now = std::time(nullptr);
  const std::string binding = vouch::attach_proof(
      "{\"@context\":[\"https://www.w3.org/ns/credentials/v2\",\"https://vouch-protocol.com/contexts/v1\"],"
      "\"type\":[\"VerifiableCredential\",\"VouchSpiffeBinding\"],"
      "\"id\":\"urn:uuid:5f0c6f5e-8d2a-4f7e-9a51-0b6f2c1d7e42\",\"issuer\":\"" +
          did + "\",\"validFrom\":\"" + iso(now - 60) + "\",\"validUntil\":\"" + iso(now + 3600) +
          "\",\"credentialSubject\":{\"id\":\"" + did + "\",\"spiffeId\":\"" + AGENT +
          "\",\"trustDomain\":\"example.org\"}}",
      seed, method, iso(now));

  const vouch::Agent agent = vouch::Agent::load(did, seed, key.at("public_b64").as_text());
  const auto credential = [&](const std::string& action, const std::string& resource) {
    return agent.sign(action, "crm", resource);
  };

  const vouch::Rules rules = vouch::Rules("crm").trusted_root(did).allow("read_customer", "customers/**");
  const auto gate = [&](bool reads) {
    vouch::GuardOptions options;
    options.audit = vouch::Audit::off();
    options.spiffe = vouch::SpiffeBindings(std::vector<std::string>{binding});
    if (reads) options.peer_certificate = std::make_shared<const vouch::PeerCertificate>(bundles_of(vector));
    return std::make_unique<vouch::Guard>(rules.policy(), options);
  };
  const auto guard = gate(true);
  const auto ask = [&](const char* passed, const char* workload) {
    vouch::Call call("read_customer", "customers/7");
    if (passed != nullptr) call.peer_spiffe_id = passed;
    if (workload != nullptr) call.peer_certificate = chain_of(vector, workload);
    const vouch::Decision d = guard->check(credential("read_customer", "customers/7"), call);
    return d.allowed();
  };
  check(ask(nullptr, "a long-lived workload"), "the workload comes from the certificate");
  check(ask("spiffe://example.org/other", "a long-lived workload"), "a passed ID does not count");
  check(!ask(AGENT, "another long-lived workload"), "a passed ID cannot beat the certificate");
  check(!ask(AGENT, nullptr), "a passed ID cannot stand in for a certificate");
  for (const char* name : {"two SPIFFE IDs", "a web address only", "a partner's authority signs our ID",
                           "a trust domain nobody accepts", "expired"}) {
    check(!ask(AGENT, name), std::string("refused: ") + name);
  }

  // With no reader, a certificate on the call still silences the passed ID.
  const auto unread = gate(false);
  vouch::Call call("read_customer", "customers/7");
  call.peer_spiffe_id = AGENT;
  check(unread->check(credential("read_customer", "customers/7"), call).allowed(), "a passed ID works alone");
  call.peer_certificate = chain_of(vector, "a long-lived workload");
  const vouch::Decision refused = unread->check(credential("read_customer", "customers/7"), call);
  check(refused.detail() == "no SPIFFE ID from the mTLS peer", "no reader, so no workload");

  // A reader on a guard that checks no workspace stops the start.
  {
    vouch::GuardOptions options;
    options.audit = vouch::Audit::off();
    options.peer_certificate = std::make_shared<const vouch::PeerCertificate>(bundles_of(vector));
    std::string said;
    try {
      vouch::Guard unused(rules.policy(), options);
    } catch (const vouch::PolicyError& e) {
      said = e.what();
    }
    check(said.rfind("peer_certificate says which workspace a call comes from, and the guard does not check it.", 0) == 0,
          "a reader needs SPIFFE bindings");
  }

  // A tool call reads the certificate too.
  const std::string params = "{\"name\":\"read_customer\",\"arguments\":{\"id\":7},\"_meta\":{"
                             "\"com.vouch-protocol/credential\":" +
                             Json::text(credential("read_customer", "customers/7")).dump() + "}}";
  check(guard->check_tool_call(params, "customers/{id}", "", "", chain_of(vector, "a long-lived workload"))
            .allowed(),
        "a tool call reads the certificate");

  // A tool that exists but is not allowed, and a resource outside the template.
  vouch::GuardOptions quiet;
  quiet.audit = vouch::Audit::off();
  vouch::Guard open(rules.policy(), quiet);
  const auto tool = [&](const std::string& name, const std::string& id, const std::string& resource) {
    const std::string body = "{\"name\":\"" + name + "\",\"arguments\":{\"id\":" + id +
                             "},\"_meta\":{\"com.vouch-protocol/credential\":" +
                             Json::text(credential(name, resource)).dump() + "}}";
    return open.check_tool_call(body, "customers/{id}");
  };
  check(tool("read_customer", "7", "customers/7").allowed(), "the allowed call");
  check(tool("delete_customer", "7", "customers/7").reason() == vouch::GuardReason::NoMatchingRule,
        "a tool that is not allowed");
  check(tool("read_customer", "8", "customers/7").reason() == vouch::GuardReason::Mismatch,
        "another customer");
  check(!tool("read_customer", "\"../admin\"", "customers/7").allowed(), "outside the template");
}

int main(int argc, char** argv) {
  const fs::path vectors =
      argc > 1 ? fs::path(argv[1])
               : (fs::absolute(argv[0]).parent_path() / "../../../test-vectors").lexically_normal();
  call_resource_vectors(vectors);
  certificate_vectors(vectors);
  guard_reads_certificates(vectors);
  if (failures == 0) std::printf("guard calls: all checks passed\n");
  return failures == 0 ? 0 : 1;
}
