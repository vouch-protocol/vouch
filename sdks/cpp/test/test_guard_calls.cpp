// What a call must name as its resource, the guard's reasons, and the caller's
// workload read from its client certificate.
//
//   make test_guard_calls && LD_LIBRARY_PATH=../lib ./test_guard_calls
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <set>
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
  // Every case, checked by the core, in the shared file and in the one for keys
  // and signatures.
  int checked = 0;
  for (const char* file : {"spiffe/peer-certificates.json", "spiffe/svid-certificates.json"}) {
    const Json cases = read_json(vectors / file);
    for (const Json& each : cases.at("cases").as_list()) {
      const std::string name = each.at("name").as_text();
      // A reader of its own: it remembers the intermediates it has seen.
      const vouch::PeerCertificate reader(bundles_of(cases));
      std::vector<std::string> chain;
      for (const Json& pem : each.at("chain").as_list()) chain.push_back(pem.as_text());
      std::string id, reason, said;
      try {
        id = reader.read(chain, now);
      } catch (const vouch::PeerCertificateError& e) {
        reason = e.reason();
        said = e.what();
      }
      if (each.at("spiffeId").is_null()) {
        check(id.empty() && reason == each.at("reason").as_text(), "certificate: " + name);
        const Json* detail = each.find("detail");
        check(said == (detail != nullptr ? reason + ": " + detail->as_text() : reason), "plain words: " + name);
      } else {
        check(id == each.at("spiffeId").as_text(), "certificate: " + name);
      }
      ++checked;
    }
  }
  check(checked > 50, "the certificate cases ran");

  // A check of your own takes the place of the core's.
  const vouch::PeerCertificate plain(bundles_of(vector));
  for (const char* name : {"a long-lived ECDSA workload", "a long-lived RSA workload"}) {
    check(plain.read(chain_of(vector, name), now) == AGENT, std::string("the core checks: ") + name);
    int asked = 0;
    const vouch::PeerCertificate counted(bundles_of(vector), [&asked](const vouch::SignatureCheck& q) {
      ++asked;
      check(!q.public_key.empty() && !q.message.empty() && !q.signature.empty(), "the question is whole");
      return false;
    });
    check(reason_of(counted, chain_of(vector, name), now) == "svid_untrusted" && asked > 0,
          std::string("a no refuses: ") + name);
  }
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

  const vouch::AgentIdentity agent = vouch::AgentIdentity::load(did, seed, key.at("public_b64").as_text());
  // This is about certificates, so the agent holds the Ed25519 key alone and
  // the guard takes that alone.
  const auto credential = [&](const std::string& action, const std::string& resource) {
    vouch::SignOptions options;
    options.post_quantum = false;
    return agent.sign(action, "crm", resource, options);
  };

  const vouch::Rules rules =
      vouch::Rules::from_json(
          R"({"version": 1, "target": "crm", "rules": [], "credential": {"requirePostQuantum": false}})")
          .trusted_root(did)
          .allow("read_customer", "customers/**");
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

// A client can name a new signature type on every call: the log says the
// reason once, with the first detail.
static void each_reason_told_once(const fs::path& vectors) {
  const Json cases = read_json(vectors / "spiffe/svid-certificates.json");
  const auto now = std::chrono::system_clock::from_time_t(1796126400);
  const vouch::PeerCertificate reader(bundles_of(cases));
  const std::string pem = chain_of(cases, "a SHA-1 signature").at(0);
  std::string body;
  std::istringstream lines(pem);
  for (std::string line; std::getline(lines, line);) {
    if (line.rfind("-----", 0) != 0) body += line;
  }
  const std::string leaf = vouch::guard_detail::from_base64(body);
  // sha1WithRSAEncryption, 1.2.840.113549.1.1.5, in the certificate and in its signature.
  const std::string oid("\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x05", 11);
  std::vector<size_t> at;
  for (size_t i = leaf.find(oid); i != std::string::npos; i = leaf.find(oid, i + 1)) at.push_back(i);
  check(at.size() == 2, "the signature type is in two places");
  std::ostringstream said;
  std::streambuf* before = std::clog.rdbuf(said.rdbuf());
  std::set<std::string> details;
  // 100 certificates, each with a signature type of its own.
  for (int last = 0x10; last < 0x74; ++last) {
    std::string patched = leaf;
    for (size_t i : at) patched[i + oid.size() - 1] = static_cast<char>(last);
    try {
      (void)reader.read({patched}, now);
      check(false, "a signature type of its own is refused");
    } catch (const vouch::PeerCertificateError& e) {
      check(e.reason() == "svid_untrusted", "the reason stays fixed");
      details.insert(e.what());
    }
    check(!reader.read_or_none({patched}, now).has_value(), "read_or_none refuses it");
  }
  std::clog.rdbuf(before);
  check(details.size() == 100, "each refusal says its own detail");
  const std::string log = said.str();
  size_t told = 0;
  for (size_t i = log.find("Vouch Protocol:"); i != std::string::npos; i = log.find("Vouch Protocol:", i + 1)) ++told;
  check(told == 1, "the reason is told once");
  check(log.find("1.2.840.113549.1.1.16") != std::string::npos, "with the first detail");
}

int main(int argc, char** argv) {
  const fs::path vectors =
      argc > 1 ? fs::path(argv[1])
               : (fs::absolute(argv[0]).parent_path() / "../../../test-vectors").lexically_normal();
  call_resource_vectors(vectors);
  certificate_vectors(vectors);
  guard_reads_certificates(vectors);
  each_reason_told_once(vectors);
  if (failures == 0) std::printf("guard calls: all checks passed\n");
  return failures == 0 ? 0 : 1;
}
