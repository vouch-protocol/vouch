// Every case of test-vectors/pacing/<part>.json, played through the public
// pacing functions. A case the typed inputs cannot hold (a wrong kind of value,
// say) goes to the plain rule call instead.

#include <cmath>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <set>
#include <sstream>

#include "vouch_pacing.hpp"

namespace fs = std::filesystem;
using vouch::detail::Json;
using Time = std::chrono::system_clock::time_point;
namespace inner = vouch::pacing::pacing_detail;

static int failures = 0;
#define CHECK(what)                                                                  \
  do {                                                                               \
    if (!(what)) {                                                                   \
      std::cerr << __FILE__ << ":" << __LINE__ << ": check failed: " #what "\n";     \
      ++failures;                                                                    \
    }                                                                                \
  } while (0)

// A named check, so the claims index can point at it.
static void check(bool ok, const char* title) {
  if (!ok) {
    std::cerr << "check failed: " << title << "\n";
    ++failures;
  }
}

// The items of a JSON array or object, each as its own text (an object's as
// name and value). One case nests deeper than the SDK reads, so a file is taken
// apart and its parts are read one by one.
static std::vector<std::string> parts_of(const std::string& text) {
  std::vector<std::string> out;
  int depth = 0;
  bool quoted = false;
  size_t start = 0;
  for (size_t i = 0; i < text.size(); i++) {
    const char c = text[i];
    if (quoted) {
      if (c == '\\') i++;
      else if (c == '"') quoted = false;
    } else if (c == '"') {
      quoted = true;
    } else if (c == '{' || c == '[') {
      if (depth++ == 0) start = i + 1;
    } else if (c == '}' || c == ']') {
      if (--depth == 0 && text.find_first_not_of(" \t\r\n", start) < i) out.push_back(text.substr(start, i - start));
    } else if (c == ',' && depth == 1) {
      out.push_back(text.substr(start, i - start));
      start = i + 1;
    }
  }
  return out;
}

static std::map<std::string, std::string> members_of(const std::string& text) {
  std::map<std::string, std::string> out;
  for (const std::string& one : parts_of(text)) {
    const size_t open = one.find('"');
    const size_t close = one.find('"', open + 1);
    out[one.substr(open + 1, close - open - 1)] = one.substr(one.find(':', close) + 1);
  }
  return out;
}

// The time of a protocol text, or nothing when it is not one the SDK writes.
static std::optional<Time> time_of(const std::string& text) {
  int year, month, day, hour, minute, second, used = 0;
  if (std::sscanf(text.c_str(), "%4d-%2d-%2dT%2d:%2d:%2d%n", &year, &month, &day, &hour, &minute, &second, &used) != 6)
    return std::nullopt;
  long micro = 0;
  if (text.size() > static_cast<size_t>(used) && text[used] == '.') {
    std::string digits = text.substr(used + 1);
    digits = digits.substr(0, digits.find('Z'));
    if (digits.size() != 6 || digits.find_first_not_of("0123456789") != std::string::npos) return std::nullopt;
    micro = std::stol(digits);
  }
  std::tm utc{};
  utc.tm_year = year - 1900;
  utc.tm_mon = month - 1;
  utc.tm_mday = day;
  utc.tm_hour = hour;
  utc.tm_min = minute;
  utc.tm_sec = second;
  const Time out = std::chrono::system_clock::from_time_t(timegm(&utc)) + std::chrono::microseconds(micro);
  if (inner::rule_time(out) != text) return std::nullopt;
  return out;
}

static std::optional<int64_t> whole_of(const Json& value) {
  try {
    value.as_number();
  } catch (const vouch::JsonError&) {
    return std::nullopt;
  }
  const std::string digits = value.dump();
  if (digits.find_first_of(".eE") != std::string::npos || digits.size() > 18) return std::nullopt;
  return std::stoll(digits);
}

// Reads a request's members as the types of a public function.
class Read {
 public:
  explicit Read(const Json& request) : request_(request) { used_.insert("fn"); }

  std::string text(const char* name) {
    const Json* found = member(name);
    if (found == nullptr || !found->is_text()) return lost<std::string>();
    return found->as_text();
  }
  std::string json(const char* name) {
    const Json* found = member(name);
    if (found == nullptr) return lost<std::string>();
    return found->dump();
  }
  std::vector<std::string> records(const char* name) {
    std::vector<std::string> out;
    for (const Json& one : list(name)) out.push_back(one.dump());
    return out;
  }
  std::vector<std::string> texts(const char* name) {
    std::vector<std::string> out;
    for (const Json& one : list(name)) {
      if (!one.is_text()) return lost<std::vector<std::string>>();
      out.push_back(one.as_text());
    }
    return out;
  }
  std::vector<int64_t> wholes(const char* name) {
    std::vector<int64_t> out;
    for (const Json& one : list(name)) {
      const auto value = whole_of(one);
      if (!value) return lost<std::vector<int64_t>>();
      out.push_back(*value);
    }
    return out;
  }
  int64_t whole(const char* name) {
    const Json* found = member(name);
    const auto value = found == nullptr ? std::nullopt : whole_of(*found);
    return value ? *value : lost<int64_t>();
  }
  double number(const char* name) {
    const Json* found = member(name);
    if (found == nullptr) return lost<double>();
    try {
      return found->as_number();
    } catch (const vouch::JsonError&) {
      return lost<double>();
    }
  }
  bool flag(const char* name) {
    const Json* found = member(name);
    if (found == nullptr) return lost<bool>();
    try {
      return found->as_boolean();
    } catch (const vouch::JsonError&) {
      return lost<bool>();
    }
  }
  Time time(const char* name) {
    const Json* found = member(name);
    const auto value = found != nullptr && found->is_text() ? time_of(found->as_text()) : std::nullopt;
    return value ? *value : lost<Time>();
  }
  // A time the SDK fills with "now" when left out, which a case cannot expect.
  std::optional<Time> stamped(const char* name) { return time(name); }

  std::optional<std::string> maybe_text(const char* name) {
    return has(name) ? std::optional<std::string>(text(name)) : std::nullopt;
  }
  std::string maybe_json(const char* name) { return has(name) ? json(name) : std::string(); }
  std::optional<std::vector<std::string>> maybe_records(const char* name) {
    if (!has(name)) return std::nullopt;
    return records(name);
  }
  std::optional<std::vector<std::string>> maybe_texts(const char* name) {
    if (!has(name)) return std::nullopt;
    return texts(name);
  }
  std::optional<std::vector<int64_t>> maybe_wholes(const char* name) {
    if (!has(name)) return std::nullopt;
    return wholes(name);
  }
  std::optional<int64_t> maybe_whole(const char* name) {
    return has(name) ? std::optional<int64_t>(whole(name)) : std::nullopt;
  }
  std::optional<double> maybe_number(const char* name) {
    return has(name) ? std::optional<double>(number(name)) : std::nullopt;
  }
  std::optional<bool> maybe_flag(const char* name) {
    return has(name) ? std::optional<bool>(flag(name)) : std::nullopt;
  }
  std::optional<Time> maybe_time(const char* name) {
    return has(name) ? std::optional<Time>(time(name)) : std::nullopt;
  }

  // How the case reads its proofs, as a check's last argument takes it.
  std::string post_quantum() {
    Json out = Json::object();
    for (const char* name : {"mldsaKeys", "requirePostQuantum"}) {
      if (const Json* found = member(name)) out.set(name, *found);
    }
    return out.names().empty() ? std::string() : out.dump();
  }

  // True when every member of the request was read as its type.
  bool fits() const {
    for (const std::string& name : request_.names()) {
      if (used_.count(name) == 0) return false;
    }
    return fits_;
  }

 private:
  const Json* member(const char* name) {
    used_.insert(name);
    return request_.find(name);
  }
  bool has(const char* name) { return member(name) != nullptr; }
  std::vector<Json> list(const char* name) {
    const Json* found = member(name);
    if (found == nullptr) return lost<std::vector<Json>>();
    try {
      return found->as_list();
    } catch (const vouch::JsonError&) {
      return lost<std::vector<Json>>();
    }
  }
  template <class T>
  T lost() {
    fits_ = false;
    return T{};
  }

  const Json& request_;
  std::set<std::string> used_;
  bool fits_ = true;
};

// A signer under the DID a case names. The signature is not checked here.
static vouch::RecordSigner signer_for(const std::string& did) {
  return vouch::RecordSigner(did, "", [](const std::string&) { return std::string(86, 'A') + "=="; });
}

static Json one_member(const char* name, Json value) {
  Json out = Json::object();
  out.set(name, std::move(value));
  return out;
}
static Json as_text(const char* n, const std::string& v) { return one_member(n, Json::text(v)); }
static Json as_maybe_text(const char* n, const std::optional<std::string>& v) {
  return one_member(n, v ? Json::text(*v) : Json());
}
static Json as_json(const char* n, const std::string& v) { return one_member(n, Json::parse(v)); }
static Json as_maybe_json(const char* n, const std::optional<std::string>& v) {
  return one_member(n, v ? Json::parse(*v) : Json());
}
static Json as_flag(const char* n, bool v) { return one_member(n, Json::boolean(v)); }
static Json as_whole(const char* n, uint64_t v) { return one_member(n, Json::parse(std::to_string(v))); }
static Json as_maybe_whole(const char* n, const std::optional<uint64_t>& v) {
  return v ? as_whole(n, *v) : one_member(n, Json());
}
static Json as_number(const char* n, double v) { return one_member(n, Json::number(v)); }
static Json as_texts(const char* n, const std::vector<std::string>& v) {
  Json out = Json::array();
  for (const std::string& one : v) out.push(Json::text(one));
  return one_member(n, std::move(out));
}

// A signed record without its proof, which must be there.
static Json unsigned_of(const Json& signed_one) {
  CHECK(signed_one.find("proof") != nullptr);
  Json out = Json::object();
  for (const std::string& name : signed_one.names()) {
    if (name != "proof") out.set(name, signed_one.at(name));
  }
  return out;
}
static Json as_record(const std::string& v) { return one_member("credential", unsigned_of(Json::parse(v))); }
static Json unsigned_within(const std::string& v, const char* name) {
  Json out = Json::parse(v);
  if (!out.at(name).is_null()) out.set(name, unsigned_of(out.at(name)));
  return out;
}

#include "pacing_rule_calls.inc"

// The census, the pace and permission to load, which take more than one JSON text.
static Json as_census(const vouch::pacing::CensusAnswer& got) {
  Json census;
  if (got.census) {
    census = inner::census_members(*got.census);
    census.set("commitment", Json::parse(got.census->commitment_json()));
  }
  Json out = as_texts("reasons", got.reasons);
  out.set("census", census);
  return out;
}

static std::vector<std::string> texts_in(const Json& list) {
  std::vector<std::string> out;
  for (const Json& one : list.as_list()) out.push_back(one.as_text());
  return out;
}

static vouch::pacing::QuorumPolicy quorum_of(const Json& policy) {
  return {texts_in(policy.at("holders")), static_cast<uint64_t>(*whole_of(policy.at("minimum")))};
}

static std::optional<Json> call_census_buildCensus(Read& in) {
  const auto operator_did = in.text("operator");
  const auto enrollments = in.records("enrollments");
  const auto keys = in.json("publicKeys");
  const auto proofs = in.post_quantum();
  if (!in.fits()) return std::nullopt;
  return as_census(vouch::pacing::build_census(operator_did, enrollments, keys, proofs));
}

static std::optional<Json> call_census_chainCensus(Read& in) {
  const Json prior = Json::parse(in.json("prior"));
  const auto period = in.text("period");
  const auto enrollments = in.records("enrollments");
  const auto decommissions = in.records("decommissions");
  const auto prior_enrollments = in.records("priorEnrollments");
  const auto keys = in.json("publicKeys");
  const auto proofs = in.post_quantum();
  if (!in.fits()) return std::nullopt;
  const vouch::pacing::Census before{prior.at("operator").as_text(), prior.at("root").as_text(),
                                     static_cast<uint64_t>(*whole_of(prior.at("cardinality"))),
                                     texts_in(prior.at("deviceDids")), prior.at("commitmentDigest").as_text()};
  return as_census(vouch::pacing::chain_census(before, period, enrollments, decommissions, prior_enrollments, keys,
                                               proofs));
}

static std::optional<Json> call_pace_verifyEpoch(Read& in) {
  const auto record = in.json("record");
  const auto endorsements = in.records("endorsements");
  const auto policy = Json::parse(in.json("policy"));
  const auto keys = in.json("holderPublicKeys");
  const auto proofs = in.post_quantum();
  if (!in.fits()) return std::nullopt;
  return as_texts("reasons", vouch::pacing::verify_epoch(record, endorsements, quorum_of(policy), keys, proofs));
}

// The same JSON, whatever the order of its members and the form of its numbers.
static bool same(const Json& a, const Json& b) {
  try {
    return vouch::canonicalize(a.dump()) == vouch::canonicalize(b.dump());
  } catch (const vouch::VouchError&) {
    return a.dump() == b.dump();
  }
}

static Json without(const Json& from, const std::set<std::string>& names) {
  Json out = Json::object();
  for (const std::string& name : from.names()) {
    if (names.count(name) == 0) out.set(name, from.at(name));
  }
  return out;
}

// The rules only the cases with two proofs reach.
static const std::map<std::string, std::optional<Json> (*)(Read&)> kQuorumCalls = {
    {"pacing.census.buildCensus", call_census_buildCensus},
    {"pacing.census.chainCensus", call_census_chainCensus},
    {"pacing.pace.verifyEpoch", call_pace_verifyEpoch},
};

static std::string mldsa_multikey_of(const vouch::AgentIdentity& agent) {
  return vouch::detail::json_member_string(
      vouch::detail::json_call(vouch_proof_rules, "{\"op\":\"multikeyEncode\",\"algorithm\":\"ML-DSA-44\",\"publicKey\":\"" +
                                                      agent.mldsa_public_key_b64() + "\"}"),
      "multikey");
}

// A builder signs with one key, and with both when asked to. A check with the
// signer's ML-DSA key, or one that requires it, needs both.
static void records_carry_two_proofs_when_asked() {
  const auto agent = vouch::AgentIdentity::create();
  const std::string public_key = agent.did().substr(std::string("did:key:").size());
  const std::string known = "\"mldsaKeys\":{\"" + agent.did() + "\":\"" + mldsa_multikey_of(agent) + "\"}";
  const std::string keys = "{" + known + "}";
  const std::string required = "{\"requirePostQuantum\":true}";
  const std::string opt_out = "{\"requirePostQuantum\":false}";
  const std::string both_said = "{" + known + ",\"requirePostQuantum\":false}";

  // What standard error got while the mandate was read.
  std::string said;
  // Why a mandate is not read, or empty text when it is.
  const auto refusal = [&](const std::string& record, const std::string& proofs) {
    std::ostringstream lines;
    std::streambuf* const before = std::cerr.rdbuf(lines.rdbuf());
    std::string why;
    try {
      vouch::pacing::admission_limit(record, public_key, "did:web:cloud.example", std::nullopt, "", proofs);
    } catch (const vouch::VouchError& e) {
      why = e.what();
    }
    std::cerr.rdbuf(before);
    said = lines.str();
    return why;
  };
  const auto holds = [](const std::string& text, const char* part) { return text.find(part) != std::string::npos; };

  const std::string one = vouch::pacing::compute_mandate(agent, "did:web:operator.example", "2027-01", 100);
  vouch::pacing::ComputeMandateOptions options;
  options.post_quantum = true;
  const std::string both = vouch::pacing::compute_mandate(agent, "did:web:operator.example", "2027-01", 100, options);
  CHECK(Json::parse(both).at("proof").as_list().size() == 2);
  CHECK(Json::parse(one).at("proof").at("cryptosuite").as_text() == "eddsa-jcs-2022");

  CHECK(refusal(one, opt_out).empty() && said.empty());
  CHECK(refusal(one, "").empty());
  CHECK(holds(said, "only the Ed25519 signature of a record from ") && holds(said, agent.did().c_str()));
  CHECK(refusal(one, "").empty() && said.empty());  // said once for each signer
  for (const std::string& how : {keys, required, both_said}) {
    CHECK(holds(refusal(one, how), "post_quantum_required"));
  }
  CHECK(refusal(both, keys).empty() && refusal(both, opt_out).empty());
  CHECK(holds(refusal(both, ""), "mldsa_key_missing (give the ML-DSA key of its issuer)"));

  // A signer with no ML-DSA key says so when both are asked for.
  bool refused = false;
  try {
    vouch::pacing::HumanReviewOptions two;
    two.post_quantum = true;
    vouch::pacing::human_review(signer_for("did:web:reviewer.example"), "uArtifact", two);
  } catch (const vouch::VouchError& e) {
    refused = holds(e.what(), "holds no post-quantum key");
  }
  CHECK(refused);
}

int main(int, char** argv) {
  std::error_code problem;
  const fs::path here = fs::canonical(argv[0], problem).parent_path();
  const fs::path vectors = here / ".." / ".." / ".." / "test-vectors" / "pacing";

  std::set<std::string> answered;  // rules whose public function gave an answer a case expects
  int cases = 0, through = 0, too_deep = 0;
  for (const char* part : {"ordering", "recursion", "fuse", "dissent", "prereg", "redline", "disclosure",
                           "oversight", "custody", "restraint", "post_quantum", "released_5_0_0"}) {
    std::ifstream in(vectors / (std::string(part) + ".json"), std::ios::binary);
    std::ostringstream text;
    text << in.rdbuf();
    const std::map<std::string, std::string> file = members_of(text.str());
    for (const std::string& raw : parts_of(file.at("cases"))) {
      ++cases;
      const std::map<std::string, std::string> one = members_of(raw);
      const Json request = Json::parse(one.at("request"));
      const std::string rule = request.at("fn").as_text();
      const std::string name = std::string(part) + ": " + Json::parse(one.at("name")).as_text();
      // An answer nested deeper than the SDK reads is a refusal here.
      Json want;
      bool wants_error = one.count("error") != 0;
      if (!wants_error) {
        try {
          want = Json::parse(one.at("answer"));
        } catch (const vouch::JsonError&) {
          wants_error = true;
          ++too_deep;
        }
      }
      if (rule == "pacing.loadAuth.checkLoad") {  // its tensors are typed; the rest is one JSON text
        std::vector<vouch::pacing::Tensor> tensors;
        for (const Json& tensor : request.at("tensors").as_list()) {
          tensors.push_back({tensor.at("name").as_text(), vouch::detail::base64_bytes(tensor.at("bytes").as_text())});
        }
        const Json got = Json::parse(vouch::pacing::check_load(without(request, {"fn", "tensors"}).dump(), tensors));
        check(same(got, want), name.c_str());
        continue;
      }
      const auto& calls = kQuorumCalls.count(rule) != 0 ? kQuorumCalls : kCalls;
      const auto call = calls.find(rule);
      if (call == calls.end()) {
        std::cerr << name << ": no public function for " << rule << "\n";
        ++failures;
        continue;
      }
      std::optional<Json> got;
      bool public_call = true;
      try {
        Read read(request);
        got = call->second(read);
        if (!got) {
          public_call = false;
          got = inner::ask_rule(rule.c_str(), without(request, {"fn"}));
        }
      } catch (const vouch::VouchError& e) {
        if (!wants_error) {
          std::cerr << name << ": " << e.what() << "\n";
          ++failures;
        }
        continue;
      }
      if (wants_error) {
        std::cerr << name << ": answered where an error was expected\n";
        ++failures;
        continue;
      }
      if (public_call) {
        ++through;
        answered.insert(rule);
      }
      // A sealed concern is new each time: open it, and leave out what covers it.
      if (const Json* sealed = want.find("sealed")) {
        const std::string key = Json::parse(file.at("escrowPrivateKey")).as_text();
        CHECK(same(Json::parse(vouch::pacing::unseal_concern(got->at("sealed").dump(), key)),
                   Json::parse(vouch::pacing::unseal_concern(sealed->dump(), key))));
        want = without(want, {"sealed", "entryDigest"});
        got = without(*got, {"sealed", "entryDigest"});
      }
      if (!same(*got, want)) {
        std::cerr << name << ": got " << got->dump().substr(0, 600) << "\n  want " << want.dump().substr(0, 600)
                  << "\n";
        ++failures;
      }
    }
  }

  CHECK(cases > 1000 && too_deep == 1);

  // The rules that draw something new, which no case can spell out.
  const std::string pair = vouch::pacing::escrow_keypair();
  const Json keys = Json::parse(pair);
  const std::string sealed = vouch::pacing::seal_concern(R"({"subjectDescriptor":"s"})", keys.at("publicKey").as_text());
  CHECK(same(Json::parse(vouch::pacing::unseal_concern(sealed, keys.at("privateKey").as_text())),
             Json::parse(R"({"subjectDescriptor":"s"})")));
  answered.insert("pacing.dissent.escrowKeypair");
  CHECK(vouch::pacing::new_sample_seed() != vouch::pacing::new_sample_seed());
  answered.insert("pacing.restraint.newSampleSeed");

  // A signed record from a real signer carries a proof.
  const vouch::AgentIdentity agent = vouch::AgentIdentity::create();
  const Json review = Json::parse(vouch::pacing::human_review(agent, "uArtifact"));
  records_carry_two_proofs_when_asked();
  CHECK(review.at("issuer").as_text() == agent.did());
  CHECK(review.at("proof").at("cryptosuite").as_text() == "eddsa-jcs-2022");

  for (const auto& [rule, call] : kCalls) {
    if (answered.count(rule) == 0) {
      std::cerr << rule << ": its public function never answered a case\n";
      ++failures;
    }
  }
  check(failures == 0, "every pacing case holds through the public functions");
  std::cout << cases << " cases, " << through << " through the public functions, " << answered.size() << " of "
            << kCalls.size() << " rules, " << failures << " failures\n";
  return failures == 0 ? 0 : 1;
}
