// Vouch Protocol C++: trust data.
//
// Lists of cancelled credentials, narrowing checks, live passes, the root
// of trust, fleets, did:key, multikey and protocol times. Every rule runs in the
// Rust core, so the answers are the ones every other SDK gives. The names are
// the ones of the Python reference.
//
//   vouch::StatusList list("https://issuer.example/status/1");
//   list.revoke(list.allocate_index());
//   std::string unsigned_list = vouch::build_status_list_credential(issuer_did, list);

#ifndef VOUCH_TRUST_HPP
#define VOUCH_TRUST_HPP

#include <algorithm>
#include <cmath>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "vouch.hpp"
#include "vouch_json.hpp"

namespace vouch {

namespace detail {

// The standard base64 the core writes, as bytes.
inline std::vector<uint8_t> base64_bytes(const std::string& text) {
  std::vector<uint8_t> out;
  uint32_t buffer = 0;
  int bits = 0;
  for (char c : text) {
    int value;
    if (c >= 'A' && c <= 'Z') value = c - 'A';
    else if (c >= 'a' && c <= 'z') value = c - 'a' + 26;
    else if (c >= '0' && c <= '9') value = c - '0' + 52;
    else if (c == '+') value = 62;
    else if (c == '/') value = 63;
    else if (c == '=') break;
    else throw VouchError("not base64");
    buffer = (buffer << 6) | static_cast<uint32_t>(value);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<uint8_t>((buffer >> bits) & 0xff));
    }
  }
  return out;
}

// Ask one rule of the core. A refusal throws Error with the core's words.
template <typename Error>
detail::Json ask(char* (*rule)(const char*, char**), const detail::Json& request) {
  try {
    char* err = nullptr;
    const std::string answer = take(rule(cstr(request.dump()), &err), err);
    return detail::Json::parse(answer);
  } catch (const VouchError& e) {
    throw Error(std::string(e.what()));
  }
}

inline const detail::Json& member(const detail::Json& object, const std::string& name) {
  static const detail::Json none;
  const detail::Json* found = object.find(name);
  return found != nullptr ? *found : none;
}

}  // namespace detail

// -- Protocol times -----------------------------------------------------------

class ProtocolTimeError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// An instant: whole seconds since 1970 (rounded down) and the nanoseconds past
// that second.
struct ProtocolInstant {
  int64_t epoch_seconds = 0;
  int nanos = 0;
};

namespace detail {
inline detail::Json time_request(const std::string& op) {
  detail::Json request = detail::Json::object();
  request.set("op", detail::Json::text(op));
  return request;
}
inline detail::Json protocol_text(const std::string& value) {
  if (!is_utf8(value)) throw ProtocolTimeError("not a protocol time");
  return detail::Json::text(value);
}
}  // namespace detail

// Read "YYYY-MM-DDTHH:MM:SS[.fraction](Z|+HH:MM|-HH:MM)", the one grammar.
inline ProtocolInstant parse_protocol_time(const std::string& value) {
  detail::Json request = detail::time_request("parse");
  request.set("value", detail::protocol_text(value));
  const detail::Json out = detail::ask<ProtocolTimeError>(vouch_time_rules, request);
  return {static_cast<int64_t>(std::stoll(out.at("epochSeconds").dump())),
          static_cast<int>(out.at("nanos").as_number())};
}

inline bool is_protocol_time(const std::string& value) {
  try {
    parse_protocol_time(value);
    return true;
  } catch (const ProtocolTimeError&) {
    return false;
  }
}

// The clock skew when it is allowed: 0 to 120 whole seconds.
inline int64_t check_clock_skew(int64_t seconds) {
  if (seconds < 0 || seconds > 120) throw ProtocolTimeError("clock skew must be between 0 and 120 seconds");
  return seconds;
}

// "ok", "not_yet_valid", "expired" or "inverted". An empty bound is open.
inline std::string window_state(const std::string& now, const std::string& valid_from,
                                const std::string& valid_until, int64_t clock_skew_seconds = 0) {
  detail::Json request = detail::time_request("window");
  request.set("clockSkewSeconds", detail::Json::integer(check_clock_skew(clock_skew_seconds)));
  request.set("now", detail::protocol_text(now));
  if (!valid_from.empty()) request.set("validFrom", detail::protocol_text(valid_from));
  if (!valid_until.empty()) request.set("validUntil", detail::protocol_text(valid_until));
  return detail::ask<ProtocolTimeError>(vouch_time_rules, request).at("state").as_text();
}

// "YYYY-MM-DDTHH:MM:SSZ" for an instant in seconds since 1970.
inline std::string format_protocol_time(int64_t epoch_seconds) {
  detail::Json request = detail::time_request("format");
  request.set("epochSeconds", detail::Json::integer(epoch_seconds));
  return detail::ask<ProtocolTimeError>(vouch_time_rules, request).at("text").as_text();
}

// -- Multikey and did:key -----------------------------------------------------

namespace detail {
inline detail::Json proof_op(const std::string& op) {
  detail::Json request = detail::Json::object();
  request.set("op", detail::Json::text(op));
  return request;
}
inline detail::Json proof_ask(const detail::Json& request) { return ask<VouchError>(vouch_proof_rules, request); }
}  // namespace detail

namespace multikey {

struct Decoded {
  std::string algorithm;  // "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" or "SLH-DSA-SHA2-128s"
  std::vector<uint8_t> public_key;
};

inline std::string encode(const std::string& algorithm, const std::vector<uint8_t>& public_key) {
  detail::Json request = detail::proof_op("multikeyEncode");
  request.set("algorithm", detail::Json::text(algorithm));
  request.set("publicKey", detail::Json::text(detail::base64_encode(public_key)));
  return detail::proof_ask(request).at("multikey").as_text();
}
inline std::string encode_ed25519_public(const std::vector<uint8_t>& key) { return encode("Ed25519", key); }
// An ML-DSA public key of any level: its length says which (1312 bytes for
// ML-DSA-44, 1952 for ML-DSA-65, 2592 for ML-DSA-87).
inline std::string encode_mldsa_public(const std::vector<uint8_t>& key) {
  const char* level = key.size() == 1952 ? "ML-DSA-65" : key.size() == 2592 ? "ML-DSA-87" : "ML-DSA-44";
  return encode(level, key);
}
inline std::string encode_slhdsa128_public(const std::vector<uint8_t>& key) {
  return encode("SLH-DSA-SHA2-128s", key);
}

// Read a public key Multikey. A private key, a wrong length or a weak Ed25519
// key throws VouchError.
inline Decoded decode(const std::string& text) {
  detail::Json request = detail::proof_op("multikeyDecode");
  request.set("multikey", detail::Json::text(text));
  const detail::Json out = detail::proof_ask(request);
  return {out.at("algorithm").as_text(), detail::base64_bytes(out.at("publicKey").as_text())};
}
inline std::string algorithm_of(const std::string& text) { return decode(text).algorithm; }

}  // namespace multikey

inline bool is_did_key(const std::string& did) { return did.compare(0, 8, "did:key:") == 0; }

// The did:key of a 32-byte Ed25519 public key.
inline std::string did_key_from_ed25519_public(const std::vector<uint8_t>& public_key) {
  if (public_key.size() != 32) throw VouchError("Ed25519 public key must be 32 bytes");
  detail::Json request = detail::proof_op("ed25519KeyProblem");
  request.set("publicKey", detail::Json::text(detail::base64_encode(public_key)));
  const detail::Json out = detail::proof_ask(request);
  const detail::Json problem = detail::member(out, "problem");
  if (!problem.is_null()) throw VouchError(problem.as_text());
  return "did:key:" + multikey::encode_ed25519_public(public_key);
}

// The Ed25519 public key a did:key carries.
inline std::vector<uint8_t> ed25519_public_from_did_key(const std::string& did) {
  if (!is_did_key(did)) throw VouchError("not a did:key identifier");
  const multikey::Decoded decoded = multikey::decode(did.substr(8));
  if (decoded.algorithm != "Ed25519") throw VouchError("unsupported did:key algorithm: " + decoded.algorithm);
  return decoded.public_key;
}

// -- Status lists -------------------------------------------------------------

class StatusListError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

namespace detail {
inline void check_status_purpose(const std::string& purpose) {
  if (purpose != "revocation" && purpose != "suspension" && purpose != "message") {
    throw StatusListError("status_purpose must be one of ('revocation', 'suspension', 'message'), got '" +
                          purpose + "'");
  }
}
inline detail::Json status_ask(const detail::Json& request) { return ask<StatusListError>(vouch_status_list_rules, request); }
inline detail::Json status_text(const std::string& value) {
  if (!is_utf8(value)) throw StatusListError("the text is not UTF-8");
  return detail::Json::text(value);
}
}  // namespace detail

// A list of bits, one per credential. A set bit means revoked, suspended or
// message-bit-on. Bit i is the most significant bit first in byte i / 8.
class StatusList {
 public:
  static constexpr int64_t kDefaultLength = 131072;

  explicit StatusList(std::string status_list_id, std::string status_purpose = "revocation",
                      int64_t length = kDefaultLength)
      : id_(std::move(status_list_id)), purpose_(std::move(status_purpose)) {
    detail::check_status_purpose(purpose_);
    if (length < kDefaultLength) {
      throw StatusListError("bitstring length must be at least 131072 per BitstringStatusList §4.2, got " +
                            std::to_string(length));
    }
    if (length % 8 != 0) {
      throw StatusListError("bitstring length must be a multiple of 8, got " + std::to_string(length));
    }
    if (id_.empty()) throw StatusListError("status_list_id is required");
    bits_.assign(static_cast<size_t>(length / 8), 0);
  }

  // Read a list from its encodedList. Verify the list credential's proof first.
  static StatusList decode(const std::string& encoded, const std::string& status_list_id,
                           const std::string& status_purpose = "revocation") {
    StatusList list(status_list_id, status_purpose);
    if (encoded.empty()) throw StatusListError("encodedList must be a non-empty string");
    detail::Json request = detail::Json::object();
    request.set("op", detail::Json::text("decode"));
    request.set("encodedList", detail::status_text(encoded));
    list.bits_ = detail::base64_bytes(detail::status_ask(request).at("bits").as_text());
    return list;
  }

  const std::string& status_list_id() const { return id_; }
  const std::string& status_purpose() const { return purpose_; }
  int64_t length() const { return static_cast<int64_t>(bits_.size()) * 8; }

  int64_t allocate_index() {
    if (next_ >= length()) {
      throw StatusListError("status list exhausted: all " + std::to_string(length()) + " indices allocated");
    }
    return next_++;
  }

  void set_status(int64_t index, bool value = true) {
    check_index(index);
    const uint8_t bit = static_cast<uint8_t>(1 << (7 - index % 8));
    if (value) bits_[static_cast<size_t>(index / 8)] |= bit;
    else bits_[static_cast<size_t>(index / 8)] &= static_cast<uint8_t>(~bit);
  }
  bool get_status(int64_t index) const {
    check_index(index);
    return (bits_[static_cast<size_t>(index / 8)] & (1 << (7 - index % 8))) != 0;
  }
  void revoke(int64_t index) { set_status(index, true); }
  void reinstate(int64_t index) { set_status(index, false); }
  bool is_set(int64_t index) const { return get_status(index); }

  // The encodedList text, the same in every language.
  std::string encode() const {
    detail::Json request = detail::Json::object();
    request.set("op", detail::Json::text("encode"));
    request.set("bits", detail::Json::text(detail::base64_encode(bits_)));
    return detail::status_ask(request).at("encodedList").as_text();
  }

  // Everything needed to build this list again (JSON), the next index included.
  std::string to_state_dict() const {
    detail::Json state = detail::Json::object();
    state.set("version", detail::Json::integer(1));
    state.set("status_list_id", detail::status_text(id_));
    state.set("status_purpose", detail::Json::text(purpose_));
    state.set("length", detail::Json::integer(length()));
    state.set("next_index", detail::Json::integer(next_));
    state.set("encoded_list", detail::Json::text(encode()));
    return state.dump();
  }

  static StatusList from_state_dict(const std::string& state_json) {
    try {
      const detail::Json state = detail::Json::parse(state_json);
      std::string missing;
      try {
        for (const char* name : {"status_list_id", "status_purpose", "length", "next_index", "encoded_list"}) {
          if (state.find(name) == nullptr) missing += std::string(missing.empty() ? "'" : ", '") + name + "'";
        }
      } catch (const JsonError&) {
        throw StatusListError("state must be a dict");
      }
      if (!missing.empty()) throw StatusListError("state dict missing required keys: [" + missing + "]");
      StatusList list = decode(state.at("encoded_list").as_text(), state.at("status_list_id").as_text(),
                               state.at("status_purpose").as_text());
      if (state.at("length").dump() != std::to_string(list.length())) {
        throw StatusListError("length mismatch: state declares " + state.at("length").dump() +
                              ", decoded bitstring has " + std::to_string(list.length()));
      }
      const std::string next = state.at("next_index").dump();
      if (next.empty() || next.find_first_not_of("-0123456789") != std::string::npos) {
        throw StatusListError("next_index must be an integer");
      }
      const bool small = next.size() < 18 && next[0] != '-';
      if (!small || std::stoll(next) > list.length()) {
        throw StatusListError("next_index " + next + " out of range [0, " + std::to_string(list.length()) + "]");
      }
      list.next_ = std::stoll(next);
      return list;
    } catch (const JsonError& e) {
      throw StatusListError(e.what());
    }
  }

 private:
  void check_index(int64_t index) const {
    if (index < 0 || index >= length()) {
      throw StatusListError("index " + std::to_string(index) + " out of range [0, " +
                            std::to_string(length()) + ")");
    }
  }

  std::string id_;
  std::string purpose_;
  std::vector<uint8_t> bits_;
  int64_t next_ = 0;
};

// The unsigned BitstringStatusListCredential (JSON) for `list`, to be signed
// with a Data Integrity proof. An empty valid_from is now.
inline std::string build_status_list_credential(const std::string& issuer_did, const StatusList& list,
                                                int64_t valid_seconds = 30 * 24 * 60 * 60,
                                                const std::string& valid_from = "",
                                                const std::string& credential_id = "") {
  if (valid_seconds <= 0) {
    throw StatusListError("valid_seconds must be a whole number of seconds greater than zero");
  }
  const std::string from_text = valid_from.empty() ? detail::iso_now() : valid_from;
  const int64_t from = parse_protocol_time(from_text).epoch_seconds;
  if (valid_seconds > 253402300799LL - from) throw StatusListError("date value out of range");
  const std::string id = credential_id.empty() ? list.status_list_id() : credential_id;

  detail::Json context = detail::Json::array();
  context.push(detail::Json::text("https://www.w3.org/ns/credentials/v2"));
  detail::Json types = detail::Json::array();
  types.push(detail::Json::text("VerifiableCredential"));
  types.push(detail::Json::text("BitstringStatusListCredential"));
  detail::Json subject = detail::Json::object();
  subject.set("id", detail::status_text(id + "#list"));
  subject.set("type", detail::Json::text("BitstringStatusList"));
  subject.set("statusPurpose", detail::Json::text(list.status_purpose()));
  subject.set("encodedList", detail::Json::text(list.encode()));
  detail::Json out = detail::Json::object();
  out.set("@context", context);
  out.set("id", detail::status_text(id));
  out.set("type", types);
  out.set("issuer", detail::status_text(issuer_did));
  out.set("validFrom", detail::Json::text(format_protocol_time(from)));
  out.set("validUntil", detail::Json::text(format_protocol_time(from + valid_seconds)));
  out.set("credentialSubject", subject);
  return out.dump();
}

// The credentialStatus (JSON) of a credential that points at one bit of a
// published list.
inline std::string build_status_list_entry(const std::string& status_list_credential, int64_t status_list_index,
                                           const std::string& status_purpose = "revocation",
                                           const std::string& entry_id = "") {
  detail::check_status_purpose(status_purpose);
  if (status_list_index < 0) throw StatusListError("status_list_index must be non-negative");
  if (status_list_credential.empty()) throw StatusListError("status_list_credential URL is required");
  const std::string index = std::to_string(status_list_index);
  detail::Json out = detail::Json::object();
  out.set("id", detail::status_text(entry_id.empty() ? status_list_credential + "#" + index : entry_id));
  out.set("type", detail::Json::text("BitstringStatusListEntry"));
  out.set("statusPurpose", detail::Json::text(status_purpose));
  out.set("statusListIndex", detail::Json::text(index));
  out.set("statusListCredential", detail::status_text(status_list_credential));
  return out.dump();
}

// -- Narrowing (each permission no wider than the one before) ------------------

namespace attenuation {

struct Options {
  // Not set: the caller anchors trust elsewhere. Set and empty: nobody.
  std::optional<std::vector<std::string>> trusted_root;
  std::vector<int64_t> revoked_indices;
  std::optional<int64_t> max_depth;
  std::optional<int64_t> max_cumulative_ttl_seconds;
  std::string now_iso;
  int64_t clock_skew_seconds = 30;
};

struct Verdict {
  bool valid = false;
  std::string code;       // such as "scope_exceeds_parent"; empty when valid
  std::string dimension;  // the part that got wider, when that is the refusal
  std::string detail;
  std::string json;  // the whole verdict, as the core wrote it
};

// The same verdict text every language gives for a request (see the vectors).
inline std::string validate_chain_json(const std::string& request_json) {
  char* err = nullptr;
  return vouch::detail::take(vouch_validate_delegation_chain(vouch::detail::cstr(request_json), &err), err);
}

// Check a chain of links (each a JSON object), root first.
inline Verdict validate_chain(const std::vector<std::string>& chain, const Options& options = Options()) {
  Verdict verdict;
  detail::Json request = detail::Json::object();
  try {
    detail::Json links = detail::Json::array();
    for (const auto& link : chain) links.push(detail::Json::parse(link));
    request.set("chain", links);
    if (options.trusted_root) {
      detail::Json roots = detail::Json::array();
      for (const auto& root : *options.trusted_root) roots.push(detail::Json::text(root));
      request.set("trustedRoot", roots);
    }
    if (!options.revoked_indices.empty()) {
      detail::Json revoked = detail::Json::array();
      for (int64_t index : options.revoked_indices) revoked.push(detail::Json::integer(index));
      request.set("revokedIndices", revoked);
    }
    if (options.max_depth || options.max_cumulative_ttl_seconds) {
      detail::Json budget = detail::Json::object();
      if (options.max_depth) budget.set("maxDepth", detail::Json::integer(*options.max_depth));
      if (options.max_cumulative_ttl_seconds) {
        budget.set("maxCumulativeTtlSeconds", detail::Json::integer(*options.max_cumulative_ttl_seconds));
      }
      request.set("budget", budget);
    }
    request.set("nowIso", detail::Json::text(options.now_iso));
    request.set("clockSkewSeconds", detail::Json::integer(options.clock_skew_seconds));
    verdict.json = validate_chain_json(request.dump());
  } catch (const std::runtime_error& e) {
    verdict.code = "malformed_delegation";
    verdict.detail = std::string("request json: ") + e.what();
    return verdict;
  }
  const detail::Json out = detail::Json::parse(verdict.json);
  verdict.valid = out.at("valid").as_boolean();
  verdict.code = vouch::detail::member(out, "code").as_text_or_empty();
  verdict.dimension = vouch::detail::member(out, "dimension").as_text_or_empty();
  verdict.detail = vouch::detail::member(out, "detail").as_text_or_empty();
  return verdict;
}

}  // namespace attenuation

// -- Live passes ---------------------------------------------------------

struct LivePassCheck {
  bool ok = false;
  std::string reason;  // "live_pass_ok" when ok
};

struct TrustEvaluation {
  double trust = 0;
  double threshold = 0;
  bool passed = false;
  double elapsed_seconds = 0;
  double initial_trust = 0;
  double decay_lambda = 0;
};

class TrustEntropyError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

struct LivePass {
  // Check that a live pass is authentic and inside its window. `vitals_key` is
  // the vitals service's did:key, Multikey or JWK; empty means none was given. `now`
  // is a protocol time; empty is the current time.
  //
  // A live pass has two signatures. Give the service's ML-DSA key too
  // (`vitals_mldsa_key`, "u...", new in 5.1.0; `vouch whoami --mldsa-key`
  // prints it). require_post_quantum = false checks the Ed25519 one alone.
  static LivePassCheck verify(const std::string& live_pass_json, const std::string& vitals_key,
                             const std::string& now = "", int64_t clock_skew_seconds = 30,
                             bool allow_self_issued = false, const std::string& subject_public_key = "",
                             const std::string& vitals_mldsa_key = "", bool require_post_quantum = true) {
    detail::Json request = detail::Json::object();
    request.set("vitals", vitals_mldsa_key.empty() || vitals_key.empty()
                              ? detail::Json::text(vitals_key)
                              : both_keys(vitals_key, vitals_mldsa_key));
    request.set("allowSelfIssued", detail::Json::boolean(allow_self_issued));
    request.set("requirePostQuantum", detail::Json::boolean(require_post_quantum));
    LivePassCheck out = ask(request, live_pass_json, now, clock_skew_seconds, subject_public_key);
    if (vitals_key.empty() && out.reason.compare(0, 21, "live_pass_unverified:") == 0) {
      out.reason = "live_pass_unverified:no vitals service key supplied";
    }
    return out;
  }

  // At least `threshold` of the vitals services (did:key DIDs) signed the live pass.
  static LivePassCheck verify_quorum(const std::string& live_pass_json, const std::vector<std::string>& vitals_services,
                                    int64_t threshold, const std::string& now = "",
                                    int64_t clock_skew_seconds = 30, const std::string& subject_public_key = "",
                                    const std::map<std::string, std::string>& vitals_mldsa_keys = {},
                                    bool require_post_quantum = true) {
    detail::Json dids = detail::Json::array();
    for (const auto& did : vitals_services) dids.push(detail::Json::text(did));
    if (!vitals_mldsa_keys.empty()) {
      dids = detail::Json::object();
      for (const auto& did : vitals_services) dids.set(did, service_keys(did, did, vitals_mldsa_keys));
    }
    return quorum(live_pass_json, dids, vitals_services.size(), threshold, now, clock_skew_seconds, subject_public_key,
                  require_post_quantum);
  }

  // The same with a key for each vitals service DID.
  static LivePassCheck verify_quorum(const std::string& live_pass_json,
                                    const std::map<std::string, std::string>& vitals_services, int64_t threshold,
                                    const std::string& now = "", int64_t clock_skew_seconds = 30,
                                    const std::string& subject_public_key = "",
                                    const std::map<std::string, std::string>& vitals_mldsa_keys = {},
                                    bool require_post_quantum = true) {
    detail::Json keys = detail::Json::object();
    for (const auto& entry : vitals_services) {
      keys.set(entry.first, service_keys(entry.first, entry.second, vitals_mldsa_keys));
    }
    return quorum(live_pass_json, keys, vitals_services.size(), threshold, now, clock_skew_seconds, subject_public_key,
                  require_post_quantum);
  }

  // How much trust is left in a live pass, against a threshold.
  static TrustEvaluation evaluate_trust(const std::string& live_pass_json, double threshold,
                                        const std::string& now = "") {
    if (!std::isfinite(threshold)) throw TrustEntropyError("the threshold is not a finite number");
    detail::Json request = detail::Json::object();
    try {
      request.set("livePass", detail::Json::parse(live_pass_json));
    } catch (const JsonError&) {
      throw TrustEntropyError("live_pass must be a dict");
    }
    request.set("threshold", detail::Json::number(threshold));
    request.set("now", detail::Json::text(now.empty() ? detail::iso_now() : now));
    const detail::Json out = detail::ask<TrustEntropyError>(vouch_evaluate_trust, request);
    return {out.at("trust").as_number(),          threshold,
            out.at("passed").as_boolean(),        out.at("elapsedSeconds").as_number(),
            out.at("initialTrust").as_number(),   out.at("decayLambda").as_number()};
  }

 private:
  static detail::Json both_keys(const std::string& ed25519, const std::string& mldsa) {
    detail::Json keys = detail::Json::object();
    keys.set("ed25519", detail::Json::text(ed25519));
    keys.set("mldsa", detail::Json::text(mldsa));
    return keys;
  }
  // One service's key, with its ML-DSA key when `mldsa` names one for its DID.
  static detail::Json service_keys(const std::string& did, const std::string& ed25519,
                                   const std::map<std::string, std::string>& mldsa) {
    const auto found = mldsa.find(did);
    return found == mldsa.end() ? detail::Json::text(ed25519) : both_keys(ed25519, found->second);
  }

  static LivePassCheck quorum(const std::string& live_pass_json, const detail::Json& vitals_services, size_t count,
                             int64_t threshold, const std::string& now, int64_t skew,
                             const std::string& subject_public_key, bool require_post_quantum) {
    if (threshold < 1 || threshold > static_cast<int64_t>(count)) {
      throw VouchError("threshold must be a whole number from 1 to " + std::to_string(count));
    }
    detail::Json request = detail::Json::object();
    request.set("vitals", vitals_services);
    request.set("threshold", detail::Json::integer(threshold));
    request.set("requirePostQuantum", detail::Json::boolean(require_post_quantum));
    return ask(request, live_pass_json, now, skew, subject_public_key);
  }

  static LivePassCheck ask(detail::Json request, const std::string& live_pass_json, const std::string& now, int64_t skew,
                          const std::string& subject_public_key) {
    check_clock_skew(skew);
    try {
      request.set("livePass", detail::Json::parse(live_pass_json));
    } catch (const JsonError&) {
      return {false, "live_pass_malformed:not plain JSON"};
    }
    if (!subject_public_key.empty()) request.set("subjectKey", detail::Json::text(subject_public_key));
    request.set("now", detail::Json::text(now.empty() ? detail::iso_now() : now));
    request.set("clockSkewSeconds", detail::Json::integer(skew));
    try {
      const detail::Json out = detail::ask<VouchError>(vouch_verify_live_pass, request);
      return {out.at("ok").as_boolean(), out.at("reason").as_text()};
    } catch (const VouchError& e) {
      // A live pass the core cannot read is a refusal, never an exception.
      if (std::string(e.what()).compare(0, 5, "json:") == 0) return {false, "live_pass_malformed:not plain JSON"};
      throw;
    }
  }
};

// -- Fleets -------------------------------------------------------------------

struct VouchFleet {
  // A small in-memory record of a root's enrolled and revoked devices.
  class DeviceRegistry {
   public:
    // Records a device as enrolled (the grant is not kept).
    void enroll(const std::string& device_did, const std::string& grant_json) {
      (void)grant_json;
      enrolled_.insert(device_did);
      revoked_.erase(device_did);
    }
    // Revokes a device. Chains issued by or delegated to it stop verifying.
    void revoke(const std::string& device_did) { revoked_.insert(device_did); }
    bool is_revoked(const std::string& identifier) const { return revoked_.count(identifier) > 0; }
    // Enrolled devices that have not been revoked.
    std::vector<std::string> active_devices() const {
      std::vector<std::string> out;
      for (const auto& did : enrolled_) {
        if (!is_revoked(did)) out.push_back(did);
      }
      return out;
    }

   private:
    std::set<std::string> enrolled_;
    std::set<std::string> revoked_;
  };
};

// -- Root of trust ------------------------------------------------------------

// Who signs a trust credential: a DID, its 32-byte Ed25519 seed, and its
// ML-DSA key pair, all in standard base64. The ML-DSA key signs the second
// proof every trust credential carries by default; without it, set
// TrustBuildOptions::post_quantum = false.
struct TrustSigner {
  std::string did;
  std::string seed_b64;
  std::string mldsa_secret_b64;
  std::string mldsa_public_b64;
};

struct TrustBuildOptions {
  std::optional<int64_t> valid_seconds;  // not set: the default for the kind
  std::string valid_from;     // empty: now
  std::string created;        // empty: now
  std::string credential_status_json;
  std::string credential_id;  // empty: a fresh UUID
  // Both proofs, Ed25519 and ML-DSA. false signs with the Ed25519 key alone.
  bool post_quantum = true;
};

struct IdentityChainResult {
  bool ok = false;
  std::string reason;
  std::string agent_did;
  std::string issuer_did;
  std::string root_did;
  std::string attributes_json;
  std::string action_json;  // the action credential, when one was checked
};

struct IdentityChainOptions {
  std::string action_credential;  // empty: none
  std::string root_credential;    // empty: none
  std::string required_action = "issueAgentIdentity";
  // DID to Ed25519 public key (base64): the keys you already hold. A pinned
  // key only finds a DID's key and never makes that DID trusted: a chain of
  // grants the action carries must start at the trusted root.
  std::map<std::string, std::string> pinned_keys;
  // DID to ML-DSA public key (base64). A did:key names only its Ed25519 key,
  // so pin the ML-DSA key of the root, the issuer and the agent here. A
  // pinned key's proof is always required.
  std::map<std::string, std::string> mldsa_keys;
  // Refuse a credential of the chain, or the action, without its ML-DSA
  // proof. On by default; false accepts the Ed25519 proof alone from an
  // issuer whose ML-DSA key is not pinned.
  bool require_post_quantum = true;
  int64_t clock_skew_seconds = 30;
  std::function<bool(const std::string& credential_json)> is_revoked;
  // Where an accepted action credential is remembered. Null: this process's.
  std::function<bool(const std::string& key, double expires_at, double now)> remember;
  bool replay = true;
};

namespace root_of_trust {

namespace detail_ {

inline std::string uuid4() {
  char* err = nullptr;
  const std::string pair = vouch::detail::take(vouch_generate_ed25519(&err), err);
  const std::vector<uint8_t> seed =
      vouch::detail::base64_bytes(detail::Json::parse(pair).at("seed_b64").as_text());
  static const char* hex = "0123456789abcdef";
  std::string out;
  for (size_t i = 0; i < 16; i++) {
    uint8_t b = seed[i];
    if (i == 6) b = static_cast<uint8_t>((b & 0x0f) | 0x40);
    if (i == 8) b = static_cast<uint8_t>((b & 0x3f) | 0x80);
    if (i == 4 || i == 6 || i == 8 || i == 10) out.push_back('-');
    out.push_back(hex[b >> 4]);
    out.push_back(hex[b & 15]);
  }
  return out;
}

inline detail::Json text_list(const std::vector<std::string>& values) {
  detail::Json out = detail::Json::array();
  for (const auto& value : values) out.push(detail::Json::text(value));
  return out;
}

// Build the unsigned credential in the core, then sign it there: both proofs
// by default, the Ed25519 one alone with post_quantum false.
inline std::string build(const TrustSigner& signer, detail::Json request, const TrustBuildOptions& options) {
  const std::string from = options.valid_from.empty() ? vouch::detail::iso_now() : options.valid_from;
  request.set("op", detail::Json::text("build"));
  request.set("issuerDid", detail::Json::text(signer.did));
  request.set("credentialId",
              detail::Json::text(options.credential_id.empty() ? "urn:uuid:" + uuid4() : options.credential_id));
  request.set("validFrom", detail::Json::text(format_protocol_time(parse_protocol_time(from).epoch_seconds)));
  if (options.valid_seconds) request.set("validSeconds", detail::Json::integer(*options.valid_seconds));
  if (!options.credential_status_json.empty()) {
    request.set("credentialStatus", detail::Json::parse(options.credential_status_json));
  }
  const detail::Json built = vouch::detail::ask<VouchError>(vouch_root_of_trust_rules, request);
  detail::Json keys = detail::Json::object();
  keys.set("did", detail::Json::text(signer.did));
  keys.set("ed25519Seed", detail::Json::text(signer.seed_b64));
  if (!signer.mldsa_secret_b64.empty()) keys.set("mldsaSecretKey", detail::Json::text(signer.mldsa_secret_b64));
  if (!signer.mldsa_public_b64.empty()) keys.set("mldsaPublicKey", detail::Json::text(signer.mldsa_public_b64));
  detail::Json sign = detail::Json::object();
  sign.set("op", detail::Json::text("sign"));
  sign.set("credential", built.at("credential"));
  sign.set("keys", std::move(keys));
  sign.set("created", detail::Json::text(options.created.empty() ? vouch::detail::iso_now() : options.created));
  sign.set("postQuantum", detail::Json::boolean(options.post_quantum));
  try {
    return vouch::detail::ask<VouchError>(vouch_root_of_trust_rules, sign).at("credential").dump();
  } catch (const VouchError& e) {
    const std::string said = e.what();
    if (said.find("holds no post-quantum key") == std::string::npos) throw;
    throw VouchError(said + ": give the signer its ML-DSA key, or set post_quantum = false in TrustBuildOptions "
                            "to sign with the Ed25519 key alone");
  }
}

// The ML-DSA keys as the core takes them: DID to "u" Multikey.
inline detail::Json mldsa_multikeys(const std::map<std::string, std::string>& keys) {
  detail::Json out = detail::Json::object();
  for (const auto& entry : keys) {
    out.set(entry.first, detail::Json::text(multikey::encode_mldsa_public(vouch::detail::base64_bytes(entry.second))));
  }
  return out;
}

}  // namespace detail_

// A fresh did:key identity, with an ML-DSA-44 key for its second proof.
inline TrustSigner generate_did_key_identity() {
  detail::Json request = detail::Json::object();
  request.set("fn", detail::Json::text("create"));
  const detail::Json keys = vouch::detail::ask<VouchError>(vouch_identity_rules, request).at("keys");
  return {keys.at("did").as_text(), keys.at("ed25519Seed").as_text(), keys.at("mldsaSecretKey").as_text(),
          keys.at("mldsaPublicKey").as_text()};
}

// The root's own credential. An empty scope is ["ai-agent", "robot"].
inline std::string build_root_of_trust(const TrustSigner& root, const std::string& name,
                                       const std::vector<std::string>& scope = {},
                                       const TrustBuildOptions& options = TrustBuildOptions()) {
  detail::Json request = detail::Json::object();
  request.set("kind", detail::Json::text("root"));
  request.set("name", detail::Json::text(name));
  if (!scope.empty()) request.set("scope", detail_::text_list(scope));
  return detail_::build(root, request, options);
}

// The root recognizes `issuer_did`. No actions is ["issueAgentIdentity"].
inline std::string build_recognized_issuer(const TrustSigner& root, const std::string& issuer_did,
                                           const std::vector<std::string>& recognized_actions = {},
                                           const TrustBuildOptions& options = TrustBuildOptions()) {
  detail::Json request = detail::Json::object();
  request.set("kind", detail::Json::text("recognizedIssuer"));
  request.set("subjectDid", detail::Json::text(issuer_did));
  if (!recognized_actions.empty()) request.set("recognizedActions", detail_::text_list(recognized_actions));
  return detail_::build(root, request, options);
}

// A recognized issuer binds an agent's DID to its attributes (a JSON object).
inline std::string build_agent_identity_credential(const TrustSigner& issuer, const std::string& subject_did,
                                        const std::string& attributes_json,
                                        const TrustBuildOptions& options = TrustBuildOptions()) {
  detail::Json request = detail::Json::object();
  request.set("kind", detail::Json::text("agentIdentity"));
  request.set("subjectDid", detail::Json::text(subject_did));
  request.set("attributes", detail::Json::parse(attributes_json));
  return detail_::build(issuer, request, options);
}

namespace detail_ {

inline std::string raw_key_for(const std::string& did, const std::map<std::string, std::string>& pinned) {
  const auto found = pinned.find(did);
  if (found != pinned.end()) return found->second;
  if (is_did_key(did)) {
    try {
      return vouch::detail::base64_encode(ed25519_public_from_did_key(did));
    } catch (const VouchError&) {
    }
  }
  return std::string();
}

// The core's decision on the action credential, one signature of its issuer.
// The pinned keys only find keys. A chain of grants the action carries must
// start at trusted_root, never at a DID that is only pinned; an action with
// no chain is the agent's own and needs none.
inline bool decide_action(const std::string& trusted_root, const IdentityChainOptions& options,
                          const detail::Json& mldsa_keys, std::string* issuer, std::string* key, double* expires_at,
                          bool* single_use, std::string* reason) {
  detail::Json request = detail::Json::object();
  detail::Json roots = detail::Json::array();
  roots.push(detail::Json::text(trusted_root));
  request.set("trustedRoot", roots);
  request.set("chainRequiredOutsideRoots", detail::Json::boolean(false));
  request.set("requirePostQuantum", detail::Json::boolean(options.require_post_quantum));
  request.set("mldsaKeys", mldsa_keys);
  request.set("credential", detail::Json::text(options.action_credential));
  request.set("now", detail::Json::text(vouch::detail::iso_now()));
  request.set("clockSkewSeconds", detail::Json::integer(options.clock_skew_seconds));
  if (!options.pinned_keys.empty()) {
    detail::Json keys = detail::Json::object();
    for (const auto& entry : options.pinned_keys) {
      keys.set(entry.first, detail::Json::text(vouch::detail::jwk_for_public_b64(entry.second)));
    }
    request.set("trustedKeys", keys);
  }
  request.set("statusLists", detail::Json::object());
  request.set("checkStatus", detail::Json::boolean(true));
  request.set("callersByName", detail::Json::array());
  const detail::Json out = vouch::detail::ask<VouchError>(vouch_verify_decision, request);
  if (!out.at("valid").as_boolean()) {
    // The verifier's refusal, so the walk can tell a chain that does not
    // start at the trusted root from a bad signature.
    *reason = vouch::detail::member(out, "reason").as_text_or_empty();
    return false;
  }
  const detail::Json passport = out.at("passport");
  *issuer = vouch::detail::member(passport, "issuer").as_text_or_empty();
  const detail::Json& replay = out.at("replay");
  *key = replay.at("key").as_text();
  *expires_at = replay.at("expiresAt").as_number();
  *single_use = replay.at("singleUse").as_boolean();
  return !issuer->empty() && !key->empty();
}

// The core's refusal for the first credential of the chain that has ended.
inline std::string ended(const std::vector<std::pair<const char*, const std::string*>>& held, int64_t skew) {
  const int64_t now = parse_protocol_time(vouch::detail::iso_now()).epoch_seconds;
  for (const auto& entry : held) {
    if (entry.second->empty()) continue;
    bool over = true;
    try {
      const detail::Json credential = detail::Json::parse(*entry.second);
      over = now - parse_protocol_time(credential.at("validUntil").as_text()).epoch_seconds > skew;
    } catch (const std::runtime_error&) {
    }
    if (over) return std::string(entry.first) + "expired";
  }
  return std::string();
}

}  // namespace detail_

// Verify an agent identity against one pinned Vouch Protocol root: the root recognizes
// the issuer, the issuer names the agent, and the action (when given) is the
// agent's own.
inline IdentityChainResult verify_identity_chain(const std::string& identity_credential,
                                                 const std::string& recognized_issuer_credential,
                                                 const std::string& trusted_root,
                                                 const IdentityChainOptions& options = IdentityChainOptions()) {
  check_clock_skew(options.clock_skew_seconds);
  // A pinned key that is not an ML-DSA key is the caller's mistake: it throws.
  const detail::Json mldsa_keys = detail_::mldsa_multikeys(options.mldsa_keys);
  const auto refuse = [](const std::string& reason) {
    IdentityChainResult out;
    out.reason = reason;
    return out;
  };
  detail::Json request = detail::Json::object();
  std::string action_key;
  double action_expires = 0;
  bool action_single_use = false;
  try {
    request.set("op", detail::Json::text("verifyChain"));
    request.set("identity", detail::Json::parse(identity_credential));
    request.set("recognized", detail::Json::parse(recognized_issuer_credential));
    request.set("trustedRoot", detail::Json::text(trusted_root));
    if (!options.root_credential.empty()) request.set("root", detail::Json::parse(options.root_credential));
    request.set("hasAction", detail::Json::boolean(!options.action_credential.empty()));
    request.set("requiredAction", detail::Json::text(options.required_action));
    request.set("clockSkewSeconds", detail::Json::integer(options.clock_skew_seconds));
    request.set("keys", detail::Json::array());
    request.set("checkRevoked", detail::Json::boolean(static_cast<bool>(options.is_revoked)));
    request.set("revoked", detail::Json::object());
    request.set("requirePostQuantum", detail::Json::boolean(options.require_post_quantum));
    request.set("mldsaKeys", mldsa_keys);

    detail::Json keys = detail::Json::array();
    detail::Json revoked = detail::Json::object();
    detail::Json result;
    for (int step = 0; step < 16 && result.is_null(); step++) {
      request.set("now", detail::Json::text(vouch::detail::iso_now()));
      const detail::Json out = vouch::detail::ask<VouchError>(vouch_root_of_trust_rules, request);
      if (const detail::Json* done = out.find("result")) {
        result = *done;
        break;
      }
      const detail::Json& ask = out.at("ask");
      const std::string kind = ask.at("kind").as_text();
      if (kind == "key") {
        const std::string did = ask.at("did").as_text();
        detail::Json entry = detail::Json::object();
        entry.set("did", detail::Json::text(did));
        entry.set("vm", ask.at("vm"));
        entry.set("publicKey", detail::Json::text_or_null(detail_::raw_key_for(did, options.pinned_keys)));
        keys.push(entry);
        request.set("keys", keys);
      } else if (kind == "revoked" && options.is_revoked) {
        const std::string which = ask.at("which").as_text();
        revoked.set(which, detail::Json::boolean(options.is_revoked(
                               which == "identity" ? identity_credential : recognized_issuer_credential)));
        request.set("revoked", revoked);
      } else if (kind == "action" && !options.action_credential.empty()) {
        std::string issuer, why;
        const bool valid = detail_::decide_action(trusted_root, options, mldsa_keys, &issuer, &action_key,
                                                  &action_expires, &action_single_use, &why);
        detail::Json verdict = detail::Json::object();
        verdict.set("valid", detail::Json::boolean(valid));
        verdict.set("issuer", valid ? detail::Json::text(issuer) : detail::Json());
        if (!why.empty()) verdict.set("reason", detail::Json::text(why));
        request.set("action", verdict);
      } else {
        return refuse("malformed_request");
      }
    }
    if (result.is_null()) return refuse("malformed_request");
    if (!result.at("ok").as_boolean()) return refuse(vouch::detail::member(result, "reason").as_text_or_empty());

    // Answering took time: a credential that ended meanwhile no longer counts.
    const std::vector<std::pair<const char*, const std::string*>> held = {
        {"recognized_issuer_", &recognized_issuer_credential},
        {"identity_", &identity_credential},
        {"root_", &options.root_credential}};
    std::string over = detail_::ended(held, options.clock_skew_seconds);
    if (!over.empty()) return refuse(over);
    if (!options.action_credential.empty() && options.replay && action_single_use) {
      static vouch::detail::ReplayMemory memory;
      static std::mutex mutex;
      const double now = vouch::detail::mark_clock()();
      bool first;
      if (options.remember) {
        try {
          first = options.remember(action_key, action_expires, now);
        } catch (...) {
          return refuse("the replay store could not answer");
        }
      } else {
        std::lock_guard<std::mutex> lock(mutex);
        first = memory.remember(action_key, action_expires, now);
      }
      if (!first) return refuse("this credential was already used");
      over = detail_::ended(held, options.clock_skew_seconds);
      if (!over.empty()) return refuse(over);
    }
    IdentityChainResult accepted;
    accepted.ok = true;
    accepted.agent_did = vouch::detail::member(result, "agentDid").as_text_or_empty();
    accepted.issuer_did = vouch::detail::member(result, "issuerDid").as_text_or_empty();
    accepted.root_did = vouch::detail::member(result, "rootDid").as_text_or_empty();
    accepted.attributes_json = vouch::detail::member(result, "attributes").dump();
    accepted.action_json = options.action_credential;
    return accepted;
  } catch (const std::runtime_error&) {
    return refuse("malformed_request");
  }
}

}  // namespace root_of_trust

}  // namespace vouch

#endif  // VOUCH_TRUST_HPP
