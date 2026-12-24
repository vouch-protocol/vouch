// Vouch Protocol C++ ergonomic layer (header-only).
//
// Mirrors the AgentIdentity helper (also called Agent) in the Python and
// TypeScript SDKs over the C ABI in
// vouch_core.h: one object that holds an identity and signs and verifies, so
// callers do not build credential JSON or pass seeds and public keys by hand.
// The credential body is built in-language, the same way the other SDKs build
// it, and the crypto goes through the core. The wire format is unchanged.
// vouch::AgentIdentity and vouch::Agent are the same class; Agent keeps working.
//
//   vouch::AgentIdentity agent = vouch::AgentIdentity::create("agent.example");
//   std::string signed_cred = agent.sign("read", "did:web:files", "https://files/x");
//   bool ok = agent.verify(signed_cred);

#ifndef VOUCH_HPP
#define VOUCH_HPP

#include <algorithm>
#include <ctime>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

#include "vouch_core.h"

namespace vouch {

class VouchError : public std::runtime_error {
 public:
  explicit VouchError(const std::string& msg) : std::runtime_error(msg) {
    // One lookup in the core's help table. The text is fixed and never repeats
    // what the caller sent. The message itself is unchanged.
    // The core reads text up to a zero byte. A message holding one gets no
    // help, as in every other language, so a cut-off prefix is never looked up.
    const char* found =
        msg.find('\0') == std::string::npos ? vouch_help_for(msg.c_str(), nullptr) : nullptr;
    if (found != nullptr) {
      help_ = found;
      has_help_ = true;
    }
  }
  // What to do next, in one or two plain sentences. Empty when there is none.
  const std::string& help() const noexcept { return help_; }
  bool has_help() const noexcept { return has_help_; }

 private:
  std::string help_;
  bool has_help_ = false;
};

// Help for a refusal reason (and its detail) from the core's table. Returns an
// empty string when there is none.
inline std::string help_for(const std::string& reason, const std::string& detail = std::string()) {
  if (reason.find('\0') != std::string::npos || detail.find('\0') != std::string::npos) {
    return std::string();
  }
  const char* found = vouch_help_for(reason.c_str(), detail.empty() ? nullptr : detail.c_str());
  return found != nullptr ? std::string(found) : std::string();
}

namespace detail {

// Take ownership of a heap C string returned by the core, freeing it. On a
// NULL result the error string (if any) is turned into a VouchError. err is
// taken by reference so it is read after the call that sets it: in
// take(vouch_fn(..., &err), err) the order the two arguments are evaluated in
// is unspecified, and a copy could be made before the call fills it in.
// The verificationMethod an Ed25519 proof by `did` names: a did:key names its
// key the way the did:key method does, with the key value as the fragment
// (did:key:<mb>#<mb>); any other DID names <did>#key-1.
inline std::string signer_method(const std::string& did) {
  const std::string prefix = "did:key:";
  if (did.compare(0, prefix.size(), prefix) == 0) {
    std::string mb = did.substr(prefix.size());
    if (!mb.empty() && mb.find('#') == std::string::npos) return did + "#" + mb;
  }
  return did + "#key-1";
}

inline std::string take(char* result, char*& err) {
  if (result == nullptr) {
    std::string msg = err ? std::string(err) : std::string("unknown error");
    if (err) vouch_string_free(err);
    throw VouchError(msg);
  }
  std::string out(result);
  vouch_string_free(result);
  return out;
}

// Read a JSON string field by simple scan (controlled inputs from the core).
inline std::string json_string(const std::string& json, const std::string& key) {
  std::string pat = "\"" + key + "\"";
  size_t k = json.find(pat);
  if (k == std::string::npos) return "";
  size_t colon = json.find(':', k + pat.size());
  if (colon == std::string::npos) return "";
  size_t q1 = json.find('"', colon + 1);
  if (q1 == std::string::npos) return "";
  std::string out;
  for (size_t i = q1 + 1; i < json.size(); i++) {
    char c = json[i];
    if (c == '\\' && i + 1 < json.size()) {
      out.push_back(json[++i]);
      continue;
    }
    if (c == '"') break;
    out.push_back(c);
  }
  return out;
}

// The raw text of a top-level member of a JSON object (core output), or ""
// when the object has no such member. Strings, nested objects and arrays are
// skipped whole, so a value inside them is never mistaken for a top-level one.
inline std::string json_member(const std::string& json, const std::string& key) {
  size_t i = 0, n = json.size();
  auto skip_ws = [&]() { while (i < n && (json[i] == ' ' || json[i] == '\n' || json[i] == '\r' || json[i] == '\t')) i++; };
  auto skip_string = [&]() -> std::string {
    std::string out;
    i++;  // opening quote
    while (i < n && json[i] != '"') {
      if (json[i] == '\\' && i + 1 < n) { out.push_back(json[i]); i++; }
      out.push_back(json[i]);
      i++;
    }
    i++;  // closing quote
    return out;
  };
  std::function<void()> skip_value = [&]() {
    skip_ws();
    if (i >= n) return;
    char c = json[i];
    if (c == '"') { skip_string(); return; }
    if (c == '{' || c == '[') {
      char close = c == '{' ? '}' : ']';
      i++;
      skip_ws();
      if (i < n && json[i] == close) { i++; return; }
      while (i < n) {
        if (c == '{') { skip_ws(); skip_string(); skip_ws(); i++; /* colon */ }
        skip_value();
        skip_ws();
        if (i < n && json[i] == ',') { i++; continue; }
        if (i < n && json[i] == close) { i++; return; }
        throw VouchError("malformed JSON from the core");
      }
      return;
    }
    while (i < n && json[i] != ',' && json[i] != '}' && json[i] != ']') i++;
  };
  skip_ws();
  if (i >= n || json[i] != '{') return "";
  i++;
  while (i < n) {
    skip_ws();
    if (i < n && json[i] == '}') return "";
    if (i >= n || json[i] != '"') throw VouchError("malformed JSON from the core");
    std::string name = skip_string();
    skip_ws();
    if (i >= n || json[i] != ':') throw VouchError("malformed JSON from the core");
    i++;
    skip_ws();
    size_t start = i;
    skip_value();
    size_t end = i;
    while (end > start && (json[end - 1] == ' ' || json[end - 1] == '\n')) end--;
    if (name == key) return json.substr(start, end - start);
    skip_ws();
    if (i < n && json[i] == ',') { i++; continue; }
    return "";
  }
  return "";
}

// A top-level JSON string member's value, unescaped for the plain escapes the
// core writes ("" when absent or not a string).
inline std::string json_member_string(const std::string& json, const std::string& key) {
  std::string raw = json_member(json, key);
  if (raw.size() < 2 || raw.front() != '"') return "";
  std::string out;
  for (size_t i = 1; i + 1 < raw.size(); i++) {
    if (raw[i] == '\\' && i + 2 < raw.size()) { out.push_back(raw[++i]); continue; }
    out.push_back(raw[i]);
  }
  return out;
}

// The JWK for an Ed25519 public key given as base64, for a core request.
inline std::string jwk_for_public_b64(const std::string& b64) {
  std::string x = b64;
  for (char& ch : x) {
    if (ch == '+') ch = '-';
    else if (ch == '/') ch = '_';
  }
  while (!x.empty() && x.back() == '=') x.pop_back();
  return "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"" + x + "\"}";
}

// The body of a JSON string holding v (UTF-8): the quote and backslash
// escaped, newline, carriage return and tab as \n, \r, \t, and every other
// control character (below 0x20) as \u00XX, so the result is always a valid
// JSON string body. Bytes from 0x20 up, UTF-8 included, pass through.
inline std::string json_escape(const std::string& v) {
  static const char* hex = "0123456789abcdef";
  std::string out;
  out.reserve(v.size() + 2);
  for (char c : v) {
    unsigned char u = static_cast<unsigned char>(c);
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (u < 0x20) {
          out += "\\u00";
          out.push_back(hex[u >> 4]);
          out.push_back(hex[u & 0x0f]);
        } else {
          out.push_back(c);
        }
    }
  }
  return out;
}

inline std::string iso_now(int64_t plus_seconds = 0) {
  std::time_t t = std::time(nullptr) + plus_seconds;
  std::tm tm_utc{};
#if defined(_WIN32)
  gmtime_s(&tm_utc, &t);
#else
  gmtime_r(&t, &tm_utc);
#endif
  char buf[32];
  std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm_utc);
  return std::string(buf);
}

inline std::string base64_encode(const std::vector<uint8_t>& in) {
  static const char* tbl =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  size_t i = 0;
  for (; i + 2 < in.size(); i += 3) {
    uint32_t n = (in[i] << 16) | (in[i + 1] << 8) | in[i + 2];
    out.push_back(tbl[(n >> 18) & 63]);
    out.push_back(tbl[(n >> 12) & 63]);
    out.push_back(tbl[(n >> 6) & 63]);
    out.push_back(tbl[n & 63]);
  }
  if (i < in.size()) {
    uint32_t n = in[i] << 16;
    bool two = (i + 1 < in.size());
    if (two) n |= in[i + 1] << 8;
    out.push_back(tbl[(n >> 18) & 63]);
    out.push_back(tbl[(n >> 12) & 63]);
    out.push_back(two ? tbl[(n >> 6) & 63] : '=');
    out.push_back('=');
  }
  return out;
}

// base58btc decode (Bitcoin alphabet) into bytes.
inline std::vector<uint8_t> base58_decode(const std::string& s) {
  static const char* alpha =
      "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  std::vector<uint8_t> bytes;
  for (char c : s) {
    const char* pos = std::strchr(alpha, c);
    if (pos == nullptr || c == '\0') {
      throw VouchError(std::string("invalid base58 character: ") + c);
    }
    int carry = static_cast<int>(pos - alpha);
    for (size_t j = 0; j < bytes.size(); j++) {
      carry += bytes[j] * 58;
      bytes[j] = static_cast<uint8_t>(carry & 0xff);
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push_back(static_cast<uint8_t>(carry & 0xff));
      carry >>= 8;
    }
  }
  for (size_t k = 0; k < s.size() && s[k] == '1'; k++) bytes.push_back(0);
  std::reverse(bytes.begin(), bytes.end());
  return bytes;
}

// Resolve the Ed25519 public key (base64) embedded in a did:key, or "" if the
// issuer is not an Ed25519 did:key.
inline std::string public_b64_for_did_key(const std::string& issuer) {
  const std::string prefix = "did:key:";
  if (issuer.rfind(prefix, 0) != 0) return "";
  std::string mk = issuer.substr(prefix.size());
  if (mk.empty() || mk[0] != 'z') return "";
  try {
    std::vector<uint8_t> decoded = base58_decode(mk.substr(1));
    if (decoded.size() != 34 || decoded[0] != 0xed || decoded[1] != 0x01) return "";
    return base64_encode(std::vector<uint8_t>(decoded.begin() + 2, decoded.end()));
  } catch (const VouchError&) {
    return "";
  }
}

}  // namespace detail

// Build the unsigned Vouch Credential body. The shape matches the Rust core and
// the Python/TypeScript/Go SDKs; only crypto goes through the core.
inline std::string build_credential(const std::string& issuer_did,
                                    const std::string& action,
                                    const std::string& target,
                                    const std::string& resource,
                                    const std::string& valid_from,
                                    const std::string& valid_until,
                                    const std::string& credential_id) {
  if (action.empty() || target.empty() || resource.empty()) {
    throw VouchError("intent.action, intent.target and intent.resource are required");
  }
  using detail::json_escape;
  std::string j = "{\"@context\":[\"https://www.w3.org/ns/credentials/v2\",";
  j += "\"https://vouch-protocol.com/contexts/v1\"],";
  j += "\"id\":\"" + json_escape(credential_id) + "\",";
  j += "\"type\":[\"VerifiableCredential\",\"VouchCredential\"],";
  j += "\"issuer\":\"" + json_escape(issuer_did) + "\",";
  j += "\"validFrom\":\"" + json_escape(valid_from) + "\",";
  j += "\"validUntil\":\"" + json_escape(valid_until) + "\",";
  j += "\"credentialSubject\":{\"id\":\"" + json_escape(issuer_did) + "\",";
  j += "\"vouchVersion\":\"1.0\",\"intent\":{";
  j += "\"action\":\"" + json_escape(action) + "\",";
  j += "\"target\":\"" + json_escape(target) + "\",";
  j += "\"resource\":\"" + json_escape(resource) + "\"}}}";
  return j;
}

// A read-friendly view over a credential JSON.
class Credential {
 public:
  explicit Credential(std::string json) : json_(std::move(json)) {
    if (json_.empty()) throw VouchError("credential JSON is empty");
  }
  std::string action() const { return detail::json_string(intent_scope(), "action"); }
  std::string target() const { return detail::json_string(intent_scope(), "target"); }
  std::string resource() const { return detail::json_string(intent_scope(), "resource"); }
  std::string issuer() const { return detail::json_string(json_, "issuer"); }
  const std::string& to_json() const { return json_; }

 private:
  std::string intent_scope() const {
    size_t i = json_.find("\"intent\"");
    return i == std::string::npos ? json_ : json_.substr(i);
  }
  std::string json_;
};

// An identity bundled with its signer.
class Agent {
 public:
  static Agent create(const std::string& domain = "", int64_t default_expiry_seconds = 300) {
    char* err = nullptr;
    std::string kp = detail::take(vouch_generate_ed25519(&err), err);
    std::string seed = detail::json_string(kp, "seed_b64");
    std::string pub = detail::json_string(kp, "public_b64");
    std::string did = domain.empty() ? detail::json_string(kp, "did_key")
                                     : ("did:web:" + domain);
    return Agent(did, seed, pub, default_expiry_seconds);
  }

  static Agent load(const std::string& did, const std::string& seed_b64,
                    const std::string& public_b64) {
    return Agent(did, seed_b64, public_b64, 300);
  }

  const std::string& did() const { return did_; }
  const std::string& public_key_b64() const { return public_b64_; }

  std::string sign(const std::string& action, const std::string& target,
                   const std::string& resource) const {
    return sign(action, target, resource, default_expiry_);
  }

  std::string sign(const std::string& action, const std::string& target,
                   const std::string& resource, int64_t valid_seconds) const {
    std::string valid_from = detail::iso_now();
    std::string valid_until = detail::iso_now(valid_seconds);
    std::string credential_id = "urn:uuid:" + new_uuid();
    std::string unsigned_cred =
        build_credential(did_, action, target, resource, valid_from, valid_until, credential_id);
    std::string vm = detail::signer_method(did_);
    char* err = nullptr;
    return detail::take(
        vouch_sign(unsigned_cred.c_str(), seed_b64_.c_str(), vm.c_str(),
                              valid_from.c_str(), &err),
        err);
  }

  // Trust another issuer: its DID and its Ed25519 public key (base64). Only
  // this agent's own DID and the issuers named here are accepted; a did:key
  // is accepted only once it is named here with its key.
  void trust(const std::string& did, const std::string& public_b64) {
    std::lock_guard<std::mutex> lock(*mutex_);
    (*trusted_)[did] = public_b64;
  }

  // Verify a credential with the core's decision (the same rules as every
  // other SDK): the issuer must be this agent or one it trusts, under the
  // pinned key; the proof, the issuer binding and the validity window must
  // hold; and a short-lived credential is accepted once (a second check of
  // the same credential is refused).
  bool verify(const std::string& credential_json) const {
    std::string keys;
    {
      std::lock_guard<std::mutex> lock(*mutex_);
      // trustedKeys holds each key as JWK text (a JSON string).
      auto jwk_text = [](const std::string& b64) {
        return "\"" + detail::json_escape(detail::jwk_for_public_b64(b64)) + "\"";
      };
      keys = "{\"" + detail::json_escape(did_) + "\":" + jwk_text(public_b64_);
      for (const auto& entry : *trusted_) {
        if (entry.first == did_) continue;
        keys += ",\"" + detail::json_escape(entry.first) + "\":" + jwk_text(entry.second);
      }
      keys += "}";
    }
    std::string now = detail::iso_now();
    std::string request = "{\"credential\":\"" + detail::json_escape(credential_json) + "\",\"now\":\"" + now +
                          "\",\"clockSkewSeconds\":30,\"trustedKeys\":" + keys +
                          ",\"requireTrustedIssuer\":true,\"checkStatus\":false}";
    char* err = nullptr;
    std::string decision;
    try {
      decision = detail::take(vouch_verify_decision(request.c_str(), &err), err);
    } catch (const VouchError&) {
      return false;
    }
    if (detail::json_member(decision, "valid") != "true") return false;
    std::string replay = detail::json_member(decision, "replay");
    if (replay.empty() || replay == "null") return true;
    if (detail::json_member(replay, "singleUse") != "true") return true;
    std::string key = detail::json_member_string(replay, "key");
    double expires = std::stod(detail::json_member(replay, "expiresAt"));
    double now_s = static_cast<double>(std::time(nullptr));
    std::lock_guard<std::mutex> lock(*mutex_);
    for (auto it = seen_->begin(); it != seen_->end();) {
      it = it->second < now_s ? seen_->erase(it) : std::next(it);
    }
    if (seen_->count(key)) return false;
    (*seen_)[key] = expires;
    return true;
  }

  // Check a credential's signature and validity window under one key, with
  // no issuer check and no replay memory. Prefer verify(), which pins the
  // issuer.
  static bool verify_with(const std::string& credential_json, const std::string& public_b64) {
    char* err = nullptr;
    std::string result = detail::take(
        vouch_verify(credential_json.c_str(), public_b64.c_str(),
                                detail::iso_now().c_str(), 30, &err),
        err);
    return detail::json_member(result, "valid") == "true";
  }

 private:
  Agent(std::string did, std::string seed_b64, std::string public_b64, int64_t default_expiry)
      : did_(std::move(did)),
        seed_b64_(std::move(seed_b64)),
        public_b64_(std::move(public_b64)),
        default_expiry_(default_expiry) {}

  static std::string new_uuid() {
    // A unique-enough credential id; the core does not require RFC 4122.
    char* err = nullptr;
    std::string kp = detail::take(vouch_generate_ed25519(&err), err);
    std::string mk = detail::json_string(kp, "multikey");
    return mk.substr(0, 32);
  }

  std::string did_;
  std::string seed_b64_;
  std::string public_b64_;
  int64_t default_expiry_;
  // Shared by copies of this Agent, so a copy remembers the same replays.
  std::shared_ptr<std::map<std::string, std::string>> trusted_ =
      std::make_shared<std::map<std::string, std::string>>();
  std::shared_ptr<std::map<std::string, double>> seen_ = std::make_shared<std::map<std::string, double>>();
  std::shared_ptr<std::mutex> mutex_ = std::make_shared<std::mutex>();
};

// Another name for Agent, and the clearer one: it holds an identity and signs
// with it. It is the same class (a type alias), so code that uses vouch::Agent
// keeps working unchanged.
using AgentIdentity = Agent;

// The digest of a signed grant (a JSON object, proof included): "u" +
// base64url_nopad(0x12 0x20 || SHA-256(JCS(grant))). A sub-grant carries its
// direct parent grant's digest in credentialSubject.parentGrantDigest; digests
// compare as exact strings. Throws VouchError for anything but a JSON object.
inline std::string grant_digest(const std::string& grant_json) {
  char* err = nullptr;
  return detail::take(vouch_grant_digest(grant_json.c_str(), &err), err);
}

// SLH-DSA-SHA2-128s (FIPS 205), the signature of the slhdsa128-jcs-2024
// cryptosuite. Each call takes one JSON request and returns JSON text.
//
// slhdsa128_generate: {} to {"publicKey", "secretKey"} (standard base64: 32
// and 64 bytes) and "publicKeyMultibase" (the Multikey: "u" plus base64url).
inline std::string slhdsa128_generate() {
  char* err = nullptr;
  return detail::take(vouch_slhdsa128_generate("{}", &err), err);
}

// {"secretKey"} (base64, 64 bytes) to {"publicKey", "publicKeyMultibase"}. A
// secret key that does not hold its own public key throws VouchError.
inline std::string slhdsa128_public_key(const std::string& request_json) {
  char* err = nullptr;
  return detail::take(vouch_slhdsa128_public_key(request_json.c_str(), &err), err);
}

// {"secretKey" (base64, 64 bytes), "message" (base64)} to {"signature"}
// (base64, 7856 bytes). Signing is hedged: two signatures over one message
// differ.
inline std::string slhdsa128_sign(const std::string& request_json) {
  char* err = nullptr;
  return detail::take(vouch_slhdsa128_sign(request_json.c_str(), &err), err);
}

// {"publicKey" (base64, 32 bytes) or "publicKeyMultibase", "message",
// "signature" (base64)} to {"valid"}. A key or a signature of the wrong
// length is not valid.
inline std::string slhdsa128_verify(const std::string& request_json) {
  char* err = nullptr;
  return detail::take(vouch_slhdsa128_verify(request_json.c_str(), &err), err);
}

// Verify a proof set with the issuer's keys (base64): the Ed25519 proof and
// every post-quantum proof in it must verify. Pass "" for a post-quantum key
// that is not known: a proof of that suite then fails the set. Returns
// "true" or "false".
inline std::string verify_proof_set(const std::string& credential_json,
                                    const std::string& ed25519_public_b64,
                                    const std::string& mldsa44_public_b64 = "",
                                    const std::string& slhdsa128_public_b64 = "") {
  char* err = nullptr;
  return detail::take(vouch_verify_proof_set(credential_json.c_str(), ed25519_public_b64.c_str(),
                                             mldsa44_public_b64.empty() ? nullptr : mldsa44_public_b64.c_str(),
                                             slhdsa128_public_b64.empty() ? nullptr : slhdsa128_public_b64.c_str(),
                                             &err),
                      err);
}

// The content digest of an AuthorityState: "u" + base64url_nopad(0x12 0x20 ||
// SHA-256(JCS(credential without proof))), what a heartbeat signs as
// authorityStateDigest and a SessionVoucher records. Throws VouchError for
// anything but a JSON object, or text that names a key twice.
inline std::string authority_state_digest(const std::string& credential_json) {
  char* err = nullptr;
  return detail::take(vouch_authority_state_digest(credential_json.c_str(), &err), err);
}

// Verify an AuthorityState under its own issuer's key. request_json is
// {trustedAuthorities?, publicKeyB64?, issuerDid?, nowIso, clockSkewSeconds?}.
// Returns JSON {valid, passport}.
inline std::string verify_authority_state_bound(const std::string& credential_json,
                                                const std::string& request_json) {
  char* err = nullptr;
  return detail::take(
      vouch_verify_authority_state_bound(credential_json.c_str(), request_json.c_str(), &err), err);
}

// A SessionVoucher's authority fields: JSON {authority, problem}. A lone
// authorityEpoch counts as no authority.
inline std::string voucher_authority(const std::string& voucher_json) {
  char* err = nullptr;
  return detail::take(vouch_voucher_authority(voucher_json.c_str(), &err), err);
}

// Check the AuthorityState attached to a call (empty state_json for none)
// against the trusted authorities and the voucher in request_json
// {trustedAuthorities, voucher?, caller?, nowIso, clockSkewSeconds?}. Returns
// JSON {ok, reason, passport}.
inline std::string check_attached_authority_state(const std::string& state_json,
                                                  const std::string& request_json) {
  char* err = nullptr;
  return detail::take(
      vouch_check_attached_authority_state(state_json.empty() ? nullptr : state_json.c_str(),
                                           request_json.c_str(), &err),
      err);
}

// Check a heartbeat equivocation proof against the agent's key (a did:key DID
// or the raw key in base64). Returns JSON {valid, reason}.
inline std::string verify_equivocation_proof(const std::string& proof_json,
                                             const std::string& public_key) {
  char* err = nullptr;
  return detail::take(
      vouch_verify_equivocation_proof(proof_json.c_str(), public_key.c_str(), &err), err);
}

// did:webvh (DIF did:webvh v1.0), offline: the core never fetches. Returns
// JSON {"scid", "host", "port", "path", "url"}, where url is the HTTPS URL of
// the DID's log (did.jsonl), or {"error": {"code", "text"}} for a refused DID.
inline std::string parse_did_webvh(const std::string& did) {
  char* err = nullptr;
  return detail::take(vouch_parse_did_webvh(did.c_str(), &err), err);
}

// Verify a did:webvh log the caller fetched and resolve one version of it.
// request_json is {"did", "log" or "logB64", "now", "options"} (options: at
// most one of versionId, versionTime and versionNumber, plus seenVersionId and
// limits). Returns JSON {"document", "metadata", "versionNumber",
// "latestVersionId"}, or {"error": {"code", "text", "entry"}} when the DID or
// the log is refused. Throws VouchError on a malformed request.
inline std::string verify_did_webvh_log(const std::string& request_json) {
  char* err = nullptr;
  return detail::take(vouch_verify_did_webvh_log(request_json.c_str(), &err), err);
}

// The same request built from its parts: the log as text and the time.
inline std::string verify_did_webvh_log(const std::string& did, const std::string& log,
                                        const std::string& now_iso) {
  return verify_did_webvh_log("{\"did\":\"" + detail::json_escape(did) + "\",\"log\":\"" +
                              detail::json_escape(log) + "\",\"now\":\"" +
                              detail::json_escape(now_iso) + "\"}");
}

// Verify a credential whose issuer is a did:webvh DID, with the issuer's log
// (fetched by the caller): the key comes from the latest verified state, listed
// in its assertionMethod, and a state that lists an ML-DSA-44 assertion key
// requires the post-quantum proof. request_json is {"credential", "issuerLog"
// or "issuerLogB64", "seenVersionId"} plus the members of
// verify_credential_request. Every log is checked against the system clock (or
// "logNow"), never against the credential's now. Returns JSON {"proofValid",
// "timeValid", "chainValid", "valid", "chainReason", "issuerVersionId",
// "issuerLogError", "grantVersionIds", "grantLogErrors"}.
inline std::string verify_with_did_webvh_log(const std::string& request_json) {
  char* err = nullptr;
  return detail::take(vouch_verify_with_did_webvh_log(request_json.c_str(), &err), err);
}

// Verify a credential with the issuer's keys you hold, as one JSON request
// that keeps a delegation chain's grant keys apart from its trusted roots.
// request_json is {"credential", "publicKey" (base64 Ed25519),
// "mldsa44PublicKey" (optional), "now", "clockSkewSeconds", "trustedRoots",
// "requirePostQuantum", "grantKeys" (DID to base64 key: resolves a grant
// signature, never makes a trusted root), "grantMldsa44Keys", "grantLogs" or
// "grantLogsB64" (DID to a did:webvh grant issuer's did.jsonl, which you
// fetched), "grantSeenVersionIds", "limits", "logNow"}. Returns JSON
// {"proofValid", "timeValid", "chainValid", "valid", "chainReason",
// "grantVersionIds", "grantLogErrors"}. Throws VouchError on a malformed
// request.
inline std::string verify_credential_request(const std::string& request_json) {
  char* err = nullptr;
  return detail::take(vouch_verify_credential_request(request_json.c_str(), &err), err);
}

// The binding rule for credentials presented one by one, root first (a fleet
// chain), each its JSON text: "null" when the chain is bound, else JSON
// {"index", "code", "reason"} for the first credential that breaks it.
// Credential 0 is a root grant (no parentGrantDigest, no non-empty
// delegationChain); a later credential with a digest carries the digest of the
// credential before it, and one with a non-empty delegationChain ends it with
// a link whose grant is the credential before it. A text that is not a JSON
// object, or a binding field of the wrong shape, is "malformed_delegation".
// Run it before any credential is verified.
inline std::string presented_chain_problem(const std::vector<std::string>& credentials) {
  std::string array = "[";
  for (size_t i = 0; i < credentials.size(); i++) {
    if (i > 0) array.push_back(',');
    array += "\"" + detail::json_escape(credentials[i]) + "\"";
  }
  array.push_back(']');
  char* err = nullptr;
  return detail::take(vouch_presented_chain_problem(array.c_str(), &err), err);
}

// -- The verifier's decision and the reference issuer, JSON in and out --------
// The same entry points the Go sidecar and the TypeScript SDK call, so a C++
// host decides and signs with the same rules and the same words.

namespace detail {
inline std::string json_call(char* (*fn)(const char*, char**), const std::string& request_json) {
  char* err = nullptr;
  return take(fn(request_json.c_str(), &err), err);
}
}  // namespace detail

// Decide whether to accept a credential, with everything the caller fetched
// in one JSON request (see vouch_verify_decision): {"valid", "reason",
// "passport", "replay"}.
inline std::string verify_decision(const std::string& request_json) {
  return detail::json_call(vouch_verify_decision, request_json);
}

// What to fetch before verify_decision (the request plus "phase").
inline std::string verify_inputs_needed(const std::string& request_json) {
  return detail::json_call(vouch_verify_inputs_needed, request_json);
}

// Issue a Vouch Credential as the reference Signer does.
inline std::string issue_credential(const std::string& request_json) {
  return detail::json_call(vouch_issue_credential, request_json);
}

// The replay key and keep-until of a credential that has verified.
inline std::string replay_identity(const std::string& request_json) {
  return detail::json_call(vouch_replay_identity, request_json);
}

// AuthorityState rules: {"fn": "build" | "verify" | "readEpoch" |
// "readStatus" | "freshnessRule", ...}.
inline std::string authority_state_rules(const std::string& request_json) {
  return detail::json_call(vouch_authority_state_rules, request_json);
}

// Authority Freshness: {"tier", "voucherEpoch", "lastSeenEpoch",
// "currentStatus", "liveCosignOk"} to {"allow", "tier", "reason"}.
inline std::string evaluate_authority_freshness(const std::string& request_json) {
  return detail::json_call(vouch_evaluate_authority_freshness, request_json);
}

// Build and sign an AuthorityState (see vouch_sign_authority_state).
inline std::string sign_authority_state(const std::string& request_json) {
  return detail::json_call(vouch_sign_authority_state, request_json);
}

// Why a voucher's authority fields are not well formed: {"problem"}.
inline std::string voucher_authority_problem(const std::string& subject_json) {
  return detail::json_call(vouch_voucher_authority_problem, subject_json);
}

// Heartbeat lineage rules: {"fn", ...} to {"ok"}.
inline std::string lineage_rules(const std::string& request_json) {
  return detail::json_call(vouch_lineage_rules, request_json);
}

// Reasoned actions and the event-triggered intent recheck (see
// vouch_reasoning_rules): {"fn": "checkReasonedAction" |
// "recheckIntentFreshness" | ..., ...}.
inline std::string reasoning_rules(const std::string& request_json) {
  return detail::json_call(vouch_reasoning_rules, request_json);
}

// -- More of the core, JSON in and out ---------------------------------------

// The attenuation (narrowing) rules: {"fn", ...}.
inline std::string attenuation_rules(const std::string& request_json) {
  return detail::json_call(vouch_attenuation_rules, request_json);
}

// A credential's shape, dates and proof fields, no signature checked: {"problem"}.
inline std::string check_structure_only(const std::string& request_json) {
  return detail::json_call(vouch_check_structure_only, request_json);
}

// Check the proofs of a parent grant or grant chain with the keys at hand, as
// signing under it does: {"refusal", "unchecked": [...]}. Nothing is fetched.
inline std::string check_parent_grants(const std::string& request_json) {
  return detail::json_call(vouch_check_parent_grants, request_json);
}

// The delegation links for signing an intent under a parent grant or grant chain.
inline std::string delegation_links(const std::string& request_json) {
  return detail::json_call(vouch_delegation_links, request_json);
}

// A SessionVoucher's decayed trust against a threshold.
inline std::string evaluate_trust(const std::string& request_json) {
  return detail::json_call(vouch_evaluate_trust, request_json);
}

// The grant chain rules: {"fn", ...}.
inline std::string grant_chain_rules(const std::string& request_json) {
  return detail::json_call(vouch_grant_chain_rules, request_json);
}

// The guard's authority-freshness step: {"refusal"}.
inline std::string guard_authority_refusal(const std::string& request_json) {
  return detail::json_call(vouch_guard_authority_refusal, request_json);
}

// The guard's session-voucher step: {"refusal"}.
inline std::string guard_session_refusal(const std::string& request_json) {
  return detail::json_call(vouch_guard_session_refusal, request_json);
}

// A trusted root (a DID or a domain) in its normal form: {"did"}.
inline std::string normalize_trusted_root(const std::string& request_json) {
  return detail::json_call(vouch_normalize_trusted_root, request_json);
}

// The shape rules of a delegation chain.
inline std::string validate_delegation_chain(const std::string& request_json) {
  return detail::json_call(vouch_validate_delegation_chain, request_json);
}

// A delegation chain decided from one JSON request: {"reason"}.
inline std::string verify_delegation_chain_request(const std::string& request_json) {
  return detail::json_call(vouch_verify_delegation_chain_request, request_json);
}

// A SessionVoucher (one validator, or M of N): {"ok", "reason"}.
inline std::string verify_session_voucher(const std::string& request_json) {
  return detail::json_call(vouch_verify_session_voucher, request_json);
}

// The core version.
inline std::string version() {
  char* v = vouch_version();
  std::string out = v ? std::string(v) : std::string();
  if (v) vouch_string_free(v);
  return out;
}

// RFC 8785 (JCS) canonical form of a JSON text.
inline std::string canonicalize(const std::string& json) {
  return detail::json_call(vouch_canonicalize, json);
}

// Throws VouchError when the text is not JSON or names a key twice in one
// object.
inline void check_json_no_duplicates(const std::string& text) {
  detail::json_call(vouch_check_json_no_duplicates, text);
}

// An eddsa-jcs-2022 proof for a credential (the proof object, JSON).
inline std::string build_proof(const std::string& credential_json, const std::string& seed_b64,
                               const std::string& verification_method, const std::string& created) {
  char* err = nullptr;
  return detail::take(vouch_build_proof(credential_json.c_str(), seed_b64.c_str(),
                                        verification_method.c_str(), created.c_str(), &err),
                      err);
}

// Check a credential's eddsa-jcs-2022 proof under one key (base64).
inline bool verify_proof(const std::string& credential_json, const std::string& public_b64) {
  char* err = nullptr;
  return detail::take(vouch_verify_proof(credential_json.c_str(), public_b64.c_str(), &err), err) ==
         "true";
}

// Check a post-quantum proof set: the Ed25519 and the ML-DSA-44 key, base64.
inline bool verify_dual(const std::string& credential_json, const std::string& ed25519_public_b64,
                        const std::string& mldsa_public_b64) {
  char* err = nullptr;
  return detail::take(vouch_verify_dual(credential_json.c_str(), ed25519_public_b64.c_str(),
                                        mldsa_public_b64.c_str(), &err),
                      err) == "true";
}

// Verify with the trusted starting points of a delegation chain (a JSON array
// of root DIDs): {proofValid, timeValid, chainValid, valid, chainReason}.
inline std::string verify_with_roots(const std::string& credential_json, const std::string& public_b64,
                                     const std::string& now_iso, int64_t clock_skew_seconds,
                                     const std::string& trusted_roots_json) {
  char* err = nullptr;
  return detail::take(vouch_verify_with_roots(credential_json.c_str(), public_b64.c_str(), now_iso.c_str(),
                                              clock_skew_seconds, trusted_roots_json.c_str(), &err),
                      err);
}

// Verify with root keys ({root DID: base64 key}), as a fleet verifier does.
inline std::string verify_with_root_keys(const std::string& credential_json, const std::string& public_b64,
                                         const std::string& now_iso, int64_t clock_skew_seconds,
                                         const std::string& root_keys_json) {
  char* err = nullptr;
  return detail::take(vouch_verify_with_root_keys(credential_json.c_str(), public_b64.c_str(), now_iso.c_str(),
                                                  clock_skew_seconds, root_keys_json.c_str(), &err),
                      err);
}

// The verifier for every proof shape. An empty mldsa44_public_b64 or
// slhdsa128_public_b64 means none; a key given makes that suite's proof
// required.
inline std::string verify_with_keys(const std::string& credential_json, const std::string& ed25519_public_b64,
                                    const std::string& mldsa44_public_b64, const std::string& now_iso,
                                    int64_t clock_skew_seconds, const std::string& trusted_roots_json,
                                    bool require_post_quantum, const std::string& slhdsa128_public_b64 = "") {
  char* err = nullptr;
  return detail::take(
      vouch_verify_with_keys(credential_json.c_str(), ed25519_public_b64.c_str(),
                             mldsa44_public_b64.empty() ? nullptr : mldsa44_public_b64.c_str(),
                             slhdsa128_public_b64.empty() ? nullptr : slhdsa128_public_b64.c_str(), now_iso.c_str(),
                             clock_skew_seconds, trusted_roots_json.c_str(), require_post_quantum ? 1 : 0, &err),
      err);
}

// A credential's BitstringStatusList entry against the lists fetched
// ({URL: list}). Empty keys mean none.
inline std::string check_credential_status(const std::string& credential_json,
                                           const std::string& status_lists_json,
                                           const std::string& issuer_public_b64,
                                           const std::string& issuer_mldsa44_public_b64,
                                           const std::string& now_iso, int64_t clock_skew_seconds) {
  char* err = nullptr;
  return detail::take(
      vouch_check_credential_status(credential_json.c_str(), status_lists_json.c_str(),
                                    issuer_public_b64.empty() ? nullptr : issuer_public_b64.c_str(),
                                    issuer_mldsa44_public_b64.empty() ? nullptr : issuer_mldsa44_public_b64.c_str(),
                                    now_iso.c_str(), clock_skew_seconds, &err),
      err);
}

// The bit a credentialStatus entry points at in a status list credential.
inline bool verify_status(const std::string& credential_status_json,
                          const std::string& status_list_credential_json) {
  char* err = nullptr;
  return detail::take(vouch_verify_status(credential_status_json.c_str(),
                                          status_list_credential_json.c_str(), &err),
                      err) == "true";
}

// The replay key of a credential (lowercase hex).
inline std::string replay_key(const std::string& issuer, const std::string& proof_value) {
  char* err = nullptr;
  return detail::take(vouch_replay_key(issuer.c_str(), proof_value.c_str(), &err), err);
}

// One delegation link. Empty optional values mean none.
inline std::string build_delegation_link(const std::string& issuer, const std::string& subject,
                                         const std::string& intent_json, const std::string& valid_from,
                                         const std::string& valid_until,
                                         const std::string& parent_proof_value) {
  char* err = nullptr;
  auto opt = [](const std::string& v) { return v.empty() ? nullptr : v.c_str(); };
  return detail::take(vouch_build_delegation_link(issuer.c_str(), subject.c_str(), intent_json.c_str(),
                                                  opt(valid_from), opt(valid_until), opt(parent_proof_value),
                                                  &err),
                      err);
}

// The time-bound rule over a delegation chain (a JSON array of links).
inline bool verify_chain_time_bound(const std::string& chain_json, const std::string& now_iso,
                                    int64_t clock_skew_seconds) {
  char* err = nullptr;
  return detail::take(vouch_verify_chain_time_bound(chain_json.c_str(), now_iso.c_str(), clock_skew_seconds,
                                                    &err),
                      err) == "true";
}

// A fleet chain (credential texts as a JSON array, root first), with the
// fleet's roots ({DID: base64 key}) and options: {"ok", "reason", "leaf",
// "rootDid"}.
inline std::string verify_delegated_chain(const std::string& credentials_json,
                                          const std::string& trusted_roots_json,
                                          const std::string& options_json) {
  char* err = nullptr;
  return detail::take(vouch_verify_delegated_chain(credentials_json.c_str(), trusted_roots_json.c_str(),
                                                   options_json.c_str(), &err),
                      err);
}

// The identifiers the fleet revocation check asks about (a JSON array).
inline std::string fleet_revocation_candidates(const std::string& credentials_json) {
  return detail::json_call(vouch_fleet_revocation_candidates, credentials_json);
}

// -- FROST(Ed25519) threshold signing (RFC 9591) ------------------------------

inline std::string threshold_generate_key(uint16_t min_signers, uint16_t max_signers) {
  char* err = nullptr;
  return detail::take(vouch_threshold_generate_key(min_signers, max_signers, &err), err);
}

inline std::string threshold_commit(const std::string& key_share_json) {
  return detail::json_call(vouch_threshold_commit, key_share_json);
}

inline std::string threshold_sign_share(const std::string& message_b64, const std::string& key_share_json,
                                        const std::string& nonces_b64, const std::string& commitments_json) {
  char* err = nullptr;
  return detail::take(vouch_threshold_sign_share(message_b64.c_str(), key_share_json.c_str(), nonces_b64.c_str(),
                                                 commitments_json.c_str(), &err),
                      err);
}

inline std::string threshold_aggregate(const std::string& message_b64, const std::string& commitments_json,
                                       const std::string& shares_json, const std::string& group_public_key_json) {
  char* err = nullptr;
  return detail::take(vouch_threshold_aggregate(message_b64.c_str(), commitments_json.c_str(), shares_json.c_str(),
                                                group_public_key_json.c_str(), &err),
                      err);
}

// -- Root-identity recovery (Shamir secret sharing) ---------------------------

namespace detail {
inline void check_split(int threshold, int shares) {
  if (threshold < 2 || shares < threshold || shares > 255) {
    throw VouchError("require 2 <= threshold <= shares <= 255");
  }
}
}  // namespace detail

inline std::string recovery_split_secret(const std::string& secret_b64, int threshold, int shares) {
  detail::check_split(threshold, shares);
  char* err = nullptr;
  return detail::take(vouch_recovery_split_secret(secret_b64.c_str(), static_cast<uint16_t>(threshold),
                                                  static_cast<uint16_t>(shares), &err),
                      err);
}

inline std::string recovery_combine_shares(const std::string& shares_json) {
  return detail::json_call(vouch_recovery_combine_shares, shares_json);
}

inline std::string recovery_split_identity(const std::string& seed_b64, int threshold, int shares) {
  detail::check_split(threshold, shares);
  char* err = nullptr;
  return detail::take(vouch_recovery_split_identity(seed_b64.c_str(), static_cast<uint16_t>(threshold),
                                                    static_cast<uint16_t>(shares), &err),
                      err);
}

inline std::string recovery_split_identity_keys(const std::string& identity_json, int threshold, int shares) {
  detail::check_split(threshold, shares);
  char* err = nullptr;
  return detail::take(vouch_recovery_split_identity_keys(identity_json.c_str(), static_cast<uint16_t>(threshold),
                                                         static_cast<uint16_t>(shares), &err),
                      err);
}

// Recover an identity from recovery shares (a JSON array). An empty did uses
// the DID the shares carry.
inline std::string recovery_recover_identity(const std::string& shares_json, const std::string& did) {
  char* err = nullptr;
  return detail::take(vouch_recovery_recover_identity(shares_json.c_str(), did.c_str(), &err), err);
}

// -- Post-quantum keys and the proof set -------------------------------------

// An ML-DSA-44 key pair as JSON {secret_b64, public_b64, multikey}.
inline std::string generate_mldsa44() {
  char* err = nullptr;
  return detail::take(vouch_generate_mldsa44(&err), err);
}

// Sign bytes (base64) with an ML-DSA-44 key; the signature, base64.
inline std::string mldsa44_sign(const std::string& secret_b64, const std::string& public_b64,
                                const std::string& message_b64) {
  char* err = nullptr;
  return detail::take(
      vouch_mldsa44_sign(secret_b64.c_str(), public_b64.c_str(), message_b64.c_str(), &err), err);
}

// Verify an ML-DSA-44 signature (all base64).
inline bool mldsa44_verify(const std::string& public_b64, const std::string& message_b64,
                           const std::string& signature_b64) {
  char* err = nullptr;
  return detail::take(vouch_mldsa44_verify(public_b64.c_str(), message_b64.c_str(),
                                           signature_b64.c_str(), &err),
                      err) == "true";
}

// Attach the post-quantum proof set: an eddsa-jcs-2022 proof and an
// mldsa44-jcs-2024 proof.
inline std::string sign_dual(const std::string& credential_json, const std::string& ed25519_seed_b64,
                             const std::string& mldsa_secret_b64, const std::string& mldsa_public_b64,
                             const std::string& ed25519_vm, const std::string& mldsa_vm,
                             const std::string& created) {
  char* err = nullptr;
  return detail::take(
      vouch_sign_dual(credential_json.c_str(), ed25519_seed_b64.c_str(), mldsa_secret_b64.c_str(),
                      mldsa_public_b64.c_str(), ed25519_vm.c_str(), mldsa_vm.c_str(),
                      created.c_str(), &err),
      err);
}

// Idiomatic wrappers over the robotics C ABI. Each function takes and returns
// strings (JSON or base64), turns a NULL core result into a VouchError, and
// frees the heap strings the core hands back. The wire format is unchanged; this
// only removes the manual char*/err_out/free bookkeeping from callers.
namespace robotics {

// Mint a RobotIdentityCredential from a robot seed and params JSON. Returns the
// signed credential JSON.
inline std::string mint_identity(const std::string& robot_seed_b64,
                                 const std::string& params_json) {
  char* err = nullptr;
  return detail::take(
      vouch_robotics_mint_identity(robot_seed_b64.c_str(), params_json.c_str(), &err), err);
}

// An optional C string: empty means "not given" (NULL).
inline const char* opt_cstr(const std::string& s) { return s.empty() ? nullptr : s.c_str(); }

// Verify a RobotIdentityCredential at the host clock. The public key is
// trusted for `issuer_did` (leave empty only for a did:key robot). Returns the
// credentialSubject JSON or "null".
inline std::string verify_identity(const std::string& credential_json,
                                   const std::string& public_b64,
                                   const std::string& issuer_did = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_identity(credential_json.c_str(), public_b64.c_str(),
                                                     opt_cstr(issuer_did), &err),
                      err);
}

// Build a signed physical capability scope credential. Returns the credential
// JSON.
inline std::string build_scope(const std::string& signer_seed_b64,
                               const std::string& params_json) {
  char* err = nullptr;
  return detail::take(
      vouch_robotics_build_scope(signer_seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Check a physical action against a SIGNED physical capability scope
// credential, which is verified first (bound to its issuer, `public_b64`
// trusted for `issuer_did`; for `robot_did` when given). Returns JSON {ok,
// reasons}. Its shared name is check_signed_physical_action.
inline std::string check_action(const std::string& scope_credential_json,
                                const std::string& action_json, const std::string& public_b64,
                                const std::string& issuer_did = "",
                                const std::string& robot_did = "") {
  char* err = nullptr;
  return detail::take(
      vouch_robotics_check_action(scope_credential_json.c_str(), action_json.c_str(),
                                  public_b64.c_str(), opt_cstr(issuer_did),
                                  opt_cstr(robot_did), &err),
      err);
}

// Verify a scannable robot passport URI at `now_iso`. The public key is trusted
// for `issuer_did` (leave empty only for a did:key issuer).
inline std::string verify_passport(const std::string& uri, const std::string& public_b64,
                                   const std::string& now_iso,
                                   const std::string& issuer_did = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_passport(uri.c_str(), public_b64.c_str(),
                                                     now_iso.c_str(), opt_cstr(issuer_did),
                                                     &err),
                      err);
}

// Check a set of robot credentials against a named regulatory profile. Returns
// the report JSON {profileId, regime, conforms, satisfiedCount, totalCount,
// requirements}.
inline std::string check_conformance(const std::string& credentials_json,
                                     const std::string& profile_id) {
  char* err = nullptr;
  return detail::take(
      vouch_robotics_check_conformance(credentials_json.c_str(), profile_id.c_str(), &err),
      err);
}

// Sign a point-in-time conformance attestation over a report. Returns the signed
// credential JSON.
inline std::string build_conformance_attestation(const std::string& signer_seed_b64,
                                                 const std::string& params_json) {
  char* err = nullptr;
  return detail::take(
      vouch_robotics_build_conformance_attestation(signer_seed_b64.c_str(),
                                                   params_json.c_str(), &err),
      err);
}

// Verify a conformance attestation and its bound report digest. Returns the
// credentialSubject JSON.
inline std::string verify_conformance_attestation(const std::string& credential_json,
                                                  const std::string& public_b64,
                                                  const std::string& issuer_did = "") {
  char* err = nullptr;
  return detail::take(
      vouch_robotics_verify_conformance_attestation(credential_json.c_str(), public_b64.c_str(),
                                                    opt_cstr(issuer_did), &err),
      err);
}

// Attach a hybrid post-quantum proof (Ed25519 + ML-DSA-44) to a robot
// credential. Returns the re-signed credential JSON.
inline std::string sign_pq(const std::string& credential_json,
                           const std::string& ed25519_seed_b64,
                           const std::string& mldsa_secret_b64,
                           const std::string& mldsa_public_b64,
                           const std::string& created_iso) {
  char* err = nullptr;
  return detail::take(
      vouch_robotics_sign_pq(credential_json.c_str(), ed25519_seed_b64.c_str(),
                             mldsa_secret_b64.c_str(), mldsa_public_b64.c_str(),
                             created_iso.c_str(), &err),
      err);
}

// Verify a robot credential. Pass an empty ML-DSA public key for a classical
// (Ed25519-only) credential; a non-empty value verifies the hybrid PQ proof.
inline bool verify_robot_credential(const std::string& credential_json,
                                    const std::string& ed25519_public_b64,
                                    const std::string& mldsa44_public_b64 = "",
                                    const std::string& issuer_did = "",
                                    const std::string& now_iso = "") {
  char* err = nullptr;
  std::string result = detail::take(
      vouch_robotics_verify_robot_credential(credential_json.c_str(),
                                             ed25519_public_b64.c_str(),
                                             opt_cstr(mldsa44_public_b64),
                                             opt_cstr(issuer_did),
                                             opt_cstr(now_iso), &err),
      err);
  return result == "true";
}

// Authorize an infrastructure access request offline against an operator grant.
// params_json carries {grant, request, operatorDid?, robotDid?, seenNonces?, now?}.
// Pass the operator and robot public keys (base64). Returns {ok, reasons, nonce}.
inline std::string authorize_access(const std::string& params_json,
                                    const std::string& operator_public_b64,
                                    const std::string& robot_public_b64) {
  char* err = nullptr;
  return detail::take(
      vouch_robotics_authorize_access(params_json.c_str(), operator_public_b64.c_str(),
                                      robot_public_b64.c_str(), &err),
      err);
}

// Verify a fused-sensor provenance attestation. Pass the robot public key
// (base64) and, optionally, the raw fused output as multibase to reproduce its
// hash (leave empty to skip that check). Returns the subject JSON or "null".
inline std::string verify_fused_attestation(const std::string& credential_json,
                                            const std::string& public_b64,
                                            const std::string& fused_output_mb = "",
                                            const std::string& issuer_did = "") {
  char* err = nullptr;
  return detail::take(
      vouch_robotics_verify_fused_attestation(credential_json.c_str(), public_b64.c_str(),
                                              opt_cstr(fused_output_mb),
                                              opt_cstr(issuer_did), &err),
      err);
}

// Verify a robot wear attestation. Pass the robot public key (base64). Returns
// the subject JSON or "null".
inline std::string verify_wear_attestation(const std::string& credential_json,
                                           const std::string& public_b64,
                                           const std::string& issuer_did = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_wear_attestation(
                          credential_json.c_str(), public_b64.c_str(), opt_cstr(issuer_did), &err),
                      err);
}

// Derive a physical capability scope narrowed for a wear level. params_json
// carries {scope, wearLevel}. Returns the narrowed scope JSON.
inline std::string attenuate_for_wear(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_attenuate_for_wear(params_json.c_str(), &err), err);
}

// Verify bystander-consent evidence. params_json carries {evidence, captureMb?,
// consentTokens?, bystanderKeys?, now?}. Pass the robot public key (base64).
// Returns the subject JSON or "null".
inline std::string verify_consent_evidence(const std::string& params_json,
                                           const std::string& robot_public_b64) {
  char* err = nullptr;
  return detail::take(
      vouch_robotics_verify_consent_evidence(params_json.c_str(), robot_public_b64.c_str(), &err),
      err);
}

// Verify a cross-embodiment continuity chain. params_json carries the chain and
// options. Pass the agent public key (base64). Returns the result JSON.
inline std::string verify_continuity_chain(const std::string& params_json,
                                           const std::string& agent_public_b64) {
  char* err = nullptr;
  return detail::take(
      vouch_robotics_verify_continuity_chain(params_json.c_str(), agent_public_b64.c_str(), &err),
      err);
}

// Verify a physical custody handoff chain. params_json carries the chain, the
// actor keys, and options. Returns the result JSON.
inline std::string verify_handoff_chain(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_handoff_chain(params_json.c_str(), &err), err);
}


// ---- parity: ODD, handover, validity witness, snapshot freshness, signed status ----

// Sign a black-box head. params: {robotDid, logHead, entryCount, validFrom, validUntil?}. Returns the signed credential JSON.
inline std::string build_blackbox_head(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_blackbox_head(seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Verify a black-box log against the robot's signed head. params: {head, entries, genesisPrevHash?}. Pass the robot public key (base64), its DID (empty only for a did:key robot), and the moment to check at (now_iso, RFC 3339 UTC; empty for the host clock). Returns {ok, reason}.
inline std::string verify_blackbox_head(const std::string& params_json, const std::string& public_b64,
                         const std::string& issuer_did = "", const std::string& now_iso = "") {
  char* err = nullptr;
  return detail::take(
      vouch_robotics_verify_blackbox_head(params_json.c_str(), public_b64.c_str(), opt_cstr(issuer_did),
                                          opt_cstr(now_iso), &err), err);
}

// Verify a perception log segment against its signed attestation. params: {entries, attestation, genesisPrevHash?}. now_iso is the moment to check at (RFC 3339 UTC; empty for the host clock). Returns {ok, reason}.
inline std::string verify_perception_segment(const std::string& params_json, const std::string& public_b64,
                         const std::string& issuer_did = "", const std::string& now_iso = "") {
  char* err = nullptr;
  return detail::take(
      vouch_robotics_verify_perception_segment(params_json.c_str(), public_b64.c_str(), opt_cstr(issuer_did),
                                               opt_cstr(now_iso), &err), err);
}

// Sign a custody release. params: {releaserDid, taskId, toActor, releasedAt}.
inline std::string build_release(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_release(seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Verify a lease chain root to leaf. params: {leases, publicKeys, expectedRobot, rootIssuers, now?}. Returns {ok, leaf}.
inline std::string verify_lease_chain(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_lease_chain(params_json.c_str(), &err), err);
}

// Sign an OperatingDomainCredential. params: {operatorDid, robotDid, domain, validFrom, validUntil?}.
inline std::string build_odd_credential(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_odd_credential(seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Verify an OperatingDomainCredential. params: {credential, publicKeys, robotDid?, trustedOperators?, now?}. Returns {ok, domain}.
inline std::string verify_odd_credential(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_odd_credential(params_json.c_str(), &err), err);
}

// Check observed operating parameters against a domain. params: {domain, observed}. Returns {ok, reasons}.
inline std::string check_in_domain(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_check_in_domain(params_json.c_str(), &err), err);
}

// Sign an ODDConformanceAttestation. params: {robotDid, domain, observed, intervalIndex, validFrom, validUntil?}.
inline std::string build_odd_conformance(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_odd_conformance(seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Verify an ODDConformanceAttestation against the certified domain. params: {credential, publicKeys, domain, now?}. Returns {ok, subject}.
inline std::string verify_odd_conformance(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_odd_conformance(params_json.c_str(), &err), err);
}

// Sign a HumanHandoverCredential. params: {robotDid, recipient, objectId, forceN, speedMps, scope?, validFrom, validUntil?}.
inline std::string build_human_handover(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_human_handover(seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Verify a HumanHandoverCredential. params: {credential, publicKeys, scope?, now?}. Returns {ok, subject}.
inline std::string verify_human_handover(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_human_handover(params_json.c_str(), &err), err);
}

// Sign a HandoverAcknowledgement. params: {recipientDid, handover, validFrom}.
inline std::string build_handover_ack(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_handover_ack(seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Verify a HandoverAcknowledgement. params: {credential, publicKeys, handover, now?}. Returns {ok, subject}.
inline std::string verify_handover_ack(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_handover_ack(params_json.c_str(), &err), err);
}

// Sign a PAD-120 valid-set root. params: {authorityDid, validIds, epoch, created}.
inline std::string build_validity_root(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_validity_root(seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Build a validity witness. params: {validIds, credentialId}.
inline std::string build_validity_witness(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_validity_witness(params_json.c_str(), &err), err);
}

// Verify a validity witness. params: {witness, signedRoot, publicKeys, credentialId, verifierEpoch, tier?, maxEpochGap?, seenEpoch?, now?}. Returns {ok, epoch}.
inline std::string verify_validity_witness(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_validity_witness(params_json.c_str(), &err), err);
}

// The verified bounded-staleness gate. params: {tier, credentialStatus?, snapshot?, credentialIssuer, publicKeys, now?, budgetSeconds?, clockSkewSeconds?}. Returns the verdict.
inline std::string evaluate_snapshot_freshness(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_evaluate_snapshot_freshness(params_json.c_str(), &err), err);
}

// Check a robot credential's status bit in a list. params: {credential, statusList, statusPurpose?, publicKeys?, now?}. Returns {result}; a wrong list, issuer or signature is an error. The list's signature is checked only when publicKeys is given; check_robot_credential_status always checks it.
inline std::string check_credential_status_signed(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_check_credential_status_signed(params_json.c_str(), &err), err);
}

// Verify a passport and return its summary with the verified issuer. params: {passport (object or URI), publicKeys, trustedIssuers?, now?}. Returns {ok, summary}.
inline std::string verify_passport_summary(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_passport_summary(params_json.c_str(), &err), err);
}

// Sign a SwarmMembershipCredential. params: {coordinatorDid, swarmId, robotDid, role?, validFrom, validUntil?}.
inline std::string build_swarm_membership(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_swarm_membership(seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Verify a SwarmMembershipCredential. params: {credential, publicKeys, swarmId?, coordinatorDid?, now?}. Returns {ok, subject}.
inline std::string verify_swarm_membership(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_swarm_membership(params_json.c_str(), &err), err);
}

// Sign a CollectiveActionAttestation. params: {coordinatorDid, swarmId, action, participants, validFrom, validUntil?}.
inline std::string build_collective_action(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_collective_action(seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Verify a CollectiveActionAttestation. params: {credential, publicKeys, memberships?, now?}. Returns {ok, unverified}.
inline std::string verify_collective_action(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_collective_action(params_json.c_str(), &err), err);
}

// Sign a ControlHandoffCredential. params: {robotDid, fromController, toController, mode, validFrom, validUntil?, prevHandoffId?, credentialId}.
inline std::string build_control_handoff(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_control_handoff(seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Verify a ControlHandoffCredential. params: {credential, publicKeys, robotDid?, now?}. Returns {ok, subject}.
inline std::string verify_control_handoff(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_control_handoff(params_json.c_str(), &err), err);
}

// Verify a control handoff chain. params: {handoffs, publicKeys, robotDid, originController?, now?}. Returns {ok, currentController}.
inline std::string verify_control_chain(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_control_chain(params_json.c_str(), &err), err);
}

// The controller in charge at a time. params: {handoffs, at}. Returns {controller}.
inline std::string controller_at(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_controller_at(params_json.c_str(), &err), err);
}

// Check the control timeline is continuous. params: {handoffs}. Returns {ok, gaps, overlaps}.
inline std::string check_control_continuity(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_check_control_continuity(params_json.c_str(), &err), err);
}

// Core `robotics_build_safety_evidence` over the C ABI.
inline std::string build_safety_evidence(const std::string& signer_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_safety_evidence(signer_seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_verify_safety_evidence` over the C ABI. Empty issuer_did means absent.
inline std::string verify_safety_evidence(const std::string& credential_json, const std::string& robot_public_b64, const std::string& entries_json, const std::string& issuer_did) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_safety_evidence(credential_json.c_str(), robot_public_b64.c_str(), entries_json.c_str(), opt_cstr(issuer_did), &err), err);
}

// Core `robotics_config_hash` over the C ABI.
inline std::string config_hash(const std::string& config_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_config_hash(config_json.c_str(), &err), err);
}

// Core `robotics_build_provenance` over the C ABI.
inline std::string build_provenance(const std::string& signer_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_provenance(signer_seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_verify_provenance` over the C ABI. Empty config_json, issuer_did, now_iso means absent.
inline std::string verify_provenance(const std::string& attestation_json, const std::string& public_key_b64, const std::string& config_json, const std::string& issuer_did, const std::string& now_iso) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_provenance(attestation_json.c_str(), public_key_b64.c_str(), opt_cstr(config_json), opt_cstr(issuer_did), opt_cstr(now_iso), &err), err);
}

// Core `robotics_attenuates` over the C ABI.
inline std::string attenuates(const std::string& parent_json, const std::string& child_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_attenuates(parent_json.c_str(), child_json.c_str(), &err), err);
}

// Core `robotics_build_hello` over the C ABI.
inline std::string build_hello(const std::string& signer_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_hello(signer_seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_build_accept` over the C ABI.
inline std::string build_accept(const std::string& signer_seed_b64, const std::string& hello_json, const std::string& hello_public_key_b64, const std::string& policy_json, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_accept(signer_seed_b64.c_str(), hello_json.c_str(), hello_public_key_b64.c_str(), policy_json.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_verify_accept` over the C ABI. Empty expected_nonce, policy_json, responder_did, now_iso means absent.
inline std::string verify_accept(const std::string& accept_json, const std::string& accept_public_key_b64, const std::string& hello_json, const std::string& expected_nonce, const std::string& policy_json, const std::string& responder_did, const std::string& now_iso) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_accept(accept_json.c_str(), accept_public_key_b64.c_str(), hello_json.c_str(), opt_cstr(expected_nonce), opt_cstr(policy_json), opt_cstr(responder_did), opt_cstr(now_iso), &err), err);
}

// Core `robotics_build_confirm` over the C ABI.
inline std::string build_confirm(const std::string& signer_seed_b64, const std::string& from_did, const std::string& session_json, const std::string& created) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_confirm(signer_seed_b64.c_str(), from_did.c_str(), session_json.c_str(), created.c_str(), &err), err);
}

// Core `robotics_verify_confirm` over the C ABI. Empty initiator_did, now_iso means absent.
inline std::string verify_confirm(const std::string& confirm_json, const std::string& confirm_public_key_b64, const std::string& accept_json, const std::string& initiator_did, const std::string& now_iso) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_confirm(confirm_json.c_str(), confirm_public_key_b64.c_str(), accept_json.c_str(), opt_cstr(initiator_did), opt_cstr(now_iso), &err), err);
}

// Core `robotics_genesis_prev_hash` over the C ABI.
inline std::string genesis_prev_hash() {
  char* err = nullptr;
  return detail::take(vouch_robotics_genesis_prev_hash(&err), err);
}

// Core `robotics_blackbox_append` over the C ABI.
inline std::string blackbox_append(const std::string& key_b64, uint64_t seq, const std::string& event, const std::string& payload_json, const std::string& timestamp, const std::string& prev_hash) {
  char* err = nullptr;
  return detail::take(vouch_robotics_blackbox_append(key_b64.c_str(), seq, event.c_str(), payload_json.c_str(), timestamp.c_str(), prev_hash.c_str(), &err), err);
}

// Core `robotics_blackbox_open` over the C ABI.
inline std::string blackbox_open(const std::string& entry_json, const std::string& key_b64) {
  char* err = nullptr;
  return detail::take(vouch_robotics_blackbox_open(entry_json.c_str(), key_b64.c_str(), &err), err);
}

// Core `robotics_verify_chain` over the C ABI. Empty genesis_prev_hash means absent.
inline std::string verify_chain(const std::string& entries_json, const std::string& genesis_prev_hash) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_chain(entries_json.c_str(), opt_cstr(genesis_prev_hash), &err), err);
}

// Core `robotics_build_killswitch` over the C ABI.
inline std::string build_killswitch(const std::string& authority_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_killswitch(authority_seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_verify_killswitch` over the C ABI. Empty trusted_authorities_json, issuer_did, now_iso means absent.
inline std::string verify_killswitch(const std::string& credential_json, const std::string& public_key_b64, const std::string& trusted_authorities_json, const std::string& issuer_did, const std::string& now_iso) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_killswitch(credential_json.c_str(), public_key_b64.c_str(), opt_cstr(trusted_authorities_json), opt_cstr(issuer_did), opt_cstr(now_iso), &err), err);
}

// Core `robotics_build_passport` over the C ABI.
inline std::string build_passport(const std::string& signer_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_passport(signer_seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_encode_passport` over the C ABI.
inline std::string encode_passport(const std::string& passport_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_encode_passport(passport_json.c_str(), &err), err);
}

// Core `robotics_decode_passport` over the C ABI.
inline std::string decode_passport(const std::string& uri) {
  char* err = nullptr;
  return detail::take(vouch_robotics_decode_passport(uri.c_str(), &err), err);
}

// Core `robotics_verify_passport_uri` over the C ABI. Empty issuer_did means absent.
inline std::string verify_passport_uri(const std::string& uri, const std::string& public_key_b64, const std::string& now_iso, const std::string& issuer_did) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_passport_uri(uri.c_str(), public_key_b64.c_str(), now_iso.c_str(), opt_cstr(issuer_did), &err), err);
}

// Core `robotics_motion_digest` over the C ABI.
inline std::string motion_digest(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_motion_digest(params_json.c_str(), &err), err);
}

// Core `robotics_validate_motion_digest` over the C ABI.
inline std::string validate_motion_digest(const std::string& digest_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_validate_motion_digest(digest_json.c_str(), &err), err);
}

// Core `robotics_build_heartbeat` over the C ABI.
inline std::string build_heartbeat(const std::string& robot_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_heartbeat(robot_seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_verify_heartbeat` over the C ABI. Empty issuer_did, now_iso means absent.
inline std::string verify_heartbeat(const std::string& credential_json, const std::string& robot_public_key_b64, const std::string& issuer_did, const std::string& now_iso) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_heartbeat(credential_json.c_str(), robot_public_key_b64.c_str(), opt_cstr(issuer_did), opt_cstr(now_iso), &err), err);
}

// Core `robotics_is_live` over the C ABI.
inline std::string is_live(const std::string& credential_json, const std::string& now_iso, int64_t interval_seconds, bool has_interval_seconds, int64_t grace_intervals) {
  char* err = nullptr;
  return detail::take(vouch_robotics_is_live(credential_json.c_str(), now_iso.c_str(), interval_seconds, has_interval_seconds, grace_intervals, &err), err);
}

// Core `robotics_build_status_entry` over the C ABI. Empty entry_id means absent.
inline std::string build_status_entry(const std::string& status_list_credential, int64_t status_list_index, const std::string& status_purpose, const std::string& entry_id) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_status_entry(status_list_credential.c_str(), status_list_index, status_purpose.c_str(), opt_cstr(entry_id), &err), err);
}

// Core `robotics_attach_status` over the C ABI.
inline std::string attach_status(const std::string& credential_json, const std::string& signer_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_attach_status(credential_json.c_str(), signer_seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_check_status` over the C ABI. It reads the status bit alone
// and checks NO signature on the list. check_robot_credential_status checks
// the list's signature too.
inline std::string check_status(const std::string& credential_json, const std::string& status_list_credential_json, const std::string& status_purpose) {
  char* err = nullptr;
  return detail::take(vouch_robotics_check_status(credential_json.c_str(), status_list_credential_json.c_str(), status_purpose.c_str(), &err), err);
}

// Core `robotics_safety_append` over the C ABI.
inline std::string safety_append(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_safety_append(params_json.c_str(), &err), err);
}

// Core `robotics_verify_safety_log` over the C ABI. Empty genesis_prev_hash means absent.
inline std::string verify_safety_log(const std::string& entries_json, const std::string& genesis_prev_hash) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_safety_log(entries_json.c_str(), opt_cstr(genesis_prev_hash), &err), err);
}

// Core `robotics_summarize_safety` over the C ABI. Empty head means absent.
inline std::string summarize_safety(const std::string& entries_json, const std::string& head) {
  char* err = nullptr;
  return detail::take(vouch_robotics_summarize_safety(entries_json.c_str(), opt_cstr(head), &err), err);
}

// Core `robotics_build_safety_record` over the C ABI.
inline std::string build_safety_record(const std::string& signer_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_safety_record(signer_seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_verify_safety_record` over the C ABI. Empty entries_json, issuer_did, now_iso means absent.
inline std::string verify_safety_record(const std::string& credential_json, const std::string& public_key_b64, const std::string& entries_json, const std::string& issuer_did, const std::string& now_iso) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_safety_record(credential_json.c_str(), public_key_b64.c_str(), opt_cstr(entries_json), opt_cstr(issuer_did), opt_cstr(now_iso), &err), err);
}

// Core `robotics_hash_frame` over the C ABI.
inline std::string hash_frame(const std::string& frame_b64) {
  char* err = nullptr;
  return detail::take(vouch_robotics_hash_frame(frame_b64.c_str(), &err), err);
}

// Core `robotics_perception_record` over the C ABI.
inline std::string perception_record(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_perception_record(params_json.c_str(), &err), err);
}

// Core `robotics_verify_perception_log` over the C ABI. Empty genesis_prev_hash means absent.
inline std::string verify_perception_log(const std::string& entries_json, const std::string& genesis_prev_hash) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_perception_log(entries_json.c_str(), opt_cstr(genesis_prev_hash), &err), err);
}

// Core `robotics_build_perception` over the C ABI.
inline std::string build_perception(const std::string& robot_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_perception(robot_seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_verify_perception` over the C ABI. Empty frame_mb, issuer_did, now_iso means absent.
inline std::string verify_perception(const std::string& credential_json, const std::string& public_key_b64, const std::string& frame_mb, const std::string& issuer_did, const std::string& now_iso) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_perception(credential_json.c_str(), public_key_b64.c_str(), opt_cstr(frame_mb), opt_cstr(issuer_did), opt_cstr(now_iso), &err), err);
}

// Core `robotics_build_lease` over the C ABI.
inline std::string build_lease(const std::string& signer_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_lease(signer_seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_verify_lease` over the C ABI. Empty now_iso, parent_scope_json, issuer_did means absent.
inline std::string verify_lease(const std::string& credential_json, const std::string& public_key_b64, const std::string& now_iso, const std::string& parent_scope_json, const std::string& issuer_did, const std::string& expected_robot) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_lease(credential_json.c_str(), public_key_b64.c_str(), opt_cstr(now_iso), opt_cstr(parent_scope_json), opt_cstr(issuer_did), expected_robot.c_str(), &err), err);
}

// Core `robotics_lease_permits` over the C ABI.
inline std::string lease_permits(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_lease_permits(params_json.c_str(), &err), err);
}

// Core `robotics_build_action_approval` over the C ABI.
inline std::string build_action_approval(const std::string& approver_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_action_approval(approver_seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_verify_action_authorization` over the C ABI.
inline std::string verify_action_authorization(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_action_authorization(params_json.c_str(), &err), err);
}

// Core `robotics_build_ownership_transfer` over the C ABI.
inline std::string build_ownership_transfer(const std::string& current_owner_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_ownership_transfer(current_owner_seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_verify_ownership_transfer` over the C ABI. Empty issuer_did, robot_did, now_iso means absent.
inline std::string verify_ownership_transfer(const std::string& credential_json, const std::string& public_key_b64, const std::string& issuer_did, const std::string& robot_did, const std::string& now_iso) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_ownership_transfer(credential_json.c_str(), public_key_b64.c_str(), opt_cstr(issuer_did), opt_cstr(robot_did), opt_cstr(now_iso), &err), err);
}

// Core `robotics_verify_custody_chain` over the C ABI.
inline std::string verify_custody_chain(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_custody_chain(params_json.c_str(), &err), err);
}

// Core `robotics_build_key_rotation` over the C ABI.
inline std::string build_key_rotation(const std::string& old_key_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_key_rotation(old_key_seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_verify_key_rotation` over the C ABI. Empty robot_did, now_iso means absent.
inline std::string verify_key_rotation(const std::string& credential_json, const std::string& old_public_key_b64, const std::string& robot_did, const std::string& now_iso) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_key_rotation(credential_json.c_str(), old_public_key_b64.c_str(), opt_cstr(robot_did), opt_cstr(now_iso), &err), err);
}

// Core `robotics_verify_key_history` over the C ABI.
inline std::string verify_key_history(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_key_history(params_json.c_str(), &err), err);
}

// Core `robotics_build_decommission` over the C ABI.
inline std::string build_decommission(const std::string& signer_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_decommission(signer_seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_verify_decommission` over the C ABI. Empty trusted_authorities_json, issuer_did, now_iso means absent.
inline std::string verify_decommission(const std::string& credential_json, const std::string& public_key_b64, const std::string& trusted_authorities_json, const std::string& issuer_did, const std::string& now_iso) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_decommission(credential_json.c_str(), public_key_b64.c_str(), opt_cstr(trusted_authorities_json), opt_cstr(issuer_did), opt_cstr(now_iso), &err), err);
}

// Core `robotics_report_digest` over the C ABI.
inline std::string report_digest(const std::string& report_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_report_digest(report_json.c_str(), &err), err);
}

// Core `robotics_is_pq` over the C ABI.
inline std::string is_pq(const std::string& credential_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_is_pq(credential_json.c_str(), &err), err);
}

// Core `robotics_verify_pq` over the C ABI.
inline std::string verify_pq(const std::string& credential_json, const std::string& ed25519_public_b64, const std::string& mldsa44_public_b64) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_pq(credential_json.c_str(), ed25519_public_b64.c_str(), mldsa44_public_b64.c_str(), &err), err);
}

// Core `robotics_migrate_to_pq` over the C ABI.
inline std::string migrate_to_pq(const std::string& credential_json, const std::string& ed25519_seed_b64, const std::string& mldsa_secret_b64, const std::string& mldsa_public_b64, const std::string& created) {
  char* err = nullptr;
  return detail::take(vouch_robotics_migrate_to_pq(credential_json.c_str(), ed25519_seed_b64.c_str(), mldsa_secret_b64.c_str(), mldsa_public_b64.c_str(), created.c_str(), &err), err);
}

// Core `robotics_build_embodiment` over the C ABI.
inline std::string build_embodiment(const std::string& agent_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_embodiment(agent_seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_verify_embodiment` over the C ABI. Empty issuer_did, now_iso means absent.
inline std::string verify_embodiment(const std::string& credential_json, const std::string& agent_public_key_b64, const std::string& issuer_did, const std::string& now_iso) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_embodiment(credential_json.c_str(), agent_public_key_b64.c_str(), opt_cstr(issuer_did), opt_cstr(now_iso), &err), err);
}

// Core `robotics_check_no_fork` over the C ABI.
inline std::string check_no_fork(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_check_no_fork(params_json.c_str(), &err), err);
}

// Any robotics facade by name (`vouch_robotics_call`), for example the segment
// entry points verify_log_segment, finish_log_segments, finish_log_segments_head
// and check_no_fork_segment. The request holds the facade's arguments in camelCase.
inline std::string call(const std::string& name, const std::string& request_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_call(name.c_str(), request_json.c_str(), &err), err);
}

// `call` with the host's limits for the log and history facades (0 keeps the
// default of 64 MiB and 1,000,000 items; refused above 1 GiB and 50,000,000).
inline std::string call_limited(const std::string& name, const std::string& request_json,
                                uint64_t max_input_bytes, uint64_t max_items) {
  char* err = nullptr;
  return detail::take(vouch_robotics_call_limited(name.c_str(), request_json.c_str(),
                                                  max_input_bytes, max_items, &err), err);
}

// Core `robotics_build_handoff` over the C ABI.
inline std::string build_handoff(const std::string& receiver_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_handoff(receiver_seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_verify_handoff` over the C ABI. Empty issuer_did, now_iso means absent.
inline std::string verify_handoff(const std::string& credential_json, const std::string& receiver_public_key_b64, const std::string& issuer_did, const std::string& now_iso) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_handoff(credential_json.c_str(), receiver_public_key_b64.c_str(), opt_cstr(issuer_did), opt_cstr(now_iso), &err), err);
}

// Core `robotics_holder_at` over the C ABI.
inline std::string holder_at(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_holder_at(params_json.c_str(), &err), err);
}

// Core `robotics_locate_condition_change` over the C ABI.
inline std::string locate_condition_change(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_locate_condition_change(params_json.c_str(), &err), err);
}

// Core `robotics_build_access_grant` over the C ABI.
inline std::string build_access_grant(const std::string& operator_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_access_grant(operator_seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_verify_access_grant` over the C ABI.
inline std::string verify_access_grant(const std::string& credential_json, const std::string& operator_public_key_b64) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_access_grant(credential_json.c_str(), operator_public_key_b64.c_str(), &err), err);
}

// Core `robotics_build_access_request` over the C ABI.
inline std::string build_access_request(const std::string& robot_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_access_request(robot_seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_attenuates_grant` over the C ABI.
inline std::string attenuates_grant(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_attenuates_grant(params_json.c_str(), &err), err);
}

// Core `robotics_fusion_inputs_digest` over the C ABI.
inline std::string fusion_inputs_digest(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_fusion_inputs_digest(params_json.c_str(), &err), err);
}

// Core `robotics_hash_fused_output` over the C ABI.
inline std::string hash_fused_output(const std::string& output_b64) {
  char* err = nullptr;
  return detail::take(vouch_robotics_hash_fused_output(output_b64.c_str(), &err), err);
}

// Core `robotics_build_fused_attestation` over the C ABI.
inline std::string build_fused_attestation(const std::string& robot_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_fused_attestation(robot_seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_verify_fusion_inputs` over the C ABI.
inline std::string verify_fusion_inputs(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_fusion_inputs(params_json.c_str(), &err), err);
}

// Core `robotics_build_wear_attestation` over the C ABI.
inline std::string build_wear_attestation(const std::string& robot_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_wear_attestation(robot_seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_verify_wear_chain` over the C ABI.
inline std::string verify_wear_chain(const std::string& params_json, const std::string& public_key_b64) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_wear_chain(params_json.c_str(), public_key_b64.c_str(), &err), err);
}

// Core `robotics_hash_capture` over the C ABI.
inline std::string hash_capture(const std::string& capture_b64) {
  char* err = nullptr;
  return detail::take(vouch_robotics_hash_capture(capture_b64.c_str(), &err), err);
}

// Core `robotics_build_consent_token` over the C ABI.
inline std::string build_consent_token(const std::string& bystander_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_consent_token(bystander_seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_verify_consent_token` over the C ABI.
inline std::string verify_consent_token(const std::string& params_json, const std::string& bystander_public_key_b64) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_consent_token(params_json.c_str(), bystander_public_key_b64.c_str(), &err), err);
}

// Core `robotics_build_consent_evidence` over the C ABI.
inline std::string build_consent_evidence(const std::string& robot_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_consent_evidence(robot_seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_verify_passport_json` over the C ABI. Empty issuer_did means absent.
inline std::string verify_passport_json(const std::string& passport_json, const std::string& public_key_b64, const std::string& now_iso, const std::string& issuer_did) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_passport_json(passport_json.c_str(), public_key_b64.c_str(), now_iso.c_str(), opt_cstr(issuer_did), &err), err);
}

// Core `robotics_build_revocation_accumulator_root` over the C ABI.
inline std::string build_revocation_accumulator_root(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_revocation_accumulator_root(seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_build_conditional_revocation` over the C ABI.
inline std::string build_conditional_revocation(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_conditional_revocation(seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_build_revocation_renewal` over the C ABI.
inline std::string build_revocation_renewal(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_revocation_renewal(seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_bind_credential_to_bundle` over the C ABI.
inline std::string bind_credential_to_bundle(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_bind_credential_to_bundle(seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_build_custody_transfer` over the C ABI.
inline std::string build_custody_transfer(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_custody_transfer(seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_build_time_quality_attestation` over the C ABI.
inline std::string build_time_quality_attestation(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_time_quality_attestation(seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_build_autonomy_schedule` over the C ABI.
inline std::string build_autonomy_schedule(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_autonomy_schedule(seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_build_integrity_risk_attestation` over the C ABI.
inline std::string build_integrity_risk_attestation(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_integrity_risk_attestation(seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_build_freshness_token` over the C ABI.
inline std::string build_freshness_token(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_freshness_token(seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_build_geoscoped_grant` over the C ABI.
inline std::string build_geoscoped_grant(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_geoscoped_grant(seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_build_range_observation` over the C ABI.
inline std::string build_range_observation(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_range_observation(seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_build_proof_of_location` over the C ABI.
inline std::string build_proof_of_location(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_proof_of_location(seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_build_beam_presence` over the C ABI.
inline std::string build_beam_presence(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_beam_presence(seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_build_perception_claim` over the C ABI.
inline std::string build_perception_claim(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_perception_claim(seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_build_interaction_attestation` over the C ABI.
inline std::string build_interaction_attestation(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_interaction_attestation(seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_build_presence_attestation` over the C ABI.
inline std::string build_presence_attestation(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_presence_attestation(seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_build_distress_attestation` over the C ABI.
inline std::string build_distress_attestation(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_distress_attestation(seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_build_trust_state_update` over the C ABI.
inline std::string build_trust_state_update(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_trust_state_update(seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_build_key_continuity_predelegation` over the C ABI.
inline std::string build_key_continuity_predelegation(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_key_continuity_predelegation(seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_build_continuity_approval` over the C ABI.
inline std::string build_continuity_approval(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_continuity_approval(seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_build_robot_identity` over the C ABI.
inline std::string build_robot_identity(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_robot_identity(seed_b64.c_str(), params_json.c_str(), &err), err);
}

// Core `robotics_sparse_merkle_root` over the C ABI.
inline std::string sparse_merkle_root(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_sparse_merkle_root(params_json.c_str(), &err), err);
}

// Core `robotics_build_non_revocation_proof` over the C ABI.
inline std::string build_non_revocation_proof(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_non_revocation_proof(params_json.c_str(), &err), err);
}

// Core `robotics_verify_non_revocation_proof` over the C ABI.
inline std::string verify_non_revocation_proof(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_non_revocation_proof(params_json.c_str(), &err), err);
}

// Core `robotics_verify_conditional_revocation` over the C ABI.
inline std::string verify_conditional_revocation(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_conditional_revocation(params_json.c_str(), &err), err);
}

// Core `robotics_conditional_revocation_active` over the C ABI.
inline std::string conditional_revocation_active(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_conditional_revocation_active(params_json.c_str(), &err), err);
}

// Core `robotics_verify_non_revocation` over the C ABI.
inline std::string verify_non_revocation(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_non_revocation(params_json.c_str(), &err), err);
}

// Core `robotics_verify_bundle_trust` over the C ABI.
inline std::string verify_bundle_trust(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_bundle_trust(params_json.c_str(), &err), err);
}

// Core `robotics_verify_custody_transfer` over the C ABI.
inline std::string verify_custody_transfer(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_custody_transfer(params_json.c_str(), &err), err);
}

// Core `robotics_custody_chain_ok` over the C ABI.
inline std::string custody_chain_ok(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_custody_chain_ok(params_json.c_str(), &err), err);
}

// Core `robotics_verify_time_quality_attestation` over the C ABI.
inline std::string verify_time_quality_attestation(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_time_quality_attestation(params_json.c_str(), &err), err);
}

// Core `robotics_time_quality_permits` over the C ABI.
inline std::string time_quality_permits(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_time_quality_permits(params_json.c_str(), &err), err);
}

// Core `robotics_schedule_problem` over the C ABI.
inline std::string schedule_problem(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_schedule_problem(params_json.c_str(), &err), err);
}

// Core `robotics_verify_autonomy_schedule` over the C ABI.
inline std::string verify_autonomy_schedule(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_autonomy_schedule(params_json.c_str(), &err), err);
}

// Core `robotics_select_envelope` over the C ABI.
inline std::string select_envelope(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_select_envelope(params_json.c_str(), &err), err);
}

// Core `robotics_autonomy_permits` over the C ABI.
inline std::string autonomy_permits(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_autonomy_permits(params_json.c_str(), &err), err);
}

// Core `robotics_integrity_attestation_hash` over the C ABI.
inline std::string integrity_attestation_hash(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_integrity_attestation_hash(params_json.c_str(), &err), err);
}

// Core `robotics_verify_integrity_risk_attestation` over the C ABI.
inline std::string verify_integrity_risk_attestation(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_integrity_risk_attestation(params_json.c_str(), &err), err);
}

// Core `robotics_verify_integrity_chain` over the C ABI.
inline std::string verify_integrity_chain(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_integrity_chain(params_json.c_str(), &err), err);
}

// Core `robotics_integrity_authority_level` over the C ABI.
inline std::string integrity_authority_level(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_integrity_authority_level(params_json.c_str(), &err), err);
}

// Core `robotics_verify_freshness_token` over the C ABI.
inline std::string verify_freshness_token(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_freshness_token(params_json.c_str(), &err), err);
}

// Core `robotics_epoch_gap_budget` over the C ABI.
inline std::string epoch_gap_budget(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_epoch_gap_budget(params_json.c_str(), &err), err);
}

// Core `robotics_epoch_acceptable` over the C ABI.
inline std::string epoch_acceptable(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_epoch_acceptable(params_json.c_str(), &err), err);
}

// Core `robotics_nonce_acceptable` over the C ABI.
inline std::string nonce_acceptable(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_nonce_acceptable(params_json.c_str(), &err), err);
}

// Core `robotics_decay_weight` over the C ABI.
inline std::string decay_weight(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_decay_weight(params_json.c_str(), &err), err);
}

// Core `robotics_decay_permits` over the C ABI.
inline std::string decay_permits(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_decay_permits(params_json.c_str(), &err), err);
}

// Core `robotics_region_contains` over the C ABI.
inline std::string region_contains(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_region_contains(params_json.c_str(), &err), err);
}

// Core `robotics_region_attenuates` over the C ABI.
inline std::string region_attenuates(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_region_attenuates(params_json.c_str(), &err), err);
}

// Core `robotics_verify_geoscoped_grant` over the C ABI.
inline std::string verify_geoscoped_grant(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_geoscoped_grant(params_json.c_str(), &err), err);
}

// Core `robotics_geoscope_permits` over the C ABI.
inline std::string geoscope_permits(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_geoscope_permits(params_json.c_str(), &err), err);
}

// Core `robotics_verify_range_observation` over the C ABI.
inline std::string verify_range_observation(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_range_observation(params_json.c_str(), &err), err);
}

// Core `robotics_count_consistent` over the C ABI.
inline std::string count_consistent(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_count_consistent(params_json.c_str(), &err), err);
}

// Core `robotics_location_confirmed` over the C ABI.
inline std::string location_confirmed(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_location_confirmed(params_json.c_str(), &err), err);
}

// Core `robotics_kinematically_reachable` over the C ABI.
inline std::string kinematically_reachable(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_kinematically_reachable(params_json.c_str(), &err), err);
}

// Core `robotics_within_beam` over the C ABI.
inline std::string within_beam(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_within_beam(params_json.c_str(), &err), err);
}

// Core `robotics_verify_beam_presence` over the C ABI.
inline std::string verify_beam_presence(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_beam_presence(params_json.c_str(), &err), err);
}

// Core `robotics_propagate_two_body` over the C ABI.
inline std::string propagate_two_body(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_propagate_two_body(params_json.c_str(), &err), err);
}

// Core `robotics_reachable_two_body` over the C ABI.
inline std::string reachable_two_body(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_reachable_two_body(params_json.c_str(), &err), err);
}

// Core `robotics_verify_perception_claim` over the C ABI.
inline std::string verify_perception_claim(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_perception_claim(params_json.c_str(), &err), err);
}

// Core `robotics_cross_check_perception` over the C ABI.
inline std::string cross_check_perception(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_cross_check_perception(params_json.c_str(), &err), err);
}

// Core `robotics_verify_interaction_attestation` over the C ABI.
inline std::string verify_interaction_attestation(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_interaction_attestation(params_json.c_str(), &err), err);
}

// Core `robotics_node_standing` over the C ABI.
inline std::string node_standing(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_node_standing(params_json.c_str(), &err), err);
}

// Core `robotics_expected_range_m` over the C ABI.
inline std::string expected_range_m(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_expected_range_m(params_json.c_str(), &err), err);
}

// Core `robotics_radial_velocity_mps` over the C ABI.
inline std::string radial_velocity_mps(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_radial_velocity_mps(params_json.c_str(), &err), err);
}

// Core `robotics_expected_doppler_hz` over the C ABI.
inline std::string expected_doppler_hz(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_expected_doppler_hz(params_json.c_str(), &err), err);
}

// Core `robotics_check_presence` over the C ABI.
inline std::string check_presence(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_check_presence(params_json.c_str(), &err), err);
}

// Core `robotics_verify_presence_attestation` over the C ABI.
inline std::string verify_presence_attestation(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_presence_attestation(params_json.c_str(), &err), err);
}

// Core `robotics_provenance_attestation_id` over the C ABI.
inline std::string provenance_attestation_id(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_provenance_attestation_id(params_json.c_str(), &err), err);
}

// Core `robotics_verify_provenance_chain` over the C ABI.
inline std::string verify_provenance_chain(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_provenance_chain(params_json.c_str(), &err), err);
}

// Core `robotics_verify_distress_attestation` over the C ABI.
inline std::string verify_distress_attestation(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_distress_attestation(params_json.c_str(), &err), err);
}

// Core `robotics_is_quarantined` over the C ABI.
inline std::string is_quarantined(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_is_quarantined(params_json.c_str(), &err), err);
}

// Core `robotics_verify_trust_state_update` over the C ABI.
inline std::string verify_trust_state_update(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_trust_state_update(params_json.c_str(), &err), err);
}

// Core `robotics_accept_trust_state_update` over the C ABI.
inline std::string accept_trust_state_update(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_accept_trust_state_update(params_json.c_str(), &err), err);
}

// Core `robotics_verify_key_continuity` over the C ABI.
inline std::string verify_key_continuity(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_key_continuity(params_json.c_str(), &err), err);
}

// Core `robotics_preserves_or_narrows` over the C ABI.
inline std::string preserves_or_narrows(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_preserves_or_narrows(params_json.c_str(), &err), err);
}

// Core `robotics_verify_robot_identity_chain` over the C ABI.
inline std::string verify_robot_identity_chain(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_robot_identity_chain(params_json.c_str(), &err), err);
}

// Core `robotics_verify_chain_against_head` over the C ABI.
inline std::string verify_chain_against_head(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_chain_against_head(params_json.c_str(), &err), err);
}

// Core `robotics_validate_safety_summary` over the C ABI.
inline std::string validate_safety_summary(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_validate_safety_summary(params_json.c_str(), &err), err);
}

// ---- shared names ----------------------------------------------------------
//
// Python, TypeScript and Go use these longer names. Each one calls the
// function named beside it, so both names give the same answer.

// Helpers for the few calls below that build one request from several parts.
// They are not part of the API.
namespace internal {

// A JSON object from the caller, read by the core's own JSON reader before it
// goes into a request: exactly one object, no key named twice, no zero byte.
// So one part can never close the request early and add members of its own.
inline const std::string& object_part(const std::string& text, const char* name) {
  if (text.find('\0') != std::string::npos) {
    throw VouchError(std::string(name) + " must not hold a zero byte");
  }
  try {
    check_json_no_duplicates(text);
  } catch (const VouchError& e) {
    throw VouchError(std::string(name) + " is not valid JSON: " + e.what());
  }
  size_t first = text.find_first_not_of(" \t\r\n");
  if (first == std::string::npos || text[first] != '{') {
    throw VouchError(std::string(name) + " must be a JSON object");
  }
  return text;
}

// A JSON string holding v.
inline std::string string_part(const std::string& v) {
  return "\"" + detail::json_escape(v) + "\"";
}

// Fills a request that held a seed with zero bytes when it goes out of scope.
struct WipeOnExit {
  std::string& text;
  ~WipeOnExit() { std::fill(text.begin(), text.end(), '\0'); }
};

}  // namespace internal

// mint_identity: the robot signs its own identity credential.
inline std::string mint_robot_identity(const std::string& robot_seed_b64,
                                       const std::string& params_json) {
  return mint_identity(robot_seed_b64, params_json);
}

// verify_identity.
inline std::string verify_robot_identity(const std::string& credential_json,
                                         const std::string& public_b64,
                                         const std::string& issuer_did = "") {
  return verify_identity(credential_json, public_b64, issuer_did);
}

// build_robot_identity: a maker signs a credential about a robot.
inline std::string build_robot_identity_credential(const std::string& seed_b64,
                                                   const std::string& params_json) {
  return build_robot_identity(seed_b64, params_json);
}

// build_heartbeat.
inline std::string build_robot_heartbeat(const std::string& robot_seed_b64,
                                         const std::string& params_json) {
  return build_heartbeat(robot_seed_b64, params_json);
}

// verify_heartbeat.
inline std::string verify_robot_heartbeat(const std::string& credential_json,
                                          const std::string& robot_public_key_b64,
                                          const std::string& issuer_did,
                                          const std::string& now_iso) {
  return verify_heartbeat(credential_json, robot_public_key_b64, issuer_did, now_iso);
}

// build_killswitch.
inline std::string build_killswitch_credential(const std::string& authority_seed_b64,
                                               const std::string& params_json) {
  return build_killswitch(authority_seed_b64, params_json);
}

// verify_killswitch.
inline std::string verify_killswitch_credential(const std::string& credential_json,
                                                const std::string& public_key_b64,
                                                const std::string& trusted_authorities_json,
                                                const std::string& issuer_did,
                                                const std::string& now_iso) {
  return verify_killswitch(credential_json, public_key_b64, trusted_authorities_json, issuer_did,
                           now_iso);
}

// build_lease.
inline std::string build_delegation_lease(const std::string& signer_seed_b64,
                                          const std::string& params_json) {
  return build_lease(signer_seed_b64, params_json);
}

// verify_lease.
inline std::string verify_delegation_lease(const std::string& credential_json,
                                           const std::string& public_key_b64,
                                           const std::string& now_iso,
                                           const std::string& parent_scope_json,
                                           const std::string& issuer_did,
                                           const std::string& expected_robot) {
  return verify_lease(credential_json, public_key_b64, now_iso, parent_scope_json, issuer_did,
                      expected_robot);
}

// build_perception.
inline std::string build_perception_attestation(const std::string& robot_seed_b64,
                                                const std::string& params_json) {
  return build_perception(robot_seed_b64, params_json);
}

// verify_perception.
inline std::string verify_perception_attestation(const std::string& credential_json,
                                                 const std::string& public_key_b64,
                                                 const std::string& frame_mb,
                                                 const std::string& issuer_did,
                                                 const std::string& now_iso) {
  return verify_perception(credential_json, public_key_b64, frame_mb, issuer_did, now_iso);
}

// build_provenance.
inline std::string build_provenance_attestation(const std::string& signer_seed_b64,
                                                const std::string& params_json) {
  return build_provenance(signer_seed_b64, params_json);
}

// verify_provenance.
inline std::string verify_provenance_attestation(const std::string& attestation_json,
                                                 const std::string& public_key_b64,
                                                 const std::string& config_json,
                                                 const std::string& issuer_did,
                                                 const std::string& now_iso) {
  return verify_provenance(attestation_json, public_key_b64, config_json, issuer_did, now_iso);
}

// build_scope.
inline std::string build_physical_scope_credential(const std::string& signer_seed_b64,
                                                   const std::string& params_json) {
  return build_scope(signer_seed_b64, params_json);
}

// check_action: the scope credential's signature is checked first.
inline std::string check_signed_physical_action(const std::string& scope_credential_json,
                                                const std::string& action_json,
                                                const std::string& public_b64,
                                                const std::string& issuer_did = "",
                                                const std::string& robot_did = "") {
  return check_action(scope_credential_json, action_json, public_b64, issuer_did, robot_did);
}

// Check a physical action against a physical scope object you verified
// yourself. This checks NO signature: at a trust boundary use
// check_signed_physical_action, which verifies the scope credential first.
// scope_json is the physicalScope object (maxForceN, maxSpeedMps,
// maxSpeedNearHumansMps, allowedZones, shiftWindows). action_json may hold
// forceN, speedMps, nearHumans, zone and timeHm. Returns JSON {ok, reasons}.
inline std::string check_physical_action(const std::string& scope_json,
                                         const std::string& action_json) {
  const std::string request = "{\"scope\":" + internal::object_part(scope_json, "scope_json") +
                              ",\"action\":" + internal::object_part(action_json, "action_json") +
                              "}";
  return call("check_physical_action_scope", request);
}

// attach_status. The credential comes first, then the seed, as in attach_status.
inline std::string attach_credential_status(const std::string& credential_json,
                                            const std::string& signer_seed_b64,
                                            const std::string& params_json) {
  return attach_status(credential_json, signer_seed_b64, params_json);
}

// build_status_entry.
inline std::string build_status_list_entry(const std::string& status_list_credential,
                                           int64_t status_list_index,
                                           const std::string& status_purpose,
                                           const std::string& entry_id) {
  return build_status_entry(status_list_credential, status_list_index, status_purpose, entry_id);
}

// Is the robot credential's status bit set in this status list (for example,
// revoked)? The list's own signature is always checked: public_keys_json maps
// the list issuer's DID to its Ed25519 key in base64url, as
// {"did:web:fleet.example.com": "..."}. The list must be one the credential
// names and come from the credential's issuer. Any of these that fails, and a
// signature that does not verify, throws VouchError. False means the bit is
// clear, or the credential has no entry for that purpose. now_iso is the
// moment to check the list's proof at (RFC 3339 UTC); empty is the host clock.
// check_status reads the bit alone and checks no signature.
inline bool check_robot_credential_status(const std::string& credential_json,
                                          const std::string& status_list_credential_json,
                                          const std::string& public_keys_json,
                                          const std::string& status_purpose = "revocation",
                                          const std::string& now_iso = "") {
  if (status_purpose.empty()) {
    throw VouchError("status_purpose must not be empty");
  }
  std::string params =
      "{\"credential\":" + internal::object_part(credential_json, "credential_json") +
      ",\"statusList\":" +
      internal::object_part(status_list_credential_json, "status_list_credential_json") +
      ",\"publicKeys\":" + internal::object_part(public_keys_json, "public_keys_json") +
      ",\"statusPurpose\":" + internal::string_part(status_purpose);
  if (!now_iso.empty()) params += ",\"now\":" + internal::string_part(now_iso);
  params += "}";
  const std::string answer = check_credential_status_signed(params);
  if (answer == "{\"result\":true}") return true;
  if (answer == "{\"result\":false}") return false;
  throw VouchError("the core gave an answer that is not a status result");
}

// verify_chain: the black-box log's hash chain.
inline std::string verify_blackbox_chain(const std::string& entries_json,
                                         const std::string& genesis_prev_hash) {
  return verify_chain(entries_json, genesis_prev_hash);
}

// summarize_safety.
inline std::string summarize_entries(const std::string& entries_json, const std::string& head) {
  return summarize_safety(entries_json, head);
}

// blackbox_append.
inline std::string blackbox_append_entry(const std::string& key_b64, uint64_t seq,
                                         const std::string& event,
                                         const std::string& payload_json,
                                         const std::string& timestamp,
                                         const std::string& prev_hash) {
  return blackbox_append(key_b64, seq, event, payload_json, timestamp, prev_hash);
}

// blackbox_open.
inline std::string blackbox_open_entry(const std::string& entry_json, const std::string& key_b64) {
  return blackbox_open(entry_json, key_b64);
}

// safety_append.
inline std::string safety_append_entry(const std::string& params_json) {
  return safety_append(params_json);
}

// perception_record.
inline std::string perception_record_entry(const std::string& params_json) {
  return perception_record(params_json);
}

// verify_custody_chain: who owns the robot, sale by sale.
inline std::string verify_ownership_chain(const std::string& params_json) {
  return verify_custody_chain(params_json);
}

// The robot signs who owns it now and which sale it follows (a
// RobotCustodyHead). The robot signs one when it accepts a sale, and again when
// a verifier asks: pass the verifier's challenge so the answer cannot be
// replayed. params: {robotDid, owner, headTransferId?, challenge?,
// attestedAt?}; attestedAt is the host clock when left out. Returns the signed
// credential JSON.
inline std::string build_custody_head(const std::string& robot_seed_b64,
                                      const std::string& params_json) {
  const std::string& params = internal::object_part(params_json, "params_json");
  // A base64 seed needs no escaping; anything else is refused before it is
  // copied into the request.
  if (robot_seed_b64.find_first_not_of(
          "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=") !=
      std::string::npos) {
    throw VouchError("robot_seed_b64 must be standard base64");
  }
  std::string request;
  internal::WipeOnExit wipe{request};
  request.reserve(32 + robot_seed_b64.size() + params.size());
  request += "{\"robotSeed\":\"";
  request += robot_seed_b64;
  request += "\",\"params\":";
  request += params;
  request += "}";
  return call("build_custody_head", request);
}

// build_custody_head.
inline std::string build_ownership_head(const std::string& robot_seed_b64,
                                        const std::string& params_json) {
  return build_custody_head(robot_seed_b64, params_json);
}

// build_custody_transfer: a relay takes a data bundle in its care.
inline std::string build_bundle_custody_transfer(const std::string& seed_b64,
                                                 const std::string& params_json) {
  return build_custody_transfer(seed_b64, params_json);
}

// verify_custody_transfer.
inline std::string verify_bundle_custody_transfer(const std::string& params_json) {
  return verify_custody_transfer(params_json);
}

// custody_chain_ok.
inline std::string bundle_custody_chain_ok(const std::string& params_json) {
  return custody_chain_ok(params_json);
}

// sign_pq: adds an Ed25519 and an ML-DSA-44 proof to a finished robot
// credential.
inline std::string sign_robot_post_quantum(const std::string& credential_json,
                                           const std::string& ed25519_seed_b64,
                                           const std::string& mldsa_secret_b64,
                                           const std::string& mldsa_public_b64,
                                           const std::string& created_iso) {
  return sign_pq(credential_json, ed25519_seed_b64, mldsa_secret_b64, mldsa_public_b64,
                 created_iso);
}

// verify_pq.
inline std::string verify_robot_post_quantum(const std::string& credential_json,
                                             const std::string& ed25519_public_b64,
                                             const std::string& mldsa44_public_b64) {
  return verify_pq(credential_json, ed25519_public_b64, mldsa44_public_b64);
}

// is_pq.
inline std::string is_post_quantum(const std::string& credential_json) {
  return is_pq(credential_json);
}

// migrate_to_pq.
inline std::string migrate_to_post_quantum(const std::string& credential_json,
                                           const std::string& ed25519_seed_b64,
                                           const std::string& mldsa_secret_b64,
                                           const std::string& mldsa_public_b64,
                                           const std::string& created) {
  return migrate_to_pq(credential_json, ed25519_seed_b64, mldsa_secret_b64, mldsa_public_b64,
                       created);
}

}  // namespace robotics

}  // namespace vouch

#endif  // VOUCH_HPP
