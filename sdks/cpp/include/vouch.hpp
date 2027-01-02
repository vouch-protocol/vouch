// Vouch Protocol C++ ergonomic layer (header-only).
//
// Mirrors the AgentIdentity helper in the Python and
// TypeScript SDKs over the C ABI in
// vouch_core.h: one object that holds an identity and signs and verifies, so
// callers do not build credential JSON or pass seeds and public keys by hand.
// The credential body is built in-language, the same way the other SDKs build
// it, and the crypto goes through the core. The wire format is unchanged.
//
//   vouch::AgentIdentity agent = vouch::AgentIdentity::create("agent.example");
//   std::string signed_cred = agent.sign("read", "did:web:files", "https://files/x");
//   bool ok = agent.verify(signed_cred);

#ifndef VOUCH_HPP
#define VOUCH_HPP

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <ctime>
#include <functional>
#include <limits>
#include <locale>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "vouch_core.h"
#include "vouch_json.hpp"

namespace vouch {

namespace detail {

// Every text goes to the core through here. The core reads text up to its
// first zero character, so for text that holds one this gives nullptr, and
// the core never reads only part of a text. It never throws, so VouchError
// can use it too; everywhere else, cstr below turns nullptr into a VouchError.
// Never pass what it gives to the core: there nullptr means "not given".
// test_agent.cpp allows it inside cstr only.
inline const char* text_or_null(const std::string& text) noexcept {
  return text.find('\0') == std::string::npos ? text.c_str() : nullptr;
}

// Defined below VouchError, which it throws.
const char* cstr(const std::string& text);

}  // namespace detail

class VouchError : public std::runtime_error {
 public:
  explicit VouchError(const std::string& msg) : std::runtime_error(msg) {
    // One lookup in the core's help table. The text is fixed and never repeats
    // what the caller sent. The message itself is unchanged.
    // The core reads text up to a zero byte. A message holding one gets no
    // help, as in every other language, so a cut-off prefix is never looked up.
    if (msg.find('\0') != std::string::npos) return;
    // A message with no row of its own still gets a next step.
    const char* found = vouch_help_for(detail::cstr(msg), nullptr);
    if (found == nullptr) found = vouch_help_for("the call was refused", nullptr);
    if (found != nullptr) {
      help_ = found;
      has_help_ = true;
    }
    if (const char* found = vouch_code_for(detail::cstr(msg), nullptr)) code_ = found;
  }
  // What to do next, in one or two plain sentences: a general line when the
  // message has no help of its own. Empty only when it holds a zero byte.
  const std::string& help() const noexcept { return help_; }
  bool has_help() const noexcept { return has_help_; }
  // One fixed word when a chain of grants was refused or a credential was
  // already used, such as "scope_exceeds_parent", spelled the same in every
  // language. Empty when there is none.
  const std::string& code() const noexcept { return code_; }
  bool has_code() const noexcept { return !code_.empty(); }

 private:
  std::string help_;
  bool has_help_ = false;
  std::string code_;
};

// A server answered, and what it sent is no DID document or log. The safe
// fetches throw it. A guard refuses it, whatever keys are pinned: it is not a
// fetch that failed.
class UnusableAnswer : public VouchError {
 public:
  using VouchError::VouchError;
};

// Help for a refusal reason (and its detail) from the core's table. Returns an
// empty string when there is none.
inline std::string help_for(const std::string& reason, const std::string& detail = std::string()) {
  if (reason.find('\0') != std::string::npos || detail.find('\0') != std::string::npos) {
    return std::string();
  }
  const char* found = vouch_help_for(detail::cstr(reason), detail.empty() ? nullptr : detail::cstr(detail));
  return found != nullptr ? std::string(found) : std::string();
}

// The fixed code for a refusal reason (and its detail), such as
// "scope_exceeds_parent" or "nonce_replay": one word, spelled the same in every
// language. Returns an empty string when there is none. Use it to show, log or
// test a refusal. The check itself decides whether a call may run.
inline std::string code_for(const std::string& reason, const std::string& detail = std::string()) {
  if (reason.find('\0') != std::string::npos || detail.find('\0') != std::string::npos) {
    return std::string();
  }
  const char* found = vouch_code_for(detail::cstr(reason), detail.empty() ? nullptr : detail::cstr(detail));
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

// A text for the core, or a VouchError when it holds a zero character, so the
// core always reads the whole text it is given.
inline const char* cstr(const std::string& text) {
  const char* whole = text_or_null(text);
  if (whole == nullptr) throw VouchError("text holds a zero character, so it is refused");
  return whole;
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

// True when the text is a 32-byte key in base64 or base64url: 43 letters of
// those alphabets, and at most one "=" after them. The last letter holds only
// the key's last 4 bits, so it is one of the 16 letters whose 2 low bits are
// zero. Each key then has one text, as the Python reference reads it.
inline bool is_key_text(const std::string& b64) {
  std::string x = b64;
  if (!x.empty() && x.back() == '=') x.pop_back();
  if (x.size() != 43) return false;
  for (char ch : x) {
    bool letter = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9');
    if (!letter && ch != '+' && ch != '/' && ch != '-' && ch != '_') return false;
  }
  return std::strchr("AEIMQUYcgkosw048", x.back()) != nullptr;
}

// True when the core reads the text as one JSON object with no key named
// twice. The grant digest is the core's strictest reader, and only that read
// is wanted here, so the digest itself is dropped.
inline bool is_one_json_object(const std::string& text) {
  if (text.find('\0') != std::string::npos) return false;
  try {
    char* err = nullptr;
    take(vouch_grant_digest(cstr(text), &err), err);
    return true;
  } catch (const VouchError&) {
    return false;
  }
}

// True when a status list can go into a verify request: it is one JSON object
// (is_one_json_object), and it still reads where it will sit in the request,
// two levels down, so a page too deep for the request is left out.
inline bool is_readable_list(const std::string& text) {
  return is_one_json_object(text) && is_one_json_object("{\"a\":{\"b\":" + text + "}}");
}

// The JWK for an Ed25519 public key given as base64, for a core request.
// Throws VouchError for text that is not such a key.
inline std::string jwk_for_public_b64(const std::string& b64) {
  if (!is_key_text(b64)) throw VouchError("the public key is not a 32-byte key in base64");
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

// The clock the replay mark reads, in seconds since the epoch, with the
// part of a second. Tests set another one.
inline std::function<double()>& mark_clock() {
  static std::function<double()> clock = [] {
    return std::chrono::duration<double>(std::chrono::system_clock::now().time_since_epoch()).count();
  };
  return clock;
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

// A JSON number as a double, the same on every computer whatever its region
// (std::stod reads with the program's C locale, where a region may write a
// decimal comma).
inline double json_number(const std::string& text) {
  std::istringstream in(text);
  in.imbue(std::locale::classic());
  double value = 0;
  in >> value;
  if (in.fail() || in.peek() != std::char_traits<char>::eof()) throw VouchError("not a number: " + text);
  return value;
}

// The short-lived credentials an AgentIdentity has accepted (replay key to keep-until,
// epoch seconds), the same rule as the Python, TypeScript and Go replay stores.
// An entry is kept two minutes after its end. When the clock is set back to
// before the end of an entry that was dropped, it cannot say what was used
// before, so it refuses until the clock is past that end. The caller holds the
// lock.
class ReplayMemory {
 public:
  // Seconds an entry is kept after its end (the same in every language).
  static constexpr double keep_ended_seconds = 120;

  // Record key until expires. True for a first use; false for a replay, or
  // when the clock was set back and it cannot say.
  bool remember(const std::string& key, double expires, double now) {
    auto held = seen_.find(key);
    if (held != seen_.end() && now <= held->second) return false;
    if (now <= dropped_) return false;
    for (auto it = seen_.begin(); it != seen_.end();) {
      if (it->second < now - keep_ended_seconds) {
        dropped_ = std::max(dropped_, it->second);
        it = seen_.erase(it);
      } else {
        ++it;
      }
    }
    held = seen_.find(key);
    seen_[key] = held == seen_.end() ? expires : std::max(held->second, expires);
    return true;
  }

  // True when nothing is held.
  bool empty() const { return seen_.empty(); }

 private:
  std::map<std::string, double> seen_;
  // The latest end of any entry that is no longer held.
  double dropped_ = -std::numeric_limits<double>::infinity();
};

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

// Trace spans for signing and checking, for your own tracer. Off by default.
// The names and fields are those of the Python SDK. A guard gives its own spans
// to GuardOptions::on_span.
namespace telemetry {

// Gets one span as JSON: {"name", "attributes", "events"}.
using Hook = std::function<void(const std::string& span_json)>;

}  // namespace telemetry

namespace detail {

struct SpanState {
  std::mutex mutex;
  telemetry::Hook hook;
};
inline SpanState& span_state() {
  static SpanState kept;
  return kept;
}
inline telemetry::Hook span_hook() {
  std::lock_guard<std::mutex> lock(span_state().mutex);
  return span_state().hook;
}

// Ask the core what may go on the span, and hand it over. A span, and a tracer
// that fails, change nothing.
inline void emit_span(const telemetry::Hook& to, const std::string& request) noexcept {
  try {
    char* err = nullptr;
    const std::string span = take(vouch_guard_rules(cstr(request), &err), err);
    to(span);
  } catch (...) {
  }
}

// The span of a signing, or of a grant when there is a delegatee. A null
// credential is one that was refused, and then no text the caller chose goes on it.
inline void signed_span(const std::string& did, const std::string* action, const std::string* delegatee,
                        const std::string* credential) noexcept {
  const telemetry::Hook to = span_hook();
  if (!to) return;
  try {
    std::string intent;
    if (action) intent = "\"action\":\"" + json_escape(credential ? *action : std::string("<action>")) + "\"";
    if (delegatee) {
      // An agent's line holds its keys after the =: a span shows the DID.
      if (!intent.empty()) intent += ",";
      intent += "\"delegatee\":\"" + json_escape(credential ? delegatee->substr(0, delegatee->find('=')) : std::string("<did>")) + "\"";
    }
    std::string request =
        "{\"fn\":\"span\",\"kind\":\"sign\",\"did\":\"" + json_escape(did) + "\",\"intent\":{" + intent + "}";
    if (credential) {
      // Under VOUCH_GRANT the answer is the whole chain: the new grant is its last link.
      std::string grant = *credential;
      if (!grant.empty() && grant.front() == '[') {
        const Json chain = Json::parse(grant);
        if (!chain.as_list().empty()) grant = chain.as_list().back().dump();
      }
      request += ",\"credential\":\"" + json_escape(grant) + "\"";
    }
    emit_span(to, request + "}");
  } catch (...) {
  }
}

// `decision` is the core's answer as JSON, or {"valid":false,"reason":...}.
inline void verified_span(const std::string& decision, const std::string& credential) noexcept {
  const telemetry::Hook to = span_hook();
  if (!to) return;
  try {
    emit_span(to, "{\"fn\":\"span\",\"kind\":\"verify\",\"decision\":" + decision + ",\"credential\":\"" +
                 json_escape(credential) + "\"}");
  } catch (...) {
  }
}

inline void live_pass_span(const std::string& request_json, const std::string& answer) noexcept {
  const telemetry::Hook to = span_hook();
  if (!to) return;
  try {
    const auto asked = Json::parse(request_json);
    const auto* live_pass = asked.find("livePass");
    emit_span(to, "{\"fn\":\"span\",\"kind\":\"live_pass.verify\",\"decision\":" + answer +
                 (live_pass ? ",\"livePass\":" + live_pass->dump() : std::string()) + "}");
  } catch (...) {
  }
}

}  // namespace detail

namespace telemetry {

// Give each span of a sign, delegate, verify or live pass check in this
// process to `hook`.
inline void enable(Hook hook) {
  std::lock_guard<std::mutex> lock(detail::span_state().mutex);
  detail::span_state().hook = std::move(hook);
}

// Turn the spans off again.
inline void disable() { enable(nullptr); }

}  // namespace telemetry

// What AgentIdentity::verify answers: good or not, and why not.
struct VerifyOutcome {
  VerifyOutcome(bool is_valid, std::string why) : valid(is_valid), reason(std::move(why)) {}
  bool valid;
  std::string reason;  // Empty when valid.
};

// Who looks up whether a credential was cancelled. An issuer cancels one in its
// status list, a signed file on its website, and the credential names that
// file. AgentIdentity::verify does not fetch it, so it refuses such a credential
// ("status_unavailable") unless the call says one of these.
class StatusCheck {
 public:
  // Here are the lists: the URL in credentialStatus.statusListCredential, to the
  // text you fetched there. verify checks each one and reads it.
  static StatusCheck lists(std::map<std::string, std::string> status_lists) {
    StatusCheck check;
    check.lists_ = std::move(status_lists);
    return check;
  }
  // Your own code checks the status. verify does not look at it.
  static StatusCheck by_caller() {
    StatusCheck check;
    check.by_caller_ = true;
    return check;
  }

 private:
  friend class AgentIdentity;
  StatusCheck() = default;
  std::map<std::string, std::string> lists_;
  bool by_caller_ = false;
};

namespace detail {

// Read the core's answer to a verify request, and mark a credential for one use
// as used. Only a whole answer is a yes: a part that is missing, or is not what
// the core sends, is a refusal. `seen` holds each used credential's replay key
// and the time to keep it until (epoch seconds).
inline VerifyOutcome accept_answer(const std::string& answer, ReplayMemory& seen, std::mutex& mutex) {
  const VerifyOutcome refused(false, "credential did not verify");
  std::string key, single;
  double keep_until = 0;
  if (!is_one_json_object(answer)) return refused;
  try {
    char* err = nullptr;
    const std::string whole = take(vouch_canonicalize(cstr(answer), &err), err);
    if (json_member(whole, "valid") != "true") {
      const std::string reason = json_member_string(whole, "reason");
      return reason.empty() ? refused : VerifyOutcome(false, reason);
    }
    const std::string replay = json_member(whole, "replay");
    key = json_member_string(replay, "key");
    single = json_member(replay, "singleUse");
    const std::string until = json_member(replay, "expiresAt");
    if (until.empty() || (until[0] != '-' && (until[0] < '0' || until[0] > '9'))) return refused;
    std::istringstream number(until);
    number.imbue(std::locale::classic());
    if (!(number >> keep_until) || !std::isfinite(keep_until)) return refused;
  } catch (const VouchError&) {
    return refused;
  }
  if (key.empty() || (single != "true" && single != "false")) return refused;
  std::lock_guard<std::mutex> lock(mutex);
  // Read once more here: a credential that ended while it was being checked
  // is refused.
  const double now = mark_clock()();
  if (keep_until < now) return refused;
  if (single != "true") return {true, ""};
  // The core keeps a key until validUntil plus the largest skew any verifier
  // may allow (120 s); this agent allows 30 s.
  constexpr double largest_skew = 120, skew = 30;
  if (keep_until - largest_skew + skew < now) return refused;
  if (!seen.remember(key, keep_until, now)) return {false, "this credential was already used"};
  return {true, ""};
}

}  // namespace detail

// Why an identity could not be opened, saved or used.
class IdentityError : public VouchError {
 public:
  explicit IdentityError(const std::string& message) : VouchError(message) {}
};

// A number that may be left out.
struct Amount {
  Amount() = default;
  Amount(double number) : value(number), given(true) {}  // NOLINT: `options.amount = 50`
  double value = 0;
  bool given = false;
};

// What AgentIdentity::sign can also say.
struct SignOptions {
  Amount amount;                  // What the action spends.
  int64_t valid_seconds = 0;      // 0: the identity's own lifetime.
  Amount reputation_score;        // 0 to 100.
  std::string parent_credential;  // The grant or grant chain you sign under, as JSON.
                                  // Empty: the one VOUCH_GRANT names, if any.
  // A proof for each post-quantum key held, with the Ed25519 proof. On by
  // default; false signs with the Ed25519 key alone.
  bool post_quantum = true;
};

// What AgentIdentity::delegate can also say.
struct DelegateOptions {
  Amount max_spend;  // The most one action under the grant may spend.
  int64_t valid_seconds = 0;
  Amount reputation_score;
  std::string parent_credential;  // The grant you hold, to pass on part of it.
  // Both proofs, Ed25519 and ML-DSA, as sign makes them. false: Ed25519 alone.
  bool post_quantum = true;
};

// What AgentIdentity::sign_agent_card can also say.
struct AgentCardOptions {
  // The grant or grant chain to sign under, as JSON. Empty: the card is signed
  // under none, for the one VOUCH_GRANT names is for calls.
  std::string parent_credential;
  // How long the credential lasts. 0: 30 days for a card that lists the
  // extension (the most a guard takes by default), and the identity's own lifetime for any
  // other card.
  int64_t valid_seconds = 0;
  // Both proofs, Ed25519 and ML-DSA, as sign makes them. false: Ed25519 alone.
  bool post_quantum = true;
};

// How AgentIdentity::verify judges a credential when you name whom you trust.
struct AgentVerifyOptions {
  // The DIDs that may start a chain of grants. Empty: this identity and the
  // issuers it trusts.
  std::vector<std::string> trusted_root;
  // Refuse a credential, or a grant above it, without a post-quantum proof.
  // On by default; false accepts the Ed25519 proof alone from an issuer whose
  // ML-DSA key is not known.
  bool require_post_quantum = true;
  std::vector<std::string> require_suites;
  std::string expected_resource;
  // What you fetched: DID to DID document, and URL to status list, as JSON text.
  // verify fetches nothing; what a credential names and you did not give
  // counts as a failed fetch.
  std::map<std::string, std::string> documents;
  std::map<std::string, std::string> status_lists;
};

// What AgentIdentity::helper can also say.
struct HelperOptions {
  // The job card (or the chain down to this agent's grant), as JSON, to make
  // the helper under. Empty: the chain this identity was made with, else the
  // grant VOUCH_GRANT names.
  std::string parent_credential;
  // Sign the helper's grant with both keys, Ed25519 and ML-DSA (the default).
  // The grant names the helper's own ML-DSA key, so no guard has to be told of
  // it. False signs the grant with Ed25519 alone and names no key. Such a
  // helper's calls need false too, and a guard whose policy sets
  // requirePostQuantum to false.
  bool post_quantum = true;
};

// What AgentIdentity::sign_call can also say.
struct SignCallOptions {
  std::string target;             // The guard's target. Empty: the card's.
  std::string parent_credential;  // As for HelperOptions::parent_credential.
  // Sign the call with both keys, Ed25519 and ML-DSA (the default). False signs
  // with the Ed25519 key alone, for a guard whose policy sets
  // requirePostQuantum to false and a card or grant that names no key.
  bool post_quantum = true;
};

struct ReplicaOptions;
// Defined in vouch_call.hpp: calling tools on a guarded MCP server.
struct McpSession;
struct CallOptions;
// Defined in vouch_job.hpp: one owner-signed job card for a whole job.
struct JobCardOptions;
// Defined in vouch_job_vitals.hpp: heartbeats under a card a vitals service counts.
struct HeartbeatsAtOptions;
namespace job {
class JobStore;
}  // namespace job
namespace detail {
struct CallAccess;
// Defined in vouch_media.hpp: binding an identity to a file.
struct MediaAccess;
struct HeartbeatAccess;
struct JobPassAccess;  // vouch_job_vitals.hpp
struct ReportAccess;
}  // namespace detail

// An identity bundled with its signer.
class Vitals;

class AgentIdentity {
  using Json = detail::Json;

 public:
  // A new identity: an Ed25519 key, and an ML-DSA key for post-quantum
  // signing. post_quantum_suite picks the ML-DSA level: "mldsa44-jcs-2024"
  // (ML-DSA-44, the default) or "mldsa65-jcs-2024" (ML-DSA-65). An empty one
  // makes an identity with the Ed25519 key alone. Its DID holds only the
  // Ed25519 key, so a verifier pins the ML-DSA key with trust().
  static AgentIdentity create(const std::string& domain = "", int64_t default_expiry_seconds = 300,
                              const std::string& post_quantum_suite = "mldsa44-jcs-2024") {
    Json request = Json::object();
    request.set("fn", Json::text("create"));
    Json suites = Json::array();
    if (!post_quantum_suite.empty()) suites.push(Json::text(post_quantum_suite));
    request.set("postQuantumSuites", std::move(suites));
    const Json answer = rules(request);
    const Json& keys = answer.at("keys");
    const std::string did = domain.empty() ? keys.at("did").as_text() : ("did:web:" + domain);
    AgentIdentity agent(did, keys.at("ed25519Seed").as_text(), keys.at("ed25519PublicKey").as_text(),
                default_expiry_seconds);
    Json extra = Json::object();
    for (const char* name : {"mldsaSecretKey", "mldsaPublicKey"}) {
      const Json* value = keys.find(name);
      if (value != nullptr && !value->is_null()) extra.set(name, *value);
    }
    agent.extra_ = std::make_shared<Json>(std::move(extra));
    return agent;
  }

  // The identity this computer saved, the one `vouch init` made: the key
  // VOUCH_KEY names, else the identity `did` (or VOUCH_DID) names in the
  // keystore, else the only one saved there. A locked identity opens with
  // VOUCH_KEY_PASSPHRASE. Several saved and none chosen throws IdentityError.
  static AgentIdentity load(const std::string& did = "") {
    Json request = Json::object();
    request.set("fn", Json::text("load"));
    if (!did.empty()) request.set("did", Json::text(did));
    const Json answer = store(request);
    const Json& keys = answer.at("keys");
    AgentIdentity agent(keys.at("did").as_text(), keys.at("ed25519Seed").as_text(),
                keys.at("ed25519PublicKey").as_text(), 300);
    Json extra = Json::object();
    for (const char* name : {"mldsaSecretKey", "mldsaPublicKey", "slhdsa128SecretKey",
                             "slhdsa128PublicKey", "other"}) {
      if (const Json* value = keys.find(name)) extra.set(name, *value);
    }
    agent.extra_ = std::make_shared<Json>(std::move(extra));
    return agent;
  }

  // A function that signs for a key that never enters this program: it gets the
  // 64 bytes to sign and gives back the 64-byte Ed25519 signature, both base64.
  using SignFunction = std::function<std::string(const std::string&)>;

  // An identity whose Ed25519 key is held elsewhere (a cloud key service, a
  // hardware key). public_key is a Multikey, a JWK or PEM text. Every
  // credential is checked against it before it is handed out. It signs,
  // delegates and verifies with the Ed25519 key alone (set post_quantum =
  // false in the options); it cannot sign post-quantum or be saved.
  static AgentIdentity from_backend(const std::string& did, const std::string& public_key,
                            SignFunction sign) {
    Json read = Json::object();
    read.set("fn", Json::text("publicKey"));
    read.set("text", Json::text(public_key));
    const std::string raw = rules(read).at("publicKey").as_text();
    if (!sign) throw IdentityError("from_backend needs a function that signs");
    AgentIdentity agent(did, "", raw, 300);
    agent.backend_ = std::move(sign);
    // The core judges the DID and the key as it will when it signs.
    agent.prepare(agent.intent("check", "self", "self"));
    return agent;
  }

  // Save this identity in the keystore (~/.vouch/keys) or in key_dir, locked
  // with passphrase when it is not empty. With no passphrase a random lock is
  // made and kept in the OS vault (macOS Keychain, Windows DPAPI, systemd-creds
  // or the Secret Service on Linux), else VOUCH_KEY_PASSPHRASE locks it; with
  // neither, nothing is saved and the error says what to do. Returns where.
  std::string save(const std::string& passphrase = "", const std::string& key_dir = "") const {
    if (backend_) {
      throw IdentityError("the key of " + did_ + " is held elsewhere, so there is nothing here to save");
    }
    Json request = Json::object();
    request.set("fn", Json::text("save"));
    request.set("keys", keys());
    if (!passphrase.empty()) request.set("passphrase", Json::text(passphrase));
    if (!key_dir.empty()) request.set("keyDir", Json::text(key_dir));
    return store(request).at("location").as_text();
  }

  // sign with an amount, under a grant, or with post-quantum proofs.
  std::string sign(const std::string& action, const std::string& target, const std::string& resource,
                   const SignOptions& options) const {
    Json what = intent(action, target, resource);
    if (options.amount.given) what.set("amount", Json::number(options.amount.value));
    return made(what, options.valid_seconds, options.reputation_score, options.parent_credential,
                options.post_quantum);
  }

  // Call `tool` on a guarded MCP server: sign exactly what the server publishes
  // for it, then send it. arguments is a JSON object. Returns the result of
  // tools/call; a call that is not sent throws CallNotSent. Include
  // vouch_call.hpp to use it.
  std::string call(McpSession& session, const std::string& tool, const std::string& arguments = "{}") const;
  std::string call(McpSession& session, const std::string& tool, const std::string& arguments,
                   const CallOptions& options) const;

  // Sign a job card for the agent options.to, with this identity as the owner:
  // one grant for a whole job, which the agent and every helper it makes work
  // under, with one set of limits counted in options.store. The prompt and the
  // tools become the card with no model; options.approve sees its screen, and
  // only true signs. The card is signed by this identity alone, never under
  // VOUCH_GRANT. Returns the card's JSON. Without options.store, the card is
  // counted in a new folder store under job::jobs_folder(), where `vouch job`
  // finds it; a folder store keeps the card beside its counts. Include
  // vouch_job.hpp to use it.
  std::string job_card(const std::string& prompt, const JobCardOptions& options) const;

  // The owner's yes to one request a job counter filed (one of read()'s
  // "requests", as JSON), signed by this identity, the card's owner: a
  // VouchApproval for that one call, for the agent that asked. Hand it to the
  // counter's approve(). A yes to a request a device filed on its own lasts
  // until the card ends; any other lasts `seconds` (0: 300, at most 900).
  // Include vouch_job.hpp to use it.
  std::string sign_job_approval(const std::string& card_json, const std::string& request_json,
                                int64_t seconds = 0) const;

  // The owner's signed stop of a card: a file every device that counts the
  // card on its own honours (a counter's stop() with it and the card), for
  // the card's whole window. Include vouch_job.hpp to use it.
  std::string sign_job_stop(const std::string& card_json) const;

  // Heartbeats (include vouch_heartbeat.hpp). One signed heartbeat for the
  // vitals service `to` (its DID); vitals.check(heartbeat) gives the live
  // pass. With retry, the last heartbeat again with a fresh time.
  // It has both signatures. post_quantum (new in 5.1.0) = false signs with
  // the Ed25519 key alone, for a service on an older version.
  std::string heartbeat(const std::string& to, bool retry = false,
                        std::optional<bool> post_quantum = std::nullopt) const;
  // The same for several vitals services at once (a quorum).
  std::string heartbeat_to(const std::vector<std::string>& to, bool retry = false,
                           std::optional<bool> post_quantum = std::nullopt) const;
  // Send a heartbeat now and then every `every` seconds, on a thread of its
  // own, until stop_heartbeats(). on_problem hears each refusal or failed send.
  void start_heartbeats(const Vitals& vitals, double every = 60,
                        std::function<void(const std::string&)> on_problem = {},
                        std::optional<bool> post_quantum = std::nullopt) const;
  // The same through your own sender: it takes the heartbeat and gives back
  // the service's answer.
  void start_heartbeats(const std::string& did, std::function<std::string(const std::string&)> send,
                        double every = 60, std::function<void(const std::string&)> on_problem = {},
                        std::optional<bool> post_quantum = std::nullopt) const;
  // Stop the heartbeats. The next session follows the one that ended.
  void stop_heartbeats() const;
  // The latest live pass the timer got, while it is valid, or "".
  std::string live_pass() const;
  // Heartbeats to the vitals service at `url` that counts the job card this
  // agent works under, until stop_heartbeats() (include vouch_job_vitals.hpp).
  // Its calls under the card then carry the job pass and session proof that
  // service gives: call() sends them. The service is the one the card names
  // (countedAt.vitals). New in 5.1.0.
  void start_heartbeats_at(const std::string& url) const;
  void start_heartbeats_at(const std::string& url, const HeartbeatsAtOptions& options) const;
  // The job pass for that card, as JSON, or "". It is asked for when there is
  // none or it has 10 seconds left or less, so this may wait for the vitals
  // service. Send it with each call under the card, together with
  // session_proof(). New in 5.1.0.
  std::string job_pass() const;
  // The session proof of the signed call `credential`, by this agent's session
  // key: what a call under a card counted at a vitals service needs beside its
  // job pass. "" before start_heartbeats_at(). New in 5.1.0.
  std::string session_proof(const std::string& credential) const;

  // Give another agent a permission: this action, at this service, on this and
  // what is under it. Returns the grant, or under VOUCH_GRANT or the chain this
  // identity holds (helper) the whole chain, ready to hand on.
  // `to` is the agent's line (agent_line). The grant then names its
  // post-quantum key, and a server that trusts you takes the agent's calls with
  // nothing more to set up. A DID alone works too: a server must then have the
  // agent's ML-DSA key in its policy.
  std::string delegate(const std::string& to, const std::string& action, const std::string& target,
                       const std::string& resource, const DelegateOptions& options = DelegateOptions()) const {
    Json what = intent(action, target, resource);
    what.set("delegatee", Json::text(to));
    if (options.max_spend.given) what.set("maxSpend", Json::number(options.max_spend.value));
    return made(what, options.valid_seconds, options.reputation_score, options.parent_credential,
                options.post_quantum);
  }

  // Make a helper: a new identity, kept in memory, with a grant from this
  // agent for exactly `actions`, under the job card this agent holds. Its
  // calls count against the card's limits with the whole family's. The
  // helper remembers its whole chain, so its own sign, sign_call and helper
  // need no parent credential.
  //
  //   vouch::AgentIdentity helper = lead.helper({"crm_lookup"});
  //   std::string request = helper.sign_call("crm_lookup", R"({"customer_id": "C1"})");
  //
  // The card is options.parent_credential, else the chain this identity was
  // made with, else the grant VOUCH_GRANT names. Throws IdentityError when
  // this agent holds no card, or the actions are not ones it may hand on.
  AgentIdentity helper(const std::vector<std::string>& actions, const HelperOptions& options = HelperOptions()) const;

  // Sign one tool call under the job card this agent holds. `arguments` is
  // the tool's arguments, a JSON object. What comes back is the signed call,
  // {"action", "arguments", "credential"} as JSON text: send it to the tool's
  // server, which checks it with Guard::check_call and runs the tool with
  // exactly these arguments. Throws IdentityError when this agent holds no
  // card, or the action is not on the card or not in this agent's grant.
  std::string sign_call(const std::string& action, const std::string& arguments = "{}",
                        const SignCallOptions& options = SignCallOptions()) const;

  // Sign an A2A Agent Card. `card` is the card as JSON text, as it will be
  // served. What comes back is the card with this identity's credential on it:
  // in the extension A2A_EXTENSION_URI when the card declares it, else as its
  // vouchCredential. Whoever receives it checks it with Guard::check_agent_card.
  //
  //   std::string card = agent.sign_agent_card(
  //       R"({"name": "Billing agent", "url": "https://agents.example.com/a2a"})");
  //
  // Throws IdentityError when an address in the card is not a plain https
  // address, or does not belong to this identity. It says which one, and what
  // to do.
  std::string sign_agent_card(const std::string& card, const AgentCardOptions& options = AgentCardOptions()) const;

  // Make a replica identity of this agent, and the grant it acts under (the
  // port of Python's vouch.delegation.replica.issue_replica_identity). Two
  // running copies of one agent cannot both hold a live session under one
  // DID, so each copy gets a DID of its own. This agent signs it a replica
  // grant: a grant that names the copy as its delegatee and carries
  // replicaOf, this agent's DID. The copy may do this action, at this
  // service, on this resource and what is under it. It signs with the grant
  // as its parent credential with no need to pass it: the replica
  // remembers it. Without a job card a copy cannot hand the grant on; under
  // one it may make helpers, never another copy.
  //
  //   auto [copy, grant] = agent.issue_replica("read", "crm", "customers");
  //
  // The grant is signed by this identity alone, never under VOUCH_GRANT. An
  // identity made by helper() signs it under the chain it holds, and then
  // the grant given back is that whole chain, root first.
  // Throws IdentityError for a replica with this agent's own DID.
  std::pair<AgentIdentity, std::string> issue_replica(const std::string& action, const std::string& target,
                                              const std::string& resource, const ReplicaOptions& options) const;
  std::pair<AgentIdentity, std::string> issue_replica(const std::string& action, const std::string& target,
                                              const std::string& resource) const;

  // Verify with whom you trust named: a chain of grants must start at
  // options.trusted_root. One use, as verify() is.
  VerifyOutcome verify(const std::string& credential_json, const AgentVerifyOptions& options) const {
    const VerifyOutcome refused(false, "the credential did not verify");
    try {
      Json request = Json::object();
      request.set("fn", Json::text("verifyStep"));
      request.set("credential", Json::text(credential_json));
      request.set("now", Json::text(detail::iso_now()));
      Json own = public_keys();
      Json trusted = Json::object();
      {
        std::lock_guard<std::mutex> lock(*mutex_);
        // The core takes this identity's own DID in "own" only, so an ML-DSA
        // key pinned for it goes there, when it holds none of its own.
        const auto pinned = trusted_mldsa_->find(did_);
        if (own.find("mldsaPublicKey") == nullptr && pinned != trusted_mldsa_->end()) {
          own.set("mldsaPublicKey", Json::text(pinned->second.first));
        }
        for (const auto& entry : *trusted_) {
          if (entry.first == did_) continue;
          Json key = Json::object();
          key.set("ed25519", Json::text(entry.second));
          const auto ml = trusted_mldsa_->find(entry.first);
          if (ml != trusted_mldsa_->end()) key.set("mldsa", Json::text(ml->second.first));
          trusted.set(entry.first, key);
        }
      }
      request.set("own", own);
      request.set("trusted", trusted);
      request.set("checkStatus", Json::boolean(true));
      request.set("requirePostQuantum", Json::boolean(options.require_post_quantum));
      if (!options.trusted_root.empty()) request.set("trustedRoot", list(options.trusted_root));
      if (!options.require_suites.empty()) request.set("requireSuites", list(options.require_suites));
      if (!options.expected_resource.empty()) {
        request.set("expectedResource", Json::text(options.expected_resource));
      }
      Json can = Json::array();
      can.push(Json::text("documents"));
      can.push(Json::text("statusLists"));
      request.set("can", can);
      Json answers = Json::object();
      answers.set("documents", Json::object());
      answers.set("statusLists", Json::object());
      for (int round = 0; round < 32; round++) {
        request.set("answers", answers);
        const Json reply = rules(request);
        const std::string next = reply.at("next").as_text();
        if (next == "done") return outcome(reply.at("outcome"));
        if (next == "mark") {
          const Json& replay = reply.at("replay");
          const double until = replay.at("expiresAt").as_number();
          const double now = detail::mark_clock()();
          if (until < now) return refused;
          std::lock_guard<std::mutex> lock(*mutex_);
          const bool first = seen_->remember(replay.at("key").as_text(), until, now);
          return outcome(reply.at(first ? "ifFirst" : "ifUsed"));
        }
        if (next != "fetch") return refused;
        const Json& wanted = reply.at("fetch");
        for (const std::string& kind : wanted.names()) {
          const std::map<std::string, std::string>* given =
              kind == "documents" ? &options.documents
                                  : kind == "statusLists" ? &options.status_lists : nullptr;
          Json found = answers.find(kind) ? answers.at(kind) : Json::object();
          for (const Json& name : wanted.at(kind).as_list()) {
            Json value;
            if (given != nullptr) {
              const auto it = given->find(name.as_text());
              if (it != given->end()) value = Json::text(it->second);
            }
            found.set(name.as_text(), value);
          }
          answers.set(kind, found);
        }
      }
      return refused;
    } catch (const VouchError& e) {
      return {false, e.what()};
    } catch (const JsonError&) {
      return refused;
    }
  }

  // Bring back a saved identity. The public key must be the seed's, and a
  // did:key must be that key's own, or this throws VouchError. Any other DID
  // is not compared with the key.
  static AgentIdentity load(const std::string& did, const std::string& seed_b64,
                    const std::string& public_b64) {
    AgentIdentity agent(did, seed_b64, public_b64, 300);
    bool own = false;
    try {
      // An identity can check what it signs. The core refuses a did:key that is
      // another key's, and a public key that is not the seed's. Some DIDs the
      // core does not take as a trusted name (a did:web on an IP address, say):
      // for those the one-key check shows the public key is the seed's.
      if (detail::is_key_text(public_b64)) {
        const std::string signed_check = agent.sign_plain("check", "self", "self", 300);
        own = agent.verify(signed_check, StatusCheck::by_caller(), false).valid ||
              (did.rfind("did:key:", 0) != 0 && signed_by(signed_check, public_b64));
      }
    } catch (const VouchError&) {
    }
    if (!own) throw VouchError("the DID, the seed and the public key do not belong together");
    return agent;
  }

  const std::string& did() const { return did_; }
  const std::string& public_key_b64() const { return public_b64_; }
  // The ML-DSA public key (base64), of whatever level the identity holds, or
  // "" when it holds none. A verifier pins it with trust().
  std::string mldsa_public_key_b64() const {
    const Json* key = extra_->find("mldsaPublicKey");
    return key != nullptr && key->is_text() ? key->as_text() : std::string();
  }

  // The line this agent hands to whoever gives it permission: its DID and, for
  // a did:key, every post-quantum key it signs with, as public text
  // ("did:key:z6Mk...=uZg..."). `vouch whoami --keys` prints the same line.
  // Give it to delegate as `to`, and a server that trusts the owner needs to be
  // told nothing about this agent.
  std::string agent_line() const {
    Json request = Json::object();
    request.set("fn", Json::text("agentLine"));
    request.set("keys", public_keys());
    return rules(request).at("line").as_text();
  }

  std::string sign(const std::string& action, const std::string& target,
                   const std::string& resource) const {
    return sign(action, target, resource, default_expiry_);
  }

  std::string sign(const std::string& action, const std::string& target,
                   const std::string& resource, int64_t valid_seconds) const {
    // Both proofs, Ed25519 and ML-DSA, as SignOptions says by default.
    SignOptions options;
    options.valid_seconds = valid_seconds;
    return sign(action, target, resource, options);
  }

 private:
  // Signs the card; makes the folder store into `store` when it is empty.
  std::string sign_job_card(const std::string& prompt, const JobCardOptions& options,
                            std::shared_ptr<job::JobStore>& store) const;
  // Signs with no grant: also how load checks that the keys belong together.
  std::string sign_plain(const std::string& action, const std::string& target,
                         const std::string& resource, int64_t valid_seconds) const {
    std::string valid_from = detail::iso_now();
    std::string valid_until = detail::iso_now(valid_seconds);
    std::string credential_id = "urn:uuid:" + new_uuid();
    std::string unsigned_cred =
        build_credential(did_, action, target, resource, valid_from, valid_until, credential_id);
    std::string vm = detail::signer_method(did_);
    char* err = nullptr;
    std::string signed_cred;
    try {
      signed_cred = detail::take(
          vouch_sign(detail::cstr(unsigned_cred), detail::cstr(seed_b64_), detail::cstr(vm),
                     detail::cstr(valid_from), &err),
          err);
    } catch (...) {
      detail::signed_span(did_, &action, nullptr, nullptr);
      throw;
    }
    detail::signed_span(did_, &action, nullptr, &signed_cred);
    return signed_cred;
  }

 public:

  // Trust another issuer: its DID, its Ed25519 public key (base64) and, for
  // its post-quantum proof, its ML-DSA public key (base64, any level). Only
  // this agent's own DID and the issuers named here are accepted; a did:key
  // is accepted only once it is named here with its key. A did:key names
  // only the Ed25519 key, so the ML-DSA key is pinned here: without it, the
  // issuer's post-quantum credentials are refused.
  // Throws VouchError when the DID is empty, the Ed25519 key is not a
  // 32-byte key in base64, or the ML-DSA key is not an ML-DSA-44, ML-DSA-65
  // or ML-DSA-87 public key.
  void trust(const std::string& did, const std::string& public_b64, const std::string& mldsa_public_b64 = "") {
    if (did.empty() || !detail::is_key_text(public_b64)) {
      throw VouchError("trust needs a DID and its Ed25519 public key in base64");
    }
    std::string multikey;
    if (!mldsa_public_b64.empty()) {
      try {
        multikey = mldsa_multikey(mldsa_public_b64);
      } catch (const VouchError&) {
        throw VouchError("the ML-DSA key is not an ML-DSA-44, ML-DSA-65 or ML-DSA-87 public key in base64");
      }
    }
    std::lock_guard<std::mutex> lock(*mutex_);
    (*trusted_)[did] = public_b64;
    if (multikey.empty()) {
      trusted_mldsa_->erase(did);
    } else {
      (*trusted_mldsa_)[did] = {mldsa_public_b64, multikey};
    }
  }

  // Verify a credential with the core's decision (the same rules as every
  // other SDK). True only when all of this holds: the issuer is this agent or
  // one it trusts, under the pinned key; the proof, the issuer binding, the
  // validity window and any delegation chain hold; a short-lived credential is
  // shown for the first time; and the credential names no status list. For one
  // that does, pass a StatusCheck. It does not compare the credential with the
  // call you are about to run: read its action, target and resource for that.
  bool verify(const std::string& credential_json) const {
    return verify(credential_json, StatusCheck::lists({})).valid;
  }

  // The same, with the status lists you fetched (StatusCheck::lists) or with the
  // status left to your own code (StatusCheck::by_caller), and with the reason
  // of a refusal.
  VerifyOutcome verify(const std::string& credential_json, const StatusCheck& status) const {
    return verify(credential_json, status, true);
  }

  // The same, with require_post_quantum false to accept a credential that
  // carries the Ed25519 proof alone, when the issuer's ML-DSA key is not
  // known. A known ML-DSA key (this identity's own, or one pinned with
  // trust) always requires its proof.
  VerifyOutcome verify(const std::string& credential_json, const StatusCheck& status,
                       bool require_post_quantum) const {
    std::string keys;
    std::string mldsa_keys;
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
      // The ML-DSA keys, as Multikeys: this identity's own, and those pinned.
      auto add_mldsa = [&mldsa_keys](const std::string& did, const std::string& multikey) {
        mldsa_keys += (mldsa_keys.empty() ? "\"" : ",\"") + detail::json_escape(did) + "\":\"" +
                      detail::json_escape(multikey) + "\"";
      };
      // A key pinned for this identity's own DID counts too: its own key, when
      // it holds one, comes first.
      const std::string own = mldsa_public_key_b64();
      if (!own.empty()) add_mldsa(did_, mldsa_multikey(own));
      for (const auto& entry : *trusted_mldsa_) {
        if (own.empty() || entry.first != did_) add_mldsa(entry.first, entry.second.second);
      }
    }
    std::string lists;
    for (const auto& entry : status.lists_) {
      // A list that cannot be read is left out, and for it the core says
      // status_unavailable.
      if (!detail::is_readable_list(entry.second)) continue;
      lists += (lists.empty() ? "\"" : ",\"") + detail::json_escape(entry.first) + "\":" + entry.second;
    }
    std::string now = detail::iso_now();
    std::string request = "{\"credential\":\"" + detail::json_escape(credential_json) + "\",\"now\":\"" + now +
                          "\",\"clockSkewSeconds\":30,\"trustedKeys\":" + keys + ",\"mldsaKeys\":{" + mldsa_keys +
                          "},\"requirePostQuantum\":" + (require_post_quantum ? "true" : "false") +
                          // No policy names anybody beside the trusted keys above.
                          ",\"requireTrustedIssuer\":true,\"callersByName\":[],\"statusLists\":{" + lists +
                          "},\"checkStatus\":" + (status.by_caller_ ? "false" : "true") + "}";
    char* err = nullptr;
    std::string answer;
    try {
      answer = detail::take(vouch_verify_decision(detail::cstr(request), &err), err);
    } catch (const VouchError& e) {
      answer.clear();
      return spanned({false, e.what()}, answer, credential_json);
    }
    return spanned(detail::accept_answer(answer, *seen_, *mutex_), answer, credential_json);
  }

 private:
  // Put the outcome on a span, and give it back unchanged.
  static VerifyOutcome spanned(VerifyOutcome out, const std::string& answer, const std::string& credential) {
    if (!detail::span_hook()) return out;
    detail::verified_span(
        out.valid ? answer : "{\"valid\":false,\"reason\":\"" + detail::json_escape(out.reason) + "\"}", credential);
    return out;
  }

 private:
  // The one-key check: the Ed25519 proof under this public key, with no
  // post-quantum proof asked for (load's check signs with Ed25519 alone).
  static bool signed_by(const std::string& credential_json, const std::string& public_b64) {
    char* err = nullptr;
    const std::string now = detail::iso_now();
    const std::string result =
        detail::take(vouch_verify_with_keys(detail::cstr(credential_json), detail::cstr(public_b64), nullptr, nullptr,
                                            detail::cstr(now), 30, "[]", 0, &err),
                     err);
    return detail::json_member(result, "valid") == "true";
  }

 public:
  // Check a credential's signatures and validity window under one key, and
  // its ML-DSA proof under the issuer's ML-DSA key (base64) when given, with
  // no issuer check, no replay memory and no look at a status list. A
  // credential with an ML-DSA proof and no ML-DSA key given is not valid.
  // A post-quantum proof is required, so a credential signed with Ed25519
  // alone is not valid here: check one with verify_with_keys() and
  // require_post_quantum = false. Prefer verify(), which pins the issuer.
  static bool verify_with(const std::string& credential_json, const std::string& public_b64,
                          const std::string& mldsa_public_b64 = "") {
    char* err = nullptr;
    const std::string now = detail::iso_now();
    std::string result =
        mldsa_public_b64.empty()
            ? detail::take(vouch_verify(detail::cstr(credential_json), detail::cstr(public_b64), detail::cstr(now), 30,
                                        &err),
                           err)
            : detail::take(vouch_verify_with_keys(detail::cstr(credential_json), detail::cstr(public_b64),
                                                  detail::cstr(mldsa_public_b64), nullptr, detail::cstr(now), 30, "[]",
                                                  0, &err),
                           err);
    return detail::json_member(result, "valid") == "true";
  }

 private:
  friend struct detail::CallAccess;
  friend struct detail::MediaAccess;
  friend struct detail::HeartbeatAccess;
  friend struct detail::JobPassAccess;
  friend struct detail::ReportAccess;  // a guard signs its reports of tries (vouch_guard.hpp)
  friend class RecordSigner;  // signs what a limit makes (vouch_limits.hpp)

  AgentIdentity(std::string did, std::string seed_b64, std::string public_b64, int64_t default_expiry)
      : did_(std::move(did)),
        seed_b64_(std::move(seed_b64)),
        public_b64_(std::move(public_b64)),
        default_expiry_(default_expiry) {}

  // One call of the core's identity rules; a refusal is thrown.
  static Json rules(const Json& request) {
    Json answer = ask_core(vouch_identity_rules, request);
    if (const Json* said = answer.find("refusal")) throw IdentityError(said->as_text());
    return answer;
  }
  static Json store(const Json& request) {
    Json answer = ask_core(vouch_identity_store, request);
    if (const Json* said = answer.find("refusal")) throw IdentityError(said->as_text());
    return answer;
  }
  static Json ask_core(char* (*fn)(const char*, char**), const Json& request) {
    char* err = nullptr;
    const std::string out = detail::take(fn(detail::cstr(request.dump()), &err), err);
    try {
      return Json::parse(out);
    } catch (const JsonError&) {
      throw IdentityError("the core gave an answer that cannot be read");
    }
  }

  // The Multikey of an ML-DSA public key in base64. Its length says the
  // level; a key of no ML-DSA level throws VouchError.
  static std::string mldsa_multikey(const std::string& public_b64) {
    size_t chars = public_b64.size();
    while (chars > 0 && public_b64[chars - 1] == '=') chars--;
    const size_t bytes = chars * 3 / 4;
    Json request = Json::object();
    request.set("op", Json::text("multikeyEncode"));
    request.set("algorithm", Json::text(bytes == 1952 ? "ML-DSA-65" : bytes == 2592 ? "ML-DSA-87" : "ML-DSA-44"));
    request.set("publicKey", Json::text(public_b64));
    const Json answer = ask_core(vouch_proof_rules, request);
    const Json* multikey = answer.find("multikey");
    if (multikey == nullptr || !multikey->is_text()) throw VouchError("the ML-DSA key could not be read");
    return multikey->as_text();
  }

  static Json list(const std::vector<std::string>& items) {
    Json out = Json::array();
    for (const std::string& item : items) out.push(Json::text(item));
    return out;
  }

  static VerifyOutcome outcome(const Json& value) {
    const Json* valid = value.find("valid");
    if (valid != nullptr && valid->dump() == "true") return {true, ""};
    const Json* reason = value.find("reason");
    return {false, reason != nullptr && reason->is_text() ? reason->as_text()
                                                        : "the credential did not verify"};
  }

  static Json intent(const std::string& action, const std::string& target, const std::string& resource) {
    Json out = Json::object();
    out.set("action", Json::text(action));
    out.set("target", Json::text(target));
    out.set("resource", Json::text(resource));
    return out;
  }

  // The identity's keys, as the core takes them: in standard base64, whatever
  // form of base64 the public key was given in.
  // The keys without their secrets, as the core takes them.
  Json public_keys() const {
    Json out = Json::object();
    out.set("did", Json::text(did_));
    out.set("ed25519PublicKey", Json::text(standard_public_b64()));
    for (const char* name : {"mldsaPublicKey", "slhdsa128PublicKey"}) {
      if (const Json* value = extra_->find(name)) out.set(name, *value);
    }
    return out;
  }

  // The Ed25519 public key in standard base64, whatever form it was given in.
  std::string standard_public_b64() const {
    std::string standard = public_b64_;
    for (char& c : standard) c = c == '-' ? '+' : c == '_' ? '/' : c;
    while (standard.size() % 4 != 0) standard.push_back('=');
    return standard;
  }

  Json keys() const {
    Json out = *extra_;
    out.set("did", Json::text(did_));
    out.set("ed25519Seed", Json::text(seed_b64_));
    out.set("ed25519PublicKey", Json::text(standard_public_b64()));
    return out;
  }

  Json prepare(Json sign) const {
    Json request = Json::object();
    request.set("fn", Json::text("prepare"));
    request.set("did", Json::text(did_));
    request.set("publicKey", Json::text(public_b64_));
    request.set("now", Json::text(detail::iso_now()));
    if (!sign.find("defaultValidSeconds")) sign.set("defaultValidSeconds", Json::integer(default_expiry_));
    request.set("sign", std::move(sign));
    return rules(request);
  }

  // Sign `sign` (the core's S): under the grant given, else the chain this
  // identity holds, else the one VOUCH_GRANT names, with this identity's key or
  // with the function that holds it. use_held false: under the grant given or
  // none, never one it holds or the one VOUCH_GRANT names.
  std::string made(Json sign, int64_t valid_seconds, const Amount& reputation_score,
                   const std::string& parent_credential, bool post_quantum, bool use_held = true) const {
    std::string action, delegatee;
    const bool has_action = said(sign, "action", action);
    const bool has_delegatee = said(sign, "delegatee", delegatee);
    const std::string* shown_action = has_action ? &action : nullptr;
    const std::string* shown_delegatee = has_delegatee ? &delegatee : nullptr;
    std::string signed_cred;
    try {
      signed_cred = signing(std::move(sign), valid_seconds, reputation_score, parent_credential, post_quantum,
                            use_held);
    } catch (...) {
      detail::signed_span(did_, shown_action, shown_delegatee, nullptr);
      throw;
    }
    detail::signed_span(did_, shown_action, shown_delegatee, &signed_cred);
    return signed_cred;
  }

  // A text member of what is to be signed, for its span. False when there is none.
  static bool said(const Json& sign, const char* name, std::string& text) noexcept {
    try {
      const Json* value = sign.find(name);
      if (value == nullptr) return false;
      text = value->as_text();
      return true;
    } catch (...) {
      return false;
    }
  }

  // use_held false: no parent credential means no grant at all.
  std::string signing(Json sign, int64_t valid_seconds, const Amount& reputation_score,
                      const std::string& parent_credential, bool post_quantum, bool use_held) const {
    try {
      sign.set("defaultValidSeconds", Json::integer(default_expiry_));
      if (valid_seconds != 0) sign.set("validSeconds", Json::integer(valid_seconds));
      if (reputation_score.given) sign.set("reputationScore", Json::number(reputation_score.value));
      const bool grant = sign.find("delegatee") != nullptr;
      const bool given = !parent_credential.empty();
      const Json own = use_held ? held() : Json();
      if (given) {
        sign.set("parentCredential", Json::parse(parent_credential));
      } else if (!own.is_null()) {
        sign.set("parentCredential", own);
      } else if (use_held) {
        Json request = Json::object();
        request.set("fn", Json::text("grant"));
        request.set("did", Json::text(did_));
        const Json answer = store(request);
        if (!answer.at("parentCredential").is_null()) {
          sign.set("parentCredential", answer.at("parentCredential"));
        }
      }
      Json credential;
      if (backend_) {
        if (post_quantum) {
          throw IdentityError("the key of " + did_ +
                              " is held elsewhere, so this identity signs with the Ed25519 key alone: "
                              "a post-quantum proof set needs every key in this process. Set post_quantum = false in the options");
        }
        const Json prepared = prepare(sign);
        Json attach = Json::object();
        attach.set("fn", Json::text("attach"));
        attach.set("prepared", prepared.at("prepared"));
        attach.set("publicKey", Json::text(public_b64_));
        attach.set("signature", Json::text(backend_(prepared.at("signingInput").as_text())));
        credential = rules(attach).at("credential");
        // prepare gives the grant alone; a grant under a grant goes on as the chain.
        const Json* parent = sign.find("parentCredential");
        if (grant && parent != nullptr && !given) {
          Json chain = Json::object();
          chain.set("fn", Json::text("grantChain"));
          chain.set("parent", *parent);
          chain.set("grant", credential);
          const Json answer = ask_core(vouch_grant_chain_rules, chain);
          if (const Json* error = answer.find("error")) throw IdentityError(error->as_text());
          return answer.at("ok").dump();
        }
      } else {
        Json request = Json::object();
        request.set("fn", Json::text("sign"));
        request.set("keys", keys());
        request.set("now", Json::text(detail::iso_now()));
        request.set("sign", sign);
        request.set("postQuantum", Json::boolean(post_quantum));
        credential = signed_by_core(request).at("credential");
        // With the grant you named, the grant itself comes back, not the chain.
        if (grant && given && !credential.as_list().empty()) return credential.as_list().back().dump();
      }
      return credential.dump();
    } catch (const JsonError&) {
      throw IdentityError("parent_credential is not valid JSON");
    }
  }

  // The core's "sign" rule. An identity with no ML-DSA key is told how to
  // sign anyway.
  Json signed_by_core(const Json& request) const {
    try {
      return rules(request);
    } catch (const VouchError& e) {
      std::string said = e.what();
      if (said.find("holds no post-quantum key") == std::string::npos) throw;
      if (said.rfind("json error: ", 0) == 0) said.erase(0, 12);
      throw IdentityError(said + ". To sign with the Ed25519 key alone, set post_quantum = false in the options. "
                                 "To add an ML-DSA key to a saved identity, run `vouch init --did " + did_ +
                          " --add-post-quantum-key`, then open it again with AgentIdentity::load. "
                          "A new identity made with AgentIdentity::create() holds one from the start.");
    }
  }

  // The whole chain this identity works under, root first: the one given,
  // the one it was made with, or the one VOUCH_GRANT names.
  Json held_chain(const std::string& given) const {
    Json found = given.empty() ? held() : Json();
    if (!given.empty()) {
      try {
        found = Json::parse(given);
      } catch (const JsonError&) {
        throw IdentityError("parent_credential is not valid JSON");
      }
    } else if (found.is_null()) {
      Json request = Json::object();
      request.set("fn", Json::text("grant"));
      request.set("did", Json::text(did_));
      found = store(request).at("parentCredential");
    }
    if (found.is_object()) {
      Json one = Json::array();
      one.push(found);
      return one;
    }
    if (found.is_list() && !found.as_list().empty()) return found;
    throw IdentityError(
        "this agent holds no job card. Give the card the owner signed for it once, as parent_credential, "
        "or run it under: vouch job");
  }

  // The chain this identity holds, or null. Copies of this AgentIdentity share it.
  Json held() const {
    std::lock_guard<std::mutex> lock(*mutex_);
    return *held_;
  }

  // The chain a wrapped tool or an MCP call is signed under, or null. A helper
  // has nothing else to act on than its grant under the job card. One that was
  // given a card once signs the calls the card names under it, and its other
  // tool calls without it. A replica's grant under no card is used only when it
  // is given.
  Json held_for(const std::string& action, const std::string& target) const {
    Json chain;
    bool given_once = false;
    {
      std::lock_guard<std::mutex> lock(*mutex_);
      chain = *held_;
      given_once = *given_once_;
    }
    if (chain.is_null()) return chain;
    Json call = Json::object();
    if (given_once) {
      call.set("action", Json::text(action));
      call.set("target", Json::text(target));
    } else {
      call.set("resource", chain.as_list().back().at("credentialSubject").at("intent").at("resource"));
    }
    return is_for_card(chain, std::move(call)) ? chain : Json();
  }

  // Whether a call is one for a job card, by the core's rule.
  static bool is_for_card(const Json& card, Json call) {
    call.set("fn", Json::text("job.forKeptCard"));
    call.set("card", card);
    return ask_core(vouch_job_rules, call).at("forCard").as_boolean();
  }

  // Remember the chain a card was given with once (helper, sign_call), so
  // later calls need no parent credential. A chain already held is kept.
  void keep(const Json& chain, const std::string& given) const {
    if (given.empty()) return;
    std::lock_guard<std::mutex> lock(*mutex_);
    if (!held_->is_null()) return;
    *held_ = chain;
    *given_once_ = true;
  }

  // Start a new identity's own chain, apart from any AgentIdentity it was copied from.
  void hold(Json chain) {
    held_ = std::make_shared<Json>(std::move(chain));
    given_once_ = std::make_shared<bool>(false);
  }

  // The chain `parent` (a grant or a chain) with `grant` as its last link.
  static Json chain_with(const Json& parent, const Json& grant) {
    Json request = Json::object();
    request.set("fn", Json::text("grantChain"));
    request.set("parent", parent);
    request.set("grant", grant);
    const Json answer = ask_core(vouch_grant_chain_rules, request);
    if (const Json* error = answer.find("error")) throw IdentityError(error->as_text());
    return answer.at("ok");
  }

  // True when a grant carries a job card (its intent's policy has "job").
  static bool is_job_card(const Json& grant) {
    const auto member = [](const Json* value, const char* name) -> const Json* {
      return value != nullptr && value->is_object() ? value->find(name) : nullptr;
    };
    return member(member(member(member(&grant, "credentialSubject"), "intent"), "policy"), "job") != nullptr;
  }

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
  // Shared by copies of this AgentIdentity, so a copy remembers the same replays.
  std::shared_ptr<std::map<std::string, std::string>> trusted_ =
      std::make_shared<std::map<std::string, std::string>>();
  // The ML-DSA keys pinned with trust(): DID to the key in base64 and as a Multikey.
  std::shared_ptr<std::map<std::string, std::pair<std::string, std::string>>> trusted_mldsa_ =
      std::make_shared<std::map<std::string, std::pair<std::string, std::string>>>();
  std::shared_ptr<detail::ReplayMemory> seen_ = std::make_shared<detail::ReplayMemory>();
  std::shared_ptr<std::mutex> mutex_ = std::make_shared<std::mutex>();
  // The post-quantum keys of a saved identity, and the signer of a key held elsewhere.
  std::shared_ptr<Json> extra_ = std::make_shared<Json>(Json::object());
  SignFunction backend_;
  // The grant chain this identity works under (root first), when helper()
  // made it or it is a replica; null otherwise.
  std::shared_ptr<Json> held_ = std::make_shared<Json>();
  // True when that chain is a job card it was given once.
  std::shared_ptr<bool> given_once_ = std::make_shared<bool>(false);
};

// What AgentIdentity::issue_replica can also say.
struct ReplicaOptions {
  // The copy's identity. Left out, a fresh did:key identity.
  std::shared_ptr<AgentIdentity> replica;
  // How long the grant lasts, in seconds (one day).
  int64_t valid_seconds = 86400;
  // A status list entry, as JSON, so this agent can revoke the grant later.
  std::string credential_status;
  // Sign the grant with both proofs, Ed25519 and ML-DSA (the default). false
  // signs it with the Ed25519 proof alone.
  bool post_quantum = true;
};

inline std::pair<AgentIdentity, std::string> AgentIdentity::issue_replica(const std::string& action, const std::string& target,
                                                          const std::string& resource) const {
  return issue_replica(action, target, resource, ReplicaOptions());
}

inline std::pair<AgentIdentity, std::string> AgentIdentity::issue_replica(const std::string& action, const std::string& target,
                                                          const std::string& resource,
                                                          const ReplicaOptions& options) const {
  AgentIdentity replica = options.replica ? *options.replica : AgentIdentity::create();
  if (replica.did() == did_) throw IdentityError("a replica needs a DID of its own");
  Json sign = intent(action, target, resource);
  // The grant names the copy's post-quantum key, so no server has to be told of
  // a copy made a moment ago.
  sign.set("delegatee", Json::text(options.post_quantum ? replica.agent_line() : replica.did()));
  sign.set("replicaOf", Json::text(did_));
  sign.set("validSeconds", Json::integer(options.valid_seconds));
  if (!options.credential_status.empty()) {
    try {
      sign.set("credentialStatus", Json::parse(options.credential_status));
    } catch (const JsonError&) {
      throw IdentityError("credential_status is not valid JSON");
    }
  }
  // An identity made by helper() signs the replica grant under the chain it
  // holds, so the replica works under the same job card.
  const Json held_chain_now = held();
  if (!held_chain_now.is_null()) sign.set("parentCredential", held_chain_now);
  Json credential;
  if (backend_) {
    if (options.post_quantum) {
      throw IdentityError("the key of " + did_ +
                          " is held elsewhere, so this identity signs with the Ed25519 key alone: "
                          "a post-quantum proof set needs every key in this process. Set post_quantum = false in the options");
    }
    const Json prepared = prepare(sign);
    Json attach = Json::object();
    attach.set("fn", Json::text("attach"));
    attach.set("prepared", prepared.at("prepared"));
    attach.set("publicKey", Json::text(public_b64_));
    attach.set("signature", Json::text(backend_(prepared.at("signingInput").as_text())));
    credential = rules(attach).at("credential");
  } else {
    Json request = Json::object();
    request.set("fn", Json::text("sign"));
    request.set("keys", keys());
    request.set("now", Json::text(detail::iso_now()));
    request.set("sign", sign);
    request.set("postQuantum", Json::boolean(options.post_quantum));
    credential = signed_by_core(request).at("credential");
  }
  if (held_chain_now.is_null()) {
    Json one = Json::array();
    one.push(credential);
    replica.hold(std::move(one));
    return {std::move(replica), credential.dump()};
  }
  // Under a chain the core may give the grant alone or the whole chain.
  const Json grant = credential.is_list() ? credential.as_list().back() : credential;
  replica.hold(chain_with(held_chain_now, grant));
  const std::string chain = replica.held().dump();
  return {std::move(replica), chain};
}

inline AgentIdentity AgentIdentity::helper(const std::vector<std::string>& actions, const HelperOptions& options) const {
  if (actions.empty() || std::any_of(actions.begin(), actions.end(), [](const std::string& a) { return a.empty(); })) {
    throw IdentityError("actions must be a list of tool names");
  }
  const Json chain = held_chain(options.parent_credential);
  if (!is_job_card(chain.as_list().front())) {
    throw IdentityError(
        "this agent holds no job card: the first grant of its chain is not one. A helper is made under a job "
        "card (vouch job, or owner.job_card(...))");
  }
  const Json& last = chain.as_list().back();
  const Json* subject = last.is_object() ? last.find("credentialSubject") : nullptr;
  const Json* own = subject != nullptr && subject->is_object() ? subject->find("intent") : nullptr;
  const auto own_member = [&](const char* name) {
    const Json* found = own != nullptr && own->is_object() ? own->find(name) : nullptr;
    return found != nullptr ? *found : Json();
  };
  std::vector<std::string> names = actions;
  std::sort(names.begin(), names.end());
  names.erase(std::unique(names.begin(), names.end()), names.end());
  AgentIdentity made_helper = AgentIdentity::create();
  Json what = Json::object();
  what.set("action", list(names));
  what.set("target", own_member("target"));
  what.set("resource", own_member("resource"));
  what.set("delegatee", Json::text(options.post_quantum ? made_helper.agent_line() : made_helper.did()));
  const Json grant = Json::parse(made(what, 0, Amount(), chain.dump(), options.post_quantum));
  made_helper.hold(chain_with(chain, grant.is_list() ? grant.as_list().back() : grant));
  keep(chain, options.parent_credential);
  return made_helper;
}

inline std::string AgentIdentity::sign_call(const std::string& action, const std::string& arguments,
                                    const SignCallOptions& options) const {
  const Json chain = held_chain(options.parent_credential);
  Json given;
  try {
    given = Json::parse(arguments);
  } catch (const JsonError&) {
    throw IdentityError("cannot sign '" + action + "': the arguments are not JSON");
  }
  Json made_intent;
  try {
    Json request = Json::object();
    request.set("fn", Json::text("job.callIntent"));
    request.set("chain", chain);
    request.set("action", Json::text(action));
    request.set("arguments", given);
    if (!options.target.empty()) request.set("target", Json::text(options.target));
    made_intent = ask_core(vouch_job_rules, request).at("intent");
  } catch (const VouchError& e) {
    std::string why = e.what();
    for (const char* kind : {"json error: ", "invalid did: "}) {
      if (why.rfind(kind, 0) == 0) why = why.substr(std::strlen(kind));
    }
    throw IdentityError("cannot sign '" + action + "': " + why);
  } catch (const JsonError& e) {
    throw IdentityError("cannot sign '" + action + "': " + e.what());
  }
  const std::string credential = made(made_intent, 0, Amount(), chain.dump(), options.post_quantum);
  Json out = Json::object();
  out.set("action", Json::text(action));
  out.set("arguments", given);
  out.set("credential", Json::parse(credential));
  std::string request = out.dump();
  keep(chain, options.parent_credential);
  return request;
}

inline std::string AgentIdentity::sign_agent_card(const std::string& card, const AgentCardOptions& options) const {
  const auto rule = [&card](const char* fn, const char* with, Json value) {
    Json request = Json::object();
    request.set("fn", Json::text(fn));
    request.set("card", Json::text(card));
    request.set(with, std::move(value));
    return request;
  };
  Json request = rule("signCard", "issuer", Json::text(did_));
  if (!options.parent_credential.empty()) {
    try {
      request.set("parentCredential", Json::parse(options.parent_credential));
    } catch (const JsonError&) {
      throw IdentityError("parent_credential is not valid JSON");
    }
  }
  Json asked;
  try {
    asked = ask_core(vouch_guard_rules, request);
  } catch (const VouchError& e) {
    const std::string why = e.what();
    throw IdentityError(why.rfind("json error: ", 0) == 0 ? why.substr(12) : why);
  }
  int64_t lasts = options.valid_seconds;
  if (lasts == 0 && !asked.at("validSeconds").is_null()) lasts = static_cast<int64_t>(asked.at("validSeconds").as_number());
  // Under the grant given or none: the one this identity holds, or VOUCH_GRANT names, is for calls.
  const std::string credential =
      made(asked.at("intent"), lasts, Amount(), options.parent_credential, options.post_quantum, false);
  return ask_core(vouch_guard_rules, rule("signedCard", "credential", Json::parse(credential))).at("card").dump();
}

// The digest of a signed grant (a JSON object, proof included): "u" +
// base64url_nopad(0x12 0x20 || SHA-256(JCS(grant))). A sub-grant carries its
// direct parent grant's digest in credentialSubject.parentGrantDigest; digests
// compare as exact strings. Throws VouchError for anything but a JSON object.
inline std::string grant_digest(const std::string& grant_json) {
  char* err = nullptr;
  return detail::take(vouch_grant_digest(detail::cstr(grant_json), &err), err);
}

// SLH-DSA-SHA2-128s (FIPS 205), the signature of the slhdsa128-jcs-2024
// cryptosuite. Each call takes one JSON request and returns JSON text.
//
// Make an SLH-DSA key pair (SLH-DSA-SHA2-128s): {"publicKey", "secretKey"}
// (standard base64: 32 and 64 bytes) and "publicKeyMultibase" (the Multikey:
// "u" plus base64url). It is named like generate_mldsa.
inline std::string generate_slhdsa128() {
  char* err = nullptr;
  return detail::take(vouch_slhdsa128_generate("{}", &err), err);
}

// {"secretKey"} (base64, 64 bytes) to {"publicKey", "publicKeyMultibase"}. A
// secret key that does not hold its own public key throws VouchError.
inline std::string slhdsa128_public_key(const std::string& request_json) {
  char* err = nullptr;
  return detail::take(vouch_slhdsa128_public_key(detail::cstr(request_json), &err), err);
}

// {"secretKey" (base64, 64 bytes), "message" (base64)} to {"signature"}
// (base64, 7856 bytes). Signing is hedged: two signatures over one message
// differ.
inline std::string slhdsa128_sign(const std::string& request_json) {
  char* err = nullptr;
  return detail::take(vouch_slhdsa128_sign(detail::cstr(request_json), &err), err);
}

// {"publicKey" (base64, 32 bytes) or "publicKeyMultibase", "message",
// "signature" (base64)} to {"valid"}. A key or a signature of the wrong
// length is not valid.
inline std::string slhdsa128_verify(const std::string& request_json) {
  char* err = nullptr;
  return detail::take(vouch_slhdsa128_verify(detail::cstr(request_json), &err), err);
}

// Verify a proof set with the issuer's keys (base64): the Ed25519 proof and
// every post-quantum proof in it must verify. Pass "" for a post-quantum key
// that is not known: a proof of that suite then fails the set. Returns
// "true" or "false".
inline std::string verify_proof_set(const std::string& credential_json,
                                    const std::string& ed25519_public_b64,
                                    const std::string& mldsa_public_b64 = "",
                                    const std::string& slhdsa128_public_b64 = "") {
  char* err = nullptr;
  return detail::take(vouch_verify_proof_set(detail::cstr(credential_json), detail::cstr(ed25519_public_b64),
                                             mldsa_public_b64.empty() ? nullptr : detail::cstr(mldsa_public_b64),
                                             slhdsa128_public_b64.empty() ? nullptr : detail::cstr(slhdsa128_public_b64),
                                             &err),
                      err);
}

// The content digest of an AuthorityState: "u" + base64url_nopad(0x12 0x20 ||
// SHA-256(JCS(credential without proof))), what a heartbeat signs as
// authorityStateDigest and a LivePass records. Throws VouchError for
// anything but a JSON object, or text that names a key twice.
inline std::string authority_state_digest(const std::string& credential_json) {
  char* err = nullptr;
  return detail::take(vouch_authority_state_digest(detail::cstr(credential_json), &err), err);
}

// Verify an AuthorityState under its own issuer's key. request_json is
// {trustedAuthorities?, publicKeyB64?, issuerDid?, nowIso, clockSkewSeconds?}.
// Returns JSON {valid, passport}.
inline std::string verify_authority_state_bound(const std::string& credential_json,
                                                const std::string& request_json) {
  char* err = nullptr;
  return detail::take(
      vouch_verify_authority_state_bound(detail::cstr(credential_json), detail::cstr(request_json), &err), err);
}

// A LivePass's authority fields: JSON {authority, problem}. A lone
// authorityEpoch counts as no authority.
inline std::string live_pass_authority(const std::string& live_pass_json) {
  char* err = nullptr;
  return detail::take(vouch_live_pass_authority(detail::cstr(live_pass_json), &err), err);
}

// Check the AuthorityState attached to a call (empty state_json for none)
// against the trusted authorities and the live pass in request_json
// {trustedAuthorities, live_pass?, caller?, nowIso, clockSkewSeconds?}. Returns
// JSON {ok, reason, passport}.
inline std::string check_attached_authority_state(const std::string& state_json,
                                                  const std::string& request_json) {
  char* err = nullptr;
  return detail::take(
      vouch_check_attached_authority_state(state_json.empty() ? nullptr : detail::cstr(state_json),
                                           detail::cstr(request_json), &err),
      err);
}

// Check a heartbeat equivocation proof against the agent's keys: `public_key`
// (a did:key DID or the raw Ed25519 key in base64) and, new in 5.1.0, its
// ML-DSA key as a Multikey ("u..."). Both signatures of both heartbeats are
// needed; require_post_quantum = false checks the Ed25519 ones alone. Returns
// JSON {valid, reason}.
inline std::string verify_equivocation_proof(const std::string& proof_json,
                                             const std::string& public_key,
                                             const std::string& mldsa_public_key = std::string(),
                                             bool require_post_quantum = true) {
  char* err = nullptr;
  if (!require_post_quantum) {
    detail::Json request = detail::Json::object();
    request.set("fn", detail::Json::text("verifyEquivocationProof"));
    request.set("proof", detail::Json::parse(proof_json, 600));
    request.set("publicKey", detail::Json::text(public_key));
    if (!mldsa_public_key.empty()) request.set("mldsaPublicKey", detail::Json::text(mldsa_public_key));
    request.set("requirePostQuantum", detail::Json::boolean(require_post_quantum));
    const std::string out = detail::take(vouch_lineage_rules(detail::cstr(request.dump()), &err), err);
    return detail::Json::parse(out).at("ok").dump();
  }
  // With no ML-DSA key the core refuses, and its reason says the key is missing.
  return detail::take(vouch_verify_equivocation_proof(
                          detail::cstr(proof_json), detail::cstr(public_key),
                          mldsa_public_key.empty() ? nullptr : detail::cstr(mldsa_public_key), &err),
                      err);
}

// did:webvh (DIF did:webvh v1.0), offline: the core never fetches. Returns
// JSON {"scid", "host", "port", "path", "url"}, where url is the HTTPS URL of
// the DID's log (did.jsonl), or {"error": {"code", "text"}} for a refused DID.
inline std::string parse_did_webvh(const std::string& did) {
  char* err = nullptr;
  return detail::take(vouch_parse_did_webvh(detail::cstr(did), &err), err);
}

// Verify a did:webvh log the caller fetched and resolve one version of it.
// request_json is {"did", "log" or "logB64", "now", "options"} (options: at
// most one of versionId, versionTime and versionNumber, plus seenVersionId and
// limits). Returns JSON {"document", "metadata", "versionNumber",
// "latestVersionId"}, or {"error": {"code", "text", "entry"}} when the DID or
// the log is refused. Throws VouchError on a malformed request.
inline std::string verify_did_webvh_log(const std::string& request_json) {
  char* err = nullptr;
  return detail::take(vouch_verify_did_webvh_log(detail::cstr(request_json), &err), err);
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
  return detail::take(vouch_verify_with_did_webvh_log(detail::cstr(request_json), &err), err);
}

// Verify a credential with the issuer's keys you hold, as one JSON request
// that keeps a delegation chain's grant keys apart from its trusted roots.
// request_json is {"credential", "publicKey" (base64 Ed25519),
// "mldsaPublicKey" (optional), "now", "clockSkewSeconds", "trustedRoot",
// "requirePostQuantum", "grantKeys" (DID to base64 key: resolves a grant
// signature, never makes a trusted root), "grantMldsaKeys", "grantLogs" or
// "grantLogsB64" (DID to a did:webvh grant issuer's did.jsonl, which you
// fetched), "grantSeenVersionIds", "limits", "logNow"}. Returns JSON
// {"proofValid", "timeValid", "chainValid", "valid", "chainReason",
// "grantVersionIds", "grantLogErrors"}. Throws VouchError on a malformed
// request.
inline std::string verify_credential_request(const std::string& request_json) {
  char* err = nullptr;
  return detail::take(vouch_verify_credential_request(detail::cstr(request_json), &err), err);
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
  return detail::take(vouch_presented_chain_problem(detail::cstr(array), &err), err);
}

// -- The verifier's decision and the reference issuer, JSON in and out --------
// The same entry points the Go sidecar and the TypeScript SDK call, so a C++
// host decides and signs with the same rules and the same words.

namespace detail {
inline std::string json_call(char* (*fn)(const char*, char**), const std::string& request_json) {
  char* err = nullptr;
  return take(fn(detail::cstr(request_json), &err), err);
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

// Authority Freshness: {"tier", "livePassEpoch", "lastSeenEpoch",
// "currentStatus", "liveCosignOk"} to {"allow", "tier", "reason"}.
inline std::string evaluate_authority_freshness(const std::string& request_json) {
  return detail::json_call(vouch_evaluate_authority_freshness, request_json);
}

// Build and sign an AuthorityState (see vouch_sign_authority_state).
inline std::string sign_authority_state(const std::string& request_json) {
  return detail::json_call(vouch_sign_authority_state, request_json);
}

// Why a live pass's authority fields are not well formed: {"problem"}.
inline std::string live_pass_authority_problem(const std::string& subject_json) {
  return detail::json_call(vouch_live_pass_authority_problem, subject_json);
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

// A LivePass's decayed trust against a threshold.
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

// The guard's live-pass step: {"refusal"}.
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

// A LivePass (one vitals service, or M of N): {"ok", "reason"}.
inline std::string verify_live_pass(const std::string& request_json) {
  std::string answer = detail::json_call(vouch_verify_live_pass, request_json);
  detail::live_pass_span(request_json, answer);
  return answer;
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

// Add one signature (Ed25519, the eddsa-jcs-2022 cryptosuite) to a finished
// credential, and return the credential with that proof on it. A proof that
// was already there is replaced. seed_b64 is the 32-byte Ed25519 seed. Every
// Vouch Protocol SDK that has this call names it attachProof.
inline std::string attach_proof(const std::string& credential_json, const std::string& seed_b64,
                                const std::string& verification_method, const std::string& created) {
  char* err = nullptr;
  return detail::take(vouch_sign(detail::cstr(credential_json), detail::cstr(seed_b64),
                                 detail::cstr(verification_method), detail::cstr(created), &err),
                      err);
}

// One Ed25519 proof (eddsa-jcs-2022) for a credential (the proof object, JSON).
inline std::string build_proof(const std::string& credential_json, const std::string& seed_b64,
                               const std::string& verification_method, const std::string& created) {
  char* err = nullptr;
  return detail::take(vouch_build_proof(detail::cstr(credential_json), detail::cstr(seed_b64),
                                        detail::cstr(verification_method), detail::cstr(created), &err),
                      err);
}

// Check a credential's eddsa-jcs-2022 proof under one key (base64).
inline bool verify_proof(const std::string& credential_json, const std::string& public_b64) {
  char* err = nullptr;
  return detail::take(vouch_verify_proof(detail::cstr(credential_json), detail::cstr(public_b64), &err), err) ==
         "true";
}

// Check a post-quantum proof set: the Ed25519 and the ML-DSA key, base64.
inline bool verify_dual(const std::string& credential_json, const std::string& ed25519_public_b64,
                        const std::string& mldsa_public_b64) {
  char* err = nullptr;
  return detail::take(vouch_verify_dual(detail::cstr(credential_json), detail::cstr(ed25519_public_b64),
                                        detail::cstr(mldsa_public_b64), &err),
                      err) == "true";
}

// Who you trust to start a chain of grants: one DID, a list of DIDs, or a map
// from each DID to its Ed25519 public key (base64). A string, a vector of
// strings or a map turns into one on its own, so
//   options.trusted_root = "did:web:yourcompany.com";
// works as written. An empty list trusts nobody, and so does a TrustedRoot
// that was never set.
class TrustedRoot {
 public:
  TrustedRoot() = default;
  TrustedRoot(const char* did) {
    if (did != nullptr) dids_.emplace_back(did);
  }
  TrustedRoot(const std::string& did) : dids_{did} {}
  TrustedRoot(const std::vector<std::string>& dids) : dids_(dids) {}
  TrustedRoot(const std::map<std::string, std::string>& keys_by_did) : keys_(keys_by_did), has_keys_(true) {}

  // True when the roots came with their keys.
  bool has_keys() const noexcept { return has_keys_; }
  // The root DIDs as a JSON array, when they came without keys.
  std::string dids_json() const {
    std::string out = "[";
    for (size_t i = 0; i < dids_.size(); i++) {
      if (i > 0) out.push_back(',');
      out += "\"" + detail::json_escape(dids_[i]) + "\"";
    }
    out.push_back(']');
    return out;
  }
  // The root DIDs (of a map of keys) as a JSON array.
  std::string key_dids_json() const {
    std::string out = "[";
    for (const auto& entry : keys_) {
      if (out.size() > 1) out.push_back(',');
      out += "\"" + detail::json_escape(entry.first) + "\"";
    }
    out.push_back(']');
    return out;
  }
  // The root DIDs with their keys as a JSON object.
  std::string keys_json() const {
    std::string out = "{";
    for (const auto& entry : keys_) {
      if (out.size() > 1) out.push_back(',');
      out += "\"" + detail::json_escape(entry.first) + "\":\"" + detail::json_escape(entry.second) + "\"";
    }
    out.push_back('}');
    return out;
  }

 private:
  std::vector<std::string> dids_;
  std::map<std::string, std::string> keys_;
  bool has_keys_ = false;
};

// The options of verify_with_keys(credential_json, options). The .NET, Java
// and Swift SDKs use the same option names.
struct VerifyOptions {
  // The issuer's Ed25519 public key, base64. Required.
  std::string public_key_b64;
  // The issuer's ML-DSA public key (ML-DSA-44 or ML-DSA-65), base64. Giving it
  // makes the ML-DSA signature required. Empty: none.
  std::string mldsa_public_key_b64;
  // The issuer's SLH-DSA public key (SLH-DSA-SHA2-128s), base64. Giving it
  // makes the SLH-DSA signature required. Empty: none.
  std::string slhdsa128_public_key_b64;
  // The time to check at, as protocol time text such as
  // "2026-12-01T10:01:00Z". Empty: the current time.
  std::string now;
  // How far two clocks may differ, in seconds, from 0 to 120.
  int64_t clock_skew_seconds = 30;
  // Who may start a chain of grants. Not set: nobody, so a credential with a
  // chain is refused.
  TrustedRoot trusted_root;
  // Ask for a post-quantum signature (ML-DSA or SLH-DSA) on the credential and
  // on every grant. On by default; false accepts the Ed25519 signature alone
  // when no ML-DSA key is known.
  bool require_post_quantum = true;
  // ML-DSA public keys (base64) of grant issuers, by DID: a grant whose issuer
  // has a key here has its ML-DSA signature checked. A did:key names only its
  // Ed25519 key, so pin each ML-DSA key here.
  std::map<std::string, std::string> mldsa_keys;
};

// Verify a credential with the keys you hold, with named options. This is the
// form every Vouch Protocol SDK shares. It checks the signatures, the dates
// and the chain of grants: {proofValid, timeValid, chainValid, valid,
// chainReason}. The Ed25519 signature is always needed. Every other signature
// on the credential (ML-DSA, SLH-DSA) must check out too, with its key from
// the options, and giving one of those keys makes that signature required.
// trusted_root says who may start a chain of grants; with none, a credential
// that carries a chain is refused; a map of keys also resolves the grants its
// roots signed. mldsa_keys gives the grant issuers' ML-DSA keys. Status is not
// checked here (see check_credential_status) and used credentials are not
// remembered (see replay_key). Throws VouchError when the public key is
// missing.
inline std::string verify_with_keys(const std::string& credential_json, const VerifyOptions& options) {
  if (options.public_key_b64.empty()) {
    throw VouchError("public_key_b64 is required: give the issuer's Ed25519 public key");
  }
  const std::string now = options.now.empty() ? detail::iso_now() : options.now;
  if (options.trusted_root.has_keys() || !options.mldsa_keys.empty()) {
    // One request carries every key: the roots and their keys, the grant
    // issuers' ML-DSA keys and the post-quantum setting. The credential goes
    // in only as one JSON object, read by the core first.
    if (!detail::is_one_json_object(credential_json)) {
      throw VouchError("credential_json must be one JSON object");
    }
    std::string mldsa = "{";
    for (const auto& entry : options.mldsa_keys) {
      if (mldsa.size() > 1) mldsa.push_back(',');
      mldsa += "\"" + detail::json_escape(entry.first) + "\":\"" + detail::json_escape(entry.second) + "\"";
    }
    mldsa.push_back('}');
    const bool keyed = options.trusted_root.has_keys();
    std::string request = "{\"credential\":" + credential_json + ",\"publicKey\":\"" +
                          detail::json_escape(options.public_key_b64) + "\",\"now\":\"" + detail::json_escape(now) +
                          "\",\"clockSkewSeconds\":" + std::to_string(options.clock_skew_seconds) +
                          ",\"trustedRoot\":" +
                          (keyed ? options.trusted_root.key_dids_json() : options.trusted_root.dids_json()) +
                          ",\"grantMldsaKeys\":" + mldsa +
                          ",\"requirePostQuantum\":" + (options.require_post_quantum ? "true" : "false");
    if (keyed) request += ",\"grantKeys\":" + options.trusted_root.keys_json();
    if (!options.mldsa_public_key_b64.empty()) {
      request += ",\"mldsaPublicKey\":\"" + detail::json_escape(options.mldsa_public_key_b64) + "\"";
    }
    if (!options.slhdsa128_public_key_b64.empty()) {
      request += ",\"slhdsa128PublicKey\":\"" + detail::json_escape(options.slhdsa128_public_key_b64) + "\"";
    }
    request.push_back('}');
    // The same five members the list form returns.
    const std::string full = verify_credential_request(request);
    std::string answer = "{";
    for (const char* name : {"proofValid", "timeValid", "chainValid", "valid", "chainReason"}) {
      if (answer.size() > 1) answer.push_back(',');
      answer += std::string("\"") + name + "\":" + detail::json_member(full, name);
    }
    answer.push_back('}');
    return answer;
  }
  char* err = nullptr;
  return detail::take(
      vouch_verify_with_keys(
          detail::cstr(credential_json), detail::cstr(options.public_key_b64),
          options.mldsa_public_key_b64.empty() ? nullptr : detail::cstr(options.mldsa_public_key_b64),
          options.slhdsa128_public_key_b64.empty() ? nullptr : detail::cstr(options.slhdsa128_public_key_b64),
          detail::cstr(now), static_cast<int64_t>(options.clock_skew_seconds), detail::cstr(options.trusted_root.dids_json()),
          options.require_post_quantum ? 1 : 0, &err),
      err);
}

// A credential's BitstringStatusList entry against the lists fetched
// ({URL: list}). Empty keys mean none.
inline std::string check_credential_status(const std::string& credential_json,
                                           const std::string& status_lists_json,
                                           const std::string& issuer_public_b64,
                                           const std::string& issuer_mldsa_public_b64,
                                           const std::string& now_iso, int64_t clock_skew_seconds) {
  char* err = nullptr;
  return detail::take(
      vouch_check_credential_status(detail::cstr(credential_json), detail::cstr(status_lists_json),
                                    issuer_public_b64.empty() ? nullptr : detail::cstr(issuer_public_b64),
                                    issuer_mldsa_public_b64.empty() ? nullptr : detail::cstr(issuer_mldsa_public_b64),
                                    detail::cstr(now_iso), clock_skew_seconds, &err),
      err);
}

// The bit a credentialStatus entry points at in a status list credential.
inline bool verify_status(const std::string& credential_status_json,
                          const std::string& status_list_credential_json) {
  char* err = nullptr;
  return detail::take(vouch_verify_status(detail::cstr(credential_status_json),
                                          detail::cstr(status_list_credential_json), &err),
                      err) == "true";
}

// The replay key of a credential (lowercase hex).
inline std::string replay_key(const std::string& issuer, const std::string& proof_value) {
  char* err = nullptr;
  return detail::take(vouch_replay_key(detail::cstr(issuer), detail::cstr(proof_value), &err), err);
}

// One delegation link. Empty optional values mean none.
inline std::string build_delegation_link(const std::string& issuer, const std::string& subject,
                                         const std::string& intent_json, const std::string& valid_from,
                                         const std::string& valid_until,
                                         const std::string& parent_proof_value) {
  char* err = nullptr;
  auto opt = [](const std::string& v) { return v.empty() ? nullptr : detail::cstr(v); };
  return detail::take(vouch_build_delegation_link(detail::cstr(issuer), detail::cstr(subject), detail::cstr(intent_json),
                                                  opt(valid_from), opt(valid_until), opt(parent_proof_value),
                                                  &err),
                      err);
}

// The time-bound rule over a delegation chain (a JSON array of links).
inline bool verify_chain_time_bound(const std::string& chain_json, const std::string& now_iso,
                                    int64_t clock_skew_seconds) {
  char* err = nullptr;
  return detail::take(vouch_verify_chain_time_bound(detail::cstr(chain_json), detail::cstr(now_iso), clock_skew_seconds,
                                                    &err),
                      err) == "true";
}

// A fleet chain (credential texts as a JSON array, root first), with the
// trusted root (who may issue the first credential, as {DID: base64 Ed25519
// key}; an empty object trusts nobody) and options: {"ok", "reason", "leaf",
// "rootDid"}. Each credential needs both proofs, Ed25519 and ML-DSA, by
// default. A did:key names only its Ed25519 key, so pin each issuer's ML-DSA
// key in the options as "mldsaKeys": {DID: "u..." Multikey}; a pinned key's
// proof is always required. "requirePostQuantum": false accepts a chain
// signed with the Ed25519 key alone.
inline std::string verify_delegated_chain(const std::string& credentials_json,
                                          const std::string& trusted_root_json,
                                          const std::string& options_json) {
  char* err = nullptr;
  return detail::take(vouch_verify_delegated_chain(detail::cstr(credentials_json), detail::cstr(trusted_root_json),
                                                   detail::cstr(options_json), &err),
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
  return detail::take(vouch_threshold_sign_share(detail::cstr(message_b64), detail::cstr(key_share_json), detail::cstr(nonces_b64),
                                                 detail::cstr(commitments_json), &err),
                      err);
}

inline std::string threshold_aggregate(const std::string& message_b64, const std::string& commitments_json,
                                       const std::string& shares_json, const std::string& group_public_key_json) {
  char* err = nullptr;
  return detail::take(vouch_threshold_aggregate(detail::cstr(message_b64), detail::cstr(commitments_json), detail::cstr(shares_json),
                                                detail::cstr(group_public_key_json), &err),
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
  return detail::take(vouch_recovery_split_secret(detail::cstr(secret_b64), static_cast<uint16_t>(threshold),
                                                  static_cast<uint16_t>(shares), &err),
                      err);
}

inline std::string recovery_combine_shares(const std::string& shares_json) {
  return detail::json_call(vouch_recovery_combine_shares, shares_json);
}

inline std::string recovery_split_identity(const std::string& seed_b64, int threshold, int shares) {
  detail::check_split(threshold, shares);
  char* err = nullptr;
  return detail::take(vouch_recovery_split_identity(detail::cstr(seed_b64), static_cast<uint16_t>(threshold),
                                                    static_cast<uint16_t>(shares), &err),
                      err);
}

inline std::string recovery_split_identity_keys(const std::string& identity_json, int threshold, int shares) {
  detail::check_split(threshold, shares);
  char* err = nullptr;
  return detail::take(vouch_recovery_split_identity_keys(detail::cstr(identity_json), static_cast<uint16_t>(threshold),
                                                         static_cast<uint16_t>(shares), &err),
                      err);
}

// Recover an identity from recovery shares (a JSON array). An empty did uses
// the DID the shares carry.
inline std::string recovery_recover_identity(const std::string& shares_json, const std::string& did) {
  char* err = nullptr;
  return detail::take(vouch_recovery_recover_identity(detail::cstr(shares_json), detail::cstr(did), &err), err);
}

// -- Post-quantum keys and the proof set -------------------------------------

// An ML-DSA key pair as JSON {secret_b64, public_b64, multikey}. level is
// "ML-DSA-44" (the default, also when empty), "ML-DSA-65" or "ML-DSA-87".
inline std::string generate_mldsa(const std::string& level = "") {
  char* err = nullptr;
  return detail::take(vouch_generate_mldsa(level.empty() ? nullptr : detail::cstr(level), &err), err);
}

// Sign bytes (base64) with an ML-DSA key; the signature, base64. The key's
// length says its level.
inline std::string mldsa_sign(const std::string& secret_b64, const std::string& public_b64,
                              const std::string& message_b64) {
  char* err = nullptr;
  return detail::take(
      vouch_mldsa_sign(detail::cstr(secret_b64), detail::cstr(public_b64), detail::cstr(message_b64), &err), err);
}

// Verify an ML-DSA signature (all base64). The key's length says its level;
// a key of no ML-DSA level throws VouchError.
inline bool mldsa_verify(const std::string& public_b64, const std::string& message_b64,
                         const std::string& signature_b64) {
  char* err = nullptr;
  return detail::take(vouch_mldsa_verify(detail::cstr(public_b64), detail::cstr(message_b64),
                                         detail::cstr(signature_b64), &err),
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
      vouch_sign_dual(detail::cstr(credential_json), detail::cstr(ed25519_seed_b64), detail::cstr(mldsa_secret_b64),
                      detail::cstr(mldsa_public_b64), detail::cstr(ed25519_vm), detail::cstr(mldsa_vm),
                      detail::cstr(created), &err),
      err);
}

// Idiomatic wrappers over the robotics C ABI. Each function takes and returns
// strings (JSON or base64), turns a NULL core result into a VouchError, and
// frees the heap strings the core hands back. The wire format is unchanged; this
// only removes the manual char*/err_out/free bookkeeping from callers.
//
// Robot credentials carry two proofs by default: the Ed25519 proof and an
// ML-DSA-44 proof beside it. A builder's params_json gives the signer's
// "mldsaSecretKey" and "mldsaPublicKey" (standard base64), or "postQuantum":
// false to sign with the Ed25519 key alone; with neither it refuses. Every
// check that reads a signature takes a last post_quantum_json argument:
// {"mldsaKeys": {DID: ML-DSA Multikey}, "requirePostQuantum": bool}. Empty
// keeps the default rule, which requires the ML-DSA proof: pin the issuer's
// ML-DSA key in mldsaKeys, or set requirePostQuantum false to accept the
// Ed25519 proof alone.
namespace robotics {

// Mint a RobotIdentityCredential from a robot seed and params JSON. Returns the
// signed credential JSON.
// The robot signs its own identity credential.
inline std::string mint_robot_identity(const std::string& robot_seed_b64,
                                 const std::string& params_json) {
  char* err = nullptr;
  return detail::take(
      vouch_robotics_mint_identity(detail::cstr(robot_seed_b64), detail::cstr(params_json), &err), err);
}

// An optional C string: empty means "not given" (NULL).
inline const char* opt_cstr(const std::string& s) { return s.empty() ? nullptr : detail::cstr(s); }

// Verify a RobotIdentityCredential at the host clock. The public key is
// trusted for `issuer_did` (leave empty only for a did:key robot). Returns the
// credentialSubject JSON or "null".
inline std::string verify_robot_identity(const std::string& credential_json,
                                   const std::string& public_b64,
                                   const std::string& issuer_did = "", const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_identity(detail::cstr(credential_json), detail::cstr(public_b64),
                                                     opt_cstr(issuer_did), opt_cstr(post_quantum_json), &err),
                      err);
}

// Build a signed physical capability scope credential. Returns the credential
// JSON.
inline std::string build_physical_scope_credential(const std::string& signer_seed_b64,
                               const std::string& params_json) {
  char* err = nullptr;
  return detail::take(
      vouch_robotics_build_scope(detail::cstr(signer_seed_b64), detail::cstr(params_json), &err), err);
}

// Check a physical action against a SIGNED physical capability scope
// credential, which is verified first (bound to its issuer, `public_b64`
// trusted for `issuer_did`; for `robot_did` when given). Returns JSON {ok,
// reasons}.
inline std::string check_signed_physical_action(const std::string& scope_credential_json,
                                const std::string& action_json, const std::string& public_b64,
                                const std::string& issuer_did = "",
                                const std::string& robot_did = "", const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(
      vouch_robotics_check_action(detail::cstr(scope_credential_json), detail::cstr(action_json),
                                  detail::cstr(public_b64), opt_cstr(issuer_did),
                                  opt_cstr(robot_did), opt_cstr(post_quantum_json), &err),
      err);
}

// Verify a scannable robot passport URI at `now_iso`. The public key is trusted
// for `issuer_did` (leave empty only for a did:key issuer).
inline std::string verify_passport(const std::string& uri, const std::string& public_b64,
                                   const std::string& now_iso,
                                   const std::string& issuer_did = "", const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_passport(detail::cstr(uri), detail::cstr(public_b64),
                                                     detail::cstr(now_iso), opt_cstr(issuer_did),
                                                     opt_cstr(post_quantum_json), &err),
                      err);
}

// Check a set of robot credentials against a named regulatory profile. Returns
// the report JSON {profileId, regime, conforms, satisfiedCount, totalCount,
// requirements}.
inline std::string check_conformance(const std::string& credentials_json,
                                     const std::string& profile_id) {
  char* err = nullptr;
  return detail::take(
      vouch_robotics_check_conformance(detail::cstr(credentials_json), detail::cstr(profile_id), &err),
      err);
}

// Sign a point-in-time conformance attestation over a report. Returns the signed
// credential JSON.
inline std::string build_conformance_attestation(const std::string& signer_seed_b64,
                                                 const std::string& params_json) {
  char* err = nullptr;
  return detail::take(
      vouch_robotics_build_conformance_attestation(detail::cstr(signer_seed_b64),
                                                   detail::cstr(params_json), &err),
      err);
}

// Verify a conformance attestation and its bound report digest. Returns the
// credentialSubject JSON.
inline std::string verify_conformance_attestation(const std::string& credential_json,
                                                  const std::string& public_b64,
                                                  const std::string& issuer_did = "", const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(
      vouch_robotics_verify_conformance_attestation(detail::cstr(credential_json), detail::cstr(public_b64),
                                                    opt_cstr(issuer_did), opt_cstr(post_quantum_json), &err),
      err);
}

// Attach a hybrid post-quantum proof (Ed25519 + ML-DSA-44) to a robot
// credential. Returns the re-signed credential JSON.
inline std::string sign_robot_post_quantum(const std::string& credential_json,
                           const std::string& ed25519_seed_b64,
                           const std::string& mldsa_secret_b64,
                           const std::string& mldsa_public_b64,
                           const std::string& created_iso) {
  char* err = nullptr;
  return detail::take(
      vouch_robotics_sign_pq(detail::cstr(credential_json), detail::cstr(ed25519_seed_b64),
                             detail::cstr(mldsa_secret_b64), detail::cstr(mldsa_public_b64),
                             detail::cstr(created_iso), &err),
      err);
}

// Verify a robot credential carrying a hybrid proof set, with the issuer's
// ML-DSA public key. A classical (Ed25519-only) credential is refused unless
// require_post_quantum is false and the ML-DSA key is empty.
inline bool verify_robot_credential(const std::string& credential_json,
                                    const std::string& ed25519_public_b64,
                                    const std::string& mldsa_public_b64 = "",
                                    const std::string& issuer_did = "",
                                    const std::string& now_iso = "",
                                    bool require_post_quantum = true) {
  char* err = nullptr;
  std::string result = detail::take(
      vouch_robotics_verify_robot_credential(detail::cstr(credential_json),
                                             detail::cstr(ed25519_public_b64),
                                             opt_cstr(mldsa_public_b64),
                                             opt_cstr(issuer_did),
                                             opt_cstr(now_iso), require_post_quantum ? 1 : 0, &err),
      err);
  return result == "true";
}

// Authorize an infrastructure access request offline against an operator grant.
// params_json carries {grant, request, operatorDid?, robotDid?, seenNonces?, now?}.
// Pass the operator and robot public keys (base64). Returns {ok, reasons, nonce}.
inline std::string authorize_access(const std::string& params_json,
                                    const std::string& operator_public_b64,
                                    const std::string& robot_public_b64, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(
      vouch_robotics_authorize_access(detail::cstr(params_json), detail::cstr(operator_public_b64),
                                      detail::cstr(robot_public_b64), opt_cstr(post_quantum_json), &err),
      err);
}

// Verify a fused-sensor provenance attestation. Pass the robot public key
// (base64) and, optionally, the raw fused output as multibase to reproduce its
// hash (leave empty to skip that check). Returns the subject JSON or "null".
inline std::string verify_fused_attestation(const std::string& credential_json,
                                            const std::string& public_b64,
                                            const std::string& fused_output_mb = "",
                                            const std::string& issuer_did = "", const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(
      vouch_robotics_verify_fused_attestation(detail::cstr(credential_json), detail::cstr(public_b64),
                                              opt_cstr(fused_output_mb),
                                              opt_cstr(issuer_did), opt_cstr(post_quantum_json), &err),
      err);
}

// Verify a robot wear attestation. Pass the robot public key (base64). Returns
// the subject JSON or "null".
inline std::string verify_wear_attestation(const std::string& credential_json,
                                           const std::string& public_b64,
                                           const std::string& issuer_did = "", const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_wear_attestation(
                          detail::cstr(credential_json), detail::cstr(public_b64), opt_cstr(issuer_did), opt_cstr(post_quantum_json), &err),
                      err);
}

// Derive a physical capability scope narrowed for a wear level. params_json
// carries {scope, wearLevel}. Returns the narrowed scope JSON.
inline std::string attenuate_for_wear(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_attenuate_for_wear(detail::cstr(params_json), &err), err);
}

// Verify bystander-consent evidence. params_json carries {evidence, captureMb?,
// consentTokens?, bystanderKeys?, now?}. Pass the robot public key (base64).
// Returns the subject JSON or "null".
inline std::string verify_consent_evidence(const std::string& params_json,
                                           const std::string& robot_public_b64, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(
      vouch_robotics_verify_consent_evidence(detail::cstr(params_json), detail::cstr(robot_public_b64), opt_cstr(post_quantum_json), &err),
      err);
}

// Verify a cross-embodiment continuity chain. params_json carries the chain and
// options. Pass the agent public key (base64). Returns the result JSON.
inline std::string verify_continuity_chain(const std::string& params_json,
                                           const std::string& agent_public_b64, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(
      vouch_robotics_verify_continuity_chain(detail::cstr(params_json), detail::cstr(agent_public_b64), opt_cstr(post_quantum_json), &err),
      err);
}

// Verify a physical custody handoff chain. params_json carries the chain, the
// actor keys, and options. Returns the result JSON.
inline std::string verify_handoff_chain(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_handoff_chain(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}


// ---- parity: ODD, handover, validity witness, snapshot freshness, signed status ----

// Sign a black-box head. params: {robotDid, logHead, entryCount, validFrom, validUntil?}. Returns the signed credential JSON.
inline std::string build_blackbox_head(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_blackbox_head(detail::cstr(seed_b64), detail::cstr(params_json), &err), err);
}

// Verify a black-box log against the robot's signed head. params: {head, entries, genesisPrevHash?}. Pass the robot public key (base64), its DID (empty only for a did:key robot), and the moment to check at (now_iso, RFC 3339 UTC; empty for the host clock). Returns {ok, reason}.
inline std::string verify_blackbox_head(const std::string& params_json, const std::string& public_b64,
                         const std::string& issuer_did = "", const std::string& now_iso = "", const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(
      vouch_robotics_verify_blackbox_head(detail::cstr(params_json), detail::cstr(public_b64), opt_cstr(issuer_did),
                                          opt_cstr(now_iso), opt_cstr(post_quantum_json), &err), err);
}

// Verify a perception log segment against its signed attestation. params: {entries, attestation, genesisPrevHash?}. now_iso is the moment to check at (RFC 3339 UTC; empty for the host clock). Returns {ok, reason}.
inline std::string verify_perception_segment(const std::string& params_json, const std::string& public_b64,
                         const std::string& issuer_did = "", const std::string& now_iso = "", const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(
      vouch_robotics_verify_perception_segment(detail::cstr(params_json), detail::cstr(public_b64), opt_cstr(issuer_did),
                                               opt_cstr(now_iso), opt_cstr(post_quantum_json), &err), err);
}

// Sign a custody release. params: {releaserDid, taskId, toActor, releasedAt}.
inline std::string build_release(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_release(detail::cstr(seed_b64), detail::cstr(params_json), &err), err);
}

// Verify a lease chain root to leaf. params: {leases, publicKeys, expectedRobot, rootIssuers, now?}. Returns {ok, leaf}.
inline std::string verify_lease_chain(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_lease_chain(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Sign an OperatingDomainCredential. params: {operatorDid, robotDid, domain, validFrom, validUntil?}.
inline std::string build_odd_credential(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_odd_credential(detail::cstr(seed_b64), detail::cstr(params_json), &err), err);
}

// Verify an OperatingDomainCredential. params: {credential, publicKeys, robotDid?, trustedOperators?, now?}. Returns {ok, domain}.
inline std::string verify_odd_credential(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_odd_credential(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Check observed operating parameters against a domain. params: {domain, observed}. Returns {ok, reasons}.
inline std::string check_in_domain(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_check_in_domain(detail::cstr(params_json), &err), err);
}

// Sign an ODDConformanceAttestation. params: {robotDid, domain, observed, intervalIndex, validFrom, validUntil?}.
inline std::string build_odd_conformance(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_odd_conformance(detail::cstr(seed_b64), detail::cstr(params_json), &err), err);
}

// Verify an ODDConformanceAttestation against the certified domain. params: {credential, publicKeys, domain, now?}. Returns {ok, subject}.
inline std::string verify_odd_conformance(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_odd_conformance(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Sign a HumanHandoverCredential. params: {robotDid, recipient, objectId, forceN, speedMps, scope?, validFrom, validUntil?}.
inline std::string build_human_handover(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_human_handover(detail::cstr(seed_b64), detail::cstr(params_json), &err), err);
}

// Verify a HumanHandoverCredential. params: {credential, publicKeys, scope?, now?}. Returns {ok, subject}.
inline std::string verify_human_handover(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_human_handover(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Sign a HandoverAcknowledgement. params: {recipientDid, handover, validFrom}.
inline std::string build_handover_ack(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_handover_ack(detail::cstr(seed_b64), detail::cstr(params_json), &err), err);
}

// Verify a HandoverAcknowledgement. params: {credential, publicKeys, handover, now?}. Returns {ok, subject}.
inline std::string verify_handover_ack(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_handover_ack(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Sign a PAD-120 valid-set root. params: {authorityDid, validIds, epoch, created}.
inline std::string build_validity_root(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_validity_root(detail::cstr(seed_b64), detail::cstr(params_json), &err), err);
}

// Build a validity witness. params: {validIds, credentialId}.
inline std::string build_validity_witness(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_validity_witness(detail::cstr(params_json), &err), err);
}

// Verify a validity witness. params: {witness, signedRoot, publicKeys, credentialId, verifierEpoch, tier?, maxEpochGap?, seenEpoch?, now?}. Returns {ok, epoch}.
inline std::string verify_validity_witness(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_validity_witness(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// The verified bounded-staleness gate. params: {tier, credentialStatus?, snapshot?, credentialIssuer, publicKeys, now?, budgetSeconds?, clockSkewSeconds?}. Returns the verdict.
inline std::string evaluate_snapshot_freshness(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_evaluate_snapshot_freshness(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

namespace internal {

// The status check as one JSON request: check_robot_credential_status builds it.
inline std::string check_credential_status_signed(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_check_credential_status_signed(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

}  // namespace internal

// Verify a passport and return its summary with the verified issuer. params: {passport (object or URI), publicKeys, trustedIssuers?, now?}. Returns {ok, summary}.
inline std::string verify_passport_summary(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_passport_summary(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Sign a SwarmMembershipCredential. params: {coordinatorDid, swarmId, robotDid, role?, validFrom, validUntil?}.
inline std::string build_swarm_membership(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_swarm_membership(detail::cstr(seed_b64), detail::cstr(params_json), &err), err);
}

// Verify a SwarmMembershipCredential. params: {credential, publicKeys, swarmId?, coordinatorDid?, now?}. Returns {ok, subject}.
inline std::string verify_swarm_membership(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_swarm_membership(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Sign a CollectiveActionAttestation. params: {coordinatorDid, swarmId, action, participants, validFrom, validUntil?}.
inline std::string build_collective_action(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_collective_action(detail::cstr(seed_b64), detail::cstr(params_json), &err), err);
}

// Verify a CollectiveActionAttestation. params: {credential, publicKeys, memberships?, now?}. Returns {ok, unverified}.
inline std::string verify_collective_action(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_collective_action(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Sign a ControlHandoffCredential. params: {robotDid, fromController, toController, mode, validFrom, validUntil?, prevHandoffId?, credentialId}.
inline std::string build_control_handoff(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_control_handoff(detail::cstr(seed_b64), detail::cstr(params_json), &err), err);
}

// Verify a ControlHandoffCredential. params: {credential, publicKeys, robotDid?, now?}. Returns {ok, subject}.
inline std::string verify_control_handoff(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_control_handoff(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Verify a control handoff chain. params: {handoffs, publicKeys, robotDid, originController?, now?}. Returns {ok, currentController}.
inline std::string verify_control_chain(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_control_chain(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// The controller in charge at a time. params: {handoffs, at}. Returns {controller}.
inline std::string controller_at(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_controller_at(detail::cstr(params_json), &err), err);
}

// Check the control timeline is continuous. params: {handoffs}. Returns {ok, gaps, overlaps}.
inline std::string check_control_continuity(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_check_control_continuity(detail::cstr(params_json), &err), err);
}

// Core `robotics_build_safety_evidence` over the C ABI.
inline std::string build_safety_evidence(const std::string& signer_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_safety_evidence(detail::cstr(signer_seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_safety_evidence` over the C ABI. Empty issuer_did means absent.
inline std::string verify_safety_evidence(const std::string& credential_json, const std::string& robot_public_b64, const std::string& entries_json, const std::string& issuer_did, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_safety_evidence(detail::cstr(credential_json), detail::cstr(robot_public_b64), detail::cstr(entries_json), opt_cstr(issuer_did), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_config_hash` over the C ABI.
inline std::string config_hash(const std::string& config_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_config_hash(detail::cstr(config_json), &err), err);
}

// Core `robotics_build_provenance` over the C ABI.
inline std::string build_provenance_attestation(const std::string& signer_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_provenance(detail::cstr(signer_seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_provenance` over the C ABI. Empty config_json, issuer_did, now_iso means absent.
inline std::string verify_provenance_attestation(const std::string& attestation_json, const std::string& public_key_b64, const std::string& config_json, const std::string& issuer_did, const std::string& now_iso, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_provenance(detail::cstr(attestation_json), detail::cstr(public_key_b64), opt_cstr(config_json), opt_cstr(issuer_did), opt_cstr(now_iso), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_attenuates` over the C ABI.
inline std::string attenuates(const std::string& parent_json, const std::string& child_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_attenuates(detail::cstr(parent_json), detail::cstr(child_json), &err), err);
}

// Core `robotics_build_hello` over the C ABI.
inline std::string build_hello(const std::string& signer_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_hello(detail::cstr(signer_seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_build_accept` over the C ABI.
inline std::string build_accept(const std::string& signer_seed_b64, const std::string& hello_json, const std::string& hello_public_key_b64, const std::string& policy_json, const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_accept(detail::cstr(signer_seed_b64), detail::cstr(hello_json), detail::cstr(hello_public_key_b64), detail::cstr(policy_json), detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_verify_accept` over the C ABI. Empty expected_nonce, policy_json, responder_did, now_iso means absent.
inline std::string verify_accept(const std::string& accept_json, const std::string& accept_public_key_b64, const std::string& hello_json, const std::string& expected_nonce, const std::string& policy_json, const std::string& responder_did, const std::string& now_iso, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_accept(detail::cstr(accept_json), detail::cstr(accept_public_key_b64), detail::cstr(hello_json), opt_cstr(expected_nonce), opt_cstr(policy_json), opt_cstr(responder_did), opt_cstr(now_iso), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_build_confirm` over the C ABI. params_json carries only the
// signer's post-quantum keys: {"mldsaSecretKey", "mldsaPublicKey"} (standard
// base64) to sign with both proofs, or {"postQuantum": false} for the Ed25519
// proof alone.
inline std::string build_confirm(const std::string& signer_seed_b64, const std::string& from_did, const std::string& session_json, const std::string& created, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_confirm(detail::cstr(signer_seed_b64), detail::cstr(from_did), detail::cstr(session_json), detail::cstr(created), detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_confirm` over the C ABI. Empty initiator_did, now_iso means absent.
inline std::string verify_confirm(const std::string& confirm_json, const std::string& confirm_public_key_b64, const std::string& accept_json, const std::string& initiator_did, const std::string& now_iso, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_confirm(detail::cstr(confirm_json), detail::cstr(confirm_public_key_b64), detail::cstr(accept_json), opt_cstr(initiator_did), opt_cstr(now_iso), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_genesis_prev_hash` over the C ABI.
inline std::string genesis_prev_hash() {
  char* err = nullptr;
  return detail::take(vouch_robotics_genesis_prev_hash(&err), err);
}

// Core `robotics_blackbox_append` over the C ABI.
inline std::string blackbox_append_entry(const std::string& key_b64, uint64_t seq, const std::string& event, const std::string& payload_json, const std::string& timestamp, const std::string& prev_hash) {
  char* err = nullptr;
  return detail::take(vouch_robotics_blackbox_append(detail::cstr(key_b64), seq, detail::cstr(event), detail::cstr(payload_json), detail::cstr(timestamp), detail::cstr(prev_hash), &err), err);
}

// Core `robotics_blackbox_open` over the C ABI.
inline std::string blackbox_open_entry(const std::string& entry_json, const std::string& key_b64) {
  char* err = nullptr;
  return detail::take(vouch_robotics_blackbox_open(detail::cstr(entry_json), detail::cstr(key_b64), &err), err);
}

// Core `robotics_verify_chain` over the C ABI. Empty genesis_prev_hash means absent.
// Checks the black-box log's hash chain.
inline std::string verify_blackbox_chain(const std::string& entries_json, const std::string& genesis_prev_hash) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_chain(detail::cstr(entries_json), opt_cstr(genesis_prev_hash), &err), err);
}

// Core `robotics_build_killswitch` over the C ABI.
inline std::string build_killswitch_credential(const std::string& authority_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_killswitch(detail::cstr(authority_seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_killswitch` over the C ABI. Empty trusted_authorities_json, issuer_did, now_iso means absent.
inline std::string verify_killswitch_credential(const std::string& credential_json, const std::string& public_key_b64, const std::string& trusted_authorities_json, const std::string& issuer_did, const std::string& now_iso, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_killswitch(detail::cstr(credential_json), detail::cstr(public_key_b64), opt_cstr(trusted_authorities_json), opt_cstr(issuer_did), opt_cstr(now_iso), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_build_passport` over the C ABI.
inline std::string build_passport(const std::string& signer_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_passport(detail::cstr(signer_seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_encode_passport` over the C ABI.
inline std::string encode_passport(const std::string& passport_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_encode_passport(detail::cstr(passport_json), &err), err);
}

// Core `robotics_decode_passport` over the C ABI.
inline std::string decode_passport(const std::string& uri) {
  char* err = nullptr;
  return detail::take(vouch_robotics_decode_passport(detail::cstr(uri), &err), err);
}

// Core `robotics_motion_digest` over the C ABI.
inline std::string motion_digest(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_motion_digest(detail::cstr(params_json), &err), err);
}

// Core `robotics_validate_motion_digest` over the C ABI.
inline std::string validate_motion_digest(const std::string& digest_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_validate_motion_digest(detail::cstr(digest_json), &err), err);
}

// Core `robotics_build_heartbeat` over the C ABI.
inline std::string build_robot_heartbeat(const std::string& robot_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_heartbeat(detail::cstr(robot_seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_heartbeat` over the C ABI. Empty issuer_did, now_iso means absent.
inline std::string verify_robot_heartbeat(const std::string& credential_json, const std::string& robot_public_key_b64, const std::string& issuer_did, const std::string& now_iso, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_heartbeat(detail::cstr(credential_json), detail::cstr(robot_public_key_b64), opt_cstr(issuer_did), opt_cstr(now_iso), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_is_live` over the C ABI. A heartbeat is live only when its
// motion summary says scopeChecked true.
inline std::string is_live(const std::string& credential_json, const std::string& now_iso, int64_t interval_seconds, bool has_interval_seconds, int64_t grace_intervals) {
  char* err = nullptr;
  return detail::take(vouch_robotics_is_live(detail::cstr(credential_json), detail::cstr(now_iso), interval_seconds, has_interval_seconds, grace_intervals, &err), err);
}

// Core `robotics_build_status_entry` over the C ABI. Empty entry_id means absent.
inline std::string build_status_list_entry(const std::string& status_list_credential, int64_t status_list_index, const std::string& status_purpose, const std::string& entry_id) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_status_entry(detail::cstr(status_list_credential), status_list_index, detail::cstr(status_purpose), opt_cstr(entry_id), &err), err);
}

// Core `robotics_attach_status` over the C ABI.
// The credential comes first, then the seed.
inline std::string attach_credential_status(const std::string& credential_json, const std::string& signer_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_attach_status(detail::cstr(credential_json), detail::cstr(signer_seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_check_status` over the C ABI. It reads the status bit alone
// and checks NO signature on the list. check_robot_credential_status checks
// the list's signature too.
inline std::string check_status(const std::string& credential_json, const std::string& status_list_credential_json, const std::string& status_purpose) {
  char* err = nullptr;
  return detail::take(vouch_robotics_check_status(detail::cstr(credential_json), detail::cstr(status_list_credential_json), detail::cstr(status_purpose), &err), err);
}

// Core `robotics_safety_append` over the C ABI.
inline std::string safety_append_entry(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_safety_append(detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_safety_log` over the C ABI. Empty genesis_prev_hash means absent.
inline std::string verify_safety_log(const std::string& entries_json, const std::string& genesis_prev_hash) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_safety_log(detail::cstr(entries_json), opt_cstr(genesis_prev_hash), &err), err);
}

// Core `robotics_summarize_safety` over the C ABI. Empty head means absent.
inline std::string summarize_entries(const std::string& entries_json, const std::string& head) {
  char* err = nullptr;
  return detail::take(vouch_robotics_summarize_safety(detail::cstr(entries_json), opt_cstr(head), &err), err);
}

// Core `robotics_build_safety_record` over the C ABI.
inline std::string build_safety_record(const std::string& signer_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_safety_record(detail::cstr(signer_seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_safety_record` over the C ABI. Empty entries_json, issuer_did, now_iso means absent.
inline std::string verify_safety_record(const std::string& credential_json, const std::string& public_key_b64, const std::string& entries_json, const std::string& issuer_did, const std::string& now_iso, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_safety_record(detail::cstr(credential_json), detail::cstr(public_key_b64), opt_cstr(entries_json), opt_cstr(issuer_did), opt_cstr(now_iso), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_hash_frame` over the C ABI.
inline std::string hash_frame(const std::string& frame_b64) {
  char* err = nullptr;
  return detail::take(vouch_robotics_hash_frame(detail::cstr(frame_b64), &err), err);
}

// Core `robotics_perception_record` over the C ABI.
inline std::string perception_record_entry(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_perception_record(detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_perception_log` over the C ABI. Empty genesis_prev_hash means absent.
inline std::string verify_perception_log(const std::string& entries_json, const std::string& genesis_prev_hash) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_perception_log(detail::cstr(entries_json), opt_cstr(genesis_prev_hash), &err), err);
}

// Core `robotics_build_perception` over the C ABI.
inline std::string build_perception_attestation(const std::string& robot_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_perception(detail::cstr(robot_seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_perception` over the C ABI. Empty frame_mb, issuer_did, now_iso means absent.
inline std::string verify_perception_attestation(const std::string& credential_json, const std::string& public_key_b64, const std::string& frame_mb, const std::string& issuer_did, const std::string& now_iso, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_perception(detail::cstr(credential_json), detail::cstr(public_key_b64), opt_cstr(frame_mb), opt_cstr(issuer_did), opt_cstr(now_iso), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_build_lease` over the C ABI.
inline std::string build_delegation_lease(const std::string& signer_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_lease(detail::cstr(signer_seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_lease` over the C ABI. Empty now_iso, parent_scope_json, issuer_did means absent.
inline std::string verify_delegation_lease(const std::string& credential_json, const std::string& public_key_b64, const std::string& now_iso, const std::string& parent_scope_json, const std::string& issuer_did, const std::string& expected_robot, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_lease(detail::cstr(credential_json), detail::cstr(public_key_b64), opt_cstr(now_iso), opt_cstr(parent_scope_json), opt_cstr(issuer_did), detail::cstr(expected_robot), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_lease_permits` over the C ABI.
inline std::string lease_permits(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_lease_permits(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_build_action_approval` over the C ABI.
inline std::string build_action_approval(const std::string& approver_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_action_approval(detail::cstr(approver_seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_action_authorization` over the C ABI.
inline std::string verify_action_authorization(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_action_authorization(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_build_ownership_transfer` over the C ABI.
inline std::string build_ownership_transfer(const std::string& current_owner_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_ownership_transfer(detail::cstr(current_owner_seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_ownership_transfer` over the C ABI. Empty issuer_did, robot_did, now_iso means absent.
inline std::string verify_ownership_transfer(const std::string& credential_json, const std::string& public_key_b64, const std::string& issuer_did, const std::string& robot_did, const std::string& now_iso, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_ownership_transfer(detail::cstr(credential_json), detail::cstr(public_key_b64), opt_cstr(issuer_did), opt_cstr(robot_did), opt_cstr(now_iso), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_verify_custody_chain` over the C ABI.
// Who owns the robot, sale by sale.
inline std::string verify_ownership_chain(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_custody_chain(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_build_key_rotation` over the C ABI.
inline std::string build_key_rotation(const std::string& old_key_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_key_rotation(detail::cstr(old_key_seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_key_rotation` over the C ABI. Empty robot_did, now_iso means absent.
inline std::string verify_key_rotation(const std::string& credential_json, const std::string& old_public_key_b64, const std::string& robot_did, const std::string& now_iso, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_key_rotation(detail::cstr(credential_json), detail::cstr(old_public_key_b64), opt_cstr(robot_did), opt_cstr(now_iso), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_verify_key_history` over the C ABI.
inline std::string verify_key_history(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_key_history(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_build_decommission` over the C ABI.
inline std::string build_decommission(const std::string& signer_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_decommission(detail::cstr(signer_seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_decommission` over the C ABI. Empty trusted_authorities_json, issuer_did, now_iso means absent.
inline std::string verify_decommission(const std::string& credential_json, const std::string& public_key_b64, const std::string& trusted_authorities_json, const std::string& issuer_did, const std::string& now_iso, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_decommission(detail::cstr(credential_json), detail::cstr(public_key_b64), opt_cstr(trusted_authorities_json), opt_cstr(issuer_did), opt_cstr(now_iso), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_report_digest` over the C ABI.
inline std::string report_digest(const std::string& report_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_report_digest(detail::cstr(report_json), &err), err);
}

// Core `robotics_is_pq` over the C ABI.
inline std::string is_post_quantum(const std::string& credential_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_is_pq(detail::cstr(credential_json), &err), err);
}

// Core `robotics_verify_pq` over the C ABI.
inline std::string verify_robot_post_quantum(const std::string& credential_json, const std::string& ed25519_public_b64, const std::string& mldsa_public_b64) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_pq(detail::cstr(credential_json), detail::cstr(ed25519_public_b64), detail::cstr(mldsa_public_b64), &err), err);
}

// Core `robotics_migrate_to_pq` over the C ABI.
inline std::string migrate_to_post_quantum(const std::string& credential_json, const std::string& ed25519_seed_b64, const std::string& mldsa_secret_b64, const std::string& mldsa_public_b64, const std::string& created) {
  char* err = nullptr;
  return detail::take(vouch_robotics_migrate_to_pq(detail::cstr(credential_json), detail::cstr(ed25519_seed_b64), detail::cstr(mldsa_secret_b64), detail::cstr(mldsa_public_b64), detail::cstr(created), &err), err);
}

// Core `robotics_build_embodiment` over the C ABI.
inline std::string build_embodiment(const std::string& agent_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_embodiment(detail::cstr(agent_seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_embodiment` over the C ABI. Empty issuer_did, now_iso means absent.
inline std::string verify_embodiment(const std::string& credential_json, const std::string& agent_public_key_b64, const std::string& issuer_did, const std::string& now_iso, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_embodiment(detail::cstr(credential_json), detail::cstr(agent_public_key_b64), opt_cstr(issuer_did), opt_cstr(now_iso), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_check_no_fork` over the C ABI.
inline std::string check_no_fork(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_check_no_fork(detail::cstr(params_json), &err), err);
}

// Any robotics facade by name (`vouch_robotics_call`), for example the segment
// entry points verify_log_segment, finish_log_segments, finish_log_segments_head
// and check_no_fork_segment. The request holds the facade's arguments in camelCase.
inline std::string call(const std::string& name, const std::string& request_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_call(detail::cstr(name), detail::cstr(request_json), &err), err);
}

// The reference a robot record gives to another signed record (docs/robotics.md,
// "Referring to a signed record"): one proof gives its proofValue, and the
// Ed25519 and ML-DSA proof set gives "u" + base64url SHA-256 of the JCS
// {cryptosuite: proofValue} over both proofs. Any other record gives an empty
// string. record_json is the signed record.
inline std::string proof_reference(const std::string& record_json) {
  using Json = detail::Json;
  Json params = Json::object();
  params.set("record", Json::parse(record_json));
  Json request = Json::object();
  request.set("params", std::move(params));
  return Json::parse(call("proof_reference", request.dump())).as_text_or_empty();
}

// `call` with the host's limits for the log and history facades (0 keeps the
// default of 64 MiB and 1,000,000 items; refused above 1 GiB and 50,000,000).
inline std::string call_limited(const std::string& name, const std::string& request_json,
                                uint64_t max_input_bytes, uint64_t max_items) {
  char* err = nullptr;
  return detail::take(vouch_robotics_call_limited(detail::cstr(name), detail::cstr(request_json),
                                                  max_input_bytes, max_items, &err), err);
}

// Core `robotics_build_handoff` over the C ABI.
inline std::string build_handoff(const std::string& receiver_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_handoff(detail::cstr(receiver_seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_handoff` over the C ABI. Empty issuer_did, now_iso means absent.
inline std::string verify_handoff(const std::string& credential_json, const std::string& receiver_public_key_b64, const std::string& issuer_did, const std::string& now_iso, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_handoff(detail::cstr(credential_json), detail::cstr(receiver_public_key_b64), opt_cstr(issuer_did), opt_cstr(now_iso), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_holder_at` over the C ABI.
inline std::string holder_at(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_holder_at(detail::cstr(params_json), &err), err);
}

// Core `robotics_locate_condition_change` over the C ABI.
inline std::string locate_condition_change(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_locate_condition_change(detail::cstr(params_json), &err), err);
}

// Core `robotics_build_access_grant` over the C ABI.
inline std::string build_access_grant(const std::string& operator_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_access_grant(detail::cstr(operator_seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_access_grant` over the C ABI.
inline std::string verify_access_grant(const std::string& credential_json, const std::string& operator_public_key_b64, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_access_grant(detail::cstr(credential_json), detail::cstr(operator_public_key_b64), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_build_access_request` over the C ABI.
inline std::string build_access_request(const std::string& robot_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_access_request(detail::cstr(robot_seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_attenuates_grant` over the C ABI.
inline std::string attenuates_grant(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_attenuates_grant(detail::cstr(params_json), &err), err);
}

// Core `robotics_fusion_inputs_digest` over the C ABI.
inline std::string fusion_inputs_digest(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_fusion_inputs_digest(detail::cstr(params_json), &err), err);
}

// Core `robotics_hash_fused_output` over the C ABI.
inline std::string hash_fused_output(const std::string& output_b64) {
  char* err = nullptr;
  return detail::take(vouch_robotics_hash_fused_output(detail::cstr(output_b64), &err), err);
}

// Core `robotics_build_fused_attestation` over the C ABI.
inline std::string build_fused_attestation(const std::string& robot_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_fused_attestation(detail::cstr(robot_seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_fusion_inputs` over the C ABI.
inline std::string verify_fusion_inputs(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_fusion_inputs(detail::cstr(params_json), &err), err);
}

// Core `robotics_build_wear_attestation` over the C ABI.
inline std::string build_wear_attestation(const std::string& robot_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_wear_attestation(detail::cstr(robot_seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_wear_chain` over the C ABI.
inline std::string verify_wear_chain(const std::string& params_json, const std::string& public_key_b64, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_wear_chain(detail::cstr(params_json), detail::cstr(public_key_b64), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_hash_capture` over the C ABI.
inline std::string hash_capture(const std::string& capture_b64) {
  char* err = nullptr;
  return detail::take(vouch_robotics_hash_capture(detail::cstr(capture_b64), &err), err);
}

// Core `robotics_build_consent_token` over the C ABI.
inline std::string build_consent_token(const std::string& bystander_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_consent_token(detail::cstr(bystander_seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_consent_token` over the C ABI.
inline std::string verify_consent_token(const std::string& params_json, const std::string& bystander_public_key_b64, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_consent_token(detail::cstr(params_json), detail::cstr(bystander_public_key_b64), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_build_consent_evidence` over the C ABI.
inline std::string build_consent_evidence(const std::string& robot_seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_consent_evidence(detail::cstr(robot_seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_passport_json` over the C ABI. Empty issuer_did means absent.
inline std::string verify_passport_json(const std::string& passport_json, const std::string& public_key_b64, const std::string& now_iso, const std::string& issuer_did, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_passport_json(detail::cstr(passport_json), detail::cstr(public_key_b64), detail::cstr(now_iso), opt_cstr(issuer_did), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_build_revocation_accumulator_root` over the C ABI.
inline std::string build_revocation_accumulator_root(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_revocation_accumulator_root(detail::cstr(seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_build_conditional_revocation` over the C ABI.
inline std::string build_conditional_revocation(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_conditional_revocation(detail::cstr(seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_build_revocation_renewal` over the C ABI.
inline std::string build_revocation_renewal(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_revocation_renewal(detail::cstr(seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_bind_credential_to_bundle` over the C ABI.
inline std::string bind_credential_to_bundle(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_bind_credential_to_bundle(detail::cstr(seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_build_custody_transfer` over the C ABI.
// A relay takes a data bundle in its care.
inline std::string build_bundle_custody_transfer(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_custody_transfer(detail::cstr(seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_build_time_quality_attestation` over the C ABI.
inline std::string build_time_quality_attestation(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_time_quality_attestation(detail::cstr(seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_build_autonomy_schedule` over the C ABI.
inline std::string build_autonomy_schedule(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_autonomy_schedule(detail::cstr(seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_build_integrity_risk_attestation` over the C ABI.
inline std::string build_integrity_risk_attestation(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_integrity_risk_attestation(detail::cstr(seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_build_freshness_token` over the C ABI.
inline std::string build_freshness_token(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_freshness_token(detail::cstr(seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_build_geoscoped_grant` over the C ABI.
inline std::string build_geoscoped_grant(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_geoscoped_grant(detail::cstr(seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_build_range_observation` over the C ABI.
inline std::string build_range_observation(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_range_observation(detail::cstr(seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_build_proof_of_location` over the C ABI.
inline std::string build_proof_of_location(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_proof_of_location(detail::cstr(seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_build_beam_presence` over the C ABI.
inline std::string build_beam_presence(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_beam_presence(detail::cstr(seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_build_perception_claim` over the C ABI.
inline std::string build_perception_claim(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_perception_claim(detail::cstr(seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_build_interaction_attestation` over the C ABI.
inline std::string build_interaction_attestation(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_interaction_attestation(detail::cstr(seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_build_presence_attestation` over the C ABI.
inline std::string build_presence_attestation(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_presence_attestation(detail::cstr(seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_build_distress_attestation` over the C ABI.
inline std::string build_distress_attestation(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_distress_attestation(detail::cstr(seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_build_trust_state_update` over the C ABI.
inline std::string build_trust_state_update(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_trust_state_update(detail::cstr(seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_build_key_continuity_predelegation` over the C ABI.
inline std::string build_key_continuity_predelegation(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_key_continuity_predelegation(detail::cstr(seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_build_continuity_approval` over the C ABI.
inline std::string build_continuity_approval(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_continuity_approval(detail::cstr(seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_build_robot_identity` over the C ABI.
// A maker signs a credential about a robot, with two signatures by default:
// give the maker's mldsaSecretKey and mldsaPublicKey, or postQuantum false
// for the Ed25519 key alone.
inline std::string build_robot_identity_credential(const std::string& seed_b64, const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_robot_identity(detail::cstr(seed_b64), detail::cstr(params_json), &err), err);
}

// Core `robotics_sparse_merkle_root` over the C ABI.
inline std::string sparse_merkle_root(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_sparse_merkle_root(detail::cstr(params_json), &err), err);
}

// Core `robotics_build_non_revocation_proof` over the C ABI.
inline std::string build_non_revocation_proof(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_build_non_revocation_proof(detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_non_revocation_proof` over the C ABI.
inline std::string verify_non_revocation_proof(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_non_revocation_proof(detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_conditional_revocation` over the C ABI.
inline std::string verify_conditional_revocation(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_conditional_revocation(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_conditional_revocation_active` over the C ABI.
inline std::string conditional_revocation_active(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_conditional_revocation_active(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_verify_non_revocation` over the C ABI.
inline std::string verify_non_revocation(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_non_revocation(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_verify_bundle_trust` over the C ABI.
inline std::string verify_bundle_trust(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_bundle_trust(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_verify_custody_transfer` over the C ABI.
inline std::string verify_bundle_custody_transfer(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_custody_transfer(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_custody_chain_ok` over the C ABI.
inline std::string bundle_custody_chain_ok(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_custody_chain_ok(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_verify_time_quality_attestation` over the C ABI.
inline std::string verify_time_quality_attestation(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_time_quality_attestation(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_time_quality_permits` over the C ABI.
inline std::string time_quality_permits(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_time_quality_permits(detail::cstr(params_json), &err), err);
}

// Core `robotics_schedule_problem` over the C ABI.
inline std::string schedule_problem(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_schedule_problem(detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_autonomy_schedule` over the C ABI.
inline std::string verify_autonomy_schedule(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_autonomy_schedule(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_select_envelope` over the C ABI.
inline std::string select_envelope(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_select_envelope(detail::cstr(params_json), &err), err);
}

// Core `robotics_autonomy_permits` over the C ABI.
inline std::string autonomy_permits(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_autonomy_permits(detail::cstr(params_json), &err), err);
}

// Core `robotics_integrity_attestation_hash` over the C ABI.
inline std::string integrity_attestation_hash(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_integrity_attestation_hash(detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_integrity_risk_attestation` over the C ABI.
inline std::string verify_integrity_risk_attestation(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_integrity_risk_attestation(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_verify_integrity_chain` over the C ABI.
inline std::string verify_integrity_chain(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_integrity_chain(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_integrity_authority_level` over the C ABI.
inline std::string integrity_authority_level(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_integrity_authority_level(detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_freshness_token` over the C ABI.
inline std::string verify_freshness_token(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_freshness_token(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_epoch_gap_budget` over the C ABI.
inline std::string epoch_gap_budget(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_epoch_gap_budget(detail::cstr(params_json), &err), err);
}

// Core `robotics_epoch_acceptable` over the C ABI.
inline std::string epoch_acceptable(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_epoch_acceptable(detail::cstr(params_json), &err), err);
}

// Core `robotics_nonce_acceptable` over the C ABI.
inline std::string nonce_acceptable(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_nonce_acceptable(detail::cstr(params_json), &err), err);
}

// Core `robotics_decay_weight` over the C ABI.
inline std::string decay_weight(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_decay_weight(detail::cstr(params_json), &err), err);
}

// Core `robotics_decay_permits` over the C ABI.
inline std::string decay_permits(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_decay_permits(detail::cstr(params_json), &err), err);
}

// Core `robotics_region_contains` over the C ABI.
inline std::string region_contains(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_region_contains(detail::cstr(params_json), &err), err);
}

// Core `robotics_region_attenuates` over the C ABI.
inline std::string region_attenuates(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_region_attenuates(detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_geoscoped_grant` over the C ABI.
inline std::string verify_geoscoped_grant(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_geoscoped_grant(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_geoscope_permits` over the C ABI.
inline std::string geoscope_permits(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_geoscope_permits(detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_range_observation` over the C ABI.
inline std::string verify_range_observation(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_range_observation(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_count_consistent` over the C ABI.
inline std::string count_consistent(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_count_consistent(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_location_confirmed` over the C ABI.
inline std::string location_confirmed(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_location_confirmed(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_kinematically_reachable` over the C ABI.
inline std::string kinematically_reachable(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_kinematically_reachable(detail::cstr(params_json), &err), err);
}

// Core `robotics_within_beam` over the C ABI.
inline std::string within_beam(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_within_beam(detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_beam_presence` over the C ABI.
inline std::string verify_beam_presence(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_beam_presence(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_propagate_two_body` over the C ABI.
inline std::string propagate_two_body(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_propagate_two_body(detail::cstr(params_json), &err), err);
}

// Core `robotics_reachable_two_body` over the C ABI.
inline std::string reachable_two_body(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_reachable_two_body(detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_perception_claim` over the C ABI.
inline std::string verify_perception_claim(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_perception_claim(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_cross_check_perception` over the C ABI.
inline std::string cross_check_perception(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_cross_check_perception(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_verify_interaction_attestation` over the C ABI.
inline std::string verify_interaction_attestation(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_interaction_attestation(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_node_standing` over the C ABI.
inline std::string node_standing(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_node_standing(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_expected_range_m` over the C ABI.
inline std::string expected_range_m(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_expected_range_m(detail::cstr(params_json), &err), err);
}

// Core `robotics_radial_velocity_mps` over the C ABI.
inline std::string radial_velocity_mps(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_radial_velocity_mps(detail::cstr(params_json), &err), err);
}

// Core `robotics_expected_doppler_hz` over the C ABI.
inline std::string expected_doppler_hz(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_expected_doppler_hz(detail::cstr(params_json), &err), err);
}

// Core `robotics_check_presence` over the C ABI.
inline std::string check_presence(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_check_presence(detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_presence_attestation` over the C ABI.
inline std::string verify_presence_attestation(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_presence_attestation(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_provenance_attestation_id` over the C ABI.
inline std::string provenance_attestation_id(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_provenance_attestation_id(detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_provenance_chain` over the C ABI.
inline std::string verify_provenance_chain(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_provenance_chain(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_verify_distress_attestation` over the C ABI.
inline std::string verify_distress_attestation(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_distress_attestation(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_is_quarantined` over the C ABI.
inline std::string is_quarantined(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_is_quarantined(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_verify_trust_state_update` over the C ABI.
inline std::string verify_trust_state_update(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_trust_state_update(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_accept_trust_state_update` over the C ABI.
inline std::string accept_trust_state_update(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_accept_trust_state_update(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_verify_key_continuity` over the C ABI.
inline std::string verify_key_continuity(const std::string& params_json, const std::string& post_quantum_json = "") {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_key_continuity(detail::cstr(params_json), opt_cstr(post_quantum_json), &err), err);
}

// Core `robotics_preserves_or_narrows` over the C ABI.
inline std::string preserves_or_narrows(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_preserves_or_narrows(detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_robot_identity_chain` over the C ABI.
inline std::string verify_robot_identity_chain(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_robot_identity_chain(detail::cstr(params_json), &err), err);
}

// Core `robotics_verify_chain_against_head` over the C ABI.
inline std::string verify_chain_against_head(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_verify_chain_against_head(detail::cstr(params_json), &err), err);
}

// Core `robotics_validate_safety_summary` over the C ABI.
inline std::string validate_safety_summary(const std::string& params_json) {
  char* err = nullptr;
  return detail::take(vouch_robotics_validate_safety_summary(detail::cstr(params_json), &err), err);
}

// ---- requests built from several parts --------------------------------------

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

// Check a physical action against a physical scope object you verified
// yourself. This checks NO signature: at a trust boundary use
// check_signed_physical_action, which verifies the scope credential first.
// scope_json is the physicalScope object (maxForceN, maxSpeedMps,
// maxSpeedNearHumansMps, allowedZones, shiftWindows). action_json may hold
// forceN, speedMps, nearHumans, zone and timeHm. Leaving nearHumans out counts
// as a person near; send false to say no one is near. Returns JSON {ok, reasons}.
inline std::string check_physical_action(const std::string& scope_json,
                                         const std::string& action_json) {
  const std::string request = "{\"scope\":" + internal::object_part(scope_json, "scope_json") +
                              ",\"action\":" + internal::object_part(action_json, "action_json") +
                              "}";
  return call("check_physical_action_scope", request);
}

// Is the robot credential's status bit set in this status list (for example,
// revoked)? The list's own signature is always checked: public_keys_json maps
// the list issuer's DID to its Ed25519 key in base64url, as
// {"did:web:fleet.example.com": "..."}. The list must be one the credential
// names and come from the credential's issuer. Any of these that fails, and a
// signature that does not verify, throws VouchError. False means the bit is
// clear, or the credential has no entry for that purpose. now_iso is the
// moment to check the list's proof at (RFC 3339 UTC); empty is the host clock.
// post_quantum_json is the post-quantum rule for the list's proofs (empty keeps
// the default rule). check_status reads the bit alone and checks no signature.
inline bool check_robot_credential_status(const std::string& credential_json,
                                          const std::string& status_list_credential_json,
                                          const std::string& public_keys_json,
                                          const std::string& status_purpose = "revocation",
                                          const std::string& now_iso = "",
                                          const std::string& post_quantum_json = "") {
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
  const std::string answer = internal::check_credential_status_signed(params, post_quantum_json);
  if (answer == "{\"result\":true}") return true;
  if (answer == "{\"result\":false}") return false;
  throw VouchError("the core gave an answer that is not a status result");
}

// The robot signs who owns it now and which sale it follows (a
// RobotCustodyHead). The robot signs one when it accepts a sale, and again when
// a verifier asks: pass the verifier's challenge so the answer cannot be
// replayed. params: {robotDid, owner, headTransferId?, challenge?,
// attestedAt?}; attestedAt is the host clock when left out. Returns the signed
// credential JSON.
inline std::string build_ownership_head(const std::string& robot_seed_b64,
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

}  // namespace robotics

namespace detail {

// The job pass and the session proof that go beside a signed call, each "" when
// it needs none. start_heartbeats_at() sets it, so a program with no heartbeats
// needs no vouch_job_vitals.hpp.
using CallPasses = std::pair<std::string, std::string> (*)(const AgentIdentity&, const std::string&);
inline std::atomic<CallPasses>& call_passes() {
  static std::atomic<CallPasses> found{nullptr};
  return found;
}

}  // namespace detail

}  // namespace vouch

#endif  // VOUCH_HPP
