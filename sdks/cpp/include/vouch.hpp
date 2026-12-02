// Vouch Protocol C++ ergonomic layer (header-only).
//
// Mirrors the Agent helper in the Python and TypeScript SDKs over the C ABI in
// vouch_core.h: one object that holds an identity and signs and verifies, so
// callers do not build credential JSON or pass seeds and public keys by hand.
// The credential body is built in-language, the same way the other SDKs build
// it, and the crypto goes through the core. The wire format is unchanged.
//
//   vouch::Agent agent = vouch::Agent::create("agent.example");
//   std::string signed_cred = agent.sign("read", "did:web:files", "https://files/x");
//   bool ok = agent.verify(signed_cred);

#ifndef VOUCH_HPP
#define VOUCH_HPP

#include <algorithm>
#include <ctime>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

#include "vouch_core.h"

namespace vouch {

class VouchError : public std::runtime_error {
 public:
  explicit VouchError(const std::string& msg) : std::runtime_error(msg) {}
};

namespace detail {

// Take ownership of a heap C string returned by the core, freeing it. On a
// NULL result the error string (if any) is turned into a VouchError.
inline std::string take(char* result, char* err) {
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
    std::string vm = did_ + "#key-1";
    char* err = nullptr;
    return detail::take(
        vouch_sign(unsigned_cred.c_str(), seed_b64_.c_str(), vm.c_str(),
                              valid_from.c_str(), &err),
        err);
  }

  // Verify a credential: own key if self-issued, else resolve a did:key issuer.
  bool verify(const std::string& credential_json) const {
    std::string issuer = detail::json_string(credential_json, "issuer");
    std::string pub = (issuer == did_) ? public_b64_ : detail::public_b64_for_did_key(issuer);
    if (pub.empty()) return false;
    return verify_with(credential_json, pub);
  }

  static bool verify_with(const std::string& credential_json, const std::string& public_b64) {
    char* err = nullptr;
    std::string result = detail::take(
        vouch_verify(credential_json.c_str(), public_b64.c_str(),
                                detail::iso_now().c_str(), 30, &err),
        err);
    return result.find("\"valid\":true") != std::string::npos;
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
};

// The digest of a signed grant (a JSON object, proof included): "u" +
// base64url_nopad(0x12 0x20 || SHA-256(JCS(grant))). A sub-grant carries its
// direct parent grant's digest in credentialSubject.parentGrantDigest; digests
// compare as exact strings. Throws VouchError for anything but a JSON object.
inline std::string grant_digest(const std::string& grant_json) {
  char* err = nullptr;
  return detail::take(vouch_grant_digest(grant_json.c_str(), &err), err);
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

// Verify a RobotIdentityCredential. Returns the credentialSubject JSON.
inline std::string verify_identity(const std::string& credential_json,
                                   const std::string& public_b64) {
  char* err = nullptr;
  return detail::take(
      vouch_robotics_verify_identity(credential_json.c_str(), public_b64.c_str(), &err), err);
}

// Check a physical action against a physical capability scope. Returns JSON
// {ok, reasons}.
inline std::string check_action(const std::string& scope_json,
                                const std::string& action_json) {
  char* err = nullptr;
  return detail::take(
      vouch_robotics_check_action(scope_json.c_str(), action_json.c_str(), &err), err);
}

// Verify a scannable robot passport URI. Returns the passport summary JSON.
inline std::string verify_passport(const std::string& uri, const std::string& public_b64,
                                   const std::string& now_iso) {
  char* err = nullptr;
  return detail::take(
      vouch_robotics_verify_passport(uri.c_str(), public_b64.c_str(), now_iso.c_str(), &err),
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
                                                  const std::string& public_b64) {
  char* err = nullptr;
  return detail::take(
      vouch_robotics_verify_conformance_attestation(credential_json.c_str(),
                                                    public_b64.c_str(), &err),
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
                                    const std::string& mldsa44_public_b64 = "") {
  char* err = nullptr;
  const char* mldsa = mldsa44_public_b64.empty() ? nullptr : mldsa44_public_b64.c_str();
  std::string result = detail::take(
      vouch_robotics_verify_robot_credential(credential_json.c_str(),
                                             ed25519_public_b64.c_str(), mldsa, &err),
      err);
  return result == "true";
}

// Authorize an infrastructure access request offline against an operator grant.
// params_json carries {grant, request, now?}. Pass the operator and robot public
// keys (base64). Returns the authorize result JSON {ok, reasons}.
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
                                            const std::string& fused_output_mb = "") {
  char* err = nullptr;
  const char* fused = fused_output_mb.empty() ? nullptr : fused_output_mb.c_str();
  return detail::take(
      vouch_robotics_verify_fused_attestation(credential_json.c_str(), public_b64.c_str(),
                                              fused, &err),
      err);
}

// Verify a robot wear attestation. Pass the robot public key (base64). Returns
// the subject JSON or "null".
inline std::string verify_wear_attestation(const std::string& credential_json,
                                           const std::string& public_b64) {
  char* err = nullptr;
  return detail::take(
      vouch_robotics_verify_wear_attestation(credential_json.c_str(), public_b64.c_str(), &err),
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

}  // namespace robotics

}  // namespace vouch

#endif  // VOUCH_HPP
