// Vouch Protocol: live authority co-signs, for the critical tier.
//
// For the most sensitive actions, a cached authority state is not enough:
// the authority's quorum signs its current state at the moment of one
// action. build_live_authority_cosign makes that co-sign;
// verify_live_authority_cosign checks it. Both run the shared Rust core's
// rules (vouch_authority_state_rules), so every language agrees byte for
// byte.
#ifndef VOUCH_LIVE_COSIGN_HPP
#define VOUCH_LIVE_COSIGN_HPP

#include <cmath>
#include <cstdint>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include "vouch.hpp"
#include "vouch_trust.hpp"

namespace vouch {

// The type a live authority co-sign carries.
inline constexpr const char* kLiveCosignType = "AuthorityStateCosign";

// How old a live co-sign may be when nothing else is said, in seconds.
inline constexpr int64_t kDefaultCosignMaxAgeSeconds = 30;

// What an authority co-signs for one action.
struct LiveCosignOptions {
  std::string authority_did;     // The authority whose state is co-signed.
  int64_t authority_epoch = 0;   // Its current epoch, from 0 to 2^53 - 1.
  std::string status = "active"; // Its current status.
  std::string nonce;             // Ties the co-sign to one action. Empty: a fresh one.
  std::string created;           // The time now (ISO 8601). Empty: the current time.
};

// Gets the bytes to sign and gives back a 64-byte Ed25519 signature. Wire a
// FROST group's signer here, so the quorum must be reachable and willing at
// this moment. Its aggregate is a standard Ed25519 signature.
using CosignSignFunction = std::function<std::vector<uint8_t>(const std::vector<uint8_t>&)>;

// What verify_live_authority_cosign found.
struct LiveCosignResult {
  // True only for a fresh co-sign, signed by the group key, whose status is
  // active.
  bool ok = false;
  // "live co-sign fresh and valid", or why not, such as
  // cosign_nonce_mismatch, cosign_stale:age=31s>30s or
  // cosign_signature_invalid.
  std::string reason;
  // What the co-sign states, once its signature verified.
  std::optional<int64_t> authority_epoch;
  std::optional<std::string> status;
};

namespace detail {
inline Json cosign_rules(const Json& request) {
  char* err = nullptr;
  const std::string out = take(vouch_authority_state_rules(cstr(request.dump()), &err), err);
  return Json::parse(out);
}
}  // namespace detail

// Make a live authority co-sign: the Go form is
// signer.BuildLiveAuthorityCosign, the Python form
// vouch.status.authority.build_live_authority_cosign. Returns the co-sign as
// JSON text. Throws VouchError for a bad status or epoch, and when sign
// throws or gives back anything but 64 bytes.
inline std::string build_live_authority_cosign(const LiveCosignOptions& options,
                                               const CosignSignFunction& sign) {
  if (!sign) throw VouchError("a live co-sign needs a sign function");
  using detail::Json;
  Json request = Json::object();
  request.set("fn", Json::text("liveCosignPrepare"));
  request.set("authority", Json::text(options.authority_did));
  request.set("authorityEpoch", Json::integer(options.authority_epoch));
  request.set("status", Json::text(options.status.empty() ? "active" : options.status));
  request.set("created", Json::text(options.created.empty() ? detail::iso_now() : options.created));
  if (!options.nonce.empty()) request.set("nonce", Json::text(options.nonce));
  const Json prepared = detail::cosign_rules(request);
  const std::vector<uint8_t> input = detail::base64_bytes(prepared.at("signingInput").as_text());
  std::vector<uint8_t> signature;
  try {
    signature = sign(input);
  } catch (const std::exception& e) {
    throw VouchError(std::string("the signing function did not sign: ") + e.what());
  } catch (...) {
    throw VouchError("the signing function did not sign");
  }
  if (signature.size() != 64) throw VouchError("the signing function gave no Ed25519 signature");
  Json attach = Json::object();
  attach.set("fn", Json::text("liveCosignAttach"));
  attach.set("cosign", prepared.at("cosign"));
  attach.set("signature", Json::text(detail::base64_encode(signature)));
  return detail::cosign_rules(attach).at("cosign").dump();
}

// Check a live co-sign for the critical tier: the Go form is
// signer.VerifyLiveAuthorityCosign. In order: the shape, the nonce the
// verifier asked with (so an old co-sign cannot be used again), the age (at
// most max_age_seconds old, and not from the future), the signature under
// the group key (32 bytes), and an active status. Anything malformed is a
// no, never an exception. now is ISO 8601; empty means the current time.
inline LiveCosignResult verify_live_authority_cosign(const std::string& cosign_json,
                                                     const std::vector<uint8_t>& group_public_key,
                                                     const std::string& expected_nonce,
                                                     double max_age_seconds = kDefaultCosignMaxAgeSeconds,
                                                     const std::string& now = std::string()) {
  using detail::Json;
  // Like the reference, an age limit that is not a finite number is the
  // caller's mistake, so it throws rather than reading as a no.
  if (!std::isfinite(max_age_seconds)) {
    throw std::invalid_argument("max_age_seconds must be finite");
  }
  LiveCosignResult no;
  no.reason = "cosign_malformed";
  try {
    Json request = Json::object();
    request.set("fn", Json::text("verifyLiveCosign"));
    request.set("cosign", Json::parse(cosign_json));
    request.set("groupPublicKey", Json::text(detail::base64_encode(group_public_key)));
    request.set("expectedNonce", Json::text(expected_nonce));
    // A whole number that fits 64 bits goes as an integer; anything else
    // (a fraction, or past 64 bits) goes as it is, so the cast never sees a
    // value it cannot hold.
    const bool fits = max_age_seconds >= -9223372036854775808.0 &&
                      max_age_seconds < 9223372036854775808.0;
    if (fits && max_age_seconds == static_cast<double>(static_cast<int64_t>(max_age_seconds))) {
      request.set("maxAgeSeconds", Json::integer(static_cast<int64_t>(max_age_seconds)));
    } else {
      request.set("maxAgeSeconds", Json::number(max_age_seconds));
    }
    request.set("now", Json::text(now.empty() ? detail::iso_now() : now));
    const Json answer = detail::cosign_rules(request);
    LiveCosignResult out;
    out.ok = answer.at("ok").as_boolean();
    out.reason = answer.at("reason").as_text();
    if (const Json* epoch = answer.find("authorityEpoch")) {
      if (!epoch->is_null()) out.authority_epoch = static_cast<int64_t>(epoch->as_number());
    }
    if (const Json* status = answer.find("status")) {
      if (!status->is_null()) out.status = status->as_text();
    }
    return out;
  } catch (const std::exception&) {
    return no;
  }
}

}  // namespace vouch

#endif  // VOUCH_LIVE_COSIGN_HPP
