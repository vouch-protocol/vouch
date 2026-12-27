// Vouch Protocol: make a new did:webvh DID and the first entry of its log.
//
// did:webvh (DIF did:webvh v1.0) is a did:web with a signed history: the
// DID document lives in a log file (did.jsonl) where every entry is signed
// and chained to the one before. create_did_webvh_log makes the first
// entry, offline, through the shared Rust core (vouch_create_did_webvh_log).
#ifndef VOUCH_DID_WEBVH_HPP
#define VOUCH_DID_WEBVH_HPP

#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>

#include "vouch.hpp"

namespace vouch {

// A domain or path that breaks a did:webvh rule. code() is the rule's short
// name, such as invalid_domain.
class DidWebvhError : public VouchError {
 public:
  DidWebvhError(std::string code, const std::string& text) : VouchError(text), code_(std::move(code)) {}
  const std::string& code() const noexcept { return code_; }

 private:
  std::string code_;
};

// A new did:webvh DID, its log, and where to host the log.
struct DidWebvhCreated {
  std::string did;
  std::string log;  // The did.jsonl text.
  std::string url;  // Host the log here.
};

// Make a new did:webvh DID for an Ed25519 key, and the first entry of its
// log: the Go form is signer.CreateDIDWebVHLog, the Python form
// vouch.did.webvh.create_log. seed is the 32-byte Ed25519 seed. domain is
// "example.com", or "example.com:8443" with a port. path is the path
// segments, such as {"dids", "issuer"}; with none the log goes under
// /.well-known/. now is the entry's time (ISO 8601, cut to whole seconds);
// empty means the current time. The same key, domain, path and time always
// give the same DID and the same bytes. Throws DidWebvhError for a domain or
// path that breaks a did:webvh rule, and VouchError for a seed that is not
// 32 bytes.
inline DidWebvhCreated create_did_webvh_log(const std::vector<uint8_t>& seed, const std::string& domain,
                                           const std::vector<std::string>& path = {},
                                           const std::string& now = std::string()) {
  using detail::Json;
  if (seed.size() != 32) throw VouchError("the seed must be 32 bytes");
  Json segments = Json::array();
  for (const std::string& segment : path) segments.push(Json::text(segment));
  Json request = Json::object();
  request.set("domain", Json::text(domain));
  request.set("path", std::move(segments));
  request.set("now", Json::text(now.empty() ? detail::iso_now() : now));
  // The seed goes into the request text alone, and that text is filled
  // with zero bytes once the core has read it. The core wipes its own copy.
  struct Wipe {
    std::string& text;
    ~Wipe() { std::fill(text.begin(), text.end(), '\0'); }
  };
  std::string seed_b64 = detail::base64_encode(seed);
  Wipe wipe_seed{seed_b64};
  const std::string rest = request.dump();
  std::string text;
  Wipe wipe_text{text};
  text.reserve(16 + seed_b64.size() + rest.size());
  text += "{\"seed\":\"";
  text += seed_b64;
  text += "\",";
  text.append(rest, 1, std::string::npos);
  char* err = nullptr;
  char* result = vouch_create_did_webvh_log(detail::cstr(text), &err);
  const Json answer = Json::parse(detail::take(result, err));
  if (const Json* error = answer.find("error")) {
    throw DidWebvhError(error->at("code").as_text(), error->at("text").as_text());
  }
  return {answer.at("did").as_text(), answer.at("log").as_text(), answer.at("url").as_text()};
}

}  // namespace vouch

#endif  // VOUCH_DID_WEBVH_HPP
