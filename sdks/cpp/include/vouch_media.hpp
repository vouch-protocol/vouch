// Vouch Protocol: media, transport and signed tools.
//
// Your program opens files and decodes pictures and sound, and connects to the
// network. The core signs and checks the bytes it is given, and never decodes a
// codec. Every function takes the request's members as a JSON object, with the
// same names in every Vouch Protocol SDK, and gives back the core's answer.
// "now" is the current time unless you give it.
#pragma once

#include <cstdint>
#include <functional>
#include <initializer_list>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "vouch.hpp"
#include "vouch_json.hpp"

namespace vouch {

using detail::Json;

namespace detail {

using Defaults = std::initializer_list<std::pair<const char*, Json>>;

// The request for one rule: your members, the rule's name, "now" when the rule
// reads the time, and each default you did not give.
inline Json rule_request(const char* fn, Json members, bool needs_now, Defaults defaults = {}) {
  for (const auto& [name, value] : defaults) {
    if (members.find(name) == nullptr) members.set(name, value);
  }
  members.set("fn", Json::text(fn));
  if (needs_now && members.find("now") == nullptr) members.set("now", Json::text(iso_now()));
  return members;
}

inline Json rule(char* (*entry)(const char*, char**), const Json& request) {
  return Json::parse(json_call(entry, request.dump()));
}

inline Json rule_bytes(const Json& request, std::vector<uint8_t>& data) {
  const std::string text = request.dump();
  char* err = nullptr;
  char* answer = vouch_media_bytes(cstr(text), data.empty() ? nullptr : data.data(), data.size(), &err);
  return Json::parse(take(answer, err));
}

inline Json one(const char* name, const std::string& value) {
  Json members = Json::object();
  members.set(name, Json::text(value));
  return members;
}

}  // namespace detail

// Signed media, covenants, and who made what.
namespace media {

inline Json run(const char* fn, const Json& members, bool needs_now) {
  return detail::rule(vouch_media_rules, detail::rule_request(fn, members, needs_now));
}

// The SHA-256 digest of a file's bytes, as a record holds it.
inline std::string compute_file_digest(std::vector<uint8_t> data) {
  return detail::rule_bytes(detail::one("fn", "fileDigest"), data).at("digest").as_text();
}

// Sign a file and get the record that goes beside it. `seed` is the 32-byte
// private key. `members` takes "did", "displayName" and, as you like, "email",
// "claim", "exif", "parent", "credentialType" and "credentials". The record
// carries two signatures (new in 5.1.0): add "mldsaSecretKey" and
// "mldsaPublicKey" (standard base64), or "postQuantum": false.
inline Json sign_image_native(const std::vector<uint8_t>& data, const std::vector<uint8_t>& seed,
                              Json members) {
  members.set("seedB64", Json::text(detail::base64_encode(seed)));
  members.set("fileDigest", Json::text(compute_file_digest(data)));
  return run("recordSign", members, true);
}

// What only your program can do while a record is checked. With neither, a
// did:key signer of a format 3.2 record is checked offline.
struct MediaHost {
  // The pixel digest of an older record (format 3 or 2), or "" when it cannot
  // be had.
  std::function<std::string(int)> pixel_digest;
  // The DID document of a did:web signer as JSON text, or "".
  std::function<std::string(const std::string&)> fetch_document;
};

// Check the record that goes beside `data`. `members` takes "publicKey" to pin
// the signer's key and "minVersion". "mldsaPublicKey" (a "u" Multikey) is the
// signer's ML-DSA key; "requirePostQuantum": false reads a record with one
// signature, made with 5.0.0 or older. The answer has "valid", "reason", "did",
// "claimed", "keySource" and "warning".
inline Json verify_image_native(const std::vector<uint8_t>& data, const std::string& record,
                                Json members = Json::object(), const MediaHost& host = {}) {
  Json request = detail::rule_request("recordStep", std::move(members), true);
  request.set("record", Json::text(record));
  request.set("canFetch", Json::boolean(static_cast<bool>(host.fetch_document)));
  Json digests = Json::object();
  Json documents = Json::object();
  for (int i = 0; i < 16; i++) {
    Json answers = Json::object();
    answers.set("digests", digests);
    answers.set("documents", documents);
    request.set("answers", answers);
    Json answer = detail::rule(vouch_media_rules, request);
    if (answer.at("next").as_text() != "need") return answer;
    if (const Json* version = answer.find("digest")) {
      const int number = static_cast<int>(version->as_number());
      std::string digest;
      if (number == 4) {
        digest = compute_file_digest(data);
      } else if (host.pixel_digest) {
        digest = host.pixel_digest(number);
      }
      digests.set(std::to_string(number), Json::text_or_null(digest));
    }
    if (const Json* wanted = answer.find("documents")) {
      for (const Json& did : wanted->as_list()) {
        const std::string document =
            host.fetch_document ? host.fetch_document(did.as_text()) : std::string();
        documents.set(did.as_text(), Json::text_or_null(document));
      }
    }
  }
  throw VouchError("the check did not finish");
}

inline Json finish_image_native(const Json& m) { return run("recordFinish", m, false); }
inline Json verify_media_chain(const Json& m) { return run("chain", m, false); }
inline Json suggest_claim(const Json& m) { return run("suggestClaim", m, true); }
inline Json generate_verify_shortlink(const Json& m) { return run("badge", m, false); }
// Provenance and attribution records carry two signatures (new in 5.1.0).
// Signing takes the ML-DSA keys or "postQuantum": false, and a check takes the
// ML-DSA key or "requirePostQuantum": false.
// What made an output, and whether it still fits.
inline Json sign_inference_provenance(const Json& m) { return run("provenanceSign", m, true); }
inline Json verify_inference_provenance(const Json& m) { return run("provenanceVerify", m, false); }
inline Json check_replay(const Json& m) { return run("replayCheck", m, false); }
inline Json output_digest(const Json& m) { return run("outputDigest", m, false); }
inline Json context_root(const Json& m) { return run("contextRoot", m, false); }
// Who wrote which line.
inline Json observe_attribution(const Json& m) { return run("attributionObserve", m, true); }
inline Json record_attribution_edit(const Json& m) { return run("attributionRecord", m, true); }
inline Json finalize_attribution(const Json& m) { return run("attributionFinalize", m, true); }
inline Json verify_attribution_manifest(const Json& m) { return run("attributionVerify", m, false); }
inline Json blame_attribution(const Json& m) { return run("attributionBlame", m, false); }
// Covenants, and an identity in a C2PA manifest.
inline Json covenant(const Json& m) { return run("covenant", m, false); }
inline Json check_covenant_compliance(const Json& m) { return run("covenantCheck", m, true); }
// The identity's credential carries both proofs by default: give its
// "seedB64" with its ML-DSA key as "mldsaSecretKey" and "mldsaPublicKey"
// (standard base64, as in the identity's keys). "postQuantum": false signs
// with the Ed25519 key alone. A key held elsewhere ("publicKeyB64") signs the
// Ed25519 proof alone, so it needs "postQuantum": false.
inline Json bind_media_identity(const Json& m) { return run("identityBind", m, true); }

}  // namespace media

namespace detail {
// What bind_media_identity reads of an identity you hold.
struct MediaAccess {
  static Json keys(const AgentIdentity& identity) { return identity.keys(); }
  static bool held_elsewhere(const AgentIdentity& identity) { return static_cast<bool>(identity.backend_); }
  static std::string sign_elsewhere(const AgentIdentity& identity, const std::string& input_b64) {
    return identity.backend_(input_b64);
  }
};
}  // namespace detail

namespace media {

// The same for an identity you hold: its DID and keys go in for you. Both
// proofs by default; post_quantum false signs with the Ed25519 key alone, as
// an identity whose key is held elsewhere must. That identity's key signs
// where it is held.
inline Json bind_media_identity(const AgentIdentity& identity, const Json& members, bool post_quantum = true) {
  Json request = members;
  request.set("did", Json::text(identity.did()));
  request.set("postQuantum", Json::boolean(post_quantum));
  if (request.find("now") == nullptr) request.set("now", Json::text(detail::iso_now()));
  const Json keys = detail::MediaAccess::keys(identity);
  if (detail::MediaAccess::held_elsewhere(identity)) {
    request.set("publicKeyB64", keys.at("ed25519PublicKey"));
    const Json prepared = bind_media_identity(request);
    request.set("issuedAt", prepared.at("issuedAt"));
    request.set("unsigned", prepared.at("unsigned"));
    request.set("signatureB64", Json::text(detail::MediaAccess::sign_elsewhere(
                                    identity, prepared.at("signingInput").as_text())));
    return bind_media_identity(request);
  }
  request.set("seedB64", keys.at("ed25519Seed"));
  const Json* secret = keys.find("mldsaSecretKey");
  const Json* key = keys.find("mldsaPublicKey");
  if (post_quantum && secret != nullptr && key != nullptr) {
    request.set("mldsaSecretKey", *secret);
    request.set("mldsaPublicKey", *key);
  }
  return bind_media_identity(request);
}
inline Json media_manifest(const Json& m) { return run("manifest", m, true); }
inline Json check_signed_media(const Json& m) { return run("selfCheck", m, false); }
// One step of the check of a file's C2PA manifest. The identity needs its
// ML-DSA proof by default: pin each identity's ML-DSA key as "mldsaKeys"
// {DID: "u..." Multikey}. "requirePostQuantum": false accepts the Ed25519
// proof alone from an identity whose ML-DSA key is not pinned.
inline Json c2pa_step(const Json& m) { return run("c2paStep", m, true); }

// The C2PA store in the bytes of a PNG, JPEG, WAV or WebP file.
inline Json manifest_store(std::vector<uint8_t> data, const std::string& mime) {
  Json request = detail::one("fn", "manifestStore");
  request.set("mime", Json::text(mime));
  return detail::rule_bytes(request, data);
}

// Put a mark people do not hear into 16-bit mono sound ("sampleRate", "did").
// The answer comes with the marked sound.
inline std::pair<Json, std::vector<uint8_t>> embed_watermark(std::vector<uint8_t> sound,
                                                             const Json& members) {
  Json answer = detail::rule_bytes(detail::rule_request("watermarkEmbed", members, true), sound);
  return {std::move(answer), std::move(sound)};
}

// Whether a sound holds a mark ("sampleRate"). A mark never names a signer.
inline Json detect_watermark(std::vector<uint8_t> sound, const Json& members) {
  return detail::rule_bytes(detail::rule_request("watermarkDetect", members, false), sound);
}

}  // namespace media

// Sealed envelopes and signed routes. Nothing here connects to anything.
namespace transport {

inline Json run(const char* fn, const Json& members, bool needs_now,
                detail::Defaults defaults = {}) {
  return detail::rule(vouch_transport_rules,
                      detail::rule_request(fn, members, needs_now, defaults));
}

// A failure of a transport. Any other exception from it is noted and the next
// transport is tried.
class TransportError : public VouchError {
 public:
  using VouchError::VouchError;
};
// This transport cannot reach the peer: try the next one.
class TransportUnavailable : public TransportError {
 public:
  using TransportError::TransportError;
};
// The envelope no longer matches its seal: stop, send nothing.
class PayloadIntegrityError : public TransportError {
 public:
  using TransportError::TransportError;
};

// Seal a credential ("from", "to", "payload" as JSON text, and as you like
// "attestations" and "provenance"). The answer has the "wire" text to send.
inline Json build_envelope(const Json& m) { return run("envelopeSeal", m, true); }

// Read an envelope's wire text and check its seal.
inline Json open_envelope(const std::string& wire) {
  Json answer = run("envelopeOpen", detail::one("wire", wire), false);
  if (const Json* refused = answer.find("refused")) {
    if (answer.at("altered").as_boolean()) throw PayloadIntegrityError(refused->as_text());
    throw TransportError(refused->as_text());
  }
  return answer;
}

inline Json build_route_record(const Json& m) {
  return run("routeBuild", m, true, {{"lastSeq", Json::integer(0)}});
}
inline Json finish_route_record(const Json& m) { return run("routeFinish", m, true); }
inline Json verify_route_record(const Json& m) { return run("routeVerify", m, true); }
inline Json accept_route_record(const Json& m) {
  return run("routeAccept", m, true, {{"highestSeq", Json()}});
}
inline Json announce_route(const Json& m) {
  return run("routeAnnounce", m, true, {{"held", Json()}, {"floor", Json()}});
}
inline Json route_floor(const Json& m) { return run("routeFloor", m, true); }
inline std::string route_fingerprint(const std::string& did) {
  return run("fingerprint", detail::one("did", did), false).at("fingerprint").as_text();
}
// The udna:// address of a DID's lane. "" means the default lane.
inline std::string udna_address(const std::string& did, const std::string& facet = "") {
  Json members = detail::one("did", did);
  if (!facet.empty()) members.set("facet", Json::text(facet));
  return run("address", members, false).at("address").as_text();
}
inline Json parse_udna_address(const std::string& address) {
  return run("address", detail::one("address", address), false);
}
inline Json inbox_url(const std::string& did) {
  return run("inbox", detail::one("did", did), false);
}

// One way to reach a peer. It is addressed by DID, never by place, and must
// not change the wire text it is given.
class Transport {
 public:
  virtual ~Transport() = default;
  virtual std::string name() const = 0;
  virtual bool can_route(const std::string& did) = 0;
  // Where to reach `did`, or nothing to try the next transport.
  virtual std::optional<std::string> resolve(const std::string& did) = 0;
  virtual std::string send(const std::string& wire, const std::string& to) = 0;
};

struct DeliveryResult {
  std::string transport;
  std::string locator;
  std::string envelope_id;
  std::string response;
  std::vector<std::string> attempts;  // every transport tried, in order
};

// Sends an envelope by the first transport that reaches the peer.
class TransportManager {
 public:
  explicit TransportManager(std::vector<std::shared_ptr<Transport>> transports)
      : transports_(std::move(transports)) {
    if (transports_.empty()) throw VouchError("TransportManager requires at least one transport");
  }

  // The seal is checked first: an altered envelope is never routed.
  DeliveryResult dispatch(const std::string& wire) {
    Json opened = Json::object();
    try {
      opened = open_envelope(wire);
    } catch (const PayloadIntegrityError&) {
      throw PayloadIntegrityError("envelope cargo no longer matches the digest it was sealed with");
    }
    const std::string did = opened.at("to").as_text();
    DeliveryResult result;
    result.envelope_id = opened.at("envelopeId").as_text_or_empty();
    std::string last;
    for (const auto& transport : transports_) {
      try {
        if (!transport->can_route(did)) continue;
        result.transport = transport->name();
        result.attempts.push_back(result.transport);
        const std::optional<std::string> to = transport->resolve(did);
        if (!to) continue;
        result.response = transport->send(wire, *to);
        result.locator = *to;
        return result;
      } catch (const PayloadIntegrityError&) {
        throw;
      } catch (const TransportError& e) {
        last = e.what();
      } catch (const std::exception& e) {
        last = transport->name() + ": " + e.what();
      }
    }
    std::string tried;
    for (const auto& name : result.attempts) tried += (tried.empty() ? "" : ", ") + name;
    throw TransportError("no transport could deliver to " + did + " (tried: " +
                         (tried.empty() ? "none" : tried) + ")" +
                         (last.empty() ? "" : ": " + last));
  }

 private:
  std::vector<std::shared_ptr<Transport>> transports_;
};

}  // namespace transport

// Signed tools, checks for a set of tools, and the key scan.
namespace tools {

inline Json run(const char* fn, const Json& members, bool needs_now) {
  return detail::rule(vouch_tool_rules, detail::rule_request(fn, members, needs_now));
}

// A signed tool carries two signatures (new in 5.1.0): sign with "mldsaSecretKey"
// and "mldsaPublicKey" or "postQuantum": false. check_tool reads a publisher's
// keys from "publishers"; "requirePostQuantum": false takes one signature.
inline Json sign_tool(const Json& m) { return run("toolSign", m, true); }
inline Json check_tool(const Json& m) { return run("toolCheck", m, false); }
// Check a tool a person is approving. When allowed, keep its "digest" under
// its "name".
inline Json approve_tool(Json m) {
  m.set("approve", Json::boolean(true));
  return run("toolCheck", m, false);
}
inline Json tool_digest(const Json& m) { return run("toolDigest", m, false); }
// Whether a set of tools can read private data, take in strange text and send
// things out ("capabilities", or a "credential": the JSON text of a credential,
// a grant or a grant chain). Throws when the credential cannot be read in full,
// or names nothing.
inline Json analyze_trifecta(const Json& m) { return run("trifecta", m, false); }
// Find private keys in a text. The answer never holds a letter of a key.
inline Json scan_text(const std::string& text) {
  return run("scanText", detail::one("text", text), false);
}

}  // namespace tools

}  // namespace vouch
