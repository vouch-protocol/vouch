// Asks the signing sidecar to sign, so the key stays out of this program.
//
// A token goes over https to any host, and over plain http only to a nearby
// sidecar: this machine, a private or link-local address, or a one-word name
// whose addresses are all filtered to those. No proxy is used and no redirect
// is followed. The default sidecar is http://127.0.0.1:8877. For an https
// sidecar, give a TLS function (see vouch_fetch.hpp).
//
//   vouch::SidecarClient sidecar;
//   std::string credential =
//       sidecar.sign(R"({"action":"read","target":"crm","resource":"customers/7"})");

#ifndef VOUCH_SIDECAR_HPP
#define VOUCH_SIDECAR_HPP

#include <optional>

#include "vouch_fetch.hpp"

namespace vouch {

// The sidecar refused a request, or could not be reached. help() and code()
// are those of the reason.
class SidecarError : public VouchError {
 public:
  SidecarError(int http_status, const std::string& why)
      : VouchError(why),
        status(http_status),
        reason(why),
        shown_(http_status == 0 ? why : "sidecar answered " + std::to_string(http_status) + ": " + why) {}
  const char* what() const noexcept override { return shown_.c_str(); }

  int status;          // the HTTP status, or 0 when the sidecar could not be reached
  std::string reason;  // the sidecar's reason, in its own words

 private:
  std::string shown_;
};

// What SidecarClient::sign_with can also say. Empty means left out.
struct SidecarSignOptions {
  std::optional<std::int64_t> valid_seconds;     // how long the credential lasts
  std::string parent_credential;                 // the grant, or grant chain (root first), as JSON
  std::optional<std::int64_t> reputation_score;  // this agent's own score, from 0 to 100
  std::string credential_status;                 // the credentialStatus to put in, as JSON
  bool post_quantum = true;                      // post-quantum signatures too (false: Ed25519 alone)
};

// Talks to one sidecar.
class SidecarClient {
 public:
  // The sidecar VOUCH_SIDECAR_URL names, else the one on this machine, with
  // the token in VOUCH_SIDECAR_TOKEN, else the saved token file.
  SidecarClient() {
    const char* url = std::getenv("VOUCH_SIDECAR_URL");
    url_ = url != nullptr && *url != '\0' ? url : "http://127.0.0.1:8877";
    const char* token = std::getenv("VOUCH_SIDECAR_TOKEN");
    token_ = trimmed(token != nullptr ? token : "");
    if (!token_.empty()) return;
    try {
      detail::Json request = detail::Json::object();
      request.set("fn", detail::Json::text("sidecarToken"));
      const detail::Json answer = detail::net_rule(request, vouch_identity_store);
      if (const detail::Json* why = answer.find("refusal")) {
        token_problem_ = why->as_text();
      } else if (const detail::Json* saved = answer.find("token"); saved != nullptr && !saved->is_null()) {
        token_ = saved->as_text();
        from_file_ = true;  // the saved token is for this machine only
      }
    } catch (const std::runtime_error& e) {
      token_problem_ = e.what();
    }
  }

  // Talk to the sidecar at this address.
  SidecarClient& url(const std::string& address) {
    url_ = address;
    return *this;
  }

  // Send this bearer token, or none for "".
  SidecarClient& token(const std::string& bearer) {
    token_ = trimmed(bearer);
    from_file_ = false;
    token_problem_.clear();
    return *this;
  }

  // Seconds one call may take, from the look-up to the end of the answer
  // (default 10). A sidecar started with --consent waits for a person, so give
  // it longer.
  SidecarClient& timeout_seconds(double seconds) {
    timeout_seconds_ = seconds;
    return *this;
  }

  // Look names up and connect your own way, and give TLS for https.
  SidecarClient& network(Network how) {
    network_ = std::move(how);
    return *this;
  }

  // Ask the sidecar to sign `intent` (JSON text). Returns the credential, or
  // the whole grant chain when the intent names a delegatee.
  std::string sign(const std::string& intent) const { return sign_with(intent, SidecarSignOptions()); }

  // sign, and more about it.
  std::string sign_with(const std::string& intent, const SidecarSignOptions& options) const {
    detail::Json body = detail::Json::object();
    body.set("intent", read(intent, "intent"));
    if (options.valid_seconds) body.set("validSeconds", detail::Json::integer(*options.valid_seconds));
    if (!options.parent_credential.empty()) {
      body.set("parentCredential", read(options.parent_credential, "parent_credential"));
    }
    if (options.reputation_score) {
      body.set("reputationScore", detail::Json::integer(*options.reputation_score));
    }
    if (!options.credential_status.empty()) {
      body.set("credentialStatus", read(options.credential_status, "credential_status"));
    }
    return call("POST", options.post_quantum ? "/sign/hybrid" : "/sign", std::move(body));
  }

  // Ask the sidecar to sign a piece of text.
  std::string sign_content(const std::string& content) const {
    detail::Json body = detail::Json::object();
    try {
      body.set("content", detail::Json::text(content));
    } catch (const JsonError&) {
      throw SidecarError(0, "content is not UTF-8 text");
    }
    return call("POST", "/sign/content", std::move(body));
  }

  // Readiness, the DID and the last signature time, as JSON text.
  std::string health() const { return call("GET", "/health", detail::Json()); }

  // The DID and its verification method, as JSON text.
  std::string did() const { return call("GET", "/did", detail::Json()); }

  // The public keys in Multikey form, as JSON text.
  std::string public_keys() const { return call("GET", "/pubkey", detail::Json()); }

 private:
  static std::string trimmed(const std::string& text) {
    const char* spaces = " \t\r\n\v\f";
    const std::size_t first = text.find_first_not_of(spaces);
    if (first == std::string::npos) return std::string();
    return text.substr(first, text.find_last_not_of(spaces) - first + 1);
  }

  static detail::Json read(const std::string& text, const char* name) {
    try {
      return detail::Json::parse(text);
    } catch (const JsonError&) {
      throw SidecarError(0, std::string(name) + " is not valid JSON");
    }
  }

  std::string call(const char* method, const char* path, detail::Json body) const {
    using detail::Json;
    if (!token_problem_.empty()) throw SidecarError(0, token_problem_);
    if (!(timeout_seconds_ >= 0)) {
      throw SidecarError(0, "timeout is a number of seconds, or infinity for no limit");
    }
    const auto unreachable = [this](const std::string& why) {
      return SidecarError(0, "cannot reach the sidecar at " + url_ + ": " + why);
    };

    // What the core says to send, and where to.
    Json at;
    std::string host, bytes;
    std::uint16_t port = 0;
    try {
      Json request = Json::object();
      request.set("fn", Json::text("sidecarRequest"));
      request.set("url", Json::text(url_));
      request.set("method", Json::text(method));
      request.set("path", Json::text(path));
      request.set("body", std::move(body));
      request.set("token", Json::text_or_null(token_));
      request.set("savedToken", Json::boolean(from_file_));
      at = detail::net_rule(request);
      if (const Json* why = at.find("refusal")) throw SidecarError(0, why->as_text());
      host = at.at("host").as_text();
      port = static_cast<std::uint16_t>(at.at("port").as_number());
      bytes = detail::net_base64_decode(at.at("bytesB64").as_text());
    } catch (const SidecarError&) {
      throw;
    } catch (const std::runtime_error& e) {
      throw SidecarError(0, e.what());
    }

    detail::Answer answer;
    try {
      // About 31 years stands for no limit.
      const detail::Deadline deadline =
          std::chrono::steady_clock::now() +
          std::chrono::duration_cast<std::chrono::steady_clock::duration>(
              std::chrono::duration<double>(std::min(timeout_seconds_, 1e9)));
      std::vector<std::string> found;
      const Json* given = at.find("addresses");
      if (given != nullptr && !given->is_null()) {
        for (const Json& address : given->as_list()) found.push_back(address.as_text());
      } else if (detail::is_address(host)) {
        found.push_back(host);
      } else {
        found = detail::net_addresses(network_, host, port, deadline);
      }
      const Json* private_only = at.find("privateOnly");
      if (private_only != nullptr && !private_only->is_null() && private_only->as_boolean()) {
        Json ips = Json::array();
        for (const std::string& ip : found) ips.push(Json::text(ip));
        Json ask = Json::object();
        ask.set("fn", Json::text("nearbyAddresses"));
        ask.set("ips", std::move(ips));
        ask.set("host", Json::text(host));
        const Json kept = detail::net_rule(ask);
        if (const Json* why = kept.find("refusal")) throw SidecarError(0, why->as_text());
        found.clear();
        for (const Json& address : kept.at("ips").as_list()) found.push_back(address.as_text());
      }
      const detail::Watched open =
          detail::net_open(network_, found, port, host, at.at("tls").as_boolean(), deadline);
      answer = detail::net_exchange(*open.stream, bytes, "sidecar", deadline);
    } catch (const SidecarError&) {
      throw;
    } catch (const std::exception& e) {
      throw unreachable(e.what());
    }

    if (answer.got) {
      try {
        Json::parse(answer.text);
      } catch (const JsonError&) {
        throw unreachable("the answer cannot be read as JSON");
      }
      return std::move(answer.text);
    }
    if (answer.status < 400 || answer.status >= 600) throw unreachable(answer.text);
    const Json* sent = at.find("tokenSent");
    if (answer.status == 401 && !token_.empty() && (sent == nullptr || sent->dump() != "true")) {
      answer.text +=
          " (the token in ~/.vouch/sidecar-token is sent only to a sidecar on this machine: pass "
          "the token as token or VOUCH_SIDECAR_TOKEN)";
    }
    throw SidecarError(answer.status, answer.text);
  }

  std::string url_;
  std::string token_;
  bool from_file_ = false;  // the token came from the saved file
  std::string token_problem_;
  double timeout_seconds_ = 10.0;
  Network network_;
};

}  // namespace vouch

#endif  // VOUCH_SIDECAR_HPP
