// Check an HTTP request before its handler runs (new in 5.1.0).
//
//   vouch::Guard gate(vouch::Policy::load());
//   vouch::HttpGuard http(gate);
//   vouch::HttpRoute route;
//   route.action = "charge";
//   route.amount = "body:total";
//   const vouch::HttpDecision d = http.check(call, route);
//   if (!d.allowed()) reply(d.status, d.content_type, d.body);
//
// The request is read by the core, the same way in every language: the host,
// the path, the query and the body are checked, and what your router could read
// another way is refused. C++ has no HTTP server in its standard library, so you
// hand over the facts of the request (see HttpCall).

#ifndef VOUCH_HTTP_GUARD_HPP
#define VOUCH_HTTP_GUARD_HPP

#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "vouch_guard.hpp"

namespace vouch {

// One HTTP request, as your server received it.
struct HttpCall {
  std::string method;  // "GET", "POST" and so on
  std::string scheme;  // "http" or "https"
  // The path and query as the client sent them, "/items?page=2". Behind a
  // router that takes a prefix off, still the whole path.
  std::string target;
  // The path your router matched, decoded, when it may differ from target. It
  // must be the end of the target's path, or the request is refused.
  std::optional<std::string> route_path;
  std::vector<std::pair<std::string, std::string>> headers;  // every line, in order
  // Your server's own host and port, for a request with no Host header.
  std::optional<std::pair<std::string, int>> server;
  // Reads the body: give at most `max` bytes, plus one more when there is more,
  // and an empty list when the request has no body. Give nothing, or throw, when
  // the body cannot be read, or something read it before the guard: the request
  // is then refused. With no function, a request that needs its body or says it
  // has one is refused. Give a function for every method: over HTTP/2 a GET can
  // have a body that its headers do not mention, and the guard cannot see it.
  std::function<std::optional<std::vector<uint8_t>>(size_t max)> read_body;
  // The client certificate your TLS layer verified, in DER, leaf first. A guard
  // with GuardOptions::peer_certificate reads the caller's workload from it, and
  // from nothing else.
  std::optional<std::vector<std::string>> peer_certificate;
};

// What a route acts on, such as "reports" or "reports/{name}". Text that could
// not work, such as "files/{path...}", throws a VouchError here, when the route
// is made.
class HttpResource {
 public:
  HttpResource() = default;
  HttpResource(const char* text) : HttpResource(std::string(text)) {}  // NOLINT: `route.resource = "reports"`
  HttpResource(std::string text) : text_(std::move(text)) {            // NOLINT
    using Json = guard_detail::Json;
    if (text_.empty()) return;
    Json request = Json::object();
    request.set("resource", Json::text(text_));
    const Json answer = guard_detail::ask_core(vouch_guard_rules, "httpRoute", std::move(request));
    if (!answer.at("problem").is_null()) throw VouchError(answer.at("problem").as_text());
  }
  const std::string& text() const { return text_; }

 private:
  std::string text_;
};

// What one route asks for.
struct HttpRoute {
  std::string action;  // what a credential must name
  // What the route acts on. Empty binds the method, the URL and, for a method
  // that carries one, the body.
  HttpResource resource;
  std::map<std::string, std::string> params;  // the route's path parameters
  bool bind_body = true;                      // whether the default resource binds the body
  // What the request spends. "total" is the path parameter of that name in
  // `params`, or else a member of the JSON body, or a query parameter on a GET.
  // To say the place yourself, write "path:total", "body:total" or
  // "query:total". Read it there and nowhere else in the handler.
  std::string amount;
  std::string header = "Vouch-Credential";
  std::string live_pass_header = "Vouch-Live-Pass";
  // Whether the handler never takes the amount from the body. Set it on a route
  // with its amount in the URL that takes a body the guard cannot look into,
  // such as an upload. Such a body is refused otherwise. A plain name
  // is then a path parameter only. With "body:total" it changes nothing.
  bool body_has_no_amount = false;
  // Whether a route with a resource of its own, or with bind_body off, takes a
  // credential from the JSON body too, as any other route does. The guard then
  // reads every body to its end, and refuses one that is not plain JSON or is
  // over the limit, a body sent with a GET, and a request that uses both
  // places. New in 5.1.0.
  bool body_credential = false;
};

// The answer on one request.
struct HttpDecision {
  Decision decision;
  int status = 200;           // 200 when allowed, else 401, 403, 413 or 503
  std::string content_type;   // of body, empty when allowed
  std::string body;           // the refusal to send back, as JSON text
  // The bytes that were checked, when the guard read the body.
  std::optional<std::vector<uint8_t>> request_body;
  // Whether the guard looked for a credential in the body. When it is false,
  // nobody checked a "vouchProtocol" member there, so do not use one. New in
  // 5.1.0.
  bool looked_in_body = false;

  bool allowed() const { return decision.allowed(); }
};

// Checks HTTP requests with a Guard. Safe to use from many threads.
class HttpGuard {
 public:
  explicit HttpGuard(const Guard& guard) : guard_(guard) {}

  // Whether `call` may run on `route`. It does not throw for what a request holds.
  HttpDecision check(const HttpCall& call, const HttpRoute& route) const {
    using Json = guard_detail::Json;
    std::optional<std::vector<uint8_t>> read;
    bool looked = false;
    Json named = Json::object();
    Json seen = Json::object();
    named.set("action", Json::text(route.action));
    seen.set("action", Json::text(route.action));
    seen.set("logResource", Json::text(latin1(call.method + " " + call.target.substr(0, call.target.find('?')))));
    const Decision decision = guard_.decided("http", named, std::move(seen), [&](Json& shown) -> Decision {
      std::optional<Json> body;
      const char* without = "unread";
      for (int round = 0; round < 2; round++) {
        const Json asked = guard_detail::ask_core(vouch_guard_rules, "httpCall", request_of(call, route, body, without));
        const std::string next = asked.at("next").as_text();
        if (next == "body") {
          const size_t limit = static_cast<size_t>(asked.at("limit").as_number());
          std::optional<std::vector<uint8_t>> got =
              call.read_body ? call.read_body(limit) : std::optional<std::vector<uint8_t>>();
          if (!got) {
            without = call.read_body ? "failed" : "gone";
          } else if (got->size() > limit) {
            without = "tooLarge";
          } else {
            Json sent = Json::object();
            sent.set("b64", Json::text(detail::base64_encode(*got)));
            body = std::move(sent);
            read = std::move(got);
          }
          continue;
        }
        for (const Json& advice : asked.at("advice").as_list()) say_once(advice.as_text());
        if (next == "done") return Decision(asked.at("decision"), false);
        looked = asked.at("lookedInBody").as_boolean();
        // The workload comes from the client certificate alone: the core
        // never reads one from the request.
        Json made = asked.at("call");
        guard_.read_peer(made, call.peer_certificate);
        shown = Guard::shown_call(made);
        return guard_.ask(Guard::input_of(asked.at("credential"), made), true);
      }
      return Guard::failed("the core asked for the body twice");
    });
    HttpDecision out{decision, 200, "", "", std::move(read), looked};
    if (!decision.allowed()) answer(out, route.action);
    return out;
  }

 private:
  // A header's bytes as text: what is not UTF-8 is read as Latin-1, as web
  // servers do, so that one odd header does not stop the request.
  static std::string latin1(const std::string& bytes) {
    if (detail::is_utf8(bytes)) return bytes;
    std::string out;
    for (const char c : bytes) {
      const auto b = static_cast<unsigned char>(c);
      if (b < 0x80) {
        out += c;
      } else {
        out += static_cast<char>(0xc0 | (b >> 6));
        out += static_cast<char>(0x80 | (b & 0x3f));
      }
    }
    return out;
  }

  // The target with each byte outside ASCII written as an escape, as the core
  // writes it. A target that is not UTF-8 then stays what it was, and is
  // refused, instead of being read as other letters.
  static std::string escaped(const std::string& target) {
    static const char hex[] = "0123456789ABCDEF";
    std::string out;
    for (const char c : target) {
      const auto b = static_cast<unsigned char>(c);
      if (b < 0x80) {
        out += c;
      } else {
        out += '%';
        out += hex[b >> 4];
        out += hex[b & 0xf];
      }
    }
    return out;
  }

  guard_detail::Json request_of(const HttpCall& call, const HttpRoute& route,
                                       const std::optional<guard_detail::Json>& body, const char* without) const {
    using Json = guard_detail::Json;
    Json request = Json::object();
    request.set("method", Json::text(call.method));
    request.set("scheme", Json::text(call.scheme));
    request.set("target", Json::text(escaped(call.target)));
    request.set("routePath", call.route_path ? Json::text(*call.route_path) : Json());
    Json headers = Json::array();
    for (const auto& line : call.headers) {
      Json pair = Json::array();
      pair.push(Json::text(latin1(line.first)));
      pair.push(Json::text(latin1(line.second)));
      headers.push(std::move(pair));
    }
    request.set("headers", std::move(headers));
    Json server;
    if (call.server) {
      server = Json::object();
      server.set("host", Json::text(call.server->first));
      server.set("port", Json::integer(call.server->second));
    }
    request.set("server", std::move(server));
    request.set("body", body ? *body : Json::text(without));
    Json asked = Json::object();
    asked.set("resource", Json::text_or_null(route.resource.text()));
    Json params = Json::object();
    for (const auto& one : route.params) params.set(one.first, Json::text(one.second));
    asked.set("params", std::move(params));
    asked.set("bindBody", Json::boolean(route.bind_body));
    asked.set("amount", Json::text_or_null(route.amount));
    asked.set("bodyHasNoAmount", Json::boolean(route.body_has_no_amount));
    asked.set("bodyCredential", Json::boolean(route.body_credential));
    asked.set("amountLine", Json::text("route.amount = \"{}\";"));
    asked.set("header", Json::text(route.header));
    asked.set("livePassHeader", Json::text(route.live_pass_header));
    Json out = Json::object();
    out.set("policy", Json::text(guard_.policy_.text_));
    out.set("action", Json::text(route.action));
    out.set("request", std::move(request));
    out.set("route", std::move(asked));
    return out;
  }

  void answer(HttpDecision& out, const std::string& action) const {
    using Json = guard_detail::Json;
    out.status = 403;
    out.content_type = "application/json";
    out.body = "{\"error\":\"refused\"}";
    try {
      Json refused = Json::object();
      refused.set("reason", Json::text(out.decision.reason()));
      refused.set("detail", Json::text_or_null(out.decision.detail()));
      Json request = Json::object();
      request.set("decision", std::move(refused));
      request.set("action", Json::text(action));
      const Json said = guard_detail::ask_core(vouch_guard_rules, "httpAnswer", std::move(request));
      out.status = static_cast<int>(said.at("status").as_number());
      out.content_type = said.at("contentType").as_text();
      out.body = said.at("body").as_text();
    } catch (const std::exception&) {
      // The refusal stands, with the plain answer above.
    }
  }

  static void say_once(const std::string& advice) {
    static std::mutex lock;
    static std::set<std::string> said;
    std::lock_guard<std::mutex> hold(lock);
    if (said.size() < 1000 && said.insert(advice).second) std::clog << "Vouch Protocol: " << advice << std::endl;
  }

  const Guard& guard_;
};

}  // namespace vouch

#endif  // VOUCH_HTTP_GUARD_HPP
