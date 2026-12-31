// Calling tools on a guarded MCP server, and signing every call your own
// functions make. The core decides what is signed; this sends it.
//
//   vouch::McpSession session(list_tools, call_tool);  // your MCP connection
//   std::string result = agent.call(session, "read_customer", R"({"id":"7"})");

#ifndef VOUCH_CALL_HPP
#define VOUCH_CALL_HPP

#include <optional>

#include "vouch.hpp"

namespace vouch {

// A call to a guarded MCP server that was not sent, so the server never saw it.
class CallNotSent : public VouchError {
 public:
  using VouchError::VouchError;
};

// A function that was not run, because its call could not be signed.
class SigningRefused : public VouchError {
 public:
  using VouchError::VouchError;
};

// One tools/call to send. Every text is JSON.
struct ToolRequest {
  std::string name;
  std::string arguments;        // exactly as they were signed
  std::string meta;             // the _meta, which holds the credential
  std::string input_responses;  // on a later round; else empty
  std::string request_state;    // on a later round; else empty
};

// Your MCP connection to one server. Keep one for the whole session: what the
// server published first is remembered in it.
struct McpSession {
  // The result of tools/list for a cursor (empty for the first page).
  std::function<std::string(const std::string&)> list_tools;
  // Sends one call and gives its result.
  std::function<std::string(const ToolRequest&)> call_tool;
  // Optional, for MCP 2.x: inputRequests to inputResponses. Each later round is
  // signed afresh.
  std::function<std::string(const std::string&)> answer_input;

  McpSession(std::function<std::string(const std::string&)> list,
             std::function<std::string(const ToolRequest&)> send)
      : list_tools(std::move(list)), call_tool(std::move(send)) {}

 private:
  friend struct detail::CallAccess;
  std::string seen;
  std::shared_ptr<std::mutex> lock = std::make_shared<std::mutex>();
};

struct CallOptions {
  // The name the server's policy checks calls against. Empty takes the one your
  // grant is for. It is never read from the server.
  std::string target;
  // The grant, or grant chain, to sign under, as JSON. Empty takes the one the
  // agent holds (a helper's), else the one VOUCH_GRANT names.
  std::string parent_credential;
  // Each call carries both proofs, Ed25519 and ML-DSA. false signs with the
  // Ed25519 key alone, as an identity whose key is held elsewhere must, and so
  // does an unset option for a call under a job card by an agent helper() made.
  std::optional<bool> post_quantum;
};

// What sign_tools signs each call for. Empty means left out.
struct SignToolsOptions {
  std::string target;    // a template; else the grant's target, else the first of the arguments
                         // target, url, endpoint, to, host and service that is text, else agent:tool-call
  std::string resource;  // a template; else the first of the arguments resource, path, id,
                         // invoice_id, query and table that is not null, else the function's name.
                         // Not used under a job card: a call there signs the hash of its own arguments
  std::string amount;    // the argument that holds what a call spends
  // The grant, or grant chain, to sign under, as JSON. Empty takes the one the
  // agent holds (a helper's), else the one VOUCH_GRANT names. A call the job
  // card does not allow does not run.
  std::string parent_credential;
  int64_t valid_seconds = 0;
  // Each call carries both proofs, Ed25519 and ML-DSA. false signs with the
  // Ed25519 key alone, as an identity whose key is held elsewhere must, and so
  // does an unset option for a call under a job card by an agent helper() made.
  std::optional<bool> post_quantum;
  // Called with each credential and tool name before the function runs.
  std::function<void(const std::string&, const std::string&)> on_signed;
};

// A function of its arguments (a JSON object) and the credential of the call.
using ToolFunction = std::function<std::string(const std::string&, const std::string&)>;
// The same function once signed: it takes the arguments alone.
using SignedTool = std::function<std::string(const std::string&)>;

namespace detail {

struct CallAccess {
  // One rule of the core, its refusal given back rather than thrown.
  static Json core(const Json& request) { return AgentIdentity::ask_core(vouch_identity_rules, request); }

  struct Grant {
    Json parent;  // null when there is none
    std::string under;
    bool from_environment = false;
  };

  static Json chosen(const std::optional<bool>& post_quantum) {
    return post_quantum ? Json::boolean(*post_quantum) : Json();
  }

  static Grant grant_under(const AgentIdentity& agent, const std::string& given, const std::string& action,
                           const std::string& target) {
    Grant out;
    if (!given.empty()) {
      try {
        out.parent = Json::parse(given);
      } catch (const JsonError&) {
        throw IdentityError("parent_credential is not valid JSON");
      }
      out.under = " under the grant";
      return out;
    }
    out.parent = agent.held_for(action, target);
    if (!out.parent.is_null()) {
      out.under = " under the grant";
      return out;
    }
    Json request = Json::object();
    request.set("fn", Json::text("grant"));
    request.set("did", Json::text(agent.did_));
    out.parent = AgentIdentity::store(request).at("parentCredential");
    out.from_environment = !out.parent.is_null();
    if (out.from_environment) out.under = " under the grant VOUCH_GRANT names";
    return out;
  }

  // Sign the core's "sign" object under `grant`. The one VOUCH_GRANT names is
  // read where every credential is made.
  static std::string sign(const AgentIdentity& agent, const Json& sign, const Grant& grant, bool post_quantum) {
    Json what = Json::object();
    for (const char* name : {"action", "target", "resource", "amount"}) {
      if (const Json* value = sign.find(name)) {
        if (!value->is_null()) what.set(name, *value);
      }
    }
    const Json* valid = sign.find("validSeconds");
    const int64_t seconds =
        valid != nullptr && !valid->is_null() ? static_cast<int64_t>(valid->as_number()) : 0;
    const bool named = !grant.parent.is_null() && !grant.from_environment;
    return agent.made(std::move(what), seconds, Amount(), named ? grant.parent.dump() : std::string(), post_quantum,
                      false);
  }

  // The arguments must be one JSON object.
  static Json object(const std::string& text) {
    Json out = Json::parse(text);
    out.names();  // throws for anything but an object
    return out;
  }

  static void optional(Json& request, const char* name, const std::string& value) {
    if (!value.empty()) request.set(name, Json::text(value));
  }

  static void read_listing(McpSession& session, const std::string& tool) {
    std::string listing, cursor;
    for (;;) {
      Json page;
      try {
        page = object(session.list_tools(cursor));
      } catch (const JsonError&) {
        throw CallNotSent(tool + " was not sent: the tool list cannot be read");
      }
      std::string next;
      const Json* found = page.find("nextCursor");
      if (found != nullptr && found->is_text()) next = found->as_text();
      Json request = Json::object();
      request.set("fn", Json::text("readListing"));
      optional(request, "seen", session.seen);
      optional(request, "listing", listing);
      const Json* tools = page.find("tools");
      request.set("tools", tools != nullptr && !tools->is_null() ? *tools : Json::array());
      request.set("last", Json::boolean(next.empty()));
      request.set("tool", Json::text(tool));
      Json answer;
      try {
        answer = core(request);
      } catch (const VouchError& e) {
        throw CallNotSent(tool + " was not sent: " + e.what());
      }
      if (const Json* why = answer.find("refusal")) throw CallNotSent(why->as_text());
      if (next.empty()) {
        const Json* seen = answer.find("seen");
        session.seen = seen != nullptr ? seen->as_text_or_empty() : std::string();
        return;
      }
      const Json* so_far = answer.find("listing");
      listing = so_far != nullptr ? so_far->as_text_or_empty() : std::string();
      cursor = next;
    }
  }

  static std::string run(const AgentIdentity& agent, McpSession& session, const std::string& tool,
                         const std::string& arguments, const CallOptions& options) {
    if (tool.empty()) {
      throw std::invalid_argument("call() takes the tool's name as text, such as \"read_customer\"");
    }
    const std::string not_sent = tool + " was not sent: ";
    Json sent_arguments;
    try {
      sent_arguments = object(arguments);
    } catch (const JsonError& e) {
      throw CallNotSent(not_sent + "an argument has no JSON form (" + e.what() + ")");
    }
    Grant grant;
    try {
      grant = grant_under(agent, options.parent_credential, tool, options.target);
    } catch (const VouchError& e) {
      throw CallNotSent(not_sent + e.what());
    }
    const std::lock_guard<std::mutex> held(*session.lock);
    Json answer;
    for (bool listed = false;; listed = true) {
      try {
        Json request = Json::object();
        request.set("fn", Json::text("toolCall"));
        request.set("tool", Json::text(tool));
        request.set("arguments", sent_arguments);
        request.set("listed", Json::boolean(listed));
        optional(request, "seen", session.seen);
        optional(request, "target", options.target);
        request.set("postQuantum", chosen(options.post_quantum));
        request.set("helper", Json::boolean(agent.is_helper_));
        if (!grant.parent.is_null()) request.set("parentCredential", grant.parent);
        answer = core(request);
      } catch (const CallNotSent&) {
        throw;
      } catch (const std::runtime_error& e) {
        throw CallNotSent(not_sent + e.what());
      }
      if (const Json* why = answer.find("refusal")) throw CallNotSent(why->as_text());
      if (listed || answer.find("list") == nullptr) break;
      read_listing(session, tool);
    }

    const Json& rounds = answer.at("rounds");
    ToolRequest request;
    request.name = tool;
    request.arguments = answer.at("arguments").dump();
    double without_answers = 0;
    for (double round = 1;; round++) {
      if (round > 1 && request.input_responses.empty()) without_answers++;
      if (round > rounds.at("most").as_number() ||
          without_answers > rounds.at("mostWithoutAnswers").as_number()) {
        throw CallNotSent(rounds.at("tooMany").as_text());
      }
      const std::string start = round == 1 ? tool + " was not sent" : rounds.at("notSent").as_text();
      std::string credential;
      try {
        credential = sign(agent, answer.at("sign"), grant, answer.at("postQuantum").as_boolean());
      } catch (const VouchError& e) {
        throw CallNotSent(start + ": it cannot be signed" + grant.under + " (" + e.what() + ")");
      }
      request.meta = "{\"com.vouch-protocol/credential\":" + credential;
      if (const CallPasses passes = call_passes().load()) {
        const auto [live_pass, session_proof] = passes(agent, credential);
        if (!live_pass.empty()) request.meta += ",\"com.vouch-protocol/live-pass\":" + live_pass;
        if (!session_proof.empty()) request.meta += ",\"com.vouch-protocol/session-proof\":" + session_proof;
      }
      request.meta += "}";
      std::string result = session.call_tool(request);
      if (!session.answer_input) return result;
      request.input_responses.clear();
      request.request_state.clear();
      try {
        const Json said = object(result);
        const Json* type = said.find("resultType");
        if (type == nullptr || !type->is_text() || type->as_text() != "input_required") return result;
        const Json* asked = said.find("inputRequests");
        if (asked != nullptr && !asked->is_null() && !asked->names().empty()) {
          const std::string answered = session.answer_input(asked->dump());
          if (answered != "{}") request.input_responses = answered;
        }
        const Json* state = said.find("requestState");
        if (state != nullptr && state->is_text()) request.request_state = state->as_text();
      } catch (const JsonError&) {
        return result;
      }
    }
  }

  static std::string run_tool(const AgentIdentity& agent, const std::string& name, const ToolFunction& function,
                              const SignToolsOptions& options, const std::string& arguments) {
    const std::string cannot = name + " was not run: ";
    Json given;
    try {
      given = object(arguments);
    } catch (const JsonError& e) {
      throw SigningRefused(cannot + "an argument has no JSON form (" + e.what() + ")");
    }
    Grant grant;
    Json answer;
    try {
      grant = grant_under(agent, options.parent_credential, name, options.target);
      Json request = Json::object();
      request.set("fn", Json::text("functionCall"));
      request.set("name", Json::text(name));
      request.set("arguments", std::move(given));
      optional(request, "target", options.target);
      optional(request, "resource", options.resource);
      optional(request, "amount", options.amount);
      request.set("postQuantum", chosen(options.post_quantum));
      request.set("helper", Json::boolean(agent.is_helper_));
      if (!grant.parent.is_null()) request.set("parentCredential", grant.parent);
      request.set("grantFromEnvironment", Json::boolean(grant.from_environment));
      if (options.valid_seconds != 0) request.set("validSeconds", Json::integer(options.valid_seconds));
      answer = core(request);
    } catch (const std::runtime_error& e) {
      throw SigningRefused(cannot + e.what());
    }
    if (const Json* why = answer.find("refusal")) throw SigningRefused(why->as_text());
    std::string credential;
    try {
      credential = sign(agent, answer.at("sign"), grant, answer.at("postQuantum").as_boolean());
    } catch (const VouchError& e) {
      throw SigningRefused(cannot + "it cannot be signed" + grant.under + " (" + e.what() + ")");
    }
    if (options.on_signed) options.on_signed(credential, name);
    return function(answer.at("arguments").dump(), credential);
  }
};

}  // namespace detail

inline std::string AgentIdentity::call(McpSession& session, const std::string& tool,
                               const std::string& arguments) const {
  return detail::CallAccess::run(*this, session, tool, arguments, CallOptions());
}

inline std::string AgentIdentity::call(McpSession& session, const std::string& tool, const std::string& arguments,
                               const CallOptions& options) const {
  return detail::CallAccess::run(*this, session, tool, arguments, options);
}

// Wrap each function so that every call is signed by `agent` before it runs. A
// call that cannot be signed does not run.
inline std::map<std::string, SignedTool> sign_tools(const AgentIdentity& agent,
                                                    const std::map<std::string, ToolFunction>& tools,
                                                    const SignToolsOptions& options = SignToolsOptions()) {
  std::map<std::string, SignedTool> out;
  for (const auto& [name, function] : tools) {
    if (name.empty() || !function) {
      throw std::invalid_argument("sign_tools cannot sign '" + name + "': it needs a name and a function");
    }
    out[name] = [agent, name = name, function = function, options](const std::string& arguments) {
      return detail::CallAccess::run_tool(agent, name, function, options, arguments);
    };
  }
  return out;
}

}  // namespace vouch

#endif  // VOUCH_CALL_HPP
