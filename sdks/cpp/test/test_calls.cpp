// Calling guarded tools and signing function calls.
//   LD_LIBRARY_PATH=../lib ./test_calls [the test-vectors folder]
#include <cstdlib>
#include <fstream>
#include <iostream>

#include "vouch_call.hpp"

using vouch::AgentIdentity;
using vouch::detail::Json;

namespace {

int failures = 0;

void check(bool ok, const std::string& what) {
  if (!ok) {
    std::cerr << "FAIL " << what << "\n";
    failures++;
  }
}

template <typename E, typename F>
bool throws(F run) {
  try {
    run();
  } catch (const E&) {
    return true;
  }
  return false;
}

// Equal as values: 1e21 and 1e+21 are one number.
bool same(const Json& a, const Json& b) {
  const std::string x = a.dump(), y = b.dump();
  if (x == y) return true;
  if (x.empty() || y.empty()) return false;
  if (x[0] == '{' && y[0] == '{') {
    if (a.names().size() != b.names().size()) return false;
    for (const std::string& name : a.names()) {
      const Json* other = b.find(name);
      if (other == nullptr || !same(a.at(name), *other)) return false;
    }
    return true;
  }
  if (x[0] == '[' && y[0] == '[') {
    if (a.as_list().size() != b.as_list().size()) return false;
    for (size_t i = 0; i < a.as_list().size(); i++) {
      if (!same(a.as_list()[i], b.as_list()[i])) return false;
    }
    return true;
  }
  if (x[0] == '"' || y[0] == '"' || x[0] == '{' || x[0] == '[') return false;
  return a.as_number() == b.as_number();
}

// The Ed25519 key inside a did:key.
std::string public_key(const std::string& did) {
  const std::string alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  std::vector<unsigned char> bytes;
  for (char c : did.substr(9)) {
    unsigned carry = static_cast<unsigned>(alphabet.find(c));
    for (auto& b : bytes) {
      carry += b * 58u;
      b = carry & 0xff;
      carry >>= 8;
    }
    for (; carry != 0; carry >>= 8) bytes.push_back(carry & 0xff);
  }
  std::string raw(bytes.rbegin(), bytes.rend());
  raw = raw.substr(raw.size() - 32);
  const std::string digits = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  unsigned value = 0;
  int bits = -6;
  for (unsigned char c : raw) {
    value = (value << 8) + c;
    for (bits += 8; bits >= 0; bits -= 6) out.push_back(digits[(value >> bits) & 0x3f]);
  }
  if (bits > -6) out.push_back(digits[((value << 8) >> (bits + 8)) & 0x3f]);
  while (out.size() % 4) out.push_back('=');
  return out;
}

vouch::McpSession session(const Json*& pages, std::vector<vouch::ToolRequest>& sent,
                          std::function<std::string(size_t)> answers) {
  return vouch::McpSession(
      [&pages](const std::string& cursor) {
        const size_t at = cursor.empty() ? 0 : std::stoul(cursor);
        Json tools = Json::array();
        for (const Json& one : pages->as_list()[at].as_list()) {
          const bool object = one.dump()[0] == '{';
          if (object && one.find("manyTools") != nullptr) {
            for (int i = 0; i < static_cast<int>(one.at("manyTools").as_number()); i++) {
              tools.push(Json::parse("{\"name\":\"t" + std::to_string(i) +
                                     "\",\"inputSchema\":{\"type\":\"object\"},\"_meta\":{\"com.vouch-protocol/"
                                     "intent\":{\"arguments\":\"all\"}}}"));
            }
          } else {
            tools.push(one);
          }
        }
        Json page = Json::object();
        page.set("tools", tools);
        if (at + 1 < pages->as_list().size()) page.set("nextCursor", Json::text(std::to_string(at + 1)));
        return page.dump();
      },
      [&sent, answers](const vouch::ToolRequest& request) {
        sent.push_back(request);
        return answers(sent.size());
      });
}

// The same calls sent as Python, with the same intent, and nothing sent where
// Python sends nothing. A grant in the file was made at the file's own time, so
// those cases are checked only where Python refuses.
void vectors(const std::string& folder) {
  std::ifstream file(folder + "/mcp-call/vector.json");
  const std::string text((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
  const Json vector = Json::parse(text);
  const std::string did = vector.at("agent").as_text();
  const AgentIdentity agent = AgentIdentity::load(did, vector.at("agentSeed").as_text(), public_key(did));
  int ran = 0;
  for (const Json& one : vector.at("cases").as_list()) {
    const std::string name = one.at("name").as_text();
    const Json* pages = nullptr;
    std::vector<vouch::ToolRequest> sent;
    vouch::McpSession connection = session(pages, sent, [](size_t) { return std::string("{}"); });
    for (const Json& call : one.at("calls").as_list()) {
      pages = &call.at("pages");
      const Json& expect = call.at("expect");
      const auto given = [](const Json* value) { return value != nullptr && !value->is_null(); };
      const bool refused = given(expect.find("refusal")) || given(expect.find("mistake"));
      const Json* tool = call.find("tool");
      if (given(call.find("argumentsText")) || tool == nullptr || !tool->is_text()) continue;
      const Json* parent = call.find("parentCredential");
      if (given(parent) && !refused) continue;
      vouch::CallOptions options;
      const Json* target = call.find("target");
      if (given(target) && target->is_text()) {
        if (target->as_text().empty()) continue;
        options.target = target->as_text();
      }
      if (given(parent)) options.parent_credential = parent->dump();
      const std::string arguments = given(call.find("arguments")) ? call.at("arguments").dump() : "{}";
      const size_t before = sent.size();
      ran++;
      try {
        agent.call(connection, tool->as_text(), arguments, options);
      } catch (const std::exception& e) {
        check(refused, name + ": " + e.what());
        check(sent.size() == before, name + ": sent and refused");
        continue;
      }
      check(!refused, name + ": sent, and Python refuses");
      if (refused) continue;
      const Json intent = Json::parse(sent.back().meta)
                              .at("com.vouch-protocol/credential")
                              .at("credentialSubject")
                              .at("intent");
      const Json& sign = expect.at("sign");
      for (const std::string& key : sign.names()) {
        if (key == "validSeconds") continue;
        const Json* got = intent.find(key);
        check(got != nullptr && same(*got, sign.at(key)), name + ": " + key);
      }
      if (const Json* wanted = expect.find("arguments")) {
        check(same(*wanted, Json::parse(sent.back().arguments)), name + ": arguments " + sent.back().arguments);
      }
    }
  }
  check(ran > 100, "only " + std::to_string(ran) + " vector calls ran");
}

void rounds_and_grant() {
  const AgentIdentity boss = AgentIdentity::create();
  const AgentIdentity agent = AgentIdentity::create();
  const std::string grant = boss.delegate(agent.did(), "read", "crm", "customers");
  const Json listing = Json::parse(
      "[[{\"name\":\"read\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"string\"}}},"
      "\"_meta\":{\"com.vouch-protocol/intent\":{\"resource\":\"customers/{id}\"}}}]]");
  const Json* pages = &listing;
  std::vector<vouch::ToolRequest> sent;
  vouch::McpSession connection = session(pages, sent, [](size_t n) {
    return n < 3 ? "{\"resultType\":\"input_required\",\"inputRequests\":{\"q\":{}},\"requestState\":\"s" +
                       std::to_string(n) + "\"}"
                 : std::string("{}");
  });
  connection.answer_input = [](const std::string&) { return std::string("{\"q\":{}}"); };
  vouch::CallOptions under;
  under.parent_credential = grant;
  agent.call(connection, "read", "{\"id\":\"7\"}", under);
  check(sent.size() == 3 && sent[0].meta != sent[1].meta && sent[2].request_state == "s2", "each round is signed");
  sent.clear();
  for (const char* bad : {"{\"id\":\"../7\"}", "[1]", "{\"id\":\"1\",\"id\":\"2\"}", "nonsense"}) {
    check(throws<vouch::CallNotSent>([&] { agent.call(connection, "read", bad, under); }), bad);
  }
  check(sent.empty(), "nothing is sent outside the grant");
  vouch::McpSession asking = session(pages, sent, [](size_t) {
    return std::string("{\"resultType\":\"input_required\",\"requestState\":\"s\"}");
  });
  asking.answer_input = connection.answer_input;
  vouch::CallOptions crm;
  crm.target = "crm";
  check(throws<vouch::CallNotSent>([&] { agent.call(asking, "read", "{\"id\":\"7\"}", crm); }) && sent.size() == 2,
        "a server that keeps asking gets no more credentials");
}

void signed_tools() {
  const AgentIdentity agent = AgentIdentity::create();
  std::vector<std::string> ran;
  vouch::SignToolsOptions options;
  options.target = "billing";
  options.resource = "invoices/{invoice}";
  options.amount = "cost";
  const auto tools = vouch::sign_tools(
      agent,
      {{"pay",
        [&ran](const std::string& arguments, const std::string& credential) {
          ran.push_back(credential);
          return arguments;
        }}},
      options);
  tools.at("pay")("{\"invoice\":\"42\",\"cost\":10}");
  check(ran.size() == 1, "the signed call ran");
  const Json intent = Json::parse(ran.at(0)).at("credentialSubject").at("intent");
  check(intent.at("resource").as_text() == "invoices/42" && intent.at("amount").as_number() == 10, "the intent");
  for (const char* bad : {"{\"invoice\":\"42\"}", "{\"invoice\":\"42\",\"cost\":-1}", "{\"cost\":1}",
                          "{\"invoice\":\"*\",\"cost\":1}", "nonsense"}) {
    check(throws<vouch::SigningRefused>([&] { tools.at("pay")(bad); }), bad);
  }
  check(ran.size() == 1, "a refused call does not run");
  check(throws<std::invalid_argument>([&] { vouch::sign_tools(agent, {{"x", nullptr}}); }), "no function");
}

// What Python's sign_tools signs (test-vectors/sign-tools).
void sign_tools_vector(const std::string& folder) {
  std::ifstream file(folder + "/sign-tools/vector.json");
  const std::string text((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
  const Json doc = Json::parse(text);
  const AgentIdentity agent = AgentIdentity::create();
  for (const Json& one : doc.at("cases").as_list()) {
    const std::string name = one.at("name").as_text(), tool = one.at("tool").as_text();
    vouch::SignToolsOptions options;
    if (const Json* v = one.find("target")) options.target = v->as_text();
    if (const Json* v = one.find("resource")) options.resource = v->as_text();
    if (const Json* v = one.find("amount")) options.amount = v->as_text();
    std::string credential;
    options.on_signed = [&credential](const std::string& signed_credential, const std::string&) {
      credential = signed_credential;
    };
    const auto tools = vouch::sign_tools(
        agent, {{tool, [](const std::string&, const std::string&) { return std::string(); }}}, options);
    const Json& expect = one.at("expect");
    bool refused = false;
    try {
      tools.at(tool)(one.at("arguments").dump());
    } catch (const vouch::SigningRefused&) {
      refused = true;
    }
    check(refused == (expect.find("refused") != nullptr), name + ": refused");
    if (refused || expect.find("refused") != nullptr) continue;
    const Json intent = Json::parse(credential).at("credentialSubject").at("intent");
    for (const char* key : {"action", "target", "resource", "amount"}) {
      const Json* want = expect.find(key);
      const Json* got = intent.find(key);
      check((want == nullptr) == (got == nullptr) && (want == nullptr || same(*want, *got)), name + ": " + key);
    }
  }
}

}  // namespace

int main(int argc, char** argv) {
  unsetenv("VOUCH_GRANT");
  vectors(argc > 1 ? argv[1] : "../../../test-vectors");
  rounds_and_grant();
  signed_tools();
  sign_tools_vector(argc > 1 ? argv[1] : "../../../test-vectors");
  if (failures == 0) std::cout << "all call tests passed\n";
  return failures == 0 ? 0 : 1;
}
