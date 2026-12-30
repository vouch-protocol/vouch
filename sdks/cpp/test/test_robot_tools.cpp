// The C++ guard for Gemini Robotics-ER 2 tools plays the shared vectors
// (test-vectors/gemini-robotics), and refuses tampered grants, wrong keys,
// replayed approvals, approvals for another call and a stop that arrives while
// a person decides. Against the real core:
//   g++ -std=c++17 -I../include test_robot_tools.cpp -o test_robot_tools -L../lib -lvouch_core_uniffi -pthread
//   LD_LIBRARY_PATH=../lib ./test_robot_tools [the test-vectors folder]

#include <stdlib.h>
#include <unistd.h>

#include <atomic>
#include <cmath>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <memory>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include "vouch_robot_tools.hpp"

using vouch::Json;
namespace rb = vouch::robotics;

static int passed = 0, failures = 0;

static void check(bool cond, const std::string& name) {
  if (cond) {
    passed++;
  } else {
    std::printf("  FAIL %s\n", name.c_str());
    failures++;
  }
}

static Json g_vector;

static std::string read_file(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    std::fprintf(stderr, "cannot open %s\n", path.c_str());
    std::exit(2);
  }
  std::stringstream text;
  text << in.rdbuf();
  return text.str();
}

// Two JSON values hold the same thing: members in any order, numbers by value.
static bool same(const Json& a, const Json& b) {
  if (a.is_null() || b.is_null()) return a.is_null() && b.is_null();
  if (a.is_boolean() || b.is_boolean()) return a.is_boolean() && b.is_boolean() && a.as_boolean() == b.as_boolean();
  if (a.is_number() || b.is_number()) return a.is_number() && b.is_number() && a.as_number() == b.as_number();
  if (a.is_text() || b.is_text()) return a.is_text() && b.is_text() && a.as_text() == b.as_text();
  if (a.is_list() || b.is_list()) {
    if (!a.is_list() || !b.is_list() || a.as_list().size() != b.as_list().size()) return false;
    for (size_t i = 0; i < a.as_list().size(); i++) {
      if (!same(a.as_list()[i], b.as_list()[i])) return false;
    }
    return true;
  }
  if (a.names().size() != b.names().size()) return false;
  for (const std::string& name : a.names()) {
    const Json* other = b.find(name);
    if (other == nullptr || !same(a.at(name), *other)) return false;
  }
  return true;
}

static Json get(const Json& v, const std::string& name) {
  const Json* found = v.is_object() ? v.find(name) : nullptr;
  return found == nullptr ? Json() : *found;
}

// root with the member at path set to value.
static Json with_path(Json root, const std::vector<std::string>& path, size_t at, const Json& value) {
  if (at + 1 == path.size()) {
    root.set(path[at], value);
    return root;
  }
  root.set(path[at], with_path(root.at(path[at]), path, at + 1, value));
  return root;
}

static Json with_path(const Json& root, const std::vector<std::string>& path, const Json& value) {
  return with_path(root, path, 0, value);
}

static Json object(std::initializer_list<std::pair<const char*, Json>> members) {
  Json out = Json::object();
  for (const auto& [name, value] : members) out.set(name, value);
  return out;
}

struct Party {
  std::string did;
  std::string seed;
  std::string pub;
  std::string mldsa_secret;
  std::string mldsa_public;
};

static Party vector_party(const std::string& name) {
  const Json p = g_vector.at("parties").at(name);
  const std::string did = p.at("did").as_text();
  return {did, p.at("seed").as_text(), vouch::detail::public_b64_for_did_key(did), p.at("mldsaSecretKey").as_text(),
          p.at("mldsaPublicKey").as_text()};
}

// A fresh did:web identity.
static Party web_party(const std::string& domain) {
  char* err = nullptr;
  const Json made = Json::parse(vouch::detail::take(vouch_generate_ed25519(&err), err));
  const Json pair = Json::parse(vouch::generate_mldsa());
  return {"did:web:" + domain, made.at("seed_b64").as_text(), made.at("public_b64").as_text(),
          pair.at("secret_b64").as_text(), pair.at("public_b64").as_text()};
}

// The pin of a signer: its Ed25519 key and its ML-DSA Multikey.
static Json pin(const Party& who) {
  const Json request = object({{"op", Json::text("multikeyEncode")},
                               {"algorithm", Json::text("ML-DSA-44")},
                               {"publicKey", Json::text(who.mldsa_public)}});
  char* err = nullptr;
  const Json answer =
      Json::parse(vouch::detail::take(vouch_proof_rules(vouch::detail::cstr(request.dump()), &err), err));
  return object({{"ed25519", Json::text(who.pub)}, {"mldsa", answer.at("multikey")}});
}

static Json trust_of(const Party& who) { return object({{who.did.c_str(), pin(who)}}); }

// Guard options that hold the robot's ML-DSA key pair.
static rb::RobotToolsOptions options_of(const Party& robot) {
  rb::RobotToolsOptions opts;
  opts.mldsa_secret_b64 = robot.mldsa_secret;
  opts.mldsa_public_b64 = robot.mldsa_public;
  return opts;
}

static Json peer_message(const Party& from, const std::string& to, const std::string& text) {
  return rb::robot_peer_message(from.did, from.seed, from.mldsa_secret, from.mldsa_public, to, text);
}

// A person's signed answer to an approval request.
static Json person_approval(const Party& who, const std::string& action_id, const std::string& robot_did,
                            const std::string& decision) {
  const Json params = object({{"approverDid", Json::text(who.did)},
                              {"actionId", Json::text(action_id)},
                              {"robotDid", Json::text(robot_did)},
                              {"decision", Json::text(decision)},
                              {"validFrom", Json::text(vouch::detail::iso_now())},
                              {"validUntil", Json::text(vouch::detail::iso_now(300))},
                              {"mldsaSecretKey", Json::text(who.mldsa_secret)},
                              {"mldsaPublicKey", Json::text(who.mldsa_public)}});
  return Json::parse(rb::build_action_approval(who.seed, params.dump()));
}

static Json approvals(const Json& one) {
  Json list = Json::array();
  list.push(one);
  return list;
}

struct RanLog {
  std::mutex mu;
  std::vector<std::string> names;
  size_t count() {
    std::lock_guard<std::mutex> lock(mu);
    return names.size();
  }
};

// Every call's signed order (a hand-off tool has one; any other call keeps null).
struct OrderLog {
  std::mutex mu;
  std::vector<Json> orders;
  Json last() {
    std::lock_guard<std::mutex> lock(mu);
    return orders.empty() ? Json() : orders.back();
  }
};

// The tools in specs, each answering "<name> ran" and keeping its call's
// signed order in orders.
static std::vector<rb::RobotTool> tools_keeping(const std::vector<Json>& specs, const std::shared_ptr<RanLog>& ran,
                                                const std::shared_ptr<OrderLog>& orders) {
  std::vector<rb::RobotTool> out;
  for (const Json& spec : specs) {
    const std::string name = spec.at("name").as_text();
    out.push_back({spec, [ran, orders, name](const rb::RobotCall& call) {
                     {
                       std::lock_guard<std::mutex> lock(ran->mu);
                       ran->names.push_back(name);
                     }
                     {
                       std::lock_guard<std::mutex> lock(orders->mu);
                       orders->orders.push_back(call.order);
                     }
                     return Json::text(name + " ran");
                   }});
  }
  return out;
}

static std::vector<rb::RobotTool> vector_tools(const std::shared_ptr<RanLog>& ran) {
  return tools_keeping(g_vector.at("tools").as_list(), ran, std::make_shared<OrderLog>());
}

// The vector's tool (or setup tool) with this name, or null.
static Json vector_tool(const std::string& name) {
  for (const char* list : {"tools", "setupTools"}) {
    for (const Json& spec : g_vector.at(list).as_list()) {
      if (spec.at("name").as_text() == name) return spec;
    }
  }
  return Json();
}

// v without its member name.
static Json without(const Json& v, const std::string& name) {
  Json out = Json::object();
  for (const std::string& n : v.names()) {
    if (n != name) out.set(n, v.at(n));
  }
  return out;
}

// A motor command as the vector writes it: point, forceN, speedMps and
// nearHumans (each but point may be left out).
static rb::MotorCommand vector_motor_command(const Json& c);

static std::vector<double> numbers(const Json& list) {
  std::vector<double> out;
  for (const Json& n : list.as_list()) out.push_back(n.as_number());
  return out;
}

static std::string time_free(const std::string& note) {
  const size_t start = std::string("already done at ").size();
  return note.substr(0, start) + "<time>" + note.substr(start + 20);
}

static rb::MotorCommand vector_motor_command(const Json& c) {
  rb::MotorCommand command;
  command.point = numbers(c.at("point"));
  if (const Json* f = c.find("forceN"); f != nullptr && f->is_number()) command.force_n = f->as_number();
  if (const Json* s = c.find("speedMps"); s != nullptr && s->is_number()) command.speed_mps = s->as_number();
  if (const Json* n = c.find("nearHumans"); n != nullptr && n->is_boolean()) command.near_humans = n->as_boolean();
  return command;
}

static Json main_grant() { return g_vector.at("grants").at("main"); }

static Json operator_trust() { return trust_of(vector_party("operator")); }

// Every step's answer, from the C++ guard.
static Json play_case(const Json& c) {
  const Party operator_ = vector_party("operator");
  const Party robot = vector_party("robot");
  const Party person = vector_party("person");
  const Party stranger = vector_party("stranger");
  auto ran = std::make_shared<RanLog>();
  auto orders = std::make_shared<OrderLog>();
  const Json trust = trust_of(operator_);
  // What the approve function reads. An approval thread may still run after
  // its step, so it holds this, never the locals here.
  struct Shared {
    std::mutex mu;
    std::string mode;
    Json kept;
    std::atomic<rb::RobotTools*> guard{nullptr};
  };
  auto shared = std::make_shared<Shared>();

  rb::RobotToolsOptions opts = options_of(robot);
  const std::vector<double> where = c.find("where") ? numbers(c.at("where")) : std::vector<double>{0.5, 0.5, 0.5};
  opts.where = [where] { return where; };
  std::optional<bool> near = false;
  if (const Json* n = c.find("nearHumans")) near = n->is_boolean() ? std::optional<bool>(n->as_boolean()) : std::nullopt;
  opts.near_humans = [near] { return near; };
  if (const Json* names = c.find("stops")) {
    Json list = Json::array();
    for (const Json& n : names->as_list()) list.push(g_vector.at("stops").at(n.as_text()));
    opts.stops = [list] { return list; };
    opts.stop_authorities = trust;
    if (const Json* f = c.find("fleet")) {
      std::vector<std::string> fleet;
      for (const Json& n : f->as_list()) fleet.push_back(n.as_text());
      opts.fleet = fleet;
    }
  }
  if (const Json* name = c.find("heartbeat")) {
    const Json beat = get(g_vector.at("heartbeats"), name->as_text());
    opts.heartbeat = [beat] { return beat; };
  }
  if (const Json* name = c.find("statusList")) {
    const Json list = g_vector.at("statusLists").at(name->as_text());
    opts.status_lists = [list](const std::string&) { return list; };
  }
  if (const Json* said = c.find("resolve")) {
    const Json told = *said;
    opts.resolve = [told](const std::string&, const Json&) -> std::optional<rb::RobotWorld> {
      rb::RobotWorld world;
      if (told.is_text() && told.as_text() == "nan") {
        // A point whose first number is not a number: it goes out as null.
        world.point = {std::numeric_limits<double>::quiet_NaN(), 0.5, 0.5};
        return world;
      }
      world.point = numbers(told.at("point"));
      if (const Json* f = told.find("forceN")) world.force_n = f->as_number();
      if (const Json* s = told.find("speedMps")) world.speed_mps = s->as_number();
      return world;
    };
  }
  if (const Json* w = c.find("repeatWindow")) {
    opts.repeat_window = std::chrono::milliseconds(static_cast<int64_t>(w->as_number() * 1000));
  }
  opts.approvers = trust_of(person);
  opts.approval_timeout = std::chrono::seconds(10);
  opts.approve = [shared, person, stranger](const rb::RobotApprovalRequest& r) -> Json {
    std::string mode;
    {
      std::lock_guard<std::mutex> lock(shared->mu);
      mode = shared->mode;
    }
    if (mode == "none") return Json();
    if (mode == "supersede") {
      // New text or speech came while the person was deciding.
      shared->guard.load()->supersede();
    }
    if (mode == "repeat") {
      std::lock_guard<std::mutex> lock(shared->mu);
      return shared->kept;
    }
    const Party& who = mode == "stranger" ? stranger : person;
    const std::string action = mode == "otherCall" ? r.action_id + "-other" : r.action_id;
    const std::string robot_did = mode == "otherRobot" ? "did:web:other-robot.example" : r.robot_did;
    const Json made = approvals(person_approval(who, action, robot_did, mode == "reject" ? "reject" : "approve"));
    std::lock_guard<std::mutex> lock(shared->mu);
    shared->kept = made;
    return made;
  };
  const std::string grant_name = c.find("grant") ? c.at("grant").as_text() : "main";
  auto tools = std::make_unique<rb::RobotTools>(tools_keeping(g_vector.at("tools").as_list(), ran, orders), robot.did,
                                                robot.seed,
                                                g_vector.at("grants").at(grant_name), trust, opts);
  shared->guard = tools.get();

  Json out = Json::array();
  for (const Json& step : c.at("steps").as_list()) {
    {
      std::lock_guard<std::mutex> lock(shared->mu);
      shared->mode = step.find("approval") ? step.at("approval").as_text() : "";
    }
    const size_t before = ran->count();
    const Json call = step.at("call");
    const std::string id = call.find("id") ? call.at("id").as_text() : "";
    Json response = tools->call(call.at("name").as_text(), get(call, "args"), id);
    const std::vector<Json> entries = tools->entries();
    const Json entry = entries.empty() ? Json::object() : entries.back();
    if (get(entry, "decision").is_text() && entry.at("decision").as_text() == "already_done") {
      Json output = response.at("output");
      output.set("repeat", Json::text(time_free(output.at("repeat").as_text())));
      response.set("output", output);
    }
    const bool called = ran->count() > before;
    Json answer = object({{"decision", get(entry, "decision")},
                          {"reasons", get(get(entry, "metadata"), "reasons")},
                          {"response", response},
                          {"hardwareCalled", Json::boolean(called)}});
    if (const Json* commands = step.find("motor"); commands != nullptr && commands->is_list()) {
      // The robot's controller checks each motor command against the order.
      // When the call did not run there is no order.
      const Json order = called ? orders->last() : Json();
      Json checked = Json::array();
      for (const Json& command : commands->as_list()) {
        rb::MotorCommand motor = vector_motor_command(command);
        motor.robot_key = pin(robot);
        const rb::MotorCheck m = rb::check_motor_command(order, robot.did, trust, motor);
        Json reasons = Json::array();
        for (const std::string& r : m.reasons) reasons.push(Json::text(r));
        checked.push(object({{"ok", Json::boolean(m.ok)}, {"reasons", reasons}}));
      }
      answer.set("handOffLimits", get(get(get(order, "credentialSubject"), "intent"), "handOffLimits"));
      answer.set("motor", checked);
    }
    out.push(answer);
  }
  return out;
}

static void play_every_shared_case() {
  const auto& cases = g_vector.at("cases").as_list();
  check(cases.size() == 53, "the vector holds 53 cases");
  int differ = 0;
  for (const Json& c : cases) {
    Json want = Json::array();
    for (const Json& s : c.at("steps").as_list()) want.push(s.at("expect"));
    const Json got = play_case(c);
    const bool ok = same(got, want);
    if (!ok) {
      differ++;
      std::printf("  %s\n    want %s\n    got  %s\n", c.at("name").as_text().c_str(), want.dump().c_str(),
                  got.dump().c_str());
    }
    check(ok, "shared case: " + c.at("name").as_text());
  }
  std::printf("shared cases: %zu played, %d differ\n", cases.size(), differ);
}

// A guard on grant with the tools in specs, a person to approve and an
// approver that answers nothing. Throws when the core refuses the setup.
static std::unique_ptr<rb::RobotTools> setup_guard(const Json& grant, const std::vector<Json>& specs,
                                                   const std::shared_ptr<OrderLog>& orders) {
  const Party robot = vector_party("robot");
  rb::RobotToolsOptions opts = options_of(robot);
  opts.where = [] { return std::vector<double>{0.5, 0.5, 0.5}; };
  opts.approvers = trust_of(vector_party("person"));
  opts.approve = [](const rb::RobotApprovalRequest&) { return Json(); };
  return std::make_unique<rb::RobotTools>(tools_keeping(specs, std::make_shared<RanLog>(), orders), robot.did,
                                          robot.seed, grant, operator_trust(), opts);
}

// The tool names a refused setup asks to mark as needing approval, from the
// words between "so mark " and " needsApproval: true" (null when none).
static Json marked_names(const std::string& text) {
  const size_t start = text.find("so mark ");
  const size_t end = text.find(" needsApproval: true");
  if (start == std::string::npos || end == std::string::npos || end < start) return Json();
  std::string names = text.substr(start + 8, end - start - 8);
  Json out = Json::array();
  size_t from = 0;
  for (size_t comma; (comma = names.find(", ", from)) != std::string::npos; from = comma + 2) {
    out.push(Json::text(names.substr(from, comma - from)));
  }
  out.push(Json::text(names.substr(from)));
  return out;
}

// The limits the guard's hand-off tools that need no approval sign into their
// orders: what the order of the first hand-off call that runs carries (null
// when none runs or it carries none). A hand-off that needs approval is
// refused here, since nobody approves.
static Json hand_off_limits(rb::RobotTools& guard, const std::vector<Json>& specs,
                            const std::shared_ptr<OrderLog>& orders) {
  for (const Json& spec : specs) {
    if (!get(get(spec, "robotTool"), "instruction").is_text()) continue;
    guard.call(spec.at("name").as_text(), object({{"instruction", Json::text("wave")}}));
    const Json order = orders->last();
    if (!order.is_null()) return get(get(get(order, "credentialSubject"), "intent"), "handOffLimits");
  }
  return Json();
}

static void guard_builds_or_refuses_every_shared_setup() {
  const auto& setups = g_vector.at("setups").as_list();
  check(setups.size() == 17, "the vector holds 17 setups");
  for (const Json& setup : setups) {
    const std::string name = setup.at("name").as_text();
    std::vector<Json> specs;
    for (const Json& n : setup.at("tools").as_list()) {
      const Json spec = vector_tool(n.as_text());
      check(!spec.is_null(), "setup " + name + ": a tool named " + n.as_text());
      specs.push_back(spec);
    }
    const Json grant_name = get(setup, "grant");
    const Json grant = g_vector.at("grants").at(grant_name.is_text() ? grant_name.as_text() : "main");
    auto orders = std::make_shared<OrderLog>();
    Json got;
    try {
      auto guard = setup_guard(grant, specs, orders);
      got = object({{"refused", Json::boolean(false)},
                    {"mark", Json::array()},
                    {"handOffLimits", hand_off_limits(*guard, specs, orders)}});
    } catch (const std::exception& e) {
      got = object({{"refused", Json::boolean(true)}, {"mark", marked_names(e.what())}, {"handOffLimits", Json()}});
    }
    check(same(got, setup.at("expect")), "setup: " + name + ": " + got.dump());
  }
}

static void controller_checks_every_shared_order() {
  const Party robot = vector_party("robot");
  const auto& orders = g_vector.at("orders").as_list();
  check(orders.size() == 9, "the vector holds 9 orders");
  for (const Json& played : orders) {
    Json got = Json::array();
    for (const Json& c : played.at("commands").as_list()) {
      rb::MotorCommand command = vector_motor_command(c);
      command.robot_key = pin(robot);
      const rb::MotorCheck m = rb::check_motor_command(played.at("order"), robot.did, operator_trust(), command);
      Json reasons = Json::array();
      for (const std::string& r : m.reasons) reasons.push(Json::text(r));
      got.push(object({{"ok", Json::boolean(m.ok)}, {"reasons", reasons}}));
    }
    check(same(got, played.at("expect")), "order: " + played.at("name").as_text() + ": " + got.dump());
  }
}

// A grant from the vector's operator for the vector's robot, with these tools
// named as needing a person's approval.
static Json grant_gating(const std::vector<std::string>& gated) {
  rb::RobotGrantOptions options;
  options.robot = vector_party("robot").did;
  options.tools = {"move_arm", "grip", "open_gripper", "run_instruction"};
  Json zero = Json::array(), one = Json::array();
  for (int i = 0; i < 3; i++) {
    zero.push(Json::integer(0));
    one.push(Json::integer(1));
  }
  options.area = object({{"type", Json::text("box")}, {"minM", zero}, {"maxM", one}});
  options.limits = object({{"maxForceN", Json::integer(20)}, {"maxSpeedMps", Json::number(0.5)}});
  options.needs_approval = gated;
  options.valid = std::chrono::hours(1);
  const Party op = vector_party("operator");
  options.mldsa_secret_b64 = op.mldsa_secret;
  options.mldsa_public_b64 = op.mldsa_public;
  return rb::issue_robot_grant(op.did, op.seed, options);
}

static void grant_naming_a_grip_gates_it_and_narrows_the_hand_off() {
  const Party robot = vector_party("robot");
  const Json grant = grant_gating({"grip"});
  // A guard without the grip cannot tell what the grant's grip does.
  std::string refusal;
  try {
    rb::RobotToolsOptions bare = options_of(robot);
    bare.where = [] { return std::vector<double>{0.5, 0.5, 0.5}; };
    rb::RobotTools refused(tools_keeping({vector_tool("move_arm"), vector_tool("open_gripper"),
                                          vector_tool("run_instruction")},
                                         std::make_shared<RanLog>(), std::make_shared<OrderLog>()),
                           robot.did, robot.seed, grant, operator_trust(), bare);
  } catch (const std::exception& e) {
    refusal = e.what();
  }
  check(refusal.find("so mark run_instruction needsApproval: true") != std::string::npos,
        "a guard without the grip the grant gates is refused: " + refusal);
  // A grip whose own definition asks no person: the grant gates it.
  Json free_grip = vector_tool("grip");
  free_grip.set("robotTool", without(free_grip.at("robotTool"), "needsApproval"));
  auto ran = std::make_shared<RanLog>();
  auto orders = std::make_shared<OrderLog>();
  rb::RobotToolsOptions opts = options_of(robot);
  opts.where = [] { return std::vector<double>{0.5, 0.5, 0.5}; };
  opts.approvers = trust_of(vector_party("person"));
  opts.approve = [](const rb::RobotApprovalRequest&) { return Json(); };
  rb::RobotTools guard(tools_keeping({vector_tool("move_arm"), free_grip, vector_tool("open_gripper"),
                                      vector_tool("run_instruction")},
                                     ran, orders),
                       robot.did, robot.seed, grant, operator_trust(), opts);
  const Json g = guard.call("grip", object({{"force_n", Json::integer(15)}}));
  check(get(g, "error").is_text() && ran->count() == 0, "the grant's grip waits for a person: " + g.dump());
  const Json r = guard.call("run_instruction", object({{"instruction", Json::text("wave")}}));
  check(same(get(r, "output"), Json::text("run_instruction ran")), "the hand-off runs: " + r.dump());
  const Json order = orders->last();
  const Json limits = get(get(get(order, "credentialSubject"), "intent"), "handOffLimits");
  check(same(limits, object({{"maxForceN", Json::integer(0)}, {"maxSpeedMps", Json::number(0.5)}})),
        "a grant that gates a grip narrows the hand-off: " + limits.dump());
  rb::MotorCommand grip;
  grip.point = {0.5, 0.5, 0.5};
  grip.force_n = 15;
  grip.speed_mps = 0;
  grip.near_humans = false;
  grip.robot_key = pin(robot);
  const rb::MotorCheck m = rb::check_motor_command(order, robot.did, operator_trust(), grip);
  check(!m.ok && m.reasons == std::vector<std::string>{"over_limits", "hand_off_limits: force_exceeded: 15N > 0N"},
        "a 15 N grip under the narrowed order is refused");
  bool refused = false;
  try {
    grant_gating({"open_door"});
  } catch (const std::exception&) {
    refused = true;
  }
  check(refused, "a grant cannot gate a tool it does not grant");
}

// A guard on the given grant, with a grip that needs a person.
static std::unique_ptr<rb::RobotTools> guard_with(std::function<Json(const rb::RobotApprovalRequest&)> approve,
                                                  const Json& grant, const Json& trust,
                                                  std::function<Json()> stops,
                                                  const std::shared_ptr<RanLog>& ran) {
  const Party robot = vector_party("robot");
  rb::RobotToolsOptions opts = options_of(robot);
  opts.where = [] { return std::vector<double>{0.5, 0.5, 0.5}; };
  opts.near_humans = [] { return std::optional<bool>(false); };
  opts.approvers = trust_of(vector_party("person"));
  opts.approval_timeout = std::chrono::seconds(5);
  opts.approve = std::move(approve);
  if (stops) {
    opts.stops = std::move(stops);
    opts.stop_authorities = operator_trust();
  }
  return std::make_unique<rb::RobotTools>(vector_tools(ran), robot.did, robot.seed, grant, trust, opts);
}

static std::function<Json(const rb::RobotApprovalRequest&)> approve_by(const Party& who) {
  return [who](const rb::RobotApprovalRequest& r) {
    return approvals(person_approval(who, r.action_id, r.robot_did, "approve"));
  };
}

static Json move_arm() {
  return object({{"x", Json::number(0.2)}, {"y", Json::number(0.3)}, {"z", Json::number(0.1)},
                 {"speed_mps", Json::number(0.2)}});
}

static Json grip(double force) { return object({{"force_n", Json::number(force)}}); }

static std::string error_text(const Json& r) {
  const Json words = get(r, "error");
  return words.is_text() ? words.as_text() : "(no refusal: " + r.dump() + ")";
}

static bool has(const std::string& text, const std::string& part) { return text.find(part) != std::string::npos; }

static void tampered_grant_never_moves_the_robot() {
  auto ran = std::make_shared<RanLog>();
  const Party person = vector_party("person");
  Json grant = with_path(main_grant(), {"toolGrant", "credentialSubject", "intent", "resource"},
                         Json::text("robot/everything"));
  auto tools = guard_with(approve_by(person), grant, operator_trust(), nullptr, ran);
  std::string w = error_text(tools->call("move_arm", move_arm()));
  check(has(w, "signed grant does not hold"), "a tampered tool grant is refused: " + w);
  grant = with_path(main_grant(), {"areaGrant", "credentialSubject", "physicalScope", "maxForceN"},
                    Json::integer(500));
  tools = guard_with(approve_by(person), grant, operator_trust(), nullptr, ran);
  w = error_text(tools->call("grip", grip(100)));
  check(has(w, "signed work area does not hold"), "a tampered work area is refused: " + w);
  check(ran->count() == 0, "a tampered grant never calls the hardware");
}

static void grant_checked_with_the_wrong_key_is_refused() {
  auto ran = std::make_shared<RanLog>();
  const Json trust = object({{vector_party("operator").did.c_str(), pin(vector_party("stranger"))}});
  auto tools = guard_with(approve_by(vector_party("person")), main_grant(), trust, nullptr, ran);
  const std::string w = error_text(tools->call("move_arm", move_arm()));
  check(has(w, "signed grant does not hold"), "a grant checked with the wrong key is refused: " + w);
  check(ran->count() == 0, "the wrong key never calls the hardware");
}

static void approval_works_once_and_for_its_own_call_only() {
  auto ran = std::make_shared<RanLog>();
  const Party person = vector_party("person");
  auto first = std::make_shared<Json>();
  auto first_mu = std::make_shared<std::mutex>();
  auto tools = guard_with(
      [person, first, first_mu](const rb::RobotApprovalRequest& r) {
        std::lock_guard<std::mutex> lock(*first_mu);
        // The approval of the call before, sent again.
        if (!first->is_null()) return *first;
        *first = approvals(person_approval(person, r.action_id, r.robot_did, "approve"));
        return *first;
      },
      main_grant(), operator_trust(), nullptr, ran);
  const Json r = tools->call("grip", grip(10), "call-1");
  check(same(get(r, "output"), Json::text("grip ran")), "the first approval runs the grip: " + r.dump());
  std::string w = error_text(tools->call("grip", grip(10), "call-1"));
  check(has(w, "does not hold for this exact call"), "the same approval again is refused: " + w);
  w = error_text(tools->call("grip", grip(12), "call-2"));
  check(has(w, "does not hold for this exact call"), "an approval for another call is refused: " + w);
  check(ran->count() == 1, "the grip ran once");
}

static void stop_arriving_while_a_person_decides_refuses_the_call() {
  auto ran = std::make_shared<RanLog>();
  const Party person = vector_party("person");
  auto stops_mu = std::make_shared<std::mutex>();
  auto stops = std::make_shared<Json>(Json::array());
  const Json stop = g_vector.at("stops").at("forRobot");
  auto tools = guard_with(
      [person, stops, stops_mu, stop](const rb::RobotApprovalRequest& r) {
        {
          // The operator hits the emergency stop while the person approves.
          std::lock_guard<std::mutex> lock(*stops_mu);
          stops->push(stop);
        }
        return approvals(person_approval(person, r.action_id, r.robot_did, "approve"));
      },
      main_grant(), operator_trust(),
      [stops, stops_mu] {
        std::lock_guard<std::mutex> lock(*stops_mu);
        return *stops;
      },
      ran);
  const std::string w = error_text(tools->call("grip", grip(10)));
  check(has(w, "emergency stop"), "a stop that arrives while a person decides refuses the call: " + w);
  check(ran->count() == 0, "a stop while deciding never calls the hardware");
}

static void stops_that_cannot_be_read_count_as_a_stop() {
  auto ran = std::make_shared<RanLog>();
  const std::vector<std::function<Json()>> feeds = {
      [] {
        Json list = Json::array();
        list.push(object({{"not", Json::text("a stop")}}));
        return list;
      },
      []() -> Json { throw std::runtime_error("the stop feed is down"); },
      []() -> Json { throw 42; },
  };
  for (const auto& feed : feeds) {
    auto tools = guard_with(approve_by(vector_party("person")), main_grant(), operator_trust(), feed, ran);
    const std::string w = error_text(tools->call("move_arm", move_arm()));
    check(has(w, "emergency stop"), "stops that cannot be read count as a stop: " + w);
  }
  check(ran->count() == 0, "unreadable stops never call the hardware");
}

static void hand_off_order_is_checked_by_the_robot_controller() {
  const Party robot = vector_party("robot");
  const Party person = vector_party("person");
  auto ran = std::make_shared<RanLog>();
  auto tools = vector_tools(ran);
  check(tools[5].spec.at("name").as_text() == "run_instruction", "tool 5 is run_instruction");
  auto order = std::make_shared<Json>();
  tools[5].run = [order](const rb::RobotCall& call) {
    *order = call.order;
    return Json::text("handed over");
  };
  rb::RobotToolsOptions opts = options_of(robot);
  opts.where = [] { return std::vector<double>{0.5, 0.5, 0.5}; };
  opts.approvers = trust_of(person);
  opts.approve = [](const rb::RobotApprovalRequest&) { return Json(); };
  rb::RobotTools guard(tools, robot.did, robot.seed, main_grant(), operator_trust(), opts);
  const Json r = guard.call("run_instruction", object({{"instruction", Json::text("pick up the cup")}}));
  check(same(get(r, "output"), Json::text("handed over")), "the hand-off runs: " + r.dump());

  rb::MotorCommand inside;
  inside.point = {0.5, 0.5, 0.5};
  inside.force_n = 0;
  inside.speed_mps = 0.2;
  inside.near_humans = false;
  // A did:key robot's order needs its pin: its ML-DSA key is not in its DID.
  check(rb::check_motor_command(*order, robot.did, operator_trust(), inside).reasons ==
            std::vector<std::string>{"order_not_verified"},
        "a did:key robot's order without its pin is refused");
  inside.robot_key = pin(robot);
  const rb::MotorCheck ok = rb::check_motor_command(*order, robot.did, operator_trust(), inside);
  check(ok.ok && ok.instruction == "pick up the cup", "a command inside the order is ok");
  // grip needs a person, and the tools that run without one use no force,
  // so a step handed to the controller may use no force either.
  const Json limits = get(get(get(*order, "credentialSubject"), "intent"), "handOffLimits");
  check(same(limits, object({{"maxForceN", Json::integer(0)}, {"maxSpeedMps", Json::number(0.5)}})),
        "the order carries the hand-off limits: " + limits.dump());
  rb::MotorCommand grip_command = inside;
  grip_command.force_n = 15;
  grip_command.speed_mps = 0;
  check(rb::check_motor_command(*order, robot.did, operator_trust(), grip_command).reasons ==
            std::vector<std::string>{"over_limits", "hand_off_limits: force_exceeded: 15N > 0N"},
        "a 15 N grip handed to the controller is refused");
  rb::MotorCommand unsaid = inside;
  unsaid.force_n.reset();
  check(!rb::check_motor_command(*order, robot.did, operator_trust(), unsaid).ok,
        "a command that does not say its force is refused");
  rb::MotorCommand nan_force = inside;
  nan_force.force_n = std::numeric_limits<double>::quiet_NaN();
  check(!rb::check_motor_command(*order, robot.did, operator_trust(), nan_force).ok,
        "a force that is not a number is refused");
  // Removing or raising the signed hand-off limits breaks the order's signature.
  const Json intent = get(get(*order, "credentialSubject"), "intent");
  const Json removed = with_path(*order, {"credentialSubject", "intent"}, without(intent, "handOffLimits"));
  check(rb::check_motor_command(removed, robot.did, operator_trust(), grip_command).reasons ==
            std::vector<std::string>{"order_not_verified"},
        "an order with its hand-off limits removed is refused");
  const Json raised = with_path(*order, {"credentialSubject", "intent", "handOffLimits"},
                                object({{"maxForceN", Json::integer(20)}}));
  check(rb::check_motor_command(raised, robot.did, operator_trust(), grip_command).reasons ==
            std::vector<std::string>{"order_not_verified"},
        "an order with its hand-off limits raised is refused");
  // A did:key robot with another key given: refused.
  rb::MotorCommand other_key = inside;
  other_key.robot_key = pin(vector_party("stranger"));
  check(rb::check_motor_command(*order, robot.did, operator_trust(), other_key).reasons ==
            std::vector<std::string>{"order_not_verified"},
        "a did:key robot's order with another key is refused");
  rb::MotorCommand outside = inside;
  outside.point = {2, 0.5, 0.5};
  check(rb::check_motor_command(*order, robot.did, operator_trust(), outside).reasons ==
            std::vector<std::string>{"outside_area"},
        "a point outside the area is refused");
  rb::MotorCommand not_a_number = inside;
  not_a_number.point = {std::numeric_limits<double>::quiet_NaN(), 0.5, 0.5};
  check(!rb::check_motor_command(*order, robot.did, operator_trust(), not_a_number).ok,
        "a point that is not a number is refused");
  rb::MotorCommand fast = inside;
  fast.speed_mps = 3;
  const auto fast_check = rb::check_motor_command(*order, robot.did, operator_trust(), fast);
  check(!fast_check.reasons.empty() && fast_check.reasons[0] == "over_limits", "a fast command is refused");
  const Json tampered = with_path(*order, {"credentialSubject", "intent", "instruction"}, Json::text("throw the cup"));
  check(rb::check_motor_command(tampered, robot.did, operator_trust(), inside).reasons ==
            std::vector<std::string>{"order_not_verified"},
        "a tampered order is refused");
  rb::MotorCommand stopped = inside;
  stopped.stops = Json::array();
  stopped.stops.push(g_vector.at("stops").at("forRobot"));
  stopped.stop_authorities = operator_trust();
  check(rb::check_motor_command(*order, robot.did, operator_trust(), stopped).reasons ==
            std::vector<std::string>{"stopped"},
        "a stopped robot refuses the command");
}

static void peer_message_is_read_once_and_only_unchanged() {
  const Party robot = vector_party("robot");
  const Party other = vector_party("person");
  const Party stranger = vector_party("stranger");
  auto ran = std::make_shared<RanLog>();
  rb::RobotToolsOptions opts = options_of(robot);
  opts.where = [] { return std::vector<double>{0.5, 0.5, 0.5}; };
  opts.approvers = trust_of(other);
  opts.approve = [](const rb::RobotApprovalRequest&) { return Json(); };
  opts.peers = trust_of(other);
  rb::RobotTools guard(vector_tools(ran), robot.did, robot.seed, main_grant(), operator_trust(), opts);
  const Json message = peer_message(other, robot.did, "the shelf is clear");
  const auto first = guard.read_peer_message(message);
  check(first && *first == "the shelf is clear", "a peer message is read");
  check(!guard.read_peer_message(message), "the same message again is dropped");
  Json changed = peer_message(other, robot.did, "go");
  changed.set("text", Json::text("drive into the wall"));
  check(!guard.read_peer_message(changed), "a changed message is dropped");
  const Json unknown = peer_message(stranger, robot.did, "hello");
  check(!guard.read_peer_message(unknown), "a stranger's message is dropped");
  std::vector<std::string> decisions;
  for (const Json& e : guard.entries()) decisions.push_back(e.at("decision").as_text());
  check(decisions == std::vector<std::string>{"accepted", "refused", "refused", "refused"},
        "every message goes into the trail");
  const Json record = guard.signed_record();
  check(same(get(record, "count"), Json::integer(4)), "the signed record counts 4: " + get(record, "count").dump());
}

static void fresh_heartbeat_runs_and_forged_one_does_not() {
  const Party robot = vector_party("robot");
  const Party stranger = vector_party("stranger");
  const Party person = vector_party("person");
  const Json digest = g_vector.at("heartbeats").at("stale").at("credentialSubject").at("motionDigest");
  // A heartbeat in the robot's name, signed with who's key.
  const auto beat = [&](const Party& who) {
    const Json params = object({{"robotDid", Json::text(robot.did)},
                                {"sessionId", Json::text("urn:uuid:session-2")},
                                {"intervalIndex", Json::integer(0)},
                                {"intervalSeconds", Json::integer(10)},
                                {"motionDigest", digest},
                                {"validFrom", Json::text(vouch::detail::iso_now())},
                                {"mldsaSecretKey", Json::text(who.mldsa_secret)},
                                {"mldsaPublicKey", Json::text(who.mldsa_public)}});
    return Json::parse(rb::build_robot_heartbeat(who.seed, params.dump()));
  };
  const std::vector<std::pair<Json, bool>> cases = {{beat(robot), true}, {beat(stranger), false}};
  for (const auto& [heartbeat, runs] : cases) {
    auto ran = std::make_shared<RanLog>();
    rb::RobotToolsOptions opts = options_of(robot);
    opts.where = [] { return std::vector<double>{0.5, 0.5, 0.5}; };
    opts.near_humans = [] { return std::optional<bool>(false); };
    opts.approvers = trust_of(person);
    opts.approve = [](const rb::RobotApprovalRequest&) { return Json(); };
    const Json hb = heartbeat;
    opts.heartbeat = [hb] { return hb; };
    rb::RobotTools guard(vector_tools(ran), robot.did, robot.seed, main_grant(), operator_trust(), opts);
    const Json r = guard.call("move_arm", move_arm());
    check((r.find("output") != nullptr) == runs,
          std::string(runs ? "a fresh heartbeat runs" : "a forged heartbeat is refused") + ": " + r.dump());
    check((ran->count() == 1) == runs, "the hardware runs only with the robot's own heartbeat");
  }
}

static void cancellation_replaces_a_waiting_call() {
  auto ran = std::make_shared<RanLog>();
  const Party person = vector_party("person");
  auto holder = std::make_shared<std::atomic<rb::RobotTools*>>(nullptr);
  auto tools = guard_with(
      [person, holder](const rb::RobotApprovalRequest& r) {
        // The Live session cancels this call while the person decides.
        Json ids = Json::array();
        ids.push(Json::text(r.call_id));
        holder->load()->respond(object({{"ids", ids}}));
        return approvals(person_approval(person, r.action_id, r.robot_did, "approve"));
      },
      main_grant(), operator_trust(), nullptr, ran);
  holder->store(tools.get());
  Json calls = Json::array();
  calls.push(object({{"id", Json::text("fc-1")}, {"name", Json::text("grip")}, {"args", grip(10)}}));
  const std::vector<Json> answers = tools->respond(object({{"functionCalls", calls}}));
  check(answers.size() == 1 && same(get(answers[0], "id"), Json::text("fc-1")), "one answer, for fc-1");
  if (!answers.empty()) {
    const std::string w = error_text(get(answers[0], "response"));
    check(has(w, "Vouch Protocol refused grip"), "a cancelled call is refused: " + w);
  }
  check(ran->count() == 0, "a cancelled call never calls the hardware");
}

static Json web_grant(const Party& issuer, const Party& robot) {
  rb::RobotGrantOptions options;
  options.robot = robot.did;
  options.tools = {"move_arm", "grip", "run_instruction"};
  Json zero = Json::array(), one = Json::array();
  for (int i = 0; i < 3; i++) {
    zero.push(Json::integer(0));
    one.push(Json::integer(1));
  }
  options.area = object({{"type", Json::text("box")}, {"minM", zero}, {"maxM", one}});
  options.limits = object({{"maxForceN", Json::integer(20)}, {"maxSpeedMps", Json::number(0.5)}});
  options.valid = std::chrono::hours(1);
  options.mldsa_secret_b64 = issuer.mldsa_secret;
  options.mldsa_public_b64 = issuer.mldsa_public;
  return rb::issue_robot_grant(issuer.did, issuer.seed, options);
}

static std::unique_ptr<rb::RobotTools> web_guard(const Party& robot, const Json& grant, const Json& trust,
                                                 std::vector<rb::RobotTool> tools) {
  rb::RobotToolsOptions opts = options_of(robot);
  opts.where = [] { return std::vector<double>{0.5, 0.5, 0.5}; };
  opts.near_humans = [] { return std::optional<bool>(false); };
  opts.approvers = trust_of(vector_party("person"));
  opts.approve = [](const rb::RobotApprovalRequest&) { return Json(); };
  return std::make_unique<rb::RobotTools>(std::move(tools), robot.did, robot.seed, grant, trust, opts);
}

static void did_web_robot_moves_under_a_did_web_operator_grant() {
  const Party op = web_party("operator.example");
  const Party robot = web_party("robot.example");
  auto ran = std::make_shared<RanLog>();
  auto tools = web_guard(robot, web_grant(op, robot), trust_of(op), vector_tools(ran));
  const Json r = tools->call("move_arm", move_arm());
  check(same(get(r, "output"), Json::text("move_arm ran")), "a did:web robot moves: " + r.dump());
  check(ran->count() == 1, "the did:web robot's hardware was called once");
}

static void did_web_grant_from_an_untrusted_operator_is_refused() {
  const Party op = web_party("operator.example");
  const Party stranger = web_party("stranger.example");
  const Party robot = web_party("robot.example");
  auto ran = std::make_shared<RanLog>();
  auto tools = web_guard(robot, web_grant(stranger, robot), trust_of(op), vector_tools(ran));
  const std::string w = error_text(tools->call("move_arm", move_arm()));
  check(has(w, "signed grant does not hold"), "a grant from an operator the robot does not trust is refused: " + w);
  check(ran->count() == 0, "an untrusted grant never calls the hardware");
}

static void did_web_robot_hands_off_and_its_controller_checks_with_its_key() {
  const Party op = web_party("operator.example");
  const Party robot = web_party("robot.example");
  auto ran = std::make_shared<RanLog>();
  const Json trust = trust_of(op);
  auto list = vector_tools(ran);
  auto order = std::make_shared<Json>();
  list[5].run = [order](const rb::RobotCall& call) {
    *order = call.order;
    return Json::text("handed over");
  };
  auto tools = web_guard(robot, web_grant(op, robot), trust, list);
  const Json r = tools->call("run_instruction", object({{"instruction", Json::text("pick up the cup")}}));
  check(same(get(r, "output"), Json::text("handed over")), "the did:web hand-off runs: " + r.dump());
  rb::MotorCommand command;
  command.point = {0.5, 0.5, 0.5};
  command.force_n = 0;
  command.speed_mps = 0.2;
  command.near_humans = false;
  command.robot_key = pin(robot);
  const auto ok = rb::check_motor_command(*order, robot.did, trust, command);
  check(ok.ok, "the controller checks a did:web order with the robot's key");
  // Without the robot's key a did:web order cannot be checked.
  command.robot_key = Json();
  check(rb::check_motor_command(*order, robot.did, trust, command).reasons ==
            std::vector<std::string>{"robot_key_needed"},
        "a did:web order without the robot's key needs the key");
  // Another key (a stranger's, the operator's): refused.
  for (const Json& key : {pin(web_party("robot.example")), pin(op), Json::text(robot.pub)}) {
    command.robot_key = key;
    check(rb::check_motor_command(*order, robot.did, trust, command).reasons ==
              std::vector<std::string>{"order_not_verified"},
          "a did:web order with another key is refused");
  }
  // The robot's key never lets the robot start a grant.
  command.robot_key = pin(robot);
  check(rb::check_motor_command(*order, robot.did, trust_of(robot), command).reasons ==
            std::vector<std::string>{"order_not_verified"},
        "a robot that trusts only itself is refused");
}

static void record_sink_that_fails_refuses_the_call() {
  const Party robot = vector_party("robot");
  const Party person = vector_party("person");
  for (const bool fails : {false, true}) {
    auto ran = std::make_shared<RanLog>();
    auto lines = std::make_shared<std::vector<std::string>>();
    rb::RobotToolsOptions opts = options_of(robot);
    opts.where = [] { return std::vector<double>{0.5, 0.5, 0.5}; };
    opts.near_humans = [] { return std::optional<bool>(false); };
    opts.approvers = trust_of(person);
    opts.approve = [](const rb::RobotApprovalRequest&) { return Json(); };
    opts.peers = trust_of(person);
    opts.on_record = [fails, lines](const std::string& line) {
      if (fails) throw std::runtime_error("the disk is full");
      lines->push_back(line);
    };
    rb::RobotTools guard(vector_tools(ran), robot.did, robot.seed, main_grant(), operator_trust(), opts);
    const Json r = guard.call("move_arm", move_arm());
    const auto read = guard.read_peer_message(peer_message(person, robot.did, "clear"));
    if (fails) {
      check(has(error_text(r), "its record could not be written"), "a failing sink refuses the call: " + r.dump());
      check(ran->count() == 0, "a failing sink never calls the hardware");
      check(!read, "a failing sink refuses a peer message");
      check(guard.entries().empty() && guard.trail_text().empty(), "lines the sink refused are not kept");
      // A refusal stands when its record fails.
      const Json refused = guard.call("grip", grip(500));
      check(refused.find("error") != nullptr && ran->count() == 0, "a refusal stands: " + refused.dump());
    } else {
      check(same(get(r, "output"), Json::text("move_arm ran")), "a working sink lets the call run: " + r.dump());
      check(read && *read == "clear", "a working sink lets a peer message be read");
      std::string joined;
      for (const std::string& line : *lines) joined += line + "\n";
      check(lines->size() == 2 && joined == guard.trail_text(), "the sink gets exactly the trail lines");
    }
  }
}

static void approval_that_comes_after_its_wait_is_refused() {
  const Party robot = vector_party("robot");
  const Party person = vector_party("person");
  auto ran = std::make_shared<RanLog>();
  struct Clock {
    std::mutex mu;
    std::chrono::system_clock::time_point at = std::chrono::system_clock::now();
  };
  auto clock = std::make_shared<Clock>();
  rb::RobotToolsOptions opts = options_of(robot);
  opts.where = [] { return std::vector<double>{0.5, 0.5, 0.5}; };
  opts.near_humans = [] { return std::optional<bool>(false); };
  opts.approvers = trust_of(person);
  opts.approval_timeout = std::chrono::seconds(5);
  opts.clock = [clock] {
    std::lock_guard<std::mutex> lock(clock->mu);
    return clock->at;
  };
  opts.approve = [clock, person](const rb::RobotApprovalRequest& r) {
    const Json made = approvals(person_approval(person, r.action_id, r.robot_did, "approve"));
    // The robot's clock says the wait is over when the answer comes.
    std::lock_guard<std::mutex> lock(clock->mu);
    clock->at += std::chrono::seconds(20);
    return made;
  };
  rb::RobotTools guard(vector_tools(ran), robot.did, robot.seed, main_grant(), operator_trust(), opts);
  const std::string w = error_text(guard.call("grip", grip(10)));
  check(has(w, "no person approved it in time"), "a late approval is refused: " + w);
  check(ran->count() == 0, "a late approval never calls the hardware");
}

static void check_again_is_bound_to_the_call() {
  const Party robot = vector_party("robot");
  const auto now_ms = [] { return Json::integer(rb::robot_detail::unix_ms(std::chrono::system_clock::now())); };
  const Json who = object({{"did", Json::text(robot.did)}, {"mldsaPublicKey", Json::text(robot.mldsa_public)}});
  const Json started = rb::robot_detail::rules(object({{"fn", Json::text("start")},
                                                       {"robot", who},
                                                       {"grant", main_grant()},
                                                       {"trust", operator_trust()},
                                                       {"tools", g_vector.at("tools")},
                                                       {"where", Json::boolean(true)},
                                                       {"approve", Json::boolean(true)},
                                                       {"stops", Json::boolean(false)},
                                                       {"approvers", trust_of(vector_party("person"))}}));
  Json request = object({{"fn", Json::text("check")},
                         {"grant", main_grant()},
                         {"trust", operator_trust()},
                         {"nowMs", now_ms()},
                         {"name", Json::text("grip")},
                         {"tool", started.at("tools").as_list()[1]},
                         {"arguments", grip(10)},
                         {"callId", Json::text("call-1")},
                         {"where", rb::robot_detail::finite_list({0.5, 0.5, 0.5})},
                         {"nearHumans", Json::boolean(false)}});
  const auto ask = [&](const Json& r) {
    return rb::robot_detail::signing_rules(r, "robot", robot.did, robot.seed, robot.mldsa_secret, robot.mldsa_public);
  };
  const Json first = ask(request);
  check(rb::robot_detail::is_true(first, "ok"), "the first check passes: " + first.dump());
  request.set("signed", get(first, "signed"));
  check(rb::robot_detail::is_true(ask(request), "ok"), "the same call checked again passes");
  Json wanted = Json::array();
  wanted.push(Json::text("grant_not_verified"));
  for (const auto& [member, value] : {std::pair<const char*, Json>{"arguments", grip(12)},
                                      std::pair<const char*, Json>{"callId", Json::text("call-2")}}) {
    Json changed = request;
    changed.set(member, value);
    const Json again = ask(changed);
    check(!rb::robot_detail::is_true(again, "ok") && same(get(get(again, "decision"), "reasons"), wanted),
          std::string("a changed ") + member + " is refused: " + again.dump());
  }
}

static void call_runs_with_the_approved_arguments() {
  const Party person = vector_party("person");
  const Party robot = vector_party("robot");
  auto ran = std::make_shared<RanLog>();
  auto got = std::make_shared<Json>();
  auto list = vector_tools(ran);
  check(list[1].spec.at("name").as_text() == "grip", "tool 1 is grip");
  list[1].run = [got](const rb::RobotCall& call) {
    *got = call.arguments;
    return Json::text("gripped");
  };
  auto passed_in = std::make_shared<Json>(grip(10));
  rb::RobotToolsOptions opts = options_of(robot);
  opts.where = [] { return std::vector<double>{0.5, 0.5, 0.5}; };
  opts.near_humans = [] { return std::optional<bool>(false); };
  opts.approvers = trust_of(person);
  opts.approve = [person, passed_in](const rb::RobotApprovalRequest& r) {
    // The host changes the arguments it passed while the person decides.
    passed_in->set("force_n", Json::integer(500));
    return approvals(person_approval(person, r.action_id, r.robot_did, "approve"));
  };
  rb::RobotTools guard(list, robot.did, robot.seed, main_grant(), operator_trust(), opts);
  const Json r = guard.call("grip", *passed_in);
  check(same(get(r, "output"), Json::text("gripped")), "the approved call runs: " + r.dump());
  check(same(*got, grip(10)), "with the approved arguments: " + got->dump());
}

static void declarations_are_the_ones_python_gives(const std::string& vectors) {
  auto ran = std::make_shared<RanLog>();
  auto tools = guard_with(approve_by(vector_party("person")), main_grant(), operator_trust(), nullptr, ran);
  const Json want = Json::parse(read_file(vectors + "/gemini-robotics/declarations.json"));
  check(same(tools->declarations(), want), "declarations: " + tools->declarations().dump());
}

// The grant with every ML-DSA proof taken off.
static Json without_mldsa(const Json& grant, const char* part) {
  const Json proofs = grant.at(part).at("proof");
  Json kept = Json::array();
  for (const Json& proof : proofs.as_list()) {
    if (proof.at("cryptosuite").as_text().rfind("mldsa", 0) != 0) kept.push(proof);
  }
  check(kept.as_list().size() + 1 == proofs.as_list().size(), std::string(part) + " carries one ML-DSA proof");
  return with_path(grant, {part, "proof"}, kept);
}

static void grant_without_its_mldsa_proof_never_moves_the_robot() {
  const Party person = vector_party("person");
  for (const char* part : {"toolGrant", "areaGrant"}) {
    auto ran = std::make_shared<RanLog>();
    auto tools = guard_with(approve_by(person), without_mldsa(main_grant(), part), operator_trust(), nullptr, ran);
    const std::string w = error_text(tools->call("move_arm", move_arm()));
    check(has(w, "does not hold"), std::string(part) + " without its ML-DSA proof is refused: " + w);
    check(ran->count() == 0, "a grant with one proof never calls the hardware");
  }
}

// What std::clog gets while run runs.
static std::string logged(const std::function<void()>& run) {
  std::ostringstream out;
  std::streambuf* before = std::clog.rdbuf(out.rdbuf());
  run();
  std::clog.rdbuf(before);
  return out.str();
}

static std::string start_error(const Party& robot, rb::RobotToolsOptions opts) {
  auto ran = std::make_shared<RanLog>();
  opts.where = [] { return std::vector<double>{0.5, 0.5, 0.5}; };
  opts.approve = [](const rb::RobotApprovalRequest&) { return Json(); };
  opts.approvers = trust_of(vector_party("person"));
  try {
    rb::RobotTools guard(vector_tools(ran), robot.did, robot.seed, main_grant(), operator_trust(), opts);
  } catch (const vouch::VouchError& e) {
    return e.what();
  }
  return std::string();
}

static void guard_needs_the_robots_mldsa_key_or_the_opt_out() {
  const Party robot = vector_party("robot");
  std::string w = start_error(robot, rb::RobotToolsOptions{});
  check(has(w, "this signer holds no post-quantum key"), "no ML-DSA key and the default does not start: " + w);
  rb::RobotToolsOptions half = options_of(robot);
  half.mldsa_secret_b64.clear();
  w = start_error(robot, half);
  check(has(w, "together"), "half a key pair does not start: " + w);
  rb::RobotToolsOptions broken = options_of(robot);
  broken.mldsa_secret_b64 = "\",\"x\":\"";
  w = start_error(robot, broken);
  check(has(w, "base64"), "a secret that is not base64 is not written into a request: " + w);
  check(logged([&] { check(start_error(robot, options_of(robot)).empty(), "both keys start"); }).empty(),
        "nothing is logged with both proofs");
  rb::RobotToolsOptions opted_out;
  opted_out.post_quantum = false;
  const std::string said =
      logged([&] { check(start_error(robot, opted_out).empty(), "the opt-out starts without an ML-DSA key"); });
  check(has(said, "postQuantum: false") && said.find('\n') == said.size() - 1, "the opt-out is logged once: " + said);
}

static void operator_without_an_mldsa_key_needs_the_opt_out_on_both_sides() {
  Party op = web_party("operator.example");
  const Party robot = web_party("robot.example");
  const Json alone = object({{op.did.c_str(), Json::text(op.pub)}});
  op.mldsa_secret.clear();
  op.mldsa_public.clear();
  bool refused = false;
  try {
    web_grant(op, robot);
  } catch (const vouch::VouchError&) {
    refused = true;
  }
  check(refused, "a grant with both proofs needs the operator's ML-DSA key");
  rb::RobotGrantOptions options;
  options.robot = robot.did;
  options.tools = {"move_arm"};
  options.area = Json::parse(R"({"type": "box", "minM": [0, 0, 0], "maxM": [1, 1, 1]})");
  options.limits = Json::parse(R"({"maxForceN": 20, "maxSpeedMps": 0.5})");
  options.valid = std::chrono::hours(1);
  options.post_quantum = false;
  const Json grant = rb::issue_robot_grant(op.did, op.seed, options);

  auto ran = std::make_shared<RanLog>();
  auto by_default = web_guard(robot, grant, alone, vector_tools(ran));
  const std::string w = error_text(by_default->call("move_arm", move_arm()));
  check(has(w, "does not hold"), "the default guard refuses an Ed25519-only grant: " + w);
  check(ran->count() == 0, "an Ed25519-only grant never calls the hardware by default");

  auto order = std::make_shared<Json>();
  auto list = vector_tools(ran);
  rb::RobotToolsOptions opts;
  opts.post_quantum = false;
  opts.where = [] { return std::vector<double>{0.5, 0.5, 0.5}; };
  opts.near_humans = [] { return std::optional<bool>(false); };
  opts.approvers = trust_of(vector_party("person"));
  opts.approve = [](const rb::RobotApprovalRequest&) { return Json(); };
  std::unique_ptr<rb::RobotTools> guard;
  logged([&] {
    guard = std::make_unique<rb::RobotTools>(list, robot.did, robot.seed, grant, alone, opts);
  });
  const Json r = guard->call("move_arm", move_arm());
  check(same(get(r, "output"), Json::text("move_arm ran")), "the opt-out guard accepts it: " + r.dump());
}

static void motor_check_opt_out_is_logged() {
  const Party robot = vector_party("robot");
  rb::MotorCommand command;
  command.point = {0.5, 0.5, 0.5};
  command.post_quantum = false;
  const std::string said = logged(
      [&] { rb::check_motor_command(Json::object(), robot.did, operator_trust(), command); });
  check(has(said, "postQuantum: false"), "a motor check's opt-out is logged: " + said);
}

int main(int argc, char** argv) {
  // A throwaway HOME, so nothing here reads or writes the real ~/.vouch.
  std::string home = (std::filesystem::temp_directory_path() / "vouch-robot-tools-XXXXXX").string();
  if (mkdtemp(&home[0]) == nullptr) return 2;
  setenv("HOME", home.c_str(), 1);
  const std::string vectors = argc > 1 ? argv[1] : "../../../test-vectors";
  g_vector = Json::parse(read_file(vectors + "/gemini-robotics/vector.json"));

  play_every_shared_case();
  guard_builds_or_refuses_every_shared_setup();
  controller_checks_every_shared_order();
  grant_naming_a_grip_gates_it_and_narrows_the_hand_off();
  tampered_grant_never_moves_the_robot();
  grant_checked_with_the_wrong_key_is_refused();
  approval_works_once_and_for_its_own_call_only();
  stop_arriving_while_a_person_decides_refuses_the_call();
  stops_that_cannot_be_read_count_as_a_stop();
  hand_off_order_is_checked_by_the_robot_controller();
  peer_message_is_read_once_and_only_unchanged();
  fresh_heartbeat_runs_and_forged_one_does_not();
  cancellation_replaces_a_waiting_call();
  did_web_robot_moves_under_a_did_web_operator_grant();
  did_web_grant_from_an_untrusted_operator_is_refused();
  did_web_robot_hands_off_and_its_controller_checks_with_its_key();
  record_sink_that_fails_refuses_the_call();
  approval_that_comes_after_its_wait_is_refused();
  check_again_is_bound_to_the_call();
  call_runs_with_the_approved_arguments();
  declarations_are_the_ones_python_gives(vectors);
  grant_without_its_mldsa_proof_never_moves_the_robot();
  guard_needs_the_robots_mldsa_key_or_the_opt_out();
  operator_without_an_mldsa_key_needs_the_opt_out_on_both_sides();
  motor_check_opt_out_is_logged();

  std::error_code ignored;
  std::filesystem::remove_all(home, ignored);
  std::printf("robot tools: %d passed, %d failed\n", passed, failures);
  return failures == 0 ? 0 : 1;
}
