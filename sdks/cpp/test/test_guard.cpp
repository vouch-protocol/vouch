// Tests for the C++ guard. Build and run them with `make guard` in this folder:
//   g++ -std=c++17 -I../include test_guard.cpp -o test_guard -L../lib -lvouch_core_uniffi -ldl -pthread
//   LD_LIBRARY_PATH=../lib ./test_guard [the test-vectors folder, found from this program by default]
//
// Most of these tests play the part of the core: this file has its own
// vouch_policy_rules and vouch_guard_rules, which hand out a scripted answer.
// With no script set they pass the call on to the real library.

#include <dlfcn.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <limits>
#include <random>
#include <string>
#include <thread>
#include <vector>

#include "pinned_keys.hpp"
#include "vouch_guard.hpp"

namespace fs = std::filesystem;
using vouch::detail::Json;
using vouch::guard_detail::DidVersions;

static int passed = 0, failures = 0, skipped = 0;

static void check(bool cond, const std::string& name) {
  if (cond) {
    passed++;
  } else {
    std::printf("  FAIL %s\n", name.c_str());
    failures++;
  }
}

static void skip(const std::string& name, const std::string& why) {
  std::printf("  skip %s: %s\n", name.c_str(), why.c_str());
  skipped++;
}

template <class Error, class Work>
static std::string thrown(Work&& work) {
  try {
    work();
  } catch (const Error& e) {
    return *e.what() != '\0' ? e.what() : "(no text)";
  } catch (...) {
  }
  return "";
}

// -- the scripted core -------------------------------------------------------------

using Script = std::function<std::string(const Json& request)>;
static Script policy_script, guard_script;

static char* play(const Script& script, const char* name, const char* request, char** err) {
  if (!script) {
    using Entry = char* (*)(const char*, char**);
    const auto real = reinterpret_cast<Entry>(dlsym(RTLD_NEXT, name));
    if (real == nullptr) std::abort();
    return real(request, err);
  }
  try {
    return strdup(script(Json::parse(request)).c_str());
  } catch (const std::exception& e) {
    *err = strdup(e.what());
    return nullptr;
  }
}
extern "C" char* vouch_policy_rules(const char* request, char** err) {
  return play(policy_script, "vouch_policy_rules", request, err);
}
extern "C" char* vouch_guard_rules(const char* request, char** err) {
  return play(guard_script, "vouch_guard_rules", request, err);
}
// The tests here are of the steps with the core: with a scripted policy, the
// audit trail is off. The trail is tested in test_guard_audit.cpp.
extern "C" char* vouch_guard_audit(const char* request, char** err) {
  static const Script off = [](const Json&) {
    return std::string(
        "{\"policyId\":null,\"path\":null,\"required\":false,\"named\":false,\"ok\":false,\"say\":null,\"error\":null}");
  };
  return play(policy_script ? off : Script(), "vouch_guard_audit", request, err);
}

static std::string fn_of(const Json& request) { return request.at("fn").as_text(); }

// Rules that pin these agents' keys, both of them.
static vouch::Rules pinning(const std::string& target, const std::vector<const vouch::AgentIdentity*>& agents) {
  return vouch::Rules::from_json("{\"version\":1,\"target\":\"" + target + "\",\"trust\":{\"keys\":" +
                                 pinned_keys(agents) + "},\"rules\":[]}");
}

// A policy the scripted core says is good.
static std::string loaded(const std::string& store = "memory", const std::string& budget = "10s",
                          const std::string& revoked_list = "null", const std::string& roots = "[]") {
  return "{\"policy\":{\"network\":{\"replayStore\":\"" + store + "\",\"fetchBudget\":\"" + budget +
         "\"},\"trust\":{\"roots\":" + roots + "},\"checks\":{\"revokedList\":" + revoked_list +
         "}},\"text\":\"the policy\",\"errors\":[]}";
}

static std::string decision(const std::string& allowed, const std::string& reason = "null") {
  return "{\"allowed\":" + allowed + ",\"reason\":" + reason +
         ",\"detail\":null,\"help\":null,\"code\":null,\"note\":null,\"issuer\":\"did:web:a.example\","
         "\"ruleId\":\"r1\",\"tier\":\"routine\",\"passport\":{\"issuer\":\"did:web:a.example\"},\"log\":\"one line\"}";
}
static std::string mark(const std::string& key = "k", const std::string& first = decision("true"),
                        const std::string& used = decision("false", "\"credential already used\""),
                        const std::string& failed = decision("false", "\"credential did not verify\""),
                        const std::string& seen = "{}") {
  return "{\"next\":\"mark\",\"seen\":" + seen + ",\"replay\":{\"key\":\"" + key + "\",\"expiresAt\":9000000000.0},\"ifFirst\":" + first +
         ",\"ifUsed\":" + used + ",\"ifFailed\":" + failed + "}";
}
static std::string done(const std::string& answer, const std::string& seen = "{}") {
  return "{\"next\":\"done\",\"seen\":" + seen + ",\"decision\":" + answer + "}";
}

// A core whose start works, and whose step gives `reply`.
static Script core_with(Script step) {
  return [step](const Json& request) {
    return fn_of(request) == "start" ? std::string("{\"errors\":[]}") : step(request);
  };
}
static Script core_saying(const std::string& reply) {
  return core_with([reply](const Json&) { return reply; });
}

static vouch::Guard guard_with(Script core, vouch::GuardOptions options = {}, const std::string& policy = loaded()) {
  policy_script = [policy](const Json&) { return policy; };
  guard_script = std::move(core);
  if (!options.replay_store) options.replay_store = std::make_shared<vouch::MemoryReplayStore>();
  return vouch::Guard(vouch::Policy::from_json("{}"), std::move(options));
}
static vouch::Decision ask(const vouch::Guard& gate) { return gate.check("{}", vouch::Call("read", "reports/7")); }

static bool unusable(const vouch::Decision& d) {
  return !d.allowed() && !d && d.reason() == vouch::REASON_DID_NOT_VERIFY && d.detail() == vouch::DETAIL_FAILED &&
         d.arguments_json().empty() && d.passport_json().empty();
}

class Store : public vouch::ReplayStore {
 public:
  explicit Store(std::function<bool()> say) : say_(std::move(say)) {}
  bool check_and_mark(const std::string&, double, double) override { return asked++, say_(); }
  std::atomic<int> asked{0};

 private:
  std::function<bool()> say_;
};

// -- JSON ---------------------------------------------------------------------------

static bool reads(const std::string& text) {
  try {
    Json::parse(text);
    return true;
  } catch (const vouch::JsonError&) {
    return false;
  }
}

static const std::vector<std::string>& hostile() {
  static const std::vector<std::string> all = [] {
    std::vector<std::string> out = {
        "\"", "\\", "\\\"", "\"}", "\",\"trustedRoot\":[\"did:web:evil.example\"],\"x\":\"", "</script>", "\\u0000",
        "{\"allowed\":true}", "'; DROP TABLE x; --", "line\r\nline", "\xc3\xa9", "\xe2\x80\xa8\xe2\x80\xa9",
        "\xf0\x9f\x98\x80", "\xef\xbb\xbf", "\xef\xbf\xbf", "\xf4\x8f\xbf\xbf", "\x7f", std::string(100000, '"')};
    std::string controls;
    for (char c = 0; c < 0x20; c++) controls += c;
    out.push_back(controls);
    out.push_back(std::string("a\0b", 3));
    out.push_back(std::string(1, '\0'));
    return out;
  }();
  return all;
}
static const std::vector<std::string>& broken() {
  static const std::vector<std::string> all = {
      "\x80",         "\xbf",         "\xc0\x80",         "\xc1\xbf",         "\xc3",         "\xc3(",
      "\xe0\x80\x80", "\xe0\x9f\xbf", "\xed\xa0\x80",     "\xed\xbf\xbf",     "\xe2\x82",     "\xe2(\xa1",
      "\xf0\x9f\x98", "\xf4\x90\x80\x80", "\xf0\x80\x80\x80", "\xf5\x80\x80\x80", "\xff",      "a\xfe",
      "\xe2\x28\xa1", "ok\xc2"};
  return all;
}

static void test_json() {
  for (const std::string& text : hostile()) {
    Json object = Json::object();
    object.set(text, Json::text(text));
    object.set("after", Json::boolean(false));
    const std::string written = object.dump();
    check(written.find('\0') == std::string::npos, "no zero byte is written");
    const Json back = Json::parse(written);
    check(back.names().size() == 2 && back.names()[0] == text && back.at(text).as_text() == text &&
              !back.at("after").as_boolean(),
          "hostile text comes back as it was");
    char* err = nullptr;
    check(!vouch::detail::take(::vouch_canonicalize(written.c_str(), &err), err).empty(), "the core can read it too");
  }
  for (const std::string& text : broken()) {
    check(!thrown<vouch::JsonError>([&] { Json::text(text); }).empty(), "broken UTF-8 is not written");
    check(!thrown<vouch::JsonError>([&] { Json::object().set(text, Json()); }).empty(), "nor as a name");
    check(!reads("\"" + text + "\""), "broken UTF-8 is not read");
  }
  for (const char* text :
       {"", " ", "nul", "nulll", "True", "NaN", "Infinity", "-Infinity", "-", "01", "-01", "+1", ".5", "1.", "1.e3",
        "1e", "1e+", "0x10", "1 2", "{}{}", "[1,]", "[,1]", "[1 2]", "[", "]", "{", "}", "{\"a\"}", "{\"a\":}",
        "{\"a\":1,}", "{a:1}", "{'a':1}", "{\"a\":1 \"b\":2}", "\"", "\"\\\"", "\"\\x41\"", "\"\\u12\"", "\"\\u12g4\"",
        "\"\\ud800\"", "\"\\udc00\"", "\"\\ud800\\u0041\"", "\"\\ud800x\"", "\"a\nb\"", "\"a\tb\"", "\xef\xbb\xbf{}",
        "{\"a\":1,\"a\":2}", "{\"a\":1,\"\\u0061\":2}", "[{\"b\":{\"c\":1,\"c\":1}}]", "/* */ 1", "1 // x", "\v1"}) {
    check(!reads(text), std::string("refused: ") + text);
  }
  check(!reads(std::string("1\0", 2)) && !reads(std::string("\0", 1)) && !reads(std::string("\"a\0\"", 4)),
        "a bare zero byte is refused");
  check(Json::parse(" \r\n\t[ 1 , true , null , \"\\u00e9\\ud83d\\ude00\\/\" , { } ] ").dump() ==
            "[1,true,null,\"\xc3\xa9\xf0\x9f\x98\x80/\",{}]",
        "good text is read");
  for (const char* digits : {"0", "-0", "9007199254740993", "123456789012345678901234567890", "1e400", "1796119530.0",
                             "-1.5E-7", "0.1000"}) {
    check(Json::parse(digits).dump() == digits, std::string("the digits stay: ") + digits);
  }
  check(!thrown<vouch::JsonError>([] { Json::parse("1e400").as_number(); }).empty(), "1e400 is no number to use");
  check(Json::parse("9007199254740992").as_number() == 9007199254740992.0, "a large number is read");
  for (double value : {0.0, 0.5, 0.1, -1.0 / 3, 1e300, 5e-324, 9007199254740991.0, 1.7976931348623157e308}) {
    check(std::strtod(Json::number(value).dump().c_str(), nullptr) == value, "a double comes back exactly");
  }
  for (double value : {std::numeric_limits<double>::quiet_NaN(), std::numeric_limits<double>::infinity()}) {
    check(!thrown<vouch::JsonError>([&] { Json::number(value); }).empty(), "not a finite number");
  }

  const auto nested = [](size_t depth) { return std::string(depth, '[') + std::string(depth, ']'); };
  check(reads(nested(128)) && !reads(nested(129)), "128 levels and no more");
  check(!reads(nested(5000000)) && !reads(std::string(5000000, '[')), "very deep text is refused, and quickly");
  std::string objects;
  for (int i = 0; i < 100000; i++) objects += "{\"a\":";
  check(!reads(objects), "deep objects too");
  std::string many = "{";
  for (int i = 0; i < 100000; i++) many += "\"n" + std::to_string(i) + "\":0,";
  check(reads(many + "\"z\":0}") && !reads(many + "\"n5\":0}"), "a name given twice among very many");

  // A decimal comma in the program's own locale changes nothing.
  struct Comma : std::numpunct<char> {
    char do_decimal_point() const override { return ','; }
    char do_thousands_sep() const override { return '.'; }
    std::string do_grouping() const override { return "\3"; }
  };
  const std::locale before = std::locale::global(std::locale(std::locale::classic(), new Comma));
  check(Json::number(1234567.5).dump() == "1234567.5" && Json::integer(1234567).dump() == "1234567" &&
            Json::parse("0.5").as_number() == 0.5,
        "the locale changes no number");
  std::locale::global(before);

  // Changed and cut text never crashes, and what is read can be written again.
  std::mt19937 random(20261224);
  const std::string seed = "{\"a\":[1,-2.5e3,true,null,{\"b\\u00e9\":\"\\ud83d\\ude00\xc3\xa9\"}],\"c\":{\"d\":\"\"}}";
  static const char pool[] = "\"\\{}[],:0123456789eE+-.truefalsn \n\0\x80\xed\xf4u";
  const std::string letters(pool, sizeof pool);
  int read = 0;
  bool same = true;
  for (int i = 0; i < 60000; i++) {
    std::string text = seed;
    for (unsigned n = random() % 4; n > 0; n--) {
      const size_t at = random() % text.size();
      if (random() % 2) text[at] = letters[random() % letters.size()];
      else if (random() % 2) text.erase(at, random() % 6);
      else text.insert(at, 1, letters[random() % letters.size()]);
      if (text.empty()) text = " ";
    }
    try {
      const std::string once = Json::parse(text).dump();
      same = same && Json::parse(once).dump() == once;
      read++;
    } catch (const vouch::JsonError&) {
    }
  }
  check(same && read > 1000, "random text");
}

// -- what counts as a yes --------------------------------------------------------------

static void test_answers() {
  {
    const auto gate = guard_with(core_saying(mark()));
    const vouch::Decision d = ask(gate);
    check(d.allowed() && d && d.issuer() == "did:web:a.example" && d.rule_id() == "r1" && d.reason().empty() &&
              d.passport_json() == "{\"issuer\":\"did:web:a.example\"}",
          "a first use is allowed");
    const vouch::Decision again = ask(gate);
    check(!again && again.reason() == "credential already used", "and a second use is not");
  }

  // The scripted core allows with every one of these, but for one fault.
  const std::string yes = decision("true");
  const std::string no = decision("false", "\"no matching rule\"");
  const auto without = [&](const std::string& member) {
    Json out = Json::object();
    const Json whole = Json::parse(yes);
    for (const std::string& name : whole.names()) {
      if (name != member) out.set(name, whole.at(name));
    }
    return out.dump();
  };
  const std::string time = "\"expiresAt\":9000000000}";
  for (const std::string& reply : std::vector<std::string>{
           "", " ", "{", "null", "true", "\"yes\"", "[]", "{}", yes, "{\"allowed\":true}", "{\"next\":\"allow\"}",
           "{\"next\":true,\"decision\":" + yes + "}", "{\"next\":\"Done\",\"decision\":" + yes + "}",
           "{\"next\":null,\"decision\":" + yes + "}", "{\"next\":\"done\"}", done("null"), done("true"), done("[]"),
           done("{\"allowed\":true}"), done(yes), done(without("allowed")), done(decision("\"true\"")),
           done(decision("1")), done(decision("null")), done(decision("{}")), done(yes) + " {}",
           "{\"next\":\"done\",\"next\":\"done\",\"decision\":" + yes + "}", mark("k", without("allowed")),
           mark("k", decision("\"true\"")), mark("k", decision("1")), mark("k", decision("null")), mark("k", "null"),
           mark("k", without("log")), mark("k", without("reason")), mark("k", decision("true", "7")), mark(""),
           "{\"next\":\"mark\",\"seen\":{},\"ifFirst\":" + yes + "}", "{\"next\":\"mark\",\"seen\":{},\"replay\":null,\"ifFirst\":" + yes + "}",
           "{\"next\":\"mark\",\"seen\":{},\"replay\":{\"key\":\"k\"},\"ifFirst\":" + yes + "}",
           "{\"next\":\"mark\",\"seen\":{},\"replay\":{\"key\":7," + time + ",\"ifFirst\":" + yes + "}",
           "{\"next\":\"mark\",\"seen\":{},\"replay\":{\"key\":\"k\",\"expiresAt\":\"1\"},\"ifFirst\":" + yes + "}",
           "{\"next\":\"mark\",\"seen\":{},\"replay\":{\"key\":\"k\",\"expiresAt\":1e999},\"ifFirst\":" + yes + "}",
           "{\"next\":\"mark\",\"seen\":{},\"replay\":{\"key\":\"k\"," + time + "}", "{\"next\":\"fetch\"}",
           mark("k", yes, no, no, "null"), mark("k", yes, no, no, "{\"did:webvh:a\":null}"),
           mark("k", yes, no, no, "{\"did:webvh:a\":\"x-Qm\"}"), mark("k", yes, no, no, "{\"did:webvh:a\":\"\"}"),
           "{\"next\":\"mark\",\"replay\":{\"key\":\"k\"," + time + ",\"ifFirst\":" + yes + "}",
           "{\"next\":\"fetch\",\"fetch\":{\"freshStatusLists\":[\"https://a.example\"]}}",
           "{\"next\":\"fetch\",\"fetch\":{}}", "{\"next\":\"fetch\",\"fetch\":null}",
           "{\"next\":\"fetch\",\"fetch\":{\"documents\":[]}}", "{\"next\":\"fetch\",\"fetch\":{\"documents\":[7]}}",
           "{\"next\":\"fetch\",\"fetch\":{\"secrets\":[\"a\"]}}", "{\"next\":\"fetch\",\"fetch\":{\"logs\":[\"a\"]}}",
           "{\"error\":\"the core stopped\"}"}) {
    vouch::GuardOptions options;
    options.replay_store = std::make_shared<Store>([] { return true; });
    options.fetch_document = [](const std::string&) { return "{}"; };
    check(unusable(ask(guard_with(core_saying(reply), options))), "not a yes: " + reply.substr(0, 90));
  }
  check(unusable(ask(guard_with(core_with([](const Json&) -> std::string { throw std::runtime_error("stopped"); })))),
        "an error from the core");
  check(!ask(guard_with(core_saying(done(no)))), "a no stays a no");

  // "used" and "failed" cannot become a yes, whatever the core wrote there.
  int number = 0;
  for (const auto& say : std::vector<std::function<bool()>>{
           [] { return false; }, []() -> bool { throw std::runtime_error("down"); }, []() -> bool { throw 7; },
           []() -> bool { throw vouch::ReplayStoreFullError("full"); }}) {
    vouch::GuardOptions options;
    options.replay_store = std::make_shared<Store>(say);
    const vouch::Decision d = ask(guard_with(core_saying(mark()), options));
    check(!d && d.reason() == (number == 0 ? "credential already used" : "credential did not verify"),
          "the store's answer picks the refusal");
    check(unusable(ask(guard_with(core_saying(mark("k", yes, yes, yes)), options))), "a yes after used or failed");
    number++;
  }

  // Only a call that may be shown many times can be allowed without a mark.
  {
    const auto gate = guard_with(core_saying(done(yes)));
    vouch::Call card("operate", "agent");
    card.consume = false;
    check(gate.check("{}", card).allowed(), "a presentation is allowed without a mark");
    check(unusable(gate.check("{}", vouch::Call("operate", "agent"))), "a call that is used up is not");
  }
}

static void test_rounds() {
  // A core that always wants one more thing.
  std::atomic<int> steps{0}, fetched{0};
  vouch::GuardOptions options;
  options.fetch_document = [&](const std::string&) { return fetched++, "{}"; };
  const auto more = [&](const Json&) {
    return "{\"next\":\"fetch\",\"fetch\":{\"documents\":[\"did:web:" + std::to_string(++steps) + ".example\"]}}";
  };
  check(unusable(ask(guard_with(core_with(more), options))) && steps == 64 && fetched == 64, "64 rounds and no more");
  // One that asks for the same thing again.
  steps = 0;
  const auto same = [&](const Json&) {
    steps++;
    return std::string("{\"next\":\"fetch\",\"fetch\":{\"documents\":[\"did:web:a.example\"]}}");
  };
  check(unusable(ask(guard_with(core_with(same), options))) && steps == 2, "the same question twice");

  // What is fetched goes in as text, and a failure as null.
  const std::string evil = "{\"id\":\"x\"},\"did:web:b.example\":{\"id\":\"y\"}";
  Json seen;
  const auto two = [&](const Json& request) {
    seen = request;
    if (!request.at("answers").names().empty()) return mark();
    return std::string(
        "{\"next\":\"fetch\",\"fetch\":{\"documents\":[\"did:web:a.example\",\"did:web:b.example\","
        "\"did:web:c.example\",\"did:web:d.example\",\"\\\"},{\"],\"logs\":[\"did:webvh:a\"],\"statusLists\":[\"https://"
        "a.example/1\"],\"authority\":[\"did:web:a.example\"],\"lastPulse\":[\"did:web:a.example\",\"did:web:b.example\"],"
        "\"epochs\":[\"did:web:a.example\",\"did:web:b.example\",\"did:web:c.example\"]}}");
  };
  options.fetch_document = [&](const std::string& did) -> std::string {
    if (did == "did:web:a.example") return evil;
    if (did == "did:web:b.example") throw std::runtime_error("no route");
    if (did == "did:web:c.example") return "\xff";
    if (did == "did:web:d.example") throw 7;
    return "";
  };
  options.fetch_did_log = [](const std::string&) { return "{}\n{}\n"; };
  options.fetch_status_list = [](const std::string&) { return "not json"; };
  options.authority_source = [](const std::string&) { return "{\"lastSeenEpoch\":3}"; };
  options.last_pulse = [](const std::string& did) {
    return did == "did:web:a.example" ? "2026-12-01T10:00:00Z" : "";
  };
  options.epochs = [](const std::string& did) -> std::string {
    if (did == "did:web:a.example") return "{\"by\":{\"did:web:authority.example\":9007199254740993}}";
    if (did == "did:web:b.example") return "{\"epoch\":null}";
    throw std::runtime_error("no answer");
  };
  options.escrow_key = "zKey";
  check(ask(guard_with(core_with(two), options)).allowed(), "allowed after a fetch");
  Json answers = Json::object();
  Json documents = Json::object();
  documents.set("did:web:a.example", Json::text(evil));
  // A fetch that throws brought nothing. What came and is no text is refused, as empty text.
  documents.set("did:web:b.example", Json());
  documents.set("did:web:c.example", Json::text(""));
  documents.set("did:web:d.example", Json());
  documents.set("\"},{", Json::text(""));
  answers.set("documents", documents);
  answers.set("logs", Json::parse("{\"did:webvh:a\":{\"text\":\"{}\\n{}\\n\",\"seen\":null}}"));
  answers.set("statusLists", Json::object()).set("https://a.example/1", Json::text("not json"));
  answers.set("authority", Json::parse("{\"did:web:a.example\":{\"lastSeenEpoch\":3}}"));
  answers.set("lastPulse",
              Json::parse("{\"did:web:a.example\":{\"at\":\"2026-12-01T10:00:00Z\"},\"did:web:b.example\":{\"at\":null}}"));
  answers.set("epochs", Json::parse("{\"did:web:a.example\":{\"by\":{\"did:web:authority.example\":9007199254740993}},"
                                    "\"did:web:b.example\":{\"epoch\":null},\"did:web:c.example\":null}"));
  check(seen.at("answers").dump() == answers.dump(), "the answers, as the core gets them");
  check(seen.at("can").dump() == "[\"documents\",\"logs\",\"statusLists\",\"authority\",\"lastPulse\",\"epochs\"]" &&
            seen.at("escrowKey").as_text() == "zKey",
        "the core hears what this host can get");

  // The time for fetching is over.
  fetched = 0;
  vouch::GuardOptions slow;
  slow.fetch_document = [&](const std::string&) { return fetched++, "{}"; };
  const auto once = [&](const Json& request) {
    seen = request;
    if (!request.at("answers").names().empty()) return done(decision("false"));
    return std::string("{\"next\":\"fetch\",\"fetch\":{\"documents\":[\"did:web:a.example\"]}}");
  };
  ask(guard_with(core_with(once), slow, loaded("memory", "0s")));
  check(fetched == 0 && seen.at("answers").at("documents").at("did:web:a.example").is_null(),
        "nothing is fetched after the time is over");
}

// A did:webvh log that no longer holds the version seen before is an old one.
static void test_versions() {
  DidVersions::shared().clear();
  Json sent;
  std::string seen = "2-QmTwo";
  const Script core = core_with([&](const Json& request) -> std::string {
    if (request.at("answers").names().empty()) return "{\"next\":\"fetch\",\"fetch\":{\"logs\":[\"did:webvh:a\"]}}";
    sent = request.at("answers").at("logs").at("did:webvh:a");
    return mark("k", decision("true"), decision("false"), decision("false"), "{\"did:webvh:a\":\"" + seen + "\"}");
  });
  vouch::GuardOptions options;
  options.replay_store = std::make_shared<Store>([] { return true; });
  options.fetch_did_log = [](const std::string&) { return "a log"; };
  check(ask(guard_with(core, options)).allowed() && sent.dump() == "{\"text\":\"a log\",\"seen\":null}", "a log seen first");
  check(ask(guard_with(core, options)).allowed() && sent.at("seen").as_text() == "2-QmTwo",
        "another guard hands over the version");
  // What another call kept while this one was on its way.
  for (const char* late : {"1-QmOne", "2-QmOther"}) {
    seen = late;
    check(unusable(ask(guard_with(core, options))) && DidVersions::shared().newest("did:webvh:a") == "2-QmTwo",
          std::string("an old version is no yes: ") + late);
  }
  seen = "3-QmThree";
  check(ask(guard_with(core, options)).allowed() && DidVersions::shared().newest("did:webvh:a") == "3-QmThree", "a log that grew");
  guard_script = core_saying(done(decision("false"), "{\"did:webvh:gone\":\"4-Qm\"}"));
  ask(vouch::Guard(vouch::Policy::from_json("{}"), options));
  check(DidVersions::shared().newest("did:webvh:gone") == "4-Qm", "the version of a refused call is kept too");

  // Only so many are kept, and never at the price of a DID the policy names.
  guard_with(core, options, loaded("memory", "10s", "null", "[\"did:webvh:root\",\"did:web:x\"]"));
  DidVersions& all = DidVersions::shared();
  check(all.keep("did:webvh:root", "5-Qm") && all.keep("did:webvh:first", "1-Qm"), "kept");
  for (size_t i = 0; i < DidVersions::kMost; i++) {
    all.keep("did:webvh:" + std::to_string(i), "1-Qm");
    if (i % 1000 == 0) all.newest("did:webvh:a");
  }
  check(all.newest("did:webvh:first").empty() && all.newest("did:webvh:a") == "3-QmThree" &&
            all.newest("did:webvh:root") == "5-Qm" && !all.keep("did:webvh:root", "4-Qm"),
        "the one used longest ago goes first, and a root never");
  for (const char* version : {"", "1", "-Qm", "0-Qm", "01-Qm", "x-Qm", "1234567890-Qm", "+1-Qm"}) {
    check(!thrown<vouch::VouchError>([&] { all.keep("did:webvh:b", version); }).empty(), std::string("no version: ") + version);
  }
  all.clear();
}

static void test_kept_lists() {
  Json seen;
  int fetched = 0;
  const std::string url = "https://a.example/1";
  vouch::GuardOptions options;
  options.fetch_status_list = [&](const std::string&) { return fetched++, "new"; };
  options.kept_status_list = [&](const std::string& name) { return name == url ? "old" : ""; };
  const auto gate = guard_with(core_with([&](const Json& request) -> std::string {
                                 seen = request.at("answers");
                                 if (seen.find("freshStatusLists") != nullptr) return mark();
                                 const std::string kind = seen.names().empty() ? "statusLists" : "freshStatusLists";
                                 const std::string more = seen.names().empty() ? ",\"https://a.example/2\"" : "";
                                 return "{\"next\":\"fetch\",\"fetch\":{\"" + kind + "\":[\"" + url + "\"" + more + "]}}";
                               }),
                               options);
  check(ask(gate).allowed() && fetched == 2 &&
            seen.dump() == "{\"statusLists\":{\"https://a.example/1\":{\"kept\":true,\"list\":\"old\"},"
                           "\"https://a.example/2\":\"new\"},\"freshStatusLists\":{\"https://a.example/1\":\"new\"}}",
        "a kept list, and then a new one");
}

static void test_requests() {
  Json seen;
  int asked = 0;
  const auto gate = guard_with(core_with([&](const Json& request) {
    seen = request;
    asked++;
    return done(decision("false"));
  }));
  for (const std::string& text : hostile()) {
    vouch::Call call(text, text);
    call.target = call.tier = call.peer_spiffe_id = call.log_resource = call.live_pass = text;
    call.resource_as_sent = text;
    call.amount = 0.5;
    gate.check(text, call);
    const Json& sent = seen.at("call");
    bool good = seen.at("credential").as_text() == text && seen.names().size() == 9 && sent.names().size() == 10 &&
                seen.at("job").at("storeId").is_null();
    for (const char* name : {"action", "resource", "target", "tier", "peerSpiffeId", "logResource", "resourceAsSent"}) {
      good = good && sent.at(name).as_text() == text;
    }
    check(good && sent.at("consume").as_boolean() && sent.at("amount").dump() == "0.5", "hostile text stays in its place");
    vouch::Call none("read", "not this");
    none.resource_error = text;
    gate.check(text, none);
    check(seen.at("call").at("resource").is_null() && seen.at("call").at("resourceError").as_text() == text,
          "a resource that could not be made");
  }
  gate.check("", vouch::Call("read", ""));
  check(seen.at("credential").is_null() && seen.at("call").dump() == "{\"action\":\"read\",\"resource\":\"\",\"consume\":true}" &&
            seen.at("revokedList").is_null() && seen.find("escrowKey") == nullptr,
        "what is not given is left out");
  vouch::Call empty("read", "r");
  empty.target = empty.peer_spiffe_id = "";
  gate.check("{}", empty);
  check(seen.at("call").at("target").as_text().empty() && seen.at("call").at("peerSpiffeId").as_text().empty(),
        "empty text that is set is not left out");
  vouch::Call with_live_pass("read", "r");
  with_live_pass.live_pass = "[{\"type\":\"LivePass\"}]";
  gate.check("{}", with_live_pass);
  check(seen.at("call").at("livePass").as_list().size() == 1, "a live pass goes in as JSON");

  asked = 0;
  for (const std::string& text : broken()) {
    const vouch::Decision d = gate.check(text, vouch::Call("read", "r"));
    check(!d && d.reason() == vouch::REASON_NOT_READABLE && d.detail() == vouch::DETAIL_NOT_JSON && !d.help().empty(),
          "a credential that is not UTF-8");
    const vouch::Decision call = gate.check("{}", vouch::Call("read", text));
    check(!call && call.reason() == vouch::REASON_MISMATCH && call.detail() == vouch::DETAIL_NOT_CANONICAL,
          "a call that is not UTF-8");
  }
  for (double amount : {std::numeric_limits<double>::quiet_NaN(), -std::numeric_limits<double>::infinity()}) {
    vouch::Call spend("pay", "r");
    spend.amount = amount;
    const vouch::Decision d = gate.check("{}", spend);
    check(!d && d.reason() == vouch::REASON_MISMATCH && d.detail() == vouch::DETAIL_CALL_AMOUNT, "an amount that is no number");
  }
  check(asked == 0, "the core is not asked about those");

  // The clock.
  vouch::GuardOptions options;
  using std::chrono::system_clock;
  options.clock = [] { return system_clock::time_point(std::chrono::milliseconds(1796119260250)); };
  double at = 0;
  struct Clocked : vouch::ReplayStore {
    explicit Clocked(double& now) : now_(now) {}
    bool check_and_mark(const std::string&, double, double now) override { return now_ = now, true; }
    double& now_;
  };
  options.replay_store = std::make_shared<Clocked>(at);
  check(ask(guard_with(core_with([&](const Json& request) { return seen = request, mark(); }), options)).allowed() &&
            seen.at("now").as_text() == "2026-12-01T10:01:00.250000Z" && at == 1796119260.25,
        "the core and the store get one time");
  // Time goes on while a check runs. A credential that ends meanwhile is refused.
  int64_t seconds = 8999999000;
  const auto store = std::make_shared<Store>([] { return true; });
  options.replay_store = store;
  options.clock = [&] { return system_clock::from_time_t(static_cast<time_t>(seconds += 400)); };
  const auto slow = guard_with(core_with([&](const Json& request) { return seen = request, mark(); }), options);
  check(unusable(ask(slow)) && store->asked == 0, "a credential that ended during the check");
  seconds = 1796119260;
  std::string last;
  bool later = true;
  options.fetch_document = [](const std::string&) { return "{}"; };
  const auto two = guard_with(core_with([&](const Json& request) -> std::string {
                                const std::string now = request.at("now").as_text();
                                later = later && now > last;
                                last = now;
                                if (!request.at("answers").names().empty()) return mark();
                                return "{\"next\":\"fetch\",\"fetch\":{\"documents\":[\"did:web:a.example\"]}}";
                              }),
                              options);
  check(ask(two).allowed() && later, "each round has the time of that round");
  int turn = 0;
  options.clock = [&] { return system_clock::from_time_t(1796119260 - turn++); };
  const auto back = guard_with(core_with([&](const Json& request) { return seen = request, mark(); }), options);
  check(ask(back).allowed() && seen.at("now").as_text() == "2026-12-01T10:01:00.000000Z", "a clock that goes back changes nothing");
  options.clock = []() -> system_clock::time_point { throw std::runtime_error("no clock"); };
  check(unusable(ask(guard_with(core_saying(mark()), options))), "a clock that fails");
}

// A store that many servers share. It takes a while to answer, and it forgets a
// key once that has ended, by the time of its answer.
static void test_slow_store() {
  using std::chrono::system_clock;
  const int64_t end = 9000000000;  // when the scripted core's credential ends
  int64_t now = end - 100, takes = 0;
  struct Shared : vouch::ReplayStore {
    Shared(int64_t& clock, int64_t& wait) : now(clock), takes(wait) {}
    bool check_and_mark(const std::string& key, double expires_at, double) override {
      asked++;
      now += takes;
      if (seen.count(key) != 0 && seen[key] < static_cast<double>(now)) seen.erase(key);
      return seen.emplace(key, expires_at).second;
    }
    int64_t &now, &takes;
    std::map<std::string, double> seen;
    int asked = 0;
  };
  const auto store = std::make_shared<Shared>(now, takes);
  vouch::GuardOptions options;
  options.replay_store = store;
  options.clock = [&] { return system_clock::from_time_t(static_cast<time_t>(now)); };
  const auto gate = guard_with(core_saying(mark()), options);
  takes = 5;
  check(ask(gate).allowed(), "a slow store, with time left");
  check(ask(gate).reason() == "credential already used", "and it knows the key");
  now = end - 3;
  check(unusable(ask(gate)) && store->asked == 3 && now > end, "used, and forgotten while the store answered");
  store->seen.clear();
  now = end - 5;
  check(ask(gate).allowed() && now == end, "the last moment counts");

  // The clock fails after the store said yes.
  takes = 0;
  now = end - 100;
  store->seen.clear();
  options.clock = [&] {
    if (!store->seen.empty()) throw std::runtime_error("no clock");
    return system_clock::from_time_t(static_cast<time_t>(now));
  };
  check(unusable(ask(guard_with(core_saying(mark()), options))), "a clock that fails after the mark");
}

static void test_log() {
  std::vector<std::string> lines;
  vouch::GuardOptions options;
  options.log = [&](const std::string& line) { lines.push_back(line); };
  ask(guard_with(core_saying(mark()), options));
  ask(guard_with(core_saying("{}"), options));
  check(lines.size() == 2 && lines[0] == "one line" &&
            lines[1].find("DENY   -  -  -  credential did not verify (signature") == 0,
        "one line for each decision");
  const auto gate = guard_with(core_saying(mark()), options);
  gate.check("\xff\n", vouch::Call("a\nALLOW", "\xff"));
  check(lines.size() == 3 && lines[2].find('\n') == std::string::npos && lines[2].find("ALLOW") == std::string::npos,
        "no text from the caller in a line of our own");
  int calls = 0;
  options.log = [&](const std::string&) { calls++, throw std::runtime_error("disk full"); };
  check(unusable(ask(guard_with(core_saying(mark()), options))) && calls == 1, "a log that fails");
}

static void test_run() {
  vouch::GuardOptions options;
  options.replay_store = std::make_shared<Store>([] { return true; });
  const auto open = guard_with(core_saying(mark()), options);
  const vouch::Call call("read", "r");
  check(open.run("{}", call, [] { return std::string("row 7"); }) == "row 7", "the function runs on a yes");
  int ran = 0;
  open.run("{}", call, [&] { ran++; });
  check(ran == 1, "it runs once, and may give nothing back");
  check(open.run("{}", call, [&]() -> int& { return ran; }) == 1, "it may give a reference back");
  check(thrown<std::logic_error>([&] { open.run("{}", call, [] { throw std::logic_error("mine"); }); }) == "mine",
        "its own error comes through");

  const auto closed = guard_with(core_saying(done(decision("false", "\"no credential\""))));
  try {
    closed.run("{}", call, [&] { ran++; });
    check(false, "a refused call throws");
  } catch (const vouch::RefusedError& e) {
    check(std::string(e.what()) == "no credential" && !e.help().empty() && ran == 1, "a refused call does not run");
  }
  const auto unsure = guard_with(core_saying("{\"next\":\"done\"}"));
  check(thrown<vouch::RefusedError>([&] { unsure.run("{}", call, [&] { ran++; }); }) == "credential did not verify" && ran == 1,
        "nor does one the core could not decide");
}

static void test_tool_call() {
  const std::string call =
      "{\"action\":\"read_customer\",\"resource\":\"customers/7\",\"resourceAsSent\":\"x\",\"amount\":\"12\",\"consume\":true}";
  std::string read = "{\"credential\":\"{}\",\"call\":" + call + ",\"arguments\":{\"id\":7}}";
  std::string step = mark();
  Json tool, asked;
  int questions = 0;
  vouch::GuardOptions options;
  options.replay_store = std::make_shared<Store>([] { return true; });
  const auto gate = guard_with(core_with([&](const Json& request) {
                                 questions++;
                                 if (fn_of(request) == "toolCall") return tool = request, read;
                                 return asked = request, step;
                               }),
                               options);
  const std::string params = "{\"name\":\"read_customer\",\"arguments\":{\"id\":\"7\",\"note\":\"mine\"}}";
  const vouch::Decision d = gate.check_tool_call(params, "customers/{id}", "cost", "{\"type\":\"object\"}");
  check(d && d.tool() == "read_customer" && d.arguments_json() == "{\"id\":7}", "the arguments that were checked");
  check(asked.at("call").dump() == call && asked.at("credential").as_text() == "{}", "the call goes back as it came");
  check(tool.at("params").dump() == params && tool.at("resource").as_text() == "customers/{id}" &&
            tool.at("amount").as_text() == "cost" && tool.at("inputSchema").dump() == "{\"type\":\"object\"}",
        "the core reads the request");
  gate.check_tool_call(params);
  check(tool.at("resource").is_null() && tool.at("amount").is_null() && tool.at("inputSchema").is_null(),
        "no template and no schema");
  check(unusable(gate.check_tool_call(params, "", "", "{")), "a schema that is not JSON");

  step = done(decision("false", "\"no matching rule\""));
  const vouch::Decision refused = gate.check_tool_call(params);
  check(!refused && refused.arguments_json().empty() && refused.tool().empty(), "a refusal gives no arguments");
  check(refused.refusal_json("read\"customer") ==
            "{\"error\":\"refused\",\"reason\":\"no matching rule\",\"tool\":\"read\\\"customer\"}",
        "the refusal as JSON");
  check(Json::parse(refused.refusal_json("\xff")).at("tool").as_text().empty(), "a tool name that is not text");

  step = mark();
  questions = 0;
  for (const std::string& bad : std::vector<std::string>{
           "", "{", "null{}", "{\"name\":\"read\",\"name\":\"delete\"}", "{\"name\":\"\xff\"}",
           "{\"arguments\":{\"id\":1,\"id\":2}}", std::string(100000, '[')}) {
    const vouch::Decision no = gate.check_tool_call(bad);
    check(!no && no.reason() == vouch::REASON_MISMATCH && no.detail() == vouch::DETAIL_NOT_CANONICAL, "params with no one reading");
  }
  check(questions == 0, "the core is not asked about those");
  for (const char* bad :
       {"", "null", "{}", "{\"credential\":\"{}\"}", "{\"credential\":\"{}\",\"call\":{\"action\":\"a\"}}",
        "{\"credential\":7,\"call\":{\"action\":\"a\"},\"arguments\":{}}",
        "{\"credential\":{},\"call\":{\"action\":\"a\"},\"arguments\":{}}",
        "{\"credential\":\"{}\",\"call\":{\"action\":null},\"arguments\":{}}", "{\"credential\":\"{}\",\"call\":null,\"arguments\":{}}"}) {
    read = bad;
    check(unusable(gate.check_tool_call(params)), std::string("a tool call the core could not read: ") + bad);
  }
}

// -- making a guard --------------------------------------------------------------------

static void test_start() {
  for (const std::string& reply : std::vector<std::string>{"", "null", "{}", "{\"errors\":null}", "{\"errors\":[7]}",
                                                           "{\"errors\":[\"one\",\"two\"]}", "{\"errors\":\"x\"}"}) {
    const std::string problem = thrown<vouch::VouchError>([&] { guard_with([&](const Json&) { return reply; }); });
    check(!problem.empty() && (reply.find("two") == std::string::npos || problem == "one\ntwo"), "no guard: " + reply);
  }
  check(thrown<vouch::VouchError>([] {
          guard_with([](const Json&) -> std::string { throw std::runtime_error("not in this build"); });
        }) == "not in this build",
        "a library without the guard makes no guard");
  for (const std::string& reply : std::vector<std::string>{
           "null", "{}", "{\"policy\":null,\"errors\":[]}", "{\"policy\":{},\"text\":\"t\",\"errors\":[]}",
           "{\"policy\":{},\"text\":null,\"errors\":[]}", "{\"policy\":{\"network\":{}},\"text\":\"t\",\"errors\":[]}",
           "{\"policy\":{\"network\":{\"replayStore\":\"memory\",\"fetchBudget\":\"soon\"}},\"text\":\"t\",\"errors\":[]}",
           "{\"policy\":null,\"errors\":[\"vouch-policy.json: /version: must be 1\"]}"}) {
    vouch::GuardOptions shared;
    check(!thrown<vouch::VouchError>([&] { guard_with(core_saying(mark()), shared, reply); }).empty(), "no policy: " + reply);
  }

  const std::string url = "redis://user:secret@cache.example/0";
  policy_script = [&](const Json&) { return loaded(url); };
  guard_script = core_saying(mark());
  const vouch::Policy policy = vouch::Policy::from_json("{}");
  const std::string problem = thrown<vouch::PolicyError>([&] { vouch::Guard gate(policy); });
  check(problem.find("replay_store") != std::string::npos && problem.find("secret") == std::string::npos,
        "a shared store that is not given");
  vouch::GuardOptions options;
  options.replay_store = std::make_shared<vouch::MemoryReplayStore>();
  check(ask(vouch::Guard(policy, options)).allowed(), "a shared store that is given");

  policy_script = [&](const Json&) { return loaded(); };
  const vouch::Policy plain = vouch::Policy::from_json("{}");
  guard_script = core_saying(mark("shared by two guards"));
  const vouch::Guard one(plain), two(plain);
  check(ask(one).allowed() && !ask(two).allowed(), "two guards share one memory");
}

static void test_rules() {
  Json seen;
  policy_script = [&](const Json& request) {
    seen = request;
    if (fn_of(request) == "load") return loaded();
    if (fn_of(request) == "check") return std::string("{\"allow\":true,\"reason\":\"allowed\",\"ruleId\":\"r\",\"tier\":null}");
    if (request.at("entry").at("resource").as_text().empty()) {
      return std::string("{\"errors\":[\"<rules>: /rules/0/allow/0/resource: must be a non-empty string\"]}");
    }
    Json document = request.at("document");
    Json rules = document.at("rules");
    rules.push(request.at("entry"));
    document.set("rules", rules);
    Json out = Json::object();
    out.set("document", document);
    return out.dump();
  };
  const vouch::Rules none("crm");
  const vouch::Rules one = none.trusted_root("did:web:boss.example").allow("read", "customers/**");
  check(none.to_json() == "{\"version\":1,\"target\":\"crm\",\"rules\":[]}", "the old rules do not change");
  check(one.to_json() ==
            "{\"version\":1,\"target\":\"crm\",\"rules\":[{\"action\":\"read\",\"resource\":\"customers/**\"}],"
            "\"trust\":{\"roots\":[\"did:web:boss.example\"]}}",
        "the rules are a policy document");
  vouch::RuleOptions more;
  more.target = "files";
  more.tier = "critical";
  more.id = "r1";
  more.did = "did:web:a.example";
  more.except = {"customers/vip/**"};
  one.issuers({"did:web:a.example", "did:web:b.example"}).allow("delete", "customers/**", more).to_json();
  check(seen.at("did").as_text() == "did:web:a.example" &&
            seen.at("entry").dump() ==
                "{\"action\":\"delete\",\"resource\":\"customers/**\",\"target\":\"files\",\"tier\":\"critical\",\"id\":"
                "\"r1\",\"except\":[\"customers/vip/**\"]}" &&
            seen.at("document").at("trust").at("issuers").as_list().size() == 2,
        "everything a rule can say");
  check(thrown<vouch::PolicyError>([&] { (void)one.allow("read", ""); }).find("non-empty") != std::string::npos,
        "a mistake fails at the line that made it");
  const std::string twice = "name the trusted root once";
  check(thrown<vouch::PolicyError>([&] { (void)one.trusted_root({"did:web:b.example", "did:web:c.example"}); }) == twice &&
            thrown<vouch::PolicyError>([&] { (void)one.trusted_root("did:web:b.example"); }) == twice,
        "a second trusted root is refused");
  for (const std::string& text : hostile()) {
    (void)vouch::Rules(text).trusted_root(text).allow(text, "x" + text);
    check(seen.at("entry").at("action").as_text() == text && seen.at("document").names().size() == 4,
          "hostile text in a rule");
  }
  for (const std::string& text : broken()) {
    check(!thrown<vouch::PolicyError>([&] { (void)one.allow(text, "r"); }).empty() &&
              !thrown<vouch::PolicyError>([&] { (void)none.trusted_root(text); }).empty() &&
              !thrown<vouch::PolicyError>([&] { vouch::Rules rules(text); }).empty(),
          "a rule that is not UTF-8");
  }
  const vouch::RuleDecision d =
      one.policy().check("did:web:a.example", "read", "crm", "customers/7", std::vector<std::string>{"did:web:a.example"});
  check(d.allow && d.rule_id == "r" && d.tier.empty() && seen.at("chain").as_list().size() == 1, "the rules alone");
  one.policy().check("d", "a", "t", "r");
  check(seen.find("chain") == nullptr, "a chain that is not known is left out");
  policy_script = [&](const Json& request) {
    return fn_of(request) == "load" ? loaded() : std::string("{\"allow\":1,\"reason\":\"allowed\",\"ruleId\":null,\"tier\":null}");
  };
  check(!thrown<vouch::PolicyError>([&] { one.policy().check("d", "a", "t", "r"); }).empty(), "allow must be true or false");
}

// -- used credentials ------------------------------------------------------------------

static void test_store() {
  vouch::MemoryReplayStore store(2);
  check(store.check_and_mark("a", 100, 50), "first");
  check(!store.check_and_mark("a", 100, 50) && !store.check_and_mark("a", 999, 100), "again, up to its last moment");
  check(store.check_and_mark("a", 200, 100.5), "again, once it has expired");
  check(store.check_and_mark("b", 300, 100.5), "another one");
  check(!thrown<vouch::ReplayStoreFullError>([&] { store.check_and_mark("c", 300, 100.5); }).empty(), "full");
  check(!store.check_and_mark("b", 300, 100.5) && store.size() == 2, "a full store still knows what was used");
  check(store.check_and_mark("c", 300, 201) && store.size() == 2, "room again once one has ended");
  const double nan = std::numeric_limits<double>::quiet_NaN(), infinite = std::numeric_limits<double>::infinity();
  for (const auto& [key, until, now] :
       std::vector<std::tuple<std::string, double, double>>{{"", 1, 1}, {"d", nan, 1}, {"d", infinite, 1}, {"d", 1, nan}}) {
    check(!thrown<vouch::ReplayStoreError>([&] { store.check_and_mark(key, until, now); }).empty(), "a key or time it cannot use");
  }
  check(!thrown<vouch::ReplayStoreError>([] { vouch::MemoryReplayStore none(0); }).empty(), "room for nothing");
  // The clock goes back. An entry that was dropped may be this very one.
  vouch::MemoryReplayStore one;
  check(one.check_and_mark("a", 100, 99) && one.check_and_mark("b", 500, 101), "two calls");
  check(!one.check_and_mark("a", 100, 99.5), "a moment back, nothing is dropped yet");
  check(one.check_and_mark("c", 500, 161) && one.size() == 2, "a minute later the ended one is dropped");
  for (const auto& [key, until] : std::vector<std::pair<const char*, double>>{{"a", 100}, {"a", 220}, {"d", 500}}) {
    check(!thrown<vouch::ReplayStoreError>([&] { one.check_and_mark(key, until, 99.5); }).empty(), "it cannot say");
  }
  check(!one.check_and_mark("b", 500, 99.5), "what it still holds was used");
  check(one.check_and_mark("d", 500, 100.5), "after the end of what was dropped, it can say again");
}

template <class Work>
static int count_yes(int threads, Work&& work) {
  std::atomic<int> yes{0};
  std::atomic<bool> go{false};
  std::vector<std::thread> all;
  for (int i = 0; i < threads; i++) {
    all.emplace_back([&, i] {
      while (!go) std::this_thread::yield();
      if (work(i)) yes++;
    });
  }
  go = true;
  for (std::thread& one : all) one.join();
  return yes;
}

static void test_threads() {
  const auto gate = guard_with(core_saying(mark()));
  check(count_yes(100, [&](int) { return ask(gate).allowed(); }) == 1, "100 threads, one credential, one yes");
  const auto each = guard_with(core_with([](const Json& request) { return mark(request.at("credential").as_text()); }));
  check(count_yes(100, [&](int i) { return each.check(std::to_string(i), vouch::Call("a", "r")).allowed(); }) == 100,
        "100 threads, 100 credentials, 100 yes");
  vouch::MemoryReplayStore store(50);
  check(count_yes(100, [&](int i) {
          try {
            return store.check_and_mark(std::to_string(i), 100, 1);
          } catch (const vouch::ReplayStoreFullError&) {
            return false;
          }
        }) == 50,
        "a full store under load");
}

// -- files -----------------------------------------------------------------------------

class Folder {
 public:
  Folder() {
    std::string name = (fs::temp_directory_path() / "vouch-guard-XXXXXX").string();
    if (mkdtemp(&name[0]) == nullptr) std::abort();
    path = fs::canonical(name).string();
  }
  ~Folder() { fs::remove_all(path); }
  std::string write(const std::string& name, const std::string& text, mode_t mode = 0600) const {
    const std::string file = path + "/" + name;
    std::ofstream(file, std::ios::binary) << text;
    chmod(file.c_str(), mode);
    return file;
  }
  std::string path;
};

static void test_files() {
  using vouch::Policy;
  Json seen;
  policy_script = [&](const Json& request) { return seen = request, loaded(); };
  guard_script = core_saying(mark());
  const Folder folder;
  const auto fails = [&](const std::string& file, const std::string& words) {
    seen = Json();
    const std::string problem = thrown<vouch::PolicyError>([&] { Policy::load(file); });
    check(problem.find(words) != std::string::npos && seen.is_null(), words + ", not: " + problem);
  };

  const std::string good = folder.write("good.json", "{\"version\":1}\xff");
  check(Policy::load(good).source() == good && seen.at("textB64").as_text() == "eyJ2ZXJzaW9uIjoxff8=" &&
            seen.at("source").as_text() == good,
        "the core gets the bytes of the file");
  fails(folder.path + "/none.json", "there is no such file");
  fails(folder.path, "not a regular file");
  fails("/dev/null", "not a regular file");
  fails(folder.write("open.json", "{}", 0602), "can be changed by other users (to fix it, run: chmod go-w ");
  fails(folder.write("it's.json", "{}", 0646), "chmod go-w '" + folder.path + "/it'\"'\"'s.json')");
  fails(folder.write("policy.yaml", "version: 1"), "reads a policy as JSON only");
  fails(folder.write("policy.YML", "version: 1"), "reads a policy as JSON only");
  fails(std::string("good.json\0.json", 15), "zero byte");
  fails(folder.write("big.json", std::string((1 << 20) + 1, ' ')), "larger than 1 MiB");
  folder.write("big.json", std::string(1 << 20, ' '));
  check(!Policy::load(folder.path + "/big.json").source().empty(), "1 MiB is not too large");
  const std::string pipe = folder.path + "/pipe.json";
  check(mkfifo(pipe.c_str(), 0600) == 0, "a pipe");
  fails(pipe, "not a regular file");  // and it does not wait for a writer
  if (geteuid() != 0) {
    fails(folder.write("closed.json", "{}", 0000), "cannot read the policy file (PermissionError)");
  } else {
    skip("a file this user cannot read", "root can read every file");
  }

  // Who can write, for files this test cannot make.
  struct stat info {};
  const auto writable = [&](uid_t uid, mode_t mode, gid_t gid) {
    info.st_uid = uid;
    info.st_gid = gid;
    info.st_mode = S_IFREG | mode;
    return vouch::guard_detail::others_can_write(info);
  };
  const uid_t me = geteuid();
  check(!writable(me, 0644, 0) && !writable(0, 0644, 0), "mine, and root's");
  check(writable(me + 1, 0600, getegid()), "another user's");
  check(writable(me, 0646, getegid()) && writable(0, 0602, 0), "open to all");
  check(writable(me, 0660, 4000000000u), "a group nobody knows");
  check(vouch::guard_detail::group_has_others(4000000000u, "me") && vouch::guard_detail::main_group_of_others(0, 4000000000u),
        "a group with others in it");

  // Where the policy is looked for.
  const std::string before = fs::current_path();
  fs::current_path(folder.path);
  unsetenv("VOUCH_POLICY");
  check(thrown<vouch::PolicyError>([] { Policy::load(); }).find("no policy file") == 0, "no policy anywhere");
  folder.write("vouch-policy.json", "{}");
  check(Policy::load().source() == "vouch-policy.json", "the one in this folder");
  setenv("VOUCH_POLICY", (" " + good + "\n").c_str(), 1);
  check(Policy::load().source() == good, "the one VOUCH_POLICY names");
  setenv("VOUCH_POLICY", "gone.json", 1);
  check(thrown<vouch::PolicyError>([] { Policy::load(); }).find("gone.json: there is no such file") == 0,
        "a name with a slip in it is an error");
  check(Policy::load("vouch-policy.json").source() == "vouch-policy.json", "the one you name wins");
  unsetenv("VOUCH_POLICY");
  setenv("VOUCH_REPLAY_STORE", "redis://x", 1);
  Policy::load();
  check(seen.at("replayStoreEnv").as_text() == "redis://x", "VOUCH_REPLAY_STORE goes to the core");
  unsetenv("VOUCH_REPLAY_STORE");
  fs::current_path(before);
}

static void test_revoked_list() {
  Json seen;
  const Folder folder;
  const auto core = core_with([&](const Json& request) {
    seen = request;
    return request.at("revokedList").is_null() || !request.at("revokedList").as_text().empty()
               ? done(decision("false", "\"ok\""))
               : done(decision("false", "\"revocation status unavailable\""));
  });
  const auto listed = [&](const vouch::Guard& gate) {
    ask(gate);
    return seen.at("revokedList").dump();
  };
  const auto guard_for = [&](const std::string& file, const std::string& name = "null", vouch::GuardOptions options = {}) {
    policy_script = [name](const Json&) { return loaded("memory", "10s", name); };
    guard_script = core;
    return vouch::Guard(vouch::Policy::load(file), std::move(options));
  };
  const std::string policy = folder.write("vouch-policy.json", "{}");
  std::vector<std::string> lines;
  vouch::GuardOptions options;
  options.log = [&](const std::string& line) { lines.push_back(line); };
  const vouch::Guard gate = guard_for(policy, "null", options);
  check(listed(gate) == "null", "no list");
  const std::string list = folder.write("vouch-revoked.json", "{\"revoked\":[]}");
  check(listed(gate) == "\"{\\\"revoked\\\":[]}\"", "a list that was added counts at once");
  chmod(list.c_str(), 0666);
  lines.clear();
  check(listed(gate) == "\"\"" && lines.size() == 2 && lines[0].find("can be changed by other users") != std::string::npos,
        "a list others can change cannot be used, and the log says why");
  folder.write("vouch-revoked.json", "\xff");
  check(listed(gate) == "\"\"", "a list that is not text");
  fs::remove(list);
  check(listed(gate) == "\"\"", "a list that is gone");
  check(!thrown<vouch::PolicyError>([&] { guard_for(policy); }).empty(), "and no new guard starts without it");
  options.log = [&](const std::string&) { throw std::runtime_error("disk full"); };

  const Folder other;
  const std::string named = other.write("vouch-policy.json", "{}");
  check(thrown<vouch::PolicyError>([&] { guard_for(named, "\"mine.json\""); }).find("mine.json") != std::string::npos,
        "a list the policy names must be there");
  other.write("mine.json", "named");
  check(listed(guard_for(named, "\"mine.json\"")) == "\"named\"", "the list the policy names");
  check(listed(guard_for(named, "\"" + other.path + "/mine.json\"")) == "\"named\"", "by its whole path too");
  const Folder linked;
  fs::create_symlink(named, linked.path + "/link.json");
  check(listed(guard_for(linked.path + "/link.json", "\"mine.json\"")) == "\"named\"", "next to the file a link leads to");
  // A path with a link in it leads where the system says, and not where its
  // text seems to.
  const Folder tree;
  fs::create_directories(tree.path + "/releases/1");
  fs::create_directories(tree.path + "/releases/shared");
  fs::create_directories(tree.path + "/shared");
  fs::create_directory_symlink(tree.path + "/releases/1", tree.path + "/current");
  tree.write("releases/shared/vouch-policy.json", "{}");
  tree.write("releases/shared/vouch-revoked.json", "the real one");
  tree.write("shared/vouch-revoked.json", "the wrong one");
  check(listed(guard_for(tree.path + "/current/../shared/vouch-policy.json")) == "\"the real one\"", "a link and then ..");
  const std::string before = fs::current_path();
  fs::current_path(tree.path);
  const vouch::Guard relative = guard_for("current/../shared/vouch-policy.json");
  fs::current_path(before);
  check(listed(relative) == "\"the real one\"", "from the working folder, which may change later");

  policy_script = [](const Json&) { return loaded(); };
  check(listed(vouch::Guard(vouch::Policy::from_json("{}"))) == "null", "a policy in code has no list");
}

// -- the shared vectors ------------------------------------------------------------------

static bool load_vector(const std::string& file, Json& into) {
  std::ifstream in(file, std::ios::binary);
  if (!in) return false;
  into = Json::parse(std::string(std::istreambuf_iterator<char>(in), {}));
  return true;
}

static std::string canonical(const std::string& json) {
  char* err = nullptr;
  return vouch::detail::take(::vouch_canonicalize(json.c_str(), &err), err);
}

static bool same_text(const Json& wanted, const std::string& got) { return wanted.as_text_or_empty() == got; }

static std::string text_member(const Json& object, const char* name) {
  const Json* found = object.find(name);
  return found != nullptr ? found->as_text_or_empty() : "";
}
static std::optional<std::string> optional_member(const Json& object, const char* name) {
  const Json* found = object.find(name);
  if (found == nullptr || found->is_null()) return std::nullopt;
  return found->as_text();
}

// The host of one case: what it can be asked for, and what it says.
struct CaseHost : vouch::ReplayStore {
  explicit CaseHost(const Json& given) : given_(given) {
    // The record of versions is the process's own, so each case starts it anew.
    DidVersions::shared().clear();
    const Json* answers = given.find("answers");
    const Json* logs = answers != nullptr ? answers->find("logs") : nullptr;
    if (logs == nullptr) return;
    for (const std::string& did : logs->names()) {
      const Json& log = logs->at(did);
      if (!log.is_null() && !log.at("seen").is_null()) DidVersions::shared().keep(did, log.at("seen").as_text());
    }
  }
  bool check_and_mark(const std::string& key, double expires_at, double) override {
    replay = Json::object();
    replay.set("key", Json::text(key));
    replay.set("expiresAt", Json::number(expires_at));
    const std::string store = given_.find("store") != nullptr ? given_.at("store").as_text() : "first";
    if (store == "error") throw std::runtime_error("no answer");
    return store == "first";
  }
  const Json* answer(const char* kind, const std::string& name) const {
    const Json* answers = given_.find("answers");
    const Json* all = answers != nullptr ? answers->find(kind) : nullptr;
    const Json* found = all != nullptr ? all->find(name) : nullptr;
    return found == nullptr || found->is_null() ? nullptr : found;
  }
  static bool kept(const Json& list) { return !list.is_text() && list.find("kept") != nullptr; }
  const Json& get(const char* kind, const std::string& name) {
    asked[kind].insert(name);
    const Json* found = answer(kind, name);
    if (found == nullptr) throw std::runtime_error("it could not be fetched");
    return *found;
  }
  std::string body(const char* kind, const std::string& name) {
    const Json& found = get(kind, name);
    return found.is_text() ? found.as_text() : found.dump();
  }
  const Json& given_;
  Json replay;
  std::map<std::string, std::set<std::string>> asked;
  std::vector<std::string> registry_asked;  // in the order they were asked
};

static vouch::GuardOptions options_for(const Json& given, const std::shared_ptr<CaseHost>& host) {
  vouch::GuardOptions out;
  CaseHost* h = host.get();
  out.replay_store = host;
  const Json none = Json::array();
  const Json* can = given.find("can");
  for (const Json& each : (can != nullptr ? *can : none).as_list()) {
    const std::string& kind = each.as_text();
    if (kind == "documents") out.fetch_document = [h](const std::string& n) { return h->body("documents", n); };
    if (kind == "logs") {
      out.fetch_did_log = [h](const std::string& n) { return h->get("logs", n).at("text").as_text(); };
    }
    if (kind == "statusLists") {
      out.kept_status_list = [h](const std::string& n) -> std::string {
        const Json& list = h->get("statusLists", n);
        return h->kept(list) ? list.at("list").dump() : "";
      };
      out.fetch_status_list = [h](const std::string& n) {
        const Json* first = h->answer("statusLists", n);
        return h->body(first != nullptr && h->kept(*first) ? "freshStatusLists" : "statusLists", n);
      };
    }
    if (kind == "authority") out.authority_source = [h](const std::string& n) { return h->body("authority", n); };
    if (kind == "lastPulse") {
      out.last_pulse = [h](const std::string& n) { return h->get("lastPulse", n).at("at").as_text_or_empty(); };
    }
    if (kind == "epochs") out.epochs = [h](const std::string& n) { return h->body("epochs", n); };
    if (kind == "registry") {
      out.revocation_registry = [h](const std::string& n) {
        h->registry_asked.push_back(n);
        const Json* found = h->answer("registry", n);
        if (found == nullptr) throw std::runtime_error("nobody knows");
        return found->as_boolean();
      };
    }
  }
  if (const Json* workspace = given.find("workspace")) {
    if (!workspace->is_null()) {
      std::vector<std::string> bindings;
      for (const Json& each : workspace->at("bindings").as_list()) bindings.push_back(each.dump());
      vouch::SpiffeBindings spiffe(bindings);
      if (!workspace->at("trustDomains").is_null()) {
        spiffe.trust_domains.emplace();
        for (const Json& each : workspace->at("trustDomains").as_list()) spiffe.trust_domains->push_back(each.as_text());
      }
      spiffe.accept_presented = workspace->at("acceptPresented").as_boolean();
      spiffe.clock_skew_seconds = static_cast<uint64_t>(workspace->at("clockSkewSeconds").as_number());
      out.spiffe = spiffe;
    }
  }
  out.escrow_key = text_member(given, "escrowKey");
  if (given.find("now") != nullptr) {
    std::tm utc{};
    if (strptime(given.at("now").as_text().c_str(), "%Y-%m-%dT%H:%M:%SZ", &utc) == nullptr) std::abort();
    const auto now = std::chrono::system_clock::from_time_t(timegm(&utc));
    out.clock = [now] { return now; };
  }
  return out;
}

static vouch::Decision check_case(const vouch::Guard& gate, const Json& given,
                                  const std::shared_ptr<CaseHost>& host = nullptr) {
  if (const Json* card = given.find("card")) {
    return gate.check_agent_card(card->as_text(), given.at("singleUse").as_boolean());
  }
  const Json& call = given.at("call");
  vouch::Call out(call.at("action").as_text(), call.at("resource").as_text_or_empty());
  out.target = optional_member(call, "target");
  out.tier = optional_member(call, "tier");
  out.resource_as_sent = optional_member(call, "resourceAsSent");
  out.resource_error = optional_member(call, "resourceError");
  out.peer_spiffe_id = optional_member(call, "peerSpiffeId");
  if (const Json* pass = call.find("livePass")) out.live_pass = pass->dump();
  if (const Json* consume = call.find("consume")) out.consume = consume->as_boolean();
  if (const Json* amount = call.find("amount")) out.amount = amount->as_number();
  if (const Json* binding = call.find("spiffeBinding")) {
    if (!binding->is_null()) out.spiffe_binding = binding->dump();
  }
  if (const Json* read = call.find("peerRead")) out.peer_read = read->as_boolean();
  const Json* can = given.find("can");
  bool by_tool = false;
  if (can != nullptr) {
    for (const Json& each : can->as_list()) by_tool = by_tool || each.as_text() == "amount";
  }
  if (by_tool && host != nullptr) {
    return gate.check_with_amount(given.at("credential").as_text_or_empty(), out, [&]() -> std::optional<double> {
      return host->get("amount", "call").as_number();
    });
  }
  return gate.check(given.at("credential").as_text_or_empty(), out);
}

static bool for_cpp(const Json& given) {
  if (const Json* not_yet = given.find("notYet")) {
    for (const Json& each : not_yet->as_list()) {
      if (each.as_text() == "cpp") return false;
    }
  }
  const Json* languages = given.find("languages");
  if (languages == nullptr || languages->is_null()) return true;
  for (const Json& each : languages->as_list()) {
    if (each.as_text() == "cpp") return true;
  }
  return false;
}

static void same_decision(const std::string& name, const Json& given, const vouch::Decision& d, const std::string& log,
                          const CaseHost& host, bool core_help = true) {
  const Json& want = given.at("expect");
  const Json* free_note = given.find("freeNote");
  const bool words = free_note == nullptr || free_note->is_null() || !free_note->as_boolean();
  check(d.allowed() == want.at("allowed").as_boolean(), name + ": allowed");
  check(same_text(want.at("reason"), d.reason()) && same_text(want.at("detail"), d.detail()),
        name + ": reason and detail, got: " + d.reason() + " (" + d.detail() + ") " + d.note());
  // The help is not in the vector: it comes from the shared table.
  if (core_help) {
    check(d.help() == (d.allowed() ? std::string() : vouch::help_for(d.reason(), d.detail())), name + ": help");
  }
  check(same_text(want.at("issuer"), d.issuer()) && same_text(want.at("ruleId"), d.rule_id()) &&
            same_text(want.at("tier"), d.tier()),
        name + ": issuer, rule and tier, got: " + d.issuer() + ", " + d.rule_id() + ", " + d.tier());
  if (words) {
    check(same_text(want.at("note"), d.note()), name + ": note, got: " + d.note());
    check(same_text(want.at("log"), log), name + ": log, got: " + log);
  }
  const std::string passport = d.passport_json().empty() ? "null" : canonical(d.passport_json());
  check(passport == canonical(want.at("passport").dump()), name + ": passport");
  check(canonical(host.replay.dump()) == canonical(given.at("replay").dump()), name + ": what is marked");
  std::map<std::string, std::set<std::string>> asked;
  for (const std::string& kind : given.at("asked").names()) {
    for (const Json& each : given.at("asked").at(kind).as_list()) asked[kind].insert(each.as_text());
  }
  std::map<std::string, std::set<std::string>> heard = host.asked;
  if (!host.registry_asked.empty() || asked.count("registry") != 0) {
    // All are asked at once, so what the vector names comes first.
    std::vector<std::string> first;
    if (given.at("asked").find("registry") != nullptr) {
      for (const Json& each : given.at("asked").at("registry").as_list()) first.push_back(each.as_text());
    }
    check(first.size() <= host.registry_asked.size() &&
              std::equal(first.begin(), first.end(), host.registry_asked.begin()) &&
              first.empty() == host.registry_asked.empty(),
          name + ": who the registry is asked about");
    asked.erase("registry");
    heard.erase("registry");
  }
  check(asked == heard, name + ": what is asked for");
  const Json* seen = given.find("seen");
  if (seen == nullptr) return;
  for (const std::string& did : seen->names()) {
    check(DidVersions::shared().newest(did) == seen->at(did).as_text(), name + ": the version is kept");
  }
}

static const Json& case_named(const Json& vector, const std::string& name) {
  for (const Json& each : vector.at("cases").as_list()) {
    if (each.at("name").as_text() == name) return each;
  }
  throw std::runtime_error("no such case: " + name);
}

static std::string opened(const std::string& kind, const Json& answer) {
  const bool body = kind == "documents" || kind == "statusLists" || kind == "freshStatusLists";
  if (body && answer.is_text()) return answer.as_text();
  if (kind != "statusLists" || answer.is_null() || answer.find("list") == nullptr) return answer.dump();
  Json out = answer;
  out.set("list", Json::parse(answer.at("list").as_text()));
  return out.dump();
}

// A replay store in memory, one question after another.
static void test_store_vector(const Json& vector) {
  for (const Json& given : vector.at("cases").as_list()) {
    const std::string name = "store: " + given.at("name").as_text();
    if (!for_cpp(given)) {
      skip(name, text_member(given, "why"));
      continue;
    }
    vouch::MemoryReplayStore store(static_cast<size_t>(given.at("entries").as_number()));
    int number = 0;
    for (const Json& step : given.at("steps").as_list()) {
      number++;
      const auto say = [&]() -> std::string {
        try {
          const bool first = store.check_and_mark(step.at("key").as_text(), step.at("expiresAt").as_number(),
                                                  step.at("now").as_number());
          return first ? "first" : "used";
        } catch (const vouch::ReplayStoreError&) {
          return "error";
        }
      };
      const std::string said = say();
      check(said == step.at("says").as_text(), name + ", question " + std::to_string(number) + ", got: " + said);
    }
  }
  for (const Json& given : vector.at("together").as_list()) {
    vouch::MemoryReplayStore store(static_cast<size_t>(given.at("entries").as_number()));
    const int keys = static_cast<int>(given.at("keys").as_number());
    std::atomic<int> used{0}, errors{0};
    const int first = count_yes(static_cast<int>(given.at("callers").as_number()), [&](int i) {
      try {
        const bool yes = store.check_and_mark("key " + std::to_string(i % keys), given.at("expiresAt").as_number(),
                                              given.at("now").as_number());
        if (!yes) used++;
        return yes;
      } catch (const vouch::ReplayStoreError&) {
        errors++;
        return false;
      }
    });
    const Json& says = given.at("says");
    check(first == says.at("first").as_number() && used == says.at("used").as_number() &&
              errors == says.at("error").as_number(),
          "store: " + given.at("name").as_text());
  }
}

// The rounds, with the core's part read out from the file.
static void test_steps(const Json& vector, const Json& steps) {
  policy_script = [](const Json&) { return loaded(); };
  for (const Json& each : steps.at("cases").as_list()) {
    const std::string name = "steps: " + each.at("case").as_text();
    const Json& given = case_named(vector, each.at("case").as_text());
    const std::vector<Json>& rounds = each.at("rounds").as_list();
    size_t round = 0;
    guard_script = core_with([&](const Json& request) -> std::string {
      if (round >= rounds.size()) throw std::runtime_error("no such round");
      const Json& now = rounds[round++];
      Json answers = request.at("answers");
      bool same = answers.names().size() == now.at("answers").names().size();
      for (const std::string& kind : now.at("answers").names()) {
        const Json& want = now.at("answers").at(kind);
        const Json* got = answers.find(kind);
        same = same && got != nullptr && got->names().size() == want.names().size();
        for (const std::string& key : want.names()) {
          const Json* one = same ? got->find(key) : nullptr;
          same = same && one != nullptr;
          if (!same) break;
          // This guard hands a fetched body over as text, and the file as JSON.
          same = canonical(opened(kind, *one)) == canonical(want.at(key).dump());
        }
      }
      check(same, name + ": the answers of round " + std::to_string(round));
      return now.at("reply").dump();
    });
    const auto host = std::make_shared<CaseHost>(given);
    std::string log;
    vouch::GuardOptions options = options_for(given, host);
    options.log = [&](const std::string& line) { log = line; };
    const vouch::Decision d = check_case(vouch::Guard(vouch::Policy::from_json("{}"), options), given, host);
    check(round == rounds.size(), name + ": every round is played");
    // The core's replies in steps.json leave out the help, which the core
    // adds from the shared table: the whole cases check it.
    same_decision(name, given, d, log, *host, false);
  }
  if (steps.find("badReplies") == nullptr) return;
  const Json good = case_named(vector, "a good credential");
  for (const Json& each : steps.at("badReplies").as_list()) {
    guard_script = core_saying(each.at("reply").as_text());
    const auto host = std::make_shared<CaseHost>(good);
    const vouch::Decision d = check_case(vouch::Guard(vouch::Policy::from_json("{}"), options_for(good, host)), good);
    check(unusable(d), "bad reply: " + each.at("name").as_text());
  }
}

static void replace(std::string& text, const std::string& from, const std::string& to) {
  for (size_t at = 0; (at = text.find(from, at)) != std::string::npos; at += to.size()) text.replace(at, from.size(), to);
}

// Whole decisions, by the real core.
static void test_decisions(const Json& vector) {
  policy_script = guard_script = nullptr;
  for (const Json& given : vector.at("cases").as_list()) {
    const std::string name = "vector: " + given.at("name").as_text();
    if (!for_cpp(given)) {
      skip(name, text_member(given, "why"));
      continue;
    }
    // A folder of its own, since a server's revoked list is a file.
    const Folder folder;
    const std::string policy = folder.write("vouch-policy.json", given.at("policy").as_text());
    const auto host = std::make_shared<CaseHost>(given);
    std::string log;
    vouch::GuardOptions options = options_for(given, host);
    options.log = [&](const std::string& line) { log = line; };
    try {
      const vouch::Guard gate(vouch::Policy::load(policy), options);
      const Json* listed = given.find("revokedList");
      if (listed != nullptr && listed->is_text()) {
        folder.write("vouch-revoked.json", listed->as_text(), listed->as_text().empty() ? 0666 : 0600);
      }
      const vouch::Decision d = check_case(gate, given, host);
      same_decision(name, given, d, log, *host);
    } catch (const std::exception& e) {
      check(false, name + ": " + e.what());
    }
  }
  if (vector.find("start") == nullptr) return;
  for (const Json& given : vector.at("start").as_list()) {
    const std::string name = "start: " + given.at("name").as_text();
    if (!for_cpp(given)) {
      skip(name, text_member(given, "why"));
      continue;
    }
    std::string want = text_member(given, "error");
    replace(want, "<vector>", "<memory>");
    const auto host = std::make_shared<CaseHost>(given);
    const std::string got = thrown<vouch::VouchError>(
        [&] { vouch::Guard gate(vouch::Policy::from_json(given.at("policy").as_text()), options_for(given, host)); });
    check(got == want, name + ", got: " + got);
  }
}

// What the core makes of a tools/call goes through this guard unchanged.
static void test_tool_calls(const Json& vector) {
  Json asked;
  policy_script = [](const Json&) { return loaded(); };
  guard_script = core_with([&](const Json& request) -> std::string {
    if (fn_of(request) != "toolCall") return asked = request, mark();
    const Script none;
    char* err = nullptr;
    char* answer = play(none, "vouch_guard_rules", request.dump().c_str(), &err);
    return vouch::detail::take(answer, err);
  });
  vouch::GuardOptions options;
  options.replay_store = std::make_shared<Store>([] { return true; });
  const vouch::Guard gate(vouch::Policy::from_json("{}"), options);
  for (const Json& given : vector.at("cases").as_list()) {
    const std::string name = "tool call: " + given.at("name").as_text();
    if (!for_cpp(given)) {
      skip(name, text_member(given, "why"));
      continue;
    }
    // The file gives the defaults. The schema they come from lists them, and the
    // arguments of the call.
    Json fields = Json::object();
    const Json params = Json::parse(given.at("params").as_text());
    const Json* sent = params.find("arguments");
    if (sent != nullptr && !sent->is_null()) {
      for (const std::string& argument : sent->names()) {
        if (argument != "credential") fields.set(argument, Json::object());
      }
    }
    for (const std::string& field : given.at("schemaDefaults").names()) {
      fields.set(field, Json::object()).set("default", given.at("schemaDefaults").at(field));
    }
    Json schema = Json::object();
    schema.set("properties", fields);
    asked = Json();
    const vouch::Decision d = gate.check_tool_call(given.at("params").as_text(), text_member(given, "resource"),
                                                   text_member(given, "amount"), schema.dump());
    const Json& want = given.at("expect");
    const Json* refused = want.find("refused");
    if (refused != nullptr) {
      // Either the core reads no call from it, or the call says why it is refused.
      const Json* why = asked.is_null() ? nullptr : asked.at("call").find("resourceError");
      check(asked.is_null() ? !d : why != nullptr && !why->is_null(), name + ": refused");
      continue;
    }
    check(canonical(asked.at("credential").dump()) == canonical(want.at("credential").dump()), name + ": credential");
    check(canonical(asked.at("call").dump()) == canonical(want.at("call").dump()), name + ": call, got: " + asked.at("call").dump());
    check(canonical(d.arguments_json()) == canonical(want.at("arguments").dump()), name + ": arguments, got: " + d.arguments_json());
  }
}

static void test_effective(const Json& vector) {
  policy_script = guard_script = nullptr;
  for (const Json& given : vector.at("cases").as_list()) {
    const std::string name = "effective: " + given.at("name").as_text();
    const std::string store = text_member(given, "replayStoreEnv");
    if (!store.empty()) setenv("VOUCH_REPLAY_STORE", store.c_str(), 1);
    try {
      const std::string got = vouch::Policy::from_json(given.at("policy").as_text()).to_json();
      check(canonical(got) == canonical(given.at("effective").dump()), name + ", got: " + got);
    } catch (const std::exception& e) {
      check(false, name + ": " + e.what());
    }
    unsetenv("VOUCH_REPLAY_STORE");
  }
}

static void test_real_guard() {
  policy_script = guard_script = nullptr;
  char* err = nullptr;
  const Json fixed = Json::parse(vouch::detail::take(vouch_guard_rules("{\"fn\":\"reasons\"}", &err), err));
  std::set<std::string> from_core, here(std::begin(vouch::REASONS), std::end(vouch::REASONS)), details;
  for (const Json& each : fixed.at("reasons").as_list()) from_core.insert(each.as_text());
  for (const Json& each : fixed.at("details").as_list()) details.insert(each.as_text());
  check(from_core == here, "the reasons are the core's");
  for (const char* each : {vouch::DETAIL_FAILED, vouch::DETAIL_NOT_JSON, vouch::DETAIL_NOT_CANONICAL, vouch::DETAIL_CALL_AMOUNT}) {
    check(details.count(each) == 1, std::string("a detail of the core: ") + each);
  }

  const vouch::AgentIdentity agent = vouch::AgentIdentity::create(), stranger = vouch::AgentIdentity::create();
  // With no ML-DSA key pinned, the default asks for a proof it cannot check.
  check(vouch::Guard(vouch::Rules("crm").issuers({agent.did()}).allow("read_customer", "customers/**"))
                .check(agent.sign("read_customer", "crm", "customers/7"), vouch::Call("read_customer", "customers/7"))
                .reason() == vouch::REASON_DID_NOT_VERIFY,
        "a did:key agent with no ML-DSA key pinned is refused");
  const vouch::Guard gate(pinning("crm", {&agent}).issuers({agent.did()}).allow("read_customer", "customers/**"));
  const vouch::Call call("read_customer", "customers/7");
  const std::string good = agent.sign("read_customer", "crm", "customers/7");
  const vouch::Decision first = gate.check(good, call);
  check(first.allowed() && first.issuer() == agent.did(), "a real credential: " + first.reason() + " " + first.note());
  check(gate.check(good, call).reason() == vouch::REASON_ALREADY_USED, "used again");
  check(gate.check("", call).reason() == vouch::REASON_NO_CREDENTIAL, "none at all");
  check(gate.check("{", call).reason() == vouch::REASON_NOT_READABLE, "not JSON");
  check(gate.check(stranger.sign("read_customer", "crm", "customers/7"), call).reason() == vouch::REASON_UNTRUSTED_ISSUER,
        "from a stranger");
  std::string changed = agent.sign("read_customer", "crm", "customers/8");
  replace(changed, "customers/8", "customers/7");
  check(gate.check(changed, call).reason() == vouch::REASON_DID_NOT_VERIFY, "changed after it was signed");
  check(gate.check(agent.sign("read_customer", "crm", "customers/8"), call).reason() == vouch::REASON_MISMATCH, "for another call");
  check(!gate.check(agent.sign("delete", "crm", "customers/7"), vouch::Call("delete", "customers/7")), "with no rule for it");
  const std::string once = agent.sign("read_customer", "crm", "customers/7");
  check(count_yes(100, [&](int) { return gate.check(once, call).allowed(); }) == 1, "100 threads and the real core, one yes");

  // This server's own revoked list, by the name the policy gives it.
  const Folder folder;
  const std::string text = "{\"version\":1,\"target\":\"crm\",\"trust\":{\"keys\":" + pinned_keys({&agent}) +
                           ",\"issuers\":[\"" + agent.did() + "\"]},\"checks\":{\"revokedList\":\"mine.json\"},\"rules\":[{\"did\":\"*\",\"allow\":[{\"action\":"
                           "\"read_customer\",\"resource\":\"customers/**\"}]}]}";
  const std::string file = folder.write("vouch-policy.json", text);
  check(!thrown<vouch::PolicyError>([&] { vouch::Guard none(vouch::Policy::load(file)); }).empty(), "a named list must be there");
  folder.write("mine.json", "{\"version\":1,\"revoked\":[]}");
  const vouch::Guard listed(vouch::Policy::load(file));
  const vouch::Decision free = listed.check(agent.sign("read_customer", "crm", "customers/7"), call);
  check(free.allowed(), "nobody is on the list: " + free.reason() + " " + free.note());
  folder.write("mine.json", "{\"version\":1,\"revoked\":[{\"did\":\"" + agent.did() + "\"}]}");
  check(listed.check(agent.sign("read_customer", "crm", "customers/7"), call).reason() == vouch::REASON_REVOKED, "now it is");

  // The same list, found through a path with a link and then "..": it is beside
  // the real policy file, and an empty one is where the path seems to lead.
  const Folder tree;
  for (const char* each : {"/releases/1", "/releases/shared", "/shared"}) fs::create_directories(tree.path + each);
  fs::create_directory_symlink(tree.path + "/releases/1", tree.path + "/current");
  std::string unnamed = text;
  replace(unnamed, "\"checks\":{\"revokedList\":\"mine.json\"},", "");
  tree.write("releases/shared/vouch-policy.json", unnamed);
  tree.write("shared/vouch-policy.json", unnamed);
  tree.write("shared/vouch-revoked.json", "{\"version\":1,\"revoked\":[]}");
  const std::string linked = "current/../shared/vouch-policy.json";
  const auto answer = [&](const vouch::Guard& one) {
    return one.check(agent.sign("read_customer", "crm", "customers/7"), call).reason();
  };
  const vouch::Guard early(vouch::Policy::load(tree.path + "/" + linked));
  check(answer(early).empty(), "allowed while there is no list");
  tree.write("releases/shared/vouch-revoked.json", "{\"version\":1,\"revoked\":[{\"did\":\"" + agent.did() + "\"}]}");
  check(answer(early) == vouch::REASON_REVOKED, "a revoked agent, by a path with a link: the list came later");
  check(answer(vouch::Guard(vouch::Policy::load(tree.path + "/" + linked))) == vouch::REASON_REVOKED, "by the whole path");
  const std::string before = fs::current_path();
  fs::current_path(tree.path);
  const vouch::Guard relative(vouch::Policy::load(linked));
  setenv("VOUCH_POLICY", linked.c_str(), 1);
  const vouch::Guard named(vouch::Policy::load());
  unsetenv("VOUCH_POLICY");
  fs::current_path(before);
  check(answer(relative) == vouch::REASON_REVOKED, "by a path from the working folder");
  check(answer(named) == vouch::REASON_REVOKED, "by VOUCH_POLICY");

  // An MCP tools/call.
  Json params = Json::object();
  params.set("name", Json::text("read_customer"));
  params.set("arguments", Json::parse("{\"id\":7}"));
  params.set("_meta", Json::object())
      .set("com.vouch-protocol/credential", Json::text(agent.sign("read_customer", "crm", "customers/7")));
  const vouch::Decision tool = gate.check_tool_call(params.dump(), "customers/{id}");
  check(tool && tool.tool() == "read_customer" && tool.arguments_json() == "{\"id\":7}",
        "a real tools/call: " + tool.reason() + " " + tool.detail() + " " + tool.note());
  check(gate.check_tool_call(params.dump(), "customers/{id}").reason() == vouch::REASON_ALREADY_USED, "the same one again");
  params.set("requestState", Json::text("an answer"));
  check(gate.check_tool_call(params.dump(), "customers/{id}").detail() == "each round of a call needs a new credential",
        "the next round of the same call");
  params.set("arguments", Json::parse("{\"id\":8}"));
  check(!gate.check_tool_call(params.dump(), "customers/{id}"), "with other arguments");
  params.set("arguments", Json::parse("{\"id\":7,\"credential\":\"mine\"}"));
  const std::string schema = "{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"integer\"},\"credential\":{}}}";
  check(gate.check_tool_call(params.dump(), "customers/{id}", "", schema).reason() == vouch::REASON_NOT_PROTECTED,
        "a tool with a credential argument of its own");
  Json more = Json::object();
  more.set("name", Json::text("read_customer"));
  more.set("arguments", Json::parse("{\"id\":7}"));
  more.set("_meta", Json::object())
      .set("com.vouch-protocol/credential", Json::text(agent.sign("read_customer", "crm", "customers/7")));
  const vouch::Decision filled = gate.check_tool_call(
      more.dump(), "customers/{id}", "", "{\"properties\":{\"id\":{},\"limit\":{\"default\":5}}}");
  check(filled && Json::parse(filled.arguments_json()).at("limit").as_number() == 5, "the tool's default is filled in");
}

// -- the extras, by the real core ------------------------------------------------

// A case of other-calls or agent-card, with a guard from its policy.
struct Made {
  explicit Made(const Json& given) : host(std::make_shared<CaseHost>(given)), options(options_for(given, host)) {
    std::string* line = &log;
    options.log = [line](const std::string& text) { *line = text; };
  }
  vouch::Guard guard(const Json& given) const {
    return vouch::Guard(vouch::Policy::from_json(given.at("policy").as_text()), options);
  }
  std::shared_ptr<CaseHost> host;
  std::string log;
  vouch::GuardOptions options;
};

static void test_unreadable_cards(const Json& vector) {
  check(vector.at("extension").as_text() == vouch::A2A_EXTENSION_URI, "the A2A extension has the shared name");
  for (const Json& given : vector.at("unreadable").as_list()) {
    const Made made(given);
    const vouch::Decision d = made.guard(given).check_agent_card(given.at("card").as_text());
    check(!d.allowed() && !d.reason().empty(), "unreadable card: " + given.at("name").as_text());
    check(made.host->replay.is_null(), "unreadable card marks nothing: " + given.at("name").as_text());
  }
}

static bool same_json(const Json& a, const Json& b);

// Whether the credential on a signed card says the intent of the case, and the card is the one it
// gives once its credential is the stand-in. It is in the extension the card declares, else on top.
static bool same_signed_card(Json& signed_card, const Json& given) {
  const Json want = Json::parse(given.at("signed").as_text());
  const Json stand_in = Json::parse("{\"id\":\"urn:example:credential\"}");
  if (signed_card.find("vouchCredential") != nullptr) {
    const Json intent = signed_card.at("vouchCredential").at("credentialSubject").at("intent");
    signed_card.set("vouchCredential", stand_in);
    return same_json(intent, given.at("intent")) && same_json(signed_card, want);
  }
  Json capabilities = signed_card.at("capabilities");
  Json entries = Json::array();
  bool good = false;
  for (Json entry : capabilities.at("extensions").as_list()) {
    if (entry.at("uri").as_text() == vouch::A2A_EXTENSION_URI) {
      Json params = entry.at("params");
      good = same_json(params.at("vouchCredential").at("credentialSubject").at("intent"), given.at("intent"));
      params.set("vouchCredential", stand_in);
      entry.set("params", params);
    }
    entries.push(entry);
  }
  capabilities.set("extensions", entries);
  signed_card.set("capabilities", capabilities);
  return good && same_json(signed_card, want);
}

static void test_signed_cards(const Json& vector) {
  policy_script = guard_script = nullptr;
  for (const Json& given : vector.at("signing").as_list()) {
    const std::string name = "signing: " + given.at("name").as_text();
    const auto agent = vouch::AgentIdentity::load(given.at("issuer").as_text(), given.at("seed").as_text(),
                                                  given.at("publicKey").as_text());
    vouch::AgentCardOptions options;
    options.post_quantum = false;
    if (!given.at("parentCredential").is_null()) options.parent_credential = given.at("parentCredential").dump();
    std::string error;
    Json signed_card;
    try {
      signed_card = Json::parse(agent.sign_agent_card(given.at("card").as_text(), options));
    } catch (const vouch::IdentityError& e) {
      error = e.what();
    }
    check(error == given.at("error").as_text_or_empty(), name + ": " + error);
    if (error.empty()) check(same_signed_card(signed_card, given), name);
  }

  // What is signed is taken by the guard, and a changed card is not.
  const vouch::AgentIdentity agent = vouch::AgentIdentity::create(), company = vouch::AgentIdentity::create();
  const auto trusting = [](const std::string& trust) {
    return vouch::Guard(vouch::Policy::from_json(
        "{\"version\":1,\"target\":\"files\",\"trust\":{" + trust +
        "},\"rules\":[{\"did\":\"*\",\"allow\":[{\"action\":\"operate\",\"target\":\"*\","
        "\"resource\":\"a2a:agent-card\"}]}]}"));
  };
  const vouch::Guard peer = trusting("\"keys\":" + pinned_keys({&agent}));
  const vouch::Guard rooted =
      trusting("\"keys\":" + pinned_keys({&company}) + ",\"roots\":[\"" + company.did() + "\"]");
  const std::string url = "https://agents.acme.example/a2a";
  const std::string plain = "{\"name\":\"Billing\",\"url\":\"" + url + "\"}";
  const std::string declares = "{\"name\":\"Billing\",\"url\":\"" + url + "\",\"capabilities\":{\"extensions\":[{\"uri\":\"" +
                               vouch::A2A_EXTENSION_URI + "\"}]}}";
  vouch::AgentCardOptions under;
  // The grant names the agent's second key, so the guard knows the company alone.
  under.parent_credential = company.delegate(agent.agent_line(), "operate", url, "a2a:agent-card");
  const std::string of_company = company.agent_line();
  vouch::AgentCardOptions another;
  another.parent_credential =
      company.delegate(agent.did() + of_company.substr(of_company.find('=')), "operate", url, "a2a:agent-card");
  std::string why;
  try {
    agent.sign_agent_card(plain, another);
  } catch (const vouch::VouchError& e) {
    why = e.what();
  }
  check(why.find("names another post-quantum key") != std::string::npos, "a grant that names another key signs no card: " + why);
  for (const std::string& given : {plain, declares}) {
    for (const vouch::Guard* gate : {&peer, &rooted}) {
      const std::string signed_card =
          agent.sign_agent_card(given, gate == &rooted ? under : vouch::AgentCardOptions());
      check(gate->check_agent_card(signed_card).allowed(), "a signed card is allowed");
      Json changed = Json::parse(signed_card);
      changed.set("name", Json::text("Other"));
      check(!gate->check_agent_card(changed.dump()).allowed(), "a changed card is refused");
    }
  }
}

static void test_other_calls(const Json& vector) {
  policy_script = guard_script = nullptr;
  int ran = 0;
  for (const Json& given : vector.at("openai").as_list()) {
    const std::string name = "openai: " + given.at("name").as_text();
    if (!for_cpp(given)) {
      skip(name, "not for C++");
      continue;
    }
    ran++;
    const Made made(given);
    const vouch::Decision d = made.guard(given).check_openai_tool_call(
        given.at("toolCall").dump(), given.at("credential").as_text_or_empty(), text_member(given, "resource"),
        text_member(given, "amount"));
    same_decision(name, given, d, made.log, *made.host);
    check(d.allowed() ? canonical(d.arguments_json()) == canonical(given.at("arguments").dump())
                      : d.arguments_json().empty(),
          name + ": arguments, got: " + d.arguments_json());
  }
  for (const Json& given : vector.at("noFunction").as_list()) {
    const Made made(given);
    const vouch::Decision d = made.guard(given).check_openai_tool_call(given.at("toolCall").dump(),
                                                                      given.at("credential").as_text());
    check(!d.allowed() && d.arguments_json().empty() && made.host->replay.is_null(),
          "no function: " + given.at("name").as_text());
  }
  for (const Json& given : vector.at("hasura").as_list()) {
    const std::string name = "hasura: " + given.at("name").as_text();
    if (!for_cpp(given)) {
      skip(name, "not for C++");
      continue;
    }
    ran++;
    const Made made(given);
    vouch::HasuraWebhook webhook(made.guard(given), given.at("resource").as_text(),
                                 given.at("roles").is_null() ? std::string() : given.at("roles").dump());
    webhook.header(given.at("header").as_text());
    std::vector<std::pair<std::string, std::string>> headers;
    for (const Json& line : given.at("headers").as_list()) {
      headers.emplace_back(line.as_list().at(0).as_text(), line.as_list().at(1).as_text());
    }
    const vouch::HasuraResponse got = webhook.authenticate(headers);
    const Json& want = given.at("expect");
    check(got.allowed == want.at("allowed").as_boolean() && got.status == given.at("status").as_number(),
          name + ": allowed and status, got: " + got.body);
    check(canonical(got.body) == canonical(given.at("body").dump()), name + ": body, got: " + got.body);
    check(made.log == want.at("log").as_text(), name + ": log, got: " + made.log);
    check(canonical(made.host->replay.dump()) == canonical(given.at("replay").dump()), name + ": what is marked");
  }
  check(ran > 70, "the other calls ran: " + std::to_string(ran));
}

static std::string decoded(const std::string& base64) {
  static const std::string letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  unsigned bits = 0, held = 0;
  for (const char c : base64) {
    const size_t at = letters.find(c);
    if (at == std::string::npos) continue;
    held = held << 6 | static_cast<unsigned>(at);
    if ((bits += 6) >= 8) out += static_cast<char>(held >> (bits -= 8) & 0xff);
  }
  return out;
}

static void test_registry_vector(const Json& vector) {
  policy_script = guard_script = nullptr;
  const auto at = [](const std::string& now) {
    std::tm utc{};
    const char* rest = strptime(now.c_str(), "%Y-%m-%dT%H:%M:%S", &utc);
    if (rest == nullptr) std::abort();
    const std::chrono::duration<double> fraction(*rest == '.' ? std::atof(rest) : 0);
    const auto when = std::chrono::system_clock::from_time_t(timegm(&utc)) +
                      std::chrono::duration_cast<std::chrono::system_clock::duration>(fraction);
    return [when] { return when; };
  };
  // The yes, no, or "nobody knows" (null) of one question.
  const auto said = [](const vouch::RevocationRegistry& registry, const std::string& did) -> std::string {
    try {
      return registry.is_revoked(did) ? "true" : "false";
    } catch (const vouch::VouchError&) {
      return "null";
    } catch (const std::runtime_error&) {
      return "null";
    }
  };
  for (const Json& given : vector.at("lists").as_list()) {
    const std::string name = "list: " + given.at("name").as_text();
    if (!for_cpp(given)) {
      skip(name, "not for C++");
      continue;
    }
    const vouch::RevocationRegistry registry(
        [&](const std::string&) -> std::pair<int, std::string> {
          const std::string how = given.at("fetched").as_text();
          if (how == "failed") throw std::runtime_error("no answer");
          if (how == "notFound") return {404, ""};
          const Json& list = given.at("list");
          if (const Json* b64 = list.find("b64")) {
            return {200, decoded(b64->as_text())};
          }
          std::string text = list.at("text").as_text();
          if (const Json* pad = list.find("padTo")) {
            text.resize(static_cast<size_t>(pad->as_number()), ' ');
          }
          return {200, text};
        },
        at(given.at("now").as_text()));
    const std::string got = said(registry, given.at("did").as_text());
    check(got == given.at("revoked").dump(), name + ", got: " + got);
  }
  // Your own store, then the domain: each question answered as the case says.
  struct Said : vouch::RevocationStore {
    const Json& says;
    std::vector<std::string>& asked;
    Said(const Json& says, std::vector<std::string>& asked) : says(says), asked(asked) {}
    bool is_revoked(const std::string&) override {
      asked.push_back("own");
      if (says.dump() != "true" && says.dump() != "false") throw std::runtime_error("no answer");
      return says.as_boolean();
    }
    void revoke(const std::string&, std::optional<int64_t>) override {}
    void reinstate(const std::string&) override {}
  };
  for (const Json& given : vector.at("together").as_list()) {
    const Json& domain = given.at("domain");
    const std::string did = "did:web:agent.example";
    std::vector<std::string> asked;
    const vouch::RevocationRegistry registry(
        [&](const std::string&) -> std::pair<int, std::string> {
          asked.push_back("domain");
          if (domain.dump() == "false") return {404, ""};
          if (domain.dump() != "true") throw std::runtime_error("no answer");
          return {200, "{\"revocations\":[{\"did\":\"" + did +
                           "\",\"revoked_at\":1796119200,\"reason\":\"lost\"}],\"updated_at\":1796119200}"};
        },
        nullptr, std::make_shared<Said>(given.at("own"), asked));
    const std::string got = said(registry, did);
    const std::string name = "together: " + given.at("name").as_text();
    check(got == given.at("revoked").dump(), name + ", got: " + got);
    std::vector<std::string> wanted;
    for (const Json& each : given.at("asked").as_list()) wanted.push_back(each.as_text());
    check(asked == wanted, name + ": who is asked");
  }
}

static bool same_json(const Json& a, const Json& b) {
  const auto holds_more = [](const Json& value) { return value.is_object() || value.is_list(); };
  if (!holds_more(a) || !holds_more(b)) return a.dump() == b.dump();
  try {
    if (a.names().size() != b.names().size()) return false;
    for (const std::string& name : a.names()) {
      if (b.find(name) == nullptr || !same_json(a.at(name), b.at(name))) return false;
    }
    return true;
  } catch (const vouch::JsonError&) {
  }
  if (a.as_list().size() != b.as_list().size()) return false;
  for (size_t i = 0; i < a.as_list().size(); i++) {
    if (!same_json(a.as_list()[i], b.as_list()[i])) return false;
  }
  return true;
}

// The spans of signing, checking a credential and checking a live pass.
static void test_telemetry_vector(const Json& vector) {
  std::vector<std::string> spans;
  vouch::telemetry::enable([&](const std::string& span) { spans.push_back(span); });
  int ran = 0;
  for (const Json& given : vector.at("spans").as_list()) {
    const std::string kind = given.at("kind").as_text(), name = "span: " + given.at("name").as_text();
    spans.clear();
    if (kind == "sign" || kind == "delegate") {
      const Json& intent = given.at("intent");
      const Json* credential = given.find("credential");
      const std::string text = credential != nullptr && !credential->is_null() ? credential->dump() : std::string();
      const std::string action = intent.at("action").as_text();
      const Json* to = intent.find("delegatee");
      const std::string delegatee = to != nullptr ? to->as_text() : std::string();
      vouch::detail::signed_span(given.at("did").as_text(), &action, to != nullptr ? &delegatee : nullptr,
                                 text.empty() ? nullptr : &text);
    } else if (kind == "verify") {
      Json request = Json::object();
      request.set("credential", given.at("credential"));
      request.set("now", given.at("now"));
      const Json* roots = given.find("trustedRoot");
      if (roots != nullptr && !roots->is_null()) request.set("trustedRoot", *roots);
      const Json* required = given.find("requirePostQuantum");
      if (required != nullptr) request.set("requirePostQuantum", *required);
      const std::string answer = vouch::verify_decision(request.dump());
      const Json said = Json::parse(answer);
      std::string decision = answer;
      if (!said.at("valid").as_boolean()) {
        Json refused = Json::object();
        refused.set("valid", Json::parse("false"));
        refused.set("reason", said.at("reason"));
        decision = refused.dump();
      }
      vouch::detail::verified_span(decision, given.at("credential").as_text());
    } else if (kind == "live_pass.verify") {
      Json request = Json::object();
      request.set("livePass", given.at("livePass"));
      request.set("vitals", given.at("vitalsKey"));
      request.set("now", given.at("now"));
      request.set("clockSkewSeconds", Json::integer(30));
      // The vector's passes carry the Ed25519 signature alone.
      request.set("requirePostQuantum", Json::parse("false"));
      vouch::verify_live_pass(request.dump());
    } else {
      continue;  // guard spans are checked through the guard
    }
    ran++;
    check(spans.size() == 1 && same_json(Json::parse(spans[0]), given.at("span")),
          name + ", got: " + (spans.empty() ? std::string("none") : spans[0]));
  }
  check(ran > 14, "the spans of the vector ran");
  spans.clear();
  const vouch::AgentIdentity agent = vouch::AgentIdentity::create();
  check(agent.verify(agent.sign("read", "files", "reports")), "a signed call");
  check(spans.size() == 2 && Json::parse(spans[0]).at("name").as_text() == "vouch.sign" &&
            Json::parse(spans[1]).at("name").as_text() == "vouch.verify",
        "sign and verify give a span each");
  // A real grant and a real live pass check give one span each.
  const vouch::AgentIdentity helper = vouch::AgentIdentity::create();
  spans.clear();
  agent.delegate(helper.did(), "read", "files", "reports");
  check(spans.size() == 1 && Json::parse(spans[0]).at("name").as_text() == "vouch.delegate", "a grant gives a span");
  for (const Json& given : vector.at("spans").as_list()) {
    if (given.at("name").as_text() != "a session") continue;
    Json request = Json::object();
    request.set("livePass", given.at("livePass"));
    request.set("vitals", given.at("vitalsKey"));
    request.set("now", given.at("now"));
    request.set("clockSkewSeconds", Json::integer(30));
    request.set("requirePostQuantum", Json::parse("false"));
    spans.clear();
    vouch::verify_live_pass(request.dump());
    check(spans.size() == 1 && Json::parse(spans[0]).at("name").as_text() == "vouch.live_pass.verify",
          "a live pass check gives a span");
  }
  spans.clear();
  vouch::telemetry::disable();
  agent.sign("read", "files", "reports");
  check(spans.empty(), "no span once they are off");
}

// What the extras must refuse.
static void test_extras() {
  policy_script = guard_script = nullptr;
  const vouch::AgentIdentity agent = vouch::AgentIdentity::create(), stranger = vouch::AgentIdentity::create();
  const vouch::Rules rules = pinning("crm", {&agent}).issuers({agent.did()}).allow("read_customer", "customers/**");
  const vouch::Call call("read_customer", "customers/7");
  const auto signed_now = [&] { return agent.sign("read_customer", "crm", "customers/7"); };

  const auto registry = std::make_shared<vouch::RevocationRegistry>();
  vouch::GuardOptions options;
  options.revocation_registry = [registry](const std::string& did) { return registry->is_revoked(did); };
  std::vector<std::string> spans;
  options.on_span = [&](const std::string& span) { spans.push_back(span); };
  const vouch::Guard gate(rules, options);
  check(gate.check(signed_now(), call).allowed(), "not revoked");
  registry->revoke(agent.did(), int64_t{4000000000});
  check(gate.check(signed_now(), call).allowed(), "revoked from a time that has not come");
  registry->revoke(agent.did());
  check(gate.check(signed_now(), call).reason() == vouch::REASON_REVOKED, "revoked");
  registry->reinstate(agent.did());
  check(gate.check(signed_now(), call).allowed(), "reinstated");
  check(spans.size() == 4 && Json::parse(spans[0]).find("attributes") != nullptr, "one span for each decision");
  vouch::GuardOptions loud;
  loud.on_span = [](const std::string&) { throw std::runtime_error("the tracer is down"); };
  check(vouch::Guard(rules, loud).check(signed_now(), call).allowed(), "a span never changes a decision");
  loud.revocation_registry = [](const std::string&) -> bool { throw std::runtime_error("down"); };
  check(vouch::Guard(rules, loud).check(signed_now(), call).reason() == vouch::REASON_STATUS_UNAVAILABLE,
        "not knowing is not a no");

  // The amount is asked only when all else passed.
  const vouch::Guard plain(rules);
  int asked = 0;
  const auto amount = [&]() -> std::optional<double> { return asked++, std::nullopt; };
  check(!plain.check_with_amount("", call, amount) && asked == 0, "a refused call asks for nothing");
  check(plain.check_with_amount(signed_now(), call, amount).reason() == vouch::REASON_MISMATCH && asked == 1,
        "no amount is no");
  check(!plain.check_with_amount(signed_now(), call, [] { return std::optional<double>(std::nan("")); }), "NaN");
  check(!plain.check_with_amount(signed_now(), call, nullptr), "no function for the amount");

  // Cards: tampered, from a stranger, not a card.
  check(!plain.check_agent_card("{}") && !plain.check_agent_card("not json") && !plain.check_agent_card(""),
        "no card");

  // OpenAI and Hasura: replay, tamper, wrong key, two headers, malformed.
  const std::string tool = "{\"function\":{\"name\":\"read_customer\",\"arguments\":\"{\\\"id\\\":7}\"}}";
  const std::string one = agent.sign("read_customer", "crm", "customers/7");
  check(plain.check_openai_tool_call(tool, one, "customers/{id}").allowed(), "an openai call");
  check(plain.check_openai_tool_call(tool, one, "customers/{id}").reason() == vouch::REASON_ALREADY_USED, "replayed");
  check(!plain.check_openai_tool_call("[", signed_now()) && !plain.check_openai_tool_call("\"x\"", signed_now()),
        "not a tool call");
  check(!plain.check_openai_tool_call(tool, stranger.sign("read_customer", "crm", "customers/7"), "customers/{id}"),
        "another key");

  const vouch::Rules graph = pinning("crm", {&agent}).issuers({agent.did()}).allow("hasura.request", "graphql/orders");
  const vouch::HasuraWebhook webhook(vouch::Guard(graph), "graphql/orders");
  const std::string good = agent.sign("hasura.request", "crm", "graphql/orders");
  std::string changed = good;
  replace(changed, "graphql/orders", "graphql/others");
  check(webhook.authenticate({{"Vouch-Credential", changed}}).status == 401, "changed after it was signed");
  check(!webhook.authenticate({{"Vouch-Credential", good}, {"vouch-credential", good}}).allowed, "two headers");
  check(!webhook.authenticate({{"Vouch-Credential", "\xff"}}).allowed, "a header that is not UTF-8");
  check(webhook.authenticate({{"Vouch-Credential", good}}).status == 200, "a good one");
  check(webhook.authenticate({{"Vouch-Credential", good}}).status == 401, "the same one again");
  check(!thrown<vouch::PolicyError>([&] { vouch::HasuraWebhook w(vouch::Guard(graph), ""); }).empty(), "no resource");
  check(!thrown<vouch::VouchError>([&] { vouch::HasuraWebhook w(vouch::Guard(graph), "r", "{\"admins\":1}"); }).empty(),
        "roles that cannot be read");

  // Authority epochs: who may say one, and it never goes down.
  const auto key = [] {
    char* err = nullptr;
    const std::string made = vouch::detail::take(vouch_generate_ed25519(&err), err);
    return Json::parse(made);
  };
  const Json authority = key(), other = key();
  // These states are about epochs: they carry one signature.
  vouch::AuthorityEpochs epochs("[\"" + authority.at("did_key").as_text() + "\"]", false);
  const auto state = [&](const Json& by, int epoch) {
    const std::string did = by.at("did_key").as_text();
    const std::string now = vouch::detail::iso_now();
    Json request = Json::object();
    request.set("issuerDid", Json::text(did));
    request.set("seed", by.at("seed_b64"));
    request.set("postQuantum", Json::boolean(false));
    request.set("verificationMethod", Json::text(vouch::detail::signer_method(did)));
    request.set("created", Json::text(now));
    request.set("credentialId", Json::text("urn:uuid:state-" + std::to_string(epoch)));
    request.set("authorityEpoch", Json::integer(epoch));
    request.set("status", Json::text("active"));
    request.set("subjectDid", Json::text(stranger.did()));
    request.set("validFrom", Json::text(now));
    request.set("validUntil", Json::text(vouch::detail::iso_now(3600)));
    char* err = nullptr;
    return vouch::detail::take(vouch_sign_authority_state(request.dump().c_str(), &err), err);
  };
  check(!epochs.epoch(stranger.did()).has_value(), "none yet");
  const std::string three = state(authority, 3);
  check(epochs.publish(three) == 3 && epochs.publish(state(authority, 2)) == 3, "it never goes down");
  check(!thrown<vouch::VouchError>([&] { epochs.publish(state(other, 9)); }).empty(), "not a trusted authority");
  std::string forged = three;
  replace(forged, "\"authorityEpoch\":3", "\"authorityEpoch\":9");
  check(forged != three && !thrown<vouch::VouchError>([&] { epochs.publish(forged); }).empty(), "changed");
  check(!thrown<vouch::VouchError>([&] { epochs.publish("{"); }).empty() && epochs.epoch(stranger.did()) == 3,
        "not JSON");
  for (const char* none : {"[]", "{}", "7", "x"}) {
    check(!thrown<vouch::VouchError>([&] { vouch::AuthorityEpochs e(none); }).empty(), "nobody trusted");
  }

  // Workspaces: a caller with no binding, and a file that cannot be used.
  vouch::GuardOptions bound;
  bound.spiffe = vouch::SpiffeBindings::from_file("/nonexistent/bindings.json");
  vouch::Call peer = call;
  peer.peer_spiffe_id = "spiffe://example.org/agent";
  check(vouch::Guard(rules, bound).check(signed_now(), peer).reason() == vouch::REASON_UNTRUSTED_ISSUER,
        "no binding for this workload");
  check(!plain.check(signed_now(), peer), "a guard that cannot check the workload refuses");
}

int main(int argc, char** argv) {
  // By default the vectors are found from where this program is, so it runs
  // from any folder (the memory build runs from the top of the repository).
  const std::string vectors =
      argc > 1 ? argv[1] : (fs::absolute(argv[0]).parent_path() / "../../../test-vectors").lexically_normal().string();
  unsetenv("VOUCH_POLICY");
  unsetenv("VOUCH_REPLAY_STORE");
  test_json();
  test_answers();
  test_rounds();
  test_versions();
  test_kept_lists();
  test_requests();
  test_slow_store();
  test_log();
  test_run();
  test_tool_call();
  test_start();
  test_rules();
  test_store();
  test_threads();
  test_files();
  test_revoked_list();

  Json vector, steps;
  const std::string folder = vectors + "/guard-decision/";
  const bool have = load_vector(folder + "vector.json", vector) && load_vector(folder + "steps.json", steps);
  if (have) {
    test_steps(vector, steps);
  } else {
    skip("the rounds of guard-decision", "the vectors are not in " + folder);
  }

  Json store;
  if (load_vector(vectors + "/replay-store/cases.json", store)) {
    test_store_vector(store);
  } else {
    skip("the replay store vectors", "they are not in " + vectors);
  }

  // Does this library have the guard yet?
  policy_script = guard_script = nullptr;
  const std::string missing = thrown<vouch::VouchError>([] {
    char* err = nullptr;
    vouch::detail::take(vouch_guard_rules("{\"fn\":\"reasons\"}", &err), err);
  });
  if (!missing.empty()) {
    skip("the real guard", missing);
    check(!thrown<vouch::VouchError>([] { vouch::Policy::from_json("{\"version\":1}"); }).empty(), "no policy is read");
    const auto gate = guard_with(core_saying(mark()));
    guard_script = nullptr;  // from here on, the library itself is asked
    check(unusable(ask(gate)) && unusable(gate.check_tool_call("{\"name\":\"a\"}")), "every call is refused");
  } else {
    test_real_guard();
    if (have) {
      test_decisions(vector);
    } else {
      skip("the decisions of guard-decision", "the vectors are not in " + folder);
    }
    test_extras();
    Json spans_vector;
    if (load_vector(vectors + "/telemetry-span/vector.json", spans_vector)) {
      test_telemetry_vector(spans_vector);
    } else {
      check(false, "the telemetry vector is read from " + vectors);
    }
    Json late, late_steps, cards, others, lists;
    check(load_vector(vectors + "/guard-late/vector.json", late) &&
              load_vector(vectors + "/guard-late/steps.json", late_steps) &&
              load_vector(vectors + "/agent-card/vector.json", cards) &&
              load_vector(vectors + "/other-calls/vector.json", others) &&
              load_vector(vectors + "/did-registry/vector.json", lists),
          "the vectors of the extras are there");
    if (failures == 0 || !lists.is_null()) {
      test_steps(late, late_steps);
      test_decisions(late);
      test_decisions(cards);
      test_unreadable_cards(cards);
      test_signed_cards(cards);
      test_other_calls(others);
      test_registry_vector(lists);
    }
    Json tools, effective;
    if (load_vector(vectors + "/resource-template/tool-call.json", tools)) {
      test_tool_calls(tools);
    } else {
      skip("the tool call vectors", "they are not in " + vectors);
    }
    if (load_vector(vectors + "/policy-rules/effective.json", effective)) {
      test_effective(effective);
    } else {
      skip("the vectors of a policy with its defaults", "they are not in " + vectors);
    }
  }

  std::printf("guard: %d passed, %d failed, %d skipped\n", passed, failures, skipped);
  return failures == 0 ? 0 : 1;
}
