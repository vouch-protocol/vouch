// Safe fetch and the sidecar client against the shared vectors:
// test-vectors/safe-fetch, sidecar-client and sidecar-token-hosts. The vectors
// run over a transport in memory. The last checks use the system's TCP on
// this machine only.
//   LD_LIBRARY_PATH=../lib ./test_fetch [the test-vectors folder]
#include <sys/stat.h>

#include <array>
#include <cstdlib>
#include <fstream>
#include <iostream>

#include "vouch_fetch.hpp"
#include "vouch_guard.hpp"
#include "vouch_job.hpp"
#include "vouch_sidecar.hpp"

using vouch::Connection;
using vouch::Network;
using vouch::detail::Json;

namespace {

int failures = 0;
std::string folder = "../../../test-vectors";

void check(bool ok, const std::string& what) {
  if (!ok) {
    std::cerr << "FAIL " << what << "\n";
    failures++;
  }
}

Json read_vectors(const std::string& path) {
  std::ifstream file(folder + "/" + path, std::ios::binary);
  if (!file) {
    std::cerr << "cannot read " << folder << "/" << path << "\n";
    std::exit(1);
  }
  std::stringstream text;
  text << file.rdbuf();
  return Json::parse(text.str());
}

bool given(const Json& value, const std::string& name) {
  const Json* found = value.find(name);
  return found != nullptr && !found->is_null();
}
bool flag(const Json& value, const std::string& name) {
  return given(value, name) && value.at(name).as_boolean();
}
std::string text_of(const Json& value, const std::string& name) {
  return given(value, name) ? value.at(name).as_text() : std::string();
}
std::string unb64(const Json& value) { return vouch::detail::net_base64_decode(value.as_text()); }

// SHA-256 in hex, for the large bodies, which the vectors name by their hash.
std::string sha256(const std::string& data) {
  static const std::uint32_t k[64] = {
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
  std::array<std::uint32_t, 8> h = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
  const auto turn = [](std::uint32_t x, int n) { return (x >> n) | (x << (32 - n)); };
  std::string all = data;
  all.push_back('\x80');
  while (all.size() % 64 != 56) all.push_back('\0');
  const std::uint64_t bits = static_cast<std::uint64_t>(data.size()) * 8;
  for (int shift = 56; shift >= 0; shift -= 8) all.push_back(static_cast<char>((bits >> shift) & 0xff));
  for (std::size_t block = 0; block < all.size(); block += 64) {
    std::uint32_t w[64];
    for (int i = 0; i < 16; i++) {
      std::uint32_t word = 0;
      for (int n = 0; n < 4; n++) word = (word << 8) | static_cast<unsigned char>(all[block + 4 * i + n]);
      w[i] = word;
    }
    for (int i = 16; i < 64; i++) {
      w[i] = w[i - 16] + (turn(w[i - 15], 7) ^ turn(w[i - 15], 18) ^ (w[i - 15] >> 3)) + w[i - 7] +
             (turn(w[i - 2], 17) ^ turn(w[i - 2], 19) ^ (w[i - 2] >> 10));
    }
    std::array<std::uint32_t, 8> v = h;
    for (int i = 0; i < 64; i++) {
      const std::uint32_t one = v[7] + (turn(v[4], 6) ^ turn(v[4], 11) ^ turn(v[4], 25)) +
                                ((v[4] & v[5]) ^ (~v[4] & v[6])) + k[i] + w[i];
      const std::uint32_t two = (turn(v[0], 2) ^ turn(v[0], 13) ^ turn(v[0], 22)) +
                                ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
      v = {one + two, v[0], v[1], v[2], v[3] + one, v[4], v[5], v[6]};
    }
    for (int i = 0; i < 8; i++) h[i] += v[i];
  }
  std::ostringstream out;
  for (const std::uint32_t word : h) out << std::hex << std::setw(8) << std::setfill('0') << word;
  return out.str();
}

// What went over the transport, and what comes back.
struct Seen {
  std::string reply;
  std::vector<std::string> requests;
  std::vector<std::pair<std::string, std::uint16_t>> dialed;
  std::vector<std::string> secured;
};

// A server in memory that stands for every address. "TLS" hands the same
// connection back.
class Fake : public Connection {
 public:
  explicit Fake(std::shared_ptr<Seen> seen) : seen_(std::move(seen)) {}
  std::size_t read(char* into, std::size_t size) override {
    if (!kept_) seen_->requests.push_back(sent_);
    kept_ = true;
    const std::size_t n = std::min(size, seen_->reply.size() - at_);
    std::memcpy(into, seen_->reply.data() + at_, n);
    at_ += n;
    return n;
  }
  void write(const char* bytes, std::size_t size) override { sent_.append(bytes, size); }

 private:
  std::shared_ptr<Seen> seen_;
  std::string sent_;
  std::size_t at_ = 0;
  bool kept_ = false;
};

struct Wire {
  std::shared_ptr<Seen> seen = std::make_shared<Seen>();

  void reply(const std::string& with) {
    *seen = Seen();
    seen->reply = with;
  }

  Network network(const std::vector<std::string>& found) const {
    Network out;
    out.resolve = [found](const std::string& host, std::uint16_t) {
      if (host.find('%') != std::string::npos) throw std::runtime_error("no such name");
      return found;
    };
    out.connect = [seen = seen](const std::string& ip, std::uint16_t port, std::chrono::milliseconds) {
      seen->dialed.emplace_back(ip, port);
      return std::shared_ptr<Connection>(std::make_shared<Fake>(seen));
    };
    out.tls = [seen = seen](std::shared_ptr<Connection> tcp, const std::string& host) {
      seen->secured.push_back(host);
      return tcp;
    };
    return out;
  }
};

std::string ok(const std::string& body) {
  return "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
}

struct Got {
  bool ok;
  std::string text;  // the answer, or why there is none
};

template <typename F>
Got attempt(F run) {
  try {
    return {true, run()};
  } catch (const vouch::SidecarError& e) {
    return {false, e.reason};
  } catch (const vouch::VouchError& e) {
    return {false, e.what()};
  }
}

Got fetch(const std::string& kind, const std::string& at, const std::vector<std::string>& hosts,
          const Network& network) {
  return attempt([&] {
    if (kind == "document") return vouch::safe_fetch_did_document(at, hosts, network);
    if (kind == "log") return vouch::safe_fetch_did_log(at, hosts, network);
    return vouch::safe_fetch_json(at, network);
  });
}

std::string address_of(const std::string& kind) {
  if (kind == "document") return "did:web:example.com";
  if (kind == "log") return "did:webvh:QmUy89VrfryQ254CeHZzQfmcKqByPoKNGqYykP3SeXuegQ:example.com";
  return "https://example.com/status/1";
}

std::string parts(const Json& one) {
  std::string out;
  for (const Json& part : one.at("parts").as_list()) {
    const int count = given(part, "count") ? static_cast<int>(part.at("count").as_number()) : 1;
    const std::string bytes = unb64(part.at("b64"));
    for (int i = 0; i < count; i++) out += bytes;
  }
  return out;
}

bool same_text(const std::string& text, const Json& expect, const std::string& prefix) {
  if (given(expect, prefix)) return text == expect.at(prefix).as_text();
  if (given(expect, prefix + "B64")) return text == unb64(expect.at(prefix + "B64"));
  return given(expect, prefix + "Sha256") && sha256(text) == expect.at(prefix + "Sha256").as_text();
}

void urls() {
  Wire wire;
  const Json file = read_vectors("safe-fetch/urls.json");
  const std::string looked_up = file.at("lookedUp").as_text();
  int ran = 0;
  for (const Json& one : file.at("cases").as_list()) {
    const std::string name = one.at("name").as_text(), kind = one.at("kind").as_text();
    const Json& expect = one.at("expect");
    // The status list's host list is a verifier setting, not part of this call.
    if (kind == "statusList" && given(one, "hosts")) continue;
    const std::string at = given(one, "did") ? text_of(one, "did") : text_of(one, "url");
    std::vector<std::string> hosts;
    if (given(one, "hosts")) {
      for (const Json& host : one.at("hosts").as_list()) hosts.push_back(host.as_text());
    }
    wire.reply(ok("{}"));
    const Got got = fetch(kind, at, hosts, wire.network({looked_up}));
    ran++;
    if (given(expect, "refusal")) {
      check(!got.ok, name + ": not refused");
      check(wire.seen->dialed.empty(), name + ": connected");
      if (!flag(one, "freeWords") && text_of(expect, "stage") != "lookup") {
        check(got.text == expect.at("refusal").as_text(), name + ": said " + got.text);
      }
      continue;
    }
    if (flag(one, "mayRefuse") && !got.ok) continue;
    check(got.ok && got.text == "{}", name + ": " + got.text);
    if (wire.seen->requests.empty()) continue;
    check(wire.seen->requests[0] == expect.at("request").as_text(), name + ": the request");
    check(wire.seen->dialed[0].second == expect.at("port").as_number(), name + ": the port");
    check(!wire.seen->secured.empty() && wire.seen->secured[0] == expect.at("host").as_text(),
          name + ": the host TLS checks");
  }
  std::cout << "safe-fetch/urls.json: " << ran << " cases\n";
}

void addresses() {
  Wire wire;
  int ran = 0;
  const Json file = read_vectors("safe-fetch/addresses.json");
  for (const Json& one : file.at("cases").as_list()) {
    const std::string name = one.at("name").as_text();
    std::vector<std::string> ips;
    for (const Json& ip : one.at("ips").as_list()) {
      if (ip.is_text()) ips.push_back(ip.as_text());  // a look-up gives only text
    }
    wire.reply(ok("{}"));
    const Got got = fetch("statusList", "https://status.example/list", {}, wire.network(ips));
    const bool allowed = flag(one.at("expect"), "allowed");
    if (!(flag(one, "mayRefuse") && !got.ok)) check(got.ok == allowed, name + ": " + got.text);
    check(wire.seen->dialed.empty() == !got.ok, name + ": connected");
    ran++;
  }
  std::cout << "safe-fetch/addresses.json: " << ran << " cases\n";
}

void answers() {
  Wire wire;
  const Json file = read_vectors("safe-fetch/answers.json");
  const Network network = wire.network({"93.184.215.14"});
  int ran = 0, bodies = 0;
  for (const Json& one : file.at("answers").as_list()) {
    const std::string name = one.at("name").as_text(), kind = one.at("kind").as_text();
    const Json& expect = one.at("expect");
    wire.reply(parts(one));
    const Got got = fetch(kind, address_of(kind), {}, network);
    if (given(expect, "refusal")) {
      check(!got.ok && got.text == expect.at("refusal").as_text(), name + ": " + got.text);
    } else if (expect.at("status").as_number() != 200) {
      check(!got.ok, name + ": not refused");
    } else if (got.ok) {
      check(same_text(got.text, expect, "body"), name + ": the body");
    } else {
      // The body has rules of its own: see `bodies`.
      check(kind != "log", name + ": " + got.text);
    }
    ran++;
  }
  for (const Json& one : file.at("bodies").as_list()) {
    const std::string name = one.at("name").as_text(), kind = one.at("kind").as_text();
    const Json& expect = one.at("expect");
    wire.reply(ok(parts(one)));
    const Got got = fetch(kind, address_of(kind), {}, network);
    if (given(expect, "refusal")) {
      check(flag(one, "mayRefuse") || (!got.ok && got.text == expect.at("refusal").as_text()),
            name + ": " + got.text);
    } else if (got.ok) {
      check(same_text(got.text, expect, "text"), name + ": the text");
    } else {
      check(flag(one, "mayRefuse"), name + ": " + got.text);
    }
    bodies++;
  }
  std::cout << "safe-fetch/answers.json: " << ran << " answers, " << bodies << " bodies\n";
}

// A server that answers with no document or log did answer: a guard refuses
// the agent, also with both of its keys pinned. An error page is a fetch that
// failed, and then the pins count.
void guard_answers() {
  Wire wire;
  const Network network = wire.network({"93.184.215.14"});
  const Json file = read_vectors("delegatee-keys/vector.json");
  const std::array<std::pair<std::string, std::string>, 2> cases = {{
      {"a-did-document-that-is-not-json-and-both-pins", "<html></html>"},
      {"a-did-log-that-is-an-empty-body-and-both-pins", "\xff"},
  }};
  int ran = 0;
  for (const auto& [name, unusable] : cases) {
    for (const Json& c : file.at("guards").as_list()) {
      if (c.at("name").as_text() != name) continue;
      for (const bool down : {false, true}) {
        wire.reply(down ? "HTTP/1.1 500 Down\r\nContent-Length: 0\r\n\r\n" : ok(unusable));
        Json policy = c.at("policy");
        policy.set("audit", Json::boolean(false));
        vouch::GuardOptions options;
        options.replay_store = std::make_shared<vouch::MemoryReplayStore>();
        options.log = [](const std::string&) {};
        options.job_store = std::make_shared<vouch::job::MemoryJobStore>(c.at("storeId").as_text());
        const auto at = vouch::parse_protocol_time(c.at("now").as_text()).epoch_seconds;
        options.clock = [at] { return std::chrono::system_clock::from_time_t(static_cast<std::time_t>(at)); };
        options.fetch_document = [&](const std::string& did) { return vouch::safe_fetch_did_document(did, {}, network); };
        options.fetch_did_log = [&](const std::string& did) { return vouch::safe_fetch_did_log(did, {}, network); };
        const vouch::Guard guard(vouch::Policy::from_json(policy.dump()), options);
        Json request = Json::object();
        for (const char* member : {"action", "arguments", "credential"}) request.set(member, c.at(member));
        check(guard.check_call(request.dump()).allowed() == down, name + (down ? ", a failed fetch" : ", an unusable answer"));
        ran++;
      }
    }
  }
  check(ran == 4, "both guard cases are in the vector");
}

// Head byte for byte; the body as the same JSON, since each SDK writes the
// members in the order Python's client does.
bool same_json(const Json& a, const Json& b) {
  const std::string x = a.dump(), y = b.dump();
  if (x == y) return true;
  if (x[0] == '{' && y[0] == '{') {
    if (a.names().size() != b.names().size()) return false;
    for (const std::string& name : a.names()) {
      const Json* other = b.find(name);
      if (other == nullptr || !same_json(a.at(name), *other)) return false;
    }
    return true;
  }
  return false;
}

void same_request(const std::string& sent, const std::string& expected, const std::string& name) {
  for (const char c : sent) check(static_cast<unsigned char>(c) < 0x80, name + ": not ASCII");
  const std::size_t a = sent.find("\r\n\r\n"), b = expected.find("\r\n\r\n");
  if (a == std::string::npos || b == std::string::npos) return check(false, name + ": no head");
  check(sent.substr(0, a) == expected.substr(0, b), name + ": the head");
  const std::string x = sent.substr(a + 4), y = expected.substr(b + 4);
  check(x.empty() == y.empty() && (x.empty() || same_json(Json::parse(x), Json::parse(y))),
        name + ": the body");
}

std::string home;

void save_token(const std::string& token) {
  ::mkdir((home + "/.vouch").c_str(), 0700);
  ::chmod((home + "/.vouch").c_str(), 0700);
  const std::string path = home + "/.vouch/sidecar-token";
  std::ofstream(path) << token << "\n";
  ::chmod(path.c_str(), 0600);
}
void drop_token() { std::remove((home + "/.vouch/sidecar-token").c_str()); }

void sidecar_vectors() {
  Wire wire;
  const Json file = read_vectors("sidecar-client/requests.json");
  const std::string answer = unb64(file.at("answer"));
  int ran = 0, skipped = 0;
  for (const Json& one : file.at("cases").as_list()) {
    const std::string name = one.at("name").as_text(), path = one.at("path").as_text();
    const Json& expect = one.at("expect");
    const Json& body = one.at("body");
    // A request with no intent cannot be made through this API.
    if ((path == "/sign" || path == "/sign/hybrid") && !given(body, "intent")) {
      skipped++;
      continue;
    }
    const bool saved = flag(one, "tokenSaved");
    if (saved) save_token(one.at("token").as_text());
    wire.reply(answer);
    vouch::SidecarClient client;
    client.url(one.at("url").as_text()).network(wire.network({"8.8.8.8", "10.0.0.5"}));
    if (!saved) client.token(text_of(one, "token"));
    drop_token();
    const Got got = attempt([&] {
      if (path == "/health") return client.health();
      if (path == "/did") return client.did();
      if (path == "/pubkey") return client.public_keys();
      if (path == "/sign/content") return client.sign_content(body.at("content").as_text());
      vouch::SidecarSignOptions options;
      if (given(body, "validSeconds")) options.valid_seconds = static_cast<std::int64_t>(body.at("validSeconds").as_number());
      if (given(body, "parentCredential")) options.parent_credential = body.at("parentCredential").dump();
      if (given(body, "reputationScore")) options.reputation_score = static_cast<std::int64_t>(body.at("reputationScore").as_number());
      if (given(body, "credentialStatus")) options.credential_status = body.at("credentialStatus").dump();
      options.post_quantum = path == "/sign/hybrid";
      return client.sign_with(body.at("intent").dump(), options);
    });
    ran++;
    if (given(expect, "refusal")) {
      check(!got.ok && got.text == expect.at("refusal").as_text(), name + ": " + got.text);
      check(wire.seen->dialed.empty(), name + ": connected");
      continue;
    }
    if (flag(one, "mayRefuse") && !got.ok) continue;
    check(got.ok, name + ": " + got.text);
    if (wire.seen->requests.empty()) continue;
    same_request(wire.seen->requests[0], unb64(expect.at("bytesB64")), name);
    check(wire.seen->dialed[0].second == expect.at("port").as_number(), name + ": the port");
    check(!wire.seen->secured.empty() == flag(expect, "tls"), name + ": TLS");
    if (flag(expect, "privateOnly")) check(wire.seen->dialed[0].first == "10.0.0.5", name + ": not nearby");
  }
  std::cout << "sidecar-client/requests.json: " << ran << " cases, " << skipped
            << " with no intent left out\n";
}

void token_hosts() {
  Wire wire;
  const std::string answer = unb64(read_vectors("sidecar-client/requests.json").at("answer"));
  const Json file = read_vectors("sidecar-token-hosts/vector.json");
  int ran = 0;
  for (const Json& one : file.at("cases").as_list()) {
    const std::string url = one.at("url").as_text();
    std::string secure = url;
    if (secure.rfind("http", 0) == 0) secure.replace(0, 4, "https");
    // Whether the request that went out held the token. Nothing sent is no.
    const auto carries = [&](const std::string& at, const char* token) {
      wire.reply(answer);
      vouch::SidecarClient client;
      client.url(at).network(wire.network({"10.0.0.5"}));
      if (token != nullptr) client.token(token);
      attempt([&] { return client.health(); });
      for (const std::string& request : wire.seen->requests) {
        if (request.find("Bearer t0k3n") != std::string::npos) return true;
      }
      return false;
    };
    check(carries(url, "t0k3n") == flag(one, "nearby"), url);
    // https takes a given token anywhere an address can be read.
    if (flag(one, "nearby")) check(carries(secure, "t0k3n"), secure);
    save_token("t0k3n");
    check(carries(url, nullptr) == flag(one, "thisMachine"), url + " (saved)");
    check(carries(secure, nullptr) == flag(one, "thisMachine"), secure + " (saved)");
    drop_token();
    ran++;
  }
  std::cout << "sidecar-token-hosts/vector.json: " << ran << " cases\n";
}

// What the vectors do not say: the refusals and errors of this SDK.
void errors() {
  Wire wire;
  Network no_tls = wire.network({"93.184.215.14"});
  no_tls.tls = nullptr;
  Got got = fetch("statusList", "https://example.com/status/1", {}, no_tls);
  check(!got.ok && got.text == "https needs a TLS function: give one with Network::tls", "no TLS: " + got.text);
  check(wire.seen->dialed.empty(), "no TLS: connected before refusing");
  vouch::SidecarClient secure;
  secure.url("https://127.0.0.1:8877").token("").network(no_tls);
  got = attempt([&] { return secure.health(); });
  check(!got.ok && got.text.find("https needs a TLS function") != std::string::npos, "no TLS sidecar: " + got.text);
  check(wire.seen->dialed.empty(), "no TLS sidecar: connected before refusing");

  wire.reply("HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\n\r\n{}");
  vouch::SidecarClient client;
  client.url("http://127.0.0.1:8877").token("abc").network(wire.network({}));
  try {
    client.health();
    check(false, "401: not refused");
  } catch (const vouch::SidecarError& e) {
    check(e.status == 401, "401: the status");
    check(std::string(e.what()) == "sidecar answered 401: " + e.reason, "401: what()");
  }
  client.timeout_seconds(-1);
  got = attempt([&] { return client.health(); });
  check(!got.ok && got.text == "timeout is a number of seconds, or infinity for no limit", "timeout: " + got.text);
  client.timeout_seconds(10);
  got = attempt([&] { return client.sign("{\"a\":1,\"a\":2}"); });
  check(!got.ok && got.text == "intent is not valid JSON", "intent: " + got.text);
}

// A server on 127.0.0.1 that reads one request, sends `reply`, and keeps the
// connection open for `hold`.
class Loopback {
 public:
  Loopback(const std::string& reply, std::chrono::milliseconds hold) {
    fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in where {};
    where.sin_family = AF_INET;
    where.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t size = sizeof where;
    if (fd_ < 0 || ::bind(fd_, reinterpret_cast<struct sockaddr*>(&where), size) != 0 ||
        ::listen(fd_, 1) != 0 || ::getsockname(fd_, reinterpret_cast<struct sockaddr*>(&where), &size) != 0) {
      std::cerr << "cannot listen on 127.0.0.1\n";
      std::exit(1);
    }
    port = ntohs(where.sin_port);
    thread_ = std::thread([this, reply, hold] {
      const int client = ::accept(fd_, nullptr, nullptr);
      if (client < 0) return;
      char buffer[4096];
      std::string got;
      while (got.find("\r\n\r\n") == std::string::npos) {
        const ssize_t n = ::recv(client, buffer, sizeof buffer, 0);
        if (n <= 0) break;
        got.append(buffer, static_cast<std::size_t>(n));
      }
      if (!reply.empty()) ::send(client, reply.data(), reply.size(), 0);
      std::this_thread::sleep_for(hold);
      ::close(client);
    });
  }
  ~Loopback() {
    ::shutdown(fd_, SHUT_RDWR);
    thread_.join();
    ::close(fd_);
  }
  std::string url() const { return "http://127.0.0.1:" + std::to_string(port); }
  std::uint16_t port = 0;

 private:
  int fd_ = -1;
  std::thread thread_;
};

// The system's TCP, and the deadline.
void system_network() {
  using std::chrono::milliseconds;
  {
    Loopback server(ok("{\"ok\":true}"), milliseconds(0));
    vouch::SidecarClient client;
    client.url(server.url()).token("");
    const Got got = attempt([&] { return client.health(); });
    check(got.ok && got.text == "{\"ok\":true}", "loopback: " + got.text);
  }
  // A server that says nothing, and one whose body ends only when it closes:
  // the part that came by the deadline is not the answer.
  for (const std::string& reply : {std::string(), std::string("HTTP/1.1 200 OK\r\n\r\n{}")}) {
    for (const bool own_tls : {false, true}) {
      Loopback server(reply, milliseconds(1500));
      vouch::SidecarClient client;
      Network network;
      std::string url = server.url();
      if (own_tls) {
        // A TLS function that hands the socket back, so only the watch and the
        // socket's own limit end the wait.
        url = "https://127.0.0.1:" + std::to_string(server.port);
        network.tls = [](std::shared_ptr<Connection> tcp, const std::string&) { return tcp; };
      }
      client.url(url).token("").timeout_seconds(0.3).network(network);
      const auto start = std::chrono::steady_clock::now();
      const Got got = attempt([&] { return client.health(); });
      check(!got.ok && got.text == "cannot reach the sidecar at " + url + ": it did not answer in time",
            "deadline: " + got.text);
      check(std::chrono::steady_clock::now() - start < milliseconds(1400), "deadline: took too long");
    }
  }
  // A look-up that does not end is given up on.
  Network slow;
  slow.resolve = [](const std::string&, std::uint16_t) {
    std::this_thread::sleep_for(milliseconds(800));
    return std::vector<std::string>{"10.0.0.5"};
  };
  vouch::SidecarClient client;
  client.url("http://sidecar.example:1").token("").timeout_seconds(0.2).network(slow);
  const Got got = attempt([&] { return client.health(); });
  check(!got.ok && got.text.find("it did not answer in time") != std::string::npos, "look-up: " + got.text);
  std::this_thread::sleep_for(milliseconds(900));  // let the look-up thread end

  // The system's look-up, and a public fetch of an address that is not public.
  check(!vouch::detail::system_resolve("localhost").empty(), "localhost does not resolve");
  Network system;
  system.tls = [](std::shared_ptr<Connection> tcp, const std::string&) { return tcp; };
  const Got local = fetch("statusList", "https://localhost/list", {}, system);
  check(!local.ok, "localhost was fetched");
}

}  // namespace

int main(int argc, char** argv) {
  std::cout << std::unitbuf;  // so that a crash loses no line
  if (argc > 1) folder = argv[1];
  const char* tmp = std::getenv("TMPDIR");
  std::string pattern = std::string(tmp != nullptr && *tmp != '\0' ? tmp : "/tmp") + "/vouch-test-fetch-XXXXXX";
  std::vector<char> path(pattern.begin(), pattern.end());
  path.push_back('\0');
  if (::mkdtemp(path.data()) == nullptr) {
    std::cerr << "no temporary folder\n";
    return 1;
  }
  home = path.data();
  ::setenv("HOME", home.c_str(), 1);
  ::unsetenv("VOUCH_SIDECAR_TOKEN");
  ::unsetenv("VOUCH_SIDECAR_URL");

  urls();
  addresses();
  answers();
  guard_answers();
  sidecar_vectors();
  token_hosts();
  errors();
  system_network();

  ::rmdir((home + "/.vouch").c_str());
  ::rmdir(home.c_str());
  if (failures != 0) {
    std::cerr << failures << " checks failed\n";
    return 1;
  }
  std::cout << "test_fetch: all checks passed\n";
  return 0;
}
