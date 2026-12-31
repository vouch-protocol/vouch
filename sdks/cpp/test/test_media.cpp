// The media, transport and tool vectors (mt-vec1, mt-vec2), and the functions.
#include <cassert>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <sstream>

#include "vouch_media.hpp"
#include "vouch_trust.hpp"

using vouch::Json;
namespace media = vouch::media;
namespace transport = vouch::transport;
namespace tools = vouch::tools;

#define CHECK(x)                                                              \
  do {                                                                        \
    if (!(x)) {                                                               \
      std::cerr << "FAILED line " << __LINE__ << ": " #x << std::endl;         \
      std::exit(1);                                                           \
    }                                                                         \
  } while (0)

template <class F>
bool throws(F run) {
  try {
    run();
  } catch (const std::exception&) {
    return true;
  }
  return false;
}

static std::vector<uint8_t> test_sound(int samples) {
  std::vector<uint8_t> out;
  for (int i = 0; i < samples; i++) {
    const auto value = static_cast<uint16_t>(static_cast<int16_t>((i * 7919LL) % 20001 - 10000));
    out.push_back(value & 0xff);
    out.push_back(value >> 8);
  }
  return out;
}

// JSON equality that does not care about the order of members or how a number
// is written.
static bool same(const Json& a, const Json& b) {
  const std::string x = a.dump(), y = b.dump();
  if (x.empty() || y.empty()) return x == y;
  if (x[0] != y[0]) return x == y;
  if (x[0] == '{') {
    if (a.names().size() != b.names().size()) return false;
    for (const auto& name : a.names()) {
      if (!b.find(name) || !same(a.at(name), b.at(name))) return false;
    }
    return true;
  }
  if (x[0] == '[') {
    if (a.as_list().size() != b.as_list().size()) return false;
    for (size_t i = 0; i < a.as_list().size(); i++) {
      if (!same(a.as_list()[i], b.as_list()[i])) return false;
    }
    return true;
  }
  return x == y;
}

static std::vector<uint8_t> unb64(const std::string& text) {
  const std::string table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::vector<uint8_t> out;
  int bits = 0, value = 0;
  for (char c : text) {
    const auto at = table.find(c);
    if (at == std::string::npos) continue;
    value = ((value << 6) | static_cast<int>(at)) & 0xffffff;
    bits += 6;
    if (bits >= 8) out.push_back((value >> (bits -= 8)) & 0xff);
  }
  return out;
}

// The vectors hold records with one signature.
static Json one_signature(Json request) {
  const Json* found = request.find("fn");
  const std::string fn = found == nullptr ? "" : found->as_text();
  const auto in = [&](std::initializer_list<const char*> names) {
    for (const char* name : names) {
      if (fn == name) return true;
    }
    return false;
  };
  if (in({"attributionBlame", "attributionVerify", "provenanceVerify", "recordStep", "replayCheck", "toolCheck",
          "integrationBlock", "integrationVerify"}) &&
      request.find("requirePostQuantum") == nullptr) {
    request.set("requirePostQuantum", Json::boolean(false));
  }
  if (in({"attributionFinalize", "attributionRecord", "integrationAnswer", "provenanceSign", "recordFinish",
          "recordSign", "toolSign"}) &&
      request.find("postQuantum") == nullptr) {
    request.set("postQuantum", Json::boolean(false));
  }
  return request;
}

static void vectors() {
  int count = 0;
  for (const char* name : {"media/mt-vec1", "transport/mt-vec2"}) {
    std::ifstream file(std::string("../../../test-vectors/") + name + ".json");
    CHECK(file.good());
    std::stringstream text;
    text << file.rdbuf();
    const Json vector = Json::parse(text.str());
    for (const Json& c : vector.at("cases").as_list()) {
      count++;
      const std::string rules = c.at("rules").as_text(), title = c.at("name").as_text();
      const Json request = one_signature(c.at("request"));
      std::vector<uint8_t> data;
      auto run = [&]() {
        if (rules == "media") return vouch::detail::rule(vouch_media_rules, request);
        if (rules == "transport") return vouch::detail::rule(vouch_transport_rules, request);
        if (rules == "tool") return vouch::detail::rule(vouch_tool_rules, request);
        if (const Json* b = c.find("dataB64")) {
          data = unb64(b->as_text());
        } else {
          data = test_sound(static_cast<int>(c.at("sound").as_number()));
        }
        return vouch::detail::rule_bytes(request, data);
      };
      if (c.find("error")) {
        if (!throws(run)) {
          std::cerr << title << ": allowed" << std::endl;
          std::exit(1);
        }
        continue;
      }
      // The vectors are older than the member that names who was checked on one
      // signature.
      Json answer = Json::object();
      const Json got = run();
      for (const std::string& name : got.names()) {
        if (name != "oneSignature") answer.set(name, got.at(name));
      }
      if (!same(answer, c.at("expect"))) {
        std::cerr << title << ": " << answer.dump() << std::endl;
        std::exit(1);
      }
      if (c.find("markFound")) {
        Json ask = Json::object();
        ask.set("sampleRate", request.at("sampleRate"));
        CHECK(media::detect_watermark(data, ask).at("payloadHash").as_text() ==
              answer.at("payloadHash").as_text());
        // The very same samples on every platform.
        CHECK(media::compute_file_digest(data) == c.at("markedDigest").as_text());
      }
    }
  }
  CHECK(count == 100);
}

struct Fixed : transport::Transport {
  Fixed(std::string n, std::optional<std::string> t) : n_(std::move(n)), to_(std::move(t)) {}
  std::string name() const override { return n_; }
  bool can_route(const std::string&) override { return true; }
  std::optional<std::string> resolve(const std::string&) override { return to_; }
  std::string send(const std::string&, const std::string& to) override {
    if (to == "down") throw transport::TransportUnavailable("it is down");
    return "ok";
  }
  std::string n_;
  std::optional<std::string> to_;
};

static std::string replaced(std::string text, const std::string& from, const std::string& to) {
  const auto at = text.find(from);
  CHECK(at != std::string::npos);
  return text.replace(at, from.size(), to);
}

static Json obj(std::initializer_list<std::pair<const char*, std::string>> members) {
  Json out = Json::object();
  for (const auto& [name, value] : members) out.set(name, Json::text(value));
  return out;
}

static void adversarial() {
  char* err = nullptr;
  const std::string pair = vouch::detail::take(vouch_generate_ed25519(&err), err);
  const std::string did = vouch::detail::json_string(pair, "did_key");
  const std::string seed_b64 = vouch::detail::json_string(pair, "seed_b64");
  const std::vector<uint8_t> seed = unb64(seed_b64), file = {'p', 'i', 'c'}, other_file = {'p'};
  // This part is about the file and the key: the record carries one signature.
  Json ana = obj({{"did", did}, {"displayName", "Ana"}});
  ana.set("postQuantum", Json::boolean(false));
  const std::string record = media::sign_image_native(file, seed, ana).at("record").as_text();
  auto valid = [](const Json& answer) { return answer.at("valid").as_boolean(); };
  Json one = Json::object();
  one.set("requirePostQuantum", Json::boolean(false));
  CHECK(valid(media::verify_image_native(file, record, one)));
  CHECK(!valid(media::verify_image_native(other_file, record, one)));
  CHECK(!valid(media::verify_image_native(file, "not a record", one)));
  CHECK(!valid(media::verify_image_native(file, replaced(record, "Ana", "Eve"), one)));
  CHECK(throws([&] {
    media::sign_image_native(file, std::vector<uint8_t>(32, 1),
                             obj({{"did", did}, {"displayName", "Ana"}}));
  }));

  const auto marked = media::embed_watermark(test_sound(220500), [] {
    Json m = obj({{"did", "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd"}});
    m.set("sampleRate", Json::integer(44100));
    return m;
  }());
  Json rate = Json::object();
  rate.set("sampleRate", Json::integer(44100));
  CHECK(media::detect_watermark(marked.second, rate).at("valid").as_boolean());

  const std::string wire =
      transport::build_envelope(obj({{"from", "did:web:a.example"},
                                     {"to", "did:web:b.example"},
                                     {"payload", "{\"issuer\":\"did:web:a.example\"}"}}))
          .at("wire")
          .as_text();
  transport::TransportManager manager(
      {std::make_shared<Fixed>("udna", std::nullopt), std::make_shared<Fixed>("relay", "down"),
       std::make_shared<Fixed>("http", "here")});
  const auto delivered = manager.dispatch(wire);
  CHECK(delivered.transport == "http" && delivered.attempts.size() == 3);
  const std::string altered =
      replaced(wire, "did:web:a.example\"}", "did:web:evil.example\"}");
  bool integrity = false;
  try {
    manager.dispatch(altered);
  } catch (const transport::PayloadIntegrityError&) {
    integrity = true;
  }
  CHECK(integrity);
  CHECK(throws([] { transport::TransportManager none({}); }));

  const Json route = transport::build_route_record(
      obj({{"seedB64", seed_b64}, {"did", did}, {"endpoint", "https://a.example/inbox"}}));
  const std::string signed_route = route.at("record").as_text();
  CHECK(valid(transport::verify_route_record(obj({{"record", signed_route}}))));
  const std::string moved = replaced(signed_route, "a.example", "evil.example");
  CHECK(!valid(transport::verify_route_record(obj({{"record", moved}}))));
  Json replay = obj({{"record", signed_route}, {"did", did}});
  replay.set("highestSeq", Json::integer(static_cast<int64_t>(route.at("seq").as_number()) + 1));
  CHECK(transport::accept_route_record(replay).find("refused") != nullptr);

  const std::string tool = "{\"name\":\"read\",\"description\":\"Reads.\"}";
  Json unsigned_tool = obj({{"seedB64", seed_b64}, {"did", did}, {"tool", tool}});
  unsigned_tool.set("postQuantum", Json::boolean(false));
  const std::string signed_tool =
      tools::sign_tool(unsigned_tool).at("tool").as_text();
  auto allowed = [&](const std::string& text) {
    Json publishers = Json::object();
    publishers.set(did, Json::text(did));
    Json ask = obj({{"tool", text}});
    ask.set("publishers", publishers);
    ask.set("requirePostQuantum", Json::boolean(false));
    return tools::check_tool(ask).at("allowed").as_boolean();
  };
  CHECK(allowed(signed_tool));
  CHECK(!allowed(replaced(signed_tool, "Reads.", "Sends.")));
  CHECK(!allowed(tool));
  CHECK(tools::scan_text("nothing").at("findings").as_list().empty());
  CHECK(throws([] { media::covenant(obj({{"preset", "all"}})); }));
}

// An identity in a C2PA manifest carries both proofs by default. The ML-DSA
// key comes with the seed; a key held elsewhere needs the opt-out.
static std::string refusal_of(const std::function<void()>& run) {
  try {
    run();
  } catch (const std::exception& e) {
    return e.what();
  }
  return "(no refusal)";
}

// bind_media_identity for an identity you hold: both proofs by default, the
// opt-out, an identity with no ML-DSA key, and a key held elsewhere.
static void identity_overload() {
  Json members = Json::object();
  members.set("displayName", Json::text("Asha"));
  members.set("media", Json::text("audio"));
  members.set("claimSigner", Json::text("sha256:" + std::string(64, '0')));
  members.set("title", Json::text("voice"));
  const auto proofs = [](const Json& bound) {
    const Json proof = Json::parse(bound.at("assertion").as_text()).at("data").at("vouch_credential").at("proof");
    return proof.dump()[0] == '[' ? proof.as_list().size() : size_t{1};
  };
  const vouch::AgentIdentity agent = vouch::AgentIdentity::create();
  CHECK(proofs(media::bind_media_identity(agent, members)) == 2);
  CHECK(proofs(media::bind_media_identity(agent, members, false)) == 1);
  const vouch::AgentIdentity plain = vouch::AgentIdentity::create("", 300, "");
  const std::string alone = refusal_of([&] { media::bind_media_identity(plain, members); });
  CHECK(alone.find("holds no post-quantum key") != std::string::npos);
  CHECK(alone.find("\"postQuantum\": false") != std::string::npos);
  CHECK(proofs(media::bind_media_identity(plain, members, false)) == 1);
  const std::string pair = [] {
    char* err = nullptr;
    return vouch::detail::take(vouch_generate_ed25519(&err), err);
  }();
  const std::string seed = vouch::detail::json_string(pair, "seed_b64");
  const std::string did = vouch::detail::json_string(pair, "did_key");
  const vouch::AgentIdentity held = vouch::AgentIdentity::from_backend(did, did.substr(8), [seed](const std::string& input) {
    char* err = nullptr;
    return vouch::detail::take(vouch_ed25519_sign(seed.c_str(), input.c_str(), &err), err);
  });
  const std::string elsewhere = refusal_of([&] { media::bind_media_identity(held, members); });
  CHECK(elsewhere.find("post_quantum: false") != std::string::npos);
  CHECK(proofs(media::bind_media_identity(held, members, false)) == 1);
}

static void post_quantum_identity() {
  const Json keys =
      Json::parse(vouch::detail::json_call(vouch_identity_rules, "{\"fn\":\"create\"}")).at("keys");
  Json base = Json::object();
  base.set("did", keys.at("did"));
  base.set("displayName", Json::text("Asha"));
  base.set("media", Json::text("audio"));
  base.set("claimSigner", Json::text("sha256:" + std::string(64, '0')));
  base.set("title", Json::text("voice"));
  base.set("seedB64", keys.at("ed25519Seed"));
  const auto proofs = [](const Json& bound) {
    const Json proof = Json::parse(bound.at("assertion").as_text()).at("data").at("vouch_credential").at("proof");
    return proof.dump()[0] == '[' ? proof.as_list().size() : size_t{1};
  };

  Json both = base;
  both.set("mldsaSecretKey", keys.at("mldsaSecretKey"));
  both.set("mldsaPublicKey", keys.at("mldsaPublicKey"));
  CHECK(proofs(media::bind_media_identity(both)) == 2);
  // The seed alone: refused, and told how to opt out.
  const std::string alone = refusal_of([&] { media::bind_media_identity(base); });
  CHECK(alone.find("holds no post-quantum key") != std::string::npos);
  CHECK(alone.find("\"postQuantum\": false") != std::string::npos);
  Json classical = base;
  classical.set("postQuantum", Json::boolean(false));
  CHECK(proofs(media::bind_media_identity(classical)) == 1);
  // Half an ML-DSA key, another pair's public key, or the key with the opt-out.
  Json half = base;
  half.set("mldsaSecretKey", keys.at("mldsaSecretKey"));
  CHECK(throws([&] { media::bind_media_identity(half); }));
  const Json other =
      Json::parse(vouch::detail::json_call(vouch_identity_rules, "{\"fn\":\"create\"}")).at("keys");
  Json crossed = both;
  crossed.set("mldsaPublicKey", other.at("mldsaPublicKey"));
  CHECK(throws([&] { media::bind_media_identity(crossed); }));
  Json mixed = both;
  mixed.set("postQuantum", Json::boolean(false));
  CHECK(throws([&] { media::bind_media_identity(mixed); }));
  // A key held elsewhere signs the Ed25519 proof alone.
  Json held = Json::object();
  for (const char* name : {"did", "displayName", "media", "claimSigner", "title"}) held.set(name, base.at(name));
  held.set("publicKeyB64", keys.at("ed25519PublicKey"));
  const std::string elsewhere = refusal_of([&] { media::bind_media_identity(held); });
  CHECK(elsewhere.find("post_quantum: false") != std::string::npos);
  held.set("postQuantum", Json::boolean(false));
  CHECK(media::bind_media_identity(held).find("signingInput") != nullptr);

  // The check takes the post-quantum rule and the pinned ML-DSA keys, and
  // refuses either when it is not well formed.
  Json step = Json::object();
  step.set("report", Json());
  step.set("readError", Json::text("unreadable"));
  step.set("mime", Json::text("audio/wav"));
  step.set("media", Json::text("audio"));
  step.set("canFetch", Json::boolean(false));
  step.set("checkStatus", Json::boolean(true));
  step.set("answers", Json::object());
  CHECK(!throws([&] { media::c2pa_step(step); }));
  Json pins = Json::object();
  pins.set(keys.at("did").as_text(),
           Json::text(vouch::multikey::encode_mldsa_public(unb64(keys.at("mldsaPublicKey").as_text()))));
  Json pinned = step;
  pinned.set("mldsaKeys", pins);
  pinned.set("requirePostQuantum", Json::boolean(false));
  CHECK(!throws([&] { media::c2pa_step(pinned); }));
  Json bad = step;
  bad.set("requirePostQuantum", Json::text("no"));
  CHECK(throws([&] { media::c2pa_step(bad); }));
  bad = step;
  bad.set("mldsaKeys", Json::array());
  CHECK(throws([&] { media::c2pa_step(bad); }));
  Json ed25519_pin = Json::object();
  ed25519_pin.set(keys.at("did").as_text(), Json::text(keys.at("did").as_text().substr(8)));
  bad = step;
  bad.set("mldsaKeys", ed25519_pin);
  CHECK(throws([&] { media::c2pa_step(bad); }));
}

int main() {
  vectors();
  adversarial();
  post_quantum_identity();
  identity_overload();
  std::cout << "media, transport and tools: all passed" << std::endl;
}
