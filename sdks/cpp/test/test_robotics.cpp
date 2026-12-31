// Tests for the robotics wrappers in the C++ ergonomic layer (vouch.hpp).
// Build and run:
//   g++ -std=c++17 -I../include test_robotics.cpp -o test_robotics -L../lib -lvouch_core_uniffi
//   LD_LIBRARY_PATH=../lib ./test_robotics
//
// The first two checks are keyless and deterministic: they exercise the physical
// action gate and the conformance report, neither of which needs a signer. The
// remaining checks drive the curated robotics C ABI against the shared
// cross-language interop vector (test-vectors/robotics/vector.json), verifying
// credentials and chains minted by the Python reference the same way the Go
// sidecar interop tests do.

#include <cassert>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include "vouch.hpp"

static int failures = 0;

static void check(bool cond, const char* name) {
  if (cond) {
    std::printf("  ok   %s\n", name);
  } else {
    std::printf("  FAIL %s\n", name);
    failures++;
  }
}

// The shared vectors are signed with the Ed25519 key alone, so their checks
// run with the opt-out: a check wrapper with {"requirePostQuantum": false}.
static const char* const kClassical = "{\"requirePostQuantum\":false}";
template <std::string (*Fn)(const std::string&, const std::string&)>
static std::string classical(const std::string& params) {
  return Fn(params, kClassical);
}

// ---- interop-vector helpers -----------------------------------------------
//
// The vector is a controlled, well-formed JSON document, so a small balanced
// extractor is enough to pull a top-level value out as raw JSON text and splice
// it into the params objects the curated C ABI expects. No general JSON parser
// is pulled in; this mirrors the "controlled inputs from the core" scanning the
// vouch.hpp detail layer already relies on.

// Read the whole interop vector file.
static std::string load_vector() {
  const char* path = "../../../test-vectors/robotics/vector.json";
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    std::fprintf(stderr, "cannot open interop vector at %s\n", path);
    std::exit(2);
  }
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

// Return the raw JSON text of the value for a top-level key, e.g. the object,
// array, string, or number that follows "key":. Handles nested braces and
// brackets and skips over string contents (including escaped quotes).
static std::string field(const std::string& doc, const std::string& key) {
  std::string pat = "\"" + key + "\"";
  size_t k = doc.find(pat);
  if (k == std::string::npos) {
    std::fprintf(stderr, "interop vector missing field %s\n", key.c_str());
    std::exit(2);
  }
  size_t colon = doc.find(':', k + pat.size());
  size_t i = colon + 1;
  while (i < doc.size() && (doc[i] == ' ' || doc[i] == '\n' || doc[i] == '\r' ||
                            doc[i] == '\t')) {
    i++;
  }
  size_t start = i;
  char open = doc[i];
  if (open == '{' || open == '[') {
    char close = (open == '{') ? '}' : ']';
    int depth = 0;
    bool in_str = false;
    for (; i < doc.size(); i++) {
      char c = doc[i];
      if (in_str) {
        if (c == '\\') {
          i++;
        } else if (c == '"') {
          in_str = false;
        }
        continue;
      }
      if (c == '"') {
        in_str = true;
      } else if (c == open) {
        depth++;
      } else if (c == close) {
        depth--;
        if (depth == 0) return doc.substr(start, i - start + 1);
      }
    }
  } else if (open == '"') {
    for (i++; i < doc.size(); i++) {
      if (doc[i] == '\\') {
        i++;
      } else if (doc[i] == '"') {
        return doc.substr(start, i - start + 1);
      }
    }
  } else {
    // A bare scalar (number, true, false, null): read to the next delimiter.
    for (; i < doc.size(); i++) {
      char c = doc[i];
      if (c == ',' || c == '}' || c == ']' || c == '\n' || c == '\r') {
        return doc.substr(start, i - start);
      }
    }
  }
  std::fprintf(stderr, "interop vector field %s is malformed\n", key.c_str());
  std::exit(2);
}

// Return the final top-level element of a JSON array's text, e.g. the last link
// of a chain. Scans balanced objects and skips string contents.
static std::string last_array_element(const std::string& arr) {
  // Find the opening '[' and walk elements at depth 1.
  size_t i = arr.find('[');
  size_t elem_start = std::string::npos;
  int depth = 0;
  bool in_str = false;
  std::string last;
  for (; i < arr.size(); i++) {
    char c = arr[i];
    if (in_str) {
      if (c == '\\') {
        i++;
      } else if (c == '"') {
        in_str = false;
      }
      continue;
    }
    if (c == '"') {
      in_str = true;
    } else if (c == '[' || c == '{') {
      if (depth == 1 && elem_start == std::string::npos) elem_start = i;
      depth++;
    } else if (c == ']' || c == '}') {
      depth--;
      if (depth == 1 && elem_start != std::string::npos) {
        last = arr.substr(elem_start, i - elem_start + 1);
        elem_start = std::string::npos;
      }
    }
  }
  return last;
}

// Read the string value of a JWK member (e.g. its base64url "x" coordinate).
static std::string jwk_member(const std::string& jwk, const std::string& member) {
  return vouch::detail::json_string(jwk, member);
}

// Convert a base64url-no-pad string (as carried in a JWK "x") to the standard
// base64 the curated C ABI decodes with STANDARD. This is how the raw Ed25519
// public key reaches the header, matching the Go interop tests that base64url
// -decode the same "x" into the 32 raw bytes.
static std::string b64url_to_std(const std::string& b64url) {
  std::string s = b64url;
  for (char& c : s) {
    if (c == '-') c = '+';
    else if (c == '_') c = '/';
  }
  while (s.size() % 4 != 0) s.push_back('=');
  return s;
}

// The standard-base64 raw public key extracted from a JWK object.
static std::string pub_b64_from_jwk(const std::string& jwk) {
  return b64url_to_std(jwk_member(jwk, "x"));
}


// Split a JSON array's text into its top-level element texts.
static std::vector<std::string> array_elements(const std::string& arr) {
  std::vector<std::string> out;
  size_t i = arr.find('[');
  size_t elem_start = std::string::npos;
  int depth = 0;
  bool in_str = false;
  for (; i < arr.size(); i++) {
    char c = arr[i];
    if (in_str) {
      if (c == '\\') {
        i++;
      } else if (c == '"') {
        in_str = false;
      }
      continue;
    }
    if (c == '"') {
      in_str = true;
    } else if (c == '[' || c == '{') {
      if (depth == 1 && elem_start == std::string::npos) elem_start = i;
      depth++;
    } else if (c == ']' || c == '}') {
      depth--;
      if (depth == 1 && elem_start != std::string::npos) {
        out.push_back(arr.substr(elem_start, i - elem_start + 1));
        elem_start = std::string::npos;
      }
    }
  }
  return out;
}

// The value text of a key at the top level of an object's text (nested
// objects with the same key are skipped).
static std::string top_field(const std::string& obj, const std::string& key) {
  int depth = 0;
  bool in_str = false;
  std::string pat = "\"" + key + "\"";
  for (size_t i = 0; i < obj.size(); i++) {
    char c = obj[i];
    if (in_str) {
      if (c == '\\') {
        i++;
      } else if (c == '"') {
        in_str = false;
      }
      continue;
    }
    if (c == '"') {
      if (depth == 1 && obj.compare(i, pat.size(), pat) == 0) {
        return field(obj.substr(i), key);
      }
      in_str = true;
    } else if (c == '{' || c == '[') {
      depth++;
    } else if (c == '}' || c == ']') {
      depth--;
    }
  }
  return "null";
}

// Run the robotics parity vector (ODD, handover, validity witness, snapshot
// freshness, passport issuer) through the C++ wrappers: each wrapper's ok /
// allow verdict must match the Python reference's.
static void parity_checks() {
  std::ifstream in("../../../test-vectors/robotics/parity_vector.json", std::ios::binary);
  if (!in) {
    std::fprintf(stderr, "cannot open the parity vector\n");
    std::exit(2);
  }
  std::ostringstream ss;
  ss << in.rdbuf();
  int ran = 0;
  int agreed = 0;
  for (const std::string& c : array_elements(field(ss.str(), "cases"))) {
    std::string kind = top_field(c, "kind");
    std::string expect = top_field(c, "expect");
    std::string now = "\"2026-01-01T00:02:00Z\"";
    if (c.find("\"now\"") != std::string::npos) now = top_field(c, "now");
    std::string got;
    std::string want_key = "ok";
    if (kind == "\"odd_credential\"") {
      got = vouch::robotics::verify_odd_credential(
          "{\"credential\":" + top_field(c, "credential") + ",\"publicKeys\":" + top_field(c, "keys") +
          ",\"robotDid\":" + top_field(c, "robotDid") + ",\"trustedOperators\":" +
          top_field(c, "trustedOperators") + ",\"now\":" + now + "}", kClassical);
    } else if (kind == "\"check_in_domain\"") {
      got = vouch::robotics::check_in_domain("{\"domain\":" + top_field(c, "domain") +
                                             ",\"observed\":" + top_field(c, "observed") + "}");
    } else if (kind == "\"odd_conformance\"") {
      got = vouch::robotics::verify_odd_conformance(
          "{\"credential\":" + top_field(c, "credential") + ",\"publicKeys\":" + top_field(c, "keys") +
          ",\"domain\":" + top_field(c, "domain") + ",\"now\":" + now + "}", kClassical);
    } else if (kind == "\"human_handover\"") {
      got = vouch::robotics::verify_human_handover(
          "{\"credential\":" + top_field(c, "credential") + ",\"publicKeys\":" + top_field(c, "keys") +
          ",\"scope\":" + top_field(c, "scope") + ",\"now\":" + now + "}", kClassical);
    } else if (kind == "\"handover_ack\"") {
      got = vouch::robotics::verify_handover_ack(
          "{\"credential\":" + top_field(c, "credential") + ",\"publicKeys\":" + top_field(c, "keys") +
          ",\"handover\":" + top_field(c, "handover") + ",\"now\":" + now + "}", kClassical);
    } else if (kind == "\"validity_witness\"") {
      got = vouch::robotics::verify_validity_witness(
          "{\"witness\":" + top_field(c, "witness") + ",\"signedRoot\":" + top_field(c, "signedRoot") +
          ",\"publicKeys\":" + top_field(c, "keys") + ",\"credentialId\":" + top_field(c, "credentialId") +
          ",\"verifierEpoch\":" + top_field(c, "verifierEpoch") + ",\"tier\":" + top_field(c, "tier") +
          ",\"maxEpochGap\":" + top_field(c, "maxEpochGap") + ",\"seenEpoch\":" +
          top_field(c, "seenEpoch") + ",\"now\":\"2026-01-01T00:02:00Z\"}", kClassical);
    } else if (kind == "\"snapshot_freshness\"") {
      want_key = "allow";
      got = vouch::robotics::evaluate_snapshot_freshness(
          "{\"tier\":" + top_field(c, "tier") + ",\"credentialStatus\":" +
          top_field(c, "credentialStatus") + ",\"snapshot\":" + top_field(c, "snapshot") +
          ",\"credentialIssuer\":" + top_field(c, "credentialIssuer") + ",\"publicKeys\":" +
          top_field(c, "keys") + ",\"now\":" + now + "}", kClassical);
    } else if (kind == "\"passport_issuer\"") {
      got = vouch::robotics::verify_passport_summary(
          "{\"passport\":" + top_field(c, "credential") + ",\"publicKeys\":" + top_field(c, "keys") +
          ",\"now\":" + now + "}", kClassical);
    } else if (kind == "\"swarm_membership\"") {
      got = vouch::robotics::verify_swarm_membership(
          "{\"credential\":" + top_field(c, "credential") + ",\"publicKeys\":" + top_field(c, "keys") +
          ",\"swarmId\":" + top_field(c, "swarmId") + ",\"coordinatorDid\":" +
          top_field(c, "coordinatorDid") + ",\"now\":" + now + "}", kClassical);
    } else if (kind == "\"collective_action\"") {
      got = vouch::robotics::verify_collective_action(
          "{\"credential\":" + top_field(c, "credential") + ",\"publicKeys\":" + top_field(c, "keys") +
          ",\"memberships\":" + top_field(c, "memberships") + ",\"now\":" + now + "}", kClassical);
    } else if (kind == "\"control_chain\"") {
      got = vouch::robotics::verify_control_chain(
          "{\"handoffs\":" + top_field(c, "handoffs") + ",\"publicKeys\":" + top_field(c, "keys") +
          ",\"robotDid\":" + top_field(c, "robotDid") + ",\"originController\":" +
          top_field(c, "originController") + ",\"now\":" + now + "}", kClassical);
    } else {
      continue;
    }
    ran++;
    std::string want = top_field(expect, want_key);
    if (got.find("\"" + want_key + "\":" + want) != std::string::npos) {
      agreed++;
    } else {
      std::printf("  parity mismatch: %s -> %s\n", top_field(c, "name").c_str(), got.c_str());
    }
  }
  check(ran > 40 && agreed == ran, "parity vector verdicts match the Python reference");
}


// The text of a JSON value with whitespace outside strings removed.
static std::string compact(const std::string& s) {
  std::string out;
  bool in_str = false;
  for (size_t i = 0; i < s.size(); i++) {
    char c = s[i];
    if (in_str) {
      out += c;
      if (c == '\\' && i + 1 < s.size()) {
        out += s[++i];
      } else if (c == '"') {
        in_str = false;
      }
      continue;
    }
    if (c == '"') in_str = true;
    if (c != ' ' && c != '\n' && c != '\r' && c != '\t') out += c;
  }
  return out;
}

// Whether two compact JSON texts are the same, reading each number in them
// as a double and comparing to the last bit (Python writes 1e-08 where the
// core writes 1e-8).
static bool same_json_numbers(const std::string& a, const std::string& b) {
  size_t i = 0, j = 0;
  auto starts_number = [](const std::string& s, size_t k) {
    return k < s.size() && (std::isdigit(static_cast<unsigned char>(s[k])) ||
                            (s[k] == '-' && k + 1 < s.size() &&
                             std::isdigit(static_cast<unsigned char>(s[k + 1]))));
  };
  while (i < a.size() && j < b.size()) {
    if (starts_number(a, i) && starts_number(b, j)) {
      char* ea = nullptr;
      char* eb = nullptr;
      double x = std::strtod(a.c_str() + i, &ea);
      double y = std::strtod(b.c_str() + j, &eb);
      if (x != y) return false;
      i = static_cast<size_t>(ea - a.c_str());
      j = static_cast<size_t>(eb - b.c_str());
    } else if (a[i] == b[j]) {
      i++;
      j++;
    } else {
      return false;
    }
  }
  return i == a.size() && j == b.size();
}

static std::string read_file(const char* path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    std::fprintf(stderr, "cannot open %s\n", path);
    std::exit(2);
  }
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

// Run the edge-vector cases of the disconnected-edge verifiers and threshold
// predicates through the C++ wrappers (including the cases where a freshly
// minted did:key signs with no key source), and the binding vector's
// authority cases (an empty key never makes a did:key an authority).
static void edge_and_binding_checks() {
  namespace r = vouch::robotics;
  using F = std::string (*)(const std::string&);
  struct Entry {
    const char* name;
    F fn;
    bool verdict_only;
  };
  const Entry table[] = {
      {"verify_freshness_token", classical<r::verify_freshness_token>, true},
      {"verify_autonomy_schedule", classical<r::verify_autonomy_schedule>, true},
      {"verify_conditional_revocation", classical<r::verify_conditional_revocation>, true},
      {"verify_bundle_trust", classical<r::verify_bundle_trust>, true},
      {"verify_geoscoped_grant", classical<r::verify_geoscoped_grant>, true},
      {"verify_non_revocation", classical<r::verify_non_revocation>, true},
      {"verify_integrity_chain", classical<r::verify_integrity_chain>, true},
      {"count_consistent", classical<r::count_consistent>, false},
      {"location_confirmed", classical<r::location_confirmed>, false},
      {"cross_check_perception", classical<r::cross_check_perception>, false},
      {"node_standing", classical<r::node_standing>, false},
      {"is_quarantined", classical<r::is_quarantined>, false},
      {"custody_chain_ok", classical<r::bundle_custody_chain_ok>, false},
      {"conditional_revocation_active", classical<r::conditional_revocation_active>, false},
      {"preserves_or_narrows", r::preserves_or_narrows, false},
      {"epoch_acceptable", r::epoch_acceptable, false},
      {"decay_weight", r::decay_weight, false},
      {"decay_permits", r::decay_permits, false},
      {"within_beam", r::within_beam, false},
      {"propagate_two_body", r::propagate_two_body, false},
      {"reachable_two_body", r::reachable_two_body, false},
  };
  int ran = 0, agreed = 0;
  std::string edge = read_file("../../../test-vectors/robotics/edge_vector.json");
  for (const std::string& c : array_elements(field(edge, "cases"))) {
    std::string fn = top_field(c, "fn");
    std::string params = top_field(c, "params");
    for (const Entry& e : table) {
      if (fn != std::string("\"") + e.name + "\"") continue;
      std::string expect = compact(top_field(c, "expect"));
      std::string got = compact(e.fn(params));
      bool ok;
      if (e.verdict_only) {
        // Subjects come back with their keys in another order; the verdict is
        // what must agree (verify_non_revocation returns {ok, epoch}).
        if (expect.rfind("{\"ok\":", 0) == 0) {
          ok = top_field(got, "ok") == top_field(expect, "ok");
        } else {
          ok = (expect == "null") == (got == "null");
        }
      } else {
        // Every number to the last bit, whether alone or in an object.
        ok = same_json_numbers(got, expect);
      }
      ran++;
      if (ok) {
        agreed++;
      } else {
        std::printf("  edge mismatch: %s -> %s (want %s)\n", top_field(c, "name").c_str(),
                    got.c_str(), expect.c_str());
      }
    }
  }
  check(ran > 50 && agreed == ran, "edge vector verdicts match the Python reference");

  ran = 0;
  agreed = 0;
  std::string binding = read_file("../../../test-vectors/robotics/binding_vector.json");
  for (const std::string& c : array_elements(field(binding, "cases"))) {
    if (top_field(c, "kind") != "\"authority\"") continue;
    std::string fn = top_field(c, "fn");
    std::string cred = top_field(c, "credential");
    std::string trusted = top_field(c, "trustedIssuers");
    std::string now = "2026-01-01T00:02:00Z";
    std::string robot = top_field(c, "robotDid");
    robot = robot.substr(1, robot.size() - 2);
    std::string got;
    if (fn == "\"killswitch\"") {
      got = r::verify_killswitch_credential(cred, "", trusted == "null" ? "" : trusted, "", now, kClassical);
    } else if (fn == "\"decommission\"") {
      got = r::verify_decommission(cred, "", trusted == "null" ? "" : trusted, "", now, kClassical);
    } else if (fn == "\"access_grant\"") {
      got = r::verify_access_grant("{\"grant\":" + cred + ",\"trustedOperators\":" + trusted +
                                       ",\"now\":\"" + now + "\"}",
                                   "", kClassical);
    } else if (fn == "\"lease\"" && trusted == "null") {
      got = r::verify_delegation_lease(cred, "", now, "", "", robot, kClassical);
    } else {
      continue;
    }
    ran++;
    bool want = top_field(top_field(c, "expect"), "ok") == "true";
    if ((got != "null") == want) {
      agreed++;
    } else {
      std::printf("  authority mismatch: %s -> %s\n", top_field(c, "name").c_str(), got.c_str());
    }
  }
  check(ran >= 7 && agreed == ran, "did:key authority credentials need a key or a trusted list");

  // Black-box heads, checked at the case's moment rather than the host clock.
  ran = 0;
  agreed = 0;
  for (const std::string& c : array_elements(field(binding, "cases"))) {
    if (top_field(c, "kind") != "\"blackbox_head\"") continue;
    std::string keys = top_field(c, "keys");  // {"<did>":"<x>"}
    size_t a = keys.find('"'), b = keys.find('"', a + 1);
    size_t v1 = keys.find('"', b + 1), v2 = keys.find('"', v1 + 1);
    std::string did = keys.substr(a + 1, b - a - 1);
    std::string x = keys.substr(v1 + 1, v2 - v1 - 1);
    std::string now = top_field(c, "now");
    now = now.substr(1, now.size() - 2);
    std::string got = r::verify_blackbox_head(
        "{\"head\":" + top_field(c, "head") + ",\"entries\":" + top_field(c, "entries") + "}",
        b64url_to_std(x), did, now, kClassical);
    ran++;
    if (top_field(got, "ok") == top_field(top_field(c, "expect"), "ok")) {
      agreed++;
    } else {
      std::printf("  blackbox mismatch: %s -> %s\n", top_field(c, "name").c_str(), got.c_str());
    }
  }
  check(ran == 2 && agreed == ran, "black-box heads verify at the given moment");

  // Ownership chains: the robot's custody head confirms the current owner, and
  // without one only an explicit history-only check passes (no current owner).
  ran = 0;
  agreed = 0;
  for (const std::string& c : array_elements(field(binding, "cases"))) {
    if (top_field(c, "kind") != "\"ownership_chain\"") continue;
    std::string params = "{\"transfers\":" + top_field(c, "transfers") +
                         ",\"publicKeys\":" + top_field(c, "keys") +
                         ",\"robotDid\":" + top_field(c, "robotDid") +
                         ",\"originOwner\":" + top_field(c, "originOwner") +
                         ",\"custodyHead\":" + top_field(c, "custodyHead") +
                         ",\"historyOnly\":" + top_field(c, "historyOnly") +
                         ",\"now\":" + top_field(c, "now") + "}";
    std::string got = r::verify_ownership_chain(params, kClassical);
    std::string expect = top_field(c, "expect");
    ran++;
    if (top_field(got, "ok") == top_field(expect, "ok") &&
        top_field(got, "currentOwner") == top_field(expect, "currentOwner") &&
        top_field(got, "lastOwner") == top_field(expect, "lastOwner")) {
      agreed++;
    } else {
      std::printf("  ownership mismatch: %s -> %s\n", top_field(c, "name").c_str(), got.c_str());
    }
  }
  check(ran >= 3 && agreed == ran, "ownership chains need the robot's custody head");
}

// ---- segment vector --------------------------------------------------------
//
// The segmented-verification vector (test-vectors/robotics/segment_vector.json)
// is walked with a few small helpers over its raw JSON text: split an object
// into members and an array into items, compare values with the whitespace
// outside strings removed.

static size_t skip_ws(const std::string& s, size_t i) {
  while (i < s.size() && (s[i] == ' ' || s[i] == '\n' || s[i] == '\r' || s[i] == '\t')) i++;
  return i;
}

static size_t value_end(const std::string& s, size_t i) {
  i = skip_ws(s, i);
  if (s[i] == '"') {
    for (i++; i < s.size() && s[i] != '"'; i++) {
      if (s[i] == '\\') i++;
    }
    return i + 1;
  }
  if (s[i] == '{' || s[i] == '[') {
    int depth = 0;
    bool in_str = false;
    for (; i < s.size(); i++) {
      char c = s[i];
      if (in_str) {
        if (c == '\\') i++;
        else if (c == '"') in_str = false;
        continue;
      }
      if (c == '"') in_str = true;
      else if (c == '{' || c == '[') depth++;
      else if ((c == '}' || c == ']') && --depth == 0) return i + 1;
    }
    return i;
  }
  while (i < s.size() && s[i] != ',' && s[i] != '}' && s[i] != ']' && s[i] != ' ' && s[i] != '\n') i++;
  return i;
}

static std::vector<std::string> items_of(const std::string& a) {
  std::vector<std::string> out;
  size_t i = skip_ws(a, 0) + 1;
  while (true) {
    i = skip_ws(a, i);
    if (i >= a.size() || a[i] == ']') break;
    size_t e = value_end(a, i);
    out.push_back(a.substr(i, e - i));
    i = skip_ws(a, e);
    if (a[i] == ',') i++;
  }
  return out;
}

static std::vector<std::pair<std::string, std::string>> members_of(const std::string& o) {
  std::vector<std::pair<std::string, std::string>> out;
  size_t i = skip_ws(o, 0) + 1;
  while (true) {
    i = skip_ws(o, i);
    if (i >= o.size() || o[i] == '}') break;
    size_t ke = value_end(o, i);
    std::string key = o.substr(i + 1, ke - i - 2);
    i = skip_ws(o, ke) + 1;  // past ':'
    i = skip_ws(o, i);
    size_t ve = value_end(o, i);
    out.emplace_back(key, o.substr(i, ve - i));
    i = skip_ws(o, ve);
    if (o[i] == ',') i++;
  }
  return out;
}

// The member `key` of an object, or "" when absent.
static std::string member(const std::string& o, const std::string& key) {
  for (auto& kv : members_of(o)) {
    if (kv.first == key) return kv.second;
  }
  return "";
}

static std::string minify(const std::string& s) {
  std::string out;
  bool in_str = false;
  for (size_t i = 0; i < s.size(); i++) {
    char c = s[i];
    if (in_str) {
      out += c;
      if (c == '\\' && i + 1 < s.size()) out += s[++i];
      else if (c == '"') in_str = false;
    } else if (c == '"') {
      in_str = true;
      out += c;
    } else if (c != ' ' && c != '\n' && c != '\r' && c != '\t') {
      out += c;
    }
  }
  return out;
}

// An object with some members replaced (members not present are added).
static std::string with_members(const std::string& o, const std::vector<std::pair<std::string, std::string>>& set) {
  auto ms = members_of(o);
  for (auto& s : set) {
    bool found = false;
    for (auto& m : ms) {
      if (m.first == s.first) { m.second = s.second; found = true; }
    }
    if (!found) ms.push_back(s);
  }
  std::string out = "{";
  for (size_t i = 0; i < ms.size(); i++) {
    if (i) out += ",";
    out += "\"" + ms[i].first + "\":" + ms[i].second;
  }
  return out + "}";
}

// The scope and sub-grant checks are reached through the generic call: an
// empty credential verifies to nothing, and a misspelt member is refused,
// never skipped.
static void scope_wrapper_checks() {
  namespace r = vouch::robotics;
  check(r::call("verify_physical_scope_credential", "{\"credential\":{},\"publicKey\":\"\"}") == "null",
        "an empty scope credential verifies to nothing");
  check(r::call("verify_geoscoped_sub_grant",
                "{\"params\":{\"credential\":{},\"parent\":{},\"rootKeys\":{}}}") == "null",
        "an empty sub-grant verifies to nothing");
  auto refuses = [](const char* name, const char* request) {
    try {
      r::call(name, request);
    } catch (const std::exception&) {
      return true;
    }
    return false;
  };
  check(refuses("verify_geoscoped_sub_grant",
                "{\"params\":{\"credential\":{},\"parent\":{},\"rootKeys\":{},\"parnet\":{}}}"),
        "a sub-grant check with a misspelt parameter is refused");
  check(refuses("verify_physical_scope_credential",
                "{\"credential\":{},\"publicKey\":\"\",\"subjectDID\":\"did:web:x\"}"),
        "a scope check with a misspelt subjectDid is refused");
}

// Run every case of the scope vector (test-vectors/robotics/scope_vector.json)
// and its typed actions through the generic robotics call, the entry point the
// named wrappers use: each answer must be the Python reference's answer, and a
// case marked as an error must be refused.
static void scope_vector_checks() {
  std::string doc = read_file("../../../test-vectors/robotics/scope_vector.json");
  int ran = 0, agreed = 0;
  for (const std::string& c : array_elements(field(doc, "cases"))) {
    std::string fn = top_field(c, "fn");
    fn = fn.substr(1, fn.size() - 2);
    std::string request = compact(top_field(c, "request"));
    ran++;
    if (top_field(c, "error") == "true") {
      try {
        vouch::robotics::call(fn, request);
        std::printf("  scope case not refused: %s\n", top_field(c, "name").c_str());
      } catch (const std::exception&) {
        agreed++;
      }
      continue;
    }
    std::string got;
    try {
      got = vouch::robotics::call(fn, request);
    } catch (const std::exception& e) {
      got = std::string("error: ") + e.what();
    }
    if (compact(got) == compact(top_field(c, "expect"))) {
      agreed++;
    } else {
      std::printf("  scope mismatch: %s -> %s\n", top_field(c, "name").c_str(), got.c_str());
    }
  }
  check(ran > 140 && agreed == ran, "scope vector answers match the Python reference");

  int typed = 0, typed_ok = 0;
  for (const std::string& c : array_elements(field(doc, "typedActions"))) {
    typed++;
    std::string req = "{\"scope\":" + compact(top_field(c, "scope")) + ",\"action\":" +
                      compact(top_field(c, "action")) + "}";
    std::string got = vouch::robotics::call("check_physical_action_scope", req);
    if (compact(got) == compact(top_field(c, "expect"))) {
      typed_ok++;
    } else {
      std::printf("  typed action mismatch: %s -> %s\n", top_field(c, "name").c_str(), got.c_str());
    }
  }
  check(typed > 0 && typed_ok == typed, "scope vector typed actions match the Python reference");
}

// Who a proof speaks for (test-vectors/proof-set/issuer.json). Every signature
// in the file is a real one. A proof set verifies only when every proof in it
// names a key of the credential's issuer; the one-proof check answers for the
// signature and the key it is given.
static void proof_set_issuer_checks() {
  const std::string text = read_file("../../../test-vectors/proof-set/issuer.json");
  // The keys behind the vector's Multikeys.
  const std::string hybrid = read_file("../../../test-vectors/hybrid-eddsa-mldsa44/vector.json");
  const std::string slh_vector = read_file("../../../test-vectors/slhdsa128-jcs-2024/vector.json");
  auto key = [](const std::string& holder, const char* name) {
    const std::string quoted = minify(member(holder, name));
    return quoted.substr(1, quoted.size() - 2);
  };
  const std::string ed = key(member(hybrid, "ed25519"), "public_key_b64");
  const std::string ml = key(member(hybrid, "mldsa"), "public_key_b64");
  const std::string slh = key(member(slh_vector, "keys"), "publicKey_b64");
  auto cases = items_of(member(text, "cases"));
  const int failures_before = failures;
  auto same = [&](bool got, const std::string& c, const char* want) {
    if (got != (minify(member(c, want)) == "true")) {
      std::printf("  %s: %s is %d\n", member(c, "name").c_str(), want, got);
      failures++;
    }
  };
  for (auto& c : cases) {
    const std::string credential = member(c, "credential"), keys = member(c, "keys");
    const std::string ml_key = keys.find("mldsa") != std::string::npos ? ml : "";
    const std::string slh_key = keys.find("slhdsa128") != std::string::npos ? slh : "";
    same(vouch::verify_proof_set(credential, ed, ml_key, slh_key) == "true", c, "valid");
    same(vouch::verify_dual(credential, ed, ml), c, "dual");
  }
  auto single = items_of(member(text, "singleCases"));
  for (auto& c : single) same(vouch::verify_proof(member(c, "credential"), ed), c, "valid");
  check(cases.size() >= 40 && single.size() >= 6 && failures == failures_before,
        "a proof set speaks for the issuer it names");
}

static void segment_vector_checks() {
  std::ifstream in("../../../test-vectors/robotics/segment_vector.json", std::ios::binary);
  if (!in) {
    check(false, "segment vector present");
    return;
  }
  std::ostringstream ss;
  ss << in.rdbuf();
  auto cases = items_of(member(ss.str(), "cases"));
  int failures_before = failures;
  for (auto& c : cases) {
    bool log = minify(member(c, "kind")) == "\"log\"";
    std::string tamper = member(c, "tamper");
    std::string key = member(c, "stateKey");
    std::string drop = member(c, "dropKeyBefore");
    auto segments = items_of(member(c, "segments"));
    auto expected = items_of(member(c, "expected"));
    std::string state;
    for (size_t k = 0; k < segments.size(); k++) {
      if (!tamper.empty() && !state.empty() && std::stoul(member(tamper, "before")) == k) {
        state = with_members(state, members_of(member(tamper, "set")));
      }
      std::vector<std::pair<std::string, std::string>> req = {{log ? "entries" : "embodiments", segments[k]}};
      if (!state.empty()) req.emplace_back("state", state);
      if (!key.empty() && (drop.empty() || k < std::stoul(drop))) req.emplace_back("stateKey", key);
      std::string out = vouch::robotics::call(log ? "verify_log_segment" : "check_no_fork_segment",
                                              with_members("{}", req));
      const std::string& exp = expected[k];
      std::vector<std::string> fields = {"ok", "reason"};
      if (!log) fields.push_back("conflict");
      for (auto& f : fields) {
        if (minify(member(out, f)) != minify(member(exp, f))) {
          std::printf("  segment %zu %s: %s\n", k, f.c_str(), member(out, f).c_str());
          failures++;
        }
      }
      if (!member(exp, "state").empty()) {
        if (minify(member(out, "state")) != "null") failures++;
        state.clear();
        continue;
      }
      state = member(out, "state");
      std::vector<std::string> sf = log ? std::vector<std::string>{"nextSeq", "lastHash", "check"}
                                        : std::vector<std::string>{"count", "digest", "check"};
      for (auto& f : sf) {
        if (minify(member(state, f)) != minify(member(exp, f))) failures++;
      }
    }
    std::string fin = member(c, "finish");
    if (!fin.empty()) {
      std::vector<std::pair<std::string, std::string>> req = {
          {"state", state}, {"head", member(fin, "head")}, {"count", member(fin, "count")}};
      if (!key.empty()) req.emplace_back("stateKey", key);
      std::string out = vouch::robotics::call("finish_log_segments", with_members("{}", req));
      std::string want = member(fin, "expected");
      if (minify(member(out, "ok")) != minify(member(want, "ok")) ||
          minify(member(out, "reason")) != minify(member(want, "reason"))) {
        failures++;
      }
    }
  }
  check(cases.size() >= 15 && failures == failures_before, "segment vector: every case, every segment");

  // The host's limits: refused above the hard ceiling, raised below it.
  std::string many = "{\"entries\":[0";
  for (int i = 0; i < 1000000; i++) many += ",0";
  many += "]}";
  bool refused = false;
  try {
    vouch::robotics::call("verify_safety_log", many);
  } catch (const std::exception& e) {
    refused = std::string(e.what()).find("more than 1000000 items") != std::string::npos;
  }
  check(refused, "default limit refuses 1,000,001 items");
  std::string raised = vouch::robotics::call_limited("verify_safety_log", many, 0, 2000000);
  check(raised.find("entry 0 is not an object") != std::string::npos, "raised limit reads 1,000,001 items");
  bool ceiling = false;
  try {
    vouch::robotics::call_limited("verify_safety_log", "{\"entries\":[]}", (1ULL << 30) + 1, 0);
  } catch (const std::exception& e) {
    ceiling = std::string(e.what()).find("hard ceiling") != std::string::npos;
  }
  check(ceiling, "limits above the hard ceiling are refused");
}

// ---- two proofs by default -------------------------------------------------
//
// A builder signs with the Ed25519 proof and an ML-DSA-44 proof beside it, and
// every check asks for both unless the caller opts out. These run the real
// defaults: no test switch.
static void both_proofs_checks() {
  namespace r = vouch::robotics;
  using Json = vouch::detail::Json;
  const std::string seed = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";
  const std::string pub = "7UkoxijRwsbq6QM4kFmVYSlZJzpcY/k2NsFGFKyHN9E=";
  const std::string issuer = "did:web:assessor.example.com";
  const std::string params =
      "{\"issuerDid\":\"did:web:assessor.example.com\",\"subjectDid\":\"did:web:r\","
      "\"maxForceN\":80.0,\"maxSpeedMps\":1.5,\"allowedZones\":[\"cell-3\"],"
      "\"validFrom\":\"2026-01-01T00:00:00Z\"";
  const std::string action = "{\"forceN\":10.0,\"speedMps\":0.2,\"zone\":\"cell-3\"}";
  const std::string keys = vouch::generate_mldsa();
  const std::string other = vouch::generate_mldsa();
  const std::string signer = ",\"mldsaSecretKey\":\"" + vouch::detail::json_string(keys, "secret_b64") +
                             "\",\"mldsaPublicKey\":\"" + vouch::detail::json_string(keys, "public_b64") +
                             "\"}";
  auto pin = [&](const std::string& multikey, const char* extra = "") {
    return "{\"mldsaKeys\":{\"" + issuer + "\":\"" + multikey + "\"}" + extra + "}";
  };
  const std::string pinned = pin(vouch::detail::json_string(keys, "multikey"));
  const std::string wrong = pin(vouch::detail::json_string(other, "multikey"));
  auto allowed = [&](const std::string& credential, const std::string& rule) {
    return r::check_signed_physical_action(credential, action, pub, issuer, "", rule)
               .find("\"ok\":true") != std::string::npos;
  };

  const std::string both = r::build_physical_scope_credential(seed, params + signer);
  const Json doc = Json::parse(both);
  const std::vector<Json>& proofs = doc.at("proof").as_list();
  check(proofs.size() == 2 && proofs[0].at("cryptosuite").as_text() == "eddsa-jcs-2022" &&
            proofs[1].at("cryptosuite").as_text() == "mldsa44-jcs-2024",
        "both proofs: a builder signs with the Ed25519 and the ML-DSA-44 proof");
  check(proofs[1].at("verificationMethod").as_text() == issuer + "#key-2",
        "both proofs: the ML-DSA proof names the issuer's #key-2");

  bool refused = false;
  try {
    r::build_physical_scope_credential(seed, params + "}");
  } catch (const vouch::VouchError& e) {
    refused = std::string(e.what()).find("postQuantum false") != std::string::npos;
  }
  check(refused, "both proofs: a builder without an ML-DSA key is refused");
  refused = false;
  try {
    r::build_physical_scope_credential(
        seed, params + ",\"mldsaPublicKey\":\"" + vouch::detail::json_string(keys, "public_b64") + "\"}");
  } catch (const vouch::VouchError&) {
    refused = true;
  }
  check(refused, "both proofs: half an ML-DSA key pair is refused");

  check(allowed(both, pinned), "both proofs: the pinned ML-DSA key passes the check");
  check(!allowed(both, ""), "both proofs: the default rule refuses without the ML-DSA key");
  check(!allowed(both, wrong), "both proofs: a wrong ML-DSA key is refused");
  check(allowed(both, kClassical), "both proofs: the opt-out reads the Ed25519 member");

  const std::string alone = r::build_physical_scope_credential(seed, params + ",\"postQuantum\":false}");
  check(Json::parse(alone).at("proof").find("cryptosuite") != nullptr,
        "both proofs: postQuantum false signs with the Ed25519 proof alone");
  check(!allowed(alone, ""), "both proofs: the Ed25519 proof alone is refused by default");
  check(allowed(alone, kClassical), "both proofs: the opt-out accepts the Ed25519 proof alone");
  check(!allowed(alone, pin(vouch::detail::json_string(keys, "multikey"), ",\"requirePostQuantum\":false")),
        "both proofs: a known ML-DSA key refuses the Ed25519 proof alone");

  // The set cut to its Ed25519 proof, and the ML-DSA proof with one byte changed.
  Json cut = Json::parse(both);
  Json first = Json::array();
  first.push(proofs[0]);
  cut.set("proof", std::move(first));
  check(!allowed(cut.dump(), pinned), "both proofs: a cut ML-DSA proof is refused");
  Json changed = Json::parse(both);
  Json ml = proofs[1];
  std::string value = ml.at("proofValue").as_text();
  value[value.size() / 2] = value[value.size() / 2] == 'A' ? 'B' : 'A';
  ml.set("proofValue", Json::text(value));
  Json set = Json::array();
  set.push(proofs[0]);
  set.push(std::move(ml));
  changed.set("proof", std::move(set));
  check(!allowed(changed.dump(), pinned), "both proofs: a changed ML-DSA byte is refused");

  // The handshake: each step carries both proofs, and build_confirm takes the
  // signer's ML-DSA keys in its params.
  const std::string b_seed = "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=";
  const std::string b_pub = "ypOsFwUYcHHWe4PH/w7+gQjo7EUwV113JoeTM9vavnw=";
  const std::string a_did = "did:web:a.example.com", b_did = "did:web:b.example.com";
  const std::string b_keys = vouch::generate_mldsa();
  auto signer_of = [](const std::string& k) {
    return "\"mldsaSecretKey\":\"" + vouch::detail::json_string(k, "secret_b64") +
           "\",\"mldsaPublicKey\":\"" + vouch::detail::json_string(k, "public_b64") + "\"";
  };
  auto pin_did = [](const std::string& did, const std::string& k) {
    return "{\"mldsaKeys\":{\"" + did + "\":\"" + vouch::detail::json_string(k, "multikey") + "\"}}";
  };
  const std::string now = "2026-06-01T00:00:00Z";
  const std::string policy = "{\"trustedDomains\":[],\"acceptUnknown\":true}";
  const std::string hello = r::build_hello(
      seed, "{\"fromDid\":\"" + a_did + "\",\"proposedScope\":[\"carry\"],\"nonce\":\"n1\",\"issuedAt\":\"" + now +
                "\"," + signer_of(keys) + "}");
  const std::string accept_params = "{\"fromDid\":\"" + b_did +
                                    "\",\"offeredScope\":[\"carry\"],\"sessionId\":\"s1\",\"validUntil\":"
                                    "\"2026-06-01T01:00:00Z\",\"created\":\"" + now + "\",\"helloFromDid\":\"" +
                                    a_did + "\"," + signer_of(b_keys) + "}";
  refused = false;
  try {
    r::build_accept(b_seed, hello, pub, policy, accept_params);
  } catch (const vouch::VouchError&) {
    refused = true;
  }
  check(refused, "handshake: the HELLO is refused without A's ML-DSA key");
  const std::string accept = r::build_accept(b_seed, hello, pub, policy, accept_params, pin_did(a_did, keys));
  check(Json::parse(accept).at("proof").as_list().size() == 2, "handshake: the ACCEPT carries both proofs");
  check(r::verify_accept(accept, b_pub, hello, "n1", policy, b_did, now) == "null",
        "handshake: the ACCEPT is refused without B's ML-DSA key");
  const std::string session = r::verify_accept(accept, b_pub, hello, "n1", policy, b_did, now, pin_did(b_did, b_keys));
  check(session != "null", "handshake: the ACCEPT verifies with B's ML-DSA key");
  refused = false;
  try {
    r::build_confirm(seed, a_did, session, now, "{}");
  } catch (const vouch::VouchError&) {
    refused = true;
  }
  check(refused, "handshake: build_confirm with no signer members is refused");
  const std::string confirm = r::build_confirm(seed, a_did, session, now, "{" + signer_of(keys) + "}");
  check(Json::parse(confirm).at("proof").as_list().size() == 2, "handshake: the CONFIRM carries both proofs");
  check(r::verify_confirm(confirm, pub, accept, a_did, now, pin_did(a_did, keys)) == "true",
        "handshake: the CONFIRM verifies with A's ML-DSA key");
  check(r::verify_confirm(confirm, pub, accept, a_did, now) == "false",
        "handshake: the CONFIRM is refused without A's ML-DSA key");
  const std::string confirm_alone = r::build_confirm(seed, a_did, session, now, "{\"postQuantum\":false}");
  check(r::verify_confirm(confirm_alone, pub, accept, a_did, now) == "false" &&
            r::verify_confirm(confirm_alone, pub, accept, a_did, now, kClassical) == "true",
        "handshake: an Ed25519-alone CONFIRM passes only with the opt-out");
}

// The reference a robot record gives to another signed record
// (test-vectors/robotics/proof_reference_vector.json).
static void proof_reference_checks() {
  using Json = vouch::detail::Json;
  const Json doc = Json::parse(read_file("../../../test-vectors/robotics/proof_reference_vector.json"));
  int ran = 0, agreed = 0;
  for (const Json& c : doc.at("cases").as_list()) {
    ran++;
    const Json& expect = c.at("expect");
    const std::string got = vouch::robotics::proof_reference(c.at("record").dump());
    if (got == (expect.is_null() ? std::string() : expect.as_text())) {
      agreed++;
    } else {
      std::printf("  proof reference mismatch: %s -> %s\n", c.at("name").as_text().c_str(), got.c_str());
    }
  }
  check(ran >= 13 && agreed == ran, "proof references match the vector");
}

int main() {
  // Edge facades (values from test-vectors/robotics/edge_vector.json, computed
  // by the Python reference).
  {
    namespace r = vouch::robotics;
    check(r::sparse_merkle_root("{\"revokedIds\":[\"cred-a\",\"cred-b\",\"cred-c\"]}") ==
              "{\"root\":\"u11Mc_fjTT_mzfosp7U5id1lBfh-V-wWfg2oTDt-7yrE\"}",
          "edge: sparse-Merkle root matches Python");
    check(r::epoch_gap_budget("{\"tier\":\"routine\"}") == "100", "edge: routine epoch gap is 100");
    check(r::integrity_authority_level("{\"cumulativeRisk\":0.5}") == "\"narrowed\"",
          "edge: integrity authority level narrowed");
    check(r::region_contains("{\"region\":{\"type\":\"sphere\",\"centerM\":[0,0,0],\"radiusM\":50},"
                             "\"position\":[60,0,0]}") == "false",
          "edge: point outside the sphere");
    const std::string params =
        "{\"relayDid\":\"did:web:edge-a.example.com\",\"subjectDid\":\"did:web:node\","
        "\"epoch\":100,\"nonce\":\"fx\",\"created\":\"2026-01-01T00:00:00Z\",\"postQuantum\":false}";
    std::string tok = r::build_freshness_token("YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=", params);
    check(tok.find("zX2VnxCc7mYoBrpuGMHPpgRua4cpBJ2FrucPztJDykZGvYsYrJW2sbKPgvp25o9AXTMdNw6KCwSySZcoMaMRnQGb") !=
              std::string::npos,
          "edge: freshness token signed byte for byte like Python");
  }

  // Raw C entry points added for the full robotics surface: config_hash and
  // is_pq match the Python reference.
  {
    char* err = nullptr;
    char* h = vouch_robotics_config_hash("{\"b\":1,\"a\":[2,\"x\"]}", &err);
    check(h != nullptr && std::string(h) == "uu7jnZnVYqG02Itr8xA6oRgXRg1qHsG7kfqitrEi-jXo",
          "C ABI config_hash matches Python");
    if (h) vouch_string_free(h);
    char* pq = vouch_robotics_is_pq("{\"proof\":{\"cryptosuite\":\"eddsa-jcs-2022\"}}", &err);
    check(pq != nullptr && std::string(pq) == "false", "C ABI is_pq on a classical proof");
    if (pq) vouch_string_free(pq);
    if (err) vouch_string_free(err);
    check(vouch::robotics::config_hash("{\"b\":1,\"a\":[2,\"x\"]}") ==
              "uu7jnZnVYqG02Itr8xA6oRgXRg1qHsG7kfqitrEi-jXo",
          "C++ wrapper config_hash matches Python");
  }

  // check_action: an in-scope action passes, an over-speed action fails.
  {
    // A signed scope from a fixed issuer seed (0x03 x 32) and its public key.
    const std::string seed = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";
    const std::string pub = "7UkoxijRwsbq6QM4kFmVYSlZJzpcY/k2NsFGFKyHN9E=";
    const std::string issuer = "did:web:assessor.example.com";
    std::string scope = vouch::robotics::build_physical_scope_credential(
        seed,
        "{\"issuerDid\":\"did:web:assessor.example.com\",\"subjectDid\":\"did:web:r\","
        "\"maxForceN\":80.0,\"maxSpeedMps\":1.5,"
        "\"maxSpeedNearHumansMps\":0.25,\"allowedZones\":[\"cell-3\"],"
        "\"validFrom\":\"2026-01-01T00:00:00Z\",\"postQuantum\":false}");

    std::string ok_action =
        "{\"forceN\":10.0,\"speedMps\":0.2,\"nearHumans\":true,\"zone\":\"cell-3\"}";
    std::string ok_result =
        vouch::robotics::check_signed_physical_action(scope, ok_action, pub, issuer, "", kClassical);
    check(ok_result.find("\"ok\":true") != std::string::npos, "action within scope allowed");

    std::string bad_action =
        "{\"speedMps\":1.2,\"nearHumans\":true,\"zone\":\"cell-3\"}";
    std::string bad_result =
        vouch::robotics::check_signed_physical_action(scope, bad_action, pub, issuer, "", kClassical);
    check(bad_result.find("\"ok\":false") != std::string::npos, "over-speed action denied");
    // A bare key never vouches for a did:web issuer, so the scope is not used.
    std::string bare = vouch::robotics::check_signed_physical_action(scope, ok_action, pub, "", "", kClassical);
    check(bare.find("\"ok\":false") != std::string::npos, "unbound scope key refused");
  }

  // check_conformance: a full set of four credentials conforms to the EU AI Act
  // high-risk profile.
  {
    std::string credentials =
        "["
        "{\"type\":[\"VerifiableCredential\",\"RobotIdentityCredential\"],"
        "\"credentialSubject\":{\"id\":\"did:web:r\",\"make\":\"Acme\",\"model\":\"AR-7\","
        "\"serial\":\"SN-1\",\"hardwareRoot\":{\"kind\":\"TPM\"}}},"
        "{\"type\":[\"VerifiableCredential\",\"ModelProvenanceAttestation\"],"
        "\"credentialSubject\":{\"id\":\"did:web:r\",\"vla\":{\"modelName\":\"M\","
        "\"weightsHash\":\"uW\",\"safetyPolicy\":\"uP\",\"configHash\":\"uC\"}}},"
        "{\"type\":[\"VerifiableCredential\",\"PhysicalCapabilityScope\"],"
        "\"credentialSubject\":{\"id\":\"did:web:r\",\"physicalScope\":{\"maxForceN\":80.0,"
        "\"maxSpeedMps\":1.5,\"maxSpeedNearHumansMps\":0.25,\"allowedZones\":[\"cell-3\"]}}},"
        "{\"type\":[\"VerifiableCredential\",\"RobotSafetyRecordCredential\"],"
        "\"credentialSubject\":{\"id\":\"did:web:r\",\"totalEvents\":2,\"logHead\":\"uHEAD\"}},"
        "{\"type\":[\"VerifiableCredential\",\"KillSwitchCredential\"],"
        "\"credentialSubject\":{\"id\":\"did:web:r\",\"command\":\"emergency_stop\"}}"
        "]";

    std::string report = vouch::robotics::check_conformance(credentials, "eu-ai-act-high-risk");
    check(report.find("\"conforms\":true") != std::string::npos, "profile conforms");
    check(report.find("\"totalCount\":5") != std::string::npos, "five requirements counted");
    // CONFORMS says the evidence covers the clauses this profile maps, which
    // is weaker than compliance with the regulation. Every report states how
    // well-sourced its clause references are.
    check(report.find("\"unverified-secondary\":5") != std::string::npos,
          "clause-citation provenance reported");

    // A heartbeat that reports an envelope breach is not evidence of having
    // stayed inside the envelope: presence alone must not satisfy the
    // continuous-monitoring requirement.
    std::string breaching =
        "[{\"type\":[\"VerifiableCredential\",\"RobotHeartbeatCredential\"],"
        "\"credentialSubject\":{\"motionDigest\":{\"withinEnvelope\":false}}}]";
    std::string breach_report =
        vouch::robotics::check_conformance(breaching, "iso-ts-15066");
    check(breach_report.find("\"conforms\":true") == std::string::npos,
          "a breaching heartbeat does not evidence monitoring");

    // UL 3300 is paywalled with no clause numbering available, so its entries
    // must never present as clauses an assessor can look up.
    std::string ul = vouch::robotics::check_conformance(credentials, "ul-3300");
    check(ul.find("\"descriptive\":4") != std::string::npos,
          "ul-3300 clauses are descriptive, not citable");
  }

  // The remaining checks drive the curated robotics C ABI against the shared
  // interop vector, verifying Python-minted credentials and chains.
  std::string v = load_vector();
  // A time inside every window the vector's grant, request, evidence, and
  // consent token share.
  const std::string now = "2026-01-01T00:05:00Z";

  // authorize_access: an operator grant plus a matching robot request authorizes
  // the door-open, checked offline under the operator and robot public keys.
  {
    std::string grant = field(v, "access_grant_credential");
    std::string request = field(v, "access_request_credential");
    std::string operator_pub = pub_b64_from_jwk(field(v, "access_operator_key"));
    std::string robot_pub = pub_b64_from_jwk(field(v, "access_robot_key"));

    // The request is checked against its 60 s age limit, so pass a time just
    // after it was made, and the DIDs each key is trusted for.
    std::string params = "{\"grant\":" + grant + ",\"request\":" + request +
                         ",\"now\":\"2026-01-01T00:00:30Z\",\"operatorDid\":\"" +
                         vouch::detail::json_string(grant, "issuer") + "\",\"robotDid\":\"" +
                         vouch::detail::json_string(request, "issuer") + "\"}";
    std::string result = vouch::robotics::authorize_access(params, operator_pub, robot_pub, kClassical);
    check(result.find("\"ok\":true") != std::string::npos, "access request authorized");
  }

  // verify_fused_attestation: the fused-perception attestation verifies under the
  // robot key and yields a non-null subject.
  {
    std::string cred = field(v, "fused_perception_attestation");
    std::string robot_pub = pub_b64_from_jwk(field(v, "robot_public_key_jwk"));
    std::string subject = vouch::robotics::verify_fused_attestation(
        cred, robot_pub, "", "did:web:robot.example.com", kClassical);
    check(subject != "null" && subject.find("\"fusionMethod\"") != std::string::npos,
          "fused attestation verified (subject non-null)");
  }

  // verify_wear_attestation: the latest link of the wear chain verifies under the
  // robot key and yields a non-null subject.
  {
    std::string chain = field(v, "wear_chain");
    // The wear chain is a JSON array; take its last link for a single-attestation
    // verify. The last element is the most-worn attestation.
    std::string latest = last_array_element(chain);
    std::string robot_pub = pub_b64_from_jwk(field(v, "robot_public_key_jwk"));
    std::string subject =
        vouch::robotics::verify_wear_attestation(latest, robot_pub, "did:web:robot.example.com", kClassical);
    check(subject != "null" && subject.find("\"wearLevel\"") != std::string::npos,
          "wear attestation verified (subject non-null)");

    // The whole history verifies at the vector's moment (the newest reading must
    // be fresh), and is refused once that reading is old or the start is cut.
    std::string now = field(v, "wear_now");
    std::string req = "{\"params\":{\"attestations\":" + chain +
                      ",\"robotDid\":\"did:web:robot.example.com\"},\"publicKey\":\"" + robot_pub +
                      "\",\"now\":" + now + ",\"requirePostQuantum\":false}";
    std::string whole = vouch::robotics::call("verify_wear_chain", req);
    check(top_field(whole, "ok") == "true", "wear chain verified at wear_now");
    std::string stale = "{\"params\":{\"attestations\":" + chain +
                        ",\"robotDid\":\"did:web:robot.example.com\"},\"publicKey\":\"" + robot_pub +
                        "\",\"now\":\"2026-03-01T00:00:00Z\",\"requirePostQuantum\":false}";
    check(top_field(vouch::robotics::call("verify_wear_chain", stale), "ok") == "false",
          "a stale wear chain is refused");
    std::vector<std::string> links = array_elements(chain);
    if (links.size() > 1) {
      std::string cut = "[";
      for (size_t i = 1; i < links.size(); i++) cut += (i > 1 ? "," : "") + links[i];
      cut += "]";
      std::string cut_req = "{\"params\":{\"attestations\":" + cut +
                            ",\"robotDid\":\"did:web:robot.example.com\"},\"publicKey\":\"" + robot_pub +
                            "\",\"now\":" + now + ",\"requirePostQuantum\":false}";
      check(top_field(vouch::robotics::call("verify_wear_chain", cut_req), "ok") == "false",
            "a wear chain cut at the start is refused");
    }
  }

  // attenuate_for_wear: narrowing the input scope for the wear level reproduces
  // the pinned expected scope exactly.
  {
    std::string scope = field(v, "wear_input_scope");
    std::string level = field(v, "wear_attenuation_level");
    std::string expected = field(v, "expected_attenuated_scope");
    std::string params = "{\"scope\":" + scope + ",\"wearLevel\":" + level + "}";
    std::string narrowed = vouch::robotics::attenuate_for_wear(params);

    // Compare on the numeric fields the core narrows; formatting of the objects
    // is otherwise identical (same key order, same passthrough fields).
    check(narrowed.find("\"maxForceN\":60.0") != std::string::npos &&
              narrowed.find("\"maxSpeedMps\":1.125") != std::string::npos &&
              narrowed.find("\"maxSpeedNearHumansMps\":0.1875") != std::string::npos,
          "attenuated scope reproduces expected narrowed limits");
    check(expected.find("\"maxForceN\": 60.0") != std::string::npos,
          "vector pins the expected narrowed force (sanity)");
  }

  // verify_consent_evidence: the robot-signed evidence verifies under the robot
  // key, with the bystander-signed token checked under the bystander key
  // (multibase) that the evidence commits to.
  {
    std::string evidence = field(v, "consent_evidence_credential");
    std::string token = field(v, "consent_token_credential");
    std::string robot_pub = pub_b64_from_jwk(field(v, "robot_public_key_jwk"));
    // bystanderKeys maps the token issuer DID to its multibase ('u') public key.
    std::string bystander_x = jwk_member(field(v, "consent_bystander_key"), "x");
    std::string bystander_did = vouch::detail::json_string(token, "issuer");

    std::string params = "{\"evidence\":" + evidence + ",\"consentTokens\":[" + token +
                         "],\"bystanderKeys\":{\"" + bystander_did + "\":\"u" + bystander_x +
                         "\"},\"robotDid\":\"did:web:robot.example.com\",\"now\":\"" + now +
                         "\"}";
    std::string subject = vouch::robotics::verify_consent_evidence(params, robot_pub, kClassical);
    check(subject != "null" && subject.find("\"basis\":\"explicit-consent\"") != std::string::npos,
          "consent evidence verified (subject non-null)");
  }

  // verify_continuity_chain: the cross-embodiment chain verifies under the single
  // agent key and ends on body-b.
  {
    std::string chain = field(v, "embodiment_chain");
    std::string agent_pub = pub_b64_from_jwk(field(v, "embodiment_agent_key"));
    std::string params = "{\"embodiments\":" + chain +
                         ",\"agentDid\":\"did:web:agent.example.com\"}";
    std::string result = vouch::robotics::verify_continuity_chain(params, agent_pub, kClassical);
    check(result.find("\"ok\":true") != std::string::npos, "continuity chain verified");
    check(result.find("did:web:body-b.example.com") != std::string::npos,
          "continuity chain ends on body-b");
  }

  // verify_handoff_chain: the custody chain verifies under the per-actor keys
  // (base64url) and ends on robot-b, starting from the pinned origin actor.
  {
    std::string chain = field(v, "custody_chain");
    std::string actor_keys = field(v, "custody_actor_keys");  // {did: {kty,crv,x}, ...}
    std::string origin = field(v, "custody_origin_actor");    // quoted DID string

    // Build publicKeys as {did: "base64url-x"}. The vector carries each actor key
    // as a JWK; the C ABI's handoff path wants the raw base64url ('x') per DID.
    std::string did_a = "did:web:robot-a.example.com";
    std::string did_b = "did:web:robot-b.example.com";
    // Each per-DID JWK object is nested; pull its "x" by scanning from the DID.
    auto jwk_x_for = [&](const std::string& did) {
      size_t d = actor_keys.find("\"" + did + "\"");
      std::string tail = actor_keys.substr(d);
      return jwk_member(tail, "x");
    };
    // The picker signs the first release, so its key is on file too.
    std::string did_p = "did:web:worker-jane.example.com";
    std::string public_keys = "{\"" + did_a + "\":\"" + jwk_x_for(did_a) + "\",\"" + did_b +
                              "\":\"" + jwk_x_for(did_b) + "\",\"" + did_p + "\":\"" +
                              jwk_x_for(did_p) + "\"}";

    std::string params = "{\"handoffs\":" + chain + ",\"publicKeys\":" + public_keys +
                         ",\"originActor\":" + origin + ",\"taskId\":" +
                         field(v, "custody_task_id") + "}";
    std::string result = vouch::robotics::verify_handoff_chain(params, kClassical);
    check(result.find("\"ok\":true") != std::string::npos, "custody handoff chain verified");
    check(result.find(did_b) != std::string::npos, "custody chain ends on robot-b");
  }

  parity_checks();
  edge_and_binding_checks();
  segment_vector_checks();
  scope_wrapper_checks();
  scope_vector_checks();
  proof_set_issuer_checks();
  both_proofs_checks();
  proof_reference_checks();

  if (failures == 0) {
    std::printf("ALL C++ ROBOTICS TESTS PASSED\n");
    return 0;
  }
  std::printf("%d FAILURE(S)\n", failures);
  return 1;
}
