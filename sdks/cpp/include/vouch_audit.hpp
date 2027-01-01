// The audit trail, outcomes, history, reasoned actions, limits on a
// permission and actions that wait (C++17, over the Rust core).
//
// Each function takes one JSON object as text and answers in JSON text. A
// member that is a signed record ("commitment", "credential", "context",
// "treeHead" ...) is that record's JSON text, so no number in it changes on
// the way. A signer is {"did", "verificationMethod", "created", "seed"}, the
// seed in standard base64. A request that cannot be used, or a rule that
// refuses to sign, throws VouchError.
//
// New in 5.1.0: signed records carry two signatures, Ed25519 and ML-DSA. A
// signer adds "mldsaSecretKey" and "mldsaPublicKey" (standard base64), or says
// "postQuantum": false to sign with the Ed25519 key alone; without either it is
// refused. A check takes "mldsaPublicKey" (a "u" Multikey) from you, never from
// the record, and "requirePostQuantum": false reads a record with one
// signature, made with 5.0.0 or older. Tree heads take "logMldsaPublicKey",
// and an attestation's commitment "committerMldsaPublicKey".
//
//   vouch::AuditTrail trail("audit.jsonl");
//   trail.append("tool_call", "did:web:agent", "files/a", "allow");
//   std::string head = trail.signed_head(signer_json);

#ifndef VOUCH_AUDIT_HPP
#define VOUCH_AUDIT_HPP

#include <ctime>
#include <functional>
#include <mutex>
#include <string>

#include "vouch.hpp"
#include "vouch_json.hpp"

namespace vouch {

namespace detail {

// The request for one rule: the caller's object with the rule's name. The
// text is read strictly, so a name given twice is refused.
inline std::string rule_call(char* (*fn)(const char*, char**), const char* rule,
                             const std::string& params_json) {
  try {
    detail::Json request = detail::Json::parse(params_json);
    if (request.find("fn") != nullptr) throw VouchError("the request holds a member \"fn\"");
    request.set("fn", detail::Json::text(rule));
    return json_call(fn, request.dump());
  } catch (const JsonError& error) {
    throw VouchError(error.what());
  }
}

inline std::string now_text() {
  std::time_t now = std::time(nullptr);
  std::tm utc{};
#ifdef _WIN32
  gmtime_s(&utc, &now);
#else
  gmtime_r(&now, &utc);
#endif
  char out[32];
  std::strftime(out, sizeof out, "%Y-%m-%dT%H:%M:%SZ", &utc);
  return out;
}

}  // namespace detail

// BEGIN rules
// -- The audit trail's signed papers, the public log, outcomes and history.

// {"document", "publicKey"}: is a signed export whole and signed by this key?
inline std::string verify_export(const std::string& params_json) {
  return detail::rule_call(vouch_accountability_rules, "verifyExport", params_json);
}

// {"signer", "reviewer", "actionRef", "decision", "note"?, "reviewedAt"?}: record that a person looked.
inline std::string build_oversight(const std::string& params_json) {
  return detail::rule_call(vouch_accountability_rules, "buildOversight", params_json);
}

// {"document", "publicKey"}: is it signed by this key?
inline std::string verify_oversight(const std::string& params_json) {
  return detail::rule_call(vouch_accountability_rules, "verifyOversight", params_json);
}

// {"entry" | "entryText" | "entryBytes"}: the digest a public log keeps.
inline std::string entry_digest(const std::string& params_json) {
  return detail::rule_call(vouch_accountability_rules, "entryDigest", params_json);
}

// {"digests"}: the root of the log.
inline std::string log_root(const std::string& params_json) {
  return detail::rule_call(vouch_accountability_rules, "logRoot", params_json);
}

// {"digests", "index", "treeSize"?}: that an entry is in the log.
inline std::string inclusion_proof(const std::string& params_json) {
  return detail::rule_call(vouch_accountability_rules, "inclusionProof", params_json);
}

// {"digests", "oldSize"}: that nothing was taken out of the log.
inline std::string consistency_proof(const std::string& params_json) {
  return detail::rule_call(vouch_accountability_rules, "consistencyProof", params_json);
}

// {"digests", "logId", "signer"}: the log signs where it stands.
inline std::string sign_tree_head(const std::string& params_json) {
  return detail::rule_call(vouch_accountability_rules, "signTreeHead", params_json);
}

// {"treeHead", "logPublicKey", "logId"?}.
inline std::string verify_tree_head(const std::string& params_json) {
  return detail::rule_call(vouch_accountability_rules, "verifyTreeHead", params_json);
}

// {"entry", "index", "treeHead", "proof", "logPublicKey", "logId"?}.
inline std::string check_inclusion(const std::string& params_json) {
  return detail::rule_call(vouch_accountability_rules, "checkInclusion", params_json);
}

// {"oldHead", "newHead", "proof", "logPublicKey", "logId"?}.
inline std::string check_consistency(const std::string& params_json) {
  return detail::rule_call(vouch_accountability_rules, "checkConsistency", params_json);
}

// {"signer", "claim", "settlement", ...}: say what you expect, before the action.
inline std::string commit_outcome(const std::string& params_json) {
  return detail::rule_call(vouch_accountability_rules, "commitOutcome", params_json);
}

// {"commitment", "publicKey"}.
inline std::string verify_commitment(const std::string& params_json) {
  return detail::rule_call(vouch_accountability_rules, "verifyCommitment", params_json);
}

// {"signer", "commitment", "outcome", ...}: sign what came of it.
inline std::string attest_outcome(const std::string& params_json) {
  return detail::rule_call(vouch_accountability_rules, "attestOutcome", params_json);
}

// {"attestation", "publicKey", "commitment"?, "committerPublicKey"?}.
inline std::string verify_attestation(const std::string& params_json) {
  return detail::rule_call(vouch_accountability_rules, "verifyAttestation", params_json);
}

// {"method", "reference", ...}: a proof that a commitment existed by a time.
inline std::string timestamp_anchor(const std::string& params_json) {
  return detail::rule_call(vouch_accountability_rules, "timestampAnchor", params_json);
}

// {"ledger", ...}: where the records of an agent are kept.
inline std::string accountability_pointer(const std::string& params_json) {
  return detail::rule_call(vouch_accountability_rules, "accountabilityPointer", params_json);
}

// {"did", "auditTrails"?, "auditHeads"?, "flightRecorders"?, "transparency"?, "grants"?, "vitalsDirs"?, "livePasses"?, "keys"?, "auditHeadKey"?, "auditHeadSigners"?, "logPublicKey"?, "mldsaKeys"?}: every record about one agent, each one checked.
inline std::string build_history(const std::string& params_json) {
  return detail::rule_call(vouch_trail_file, "history", params_json);
}

// {"did", "records"}: the history as a plain text table.
inline std::string render_table(const std::string& params_json) {
  return detail::rule_call(vouch_accountability_rules, "historyTable", params_json);
}

// -- Reasoned actions, limits on a permission, and actions that wait.

// sign an action together with its reason. With a "seed" it signs two proofs,
// Ed25519 and ML-DSA, and needs "mldsaSecretKey" and "mldsaPublicKey";
// "postQuantum": false signs with the Ed25519 key alone.
inline std::string sign_reasoned_action(const std::string& params_json) {
  return detail::rule_call(vouch_reasoning_rules, "signReasonedAction", params_json);
}

// why a reasoned action is refused, if it is. "mldsaPublicKey" (a Multikey) is
// the agent's ML-DSA key; the Ed25519 proof alone is refused unless
// "requirePostQuantum" is false and no ML-DSA key is given.
inline std::string check_reasoned_action(const std::string& params_json) {
  return detail::rule_call(vouch_reasoning_rules, "checkReasonedAction", params_json);
}

// {"justification", "credential", "publicKey", "mldsaPublicKey"?,
// "requirePostQuantum"?, "artifacts"?}: does the shown reason match the sealed one?
inline std::string verify_justification(const std::string& params_json) {
  return detail::rule_call(vouch_reasoning_rules, "verifyJustification", params_json);
}

// one link of a permission with limits.
inline std::string build_capability(const std::string& params_json) {
  return detail::rule_call(vouch_reasoning_rules, "buildCapability", params_json);
}

// {"caveat", "context"}: does this limit allow the action?
inline std::string evaluate_caveat(const std::string& params_json) {
  return detail::rule_call(vouch_reasoning_rules, "evaluateCaveat", params_json);
}

// {"chain"}: every limit of the chain.
inline std::string chain_caveats(const std::string& params_json) {
  return detail::rule_call(vouch_reasoning_rules, "chainCaveats", params_json);
}

// announce a big action, and start its waiting time.
inline std::string commit_intent(const std::string& params_json) {
  return detail::rule_call(vouch_reasoning_rules, "commitIntent", params_json);
}

// {"credential", "publicKey"}: is the announcement genuine?
inline std::string verify_intent(const std::string& params_json) {
  return detail::rule_call(vouch_reasoning_rules, "verifyIntent", params_json);
}

// stop an announced action.
inline std::string veto_intent(const std::string& params_json) {
  return detail::rule_call(vouch_reasoning_rules, "vetoIntent", params_json);
}

// say the waiting time is over and the action runs.
inline std::string execute(const std::string& params_json) {
  return detail::rule_call(vouch_reasoning_rules, "execute", params_json);
}

// may the action run? {"ok", "reason"}. A witness of the announcement time is required unless "requireWitness" is false; "minClass" and "minWaitSeconds" are your own rule.
inline std::string check_execution(const std::string& params_json) {
  return detail::rule_call(vouch_reasoning_rules, "checkExecution", params_json);
}
// END rules

// May this chain of limited permissions do this action? The request is
// {"chain": [link text], "context": text, "now"?, "clockSkewSeconds"?,
// "rootIssuer"? | "trustedRoot"?, "maxCaveats"?}; the answer is {"ok",
// "reason"}. key_of gives an issuer's key (a Multikey, or "" for none: a
// did:key then uses the key it holds). revoked says whether a link id or a
// DID is revoked; left out, nothing is. A lookup that throws refuses.
// Each link carries two signatures (new in 5.1.0): for an issuer, key_of gives
// the JSON text {"ed25519": Multikey or null, "mldsa": "u" Multikey}.
// "requirePostQuantum": false in the request reads links with one signature.
inline std::string verify_capability(
    const std::string& params_json,
    const std::function<std::string(const std::string&)>& key_of = nullptr,
    const std::function<bool(const std::string&)>& revoked = nullptr) {
  try {
    detail::Json request = detail::Json::parse(params_json);
    if (request.find("fn") != nullptr || request.find("answers") != nullptr) {
      throw VouchError("the request holds a member this function fills in");
    }
    request.set("fn", detail::Json::text("verifyCapability"));
    if (request.find("now") == nullptr) request.set("now", detail::Json::text(detail::now_text()));
    detail::Json keys = detail::Json::object();
    detail::Json gone = detail::Json::object();
    for (int round = 0; round < 4; round++) {
      detail::Json answers = detail::Json::object();
      answers.set("keys", keys);
      answers.set("revoked", gone);
      request.set("answers", answers);
      std::string out = detail::json_call(vouch_reasoning_rules, request.dump());
      const detail::Json got = detail::Json::parse(out);
      const detail::Json* ask = got.find("ask");
      if (ask == nullptr) return out;
      for (const detail::Json& did : ask->at("keys").as_list()) {
        detail::Json found;  // null: the host has none
        if (key_of) {
          try {
            found = detail::Json::text_or_null(key_of(did.as_text()));
          } catch (const std::exception&) {
            found = detail::Json::boolean(false);
          }
        }
        keys.set(did.as_text(), found);
      }
      for (const detail::Json& id : ask->at("revoked").as_list()) {
        bool is_revoked = false;
        if (revoked) {
          try {
            is_revoked = revoked(id.as_text());
          } catch (const std::exception&) {
            is_revoked = true;
          }
        }
        gone.set(id.as_text(), detail::Json::boolean(is_revoked));
      }
    }
    throw VouchError("the capability check still asks for more after its answers");
  } catch (const JsonError& error) {
    throw VouchError(error.what());
  }
}

// A file where each line is chained to the one before, so a changed or
// missing line shows. Programs in every language can share one trail.
class AuditTrail {
 public:
  // Open (a missing file is a new trail) and check every line. With a signed
  // head and its signer's keys, the file must hold at least what the head
  // covers. The head carries two signatures: give the signer's ML-DSA key, a
  // "u" Multikey, or require_post_quantum = false for a head with one, made
  // with 5.0.0 or older (both new in 5.1.0).
  explicit AuditTrail(const std::string& path, const std::string& signed_head = std::string(),
                      const std::string& public_key = std::string(),
                      const std::string& mldsa_public_key = std::string(), bool require_post_quantum = true)
      : path_(path) {
    detail::Json request = detail::Json::object();
    put(request, "path", path);
    put(request, "signedHead", signed_head);
    put(request, "publicKey", public_key);
    put_checking(request, mldsa_public_key, require_post_quantum);
    const detail::Json got = call("open", request);
    file_ = got.at("file").as_text();
    state_ = got.at("state").dump();
    proven_ = static_cast<unsigned long long>(got.at("provenCount").as_number());
  }

  // Write one entry and return {"line", "entryHash", "state"}. metadata_json
  // is a JSON object, or empty; the time is now unless given. An entry that
  // is refused (a whole number past 64 bits, say) writes nothing.
  std::string append(const std::string& action, const std::string& actor = std::string(),
                     const std::string& resource = std::string(),
                     const std::string& decision = std::string(),
                     const std::string& metadata_json = std::string(),
                     const std::string& timestamp = std::string()) {
    try {
      detail::Json entry = detail::Json::object();
      entry.set("action", detail::Json::text(action));
      put(entry, "actor", actor);
      put(entry, "resource", resource);
      put(entry, "decision", decision);
      if (!metadata_json.empty()) entry.set("metadata", detail::Json::parse(metadata_json));
      entry.set("timestamp", detail::Json::text(timestamp.empty() ? detail::now_text() : timestamp));
      std::lock_guard<std::mutex> hold(lock_);
      detail::Json request = detail::Json::object();
      request.set("file", detail::Json::text(file_));
      request.set("entry", entry);
      const detail::Json got = call("append", request);
      file_ = got.at("file").as_text();
      state_ = got.at("state").dump();
      detail::Json out = detail::Json::object();
      out.set("line", got.at("line"));
      out.set("entryHash", got.at("entryHash"));
      out.set("state", got.at("state"));
      return out.dump();
    } catch (const JsonError& error) {
      throw VouchError(error.what());
    }
  }

  // Where the chain stands: {"count", "head"}.
  std::string state() {
    std::lock_guard<std::mutex> hold(lock_);
    return state_;
  }
  // How many entries the signed head given at open covers.
  unsigned long long proven_count() const { return proven_; }

  // Read the file and check every line now.
  std::string verify(const std::string& signed_head = std::string(),
                     const std::string& public_key = std::string(),
                     const std::string& mldsa_public_key = std::string(), bool require_post_quantum = true) const {
    return read(path_, signed_head, public_key, mldsa_public_key, require_post_quantum);
  }

  // The state, signed: keep it apart from the trail, so a trail that was cut
  // short shows.
  std::string signed_head(const std::string& signer_json) {
    detail::Json request = detail::Json::object();
    request.set("state", detail::Json::parse(state()));
    request.set("signer", detail::Json::parse(signer_json));
    return accountability("signedHead", request);
  }

  // The whole trail as one signed document.
  std::string signed_export(const std::string& signer_json) const {
    const detail::Json read_back = detail::Json::parse(verify());
    const detail::Json& text = read_back.at("text");
    if (text.is_null()) throw VouchError("the trail does not read, so it is not exported");
    detail::Json request = detail::Json::object();
    request.set("text", text);
    request.set("signer", detail::Json::parse(signer_json));
    return accountability("signedExport", request);
  }

  // Check a trail you did not write: {"ok", "reasons", "brokenAt", "state",
  // "provenCount", "text", ...}.
  static std::string read(const std::string& path, const std::string& signed_head = std::string(),
                          const std::string& public_key = std::string(),
                          const std::string& mldsa_public_key = std::string(), bool require_post_quantum = true) {
    detail::Json request = detail::Json::object();
    put(request, "path", path);
    put(request, "signedHead", signed_head);
    put(request, "publicKey", public_key);
    put_checking(request, mldsa_public_key, require_post_quantum);
    return call("read", request).dump();
  }

  // Cut off a last line that a crash left half written. {"removed"}.
  static std::string truncate_torn_tail(const std::string& path) {
    detail::Json request = detail::Json::object();
    put(request, "path", path);
    return call("truncateTornTail", request).dump();
  }

 private:
  static void put(detail::Json& object, const char* name, const std::string& value) {
    if (!value.empty()) object.set(name, detail::Json::text(value));
  }
  static void put_checking(detail::Json& request, const std::string& mldsa_public_key, bool require_post_quantum) {
    put(request, "mldsaPublicKey", mldsa_public_key);
    request.set("requirePostQuantum", detail::Json::boolean(require_post_quantum));
  }
  static detail::Json call(const char* rule, detail::Json request) {
    request.set("fn", detail::Json::text(rule));
    return detail::Json::parse(detail::json_call(vouch_trail_file, request.dump()));
  }
  static std::string accountability(const char* rule, detail::Json request) {
    request.set("fn", detail::Json::text(rule));
    return detail::json_call(vouch_accountability_rules, request.dump());
  }

  std::string path_;
  std::string file_;
  std::string state_;
  unsigned long long proven_ = 0;
  std::mutex lock_;
};

}  // namespace vouch

#endif  // VOUCH_AUDIT_HPP
