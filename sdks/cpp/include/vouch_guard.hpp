// The Vouch Protocol guard for C++ (header only, C++17).
//
// A guard answers one question: may this call run? It needs a policy (a
// vouch-policy.json file, or rules written here) and the caller's credential.
//
//   vouch::Guard gate(vouch::Policy::load());            // vouch-policy.json
//   std::string row = gate.run(credential, vouch::Call("read_customer", "customers/7"),
//                              [&] { return read_customer(7); });  // or throws RefusedError
//
// The Rust core decides. This header reads the files and the clock, calls your
// functions, and hands their answers to the core. When anything goes wrong on
// the way, the answer is no.

#ifndef VOUCH_GUARD_HPP
#define VOUCH_GUARD_HPP

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <system_error>
#include <unordered_map>
#include <utility>
#include <vector>

#if !defined(_WIN32)
#include <fcntl.h>
#include <pwd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#include "vouch.hpp"
#include "vouch_json.hpp"
#include "vouch_replay.hpp"

namespace vouch {

// -- why a call was refused ------------------------------------------------------

// Every reason a guard can give, the same text in every language.
inline constexpr const char* REASON_NO_CREDENTIAL = "no credential";
inline constexpr const char* REASON_NOT_READABLE = "credential not readable";
inline constexpr const char* REASON_BODY_TOO_LARGE = "request body too large";
inline constexpr const char* REASON_UNTRUSTED_ISSUER = "untrusted issuer";
inline constexpr const char* REASON_DID_NOT_VERIFY = "credential did not verify";
inline constexpr const char* REASON_MISMATCH = "credential does not match request";
inline constexpr const char* REASON_ALREADY_USED = "credential already used";
inline constexpr const char* REASON_REVOKED = "credential revoked";
inline constexpr const char* REASON_SUSPENDED = "credential suspended";
inline constexpr const char* REASON_STATUS_UNAVAILABLE = "revocation status unavailable";
inline constexpr const char* REASON_GRANT_REVOKED = "grant revoked";
inline constexpr const char* REASON_GRANT_SUSPENDED = "grant suspended";
inline constexpr const char* REASON_GRANT_STATUS_UNAVAILABLE = "grant status unavailable";
inline constexpr const char* REASON_NOT_PROTECTED = "tool is not protected";
inline constexpr const char* REASON_BUSY = "too many credential checks in progress";
inline constexpr const char* REASON_BUSY_ISSUER =
    "too many credential checks in progress for this issuer";
inline constexpr const char* REASON_NO_SESSION = "no live session";
inline constexpr const char* REASON_LOW_TRUST = "trust below threshold";
inline constexpr const char* REASON_AUTHORITY = "authority not fresh";
inline constexpr const char* REASON_INTENT = "intent not fresh";
inline constexpr const char* REASON_UNKNOWN_DID = "unknown did";
inline constexpr const char* REASON_NO_MATCHING_RULE = "no matching rule";
inline constexpr const char* REASON_RESOURCE_OUTSIDE_SCOPE = "resource outside scope";
inline constexpr const char* REASON_INVALID_RESOURCE = "invalid resource";
inline constexpr const char* REASON_MALFORMED_RULES = "malformed rules";
// The policy requires an audit entry for every call, and this call's could not
// be written.
inline constexpr const char* REASON_AUDIT_NOT_WRITTEN = "audit not written";

inline constexpr const char* REASONS[] = {
    REASON_NO_CREDENTIAL,
    REASON_NOT_READABLE,
    REASON_BODY_TOO_LARGE,
    REASON_UNTRUSTED_ISSUER,
    REASON_DID_NOT_VERIFY,
    REASON_MISMATCH,
    REASON_ALREADY_USED,
    REASON_REVOKED,
    REASON_SUSPENDED,
    REASON_STATUS_UNAVAILABLE,
    REASON_GRANT_REVOKED,
    REASON_GRANT_SUSPENDED,
    REASON_GRANT_STATUS_UNAVAILABLE,
    REASON_NOT_PROTECTED,
    REASON_BUSY,
    REASON_BUSY_ISSUER,
    REASON_NO_SESSION,
    REASON_LOW_TRUST,
    REASON_AUTHORITY,
    REASON_INTENT,
    REASON_AUDIT_NOT_WRITTEN,
    REASON_UNKNOWN_DID,
    REASON_NO_MATCHING_RULE,
    REASON_RESOURCE_OUTSIDE_SCOPE,
    REASON_INVALID_RESOURCE,
    REASON_MALFORMED_RULES,
};

// The details this header gives by itself. All others come from the core.
inline constexpr const char* DETAIL_FAILED =
    "signature, issuer binding, or validity window failed";
inline constexpr const char* DETAIL_NOT_JSON = "not valid JSON";
inline constexpr const char* DETAIL_NOT_CANONICAL = "arguments cannot be canonicalized";
inline constexpr const char* DETAIL_CALL_AMOUNT =
    "the call's amount is not a finite number the guard can compare";

// -- errors ----------------------------------------------------------------------

// A policy cannot be used. No guard is made from it.
class PolicyError : public VouchError {
 public:
  explicit PolicyError(const std::string& message) : VouchError(message), errors_{message} {}
  // All the mistakes found, one line for each.
  explicit PolicyError(std::vector<std::string> errors)
      : VouchError(joined(errors)), errors_(std::move(errors)) {}
  const std::vector<std::string>& errors() const noexcept { return errors_; }

 private:
  static std::string joined(const std::vector<std::string>& errors) {
    std::string out;
    for (const std::string& line : errors) out += (out.empty() ? "" : "\n") + line;
    return out.empty() ? "the policy cannot be used" : out;
  }
  std::vector<std::string> errors_;
};

// -- the core --------------------------------------------------------------------

namespace guard_detail {

using detail::is_utf8;
using detail::Json;

// Ask the core one question. An error, or an answer that is not JSON, throws.
inline Json ask_core(char* (*entry)(const char*, char**), const char* fn, Json request) {
  request.set("fn", Json::text(fn));
  char* err = nullptr;
  char* answer = entry(request.dump().c_str(), &err);
  return Json::parse(detail::take(answer, err));
}

inline std::vector<std::string> error_lines(const Json& answer) {
  std::vector<std::string> out;
  for (const Json& line : answer.at("errors").as_list()) out.push_back(line.as_text());
  return out;
}

// -- files -------------------------------------------------------------------------

inline constexpr size_t kMaxFileBytes = 1 << 20;  // 1 MiB

// A file name as a shell reads it, for a command in a message.
inline std::string shell_quote(const std::string& text) {
  static const std::string plain =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_@%+=:,./-";
  if (!text.empty() && text.find_first_not_of(plain) == std::string::npos) return text;
  std::string out = "'";
  for (char c : text) out += c == '\'' ? std::string("'\"'\"'") : std::string(1, c);
  return out + "'";
}

#if !defined(_WIN32)

inline std::vector<std::string> split(const std::string& text, char between) {
  std::vector<std::string> out;
  std::string part;
  for (std::istringstream in(text); std::getline(in, part, between);) out.push_back(part);
  return out;
}

// True when a group has a member other than `owner`. A group that cannot be
// looked up counts as one that has.
inline bool group_has_others(gid_t gid, const std::string& owner) {
  std::ifstream file("/etc/group");
  std::string line;
  while (std::getline(file, line)) {
    const std::vector<std::string> parts = split(line, ':');
    if (parts.size() < 3 || parts[2] != std::to_string(gid)) continue;
    for (const std::string& member : split(parts.size() > 3 ? parts[3] : "", ',')) {
      if (!member.empty() && member != owner) return true;
    }
    return false;
  }
  return true;
}

// True when a user other than `uid` has the group as their main one. Such a
// user is not listed in /etc/group.
inline bool main_group_of_others(gid_t gid, uid_t uid) {
  std::ifstream file("/etc/passwd");
  if (!file) return true;
  std::string line;
  while (std::getline(file, line)) {
    const std::vector<std::string> parts = split(line, ':');
    if (parts.size() >= 4 && parts[3] == std::to_string(gid) && parts[2] != std::to_string(uid)) {
      return true;
    }
  }
  return file.bad();
}

inline bool owned_by_another(const struct stat& info) {
  return info.st_uid != geteuid() && info.st_uid != 0;
}

// True when a user other than the file's owner (and root) can change it. Group
// write is fine only on the owner's own private group.
inline bool others_can_write(const struct stat& info) {
  if (owned_by_another(info) || (info.st_mode & S_IWOTH) != 0) return true;
  if ((info.st_mode & S_IWGRP) == 0) return false;
  std::vector<char> space(1024);
  struct passwd entry {};
  struct passwd* owner = nullptr;
  int failed;
  while ((failed = getpwuid_r(info.st_uid, &entry, space.data(), space.size(), &owner)) == ERANGE &&
         space.size() < kMaxFileBytes) {
    space.resize(space.size() * 2);
  }
  if (failed != 0 || owner == nullptr || owner->pw_gid != info.st_gid) return true;
  return group_has_others(info.st_gid, owner->pw_name) ||
         main_group_of_others(info.st_gid, info.st_uid);
}

#endif

// Read a file only this user (or root) can change: a regular file of at most
// 1 MiB. Nothing when there is no such file. `kind` names it in the errors.
inline std::optional<std::string> read_own_file(const std::string& file, const std::string& kind) {
  const auto unreadable = [&](const std::string& why) {
    return PolicyError(file + ": cannot read the " + kind + " (" + why + ")");
  };
  const auto too_large = [&] { return PolicyError(file + ": " + kind + " is larger than 1 MiB"); };
  if (file.find('\0') != std::string::npos) throw PolicyError("the name of the " + kind + " holds a zero byte");
  std::string out;
#if defined(_WIN32)
  // The access rules of Windows are not checked.
  std::error_code problem;
  const auto status = std::filesystem::status(file, problem);
  if (status.type() == std::filesystem::file_type::not_found) return std::nullopt;
  if (!std::filesystem::is_regular_file(status)) throw unreadable("not a regular file");
  std::ifstream in(file, std::ios::binary);
  if (!in) throw unreadable("OSError");
  out.resize(kMaxFileBytes + 1);
  in.read(&out[0], static_cast<std::streamsize>(out.size()));
  if (in.bad()) throw unreadable("OSError");
  out.resize(static_cast<size_t>(in.gcount()));
#else
  const auto why = [](int code) -> std::string {
    return code == EACCES || code == EPERM ? "PermissionError" : "OSError";
  };
  struct Open {
    int fd;
    ~Open() {
      if (fd >= 0) close(fd);
    }
  } opened{::open(file.c_str(), O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC)};
  if (opened.fd < 0) {
    if (errno == ENOENT) return std::nullopt;
    throw unreadable(why(errno));
  }
  struct stat info {};
  if (fstat(opened.fd, &info) != 0) throw unreadable(why(errno));
  if (!S_ISREG(info.st_mode)) throw unreadable("not a regular file");
  if (others_can_write(info)) {
    throw PolicyError(file + ": " + kind + " can be changed by other users (" +
                      (owned_by_another(info) ? "it belongs to another user"
                                              : "to fix it, run: chmod go-w " + shell_quote(file)) +
                      ")");
  }
  char block[16384];
  for (;;) {
    const ssize_t got = read(opened.fd, block, sizeof block);
    if (got < 0 && errno == EINTR) continue;
    if (got < 0) throw unreadable(why(errno));  // never a part taken for the whole
    if (got == 0) break;
    out.append(block, static_cast<size_t>(got));
    if (out.size() > kMaxFileBytes) throw too_large();
  }
#endif
  if (out.size() > kMaxFileBytes) throw too_large();
  return out;
}

// Whether a name is there at all, even as a link that leads nowhere.
inline bool is_there(const std::string& file) {
  std::error_code problem;
  const auto type = std::filesystem::symlink_status(file, problem).type();
  return type != std::filesystem::file_type::not_found;
}

// The file of agents and grants this server revoked for itself. `vouch revoke`
// writes it, next to the policy file or where the policy says. The guard reads
// it once for each call, so a change counts from the next call on.
class RevokedList {
 public:
  RevokedList() = default;  // a policy written in code that names no list
  RevokedList(std::string policy_file, std::string named)
      : policy_file_(std::move(policy_file)), named_(std::move(named)) {
    if (!policy_file_.empty() || !named_.empty()) folder_ = std::filesystem::current_path();
  }

  // The list's text, or nothing when this server has no list. It throws when
  // the list cannot be read, or when there was one and it is gone.
  std::optional<std::string> read() const {
    if (folder_.empty()) return std::nullopt;
    const std::string file = path();
    std::optional<std::string> text = read_own_file(file, "revoked list");
    std::lock_guard<std::mutex> lock(seen().mutex);
    std::set<std::string>& files = seen().files;
    if (!text) {
      if (named_.empty() && !is_there(file) && files.count(file) == 0 &&
          files.count(policy_file_) == 0) {
        return std::nullopt;
      }
      throw PolicyError(file +
                        ": the revoked list is not there, so every call is refused. Put the file "
                        "back. If there never was one, start it: vouch revoke --new-list");
    }
    files.insert(file);
    if (!policy_file_.empty()) files.insert(policy_file_);
    if (!is_utf8(*text)) throw PolicyError(file + ": the revoked list is not UTF-8 text");
    return text;
  }

  // Where Guard::revoke changes the list: the policy's file, or else the list
  // a policy written in code names, at the place this guard reads it. With
  // neither, the core says the policy is in memory.
  void place(Json& request) const {
    request.set("policy", policy_file_.empty() ? Json() : Json::text(policy_file_));
    request.set("list", !policy_file_.empty() || named_.empty() ? Json() : Json::text(path()));
  }

 private:
  // What this process has read. A list that was there once must stay.
  struct Seen {
    std::mutex mutex;
    std::set<std::string> files;
  };
  static Seen& seen() {
    static Seen one;
    return one;
  }

  // The folder is the one of the file a link leads to, so the command and the
  // server always mean one place. Only the system knows where a path with a link
  // in it leads, so no path is ever shortened as text.
  std::string path() const {
    namespace fs = std::filesystem;
    const fs::path name = named_.empty() ? "vouch-revoked.json" : named_;
    if (name.is_absolute()) return name.string();
    fs::path folder = folder_;
    if (!policy_file_.empty()) {
      std::error_code problem;
      folder = fs::path(policy_file_).parent_path();
      const fs::path real = fs::canonical(policy_file_, problem);
      if (!problem) {
        folder = real.parent_path();
      } else {
        const fs::path real_folder = fs::canonical(folder, problem);
        if (!problem) folder = real_folder;
      }
    }
    return (folder / name).string();
  }

  std::string policy_file_;
  std::string named_;
  std::filesystem::path folder_;
};

// The newest version of each did:webvh DID this process has verified. The log of
// such a DID only grows, so a log without the version seen before is an old one,
// and the core refuses it. Every guard shares one record.
//
// It keeps 65,536 DIDs and then forgets the one used longest ago. A DID the
// policy names is never forgotten.
class DidVersions {
 public:
  static DidVersions& shared() {
    static DidVersions one;
    return one;
  }

  void never_forget(const std::string& did) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (named_.count(did) == 0) named_[did] = find(did);
  }

  // The newest version seen, or empty text.
  std::string newest(const std::string& did) {
    std::lock_guard<std::mutex> lock(mutex_);
    return find(did);
  }

  // Remember a version the core verified. False when a later one was seen, or
  // another one with the same number.
  bool keep(const std::string& did, const std::string& version) {
    const long number = number_of(version);
    std::lock_guard<std::mutex> lock(mutex_);
    const std::string now = find(did);
    if (!now.empty() && number_of(now) >= number) return now == version;
    const auto named = named_.find(did);
    if (named != named_.end()) {
      named->second = version;
    } else if (const auto old = places_.find(did); old != places_.end()) {
      old->second->second = version;
    } else {
      recent_.emplace_front(did, version);
      places_[did] = recent_.begin();
      if (recent_.size() > kMost) {
        places_.erase(recent_.back().first);
        recent_.pop_back();
      }
    }
    return true;
  }

  // Forget everything, for a test.
  void clear() {
    std::lock_guard<std::mutex> lock(mutex_);
    named_.clear();
    places_.clear();
    recent_.clear();
  }

  static constexpr size_t kMost = 65536;

 private:
  // The number a versionId starts with, such as 3 in "3-QmHash".
  static long number_of(const std::string& version) {
    const size_t digits = version.find_first_not_of("0123456789");
    if (version[0] == '0' || digits == 0 || digits > 9 || version[digits] != '-') {
      throw VouchError("the core gave a did:webvh version that cannot be read");
    }
    return std::stol(version.substr(0, digits));
  }

  // The caller holds the lock.
  std::string find(const std::string& did) {
    const auto named = named_.find(did);
    if (named != named_.end()) return named->second;
    const auto place = places_.find(did);
    if (place == places_.end()) return std::string();
    recent_.splice(recent_.begin(), recent_, place->second);
    return place->second->second;
  }

  using Recent = std::list<std::pair<std::string, std::string>>;  // {DID, version}, last used first
  std::mutex mutex_;
  std::map<std::string, std::string> named_;
  Recent recent_;
  std::unordered_map<std::string, Recent::iterator> places_;
};

// "90s", "5m", "1h" or "30d" in seconds.
inline std::chrono::seconds duration_of(const std::string& text) {
  static const std::map<char, int64_t> units = {{'s', 1}, {'m', 60}, {'h', 3600}, {'d', 86400}};
  const auto unit = text.empty() ? units.end() : units.find(text.back());
  if (unit == units.end() || text.size() < 2 || text.size() > 10 ||
      text.find_first_not_of("0123456789") != text.size() - 1) {
    throw VouchError("a duration in the policy cannot be read");
  }
  return std::chrono::seconds(std::stoll(text.substr(0, text.size() - 1)) * unit->second);
}

// A moment as protocol time, such as 2026-12-24T10:00:00.123456Z.
inline std::string protocol_time(std::chrono::system_clock::time_point moment) {
  using std::chrono::microseconds;
  const auto whole = std::chrono::floor<std::chrono::seconds>(moment);
  const auto rest = std::chrono::duration_cast<microseconds>(moment - whole).count();
  const std::time_t seconds = std::chrono::system_clock::to_time_t(whole);
  std::tm utc{};
#if defined(_WIN32)
  const bool ok = gmtime_s(&utc, &seconds) == 0;
#else
  const bool ok = gmtime_r(&seconds, &utc) != nullptr;
#endif
  if (!ok) throw VouchError("the clock gave a time that cannot be written");
  char out[128];
  std::snprintf(out, sizeof out, "%04d-%02d-%02dT%02d:%02d:%02d.%06dZ", utc.tm_year + 1900,
                utc.tm_mon + 1, utc.tm_mday, utc.tm_hour, utc.tm_min, utc.tm_sec,
                static_cast<int>(rest));
  return out;
}

}  // namespace guard_detail

// -- the policy ------------------------------------------------------------------

// What the rules alone say about one call, with no credential checked.
struct RuleDecision {
  bool allow = false;
  std::string reason;
  std::string rule_id;
  std::string tier;
};

// Who may call, and what they may do. The core reads it and fills in the
// defaults, so a mistake gives the same message in every language.
class Policy {
 public:
  // Read the policy file: `path`, else the one VOUCH_POLICY names, else
  // ./vouch-policy.json. Only this user (or root) may be able to change it.
  static Policy load(const std::string& path = std::string()) {
    const std::string file = where(path);
    std::string ending = std::filesystem::path(file).extension().string();
    for (char& c : ending) c = c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
    if (ending == ".yaml" || ending == ".yml") {
      throw PolicyError(file + ": the C++ SDK reads a policy as JSON only. Write it as vouch-policy.json");
    }
    const std::optional<std::string> raw = guard_detail::read_own_file(file, "policy file");
    if (!raw) {
      throw PolicyError(file + ": there is no such file. To make it: pip install vouch-protocol, then vouch policy init " +
                        guard_detail::shell_quote(file) + " --root yourcompany.com");
    }
    return Policy(from_text(*raw), file, std::filesystem::absolute(file).string());
  }

  // Read a policy from its text, as the file holds it.
  static Policy from_json(const std::string& text) {
    return Policy(from_text(text), "<memory>", std::string());
  }

  // The policy with every default filled in.
  std::string to_json() const { return effective_.dump(); }
  // Where it came from.
  const std::string& source() const { return source_; }

  // Ask the rules alone. `chain` is the DIDs of the caller's grants, root
  // first. Leave it out when you do not know it: then every "except" holds.
  RuleDecision check(const std::string& did, const std::string& action, const std::string& target,
                     const std::string& resource,
                     const std::optional<std::vector<std::string>>& chain = std::nullopt) const try {
    using guard_detail::Json;
    Json request = Json::object();
    request.set("policy", Json::text(text_));
    request.set("did", Json::text(did));
    request.set("action", Json::text(action));
    request.set("target", Json::text(target));
    request.set("resource", Json::text(resource));
    if (chain) {
      Json& dids = request.set("chain", Json::array());
      for (const std::string& one : *chain) dids.push(Json::text(one));
    }
    const Json answer = guard_detail::ask_core(vouch_policy_rules, "check", std::move(request));
    RuleDecision out;
    out.reason = answer.at("reason").as_text();
    out.rule_id = answer.at("ruleId").as_text_or_empty();
    out.tier = answer.at("tier").as_text_or_empty();
    out.allow = answer.at("allow").as_boolean();
    return out;
  } catch (const JsonError& e) {
    throw PolicyError(e.what());
  }

 private:
  friend class Guard;
  friend class Rules;

  static std::string where(const std::string& path) {
    if (!path.empty()) return path;
    // A path that is named is used even when nothing is there, so a typing
    // mistake is an error and never another policy.
    const char* env = std::getenv("VOUCH_POLICY");
    const std::string named = env != nullptr ? env : "";
    const size_t start = named.find_first_not_of(" \t\r\n\f\v");
    if (start != std::string::npos) {
      return named.substr(start, named.find_last_not_of(" \t\r\n\f\v") - start + 1);
    }
    if (guard_detail::is_there("vouch-policy.json")) return "vouch-policy.json";
    throw PolicyError(
        "no policy file: pass one in code, set VOUCH_POLICY, or put vouch-policy.json in the working "
        "directory. To write one: pip install vouch-protocol, then vouch policy init --root yourcompany.com");
  }

  static guard_detail::Json from_text(const std::string& raw) {
    guard_detail::Json request = guard_detail::Json::object();
    request.set("textB64",
                guard_detail::Json::text(detail::base64_encode(std::vector<uint8_t>(raw.begin(), raw.end()))));
    return request;
  }

  // `request` holds the policy, as the file's bytes or as a document.
  Policy(guard_detail::Json request, std::string source, std::string file) try
      : source_(std::move(source)) {
    using guard_detail::Json;
    request.set("source", Json::text(source_));
    const char* env = std::getenv("VOUCH_REPLAY_STORE");
    request.set("replayStoreEnv", Json::text_or_null(env != nullptr ? env : ""));
    const Json answer = guard_detail::ask_core(vouch_policy_rules, "load", std::move(request));
    std::vector<std::string> errors = guard_detail::error_lines(answer);
    if (!errors.empty()) throw PolicyError(std::move(errors));
    text_ = answer.at("text").as_text();
    effective_ = answer.at("policy");
    file_ = file;
    const Json* named = effective_.at("checks").find("revokedList");
    revoked_ = guard_detail::RevokedList(std::move(file),
                                         named != nullptr ? named->as_text_or_empty() : std::string());
  } catch (const JsonError& e) {
    throw PolicyError(e.what());
  }

  std::string source_;
  std::string text_;  // what the core reads
  std::string file_;  // the policy file's whole path, empty for a policy in code
  guard_detail::Json effective_;
  guard_detail::RevokedList revoked_;
};

// What a rule may say beside its action and resource.
struct RuleOptions {
  std::string target;               // when it is not the one Rules was given
  std::string tier;                 // "routine", "sensitive" or "critical"
  std::string id;                   // a name for the rule, shown in each decision
  std::string did = "*";            // whose calls: every caller the policy trusts
  std::vector<std::string> except;  // resources the rule does not cover
};

// Rules written in code, with the same checks as the policy file:
//
//   auto rules = vouch::Rules("crm").trusted_root(boss_did)
//                    .allow("read_customer", "customers/**");
//
// Nothing is allowed until a rule allows it. Each call gives back new rules and
// leaves the old ones as they were.
class Rules {
 public:
  explicit Rules(const std::string& target = std::string()) try {
    using guard_detail::Json;
    document_ = Json::object();
    document_.set("version", Json::integer(1));
    if (!target.empty()) document_.set("target", Json::text(target));
    document_.set("rules", Json::array());
  } catch (const JsonError& e) {
    throw PolicyError(e.what());
  }

  // Start from a policy's text, for the parts that have no call here.
  static Rules from_json(const std::string& text) try {
    Policy(Policy::from_text(text), "<rules>", std::string());  // throws on a mistake
    Rules out;
    out.document_ = guard_detail::Json::parse(text);
    return out;
  } catch (const JsonError& e) {
    throw PolicyError(e.what());
  }

  // Who may start a chain of grants: one DID, or a list of them.
  [[nodiscard]] Rules trusted_root(const std::string& did) const { return trusted_roots({did}); }
  [[nodiscard]] Rules trusted_roots(const std::vector<std::string>& dids) const {
    return trust("roots", dids, "name the trusted root once, as trusted_root or trusted_roots, not both");
  }
  // Who may call without a grant.
  [[nodiscard]] Rules issuers(const std::vector<std::string>& dids) const {
    return trust("issuers", dids, "name the issuers once, as one list");
  }

  // Allow `action` on `resource`, a pattern such as "customers/**".
  [[nodiscard]] Rules allow(const std::string& action, const std::string& resource,
                            const RuleOptions& options = RuleOptions()) const try {
    using guard_detail::Json;
    Json entry = Json::object();
    entry.set("action", Json::text(action));
    entry.set("resource", Json::text(resource));
    if (!options.target.empty()) entry.set("target", Json::text(options.target));
    if (!options.tier.empty()) entry.set("tier", Json::text(options.tier));
    if (!options.id.empty()) entry.set("id", Json::text(options.id));
    if (!options.except.empty()) {
      Json& except = entry.set("except", Json::array());
      for (const std::string& one : options.except) except.push(Json::text(one));
    }
    Json request = Json::object();
    request.set("document", document_);
    request.set("did", Json::text(options.did));
    request.set("entry", std::move(entry));
    const Json answer = guard_detail::ask_core(vouch_policy_rules, "allow", std::move(request));
    if (answer.find("errors") != nullptr) throw PolicyError(guard_detail::error_lines(answer));
    Rules out;
    out.document_ = answer.at("document");
    return out;
  } catch (const JsonError& e) {
    throw PolicyError(e.what());
  }

  // The policy these rules make.
  Policy policy() const {
    guard_detail::Json request = guard_detail::Json::object();
    request.set("document", document_);
    return Policy(std::move(request), "<rules>", std::string());
  }

  // The rules as vouch-policy.json holds them.
  std::string to_json() const { return document_.dump(); }

 private:
  Rules trust(const char* name, const std::vector<std::string>& dids, const char* twice) const try {
    using guard_detail::Json;
    Json list = Json::array();
    for (const std::string& did : dids) list.push(Json::text(did));
    const Json* old = document_.find("trust");
    Json section = old != nullptr ? *old : Json::object();
    if (section.find(name) != nullptr) throw PolicyError(twice);
    section.set(name, std::move(list));
    Rules out(*this);
    out.document_.set("trust", std::move(section));
    return out;
  } catch (const JsonError& e) {
    throw PolicyError(e.what());
  }

  guard_detail::Json document_;
};

// -- the guard -------------------------------------------------------------------

// One call, as the guard sees it.
struct Call {
  Call(std::string action_name, std::string resource_text)
      : action(std::move(action_name)), resource(std::move(resource_text)) {}

  std::string action;    // the tool or function the credential must name
  std::string resource;  // what it acts on, exactly as the credential says it

  // The rest is optional. Text that is set counts, also when it is empty.
  std::optional<std::string> target;            // your service, when it is not the policy's target
  std::optional<std::string> tier;              // "routine", "sensitive" or "critical"; else the rule's
  std::optional<double> amount;                 // what the call spends; the credential must say the same
  bool consume = true;                          // false for a document that may be shown many times
  std::optional<std::string> session_voucher;   // a SessionVoucher that came with the call, as JSON
  std::optional<std::string> resource_as_sent;  // a second text for the same call that counts too
  std::optional<std::string> resource_error;    // why there is no resource: the call is refused
  std::optional<std::string> peer_spiffe_id;    // the caller's SPIFFE ID; a guard that cannot check it refuses
  std::optional<std::string> log_resource;      // what the log line shows in place of the resource
};

// The guard's answer. Read allowed() and nothing else to decide. Empty text
// means there is none.
class Decision {
 public:
  bool allowed() const noexcept { return allowed_; }
  explicit operator bool() const noexcept { return allowed_; }

  const std::string& reason() const { return reason_; }    // why it was refused
  const std::string& detail() const { return detail_; }    // more about the reason
  const std::string& help() const { return help_; }        // what the caller can do next
  const std::string& code() const { return code_; }        // for your own log and tests
  const std::string& note() const { return note_; }        // for your own log, never for the caller
  const std::string& issuer() const { return issuer_; }    // the DID that signed
  const std::string& rule_id() const { return rule_id_; }  // the rule that allowed it
  const std::string& tier() const { return tier_; }
  const std::string& passport_json() const { return passport_; }  // the verified credential

  // After check_tool_call, on a yes: the tool and the arguments that were
  // checked. Run these, not the ones in the request.
  const std::string& tool() const { return tool_; }
  const std::string& arguments_json() const { return arguments_; }

  // The refusal as JSON, to send back to the caller of `tool_name`.
  std::string refusal_json(const std::string& tool_name) const {
    using guard_detail::Json;
    Json out = Json::object();
    out.set("error", Json::text("refused"));
    out.set("reason", Json::text(reason_));
    out.set("tool", Json::text(guard_detail::is_utf8(tool_name) ? tool_name : std::string()));
    if (!detail_.empty()) out.set("detail", Json::text(detail_));
    if (!help_.empty()) out.set("help", Json::text(help_));
    return out.dump();
  }

 private:
  friend class Guard;

  Decision() = default;

  // Read one decision of the core. This is the one place a call is allowed:
  // the core says "allowed": true, at a step where it may say so.
  Decision(const guard_detail::Json& from, bool may_allow) {
    reason_ = from.at("reason").as_text_or_empty();
    detail_ = from.at("detail").as_text_or_empty();
    help_ = member(from, "help");
    code_ = member(from, "code");
    note_ = member(from, "note");
    issuer_ = member(from, "issuer");
    rule_id_ = member(from, "ruleId");
    tier_ = member(from, "tier");
    log_ = from.at("log").as_text();
    const guard_detail::Json* passport = from.find("passport");
    if (passport != nullptr && !passport->is_null()) passport_ = passport->dump();
    const bool yes = from.at("allowed").as_boolean();
    if (yes && !may_allow) throw VouchError("the core allowed a call at a step that cannot");
    allowed_ = yes;
  }
  static std::string member(const guard_detail::Json& from, const char* name) {
    const guard_detail::Json* found = from.find(name);
    return found != nullptr ? found->as_text_or_empty() : std::string();
  }

  // A refusal this header gives by itself, in fixed words.
  static Decision refused(const char* reason, const char* detail, const char* note) {
    Decision out;
    out.reason_ = reason;
    out.detail_ = detail;
    out.note_ = note;
    out.help_ = help_for(reason, detail);
    out.log_ = std::string("DENY   -  -  -  ") + reason + " (" + detail + ") [" + note + "]";
    return out;
  }

  bool allowed_ = false;
  std::string reason_, detail_, help_, code_, note_, issuer_, rule_id_, tier_, passport_, log_;
  std::string tool_, arguments_;
};

// A guarded function did not run. The message is the reason; help() says what
// the caller can do next.
class RefusedError : public VouchError {
 public:
  explicit RefusedError(const Decision& decision)
      : VouchError(decision.reason().empty() ? "refused" : decision.reason()) {}
};

// Where a guard records each decision, set in code (new in 4.5.0). It wins
// over the policy's "audit".
//
// By default a guard writes one entry for each decision, allowed or refused,
// to vouch-audit.jsonl next to the policy file (or in the current folder for
// a policy written in code), before its answer goes back. Read it with
// `vouch history <DID>`. An entry never holds a call's arguments or a secret.
//
//   options.audit = vouch::Audit::off();                                // record nothing
//   options.audit = vouch::Audit::file("logs/audit.jsonl");             // record here
//   options.audit = vouch::Audit::file("logs/audit.jsonl").required();  // and refuse a call it cannot record
//   options.audit = vouch::Audit::default_place().required();           // the default file, required
class Audit {
 public:
  // Record nothing.
  static Audit off() {
    Audit out;
    out.off_ = true;
    return out;
  }
  // Record in this file: next to the policy file when it is not a whole path.
  // A guard whose named file cannot be written does not start.
  static Audit file(std::string path) {
    Audit out;
    out.file_ = std::move(path);
    return out;
  }
  // Record in the default place, vouch-audit.jsonl next to the policy file.
  static Audit default_place() { return Audit(); }

  // Refuse a call whose entry could not be written (REASON_AUDIT_NOT_WRITTEN).
  [[nodiscard]] Audit required() const {
    Audit out(*this);
    out.off_ = false;
    out.required_ = true;
    return out;
  }

 private:
  friend class Guard;
  Audit() = default;

  // The setting as the core reads it.
  guard_detail::Json given() const {
    using guard_detail::Json;
    if (off_) return Json::boolean(false);
    Json out = Json::object();
    if (file_) out.set("file", Json::text(*file_));
    if (required_) out.set("required", Json::boolean(true));
    return out;
  }

  bool off_ = false;
  std::optional<std::string> file_;
  bool required_ = false;
};

// Everything here is optional. The guard calls these functions from every
// thread that asks it something. One that throws counts as no answer.
struct GuardOptions {
  // Where used credentials are remembered. Default: this program's memory.
  std::shared_ptr<ReplayStore> replay_store;

  // These fetch over the network, and give back the text they got. Use https
  // only, do not follow redirects, and limit the time and the size. Without
  // one, a credential that needs it is refused.
  std::function<std::string(const std::string& did)> fetch_document;     // a DID document
  std::function<std::string(const std::string& did)> fetch_did_log;      // a did:webvh log
  std::function<std::string(const std::string& url)> fetch_status_list;  // a status list
  // A status list you kept from an earlier fetch, or empty text. When it cannot
  // be used any more, the guard calls fetch_status_list.
  std::function<std::string(const std::string& url)> kept_status_list;

  // What you know about the caller, by its DID. A policy can ask for these.
  std::function<std::string(const std::string& did)> authority_source;  // its authority facts, as JSON
  std::function<std::string(const std::string& did)> last_pulse;  // its last heartbeat's time, or empty
  // Its authority epoch, from each authority that gave one, as JSON such as
  // {"by": {"did:web:authority.example": 7}}.
  std::function<std::string(const std::string& did)> epochs;
  std::string escrow_key;  // the escrow's Ed25519 public key (a Multikey), for sealed reasons

  // The time now. Default: the system clock.
  std::function<std::chrono::system_clock::time_point()> clock;
  // Gets one line for each decision, safe to write to a log as it is. The
  // guard's own notes, such as where it records, go to std::clog.
  std::function<void(const std::string& line)> log;

  // Where the guard records each decision. Default: as the policy says, which
  // is vouch-audit.jsonl next to the policy file.
  std::optional<Audit> audit;
};

// -- stopping an agent from code (new in 4.5.0) -------------------------------------

// What a call to revoke, or to let in again, came to.
struct RevokeResult {
  std::string stopped;                       // the agent's DID, or the grant ("the grant from A to B")
  std::optional<std::string> path;           // the revoked list; none when nothing had to be done
  bool changed = false;                      // whether the list now differs
  std::optional<std::string> undo;           // the call that undoes this one; none when nothing was done
  std::string message;                       // what the terminal says
  std::map<std::string, std::string> entry;  // the list's entry for it
};

// One entry of the revoked list: "did" or "grant", "at", and what else it says.
using RevokedEntry = std::map<std::string, std::string>;

namespace guard_detail {

// `what` as text: a DID, a web address or a grant's digest, and a grant's
// JSON text (it starts with { or [) as JSON. Text is never a file's name: a
// grant's file is given as a path (set_grant_file).
inline void set_what(Json& request, const std::string& what) {
  const size_t start = what.find_first_not_of(" \t\r\n\f\v");
  try {
    if (start != std::string::npos && (what[start] == '{' || what[start] == '[')) {
      try {
        request.set("what", Json::parse(what));
      } catch (const JsonError& e) {
        throw PolicyError(std::string("that grant is not JSON (") + e.what() + ")");
      }
    } else {
      request.set("what", Json::text(what));
    }
  } catch (const JsonError& e) {
    throw PolicyError(e.what());
  }
}

// A grant's file, given as a path. The core reads it.
inline void set_grant_file(Json& request, const std::filesystem::path& grant_file) try {
  request.set("grantFile", Json::text(grant_file.string()));
} catch (const JsonError& e) {
  throw PolicyError(e.what());
}

inline RevokedEntry revoked_entry(const Json& object) {
  RevokedEntry out;
  for (const std::string& name : object.names()) {
    const Json& value = object.at(name);
    if (value.is_text()) {
      out[name] = value.as_text();
    } else if (!value.is_null()) {
      out[name] = value.dump();
    }
  }
  return out;
}

// Ask the core's writer of the revoked list. A refusal is a PolicyError with
// the core's words.
inline Json revoked_list_file(const char* fn, Json request) try {
  Json answer = ask_core(vouch_revoked_list_file, fn, std::move(request));
  if (const Json* error = answer.find("error")) throw PolicyError(error->as_text());
  return answer;
} catch (const JsonError& e) {
  throw PolicyError(e.what());
}

inline RevokeResult revoke_result(const Json& answer) try {
  RevokeResult out;
  out.stopped = answer.at("stopped").as_text_or_empty();
  if (!answer.at("path").is_null()) out.path = answer.at("path").as_text();
  out.changed = answer.at("changed").as_boolean();
  if (!answer.at("undo").is_null()) out.undo = answer.at("undo").as_text();
  out.message = answer.at("message").as_text_or_empty();
  out.entry = revoked_entry(answer.at("entry"));
  return out;
} catch (const JsonError& e) {
  throw PolicyError(e.what());
}

inline std::vector<RevokedEntry> revoked_entries(const Json& answer) try {
  std::vector<RevokedEntry> out;
  for (const Json& each : answer.at("entries").as_list()) out.push_back(revoked_entry(each));
  return out;
} catch (const JsonError& e) {
  throw PolicyError(e.what());
}

// The request for a script with no guard: the policy file, and the calls in
// the messages that name it.
inline Json script_request(const std::string& policy_file, const std::string& call) try {
  if (policy_file.empty()) {
    const std::string what = call == "revoked" ? "" : "what, ";
    throw PolicyError("give the policy file, such as vouch::" + call + "(" + what + "\"vouch-policy.json\")");
  }
  const std::string more = ", " + Json::text(policy_file).dump() + ")";
  Json request = Json::object();
  request.set("policy", Json::text(policy_file));
  request.set("undoCall", Json::text("vouch::unrevoke({}" + more));
  request.set("redoCall", Json::text("vouch::revoke({}" + more));
  return request;
} catch (const JsonError& e) {
  throw PolicyError(e.what());
}

}  // namespace guard_detail

// Decides whether a call may run. Make one when your program starts, and use it
// from as many threads as you like.
class Guard {
 public:
  explicit Guard(Policy policy, GuardOptions options = GuardOptions()) try
      : policy_(std::move(policy)), options_(std::move(options)) {
    using guard_detail::Json;
    if (!options_.replay_store) {
      // The address is not shown: it can hold a password.
      if (policy_.effective_.at("network").at("replayStore").as_text() != "memory") {
        throw PolicyError(
            "the policy names a shared replay store (network.replayStore), and the C++ SDK has none "
            "built in: give the guard yours as replay_store");
      }
      options_.replay_store = default_replay_store();
    }
    if (options_.fetch_document) can_.push_back("documents");
    if (options_.fetch_did_log) can_.push_back("logs");
    if (options_.fetch_status_list) can_.push_back("statusLists");
    if (options_.authority_source) can_.push_back("authority");
    if (options_.last_pulse) can_.push_back("lastPulse");
    if (options_.epochs) can_.push_back("epochs");
    const Json& trust = policy_.effective_.at("trust");
    for (const char* name : {"roots", "issuers"}) {
      const Json* dids = trust.find(name);
      if (dids == nullptr) continue;
      for (const Json& did : dids->as_list()) {
        if (did.as_text().rfind("did:webvh:", 0) == 0) {
          guard_detail::DidVersions::shared().never_forget(did.as_text());
        }
      }
    }
    fetch_budget_ = std::min(
        guard_detail::duration_of(policy_.effective_.at("network").at("fetchBudget").as_text()),
        std::chrono::seconds(300));
    // A library without the guard, or a policy or a revoked list that cannot be
    // used, is an error here and not at the first call.
    Json request = Json::object();
    request.set("policy", Json::text(policy_.text_));
    const std::optional<std::string> listed = policy_.revoked_.read();
    request.set("revokedList", listed ? Json::text(*listed) : Json());
    request.set("can", can());
    std::vector<std::string> errors =
        guard_detail::error_lines(guard_detail::ask_core(vouch_guard_rules, "start", std::move(request)));
    if (!errors.empty()) throw PolicyError(std::move(errors));
    start_recording();
  } catch (const JsonError& e) {
    throw PolicyError(e.what());
  }
  explicit Guard(const Rules& rules, GuardOptions options = GuardOptions())
      : Guard(rules.policy(), std::move(options)) {}

  const Policy& policy() const { return policy_; }

  // The file this guard records each decision in, or nothing when recording
  // is off.
  std::optional<std::string> audit_path() const {
    if (!recording_) return std::nullopt;
    return recording_->path;
  }

  // Stop an agent, or one grant, at this server, from its next call on (new in
  // 4.5.0). `what` is the agent's DID (it stops the agent and everything under
  // it), or a grant's JSON text (it stops that grant and every grant made from
  // it). A grant's file is given as a std::filesystem::path. The change goes to
  // this server's revoked list, with the same locks as `vouch revoke`. Every
  // guard reads the list again for each call, so it counts in every process.
  //
  // Throws PolicyError when the policy was given in code and names no list,
  // when `what` names no agent or grant, or when the list cannot be changed.
  // The list is then as it was.
  RevokeResult revoke(const std::string& what) const {
    return revoked_list_call("revoke", [&](guard_detail::Json& r) { guard_detail::set_what(r, what); });
  }
  RevokeResult revoke(const char* what) const { return revoke(std::string(what)); }
  // A grant's file: gate.revoke(std::filesystem::path("grant.json")). Text is
  // always a DID, a web address or a grant's JSON text, never a file's name.
  RevokeResult revoke(const std::filesystem::path& grant_file) const {
    return revoked_list_call("revoke", [&](guard_detail::Json& r) { guard_detail::set_grant_file(r, grant_file); });
  }

  // Let an agent or a grant in again, from its next call on: what revoke() was
  // given, or the grant's digest that revoked() shows. Something that is not on
  // the list is no error: `changed` is false.
  RevokeResult unrevoke(const std::string& what) const {
    return revoked_list_call("unrevoke", [&](guard_detail::Json& r) { guard_detail::set_what(r, what); });
  }
  RevokeResult unrevoke(const char* what) const { return unrevoke(std::string(what)); }
  RevokeResult unrevoke(const std::filesystem::path& grant_file) const {
    return revoked_list_call("unrevoke", [&](guard_detail::Json& r) { guard_detail::set_grant_file(r, grant_file); });
  }

  // What this server has revoked: one entry for each agent ("did") or grant
  // ("grant"), as `vouch revoke` lists it.
  std::vector<RevokedEntry> revoked() const {
    guard_detail::Json request = guard_detail::Json::object();
    policy_.revoked_.place(request);
    return guard_detail::revoked_entries(guard_detail::revoked_list_file("revoked", std::move(request)));
  }

  // May this call run? `credential` is the text as it was received, and empty
  // when there was none.
  Decision check(const std::string& credential, const Call& call) const {
    using guard_detail::Json;
    return decided(trail_call(call), [&]() -> Decision {
      if (!guard_detail::is_utf8(credential)) {
        return Decision::refused(REASON_NOT_READABLE, DETAIL_NOT_JSON, "the credential is not UTF-8");
      }
      if (call.amount && !std::isfinite(*call.amount)) {
        return Decision::refused(REASON_MISMATCH, DETAIL_CALL_AMOUNT, "the amount is not a number");
      }
      Json asked;
      try {
        asked = json_of(call);
      } catch (const JsonError&) {
        return Decision::refused(REASON_MISMATCH, DETAIL_NOT_CANONICAL, "the call is not UTF-8");
      }
      return ask(Json::text_or_null(credential), asked, call.consume);
    });
  }

  // Run `work` when the call is allowed, and give back what it gives back. Else
  // throw RefusedError, and `work` does not run.
  template <class Work>
  decltype(auto) run(const std::string& credential, const Call& call, Work&& work) const {
    const Decision decision = check(credential, call);
    if (!decision.allowed()) throw RefusedError(decision);
    return std::forward<Work>(work)();
  }

  // Check an MCP tools/call, from the text of its "params". On a yes, run
  // decision.tool() with decision.arguments_json(): those are what was checked.
  //
  // `resource` says what the call acts on, such as "customers/{id}". Without it
  // the caller signs all the arguments. `amount` names the argument that holds
  // what the call spends. `input_schema` is the tool's own inputSchema, as JSON:
  // give it when the tool has one, so that its defaults are filled in and only
  // arguments it reads count.
  Decision check_tool_call(const std::string& params_json, const std::string& resource = std::string(),
                           const std::string& amount = std::string(),
                           const std::string& input_schema = std::string()) const {
    using guard_detail::Json;
    // The call as the trail shows it: never its arguments.
    Json seen = Json::object();
    seen.set("action", Json());
    seen.set("logResource", Json());
    return decided(seen, [&]() -> Decision {
      Json request = Json::object();
      try {
        request.set("params", Json::parse(params_json));
      } catch (const JsonError&) {
        return Decision::refused(REASON_MISMATCH, DETAIL_NOT_CANONICAL,
                                 "the params are not JSON with one reading");
      }
      request.set("resource", Json::text_or_null(resource));
      request.set("amount", Json::text_or_null(amount));
      request.set("inputSchema", input_schema.empty() ? Json() : Json::parse(input_schema));
      const Json read = guard_detail::ask_core(vouch_guard_rules, "toolCall", std::move(request));
      const Json& credential = read.at("credential");
      if (!credential.is_null() && !credential.is_text()) throw JsonError("the credential is not text");
      const std::string tool = read.at("call").at("action").as_text();
      const std::string arguments = read.at("arguments").dump();
      seen.set("action", read.at("call").at("action"));
      const Json* made = read.at("call").find("logResource");
      seen.set("logResource", made != nullptr ? *made : Json());
      Decision out = ask(credential, read.at("call"), true);
      if (out.allowed()) {
        out.tool_ = tool;
        out.arguments_ = arguments;
      }
      return out;
    });
  }

 private:
  using Json = guard_detail::Json;
  using Clock = std::chrono::steady_clock;

  static constexpr int kMaxRounds = 64;

  // Every check goes through here. Whatever goes wrong, the answer is no. The
  // decision is recorded before it goes back; `seen` is the call as the trail
  // shows it, read once the work is done.
  template <class Work>
  Decision decided(const Json& seen, Work&& work) const {
    Decision out;
    try {
      out = work();
    } catch (const VouchError&) {
      out = failed("the core gave no answer the guard can use");
    } catch (const JsonError&) {
      out = failed("the core gave no answer the guard can use");
    } catch (...) {
      out = failed("the guard could not finish the check");
    }
    if (options_.log) {
      try {
        options_.log(out.log_);
      } catch (...) {
        out = failed("the log did not take the line");
      }
    }
    return recorded(seen, std::move(out));
  }
  static Decision failed(const char* note) {
    return Decision::refused(REASON_DID_NOT_VERIFY, DETAIL_FAILED, note);
  }

  // Where a running guard records.
  struct Recording {
    std::string path;
    bool required = false;
    std::string policy_id;
    // False when the default place could not be written at start: the guard
    // then serves without recording, unless entries are required.
    bool on = false;
  };

  // The core writes one trail entry at a time, under a lock of its own that
  // tools such as ThreadSanitizer cannot see. This lock holds the same calls
  // in order where they can see it; it costs nothing more.
  static Json ask_audit(const char* fn, Json request) {
    static std::mutex lock;
    std::lock_guard<std::mutex> hold(lock);
    return guard_detail::ask_core(vouch_guard_audit, fn, std::move(request));
  }

  // A note from the guard itself, such as where it records: to std::clog, apart
  // from the log of decisions, which keeps one line for each.
  static void say(const Json& said) {
    if (said.is_null()) return;
    const Json* text = said.find("text");
    if (text != nullptr && text->is_text()) std::clog << text->as_text() << std::endl;
  }

  // Work out where the guard records, and check it can write there. A file
  // named on purpose that cannot be written stops the start.
  void start_recording() try {
    Json request = Json::object();
    request.set("policy", Json::text(policy_.text_));
    request.set("policyFile", policy_.file_.empty() ? Json() : Json::text(policy_.file_));
    std::error_code problem;
    const std::filesystem::path folder = std::filesystem::current_path(problem);
    if (problem && policy_.file_.empty()) {
      throw PolicyError("the working directory is not known (" + problem.message() + ")");
    }
    request.set("folder", problem ? Json() : Json::text(folder.string()));
    request.set("given", options_.audit ? options_.audit->given() : Json());
    const Json answer = ask_audit("start", std::move(request));
    const Json* error = answer.find("error");
    if (error != nullptr && !error->is_null()) throw PolicyError(error->as_text());
    say(answer.at("say"));
    if (answer.at("path").is_null()) return;
    Recording recording;
    recording.path = answer.at("path").as_text();
    recording.required = answer.at("required").as_boolean();
    recording.policy_id = answer.at("policyId").as_text_or_empty();
    recording.on = answer.at("ok").as_boolean();
    recording_ = std::move(recording);
  } catch (const PolicyError&) {
    throw;
  } catch (const VouchError& e) {
    throw PolicyError(e.what());
  }

  // A plain call as the trail shows it. A call that says what its log shows
  // in place of the resource shows that here too.
  static Json trail_call(const Call& call) {
    const auto text = [](const std::string& value) {
      return guard_detail::is_utf8(value) ? Json::text(value) : Json();
    };
    Json out = Json::object();
    out.set("action", text(call.action));
    if (call.log_resource) {
      out.set("logResource", text(*call.log_resource));
    } else {
      out.set("resource", call.resource_error ? Json() : text(call.resource));
    }
    return out;
  }

  // Write the decision to the trail, before it goes back. When the policy
  // requires an entry and it could not be written, the answer is a no. A
  // clock or a writer that fails is an entry not written, never a crash.
  Decision recorded(const Json& seen, Decision decision) const {
    if (!recording_ || !(recording_->on || recording_->required)) return decision;
    bool written = false;
    try {
      Json passport;
      if (!decision.passport_.empty()) {
        const Json verified = Json::parse(decision.passport_);
        passport = Json::object();
        for (const char* name : {"iss", "credentialId"}) {
          const Json* member = verified.find(name);
          passport.set(name, member != nullptr ? *member : Json());
        }
      }
      const auto text_or_null = [](const std::string& value) {
        return value.empty() ? Json() : Json::text(value);
      };
      Json made = Json::object();
      made.set("allowed", Json::boolean(decision.allowed_));
      made.set("reason", text_or_null(decision.reason_));
      made.set("code", text_or_null(decision.code_));
      made.set("issuer", text_or_null(decision.issuer_));
      made.set("ruleId", text_or_null(decision.rule_id_));
      made.set("passport", std::move(passport));
      Json request = Json::object();
      request.set("path", Json::text(recording_->path));
      request.set("now", Json::text(guard_detail::protocol_time(now())));
      request.set("policyId", Json::text(recording_->policy_id));
      request.set("call", seen);
      request.set("decision", std::move(made));
      const Json answer = ask_audit("record", std::move(request));
      say(answer.at("say"));
      written = answer.at("written").as_boolean();
    } catch (...) {
      written = false;
    }
    if (written || !recording_->required) return decision;
    Decision refused;
    refused.reason_ = REASON_AUDIT_NOT_WRITTEN;
    refused.note_ = "audit_not_written";
    refused.issuer_ = decision.issuer_;
    refused.tier_ = decision.tier_;
    refused.help_ = help_for(REASON_AUDIT_NOT_WRITTEN);
    refused.log_ = std::string("DENY   -  -  -  ") + REASON_AUDIT_NOT_WRITTEN;
    if (options_.log) {
      try {
        options_.log(refused.log_);
      } catch (...) {
        // The answer is a no already.
      }
    }
    return refused;
  }

  static Json json_of(const Call& call) {
    Json out = Json::object();
    out.set("action", Json::text(call.action));
    out.set("resource", call.resource_error ? Json() : Json::text(call.resource));
    out.set("consume", Json::boolean(call.consume));
    if (call.amount) out.set("amount", Json::number(*call.amount));
    if (call.session_voucher) out.set("sessionVoucher", voucher(*call.session_voucher));
    const auto optional = [&](const char* name, const std::optional<std::string>& text) {
      if (text) out.set(name, Json::text(*text));
    };
    optional("target", call.target);
    optional("tier", call.tier);
    optional("resourceAsSent", call.resource_as_sent);
    optional("resourceError", call.resource_error);
    optional("peerSpiffeId", call.peer_spiffe_id);
    optional("logResource", call.log_resource);
    return out;
  }

  // The voucher as JSON. Text that is not JSON goes to the core as it is, and
  // counts as no voucher there.
  static Json voucher(const std::string& text) {
    try {
      return Json::parse(text);
    } catch (const JsonError&) {
      return Json::text(text);
    }
  }

  std::chrono::system_clock::time_point now() const {
    return options_.clock ? options_.clock() : std::chrono::system_clock::now();
  }

  // The rounds of one decision. The core says what to do next, and sees all of
  // it again in each round: the same call, and every answer so far.
  Decision ask(const Json& credential, const Json& call, bool consume) const {
    auto moment = now();
    const Clock::time_point deadline = Clock::now() + fetch_budget_;
    Json request = Json::object();
    request.set("policy", Json::text(policy_.text_));
    request.set("credential", credential);
    request.set("call", call);
    request.set("revokedList", revoked_list());  // read once, for all of this call
    request.set("can", can());
    if (!options_.escrow_key.empty()) request.set("escrowKey", Json::text(options_.escrow_key));
    Json answers = Json::object();
    for (int round = 1; round <= kMaxRounds; round++) {
      moment = std::max(moment, now());  // a fetch takes time, and time only goes on
      request.set("now", Json::text(guard_detail::protocol_time(moment)));
      request.set("answers", answers);
      const Json step = guard_detail::ask_core(vouch_guard_rules, "step", request);
      const std::string& next = step.at("next").as_text();
      if (next == "fetch") {
        fetch(step.at("fetch"), answers, deadline);
        continue;
      }
      if (next != "mark" && next != "done") throw VouchError("the core named a step the guard does not know");
      const Json& seen = step.at("seen");
      for (const std::string& did : seen.names()) {
        if (!guard_detail::DidVersions::shared().keep(did, seen.at(did).as_text())) {
          throw VouchError("a later version of a DID's log was seen in the meantime");
        }
      }
      // A call that uses its credential up is allowed by "mark" and never here.
      return next == "mark" ? mark(step, moment) : Decision(step.at("decision"), !consume);
    }
    throw VouchError("the decision took too many rounds");
  }

  // Mark the credential as used, last of all. The core gave three finished
  // answers, and only a clear first use picks the one that can allow.
  Decision mark(const Json& step, std::chrono::system_clock::time_point moment) const {
    const Json& replay = step.at("replay");
    const std::string& key = replay.at("key").as_text();
    const double expires_at = replay.at("expiresAt").as_number();
    if (key.empty()) throw VouchError("the core gave no key to remember");
    // The time now, in seconds since 1970. A store answers "first use" for a key
    // that has ended, so a credential that ended on the way is refused here.
    const auto still_good = [&] {
      moment = std::max(moment, now());
      const auto micros = std::chrono::duration_cast<std::chrono::microseconds>(moment.time_since_epoch());
      const double seconds = static_cast<double>(micros.count()) / 1e6;
      if (seconds > expires_at) throw VouchError("the credential ended during the check");
      return seconds;
    };
    const double seconds = still_good();
    bool first = false;
    const char* answer = "ifFailed";
    try {
      first = options_.replay_store->check_and_mark(key, expires_at, seconds);
      answer = first ? "ifFirst" : "ifUsed";
    } catch (...) {
      // The store could not say. That is not a first use.
    }
    if (first) still_good();  // a slow store may forget an ended key while it answers
    return Decision(step.at(answer), first);
  }

  Json can() const {
    Json out = Json::array();
    for (const std::string& kind : can_) out.push(Json::text(kind));
    return out;
  }

  // Get what the core asked for, into `answers`. What cannot be had is null,
  // and is never left out. The core asks for each thing once.
  void fetch(const Json& asked, Json& answers, Clock::time_point deadline) const {
    bool anything = false;
    for (const std::string& kind : asked.names()) {
      const std::string source = kind == "freshStatusLists" ? "statusLists" : kind;
      const Json* old = answers.find(kind);
      Json found = old != nullptr ? *old : Json::object();
      for (const Json& each : asked.at(kind).as_list()) {
        if (std::find(can_.begin(), can_.end(), source) == can_.end()) {
          throw VouchError("the core asked for something the guard cannot get");
        }
        const std::string& name = each.as_text();
        if (found.find(name) != nullptr) throw VouchError("the core asked for the same thing twice");
        anything = true;
        Json got;
        try {
          if (Clock::now() < deadline) got = answer_for(kind, name);
        } catch (...) {
          // No answer: it stays null.
        }
        found.set(name, std::move(got));
      }
      answers.set(kind, std::move(found));
    }
    if (!anything) throw VouchError("the core asked for nothing");
  }

  // Ask one of the host's functions. A text that was fetched goes to the core
  // as text, and the core reads it.
  Json answer_for(const std::string& kind, const std::string& name) const {
    if (kind == "documents") return Json::text_or_null(options_.fetch_document(name));
    if (kind == "statusLists" || kind == "freshStatusLists") {
      const bool may_be_kept = kind == "statusLists" && options_.kept_status_list;
      const std::string kept = may_be_kept ? options_.kept_status_list(name) : std::string();
      if (kept.empty()) return Json::text_or_null(options_.fetch_status_list(name));
      Json out = Json::object();
      out.set("kept", Json::boolean(true));
      out.set("list", Json::text(kept));
      return out;
    }
    if (kind == "authority") return Json::parse(options_.authority_source(name));
    if (kind == "epochs") return Json::parse(options_.epochs(name));
    Json out = Json::object();
    if (kind == "lastPulse") {
      out.set("at", Json::text_or_null(options_.last_pulse(name)));
    } else {
      out.set("text", Json::text(options_.fetch_did_log(name)));
      out.set("seen", Json::text_or_null(guard_detail::DidVersions::shared().newest(name)));
    }
    return out;
  }

  // This server's revoked list for one call: null when it has none, and empty
  // text, which refuses every call, when it cannot be read.
  Json revoked_list() const {
    try {
      const std::optional<std::string> listed = policy_.revoked_.read();
      return listed ? Json::text(*listed) : Json();
    } catch (const PolicyError& problem) {
      if (options_.log) options_.log(std::string("Vouch Protocol: ") + problem.what());
    }
    return Json::text("");
  }

  template <class What>
  RevokeResult revoked_list_call(const char* fn, What&& what) const {
    using guard_detail::Json;
    Json request = Json::object();
    policy_.revoked_.place(request);
    what(request);
    request.set("undoCall", Json::text("guard.unrevoke({})"));
    request.set("redoCall", Json::text("guard.revoke({})"));
    return guard_detail::revoke_result(guard_detail::revoked_list_file(fn, std::move(request)));
  }

  Policy policy_;
  GuardOptions options_;
  std::vector<std::string> can_;  // what the core may ask this guard for
  std::chrono::seconds fetch_budget_{0};
  std::optional<Recording> recording_;  // where it records; none when off
};

// Guard::revoke for a script with no guard: the server of the policy in
// `policy_file`.
inline RevokeResult revoke(const std::string& what, const std::string& policy_file) {
  guard_detail::Json request = guard_detail::script_request(policy_file, "revoke");
  guard_detail::set_what(request, what);
  return guard_detail::revoke_result(guard_detail::revoked_list_file("revoke", std::move(request)));
}
inline RevokeResult revoke(const char* what, const std::string& policy_file) {
  return revoke(std::string(what), policy_file);
}
// A grant's file, given as a path.
inline RevokeResult revoke(const std::filesystem::path& grant_file, const std::string& policy_file) {
  guard_detail::Json request = guard_detail::script_request(policy_file, "revoke");
  guard_detail::set_grant_file(request, grant_file);
  return guard_detail::revoke_result(guard_detail::revoked_list_file("revoke", std::move(request)));
}

// Guard::unrevoke for a script with no guard.
inline RevokeResult unrevoke(const std::string& what, const std::string& policy_file) {
  guard_detail::Json request = guard_detail::script_request(policy_file, "unrevoke");
  guard_detail::set_what(request, what);
  return guard_detail::revoke_result(guard_detail::revoked_list_file("unrevoke", std::move(request)));
}
inline RevokeResult unrevoke(const char* what, const std::string& policy_file) {
  return unrevoke(std::string(what), policy_file);
}
inline RevokeResult unrevoke(const std::filesystem::path& grant_file, const std::string& policy_file) {
  guard_detail::Json request = guard_detail::script_request(policy_file, "unrevoke");
  guard_detail::set_grant_file(request, grant_file);
  return guard_detail::revoke_result(guard_detail::revoked_list_file("unrevoke", std::move(request)));
}

// Guard::revoked for a script with no guard.
inline std::vector<RevokedEntry> revoked(const std::string& policy_file) {
  guard_detail::Json request = guard_detail::script_request(policy_file, "revoked");
  return guard_detail::revoked_entries(guard_detail::revoked_list_file("revoked", std::move(request)));
}

}  // namespace vouch

#endif  // VOUCH_GUARD_HPP
