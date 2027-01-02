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

#include <initializer_list>
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <deque>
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
#include <thread>
#include <type_traits>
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
#include "vouch_job.hpp"
#include "vouch_json.hpp"
#include "vouch_replay.hpp"

namespace vouch {

// -- why a call was refused ------------------------------------------------------

// Every reason a guard can give, the same text in every language.
// The A2A extension of Vouch Protocol. An agent card that declares it holds its
// credential in the params of that declaration, and a signed call goes in the
// metadata of an A2A message under it.
inline constexpr const char* A2A_EXTENSION_URI =
    "https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md";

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

// The same words as names: vouch::GuardReason::Mismatch.
struct GuardReason {
  static constexpr const char* NoCredential = REASON_NO_CREDENTIAL;
  static constexpr const char* NotReadable = REASON_NOT_READABLE;
  static constexpr const char* BodyTooLarge = REASON_BODY_TOO_LARGE;
  static constexpr const char* UntrustedIssuer = REASON_UNTRUSTED_ISSUER;
  static constexpr const char* DidNotVerify = REASON_DID_NOT_VERIFY;
  static constexpr const char* Mismatch = REASON_MISMATCH;
  static constexpr const char* AlreadyUsed = REASON_ALREADY_USED;
  static constexpr const char* Revoked = REASON_REVOKED;
  static constexpr const char* Suspended = REASON_SUSPENDED;
  static constexpr const char* StatusUnavailable = REASON_STATUS_UNAVAILABLE;
  static constexpr const char* GrantRevoked = REASON_GRANT_REVOKED;
  static constexpr const char* GrantSuspended = REASON_GRANT_SUSPENDED;
  static constexpr const char* GrantStatusUnavailable = REASON_GRANT_STATUS_UNAVAILABLE;
  static constexpr const char* NotProtected = REASON_NOT_PROTECTED;
  static constexpr const char* Busy = REASON_BUSY;
  static constexpr const char* BusyIssuer = REASON_BUSY_ISSUER;
  static constexpr const char* NoSession = REASON_NO_SESSION;
  static constexpr const char* LowTrust = REASON_LOW_TRUST;
  static constexpr const char* AuthorityNotFresh = REASON_AUTHORITY;
  static constexpr const char* IntentNotFresh = REASON_INTENT;
  static constexpr const char* AuditNotWritten = REASON_AUDIT_NOT_WRITTEN;
  static constexpr const char* UnknownDid = REASON_UNKNOWN_DID;
  static constexpr const char* NoMatchingRule = REASON_NO_MATCHING_RULE;
  static constexpr const char* ResourceOutsideScope = REASON_RESOURCE_OUTSIDE_SCOPE;
  static constexpr const char* InvalidResource = REASON_INVALID_RESOURCE;
  static constexpr const char* MalformedRules = REASON_MALFORMED_RULES;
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
    if (policy_file_.empty() && named_.empty()) return;
    std::error_code problem;
    folder_ = std::filesystem::current_path(problem);
    if (!problem) return;
    // The working folder was removed: a list found from an absolute path
    // does not need it.
    const std::filesystem::path name(named_), policy(policy_file_);
    if (name.is_absolute()) {
      folder_ = name.parent_path();
    } else if (policy.is_absolute()) {
      folder_ = policy.parent_path();
    } else {
      throw std::filesystem::filesystem_error("the working directory is not known", problem);
    }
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
  friend class HasuraWebhook;
  friend class HttpGuard;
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
  [[nodiscard]] Rules trusted_root(const std::string& did) const {
    return trusted_root(std::vector<std::string>{did});
  }
  [[nodiscard]] Rules trusted_root(const std::vector<std::string>& dids) const {
    return trust("roots", dids, "name the trusted root once");
  }
  // For a braced list such as trusted_root({"did:web:a.example", "did:web:b.example"}).
  [[nodiscard]] Rules trusted_root(std::initializer_list<std::string> dids) const {
    return trusted_root(std::vector<std::string>(dids));
  }
  // Who may call without a grant.
  [[nodiscard]] Rules issuers(const std::vector<std::string>& dids) const {
    return trust("issuers", dids, "name the issuers once, as one list");
  }

  // Pin a DID's keys: its Ed25519 Multikey ("z...") and its ML-DSA Multikey
  // ("u...") for its post-quantum proof. A did:key names only its Ed25519
  // key, so pin its ML-DSA key here: without it, its post-quantum credentials
  // and grants are refused. Once pinned, its ML-DSA proof is always required.
  // Written to the policy's trust.keys.
  [[nodiscard]] Rules trust_key(const std::string& did, const std::string& ed25519,
                                const std::string& mldsa = std::string()) const try {
    using guard_detail::Json;
    const Json* old = document_.find("trust");
    Json section = old != nullptr ? *old : Json::object();
    const Json* held = section.find("keys");
    Json keys = held != nullptr ? *held : Json::object();
    if (keys.find(did) != nullptr) throw PolicyError("the keys of " + did + " are pinned twice: pin them once");
    Json pin = Json::object();
    pin.set("ed25519", Json::text(ed25519));
    if (!mldsa.empty()) pin.set("mldsa", Json::text(mldsa));
    keys.set(did, std::move(pin));
    section.set("keys", std::move(keys));
    Rules out(*this);
    out.document_.set("trust", std::move(section));
    return out;
  } catch (const JsonError& e) {
    throw PolicyError(e.what());
  }

  // The same for an identity you hold: its DID, its Ed25519 key, and its
  // ML-DSA key when it has one.
  [[nodiscard]] Rules trust_key(const AgentIdentity& who) const {
    const auto multikey = [](const char* algorithm, const std::string& public_b64) {
      guard_detail::Json request = guard_detail::Json::object();
      request.set("op", guard_detail::Json::text("multikeyEncode"));
      request.set("algorithm", guard_detail::Json::text(algorithm));
      request.set("publicKey", guard_detail::Json::text(public_b64));
      return detail::json_member_string(detail::json_call(vouch_proof_rules, request.dump()), "multikey");
    };
    const std::string mldsa = who.mldsa_public_key_b64();
    size_t chars = mldsa.size();
    while (chars > 0 && mldsa[chars - 1] == '=') chars--;
    const size_t bytes = chars * 3 / 4;
    const char* level = bytes == 1952 ? "ML-DSA-65" : bytes == 2592 ? "ML-DSA-87" : "ML-DSA-44";
    return trust_key(who.did(), multikey("Ed25519", who.public_key_b64()),
                     mldsa.empty() ? std::string() : multikey(level, mldsa));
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
  std::optional<std::string> live_pass;   // a LivePass that came with the call, as JSON
  std::optional<std::string> session_proof;  // a job call's session proof that came with it, as JSON
  std::optional<std::string> resource_as_sent;  // a second text for the same call that counts too
  std::optional<std::string> resource_error;    // why there is no resource: the call is refused
  std::optional<std::string> peer_spiffe_id;    // the caller's SPIFFE ID; a guard that cannot check it refuses
  std::optional<std::string> spiffe_binding;    // a VouchSpiffeBinding that came with the call, as JSON
  bool peer_read = false;                       // your server looked which workload calls, whatever it found
  std::optional<std::string> log_resource;      // what the log line shows in place of the resource
  // The call's arguments, as a JSON object without the credential. A call
  // under a job card signs their hash, and the card's lines are checked and
  // counted on them. check_tool_call sets them.
  std::optional<std::string> arguments;
  // The client certificate the caller's TLS connection showed, leaf first,
  // each DER bytes or PEM. When it is set, or the guard reads certificates,
  // the workload comes from it alone and peer_spiffe_id is ignored.
  std::optional<std::vector<std::string>> peer_certificate;
  // The DIDs your own code gives something to, outside the policy (a role for
  // one DID, say). The guard checks a call by one of them as it does one by a
  // DID its policy names.
  std::vector<std::string> callers_by_name;
};

// What else came with a call signed with AgentIdentity::sign_call, for
// Guard::check_call. The action, the resource and the arguments come from the
// signed call alone, so they are not here. Each field is as in Call.
struct CheckCallOptions {
  std::optional<std::string> live_pass;       // a LivePass that came with the call, as JSON (a job pass under a vitals card)
  std::optional<std::string> session_proof;   // a job call's session proof that came with it, as JSON
  std::optional<std::string> target;          // your service, when it is not the policy's target
  std::optional<std::string> tier;            // "routine", "sensitive" or "critical"; else the rule's
  std::optional<double> amount;               // what the call spends; the credential must say the same
  std::optional<std::string> peer_spiffe_id;  // the caller's SPIFFE ID
  std::optional<std::string> spiffe_binding;  // a VouchSpiffeBinding that came with the call, as JSON
  bool peer_read = false;                     // your server looked which workload calls, whatever it found
  std::optional<std::vector<std::string>> peer_certificate;  // the caller's client certificate, as in Call
  std::vector<std::string> callers_by_name;   // the DIDs your own code gives something to, as in Call
};

namespace guard_detail {
struct GuardAccess;  // what the task governor uses of a guard (vouch_governor.hpp)
}  // namespace guard_detail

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
  friend class HttpGuard;
  friend struct guard_detail::GuardAccess;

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
  // A refusal the task governor makes, with the help there is for it.
  static Decision denied(const std::string& reason, const std::string& detail, const std::string& note) {
    Decision out;
    out.reason_ = reason;
    out.detail_ = detail;
    out.note_ = note;
    out.help_ = help_for(reason, detail);
    out.code_ = code_for(reason, detail);
    const auto shown = [](std::string text) {
      for (char& c : text) {
        if (static_cast<unsigned char>(c) < 0x20 || c == 0x7f) c = ' ';  // one line stays one line
      }
      return text.empty() ? std::string("-") : text;
    };
    out.log_ = "DENY   -  -  -  " + shown(reason) + " (" + shown(detail) + ") [" + shown(note) + "]";
    return out;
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

// -- what a guard can be told to check beside the policy -------------------------

// Where your own revocations are kept. MemoryRevocationStore keeps them in
// this process. Write your own over Redis or a database to share them between
// servers, or to keep them over a restart. is_revoked throws when the store
// cannot say, and the guard then refuses the call.
class RevocationStore {
 public:
  virtual ~RevocationStore() = default;
  virtual bool is_revoked(const std::string& did) = 0;
  // Revoke a DID, at once or from a time (seconds since 1970).
  virtual void revoke(const std::string& did, std::optional<int64_t> effective_from) = 0;
  virtual void reinstate(const std::string& did) = 0;
};

// Revocations kept in this process. They are gone after a restart.
class MemoryRevocationStore : public RevocationStore {
 public:
  using Clock = std::function<std::chrono::system_clock::time_point()>;
  explicit MemoryRevocationStore(Clock clock = nullptr) : clock_(std::move(clock)) {}

  bool is_revoked(const std::string& did) override {
    const auto now = clock_ ? clock_() : std::chrono::system_clock::now();
    const auto seconds = std::chrono::floor<std::chrono::seconds>(now.time_since_epoch()).count();
    std::lock_guard<std::mutex> lock(mutex_);
    const auto own = own_.find(did);
    return own != own_.end() && (!own->second || seconds >= *own->second);
  }
  void revoke(const std::string& did, std::optional<int64_t> effective_from) override {
    std::lock_guard<std::mutex> lock(mutex_);
    own_[did] = effective_from;
  }
  void reinstate(const std::string& did) override {
    std::lock_guard<std::mutex> lock(mutex_);
    own_.erase(did);
  }

 private:
  Clock clock_;
  std::mutex mutex_;
  std::map<std::string, std::optional<int64_t>> own_;  // by DID, when the revocation counts
};

// DIDs you revoked, and the lists that domains publish about their own agents.
// Give it to a guard as
//   options.revocation_registry = [registry](const std::string& did) { return registry->is_revoked(did); };
class RevocationRegistry {
 public:
  // Gets one domain's list: the HTTP status and the body. Use https only, follow
  // no redirect, and limit the time and the size. It throws when it cannot.
  using Fetch = std::function<std::pair<int, std::string>(const std::string& url)>;
  using Clock = std::function<std::chrono::system_clock::time_point()>;

  // With `domain_lists`, the domain of a did:web or did:webvh is asked too, for
  // /.well-known/did-revocations.json.
  // `store` keeps your own revocations: memory when it is left out.
  explicit RevocationRegistry(Fetch domain_lists = nullptr, Clock clock = nullptr,
                              std::shared_ptr<RevocationStore> store = nullptr)
      : fetch_(std::move(domain_lists)),
        clock_(std::move(clock)),
        own_(store ? std::move(store) : std::make_shared<MemoryRevocationStore>(clock_)) {}

  // Revoke a DID, at once or from a time (seconds since 1970).
  void revoke(const std::string& did, std::optional<int64_t> effective_from = std::nullopt) {
    own_->revoke(did, effective_from);
  }

  // Take a DID off your own list. A domain's list is not changed.
  void reinstate(const std::string& did) { own_->reinstate(did); }

  // Whether `did` is revoked. It throws when nobody knows.
  bool is_revoked(const std::string& did) const try {
    using guard_detail::Json;
    if (own_->is_revoked(did)) return true;
    if (!fetch_) return false;
    Json where = Json::object();
    where.set("did", Json::text(did));
    const Json address = guard_detail::ask_core(vouch_guard_rules, "registryAddress", std::move(where));
    const Json& url = address.at("url");
    if (url.is_null()) return false;
    const std::pair<int, std::string> got = fetch_(url.as_text());
    const auto now = clock_ ? clock_() : std::chrono::system_clock::now();
    Json body = Json::object();
    body.set("b64", Json::text(detail::base64_encode(std::vector<uint8_t>(got.second.begin(), got.second.end()))));
    Json request = Json::object();
    request.set("did", Json::text(did));
    request.set("status", Json::integer(got.first));
    request.set("body", std::move(body));
    request.set("now", Json::text(guard_detail::protocol_time(now)));
    return guard_detail::ask_core(vouch_guard_rules, "registryRead", std::move(request)).at("revoked").as_boolean();
  } catch (const JsonError&) {
    throw VouchError("the revocation list cannot be used");
  }

 private:
  Fetch fetch_;
  Clock clock_;
  std::shared_ptr<RevocationStore> own_;
};

// The highest authority epoch verified for each DID, from the AuthorityStates
// its trusted authorities publish. Give it to a guard as authority_epochs: each
// grant of a chain must then hold its delegate's current epoch.
class AuthorityEpochs {
 public:
  // `trusted_json` is {authority DID: {"ed25519": base64 key, or null for a
  // did:key, "mldsa": "u" Multikey}}. A state carries two signatures and both
  // are checked. require_post_quantum = false (new in 5.1.0) reads a state with
  // one signature, made with 5.0.0 or older; a pin may then be the Ed25519 key
  // alone, and `trusted_json` a list of did:key DIDs.
  explicit AuthorityEpochs(const std::string& trusted_json, bool require_post_quantum = true) try
      : trusted_(guard_detail::Json::parse(trusted_json)), require_post_quantum_(require_post_quantum) {
    bool empty;
    try {
      empty = trusted_.names().empty();
    } catch (const JsonError&) {
      empty = trusted_.as_list().empty();
    }
    if (empty) throw VouchError("trustedAuthorities is empty");
  } catch (const JsonError&) {
    throw VouchError("trustedAuthorities cannot be read");
  }

  // Verify a state (JSON text) under a trusted authority and keep its epoch. The
  // answer is its subject's highest epoch, which never goes down.
  int64_t publish(const std::string& state_json) {
    using guard_detail::Json;
    const char* refused = "the authority state does not verify under a trusted authority";
    try {
      Json::parse(state_json);  // one reading only: no name twice
      if (state_json.find('\0') != std::string::npos) throw VouchError(refused);
      Json request = Json::object();
      request.set("trustedAuthorities", trusted_);
      request.set("nowIso", Json::text(guard_detail::protocol_time(std::chrono::system_clock::now())));
      request.set("clockSkewSeconds", Json::integer(30));
      request.set("requirePostQuantum", Json::boolean(require_post_quantum_));
      const Json answer = Json::parse(verify_authority_state_bound(state_json, request.dump()));
      if (!answer.at("valid").as_boolean()) throw VouchError(refused);
      const Json& passport = answer.at("passport");
      const std::string& subject = passport.at("subjectDid").as_text();
      const std::string& issuer = passport.at("issuerDid").as_text();
      const auto epoch = static_cast<int64_t>(passport.at("authorityEpoch").as_number());
      std::lock_guard<std::mutex> lock(mutex_);
      std::map<std::string, int64_t>& said = highest_[subject];
      const auto at = said.emplace(issuer, epoch).first;
      at->second = std::max(at->second, epoch);
      return highest_of(said);
    } catch (const JsonError&) {
      throw VouchError(refused);
    }
  }

  // The highest epoch verified for `did`, or nothing when none was.
  std::optional<int64_t> epoch(const std::string& did) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto said = highest_.find(did);
    if (said == highest_.end()) return std::nullopt;
    return highest_of(said->second);
  }

 private:
  friend class Guard;

  static int64_t highest_of(const std::map<std::string, int64_t>& said) {
    int64_t out = 0;
    for (const auto& [by, epoch] : said) out = std::max(out, epoch);
    return out;
  }

  // What each authority said of `did`, as the core takes it.
  guard_detail::Json said(const std::string& did) const {
    using guard_detail::Json;
    Json by = Json::object();
    std::lock_guard<std::mutex> lock(mutex_);
    const auto found = highest_.find(did);
    if (found != highest_.end()) {
      for (const auto& [who, epoch] : found->second) by.set(who, Json::integer(epoch));
    }
    Json out = Json::object();
    out.set("by", std::move(by));
    return out;
  }

  guard_detail::Json trusted_;
  bool require_post_quantum_ = true;
  mutable std::mutex mutex_;
  std::map<std::string, std::map<std::string, int64_t>> highest_;  // subject, then authority
};

// The SPIFFE bindings a guard accepts. Give it to a guard as spiffe, and set
// peer_spiffe_id on each call.
class SpiffeBindings {
 public:
  SpiffeBindings() = default;
  // The binding credentials themselves, each as JSON.
  explicit SpiffeBindings(std::vector<std::string> bindings_json) : bindings_(std::move(bindings_json)) {}
  // The file that `vouch bind` writes. It is read at every check.
  static SpiffeBindings from_file(std::string path) {
    SpiffeBindings out;
    out.file_ = std::move(path);
    return out;
  }

  std::optional<std::vector<std::string>> trust_domains;  // the only ones accepted; nothing: any
  bool accept_presented = false;                          // a binding that comes with the call counts too
  uint64_t clock_skew_seconds = 30;                       // allowed clock drift for a binding's window

 private:
  friend class Guard;
  static constexpr size_t kMaxFile = 8 * 1024 * 1024;

  // As the core takes them. It throws for a binding that is not JSON.
  guard_detail::Json to_json() const {
    using guard_detail::Json;
    Json bindings = Json::array();
    for (const std::string& one : bindings_) bindings.push(Json::parse(one));
    if (!file_.empty()) {
      // While the file cannot be used, nothing in it counts.
      for (Json& one : read_file()) bindings.push(std::move(one));
    }
    Json out = Json::object();
    out.set("bindings", std::move(bindings));
    Json domains;
    if (trust_domains) {
      domains = Json::array();
      for (const std::string& one : *trust_domains) domains.push(Json::text(one));
    }
    out.set("trustDomains", std::move(domains));
    out.set("acceptPresented", Json::boolean(accept_presented));
    out.set("clockSkewSeconds", Json::integer(static_cast<int64_t>(clock_skew_seconds)));
    return out;
  }

  std::vector<guard_detail::Json> read_file() const {
    using guard_detail::Json;
    try {
      std::error_code problem;
      if (!std::filesystem::is_regular_file(file_, problem)) return {};
      std::ifstream in(file_, std::ios::binary);
      if (!in) return {};
      std::string text(kMaxFile + 1, '\0');
      in.read(&text[0], static_cast<std::streamsize>(text.size()));
      if (in.bad()) return {};
      text.resize(static_cast<size_t>(in.gcount()));
      if (text.size() > kMaxFile) return {};
      while (text.rfind("\xef\xbb\xbf", 0) == 0) text.erase(0, 3);
      const Json read = Json::parse(text);
      try {
        return read.as_list();
      } catch (const JsonError&) {
        read.names();  // one binding alone, which is an object
        return {read};
      }
    } catch (const std::exception&) {
      return {};
    }
  }

  std::vector<std::string> bindings_;
  std::string file_;
};

// Where a guard records each decision, set in code (new in 5.0.0). It wins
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
// What a call with these arguments must name as its resource, so the sending
// side signs the same text a guard checks. `arguments_json` is the call's
// arguments as a JSON object; an argument named "credential" is left out.
// Without `resource_template` it is the canonical text of all of them; with
// one, such as "reports/{path}", the template filled from them. Throws
// VouchError, saying why, when they cannot make one.
inline std::string call_resource(const std::string& arguments_json,
                                 const std::string& resource_template = std::string()) {
  using guard_detail::Json;
  Json request = Json::object();
  request.set("arguments", Json::text(arguments_json));
  request.set("resource", Json::text_or_null(resource_template));
  const Json answer = guard_detail::ask_core(vouch_guard_rules, "callResource", std::move(request));
  if (const Json* problem = answer.find("problem")) throw VouchError(problem->as_text());
  return answer.at("resource").as_text();
}

// One question the certificate check asks: did this key sign these bytes?
struct SignatureCheck {
  std::string algorithm;   // "ecdsa-sha256", "ecdsa-sha384", "rsa-sha256", "rsa-sha384",
                           // "rsa-sha512", "rsa-pss-sha256", "rsa-pss-sha384" or
                           // "rsa-pss-sha512".
  std::string public_key;  // the signer's key, a DER SubjectPublicKeyInfo
  std::string message;     // what was signed
  std::string signature;   // as the certificate holds it (ECDSA in DER)
};

// Why a certificate names no workload. reason() is a fixed code, the same in
// every SDK: "svid_unavailable", "svid_malformed", "svid_expired",
// "svid_not_yet_valid", "svid_untrusted" or "trust_domain_not_accepted".
// what() adds more in plain words when there is more to say: an algorithm or
// a key that is not accepted is named there.
class PeerCertificateError : public VouchError {
 public:
  explicit PeerCertificateError(const std::string& reason, const std::string& detail = "")
      : VouchError(detail.empty() ? reason : reason + ": " + detail), reason_(reason) {}
  const std::string& reason() const noexcept { return reason_; }

 private:
  std::string reason_;
};

namespace guard_detail {

inline std::string base64_bytes(const std::string& text) {
  return ::vouch::detail::base64_encode(std::vector<uint8_t>(text.begin(), text.end()));
}

// The bytes of standard base64, as the core writes it.
inline std::string from_base64(const std::string& text) {
  std::string out;
  unsigned value = 0;
  int bits = 0;
  for (const char c : text) {
    int six = -1;
    if (c >= 'A' && c <= 'Z') six = c - 'A';
    if (c >= 'a' && c <= 'z') six = c - 'a' + 26;
    if (c >= '0' && c <= '9') six = c - '0' + 52;
    if (c == '+') six = 62;
    if (c == '/') six = 63;
    if (six < 0) continue;
    value = (value << 6) | static_cast<unsigned>(six);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<char>((value >> bits) & 0xff));
    }
  }
  return out;
}

}  // namespace guard_detail

// Reads the caller's SPIFFE ID from the client certificate of its TLS
// connection, with the same rules as the Python SDK: exactly one URI subject
// alternative name, a SPIFFE ID with a path; no CA; inside its validity
// window; and a chain to an authority of the trust domain its own ID names.
//
// The certificate comes from your TLS layer, which checked that the client
// holds its key, never from a header. The core checks the signatures: ECDSA
// P-256 or P-384 with SHA-256 or SHA-384, and RSA of 2048 to 16384 bits with
// SHA-256, SHA-384 or SHA-512, and ML-DSA-44, -65 and -87 (which verify is
// never asked about). Anything else is refused, and what() names it.
// Give verify to check signatures with your own TLS library instead. Give the
// reader to a guard as GuardOptions::peer_certificate, and set
// Call::peer_certificate.
class PeerCertificate {
 public:
  using Verify = std::function<bool(const SignatureCheck&)>;

  // `bundles` holds, for each trust domain you accept, the PEM text of its
  // certificate authorities. Throws VouchError on one that cannot be used.
  explicit PeerCertificate(const std::map<std::string, std::string>& bundles, Verify verify = nullptr)
      : verify_(std::move(verify)) {
    using guard_detail::Json;
    for (const auto& [domain, pem] : bundles) bundles_.set(domain, Json::text(pem));
    Json request = Json::object();
    request.set("bundles", bundles_);
    guard_detail::ask_core(vouch_guard_rules, "peerId", std::move(request));
  }

  // The SPIFFE ID. `chain` is what the client showed, leaf first, each one DER
  // bytes (or PEM text). Throws PeerCertificateError.
  std::string read(const std::vector<std::string>& chain,
                   std::chrono::system_clock::time_point at = std::chrono::system_clock::now()) const {
    using guard_detail::Json;
    const auto now_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(at.time_since_epoch()).count();
    Json certificates = Json::array();
    for (const std::string& one : chain) {
      if (one.rfind("-----BEGIN", 0) == 0) {
        certificates.push(Json::text(one));
      } else {
        certificates.push(Json::text(guard_detail::base64_bytes(one)));
      }
    }
    // One look at what was kept, for the whole read: every round asks the
    // same questions in the same order. The core reads the leaf's domain only.
    Json kept = Json::object();
    {
      std::lock_guard<std::mutex> hold(lock_);
      for (const auto& [domain, list] : kept_) {
        Json certs = Json::array();
        for (const std::string& one : list) certs.push(Json::text(one));
        kept.set(domain, std::move(certs));
      }
    }
    Json answers = Json::array();
    // The search asks at most 64 signatures, twice over.
    for (int round = 0; round <= 128; ++round) {
      Json request = Json::object();
      request.set("bundles", bundles_);
      request.set("chain", certificates);
      request.set("nowMs", Json::integer(static_cast<int64_t>(now_ms)));
      request.set("kept", kept);
      request.set("answers", answers);
      request.set("builtIn", Json::boolean(!verify_));
      const Json answer = guard_detail::ask_core(vouch_guard_rules, "peerId", std::move(request));
      if (answer.at("next").as_text_or_empty() == "verify") {
        // Each answer names the question it answers.
        Json one = Json::object();
        one.set("question", answer.at("question"));
        one.set("yes", Json::boolean(check(answer)));
        answers.push(std::move(one));
        continue;
      }
      if (answer.at("spiffeId").is_null()) {
        const Json* more = answer.find("detail");
        throw PeerCertificateError(answer.at("reason").as_text(), more ? more->as_text() : "");
      }
      const std::string id = answer.at("spiffeId").as_text();
      keep(id, answer.at("kept"));
      return id;
    }
    throw PeerCertificateError("svid_untrusted");
  }

  // read, but empty on any refusal, said once on std::clog for each reason.
  // Only the first one of a reason says its detail too: a detail can quote
  // what the client sent, so it is never what counts as the same thing.
  std::optional<std::string> read_or_none(
      const std::vector<std::string>& chain,
      std::chrono::system_clock::time_point at = std::chrono::system_clock::now()) const {
    std::string reason;
    std::string why;
    try {
      return read(chain, at);
    } catch (const PeerCertificateError& e) {
      reason = e.reason();
      why = e.what();
    } catch (const std::exception&) {
      reason = why = "svid_malformed";
    }
    std::lock_guard<std::mutex> hold(lock_);
    if (told_.insert(reason).second) {
      std::clog << "Vouch Protocol: a call's client certificate names no workload this server "
                   "accepts ("
                << why << ")" << std::endl;
    }
    return std::nullopt;
  }

 private:
  bool check(const guard_detail::Json& question) const {
    if (!verify_) return false;
    try {
      SignatureCheck asked;
      asked.algorithm = question.at("algorithm").as_text();
      asked.public_key = guard_detail::from_base64(question.at("publicKey").as_text());
      asked.message = guard_detail::from_base64(question.at("message").as_text());
      asked.signature = guard_detail::from_base64(question.at("signature").as_text());
      return verify_(asked);
    } catch (...) {
      return false;
    }
  }

  // Remember the certificates that signed a leaf: a resumed TLS session shows
  // the leaf alone. Each is checked again whenever it is used.
  void keep(const std::string& id, const guard_detail::Json& between) const {
    const size_t from = id.find("//") + 2;
    const std::string domain = id.substr(from, id.find('/', from) - from);
    std::lock_guard<std::mutex> hold(lock_);
    std::vector<std::string>& list = kept_[domain];
    for (const guard_detail::Json& one : between.as_list()) {
      const std::string cert = one.as_text();
      if (std::find(list.begin(), list.end(), cert) == list.end()) list.push_back(cert);
    }
    if (list.size() > 32) list.erase(list.begin(), list.end() - 32);
  }

  guard_detail::Json bundles_ = guard_detail::Json::object();
  Verify verify_;
  mutable std::mutex lock_;
  mutable std::map<std::string, std::vector<std::string>> kept_;
  mutable std::set<std::string> told_;
};

struct GuardOptions {
  // Where used credentials are remembered. Default: this program's memory.
  std::shared_ptr<ReplayStore> replay_store;

  // These fetch over the network, and give back the text they got. Use https
  // only, do not follow redirects, and limit the time and the size. Throw when
  // the fetch fails: an empty text is an answer that came, and is refused.
  // Without one, a credential that needs it is refused.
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
  // Is this DID on a revocation registry? The guard asks about the signer, and
  // about who gave and who got each grant. To throw is to say that nobody knows,
  // and the call is refused. See RevocationRegistry.
  std::function<bool(const std::string& did)> revocation_registry;
  // Check each grant of a chain against these. It takes the place of `epochs`.
  std::shared_ptr<const AuthorityEpochs> authority_epochs;
  // Check which workload calls, against these bindings.
  std::optional<SpiffeBindings> spiffe;
  // Read each caller's workload from its client certificate
  // (Call::peer_certificate). Then an ID your code passes in never counts.
  // It needs spiffe.
  std::shared_ptr<const PeerCertificate> peer_certificate;
  // Gets one span for each decision, to put on your tracer, as JSON:
  // {"name", "attributes", "events"}. A span never changes a decision.
  std::function<void(const std::string& span_json)> on_span;
  std::vector<std::string> span_partners;  // refused issuers a span may name

  // The time now. Default: the system clock.
  std::function<std::chrono::system_clock::time_point()> clock;
  // Gets one line for each decision, safe to write to a log as it is. The
  // guard's own notes, such as where it records, go to std::clog.
  std::function<void(const std::string& line)> log;

  // Where the guard records each decision. Default: as the policy says, which
  // is vouch-audit.jsonl next to the policy file.
  std::optional<Audit> audit;

  // Where calls under a job card are counted: a job::MemoryJobStore, or a
  // job::FileJobStore that every guard on the computer shares. Give it the
  // store the card was signed for (JobCardOptions::store). Without one, every
  // call under a job card is refused, with nothing counted.
  std::shared_ptr<job::JobStore> job_store;

  // The guard's own key (a did:key with an Ed25519 key it holds), so it can
  // report tries to the vitals service of a job card that names it in
  // watchedBy. Each call it refuses as outside such a card is reported in the
  // background: the answer never waits for it, and never changes. The job
  // store must then be a job::VitalsJobStore.
  std::shared_ptr<const AgentIdentity> identity;
};

// -- stopping an agent from code (new in 5.0.0) -------------------------------------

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

namespace detail {
// The seed a guard signs its reports of tries with.
struct ReportAccess {
  static bool holds_key(const AgentIdentity& agent) { return !agent.backend_ && !agent.seed_b64_.empty(); }
  static std::string seed_hex(const AgentIdentity& agent) { return job::detail::seed_hex(agent.seed_b64_); }
  // {mldsaSecretKey, mldsaPublicKey} (base64), or an empty object.
  static guard_detail::Json mldsa_keys(const AgentIdentity& agent) {
    guard_detail::Json out = guard_detail::Json::object();
    for (const char* name : {"mldsaSecretKey", "mldsaPublicKey"}) {
      const guard_detail::Json* key = agent.extra_->find(name);
      if (key == nullptr || !key->is_text()) return guard_detail::Json::object();
      out.set(name, *key);
    }
    return out;
  }
};
}  // namespace detail

namespace guard_detail {

// The first grant of the credential's chain, or the credential itself: where a
// call under a job card has its card.
inline Json first_grant(const Json& credential) {
  try {
    const Json* chain = credential.at("credentialSubject").find("delegationChain");
    if (chain != nullptr && chain->is_list() && !chain->as_list().empty()) {
      const Json* card = chain->as_list()[0].find("parentCredential");
      if (card != nullptr && card->is_object()) return *card;
    }
  } catch (const JsonError&) {
    // No chain to read: the credential is its own first grant.
  }
  return credential;
}

// The member `name` of `value` when it is there and `value` is an object, else null.
inline const Json* member_of(const Json* value, const char* name) {
  return value != nullptr && value->is_object() ? value->find(name) : nullptr;
}

// `store`, with the ML-DSA key of its vitals service when it was given none:
// the one the policy pins (`pins` is its trust.keys), else the one `card`
// names when the policy pins the ML-DSA key of the card's owner. `checked` is
// false for a card whose signatures nothing has checked yet.
inline std::shared_ptr<job::JobStore> keyed_store(const std::shared_ptr<job::JobStore>& store, const Json& pins,
                                                  const Json& card, bool checked) {
  const auto* keyed = dynamic_cast<const job::VitalsKeyed*>(store.get());
  if (keyed == nullptr || !keyed->mldsa_key().empty()) return store;
  try {
    const auto pinned = [&pins](const std::string& did) -> const Json* {
      const Json* key = member_of(member_of(&pins, did.c_str()), "mldsa");
      return key != nullptr && key->is_text() ? key : nullptr;
    };
    const Json* given = pinned(keyed->vitals_did());
    if (given != nullptr) return keyed->with_mldsa_key(given->as_text());
    const Json* issuer = member_of(&card, "issuer");
    if (issuer != nullptr && issuer->is_object()) issuer = issuer->find("id");
    const Json* owner = issuer != nullptr && issuer->is_text() ? pinned(issuer->as_text()) : nullptr;
    if (owner == nullptr) return store;
    if (!checked) {
      Json verify = Json::object();
      verify.set("card", card);
      job::detail::ask("job.cardVerify", std::move(verify));
    }
    Json ask = Json::object();
    ask.set("card", card);
    ask.set("ownerMldsaPublicKey", *owner);
    const Json said = job::detail::ask("job.vitalsKeys", std::move(ask));
    const Json* vitals = said.find("vitals");
    const Json* mldsa = member_of(said.find("keys"), "mldsa");
    if (vitals == nullptr || !vitals->is_text() || vitals->as_text() != keyed->vitals_did() || mldsa == nullptr ||
        !mldsa->is_text()) {
      return store;
    }
    return keyed->with_mldsa_key(mldsa->as_text());
  } catch (const std::exception&) {
    return store;  // not a card that can be read: no key from it
  }
}

// A guard's reports of tries, sent to the vitals service a job card counts
// at. When a card names the guard in watchedBy, each call it refuses as
// outside the card (job.isTry) is reported, with the signed call, its
// arguments, its job pass and its session proof. The vitals service checks
// each one again and may pause that agent. One thread of its own sends them:
// a report never holds up or changes the guard's answer. One that cannot be
// sent is logged and sent again with the next try. The core decides which
// calls go in a report (job.reportNote), so every language reports the same
// calls. This is Python's vouch.guard._reports.TryReporter, in C++.
class TryReporter {
 public:
  static constexpr size_t kMaxTries = 8;       // the most tries one report carries (the core's limit)
  static constexpr size_t kMaxKept = 1000;     // the most agents whose unsent tries are kept
  static constexpr size_t kMaxWaiting = 1000;  // the most reports waiting to be sent

  // `clock` dates each report: the guard passes its own clock (empty is the
  // computer's clock). post_quantum = false signs each report with the
  // Ed25519 key alone. `pins` is the policy's trust.keys.
  TryReporter(std::shared_ptr<const AgentIdentity> identity, std::shared_ptr<job::JobStore> store,
              std::function<std::chrono::system_clock::time_point()> clock = nullptr, bool post_quantum = true,
              Json pins = Json::object())
      : identity_(std::move(identity)),
        store_(std::move(store)),
        clock_(std::move(clock)),
        post_quantum_(post_quantum),
        pins_(std::move(pins)) {}
  TryReporter(const TryReporter&) = delete;
  TryReporter& operator=(const TryReporter&) = delete;
  ~TryReporter() {
    {
      std::lock_guard<std::mutex> hold(mu_);
      stopping_ = true;
    }
    cv_.notify_all();
    if (worker_.joinable()) worker_.join();
  }

  // One refused call: reported when it is a try under a card that names this
  // guard. Never throws, never blocks on the network.
  void note(const Json& credential_text, const Json& call, const Json& arguments, const std::string& code) noexcept {
    try {
      if (!credential_text.is_text()) return;
      Json ask = Json::object();
      ask.set("guard", Json::text(identity_->did()));
      ask.set("code", Json::text(code));
      ask.set("credential", Json::parse(credential_text.as_text()));
      if (arguments.is_object()) ask.set("arguments", arguments);
      for (const char* name : {"livePass", "sessionProof"}) {
        const Json* given = call.find(name);
        if (given != nullptr && (given->is_object() || given->is_list())) ask.set(name, *given);
      }
      const Json said = job::detail::ask("job.reportNote", std::move(ask));
      const Json& found = said.at("try");
      if (!found.is_object()) return;
      Send next{found.at("job").as_text(), found.at("member").as_text(), found.at("card")};
      const std::string mark = found.at("mark").as_text();
      std::lock_guard<std::mutex> hold(mu_);
      if (sent_.count(mark) != 0) return;
      const Key key{next.job, next.member};
      auto at = unsent_.find(key);
      if (at == unsent_.end()) {
        at = unsent_.emplace(key, std::vector<Try>()).first;
        order_.push_back(key);
      }
      for (const Try& t : at->second) {
        if (t.mark == mark) return;
      }
      at->second.push_back(Try{mark, found.at("attempt")});
      if (at->second.size() > kMaxTries) at->second.erase(at->second.begin());
      while (order_.size() > kMaxKept) {
        unsent_.erase(order_.front());
        order_.pop_front();
      }
      if (waiting_.size() >= kMaxWaiting) {
        std::clog << "Vouch Protocol: too many reports waiting; this one goes with the next" << std::endl;
        return;
      }
      waiting_.push_back(std::move(next));
      if (!worker_.joinable()) worker_ = std::thread([this] { run(); });
      cv_.notify_one();
    } catch (const std::exception& e) {
      std::clog << "Vouch Protocol: a try could not be noted for its report (" << e.what() << ")" << std::endl;
    } catch (...) {
      std::clog << "Vouch Protocol: a try could not be noted for its report" << std::endl;
    }
  }

  int64_t sent() const { return done_.load(); }

 private:
  using Key = std::pair<std::string, std::string>;  // card digest, agent
  struct Try {
    std::string mark;
    Json attempt;
  };
  struct Send {
    std::string job, member;
    Json card;
  };

  void run() {
    for (;;) {
      Send next;
      {
        std::unique_lock<std::mutex> hold(mu_);
        cv_.wait(hold, [this] { return stopping_ || !waiting_.empty(); });
        if (stopping_) return;
        next = std::move(waiting_.front());
        waiting_.pop_front();
      }
      send(next);
    }
  }

  void send(const Send& next) {
    const Key key{next.job, next.member};
    std::vector<Try> batch;
    {
      std::lock_guard<std::mutex> hold(mu_);
      auto at = unsent_.find(key);
      if (at != unsent_.end()) batch = at->second;
    }
    if (batch.empty()) return;
    try {
      Json tries = Json::array();
      for (const Try& t : batch) tries.push(t.attempt);
      Json ask = Json::object();
      ask.set("kind", Json::text("guard"));
      ask.set("by", Json::text(identity_->did()));
      std::string seed = detail::ReportAccess::seed_hex(*identity_);
      ask.set("seed", Json::text(seed));
      std::fill(seed.begin(), seed.end(), '\0');
      if (post_quantum_) {
        const Json second = detail::ReportAccess::mldsa_keys(*identity_);
        for (const std::string& name : second.names()) ask.set(name, second.at(name));
      } else {
        ask.set("postQuantum", Json::boolean(false));
      }
      ask.set("job", Json::text(next.job));
      ask.set("member", Json::text(next.member));
      ask.set("tries", std::move(tries));
      ask.set("now", Json::text(job::detail::protocol_time(clock_ ? clock_() : std::chrono::system_clock::now())));
      const Json made = job::detail::ask("job.reportBuild", std::move(ask));
      const std::shared_ptr<job::JobStore> store = keyed_store(store_, pins_, next.card, false);
      auto* taker = dynamic_cast<job::ReportTaker*>(store.get());
      if (taker == nullptr) throw VouchError("the job store takes no reports");
      taker->report(made.at("report").dump(), next.card.dump());
    } catch (const std::exception& e) {
      std::clog << "Vouch Protocol: a report of " << batch.size() << " tries by " << next.member
                << " could not be sent (" << e.what() << "); it goes with the next try" << std::endl;
      return;
    }
    std::lock_guard<std::mutex> hold(mu_);
    auto at = unsent_.find(key);
    if (at != unsent_.end()) {
      std::vector<Try> left;
      for (const Try& t : at->second) {
        bool in_batch = false;
        for (const Try& b : batch) in_batch = in_batch || b.mark == t.mark;
        if (!in_batch) left.push_back(t);
      }
      if (left.empty()) {
        unsent_.erase(at);
        for (auto it = order_.begin(); it != order_.end(); ++it) {
          if (*it == key) {
            order_.erase(it);
            break;
          }
        }
      } else {
        at->second = std::move(left);
      }
    }
    for (const Try& b : batch) {
      if (sent_.insert(b.mark).second) sent_list_.push_back(b.mark);
    }
    while (sent_list_.size() > kMaxKept * kMaxTries) {
      sent_.erase(sent_list_.front());
      sent_list_.pop_front();
    }
    done_++;
  }

  std::shared_ptr<const AgentIdentity> identity_;
  std::shared_ptr<job::JobStore> store_;  // a job::ReportTaker
  std::function<std::chrono::system_clock::time_point()> clock_;
  bool post_quantum_ = true;
  Json pins_;
  std::mutex mu_;
  std::condition_variable cv_;
  std::map<Key, std::vector<Try>> unsent_;
  std::deque<Key> order_;
  std::set<std::string> sent_;
  std::deque<std::string> sent_list_;
  std::deque<Send> waiting_;
  std::thread worker_;
  bool stopping_ = false;
  std::atomic<int64_t> done_{0};
};

}  // namespace guard_detail

// Decides whether a call may run. Make one when your program starts, and use it
// from as many threads as you like.
class Guard {
 public:
  explicit Guard(Policy policy, GuardOptions options = GuardOptions()) try
      : policy_(std::move(policy)), options_(std::move(options)) {
    using guard_detail::Json;
    // What is read would be of no use, and a call would run whatever
    // workspace it came from.
    if (options_.peer_certificate && !options_.spiffe) {
      throw PolicyError(
          "peer_certificate says which workspace a call comes from, and the guard does not check it. Say which "
          "workspace each agent may call from: options.spiffe = SpiffeBindings::from_file(\"bindings.json\")");
    }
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
    if (options_.epochs || options_.authority_epochs) can_.push_back("epochs");
    if (options_.revocation_registry) can_.push_back("registry");
    if (options_.identity) {
      const std::string& did = options_.identity->did();
      if (did.rfind("did:key:", 0) != 0 || !detail::ReportAccess::holds_key(*options_.identity)) {
        throw PolicyError("a guard's identity is a did:key with an Ed25519 key it holds");
      }
      if (dynamic_cast<job::ReportTaker*>(options_.job_store.get()) == nullptr) {
        throw PolicyError(
            "a guard with an identity reports to a vitals service: give it a job::VitalsJobStore as job_store");
      }
      const Json* hybrid = guard_detail::member_of(policy_.effective_.find("signing"), "hybrid");
      const bool post_quantum = hybrid == nullptr || hybrid->dump() != "false";
      // Said now: a report that cannot be signed would never be sent.
      if (post_quantum && detail::ReportAccess::mldsa_keys(*options_.identity).names().empty()) {
        throw PolicyError("a guard signs its reports with both signatures, and " + did +
                          " holds no ML-DSA key. Add one: vouch init --add-post-quantum-key, or set "
                          "\"signing\": {\"hybrid\": false} in the policy to sign with the Ed25519 key alone");
      }
      reporter_ = std::make_shared<guard_detail::TryReporter>(options_.identity, options_.job_store, options_.clock,
                                                             post_quantum, pinned_keys());
    }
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
    const Json bound = workspace();
    if (!bound.is_null()) request.set("workspace", bound);
    const Json started = guard_detail::ask_core(vouch_guard_rules, "start", std::move(request));
    std::vector<std::string> errors = guard_detail::error_lines(started);
    if (!errors.empty()) throw PolicyError(std::move(errors));
    if (const Json* said = started.find("say")) say(*said);
    start_recording();
  } catch (const JsonError& e) {
    throw PolicyError(e.what());
  }
  explicit Guard(const Rules& rules, GuardOptions options = GuardOptions())
      : Guard(rules.policy(), std::move(options)) {}

  const Policy& policy() const { return policy_; }

  // How many reports of tries this guard sent and the vitals service signed
  // that it read. Zero for a guard with no identity.
  int64_t reports_sent() const { return reporter_ ? reporter_->sent() : 0; }

  // The file this guard records each decision in, or nothing when recording
  // is off.
  std::optional<std::string> audit_path() const {
    if (!recording_) return std::nullopt;
    return recording_->path;
  }

  // Stop an agent, or one grant, at this server, from its next call on (new in
  // 5.0.0). `what` is the agent's DID (it stops the agent and everything under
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
    return checked(credential, call, nullptr);
  }

  // Decide one call signed with AgentIdentity::sign_call: the request
  // {"action", "arguments", "credential"} as JSON text. The same decision as
  // check(). On a yes, run the tool with exactly the request's arguments:
  // they are the ones the credential signed (their hash is its resource), and
  // the guard checks them against the job card. `with` is what else came
  // with the call, such as the live pass. Never throws.
  //
  //   vouch::CheckCallOptions with;
  //   with.live_pass = helper_live_pass_json;
  //   vouch::Decision decision = guard.check_call(request, with);
  Decision check_call(const std::string& request, const CheckCallOptions& with = CheckCallOptions()) const noexcept {
    using guard_detail::Json;
    try {
      Json signed_call;
      try {
        signed_call = Json::parse(request);
      } catch (const JsonError&) {
        // Not JSON with one reading: the core refuses it as no signed call.
      }
      Json ask_read = Json::object();
      ask_read.set("request", signed_call);
      const Json read = job::detail::ask("job.readCall", std::move(ask_read));
      if (const Json* refusal = read.find("refusal")) {
        std::string action = "-";
        if (signed_call.is_object()) {
          const Json* named = signed_call.find("action");
          if (named != nullptr && named->is_text() && !named->as_text().empty()) action = named->as_text();
        }
        return refuse_call(called(action, "", with), Decision::denied(refusal->at("reason").as_text(),
                                                                      refusal->at("detail").as_text_or_empty(), ""));
      }
      const Json& asked = read.at("call");
      Call call = called(asked.at("action").as_text(), asked.at("resource").as_text(), with);
      call.arguments = asked.at("arguments").dump();
      return check(read.at("credential").dump(), call);
    } catch (...) {
      try {
        return refuse_call(Call("-", ""), failed("the guard could not finish the check"));
      } catch (...) {
        return failed("the guard could not finish the check");
      }
    }
  }

  // check() for a call whose amount only your tool can say. `amount` is asked
  // once every other check passed, so a refused call asks for nothing. Nothing,
  // or a throw, refuses the call. call.amount is not used.
  Decision check_with_amount(const std::string& credential, const Call& call,
                             const std::function<std::optional<double>()>& amount) const {
    Call without = call;
    without.amount.reset();
    return checked(credential, without, amount ? amount : [] { return std::optional<double>(); });
  }

  // Whether the credential of an A2A agent card is good for the card. A card that
  // declares A2A_EXTENSION_URI holds it in the params of that declaration. `card` is
  // the text you received. A card is shown to many, so its credential is not
  // used up, unless `single_use` is true.
  Decision check_agent_card(const std::string& card, bool single_use = false) const {
    using guard_detail::Json;
    Json named = Json::object();
    named.set("action", Json::text("operate"));
    return decided("a2a", named, shown_call(named), [&]() -> Decision {
      Json input = Json::object();
      input.set("card", Json::text(card));
      input.set("singleUse", Json::boolean(single_use));
      return ask(input, single_use);
    });
  }

  // Whether a tool call an OpenAI model asked for may run. `tool_call` is the
  // call as JSON text, and `credential` came beside it. `resource` and `amount`
  // are as in check_tool_call. On a yes, run decision.tool() with
  // decision.arguments_json().
  Decision check_openai_tool_call(const std::string& tool_call, const std::string& credential,
                                  const std::string& resource = std::string(),
                                  const std::string& amount = std::string()) const {
    using guard_detail::Json;
    // The call as the trail shows it: never its arguments.
    return decided("openai", Json::object(), tool_seen(Json()), [&](Json& seen) -> Decision {
      Json request = Json::object();
      request.set("toolCall", Json::text(tool_call));
      request.set("resource", Json::text_or_null(resource));
      request.set("amount", Json::text_or_null(amount));
      const Json read = guard_detail::ask_core(vouch_guard_rules, "openaiCall", std::move(request));
      const Json& call = read.at("call");
      const std::string tool = call.at("action").as_text();
      seen = tool_seen(call);
      const Json sent = Json::text_or_null(credential);
      Json job_arguments = read.at("arguments");
      const Json asked = job_call(sent, call, {read.at("arguments")}, &job_arguments);
      Decision out = ask(input_of(sent, asked), consumes(call), nullptr, nullptr, job_arguments);
      if (out.allowed()) {
        out.tool_ = tool;
        out.arguments_ = read.at("arguments").dump();
      }
      return out;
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
                           const std::string& input_schema = std::string(),
                           const std::optional<std::vector<std::string>>& peer_certificate =
                               std::nullopt) const {
    using guard_detail::Json;
    // The call as the trail shows it: never its arguments.
    return decided("mcp", Json::object(), tool_seen(Json()), [&](Json& seen) -> Decision {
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
      Json call = read.at("call");
      read_peer(call, peer_certificate);
      seen = tool_seen(call);
      // A job call may sign the arguments as the tool gets them, or as they
      // were sent: the job step reads the ones it signed.
      Json job_arguments = read.at("arguments");
      const Json asked = job_call(credential, call, {read.at("arguments"), as_sent(params_json)}, &job_arguments);
      Decision out = ask(input_of(credential, asked), true, nullptr, nullptr, job_arguments);
      if (out.allowed()) {
        out.tool_ = tool;
        out.arguments_ = arguments;
      }
      return out;
    });
  }

 private:
  friend class HasuraWebhook;
  friend class HttpGuard;
  friend struct guard_detail::GuardAccess;
  using Json = guard_detail::Json;
  using Clock = std::chrono::steady_clock;
  using Amount = std::function<std::optional<double>()>;
  // A check that runs after every other one passed and before the credential
  // is marked used. A decision refuses. It can never allow.
  using LastCheck = std::function<std::optional<Decision>(const Decision&)>;
  // What a call uses up, such as one of a task grant's calls, taken as the
  // very last step of a call every other check let through: after the mark and
  // every late check. A call refused earlier takes nothing. A decision refuses.
  using TakeLast = std::function<std::optional<Decision>()>;

  Decision checked(const std::string& credential, const Call& call, const Amount& amount,
                   const LastCheck* last = nullptr, const TakeLast* take = nullptr) const {
    Json named = Json::object();
    try {
      named.set("action", Json::text(call.action));
      if (call.tier) named.set("tier", Json::text(*call.tier));
    } catch (const JsonError&) {
      // The check refuses it below. The span does without.
    }
    return decided("function", named, trail_call(call), [&]() -> Decision {
      if (!guard_detail::is_utf8(credential)) {
        return Decision::refused(REASON_NOT_READABLE, DETAIL_NOT_JSON, "the credential is not UTF-8");
      }
      if (call.amount && !std::isfinite(*call.amount)) {
        return Decision::refused(REASON_MISMATCH, DETAIL_CALL_AMOUNT, "the amount is not a number");
      }
      Json asked;
      try {
        asked = json_of(without_passed_peer(call));
        read_peer(asked, call.peer_certificate);
      } catch (const JsonError&) {
        return Decision::refused(REASON_MISMATCH, DETAIL_NOT_CANONICAL, "the call is not UTF-8");
      }
      Json arguments;
      if (call.arguments) {
        try {
          arguments = Json::parse(*call.arguments);
        } catch (const JsonError&) {
          return Decision::refused(REASON_MISMATCH, DETAIL_NOT_CANONICAL, "the arguments are not JSON");
        }
      }
      return take_last(ask(input_of(Json::text_or_null(credential), asked), call.consume, amount, last, arguments),
                       take);
    });
  }

  // Run `take` on a call that is allowed, as the last step before the yes. A
  // trail that cannot take the entry refuses first, so it takes nothing.
  Decision take_last(Decision out, const TakeLast* take) const {
    if (!out.allowed_ || take == nullptr) return out;
    if (!audit_ready()) return audit_not_ready();
    std::optional<Decision> refusal = (*take)();
    if (!refusal) return out;
    refusal->allowed_ = false;
    refusal->issuer_ = out.issuer_;
    refusal->passport_ = out.passport_;
    return *refusal;
  }

  // Whether the workload comes from a certificate, so that an ID your code
  // passed in does not count.
  bool certificate_decides(const std::optional<std::vector<std::string>>& chain) const {
    return options_.peer_certificate != nullptr || chain.has_value();
  }

  Call without_passed_peer(const Call& call) const {
    Call out = call;
    if (certificate_decides(call.peer_certificate)) out.peer_spiffe_id.reset();
    return out;
  }

  void read_peer(Json& call, const std::optional<std::vector<std::string>>& chain) const {
    if (!options_.peer_certificate || !chain) return;
    if (const auto id = options_.peer_certificate->read_or_none(*chain, now())) {
      call.set("peerSpiffeId", Json::text(*id));
    }
  }

  // The call check_call decides: what the signed call says, and what else came with it.
  static Call called(const std::string& action, const std::string& resource, const CheckCallOptions& with) {
    Call call(action, resource);
    call.live_pass = with.live_pass;
    call.session_proof = with.session_proof;
    call.target = with.target;
    call.tier = with.tier;
    call.amount = with.amount;
    call.peer_spiffe_id = with.peer_spiffe_id;
    call.spiffe_binding = with.spiffe_binding;
    call.peer_read = with.peer_read;
    call.peer_certificate = with.peer_certificate;
    call.callers_by_name = with.callers_by_name;
    return call;
  }

  // Record and log a call that was refused before it could be checked.
  Decision refuse_call(const Call& call, const Decision& refusal) const {
    return decided("function", Json::object(), trail_call(call), [&]() -> Decision { return refusal; });
  }

  // What says which call a step is about.
  static Json input_of(const Json& credential, const Json& call) {
    Json out = Json::object();
    out.set("credential", credential);
    out.set("call", call);
    return out;
  }

  // A credential is used up unless the call says "consume": false.
  static bool consumes(const Json& call) {
    const Json* said = call.find("consume");
    return said == nullptr || said->dump() != "false";
  }

  // The bindings as the core takes them, or null. A file is read now.
  Json workspace() const { return options_.spiffe ? options_.spiffe->to_json() : Json(); }

  // Put the decision on a span, and give it back unchanged.
  Decision spanned(const char* transport, const Json& call, Decision out) const {
    if (!options_.on_span) return out;
    try {
      const auto said = [](const std::string& text) { return Json::text_or_null(text); };
      Json named = Json::object();
      for (const char* name : {"action", "tier"}) {
        const Json* found = call.find(name);
        named.set(name, found != nullptr ? *found : Json());
      }
      Json decision = Json::object();
      decision.set("allowed", Json::boolean(out.allowed_));
      decision.set("reason", said(out.reason_));
      decision.set("detail", said(out.detail_));
      decision.set("issuer", said(out.issuer_));
      decision.set("ruleId", said(out.rule_id_));
      decision.set("tier", said(out.tier_));
      decision.set("passport", out.passport_.empty() ? Json() : Json::parse(out.passport_));
      Json partners = Json::array();
      for (const std::string& did : options_.span_partners) partners.push(Json::text(did));
      Json request = Json::object();
      request.set("kind", Json::text("guard"));
      request.set("transport", Json::text(transport));
      request.set("recordRefusedIssuers", std::move(partners));
      request.set("call", std::move(named));
      request.set("decision", std::move(decision));
      options_.on_span(guard_detail::ask_core(vouch_guard_rules, "span", std::move(request)).dump());
    } catch (...) {
      // A span never changes a decision.
    }
    return out;
  }

  static constexpr int kMaxRounds = 64;

  // Every check goes through here. Whatever goes wrong, the answer is no. The
  // decision is recorded in the audit trail, logged as one line and put on a
  // span, before it goes back. `seen` is the call as the trail shows it; a
  // `work` that takes it puts the call it read in its place (never a tool
  // call's arguments). `named` is the call as the span shows it.
  template <class Work>
  Decision decided(const char* transport, const Json& named, Json seen, Work&& work) const {
    Decision out;
    try {
      if constexpr (std::is_invocable_v<Work&, Json&>) {
        out = work(seen);
      } else {
        out = work();
      }
    } catch (const VouchError&) {
      out = failed("the core gave no answer the guard can use");
    } catch (const JsonError&) {
      out = failed("the core gave no answer the guard can use");
    } catch (...) {
      out = failed("the guard could not finish the check");
    }
    // Record first, then log once: a refusal for an entry not written brings
    // its own line, in place of the decision's.
    out = recorded(seen, std::move(out));
    if (options_.log) {
      try {
        options_.log(out.log_);
      } catch (...) {
        out = failed("the log did not take the line");
      }
    }
    return spanned(transport, named, std::move(out));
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

  // What the trail shows of a call the core read: its action, and the resource
  // a tool call's template made (logResource, never its arguments) or else the
  // resource. A call not read yet shows neither.
  static Json shown_call(const Json& call) {
    try {
      Json out = Json::object();
      const Json* action = call.find("action");
      out.set("action", action != nullptr ? *action : Json());
      const char* shown = call.find("logResource") != nullptr ? "logResource" : "resource";
      const Json* resource = call.find(shown);
      out.set(shown, resource != nullptr ? *resource : Json());
      return out;
    } catch (const JsonError&) {
      return tool_seen(Json());
    }
  }

  // A tool call as the trail shows it: its action and logResource only, which
  // is null when no template made the resource. Never its arguments.
  static Json tool_seen(const Json& call) {
    Json out = Json::object();
    out.set("action", Json());
    out.set("logResource", Json());
    if (call.is_null()) return out;
    try {
      const Json* action = call.find("action");
      const Json* made = call.find("logResource");
      if (action != nullptr) out.set("action", *action);
      if (made != nullptr) out.set("logResource", *made);
    } catch (const JsonError&) {
      // Not a call: it shows neither.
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
        for (const char* name : {"issuer", "credentialId"}) {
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
    refused.log_ = std::string("DENY   -  -  -  ") + REASON_AUDIT_NOT_WRITTEN + " [" + refused.note_ + "]";
    return refused;
  }

  // Whether the entry the policy requires could be written to the trail now
  // (the core's "ready"). A trail that is off or not required is ready.
  bool audit_ready() const {
    if (!recording_ || !recording_->required) return true;
    try {
      Json request = Json::object();
      request.set("path", Json::text(recording_->path));
      return ask_audit("ready", std::move(request)).at("ready").as_boolean();
    } catch (...) {
      return false;
    }
  }

  // The refusal of a call whose required entry cannot be written now.
  static Decision audit_not_ready() {
    Decision refused;
    refused.reason_ = REASON_AUDIT_NOT_WRITTEN;
    refused.note_ = "audit_not_written";
    return refused;
  }

  static Json json_of(const Call& call) {
    Json out = Json::object();
    out.set("action", Json::text(call.action));
    out.set("resource", call.resource_error ? Json() : Json::text(call.resource));
    out.set("consume", Json::boolean(call.consume));
    if (call.amount) out.set("amount", Json::number(*call.amount));
    if (call.live_pass) out.set("livePass", parsed(*call.live_pass));
    if (call.session_proof) out.set("sessionProof", parsed(*call.session_proof));
    const auto optional = [&](const char* name, const std::optional<std::string>& text) {
      if (text) out.set(name, Json::text(*text));
    };
    optional("target", call.target);
    optional("tier", call.tier);
    optional("resourceAsSent", call.resource_as_sent);
    optional("resourceError", call.resource_error);
    optional("peerSpiffeId", call.peer_spiffe_id);
    if (call.spiffe_binding) out.set("spiffeBinding", parsed(*call.spiffe_binding));
    if (call.peer_read) out.set("peerRead", Json::boolean(true));
    optional("logResource", call.log_resource);
    if (!call.callers_by_name.empty()) {
      Json named = Json::array();
      for (const std::string& did : call.callers_by_name) named.push(Json::text(did));
      out.set("callersByName", std::move(named));
    }
    return out;
  }

  // The text as JSON. Text that is not JSON goes to the core as it is, and
  // counts as nothing there.
  static Json parsed(const std::string& text) {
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
  // it again in each round: the same call, and every answer so far. `input` says
  // which call: credential and call, or card and singleUse.
  Decision ask(const Json& input, bool consume, const Amount& amount = nullptr,
               const LastCheck* last = nullptr, const Json& arguments = Json()) const {
    Decision out = ask_rounds(input, consume, amount, last, arguments);
    if (out.allowed_) return out;
    out = stopped_instead(input, std::move(out));
    if (reporter_) {
      const Json* credential = input.find("credential");
      const Json* call = input.find("call");
      if (credential != nullptr && call != nullptr) reporter_->note(*credential, *call, arguments, out.code_);
    }
    return out;
  }

  // A call refused for a job pass that is gone, or out of date, when the job
  // was stopped or the caller paused: that is the reason, so the guard says
  // so, the same way every time. The vitals counter's signed look decides;
  // nothing is counted, and any other answer keeps the refusal as it was.
  Decision stopped_instead(const Json& input, Decision out) const {
    const std::string& code = out.code_;
    if (code != "job_pass_missing" && code != "job_pass_stale" && code != "job_session_proof_missing") return out;
    const Json* credential = input.find("credential");
    if (credential == nullptr || !credential->is_text()) return out;
    const std::shared_ptr<job::JobStore> store = store_for(input);
    auto* counter = dynamic_cast<job::SignedCallCounter*>(store.get());
    if (counter == nullptr) return out;
    try {
      const std::string said = counter->last_look(credential->as_text(), job::detail::protocol_time(now()));
      if (said != "stopped" && said != "paused") return out;
      Json taken = Json::object();
      taken.set("answer", Json::text(said));
      Json asked = Json::object();
      asked.set("check", Json::object());
      asked.set("taken", std::move(taken));
      const Json answer = job::detail::ask("job.answer", std::move(asked));
      Decision instead = Decision::denied(answer.at("reason").as_text_or_empty(),
                                          answer.at("detail").as_text_or_empty(), "job pass gone after " + said);
      instead.code_ = answer.at("code").as_text_or_empty();
      instead.issuer_ = out.issuer_;
      return instead;
    } catch (...) {
      return out;
    }
  }

  Decision ask_rounds(const Json& input, bool consume, const Amount& amount, const LastCheck* last,
                      const Json& arguments) const {
    auto moment = now();
    const Clock::time_point deadline = Clock::now() + fetch_budget_;
    Json request = Json::object();
    request.set("policy", Json::text(policy_.text_));
    for (const std::string& name : input.names()) request.set(name, input.at(name));
    request.set("revokedList", revoked_list());  // read once, for all of this call
    Json asked_for = can();
    if (amount) asked_for.push(Json::text("amount"));
    request.set("can", std::move(asked_for));
    const Json bound = workspace();
    if (!bound.is_null()) request.set("workspace", bound);
    if (!options_.escrow_key.empty()) request.set("escrowKey", Json::text(options_.escrow_key));
    Json answers = Json::object();
    // What the guard did so far for a call under a job card. Without a job
    // store of its own the guard counts in the folder store the card names,
    // under job::jobs_folder(), as every SDK's guard does.
    Json job = Json::object();
    job.set("storeId", options_.job_store ? Json::text(options_.job_store->store_id()) : Json());
    job.set("arguments", arguments.is_null() ? Json::object() : arguments);
    request.set("job", job);
    bool judged = false;  // the last check ran already
    bool taken = false;   // the job store took the call's slot
    bool looked = false;  // the last look at a vitals counter was taken
    for (int round = 1; round <= kMaxRounds; round++) {
      // A fetch takes time, and time only goes on. After the take the answer
      // is given on the take's moment: a credential that ends in between has
      // its slot taken already, so it is not refused for that.
      if (!taken) moment = std::max(moment, now());
      request.set("now", Json::text(guard_detail::protocol_time(moment)));
      request.set("answers", answers);
      const Json step = guard_detail::ask_core(vouch_guard_rules, "step", request);
      const std::string& next = step.at("next").as_text();
      if (next == "fetch") {
        fetch(step.at("fetch"), answers, deadline, amount);
        continue;
      }
      if (next != "mark" && next != "done" && next != "take") {
        throw VouchError("the core named a step the guard does not know");
      }
      const Json& seen = step.at("seen");
      for (const std::string& did : seen.names()) {
        if (!guard_detail::DidVersions::shared().keep(did, seen.at(did).as_text())) {
          throw VouchError("a later version of a DID's log was seen in the meantime");
        }
      }
      if (next == "take") {
        // A call under a job card, marked and checked again: count it, once
        // the trail can take the entry the policy requires.
        if (!audit_ready()) return audit_not_ready();
        job.set("taken", job_take(step.at("take"), arguments, moment, input));
        taken = true;
        request.set("job", job);
        continue;
      }
      const Json* then = step.find("then");
      const bool job_mark = next == "mark" && then != nullptr && then->is_text() && then->as_text() == "step";
      // A call that uses its credential up is allowed by "mark" and never here.
      // The last check runs once, before the mark and, for a call under a job
      // card, before any job store is asked: a call it refuses uses no slot,
      // no request and no yes. A job call that does not use its credential
      // up (consume false) is never marked, so it has no last check, as
      // before.
      if (next == "mark" && last != nullptr && !judged) {
        judged = true;
        // A job call's mark allows nothing yet: the check sees the call as the
        // core knows it so far (the issuer and passport of the core's ifUsed
        // answer), and can only refuse.
        Decision first(step.at(job_mark ? "ifUsed" : "ifFirst"), !job_mark);
        first.allowed_ = true;
        std::optional<Decision> refusal = (*last)(first);
        if (refusal) {
          refusal->allowed_ = false;
          return *refusal;
        }
      }
      if (job_mark) {
        // A call the trail cannot record is refused before its credential is
        // used up, so it can be sent again.
        if (!audit_ready()) return audit_not_ready();
        const char* answer = marked(step, moment);
        if (std::string(answer) != "ifFirst") return Decision(step.at(answer), false);
        job.set("marked", Json::boolean(true));
        request.set("job", job);
        continue;
      }
      // A job call is allowed at "done", once it was marked and counted.
      const bool counted = job.find("taken") != nullptr && job.find("marked") != nullptr;
      if (next == "done" && taken && !looked && step.at("decision").at("allowed").as_boolean()) {
        // A call counted at a vitals service gets a last look there, as the
        // guard's last step. A stop since the count, or no answer, is given to
        // the core as what the store said, and the core refuses the call; the
        // slot stays used.
        looked = true;
        const std::string said = job_last_look(input, moment);
        if (!said.empty()) {
          Json answer = Json::object();
          answer.set("answer", Json::text(said));
          if (said == "unavailable") {
            answer.set("why", Json::text("the job counter could not be reached right before the tool was to run, "
                                         "and the call was counted already"));
          }
          job.set("taken", std::move(answer));
          request.set("job", job);
          continue;
        }
      }
      return next == "mark" ? mark(step, moment) : Decision(step.at("decision"), !consume || counted);
    }
    throw VouchError("the decision took too many rounds");
  }

  // Mark the credential as used, last of all. The core gave three finished
  // answers, and only a clear first use picks the one that can allow.
  Decision mark(const Json& step, std::chrono::system_clock::time_point moment) const {
    const char* answer = marked(step, moment);
    return Decision(step.at(answer), std::string(answer) == "ifFirst");
  }

  // Ask the job store what the core said to ask ({store, storeId, check}).
  // A store that throws, or answers no JSON, is a store that cannot answer.
  // Without a store of its own, the folder store the card names; a folder
  // that is not there cannot answer.
  Json job_take(const Json& take, const Json& arguments, std::chrono::system_clock::time_point moment,
                const Json& input) const {
    try {
      const std::shared_ptr<job::JobStore> keyed = store_for(input);
      if (auto* counter = dynamic_cast<job::SignedCallCounter*>(keyed.get())) {
        // A store on another server (a vitals counter) is handed the signed
        // call, which it checks again before it counts.
        const Json& call = input.at("call");
        const auto text_of = [&call](const char* name) {
          const Json* found = call.find(name);
          return found != nullptr && !found->is_null() ? found->dump() : std::string();
        };
        return Json::parse(counter->count(input.at("credential").as_text_or_empty(),
                                          arguments.is_null() ? "{}" : arguments.dump(), text_of("livePass"),
                                          text_of("sessionProof"), job::detail::protocol_time(moment)));
      }
      std::shared_ptr<job::JobStore> store = options_.job_store;
      if (!store) store = std::make_shared<job::FileJobStore>(take.at("storeId").as_text());
      const std::string check = take.at("check").dump();
      const std::string said =
          take.at("store").as_text() == "free"
              ? store->free(check)
              : store->take(check, arguments.is_null() ? "{}" : arguments.dump(), job::detail::protocol_time(moment));
      return Json::parse(said);
    } catch (...) {
      Json out = Json::object();
      out.set("answer", Json::text("unavailable"));
      return out;
    }
  }

  // The policy's trust.keys, {DID: {"ed25519", "mldsa"}}.
  Json pinned_keys() const {
    const Json* keys = guard_detail::member_of(policy_.effective_.find("trust"), "keys");
    return keys != nullptr ? *keys : Json::object();
  }

  // The job store for this call: with the vitals service's ML-DSA key from
  // the policy or from the call's card, when the store was given none.
  std::shared_ptr<job::JobStore> store_for(const Json& input) const {
    const Json* credential = input.find("credential");
    if (credential == nullptr || !credential->is_text() ||
        dynamic_cast<job::VitalsKeyed*>(options_.job_store.get()) == nullptr) {
      return options_.job_store;
    }
    Json card;
    try {
      card = guard_detail::first_grant(Json::parse(credential->as_text()));
    } catch (const JsonError&) {
      return options_.job_store;
    }
    return guard_detail::keyed_store(options_.job_store, pinned_keys(), card, true);
  }

  // What a vitals counter says, right before the guard allows a call it
  // counted there: "" when the call may run, else "stopped", "paused" or
  // "unavailable". "" too when the store is no vitals counter.
  std::string job_last_look(const Json& input, std::chrono::system_clock::time_point moment) const {
    const std::shared_ptr<job::JobStore> store = store_for(input);
    auto* counter = dynamic_cast<job::SignedCallCounter*>(store.get());
    if (counter == nullptr) return std::string();
    std::string said;
    try {
      said = counter->last_look(input.at("credential").as_text_or_empty(), job::detail::protocol_time(moment));
    } catch (...) {
      said = "unavailable";
    }
    if (said == "allowed") return std::string();
    return said == "stopped" || said == "paused" ? said : "unavailable";
  }

  // The call, with the credential's claimed resource when it is the job call
  // resource of exactly one of `candidates` (the arguments as the tool gets
  // them, then as they were sent), and in `chosen` the arguments it signed,
  // which the job step reads. The job step checks the card id against the
  // card.
  static Json job_call(const Json& credential, const Json& call, std::initializer_list<Json> candidates,
                       Json* chosen = nullptr) {
    try {
      if (!credential.is_text()) return call;
      const Json read = Json::parse(credential.as_text());
      const std::string claimed = read.at("credentialSubject").at("intent").at("resource").as_text();
      const std::string prefix = "job:";
      if (claimed.rfind(prefix, 0) != 0) return call;
      const std::string card_id = claimed.substr(prefix.size(), claimed.find('/') - prefix.size());
      if (card_id.empty()) return call;
      for (const Json& arguments : candidates) {
        if (arguments.is_null()) continue;
        try {
          if (job::call_resource(card_id, arguments.dump()) != claimed) continue;
        } catch (...) {
          continue;
        }
        Json out = call;
        out.set("resource", Json::text(claimed));
        if (chosen != nullptr) *chosen = arguments;
        return out;
      }
      return call;
    } catch (...) {
      return call;
    }
  }

  // The arguments of an MCP tools/call as they were sent, without the
  // credential, or null when they cannot be read.
  static Json as_sent(const std::string& params_json) {
    try {
      const Json params = Json::parse(params_json);
      const Json* given = params.find("arguments");
      if (given == nullptr) return Json();
      Json out = Json::object();
      for (const std::string& name : given->names()) {  // throws for one that is not an object
        if (name != "credential") out.set(name, given->at(name));
      }
      return out;
    } catch (...) {
      return Json();
    }
  }

  // Which of the core's answers the replay store picks: "ifFirst" only for a
  // clear first use.
  const char* marked(const Json& step, std::chrono::system_clock::time_point moment) const {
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
    if (first) {
      const double answered = still_good();  // a slow store may forget an ended key while it answers
      // A binding may end while the store is asked.
      const Json* until = step.find("bindingUntil");
      if (until != nullptr && answered > until->as_number()) return "ifBindingEnded";
    }
    return answer;
  }

  Json can() const {
    Json out = Json::array();
    for (const std::string& kind : can_) out.push(Json::text(kind));
    return out;
  }

  // Get what the core asked for, into `answers`. What cannot be had is null,
  // and is never left out. The core asks for each thing once.
  void fetch(const Json& asked, Json& answers, Clock::time_point deadline, const Amount& amount) const {
    bool anything = false;
    for (const std::string& kind : asked.names()) {
      if (kind == "amount" && amount) {
        if (answers.find(kind) != nullptr) throw VouchError("the core asked for the same thing twice");
        anything = true;
        Json said;
        try {
          const std::optional<double> spends = amount();
          if (spends) said = Json::number(*spends);  // throws for what is no number
        } catch (...) {
          // No answer: it stays null.
        }
        Json one = Json::object();
        one.set("call", std::move(said));
        answers.set(kind, std::move(one));
        continue;
      }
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
        } catch (const UnusableAnswer&) {
          // The server answered with no document or log: the core refuses an empty one.
          if (kind == "documents" || kind == "logs") got = fetched(kind, name, "");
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
    if (kind == "documents") return fetched(kind, name, options_.fetch_document(name));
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
    if (kind == "epochs") {
      if (options_.authority_epochs) return options_.authority_epochs->said(name);
      return Json::parse(options_.epochs(name));
    }
    if (kind == "registry") return Json::boolean(options_.revocation_registry(name));
    Json out = Json::object();
    if (kind == "lastPulse") {
      out.set("at", Json::text_or_null(options_.last_pulse(name)));
    } else {
      return fetched(kind, name, options_.fetch_did_log(name));
    }
    return out;
  }

  // What a server sent for a DID. Empty text came too, and the core refuses
  // it: only a fetch that throws is a document or a log that is missing. Text
  // that is not UTF-8 is handed on as empty, so it is refused as well.
  static Json fetched(const std::string& kind, const std::string& did, const std::string& sent) {
    const std::string text = guard_detail::is_utf8(sent) ? sent : std::string();
    if (kind != "logs") return Json::text(text);
    Json out = Json::object();
    out.set("text", Json::text(text));
    out.set("seen", Json::text_or_null(guard_detail::DidVersions::shared().newest(did)));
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
  std::shared_ptr<guard_detail::TryReporter> reporter_;  // sends its reports of tries; none without an identity
};

// -- the Hasura webhook ----------------------------------------------------------

// What the webhook answers a request with.
struct HasuraResponse {
  bool allowed = false;
  int status = 401;  // 200 or 401
  std::string content_type = "application/json";
  std::string body;  // the session variables, or {"error": reason}
};

// The auth webhook Hasura GraphQL Engine calls for each request. Serve
// authenticate() with the server of your choice.
class HasuraWebhook {
 public:
  // `resource` is the GraphQL endpoint URL the agents sign for. `roles_json`
  // says which signer has which Hasura role: {"didRoles", "orgRoles",
  // "orgPrefixRoles", "defaultRole", "delegatedRole"}; empty text for none.
  HasuraWebhook(Guard guard, std::string resource, const std::string& roles_json = std::string()) try
      : guard_(std::move(guard)), resource_(std::move(resource)) {
    using guard_detail::Json;
    if (resource_.empty()) {
      throw PolicyError("HasuraWebhook needs resource: the GraphQL endpoint URL agents sign for");
    }
    const Json* target = guard_.policy_.effective_.find("target");
    if (target == nullptr || target->as_text_or_empty().empty()) {
      throw PolicyError("the policy has no target, the name callers sign for");
    }
    if (!roles_json.empty()) roles_ = Json::parse(roles_json);
    // Roles that cannot be read are found now, not at the first request.
    Json refused = Json::object();
    refused.set("allowed", Json::boolean(false));
    refused.set("reason", Json());
    session(std::move(refused));
  } catch (const JsonError& e) {
    throw PolicyError(e.what());
  }

  // The request header that carries the credential, when it is not
  // Vouch-Credential.
  HasuraWebhook& header(std::string name) {
    header_ = std::move(name);
    return *this;
  }

  // Decide one request from its header lines, one pair for each line.
  HasuraResponse authenticate(const std::vector<std::pair<std::string, std::string>>& headers) const try {
    using guard_detail::Json;
    Json lines = Json::array();
    for (const auto& [name, value] : headers) {
      Json& line = lines.push(Json::array());
      line.push(Json::text(name));
      line.push(Json::text(value));
    }
    Json request = Json::object();
    request.set("headers", std::move(lines));
    request.set("resource", Json::text(resource_));
    // The DIDs that have a role here: the guard then takes no key for one of
    // them that only a grant further down names.
    request.set("roles", roles_);
    if (!header_.empty()) request.set("header", Json::text(header_));
    const Json read = guard_detail::ask_core(vouch_guard_rules, "hasuraCall", std::move(request));
    const Json& call = read.at("call");
    const Decision decision = guard_.decided("hasura", call, Guard::shown_call(call), [&]() -> Decision {
      const Json& credential = read.at("credential");
      return guard_.ask(Guard::input_of(credential, call), Guard::consumes(call));
    });
    Json said = Json::object();
    said.set("allowed", Json::boolean(decision.allowed()));
    said.set("reason", Json::text_or_null(decision.reason()));
    const std::string& passport = decision.passport_json();
    said.set("passport", passport.empty() ? Json() : Json::parse(passport));
    const Json answer = session(std::move(said));
    if (answer.at("allowed").as_boolean() != decision.allowed()) return refused();
    HasuraResponse out;
    out.status = static_cast<int>(answer.at("status").as_number());
    out.body = answer.at("body").as_text();
    out.allowed = decision.allowed();
    return out;
  } catch (const std::exception&) {
    return refused();
  }

 private:
  guard_detail::Json session(guard_detail::Json decision) const {
    guard_detail::Json request = guard_detail::Json::object();
    request.set("decision", std::move(decision));
    request.set("roles", roles_);
    return guard_detail::ask_core(vouch_guard_rules, "hasuraSession", std::move(request));
  }

  static HasuraResponse refused() {
    HasuraResponse out;
    out.body = std::string("{\"error\":\"") + REASON_DID_NOT_VERIFY + "\"}";
    return out;
  }

  Guard guard_;
  std::string resource_;
  std::string header_;
  guard_detail::Json roles_;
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
