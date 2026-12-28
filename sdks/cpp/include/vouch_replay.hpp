// Remembers which Vouch Protocol credentials were used, so that each works once.
// It needs only the standard library (C++17), so any header here can include it.

#ifndef VOUCH_REPLAY_HPP
#define VOUCH_REPLAY_HPP

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>

namespace vouch {

// A replay store could not say whether a credential was used. The guard refuses.
class ReplayStoreError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// A replay store has no room, and it does not forget a live entry to make some.
class ReplayStoreFullError : public ReplayStoreError {
 public:
  using ReplayStoreError::ReplayStoreError;
};

// Remembers which credentials were used. Give several servers one shared store
// by writing your own, over Redis for example.
class ReplayStore {
 public:
  virtual ~ReplayStore() = default;
  // In one step: true when `key` is new, and it is now marked as used until
  // `expires_at`; false when it was used before. Throw when you cannot tell.
  // Both times are seconds since 1970. It is called from many threads at once.
  virtual bool check_and_mark(const std::string& key, double expires_at, double now) = 0;
};

// Used credentials in this process's memory. It drops an entry only once it has
// ended. When it is full of live ones it throws, and so it does when the clock
// goes back to a time it has dropped entries for. The guard refuses then.
class MemoryReplayStore : public ReplayStore {
 public:
  explicit MemoryReplayStore(size_t max_entries = 1000000) : max_entries_(max_entries) {
    if (max_entries == 0) throw ReplayStoreError("a replay store needs room for one entry");
  }

  bool check_and_mark(const std::string& key, double expires_at, double now) override {
    if (key.empty() || !std::isfinite(expires_at) || !std::isfinite(now)) {
      throw ReplayStoreError("the key or the time cannot be used");
    }
    std::lock_guard<std::mutex> lock(mutex_);
    // Ended entries stay for a minute, since another thread may have read the
    // clock a moment before this one.
    drop_ended(now - 60);
    const auto old = places_.find(key);
    if (old != places_.end()) {
      if (now <= old->second->first) return false;
      drop(old->second);
    }
    if (places_.size() >= max_entries_) drop_ended(now);
    if (now <= dropped_) throw ReplayStoreError("the clock went back, and what was used may be forgotten");
    if (expires_at < now) return true;  // it has ended, so there is nothing to remember
    if (places_.size() >= max_entries_) {
      throw ReplayStoreFullError("the replay store is full of live entries");
    }
    const auto place = entries_.emplace(expires_at, key);
    try {
      places_.emplace(place->second, place);
    } catch (...) {
      entries_.erase(place);
      throw;
    }
    return true;
  }

  // How many entries it holds.
  size_t size() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return places_.size();
  }

 private:
  using Entries = std::multimap<double, std::string>;  // keys by the time they end, soonest first

  void drop_ended(double now) {
    while (!entries_.empty() && entries_.begin()->first < now) drop(entries_.begin());
  }
  void drop(Entries::iterator entry) {
    dropped_ = std::max(dropped_, entry->first);
    places_.erase(entry->second);
    entries_.erase(entry);
  }

  const size_t max_entries_;
  mutable std::mutex mutex_;
  Entries entries_;
  std::unordered_map<std::string_view, Entries::iterator> places_;  // each views its key in entries_
  double dropped_ = std::numeric_limits<double>::lowest();          // the latest end of a dropped entry
};

// The store every guard in this program shares unless it is given another, so
// one credential is accepted once across all of them.
inline std::shared_ptr<ReplayStore> default_replay_store() {
  static const std::shared_ptr<ReplayStore> one = std::make_shared<MemoryReplayStore>();
  return one;
}

}  // namespace vouch

#endif  // VOUCH_REPLAY_HPP
