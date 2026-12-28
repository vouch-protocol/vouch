import Foundation

/// Remembers which credentials were used, so that each one works once.
///
/// Write your own when more than one server checks the same callers, over
/// something they all share. The question and the mark must be one step there
/// (in Redis: `SET key 1 NX EXAT time`), or two servers can both say yes. A
/// guard asks from many threads at once.
public protocol ReplayStore {
    /// True when `key` was not seen before, and it is now marked. False when it
    /// was. Keep the mark until `expiresAt` at least, that moment included.
    ///
    /// Throw when the store cannot say. The guard then refuses the call.
    /// `now` is the guard's own time.
    func checkAndMark(key: String, expiresAt: Date, now: Date) throws -> Bool
}

/// Why a ``MemoryReplayStore`` gave no answer.
public enum ReplayStoreError: Error {
    /// It holds all it can, and every entry is still needed.
    case full
    /// The key is empty, or a time is not a time.
    case unusable
    /// The clock went back to a time whose entries were dropped already, so nobody
    /// can say whether this key was among them.
    case tooLate
}

/// A ``ReplayStore`` in the memory of this process, safe to use from many
/// threads. It drops an entry only when its credential has expired. When it is
/// full it gives an error, and never forgets a live entry to make room.
public final class MemoryReplayStore: ReplayStore, @unchecked Sendable {
    /// The store every guard uses when it is given none, so that a credential
    /// used at one guard is used for all of them.
    public static let shared = MemoryReplayStore()

    /// How many seconds an expired entry stays while there is room, for a call that
    /// read the clock a little earlier than another one.
    private static let linger: TimeInterval = 60

    private let capacity: Int
    private let lock = NSLock()
    private var entries: [String: Date] = [:]
    /// What was put in, a heap with the entry that expires first at the front. One
    /// whose key was marked again later is still in it, and is passed over.
    private var queue: [(expiresAt: Date, key: String)] = []
    /// Entries that expired before this time may be gone.
    private var horizon = Date.distantPast

    /// - Parameter capacity: the most entries it holds.
    public init(capacity: Int = 1_000_000) {
        self.capacity = capacity
    }

    /// True for the first use of a key, false for the next ones. Throws a
    /// ``ReplayStoreError`` when it cannot say.
    public func checkAndMark(key: String, expiresAt: Date, now: Date) throws -> Bool {
        guard !key.isEmpty, expiresAt.timeIntervalSince1970.isFinite, now.timeIntervalSince1970.isFinite else {
            throw ReplayStoreError.unusable
        }
        lock.lock()
        defer { lock.unlock() }
        drop(expiredBefore: now - MemoryReplayStore.linger)
        let before = entries[key]
        if let before = before, before >= now { return false }
        if now < horizon { throw ReplayStoreError.tooLate }
        // Past its time already: the guard refuses it anyway, so there is
        // nothing to remember.
        if expiresAt < now { return true }
        if before == nil && entries.count >= capacity {
            drop(expiredBefore: now)
            guard entries.count < capacity else { throw ReplayStoreError.full }
        }
        entries[key] = expiresAt
        push(expiresAt, key)
        return true
    }

    private func drop(expiredBefore time: Date) {
        while let first = queue.first, first.expiresAt < time {
            popFirst()
            if entries[first.key] == first.expiresAt { entries[first.key] = nil }
            horizon = max(horizon, time)
        }
    }

    private func push(_ expiresAt: Date, _ key: String) {
        queue.append((expiresAt, key))
        var child = queue.count - 1
        while child > 0, queue[child].expiresAt < queue[(child - 1) / 2].expiresAt {
            queue.swapAt(child, (child - 1) / 2)
            child = (child - 1) / 2
        }
    }

    private func popFirst() {
        queue.swapAt(0, queue.count - 1)
        queue.removeLast()
        var parent = 0
        while true {
            var least = parent
            for child in [2 * parent + 1, 2 * parent + 2]
            where child < queue.count && queue[child].expiresAt < queue[least].expiresAt {
                least = child
            }
            if least == parent { return }
            queue.swapAt(parent, least)
            parent = least
        }
    }
}
