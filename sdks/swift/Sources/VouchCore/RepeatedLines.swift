import Foundation

/// Refused lines for the default log, said once each, then counted.
///
/// A family of 20 helpers refused for the same full line would print 80 lines
/// that differ only in who asked. The first five print in full; the same
/// refusal again (the same action and the same words) is counted, and one line
/// says how many: `DENY x75  sha256:...  <reason>`, 10 seconds after the first
/// counted one. The audit trail still has every call. A `log` of your own gets
/// every line.
final class RepeatedLines {
    /// Seconds between two count lines of one refusal.
    static let window: TimeInterval = 10
    /// The most refusals counted at once; past it, each is said and cleared.
    static let most = 256
    /// How many of one refusal print in full before the rest are counted.
    static let full = 5

    private struct Key: Hashable {
        let action: String
        let words: String
    }

    private final class Group {
        var count = 0
        var said = 0
        var timer: DispatchWorkItem?
    }

    private let lock = NSLock()
    private var groups: [Key: Group] = [:]
    private let write: (String) -> Void

    init(write: @escaping (String) -> Void) {
        self.write = write
    }

    /// Says a refused line the first `full` times its action and words come,
    /// then counts it. The line is `DENY   issuer  action  resource  words`.
    func say(_ line: String) {
        guard let key = RepeatedLines.key(of: line) else {
            write(line)
            return
        }
        lock.lock()
        var group = groups[key]
        if group == nil {
            if groups.count >= RepeatedLines.most { flushLocked(clear: true) }
            group = Group()
            groups[key] = group
        }
        guard let one = group else { lock.unlock(); return }
        if one.said < RepeatedLines.full {
            one.said += 1
            lock.unlock()
            write(line)
            return
        }
        one.count += 1
        if one.timer == nil {
            let item = DispatchWorkItem { [weak self] in self?.sayCount(key) }
            one.timer = item
            DispatchQueue.global().asyncAfter(deadline: .now() + RepeatedLines.window, execute: item)
        }
        lock.unlock()
    }

    /// Says every count not said yet.
    func flush() {
        lock.lock()
        flushLocked(clear: false)
        lock.unlock()
    }

    private func sayCount(_ key: Key) {
        lock.lock()
        var line: String?
        if let group = groups[key] {
            line = RepeatedLines.countLine(key, group.count)
            group.count = 0
            group.timer = nil
        }
        lock.unlock()
        if let line = line { write(line) }
    }

    private func flushLocked(clear: Bool) {
        for (key, group) in groups {
            group.timer?.cancel()
            group.timer = nil
            if let line = RepeatedLines.countLine(key, group.count) { write(line) }
            group.count = 0
        }
        if clear { groups.removeAll() }
    }

    private static func countLine(_ key: Key, _ count: Int) -> String? {
        count == 0
            ? nil
            : "DENY x\(count)  \(key.action)  \(key.words)  (the same refusal again; the audit trail has each call)"
    }

    /// The action and the words of a refused line, or nil for any other line.
    private static func key(of line: String) -> Key? {
        let deny = "DENY   "
        guard line.hasPrefix(deny) else { return nil }
        var rest = Substring(line.dropFirst(deny.count))
        var parts: [Substring] = []
        while parts.count < 3, let cut = rest.range(of: "  ") {
            parts.append(rest[rest.startIndex..<cut.lowerBound])
            rest = rest[cut.upperBound...]
        }
        guard parts.count == 3 else { return nil }
        return Key(action: String(parts[1]), words: String(rest))
    }

    deinit {
        flush()
    }
}
