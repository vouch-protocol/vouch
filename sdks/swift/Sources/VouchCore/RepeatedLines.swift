import Foundation

#if canImport(Glibc)
import Glibc
#elseif canImport(Musl)
import Musl
#endif

/// Refused lines for the default log, said in full a few times, then counted.
///
/// One caller that keeps sending the same refused call would fill the log
/// with lines that say the same thing. A refusal is the same when it has the
/// same caller, action, resource and words. The first five of one refusal in
/// a window print in full; the rest are counted, and one line says how many:
/// `DENY x75  <caller>  <action>  <resource>  <words>`, 10 seconds after the
/// first counted one, when the guard goes away, and when the program ends.
/// Then a new window starts, and the next five print in full again. A second
/// caller's refusals are its own, so they always print. The audit trail
/// still has every call. A `log` of your own gets every line.
final class RepeatedLines {
    /// Seconds a window lasts: the time between two count lines of one refusal.
    static let window: TimeInterval = 10
    /// The most refusals counted at once; past it, each is said and cleared.
    static let most = 256
    /// How many of one refusal print in full in a window before the rest are counted.
    static let full = 5

    private struct Key: Hashable {
        let issuer: String
        let action: String
        let resource: String
        let words: String
    }

    private final class Group {
        var count = 0
        var said = 0
        var since: TimeInterval  // when this window started
        var timer: DispatchWorkItem?

        init(since: TimeInterval) { self.since = since }
    }

    private let lock = NSLock()
    private var groups: [Key: Group] = [:]
    private let write: (String) -> Void
    private let now: () -> TimeInterval

    init(write: @escaping (String) -> Void) {
        self.write = write
        self.now = { ProcessInfo.processInfo.systemUptime }
        AtExit.keep(self)
    }

    /// With a clock of its own, for a test.
    init(write: @escaping (String) -> Void, now: @escaping () -> TimeInterval) {
        self.write = write
        self.now = now
        AtExit.keep(self)
    }

    /// Says a refused line the first `full` times in a window that its caller,
    /// action, resource and words come, then counts it. The line is
    /// `DENY   issuer  action  resource  words`.
    func say(_ line: String) {
        guard let key = RepeatedLines.key(of: line) else {
            write(line)
            return
        }
        lock.lock()
        let at = now()
        var group = groups[key]
        if group == nil {
            if groups.count >= RepeatedLines.most { flushLocked(clear: true) }
            group = Group(since: at)
            groups[key] = group
        }
        guard let one = group else {
            lock.unlock()
            return
        }
        if one.count == 0 && at - one.since >= RepeatedLines.window {
            // A window with nothing counted ended: a new one starts.
            one.said = 0
            one.since = at
        }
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
            group.said = 0
            group.since = now()
            group.timer = nil
        }
        lock.unlock()
        if let line = line { write(line) }
    }

    private func flushLocked(clear: Bool) {
        for (key, group) in groups {
            group.timer?.cancel()
            group.timer = nil
            guard let line = RepeatedLines.countLine(key, group.count) else { continue }
            write(line)
            group.count = 0
            group.said = 0
            group.since = now()
        }
        if clear { groups.removeAll() }
    }

    private static func countLine(_ key: Key, _ count: Int) -> String? {
        count == 0
            ? nil
            : "DENY x\(count)  \(key.issuer)  \(key.action)  \(key.resource)  \(key.words)"
                + "  (the same refusal again; the audit trail has each call)"
    }

    /// The caller, action, resource and words of a refused line, or nil for any other line.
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
        return Key(
            issuer: String(parts[0]), action: String(parts[1]), resource: String(parts[2]), words: String(rest))
    }

    deinit {
        flush()
    }
}

/// Every guard's repeated lines, said when the program ends (`exit`, or
/// returning from the program's start): Swift does not end objects at exit.
/// Held weakly, so a guard dropped long before is not kept alive here.
private enum AtExit {
    private final class Weak {
        weak var lines: RepeatedLines?
        init(_ lines: RepeatedLines) { self.lines = lines }
    }

    private static let lock = NSLock()
    private static var all: [Weak] = []
    private static let hooked: Void = {
        atexit {
            AtExit.lock.lock()
            let kept = AtExit.all.compactMap { $0.lines }
            AtExit.lock.unlock()
            for lines in kept { lines.flush() }
        }
    }()

    static func keep(_ lines: RepeatedLines) {
        _ = hooked
        lock.lock()
        if all.count >= 1024 { all.removeAll { $0.lines == nil } }
        all.append(Weak(lines))
        lock.unlock()
    }
}
