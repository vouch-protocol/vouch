import Foundation

/// The newest version seen of each did:webvh DID. Every guard in this process
/// shares one record. The core refuses a log that no longer holds the version
/// seen, so an old copy of a log is never taken for the present one.
///
/// It holds a limited number of DIDs and forgets the one used longest ago. A DID
/// that a policy names is never forgotten.
final class SeenVersions: @unchecked Sendable {
    static let shared = SeenVersions()

    private let capacity: Int
    private let lock = NSLock()
    private var kept: [String: String] = [:]
    private var others: [String: (version: String, used: UInt64)] = [:]
    private var named = Set<String>()
    private var uses: UInt64 = 0

    init(capacity: Int = 65_536) { self.capacity = capacity }

    /// Never forget these DIDs.
    func neverForget(_ dids: [String]) {
        lock.lock()
        defer { lock.unlock() }
        for did in dids where did.hasPrefix("did:webvh:") && named.insert(did).inserted {
            kept[did] = others.removeValue(forKey: did)?.version
        }
    }

    /// The newest version seen, or nil.
    func version(of did: String) -> String? {
        lock.lock()
        defer { lock.unlock() }
        if named.contains(did) { return kept[did] }
        uses += 1
        others[did]?.used = uses
        return others[did]?.version
    }

    /// Remember a version. False when a newer one was seen already, or another one
    /// with the same number: the first one stays. False too when it is no version.
    func see(_ version: String, of did: String) -> Bool {
        guard let number = SeenVersions.number(version) else { return false }
        lock.lock()
        defer { lock.unlock() }
        if let before = named.contains(did) ? kept[did] : others[did]?.version,
            let newest = SeenVersions.number(before), newest > number || (newest == number && before != version)
        {
            return false
        }
        if named.contains(did) {
            kept[did] = version
            return true
        }
        uses += 1
        others[did] = (version, uses)
        if others.count > capacity, let oldest = others.min(by: { $0.value.used < $1.value.used }) {
            others[oldest.key] = nil
        }
        return true
    }

    /// The number a versionId starts with: 12 in `12-QmHash`.
    private static func number(_ version: String) -> Int? {
        let digits = version.utf8.prefix { (0x30...0x39).contains($0) }
        guard (1...9).contains(digits.count), digits.first != 0x30,
            version.utf8.dropFirst(digits.count).first == UInt8(ascii: "-")
        else { return nil }
        return Int(String(decoding: digits, as: UTF8.self))
    }
}
