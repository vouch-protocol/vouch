import Foundation

// The store a limit keeps its totals in, the loop that uses it, and the signing
// the limit records share. The Rust core works out every total and every reason.
// New in 5.0.0.

/// Keeps one text record under each key.
///
/// What a store must promise:
///
/// 1. `swap` writes new only when the stored text is exactly old (old nil: no record may exist).
///    One step for every process that shares the store.
/// 2. It says true only once the write would survive a restart (the memory store cannot promise this).
/// 3. It throws when it cannot tell. It never guesses.
/// 4. It keeps a record until keepUntil, or for good. When full it throws. It never drops a live record.
/// 5. It never reads or changes the text.
///
/// A missing record means "nothing spent yet", so never put a cache that drops
/// entries behind this.
public protocol LimitStore {
    /// The text stored under `key`, or nil. Throws when the store cannot say.
    func read(_ key: String) throws -> String?

    /// Write `new` under `key` if the stored text is still `old`. True only when
    /// it was written, false when someone else wrote first. A nil `keepUntil`
    /// keeps the record for good. Throws when the store cannot say.
    func swap(_ key: String, old: String?, new: String, keepUntil: Date?) throws -> Bool
}

/// Why a store of this SDK gave no answer.
public enum LimitStoreError: Error {
    /// It holds all it can, and every record is still needed.
    case full
    /// The store gave an answer that cannot be used.
    case noAnswer
}

/// A ``LimitStore`` in this program's memory. It is empty again after a restart,
/// and no other program sees it.
public final class MemoryLimitStore: LimitStore, @unchecked Sendable {
    /// The store every limit in this program shares, unless it is given its own.
    public static let shared = MemoryLimitStore()

    private static let mostBytes = 256 * 1024 * 1024

    private struct Record {
        let text: String
        let keepUntil: Date?
        /// The clock when it was written, and the running time at that moment,
        /// so a clock set ahead never makes a record go early.
        let written: Date
        let uptime: TimeInterval

        /// The clock, but never later than the time it was written plus the
        /// time run since.
        func clock(_ now: Date) -> Date {
            min(now, written.addingTimeInterval(max(0, ProcessInfo.processInfo.systemUptime - uptime)))
        }

        func ended(_ now: Date) -> Bool {
            guard let end = keepUntil else { return false }
            return end < clock(now)
        }
    }

    private let capacity: Int
    private let lock = NSLock()
    /// By the bytes of the key. (Two Swift strings with different letters that
    /// look the same are `==`, and they are two keys here.)
    private var records: [[UInt8]: Record] = [:]
    private var bytes = 0

    /// - Parameter capacity: the most records it holds.
    public init(capacity: Int = 100_000) {
        self.capacity = capacity
    }

    public func read(_ key: String) throws -> String? {
        lock.lock()
        defer { lock.unlock() }
        return records[Array(key.utf8)]?.text
    }

    public func swap(_ key: String, old: String?, new: String, keepUntil: Date?) throws -> Bool {
        lock.lock()
        defer { lock.unlock() }
        let name = Array(key.utf8)
        let found = records[name]
        switch (found?.text, old) {
        case (nil, nil): break
        case (let held?, let old?) where held.utf8.elementsEqual(old.utf8): break
        default: return false
        }
        let now = Date()
        let before = found.map { name.count + $0.text.utf8.count } ?? 0
        let after = name.count + new.utf8.count
        func full() -> Bool {
            (found == nil && records.count >= capacity) || bytes - before + after > MemoryLimitStore.mostBytes
        }
        if full() {
            for (other, record) in records where other != name && record.ended(now) {
                bytes -= other.count + record.text.utf8.count
                records[other] = nil
            }
            if full() { throw LimitStoreError.full }
        }
        bytes += after - before
        // A rewrite carries the time on, so a clock set ahead since never ends
        // it early.
        records[name] = Record(
            text: new, keepUntil: keepUntil, written: found?.clock(now) ?? now,
            uptime: ProcessInfo.processInfo.systemUptime)
        return true
    }
}

/// The records in one file, so they survive a restart. Several programs on one
/// computer can share it. Give its full path. It keeps every record.
/// A program keeps to the file it used: one that went away, another file or
/// folder put in its place, or one in which a count is missing or went back,
/// is refused.
public struct FileLimitStore: LimitStore, Sendable {
    public let path: String
    /// How long a change waits for another program that is changing the file,
    /// from 0 to 86400 seconds. A change still waiting then fails, writing
    /// nothing. A wait outside that makes every change fail. New in 5.1.0.
    public let waitSeconds: Double

    public init(_ path: String, waitSeconds: Double = 10) {
        self.path = path
        self.waitSeconds = waitSeconds
    }

    public func read(_ key: String) throws -> String? {
        let answer = try Limits.rule(
            "limits.fileRead", [("path", .string(path)), ("key", .string(key))])
        switch answer["stored"] {
        case .null?: return nil
        case .string(let text)?: return text
        default: throw LimitStoreError.noAnswer
        }
    }

    public func swap(_ key: String, old: String?, new: String, keepUntil: Date?) throws -> Bool {
        let answer = try Limits.rule(
            "limits.fileSwap",
            [
                ("path", .string(path)), ("key", .string(key)), ("old", .text(old)), ("new", .string(new)),
                ("waitSeconds", waitSeconds.isFinite ? .number("\(waitSeconds)") : .string("not a number")),
            ])
        guard case .bool(let swapped)? = answer["swapped"] else { throw LimitStoreError.noAnswer }
        return swapped
    }
}

/// A limit said no. `reasons` holds its codes, such as `over_daily`.
public struct LimitRefused: Error, LocalizedError, CustomStringConvertible, Sendable {
    public let reasons: [String]

    public var description: String { reasons.joined(separator: ", ") }
    public var errorDescription: String? { description }
}

/// Who signs a record a limit makes. ``AgentIdentity`` is one. For a key held
/// elsewhere, implement this for your signer.
public protocol RecordSigner {
    var did: String { get }
    /// The raw 32-byte Ed25519 public key.
    var publicKey: Data { get }
    /// The 64-byte Ed25519 signature of `input`.
    func signBytes(_ input: Data) throws -> Data
}

/// What every limit wrapper uses: one core entry, the store loop, and signing.
/// Any error from the core or a signer is a refusal.
enum Limits {
    private static let mostSwaps = 20

    /// The request with every member that is given.
    static func object(_ members: [(String, Json?)]) -> [Json.Member] {
        members.compactMap { name, value in value.map { Json.Member(name, $0) } }
    }

    static func rule(_ name: String, _ members: [(String, Json?)]) throws -> Json {
        try ask(name, object(members))
    }

    private static func ask(_ name: String, _ members: [Json.Member]) throws -> Json {
        let request = Json.object([Json.Member("fn", .string(name))] + members)
        return try JsonReader.read(limitsRules(requestJson: request.text))
    }

    /// Run a rule that keeps a record, and give its finished answer. `core`
    /// answers each round: the Rust core, unless a test stands in for it.
    static func run(
        _ store: LimitStore, _ name: String, _ members: [(String, Json?)],
        core: (String) throws -> String = { try limitsRules(requestJson: $0) }
    ) throws -> Json {
        let request = object(members)
        var stored: Json?
        var swaps = 0
        while true {
            let round = Json.object([Json.Member("fn", .string(name))] + request + object([("stored", stored)]))
            let step = try JsonReader.read(core(round.text))
            switch step["next"]?.string {
            case "done":
                return try need(step["answer"])
            case "read" where stored == nil:
                guard let read = read(store, step["key"]) else { return try need(step["ifFailed"]) }
                stored = read
            case "swap":
                switch swap(store, step) {
                case true?:
                    return try need(step["ifSwapped"])
                case nil:
                    return try need(step["ifFailed"])
                case false?:
                    swaps += 1
                    if swaps >= mostSwaps { return try need(step["ifBusy"]) }
                    stored = nil
                }
            default:
                throw noStep
            }
        }
    }

    /// The record under `key`, as the request's `stored` member, or nil when the
    /// store cannot say.
    static func read(_ store: LimitStore, _ key: Json?) -> Json? {
        guard let key = key?.string else { return nil }
        do {
            return .object([Json.Member(key, .text(try store.read(key)))])
        } catch {
            return nil
        }
    }

    /// What the store said of a swap, or nil when it could not say or the step
    /// does not say what to write.
    static func swap(_ store: LimitStore, _ step: Json) -> Bool? {
        guard let key = step["key"]?.string, let new = step["new"]?.string,
            let old = step["old"], old.isNull || old.string != nil,
            let keep = step["keepUntil"]
        else { return nil }
        var until: Date?
        if !keep.isNull {
            guard let text = keep.string, let time = date(text) else { return nil }
            until = time
        }
        return try? store.swap(key, old: old.string, new: new, keepUntil: until)
    }

    static func date(_ text: String) -> Date? {
        let format = ISO8601DateFormatter()
        if let time = format.date(from: text) { return time }
        format.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return format.date(from: text)
    }

    static let noStep = VouchError.Core(message: "the core gave no usable answer")

    static func need(_ value: Json?) throws -> Json {
        guard let value = value else { throw noStep }
        return value
    }

    static func text(_ value: Json?) throws -> String {
        guard let text = value?.string else { throw noStep }
        return text
    }

    static func texts(_ value: Json?) throws -> [String] {
        guard let texts = value?.strings else { throw noStep }
        return texts
    }

    static func flag(_ value: Json?) throws -> Bool {
        guard case .bool(let flag)? = value else { throw noStep }
        return flag
    }

    static func double(_ value: Json?) throws -> Double {
        guard case .number(let digits)? = value, let number = Double(digits) else { throw noStep }
        return number
    }

    static func int(_ value: Json?) throws -> Int {
        // Digits are read exactly; a double would round past 2^53.
        if case .number(let digits)? = value, let exact = Int(digits) { return exact }
        let number = try double(value)
        guard let whole = Int(exactly: number) else { throw noStep }
        return whole
    }

    /// The reason codes of an answer.
    static func reasons(_ answer: Json) throws -> [String] { try texts(answer["reasons"]) }

    /// Only a plain `true` with no reason allows.
    static func allowed(_ answer: Json) throws -> Bool {
        let yes = try flag(answer["allowed"])
        let why = try reasons(answer)
        return yes && why.isEmpty
    }

    static func mustAllow(_ answer: Json) throws {
        if try !allowed(answer) { throw LimitRefused(reasons: try reasons(answer)) }
    }

    // MARK: Building requests

    static func number(_ value: Double?) -> Json? { value.map { .number(String($0)) } }
    static func number(_ value: Int?) -> Json? { value.map { .number(String($0)) } }
    static func string(_ value: String?) -> Json? { value.map(Json.string) }
    static func list(_ values: [String]?) -> Json? { values.map { .array($0.map(Json.string)) } }

    static func map(_ values: [String: String]?) -> Json? {
        values.map { all in .object(all.sorted { $0.key < $1.key }.map { Json.Member($0.key, .string($0.value)) }) }
    }

    static func numbers(_ values: [String: Double]?) -> Json? {
        values.map { all in
            .object(all.sorted { $0.key < $1.key }.map { Json.Member($0.key, .number(String($0.value))) })
        }
    }

    /// JSON text the caller gave, as a value.
    static func parse(_ text: String?) throws -> Json? { try text.map(JsonReader.read) }

    static func parseAll(_ texts: [String]) throws -> Json { .array(try texts.map(JsonReader.read)) }

    /// A time as a rule takes it, to the microsecond.
    static func time(_ date: Date?) throws -> Json {
        let micros = ((date ?? Date()).timeIntervalSince1970 * 1_000_000).rounded(.down)
        guard micros >= 0, micros < 253_402_300_800_000_000 else {
            throw VouchError.Core(message: "not a usable time")
        }
        let (seconds, rest) = Int64(micros).quotientAndRemainder(dividingBy: 1_000_000)
        let whole = Guard.protocolTime(Date(timeIntervalSince1970: TimeInterval(seconds)))
        return .string("\(whole.dropLast()).\(String(1_000_000 + rest).dropFirst())Z")
    }

    // MARK: Signing

    private static func signature(_ signer: RecordSigner, _ input: Json?) throws -> String {
        guard let bytes = input?.string.flatMap({ Data(base64Encoded: $0) }) else { throw noStep }
        return try signer.signBytes(bytes).base64EncodedString()
    }

    private static func proofRule(_ members: [(String, Json?)]) throws -> Json {
        try JsonReader.read(proofRules(requestJson: Json.object(object(members)).text))
    }

    /// `document` with the `eddsa-jcs-2022` proof of `signer`.
    static func signed(_ signer: RecordSigner, _ document: Json, now: Date?) throws -> Json {
        guard document.members != nil else { throw noStep }
        let prepared = try proofRule([
            ("op", .string("prepare")), ("document", document),
            ("verificationMethod", .string(AgentIdentity.signerMethod(signer.did))),
            ("created", .string(Guard.protocolTime(now ?? Date()))),
        ])
        let attached = try proofRule([
            ("op", .string("attach")), ("proof", try need(prepared["proof"])),
            ("signature", .string(try signature(signer, prepared["signingInput"]))),
        ])
        return document.with("proof", try need(attached["proof"]))
    }

    /// The signer's ML-DSA key pair (base64) for a record's second signature,
    /// or nil with `postQuantum` false. A record is never signed with one key
    /// unless the caller says so.
    static func secondKey(_ signer: RecordSigner, postQuantum: Bool) throws -> (secret: String, publicKey: String)? {
        guard postQuantum else { return nil }
        let did = signer.did
        guard let identity = signer as? AgentIdentity, !identity.heldElsewhere else {
            throw VouchError.Core(
                message: "the key of \(did) is held elsewhere, and a record is signed with both keys, "
                    + "Ed25519 and ML-DSA. Pass postQuantum: false to sign with the Ed25519 key alone")
        }
        guard let keys = identity.mldsaKeys else {
            throw VouchError.Core(
                message: "\(did) holds no ML-DSA key, and a record is signed with both keys. Add one with "
                    + "`vouch init --did \(did) --add-post-quantum-key`, then open it again with "
                    + "AgentIdentity.load, or pass postQuantum: false to sign with the Ed25519 key alone")
        }
        return keys
    }

    /// `document` with both proofs of `signer`, or with the Ed25519 proof alone
    /// when `postQuantum` is false.
    static func signed(_ signer: RecordSigner, _ document: Json, now: Date?, postQuantum: Bool) throws -> Json {
        guard let keys = try secondKey(signer, postQuantum: postQuantum),
            let identity = signer as? AgentIdentity
        else { return try signed(signer, document, now: now) }
        guard document.members != nil, let secret = Data(base64Encoded: keys.secret),
            let publicKey = Data(base64Encoded: keys.publicKey)
        else { throw noStep }
        // The same pair of key names the core gives an identity's two proofs.
        let method = AgentIdentity.signerMethod(identity.did)
        let base = method.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)[0]
        return try JsonReader.read(
            signDual(
                credentialJson: document.text, ed25519Seed: identity.seedData, mldsaSecret: secret,
                mldsaPublic: publicKey, ed25519Vm: method, mldsaVm: "\(base)#key-2",
                created: Guard.protocolTime(now ?? Date())))
    }

    /// The credential of a step that answered `prepared` and `signingInput`.
    /// With `postQuantum`, the signer's ML-DSA proof goes beside the Ed25519
    /// one, and a signer that cannot make it is refused.
    static func attach(_ signer: RecordSigner, _ step: Json, postQuantum: Bool) throws -> Json {
        let keys = try secondKey(signer, postQuantum: postQuantum)
        let request = Json.object(object([
            ("fn", .string("attach")), ("prepared", try need(step["prepared"])),
            ("publicKey", .string(signer.publicKey.base64EncodedString())),
            ("signature", .string(try signature(signer, step["signingInput"]))),
            ("mldsaSecretKey", keys.map { .string($0.secret) }),
            ("mldsaPublicKey", keys.map { .string($0.publicKey) }),
        ]))
        let answer = try JsonReader.read(identityRules(requestJson: request.text))
        if let refusal = answer["refusal"]?.string { throw VouchError.Core(message: refusal) }
        return try need(answer["credential"])
    }
}
