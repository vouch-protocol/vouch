import Foundation

// Job cards: one owner-signed grant for a whole job.
//
// You give your agent one prompt. A job card says what the agent, and every
// helper it makes, is free to do, may do only so many times, and must ask you
// about first. You sign it once. Each tool sits behind a guard, which checks
// each call against the card and counts it in one place, so the whole family
// shares one set of limits. A tool called as a plain function, with no guard,
// is not checked: put a guard in front of it.
//
// Every rule is the Rust core's (`jobRules`), so Swift decides exactly as every
// other SDK does. This file only turns Swift values into the core's requests,
// and keeps a counter in memory or names one in a folder.

/// The job card rules of the Rust core, and the resource a call under a card
/// signs.
///
/// ```swift
/// let resource = try Job.callResource(cardId: cardId, arguments: #"{"customer_id":"C1"}"#)
/// let signed = try agent.sign(
///     action: "crm_lookup", target: "acme-dev", resource: resource,
///     options: SignOptions(parentCredential: card))
/// ```
public enum Job {
    /// The MCP `_meta` key that carries a call's session proof.
    public static let sessionProofMetaKey = "com.vouch-protocol/session-proof"

    /// What every job resource starts with.
    static let resourcePrefix = "job:"

    /// Run the core's job rule `fn` (such as `"job.check"`) on `requestJson`, a
    /// JSON object of the rule's members. Gives the core's answer as JSON.
    ///
    /// - Throws: ``VouchError`` when the core refused the request; the message
    ///   says why.
    public static func rule(_ fn: String, _ requestJson: String = "{}") throws -> String {
        let given: Json
        do {
            given = try JsonReader.read(requestJson)
        } catch {
            throw VouchError.Core(message: "the request is not JSON")
        }
        guard let members = given.members else { throw VouchError.Core(message: "the request must be a JSON object") }
        return try ask(fn, members.filter { !$0.name.utf8.elementsEqual("fn".utf8) }).text
    }

    /// The resource a call under a card signs: `job:<card id>/sha256:<hex>`, the
    /// hex being SHA-256 of the JCS of the call's arguments (a JSON object).
    ///
    /// - Throws: ``VouchError`` when the arguments hold the reserved name
    ///   `credential`, or a number JSON cannot carry exactly.
    public static func callResource(cardId: String, arguments: String) throws -> String {
        let read: Json
        do {
            read = try JsonReader.read(arguments)
        } catch {
            throw VouchError.Core(message: "the arguments are not JSON")
        }
        return try callResource(cardId, read)
    }

    static func callResource(_ cardId: String, _ arguments: Json) throws -> String {
        let answer = try ask(
            "job.callResource", [Json.Member("cardId", .string(cardId)), Json.Member("arguments", arguments)])
        guard let resource = answer["resource"]?.string else { throw VouchError.Core(message: "the core gave no resource") }
        return resource
    }

    /// `claimed` when it is a job call resource for exactly these arguments, else nil.
    static func resourceOf(_ claimed: String?, _ arguments: Json) -> String? {
        guard let claimed = claimed, claimed.hasPrefix(resourcePrefix) else { return nil }
        let cardId = claimed.dropFirst(resourcePrefix.count).split(separator: "/", omittingEmptySubsequences: false)
            .first.map(String.init) ?? ""
        guard !cardId.isEmpty, let made = try? callResource(cardId, arguments) else { return nil }
        return made.utf8.elementsEqual(claimed.utf8) ? claimed : nil
    }

    // MARK: Job passes and session proofs

    /// What a call under a card counted at a vitals service needs a job pass
    /// for: `{"vitals","cardDigest","cardUntil"}` as JSON, or nil when the call
    /// needs no job pass. `credential` is the signed call credential, as JSON.
    ///
    /// - Throws: ``VouchError`` when the core refused the request.
    public static func passContext(_ credential: String) throws -> String? {
        let answer = try ask("job.passContext", [Json.Member("credential", try object(credential, "the credential"))])
        guard let job = answer["job"], !job.isNull else { return nil }
        return job.text
    }

    /// The post-quantum keys of the vitals service that `card` is counted at:
    /// `{"vitals","keys","namedBy"}` as JSON, or
    /// `{"problem":"job_vitals_key_mismatch"}` when the card names another key
    /// than the one you gave. Then refuse the call.
    ///
    /// Give it a job card that you have verified, as JSON. A key you give
    /// stands first. A key the card names counts only when its owner signed the
    /// card with an ML-DSA key you already had. Take no key for the service from
    /// anywhere else: not from a pass, not from its own answers.
    ///
    /// - Parameters:
    ///   - card: the verified job card, as JSON.
    ///   - ownerMldsaPublicKey: the ML-DSA key you have for the card's owner, as a Multikey.
    ///   - given: the keys you have for the service itself, as JSON
    ///     (`{"mldsa","slhdsa128"}`, one or both).
    /// - Throws: ``VouchError`` when the core refused the request.
    public static func vitalsKeys(
        _ card: String, ownerMldsaPublicKey: String? = nil, given: String? = nil
    ) throws -> String {
        var members = [Json.Member("card", try object(card, "the card"))]
        if let ownerMldsaPublicKey {
            members.append(Json.Member("ownerMldsaPublicKey", .string(ownerMldsaPublicKey)))
        }
        if let given { members.append(Json.Member("given", try object(given, "the given keys"))) }
        return try ask("job.vitalsKeys", members).text
    }

    /// The session proof of `call`, the signed call credential, by the session
    /// key with this 32-byte Ed25519 seed. It travels beside the call: as
    /// `_meta` member ``sessionProofMetaKey`` in MCP, or in `Call`'s
    /// `sessionProof`. `created` is `YYYY-MM-DDTHH:MM:SSZ` (nil: now).
    ///
    /// It has two signatures (new in 5.1.0), so it is a list of two proofs:
    /// give the session's own ML-DSA key pair (``Vouch/generateMldsa(level:)``),
    /// made with each session key, kept in memory and never written down.
    /// `postQuantum` false signs with the Ed25519 session key alone, for a
    /// guard on an older version, and gives one proof.
    ///
    /// - Throws: ``VouchError`` when the seed is not 32 bytes, two signatures
    ///   are wanted and there is no ML-DSA key, or the core refused the request.
    public static func sessionProof(
        _ call: String, sessionSeed: Data, created: String? = nil, mldsaKey: MlDsaKeyPair? = nil,
        postQuantum: Bool = true
    ) throws -> String {
        var second = [Json.Member("postQuantum", .bool(false))]
        if postQuantum {
            guard let pair = mldsaKey else {
                throw VouchError.Core(
                    message: "a session proof has two signatures: give mldsaKey, the session's ML-DSA key pair "
                        + "(Vouch.generateMldsa()), or postQuantum: false to sign with the Ed25519 key alone")
            }
            second = [
                Json.Member("mldsaSecretKey", .string(pair.secretKey.base64EncodedString())),
                Json.Member("mldsaPublicKey", .string(pair.publicKey.base64EncodedString())),
            ]
        }
        let answer = try buildSessionProof(try object(call, "the call"), sessionSeed, created ?? now(), second)
        guard let proof = answer["sessionProof"] else { throw VouchError.Core(message: "the core gave no session proof") }
        return proof.text
    }

    /// The session key (an Ed25519 Multikey) of a 32-byte session seed. The
    /// vitals service names it in each job pass it signs for the agent.
    ///
    /// - Throws: ``VouchError`` when the seed is not 32 bytes.
    public static func sessionKeyOf(_ sessionSeed: Data) throws -> String {
        let answer = try buildSessionProof(
            .object([]), sessionSeed, "1970-01-01T00:00:00Z", [Json.Member("postQuantum", .bool(false))])
        guard let key = answer["sessionKey"]?.string else { throw VouchError.Core(message: "the core gave no session key") }
        return key
    }

    /// Why `proof` is not the session key's proof of `call` at `now` (nil: now),
    /// or nil when it holds.
    ///
    /// Both signatures are asked for (new in 5.1.0): `sessionMldsaKey` is the
    /// one the verified job pass names. `requirePostQuantum` false checks the
    /// Ed25519 signature alone.
    ///
    /// - Throws: ``VouchError`` when the core refused the request.
    public static func sessionProofProblem(
        _ proof: String, call: String, sessionKey: String, now: String? = nil, sessionMldsaKey: String? = nil,
        requirePostQuantum: Bool = true
    ) throws -> String? {
        guard let read = try? JsonReader.read(proof), read.members != nil || read.isList else {
            throw VouchError.Core(message: "the session proof is not a JSON object or a list of two")
        }
        let answer = try ask(
            "job.sessionProofVerify",
            [
                Json.Member("sessionProof", read),
                Json.Member("call", try object(call, "the call")), Json.Member("sessionKey", .string(sessionKey)),
                Json.Member("now", .string(now ?? Job.now())),
                Json.Member("sessionMldsaKey", .text(sessionMldsaKey)),
                Json.Member("requirePostQuantum", .bool(requirePostQuantum)),
            ])
        return answer["problem"]?.string
    }

    private static func buildSessionProof(
        _ call: Json, _ seed: Data, _ created: String, _ second: [Json.Member]
    ) throws -> Json {
        guard seed.count == 32 else { throw VouchError.Core(message: "the session seed must be 32 bytes") }
        let hex = seed.map { String(format: "%02x", $0) }.joined()
        return try ask(
            "job.sessionProofBuild",
            [
                Json.Member("call", call), Json.Member("sessionSeed", .string(hex)),
                Json.Member("created", .string(created)),
            ] + second)
    }

    /// One call of the core's job rules. A refusal is thrown in the core's words.
    static func ask(_ fn: String, _ members: [Json.Member]) throws -> Json {
        let text: String
        do {
            text = try VouchCore.jobRules(requestJson: Json.object([Json.Member("fn", .string(fn))] + members).text)
        } catch VouchError.Core(let message) {
            throw VouchError.Core(message: plain(message))
        }
        return try JsonReader.read(text)
    }

    /// A refusal's text without the kind the core puts in front of it.
    private static func plain(_ message: String) -> String {
        for kind in ["json error: ", "crypto error: ", "invalid did: ", "invalid multikey: "]
        where message.hasPrefix(kind) {
            return String(message.dropFirst(kind.count))
        }
        return message
    }

    /// A fresh `cardId` and `storeId`, 16 random bytes each.
    static func newIds() throws -> (cardId: String, storeId: String) {
        let ids = try ask("job.newIds", [])
        guard let card = ids["cardId"]?.string, let store = ids["storeId"]?.string else {
            throw VouchError.Core(message: "the core gave no ids")
        }
        return (card, store)
    }

    /// The time now as the protocol writes it.
    static func now() -> String { Guard.protocolTime(Date()) }

    /// Where job counters live: `$VOUCH_DIR/jobs` (default `~/.vouch/jobs`),
    /// read each time.
    static func jobsFolder() -> String {
        var base = (ProcessInfo.processInfo.environment["VOUCH_DIR"] ?? "").trimmingCharacters(in: .whitespaces)
        if base.isEmpty { base = "~/.vouch" }
        if base == "~" || base.hasPrefix("~/") {
            let home = ProcessInfo.processInfo.environment["HOME"].flatMap { $0.isEmpty ? nil : $0 }
                ?? NSHomeDirectory()
            base = home + base.dropFirst()
        }
        return URL(fileURLWithPath: base).appendingPathComponent("jobs").path
    }

    /// JSON text read as an object, for a store.
    static func object(_ text: String, _ what: String) throws -> Json {
        guard let read = try? JsonReader.read(text), read.members != nil else {
            throw VouchError.Core(message: "\(what) must be a JSON object")
        }
        return read
    }
}

/// What a guard needs from a job counter. Every value goes in and out as JSON
/// text. ``storeId`` is the id a card's `countedAt.store` names.
public protocol JobStore: AnyObject {
    /// The id a card's `countedAt.store` names.
    var storeId: String { get }

    /// Take what one limited or ask-first call needs, in one step, at `now` (a
    /// protocol time, `YYYY-MM-DDTHH:MM:SSZ`; nil: the clock). `check` is the
    /// core's job step for the call, `arguments` the call's arguments. Gives
    /// `{answer, full?, request?, usedApproval?}`. An owner's approval counts only
    /// when it checks out at that time.
    func take(_ check: String, arguments: String, now: String?) throws -> String

    /// For a free call: `{"answer":"allowed"}`, or stopped.
    func free(_ check: String) throws -> String

    /// Stop every card counted here, free lines too. With `stop`, the owner's
    /// signed stop file, the store stops only when it checks out against `card`
    /// at `now` and the card is counted here: how a stop reaches a device that
    /// counts on its own.
    func stop(_ stop: String?, card: String?, now: String?) throws

    /// The counts, the requests and the family, as JSON.
    func read() throws -> String

    /// Keep the owner's approval of request `n`, once the core has checked it.
    func approve(_ n: Int, approval: String, card: String, now: String?) throws
}

extension JobStore {
    /// ``take(_:arguments:now:)`` at the clock's time.
    public func take(_ check: String, arguments: String) throws -> String {
        try take(check, arguments: arguments, now: nil)
    }

    /// ``stop(_:card:now:)`` with no stop file: the owner stops this counter.
    public func stop() throws { try stop(nil, card: nil, now: nil) }

    /// ``approve(_:approval:card:now:)`` at the clock's time.
    public func approve(_ n: Int, approval: String, card: String) throws {
        try approve(n, approval: approval, card: card, now: nil)
    }
}

/// The store a check is counted at: a device's own store, else the card's hub.
private func countingStore(_ check: Json) -> String? {
    check["countStore"]?.string ?? check["cardStore"]?.string
}

/// The job counter in this process, safe to use from many threads. Each call is
/// one locked step around the core's `job.takeStep`, which makes every decision
/// (the counts, which request a call waits on, and whether an owner's approval
/// still checks out), so it decides exactly as every other language's counter
/// does. This class only keeps what the core says to keep.
///
/// ```swift
/// let store = try MemoryJobStore()
/// try store.stop()
/// ```
public final class MemoryJobStore: JobStore, @unchecked Sendable {
    public let storeId: String

    private struct Line {
        var n: Json = .number("0")
        var total: Json = .number("0")
        var values: Set<[UInt8]> = []
    }

    private let lock = NSLock()
    private var lines: [[UInt8]: (keyHex: String, line: Line)] = [:]
    private var creds: Set<[UInt8]> = []
    private var requests: [Json] = []
    private var calls: [[UInt8]: Int] = [:]
    private var approvals: [[UInt8]: Json] = [:]
    private var used: Set<[UInt8]> = []
    private var members: [[UInt8]: (did: String, member: Json)] = [:]
    private var stopped = false
    /// The cards a signed stop ended here, by card digest.
    private var stoppedCards: Set<String> = []
    private let boot: String

    /// A store in memory forgets everything when the process ends (its counts,
    /// its stops and the yeses it used), so each start gets its own boot text,
    /// and it goes into the id of every request filed at a device on its own: a
    /// yes signed before a restart names an id that no longer exists, and is no
    /// yes. Apply the owner's stop files again when the process starts.
    ///
    /// - Parameters:
    ///   - storeId: the id a card's `countedAt.store` names, or one of its
    ///     `countedAt.alone`. Nil: a new one.
    ///   - boot: this start's own text. Nil: a new random one. Give "" only
    ///     when what the store holds is kept across restarts some other way.
    public init(storeId: String? = nil, boot: String? = nil) throws {
        self.storeId = try storeId ?? Job.newIds().storeId
        self.boot = try boot ?? Job.newIds().cardId
    }

    /// Whether calls under the card of this check (or request) may not run here.
    private func stoppedFor(_ check: Json) -> Bool {
        if stopped { return true }
        guard let digest = check["cardDigest"]?.string else { return false }
        return stoppedCards.contains(digest)
    }

    private static func key(_ value: Json?) -> [UInt8] {
        Array((value?.string ?? value?.text ?? "null").utf8)
    }

    /// The open request kept under a request key, and its approval.
    private func open(_ key: [UInt8]) -> (request: Json, approval: Json) {
        guard let n = calls[key] else { return (.null, .null) }
        let request = requests[n - 1]
        let id = MemoryJobStore.key(request["requestId"])
        if used.contains(id) { return (.null, .null) }
        return (request, approvals[id] ?? .null)
    }

    private func recordMembers(_ check: Json) {
        guard case .array(let family)? = check["family"] else { return }
        for member in family {
            if let did = member["did"]?.string, members[Array(did.utf8)] == nil {
                members[Array(did.utf8)] = (did, member)
            }
        }
    }

    public func take(_ check: String, arguments: String, now: String?) throws -> String {
        let check = try Job.object(check, "the check")
        let arguments = try Job.object(arguments, "the arguments")
        guard countingStore(check).map({ $0.utf8.elementsEqual(storeId.utf8) }) == true else {
            return #"{"answer":"wrong_store"}"#
        }
        let key = MemoryJobStore.key(check["requestKey"])
        lock.lock()
        defer { lock.unlock() }
        var stored: [Json.Member] = []
        if case .array(let takes)? = check["takes"] {
            for take in takes {
                guard let keyHex = take["keyHex"]?.string else { throw VouchError.Core(message: "a take has no keyHex") }
                let line = lines[Array(keyHex.utf8)]?.line ?? Line()
                var entry = [Json.Member("n", line.n), Json.Member("total", line.total)]
                if let digest = take["valueDigest"], !digest.isNull {
                    entry.append(Json.Member("valueSeen", .bool(line.values.contains(MemoryJobStore.key(digest)))))
                }
                stored.append(Json.Member(keyHex, .object(entry)))
            }
        }
        let (request, approval) = open(key)
        let step = try Job.ask(
            "job.takeStep",
            [
                Json.Member("check", check), Json.Member("arguments", arguments), Json.Member("stored", .object(stored)),
                Json.Member("credentialSeen", .bool(creds.contains(MemoryJobStore.key(check["credentialKey"])))),
                Json.Member("request", request), Json.Member("approval", approval),
                Json.Member("stopped", .bool(stoppedFor(check))), Json.Member("now", .string(now ?? Job.now())),
            ])
        guard let answer = step["answer"]?.string else { throw VouchError.Core(message: "the core gave no answer") }
        var out = [Json.Member("answer", .string(answer))]
        if let full = step["full"] { out.append(Json.Member("full", full)) }
        if answer == "allowed" {
            if let use = step["useApproval"], let id = use.string {
                used.insert(Array(id.utf8))
                calls[key] = nil
                out.append(Json.Member("usedApproval", use))
            }
            if case .array(let writes)? = step["writes"] {
                for write in writes {
                    guard let keyHex = write["keyHex"]?.string, let n = write["n"], let total = write["total"] else {
                        throw VouchError.Core(message: "the core gave a write it cannot keep")
                    }
                    var line = lines[Array(keyHex.utf8)]?.line ?? Line()
                    line.n = n
                    line.total = total
                    if let value = write["value"], !value.isNull { line.values.insert(MemoryJobStore.key(value)) }
                    lines[Array(keyHex.utf8)] = (keyHex, line)
                }
            }
            creds.insert(MemoryJobStore.key(check["credentialKey"]))
        } else if let made = step["newRequest"], made.members != nil {
            let n = requests.count + 1
            let requestId: String
            if let device = made["store"]?.string {
                // At a device on its own the id comes from the request itself.
                let asked = try Job.ask(
                    "job.requestId",
                    [
                        Json.Member("cardDigest", made["cardDigest"] ?? .null), Json.Member("store", .string(device)),
                        Json.Member("requestKey", .string(String(decoding: key, as: UTF8.self))),
                        Json.Member("n", .number(String(n))), Json.Member("boot", .string(boot)),
                    ])
                guard let id = asked["requestId"]?.string else { throw VouchError.Core(message: "the core gave no request id") }
                requestId = id
            } else {
                requestId = try Job.newIds().cardId
            }
            requests.append(made.with("n", .number(String(n))).with("requestId", .string(requestId)))
            calls[key] = n
            out.append(Json.Member("request", .number(String(n))))
        } else if let waiting = step["request"] {
            out.append(Json.Member("request", waiting))
        }
        recordMembers(check)
        return Json.object(out).text
    }

    public func free(_ check: String) throws -> String {
        let check = try Job.object(check, "the check")
        guard countingStore(check).map({ $0.utf8.elementsEqual(storeId.utf8) }) == true else {
            return #"{"answer":"wrong_store"}"#
        }
        lock.lock()
        defer { lock.unlock() }
        if stoppedFor(check) { return #"{"answer":"stopped"}"# }
        recordMembers(check)
        return #"{"answer":"allowed"}"#
    }

    public func stop(_ stop: String?, card: String?, now: String?) throws {
        if let stop = stop {
            let checked = try Job.ask(
                "job.stopVerify",
                [
                    Json.Member("stop", try Job.object(stop, "the stop")),
                    Json.Member("card", try card.map { try Job.object($0, "the card") } ?? .object([])),
                    Json.Member("storeId", .string(storeId)), Json.Member("now", .string(now ?? Job.now())),
                ])
            // A signed stop ends the card it was signed for, and no other.
            guard let digest = checked["cardDigest"]?.string else {
                throw VouchError.Core(message: "the core named no card for this stop")
            }
            lock.lock()
            stoppedCards.insert(digest)
            lock.unlock()
            return
        }
        lock.lock()
        stopped = true
        lock.unlock()
    }

    public func read() throws -> String {
        lock.lock()
        defer { lock.unlock() }
        let held = lines.sorted { $0.key.lexicographicallyPrecedes($1.key) }.map { _, kept in
            Json.object([
                Json.Member("keyHex", .string(kept.keyHex)), Json.Member("n", kept.line.n),
                Json.Member("total", kept.line.total), Json.Member("values", .number(String(kept.line.values.count))),
            ])
        }
        let filed = requests.map { request -> Json in
            let id = MemoryJobStore.key(request["requestId"])
            return request.with("approved", .bool(approvals[id] != nil)).with("used", .bool(used.contains(id)))
        }
        let family = members.sorted { $0.key.lexicographicallyPrecedes($1.key) }.map { $0.value.member }
        var out = [
            Json.Member("storeId", .string(storeId)), Json.Member("stopped", .bool(stopped)),
            Json.Member("lines", .array(held)), Json.Member("requests", .array(filed)),
            Json.Member("members", .array(family)),
        ]
        if !stoppedCards.isEmpty {
            let digests = stoppedCards.sorted { Array($0.utf8).lexicographicallyPrecedes(Array($1.utf8)) }
            out.append(Json.Member("stoppedCards", .array(digests.map { .string($0) })))
        }
        return Json.object(out).text
    }

    public func approve(_ n: Int, approval: String, card: String, now: String?) throws {
        let approval = try Job.object(approval, "the approval")
        let card = try Job.object(card, "the card")
        let when = now ?? Job.now()
        lock.lock()
        defer { lock.unlock() }
        guard n >= 1, n <= requests.count else { throw VouchError.Core(message: "there is no request \(n)") }
        let request = requests[n - 1]
        if stoppedFor(request) { throw VouchError.Core(message: "this job was stopped, so nothing can be approved") }
        func verify(_ approval: Json) throws {
            _ = try Job.ask(
                "approval.verify",
                [
                    Json.Member("approval", approval), Json.Member("card", card), Json.Member("request", request),
                    Json.Member("now", .string(when)),
                ])
        }
        try verify(approval)
        let id = MemoryJobStore.key(request["requestId"])
        if used.contains(id) { throw VouchError.Core(message: "request \(n) was approved and used already") }
        if let kept = approvals[id] {
            // One that ran out gives its place to the new yes.
            if (try? verify(kept)) != nil { throw VouchError.Core(message: "request \(n) is approved already") }
        }
        approvals[id] = approval
    }
}

/// The job counter in one folder on this computer, shared by every guard here.
/// The core keeps the folder and takes each count in one locked step.
///
/// ```swift
/// let store = try FileJobStore(storeId: storeId, create: true)
/// ```
public final class FileJobStore: JobStore, @unchecked Sendable {
    public let storeId: String
    /// The store's folder, a full path.
    public let folder: String

    /// - Parameters:
    ///   - storeId: the store's id (`st_...`), as the card's `countedAt.store`.
    ///   - folder: the store's folder. Nil: `$VOUCH_DIR/jobs/<storeId>`
    ///     (default `~/.vouch/jobs/<storeId>`).
    ///   - create: make the store. Without it, a store that is not there refuses
    ///     every job call.
    /// - Throws: ``VouchError`` when the store cannot be made.
    public init(storeId: String, folder: String? = nil, create: Bool = false) throws {
        self.storeId = storeId
        let path = folder ?? URL(fileURLWithPath: Job.jobsFolder()).appendingPathComponent(storeId).path
        self.folder = URL(fileURLWithPath: path).standardizedFileURL.path
        if create {
            let parent = URL(fileURLWithPath: self.folder).deletingLastPathComponent()
            try FileManager.default.createDirectory(
                at: parent, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            _ = try Job.ask(
                "job.storeOpen",
                [Json.Member("folder", .string(self.folder)), Json.Member("storeId", .string(storeId)),
                 Json.Member("create", .bool(true))])
        }
    }

    private var here: [Json.Member] { [Json.Member("folder", .string(folder))] }

    /// A store's answer, or unavailable with the reason.
    private func counted(_ fn: String, _ members: [Json.Member]) -> String {
        do {
            return try Job.ask(fn, here + members).text
        } catch VouchError.Core(let message) {
            return Json.object([Json.Member("answer", .string("unavailable")), Json.Member("why", .string(message))]).text
        } catch {
            let why = String(describing: type(of: error))
            return Json.object([Json.Member("answer", .string("unavailable")), Json.Member("why", .string(why))]).text
        }
    }

    public func take(_ check: String, arguments: String, now: String?) throws -> String {
        counted(
            "job.storeTake",
            [
                Json.Member("check", try Job.object(check, "the check")),
                Json.Member("arguments", try Job.object(arguments, "the arguments")),
                Json.Member("now", .string(now ?? Job.now())),
            ])
    }

    public func free(_ check: String) throws -> String {
        counted("job.storeFree", [Json.Member("check", try Job.object(check, "the check"))])
    }

    public func stop(_ stop: String?, card: String?, now: String?) throws {
        var members = here + [Json.Member("storeId", .string(storeId))]
        if let stop = stop {
            members += [
                Json.Member("stop", try Job.object(stop, "the stop")),
                Json.Member("card", try card.map { try Job.object($0, "the card") } ?? .object([])),
                Json.Member("now", .string(now ?? Job.now())),
            ]
        }
        _ = try Job.ask("job.storeStop", members)
    }

    public func read() throws -> String {
        try Job.ask("job.storeRead", here + [Json.Member("storeId", .string(storeId))]).text
    }

    public func approve(_ n: Int, approval: String, card: String, now: String?) throws {
        _ = try Job.ask(
            "job.storeApprove",
            here + [
                Json.Member("storeId", .string(storeId)), Json.Member("n", .number(String(n))),
                Json.Member("approval", try Job.object(approval, "the approval")),
                Json.Member("card", try Job.object(card, "the card")), Json.Member("now", .string(now ?? Job.now())),
            ])
    }

    /// Keep the signed card beside its counts, where `vouch job` shows it.
    func keepCard(_ card: String) throws {
        let path = URL(fileURLWithPath: folder).appendingPathComponent("card.json")
        try Data(card.utf8).write(to: path)
    }
}

/// What ``AgentIdentity/jobCard(_:to:tools:target:options:)`` can also say.
public struct JobCardOptions {
    /// Where the card's calls are counted. Give the guard the same one as
    /// `jobStore`. Nil: a new ``FileJobStore`` under `$VOUCH_DIR/jobs`
    /// (`~/.vouch/jobs`), which keeps the signed card beside its counts.
    public var store: JobStore?
    /// Shows the card's screen and its body (JSON) to the owner, and gives true
    /// only on a yes. Required: with none, nothing is signed.
    public var approve: ((_ screen: String, _ body: String) throws -> Bool)?
    /// Your own model's proposal: gets the suggester's request (JSON) and gives
    /// a card body (JSON). The core then puts back anything it loosens.
    public var suggest: ((_ requestJson: String) throws -> String)?
    /// The owner's contacts, as a JSON list of `{name, values}`.
    public var contacts: String?
    /// Seconds the card lasts (60 to 86400), in place of the suggester's.
    public var endsIn: Int?
    /// The folder file tools stay inside.
    public var workspace: String?
    /// Your guard's policy, as JSON text. A draft never goes past it: a tool it
    /// does not allow is left off, a critical tier asks first, and a sensitive
    /// tier is at most limited.
    public var policy: String?
    /// True only when the owner's key is locked with a passphrase. Otherwise the
    /// screen says the key is not locked.
    public var keyLocked: Bool

    public init(
        store: JobStore? = nil, approve: ((_ screen: String, _ body: String) throws -> Bool)? = nil,
        suggest: ((_ requestJson: String) throws -> String)? = nil, contacts: String? = nil, endsIn: Int? = nil,
        workspace: String? = nil, policy: String? = nil, keyLocked: Bool = false
    ) {
        self.store = store
        self.approve = approve
        self.suggest = suggest
        self.contacts = contacts
        self.endsIn = endsIn
        self.workspace = workspace
        self.policy = policy
        self.keyLocked = keyLocked
    }
}

public extension AgentIdentity {
    /// Sign a job card for the agent `to`, given by its line (``agentLine()``),
    /// so that the card names its ML-DSA key and no guard has to pin it. With a
    /// DID alone, a guard must have that key. This identity is the owner: one
    /// grant for a whole job, which the agent and every helper it makes work
    /// under, with one set of limits counted in one place. For owners who run a
    /// service; from a terminal, `vouch job` does this.
    ///
    /// The prompt and the tools (a JSON list of `{name, label?, group?,
    /// arguments?, hints?}`) become the card with no model. The card's screen
    /// goes to ``JobCardOptions/approve``, and only true signs. With no
    /// `approve` nothing is signed: a library never waits for someone to type.
    /// Returns the signed card, as JSON. An identity that keeps an ML-DSA key
    /// names it in the card and signs with both proofs.
    ///
    /// ```swift
    /// let store = try MemoryJobStore()
    /// let card = try owner.jobCard(
    ///     "Look up 20 customers", to: try agent.agentLine(), tools: #"[{"name":"crm_lookup"}]"#,
    ///     target: "acme-dev",
    ///     options: JobCardOptions(store: store, approve: { screen, _ in print(screen); return true }))
    /// ```
    ///
    /// - Throws: ``VouchError`` when there is no `approve`, the owner said no, or
    ///   the card is not one the core takes.
    public func jobCard(
        _ prompt: String, to: String, tools: String, target: String, options: JobCardOptions = JobCardOptions()
    ) throws -> String {
        guard let approve = options.approve else {
            throw VouchError.Core(
                message: "nobody can say yes to this job card here. Pass approve (a function that shows the card "
                    + "and returns true on yes), or run: vouch job")
        }
        guard case .array(let toolList)? = try? JsonReader.read(tools) else {
            throw VouchError.Core(message: "tools must be a JSON list")
        }
        var request = [Json.Member("prompt", .string(prompt)), Json.Member("tools", .array(toolList))]
        if let contacts = options.contacts {
            guard let list = try? JsonReader.read(contacts) else {
                throw VouchError.Core(message: "contacts must be a JSON list")
            }
            request.append(Json.Member("contacts", list))
        }
        if let workspace = options.workspace { request.append(Json.Member("workspace", .string(workspace))) }
        if let policy = options.policy {
            request += [
                Json.Member("policy", .string(policy)), Json.Member("agentDid", .string(to)),
                Json.Member("target", .string(target)),
            ]
        }
        var body: Json
        if let suggest = options.suggest {
            let proposal = try Job.object(try suggest(Json.object(request).text), "the proposed card")
            body = try Job.ask("job.review", [Json.Member("proposal", proposal)] + request)["body"] ?? .null
        } else {
            body = try Job.ask("job.suggest", request)["body"] ?? .null
        }
        guard body.members != nil else { throw VouchError.Core(message: "the core gave no card") }
        if let endsIn = options.endsIn { body = body.with("endsIn", .number(String(endsIn))) }
        var labels: [Json.Member] = []
        for tool in toolList {
            if let name = tool["name"]?.string, let label = tool["label"]?.string, !label.isEmpty {
                labels.removeAll { $0.name.utf8.elementsEqual(name.utf8) }
                labels.append(Json.Member(name, .string(label)))
            }
        }
        let shown = try Job.ask(
            "job.show",
            [
                Json.Member("body", body), Json.Member("agentDid", .string(to)), Json.Member("labels", .object(labels)),
                Json.Member("fence", .string("off")), Json.Member("keyLocked", .bool(options.keyLocked)),
            ])
        guard let screen = shown["text"]?.string else { throw VouchError.Core(message: "the core gave no screen") }
        guard try approve(screen, body.text) == true else {
            throw VouchError.Core(message: "the owner said no, so no job card was signed")
        }
        let store: JobStore = try options.store ?? FileJobStore(storeId: Job.newIds().storeId, create: true)
        let now = Job.now()
        var issue = [
            Json.Member("body", body), Json.Member("cardId", .string(try Job.newIds().cardId)),
            Json.Member("storeId", .string(store.storeId)), Json.Member("nowIso", .string(now)),
            Json.Member("ownerDid", .string(did)), Json.Member("agentDid", .string(to)),
            Json.Member("target", .string(target)),
        ]
        // The card names the owner's ML-DSA key, so its yeses and stops need both proofs.
        if let own = ownMldsa() {
            guard let raw = Data(base64Encoded: own.publicKey) else {
                throw VouchError.Core(message: "the ML-DSA public key cannot be read")
            }
            issue.append(Json.Member("mldsaPublicKey", .string(try Multikey.encodeMldsaPublic(raw))))
        }
        let issued = try Job.ask("job.issue", issue)
        guard let intent = issued["intent"], let validFrom = issued["validFrom"]?.string,
            let validSeconds = issued["validSeconds"]
        else { throw VouchError.Core(message: "the core gave no card to sign") }
        let card = try signRoot(intent: intent, now: now, validFrom: validFrom, validSeconds: validSeconds)
        // A folder store keeps its card beside its counts, for vouch job.
        try (store as? FileJobStore)?.keepCard(card)
        return card
    }

    /// The owner's yes to one request a job counter filed (one of `read()`'s
    /// "requests", as JSON), signed by this identity, the card's owner: a
    /// VouchApproval for that one call, for the agent that asked. Hand it to
    /// the counter's `approve`. A yes to a request a device filed on its own
    /// lasts until the card ends; any other lasts `seconds` (nil: 300, at most
    /// 900). Returns the approval, as JSON.
    ///
    /// - Throws: ``VouchError`` when this identity is not the card's owner, or
    ///   its key is held elsewhere.
    public func signJobApproval(card: String, request: String, seconds: Int? = nil) throws -> String {
        var ask = [
            Json.Member("card", try Job.object(card, "the card")),
            Json.Member("request", try Job.object(request, "the request")),
            Json.Member("now", .string(Job.now())), Json.Member("seed", .string(try ownerSeedHex())),
        ]
        if let seconds = seconds { ask.append(Json.Member("seconds", .number(String(seconds)))) }
        if let own = ownMldsa() { ask.append(Json.Member("mldsaSecretKey", .string(own.secret))) }
        guard let approval = try Job.ask("approval.build", ask)["approval"] else {
            throw VouchError.Core(message: "the core gave no approval")
        }
        return approval.text
    }

    /// The owner's signed stop of a card, as this identity: a file every device
    /// that counts the card on its own honours (a counter's `stop` with it and
    /// the card), for the card's whole window. It stops that one card. Returns
    /// the stop, as JSON.
    ///
    /// - Throws: ``VouchError`` when this identity is not the card's owner, or
    ///   its key is held elsewhere.
    public func signJobStop(card: String) throws -> String {
        var ask = [
            Json.Member("card", try Job.object(card, "the card")), Json.Member("seed", .string(try ownerSeedHex())),
        ]
        if let own = ownMldsa() { ask.append(Json.Member("mldsaSecretKey", .string(own.secret))) }
        let made = try Job.ask("job.stopBuild", ask)
        guard let stop = made["stop"] else { throw VouchError.Core(message: "the core gave no stop") }
        return stop.text
    }
}
