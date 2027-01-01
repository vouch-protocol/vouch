import Foundation

// The tool governor: an owner's request and a peer's message get a level, the
// governor turns them into one grant for each tool, a worker signs each call,
// and the tool checks it. A worker's epoch cancels its tasks. The Rust core
// holds every rule.
// New in 5.0.0.

/// The text of a request part: plain text, or the JSON of an object or a list.
private func content(_ text: String, isJson: Bool) throws -> Json {
    isJson ? try JsonReader.read(text) : .string(text)
}

// MARK: - The owner's and a peer's side

private func governorInput(_ kind: String, _ members: [(String, Json?)]) throws -> Json {
    try Limits.rule("governor.request", [("kind", .string(kind))] + members)
}

private func governorPolicy(_ kind: String, _ members: [(String, Json?)]) throws -> Policy {
    let answer = try governorInput(kind, members)
    return try Policy.parse(try Limits.need(answer["policy"]).text, source: kind)
}

/// The policy of the governor's guard for ``InputLevels``: the owner is the
/// root, and others speak only under the owner's grant. A credential needs
/// both proofs, Ed25519 and ML-DSA. `keysJson` pins keys by DID, as
/// `trust.keys`: `{did: {"ed25519": ..., "mldsa": ...}}`, each a Multikey. A
/// did:key names only its Ed25519 key, so the guard finds a did:key's ML-DSA
/// key there.
public func inputPolicy(
    ownerDid: String, governorDid: String, maxLifetime: String? = nil, keysJson: String? = nil
) throws -> Policy {
    try governorPolicy(
        "inputPolicy",
        [
            ("owner", .string(ownerDid)), ("governor", .string(governorDid)), ("maxLifetime", Limits.string(maxLifetime)),
            ("keys", try keysJson.map { try JsonReader.read($0) }),
        ])
}

/// The policy of a tool's guard. Each tool is `routine`, `sensitive` or
/// `critical`; the last two need `vitals`, the DIDs of the heartbeat services.
/// A credential needs both proofs; `keysJson` pins keys by DID as in
/// ``inputPolicy(ownerDid:governorDid:maxLifetime:keysJson:)``.
public func toolPolicy(
    ownerDid: String, target: String, tools: [String: String], vitals: [String]? = nil, sealMaxAge: String? = nil,
    keysJson: String? = nil
) throws -> Policy {
    try governorPolicy(
        "toolPolicy",
        [
            ("owner", .string(ownerDid)), ("target", .string(target)), ("tools", Limits.map(tools)),
            ("vitals", Limits.list(vitals)), ("sealMaxAge", Limits.string(sealMaxAge)),
            ("keys", try keysJson.map { try JsonReader.read($0) }),
        ])
}

/// The resource a credential for this content names. Set `isJson` when
/// `text` is the JSON of an object or a list.
public func inputResource(_ text: String, isJson: Bool = false) throws -> String {
    try Limits.text(governorInput("hash", [("content", try content(text, isJson: isJson))])["resource"])
}

private func signedInput(
    _ kind: String, _ signer: RecordSigner, _ members: [(String, Json?)], now: Date?, postQuantum: Bool
) throws -> String {
    let step = try governorInput(kind, members + [("did", .string(signer.did)), ("now", try Limits.time(now))])
    return try Limits.attach(signer, step, postQuantum: postQuantum).text
}

/// The owner's credential for a request.
/// Both signatures, Ed25519 and ML-DSA (new in 5.1.0). `postQuantum: false`
/// signs with the Ed25519 key alone.
public func signOwnerRequest(
    _ owner: RecordSigner, content text: String, isJson: Bool = false, governorDid: String,
    validSeconds: Int = 300, now: Date? = nil, postQuantum: Bool = true
) throws -> String {
    try signedInput(
        "ownerRequest", owner,
        [
            ("content", try content(text, isJson: isJson)), ("governor", .string(governorDid)),
            ("validSeconds", Limits.number(validSeconds)),
        ], now: now, postQuantum: postQuantum)
}

/// The owner's grant that lets a peer speak to the governor in these scopes.
/// Both signatures, Ed25519 and ML-DSA (new in 5.1.0). `postQuantum: false`
/// signs with the Ed25519 key alone.
public func peerGrant(
    _ owner: RecordSigner, peerDid: String, scopes: [String], governorDid: String, validSeconds: Int,
    now: Date? = nil, postQuantum: Bool = true
) throws -> String {
    try signedInput(
        "peerGrant", owner,
        [
            ("peer", .string(peerDid)), ("scopes", Limits.list(scopes)), ("governor", .string(governorDid)),
            ("validSeconds", Limits.number(validSeconds)),
        ], now: now, postQuantum: postQuantum)
}

/// A peer's credential for one message, under its grant, saying what it read.
/// `anchors` is a JSON list.
/// Both signatures, Ed25519 and ML-DSA (new in 5.1.0). `postQuantum: false`
/// signs with the Ed25519 key alone.
public func signPeerMessage(
    _ peer: RecordSigner, content text: String, isJson: Bool = false, scope: String, governorDid: String,
    anchors: String, grant: String? = nil, validSeconds: Int = 300, now: Date? = nil, postQuantum: Bool = true
) throws -> String {
    try signedInput(
        "peerMessage", peer,
        [
            ("content", try content(text, isJson: isJson)), ("scope", .string(scope)),
            ("governor", .string(governorDid)), ("anchors", try JsonReader.read(anchors)),
            ("grant", Limits.string(grant)), ("validSeconds", Limits.number(validSeconds)),
        ], now: now, postQuantum: postQuantum)
}

// MARK: - Input levels

/// One part of a request and its level: 2 is the owner's word, 1 is vouched
/// data, 0 is anything else.
public struct Span: Sendable, Equatable {
    public let role: String
    public let source: String
    public let sha256: String
    public let size: Int
    public let level: Int
    public let reason: String
    public let exclusion: String?
    public let issuer: String?
    public let credentialId: String?
    public let scope: String?
    /// The text, or the JSON of an object or a list.
    public let content: String?

    init(_ json: Json) throws {
        role = try Limits.text(json["role"])
        source = try Limits.text(json["source"])
        sha256 = try Limits.text(json["sha256"])
        size = try Limits.int(json["size"])
        level = try Limits.int(json["level"])
        reason = try Limits.text(json["reason"])
        exclusion = json["exclusion"]?.string
        issuer = json["issuer"]?.string
        credentialId = json["credentialId"]?.string
        scope = json["scope"]?.string
        content = json["content"].flatMap { $0.isNull ? nil : $0.string ?? $0.text }
    }
}

/// The level of every part of one request.
public struct LevelAssignment: Sendable, Equatable {
    /// The whole assignment as JSON, for ``compileTask(_:assignment:standing:workerDid:target:validSeconds:workerEpoch:now:compiler:)``.
    public let json: String
    public let spans: [Span]
    public let ownerMode: String
    public let ownerSigned: Bool
    /// Why the request is refused. Empty when it is not.
    public let denied: [String]

    init(_ answer: Json) throws {
        json = answer.text
        guard case .array(let items)? = answer["spans"] else { throw Limits.noStep }
        spans = try items.map(Span.init)
        ownerMode = try Limits.text(answer["ownerMode"])
        ownerSigned = try Limits.flag(answer["ownerSigned"])
        denied = try Limits.texts(answer["denied"])
    }

    public func atLevel(_ level: Int) -> [Span] { spans.filter { $0.level == level } }
}

/// Says the level of every part of a request.
public struct InputLevels {
    private let gate: Guard
    private let ownerDid: String
    private let workerDid: String?
    private let ownerMode: String?
    private let level1BudgetBytes: Int?

    /// - Parameters:
    ///   - gate: a guard built from ``inputPolicy(ownerDid:governorDid:maxLifetime:)``.
    ///   - workerDid: the governed agent: whatever it signs is level 0.
    ///   - ownerMode: `strict` (the default) refuses an unsigned owner request.
    ///     `compatible` accepts it and records that it was unsigned.
    ///   - level1BudgetBytes: the most bytes of vouched data one request may carry.
    public init(
        _ gate: Guard, ownerDid: String, workerDid: String? = nil, ownerMode: String? = nil,
        level1BudgetBytes: Int? = nil
    ) {
        self.gate = gate
        self.ownerDid = ownerDid
        self.workerDid = workerDid
        self.ownerMode = ownerMode
        self.level1BudgetBytes = level1BudgetBytes
    }

    /// The assignment of `request`, the JSON of `{"owner_policy",
    /// "owner_signature"?, "peer_inputs"?, "untrusted_inputs"?, "worker_outputs"?}`.
    public func assign(_ request: String) throws -> LevelAssignment {
        let ask: [(String, Json?)] = [
            ("request", try JsonReader.read(request)), ("owner", .string(ownerDid)),
            ("worker", Limits.string(workerDid)), ("ownerMode", Limits.string(ownerMode)),
            ("level1BudgetBytes", Limits.number(level1BudgetBytes)),
        ]
        var results: [Json] = []
        // Each round judges one more part, so this is far past any request.
        for _ in 0..<100_000 {
            let asked = ask + [("results", .array(results))]
            let step = try Limits.rule("governor.levels", asked)
            switch step["next"]?.string {
            case "done": return try LevelAssignment(try Limits.need(step["assignment"]))
            case "check": results.append(try checked(asked, step))
            default: throw Limits.noStep
            }
        }
        throw Limits.noStep
    }

    /// One envelope, through the guard. The level is judged after every guard
    /// check and before the credential is marked used.
    private func checked(_ asked: [(String, Json?)], _ step: Json) throws -> Json {
        let call = Call(try Limits.text(step["action"]), try Limits.text(step["resource"]))
        let credential = try Limits.need(step["credential"])
        let decision = gate.check(credential.string ?? credential.text, call) { first in
            let passport = try first.passport.map(JsonReader.read) ?? .null
            let judged = try Limits.rule(
                "governor.levels", asked + [("judge", .object([Json.Member("passport", passport)]))])
            if case .bool(true)? = judged["allowed"] { return nil }
            return try Decision.refused(
                .object([
                    Json.Member("allowed", .bool(false)), Json.Member("reason", .string("not a trusted input")),
                    Json.Member("detail", .text(judged["reason"]?.string)),
                ]), issuer: first.issuer, passport: first.passport)
        }
        return .object([
            Json.Member("allowed", .bool(decision.allowed)), Json.Member("reason", .text(decision.reason)),
            Json.Member("detail", .text(decision.detail)), Json.Member("issuer", .text(decision.issuer)),
            Json.Member("passport", try decision.passport.map(JsonReader.read) ?? .null),
        ])
    }
}

// MARK: - Compiling a task

/// A compiled task: the grant chain for each tool, where each argument came
/// from, and the hash of the policy.
public struct TaskPlan: Sendable, Equatable {
    /// Tool name to the JSON of its grant chain.
    public let grants: [String: String]
    /// JSON.
    public let sources: String
    public let policyHash: String
    public let validSeconds: Int
}

/// Your policy compiler: from the owner's parts and the vouched parts, the
/// JSON of `{tool: rules}`.
public typealias PolicyCompiler = (_ owner: [Span], _ vouched: [Span]) throws -> String

/// Run `compiler` on a request's levels, check where its pinned values came
/// from, and sign a grant for each tool. `standing` is the JSON of the grant or
/// chain the governor holds. Each grant carries both signatures.
public func compileTask(
    _ governor: RecordSigner, assignment: LevelAssignment, standing: String, workerDid: String, target: String,
    validSeconds: Int? = nil, workerEpoch: Int? = nil, now: Date? = nil, compiler: PolicyCompiler
) throws -> TaskPlan {
    try compileTask(
        governor, assignment: assignment, standing: standing, workerDid: workerDid, target: target,
        validSeconds: validSeconds, workerEpoch: workerEpoch, now: now, postQuantum: true, compiler: compiler)
}

/// The same, choosing the signatures of the grants (new in 5.1.0).
/// `postQuantum: false` signs with the Ed25519 key alone.
public func compileTask(
    _ governor: RecordSigner, assignment: LevelAssignment, standing: String, workerDid: String, target: String,
    validSeconds: Int? = nil, workerEpoch: Int? = nil, now: Date? = nil, postQuantum: Bool,
    compiler: PolicyCompiler
) throws -> TaskPlan {
    guard assignment.denied.isEmpty else { throw LimitRefused(reasons: assignment.denied) }
    let tools = try JsonReader.read(try compiler(assignment.atLevel(2), assignment.atLevel(1)))
    let parent = try JsonReader.read(standing)
    let out = try Limits.rule(
        "governor.compile",
        [
            ("tools", tools), ("assignment", try JsonReader.read(assignment.json)), ("standing", .string(standing)),
            ("governor", .string(governor.did)), ("worker", .string(workerDid)), ("target", .string(target)),
            ("validSeconds", Limits.number(validSeconds)), ("workerEpoch", Limits.number(workerEpoch)),
            ("now", try Limits.time(now)),
        ])
    var grants: [String: String] = [:]
    guard let unsigned = out["grants"]?.members else { throw Limits.noStep }
    for member in unsigned {
        let grant = try Limits.attach(governor, member.value, postQuantum: postQuantum)
        let request = Json.object([
            Json.Member("fn", .string("grantChain")), Json.Member("parent", parent), Json.Member("grant", grant),
        ])
        let chain = try JsonReader.read(grantChainRules(requestJson: request.text))
        if let problem = chain["error"]?.string { throw VouchError.Core(message: problem) }
        grants[member.name] = try Limits.need(chain["ok"]).text
    }
    return TaskPlan(
        grants: grants, sources: try Limits.need(out["sources"]).text, policyHash: try Limits.text(out["policyHash"]),
        validSeconds: try Limits.int(out["validSeconds"]))
}

// MARK: - The worker's side

/// A signed call and its Reasoned Action Proof.
public struct GovernedCall: Sendable, Equatable {
    public let credential: String
    public let reasonedAction: String
}

/// Deposits the reason and gives back the receipt's JSON. It is given the
/// agent's DID and the digest of the reason.
public typealias Escrow = (_ agentDid: String, _ committedDigest: String) throws -> String

/// The worker signs one call under `grant`, the chain issued for `tool`
/// (``TaskPlan/grants``). `arguments` is the JSON of an object, and `anchors`
/// (a JSON list) say why. A critical tool needs `escrow`. Both records carry
/// both signatures; `postQuantum: false` signs with the Ed25519 key alone.
public func signGovernedCall(
    _ worker: RecordSigner, grant: String, tool: String, arguments: String, target: String, anchors: String,
    escrow: Escrow? = nil, validSeconds: Int? = nil, now: Date? = nil, postQuantum: Bool = true
) throws -> GovernedCall {
    var request: [(String, Json?)] = [
        ("grant", .string(grant)), ("tool", .string(tool)), ("arguments", .string(arguments)),
        ("target", .string(target)), ("anchors", try JsonReader.read(anchors)), ("did", .string(worker.did)),
        ("now", try Limits.time(now)), ("validSeconds", Limits.number(validSeconds)),
        ("sealed", escrow == nil ? nil : .bool(true)),
    ]
    _ = try Limits.secondKey(worker, postQuantum: postQuantum)  // refused before anything is deposited
    var step = try Limits.rule("governor.prepareCall", request)
    if step["next"]?.string == "seal" {
        guard let escrow = escrow else { throw Limits.noStep }
        let receipt = try escrow(try Limits.text(step["agentDid"]), try Limits.text(step["committedDigest"]))
        request += [("escrowReceipt", .string(receipt)), ("signNow", try Limits.time(now))]
        step = try Limits.rule("governor.prepareCall", request)
    }
    return GovernedCall(
        credential: try Limits.attach(worker, step, postQuantum: postQuantum).text,
        reasonedAction: try Limits.attach(worker, try Limits.need(step["reasonedAction"]), postQuantum: postQuantum)
            .text)
}

// MARK: - The check at the tool

/// The check at the tool, for calls made under task grants.
public struct TaskGrantGuard {
    private let gate: Guard
    private let governorDid: String
    private let maxTaskSeconds: Int?
    private let amounts: [String: String]
    private let epochOf: ((String) -> Int?)?

    /// - Parameters:
    ///   - gate: the tool's guard, usually built from
    ///     ``toolPolicy(ownerDid:target:tools:vitals:sealMaxAge:)``.
    ///   - maxTaskSeconds: the longest task grant accepted.
    ///   - amounts: which argument of a tool is the amount it spends, whatever
    ///     the task grant says.
    ///   - epochs: the worker epochs the governor publishes. A call is then
    ///     refused unless its grant holds exactly the worker's current epoch.
    public init(
        _ gate: Guard, governorDid: String, maxTaskSeconds: Int? = nil, amounts: [String: String] = [:],
        epochs: AuthorityEpochs? = nil
    ) {
        self.init(
            gate, governorDid: governorDid, maxTaskSeconds: maxTaskSeconds, amounts: amounts,
            epochOf: epochs.map { kept in { kept.epoch($0) } })
    }

    init(
        _ gate: Guard, governorDid: String, maxTaskSeconds: Int?, amounts: [String: String],
        epochOf: ((String) -> Int?)?
    ) {
        self.gate = gate
        self.governorDid = governorDid
        self.maxTaskSeconds = maxTaskSeconds
        self.amounts = amounts
        self.epochOf = epochOf
    }

    /// Decide one call. `arguments` is the JSON of the tool's arguments alone.
    /// Run the tool with the arguments of the decision. A call refused here uses
    /// none of the grant's calls, and one refused before the guard marks its
    /// credential used can be sent again.
    public func check(_ credential: String?, tool: String, arguments: String, livePass: String? = nil) -> Decision {
        let call: [(String, Json?)] = [("tool", .string(tool)), ("arguments", .string(arguments))]
        let first: Json
        do {
            first = try Limits.rule("governor.task", call)
        } catch {
            return gate.refuse(Call(tool, "")) { throw error }
        }
        guard first["next"]?.string == "call", let resource = first["resource"]?.string else {
            return gate.refuse(Call(tool, "")) { try Decision.refused(try Limits.need(first["answer"]), issuer: nil) }
        }
        // The grant's rule is asked in the guard's last check, and one of its
        // calls is taken in the guard's take, after the credential is marked
        // used and checked again: a call refused at any step takes no call.
        var counting: Json?
        var taken = false
        let decision = gate.check(
            // A task grant counts for who signed it, so the guard checks the governor with a
            // key it knows, wherever in the chain it stands.
            credential, Call(tool, resource, livePass: livePass, callersByName: [governorDid]),
            last: { pending in
                switch try self.refusal(credential, call) {
                case .refused(let answer): return try Decision.refused(answer, issuer: pending.issuer)
                case .count(let step):
                    counting = step
                    return nil
                }
            },
            take: { allowed in
                guard let step = counting else { return try unavailable(issuer: allowed.issuer) }
                let refused = try count(step)
                taken = refused == nil
                return try refused.map {
                    try Decision.refused($0, issuer: allowed.issuer, passport: allowed.passport)
                }
            })
        if decision.allowed && !taken {
            // Never a yes that did not take one of the grant's calls.
            do {
                return try unavailable(issuer: decision.issuer)
            } catch {
                return gate.refuse(Call(tool, resource)) { throw error }
            }
        }
        return decision.with(arguments: arguments)
    }

    private func unavailable(issuer: String?) throws -> Decision {
        try Decision.refused(
            .object([
                Json.Member("allowed", .bool(false)), Json.Member("reason", .string(GuardReason.didNotVerify)),
                Json.Member("detail", .string("replay store unavailable")),
                Json.Member("note", .string("the core gave no answer")),
            ]), issuer: issuer)
    }

    private enum Said {
        case refused(Json)
        case count(Json)
    }

    /// What the task grant says of a call the guard would allow: the core's
    /// refusal, or its counting step when it may run. The step is counted later,
    /// in the guard's take.
    private func refusal(_ credential: String?, _ call: [(String, Json?)]) throws -> Said {
        var request =
            call + [
                ("credential", Limits.string(credential)), ("governor", .string(governorDid)),
                ("now", try Limits.time(try gate.clockTime())),
                ("clockSkewSeconds", Limits.number(gate.clockSkewText.flatMap(Policy.seconds).map(Int.init))),
                ("maxTaskSeconds", Limits.number(maxTaskSeconds)), ("amounts", Limits.map(amounts)),
            ]
        var known: [Json.Member] = []
        if epochOf != nil { request.append(("epochs", .object(known))) }
        var step = try Limits.rule("governor.task", request)
        if step["next"]?.string == "epochs", let epochOf = epochOf {
            for did in try Limits.texts(step["dids"]) {
                known.append(Json.Member(did, epochOf(did).map { .number(String($0)) } ?? .null))
            }
            request[request.count - 1] = ("epochs", .object(known))
            step = try Limits.rule("governor.task", request)
        }
        switch step["next"]?.string {
        case "done": return .refused(try Limits.need(step["answer"]))
        case "mark": return .count(step)
        default: throw Limits.noStep
        }
    }

    private enum Marked { case first, used, ended, failed }

    private func mark(_ slot: Json?) -> Marked {
        guard let key = slot?["key"]?.string, !key.isEmpty, let until = try? Limits.double(slot?["expiresAt"]),
            let now = try? gate.clockTime()
        else { return .failed }
        guard now.timeIntervalSince1970 <= until else { return .ended }
        do {
            let first = try gate.replayMarks.checkAndMark(
                key: key, expiresAt: Date(timeIntervalSince1970: until), now: now)
            return first ? .first : .used
        } catch {
            return .failed
        }
    }

    /// Note the credential, then use one of the grant's calls.
    private func count(_ step: Json) throws -> Json? {
        func then(_ name: String) throws -> Json { try Limits.need(step[name]) }
        guard let ends = step["endsAt"]?.string.flatMap(Limits.date) else { return try then("ifFailed") }
        func ended() -> Bool {
            guard let now = try? gate.clockTime() else { return true }
            return now > ends
        }
        if ended() { return try then("ifEnded") }
        switch mark(step["counted"]) {
        case .first: break
        case .used: return try then("ifReplayed")
        case .ended: return try then("ifEnded")
        case .failed: return try then("ifFailed")
        }
        guard case .array(let slots)? = step["slots"] else { return try then("ifFailed") }
        for slot in slots {
            switch mark(slot) {
            case .first: return ended() ? try then("ifEnded") : nil
            case .used: continue
            case .ended: return try then("ifEnded")
            case .failed: return try then("ifFailed")
            }
        }
        return try then("ifUsedUp")
    }
}

// MARK: - The worker's epoch

/// Delivers a signed state to every tool, and gives the epoch each one holds,
/// or nil when the tools do not say.
public typealias PublishEpoch = (_ state: String) throws -> [Int]?

/// A publish function for tools this program can call. Every tool gets the
/// state, even when an earlier one did not take it. `vitals` gets it after them.
public func publishTo(
    _ tools: [AuthorityEpochs], vitals: ((String) throws -> Void)? = nil
) throws -> PublishEpoch {
    guard !tools.isEmpty else { throw VouchError.Core(message: "publishTo needs at least one tool") }
    return { state in
        var held: [Int] = []
        var failure: Error?
        for tool in tools {
            do { held.append(try tool.publish(state)) } catch { failure = failure ?? error }
        }
        do { try vitals?(state) } catch { failure = failure ?? error }
        if let failure = failure { throw failure }
        return held
    }
}

/// The governor's side of each worker's epoch: stored, published to every tool,
/// and only then used. A cancel succeeds only when the tools confirm the new
/// epoch. Give it a store that outlives the program, so a restart carries on.
public final class IssuingEpochs: @unchecked Sendable {
    /// Cancels that could not be stored, for every object in this program: by
    /// governor and worker, the number of the latest one.
    private static var unstored: [[[UInt8]]: Int] = [:]
    private static var cancels = 0
    private static let shared = NSLock()

    private let governor: RecordSigner
    private let publish: PublishEpoch
    private let store: LimitStore
    private let validSeconds: Int?
    private let postQuantum: Bool
    private let lock = NSLock()
    private var started = Set<[UInt8]>()
    /// For each worker, the highest epoch the tools answered this object.
    private var seen: [[UInt8]: Int] = [:]

    /// - Parameters:
    ///   - publish: see ``publishTo(_:vitals:)``.
    ///   - validSeconds: how long each published state lasts, 300 when nil.
    ///   - postQuantum: each state carries both signatures, Ed25519 and ML-DSA
    ///     (new in 5.1.0). False signs with the Ed25519 key alone.
    public init(
        _ governor: RecordSigner, publish: @escaping PublishEpoch, validSeconds: Int? = nil, store: LimitStore? = nil,
        postQuantum: Bool = true
    ) {
        self.postQuantum = postQuantum
        self.governor = governor
        self.publish = publish
        self.validSeconds = validSeconds
        self.store = store ?? MemoryLimitStore.shared
    }

    private static func locked<T>(_ lock: NSLock, _ work: () -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return work()
    }

    private static func nextCancel() -> Int {
        locked(shared) {
            cancels += 1
            return cancels
        }
    }

    /// The key of a worker's mark: the bytes of the governor and the worker.
    private func mark(_ worker: String) -> [[UInt8]] { [Array(governor.did.utf8), Array(worker.utf8)] }

    private func unsure(_ worker: String) -> Bool {
        IssuingEpochs.locked(IssuingEpochs.shared) { IssuingEpochs.unstored[mark(worker)] != nil }
    }

    /// Take away the mark of a cancel that failed before `number` was taken.
    private func through(_ worker: String, _ number: Int) {
        IssuingEpochs.locked(IssuingEpochs.shared) {
            let key = mark(worker)
            if let mark = IssuingEpochs.unstored[key], mark < number { IssuingEpochs.unstored[key] = nil }
        }
    }

    private func wasStarted(_ worker: String) {
        IssuingEpochs.locked(lock) { _ = started.insert(Array(worker.utf8)) }
    }

    /// Publish the worker's epoch and give the one to issue under. A second
    /// start of one worker is refused: raise its epoch with ``cancel(_:)``.
    @discardableResult
    public func start(_ workerDid: String) throws -> Int {
        if IssuingEpochs.locked(lock, { started.contains(Array(workerDid.utf8)) }) {
            throw VouchError.Core(message: "this worker was already started; raise its epoch with cancel")
        }
        let wasUnsure = unsure(workerDid)
        if wasUnsure {
            // Finish the cancel that was not stored, so the epoch it was meant
            // to end is never published as open again.
            do {
                let epoch = try cancel(workerDid)
                wasStarted(workerDid)
                return epoch
            } catch let refused as LimitRefused where refused.reasons.contains("worker_unknown") {}
        }
        let number = IssuingEpochs.nextCancel()
        let epoch = try epochOf(try drive("start", workerDid, unsure: wasUnsure))
        if wasUnsure { through(workerDid, number) }
        wasStarted(workerDid)
        return epoch
    }

    /// End the worker's tasks, and give its new epoch once every tool has it.
    /// Throws when that is not confirmed.
    @discardableResult
    public func cancel(_ workerDid: String) throws -> Int {
        let number = IssuingEpochs.nextCancel()
        let answer = Result { try drive("cancel", workerDid, unsure: unsure(workerDid)) }
        var stored = false
        if case .success(let value) = answer {
            if case .bool(true)? = value["unstored"] {} else { stored = true }
        }
        if !stored {
            IssuingEpochs.locked(IssuingEpochs.shared) {
                let key = mark(workerDid)
                IssuingEpochs.unstored[key] = max(IssuingEpochs.unstored[key] ?? 0, number)
            }
        }
        let epoch = try epochOf(try answer.get())
        through(workerDid, number)
        return epoch
    }

    /// The epoch to issue this worker's grants under. Throws when it has none:
    /// never started, or its newest state is not yet everywhere.
    public func epoch(_ workerDid: String) throws -> Int {
        try epochOf(try drive("read", workerDid, unsure: unsure(workerDid)))
    }

    private func epochOf(_ answer: Json) throws -> Int {
        try Limits.mustAllow(answer)
        return try Limits.int(answer["numbers"]?["epoch"])
    }

    /// The loop of `governor.epoch`.
    private func drive(_ op: String, _ worker: String, unsure: Bool) throws -> Json {
        var state: Json?
        var published: Json?
        var stored: Json?
        var swaps = 0
        // The rule bounds its own rounds; this is far past them.
        for _ in 0..<200 {
            let high = IssuingEpochs.locked(lock) { seen[Array(worker.utf8)] }
            let step = try Limits.rule(
                "governor.epoch",
                [
                    ("op", .string(op)), ("governor", .string(governor.did)), ("worker", .string(worker)),
                    ("cancelUnsure", .bool(unsure)), ("validSeconds", Limits.number(validSeconds)),
                    ("now", try Limits.time(nil)), ("seen", Limits.number(high)), ("state", state),
                    ("published", published), ("stored", stored),
                ])
            if let heard = step["heard"], !heard.isNull {
                // The rule took the tools' answer: remember the highest epoch.
                let epoch = try Limits.int(heard)
                guard epoch >= 0 else { throw Limits.noStep }
                IssuingEpochs.locked(lock) {
                    let key = Array(worker.utf8)
                    seen[key] = max(seen[key] ?? 0, epoch)
                }
            }
            switch step["next"]?.string {
            case "done":
                return try Limits.need(step["answer"])
            case "read" where stored == nil:
                guard let found = Limits.read(store, step["key"]) else { return try Limits.need(step["ifFailed"]) }
                stored = found
            case "publish":
                published = told(try Limits.attach(governor, step, postQuantum: postQuantum).text)
                state = try Limits.need(step["state"])
                stored = nil
            case "swap":
                stored = nil
                switch Limits.swap(store, step) {
                case nil:
                    return try Limits.need(step["ifFailed"])
                case false?:
                    swaps += 1
                    if swaps >= 20 { return try Limits.need(step["ifBusy"]) }
                case true?:
                    guard let next = step["then"], !next.isNull else { return try Limits.need(step["ifSwapped"]) }
                    state = next
                    published = nil
                }
            default:
                throw Limits.noStep
            }
        }
        throw Limits.noStep
    }

    /// Publish a state. The rule checks what the tools answered and says which
    /// epoch to remember (`heard`).
    private func told(_ state: String) -> Json {
        do {
            let answers = try publish(state) ?? []
            let list: Json = answers.isEmpty ? .null : .array(answers.map { .number(String($0)) })
            return .object([Json.Member("told", list)])
        } catch {
            return .object([Json.Member("failed", .bool(true))])
        }
    }
}

// MARK: - The decision record

/// The unsigned record of one decision, as JSON. `verdict` is `allow` or
/// `deny`; an allow needs the grants of the plan.
public func buildDecisionRecord(
    assignment: LevelAssignment, requestId: String, governorDid: String, verdict: String,
    reasons: [String]? = nil, tools: String? = nil, argumentSources: String? = nil,
    grants: [String: String]? = nil, weightsDigest: String? = nil, configHash: String? = nil,
    checks: String? = nil, timestamp: String? = nil, now: Date? = nil
) throws -> String {
    let chains: Json? = try grants.map { all in
        .object(try all.sorted { $0.key < $1.key }.map { Json.Member($0.key, try JsonReader.read($0.value)) })
    }
    let answer = try Limits.rule(
        "governor.record",
        [
            ("assignment", try JsonReader.read(assignment.json)), ("requestId", .string(requestId)),
            ("governor", .string(governorDid)), ("verdict", .string(verdict)), ("reasons", Limits.list(reasons)),
            ("tools", try Limits.parse(tools)), ("argumentSources", try Limits.parse(argumentSources)),
            ("grants", chains), ("weightsDigest", Limits.string(weightsDigest)),
            ("configHash", Limits.string(configHash)), ("checks", try Limits.parse(checks)),
            ("timestamp", Limits.string(timestamp)), ("now", try timestamp == nil ? Limits.time(now) : nil),
        ])
    return try Limits.need(answer["record"]).text
}

/// The record with the governor's proofs.
/// Both signatures, Ed25519 and ML-DSA (new in 5.1.0). `postQuantum: false`
/// signs with the Ed25519 key alone.
public func signDecisionRecord(
    _ record: String, governor: RecordSigner, postQuantum: Bool = true
) throws -> String {
    let document = try JsonReader.read(record)
    guard document["proof"] == nil else { throw VouchError.Core(message: "the record is signed already") }
    guard document["governor"]?.string == governor.did else {
        throw VouchError.Core(message: "the signer is not the record's governor")
    }
    return try Limits.signed(governor, document, now: nil, postQuantum: postQuantum).text
}

/// Whether a record is well formed and holds the governor's own proof, and why
/// not. The key is `publicKey`, or the one a did:key governor names.
/// Both signatures are checked (new in 5.1.0): give `mldsaPublicKey`, the
/// signer's ML-DSA key as a "u" Multikey. `requirePostQuantum: false` reads a
/// record of 5.0.0 or older, which has one signature.
public func verifyDecisionRecord(
    _ record: String, governorDid: String, publicKey: String? = nil, mldsaPublicKey: String? = nil, requirePostQuantum: Bool = true
) throws -> (ok: Bool, reason: String?) {
    let answer = try Limits.rule(
        "governor.verifyRecord",
        [
            ("record", .string(record)), ("governor", .string(governorDid)), ("publicKey", Limits.string(publicKey)),
            ("mldsaPublicKey", Limits.string(mldsaPublicKey)), ("requirePostQuantum", .bool(requirePostQuantum)),
        ])
    return (try Limits.flag(answer["ok"]), answer["reason"]?.string)
}
