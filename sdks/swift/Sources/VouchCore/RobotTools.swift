// The guard for a robot's tools (Gemini Robotics-ER 2 function calls).
//
// Gemini Robotics-ER 2 plans a task and asks for robot tools with function
// calls. RobotTools sits between that call and the hardware. It checks each
// call in the Vouch Protocol core (no emergency stop, a fresh heartbeat, a
// grant that covers the tool and still holds, the point inside the signed work
// area, force and speed inside the signed limits, the call rate, a person's
// signed approval when the tool needs one) and runs the tool only when every
// check passes. A refused call never reaches the hardware: the model gets the
// refusal in plain words, so it can plan another step. Every decision goes into
// a hash-chained audit trail.
//
// Every grant, signed call, approval and hand-over carries two proofs, Ed25519
// and ML-DSA-44, and both must hold, so each trusted DID is pinned with both
// public keys (``KeyPin``). `postQuantum: false` is the opt-out, and it is
// logged. An emergency stop counts with its Ed25519 proof alone.
//
// Every JSON value here is JSON text, so no number changes on the way. A
// signer's keys are raw bytes (`Data`, and ``MlDsaKeyPair`` for ML-DSA).
//
// Vouch Protocol is the permission and record layer. It is not collision
// avoidance and not a safety-rated controller: keep the robot's own emergency
// stop, limits and safety controller in place.

import Foundation

/// The keys pinned for one DID, as a policy's `trust.keys` has them.
public struct KeyPin: Sendable, Equatable {
    /// The Ed25519 public key: a Multikey, or the 32 bytes in base64 or base64url.
    public var ed25519: String
    /// The ML-DSA public key as a Multikey ("u..."), from
    /// ``Multikey/encodeMldsaPublic(_:)``. nil pins the Ed25519 key alone,
    /// which counts for a signature only with `postQuantum: false` (an
    /// emergency stop needs no more).
    public var mldsa: String?

    public init(ed25519: String, mldsa: String? = nil) {
        self.ed25519 = ed25519
        self.mldsa = mldsa
    }
}

/// What a tool function gets: the arguments it runs with (read and checked,
/// defaults filled in), the function call id and, for a hand-off tool, the
/// signed order to hand the robot's own controller with the instruction (see
/// ``VouchRobotics/checkMotorCommand(order:robotDid:trust:command:statusLists:)``).
public struct RobotCall: Sendable {
    /// The arguments, a JSON object.
    public let arguments: String
    /// The function call id.
    public let callId: String
    /// The signed order (JSON) of a hand-off tool, nil for any other tool.
    public let order: String?
}

/// One robot tool: how its arguments map to the physical checks, and the
/// function that drives the hardware.
///
/// `spec` is the JSON object {"name", "parameters": {name: "number" |
/// "integer" | "boolean" | "string" | anything else for plain JSON},
/// "defaults"?: {name: value}, "robotTool"?: {"position"?: [x, y, z names],
/// "force"?, "speed"?, "zone"?, "needsApproval"?, "imagePoints"?,
/// "instruction"?}}. A force or speed is an argument name, a fixed number, or a
/// list of argument names whose vector size is checked. Left out, x, y, z,
/// force_n, speed_mps and zone are read by name.
///
/// `run` gives the tool's result as text, and it goes back to the model as that
/// string. When it throws, the call failed.
public struct RobotTool {
    public var spec: String
    public var run: (RobotCall) throws -> String

    public init(spec: String, run: @escaping (RobotCall) throws -> String) {
        self.spec = spec
        self.run = run
    }
}

/// Where a tool's image points are in the world: the point [x, y, z] in
/// meters, and the force and speed the move needs, when the resolver knows them.
public struct RobotWorld: Sendable {
    public var point: [Double]
    public var forceN: Double?
    public var speedMps: Double?

    public init(point: [Double], forceN: Double? = nil, speedMps: Double? = nil) {
        self.point = point
        self.forceN = forceN
        self.speedMps = speedMps
    }
}

/// One call waiting for a person's approval. The person signs a physical-action
/// approval for `actionId` and `robotDid`
/// (``VouchRobotics/buildActionApproval(approverSeed:paramsJson:)``), and the
/// approve function returns it.
public struct RobotApprovalRequest: Sendable {
    public let tool: String
    /// The arguments it would run with, a JSON object.
    public let arguments: String
    /// What the approval must name: it holds for this one call only.
    public let actionId: String
    public let robotDid: String
    public let callId: String
    /// When the wait ends.
    public let expires: String
    /// The place in meters the image points were turned into (JSON), or nil.
    public let world: String?
}

/// What a guard can also be given. Every function the guard calls may throw: a
/// failure counts against the call.
public struct RobotToolsOptions {
    /// The robot's position [x, y, z] in meters, for a tool with no point.
    public var `where`: (() throws -> [Double])?
    /// Whether a person is near. nil counts as near.
    public var nearHumans: (() throws -> Bool?)?
    /// The zone the robot is in.
    public var zone: (() throws -> String?)?
    /// Turns a tool's image points (the tool's name and its arguments as a JSON
    /// object) into meters. nil is no real place.
    public var resolve: ((String, String) throws -> RobotWorld?)?
    /// Asks a person and returns the signed approvals as JSON (one, or a list),
    /// or nil.
    public var approve: ((RobotApprovalRequest) throws -> String?)?
    /// The DIDs of the people who may approve, each mapped to its pinned keys.
    public var approvers: [String: KeyPin]?
    /// How many of them must approve (1 when not given).
    public var threshold: Int?
    /// How long to wait for a person, in seconds (60 when not given, at most
    /// 300: how long the robot's signed call holds).
    public var approvalTimeout: TimeInterval?
    /// The emergency stops seen so far, a JSON list.
    public var stops: (() throws -> String)?
    /// The DIDs that may stop this robot, each mapped to its pinned keys. A
    /// stop counts with its Ed25519 proof alone.
    public var stopAuthorities: [String: KeyPin]?
    /// The fleets this robot answers to.
    public var fleet: [String]?
    /// Fetches a signed status list (JSON) by its URL, or nil.
    public var statusLists: ((String) throws -> String?)?
    /// The robot's latest signed heartbeat (JSON), or nil.
    public var heartbeat: (() throws -> String?)?
    /// The DIDs of robots that may message this one, each mapped to its pinned keys.
    public var peers: [String: KeyPin]?
    /// Keeps the messages already read (in memory when not given).
    public var peerReplayStore: ReplayStore?
    /// How long the same call, sent again, is not run again, in seconds.
    public var repeatWindow: TimeInterval?
    /// The time now (the system clock when not given).
    public var clock: (() -> Date)?
    /// Gets each line of the audit trail (without the newline) as it is written,
    /// before the line is kept and before the tool runs (to keep the trail in a
    /// file or send it away). When it throws, the line is not kept: an allowed
    /// call is refused and the robot does not move, and a peer message is
    /// refused. Refusals still stand. It is called while the guard holds its
    /// lock, so it must not call back into the guard.
    public var onRecord: ((String) throws -> Void)?
    /// The robot's ML-DSA-44 key pair (``Vouch/generateMldsa(level:)`` makes
    /// one). The robot signs its calls and hand-overs with it beside its
    /// Ed25519 seed. Needed unless `postQuantum` is false.
    public var mldsaKeys: MlDsaKeyPair?
    /// Both proofs, Ed25519 and ML-DSA. false is the opt-out, and it is
    /// logged: the robot signs with its Ed25519 key alone, and a signer pinned
    /// by its Ed25519 key alone is accepted. A pinned ML-DSA key still needs
    /// its proof.
    public var postQuantum: Bool = true

    public init() {}
}

// MARK: - JSON for the core

private typealias Member = Json.Member

private func robotRules(_ request: Json) throws -> Json {
    try JsonReader.read(VouchCore.robotToolsRules(requestJson: request.text))
}

/// A robot tools rule that signs. The request `members` gets the member `who`,
/// `{"did": did, "seed": <seed in standard base64>}` and, with `mldsaKeys`,
/// `mldsaSecretKey` and `mldsaPublicKey` in standard base64. Swift strings
/// cannot be wiped, so the request text that carries the secrets stays in
/// memory until it is freed. Their own bytes (`Data`) are wiped by their owner.
private func signedRobotRules(_ members: [Member], who: String, did: String, seed: Data,
                              mldsaKeys: MlDsaKeyPair? = nil) throws -> Json {
    var person = [Member("did", .string(did)), Member("seed", .string(seed.base64EncodedString()))]
    if let mldsaKeys {
        person.append(Member("mldsaSecretKey", .string(mldsaKeys.secretKey.base64EncodedString())))
        person.append(Member("mldsaPublicKey", .string(mldsaKeys.publicKey.base64EncodedString())))
    }
    return try robotRules(.object([Member(who, .object(person))] + members.filter { $0.name != who }))
}

/// Writes the core's sentence about an opt-out to standard error, when it gives one.
private func logWarning(_ answer: Json) {
    guard let words = answer["warning"]?.string else { return }
    FileHandle.standardError.write(Data((words + "\n").utf8))
}

private func get(_ value: Json, _ name: String) -> Json { value[name] ?? .null }

private func isTrue(_ value: Json, _ name: String) -> Bool {
    if case .bool(true)? = value[name] { return true }
    return false
}

private func text(_ value: Json, _ name: String) -> String { value[name]?.string ?? "" }

private func number(_ value: Double) -> Json {
    value.isFinite ? .number("\(value)") : .null
}

private func integer(_ value: Int64) -> Json { .number(String(value)) }

private func list(_ point: [Double]) -> Json { .array(point.map(number)) }

private func texts(_ items: [String]) -> Json { .array(items.map(Json.string)) }

private func pin(_ pin: KeyPin) -> Json {
    guard let mldsa = pin.mldsa else { return .string(pin.ed25519) }
    return .object([Member("ed25519", .string(pin.ed25519)), Member("mldsa", .string(mldsa))])
}

private func pins(_ pins: [String: KeyPin]?) -> Json {
    guard let pins else { return .null }
    return .object(pins.keys.sorted().map { Member($0, pin(pins[$0]!)) })
}

private func readOrNull(_ text: String?) -> Json {
    guard let text, let value = try? JsonReader.read(text) else { return .null }
    return value
}

private func unixMs(_ date: Date) -> Int64 { Int64((date.timeIntervalSince1970 * 1000).rounded(.down)) }

private func offsetMinutes(_ date: Date) -> Int64 { Int64(TimeZone.current.secondsFromGMT(for: date) / 60) }

/// v as the core takes it: a number past what a Double holds is null, and a
/// whole number past 64 bits is read as a float (the core takes no whole number
/// it cannot hold exactly).
private func plain(_ v: Json) -> Json {
    switch v {
    case .number(let digits):
        if !digits.contains(where: { $0 == "." || $0 == "e" || $0 == "E" }) {
            if Int64(digits) != nil || UInt64(digits) != nil { return v }
            return Double(digits).map(number) ?? .null
        }
        guard let value = Double(digits), value.isFinite else { return .null }
        return v
    case .array(let items): return .array(items.map(plain))
    case .object(let members): return .object(members.map { Member($0.name, plain($0.value)) })
    default: return v
    }
}

private func errorAnswer(_ words: Json) -> Json { .object([Member("error", words)]) }

private func oneLine(_ value: Json) -> String { value.text }

// MARK: - The guard

/// The guarded tools. Build them with the robot's DID and its 32-byte Ed25519
/// seed, its ML-DSA key pair in `options.mldsaKeys` (both sign each call under
/// the grant), the robot's grant (a RobotToolGrant, JSON) and trust: the DIDs
/// of the operators whose grants the robot accepts, each mapped to its pinned
/// keys. A guard that cannot be built throws, saying what to fix.
public final class RobotTools: @unchecked Sendable {
    private struct LastRun {
        var key: String
        var callId: String
        var done = false
        var ok = false
        var result: Json = .null
        var finishedMs: Int64 = 0

        var json: Json {
            .object([Member("key", .string(key)), Member("callId", .string(callId)), Member("done", .bool(done)),
                     Member("ok", .bool(ok)), Member("finishedMs", integer(finishedMs))])
        }
    }

    /// The person's answer. It is written before `done` is signalled and read
    /// only after `done` was waited for.
    private final class ApprovalBox: @unchecked Sendable {
        let done = DispatchSemaphore(value: 0)
        var answer: String?
    }

    /// The robot's DID.
    public let robotDid: String
    private var seed: Data
    private var mldsaKeys: MlDsaKeyPair?
    private let grant: Json
    private let trust: Json
    private let options: RobotToolsOptions
    private var tools: [String: RobotTool] = [:]
    private var specs: [String: Json] = [:]
    private var resource: Json = .null
    private var statusUrls: [String] = []
    private var declared: Json = .array([])
    private let peerStore: ReplayStore

    /// The lock for everything below, and the signal that a call finished.
    private let condition = NSCondition()
    private var generation: UInt64 = 0
    private var cancelled: [String] = []
    private var usedActions = Set<String>()
    private var usedMs: Json = .array([])
    private var last: LastRun?
    private var trailState: Json = .null
    private var trail = ""
    private var trailEntries: [Json] = []

    public init(tools: [RobotTool], robotDid: String, robotSeed: Data, grant: String, trust: [String: KeyPin],
                options: RobotToolsOptions = RobotToolsOptions()) throws {
        guard robotSeed.count == 32 else {
            throw RequestRefused(description: "robotSeed must be the robot's 32-byte Ed25519 seed")
        }
        var specs: [Json] = []
        for tool in tools {
            guard let spec = try? JsonReader.read(tool.spec) else {
                throw RequestRefused(description: "each tool's spec must be JSON")
            }
            specs.append(spec)
        }
        guard let grantValue = try? JsonReader.read(grant) else {
            throw RequestRefused(description: "the grant must be JSON")
        }
        if let timeout = options.approvalTimeout, !timeout.isFinite {
            throw RequestRefused(description: "approval_timeout_seconds must be a positive number of seconds")
        }
        self.robotDid = robotDid
        self.seed = robotSeed
        self.grant = grantValue
        self.trust = pins(trust)
        // The opt-out signs with the Ed25519 key alone, so the pair is not kept.
        self.mldsaKeys = options.postQuantum ? options.mldsaKeys : nil
        var kept = options
        kept.mldsaKeys = nil
        self.options = kept
        self.peerStore = options.peerReplayStore ?? MemoryReplayStore()
        var robot = [Member("did", .string(robotDid))]
        if options.postQuantum, let keys = options.mldsaKeys {
            robot.append(Member("mldsaPublicKey", .string(keys.publicKey.base64EncodedString())))
        }
        var request: [Member] = [
            Member("fn", .string("start")),
            Member("robot", .object(robot)),
            Member("postQuantum", .bool(options.postQuantum)),
            Member("grant", grantValue),
            Member("trust", self.trust),
            Member("tools", .array(specs)),
            Member("where", .bool(options.where != nil)),
            Member("approve", .bool(options.approve != nil)),
            Member("stops", .bool(options.stops != nil)),
        ]
        if options.approvers != nil { request.append(Member("approvers", pins(options.approvers))) }
        if let threshold = options.threshold { request.append(Member("threshold", integer(Int64(threshold)))) }
        if let timeout = options.approvalTimeout { request.append(Member("approvalTimeoutSeconds", number(timeout))) }
        if options.stopAuthorities != nil { request.append(Member("stopAuthorities", pins(options.stopAuthorities))) }
        if let fleet = options.fleet { request.append(Member("fleet", texts(fleet))) }
        if let window = options.repeatWindow { request.append(Member("repeatWindowSeconds", number(window))) }
        let started = try robotRules(.object(request))
        logWarning(started)
        resource = get(started, "resource")
        if case .array(let normalized) = get(started, "tools") {
            for (index, spec) in normalized.enumerated() where index < tools.count {
                let name = text(spec, "name")
                self.specs[name] = spec
                self.tools[name] = tools[index]
            }
        }
        statusUrls = get(started, "statusUrls").strings ?? []
        declared = started["declarations"] ?? .array([])
    }

    deinit {
        seed.resetBytes(in: 0..<seed.count)
        if var secret = mldsaKeys?.secretKey {
            mldsaKeys = nil
            secret.resetBytes(in: 0..<secret.count)
        }
    }

    /// The Gemini function declarations for the tools, a JSON list, to give the
    /// model (`{"functionDeclarations": ...}` in a tool).
    public func declarations() -> String { declared.text }

    /// Marks calls that have not reached the robot yet as replaced. Call it
    /// whenever the app sends new text or speech to a Live session, and after a
    /// reconnect: a call still waiting (for a person, for example) is then
    /// refused, and an approval that comes later does not move the robot. With
    /// call ids, only those calls are replaced.
    public func supersede(_ callIds: [String] = []) {
        condition.lock()
        defer { condition.unlock() }
        if callIds.isEmpty {
            generation += 1
        } else {
            cancelled.append(contentsOf: callIds)
            if cancelled.count > 1024 { cancelled.removeFirst(cancelled.count - 1024) }
        }
        condition.broadcast()
    }

    /// Checks one function call and runs it when it is allowed. `arguments` is
    /// JSON. The answer is the function response as JSON: {"output": result}
    /// when the tool ran (or had already run), {"error": words} when it was
    /// refused or failed. With no call id the guard makes one.
    public func call(_ name: String, arguments: String, callId: String? = nil) -> String {
        condition.lock()
        let generation = self.generation
        condition.unlock()
        return callAt(name, readOrNull(arguments), callId ?? "", generation).text
    }

    /// Answers one Live API tool call message (JSON): {"functionCalls": [{"id",
    /// "name", "args"}]} gives a JSON list with one {"id", "name", "response"}
    /// for each call, in order. A cancellation ({"ids": [...]}) replaces those
    /// calls and gives an empty list.
    public func respond(_ toolCall: String) -> String {
        let message = readOrNull(toolCall)
        if case .array(let ids)? = message["ids"] {
            let names = ids.compactMap(\.string)
            if !names.isEmpty { supersede(names) }
            return "[]"
        }
        let calls: [Json]
        if case .array(let given)? = message["functionCalls"] {
            calls = given
        } else {
            calls = [message]
        }
        condition.lock()
        let generation = self.generation
        condition.unlock()
        var out: [Json] = []
        for fc in calls {
            let response = callAt(text(fc, "name"), get(fc, "args"), text(fc, "id"), generation)
            out.append(.object([Member("id", get(fc, "id")), Member("name", get(fc, "name")),
                                Member("response", response)]))
        }
        return Json.array(out).text
    }

    /// The text of a signed message (JSON) from another robot, or nil. It is
    /// accepted only from a robot in `peers`, addressed to this robot, signed in
    /// the last two minutes, not seen before and its text unchanged. Every
    /// message, accepted or not, goes into the audit trail.
    public func readPeerMessage(_ message: String) throws -> String? {
        var request = base("readPeer")
        request.append(Member("peers", pins(options.peers)))
        request.append(Member("message", readOrNull(message)))
        let answer = try signedRules(request)
        var accepted = isTrue(answer, "ok")
        if accepted {
            var until = 0.0
            if case .number(let digits)? = answer["until"] { until = Double(digits) ?? 0 }
            accepted = (try? peerStore.checkAndMark(key: text(answer, "replayKey"),
                                                    expiresAt: Date(timeIntervalSince1970: until),
                                                    now: now())) ?? false
        }
        let peer: Json = .object([Member("sender", get(answer, "sender")),
                                  Member("decision", .string(accepted ? "accepted" : "refused")),
                                  Member("textSha256", get(answer, "textSha256"))])
        condition.lock()
        do {
            try recordLocked(.null, checked: nil, peer: peer)
        } catch {
            // A message whose record is not taken is refused.
            accepted = false
        }
        condition.unlock()
        return accepted ? text(answer, "text") : nil
    }

    /// Every entry of the audit trail so far, each as JSON.
    public var entries: [String] {
        condition.lock()
        defer { condition.unlock() }
        return trailEntries.map(oneLine)
    }

    /// The audit trail's text, one JSON line for each entry.
    public var trailText: String {
        condition.lock()
        defer { condition.unlock() }
        return trail
    }

    /// The whole audit trail, signed by the robot (a VouchAuditTrailExport, JSON),
    /// with both its keys. With `postQuantum` false in the options it is signed
    /// with the Ed25519 key alone.
    public func signedRecord() throws -> String {
        var request = base("signedRecord")
        request.append(Member("text", .string(trailText)))
        return get(try signedRules(request), "export").text
    }

    // MARK: Inside

    private func now() -> Date { options.clock?() ?? Date() }

    /// A request for a rule that needs no seed.
    private func base(_ fn: String) -> [Member] {
        let at = now()
        return [Member("fn", .string(fn)), Member("robot", .object([Member("did", .string(robotDid))])),
                Member("grant", grant),
                Member("trust", trust), Member("postQuantum", .bool(options.postQuantum)),
                Member("nowMs", integer(unixMs(at))),
                Member("utcOffsetMinutes", integer(offsetMinutes(at)))]
    }

    /// A request for a rule that signs, so it carries the robot's seed and
    /// ML-DSA key pair (`check` and `readPeer`).
    private func signedRules(_ request: [Member]) throws -> Json {
        try signedRobotRules(request, who: "robot", did: robotDid, seed: seed, mldsaKeys: mldsaKeys)
    }

    private func replacedLocked(_ generation: UInt64, _ callId: String) -> Bool {
        self.generation != generation || cancelled.contains(callId)
    }

    /// Runs the standing checks on a call (again, after a wait, with what the
    /// first check found).
    private func check(_ name: String, _ args: Json, _ callId: String, earlier: Json?) throws -> Json {
        var request = base("check")
        request.append(Member("name", .string(name)))
        request.append(Member("tool", specs[name] ?? .null))
        request.append(Member("arguments", args))
        if !callId.isEmpty { request.append(Member("callId", .string(callId))) }
        let o = options
        if let stops = o.stops {
            // A feed that fails, or gives text that is not JSON, counts as failed.
            let got: Json
            if let said = try? stops(), let read = try? JsonReader.read(said) { got = plain(read) } else { got = .bool(false) }
            request.append(Member("stops", got))
            request.append(Member("stopAuthorities", pins(o.stopAuthorities)))
            request.append(Member("fleet", o.fleet.map(texts) ?? .null))
        }
        if let heartbeat = o.heartbeat {
            request.append(Member("heartbeat", readOrNull((try? heartbeat()) ?? nil)))
        }
        if let fetch = o.statusLists {
            let lists = statusUrls.map { url in Member(url, readOrNull((try? fetch(url)) ?? nil)) }
            request.append(Member("statusLists", .object(lists)))
        }
        if let place = o.where {
            request.append(Member("where", (try? place()).map(list) ?? .null))
        }
        if let near = o.nearHumans {
            let said: Bool?? = try? near()
            request.append(Member("nearHumans", (said ?? nil).map(Json.bool) ?? .null))
        }
        if let zone = o.zone {
            let said: String?? = try? zone()
            request.append(Member("zone", (said ?? nil).map(Json.string) ?? .null))
        }
        request.append(Member("resolver", .bool(o.resolve != nil)))
        if let earlier {
            request.append(Member("signed", get(earlier, "signed")))
            let world = get(earlier, "world")
            if !world.isNull { request.append(Member("world", world)) }
        }
        let answer = try signedRules(request)
        if case .string("resolve")? = answer["next"], let resolve = o.resolve {
            var world: Json = .null
            let said: RobotWorld?? = try? resolve(name, get(answer, "arguments").text)
            if let got = said ?? nil {
                var members = [Member("point", list(got.point))]
                if let force = got.forceN { members.append(Member("forceN", number(force))) }
                if let speed = got.speedMps { members.append(Member("speedMps", number(speed))) }
                world = .object(members)
            }
            request.append(Member("world", world))
            request.append(Member("signed", get(answer, "signed")))
            request = request.filter { $0.name != "callId" } + [Member("callId", get(answer, "callId"))]
            return try signedRules(request)
        }
        return answer
    }

    private func recordLocked(_ decision: Json, checked: Json?, peer: Json?) throws {
        var request: [Member] = [Member("fn", .string("record")),
                                 Member("robot", .object([Member("did", .string(robotDid))])),
                                 Member("nowMs", integer(unixMs(now()))), Member("state", trailState)]
        if let peer {
            request.append(Member("peer", peer))
        } else {
            request.append(Member("resource", resource))
            request.append(Member("decision", decision))
        }
        if let checked {
            let world = get(checked, "world")
            if !world.isNull { request.append(Member("world", world)) }
            let orderId = get(get(checked, "order"), "id")
            if !orderId.isNull { request.append(Member("orderId", orderId)) }
        }
        let answer = try robotRules(.object(request))
        let line = text(answer, "line")
        try options.onRecord?(line)
        trail += line + "\n"
        trailState = get(answer, "state")
        if case .object = get(answer, "entry") { trailEntries.append(get(answer, "entry")) }
    }

    private func record(_ decision: Json, checked: Json?) throws {
        condition.lock()
        defer { condition.unlock() }
        try recordLocked(decision, checked: checked, peer: nil)
    }

    /// Records a refusal (it stands even when it is not written) and gives the
    /// model its words.
    private func refuse(_ decision: Json) -> Json {
        try? record(decision, checked: nil)
        return errorAnswer(get(decision, "words"))
    }

    private func refusal(_ tool: String, _ code: String, _ callId: String, _ args: Json) -> Json {
        let request: Json = .object([Member("fn", .string("refusal")), Member("tool", .string(tool)),
                                     Member("code", .string(code)), Member("callId", .string(callId)),
                                     Member("arguments", args)])
        if let answer = try? robotRules(request) { return get(answer, "decision") }
        return .object([Member("tool", .string(tool)), Member("decision", .string("refused")),
                        Member("reasons", .array([.string(code)])), Member("words", .string("")),
                        Member("callId", .string(callId))])
    }

    private func sameAsLastLocked(_ key: String) -> Bool {
        var request = base("sameAsLast")
        request.append(Member("key", .string(key)))
        request.append(Member("lastRun", last?.json ?? .null))
        request.append(Member("repeatWindowSeconds", number(options.repeatWindow ?? 0)))
        guard let answer = try? robotRules(.object(request)) else { return false }
        return isTrue(answer, "same")
    }

    private func waitDoneLocked() {
        while let last, !last.done { condition.wait() }
    }

    private func callAt(_ name: String, _ rawIn: Json, _ callId: String, _ generation: UInt64) -> Json {
        let raw = plain(rawIn)
        let checked: Json
        do {
            checked = try check(name, raw, callId, earlier: nil)
        } catch {
            return refuse(refusal(name.isEmpty ? "a tool" : name, "grant_not_verified", callId, raw))
        }
        guard isTrue(checked, "ok") else { return refuse(get(checked, "decision")) }
        guard let tool = tools[name], let spec = specs[name] else { return errorAnswer(.string("unknown tool")) }
        let cid = text(checked, "callId")
        let args = get(checked, "arguments")
        let key = text(checked, "repeatKey")

        // The same call, still running or done a moment ago?
        var waited = false
        condition.lock()
        if sameAsLastLocked(key) {
            waited = !(last?.done ?? true)
            waitDoneLocked()
            if let last, last.ok, last.key == key {
                defer { condition.unlock() }
                return repeatLocked(name, cid, args, last)
            }
        }
        condition.unlock()

        var approvers: Json = .null
        if isTrue(get(spec, "robotTool"), "needsApproval") {
            switch askApproval(name, checked, cid, generation) {
            case .failure(let refused): return refuse(refused.decision)
            case .success(let who): approvers = who
            }
        }
        if waited || isTrue(get(spec, "robotTool"), "needsApproval") {
            // Time passed: check again, at this moment, before the robot moves,
            // on the arguments the first check read.
            guard let again = try? check(name, args, cid, earlier: checked) else {
                return refuse(refusal(name, "grant_not_verified", cid, args))
            }
            guard isTrue(again, "ok") else { return refuse(get(again, "decision")) }
        }

        // The last check, made at once with marking the call as running.
        condition.lock()
        var request = base("gate")
        request.append(contentsOf: [
            Member("tool", .string(name)), Member("callId", .string(cid)), Member("arguments", args),
            Member("replaced", .bool(replacedLocked(generation, cid))), Member("key", .string(key)),
            Member("lastRun", last?.json ?? .null), Member("repeatWindowSeconds", number(options.repeatWindow ?? 0)),
            Member("usedMs", usedMs),
        ])
        guard let gate = try? robotRules(.object(request)) else {
            let d = refusal(name, "rate_limited", cid, args)
            try? recordLocked(d, checked: nil, peer: nil)
            condition.unlock()
            return errorAnswer(get(d, "words"))
        }
        switch gate["next"]?.string {
        case "run":
            usedMs = get(gate, "usedMs")
            last = LastRun(key: key, callId: cid)
        case "repeat":
            waitDoneLocked()
            defer { condition.unlock() }
            guard let last else { return errorAnswer(.string("no earlier run")) }
            return repeatLocked(name, cid, args, last)
        default:
            let d = get(gate, "decision")
            try? recordLocked(d, checked: nil, peer: nil)
            condition.unlock()
            return errorAnswer(get(d, "words"))
        }
        condition.unlock()

        do {
            let allowed = try robotRules(.object([Member("fn", .string("allowed")), Member("tool", .string(name)),
                                                  Member("callId", .string(cid)), Member("arguments", args),
                                                  Member("approvers", approvers)]))
            try record(get(allowed, "decision"), checked: checked)
        } catch {
            // A decision that is not recorded does not run.
            finish(key, ok: false, result: .null)
            return errorAnswer(get(refusal(name, "not_recorded", cid, args), "words"))
        }
        let order = get(checked, "order")
        let runCall = RobotCall(arguments: args.text, callId: cid, order: order.members == nil ? nil : order.text)
        let result: Json
        do {
            result = .string(try tool.run(runCall))
        } catch {
            let words = "\(name) failed: \(error)"
            try? record(.object([Member("tool", .string(name)), Member("decision", .string("failed")),
                                 Member("callId", .string(cid)), Member("words", .string(words))]), checked: nil)
            finish(key, ok: false, result: .null)
            return errorAnswer(.string(words))
        }
        finish(key, ok: true, result: result)
        return .object([Member("output", result)])
    }

    private func finish(_ key: String, ok: Bool, result: Json) {
        let at = unixMs(now())
        condition.lock()
        defer { condition.unlock() }
        if var run = last, run.key == key, !run.done {
            run.done = true
            run.ok = ok
            run.result = result
            run.finishedMs = at
            last = run
        }
        condition.broadcast()
    }

    private func repeatLocked(_ name: String, _ cid: String, _ args: Json, _ last: LastRun) -> Json {
        let lastRun: Json = .object([Member("callId", .string(last.callId)), Member("ok", .bool(last.ok)),
                                     Member("finishedMs", integer(last.finishedMs))])
        guard let answer = try? robotRules(.object([Member("fn", .string("repeat")), Member("tool", .string(name)),
                                                    Member("callId", .string(cid)), Member("arguments", args),
                                                    Member("lastRun", lastRun)])) else {
            return errorAnswer(.string("the repeat could not be answered"))
        }
        let d = get(answer, "decision")
        try? recordLocked(d, checked: nil, peer: nil)
        guard case .string("already_done")? = d["decision"] else { return errorAnswer(get(d, "words")) }
        return .object([Member("output", .object([Member("repeat", get(answer, "note")),
                                                   Member("firstResult", last.result)]))])
    }

    private struct Refused: Error {
        let decision: Json
    }

    private func askApproval(_ name: String, _ checked: Json, _ cid: String,
                             _ generation: UInt64) -> Result<Json, Refused> {
        let args = get(checked, "arguments")
        let timeout = options.approvalTimeout ?? 60
        var request = base("approvalRequest")
        request.append(contentsOf: [Member("tool", .string(name)), Member("arguments", args),
                                    Member("world", get(checked, "world")), Member("callId", .string(cid)),
                                    Member("timeoutSeconds", number(timeout))])
        guard let made = try? robotRules(.object(request)), let approve = options.approve else {
            return .failure(Refused(decision: refusal(name, "no_approval", cid, args)))
        }
        let world = get(made, "world")
        let asked = RobotApprovalRequest(tool: name, arguments: get(made, "arguments").text,
                                         actionId: text(made, "actionId"), robotDid: robotDid, callId: cid,
                                         expires: text(made, "expires"),
                                         world: world.members == nil ? nil : world.text)

        // The person answers on another thread; this one checks every 20 ms
        // whether the call was replaced or the time is up.
        let box = ApprovalBox()
        Thread.detachNewThread {
            box.answer = (try? approve(asked)) ?? nil
            box.done.signal()
        }
        // DispatchTime does not jump when the system clock is set.
        let deadline = DispatchTime.now() + timeout
        var answer: String?
        var answered = false
        while !answered {
            condition.lock()
            let replaced = replacedLocked(generation, cid)
            condition.unlock()
            if replaced || DispatchTime.now() >= deadline { break }
            if box.done.wait(timeout: min(deadline, .now() + 0.02)) == .success {
                answer = box.answer
                answered = true
            }
        }
        condition.lock()
        defer { condition.unlock() }
        if replacedLocked(generation, cid) {
            return .failure(Refused(decision: refusal(name, "superseded", cid, args)))
        }
        if !answered || DispatchTime.now() > deadline { answer = nil }
        var verdictRequest = base("approval")
        verdictRequest.append(contentsOf: [
            Member("actionId", .string(asked.actionId)), Member("tool", .string(name)), Member("callId", .string(cid)),
            Member("arguments", args), Member("answer", readOrNull(answer)),
            Member("used", .bool(usedActions.contains(asked.actionId))), Member("approvers", pins(options.approvers)),
            Member("threshold", integer(Int64(options.threshold ?? 1))), Member("expires", .string(asked.expires)),
        ])
        guard let verdict = try? robotRules(.object(verdictRequest)) else {
            return .failure(Refused(decision: refusal(name, "approval_not_valid", cid, args)))
        }
        guard isTrue(verdict, "ok") else {
            if case .object = get(verdict, "decision") {
                return .failure(Refused(decision: get(verdict, "decision")))
            }
            return .failure(Refused(decision: refusal(name, "approval_not_valid", cid, args)))
        }
        usedActions.insert(asked.actionId)
        return .success(get(verdict, "approvers"))
    }
}

// MARK: - The robot's side, grants and messages

/// What ``VouchRobotics/issueRobotGrant(operatorDid:operatorSeed:options:)`` is
/// given beside the operator.
public struct RobotGrantOptions {
    /// The robot's DID (any DID, did:web included).
    public var robot: String
    /// The tools the robot may call.
    public var tools: [String]
    /// The work area, JSON: a box, sphere or altitude band in meters, for
    /// example {"type": "box", "minM": [0, 0, 0], "maxM": [1, 1, 1]}.
    public var area: String
    /// How long both grants hold, in whole seconds.
    public var valid: TimeInterval
    /// The physical limits, JSON (maxForceN, maxSpeedMps, maxSpeedNearHumansMps,
    /// allowedZones, shiftWindows); nil leaves them out.
    public var limits: String?
    /// The call rate, JSON, for example {"limit": 30, "window": "PT1M"}; nil leaves it out.
    public var rate: String?
    /// The tools that need a person's approval, for example ["grip"]. Every
    /// guard under the grant asks a person before they run, and a step handed
    /// to the robot's controller may then do only what the other tools may do.
    public var needsApproval: [String] = []
    /// The resource (robot/<robot DID> when not given).
    public var resource: String?
    /// The work area's grant id (a fresh urn:uuid when not given).
    public var grantId: String?
    /// The operator's ML-DSA-44 key pair. Both grants carry an ML-DSA proof
    /// beside the Ed25519 one. Needed unless `postQuantum` is false.
    public var mldsaKeys: MlDsaKeyPair?
    /// false signs both grants with the Ed25519 key alone, which a robot
    /// accepts only when its guard runs with `postQuantum: false` too.
    public var postQuantum: Bool = true

    public init(robot: String, tools: [String], area: String, valid: TimeInterval) {
        self.robot = robot
        self.tools = tools
        self.area = area
        self.valid = valid
    }
}

/// What ``VouchRobotics/checkMotorCommand(order:robotDid:trust:command:statusLists:)``
/// is given beside the order.
public struct MotorCommand {
    /// Where the command moves to, [x, y, z] in meters.
    public var point: [Double]
    public var forceN: Double?
    public var speedMps: Double?
    /// nil counts as a person near.
    public var nearHumans: Bool?
    public var zone: String?
    /// The emergency stops seen so far (a JSON list), with `stopAuthorities`
    /// (who may stop the robot) and `fleet`. nil checks none.
    public var stops: String?
    public var stopAuthorities: [String: KeyPin]?
    public var fleet: [String]?
    /// The robot's pinned keys: the order carries two proofs, and the ML-DSA
    /// key here checks the second. A did:key robot carries its Ed25519 key in
    /// its DID, and its pin still names its ML-DSA key. Any other robot
    /// (did:web, for example) is refused with `robot_key_needed` without it.
    /// Take it from the controller's own
    /// configuration, never from the order or a message: it is what ties the
    /// order to the robot. It only checks the robot's own signature: it never
    /// lets the robot start a grant.
    public var robotKey: KeyPin?
    /// The time to check at (the system clock when not given).
    public var now: Date?
    /// Both proofs. false is the opt-out, for a robot whose guard runs with
    /// it, and it is logged: an order or grant signed with the Ed25519 key
    /// alone is accepted when its signer's pin names no ML-DSA key.
    public var postQuantum: Bool = true

    public init(point: [Double]) {
        self.point = point
    }
}

/// What ``VouchRobotics/checkMotorCommand(order:robotDid:trust:command:statusLists:)``
/// found: send the command only when `ok`.
public struct MotorCheck: Sendable {
    public let ok: Bool
    public let reasons: [String]
    public let instruction: String
}

extension VouchRobotics {
    /// A signed message (JSON) from the robot `senderDid` (its 32-byte Ed25519
    /// seed `senderSeed` and ML-DSA key pair) to the robot whose DID is `to`,
    /// read with ``RobotTools/readPeerMessage(_:)``. It carries both proofs.
    public static func robotPeerMessage(senderDid: String, senderSeed: Data, senderMldsaKeys: MlDsaKeyPair,
                                        to: String, text: String) throws -> String {
        guard senderSeed.count == 32 else { throw RequestRefused(description: "senderSeed must be a 32-byte Ed25519 seed") }
        return try signedRobotRules([Member("fn", .string("peerMessage")), Member("to", .string(to)),
                                     Member("text", .string(text)), Member("nowMs", integer(unixMs(Date())))],
                                    who: "sender", did: senderDid, seed: senderSeed,
                                    mldsaKeys: senderMldsaKeys).text
    }

    /// A robot's grant for its tools (a RobotToolGrant, JSON), signed by the
    /// operator whose DID is `operatorDid` and whose 32-byte Ed25519 seed is
    /// `operatorSeed`, with the ML-DSA key pair in `options.mldsaKeys`: a tool
    /// grant naming the tools the robot may call and a work area grant with its
    /// area and physical limits. Give it to ``RobotTools``; the robot trusts
    /// the operator's pinned keys.
    public static func issueRobotGrant(operatorDid: String, operatorSeed: Data, options: RobotGrantOptions) throws -> String {
        guard operatorSeed.count == 32 else {
            throw RequestRefused(description: "operatorSeed must be the operator's 32-byte Ed25519 seed")
        }
        guard let area = try? JsonReader.read(options.area) else { throw RequestRefused(description: "the area must be JSON") }
        guard options.valid.isFinite, abs(options.valid) < 1e15 else {
            throw RequestRefused(description: "valid must be a number of seconds")
        }
        var request: [Member] = [
            Member("fn", .string("issueGrant")), Member("postQuantum", .bool(options.postQuantum)),
            Member("robot", .string(options.robot)), Member("tools", texts(options.tools)), Member("area", area),
            Member("validSeconds", integer(Int64(options.valid.rounded(.towardZero)))),
            Member("nowMs", integer(unixMs(Date()))),
        ]
        for (name, value) in [("limits", options.limits), ("rate", options.rate)] {
            guard let value else { continue }
            guard let read = try? JsonReader.read(value) else { throw RequestRefused(description: "the \(name) must be JSON") }
            request.append(Member(name, read))
        }
        if !options.needsApproval.isEmpty { request.append(Member("needsApproval", texts(options.needsApproval))) }
        if let resource = options.resource { request.append(Member("resource", .string(resource))) }
        if let grantId = options.grantId { request.append(Member("grantId", .string(grantId))) }
        return try signedRobotRules(request, who: "operator", did: operatorDid, seed: operatorSeed,
                                    mldsaKeys: options.postQuantum ? options.mldsaKeys : nil).text
    }

    /// Checks one motor command on the robot's side against a signed order
    /// (JSON) from a hand-off tool (``RobotCall/order``): no trusted stop, the
    /// order signed by `robotDid` under a grant from someone in `trust` and
    /// holding now, both proofs checked, no revocation (`statusLists` fetches a list by URL; nil
    /// fetches none), the point inside the signed work area and the force,
    /// speed, people-near flag and zone inside the signed limits. When the
    /// order carries handOffLimits (another tool needs a person's approval),
    /// the command must fit them too, and those reasons start with
    /// "hand_off_limits: ". A hand-off order with no such limits, under a grant
    /// that names tools needing approval, is refused as order_not_verified,
    /// unless its own tool is on that list.
    public static func checkMotorCommand(order: String, robotDid: String, trust: [String: KeyPin],
                                         command: MotorCommand,
                                         statusLists: ((String) throws -> String?)? = nil) throws -> MotorCheck {
        let at = command.now ?? Date()
        var request: [Member] = [
            Member("fn", .string("motorCheck")), Member("order", readOrNull(order)), Member("robot", .string(robotDid)),
            Member("trust", pins(trust)), Member("point", list(command.point)), Member("nowMs", integer(unixMs(at))),
            Member("utcOffsetMinutes", integer(offsetMinutes(at))), Member("statusFetch", .bool(statusLists != nil)),
        ]
        if let key = command.robotKey { request.append(Member("robotKey", pin(key))) }
        request.append(Member("postQuantum", .bool(command.postQuantum)))
        if let force = command.forceN { request.append(Member("forceN", number(force))) }
        if let speed = command.speedMps { request.append(Member("speedMps", number(speed))) }
        if let near = command.nearHumans { request.append(Member("nearHumans", .bool(near))) }
        if let zone = command.zone { request.append(Member("zone", .string(zone))) }
        if let stops = command.stops {
            request.append(Member("stops", plain(readOrNull(stops))))
            request.append(Member("stopAuthorities", pins(command.stopAuthorities)))
            request.append(Member("fleet", command.fleet.map(texts) ?? .null))
        }
        var lists: [Member] = []
        for _ in 0..<8 {
            let answer = try robotRules(.object(request.filter { $0.name != "statusLists" } +
                                                    [Member("statusLists", .object(lists))]))
            if case .string("fetch")? = answer["next"] {
                for url in get(answer, "urls").strings ?? [] {
                    let got = readOrNull((try? statusLists?(url)) ?? nil)
                    lists = lists.filter { $0.name != url } + [Member(url, got)]
                }
                continue
            }
            logWarning(answer)
            return MotorCheck(ok: isTrue(answer, "ok"), reasons: get(answer, "reasons").strings ?? [],
                              instruction: text(answer, "instruction"))
        }
        return MotorCheck(ok: false, reasons: ["status_unknown"], instruction: "")
    }
}
