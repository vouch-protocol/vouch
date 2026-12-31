import Foundation

// Heartbeats (Specification §11): an agent proves every interval that it is
// still running and still itself, and a vitals service answers with a
// short-lived live pass the agent sends with each call.
//
// - The agent: `agent.heartbeat(to:)` makes one signed heartbeat;
//   `agent.startHeartbeats(vitals, every:)` sends one every interval and keeps
//   `agent.livePass` fresh; `agent.stopHeartbeats()` ends it.
// - The vitals service: `Vitals(identity)`, then `vitals.check(heartbeat)`
//   gives the signed live pass, or throws `HeartbeatRefused` saying why.
// - `CanaryChain`: the chain of secrets that links one heartbeat to the next.
//
// Every rule runs in the Rust core, the same code as the Python reference and
// every other Vouch Protocol SDK. This file keeps the host's jobs: the clock,
// randomness, signing with the agent's key, and the timer.
//
// Heartbeats, live passes and states are JSON text.

/// A vitals service refused a heartbeat. `message` says why in plain words,
/// `reasons` holds the codes and `answer` the service's whole answer.
public struct HeartbeatRefused: Error, LocalizedError, CustomStringConvertible {
    public let message: String
    public let reasons: [String]
    /// The answer as JSON text.
    public let answer: String

    public var errorDescription: String? { message }
    public var description: String { message }

    fileprivate init(_ answer: Json) {
        message = answer["words"]?.string ?? "The vitals service refused this heartbeat."
        if case .array(let items)? = answer["reasons"] {
            reasons = items.compactMap(\.string)
        } else {
            reasons = []
        }
        self.answer = answer.text
    }
}

/// One step of the canary chain: the commitment to send, and the secret shown.
public struct CanaryStep: Equatable, Sendable {
    public let commitment: String
    public let reveal: String?
}

/// The agent's side of the canary chain: each heartbeat promises a fresh secret
/// (its commitment) and shows the secret promised the heartbeat before. A vitals
/// service checks each shown secret against the last promise, so a second copy
/// of the agent's key breaks the chain at once.
public final class CanaryChain {
    private let lock = NSLock()
    private var pending: String?

    public init() {}

    /// The next step, without moving the chain. Keep `fresh` once it was sent.
    public func peek() throws -> (commitment: String, reveal: String?, fresh: String) {
        let secret = try canarySecret()
        let commitment = try canaryCommitment(secret: secret)
        lock.lock()
        defer { lock.unlock() }
        return (commitment, pending, String(decoding: secret, as: UTF8.self))
    }

    /// Keep `fresh` as the secret the next heartbeat shows.
    public func keep(_ fresh: String) {
        lock.lock()
        defer { lock.unlock() }
        pending = fresh
    }

    /// Move the chain one heartbeat on.
    public func next() throws -> CanaryStep {
        let step = try peek()
        keep(step.fresh)
        return CanaryStep(commitment: step.commitment, reveal: step.reveal)
    }

    /// True when the next heartbeat shows a secret.
    public var hasPendingReveal: Bool {
        lock.lock()
        defer { lock.unlock() }
        return pending != nil
    }
}

/// Reads a heartbeat, an answer or a state as deeply as the core writes one:
/// the core takes up to 512 levels, and an answer wraps what it was given.
private func parsed(_ text: String) throws -> Json {
    try JsonReader.read(text, deepest: 600)
}

/// One heartbeat rule of the core. The session and service state stay JSON text
/// (`asText`), and every number keeps the digits the core wrote.
private func rules(_ request: [(String, Json)]) throws -> Json {
    do {
        return try parsed(heartbeatRules(requestJson: object(request).text))
    } catch VouchError.Core(var message) {
        if message.hasPrefix("json error: ") { message.removeFirst("json error: ".count) }
        throw VouchError.Core(message: message)
    }
}

private func object(_ pairs: [(String, Json)]) -> Json {
    .object(pairs.map { Json.Member($0.0, $0.1) })
}

private func isTrue(_ value: Json?) -> Bool {
    if case .bool(true)? = value { return true }
    return false
}

private func written(_ value: Json?) throws -> String {
    guard let text = value?.string else { throw VouchError.Core(message: "the core gave no state") }
    return text
}

private func given(_ text: String, _ what: String) throws -> Json {
    do {
        return try parsed(text)
    } catch {
        throw VouchError.Core(message: "\(what) is not JSON")
    }
}

private func nowText() -> String {
    let format = ISO8601DateFormatter()
    format.timeZone = TimeZone(identifier: "UTC")
    format.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    return format.string(from: Date())
}

private func newSessionId() -> String { "urn:uuid:\(UUID().uuidString.lowercased())" }

private func publicMultikey(_ identity: AgentIdentity) throws -> String {
    String(try Vouch.didKey(fromEd25519: identity.publicKey).dropFirst("did:key:".count))
}

private func signature(of sign: Json, by identity: AgentIdentity) throws -> Json {
    guard let input = sign["signingInput"]?.string.flatMap({ Data(base64Encoded: $0) }) else {
        throw VouchError.Core(message: "the core gave nothing to sign")
    }
    return .string(try identity.signBytes(input).base64EncodedString())
}

/// One agent's heartbeat session: it makes each heartbeat, signs it with the
/// agent's key and keeps the canary chain going. A signer that fails moves
/// nothing: the next build makes the same heartbeat.
public final class HeartbeatSession {
    private let lock = NSRecursiveLock()
    private var state: String
    var chain = CanaryChain()
    private let identity: AgentIdentity

    /// `to` is the vitals service DID. `follow` is the session this one follows,
    /// when it is known. Throws when `to` names the agent itself, or no vitals
    /// service.
    public convenience init(_ identity: AgentIdentity, to: String, follow: String? = nil) throws {
        try self.init(identity, services: .string(to), follow: follow)
    }

    /// The same with the DIDs of several vitals services (a quorum).
    public convenience init(_ identity: AgentIdentity, to: [String], follow: String? = nil) throws {
        try self.init(identity, services: .array(to.map(Json.string)), follow: follow)
    }

    fileprivate init(_ identity: AgentIdentity, services: Json, follow: String?) throws {
        self.identity = identity
        var start: [(String, Json)] = [
            ("fn", .string("agentStart")), ("did", .string(identity.did)),
            ("publicKey", .string(try publicMultikey(identity))), ("sessionId", .string(newSessionId())),
            ("to", services), ("asText", .bool(true)),
        ]
        if let follow = follow { start.append(("predecessor", object([("session", .string(follow))]))) }
        state = try written(rules(start)["agent"])
    }

    private func locked<T>(_ work: () throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        return try work()
    }

    private var view: Json? { locked { try? parsed(state) } }

    private func step(_ event: [(String, Json)]) throws -> Json {
        try rules([("fn", .string("agentStep")), ("agent", .string(state)), ("event", object(event))])
    }

    @discardableResult
    private func keepStep(_ event: [(String, Json)]) throws -> Json {
        try locked {
            let out = try step(event)
            state = try written(out["agent"])
            return out
        }
    }

    /// This session's id.
    public var sessionId: String { view?["sessionId"]?.string ?? "" }

    /// The number of the next heartbeat in this session, from 0.
    public var intervalIndex: Int {
        if case .number(let digits)? = view?["intervalIndex"] { return Int(digits) ?? 0 }
        return 0
    }

    /// Record one action the agent took. The next heartbeat reports it.
    public func recordAction(_ action: String) throws {
        try keepStep([("type", .string("record")), ("actions", .array([.string(action)]))])
    }

    /// Record one call the agent made, for the activity summary. The next
    /// heartbeat's lastCallAt is now.
    public func recordApiCall(_ endpoint: String, tokens: Int = 0, resource: String? = nil) throws {
        let call = object([
            ("endpoint", .string(endpoint)), ("tokens", .number(String(tokens))), ("resource", .text(resource)),
        ])
        try keepStep([("type", .string("record")), ("calls", .array([call])), ("now", .string(nowText()))])
    }

    private func finish(_ out: Json) throws -> String {
        guard let sign = out["sign"], !sign.isNull else {
            throw VouchError.Core(message: "no heartbeat waits for a signature")
        }
        let done = try rules([
            ("fn", .string("agentStep")), ("agent", .string(try written(out["agent"]))),
            ("event", object([("type", .string("signed")), ("signature", try signature(of: sign, by: identity))])),
        ])
        guard let request = done["request"] else { throw VouchError.Core(message: "the core gave no heartbeat") }
        state = try written(done["agent"])
        return request.text
    }

    /// The next heartbeat, signed. Send it to the vitals service.
    public func build() throws -> String { try build(end: false) }

    /// With `end`, the session's last heartbeat.
    fileprivate func build(end: Bool) throws -> String {
        try locked {
            let next = try chain.peek()
            var event: [(String, Json)] = [
                ("type", .string("build")), ("now", .string(nowText())), ("commitment", .string(next.commitment)),
                ("reveal", .text(next.reveal)),
            ]
            if end { event.append(("end", .bool(true))) }
            let heartbeat = try finish(step(event))
            chain.keep(next.fresh)
            return heartbeat
        }
    }

    /// Give a session that opens under a job card its key, before its first
    /// heartbeat is built. `last` is the last key; gives back the session's.
    fileprivate func keyFor(_ card: Json, _ last: Json?) throws -> Json? {
        try locked {
            let made = try Job.ask("job.sessionKeyFor", [
                Json.Member("agent", .string(state)), Json.Member("card", card), Json.Member("last", last ?? .null),
            ])
            guard let event = made["event"]?.members else { return last }
            try keepStep(event.map { ($0.name, $0.value) })
            return made["key"]
        }
    }

    /// The last heartbeat again, dated at least a second later.
    public func retry() throws -> String {
        try locked { try finish(step([("type", .string("resend")), ("now", .string(nowText()))])) }
    }

    /// What the heartbeat timer does about the service's answer to the heartbeat
    /// sent last, decided by the core: confirm it, start a new session, or report
    /// a problem and send the same heartbeat again.
    func readAnswer(_ answer: Json) throws -> (outcome: String, resend: Bool, problem: String?) {
        try locked {
            let out = try keepStep([
                ("type", .string("answer")), ("answer", answer), ("newSessionId", .string(newSessionId())),
            ])
            let outcome = out["outcome"]?.string ?? ""
            if outcome == "newSession" { chain = CanaryChain() }
            return (outcome, isTrue(out["resend"]), out["problem"]?.string)
        }
    }

    /// Start a new session that follows this one (or `follow`). Returns its id.
    @discardableResult
    public func startNewSession(follow: String? = nil) throws -> String {
        try locked {
            var event: [(String, Json)] = [("type", .string("newSession")), ("sessionId", .string(newSessionId()))]
            if let follow = follow { event.append(("follow", .string(follow))) }
            try keepStep(event)
            chain = CanaryChain()
            return sessionId
        }
    }

    /// A vitals service accepted a heartbeat of `sessionId`.
    public func confirm(_ sessionId: String) throws {
        try keepStep([("type", .string("confirm")), ("sessionId", .string(sessionId))])
    }

    /// Refuse other vitals services than this session's.
    public func checkTo(_ to: String) throws { try check(services: .string(to)) }

    /// The same for several vitals services.
    public func checkTo(_ to: [String]) throws { try check(services: .array(to.map(Json.string))) }

    fileprivate func check(services: Json) throws {
        _ = try locked { try step([("type", .string("to")), ("to", services)]) }
    }
}

/// A vitals service: it checks heartbeats and signs live passes with its own
/// identity. It never gives a live pass to a heartbeat from its own DID or its
/// own key, so an agent cannot vouch for itself.
public final class Vitals {
    private let lock = NSLock()
    private var state: String
    private let identity: AgentIdentity

    /// `every` is the heartbeat interval in seconds (60 by default). `settings`
    /// is a JSON object with other settings by their JSON names: maxMissed,
    /// livePassValidity, sessionLineage, agents and the rest. Throws when a
    /// setting cannot be used.
    public init(_ identity: AgentIdentity, every: Double? = nil, settings: String? = nil) throws {
        var all = try given(settings ?? "{}", "settings")
        guard all.members != nil else { throw VouchError.Core(message: "settings must be a JSON object") }
        for own in ["did", "ownKey", "refuseOwn", "verificationMethod"] where all[own] != nil {
            throw VouchError.Core(message: "a vitals service takes \(own) from its identity: leave it out")
        }
        if let every = every {
            guard every.isFinite, every > 0 else {
                throw VouchError.Core(message: "every must be a number of seconds above 0")
            }
            all = all.with("interval", .number(String(every)))
        }
        if all["requireAudience"] == nil { all = all.with("requireAudience", .bool(true)) }
        all = all.with("did", .string(identity.did))
            .with("ownKey", .string(try publicMultikey(identity)))
            .with("refuseOwn", .bool(true))
        self.identity = identity
        state = try written(rules([
            ("fn", .string("vitalsStart")), ("settings", all), ("now", .string(nowText())), ("asText", .bool(true)),
        ])["vitals"])
    }

    /// The service's DID: what agents name in `agent.heartbeat(to:)`.
    public var did: String { identity.did }

    private func step(_ event: [(String, Json)]) throws -> Json {
        lock.lock()
        defer { lock.unlock() }
        let out = try rules([
            ("fn", .string("vitalsStep")), ("vitals", .string(state)), ("now", .string(nowText())),
            ("event", object(event)),
        ])
        state = try written(out["vitals"])
        return out["answer"] ?? .null
    }

    private func judge(_ heartbeat: String) throws -> Json {
        let answer = try step([("type", .string("heartbeat")), ("request", .string(heartbeat))])
        let kept = Json.object((answer.members ?? []).filter { $0.name != "sign" })
        guard isTrue(answer["ok"]), let sign = answer["sign"] else { return kept }
        let signed = try step([
            ("type", .string("signed")), ("livePass", answer["livePass"] ?? .null), ("proof", sign["proof"] ?? .null),
            ("signature", try signature(of: sign, by: identity)),
        ])
        return kept.with("livePass", signed["livePass"] ?? .null)
    }

    /// The service's answer to one heartbeat, as JSON: `{"ok": true,
    /// "livePass": ...}` with the signed live pass, or `{"ok": false,
    /// "reasons": [...], "words": "..."}`.
    public func answer(_ heartbeat: String) throws -> String {
        try judge(heartbeat).text
    }

    /// Check one heartbeat and give back the signed live pass. Throws
    /// ``HeartbeatRefused`` when the service refused it.
    public func check(_ heartbeat: String) throws -> String {
        let answer = try judge(heartbeat)
        if isTrue(answer["ok"]), let pass = answer["livePass"], pass.members != nil { return pass.text }
        throw HeartbeatRefused(answer)
    }

    /// Take a newer authority state about an agent. Says whether it was kept,
    /// and why.
    public func pushAuthorityState(_ state: String) throws -> (kept: Bool, reason: String) {
        let answer = try step([
            ("type", .string("authorityState")), ("state", try given(state, "the authority state")),
        ])
        return (isTrue(answer["kept"]), answer["reason"]?.string ?? "")
    }

    private func reset(_ agentDid: String, _ what: (String, Json)) throws -> Json {
        try step([("type", .string("reset")), ("did", .string(agentDid)), what])
    }

    /// The operator's reset of one session. True when it was latched.
    @discardableResult
    public func resetSession(_ agentDid: String, _ sessionId: String) throws -> Bool {
        isTrue(try reset(agentDid, ("sessionId", .string(sessionId)))["wasLatched"])
    }

    /// The operator's reset after an agent rotated its key. True when it was frozen.
    @discardableResult
    public func rotateAgentKey(_ agentDid: String, _ newKey: String) throws -> Bool {
        let answer = try reset(agentDid, ("newKey", .string(newKey)))
        if let problem = answer["error"]?.string { throw VouchError.Core(message: problem) }
        return isTrue(answer["wasFrozen"])
    }

    /// The operator's reset of the authority records kept for an agent. Says
    /// how many were dropped.
    @discardableResult
    public func resetAuthority(_ agentDid: String, issuer: String? = nil) throws -> Int {
        let answer = try reset(agentDid, ("authorityIssuer", .string(issuer ?? "*")))
        if case .number(let digits)? = answer["dropped"] { return Int(digits) ?? 0 }
        return 0
    }

    /// What the service keeps of one session, or nil.
    public func sessionState(_ agentDid: String, _ sessionId: String) throws -> String? {
        let answer = try step([
            ("type", .string("session")), ("did", .string(agentDid)), ("sessionId", .string(sessionId)),
        ])
        guard let session = answer["session"], !session.isNull else { return nil }
        return session.text
    }

    /// The sessions the service keeps.
    public func knownSessions() throws -> [String] {
        guard case .array(let sessions)? = try step([("type", .string("sessions"))])["sessions"] else { return [] }
        return sessions.compactMap(\.string)
    }

    /// An agent's lineage records: its chain head, frozen keys and proofs.
    public func lineage(_ agentDid: String) throws -> String {
        try step([("type", .string("lineage")), ("did", .string(agentDid))]).text
    }
}

// MARK: - The agent's heartbeats

private func words(_ error: Error) -> String {
    if case VouchError.Core(let message) = error { return message }
    return (error as? LocalizedError)?.errorDescription ?? String(describing: error)
}

private typealias Send = (String) throws -> String

/// What the heartbeats keep for the job card they run under, in memory only.
private final class JobBeats {
    let card: Json
    let vitals: String
    let store: VitalsJobStore
    let onProblem: ((String) -> Void)?
    var key: Json?  // the session's key, as job.sessionKeyFor gives it
    var held: Json?  // the latest job pass

    init(_ card: Json, _ vitals: String, _ store: VitalsJobStore, _ onProblem: ((String) -> Void)?) {
        self.card = card
        self.vitals = vitals
        self.store = store
        self.onProblem = onProblem
    }
}

/// The heartbeats of one agent DID: its session, its live pass and its timer.
private final class Beats {
    let session: HeartbeatSession
    // Held while a beat runs. `resend` and `stopped` are read and set under it.
    let running = NSRecursiveLock()
    var resend = false
    var stopped = false
    // Set and read under `registry`.
    var onTimer = false
    // Taken before the session's own lock.
    let jobLock = NSLock()
    var job: JobBeats?
    private let passLock = NSLock()
    private var pass: String?

    init(_ session: HeartbeatSession) { self.session = session }

    var livePass: String? {
        get {
            passLock.lock()
            defer { passLock.unlock() }
            return pass
        }
        set {
            passLock.lock()
            defer { passLock.unlock() }
            pass = newValue
        }
    }

    private func keyTheSession() throws {
        jobLock.lock()
        defer { jobLock.unlock() }
        if let job = job { job.key = try session.keyFor(job.card, job.key) }
    }

    /// The session's signed last heartbeat, best effort: without it the
    /// session lapses as before. Gives back the session's key, when it had one.
    func lastJobBeat() -> Json? {
        jobLock.lock()
        defer { jobLock.unlock() }
        guard let ended = job else { return nil }
        job = nil
        guard let key = ended.key, key["sessionId"]?.string == session.sessionId else { return nil }
        if session.intervalIndex > 0, !resend, let last = try? session.build(end: true), let body = try? parsed(last) {
            _ = try? ended.store.post("/heartbeat", body)
        }
        return key
    }

    /// Send one heartbeat and read the answer. Returns the problem, or nil.
    private func beat(_ send: Send) -> String? {
        let heartbeat: String
        do {
            if !resend { try keyTheSession() }
            heartbeat = try resend ? session.retry() : session.build()
        } catch {
            return words(error)
        }
        let text: String
        do {
            text = try send(heartbeat)
        } catch {
            resend = true
            return "the heartbeat was not delivered: \(words(error))"
        }
        // Until the answer is read as accepted, the next beat sends this one again.
        resend = true
        do {
            let answer = try given(text, "the vitals service's answer")
            let read = try session.readAnswer(answer)
            resend = read.resend
            if read.outcome != "pass" { return read.problem }
            guard let pass = answer["livePass"], pass.members != nil else {
                return "the answer carries no live pass"
            }
            livePass = pass.text
            return nil
        } catch {
            return words(error)
        }
    }

    /// One beat of the timer, unless it was stopped.
    func tick(_ send: Send, _ onProblem: ((String) -> Void)?) {
        running.lock()
        let problem = stopped ? nil : beat(send)
        running.unlock()
        // Told outside the lock, so the handler may wait for another thread.
        if let problem = problem { onProblem?(problem) }
    }

    func schedule(
        on queue: DispatchQueue, every: Double, _ send: @escaping Send, _ onProblem: ((String) -> Void)?
    ) {
        // A far longer wait (about 30 years) would wrap around and fire at once.
        queue.asyncAfter(deadline: .now() + min(every, 1e9)) {
            self.running.lock()
            let stopped = self.stopped
            self.running.unlock()
            if stopped { return }
            self.tick(send, onProblem)
            self.schedule(on: queue, every: every, send, onProblem)
        }
    }
}

private let registry = NSLock()
private var beatsByDid: [String: Beats] = [:]
private var endedSessions: [String: String] = [:]
// The key of each of those that had one.
private var endedKeys: [String: Json] = [:]

private func beatsFor(_ identity: AgentIdentity, _ to: Json) throws -> Beats {
    registry.lock()
    if let beats = beatsByDid[identity.did] {
        // Checked outside the lock: the session may be signing.
        registry.unlock()
        try beats.session.check(services: to)
        return beats
    }
    defer { registry.unlock() }
    let beats = Beats(try HeartbeatSession(identity, services: to, follow: endedSessions[identity.did]))
    beatsByDid[identity.did] = beats
    return beats
}

public extension AgentIdentity {
    /// One signed heartbeat for the vitals service `to` (its DID). Send it to
    /// the service: `vitals.check(heartbeat)` gives the live pass. With
    /// `retry: true`, the last heartbeat again with a fresh time (after a
    /// failed send or a lost answer). Throws when `to` names this agent, or
    /// another vitals service than the first call named (call
    /// ``stopHeartbeats()`` first to move).
    public func heartbeat(to: String, retry: Bool = false) throws -> String {
        try heartbeat(services: .string(to), retry: retry)
    }

    /// The same for the DIDs of several vitals services (a quorum).
    public func heartbeat(to: [String], retry: Bool = false) throws -> String {
        try heartbeat(services: .array(to.map(Json.string)), retry: retry)
    }

    private func heartbeat(services: Json, retry: Bool) throws -> String {
        let beats = try beatsFor(self, services)
        registry.lock()
        let onTimer = beats.onTimer
        registry.unlock()
        if onTimer {
            throw VouchError.Core(
                message: "This agent's heartbeats run on a timer. Read agent.livePass, or call "
                    + "agent.stopHeartbeats() first.")
        }
        return try retry ? beats.session.retry() : beats.session.build()
    }

    /// Send a heartbeat to the vitals service `vitals`, now and then every
    /// `every` seconds, until ``stopHeartbeats()``. ``livePass`` is the latest
    /// live pass. `onProblem` hears each refusal or failed send in plain words.
    /// The first heartbeat is sent before this returns.
    public func startHeartbeats(
        _ vitals: Vitals, every: Double = 60, onProblem: ((String) -> Void)? = nil
    ) throws {
        try startBeats(vitals.did, every, onProblem) { try vitals.answer($0) }
    }

    /// The same with your own sender: `send` takes the heartbeat to the service
    /// `to` and returns the service's answer as JSON.
    public func startHeartbeats(
        to: String, every: Double = 60, onProblem: ((String) -> Void)? = nil,
        send: @escaping (String) throws -> String
    ) throws {
        try startBeats(to, every, onProblem, send)
    }

    private func startBeats(
        _ to: String, _ every: Double, _ onProblem: ((String) -> Void)?, job: JobBeats? = nil, _ send: @escaping Send
    ) throws {
        guard every.isFinite, every > 0 else {
            throw VouchError.Core(message: "every must be a number of seconds above 0")
        }
        let beats = try beatsFor(self, .string(to))
        registry.lock()
        let taken = beats.onTimer
        beats.onTimer = true
        let lastKey = endedKeys[did]
        registry.unlock()
        if taken { throw VouchError.Core(message: "This agent's heartbeats already run on a timer") }
        if let job = job {
            job.key = lastKey
            beats.jobLock.lock()
            beats.job = job
            beats.jobLock.unlock()
        }
        beats.tick(send, onProblem)
        beats.schedule(on: DispatchQueue(label: "com.vouch-protocol.heartbeat"), every: every, send, onProblem)
    }

    /// Stop the heartbeats. The next session follows the one that ended.
    public func stopHeartbeats() {
        registry.lock()
        let beats = beatsByDid.removeValue(forKey: did)
        registry.unlock()
        guard let ended = beats else { return }
        // Waits for a beat in flight, which may still start a new session.
        ended.running.lock()
        ended.stopped = true
        let session = ended.session.sessionId
        let key = ended.lastJobBeat()
        ended.running.unlock()
        registry.lock()
        endedSessions[did] = session
        if let key = key { endedKeys[did] = key }
        registry.unlock()
    }

    /// Send heartbeats to the vitals service at `url` that counts the job card
    /// this agent works under, until ``stopHeartbeats()``. Its calls under the
    /// card then carry the job pass and session proof that service gives:
    /// `call` and signed tools send them. The service is the one the card
    /// names (countedAt.vitals). `card` is the job card, as JSON; left out, it
    /// is the one the agent holds. `onProblem` hears each refusal or failed
    /// send in plain words. New in 5.1.0.
    ///
    ///     let helper = try lead.helper(["look_up"])
    ///     try helper.startHeartbeats(at: "http://127.0.0.1:8088")
    public func startHeartbeats(
        at url: String, card: String? = nil, every: Double = 60, network: VouchNetwork = VouchNetwork(),
        onProblem: ((String) -> Void)? = nil
    ) throws {
        guard case .array(let chain) = try heldChain(card), let card = chain.first,
              let vitals = try Job.ask("job.passContext", [Json.Member("credential", card)])["job"]?["vitals"]?.string
        else {
            throw VouchError.Core(message: "the job card is not counted at a vitals service (countedAt.vitals)")
        }
        let store = try VitalsJobStore(url: url, vitals: vitals, storeId: vitals, timeoutSeconds: 10, network: network)
        try startBeats(vitals, every, onProblem, job: JobBeats(card, vitals, store, onProblem)) {
            try store.post("/heartbeat", parsed($0)).text
        }
    }

    private var runningBeats: Beats? {
        registry.lock()
        defer { registry.unlock() }
        return beatsByDid[did]
    }

    /// The job pass for the card of ``startHeartbeats(at:card:every:network:onProblem:)``,
    /// as JSON, or nil. It is asked for when there is none or it has 10 seconds
    /// left or less, so this may wait for the vitals service. Send it with each
    /// call under the card, together with ``sessionProof(_:)``. New in 5.1.0.
    public func jobPass() -> String? {
        guard let beats = runningBeats else { return nil }
        beats.jobLock.lock()
        guard let job = beats.job, let key = job.key else {
            beats.jobLock.unlock()
            return nil
        }
        let asked = Result { try askJobPass(job, key, beats.session.sessionId) }
        beats.jobLock.unlock()
        switch asked {
        case .success(let pass): return pass?.text
        case .failure(let error):
            job.onProblem?("the vitals service gave no job pass: \(words(error))")
            return nil
        }
    }

    private func askJobPass(_ job: JobBeats, _ key: Json, _ session: String) throws -> Json? {
        let asked = try Job.ask("job.passAsk", [
            Json.Member("agent", .string(did)), Json.Member("sessionId", .string(session)), Json.Member("key", key),
            Json.Member("card", job.card), Json.Member("held", job.held ?? .null),
            Json.Member("vitals", .string(job.vitals)), Json.Member("now", .string(nowText())),
        ])
        guard let request = asked["request"], asked["signingInput"]?.string != nil else {
            return asked["jobPass"].flatMap { $0.members == nil ? nil : $0 }
        }
        let sent = try Job.ask("job.passSend", [
            Json.Member("request", request), Json.Member("signature", try signature(of: asked, by: self)),
            Json.Member("card", job.card),
        ])
        let answer = try job.store.post("/job-pass", sent["body"] ?? .null)
        let taken = try Job.ask("job.passTake", [
            Json.Member("answer", answer), Json.Member("agent", .string(did)), Json.Member("key", key),
            Json.Member("card", job.card),
        ])
        guard let pass = taken["jobPass"], pass.members != nil else {
            throw VouchError.Core(
                message: answer["reasons"]?.strings?.first ?? "its answer holds no pass for this agent")
        }
        job.held = pass
        return pass
    }

    /// The session proof of the signed call `credential`, by this agent's
    /// session key: what a call under a card counted at a vitals service needs
    /// beside its job pass. Nil before
    /// ``startHeartbeats(at:card:every:network:onProblem:)``. New in 5.1.0.
    public func sessionProof(_ credential: String) throws -> String? {
        guard let beats = runningBeats else { return nil }
        beats.jobLock.lock()
        let seed = beats.job?.key?["sessionSeed"]
        beats.jobLock.unlock()
        guard let seed = seed else { return nil }
        return try Job.ask("job.sessionProofBuild", [
            Json.Member("call", try given(credential, "the credential")), Json.Member("sessionSeed", seed),
            Json.Member("created", .string(nowText())),
        ])["sessionProof"]?.text
    }

    /// What goes with a call under a job card that a vitals service counts:
    /// its job pass and its session proof, each nil when there is none.
    internal func passesFor(_ credential: String) throws -> (livePass: String?, sessionProof: String?) {
        guard runningBeats != nil, try Job.passContext(credential) != nil else { return (nil, nil) }
        return (jobPass(), try sessionProof(credential))
    }

    /// The latest live pass the heartbeat timer got, while it is valid, or nil.
    public var livePass: String? {
        registry.lock()
        let beats = beatsByDid[did]
        registry.unlock()
        guard let latest = beats?.livePass,
              let until = (try? parsed(latest))?["validUntil"]?.string,
              let end = try? ProtocolTime.parseProtocolTime(until),
              Double(end.epochSeconds) + Double(end.nanos) / 1e9 > Date().timeIntervalSince1970
        else { return nil }
        return latest
    }
}
