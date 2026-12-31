import Foundation

/// A call to a guarded MCP server that was not sent, so the server never saw it.
public struct CallNotSent: Error, CustomStringConvertible {
    public let message: String
    public var description: String { message }
    /// What to do next, or nil.
    public var help: String? { Vouch.help(forReason: message) }
}

/// A function that was not run, because its call could not be signed.
public struct SigningRefused: Error, CustomStringConvertible {
    public let message: String
    public var description: String { message }
    /// What to do next, or nil.
    public var help: String? { Vouch.help(forReason: message) }
}

/// One tools/call to send. Every text is JSON.
public struct ToolRequest: Sendable {
    public let name: String
    /// The arguments, exactly as they were signed.
    public let arguments: String
    /// The `_meta`, which holds the credential.
    public let meta: String
    /// The answers to what the tool asked for, on a later round.
    public let inputResponses: String?
    /// The server's requestState, on a later round.
    public let requestState: String?
}

/// Your MCP connection to one server. Keep one for the whole session: what the
/// server published first is remembered in it.
public final class McpSession {
    let listTools: (String?) throws -> String
    let callTool: (ToolRequest) throws -> String
    let answerInput: ((String) throws -> String)?
    var seen: String?
    let lock = NSLock()

    /// - Parameters:
    ///   - listTools: the result of tools/list for a cursor (nil for the first page).
    ///   - callTool: sends one call and gives its result.
    ///   - answerInput: on MCP 2.x, turns inputRequests into inputResponses.
    ///     Each later round is signed afresh.
    public init(
        listTools: @escaping (String?) throws -> String,
        callTool: @escaping (ToolRequest) throws -> String,
        answerInput: ((String) throws -> String)? = nil
    ) {
        self.listTools = listTools
        self.callTool = callTool
        self.answerInput = answerInput
    }
}

/// What ``VouchTools/signTools(_:_:options:)`` signs each call for.
public struct SignToolsOptions {
    /// A template for the target. Left out, it is the grant's target, else the first of the arguments
    /// target, url, endpoint, to, host and service that is text, else agent:tool-call.
    public var target: String?
    /// A template for the resource. Left out, it is the first of the arguments resource, path, id,
    /// invoice_id, query and table that is not null, else the function's name. It is not used under a
    /// job card: a call there signs the hash of its own arguments.
    public var resource: String?
    /// The argument that holds what a call spends.
    public var amount: String?
    /// The grant, or grant chain, to sign under, as JSON. Left out, it is the one the agent holds (a
    /// helper's), else the one VOUCH_GRANT names. A call the job card does not allow does not run.
    public var parentCredential: String?
    public var validSeconds: Int?
    /// Called with each credential and tool name before the function runs.
    public var onSigned: ((String, String) -> Void)?
    /// Sign each call with the post-quantum keys too. Default: true. False
    /// signs with the Ed25519 key alone, as an identity with no ML-DSA key, or
    /// one whose key is held elsewhere, must. Left out, so does a call under a
    /// job card by an agent `helper` made.
    public var postQuantum: Bool {
        get { postQuantumChosen ?? true }
        set { postQuantumChosen = newValue }
    }
    // What the caller set, or nil when it is left to the core.
    var postQuantumChosen: Bool?
    /// A guard that checks each call under a job card right here, after it is
    /// signed and before the function runs, so the card's limits hold for a
    /// function in this process. Leave it out when a server with its own guard
    /// checks the call: it would be counted twice. New in 5.1.0.
    public var `guard`: Guard?

    public init(target: String? = nil, resource: String? = nil, amount: String? = nil,
                parentCredential: String? = nil, validSeconds: Int? = nil,
                onSigned: ((String, String) -> Void)? = nil, postQuantum: Bool? = nil) {
        self.target = target
        self.resource = resource
        self.amount = amount
        self.parentCredential = parentCredential
        self.validSeconds = validSeconds
        self.onSigned = onSigned
        self.postQuantumChosen = postQuantum
    }
}

/// One call of the core's identity rules, its refusal given back.
func coreRule(_ members: [Json.Member]) throws -> Json {
    try JsonReader.read(identityRules(requestJson: Json.object(members).text))
}

func coreStore(_ members: [Json.Member]) throws -> Json {
    let answer = try JsonReader.read(identityStore(requestJson: Json.object(members).text))
    if let refused = answer["refusal"]?.string { throw VouchError.Core(message: refused) }
    return answer
}

/// The text of an error from the core, as it was said.
func said(_ error: Error) -> String {
    if case VouchError.Core(let message) = error { return message }
    return String(describing: error)
}

private func readObject(_ text: String) -> Json? {
    guard let value = try? JsonReader.read(text), value.members != nil else { return nil }
    return value
}

private func optional(_ name: String, _ value: String?) -> [Json.Member] {
    value.map { [Json.Member(name, .string($0))] } ?? []
}

private func count(_ value: Json?) -> Int {
    if case .number(let digits)? = value { return Int(digits) ?? 0 }
    return 0
}

// The core's own answer: does this call carry both proofs?
private func signsBoth(_ answer: Json) -> Bool {
    if case .bool(false)? = answer["postQuantum"] { return false }
    return true
}

// Which signed function this is.
private final class SignedFunction {}

// What one call went through so far, on its own thread: the signed functions,
// the guards that let it through, and the refusal of one that did not.
private final class Passage {
    var tools: [SignedFunction] = []
    var guards: [Guard] = []
    var refused: SigningRefused?
}

// A call that a guard here let through and counted, while its function runs.
// Another signed function inside it that makes the same call is that call: it
// runs with the same credential, a guard that checked it is not asked again, and
// another guard checks it without counting it twice in the same store. It is
// good for one call, so a second one counts, and so does a function that calls
// itself. It is kept for the thread the function runs on.
private final class CheckedCall {
    private let call: String
    let outer: CheckedCall?
    var credential: String?
    private(set) var went = Passage()

    init(_ call: String, _ outer: CheckedCall?) {
        self.call = call
        self.outer = outer
    }

    static var current: CheckedCall? {
        get { Thread.current.threadDictionary["org.vouch-protocol.checked-call"] as? CheckedCall }
        set { Thread.current.threadDictionary["org.vouch-protocol.checked-call"] = newValue }
    }

    // The credential of this call when another signed function around this one had
    // it checked and counted.
    func handedOver(_ tool: SignedFunction) -> String? {
        var each = outer
        while let around = each {
            if around.call == call, !around.went.tools.contains(where: { $0 === tool }),
                let passed = around.credential {
                around.credential = nil
                went = around.went
                return passed
            }
            each = around.outer
        }
        return nil
    }
}

private struct Grant {
    let parent: Json?
    let under: String
    let named: Bool
}

extension AgentIdentity {
    private func grantUnder(_ given: String?) throws -> Grant {
        if let given = given, !given.isEmpty {
            guard let parent = try? JsonReader.read(given) else {
                throw VouchError.Core(message: "parent_credential is not valid JSON")
            }
            return Grant(parent: parent, under: " under the grant", named: true)
        }
        if let held = held {
            return Grant(parent: try JsonReader.read(held), under: " under the grant", named: true)
        }
        let found = try coreStore([Json.Member("fn", .string("grant")), Json.Member("did", .string(did))])
        guard let parent = found["parentCredential"], !parent.isNull else {
            return Grant(parent: nil, under: "", named: false)
        }
        return Grant(parent: parent, under: " under the grant VOUCH_GRANT names", named: false)
    }

    // Sign the core's "sign" object. The grant held and the one VOUCH_GRANT names
    // are read where every credential is made, so only a grant the caller named
    // goes in.
    private func signCall(_ sign: Json, _ parentCredential: String?, postQuantum: Bool) throws -> String {
        let kept = (sign.members ?? []).filter {
            ["action", "target", "resource", "amount"].contains($0.name) && !$0.value.isNull
        }
        guard let what = try JSONSerialization.jsonObject(with: Data(Json.object(kept).text.utf8)) as? [String: Any]
        else { throw VouchError.Core(message: "nothing was signed") }
        let seconds = count(sign["validSeconds"])
        return try made(what, validSeconds: seconds > 0 ? Int64(seconds) : nil, reputationScore: nil,
                        parentCredential: parentCredential, postQuantum: postQuantum)
    }

    func callOnSession(_ session: McpSession, _ tool: String, arguments: String,
                       target: String?, parentCredential: String?, postQuantum: Bool?) throws -> String {
        let notSent = "\(tool) was not sent: "
        if tool.isEmpty { throw CallNotSent(message: "call() takes the tool's name as text, such as \"read_customer\"") }
        guard let sentArguments = readObject(arguments) else {
            throw CallNotSent(message: notSent + "an argument has no JSON form (expected a JSON object)")
        }
        let grant: Grant
        do {
            grant = try grantUnder(parentCredential)
        } catch {
            throw CallNotSent(message: notSent + said(error))
        }
        session.lock.lock()
        defer { session.lock.unlock() }
        var answer: Json
        var listed = false
        while true {
            var request: [Json.Member] = [
                Json.Member("fn", .string("toolCall")), Json.Member("tool", .string(tool)),
                Json.Member("arguments", sentArguments), Json.Member("listed", .bool(listed)),
                Json.Member("postQuantum", postQuantum.map { .bool($0) } ?? .null),
                Json.Member("helper", .bool(isHelper)),
            ]
            request += optional("seen", session.seen) + optional("target", target)
            if let parent = grant.parent { request.append(Json.Member("parentCredential", parent)) }
            do {
                answer = try coreRule(request)
            } catch {
                throw CallNotSent(message: notSent + said(error))
            }
            if let why = answer["refusal"]?.string { throw CallNotSent(message: why) }
            if listed || answer["list"] == nil { break }
            try readListing(session, tool)
            listed = true
        }

        guard let sign = answer["sign"], let rounds = answer["rounds"], let sent = answer["arguments"]?.text else {
            throw CallNotSent(message: notSent + "the core gave nothing to sign")
        }
        var responses: String?
        var state: String?
        var withoutAnswers = 0
        var round = 1
        while true {
            if round > 1, responses == nil { withoutAnswers += 1 }
            if round > count(rounds["most"]) || withoutAnswers > count(rounds["mostWithoutAnswers"]) {
                throw CallNotSent(message: rounds["tooMany"]?.string ?? notSent + "too many rounds")
            }
            let start = round == 1 ? "\(tool) was not sent" : rounds["notSent"]?.string ?? "\(tool) was not sent"
            let credential: String
            do {
                credential = try signCall(sign, parentCredential, postQuantum: signsBoth(answer))
            } catch {
                throw CallNotSent(message: "\(start): it cannot be signed\(grant.under) (\(said(error)))")
            }
            let (livePass, sessionProof) = try passesFor(credential)
            let meta = "{\"com.vouch-protocol/credential\":\(credential)"
                + (livePass.map { ",\"com.vouch-protocol/live-pass\":\($0)" } ?? "")
                + (sessionProof.map { ",\"com.vouch-protocol/session-proof\":\($0)" } ?? "") + "}"
            let result = try session.callTool(ToolRequest(
                name: tool, arguments: sent, meta: meta,
                inputResponses: responses, requestState: state))
            guard let answerInput = session.answerInput, let reply = readObject(result),
                  reply["resultType"]?.string == "input_required"
            else { return result }
            responses = nil
            if let asked = reply["inputRequests"], let members = asked.members, !members.isEmpty {
                let answered = try answerInput(asked.text)
                if answered != "{}" { responses = answered }
            }
            state = reply["requestState"]?.string
            round += 1
        }
    }

    private func readListing(_ session: McpSession, _ tool: String) throws {
        var listing: String?
        var cursor: String?
        while true {
            guard let page = readObject(try session.listTools(cursor)) else {
                throw CallNotSent(message: "\(tool) was not sent: the tool list cannot be read")
            }
            let next = page["nextCursor"]?.string.flatMap { $0.isEmpty ? nil : $0 }
            var request: [Json.Member] = [Json.Member("fn", .string("readListing"))]
            request += optional("seen", session.seen) + optional("listing", listing)
            let tools = page["tools"].flatMap { $0.isNull ? nil : $0 } ?? .array([])
            request += [Json.Member("tools", tools), Json.Member("last", .bool(next == nil)),
                        Json.Member("tool", .string(tool))]
            let answer: Json
            do {
                answer = try coreRule(request)
            } catch {
                throw CallNotSent(message: "\(tool) was not sent: \(said(error))")
            }
            if let why = answer["refusal"]?.string { throw CallNotSent(message: why) }
            guard let following = next else {
                session.seen = answer["seen"]?.string
                return
            }
            listing = answer["listing"]?.string
            cursor = following
        }
    }

    fileprivate func runSigned(_ name: String, _ run: (String, String) throws -> String,
                               _ options: SignToolsOptions, _ arguments: String,
                               _ tool: SignedFunction) throws -> String {
        let cannot = "\(name) was not run: "
        guard let given = readObject(arguments) else {
            throw SigningRefused(message: cannot + "an argument has no JSON form (expected a JSON object)")
        }
        let grant: Grant
        let answer: Json
        do {
            grant = try grantUnder(options.parentCredential)
            var request: [Json.Member] = [
                Json.Member("fn", .string("functionCall")), Json.Member("name", .string(name)),
                Json.Member("arguments", given),
                Json.Member("grantFromEnvironment", .bool(grant.parent != nil && !grant.named)),
                Json.Member("postQuantum", options.postQuantumChosen.map { .bool($0) } ?? .null),
                Json.Member("helper", .bool(isHelper)),
                Json.Member("guard", .bool(options.guard != nil)),
            ]
            request += optional("target", options.target) + optional("resource", options.resource)
            request += optional("amount", options.amount)
            if let parent = grant.parent { request.append(Json.Member("parentCredential", parent)) }
            if let seconds = options.validSeconds {
                request.append(Json.Member("validSeconds", .number(String(seconds))))
            }
            answer = try coreRule(request)
        } catch {
            throw SigningRefused(message: cannot + said(error))
        }
        if let why = answer["refusal"]?.string { throw SigningRefused(message: why) }
        guard let sign = answer["sign"], let sent = answer["arguments"]?.text else {
            throw SigningRefused(message: cannot + "the core gave nothing to sign")
        }
        var call: CheckedCall?
        var passed: String?
        if options.guard != nil {
            // How long the credential lasts does not make it another call.
            let same = Json.object((sign.members ?? []).filter { $0.name != "validSeconds" }).text
            let made = CheckedCall(did + (grant.parent?.text ?? "") + same, CheckedCall.current)
            passed = made.handedOver(tool)
            call = made
        }
        let counted = passed != nil
        let credential: String
        do {
            credential = try passed ?? signCall(sign, options.parentCredential, postQuantum: signsBoth(answer))
        } catch {
            throw SigningRefused(message: cannot + "it cannot be signed\(grant.under) (\(said(error)))")
        }
        if !counted { options.onSigned?(credential, name) }
        if let here = options.guard, let went = call?.went, !went.guards.contains(where: { $0 === here }) {
            let request = "{\"action\":\(Json.string(name).text),\"arguments\":\(sent),\"credential\":\(credential)}"
            let (livePass, sessionProof) = try passesFor(credential)
            let decision = here.checkCall(
                request, livePass: livePass, sessionProof: sessionProof, after: went.guards)
            if !decision.allowed {
                let detail = decision.detail.map { " (\($0))" } ?? ""
                let still = counted ? ". Another guard let it through first, so the call still counts" : ""
                let refusal = SigningRefused(
                    message: cannot + "the guard refused it: \(decision.reason ?? "")\(detail)\(still)")
                went.refused = refusal
                throw refusal
            }
        }
        guard let checked = call, let here = options.guard else { return try run(sent, credential) }
        checked.went.tools.append(tool)
        if !checked.went.guards.contains(where: { $0 === here }) { checked.went.guards.append(here) }
        checked.credential = credential
        CheckedCall.current = checked
        defer {
            checked.credential = nil
            CheckedCall.current = checked.outer
        }
        let result: String
        do {
            result = try run(sent, credential)
        } catch {
            // The function's own error goes on. The log says that the call still counts.
            // A function around this one, which counted the call, says it.
            if !counted, checked.went.refused == nil, let said = answer["counted"]?.string {
                FileHandle.standardError.write(Data(("Vouch Protocol: " + said + "\n").utf8))
            }
            throw error
        }
        // A function that a guard inside it refused this call gives no answer.
        if let refusal = checked.went.refused { throw refusal }
        return result
    }
}

/// Signs every call an agent's functions make.
public extension VouchTools {
    /// Wrap each function so that every call is signed by `agent` before it
    /// runs. Each takes its arguments as a JSON object and the credential of the
    /// call. A call that cannot be signed does not run.
    public static func signTools(
        _ agent: AgentIdentity,
        _ tools: [String: (String, String) throws -> String],
        options: SignToolsOptions = SignToolsOptions()
    ) -> [String: (String) throws -> String] {
        var signed: [String: (String) throws -> String] = [:]
        for (name, run) in tools {
            let tool = SignedFunction()
            signed[name] = { arguments in try agent.runSigned(name, run, options, arguments, tool) }
        }
        return signed
    }
}
