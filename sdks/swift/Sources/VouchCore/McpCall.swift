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
    /// invoice_id, query and table that is not null, else the function's name.
    public var resource: String?
    /// The argument that holds what a call spends.
    public var amount: String?
    public var parentCredential: String?
    public var validSeconds: Int?
    /// Called with each credential and tool name before the function runs.
    public var onSigned: ((String, String) -> Void)?
    /// Sign each call with the post-quantum keys too. Default: true. False
    /// signs with the Ed25519 key alone, as an identity with no ML-DSA key, or
    /// one whose key is held elsewhere, must.
    public var postQuantum: Bool

    public init(target: String? = nil, resource: String? = nil, amount: String? = nil,
                parentCredential: String? = nil, validSeconds: Int? = nil,
                onSigned: ((String, String) -> Void)? = nil, postQuantum: Bool = true) {
        self.target = target
        self.resource = resource
        self.amount = amount
        self.parentCredential = parentCredential
        self.validSeconds = validSeconds
        self.onSigned = onSigned
        self.postQuantum = postQuantum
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
        let found = try coreStore([Json.Member("fn", .string("grant")), Json.Member("did", .string(did))])
        guard let parent = found["parentCredential"], !parent.isNull else {
            return Grant(parent: nil, under: "", named: false)
        }
        return Grant(parent: parent, under: " under the grant VOUCH_GRANT names", named: false)
    }

    // Sign the core's "sign" object. The grant VOUCH_GRANT names is read where
    // every credential is made, so only a grant the caller named goes in.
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
                       target: String?, parentCredential: String?, postQuantum: Bool) throws -> String {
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
                credential = try signCall(sign, grant.named ? parentCredential : nil, postQuantum: postQuantum)
            } catch {
                throw CallNotSent(message: "\(start): it cannot be signed\(grant.under) (\(said(error)))")
            }
            let result = try session.callTool(ToolRequest(
                name: tool, arguments: sent, meta: "{\"com.vouch-protocol/credential\":\(credential)}",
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
                               _ options: SignToolsOptions, _ arguments: String) throws -> String {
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
        let credential: String
        do {
            credential = try signCall(sign, grant.named ? options.parentCredential : nil,
                                      postQuantum: options.postQuantum)
        } catch {
            throw SigningRefused(message: cannot + "it cannot be signed\(grant.under) (\(said(error)))")
        }
        options.onSigned?(credential, name)
        return try run(sent, credential)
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
            signed[name] = { arguments in try agent.runSigned(name, run, options, arguments) }
        }
        return signed
    }
}
