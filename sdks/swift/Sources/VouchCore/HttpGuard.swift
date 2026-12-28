import Foundation

/// One HTTP request, as your server received it (new in the next release).
public struct HttpCall {
    /// `"GET"`, `"POST"` and so on.
    public var method: String
    /// `"http"` or `"https"`.
    public var scheme: String
    /// The path and query as the client sent them, such as `"/items?page=2"`.
    public var target: String
    /// The path your router matched, decoded. Nil reads it from `target`.
    public var routePath: String?
    /// Every header line, in order.
    public var headers: [(name: String, value: String)]
    /// Your server's own host and port, for a request with no `Host` header.
    public var server: (host: String, port: Int)?
    /// Reads the body: give at most `max` bytes, plus one more when there is more,
    /// empty data when the request has no body, or nil when something read the body
    /// before the guard. Without it the guard takes the body as gone, so a method
    /// that binds its body is refused.
    public var readBody: ((Int) -> Data?)?
    /// The client certificate your TLS layer verified, in DER, leaf first. A guard
    /// with a `peerCertificate` reader reads the caller's workload from it, and from
    /// nothing else.
    public var peerCertificate: [Data]?

    public init(
        method: String, scheme: String, target: String, routePath: String? = nil,
        headers: [(name: String, value: String)] = [], server: (host: String, port: Int)? = nil,
        readBody: ((Int) -> Data?)? = nil, peerCertificate: [Data]? = nil
    ) {
        self.method = method
        self.scheme = scheme
        self.target = target
        self.routePath = routePath
        self.headers = headers
        self.server = server
        self.readBody = readBody
        self.peerCertificate = peerCertificate
    }
}

/// What one route asks of a request (new in the next release).
public struct HttpRoute {
    /// What a credential must name.
    public var action: String
    /// What the route acts on, such as `"reports"` or `"reports/{name}"`. Nil binds
    /// the method, the URL and, for a method that carries one, the body.
    public var resource: String?
    /// The route's path parameters.
    public var params: [String: String]
    /// Whether the default resource binds the body.
    public var bindBody: Bool
    /// What the request spends: a path parameter, a member of the JSON body, a
    /// query parameter, or `"query:name"`.
    public var amount: String?
    /// The header that carries the credential.
    public var header: String
    /// The header that carries a LivePass.
    public var livePassHeader: String

    public init(
        action: String, resource: String? = nil, params: [String: String] = [:], bindBody: Bool = true,
        amount: String? = nil, header: String = "Vouch-Credential", livePassHeader: String = "Vouch-Live-Pass"
    ) {
        self.action = action
        self.resource = resource
        self.params = params
        self.bindBody = bindBody
        self.amount = amount
        self.header = header
        self.livePassHeader = livePassHeader
    }
}

/// The answer on one request (new in the next release).
public struct HttpDecision {
    /// The guard's answer.
    public let decision: Decision
    /// 200 when allowed, else 401, 403, 413 or 503.
    public let status: Int
    /// The type of `body`. Empty when allowed.
    public let contentType: String
    /// The refusal to send back, as JSON text. Empty when allowed.
    public let body: String
    /// The bytes that were checked, when the guard read the body. Give these to the handler.
    public let requestBody: Data?

    /// Whether the handler may run.
    public var allowed: Bool { decision.allowed }
}

/// What route owners have been told, each thing once.
private final class Advised: @unchecked Sendable {
    private let lock = NSLock()
    private var said = Set<String>()

    func first(_ text: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return said.count < 1000 && said.insert(text).inserted
    }
}

private let advised = Advised()

/// Checks an HTTP request before its handler runs (new in the next release).
///
///     let http = HttpGuard(gate)
///     let d = http.check(call, HttpRoute(action: "charge", amount: "total"))
///     guard d.allowed else { return respond(d.status, d.contentType, d.body) }
///
/// The request is read by the core, the same way in every language: the host, the
/// path, the query and the body are checked, and what your router could read
/// another way is refused.
public struct HttpGuard: Sendable {
    private let gate: Guard

    public init(_ gate: Guard) {
        self.gate = gate
    }

    /// Whether `call` may run on `route`. It never throws: what goes wrong is a refusal.
    public func check(_ call: HttpCall, _ route: HttpRoute) -> HttpDecision {
        var read: Data?
        let path = call.target.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false).first ?? ""
        var seen = [
            Json.Member("action", .string(route.action)),
            Json.Member("logResource", .string("\(call.method) \(path)")),
        ]
        var sent = Json.object(seen)
        let decision = gate.settled({ seen }) {
            var body = Json.string("unread")
            for _ in 0..<2 {
                let asked = try gate.core.askGuard(request(call, route, body: body))
                if asked["next"]?.string == "body" {
                    guard case .number(let text)? = asked["limit"], let limit = Int(text) else {
                        throw GuardFailure.badAnswer
                    }
                    let got: Data? = call.readBody?(limit)
                    if let got = got, got.count <= limit {
                        read = got
                        body = .object([Json.Member("b64", .string(got.base64EncodedString()))])
                    } else {
                        body = .string(got == nil ? "gone" : "tooLarge")
                    }
                    continue
                }
                if case .array(let advice)? = asked["advice"] {
                    for text in advice.compactMap(\.string) where advised.first(text) {
                        FileHandle.standardError.write(Data("Vouch Protocol: \(text)\n".utf8))
                    }
                }
                if asked["next"]?.string == "done" { return try gate.refusedByCore(asked) }
                guard let made = asked["call"], let members = made.members else { throw GuardFailure.badAnswer }
                // The workload comes from the client certificate alone: the core
                // never reads one from the request.
                var checked = members
                if let id = try gate.readPeer(call.peerCertificate) {
                    checked.append(Json.Member("peerSpiffeId", .string(id)))
                }
                seen = Guard.shown(tool: .object(checked))
                sent = .object(checked)
                return try gate.decide(asked["credential"]?.string, .object(checked))
            }
            throw GuardFailure.badAnswer
        }
        let spanned = gate.spanned("http", sent) { decision }
        return answer(spanned, route.action, read)
    }

    /// The question `httpCall` answers.
    private func request(_ call: HttpCall, _ route: HttpRoute, body: Json) -> [Json.Member] {
        let server: Json =
            call.server.map {
                .object([Json.Member("host", .string($0.host)), Json.Member("port", .number(String($0.port)))])
            } ?? .null
        return [
            Json.Member("fn", .string("httpCall")), Json.Member("policy", .string(gate.policy.text)),
            Json.Member("action", .string(route.action)),
            Json.Member(
                "request",
                .object([
                    Json.Member("method", .string(call.method)), Json.Member("scheme", .string(call.scheme)),
                    Json.Member("target", .string(call.target)), Json.Member("routePath", .text(call.routePath)),
                    Json.Member(
                        "headers", .array(call.headers.map { .array([.string($0.name), .string($0.value)]) })),
                    Json.Member("server", server), Json.Member("body", body),
                ])),
            Json.Member(
                "route",
                .object([
                    Json.Member("resource", .text(route.resource)),
                    Json.Member("params", .object(route.params.map { Json.Member($0.key, .string($0.value)) })),
                    Json.Member("bindBody", .bool(route.bindBody)), Json.Member("amount", .text(route.amount)),
                    Json.Member("header", .string(route.header)),
                    Json.Member("livePassHeader", .string(route.livePassHeader)),
                ])),
        ]
    }

    private func answer(_ decision: Decision, _ action: String, _ read: Data?) -> HttpDecision {
        if decision.allowed {
            return HttpDecision(decision: decision, status: 200, contentType: "", body: "", requestBody: read)
        }
        let said = try? gate.core.askGuard([
            Json.Member("fn", .string("httpAnswer")),
            Json.Member(
                "decision",
                .object([
                    Json.Member("reason", .text(decision.reason)), Json.Member("detail", .text(decision.detail)),
                ])),
            Json.Member("action", .string(action)),
        ])
        var status = 403
        if case .number(let text)? = said?["status"], let number = Int(text) { status = number }
        return HttpDecision(
            decision: decision, status: status, contentType: said?["contentType"]?.string ?? "application/json",
            body: said?["body"]?.string ?? #"{"error":"refused"}"#, requestBody: read)
    }
}
