import Foundation

/// One HTTP request, as your server received it (new in 5.1.0).
public struct HttpCall {
    /// `"GET"`, `"POST"` and so on.
    public var method: String
    /// `"http"` or `"https"`.
    public var scheme: String
    /// The path and query as the client sent them, such as `"/items?page=2"`. Behind
    /// a router that takes a prefix off, still the whole path.
    public var target: String
    /// The path your router matched, decoded, when it may differ from `target`. It
    /// must be the end of the target's path, or the request is refused.
    public var routePath: String?
    /// Every header line, in order.
    public var headers: [(name: String, value: String)]
    /// Your server's own host and port, for a request with no `Host` header.
    public var server: (host: String, port: Int)?
    /// Reads the body: give at most `max` bytes, plus one more when there is more, and
    /// empty data when the request has no body. Give nil, or throw, when the body
    /// cannot be read, or something read it before the guard: the request is then
    /// refused. Without it, a request that needs its body or says it has one is
    /// refused. Give it for every method: over HTTP/2 a GET can have a body that its
    /// headers do not mention, and the guard cannot see it.
    public var readBody: ((Int) throws -> Data?)?
    /// The client certificate your TLS layer verified, in DER, leaf first. A guard
    /// with a `peerCertificate` reader reads the caller's workload from it, and from
    /// nothing else.
    public var peerCertificate: [Data]?

    public init(
        method: String, scheme: String, target: String, routePath: String? = nil,
        headers: [(name: String, value: String)] = [], server: (host: String, port: Int)? = nil,
        readBody: ((Int) throws -> Data?)? = nil, peerCertificate: [Data]? = nil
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

/// What one route asks of a request (new in 5.1.0).
public struct HttpRoute {
    /// What a credential must name.
    public var action: String
    /// What the route acts on, such as `"reports"` or `"reports/{name}"`. Nil binds
    /// the method, the URL and, for a method that carries one, the body.
    public let resource: String?
    /// The route's path parameters.
    public var params: [String: String]
    /// Whether the default resource binds the body.
    public var bindBody: Bool
    /// What the request spends. `"total"` is the path parameter of that name in
    /// `params`, or else a member of the JSON body, or a query parameter on a GET.
    /// To say the place yourself, write `"path:total"`, `"body:total"` or
    /// `"query:total"`. Read it there and nowhere else in the handler.
    public let amount: String?
    /// Whether the handler never takes the amount from the body. Set it on a route
    /// with its amount in the URL that takes a body the guard cannot look into, such
    /// as an upload. Such a body is refused otherwise. A plain name is then a path
    /// parameter only. With `"body:total"` it changes nothing.
    public var bodyHasNoAmount: Bool
    /// Whether a route with a `resource` of its own, or with `bindBody` off, takes a
    /// credential from the JSON body too, as any other route does. The guard then
    /// reads every body to its end, and refuses one that is not plain JSON or is over
    /// the limit, a body sent with a GET, and a request that uses both places (new in
    /// 5.1.0).
    public var bodyCredential: Bool
    /// The header that carries the credential.
    public var header: String
    /// The header that carries a LivePass.
    public var livePassHeader: String

    /// Throws when the route could not work, such as with the resource
    /// `"files/{path...}"`.
    public init(
        action: String, resource: String? = nil, params: [String: String] = [:], bindBody: Bool = true,
        amount: String? = nil, bodyHasNoAmount: Bool = false, bodyCredential: Bool = false,
        header: String = "Vouch-Credential", livePassHeader: String = "Vouch-Live-Pass"
    ) throws {
        if resource != nil || amount != nil {
            let answer = try GuardCore().askGuard([
                Json.Member("fn", .string("httpRoute")), Json.Member("resource", .text(resource)),
                Json.Member("amount", .text(amount)),
            ])
            if let problem = answer["problem"]?.string { throw VouchError.Core(message: problem) }
        }
        self.action = action
        self.resource = resource
        self.params = params
        self.bindBody = bindBody
        self.amount = amount
        self.bodyHasNoAmount = bodyHasNoAmount
        self.bodyCredential = bodyCredential
        self.header = header
        self.livePassHeader = livePassHeader
    }
}

/// The answer on one request (new in 5.1.0).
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
    /// Whether the guard looked for a credential in the body. When it is false, nobody
    /// checked a `vouchProtocol` member there, so do not use one (new in 5.1.0).
    public let lookedInBody: Bool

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

/// Checks an HTTP request before its handler runs (new in 5.1.0).
///
///     let http = HttpGuard(gate)
///     let d = http.check(call, try HttpRoute(action: "charge", amount: "body:total"))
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
        var looked = false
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
                    let got: Data? = try call.readBody?(limit)
                    if let got = got, got.count <= limit {
                        read = got
                        body = .object([Json.Member("b64", .string(got.base64EncodedString()))])
                    } else {
                        body = .string(got != nil ? "tooLarge" : call.readBody == nil ? "gone" : "failed")
                    }
                    continue
                }
                if case .array(let advice)? = asked["advice"] {
                    for text in advice.compactMap(\.string) where advised.first(text) {
                        FileHandle.standardError.write(Data("Vouch Protocol: \(text)\n".utf8))
                    }
                }
                if asked["next"]?.string == "done" { return try gate.refusedByCore(asked) }
                if case .bool(let did)? = asked["lookedInBody"] { looked = did }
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
        return answer(spanned, route.action, read, looked)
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
                    Json.Member("bodyHasNoAmount", .bool(route.bodyHasNoAmount)),
                    Json.Member("bodyCredential", .bool(route.bodyCredential)),
                    Json.Member("amountLine", .string("amount: \"{}\"")),
                    Json.Member("header", .string(route.header)),
                    Json.Member("livePassHeader", .string(route.livePassHeader)),
                ])),
        ]
    }

    private func answer(_ decision: Decision, _ action: String, _ read: Data?, _ looked: Bool) -> HttpDecision {
        if decision.allowed {
            return HttpDecision(
                decision: decision, status: 200, contentType: "", body: "", requestBody: read, lookedInBody: looked)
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
            body: said?["body"]?.string ?? #"{"error":"refused"}"#, requestBody: read, lookedInBody: looked)
    }
}
