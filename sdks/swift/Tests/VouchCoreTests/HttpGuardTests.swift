import Foundation
import XCTest

@testable import VouchCore

/// A body that stops before its end.
private struct BrokenBody: Error {}

/// The shared cases in test-vectors/http-call, played through HttpGuard.
final class HttpGuardTests: XCTestCase {
    private func vector() throws -> Json {
        var folder = URL(fileURLWithPath: #filePath)
        while folder.pathComponents.count > 1 {
            folder.deleteLastPathComponent()
            let file = folder.appendingPathComponent("test-vectors/http-call/vector.json")
            if let data = try? Data(contentsOf: file) { return try JsonReader.read(String(decoding: data, as: UTF8.self)) }
        }
        throw VouchError.Core(message: "test-vectors/http-call/vector.json is missing")
    }

    private func der(_ pems: Json?) -> [Data] {
        (pems?.strings ?? []).map { pem in
            Data(base64Encoded: pem.split(separator: "\n").filter { !$0.hasPrefix("-----") }.joined())!
        }
    }

    /// The binding and the reader of a guard that checks the caller's workload: the
    /// signer binds itself to peer.spiffeId, and the guard reads certificates with
    /// peer.bundles.
    private func workload(_ keys: Ed25519KeyPair, _ peer: Json) throws -> (SpiffeBindings, PeerCertificate) {
        let did = keys.didKey
        let now = Date()
        let format = ISO8601DateFormatter()
        let binding = """
            {"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1"],
             "type":["VerifiableCredential","VouchSpiffeBinding"],
             "id":"urn:uuid:5f0c6f5e-8d2a-4f7e-9a51-0b6f2c1d7e42","issuer":"\(did)",
             "validFrom":"\(format.string(from: now - 60))","validUntil":"\(format.string(from: now + 3600))",
             "credentialSubject":{"id":"\(did)","spiffeId":"\(peer["spiffeId"]!.string!)","trustDomain":"example.org"}}
            """
        let signed = try Vouch.attachProof(
            binding, seed: keys.seed, verificationMethod: "\(did)#\(did.dropFirst("did:key:".count))",
            created: format.string(from: now))
        let bundles = Dictionary(uniqueKeysWithValues: peer["bundles"]!.members!.map { ($0.name, $0.value.strings!.joined()) })
        return (try SpiffeBindings(bindings: [signed]), try PeerCertificate(bundles: bundles))
    }

    /// A guard for one agent. It pins both of the agent's keys and asks for both
    /// proofs. With `workload`, it checks the caller's workload; the binding there
    /// carries the Ed25519 proof alone, so the guard takes that alone, as in
    /// GuardCallsTests.
    private func gate(
        _ agent: AgentIdentity, _ allow: [String], _ target: String, _ maxBytes: Json,
        _ workload: (SpiffeBindings, PeerCertificate)? = nil
    ) throws -> HttpGuard {
        let did = agent.did
        let allowed = allow.map {
            Json.object([Json.Member("action", .string("*")), Json.Member("resource", .string($0))])
        }
        var trust = [Json.Member("issuers", .array([.string(did)]))]
        var credential = [Json.Member("maxBytes", maxBytes)]
        if workload == nil {
            trust.append(Json.Member("keys", try JsonReader.read(try PinnedKeys.text(agent))))
        } else {
            credential.append(Json.Member("requirePostQuantum", .bool(false)))
        }
        let document = Json.object([
            Json.Member("version", .number("1")), Json.Member("target", .string(target)),
            Json.Member("trust", .object(trust)),
            Json.Member(
                "rules", .array([.object([Json.Member("did", .string(did)), Json.Member("allow", .array(allowed))])])),
            Json.Member("checks", .object([Json.Member("revocation", .bool(false))])),
            Json.Member("credential", .object(credential)),
        ])
        return HttpGuard(
            try Guard(
                try Policy.parse(document.text), replayStore: MemoryReplayStore(), spiffe: workload?.0,
                peerCertificate: workload?.1, log: { _ in }))
    }

    func testTheSharedCasesGiveTheSameAnswers() throws {
        let vector = try vector()
        let action = vector["action"]!.string!, target = vector["target"]!.string!
        guard case .array(let cases)? = vector["cases"] else { return XCTFail("no cases") }
        XCTAssertGreaterThanOrEqual(cases.count, 60)
        var workloadCases = 0
        for item in cases {
            let name = item["name"]!.string!
            let peer = item["peer"].flatMap { $0.isNull ? nil : $0 }
            let agent: AgentIdentity
            var checking: (SpiffeBindings, PeerCertificate)?
            let credential: String
            if peer == nil {
                // Both keys, both pinned, both proofs.
                agent = try AgentIdentity.create()
                var stated = SignOptions()
                if case .number(let amount)? = item["amount"] { stated.amount = Double(amount) }
                credential = try agent.sign(
                    action: action, target: target, resource: item["sign"]!.string!, options: stated)
            } else {
                // The workload binding is signed with the Ed25519 seed alone.
                let keys = try Vouch.generateEd25519()
                agent = AgentIdentity.load(did: keys.didKey, seed: keys.seed, publicKey: keys.publicKey)
                checking = try workload(keys, vector["peer"]!)
                credential = try agent.sign(
                    action: action, target: target, resource: item["sign"]!.string!,
                    options: SignOptions(postQuantum: false))
                workloadCases += 1
            }
            let request = item["request"]!, routeOf = item["route"]!, want = item["expect"]!
            guard case .array(let lines)? = request["headers"] else { return XCTFail(name) }
            var headers: [(name: String, value: String)] = lines.map {
                let pair = $0.strings!
                return (pair[0], pair[1])
            }
            let copies = ["header": 1, "twice": 2][item["credential"]!.string!] ?? 0
            for _ in 0..<copies { headers.append(("Vouch-Credential", credential)) }
            if item["credential"]!.string! == "long", case .number(let max)? = vector["maxBytes"] {
                headers.append(("Vouch-Credential", String(repeating: "x", count: Int(max)! + 1)))
            }
            let server = request["server"]!
            guard case .number(let port)? = server["port"] else { return XCTFail(name) }
            let sent = (request["body"]?.string ?? "").replacingOccurrences(of: "@credential@", with: credential)
            let body = Data(sent.utf8)
            let chain = peer.flatMap { $0["chain"] }.flatMap { $0.isNull ? nil : der($0) }
            let fails = request["bodyFails"] != nil
            let call = HttpCall(
                method: request["method"]!.string!, scheme: request["scheme"]!.string!,
                target: request["target"]!.string!, routePath: request["routePath"]?.string, headers: headers,
                server: (server["host"]!.string!, Int(port)!),
                readBody: { max in
                    if fails { throw BrokenBody() }
                    return body.prefix(max + 1)
                }, peerCertificate: chain)
            var params: [String: String] = [:]
            for member in routeOf["params"]!.members! { params[member.name] = member.value.string! }
            var bindBody = true
            if case .bool(let bind)? = routeOf["bindBody"] { bindBody = bind }
            var bodyHasNoAmount = false
            if case .bool(let none)? = routeOf["bodyHasNoAmount"] { bodyHasNoAmount = none }
            var bodyCredential = false
            if case .bool(let looks)? = routeOf["bodyCredential"] { bodyCredential = looks }
            let route = try HttpRoute(
                action: action, resource: routeOf["resource"]?.string, params: params, bindBody: bindBody,
                amount: routeOf["amount"]?.string, bodyHasNoAmount: bodyHasNoAmount,
                bodyCredential: bodyCredential)
            let http = try gate(agent, item["allow"]!.strings!, target, vector["maxBytes"]!, checking)
            if case .number(let sent)? = item["sent"] {
                for _ in 1..<Int(sent)! { XCTAssertTrue(http.check(call, route).allowed, name) }
            }
            let got = http.check(call, route)
            guard case .bool(let allowed)? = want["allowed"] else { return XCTFail(name) }
            XCTAssertEqual(got.allowed, allowed, "\(name): \(got.decision.reason ?? "") \(got.decision.detail ?? "")")
            if got.allowed, case .bool(let looked)? = want["lookedInBody"] {
                XCTAssertEqual(got.lookedInBody, looked, name)
            }
            if got.allowed || want["reason"] == nil { continue }
            XCTAssertEqual(got.decision.reason, want["reason"]?.string, name)
            XCTAssertEqual(got.decision.detail, want["detail"]?.string, name)
            guard case .number(let status)? = want["status"] else { return XCTFail(name) }
            XCTAssertEqual(got.status, Int(status), name)
            XCTAssertTrue(got.body.hasPrefix(#"{"error":"refused","reason":"#), name)
        }
        XCTAssertGreaterThanOrEqual(workloadCases, 6, "the cases with a client certificate")
    }

    func testAPostWithNoBodyReaderIsRefused() throws {
        let agent = try AgentIdentity.create()
        let call = HttpCall(method: "POST", scheme: "https", target: "/items", headers: [("Host", "api.example")])
        let got = try gate(agent, ["**"], "api", .number("4096")).check(call, try HttpRoute(action: "call"))
        XCTAssertFalse(got.allowed)
        XCTAssertEqual(got.decision.detail, "the request's body did not reach the guard")
    }

    func testABodyThatCannotBeReadIsRefused() throws {
        let agent = try AgentIdentity.create()
        let readers: [(Int) throws -> Data?] = [{ _ in nil }, { _ in throw BrokenBody() }]
        for reader in readers {
            let credential = try agent.sign(action: "call", target: "api", resource: "GET https://api.example/items")
            let call = HttpCall(
                method: "GET", scheme: "https", target: "/items",
                headers: [("Host", "api.example"), ("Vouch-Credential", credential)], readBody: reader)
            let got = try gate(agent, ["**"], "api", .number("4096")).check(call, try HttpRoute(action: "call"))
            XCTAssertFalse(got.allowed)
        }
    }

    func testARouteTakesAResourceThatCanWork() throws {
        guard case .array(let templates)? = try vector()["templates"] else { return XCTFail("no templates") }
        XCTAssertFalse(templates.isEmpty)
        for item in templates {
            let resource = item["resource"]!.string!
            guard case .bool(let works)? = item["works"] else { return XCTFail(resource) }
            XCTAssertEqual((try? HttpRoute(action: "call", resource: resource)) != nil, works, resource)
        }
        XCTAssertThrowsError(try HttpRoute(action: "call", amount: "query:"))
        XCTAssertThrowsError(try HttpRoute(action: "call", amount: "body:"))
        XCTAssertThrowsError(try HttpRoute(action: "call", amount: "path:"))
    }
}
