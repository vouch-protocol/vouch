import Foundation
import XCTest

@testable import VouchCore

/// The shared cases in test-vectors/http-call, played through HttpGuard.
final class HttpGuardTests: XCTestCase {
    private func vector() throws -> Json {
        var folder = URL(fileURLWithPath: #filePath)
        while folder.pathComponents.count > 1 {
            folder.deleteLastPathComponent()
            let file = folder.appendingPathComponent("test-vectors/http-call/vector.json")
            if let data = try? Data(contentsOf: file) { return try JsonReader.read(String(decoding: data, as: UTF8.self)) }
        }
        throw CoreError.Core(message: "test-vectors/http-call/vector.json is missing")
    }

    private func gate(_ did: String, _ allow: [String], _ target: String, _ maxBytes: Json) throws -> HttpGuard {
        let allowed = allow.map {
            Json.object([Json.Member("action", .string("*")), Json.Member("resource", .string($0))])
        }
        let document = Json.object([
            Json.Member("version", .number("1")), Json.Member("target", .string(target)),
            Json.Member("trust", .object([Json.Member("issuers", .array([.string(did)]))])),
            Json.Member(
                "rules", .array([.object([Json.Member("did", .string(did)), Json.Member("allow", .array(allowed))])])),
            Json.Member("checks", .object([Json.Member("revocation", .bool(false))])),
            Json.Member("credential", .object([Json.Member("maxBytes", maxBytes)])),
        ])
        return HttpGuard(
            try Guard(try Policy.parse(document.text), replayStore: MemoryReplayStore(), log: { _ in }))
    }

    func testTheSharedCasesGiveTheSameAnswers() throws {
        let vector = try vector()
        let action = vector["action"]!.string!, target = vector["target"]!.string!
        guard case .array(let cases)? = vector["cases"] else { return XCTFail("no cases") }
        XCTAssertGreaterThanOrEqual(cases.count, 60)
        for item in cases {
            let name = item["name"]!.string!
            let agent = try VouchAgent.create()
            let credential = try agent.sign(action: action, target: target, resource: item["sign"]!.string!)
            let request = item["request"]!, routeOf = item["route"]!, want = item["expect"]!
            guard case .array(let lines)? = request["headers"] else { return XCTFail(name) }
            var headers: [(name: String, value: String)] = lines.map {
                let pair = $0.strings!
                return (pair[0], pair[1])
            }
            let copies = ["header": 1, "twice": 2][item["credential"]!.string!] ?? 0
            for _ in 0..<copies { headers.append(("Vouch-Credential", credential)) }
            let server = request["server"]!
            guard case .number(let port)? = server["port"] else { return XCTFail(name) }
            let body = Data((request["body"]?.string ?? "").utf8)
            let call = HttpCall(
                method: request["method"]!.string!, scheme: request["scheme"]!.string!,
                target: request["target"]!.string!, headers: headers, server: (server["host"]!.string!, Int(port)!),
                readBody: { max in body.prefix(max + 1) })
            var params: [String: String] = [:]
            for member in routeOf["params"]!.members! { params[member.name] = member.value.string! }
            var bindBody = true
            if case .bool(let bind)? = routeOf["bindBody"] { bindBody = bind }
            let route = HttpRoute(
                action: action, resource: routeOf["resource"]?.string, params: params, bindBody: bindBody)
            let got = try gate(agent.did, item["allow"]!.strings!, target, vector["maxBytes"]!).check(call, route)
            guard case .bool(let allowed)? = want["allowed"] else { return XCTFail(name) }
            XCTAssertEqual(got.allowed, allowed, "\(name): \(got.decision.reason ?? "") \(got.decision.detail ?? "")")
            if got.allowed { continue }
            XCTAssertEqual(got.decision.reason, want["reason"]?.string, name)
            XCTAssertEqual(got.decision.detail, want["detail"]?.string, name)
            guard case .number(let status)? = want["status"] else { return XCTFail(name) }
            XCTAssertEqual(got.status, Int(status), name)
            XCTAssertTrue(got.body.hasPrefix(#"{"error":"refused","reason":"#), name)
        }
    }

    func testAPostWithNoBodyReaderIsRefused() throws {
        let agent = try VouchAgent.create()
        let call = HttpCall(method: "POST", scheme: "https", target: "/items", headers: [("Host", "api.example")])
        let got = try gate(agent.did, ["**"], "api", .number("4096")).check(call, HttpRoute(action: "call"))
        XCTAssertFalse(got.allowed)
        XCTAssertEqual(got.decision.detail, "the request's body did not reach the guard")
    }
}
