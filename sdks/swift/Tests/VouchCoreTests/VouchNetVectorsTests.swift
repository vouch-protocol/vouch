import Foundation
import XCTest
#if canImport(Glibc)
import Glibc
#else
import Darwin
#endif
@testable import VouchCore

/// The safe fetch and the sidecar client against the shared vectors:
/// test-vectors/safe-fetch, sidecar-client and sidecar-token-hosts.
final class VouchNetVectorsTests: XCTestCase {
    private func vector(_ path: String) throws -> Json {
        var folder = URL(fileURLWithPath: #filePath)
        repeat { folder.deleteLastPathComponent() } while folder.path != "/"
            && !FileManager.default.fileExists(atPath: folder.appendingPathComponent("test-vectors").path)
        let file = folder.appendingPathComponent("test-vectors/\(path)")
        return try JsonReader.read(String(contentsOf: file, encoding: .utf8))
    }

    private func list(_ value: Json?) -> [Json] {
        if case .array(let items)? = value { return items }
        return []
    }

    private func number(_ value: Json?) -> Int? {
        if case .number(let digits)? = value { return Int(digits) }
        return nil
    }

    private func flag(_ value: Json?) -> Bool {
        if case .bool(let yes)? = value { return yes }
        return false
    }

    // A network that never leaves this process: it keeps what was sent and
    // answers with `reply`.
    private final class Wire {
        var reply = Data()
        var requests: [Data] = []
        var dialed: [(ip: String, port: Int)] = []
        var secured: [String] = []

        func answer(_ next: Data) {
            reply = next
            requests = []
            dialed = []
            secured = []
        }

        func network(_ found: [String]) -> VouchNetwork {
            var out = VouchNetwork()
            out.resolve = { host in
                if host.contains("%") { throw SafeFetchError("the host could not be resolved") }
                return found
            }
            out.connect = { ip, port, _ in
                self.dialed.append((ip, port))
                return Stream(self)
            }
            out.tls = { stream, host in
                self.secured.append(host)
                return stream
            }
            return out
        }
    }

    private final class Stream: VouchStream {
        let wire: Wire
        var left: Data?
        init(_ wire: Wire) { self.wire = wire }
        func send(_ bytes: Data) throws {
            wire.requests.append(bytes)
            left = wire.reply
        }
        func receive() throws -> Data {
            defer { left = Data() }
            return left ?? Data()
        }
        func setTimeout(_ seconds: Double) {}
        func close() {}
    }

    private func ok(_ body: Data) -> Data {
        Data("HTTP/1.1 200 OK\r\nContent-Length: \(body.count)\r\n\r\n".utf8) + body
    }

    private let fetchedAt = [
        "document": "did:web:example.com",
        "log": "did:webvh:QmUy89VrfryQ254CeHZzQfmcKqByPoKNGqYykP3SeXuegQ:example.com",
        "statusList": "https://example.com/status/1",
    ]

    // The answer, or nil and why not.
    private func tried(_ kind: String, _ at: String, _ hosts: [String],
                       _ network: VouchNetwork) -> (got: String?, said: String?) {
        do {
            switch kind {
            case "document": return (try VouchFetch.safeFetchDidDocument(at, hosts: hosts, network: network), nil)
            case "log": return (try VouchFetch.safeFetchDidLog(at, hosts: hosts, network: network), nil)
            default: return (try VouchFetch.safeFetchJson(at, network: network), nil)
            }
        } catch {
            return (nil, (error as? SafeFetchError)?.message ?? "\(error)")
        }
    }

    private func parts(_ one: Json) -> Data {
        var out = Data()
        for part in list(one["parts"]) {
            let bytes = Data(base64Encoded: part["b64"]!.string!)!
            for _ in 0..<(number(part["count"]) ?? 1) { out.append(bytes) }
        }
        return out
    }

    private func sha256(_ data: Data) -> String {
        let k: [UInt32] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
        ]
        var h: [UInt32] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                           0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
        var message = [UInt8](data)
        let bits = UInt64(message.count) * 8
        message.append(0x80)
        while message.count % 64 != 56 { message.append(0) }
        for shift in stride(from: 56, through: 0, by: -8) { message.append(UInt8((bits >> UInt64(shift)) & 0xff)) }
        func turn(_ x: UInt32, _ n: UInt32) -> UInt32 { (x >> n) | (x << (32 - n)) }
        for start in stride(from: 0, to: message.count, by: 64) {
            var w = [UInt32](repeating: 0, count: 64)
            for i in 0..<16 {
                for j in 0..<4 { w[i] = (w[i] << 8) | UInt32(message[start + i * 4 + j]) }
            }
            for i in 16..<64 {
                let a = turn(w[i - 15], 7) ^ turn(w[i - 15], 18) ^ (w[i - 15] >> 3)
                let b = turn(w[i - 2], 17) ^ turn(w[i - 2], 19) ^ (w[i - 2] >> 10)
                w[i] = w[i - 16] &+ a &+ w[i - 7] &+ b
            }
            var v = h
            for i in 0..<64 {
                let s1 = turn(v[4], 6) ^ turn(v[4], 11) ^ turn(v[4], 25)
                let choose = (v[4] & v[5]) ^ (~v[4] & v[6])
                let one = v[7] &+ s1 &+ choose &+ k[i] &+ w[i]
                let s0 = turn(v[0], 2) ^ turn(v[0], 13) ^ turn(v[0], 22)
                let most = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2])
                v = [one &+ s0 &+ most, v[0], v[1], v[2], v[3] &+ one, v[4], v[5], v[6]]
            }
            for i in 0..<8 { h[i] = h[i] &+ v[i] }
        }
        return h.map { String(format: "%08x", $0) }.joined()
    }

    private func sameText(_ text: String, _ expect: Json, _ prefix: String) -> Bool {
        if let all = expect[prefix]?.string { return text == all }
        if let b64 = expect[prefix + "B64"]?.string { return Data(text.utf8) == Data(base64Encoded: b64) }
        return sha256(Data(text.utf8)) == expect[prefix + "Sha256"]?.string
    }

    func testSafeFetchUrls() throws {
        let wire = Wire()
        let file = try vector("safe-fetch/urls.json")
        let network = wire.network([file["lookedUp"]!.string!])
        for one in list(file["cases"]) {
            let name = one["name"]!.string!
            let kind = one["kind"]!.string!
            let expect = one["expect"]!
            // The status list's host list is a verifier setting, not part of this call.
            if kind == "statusList", one["hosts"] != nil { continue }
            wire.answer(ok(Data("{}".utf8)))
            let answer = tried(kind, (one["did"] ?? one["url"])!.string!, one["hosts"]?.strings ?? [], network)
            if let why = expect["refusal"]?.string {
                XCTAssertNil(answer.got, name)
                XCTAssertTrue(wire.dialed.isEmpty, name)
                if !flag(one["freeWords"]), expect["stage"]?.string != "lookup" {
                    XCTAssertEqual(answer.said, why, name)
                }
            } else if answer.got == nil {
                XCTAssertTrue(flag(one["mayRefuse"]), "\(name): \(answer.said ?? "")")
            } else {
                XCTAssertEqual(String(decoding: wire.requests[0], as: UTF8.self), expect["request"]?.string, name)
                XCTAssertEqual(wire.dialed[0].port, number(expect["port"]), name)
                XCTAssertEqual(wire.secured, [expect["host"]!.string!], name)
            }
        }
    }

    func testSafeFetchAddresses() throws {
        let wire = Wire()
        for one in list(try vector("safe-fetch/addresses.json")["cases"]) {
            let name = one["name"]!.string!
            let allowed = flag(one["expect"]?["allowed"])
            wire.answer(ok(Data("{}".utf8)))
            let answer = tried("statusList", "https://status.example/list", [],
                               wire.network(one["ips"]!.strings ?? []))
            if !(flag(one["mayRefuse"]) && answer.got == nil) {
                XCTAssertEqual(answer.got != nil, allowed, "\(name): \(answer.said ?? "")")
            }
            XCTAssertEqual(wire.dialed.isEmpty, answer.got == nil, name)
        }
    }

    func testSafeFetchAnswers() throws {
        let wire = Wire()
        let file = try vector("safe-fetch/answers.json")
        let network = wire.network(["93.184.215.14"])
        for one in list(file["answers"]) {
            let name = one["name"]!.string!
            let kind = one["kind"]!.string!
            let expect = one["expect"]!
            wire.answer(parts(one))
            let answer = tried(kind, fetchedAt[kind]!, [], network)
            if let why = expect["refusal"]?.string {
                XCTAssertEqual(answer.said, why, name)
            } else if number(expect["status"]) != 200 {
                XCTAssertNil(answer.got, name)
            } else if let got = answer.got {
                XCTAssertTrue(sameText(got, expect, "body"), name)
            } else {
                // Other bodies have rules of their own: see bodies.
                XCTAssertNotEqual(kind, "log", "\(name): \(answer.said ?? "")")
            }
        }
        for one in list(file["bodies"]) {
            let name = one["name"]!.string!
            let kind = one["kind"]!.string!
            let expect = one["expect"]!
            let may = flag(one["mayRefuse"])
            wire.answer(ok(parts(one)))
            let answer = tried(kind, fetchedAt[kind]!, [], network)
            if let why = expect["refusal"]?.string {
                if !may { XCTAssertEqual(answer.said, why, name) }
            } else if let got = answer.got {
                XCTAssertTrue(sameText(got, expect, "text"), name)
            } else {
                XCTAssertTrue(may, "\(name): \(answer.said ?? "")")
            }
        }
    }

    // A server that answers with no document or log did answer: a guard refuses
    // the agent, also with both of its keys pinned. An error page is a fetch that
    // failed, and then the pins count.
    func testAGuardTellsAnUnusableAnswerFromAFailedFetch() throws {
        let wire = Wire()
        let network = wire.network(["93.184.215.14"])
        let url = try XCTUnwrap(Bundle.module.url(forResource: "delegatee-keys", withExtension: "json"))
        let guards = list(try JsonReader.read(String(contentsOf: url, encoding: .utf8))["guards"])
        let down = Data("HTTP/1.1 500 Down\r\nContent-Length: 0\r\n\r\n".utf8)
        for (name, body) in [
            ("a-did-document-that-is-not-json-and-both-pins", Data("<html></html>".utf8)),
            ("a-did-log-that-is-an-empty-body-and-both-pins", Data([0xff])),
        ] {
            let given = try XCTUnwrap(guards.first { $0["name"]?.string == name })
            let now = try ProtocolTime.parseProtocolTime(XCTUnwrap(given["now"]?.string)).date
            var members: [Json.Member] = []
            for member in ["action", "arguments", "credential"] {
                members.append(Json.Member(member, try XCTUnwrap(given[member])))
            }
            for (reply, allowed) in [(ok(body), false), (down, true)] {
                wire.answer(reply)
                let gate = try Guard(
                    Policy.parse(XCTUnwrap(given["policy"]).text), replayStore: MemoryReplayStore(),
                    fetchDocument: { try VouchFetch.safeFetchDidDocument($0, hosts: [], network: network) },
                    fetchDidLog: { try VouchFetch.safeFetchDidLog($0, hosts: [], network: network) },
                    clock: { now }, log: { _ in }, audit: .off,
                    jobStore: MemoryJobStore(storeId: XCTUnwrap(given["storeId"]?.string)))
                let decision = gate.checkCall(Json.object(members).text)
                XCTAssertEqual(decision.allowed, allowed, "\(name): \(decision.reason ?? "")")
            }
        }
    }

    // Nil when this API cannot make the case's request.
    private func call(_ client: SidecarClient, _ one: Json) -> (() throws -> String)? {
        let body = one["body"]
        switch one["path"]!.string! {
        case "/health": return { try client.health() }
        case "/did": return { try client.did() }
        case "/pubkey": return { try client.publicKeys() }
        case "/sign/content": return { try client.signContent(body!["content"]!.string!) }
        case let path:
            guard let intent = body?["intent"] else { return nil }
            return {
                try client.sign(
                    intent.text, validSeconds: self.number(body?["validSeconds"]),
                    parentCredential: body?["parentCredential"]?.text,
                    reputationScore: self.number(body?["reputationScore"]),
                    credentialStatus: body?["credentialStatus"]?.text, postQuantum: path == "/sign/hybrid")
            }
        }
    }

    private func said(_ call: () throws -> String) -> String? {
        do {
            _ = try call()
            return nil
        } catch {
            return (error as? SidecarError)?.reason ?? "\(error)"
        }
    }

    private func sorted(_ value: Json) -> Json {
        switch value {
        case .object(let members):
            return .object(members.map { Json.Member($0.name, sorted($0.value)) }.sorted { $0.name < $1.name })
        case .array(let items): return .array(items.map(sorted))
        default: return value
        }
    }

    // The head byte for byte, the body as the same JSON.
    private func checkRequest(_ sent: Data, _ expected: Data, _ name: String) throws {
        func split(_ bytes: Data) -> (String, String) {
            let text = String(decoding: bytes, as: UTF8.self)
            let at = text.range(of: "\r\n\r\n")!.upperBound
            return (String(text[..<at]), String(text[at...]))
        }
        let (head, body) = split(sent)
        let (wantHead, wantBody) = split(expected)
        XCTAssertEqual(head, wantHead, name)
        if wantBody.isEmpty {
            XCTAssertEqual(body, "", name)
        } else {
            XCTAssertEqual(sorted(try JsonReader.read(body)).text, sorted(try JsonReader.read(wantBody)).text, name)
        }
    }

    func testSidecarClientAndTheSavedToken() throws {
        let home = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let folder = home.appendingPathComponent(".vouch")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        let file = folder.appendingPathComponent("sidecar-token")
        func save(_ token: String) throws {
            try Data("\(token)\n".utf8).write(to: file)
            chmod(file.path, 0o600)
        }
        let before = getenv("HOME").map { String(cString: $0) }
        setenv("HOME", home.path, 1)
        unsetenv("VOUCH_SIDECAR_TOKEN")
        unsetenv("VOUCH_SIDECAR_URL")
        defer {
            if let before = before { setenv("HOME", before, 1) }
            try? FileManager.default.removeItem(at: home)
        }

        let wire = Wire()
        let requests = try vector("sidecar-client/requests.json")
        let answer = Data(base64Encoded: requests["answer"]!.string!)!
        for one in list(requests["cases"]) {
            let name = one["name"]!.string!
            let expect = one["expect"]!
            let saved = flag(one["tokenSaved"])
            let token = one["token"]?.string
            if saved { try save(token!) }
            wire.answer(answer)
            let client = SidecarClient(url: one["url"]!.string!, token: saved ? nil : token ?? "",
                                       network: wire.network(["8.8.8.8", "10.0.0.5"]))
            guard let call = call(client, one) else { continue }
            let why = said(call)
            try? FileManager.default.removeItem(at: file)
            if let refusal = expect["refusal"]?.string {
                XCTAssertEqual(why, refusal, name)
                XCTAssertTrue(wire.dialed.isEmpty, name)
                continue
            }
            if flag(one["mayRefuse"]), why != nil { continue }
            guard why == nil, wire.requests.count == 1 else {
                XCTFail("\(name): \(why ?? "nothing sent")")
                continue
            }
            try checkRequest(wire.requests[0], Data(base64Encoded: expect["bytesB64"]!.string!)!, name)
            XCTAssertEqual(wire.dialed[0].port, number(expect["port"]), name)
            XCTAssertEqual(!wire.secured.isEmpty, flag(expect["tls"]), name)
            if flag(expect["privateOnly"]) { XCTAssertEqual(wire.dialed[0].ip, "10.0.0.5", name) }
        }

        // Whether the request that went out held the token. Nothing sent is no.
        func carries(_ url: String, _ token: String?) -> Bool {
            wire.answer(answer)
            let client = SidecarClient(url: url, token: token, network: wire.network(["10.0.0.5"]))
            _ = said { try client.health() }
            return wire.requests.contains { String(decoding: $0, as: UTF8.self).contains("Bearer t0k3n") }
        }
        for one in list(try vector("sidecar-token-hosts/vector.json")["cases"]) {
            let url = one["url"]!.string!
            let secure = "https" + url.dropFirst(4)
            let nearby = flag(one["nearby"])
            let here = flag(one["thisMachine"])
            XCTAssertEqual(carries(url, "t0k3n"), nearby, url)
            if nearby { XCTAssertTrue(carries(secure, "t0k3n"), secure) }
            try save("t0k3n")
            XCTAssertEqual(carries(url, nil), here, "\(url) (saved)")
            XCTAssertEqual(carries(secure, nil), here, "\(secure) (saved)")
            try FileManager.default.removeItem(at: file)
        }
    }
}
