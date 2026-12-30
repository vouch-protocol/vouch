import Foundation
import XCTest
#if canImport(Glibc)
import Glibc
#else
import Darwin
#endif
@testable import VouchCore

final class VouchCallsTests: XCTestCase {
    override func setUp() {
        unsetenv("VOUCH_GRANT")
    }

    // A file of test-vectors, found from where this test file is.
    private func vectors(_ path: String) throws -> Json {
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

    // The Ed25519 key inside a did:key.
    private func publicKey(_ did: String) -> Data {
        let alphabet = Array("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")
        var bytes: [Int] = []
        for letter in did.dropFirst(9) {
            var carry = alphabet.firstIndex(of: letter)!
            for i in bytes.indices {
                carry += bytes[i] * 58
                bytes[i] = carry & 0xff
                carry >>= 8
            }
            while carry > 0 {
                bytes.append(carry & 0xff)
                carry >>= 8
            }
        }
        return Data(bytes.reversed().suffix(32).map { UInt8($0) })
    }

    private final class Pages {
        var pages: [Json] = []
        var sent: [ToolRequest] = []
    }

    private func session(_ state: Pages, answers: @escaping (Int) -> String = { _ in "{}" },
                         rounds: Bool = false) -> McpSession {
        McpSession(
            listTools: { cursor in
                let at = cursor.flatMap(Int.init) ?? 0
                var tools: [Json] = []
                for one in self.list(state.pages[at]) {
                    if case .number(let many)? = one["manyTools"] {
                        for i in 0..<Int(many)! {
                            tools.append(try JsonReader.read("{\"name\":\"t\(i)\",\"inputSchema\":{\"type\":\"object\"},"
                                + "\"_meta\":{\"com.vouch-protocol/intent\":{\"arguments\":\"all\"}}}"))
                        }
                    } else {
                        tools.append(one)
                    }
                }
                var page = [Json.Member("tools", .array(tools))]
                if at + 1 < state.pages.count { page.append(Json.Member("nextCursor", .string(String(at + 1)))) }
                return Json.object(page).text
            },
            callTool: { request in
                state.sent.append(request)
                return answers(state.sent.count)
            },
            answerInput: rounds ? { _ in "{\"q\":{\"action\":\"accept\"}}" } : nil)
    }

    // Equal as values: 1e21 and 1e+21 are one number.
    private func same(_ a: Json, _ b: Json) -> Bool {
        switch (a, b) {
        case (.number(let x), .number(let y)): return Double(x) == Double(y)
        case (.object(let x), .object(let y)):
            return x.count == y.count && x.allSatisfy { one in b[one.name].map { same(one.value, $0) } ?? false }
        case (.array(let x), .array(let y)): return x.count == y.count && zip(x, y).allSatisfy { same($0, $1) }
        default: return a.text == b.text
        }
    }

    // The same calls sent as Python, with the same intent, and nothing sent
    // where Python sends nothing. A grant in the file was made at the file's own
    // time, so those cases are checked only where Python refuses.
    func testCallMatchesTheSharedVectors() throws {
        let vector = try vectors("mcp-call/vector.json")
        let did = vector["agent"]!.string!
        let agent = try AgentIdentity.load(
            did: did, seed: Data(base64Encoded: vector["agentSeed"]!.string!)!,
            publicKey: publicKey(did))
        var ran = 0
        for one in list(vector["cases"]) {
            let name = one["name"]!.string!
            let state = Pages()
            let connection = session(state)
            for call in list(one["calls"]) {
                state.pages = list(call["pages"])
                let expect = call["expect"]!
                let given = { (value: Json?) in value.map { !$0.isNull } ?? false }
                let refused = given(expect["refusal"]) || given(expect["mistake"])
                guard !given(call["argumentsText"]), let tool = call["tool"]?.string else { continue }
                if given(call["parentCredential"]) && !refused { continue }
                if call["target"]?.string == "" { continue }
                let before = state.sent.count
                ran += 1
                do {
                    _ = try agent.call(
                        connection, tool,
                        arguments: given(call["arguments"]) ? call["arguments"]!.text : "{}",
                        target: call["target"]?.string,
                        parentCredential: given(call["parentCredential"]) ? call["parentCredential"]!.text : nil,
                        // The shared agent holds the Ed25519 key alone.
                        postQuantum: false)
                } catch {
                    XCTAssertTrue(refused, "\(name): \(error)")
                    XCTAssertEqual(before, state.sent.count, name)
                    continue
                }
                XCTAssertFalse(refused, "\(name): sent, and Python refuses")
                if refused { continue }
                let intent = try JsonReader.read(state.sent.last!.meta)["com.vouch-protocol/credential"]!["credentialSubject"]!["intent"]!
                for want in expect["sign"]?.members ?? [] where want.name != "validSeconds" {
                    XCTAssertTrue(intent[want.name].map { same(want.value, $0) } ?? false, "\(name): \(want.name)")
                }
                if let wanted = expect["arguments"] {
                    XCTAssertTrue(same(wanted, try JsonReader.read(state.sent.last!.arguments)), name)
                }
            }
        }
        XCTAssertGreaterThan(ran, 100)
    }

    func testCallSignsEachRoundAndStopsOutsideTheGrant() throws {
        let boss = try AgentIdentity.create()
        let agent = try AgentIdentity.create()
        let grant = try boss.delegate(to: agent.did, action: "read", target: "crm", resource: "customers")
        let state = Pages()
        state.pages = list(try JsonReader.read(
            "[[{\"name\":\"read\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"string\"}}},"
            + "\"_meta\":{\"com.vouch-protocol/intent\":{\"resource\":\"customers/{id}\"}}}]]"))
        let connection = session(state, answers: { n in
            n < 3 ? "{\"resultType\":\"input_required\",\"inputRequests\":{\"q\":{}},\"requestState\":\"s\(n)\"}" : "{}"
        }, rounds: true)
        _ = try agent.call(connection, "read", arguments: "{\"id\":\"7\"}", parentCredential: grant)
        XCTAssertEqual(state.sent.count, 3)
        XCTAssertNotEqual(state.sent[0].meta, state.sent[1].meta)
        XCTAssertEqual(state.sent[2].requestState, "s2")
        state.sent = []
        for bad in ["{\"id\":\"../7\"}", "[1]", "{\"id\":\"1\",\"id\":\"2\"}", "nonsense"] {
            XCTAssertThrowsError(try agent.call(connection, "read", arguments: bad, parentCredential: grant), bad) {
                XCTAssertTrue($0 is CallNotSent, "\($0)")
            }
        }
        XCTAssertTrue(state.sent.isEmpty)
        let asking = session(state, answers: { _ in "{\"resultType\":\"input_required\",\"requestState\":\"s\"}" },
                             rounds: true)
        XCTAssertThrowsError(try agent.call(asking, "read", arguments: "{\"id\":\"7\"}", target: "crm"))
        XCTAssertEqual(state.sent.count, 2)
    }

    func testSignToolsRunsOnlyWhatIsSigned() throws {
        let agent = try AgentIdentity.create()
        var ran: [String] = []
        let tools = VouchTools.signTools(
            agent,
            ["pay": { arguments, credential in
                ran.append(credential)
                return arguments
            }],
            options: SignToolsOptions(target: "billing", resource: "invoices/{invoice}", amount: "cost"))
        _ = try tools["pay"]!("{\"invoice\":\"42\",\"cost\":10}")
        let intent = try JsonReader.read(ran[0])["credentialSubject"]!["intent"]!
        XCTAssertEqual(intent["resource"]?.string, "invoices/42")
        for bad in ["{\"invoice\":\"42\"}", "{\"invoice\":\"42\",\"cost\":-1}", "{\"cost\":1}",
                    "{\"invoice\":\"*\",\"cost\":1}", "nonsense"] {
            XCTAssertThrowsError(try tools["pay"]!(bad), bad) { XCTAssertTrue($0 is SigningRefused, "\($0)") }
        }
        XCTAssertEqual(ran.count, 1)
    }

    // What Python's sign_tools signs (test-vectors/sign-tools).
    func testSignToolsMatchesThePythonVector() throws {
        let agent = try AgentIdentity.create()
        for one in list(try vectors("sign-tools/vector.json")["cases"]) {
            let name = one["name"]!.string!
            let tool = one["tool"]!.string!
            var signed: [String] = []
            let tools = VouchTools.signTools(
                agent,
                [tool: { arguments, credential in
                    signed.append(credential)
                    return arguments
                }],
                options: SignToolsOptions(target: one["target"]?.string, resource: one["resource"]?.string,
                                          amount: one["amount"]?.string))
            let expect = one["expect"]!
            if expect["refused"] != nil {
                XCTAssertThrowsError(try tools[tool]!(one["arguments"]!.text), name)
                continue
            }
            _ = try tools[tool]!(one["arguments"]!.text)
            let intent = try JsonReader.read(signed[0])["credentialSubject"]!["intent"]!
            for key in ["action", "target", "resource", "amount"] {
                XCTAssertEqual(intent[key]?.text, expect[key]?.text, "\(name): \(key)")
            }
        }
    }

    // A connection that answers with what it is told and keeps what was sent.
    private final class Scripted: VouchStream {
        var answer: Data
        var sent = Data()
        let record: (Data) -> Void
        init(_ answer: String, _ record: @escaping (Data) -> Void) {
            self.answer = Data(answer.utf8)
            self.record = record
        }
        func send(_ bytes: Data) throws { record(bytes) }
        func receive() throws -> Data {
            defer { answer = Data() }
            return answer
        }
        func setTimeout(_ seconds: Double) {}
        func close() {}
    }

    private final class Wire {
        var requests: [String] = []
        var dialed: [String] = []
        var secured: [String] = []
    }

    private func http(_ status: String, _ body: String, _ more: String = "") -> String {
        "HTTP/1.1 \(status)\r\nContent-Length: \(body.utf8.count)\r\n\(more)Connection: close\r\n\r\n\(body)"
    }

    // A network that never leaves this process.
    private func network(_ wire: Wire, _ found: [String], _ answer: String) -> VouchNetwork {
        var out = VouchNetwork()
        out.resolve = { _ in found }
        out.connect = { ip, _, _ in
            wire.dialed.append(ip)
            return Scripted(answer) { wire.requests.append(String(decoding: $0, as: UTF8.self)) }
        }
        out.tls = { stream, host in
            wire.secured.append(host)
            return stream
        }
        return out
    }

    func testSidecarClientKeepsTheTokenNearby() throws {
        let wire = Wire()
        let ok = http("200 OK", "{\"ok\":true}")
        let client = SidecarClient(url: "http://127.0.0.1:8877", token: "t0k3n", network: network(wire, [], ok))
        _ = try client.sign("{\"action\":\"a\"}", validSeconds: 5, postQuantum: true)
        XCTAssertTrue(wire.requests[0].hasPrefix("POST /sign/hybrid"))
        XCTAssertTrue(wire.requests[0].contains("Authorization: Bearer t0k3n"))
        for (answer, status) in [(http("403 Forbidden", "no grant"), 403),
                                 (http("302 Found", "", "Location: /health\r\n"), 0),
                                 (http("200 OK", "not json"), 0)] {
            let refused = SidecarClient(url: "http://127.0.0.1:8877", token: "t", network: network(wire, [], answer))
            XCTAssertThrowsError(try refused.health()) { XCTAssertEqual(($0 as? SidecarError)?.status, status) }
        }
        wire.requests = []
        wire.dialed = []
        for url in ["http://sidecar.example:8877", "http://8.8.8.8", "http://user:pw@127.0.0.1:1", "http://127.1:8877"] {
            let other = SidecarClient(url: url, token: "t0k3n", network: network(wire, ["8.8.8.8"], ok))
            XCTAssertThrowsError(try other.health(), url)
        }
        // A one-word name gets the token only at its private addresses.
        let publicOnly = SidecarClient(url: "http://vouch-sidecar", token: "t0k3n",
                                       network: network(wire, ["8.8.8.8", "::ffff:8.8.8.8"], ok))
        XCTAssertThrowsError(try publicOnly.health()) { XCTAssertTrue("\($0)".contains("private network"), "\($0)") }
        XCTAssertTrue(wire.dialed.isEmpty)
        XCTAssertTrue(wire.requests.isEmpty)
        let mixed = SidecarClient(url: "http://vouch-sidecar", token: "t0k3n",
                                  network: network(wire, ["8.8.8.8", "10.0.0.5"], ok))
        _ = try mixed.health()
        XCTAssertEqual(wire.dialed, ["10.0.0.5"])

        // The saved token goes to this machine only, and not from an exposed file.
        let home = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let folder = home.appendingPathComponent(".vouch")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        let file = folder.appendingPathComponent("sidecar-token")
        try Data("saved-one\n".utf8).write(to: file)
        chmod(file.path, 0o600)
        let before = getenv("HOME").map { String(cString: $0) }
        setenv("HOME", home.path, 1)
        defer {
            if let before = before { setenv("HOME", before, 1) }
            try? FileManager.default.removeItem(at: home)
        }
        unsetenv("VOUCH_SIDECAR_TOKEN")
        wire.requests = []
        _ = try SidecarClient(url: "http://127.0.0.1:8877", network: network(wire, [], ok)).health()
        XCTAssertTrue(wire.requests[0].contains("Bearer saved-one"))
        _ = try SidecarClient(url: "http://vouch-sidecar", network: network(wire, ["10.0.0.5"], ok)).health()
        XCTAssertFalse(wire.requests[1].contains("saved-one"))
        chmod(file.path, 0o644)
        XCTAssertThrowsError(try SidecarClient(url: "http://127.0.0.1:8877", network: network(wire, [], ok)).health())
        XCTAssertEqual(wire.requests.count, 2)
    }

    // The plain socket reaches a sidecar on this machine.
    func testSidecarOverARealSocket() throws {
        let listener = socketListener()
        let thread = Thread {
            let client = Sys.accept(listener.socket, nil, nil)
            var buffer = [UInt8](repeating: 0, count: 4096)
            _ = Sys.recv(client, &buffer, buffer.count, 0)
            let answer = Array(self.http("200 OK", "{\"ok\":true}").utf8)
            _ = Sys.write(client, answer, answer.count)
            _ = Sys.close(client)
        }
        thread.start()
        defer { _ = Sys.close(listener.socket) }
        XCTAssertEqual(try SidecarClient(url: "http://127.0.0.1:\(listener.port)", token: "").health(), "{\"ok\":true}")
    }

    private func socketListener() -> (socket: Int32, port: Int) {
        let number = Sys.socket()
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        var size = socklen_t(MemoryLayout<sockaddr_in>.size)
        withUnsafeMutablePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                _ = Sys.bind(number, $0, size)
                _ = Sys.listen(number, 1)
                _ = Sys.getsockname(number, $0, &size)
            }
        }
        return (number, Int(UInt16(bigEndian: address.sin_port)))
    }

    func testSafeFetchRefusesWhatItShould() throws {
        let wire = Wire()
        let good = network(wire, ["93.184.216.34"], http("200 OK", "{\"id\":\"list\"}"))
        XCTAssertTrue(try VouchFetch.safeFetchJson("https://status.example/list", network: good).contains("list"))
        XCTAssertEqual(wire.secured, ["status.example"])
        for answer in [http("302 Found", "", "Location: https://status.example/list\r\n"), http("200 OK", "[1]"),
                       http("200 OK", "{\"a\":\"" + String(repeating: "x", count: 6 << 20) + "\"}")] {
            XCTAssertThrowsError(try VouchFetch.safeFetchJson(
                "https://status.example/list", network: network(wire, ["93.184.216.34"], answer)))
        }
        wire.dialed = []
        for ips in [["127.0.0.1"], ["93.184.216.34", "10.0.0.1"], ["::ffff:169.254.169.254"], []] {
            XCTAssertThrowsError(try VouchFetch.safeFetchJson(
                "https://status.example/list", network: network(wire, ips, "")))
        }
        for url in ["http://status.example/list", "https://127.0.0.1/list", "https://localhost/x",
                    "https://a@status.example/"] {
            XCTAssertThrowsError(try VouchFetch.safeFetchJson(url, network: good), url)
        }
        XCTAssertThrowsError(try VouchFetch.safeFetchDidDocument(
            "did:web:status.example", hosts: ["else.example"], network: good))
        XCTAssertTrue(wire.dialed.isEmpty)
        // Without system TLS, no TLS connector means no https.
        #if !canImport(Network)
        var plain = network(wire, ["93.184.216.34"], "")
        plain.tls = nil
        XCTAssertThrowsError(try VouchFetch.safeFetchJson("https://status.example/list", network: plain)) {
            XCTAssertTrue("\($0)".contains("TLS"), "\($0)")
        }
        XCTAssertTrue(wire.dialed.isEmpty, "connected before refusing")
        #endif
    }
}

// The socket calls, by their module's name. Inside an XCTestCase on macOS a
// bare `bind` is NSObject's method, and a name in this enum would call itself.
private enum Sys {
    #if canImport(Glibc)
    static func socket() -> Int32 { Glibc.socket(AF_INET, Int32(SOCK_STREAM.rawValue), 0) }
    static func bind(_ s: Int32, _ a: UnsafePointer<sockaddr>, _ n: socklen_t) -> Int32 { Glibc.bind(s, a, n) }
    static func listen(_ s: Int32, _ n: Int32) -> Int32 { Glibc.listen(s, n) }
    static func getsockname(_ s: Int32, _ a: UnsafeMutablePointer<sockaddr>, _ n: inout socklen_t) -> Int32 {
        Glibc.getsockname(s, a, &n)
    }
    static func accept(_ s: Int32, _ a: UnsafeMutablePointer<sockaddr>?, _ n: UnsafeMutablePointer<socklen_t>?) -> Int32 {
        Glibc.accept(s, a, n)
    }
    static func recv(_ s: Int32, _ b: UnsafeMutableRawPointer, _ n: Int, _ f: Int32) -> Int { Glibc.recv(s, b, n, f) }
    static func write(_ s: Int32, _ b: UnsafeRawPointer, _ n: Int) -> Int { Glibc.write(s, b, n) }
    static func close(_ s: Int32) -> Int32 { Glibc.close(s) }
    #else
    static func socket() -> Int32 { Darwin.socket(AF_INET, SOCK_STREAM, 0) }
    static func bind(_ s: Int32, _ a: UnsafePointer<sockaddr>, _ n: socklen_t) -> Int32 { Darwin.bind(s, a, n) }
    static func listen(_ s: Int32, _ n: Int32) -> Int32 { Darwin.listen(s, n) }
    static func getsockname(_ s: Int32, _ a: UnsafeMutablePointer<sockaddr>, _ n: inout socklen_t) -> Int32 {
        Darwin.getsockname(s, a, &n)
    }
    static func accept(_ s: Int32, _ a: UnsafeMutablePointer<sockaddr>?, _ n: UnsafeMutablePointer<socklen_t>?) -> Int32 {
        Darwin.accept(s, a, n)
    }
    static func recv(_ s: Int32, _ b: UnsafeMutableRawPointer, _ n: Int, _ f: Int32) -> Int { Darwin.recv(s, b, n, f) }
    static func write(_ s: Int32, _ b: UnsafeRawPointer, _ n: Int) -> Int { Darwin.write(s, b, n) }
    static func close(_ s: Int32) -> Int32 { Darwin.close(s) }
    #endif
}
