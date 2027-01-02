import Foundation
import XCTest

@testable import VouchCore

/// Swift guards on two servers count one job card at one vitals service (a
/// Python `vouch vitals --counter`), the way Python, TypeScript and Go guards
/// do: one limit across guards, one use of each signed call, one stop, every
/// call refused while the counter is down, and only the vitals service's own
/// signed answer believed. A Python guard shares the card. It runs
/// packages/sdk-ts/tests/helpers/vitals_counter.py with VOUCH_PYTHON (default
/// python3); without the Python package it skips, and on CI it fails.
final class JobVitalsTests: XCTestCase {
    private static let body = """
        {"title":"Look up 2 customers","endsIn":3600,"lines":[
        {"action":"crm_lookup","different":"customer_id","max":2},
        {"action":"run_tests"},
        {"action":"deploy","ask":true},
        {"action":"send_email","max":1,"where":{"to":{"value":"asha@acme.com"}}}]}
        """

    /// The repository: the folder above this file that holds the Python helper.
    private static let repo: URL? = {
        var at = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        while at.path != "/" {
            if FileManager.default.fileExists(atPath: at.appendingPathComponent(helper).path) { return at }
            at.deleteLastPathComponent()
        }
        return nil
    }()

    private static let helper = "packages/sdk-ts/tests/helpers/vitals_counter.py"

    private static var python: String {
        let p = ProcessInfo.processInfo.environment["VOUCH_PYTHON"] ?? ""
        return p.isEmpty ? "/usr/bin/env" : p
    }

    private static var pythonArguments: [String] {
        (ProcessInfo.processInfo.environment["VOUCH_PYTHON"] ?? "").isEmpty ? ["python3"] : []
    }

    private var vitals: PythonVitals?

    override func tearDown() {
        vitals?.close()
        vitals = nil
        super.tearDown()
    }

    /// Whether the Python vitals service can run here. On CI it must.
    private func needPython() throws -> URL {
        var ok = false
        if let repo = JobVitalsTests.repo {
            let probe = Process()
            probe.executableURL = URL(fileURLWithPath: JobVitalsTests.python)
            probe.arguments = JobVitalsTests.pythonArguments + [
                "-c", "import uvicorn, vouch.servers.vitals.count, vouch.job.vitals",
            ]
            var env = ProcessInfo.processInfo.environment
            env["PYTHONPATH"] = repo.path
            probe.environment = env
            probe.standardOutput = FileHandle.nullDevice
            probe.standardError = FileHandle.nullDevice
            if (try? probe.run()) != nil {
                probe.waitUntilExit()
                ok = probe.terminationStatus == 0
            }
        }
        if !ok, ProcessInfo.processInfo.environment["CI"] == "true" {
            XCTFail("Python cannot run a vitals counter: install the Python package with pip install -e \".[vitals]\"")
        }
        guard ok, let repo = JobVitalsTests.repo else { throw XCTSkip("no Python vitals counter here") }
        return repo
    }

    /// The Python vitals service: one JSON command per line in, one answer out.
    private final class PythonVitals {
        private let process = Process()
        private let input = Pipe()
        private let output = Pipe()
        private var buffer = Data()
        private let home: URL
        var url = "", did = "", storeId = "", mldsa = ""

        /// `owner`: its DID, or its agent line with `--both-signatures` in `more`.
        init(repo: URL, owner: String, more: [String] = []) throws {
            home = FileManager.default.temporaryDirectory.appendingPathComponent("vouch-vitals-swift-\(UUID().uuidString)")
            try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
            process.executableURL = URL(fileURLWithPath: JobVitalsTests.python)
            process.arguments = JobVitalsTests.pythonArguments + [
                repo.appendingPathComponent(JobVitalsTests.helper).path, owner,
            ] + more
            var env = ProcessInfo.processInfo.environment
            env["PYTHONPATH"] = repo.path
            env["HOME"] = home.path
            env["VOUCH_DIR"] = home.appendingPathComponent(".vouch").path
            for name in ["VOUCH_KEY", "VOUCH_DID", "VOUCH_GRANT", "VOUCH_POLICY"] { env.removeValue(forKey: name) }
            process.environment = env
            process.standardInput = input
            process.standardOutput = output
            try process.run()
            let started = try line()
            url = started["url"]?.string ?? ""
            did = started["vitals"]?.string ?? ""
            storeId = started["storeId"]?.string ?? ""
            mldsa = started["mldsa"]?.string ?? ""
        }

        private func line() throws -> Json {
            while true {
                if let end = buffer.firstIndex(of: 0x0A) {
                    let text = String(decoding: buffer[buffer.startIndex..<end], as: UTF8.self)
                    buffer.removeSubrange(buffer.startIndex...end)
                    return try JsonReader.read(text)
                }
                let more = output.fileHandleForReading.availableData
                if more.isEmpty { throw VouchError.Core(message: "the Python vitals service said nothing") }
                buffer.append(more)
            }
        }

        func send(_ command: Json) throws -> Json {
            input.fileHandleForWriting.write((command.text + "\n").data(using: .utf8)!)
            return try line()
        }

        func close() {
            try? input.fileHandleForWriting.close()
            let until = Date(timeIntervalSinceNow: 15)
            while process.isRunning, Date() < until { Thread.sleep(forTimeInterval: 0.1) }
            if process.isRunning { process.terminate() }
            try? FileManager.default.removeItem(at: home)
        }
    }

    private struct Family {
        let owner: AgentIdentity
        let agent: AgentIdentity
        let vitals: PythonVitals
        let card: String
        let cardId: String

        func store(did: String? = nil, storeId: String? = nil) throws -> VitalsJobStore {
            // This service signs with the Ed25519 key alone.
            try VitalsJobStore(
                url: vitals.url, vitals: did ?? vitals.did, storeId: storeId ?? vitals.storeId,
                requirePostQuantum: false)
        }

        func server(_ store: JobStore, root: String? = nil) throws -> Guard {
            let policy = """
                {"version":1,"target":"acme-dev","trust":{"roots":["\(root ?? owner.did)"]},"credential":{"requirePostQuantum":false},"checks":{"revocation":false},
                 "rules":[{"did":"*","allow":[{"action":"*","resource":"**"}]}]}
                """
            return try Guard(
                Policy.parse(policy), replayStore: MemoryReplayStore(), log: { _ in }, audit: .off, jobStore: store)
        }

        func sign(_ action: String, _ arguments: String) throws -> String {
            try agent.sign(
                action: action, target: "acme-dev", resource: Job.callResource(cardId: cardId, arguments: arguments),
                options: SignOptions(parentCredential: card, postQuantum: false))
        }

        func at(_ gate: Guard, _ credential: String, _ action: String, _ arguments: String) throws -> String {
            let decision = gate.check(
                credential, Call(action, try Job.callResource(cardId: cardId, arguments: arguments), arguments: arguments))
            return decision.allowed ? "allowed" : decision.code ?? decision.reason ?? "?"
        }

        func run(_ gate: Guard, _ action: String, _ arguments: String = "{}") throws -> String {
            try at(gate, try sign(action, arguments), action, arguments)
        }

        func python(_ credential: String, _ action: String, _ arguments: String = "{}") throws -> String {
            let said = try vitals.send(
                .object([
                    Json.Member("op", .string("check")), Json.Member("credential", try JsonReader.read(credential)),
                    Json.Member("action", .string(action)), Json.Member("arguments", try JsonReader.read(arguments)),
                ]))
            if case .bool(true)? = said["allowed"] { return "allowed" }
            return said["code"]?.string ?? ""
        }

        func stop() throws {
            let said = try vitals.send(
                .object([
                    Json.Member("op", .string("stop")),
                    Json.Member("stop", try JsonReader.read(try owner.signJobStop(card: card))),
                    Json.Member("card", try JsonReader.read(card)),
                ]))
            guard case .bool(true)? = said["ok"] else { return XCTFail("the stop was not taken: \(said.text)") }
        }

        func counted() throws -> Int {
            guard case .array(let lines)? = try vitals.send(.object([Json.Member("op", .string("counts"))]))["lines"]
            else { return -1 }
            return lines.count
        }

        func op(_ what: String) throws {
            _ = try vitals.send(.object([Json.Member("op", .string(what))]))
        }
    }

    // The Python vitals service beside these tests runs with the Ed25519
    // opt-out, so the owner and the agent here sign with that key alone.
    private func ed25519Alone() throws -> AgentIdentity {
        try AgentIdentity.create(postQuantumSuite: "")
    }

    private func family() throws -> Family {
        let repo = try needPython()
        let owner = try ed25519Alone()
        let agent = try ed25519Alone()
        let service = try PythonVitals(repo: repo, owner: owner.did)
        vitals = service
        let card = try JobGuardTests.issue(owner, agent.did, JobVitalsTests.body, storeId: service.storeId)
        let resource = try XCTUnwrap(JsonReader.read(card)["credentialSubject"]?["intent"]?["resource"]?.string)
        return Family(owner: owner, agent: agent, vitals: service, card: card, cardId: String(resource.dropFirst(4)))
    }

    func testKeepsOneLimitOneUseAndOneStopAcrossSwiftAndPythonGuards() throws {
        let f = try family()
        let a = try f.server(try f.store())
        let b = try f.server(try f.store())
        let c1 = #"{"customer_id":"C1"}"#
        let c2 = #"{"customer_id":"C2"}"#
        XCTAssertEqual(try f.run(a, "crm_lookup", c1), "allowed")
        XCTAssertEqual(try f.python(try f.sign("crm_lookup", c2), "crm_lookup", c2), "allowed")
        XCTAssertEqual(try f.run(b, "crm_lookup", c1), "allowed")
        XCTAssertEqual(try f.run(b, "crm_lookup", #"{"customer_id":"C3"}"#), "job_full")
        XCTAssertEqual(try f.run(a, "crm_lookup", #"{"customer_id":"C4"}"#), "job_full")
        let credential = try f.sign("crm_lookup", c1)
        XCTAssertEqual(try f.at(a, credential, "crm_lookup", c1), "allowed")
        XCTAssertEqual(try f.at(b, credential, "crm_lookup", c1), "job_already_used")
        XCTAssertEqual(try f.python(credential, "crm_lookup", c1), "job_already_used")
        XCTAssertEqual(try f.run(a, "deploy", #"{"env":"prod"}"#), "job_ask")
        XCTAssertEqual(try f.run(b, "run_tests"), "allowed")
        try f.stop()
        XCTAssertEqual(try f.run(a, "run_tests"), "job_stopped")
        XCTAssertEqual(try f.run(b, "crm_lookup", c1), "job_stopped")
        XCTAssertEqual(try f.python(try f.sign("run_tests", "{}"), "run_tests"), "job_stopped")
        XCTAssertFalse(try f.store().stillAllowed(credential: try f.sign("run_tests", "{}")))
    }

    /// After the owner's stop, a call with no job pass says the job was
    /// stopped, the refusal every guard gives: the guard asks the counter's
    /// signed look first. Before the stop it is the missing pass.
    func testAfterAStopACallWithNoJobPassSaysTheJobWasStopped() throws {
        let f = try family()
        let made = try f.vitals.send(
            .object([Json.Member("op", .string("vitalsCard")), Json.Member("agent", .string(f.agent.did))]))
        let card = try XCTUnwrap(made["card"]).text
        let did = try XCTUnwrap(made["vitals"]?.string)
        let owner = try XCTUnwrap(made["owner"]?.string)
        let policy = """
            {"version":1,"target":"acme-dev","trust":{"roots":["\(owner)"]},"credential":{"requirePostQuantum":false},"checks":{"revocation":false},
             "rules":[{"did":"*","allow":[{"action":"*","resource":"**"}]}]}
            """
        let store = try VitalsJobStore(
            url: try XCTUnwrap(made["url"]?.string), vitals: did, storeId: did, requirePostQuantum: false)
        let gate = try Guard(Policy.parse(policy), replayStore: MemoryReplayStore(), log: { _ in }, audit: .off, jobStore: store)
        let resource = try XCTUnwrap(made["card"]?["credentialSubject"]?["intent"]?["resource"]?.string)
        let stopped = Family(owner: f.owner, agent: f.agent, vitals: f.vitals, card: card, cardId: String(resource.dropFirst(4)))
        XCTAssertEqual(try stopped.run(gate, "run_tests"), "job_pass_missing")
        let said = try f.vitals.send(.object([Json.Member("op", .string("stopVitalsCard"))]))
        guard case .bool(true)? = said["ok"] else { return XCTFail("the stop was not taken: \(said.text)") }
        XCTAssertEqual(try stopped.run(gate, "run_tests"), "job_stopped")
    }

    /// A call under a card that a vitals service counts carries the job pass and
    /// session proof of the agent's heartbeats: an MCP call, and a signed tool
    /// with a guard. Without them the guard refuses it.
    func testACallUnderAVitalsCardCarriesItsJobPassAndSessionProof() throws {
        let f = try family()
        let made = try f.vitals.send(
            .object([Json.Member("op", .string("vitalsCard")), Json.Member("agent", .string(f.agent.did))]))
        let url = try XCTUnwrap(made["url"]?.string)
        let did = try XCTUnwrap(made["vitals"]?.string)
        let gate = try f.server(
            VitalsJobStore(url: url, vitals: did, storeId: did, requirePostQuantum: false),
            root: made["owner"]?.string)
        // The family's agent holds the Ed25519 key alone, so its helper and its calls sign with that key alone.
        let helper = try f.agent.helper(
            ["run_tests"], options: HelperOptions(parentCredential: try XCTUnwrap(made["card"]).text, postQuantum: false))
        var code = ""
        let session = McpSession(
            listTools: { _ in
                #"{"tools":[{"name":"run_tests","inputSchema":{"type":"object"},"#
                    + #""_meta":{"com.vouch-protocol/intent":{"arguments":"all"}}}]}"#
            },
            callTool: { request in
                let decision: Decision = gate.checkToolCall(
                    "{\"name\":\"run_tests\",\"arguments\":\(request.arguments),\"_meta\":\(request.meta)}",
                    inputSchema: #"{"type":"object"}"#)
                code = decision.allowed ? "allowed" : decision.code ?? decision.reason ?? "?"
                return "{}"
            })
        func call() throws -> String {
            _ = try helper.call(session, "run_tests", postQuantum: false)
            return code
        }
        XCTAssertEqual(try call(), "job_pass_missing")
        XCTAssertNil(helper.jobPass())
        var problems: [String] = []
        try helper.startHeartbeats(at: url, every: 3600) { problems.append($0) }
        defer { helper.stopHeartbeats() }
        XCTAssertEqual(try call(), "allowed")
        let pass = try XCTUnwrap(helper.jobPass())
        XCTAssertEqual(pass, helper.jobPass())
        var here = SignToolsOptions()
        here.guard = gate
        here.postQuantum = false
        let tools = VouchTools.signTools(helper, ["run_tests": { _, _ in "done" }], options: here)
        XCTAssertEqual(try tools["run_tests"]?("{}"), "done")
        // The next session goes on at once: it shows it follows the last one.
        helper.stopHeartbeats()
        try helper.startHeartbeats(at: url, every: 3600) { problems.append($0) }
        XCTAssertEqual(try call(), "allowed")
        XCTAssertEqual(problems, [])
        XCTAssertThrowsError(try f.owner.startHeartbeats(at: url, card: f.card))
    }

    /// A guard the card names in watchedBy reports each try outside the card to
    /// the vitals service, in the background: its answer comes at once, and the
    /// vitals service, checking each try again itself, pauses the agent after
    /// three. A guard with a key but no vitals store does not start.
    func testAGuardTheCardNamesReportsTriesInTheBackground() throws {
        let f = try family()
        let watcher = try AgentIdentity.create()
        let made = try f.vitals.send(
            .object([
                Json.Member("op", .string("watchedTries")), Json.Member("guard", .string(watcher.did)),
                Json.Member("n", .number("3")),
            ]))
        guard case .array(let tries)? = made["tries"], tries.count == 3 else { return XCTFail("no tries: \(made.text)") }
        let did = try XCTUnwrap(made["vitals"]?.string)
        let owner = try XCTUnwrap(made["owner"]?.string)
        let agent = try XCTUnwrap(made["agent"]?.string)
        let policy = """
            {"version":1,"target":"acme-dev","trust":{"roots":["\(owner)"]},"credential":{"requirePostQuantum":false},"checks":{"revocation":false},
             "rules":[{"did":"*","allow":[{"action":"*","resource":"**"}]}]}
            """
        XCTAssertThrowsError(
            try Guard(Policy.parse(policy), replayStore: MemoryReplayStore(), log: { _ in }, audit: .off, identity: watcher))
        let store = try VitalsJobStore(
            url: try XCTUnwrap(made["url"]?.string), vitals: did, storeId: did, requirePostQuantum: false)
        // The guard's clock stands still, 2 seconds back: each report it sends carries that time.
        let fixed = Date(timeIntervalSince1970: (Date().timeIntervalSince1970 - 2).rounded(.down))
        let gate = try Guard(
            Policy.parse(policy), replayStore: MemoryReplayStore(), clock: { fixed }, log: { _ in }, audit: .off,
            jobStore: store, identity: watcher)
        for one in tries {
            let credential = try XCTUnwrap(one["credential"])
            let resource = try XCTUnwrap(credential["credentialSubject"]?["intent"]?["resource"]?.string)
            let decision = gate.check(
                credential.text,
                Call(
                    "read_file", resource, livePass: one["livePass"]?.text, arguments: one["arguments"]?.text,
                    sessionProof: one["sessionProof"]?.text))
            XCTAssertEqual(decision.code, "job_outside")
        }
        let deadline = Date(timeIntervalSinceNow: 15)
        while true {
            let said = try f.vitals.send(.object([Json.Member("op", .string("watchedPaused"))]))
            if said["paused"]?.strings == [agent] { break }
            if Date() > deadline {
                return XCTFail(
                    "the agent was not paused after three reported tries: \(said.text) (reports sent: \(gate.reportsSent()))")
            }
            Thread.sleep(forTimeInterval: 0.05)
        }
        XCTAssertGreaterThanOrEqual(gate.reportsSent(), 1)
        let times = try f.vitals.send(.object([Json.Member("op", .string("watchedReportTimes"))]))["times"]?.strings
        let want = ISO8601DateFormatter.string(
            from: fixed, timeZone: TimeZone(secondsFromGMT: 0)!, formatOptions: .withInternetDateTime)
        XCTAssertFalse((times ?? []).isEmpty, "the vitals service was sent no report")
        for at in times ?? [] { XCTAssertEqual(at, want, "a report carries the guard's own time") }
    }

    func testRefusesEveryCallWhileTheCounterIsDownAndCountsNothing() throws {
        let f = try family()
        let a = try f.server(try f.store())
        XCTAssertEqual(try f.run(a, "run_tests"), "allowed")
        try f.op("down")
        XCTAssertEqual(try f.run(a, "run_tests"), "job_store_unavailable")
        XCTAssertEqual(try f.run(a, "crm_lookup", #"{"customer_id":"C1"}"#), "job_store_unavailable")
        try f.op("up")
        XCTAssertEqual(try f.counted(), 0)
        XCTAssertEqual(try f.run(a, "crm_lookup", #"{"customer_id":"C1"}"#), "allowed")
    }

    func testBelievesOnlyTheVitalsServiceItWasGiven() throws {
        let f = try family()
        let other = try AgentIdentity.create().did
        XCTAssertEqual(try f.run(try f.server(try f.store(did: other)), "run_tests"), "job_store_unavailable")
        XCTAssertNotEqual(try f.run(try f.server(try f.store(storeId: "st_other")), "run_tests"), "allowed")
        XCTAssertEqual(try f.counted(), 0)
    }

    /// A counter elsewhere that counts every call and then says `look` at the
    /// last look.
    private final class TwoAnswers: JobStore, SignedCallCounter {
        let storeId: String
        let look: String
        var counted = 0
        var looks = 0

        init(_ look: String) throws {
            self.look = look
            storeId = try MemoryJobStore().storeId
        }

        func count(credential: String, arguments: String, livePass: String?, sessionProof: String?, now: String?)
            -> String
        {
            counted += 1
            return #"{"answer":"allowed"}"#
        }

        func lastLook(credential: String, now: String?) -> String {
            looks += 1
            return look
        }

        func take(_ check: String, arguments: String, now: String?) throws -> String { "{}" }
        func free(_ check: String) throws -> String { "{}" }
        func stop(_ stop: String?, card: String?, now: String?) throws {}
        func read() throws -> String { "{}" }
        func approve(_ n: Int, approval: String, card: String, now: String?) throws {}
    }

    func testTheLastLookDecides() throws {
        for (look, want) in [
            ("allowed", "allowed"), ("stopped", "job_stopped"), ("unavailable", "job_store_unavailable"),
            ("something else", "job_store_unavailable"),
        ] {
            let store = try TwoAnswers(look)
            let owner = try ed25519Alone()
            let agent = try ed25519Alone()
            let card = try JobGuardTests.issue(owner, agent.did, JobVitalsTests.body, storeId: store.storeId)
            let resource = try XCTUnwrap(JsonReader.read(card)["credentialSubject"]?["intent"]?["resource"]?.string)
            let cardId = String(resource.dropFirst(4))
            let policy = """
                {"version":1,"target":"acme-dev","trust":{"roots":["\(owner.did)"]},"credential":{"requirePostQuantum":false},"checks":{"revocation":false},
                 "rules":[{"did":"*","allow":[{"action":"*","resource":"**"}]}]}
                """
            let gate = try Guard(
                Policy.parse(policy), replayStore: MemoryReplayStore(), log: { _ in }, audit: .off, jobStore: store)
            let args = #"{"customer_id":"C1"}"#
            let credential = try agent.sign(
                action: "crm_lookup", target: "acme-dev", resource: Job.callResource(cardId: cardId, arguments: args),
                options: SignOptions(parentCredential: card, postQuantum: false))
            let decision = gate.check(
                credential, Call("crm_lookup", try Job.callResource(cardId: cardId, arguments: args), arguments: args))
            XCTAssertEqual(decision.allowed ? "allowed" : decision.code ?? decision.reason ?? "?", want, look)
            XCTAssertEqual(store.counted, 1, look)
            XCTAssertEqual(store.looks, 1, look)
        }
    }

    /// The same counter with both signatures: the call, the count, the answers
    /// and the last look. The guard takes the service's ML-DSA key from the
    /// policy or from the store, and refuses an answer it has no key or another
    /// key for.
    func testCountsWithBothSignatures() throws {
        let repo = try needPython()
        let owner = try AgentIdentity.create()
        let agent = try AgentIdentity.create()
        let service = try PythonVitals(repo: repo, owner: try owner.agentLine(), more: ["--both-signatures"])
        vitals = service
        let card = try JobGuardTests.issue(owner, try agent.agentLine(), JobVitalsTests.body, storeId: service.storeId)
        let resource = try XCTUnwrap(JsonReader.read(card)["credentialSubject"]?["intent"]?["resource"]?.string)
        let cardId = String(resource.dropFirst(4))
        func run(_ keys: String, _ key: String?) throws -> String {
            let policy = """
                {"version":1,"target":"acme-dev","trust":{"roots":["\(owner.did)"],"keys":\(keys)},"checks":{"revocation":false},
                 "rules":[{"did":"*","allow":[{"action":"*","resource":"**"}]}]}
                """
            let store = try VitalsJobStore(
                url: service.url, vitals: service.did, storeId: service.storeId, mldsaPublicKey: key)
            let gate = try Guard(
                Policy.parse(policy), replayStore: MemoryReplayStore(), log: { _ in }, audit: .off, jobStore: store)
            let credential = try agent.sign(
                action: "run_tests", target: "acme-dev", resource: Job.callResource(cardId: cardId, arguments: "{}"),
                options: SignOptions(parentCredential: card))
            let decision = gate.check(
                credential, Call("run_tests", try Job.callResource(cardId: cardId, arguments: "{}"), arguments: "{}"))
            return decision.allowed ? "allowed" : decision.code ?? decision.reason ?? "?"
        }
        let pins = try PinnedKeys.text(owner)
        XCTAssertEqual(try run(pins, nil), "job_store_unavailable")
        XCTAssertEqual(try run(pins, service.mldsa), "allowed")
        let other = try Multikey.encodeMldsaPublic(try Vouch.generateMldsa().publicKey)
        XCTAssertEqual(try run(pins, other), "job_store_unavailable")
        let ed25519 = String(service.did.dropFirst("did:key:".count))
        let pinned = String(pins.dropLast())
            + ",\"\(service.did)\":{\"ed25519\":\"\(ed25519)\",\"mldsa\":\"\(service.mldsa)\"}}"
        XCTAssertEqual(try run(pinned, nil), "allowed")
    }

    func testTakesOnlyAnAddressACountMayGoTo() throws {
        let did = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
        for bad in ["http://vitals.example.com", "ftp://127.0.0.1", "http://user:pw@127.0.0.1:1", "x"] {
            XCTAssertThrowsError(try VitalsJobStore(url: bad, vitals: did, storeId: "st_1"), bad)
        }
        XCTAssertThrowsError(try VitalsJobStore(url: "https://vitals.example.com", vitals: "did:web:x", storeId: "st_1"))
        let store = try VitalsJobStore(url: "http://127.0.0.1:1", vitals: did, storeId: "st_1")
        XCTAssertEqual(try JsonReader.read(try store.take("{}", arguments: "{}", now: nil))["answer"]?.string, "unavailable")
        XCTAssertEqual(
            try JsonReader.read(store.count(credential: "{}", arguments: "{}", livePass: nil, sessionProof: nil, now: nil))[
                "answer"]?.string, "unavailable")
        XCTAssertThrowsError(try store.stop(nil, card: nil, now: nil))
    }
}
