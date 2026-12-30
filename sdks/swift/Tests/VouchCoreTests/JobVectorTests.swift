import Foundation
import XCTest

@testable import VouchCore

/// A job vector, bundled from test-vectors/job/.
func jobVector(_ name: String) throws -> VJ {
    let url = try XCTUnwrap(Bundle.module.url(forResource: "job-\(name)", withExtension: "json"))
    return try VJ.parse(String(contentsOf: url, encoding: .utf8))
}

/// The core's job rule `fn` on `request`, read back by value.
func jobRule(_ fn: String, _ request: [String: VJ] = [:]) throws -> VJ {
    try VJ.parse(Job.rule(fn, VJ.obj(request).text))
}

/// An object without some of its members.
func without(_ value: VJ, _ names: Set<String>) -> VJ {
    .obj(value.object.filter { !names.contains($0.key) })
}

/// Runs VOUCH_DIR at a fresh folder for `body`, then puts it back.
func withVouchDir<T>(_ body: (String) throws -> T) throws -> T {
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent("vouch-job-\(UUID().uuidString)").path
    try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
    let before = getenv("VOUCH_DIR").map { String(cString: $0) }
    setenv("VOUCH_DIR", folder, 1)
    defer {
        if let before = before { setenv("VOUCH_DIR", before, 1) } else { unsetenv("VOUCH_DIR") }
        try? FileManager.default.removeItem(atPath: folder)
    }
    return try body(folder)
}

/// The shared job card vectors on the Swift wrapper: the suggester gives the same
/// bytes as every other language, the text round trips, the card, the call
/// resource and the job step are the core's, and both counters play the counter
/// and the edge vectors step by step.
final class JobVectorTests: XCTestCase {
    // MARK: The suggester and the text

    func testTheSuggesterGivesTheCardInTheVector() throws {
        for c in try jobVector("suggest")["cases"]!.array {
            let got = try jobRule("job.suggest", c["request"]!.object)
            XCTAssertEqual(got["body"], c["body"], c["request"]!["prompt"]!.string!)
            XCTAssertEqual(got["why"], c["why"])
            XCTAssertEqual(try jobRule("job.toText", ["body": c["body"]!])["text"], c["text"])
        }
    }

    func testTheSuggesterGivesTheSameBytesInAnyToolOrder() throws {
        let request = try jobVector("suggest")["cases"]!.array[0]["request"]!
        let first = try Job.rule("job.suggest", request.text)
        for _ in 0..<50 { XCTAssertEqual(try Job.rule("job.suggest", request.text), first) }
        var seed: UInt64 = 20261228
        for _ in 0..<20 {
            var tools = request["tools"]!.array
            for i in stride(from: tools.count - 1, to: 0, by: -1) {
                seed = (seed &* 1103515245 &+ 12345) % (1 << 31)
                tools.swapAt(i, Int(seed % UInt64(i + 1)))
            }
            var shuffled = request.object
            shuffled["tools"] = .arr(tools)
            XCTAssertEqual(try Job.rule("job.suggest", VJ.obj(shuffled).text), first)
        }
    }

    func testTheCardTextRoundTrips() throws {
        let text = try jobVector("text")
        for c in text["cases"]!.array {
            var request: [String: VJ] = ["body": c["body"]!]
            if let target = c["target"] { request["target"] = target }
            XCTAssertEqual(try jobRule("job.toText", request)["text"], c["text"])
            XCTAssertEqual(try jobRule("job.fromText", ["text": c["text"]!])["body"], c["body"])
        }
        for c in text["refused"]!.array {
            XCTAssertThrowsError(try jobRule("job.fromText", ["text": c["text"]!])) { error in
                guard let line = c["line"]?.number else { return }
                XCTAssertTrue("\(error)".contains("line \(Int(line))"), "\(error)")
            }
        }
    }

    func testTheScreenShowsTheFenceAndTheKeyWarning() throws {
        let body = try jobVector("suggest")["cases"]!.array[0]["body"]!
        let on = try jobRule(
            "job.show", ["body": body, "agentDid": .str("did:key:z6Mkagent"), "fence": .str("on"), "keyLocked": .bool(true)]
        )["text"]!.string!
        XCTAssertTrue(on.contains("Fence: on (Linux)"))
        XCTAssertFalse(on.contains("Your key is not locked"))
        let off = try jobRule(
            "job.show",
            ["body": body, "agentDid": .str("did:key:z6Mkagent"), "fence": .str("off"), "keyLocked": .bool(false)]
        )["text"]!.string!
        XCTAssertTrue(off.contains("Your key is not locked. An agent that reads it can sign as you."))
    }

    // MARK: The card on the wire

    func testTheWireVector() throws {
        let wire = try jobVector("wire")
        for c in wire["issue"]!.array {
            XCTAssertEqual(try jobRule("job.issue", c["request"]!.object), c["answer"])
        }
        for c in wire["callResource"]!.array {
            XCTAssertEqual(
                try Job.callResource(cardId: c["cardId"]!.string!, arguments: c["arguments"]!.text), c["resource"]!.string)
        }
        for c in wire["callDigest"]!.array {
            let got = try jobRule(
                "job.callDigest", ["action": c["action"]!, "target": c["target"]!, "resource": c["resource"]!])
            XCTAssertEqual(got["callDigest"], c["callDigest"])
        }
        for c in wire["check"]!.array {
            let got = try jobRule(
                "job.check", ["credential": c["credential"]!, "call": c["call"]!, "storeId": c["storeId"] ?? .null])
            XCTAssertEqual(got, c["check"])
        }
    }

    func testACallResourceRefusesTheCredentialName() {
        XCTAssertThrowsError(try Job.callResource(cardId: "CsFXbjXghw9E3bxgTZwZkQ", arguments: #"{"credential":"x"}"#))
        XCTAssertThrowsError(try Job.callResource(cardId: "CsFXbjXghw9E3bxgTZwZkQ", arguments: "[1]"))
    }

    // MARK: The family counter

    /// Play counter.json on a store: every step's answer at its time, the yes,
    /// the stop and the end.
    private func playCounter(_ store: JobStore) throws {
        let counter = try jobVector("counter")
        let card = counter["card"]!
        for (i, step) in counter["steps"]!.array.enumerated() {
            for event in counter["events"]!.array where event["after"]?.number == Double(i) {
                if event["kind"]?.string == "stop" {
                    try store.stop()
                    continue
                }
                let n = Int(event["n"]!.number!)
                let request = try VJ.parse(store.read())["requests"]!.array[n - 1]
                let approval = try jobRule(
                    "approval.build",
                    [
                        "card": card, "request": without(request, ["approved", "used"]), "now": event["now"]!,
                        "seconds": event["seconds"]!, "seed": event["seed"]!,
                        "mldsaSecretKey": event["mldsaSecretKey"]!,
                    ])["approval"]!
                try store.approve(n, approval: approval.text, card: card.text, now: event["now"]!.string!)
            }
            let check = step["check"]!
            let taken = try VJ.parse(
                check["kind"]?.string == "free"
                    ? store.free(check.text)
                    : store.take(check.text, arguments: step["arguments"]!.text, now: step["now"]!.string!))
            let what = step["what"]!.string!
            XCTAssertEqual(without(taken, ["usedApproval"]), step["taken"], what)
            XCTAssertEqual(try jobRule("job.answer", ["check": check, "taken": taken]), step["answer"], what)
        }
        let end = counter["end"]!
        let held = try VJ.parse(store.read())
        XCTAssertEqual(held["lines"], end["lines"])
        XCTAssertEqual(VJ.arr(held["requests"]!.array.map { without($0, ["requestId"]) }), end["requests"])
        let byDid = { (a: VJ, b: VJ) in (a["did"]?.string ?? "") < (b["did"]?.string ?? "") }
        XCTAssertEqual(held["members"]!.array.sorted(by: byDid), end["members"]!.array.sorted(by: byDid))
        XCTAssertEqual(try jobRule("job.family", ["members": held["members"]!]), end["family"])
    }

    func testTheCounterVectorOnAMemoryCounter() throws {
        try playCounter(try MemoryJobStore(storeId: jobVector("counter")["storeId"]!.string!))
    }

    func testTheCounterVectorOnAFolderCounter() throws {
        let storeId = try jobVector("counter")["storeId"]!.string!
        try withVouchDir { folder in
            try playCounter(try FileJobStore(storeId: storeId, folder: folder + "/jobs/" + storeId, create: true))
        }
    }

    func testACallCountedAtAnotherStoreIsRefused() throws {
        let step = try jobVector("counter")["steps"]!.array[0]
        let store = try MemoryJobStore()
        let taken = try store.take(step["check"]!.text, arguments: step["arguments"]!.text)
        XCTAssertEqual(try VJ.parse(taken), .obj(["answer": .str("wrong_store")]))
        let answer = try jobRule("job.answer", ["check": step["check"]!, "taken": VJ.parse(taken)])
        XCTAssertEqual(answer["code"], .str("job_wrong_store"))
    }

    func testAYesThatIsNotTheOwnersOrNotForThisRequestIsRefused() throws {
        let counter = try jobVector("counter")
        let card = counter["card"]!, owner = counter["owner"]!
        let now = owner["now"]!.string!
        let store = try MemoryJobStore(storeId: counter["storeId"]!.string!)
        let ask = try XCTUnwrap(counter["steps"]!.array.first { $0["check"]?["kind"]?.string == "ask" })
        _ = try store.take(ask["check"]!.text, arguments: ask["arguments"]!.text, now: now)
        let request = without(try VJ.parse(store.read())["requests"]!.array[0], ["approved", "used"])
        func build(_ seed: String, _ asked: VJ) throws -> String {
            try jobRule(
                "approval.build",
                [
                    "card": card, "request": asked, "now": .str(now), "seconds": .int(300), "seed": .str(seed),
                    "mldsaSecretKey": owner["mldsaSecretKey"]!,
                ]
            )["approval"]!.text
        }
        // Another key cannot even make one.
        XCTAssertThrowsError(try build(String(repeating: "11", count: 32), request))
        // The owner's yes to another request is not a yes to this one.
        var other = request.object
        other["requestId"] = .str("AAAAAAAAAAAAAAAAAAAAAA")
        XCTAssertThrowsError(
            try store.approve(1, approval: build(owner["seed"]!.string!, .obj(other)), card: card.text, now: now))
        XCTAssertEqual(try VJ.parse(store.read())["requests"]!.array[0]["approved"], .bool(false))
        try store.approve(1, approval: build(owner["seed"]!.string!, request), card: card.text, now: now)
        XCTAssertEqual(try VJ.parse(store.read())["requests"]!.array[0]["approved"], .bool(true))
        XCTAssertThrowsError(
            try store.approve(1, approval: build(owner["seed"]!.string!, request), card: card.text, now: now)
        ) { XCTAssertTrue("\($0)".contains("approved already"), "\($0)") }
    }

    func testAYesThatRanOutIsNoYes() throws {
        let counter = try jobVector("counter")
        let card = counter["card"]!, owner = counter["owner"]!
        let store = try MemoryJobStore(storeId: counter["storeId"]!.string!)
        let ask = try XCTUnwrap(counter["steps"]!.array.first { $0["check"]?["kind"]?.string == "ask" })
        let first = try VJ.parse(store.take(ask["check"]!.text, arguments: ask["arguments"]!.text, now: owner["now"]!.string!))
        XCTAssertEqual(first["request"], .int(1))
        let request = without(try VJ.parse(store.read())["requests"]!.array[0], ["approved", "used"])
        let approval = try jobRule(
            "approval.build",
            [
                "card": card, "request": request, "now": owner["now"]!, "seconds": .int(60), "seed": owner["seed"]!,
                "mldsaSecretKey": owner["mldsaSecretKey"]!,
            ]
        )["approval"]!
        try store.approve(1, approval: approval.text, card: card.text, now: owner["now"]!.string!)
        let late = try VJ.parse(store.take(ask["check"]!.text, arguments: ask["arguments"]!.text, now: "2026-12-28T12:07:00Z"))
        XCTAssertEqual(late["answer"], .str("need_approval"))
        XCTAssertEqual(late["request"], .int(2))
        XCTAssertEqual(try VJ.parse(store.read())["requests"]!.array[0]["used"], .bool(false))
    }

    // MARK: Devices that count on their own

    func testTheEdgeVectorOnMemoryCounters() throws {
        let edge = try jobVector("edge")
        let card = edge["card"]!
        var stores: [String: MemoryJobStore] = [:]
        func at(_ id: String) throws -> MemoryJobStore {
            if let store = stores[id] { return store }
            // Boot text "": the vector's request ids are the ones with no boot text.
            let store = try MemoryJobStore(storeId: id, boot: "")
            stores[id] = store
            return store
        }
        for (i, step) in edge["steps"]!.array.enumerated() {
            for event in edge["events"]!.array where event["after"]?.number == Double(i) {
                let store = try at(event["store"]!.string!)
                if event["kind"]?.string == "approve" {
                    try store.approve(
                        Int(event["n"]!.number!), approval: event["approval"]!.text, card: card.text,
                        now: event["now"]!.string!)
                } else {
                    // A stop is checked against the event's own card, when it has one.
                    try store.stop(event["stop"]!.text, card: (event["card"] ?? card).text, now: event["now"]!.string!)
                }
            }
            let what = "step \(i): \(step["what"]!.string!)"
            let checked = try jobRule(
                "job.check", ["credential": step["credential"]!, "call": step["call"]!, "storeId": step["store"]!])
            XCTAssertEqual(checked, step["check"], what)
            var taken: VJ
            if checked["refusal"] != nil {
                taken = .obj(["answer": .str("unavailable")])
            } else if checked["kind"]?.string == "free" {
                taken = try VJ.parse(at(step["store"]!.string!).free(checked.text))
            } else {
                taken = try VJ.parse(
                    at(step["store"]!.string!).take(
                        checked.text, arguments: step["call"]!["arguments"]!.text, now: step["now"]!.string!))
                taken = without(taken, ["usedApproval"])
            }
            XCTAssertEqual(taken, step["taken"], what)
            XCTAssertEqual(try jobRule("job.answer", ["check": checked, "taken": taken]), step["answer"], what)
        }
        for id in edge["alone"]!.array.map({ $0.string! }) {
            XCTAssertEqual(try VJ.parse(at(id).read()), edge["end"]![id], id)
        }
        let hub = edge["hub"]!.string!
        XCTAssertEqual(try VJ.parse(at(hub).read())["lines"], edge["end"]![hub]!["lines"])
    }

    func testAForgedStopOrAStopForAnotherStoreIsRefused() throws {
        let edge = try jobVector("edge")
        let stop = try XCTUnwrap(
            edge["events"]!.array.first { $0["kind"]?.string == "stop" && $0["card"] == nil }?["stop"])
        var subject = stop["credentialSubject"]!.object
        subject["job"] = .str("uEiAnother")
        var forged = stop.object
        forged["credentialSubject"] = .obj(subject)
        let device = try MemoryJobStore(storeId: edge["alone"]!.array[0].string!)
        let now = "2026-12-28T10:30:00Z"
        XCTAssertThrowsError(try device.stop(VJ.obj(forged).text, card: edge["card"]!.text, now: now))
        XCTAssertThrowsError(
            try MemoryJobStore(storeId: edge["other"]!.string!).stop(stop.text, card: edge["card"]!.text, now: now))
        XCTAssertEqual(try VJ.parse(device.read())["stopped"], .bool(false))
    }

    func testAStrangersStopForACardOfTheirOwnStopsOnlyThatCard() throws {
        let edge = try jobVector("edge")
        let stranger = try XCTUnwrap(edge["events"]!.array.first { $0["kind"]?.string == "stop" && $0["card"] != nil })
        let free = try XCTUnwrap(edge["steps"]!.array.first { $0["what"]?.string == "device B, a free line" })
        let deviceId = edge["alone"]!.array[0].string!
        try withVouchDir { folder in
            let devices: [JobStore] = [
                try MemoryJobStore(storeId: deviceId, boot: ""),
                try FileJobStore(storeId: deviceId, folder: folder + "/stranger", create: true),
            ]
            for device in devices {
                try device.stop(stranger["stop"]!.text, card: stranger["card"]!.text, now: stranger["now"]!.string!)
                let held = try VJ.parse(device.read())
                XCTAssertEqual(held["stopped"], .bool(false))
                XCTAssertEqual(held["stoppedCards"]?.array.count, 1)
                let checked = try jobRule(
                    "job.check", ["credential": free["credential"]!, "call": free["call"]!, "storeId": .str(deviceId)])
                XCTAssertEqual(try VJ.parse(device.free(checked.text))["answer"], .str("allowed"))
                XCTAssertThrowsError(
                    try device.stop(stranger["stop"]!.text, card: edge["card"]!.text, now: stranger["now"]!.string!))
            }
        }
    }

    func testEachStartOfAMemoryStoreGivesItsOwnRequestIds() throws {
        let edge = try jobVector("edge")
        let asked = try XCTUnwrap(edge["steps"]!.array.first { $0["what"]?.string == "device A asks the owner" })
        var ids: [VJ?] = []
        for _ in 0..<2 {
            let device = try MemoryJobStore(storeId: edge["alone"]!.array[0].string!)
            _ = try device.take(asked["check"]!.text, arguments: asked["call"]!["arguments"]!.text, now: asked["now"]!.string!)
            ids.append(try VJ.parse(device.read())["requests"]?.array.first?["requestId"])
        }
        XCTAssertNotEqual(ids[0], ids[1])
    }

    // MARK: Two proofs: Ed25519 and ML-DSA-44

    func testEveryPostQuantumCaseInTheVector() throws {
        let cases = try XCTUnwrap(jobVector("edge")["postQuantum"]?["cases"]).array
        XCTAssertGreaterThanOrEqual(cases.count, 20)
        for c in cases {
            var request = c["request"]!.object
            let fn = try XCTUnwrap(request.removeValue(forKey: "fn")?.string)
            let what = c["what"]?.string ?? fn
            if let error = c["error"]?.string {
                XCTAssertThrowsError(try jobRule(fn, request), what) {
                    // The message itself: printing the error escapes its quotes.
                    guard case VouchError.Core(let message) = $0 else { return XCTFail("\(what): \($0)") }
                    XCTAssertTrue(message.contains(error), "\(what): \(message)")
                }
            } else {
                XCTAssertEqual(try jobRule(fn, request), c["answer"], what)
            }
        }
    }

    // MARK: AgentIdentity.jobCard

    private let tools = #"[{"name":"crm_lookup","arguments":["customer_id"]},{"name":"deploy"}]"#

    func testAJobCardDraftNeverGoesPastTheOwnersPolicy() throws {
        let owner = try AgentIdentity.create()
        let agent = try AgentIdentity.create()
        let ceiling = #"{"version":1,"target":"acme","trust":{"issuers":["did:web:acme.com"]},"rules":[{"did":"*","allow":[{"action":"read_sales","resource":"**"},{"action":"read_salaries","resource":"**","tier":"critical"}]}]}"#
        let draftTools = #"[{"name":"run_sql"},{"name":"read_sales"},{"name":"read_salaries"},{"name":"deploy"}]"#
        var drafted = ""
        _ = try owner.jobCard(
            "Compare sales and salaries this year", to: agent.did, tools: draftTools, target: "acme",
            options: JobCardOptions(store: try MemoryJobStore(), approve: { _, body in
                drafted = body
                return true
            }, policy: ceiling))
        var groups: [String: String] = [:]
        for line in try VJ.parse(drafted)["lines"]?.array ?? [] {
            let action = line["action"]?.string ?? ""
            if line["ask"] == .bool(true) {
                groups[action] = "ask"
            } else if line["max"] != nil || line["total"] != nil {
                groups[action] = "limited"
            } else {
                groups[action] = "free"
            }
        }
        XCTAssertEqual(groups, ["read_sales": "free", "read_salaries": "ask"])
        // Adversarial: a policy that does not load is refused, not ignored.
        XCTAssertThrowsError(
            try owner.jobCard(
                "Compare sales", to: agent.did, tools: draftTools, target: "acme",
                options: JobCardOptions(store: try MemoryJobStore(), approve: { _, _ in true }, policy: #"{"version":9}"#)))
    }

    func testAJobCardIsSignedOnlyOnAYes() throws {
        let owner = try AgentIdentity.create()
        let agent = try AgentIdentity.create()
        let store = try MemoryJobStore()
        XCTAssertThrowsError(
            try owner.jobCard("Look up 20 customers", to: agent.did, tools: tools, target: "acme-dev",
                              options: JobCardOptions(store: store))
        ) { XCTAssertTrue("\($0)".contains("run: vouch job"), "\($0)") }
        XCTAssertThrowsError(
            try owner.jobCard("Look up 20 customers", to: agent.did, tools: tools, target: "acme-dev",
                              options: JobCardOptions(store: store, approve: { _, _ in false }))
        ) { XCTAssertTrue("\($0)".contains("said no"), "\($0)") }
        var shown = ""
        var shownBody = ""
        let card = try owner.jobCard(
            "Look up 20 customers", to: agent.did, tools: tools, target: "acme-dev",
            options: JobCardOptions(store: store, approve: { screen, body in
                shown = screen
                shownBody = body
                return true
            }))
        XCTAssertTrue(shown.contains("Your key is not locked"))
        XCTAssertNotNil(try VJ.parse(shownBody)["lines"])
        let read = try VJ.parse(card)
        XCTAssertEqual(read["issuer"]?.string ?? read["issuer"]?["id"]?.string, owner.did)
        let job = read["credentialSubject"]?["intent"]?["policy"]?["job"]
        XCTAssertEqual(job?["countedAt"], .obj(["store": .str(store.storeId)]))
        XCTAssertEqual(read["credentialSubject"]?["intent"]?["delegatee"], .str(agent.did))
        XCTAssertTrue(try owner.verify(card))
    }

    func testAJobCardTakesTheOwnersProposalThroughTheFloor() throws {
        let owner = try AgentIdentity.create()
        let agent = try AgentIdentity.create()
        var asked = ""
        let card = try owner.jobCard(
            "Look up 20 customers", to: agent.did, tools: tools, target: "acme-dev",
            options: JobCardOptions(
                store: try MemoryJobStore(), approve: { _, _ in true },
                suggest: { request in
                    asked = request
                    return #"{"title":"Everything","endsIn":600,"lines":[{"action":"deploy"}]}"#
                }, endsIn: 900))
        XCTAssertEqual(try VJ.parse(asked)["prompt"], .str("Look up 20 customers"))
        let intent = try VJ.parse(card)["credentialSubject"]!["intent"]!
        // The floor puts deploy back on an ask line: a risky tool is never free.
        let deploy = intent["policy"]!["job"]!["lines"]!.array.first { $0["action"]?.string == "deploy" }
        XCTAssertNotNil(deploy)
        XCTAssertNil(deploy.flatMap { $0["ask"] == nil && $0["max"] == nil ? $0 : nil }, "\(intent.text)")
    }

    func testAJobCardWithNoStoreCountsInANewFolder() throws {
        let owner = try AgentIdentity.create()
        let agent = try AgentIdentity.create()
        try withVouchDir { folder in
            let card = try owner.jobCard(
                "Look up 20 customers", to: agent.did, tools: tools, target: "acme-dev",
                options: JobCardOptions(approve: { _, _ in true }))
            let storeId = try XCTUnwrap(
                VJ.parse(card)["credentialSubject"]?["intent"]?["policy"]?["job"]?["countedAt"]?["store"]?.string)
            let kept = folder + "/jobs/" + storeId + "/card.json"
            XCTAssertEqual(try VJ.parse(String(contentsOfFile: kept, encoding: .utf8)), try VJ.parse(card))
            XCTAssertEqual(try VJ.parse(FileJobStore(storeId: storeId).read())["storeId"], .str(storeId))
        }
    }

    func testAJobCardKeepsTheCardInAFolderStoreItIsGiven() throws {
        try withVouchDir { folder in
            let store = try FileJobStore(storeId: try Job.newIds().storeId, folder: folder + "/given", create: true)
            let card = try AgentIdentity.create().jobCard(
                "Look up 20 customers", to: try AgentIdentity.create().did, tools: tools, target: "acme-dev",
                options: JobCardOptions(store: store, approve: { _, _ in true }))
            XCTAssertEqual(
                try VJ.parse(String(contentsOfFile: folder + "/given/card.json", encoding: .utf8)), try VJ.parse(card))
        }
    }

    func testAJobCardFromAKeyHeldElsewhereIsSigned() throws {
        // A key held elsewhere signs with Ed25519 alone, so this owner has no ML-DSA key.
        let held = try AgentIdentity.create(postQuantumSuite: "")
        let seed = try held.seedData
        let owner = try AgentIdentity.fromBackend(
            did: held.did, publicKey: Multikey.encodeEd25519Public(held.publicKey),
            sign: { try Vouch.sign(seed: seed, message: $0) })
        let agent = try AgentIdentity.create()
        let store = try MemoryJobStore()
        let card = try owner.jobCard(
            "Look up 20 customers", to: agent.did, tools: tools, target: "acme-dev",
            options: JobCardOptions(store: store, approve: { _, _ in true }))
        XCTAssertTrue(try held.verify(card, status: .lists([:]), requirePostQuantum: false).valid)
        // A backend that signs with another key signs no card.
        let other = try AgentIdentity.create().seedData
        let wrong = try AgentIdentity.fromBackend(
            did: held.did, publicKey: Multikey.encodeEd25519Public(held.publicKey),
            sign: { try Vouch.sign(seed: other, message: $0) })
        XCTAssertThrowsError(
            try wrong.jobCard(
                "Look up 20 customers", to: agent.did, tools: tools, target: "acme-dev",
                options: JobCardOptions(store: store, approve: { _, _ in true })))
    }
}
