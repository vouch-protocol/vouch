// The Swift guard for Gemini Robotics-ER 2 tools plays the shared vectors
// (test-vectors/gemini-robotics), and refuses tampered grants, wrong keys,
// replayed approvals, approvals for another call and a stop that arrives while
// a person decides.

import Foundation
import XCTest

@testable import VouchCore

final class RobotToolsTests: XCTestCase {
    private var savedHome: String?
    private var home: URL?

    override func setUpWithError() throws {
        // A throwaway HOME, so nothing here reads or writes the real ~/.vouch.
        savedHome = ProcessInfo.processInfo.environment["HOME"]
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("vouch-robot-tools-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        home = dir
        setenv("HOME", dir.path, 1)
    }

    override func tearDownWithError() throws {
        if let savedHome { setenv("HOME", savedHome, 1) } else { unsetenv("HOME") }
        if let home { try? FileManager.default.removeItem(at: home) }
    }

    // MARK: Helpers

    private static let vector: Json = {
        let url = Bundle.module.url(forResource: "gemini-robotics", withExtension: "json")!
        return try! JsonReader.read(String(decoding: try! Data(contentsOf: url), as: UTF8.self))
    }()

    private var v: Json { Self.vector }

    private func at(_ value: Json?, _ path: String...) -> Json {
        var here = value ?? .null
        for name in path { here = here[name] ?? .null }
        return here
    }

    private func items(_ value: Json?) -> [Json] {
        if case .array(let list)? = value { return list }
        return []
    }

    private func double(_ value: Json?) -> Double? {
        if case .number(let digits)? = value { return Double(digits) }
        return nil
    }

    private func parse(_ text: String) -> Json { (try? JsonReader.read(text)) ?? .null }

    private func object(_ members: [(String, Json)]) -> Json { .object(members.map { Json.Member($0.0, $0.1) }) }

    /// Two JSON values hold the same thing: members in any order, numbers by value.
    private func same(_ a: Json?, _ b: Json?) -> Bool {
        switch (a ?? .null, b ?? .null) {
        case (.null, .null): return true
        case (.bool(let x), .bool(let y)): return x == y
        case (.number(let x), .number(let y)): return Double(x) == Double(y)
        case (.string(let x), .string(let y)): return x == y
        case (.array(let x), .array(let y)): return x.count == y.count && zip(x, y).allSatisfy { same($0, $1) }
        case (.object(let x), .object(let y)):
            return x.count == y.count && x.allSatisfy { m in Json.object(y)[m.name] != nil && same(m.value, Json.object(y)[m.name]) }
        default: return false
        }
    }

    /// The root with the member at path set to value.
    private func with(_ root: Json, _ path: [String], _ value: Json) -> Json {
        guard let first = path.first else { return value }
        return root.with(first, with(root[first] ?? .null, Array(path.dropFirst()), value))
    }

    struct Party {
        let did: String
        let seed: Data
        let pub: String
        let mldsaKeys: MlDsaKeyPair

        /// The keys another side pins for this party.
        var pin: KeyPin { KeyPin(ed25519: pub, mldsa: try! Multikey.encodeMldsaPublic(mldsaKeys.publicKey)) }
    }

    private func vectorParty(_ name: String) throws -> Party {
        let p = at(v, "parties", name)
        let did = try XCTUnwrap(p["did"]?.string)
        let seed = try XCTUnwrap(Data(base64Encoded: try XCTUnwrap(p["seed"]?.string)))
        let key = try decodeMultikey(multikey: String(did.dropFirst("did:key:".count)))
        let secret = try XCTUnwrap(Data(base64Encoded: try XCTUnwrap(p["mldsaSecretKey"]?.string)))
        let publicKey = try XCTUnwrap(Data(base64Encoded: try XCTUnwrap(p["mldsaPublicKey"]?.string)))
        return Party(did: did, seed: seed, pub: key.rawKey.base64EncodedString(),
                     mldsaKeys: MlDsaKeyPair(secretKey: secret, publicKey: publicKey))
    }

    /// A fresh did:web identity.
    private func webParty(_ domain: String) throws -> Party {
        let made = try generateEd25519()
        return Party(did: "did:web:" + domain, seed: made.seed, pub: made.publicKey.base64EncodedString(),
                     mldsaKeys: try Vouch.generateMldsa())
    }

    private func trustOf(_ who: Party) -> [String: KeyPin] { [who.did: who.pin] }

    /// The members a robotics builder takes to add the ML-DSA proof.
    private func mldsaParams(_ who: Party) -> [(String, Json)] {
        [("mldsaSecretKey", .string(who.mldsaKeys.secretKey.base64EncodedString())),
         ("mldsaPublicKey", .string(who.mldsaKeys.publicKey.base64EncodedString()))]
    }

    private func pinJson(_ who: Party) -> Json {
        object([("ed25519", .string(who.pin.ed25519)), ("mldsa", .string(who.pin.mldsa ?? ""))])
    }

    private func peerMessage(_ from: Party, to: String, _ text: String) throws -> String {
        try VouchRobotics.robotPeerMessage(senderDid: from.did, senderSeed: from.seed, senderMldsaKeys: from.mldsaKeys,
                                           to: to, text: text)
    }

    private func iso(_ date: Date) -> String { ISO8601DateFormatter().string(from: date) }

    /// A person's signed answer to an approval request, as a list of one.
    private func personApproval(_ who: Party, _ actionId: String, _ robotDid: String, _ decision: String) throws -> String {
        let params = object([("approverDid", .string(who.did)), ("actionId", .string(actionId)),
                             ("robotDid", .string(robotDid)), ("decision", .string(decision)),
                             ("validFrom", .string(iso(Date()))),
                             ("validUntil", .string(iso(Date().addingTimeInterval(300))))] + mldsaParams(who))
        return "[" + (try VouchRobotics.buildActionApproval(approverSeed: who.seed, paramsJson: params.text)) + "]"
    }

    final class RanLog: @unchecked Sendable {
        private let lock = NSLock()
        private var names: [String] = []
        func add(_ name: String) {
            lock.lock()
            names.append(name)
            lock.unlock()
        }
        var count: Int {
            lock.lock()
            defer { lock.unlock() }
            return names.count
        }
    }

    /// The signed orders the tools ran under, one per call (nil for a tool
    /// that is not a hand-off).
    final class Orders: @unchecked Sendable {
        private let lock = NSLock()
        private var kept: [String?] = []
        func add(_ order: String?) {
            lock.lock()
            kept.append(order)
            lock.unlock()
        }
        var all: [String?] {
            lock.lock()
            defer { lock.unlock() }
            return kept
        }
    }

    private func vectorTools(_ ran: RanLog) -> [RobotTool] { toolsKeeping(items(v["tools"]), ran, nil) }

    /// The tools, each answering "<name> ran". Every call's signed order goes
    /// into orders.
    private func toolsKeeping(_ specs: [Json], _ ran: RanLog, _ orders: Orders?) -> [RobotTool] {
        specs.map { spec in
            let name = spec["name"]?.string ?? ""
            return RobotTool(spec: spec.text) { call in
                ran.add(name)
                orders?.add(call.order)
                return name + " ran"
            }
        }
    }

    private func numbers(_ value: Json?) -> [Double] { items(value).compactMap(double) }

    private func timeFree(_ note: String) -> String {
        let start = "already done at ".count
        return String(note.prefix(start)) + "<time>" + String(note.dropFirst(start + 20))
    }

    /// A motor command as the vector writes it: point, forceN, speedMps and
    /// nearHumans (each but point may be left out).
    private func vectorMotorCommand(_ m: Json, _ robot: Party) -> MotorCommand {
        var command = MotorCommand(point: numbers(m["point"]))
        command.robotKey = robot.pin
        command.forceN = double(m["forceN"])
        command.speedMps = double(m["speedMps"])
        if case .bool(let yes)? = m["nearHumans"] { command.nearHumans = yes }
        return command
    }

    /// What the controller answered, as the vector writes it.
    private func checkedJson(_ got: MotorCheck) -> Json {
        object([("ok", .bool(got.ok)), ("reasons", .array(got.reasons.map(Json.string)))])
    }

    private var mainGrant: Json { at(v, "grants", "main") }

    private func operatorTrust() throws -> [String: KeyPin] { trustOf(try vectorParty("operator")) }

    // MARK: The shared vector

    final class CaseState: @unchecked Sendable {
        let lock = NSLock()
        var mode = ""
        var kept: String?
        weak var tools: RobotTools?
    }

    /// Every step's answer, from the Swift guard.
    private func playCase(_ c: Json) throws -> Json {
        let operatorParty = try vectorParty("operator")
        let robot = try vectorParty("robot")
        let person = try vectorParty("person")
        let stranger = try vectorParty("stranger")
        let ran = RanLog()
        let orders = Orders()
        let trust = trustOf(operatorParty)
        let state = CaseState()

        var opts = RobotToolsOptions()
        opts.mldsaKeys = robot.mldsaKeys
        let place = c["where"] != nil ? numbers(c["where"]) : [0.5, 0.5, 0.5]
        opts.where = { place }
        var near: Bool? = false
        if let n = c["nearHumans"] {
            if case .bool(let yes) = n { near = yes } else { near = nil }
        }
        let nearNow = near
        opts.nearHumans = { nearNow }
        if let names = c["stops"] {
            let list = Json.array(items(names).map { at(v, "stops", $0.string ?? "") }).text
            opts.stops = { list }
            opts.stopAuthorities = trust
            if let fleet = c["fleet"] { opts.fleet = items(fleet).compactMap(\.string) }
        }
        if let name = c["heartbeat"]?.string {
            let beat = at(v, "heartbeats", name)
            opts.heartbeat = { beat.isNull ? nil : beat.text }
        }
        if let name = c["statusList"]?.string {
            let list = at(v, "statusLists", name).text
            opts.statusLists = { _ in list }
        }
        if let told = c["resolve"] {
            opts.resolve = { _, _ in
                if told.string == "nan" {
                    // A point whose first number is not a number: it goes out as null.
                    return RobotWorld(point: [Double.nan, 0.5, 0.5])
                }
                return RobotWorld(point: self.numbers(told["point"]), forceN: self.double(told["forceN"]),
                                  speedMps: self.double(told["speedMps"]))
            }
        }
        if let window = double(c["repeatWindow"]) { opts.repeatWindow = window }
        opts.approvers = trustOf(person)
        opts.approvalTimeout = 10
        opts.approve = { r in
            state.lock.lock()
            let mode = state.mode
            state.lock.unlock()
            switch mode {
            case "none": return nil
            case "supersede":
                // New text or speech came while the person was deciding.
                state.tools?.supersede()
            case "repeat":
                state.lock.lock()
                defer { state.lock.unlock() }
                return state.kept
            default: break
            }
            let who = mode == "stranger" ? stranger : person
            let action = mode == "otherCall" ? r.actionId + "-other" : r.actionId
            let robotDid = mode == "otherRobot" ? "did:web:other-robot.example" : r.robotDid
            let made = try self.personApproval(who, action, robotDid, mode == "reject" ? "reject" : "approve")
            state.lock.lock()
            state.kept = made
            state.lock.unlock()
            return made
        }
        let grantName = c["grant"]?.string ?? "main"
        let tools = try RobotTools(tools: toolsKeeping(items(v["tools"]), ran, orders), robotDid: robot.did,
                                   robotSeed: robot.seed, grant: at(v, "grants", grantName).text, trust: trust,
                                   options: opts)
        state.tools = tools

        var out: [Json] = []
        for step in items(c["steps"]) {
            state.lock.lock()
            state.mode = step["approval"]?.string ?? ""
            state.lock.unlock()
            let before = ran.count
            let call = at(step, "call")
            var response = parse(tools.call(call["name"]?.string ?? "", arguments: (call["args"] ?? .null).text,
                                            callId: call["id"]?.string))
            let entry = parse(tools.entries.last ?? "{}")
            if entry["decision"]?.string == "already_done", let output = response["output"],
               let note = output["repeat"]?.string {
                response = response.with("output", output.with("repeat", .string(timeFree(note))))
            }
            let called = ran.count > before
            var answer = object([("decision", entry["decision"] ?? .null),
                                 ("reasons", at(entry, "metadata", "reasons")),
                                 ("response", response),
                                 ("hardwareCalled", .bool(called))])
            if let commands = step["motor"] {
                // The robot's controller checks each motor command against the order.
                let order = called ? (orders.all.last ?? nil) : nil
                var checked: [Json] = []
                for m in items(commands) {
                    checked.append(checkedJson(try VouchRobotics.checkMotorCommand(
                        order: order ?? "null", robotDid: robot.did, trust: trust, command: vectorMotorCommand(m, robot))))
                }
                let limits = at(order.map(parse), "credentialSubject", "intent", "handOffLimits")
                answer = answer.with("handOffLimits", limits).with("motor", .array(checked))
            }
            out.append(answer)
        }
        return .array(out)
    }

    func testPlayEverySharedCase() throws {
        let cases = items(v["cases"])
        XCTAssertEqual(cases.count, 55)
        var differ: [String] = []
        for c in cases {
            let want = Json.array(items(c["steps"]).map { $0["expect"] ?? .null })
            let got = try playCase(c)
            if !same(got, want) {
                differ.append("\(c["name"]?.string ?? "")\n  want \(want.text)\n  got  \(got.text)")
            }
        }
        XCTAssert(differ.isEmpty, "\(differ.count) cases differ:\n" + differ.joined(separator: "\n"))
    }

    /// The vector's tool (or setup tool) with this name.
    private func vectorTool(_ name: String) throws -> Json {
        try XCTUnwrap((items(v["tools"]) + items(v["setupTools"])).first { $0["name"]?.string == name }, name)
    }

    /// A guard on grant with the tools in specs, a place, an approver and an
    /// approve function that answers nothing.
    private func setupGuard(_ grant: Json, _ specs: [Json], _ orders: Orders) throws -> RobotTools {
        let robot = try vectorParty("robot")
        var opts = RobotToolsOptions()
        opts.mldsaKeys = robot.mldsaKeys
        opts.where = { [0.5, 0.5, 0.5] }
        opts.approvers = trustOf(try vectorParty("person"))
        opts.approve = { _ in nil }
        return try RobotTools(tools: toolsKeeping(specs, RanLog(), orders), robotDid: robot.did, robotSeed: robot.seed,
                              grant: grant.text, trust: try operatorTrust(), options: opts)
    }

    /// The words of an error from the core.
    private func words(_ error: Error) -> String {
        if let core = error as? VouchError, case .Core(let message) = core { return message }
        return "\(error)"
    }

    /// The tool names a refusal asks to mark as needing approval.
    private func markNamed(_ words: String) -> [String] {
        guard let start = words.range(of: "so mark "), let end = words.range(of: " needsApproval: true"),
              start.upperBound <= end.lowerBound else {
            XCTFail("no tools to mark in: \(words)")
            return []
        }
        return words[start.upperBound..<end.lowerBound].components(separatedBy: ", ")
    }

    /// The limits the guard's hand-off tools that need no approval sign into
    /// their orders: what the order of the first hand-off call that runs
    /// carries (null when none runs or it carries none). A hand-off that needs
    /// approval is refused here, since nobody approves.
    private func handOffLimits(_ tools: RobotTools, _ specs: [Json], _ orders: Orders) -> Json {
        for spec in specs where at(spec, "robotTool", "instruction").string != nil {
            _ = tools.call(spec["name"]?.string ?? "", arguments: #"{"instruction": "wave"}"#)
            if let order = orders.all.last ?? nil {
                return at(parse(order), "credentialSubject", "intent", "handOffLimits")
            }
        }
        return .null
    }

    func testGuardBuildsOrRefusesEverySharedSetup() throws {
        let setups = items(v["setups"])
        XCTAssertEqual(setups.count, 17)
        for setup in setups {
            let specs = try items(setup["tools"]).compactMap(\.string).map(vectorTool)
            let grant = at(v, "grants", setup["grant"]?.string ?? "main")
            let orders = Orders()
            let got: Json
            do {
                let tools = try setupGuard(grant, specs, orders)
                got = object([("refused", .bool(false)), ("mark", .array([])),
                              ("handOffLimits", handOffLimits(tools, specs, orders))])
            } catch {
                got = object([("refused", .bool(true)), ("mark", .array(markNamed(words(error)).map(Json.string))),
                              ("handOffLimits", .null)])
            }
            XCTAssert(same(got, setup["expect"]),
                      "\(setup["name"]?.string ?? ""): want \(setup["expect"]?.text ?? ""), got \(got.text)")
        }
    }

    func testPrintingTheGuardShowsNoSecretKey() throws {
        let robot = try vectorParty("robot")
        let setup = try XCTUnwrap(items(v["setups"]).first { $0["expect"]?["refused"]?.text == "false" })
        let specs = try items(setup["tools"]).compactMap(\.string).map(vectorTool)
        let tools = try setupGuard(at(v, "grants", setup["grant"]?.string ?? "main"), specs, Orders())
        var dumped = ""
        dump(tools, to: &dumped)
        let secrets = [robot.seed, robot.mldsaKeys.secretKey]
        for text in ["\(tools)", String(reflecting: tools), dumped] {
            XCTAssertTrue(text.contains(robot.did), text)
            let squeezed = text.filter { !$0.isWhitespace }
            for secret in secrets {
                XCTAssertFalse(text.contains(secret.base64EncodedString()), text)
                XCTAssertFalse(squeezed.contains(secret.prefix(8).map { "-\($0)" }.joined()), text)
            }
            XCTAssertFalse(text.contains("seed"), text)
        }
    }

    func testControllerChecksEverySharedOrder() throws {
        let robot = try vectorParty("robot")
        let trust = try operatorTrust()
        let orders = items(v["orders"])
        XCTAssertEqual(orders.count, 9)
        for played in orders {
            let got = Json.array(try items(played["commands"]).map { c in
                checkedJson(try VouchRobotics.checkMotorCommand(order: at(played, "order").text, robotDid: robot.did,
                                                                trust: trust, command: vectorMotorCommand(c, robot)))
            })
            XCTAssert(same(got, played["expect"]),
                      "\(played["name"]?.string ?? ""): want \(played["expect"]?.text ?? ""), got \(got.text)")
        }
    }

    func testGrantNamingAGripGatesItAndNarrowsTheHandOff() throws {
        let op = try vectorParty("operator")
        let robot = try vectorParty("robot")
        func gating(_ gated: [String]) throws -> String {
            var options = RobotGrantOptions(robot: robot.did, tools: ["move_arm", "grip", "open_gripper", "run_instruction"],
                                            area: #"{"type": "box", "minM": [0, 0, 0], "maxM": [1, 1, 1]}"#, valid: 3600)
            options.limits = #"{"maxForceN": 20, "maxSpeedMps": 0.5}"#
            options.needsApproval = gated
            options.mldsaKeys = op.mldsaKeys
            return try VouchRobotics.issueRobotGrant(operatorDid: op.did, operatorSeed: op.seed, options: options)
        }
        let grant = try gating(["grip"])
        // A guard without the grip cannot tell what the grant's grip does.
        var bare = RobotToolsOptions()
        bare.mldsaKeys = robot.mldsaKeys
        bare.where = { [0.5, 0.5, 0.5] }
        let without = try ["move_arm", "open_gripper", "run_instruction"].map(vectorTool)
        XCTAssertThrowsError(try RobotTools(tools: toolsKeeping(without, RanLog(), nil), robotDid: robot.did,
                                            robotSeed: robot.seed, grant: grant, trust: try operatorTrust(),
                                            options: bare)) { error in
            XCTAssert(words(error).contains("so mark run_instruction needsApproval: true"), words(error))
        }
        // A grip whose own definition asks no person: the grant gates it.
        let grip = try vectorTool("grip")
        let freeGrip = Json.object(try XCTUnwrap(grip.members).map { (member: Json.Member) -> Json.Member in
            guard member.name == "robotTool", let inner = member.value.members else { return member }
            return Json.Member(member.name, .object(inner.filter { $0.name != "needsApproval" }))
        })
        let specs = [try vectorTool("move_arm"), freeGrip, try vectorTool("open_gripper"), try vectorTool("run_instruction")]
        let ran = RanLog()
        let orders = Orders()
        var opts = RobotToolsOptions()
        opts.mldsaKeys = robot.mldsaKeys
        opts.where = { [0.5, 0.5, 0.5] }
        opts.approvers = trustOf(try vectorParty("person"))
        opts.approve = { _ in nil }
        let tools = try RobotTools(tools: toolsKeeping(specs, ran, orders), robotDid: robot.did,
                                   robotSeed: robot.seed, grant: grant, trust: try operatorTrust(), options: opts)
        let gripped = parse(tools.call("grip", arguments: #"{"force_n": 15}"#))
        XCTAssertNotNil(gripped["error"]?.string, gripped.text)
        XCTAssertEqual(ran.count, 0)
        XCTAssertEqual(output(tools.call("run_instruction", arguments: #"{"instruction": "wave"}"#)), "run_instruction ran")
        XCTAssertEqual(orders.all.count, 1)
        let order = try XCTUnwrap(orders.all.first ?? nil)
        let limits = at(parse(order), "credentialSubject", "intent", "handOffLimits")
        XCTAssert(same(limits, parse(#"{"maxForceN": 0, "maxSpeedMps": 0.5}"#)), limits.text)
        var command = MotorCommand(point: [0.5, 0.5, 0.5])
        command.forceN = 15
        command.speedMps = 0
        command.nearHumans = false
        command.robotKey = robot.pin
        let checked = try VouchRobotics.checkMotorCommand(order: order, robotDid: robot.did, trust: try operatorTrust(),
                                                          command: command)
        XCTAssertFalse(checked.ok)
        XCTAssertEqual(checked.reasons, ["over_limits", "hand_off_limits: force_exceeded: 15N > 0N"])
        XCTAssertThrowsError(try gating(["open_door"]))
    }

    // MARK: Adversarial

    /// A guard on the given grant, with a grip that needs a person.
    private func guardWith(_ approve: @escaping (RobotApprovalRequest) throws -> String?, grant: Json,
                           trust: [String: KeyPin], stops: (() throws -> String)? = nil,
                           ran: RanLog) throws -> RobotTools {
        let robot = try vectorParty("robot")
        var opts = RobotToolsOptions()
        opts.mldsaKeys = robot.mldsaKeys
        opts.where = { [0.5, 0.5, 0.5] }
        opts.nearHumans = { false }
        opts.approvers = trustOf(try vectorParty("person"))
        opts.approvalTimeout = 5
        opts.approve = approve
        if let stops {
            opts.stops = stops
            opts.stopAuthorities = try operatorTrust()
        }
        return try RobotTools(tools: vectorTools(ran), robotDid: robot.did, robotSeed: robot.seed, grant: grant.text,
                              trust: trust, options: opts)
    }

    private func approveBy(_ who: Party) -> (RobotApprovalRequest) throws -> String? {
        { r in try self.personApproval(who, r.actionId, r.robotDid, "approve") }
    }

    private let moveArm = #"{"x": 0.2, "y": 0.3, "z": 0.1, "speed_mps": 0.2}"#

    private func errorText(_ response: String) -> String {
        parse(response)["error"]?.string ?? "(no refusal: \(response))"
    }

    private func output(_ response: String) -> String? { parse(response)["output"]?.string }

    func testTamperedGrantNeverMovesTheRobot() throws {
        let person = try vectorParty("person")
        let ran = RanLog()
        var grant = with(mainGrant, ["toolGrant", "credentialSubject", "intent", "resource"], .string("robot/everything"))
        var tools = try guardWith(approveBy(person), grant: grant, trust: try operatorTrust(), ran: ran)
        XCTAssert(errorText(tools.call("move_arm", arguments: moveArm)).contains("signed grant does not hold"))
        grant = with(mainGrant, ["areaGrant", "credentialSubject", "physicalScope", "maxForceN"], .number("500"))
        tools = try guardWith(approveBy(person), grant: grant, trust: try operatorTrust(), ran: ran)
        XCTAssert(errorText(tools.call("grip", arguments: #"{"force_n": 100}"#)).contains("signed work area does not hold"))
        XCTAssertEqual(ran.count, 0, "the hardware was called")
    }

    func testGrantCheckedWithTheWrongKeyIsRefused() throws {
        let ran = RanLog()
        let trust = [try vectorParty("operator").did: try vectorParty("stranger").pin]
        let tools = try guardWith(approveBy(try vectorParty("person")), grant: mainGrant, trust: trust, ran: ran)
        XCTAssert(errorText(tools.call("move_arm", arguments: moveArm)).contains("signed grant does not hold"))
        XCTAssertEqual(ran.count, 0, "the hardware was called")
    }

    func testApprovalWorksOnceAndForItsOwnCallOnly() throws {
        let person = try vectorParty("person")
        let ran = RanLog()
        let lock = NSLock()
        var first: String?
        let tools = try guardWith({ r in
            lock.lock()
            defer { lock.unlock() }
            // The approval of the call before, sent again.
            if let first { return first }
            first = try self.personApproval(person, r.actionId, r.robotDid, "approve")
            return first
        }, grant: mainGrant, trust: try operatorTrust(), ran: ran)
        XCTAssertEqual(output(tools.call("grip", arguments: #"{"force_n": 10}"#, callId: "call-1")), "grip ran")
        // The same arguments, the same approval: refused.
        XCTAssert(errorText(tools.call("grip", arguments: #"{"force_n": 10}"#, callId: "call-1"))
            .contains("does not hold for this exact call"))
        // Another call with that approval: refused.
        XCTAssert(errorText(tools.call("grip", arguments: #"{"force_n": 12}"#, callId: "call-2"))
            .contains("does not hold for this exact call"))
        XCTAssertEqual(ran.count, 1)
    }

    func testStopArrivingWhileAPersonDecidesRefusesTheCall() throws {
        let person = try vectorParty("person")
        let ran = RanLog()
        let lock = NSLock()
        var stops: [Json] = []
        let stop = at(v, "stops", "forRobot")
        let tools = try guardWith({ r in
            // The operator hits the emergency stop while the person approves.
            lock.lock()
            stops.append(stop)
            lock.unlock()
            return try self.personApproval(person, r.actionId, r.robotDid, "approve")
        }, grant: mainGrant, trust: try operatorTrust(), stops: {
            lock.lock()
            defer { lock.unlock() }
            return Json.array(stops).text
        }, ran: ran)
        XCTAssert(errorText(tools.call("grip", arguments: #"{"force_n": 10}"#)).contains("emergency stop"))
        XCTAssertEqual(ran.count, 0, "the hardware was called")
    }

    struct FeedDown: Error {}

    func testStopsThatCannotBeReadCountAsAStop() throws {
        let ran = RanLog()
        let feeds: [() throws -> String] = [
            { #"[{"not": "a stop"}]"# },
            { throw FeedDown() },
            { "not json at all" },
        ]
        for feed in feeds {
            let tools = try guardWith(approveBy(try vectorParty("person")), grant: mainGrant, trust: try operatorTrust(),
                                      stops: feed, ran: ran)
            XCTAssert(errorText(tools.call("move_arm", arguments: moveArm)).contains("emergency stop"))
        }
        XCTAssertEqual(ran.count, 0, "the hardware was called")
    }

    func testHandOffOrderIsCheckedByTheRobotController() throws {
        let robot = try vectorParty("robot")
        let person = try vectorParty("person")
        let ran = RanLog()
        var tools = vectorTools(ran)
        XCTAssertEqual(parse(tools[5].spec)["name"]?.string, "run_instruction")
        let lock = NSLock()
        var order: String?
        tools[5].run = { call in
            lock.lock()
            order = call.order
            lock.unlock()
            return "handed over"
        }
        var opts = RobotToolsOptions()
        opts.mldsaKeys = robot.mldsaKeys
        opts.where = { [0.5, 0.5, 0.5] }
        opts.approvers = trustOf(person)
        opts.approve = { _ in nil }
        let guarded = try RobotTools(tools: tools, robotDid: robot.did, robotSeed: robot.seed, grant: mainGrant.text,
                                     trust: try operatorTrust(), options: opts)
        XCTAssertEqual(output(guarded.call("run_instruction", arguments: #"{"instruction": "pick up the cup"}"#)),
                       "handed over")
        let signed = try XCTUnwrap(order)
        // grip needs a person and the tools that run without one use no force,
        // so a command handed to the controller uses none either.
        var inside = MotorCommand(point: [0.5, 0.5, 0.5])
        inside.forceN = 0
        inside.speedMps = 0.2
        inside.nearHumans = false
        let trust = try operatorTrust()
        // A did:key robot's order needs its pin: its ML-DSA key is not in its DID.
        XCTAssertEqual(try VouchRobotics.checkMotorCommand(order: signed, robotDid: robot.did, trust: trust,
                                                           command: inside).reasons, ["order_not_verified"])
        inside.robotKey = robot.pin
        let ok = try VouchRobotics.checkMotorCommand(order: signed, robotDid: robot.did, trust: trust, command: inside)
        XCTAssert(ok.ok, "\(ok)")
        XCTAssertEqual(ok.instruction, "pick up the cup")
        let limits = at(parse(signed), "credentialSubject", "intent", "handOffLimits")
        XCTAssertEqual(double(limits["maxForceN"]), 0)
        XCTAssertEqual(double(limits["maxSpeedMps"]), 0.5)
        var grip = inside
        grip.forceN = 15
        grip.speedMps = 0
        XCTAssertEqual(try VouchRobotics.checkMotorCommand(order: signed, robotDid: robot.did, trust: trust,
                                                           command: grip).reasons,
                       ["over_limits", "hand_off_limits: force_exceeded: 15N > 0N"])
        // A command that does not say its force, or whose force is not a number: refused.
        var unsaid = inside
        unsaid.forceN = nil
        XCTAssertFalse(try VouchRobotics.checkMotorCommand(order: signed, robotDid: robot.did, trust: trust,
                                                           command: unsaid).ok)
        var notANumberForce = inside
        notANumberForce.forceN = Double.nan
        XCTAssertFalse(try VouchRobotics.checkMotorCommand(order: signed, robotDid: robot.did, trust: trust,
                                                           command: notANumberForce).ok)
        // The limits taken out of the order, or raised: the order no longer holds.
        let intent = at(parse(signed), "credentialSubject", "intent")
        let removed = Json.object((intent.members ?? []).filter { $0.name != "handOffLimits" })
        for changed in [removed, intent.with("handOffLimits", parse(#"{"maxForceN": 20}"#))] {
            let widened = with(parse(signed), ["credentialSubject", "intent"], changed).text
            XCTAssertEqual(try VouchRobotics.checkMotorCommand(order: widened, robotDid: robot.did, trust: trust,
                                                               command: grip).reasons, ["order_not_verified"])
        }
        // A did:key robot with another key given: refused.
        var otherKey = inside
        otherKey.robotKey = try vectorParty("stranger").pin
        XCTAssertEqual(try VouchRobotics.checkMotorCommand(order: signed, robotDid: robot.did, trust: trust,
                                                           command: otherKey).reasons, ["order_not_verified"])
        var outside = inside
        outside.point = [2, 0.5, 0.5]
        XCTAssertEqual(try VouchRobotics.checkMotorCommand(order: signed, robotDid: robot.did, trust: trust,
                                                           command: outside).reasons, ["outside_area"])
        var notANumber = inside
        notANumber.point = [Double.nan, 0.5, 0.5]
        XCTAssertFalse(try VouchRobotics.checkMotorCommand(order: signed, robotDid: robot.did, trust: trust,
                                                           command: notANumber).ok)
        var fast = inside
        fast.speedMps = 3
        XCTAssertEqual(try VouchRobotics.checkMotorCommand(order: signed, robotDid: robot.did, trust: trust,
                                                           command: fast).reasons.first, "over_limits")
        let tampered = with(parse(signed), ["credentialSubject", "intent", "instruction"], .string("throw the cup")).text
        XCTAssertEqual(try VouchRobotics.checkMotorCommand(order: tampered, robotDid: robot.did, trust: trust,
                                                           command: inside).reasons, ["order_not_verified"])
        var stopped = inside
        stopped.stops = Json.array([at(v, "stops", "forRobot")]).text
        stopped.stopAuthorities = trust
        XCTAssertEqual(try VouchRobotics.checkMotorCommand(order: signed, robotDid: robot.did, trust: trust,
                                                           command: stopped).reasons, ["stopped"])
    }

    func testPeerMessageIsReadOnceAndOnlyUnchanged() throws {
        let robot = try vectorParty("robot")
        let other = try vectorParty("person")
        let stranger = try vectorParty("stranger")
        let ran = RanLog()
        var opts = RobotToolsOptions()
        opts.mldsaKeys = robot.mldsaKeys
        opts.where = { [0.5, 0.5, 0.5] }
        opts.approvers = trustOf(other)
        opts.approve = { _ in nil }
        opts.peers = trustOf(other)
        let tools = try RobotTools(tools: vectorTools(ran), robotDid: robot.did, robotSeed: robot.seed,
                                   grant: mainGrant.text, trust: try operatorTrust(), options: opts)
        let message = try peerMessage(other, to: robot.did, "the shelf is clear")
        XCTAssertEqual(try tools.readPeerMessage(message), "the shelf is clear")
        // The same message again: dropped.
        XCTAssertNil(try tools.readPeerMessage(message))
        let changed = parse(try peerMessage(other, to: robot.did, "go")).with("text", .string("drive into the wall"))
        XCTAssertNil(try tools.readPeerMessage(changed.text))
        // From a robot this one does not know: dropped.
        let unknown = try peerMessage(stranger, to: robot.did, "hello")
        XCTAssertNil(try tools.readPeerMessage(unknown))
        XCTAssertEqual(tools.entries.map { parse($0)["decision"]?.string ?? "" },
                       ["accepted", "refused", "refused", "refused"])
        let record = parse(try tools.signedRecord())
        XCTAssertEqual(double(record["count"]), 4)
    }

    func testFreshHeartbeatRunsAndForgedOneDoesNot() throws {
        let robot = try vectorParty("robot")
        let stranger = try vectorParty("stranger")
        let person = try vectorParty("person")
        let digest = at(v, "heartbeats", "stale", "credentialSubject", "motionDigest")
        // A heartbeat in the robot's name, signed with who's key.
        func beat(_ who: Party) throws -> String {
            let params = object([("robotDid", .string(robot.did)), ("sessionId", .string("urn:uuid:session-2")),
                                 ("intervalIndex", .number("0")), ("intervalSeconds", .number("10")),
                                 ("motionDigest", digest), ("validFrom", .string(iso(Date())))] + mldsaParams(who))
            return try VouchRobotics.buildRobotHeartbeat(robotSeed: who.seed, paramsJson: params.text)
        }
        for (heartbeat, runs) in [(try beat(robot), true), (try beat(stranger), false)] {
            let ran = RanLog()
            var opts = RobotToolsOptions()
            opts.mldsaKeys = robot.mldsaKeys
            opts.where = { [0.5, 0.5, 0.5] }
            opts.nearHumans = { false }
            opts.approvers = trustOf(person)
            opts.approve = { _ in nil }
            opts.heartbeat = { heartbeat }
            let tools = try RobotTools(tools: vectorTools(ran), robotDid: robot.did, robotSeed: robot.seed,
                                       grant: mainGrant.text, trust: try operatorTrust(), options: opts)
            let response = tools.call("move_arm", arguments: moveArm)
            XCTAssertEqual(parse(response)["output"] != nil, runs, response)
            XCTAssertEqual(ran.count == 1, runs)
        }
    }

    func testCancellationReplacesAWaitingCall() throws {
        let person = try vectorParty("person")
        let ran = RanLog()
        let state = CaseState()
        let tools = try guardWith({ r in
            // The Live session cancels this call while the person decides.
            _ = state.tools?.respond(Json.object([Json.Member("ids", .array([.string(r.callId)]))]).text)
            return try self.personApproval(person, r.actionId, r.robotDid, "approve")
        }, grant: mainGrant, trust: try operatorTrust(), ran: ran)
        state.tools = tools
        let answers = items(parse(tools.respond(#"{"functionCalls": [{"id": "fc-1", "name": "grip", "args": {"force_n": 10}}]}"#)))
        XCTAssertEqual(answers.count, 1)
        XCTAssertEqual(answers.first?["id"]?.string, "fc-1")
        XCTAssert((answers.first?["response"]?["error"]?.string ?? "").contains("Vouch Protocol refused grip"),
                  answers.first?.text ?? "")
        XCTAssertEqual(ran.count, 0, "the hardware was called")
    }

    // MARK: did:web

    private func webGrant(_ issuer: Party, _ robot: Party) throws -> String {
        var options = RobotGrantOptions(robot: robot.did, tools: ["move_arm", "grip", "run_instruction"],
                                        area: #"{"type": "box", "minM": [0, 0, 0], "maxM": [1, 1, 1]}"#, valid: 3600)
        options.limits = #"{"maxForceN": 20, "maxSpeedMps": 0.5}"#
        options.mldsaKeys = issuer.mldsaKeys
        return try VouchRobotics.issueRobotGrant(operatorDid: issuer.did, operatorSeed: issuer.seed, options: options)
    }

    private func webGuard(_ robot: Party, _ grant: String, _ trust: [String: KeyPin],
                          _ tools: [RobotTool]) throws -> RobotTools {
        var opts = RobotToolsOptions()
        opts.mldsaKeys = robot.mldsaKeys
        opts.where = { [0.5, 0.5, 0.5] }
        opts.nearHumans = { false }
        opts.approvers = trustOf(try vectorParty("person"))
        opts.approve = { _ in nil }
        return try RobotTools(tools: tools, robotDid: robot.did, robotSeed: robot.seed, grant: grant, trust: trust,
                              options: opts)
    }

    func testDidWebRobotMovesUnderADidWebOperatorGrant() throws {
        let operatorParty = try webParty("operator.example")
        let robot = try webParty("robot.example")
        let ran = RanLog()
        let tools = try webGuard(robot, try webGrant(operatorParty, robot), trustOf(operatorParty), vectorTools(ran))
        let response = tools.call("move_arm", arguments: moveArm)
        XCTAssertEqual(output(response), "move_arm ran", response)
        XCTAssertEqual(ran.count, 1)
    }

    func testDidWebGrantFromAnOperatorTheRobotDoesNotTrustIsRefused() throws {
        let operatorParty = try webParty("operator.example")
        let stranger = try webParty("stranger.example")
        let robot = try webParty("robot.example")
        let ran = RanLog()
        let tools = try webGuard(robot, try webGrant(stranger, robot), trustOf(operatorParty), vectorTools(ran))
        XCTAssert(errorText(tools.call("move_arm", arguments: moveArm)).contains("signed grant does not hold"))
        XCTAssertEqual(ran.count, 0, "the hardware was called")
    }

    func testDidWebRobotHandsOffAndItsControllerChecksWithItsKey() throws {
        let operatorParty = try webParty("operator.example")
        let robot = try webParty("robot.example")
        let ran = RanLog()
        let trust = trustOf(operatorParty)
        var list = vectorTools(ran)
        let lock = NSLock()
        var order: String?
        list[5].run = { call in
            lock.lock()
            order = call.order
            lock.unlock()
            return "handed over"
        }
        let tools = try webGuard(robot, try webGrant(operatorParty, robot), trust, list)
        XCTAssertEqual(output(tools.call("run_instruction", arguments: #"{"instruction": "pick up the cup"}"#)),
                       "handed over")
        let signed = try XCTUnwrap(order)
        var command = MotorCommand(point: [0.5, 0.5, 0.5])
        command.forceN = 0
        command.speedMps = 0.2
        command.nearHumans = false
        command.robotKey = robot.pin
        let ok = try VouchRobotics.checkMotorCommand(order: signed, robotDid: robot.did, trust: trust, command: command)
        XCTAssert(ok.ok, "\(ok)")
        // Without the robot's key a did:web order cannot be checked.
        command.robotKey = nil
        XCTAssertEqual(try VouchRobotics.checkMotorCommand(order: signed, robotDid: robot.did, trust: trust,
                                                           command: command).reasons, ["robot_key_needed"])
        // Another key (a stranger's, the operator's): refused.
        for key in [try webParty("robot.example").pin, operatorParty.pin, KeyPin(ed25519: robot.pub)] {
            command.robotKey = key
            XCTAssertEqual(try VouchRobotics.checkMotorCommand(order: signed, robotDid: robot.did, trust: trust,
                                                               command: command).reasons, ["order_not_verified"])
        }
        // The robot's key never lets the robot start a grant.
        command.robotKey = robot.pin
        XCTAssertEqual(try VouchRobotics.checkMotorCommand(order: signed, robotDid: robot.did, trust: trustOf(robot),
                                                           command: command).reasons, ["order_not_verified"])
    }

    // MARK: Record, time, re-check and declarations

    final class Lines: @unchecked Sendable {
        private let lock = NSLock()
        private var kept: [String] = []
        func add(_ line: String) {
            lock.lock()
            kept.append(line)
            lock.unlock()
        }
        var all: [String] {
            lock.lock()
            defer { lock.unlock() }
            return kept
        }
    }

    struct DiskFull: Error {}

    /// The options the tests below start from: a place, nobody near, one approver
    /// who says nothing.
    private func plainOptions() throws -> RobotToolsOptions {
        var opts = RobotToolsOptions()
        opts.mldsaKeys = try vectorParty("robot").mldsaKeys
        opts.where = { [0.5, 0.5, 0.5] }
        opts.nearHumans = { false }
        opts.approvers = trustOf(try vectorParty("person"))
        opts.approve = { _ in nil }
        return opts
    }

    private func mainGuard(_ opts: RobotToolsOptions, _ tools: [RobotTool]) throws -> RobotTools {
        let robot = try vectorParty("robot")
        return try RobotTools(tools: tools, robotDid: robot.did, robotSeed: robot.seed, grant: mainGrant.text,
                              trust: try operatorTrust(), options: opts)
    }

    func testRecordSinkThatFailsRefusesTheCall() throws {
        let ran = RanLog()
        var opts = try plainOptions()
        opts.onRecord = { _ in throw DiskFull() }
        let tools = try mainGuard(opts, vectorTools(ran))
        let response = tools.call("move_arm", arguments: moveArm)
        XCTAssert(errorText(response).contains("its record could not be written"), response)
        // A refusal stands even when it is not written.
        XCTAssert(errorText(tools.call("move_arm", arguments: #"{"x": 2, "y": 0, "z": 0, "speed_mps": 0.2}"#))
            .contains("Vouch Protocol refused move_arm"))
        XCTAssertEqual(ran.count, 0, "the hardware was called")
        XCTAssertEqual(tools.entries, [])
        XCTAssertEqual(tools.trailText, "")
    }

    func testRecordSinkGetsEveryTrailLine() throws {
        let ran = RanLog()
        let lines = Lines()
        var opts = try plainOptions()
        opts.onRecord = { lines.add($0) }
        let tools = try mainGuard(opts, vectorTools(ran))
        XCTAssertEqual(output(tools.call("move_arm", arguments: moveArm)), "move_arm ran")
        XCTAssertEqual(lines.all.count, 1)
        XCTAssertEqual(tools.trailText, lines.all.joined(separator: "\n") + "\n")
    }

    func testRecordSinkThatFailsRefusesAPeerMessage() throws {
        let robot = try vectorParty("robot")
        let other = try vectorParty("person")
        var opts = try plainOptions()
        opts.peers = trustOf(other)
        opts.onRecord = { _ in throw DiskFull() }
        let tools = try mainGuard(opts, vectorTools(RanLog()))
        let message = try peerMessage(other, to: robot.did, "the shelf is clear")
        XCTAssertNil(try tools.readPeerMessage(message))
        XCTAssertEqual(tools.entries, [])
    }

    func testToolTextThatLooksLikeJsonStaysAString() throws {
        var list = vectorTools(RanLog())
        list[0].run = { _ in #"{"done": true}"# }
        let tools = try mainGuard(try plainOptions(), list)
        XCTAssertEqual(output(tools.call("move_arm", arguments: moveArm)), #"{"done": true}"#)
    }

    final class TestClock: @unchecked Sendable {
        private let lock = NSLock()
        private var time: Date
        init(_ time: Date) { self.time = time }
        var now: Date {
            get {
                lock.lock()
                defer { lock.unlock() }
                return time
            }
            set {
                lock.lock()
                time = newValue
                lock.unlock()
            }
        }
    }

    func testApprovalThatComesAfterItsWaitIsRefused() throws {
        let person = try vectorParty("person")
        let ran = RanLog()
        let start = Date()
        let clock = TestClock(start)
        var opts = try plainOptions()
        opts.approvalTimeout = 5
        opts.clock = { clock.now }
        opts.approve = { r in
            let made = try self.personApproval(person, r.actionId, r.robotDid, "approve")
            // The robot's clock says the wait is over when the answer comes.
            clock.now = start.addingTimeInterval(20)
            return made
        }
        let tools = try mainGuard(opts, vectorTools(ran))
        let response = tools.call("grip", arguments: #"{"force_n": 10}"#)
        XCTAssert(errorText(response).contains("no person approved it in time"), response)
        XCTAssertEqual(ran.count, 0, "the hardware was called")
    }

    func testApprovalTimeoutThatIsNotAFiniteNumberIsRefused() throws {
        for timeout in [Double.nan, Double.infinity, -Double.infinity] {
            var opts = try plainOptions()
            opts.approvalTimeout = timeout
            XCTAssertThrowsError(try mainGuard(opts, vectorTools(RanLog()))) { error in
                XCTAssert("\(error)".contains("approval_timeout_seconds must be a positive number of seconds"),
                          "\(error)")
            }
        }
    }

    func testCheckAgainIsBoundToTheSignedCall() throws {
        let robot = try vectorParty("robot")
        let robotOnly = object([("did", .string(robot.did)),
                                ("mldsaPublicKey", .string(robot.mldsaKeys.publicKey.base64EncodedString()))])
        let signer = object([("did", .string(robot.did)), ("seed", .string(robot.seed.base64EncodedString()))]
            + mldsaParams(robot))
        let trust = object([(try vectorParty("operator").did, pinJson(try vectorParty("operator")))])
        let now = Json.number(String(Int64(Date().timeIntervalSince1970 * 1000)))
        func ask(_ request: [(String, Json)]) throws -> Json {
            try JsonReader.read(VouchCore.robotToolsRules(requestJson: object(request).text))
        }
        let started = try ask([("fn", .string("start")), ("robot", robotOnly), ("grant", mainGrant), ("trust", trust),
                               ("tools", at(v, "tools")), ("where", .bool(true)), ("approve", .bool(true)),
                               ("approvers", object([(try vectorParty("person").did,
                                                      pinJson(try vectorParty("person")))])),
                               ("stops", .bool(false))])
        let grip = try XCTUnwrap(items(started["tools"]).first { $0["name"]?.string == "grip" })
        func check(_ force: String, _ callId: String, signed: Json?) throws -> Json {
            var request: [(String, Json)] = [
                ("fn", .string("check")), ("robot", signer), ("grant", mainGrant), ("trust", trust),
                ("name", .string("grip")), ("tool", grip), ("arguments", object([("force_n", .number(force))])),
                ("callId", .string(callId)), ("nowMs", now), ("where", .array([.number("0.5"), .number("0.5"), .number("0.5")])),
                ("nearHumans", .bool(false)), ("resolver", .bool(false)),
            ]
            if let signed { request.append(("signed", signed)) }
            return try ask(request)
        }
        let first = try check("10", "call-1", signed: nil)
        XCTAssertEqual(first["ok"]?.text, "true", first.text)
        let signed = try XCTUnwrap(first["signed"])
        XCTAssertEqual(try check("10", "call-1", signed: signed)["ok"]?.text, "true")
        for again in [try check("15", "call-1", signed: signed), try check("10", "call-2", signed: signed)] {
            XCTAssertEqual(again["ok"]?.text, "false", again.text)
            XCTAssertEqual(again["decision"]?["reasons"]?.strings, ["grant_not_verified"], again.text)
        }
    }

    // MARK: Both proofs

    /// The main grant with the ML-DSA proof of one of its two grants taken off.
    private func withoutMldsa(_ part: String) -> Json {
        let proofs = items(at(mainGrant, part, "proof"))
        let kept = proofs.filter { !($0["cryptosuite"]?.string ?? "").hasPrefix("mldsa") }
        XCTAssertEqual(kept.count + 1, proofs.count, "\(part) carries one ML-DSA proof")
        return with(mainGrant, [part, "proof"], .array(kept))
    }

    func testGrantWithoutItsMldsaProofNeverMovesTheRobot() throws {
        let person = try vectorParty("person")
        for part in ["toolGrant", "areaGrant"] {
            let ran = RanLog()
            let tools = try guardWith(approveBy(person), grant: withoutMldsa(part), trust: try operatorTrust(), ran: ran)
            let response = tools.call("move_arm", arguments: moveArm)
            XCTAssert(errorText(response).contains("does not hold"), "\(part): \(response)")
            XCTAssertEqual(ran.count, 0, "the hardware was called")
        }
    }

    /// What goes to standard error while `run` runs.
    private func standardError(_ run: () throws -> Void) throws -> String {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("stderr-\(UUID().uuidString)")
        XCTAssert(FileManager.default.createFile(atPath: file.path, contents: nil))
        defer { try? FileManager.default.removeItem(at: file) }
        let to = try FileHandle(forWritingTo: file)
        let saved = dup(2)
        dup2(to.fileDescriptor, 2)
        defer {
            dup2(saved, 2)
            close(saved)
        }
        try run()
        return String(decoding: try Data(contentsOf: file), as: UTF8.self)
    }

    func testGuardNeedsTheRobotsMldsaKeyOrTheOptOut() throws {
        var opts = try plainOptions()
        opts.mldsaKeys = nil
        XCTAssertThrowsError(try mainGuard(opts, vectorTools(RanLog()))) { error in
            XCTAssert("\(error)".contains("this signer holds no post-quantum key"), "\(error)")
        }
        XCTAssertEqual(try standardError { _ = try mainGuard(try plainOptions(), vectorTools(RanLog())) }, "")
        opts.postQuantum = false
        let said = try standardError { _ = try mainGuard(opts, vectorTools(RanLog())) }
        XCTAssert(said.contains("postQuantum: false"), said)
        XCTAssertEqual(said.split(separator: "\n").count, 1, said)
    }

    func testOperatorWithoutAnMldsaKeyNeedsTheOptOutOnBothSides() throws {
        let operatorParty = try webParty("operator.example")
        let robot = try webParty("robot.example")
        let alone = [operatorParty.did: KeyPin(ed25519: operatorParty.pub)]
        var options = RobotGrantOptions(robot: robot.did, tools: ["move_arm"],
                                        area: #"{"type": "box", "minM": [0, 0, 0], "maxM": [1, 1, 1]}"#, valid: 3600)
        options.limits = #"{"maxForceN": 20, "maxSpeedMps": 0.5}"#
        func issue() throws -> String {
            try VouchRobotics.issueRobotGrant(operatorDid: operatorParty.did, operatorSeed: operatorParty.seed,
                                              options: options)
        }
        XCTAssertThrowsError(try issue(), "a grant with both proofs needs the operator's ML-DSA key")
        options.postQuantum = false
        let grant = try issue()

        let ran = RanLog()
        let byDefault = try webGuard(robot, grant, alone, vectorTools(ran))
        let refused = byDefault.call("move_arm", arguments: moveArm)
        XCTAssert(errorText(refused).contains("does not hold"), refused)
        XCTAssertEqual(ran.count, 0, "an Ed25519-only grant moved the robot by default")

        var opts = try plainOptions()
        opts.mldsaKeys = nil
        opts.postQuantum = false
        let tools = try RobotTools(tools: vectorTools(ran), robotDid: robot.did, robotSeed: robot.seed, grant: grant,
                                   trust: alone, options: opts)
        let response = tools.call("move_arm", arguments: moveArm)
        XCTAssertEqual(output(response), "move_arm ran", response)
    }

    func testMotorCheckOptOutIsLogged() throws {
        let robot = try vectorParty("robot")
        var command = MotorCommand(point: [0.5, 0.5, 0.5])
        command.postQuantum = false
        let said = try standardError {
            _ = try VouchRobotics.checkMotorCommand(order: "{}", robotDid: robot.did, trust: try operatorTrust(),
                                                    command: command)
        }
        XCTAssert(said.contains("postQuantum: false"), said)
    }

    func testDeclarationsMatchTheSharedFile() throws {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "gemini-robotics-declarations", withExtension: "json"))
        let want = try JsonReader.read(String(decoding: try Data(contentsOf: url), as: UTF8.self))
        let tools = try mainGuard(try plainOptions(), vectorTools(RanLog()))
        let got = parse(tools.declarations())
        XCTAssert(same(got, want), "got \(got.text)")
    }
}
