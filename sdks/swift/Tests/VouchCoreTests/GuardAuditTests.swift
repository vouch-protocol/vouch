import Foundation
import XCTest

#if canImport(Glibc)
import Glibc
#elseif canImport(Darwin)
import Darwin
#endif

@testable import VouchCore

/// Audit by default (new in 5.0.0): a guard records each decision before its
/// answer goes back, with the real core.
final class GuardAuditTests: XCTestCase {
    private static let trail = "vouch-audit.jsonl"

    private var agent: AgentIdentity!
    private var folders: [String] = []
    private let files = FileManager.default
    private let saidLock = NSLock()
    private var said: [(level: String, text: String)] = []

    override func setUpWithError() throws {
        agent = try AgentIdentity.create()
    }

    override func tearDown() {
        for folder in folders {
            if let inside = files.enumerator(atPath: folder) {
                for case let name as String in inside {
                    try? files.setAttributes([.posixPermissions: 0o700], ofItemAtPath: folder + "/" + name)
                }
            }
            try? files.setAttributes([.posixPermissions: 0o700], ofItemAtPath: folder)
            try? files.removeItem(atPath: folder)
        }
    }

    private var root: Bool { geteuid() == 0 }

    private func folder() throws -> String {
        let made = (NSTemporaryDirectory() as NSString).appendingPathComponent("vouch-audit-\(UUID().uuidString)")
        try files.createDirectory(atPath: made, withIntermediateDirectories: true)
        // The core names the real path (on macOS /var is a link to /private/var).
        guard let resolved = realpath(made, nil) else { return made }
        let real = String(cString: resolved)
        free(resolved)
        folders.append(real)
        return real
    }

    @discardableResult
    private func write(_ folder: String, _ name: String, _ text: String, mode: Int = 0o600) throws -> String {
        let file = folder + "/" + name
        try Data(text.utf8).write(to: URL(fileURLWithPath: file))
        try files.setAttributes([.posixPermissions: mode], ofItemAtPath: file)
        return file
    }

    // The proofValue of each proof in a credential's proof set.
    private func proofValues(_ credential: String) throws -> [String] {
        guard case .array(let proofs)? = try JsonReader.read(credential)["proof"] else { return [] }
        return proofs.compactMap { $0["proofValue"]?.string }
    }

    private func read(_ file: String) -> String? {
        files.contents(atPath: file).map { String(decoding: $0, as: UTF8.self) }
    }

    private func chmod(_ path: String, _ mode: Int) throws {
        try files.setAttributes([.posixPermissions: mode], ofItemAtPath: path)
    }

    private func policyText(_ audit: String = "") -> String {
        "{\"version\": 1, \"target\": \"crm\", \"trust\": {\"keys\": \(try! PinnedKeys.text(agent)), \"issuers\": [\"\(agent.did)\"]}, \(audit)"
            + "\"rules\": [{\"did\": \"\(agent.did)\", \"allow\": [{\"action\": \"read\", \"resource\": \"customers/**\"},"
            + " {\"action\": \"pay\", \"resource\": \"**\"}]}]}"
    }

    /// A policy file in a folder of its own.
    private func policyIn(_ folder: String, _ audit: String = "") throws -> String {
        try write(folder, "vouch-policy.json", policyText(audit))
    }

    /// A guard over the real core, whose notes about its trail this test hears.
    private func guardOf(
        _ policy: String, audit: Audit? = nil, clock: @escaping () throws -> Date = { Date() },
        log: @escaping (String) throws -> Void = { _ in }
    ) throws -> Guard {
        try Guard(
            policy: Policy.load(policy), core: .native, replayStore: MemoryReplayStore(), clock: clock, log: log,
            audit: audit,
            say: { [self] level, text in saidLock.lock(); said.append((level, text)); saidLock.unlock() })
    }

    private let seven = Call("read", "customers/7")

    private func signed() throws -> String {
        try agent.sign(action: "read", target: "crm", resource: "customers/7")
    }

    private func entries(_ file: String) throws -> [Json] {
        try (read(file) ?? "").split(separator: "\n").map { try JsonReader.read(String($0)) }
    }

    /// How many entries the core's trail reader counts. It checks every line and
    /// the chain, and throws for a broken trail.
    private func verified(_ file: String) throws -> Int {
        let request = Json.object([Json.Member("fn", .string("open")), Json.Member("path", .string(file))])
        let answer = try JsonReader.read(trailFile(requestJson: request.text))
        guard case .number(let count)? = answer["state"]?["count"] else { return -1 }
        return Int(count) ?? -1
    }

    private func refusal(_ work: () throws -> Any) -> String {
        do {
            _ = try work()
        } catch let error as PolicyError {
            return error.description
        } catch {
            return "another error: \(error)"
        }
        return ""
    }

    private func vector(_ part: String) throws -> [Json] {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "guard-audit", withExtension: "json"))
        let vector = try JsonReader.read(String(decoding: try Data(contentsOf: url), as: UTF8.self))
        guard case .array(let cases)? = vector[part] else { throw PolicyError("no \(part)") }
        return cases
    }

    /// Two JSON values with the same members, in any order.
    private func same(_ a: Json?, _ b: Json?) -> Bool {
        switch (a, b) {
        case (nil, nil), (.null?, nil), (nil, .null?), (.null?, .null?): return true
        case (.object(let x)?, .object(let y)?):
            return x.count == y.count && x.allSatisfy { m in same(m.value, Json.object(y)[m.name]) }
        case (.array(let x)?, .array(let y)?):
            return x.count == y.count && zip(x, y).allSatisfy { same($0, $1) }
        default:
            return a?.text == b?.text
        }
    }

    func testEveryDecisionIsRecordedNextToThePolicyByDefault() throws {
        let dir = try folder()
        let gate = try guardOf(try policyIn(dir))
        let trail = dir + "/" + GuardAuditTests.trail
        XCTAssertEqual(gate.auditPath, trail)
        XCTAssertEqual(said.map(\.level), ["info"])
        XCTAssertEqual(
            said.first?.text,
            "Vouch Protocol records every decision in \(trail). To change it, set \"audit\" in the policy file. "
                + "To read it: vouch history <DID>.")

        XCTAssertTrue(gate.check(try signed(), seven).allowed)
        XCTAssertEqual(gate.check(nil, seven).reason, GuardReason.noCredential)
        let got = try entries(trail)
        XCTAssertEqual(got.map { $0["decision"]?.string }, ["allowed", "denied"])
        XCTAssertEqual(got[0]["actor"]?.string, agent.did)
        XCTAssertEqual(got[0]["resource"]?.string, "customers/7")
        XCTAssertTrue(got[0]["metadata"]?["policyId"]?.string?.hasPrefix("sha256:") == true)
        XCTAssertEqual(got[1]["metadata"]?["reason"]?.string, GuardReason.noCredential)
        XCTAssertEqual(try verified(trail), 2)
        XCTAssertEqual((try files.attributesOfItem(atPath: trail)[.posixPermissions] as? NSNumber)?.intValue, 0o600)
    }

    func testRulesWrittenInCodeRecordInTheWorkingDirectory() throws {
        let gate = try Guard(Policy.parse(policyText()), replayStore: MemoryReplayStore(), log: { _ in })
        XCTAssertEqual(gate.auditPath, files.currentDirectoryPath + "/" + GuardAuditTests.trail)
    }

    func testADefaultPlaceThatCannotBeWrittenWarnsAndKeepsServing() throws {
        if root { return }  // root may write anywhere
        let dir = try folder()
        let policy = try policyIn(dir)
        try chmod(dir, 0o500)
        defer { try? chmod(dir, 0o700) }
        let decision = try guardOf(policy).check(try signed(), seven)
        try chmod(dir, 0o700)

        XCTAssertTrue(decision.allowed)
        XCTAssertEqual(said.map(\.level), ["warning"])
        let text = said.first?.text ?? ""
        XCTAssertTrue(text.hasPrefix("Vouch Protocol cannot record decisions in \(dir)/\(GuardAuditTests.trail) ("), text)
        XCTAssertTrue(text.contains("\"audit\": {\"file\": \"...\"}") && text.contains("\"audit\": false"), text)
        XCTAssertFalse(files.fileExists(atPath: dir + "/" + GuardAuditTests.trail))
    }

    func testANamedFileThatCannotBeWrittenStopsTheStart() throws {
        if root { return }
        let dir = try folder()
        let policy = try policyIn(dir)
        let locked = dir + "/locked"
        try files.createDirectory(atPath: locked, withIntermediateDirectories: false)
        try chmod(locked, 0o500)
        defer { try? chmod(locked, 0o700) }
        var message = refusal { try self.guardOf(policy, audit: .file(locked + "/audit.jsonl")) }
        XCTAssertTrue(message.contains("cannot record decisions in"), message)
        let named = try policyIn(try folder(), "\"audit\": {\"file\": \"\(locked)/audit.jsonl\"}, ")
        message = refusal { try self.guardOf(named) }
        XCTAssertTrue(message.contains("cannot record decisions in"), message)
        // A name that is not whole is read from the policy's folder.
        message = refusal { try self.guardOf(policy, audit: .file("locked/audit.jsonl", required: true)) }
        XCTAssertTrue(message.contains(locked + "/audit.jsonl"), message)
    }

    func testRequiredRefusesACallWhoseEntryIsNotWrittenAndWorksAgainOnceItCanBe() throws {
        if root { return }
        let dir = try folder()
        let policy = try policyIn(dir, "\"audit\": {\"required\": true}, ")
        try chmod(dir, 0o500)
        let logLock = NSLock()
        var logged: [String] = []
        let gate = try guardOf(policy, log: { line in logLock.lock(); logged.append(line); logLock.unlock() })
        let refused = gate.check(try signed(), seven)
        // One line only: the refusal, not the decision before it.
        XCTAssertEqual(logged, ["DENY   -  -  -  audit not written [audit_not_written]"])
        XCTAssertThrowsError(try gate.run(try signed(), seven) { 1 })
        try chmod(dir, 0o700)

        XCTAssertFalse(refused.allowed)
        XCTAssertEqual(refused.reason, GuardReason.auditNotWritten)
        XCTAssertNil(refused.detail)
        XCTAssertNil(refused.code)
        XCTAssertEqual(refused.note, "audit_not_written")
        XCTAssertTrue(refused.help?.contains("audit trail") == true, refused.help ?? "no help")

        XCTAssertTrue(gate.check(try signed(), seven).allowed)
        XCTAssertEqual(try entries(dir + "/" + GuardAuditTests.trail).map { $0["decision"]?.string }, ["allowed"])

        // The same in code: .required.
        let other = try folder()
        let second = try policyIn(other)
        try chmod(other, 0o500)
        defer { try? chmod(other, 0o700) }
        XCTAssertEqual(try guardOf(second, audit: .required).check(try signed(), seven).reason, GuardReason.auditNotWritten)
    }

    func testAGuardFromAPolicyFileStartsWhenTheWorkingDirectoryWasRemoved() throws {
        let dir = try folder()
        let policy = try policyIn(dir)
        let gone = try folder()
        let back = files.currentDirectoryPath
        XCTAssertTrue(files.changeCurrentDirectoryPath(gone))
        defer { _ = files.changeCurrentDirectoryPath(back) }
        try files.removeItem(atPath: gone)

        let gate = try guardOf(policy)
        XCTAssertEqual(gate.auditPath, dir + "/" + GuardAuditTests.trail)
        XCTAssertTrue(gate.check(try signed(), seven).allowed)
        XCTAssertEqual(try entries(dir + "/" + GuardAuditTests.trail).count, 1)
    }

    func testAClockThatFailsIsAnEntryNotWritten() throws {
        struct NoClock: Error {}
        let gate = try guardOf(try policyIn(try folder()), audit: .required, clock: { throw NoClock() })
        XCTAssertEqual(gate.check(nil, seven).reason, GuardReason.auditNotWritten)
    }

    func testAnEntryNeverHoldsTheArgumentsOrTheCredential() throws {
        let dir = try folder()
        let gate = try guardOf(try policyIn(dir))
        let credential = try signed()
        let proofs = try proofValues(credential)
        XCTAssertEqual(proofs.count, 2)
        XCTAssertTrue(gate.check(credential, seven).allowed)

        let paid = try agent.sign(action: "pay", target: "crm", resource: "{\"card\":\"4111-1111-1111-1111\"}")
        let params = "{\"name\":\"pay\",\"arguments\":{\"card\":\"4111-1111-1111-1111\"},"
            + "\"_meta\":{\"com.vouch-protocol/credential\":\(Json.string(paid).text)}}"
        _ = gate.checkToolCall(params)
        _ = gate.checkToolCall(params)  // used once already: a refusal

        let text = read(dir + "/" + GuardAuditTests.trail) ?? ""
        XCTAssertFalse(text.contains("4111-1111-1111-1111"), text)
        for proof in proofs { XCTAssertFalse(text.contains(proof), text) }
        for proof in try proofValues(paid) { XCTAssertFalse(text.contains(proof), text) }
        let got = try entries(dir + "/" + GuardAuditTests.trail)
        XCTAssertEqual(got.count, 3)
        XCTAssertEqual(got[1]["action"]?.string, "pay")
        XCTAssertNil(got[1]["resource"])
        XCTAssertNil(got[2]["resource"])
    }

    func testAToolCallWithATemplateShowsTheResourceItMade() throws {
        let dir = try folder()
        let gate = try guardOf(try policyIn(dir))
        let params = "{\"name\":\"read\",\"arguments\":{\"id\":7},"
            + "\"_meta\":{\"com.vouch-protocol/credential\":\(Json.string(try signed()).text)}}"
        XCTAssertTrue(gate.checkToolCall(params, resource: "customers/{id}").allowed)
        let got = try entries(dir + "/" + GuardAuditTests.trail)
        XCTAssertEqual(got.count, 1)
        XCTAssertEqual(got.first?["resource"]?.string, "customers/7")
        XCTAssertEqual(got.first?["decision"]?.string, "allowed")
    }

    func testAPlantedLinkIsNeverFollowed() throws {
        let dir = try folder()
        let policy = try policyIn(dir)
        let elsewhere = try write(dir, "elsewhere.jsonl", "")
        try files.createSymbolicLink(atPath: dir + "/" + GuardAuditTests.trail, withDestinationPath: elsewhere)

        XCTAssertTrue(try guardOf(policy).check(try signed(), seven).allowed)
        XCTAssertTrue(said.contains { $0.level == "warning" && $0.text.contains("symbolic link") }, "\(said)")
        let message = refusal { try self.guardOf(policy, audit: .file(dir + "/" + GuardAuditTests.trail)) }
        XCTAssertTrue(message.contains("symbolic link"), message)
        XCTAssertEqual(try guardOf(policy, audit: .required).check(try signed(), seven).reason, GuardReason.auditNotWritten)
        XCTAssertEqual(read(elsewhere), "")
    }

    func testAPlantedFileOthersCanWriteOrABrokenTrailIsRefusedWhenNamed() throws {
        let dir = try folder()
        let policy = try policyIn(dir)
        let shared = try write(dir, "shared.jsonl", "", mode: 0o660)
        var message = refusal { try self.guardOf(policy, audit: .file(shared)) }
        XCTAssertTrue(message.contains("other users"), message)

        let broken = try write(dir, "broken.jsonl", "{\"not\": \"a trail\"}\n")
        message = refusal { try self.guardOf(policy, audit: .file(broken)) }
        XCTAssertTrue(message.contains("cannot record decisions in"), message)
        XCTAssertEqual(read(broken), "{\"not\": \"a trail\"}\n")
    }

    func testAuditOffInCodeOrInThePolicyWritesNothing() throws {
        let dir = try folder()
        let off = try guardOf(try policyIn(dir), audit: .off)
        XCTAssertNil(off.auditPath)
        XCTAssertTrue(off.check(try signed(), seven).allowed)
        _ = off.check(nil, seven)

        let other = try folder()
        let offInPolicy = try guardOf(try policyIn(other, "\"audit\": false, "))
        XCTAssertNil(offInPolicy.auditPath)
        _ = offInPolicy.check(nil, seven)

        XCTAssertFalse(files.fileExists(atPath: dir + "/" + GuardAuditTests.trail))
        XCTAssertFalse(files.fileExists(atPath: other + "/" + GuardAuditTests.trail))
        XCTAssertTrue(said.isEmpty, "\(said)")
    }

    func testTheCodeWinsOverThePolicy() throws {
        let dir = try folder()
        let policy = try policyIn(dir, "\"audit\": false, ")
        let gate = try guardOf(policy, audit: .file("logs/audit.jsonl"))
        let trail = dir + "/logs/audit.jsonl"
        XCTAssertEqual(gate.auditPath, trail)
        _ = gate.check(nil, seven)
        XCTAssertEqual(try entries(trail).count, 1)
        XCTAssertEqual((try files.attributesOfItem(atPath: dir + "/logs")[.posixPermissions] as? NSNumber)?.intValue, 0o700)
        XCTAssertFalse(refusal { try self.guardOf(policy, audit: .file("")) }.isEmpty)
        XCTAssertFalse(refusal { try self.guardOf(policy, audit: .file("a\nb")) }.isEmpty)
        XCTAssertNotEqual(Audit.off, Audit.required)
        XCTAssertEqual(Audit.file("a.jsonl", required: true), Audit.file("a.jsonl", required: true))
    }

    func testTwoGuardsOnManyThreadsLoseNothing() throws {
        let dir = try folder()
        let policy = try policyIn(dir)
        let guards = [try guardOf(policy), try guardOf(policy)]
        DispatchQueue.concurrentPerform(iterations: 4) { seed in
            for n in 0..<25 { _ = guards[seed % 2].check(nil, Call("read", "customers/\(seed)/\(n)")) }
        }
        let trail = dir + "/" + GuardAuditTests.trail
        let got = try entries(trail).compactMap { $0["resource"]?.string }.sorted()
        let wanted = (0..<4).flatMap { s in (0..<25).map { "customers/\(s)/\($0)" } }.sorted()
        XCTAssertEqual(got, wanted)
        XCTAssertEqual(try verified(trail), 100)
    }

    func testTheEntriesOfTheSharedVector() throws {
        let cases = try vector("entries")
        XCTAssertGreaterThan(cases.count, 3)
        for c in cases {
            let name = c["name"]?.string ?? ""
            var request = ["now", "policyId", "call", "decision"].map { Json.Member($0, c[$0] ?? .null) }
            let got = try JsonReader.read(guardAudit(requestJson: Json.object([Json.Member("fn", .string("entry"))] + request).text))
            XCTAssertTrue(same(got["entry"], c["entry"]), "\(name): \(got["entry"]?.text ?? "none")")
            let trail = try folder() + "/trail.jsonl"
            request.append(Json.Member("path", .string(trail)))
            let written = try JsonReader.read(guardAudit(requestJson: Json.object([Json.Member("fn", .string("record"))] + request).text))
            XCTAssertEqual(written["written"]?.text, "true", name)
            XCTAssertEqual(read(trail), (c["line"]?.string ?? "") + "\n", name)
        }
    }

    func testThePlacesOfTheSharedVector() throws {
        let cases = try vector("places")
        XCTAssertGreaterThan(cases.count, 3)
        for c in cases {
            let request = ["policy", "policyFile", "folder", "given"].map { Json.Member($0, c[$0] ?? .null) }
            let got = try JsonReader.read(guardAudit(requestJson: Json.object([Json.Member("fn", .string("place"))] + request).text))
            for member in ["path", "required", "named", "policyId"] {
                XCTAssertTrue(same(got[member], c[member]), "\(c["name"]?.string ?? ""): \(member)")
            }
        }
    }
}
