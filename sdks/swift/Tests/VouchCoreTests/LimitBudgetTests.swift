import Foundation
import XCTest

@testable import VouchCore

/// A store that cannot say anything.
private struct DownStore: LimitStore {
    struct Down: Error {}
    func read(_ key: String) throws -> String? { throw Down() }
    func swap(_ key: String, old: String?, new: String, keepUntil: Date?) throws -> Bool { throw Down() }
}

/// A store that always says someone else wrote first.
private struct BusyStore: LimitStore {
    func read(_ key: String) throws -> String? { nil }
    func swap(_ key: String, old: String?, new: String, keepUntil: Date?) throws -> Bool { false }
}

func limitVector(_ name: String) throws -> Json {
    let url = try XCTUnwrap(Bundle.module.url(forResource: name, withExtension: "json"))
    return try JsonReader.read(String(contentsOf: url, encoding: .utf8))
}

func limitList(_ value: Json?) -> [Json] {
    if case .array(let items)? = value { return items }
    return []
}

// The core refuses a limit file in a folder other users may change (such as
// /tmp itself), so each test gets a private folder of its own.
func limitFile() -> String {
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent("vouch-limits-\(UUID().uuidString)")
    try! FileManager.default.createDirectory(
        at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    return folder.appendingPathComponent("limits.json").path
}

final class LimitBudgetTests: XCTestCase {
    private func budget(daily: String = "100") throws -> (credential: String, key: String, agent: String) {
        let boss = try AgentIdentity.create()
        let agent = try AgentIdentity.create()
        let credential = try buildBudgetCredential(boss, subjectDid: agent.did, currency: "USD", daily: daily, postQuantum: false)
        return (credential, try Multikey.encodeEd25519Public(boss.publicKey), agent.did)
    }

    func testSharedBudgetVectors() throws {
        let vector = try limitVector("budget")
        let agent = try XCTUnwrap(vector["agentDid"]?.string)
        var played = 0
        for scenario in limitList(vector["scenarios"]) {
            let store = MemoryLimitStore()
            let given = try XCTUnwrap(scenario["publicKey"])
            let key = given.string ?? given.text
            let credentials = limitList(scenario["credentials"])
            var verifiers: [String: BudgetVerifier] = [:]
            for (at, step) in limitList(scenario["steps"]).enumerated() {
                func number(_ name: String) -> Int {
                    if case .number(let digits)? = step[name] { return Int(digits) ?? 0 }
                    return 0
                }
                let which = "\(number("credential"))/\(number("verifier"))"
                let verifier =
                    verifiers[which]
                    ?? BudgetVerifier(
                        credentials[number("credential")].text, publicKey: key, agentDid: agent, store: store, requirePostQuantum: false)
                verifiers[which] = verifier
                let now = try step["now"]?.string.map { try XCTUnwrap(ISO8601DateFormatter().date(from: $0)) }
                let amount = step["amount"]?.string ?? ""
                let counterparty = step["counterparty"]?.string
                var allowed = true
                var reasons: [String] = []
                do {
                    switch step["op"]?.string {
                    case "spend", "check":
                        let pay =
                            step["op"]?.string == "spend" ? verifier.checkAndRecord : verifier.checkPayment
                        let verdict = try pay(
                            amount, counterparty, step["currency"]?.string, step["scope"]?.string, now)
                        (allowed, reasons) = (verdict.allowed, verdict.reasons)
                    case "record":
                        try verifier.recordPayment(amount, counterparty: counterparty, now: now)
                    case "reset":
                        try verifier.resetTotals(now: now)
                    default:
                        XCTFail("unknown op")
                    }
                } catch let refused as LimitRefused {
                    (allowed, reasons) = (false, refused.reasons)
                }
                let name = "\(scenario["name"]?.string ?? ""), step \(at)"
                XCTAssertEqual(try XCTUnwrap(step["allowed"]?.text), String(allowed), "\(name): \(reasons)")
                if let want = step["reasons"]?.strings { XCTAssertEqual(reasons, want, name) }
                played += 1
            }
        }
        XCTAssertGreaterThan(played, 40)
    }

    /// Another program holds the folder: a change waits as long as it was
    /// told, then fails and writes nothing.
    func testAFileStoreWaitsAsLongAsItIsTold() throws {
        let path = limitFile()
        let folder = (path as NSString).deletingLastPathComponent
        defer { try? FileManager.default.removeItem(atPath: folder) }
        XCTAssertThrowsError(try FileLimitStore(path, waitSeconds: -1).swap("k", old: nil, new: "one", keepUntil: nil))
        let quick = FileLimitStore(path, waitSeconds: 0.2)
        XCTAssertTrue(try quick.swap("k", old: nil, new: "one", keepUntil: nil))
        let held = (folder as NSString).appendingPathComponent(".vouch-revoked.lock")
        try "held".write(toFile: held, atomically: false, encoding: .utf8)
        let started = Date()
        XCTAssertThrowsError(try quick.swap("k", old: "one", new: "two", keepUntil: nil))
        XCTAssertLessThan(Date().timeIntervalSince(started), 5)
        try FileManager.default.removeItem(atPath: held)
        XCTAssertTrue(try quick.swap("k", old: "one", new: "two", keepUntil: nil))
    }

    func testOverspendReplayAndRestart() throws {
        let path = limitFile()
        defer { try? FileManager.default.removeItem(atPath: path) }
        let (credential, key, agent) = try budget()
        func open() -> BudgetVerifier {
            BudgetVerifier(credential, publicKey: key, agentDid: agent, store: FileLimitStore(path), requirePostQuantum: false)
        }
        XCTAssertTrue(try open().checkAndRecord("60", currency: "USD").allowed)
        // The same payment again, after a restart.
        let again = try open().checkAndRecord("60", currency: "USD")
        XCTAssertFalse(again.allowed)
        XCTAssertEqual(again.reasons, ["over_daily"])
        XCTAssertNotNil(again.numbers)
        XCTAssertTrue(try open().checkAndRecord(Decimal(string: "39.99")!, currency: "USD").allowed)
        XCTAssertFalse(try open().checkAndRecord("0.02", currency: "USD").allowed)

        try "not a limit file".write(toFile: path, atomically: false, encoding: .utf8)
        let broken = try open().checkAndRecord("1", currency: "USD")
        XCTAssertFalse(broken.allowed)
        XCTAssertEqual(broken.reasons, ["limit_store_unavailable"])
    }

    func testAStoreThatCannotSayRefuses() throws {
        let (credential, key, agent) = try budget()
        let down = BudgetVerifier(credential, publicKey: key, agentDid: agent, store: DownStore(), requirePostQuantum: false)
        for verdict in [try down.checkPayment("1", currency: "USD"), try down.checkAndRecord("1", currency: "USD")] {
            XCTAssertFalse(verdict.allowed)
            XCTAssertEqual(verdict.reasons, ["limit_store_unavailable"])
        }
        XCTAssertThrowsError(try down.recordPayment("1"))
        XCTAssertThrowsError(try down.resetTotals())
        let busy = BudgetVerifier(credential, publicKey: key, agentDid: agent, store: BusyStore(), requirePostQuantum: false)
        XCTAssertEqual(try busy.checkAndRecord("1", currency: "USD").reasons, ["limit_store_busy"])
    }

    func testALimitFileThatWentAwayRefuses() throws {
        let (credential, key, agent) = try budget()
        let path = limitFile()
        let verifier = BudgetVerifier(credential, publicKey: key, agentDid: agent, store: FileLimitStore(path), requirePostQuantum: false)
        XCTAssertTrue(try verifier.checkAndRecord("70", currency: "USD").allowed)
        try FileManager.default.removeItem(atPath: path)
        XCTAssertFalse(try verifier.checkAndRecord("70", currency: "USD").allowed)
        XCTAssertFalse(FileManager.default.fileExists(atPath: path))
    }

    func testBadInputIsRefused() throws {
        let (credential, key, agent) = try budget()
        let verifier = BudgetVerifier(credential, publicKey: key, agentDid: agent, store: MemoryLimitStore(), requirePostQuantum: false)
        for amount in ["", "-1", "1e3", "nan", "0"] {
            XCTAssertNotEqual(try? verifier.checkAndRecord(amount, currency: "USD").allowed, true, amount)
        }
        let other = try AgentIdentity.create()
        let wrongKey = BudgetVerifier(
            credential, publicKey: try Multikey.encodeEd25519Public(other.publicKey), agentDid: agent,
            store: MemoryLimitStore(), requirePostQuantum: false)
        XCTAssertFalse(try wrongKey.checkAndRecord("1", currency: "USD").allowed)
        XCTAssertThrowsError(try wrongKey.recordPayment("1"))
    }

    func testSpendsAtOnceNeverPassTheLimitTogether() throws {
        let (credential, key, agent) = try budget()
        let path = limitFile()
        defer { try? FileManager.default.removeItem(atPath: path) }
        for store in [MemoryLimitStore() as LimitStore, FileLimitStore(path)] {
            let verifier = BudgetVerifier(credential, publicKey: key, agentDid: agent, store: store, requirePostQuantum: false)
            let lock = NSLock()
            var yes = 0
            DispatchQueue.concurrentPerform(iterations: 16) { _ in
                if (try? verifier.checkAndRecord("30", currency: "USD").allowed) == true {
                    lock.lock()
                    yes += 1
                    lock.unlock()
                }
            }
            XCTAssertTrue((1...3).contains(yes), "\(yes)")
        }
    }

    /// Many spenders at once, each with its own verifier, against one cap: the
    /// count allowed is exactly the cap, and the store's total says so too.
    func testManySpendersAtOnceGetExactlyTheCap() throws {
        let (credential, key, agent) = try budget(daily: "10")
        let path = limitFile()
        defer { try? FileManager.default.removeItem(atPath: path) }
        let memory = MemoryLimitStore()
        for store in [{ memory as LimitStore }, { FileLimitStore(path) as LimitStore }] {
            let lock = NSLock()
            var yes = 0
            var other: [String] = []
            DispatchQueue.concurrentPerform(iterations: 48) { _ in
                let verifier = BudgetVerifier(credential, publicKey: key, agentDid: agent, store: store(), requirePostQuantum: false)
                let verdict = try? verifier.checkAndRecord("1", currency: "USD")
                lock.lock()
                defer { lock.unlock() }
                if verdict?.allowed == true { yes += 1 } else { other += verdict?.reasons ?? ["threw"] }
            }
            XCTAssertEqual(yes, 10)
            XCTAssertEqual(Set(other), ["over_daily"])
            let after = BudgetVerifier(credential, publicKey: key, agentDid: agent, store: store(), requirePostQuantum: false)
            XCTAssertEqual(try after.checkPayment("1", currency: "USD").reasons, ["over_daily"])
        }
    }

    func testAFullMemoryStoreRefusesAndKeepsWhatItHas() throws {
        let store = MemoryLimitStore(capacity: 1)
        XCTAssertTrue(try store.swap("a", old: nil, new: "1", keepUntil: nil))
        XCTAssertThrowsError(try store.swap("b", old: nil, new: "1", keepUntil: nil))
        XCTAssertFalse(try store.swap("a", old: nil, new: "2", keepUntil: nil))
        XCTAssertTrue(try store.swap("a", old: "1", new: "2", keepUntil: nil))
        XCTAssertEqual(try store.read("a"), "2")
    }

    func testAMandateIsJudgedAgainstTheLimits() throws {
        let (credential, key, agent) = try budget()
        func judge(_ amount: String) throws -> BudgetVerdict {
            try verifyMandateWithinBudget(
                credential, mandate: "{\"amount\":\"\(amount)\",\"currency\":\"USD\"}", budgetPublicKey: key,
                agentDid: agent, requirePostQuantum: false)
        }
        XCTAssertTrue(try judge("10").allowed)
        XCTAssertFalse(try judge("101").allowed)
    }
}
