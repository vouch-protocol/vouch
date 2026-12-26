import Foundation
import XCTest

@testable import VouchCore

/// A folder that is gone after the test.
struct TestFolder {
    let root: String

    init() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("vouch-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        root = OwnFile.real(folder.path)!
    }

    func path(_ name: String) -> String { root + "/" + name }

    @discardableResult
    func write(_ name: String, _ text: String, mode: Int = 0o600) throws -> String {
        try write(name, Data(text.utf8), mode: mode)
    }

    @discardableResult
    func write(_ name: String, _ bytes: Data, mode: Int = 0o600) throws -> String {
        try bytes.write(to: URL(fileURLWithPath: path(name)))
        try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: path(name))
        return path(name)
    }

    func remove() { try? FileManager.default.removeItem(atPath: root) }
}

/// The policy file, the revoked list, rules written in code, the store of used
/// credentials, and the JSON they are made of.
final class PolicyTests: XCTestCase {
    private var folder: TestFolder!

    override func setUpWithError() throws { folder = try TestFolder() }
    override func tearDown() { folder.remove() }

    private func problem(_ work: () throws -> Void) -> String {
        do {
            try work()
            return "no problem"
        } catch {
            return "\(error)"
        }
    }

    // MARK: JSON

    func testJsonIsReadByTheLetter() throws {
        for text in [
            "", " ", "{", "}", "[1,]", "[1 2]", "{\"a\":1,}", "{\"a\" 1}", "{a:1}", "01", "1.", ".5", "+1", "-", "1e",
            "1e+", "NaN", "Infinity", "tru", "True", "\"\\x\"", "\"\\u12\"", "\"\\ud800\"", "\"\\ud800\\u0041\"",
            "\"\\udc00\"", "\"\n\"", "\"open", "{} {}", "null null", "{\"a\":1,\"a\":2}", "{\"a\":1,\"\\u0061\":2}",
            "\u{FEFF}{}", "0x1", "1_000", String(repeating: "[", count: 200) + String(repeating: "]", count: 200),
        ] {
            XCTAssertThrowsError(try JsonReader.read(text), text)
        }
        for text in [
            "null", "true", "false", "0", "-0", "12345678901234567890123.10", "1E400", "\"\"", "[]", "{}",
            "{\"b\":[1,{\"a\":null}],\"a\":\"x\"}", "\"\u{1F600}\"",
        ] {
            XCTAssertEqual(try JsonReader.read(text).text, text)
        }
        XCTAssertEqual(try JsonReader.read(#" [ "\u0041\n\/\ud83d\ude00\u0000" ] "#).text, "[\"A\\u000a/\u{1F600}\\u0000\"]")
        XCTAssertEqual(try JsonReader.read(Json.string("\"\\\u{1}\u{7F}é").text).string, "\"\\\u{1}\u{7F}é")
    }

    func testAOneIsNotAYes() throws {
        let values = try JsonReader.read("[1,true,\"true\",1.0]").array
        let yes = values.map { value -> Bool in
            if case .bool(true) = value { return true }
            return false
        }
        XCTAssertEqual(yes, [false, true, false, false])
    }

    func testNamesAreComparedLetterForLetter() throws {
        // The two names look the same, and are not the same.
        let value = try JsonReader.read("{\"\u{E9}\":1,\"e\u{301}\":2}")
        XCTAssertEqual(value["\u{E9}"]?.text, "1")
        XCTAssertEqual(value["e\u{301}"]?.text, "2")
        XCTAssertNil(value["e"])
    }

    // MARK: The file

    func testAFileOthersCanWriteIsRefused() throws {
        for mode in [0o606, 0o666, 0o602] {
            let file = try folder.write("p.json", "{}", mode: mode)
            XCTAssertTrue(
                problem { _ = try Policy.load(file) }.contains("can be changed by other users (to fix it, run: chmod go-w"),
                String(mode, radix: 8))
        }
        for mode in [0o600, 0o644, 0o400] {
            let file = try folder.write("ok-\(mode).json", "{}", mode: mode)
            XCTAssertEqual(try OwnFile.contents(file, kind: "policy file"), Data("{}".utf8))
        }
        XCTAssertTrue(OwnFile.ownedByAnother(geteuid() + 1))
        XCTAssertFalse(OwnFile.ownedByAnother(geteuid()))
        XCTAssertFalse(OwnFile.ownedByAnother(0))
    }

    func testGroupWriteNeedsAGroupOfOnesOwn() {
        let groups = [["root", "x", "0", ""], ["me", "x", "1000", ""], ["both", "x", "50", "me,you"], ["odd"]]
        XCTAssertFalse(OwnFile.groupHasOthers(groups, group: 1000, me: "me"))
        XCTAssertTrue(OwnFile.groupHasOthers(groups, group: 50, me: "me"))
        XCTAssertFalse(OwnFile.groupHasOthers([["mine", "x", "7", "me"]], group: 7, me: "me"))
        XCTAssertTrue(OwnFile.groupHasOthers([["a", "x", "7", "me"], ["b", "x", "7", "you"]], group: 7, me: "me"))
        XCTAssertTrue(OwnFile.groupHasOthers(groups, group: 4_000_000, me: "me"), "a group nobody knows")
        XCTAssertTrue(OwnFile.groupHasOthers(nil, group: 1000, me: "me"), "a file nobody can read")

        let users = [["root", "x", "0", "0"], ["me", "x", "1000", "1000"], ["you", "x", "1001", "50"]]
        XCTAssertFalse(OwnFile.isPrimaryGroupOfOthers(users, group: 1000, owner: 1000))
        XCTAssertTrue(OwnFile.isPrimaryGroupOfOthers(users, group: 50, owner: 1000))
        XCTAssertTrue(OwnFile.isPrimaryGroupOfOthers(nil, group: 1000, owner: 1000), "a file nobody can read")

        XCTAssertTrue(OwnFile.othersCanWrite(mode: 0o100620, owner: 4_000_000_001, group: 0), "an owner nobody knows")
        XCTAssertFalse(OwnFile.othersCanWrite(mode: 0o100600, owner: 4_000_000_001, group: 0))
    }

    func testOnlyAPlainFileOfAtMostOneMebibyteIsRead() throws {
        XCTAssertTrue(problem { _ = try Policy.load(folder.root) }.contains("not a regular file"))
        let pipe = folder.path("pipe")
        XCTAssertEqual(mkfifo(pipe, 0o600), 0)
        XCTAssertTrue(problem { _ = try Policy.load(pipe) }.contains("not a regular file"))
        let full = try folder.write("full.json", Data(repeating: 0x20, count: OwnFile.largest))
        XCTAssertEqual(try OwnFile.contents(full, kind: "policy file")?.count, OwnFile.largest)
        let over = try folder.write("over.json", Data(repeating: 0x20, count: OwnFile.largest + 1))
        XCTAssertTrue(problem { _ = try Policy.load(over) }.contains("larger than 1 MiB"))
        XCTAssertTrue(problem { _ = try Policy.load(folder.path("full.json\0x")) }.contains("not a file name"))
    }

    func testAFileThatIsNotThereOrIsYamlSaysWhatToDo() throws {
        let missing = problem { _ = try Policy.load(folder.path("it's gone.json")) }
        XCTAssertTrue(missing.contains("there is no such file"))
        XCTAssertTrue(missing.contains("gone.json' --root yourcompany.com"), missing)
        XCTAssertTrue(problem { _ = try Policy.load("") }.contains("there is no such file"))
        for name in ["p.yaml", "p.yml", "P.YAML"] {
            XCTAssertTrue(problem { _ = try Policy.load(name) }.contains("JSON only"), name)
        }
        XCTAssertEqual(OwnFile.quoted("a b"), "'a b'")
        XCTAssertEqual(OwnFile.quoted("it's"), #"'it'"'"'s'"#)
        XCTAssertEqual(OwnFile.quoted("/etc/vouch-policy.json"), "/etc/vouch-policy.json")
    }

    func testAPolicyTheCoreDoesNotClearlyAcceptIsRefused() throws {
        let policy = #"{"network":{"replayStore":"memory","fetchBudget":"20s"}}"#
        func load(_ reply: String) throws -> Policy {
            try Policy.read(
                Json.Member("document", .object([])), source: "p.json", core: GuardCore(policyRules: { _ in reply }))
        }
        XCTAssertEqual(try load(#"{"policy":\#(policy),"text":"{}","errors":[]}"#).fetchBudget, 20)
        for reply in [
            "", "{}", "null", #"{"policy":\#(policy),"text":"{}"}"#, #"{"policy":\#(policy),"text":"","errors":[]}"#,
            #"{"policy":null,"text":"{}","errors":[]}"#, #"{"policy":\#(policy),"text":"{}","errors":"none"}"#,
            #"{"policy":\#(policy),"text":"{}","errors":["p.json: /version: must be 1"]}"#,
            #"{"policy":{},"text":"{}","errors":[]}"#, #"{"policy":true,"text":"{}","errors":[]}"#,
        ] {
            XCTAssertThrowsError(try load(reply), reply) { XCTAssertTrue($0 is PolicyError, reply) }
        }
        XCTAssertThrowsError(try load(#"{"errors":["one","two"]}"#)) {
            XCTAssertEqual(($0 as? PolicyError)?.lines, ["one", "two"])
        }
    }

    // MARK: The revoked list

    func testNoListIsFineUntilThereHasBeenOne() throws {
        let file = folder.path("vouch-policy.json")
        XCTAssertNil(RevokedList(policyFile: nil, named: nil))
        XCTAssertNil(try RevokedList(policyFile: file, named: nil)!.read())
        try folder.write("vouch-revoked.json", "[]")
        XCTAssertEqual(try RevokedList(policyFile: file, named: nil)!.read(), "[]")
        try FileManager.default.removeItem(atPath: folder.path("vouch-revoked.json"))
        // Gone, also for a guard that is made anew.
        XCTAssertThrowsError(try RevokedList(policyFile: file, named: nil)!.read())
    }

    func testAListThatIsNamedMustBeThere() throws {
        let file = folder.path("vouch-policy.json")
        let list = RevokedList(policyFile: file, named: "lists/revoked.json")!
        XCTAssertEqual(list.path, folder.path("lists/revoked.json"))
        XCTAssertTrue(problem { _ = try list.read() }.contains("the revoked list is not there"))
        XCTAssertEqual(RevokedList(policyFile: file, named: "/srv/r.json")!.path, "/srv/r.json")
        XCTAssertThrowsError(try RevokedList(policyFile: nil, named: folder.path("none.json"))!.read())
    }

    func testAListThatCannotBeReadIsAnError() throws {
        let file = folder.path("vouch-policy.json")
        let list = RevokedList(policyFile: file, named: nil)!
        try FileManager.default.createSymbolicLink(
            atPath: folder.path("vouch-revoked.json"), withDestinationPath: folder.path("nowhere"))
        XCTAssertThrowsError(try list.read(), "a link that leads nowhere")
        try FileManager.default.removeItem(atPath: folder.path("vouch-revoked.json"))
        try folder.write("vouch-revoked.json", Data([0x7B, 0xFF, 0x7D]))
        XCTAssertTrue(problem { _ = try list.read() }.contains("not UTF-8 text"))
        try folder.write("vouch-revoked.json", "{}", mode: 0o666)
        XCTAssertTrue(problem { _ = try list.read() }.contains("can be changed by other users"))
    }

    func testTheListIsNextToTheFileALinkLeadsTo() throws {
        try FileManager.default.createDirectory(atPath: folder.path("real"), withIntermediateDirectories: false)
        try folder.write("real/p.json", "{}")
        try FileManager.default.createSymbolicLink(
            atPath: folder.path("link.json"), withDestinationPath: folder.path("real/p.json"))
        let list = RevokedList(policyFile: folder.path("link.json"), named: nil)!
        XCTAssertEqual(list.path, folder.path("real/vouch-revoked.json"))
    }

    func testAPathThroughALinkIsNeverShortened() throws {
        let files = FileManager.default
        for name in ["releases/v1", "releases/shared", "shared"] {
            try files.createDirectory(atPath: folder.path(name), withIntermediateDirectories: true)
        }
        try files.createSymbolicLink(atPath: folder.path("current"), withDestinationPath: folder.path("releases/v1"))
        // `current/..` is `releases`. As text it would be this folder, with the wrong list.
        try folder.write("releases/shared/vouch-policy.json", "the policy")
        try folder.write("releases/shared/vouch-revoked.json", "the list")
        try folder.write("shared/vouch-policy.json", "another policy")
        try folder.write("shared/vouch-revoked.json", "another list")
        let given = folder.path("current/../shared/vouch-policy.json")
        XCTAssertEqual(OwnFile.fullPath(given), given)
        XCTAssertEqual(try OwnFile.contents(given, kind: "policy file"), Data("the policy".utf8))
        let list = RevokedList(policyFile: OwnFile.fullPath(given), named: nil)!
        XCTAssertEqual(list.path, folder.path("releases/shared/vouch-revoked.json"))
        XCTAssertEqual(try list.read(), "the list")
        XCTAssertEqual(
            RevokedList(policyFile: given, named: "../r.json")!.path, folder.path("releases/shared/../r.json"))
        // The policy is gone, and its folder still counts.
        try files.removeItem(atPath: folder.path("releases/shared/vouch-policy.json"))
        XCTAssertEqual(list.path, folder.path("releases/shared/vouch-revoked.json"))
        XCTAssertEqual(OwnFile.fullPath("a/../p.json"), files.currentDirectoryPath + "/a/../p.json")
        XCTAssertEqual(OwnFile.folder(of: "/p.json"), "")
    }

    // MARK: Rules in code

    /// A core that takes every document, and keeps what it was asked.
    private func agreeable(_ asked: @escaping (Json) -> Void = { _ in }) -> GuardCore {
        GuardCore(policyRules: { question in
            let question = try JsonReader.read(question)
            asked(question)
            if question["fn"]?.string == "allow" {
                return Json.object([Json.Member("document", question["document"]!.with("rules", .array([question["entry"]!])))]).text
            }
            return #"{"policy":{"network":{"replayStore":"memory","fetchBudget":"20s"}},"text":"{}","errors":[]}"#
        })
    }

    func testRulesWriteThePolicyDocument() throws {
        var last = Json.null
        let rules = try Rules(
            target: "crm", roots: ["did:web:boss.example"], issuers: ["did:key:zA"],
            sections: #"{"trust":{"allowAnyIssuer":false},"credential":{"maxLifetime":"5m"}}"#,
            core: agreeable { last = $0 })
        XCTAssertEqual(
            rules.json,
            #"{"version":1,"credential":{"maxLifetime":"5m"},"target":"crm","trust":{"allowAnyIssuer":false,"roots":["did:web:boss.example"],"issuers":["did:key:zA"]}}"#)
        let longer = try rules.allow("read", resource: "a/**", tier: "sensitive", id: "r1", except: ["a/b"])
        XCTAssertEqual(last["did"]?.string, "*")
        XCTAssertEqual(
            last["entry"]?.text, #"{"action":"read","resource":"a/**","tier":"sensitive","id":"r1","except":["a/b"]}"#)
        XCTAssertNotNil(try JsonReader.read(longer.json)["rules"])
        XCTAssertNil(try JsonReader.read(rules.json)["rules"], "the rules it was called on do not change")
    }

    func testTheSameThingGivenTwiceIsRefused() throws {
        func made(_ sections: String) -> String {
            problem { _ = try Rules(target: "crm", roots: ["did:key:zA"], issuers: nil, sections: sections, core: agreeable()) }
        }
        XCTAssertTrue(made(#"{"trust":{"roots":["did:key:zB"]}}"#).contains("give trustedRoot once"))
        XCTAssertTrue(made(#"{"target":"other"}"#).contains("give target once"))
        XCTAssertTrue(made(#"{"rules":[]}"#).contains("add rules with allow"))
        XCTAssertTrue(made(#"{"trust":[]}"#).contains("must be an object"))
        for sections in ["", "[]", "null", #"{"a":1,"a":2}"#] {
            XCTAssertTrue(made(sections).contains("one JSON object"), sections)
        }
    }

    func testRulesTheCoreRefusesAreAnError() throws {
        let refusing = GuardCore(policyRules: { question in
            question.contains("\"allow\"")
                ? #"{"errors":["<rules>: /rules/0/allow/0/resource: must be a non-empty string"]}"#
                : #"{"policy":{"network":{"replayStore":"memory","fetchBudget":"20s"}},"text":"{}","errors":[]}"#
        })
        let rules = try Rules(target: "crm", roots: nil, issuers: nil, sections: nil, core: refusing)
        XCTAssertEqual(
            problem { _ = try rules.allow("read", resource: "") },
            "<rules>: /rules/0/allow/0/resource: must be a non-empty string")
        let silent = GuardCore(policyRules: { question in
            question.contains("\"allow\"") ? "{}" : try refusing.policyRules(question)
        })
        XCTAssertThrowsError(
            try Rules(target: nil, roots: nil, issuers: nil, sections: nil, core: silent).allow("a", resource: "b"))
    }

    func testBothSpellingsOfTheTrustedRootMeanTheSame() throws {
        let did = try AgentIdentity.create().did
        let one = try Rules(target: "crm", trustedRoot: did)
        XCTAssertEqual(one.json, try Rules(target: "crm", trustedRoot: [did]).json)
        XCTAssertEqual(one.json, try Rules(target: "crm", trustedRoots: [did]).json)
        XCTAssertEqual(try JsonReader.read(one.policy().json)["trust"]?["roots"]?.strings, [did])
    }

    func testAPolicyFileFromStartToEnd() throws {
        let did = try AgentIdentity.create().did
        let text = #"{"version":1,"target":"crm","trust":{"issuers":["\#(did)"]},"rules":[{"did":"*","allow":[{"action":"read","resource":"a/**"}]}]}"#
        let file = try folder.write("vouch-policy.json", text)
        let policy = try Policy.load(file)
        XCTAssertEqual(policy.source, file)
        XCTAssertEqual(policy.text, text)
        XCTAssertNoThrow(try Guard(policy))
        for bad in [text.replacingOccurrences(of: "\"version\":1,", with: ""), "{", "\u{FEFF}" + text, text + "x"] {
            XCTAssertThrowsError(try Policy.parse(bad), bad) { XCTAssertTrue("\($0)".hasPrefix("<policy>: "), "\($0)") }
        }
        try folder.write("vouch-revoked.json", "not a list")
        XCTAssertThrowsError(try Guard(Policy.load(file)), "a revoked list that is damaged stops the start")
    }

    /// The whole way, from the public load call to the decision: the list beside the
    /// real policy file counts, however the path to it is written.
    func testAnAgentRevokedBesideTheRealFileIsRefusedThroughALink() throws {
        let files = FileManager.default
        for name in ["releases/v1", "releases/shared", "shared"] {
            try files.createDirectory(atPath: folder.path(name), withIntermediateDirectories: true)
        }
        try files.createSymbolicLink(atPath: folder.path("current"), withDestinationPath: "releases/v1")
        let agent = try AgentIdentity.create()
        let policy = #"{"version":1,"target":"crm","trust":{"issuers":["\#(agent.did)"]},"rules":[{"did":"*","allow":[{"action":"read","resource":"a/**"}]}]}"#
        try folder.write("releases/shared/vouch-policy.json", policy)
        // Where the path would lead if `current/..` were taken out as text: the same
        // policy, and nobody revoked.
        try folder.write("shared/vouch-policy.json", policy)
        try folder.write("shared/vouch-revoked.json", #"{"version":1,"revoked":[]}"#)
        try files.createSymbolicLink(
            atPath: folder.path("linked-policy.json"), withDestinationPath: "current/../shared/vouch-policy.json")

        let before = files.currentDirectoryPath
        defer { _ = files.changeCurrentDirectoryPath(before) }
        XCTAssertTrue(files.changeCurrentDirectoryPath(folder.root))
        let paths = [
            folder.path("current/../shared/vouch-policy.json"), "current/../shared/vouch-policy.json",
            "./current/../shared/vouch-policy.json", "linked-policy.json",
        ]
        func answers(_ path: String) throws -> Decision {
            let gate = try Guard(Policy.load(path), replayStore: MemoryReplayStore(), log: { _ in })
            // A server may move to another folder once it has started.
            XCTAssertTrue(files.changeCurrentDirectoryPath("/"))
            defer { _ = files.changeCurrentDirectoryPath(folder.root) }
            return gate.check(try agent.sign(action: "read", target: "crm", resource: "a/1"), Call("read", "a/1"))
        }
        for path in paths { XCTAssertTrue(try answers(path).allowed, path) }
        try folder.write(
            "releases/shared/vouch-revoked.json", #"{"version":1,"revoked":[{"did":"\#(agent.did)"}]}"#)
        for path in paths {
            let decision = try answers(path)
            XCTAssertFalse(decision.allowed, path)
            XCTAssertEqual(decision.reason, GuardReason.revoked, path)
        }
    }

    // MARK: Used credentials

    private func at(_ seconds: Double) -> Date { Date(timeIntervalSince1970: seconds) }

    func testTheStoreAnswersAsTheSharedCasesSay() throws {
        let vector = try JsonReader.read(sharedVector("replay-store/cases.json"))
        func number(_ item: Json, _ name: String) -> Double {
            if case .number(let digits)? = item[name] { return Double(digits)! }
            return .nan
        }
        func says(_ store: MemoryReplayStore, _ key: String, _ item: Json) -> String {
            do {
                let first = try store.checkAndMark(
                    key: key, expiresAt: at(number(item, "expiresAt")), now: at(number(item, "now")))
                return first ? "first" : "used"
            } catch {
                return "error"
            }
        }
        XCTAssertGreaterThan(vector["cases"]!.array.count, 10)
        for item in vector["cases"]!.array {
            let store = MemoryReplayStore(capacity: Int(number(item, "entries")))
            for (index, step) in item["steps"]!.array.enumerated() {
                XCTAssertEqual(
                    says(store, step["key"]!.string!, step), step["says"]?.string, "\(item["name"]!.string!), step \(index)")
            }
        }
        for item in vector["together"]!.array {
            let store = MemoryReplayStore(capacity: Int(number(item, "entries")))
            let lock = NSLock()
            var counts = ["first": 0, "used": 0, "error": 0]
            let keys = Int(number(item, "keys"))
            DispatchQueue.concurrentPerform(iterations: Int(number(item, "callers"))) { caller in
                let answer = says(store, "key \(caller % keys)", item)
                lock.lock()
                counts[answer]! += 1
                lock.unlock()
            }
            for (name, count) in counts { XCTAssertEqual(Double(count), number(item["says"]!, name), name) }
        }
    }

    func testTheStoreTakesEachKeyOnce() throws {
        let store = MemoryReplayStore()
        XCTAssertTrue(try store.checkAndMark(key: "a", expiresAt: at(100), now: at(50)))
        XCTAssertFalse(try store.checkAndMark(key: "a", expiresAt: at(100), now: at(50)))
        XCTAssertFalse(try store.checkAndMark(key: "a", expiresAt: at(100), now: at(100)), "the last moment counts")
        XCTAssertTrue(try store.checkAndMark(key: "a", expiresAt: at(200), now: at(101)))
        XCTAssertTrue(try store.checkAndMark(key: "b", expiresAt: at(100), now: at(101)), "over before it came")
        XCTAssertFalse(try store.checkAndMark(key: "a", expiresAt: at(200), now: at(200)))
    }

    func testAFullStoreForgetsOnlyWhatExpired() throws {
        let store = MemoryReplayStore(capacity: 3)
        for (key, expiry) in [("a", 300.0), ("b", 100), ("c", 200)] {
            XCTAssertTrue(try store.checkAndMark(key: key, expiresAt: at(expiry), now: at(0)))
        }
        XCTAssertThrowsError(try store.checkAndMark(key: "d", expiresAt: at(400), now: at(100))) { error in
            guard case ReplayStoreError.full = error else { return XCTFail("\(error)") }
        }
        XCTAssertFalse(try store.checkAndMark(key: "b", expiresAt: at(100), now: at(100)), "a full store still knows")
        XCTAssertTrue(try store.checkAndMark(key: "d", expiresAt: at(400), now: at(101)))
        XCTAssertFalse(try store.checkAndMark(key: "a", expiresAt: at(300), now: at(101)))
        XCTAssertThrowsError(try MemoryReplayStore(capacity: 0).checkAndMark(key: "a", expiresAt: at(9), now: at(1)))
    }

    func testAFullStoreMakesRoomInTheOrderEntriesExpire() throws {
        let store = MemoryReplayStore(capacity: 1000)
        // Every number from 0 to 999, in a mixed order.
        for step in 0..<1000 {
            let number = step * 387 % 1000
            XCTAssertTrue(try store.checkAndMark(key: "\(number)", expiresAt: at(Double(number)), now: at(0)))
        }
        XCTAssertThrowsError(try store.checkAndMark(key: "new", expiresAt: at(9999), now: at(0)))
        for now in 1..<1000 {
            // One more has expired, so there is room for one more, and not for two.
            let now = at(Double(now))
            XCTAssertTrue(try store.checkAndMark(key: "new \(now)", expiresAt: at(9999), now: now))
            XCTAssertThrowsError(try store.checkAndMark(key: "too many", expiresAt: at(9999), now: now))
        }
        XCTAssertFalse(try store.checkAndMark(key: "999", expiresAt: at(999), now: at(999)))
    }

    func testAClockThatGoesBackNeverGivesASecondYes() throws {
        let store = MemoryReplayStore()
        XCTAssertTrue(try store.checkAndMark(key: "a", expiresAt: at(100), now: at(50)))
        XCTAssertTrue(try store.checkAndMark(key: "b", expiresAt: at(900), now: at(101)))
        // A little back: the entry is still there.
        XCTAssertFalse(try store.checkAndMark(key: "a", expiresAt: at(100), now: at(99)))
        // Far ahead, and "a" is dropped. Then back again: nobody can say about a key
        // that is not there.
        XCTAssertTrue(try store.checkAndMark(key: "c", expiresAt: at(900), now: at(500)))
        XCTAssertFalse(try store.checkAndMark(key: "b", expiresAt: at(900), now: at(99)), "still there")
        for (key, expiry) in [("a", 100.0), ("a", 9999), ("d", 9999)] {
            XCTAssertThrowsError(try store.checkAndMark(key: key, expiresAt: at(expiry), now: at(99))) { error in
                guard case ReplayStoreError.tooLate = error else { return XCTFail("\(error)") }
            }
        }
        XCTAssertTrue(try store.checkAndMark(key: "d", expiresAt: at(9999), now: at(450)))

        // A full store drops what expired at once.
        let small = MemoryReplayStore(capacity: 1)
        XCTAssertTrue(try small.checkAndMark(key: "a", expiresAt: at(100), now: at(50)))
        XCTAssertTrue(try small.checkAndMark(key: "b", expiresAt: at(200), now: at(101)))
        XCTAssertThrowsError(try small.checkAndMark(key: "a", expiresAt: at(100), now: at(100)))
    }

    func testAKeyMarkedAgainOutlivesItsFirstMark() throws {
        let store = MemoryReplayStore()
        XCTAssertTrue(try store.checkAndMark(key: "a", expiresAt: at(100), now: at(50)))
        XCTAssertTrue(try store.checkAndMark(key: "a", expiresAt: at(500), now: at(101)))
        XCTAssertTrue(try store.checkAndMark(key: "b", expiresAt: at(500), now: at(300)))
        XCTAssertFalse(try store.checkAndMark(key: "a", expiresAt: at(500), now: at(300)))
    }

    func testAKeyOrATimeThatIsNoneIsAnError() {
        let store = MemoryReplayStore()
        XCTAssertThrowsError(try store.checkAndMark(key: "", expiresAt: at(100), now: at(50)))
        for time in [Double.nan, .infinity, -.infinity] {
            XCTAssertThrowsError(try store.checkAndMark(key: "a", expiresAt: at(time), now: at(50)))
            XCTAssertThrowsError(try store.checkAndMark(key: "a", expiresAt: at(100), now: at(time)))
        }
    }
}
