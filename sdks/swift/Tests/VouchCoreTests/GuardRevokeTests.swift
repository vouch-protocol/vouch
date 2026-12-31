import Foundation
import XCTest

#if canImport(Glibc)
import Glibc
#elseif canImport(Darwin)
import Darwin
#endif

@testable import VouchCore

/// Guard.revoke, unrevoke and revoked, and the script calls in Revoking (new in
/// 5.0.0), with the real core.
final class GuardRevokeTests: XCTestCase {
    private static let inMemory =
        "This guard's policy is in memory, so it has no revoked list. Give the policy as a file, or name a list "
        + "with checks.revokedList."

    private var agent: AgentIdentity!
    private var folders: [String] = []
    private let files = FileManager.default

    override func setUpWithError() throws {
        agent = try AgentIdentity.create()
    }

    override func tearDown() {
        for folder in folders {
            try? files.setAttributes([.posixPermissions: 0o700], ofItemAtPath: folder)
            try? files.removeItem(atPath: folder)
        }
    }

    private func folder() throws -> String {
        let made = (NSTemporaryDirectory() as NSString).appendingPathComponent("vouch-revoke-\(UUID().uuidString)")
        try files.createDirectory(atPath: made, withIntermediateDirectories: true)
        // The core names the real path. On macOS the temp folder sits under /var, a link to
        // /private/var, and Foundation's resolvingSymlinksInPath turns /private/var back into /var.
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

    private func read(_ file: String) -> String? {
        files.contents(atPath: file).map { String(decoding: $0, as: UTF8.self) }
    }

    private func policyText(_ checks: String = "") -> String {
        "{\n  \"version\": 1,\n  \"target\": \"crm\",\n  \"trust\": {\"keys\": \(try! PinnedKeys.text(agent)), \"issuers\": [\"\(agent.did)\"]},\n\(checks)"
            + "  \"rules\": [{\"did\": \"\(agent.did)\", \"allow\": [{\"action\": \"read\", \"resource\": \"customers/**\"}]}]\n}\n"
    }

    private func guardOf(_ policy: String) throws -> Guard {
        try Guard(Policy.load(policy), replayStore: MemoryReplayStore(), log: { _ in })
    }

    private let seven = Call("read", "customers/7")

    private func signed() throws -> String {
        try agent.sign(action: "read", target: "crm", resource: "customers/7")
    }

    private func vector() throws -> Json {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "revoked-list-edit", withExtension: "json"))
        return try JsonReader.read(String(decoding: try Data(contentsOf: url), as: UTF8.self))
    }

    private func entry(_ value: Json?) -> [String: String] {
        var out: [String: String] = [:]
        for member in value?.members ?? [] where !member.value.isNull {
            out[member.name] = member.value.string ?? member.value.text
        }
        return out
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

    func testTheSharedVectorWritesTheSameBytes() throws {
        let vector = try vector()
        guard case .array(let cases)? = vector["cases"] else { return XCTFail("no cases") }
        XCTAssertGreaterThanOrEqual(cases.count, 20)
        for c in cases {
            let name = c["name"]?.string ?? ""
            let dir = try folder()
            let policy = try write(dir, "vouch-policy.json", c["policy"]?.string ?? "")
            let list = dir + "/vouch-revoked.json"
            switch c["listLink"]?.string {
            case "nowhere":
                try files.createSymbolicLink(atPath: list, withDestinationPath: dir + "/gone.json")
            case "file":
                try write(dir, "real-list.json", c["list"]?.string ?? "")
                try files.createSymbolicLink(atPath: list, withDestinationPath: "real-list.json")
            default:
                if let text = c["list"]?.string {
                    let mode = Int(c["listMode"]?.string ?? "0600", radix: 8) ?? 0o600
                    try write(dir, "vouch-revoked.json", text, mode: mode)
                }
            }
            let grantFile = c["grantFile"]?.string, textFile = c["textFile"]?.string
            for file in [grantFile, textFile].compactMap({ $0 }) { try write(dir, file, c["grant"]?.text ?? "") }
            let undo: Bool
            if case .bool(true)? = c["undo"] { undo = true } else { undo = false }
            // A grant's file goes as a path (grantFile); textFile is its whole path as text.
            let what: Json.Member
            if let file = grantFile {
                what = Json.Member("grantFile", .string(dir + "/" + file))
            } else if let file = textFile {
                what = Json.Member("what", .string(dir + "/" + file))
            } else {
                what = Json.Member("what", c["what"] ?? .null)
            }
            let request = Json.object([
                Json.Member("fn", .string(undo ? "unrevoke" : "revoke")), Json.Member("policy", .string(policy)),
                what, Json.Member("new", c["new"] ?? .bool(false)), Json.Member("now", vector["now"] ?? .null),
            ])
            if let mode = c["folderMode"]?.string.flatMap({ Int($0, radix: 8) }) {
                try files.setAttributes([.posixPermissions: mode], ofItemAtPath: dir)
            }
            let answered = Result { try JsonReader.read(revokedListFile(requestJson: request.text)) }
            try files.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir)
            let answer = try answered.get()
            let expect = c["expect"]
            if let kind = expect?["error"]?.string {
                let words =
                    [
                        "gone": "is not there", "link": "leads nowhere", "others": "can be changed by other users",
                        "folder": "other users can change files in this folder",
                        "unconfirmed": "could not be confirmed as its issuer signed it", "text": "as a path",
                    ][kind] ?? "(an error kind this test does not know: \(kind))"
                XCTAssertTrue(answer["error"]?.string?.contains(words) == true, "\(name): \(answer.text)")
            } else {
                XCTAssertNil(answer["error"], "\(name): \(answer.text)")
                XCTAssertEqual(answer["changed"]?.text, expect?["changed"]?.text, name)
                XCTAssertEqual(entry(answer["entry"]), entry(c["entry"]), name)
            }
            XCTAssertEqual(read(list), expect?["list"]?.string, "\(name): the list's bytes")
            XCTAssertEqual(read(policy), expect?["policy"]?.string, "\(name): the policy's bytes")
        }
    }

    func testAGuardStopsAnAgentFromItsNextCallAndLetsItInAgain() throws {
        let dir = try folder()
        let policy = try write(dir, "vouch-policy.json", policyText())
        let gate = try guardOf(policy)
        XCTAssertTrue(gate.check(try signed(), seven).allowed)

        let done = try gate.revoke(agent.did)
        XCTAssertTrue(done.changed)
        XCTAssertEqual(done.stopped, agent.did)
        XCTAssertEqual(done.undo, "guard.unrevoke(\"\(agent.did)\")")
        XCTAssertTrue(done.message.hasPrefix("Revoked: \(agent.did)"), done.message)
        XCTAssertEqual(done.path, dir + "/vouch-revoked.json")
        XCTAssertEqual(done.entry["did"], agent.did)
        XCTAssertEqual(gate.check(try signed(), seven).reason, GuardReason.revoked)
        XCTAssertEqual(try guardOf(policy).check(try signed(), seven).reason, GuardReason.revoked)  // a second process
        XCTAssertEqual(try gate.revoked().map { $0["did"] }, [agent.did])
        XCTAssertTrue(read(policy)?.contains("\"revokedList\"") == true)

        XCTAssertTrue(try gate.unrevoke(agent.did).changed)
        XCTAssertTrue(gate.check(try signed(), seven).allowed)
        XCTAssertFalse(try gate.unrevoke(agent.did).changed)
        XCTAssertTrue(try gate.revoked().isEmpty)

        // A script with no guard.
        let script = try Revoking.revoke(agent.did, policy: policy)
        XCTAssertTrue(script.undo?.hasPrefix("Revoking.unrevoke(\"\(agent.did)\", policy: ") == true, script.undo ?? "")
        XCTAssertEqual(try Revoking.revoked(policy: policy).count, 1)
        XCTAssertTrue(try Revoking.unrevoke(agent.did, policy: policy).changed)
        XCTAssertTrue(refusal { try Revoking.revoke(self.agent.did, policy: " ") }.contains("give the policy file"))
    }

    private func caseNamed(_ name: String) throws -> Json {
        guard case .array(let cases)? = try vector()["cases"], let found = cases.first(where: { $0["name"]?.string == name })
        else { throw PolicyError("the vector has no case \(name)") }
        return found
    }

    /// A grant: as its JSON text, as a file given as a URL, and never a file
    /// given as text. The policy pins the key of the grant's issuer.
    func testAGrantIsItsJsonTextOrItsFileAndNeverAFileAsText() throws {
        let good = try caseNamed("add a grant")
        let digest = good["entry"]?["grant"]?.string
        let dir = try folder()
        let policy = try write(dir, "vouch-policy.json", good["policy"]?.string ?? "")
        let empty = good["list"]?.string ?? ""
        let list = try write(dir, "vouch-revoked.json", empty)
        let grant = good["what"]?.text ?? ""

        let text = try Revoking.revoke("\n " + grant, policy: policy)
        XCTAssertTrue(text.changed)
        XCTAssertEqual(text.entry["grant"], digest)
        XCTAssertTrue(text.stopped.contains("the grant"), text.stopped)
        XCTAssertTrue(try Revoking.unrevoke(digest ?? "", policy: policy).changed)
        XCTAssertEqual(read(list), empty)
        XCTAssertTrue(refusal { try Revoking.revoke(#"{"issuer": "#, policy: policy) }.contains("not JSON"))

        let file = try write(dir, "grant.json", grant)
        XCTAssertTrue(refusal { try Revoking.revoke(file, policy: policy) }.contains("as a path"))
        XCTAssertEqual(read(list), empty)
        let asPath = try Revoking.revoke(URL(fileURLWithPath: file), policy: policy)
        XCTAssertTrue(asPath.changed)
        XCTAssertEqual(asPath.entry["grant"], digest)
        XCTAssertTrue(try Revoking.unrevoke(URL(fileURLWithPath: file), policy: policy).changed)
        XCTAssertTrue(
            refusal { try Revoking.revoke(URL(string: "https://example.com/grant.json")!, policy: policy) }
                .contains("file URL"))

        let notes = try write(dir, "notes.json", #"{"hello": 1}"#)
        let problem = refusal { try Revoking.revoke(URL(fileURLWithPath: notes), policy: policy) }
        XCTAssertTrue(problem.hasSuffix("notes.json holds no grant"), problem)

        let changed = try caseNamed("a changed grant is refused")["what"]?.text ?? ""
        let unconfirmed = refusal { try Revoking.revoke(changed, policy: policy) }
        XCTAssertTrue(unconfirmed.contains("could not be confirmed as its issuer signed it"), unconfirmed)
        XCTAssertTrue(unconfirmed.contains("To stop the agent it names: Revoking.revoke(\""), unconfirmed)
        XCTAssertEqual(read(list), empty)

        // A file in the working folder named like a DID is not read: the DID
        // goes on the list.
        try write(dir, agent.did, grant)
        let before = files.currentDirectoryPath
        XCTAssertTrue(files.changeCurrentDirectoryPath(dir))
        let planted = Result { try Revoking.revoke(agent.did, policy: policy) }
        files.changeCurrentDirectoryPath(before)
        let done = try planted.get()
        XCTAssertEqual(done.entry["did"], agent.did)
        XCTAssertNil(done.entry["grant"])
    }

    func testAPolicyInMemoryHasNoList() throws {
        let gate = try Guard(
            Rules(target: "crm", issuers: [agent.did], sections: PinnedKeys.sections(agent)).allow("read", resource: "customers/**"),
            replayStore: MemoryReplayStore(), log: { _ in })
        XCTAssertEqual(refusal { try gate.revoke(self.agent.did) }, Self.inMemory)
        XCTAssertEqual(refusal { try gate.unrevoke(self.agent.did) }, Self.inMemory)
        XCTAssertEqual(refusal { try gate.revoked() }, Self.inMemory)
    }

    func testWhatIsNoAgentOrGrantChangesNothing() throws {
        let dir = try folder()
        let gate = try guardOf(try write(dir, "vouch-policy.json", policyText()))
        XCTAssertTrue(refusal { try gate.revoke("did:key:zNotAKey") }.contains("is not a whole did:key"))
        XCTAssertTrue(refusal { try gate.revoke("") }.contains("not a DID or a domain name"))
        let notes = try write(dir, "notes.json", #"{"hello": 1}"#)
        let problem = refusal { try gate.revoke(URL(fileURLWithPath: notes)) }
        XCTAssertTrue(problem.hasSuffix("notes.json holds no grant"), problem)
        XCTAssertTrue(refusal { try gate.revoke(notes) }.contains("as a path"))
        XCTAssertFalse(files.fileExists(atPath: dir + "/vouch-revoked.json"))
        XCTAssertFalse(try gate.unrevoke("did:web:never.example").changed)
    }

    func testAListThatIsALinkLeadingNowhereIsRefused() throws {
        let dir = try folder()
        let policy = try write(dir, "vouch-policy.json", policyText())
        try files.createSymbolicLink(atPath: dir + "/vouch-revoked.json", withDestinationPath: dir + "/gone.json")
        XCTAssertTrue(refusal { try Revoking.revoke(self.agent.did, policy: policy) }.contains("leads nowhere"))
    }

    func testAPolicyWithNoListYetNamesItNow() throws {
        let dir = try folder()
        let policy = try write(dir, "vouch-policy.json", policyText("  \"checks\": {\"chain\": \"optional\"},\n"))
        XCTAssertTrue(try Revoking.revoke(agent.did, policy: policy).changed)
        let text = read(policy) ?? ""
        XCTAssertTrue(text.contains("\"revokedList\": \"vouch-revoked.json\"") && text.contains("\"chain\": \"optional\""), text)
        XCTAssertTrue(files.fileExists(atPath: dir + "/vouch-revoked.json"))
    }

    func testTwoWritersAtOnceLoseNoEntry() throws {
        let dir = try folder()
        let policy = try write(dir, "vouch-policy.json", policyText())
        try write(dir, "vouch-revoked.json", "{\n  \"version\": 1,\n  \"revoked\": []\n}\n")
        let gate = try guardOf(policy)
        let lock = NSLock()
        var changed = 0
        DispatchQueue.concurrentPerform(iterations: 12) { n in
            let yes = (try? gate.revoke("did:web:agent\(n).example").changed) ?? false
            lock.lock()
            if yes { changed += 1 }
            lock.unlock()
        }
        XCTAssertEqual(changed, 12)
        let text = read(dir + "/vouch-revoked.json") ?? ""
        for n in 0..<12 { XCTAssertTrue(text.contains("did:web:agent\(n).example"), "agent\(n) is lost") }
        XCTAssertEqual(try gate.revoked().count, 12)
    }

    func testAFolderThisUserCannotChange() throws {
        if geteuid() == 0 { throw XCTSkip("root may write anywhere") }
        let dir = try folder()
        let policy = try write(dir, "vouch-policy.json", policyText())
        let list = "{\n  \"version\": 1,\n  \"revoked\": [\n    {\"did\": \"\(agent.did)\", \"at\": \"2026-12-20T08:00:00Z\"}\n  ]\n}\n"
        try write(dir, "vouch-revoked.json", list)
        try files.setAttributes([.posixPermissions: 0o555], ofItemAtPath: dir)
        let problem = refusal { try Revoking.unrevoke(self.agent.did, policy: policy) }
        try files.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir)
        XCTAssertEqual(problem, "cannot change \(dir): Permission denied")
        XCTAssertEqual(read(dir + "/vouch-revoked.json"), list)
    }
}
