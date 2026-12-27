import Foundation

#if canImport(Glibc)
import Glibc
#elseif canImport(Musl)
import Musl
#endif

/// A policy that cannot be used. It lists every problem, one per line.
public struct PolicyError: Error, LocalizedError, CustomStringConvertible {
    /// The problems, each a line such as `vouch-policy.json: /version: must be 1`.
    public let lines: [String]

    init(_ lines: String...) { self.lines = lines }
    init(lines: [String]) { self.lines = lines }

    public var description: String { lines.joined(separator: "\n") }
    public var errorDescription: String? { description }
}

/// Anything a guard can decide by: a ``Policy``, or ``Rules`` written in Swift.
public protocol PolicySource {
    func policy() throws -> Policy
}

/// What a guard decides by: who may call, and what each caller may do. It is
/// the same `vouch-policy.json` every Vouch Protocol SDK reads, checked by the
/// same rules. Nothing is allowed unless a rule allows it.
///
/// ```swift
/// let gate = try Guard(Policy.load())
/// ```
public struct Policy: PolicySource, Sendable {
    /// The policy as JSON, with every default filled in.
    public let json: String
    /// Where it came from, for messages.
    public let source: String

    /// The text the core reads for each call.
    let text: String
    /// Where to keep used credentials: `memory`, or the address of a store.
    let replayStore: String
    /// How many seconds one call may spend on what it has to fetch.
    let fetchBudget: TimeInterval
    let revokedList: RevokedList?
    /// The DIDs it trusts by name.
    var trusted: [String] = []
    /// The whole path of the policy's file, or nil for a policy written in code.
    var file: String? = nil

    /// This policy itself.
    public func policy() -> Policy { self }

    /// Read the policy file: `path`, or the file the `VOUCH_POLICY` environment
    /// variable names, or `vouch-policy.json` in the working directory. The file
    /// must be a regular file of at most 1 MiB that other users cannot change.
    ///
    /// An app that carries its policy in its bundle reads that file itself and
    /// uses ``parse(_:source:)``.
    public static func load(_ path: String? = nil) throws -> Policy {
        guard let file = path ?? find() else {
            throw PolicyError(
                "no policy file: pass one in code, set VOUCH_POLICY, or put vouch-policy.json in the working "
                    + "directory. To write one: pip install vouch-protocol, then vouch policy init --root "
                    + "yourcompany.com")
        }
        let name = file.lowercased()
        if name.hasSuffix(".yaml") || name.hasSuffix(".yml") {
            throw PolicyError("\(file): this SDK reads a policy as JSON only. Write it as vouch-policy.json")
        }
        guard let bytes = try OwnFile.contents(file, kind: "policy file") else {
            throw PolicyError(
                "\(file): there is no such file. To make it: pip install vouch-protocol, then vouch policy init "
                    + "\(OwnFile.quoted(file)) --root yourcompany.com")
        }
        let content = Json.string(bytes.base64EncodedString())
        return try read(Json.Member("textB64", content), source: file, file: OwnFile.fullPath(file))
    }

    /// Read a policy from its JSON text.
    public static func parse(_ json: String, source: String = "<policy>") throws -> Policy {
        let content = Json.string(Data(json.utf8).base64EncodedString())
        return try read(Json.Member("textB64", content), source: source)
    }

    /// Ask the core to check a policy: its bytes, or a document made in code.
    static func read(
        _ content: Json.Member, source: String, file: String? = nil, core: GuardCore = GuardCore()
    ) throws -> Policy {
        let answer = try asked(source) {
            try core.askPolicy([
                Json.Member("fn", .string("load")), content, Json.Member("source", .string(source)),
                Json.Member("replayStoreEnv", .text(ProcessInfo.processInfo.environment["VOUCH_REPLAY_STORE"])),
            ])
        }
        guard answer["errors"] != nil, let policy = answer["policy"], policy.members != nil,
            let text = answer["text"]?.string, !text.isEmpty,
            let network = policy["network"], let store = network["replayStore"]?.string,
            let budget = network["fetchBudget"]?.string.flatMap(seconds)
        else { throw PolicyError("\(source): the core gave no usable answer about this policy") }
        let trust = policy["trust"]
        var trusted: [String] = trust?["keys"]?.members?.map(\.name) ?? []
        for name in ["roots", "issuers"] { trusted += trust?[name]?.strings ?? [] }
        return Policy(
            json: policy.text, source: source, text: text, replayStore: store, fetchBudget: budget,
            revokedList: RevokedList(policyFile: file, named: policy["checks"]?["revokedList"]?.string),
            trusted: trusted, file: file)
    }

    /// The core's answer to `question`. The problems it lists, or no answer at
    /// all, are a ``PolicyError``.
    static func asked(_ source: String, _ question: () throws -> Json) throws -> Json {
        let answer: Json
        do {
            answer = try question()
        } catch VouchError.Core(let message) {
            throw PolicyError("\(source): \(message)")
        } catch {
            throw PolicyError("\(source): the core gave no usable answer")
        }
        guard let errors = answer["errors"] else { return answer }
        guard let problems = errors.strings else {
            throw PolicyError("\(source): the core gave no usable answer")
        }
        guard problems.isEmpty else { throw PolicyError(lines: problems) }
        return answer
    }

    /// A length of time as a policy writes it, such as `20s` or `1h`.
    private static func seconds(_ text: String) -> TimeInterval? {
        guard let count = Int(text.dropLast()), let unit = text.last else { return nil }
        return ["s": 1, "m": 60, "h": 3600, "d": 86400][unit].map { Double(count) * $0 }
    }

    /// The file the search order names. A name in `VOUCH_POLICY` counts whether
    /// or not the file exists, so a typo there is an error.
    private static func find() -> String? {
        let named = (ProcessInfo.processInfo.environment["VOUCH_POLICY"] ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if !named.isEmpty { return named }
        return OwnFile.somethingIsAt("vouch-policy.json") ? "vouch-policy.json" : nil
    }
}

/// The agents and grants this server revoked for itself. `vouch revoke` (from
/// the Python package) writes the file, next to the policy or where
/// `checks.revokedList` says. It is read again for each call, so a change counts
/// from the next call on. The core decides what a usable list is.
final class RevokedList: Sendable {
    private static let lock = NSLock()
    /// The lists this process has read, and the policies they were read for.
    private static var seen = Set<String>()  // only under the lock

    private let policyFile: String?
    private let named: String?
    private let folder: String

    /// Nil for a policy that is not from a file and names no list: there is no
    /// folder to look in.
    init?(policyFile: String?, named: String?) {
        if policyFile == nil && named == nil { return nil }
        self.policyFile = policyFile
        self.named = named
        // When the working directory was removed, a list named from it is not
        // found, and reading it is refused.
        self.folder = OwnFile.workingFolder() ?? "."
    }

    /// Where the list is. The policy's folder is the one of the file a link
    /// leads to, so the command and the server always mean one place.
    var path: String {
        let name = named ?? "vouch-revoked.json"
        if name.hasPrefix("/") { return name }
        guard let policyFile = policyFile else { return folder + "/" + name }
        // The system says which folder that is. A path is never shortened as text:
        // `current/../p.json` is somewhere else when `current` is a link.
        let beside = OwnFile.folder(of: policyFile)
        let home = OwnFile.real(policyFile).map(OwnFile.folder)
        return (home ?? OwnFile.real(beside) ?? beside) + "/" + name
    }

    /// Where `Guard.revoke` changes the list: the policy's file, or else the list
    /// a policy written in code names, at the place this guard reads it.
    var place: (policy: String?, list: String?) {
        policyFile != nil ? (policyFile, nil) : (nil, path)
    }

    /// The list's text, or nil when there has never been one. It is an error
    /// when there was one and it is gone, or when it cannot be read.
    func read() throws -> String? {
        let path = self.path
        guard let bytes = try OwnFile.contents(path, kind: "revoked list") else {
            let known = RevokedList.lock.with {
                RevokedList.seen.contains(path) || policyFile.map(RevokedList.seen.contains) == true
            }
            if named == nil, !known, !OwnFile.somethingIsAt(path) { return nil }
            throw PolicyError(
                "\(path): the revoked list is not there, so every call is refused. Put the file back. In a "
                    + "container, mount the folder it is in, at the same path. If there never was one, start it: "
                    + "vouch revoke --new-list")
        }
        RevokedList.lock.with {
            RevokedList.seen.insert(path)
            if let policyFile = policyFile { RevokedList.seen.insert(policyFile) }
        }
        let text = String(decoding: bytes, as: UTF8.self)
        guard text.utf8.elementsEqual(bytes) else { throw PolicyError("\(path): the revoked list is not UTF-8 text") }
        return text
    }
}

extension NSLock {
    fileprivate func with<T>(_ work: () -> T) -> T {
        lock()
        defer { unlock() }
        return work()
    }
}

/// Reads a file that only this user (or root) can change. The policy file and
/// the revoked list are held to it, by the same rules as in the other SDKs.
enum OwnFile {
    static let largest = 1024 * 1024

    /// The file's bytes, or nil when there is no such file. `kind` names it in
    /// the errors.
    static func contents(_ file: String, kind: String) throws -> Data? {
        func unreadable(_ why: String) -> PolicyError { PolicyError("\(file): cannot read the \(kind) (\(why))") }

        guard !file.utf8.contains(0) else { throw unreadable("not a file name") }
        // Not blocking, so that a pipe put in its place cannot hold the server.
        let descriptor = open(file, O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC)
        guard descriptor >= 0 else {
            if errno == ENOENT { return nil }
            throw unreadable(errno == EACCES || errno == EPERM ? "PermissionError" : "OSError")
        }
        defer { _ = close(descriptor) }
        var info = stat()
        guard fstat(descriptor, &info) == 0 else { throw unreadable("OSError") }
        guard info.st_mode & S_IFMT == S_IFREG else { throw unreadable("not a regular file") }
        if ownedByAnother(info.st_uid) {
            throw PolicyError("\(file): \(kind) can be changed by other users (it belongs to another user)")
        }
        if othersCanWrite(mode: info.st_mode, owner: info.st_uid, group: info.st_gid) {
            throw PolicyError(
                "\(file): \(kind) can be changed by other users (to fix it, run: chmod go-w \(quoted(file)))")
        }
        var bytes = Data()
        var part = [UInt8](repeating: 0, count: 65536)
        while bytes.count <= largest {
            let count = read(descriptor, &part, part.count)
            if count < 0 && errno == EINTR { continue }
            // Never a part of the file taken for the whole.
            guard count >= 0 else { throw unreadable("OSError") }
            if count == 0 { return bytes }
            bytes.append(contentsOf: part[0..<count])
        }
        throw PolicyError("\(file): \(kind) is larger than 1 MiB")
    }

    static func ownedByAnother(_ owner: uid_t) -> Bool { owner != geteuid() && owner != 0 }

    /// Whether a user other than the owner (and root) can change the file. Group
    /// write is harmless only on the owner's own private group.
    static func othersCanWrite(mode: mode_t, owner: uid_t, group: gid_t) -> Bool {
        if mode & 0o002 != 0 { return true }
        if mode & 0o020 == 0 { return false }
        guard let me = account(owner), me.group == group else { return true }
        return groupHasOthers(entries("/etc/group"), group: group, me: me.name)
            || isPrimaryGroupOfOthers(entries("/etc/passwd"), group: group, owner: owner)
    }

    /// Whether anyone but `me` is in the group. A group nobody can look up counts
    /// as shared.
    static func groupHasOthers(_ entries: [[String]]?, group: gid_t, me: String) -> Bool {
        let named = (entries ?? []).filter { $0.count >= 4 && $0[2] == String(group) }
        return named.isEmpty
            || named.contains { entry in entry[3].split(separator: ",").contains { $0 != me } }
    }

    /// Whether another user has it as their first group. Such a user can write
    /// without being on the group's list.
    static func isPrimaryGroupOfOthers(_ entries: [[String]]?, group: gid_t, owner: uid_t) -> Bool {
        guard let entries = entries else { return true }
        return entries.contains { $0.count >= 4 && $0[3] == String(group) && $0[2] != String(owner) }
    }

    /// The lines of `/etc/passwd` or `/etc/group`, split at the colons, or nil
    /// when the file cannot be read.
    static func entries(_ file: String) -> [[String]]? {
        guard let bytes = try? Data(contentsOf: URL(fileURLWithPath: file)) else { return nil }
        return bytes.split(separator: UInt8(ascii: "\n")).map { line in
            line.split(separator: UInt8(ascii: ":"), omittingEmptySubsequences: false)
                .map { String(decoding: $0, as: UTF8.self) }
        }
    }

    private static func account(_ user: uid_t) -> (name: String, group: gid_t)? {
        var entry = passwd()
        var found: UnsafeMutablePointer<passwd>?
        var space = [CChar](repeating: 0, count: 65536)
        // The name lives in `space`, so it is copied out before that goes.
        return space.withUnsafeMutableBufferPointer { space in
            guard getpwuid_r(user, &entry, space.baseAddress!, space.count, &found) == 0, found != nil,
                let name = entry.pw_name
            else { return nil }
            return (String(cString: name), entry.pw_gid)
        }
    }

    /// Whether there is anything with this name, a link that leads nowhere
    /// included.
    static func somethingIsAt(_ file: String) -> Bool {
        var info = stat()
        return lstat(file, &info) == 0
    }

    /// The path up to its last slash. Nothing else in it changes.
    static func folder(of file: String) -> String {
        let end = file.utf8.lastIndex(of: UInt8(ascii: "/")) ?? file.utf8.startIndex
        return String(decoding: file.utf8[..<end], as: UTF8.self)
    }

    /// The path from the top, with the working directory put in front and nothing
    /// taken out.
    static func fullPath(_ file: String) -> String {
        file.hasPrefix("/") ? file : (workingFolder() ?? ".") + "/" + file
    }

    /// The working directory, or nil when it cannot be read, as when it was
    /// removed.
    static func workingFolder() -> String? {
        guard let path = getcwd(nil, 0) else { return nil }
        defer { free(path) }
        return String(cString: path)
    }

    /// The path with every link followed, or nil when there is nothing there.
    static func real(_ file: String) -> String? {
        guard let found = realpath(file, nil) else { return nil }
        defer { free(found) }
        return String(cString: found)
    }

    /// A file name as a shell reads it.
    static func quoted(_ file: String) -> String {
        let plain = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_@%+=:,./-".unicodeScalars)
        if !file.isEmpty && file.unicodeScalars.allSatisfy(plain.contains) { return file }
        return "'" + file.replacingOccurrences(of: "'", with: "'\"'\"'") + "'"
    }
}
