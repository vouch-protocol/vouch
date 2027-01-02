import Foundation

/// One call, as the guard sees it.
public struct Call: Sendable {
    /// The tool or action, such as `"read_customer"`.
    public var action: String
    /// What it acts on, such as `"customers/7"`. The credential must name the
    /// same action and the same resource.
    public var resource: String
    /// The target the credential must name, when it is not the policy's own.
    public var target: String?
    /// `"routine"`, `"sensitive"` or `"critical"`, when the policy's rule should
    /// not say.
    public var tier: String?
    /// What the call really spends. The credential must state the same amount.
    public var amount: Double?
    /// The live pass that came with the call, or a list of them, as JSON.
    public var livePass: String?
    /// The session proof that came with a call under a job card counted at a
    /// vitals service, as JSON. The session key its job pass names made it.
    public var sessionProof: String?
    /// Whether the credential works once. Leave it true for every call. False is
    /// for a published document that many may read.
    public var consume: Bool
    /// The caller's workload, as your server read it from its mTLS certificate. A
    /// guard with no ``SpiffeBindings`` refuses a call that has one.
    public var peerSpiffeId: String?
    /// A `VouchSpiffeBinding` that came with the call, as JSON.
    public var spiffeBinding: String?
    /// The client certificate the caller's TLS connection showed, in DER, leaf first.
    /// When it is set, or the guard reads certificates, the workload comes from it
    /// alone and ``peerSpiffeId`` is ignored.
    public var peerCertificate: [Data]?
    /// The call's arguments, as one JSON object. A call under a job card needs
    /// them: the card's lines are checked against them, and its credential signs
    /// their hash as the resource (``Job/callResource(cardId:arguments:)``). Give
    /// that resource as the call's resource.
    public var arguments: String?
    /// The DIDs your own code gives something to, outside the policy (a role for
    /// one DID, say). The guard checks a call by one of them as it does one by a
    /// DID its policy names.
    public var callersByName: [String]
    /// What other guards of the same tool did a moment ago with this call's
    /// very credential, in the stores this guard has too: marked it used, and
    /// counted the call. That is no second use, and every other check is made
    /// as always.
    var before = (marked: false, counted: false)

    public init(
        _ action: String, _ resource: String, target: String? = nil, tier: String? = nil, amount: Double? = nil,
        livePass: String? = nil, consume: Bool = true, peerSpiffeId: String? = nil, spiffeBinding: String? = nil,
        peerCertificate: [Data]? = nil, arguments: String? = nil, sessionProof: String? = nil,
        callersByName: [String] = []
    ) {
        self.action = action
        self.resource = resource
        self.target = target
        self.tier = tier
        self.amount = amount
        self.livePass = livePass
        self.consume = consume
        self.peerSpiffeId = peerSpiffeId
        self.spiffeBinding = spiffeBinding
        self.peerCertificate = peerCertificate
        self.arguments = arguments
        self.sessionProof = sessionProof
        self.callersByName = callersByName
    }
}

/// Why ``Guard/callResource(_:template:)`` could not make a resource.
public struct CallResourceError: Error, Equatable, Sendable {
    public let problem: String
}

/// The guard's answer for one call.
public struct Decision: Sendable {
    /// Whether the call may run. This is the whole answer.
    public let allowed: Bool
    /// Why not, as one of the texts in ``GuardReason``. Nil when it may run.
    public let reason: String?
    /// More about the reason, when there is more to say.
    public let detail: String?
    /// What to do next, in one or two plain sentences. It never repeats what
    /// the caller sent.
    public let help: String?
    /// A fixed code for the reason, for programs.
    public let code: String?
    /// For your own log. Do not send it to the caller.
    public let note: String?
    /// The DID the credential names as its issuer. It is proven only when the
    /// call may run.
    public let issuer: String?
    /// The `id` of the rule that allowed the call.
    public let ruleId: String?
    /// How serious the call is: `"routine"`, `"sensitive"` or `"critical"`.
    public let tier: String?
    /// What the credential says, once verified, as JSON.
    public let passport: String?
    /// The arguments that were checked, as JSON, without the credential. Only
    /// ``Guard/checkToolCall(_:resource:amount:inputSchema:schemaDefaults:)`` gives them, and
    /// only when the call may run. Run your tool with these.
    public fileprivate(set) var arguments: String?

    /// The one place where a call becomes allowed: a `true` in the core's own
    /// answer, at a point where a yes may stand. Anything else throws or refuses.
    fileprivate init(_ answer: Json?, yesMayStand: Bool) throws {
        guard let answer = answer, case .bool(let allowed)? = answer["allowed"], !allowed || yesMayStand else {
            throw GuardFailure.badAnswer
        }
        func text(_ name: String) throws -> String? {
            switch answer[name] {
            case nil, .null?: return nil
            case .string(let text)?: return text
            default: throw GuardFailure.badAnswer
            }
        }
        reason = try text("reason")
        guard allowed || reason != nil else { throw GuardFailure.badAnswer }
        detail = try text("detail")
        help = try text("help")
        code = try text("code")
        note = try text("note")
        issuer = try text("issuer")
        ruleId = try text("ruleId")
        tier = try text("tier")
        passport = answer["passport"].flatMap { $0.isNull ? nil : $0.text }
        self.allowed = allowed
    }

    /// A refusal because something went wrong on the way to an answer.
    fileprivate init(failure: Error) {
        allowed = false
        reason = GuardReason.didNotVerify
        detail = "signature, issuer binding, or validity window failed"
        help = Vouch.help(forReason: GuardReason.didNotVerify, detail: detail)
        code = nil
        switch failure {
        case let failure as GuardFailure: note = failure.rawValue
        case VouchError.Core(let message): note = Decision.oneLine(message)
        // Only the kind of any other error: its text may hold anything.
        default: note = String(describing: type(of: failure))
        }
        issuer = nil
        ruleId = nil
        tier = nil
        passport = nil
    }

    /// The refusal when the policy requires an entry in the audit trail and it
    /// could not be written.
    fileprivate init(auditNotWrittenAfter was: Decision?) {
        allowed = false
        reason = GuardReason.auditNotWritten
        detail = nil
        help = Vouch.help(forReason: GuardReason.auditNotWritten, detail: nil)
        code = nil
        note = "audit_not_written"
        issuer = was?.issuer
        ruleId = nil
        tier = was?.tier
        passport = nil
    }

    /// A text that is safe in a log: one short line, or a stand-in for it.
    private static func oneLine(_ text: String) -> String {
        let plain = text.unicodeScalars.allSatisfy { $0.value >= 0x20 && $0.value < 0x7F }
        return plain && text.utf8.count <= 160 ? text : "<unprintable>"
    }
}

/// What stopped the guard from reaching an answer. For the log only.
enum GuardFailure: String, Error {
    case badAnswer = "the core gave no usable answer"
    case tooManyRounds = "the core asked too many times"
    case badTime = "the clock gave no usable time"
    case ended = "the credential ended while it was checked"
    case oldLog = "a newer version of a DID's log was seen meanwhile"
    case badAmount = "the call's amount is not a finite number"
}

/// A guarded function was not run, because its call was refused.
public struct RefusedError: Error, LocalizedError, CustomStringConvertible {
    /// Why, as one of the texts in ``GuardReason``.
    public let reason: String
    /// What the caller can do next.
    public let help: String?
    /// A fixed code for the reason, for programs.
    public let code: String?

    public var description: String { help.map { "\(reason). \($0)" } ?? reason }
    public var errorDescription: String? { description }
}

/// Every reason a guard can give.
public enum GuardReason {
    public static let noCredential = "no credential"
    public static let notReadable = "credential not readable"
    public static let bodyTooLarge = "request body too large"
    public static let untrustedIssuer = "untrusted issuer"
    public static let didNotVerify = "credential did not verify"
    public static let mismatch = "credential does not match request"
    public static let alreadyUsed = "credential already used"
    public static let revoked = "credential revoked"
    public static let suspended = "credential suspended"
    public static let statusUnavailable = "revocation status unavailable"
    public static let grantRevoked = "grant revoked"
    public static let grantSuspended = "grant suspended"
    public static let grantStatusUnavailable = "grant status unavailable"
    public static let notProtected = "tool is not protected"
    public static let busy = "too many credential checks in progress"
    public static let busyIssuer = "too many credential checks in progress for this issuer"
    public static let noSession = "no live session"
    public static let lowTrust = "trust below threshold"
    public static let authority = "authority not fresh"
    public static let intent = "intent not fresh"
    public static let unknownDid = "unknown did"
    public static let noMatchingRule = "no matching rule"
    public static let outsideScope = "resource outside scope"
    public static let invalidResource = "invalid resource"
    public static let malformedRules = "malformed rules"
    /// The policy requires an entry in the audit trail for every call, and this
    /// one could not be written.
    public static let auditNotWritten = "audit not written"

    public static let all = [
        noCredential, notReadable, bodyTooLarge, untrustedIssuer, didNotVerify, mismatch, alreadyUsed, revoked,
        suspended, statusUnavailable, grantRevoked, grantSuspended, grantStatusUnavailable, notProtected, busy,
        busyIssuer, noSession, lowTrust, authority, intent, unknownDid, noMatchingRule, outsideScope,
        invalidResource, malformedRules, auditNotWritten,
    ]
}

/// Decides whether a call may run: who signed it, for what, whether the policy
/// allows it, and whether its credential was used before.
///
/// `guard` is a word of the Swift language, so name yours `gate`:
///
/// ```swift
/// let gate = try Guard(Policy.load())
/// let row = try gate.run(credential, Call("read_customer", "customers/7")) {
///     try readCustomer(7)
/// }
/// ```
///
/// The Rust core decides, the same as in every Vouch Protocol SDK. This class
/// hands it the time, the revoked list and what your functions fetch, and marks
/// the credential used. When anything goes wrong on the way, the call is refused.
///
/// One guard serves every thread. The functions you give it are called from any
/// of them.
public final class Guard: @unchecked Sendable {
    /// Fetches one thing by its DID or its address. Throw, or give nil, when there
    /// is none: a call that needs it is refused. Use `https` only, stay within a
    /// time and a size limit, and follow no redirect.
    public typealias Fetch = (String) throws -> String?

    /// One kind of thing this server can be asked for, by the core's name for it.
    /// `find` is given the DID or the address, and the live pass of the call.
    typealias Source = (kind: String, find: (_ name: String, _ livePass: String?) throws -> Json)

    /// The policy it decides by.
    public let policy: Policy

    private static let mostRounds = 64

    private let store: ReplayStore
    private let sources: [Source]
    private let escrowKey: String?
    private let clock: () throws -> Date
    private let log: (String) throws -> Void
    /// Refused lines for the default log, said once each, then counted; nil
    /// with a `log` of your own.
    let denyLines: RepeatedLines?
    let core: GuardCore
    private let spiffe: SpiffeBindings?
    private let peerCertificate: PeerCertificate?
    private let onSpan: ((String) throws -> Void)?
    private let partners: [String]
    private let versions: SeenVersions
    private let listLock = NSLock()
    private var listProblem: String?
    private let recording: Recording?
    private let say: (_ level: String, _ text: String) -> Void
    private let jobStore: JobStore?
    /// `trust.keys` of the policy: the keys pinned per DID.
    private let trustKeys: Json?
    /// Sends this guard's reports of tries, when it has an identity.
    private let reporter: TryReporter?

    /// Where a guard records: the file, whether an entry is required, the
    /// policy's id, and whether the file could be written at the start.
    private struct Recording {
        let path: String
        let required: Bool
        let policyId: String
        let on: Bool
    }

    /// The file this guard records each decision in (new in 5.0.0). Nil when
    /// recording is off.
    public var auditPath: String? { recording?.path }

    /// - Parameters:
    ///   - policy: what it decides by, a ``Policy`` or ``Rules``.
    ///   - replayStore: where used credentials are kept. The default is one store
    ///     in memory that every guard in this process shares. More than one server
    ///     needs a store they share.
    ///   - fetchDocument: gives the DID document of a DID, as JSON.
    ///   - fetchDidLog: gives the `did.jsonl` log of a did:webvh DID.
    ///   - fetchStatusList: gives the status list at an address, as JSON.
    ///   - authoritySource: gives what you know about the authority of a DID, as one
    ///     JSON object, for a tier that checks it. It is given the DID, and the
    ///     live pass that came with the call or nil. Say who gave an epoch:
    ///     `{"lastSeenEpoch":{"by":{"did:web:authority.example":3}}}`.
    ///   - lastPulse: gives the time of a DID's last heartbeat, or nil when there
    ///     was none.
    ///   - epochs: gives the authority epochs of a DID: the DID of each authority,
    ///     and the highest epoch it gave. A grant from another epoch is refused.
    ///   - escrowKey: the Ed25519 key, as Multikey text, of the escrow that seals
    ///     intents, for a tier that sets `intentSealMaxAge`.
    ///   - revocationRegistry: says whether a DID is on a revocation registry, such as
    ///     ``RevocationRegistry/isRevoked(_:)``. The guard asks about the signer, and
    ///     about who gave and who got each grant. Nil or an error refuses the call.
    ///   - authorityEpochs: the epochs each grant of a chain is checked against.
    ///   - spiffe: the SPIFFE bindings that say which workload may call.
    ///   - peerCertificate: reads each caller's workload from its client certificate.
    ///     Then an ID your code passes in never counts. It needs `spiffe`.
    ///   - onSpan: takes one span for each decision, as JSON: `{"name", "attributes",
    ///     "events"}`. An error from it changes no decision.
    ///   - spanPartners: the DIDs whose refusals a span may name.
    ///   - clock: the time, for tests.
    ///   - log: gets one safe line for each decision, every line. Left out, the
    ///     lines go to standard error, where the same refusal again (the same
    ///     action and the same words) prints in full five times and is then
    ///     counted: one line says how many, 10 seconds later.
    ///   - audit: where the guard records each decision (new in 5.0.0): `.off`,
    ///     `.file("logs/audit.jsonl")`, `.file(..., required: true)` or `.required`.
    ///     Leave it out for the policy's `"audit"`, and without that for
    ///     `vouch-audit.jsonl` next to the policy file. Where it records, and when
    ///     it cannot, goes to standard error.
    ///   - jobStore: where calls under a job card are counted, such as a
    ///     ``MemoryJobStore``: the store the owner gave the card. Without one,
    ///     the guard counts in the ``FileJobStore`` the card names, in
    ///     `$VOUCH_DIR/jobs` (`~/.vouch/jobs`), and a call whose store is not
    ///     there is refused.
    ///   - identity: the guard's own key (a did:key it holds), so it can report
    ///     tries to the vitals service of a job card that names it in
    ///     `watchedBy`. Each call it refuses as outside such a card goes there in
    ///     the background, never holding up the answer. Needs a
    ///     ``VitalsJobStore`` as `jobStore`.
    /// - Throws: ``PolicyError`` when this policy cannot guard anything, when a
    ///   file named for the audit trail cannot be written, or when an identity
    ///   comes without a ``VitalsJobStore``.
    public convenience init(
        _ policy: PolicySource, replayStore: ReplayStore? = nil, fetchDocument: Fetch? = nil,
        fetchDidLog: Fetch? = nil, fetchStatusList: Fetch? = nil,
        authoritySource: ((_ did: String, _ livePass: String?) throws -> String?)? = nil,
        lastPulse: ((String) throws -> Date?)? = nil, epochs: ((String) throws -> [String: Int]?)? = nil,
        escrowKey: String? = nil, revocationRegistry: ((String) throws -> Bool?)? = nil,
        authorityEpochs: AuthorityEpochs? = nil, spiffe: SpiffeBindings? = nil,
        peerCertificate: PeerCertificate? = nil, onSpan: ((String) throws -> Void)? = nil, spanPartners: [String] = [],
        clock: @escaping () throws -> Date = { Date() },
        log: ((String) throws -> Void)? = nil, audit: Audit? = nil,
        jobStore: JobStore? = nil, identity: AgentIdentity? = nil
    ) throws {
        let standardError: (String) -> Void = { fputs($0 + "\n", stderr) }
        var sources = Guard.sources(
            fetchDocument, fetchDidLog, fetchStatusList, authoritySource, lastPulse, epochs, .shared)
        if let ask = revocationRegistry {
            sources.append(("registry", { did, _ in try ask(did).map(Json.bool) ?? .null }))
        }
        if let kept = authorityEpochs {
            sources.removeAll { $0.kind == "epochs" }
            sources.append(("epochs", { did, _ in
                let by = kept.said(did).map { Json.Member($0.key, .number(String($0.value))) }
                return .object([Json.Member("by", .object(by))])
            }))
        }
        try self.init(
            policy: policy.policy(), core: .native, replayStore: replayStore, sources: sources,
            escrowKey: escrowKey, spiffe: spiffe, peerCertificate: peerCertificate, onSpan: onSpan,
            spanPartners: spanPartners, clock: clock, log: log ?? standardError, audit: audit, jobStore: jobStore,
            identity: identity, denyLines: log == nil ? RepeatedLines(write: standardError) : nil)
    }

    /// The functions a developer gave, each with the form its answers take. A text
    /// that was fetched goes to the core as text, and the core reads it.
    static func sources(
        _ fetchDocument: Fetch? = nil, _ fetchDidLog: Fetch? = nil, _ fetchStatusList: Fetch? = nil,
        _ authoritySource: ((String, String?) throws -> String?)? = nil, _ lastPulse: ((String) throws -> Date?)? = nil,
        _ epochs: ((String) throws -> [String: Int]?)? = nil, _ versions: SeenVersions = .shared
    ) -> [Source] {
        var sources: [Source] = []
        // An answer that came and is no document or log goes to the core as an
        // empty one, which it refuses. Only a fetch that failed is null.
        func answered(_ fetch: Fetch, _ did: String) throws -> String? {
            do { return try fetch(did) } catch let error as SafeFetchError where error.unusable { return "" }
        }
        if let fetch = fetchDocument { sources.append(("documents", { did, _ in .text(try answered(fetch, did)) })) }
        if let fetch = fetchDidLog {
            sources.append(("logs", { did, _ in
                guard let log = try answered(fetch, did) else { return .null }
                let seen = Json.text(versions.version(of: did))
                return .object([Json.Member("text", .string(log)), Json.Member("seen", seen)])
            }))
        }
        if let fetch = fetchStatusList { sources.append(("statusLists", { url, _ in .text(try fetch(url)) })) }
        if let facts = authoritySource {
            sources.append(("authority", { did, livePass in try facts(did, livePass).map(JsonReader.read) ?? .null }))
        }
        if let pulse = lastPulse {
            sources.append(("lastPulse", { did, _ in
                .object([Json.Member("at", .text(try pulse(did).map(Guard.exactTime)))])
            }))
        }
        if let epochs = epochs {
            sources.append(("epochs", { did, _ in
                let given = try epochs(did) ?? [:]
                let by = given.map { Json.Member($0.key, .number(String($0.value))) }
                return .object([Json.Member("by", .object(by))])
            }))
        }
        return sources
    }

    init(
        policy: Policy, core: GuardCore, replayStore: ReplayStore? = nil, sources: [Source] = [],
        versions: SeenVersions = .shared, escrowKey: String? = nil, spiffe: SpiffeBindings? = nil,
        peerCertificate: PeerCertificate? = nil, onSpan: ((String) throws -> Void)? = nil, spanPartners: [String] = [],
        clock: @escaping () throws -> Date = { Date() }, log: @escaping (String) throws -> Void = { _ in },
        audit: Audit? = nil, say: @escaping (_ level: String, _ text: String) -> Void = Guard.toStandardError,
        jobStore: JobStore? = nil, identity: AgentIdentity? = nil, denyLines: RepeatedLines? = nil
    ) throws {
        guard replayStore != nil || policy.replayStore == "memory" else {
            throw PolicyError(
                "\(policy.source): /network/replayStore: it names a store that servers share. Give the guard "
                    + "that store: Guard(policy, replayStore: ...)")
        }
        // What is read would be of no use, and a call would run whatever
        // workspace it came from.
        guard peerCertificate == nil || spiffe != nil else {
            throw PolicyError(
                "peerCertificate says which workspace a call comes from, and the guard does not check it. Say "
                    + "which workspace each agent may call from: "
                    + "Guard(policy, spiffe: try SpiffeBindings(file: \"bindings.json\"))")
        }
        self.policy = policy
        self.core = core
        self.store = replayStore ?? MemoryReplayStore.shared
        self.sources = sources
        self.versions = versions
        self.escrowKey = escrowKey
        self.spiffe = spiffe
        self.peerCertificate = peerCertificate
        self.onSpan = onSpan
        self.partners = spanPartners
        self.clock = clock
        self.log = log
        self.denyLines = denyLines
        self.say = say
        let read = try? JsonReader.read(policy.json)
        let trustKeys = read?["trust"]?["keys"]
        self.trustKeys = trustKeys
        // The policy's own pin of the vitals service checks its answers too.
        var counter = jobStore
        if let store = jobStore as? VitalsJobStore, store.mldsaKey == nil,
            let pinned = trustKeys?[store.vitals]?["mldsa"]?.string
        {
            counter = try store.withKey(pinned)
        }
        self.jobStore = counter
        let both = read?["signing"]?["hybrid"]?.isFalse != true
        reporter = try identity.map {
            try TryReporter(
                identity: $0, store: counter, postQuantum: both,
                storeFor: { Guard.keyed($0, card: $1, checked: false, pins: trustKeys) }, clock: clock,
                say: { say("warning", $0) })
        }
        recording = core.guardAudit == nil ? nil : try Guard.startRecording(core, policy, audit, say)
        versions.neverForget(policy.trusted)

        let list = try policy.revokedList?.read()
        let answer = try Policy.asked(policy.source) {
            try core.askGuard([
                Json.Member("fn", .string("start")), Json.Member("policy", .string(policy.text)),
                Json.Member("revokedList", .text(list)), Json.Member("can", can),
                Json.Member("workspace", spiffe?.json ?? .null),
            ])
        }
        guard answer["errors"] != nil else {
            throw PolicyError("\(policy.source): the core gave no usable answer about this policy")
        }
        if let text = answer["say"]?["text"]?.string { say("warning", text) }
    }

    // MARK: The audit trail

    /// A note from the guard itself, such as where it records: to standard
    /// error, apart from the log of decisions, which keeps one line for each.
    static func toStandardError(_ level: String, _ text: String) {
        FileHandle.standardError.write(Data((text + "\n").utf8))
    }

    /// Where this guard records, from the setting in code or the policy. A file
    /// named on purpose that cannot be written stops the start.
    private static func startRecording(
        _ core: GuardCore, _ policy: Policy, _ audit: Audit?, _ say: (String, String) -> Void
    ) throws -> Recording? {
        let answer = try Policy.asked(policy.source) {
            try core.askAudit([
                Json.Member("fn", .string("start")), Json.Member("policy", .string(policy.text)),
                Json.Member("policyFile", .text(policy.file)),
                Json.Member("folder", .text(OwnFile.workingFolder())),
                Json.Member("given", audit?.given ?? .null),
            ])
        }
        if let error = answer["error"]?.string { throw PolicyError(error) }
        if let text = answer["say"]?["text"]?.string { say(answer["say"]?["level"]?.string ?? "info", text) }
        guard let path = answer["path"]?.string else { return nil }
        return Recording(
            path: path, required: isTrue(answer["required"]), policyId: answer["policyId"]?.string ?? "",
            on: isTrue(answer["ok"]))
    }

    private static func isTrue(_ value: Json?) -> Bool {
        if case .bool(true)? = value { return true }
        return false
    }

    /// Whether the entry the policy requires could be written to the trail now
    /// (the core's "ready"). A trail that is off or not required is ready.
    private func auditReady() -> Bool {
        guard let recording = recording, recording.required else { return true }
        do {
            let answer = try core.askAudit([
                Json.Member("fn", .string("ready")), Json.Member("path", .string(recording.path)),
            ])
            return Guard.isTrue(answer["ready"])
        } catch {
            return false
        }
    }

    /// The refusal of a call whose required entry cannot be written now.
    private static func auditNotReady() -> (Decision, line: String) {
        let refused = Decision(auditNotWrittenAfter: nil)
        return (refused, "DENY   -  -  -  \(GuardReason.auditNotWritten) [audit_not_written]")
    }

    /// Write the decision to the audit trail, before it goes back. When the
    /// policy requires an entry and it could not be written, gives the refusal
    /// to answer instead. A clock or a writer that fails is an entry not written.
    private func recorded(_ call: [Json.Member], _ decision: Decision) -> Decision? {
        guard let recording = recording, recording.on || recording.required else { return nil }
        var written = false
        do {
            let answer = try core.askAudit([
                Json.Member("fn", .string("record")), Json.Member("path", .string(recording.path)),
                Json.Member("now", .string(Guard.exactTime(try time()))),
                Json.Member("policyId", .string(recording.policyId)), Json.Member("call", .object(call)),
                Json.Member(
                    "decision",
                    .object([
                        Json.Member("allowed", .bool(decision.allowed)), Json.Member("reason", .text(decision.reason)),
                        Json.Member("code", .text(decision.code)), Json.Member("issuer", .text(decision.issuer)),
                        Json.Member("ruleId", .text(decision.ruleId)),
                        Json.Member("passport", try decision.passport.map(JsonReader.read) ?? .null),
                    ])),
            ])
            written = Guard.isTrue(answer["written"])
            if let text = answer["say"]?["text"]?.string { say(answer["say"]?["level"]?.string ?? "info", text) }
        } catch {
            // Not written.
        }
        if written || !recording.required { return nil }
        return Decision(auditNotWrittenAfter: decision)
    }

    private var can: Json { .array(sources.map { .string($0.kind) }) }

    // MARK: Asking

    /// Decide one call. It never throws: an error of any kind is a refusal.
    ///
    /// `credential` is the text the caller sent, unchanged, or nil when the caller
    /// sent none. After a yes the credential is used up.
    public func check(_ credential: String?, _ call: Call) -> Decision {
        checked(credential, call, amount: nil)
    }

    /// The same as `check`, for a call whose amount only your tool can say.
    /// `amount` is asked once every other check passed, so a refused call asks for
    /// nothing. Nil refuses the call, and ``Call/amount`` is not used.
    public func checkWithAmount(_ credential: String?, _ call: Call, amount: () -> Double?) -> Decision {
        withoutActuallyEscaping(amount) { checked(credential, call, amount: $0) }
    }

    /// The A2A extension of Vouch Protocol. An agent card that declares it holds its
    /// credential in the `params` of that declaration, and a signed call goes in the
    /// `metadata` of an A2A message under it.
    public static let a2aExtensionURI = "https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md"

    /// Whether an A2A Agent Card's credential is good for the card. `card` is the
    /// text you received. A card is shown to many, so its credential is not used
    /// up, unless `singleUse` is true.
    public func checkAgentCard(_ card: String, singleUse: Bool = false) -> Decision {
        let call = Json.object([Json.Member("action", .string("a2a.agent_card"))])
        return spanned("a2a", call) {
            settled({ Guard.shown(call) }) {
                try decide(
                    input: [Json.Member("card", .string(card)), Json.Member("singleUse", .bool(singleUse))],
                    consume: singleUse, livePass: nil, amount: nil)
            }
        }
    }

    /// Whether a tool call an OpenAI model asked for may run. `toolCall` is the
    /// call as JSON text, and `credential` came beside it. `resource` and `amount`
    /// are as in ``checkToolCall(_:resource:amount:inputSchema:schemaDefaults:)``.
    /// Run the function with ``Decision/arguments``.
    public func checkOpenAIToolCall(
        _ toolCall: String, credential: String?, resource: String? = nil, amount: String? = nil
    ) -> Decision {
        // The call as the trail shows it: never its arguments. The core sets its logResource.
        var seen = Guard.shown(nil)
        return spanned("openai", .null) {
            settled({ seen }) {
                let read = try core.askGuard([
                    Json.Member("fn", .string("openaiCall")), Json.Member("toolCall", .string(toolCall)),
                    Json.Member("resource", .text(resource)), Json.Member("amount", .text(amount)),
                ])
                guard let call = read["call"], call.members != nil, let arguments = read["arguments"] else {
                    throw GuardFailure.badAnswer
                }
                seen = Guard.shown(tool: call)
                let (asked, job) = Guard.jobCall(credential, call, [arguments])
                var (decision, line) = try decide(credential, asked, arguments: job)
                if decision.allowed { decision.arguments = arguments.text }
                return (decision, line)
            }
        }
    }

    /// The call with a job card's resource, when its credential signed one for
    /// exactly these arguments (as checked, or as sent), and the arguments the
    /// job step reads.
    static func jobCall(_ credential: String?, _ call: Json, _ candidates: [Json]) -> (Json, Json) {
        // The job step reads an object: arguments that are none are no arguments.
        let first = candidates.first { $0.members != nil } ?? .object([])
        guard let text = credential, let read = try? JsonReader.read(text),
            let claimed = read["credentialSubject"]?["intent"]?["resource"]?.string,
            claimed.hasPrefix(Job.resourcePrefix)
        else { return (call, first) }
        // Signed for the arguments as they were sent: the core takes that text.
        if let sent = call["resourceAsSent"]?.string, sent.utf8.elementsEqual(claimed.utf8) { return (call, first) }
        for arguments in candidates where arguments.members != nil {
            if Job.resourceOf(claimed, arguments) != nil { return (call.with("resource", .string(claimed)), arguments) }
        }
        return (call, first)
    }

    private func checked(
        _ credential: String?, _ call: Call, amount: (() -> Double?)?, last: LastCheck? = nil, take: TakeLast? = nil
    ) -> Decision {
        var sent = Json.null
        let seen = [Json.Member("action", .string(call.action)), Json.Member("resource", .string(call.resource))]
        let decision = settled({ seen }) {
            guard call.amount?.isFinite != false || amount != nil else { throw GuardFailure.badAmount }
            var members = [
                Json.Member("action", .string(call.action)), Json.Member("resource", .string(call.resource)),
            ]
            // Where a certificate can be involved, an ID your code passed in never counts.
            var peer = call.peerSpiffeId
            if peerCertificate != nil || call.peerCertificate != nil { peer = try readPeer(call.peerCertificate) }
            for (name, value) in [("target", call.target), ("tier", call.tier), ("peerSpiffeId", peer)] {
                if let value = value { members.append(Json.Member(name, .string(value))) }
            }
            if amount == nil, let spent = call.amount { members.append(Json.Member("amount", .number(String(spent)))) }
            for (name, value) in [
                ("livePass", call.livePass), ("sessionProof", call.sessionProof), ("spiffeBinding", call.spiffeBinding),
            ] {
                if let value = value { members.append(Json.Member(name, try JsonReader.read(value))) }
            }
            if !call.callersByName.isEmpty {
                members.append(Json.Member("callersByName", .array(call.callersByName.map(Json.string))))
            }
            members.append(Json.Member("consume", .bool(call.consume)))
            sent = .object(members)
            let arguments = try call.arguments.map(JsonReader.read)
            return try takeLast(
                decide(credential, sent, amount: amount, last: last, arguments: arguments, before: call.before), take)
        }
        return spanned("function", sent) { decision }
    }

    /// Run `take` on a call that is allowed, as the last step before the yes. A
    /// trail that cannot take the entry refuses first, so it takes nothing.
    private func takeLast(_ answer: (Decision, line: String), _ take: TakeLast?) throws -> (Decision, line: String) {
        guard answer.0.allowed, let take = take else { return answer }
        if !auditReady() { return Guard.auditNotReady() }
        guard let refusal = try take(answer.0) else { return answer }
        guard !refusal.allowed else { throw GuardFailure.badAnswer }
        return (refusal, Guard.failureLine(refusal))
    }

    /// Puts the decision on a span. A span never changes a decision.
    func spanned(_ transport: String, _ call: Json, _ decide: () -> Decision) -> Decision {
        let decision = decide()
        guard let onSpan = onSpan else { return decision }
        do {
            let passport = try decision.passport.map(JsonReader.read) ?? .null
            let span = try core.askGuard([
                Json.Member("fn", .string("span")), Json.Member("kind", .string("guard")),
                Json.Member("transport", .string(transport)),
                Json.Member("recordRefusedIssuers", .array(partners.map(Json.string))),
                Json.Member(
                    "call",
                    .object([Json.Member("action", call["action"] ?? .null), Json.Member("tier", call["tier"] ?? .null)])),
                Json.Member(
                    "decision",
                    .object([
                        Json.Member("allowed", .bool(decision.allowed)), Json.Member("reason", .text(decision.reason)),
                        Json.Member("detail", .text(decision.detail)), Json.Member("issuer", .text(decision.issuer)),
                        Json.Member("ruleId", .text(decision.ruleId)), Json.Member("tier", .text(decision.tier)),
                        Json.Member("passport", passport),
                    ])),
            ])
            try onSpan(span.text)
        } catch {
            // No span. The decision stands.
        }
        return decision
    }

    /// Decide an MCP `tools/call`, from its `params` as JSON. The credential is read
    /// from `_meta`, or from the `credential` argument.
    ///
    /// Run your tool only when ``Decision/allowed`` is true, and with
    /// ``Decision/arguments``: those are what was checked.
    ///
    /// - Parameters:
    ///   - resource: what the call acts on, such as `"customers/{id}"`, filled in
    ///     from the arguments. Without it a credential is for exactly these arguments.
    ///   - amount: the name of the argument that holds what the call spends.
    ///   - inputSchema: the tool's input schema, as JSON. Give it, so that the guard
    ///     knows which arguments the tool reads, and what it fills in for one that
    ///     the caller left out.
    ///   - schemaDefaults: for a tool without a schema, the values it fills in, as
    ///     one JSON object. Give one of the two.
    ///   - peerCertificate: the client certificate of the caller's connection, in DER,
    ///     leaf first, for a guard that reads certificates.
    public func checkToolCall(
        _ paramsJson: String, resource: String? = nil, amount: String? = nil, inputSchema: String? = nil,
        schemaDefaults: String? = nil, peerCertificate: [Data]? = nil
    ) -> Decision {
        // The call as the trail shows it: never its arguments.
        var seen = Guard.shown(nil)
        return spanned("mcp", .null) {
            settled({ seen }) {
            let read = try core.askGuard([
                Json.Member("fn", .string("toolCall")), Json.Member("params", try JsonReader.read(paramsJson)),
                Json.Member("resource", .text(resource)), Json.Member("amount", .text(amount)),
                Json.Member("inputSchema", try inputSchema.map(JsonReader.read) ?? .null),
                Json.Member("schemaDefaults", try schemaDefaults.map(JsonReader.read) ?? .null),
            ])
            guard let credential = read["credential"], credential.isNull || credential.string != nil,
                let call = read["call"], call.members != nil,
                let arguments = read["arguments"], arguments.members != nil
            else { throw GuardFailure.badAnswer }
            seen = Guard.shown(tool: call)
            var sent = call
            if let id = try readPeer(peerCertificate), let members = call.members {
                sent = .object(members.filter { $0.name != "peerSpiffeId" } + [Json.Member("peerSpiffeId", .string(id))])
            }
            var asSent = Json.object([])
            if let given = try JsonReader.read(paramsJson)["arguments"]?.members {
                asSent = .object(given.filter { !$0.name.utf8.elementsEqual("credential".utf8) })
            }
            let (asked, job) = Guard.jobCall(credential.string, sent, [arguments, asSent])
            var (decision, line) = try decide(credential.string, asked, arguments: job)
            if decision.allowed { decision.arguments = arguments.text }
            return (decision, line)
            }
        }
    }

    /// Decide one call signed with ``AgentIdentity/signCall(_:arguments:options:)``:
    /// `{"action", "arguments", "credential"}` as JSON text. The same decision
    /// as ``check(_:_:)``. Run the tool only when ``Decision/allowed`` is true,
    /// and with exactly the request's `arguments`: they are the ones the
    /// credential signed, and the guard checks them against the job card. It
    /// never throws.
    ///
    /// What else came with the call goes beside the request, as in ``Call``:
    /// the guard's target, the freshness tier, what the call really spends,
    /// the live pass, the caller's mTLS workload and its SPIFFE binding, and the
    /// DIDs your own code gives something to. Under
    /// a card counted at a vitals service, the live pass is the job pass, and
    /// the session proof comes with it. The action, the resource and the
    /// arguments come only from the request.
    public func checkCall(
        _ request: String, target: String? = nil, tier: String? = nil, amount: Double? = nil,
        livePass: String? = nil, sessionProof: String? = nil, peerSpiffeId: String? = nil,
        spiffeBinding: String? = nil, peerCertificate: [Data]? = nil, callersByName: [String] = []
    ) -> Decision {
        checkCall(
            request,
            Call(
                "", "", target: target, tier: tier, amount: amount, livePass: livePass, peerSpiffeId: peerSpiffeId,
                spiffeBinding: spiffeBinding, peerCertificate: peerCertificate, sessionProof: sessionProof,
                callersByName: callersByName))
    }

    /// ``checkCall(_:target:tier:amount:livePass:sessionProof:peerSpiffeId:spiffeBinding:peerCertificate:callersByName:)``
    /// for a call that `guards`, others of the same tool, let through a moment ago
    /// with this very credential.
    func checkCall(
        _ request: String, livePass: String?, sessionProof: String?, after guards: [Guard]
    ) -> Decision {
        var given = Call("", "", livePass: livePass, sessionProof: sessionProof)
        // Without a store of their own, two guards count in the same folder store.
        given.before = (
            guards.contains { sameStore($0.store, store) },
            guards.contains { $0.jobStore === jobStore }
        )
        return checkCall(request, given)
    }

    /// `given` is what came beside the request. Its action, its resource and its
    /// arguments are not read.
    private func checkCall(_ request: String, _ given: Call) -> Decision {
        let signed = (try? JsonReader.read(request)) ?? .null
        let read: Json
        do {
            read = try Job.ask("job.readCall", [Json.Member("request", signed)])
        } catch {
            read = .object([
                Json.Member(
                    "refusal",
                    .object([Json.Member("reason", .string(GuardReason.notReadable)), Json.Member("detail", .null)])),
            ])
        }
        if let refusal = read["refusal"], refusal.members != nil {
            let action = signed["action"]?.string
            let seen = [Json.Member("action", .text(action)), Json.Member("resource", .null)]
            return spanned("function", .object([Json.Member("action", .text(action))])) {
                settled({ seen }) {
                    let reason = refusal["reason"]?.string ?? GuardReason.notReadable
                    let detail = refusal["detail"]?.string
                    let decision = try Decision(
                        .object([
                            Json.Member("allowed", .bool(false)), Json.Member("reason", .string(reason)),
                            Json.Member("detail", .text(detail)),
                            Json.Member("help", .text(Vouch.help(forReason: reason, detail: detail))),
                            Json.Member("code", .text(Vouch.code(forReason: reason, detail: detail))),
                        ]), yesMayStand: false)
                    return (decision, "DENY   -  -  -  \(reason)\(detail.map { " (\($0))" } ?? "")")
                }
            }
        }
        guard let call = read["call"], let action = call["action"]?.string,
            let resource = call["resource"]?.string, let arguments = call["arguments"], arguments.members != nil,
            let credential = read["credential"], credential.members != nil
        else {
            return settled { throw GuardFailure.badAnswer }
        }
        var asked = given
        (asked.action, asked.resource, asked.arguments) = (action, resource, arguments.text)
        return check(credential.text, asked)
    }

    /// Run `body` only when the call may run, and give back what it gives.
    /// Otherwise throw ``RefusedError``, and `body` never runs.
    public func run<T>(_ credential: String?, _ call: Call, _ body: () throws -> T) throws -> T {
        try Guard.pass(check(credential, call))
        return try body()
    }

    /// The same for an `async` function.
    public func run<T>(_ credential: String?, _ call: Call, _ body: () async throws -> T) async throws -> T {
        try Guard.pass(await check(credential, call))
        return try await body()
    }

    /// The same check for `async` code. The work, and any wait in your fetch
    /// functions, happens on another thread.
    public func check(_ credential: String?, _ call: Call) async -> Decision {
        await Guard.elsewhere { self.check(credential, call) }
    }

    /// The same check of an MCP `tools/call`, for `async` code.
    public func checkToolCall(
        _ paramsJson: String, resource: String? = nil, amount: String? = nil, inputSchema: String? = nil,
        schemaDefaults: String? = nil, peerCertificate: [Data]? = nil
    ) async -> Decision {
        await Guard.elsewhere {
            self.checkToolCall(
                paramsJson, resource: resource, amount: amount, inputSchema: inputSchema,
                schemaDefaults: schemaDefaults, peerCertificate: peerCertificate)
        }
    }

    private static func pass(_ decision: Decision) throws {
        guard decision.allowed else {
            throw RefusedError(
                reason: decision.reason ?? GuardReason.didNotVerify, help: decision.help, code: decision.code)
        }
    }

    private static func elsewhere(_ work: @escaping () -> Decision) async -> Decision {
        await withCheckedContinuation { done in
            DispatchQueue.global().async { done.resume(returning: work()) }
        }
    }

    // MARK: The caller's workload

    func readPeer(_ chain: [Data]?) throws -> String? {
        guard let reader = peerCertificate, let chain = chain else { return nil }
        return reader.readOrNil(chain, at: try time())
    }

    /// What a call with these arguments must name as its resource, so the sending side
    /// signs the same text a guard checks. `argumentsJson` is the call's arguments as a
    /// JSON object; an argument named "credential" is left out. Without `template` it is
    /// the canonical text of all of them; with one, such as `"reports/{path}"`, the
    /// template filled from them.
    /// - Throws: ``CallResourceError`` when the arguments cannot make one.
    public static func callResource(_ argumentsJson: String, template: String? = nil) throws -> String {
        let answer = try GuardCore().askGuard([
            Json.Member("fn", .string("callResource")), Json.Member("arguments", .string(argumentsJson)),
            Json.Member("resource", .text(template)),
        ])
        guard let resource = answer["resource"]?.string else {
            throw CallResourceError(problem: answer["problem"]?.string ?? "the arguments cannot make a resource")
        }
        return resource
    }

    // MARK: Deciding

    /// The decision `work` reaches, recorded in the audit trail and then logged
    /// as one line. `seen` gives the call as the trail shows it, once the work is
    /// done. Anything thrown on the way, by the log too, is a refusal.
    func settled(
        _ seen: () -> [Json.Member] = { Guard.shown(nil) }, _ work: () throws -> (Decision, line: String)
    ) -> Decision {
        var decision: Decision
        var line: String
        do {
            (decision, line) = try work()
        } catch {
            decision = Decision(failure: error)
            line = Guard.failureLine(decision)
        }
        // Recorded first, then logged once: a refusal for the trail is the one line.
        if let refused = recorded(seen(), decision) {
            decision = refused
            line = Guard.failureLine(refused)
        }
        do {
            if let lines = denyLines, !decision.allowed {
                lines.say(line)
            } else {
                try log(line)
            }
        } catch where !decision.allowed {
            // It was refused already. The caller still hears why.
        } catch {
            decision = Decision(failure: error)
            try? log(Guard.failureLine(decision))
        }
        return decision
    }

    /// The log line of a refusal of this SDK's own.
    private static func failureLine(_ refusal: Decision) -> String {
        "DENY   -  -  -  \(refusal.reason ?? "") [\(refusal.note ?? "")]"
    }

    /// What the audit trail shows of a call: its action, and the resource a tool
    /// call's template made (`logResource`, never its arguments) or else the
    /// resource. A call not read yet shows neither.
    static func shown(_ call: Json?) -> [Json.Member] {
        guard let call = call, call.members != nil else {
            return [Json.Member("action", .null), Json.Member("logResource", .null)]
        }
        if call["logResource"] != nil { return shown(tool: call) }
        return [
            Json.Member("action", .text(call["action"]?.string)), Json.Member("resource", .text(call["resource"]?.string)),
        ]
    }

    /// A tool call as the audit trail shows it: never its arguments, only the
    /// resource its template made, or null.
    static func shown(tool call: Json) -> [Json.Member] {
        [Json.Member("action", .text(call["action"]?.string)), Json.Member("logResource", .text(call["logResource"]?.string))]
    }

    /// A refusal the core made before any check, such as for an HTTP request it
    /// cannot read.
    func refusedByCore(_ answer: Json) throws -> (Decision, line: String) {
        try finished(answer["decision"], yesMayStand: false)
    }

    /// Ask the core, fetch what it wants, and ask again, until it is done. `call` is
    /// handed over as it is.
    /// `arguments`: the call's arguments, which a call under a job card is
    /// checked against.
    func decide(
        _ credential: String?, _ call: Json, amount: (() -> Double?)? = nil, last: LastCheck? = nil,
        arguments: Json? = nil, before: (marked: Bool, counted: Bool) = (false, false)
    ) throws -> (Decision, line: String) {
        var usedOnce = true
        if case .bool(false)? = call["consume"] { usedOnce = false }
        return try decide(
            input: [Json.Member("credential", .text(credential)), Json.Member("call", call)], consume: usedOnce,
            livePass: call["livePass"]?.text, amount: amount, last: last, arguments: arguments, before: before)
    }

    /// What the guard did so far for a call under a job card: the `job` of
    /// every step.
    private struct JobRound {
        let storeId: String?
        let arguments: Json
        var marked = false
        var taken: Json?

        var json: Json {
            var members = [Json.Member("storeId", .text(storeId)), Json.Member("arguments", arguments)]
            if marked { members.append(Json.Member("marked", .bool(true))) }
            if let taken = taken { members.append(Json.Member("taken", taken)) }
            return .object(members)
        }
    }

    /// `input` says which call this is: `credential` and `call`, or `card` and
    /// `singleUse`. `consume`: the credential is used up. `before` is as ``Call``
    /// has it.
    private func decide(
        input: [Json.Member], consume usedOnce: Bool, livePass: String?, amount: (() -> Double?)?,
        last: LastCheck? = nil, arguments: Json? = nil, before: (marked: Bool, counted: Bool) = (false, false)
    ) throws -> (Decision, line: String) {
        let decided = try rounds(
            input: input, consume: usedOnce, livePass: livePass, amount: amount, last: last, arguments: arguments,
            before: before)
        if decided.0.allowed { return decided }
        let answer = stoppedInstead(input: input, decided)
        if let reporter = reporter, let credential = Json.object(input)["credential"]?.string {
            let call = Json.object(input)["call"]
            let sent = { (name: String) -> Json? in
                guard let value = call?[name] else { return nil }
                if let text = value.string { return try? JsonReader.read(text) }
                return value
            }
            reporter.note(
                credential: credential, arguments: arguments ?? .object([]), livePass: sent("livePass"),
                sessionProof: sent("sessionProof"), code: answer.0.code)
        }
        return answer
    }

    /// The first grant of the credential's chain, or the credential itself:
    /// where a call under a job card has its card.
    private static func firstGrant(_ credential: Json) -> Json {
        if case .array(let chain)? = credential["credentialSubject"]?["delegationChain"],
            let parent = chain.first?["parentCredential"]
        {
            return parent
        }
        return credential
    }

    /// The job store for a call, from its credential's JSON text.
    func counter(for credential: String) -> SignedCallCounter? {
        if let store = jobStore as? VitalsJobStore, let read = try? JsonReader.read(credential) {
            return Guard.keyed(store, card: Guard.firstGrant(read), checked: true, pins: trustKeys)
        }
        return jobStore as? SignedCallCounter
    }

    /// The store, with the vitals service's key from `card` when the guard was
    /// given none: the one the card names, which counts when the policy pins the
    /// ML-DSA key of the card's owner. `checked` is false for a card whose
    /// signatures nothing has checked yet.
    private static func keyed(_ store: VitalsJobStore, card: Json, checked: Bool, pins: Json?) -> VitalsJobStore {
        guard store.mldsaKey == nil else { return store }
        do {
            if !checked {
                // Both signatures: a card with two names its owner's key.
                let owner = card["credentialSubject"]?["intent"]?["policy"]?["job"]?["mldsaPublicKey"]
                guard owner != nil else { return store }
                _ = try Job.ask("job.cardVerify", [Json.Member("card", card)])
            }
            let issuer = card["issuer"]?["id"]?.string ?? card["issuer"]?.string ?? ""
            let said = try Job.ask(
                "job.vitalsKeys",
                [
                    Json.Member("card", card), Json.Member("ownerMldsaPublicKey", .text(pins?[issuer]?["mldsa"]?.string)),
                    Json.Member("given", .null),
                ])
            guard let key = said["keys"]?["mldsa"]?.string, said["vitals"]?.string == store.vitals else { return store }
            return try store.withKey(key)
        } catch {
            return store  // not a card that can be read: no key from it
        }
    }

    /// How many reports of tries this guard has sent and the vitals service
    /// signed that it read. Zero without an identity.
    public func reportsSent() -> Int { reporter?.reportsSent ?? 0 }

    /// A call refused for a job pass that is gone, or out of date, when the job
    /// was stopped or the caller paused: that is the reason, so the guard says
    /// so, the same way every time. The vitals counter's signed look decides;
    /// nothing is counted, and any other answer keeps the refusal as it was.
    private func stoppedInstead(input: [Json.Member], _ decided: (Decision, line: String)) -> (Decision, line: String) {
        let gone: Set<String> = ["job_pass_missing", "job_pass_stale", "job_session_proof_missing"]
        guard let code = decided.0.code, gone.contains(code),
            let credential = Json.object(input)["credential"]?.string, let counter = counter(for: credential)
        else { return decided }
        do {
            let said = counter.lastLook(credential: credential, now: Guard.protocolTime(try time()))
            guard said == "stopped" || said == "paused" else { return decided }
            let asked = "{\"check\":{},\"taken\":{\"answer\":\"\(said)\"}}"
            let answer = try JsonReader.read(try Job.rule("job.answer", asked))
            let issuer = decided.0.issuer
            let refused = try Decision.refused(answer, issuer: issuer)
            let line = "DENY   \(issuer ?? "-")  -  -  \(refused.reason ?? "job stopped") [job pass gone after \(said)]"
            return (refused, line)
        } catch {
            return decided
        }
    }

    private func rounds(
        input: [Json.Member], consume usedOnce: Bool, livePass: String?, amount: (() -> Double?)?,
        last: LastCheck?, arguments: Json?, before: (marked: Bool, counted: Bool)
    ) throws -> (Decision, line: String) {
        let list = try revokedText()
        let fetchUntil = ProcessInfo.processInfo.systemUptime + policy.fetchBudget
        var answers = sources.map { (kind: $0.kind, held: [Json.Member]()) }
        let workspace = spiffe?.json
        var can = sources.map { Json.string($0.kind) }
        if amount != nil { can.append(.string("amount")) }
        var now = Date.distantPast
        var job = JobRound(storeId: jobStore?.storeId, arguments: arguments ?? .object([]))
        // A call counted at a counter elsewhere gets one last look there.
        var looked = false
        for _ in 0..<Guard.mostRounds {
            // The time of each round, which never goes back within one check.
            // After the take the answer is given on the take's moment: a
            // credential that ends in between has its slot taken already, so it
            // is not refused for that.
            if job.taken == nil { now = max(now, try time()) }
            var question = [
                Json.Member("fn", .string("step")), Json.Member("policy", .string(policy.text)),
                Json.Member("now", .string(Guard.protocolTime(now))), Json.Member("revokedList", .text(list)),
                Json.Member("can", .array(can)),
                Json.Member("answers", .object(answers.map { Json.Member($0.kind, .object($0.held)) })),
            ]
            question += input
            if let workspace = workspace { question.append(Json.Member("workspace", workspace)) }
            if let escrowKey = escrowKey { question.append(Json.Member("escrowKey", .string(escrowKey))) }
            question.append(Json.Member("job", job.json))
            let answer = try core.askGuard(question)
            let next = answer["next"]?.string
            if next == "done" || next == "mark" { try keepVersions(answer["seen"]) }
            switch next {
            case "done" where job.taken != nil && !looked && jobStore is SignedCallCounter && Guard.isYes(answer["decision"]):
                // A call counted elsewhere gets a last look there, as the guard's
                // last step. A stop since the count, or no answer, is given to the
                // core as what the store said, and the core refuses the call; the
                // slot stays used.
                looked = true
                if let said = lastLook(input: input, now: now) {
                    job.taken = said
                    continue
                }
                return try finished(answer["decision"], yesMayStand: !usedOnce || job.marked)
            case "done":
                // A yes for a credential that works once comes through the store
                // only: here, or at the mark before a job card's count.
                // The last check of a job call ran before the mark.
                return try finished(answer["decision"], yesMayStand: !usedOnce || job.marked)
            case "mark" where answer["then"]?.string == "step":
                // A call under a job card is marked used first, then counted.
                guard job.taken == nil, !job.marked, answer["ifFirst"]?.isNull == true else {
                    throw GuardFailure.badAnswer
                }
                // The last check runs before the mark, so a call it refuses
                // uses no credential, no slot, no request and no yes. The would-be
                // yes says who the caller is, as the core does on every refusal.
                if let last = last {
                    let known = answer["ifUsed"]
                    let caller = ["issuer", "tier", "passport"].map { Json.Member($0, known?[$0] ?? .null) }
                    var pending = try Decision(.object([Json.Member("allowed", .bool(true))] + caller), yesMayStand: true)
                    pending.arguments = job.arguments.text
                    if let refusal = try last(pending) {
                        guard !refusal.allowed else { throw GuardFailure.badAnswer }
                        return (refusal, Guard.failureLine(refusal))
                    }
                }
                // A call the trail cannot record is refused before its credential
                // is used up, so it can be sent again.
                if !auditReady() { return Guard.auditNotReady() }
                if let refused = try markUsed(answer, now: now, before: before.marked) { return refused }
                job.marked = true
            case "mark":
                return try mark(answer, now: now, last: last)
            case "take":
                guard job.taken == nil else { throw GuardFailure.badAnswer }
                // The last check ran at the mark. A call that is not used up
                // (consume false) has no mark, so nothing to build the yes from:
                // there the last check does not run, as before.
                // The entry the policy requires must be writable before a slot or
                // a yes is taken.
                if !auditReady() { return Guard.auditNotReady() }
                now = max(now, try time())
                job.taken = takeJob(answer["take"], arguments: job.arguments, now: now, input: input)
                if before.counted, job.taken?["answer"]?.string == "already_used" {
                    job.taken = .object([Json.Member("answer", .string("allowed"))])
                }
            case "fetch":
                try fetch(answer["fetch"], livePass: livePass, amount: amount, into: &answers, until: fetchUntil)
            default:
                throw GuardFailure.badAnswer
            }
        }
        throw GuardFailure.tooManyRounds
    }

    private func finished(_ answer: Json?, yesMayStand: Bool) throws -> (Decision, line: String) {
        let decision = try Decision(answer, yesMayStand: yesMayStand)
        guard let line = answer?["log"]?.string else { throw GuardFailure.badAnswer }
        return (decision, line)
    }

    /// Mark the credential used, and give the answer the core has ready for what
    /// the store says. Only "first use" may be a yes.
    ///
    /// A store may forget a credential once it has ended. So the clock is read again
    /// before the store is asked and after it answered, and a credential that has
    /// ended by then is refused.
    private func mark(_ answer: Json, now: Date, last: LastCheck?) throws -> (Decision, line: String) {
        if let last = last {
            let pending = try finished(answer["ifFirst"], yesMayStand: true).0
            if pending.allowed, let refusal = try last(pending) {
                guard !refusal.allowed else { throw GuardFailure.badAnswer }
                return (refusal, Guard.failureLine(refusal))
            }
        }
        return try markUsed(answer, now: now) ?? finished(answer["ifFirst"], yesMayStand: true)
    }

    /// Mark the credential used. Nil on its first use, else the core's answer
    /// for what the store said. `before`: another guard of the same tool marked it
    /// in this very store a moment ago, which is no second use.
    private func markUsed(_ answer: Json, now: Date, before: Bool = false) throws -> (Decision, line: String)? {
        guard let key = answer["replay"]?["key"]?.string, !key.isEmpty,
            case .number(let seconds)? = answer["replay"]?["expiresAt"], let expiry = Double(seconds),
            expiry.isFinite
        else { throw GuardFailure.badAnswer }
        func timeNow() throws -> Date {
            let later = max(now, try time())
            guard later.timeIntervalSince1970 <= expiry else { throw GuardFailure.ended }
            return later
        }
        let asked = try timeNow()
        let firstUse: Bool
        do {
            firstUse = try store.checkAndMark(key: key, expiresAt: Date(timeIntervalSince1970: expiry), now: asked)
        } catch {
            return try finished(answer["ifFailed"], yesMayStand: false)
        }
        guard firstUse || before else { return try finished(answer["ifUsed"], yesMayStand: false) }
        let after = try timeNow()
        // A binding may end while the store is asked.
        if let bound = answer["bindingUntil"] {
            guard case .number(let digits) = bound, let until = Double(digits) else { throw GuardFailure.badAnswer }
            if after.timeIntervalSince1970 > until {
                return try finished(answer["ifBindingEnded"], yesMayStand: false)
            }
        }
        return nil
    }

    /// Ask the job store what the core said to ask: the guard's own store, else
    /// the folder store the card names. A store that cannot say is unavailable,
    /// which refuses the call.
    private func takeJob(_ take: Json?, arguments: Json, now: Date, input: [Json.Member]) -> Json {
        let unavailable = Json.object([Json.Member("answer", .string("unavailable"))])
        if jobStore is SignedCallCounter {
            // A store on another server is handed the signed call, which it
            // checks again before it counts.
            let given = Json.object(input)
            guard let credential = given["credential"]?.string, let call = given["call"],
                let counter = counter(for: credential)
            else { return unavailable }
            let sent = { (name: String) -> String? in
                guard let value = call[name], !value.isNull else { return nil }
                return value.string ?? value.text
            }
            let at: String
            do {
                at = Guard.protocolTime(max(now, try time()))
            } catch {
                return unavailable
            }
            let answer = counter.count(
                credential: credential, arguments: arguments.text, livePass: sent("livePass"),
                sessionProof: sent("sessionProof"), now: at)
            guard let read = try? JsonReader.read(answer), read.members != nil else { return unavailable }
            return read
        }
        do {
            guard let take = take, let check = take["check"], check.members != nil else { return unavailable }
            let store: JobStore
            if let own = jobStore {
                store = own
            } else {
                guard let id = take["storeId"]?.string else { return unavailable }
                store = try FileJobStore(storeId: id)
            }
            let answer: String
            if take["store"]?.string == "free" {
                answer = try store.free(check.text)
            } else {
                answer = try store.take(check.text, arguments: arguments.text, now: Guard.protocolTime(max(now, try time())))
            }
            let read = try JsonReader.read(answer)
            return read.members == nil ? unavailable : read
        } catch {
            return unavailable
        }
    }

    /// Whether a decision of the core allows the call.
    private static func isYes(_ decision: Json?) -> Bool {
        if case .bool(true)? = decision?["allowed"] { return true }
        return false
    }

    /// What a counter elsewhere says right before the guard allows a call it
    /// counted: nil when the call may run, else the store's answer the core
    /// refuses it for.
    private func lastLook(input: [Json.Member], now: Date) -> Json? {
        guard jobStore is SignedCallCounter else { return nil }
        var said = "unavailable"
        if let credential = Json.object(input)["credential"]?.string, let counter = counter(for: credential) {
            said = counter.lastLook(credential: credential, now: Guard.protocolTime(now))
        }
        if said == "allowed" { return nil }
        if said == "stopped" || said == "paused" { return .object([Json.Member("answer", .string(said))]) }
        return .object([
            Json.Member("answer", .string("unavailable")),
            Json.Member(
                "why",
                .string(
                    "the job counter could not be reached right before the tool was to run, "
                        + "and the call was counted already")),
        ])
    }

    /// Fetch what the core asks for. What cannot be fetched is null, never left
    /// out.
    private func fetch(
        _ wanted: Json?, livePass: String?, amount: (() -> Double?)?, into answers: inout [(kind: String, held: [Json.Member])],
        until end: TimeInterval
    ) throws {
        guard let wanted = wanted?.members, !wanted.isEmpty else { throw GuardFailure.badAnswer }
        for member in wanted {
            if let amount = amount, member.name == "amount" {
                guard !answers.contains(where: { $0.kind == "amount" }) else { throw GuardFailure.badAnswer }
                let said = amount().flatMap { $0.isFinite ? Json.number(String($0)) : nil }
                answers.append((kind: "amount", held: [Json.Member("call", said ?? .null)]))
                continue
            }
            guard let names = member.value.strings, !names.isEmpty,
                let index = sources.firstIndex(where: { $0.kind == member.name })
            else { throw GuardFailure.badAnswer }
            for name in names {
                // Asked twice: it would go round in circles.
                guard Json.object(answers[index].held)[name] == nil else { throw GuardFailure.badAnswer }
                var found: Json?
                if ProcessInfo.processInfo.systemUptime < end { found = try? sources[index].find(name, livePass) }
                answers[index].held.append(Json.Member(name, found ?? .null))
            }
        }
    }

    /// Remember the version of each did:webvh log the core has verified. When a newer
    /// one was seen while this call was on its way, the call is refused.
    private func keepVersions(_ seen: Json?) throws {
        guard let seen = seen?.members else { throw GuardFailure.badAnswer }
        for member in seen {
            guard let version = member.value.string else { throw GuardFailure.badAnswer }
            guard versions.see(version, of: member.name) else { throw GuardFailure.oldLog }
        }
    }

    /// The server's own revoked list, read once for a call. The empty text, which
    /// refuses the call, stands for one that cannot be read; the log says why, once.
    private func revokedText() throws -> String? {
        var text: String?
        var problem: String?
        do {
            text = try policy.revokedList?.read()
        } catch {
            text = ""
            problem = String(describing: error)
        }
        listLock.lock()
        let news = problem != listProblem
        listProblem = problem
        listLock.unlock()
        if news, let problem = problem { try log("Vouch Protocol: \(problem)") }
        return text
    }

    private func time() throws -> Date {
        let time = try clock()
        guard (0..<253_402_300_800).contains(time.timeIntervalSince1970) else { throw GuardFailure.badTime }
        return time
    }

    /// A time as the protocol writes it, in whole seconds. This writer always uses
    /// the same calendar, whatever the language and calendar of the device.
    static func protocolTime(_ time: Date) -> String {
        ISO8601DateFormatter.string(
            from: Date(timeIntervalSince1970: time.timeIntervalSince1970.rounded(.down)),
            timeZone: TimeZone(secondsFromGMT: 0)!, formatOptions: .withInternetDateTime)
    }

    /// A time to the microsecond, never earlier than it is.
    private static func exactTime(_ time: Date) throws -> String {
        let micros = (time.timeIntervalSince1970 * 1_000_000).rounded(.up)
        guard micros >= 0, micros < 253_402_300_800_000_000 else { throw GuardFailure.badTime }
        let (seconds, rest) = Int64(micros).quotientAndRemainder(dividingBy: 1_000_000)
        let whole = protocolTime(Date(timeIntervalSince1970: TimeInterval(seconds)))
        let part = String(1_000_000 + rest).dropFirst()
        return "\(whole.dropLast()).\(part)Z"
    }
}

/// One more check of a call, after every other check passed and before its
/// credential is marked used. It gives a refusal, or nil.
typealias LastCheck = (Decision) throws -> Decision?

/// What a call uses up, such as one of a task grant's calls, taken as the very
/// last step of a call every other check let through: after the mark and every
/// late check. A call refused earlier takes nothing. It is given the would-be
/// yes, and gives a refusal, or nil.
typealias TakeLast = (Decision) throws -> Decision?

extension Decision {
    /// A refusal in the words given. It can never be a yes.
    static func refused(_ answer: Json, issuer: String?, passport: String? = nil) throws -> Decision {
        var members = (answer.members ?? []).filter { !["help", "issuer", "passport"].contains($0.name) }
        let help = answer["reason"]?.string.flatMap { Vouch.help(forReason: $0, detail: answer["detail"]?.string) }
        members.append(Json.Member("help", .text(help)))
        members.append(Json.Member("issuer", .text(issuer)))
        if let passport = passport { members.append(Json.Member("passport", try JsonReader.read(passport))) }
        return try Decision(.object(members), yesMayStand: false)
    }

    func with(arguments text: String) -> Decision {
        var decision = self
        if decision.allowed { decision.arguments = text }
        return decision
    }
}

/// What the limit wrappers need of a guard.
extension Guard {
    /// ``check(_:_:)`` with one more check before the credential is marked used.
    func check(_ credential: String?, _ call: Call, last: LastCheck) -> Decision {
        withoutActuallyEscaping(last) { checked(credential, call, amount: nil, last: $0) }
    }

    /// The same, with what the call uses up taken last of all: see ``TakeLast``.
    func check(_ credential: String?, _ call: Call, last: LastCheck, take: TakeLast) -> Decision {
        withoutActuallyEscaping(last) { last in
            withoutActuallyEscaping(take) { checked(credential, call, amount: nil, last: last, take: $0) }
        }
    }

    /// Records and logs a refusal of a call that never reached the checks.
    func refuse(_ call: Call, _ refusal: () throws -> Decision) -> Decision {
        let seen = [Json.Member("action", .string(call.action)), Json.Member("resource", .string(call.resource))]
        return settled({ seen }) {
            let refused = try refusal()
            return (refused, Guard.failureLine(refused))
        }
    }

    var replayMarks: ReplayStore { store }

    func clockTime() throws -> Date { try time() }

    var clockSkewText: String? {
        (try? JsonReader.read(policy.json))?["credential"]?["clockSkew"]?.string
    }
}

/// Whether these are one and the same store, not two that are alike.
private func sameStore(_ one: Any, _ other: Any) -> Bool {
    guard type(of: one) is AnyClass, type(of: other) is AnyClass else { return false }
    return (one as AnyObject) === (other as AnyObject)
}
