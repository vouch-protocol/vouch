import Foundation

/// A guard's reports of tries, sent to the vitals service a job card counts at.
///
/// When a job card names this guard in `watchedBy` (the guard's own DID, from
/// `Guard(..., identity:)`), every call it refuses as outside the card
/// (`job.isTry`) is reported to the card's vitals service, with the signed
/// call, its arguments, its job pass and its session proof. The vitals service
/// checks each one again and may pause that agent. The report goes on a queue
/// of its own: it never holds up or changes the guard's answer. A report that
/// cannot be sent is logged and sent again with the next try. The core decides
/// which calls go in a report (`job.reportNote`), so every language reports the
/// same calls. This is the Python `vouch.guard._reports.TryReporter`, in Swift.
final class TryReporter: @unchecked Sendable {
    /// The most tries one report carries (the core's limit).
    private static let mostTries = 8
    /// The most agents whose unsent tries are kept at once.
    private static let mostKept = 1000
    /// The most reports waiting to be sent.
    private static let mostWaiting = 1000

    private struct Key: Hashable {
        let job: String
        let member: String
    }

    private let identity: AgentIdentity
    private let postQuantum: Bool
    /// The store for one card: with the vitals service's key the card names.
    private let storeFor: (Json) -> VitalsJobStore
    private let say: (String) -> Void
    /// Dates each report: the guard passes its own clock.
    private let clock: () throws -> Date
    private let lock = NSLock()
    private var unsent: [Key: [(mark: String, attempt: Json)]] = [:]
    private var order: [Key] = []
    private var sent: Set<String> = []
    private var sentOrder: [String] = []
    private var waiting = 0
    private var done = 0
    private let worker = DispatchQueue(label: "vouch-try-reports")

    /// Reports are signed with both of the identity's keys, or with the Ed25519
    /// key alone when `postQuantum` is false. Refused now when they cannot be
    /// signed: such a report would never be sent.
    init(
        identity: AgentIdentity, store: JobStore?, postQuantum: Bool = true,
        storeFor: ((VitalsJobStore, Json) -> VitalsJobStore)? = nil,
        clock: @escaping () throws -> Date = { Date() }, say: @escaping (String) -> Void
    ) throws {
        guard identity.did.hasPrefix("did:key:"), (try? identity.ownerSeedHex()) != nil else {
            throw PolicyError("a guard's identity is a did:key with an Ed25519 key it holds")
        }
        guard let vitals = store as? VitalsJobStore else {
            throw PolicyError("a guard with an identity reports to a vitals service: give it a VitalsJobStore (jobStore:)")
        }
        if postQuantum {
            do {
                _ = try identity.liveMldsaKey("a guard's report", "set signing.hybrid to false in the policy")
            } catch VouchError.Core(let message) {
                throw PolicyError(message + " (a guard signs its reports as its policy's signing.hybrid says)")
            }
        }
        self.identity = identity
        self.postQuantum = postQuantum
        self.storeFor = { card in storeFor?(vitals, card) ?? vitals }
        self.say = say
        self.clock = clock
    }

    /// How many reports were sent and signed as read.
    var reportsSent: Int {
        lock.lock()
        defer { lock.unlock() }
        return done
    }

    /// One refused call: reported when it is a try under a card that names this
    /// guard. Never blocks, never throws.
    func note(credential: String, arguments: Json, livePass: Json?, sessionProof: Json?, code: String?) {
        do {
            var ask = [
                Json.Member("guard", .string(identity.did)), Json.Member("code", .string(code ?? "")),
                Json.Member("credential", try JsonReader.read(credential)), Json.Member("arguments", arguments),
            ]
            if let pass = livePass, pass.members != nil { ask.append(Json.Member("livePass", pass)) }
            if let proof = sessionProof, proof.members != nil || proof.isList { ask.append(Json.Member("sessionProof", proof)) }
            guard let found = try Job.ask("job.reportNote", ask)["try"], found.members != nil,
                let job = found["job"]?.string, let member = found["member"]?.string, let mark = found["mark"]?.string,
                let card = found["card"], card.members != nil, let attempt = found["attempt"], attempt.members != nil
            else { return }
            let key = Key(job: job, member: member)
            lock.lock()
            defer { lock.unlock() }
            if sent.contains(mark) { return }
            var tries = unsent[key] ?? []
            if unsent[key] == nil { order.append(key) }
            if tries.contains(where: { $0.mark == mark }) { return }
            tries.append((mark, attempt))
            if tries.count > TryReporter.mostTries { tries.removeFirst(tries.count - TryReporter.mostTries) }
            unsent[key] = tries
            while order.count > TryReporter.mostKept { unsent[order.removeFirst()] = nil }
            guard waiting < TryReporter.mostWaiting else {
                say("Vouch Protocol: too many reports waiting; this one goes with the next")
                return
            }
            waiting += 1
            worker.async { [self] in
                deliver(key, card)
                lock.lock()
                waiting -= 1
                lock.unlock()
            }
        } catch {
            say("Vouch Protocol: a try could not be noted for its report (\(error))")
        }
    }

    private func deliver(_ key: Key, _ card: Json) {
        lock.lock()
        let batch = unsent[key] ?? []
        lock.unlock()
        if batch.isEmpty { return }
        do {
            var second = [Json.Member("postQuantum", .bool(false))]
            if postQuantum, let pair = identity.ownMldsa() {
                second = [
                    Json.Member("mldsaSecretKey", .string(pair.secret)),
                    Json.Member("mldsaPublicKey", .string(pair.publicKey)),
                ]
            }
            let report = try Job.ask(
                "job.reportBuild",
                [
                    Json.Member("kind", .string("guard")), Json.Member("by", .string(identity.did)),
                    Json.Member("seed", .string(try identity.ownerSeedHex())), Json.Member("job", .string(key.job)),
                    Json.Member("member", .string(key.member)), Json.Member("tries", .array(batch.map(\.attempt))),
                    Json.Member("now", .string(Guard.protocolTime(try clock()))),
                ] + second)["report"]
            guard let report = report, report.members != nil else {
                throw VouchError.Core(message: "the core built no report")
            }
            _ = try storeFor(card).report(report.text, card: card.text)
        } catch {
            say(
                "Vouch Protocol: a report of \(batch.count) tries by \(key.member) could not be sent (\(error)); "
                    + "it goes with the next try")
            return
        }
        lock.lock()
        defer { lock.unlock() }
        let marks = Set(batch.map(\.mark))
        if var tries = unsent[key] {
            tries.removeAll { marks.contains($0.mark) }
            if tries.isEmpty {
                unsent[key] = nil
                order.removeAll { $0 == key }
            } else {
                unsent[key] = tries
            }
        }
        for mark in marks where sent.insert(mark).inserted { sentOrder.append(mark) }
        while sentOrder.count > TryReporter.mostKept * TryReporter.mostTries { sent.remove(sentOrder.removeFirst()) }
        done += 1
    }
}
