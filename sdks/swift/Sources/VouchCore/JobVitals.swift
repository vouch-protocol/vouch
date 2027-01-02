import Foundation

/// A job store that counts signed calls somewhere else, such as a vitals
/// service (``VitalsJobStore``). A ``Guard`` given one hands it the signed call
/// in place of ``JobStore/take(_:arguments:now:)`` and ``JobStore/free(_:)``,
/// and takes a last look there right before it allows a call it counted.
/// Every value goes in and out as JSON text.
public protocol SignedCallCounter: AnyObject {
    /// Count one signed call: `{answer, full?, request?}`, as a take (or a free
    /// call) says it. `livePass` and `sessionProof` are what came with the call,
    /// or nil; `now` is a protocol time, or nil for the clock.
    func count(credential: String, arguments: String, livePass: String?, sessionProof: String?, now: String?) -> String

    /// `"allowed"`, `"stopped"`, `"paused"` or `"unavailable"`: the counter's word on the
    /// call's card right now. Nothing is counted.
    func lastLook(credential: String, now: String?) -> String
}

/// Count a job card at a vitals service, for guards on many servers. A card's
/// limits hold for the whole family of agents, so every guard counts in one
/// place: the vitals service the card counts at (`vouch vitals --counter`).
///
/// ```swift
/// let store = try VitalsJobStore(
///     url: "http://127.0.0.1:8088", vitals: vitalsDid, storeId: storeId, mldsaPublicKey: vitalsMldsaKey)
/// let gate = try Guard(policy, jobStore: store)
/// ```
///
/// Each answer has two signatures, Ed25519 and ML-DSA (new in 5.1.0). The
/// second key is the one `vouch vitals` prints when it starts. A guard whose
/// policy pins it (`trust.keys`), or pins the ML-DSA key of the owner of a card
/// that names it, needs none here.
///
/// For each call under the card, the guard sends the signed call to the vitals
/// service (`POST /count`). The vitals service checks the call again itself,
/// counts it in its own store, and signs its answer. The guard takes the answer
/// only when it is that vitals service's answer to this very call and this very
/// request (the core's `job.countVerify`). Once the count says yes, the guard
/// takes a last look (`POST /still-allowed`) as its last step: a stop that
/// landed after the count, or a counter that cannot answer then, refuses the
/// call.
///
/// When no answer comes within the timeout (2 seconds by default), the guard
/// sends the very same request once more: the vitals service keeps each answer
/// for 30 seconds and gives a request sent again the same answer, counted
/// once. When that try gets no answer either, or an answer does not check out,
/// the call is refused as `job_store_unavailable`, free calls too.
///
/// A slot can be used by a call that never runs, and this is the only way the
/// count and the calls that ran can differ: the counter counted the call, and
/// then the guard refused it, because neither answer came back in time, or
/// because the last look found the job stopped or got no answer. A call never
/// runs without its slot, so a limit is never passed.
///
/// Plain http goes only to this machine; use https for any other. The rules are
/// the core's, so this is the same store as Python's, TypeScript's, Go's,
/// C++'s, .NET's and Java's.
public final class VitalsJobStore: JobStore, SignedCallCounter {
    public let storeId: String
    private let url: String
    let vitals: String
    let mldsaKey: String?
    private let requirePostQuantum: Bool
    private let token: String?
    private let timeoutSeconds: Double
    private let network: VouchNetwork

    /// The counter at the vitals service at `url` (http to this machine, or
    /// https), whose did:key is `vitals`: only its signed answers are believed.
    /// `storeId` is the store it counts in: the card's `countedAt.store`, or
    /// the vitals DID when the card names `countedAt.vitals`. `token` is the
    /// count token (`VOUCH_VITALS_COUNT_TOKEN`), sent as Authorization: Bearer.
    /// `timeoutSeconds` is how long one try may take, at most 30.
    /// `mldsaPublicKey` is the service's ML-DSA key, a "u" Multikey;
    /// `requirePostQuantum` false takes answers with the Ed25519 signature
    /// alone, from a service on an older version (both new in 5.1.0). Throws for
    /// an address a count may not go to, a vitals DID that is no did:key, or a
    /// key that is no ML-DSA key.
    public init(
        url: String, vitals: String, storeId: String, token: String? = nil, timeoutSeconds: Double = 2,
        network: VouchNetwork = VouchNetwork(), mldsaPublicKey: String? = nil, requirePostQuantum: Bool = true
    ) throws {
        guard vitals.hasPrefix("did:key:") else {
            throw VouchError.Core(message: "vitals must be the vitals service's did:key")
        }
        guard !storeId.isEmpty else { throw VouchError.Core(message: "storeId must be the store the card counts at") }
        guard timeoutSeconds > 0, timeoutSeconds <= 30 else {
            throw VouchError.Core(message: "timeout must be more than 0 and at most 30 seconds")
        }
        if let key = mldsaPublicKey {
            guard key.hasPrefix("u"), (try? Multikey.algorithmOf(key))?.hasPrefix("ML-DSA") == true else {
                throw VouchError.Core(message: "mldsaPublicKey must be the vitals service's ML-DSA key (u...)")
            }
        }
        self.mldsaKey = mldsaPublicKey
        self.requirePostQuantum = requirePostQuantum
        self.url = url
        self.vitals = vitals
        self.storeId = storeId
        let trimmed = token?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        self.token = trimmed.isEmpty ? nil : token
        self.timeoutSeconds = timeoutSeconds
        self.network = network
        if let why = try request("/count", .object([]))["refusal"]?.string { throw VouchError.Core(message: why) }
    }

    /// This store with the vitals service's ML-DSA key, from the policy or a
    /// card that names it.
    func withKey(_ key: String) throws -> VitalsJobStore {
        try VitalsJobStore(
            url: url, vitals: vitals, storeId: storeId, token: token, timeoutSeconds: timeoutSeconds,
            network: network, mldsaPublicKey: key, requirePostQuantum: requirePostQuantum)
    }

    public func count(credential: String, arguments: String, livePass: String?, sessionProof: String?, now: String?)
        -> String
    {
        do {
            let made = try Job.ask(
                "job.countRequest",
                [
                    Json.Member("credential", try JsonReader.read(credential)),
                    Json.Member("arguments", try JsonReader.read(arguments.isEmpty ? "{}" : arguments)),
                    Json.Member("livePass", VitalsJobStore.objectOrNull(livePass)),
                    Json.Member("sessionProof", VitalsJobStore.proofOrNull(sessionProof)),
                ])
            guard let body = made["request"] else { return VitalsJobStore.unavailable("the core gave no request") }
            let asked = DispatchTime.now()
            let reply = try postOnceMore("/count", body)
            guard let signed = reply["answer"], signed.members != nil else {
                let said = reply["reasons"]?.strings?.first ?? "no answer"
                return VitalsJobStore.unavailable("the vitals service did not count the call: " + said)
            }
            return try verified("count", body, signed, now, asked).text
        } catch {
            return VitalsJobStore.unavailable("\(error)")
        }
    }

    public func lastLook(credential: String, now: String?) -> String {
        do {
            let made = try Job.ask(
                "job.countRequest",
                [Json.Member("credential", try JsonReader.read(credential)), Json.Member("arguments", .object([]))])
            let look = Json.object([
                Json.Member("credential", try JsonReader.read(credential)), Json.Member("nonce", made["nonce"] ?? .null),
            ])
            let asked = DispatchTime.now()
            let reply = try postOnceMore("/still-allowed", look)
            guard let signed = reply["answer"], signed.members != nil else { return "unavailable" }
            let answer = try verified("look", look, signed, now, asked)["answer"]?.string
            return answer == "allowed" || answer == "stopped" || answer == "paused" ? answer! : "unavailable"
        } catch {
            return "unavailable"
        }
    }

    /// True only when the counter says, signed for this call, that calls under
    /// its card may still run.
    public func stillAllowed(credential: String, now: String? = nil) -> Bool {
        lastLook(credential: credential, now: now) == "allowed"
    }

    /// A vitals counter needs the signed call, which a ``Guard`` given this
    /// store hands it.
    public func take(_ check: String, arguments: String, now: String?) throws -> String {
        VitalsJobStore.unavailable("a vitals counter needs the signed call: give this store to a Guard")
    }

    public func free(_ check: String) throws -> String {
        try take(check, arguments: "{}", now: nil)
    }

    /// The owner stops the job at the vitals service, with the owner's key.
    public func stop(_ stop: String?, card: String?, now: String?) throws {
        throw VouchError.Core(
            message: "stop the job at the vitals service with the owner's key: vouch revoke <card file> --vitals <url>")
    }

    /// The counts are at the vitals service.
    public func read() throws -> String {
        throw VouchError.Core(
            message: "the counts are at the vitals service; the owner reads them there: "
                + "vouch job approve <n> --vitals <url> --card <card file>")
    }

    /// Send a signed report of tries (`job.reportBuild`) to the vitals service:
    /// `{counted, pause?}`, how many of its tries were new real ones, and the
    /// pause id when they paused the agent. A guard given an `identity` sends
    /// these itself.
    /// - Throws: when the vitals service refused it, could not be reached, or
    ///   sent no signed answer to it.
    public func report(_ report: String, card: String) throws -> String {
        let body = Json.object([
            Json.Member("report", try JsonReader.read(report)), Json.Member("card", try JsonReader.read(card)),
        ])
        let reply = try postOnceMore("/report", body)
        guard let signed = reply["answer"], signed.members != nil else {
            throw VouchError.Core(message: "the vitals service said " + (reply["reasons"]?.strings?.first ?? "refused"))
        }
        let read = try verified("report", body, signed, nil, DispatchTime.now())
        guard read["answer"]?.string == "read" else {
            throw VouchError.Core(message: "the vitals service did not say it read the report")
        }
        var answer = [Json.Member("counted", read["counted"] ?? .null)]
        if let pause = read["pause"]?.string { answer.append(Json.Member("pause", .string(pause))) }
        return Json.object(answer).text
    }

    /// The owner approves a request at the vitals service.
    public func approve(_ n: Int, approval: String, card: String, now: String?) throws {
        throw VouchError.Core(
            message: "approve the request at the vitals service: vouch job approve <n> --vitals <url> --card <card file>")
    }

    private static func unavailable(_ why: String) -> String {
        Json.object([Json.Member("answer", .string("unavailable")), Json.Member("why", .string(why))]).text
    }

    private static func objectOrNull(_ text: String?) -> Json {
        guard let text = text, !text.isEmpty, let read = try? JsonReader.read(text), read.members != nil else {
            return .null
        }
        return read
    }

    /// A session proof as it goes in a request: one proof, or the list of two.
    private static func proofOrNull(_ text: String?) -> Json {
        guard let text = text, !text.isEmpty, let read = try? JsonReader.read(text),
            read.members != nil || read.isList
        else { return .null }
        return read
    }

    /// The most seconds of waiting an answer's check counts (the core's
    /// MOST_WAITED_SECONDS): two tries at the longest wait, 30 seconds.
    private static let mostWaitedSeconds: UInt64 = 120

    /// The vitals service's answer of `kind` to the very body sent, from this
    /// store, fresh. Throws for anything else. With no `now`, the time is the
    /// time now. `asked` is when the body was sent: an answer that came
    /// slowly, but within this store's wait, is checked as fresh when it
    /// came, `now` plus the seconds waited.
    private func verified(
        _ kind: String, _ sent: Json, _ signed: Json, _ now: String?, _ asked: DispatchTime
    ) throws -> Json {
        var waited: UInt64 = 0
        if now != nil {
            let nanos = DispatchTime.now().uptimeNanoseconds &- asked.uptimeNanoseconds
            waited = min(VitalsJobStore.mostWaitedSeconds, (nanos + 999_999_999) / 1_000_000_000)
        }
        if requirePostQuantum && mldsaKey == nil {
            throw VouchError.Core(
                message: "mldsa_key_missing: the ML-DSA key of the vitals service \(vitals) is not known, so the "
                    + "second signature of its answer cannot be checked. Give the one `vouch vitals` prints when it "
                    + "starts: VitalsJobStore(..., mldsaPublicKey: \"u...\"). For a service on an older version, "
                    + "give requirePostQuantum: false")
        }
        let said = try Job.ask(
            "job.countVerify",
            [
                Json.Member("answer", signed), Json.Member("vitals", .string(vitals)), Json.Member("kind", .string(kind)),
                Json.Member("request", sent), Json.Member("store", .string(storeId)),
                Json.Member("now", .string(now ?? Guard.protocolTime(Date()))),
                Json.Member("waited", .number(String(waited))), Json.Member("mldsaPublicKey", .text(mldsaKey)),
                Json.Member("requirePostQuantum", .bool(requirePostQuantum)),
            ])["said"]
        guard let said = said, said.members != nil else { throw VouchError.Core(message: "the core gave no answer") }
        return said
    }

    private func request(_ path: String, _ body: Json) throws -> Json {
        try coreRule([
            Json.Member("fn", .string("vitalsRequest")), Json.Member("url", .string(url)),
            Json.Member("path", .string(path)), Json.Member("body", body), Json.Member("token", .text(token)),
        ])
    }

    /// Nothing came back in time: only such a request is sent once more.
    private struct NoReply: Error, CustomStringConvertible {
        let description: String
    }

    private func postOnceMore(_ path: String, _ body: Json) throws -> Json {
        do {
            return try post(path, body)
        } catch is NoReply {
            return try post(path, body)
        }
    }

    func post(_ path: String, _ body: Json) throws -> Json {
        let at = try request(path, body)
        if let why = at["refusal"]?.string { throw VouchError.Core(message: why) }
        guard let host = at["host"]?.string, case .number(let port)? = at["port"], let portNumber = Int(port),
            let bytes = at["bytesB64"]?.string.flatMap({ Data(base64Encoded: $0) })
        else { throw VouchError.Core(message: "the core gave an answer that cannot be read") }
        var secure = false
        if case .bool(let tls)? = at["tls"] { secure = tls }
        let text: String
        do {
            let deadline = Date(timeIntervalSinceNow: timeoutSeconds)
            let found = try at["addresses"]?.strings ?? network.resolve(host)
            text = try network.exchange(found, portNumber, host, secure: secure, request: bytes, kind: "vitals",
                                        deadline: deadline)
        } catch let error as SafeFetchError where error.status != 0 {
            throw VouchError.Core(message: error.message)  // an answer this client does not read, such as a redirect
        } catch {
            throw NoReply(description: "the vitals service could not be reached: \(error)")
        }
        let reply = try JsonReader.read(text)
        guard reply.members != nil else { throw VouchError.Core(message: "the vitals service's answer is not a JSON object") }
        return reply
    }
}
