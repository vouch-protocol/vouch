import Foundation

/// A live authority co-sign: an authority's quorum signs its current state at
/// the moment of one action, for the `critical` tier.
///
/// Making one: ``build(authority:epoch:status:nonce:created:sign:)`` hands your
/// `sign` function the bytes to sign. Wire a FROST group's signer there, so the
/// quorum must be reachable and willing right now. Its aggregate is a plain
/// Ed25519 signature, so the verifier needs no FROST code.
///
/// Checking one: ``verify(_:groupPublicKey:expectedNonce:maxAgeSeconds:now:)``
/// checks the nonce you challenged with (so an old co-sign cannot be used
/// again), the age, the signature under the group key and an active status.
/// Feed `ok` to Authority Freshness as `liveCosignOk`.
public enum LiveCosign {
    /// The type a live co-sign carries.
    public static let type = "AuthorityStateCosign"
    /// How old a co-sign may be when nothing is said, in seconds.
    public static let defaultMaxAgeSeconds: Int64 = 30

    /// What ``verify(_:groupPublicKey:expectedNonce:maxAgeSeconds:now:)`` found.
    public struct Result: Equatable {
        /// The co-sign is fresh, signed by the group key, and its status active.
        public let ok: Bool
        /// "live co-sign fresh and valid", or why not, such as
        /// `cosign_nonce_mismatch` or `cosign_signature_invalid`.
        public let reason: String
        /// The epoch the co-sign states, once its signature verified.
        public let authorityEpoch: Int64?
        /// The status the co-sign states, once its signature verified.
        public let status: String?
    }

    private static func rules(_ request: [String: Any]) throws -> [String: Any] {
        try rulesText(try AgentIdentity.jsonText(request))
    }

    private static func rulesText(_ text: String) throws -> [String: Any] {
        let answer = try VouchCore.authorityStateRules(requestJson: text)
        guard let object = try JSONSerialization.jsonObject(with: Data(answer.utf8)) as? [String: Any] else {
            throw VouchError.Core(message: "the core gave no answer")
        }
        return object
    }

    /// Make a live co-sign. `sign` gets the bytes to sign and returns a 64-byte
    /// Ed25519 signature. `nonce` binds the co-sign to one action: the verifier
    /// gives the nonce it challenged with. Left out, a fresh one is made.
    /// `created` is written in whole seconds. Returns the co-sign as JSON text.
    ///
    /// Throws when the status is not one of the five, the epoch is not a whole
    /// number from 0 to 2^53 - 1, `sign` throws, or it gives no 64-byte signature.
    public static func build(
        authority: String, epoch: Int64, status: String = "active", nonce: String? = nil,
        created: Date = Date(), sign: (Data) throws -> Data
    ) throws -> String {
        var request: [String: Any] = [
            "fn": "liveCosignPrepare", "authority": authority, "authorityEpoch": epoch,
            "status": status, "created": AgentIdentity.iso(created),
        ]
        if let nonce = nonce { request["nonce"] = nonce }
        let prepared = try rules(request)
        guard let cosign = prepared["cosign"],
              let input = (prepared["signingInput"] as? String).flatMap({ Data(base64Encoded: $0) })
        else { throw VouchError.Core(message: "the core gave nothing to sign") }
        let signature: Data
        do {
            signature = try sign(input)
        } catch {
            throw VouchError.Core(message: "the signing function did not sign")
        }
        let attached = try rules([
            "fn": "liveCosignAttach", "cosign": cosign, "signature": signature.base64EncodedString(),
        ])
        guard let made = attached["cosign"] else { throw VouchError.Core(message: "nothing was signed") }
        return try AgentIdentity.jsonText(made)
    }

    /// Check a live co-sign (JSON text) against the group's 32-byte Ed25519
    /// public key. Anything malformed is a no, never an error.
    public static func verify(
        _ cosignJson: String, groupPublicKey: Data, expectedNonce: String,
        maxAgeSeconds: Int64 = defaultMaxAgeSeconds, now: Date = Date()
    ) -> Result {
        let malformed = Result(ok: false, reason: "cosign_malformed", authorityEpoch: nil, status: nil)
        // The co-sign goes to the core as the caller's own text, so the core
        // reads it strictly: a member named twice, or an epoch written 7.0,
        // is a no there. Reading it here first, strictly, checks it is one
        // JSON value, so nothing after it can join the request.
        guard !cosignJson.unicodeScalars.contains("\u{0}"),
            (try? VouchCore.checkJsonNoDuplicates(text: cosignJson)) != nil,
            let rest = try? AgentIdentity.jsonText([
                "fn": "verifyLiveCosign",
                "groupPublicKey": groupPublicKey.base64EncodedString(),
                "expectedNonce": expectedNonce, "maxAgeSeconds": maxAgeSeconds, "now": micro(now),
            ])
        else { return malformed }
        guard let answer = try? rulesText("\(rest.dropLast()),\"cosign\":\(cosignJson)}")
        else { return malformed }
        return Result(
            ok: (answer["ok"] as? Bool) == true,
            reason: answer["reason"] as? String ?? "cosign_malformed",
            authorityEpoch: (answer["authorityEpoch"] as? NSNumber)?.int64Value,
            status: answer["status"] as? String)
    }

    // A time with its microseconds: 2026-08-02T10:00:05.000000Z.
    static func micro(_ date: Date) -> String {
        let micros = Int64((date.timeIntervalSince1970 * 1_000_000).rounded(.down))
        let seconds = Int64((Double(micros) / 1_000_000).rounded(.down))
        let fraction = micros - seconds * 1_000_000
        let whole = AgentIdentity.iso(Date(timeIntervalSince1970: TimeInterval(seconds)))
        return String(whole.dropLast()) + "." + String(format: "%06lld", fraction) + "Z"
    }
}
