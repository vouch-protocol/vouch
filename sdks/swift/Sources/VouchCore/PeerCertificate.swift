import Foundation
#if canImport(Security)
import Security
#endif

/// One question the certificate check of ``PeerCertificate`` asks: did this key sign
/// these bytes?
public struct SignatureCheck: Sendable {
    /// `"ecdsa-sha256"`, `"ecdsa-sha384"`, `"rsa-sha256"`,
    /// `"rsa-sha384"`, `"rsa-sha512"`, `"rsa-pss-sha256"`, `"rsa-pss-sha384"` or
    /// `"rsa-pss-sha512"`. No other algorithm is ever asked about.
    public let algorithm: String
    /// The signer's key, a DER SubjectPublicKeyInfo.
    public let publicKey: Data
    /// What was signed.
    public let message: Data
    /// The signature as the certificate holds it (ECDSA in DER).
    public let signature: Data
}

/// Why a certificate names no workload. `reason` is a fixed code, the same in every
/// SDK: `"svid_unavailable"`, `"svid_malformed"`, `"svid_expired"`,
/// `"svid_not_yet_valid"`, `"svid_untrusted"` or `"trust_domain_not_accepted"`.
public struct PeerCertificateError: Error, Equatable, Sendable {
    public let reason: String
    /// More in plain words, when there is more to say: an algorithm or a key that is
    /// not accepted.
    public let detail: String?

    init(reason: String, detail: String? = nil) {
        self.reason = reason
        self.detail = detail
    }
}

/// Reads the caller's SPIFFE ID from the client certificate of its TLS connection,
/// with the same rules as the Python SDK: exactly one URI subject alternative name,
/// a SPIFFE ID with a path; no CA; inside its validity window; and a chain to an
/// authority of the trust domain its own ID names.
///
/// Accepted: ECDSA P-256 or P-384 with SHA-256 or SHA-384, and RSA of 2048 to 16384
/// bits with SHA-256, SHA-384 or SHA-512, and ML-DSA-44, -65 and -87 (checked in the
/// core). Anything else is refused by name.
///
/// The certificate comes from your TLS layer, which checked that the client holds its
/// key, never from a header. Give it to a guard as
/// `Guard(policy, peerCertificate: reader)` and set ``Call/peerCertificate`` on each call.
public final class PeerCertificate: @unchecked Sendable {
    public typealias Verify = @Sendable (SignatureCheck) -> Bool

    private let bundles: Json
    /// nil: the core checks the signatures.
    private let verify: Verify?
    private let core = GuardCore()
    private let lock = NSLock()
    private var kept: [String: [String]] = [:]
    /// The reasons already said on standard error (read under `lock`).
    private(set) var told: Set<String> = []

    /// - Parameters:
    ///   - bundles: for each trust domain you accept, the PEM text of its certificate
    ///     authorities.
    ///   - verify: checks a signature with your own library. Leave it out: the
    ///     Security framework checks them on Apple platforms, and the core elsewhere.
    /// - Throws: when a bundle cannot be used.
    public init(bundles: [String: String], verify: Verify? = nil) throws {
        self.bundles = .object(bundles.sorted { $0.key < $1.key }.map { Json.Member($0.key, .string($0.value)) })
        #if canImport(Security)
        self.verify = verify ?? PeerCertificate.verifyOnThisPlatform
        #else
        self.verify = verify
        #endif
        _ = try core.askGuard([Json.Member("fn", .string("peerId")), Json.Member("bundles", self.bundles)])
    }

    /// The SPIFFE ID. `chain` is what the client showed, in DER
    /// (`SecCertificateCopyData`), leaf first.
    /// - Throws: ``PeerCertificateError`` when the certificate names no workload.
    public func read(_ chain: [Data], at: Date = Date()) throws -> String {
        let millis = (at.timeIntervalSince1970 * 1000).rounded(.down)
        guard millis.isFinite, abs(millis) < 9e15 else { throw PeerCertificateError(reason: "svid_unavailable") }
        var answers: [Json] = []
        // One look at what was kept, for the whole read: every round asks the
        // same questions in the same order. The core reads the leaf's domain only.
        let kept = keptCertificates()
        // The search asks at most 64 signatures, twice over.
        for _ in 0...128 {
            let answer = try core.askGuard([
                Json.Member("fn", .string("peerId")), Json.Member("bundles", bundles),
                Json.Member("chain", .array(chain.map { .string($0.base64EncodedString()) })),
                Json.Member("nowMs", .number(String(Int64(millis)))),
                Json.Member("kept", kept),
                Json.Member("answers", .array(answers)),
                Json.Member("builtIn", .bool(verify == nil)),
            ])
            if answer["next"]?.string == "verify" {
                // Each answer names the question it answers.
                answers.append(.object([
                    Json.Member("question", answer["question"] ?? .null),
                    Json.Member("yes", .bool(ask(answer))),
                ]))
                continue
            }
            guard let id = answer["spiffeId"]?.string else {
                throw PeerCertificateError(
                    reason: answer["reason"]?.string ?? "svid_untrusted", detail: answer["detail"]?.string)
            }
            keep(id, answer["kept"]?.strings ?? [])
            return id
        }
        throw PeerCertificateError(reason: "svid_untrusted")
    }

    /// ``read(_:at:)``, but nil on any refusal, said once on standard error for each
    /// reason. Only the first one of a reason says its detail too: a detail can quote
    /// what the client sent, so it is never what counts as the same thing.
    public func readOrNil(_ chain: [Data], at: Date = Date()) -> String? {
        let reason: String
        let why: String
        do {
            return try read(chain, at: at)
        } catch let refused as PeerCertificateError {
            reason = refused.reason
            why = refused.detail.map { "\(refused.reason): \($0)" } ?? refused.reason
        } catch {
            reason = "svid_malformed"
            why = reason
        }
        lock.lock()
        let news = told.insert(reason).inserted
        lock.unlock()
        if news {
            Guard.toStandardError(
                "warning", "Vouch Protocol: a call's client certificate names no workload this server accepts (\(why))")
        }
        return nil
    }

    private func ask(_ question: Json) -> Bool {
        func bytes(_ name: String) -> Data? { question[name]?.string.flatMap { Data(base64Encoded: $0) } }
        guard let algorithm = question["algorithm"]?.string, let publicKey = bytes("publicKey"),
            let message = bytes("message"), let signature = bytes("signature")
        else { return false }
        return verify?(SignatureCheck(algorithm: algorithm, publicKey: publicKey, message: message, signature: signature)) == true
    }

    private func keptCertificates() -> Json {
        lock.lock()
        defer { lock.unlock() }
        return .object(kept.keys.sorted().map { Json.Member($0, .array(kept[$0]!.map(Json.string))) })
    }

    // Remember the certificates that signed a leaf: a resumed TLS session shows the leaf alone.
    // Each is checked again whenever it is used.
    private func keep(_ id: String, _ between: [String]) {
        let parts = id.split(separator: "/")
        guard parts.count > 1 else { return }
        let domain = String(parts[1])
        lock.lock()
        defer { lock.unlock() }
        var list = kept[domain] ?? []
        for certificate in between where !list.contains(certificate) { list.append(certificate) }
        kept[domain] = Array(list.suffix(32))
    }

    #if canImport(Security)
    private static let verifyOnThisPlatform: Verify = { check in
        let ec = check.algorithm.hasPrefix("ecdsa-")
        let algorithm: SecKeyAlgorithm
        switch check.algorithm {
        case "ecdsa-sha256": algorithm = .ecdsaSignatureMessageX962SHA256
        case "ecdsa-sha384": algorithm = .ecdsaSignatureMessageX962SHA384
        case "ecdsa-sha512": algorithm = .ecdsaSignatureMessageX962SHA512
        case "rsa-sha256": algorithm = .rsaSignatureMessagePKCS1v15SHA256
        case "rsa-sha384": algorithm = .rsaSignatureMessagePKCS1v15SHA384
        case "rsa-sha512": algorithm = .rsaSignatureMessagePKCS1v15SHA512
        case "rsa-pss-sha256": algorithm = .rsaSignatureMessagePSSSHA256
        case "rsa-pss-sha384": algorithm = .rsaSignatureMessagePSSSHA384
        case "rsa-pss-sha512": algorithm = .rsaSignatureMessagePSSSHA512
        default: return false
        }
        guard let raw = keyBits(check.publicKey) else { return false }
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: ec ? kSecAttrKeyTypeECSECPrimeRandom : kSecAttrKeyTypeRSA,
            kSecAttrKeyClass: kSecAttrKeyClassPublic,
        ]
        guard let key = SecKeyCreateWithData(raw as CFData, attributes as CFDictionary, nil) else { return false }
        return SecKeyVerifySignature(key, algorithm, check.message as CFData, check.signature as CFData, nil)
    }

    /// The BIT STRING of a SubjectPublicKeyInfo: the form the Security framework takes a key in.
    private static func keyBits(_ info: Data) -> Data? {
        let bytes = [UInt8](info)
        var at = 0
        // Steps over one tag and length, and gives the length of what follows.
        func open(_ tag: UInt8) -> Int? {
            guard at + 1 < bytes.count, bytes[at] == tag else { return nil }
            var length = Int(bytes[at + 1])
            at += 2
            if length & 0x80 != 0 {
                let count = length & 0x7f
                guard count > 0, count <= 3, at + count <= bytes.count else { return nil }
                length = bytes[at..<at + count].reduce(0) { $0 << 8 | Int($1) }
                at += count
            }
            return at + length <= bytes.count ? length : nil
        }
        guard open(0x30) != nil, let algorithm = open(0x30) else { return nil }
        at += algorithm
        guard let length = open(0x03), length > 1, bytes[at] == 0 else { return nil }
        return Data(bytes[at + 1..<at + length])
    }
    #endif
}
