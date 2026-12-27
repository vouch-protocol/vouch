import Foundation

/// Making a new did:webvh identity: its DID and the first entry of its log,
/// signed with an Ed25519 key (DIF did:webvh v1.0, "Create (Register)").
///
/// Host the log at the `url` it gives. The same key, domain, path and time
/// always give the same DID and the same log. To check a log you fetched, use
/// ``Vouch/verifyDidWebvhLog(_:)``. Updates and key rotation are left to the DIF
/// did:webvh tools.
public enum DidWebvh {
    /// A new did:webvh DID, its log, and where to host the log.
    public struct Created: Equatable {
        /// The new DID.
        public let did: String
        /// The `did.jsonl` text: one entry and a newline.
        public let log: String
        /// The HTTPS URL to host the log at.
        public let url: String
    }

    /// A refusal: the domain or the path breaks a did:webvh rule.
    public struct Refused: Error, Equatable {
        /// `invalidDid` or `unsupported`.
        public let code: String
        /// The rule that failed.
        public let text: String
    }

    /// Create a did:webvh DID for the Ed25519 key of `seed` (32 bytes).
    ///
    /// `domain` is `example.com`, or `example.com:8443` with a port. `path` is
    /// the path segments (`["dids", "issuer"]`); with none the log goes under
    /// `/.well-known/`. `now` is the entry's time, cut to whole seconds.
    ///
    /// Throws ``Refused`` when the domain or path breaks a did:webvh rule, and a
    /// core error when the seed is not 32 bytes.
    public static func createLog(
        seed: Data, domain: String, path: [String] = [], now: Date = Date()
    ) throws -> Created {
        let request: [String: Any] = [
            "seed": seed.base64EncodedString(), "domain": domain, "path": path, "now": AgentIdentity.iso(now),
        ]
        let answer = try VouchCore.createDidWebvhLog(requestJson: try AgentIdentity.jsonText(request))
        guard let object = try JSONSerialization.jsonObject(with: Data(answer.utf8)) as? [String: Any] else {
            throw VouchError.Core(message: "the core gave no answer")
        }
        if let error = object["error"] as? [String: Any] {
            throw Refused(code: error["code"] as? String ?? "invalidDid", text: error["text"] as? String ?? "")
        }
        guard let did = object["did"] as? String, let log = object["log"] as? String,
              let url = object["url"] as? String
        else { throw VouchError.Core(message: "the core gave no log") }
        return Created(did: did, log: log, url: url)
    }

    /// Create a did:webvh DID for the key of `identity` (its own DID is not
    /// used). An identity whose key is held elsewhere cannot.
    public static func createLog(
        identity: AgentIdentity, domain: String, path: [String] = [], now: Date = Date()
    ) throws -> Created {
        try createLog(seed: identity.seedData, domain: domain, path: path, now: now)
    }
}
