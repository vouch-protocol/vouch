import Foundation

/// Who you trust to start a chain of grants: one DID, a list of DIDs, or a map
/// from each DID to its Ed25519 public key. It reads all three as literals, so
/// `trustedRoot: "did:web:yourcompany.com"`, `trustedRoot: ["did:web:a.example"]`
/// and `trustedRoot: [root.did: root.publicKey]` work as written. For a value
/// you already hold, use `TrustedRoot(did)`, `TrustedRoot(dids)` or
/// `TrustedRoot(keysByDid)`. An empty list trusts nobody.
public struct TrustedRoot: Equatable {
    /// The root DIDs, when they came without keys.
    let dids: [String]
    /// The root DIDs with their keys, or nil when they came without keys.
    let keys: [String: Data]?

    /// One root DID.
    public init(_ did: String) {
        dids = [did]
        keys = nil
    }

    /// A list of root DIDs. An empty list trusts nobody.
    public init(_ dids: [String]) {
        self.dids = dids
        keys = nil
    }

    /// A map from each root DID to its Ed25519 public key. An empty map trusts nobody.
    public init(_ keysByDid: [String: Data]) {
        dids = []
        keys = keysByDid
    }
}

extension TrustedRoot: ExpressibleByStringLiteral, ExpressibleByStringInterpolation {
    public init(stringLiteral value: String) {
        self.init(value)
    }
}

extension TrustedRoot: ExpressibleByArrayLiteral {
    public init(arrayLiteral elements: String...) {
        self.init(elements)
    }
}

extension TrustedRoot: ExpressibleByDictionaryLiteral {
    public init(dictionaryLiteral elements: (String, Data)...) {
        // A DID written twice keeps its last key.
        self.init(Dictionary(elements, uniquingKeysWith: { _, last in last }))
    }
}

/// The error the core throws for any refusal. `VouchError` is the name the C++
/// SDK uses too. `CoreError` is the earlier name for the same type, so
/// `catch let error as CoreError` keeps working.
public typealias VouchError = CoreError
