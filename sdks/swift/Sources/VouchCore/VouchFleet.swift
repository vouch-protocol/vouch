import Foundation

/// Cross-device identity by per-device keys and delegation (the OSS path).
///
/// The private key never travels. Each device mints its OWN key locally (see
/// ``VouchAgent/create(domain:defaultExpirySeconds:)``), and the user's root
/// identity delegates scoped, time-bound, revocable authority to that
/// device's DID via ``enrollDevice(root:deviceDid:action:target:resource:validSeconds:)``.
/// A device signs its own actions with its own key, chained under the root
/// grant, and ``verifyDelegatedChain(_:trustedRoots:revoked:clockSkewSeconds:requireAction:requireTarget:requireResource:)``
/// checks the whole chain. Losing a device means revoking one delegation,
/// not rotating the whole identity, and no key is ever copied between
/// devices.
///
/// Mirrors `vouch.fleet` (Python), `fleet.ts` (TypeScript), and
/// `go-sidecar/signer/fleet.go` (Go).
public enum VouchFleet {
    @usableFromInline static let defaultValidSeconds: Int64 = 86400
    @usableFromInline static let defaultClockSkewSeconds: Int64 = 30

    /// Issues a delegation grant from the root agent to a device's DID. The
    /// returned grant authorizes deviceDid to act within the given scope; the
    /// device, holding its own key, signs its actions with this grant as the
    /// parent of its own credential, chaining back to the root. The root
    /// never sees or holds the device's key.
    public static func enrollDevice(
        root: VouchAgent, deviceDid: String, action: String, target: String, resource: String,
        validSeconds: Int64 = defaultValidSeconds
    ) throws -> String {
        let now = Date()
        let validFrom = VouchAgent.iso(now)
        let validUntil = VouchAgent.iso(now.addingTimeInterval(TimeInterval(validSeconds)))
        let credentialId = "urn:uuid:\(UUID().uuidString.lowercased())"
        let unsigned = try VouchCredentials.build(
            issuerDid: root.did, action: action, target: target, resource: resource,
            delegatee: deviceDid, validFrom: validFrom, validUntil: validUntil, credentialId: credentialId
        )
        return try Vouch.sign(unsigned, seed: root.seedData, verificationMethod: VouchAgent.signerMethod(root.did), created: validFrom)
    }

    /// Reports whether an identifier (a device DID or a credential id) has been revoked.
    public typealias RevocationCheck = (String) -> Bool

    /// The outcome of verifying a delegated device chain.
    public struct ChainResult {
        public let ok: Bool
        public let reason: String?
        public let leaf: VouchCredentials.Credential?
        public let rootDid: String?
        /// One fixed word for the refusal, such as `scope_exceeds_parent`,
        /// spelled the same in every language. Nil when the chain was accepted,
        /// or when the refusal has none. It can say more than `reason` does, so
        /// it is for your own code and your log. Read `ok` to decide.
        public let code: String?

        fileprivate static func fail(
            _ reason: String, leaf: VouchCredentials.Credential? = nil, code: String? = nil
        ) -> ChainResult {
            ChainResult(ok: false, reason: reason, leaf: leaf, rootDid: nil, code: code)
        }
        fileprivate static func success(leaf: VouchCredentials.Credential, rootDid: String) -> ChainResult {
            ChainResult(ok: true, reason: nil, leaf: leaf, rootDid: rootDid, code: nil)
        }
    }

    /// Verifies a delegation chain from a trusted root down to a leaf action.
    /// credentials is ordered root-first: [rootGrant, ...intermediateGrants,
    /// leafAction]. The check is the Rust core's, the same as the reference
    /// `vouch.fleet.verify_delegated_chain`, with its refusal texts: every
    /// credential is a JSON object; every credential is bound to the
    /// credential before it (by its `parentGrantDigest`, or by the last link
    /// of the `delegationChain` it embeds); every credential verifies (proof, window, and any embedded delegation
    /// chain, which must start at one of trustedRoots), and its status when it
    /// carries one; each step is authorized by the step before it (the child's
    /// issuer is the parent's delegatee); no step is broader than the effective
    /// capability above it on action, target, resource, rate or policy
    /// (omitted dimensions are inherited); validity windows nest; and the leaf
    /// meets requireAction / requireTarget / requireResource exactly.
    /// trustedRoots maps an accepted root issuer DID to its public key; the
    /// first credential's issuer MUST appear there, and its keys resolve later
    /// issuers before a did:key is decoded. revoked is asked about every
    /// issuer, credential id and delegatee in the chain. A credential (or an
    /// embedded grant) that carries `credentialStatus` is checked against
    /// statusListsJson (statusListCredential URL to the list fetched from it);
    /// with no lists it is refused, as the reference refuses it offline, and
    /// checkStatus false skips the status check. Replay protection is the
    /// caller's: mark the returned leaf in your replay store.
    public static func verifyDelegatedChain(
        _ credentials: [String],
        trustedRoots: [String: Data],
        revoked: RevocationCheck? = nil,
        clockSkewSeconds: Int64 = defaultClockSkewSeconds,
        requireAction: String? = nil,
        requireTarget: String? = nil,
        requireResource: String? = nil,
        checkStatus: Bool = true,
        statusListsJson: String? = nil
    ) -> ChainResult {
        // The core takes revoked identifiers as a list: ask the callback about
        // every identifier the check looks at.
        let revokedIds = revoked.map { isRevoked in
            VouchCore.fleetRevocationCandidates(credentials: credentials).filter(isRevoked)
        } ?? []
        let options = FleetOptions(
            nowIso: VouchAgent.iso(Date()),
            clockSkewSeconds: clockSkewSeconds,
            revoked: revokedIds,
            requireAction: requireAction,
            requireTarget: requireTarget,
            requireResource: requireResource,
            checkStatus: checkStatus,
            statusListsJson: statusListsJson
        )
        let result: FleetResult
        do {
            result = try VouchCore.verifyDelegatedChain(
                credentials: credentials, trustedRoots: trustedRoots, options: options)
        } catch {
            return .fail("\(error)")
        }
        let leaf = result.leafJson == nil ? nil : credentials.last.map { VouchCredentials.Credential($0) }
        if result.ok, let leaf = leaf {
            return .success(leaf: leaf, rootDid: result.rootDid ?? "")
        }
        return .fail(result.reason ?? "", leaf: leaf, code: result.code)
    }

    /// `verifyDelegatedChain` with `trustedRoot`, the name every Vouch Protocol
    /// SDK shares for who may issue the first credential. A map from DID to
    /// key is used exactly as `trustedRoots:` is, and gives the same answer.
    /// One did:key DID, or a list of them, also works, because a did:key
    /// carries its own key. Any other DID given without its key, or a did:key
    /// whose key does not read back, is refused, because a fleet root is always
    /// a key you hold: give its key in the map. An empty
    /// list trusts nobody, so nothing passes. Each credential is checked with
    /// one signature (Ed25519).
    public static func verifyDelegatedChain(
        _ credentials: [String],
        trustedRoot: TrustedRoot,
        revoked: RevocationCheck? = nil,
        clockSkewSeconds: Int64 = defaultClockSkewSeconds,
        requireAction: String? = nil,
        requireTarget: String? = nil,
        requireResource: String? = nil,
        checkStatus: Bool = true,
        statusListsJson: String? = nil
    ) -> ChainResult {
        var keys = trustedRoot.keys ?? [:]
        if trustedRoot.keys == nil {
            // A did:key carries its own key. Nothing is fetched for any other DID.
            for did in trustedRoot.dids {
                guard let key = VouchAgent.publicKeyForIssuer(did) else {
                    return .fail(trustedRootNeedsKey)
                }
                keys[did] = key
            }
        }
        return verifyDelegatedChain(
            credentials, trustedRoots: keys, revoked: revoked, clockSkewSeconds: clockSkewSeconds,
            requireAction: requireAction, requireTarget: requireTarget, requireResource: requireResource,
            checkStatus: checkStatus, statusListsJson: statusListsJson)
    }

    static let trustedRootNeedsKey =
        "a trusted root given without its key must be an Ed25519 did:key: give its key too, a fleet root is always a key you hold"

    /// A small in-memory record of a root's enrolled and revoked devices.
    /// Pass ``isRevoked(_:)`` straight to ``verifyDelegatedChain``, or back
    /// this with your own store (a database, a BitstringStatusList) by
    /// implementing ``RevocationCheck`` yourself; this is only the simplest
    /// default.
    public final class DeviceRegistry {
        private var enrolled: Set<String> = []
        private var revoked: Set<String> = []

        public init() {}

        /// Records a device as enrolled (the grant is not retained).
        public func enroll(_ deviceDid: String, grant: String) {
            enrolled.insert(deviceDid)
            revoked.remove(deviceDid)
        }

        /// Revokes a device. Chains issued by or delegated to it stop verifying.
        public func revoke(_ deviceDid: String) {
            revoked.insert(deviceDid)
        }

        public func isRevoked(_ identifier: String) -> Bool {
            revoked.contains(identifier)
        }

        /// Enrolled devices that have not been revoked.
        public func activeDevices() -> [String] {
            enrolled.filter { !revoked.contains($0) }.sorted()
        }
    }
}
