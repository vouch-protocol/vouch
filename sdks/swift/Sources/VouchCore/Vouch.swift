import Foundation

/// Idiomatic entry point for the Vouch Protocol core on Apple platforms.
///
/// The `VouchCore` module also exports the lower-level UniFFI functions directly
/// (`canonicalize(json:)`, `generateEd25519()`, ...). This `Vouch` namespace
/// gathers them behind a discoverable surface and adds small conveniences. Every
/// call delegates to the canonical Rust core, so output is byte-identical to the
/// TypeScript, Python, Go, JVM, and .NET SDKs.
public enum Vouch {
    /// Library version of the underlying core.
    public static func version() -> String { VouchCore.version() }

    /// Help for a refusal reason (and its detail): one or two plain sentences on
    /// what to do next, or nil when the core has none. Fixed text from the core's
    /// table. It never repeats what the caller sent.
    public static func help(forReason reason: String, detail: String? = nil) -> String? {
        VouchCore.helpFor(reason: reason, detail: detail)
    }

    /// The fixed code for a refusal reason (and its detail), such as
    /// `scope_exceeds_parent` or `nonce_replay`: one word, spelled the same in
    /// every language, or nil when the refusal has none. Use it to show, log or
    /// test a refusal. The check itself decides whether a call may run.
    public static func code(forReason reason: String, detail: String? = nil) -> String? {
        VouchCore.codeFor(reason: reason, detail: detail)
    }

    // MARK: JCS

    /// RFC 8785 canonicalization of a JSON string.
    public static func canonicalize(_ json: String) throws -> String {
        try VouchCore.canonicalize(json: json)
    }

    // MARK: Ed25519 / did:key

    public static func generateEd25519() throws -> Ed25519KeyPair {
        try VouchCore.generateEd25519()
    }
    public static func sign(seed: Data, message: Data) throws -> Data {
        try VouchCore.ed25519Sign(seed: seed, message: message)
    }
    public static func verify(publicKey: Data, message: Data, signature: Data) throws -> Bool {
        try VouchCore.ed25519Verify(publicKey: publicKey, message: message, signature: signature)
    }
    public static func didKey(fromEd25519 publicKey: Data) throws -> String {
        try VouchCore.didKeyFromEd25519(publicKey: publicKey)
    }
    public static func ed25519(fromDidKey did: String) throws -> Data {
        try VouchCore.ed25519FromDidKey(did: did)
    }

    // MARK: Data Integrity (eddsa-jcs-2022)

    /// Add one signature (Ed25519, the eddsa-jcs-2022 cryptosuite) to a
    /// finished credential, and return the credential JSON with that `proof`
    /// on it. A proof that was already there is replaced.
    public static func attachProof(
        _ credentialJson: String,
        seed: Data,
        verificationMethod: String,
        created: String
    ) throws -> String {
        try VouchCore.sign(
            credentialJson: credentialJson,
            seed: seed,
            verificationMethod: verificationMethod,
            created: created
        )
    }

    public static func verifyProof(_ credentialJson: String, publicKey: Data) throws -> Bool {
        try VouchCore.verifyProof(credentialJson: credentialJson, publicKey: publicKey)
    }

    /// Verify the proof, the validity window and the delegation chain.
    /// `clockSkewSeconds` tolerates drift (0 to 120). `trustedRoot` says who
    /// may start a chain of grants: one DID, a list of DIDs, or a map from DID
    /// to Ed25519 public key, for example
    /// `"did:web:yourcompany.com"`. With none, or an empty list, a credential
    /// that carries a chain is refused. The keys of a map are the fleet's
    /// trusted roots: they also resolve chain grants whose issuer is not a
    /// did:key, and every DID in the map is a trusted root (for grant issuers
    /// that are not trusted roots, use `verifyCredentialRequest` with
    /// `grantKeys`). `mldsaPublicKey` is the issuer's ML-DSA key and
    /// `grantMldsaKeys` the ML-DSA keys of the chain's grant issuers by DID.
    /// By default every credential and grant must carry both signatures
    /// (Ed25519 and ML-DSA); `requirePostQuantum: false` accepts an
    /// Ed25519-only one whose ML-DSA key is not given. credentialStatus is
    /// not checked here (call `checkCredentialStatus`), and replay protection
    /// is the caller's (see `replayKey`).
    public static func verify(
        _ credentialJson: String,
        publicKey: Data,
        now: String,
        clockSkewSeconds: Int64 = 30,
        trustedRoot: TrustedRoot? = nil,
        mldsaPublicKey: Data? = nil,
        grantMldsaKeys: [String: Data]? = nil,
        requirePostQuantum: Bool = true
    ) throws -> VerifyResult {
        guard let root = trustedRoot else {
            if mldsaPublicKey == nil && requirePostQuantum {
                return try VouchCore.verify(
                    credentialJson: credentialJson,
                    publicKey: publicKey,
                    nowIso: now,
                    clockSkewSeconds: clockSkewSeconds
                )
            }
            return try VouchCore.verifyWithKeys(
                credentialJson: credentialJson,
                ed25519PublicKey: publicKey,
                mldsaPublicKey: mldsaPublicKey,
                slhdsa128PublicKey: nil,
                nowIso: now,
                clockSkewSeconds: clockSkewSeconds,
                trustedRoot: [],
                requirePostQuantum: requirePostQuantum
            )
        }
        if let rootKeys = root.keys {
            return try VouchCore.verifyWithRootKeys(
                credentialJson: credentialJson,
                publicKey: publicKey,
                mldsaPublicKey: mldsaPublicKey,
                nowIso: now,
                clockSkewSeconds: clockSkewSeconds,
                rootKeys: rootKeys,
                grantMldsaKeys: grantMldsaKeys,
                requirePostQuantum: requirePostQuantum
            )
        }
        return try VouchCore.verifyWithRoots(
            credentialJson: credentialJson,
            publicKey: publicKey,
            mldsaPublicKey: mldsaPublicKey,
            nowIso: now,
            clockSkewSeconds: clockSkewSeconds,
            trustedRoot: root.dids,
            grantMldsaKeys: grantMldsaKeys,
            requirePostQuantum: requirePostQuantum
        )
    }

    /// Verify a credential with the keys you hold, with the option names every
    /// Vouch Protocol SDK shares (C++, .NET and Java write `publicKeyB64`,
    /// because they take base64 text). It checks the signatures, the dates and
    /// the chain of grants. The Ed25519 signature is always needed. Every
    /// other signature on the credential (ML-DSA, SLH-DSA) must check out
    /// too, with its key given here, and giving one of those keys makes that
    /// signature required. A post-quantum signature is required unless
    /// `requirePostQuantum` is false. `now` is the current time when left out.
    /// `trustedRoot` says who may start a chain of grants: one DID, a list of
    /// DIDs, or a map from DID to key (its keys also resolve the grants those
    /// roots signed). With none, a credential that carries a chain is refused.
    /// `mldsaKeys` gives the grant issuers' ML-DSA keys, by DID: a did:key
    /// names only its Ed25519 key. Status is not checked here (see
    /// `checkCredentialStatus`) and used credentials are not remembered (see
    /// `replayKey`).
    public static func verifyWithKeys(
        _ credentialJson: String,
        publicKey: Data,
        mldsaPublicKey: Data? = nil,
        slhdsa128PublicKey: Data? = nil,
        now: String? = nil,
        clockSkewSeconds: Int64 = 30,
        trustedRoot: TrustedRoot? = nil,
        requirePostQuantum: Bool = true,
        mldsaKeys: [String: Data] = [:]
    ) throws -> VerifyResult {
        let at = now ?? AgentIdentity.iso(Date())
        if trustedRoot?.keys != nil || !mldsaKeys.isEmpty {
            // One request carries every key: the roots and their keys, the
            // grant issuers' ML-DSA keys and the post-quantum setting.
            // Caller text goes in as one parsed JSON value.
            _ = try AgentIdentity.objectPart(credentialJson, "credential_json")
            guard let credential = try JSONSerialization.jsonObject(
                with: Data(credentialJson.utf8), options: [.fragmentsAllowed]) as? [String: Any]
            else { throw VouchError.Core(message: "credential must be a JSON object") }
            let rootKeys = trustedRoot?.keys
            var request: [String: Any] = [
                "credential": credential,
                "publicKey": publicKey.base64EncodedString(),
                "now": at,
                "clockSkewSeconds": clockSkewSeconds,
                "trustedRoot": rootKeys.map { Array($0.keys) } ?? (trustedRoot?.dids ?? []),
                "grantMldsaKeys": mldsaKeys.mapValues { $0.base64EncodedString() },
                "requirePostQuantum": requirePostQuantum,
            ]
            if let rootKeys = rootKeys {
                request["grantKeys"] = rootKeys.mapValues { $0.base64EncodedString() }
            }
            if let key = mldsaPublicKey { request["mldsaPublicKey"] = key.base64EncodedString() }
            if let key = slhdsa128PublicKey { request["slhdsa128PublicKey"] = key.base64EncodedString() }
            let text = String(decoding: try JSONSerialization.data(withJSONObject: request), as: UTF8.self)
            let answer = try verifyCredentialRequest(text)
            guard let verdict = try JSONSerialization.jsonObject(with: Data(answer.utf8)) as? [String: Any] else {
                throw VouchError.Core(message: "the core's answer is not a JSON object")
            }
            return VerifyResult(
                proofValid: verdict["proofValid"] as? Bool ?? false,
                timeValid: verdict["timeValid"] as? Bool ?? false,
                chainValid: verdict["chainValid"] as? Bool ?? false,
                chainReason: verdict["chainReason"] as? String,
                valid: verdict["valid"] as? Bool ?? false
            )
        }
        return try VouchCore.verifyWithKeys(
            credentialJson: credentialJson,
            ed25519PublicKey: publicKey,
            mldsaPublicKey: mldsaPublicKey,
            slhdsa128PublicKey: slhdsa128PublicKey,
            nowIso: at,
            clockSkewSeconds: clockSkewSeconds,
            trustedRoot: trustedRoot?.dids ?? [],
            requirePostQuantum: requirePostQuantum
        )
    }

    /// The replay key for a credential (hex of SHA-256(issuer || 0x00 ||
    /// SHA-256(proofValue))). The core keeps no state: keep a replay store
    /// keyed by this.
    public static func replayKey(issuer: String, proofValue: String) throws -> String {
        try VouchCore.replayKey(issuer: issuer, proofValue: proofValue)
    }

    /// The digest of a signed grant (a JSON object, proof included): "u" +
    /// base64url_nopad(0x12 0x20 || SHA-256(JCS(grant))). A sub-grant carries
    /// its direct parent grant's digest in
    /// `credentialSubject.parentGrantDigest`; digests compare as exact strings.
    public static func grantDigest(_ grantJson: String) throws -> String {
        try VouchCore.grantDigest(grantJson: grantJson)
    }

    /// A did:webvh DID (DIF did:webvh v1.0) split into its parts: JSON
    /// `{"scid", "host", "port", "path", "url"}`, where `url` is the HTTPS
    /// URL of the DID's log (`did.jsonl`), or `{"error": {"code", "text"}}`
    /// for a refused DID. The core never fetches: fetch the log from `url`.
    public static func parseDidWebvh(_ did: String) -> String {
        VouchCore.parseDidWebvh(did: did)
    }

    /// Verify a did:webvh log you fetched and resolve one version of it,
    /// offline. The request is JSON `{"did", "log" or "logB64", "now",
    /// "options"}` (options: at most one of `versionId`, `versionTime` and
    /// `versionNumber`, plus `seenVersionId` and `limits`). Returns JSON
    /// `{"document", "metadata", "versionNumber", "latestVersionId"}`, or
    /// `{"error": {"code", "text", "entry"}}` when the DID or the log is
    /// refused. Throws on a malformed request.
    public static func verifyDidWebvhLog(_ requestJson: String) throws -> String {
        try VouchCore.verifyDidWebvhLog(requestJson: requestJson)
    }

    /// Verify a credential whose issuer is a did:webvh DID, with the
    /// issuer's log (which you fetched): the key comes from the latest
    /// verified state, listed in its `assertionMethod`, and a state that
    /// lists an ML-DSA-44 assertion key requires the post-quantum proof. The
    /// request is JSON `{"credential", "issuerLog" or "issuerLogB64",
    /// "seenVersionId"}` plus the members of `verifyCredentialRequest`. Every
    /// log is checked against the system clock (or `logNow`), never against
    /// the credential's `now`. Returns JSON `{"proofValid", "timeValid",
    /// "chainValid", "valid", "chainReason", "issuerVersionId",
    /// "issuerLogError", "grantVersionIds", "grantLogErrors"}`.
    public static func verifyWithDidWebvhLog(_ requestJson: String) throws -> String {
        try VouchCore.verifyWithDidWebvhLog(requestJson: requestJson)
    }

    /// Verify a credential with the issuer's keys you hold, as one JSON
    /// request that keeps a delegation chain's grant keys apart from its
    /// trusted roots: `{"credential", "publicKey"` (base64 Ed25519),
    /// `"mldsaPublicKey"` (optional; giving it requires the post-quantum
    /// proof), `"now", "clockSkewSeconds", "trustedRoot",
    /// "requirePostQuantum", "grantKeys"` (DID to base64 key: resolves a
    /// grant signature, never makes a trusted root), `"grantMldsaKeys",
    /// "grantLogs" or "grantLogsB64"` (DID to a did:webvh grant issuer's
    /// `did.jsonl`, which you fetched), `"grantSeenVersionIds", "limits",
    /// "logNow"}`. Returns JSON `{"proofValid", "timeValid", "chainValid",
    /// "valid", "chainReason", "grantVersionIds", "grantLogErrors"}`.
    public static func verifyCredentialRequest(_ requestJson: String) throws -> String {
        try VouchCore.verifyCredentialRequest(requestJson: requestJson)
    }

    /// The binding rule for credentials presented one by one, root first (a
    /// fleet chain): "null" when the chain is bound, else JSON
    /// `{index, code, reason}` for the first credential that breaks it.
    /// Credential 0 is a root grant (no `parentGrantDigest`, no non-empty
    /// `delegationChain`); a later credential with a digest carries the digest
    /// of the credential before it, and one with a non-empty `delegationChain`
    /// ends it with a link whose grant is the credential before it. A text that
    /// is not a JSON object, or a binding field of the wrong shape, is
    /// `malformed_delegation`. Run it before any credential is verified.
    public static func presentedChainProblem(_ credentials: [String]) -> String {
        VouchCore.presentedChainProblem(credentials: credentials)
    }

    // MARK: Post-quantum

    /// An ML-DSA key pair. `level` is "ML-DSA-44" (the default, also when
    /// nil), "ML-DSA-65" or "ML-DSA-87".
    public static func generateMldsa(level: String? = nil) throws -> MlDsaKeyPair {
        try VouchCore.generateMldsa(level: level)
    }

    public static func verifyDual(_ credentialJson: String, ed25519PublicKey: Data, mldsaPublicKey: Data) throws -> Bool {
        try VouchCore.verifyDual(credentialJson: credentialJson, ed25519Public: ed25519PublicKey, mldsaPublic: mldsaPublicKey)
    }
    /// Verify a proof set with the issuer's keys: the Ed25519 proof and every
    /// post-quantum proof in it (ML-DSA-44, SLH-DSA-SHA2-128s) must verify.
    /// Pass nil for a post-quantum key that is not known: a proof of that
    /// suite then fails the set.
    public static func verifyProofSet(_ credentialJson: String, ed25519PublicKey: Data, mldsaPublicKey: Data?, slhdsaPublicKey: Data?) throws -> Bool {
        try VouchCore.verifyProofSet(credentialJson: credentialJson, ed25519Public: ed25519PublicKey, mldsaPublic: mldsaPublicKey, slhdsaPublic: slhdsaPublicKey)
    }

    /// Generate an SLH-DSA-SHA2-128s (FIPS 205) key pair, the signature of
    /// the slhdsa128-jcs-2024 cryptosuite: a 64-byte secret key, a 32-byte
    /// public key, and the public key's Multikey ("u" plus base64url).
    public static func generateSlhdsa128() throws -> SlhDsaKeyPair { try VouchCore.generateSlhdsa128() }

    /// Sign a message with an SLH-DSA-SHA2-128s secret key (64 bytes; it must
    /// hold its own public key). Returns the 7856-byte signature. Signing is
    /// hedged, so two signatures over one message differ.
    public static func slhdsa128Sign(secretKey: Data, message: Data) throws -> Data {
        try VouchCore.slhdsa128Sign(secret: secretKey, message: message)
    }

    /// Verify an SLH-DSA-SHA2-128s signature (7856 bytes) with a 32-byte
    /// public key. A key or a signature of another length throws.
    public static func slhdsa128Verify(publicKey: Data, message: Data, signature: Data) throws -> Bool {
        try VouchCore.slhdsa128Verify(publicKey: publicKey, message: message, signature: signature)
    }

    /// An SLH-DSA-SHA2-128s public key as a Multikey ("u" plus base64url).
    public static func encodeSlhdsa128Multikey(_ publicKey: Data) throws -> String {
        try VouchCore.encodeSlhdsa128Multikey(publicKey: publicKey)
    }

    // MARK: Revocation

    /// Apply the strict status list profile and read the bit. A verifier must
    /// call `checkCredentialStatus`, which also checks the list's signature,
    /// issuer and validity window.
    public static func verifyStatus(_ credentialStatusJson: String, statusListCredentialJson: String) throws -> Bool {
        try VouchCore.verifyStatus(
            credentialStatusJson: credentialStatusJson,
            statusListCredentialJson: statusListCredentialJson
        )
    }

    /// The full status check for a credential that carries credentialStatus.
    /// `statusListsJson` maps each list URL to the fetched list; leave the keys
    /// nil for a did:key issuer. Returns JSON {ok, reason, detail}.
    public static func checkCredentialStatus(
        _ credentialJson: String,
        statusListsJson: String,
        issuerPublicKey: Data? = nil,
        issuerMldsaPublicKey: Data? = nil,
        now: String,
        clockSkewSeconds: Int64 = 30
    ) throws -> String {
        try VouchCore.checkCredentialStatus(
            credentialJson: credentialJson,
            statusListsJson: statusListsJson,
            issuerPublicKey: issuerPublicKey,
            issuerMldsaPublicKey: issuerMldsaPublicKey,
            nowIso: now,
            clockSkewSeconds: clockSkewSeconds
        )
    }

    // MARK: Delegation

    /// Build a delegation link. `validFrom`, `validUntil`, and
    /// `parentProofValue` are optional. Returns the link as JSON.
    public static func buildDelegationLink(
        issuer: String,
        subject: String,
        intentJson: String,
        validFrom: String? = nil,
        validUntil: String? = nil,
        parentProofValue: String? = nil
    ) throws -> String {
        try VouchCore.buildDelegationLink(
            issuer: issuer,
            subject: subject,
            intentJson: intentJson,
            validFrom: validFrom,
            validUntil: validUntil,
            parentProofValue: parentProofValue
        )
    }

    /// Validate the time-bound rule over a delegation chain (a JSON array of links).
    public static func verifyChainTimeBound(
        _ chainJson: String,
        now: String,
        clockSkewSeconds: Int64 = 30
    ) throws -> Bool {
        try VouchCore.verifyChainTimeBound(
            chainJson: chainJson, nowIso: now, clockSkewSeconds: clockSkewSeconds
        )
    }

    // MARK: FROST(Ed25519) threshold signing (RFC 9591)
    //
    // The aggregated signature is a standard Ed25519 signature, verifiable
    // with verify(_:publicKey:message:signature:) like any other; no new
    // proof type. See vouch_core::threshold for the ceremony and why the full
    // private key is never reconstructed.

    public static func thresholdGenerateKey(minSigners: UInt16, maxSigners: UInt16) throws -> String {
        try VouchCore.thresholdGenerateKey(minSigners: minSigners, maxSigners: maxSigners)
    }
    public static func thresholdCommit(_ keyShareJson: String) throws -> String {
        try VouchCore.thresholdCommit(keyShareJson: keyShareJson)
    }
    public static func thresholdSignShare(
        message: Data, keyShareJson: String, noncesB64: String, commitmentsJson: String
    ) throws -> String {
        try VouchCore.thresholdSignShare(
            message: message, keyShareJson: keyShareJson, noncesB64: noncesB64, commitmentsJson: commitmentsJson
        )
    }
    public static func thresholdAggregate(
        message: Data, commitmentsJson: String, sharesJson: String, groupPublicKeyJson: String
    ) throws -> Data {
        try VouchCore.thresholdAggregate(
            message: message, commitmentsJson: commitmentsJson, sharesJson: sharesJson,
            groupPublicKeyJson: groupPublicKeyJson
        )
    }

    // MARK: Root-identity recovery by Shamir secret sharing
    //
    // Distinct from FROST above: the seed IS reconstructed here, deliberately,
    // for cold recovery of a root identity, not for hot signing. See
    // vouch_core::recovery.

    public static func recoverySplitSecret(_ secretB64: String, threshold: UInt16, shares: UInt16) throws -> String {
        try VouchCore.recoverySplitSecret(secretB64: secretB64, threshold: threshold, shares: shares)
    }
    public static func recoveryCombineShares(_ sharesJson: String) throws -> String {
        try VouchCore.recoveryCombineShares(sharesJson: sharesJson)
    }
    public static func recoverySplitIdentity(_ seedB64: String, threshold: UInt16, shares: UInt16) throws -> String {
        try VouchCore.recoverySplitIdentity(seedB64: seedB64, threshold: threshold, shares: shares)
    }
    /// Split a whole identity: `identityJson` is {"did"?, "seed", "keys"?: [{"id", "alg",
    /// "public_key", "private_key"}]}, so the DID and the ML-DSA-44 key come back too.
    public static func recoverySplitIdentityKeys(_ identityJson: String, threshold: UInt16, shares: UInt16) throws -> String {
        try VouchCore.recoverySplitIdentityKeys(identityJson: identityJson, threshold: threshold, shares: shares)
    }
    /// Recover an identity from a JSON array of recovery shares. Pass an empty `did` to use the
    /// DID the shares carry, or the did:key of the recovered key when they carry none; a DID
    /// that disagrees with the shares is an error. Shares from before the "vouch-recovery-2:"
    /// format do not hold the DID, so they need `did`: with an empty one they are refused.
    /// Returns JSON {did, seed, public_key, keys}.
    public static func recoveryRecoverIdentity(_ sharesJson: String, did: String) throws -> String {
        try VouchCore.recoveryRecoverIdentity(sharesJson: sharesJson, did: did)
    }

    // MARK: The verifier's decision and the reference issuer (JSON in, JSON out)
    // The same entry points as the C ABI, WASM and the Go sidecar.

    /// Decide whether to accept a credential, with everything the caller
    /// fetched in one JSON request: {"valid", "reason", "passport", "replay"}.
    public static func verifyDecision(_ requestJson: String) throws -> String {
        try VouchCore.verifyDecision(requestJson: requestJson)
    }
    /// What to fetch before `verifyDecision` (the request plus "phase").
    public static func verifyInputsNeeded(_ requestJson: String) throws -> String {
        try VouchCore.verifyInputsNeeded(requestJson: requestJson)
    }
    /// The replay key and keep-until of a credential that has verified.
    public static func replayIdentity(_ requestJson: String) throws -> String {
        try VouchCore.replayIdentity(requestJson: requestJson)
    }
    /// Issue a Vouch Protocol credential as the reference Signer does.
    public static func issueCredential(_ requestJson: String) throws -> String {
        try VouchCore.issueCredential(requestJson: requestJson)
    }
    /// Check the signatures of a parent grant or grant chain with the keys at
    /// hand, as `issueCredential` does before it signs under one:
    /// {"refusal", "unchecked"}. Nothing is fetched.
    public static func checkParentGrants(_ requestJson: String) throws -> String {
        try VouchCore.checkParentGrants(requestJson: requestJson)
    }

    // MARK: Authority state and reasoned actions (JSON in, JSON out)

    /// AuthorityState rules: {"fn": "build" | "verify" | "readEpoch" | "readStatus" | "freshnessRule", ...}.
    public static func authorityStateRules(_ requestJson: String) throws -> String {
        try VouchCore.authorityStateRules(requestJson: requestJson)
    }
    /// Check a heartbeat equivocation proof with both of the agent's keys (new
    /// in 5.1.0): `publicKey` is its did:key DID or its raw key in base64, and
    /// `mldsaPublicKey` its ML-DSA key as a "u" Multikey. `requirePostQuantum`
    /// false checks the Ed25519 signatures alone, for heartbeats made with 5.0.0
    /// or older. Gives JSON `{valid, reason}`.
    public static func verifyEquivocationProof(
        _ proofJson: String, publicKey: String, mldsaPublicKey: String? = nil, requirePostQuantum: Bool = true
    ) throws -> String {
        let proof = try JsonReader.read(proofJson)
        var members = [
            Json.Member("fn", .string("verifyEquivocationProof")), Json.Member("publicKey", .string(publicKey)),
            Json.Member("proof", proof), Json.Member("requirePostQuantum", .bool(requirePostQuantum)),
        ]
        if let key = mldsaPublicKey { members.append(Json.Member("mldsaPublicKey", .string(key))) }
        let answer = try JsonReader.read(try VouchCore.lineageRules(requestJson: Json.object(members).text))
        guard let said = answer["ok"] else {
            throw VouchError.Core(message: answer["error"]?.string ?? "the proof was not checked")
        }
        return said.text
    }

    /// Authority Freshness: {"tier", "livePassEpoch", "lastSeenEpoch", "currentStatus", "liveCosignOk"}.
    public static func evaluateAuthorityFreshness(_ requestJson: String) throws -> String {
        try VouchCore.evaluateAuthorityFreshnessJson(requestJson: requestJson)
    }
    /// Build and sign an AuthorityState (the seed in the request is base64) with
    /// both keys: the ML-DSA pair as "mldsaSecretKey" and "mldsaPublicKey", or
    /// "postQuantum" false for the Ed25519 key alone. A check asks for both
    /// signatures unless its request has "requirePostQuantum": false.
    public static func signAuthorityState(_ requestJson: String) throws -> String {
        try VouchCore.signAuthorityState(requestJson: requestJson)
    }
    /// Why a live pass's authority fields are not well formed, or nil.
    public static func livePassAuthorityProblem(_ subjectJson: String) throws -> String? {
        try VouchCore.livePassAuthorityProblem(subjectJson: subjectJson)
    }
    /// Reasoned actions and the event-triggered intent recheck:
    /// {"fn": "checkReasonedAction" | "recheckIntentFreshness" | ..., ...}.
    public static func reasoningRules(_ requestJson: String) throws -> String {
        try VouchCore.reasoningRules(requestJson: requestJson)
    }
}

extension VouchError {
    /// What to do next, in one or two plain sentences: a general line when the
    /// message has no help of its own. Fixed text from the core's table. The
    /// error and its message are unchanged.
    public var help: String? {
        switch self {
        case .Core(let message):
            // A message holding a zero character gets none, as in every other language.
            return Vouch.help(forReason: message)
                ?? (message.contains("\0") ? nil : Vouch.help(forReason: "the call was refused"))
        }
    }

    /// One fixed word when a chain of grants was refused or a credential was
    /// already used, such as `scope_exceeds_parent`, or nil when there is none.
    /// It is spelled the same in every language.
    public var code: String? {
        switch self {
        case .Core(let message):
            return Vouch.code(forReason: message)
        }
    }
}
