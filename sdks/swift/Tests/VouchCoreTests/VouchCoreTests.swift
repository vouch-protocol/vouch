import XCTest

@testable import VouchCore

final class VouchCoreTests: XCTestCase {
    private let sampleCredential = """
        {"@context":["https://www.w3.org/ns/credentials/v2"],\
        "type":["VerifiableCredential","VouchCredential"],\
        "issuer":"did:web:agent.example.com",\
        "validFrom":"2026-04-26T10:00:00Z","validUntil":"2026-04-26T10:05:00Z",\
        "credentialSubject":{"id":"did:web:agent.example.com","vouchVersion":"1.0",\
        "intent":{"action":"read","target":"t","resource":"https://api/x"}}}
        """

    func testCanonicalizeSortsKeys() throws {
        XCTAssertEqual(try Vouch.canonicalize("{\"b\":1,\"a\":2}"), "{\"a\":2,\"b\":1}")
    }

    func testDidKeyRoundtrip() throws {
        let kp = try Vouch.generateEd25519()
        XCTAssertTrue(kp.didKey.hasPrefix("did:key:z6Mk"))
        XCTAssertEqual(try Vouch.ed25519(fromDidKey: kp.didKey), kp.publicKey)
    }

    func testSignAndVerify() throws {
        let kp = try Vouch.generateEd25519()
        // The proof's verificationMethod must be a key of the issuer's DID.
        let signed = try Vouch.sign(
            sampleCredential,
            seed: kp.seed,
            verificationMethod: "did:web:agent.example.com#key-1",
            created: "2026-04-26T10:00:00Z"
        )
        XCTAssertTrue(try Vouch.verifyProof(signed, publicKey: kp.publicKey))
        let result = try Vouch.verify(
            signed, publicKey: kp.publicKey, now: "2026-04-26T10:02:00Z"
        )
        XCTAssertTrue(result.valid)
        XCTAssertTrue(result.chainValid)
        XCTAssertNil(result.chainReason)
        // Expired window.
        let expired = try Vouch.verify(
            signed, publicKey: kp.publicKey, now: "2026-04-26T11:00:00Z"
        )
        XCTAssertTrue(expired.proofValid)
        XCTAssertFalse(expired.timeValid)
    }

    func testDualProofRoundtrip() throws {
        let ed = try Vouch.generateEd25519()
        let ml = try Vouch.generateMldsa44()
        let signed = try VouchCore.signDual(
            credentialJson: sampleCredential,
            ed25519Seed: ed.seed,
            mldsaSecret: ml.secretKey,
            mldsaPublic: ml.publicKey,
            ed25519Vm: "did:web:agent.example.com#key-1",
            mldsaVm: "did:web:agent.example.com#key-2",
            created: "2026-04-26T10:00:00Z"
        )
        XCTAssertTrue(try Vouch.verifyDual(signed, ed25519PublicKey: ed.publicKey, mldsaPublicKey: ml.publicKey))
        // The top-level verifier: a supplied ML-DSA-44 key means post-quantum
        // is required, so the proof set passes and a single classical proof
        // does not.
        let now = "2026-04-26T10:02:00Z"
        XCTAssertTrue(try Vouch.verifyWithKeys(signed, ed25519PublicKey: ed.publicKey, mldsa44PublicKey: ml.publicKey, now: now).valid)
        XCTAssertFalse(try Vouch.verifyWithKeys(signed, ed25519PublicKey: ed.publicKey, now: now).proofValid)
        let single = try Vouch.sign(
            sampleCredential, seed: ed.seed, verificationMethod: "did:web:agent.example.com#key-1",
            created: "2026-04-26T10:00:00Z")
        XCTAssertTrue(try Vouch.verifyWithKeys(single, ed25519PublicKey: ed.publicKey, now: now).valid)
        XCTAssertFalse(try Vouch.verifyWithKeys(single, ed25519PublicKey: ed.publicKey, mldsa44PublicKey: ml.publicKey, now: now).proofValid)
        XCTAssertFalse(try Vouch.verifyWithKeys(single, ed25519PublicKey: ed.publicKey, now: now, requirePostQuantum: true).proofValid)
        XCTAssertThrowsError(try Vouch.verifyWithKeys(single, ed25519PublicKey: ed.publicKey, mldsa44PublicKey: ed.publicKey, now: now))
    }

    func testTrustedRootsAndChainReason() throws {
        let kp = try Vouch.generateEd25519()
        let chained = """
            {"@context":["https://www.w3.org/ns/credentials/v2"],\
            "type":["VerifiableCredential","VouchCredential"],\
            "issuer":"did:web:agent.example.com",\
            "validFrom":"2026-04-26T10:00:00Z","validUntil":"2026-04-26T10:05:00Z",\
            "credentialSubject":{"id":"did:web:agent.example.com","vouchVersion":"1.0",\
            "intent":{"action":"read","target":"t","resource":"https://api/x"},\
            "delegationChain":[{"issuer":"did:web:root","subject":"did:web:agent.example.com"}]}}
            """
        let signed = try Vouch.sign(
            chained, seed: kp.seed, verificationMethod: "did:web:agent.example.com#key-1",
            created: "2026-04-26T10:00:00Z")
        let now = "2026-04-26T10:02:00Z"
        let none = try Vouch.verify(signed, publicKey: kp.publicKey, now: now)
        XCTAssertTrue(none.proofValid)
        XCTAssertFalse(none.chainValid)
        XCTAssertTrue(none.chainReason?.contains("pass trusted roots") ?? false)
        let other = try Vouch.verify(signed, publicKey: kp.publicKey, now: now, trustedRoots: ["did:web:other"])
        XCTAssertEqual(other.chainReason, "untrusted_principal")
        let empty = try Vouch.verify(signed, publicKey: kp.publicKey, now: now, trustedRoots: [])
        XCTAssertEqual(empty.chainReason, "untrusted_principal")
        // A bare domain means its did:web.
        let root = try Vouch.verify(signed, publicKey: kp.publicKey, now: now, trustedRoots: ["root"])
        XCTAssertEqual(root.chainReason, "delegation_link_unsigned")
        // A credential without a chain needs no roots.
        let plain = try Vouch.sign(
            sampleCredential, seed: kp.seed, verificationMethod: "did:web:agent.example.com#key-1",
            created: "2026-04-26T10:00:00Z")
        let ok = try Vouch.verify(plain, publicKey: kp.publicKey, now: now, trustedRoots: [])
        XCTAssertTrue(ok.valid && ok.chainValid)
        XCTAssertNil(ok.chainReason)
        XCTAssertThrowsError(try Vouch.verify(plain, publicKey: kp.publicKey, now: now, clockSkewSeconds: 121))
    }

    func testCheckCredentialStatusAndReplayKey() throws {
        let none = try jsonObject(try Vouch.checkCredentialStatus(
            sampleCredential, statusListsJson: "{}", now: "2026-01-15T00:00:00Z", clockSkewSeconds: 0))
        XCTAssertEqual(none["reason"] as? String, "no_status")
        let withEntry = """
            {"issuer":"did:web:agent.example.com","credentialStatus":{"type":"BitstringStatusListEntry",\
            "statusPurpose":"revocation","statusListIndex":"5",\
            "statusListCredential":"https://issuer.example/status/1"}}
            """
        let missing = try jsonObject(try Vouch.checkCredentialStatus(
            withEntry, statusListsJson: "{}", now: "2026-01-15T00:00:00Z", clockSkewSeconds: 0))
        XCTAssertEqual(missing["reason"] as? String, "status_unavailable")
        let key = try Vouch.replayKey(issuer: "did:web:a.example", proofValue: "z3abc")
        XCTAssertEqual(key.count, 64)
        XCTAssertNotEqual(key, try Vouch.replayKey(issuer: "did:web:a.example", proofValue: "z3abd"))
    }

    func testDidWebvhParsesAndVerifiesALogOffline() throws {
        XCTAssertTrue(Vouch.parseDidWebvh("did:webvh:QmUy89VrfryQ254CeHZzQfmcKqByPoKNGqYykP3SeXuegQ:example.com%3A3000:dids:issuer")
            .contains(#""url":"https://example.com:3000/dids/issuer/did.jsonl""#))
        XCTAssertTrue(Vouch.parseDidWebvh("did:web:example.com").contains(#""code":"invalidDid""#))

        // A log from the did:webvh test suite (basic-create, python), as it is.
        let log = #"{"versionId": "1-QmWFwGhwjwRBMcQRzHHSQwpebk7iQ8CKd8rihrzbU1BGRt", "versionTime": "2000-01-01T00:00:00Z", "parameters": {"updateKeys": ["z6MkjchhfUsD6mmvni8mCdXHw216Xrm9bQe2mBH1P5RDjVJG"], "portable": false, "watchers": [], "witness": {}, "deactivated": false, "method": "did:webvh:1.0", "scid": "QmXhVjFG6EBTosDastaaHMRypm2qSv4SMGctADsx878Yux"}, "state": {"@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"], "id": "did:webvh:QmXhVjFG6EBTosDastaaHMRypm2qSv4SMGctADsx878Yux:example.com", "controller": "did:webvh:QmXhVjFG6EBTosDastaaHMRypm2qSv4SMGctADsx878Yux:example.com", "verificationMethod": [{"type": "Multikey", "publicKeyMultibase": "z6MkjchhfUsD6mmvni8mCdXHw216Xrm9bQe2mBH1P5RDjVJG", "purpose": "authentication", "id": "did:webvh:QmXhVjFG6EBTosDastaaHMRypm2qSv4SMGctADsx878Yux:example.com#P5RDjVJG"}], "authentication": ["did:webvh:QmXhVjFG6EBTosDastaaHMRypm2qSv4SMGctADsx878Yux:example.com#P5RDjVJG"], "assertionMethod": [], "keyAgreement": [], "capabilityDelegation": [], "capabilityInvocation": []}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkjchhfUsD6mmvni8mCdXHw216Xrm9bQe2mBH1P5RDjVJG#z6MkjchhfUsD6mmvni8mCdXHw216Xrm9bQe2mBH1P5RDjVJG", "created": "2000-01-01T00:00:00Z", "proofPurpose": "assertionMethod", "proofValue": "z33ApmedSA2ebP5dknMvrUvZLMB1UoNtaSu6bZkRVELao2QxwFB1pSSQQ4MrLidZ8jXCCic8Y4CqMAiUrmrnN3tyg"}]}"# + "\n"
        func request(_ log: String) throws -> String {
            let body: [String: Any] = [
                "did": "did:webvh:QmXhVjFG6EBTosDastaaHMRypm2qSv4SMGctADsx878Yux:example.com",
                "log": log,
                "now": "2026-11-30T00:00:00Z",
            ]
            return String(decoding: try JSONSerialization.data(withJSONObject: body), as: UTF8.self)
        }
        let resolved = try Vouch.verifyDidWebvhLog(try request(log))
        XCTAssertTrue(resolved.contains(#""latestVersionId":"1-QmWFwGhwjwRBMcQRzHHSQwpebk7iQ8CKd8rihrzbU1BGRt""#))
        // One changed character refuses the whole log, with a fixed code.
        let tampered = log.replacingOccurrences(of: "2000-01-01T00:00:00Z", with: "2000-01-01T00:00:01Z")
        XCTAssertTrue(try Vouch.verifyDidWebvhLog(try request(tampered)).contains(#""code":"invalidDid""#))
        // A malformed request throws.
        XCTAssertThrowsError(try Vouch.verifyDidWebvhLog(#"{"did":"x","log":"","now":"bad"}"#))
        XCTAssertThrowsError(try Vouch.verifyWithDidWebvhLog("{}"))
        XCTAssertThrowsError(try Vouch.verifyCredentialRequest("{}"))
        // The log is refused before the form of seenVersionId is read.
        let early = #"{"did":"did:webvh:QmXhVjFG6EBTosDastaaHMRypm2qSv4SMGctADsx878Yux:example.com","log":"","now":"2026-11-30T00:00:00Z","options":{"seenVersionId":"garbage"}}"#
        XCTAssertTrue(try Vouch.verifyDidWebvhLog(early).contains("the DID log is empty"))
    }

    func testGrantDigestMatchesTheSharedVector() throws {
        // The jcs_canonical_form entry of test-vectors/delegation-chain/flat.json:
        // the digest is over the JCS form (keys in UTF-16 order, shortest numbers).
        let grant = #"{"z":[1.0,100.0,1e+21,0.5,-0.0],"\uff5a":"fullwidth z sorts after the emoji in UTF-16","\u00e9":"caf\u00e9\u2028","\ud83d\ude00":{"b":true,"a":null},"a":"\u00e9"}"#
        XCTAssertEqual(try Vouch.grantDigest(grant), "uEiC9Kg0ybrE2PpNQyAdiffkoih4Yjswpnx8QMVSpEkPyYg")
        // Key order does not change the digest; only a JSON object has one.
        XCTAssertEqual(try Vouch.grantDigest(#"{"b":1,"a":2}"#), try Vouch.grantDigest(#"{"a":2,"b":1}"#))
        for bad in ["[]", #""grant""#, "null", #"{"a":"#] {
            XCTAssertThrowsError(try Vouch.grantDigest(bad))
        }
    }

    // MARK: FROST threshold signing

    func testThresholdFrostCeremonyProducesValidSignature() throws {
        // Rust's aggregate() self-verifies before returning (see
        // vouch_core::threshold), so a completed, non-throwing ceremony is
        // itself the proof that the resulting signature is a valid, standard
        // Ed25519 signature over the message.
        let generatedJson = try Vouch.thresholdGenerateKey(minSigners: 2, maxSigners: 3)
        let generated = try jsonObject(generatedJson)
        let shares = generated["shares"] as! [[String: Any]]
        XCTAssertEqual(shares.count, 3)

        let share0 = try jsonString(shares[0])
        let share1 = try jsonString(shares[1])
        let id0 = shares[0]["identifier"] as! String
        let id1 = shares[1]["identifier"] as! String

        let round1A = try jsonObject(try Vouch.thresholdCommit(share0))
        let round1B = try jsonObject(try Vouch.thresholdCommit(share1))

        let commitmentsJson = try jsonString([
            id0: round1A["commitments"] as! String,
            id1: round1B["commitments"] as! String,
        ])

        let message = "charge api.bank invoices/42".data(using: .utf8)!

        let sigShare0 = try Vouch.thresholdSignShare(
            message: message, keyShareJson: share0, noncesB64: round1A["nonces"] as! String, commitmentsJson: commitmentsJson)
        let sigShare1 = try Vouch.thresholdSignShare(
            message: message, keyShareJson: share1, noncesB64: round1B["nonces"] as! String, commitmentsJson: commitmentsJson)

        let sharesJson = try jsonString([id0: sigShare0, id1: sigShare1])
        let groupPublicKeyJson = try jsonString(generated["group_public_key"] as! [String: Any])

        let signature = try Vouch.thresholdAggregate(
            message: message, commitmentsJson: commitmentsJson, sharesJson: sharesJson, groupPublicKeyJson: groupPublicKeyJson)
        XCTAssertEqual(signature.count, 64)
    }

    func testThresholdRejectsBadThreshold() {
        XCTAssertThrowsError(try Vouch.thresholdGenerateKey(minSigners: 1, maxSigners: 3))
    }

    // MARK: Root-identity recovery by Shamir secret sharing

    func testRecoverySplitAndCombineRoundtrips() throws {
        let secretB64 = "a 32 byte secret for shamir!!!!!".data(using: .utf8)!.base64EncodedString()
        let shares = try jsonStringArray(try Vouch.recoverySplitSecret(secretB64, threshold: 3, shares: 5))
        XCTAssertEqual(shares.count, 5)

        let combined = try Vouch.recoveryCombineShares(try jsonString(Array(shares[0..<3])))
        XCTAssertEqual(combined, secretB64)

        let combinedAlt = try Vouch.recoveryCombineShares(try jsonString([shares[0], shares[2], shares[4]]))
        XCTAssertEqual(combinedAlt, secretB64)
    }

    func testRecoveryBelowThresholdDoesNotRevealSecret() throws {
        let secretB64 = "another shamir secret!!".data(using: .utf8)!.base64EncodedString()
        let shares = try jsonStringArray(try Vouch.recoverySplitSecret(secretB64, threshold: 3, shares: 5))
        let combined = try Vouch.recoveryCombineShares(try jsonString(Array(shares[0..<2])))
        XCTAssertNotEqual(combined, secretB64)
    }

    func testRecoverySplitAndRecoverIdentitySignsIdentically() throws {
        let kp = try Vouch.generateEd25519()
        let seedB64 = kp.seed.base64EncodedString()
        let didKey = kp.didKey

        let shares = try jsonStringArray(try Vouch.recoverySplitIdentity(seedB64, threshold: 2, shares: 3))
        XCTAssertEqual(shares.count, 3)

        let recovered = try jsonObject(try Vouch.recoveryRecoverIdentity(try jsonString(Array(shares[0..<2])), did: didKey))
        XCTAssertEqual(recovered["did"] as! String, didKey)
        let recoveredSeedB64 = recovered["seed"] as! String
        XCTAssertEqual(recoveredSeedB64, seedB64)

        // The recovered seed is the original: sign with it and verify against
        // the original public key.
        let recoveredSeed = Data(base64Encoded: recoveredSeedB64)!
        let signed = try Vouch.sign(
            sampleCredential, seed: recoveredSeed, verificationMethod: didKey + "#key-1", created: "2026-04-26T10:00:00Z")
        XCTAssertTrue(try Vouch.verifyProof(signed, publicKey: kp.publicKey))
    }

    func testRecoveryTooFewSharesIsAnError() throws {
        let kp = try Vouch.generateEd25519()
        let seedB64 = kp.seed.base64EncodedString()
        let shares = try jsonStringArray(try Vouch.recoverySplitIdentity(seedB64, threshold: 3, shares: 5))
        XCTAssertThrowsError(try Vouch.recoveryRecoverIdentity(try jsonString(Array(shares[0..<2])), did: ""))
    }

    func testRecoverySplitIdentityKeysCarriesTheDid() throws {
        let kp = try Vouch.generateEd25519()
        let seedB64 = kp.seed.base64EncodedString()
        let identity = "{\"did\":\"did:web:root.example\",\"seed\":\"\(seedB64)\",\"keys\":[]}"
        let shares = try jsonStringArray(try Vouch.recoverySplitIdentityKeys(identity, threshold: 2, shares: 3))
        XCTAssertTrue(shares[0].hasPrefix("vouch-recovery-2:"))
        let recovered = try jsonObject(try Vouch.recoveryRecoverIdentity(try jsonString(Array(shares[1..<3])), did: ""))
        XCTAssertEqual(recovered["did"] as? String, "did:web:root.example")
        XCTAssertEqual(recovered["seed"] as? String, seedB64)
        XCTAssertThrowsError(try Vouch.recoveryRecoverIdentity(try jsonString(Array(shares[0..<2])), did: "did:web:other.example"))
    }

    func testRecoveryOldSharesNeedTheDid() throws {
        // Shares from before the backup format: plain base64 of index | seed.
        let kp = try Vouch.generateEd25519()
        let seedB64 = kp.seed.base64EncodedString()
        let shares = try jsonStringArray(try Vouch.recoverySplitSecret(seedB64, threshold: 2, shares: 3))
        let subset = try jsonString(Array(shares[0..<2]))
        XCTAssertThrowsError(try Vouch.recoveryRecoverIdentity(subset, did: "")) { error in
            XCTAssertTrue(
                String(describing: error).contains(
                    "these shares come from an older backup that does not hold the DID; pass the DID to recover them"),
                String(describing: error))
        }
        let recovered = try jsonObject(try Vouch.recoveryRecoverIdentity(subset, did: "did:web:old.example"))
        XCTAssertEqual(recovered["did"] as? String, "did:web:old.example")
        XCTAssertEqual(recovered["seed"] as? String, seedB64)
    }

    func testRecoveryBackupSharesWithNoDidGiveTheDidKey() throws {
        let kp = try Vouch.generateEd25519()
        let shares = try jsonStringArray(
            try Vouch.recoverySplitIdentity(kp.seed.base64EncodedString(), threshold: 2, shares: 3))
        let recovered = try jsonObject(try Vouch.recoveryRecoverIdentity(try jsonString(Array(shares[1..<3])), did: ""))
        XCTAssertEqual(recovered["did"] as? String, kp.didKey)
    }

    private func jsonObject(_ json: String) throws -> [String: Any] {
        try JSONSerialization.jsonObject(with: json.data(using: .utf8)!) as! [String: Any]
    }

    private func jsonStringArray(_ json: String) throws -> [String] {
        try JSONSerialization.jsonObject(with: json.data(using: .utf8)!) as! [String]
    }

    private func jsonString(_ value: Any) throws -> String {
        String(data: try JSONSerialization.data(withJSONObject: value), encoding: .utf8)!
    }
}
