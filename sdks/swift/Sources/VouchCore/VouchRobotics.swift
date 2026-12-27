import Foundation

/// Idiomatic robotics surface for the Vouch Protocol core on Apple platforms.
///
/// A curated set of the robot-credential operations, gathered behind a
/// discoverable namespace over the generated `VouchCore` functions. Every call
/// delegates to the canonical Rust core, so output is byte-identical to the
/// Python, TypeScript, Go, JVM, .NET, and C/C++ SDKs. JSON in, JSON out; keys are
/// raw bytes (`Data`).
public enum VouchRobotics {
    // MARK: Identity

    /// Mint a RobotIdentityCredential. `paramsJson` carries make/model/serial and
    /// the hardware root; returns the signed credential JSON.
    public static func mintIdentity(robotSeed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsMintIdentity(robotSeed: robotSeed, paramsJson: paramsJson)
    }

    /// Verify a RobotIdentityCredential. The robot key is trusted for `issuerDid`
    /// (`nil` only for a did:key robot); `now` defaults to the host clock. Returns
    /// the credentialSubject JSON, or the JSON literal `null` if invalid.
    public static func verifyIdentity(
        _ credentialJson: String,
        robotPublicKey: Data,
        issuerDid: String?,
        hardwareRootMb: String? = nil,
        now: String? = nil
    ) throws -> String {
        try VouchCore.roboticsVerifyIdentity(
            credentialJson: credentialJson,
            robotPublicKey: robotPublicKey,
            issuerDid: issuerDid,
            hardwareRootMb: hardwareRootMb,
            nowIso: now
        )
    }

    // MARK: Physical capability scope

    /// Build a signed PhysicalCapabilityScope credential.
    public static func buildScope(signerSeed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildScope(signerSeed: signerSeed, paramsJson: paramsJson)
    }

    /// Check a physical action against a SIGNED physical capability scope
    /// credential, verified first (bound to its issuer: `publicKey` trusted for
    /// `issuerDid`; for `robotDid` when given). Returns JSON `{ok, reasons}`.
    /// Its shared name is `checkSignedPhysicalAction`.
    public static func checkAction(
        scopeCredentialJson: String,
        actionJson: String,
        publicKey: Data,
        issuerDid: String?,
        robotDid: String? = nil,
        now: String? = nil
    ) throws -> String {
        try VouchCore.roboticsCheckAction(
            scopeCredentialJson: scopeCredentialJson,
            actionJson: actionJson,
            publicKey: publicKey,
            issuerDid: issuerDid,
            robotDid: robotDid,
            nowIso: now
        )
    }

    // MARK: Passport

    /// Verify a scannable robot passport URI. Returns the passport summary JSON.
    /// `verifyPassportUri` is the same call under the name the other languages use.
    public static func verifyPassport(uri: String, publicKey: Data, now: String, issuerDid: String?) throws -> String {
        try VouchCore.roboticsVerifyPassportUri(uri: uri, publicKey: publicKey, nowIso: now, issuerDid: issuerDid)
    }

    // MARK: Regulatory conformance

    /// Check a set of robot credentials (a JSON array) against a named regulatory
    /// profile. Returns the deterministic report JSON.
    public static func checkConformance(credentialsJson: String, profileId: String) throws -> String {
        try VouchCore.roboticsCheckConformance(credentialsJson: credentialsJson, profileId: profileId)
    }

    /// Sign a point-in-time conformance attestation over a report. Returns the
    /// signed credential JSON.
    public static func buildConformanceAttestation(signerSeed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildConformanceAttestation(signerSeed: signerSeed, paramsJson: paramsJson)
    }

    /// Verify a conformance attestation and its bound report digest. Returns the
    /// credentialSubject JSON.
    public static func verifyConformanceAttestation(
        _ credentialJson: String,
        publicKey: Data,
        issuerDid: String?,
        now: String? = nil
    ) throws -> String {
        try VouchCore.roboticsVerifyConformanceAttestation(
            credentialJson: credentialJson, publicKey: publicKey, issuerDid: issuerDid, nowIso: now
        )
    }

    // MARK: Post-quantum

    /// Attach a hybrid post-quantum proof (Ed25519 + ML-DSA-44) to a robot
    /// credential. Returns the re-signed credential JSON.
    public static func signPq(
        _ credentialJson: String,
        ed25519Seed: Data,
        mldsaSecret: Data,
        mldsaPublic: Data,
        created: String
    ) throws -> String {
        try VouchCore.roboticsSignPq(
            credentialJson: credentialJson,
            ed25519Seed: ed25519Seed,
            mldsaSecret: mldsaSecret,
            mldsaPublic: mldsaPublic,
            created: created
        )
    }

    /// Verify a robot credential whether it carries a classical or a hybrid proof,
    /// auto-detected from the proof. Pass the ML-DSA-44 public key for a hybrid
    /// credential, or `nil` for a classical one.
    public static func verifyRobotCredential(
        _ credentialJson: String,
        ed25519Public: Data,
        mldsa44Public: Data? = nil,
        issuerDid: String?,
        now: String? = nil
    ) throws -> Bool {
        try VouchCore.roboticsVerifyRobotCredential(
            credentialJson: credentialJson,
            ed25519Public: ed25519Public,
            mldsa44Public: mldsa44Public,
            issuerDid: issuerDid,
            nowIso: now
        )
    }

    // MARK: Robot-to-infrastructure bounded access

    /// Authorize an infrastructure access request offline against an operator
    /// grant. `paramsJson` carries `{grant, request, operatorDid?, robotDid?,
    /// seenNonces?, now?}`. Pass the operator and robot public keys. Returns the
    /// decision JSON `{ok, reasons, nonce}`.
    public static func authorizeAccess(
        paramsJson: String,
        operatorPublicKey: Data,
        robotPublicKey: Data
    ) throws -> String {
        try VouchCore.roboticsAuthorizeAccess(
            paramsJson: paramsJson,
            operatorPublicKey: operatorPublicKey,
            robotPublicKey: robotPublicKey
        )
    }

    // MARK: Fused-sensor provenance

    /// Verify a fused-sensor provenance attestation. Pass the robot public key
    /// and, optionally, the raw fused output as multibase to reproduce its hash.
    /// Returns the credentialSubject JSON, or the JSON literal `null` if invalid.
    public static func verifyFusedAttestation(
        _ credentialJson: String,
        publicKey: Data,
        fusedOutputMb: String? = nil,
        issuerDid: String?,
        now: String? = nil
    ) throws -> String {
        try VouchCore.roboticsVerifyFusedAttestation(
            credentialJson: credentialJson,
            publicKey: publicKey,
            fusedOutputMb: fusedOutputMb,
            issuerDid: issuerDid,
            nowIso: now
        )
    }

    // MARK: Wear and degradation

    /// Verify a robot wear attestation. Pass the robot public key. Returns the
    /// credentialSubject JSON, or the JSON literal `null` if invalid.
    public static func verifyWearAttestation(
        _ credentialJson: String,
        publicKey: Data,
        issuerDid: String?,
        now: String? = nil
    ) throws -> String {
        try VouchCore.roboticsVerifyWearAttestation(
            credentialJson: credentialJson,
            publicKey: publicKey,
            issuerDid: issuerDid,
            nowIso: now
        )
    }

    /// Derive a physical capability scope narrowed for a wear level. `paramsJson`
    /// carries `{scope, wearLevel}`. Returns the narrowed scope JSON.
    public static func attenuateForWear(paramsJson: String) throws -> String {
        try VouchCore.roboticsAttenuateForWear(paramsJson: paramsJson)
    }

    // MARK: Bystander-consent evidence

    /// Verify bystander-consent evidence. `paramsJson` carries `{evidence,
    /// captureMb?, consentTokens?, bystanderKeys?, now?}`. Pass the robot public
    /// key. Returns the credentialSubject JSON, or the JSON literal `null` if
    /// invalid.
    public static func verifyConsentEvidence(
        paramsJson: String,
        robotPublicKey: Data
    ) throws -> String {
        try VouchCore.roboticsVerifyConsentEvidence(
            paramsJson: paramsJson,
            robotPublicKey: robotPublicKey
        )
    }

    // MARK: Cross-embodiment continuity

    /// Verify a cross-embodiment continuity chain. `paramsJson` carries the chain
    /// (`{embodiments, originBody?}`). Pass the agent public key. Returns the
    /// result JSON `{ok, currentBody}`.
    public static func verifyContinuityChain(
        paramsJson: String,
        agentPublicKey: Data
    ) throws -> String {
        try VouchCore.roboticsVerifyContinuityChain(
            paramsJson: paramsJson,
            agentPublicKey: agentPublicKey
        )
    }

    // MARK: Physical custody handoff

    /// Verify a physical custody handoff chain. `paramsJson` carries the chain,
    /// the actor keys, and options (`{handoffs, publicKeys, originActor?}`).
    /// Returns the result JSON `{ok, currentHolder}`.
    public static func verifyHandoffChain(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyHandoffChain(paramsJson: paramsJson)
    }

    // MARK: Parity: ODD, handover, validity witness, snapshot freshness, signed status

    /// Sign a black-box head. params: {robotDid, logHead, entryCount, validFrom, validUntil?}. Returns the signed credential JSON.
    public static func buildBlackboxHead(seed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildBlackboxHead(robotSeed: seed, paramsJson: paramsJson)
    }

    /// Verify a black-box log against the robot's signed head. params: {head, entries, genesisPrevHash?}. Pass the robot public key (base64) and its DID (null only for a did:key robot). Returns {ok, reason}.
    public static func verifyBlackboxHead(paramsJson: String, publicKey: Data, issuerDid: String? = nil, nowIso: String? = nil) throws -> String {
        try VouchCore.roboticsVerifyBlackboxHead(paramsJson: paramsJson, robotPublicKey: publicKey, issuerDid: issuerDid, nowIso: nowIso)
    }

    /// Verify a perception log segment against its signed attestation. params: {entries, attestation, genesisPrevHash?}. Returns {ok, reason}.
    public static func verifyPerceptionSegment(paramsJson: String, publicKey: Data, issuerDid: String? = nil, nowIso: String? = nil) throws -> String {
        try VouchCore.roboticsVerifyPerceptionSegment(paramsJson: paramsJson, publicKey: publicKey, issuerDid: issuerDid, nowIso: nowIso)
    }

    /// Sign a custody release. params: {releaserDid, taskId, toActor, releasedAt}.
    public static func buildRelease(seed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildRelease(releaserSeed: seed, paramsJson: paramsJson)
    }

    /// Verify a lease chain root to leaf. params: {leases, publicKeys, expectedRobot, rootIssuers, now?}. Returns {ok, leaf}.
    public static func verifyLeaseChain(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyLeaseChain(paramsJson: paramsJson)
    }

    /// Sign an OperatingDomainCredential. params: {operatorDid, robotDid, domain, validFrom, validUntil?}.
    public static func buildOddCredential(seed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildOddCredential(operatorSeed: seed, paramsJson: paramsJson)
    }

    /// Verify an OperatingDomainCredential. params: {credential, publicKeys, robotDid?, trustedOperators?, now?}. Returns {ok, domain}.
    public static func verifyOddCredential(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyOddCredential(paramsJson: paramsJson)
    }

    /// Check observed operating parameters against a domain. params: {domain, observed}. Returns {ok, reasons}.
    public static func checkInDomain(paramsJson: String) throws -> String {
        try VouchCore.roboticsCheckInDomain(paramsJson: paramsJson)
    }

    /// Sign an ODDConformanceAttestation. params: {robotDid, domain, observed, intervalIndex, validFrom, validUntil?}.
    public static func buildOddConformance(seed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildOddConformance(robotSeed: seed, paramsJson: paramsJson)
    }

    /// Verify an ODDConformanceAttestation against the certified domain. params: {credential, publicKeys, domain, now?}. Returns {ok, subject}.
    public static func verifyOddConformance(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyOddConformance(paramsJson: paramsJson)
    }

    /// Sign a HumanHandoverCredential. params: {robotDid, recipient, objectId, forceN, speedMps, scope?, validFrom, validUntil?}.
    public static func buildHumanHandover(seed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildHumanHandover(robotSeed: seed, paramsJson: paramsJson)
    }

    /// Verify a HumanHandoverCredential. params: {credential, publicKeys, scope?, now?}. Returns {ok, subject}.
    public static func verifyHumanHandover(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyHumanHandover(paramsJson: paramsJson)
    }

    /// Sign a HandoverAcknowledgement. params: {recipientDid, handover, validFrom}.
    public static func buildHandoverAck(seed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildHandoverAck(recipientSeed: seed, paramsJson: paramsJson)
    }

    /// Verify a HandoverAcknowledgement. params: {credential, publicKeys, handover, now?}. Returns {ok, subject}.
    public static func verifyHandoverAck(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyHandoverAck(paramsJson: paramsJson)
    }

    /// Sign a PAD-120 valid-set root. params: {authorityDid, validIds, epoch, created}.
    public static func buildValidityRoot(seed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildValidityRoot(authoritySeed: seed, paramsJson: paramsJson)
    }

    /// Build a validity witness. params: {validIds, credentialId}.
    public static func buildValidityWitness(paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildValidityWitness(paramsJson: paramsJson)
    }

    /// Verify a validity witness. params: {witness, signedRoot, publicKeys, credentialId, verifierEpoch, tier?, maxEpochGap?, seenEpoch?, now?}. Returns {ok, epoch}.
    public static func verifyValidityWitness(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyValidityWitness(paramsJson: paramsJson)
    }

    /// The verified bounded-staleness gate. params: {tier, credentialStatus?, snapshot?, credentialIssuer, publicKeys, now?, budgetSeconds?, clockSkewSeconds?}. Returns the verdict.
    public static func evaluateSnapshotFreshness(paramsJson: String) throws -> String {
        try VouchCore.roboticsEvaluateSnapshotFreshness(paramsJson: paramsJson)
    }

    /// Check a robot credential's status bit in a list. params: {credential, statusList, statusPurpose?, publicKeys?, now?}. Returns {result}; a wrong list, issuer or signature is an error.
    /// The list's signature is checked only when publicKeys is given; `checkRobotCredentialStatus` always checks it.
    public static func checkCredentialStatusSigned(paramsJson: String) throws -> String {
        try VouchCore.roboticsCheckCredentialStatusSigned(paramsJson: paramsJson)
    }

    /// Verify a passport and return its summary with the verified issuer. params: {passport (object or URI), publicKeys, trustedIssuers?, now?}. Returns {ok, summary}.
    public static func verifyPassportSummary(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyPassportSummary(paramsJson: paramsJson)
    }

    // MARK: Swarm and teleoperation

    /// Sign a SwarmMembershipCredential. params: {coordinatorDid, swarmId, robotDid, role?, validFrom, validUntil?}.
    public static func buildSwarmMembership(seed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildSwarmMembership(seed: seed, paramsJson: paramsJson)
    }

    /// Verify a SwarmMembershipCredential. params: {credential, publicKeys, swarmId?, coordinatorDid?, now?}. Returns {ok, subject}.
    public static func verifySwarmMembership(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifySwarmMembership(paramsJson: paramsJson)
    }

    /// Sign a CollectiveActionAttestation. params: {coordinatorDid, swarmId, action, participants, validFrom, validUntil?}.
    public static func buildCollectiveAction(seed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildCollectiveAction(seed: seed, paramsJson: paramsJson)
    }

    /// Verify a CollectiveActionAttestation. params: {credential, publicKeys, memberships?, now?}. Returns {ok, unverified}.
    public static func verifyCollectiveAction(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyCollectiveAction(paramsJson: paramsJson)
    }

    /// Sign a ControlHandoffCredential. params: {robotDid, fromController, toController, mode, validFrom, validUntil?, prevHandoffId?, credentialId}.
    public static func buildControlHandoff(seed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildControlHandoff(seed: seed, paramsJson: paramsJson)
    }

    /// Verify a ControlHandoffCredential. params: {credential, publicKeys, robotDid?, now?}. Returns {ok, subject}.
    public static func verifyControlHandoff(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyControlHandoff(paramsJson: paramsJson)
    }

    /// Verify a control handoff chain. params: {handoffs, publicKeys, robotDid, originController?, now?}. Returns {ok, currentController}.
    public static func verifyControlChain(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyControlChain(paramsJson: paramsJson)
    }

    /// The controller in charge at a time. params: {handoffs, at}. Returns {controller}.
    public static func controllerAt(paramsJson: String) throws -> String {
        try VouchCore.roboticsControllerAt(paramsJson: paramsJson)
    }

    /// Check the control timeline is continuous. params: {handoffs}. Returns {ok, gaps, overlaps}.
    public static func checkControlContinuity(paramsJson: String) throws -> String {
        try VouchCore.roboticsCheckControlContinuity(paramsJson: paramsJson)
    }

    /// Core `robotics_config_hash` through the UniFFI binding.
    public static func configHash(configJson: String) throws -> String {
        try VouchCore.roboticsConfigHash(configJson: configJson)
    }

    /// Core `robotics_build_provenance` through the UniFFI binding.
    public static func buildProvenance(signerSeed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildProvenance(signerSeed: signerSeed, paramsJson: paramsJson)
    }

    /// Core `robotics_verify_provenance` through the UniFFI binding.
    public static func verifyProvenance(attestationJson: String, publicKey: Data, configJson: String?, issuerDid: String?, nowIso: String?) throws -> String {
        try VouchCore.roboticsVerifyProvenance(attestationJson: attestationJson, publicKey: publicKey, configJson: configJson, issuerDid: issuerDid, nowIso: nowIso)
    }

    /// Core `robotics_attenuates` through the UniFFI binding.
    public static func attenuates(parentJson: String, childJson: String) throws -> Bool {
        try VouchCore.roboticsAttenuates(parentJson: parentJson, childJson: childJson)
    }

    /// Core `robotics_build_hello` through the UniFFI binding.
    public static func buildHello(signerSeed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildHello(signerSeed: signerSeed, paramsJson: paramsJson)
    }

    /// Core `robotics_build_accept` through the UniFFI binding.
    public static func buildAccept(signerSeed: Data, helloJson: String, helloPublicKey: Data, policyJson: String, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildAccept(signerSeed: signerSeed, helloJson: helloJson, helloPublicKey: helloPublicKey, policyJson: policyJson, paramsJson: paramsJson)
    }

    /// Core `robotics_verify_accept` through the UniFFI binding.
    public static func verifyAccept(acceptJson: String, acceptPublicKey: Data, helloJson: String, expectedNonce: String?, policyJson: String?, responderDid: String?, nowIso: String?) throws -> String {
        try VouchCore.roboticsVerifyAccept(acceptJson: acceptJson, acceptPublicKey: acceptPublicKey, helloJson: helloJson, expectedNonce: expectedNonce, policyJson: policyJson, responderDid: responderDid, nowIso: nowIso)
    }

    /// Core `robotics_build_confirm` through the UniFFI binding.
    public static func buildConfirm(signerSeed: Data, fromDid: String, sessionJson: String, created: String) throws -> String {
        try VouchCore.roboticsBuildConfirm(signerSeed: signerSeed, fromDid: fromDid, sessionJson: sessionJson, created: created)
    }

    /// Core `robotics_verify_confirm` through the UniFFI binding.
    public static func verifyConfirm(confirmJson: String, confirmPublicKey: Data, acceptJson: String, initiatorDid: String?, nowIso: String?) throws -> Bool {
        try VouchCore.roboticsVerifyConfirm(confirmJson: confirmJson, confirmPublicKey: confirmPublicKey, acceptJson: acceptJson, initiatorDid: initiatorDid, nowIso: nowIso)
    }

    /// Core `robotics_genesis_prev_hash` through the UniFFI binding.
    public static func genesisPrevHash() -> String {
        VouchCore.roboticsGenesisPrevHash()
    }

    /// Core `robotics_blackbox_append` through the UniFFI binding.
    public static func blackboxAppend(key: Data, seq: UInt64, event: String, payloadJson: String, timestamp: String, prevHash: String) throws -> String {
        try VouchCore.roboticsBlackboxAppend(key: key, seq: seq, event: event, payloadJson: payloadJson, timestamp: timestamp, prevHash: prevHash)
    }

    /// Core `robotics_blackbox_open` through the UniFFI binding.
    public static func blackboxOpen(entryJson: String, key: Data) throws -> String {
        try VouchCore.roboticsBlackboxOpen(entryJson: entryJson, key: key)
    }

    /// Core `robotics_verify_chain` through the UniFFI binding.
    public static func verifyChain(entriesJson: String, genesisPrevHash: String?) throws -> String {
        try VouchCore.roboticsVerifyChain(entriesJson: entriesJson, genesisPrevHash: genesisPrevHash)
    }

    /// Core `robotics_build_killswitch` through the UniFFI binding.
    public static func buildKillswitch(authoritySeed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildKillswitch(authoritySeed: authoritySeed, paramsJson: paramsJson)
    }

    /// Core `robotics_verify_killswitch` through the UniFFI binding.
    public static func verifyKillswitch(credentialJson: String, publicKey: Data, trustedAuthoritiesJson: String?, issuerDid: String?, nowIso: String?) throws -> String {
        try VouchCore.roboticsVerifyKillswitch(credentialJson: credentialJson, publicKey: publicKey, trustedAuthoritiesJson: trustedAuthoritiesJson, issuerDid: issuerDid, nowIso: nowIso)
    }

    /// Core `robotics_build_passport` through the UniFFI binding.
    public static func buildPassport(signerSeed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildPassport(signerSeed: signerSeed, paramsJson: paramsJson)
    }

    /// Core `robotics_encode_passport` through the UniFFI binding.
    public static func encodePassport(passportJson: String) throws -> String {
        try VouchCore.roboticsEncodePassport(passportJson: passportJson)
    }

    /// Core `robotics_decode_passport` through the UniFFI binding.
    public static func decodePassport(uri: String) throws -> String {
        try VouchCore.roboticsDecodePassport(uri: uri)
    }

    /// Core `robotics_motion_digest` through the UniFFI binding.
    public static func motionDigest(paramsJson: String) throws -> String {
        try VouchCore.roboticsMotionDigest(paramsJson: paramsJson)
    }

    /// Core `robotics_validate_motion_digest` through the UniFFI binding.
    public static func validateMotionDigest(digestJson: String) throws -> Bool {
        try VouchCore.roboticsValidateMotionDigest(digestJson: digestJson)
    }

    /// Core `robotics_build_heartbeat` through the UniFFI binding.
    public static func buildHeartbeat(robotSeed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildHeartbeat(robotSeed: robotSeed, paramsJson: paramsJson)
    }

    /// Core `robotics_verify_heartbeat` through the UniFFI binding.
    public static func verifyHeartbeat(credentialJson: String, robotPublicKey: Data, issuerDid: String?, nowIso: String?) throws -> String {
        try VouchCore.roboticsVerifyHeartbeat(credentialJson: credentialJson, robotPublicKey: robotPublicKey, issuerDid: issuerDid, nowIso: nowIso)
    }

    /// Core `robotics_is_live` through the UniFFI binding. A heartbeat is live
    /// only when its motion summary says `scopeChecked` true.
    public static func isLive(credentialJson: String, nowIso: String, intervalSeconds: Int64?, graceIntervals: Int64) throws -> Bool {
        try VouchCore.roboticsIsLive(credentialJson: credentialJson, nowIso: nowIso, intervalSeconds: intervalSeconds, graceIntervals: graceIntervals)
    }

    /// Core `robotics_build_status_entry` through the UniFFI binding.
    public static func buildStatusEntry(statusListCredential: String, statusListIndex: Int64, statusPurpose: String, entryId: String?) throws -> String {
        try VouchCore.roboticsBuildStatusEntry(statusListCredential: statusListCredential, statusListIndex: statusListIndex, statusPurpose: statusPurpose, entryId: entryId)
    }

    /// Core `robotics_attach_status` through the UniFFI binding.
    public static func attachStatus(credentialJson: String, signerSeed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsAttachStatus(credentialJson: credentialJson, signerSeed: signerSeed, paramsJson: paramsJson)
    }

    /// Core `robotics_check_status` through the UniFFI binding. It reads the status
    /// bit alone and checks NO signature on the list. `checkRobotCredentialStatus`
    /// checks the list's signature too.
    public static func checkStatus(credentialJson: String, statusListCredentialJson: String, statusPurpose: String) throws -> Bool {
        try VouchCore.roboticsCheckStatus(credentialJson: credentialJson, statusListCredentialJson: statusListCredentialJson, statusPurpose: statusPurpose)
    }

    /// Core `robotics_safety_append` through the UniFFI binding.
    public static func safetyAppend(paramsJson: String) throws -> String {
        try VouchCore.roboticsSafetyAppend(paramsJson: paramsJson)
    }

    /// Core `robotics_verify_safety_log` through the UniFFI binding.
    public static func verifySafetyLog(entriesJson: String, genesisPrevHash: String?) throws -> String {
        try VouchCore.roboticsVerifySafetyLog(entriesJson: entriesJson, genesisPrevHash: genesisPrevHash)
    }

    /// Core `robotics_summarize_safety` through the UniFFI binding.
    public static func summarizeSafety(entriesJson: String, head: String?) throws -> String {
        try VouchCore.roboticsSummarizeSafety(entriesJson: entriesJson, head: head)
    }

    /// Core `robotics_build_safety_record` through the UniFFI binding.
    public static func buildSafetyRecord(signerSeed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildSafetyRecord(signerSeed: signerSeed, paramsJson: paramsJson)
    }

    /// Core `robotics_verify_safety_record` through the UniFFI binding.
    public static func verifySafetyRecord(credentialJson: String, publicKey: Data, entriesJson: String?, issuerDid: String?, nowIso: String?) throws -> String {
        try VouchCore.roboticsVerifySafetyRecord(credentialJson: credentialJson, publicKey: publicKey, entriesJson: entriesJson, issuerDid: issuerDid, nowIso: nowIso)
    }

    /// Core `robotics_hash_frame` through the UniFFI binding.
    public static func hashFrame(frame: Data) -> String {
        VouchCore.roboticsHashFrame(frame: frame)
    }

    /// Core `robotics_perception_record` through the UniFFI binding.
    public static func perceptionRecord(paramsJson: String) throws -> String {
        try VouchCore.roboticsPerceptionRecord(paramsJson: paramsJson)
    }

    /// Core `robotics_verify_perception_log` through the UniFFI binding.
    public static func verifyPerceptionLog(entriesJson: String, genesisPrevHash: String?) throws -> String {
        try VouchCore.roboticsVerifyPerceptionLog(entriesJson: entriesJson, genesisPrevHash: genesisPrevHash)
    }

    /// Core `robotics_build_perception` through the UniFFI binding.
    public static func buildPerception(robotSeed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildPerception(robotSeed: robotSeed, paramsJson: paramsJson)
    }

    /// Core `robotics_verify_perception` through the UniFFI binding.
    public static func verifyPerception(credentialJson: String, publicKey: Data, frameMb: String?, issuerDid: String?, nowIso: String?) throws -> String {
        try VouchCore.roboticsVerifyPerception(credentialJson: credentialJson, publicKey: publicKey, frameMb: frameMb, issuerDid: issuerDid, nowIso: nowIso)
    }

    /// Core `robotics_build_lease` through the UniFFI binding.
    public static func buildLease(signerSeed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildLease(signerSeed: signerSeed, paramsJson: paramsJson)
    }

    /// Core `robotics_verify_lease` through the UniFFI binding.
    public static func verifyLease(credentialJson: String, publicKey: Data, nowIso: String?, parentScopeJson: String?, issuerDid: String?, expectedRobot: String) throws -> String {
        try VouchCore.roboticsVerifyLease(credentialJson: credentialJson, publicKey: publicKey, nowIso: nowIso, parentScopeJson: parentScopeJson, issuerDid: issuerDid, expectedRobot: expectedRobot)
    }

    /// Core `robotics_lease_permits` through the UniFFI binding.
    public static func leasePermits(paramsJson: String) throws -> Bool {
        try VouchCore.roboticsLeasePermits(paramsJson: paramsJson)
    }

    /// Core `robotics_build_action_approval` through the UniFFI binding.
    public static func buildActionApproval(approverSeed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildActionApproval(approverSeed: approverSeed, paramsJson: paramsJson)
    }

    /// Core `robotics_build_safety_evidence` through the UniFFI binding.
    public static func buildSafetyEvidence(robotSeed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildSafetyEvidence(robotSeed: robotSeed, paramsJson: paramsJson)
    }

    /// Core `robotics_verify_safety_evidence` through the UniFFI binding.
    public static func verifySafetyEvidence(credentialJson: String, robotPublicKey: Data, entriesJson: String, issuerDid: String?) throws -> String {
        try VouchCore.roboticsVerifySafetyEvidence(credentialJson: credentialJson, robotPublicKey: robotPublicKey, entriesJson: entriesJson, issuerDid: issuerDid)
    }

    /// Core `robotics_verify_action_authorization` through the UniFFI binding.
    public static func verifyActionAuthorization(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyActionAuthorization(paramsJson: paramsJson)
    }

    /// Core `robotics_build_ownership_transfer` through the UniFFI binding.
    public static func buildOwnershipTransfer(currentOwnerSeed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildOwnershipTransfer(currentOwnerSeed: currentOwnerSeed, paramsJson: paramsJson)
    }

    /// Core `robotics_verify_ownership_transfer` through the UniFFI binding.
    public static func verifyOwnershipTransfer(credentialJson: String, publicKey: Data, issuerDid: String?, robotDid: String?, nowIso: String?) throws -> String {
        try VouchCore.roboticsVerifyOwnershipTransfer(credentialJson: credentialJson, publicKey: publicKey, issuerDid: issuerDid, robotDid: robotDid, nowIso: nowIso)
    }

    /// Core `robotics_verify_custody_chain` through the UniFFI binding.
    public static func verifyCustodyChain(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyCustodyChain(paramsJson: paramsJson)
    }

    /// Core `robotics_build_key_rotation` through the UniFFI binding.
    public static func buildKeyRotation(oldKeySeed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildKeyRotation(oldKeySeed: oldKeySeed, paramsJson: paramsJson)
    }

    /// Core `robotics_verify_key_rotation` through the UniFFI binding.
    public static func verifyKeyRotation(credentialJson: String, oldPublicKey: Data, robotDid: String?, nowIso: String?) throws -> String {
        try VouchCore.roboticsVerifyKeyRotation(credentialJson: credentialJson, oldPublicKey: oldPublicKey, robotDid: robotDid, nowIso: nowIso)
    }

    /// Core `robotics_verify_key_history` through the UniFFI binding.
    public static func verifyKeyHistory(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyKeyHistory(paramsJson: paramsJson)
    }

    /// Core `robotics_build_decommission` through the UniFFI binding.
    public static func buildDecommission(signerSeed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildDecommission(signerSeed: signerSeed, paramsJson: paramsJson)
    }

    /// Core `robotics_verify_decommission` through the UniFFI binding.
    public static func verifyDecommission(credentialJson: String, publicKey: Data, trustedAuthoritiesJson: String?, issuerDid: String?, nowIso: String?) throws -> String {
        try VouchCore.roboticsVerifyDecommission(credentialJson: credentialJson, publicKey: publicKey, trustedAuthoritiesJson: trustedAuthoritiesJson, issuerDid: issuerDid, nowIso: nowIso)
    }

    /// Core `robotics_report_digest` through the UniFFI binding.
    public static func reportDigest(reportJson: String) throws -> String {
        try VouchCore.roboticsReportDigest(reportJson: reportJson)
    }

    /// Core `robotics_is_pq` through the UniFFI binding.
    public static func isPq(credentialJson: String) throws -> Bool {
        try VouchCore.roboticsIsPq(credentialJson: credentialJson)
    }

    /// Core `robotics_verify_pq` through the UniFFI binding.
    public static func verifyPq(credentialJson: String, ed25519Public: Data, mldsa44Public: Data) throws -> Bool {
        try VouchCore.roboticsVerifyPq(credentialJson: credentialJson, ed25519Public: ed25519Public, mldsa44Public: mldsa44Public)
    }

    /// Core `robotics_migrate_to_pq` through the UniFFI binding.
    public static func migrateToPq(credentialJson: String, ed25519Seed: Data, mldsaSecret: Data, mldsaPublic: Data, created: String) throws -> String {
        try VouchCore.roboticsMigrateToPq(credentialJson: credentialJson, ed25519Seed: ed25519Seed, mldsaSecret: mldsaSecret, mldsaPublic: mldsaPublic, created: created)
    }

    /// Core `robotics_build_embodiment` through the UniFFI binding.
    public static func buildEmbodiment(agentSeed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildEmbodiment(agentSeed: agentSeed, paramsJson: paramsJson)
    }

    /// Core `robotics_verify_embodiment` through the UniFFI binding.
    public static func verifyEmbodiment(credentialJson: String, agentPublicKey: Data, issuerDid: String?, nowIso: String?) throws -> String {
        try VouchCore.roboticsVerifyEmbodiment(credentialJson: credentialJson, agentPublicKey: agentPublicKey, issuerDid: issuerDid, nowIso: nowIso)
    }

    /// Core `robotics_check_no_fork` through the UniFFI binding.
    public static func checkNoFork(paramsJson: String) throws -> String {
        try VouchCore.roboticsCheckNoFork(paramsJson: paramsJson)
    }

    /// Any robotics facade by name, for example the segment entry points
    /// `verify_log_segment`, `finish_log_segments`, `finish_log_segments_head`
    /// and `check_no_fork_segment`. The request holds the facade's arguments in camelCase.
    public static func call(name: String, requestJson: String) throws -> String {
        try VouchCore.roboticsCall(name: name, requestJson: requestJson)
    }

    /// `call` with the host's limits for the log and history facades (0 keeps the
    /// default of 64 MiB and 1,000,000 items; refused above 1 GiB and 50,000,000).
    public static func callLimited(name: String, requestJson: String, maxInputBytes: UInt64, maxItems: UInt64) throws -> String {
        try VouchCore.roboticsCallLimited(name: name, requestJson: requestJson, maxInputBytes: maxInputBytes, maxItems: maxItems)
    }

    /// Core `robotics_build_handoff` through the UniFFI binding.
    public static func buildHandoff(receiverSeed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildHandoff(receiverSeed: receiverSeed, paramsJson: paramsJson)
    }

    /// Core `robotics_verify_handoff` through the UniFFI binding.
    public static func verifyHandoff(credentialJson: String, receiverPublicKey: Data, issuerDid: String?, nowIso: String?) throws -> String {
        try VouchCore.roboticsVerifyHandoff(credentialJson: credentialJson, receiverPublicKey: receiverPublicKey, issuerDid: issuerDid, nowIso: nowIso)
    }

    /// Core `robotics_holder_at` through the UniFFI binding.
    public static func holderAt(paramsJson: String) throws -> String {
        try VouchCore.roboticsHolderAt(paramsJson: paramsJson)
    }

    /// Core `robotics_locate_condition_change` through the UniFFI binding.
    public static func locateConditionChange(paramsJson: String) throws -> String {
        try VouchCore.roboticsLocateConditionChange(paramsJson: paramsJson)
    }

    /// Core `robotics_build_access_grant` through the UniFFI binding.
    public static func buildAccessGrant(operatorSeed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildAccessGrant(operatorSeed: operatorSeed, paramsJson: paramsJson)
    }

    /// Core `robotics_verify_access_grant` through the UniFFI binding.
    public static func verifyAccessGrant(credentialJson: String, operatorPublicKey: Data) throws -> String {
        try VouchCore.roboticsVerifyAccessGrant(credentialJson: credentialJson, operatorPublicKey: operatorPublicKey)
    }

    /// Core `robotics_build_access_request` through the UniFFI binding.
    public static func buildAccessRequest(robotSeed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildAccessRequest(robotSeed: robotSeed, paramsJson: paramsJson)
    }

    /// Core `robotics_attenuates_grant` through the UniFFI binding.
    public static func attenuatesGrant(paramsJson: String) throws -> String {
        try VouchCore.roboticsAttenuatesGrant(paramsJson: paramsJson)
    }

    /// Core `robotics_fusion_inputs_digest` through the UniFFI binding.
    public static func fusionInputsDigest(paramsJson: String) throws -> String {
        try VouchCore.roboticsFusionInputsDigest(paramsJson: paramsJson)
    }

    /// Core `robotics_hash_fused_output` through the UniFFI binding.
    public static func hashFusedOutput(output: Data) -> String {
        VouchCore.roboticsHashFusedOutput(output: output)
    }

    /// Core `robotics_build_fused_attestation` through the UniFFI binding.
    public static func buildFusedAttestation(robotSeed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildFusedAttestation(robotSeed: robotSeed, paramsJson: paramsJson)
    }

    /// Core `robotics_verify_fusion_inputs` through the UniFFI binding.
    public static func verifyFusionInputs(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyFusionInputs(paramsJson: paramsJson)
    }

    /// Core `robotics_build_wear_attestation` through the UniFFI binding.
    public static func buildWearAttestation(robotSeed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildWearAttestation(robotSeed: robotSeed, paramsJson: paramsJson)
    }

    /// Core `robotics_verify_wear_chain` through the UniFFI binding.
    public static func verifyWearChain(paramsJson: String, publicKey: Data) throws -> String {
        try VouchCore.roboticsVerifyWearChain(paramsJson: paramsJson, publicKey: publicKey)
    }

    /// Core `robotics_hash_capture` through the UniFFI binding.
    public static func hashCapture(capture: Data) -> String {
        VouchCore.roboticsHashCapture(capture: capture)
    }

    /// Core `robotics_build_consent_token` through the UniFFI binding.
    public static func buildConsentToken(bystanderSeed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildConsentToken(bystanderSeed: bystanderSeed, paramsJson: paramsJson)
    }

    /// Core `robotics_verify_consent_token` through the UniFFI binding.
    public static func verifyConsentToken(paramsJson: String, bystanderPublicKey: Data) throws -> String {
        try VouchCore.roboticsVerifyConsentToken(paramsJson: paramsJson, bystanderPublicKey: bystanderPublicKey)
    }

    /// Core `robotics_build_consent_evidence` through the UniFFI binding.
    public static func buildConsentEvidence(robotSeed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildConsentEvidence(robotSeed: robotSeed, paramsJson: paramsJson)
    }

    /// Verify a decoded passport JSON object (`verifyPassport` takes the URI form). Returns the passport summary JSON.
    public static func verifyPassportJson(passportJson: String, publicKey: Data, nowIso: String, issuerDid: String?) throws -> String {
        try VouchCore.roboticsVerifyPassport(passportJson: passportJson, publicKey: publicKey, nowIso: nowIso, issuerDid: issuerDid)
    }

    /// Core `robotics_build_revocation_accumulator_root` through the UniFFI binding.
    public static func buildRevocationAccumulatorRoot(seed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildRevocationAccumulatorRoot(seed: seed, paramsJson: paramsJson)
    }

    /// Core `robotics_build_conditional_revocation` through the UniFFI binding.
    public static func buildConditionalRevocation(seed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildConditionalRevocation(seed: seed, paramsJson: paramsJson)
    }

    /// Core `robotics_build_revocation_renewal` through the UniFFI binding.
    public static func buildRevocationRenewal(seed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildRevocationRenewal(seed: seed, paramsJson: paramsJson)
    }

    /// Core `robotics_bind_credential_to_bundle` through the UniFFI binding.
    public static func bindCredentialToBundle(seed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBindCredentialToBundle(seed: seed, paramsJson: paramsJson)
    }

    /// Core `robotics_build_custody_transfer` through the UniFFI binding.
    public static func buildCustodyTransfer(seed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildCustodyTransfer(seed: seed, paramsJson: paramsJson)
    }

    /// Core `robotics_build_time_quality_attestation` through the UniFFI binding.
    public static func buildTimeQualityAttestation(seed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildTimeQualityAttestation(seed: seed, paramsJson: paramsJson)
    }

    /// Core `robotics_build_autonomy_schedule` through the UniFFI binding.
    public static func buildAutonomySchedule(seed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildAutonomySchedule(seed: seed, paramsJson: paramsJson)
    }

    /// Core `robotics_build_integrity_risk_attestation` through the UniFFI binding.
    public static func buildIntegrityRiskAttestation(seed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildIntegrityRiskAttestation(seed: seed, paramsJson: paramsJson)
    }

    /// Core `robotics_build_freshness_token` through the UniFFI binding.
    public static func buildFreshnessToken(seed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildFreshnessToken(seed: seed, paramsJson: paramsJson)
    }

    /// Core `robotics_build_geoscoped_grant` through the UniFFI binding.
    public static func buildGeoscopedGrant(seed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildGeoscopedGrant(seed: seed, paramsJson: paramsJson)
    }

    /// Core `robotics_build_range_observation` through the UniFFI binding.
    public static func buildRangeObservation(seed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildRangeObservation(seed: seed, paramsJson: paramsJson)
    }

    /// Core `robotics_build_proof_of_location` through the UniFFI binding.
    public static func buildProofOfLocation(seed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildProofOfLocation(seed: seed, paramsJson: paramsJson)
    }

    /// Core `robotics_build_beam_presence` through the UniFFI binding.
    public static func buildBeamPresence(seed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildBeamPresence(seed: seed, paramsJson: paramsJson)
    }

    /// Core `robotics_build_perception_claim` through the UniFFI binding.
    public static func buildPerceptionClaim(seed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildPerceptionClaim(seed: seed, paramsJson: paramsJson)
    }

    /// Core `robotics_build_interaction_attestation` through the UniFFI binding.
    public static func buildInteractionAttestation(seed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildInteractionAttestation(seed: seed, paramsJson: paramsJson)
    }

    /// Core `robotics_build_presence_attestation` through the UniFFI binding.
    public static func buildPresenceAttestation(seed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildPresenceAttestation(seed: seed, paramsJson: paramsJson)
    }

    /// Core `robotics_build_distress_attestation` through the UniFFI binding.
    public static func buildDistressAttestation(seed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildDistressAttestation(seed: seed, paramsJson: paramsJson)
    }

    /// Core `robotics_build_trust_state_update` through the UniFFI binding.
    public static func buildTrustStateUpdate(seed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildTrustStateUpdate(seed: seed, paramsJson: paramsJson)
    }

    /// Core `robotics_build_key_continuity_predelegation` through the UniFFI binding.
    public static func buildKeyContinuityPredelegation(seed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildKeyContinuityPredelegation(seed: seed, paramsJson: paramsJson)
    }

    /// Core `robotics_build_continuity_approval` through the UniFFI binding.
    public static func buildContinuityApproval(seed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildContinuityApproval(seed: seed, paramsJson: paramsJson)
    }

    /// Core `robotics_build_robot_identity` through the UniFFI binding.
    public static func buildRobotIdentity(seed: Data, paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildRobotIdentity(seed: seed, paramsJson: paramsJson)
    }

    /// Core `robotics_sparse_merkle_root` through the UniFFI binding.
    public static func sparseMerkleRoot(paramsJson: String) throws -> String {
        try VouchCore.roboticsSparseMerkleRoot(paramsJson: paramsJson)
    }

    /// Core `robotics_build_non_revocation_proof` through the UniFFI binding.
    public static func buildNonRevocationProof(paramsJson: String) throws -> String {
        try VouchCore.roboticsBuildNonRevocationProof(paramsJson: paramsJson)
    }

    /// Core `robotics_verify_non_revocation_proof` through the UniFFI binding.
    public static func verifyNonRevocationProof(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyNonRevocationProof(paramsJson: paramsJson)
    }

    /// Core `robotics_verify_conditional_revocation` through the UniFFI binding.
    public static func verifyConditionalRevocation(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyConditionalRevocation(paramsJson: paramsJson)
    }

    /// Core `robotics_conditional_revocation_active` through the UniFFI binding.
    public static func conditionalRevocationActive(paramsJson: String) throws -> String {
        try VouchCore.roboticsConditionalRevocationActive(paramsJson: paramsJson)
    }

    /// Core `robotics_verify_non_revocation` through the UniFFI binding.
    public static func verifyNonRevocation(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyNonRevocation(paramsJson: paramsJson)
    }

    /// Core `robotics_verify_bundle_trust` through the UniFFI binding.
    public static func verifyBundleTrust(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyBundleTrust(paramsJson: paramsJson)
    }

    /// Core `robotics_verify_custody_transfer` through the UniFFI binding.
    public static func verifyCustodyTransfer(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyCustodyTransfer(paramsJson: paramsJson)
    }

    /// Core `robotics_custody_chain_ok` through the UniFFI binding.
    public static func custodyChainOk(paramsJson: String) throws -> String {
        try VouchCore.roboticsCustodyChainOk(paramsJson: paramsJson)
    }

    /// Core `robotics_verify_time_quality_attestation` through the UniFFI binding.
    public static func verifyTimeQualityAttestation(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyTimeQualityAttestation(paramsJson: paramsJson)
    }

    /// Core `robotics_time_quality_permits` through the UniFFI binding.
    public static func timeQualityPermits(paramsJson: String) throws -> String {
        try VouchCore.roboticsTimeQualityPermits(paramsJson: paramsJson)
    }

    /// Core `robotics_schedule_problem` through the UniFFI binding.
    public static func scheduleProblem(paramsJson: String) throws -> String {
        try VouchCore.roboticsScheduleProblem(paramsJson: paramsJson)
    }

    /// Core `robotics_verify_autonomy_schedule` through the UniFFI binding.
    public static func verifyAutonomySchedule(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyAutonomySchedule(paramsJson: paramsJson)
    }

    /// Core `robotics_select_envelope` through the UniFFI binding.
    public static func selectEnvelope(paramsJson: String) throws -> String {
        try VouchCore.roboticsSelectEnvelope(paramsJson: paramsJson)
    }

    /// Core `robotics_autonomy_permits` through the UniFFI binding.
    public static func autonomyPermits(paramsJson: String) throws -> String {
        try VouchCore.roboticsAutonomyPermits(paramsJson: paramsJson)
    }

    /// Core `robotics_integrity_attestation_hash` through the UniFFI binding.
    public static func integrityAttestationHash(paramsJson: String) throws -> String {
        try VouchCore.roboticsIntegrityAttestationHash(paramsJson: paramsJson)
    }

    /// Core `robotics_verify_integrity_risk_attestation` through the UniFFI binding.
    public static func verifyIntegrityRiskAttestation(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyIntegrityRiskAttestation(paramsJson: paramsJson)
    }

    /// Core `robotics_verify_integrity_chain` through the UniFFI binding.
    public static func verifyIntegrityChain(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyIntegrityChain(paramsJson: paramsJson)
    }

    /// Core `robotics_integrity_authority_level` through the UniFFI binding.
    public static func integrityAuthorityLevel(paramsJson: String) throws -> String {
        try VouchCore.roboticsIntegrityAuthorityLevel(paramsJson: paramsJson)
    }

    /// Core `robotics_verify_freshness_token` through the UniFFI binding.
    public static func verifyFreshnessToken(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyFreshnessToken(paramsJson: paramsJson)
    }

    /// Core `robotics_epoch_gap_budget` through the UniFFI binding.
    public static func epochGapBudget(paramsJson: String) throws -> String {
        try VouchCore.roboticsEpochGapBudget(paramsJson: paramsJson)
    }

    /// Core `robotics_epoch_acceptable` through the UniFFI binding.
    public static func epochAcceptable(paramsJson: String) throws -> String {
        try VouchCore.roboticsEpochAcceptable(paramsJson: paramsJson)
    }

    /// Core `robotics_nonce_acceptable` through the UniFFI binding.
    public static func nonceAcceptable(paramsJson: String) throws -> String {
        try VouchCore.roboticsNonceAcceptable(paramsJson: paramsJson)
    }

    /// Core `robotics_decay_weight` through the UniFFI binding.
    public static func decayWeight(paramsJson: String) throws -> String {
        try VouchCore.roboticsDecayWeight(paramsJson: paramsJson)
    }

    /// Core `robotics_decay_permits` through the UniFFI binding.
    public static func decayPermits(paramsJson: String) throws -> String {
        try VouchCore.roboticsDecayPermits(paramsJson: paramsJson)
    }

    /// Core `robotics_region_contains` through the UniFFI binding.
    public static func regionContains(paramsJson: String) throws -> String {
        try VouchCore.roboticsRegionContains(paramsJson: paramsJson)
    }

    /// Core `robotics_region_attenuates` through the UniFFI binding.
    public static func regionAttenuates(paramsJson: String) throws -> String {
        try VouchCore.roboticsRegionAttenuates(paramsJson: paramsJson)
    }

    /// Core `robotics_verify_geoscoped_grant` through the UniFFI binding.
    public static func verifyGeoscopedGrant(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyGeoscopedGrant(paramsJson: paramsJson)
    }

    /// Core `robotics_geoscope_permits` through the UniFFI binding.
    public static func geoscopePermits(paramsJson: String) throws -> String {
        try VouchCore.roboticsGeoscopePermits(paramsJson: paramsJson)
    }

    /// Core `robotics_verify_range_observation` through the UniFFI binding.
    public static func verifyRangeObservation(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyRangeObservation(paramsJson: paramsJson)
    }

    /// Core `robotics_count_consistent` through the UniFFI binding.
    public static func countConsistent(paramsJson: String) throws -> String {
        try VouchCore.roboticsCountConsistent(paramsJson: paramsJson)
    }

    /// Core `robotics_location_confirmed` through the UniFFI binding.
    public static func locationConfirmed(paramsJson: String) throws -> String {
        try VouchCore.roboticsLocationConfirmed(paramsJson: paramsJson)
    }

    /// Core `robotics_kinematically_reachable` through the UniFFI binding.
    public static func kinematicallyReachable(paramsJson: String) throws -> String {
        try VouchCore.roboticsKinematicallyReachable(paramsJson: paramsJson)
    }

    /// Core `robotics_within_beam` through the UniFFI binding.
    public static func withinBeam(paramsJson: String) throws -> String {
        try VouchCore.roboticsWithinBeam(paramsJson: paramsJson)
    }

    /// Core `robotics_verify_beam_presence` through the UniFFI binding.
    public static func verifyBeamPresence(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyBeamPresence(paramsJson: paramsJson)
    }

    /// Core `robotics_propagate_two_body` through the UniFFI binding.
    public static func propagateTwoBody(paramsJson: String) throws -> String {
        try VouchCore.roboticsPropagateTwoBody(paramsJson: paramsJson)
    }

    /// Core `robotics_reachable_two_body` through the UniFFI binding.
    public static func reachableTwoBody(paramsJson: String) throws -> String {
        try VouchCore.roboticsReachableTwoBody(paramsJson: paramsJson)
    }

    /// Core `robotics_verify_perception_claim` through the UniFFI binding.
    public static func verifyPerceptionClaim(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyPerceptionClaim(paramsJson: paramsJson)
    }

    /// Core `robotics_cross_check_perception` through the UniFFI binding.
    public static func crossCheckPerception(paramsJson: String) throws -> String {
        try VouchCore.roboticsCrossCheckPerception(paramsJson: paramsJson)
    }

    /// Core `robotics_verify_interaction_attestation` through the UniFFI binding.
    public static func verifyInteractionAttestation(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyInteractionAttestation(paramsJson: paramsJson)
    }

    /// Core `robotics_node_standing` through the UniFFI binding.
    public static func nodeStanding(paramsJson: String) throws -> String {
        try VouchCore.roboticsNodeStanding(paramsJson: paramsJson)
    }

    /// Core `robotics_expected_range_m` through the UniFFI binding.
    public static func expectedRangeM(paramsJson: String) throws -> String {
        try VouchCore.roboticsExpectedRangeM(paramsJson: paramsJson)
    }

    /// Core `robotics_radial_velocity_mps` through the UniFFI binding.
    public static func radialVelocityMps(paramsJson: String) throws -> String {
        try VouchCore.roboticsRadialVelocityMps(paramsJson: paramsJson)
    }

    /// Core `robotics_expected_doppler_hz` through the UniFFI binding.
    public static func expectedDopplerHz(paramsJson: String) throws -> String {
        try VouchCore.roboticsExpectedDopplerHz(paramsJson: paramsJson)
    }

    /// Core `robotics_check_presence` through the UniFFI binding.
    public static func checkPresence(paramsJson: String) throws -> String {
        try VouchCore.roboticsCheckPresence(paramsJson: paramsJson)
    }

    /// Core `robotics_verify_presence_attestation` through the UniFFI binding.
    public static func verifyPresenceAttestation(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyPresenceAttestation(paramsJson: paramsJson)
    }

    /// Core `robotics_provenance_attestation_id` through the UniFFI binding.
    public static func provenanceAttestationId(paramsJson: String) throws -> String {
        try VouchCore.roboticsProvenanceAttestationId(paramsJson: paramsJson)
    }

    /// Core `robotics_verify_provenance_chain` through the UniFFI binding.
    public static func verifyProvenanceChain(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyProvenanceChain(paramsJson: paramsJson)
    }

    /// Core `robotics_verify_distress_attestation` through the UniFFI binding.
    public static func verifyDistressAttestation(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyDistressAttestation(paramsJson: paramsJson)
    }

    /// Core `robotics_is_quarantined` through the UniFFI binding.
    public static func isQuarantined(paramsJson: String) throws -> String {
        try VouchCore.roboticsIsQuarantined(paramsJson: paramsJson)
    }

    /// Core `robotics_verify_trust_state_update` through the UniFFI binding.
    public static func verifyTrustStateUpdate(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyTrustStateUpdate(paramsJson: paramsJson)
    }

    /// Core `robotics_accept_trust_state_update` through the UniFFI binding.
    public static func acceptTrustStateUpdate(paramsJson: String) throws -> String {
        try VouchCore.roboticsAcceptTrustStateUpdate(paramsJson: paramsJson)
    }

    /// Core `robotics_verify_key_continuity` through the UniFFI binding.
    public static func verifyKeyContinuity(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyKeyContinuity(paramsJson: paramsJson)
    }

    /// Core `robotics_preserves_or_narrows` through the UniFFI binding.
    public static func preservesOrNarrows(paramsJson: String) throws -> String {
        try VouchCore.roboticsPreservesOrNarrows(paramsJson: paramsJson)
    }

    /// Core `robotics_verify_robot_identity_chain` through the UniFFI binding.
    public static func verifyRobotIdentityChain(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyRobotIdentityChain(paramsJson: paramsJson)
    }

    /// Core `robotics_verify_chain_against_head` through the UniFFI binding.
    public static func verifyChainAgainstHead(paramsJson: String) throws -> String {
        try VouchCore.roboticsVerifyChainAgainstHead(paramsJson: paramsJson)
    }

    /// Core `robotics_validate_safety_summary` through the UniFFI binding.
    public static func validateSafetySummary(paramsJson: String) throws -> String {
        try VouchCore.roboticsValidateSafetySummary(paramsJson: paramsJson)
    }

    // MARK: Shared names
    //
    // Python, TypeScript and Go use these longer names. Each one calls the
    // function named in its comment, so both names give the same answer.

    /// A JSON object from the caller, read by the core's own JSON reader before it
    /// goes into a request: exactly one object, no key named twice, no zero byte.
    /// So one part can never close the request early and add members of its own.
    private static func objectPart(_ text: String, _ name: String) throws -> String {
        if text.unicodeScalars.contains("\u{0}") {
            throw CoreError.Core(message: "\(name) must not hold a zero byte")
        }
        do {
            try VouchCore.checkJsonNoDuplicates(text: text)
        } catch CoreError.Core(let message) {
            throw CoreError.Core(message: "\(name) is not valid JSON: \(message)")
        }
        let first = text.unicodeScalars.first { !" \t\r\n".unicodeScalars.contains($0) }
        if first != "{" {
            throw CoreError.Core(message: "\(name) must be a JSON object")
        }
        return text
    }

    /// A JSON string holding `value`.
    private static func stringPart(_ value: String) -> String {
        var out = "\""
        for scalar in value.unicodeScalars {
            switch scalar {
            case "\"": out += "\\\""
            case "\\": out += "\\\\"
            default:
                if scalar.value < 0x20 {
                    let hex = String(scalar.value, radix: 16)
                    out += "\\u" + String(repeating: "0", count: 4 - hex.count) + hex
                } else {
                    out.unicodeScalars.append(scalar)
                }
            }
        }
        return out + "\""
    }

    /// `mintIdentity`: the robot signs its own identity credential.
    public static func mintRobotIdentity(robotSeed: Data, paramsJson: String) throws -> String {
        try mintIdentity(robotSeed: robotSeed, paramsJson: paramsJson)
    }

    /// `verifyIdentity`.
    public static func verifyRobotIdentity(
        _ credentialJson: String,
        robotPublicKey: Data,
        issuerDid: String?,
        hardwareRootMb: String? = nil,
        now: String? = nil
    ) throws -> String {
        try verifyIdentity(
            credentialJson, robotPublicKey: robotPublicKey, issuerDid: issuerDid,
            hardwareRootMb: hardwareRootMb, now: now
        )
    }

    /// `buildRobotIdentity`: a maker signs a credential about a robot.
    public static func buildRobotIdentityCredential(seed: Data, paramsJson: String) throws -> String {
        try buildRobotIdentity(seed: seed, paramsJson: paramsJson)
    }

    /// `buildHeartbeat`.
    public static func buildRobotHeartbeat(robotSeed: Data, paramsJson: String) throws -> String {
        try buildHeartbeat(robotSeed: robotSeed, paramsJson: paramsJson)
    }

    /// `verifyHeartbeat`.
    public static func verifyRobotHeartbeat(credentialJson: String, robotPublicKey: Data, issuerDid: String?, nowIso: String?) throws -> String {
        try verifyHeartbeat(credentialJson: credentialJson, robotPublicKey: robotPublicKey, issuerDid: issuerDid, nowIso: nowIso)
    }

    /// `buildKillswitch`.
    public static func buildKillswitchCredential(authoritySeed: Data, paramsJson: String) throws -> String {
        try buildKillswitch(authoritySeed: authoritySeed, paramsJson: paramsJson)
    }

    /// `verifyKillswitch`.
    public static func verifyKillswitchCredential(credentialJson: String, publicKey: Data, trustedAuthoritiesJson: String?, issuerDid: String?, nowIso: String?) throws -> String {
        try verifyKillswitch(credentialJson: credentialJson, publicKey: publicKey, trustedAuthoritiesJson: trustedAuthoritiesJson, issuerDid: issuerDid, nowIso: nowIso)
    }

    /// `buildLease`.
    public static func buildDelegationLease(signerSeed: Data, paramsJson: String) throws -> String {
        try buildLease(signerSeed: signerSeed, paramsJson: paramsJson)
    }

    /// `verifyLease`.
    public static func verifyDelegationLease(credentialJson: String, publicKey: Data, nowIso: String?, parentScopeJson: String?, issuerDid: String?, expectedRobot: String) throws -> String {
        try verifyLease(credentialJson: credentialJson, publicKey: publicKey, nowIso: nowIso, parentScopeJson: parentScopeJson, issuerDid: issuerDid, expectedRobot: expectedRobot)
    }

    /// `buildPerception`.
    public static func buildPerceptionAttestation(robotSeed: Data, paramsJson: String) throws -> String {
        try buildPerception(robotSeed: robotSeed, paramsJson: paramsJson)
    }

    /// `verifyPerception`.
    public static func verifyPerceptionAttestation(credentialJson: String, publicKey: Data, frameMb: String?, issuerDid: String?, nowIso: String?) throws -> String {
        try verifyPerception(credentialJson: credentialJson, publicKey: publicKey, frameMb: frameMb, issuerDid: issuerDid, nowIso: nowIso)
    }

    /// `buildProvenance`.
    public static func buildProvenanceAttestation(signerSeed: Data, paramsJson: String) throws -> String {
        try buildProvenance(signerSeed: signerSeed, paramsJson: paramsJson)
    }

    /// `verifyProvenance`.
    public static func verifyProvenanceAttestation(attestationJson: String, publicKey: Data, configJson: String?, issuerDid: String?, nowIso: String?) throws -> String {
        try verifyProvenance(attestationJson: attestationJson, publicKey: publicKey, configJson: configJson, issuerDid: issuerDid, nowIso: nowIso)
    }

    /// `buildScope`.
    public static func buildPhysicalScopeCredential(signerSeed: Data, paramsJson: String) throws -> String {
        try buildScope(signerSeed: signerSeed, paramsJson: paramsJson)
    }

    /// `checkAction`: the scope credential's signature is checked first.
    public static func checkSignedPhysicalAction(
        scopeCredentialJson: String,
        actionJson: String,
        publicKey: Data,
        issuerDid: String?,
        robotDid: String? = nil,
        now: String? = nil
    ) throws -> String {
        try checkAction(
            scopeCredentialJson: scopeCredentialJson, actionJson: actionJson, publicKey: publicKey,
            issuerDid: issuerDid, robotDid: robotDid, now: now
        )
    }

    /// Check a physical action against a physical scope object you verified
    /// yourself. This checks NO signature: at a trust boundary use
    /// `checkSignedPhysicalAction`, which verifies the scope credential first.
    /// `scopeJson` is the physicalScope object (maxForceN, maxSpeedMps,
    /// maxSpeedNearHumansMps, allowedZones, shiftWindows). `actionJson` may hold
    /// forceN, speedMps, nearHumans, zone and timeHm. Leaving nearHumans out counts
    /// as a person near; send false to say no one is near. Returns JSON `{ok, reasons}`.
    public static func checkPhysicalAction(scopeJson: String, actionJson: String) throws -> String {
        let scope = try objectPart(scopeJson, "scopeJson")
        let action = try objectPart(actionJson, "actionJson")
        return try call(name: "check_physical_action_scope", requestJson: "{\"scope\":\(scope),\"action\":\(action)}")
    }

    /// `verifyPassport`: a scannable robot passport URI.
    public static func verifyPassportUri(uri: String, publicKey: Data, now: String, issuerDid: String?) throws -> String {
        try verifyPassport(uri: uri, publicKey: publicKey, now: now, issuerDid: issuerDid)
    }

    /// `attachStatus`. The credential comes first, then the seed.
    public static func attachCredentialStatus(credentialJson: String, signerSeed: Data, paramsJson: String) throws -> String {
        try attachStatus(credentialJson: credentialJson, signerSeed: signerSeed, paramsJson: paramsJson)
    }

    /// `buildStatusEntry`.
    public static func buildStatusListEntry(statusListCredential: String, statusListIndex: Int64, statusPurpose: String, entryId: String?) throws -> String {
        try buildStatusEntry(statusListCredential: statusListCredential, statusListIndex: statusListIndex, statusPurpose: statusPurpose, entryId: entryId)
    }

    /// Is the robot credential's status bit set in this status list (for
    /// example, revoked)? The list's own signature is always checked:
    /// `publicKeysJson` maps the list issuer's DID to its Ed25519 key in
    /// base64url, as `{"did:web:fleet.example.com": "..."}`. The list must be one
    /// the credential names and come from the credential's issuer. Any of these
    /// that fails, and a signature that does not verify, throws. False means the
    /// bit is clear, or the credential has no entry for that purpose. `now` is the
    /// moment to check the list's proof at (RFC 3339 UTC), or nil for the host
    /// clock. `checkStatus` reads the bit alone and checks no signature.
    public static func checkRobotCredentialStatus(
        credentialJson: String,
        statusListCredentialJson: String,
        publicKeysJson: String,
        statusPurpose: String = "revocation",
        now: String? = nil
    ) throws -> Bool {
        if statusPurpose.isEmpty {
            throw CoreError.Core(message: "statusPurpose must not be empty")
        }
        let credential = try objectPart(credentialJson, "credentialJson")
        let statusList = try objectPart(statusListCredentialJson, "statusListCredentialJson")
        let publicKeys = try objectPart(publicKeysJson, "publicKeysJson")
        var params = "{\"credential\":" + credential + ",\"statusList\":" + statusList
        params += ",\"publicKeys\":" + publicKeys + ",\"statusPurpose\":" + stringPart(statusPurpose)
        if let now = now, !now.isEmpty {
            params += ",\"now\":" + stringPart(now)
        }
        params += "}"
        let answer = try checkCredentialStatusSigned(paramsJson: params)
        if answer == "{\"result\":true}" { return true }
        if answer == "{\"result\":false}" { return false }
        throw CoreError.Core(message: "the core gave an answer that is not a status result")
    }

    /// `verifyChain`: the black-box log's hash chain.
    public static func verifyBlackboxChain(entriesJson: String, genesisPrevHash: String?) throws -> String {
        try verifyChain(entriesJson: entriesJson, genesisPrevHash: genesisPrevHash)
    }

    /// `summarizeSafety`.
    public static func summarizeEntries(entriesJson: String, head: String?) throws -> String {
        try summarizeSafety(entriesJson: entriesJson, head: head)
    }

    /// `blackboxAppend`.
    public static func blackboxAppendEntry(key: Data, seq: UInt64, event: String, payloadJson: String, timestamp: String, prevHash: String) throws -> String {
        try blackboxAppend(key: key, seq: seq, event: event, payloadJson: payloadJson, timestamp: timestamp, prevHash: prevHash)
    }

    /// `blackboxOpen`.
    public static func blackboxOpenEntry(entryJson: String, key: Data) throws -> String {
        try blackboxOpen(entryJson: entryJson, key: key)
    }

    /// `safetyAppend`.
    public static func safetyAppendEntry(paramsJson: String) throws -> String {
        try safetyAppend(paramsJson: paramsJson)
    }

    /// `perceptionRecord`.
    public static func perceptionRecordEntry(paramsJson: String) throws -> String {
        try perceptionRecord(paramsJson: paramsJson)
    }

    /// `verifyCustodyChain`: who owns the robot, sale by sale.
    public static func verifyOwnershipChain(paramsJson: String) throws -> String {
        try verifyCustodyChain(paramsJson: paramsJson)
    }

    /// The robot signs who owns it now and which sale it follows (a
    /// RobotCustodyHead). The robot signs one when it accepts a sale, and again
    /// when a verifier asks: pass the verifier's challenge so the answer cannot be
    /// replayed. params: {robotDid, owner, headTransferId?, challenge?,
    /// attestedAt?}; attestedAt is the host clock when left out. Returns the
    /// signed credential JSON.
    public static func buildCustodyHead(robotSeed: Data, paramsJson: String) throws -> String {
        let params = try objectPart(paramsJson, "paramsJson")
        // Base64 text needs no escaping inside a JSON string.
        let seed = robotSeed.base64EncodedString()
        return try call(name: "build_custody_head", requestJson: "{\"robotSeed\":\"\(seed)\",\"params\":\(params)}")
    }

    /// `buildCustodyHead`.
    public static func buildOwnershipHead(robotSeed: Data, paramsJson: String) throws -> String {
        try buildCustodyHead(robotSeed: robotSeed, paramsJson: paramsJson)
    }

    /// `buildCustodyTransfer`: a relay takes a data bundle in its care.
    public static func buildBundleCustodyTransfer(seed: Data, paramsJson: String) throws -> String {
        try buildCustodyTransfer(seed: seed, paramsJson: paramsJson)
    }

    /// `verifyCustodyTransfer`.
    public static func verifyBundleCustodyTransfer(paramsJson: String) throws -> String {
        try verifyCustodyTransfer(paramsJson: paramsJson)
    }

    /// `custodyChainOk`.
    public static func bundleCustodyChainOk(paramsJson: String) throws -> String {
        try custodyChainOk(paramsJson: paramsJson)
    }

    /// `signPq`: adds an Ed25519 and an ML-DSA-44 proof to a finished robot credential.
    public static func signRobotPostQuantum(
        _ credentialJson: String,
        ed25519Seed: Data,
        mldsaSecret: Data,
        mldsaPublic: Data,
        created: String
    ) throws -> String {
        try signPq(credentialJson, ed25519Seed: ed25519Seed, mldsaSecret: mldsaSecret, mldsaPublic: mldsaPublic, created: created)
    }

    /// `verifyPq`.
    public static func verifyRobotPostQuantum(credentialJson: String, ed25519Public: Data, mldsa44Public: Data) throws -> Bool {
        try verifyPq(credentialJson: credentialJson, ed25519Public: ed25519Public, mldsa44Public: mldsa44Public)
    }

    /// `isPq`.
    public static func isPostQuantum(credentialJson: String) throws -> Bool {
        try isPq(credentialJson: credentialJson)
    }

    /// `migrateToPq`.
    public static func migrateToPostQuantum(credentialJson: String, ed25519Seed: Data, mldsaSecret: Data, mldsaPublic: Data, created: String) throws -> String {
        try migrateToPq(credentialJson: credentialJson, ed25519Seed: ed25519Seed, mldsaSecret: mldsaSecret, mldsaPublic: mldsaPublic, created: created)
    }
}
