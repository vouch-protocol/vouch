// Made from sdks/features.json by scripts/reference/check_features.py --write.
// It compiles only when every name exists.

import XCTest

import VouchCore

final class FeatureNamesTests: XCTestCase {
    func testEveryNameInTheFeatureListExists() {
        _ = Accountability.commitOutcome(_:)
        _ = AgentIdentity.self
        _ = AgentIdentity.call(_:_:arguments:target:parentCredential:)
        _ = AgentIdentity.checkStructureOnly(_:expectedResource:clockSkewSeconds:)
        _ = AgentIdentity.delegate(to:action:target:resource:options:)
        _ = AgentIdentity.fromBackend(did:publicKey:sign:)
        _ = AgentIdentity.helper(_:options:)
        _ = AgentIdentity.issueReplica(action:target:resource:options:)
        _ = AgentIdentity.jobCard(_:to:tools:target:options:)
        _ = AgentIdentity.load(did:)
        _ = AgentIdentity.save(passphrase:keyDir:)
        _ = AgentIdentity.sign(action:target:resource:options:)
        _ = AgentIdentity.sign(action:target:resource:validSeconds:)
        _ = AgentIdentity.verify(_:)
        _ = AgentIdentity.verify(_:options:)
        _ = Attenuation.validateChain(_:options:)
        _ = Audit.self
        _ = AuditTrail.self
        _ = AuthorityEpochs.self
        _ = BudgetVerifier.self
        _ = CanaryChain.self
        _ = DidKey.didKeyFromEd25519Public(_:)
        _ = DidWebvh.createLog(seed:domain:path:now:)
        _ = Guard.self
        _ = Guard.callResource(_:template:)
        _ = Guard.check(_:_:)
        _ = Guard.checkAgentCard(_:singleUse:)
        _ = Guard.checkOpenAIToolCall(_:credential:resource:amount:)
        _ = Guard.checkToolCall(_:resource:amount:inputSchema:schemaDefaults:peerCertificate:)
        _ = Guard.self
        _ = GuardReason.self
        _ = HasuraWebhook.self
        _ = HeartbeatSession.self
        _ = LiveCosign.build(authority:epoch:status:nonce:created:sign:)
        _ = LivePass.verify(_:vitalsKey:at:clockSkewSeconds:allowSelfIssued:subjectPublicKey:)
        _ = MemoryReplayStore.self
        _ = Multikey.encodeEd25519Public(_:)
        _ = Pacing.buildCensus(_:enrollments:publicKeys:postQuantumJson:)
        _ = Pacing.paceEpoch(epoch:paceLambda:effectiveFrom:scope:classOverrides:statement:)
        _ = PacingCustody.admitWorkload(_:mandate:mandatePublicKey:providerDid:workloadId:period:magnitude:tally:admitted:now:postQuantumJson:postQuantum:)
        _ = PacingDisclosure.collectDisclosureRound(descriptor:commitments:reveals:participantPublicKeys:convenorPublicKey:logSize:log:evidence:allowAssertedOrdering:postQuantumJson:)
        _ = PacingDissent.registerConcern(concern:escrowPublicKey:registrySalt:blinding:)
        _ = PacingFuse.checkAdvancement(credential:operatorPublicKey:logRoot:registrationDigest:parameters:expectedIncrement:maxCheckpointInterval:postQuantumJson:)
        _ = PacingOrdering.provePosition(log:record:evidence:)
        _ = PacingOversight.authorizeOversightStep(_:stepId:computeMeasure:accumulation:ratio:ledger:policyReference:classFloors:now:postQuantum:)
        _ = PacingPrereg.decideStepAdmission(execution:registration:submittedConfiguration:operatorPublicKey:objections:objectionPublicKeys:now:supersededBy:log:registrationEvidence:firstSeen:minWindowSeconds:allowAssertedOrdering:postQuantumJson:)
        _ = PacingRecursion.checkPipelineStep(step:operatorPublicKey:graph:bound:classBounds:postQuantumJson:)
        _ = PacingRedline.checkRedlineOrdering(policy:measurement:operatorPublicKey:evaluatorPublicKey:operatorPublicKeys:operatorDid:log:logEntries:digestEntries:policyHistory:allowAssertedOrdering:postQuantumJson:)
        _ = PacingRestraint.attestRestraint(_:accounting:ceiling:quota:mode:openings:seedRoot:sampleSize:externalProof:totalOpening:now:postQuantumJson:postQuantum:)
        _ = Policy.checkRules(did:action:target:resource:chain:)
        _ = Policy.load(_:)
        _ = ProtocolTime.parseProtocolTime(_:)
        _ = Reasoning.commitIntent(_:)
        _ = Reasoning.signReasonedAction(_:)
        _ = Reasoning.verifyCapability(_:keyOf:revoked:)
        _ = ReputationEngine.self
        _ = RevocationRegistry.self
        _ = Revoking.self
        _ = RootOfTrust.verifyIdentityChain(identityCredential:recognizedIssuerCredential:trustedRoot:options:)
        _ = Rules.allow(_:resource:target:did:tier:id:except:)
        _ = Rules.trustKey(_:ed25519:mldsa:)
        _ = SidecarClient.self
        _ = SpiffeBindings.self
        _ = StatusList.self
        _ = TransportManager.self
        _ = Vitals.self
        _ = Vouch.attachProof(_:seed:verificationMethod:created:)
        _ = Vouch.authorityStateRules(_:)
        _ = Vouch.canonicalize(_:)
        _ = Vouch.checkCredentialStatus(_:statusListsJson:issuerPublicKey:issuerMldsaPublicKey:now:clockSkewSeconds:)
        _ = Vouch.help(forReason:detail:)
        _ = Vouch.recoverySplitIdentity(_:threshold:shares:)
        _ = Vouch.slhdsa128Sign(secretKey:message:)
        _ = Vouch.thresholdSignShare(message:keyShareJson:noncesB64:commitmentsJson:)
        _ = Vouch.verifyDidWebvhLog(_:)
        _ = VouchCredentials.Credential.self
        _ = VouchFetch.safeFetchJson(_:network:)
        _ = VouchFleet.DeviceRegistry.self
        _ = VouchMedia.signImageNative(_:seed:members:)
        _ = VouchRobotics.mintRobotIdentity(robotSeed:paramsJson:)
        _ = VouchTools.signTools(_:_:options:)
        _ = compileTask(_:assignment:standing:workerDid:target:validSeconds:workerEpoch:now:compiler:)
        _ = signDual(credentialJson:ed25519Seed:mldsaSecret:mldsaPublic:ed25519Vm:mldsaVm:created:)
        _ = verifyEquivocationProof(proofJson:publicKey:)
    }
}
