// Made from sdks/features.json by scripts/reference/check_features.py --write.
// It compiles only when every name exists.

import XCTest

import VouchCore

final class FeatureNamesTests: XCTestCase {
    func testEveryNameInTheFeatureListExists() {
        _ = AgentIdentity.self
        _ = AgentIdentity.sign(action:target:resource:validSeconds:)
        _ = AgentIdentity.verify(_:)
        _ = AuthorityEpochs.self
        _ = Guard.self
        _ = Guard.check(_:_:)
        _ = Guard.checkAgentCard(_:singleUse:)
        _ = Guard.checkOpenAIToolCall(_:credential:resource:amount:)
        _ = Guard.checkToolCall(_:resource:amount:inputSchema:schemaDefaults:)
        _ = Guard.self
        _ = GuardReason.self
        _ = HasuraWebhook.self
        _ = MemoryReplayStore.self
        _ = Policy.load(_:)
        _ = RevocationRegistry.self
        _ = Rules.allow(_:resource:target:did:tier:id:except:)
        _ = SpiffeBindings.self
        _ = Vouch.authorityStateRules(_:)
        _ = Vouch.canonicalize(_:)
        _ = Vouch.checkCredentialStatus(_:statusListsJson:issuerPublicKey:issuerMldsa44PublicKey:now:clockSkewSeconds:)
        _ = Vouch.didKey(fromEd25519:)
        _ = Vouch.help(forReason:detail:)
        _ = Vouch.issueCredential(_:)
        _ = Vouch.reasoningRules(_:)
        _ = Vouch.recoverySplitIdentity(_:threshold:shares:)
        _ = Vouch.sign(_:seed:verificationMethod:created:)
        _ = Vouch.slhdsa128Sign(secretKey:message:)
        _ = Vouch.thresholdSignShare(message:keyShareJson:noncesB64:commitmentsJson:)
        _ = Vouch.verifyDecision(_:)
        _ = Vouch.verifyDidWebvhLog(_:)
        _ = VouchCredentials.Credential.self
        _ = VouchFleet.DeviceRegistry.self
        _ = VouchRobotics.mintIdentity(robotSeed:paramsJson:)
        _ = encodeEd25519Multikey(publicKey:)
        _ = rootOfTrustRules(requestJson:)
        _ = signDual(credentialJson:ed25519Seed:mldsaSecret:mldsaPublic:ed25519Vm:mldsaVm:created:)
        _ = statusListRules(requestJson:)
        _ = timeRules(requestJson:)
        _ = verifyEquivocationProof(proofJson:publicKey:)
    }
}
