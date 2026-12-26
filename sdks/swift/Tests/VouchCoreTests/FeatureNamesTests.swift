// Made from sdks/features.json by scripts/reference/check_features.py --write.
// It compiles only when every name exists.

import XCTest

import VouchCore

final class FeatureNamesTests: XCTestCase {
    func testEveryNameInTheFeatureListExists() {
        _ = AgentIdentity.self
        _ = AgentIdentity.sign(action:target:resource:validSeconds:)
        _ = AgentIdentity.verify(_:)
        _ = Attenuation.validateChain(_:options:)
        _ = DidKey.didKeyFromEd25519Public(_:)
        _ = Guard.self
        _ = Guard.check(_:_:)
        _ = Guard.checkToolCall(_:resource:amount:inputSchema:schemaDefaults:)
        _ = Guard.self
        _ = GuardReason.self
        _ = MemoryReplayStore.self
        _ = Multikey.encodeEd25519Public(_:)
        _ = Policy.checkRules(did:action:target:resource:chain:)
        _ = Policy.load(_:)
        _ = ProtocolTime.parseProtocolTime(_:)
        _ = RootOfTrust.verifyIdentityChain(identityCredential:recognizedIssuerCredential:trustedRoot:options:)
        _ = Rules.allow(_:resource:target:did:tier:id:except:)
        _ = SessionVoucher.verify(_:validatorKey:at:clockSkewSeconds:allowSelfIssued:subjectPublicKey:)
        _ = StatusList.self
        _ = Vouch.authorityStateRules(_:)
        _ = Vouch.canonicalize(_:)
        _ = Vouch.checkCredentialStatus(_:statusListsJson:issuerPublicKey:issuerMldsa44PublicKey:now:clockSkewSeconds:)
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
        _ = signDual(credentialJson:ed25519Seed:mldsaSecret:mldsaPublic:ed25519Vm:mldsaVm:created:)
        _ = verifyEquivocationProof(proofJson:publicKey:)
    }
}
