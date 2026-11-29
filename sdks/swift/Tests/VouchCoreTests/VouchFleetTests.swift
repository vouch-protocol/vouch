import XCTest

@testable import VouchCore

final class VouchFleetTests: XCTestCase {
    private func trustedRoot(_ root: VouchAgent) -> [String: Data] {
        [root.did: root.publicKey]
    }

    private func signDeviceAction(_ device: VouchAgent, grant: String, resource: String) throws -> String {
        let grantView = VouchCredentials.Credential(grant)
        return try device.sign(action: grantView.action!, target: grantView.target!, resource: resource)
    }

    func testEnrollAndVerifyChain() throws {
        let root = try VouchAgent.create(domain: "root.example")
        let device = try VouchAgent.create() // did:key

        let grant = try VouchFleet.enrollDevice(
            root: root, deviceDid: device.did, action: "charge", target: "api.bank", resource: "https://api.bank/invoices")
        let action = try signDeviceAction(device, grant: grant, resource: "https://api.bank/invoices/42")

        let result = VouchFleet.verifyDelegatedChain([grant, action], trustedRoots: trustedRoot(root))
        XCTAssertTrue(result.ok, result.reason ?? "")
        XCTAssertEqual(result.rootDid, root.did)
        XCTAssertEqual(result.leaf?.issuer, device.did)
        XCTAssertEqual(result.leaf?.resource, "https://api.bank/invoices/42")
    }

    func testUntrustedRootRejected() throws {
        let root = try VouchAgent.create(domain: "root.example")
        let device = try VouchAgent.create()
        let grant = try VouchFleet.enrollDevice(
            root: root, deviceDid: device.did, action: "charge", target: "api.bank", resource: "https://api.bank/invoices")
        let action = try signDeviceAction(device, grant: grant, resource: "https://api.bank/invoices/42")

        let result = VouchFleet.verifyDelegatedChain([grant, action], trustedRoots: [:])
        XCTAssertFalse(result.ok)
    }

    func testWrongDeviceIssuerRejected() throws {
        let root = try VouchAgent.create(domain: "root.example")
        let device = try VouchAgent.create()
        let impostor = try VouchAgent.create()
        let grant = try VouchFleet.enrollDevice(
            root: root, deviceDid: device.did, action: "charge", target: "api.bank", resource: "https://api.bank/invoices")
        let action = try signDeviceAction(impostor, grant: grant, resource: "https://api.bank/invoices/42")

        let result = VouchFleet.verifyDelegatedChain([grant, action], trustedRoots: trustedRoot(root))
        XCTAssertFalse(result.ok)
    }

    func testTamperedActionRejected() throws {
        let root = try VouchAgent.create(domain: "root.example")
        let device = try VouchAgent.create()
        let grant = try VouchFleet.enrollDevice(
            root: root, deviceDid: device.did, action: "charge", target: "api.bank", resource: "https://api.bank/invoices")
        let action = try signDeviceAction(device, grant: grant, resource: "https://api.bank/invoices/42")
            .replacingOccurrences(of: "invoices/42", with: "invoices/evil")

        let result = VouchFleet.verifyDelegatedChain([grant, action], trustedRoots: trustedRoot(root))
        XCTAssertFalse(result.ok)
    }

    func testLeafIntentPolicy() throws {
        let root = try VouchAgent.create(domain: "root.example")
        let device = try VouchAgent.create()
        let grant = try VouchFleet.enrollDevice(
            root: root, deviceDid: device.did, action: "charge", target: "api.bank", resource: "https://api.bank/invoices")
        let action = try signDeviceAction(device, grant: grant, resource: "https://api.bank/invoices/42")
        let roots = trustedRoot(root)

        let ok = VouchFleet.verifyDelegatedChain([grant, action], trustedRoots: roots, requireAction: "charge")
        XCTAssertTrue(ok.ok, ok.reason ?? "")

        let bad = VouchFleet.verifyDelegatedChain([grant, action], trustedRoots: roots, requireAction: "refund")
        XCTAssertFalse(bad.ok)
    }

    func testRevokedDeviceRejected() throws {
        let root = try VouchAgent.create(domain: "root.example")
        let device = try VouchAgent.create()
        let grant = try VouchFleet.enrollDevice(
            root: root, deviceDid: device.did, action: "charge", target: "api.bank", resource: "https://api.bank/invoices")
        let action = try signDeviceAction(device, grant: grant, resource: "https://api.bank/invoices/42")
        let roots = trustedRoot(root)

        let before = VouchFleet.verifyDelegatedChain([grant, action], trustedRoots: roots)
        XCTAssertTrue(before.ok, before.reason ?? "")

        let after = VouchFleet.verifyDelegatedChain(
            [grant, action], trustedRoots: roots, revoked: { $0 == device.did })
        XCTAssertFalse(after.ok)
    }

    func testDeviceRegistryTracksRevocation() throws {
        let root = try VouchAgent.create(domain: "root.example")
        let device = try VouchAgent.create()
        let grant = try VouchFleet.enrollDevice(
            root: root, deviceDid: device.did, action: "charge", target: "api.bank", resource: "https://api.bank/invoices")
        let action = try signDeviceAction(device, grant: grant, resource: "https://api.bank/invoices/42")
        let roots = trustedRoot(root)

        let registry = VouchFleet.DeviceRegistry()
        registry.enroll(device.did, grant: grant)
        XCTAssertEqual(registry.activeDevices().count, 1)

        let before = VouchFleet.verifyDelegatedChain(
            [grant, action], trustedRoots: roots, revoked: registry.isRevoked)
        XCTAssertTrue(before.ok, before.reason ?? "")

        registry.revoke(device.did)
        XCTAssertEqual(registry.activeDevices().count, 0)
        let after = VouchFleet.verifyDelegatedChain(
            [grant, action], trustedRoots: roots, revoked: registry.isRevoked)
        XCTAssertFalse(after.ok)
    }

    func testDidKeyLinkResolvesWithoutTrustMap() throws {
        let root = try VouchAgent.create(domain: "root.example")
        let device = try VouchAgent.create()
        let grant = try VouchFleet.enrollDevice(root: root, deviceDid: device.did, action: "read", target: "t", resource: "https://x/y")
        let action = try signDeviceAction(device, grant: grant, resource: "https://x/y/z")

        let result = VouchFleet.verifyDelegatedChain([grant, action], trustedRoots: trustedRoot(root))
        XCTAssertTrue(result.ok, result.reason ?? "")
    }

    func testSubGrantsMustNameTheCredentialBeforeThem() throws {
        // The binding rule runs before any credential is verified, so these
        // hand-written sub-grants are refused for their digest alone.
        let root = try VouchAgent.create(domain: "root.example")
        let device = try VouchAgent.create()
        let grant = try VouchFleet.enrollDevice(
            root: root, deviceDid: device.did, action: "read", target: "t", resource: "https://x/y")
        func sub(_ digest: String) -> String {
            #"{"issuer":"\#(device.did)","credentialSubject":{"parentGrantDigest":\#(digest)}}"#
        }
        let roots = trustedRoot(root)
        let wrong = VouchFleet.verifyDelegatedChain([grant, sub(#""uEiAwrong""#)], trustedRoots: roots)
        XCTAssertEqual(wrong.reason, "credential 1: delegation_parent_mismatch")
        let notString = VouchFleet.verifyDelegatedChain([grant, sub("null")], trustedRoots: roots)
        XCTAssertEqual(notString.reason, "credential 1: malformed_delegation")
        let first = VouchFleet.verifyDelegatedChain([sub(#""uEiAwrong""#), grant], trustedRoots: roots)
        XCTAssertEqual(first.reason, "credential 0: delegation_parent_mismatch")
        // The right digest passes the binding rule; the unsigned sub-grant then
        // fails its own verification.
        let digest = try Vouch.grantDigest(grant)
        let bound = sub("\"\(digest)\"")
        XCTAssertEqual(Vouch.presentedChainProblem([grant, bound]), "null")
        let unsigned = VouchFleet.verifyDelegatedChain([grant, bound], trustedRoots: roots)
        XCTAssertEqual(unsigned.reason, "credential 1 failed verification")
    }

    func testSharedFleetChainsMatchTheReference() throws {
        // test-vectors/delegation-chain/flat.json: bound chains (flat, or with an
        // older nested sub-grant) verify end to end with the fleet's roots as the
        // trusted starting points of each credential's own chain; unbound ones
        // are refused before any credential is verified.
        let url = Bundle.module.url(forResource: "flat", withExtension: "json")!
        let vector = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
        let fleet = vector["fleet"] as! [[String: Any]]
        XCTAssertGreaterThanOrEqual(fleet.count, 5)
        for c in fleet {
            let name = c["name"] as! String
            let creds = try (c["credentials"] as! [[String: Any]]).map {
                String(decoding: try JSONSerialization.data(withJSONObject: $0), as: UTF8.self)
            }
            var roots: [String: Data] = [:]
            for did in (c["trustedRoots"] as! [String: Any]).keys {
                roots[did] = VouchAgent.publicKeyForIssuer(did)
            }
            let result = VouchFleet.verifyDelegatedChain(creds, trustedRoots: roots)
            if let code = c["expected"] as? String {
                let index = (c["index"] as! NSNumber).intValue
                XCTAssertFalse(result.ok, name)
                XCTAssertEqual(result.reason, "credential \(index): \(code)", name)
            } else {
                XCTAssertEqual(Vouch.presentedChainProblem(creds), "null", name)
                XCTAssertTrue(result.ok, "\(name): \(result.reason ?? "")")
                XCTAssertNotNil(roots[result.rootDid ?? ""], name)
                let leaf = (c["credentials"] as! [[String: Any]]).last!
                XCTAssertEqual(result.leaf?.issuer, leaf["issuer"] as? String, name)
                XCTAssertFalse(VouchFleet.verifyDelegatedChain(creds, trustedRoots: [:]).ok, name)
            }
        }
    }
}
