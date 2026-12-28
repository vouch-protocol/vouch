import XCTest

@testable import VouchCore

final class VouchFleetTests: XCTestCase {
    // These cases check the chain itself, with the Ed25519 proof alone; the
    // post-quantum ones are in PqGapsTests.
    private func chain(
        _ credentials: [String], trustedRoot: TrustedRoot, revoked: VouchFleet.RevocationCheck? = nil,
        requireAction: String? = nil, requirePostQuantum: Bool = false
    ) -> VouchFleet.ChainResult {
        VouchFleet.verifyDelegatedChain(
            credentials, trustedRoot: trustedRoot, revoked: revoked, requireAction: requireAction,
            requirePostQuantum: requirePostQuantum)
    }

    private func trustedRoot(_ root: AgentIdentity) -> [String: Data] {
        [root.did: root.publicKey]
    }

    private func signDeviceAction(_ device: AgentIdentity, grant: String, resource: String) throws -> String {
        let grantView = VouchCredentials.Credential(grant)
        return try device.sign(
            action: grantView.action!, target: grantView.target!, resource: resource,
            options: SignOptions(postQuantum: false))
    }

    func testEnrollAndVerifyChain() throws {
        let root = try AgentIdentity.create(domain: "root.example")
        let device = try AgentIdentity.create() // did:key

        let grant = try VouchFleet.enrollDevice(
            root: root, deviceDid: device.did, action: "charge", target: "api.bank", resource: "https://api.bank/invoices", postQuantum: false)
        let action = try signDeviceAction(device, grant: grant, resource: "https://api.bank/invoices/42")

        let result = chain([grant, action], trustedRoot: TrustedRoot(trustedRoot(root)))
        XCTAssertTrue(result.ok, result.reason ?? "")
        XCTAssertEqual(result.rootDid, root.did)
        XCTAssertEqual(result.leaf?.issuer, device.did)
        XCTAssertEqual(result.leaf?.resource, "https://api.bank/invoices/42")
    }

    func testUntrustedRootRejected() throws {
        let root = try AgentIdentity.create(domain: "root.example")
        let device = try AgentIdentity.create()
        let grant = try VouchFleet.enrollDevice(
            root: root, deviceDid: device.did, action: "charge", target: "api.bank", resource: "https://api.bank/invoices", postQuantum: false)
        let action = try signDeviceAction(device, grant: grant, resource: "https://api.bank/invoices/42")

        let result = chain([grant, action], trustedRoot: [:])
        XCTAssertFalse(result.ok)
    }

    func testWrongDeviceIssuerRejected() throws {
        let root = try AgentIdentity.create(domain: "root.example")
        let device = try AgentIdentity.create()
        let impostor = try AgentIdentity.create()
        let grant = try VouchFleet.enrollDevice(
            root: root, deviceDid: device.did, action: "charge", target: "api.bank", resource: "https://api.bank/invoices", postQuantum: false)
        let action = try signDeviceAction(impostor, grant: grant, resource: "https://api.bank/invoices/42")

        let result = chain([grant, action], trustedRoot: TrustedRoot(trustedRoot(root)))
        XCTAssertFalse(result.ok)
    }

    func testTamperedActionRejected() throws {
        let root = try AgentIdentity.create(domain: "root.example")
        let device = try AgentIdentity.create()
        let grant = try VouchFleet.enrollDevice(
            root: root, deviceDid: device.did, action: "charge", target: "api.bank", resource: "https://api.bank/invoices", postQuantum: false)
        let action = try signDeviceAction(device, grant: grant, resource: "https://api.bank/invoices/42")
            .replacingOccurrences(of: "invoices/42", with: "invoices/evil")

        let result = chain([grant, action], trustedRoot: TrustedRoot(trustedRoot(root)))
        XCTAssertFalse(result.ok)
    }

    func testLeafIntentPolicy() throws {
        let root = try AgentIdentity.create(domain: "root.example")
        let device = try AgentIdentity.create()
        let grant = try VouchFleet.enrollDevice(
            root: root, deviceDid: device.did, action: "charge", target: "api.bank", resource: "https://api.bank/invoices", postQuantum: false)
        let action = try signDeviceAction(device, grant: grant, resource: "https://api.bank/invoices/42")
        let roots = trustedRoot(root)

        let ok = chain([grant, action], trustedRoot: TrustedRoot(roots), requireAction: "charge")
        XCTAssertTrue(ok.ok, ok.reason ?? "")

        let bad = chain([grant, action], trustedRoot: TrustedRoot(roots), requireAction: "refund")
        XCTAssertFalse(bad.ok)
    }

    func testRevokedDeviceRejected() throws {
        let root = try AgentIdentity.create(domain: "root.example")
        let device = try AgentIdentity.create()
        let grant = try VouchFleet.enrollDevice(
            root: root, deviceDid: device.did, action: "charge", target: "api.bank", resource: "https://api.bank/invoices", postQuantum: false)
        let action = try signDeviceAction(device, grant: grant, resource: "https://api.bank/invoices/42")
        let roots = trustedRoot(root)

        let before = chain([grant, action], trustedRoot: TrustedRoot(roots))
        XCTAssertTrue(before.ok, before.reason ?? "")

        let after = chain(
            [grant, action], trustedRoot: TrustedRoot(roots), revoked: { $0 == device.did })
        XCTAssertFalse(after.ok)
    }

    func testDeviceRegistryTracksRevocation() throws {
        let root = try AgentIdentity.create(domain: "root.example")
        let device = try AgentIdentity.create()
        let grant = try VouchFleet.enrollDevice(
            root: root, deviceDid: device.did, action: "charge", target: "api.bank", resource: "https://api.bank/invoices", postQuantum: false)
        let action = try signDeviceAction(device, grant: grant, resource: "https://api.bank/invoices/42")
        let roots = trustedRoot(root)

        let registry = VouchFleet.DeviceRegistry()
        registry.enroll(device.did, grant: grant)
        XCTAssertEqual(registry.activeDevices().count, 1)

        let before = chain(
            [grant, action], trustedRoot: TrustedRoot(roots), revoked: registry.isRevoked)
        XCTAssertTrue(before.ok, before.reason ?? "")

        registry.revoke(device.did)
        XCTAssertEqual(registry.activeDevices().count, 0)
        let after = chain(
            [grant, action], trustedRoot: TrustedRoot(roots), revoked: registry.isRevoked)
        XCTAssertFalse(after.ok)
    }

    func testDidKeyLinkResolvesWithoutTrustMap() throws {
        let root = try AgentIdentity.create(domain: "root.example")
        let device = try AgentIdentity.create()
        let grant = try VouchFleet.enrollDevice(root: root, deviceDid: device.did, action: "read", target: "t", resource: "https://x/y", postQuantum: false)
        let action = try signDeviceAction(device, grant: grant, resource: "https://x/y/z")

        let result = chain([grant, action], trustedRoot: TrustedRoot(trustedRoot(root)))
        XCTAssertTrue(result.ok, result.reason ?? "")
    }

    func testSubGrantsMustNameTheCredentialBeforeThem() throws {
        // The binding rule runs before any credential is verified, so these
        // hand-written sub-grants are refused for their digest alone.
        let root = try AgentIdentity.create(domain: "root.example")
        let device = try AgentIdentity.create()
        let grant = try VouchFleet.enrollDevice(
            root: root, deviceDid: device.did, action: "read", target: "t", resource: "https://x/y", postQuantum: false)
        func sub(_ digest: String) -> String {
            #"{"issuer":"\#(device.did)","credentialSubject":{"parentGrantDigest":\#(digest)}}"#
        }
        let roots = trustedRoot(root)
        let wrong = chain([grant, sub(#""uEiAwrong""#)], trustedRoot: TrustedRoot(roots))
        XCTAssertEqual(wrong.reason, "credential 1: delegation_parent_mismatch")
        let notString = chain([grant, sub("null")], trustedRoot: TrustedRoot(roots))
        XCTAssertEqual(notString.reason, "credential 1: malformed_delegation")
        let first = chain([sub(#""uEiAwrong""#), grant], trustedRoot: TrustedRoot(roots))
        XCTAssertEqual(first.reason, "credential 0: delegation_parent_mismatch")
        // The right digest passes the binding rule; the unsigned sub-grant then
        // fails its own verification.
        let digest = try Vouch.grantDigest(grant)
        let bound = sub("\"\(digest)\"")
        XCTAssertEqual(Vouch.presentedChainProblem([grant, bound]), "null")
        let unsigned = chain([grant, bound], trustedRoot: TrustedRoot(roots))
        XCTAssertEqual(unsigned.reason, "credential 1 failed verification")
    }

    func testSharedFleetChainsMatchTheReference() throws {
        // test-vectors/delegation-chain/flat.json: bound chains (flat, or with
        // older nested sub-grants) verify end to end with the fleet's roots as
        // the trusted starting points of each credential's own chain; unbound
        // ones (a digest or an embedded chain that does not end at the
        // credential before, or binding fields of the wrong shape) are refused
        // before any credential is verified.
        let url = Bundle.module.url(forResource: "flat", withExtension: "json")!
        let vector = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
        let fleet = vector["fleet"] as! [[String: Any]]
        XCTAssertGreaterThanOrEqual(fleet.count, 11)
        for c in fleet {
            let name = c["name"] as! String
            let creds = try (c["credentials"] as! [[String: Any]]).map {
                String(decoding: try JSONSerialization.data(withJSONObject: $0), as: UTF8.self)
            }
            var roots: [String: Data] = [:]
            for did in (c["trustedRoots"] as! [String: Any]).keys {
                roots[did] = AgentIdentity.publicKeyForIssuer(did)
            }
            // The shared chains carry the Ed25519 proof alone: the case says so.
            let result = chain(
                creds, trustedRoot: TrustedRoot(roots), requirePostQuantum: c["requirePostQuantum"] as! Bool)
            // A text that is not a JSON object is refused first, wherever it sits.
            for i in creds.indices {
                for odd in ["null", "[]", "not json"] {
                    var bent = creds
                    bent[i] = odd
                    XCTAssertEqual(
                        chain(bent, trustedRoot: [:]).reason,
                        "credential \(i) is not a JSON object", name)
                }
            }
            if let code = c["expected"] as? String {
                let index = (c["index"] as! NSNumber).intValue
                XCTAssertFalse(result.ok, name)
                XCTAssertEqual(result.reason, "credential \(index): \(code)", name)
                let problem = try JSONSerialization.jsonObject(
                    with: Data(Vouch.presentedChainProblem(creds).utf8)) as! [String: Any]
                XCTAssertEqual((problem["index"] as? NSNumber)?.intValue, index, name)
                XCTAssertEqual(problem["code"] as? String, code, name)
                // Refused from the fields alone: no root key is needed.
                XCTAssertEqual(
                    chain(creds, trustedRoot: [:]).reason, result.reason, name)
            } else {
                XCTAssertEqual(Vouch.presentedChainProblem(creds), "null", name)
                XCTAssertTrue(result.ok, "\(name): \(result.reason ?? "")")
                XCTAssertNotNil(roots[result.rootDid ?? ""], name)
                let leaf = (c["credentials"] as! [[String: Any]]).last!
                XCTAssertEqual(result.leaf?.issuer, leaf["issuer"] as? String, name)
                XCTAssertFalse(chain(creds, trustedRoot: [:]).ok, name)
            }
        }
    }

    /// A credential signed by who, with extra intent members merged in.
    private func signWith(
        _ who: AgentIdentity, action: String, target: String, resource: String,
        delegatee: String? = nil, seconds: Double, extra: [String: Any] = [:]
    ) throws -> String {
        let now = Date()
        let from = AgentIdentity.iso(now)
        let unsigned = try VouchCredentials.build(
            issuerDid: who.did, action: action, target: target, resource: resource,
            delegatee: delegatee, validFrom: from, validUntil: AgentIdentity.iso(now.addingTimeInterval(seconds)),
            credentialId: "urn:uuid:\(UUID().uuidString.lowercased())"
        )
        var cred = try JSONSerialization.jsonObject(with: Data(unsigned.utf8)) as! [String: Any]
        var subject = cred["credentialSubject"] as! [String: Any]
        var intent = subject["intent"] as! [String: Any]
        for (k, v) in extra { intent[k] = v }
        subject["intent"] = intent
        cred["credentialSubject"] = subject
        let text = String(decoding: try JSONSerialization.data(withJSONObject: cred, options: [.sortedKeys]), as: UTF8.self)
        return try Vouch.attachProof(text, seed: who.seedData, verificationMethod: "\(who.did)#key-1", created: from)
    }

    func testWiderStepsAreRefusedWithTheReferenceText() throws {
        let root = try AgentIdentity.create(domain: "root.example")
        let device = try AgentIdentity.create()
        let impostor = try AgentIdentity.create()
        let grant = try signWith(
            root, action: "read", target: "calendar", resource: "https://x/a", delegatee: device.did,
            seconds: 3600, extra: ["rate": ["limit": 10, "window": "PT1H"]])
        let roots = trustedRoot(root)
        let cases: [(String, String)] = [
            (try signWith(device, action: "write", target: "calendar", resource: "https://x/a", seconds: 60),
             "link 0: action 'write' is not within the granted 'read'"),
            (try signWith(device, action: "read", target: "mail", resource: "https://x/a", seconds: 60),
             "link 0: target 'mail' is not within the granted 'calendar'"),
            (try signWith(device, action: "read", target: "calendar", resource: "https://x/b", seconds: 60),
             "link 0: resource 'https://x/b' is not within the granted 'https://x/a'"),
            (try signWith(device, action: "read", target: "calendar", resource: "https://x/a", seconds: 60,
                          extra: ["rate": ["limit": 100, "window": "PT1H"]]),
             "link 0: rate {'limit': 100, 'window': 'PT1H'} is not within the granted {'limit': 10, 'window': 'PT1H'}"),
            (try signWith(impostor, action: "read", target: "calendar", resource: "https://x/a", seconds: 60),
             "link 0: child issuer '\(impostor.did)' is not the delegatee '\(device.did)' the parent authorized"),
            (try signWith(device, action: "read", target: "calendar", resource: "https://x/a", seconds: 7200),
             "link 0: child validity is outside the grant window"),
        ]
        for (leaf, reason) in cases {
            let r = chain([grant, leaf], trustedRoot: TrustedRoot(roots))
            XCTAssertFalse(r.ok, reason)
            XCTAssertEqual(r.reason, reason)
        }
        let good = try signWith(device, action: "read", target: "calendar", resource: "https://x/a/1", seconds: 60)
        XCTAssertTrue(chain([grant, good], trustedRoot: TrustedRoot(roots)).ok)
        let revoked = chain([grant, good], trustedRoot: TrustedRoot(roots), revoked: { $0 == device.did })
        XCTAssertEqual(revoked.reason, "credential 1 issuer '\(device.did)' is revoked")
        let policy = chain([grant, good], trustedRoot: TrustedRoot(roots), requireAction: "write")
        XCTAssertEqual(policy.reason, "leaf intent.action != 'write'")
        XCTAssertEqual(policy.leaf?.resource, "https://x/a/1")
        XCTAssertEqual(
            chain([grant, good], trustedRoot: [:]).reason,
            "root issuer 'did:web:root.example' is not in trusted_roots")
    }
}
