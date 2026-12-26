import Foundation
import XCTest

@testable import VouchCore

/// The shared robotics names. Each one must give the same answer as the short
/// name it stands beside, on a good input and on a bad one. The new calls
/// (checkPhysicalAction, checkRobotCredentialStatus, buildCustodyHead) are
/// attacked too.
final class VouchRoboticsNamesTests: XCTestCase {
    // Seed 0x03 repeated and its public key; seed 0x04 repeated and its key.
    private let seed = Data(repeating: 3, count: 32)
    private let pub = Data(base64Encoded: "7UkoxijRwsbq6QM4kFmVYSlZJzpcY/k2NsFGFKyHN9E=")!
    private let pubUrl = "7UkoxijRwsbq6QM4kFmVYSlZJzpcY_k2NsFGFKyHN9E"
    private let seed2 = Data(repeating: 4, count: 32)
    private let pub2Url = "ypOsFwUYcHHWe4PH_w7-gQjo7EUwV113JoeTM9vavnw"
    // A key that signed none of the credentials below.
    private let otherPub = Data(base64Encoded: "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=")!
    private let otherPubUrl = "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg"
    private let did = "did:web:robot.example.com"
    private let other = "did:web:other.example.com"
    private let t0 = "2026-01-01T00:00:00Z"
    private let t1 = "2026-01-01T00:00:30Z"

    private let scopeParams = """
        {"issuerDid":"did:web:robot.example.com","subjectDid":"did:web:r","maxForceN":80.0,\
        "maxSpeedMps":1.5,"maxSpeedNearHumansMps":0.25,"allowedZones":["cell-3"],\
        "validFrom":"2026-01-01T00:00:00Z"}
        """
    private let scopeObject = """
        {"maxForceN":80.0,"maxSpeedMps":1.5,"maxSpeedNearHumansMps":0.25,"allowedZones":["cell-3"]}
        """
    private let goodAction = #"{"forceN":10.0,"speedMps":0.2,"nearHumans":true,"zone":"cell-3"}"#
    private let fastAction = #"{"speedMps":1.2,"nearHumans":true,"zone":"cell-3"}"#

    // "ok:" and the answer, or "error:" and the message.
    private func outcome(_ f: () throws -> String) -> String {
        do { return "ok:" + (try f()) } catch { return "error:\(error)" }
    }

    private func outcome(_ f: () throws -> Bool) -> String {
        outcome { try f() ? "true" : "false" }
    }

    private func isOk(_ o: String) -> Bool { o.hasPrefix("ok:") }

    private func body(_ o: String) -> String { String(o[o.index(after: o.firstIndex(of: ":")!)...]) }

    // Old name and new name on the same input: the same answer, word for word.
    @discardableResult
    private func same(_ old: () throws -> String, _ new: () throws -> String, line: UInt = #line) -> String {
        let a = outcome(old)
        let b = outcome(new)
        XCTAssertEqual(a, b, line: line)
        return a
    }

    @discardableResult
    private func same(_ old: () throws -> Bool, _ new: () throws -> Bool, line: UInt = #line) -> String {
        let a = outcome(old)
        let b = outcome(new)
        XCTAssertEqual(a, b, line: line)
        return a
    }

    private func refused(_ o: String) -> Bool { !isOk(o) || body(o) == "null" }

    private func vector(_ name: String) throws -> VJ {
        // Walk up from this file to the repository's test-vectors directory.
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<8 {
            let candidate = dir.appendingPathComponent("test-vectors/robotics/\(name)")
            if FileManager.default.fileExists(atPath: candidate.path) {
                return try VJ.parse(String(contentsOf: candidate, encoding: .utf8))
            }
            dir = dir.deletingLastPathComponent()
        }
        throw NSError(domain: "VouchRoboticsNamesTests", code: 1, userInfo: [NSLocalizedDescriptionKey: "missing \(name)"])
    }

    private func parityCase(_ doc: VJ, _ name: String) throws -> VJ {
        for c in doc["cases"]!.array where c["name"]?.string == name { return c }
        throw NSError(domain: "VouchRoboticsNamesTests", code: 2, userInfo: [NSLocalizedDescriptionKey: "vector case missing: \(name)"])
    }

    private func urlKey(_ url: String) -> Data {
        var s = url.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while s.count % 4 != 0 { s += "=" }
        return Data(base64Encoded: s)!
    }

    func testIdentityNamesAgree() throws {
        let mint = """
            {"robotDid":"\(did)","make":"Acme","model":"AR-7","serial":"SN-1","rootKind":"TPM",\
            "rootPublicMultibase":"z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",\
            "attestation":"uAAAA","validFrom":"\(t0)"}
            """
        XCTAssertTrue(isOk(same({ try VouchRobotics.mintIdentity(robotSeed: seed, paramsJson: mint) },
                                { try VouchRobotics.mintRobotIdentity(robotSeed: seed, paramsJson: mint) })))
        XCTAssertFalse(isOk(same({ try VouchRobotics.mintIdentity(robotSeed: seed, paramsJson: "{}") },
                                 { try VouchRobotics.mintRobotIdentity(robotSeed: seed, paramsJson: "{}") })))

        let v = try vector("vector.json")
        let cred = v["robot_identity_credential"]!.text
        let robotKey = urlKey(v["robot_public_key_jwk"]!["x"]!.string!)
        XCTAssertFalse(refused(same({ try VouchRobotics.verifyIdentity(cred, robotPublicKey: robotKey, issuerDid: self.did) },
                                    { try VouchRobotics.verifyRobotIdentity(cred, robotPublicKey: robotKey, issuerDid: self.did) })))
        XCTAssertTrue(refused(same({ try VouchRobotics.verifyIdentity(cred, robotPublicKey: self.pub, issuerDid: self.did) },
                                   { try VouchRobotics.verifyRobotIdentity(cred, robotPublicKey: self.pub, issuerDid: self.did) })))
        let edited = cred.replacingOccurrences(of: "\"SN-000123\"", with: "\"SN-000124\"")
        XCTAssertNotEqual(cred, edited)
        XCTAssertTrue(refused(same({ try VouchRobotics.verifyIdentity(edited, robotPublicKey: robotKey, issuerDid: self.did) },
                                   { try VouchRobotics.verifyRobotIdentity(edited, robotPublicKey: robotKey, issuerDid: self.did) })))

        let maker = """
            {"robotDid":"\(did)","hardwareKeyMultibase":"z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",\
            "attributes":{"make":"Acme"},"validSeconds":3600,"credentialId":"urn:uuid:1","created":"\(t0)"}
            """
        XCTAssertTrue(isOk(same({ try VouchRobotics.buildRobotIdentity(seed: self.seed2, paramsJson: maker) },
                                { try VouchRobotics.buildRobotIdentityCredential(seed: self.seed2, paramsJson: maker) })))
        XCTAssertFalse(isOk(same({ try VouchRobotics.buildRobotIdentity(seed: self.seed2, paramsJson: "[]") },
                                 { try VouchRobotics.buildRobotIdentityCredential(seed: self.seed2, paramsJson: "[]") })))
    }

    func testHeartbeatKillswitchAndLeaseNamesAgree() throws {
        let hbParams = """
            {"robotDid":"\(did)","sessionId":"s1","intervalIndex":0,"intervalSeconds":60,\
            "motionDigest":{"samples":2,"maxForceN":20.0,"maxSpeedMps":0.4,"maxSpeedNearHumansMps":0.2,\
            "zoneBreaches":0,"breachCount":0,"withinEnvelope":true},"validFrom":"\(t0)"}
            """
        let hb = same({ try VouchRobotics.buildHeartbeat(robotSeed: self.seed, paramsJson: hbParams) },
                      { try VouchRobotics.buildRobotHeartbeat(robotSeed: self.seed, paramsJson: hbParams) })
        XCTAssertTrue(isOk(hb))
        XCTAssertFalse(isOk(same({ try VouchRobotics.buildHeartbeat(robotSeed: self.seed, paramsJson: #"{"robotDid":1}"#) },
                                 { try VouchRobotics.buildRobotHeartbeat(robotSeed: self.seed, paramsJson: #"{"robotDid":1}"#) })))
        XCTAssertFalse(refused(same({ try VouchRobotics.verifyHeartbeat(credentialJson: self.body(hb), robotPublicKey: self.pub, issuerDid: self.did, nowIso: self.t1) },
                                    { try VouchRobotics.verifyRobotHeartbeat(credentialJson: self.body(hb), robotPublicKey: self.pub, issuerDid: self.did, nowIso: self.t1) })))
        XCTAssertTrue(refused(same({ try VouchRobotics.verifyHeartbeat(credentialJson: self.body(hb), robotPublicKey: self.otherPub, issuerDid: self.did, nowIso: self.t1) },
                                   { try VouchRobotics.verifyRobotHeartbeat(credentialJson: self.body(hb), robotPublicKey: self.otherPub, issuerDid: self.did, nowIso: self.t1) })))

        let ksParams = #"{"issuerDid":"\#(did)","target":"did:web:r2.example.com","reason":"test","validFrom":"\#(t0)"}"#
        let ks = same({ try VouchRobotics.buildKillswitch(authoritySeed: self.seed, paramsJson: ksParams) },
                      { try VouchRobotics.buildKillswitchCredential(authoritySeed: self.seed, paramsJson: ksParams) })
        XCTAssertTrue(isOk(ks))
        XCTAssertFalse(isOk(same({ try VouchRobotics.buildKillswitch(authoritySeed: self.seed, paramsJson: "not json") },
                                 { try VouchRobotics.buildKillswitchCredential(authoritySeed: self.seed, paramsJson: "not json") })))
        let trusted = "[\"\(did)\"]", others = "[\"\(other)\"]"
        XCTAssertFalse(refused(same({ try VouchRobotics.verifyKillswitch(credentialJson: self.body(ks), publicKey: self.pub, trustedAuthoritiesJson: trusted, issuerDid: self.did, nowIso: self.t1) },
                                    { try VouchRobotics.verifyKillswitchCredential(credentialJson: self.body(ks), publicKey: self.pub, trustedAuthoritiesJson: trusted, issuerDid: self.did, nowIso: self.t1) })))
        XCTAssertTrue(refused(same({ try VouchRobotics.verifyKillswitch(credentialJson: self.body(ks), publicKey: self.pub, trustedAuthoritiesJson: others, issuerDid: self.did, nowIso: self.t1) },
                                   { try VouchRobotics.verifyKillswitchCredential(credentialJson: self.body(ks), publicKey: self.pub, trustedAuthoritiesJson: others, issuerDid: self.did, nowIso: self.t1) })))

        let leaseParams = """
            {"issuerDid":"\(did)","robotDid":"did:web:r2.example.com","leaseId":"l1",\
            "scope":{"maxForceN":10.0},"validFrom":"\(t0)","validUntil":"2026-01-01T01:00:00Z"}
            """
        let lease = same({ try VouchRobotics.buildLease(signerSeed: self.seed, paramsJson: leaseParams) },
                         { try VouchRobotics.buildDelegationLease(signerSeed: self.seed, paramsJson: leaseParams) })
        XCTAssertTrue(isOk(lease))
        XCTAssertFalse(isOk(same({ try VouchRobotics.buildLease(signerSeed: Data([1, 2, 3]), paramsJson: leaseParams) },
                                 { try VouchRobotics.buildDelegationLease(signerSeed: Data([1, 2, 3]), paramsJson: leaseParams) })))
        XCTAssertFalse(refused(same({ try VouchRobotics.verifyLease(credentialJson: self.body(lease), publicKey: self.pub, nowIso: self.t1, parentScopeJson: nil, issuerDid: self.did, expectedRobot: "did:web:r2.example.com") },
                                    { try VouchRobotics.verifyDelegationLease(credentialJson: self.body(lease), publicKey: self.pub, nowIso: self.t1, parentScopeJson: nil, issuerDid: self.did, expectedRobot: "did:web:r2.example.com") })))
        XCTAssertTrue(refused(same({ try VouchRobotics.verifyLease(credentialJson: self.body(lease), publicKey: self.pub, nowIso: self.t1, parentScopeJson: nil, issuerDid: self.did, expectedRobot: "did:web:r3.example.com") },
                                   { try VouchRobotics.verifyDelegationLease(credentialJson: self.body(lease), publicKey: self.pub, nowIso: self.t1, parentScopeJson: nil, issuerDid: self.did, expectedRobot: "did:web:r3.example.com") })))
    }

    func testPerceptionAndProvenanceNamesAgree() throws {
        let frame = "u_eq5rPNxA2K9JljNyaKej5x1f8-YEWA6jER80dkVEQg"
        let pcParams = #"{"robotDid":"\#(did)","sensorId":"cam","modality":"camera","frameHash":"\#(frame)","validFrom":"\#(t0)"}"#
        let pc = same({ try VouchRobotics.buildPerception(robotSeed: self.seed, paramsJson: pcParams) },
                      { try VouchRobotics.buildPerceptionAttestation(robotSeed: self.seed, paramsJson: pcParams) })
        XCTAssertTrue(isOk(pc))
        XCTAssertFalse(isOk(same({ try VouchRobotics.buildPerception(robotSeed: self.seed, paramsJson: #"{"robotDid":[]}"#) },
                                 { try VouchRobotics.buildPerceptionAttestation(robotSeed: self.seed, paramsJson: #"{"robotDid":[]}"#) })))
        XCTAssertFalse(refused(same({ try VouchRobotics.verifyPerception(credentialJson: self.body(pc), publicKey: self.pub, frameMb: nil, issuerDid: self.did, nowIso: self.t1) },
                                    { try VouchRobotics.verifyPerceptionAttestation(credentialJson: self.body(pc), publicKey: self.pub, frameMb: nil, issuerDid: self.did, nowIso: self.t1) })))
        XCTAssertTrue(refused(same({ try VouchRobotics.verifyPerception(credentialJson: self.body(pc), publicKey: self.otherPub, frameMb: nil, issuerDid: self.did, nowIso: self.t1) },
                                   { try VouchRobotics.verifyPerceptionAttestation(credentialJson: self.body(pc), publicKey: self.otherPub, frameMb: nil, issuerDid: self.did, nowIso: self.t1) })))

        let pvParams = """
            {"issuerDid":"\(did)","robotDid":"did:web:r2.example.com","modelName":"m",\
            "weightsHash":"uW","safetyPolicy":"uP","validFrom":"\(t0)","config":{"a":1}}
            """
        let pv = same({ try VouchRobotics.buildProvenance(signerSeed: self.seed, paramsJson: pvParams) },
                      { try VouchRobotics.buildProvenanceAttestation(signerSeed: self.seed, paramsJson: pvParams) })
        XCTAssertTrue(isOk(pv))
        XCTAssertFalse(isOk(same({ try VouchRobotics.buildProvenance(signerSeed: self.seed, paramsJson: #"{"modelName":1}"#) },
                                 { try VouchRobotics.buildProvenanceAttestation(signerSeed: self.seed, paramsJson: #"{"modelName":1}"#) })))
        XCTAssertFalse(refused(same({ try VouchRobotics.verifyProvenance(attestationJson: self.body(pv), publicKey: self.pub, configJson: #"{"a":1}"#, issuerDid: self.did, nowIso: self.t1) },
                                    { try VouchRobotics.verifyProvenanceAttestation(attestationJson: self.body(pv), publicKey: self.pub, configJson: #"{"a":1}"#, issuerDid: self.did, nowIso: self.t1) })))
        XCTAssertTrue(refused(same({ try VouchRobotics.verifyProvenance(attestationJson: self.body(pv), publicKey: self.pub, configJson: #"{"a":2}"#, issuerDid: self.did, nowIso: self.t1) },
                                   { try VouchRobotics.verifyProvenanceAttestation(attestationJson: self.body(pv), publicKey: self.pub, configJson: #"{"a":2}"#, issuerDid: self.did, nowIso: self.t1) })))
    }

    func testScopeNamesAgreeAndTheUnsignedCheckIsStrict() throws {
        let sc = same({ try VouchRobotics.buildScope(signerSeed: self.seed, paramsJson: self.scopeParams) },
                      { try VouchRobotics.buildPhysicalScopeCredential(signerSeed: self.seed, paramsJson: self.scopeParams) })
        XCTAssertTrue(isOk(sc))
        XCTAssertFalse(isOk(same({ try VouchRobotics.buildScope(signerSeed: self.seed, paramsJson: #"{"maxForceN":"80"}"#) },
                                 { try VouchRobotics.buildPhysicalScopeCredential(signerSeed: self.seed, paramsJson: #"{"maxForceN":"80"}"#) })))
        let cred = body(sc)
        XCTAssertTrue(same({ try VouchRobotics.checkAction(scopeCredentialJson: cred, actionJson: self.goodAction, publicKey: self.pub, issuerDid: self.did) },
                           { try VouchRobotics.checkSignedPhysicalAction(scopeCredentialJson: cred, actionJson: self.goodAction, publicKey: self.pub, issuerDid: self.did) })
            .contains(#""ok":true"#))
        let fast = same({ try VouchRobotics.checkAction(scopeCredentialJson: cred, actionJson: self.fastAction, publicKey: self.pub, issuerDid: self.did) },
                        { try VouchRobotics.checkSignedPhysicalAction(scopeCredentialJson: cred, actionJson: self.fastAction, publicKey: self.pub, issuerDid: self.did) })
        XCTAssertTrue(fast.contains(#""ok":false"#))
        XCTAssertTrue(same({ try VouchRobotics.checkAction(scopeCredentialJson: cred, actionJson: self.goodAction, publicKey: self.otherPub, issuerDid: self.did) },
                           { try VouchRobotics.checkSignedPhysicalAction(scopeCredentialJson: cred, actionJson: self.goodAction, publicKey: self.otherPub, issuerDid: self.did) })
            .contains(#""ok":false"#))

        XCTAssertTrue(try VouchRobotics.checkPhysicalAction(scopeJson: scopeObject, actionJson: goodAction).contains(#""ok":true"#))
        XCTAssertEqual(body(fast), try VouchRobotics.checkPhysicalAction(scopeJson: scopeObject, actionJson: fastAction))
        XCTAssertTrue(try VouchRobotics.checkPhysicalAction(scopeJson: #"{"allowedZones":[]}"#, actionJson: goodAction).contains(#""ok":false"#))
        XCTAssertTrue(try VouchRobotics.checkPhysicalAction(scopeJson: #"{"maxForceN":"80"}"#, actionJson: goodAction).contains(#""ok":false"#))

        let notObjects = ["", "   ", "[]", "1", "\"x\"", "null", "true", "{", "{}}", #"{"a":1}{"b":2}"#,
                          #"{"maxForceN":80,"maxForceN":800}"#, #"{"a":1} // note"#, "{\"maxForceN\":1}\u{0}\"x\""]
        for s in notObjects {
            XCTAssertFalse(isOk(outcome { try VouchRobotics.checkPhysicalAction(scopeJson: s, actionJson: self.goodAction) }), "scope \(s)")
            XCTAssertFalse(isOk(outcome { try VouchRobotics.checkPhysicalAction(scopeJson: self.scopeObject, actionJson: s) }), "action \(s)")
        }
        XCTAssertFalse(isOk(outcome { try VouchRobotics.checkPhysicalAction(scopeJson: #"{"maxForceN":1},"action":{"forceN":0.5}"#, actionJson: self.goodAction) }))
        XCTAssertFalse(isOk(outcome { try VouchRobotics.checkPhysicalAction(scopeJson: self.scopeObject, actionJson: #"{"forceN":0.5},"scope":{}"#) }))
        XCTAssertFalse(isOk(outcome { try VouchRobotics.checkPhysicalAction(scopeJson: self.scopeObject, actionJson: #"{"forceN":1,"extra":true}"#) }))
        let deep = "{\"a\":" + String(repeating: "[", count: 200) + String(repeating: "]", count: 200) + "}"
        XCTAssertFalse(isOk(outcome { try VouchRobotics.checkPhysicalAction(scopeJson: deep, actionJson: self.goodAction) }))
    }

    func testStatusNamesAgreeAndTheRobotCheckAlwaysChecksTheSignature() throws {
        XCTAssertTrue(isOk(same({ try VouchRobotics.buildStatusEntry(statusListCredential: "https://fleet.example.com/status/1", statusListIndex: 42, statusPurpose: "revocation", entryId: nil) },
                                { try VouchRobotics.buildStatusListEntry(statusListCredential: "https://fleet.example.com/status/1", statusListIndex: 42, statusPurpose: "revocation", entryId: nil) })))
        XCTAssertFalse(isOk(same({ try VouchRobotics.buildStatusEntry(statusListCredential: "https://fleet.example.com/status/1", statusListIndex: -1, statusPurpose: "revocation", entryId: nil) },
                                 { try VouchRobotics.buildStatusListEntry(statusListCredential: "https://fleet.example.com/status/1", statusListIndex: -1, statusPurpose: "revocation", entryId: nil) })))
        let scope = try VouchRobotics.buildScope(signerSeed: seed, paramsJson: scopeParams)
        let attach = """
            {"statusListCredential":"https://fleet.example.com/status/1","statusListIndex":42,\
            "statusPurpose":"revocation","created":"\(t0)"}
            """
        XCTAssertTrue(isOk(same({ try VouchRobotics.attachStatus(credentialJson: scope, signerSeed: self.seed, paramsJson: attach) },
                                { try VouchRobotics.attachCredentialStatus(credentialJson: scope, signerSeed: self.seed, paramsJson: attach) })))
        XCTAssertFalse(isOk(same({ try VouchRobotics.attachStatus(credentialJson: "[]", signerSeed: self.seed, paramsJson: attach) },
                                 { try VouchRobotics.attachCredentialStatus(credentialJson: "[]", signerSeed: self.seed, paramsJson: attach) })))

        let parity = try vector("parity_vector.json")
        let set = try parityCase(parity, "a set bit in a signed list is revoked")
        let clear = try parityCase(parity, "a clear bit in a signed list is not revoked")
        let edited = try parityCase(parity, "an edited list fails its signature check")
        let editedNoKeys = try parityCase(parity, "an edited list is read when no keys are given")
        let foreign = try parityCase(parity, "a list from another issuer is an error")
        let keys = set["keys"]!.text
        let now = "2026-01-01T00:10:00Z"
        func check(_ c: VJ, _ k: String, _ purpose: String = "revocation") -> String {
            outcome {
                try VouchRobotics.checkRobotCredentialStatus(
                    credentialJson: c["credential"]!.text, statusListCredentialJson: c["statusList"]!.text,
                    publicKeysJson: k, statusPurpose: purpose, now: now)
            }
        }

        XCTAssertEqual("ok:true", check(set, keys))
        XCTAssertEqual("ok:false", check(clear, keys))
        XCTAssertEqual("ok:false", check(set, keys, "suspension"))
        XCTAssertFalse(isOk(check(edited, keys)))
        XCTAssertFalse(isOk(check(editedNoKeys, keys)))
        XCTAssertFalse(isOk(check(foreign, keys)))
        for k in ["{}", "null", "[]", "\"\"", "1", ""] {
            XCTAssertFalse(isOk(check(clear, k)), "keys \(k)")
        }
        XCTAssertFalse(isOk(check(clear, #"{"did:web:authority.example.com":"\#(otherPubUrl)"}"#)))
        XCTAssertFalse(isOk(check(clear, #"{"did:web:other.example.com":"\#(pubUrl)"}"#)))
        XCTAssertFalse(isOk(check(clear, keys, "")))

        let clearCred = clear["credential"]!.text
        let clearList = clear["statusList"]!.text
        XCTAssertFalse(isOk(outcome {
            try VouchRobotics.checkRobotCredentialStatus(
                credentialJson: clearCred + #","publicKeys":{},"statusPurpose":"suspension""#,
                statusListCredentialJson: clearList, publicKeysJson: keys, statusPurpose: "revocation", now: now)
        }))
        XCTAssertFalse(isOk(outcome {
            try VouchRobotics.checkRobotCredentialStatus(
                credentialJson: clearCred, statusListCredentialJson: clearList,
                publicKeysJson: keys + #","now":"2020-01-01T00:00:00Z""#, statusPurpose: "revocation", now: now)
        }))
        let quoted = outcome {
            try VouchRobotics.checkRobotCredentialStatus(
                credentialJson: clearCred, statusListCredentialJson: clearList, publicKeysJson: keys,
                statusPurpose: #"revocation","publicKeys":{}"#, now: now)
        }
        XCTAssertTrue(quoted == "ok:false" || !isOk(quoted))
        // The default purpose is revocation, at the host clock.
        XCTAssertEqual(
            outcome { try VouchRobotics.checkRobotCredentialStatus(credentialJson: set["credential"]!.text, statusListCredentialJson: set["statusList"]!.text, publicKeysJson: keys, now: now) },
            "ok:true")

        // The bit-only call keeps its name and its answer.
        XCTAssertEqual("ok:true", outcome {
            try VouchRobotics.checkStatus(
                credentialJson: editedNoKeys["credential"]!.text,
                statusListCredentialJson: editedNoKeys["statusList"]!.text, statusPurpose: "revocation")
        })
    }

    func testLogNamesAgree() throws {
        let genesis = VouchRobotics.genesisPrevHash()
        let eOld = outcome { try VouchRobotics.blackboxAppend(key: self.seed, seq: 0, event: "start", payloadJson: #"{"a":1}"#, timestamp: self.t0, prevHash: genesis) }
        let eNew = outcome { try VouchRobotics.blackboxAppendEntry(key: self.seed, seq: 0, event: "start", payloadJson: #"{"a":1}"#, timestamp: self.t0, prevHash: genesis) }
        XCTAssertTrue(isOk(eOld) && isOk(eNew))
        // Each entry is sealed with a fresh nonce, so compare what they open to.
        let openedOld = same({ try VouchRobotics.blackboxOpen(entryJson: self.body(eOld), key: self.seed) },
                             { try VouchRobotics.blackboxOpenEntry(entryJson: self.body(eOld), key: self.seed) })
        let openedNew = same({ try VouchRobotics.blackboxOpen(entryJson: self.body(eNew), key: self.seed) },
                             { try VouchRobotics.blackboxOpenEntry(entryJson: self.body(eNew), key: self.seed) })
        XCTAssertTrue(isOk(openedOld))
        XCTAssertEqual(openedOld, openedNew)
        XCTAssertFalse(isOk(same({ try VouchRobotics.blackboxAppend(key: Data([1, 2]), seq: 0, event: "start", payloadJson: "{}", timestamp: self.t0, prevHash: genesis) },
                                 { try VouchRobotics.blackboxAppendEntry(key: Data([1, 2]), seq: 0, event: "start", payloadJson: "{}", timestamp: self.t0, prevHash: genesis) })))
        XCTAssertFalse(isOk(same({ try VouchRobotics.blackboxOpen(entryJson: self.body(eOld), key: self.seed2) },
                                 { try VouchRobotics.blackboxOpenEntry(entryJson: self.body(eOld), key: self.seed2) })))
        let one = "[" + body(eOld) + "]", twice = "[" + body(eOld) + "," + body(eOld) + "]"
        let chain = same({ try VouchRobotics.verifyChain(entriesJson: one, genesisPrevHash: nil) },
                         { try VouchRobotics.verifyBlackboxChain(entriesJson: one, genesisPrevHash: nil) })
        XCTAssertTrue(isOk(chain))
        XCTAssertNotEqual(chain, same({ try VouchRobotics.verifyChain(entriesJson: twice, genesisPrevHash: nil) },
                                      { try VouchRobotics.verifyBlackboxChain(entriesJson: twice, genesisPrevHash: nil) }))

        let safety = #"{"prevHash":"\#(genesis)","seq":0,"eventType":"near_miss","severity":"low","timestamp":"\#(t0)"}"#
        let s1 = same({ try VouchRobotics.safetyAppend(paramsJson: safety) }, { try VouchRobotics.safetyAppendEntry(paramsJson: safety) })
        XCTAssertTrue(isOk(s1))
        XCTAssertFalse(isOk(same({ try VouchRobotics.safetyAppend(paramsJson: #"{"seq":-1}"#) },
                                 { try VouchRobotics.safetyAppendEntry(paramsJson: #"{"seq":-1}"#) })))
        let entries = "[" + body(s1) + "]"
        let sum = same({ try VouchRobotics.summarizeSafety(entriesJson: entries, head: nil) },
                       { try VouchRobotics.summarizeEntries(entriesJson: entries, head: nil) })
        XCTAssertTrue(isOk(sum))
        XCTAssertNotEqual(sum, same({ try VouchRobotics.summarizeSafety(entriesJson: "{}", head: nil) },
                                    { try VouchRobotics.summarizeEntries(entriesJson: "{}", head: nil) }))

        let perception = """
            {"prevHash":"\(genesis)","seq":0,"sensorId":"cam","modality":"camera",\
            "frameHash":"u_eq5rPNxA2K9JljNyaKej5x1f8-YEWA6jER80dkVEQg","timestamp":"\(t0)"}
            """
        XCTAssertTrue(isOk(same({ try VouchRobotics.perceptionRecord(paramsJson: perception) },
                                { try VouchRobotics.perceptionRecordEntry(paramsJson: perception) })))
        XCTAssertFalse(isOk(same({ try VouchRobotics.perceptionRecord(paramsJson: #"{"sensorId":7}"#) },
                                 { try VouchRobotics.perceptionRecordEntry(paramsJson: #"{"sensorId":7}"#) })))
    }

    func testOwnershipNamesAgreeAndTheHeadIsTheRobots() throws {
        let robot = did, seller = "did:web:owner-a.example.com", buyer = "did:web:owner-b.example.com"
        let transfer = try VouchRobotics.buildOwnershipTransfer(currentOwnerSeed: seed2, paramsJson: """
            {"issuerDid":"\(seller)","robotDid":"\(robot)","toOwner":"\(buyer)","fromOwner":"\(seller)",\
            "credentialId":"urn:uuid:t1","validFrom":"\(t0)"}
            """)
        let headParams = """
            {"robotDid":"\(robot)","owner":"\(buyer)","headTransferId":"urn:uuid:t1","attestedAt":"\(t0)","challenge":"c-1"}
            """
        let head = same({ try VouchRobotics.buildCustodyHead(robotSeed: self.seed, paramsJson: headParams) },
                        { try VouchRobotics.buildOwnershipHead(robotSeed: self.seed, paramsJson: headParams) })
        XCTAssertTrue(isOk(head))
        XCTAssertEqual(body(head), try VouchRobotics.call(
            name: "build_custody_head", requestJson: #"{"robotSeed":"\#(seed.base64EncodedString())","params":\#(headParams)}"#))

        func chainParams(_ h: String) -> String {
            """
            {"transfers":[\(transfer)],"publicKeys":{"\(seller)":"\(pub2Url)","\(robot)":"\(pubUrl)"},\
            "robotDid":"\(robot)","originOwner":"\(seller)","custodyHead":\(h),"challenge":"c-1","now":"\(t1)"}
            """
        }
        XCTAssertTrue(same({ try VouchRobotics.verifyCustodyChain(paramsJson: chainParams(self.body(head))) },
                           { try VouchRobotics.verifyOwnershipChain(paramsJson: chainParams(self.body(head))) })
            .contains(#""ok":true"#))
        let stale = try VouchRobotics.buildOwnershipHead(robotSeed: seed, paramsJson: headParams.replacingOccurrences(of: buyer, with: seller))
        XCTAssertFalse(same({ try VouchRobotics.verifyCustodyChain(paramsJson: chainParams(stale)) },
                            { try VouchRobotics.verifyOwnershipChain(paramsJson: chainParams(stale)) })
            .contains(#""ok":true"#))
        let forged = try VouchRobotics.buildOwnershipHead(robotSeed: seed2, paramsJson: headParams)
        XCTAssertFalse(try VouchRobotics.verifyOwnershipChain(paramsJson: chainParams(forged)).contains(#""ok":true"#))

        XCTAssertFalse(isOk(outcome { try VouchRobotics.buildCustodyHead(robotSeed: self.seed, paramsJson: "[]") }))
        XCTAssertFalse(isOk(outcome { try VouchRobotics.buildCustodyHead(robotSeed: self.seed, paramsJson: headParams + #","robotSeed":"x""#) }))
        XCTAssertFalse(isOk(outcome { try VouchRobotics.buildCustodyHead(robotSeed: self.seed, paramsJson: #"{"robotDid":"\#(robot)"}"#) }))
        XCTAssertFalse(isOk(outcome { try VouchRobotics.buildCustodyHead(robotSeed: self.seed, paramsJson: headParams.replacingOccurrences(of: self.t0, with: "yesterday")) }))
        XCTAssertFalse(isOk(outcome { try VouchRobotics.buildCustodyHead(robotSeed: Data(), paramsJson: headParams) }))
        XCTAssertFalse(isOk(outcome { try VouchRobotics.buildCustodyHead(robotSeed: Data(repeating: 3, count: 31), paramsJson: headParams) }))
    }

    func testBundleCustodyNamesAgree() throws {
        let origin = "did:web:edge-origin.example.com"
        let p = #"{"relayDid":"\#(did)","bundleId":"bundle-1","previousCustodian":"\#(origin)","epoch":1,"created":"\#(t0)"}"#
        let ct = same({ try VouchRobotics.buildCustodyTransfer(seed: self.seed, paramsJson: p) },
                      { try VouchRobotics.buildBundleCustodyTransfer(seed: self.seed, paramsJson: p) })
        XCTAssertTrue(isOk(ct))
        XCTAssertFalse(isOk(same({ try VouchRobotics.buildCustodyTransfer(seed: self.seed, paramsJson: #"{"relayDid":"x"}"#) },
                                 { try VouchRobotics.buildBundleCustodyTransfer(seed: self.seed, paramsJson: #"{"relayDid":"x"}"#) })))
        func verify(_ key: String) -> String {
            #"{"credential":\#(body(ct)),"publicKeys":{"\#(did)":"\#(key)"},"now":"\#(t1)"}"#
        }
        XCTAssertFalse(refused(same({ try VouchRobotics.verifyCustodyTransfer(paramsJson: verify(self.pubUrl)) },
                                    { try VouchRobotics.verifyBundleCustodyTransfer(paramsJson: verify(self.pubUrl)) })))
        XCTAssertTrue(refused(same({ try VouchRobotics.verifyCustodyTransfer(paramsJson: verify(self.otherPubUrl)) },
                                   { try VouchRobotics.verifyBundleCustodyTransfer(paramsJson: verify(self.otherPubUrl)) })))
        func chain(_ key: String) -> String {
            #"{"transfers":[\#(body(ct))],"publicKeys":{"\#(did)":"\#(key)"},"bundleId":"bundle-1","originator":"\#(origin)","now":"\#(t1)"}"#
        }
        XCTAssertEqual("ok:true", same({ try VouchRobotics.custodyChainOk(paramsJson: chain(self.pubUrl)) },
                                       { try VouchRobotics.bundleCustodyChainOk(paramsJson: chain(self.pubUrl)) }))
        XCTAssertNotEqual("ok:true", same({ try VouchRobotics.custodyChainOk(paramsJson: chain(self.otherPubUrl)) },
                                          { try VouchRobotics.bundleCustodyChainOk(paramsJson: chain(self.otherPubUrl)) }))
    }

    func testPostQuantumNamesAgree() throws {
        let keys = try Vouch.generateMldsa44()
        let otherKeys = try Vouch.generateMldsa44()
        let cred = try VouchRobotics.buildScope(signerSeed: seed, paramsJson: scopeParams)

        let signedOld = outcome { try VouchRobotics.signPq(cred, ed25519Seed: self.seed, mldsaSecret: keys.secretKey, mldsaPublic: keys.publicKey, created: self.t0) }
        let signedNew = outcome { try VouchRobotics.signRobotPostQuantum(cred, ed25519Seed: self.seed, mldsaSecret: keys.secretKey, mldsaPublic: keys.publicKey, created: self.t0) }
        XCTAssertTrue(isOk(signedOld) && isOk(signedNew))
        // An ML-DSA-44 signature may differ each time, so check both verify alike.
        for s in [body(signedOld), body(signedNew)] {
            XCTAssertEqual("ok:true", same({ try VouchRobotics.verifyPq(credentialJson: s, ed25519Public: self.pub, mldsa44Public: keys.publicKey) },
                                           { try VouchRobotics.verifyRobotPostQuantum(credentialJson: s, ed25519Public: self.pub, mldsa44Public: keys.publicKey) }))
            XCTAssertNotEqual("ok:true", same({ try VouchRobotics.verifyPq(credentialJson: s, ed25519Public: self.pub, mldsa44Public: otherKeys.publicKey) },
                                              { try VouchRobotics.verifyRobotPostQuantum(credentialJson: s, ed25519Public: self.pub, mldsa44Public: otherKeys.publicKey) }))
            XCTAssertEqual("ok:true", same({ try VouchRobotics.isPq(credentialJson: s) }, { try VouchRobotics.isPostQuantum(credentialJson: s) }))
        }
        XCTAssertEqual("ok:false", same({ try VouchRobotics.isPq(credentialJson: cred) }, { try VouchRobotics.isPostQuantum(credentialJson: cred) }))
        XCTAssertFalse(isOk(same({ try VouchRobotics.isPq(credentialJson: "not json") }, { try VouchRobotics.isPostQuantum(credentialJson: "not json") })))
        XCTAssertFalse(isOk(same({ try VouchRobotics.signPq(cred, ed25519Seed: self.seed, mldsaSecret: Data([0, 0, 0]), mldsaPublic: keys.publicKey, created: self.t0) },
                                 { try VouchRobotics.signRobotPostQuantum(cred, ed25519Seed: self.seed, mldsaSecret: Data([0, 0, 0]), mldsaPublic: keys.publicKey, created: self.t0) })))

        let migrated = try VouchRobotics.migrateToPostQuantum(credentialJson: cred, ed25519Seed: seed, mldsaSecret: keys.secretKey, mldsaPublic: keys.publicKey, created: t0)
        XCTAssertTrue(try VouchRobotics.verifyRobotPostQuantum(credentialJson: migrated, ed25519Public: pub, mldsa44Public: keys.publicKey))
        XCTAssertTrue(isOk(outcome { try VouchRobotics.migrateToPq(credentialJson: cred, ed25519Seed: self.seed, mldsaSecret: keys.secretKey, mldsaPublic: keys.publicKey, created: self.t0) }))
        XCTAssertFalse(isOk(same({ try VouchRobotics.migrateToPq(credentialJson: "[]", ed25519Seed: self.seed, mldsaSecret: keys.secretKey, mldsaPublic: keys.publicKey, created: self.t0) },
                                 { try VouchRobotics.migrateToPostQuantum(credentialJson: "[]", ed25519Seed: self.seed, mldsaSecret: keys.secretKey, mldsaPublic: keys.publicKey, created: self.t0) })))
    }

    func testPassportUriNameAgrees() throws {
        let robot = did
        let passport = try VouchRobotics.buildPassport(signerSeed: seed, paramsJson: """
            {"issuerDid":"\(robot)","robotDid":"\(robot)","make":"Acme","model":"AR-7",\
            "owner":"did:web:owner.example.com","authorizedActions":["move"],\
            "validFrom":"\(t0)","validUntil":"2026-02-01T00:00:00Z"}
            """)
        let uri = try VouchRobotics.encodePassport(passportJson: passport)
        let good = same({ try VouchRobotics.verifyPassport(uri: uri, publicKey: self.pub, now: self.t1, issuerDid: robot) },
                        { try VouchRobotics.verifyPassportUri(uri: uri, publicKey: self.pub, now: self.t1, issuerDid: robot) })
        XCTAssertFalse(refused(good))
        let bad = same({ try VouchRobotics.verifyPassport(uri: uri, publicKey: self.otherPub, now: self.t1, issuerDid: robot) },
                       { try VouchRobotics.verifyPassportUri(uri: uri, publicKey: self.otherPub, now: self.t1, issuerDid: robot) })
        XCTAssertTrue(refused(bad))
        XCTAssertTrue(refused(same({ try VouchRobotics.verifyPassport(uri: "vouch:passport:x", publicKey: self.pub, now: self.t1, issuerDid: robot) },
                                 { try VouchRobotics.verifyPassportUri(uri: "vouch:passport:x", publicKey: self.pub, now: self.t1, issuerDid: robot) })))
    }
}
