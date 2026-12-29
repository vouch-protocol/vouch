import Foundation
import XCTest
@testable import VouchCore

/// Post-quantum by default, through the public Swift API: the shared vector
/// test-vectors/pq-default/vector.json, then attacks on real credentials.
final class PqDefaultTests: XCTestCase {
    private let classical = SignOptions(postQuantum: false)

    // The shared vector, found from where this test file is.
    private func cases() throws -> [[String: Any]] {
        var folder = URL(fileURLWithPath: #filePath)
        repeat { folder.deleteLastPathComponent() } while folder.path != "/"
            && !FileManager.default.fileExists(atPath: folder.appendingPathComponent("test-vectors").path)
        let data = try Data(contentsOf: folder.appendingPathComponent("test-vectors/pq-default/vector.json"))
        let vector = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        return try XCTUnwrap(vector["cases"] as? [[String: Any]])
    }

    private func object(_ text: String) throws -> [String: Any] {
        try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
    }

    // The core's verdict on one vector case, in the vector's shape.
    private func verdict(_ c: [String: Any], optOut: Bool) throws -> NSDictionary {
        let keys = try XCTUnwrap(c["keys"] as? [String: Any])
        var request: [String: Any] = ["credential": c["credential"]!, "now": c["now"]!, "publicKey": keys["ed25519"]!]
        if let ml = keys["mldsa"], !(ml is NSNull) { request["mldsaPublicKey"] = ml }
        if optOut { request["requirePostQuantum"] = false }
        do {
            let answer = try object(try Vouch.verifyDecision(try AgentIdentity.jsonText(request)))
            let valid = (answer["valid"] as? Bool) ?? false
            var out: [String: Any] = ["valid": valid]
            if !valid { out["reason"] = answer["reason"] }
            return out as NSDictionary
        } catch VouchError.Core(let message) {
            return ["error": message.contains("missing_mldsa_key") ? "missing_mldsa_key" : message]
        }
    }

    func testEveryCaseOfTheSharedVectorGetsItsVerdict() throws {
        let all = try cases()
        XCTAssertGreaterThanOrEqual(all.count, 23)
        var wrong: [String] = []
        for c in all {
            for which in ["default", "optOut"] {
                let got = try verdict(c, optOut: which == "optOut")
                let want = try XCTUnwrap((c["expect"] as? [String: Any])?[which] as? NSDictionary)
                if got != want { wrong.append("\(c["name"] ?? "") (\(which)): got \(got), want \(want)") }
            }
        }
        XCTAssertTrue(wrong.isEmpty, wrong.joined(separator: "\n"))

        // An ML-DSA key in the retired base58btc ("z") spelling is no Multikey here.
        let z = try XCTUnwrap(
            (all.first { ($0["name"] as? String) == "z-ml-dsa-key" }?["keys"] as? [String: Any])?["mldsa"] as? String)
        XCTAssertTrue(z.hasPrefix("z"))
        XCTAssertThrowsError(try Multikey.decode(z))
    }

    // Vouch.verify with trusted roots (a list, then a map of root keys) keeps
    // the same rule: both signatures by default, the opt-out for an
    // Ed25519-only credential whose ML-DSA key is not given.
    func testTheTrustedRootPathsKeepTheRule() throws {
        var wrong: [String] = []
        for c in try cases() {
            let keys = try XCTUnwrap(c["keys"] as? [String: Any])
            let credential = try AgentIdentity.jsonText(try XCTUnwrap(c["credential"] as? [String: Any]))
            let ed = try ed25519FromDidKey(did: "did:key:\(try XCTUnwrap(keys["ed25519"] as? String))")
            let ml = (keys["mldsa"] as? String).flatMap { try? Multikey.decode($0).publicKey }
            for which in ["default", "optOut"] {
                let want = (((c["expect"] as? [String: Any])?[which] as? [String: Any])?["valid"] as? Bool) ?? false
                for root in [TrustedRoot([String]()), TrustedRoot([String: Data]())] {
                    let got = (try? Vouch.verify(
                        credential, publicKey: ed, now: try XCTUnwrap(c["now"] as? String), trustedRoot: root,
                        mldsaPublicKey: ml, requirePostQuantum: which == "default"))?.valid ?? false
                    if got != want { wrong.append("\(c["name"] ?? "") (\(which), \(root)): got \(got)") }
                }
            }
        }
        XCTAssertTrue(wrong.isEmpty, wrong.joined(separator: "\n"))
    }

    // A verifier that pinned these identities' keys, made new for each check
    // so that no refusal is only the replay check.
    private func accepted(_ credential: String, _ pinned: AgentIdentity...) throws -> Bool {
        let fresh = try AgentIdentity.create()
        for each in pinned { fresh.trust(did: each.did, publicKey: each.publicKey, mldsaPublicKey: each.mldsaPublicKey) }
        let said = try fresh.verify(credential, status: .lists([:]))
        XCTAssertNotEqual(said.reason, "this credential was already used")
        return said.valid
    }

    private func withProof(_ credential: [String: Any], _ proof: Any) throws -> String {
        var out = credential
        out["proof"] = proof
        return try AgentIdentity.jsonText(out)
    }

    private func relabel(_ proof: Any, _ suite: String) -> [String: Any] {
        var out = proof as! [String: Any]
        out["cryptosuite"] = suite
        return out
    }

    private func proofs(_ credential: [String: Any]) throws -> [Any] {
        try XCTUnwrap(credential["proof"] as? [Any])
    }

    private func suite(_ proof: Any) -> String? {
        (proof as? [String: Any])?["cryptosuite"] as? String
    }

    func testAProofSetIsMadeByDefaultAndEveryAttackOnItIsRefused() throws {
        let issuer = try AgentIdentity.create()
        let other = try AgentIdentity.create()
        let good = try issuer.sign(action: "read", target: "files", resource: "a")
        let credential = try object(good)
        let set = try proofs(credential)
        XCTAssertEqual(set.map(suite), ["eddsa-jcs-2022", "mldsa44-jcs-2024"])
        XCTAssertTrue(try accepted(good, issuer))
        let ed = set[0], ml = set[1]

        // Strip a proof, as a list of one and as one object.
        XCTAssertFalse(try accepted(withProof(credential, [ed]), issuer))
        XCTAssertFalse(try accepted(withProof(credential, ed), issuer))
        XCTAssertFalse(try accepted(withProof(credential, [ml]), issuer))
        XCTAssertFalse(try accepted(withProof(credential, ml), issuer))

        // Swap proofs between two credentials of the same issuer.
        let second = try proofs(object(issuer.sign(action: "read", target: "files", resource: "b")))
        XCTAssertFalse(try accepted(withProof(credential, [ed, second[1]]), issuer))
        XCTAssertFalse(try accepted(withProof(credential, [second[0], ml]), issuer))

        // A tampered byte, in the document or in either proof.
        XCTAssertFalse(try accepted(good.replacingOccurrences(of: "\"files\"", with: "\"filez\""), issuer))
        for at in 0..<2 {
            var both = set
            var changed = both[at] as! [String: Any]
            var value = Array(changed["proofValue"] as! String)
            let mid = value.count / 2
            value[mid] = value[mid] == "A" ? "B" : "A"
            changed["proofValue"] = String(value)
            both[at] = changed
            XCTAssertFalse(try accepted(withProof(credential, both), issuer))
        }

        // The wrong ML-DSA key pinned.
        let misled = try AgentIdentity.create()
        misled.trust(did: issuer.did, publicKey: issuer.publicKey, mldsaPublicKey: other.mldsaPublicKey)
        XCTAssertFalse(try misled.verify(good))
        XCTAssertFalse(try AgentIdentity.verifyWith(good, publicKey: issuer.publicKey, mldsaPublicKey: other.mldsaPublicKey))
        XCTAssertTrue(try AgentIdentity.verifyWith(good, publicKey: issuer.publicKey, mldsaPublicKey: issuer.mldsaPublicKey))

        // The old composite suite, in the set and alone.
        XCTAssertFalse(try accepted(withProof(credential, [ed, relabel(ml, "hybrid-eddsa-mldsa44-jcs-2026")]), issuer))
        XCTAssertFalse(try accepted(withProof(credential, relabel(ml, "hybrid-eddsa-mldsa44-jcs-2026")), issuer))

        // ML-DSA-87 is off, as a label and as a level to sign with.
        XCTAssertFalse(try accepted(withProof(credential, [ed, relabel(ml, "mldsa87-jcs-2024")]), issuer))
        XCTAssertThrowsError(try AgentIdentity.create(postQuantumSuite: "mldsa87-jcs-2024"))
        XCTAssertThrowsError(try AgentIdentity.create(postQuantumSuite: "hybrid-eddsa-mldsa44-jcs-2026"))
    }

    func testAnIdentityAtMlDsa65SignsAtThatLevelAndALevelMismatchIsRefused() throws {
        let strong = try AgentIdentity.create(postQuantumSuite: "mldsa65-jcs-2024")
        let strongKey = try XCTUnwrap(strong.mldsaPublicKey)
        XCTAssertEqual(strongKey.count, 1952)
        let signed = try strong.sign(action: "read", target: "files", resource: "a")
        let high = try object(signed)
        let set = try proofs(high)
        XCTAssertEqual(suite(set[1]), "mldsa65-jcs-2024")
        XCTAssertTrue(try strong.verify(signed))
        XCTAssertTrue(try accepted(signed, strong))
        XCTAssertFalse(try accepted(withProof(high, [set[0], relabel(set[1], "mldsa44-jcs-2024")]), strong))

        let issuer = try AgentIdentity.create()
        let low = try object(issuer.sign(action: "read", target: "files", resource: "a"))
        let lowSet = try proofs(low)
        XCTAssertFalse(try accepted(withProof(low, [lowSet[0], relabel(lowSet[1], "mldsa65-jcs-2024")]), issuer))
        let crossed = try AgentIdentity.create()
        crossed.trust(did: issuer.did, publicKey: issuer.publicKey, mldsaPublicKey: strongKey)
        XCTAssertFalse(try crossed.verify(issuer.sign(action: "read", target: "files", resource: "b")))

        // Keys of each level, and keys that are none.
        XCTAssertEqual(try Vouch.generateMldsa().publicKey.count, 1312)
        XCTAssertEqual(try Vouch.generateMldsa(level: "ML-DSA-65").publicKey.count, 1952)
        XCTAssertEqual(try Vouch.generateMldsa(level: "ML-DSA-87").publicKey.count, 2592)
        XCTAssertThrowsError(try Vouch.generateMldsa(level: "ML-DSA-12"))
        XCTAssertTrue(try Multikey.encodeMldsaPublic(strongKey).hasPrefix("u"))
        XCTAssertEqual(try Multikey.decode(Multikey.encodeMldsaPublic(strongKey)).algorithm, "ML-DSA-65")
        // A key that is no ML-DSA key: nothing is trusted, and verify throws.
        for bad in [Data([0, 0, 0]), issuer.publicKey] {
            let picky = try AgentIdentity.create()
            picky.trust(did: issuer.did, publicKey: issuer.publicKey, mldsaPublicKey: bad)
            XCTAssertThrowsError(try picky.verify(issuer.sign(action: "read", target: "files", resource: "c")))
        }
    }

    func testAnEd25519OnlyCredentialPassesOnlyTheOptOutAndOnlyWhileNoMlDsaKeyIsKnown() throws {
        let issuer = try AgentIdentity.create()
        func plain(_ resource: String) throws -> String {
            try issuer.sign(action: "read", target: "files", resource: resource, options: classical)
        }
        XCTAssertEqual((try object(plain("a"))["proof"] as? [String: Any])?["cryptosuite"] as? String, "eddsa-jcs-2022")

        // The stranger trusts the Ed25519 key alone; the checker knows the ML-DSA key too.
        let stranger = try AgentIdentity.create()
        stranger.trust(did: issuer.did, publicKey: issuer.publicKey)
        let checker = try AgentIdentity.create()
        checker.trust(did: issuer.did, publicKey: issuer.publicKey, mldsaPublicKey: issuer.mldsaPublicKey)

        XCTAssertFalse(try stranger.verify(plain("b")))
        XCTAssertTrue(try stranger.verify(plain("c"), status: .lists([:]), requirePostQuantum: false).valid)
        XCTAssertFalse(try checker.verify(plain("d"), status: .lists([:]), requirePostQuantum: false).valid)
        XCTAssertFalse(try issuer.verify(plain("e"), status: .lists([:]), requirePostQuantum: false).valid)
        let loose = AgentVerifyOptions(requirePostQuantum: false)
        XCTAssertTrue(try stranger.verify(plain("f"), options: loose).valid)
        XCTAssertFalse(try checker.verify(plain("g"), options: loose).valid)
        XCTAssertFalse(try stranger.verify(plain("h"), options: AgentVerifyOptions()).valid)

        // An identity with no ML-DSA key signs nothing by default, and says what to do.
        let old = try AgentIdentity.create(postQuantumSuite: "")
        XCTAssertNil(old.mldsaPublicKey)
        XCTAssertThrowsError(try old.sign(action: "read", target: "files", resource: "a")) {
            XCTAssertTrue("\($0)".contains("postQuantum: false"), "\($0)")
        }
        XCTAssertThrowsError(try old.delegate(to: issuer.did, action: "read", target: "files", resource: "a")) {
            XCTAssertTrue("\($0)".contains("postQuantum: false"), "\($0)")
        }
        XCTAssertEqual(
            (try object(old.sign(action: "read", target: "files", resource: "a", options: classical))["proof"]
                as? [String: Any])?["cryptosuite"] as? String,
            "eddsa-jcs-2022")

        // The defaults, as the shared names list says.
        XCTAssertTrue(SignOptions().postQuantum)
        XCTAssertTrue(DelegateOptions().postQuantum)
        XCTAssertTrue(ReplicaOptions().postQuantum)
        XCTAssertTrue(AgentVerifyOptions().requirePostQuantum)
    }
}
