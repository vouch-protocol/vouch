import XCTest

@testable import VouchCore

/// The names every Vouch Protocol SDK shares. The list is
/// test-vectors/names/names.json. The earlier names keep working and give the
/// same answer.
final class VouchNamesTests: XCTestCase {
    private func resource(_ name: String) throws -> [String: Any] {
        let url = try XCTUnwrap(Bundle.module.url(forResource: name, withExtension: "json"), name)
        return try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
    }

    private func jsonText(_ value: Any) throws -> String {
        String(decoding: try JSONSerialization.data(withJSONObject: value), as: UTF8.self)
    }

    private func bytes(_ value: Any?) throws -> Data {
        try XCTUnwrap(Data(base64Encoded: try XCTUnwrap(value as? String)))
    }

    // MARK: The shared list

    /// Each name this SDK has from the shared list, with a use of it. The test
    /// only builds when every one of them exists.
    private let known: [String: () -> Bool] = [
        "call|Vouch|verifyWithKeys": {
            _ = Vouch.verifyWithKeys(_:publicKey:mldsa44PublicKey:slhdsa128PublicKey:now:clockSkewSeconds:trustedRoot:requirePostQuantum:)
            return true
        },
        "option|Vouch.verifyWithKeys|publicKey": {
            (try? Vouch.verifyWithKeys("{}", publicKey: Data())) == nil
        },
        "option|Vouch.verifyWithKeys|mldsa44PublicKey": {
            (try? Vouch.verifyWithKeys("{}", publicKey: Data(), mldsa44PublicKey: Data())) == nil
        },
        "option|Vouch.verifyWithKeys|slhdsa128PublicKey": {
            (try? Vouch.verifyWithKeys("{}", publicKey: Data(), slhdsa128PublicKey: Data())) == nil
        },
        "option|Vouch.verifyWithKeys|now": {
            (try? Vouch.verifyWithKeys("{}", publicKey: Data(), now: "2026-12-01T10:01:00Z")) == nil
        },
        "option|Vouch.verifyWithKeys|clockSkewSeconds": {
            (try? Vouch.verifyWithKeys("{}", publicKey: Data(), clockSkewSeconds: 30)) == nil
        },
        "option|Vouch.verifyWithKeys|trustedRoot": {
            (try? Vouch.verifyWithKeys("{}", publicKey: Data(), trustedRoot: "did:web:yourcompany.com")) == nil
        },
        "option|Vouch.verifyWithKeys|requirePostQuantum": {
            (try? Vouch.verifyWithKeys("{}", publicKey: Data(), requirePostQuantum: false)) == nil
        },
        "option|Vouch.verify|trustedRoot": {
            (try? Vouch.verify("{}", publicKey: Data(), now: "2026-12-01T10:01:00Z", trustedRoot: ["did:web:a.example"])) == nil
        },
        "option|VouchFleet.verifyDelegatedChain|trustedRoot": {
            !VouchFleet.verifyDelegatedChain([], trustedRoot: []).ok
        },
        "call|Vouch|generateSlhdsa128": { (try? Vouch.generateSlhdsa128()) != nil },
        "call|Vouch|attachProof": {
            _ = Vouch.attachProof(_:seed:verificationMethod:created:)
            return true
        },
        "type||VouchError": { VouchError.Core(message: "x") == CoreError.Core(message: "x") },
    ]

    /// The earlier spelling of each of them. It keeps working.
    private let earlier: [String: () -> Bool] = [
        "Vouch.verifyWithKeys|trustedRoots": {
            _ = Vouch.verifyWithKeys(_:ed25519PublicKey:mldsa44PublicKey:slhdsa128PublicKey:now:clockSkewSeconds:trustedRoots:requirePostQuantum:)
            return true
        },
        "Vouch.verify|trustedRoots": {
            _ = Vouch.verify(_:publicKey:now:clockSkewSeconds:trustedRoots:)
            return true
        },
        "VouchFleet.verifyDelegatedChain|trustedRoots": {
            !VouchFleet.verifyDelegatedChain([], trustedRoots: [:]).ok
        },
        "Vouch|sign": {
            _ = Vouch.sign(_:seed:verificationMethod:created:)
            return true
        },
        "|CoreError": { CoreError.Core(message: "x") == VouchError.Core(message: "x") },
    ]

    func testEveryNameInTheSharedListExists() throws {
        let rows = try XCTUnwrap(try resource("names")["linked"] as? [[String: Any]])
        XCTAssertGreaterThanOrEqual(rows.count, 19)
        var listed = Set<String>()
        for row in rows {
            for entry in row["swift"] as? [[String: Any]] ?? [] {
                let name = try XCTUnwrap(entry["name"] as? String)
                let of = entry["of"] as? String ?? ""
                let key = "\(try XCTUnwrap(entry["kind"] as? String))|\(of)|\(name)"
                listed.insert(key)
                XCTAssertEqual(known[key]?(), true, "names.json lists \(key)")
                if let old = entry["old"] as? String {
                    XCTAssertEqual(earlier["\(of)|\(old)"]?(), true, "the earlier name \(of) \(old) still works")
                }
            }
        }
        XCTAssertEqual(listed, Set(known.keys), "this test and names.json list the same Swift names")
    }

    func testOptionDefaultsAreTheSharedOnes() throws {
        let rows = try XCTUnwrap(try resource("names")["linked"] as? [[String: Any]])
        let row = try XCTUnwrap(rows.first { $0["shared"] as? String == "verifyWithKeys" })
        var defaults: [String: String] = [:]
        for option in try XCTUnwrap(row["options"] as? [[String: String]]) {
            defaults[try XCTUnwrap(option["name"])] = option["default"]
        }
        XCTAssertEqual(defaults.count, 7)
        XCTAssertEqual(defaults["publicKeyB64"], "required")
        XCTAssertEqual(defaults["mldsa44PublicKeyB64"], "none")
        XCTAssertEqual(defaults["slhdsa128PublicKeyB64"], "none")
        XCTAssertEqual(defaults["now"], "the current time")
        XCTAssertEqual(defaults["clockSkewSeconds"], "30")
        XCTAssertEqual(defaults["trustedRoot"], "nobody")
        XCTAssertEqual(defaults["requirePostQuantum"], "false")

        // Only the key given: no post-quantum key, the current time, 30
        // seconds, nobody trusted, no post-quantum signature asked for.
        let agent = try VouchAgent.create()
        let fresh = try agent.sign(action: "read", target: "t", resource: "https://x/y")
        let now = VouchAgent.iso(Date())
        XCTAssertEqual(
            try Vouch.verifyWithKeys(fresh, publicKey: agent.publicKey),
            try Vouch.verifyWithKeys(
                fresh, ed25519PublicKey: agent.publicKey, mldsa44PublicKey: nil, slhdsa128PublicKey: nil, now: now,
                clockSkewSeconds: 30, trustedRoots: [], requirePostQuantum: false))
        XCTAssertTrue(try Vouch.verifyWithKeys(fresh, publicKey: agent.publicKey).valid)
        let old = try agent.sign(action: "read", target: "t", resource: "https://x/y", validSeconds: -600)
        XCTAssertFalse(try Vouch.verifyWithKeys(old, publicKey: agent.publicKey).timeValid)
    }

    // MARK: The shared chain vectors

    private struct ChainCase {
        let name: String
        let credential: String
        let key: Data
        let now: String
        let roots: [String]
        let expected: Bool
    }

    private func chainCases() throws -> [ChainCase] {
        var cases: [ChainCase] = []
        for c in try resource("flat")["cases"] as! [[String: Any]] {
            let credential = c["credential"] as! [String: Any]
            cases.append(
                ChainCase(
                    name: c["name"] as! String,
                    credential: try jsonText(credential),
                    key: try XCTUnwrap(VouchAgent.publicKeyForIssuer(credential["issuer"] as? String)),
                    now: c["now"] as! String,
                    roots: c["trustedRoots"] as! [String],
                    expected: c["expected"] is NSNull))
        }
        return cases
    }

    private func acceptedChain() throws -> ChainCase {
        try XCTUnwrap(try chainCases().first { $0.expected && $0.roots.count == 1 })
    }

    func testTrustedRootGivesTheSameAnswerAsEachEarlierCall() throws {
        let cases = try chainCases()
        XCTAssertGreaterThanOrEqual(cases.count, 30)
        var good = 0, bad = 0, single = 0
        for c in cases {
            let withRoots = try Vouch.verify(c.credential, publicKey: c.key, now: c.now, trustedRoots: c.roots)
            let positional = try Vouch.verifyWithKeys(
                c.credential, ed25519PublicKey: c.key, now: c.now, trustedRoots: c.roots)
            XCTAssertEqual(positional, withRoots, c.name)

            // A list of DIDs under the shared name, in verify and in verifyWithKeys.
            XCTAssertEqual(
                try Vouch.verify(c.credential, publicKey: c.key, now: c.now, trustedRoot: TrustedRoot(c.roots)),
                withRoots, c.name)
            XCTAssertEqual(
                try Vouch.verifyWithKeys(c.credential, publicKey: c.key, now: c.now, trustedRoot: TrustedRoot(c.roots)),
                withRoots, c.name)
            // One DID is a list of one.
            if c.roots.count == 1 {
                XCTAssertEqual(
                    try Vouch.verify(c.credential, publicKey: c.key, now: c.now, trustedRoot: TrustedRoot(c.roots[0])),
                    withRoots, c.name)
                XCTAssertEqual(
                    try Vouch.verifyWithKeys(c.credential, publicKey: c.key, now: c.now, trustedRoot: "\(c.roots[0])"),
                    withRoots, c.name)
                single += 1
            }

            // A map from DID to key gives the answer of verifyWithRootKeys.
            var keys: [String: Data] = [:]
            for root in c.roots { keys[root] = try XCTUnwrap(VouchAgent.publicKeyForIssuer(root)) }
            let withRootKeys = try Vouch.verifyWithRootKeys(c.credential, publicKey: c.key, now: c.now, rootKeys: keys)
            XCTAssertEqual(
                try Vouch.verify(c.credential, publicKey: c.key, now: c.now, trustedRoot: TrustedRoot(keys)),
                withRootKeys, c.name)
            XCTAssertEqual(
                try Vouch.verifyWithKeys(c.credential, publicKey: c.key, now: c.now, trustedRoot: TrustedRoot(keys)),
                withRootKeys, c.name)

            XCTAssertEqual(withRoots.valid, c.expected, c.name)
            if c.expected { good += 1 } else { bad += 1 }
        }
        XCTAssertTrue(good >= 5 && bad >= 5, "\(good) accepted and \(bad) refused")
        XCTAssertGreaterThanOrEqual(single, 5)
    }

    func testTrustedRootReadsADidAListAndAMapAsWritten() throws {
        let c = try acceptedChain()
        let key = try XCTUnwrap(VouchAgent.publicKeyForIssuer(c.roots[0]))
        XCTAssertEqual(TrustedRoot("did:web:a.example"), "did:web:a.example")
        XCTAssertEqual(TrustedRoot(["did:web:a.example", "did:web:b.example"]), ["did:web:a.example", "did:web:b.example"])
        XCTAssertEqual(TrustedRoot(["did:web:a.example": key]), ["did:web:a.example": key])
        XCTAssertEqual(TrustedRoot([String]()), [])
        XCTAssertEqual(TrustedRoot([String: Data]()), [:])
        XCTAssertNotEqual(TrustedRoot([String]()), TrustedRoot([String: Data]()))
        // A DID written twice in a map keeps its last key.
        XCTAssertEqual(["did:web:a.example": Data([1]), "did:web:a.example": key] as TrustedRoot, ["did:web:a.example": key])
    }

    func testAnEmptyListTrustsNobody() throws {
        let c = try acceptedChain()
        XCTAssertTrue(try Vouch.verifyWithKeys(c.credential, publicKey: c.key, now: c.now, trustedRoot: TrustedRoot(c.roots[0])).valid)
        let refused = try Vouch.verify(c.credential, publicKey: c.key, now: c.now, trustedRoots: [])
        XCTAssertFalse(refused.valid)
        XCTAssertEqual(refused.chainReason, "untrusted_principal")

        XCTAssertEqual(try Vouch.verifyWithKeys(c.credential, publicKey: c.key, now: c.now), refused)
        XCTAssertEqual(try Vouch.verifyWithKeys(c.credential, publicKey: c.key, now: c.now, trustedRoot: nil), refused)
        XCTAssertEqual(try Vouch.verifyWithKeys(c.credential, publicKey: c.key, now: c.now, trustedRoot: []), refused)
        XCTAssertEqual(try Vouch.verify(c.credential, publicKey: c.key, now: c.now, trustedRoot: []), refused)
        XCTAssertEqual(
            try Vouch.verifyWithKeys(c.credential, publicKey: c.key, now: c.now, trustedRoot: "did:web:someone-else.example"),
            refused)
        XCTAssertFalse(try Vouch.verifyWithKeys(c.credential, publicKey: c.key, now: c.now, trustedRoot: [:]).valid)
        XCTAssertFalse(try Vouch.verify(c.credential, publicKey: c.key, now: c.now, trustedRoot: [:]).valid)
        // Text that is not a DID is answered as the earlier call answers it,
        // and never accepted.
        for odd in ["", " ", "not a did", "did:web:", "example.com"] {
            let earlier = answer { try Vouch.verify(c.credential, publicKey: c.key, now: c.now, trustedRoots: [odd]) }
            XCTAssertEqual(
                answer { try Vouch.verifyWithKeys(c.credential, publicKey: c.key, now: c.now, trustedRoot: TrustedRoot(odd)) },
                earlier, odd)
            XCTAssertEqual(
                answer { try Vouch.verify(c.credential, publicKey: c.key, now: c.now, trustedRoot: TrustedRoot(odd)) },
                earlier, odd)
            XCTAssertFalse(earlier.contains("valid: true"), odd)
            XCTAssertNotEqual(earlier, answer { try Vouch.verify(c.credential, publicKey: c.key, now: c.now, trustedRoots: c.roots) })
        }
    }

    func testAMapOfKeysCannotBeMixedWithAPostQuantumOption() throws {
        let c = try acceptedChain()
        let keys = [c.roots[0]: try XCTUnwrap(VouchAgent.publicKeyForIssuer(c.roots[0]))]
        XCTAssertTrue(try Vouch.verifyWithKeys(c.credential, publicKey: c.key, now: c.now, trustedRoot: TrustedRoot(keys)).valid)

        let mixes: [() throws -> VerifyResult] = [
            { try Vouch.verifyWithKeys(c.credential, publicKey: c.key, now: c.now, trustedRoot: TrustedRoot(keys), requirePostQuantum: true) },
            { try Vouch.verifyWithKeys(c.credential, publicKey: c.key, mldsa44PublicKey: Data([0, 0, 0]), now: c.now, trustedRoot: TrustedRoot(keys)) },
            { try Vouch.verifyWithKeys(c.credential, publicKey: c.key, slhdsa128PublicKey: Data([0, 0, 0]), now: c.now, trustedRoot: TrustedRoot(keys)) },
            { try Vouch.verifyWithKeys(c.credential, publicKey: c.key, now: c.now, trustedRoot: [:], requirePostQuantum: true) },
        ]
        for mix in mixes {
            XCTAssertThrowsError(try mix()) { error in
                guard let refused = error as? VouchError, case .Core(let message) = refused else {
                    return XCTFail("expected a VouchError, got \(error)")
                }
                XCTAssertTrue(message.contains("verifyCredentialRequest"), message)
                XCTAssertTrue(message.contains("grantKeys"), message)
            }
        }
    }

    func testTheIssuerKeyAndTheClockAreChecked() throws {
        let c = try acceptedChain()
        let root = TrustedRoot(c.roots)
        let other = try Vouch.generateEd25519().publicKey
        XCTAssertFalse(try Vouch.verifyWithKeys(c.credential, publicKey: other, now: c.now, trustedRoot: root).proofValid)
        let changed = c.credential.replacingOccurrences(of: "calendar", with: "calendaR")
        XCTAssertNotEqual(changed, c.credential)
        XCTAssertFalse(try Vouch.verifyWithKeys(changed, publicKey: c.key, now: c.now, trustedRoot: root).proofValid)
        XCTAssertThrowsError(try Vouch.verifyWithKeys("not json", publicKey: c.key, now: c.now))
        // A key of the wrong length checks nothing out, as in the earlier call.
        for short in [Data(), Data([1, 2, 3])] {
            let answer = try Vouch.verifyWithKeys(c.credential, publicKey: short, now: c.now, trustedRoot: root)
            XCTAssertFalse(answer.proofValid)
            XCTAssertFalse(answer.valid)
            XCTAssertEqual(
                answer, try Vouch.verifyWithKeys(c.credential, ed25519PublicKey: short, now: c.now, trustedRoots: c.roots))
        }

        let answer = try Vouch.verifyWithKeys(c.credential, publicKey: c.key, now: c.now, trustedRoot: root)
        XCTAssertEqual(
            try Vouch.verifyWithKeys(c.credential, publicKey: c.key, now: c.now, clockSkewSeconds: 30, trustedRoot: root), answer)
        XCTAssertThrowsError(
            try Vouch.verifyWithKeys(c.credential, publicKey: c.key, now: c.now, clockSkewSeconds: 121, trustedRoot: root))
        XCTAssertThrowsError(
            try Vouch.verify(c.credential, publicKey: c.key, now: c.now, clockSkewSeconds: 121, trustedRoot: root))
        XCTAssertFalse(
            try Vouch.verifyWithKeys(c.credential, publicKey: c.key, now: "2126-01-01T00:00:00Z", trustedRoot: root).timeValid)
    }

    // MARK: The three signatures

    private func suites(of credentialJson: String) throws -> [String] {
        let credential = try JSONSerialization.jsonObject(with: Data(credentialJson.utf8)) as! [String: Any]
        let proofs = credential["proof"] as? [[String: Any]] ?? [credential["proof"] as! [String: Any]]
        return proofs.map { $0["cryptosuite"] as! String }
    }

    private let unsigned = """
        {"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1"],\
        "id":"urn:uuid:1","type":["VerifiableCredential","VouchCredential"],\
        "issuer":"did:web:names.example",\
        "validFrom":"2026-12-01T10:00:00Z","validUntil":"2026-12-01T10:05:00Z",\
        "credentialSubject":{"id":"did:web:names.example","vouchVersion":"1.0",\
        "intent":{"action":"read","target":"t","resource":"https://x/y"}}}
        """
    private let vm = "did:web:names.example#key-1"
    private let created = "2026-12-01T10:00:00Z"

    func testTheThreeSignaturesAreCheckedByName() throws {
        let all = try resource("all-suites")
        let hybrid = try resource("composite-refusal")
        let slh = try resource("slhdsa128")
        let credential = try jsonText(all["credential"]!)
        let now = all["now"] as! String
        let ed = try bytes((hybrid["ed25519"] as! [String: Any])["public_key_b64"])
        let ml = try bytes((hybrid["mldsa44"] as! [String: Any])["public_key_b64"])
        let slhKey = try bytes((slh["keys"] as! [String: Any])["publicKey_b64"])
        let slhOther = try bytes((slh["otherKeys"] as! [String: Any])["publicKey_b64"])
        XCTAssertEqual(try suites(of: credential), ["eddsa-jcs-2022", "mldsa44-jcs-2024", "slhdsa128-jcs-2024"])

        // Ed25519, ML-DSA-44 and SLH-DSA: every signature present needs its key.
        let three = try Vouch.verifyWithKeys(credential, publicKey: ed, mldsa44PublicKey: ml, slhdsa128PublicKey: slhKey, now: now)
        XCTAssertTrue(three.valid)
        XCTAssertEqual(
            try Vouch.verifyWithKeys(credential, ed25519PublicKey: ed, mldsa44PublicKey: ml, slhdsa128PublicKey: slhKey, now: now),
            three)
        XCTAssertTrue(
            try Vouch.verifyWithKeys(
                credential, publicKey: ed, mldsa44PublicKey: ml, slhdsa128PublicKey: slhKey, now: now, requirePostQuantum: true
            ).valid)
        let noSlh = try Vouch.verifyWithKeys(credential, publicKey: ed, mldsa44PublicKey: ml, now: now)
        XCTAssertFalse(noSlh.proofValid)
        XCTAssertEqual(try Vouch.verifyWithKeys(credential, ed25519PublicKey: ed, mldsa44PublicKey: ml, now: now), noSlh)
        XCTAssertFalse(try Vouch.verifyWithKeys(credential, publicKey: ed, slhdsa128PublicKey: slhKey, now: now).proofValid)
        XCTAssertFalse(try Vouch.verifyWithKeys(credential, publicKey: ed, now: now).proofValid)
        XCTAssertFalse(
            try Vouch.verifyWithKeys(credential, publicKey: ed, mldsa44PublicKey: ml, slhdsa128PublicKey: slhOther, now: now).proofValid)
        XCTAssertThrowsError(
            try Vouch.verifyWithKeys(credential, publicKey: ed, mldsa44PublicKey: ml, slhdsa128PublicKey: ed + Data([0]), now: now))
        // verify takes one signature (Ed25519), so it refuses the set.
        XCTAssertFalse(try Vouch.verify(credential, publicKey: ed, now: now, trustedRoot: []).valid)

        // One signature (Ed25519): a post-quantum key given, or
        // requirePostQuantum, asks for a signature it does not have.
        let pair = try Vouch.generateEd25519()
        let one = try Vouch.attachProof(unsigned, seed: pair.seed, verificationMethod: vm, created: created)
        XCTAssertEqual(try suites(of: one), ["eddsa-jcs-2022"])
        let at = "2026-12-01T10:01:00Z"
        XCTAssertTrue(try Vouch.verifyWithKeys(one, publicKey: pair.publicKey, now: at).valid)
        XCTAssertFalse(try Vouch.verifyWithKeys(one, publicKey: pair.publicKey, now: at, requirePostQuantum: true).proofValid)
        XCTAssertFalse(try Vouch.verifyWithKeys(one, publicKey: pair.publicKey, mldsa44PublicKey: ml, now: at).proofValid)
        XCTAssertFalse(try Vouch.verifyWithKeys(one, publicKey: pair.publicKey, slhdsa128PublicKey: slhKey, now: at).proofValid)
    }

    /// What a check answered, or the refusal it threw.
    private func answer<T>(_ check: () throws -> T) -> String {
        do {
            return "\(try check())"
        } catch {
            return "refused: \(error)"
        }
    }

    func testAttachProofIsSignUnderTheSharedName() throws {
        let pair = try Vouch.generateEd25519()
        // One signature, Ed25519, and the same bytes as the earlier name gives.
        let attached = try Vouch.attachProof(unsigned, seed: pair.seed, verificationMethod: vm, created: created)
        XCTAssertEqual(attached, try Vouch.sign(unsigned, seed: pair.seed, verificationMethod: vm, created: created))
        XCTAssertEqual(try suites(of: attached), ["eddsa-jcs-2022"])
        XCTAssertTrue(try Vouch.verifyProof(attached, publicKey: pair.publicKey))

        // A proof that was already there is replaced, on one signature and on a set.
        let second = try Vouch.generateEd25519()
        let again = try Vouch.attachProof(attached, seed: second.seed, verificationMethod: vm, created: created)
        XCTAssertEqual(try suites(of: again), ["eddsa-jcs-2022"])
        XCTAssertTrue(try Vouch.verifyProof(again, publicKey: second.publicKey))
        XCTAssertFalse(try Vouch.verifyProof(again, publicKey: pair.publicKey))
        let set = try jsonText(try resource("all-suites")["credential"]!)
        XCTAssertEqual(try suites(of: set).count, 3)
        XCTAssertEqual(
            try suites(of: try Vouch.attachProof(set, seed: pair.seed, verificationMethod: "did:web:pq.example#key-1", created: created)),
            ["eddsa-jcs-2022"])

        // The same refusals under both names.
        XCTAssertThrowsError(try Vouch.attachProof(unsigned, seed: Data([1, 2, 3]), verificationMethod: vm, created: created))
        XCTAssertThrowsError(try Vouch.sign(unsigned, seed: Data([1, 2, 3]), verificationMethod: vm, created: created))
        XCTAssertThrowsError(try Vouch.attachProof("not json", seed: pair.seed, verificationMethod: vm, created: created))
        XCTAssertThrowsError(try Vouch.sign("not json", seed: pair.seed, verificationMethod: vm, created: created))
    }

    func testVouchErrorIsTheErrorTheCoreThrows() throws {
        XCTAssertTrue(VouchError.self == CoreError.self)
        XCTAssertThrowsError(try Vouch.canonicalize("{")) { error in
            XCTAssertTrue(error is VouchError)
            XCTAssertTrue(error is CoreError)
            XCTAssertNotNil((error as? VouchError)?.help)
        }
        XCTAssertEqual(VouchError.Core(message: "Delegation refused: the parent grant has expired").code, "outside_validity_window")
    }

    // MARK: The fleet check

    private func outcome(_ r: VouchFleet.ChainResult) -> String {
        "\(r.ok)|\(r.reason ?? "-")|\(r.code ?? "-")|\(r.rootDid ?? "-")|\(r.leaf?.id ?? "-")"
    }

    private struct FleetCase {
        let name: String
        let credentials: [String]
        let keys: [String: Data]
        let expected: Bool
    }

    private func fleetCases() throws -> [FleetCase] {
        var cases: [FleetCase] = []
        for c in try resource("flat")["fleet"] as! [[String: Any]] {
            var keys: [String: Data] = [:]
            for did in (c["trustedRoots"] as! [String: Any]).keys {
                keys[did] = try XCTUnwrap(VouchAgent.publicKeyForIssuer(did))
            }
            cases.append(
                FleetCase(
                    name: c["name"] as! String,
                    credentials: try (c["credentials"] as! [[String: Any]]).map { try jsonText($0) },
                    keys: keys,
                    expected: c["expected"] is NSNull))
        }
        return cases
    }

    func testTheFleetTrustedRootGivesTheSameAnswerAsTrustedRoots() throws {
        let cases = try fleetCases()
        XCTAssertGreaterThanOrEqual(cases.count, 12)
        var good = 0, bad = 0
        for c in cases {
            let earlier = VouchFleet.verifyDelegatedChain(c.credentials, trustedRoots: c.keys)
            XCTAssertEqual(earlier.ok, c.expected, c.name)
            if earlier.ok { good += 1 } else { bad += 1 }

            // The map, under the shared name.
            XCTAssertEqual(outcome(VouchFleet.verifyDelegatedChain(c.credentials, trustedRoot: TrustedRoot(c.keys))), outcome(earlier), c.name)
            // did:key roots carry their keys, so their DIDs are enough.
            XCTAssertEqual(
                outcome(VouchFleet.verifyDelegatedChain(c.credentials, trustedRoot: TrustedRoot(Array(c.keys.keys)))),
                outcome(earlier), c.name)
            if c.keys.count == 1, let did = c.keys.keys.first {
                XCTAssertEqual(outcome(VouchFleet.verifyDelegatedChain(c.credentials, trustedRoot: TrustedRoot(did))), outcome(earlier), c.name)
            }

            // Every other option is passed on as the earlier call takes it.
            XCTAssertEqual(
                outcome(
                    VouchFleet.verifyDelegatedChain(
                        c.credentials, trustedRoot: TrustedRoot(c.keys), revoked: { _ in true }, clockSkewSeconds: 0,
                        requireAction: "write", requireTarget: "t", requireResource: "r", checkStatus: false)),
                outcome(
                    VouchFleet.verifyDelegatedChain(
                        c.credentials, trustedRoots: c.keys, revoked: { _ in true }, clockSkewSeconds: 0,
                        requireAction: "write", requireTarget: "t", requireResource: "r", checkStatus: false)),
                c.name)
            XCTAssertEqual(
                outcome(VouchFleet.verifyDelegatedChain(c.credentials, trustedRoot: TrustedRoot(c.keys), requireAction: "write")),
                outcome(VouchFleet.verifyDelegatedChain(c.credentials, trustedRoots: c.keys, requireAction: "write")),
                c.name)
            XCTAssertEqual(
                outcome(VouchFleet.verifyDelegatedChain(c.credentials, trustedRoot: TrustedRoot(c.keys), statusListsJson: "{}")),
                outcome(VouchFleet.verifyDelegatedChain(c.credentials, trustedRoots: c.keys, statusListsJson: "{}")),
                c.name)
        }
        XCTAssertTrue(good >= 3 && bad >= 5, "\(good) accepted and \(bad) refused")
    }

    func testTheFleetCheckTrustsNobodyUnlessTold() throws {
        let c = try XCTUnwrap(try fleetCases().first { $0.name == "fleet_valid" })
        let root = try XCTUnwrap(c.keys.keys.first)
        XCTAssertTrue(VouchFleet.verifyDelegatedChain(c.credentials, trustedRoot: TrustedRoot(root)).ok)
        XCTAssertTrue(VouchFleet.verifyDelegatedChain(c.credentials, trustedRoot: [root: c.keys[root]!]).ok)

        let nobody = outcome(VouchFleet.verifyDelegatedChain(c.credentials, trustedRoots: [:]))
        XCTAssertTrue(nobody.hasPrefix("false|"))
        XCTAssertEqual(outcome(VouchFleet.verifyDelegatedChain(c.credentials, trustedRoot: [])), nobody)
        XCTAssertEqual(outcome(VouchFleet.verifyDelegatedChain(c.credentials, trustedRoot: [:])), nobody)
        XCTAssertEqual(outcome(VouchFleet.verifyDelegatedChain(c.credentials, trustedRoot: TrustedRoot([String]()))), nobody)

        // Another root is not trusted, with its key or without.
        let stranger = try VouchAgent.create()
        XCTAssertFalse(VouchFleet.verifyDelegatedChain(c.credentials, trustedRoot: TrustedRoot(stranger.did)).ok)
        XCTAssertFalse(VouchFleet.verifyDelegatedChain(c.credentials, trustedRoot: [stranger.did: stranger.publicKey]).ok)
        // The right DID under another key is refused.
        XCTAssertFalse(VouchFleet.verifyDelegatedChain(c.credentials, trustedRoot: [root: stranger.publicKey]).ok)

        // A DID that does not carry its key needs the key: nothing is fetched.
        let needKey: [TrustedRoot] = [
            "did:web:yourcompany.com", [root, "did:web:yourcompany.com"], "yourcompany.com", "did:key:zNotAKey", "",
            "did:key:", TrustedRoot("DID:KEY:" + root.dropFirst("did:key:".count)), TrustedRoot(" " + root),
            TrustedRoot(root + " "), [root, ""],
            // Keys of small order: all zero, and 01 00..00.
            "did:key:z6MkeTG3bFFSLYVU7VqhgZxqr6YzpaGrQtFMh1uvqGy1vDnP", [root, "did:key:z6MkeXATEjyXENzBXBxgC5EHk2JE5aqd7qMGGtDpLUH1e2Sj"],
        ]
        for trustedRoot in needKey {
            let refused = VouchFleet.verifyDelegatedChain(c.credentials, trustedRoot: trustedRoot)
            XCTAssertFalse(refused.ok)
            // The same text in every SDK.
            XCTAssertEqual(
                refused.reason,
                "a trusted root given without its key must be an Ed25519 did:key: give its key too, a fleet root is always a key you hold")
            XCTAssertNil(refused.leaf)
        }
    }
}
