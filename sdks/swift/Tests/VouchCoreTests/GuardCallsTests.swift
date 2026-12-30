import Foundation
import XCTest

@testable import VouchCore

/// What a call must name as its resource, and the caller's workload read from its
/// client certificate.
final class GuardCallsTests: XCTestCase {
    private static let agent = "spiffe://example.org/ns/prod/sa/agent"
    private static let vectorNow = Date(timeIntervalSince1970: 1_796_126_400)

    private func vector(_ name: String) throws -> Json { try JsonReader.read(sharedVector(name)) }

    private func der(_ pems: Json?) -> [Data] {
        (pems?.strings ?? []).map { pem in
            Data(base64Encoded: pem.split(separator: "\n").filter { !$0.hasPrefix("-----") }.joined())!
        }
    }

    private func chain(_ name: String) throws -> [Data] {
        for item in try vector("spiffe/peer-certificates.json")["cases"]!.array where item["name"]?.string == name {
            return der(item["chain"])
        }
        XCTFail("no case \(name)")
        return []
    }

    private func bundles(_ file: String = "spiffe/peer-certificates.json") throws -> [String: String] {
        let members = try vector(file)["bundles"]!.members!
        return Dictionary(uniqueKeysWithValues: members.map { ($0.name, $0.value.strings!.joined()) })
    }

    private func read(_ reader: PeerCertificate, _ chain: [Data], _ at: Date) -> String {
        do { return try reader.read(chain, at: at) } catch let refused as PeerCertificateError {
            return refused.reason
        } catch { return "\(error)" }
    }

    func testCallResourceAsTheVectorSays() throws {
        for item in try vector("call-resource/vector.json")["cases"]!.array {
            let name = item["name"]!.string!
            let got = try? Guard.callResource(item["arguments"]!.string!, template: item["template"]?.string)
            XCTAssertEqual(got, item["resource"]?.string, name)
        }
    }

    // Real signatures: checked by the Security framework where there is one, else by
    // the core.
    func testCertificatesAsTheVectorSays() throws {
        for file in ["spiffe/peer-certificates.json", "spiffe/svid-certificates.json"] {
            for item in try vector(file)["cases"]!.array {
                let name = item["name"]!.string!
                // A reader of its own: it remembers the intermediates it has seen.
                let reader = try PeerCertificate(bundles: bundles(file))
                var said: String?
                let got: String
                do {
                    got = try reader.read(der(item["chain"]), at: GuardCallsTests.vectorNow)
                } catch let refused as PeerCertificateError {
                    got = refused.reason
                    said = refused.detail
                }
                XCTAssertEqual(got, item["spiffeId"]?.string ?? item["reason"]?.string, name)
                XCTAssertEqual(said, item["detail"]?.string, name)
            }
        }
    }

    /// A client can name a new signature type on every call: the reason is said
    /// once, and remembered without its detail.
    func testEachReasonIsToldOnceWhateverItsDetail() throws {
        let file = "spiffe/svid-certificates.json"
        let reader = try PeerCertificate(bundles: try bundles(file))
        let leaf = der(try vector(file)["cases"]!.array.first { $0["name"]?.string == "a SHA-1 signature" }?["chain"])[0]
        // sha1WithRSAEncryption, 1.2.840.113549.1.1.5, in the certificate and in its signature.
        let oid: [UInt8] = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05]
        let bytes = [UInt8](leaf)
        let at = (0...(bytes.count - oid.count)).filter { Array(bytes[$0..<($0 + oid.count)]) == oid }
        XCTAssertEqual(at.count, 2)
        var details = Set<String>()
        // 100 certificates, each with a signature type of its own.
        for last in 0x10..<0x74 {
            var patched = bytes
            for i in at { patched[i + oid.count - 1] = UInt8(last) }
            do {
                _ = try reader.read([Data(patched)], at: Self.vectorNow)
                XCTFail("a signature type of its own is refused")
            } catch let refused as PeerCertificateError {
                XCTAssertEqual(refused.reason, "svid_untrusted")
                XCTAssertTrue(refused.detail?.contains("1.2.840.113549.1.1.\(last)") == true, refused.detail ?? "")
                details.insert(refused.detail ?? "")
            }
            XCTAssertNil(reader.readOrNil([Data(patched)], at: Self.vectorNow))
        }
        XCTAssertEqual(details.count, 100)
        XCTAssertEqual(reader.told, ["svid_untrusted"])
    }

    func testTheSharedChainsAsPythonJudgesThem() throws {
        let file = try vector("spiffe/svid-chains.json")
        let domain = file["trustDomain"]!.string!
        let now = ISO8601DateFormatter().date(from: file["now"]!.string!)!
        for item in file["cases"]!.array {
            let reader = try PeerCertificate(bundles: [domain: item["bundle"]!.strings!.joined()])
            let got = read(reader, der(item["chain"]), now)
            XCTAssertEqual(got, item["spiffeId"]?.string ?? item["reason"]?.string, item["name"]!.string!)
        }
    }

    func testASetupMistakeNoCertificateAndAHostThatSaysNo() throws {
        XCTAssertThrowsError(try PeerCertificate(bundles: ["example.org": "junk"]))
        let reader = try PeerCertificate(bundles: bundles())
        XCTAssertEqual(read(reader, [], Date()), "svid_unavailable")
        XCTAssertNil(reader.readOrNil([Data([1, 2, 3])]))
        let no = try PeerCertificate(bundles: bundles(), verify: { _ in false })
        XCTAssertEqual(read(no, try chain("a long-lived ECDSA workload"), Date()), "svid_untrusted")
    }

    private static let ed25519Accepted = #"{"credential":{"requirePostQuantum":false}}"#

    private func gate(reads: Bool) throws -> (AgentIdentity, Guard) {
        let keys = try Vouch.generateEd25519()
        let did = keys.didKey
        let agent = AgentIdentity.load(did: did, seed: keys.seed, publicKey: keys.publicKey)
        let now = Date()
        let format = ISO8601DateFormatter()
        let binding = """
            {"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1"],
             "type":["VerifiableCredential","VouchSpiffeBinding"],
             "id":"urn:uuid:5f0c6f5e-8d2a-4f7e-9a51-0b6f2c1d7e42","issuer":"\(did)",
             "validFrom":"\(format.string(from: now - 60))","validUntil":"\(format.string(from: now + 3600))",
             "credentialSubject":{"id":"\(did)","spiffeId":"\(GuardCallsTests.agent)","trustDomain":"example.org"}}
            """
        let signed = try Vouch.attachProof(
            binding, seed: keys.seed, verificationMethod: "\(did)#\(did.dropFirst("did:key:".count))",
            created: format.string(from: now))
        // The workload here holds an Ed25519 key alone, so this guard accepts that.
        let rules = try Rules(target: "crm", trustedRoot: did, sections: GuardCallsTests.ed25519Accepted).allow("read_customer", resource: "customers/**")
        let guarded = try Guard(
            rules, replayStore: MemoryReplayStore(), spiffe: try SpiffeBindings(bindings: [signed]),
            peerCertificate: reads ? try PeerCertificate(bundles: bundles()) : nil, log: { _ in }, audit: .off)
        return (agent, guarded)
    }

    private func credential(_ agent: AgentIdentity) throws -> String {
        try agent.sign(
            action: "read_customer", target: "crm", resource: "customers/7",
            options: SignOptions(postQuantum: false))
    }

    func testTheWorkloadComesFromTheCertificateAlone() throws {
        #if canImport(Security)
        let workloads = ["a long-lived workload", "a long-lived ECDSA workload"]
        #else
        let workloads = ["a long-lived workload"]
        #endif
        let (agent, guarded) = try gate(reads: true)
        func ask(_ passed: String?, _ workload: String?) throws -> Bool {
            let presented = try workload.map(chain)
            return guarded.check(
                try credential(agent),
                Call("read_customer", "customers/7", peerSpiffeId: passed, peerCertificate: presented)
            ).allowed
        }
        for workload in workloads { XCTAssertTrue(try ask(nil, workload), workload) }
        XCTAssertTrue(try ask("spiffe://example.org/other", "a long-lived workload"))
        XCTAssertFalse(try ask(GuardCallsTests.agent, "another long-lived workload"))
        XCTAssertFalse(try ask(GuardCallsTests.agent, nil))
        for refused in [
            "two SPIFFE IDs", "a web address only", "a partner's authority signs our ID", "a trust domain nobody accepts",
            "expired",
        ] {
            XCTAssertFalse(try ask(GuardCallsTests.agent, refused), refused)
        }
    }

    func testWithNoReaderACertificateStillSilencesThePassedId() throws {
        let (agent, guarded) = try gate(reads: false)
        XCTAssertTrue(
            guarded.check(
                try credential(agent), Call("read_customer", "customers/7", peerSpiffeId: GuardCallsTests.agent)
            ).allowed)
        let refused = guarded.check(
            try credential(agent),
            Call(
                "read_customer", "customers/7", peerSpiffeId: GuardCallsTests.agent,
                peerCertificate: try chain("a long-lived workload")))
        XCTAssertFalse(refused.allowed)
        XCTAssertEqual(refused.detail, "no SPIFFE ID from the mTLS peer")
    }

    func testAReaderWithoutSpiffeBindingsStopsTheStart() throws {
        let keys = try Vouch.generateEd25519()
        let rules = try Rules(target: "crm", trustedRoot: keys.didKey).allow("read_customer", resource: "customers/**")
        XCTAssertThrowsError(
            try Guard(
                rules, replayStore: MemoryReplayStore(), peerCertificate: try PeerCertificate(bundles: bundles()),
                log: { _ in }, audit: .off)
        ) { error in
            XCTAssertTrue(
                "\(error)".hasPrefix(
                    "peerCertificate says which workspace a call comes from, and the guard does not check it."),
                "\(error)")
        }
    }

    func testAToolThatExistsButIsNotAllowedAndAResourceOutsideTheTemplate() throws {
        let agent = try AgentIdentity.create()
        let guarded = try Guard(
            try Rules(target: "crm", trustedRoot: agent.did, sections: PinnedKeys.sections(agent)).allow("read_customer", resource: "customers/**"),
            replayStore: MemoryReplayStore(), log: { _ in }, audit: .off)
        func ask(_ tool: String, _ id: String, signedFor: String) throws -> Decision {
            let credential = try agent.sign(action: tool, target: "crm", resource: signedFor)
            let params = Json.object([
                Json.Member("name", .string(tool)),
                Json.Member("arguments", .object([Json.Member("id", .string(id))])),
                Json.Member(
                    "_meta", .object([Json.Member("com.vouch-protocol/credential", .string(credential))])),
            ])
            return guarded.checkToolCall(params.text, resource: "customers/{id}")
        }
        XCTAssertTrue(try ask("read_customer", "7", signedFor: "customers/7").allowed)
        XCTAssertEqual(
            try ask("delete_customer", "7", signedFor: "customers/7").reason, GuardReason.noMatchingRule)
        XCTAssertEqual(try ask("read_customer", "8", signedFor: "customers/7").reason, GuardReason.mismatch)
        XCTAssertFalse(try ask("read_customer", "../admin", signedFor: "customers/7").allowed)
    }
}
