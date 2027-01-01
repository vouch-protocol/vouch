import Foundation
import XCTest

@testable import VouchCore

/// Printing a value that holds a private key shows no secret, in every way
/// Swift prints a value.
final class RedactedTests: XCTestCase {
    private struct Holder {
        let agent: AgentIdentity
        let keys: [AgentIdentity]
    }

    /// Every printed form of `value`: print, interpolation, String(reflecting:),
    /// dump, and the value inside a struct and an array.
    private func printed<T>(_ value: T) -> [String] {
        var dumped = ""
        dump(value, to: &dumped)
        var nested = ""
        dump([value], to: &nested)
        var shown = ""
        print(value, to: &shown)
        return [shown, "\(value)", String(describing: value), String(reflecting: value), dumped, nested,
                String(describing: [value]), String(reflecting: Optional(value))]
    }

    /// The forms a secret could take in printed text.
    private func forms(_ secret: Data) -> [String] {
        [secret.base64EncodedString(), secret.map { String(format: "%02x", $0) }.joined(),
         // dump lists a Data's bytes one to a line, as "- 12" (read with the
         // spaces taken out).
         secret.prefix(8).map { "-\($0)" }.joined()]
    }

    private func assertNoSecret(_ texts: [String], _ secrets: [Data], _ words: [String] = [],
                                file: StaticString = #filePath, line: UInt = #line) {
        for text in texts {
            let squeezed = text.filter { !$0.isWhitespace }
            for secret in secrets {
                for form in forms(secret) {
                    XCTAssertFalse(squeezed.contains(form), "a secret is printed in: \(text)", file: file, line: line)
                }
            }
            for word in words {
                XCTAssertFalse(text.contains(word), "\(word) is printed in: \(text)", file: file, line: line)
            }
        }
    }

    func testPrintingAnAgentShowsNoSecretKey() throws {
        let agent = try AgentIdentity.create()
        let seed = try agent.seedData
        let mldsaSecret = try XCTUnwrap(agent.mldsaSecretKeyB64.flatMap { Data(base64Encoded: $0) })
        var texts = printed(agent)
        texts += printed(Holder(agent: agent, keys: [agent]))
        texts += printed(ReplicaOptions(replica: agent))
        assertNoSecret(texts, [seed, mldsaSecret], ["mldsaSecretKey", "extra", "ed25519Seed"])
        // It still says whose it is.
        XCTAssertTrue("\(agent)".contains(agent.did))
        XCTAssertTrue("\(agent)".contains(agent.publicKey.base64EncodedString()))
        var dumped = ""
        dump(agent, to: &dumped)
        XCTAssertTrue(dumped.contains(agent.did))
        XCTAssertEqual(Mirror(reflecting: agent).children.compactMap(\.label), ["did", "publicKey", "mldsaPublicKey"])
    }

    func testPrintingAKeyPairShowsNoSecretKey() throws {
        let ed = try Vouch.generateEd25519()
        assertNoSecret(printed(ed), [ed.seed])
        XCTAssertTrue("\(ed)".contains(ed.didKey))
        let ml = try Vouch.generateMldsa()
        assertNoSecret(printed(ml), [ml.secretKey])
        let slh = try Vouch.generateSlhdsa128()
        assertNoSecret(printed(slh), [slh.secretKey])
        XCTAssertTrue("\(slh)".contains(slh.multikey))
        // Options that hold a key pair show none of it either.
        var options = RobotToolsOptions()
        options.mldsaKeys = ml
        assertNoSecret(printed(options), [ml.secretKey])
    }

    /// An ML-DSA key pinned for the identity's own DID counts: a credential of
    /// that DID with the Ed25519 proof alone is refused, under
    /// `requirePostQuantum` false too.
    func testAKeyPinnedForTheOwnDidRequiresItsProof() throws {
        let agent = try AgentIdentity.create(postQuantumSuite: "")
        XCTAssertNil(agent.mldsaPublicKey)
        let sign = { try agent.sign(action: "read", target: "t", resource: "r", options: SignOptions(postQuantum: false)) }
        let loose = AgentVerifyOptions(requirePostQuantum: false)
        // With nothing pinned, the Ed25519 proof alone is taken when asked to.
        XCTAssertTrue(try agent.verify(try sign(), status: .lists([:]), requirePostQuantum: false).valid)
        XCTAssertTrue(try agent.verify(try sign(), options: loose).valid)

        let pinned = try Vouch.generateMldsa().publicKey
        agent.trust(did: agent.did, publicKey: agent.publicKey, mldsaPublicKey: pinned)
        let outcome = try agent.verify(try sign(), status: .lists([:]), requirePostQuantum: false)
        XCTAssertFalse(outcome.valid)
        XCTAssertFalse(try agent.verify(try sign(), options: loose).valid)

        // An identity with an ML-DSA key of its own checks with that key.
        let both = try AgentIdentity.create()
        both.trust(did: both.did, publicKey: both.publicKey, mldsaPublicKey: pinned)
        let signed = try both.sign(action: "read", target: "t", resource: "r")
        XCTAssertTrue(try both.verify(signed, status: .lists([:])).valid)
        XCTAssertTrue(try both.verify(try both.sign(action: "read", target: "t", resource: "r"), options: AgentVerifyOptions()).valid)
    }
}
