import Foundation
import XCTest

@testable import VouchCore

final class MediaTransportTests: XCTestCase {
    private func testSound(_ samples: Int) -> Data {
        var out = [UInt8]()
        out.reserveCapacity(samples * 2)
        for i in 0..<samples {
            let value = UInt16(bitPattern: Int16((i * 7919) % 20001 - 10000))
            out.append(UInt8(value & 0xff))
            out.append(UInt8(value >> 8))
        }
        return Data(out)
    }

    private func cases() throws -> [Members] {
        try ["mt-vec1", "mt-vec2"].flatMap { name -> [Members] in
            let url = try XCTUnwrap(Bundle.module.url(forResource: name, withExtension: "json"))
            let vector = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? Members)
            return try XCTUnwrap(vector["cases"] as? [Members])
        }
    }

    func testEveryVectorAnswersAsTheReferenceDid() throws {
        var count = 0
        for c in try cases() {
            count += 1
            let name = try XCTUnwrap(c["name"] as? String)
            let rules = try XCTUnwrap(c["rules"] as? String)
            var request = try XCTUnwrap(c["request"] as? Members)
            // The shared records have the Ed25519 signature alone, signed and checked.
            let fn = request["fn"] as? String ?? ""
            if ["recordSign", "provenanceSign", "attributionRecord", "attributionFinalize", "toolSign"].contains(fn) {
                request["postQuantum"] = false
            }
            let checks = [
                "recordStep", "provenanceVerify", "provenanceReplay", "replayCheck", "attributionVerify",
                "attributionBlame", "toolCheck",
            ]
            if checks.contains(fn) { request["requirePostQuantum"] = false }
            var data: Data?
            func run() throws -> Members {
                switch rules {
                case "media": return try VouchRules.media(request)
                case "transport": return try VouchRules.transport(request)
                case "tool": return try VouchRules.tool(request)
                default:
                    let input = (c["dataB64"] as? String).flatMap { Data(base64Encoded: $0) }
                        ?? testSound(c["sound"] as? Int ?? 0)
                    let (answer, out) = try VouchRules.bytes(request, input)
                    data = out
                    return answer
                }
            }
            if c["error"] != nil {
                XCTAssertThrowsError(try run(), name)
                continue
            }
            var answer = try run()
            // Beyond the reference's answer: who was checked on one signature.
            if request["requirePostQuantum"] as? Bool == false { answer["oneSignature"] = nil }
            let expected = try XCTUnwrap(c["expect"] as? Members)
            XCTAssertEqual(answer as NSDictionary, expected as NSDictionary, name)
            if c["markFound"] != nil {
                let found = try VouchMedia.detectWatermark(
                    XCTUnwrap(data), members: ["sampleRate": request["sampleRate"] as Any])
                XCTAssertEqual(found["payloadHash"] as? String, answer["payloadHash"] as? String, name)
                // The very same samples on every platform.
                XCTAssertEqual(
                    try VouchMedia.computeFileDigest(XCTUnwrap(data)), c["markedDigest"] as? String, name)
            }
        }
        XCTAssertEqual(count, 100)
    }

    private func agent() throws -> (seed: Data, seedB64: String, did: String) {
        let pair = try generateEd25519()
        return (pair.seed, pair.seed.base64EncodedString(), pair.didKey)
    }

    private func valid(_ answer: Members) -> Bool { answer["valid"] as? Bool == true }

    func testARecordRefusesTamperAndAnotherKey() throws {
        let me = try agent()
        let other = try agent()
        let file = Data([1, 2, 3])
        // The record is signed and read with the Ed25519 key alone.
        let one: Members = ["requirePostQuantum": false]
        let signed = try VouchMedia.signImageNative(file, seed: me.seed, members: ["did": me.did, "displayName": "Ana", "postQuantum": false])
        let record = try XCTUnwrap(signed["record"] as? String)
        XCTAssertTrue(valid(try VouchMedia.verifyImageNative(file, record: record, members: one)))
        XCTAssertFalse(valid(try VouchMedia.verifyImageNative(Data([1]), record: record, members: one)))
        XCTAssertFalse(valid(try VouchMedia.verifyImageNative(file, record: record, members: ["publicKey": other.did, "requirePostQuantum": false])))
        XCTAssertFalse(valid(try VouchMedia.verifyImageNative(file, record: record.replacingOccurrences(of: "Ana", with: "Eve"), members: one)))
        XCTAssertFalse(valid(try VouchMedia.verifyImageNative(file, record: "not a record", members: one)))
        XCTAssertThrowsError(try VouchMedia.signImageNative(file, seed: me.seed, members: ["did": other.did, "displayName": "Ana", "postQuantum": false]))

        let sound = testSound(220_500)
        let marked = try VouchMedia.embedWatermark(sound, members: ["sampleRate": 44100, "did": me.did]).sound
        XCTAssertTrue(valid(try VouchMedia.detectWatermark(marked, members: ["sampleRate": 44100])))
    }

    private struct Fixed: Transport {
        let name: String
        let to: String?
        func canRoute(_ did: String) -> Bool { true }
        func resolve(_ did: String) throws -> String? { to }
        func send(_ wire: String, to: String) throws -> String {
            if to == "down" { throw TransportError.unavailable("it is down") }
            return "ok"
        }
    }

    func testTransportAndToolsRefuseWhatWasChanged() throws {
        let built = try VouchTransport.buildEnvelope([
            "from": "did:web:a.example", "to": "did:web:b.example",
            "payload": #"{"issuer":"did:web:a.example"}"#,
        ])
        let wire = try XCTUnwrap(built["wire"] as? String)
        let manager = try TransportManager([
            Fixed(name: "udna", to: nil), Fixed(name: "relay", to: "down"), Fixed(name: "http", to: "here"),
        ])
        let delivered = try manager.dispatch(wire)
        XCTAssertEqual(delivered.transport, "http")
        XCTAssertEqual(delivered.attempts, ["udna", "relay", "http"])
        let altered = wire.replacingOccurrences(of: #"did:web:a.example"}"#, with: #"did:web:evil.example"}"#)
        XCTAssertThrowsError(try manager.dispatch(altered)) { error in
            guard case TransportError.payloadIntegrity = error else { return XCTFail("\(error)") }
        }
        XCTAssertThrowsError(try TransportManager([Fixed(name: "relay", to: "down")]).dispatch(wire)) { error in
            XCTAssertEqual(
                (error as? TransportError)?.message,
                "no transport could deliver to did:web:b.example (tried: relay): it is down")
        }
        XCTAssertThrowsError(try TransportManager([]))

        let me = try agent()
        let route = try VouchTransport.buildRouteRecord(["seedB64": me.seedB64, "did": me.did, "endpoint": "https://a.example/inbox"])
        let record = try XCTUnwrap(route["record"] as? String)
        XCTAssertTrue(valid(try VouchTransport.verifyRouteRecord(["record": record])))
        XCTAssertFalse(valid(try VouchTransport.verifyRouteRecord(["record": record.replacingOccurrences(of: "a.example", with: "evil.example")])))
        let seq = try XCTUnwrap(route["seq"] as? Int)
        XCTAssertNotNil(try VouchTransport.acceptRouteRecord(["record": record, "did": me.did, "highestSeq": seq + 1])["refused"] as? String)

        let tool = #"{"name":"read","description":"Reads."}"#
        let signed = try XCTUnwrap(try VouchTools.signTool(["seedB64": me.seedB64, "did": me.did, "tool": tool, "postQuantum": false])["tool"] as? String)
        func allowed(_ text: String) throws -> Bool? {
            try VouchTools.checkTool(["tool": text, "publishers": [me.did: me.did], "requirePostQuantum": false])["allowed"] as? Bool
        }
        XCTAssertEqual(try allowed(signed), true)
        XCTAssertEqual(try allowed(signed.replacingOccurrences(of: "Reads.", with: "Sends.")), false)
        XCTAssertEqual(try allowed(tool), false)
        XCTAssertEqual((try VouchTools.scanText("nothing")["findings"] as? [Any])?.count, 0)
    }
}
