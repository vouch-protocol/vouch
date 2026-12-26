//! Whole numbers in a signed document (test-vectors/exact-numbers): every
//! reader that hands a document to a signature check refuses one outside the
//! 64-bit range, with one message, and signs and verifies the rest.

use serde_json::{json, Value};

use vouch_core::{authority_state, data_integrity, jcs, nesting, proof_json, robotics};

fn vector() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/exact-numbers/vector.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).expect("read the vector"))
        .expect("parse the vector")
}

/// A `proofRules` request whose document is spliced in as text, so no reader
/// changes its numbers on the way.
fn request(op: &str, members: &str, document: &str) -> String {
    format!(r#"{{"op":"{op}",{members}"document":{document}}}"#)
}

#[test]
fn a_signed_document_holds_only_exact_whole_numbers() {
    let v = vector();
    let key = v["publicKeyB64"].as_str().unwrap();
    let method = v["verificationMethod"].as_str().unwrap();
    let verify = format!(r#""publicKey":"{key}","#);
    let prepare = format!(r#""created":"2026-12-24T00:00:00Z","verificationMethod":"{method}","#);
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() > 12);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let document = case["document"].as_str().unwrap();
        let unsigned = case["unsigned"].as_str().unwrap();
        let in_proof = case.get("proofOnly").is_some();
        let answers = [
            ("verify", request("verify", &verify, document)),
            ("prepare", request("prepare", &prepare, unsigned)),
            ("contentDigest", request("contentDigest", "", unsigned)),
        ]
        .map(|(op, text)| (op, proof_json::rules_json_text(text)));
        let readers = [
            jcs::parse_deep(document),
            nesting::parse(document),
            authority_state::parse_json_no_duplicates(document),
        ];
        if case["accepted"] == json!(true) {
            assert_eq!(
                answers[0].1.as_ref().unwrap()["valid"],
                json!(true),
                "{name}"
            );
            assert!(answers.iter().all(|(_, a)| a.is_ok()), "{name}");
            for read in readers {
                let public = {
                    use base64::{engine::general_purpose::STANDARD, Engine};
                    STANDARD.decode(key).unwrap()
                };
                assert!(
                    data_integrity::verify_proof(&read.unwrap(), &public).unwrap(),
                    "{name}"
                );
            }
            continue;
        }
        let message = format!("json error: {}", case["message"].as_str().unwrap());
        for (op, answer) in answers {
            if in_proof && op != "verify" {
                assert!(answer.is_ok(), "{name}: {op}");
                continue;
            }
            assert_eq!(answer.unwrap_err().to_string(), message, "{name}: {op}");
        }
        for read in readers {
            assert_eq!(read.unwrap_err().to_string(), message, "{name}");
        }
    }
}

#[test]
fn a_passport_uri_reads_numbers_exactly() {
    let v = vector();
    let uris = v["passportUris"].as_array().unwrap();
    assert!(uris.len() > 2);
    for p in uris {
        let name = p["name"].as_str().unwrap();
        let answer = robotics::decode_passport(p["uri"].as_str().unwrap());
        if p["accepted"] == json!(true) {
            assert!(answer.unwrap().is_object(), "{name}");
            continue;
        }
        let message = format!("json error: {}", p["message"].as_str().unwrap());
        assert_eq!(answer.unwrap_err().to_string(), message, "{name}");
    }
}

#[test]
fn canonicalization_still_takes_any_json_number() {
    // RFC 8785 writes every number as a double: the canonical form alone
    // signs nothing.
    let v: Value = serde_json::from_str(r#"{"n":100000000000000000001}"#).unwrap();
    assert_eq!(
        jcs::canonicalize_to_string(&v),
        r#"{"n":100000000000000000000}"#
    );
}
