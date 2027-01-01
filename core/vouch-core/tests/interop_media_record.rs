//! The media record rules against the Python reference.
//!
//! The fixed cases below were made by the Python reference
//! (`vouch.profiles.media.native`, `badge`). They always run.
//!
//! `python_cases_from_file` reads many random cases the reference answered,
//! one JSON object per line, from the file named in
//! `VOUCH_MEDIA_RECORD_CASES`. It is ignored by default: run it with
//! `--ignored` and the file named; without the file it fails. The core
//! may refuse where the reference allows, and such cases are counted. The
//! core may never allow where the reference refuses. Records the core signs
//! for `signCore` cases go to `VOUCH_MEDIA_RECORD_SIGNED`, for the reference
//! to check in turn.

#![cfg(feature = "std")]

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use vouch_core::media_rules::{bytes_json, rules_json};

const SEED_B64: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const DID: &str = "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd";
const FILE: &[u8] = b"vouch test picture";
const NOW: &str = "2026-12-24T10:00:00Z";
const RECORD_32: &str = r#"{"version":"3.2","did":"did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd","display_name":"Jos\u00e9 \ud83d\ude00","email":null,"public_key":"A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=","timestamp":"2026-12-24T09:00:00.123456+00:00","image_hash":"2dd6d7b17981e7acb76ab1f3788c1db59f96db2e3210d107d813e6b27e30969f","signature":"kCkq/MUijqO6ZieZnjpjNaKOk69SbOwm3REEZYsoMQcMzeX889RCY2GHI7nW9IlML4K3SeVI+J0WRg7PfPXyAA==","credential_type":"FREE","claim_type":"signed","chain_id":"vouch:chain:0123456789ab","chain_depth":0,"parent_hash":null,"credentials":[{"org":"\u00dcn\u00efcode","n":1.5,"big":1152921504606846976}]}"#;
const RECORD_32_CHILD: &str = r#"{"version":"3.2","did":"did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd","display_name":"Jos\u00e9 \ud83d\ude00","email":null,"public_key":"A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=","timestamp":"2026-12-24T09:00:00.123456+00:00","image_hash":"2dd6d7b17981e7acb76ab1f3788c1db59f96db2e3210d107d813e6b27e30969f","signature":"OBwXFN9m4V4524qvJrDLrmxx5G/UqFD4URHM6EJg7h4QKMKRBkiH5PGONnGWgPNThNpF+chepdCjzg2NBMrGAw==","credential_type":"FREE","claim_type":"shared","chain_id":"vouch:chain:0123456789ab","chain_depth":1,"parent_hash":"f48346e2ad0822b2","credentials":null}"#;
const RECORD_31: &str = r#"{"version":"3.1","did":"did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd","display_name":"Jos\u00e9 \ud83d\ude00","email":null,"public_key":"A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=","timestamp":"2026-12-24T09:00:00.123456+00:00","image_hash":"4de33fe392e2c3527c13b2d4d3d2836c16b4c6d737f392e709dd89da801a1a55","signature":"0kgmPmrYzU1TWvD4tJBa6TqNvzjXy42rb5vyxqNRY2/RpQS0Jcj+CsnTrXg8NLZPUtJxnRXEFvc0R18HMEI7Aw==","credential_type":"FREE","claim_type":"signed","chain_id":"vouch:chain:0123456789ab","chain_depth":0,"parent_hash":null,"credentials":null}"#;
/// The pixel digests of a 2 by 1 RGB PNG with the pixels 1 to 6 and a
/// gamma of 45455.
const PIXELS: [u8; 6] = [1, 2, 3, 4, 5, 6];
const PIXEL_V2: &str = "42bcd7bd1fd4bf0d6f8d323b9e2aa728734c4ff1f4deb23292bcd8cf4d3d3048";
const PIXEL_V3: &str = "4de33fe392e2c3527c13b2d4d3d2836c16b4c6d737f392e709dd89da801a1a55";

fn file_digest(data: &[u8]) -> String {
    let (answer, _) = bytes_json(&json!({"fn": "fileDigest"}), data).unwrap();
    answer["digest"].as_str().unwrap().to_string()
}

/// Check a record to the end, answering each question from `digests` and
/// `documents` (a missing answer is null). The fixed records have one
/// signature, so the check asks for one unless `options` says otherwise.
fn check(record: &str, options: Value, digests: &Value, documents: &Value) -> Value {
    let mut answers = json!({"digests": {}, "documents": {}});
    for _ in 0..64 {
        let mut request = json!({
            "fn": "recordStep", "record": record, "canFetch": false, "now": NOW,
            "answers": answers, "requirePostQuantum": false,
        });
        for (k, v) in options.as_object().unwrap() {
            request[k] = v.clone();
        }
        let answer = rules_json(&request).unwrap();
        match answer["next"].as_str().unwrap() {
            "done" => return answer,
            "need" => {
                if let Some(version) = answer.get("digest") {
                    let key = version.to_string();
                    assert!(answers["digests"].get(&key).is_none(), "asked twice");
                    answers["digests"][&key] = digests.get(&key).cloned().unwrap_or(Value::Null);
                } else {
                    for did in answer["documents"].as_array().unwrap() {
                        let did = did.as_str().unwrap();
                        assert!(answers["documents"].get(did).is_none(), "asked twice");
                        answers["documents"][did] =
                            documents.get(did).cloned().unwrap_or(Value::Null);
                    }
                }
            }
            other => panic!("unknown next {other}"),
        }
    }
    panic!("more than 64 rounds");
}

#[test]
fn a_record_python_signed_verifies() {
    let digests = json!({"4": file_digest(FILE)});
    let answer = check(RECORD_32, json!({}), &digests, &json!({}));
    assert_eq!(answer["valid"], true, "{answer}");
    assert_eq!(answer["did"], DID);
    assert_eq!(answer["keySource"], "did:key");
    assert_eq!(answer["claimed"]["displayName"], "José 😀");
    let changed = json!({"4": file_digest(b"vouch test picture!")});
    assert_eq!(
        check(RECORD_32, json!({}), &changed, &json!({}))["valid"],
        false
    );
    let both = json!({"requirePostQuantum": true});
    let answer = check(RECORD_32, both, &digests, &json!({}));
    assert_eq!(answer["reason"], "post_quantum_required", "{answer}");
    let child = check(RECORD_32_CHILD, json!({}), &digests, &json!({}));
    assert_eq!(child["valid"], true, "{child}");
}

/// A record with both signatures, made by the Python reference.
#[test]
fn a_record_python_signed_with_both_keys_verifies() {
    let vector: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/media/record-two-signatures.json"
    ))
    .unwrap();
    let file = STANDARD
        .decode(vector["fileB64"].as_str().unwrap())
        .unwrap();
    let digests = json!({"4": file_digest(&file)});
    let text = vector["record"].as_str().unwrap();
    let ask = |text: &str, key: &Value| {
        let options =
            json!({"requirePostQuantum": null, "mldsaPublicKey": key, "now": vector["now"]});
        check(text, options, &digests, &json!({}))
    };
    let key = &vector["mldsaPublicKey"];
    let answer = ask(text, key);
    assert_eq!(answer["valid"], true, "{answer}");
    assert_eq!(answer["did"], vector["did"]);
    assert_eq!(ask(text, &Value::Null)["reason"], "mldsa_key_missing");
    let mut record: Value = serde_json::from_str(text).unwrap();
    record["display_name"] = json!("Mallory");
    assert_eq!(ask(&record.to_string(), key)["valid"], false);
    let mut once: Value = serde_json::from_str(text).unwrap();
    once.as_object_mut().unwrap().remove("mldsa_signature");
    assert_eq!(
        ask(&once.to_string(), key)["reason"],
        "post_quantum_required"
    );
}

#[test]
fn an_older_format_verifies_with_a_warning() {
    let digests = json!({"3": PIXEL_V3});
    let answer = check(RECORD_31, json!({}), &digests, &json!({}));
    assert_eq!(answer["valid"], true, "{answer}");
    assert!(answer["warning"].as_str().unwrap().contains("format 3.1"));
    let strict = check(
        RECORD_31,
        json!({"minVersion": "3.2"}),
        &digests,
        &json!({}),
    );
    assert_eq!(strict["valid"], false);
    assert!(strict["did"].is_null());
}

#[test]
fn pixel_digests_match_python() {
    let frames = json!([{"mode": "RGB", "width": 2, "height": 1, "length": 6}]);
    let (v2, _) = bytes_json(
        &json!({"fn": "pixelDigest", "version": 2, "frames": frames}),
        &PIXELS,
    )
    .unwrap();
    assert_eq!(v2["digest"], PIXEL_V2);
    let (v3, _) = bytes_json(
        &json!({"fn": "pixelDigest", "version": 3, "frames": frames,
            "display": {"gamma": 45455}}),
        &PIXELS,
    )
    .unwrap();
    assert_eq!(v3["digest"], PIXEL_V3);
}

#[test]
fn a_chain_of_shares_links() {
    let answer =
        rules_json(&json!({"fn": "chain", "records": [RECORD_32, RECORD_32_CHILD]})).unwrap();
    assert_eq!(answer["linked"], true, "{answer}");
    assert_eq!(answer["strength"], 0.8333333333333334);
    let wrong =
        rules_json(&json!({"fn": "chain", "records": [RECORD_32_CHILD, RECORD_32]})).unwrap();
    assert_eq!(wrong["linked"], false);
}

#[test]
fn the_badge_link_matches_python() {
    let answer = rules_json(&json!({"fn": "badge", "record": RECORD_32})).unwrap();
    assert_eq!(answer["url"], "https://vch.sh/f48346e2");
}

#[test]
fn the_core_signs_what_python_would() {
    let signed = rules_json(&json!({
        "fn": "recordSign", "seedB64": SEED_B64, "did": DID, "displayName": "José 😀",
        "email": null, "claim": "signed", "fileDigest": file_digest(FILE), "now": NOW,
        "postQuantum": false,
    }))
    .unwrap();
    let record: Value = serde_json::from_str(signed["record"].as_str().unwrap()).unwrap();
    assert_eq!(record["version"], "3.2");
    assert_eq!(record["timestamp"], "2026-12-24T10:00:00+00:00");
    assert!(record["chain_id"]
        .as_str()
        .unwrap()
        .starts_with("vouch:chain:"));
    let text = signed["record"].as_str().unwrap();
    assert!(text.is_ascii());
    let answer = check(
        text,
        json!({}),
        &json!({"4": file_digest(FILE)}),
        &json!({}),
    );
    assert_eq!(answer["valid"], true);
}

// --- Attacks ----------------------------------------------------------------

fn tampered(name: &str, value: Value) -> String {
    let mut record: Value = serde_json::from_str(RECORD_32).unwrap();
    record[name] = value;
    record.to_string()
}

#[test]
fn every_change_to_a_record_is_refused() {
    let digests = json!({"4": file_digest(FILE)});
    for (name, value) in [
        ("display_name", json!("Mallory")),
        ("email", json!("m@example.com")),
        ("timestamp", json!("2026-12-24T09:00:00.123457+00:00")),
        ("claim_type", json!("captured")),
        ("chain_depth", json!(1)),
        ("credentials", json!(null)),
        ("credential_type", json!("PRO")),
        ("chain_id", json!(null)),
        ("public_key", json!(STANDARD.encode([1u8; 32]))),
        (
            "did",
            json!("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"),
        ),
        ("did", json!("did:web:example.com")),
        ("signature", json!("")),
        ("version", json!("2.0")),
        ("extra", json!(1)),
        ("chain_depth", json!(-1)),
        ("chain_depth", json!("0")),
        ("credentials", json!(["x"])),
    ] {
        let answer = check(
            &tampered(name, value.clone()),
            json!({}),
            &digests,
            &json!({}),
        );
        assert_eq!(answer["valid"], false, "{name} = {value}: {answer}");
        assert!(answer["did"].is_null());
    }
}

#[test]
fn a_replayed_record_on_another_file_is_refused() {
    let digests = json!({"4": file_digest(b"another picture")});
    assert_eq!(
        check(RECORD_32, json!({}), &digests, &json!({}))["valid"],
        false
    );
    let unread = json!({"4": null});
    assert_eq!(
        check(RECORD_32, json!({}), &unread, &json!({}))["valid"],
        false
    );
}

#[test]
fn a_wrong_pinned_key_is_refused() {
    let digests = json!({"4": file_digest(FILE)});
    let other = vouch_core::keys::Ed25519KeyPair::from_seed(&[9u8; 32]);
    // The pinned key takes the forms every rule takes: a did:key, a
    // Multikey or a JWK.
    let multikey = vouch_core::multikey::encode_ed25519_public(&other.public_key()).unwrap();
    let did = vouch_core::keys::ed25519_to_did_key(&other.public_key()).unwrap();
    for pinned in [multikey, did] {
        assert_eq!(
            check(
                RECORD_32,
                json!({"publicKey": pinned}),
                &digests,
                &json!({})
            )["valid"],
            false
        );
    }
    // Raw base64 is the signing side's form only, and a key that is no key
    // is refused.
    for pinned in [
        json!({"publicKeyB64": STANDARD.encode(other.public_key())}),
        json!({"publicKey": STANDARD.encode(other.public_key())}),
    ] {
        let mut request = json!({
            "fn": "recordStep", "record": RECORD_32, "canFetch": false, "now": NOW,
            "answers": {"digests": {}, "documents": {}},
        });
        for (k, v) in pinned.as_object().unwrap() {
            request[k] = v.clone();
        }
        assert!(rules_json(&request).is_err(), "{pinned}");
    }
}

#[test]
fn a_document_that_fails_or_does_not_parse_is_a_no() {
    let seed = [5u8; 32];
    let pair = vouch_core::keys::Ed25519KeyPair::from_seed(&seed);
    let did = "did:web:example.com";
    let signed = rules_json(&json!({
        "fn": "recordSign", "seedB64": STANDARD.encode(seed), "did": did,
        "displayName": "A", "fileDigest": file_digest(FILE), "now": NOW,
        "postQuantum": false,
    }))
    .unwrap();
    let text = signed["record"].as_str().unwrap();
    let digests = json!({"4": file_digest(FILE)});
    let fetch = json!({"canFetch": true});
    for document in [
        json!(null),
        json!("{not json"),
        json!("[]"),
        json!(r#"{"id":"did:web:example.com","id":"did:web:example.com"}"#),
        json!(5),
    ] {
        let documents = json!({did: document});
        let answer = check(text, fetch.clone(), &digests, &documents);
        assert_eq!(answer["valid"], false, "{document}");
    }
    let good = json!({
        "id": did,
        "verificationMethod": [{"id": "#k", "type": "Multikey", "controller": did,
            "publicKeyMultibase": pair.public_multikey()}],
        "assertionMethod": ["#k"],
    });
    let answer = check(text, fetch, &digests, &json!({did: good}));
    assert_eq!(answer["valid"], true, "{answer}");
}

#[test]
fn bad_requests_are_errors() {
    for request in [
        json!({"fn": "recordStep", "record": RECORD_32, "now": NOW}),
        json!({"fn": "recordStep", "record": RECORD_32, "canFetch": false, "now": "today"}),
        json!({"fn": "recordStep", "record": RECORD_32, "canFetch": false, "now": NOW,
            "minVersion": "3.3"}),
        json!({"fn": "recordStep", "record": RECORD_32, "canFetch": false, "now": NOW,
            "answers": {"digests": {"5": null}}}),
        json!({"fn": "recordStep", "record": RECORD_32, "canFetch": false, "now": NOW,
            "answers": {"digests": {"4": "ABC"}}}),
        json!({"fn": "recordStep", "record": RECORD_32, "canFetch": false, "now": NOW,
            "publicKeyB64": STANDARD.encode([0u8; 32])}),
        json!({"fn": "recordStep", "record": RECORD_32, "canFetch": false, "now": NOW, "x": 1}),
        json!({"fn": "recordSign", "postQuantum": false, "seedB64": "c2hvcnQ=", "did": DID, "displayName": "A",
            "fileDigest": "0".repeat(64), "now": NOW}),
        json!({"fn": "recordSign", "postQuantum": false, "seedB64": SEED_B64, "did": "did:example:1",
            "displayName": "A", "fileDigest": "0".repeat(64), "now": NOW}),
        json!({"fn": "recordSign", "postQuantum": false, "seedB64": SEED_B64, "did": DID, "displayName": "A",
            "fileDigest": "0".repeat(63), "now": NOW}),
        json!({"fn": "recordSign", "postQuantum": false, "seedB64": SEED_B64, "did": DID, "displayName": "A",
            "fileDigest": "0".repeat(64), "now": NOW, "claim": "certified"}),
        json!({"fn": "recordSign", "postQuantum": false, "seedB64": SEED_B64, "did": DID, "displayName": "A",
            "fileDigest": "0".repeat(64), "now": NOW, "claim": "shared"}),
    ] {
        assert!(rules_json(&request).is_err(), "{request}");
    }
}

/// Whether an answer holds a yes a caller could act on.
fn says_yes(value: &Value) -> bool {
    const YES: [&str; 7] = [
        "ok", "valid", "allow", "allowed", "accepted", "verified", "linked",
    ];
    match value {
        Value::Object(map) => map
            .iter()
            .any(|(name, v)| (YES.contains(&name.as_str()) && *v == true) || says_yes(v)),
        Value::Array(list) => list.iter().any(says_yes),
        _ => false,
    }
}

#[test]
fn a_rule_with_nothing_to_work_on_never_says_yes() {
    let unknown = json!({"fn": "no such rule"});
    let listed = format!(
        "{}, {}",
        rules_json(&unknown).unwrap_err(),
        bytes_json(&unknown, b"").unwrap_err()
    );
    let names: Vec<&str> = listed
        .split("must be one of: ")
        .skip(1)
        .flat_map(|part| part.split(", "))
        .map(str::trim)
        .collect();
    assert!(names.contains(&"recordStep") && names.contains(&"pixelDigest"));
    for rule in names {
        let request = json!({"fn": rule});
        if let Ok(answer) = rules_json(&request) {
            assert!(!says_yes(&answer), "{rule}: {answer}");
        }
        if let Ok((answer, _)) = bytes_json(&request, b"") {
            assert!(!says_yes(&answer), "{rule}: {answer}");
        }
        for empty in [
            json!({"fn": rule, "records": []}),
            json!({"fn": rule, "covenant": null}),
        ] {
            if let Ok(answer) = rules_json(&empty) {
                assert!(!says_yes(&answer), "{rule}: {answer}");
            }
        }
    }
}

#[test]
fn a_covenant_that_names_another_context_is_a_no() {
    let built = rules_json(&json!({"fn": "covenant", "preset": "permissive"})).unwrap();
    let mut data: Value = serde_json::from_str(built["covenant"].as_str().unwrap()).unwrap();
    let ask = |data: &Value| {
        rules_json(
            &json!({"fn": "covenantCheck", "result": done(json!(data.to_string()), true),
            "operation": "ai_training", "whenNone": true, "now": NOW}),
        )
        .unwrap()["allowed"]
            .clone()
    };
    assert_eq!(ask(&data), true);
    data["@context"] = json!("https://example.com/covenants/v1");
    assert_eq!(ask(&data), false);
    data["@context"] = Value::Null;
    assert_eq!(ask(&data), false);
}

#[test]
fn a_seed_never_shows_in_an_error() {
    let seed = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY=";
    let request = json!({"fn": "recordSign", "seedB64": seed, "did": DID,
        "displayName": "A", "fileDigest": "0".repeat(64), "now": NOW});
    let error = rules_json(&request).unwrap_err().to_string();
    assert!(!error.contains(seed) && !error.contains("QUJD"), "{error}");
    let request = json!({"fn": "recordSign", "seedB64": "not base64 !!", "did": DID,
        "displayName": "A", "fileDigest": "0".repeat(64), "now": NOW});
    let error = rules_json(&request).unwrap_err().to_string();
    assert!(!error.contains("not base64 !!"), "{error}");
}

// --- The reference's own random cases ---------------------------------------

#[derive(Default, Debug)]
struct Counts {
    agreed: usize,
    stricter: Vec<String>,
}

fn record_case(case: &Value, counts: &mut Counts) {
    let mut options = json!({"canFetch": case["canFetch"]});
    if !case["pinnedB64"].is_null() {
        options["publicKeyB64"] = case["pinnedB64"].clone();
    }
    if !case["minVersion"].is_null() {
        options["minVersion"] = case["minVersion"].clone();
    }
    let mut answers = json!({"digests": {}, "documents": {}});
    let mut answer = Value::Null;
    for _ in 0..64 {
        let request = json!({
            "fn": "recordStep", "record": case["record"], "now": case["now"],
            "canFetch": options["canFetch"], "answers": answers,
            "requirePostQuantum": false,
        });
        let mut request = request;
        for (k, v) in options.as_object().unwrap() {
            request[k] = v.clone();
        }
        // The reference's own "now" may carry microseconds and an offset.
        if let Some(now) = case["now"].as_str() {
            request["now"] = json!(now);
        }
        answer = rules_json(&request).unwrap();
        if answer["next"] == "done" {
            break;
        }
        if let Some(version) = answer.get("digest") {
            let key = version.to_string();
            answers["digests"][&key] = case["digests"].get(&key).cloned().unwrap_or(Value::Null);
        } else {
            for did in answer["documents"].as_array().unwrap() {
                let did = did.as_str().unwrap();
                answers["documents"][did] =
                    case["documents"].get(did).cloned().unwrap_or(Value::Null);
            }
        }
    }
    assert_eq!(answer["next"], "done", "{case}");
    let core = answer["valid"].as_bool().unwrap();
    let python = case["valid"].as_bool().unwrap();
    assert!(
        !core || python,
        "the core allows a record the reference refuses: {case}\n{answer}"
    );
    if core == python {
        if core {
            assert_eq!(answer["keySource"], case["keySource"], "{case}");
            assert_eq!(answer["warning"], case["warning"], "{case}");
        }
        counts.agreed += 1;
    } else {
        counts.stricter.push(format!(
            "record ({}): core {:?}, reference {:?}",
            case["mutation"], answer["reason"], case["reason"]
        ));
    }
}

fn sign_case(case: &Value, out: &mut Vec<String>) {
    let file = STANDARD.decode(case["fileB64"].as_str().unwrap()).unwrap();
    let mut request = json!({
        "fn": "recordSign", "did": case["did"], "displayName": case["displayName"],
        "email": case["email"], "credentials": case["credentials"], "claim": case["claim"],
        "fileDigest": file_digest(&file), "now": NOW, "postQuantum": false,
    });
    let seed = STANDARD.decode(case["seedB64"].as_str().unwrap()).unwrap();
    let pair = vouch_core::keys::Ed25519KeyPair::from_seed_slice(&seed).unwrap();
    let record = if case["useFinish"] == true {
        request["publicKeyB64"] = json!(STANDARD.encode(pair.public_key()));
        let prepared = rules_json(&request).unwrap();
        let input = STANDARD
            .decode(prepared["signingInput"].as_str().unwrap())
            .unwrap();
        let finished = rules_json(&json!({
            "fn": "recordFinish", "unsigned": prepared["unsigned"],
            "signatureB64": STANDARD.encode(pair.sign(&input)), "postQuantum": false,
        }))
        .unwrap();
        finished["record"].as_str().unwrap().to_string()
    } else {
        request["seedB64"] = case["seedB64"].clone();
        rules_json(&request).unwrap()["record"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let answer = check(
        &record,
        json!({}),
        &json!({"4": file_digest(&file)}),
        &json!({}),
    );
    assert_eq!(answer["valid"], true, "{case}");
    out.push(json!({"record": record, "fileB64": case["fileB64"]}).to_string());
}

/// The answer `c2paStep` gives when it is done, with this covenant.
fn done(covenant: Value, verified: bool) -> Value {
    json!({
        "next": "done", "valid": verified, "identityVerified": verified,
        "covenant": covenant, "earlierCovenants": [], "covenantReason": null,
    })
}

fn covenant_check_case(case: &Value, counts: &mut Counts) {
    // The reference's cases give the covenant members one by one; the core
    // reads them from c2paStep's done answer. Cases written before the
    // earlier covenants were a member say none.
    let given = &case["request"];
    let verified = given["verified"].as_bool().unwrap();
    let mut result = done(given["covenant"].clone(), verified);
    result["covenantReason"] = given["covenantReason"].clone();
    if let Some(earlier) = given.get("earlierCovenants") {
        result["earlierCovenants"] = earlier.clone();
    }
    let request = json!({
        "fn": "covenantCheck", "result": result, "operation": given["operation"],
        "whenNone": given["whenNone"], "now": given["now"],
    });
    let answer = rules_json(&request).unwrap();
    let core = answer["allowed"].as_bool().unwrap();
    let python = case["allowed"].as_bool().unwrap();
    assert!(
        !core || python,
        "the core allows what the reference refuses: {case}\n{answer}"
    );
    if core == python {
        counts.agreed += 1;
    } else {
        counts.stricter.push(format!(
            "covenantCheck: core {:?}, reference {:?}",
            answer["reason"], case["reason"]
        ));
    }
}

fn covenant_build_case(case: &Value, counts: &mut Counts) {
    match (rules_json(&case["request"]), case["data"].is_null()) {
        (Ok(answer), false) => {
            let data: Value = serde_json::from_str(answer["covenant"].as_str().unwrap()).unwrap();
            assert_eq!(data, case["data"], "{case}");
            counts.agreed += 1;
        }
        (Ok(answer), true) => {
            panic!("the core makes a covenant the reference refuses: {case}\n{answer}")
        }
        (Err(_), true) => counts.agreed += 1,
        (Err(e), false) => counts
            .stricter
            .push(format!("covenant: core refuses {}: {e}", case["request"])),
    }
}

fn suggest_case(case: &Value, counts: &mut Counts) {
    let answer =
        rules_json(&json!({"fn": "suggestClaim", "exif": case["exif"], "now": case["now"]}))
            .unwrap();
    let (core, python) = (
        answer["score"].as_u64().unwrap(),
        case["score"].as_u64().unwrap(),
    );
    assert!(core <= python, "the core scores higher: {case}\n{answer}");
    if answer["claim"] == "captured" {
        assert_eq!(case["claim"], "captured", "{case}");
    }
    if core == python {
        assert_eq!(answer["claim"], case["claim"]);
        assert_eq!(answer["likelyOriginal"], case["likelyOriginal"]);
        counts.agreed += 1;
    } else {
        counts.stricter.push(format!(
            "suggestClaim: core {core}, reference {python}, recent {}",
            answer["recent"]
        ));
    }
}

#[test]
#[ignore = "needs VOUCH_MEDIA_RECORD_CASES, a file of cases from Python"]
fn python_cases_from_file() {
    let path = std::env::var("VOUCH_MEDIA_RECORD_CASES").expect("VOUCH_MEDIA_RECORD_CASES");
    let text = std::fs::read_to_string(path).unwrap();
    let mut counts: std::collections::BTreeMap<String, Counts> = Default::default();
    let mut signed = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let case: Value = serde_json::from_str(line).unwrap();
        let kind = case["kind"].as_str().unwrap().to_string();
        let tally = counts.entry(kind.clone()).or_default();
        match kind.as_str() {
            "fileDigest" => {
                let data = STANDARD.decode(case["dataB64"].as_str().unwrap()).unwrap();
                assert_eq!(file_digest(&data), case["digest"].as_str().unwrap());
                tally.agreed += 1;
            }
            "pixelDigest" => {
                let data = STANDARD.decode(case["dataB64"].as_str().unwrap()).unwrap();
                let (answer, _) = bytes_json(&case["request"], &data)
                    .unwrap_or_else(|e| panic!("{e}: {}", case["request"]));
                assert_eq!(answer["digest"], case["digest"], "{}", case["request"]);
                tally.agreed += 1;
            }
            "recordStep" => record_case(&case, tally),
            "signCore" => {
                sign_case(&case, &mut signed);
                tally.agreed += 1;
            }
            "chain" => {
                let answer =
                    rules_json(&json!({"fn": "chain", "records": case["records"]})).unwrap();
                assert_eq!(answer["linked"], case["linked"], "{case}\n{answer}");
                if case["linked"] == true {
                    assert_eq!(answer["strength"], case["strength"]);
                    assert_eq!(answer["depth"], case["depth"]);
                }
                tally.agreed += 1;
            }
            "suggestClaim" => suggest_case(&case, tally),
            "covenantCheck" => covenant_check_case(&case, tally),
            "covenantBuild" => covenant_build_case(&case, tally),
            "badge" => {
                let answer = rules_json(&case["request"]).unwrap();
                assert_eq!(answer["url"], case["url"], "{case}");
                assert_eq!(answer["x"], case["x"], "{case}");
                assert_eq!(answer["y"], case["y"], "{case}");
                tally.agreed += 1;
            }
            other => panic!("unknown case kind {other}"),
        }
    }
    for (kind, tally) in &counts {
        eprintln!(
            "{kind}: {} agree, {} where the core is stricter",
            tally.agreed,
            tally.stricter.len()
        );
        let mut kinds: std::collections::BTreeMap<&str, usize> = Default::default();
        for line in &tally.stricter {
            *kinds.entry(line.as_str()).or_default() += 1;
        }
        for (line, n) in kinds.iter().take(40) {
            eprintln!("  {n} x {line}");
        }
    }
    if let Ok(out) = std::env::var("VOUCH_MEDIA_RECORD_SIGNED") {
        std::fs::write(out, signed.join("\n")).unwrap();
    }
}
