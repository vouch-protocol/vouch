//! Outcomes and the flight recorder: the answers of the Python reference, and
//! attacks on every check.
//!
//! The pinned texts below were made by the reference (`vouch.accountability`)
//! with the same keys, times and ids. The test `python_reference_cases` asks
//! the core every question of a file of random cases the reference answered;
//! set `VOUCH_OUTCOMES_CASES` to that file and run it with `--ignored`.

#![cfg(feature = "std")]

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};

use vouch_core::accountability_json::{rules_json, rules_json_text};
use vouch_core::keys::Ed25519KeyPair;

// ---------------------------------------------------------------------------
// Keys, signers and helpers
// ---------------------------------------------------------------------------

const CREATED: &str = "2026-05-01T12:00:00Z";
const A_DID: &str = "did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX";
const A_PUB: &str = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=";
const B_DID: &str = "did:web:settler.example";
const B_PUB: &str = "gTl3Dqh9F19Wo1Rmw0x+zMuNipG07jeiXfYPW4/Js5Q=";
/// A point of small order: no strict reader takes it as a key.
const WEAK_KEY: &str = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

fn seed(byte: u8) -> String {
    STANDARD.encode([byte; 32])
}

fn public(byte: u8) -> String {
    STANDARD.encode(Ed25519KeyPair::from_seed(&[byte; 32]).public_key())
}

fn did_key(byte: u8) -> String {
    let raw = Ed25519KeyPair::from_seed(&[byte; 32]).public_key();
    format!(
        "did:key:{}",
        vouch_core::multikey::encode_ed25519_public(&raw).unwrap()
    )
}

/// The did:key committer A (seed of 1s).
fn signer_a() -> Value {
    json!({"did": A_DID, "verificationMethod": format!("{A_DID}#{}", &A_DID[8..]),
           "created": CREATED, "seed": seed(1)})
}

/// The did:web settler B (seed of 2s).
fn signer_b() -> Value {
    json!({"did": B_DID, "verificationMethod": format!("{B_DID}#key-1"),
           "created": CREATED, "seed": seed(2)})
}

/// A did:web signer whose key is the seed of `byte`.
fn web_signer(did: &str, byte: u8) -> Value {
    json!({"did": did, "verificationMethod": format!("{did}#key-1"),
           "created": CREATED, "seed": seed(byte)})
}

fn ask(request: &Value) -> Result<Value, String> {
    rules_json_text(request.to_string()).map_err(|e| e.to_string())
}

fn ask_text(text: &str) -> Result<Value, String> {
    rules_json_text(text.to_string()).map_err(|e| e.to_string())
}

fn yes(request: &Value) -> Value {
    ask(request).unwrap_or_else(|e| panic!("{request} was refused: {e}"))
}

fn refused(request: &Value) -> String {
    match ask(request) {
        Err(e) => e,
        Ok(answer) => panic!("{request} should be refused, got {answer}"),
    }
}

fn settlement() -> Value {
    json!({"method": "market-settlement", "resolutionCriteria": "price at expiry"})
}

fn commit(extra: Value) -> Value {
    let mut request = json!({"fn": "commitOutcome", "signer": signer_a(),
        "claim": {"asset": "XYZ", "direction": "up"}, "settlement": settlement(),
        "credentialId": "urn:uuid:c-1"});
    merge(&mut request, extra);
    yes(&request)
}

fn merge(into: &mut Value, extra: Value) {
    if let Value::Object(more) = extra {
        for (k, v) in more {
            if v.is_null() {
                into.as_object_mut().unwrap().remove(&k);
            } else {
                into[k] = v;
            }
        }
    }
}

fn document(answer: &Value) -> String {
    answer["document"].as_str().unwrap().to_string()
}

fn parsed(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn verify_commitment(commitment: &str, key: &str) -> Value {
    yes(&json!({"fn": "verifyCommitment", "commitment": commitment, "publicKey": key}))
}

fn verify_attestation(attestation: &str, key: &str, commitment: Option<(&str, &str)>) -> Value {
    let mut request = json!({"fn": "verifyAttestation", "attestation": attestation,
                             "publicKey": key});
    if let Some((c, k)) = commitment {
        request["commitment"] = json!(c);
        request["committerPublicKey"] = json!(k);
    }
    yes(&request)
}

fn reasons(answer: &Value) -> Vec<String> {
    let list: Vec<String> = answer["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap().to_string())
        .collect();
    // An answer is yes exactly when it has no reason, and carries a subject.
    assert_eq!(answer["ok"], json!(list.is_empty()), "{answer}");
    assert_eq!(answer["subject"].is_string(), list.is_empty(), "{answer}");
    list
}

fn assert_no(answer: &Value, reason: &str) {
    assert_eq!(reasons(answer), vec![reason.to_string()], "{answer}");
}

/// Sign `record` again with `seed`, under `method`. For a record changed
/// after it was signed, so the checks past the signature run.
fn resign(record: &mut Value, seed_byte: u8, method: &str) -> String {
    record.as_object_mut().unwrap().remove("proof");
    let options = vouch_core::data_integrity::BuildProofOptions::new(method, CREATED);
    let proof =
        vouch_core::data_integrity::build_proof(record, &[seed_byte; 32], &options).unwrap();
    record["proof"] = proof;
    record.to_string()
}

/// Equal values with members in the same order.
fn same_in_order(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .zip(y.iter())
                    .all(|((ka, va), (kb, vb))| ka == kb && same_in_order(va, vb))
        }
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(p, q)| same_in_order(p, q))
        }
        (Value::Number(x), Value::Number(y)) => {
            x == y
                || (x.as_f64().is_some() && x.as_f64() == y.as_f64() && (x.is_f64() == y.is_f64()))
        }
        _ => a == b,
    }
}

// ---------------------------------------------------------------------------
// The reference's own records
// ---------------------------------------------------------------------------

const PY_COMMIT: &str = r#"{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1"],"type":["VerifiableCredential","OutcomeCommitmentCredential"],"id":"urn:uuid:00000000-0000-4000-8000-000000000001","issuer":"did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX","validFrom":"2026-05-01T12:00:00Z","credentialSubject":{"id":"did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX","claimType":"prediction","commitment":{"algorithm":"sha-256-jcs","digest":"uHb9zP2u3LiJCPW3_bPV4Te8wS410EidJXV68fOlpQ9Q","salted":true,"anchor":[{"method":"opentimestamps","reference":"ots-1","establishes":"pre-outcome-ordering"}]},"settlement":{"method":"market-settlement","resolutionCriteria":"price at expiry"}},"proof":{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1"],"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2026-05-01T12:00:00Z","verificationMethod":"did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX#z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX","proofPurpose":"assertionMethod","proofValue":"z4GpRNYKdyQaC1xDQpLh66P1JrntrDjcg1xdZt8WkbTUkewDRYbcWxKzX3ehhFeCrZsGEg1iDUJWrNDy2KGNhq6VU"}}"#;

const PY_SECRET: &str = r#"{"claim": {"asset": "XYZ", "direction": "up", "n": 1e-07, "big": 18446744073709551615, "s": "\u00e9\ud83d\ude00", "f": 5.0}, "salt": "uAAECAwQFBgcICQoLDA0ODw"}"#;

const PY_ATTEST: &str = r#"{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1"],"type":["VerifiableCredential","OutcomeAttestationCredential"],"id":"urn:uuid:00000000-0000-4000-8000-000000000002","issuer":"did:web:settler.example","validFrom":"2026-07-01T00:00:00Z","credentialSubject":{"id":"did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX","commitment":{"credentialId":"urn:uuid:00000000-0000-4000-8000-000000000001","issuer":"did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX","digest":"uHb9zP2u3LiJCPW3_bPV4Te8wS410EidJXV68fOlpQ9Q","committedAt":"2026-05-01T12:00:00Z"},"reveal":{"claim":{"asset":"XYZ","direction":"up","n":1e-07,"big":18446744073709551615,"s":"é😀","f":5.0},"salt":"uAAECAwQFBgcICQoLDA0ODw"},"outcome":{"result":"up","matchesCommitment":true},"settlement":{"venue":"feed"}},"proof":{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1"],"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2026-05-01T12:00:00Z","verificationMethod":"did:web:settler.example#key-1","proofPurpose":"assertionMethod","proofValue":"zfyijYey6Cg6HTfb52ct1yzrf3KUThakCJ5mFBJPeteHDQPUGgCGuo1k3kDg5gZrQY1MLqM2rViAA5JDM63TwN7n"}}"#;

const PY_CLAIM: &str = r#"{"asset": "XYZ", "direction": "up", "n": 1e-07, "big": 18446744073709551615, "s": "\u00e9\ud83d\ude00", "f": 5.0}"#;

#[test]
fn the_core_writes_the_reference_commitment_byte_for_byte() {
    let request = format!(
        r#"{{"fn":"commitOutcome","signer":{},"claim":{PY_CLAIM},"settlement":{},"private":true,
            "salt":"uAAECAwQFBgcICQoLDA0ODw","anchor":{{"method":"opentimestamps","reference":"ots-1",
            "establishes":"pre-outcome-ordering"}},"validFrom":"2026-05-01T14:00:00+02:00",
            "credentialId":"urn:uuid:00000000-0000-4000-8000-000000000001"}}"#,
        signer_a(),
        settlement()
    );
    let answer = ask_text(&request).unwrap();
    assert_eq!(answer["signed"], json!(true));
    let ours = parsed(&document(&answer));
    let theirs = parsed(PY_COMMIT);
    assert!(same_in_order(&ours, &theirs), "{ours}\n{theirs}");
    assert_eq!(ours["proof"]["proofValue"], theirs["proof"]["proofValue"]);
    let secret = parsed(answer["secret"].as_str().unwrap());
    assert!(same_in_order(&secret, &parsed(PY_SECRET)), "{secret}");
}

#[test]
fn the_core_writes_the_reference_attestation_byte_for_byte() {
    let answer = yes(
        &json!({"fn": "attestOutcome", "signer": signer_b(), "commitment": PY_COMMIT,
        "outcome": {"result": "up"}, "secret": PY_SECRET, "matches": true,
        "settlementVenue": "feed", "validFrom": "2026-07-01T00:00:00Z",
        "credentialId": "urn:uuid:00000000-0000-4000-8000-000000000002"}),
    );
    let ours = parsed(&document(&answer));
    assert!(same_in_order(&ours, &parsed(PY_ATTEST)), "{ours}");
}

#[test]
fn the_reference_records_verify_in_the_core() {
    let answer = verify_commitment(PY_COMMIT, A_PUB);
    assert!(reasons(&answer).is_empty(), "{answer}");
    assert_eq!(answer["claimsPrecedence"], json!(true));
    let answer = verify_attestation(PY_ATTEST, B_PUB, Some((PY_COMMIT, A_PUB)));
    assert!(reasons(&answer).is_empty(), "{answer}");
    assert_eq!(answer["checked"], json!(["settler", "committer"]));
    let subject = parsed(answer["subject"].as_str().unwrap());
    // The subject comes back as text, so the big number is exact.
    assert_eq!(
        subject["reveal"]["claim"]["big"],
        json!(18446744073709551615u64)
    );
    let answer = verify_attestation(PY_ATTEST, B_PUB, None);
    assert_eq!(answer["checked"], json!(["settler"]));
}

#[test]
fn digests_are_the_reference_digests() {
    let claim = json!({"b": 2, "a": [1, 2.5, "x"]});
    let digest = vouch_core::outcomes::commitment_digest(&claim, &[]).unwrap();
    assert_eq!(
        vouch_core::merkle::encode_multibase(&digest),
        "u25Kj70DVO1YnHF5FZFTyxv-9jWvrzrj-XlxQ-YSJI30"
    );
    let salted = vouch_core::outcomes::commitment_digest(&claim, b"salt").unwrap();
    assert_eq!(
        vouch_core::merkle::encode_multibase(&salted),
        "ubadZ2toF1mMlUDn_E--OaKsZ_P7M6bNtzhhX4RMQJw8"
    );
    assert!(vouch_core::outcomes::commitment_digest(&json!([1]), &[]).is_err());
}

// ---------------------------------------------------------------------------
// Commit and settle
// ---------------------------------------------------------------------------

#[test]
fn a_private_commitment_gets_a_fresh_salt_and_settles_with_its_secret() {
    let one = commit(json!({"private": true}));
    let two = commit(json!({"private": true}));
    let s1 = parsed(one["secret"].as_str().unwrap());
    let s2 = parsed(two["secret"].as_str().unwrap());
    let salt = vouch_core::merkle::decode_hash(s1["salt"].as_str().unwrap()).unwrap();
    assert_eq!(salt.len(), 32);
    assert_ne!(s1["salt"], s2["salt"]);
    let c1 = parsed(&document(&one));
    assert!(c1["credentialSubject"].get("claim").is_none());
    assert_eq!(c1["credentialSubject"]["commitment"]["salted"], json!(true));
    let digest = vouch_core::outcomes::commitment_digest(&s1["claim"], &salt).unwrap();
    assert_eq!(
        c1["credentialSubject"]["commitment"]["digest"],
        json!(vouch_core::merkle::encode_multibase(&digest))
    );

    let settled = yes(&json!({"fn": "attestOutcome", "signer": signer_b(),
        "commitment": document(&one), "outcome": {"result": "up"},
        "secret": one["secret"], "credentialId": "urn:a"}));
    let answer = verify_attestation(&document(&settled), B_PUB, Some((&document(&one), A_PUB)));
    assert!(reasons(&answer).is_empty(), "{answer}");
    // The other commitment's secret does not open this one.
    let wrong = refused(&json!({"fn": "attestOutcome", "signer": signer_b(),
        "commitment": document(&one), "outcome": {}, "secret": two["secret"]}));
    assert!(wrong.contains("does not match"), "{wrong}");
}

#[test]
fn a_public_commitment_verifies_and_says_nothing_of_precedence_without_an_anchor() {
    let answer = commit(json!({}));
    let check = verify_commitment(&document(&answer), A_PUB);
    assert!(reasons(&check).is_empty(), "{check}");
    assert_eq!(check["claimsPrecedence"], json!(false));
    let existence = commit(json!({"anchor": [{"method": "m", "reference": "r"}]}));
    let check = verify_commitment(&document(&existence), A_PUB);
    assert_eq!(check["claimsPrecedence"], json!(false));
    let c = parsed(&document(&existence));
    assert_eq!(
        c["credentialSubject"]["commitment"]["anchor"][0]["establishes"],
        json!("existence-only")
    );
}

#[test]
fn a_commitment_without_a_seed_is_unsigned_and_never_verifies() {
    let mut signer = signer_a();
    signer["seed"] = Value::Null;
    let answer = commit(json!({"signer": signer}));
    assert_eq!(answer["signed"], json!(false));
    let text = document(&answer);
    assert!(parsed(&text).get("proof").is_none());
    assert_no(&verify_commitment(&text, A_PUB), "proof_malformed");
}

#[test]
fn the_builders_refuse_what_the_reference_refuses() {
    let base = json!({"fn": "commitOutcome", "signer": signer_a(), "claim": {"a": 1},
                      "settlement": settlement()});
    let cases = [
        json!({"claim": [1]}),
        json!({"claim": "x"}),
        json!({"claim": null}),
        json!({"settlement": "x"}),
        json!({"settlement": {"method": "m"}}),
        json!({"settlement": {"method": "", "resolutionCriteria": "c"}}),
        json!({"settlement": {"method": 0, "resolutionCriteria": "c"}}),
        json!({"salt": "uAQI"}),
        json!({"salt": "uAQI", "private": false}),
        json!({"salt": "u", "private": true}),
        json!({"salt": "uAQI=", "private": true}),
        json!({"salt": "AQI", "private": true}),
        json!({"salt": "uAQJ", "private": true}),
        json!({"private": "yes"}),
        json!({"anchor": "x"}),
        json!({"anchor": [{"method": "m"}]}),
        json!({"anchor": [{"method": "m", "reference": "r", "establishes": "later"}]}),
        json!({"anchor": [{"method": "m", "reference": "r", "establishes": null}]}),
        json!({"validFrom": "yesterday"}),
        json!({"validFrom": "2026-05-01 12:00:00Z"}),
        json!({"subject": 5}),
        json!({"claimType": 5}),
        json!({"credentialId": 1}),
        json!({"unknown": 1}),
    ];
    for extra in cases {
        let mut request = base.clone();
        merge(&mut request, extra);
        refused(&request);
    }
    // A claim that holds a whole number outside 64 bits has no exact reading.
    let wide = format!(
        r#"{{"fn":"commitOutcome","signer":{},"claim":{{"wei":100000000000000000001}},"settlement":{}}}"#,
        signer_a(),
        settlement()
    );
    assert!(ask_text(&wide).unwrap_err().contains("64-bit"));
}

#[test]
fn a_signer_must_be_whole_and_its_own() {
    let mut bad = Vec::new();
    let mut s = signer_a();
    s["verificationMethod"] = json!(format!("{B_DID}#key-1"));
    bad.push(s);
    let mut s = signer_a();
    s["verificationMethod"] = json!(format!("{A_DID}#key-2"));
    bad.push(s);
    // A did:key holds one key. Another seed cannot sign for it.
    let mut s = signer_a();
    s["seed"] = json!(seed(9));
    bad.push(s);
    let mut s = signer_a();
    s["seed"] = json!(STANDARD.encode([1u8; 31]));
    bad.push(s);
    let mut s = signer_a();
    s["seed"] = json!("not base64!");
    bad.push(s);
    let mut s = signer_a();
    s["created"] = json!("now");
    bad.push(s);
    let mut s = signer_a();
    s["did"] = json!("");
    bad.push(s);
    let mut s = signer_a();
    s["extra"] = json!(1);
    bad.push(s);
    bad.push(json!("did:key:x"));
    bad.push(json!(null));
    for signer in bad {
        refused(
            &json!({"fn": "commitOutcome", "signer": signer, "claim": {},
                        "settlement": settlement()}),
        );
    }
}

#[test]
fn settling_refuses_a_claim_or_salt_that_does_not_open_the_commitment() {
    let private = commit(json!({"private": true}));
    let public = commit(json!({}));
    let secret = parsed(private["secret"].as_str().unwrap());
    let attest = |extra: Value| {
        let mut request = json!({"fn": "attestOutcome", "signer": signer_b(),
            "commitment": document(&private), "outcome": {"r": 1}});
        merge(&mut request, extra);
        ask(&request)
    };
    assert!(attest(json!({}))
        .unwrap_err()
        .contains("revealed claim is required"));
    assert!(attest(json!({"claim": secret["claim"]}))
        .unwrap_err()
        .contains("salt is required"));
    assert!(
        attest(json!({"claim": {"asset": "XYZ", "direction": "down"},
                          "salt": secret["salt"]}))
        .is_err()
    );
    assert!(attest(json!({"claim": secret["claim"], "salt": "u"})).is_err());
    assert!(attest(json!({"claim": secret["claim"], "salt": secret["salt"]})).is_ok());
    assert!(
        attest(json!({"secret": secret})).is_err(),
        "a secret is text"
    );
    let mut no_salt = secret.clone();
    no_salt["salt"] = json!("u");
    assert!(attest(json!({"secret": no_salt.to_string()})).is_err());
    assert!(attest(json!({"secret": "[1]"})).is_err());
    assert!(attest(json!({"secret": "{\"claim\":{},\"claim\":{}}"})).is_err());
    assert!(attest(json!({"secret": private["secret"], "outcome": [1]})).is_err());
    assert!(attest(json!({"secret": private["secret"], "matches": "yes"})).is_err());

    // A public commitment settles with its own claim and no salt.
    let mut request = json!({"fn": "attestOutcome", "signer": signer_b(),
        "commitment": document(&public), "outcome": {}});
    assert!(ask(&request).is_ok());
    request["salt"] = json!("uAQI");
    assert!(ask(&request).is_err());

    // A commitment with no digest, or one that is no object, settles nothing.
    for bad in [
        "{}",
        "[]",
        "not json",
        r#"{"credentialSubject":{"commitment":{"digest":""}}}"#,
        r#"{"credentialSubject":{"commitment":"x"},"claim":{}}"#,
        r#"{"credentialSubject":[1]}"#,
        r#"{"credentialSubject":{"commitment":{"digest":"u1"}},"a":1,"a":2}"#,
    ] {
        let request = json!({"fn": "attestOutcome", "signer": signer_b(), "commitment": bad,
            "outcome": {}, "claim": {}});
        refused(&request);
    }
    refused(&json!({"fn": "attestOutcome", "signer": signer_b(),
        "commitment": parsed(&document(&public)), "outcome": {}}));

    // A commitment or a secret nested too deeply is refused by name.
    let deep = |levels: usize| format!("{}1{}", "[".repeat(levels), "]".repeat(levels));
    let public_text = document(&public);
    let deep_commitment = format!(
        "{},\"deep\":{}}}",
        public_text.strip_suffix('}').unwrap(),
        deep(140)
    );
    let request = json!({"fn": "attestOutcome", "signer": signer_b(),
        "commitment": deep_commitment, "outcome": {}});
    assert!(ask(&request)
        .unwrap_err()
        .contains("commitment is nested too deeply"));
    let request = json!({"fn": "attestOutcome", "signer": signer_b(),
        "commitment": document(&private), "outcome": {},
        "secret": format!("{{\"claim\":{{}},\"salt\":\"uAQI\",\"d\":{}}}", deep(300))});
    assert!(ask(&request)
        .unwrap_err()
        .contains("secret is nested too deeply"));
}

// ---------------------------------------------------------------------------
// Attacks on verifyCommitment
// ---------------------------------------------------------------------------

#[test]
fn a_changed_signature_or_record_is_refused() {
    let text = document(&commit(json!({})));
    let mut record = parsed(&text);
    let pv = record["proof"]["proofValue"].as_str().unwrap().to_string();
    let last = pv.chars().last().unwrap();
    let swapped = if last == '2' { '3' } else { '2' };
    record["proof"]["proofValue"] = json!(format!("{}{swapped}", &pv[..pv.len() - 1]));
    let answer = verify_commitment(&record.to_string(), A_PUB);
    assert!(
        reasons(&answer) == ["proof_invalid"] || reasons(&answer) == ["proof_malformed"],
        "{answer}"
    );

    let mut record = parsed(&text);
    record["credentialSubject"]["claim"]["direction"] = json!("down");
    assert_no(
        &verify_commitment(&record.to_string(), A_PUB),
        "proof_invalid",
    );

    let mut record = parsed(&text);
    record["validFrom"] = json!("2020-01-01T00:00:00Z");
    assert_no(
        &verify_commitment(&record.to_string(), A_PUB),
        "proof_invalid",
    );
}

#[test]
fn the_wrong_key_is_refused() {
    let text = document(&commit(json!({})));
    assert_no(&verify_commitment(&text, B_PUB), "proof_invalid");
    assert_no(&verify_commitment(&text, WEAK_KEY), "public_key_unusable");
    assert_no(
        &verify_commitment(&text, "not base64"),
        "public_key_unusable",
    );
    assert_no(
        &verify_commitment(&text, &STANDARD.encode([7u8; 31])),
        "public_key_unusable",
    );
}

#[test]
fn a_record_signed_by_someone_else_is_not_the_named_issuers() {
    // B signs a commitment that names A as its issuer, under B's own method.
    let text = document(&commit(json!({})));
    let mut record = parsed(&text);
    let forged = resign(&mut record, 2, &format!("{B_DID}#key-1"));
    assert_no(&verify_commitment(&forged, B_PUB), "proof_not_by_issuer");
    // Under A's method, with B's key: a did:key holds its one key.
    let mut record = parsed(&text);
    let forged = resign(&mut record, 2, &format!("{A_DID}#{}", &A_DID[8..]));
    assert_no(&verify_commitment(&forged, B_PUB), "proof_invalid");
    // A did:web issuer, signed under another DID's method.
    let web = document(&yes(&json!({"fn": "commitOutcome",
        "signer": web_signer("did:web:alice.example", 5), "claim": {}, "settlement": settlement()})));
    let mut record = parsed(&web);
    let forged = resign(&mut record, 5, "did:web:mallory.example#key-1");
    assert_no(
        &verify_commitment(&forged, &public(5)),
        "proof_not_by_issuer",
    );
    let mut record = parsed(&web);
    record["proof"]["proofPurpose"] = json!("authentication");
    assert_no(
        &verify_commitment(&record.to_string(), &public(5)),
        "proof_not_by_issuer",
    );
    for issuer in [json!(""), json!(null), json!(5), json!({"id": ""})] {
        let mut record = parsed(&web);
        record["issuer"] = issuer;
        assert_no(
            &verify_commitment(&record.to_string(), &public(5)),
            "proof_not_by_issuer",
        );
    }
}

#[test]
fn another_kind_of_record_is_not_a_commitment() {
    let attestation = PY_ATTEST;
    assert_no(&verify_commitment(attestation, B_PUB), "not_a_commitment");
    let commitment = PY_COMMIT;
    assert_no(
        &verify_attestation(commitment, A_PUB, None),
        "not_an_attestation",
    );
    for odd in [
        "",
        "null",
        "[]",
        "5",
        "\"x\"",
        "{",
        "{\"type\":\"OutcomeCommitmentCredential\"}",
    ] {
        let answer = verify_commitment(odd, A_PUB);
        let why = reasons(&answer);
        assert!(
            why == ["not_a_commitment"] || why == ["proof_malformed"],
            "{odd}: {answer}"
        );
    }
}

#[test]
fn a_record_the_strict_reader_refuses_never_verifies() {
    let text = document(&commit(json!({"claim": {"wei": 1}})));
    // A whole number outside 64 bits reads as the nearest double, so many
    // texts would share one signature.
    let wide = text.replace("\"wei\":1", "\"wei\":100000000000000000001");
    assert_ne!(wide, text);
    assert_no(&verify_commitment(&wide, A_PUB), "proof_malformed");
    // A name twice in one object reads differently in different readers.
    let twice = text.replacen("{\"@context\"", "{\"issuer\":\"did:web:x\",\"@context\"", 1);
    assert_no(&verify_commitment(&twice, A_PUB), "proof_malformed");
    // The order of the checks stays the reference's: the type and the key
    // come first.
    assert_no(&verify_commitment(&wide, WEAK_KEY), "public_key_unusable");
    let deep = format!(
        "{{\"type\":\"OutcomeCommitmentCredential\",\"x\":{}{}}}",
        "[".repeat(200),
        "]".repeat(200)
    );
    assert_no(&verify_commitment(&deep, A_PUB), "nesting_too_deep");
    let deep_list = format!("{}{}", "[".repeat(200), "]".repeat(200));
    assert_no(&verify_commitment(&deep_list, A_PUB), "not_a_commitment");
}

#[test]
fn the_claim_must_be_the_one_the_digest_fixes() {
    let text = document(&commit(json!({})));
    let mut record = parsed(&text);
    record["credentialSubject"]["claim"]["direction"] = json!("down");
    let forged = resign(&mut record, 1, &format!("{A_DID}#{}", &A_DID[8..]));
    assert_no(&verify_commitment(&forged, A_PUB), "claim_digest_mismatch");

    let mut record = parsed(&text);
    record["credentialSubject"]["commitment"]["salted"] = json!(true);
    let forged = resign(&mut record, 1, &format!("{A_DID}#{}", &A_DID[8..]));
    assert_no(
        &verify_commitment(&forged, A_PUB),
        "public_claim_with_salted_commitment",
    );

    let mut record = parsed(&text);
    record["credentialSubject"]["claim"] = json!("x");
    let forged = resign(&mut record, 1, &format!("{A_DID}#{}", &A_DID[8..]));
    assert_no(&verify_commitment(&forged, A_PUB), "claim_malformed");

    let mut record = parsed(&text);
    record["credentialSubject"]["commitment"]["digest"] = json!("");
    let forged = resign(&mut record, 1, &format!("{A_DID}#{}", &A_DID[8..]));
    assert_no(
        &verify_commitment(&forged, A_PUB),
        "commitment_digest_missing",
    );

    let mut record = parsed(&text);
    record["credentialSubject"] = json!([]);
    let forged = resign(&mut record, 1, &format!("{A_DID}#{}", &A_DID[8..]));
    assert_no(&verify_commitment(&forged, A_PUB), "subject_malformed");

    // A pre-outcome anchor on a commitment that fails claims nothing.
    let mut record = parsed(&text);
    record["credentialSubject"]["commitment"]["anchor"] =
        json!([{"method": "m", "reference": "r", "establishes": "pre-outcome-ordering"}]);
    let changed = record.to_string();
    let answer = verify_commitment(&changed, A_PUB);
    assert_eq!(answer["claimsPrecedence"], json!(false));
    assert_no(&answer, "proof_invalid");
}

#[test]
fn a_check_never_runs_without_its_key() {
    let text = document(&commit(json!({})));
    for request in [
        json!({"fn": "verifyCommitment", "commitment": text}),
        json!({"fn": "verifyCommitment", "commitment": text, "publicKey": null}),
        json!({"fn": "verifyCommitment", "publicKey": A_PUB}),
        json!({"fn": "verifyCommitment", "commitment": parsed(&text), "publicKey": A_PUB}),
        json!({"fn": "verifyCommitment", "commitment": text, "publicKey": A_PUB, "x": 1}),
        json!({"fn": "verifyAttestation", "attestation": PY_ATTEST}),
        json!({"fn": "verifyAttestation", "attestation": PY_ATTEST, "publicKey": B_PUB,
               "commitment": PY_COMMIT}),
        json!({"fn": "verifyAttestation", "attestation": PY_ATTEST, "publicKey": B_PUB,
               "commitment": PY_COMMIT, "committerPublicKey": null}),
        json!({"fn": "verifyAttestation", "attestation": PY_ATTEST, "publicKey": B_PUB,
               "committerPublicKey": A_PUB}),
        json!({"fn": "verifyAttestation", "attestation": parsed(PY_ATTEST), "publicKey": B_PUB}),
    ] {
        refused(&request);
    }
    // A key that cannot be used checks nothing: the answer is no.
    let answer = yes(&json!({"fn": "verifyCommitment", "commitment": text, "publicKey": 5}));
    assert_eq!(answer["ok"], json!(false), "{answer}");
}

// ---------------------------------------------------------------------------
// Attacks on verifyAttestation
// ---------------------------------------------------------------------------

/// A commitment by A, its attestation by B, and the secret.
fn settled_pair(extra: Value) -> (String, String) {
    let committed = commit(json!({"private": true}));
    let mut request = json!({"fn": "attestOutcome", "signer": signer_b(),
        "commitment": document(&committed), "outcome": {"result": "up"},
        "secret": committed["secret"], "credentialId": "urn:a-1"});
    merge(&mut request, extra);
    (document(&committed), document(&yes(&request)))
}

fn b_method() -> String {
    format!("{B_DID}#key-1")
}

#[test]
fn an_attestation_must_fit_its_commitment() {
    let (commitment, attestation) = settled_pair(json!({}));
    assert!(reasons(&verify_attestation(
        &attestation,
        B_PUB,
        Some((&commitment, A_PUB))
    ))
    .is_empty());

    // Settled against another commitment of the same committer.
    let other = document(&commit(
        json!({"private": true, "credentialId": "urn:uuid:c-2"}),
    ));
    let answer = verify_attestation(&attestation, B_PUB, Some((&other, A_PUB)));
    assert_eq!(
        reasons(&answer),
        vec!["digest_mismatch", "credential_id_mismatch"],
        "{answer}"
    );

    // Each cited field, changed and signed again by the settler.
    let edits: [(&str, Value, &str); 4] = [
        ("credentialId", json!("urn:other"), "credential_id_mismatch"),
        ("issuer", json!(B_DID), "committer_mismatch"),
        (
            "committedAt",
            json!("2026-05-01T12:00:00.000Z"),
            "committed_at_mismatch",
        ),
        ("committedAt", Value::Null, "committed_at_mismatch"),
    ];
    for (name, value, reason) in edits {
        let mut record = parsed(&attestation);
        if value.is_null() {
            record["credentialSubject"]["commitment"]
                .as_object_mut()
                .unwrap()
                .remove(name);
        } else {
            record["credentialSubject"]["commitment"][name] = value;
        }
        let forged = resign(&mut record, 2, &b_method());
        assert_no(
            &verify_attestation(&forged, B_PUB, Some((&commitment, A_PUB))),
            reason,
        );
    }
    let mut record = parsed(&attestation);
    record["credentialSubject"]["id"] = json!("did:web:someone.example");
    let forged = resign(&mut record, 2, &b_method());
    assert_no(
        &verify_attestation(&forged, B_PUB, Some((&commitment, A_PUB))),
        "subject_mismatch",
    );
    // Without the commitment the attestation alone still holds: the answer
    // says only the settler was checked.
    let answer = verify_attestation(&forged, B_PUB, None);
    assert_eq!(answer["checked"], json!(["settler"]));
}

#[test]
fn settling_before_committing_is_refused() {
    let (commitment, attestation) = settled_pair(json!({"validFrom": "2026-05-01T11:59:59Z"}));
    assert_no(
        &verify_attestation(&attestation, B_PUB, Some((&commitment, A_PUB))),
        "settled_before_committed",
    );
    let mut record = parsed(&attestation);
    record["validFrom"] = json!("2026-05-01T11:59:59.999999999Z");
    let forged = resign(&mut record, 2, &b_method());
    assert_no(
        &verify_attestation(&forged, B_PUB, Some((&commitment, A_PUB))),
        "settled_before_committed",
    );
    record["validFrom"] = json!("soon");
    let forged = resign(&mut record, 2, &b_method());
    assert_no(
        &verify_attestation(&forged, B_PUB, Some((&commitment, A_PUB))),
        "time_malformed",
    );
}

#[test]
fn the_revealed_claim_must_open_the_digest() {
    let (commitment, attestation) = settled_pair(json!({}));
    let mut cases: Vec<(Value, &str)> = vec![
        (json!("u"), "salt_empty"),
        (json!("uAA="), "reveal_malformed"),
        (json!("x"), "reveal_malformed"),
        (json!(5), "reveal_malformed"),
        (json!("uAB"), "reveal_malformed"),
        (json!("uAAAA"), "reveal_digest_mismatch"),
    ];
    cases.push((Value::Null, "reveal_digest_mismatch"));
    for (salt, reason) in cases {
        let mut record = parsed(&attestation);
        record["credentialSubject"]["reveal"]["salt"] = salt;
        let forged = resign(&mut record, 2, &b_method());
        assert_no(&verify_attestation(&forged, B_PUB, None), reason);
    }
    let mut record = parsed(&attestation);
    record["credentialSubject"]["reveal"]["claim"]["direction"] = json!("down");
    let forged = resign(&mut record, 2, &b_method());
    assert_no(
        &verify_attestation(&forged, B_PUB, None),
        "reveal_digest_mismatch",
    );
    let mut record = parsed(&attestation);
    record["credentialSubject"]["reveal"]["claim"] = json!([1]);
    let forged = resign(&mut record, 2, &b_method());
    assert_no(
        &verify_attestation(&forged, B_PUB, None),
        "reveal_malformed",
    );
    let mut record = parsed(&attestation);
    record["credentialSubject"]["reveal"]["claim"] = Value::Null;
    let forged = resign(&mut record, 2, &b_method());
    assert_no(
        &verify_attestation(&forged, B_PUB, None),
        "reveal_or_commitment_missing",
    );
    let mut record = parsed(&attestation);
    record["credentialSubject"]
        .as_object_mut()
        .unwrap()
        .remove("commitment");
    let forged = resign(&mut record, 2, &b_method());
    assert_no(
        &verify_attestation(&forged, B_PUB, None),
        "reveal_or_commitment_missing",
    );
    let _ = commitment;
}

#[test]
fn a_public_claim_must_be_the_claim_revealed() {
    // The committer shows one claim and the settler reveals another that has
    // the same digest only in a reader that loses numbers. Here: a different
    // claim, signed with a digest that fits it, against a public commitment.
    let public = document(&commit(json!({"claim": {"n": 1}})));
    let settled = document(&yes(&json!({"fn": "attestOutcome", "signer": signer_b(),
        "commitment": public, "outcome": {}, "credentialId": "urn:a"})));
    assert!(reasons(&verify_attestation(&settled, B_PUB, Some((&public, A_PUB)))).is_empty());
    // 1 and 1.0 are the same claim to the reference.
    let mut record = parsed(&settled);
    record["credentialSubject"]["reveal"]["claim"] = json!({"n": 1.0});
    let same = resign(&mut record, 2, &b_method());
    assert!(reasons(&verify_attestation(&same, B_PUB, Some((&public, A_PUB)))).is_empty());
    // true is not 1.
    let mut record = parsed(&public);
    record["credentialSubject"]["claim"] = json!({"n": true});
    let changed = resign(&mut record, 1, &format!("{A_DID}#{}", &A_DID[8..]));
    let answer = verify_attestation(&settled, B_PUB, Some((&changed, A_PUB)));
    assert_eq!(
        reasons(&answer),
        vec!["commitment_invalid:claim_digest_mismatch"],
        "{answer}"
    );
}

#[test]
fn the_commitment_is_checked_with_the_committers_key() {
    let (commitment, attestation) = settled_pair(json!({}));
    assert_no(
        &verify_attestation(&attestation, B_PUB, Some((&commitment, B_PUB))),
        "commitment_invalid:proof_invalid",
    );
    assert_no(
        &verify_attestation(&attestation, B_PUB, Some((&commitment, WEAK_KEY))),
        "commitment_invalid:public_key_unusable",
    );
    let mut record = parsed(&commitment);
    record["proof"]["proofValue"] = json!("z1");
    assert_no(
        &verify_attestation(&attestation, B_PUB, Some((&record.to_string(), A_PUB))),
        "commitment_invalid:proof_malformed",
    );
    assert_no(
        &verify_attestation(&attestation, B_PUB, Some((PY_ATTEST, A_PUB))),
        "commitment_invalid:not_a_commitment",
    );
    for odd in ["[]", "5", "not json"] {
        assert_no(
            &verify_attestation(&attestation, B_PUB, Some((odd, A_PUB))),
            "commitment_malformed",
        );
    }
    let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
    assert_no(
        &verify_attestation(&attestation, B_PUB, Some((&deep, A_PUB))),
        "nesting_too_deep",
    );
    // The settler's own key comes first.
    assert_no(
        &verify_attestation(&attestation, A_PUB, Some((&commitment, A_PUB))),
        "proof_invalid",
    );
}

#[test]
fn a_replayed_attestation_for_another_settler_is_refused() {
    let (_, attestation) = settled_pair(json!({}));
    // The same attestation, presented as the work of settler C.
    let mut record = parsed(&attestation);
    record["issuer"] = json!(did_key(3));
    assert_no(
        &verify_attestation(&record.to_string(), &public(3), None),
        "proof_not_by_issuer",
    );
    assert_no(
        &verify_attestation(&record.to_string(), B_PUB, None),
        "proof_not_by_issuer",
    );
}

// ---------------------------------------------------------------------------
// Anchors and pointers
// ---------------------------------------------------------------------------

#[test]
fn anchors_and_pointers_are_the_reference_shapes() {
    let anchor = yes(&json!({"fn": "timestampAnchor", "method": "opentimestamps",
                             "reference": "ots-1", "recomputeCmd": ""}));
    assert!(same_in_order(
        &anchor,
        &json!({"anchor": {"method": "opentimestamps", "reference": "ots-1",
                           "establishes": "existence-only", "recomputeCmd": ""}})
    ));
    for bad in [
        json!({"fn": "timestampAnchor", "method": "", "reference": "r"}),
        json!({"fn": "timestampAnchor", "method": "m"}),
        json!({"fn": "timestampAnchor", "method": "m", "reference": "r", "establishes": "x"}),
        json!({"fn": "timestampAnchor", "method": 1, "reference": "r"}),
        json!({"fn": "timestampAnchor", "method": "m", "reference": "r", "extra": 1}),
    ] {
        refused(&bad);
    }
    let pointer = yes(
        &json!({"fn": "accountabilityPointer", "ledger": "https://l.example",
        "verifyEndpoint": "", "publishesLosses": false, "reputationModel": "recomputable"}),
    );
    assert!(same_in_order(
        &pointer,
        &json!({"pointer": {"type": "AccountabilityRecord", "ledger": "https://l.example",
                            "verifyEndpoint": "", "reputationModel": "recomputable",
                            "publishesLosses": false}})
    ));
    for bad in [
        json!({"fn": "accountabilityPointer"}),
        json!({"fn": "accountabilityPointer", "ledger": ""}),
        json!({"fn": "accountabilityPointer", "ledger": "l", "reputationModel": "score"}),
        json!({"fn": "accountabilityPointer", "ledger": "l", "publishesLosses": 1}),
        json!({"fn": "accountabilityPointer", "ledger": "l", "record": 5}),
    ] {
        refused(&bad);
    }
}

// ---------------------------------------------------------------------------
// The flight recorder
// ---------------------------------------------------------------------------

const PY_LINE: &str = r#"{"timestamp": "2026-05-01T12:00:00.123456Z", "event": "BLOCKED", "did": "did:web:a\u00e9", "tool": "run\n\"x\"", "args": {"path": "/data", "n": 1e+16, "m": 1e-05, "z": -0.0, "big": 18446744073709551615, "u": "\ud83d\ude00\u007f\u0000\b\f", "l": [1, 2.0, null, true]}, "reason": "no"}"#;

#[test]
fn the_recorder_writes_the_reference_line() {
    let request = r#"{"fn":"recorderLine","timestamp":"2026-05-01T14:00:00.1234569+02:00",
        "event":"BLOCKED","did":"did:web:aé","tool":"run\n\"x\"",
        "args":{"path":"/data","n":1e16,"m":0.00001,"z":-0.0,"big":18446744073709551615,
        "u":"😀\u007f\u0000\b\f","l":[1,2.0,null,true]},"reason":"no","metadata":null}"#;
    assert_eq!(ask_text(request).unwrap()["line"], json!(PY_LINE));
    let answer = yes(
        &json!({"fn": "recorderLine", "timestamp": "2026-05-01T12:00:00Z",
                             "event": "SESSION_START", "metadata": {}}),
    );
    assert_eq!(
        answer["line"],
        json!(r#"{"timestamp": "2026-05-01T12:00:00Z", "event": "SESSION_START", "metadata": {}}"#)
    );
    // Digits past the microsecond are dropped, as Python's datetime drops them.
    let answer = yes(
        &json!({"fn": "recorderLine", "timestamp": "1970-01-01T00:00:00.0000009Z",
                             "event": "ALLOWED"}),
    );
    assert_eq!(
        answer["line"],
        json!(r#"{"timestamp": "1970-01-01T00:00:00Z", "event": "ALLOWED"}"#)
    );
    let answer = yes(
        &json!({"fn": "recorderLine", "timestamp": "1969-12-31T23:59:59.5Z",
                             "event": "ERROR", "reason": "\u{2028}\u{10000}"}),
    );
    assert_eq!(
        answer["line"],
        json!(
            r#"{"timestamp": "1969-12-31T23:59:59.500000Z", "event": "ERROR", "reason": "\u2028\ud800\udc00"}"#
        )
    );
}

#[test]
fn the_recorder_refuses_what_it_cannot_write_the_same_way() {
    let base = json!({"fn": "recorderLine", "timestamp": CREATED, "event": "ALLOWED"});
    for extra in [
        json!({"event": "allowed"}),
        json!({"event": "DENIED"}),
        json!({"event": null}),
        json!({"timestamp": null}),
        json!({"timestamp": "2026-05-01T12:00:00"}),
        json!({"timestamp": 1714564800}),
        json!({"did": 5}),
        json!({"tool": ["x"]}),
        json!({"args": [1]}),
        json!({"args": "x"}),
        json!({"metadata": 5}),
        json!({"reason": {}}),
        json!({"extra": 1}),
    ] {
        let mut request = base.clone();
        if extra.get("event") == Some(&Value::Null) || extra.get("timestamp") == Some(&Value::Null)
        {
            let name = extra.as_object().unwrap().keys().next().unwrap().clone();
            request.as_object_mut().unwrap().remove(&name);
        } else {
            merge(&mut request, extra);
        }
        refused(&request);
    }
    // Deeper than the reference reads its own records.
    let mut deep = json!(1);
    for _ in 0..130 {
        deep = json!([deep]);
    }
    let request = json!({"fn": "recorderLine", "timestamp": CREATED, "event": "ALLOWED",
                         "args": {"a": deep}});
    assert!(rules_json(&request).is_err());
    let wide = format!(
        r#"{{"fn":"recorderLine","timestamp":"{CREATED}","event":"ALLOWED","args":{{"a":100000000000000000001}}}}"#
    );
    assert!(ask_text(&wide).is_err());
}

#[test]
fn the_typed_recorder_matches_the_rule() {
    let event = vouch_core::flight_recorder::Event {
        timestamp: CREATED.into(),
        event: "ALLOWED".into(),
        did: Some("did:web:a".into()),
        tool: Some("read_file".into()),
        ..Default::default()
    };
    assert_eq!(
        vouch_core::flight_recorder::line(&event).unwrap(),
        r#"{"timestamp": "2026-05-01T12:00:00Z", "event": "ALLOWED", "did": "did:web:a", "tool": "read_file"}"#
    );
}

// ---------------------------------------------------------------------------
// Nothing to work on is never a yes
// ---------------------------------------------------------------------------

fn says_yes(value: &Value) -> bool {
    match value {
        Value::Object(m) => m
            .iter()
            .any(|(k, v)| (k == "ok" && v == &json!(true)) || says_yes(v)),
        Value::Array(items) => items.iter().any(says_yes),
        _ => false,
    }
}

#[test]
fn odd_requests_never_say_yes() {
    let odd = [
        json!(null),
        json!(true),
        json!(1),
        json!([]),
        json!({}),
        json!(""),
        json!("{}"),
    ];
    for name in ["verifyCommitment", "verifyAttestation"] {
        for a in &odd {
            for k in &odd {
                for c in &odd {
                    let request = json!({"fn": name, "commitment": a, "attestation": a,
                        "publicKey": k, "committerPublicKey": c});
                    if let Ok(answer) = ask(&request) {
                        assert!(!says_yes(&answer), "{request} got {answer}");
                    }
                    let request = json!({"fn": name, "commitment": c, "attestation": a,
                        "publicKey": A_PUB, "committerPublicKey": A_PUB});
                    if let Ok(answer) = ask(&request) {
                        assert!(!says_yes(&answer), "{request} got {answer}");
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Random cases the reference answered
// ---------------------------------------------------------------------------

#[test]
#[ignore = "needs VOUCH_OUTCOMES_CASES, a file of cases the Python reference answered"]
fn python_reference_cases() {
    let path = std::env::var("VOUCH_OUTCOMES_CASES").expect("VOUCH_OUTCOMES_CASES");
    let text = std::fs::read_to_string(path).unwrap();
    // The file nests a few levels deeper than its deepest record.
    let mut reader = serde_json::Deserializer::from_str(&text);
    reader.disable_recursion_limit();
    let cases: Vec<Value> = serde::Deserialize::deserialize(&mut reader).unwrap();
    let mut failures = Vec::new();
    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    for (i, case) in cases.iter().enumerate() {
        let kind = case["kind"].as_str().unwrap();
        *counts.entry(kind.to_string()).or_default() += 1;
        let answer = ask_text(case["requestText"].as_str().unwrap());
        if let Some(problem) = compare(kind, &case["expect"], &answer) {
            failures.push(format!("case {i} ({kind}): {problem}"));
        }
    }
    eprintln!("{} cases: {counts:?}", cases.len());
    for f in failures.iter().take(30) {
        eprintln!("{f}");
    }
    assert!(
        failures.is_empty(),
        "{} of {} differ",
        failures.len(),
        cases.len()
    );
}

fn without(mut v: Value, path: &[&str]) -> Value {
    let mut at = &mut v;
    for p in &path[..path.len() - 1] {
        match at.get_mut(*p) {
            Some(next) => at = next,
            None => return v,
        }
    }
    if let Some(o) = at.as_object_mut() {
        o.remove(path[path.len() - 1]);
    }
    v
}

fn compare(kind: &str, expect: &Value, answer: &Result<Value, String>) -> Option<String> {
    match kind {
        "commit" | "attest" => {
            if expect.get("error").is_some() {
                return answer.as_ref().ok().map(|a| {
                    format!(
                        "the reference refused ({}), the core said {a}",
                        expect["error"]
                    )
                });
            }
            let answer = match answer {
                Err(e) => return Some(format!("the core refused: {e}")),
                Ok(a) => a,
            };
            if answer["signed"] != expect["signed"] {
                return Some(format!(
                    "signed {} against {}",
                    answer["signed"], expect["signed"]
                ));
            }
            let mut ours = parsed(answer["document"].as_str().unwrap());
            let mut theirs = expect["document"].clone();
            let mut secret_ours = answer.get("secret").and_then(Value::as_str).map(parsed);
            let mut secret_theirs = expect.get("secret").cloned();
            if expect["exact"] != json!(true) {
                for path in [
                    &["id"][..],
                    &["proof"],
                    &["credentialSubject", "commitment", "digest"],
                ] {
                    ours = without(ours, path);
                    theirs = without(theirs, path);
                }
                secret_ours = secret_ours.map(|s| without(s, &["salt"]));
                secret_theirs = secret_theirs.map(|s| without(s, &["salt"]));
            }
            if !same_in_order(&ours, &theirs) {
                return Some(format!("document\n  core {ours}\n  py   {theirs}"));
            }
            if kind == "commit" && !same_in_order(&secret_ours.unwrap(), &secret_theirs.unwrap()) {
                return Some("secret differs".into());
            }
            None
        }
        "verifyCommitment" | "verifyAttestation" => {
            let answer = match answer {
                Err(e) => return Some(format!("the core refused the request: {e}")),
                Ok(a) => a,
            };
            if answer["reasons"] != expect["reasons"] {
                return Some(format!(
                    "reasons core {} py {}",
                    answer["reasons"], expect["reasons"]
                ));
            }
            let ok = expect["reasons"].as_array().unwrap().is_empty();
            if answer["ok"] != json!(ok) {
                return Some("ok does not follow the reasons".into());
            }
            let subject = answer["subject"]
                .as_str()
                .map(parsed)
                .unwrap_or(Value::Null);
            if !same_in_order(&subject, &expect["subject"]) {
                return Some(format!("subject core {subject} py {}", expect["subject"]));
            }
            if kind == "verifyCommitment"
                && answer["claimsPrecedence"] != expect["claimsPrecedence"]
            {
                return Some("claimsPrecedence differs".into());
            }
            if kind == "verifyAttestation" {
                let want: Vec<&str> = match (ok, expect["withCommitment"] == json!(true)) {
                    (false, _) => vec![],
                    (true, false) => vec!["settler"],
                    (true, true) => vec!["settler", "committer"],
                };
                if answer["checked"] != json!(want) {
                    return Some(format!("checked {}", answer["checked"]));
                }
            }
            None
        }
        "anchor" | "pointer" => match (expect.get("value"), answer) {
            (Some(v), Ok(a)) if same_in_order(v, a) => None,
            (None, Err(_)) => None,
            (v, a) => Some(format!("py {v:?} core {a:?}")),
        },
        "recorder" => match answer {
            Ok(a) if a["line"] == expect["line"] => None,
            other => Some(format!("line core {other:?}\n  py {}", expect["line"])),
        },
        _ => Some(format!("unknown kind {kind}")),
    }
}
