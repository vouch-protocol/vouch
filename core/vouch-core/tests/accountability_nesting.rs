//! Every builder of the accountability rules hands back only a record that
//! its own check can read back. A value nested as deep as a request may
//! carry makes the record one level deeper or more, so at some depth the
//! builder must refuse, and right below that depth the record must verify.

#![cfg(feature = "std")]

mod common;
use base64::{engine::general_purpose::STANDARD, Engine};
use common::ed25519_only_text;
use serde_json::{json, Value};

use vouch_core::keys::Ed25519KeyPair;

const NOW: &str = "2026-05-01T12:00:00Z";

/// A did:key signer with the seed of `byte`, and its public key.
fn signer(byte: u8) -> (Value, String, String) {
    let pair = Ed25519KeyPair::from_seed(&[byte; 32]);
    let mb = vouch_core::multikey::encode_ed25519_public(&pair.public_key()).unwrap();
    let did = format!("did:key:{mb}");
    let signer = json!({"did": did, "verificationMethod": format!("{did}#{mb}"),
                        "created": NOW, "seed": STANDARD.encode([byte; 32])});
    (signer, did, STANDARD.encode(pair.public_key()))
}

/// `levels` objects, one inside the other, as JSON text.
fn nested(levels: usize) -> String {
    format!("{}1{}", "{\"x\":".repeat(levels), "}".repeat(levels))
}

fn reasoning(request: String) -> Result<Value, String> {
    vouch_core::reasoning_json::rules_json_text(ed25519_only_text(request))
        .map_err(|e| e.to_string())
}

fn accountability(request: String) -> Result<Value, String> {
    vouch_core::accountability_json::rules_json_text(ed25519_only_text(request))
        .map_err(|e| e.to_string())
}

fn document(answer: &Value) -> String {
    answer["document"].as_str().unwrap().to_string()
}

/// Build at every depth from `from` up. Up to some depth every record is
/// signed and `verify` says yes to it; one level deeper the builder refuses
/// because the record would nest too deeply, though the request itself was
/// read. The depth found is returned.
fn limit_of(
    from: usize,
    build: impl Fn(usize) -> Result<Value, String>,
    verify: impl Fn(&Value) -> bool,
) -> usize {
    for levels in from..from + 10 {
        match build(levels) {
            Ok(answer) => {
                assert_eq!(answer["signed"], json!(true), "{levels}");
                assert!(
                    verify(&answer),
                    "the record at {levels} levels does not verify"
                );
            }
            Err(error) => {
                assert!(
                    error.contains("nests too deeply"),
                    "{levels} levels: the request was not read, or the wrong refusal: {error}"
                );
                assert!(levels > from, "nothing was built at {from} levels");
                return levels - 1;
            }
        }
    }
    panic!("no depth was refused");
}

#[test]
fn an_announcement_is_signed_only_as_deep_as_it_is_read_back() {
    let (agent, _, key) = signer(1);
    let build = |levels: usize| {
        reasoning(format!(
            r#"{{"fn":"commitIntent","signer":{agent},"intent":{{"action":"a","target":"b","x":{}}},"reversibilityClass":"reversible","minSeconds":0,"vetoAuthorities":[],"opensAt":"{NOW}"}}"#,
            nested(levels)
        ))
    };
    let verify = |answer: &Value| {
        let check = reasoning(
            json!({"fn": "verifyIntent", "credential": document(answer), "publicKey": key})
                .to_string(),
        )
        .unwrap();
        check["ok"] == json!(true)
    };
    // The intent sits three levels into the announcement.
    assert_eq!(limit_of(118, build, verify), 124);
}

#[test]
fn a_capability_is_signed_only_as_deep_as_it_is_read_back() {
    let (issuer, did, _) = signer(2);
    let build = |levels: usize| {
        let attenuation = format!(r#"{{"action":"pay","policy":{}}}"#, nested(levels));
        reasoning(
            json!({"fn": "buildCapability", "signer": issuer, "to": "did:web:b.example",
                   "attenuation": attenuation, "credentialId": "urn:uuid:cap-1", "now": NOW})
            .to_string(),
        )
    };
    let verify = |answer: &Value| {
        let mut request = json!({"fn": "verifyCapability", "chain": [document(answer)],
                                 "context": "{\"action\":\"pay\"}", "now": NOW,
                                 "rootIssuer": did,
                                 "answers": {"keys": {}, "revoked": {}}});
        for _ in 0..8 {
            let answer = reasoning(request.to_string()).unwrap();
            let Some(ask) = answer.get("ask") else {
                return answer["ok"] == json!(true);
            };
            for asked in ask["keys"].as_array().unwrap() {
                request["answers"]["keys"][asked.as_str().unwrap()] = Value::Null;
            }
            for asked in ask["revoked"].as_array().unwrap() {
                request["answers"]["revoked"][asked.as_str().unwrap()] = json!(false);
            }
        }
        false
    };
    // The policy sits three levels into the link.
    assert_eq!(limit_of(118, build, verify), 124);
}

#[test]
fn a_commitment_and_its_settlement_are_signed_only_as_deep_as_they_are_read_back() {
    let (committer, _, committer_key) = signer(3);
    let (settler, _, settler_key) = signer(4);
    let settlement = json!({"method": "m", "resolutionCriteria": "r"});
    let commit = |levels: usize| {
        accountability(format!(
            r#"{{"fn":"commitOutcome","signer":{committer},"claim":{{"x":{}}},"settlement":{settlement},"credentialId":"urn:uuid:c-1"}}"#,
            nested(levels)
        ))
    };
    let verify_commitment = |answer: &Value| {
        let check = accountability(
            json!({"fn": "verifyCommitment", "commitment": document(answer),
                   "publicKey": committer_key})
            .to_string(),
        )
        .unwrap();
        check["ok"] == json!(true)
    };
    let commit_limit = limit_of(118, commit, verify_commitment);
    assert!(commit_limit >= 120, "{commit_limit}");

    let commitment = document(&commit(1).unwrap());
    let attest = |levels: usize| {
        accountability(format!(
            r#"{{"fn":"attestOutcome","signer":{settler},"commitment":{},"outcome":{{"x":{}}},"credentialId":"urn:uuid:a-1"}}"#,
            json!(commitment),
            nested(levels)
        ))
    };
    let verify_attestation = |answer: &Value| {
        let check = accountability(
            json!({"fn": "verifyAttestation", "attestation": document(answer),
                   "publicKey": settler_key})
            .to_string(),
        )
        .unwrap();
        check["ok"] == json!(true)
    };
    let attest_limit = limit_of(118, attest, verify_attestation);
    assert!(attest_limit >= 120, "{attest_limit}");
}
