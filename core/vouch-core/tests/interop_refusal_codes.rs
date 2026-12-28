//! The fixed code of a refusal, the same in every language. The Python, the
//! TypeScript and the Go tests read the same files:
//! `test-vectors/refusal-help/fleet-codes.json` for a chain of credentials
//! presented one by one, and `test-vectors/delegation-chain/` for a chain
//! embedded in one credential.

use std::collections::BTreeMap;
use std::fs;

use serde_json::{json, Value};

use vouch_core::decision::{decide, Decision, DecisionInput, TrustedRoots, REASON_REPLAYED};
use vouch_core::fleet::{verify_delegated_chain, FleetOptions, FleetResult};
use vouch_core::help::{code_for, REFUSAL_CODES};
use vouch_core::keys::did_key_to_ed25519;

const NOW: &str = "2026-11-10T12:00:00Z";

fn vector(name: &str) -> Value {
    let path = format!("{}/../../test-vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&fs::read_to_string(path).expect("read the vector"))
        .expect("parse the vector")
}

fn chain(
    creds: &[Value],
    roots: &BTreeMap<String, Vec<u8>>,
    max_depth: Option<usize>,
) -> FleetResult {
    chain_revoked(creds, roots, max_depth, &[])
}

fn chain_revoked(
    creds: &[Value],
    roots: &BTreeMap<String, Vec<u8>>,
    max_depth: Option<usize>,
    revoked: &[String],
) -> FleetResult {
    verify_delegated_chain(
        creds,
        &FleetOptions {
            trusted_roots: roots,
            revoked,
            now_iso: NOW,
            clock_skew_seconds: 30,
            require_action: None,
            require_target: None,
            require_resource: None,
            check_status: true,
            status_lists: None,
            max_depth,
            mldsa_keys: None,
            require_post_quantum: false,
        },
    )
}

fn roots_of(case: &Value) -> BTreeMap<String, Vec<u8>> {
    case["trustedRoots"]
        .as_object()
        .unwrap()
        .keys()
        .map(|did| (did.clone(), did_key_to_ed25519(did).unwrap()))
        .collect()
}

fn fleet_case(name: &str) -> (Vec<Value>, BTreeMap<String, Vec<u8>>) {
    let v = vector("refusal-help/fleet-codes.json");
    let cases = v["cases"].as_array().unwrap();
    let case = cases.iter().find(|c| c["name"] == name).expect(name);
    (
        case["credentials"].as_array().unwrap().clone(),
        roots_of(case),
    )
}

#[test]
fn fleet_codes_match_the_shared_cases() {
    let v = vector("refusal-help/fleet-codes.json");
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 17);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let creds = case["credentials"].as_array().unwrap();
        let revoked: Vec<String> = case["revoked"]
            .as_array()
            .map(|ids| {
                ids.iter()
                    .filter_map(|id| id.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let got = chain_revoked(creds, &roots_of(case), None, &revoked);
        assert!(!got.ok, "{name}");
        // A two-fault case carries the core's own answer.
        let (reason, code) = core_answer(case);
        assert_eq!(got.reason.as_deref(), reason.as_str(), "{name}");
        assert_eq!(got.code, code.as_str(), "{name}");
        // The JSON answer names a code when there is one, and leaves it out
        // when there is none.
        let out = got.to_json();
        assert_eq!(out.get("code").and_then(Value::as_str), got.code, "{name}");
        assert_eq!(out.get("code").is_some(), got.code.is_some(), "{name}");
        // The refusal is the same with and without the code.
        assert_eq!(&out["reason"], reason, "{name}");
    }
}

/// The reason and code the core gives a case: `coreReason` and `coreCode`
/// when the case has them (a chain with two faults), else `reason` and `code`.
fn core_answer(case: &Value) -> (&Value, &Value) {
    if case.get("coreReason").is_some() {
        (&case["coreReason"], &case["coreCode"])
    } else {
        (&case["reason"], &case["code"])
    }
}

#[test]
fn a_depth_budget_and_the_shared_binding_cases_have_their_codes() {
    let (creds, roots) = fleet_case("cycle");
    let got = chain(&creds, &roots, Some(1));
    assert_eq!(
        (got.reason.as_deref(), got.limit, got.code),
        (
            Some("verifier_budget_exceeded"),
            Some("depth"),
            Some("verifier_budget_exceeded")
        )
    );
    for case in vector("delegation-chain/flat.json")["fleet"]
        .as_array()
        .unwrap()
    {
        let name = case["name"].as_str().unwrap();
        let creds = case["credentials"].as_array().unwrap();
        let got = chain(creds, &roots_of(case), None);
        match case["expected"].as_str() {
            Some(expected) => {
                assert!(!got.ok, "{name}");
                assert_eq!(got.code, code_for(expected, None), "{name}");
                assert!(got.code.is_some(), "{name}");
            }
            None => {
                assert!(got.ok, "{name}: {:?}", got.reason);
                assert_eq!(got.code, None, "{name}");
                assert!(got.to_json().get("code").is_none(), "{name}");
            }
        }
    }
}

/// The key a trusted root was given under is the one the code speaks about: a
/// wrong or unusable key is a signature that does not verify.
#[test]
fn a_wrong_root_key_is_a_signature_that_does_not_verify() {
    let (creds, mut roots) = fleet_case("wider_leaf");
    let did = creds[0]["issuer"].as_str().unwrap().to_string();
    let other = creds[1]["issuer"].as_str().unwrap().to_string();
    for key in [did_key_to_ed25519(&other).unwrap(), vec![], vec![0u8; 32]] {
        roots.insert(did.clone(), key);
        let got = chain(&creds, &roots, None);
        assert_eq!(
            got.reason.as_deref(),
            Some("credential 0 failed verification")
        );
        assert_eq!(got.code, Some("link_signature_invalid"));
    }
}

/// Odd input never makes a code of its own, and never a panic.
#[test]
fn malformed_grants_get_a_word_of_the_list_or_none() {
    let (creds, roots) = fleet_case("wider_leaf");
    let odd = [
        json!(null),
        json!(5),
        json!("INJECT"),
        json!([]),
        json!({"INJECT": "INJECT"}),
        json!([[[["INJECT"]]]]),
    ];
    for (index, field) in [
        (0, "@context"),
        (0, "type"),
        (0, "issuer"),
        (0, "credentialSubject"),
        (0, "validFrom"),
        (0, "validUntil"),
        (0, "proof"),
        (0, "credentialStatus"),
        (1, "proof"),
        (1, "validUntil"),
        (1, "credentialSubject"),
    ] {
        for value in &odd {
            let mut bent = creds.clone();
            bent[index][field] = value.clone();
            let got = chain(&bent, &roots, None);
            assert!(!got.ok, "{index} {field} {value}");
            if let Some(code) = got.code {
                assert!(REFUSAL_CODES.contains(&code), "{index} {field} {value}");
            }
        }
    }
}

/// A chain embedded in one credential: the decision's code is the code of the
/// reason the shared case expects.
#[test]
fn embedded_chain_codes_match_the_expected_reasons() {
    let mut codes = Vec::new();
    for file in ["delegation-chain/vector.json", "delegation-chain/flat.json"] {
        for case in vector(file)["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let mut input =
                DecisionInput::new(case["credential"].clone(), case["now"].as_str().unwrap());
            // These chains are Ed25519 only and test the chain rules, so the
            // decision opts out of the post-quantum default.
            input.require_post_quantum = false;
            input.trusted_roots = Some(TrustedRoots {
                dids: case["trustedRoots"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|r| r.as_str().unwrap().to_string())
                    .collect(),
                keys: BTreeMap::new(),
            });
            let got: Decision = decide(&input).unwrap();
            let Some(expected) = case["expected"].as_str() else {
                assert!(got.valid, "{name}: {:?}", got.reason);
                assert_eq!(got.code(), None, "{name}");
                continue;
            };
            assert!(!got.valid, "{name}");
            // In two cases the credential's own fields are refused before its
            // chain is read, and a credential's own fault has no code.
            let own_fault = match name {
                "expired_grant" => Some("the credential expired"),
                "null_action_on_leaf" => Some("intent.action is missing"),
                _ => None,
            };
            assert!(
                own_fault.is_none() || own_fault == got.reason.as_deref(),
                "{name}"
            );
            let want = own_fault.unwrap_or(expected);
            assert_eq!(got.code(), code_for(want, None), "{name}");
            codes.extend(got.code());
        }
    }
    for word in [
        "link_signature_invalid",
        "scope_exceeds_parent",
        "subject_issuer_mismatch",
        "delegation_parent_mismatch",
        "malformed_delegation",
    ] {
        assert!(codes.contains(&word), "no case gives {word}");
    }
}

/// A credential used again: the host keeps the store, and the core's own text
/// for it has the code. The key covers a credential with or without an `id`,
/// and a store that cannot answer is not a second use.
#[test]
fn a_credential_used_again_has_its_code() {
    assert_eq!(code_for(REASON_REPLAYED, None), Some("nonce_replay"));
    assert_eq!(
        code_for("credential already used", None),
        Some("nonce_replay")
    );
    assert_eq!(code_for("the replay store could not answer", None), None);
    assert_eq!(
        code_for(
            "credential did not verify",
            Some("replay store unavailable")
        ),
        None
    );
}
