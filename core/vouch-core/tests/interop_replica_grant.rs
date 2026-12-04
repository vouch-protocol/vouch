//! The shared replica-grant vector (Rust side,
//! test-vectors/delegation-chain/replica.json). Python, the TypeScript SDK and
//! the Go sidecar read the same vector and must give the same answers: a chain
//! that goes on past a replica grant is `replica_chain_too_long`, and a
//! replica grant never signs another grant.

use serde_json::Value;
use std::fs;

use vouch_core::grant_chain::{
    chain_binding_problem, check_grant_chain, is_replica_grant, REPLICA_OF,
};

fn vector() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/delegation-chain/replica.json"
    );
    serde_json::from_str(&fs::read_to_string(path).expect("read replica vector"))
        .expect("parse replica vector")
}

#[test]
fn chain_binding_cases_match_the_reference() {
    let v = vector();
    assert_eq!(v["replica_of"].as_str(), Some(REPLICA_OF));
    let cases = v["chain_binding_cases"].as_array().unwrap();
    assert_eq!(cases.len(), 4);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let chain = case["chain"].as_array().unwrap();
        assert_eq!(
            chain_binding_problem(chain),
            case["expected_reason"].as_str(),
            "reason mismatch for {name}"
        );
    }
}

#[test]
fn check_cases_match_the_reference() {
    let v = vector();
    let cases = v["check_cases"].as_array().unwrap();
    assert_eq!(cases.len(), 4);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let grants = case["grants"].as_array().unwrap();
        let got = check_grant_chain(grants, &case["intent"]);
        assert_eq!(
            got.is_err(),
            case["expected_error"].as_bool().unwrap(),
            "verdict mismatch for {name}"
        );
        if let Err(e) = got {
            assert_eq!(
                Some(e.0.as_str()),
                case["expected_message"].as_str(),
                "{name}"
            );
        }
    }
    let first = &v["check_cases"][0]["grants"][0];
    assert!(is_replica_grant(first));
}
