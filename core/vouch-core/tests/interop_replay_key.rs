//! The replay store key against the shared vector (Rust side). The core keeps
//! no replay store; callers key theirs with `credentials::replay_key`, and every
//! language must compute the SAME key for the same issuer and proofValue.

use serde_json::Value;
use std::fs;

use vouch_core::credentials::replay_key;

#[test]
fn replay_keys_match_reference() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/replay-key/vector.json"
    );
    let v: Value = serde_json::from_str(&fs::read_to_string(path).expect("read replay-key vector"))
        .expect("parse replay-key vector");
    let cases = v["cases"].as_array().expect("cases");
    assert!(!cases.is_empty());
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let got = replay_key(
            case["issuer"].as_str().unwrap(),
            case["proofValue"].as_str().unwrap(),
        )
        .unwrap_or_else(|e| panic!("case {name}: {e}"));
        assert_eq!(got, case["key"].as_str().unwrap(), "case {name}");
    }
}
