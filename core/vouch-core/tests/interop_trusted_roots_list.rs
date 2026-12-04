//! The default trusted roots (VOUCH_TRUSTED_ROOTS, else the saved list)
//! against the shared, Python-generated vector.

use serde_json::{json, Value};
use std::fs;

use vouch_core::trusted_roots::{default_roots, default_roots_json};

#[test]
fn default_roots_match_reference() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/trusted-roots-list/vector.json"
    );
    let v: Value = serde_json::from_str(&fs::read_to_string(path).expect("read vector"))
        .expect("parse vector");
    let cases = v["cases"].as_array().expect("cases");
    assert!(!cases.is_empty());
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let got = default_roots(case["env"].as_str(), case["saved"].as_str());
        assert_eq!(json!(got), case["roots"], "case {name}");
        let via_json =
            default_roots_json(&json!({"env": case["env"], "saved": case["saved"]})).unwrap();
        assert_eq!(via_json["roots"], case["roots"], "case {name} (JSON)");
    }
}
