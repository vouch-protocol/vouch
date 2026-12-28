//! A server's own revoked list against the shared vector: the same verdict,
//! reason and entry for every list in every SDK.

use serde_json::{json, Value};
use std::fs;

use vouch_core::decision::decide_json;
use vouch_core::revoked_list::content_digest;

#[test]
fn lists_refuse_what_the_vector_says() {
    let path = format!(
        "{}/../../test-vectors/revoked-list/vector.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let v: Value = serde_json::from_str(&fs::read_to_string(path).expect("read the vector"))
        .expect("parse the vector");
    for (name, grant) in v["grants"].as_object().expect("grants") {
        assert_eq!(json!(content_digest(grant).unwrap()), v["digests"][name]);
    }
    let cases = v["cases"].as_array().expect("cases");
    assert!(cases.len() > 30);
    for case in cases {
        let got = decide_json(&json!({
            "credential": v["credential"],
            "now": v["now"],
            "trustedRoots": v["trustedRoots"],
            "resolvedKeys": v["resolvedKeys"],
            "checkStatus": false,
            "requirePostQuantum": v["requirePostQuantum"],
            "revokedList": case["revokedList"],
        }))
        .expect("a decision");
        let entry = got.get("revokedEntry").cloned().unwrap_or(Value::Null);
        assert_eq!(
            json!({"valid": got["valid"], "reason": got["reason"], "entry": entry}),
            case["expect"],
            "{}",
            case["name"]
        );
    }
    // A setting that failed to load is an error, never "no list".
    for broken in [Value::Null, json!([]), json!({"version": 1, "revoked": []})] {
        assert!(decide_json(&json!({
            "credential": v["credential"], "now": v["now"], "revokedList": broken,
        }))
        .is_err());
    }
}
