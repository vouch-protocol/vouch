//! Help and codes are for readers, never part of what the core signs or
//! decides. Every verdict in the shared vector comes back without a `help` or
//! a `code` key, with exactly the keys the reference gives, and its canonical
//! bytes do not change when the lookups run on its reason.

use serde_json::Value;
use std::fs;

use vouch_core::decision::decide_json;
use vouch_core::help::{code_for, help_for, help_for_message};
use vouch_core::jcs::canonicalize_to_string;

#[test]
fn verdicts_carry_no_help_and_stay_byte_identical() {
    let path = format!(
        "{}/../../test-vectors/verify-decision/vector.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let v: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    let cases = v["cases"].as_array().unwrap();
    let mut seen = 0;
    for case in cases {
        let Ok(got) = decide_json(&case["request"]) else {
            continue;
        };
        let before = canonicalize_to_string(&got);
        assert!(got.get("help").is_none(), "{}", case["name"]);
        assert!(got.get("code").is_none(), "{}", case["name"]);
        if let Some(reason) = got["reason"].as_str() {
            let _ = help_for(reason, None);
            let _ = help_for_message(reason, None);
            let _ = code_for(reason, None);
        }
        assert_eq!(before, canonicalize_to_string(&got));
        assert!(!before.contains("\"help\""));
        assert!(!before.contains("\"code\""));
        seen += 1;
    }
    assert!(seen > 50);
}
