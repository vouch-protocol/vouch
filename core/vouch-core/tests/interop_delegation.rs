//! Interop: the shared delegation-attenuation vectors are the cross-language
//! contract. This test pins the Rust core to `test-vectors/delegation-attenuation/
//! vector.json`; the Python, Go, and TypeScript SDKs run the same file and MUST
//! produce identical verdicts.

mod common;

use serde_json::Value;
use vouch_core::attenuation::validate_chain_json;

fn load_vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/delegation-attenuation/vector.json"
    );
    let text = std::fs::read_to_string(path).expect("read delegation vectors");
    serde_json::from_str(&text).expect("parse delegation vectors")
}

/// The request a case sends: `requestJson` as is when the case has it,
/// otherwise `request` serialised, after setting the value at `inflate.path`
/// to `inflate.char` repeated `inflate.count` times when the case has
/// `inflate` (so a large request need not live in the file).
fn request_text(case: &Value) -> String {
    if let Some(raw) = case.get("requestJson").and_then(|v| v.as_str()) {
        return raw.to_string();
    }
    let mut request = case["request"].clone();
    if let Some(inflate) = case.get("inflate") {
        let path = inflate["path"].as_array().expect("inflate.path");
        let filler = inflate["char"]
            .as_str()
            .expect("inflate.char")
            .repeat(inflate["count"].as_u64().expect("inflate.count") as usize);
        let mut slot = &mut request;
        for (i, step) in path.iter().enumerate() {
            let last = i + 1 == path.len();
            slot = match step {
                Value::String(k) => {
                    let obj = slot.as_object_mut().expect("inflate path object");
                    if last {
                        obj.insert(k.clone(), Value::Null);
                    }
                    obj.get_mut(k).expect("inflate path key")
                }
                Value::Number(n) => slot
                    .get_mut(n.as_u64().unwrap() as usize)
                    .expect("inflate path index"),
                _ => panic!("inflate path step {step}"),
            };
        }
        *slot = Value::String(filler);
    }
    request.to_string()
}

#[test]
fn core_matches_delegation_vectors() {
    let vectors = load_vectors();
    let cases = vectors["cases"].as_array().expect("cases array");
    assert!(!cases.is_empty(), "vector file has no cases");

    for case in cases {
        let name = case["name"].as_str().unwrap_or("<unnamed>");
        let request = request_text(case);
        let expect = &case["expect"];

        let verdict: Value =
            serde_json::from_str(&validate_chain_json(&request)).expect("verdict is json");
        if common::past_no_std_nesting(verdict["detail"].as_str().unwrap_or("")) {
            assert_eq!(verdict["valid"], false, "case {name}: must fail closed");
            continue;
        }

        assert_eq!(
            verdict["valid"], expect["valid"],
            "case {name}: valid mismatch (got {verdict})"
        );

        if expect["valid"] == Value::Bool(false) {
            assert_eq!(
                verdict["code"], expect["code"],
                "case {name}: code mismatch (got {verdict})"
            );
            for field in ["dimension", "limit", "linkIndex", "reason"] {
                if !expect[field].is_null() {
                    assert_eq!(
                        verdict[field], expect[field],
                        "case {name}: {field} mismatch (got {verdict})"
                    );
                }
            }
        }
    }
}
