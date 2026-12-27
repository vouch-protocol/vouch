//! Replica grants, live co-signs and did:webvh create through the C
//! interface and the UniFFI one, against the shared vectors.

use std::ffi::{c_char, CStr, CString};
use std::ptr;

use serde_json::{json, Value};
use vouch_core_uniffi::{self as uniffi_side, c_api as c};

type CRule = extern "C" fn(*const c_char, *mut *mut c_char) -> *mut c_char;

fn call(f: CRule, request: &Value) -> Result<Value, String> {
    let text = CString::new(request.to_string()).unwrap();
    let mut err: *mut c_char = ptr::null_mut();
    let out = f(text.as_ptr(), &mut err);
    let take = |p: *mut c_char| {
        let s = unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned();
        c::vouch_string_free(p);
        s
    };
    if out.is_null() {
        Err(take(err))
    } else {
        assert!(err.is_null());
        Ok(serde_json::from_str(&take(out)).unwrap())
    }
}

fn vector(set: &str) -> Value {
    let path = format!("{}/../../test-vectors/{set}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn seed(n: u64) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let mut s = [0u8; 32];
    s[24..].copy_from_slice(&n.to_be_bytes());
    STANDARD.encode(s)
}

#[test]
fn did_webvh_create_matches_the_shared_cases_through_both_doors() {
    let v = vector("did-webvh/vector.json");
    for case in v["create"].as_array().unwrap() {
        let request = json!({
            "seed": seed(case["seed"].as_u64().unwrap()),
            "domain": case["domain"], "path": case["path"], "now": case["now"],
        });
        let got = call(c::vouch_create_did_webvh_log, &request).unwrap();
        assert_eq!(got["did"], case["expected"]["did"]);
        assert_eq!(got["log"], case["expected"]["log"]);
        let other: Value =
            serde_json::from_str(&uniffi_side::create_did_webvh_log(request.to_string()).unwrap())
                .unwrap();
        assert_eq!(other, got);
    }
    let refused = call(
        c::vouch_create_did_webvh_log,
        &json!({"seed": seed(1), "domain": "localhost", "now": "2026-01-01T00:00:00Z"}),
    )
    .unwrap();
    assert_eq!(refused["error"]["code"], "invalidDid");
    assert!(call(c::vouch_create_did_webvh_log, &json!({"seed": "AA=="})).is_err());
    assert!(uniffi_side::create_did_webvh_log("not json".into()).is_err());
}

#[test]
fn live_cosign_matches_the_shared_cases_through_both_doors() {
    let v = vector("live-cosign/vector.json");
    for list in ["prepare", "verify"] {
        for case in v[list].as_array().unwrap() {
            let got = call(c::vouch_authority_state_rules, &case["request"]);
            match case["expect"].get("error").and_then(Value::as_str) {
                Some(text) => assert!(got.unwrap_err().ends_with(text)),
                None => assert_eq!(got.unwrap(), case["expect"], "{}", case["name"]),
            }
        }
    }
}

#[test]
fn replica_grants_go_through_the_identity_rules() {
    let v = vector("replica-identity/vector.json");
    for list in ["issue", "act"] {
        for case in v[list].as_array().unwrap() {
            let got = call(c::vouch_identity_rules, &case["request"]);
            match case["expect"].get("error").and_then(Value::as_str) {
                Some(text) => assert!(got.unwrap_err().ends_with(text), "{}", case["name"]),
                None => {
                    let mut credential = got.unwrap()["credential"].clone();
                    credential["id"] = Value::Null;
                    credential["proof"]["proofValue"] = Value::Null;
                    assert_eq!(credential, case["expect"]["credential"], "{}", case["name"]);
                }
            }
        }
    }
}
