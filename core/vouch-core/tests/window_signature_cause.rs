//! A credential refused for its validity window: the window is checked before
//! the signature, so the core also says, for the host's log and its help text,
//! whether the signature holds under a key already at hand. The verdict and
//! the refusal text never change, and nothing is fetched for it.

use serde_json::{json, Value};
use std::fs;

use vouch_core::decision::{
    decide_json, fetch_plan_json, CAUSE_SIGNATURE_DOES_NOT_HOLD, CAUSE_SIGNATURE_HOLDS,
    REASON_EXPIRED, REASON_NOT_YET_VALID,
};

fn request(name: &str) -> Value {
    let path = format!(
        "{}/../../test-vectors/verify-decision/vector.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let v: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no case {name}"))["request"]
        .clone()
}

fn answer(req: &Value) -> (Value, Value) {
    // The fetch plan (phase "documents", the default) refuses first, and says the same.
    (decide_json(req).unwrap(), fetch_plan_json(req).unwrap())
}

#[test]
fn a_window_refusal_says_whether_the_signature_holds() {
    for (name, reason, field) in [
        ("expired", REASON_EXPIRED, "validUntil"),
        ("not yet valid", REASON_NOT_YET_VALID, "validFrom"),
    ] {
        let req = request(name);
        let (decided, plan) = answer(&req);
        assert_eq!(decided["valid"], false);
        assert_eq!(decided["reason"], reason);
        assert_eq!(decided["cause"], CAUSE_SIGNATURE_HOLDS, "{name}");
        assert_eq!(plan["refusal"], reason, "{name}");
        assert_eq!(plan["cause"], CAUSE_SIGNATURE_HOLDS, "{name}");
        // The signature holds, so the signed time is given, exactly as signed.
        let signed = req["credential"][field].clone();
        assert!(signed.is_string());
        assert_eq!(decided["windowTime"], signed, "{name}");
        assert_eq!(plan["windowTime"], signed, "{name}");

        // Changed after signing: the same refusal, and the signature does not hold.
        let mut changed = req.clone();
        changed["credential"]["credentialSubject"]["intent"]["resource"] = json!("elsewhere");
        let (decided, plan) = answer(&changed);
        assert_eq!(decided["reason"], reason);
        assert_eq!(decided["cause"], CAUSE_SIGNATURE_DOES_NOT_HOLD, "{name}");
        assert_eq!(plan["cause"], CAUSE_SIGNATURE_DOES_NOT_HOLD, "{name}");
        assert!(decided.get("windowTime").is_none(), "{decided}");
        assert!(plan.get("windowTime").is_none(), "{plan}");

        // A changed time is caught the same way: the times are not the signer's.
        let mut moved = req.clone();
        moved["credential"]["validUntil"] = json!("2026-05-01T12:04:01Z");
        let (decided, _) = answer(&moved);
        assert_eq!(decided["valid"], false);
        assert_eq!(decided["cause"], CAUSE_SIGNATURE_DOES_NOT_HOLD, "{name}");
        // A time that is not the signer's is never given.
        assert!(decided.get("windowTime").is_none(), "{decided}");
    }
}

#[test]
fn the_signed_time_is_utc_with_z() {
    let req = request("expired");
    let decided = decide_json(&req).unwrap();
    assert_eq!(decided["windowTime"], "2026-05-01T12:04:00Z");
}

#[test]
fn no_key_at_hand_means_no_cause() {
    let mut req = request("expired");
    // A did:web issuer whose document is not in the request: nothing is
    // fetched for the cause, so there is none.
    req["credential"]["issuer"] = json!("did:web:files.example");
    let decided = decide_json(&req).unwrap();
    assert_eq!(decided["valid"], false);
    assert!(decided.get("cause").is_none(), "{decided}");
    assert!(decided.get("windowTime").is_none(), "{decided}");
}

#[test]
fn other_refusals_have_no_window_cause() {
    let mut req = request("expired");
    req["credential"]["proof"]["proofValue"] = json!("zz");
    req["now"] = json!("2026-05-01T12:00:00Z");
    let decided = decide_json(&req).unwrap();
    assert_eq!(decided["valid"], false);
    assert_ne!(decided["reason"], REASON_EXPIRED);
    assert!(decided.get("cause").is_none(), "{decided}");
}
