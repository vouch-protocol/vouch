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

/// When the decision requires a post-quantum proof too, a time is given only
/// when every proof of the set holds under a key at hand.
#[test]
fn a_required_post_quantum_proof_must_hold_too() {
    let mut req = request("did:key proof set, ML-DSA-44 key from the resolver");
    req["now"] = json!("2026-05-01T13:00:00Z");
    let decided = decide_json(&req).unwrap();
    assert_eq!(decided["reason"], REASON_EXPIRED);
    assert_eq!(decided["cause"], CAUSE_SIGNATURE_HOLDS, "{decided}");
    assert_eq!(decided["windowTime"], req["credential"]["validUntil"]);

    // The ML-DSA-44 proof is changed: the Ed25519 proof alone holds, which is
    // not enough, so no time is given.
    let mut bad = req.clone();
    let proofs = bad["credential"]["proof"].as_array_mut().unwrap();
    let ml = proofs
        .iter_mut()
        .find(|p| p["cryptosuite"] == "mldsa44-jcs-2024")
        .unwrap();
    let value = ml["proofValue"].as_str().unwrap().to_string();
    let swapped = if value.ends_with('A') { "B" } else { "A" };
    ml["proofValue"] = json!(format!("{}{swapped}", &value[..value.len() - 1]));
    let decided = decide_json(&bad).unwrap();
    assert_eq!(decided["reason"], REASON_EXPIRED);
    assert_eq!(decided["cause"], CAUSE_SIGNATURE_DOES_NOT_HOLD, "{decided}");
    assert!(decided.get("windowTime").is_none(), "{decided}");

    // requireSuites asks for ML-DSA-44 and its key is not at hand: nothing is said.
    let mut unknown = req.clone();
    unknown.as_object_mut().unwrap().remove("mldsa44Keys");
    unknown["requireSuites"] = json!(["eddsa-jcs-2022", "mldsa44-jcs-2024"]);
    let decided = decide_json(&unknown).unwrap();
    assert_eq!(decided["reason"], REASON_EXPIRED);
    assert!(decided.get("cause").is_none(), "{decided}");
    assert!(decided.get("windowTime").is_none(), "{decided}");

    // requireSuites asks for ML-DSA-44 and the credential has only Ed25519.
    let mut single = request("expired");
    single["requireSuites"] = json!(["eddsa-jcs-2022", "mldsa44-jcs-2024"]);
    let decided = decide_json(&single).unwrap();
    assert_eq!(decided["reason"], REASON_EXPIRED);
    assert!(decided.get("cause").is_none(), "{decided}");
    assert!(decided.get("windowTime").is_none(), "{decided}");
}
