//! Replays test-vectors/pq-default/vector.json, which the Python reference
//! wrote: each credential, with the issuer's keys pinned, must get the same
//! verdict from the core's verifier, under its defaults and with
//! `requirePostQuantum: false`.

use serde_json::{json, Value};
use std::path::Path;
use vouch_core::decision::{decide_json, MISSING_MLDSA_KEY};

fn vector() -> Value {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/pq-default/vector.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The core's verdict for `case`, in the vector's shape.
fn verdict(case: &Value, opt_out: bool) -> Value {
    // The keys are handed over, as the Python reference's verify(public_key=,
    // mldsa_public_key=) hands them over.
    let mut request = json!({
        "credential": case["credential"].to_string(),
        "now": case["now"],
        "publicKey": case["keys"]["ed25519"],
    });
    if let Some(ml) = case["keys"]["mldsa"].as_str() {
        request["mldsaPublicKey"] = json!(ml);
    }
    if opt_out {
        request["requirePostQuantum"] = json!(false);
    }
    match decide_json(&request) {
        Ok(answer) if answer["valid"] == true => json!({"valid": true}),
        Ok(answer) => json!({"valid": false, "reason": answer["reason"]}),
        Err(e) => {
            let text = e.to_string();
            if text.contains(MISSING_MLDSA_KEY) {
                json!({"error": MISSING_MLDSA_KEY})
            } else {
                json!({"error": text})
            }
        }
    }
}

#[test]
fn every_case_gets_the_verdict_python_gives() {
    let vector = vector();
    let cases = vector["cases"].as_array().unwrap();
    assert!(cases.len() >= 23, "the vector holds the design's cases");
    let mut wrong = Vec::new();
    for case in cases {
        // The mldsa87-draft feature (tests only) turns ML-DSA-87 on, so the
        // core then reads that suite and refuses the case for another reason.
        if cfg!(feature = "mldsa87-draft") && case["name"] == "ml-dsa-87-suite" {
            assert_eq!(verdict(case, false)["valid"], false);
            assert_eq!(verdict(case, true)["valid"], false);
            continue;
        }
        for (opt_out, name) in [(false, "default"), (true, "optOut")] {
            let got = verdict(case, opt_out);
            let want = &case["expect"][name];
            if &got != want {
                wrong.push(format!("{} ({name}): got {got}, want {want}", case["name"]));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn only_the_good_sets_and_the_opt_out_pass() {
    for case in vector()["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let default_ok = case["expect"]["default"]["valid"] == true;
        let opt_out_ok = case["expect"]["optOut"]["valid"] == true;
        assert_eq!(
            default_ok,
            name.starts_with("good-"),
            "{name} under the defaults"
        );
        assert_eq!(
            opt_out_ok,
            name.starts_with("good-") || name == "ed25519-only-no-ml-dsa-key",
            "{name} with the opt-out"
        );
    }
}
