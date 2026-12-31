//! Every signed record carries two proofs, and its check needs both:
//! `test-vectors/record-proofs/vector.json`, one record of each kind through
//! one list of cases.
#![cfg(feature = "std")]

use serde_json::{json, Map, Value};

const VECTOR: &str = include_str!("../../../test-vectors/record-proofs/vector.json");

/// The rule's answer. An error is a refusal too: the authority state rule
/// refuses a malformed set of proofs that way.
fn run(door: &str, request: Value) -> Value {
    let text = request.to_string();
    let answer = match door {
        "accountability_rules" => vouch_core::accountability_json::rules_json_text(text),
        "reasoning_rules" => vouch_core::reasoning_json::rules_json_text(text),
        "limits_rules" => vouch_core::limits::rules_json_text(text),
        "media_rules" => vouch_core::media_rules::rules_json_text(text),
        "tool_rules" => vouch_core::tool_rules::rules_json_text(text),
        "authority_state_rules" => vouch_core::authority_state::rules_json(&request),
        other => panic!("no door named {other}"),
    };
    answer.unwrap_or_else(|e| {
        assert_eq!(door, "authority_state_rules", "{e}");
        json!({ "error": e.to_string() })
    })
}

fn filled(value: &Value, given: &Map<String, Value>) -> Value {
    match value {
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, v)| (k.clone(), filled(v, given)))
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(|v| filled(v, given)).collect()),
        Value::String(s) => given.get(s).cloned().unwrap_or_else(|| value.clone()),
        _ => value.clone(),
    }
}

#[test]
fn every_record_needs_both_proofs() {
    let vector: Value = serde_json::from_str(VECTOR).unwrap();
    let (signer, stranger) = (&vector["keys"]["signer"], &vector["keys"]["stranger"]);
    let mut checked = 0;
    let mut wrong = Vec::new();
    for (kind, record) in vector["records"].as_object().unwrap() {
        let check = &record["check"];
        let Some(door) = check["door"].as_str() else {
            continue; // Python alone checks this one.
        };
        for case in vector["cases"].as_array().unwrap() {
            let proofs = &record["proofs"];
            let proof = match &case["proof"] {
                Value::Array(names) => names
                    .iter()
                    .map(|n| proofs[n.as_str().unwrap()].clone())
                    .collect(),
                name => proofs[name.as_str().unwrap()].clone(),
            };
            let mut document = record["document"].clone();
            document["proof"] = proof;
            let mldsa = match case["keys"].as_str().unwrap() {
                "both" => signer["mldsa"].clone(),
                "wrongMldsa" => stranger["mldsa"].clone(),
                _ => Value::Null,
            };
            let given = json!({
                "$document": document.to_string(),
                "$key": signer["ed25519"],
                "$keyBase64": signer["ed25519Base64"],
                "$mldsa": mldsa,
                "$both": case["requirePostQuantum"],
            });
            let answer = run(door, filled(&check["request"], given.as_object().unwrap()));
            let yes = check["yes"]
                .as_object()
                .unwrap()
                .iter()
                .all(|(name, value)| answer.get(name) == Some(value));
            let named = match case["reason"].as_str() {
                Some(reason) if check["reasons"] == json!(true) => {
                    answer.to_string().contains(reason)
                }
                _ => true,
            };
            // A yes on the Ed25519 signature alone says so, and names the
            // signer. A budget's first answer asks for what was spent, and
            // says neither yet.
            let alone =
                yes && case["requirePostQuantum"] == json!(false) && answer.get("next").is_none();
            let signer = json!(["did:web:signer.example.com"]);
            let said = answer.get("oneSignature") == alone.then_some(&signer);
            if json!(yes) != case["ok"] || !named || !said {
                wrong.push(format!("{kind}: {}: {answer}", case["name"]));
            }
            checked += 1;
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert!(checked > 500, "{checked} cases");
}
