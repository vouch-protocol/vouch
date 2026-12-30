//! What a call must name as its resource, against the Python reference, and
//! the guard refusing a call that does not.

#![cfg(feature = "sdk")]

use serde_json::{json, Value};
use vouch_core::sdk::{call_resource, AgentIdentity, Guard, GuardReason, Rules, ToolOptions};

#[test]
fn every_language_names_a_call_alike() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/call-resource/vector.json"
    );
    let vector: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    for case in vector["cases"].as_array().unwrap() {
        let made = call_resource(
            case["arguments"].as_str().unwrap(),
            case["template"].as_str(),
        );
        assert_eq!(
            made.ok().map(Value::String).unwrap_or(Value::Null),
            case["resource"],
            "{}",
            case["name"]
        );
    }
    for junk in ["", "[1]", "7", r#"{"a":1,"a":2}"#] {
        assert!(call_resource(junk, None).is_err(), "{junk}");
    }
}

#[test]
fn a_tool_that_exists_but_is_not_allowed_is_refused() {
    let agent = AgentIdentity::create().unwrap();
    // A did:key names only its Ed25519 key: the guard pins both.
    let ed = vouch_core::multikey::encode_ed25519_public(&agent.public_key()).unwrap();
    let ml = vouch_core::multikey::encode_mldsa_public(&agent.mldsa_public_key().unwrap()).unwrap();
    let rules = Rules::new("crm")
        .trusted_root(agent.did())
        .trust_key(agent.did(), &ed, Some(&ml))
        .allow("read_customer", "customers/**")
        .unwrap();
    let gate = Guard::new(rules).unwrap();
    let ask = |name: &str, arguments: Value, resource: &str| {
        let credential = agent.sign(name, "crm", resource).unwrap();
        let params = json!({
            "name": name,
            "arguments": arguments,
            "_meta": {"com.vouch-protocol/credential": credential},
        });
        let tool = ToolOptions {
            resource: Some("customers/{id}"),
            ..Default::default()
        };
        gate.check_tool_call_with(&params.to_string(), tool)
    };
    assert!(ask("read_customer", json!({"id": 7}), "customers/7").allowed);
    let refused = ask("delete_customer", json!({"id": 7}), "customers/7");
    assert_eq!(
        refused.reason.as_deref(),
        Some(GuardReason::NO_MATCHING_RULE)
    );
    // A credential for another customer, and one outside the template.
    let refused = ask("read_customer", json!({"id": 8}), "customers/7");
    assert_eq!(refused.reason.as_deref(), Some(GuardReason::MISMATCH));
    let refused = ask("read_customer", json!({"id": "../admin"}), "customers/7");
    assert!(!refused.allowed);
    assert!(GuardReason::ALL.contains(&refused.reason.as_deref().unwrap()));
}
