//! What a resource template gives for a call's arguments, against the shared
//! cases of `test-vectors/resource-template`, and the MCP `tools/call` that
//! becomes a call.
#![cfg(feature = "std")]

use serde_json::{json, Value};
use std::fs;

use vouch_core::authority_state::parse_json_no_duplicates;
use vouch_core::call_text::{fill_template, template_problem};
use vouch_core::guard::rules_json;

fn vector(name: &str) -> Value {
    let path = format!(
        "{}/../../test-vectors/resource-template/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&fs::read_to_string(path).expect("read the vector")).expect("a vector")
}

#[test]
fn a_template_gives_the_shared_text() {
    let all = vector("vector.json");
    let cases = all["cases"].as_array().unwrap();
    assert!(cases.len() >= 85);
    for case in cases {
        let template = case["template"].as_str().unwrap();
        assert_eq!(template_problem(template), None, "{}", case["name"]);
        let got = fill_template(template, case["arguments"].as_object().unwrap());
        assert_eq!(json!(got.ok()), case["text"], "{}", case["name"]);
    }
    for template in all["badTemplates"].as_array().unwrap() {
        let problem = template_problem(template.as_str().unwrap());
        let problem = problem.unwrap_or_else(|| panic!("{template} is accepted"));
        assert!(problem.contains("fields only") || problem.contains("between the fields"));
    }
}

#[test]
fn a_tool_call_becomes_the_shared_call() {
    let all = vector("tool-call.json");
    let cases = all["cases"].as_array().unwrap();
    assert!(cases.len() > 50);
    for case in cases {
        let languages = case.get("languages").and_then(Value::as_array);
        assert!(languages.is_none_or(|l| l.contains(&json!("rust"))));
        // The params go in as the text they came as.
        let request = format!(
            "{{\"fn\":\"toolCall\",\"params\":{},\"resource\":{},\"amount\":{},\"schemaDefaults\":{}}}",
            case["params"].as_str().unwrap(),
            case["resource"],
            case["amount"],
            case["schemaDefaults"],
        );
        let got = parse_json_no_duplicates(&request).and_then(|request| rules_json(&request));
        match case["expect"]["refused"] == true {
            true => assert!(got.is_err(), "{}", case["name"]),
            false => assert_eq!(got.unwrap(), case["expect"], "{}", case["name"]),
        }
    }
}

#[test]
fn a_star_in_a_value_is_refused() {
    for value in ["wor*", "**", "*", "a*b"] {
        let arguments = json!({ "year": 2026, "id": value });
        let got = fill_template("calendar/{year}/{id}", arguments.as_object().unwrap());
        assert!(got.unwrap_err().contains("holds '*'"));
    }
}

#[test]
fn a_whole_number_past_64_bits_does_not_reach_a_call() {
    // Two such numbers would share one text.
    for number in ["18446744073709551616", "-9223372036854775809"] {
        let text = format!(
            "{{\"fn\":\"toolCall\",\"params\":{{\"name\":\"t\",\"arguments\":{{\"n\":{number}}}}}}}"
        );
        assert!(parse_json_no_duplicates(&text).is_err());
    }
    let largest = "{\"fn\":\"toolCall\",\"params\":{\"name\":\"t\",\"arguments\":\
                   {\"n\":18446744073709551615}}}";
    assert!(rules_json(&parse_json_no_duplicates(largest).unwrap()).is_ok());
}
