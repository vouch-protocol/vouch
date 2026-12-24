//! Every rule entry of the newer areas, through both interfaces.
//!
//! An entry takes one JSON request with the rule's name in "fn". These hold
//! for the finished rules and for a build that does not have a rule yet: a
//! request that cannot be read is an error, and a request that names a rule
//! and gives it nothing to work on never gets a yes.

use std::ffi::{c_char, CStr, CString};
use std::ptr;

use serde_json::{json, Value};
use vouch_core_uniffi::{self as uniffi_side, c_api as c, CoreError};

type CRule = extern "C" fn(*const c_char, *mut *mut c_char) -> *mut c_char;
type UniffiRule = fn(String) -> Result<String, CoreError>;

/// Every entry, by name.
const ENTRIES: &[(&str, CRule, UniffiRule)] = &[
    (
        "accountability",
        c::vouch_accountability_rules,
        uniffi_side::accountability_rules,
    ),
    ("trail file", c::vouch_trail_file, uniffi_side::trail_file),
    ("limits", c::vouch_limits_rules, uniffi_side::limits_rules),
    (
        "identity",
        c::vouch_identity_rules,
        uniffi_side::identity_rules,
    ),
];

fn take(text: *mut c_char) -> String {
    let copy = unsafe { CStr::from_ptr(text) }.to_str().unwrap().to_owned();
    c::vouch_string_free(text);
    copy
}

fn call_c(rule: CRule, request: &str) -> Result<String, String> {
    let request = CString::new(request).unwrap();
    let mut err: *mut c_char = ptr::null_mut();
    let out = rule(request.as_ptr(), &mut err);
    if out.is_null() {
        assert!(!err.is_null(), "no answer and no error");
        let text = take(err);
        assert!(!text.is_empty(), "an error with no words");
        return Err(text);
    }
    assert!(err.is_null(), "an answer and an error");
    Ok(take(out))
}

/// One request, through both interfaces.
fn ask(entry: &(&str, CRule, UniffiRule), request: &str) -> Result<String, String> {
    let (name, c_rule, uniffi_rule) = entry;
    let ours = call_c(*c_rule, request);
    let theirs = uniffi_rule(request.into()).map_err(|e| e.to_string());
    assert_eq!(
        ours.is_ok(),
        theirs.is_ok(),
        "{name}: two interfaces, two answers to {request}: {ours:?} and {theirs:?}"
    );
    ours
}

/// Whether an answer holds a yes that a wrapper could act on.
fn says_yes(value: &Value) -> bool {
    const YES: &[&str] = &["ok", "valid", "allow", "allowed", "accepted", "verified"];
    match value {
        Value::Object(members) => members
            .iter()
            .any(|(name, v)| (YES.contains(&name.as_str()) && v == &json!(true)) || says_yes(v)),
        Value::Array(items) => items.iter().any(says_yes),
        _ => false,
    }
}

fn assert_no_yes(entry: &(&str, CRule, UniffiRule), request: &str) {
    if let Ok(text) = ask(entry, request) {
        let answer: Value = serde_json::from_str(&text).expect("the answer is JSON");
        assert!(!says_yes(&answer), "{}: {request} got {text}", entry.0);
    }
}

/// The names an entry takes, as its own error lists them.
fn names(entry: &(&str, CRule, UniffiRule)) -> Vec<String> {
    let refusal = ask(entry, r#"{"fn":"no such rule"}"#).unwrap_err();
    let (_, list) = refusal.split_once("must be one of: ").expect("a list");
    let names: Vec<String> = list.split(", ").map(String::from).collect();
    assert!(!names.is_empty() && names.iter().all(|n| !n.is_empty()));
    names
}

#[test]
fn a_request_that_cannot_be_read_is_an_error() {
    let deep = format!("{}{}", "[".repeat(200_000), "]".repeat(200_000));
    let deep_member = format!("{{\"fn\":\"x\",\"a\":{deep}}}");
    for entry in ENTRIES {
        let named = names(entry).remove(0);
        let twice = format!("{{\"fn\":\"no such rule\",\"fn\":\"{named}\"}}");
        let not_a_number = format!("{{\"fn\":\"{named}\",\"now\":NaN}}");
        for request in [
            "",
            " ",
            "null",
            "true",
            "1",
            "\"open\"",
            "[]",
            "{}",
            "{",
            "{\"fn\":null}",
            "{\"fn\":true}",
            "{\"fn\":[\"open\"]}",
            "{\"fn\":\"\"}",
            "{\"ok\":true}",
            twice.as_str(),
            not_a_number.as_str(),
            deep.as_str(),
            deep_member.as_str(),
        ] {
            let answer = ask(entry, request);
            let shown: String = request.chars().take(60).collect();
            assert!(answer.is_err(), "{}: {shown} got {answer:?}", entry.0);
        }
        let mut err: *mut c_char = ptr::null_mut();
        assert!((entry.1)(ptr::null(), &mut err).is_null());
        assert!(!take(err).is_empty());
        assert!((entry.1)(ptr::null(), ptr::null_mut()).is_null());
    }
}

#[test]
fn a_rule_with_nothing_to_work_on_never_says_yes() {
    for entry in ENTRIES {
        for name in names(entry) {
            assert_no_yes(entry, &json!({ "fn": name }).to_string());
            for odd in [json!(null), json!(true), json!(1), json!([]), json!({})] {
                let request = json!({
                    "fn": name, "ok": odd, "valid": odd, "allowed": odd, "now": odd,
                    "publicKey": odd, "credential": odd, "text": odd, "state": odd,
                });
                assert_no_yes(entry, &request.to_string());
            }
        }
    }
}

/// The rules that came to `vouch_reasoning_rules` later.
#[test]
fn a_reasoning_rule_with_nothing_to_work_on_never_says_yes() {
    let entry: (&str, CRule, UniffiRule) = (
        "reasoning",
        c::vouch_reasoning_rules,
        uniffi_side::reasoning_rules,
    );
    for name in [
        "verifyJustification",
        "commitIntent",
        "verifyIntent",
        "vetoIntent",
        "execute",
        "checkExecution",
        "buildCapability",
        "verifyCapability",
        "evaluateCaveat",
        "chainCaveats",
    ] {
        let refusal = ask(&entry, &json!({ "fn": name }).to_string());
        if let Err(text) = &refusal {
            assert!(
                !text.contains("unknown reasoning function"),
                "{name}: {text}"
            );
        }
        assert_no_yes(&entry, &json!({ "fn": name }).to_string());
    }
    let unknown = ask(&entry, r#"{"fn":"no such rule"}"#).unwrap_err();
    assert!(unknown.contains("unknown reasoning function"), "{unknown}");
}

/// A request that is refused leaves nothing on disk.
#[test]
fn a_refused_trail_request_makes_no_file() {
    let folder = std::env::temp_dir().join(format!("vouch-trail-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let path = folder.join("trail.jsonl");
    let entry = ENTRIES.iter().find(|e| e.0 == "trail file").unwrap();
    for request in [
        json!({"fn": "append", "path": path, "entry": {"action": "charge"}}),
        json!({"fn": "append", "file": null, "entry": {"action": "charge"}}),
        json!({"fn": "open", "path": path, "no such member": true}),
        json!({"fn": "open", "path": path, "signedHead": "{}"}),
    ] {
        assert!(ask(entry, &request.to_string()).is_err(), "{request}");
        assert!(!path.exists(), "{request} made a file");
    }
    std::fs::remove_dir_all(&folder).unwrap();
}
