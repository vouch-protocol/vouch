//! The policy and guard entry points never say yes by mistake.
//!
//! These hold for the finished core and for a build that does not have a rule
//! yet: a bad request, a policy that does not load, or a credential that does
//! not verify gives an error or a refusal, in both interfaces.

use std::ffi::{c_char, CStr, CString};
use std::ptr;

use serde_json::{json, Value};
use vouch_core_uniffi::c_api::{vouch_guard_rules, vouch_policy_rules, vouch_string_free};
use vouch_core_uniffi::{guard_rules, policy_rules};

type CRule = extern "C" fn(*const c_char, *mut *mut c_char) -> *mut c_char;
type Answer = Result<String, String>;

/// Call the C function and take over both strings, as a wrapper does.
fn call_c(rule: CRule, request: &str) -> Answer {
    let request = CString::new(request).unwrap();
    let mut err: *mut c_char = ptr::null_mut();
    let out = rule(request.as_ptr(), &mut err);
    let take = |p: *mut c_char| {
        let text = unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned();
        vouch_string_free(p);
        text
    };
    if out.is_null() {
        assert!(!err.is_null(), "no answer and no error");
        let text = take(err);
        assert!(!text.is_empty(), "an error with no words");
        return Err(text);
    }
    assert!(err.is_null(), "an answer and an error");
    Ok(take(out))
}

/// The answer from every interface, after checking that they agree.
fn ask(policy: bool, request: &str) -> Answer {
    let c = if policy {
        call_c(vouch_policy_rules, request)
    } else {
        call_c(vouch_guard_rules, request)
    };
    let uniffi = if policy {
        policy_rules(request.into())
    } else {
        guard_rules(request.into())
    }
    .map_err(|e| e.to_string());
    match (&c, &uniffi) {
        (Ok(a), Ok(b)) => assert_eq!(a, b, "two interfaces, two answers"),
        (Err(_), Err(_)) => {}
        _ => panic!("two interfaces, two answers: {c:?} and {uniffi:?}"),
    }
    c
}

/// Whether an answer holds a yes that a wrapper could act on. `ifFirst` in a
/// `mark` answer counts too: a store that says "first use" turns it into one.
fn says_yes(value: &Value) -> bool {
    match value {
        Value::Object(members) => members.iter().any(|(name, v)| {
            (matches!(name.as_str(), "allow" | "allowed") && v != &Value::Bool(false))
                || says_yes(v)
        }),
        Value::Array(items) => items.iter().any(says_yes),
        _ => false,
    }
}

fn assert_no_yes(policy: bool, request: &str) {
    if let Ok(text) = ask(policy, request) {
        let answer: Value = serde_json::from_str(&text).expect("the answer is JSON");
        assert!(!says_yes(&answer), "{request} got {text}");
    }
}

/// A policy anyone may use, so nothing but the credential stands in the way.
fn open_policy() -> String {
    // The credential in [`signed`] carries the Ed25519 proof alone, so the
    // policy opts out of the post-quantum proof.
    json!({
        "version": 1,
        "target": "files",
        "trust": {"allowAnyIssuer": true},
        "credential": {"requirePostQuantum": false},
        "rules": [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}],
    })
    .to_string()
}

fn step(credential: Value) -> Value {
    json!({
        "fn": "step",
        "policy": open_policy(),
        "credential": credential,
        "call": {"action": "read", "resource": "a/b", "target": "files", "consume": true},
        "now": "2026-12-24T10:00:00Z",
        "revokedList": null,
        "can": [],
        "answers": {},
    })
}

/// A real credential for the call in [`step`].
fn signed() -> Value {
    let seed = [7u8; 32];
    let key = vouch_core::keys::Ed25519KeyPair::from_seed(&seed);
    let request = json!({
        "issuer": key.did_key(),
        "ed25519Seed": base64_of(&seed),
        "intent": {"action": "read", "target": "files", "resource": "a/b"},
        "now": "2026-12-24T09:59:50Z",
        "validSeconds": 300,
    });
    vouch_core::issuance::issue_json(&request).unwrap()
}

fn base64_of(bytes: &[u8]) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine};
    STANDARD.encode(bytes)
}

#[test]
fn a_request_that_cannot_be_read_is_an_error() {
    let deep = format!("{}{}", "[".repeat(200_000), "]".repeat(200_000));
    let deep_member = format!("{{\"fn\":\"step\",\"answers\":{deep}}}");
    let requests = [
        "",
        " ",
        "null",
        "true",
        "1",
        "\"step\"",
        "[]",
        "{}",
        "{",
        "{\"fn\":null}",
        "{\"fn\":true}",
        "{\"fn\":[\"check\"]}",
        "{\"fn\":\"\"}",
        "{\"fn\":\"STEP\"}",
        "{\"fn\":\"step \"}",
        "{\"fn\":\"no such rule\"}",
        "{\"fn\":\"check\",\"fn\":\"load\"}",
        "{\"fn\":\"step\",\"\\u0066n\":\"reasons\"}",
        "{\"fn\":\"step\",\"now\":NaN}",
        "{\"allow\":true}",
        "{\"allowed\":true,\"next\":\"done\"}",
        deep.as_str(),
        deep_member.as_str(),
    ];
    for request in requests {
        for policy in [true, false] {
            let answer = ask(policy, request);
            let shown: String = request.chars().take(60).collect();
            assert!(answer.is_err(), "{shown} got {answer:?}");
        }
    }
}

#[test]
fn a_null_or_broken_argument_is_an_error() {
    for rule in [vouch_policy_rules as CRule, vouch_guard_rules] {
        let mut err: *mut c_char = ptr::null_mut();
        assert!(rule(ptr::null(), &mut err).is_null());
        assert!(!err.is_null());
        vouch_string_free(err);
        let bad = CString::new(vec![0x7b, 0xff, 0x7d]).unwrap();
        let mut err: *mut c_char = ptr::null_mut();
        assert!(rule(bad.as_ptr(), &mut err).is_null());
        assert!(!err.is_null());
        vouch_string_free(err);
        // A caller that does not ask for the error still gets no answer.
        assert!(rule(ptr::null(), ptr::null_mut()).is_null());
    }
}

/// A policy that does not load allows nothing and starts no guard.
#[test]
fn a_policy_that_does_not_load_allows_nothing() {
    let policies = [
        json!(null),
        json!(true),
        json!({}),
        json!(""),
        json!("{"),
        json!("null"),
        json!("[]"),
        json!("{\"version\":2}"),
        json!("{\"version\":1,\"version\":1}"),
        json!("\u{feff}{\"version\":1}"),
        json!("{\"version\":1,\"no such section\":{}}"),
        json!("{\"version\":1,\"rules\":[{\"did\":\"*\",\"allow\":true}]}"),
    ];
    for policy in policies {
        let check = json!({
            "fn": "check", "policy": policy, "did": "did:web:a.example", "action": "read",
            "target": "files", "resource": "a/b", "chain": [],
        });
        assert_no_yes(true, &check.to_string());
        let mut round = step(signed());
        round["policy"] = policy.clone();
        assert_no_yes(false, &round.to_string());

        let start = json!({"fn": "start", "policy": policy, "revokedList": null});
        if let Ok(text) = ask(false, &start.to_string()) {
            let answer: Value = serde_json::from_str(&text).unwrap();
            let errors = answer["errors"].as_array().expect("a list of errors");
            assert!(!errors.is_empty(), "a guard started with {policy}");
        }
    }
}

/// A missing, misspelled or mistyped member never makes a yes.
#[test]
fn a_changed_step_request_never_says_yes() {
    let whole = step(json!("not a credential"));
    let names: Vec<String> = whole.as_object().unwrap().keys().cloned().collect();
    let odd = [
        json!(null),
        json!(true),
        json!(0),
        json!(""),
        json!("allowed"),
        json!([]),
        json!({}),
        json!({"allowed": true}),
        json!({"next": "done", "decision": {"allowed": true}}),
    ];
    for name in &names {
        let mut less = whole.clone();
        less.as_object_mut().unwrap().remove(name);
        assert_no_yes(false, &less.to_string());
        for value in &odd {
            let mut changed = whole.clone();
            changed[name.as_str()] = value.clone();
            assert_no_yes(false, &changed.to_string());
        }
    }
    let mut more = whole.clone();
    more["allowed"] = json!(true);
    assert_no_yes(false, &more.to_string());
}

/// The same with a credential that verifies: a request that is wrong in any
/// other place still gets no yes.
#[test]
fn a_real_credential_does_not_excuse_a_wrong_request() {
    let whole = step(json!(signed().to_string()));
    match ask(false, &whole.to_string()) {
        Ok(text) => assert!(
            says_yes(&serde_json::from_str(&text).unwrap()),
            "the whole request must be a yes, or this test proves nothing: {text}"
        ),
        Err(why) => assert!(why.contains("not in this build"), "{why}"),
    }
    let odd = [
        json!(true),
        json!(0),
        json!(""),
        json!("allowed"),
        json!([]),
        json!({}),
        json!({"allowed": true}),
    ];
    for name in ["fn", "policy", "credential", "call", "now", "revokedList"] {
        for value in &odd {
            let mut changed = whole.clone();
            changed[name] = value.clone();
            assert_no_yes(false, &changed.to_string());
        }
        // "no list" is null. The others may not be null.
        if name != "revokedList" {
            let mut changed = whole.clone();
            changed[name] = Value::Null;
            assert_no_yes(false, &changed.to_string());
            changed.as_object_mut().unwrap().remove(name);
            assert_no_yes(false, &changed.to_string());
        }
    }
    let mut more = whole.clone();
    more["no such member"] = json!(true);
    assert_no_yes(false, &more.to_string());
}

/// No credential, a changed one, or one for another call never makes a yes.
#[test]
fn a_credential_that_does_not_verify_never_says_yes() {
    let good = signed();
    let mut changed = good.clone();
    changed["credentialSubject"]["intent"]["resource"] = json!("a/c");
    let mut no_proof = good.clone();
    no_proof.as_object_mut().unwrap().remove("proof");
    let mut other_issuer = good.clone();
    other_issuer["issuer"] = json!("did:web:a.example");
    let texts = [
        Value::Null,
        json!(""),
        json!("null"),
        json!("{}"),
        json!("{\"allowed\":true}"),
        json!(changed.to_string()),
        json!(no_proof.to_string()),
        json!(other_issuer.to_string()),
        // Two texts in one: the reader must not take the first and stop.
        json!(format!("{good}{good}")),
    ];
    for text in texts {
        assert_no_yes(false, &step(text).to_string());
    }
    // The real one, for a call it was not signed for, and long after it ended.
    let text = json!(good.to_string());
    let mut other_call = step(text.clone());
    other_call["call"]["resource"] = json!("a/c");
    assert_no_yes(false, &other_call.to_string());
    let mut late = step(text);
    late["now"] = json!("2027-12-24T10:00:00Z");
    assert_no_yes(false, &late.to_string());
}

/// Nothing is allowed by a policy that has no rules, or by one that is not a
/// policy at all.
#[test]
fn a_policy_without_rules_allows_nothing() {
    for rules in [None, Some(json!([]))] {
        let mut policy = json!({"version": 1, "target": "files"});
        if let Some(rules) = rules {
            policy["rules"] = rules;
        }
        let check = json!({
            "fn": "check", "policy": policy.to_string(), "did": "did:web:a.example",
            "action": "read", "target": "files", "resource": "a/b", "chain": null,
        });
        assert_no_yes(true, &check.to_string());
    }
}
