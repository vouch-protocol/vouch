//! The rules of a policy against the shared vectors (Rust side).
//!
//! `test-vectors/policy-rules/` and `tests/policy_files/error_vectors.json`
//! are the cross-language contract: Python, TypeScript and Go read the same
//! files. `VOUCH_RULES_REPO` names another folder that holds both, to check
//! this build against the vectors of another branch.
#![cfg(feature = "std")]

use serde_json::{json, Value};
use std::path::PathBuf;

use vouch_core::policy::{load, rules_json};
use vouch_core::rules::{
    load_blocks, normalize_pattern, normalize_resource, RuleDecision, RuleSet, ALLOWED, ANY,
    REASON_INVALID_RESOURCE, REASON_MALFORMED_RULES, REASON_NO_MATCHING_RULE,
    REASON_RESOURCE_OUTSIDE_SCOPE, REASON_UNKNOWN_DID, STRICT_FORM,
};

/// What stands for half of a UTF-16 pair in a vector. Text in Rust never holds
/// one: a request that does is refused before the rules are asked.
const HALF: char = '\u{ffff}';

/// A vector's JSON with each `\ud800` that has no other half as [`HALF`].
fn without_halves(text: &str) -> String {
    let (mut out, mut rest) = (String::new(), text);
    while let Some(at) = rest.find("\\ud") {
        let (before, escape) = rest.split_at(at);
        let is_low = |text: &str| text.starts_with("\\ud") && "cdef".contains(&text[3..4]);
        let paired = !is_low(escape) && is_low(&escape[6..]);
        out.push_str(before);
        out.push_str(if paired { &escape[..12] } else { "\\uffff" });
        rest = &escape[if paired { 12 } else { 6 }..];
    }
    out + rest
}

/// A shared vector. A file that is not there fails the test: the vectors are
/// the contract, so a missing one must never pass as checked.
fn shared(path: &str) -> Value {
    let here = concat!(env!("CARGO_MANIFEST_DIR"), "/../..").to_string();
    let repo = std::env::var("VOUCH_RULES_REPO").unwrap_or(here);
    let file = PathBuf::from(repo).join(path);
    let text =
        std::fs::read_to_string(&file).unwrap_or_else(|_| panic!("{} is needed", file.display()));
    serde_json::from_str(&without_halves(&text)).expect("a shared vector is JSON")
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} in {value}"))
}

/// A rules file of its own, as the vectors write it. `None` when it does not
/// load, which refuses every call.
fn rules_file(document: &Value) -> Option<RuleSet> {
    let denies = document.get("deny_default").unwrap_or(&json!(true)) == &json!(true);
    if document["version"] != json!(2) || !denies {
        return None;
    }
    let none = json!([]);
    let blocks = match &document["rules"] {
        Value::Null => &none,
        blocks => blocks,
    };
    load_blocks(blocks, None).ok()
}

fn check(rules: &Option<RuleSet>, did: &str, case: &Value) -> RuleDecision {
    let Some(rules) = rules else {
        return RuleDecision::refused(REASON_MALFORMED_RULES);
    };
    let chain: Vec<String> = case.get("chain").map_or_else(Vec::new, |chain| {
        serde_json::from_value(chain.clone()).expect("a chain is a list of DIDs")
    });
    let (action, target) = (text(case, "action"), text(case, "target"));
    rules.check(did, action, target, text(case, "resource"), Some(&chain))
}

/// For a grant over the case's resource: the id of the entry whose `except`
/// reaches anywhere under it.
fn under_fence(rules: &RuleSet, did: &str, case: &Value) -> Option<String> {
    let chain: Vec<String> = case.get("chain").map_or_else(Vec::new, |chain| {
        serde_json::from_value(chain.clone()).expect("a chain is a list of DIDs")
    });
    let (action, target) = (text(case, "action"), text(case, "target"));
    let resource = text(case, "resource");
    rules
        .fence_hit(did, action, target, resource, Some(&chain), true)
        .map(|(id, _)| id)
}

#[test]
fn every_case_gets_its_answer() {
    let vectors = shared("test-vectors/policy-rules/cases.json");
    let file = format!(
        "test-vectors/policy-rules/{}",
        text(&vectors, "default_rules")
    );
    let default = rules_file(&shared(&file));
    assert!(default.is_some());
    let cases = vectors["cases"].as_array().unwrap();
    let mut wrong = Vec::new();
    for case in cases {
        if text(case, "resource").contains(HALF) {
            assert_eq!(case["expect"]["allow"], json!(false), "{}", case["name"]);
            println!("not text in Rust, so never asked: {}", case["name"]);
            continue;
        }
        let own = case.get("rules").map(rules_file);
        let did = case.get("did").unwrap_or(&vectors["did"]).as_str().unwrap();
        let got = check(own.as_ref().unwrap_or(&default), did, case);
        let want = &case["expect"];
        let same_id = want
            .get("rule_id")
            .is_none_or(|id| *id == json!(got.rule_id));
        if want["allow"] != json!(got.allow) || want["reason"] != json!(got.reason) || !same_id {
            wrong.push(format!("{}: want {want}, got {got:?}", case["name"]));
        }
        if let Some(not_plain) = want.get("not_plain").and_then(Value::as_bool) {
            let words = not_plain.then(|| text(&vectors, "strict_form").to_string());
            if got.plain_problem != words {
                wrong.push(format!(
                    "{}: want not_plain {not_plain}, got {:?}",
                    case["name"], got.plain_problem
                ));
            }
        }
        if let Some(under) = want.get("under_fence") {
            let rules = own.as_ref().unwrap_or(&default).as_ref();
            let hit = rules.and_then(|rules| under_fence(rules, did, case));
            if *under != json!(hit) {
                wrong.push(format!(
                    "{}: want under_fence {under}, got {hit:?}",
                    case["name"]
                ));
            }
        }
    }
    println!("{} cases", cases.len());
    assert!(cases.len() > 90);
    assert!(
        wrong.is_empty(),
        "{} wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[test]
fn the_strict_form_words_are_the_shared_ones() {
    let vectors = shared("test-vectors/policy-rules/cases.json");
    assert_eq!(STRICT_FORM, text(&vectors, "strict_form"));
}

#[test]
fn each_web_address_has_its_one_form() {
    let vectors = shared("test-vectors/policy-rules/one-form.json");
    let cases = vectors["cases"].as_array().unwrap();
    assert!(cases.len() > 200);
    for case in cases {
        let value = text(case, "value");
        assert_eq!(
            json!(normalize_resource(value)),
            case["resource"],
            "call {value:?}"
        );
        assert_eq!(
            json!(normalize_pattern(value).ok()),
            case["pattern"],
            "rule {value:?}"
        );
    }
    println!("{} cases", cases.len());
}

/// The lines the policy loader gives for the `rules` section.
#[test]
fn every_loader_error_has_its_pointer_and_words() {
    let vectors = shared("tests/policy_files/error_vectors.json");
    // A list made before the loader said why a pattern does not load.
    let says_why = vectors.to_string().contains("resource pattern, because");
    let mut read = 0;
    for case in vectors["cases"].as_array().unwrap() {
        let Some(blocks) = case["document"].get("rules") else {
            continue;
        };
        // A target that is written but not usable is an error of its own.
        let target = case["document"].get("target").map(|_| "written");
        let got: Vec<String> = match load_blocks(blocks, target) {
            Ok(_) => Vec::new(),
            Err(found) => {
                let line = |(at, said): (String, String)| {
                    let why = said.find(", because").filter(|_| !says_why);
                    format!(
                        "vouch-policy.json: {at}: {}",
                        &said[..why.unwrap_or(said.len())]
                    )
                };
                found.into_iter().map(line).collect()
            }
        };
        let all = case["errors"].as_array().unwrap().iter();
        let mine = all.filter_map(Value::as_str);
        let want: Vec<&str> = mine
            .filter(|l| l.starts_with("vouch-policy.json: /rules"))
            .collect();
        assert_eq!(got, want, "{}", case["name"]);
        read += 1;
    }
    println!("{read} documents with rules");
    assert!(read > 30);
}

const CALLER: &str = "did:web:agent.example.com";

fn one_rule(resource: &str) -> RuleSet {
    let entry = json!({"action": "read", "target": "files", "resource": resource});
    load_blocks(&json!([{"did": CALLER, "allow": [entry]}]), None).expect("the rule loads")
}

fn read(rules: &RuleSet, resource: &str) -> RuleDecision {
    rules.check(CALLER, "read", "files", resource, Some(&[]))
}

#[test]
fn nothing_is_allowed_without_a_rule_for_it() {
    let rules = RuleSet::default();
    assert!(rules.is_empty() && !rules.written());
    assert_eq!(read(&rules, "reports/a").reason, REASON_UNKNOWN_DID);
    let rules = load_blocks(&json!([]), None).unwrap();
    assert!(rules.is_empty() && rules.written());
    assert_eq!(read(&rules, "reports/a").reason, REASON_UNKNOWN_DID);

    let rules = one_rule("reports/**");
    assert_eq!(read(&rules, "reports/a").reason, ALLOWED);
    let chain = Some(&[][..]);
    let reason = |did: &str, action: &str, target: &str| {
        rules.check(did, action, target, "reports/a", chain).reason
    };
    assert_eq!(reason(ANY, "read", "files"), REASON_UNKNOWN_DID);
    assert_eq!(
        reason("did:web:agent.example.co", "read", "files"),
        REASON_UNKNOWN_DID
    );
    assert_eq!(reason(CALLER, "Read", "files"), REASON_NO_MATCHING_RULE);
    assert_eq!(reason(CALLER, "read", ""), REASON_NO_MATCHING_RULE);
    assert_eq!(reason(CALLER, "*", "files"), REASON_NO_MATCHING_RULE);
}

/// Every way of writing "one folder up" that some server reads is refused.
#[test]
fn no_spelling_climbs_out_of_the_folder() {
    let rules = one_rule("reports/**");
    for climb in [
        "..",
        "%2e%2e",
        "%2E.",
        "..;",
        ".. ",
        " ..",
        "..%20",
        "..%00",
        "..%2500",
        "%252e%252e",
        "\u{ff0e}\u{ff0e}",
        "\u{2025}",
        "..\u{200b}",
    ] {
        for slash in ["/", "%2f", "\\", "%5C", "\u{ff0f}", "\u{2044}", "\u{a5}"] {
            let resource = format!("reports/{climb}{slash}salaries");
            let got = read(&rules, &resource);
            assert!(!got.allow, "{resource:?} was allowed");
        }
    }
    let rules = one_rule("https://api.example/reports/**");
    for tail in [
        "../salaries",
        "%2e%2e/salaries",
        "..;/salaries",
        "a//../salaries",
        "a%2f..%2f..%2fsalaries",
        "a\\..\\..\\salaries",
        "a?x=../../salaries",
        "a#..",
    ] {
        let resource = format!("https://api.example/reports/{tail}");
        assert_eq!(
            read(&rules, &resource).reason,
            REASON_INVALID_RESOURCE,
            "{resource}"
        );
    }
}

/// No other host, and no other spelling of a host, passes for the one named.
#[test]
fn a_rule_for_one_host_covers_no_other() {
    let rules = one_rule("GET https://api.example/**");
    assert!(read(&rules, "GET https://API.example:443/x").allow);
    for other in [
        "GET https://api.example.evil/x",
        "GET https://evil/api.example/x",
        "GET https://api.example@evil/x",
        "GET https://evil@api.example/x",
        "GET https://evil?https://api.example/x",
        "GET https://evil#@api.example/x",
        "GET https://api.example\u{ff0f}.evil/x",
        "GET https://api.example\\.evil/x",
        "GET https://api.example./x",
        "GET https://api.example:8443/x",
        "GET http://api.example/x",
        "GET https:/api.example/x",
        "GET  https://api.example/x",
        " GET https://api.example/x",
        "POST https://api.example/x",
        "https://api.example/x",
        "* https://api.example/x",
    ] {
        assert!(!read(&rules, other).allow, "{other:?} was allowed");
    }
    // Text that is not in the one form is not read as a name.
    let anything = one_rule("**");
    for odd in [
        "https:/api.example/x",
        "https:\\\\api.example",
        "/https://api.example",
    ] {
        assert_eq!(
            read(&anything, odd).reason,
            REASON_INVALID_RESOURCE,
            "{odd:?}"
        );
    }
}

/// A query key a rule names comes as often as in the rule, in its one form,
/// also after a `;`.
#[test]
fn a_second_key_is_not_covered() {
    let rules = one_rule("GET https://api.example/items?user=alice&**");
    assert!(read(&rules, "GET https://api.example/items?user=alice&page=2").allow);
    for more in ["user=bob", "%75ser=bob", "a=1;user=bob"] {
        let resource = format!("GET https://api.example/items?user=alice&{more}");
        assert!(!read(&rules, &resource).allow, "{resource} was allowed");
    }
}

/// A shared policy: `boss` may read reports but not the private ones, and its
/// helper may read all of them.
fn fenced() -> RuleSet {
    load_blocks(
        &json!([
            {"did": "did:web:boss.example", "allow": [
                {"id": "boss", "action": "read", "target": "files", "resource": "reports/**",
                 "except": ["reports/private/**", "reports/*/keys"]}]},
            {"did": CALLER, "allow": [
                {"id": "helper", "action": "read", "target": "files", "resource": "reports/**"},
                {"action": "read", "target": "files", "resource": "https://api.example/**"}]},
        ]),
        None,
    )
    .unwrap()
}

#[test]
fn an_except_holds_for_everyone_in_the_chain() {
    let rules = fenced();
    let boss = ["did:web:boss.example".to_string()];
    let ask = |resource: &str, chain: Option<&[String]>| {
        rules.check(CALLER, "read", "files", resource, chain)
    };
    let secret = "reports/private/pay.txt";
    assert!(ask(secret, Some(&[])).allow);
    // In the chain, and when the chain is not known, the fence holds.
    for chain in [Some(&boss[..]), None] {
        let got = ask(secret, chain);
        assert_eq!(
            (got.allow, got.reason),
            (false, REASON_RESOURCE_OUTSIDE_SCOPE)
        );
        assert_eq!((got.fence.as_deref(), got.rule_id), (Some("boss"), None));
        assert!(ask("reports/open.txt", chain).allow);
        for spelled in [
            "reports/PRIVATE/pay.txt",
            "reports/private",
            "reports/private/",
            "reports/./private/x",
            "reports/x/../private/x",
            "reports/private:notes",
            "reports/x/keys/deeper/down",
            "reports/open.txt.",
            "reports/open%2Etxt",
            "reports/open.txt::$DATA",
            "reports/PRIVAT~1/pay.txt",
            "reports/privat\u{e9}",
            "reports/priv*/pay.txt",
            "reports/{private,open}/pay.txt",
        ] {
            assert!(!ask(spelled, chain).allow, "{spelled:?} was allowed");
        }
    }
    // A DID in the chain adds no permission.
    let got = rules.check(
        "did:web:other.example",
        "read",
        "files",
        "reports/a",
        Some(&boss),
    );
    assert_eq!(got.reason, REASON_UNKNOWN_DID);
}

/// An except for an address holds for each way to reach the same place.
#[test]
fn an_except_for_an_address_holds_for_every_way_there() {
    let entry = json!({"action": "read", "target": "files", "resource": "**",
                       "except": ["https://h.example/private", "etc/passwd", "ssh://h.example/x"]});
    let rules = load_blocks(&json!([{"did": CALLER, "allow": [entry]}]), None).unwrap();
    for there in [
        "GET https://h.example/private",
        "GET https://H.example:8443/Private/x?a=1",
        "POST http://h.example/private/",
        "wss://h.example/private",
        "h.example/private/x",
        "GET h.example:443/private",
        "etc/passwd",
        "/etc/passwd/",
        "file://any.example/etc/passwd",
        "ssh://git@h.example/x/y",
        "git@h.example:x",
    ] {
        let got = read(&rules, there);
        assert!(!got.allow && got.fence.is_some(), "{there:?}: {got:?}");
    }
    assert!(read(&rules, "GET https://h.example/open").allow);
    assert!(read(&rules, "GET https://other.example/private").allow);
    assert!(read(&rules, "etc/hosts").allow);
}

/// The rules with their defaults filled in are rules too, and say the same.
#[test]
fn rules_written_back_out_load_again() {
    let rules = fenced();
    let written = rules.to_json();
    assert_eq!(written[1]["allow"][1]["id"], json!(format!("{CALLER}#1")));
    let again = load_blocks(&written, None).unwrap();
    assert_eq!(again.to_json(), written);
    let boss = ["did:web:boss.example".to_string()];
    let secret = "reports/private/pay.txt";
    assert!(
        !again
            .check(CALLER, "read", "files", secret, Some(&boss))
            .allow
    );
    assert!(again.names(CALLER) && !again.names(ANY));
}

/// A value of the wrong kind is an error, never a rule with less in it.
#[test]
fn a_value_of_the_wrong_kind_never_loads() {
    let good = json!({"id": "a", "action": "read", "target": "files", "resource": "a/**",
                      "tier": "critical", "except": ["a/b"]});
    assert!(load_blocks(&json!([{"did": "*", "allow": [good]}]), None).is_ok());
    let wrong = [
        json!(null),
        json!(1),
        json!(true),
        json!({}),
        json!([]),
        json!(["a", 1]),
        json!(""),
    ];
    for key in ["id", "action", "target", "resource", "tier", "except"] {
        for value in &wrong {
            if key == "id" && value == "" {
                continue; // An empty id takes the default one.
            }
            let mut entry = good.clone();
            entry[key] = value.clone();
            let found = load_blocks(&json!([{"did": "*", "allow": [entry]}]), Some("files"));
            assert!(found.is_err(), "{key} = {value} loaded");
        }
    }
    for value in &wrong {
        assert!(load_blocks(&json!([{"did": value, "allow": []}]), None).is_err());
        if *value != json!([]) {
            assert!(load_blocks(&json!([{"did": "*", "allow": value}]), None).is_err());
            assert!(load_blocks(value, None).is_err());
        }
    }
    let more = json!([{"did": "*", "allow": [], "deny": []}]);
    assert!(load_blocks(&more, None).is_err());
    let no_target = json!([{"did": "*", "allow": [{"action": "a", "resource": "b"}]}]);
    assert!(load_blocks(&no_target, None).is_err());
    assert!(load_blocks(&no_target, Some("")).is_err());
    assert!(load_blocks(&no_target, Some("files")).is_ok());
}

/// Rules written in code become the document a policy file holds, and go
/// through the loader of the file.
#[test]
fn an_entry_written_in_code_is_checked_as_a_file_is() {
    assert!(load(r#"{"version": 1}"#, "a file").is_ok());
    let allow = |document: &Value, did: Value, entry: Value| {
        rules_json(&json!({"fn": "allow", "document": document, "did": did, "entry": entry}))
            .expect("an answer")
    };
    let read = json!({"action": "read", "resource": "reports/**", "except": ["reports/a/**"]});
    let start = json!({"version": 1, "target": "files", "trust": {"issuers": [CALLER]}});
    let one = allow(&start, json!("*"), read.clone())["document"].clone();
    assert_eq!(one["rules"], json!([{"did": "*", "allow": [read]}]));
    // The same DID joins the last block. Another one starts a block.
    let write = json!({"action": "write", "resource": "reports/*", "tier": "critical"});
    let two = allow(&one, json!("*"), write.clone())["document"].clone();
    assert_eq!(two["rules"], json!([{"did": "*", "allow": [read, write]}]));
    let three = allow(&two, json!(CALLER), read.clone())["document"].clone();
    assert_eq!(three["rules"][1], json!({"did": CALLER, "allow": [read]}));
    assert_eq!(three["rules"].as_array().unwrap().len(), 2);

    let policy = load(&three.to_string(), "a file").expect("the document is a policy");
    let ask = |resource: &str| {
        policy
            .rules
            .check(CALLER, "read", "files", resource, Some(&[]))
    };
    assert!(ask("reports/b").allow && !ask("reports/a/b").allow);

    // A mistake gives the file's words and no document.
    for (did, entry, line) in [
        (
            json!("*"),
            json!({"action": "read"}),
            "/rules/0/allow/1/resource: must be a non-empty string",
        ),
        (
            json!("me"),
            read.clone(),
            "/rules/1/did: must be a DID or \"*\"",
        ),
        (
            json!(null),
            read.clone(),
            "/rules/1/did: must be a DID or \"*\"",
        ),
        (
            json!("*"),
            json!({"action": "read", "resource": "a", "tier": null}),
            "/rules/0/allow/1/tier: must be one of routine, sensitive, critical",
        ),
        (
            json!("*"),
            json!({"action": "read", "resource": "a", "wat": 1}),
            "/rules/0/allow/1: unknown key \"wat\"",
        ),
        (
            json!("*"),
            json!("read"),
            "/rules/0/allow/1: must be an object",
        ),
    ] {
        let got = allow(&one, did, entry);
        assert_eq!(got, json!({"errors": [format!("<rules>: {line}")]}));
    }
    let not_a_policy = allow(
        &json!({"version": 1, "rules": {}}),
        json!("*"),
        read.clone(),
    );
    assert_eq!(
        not_a_policy,
        json!({"errors": ["<rules>: /rules: must be a list"]})
    );
    assert!(allow(&json!([]), json!("*"), read.clone())
        .get("document")
        .is_none());
    // A request that leaves a part out, or holds another, is an error.
    for request in [
        json!({"fn": "allow", "document": one, "entry": read}),
        json!({"fn": "allow", "document": one, "did": "*"}),
        json!({"fn": "allow", "did": "*", "entry": read}),
        json!({"fn": "allow", "document": one, "did": "*", "entry": read, "extra": 1}),
    ] {
        assert!(rules_json(&request).is_err(), "{request}");
    }
}

/// Long texts are refused or answered at once.
#[test]
fn long_texts_take_no_time() {
    let started = std::time::Instant::now();
    let many = format!("{}b", "*a".repeat(2000));
    let rules = one_rule(&many);
    assert!(!read(&rules, &"a".repeat(16_000)).allow);
    let deep = format!("{}x", "**/a/".repeat(30));
    let rules = one_rule(&deep);
    assert!(!read(&rules, &"a/".repeat(8000)).allow);
    let rules = one_rule("GET https://h/x?a=1&**");
    let keys = format!("GET https://h/x?a=1{}", "&b[c].d=1".repeat(1700));
    assert!(read(&rules, &keys).allow);
    assert!(!read(&rules, &format!("{keys}&a=2")).allow);
    assert!(!read(&one_rule("**"), &"a".repeat(16_385)).allow);
    assert!(!read(&one_rule("**"), &"aa:/\\".repeat(3200)).allow);
    assert!(started.elapsed().as_secs() < 20);
}
