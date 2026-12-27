//! did:webvh create (Rust side of test-vectors/did-webvh/vector.json
//! "create"): the same key, domain, path and time give the same DID and the
//! same log bytes as the Python reference. A log changed after it was made is
//! refused.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::fs;

use vouch_core::did_webvh::{create_log, create_log_json, verify_log, CreatePath, VerifyOptions};
use vouch_core::time::parse_protocol_time_ns;

fn vector() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/did-webvh/vector.json"
    );
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn seed(n: u64) -> [u8; 32] {
    let mut s = [0u8; 32];
    s[24..].copy_from_slice(&n.to_be_bytes());
    s
}

#[test]
fn create_matches_every_shared_case() {
    let v = vector();
    let cases = v["create"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let answer = create_log_json(&json!({
            "seed": STANDARD.encode(seed(case["seed"].as_u64().unwrap())),
            "domain": case["domain"],
            "path": case["path"],
            "now": case["now"],
        }))
        .unwrap();
        assert_eq!(answer["did"], case["expected"]["did"], "{name}");
        assert_eq!(answer["url"], case["expected"]["url"], "{name}");
        assert_eq!(answer["log"], case["expected"]["log"], "{name}");
    }
}

#[test]
fn a_path_as_text_is_the_same_as_a_list() {
    let now = parse_protocol_time_ns("2026-01-01T00:00:00Z").unwrap();
    let list = vec!["dids".to_string(), "issuer".to_string()];
    let a = create_log(
        &seed(100),
        "example.com:8443",
        CreatePath::Segments(&list),
        now,
    )
    .unwrap();
    let b = create_log(
        &seed(100),
        "example.com:8443",
        CreatePath::Text("/dids/issuer/"),
        now,
    )
    .unwrap();
    assert_eq!(a, b);
}

#[test]
fn a_changed_log_is_refused() {
    let now = parse_protocol_time_ns("2026-01-01T00:00:00Z").unwrap();
    let made = create_log(&seed(7), "example.com", CreatePath::None, now).unwrap();
    let text = String::from_utf8(made.log.clone()).unwrap();
    let options = VerifyOptions::new();
    assert!(verify_log(&made.did, &made.log, now, &options).is_ok());

    // A bad entry hash: the versionId no longer matches the entry.
    let mut entry: Value = serde_json::from_str(text.trim_end()).unwrap();
    let vid = entry["versionId"].as_str().unwrap().to_string();
    let last = vid.chars().last().unwrap();
    let swapped = if last == 'a' { 'b' } else { 'a' };
    entry["versionId"] = json!(format!("{}{}", &vid[..vid.len() - 1], swapped));
    let bad_hash = format!("{entry}\n");
    assert!(verify_log(&made.did, bad_hash.as_bytes(), now, &options).is_err());

    // A broken chain: a second entry that does not chain to the first.
    let mut second: Value = serde_json::from_str(text.trim_end()).unwrap();
    second["versionId"] = json!("2-QmUni12HE8NGkk9eSmijWiRnJKQqRh7A3mCQQanpKCa6hq");
    second["versionTime"] = json!("2026-01-01T00:00:01Z");
    let broken = format!("{}{second}\n", text);
    let later = parse_protocol_time_ns("2026-01-01T00:00:02Z").unwrap();
    assert!(verify_log(&made.did, broken.as_bytes(), later, &options).is_err());

    // A changed signature.
    let mut tampered: Value = serde_json::from_str(text.trim_end()).unwrap();
    tampered["state"]["id"] = json!(made.did.replace("example.com", "evil.com"));
    let tampered = format!("{tampered}\n");
    assert!(verify_log(&made.did, tampered.as_bytes(), now, &options).is_err());

    // The log of another key under the same DID.
    let other = create_log(&seed(8), "example.com", CreatePath::None, now).unwrap();
    assert!(verify_log(&made.did, &other.log, now, &options).is_err());
}

#[test]
fn bad_domains_and_requests_are_refused() {
    let now = "2026-01-01T00:00:00Z";
    let ask = |domain: Value, path: Value| {
        create_log_json(&json!({
            "seed": STANDARD.encode(seed(1)), "domain": domain, "path": path, "now": now,
        }))
    };
    for domain in [
        "localhost",
        "127.0.0.1",
        "example",
        "exa/mple.com",
        "a.com:1:2",
        "例え.jp",
    ] {
        let answer = ask(json!(domain), Value::Null).unwrap();
        assert!(answer["error"]["code"].is_string(), "{domain}: {answer}");
    }
    assert!(ask(json!("example.com"), json!(["..", "x"])).unwrap()["error"].is_object());
    assert!(ask(json!("example.com"), json!("a//b")).unwrap()["error"].is_object());
    assert!(ask(json!(5), Value::Null).is_err());
    assert!(ask(json!("example.com"), json!([1])).is_err());
    assert!(
        create_log_json(&json!({"seed": "AAAA", "domain": "example.com", "now": now})).is_err()
    );
    assert!(create_log_json(
        &json!({"seed": STANDARD.encode(seed(1)), "domain": "example.com", "now": now, "x": 1})
    )
    .is_err());
}
