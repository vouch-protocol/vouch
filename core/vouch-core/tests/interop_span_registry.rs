//! A domain's list of revoked DIDs, and what may go on a trace.
//!
//! First the shared vectors, made by the Python reference
//! (`test-vectors/did-registry` and `test-vectors/telemetry-span`). Then
//! attacks: lists that are not well formed, and calls that try to get their
//! own text onto a span.
#![cfg(feature = "std")]

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Map, Value};

use vouch_core::decision::decide_json;
use vouch_core::did_registry::{registry_address_json, registry_read_json, MAX_BYTES};
use vouch_core::live_pass::verify_live_pass_json;
use vouch_core::span::{fixed_reason, span_json};

const AGENT: &str = "did:web:example.com:agent1";
const STRANGER: &str = "did:web:stranger.example:evil";
const NOW: &str = "2026-12-01T10:00:00Z";
const NOW_SECONDS: i64 = 1_796_119_200;

// -- the shared vectors -------------------------------------------------------

fn vector(folder: &str) -> Value {
    let root = env!("CARGO_MANIFEST_DIR");
    let path = format!("{root}/../../test-vectors/{folder}/vector.json");
    let text = std::fs::read_to_string(&path).expect(&path);
    serde_json::from_str(&text).expect("a vector")
}

fn cases<'a>(vector: &'a Value, name: &str) -> &'a [Value] {
    let cases = vector[name].as_array().expect(name);
    assert!(!cases.is_empty());
    cases
}

/// What a wrapper does: ask for the address, fetch, and ask what the list
/// says. An error is no answer.
#[test]
fn the_registry_vector() {
    let v = vector("did-registry");
    assert_eq!(v["maxBytes"], json!(MAX_BYTES));
    for case in cases(&v, "addresses") {
        let (answer, url) = match address(case["did"].clone()) {
            None => ("refuse", Value::Null),
            Some(Value::Null) => ("none", Value::Null),
            Some(url) => ("ask", url),
        };
        assert_eq!(
            (&json!(answer), &url),
            (&case["answer"], &case["url"]),
            "{case}"
        );
    }
    for case in cases(&v, "lists") {
        let name = &case["name"];
        let url = address(case["did"].clone()).expect("a url or null");
        if url.is_null() {
            assert_eq!(case["revoked"], json!(false), "{name}");
            continue;
        }
        let (status, body) = match case["fetched"].as_str().unwrap() {
            "ok" => (200, list_of(&case["list"])),
            "notFound" => (404, json!(null)),
            "failed" => (0, json!(null)),
            other => panic!("{other}"),
        };
        let answer = registry_read_json(&json!({
            "fn": "registryRead", "did": case["did"], "status": status, "body": body,
            "now": case["now"],
        }));
        let revoked = answer.map_or(Value::Null, |mut a| a["revoked"].take());
        assert_eq!(revoked, case["revoked"], "{name}");
    }
}

fn list_of(given: &Value) -> Value {
    let Some(text) = given["text"].as_str() else {
        return given.clone();
    };
    let missing = (given["padTo"].as_u64().unwrap_or(0) as usize).saturating_sub(text.len());
    json!(format!("{text}{}", " ".repeat(missing)))
}

#[test]
fn the_words_of_the_span_vector() {
    let v = vector("telemetry-span");
    for case in cases(&v, "reasons") {
        let decision = json!({"valid": false, "reason": case["reason"]});
        let shown = span(json!({"fn": "span", "kind": "verify", "decision": decision}));
        assert_eq!(
            shown["attributes"]["vouch.refusal.reason"], case["shown"],
            "{case}"
        );
    }
    for case in cases(&v, "details") {
        let decision = refused("credential did not verify", case["detail"].clone(), AGENT);
        let shown = guard(decision, json!({"action": "read"}), json!(null));
        assert_eq!(
            shown["attributes"]["vouch.refusal.detail"], case["shown"],
            "{case}"
        );
    }
    for case in cases(&v, "texts") {
        let passport = json!({"issuer": AGENT, "credentialId": case["text"]});
        let decision = json!({"allowed": true, "passport": passport});
        let shown = guard(decision, json!({"action": case["text"]}), json!(null));
        assert_eq!(
            shown["attributes"]["vouch.intent.action"], case["action"],
            "{case}"
        );
        // The same rule with another stand-in.
        let other = match case["other"].as_str() {
            Some("<session>") => json!("<credential>"),
            _ => case["other"].clone(),
        };
        assert_eq!(shown["attributes"]["vouch.credential.id"], other, "{case}");
    }
    for case in cases(&v, "suites") {
        let decision = json!({"valid": true, "passport": passport()});
        let shown = span(json!({
            "fn": "span", "kind": "verify", "decision": decision, "credential": case["credential"],
        }));
        assert_eq!(shown["attributes"]["vouch.proof"], case["shown"], "{case}");
    }
    for case in cases(&v, "partners") {
        let taken = span_json(&json!({
            "fn": "span", "kind": "guard", "decision": {"allowed": false},
            "recordRefusedIssuers": case["dids"],
        }));
        assert_eq!(json!(taken.is_ok()), case["taken"], "{case}");
    }
}

/// The credentials and the live passes are really checked here, by the core.
#[test]
fn the_spans_of_the_span_vector() {
    let v = vector("telemetry-span");
    for case in cases(&v, "spans") {
        let mut request = json!({"fn": "span", "kind": case["kind"]});
        let members: &[&str] = match case["kind"].as_str().unwrap() {
            "guard" => &["decision", "call", "transport", "recordRefusedIssuers"],
            "sign" | "delegate" => &["did", "intent", "credential"],
            "verify" => &["credential"],
            _ => &["livePass"],
        };
        for name in members {
            request[*name] = case[*name].clone();
        }
        if case["kind"] == json!("verify") {
            let asked = ["credential", "trustedRoot", "now", "requirePostQuantum"];
            let asked = asked.map(|name| (name.to_string(), case[name].clone()));
            let decision = decide_json(&Value::Object(asked.into_iter().collect())).unwrap();
            assert_eq!(decision["valid"], case["valid"], "{case}");
            assert_eq!(decision["reason"], case["reason"]);
            request["decision"] = decision;
        } else if case["kind"] == json!("live_pass.verify") {
            let decision = verify_live_pass_json(&json!({
                "livePass": case["livePass"], "vitals": case["vitalsKey"], "now": case["now"],
                // The vectors hold live passes with one signature.
                "requirePostQuantum": false,
            }))
            .unwrap();
            assert_eq!(decision["ok"], case["valid"], "{case}");
            request["decision"] = decision;
        }
        assert_eq!(span(request), case["span"], "{}", case["name"]);
    }
}

// -- the registry -------------------------------------------------------------

fn address(did: Value) -> Option<Value> {
    registry_address_json(&json!({"fn": "registryAddress", "did": did}))
        .ok()
        .map(|answer| {
            assert_eq!(answer["maxBytes"], json!(MAX_BYTES));
            answer["url"].clone()
        })
}

#[test]
fn a_did_names_the_domain_that_publishes_its_list() {
    let scid = "QmUy89VrfryQ254CeHZzQfmcKqByPoKNGqYykP3SeXuegQ";
    for (did, host) in [
        ("did:web:example.com".to_string(), Some("example.com")),
        (AGENT.to_string(), Some("example.com")),
        (
            "did:web:Example.com%3A8443:a:b".into(),
            Some("Example.com:8443"),
        ),
        (
            "did:web:example.com%3a8443".into(),
            Some("example.com:8443"),
        ),
        (
            format!("did:webvh:{scid}:example.com:a"),
            Some("example.com"),
        ),
        (
            format!("did:webvh:{scid}:example.com%3A8443"),
            Some("example.com:8443"),
        ),
        (
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".into(),
            None,
        ),
        ("did:example:123".into(), None),
        ("DID:web:example.com".into(), None),
        ("agent1".into(), None),
    ] {
        let url = host.map(|h| format!("https://{h}/.well-known/did-revocations.json"));
        assert_eq!(address(json!(did)), Some(json!(url)), "{did}");
    }
}

/// An answer of "no list" would let the call through, so an address that
/// cannot be read is an error.
#[test]
fn a_domain_that_is_not_well_formed_is_an_error() {
    for did in [
        "did:web:",
        "did:web:127.0.0.1",
        "did:web:0x7f000001",
        "did:web:example.com.",
        "did:web:example.com%2F..%2Fevil",
        "did:web:user@example.com",
        "did:web:example.com%3A0",
        "did:web:example.com%3A99999",
        "did:web:example.com:..",
        "did:web:example.com/evil",
        "did:web:example.com?x",
        "did:web:exa mple.com",
        "did:web:b\u{fc}cher.example",
        "did:webvh:{SCID}:example.com",
        "did:webvh:example.com",
    ] {
        assert_eq!(address(json!(did)), None, "{did:?}");
        let read = json!({"fn": "registryRead", "did": did, "status": 404, "now": NOW});
        assert!(registry_read_json(&read).is_err(), "{did:?}");
    }
    for did in [json!(null), json!(7), json!([AGENT]), json!({"id": AGENT})] {
        assert_eq!(address(did), None);
    }
    assert!(registry_address_json(&json!({"fn": "registryAddress"})).is_err());
    assert!(registry_address_json(&json!({"fn": "x", "did": AGENT, "url": "y"})).is_err());
}

fn read(body: Value) -> Result<Value, String> {
    read_at(body, NOW)
}

fn read_at(body: Value, now: &str) -> Result<Value, String> {
    registry_read_json(&json!({
        "fn": "registryRead", "did": AGENT, "status": 200, "body": body, "now": now,
    }))
    .map_err(|e| e.to_string())
}

fn entry(did: &str) -> Value {
    json!({"did": did, "revoked_at": NOW_SECONDS, "reason": "key lost"})
}

fn list(entries: Value) -> Value {
    json!(json!({"revocations": entries, "updated_at": NOW_SECONDS}).to_string())
}

fn revoked(answer: Result<Value, String>) -> Value {
    answer.expect("an answer")["revoked"].clone()
}

#[test]
fn a_list_says_who_is_revoked() {
    let full = json!({
        "did": AGENT, "revoked_at": 5, "reason": "key lost",
        "revoked_by": "did:web:example.com", "effective_from": 7,
    });
    assert_eq!(
        read(list(json!([entry("did:web:example.com"), full]))),
        Ok(json!({"revoked": true, "record": full}))
    );
    assert_eq!(
        read(list(json!([entry(AGENT)]))).unwrap()["record"],
        json!({
            "did": AGENT, "revoked_at": NOW_SECONDS, "reason": "key lost",
            "revoked_by": null, "effective_from": null,
        })
    );
    let nobody = Ok(json!({"revoked": false, "record": null}));
    assert_eq!(read(list(json!([]))), nobody);
    // Only the same text counts, as in Python.
    for other in [
        "did:web:example.com",
        "did:web:example.com:agent",
        "did:web:example.com:agent12",
        "did:web:example.com:agent1#key-1",
        "did:web:EXAMPLE.com:agent1",
    ] {
        assert_eq!(read(list(json!([entry(other)]))), nobody, "{other}");
    }
    // A member nobody knows is not a problem.
    let mut more = entry(AGENT);
    more["ticket"] = json!({"id": [1.5, true, null]});
    assert_eq!(revoked(read(list(json!([more])))), json!(true));
}

#[test]
fn an_entry_counts_from_its_own_second() {
    let mut later = entry(AGENT);
    later["effective_from"] = json!(NOW_SECONDS);
    let body = list(json!([later]));
    for (now, want) in [
        ("2026-12-01T09:59:59Z", false),
        ("2026-12-01T09:59:59.999999999Z", false),
        ("2026-12-01T10:00:00Z", true),
        ("2026-12-01T11:00:00+01:00", true),
        ("2026-12-01T10:59:59+01:00", false),
        ("2030-01-01T00:00:00Z", true),
    ] {
        let answer = read_at(body.clone(), now).unwrap();
        assert_eq!(answer["revoked"], json!(want), "{now}");
        assert_eq!(answer["record"]["effective_from"], json!(NOW_SECONDS));
    }
    // One entry that counts is enough, wherever it is.
    let both = list(json!([later, entry(AGENT)]));
    assert_eq!(revoked(read_at(both, "2000-01-01T00:00:00Z")), json!(true));
    // The largest numbers do not wrap round.
    for (from, want) in [
        (json!(u64::MAX), false),
        (json!(i64::MIN), true),
        (json!(0), true),
    ] {
        let mut odd = entry(AGENT);
        odd["effective_from"] = from.clone();
        assert_eq!(revoked(read(list(json!([odd])))), json!(want), "{from}");
    }
    for now in ["", "yesterday", "2026-12-01", "2026-12-01T10:00:00"] {
        assert!(read_at(list(json!([])), now).is_err(), "{now}");
    }
}

/// A list with a member named twice has two readings, so it has none.
#[test]
fn a_list_with_a_repeated_member_is_refused() {
    let good = format!(r#"{{"did":"{AGENT}","revoked_at":1,"reason":"r"}}"#);
    let twice = |a: &str, b: &str| {
        format!(r#"{{"revocations":[{{{a},"revoked_at":1,"reason":"r",{b}}}]}}"#)
    };
    let did = |d: &str| format!(r#""did":"{d}""#);
    for body in [
        format!(r#"{{"revocations":[{good}],"revocations":[]}}"#),
        format!(r#"{{"revocations":[],"revocations":[{good}]}}"#),
        twice(&did(AGENT), &did(STRANGER)),
        twice(&did(AGENT), &did(AGENT)),
        twice(&did(AGENT), &format!(r#""\u0064id":"{STRANGER}""#)),
        twice(
            &did(AGENT),
            r#""effective_from":1,"effective_from":99999999999"#,
        ),
        twice(&did(AGENT), r#""note":{"a":1,"a":2}"#),
        // In somebody else's entry too.
        twice(&did(STRANGER), r#""revoked_at":2"#),
        format!(r#"{{"revocations":[{good}],"x":[[{{"a":1,"b":2,"a":1}}]]}}"#),
    ] {
        let why = read(json!(body)).expect_err(&body);
        assert!(why.contains("names a member twice"), "{why}");
    }
    assert_eq!(
        revoked(read(json!(format!(r#"{{"revocations":[{good}]}}"#)))),
        json!(true)
    );
}

/// One bad entry spoils the list, whoever it is about. The refusal repeats
/// nothing of what the domain sent.
#[test]
fn a_list_that_is_not_well_formed_is_refused() {
    let with = |name: &str, value: Value| {
        let mut bad = entry("did:web:example.com:MARKER");
        bad[name] = value;
        list(json!([entry(AGENT), bad]))
    };
    let without = |name: &str| {
        let mut bad = entry("did:web:example.com:MARKER");
        bad.as_object_mut().unwrap().remove(name);
        list(json!([entry(AGENT), bad]))
    };
    let mut bodies = vec![
        without("did"),
        without("revoked_at"),
        without("reason"),
        with("did", json!("")),
        with("did", json!(null)),
        with("did", json!(["MARKER"])),
        with("reason", json!(null)),
        with("reason", json!(7)),
        with("revoked_by", json!(false)),
        with("revoked_by", json!({"did": "MARKER"})),
        list(json!([entry(AGENT), "MARKER"])),
        list(json!([entry(AGENT), null])),
        list(json!([[entry(AGENT)]])),
        list(json!({"0": entry(AGENT)})),
        list(json!(null)),
    ];
    for number in [
        json!(1.0),
        json!(1.5),
        json!(true),
        json!("1"),
        json!([1]),
        json!(1e300),
    ] {
        bodies.push(with("revoked_at", number.clone()));
        bodies.push(with("effective_from", number));
    }
    let good = list(json!([entry(AGENT)]));
    let good = good.as_str().unwrap();
    for text in [
        "",
        " ",
        "null",
        "[]",
        "{}",
        "MARKER",
        "\"MARKER\"",
        r#"{"Revocations":[]}"#,
        r#"{"revocations":[],}"#,
        r#"{"revocations":[NaN]}"#,
        r#"{"revocations":[],"x":NaN}"#,
        r#"{"revocations":[],"x":1e999}"#,
        r#"{"revocations":[],"x":123456789012345678901234567890}"#,
        r#"{"revocations":[],"MARKER":"\ud800"}"#,
        "{\"revocations\":[],\"x\":\"MARKER\u{1}\"}",
        &good[..good.len() - 1],
        &format!("{good}{good}"),
        &format!("\u{feff}{good}"),
        &format!("<html>MARKER{good}"),
    ] {
        bodies.push(json!(text));
    }
    for body in bodies {
        let why = read(body.clone()).expect_err(&body.to_string());
        assert!(why.contains("the revocation list is malformed"), "{why}");
        assert!(!why.contains("MARKER") && !why.contains(AGENT), "{why}");
    }
}

#[test]
fn the_body_is_read_as_it_was_received() {
    let good = list(json!([entry(AGENT)]));
    let bytes = |b: &[u8]| json!({ "b64": STANDARD.encode(b) });
    assert_eq!(
        revoked(read(bytes(good.as_str().unwrap().as_bytes()))),
        json!(true)
    );

    // A byte that is not UTF-8. A lenient reader would change the DID.
    let mut broken = good
        .as_str()
        .unwrap()
        .replace("agent1", "agent1X")
        .into_bytes();
    let at = broken.windows(7).position(|w| w == b"agent1X").unwrap();
    broken[at + 6] = 0xff;
    assert!(read(bytes(&broken)).is_err());

    // 1 MiB is read, one byte more is not.
    let mut large = good.as_str().unwrap().to_string();
    large.push_str(&" ".repeat(MAX_BYTES - large.len()));
    assert_eq!(revoked(read(json!(large))), json!(true));
    large.push(' ');
    assert!(read(json!(large))
        .unwrap_err()
        .contains("larger than 1 MiB"));
    assert!(read(bytes(large.as_bytes())).is_err());

    // 64 levels are read, one more is not. The brackets in a text do not count.
    let nested = |levels: usize| {
        let (open, close) = ("[".repeat(levels - 1), "]".repeat(levels - 1));
        json!(format!(
            r#"{{"revocations":[],"x":{open}{close},"y":"[[[["}}"#
        ))
    };
    assert_eq!(revoked(read(nested(64))), json!(false));
    assert!(read(nested(65)).unwrap_err().contains("nested too deeply"));
    assert!(read(nested(200_000)).is_err());

    for body in [
        json!(null),
        json!(7),
        json!([]),
        json!({}),
        json!({"b64": 7}),
        json!({"b64": "not base64!"}),
        json!({"b64": "e30=", "text": "{}"}),
        json!({"revocations": []}),
    ] {
        assert!(read(body.clone()).is_err(), "{body}");
    }
}

#[test]
fn only_404_means_that_there_is_no_list() {
    let ask = |status: Value, body: Value| {
        registry_read_json(&json!({
            "fn": "registryRead", "did": AGENT, "status": status, "body": body, "now": NOW,
        }))
    };
    let none = json!({"revoked": false, "record": null});
    for page in [
        json!(null),
        json!("<html>not found</html>"),
        list(json!([entry(AGENT)])),
    ] {
        assert_eq!(ask(json!(404), page).unwrap(), none);
    }
    let empty = list(json!([]));
    for status in [
        json!(null),
        json!(0),
        json!(-200),
        json!(201),
        json!(204),
        json!(206),
        json!(301),
        json!(304),
        json!(403),
        json!(410),
        json!(500),
        json!(503),
        json!("200"),
        json!("404"),
        json!(200.0),
        json!(404.0),
        json!(true),
        json!([404]),
    ] {
        assert!(ask(status.clone(), empty.clone()).is_err(), "{status}");
    }
    let base =
        json!({"fn": "registryRead", "did": AGENT, "status": 200, "body": empty, "now": NOW});
    assert!(registry_read_json(&base).is_ok());
    for name in ["did", "status", "body", "now"] {
        let mut request = base.clone();
        request.as_object_mut().unwrap().remove(name);
        assert!(registry_read_json(&request).is_err(), "without {name}");
    }
    let mut request = base.clone();
    request["revoked"] = json!(false);
    assert!(registry_read_json(&request).is_err());
    // A DID with no domain has no list, so no body can speak for it.
    let mut request = base;
    request["did"] = json!("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK");
    assert!(registry_read_json(&request).is_err());
}

// -- the spans ----------------------------------------------------------------

fn span(request: Value) -> Value {
    span_json(&request).expect("a span")
}

fn guard(decision: Value, call: Value, partners: Value) -> Value {
    span(json!({
        "fn": "span", "kind": "guard", "decision": decision, "call": call,
        "transport": "mcp", "recordRefusedIssuers": partners,
    }))
}

fn refused(reason: &str, detail: Value, issuer: &str) -> Value {
    json!({"allowed": false, "reason": reason, "detail": detail, "issuer": issuer})
}

fn passport() -> Value {
    json!({
        "sub": AGENT, "issuer": AGENT, "credentialId": "urn:uuid:1",
        "intent": {"action": "read", "target": "SECRET", "resource": "SECRET", "note": "SECRET"},
        "delegationChain": [{"issuer": STRANGER, "subject": "SECRET"}],
        "reputationScore": "SECRET", "parentGrantDigest": "SECRET",
    })
}

fn credential() -> Value {
    json!({
        "id": "urn:uuid:1", "issuer": AGENT,
        "credentialSubject": {"id": AGENT, "intent": {"action": "read", "resource": "SECRET"}},
        "proof": {"cryptosuite": "eddsa-jcs-2022", "proofValue": "SECRET", "nonce": "SECRET"},
    })
}

#[test]
fn a_guard_span_says_what_was_decided() {
    let call = json!({
        "action": "read", "resource": "SECRET", "tier": "high", "target": "SECRET",
        "logResource": "SECRET", "livePass": {"a": "SECRET"}, "amount": 5,
    });
    let allowed = json!({
        "allowed": true, "reason": null, "detail": null, "issuer": AGENT, "ruleId": "read-reports",
        "tier": "SECRET", "note": "SECRET", "log": "SECRET", "help": "SECRET",
        "passport": passport(),
    });
    assert_eq!(
        guard(allowed, call.clone(), json!(null)),
        json!({
            "name": "vouch.guard",
            "attributes": {
                "vouch.operation": "guard", "vouch.decision": "allow", "vouch.did": AGENT,
                "vouch.intent.action": "read", "vouch.credential.id": "urn:uuid:1",
                "vouch.guard.transport": "mcp", "vouch.guard.tier": "high",
                "vouch.guard.rule_id": "read-reports",
            },
            "events": [{"name": "vouch.decision", "attributes": {"vouch.decision": "allow"}}],
        })
    );
    let mut no = refused("credential not readable", json!("not valid JSON"), STRANGER);
    for (name, value) in [
        ("ruleId", json!("SECRET")),
        ("note", json!("SECRET")),
        ("log", json!("SECRET")),
        ("help", json!("SECRET")),
        ("code", json!("SECRET")),
        ("passport", passport()),
    ] {
        no[name] = value;
    }
    let said = json!({
        "vouch.decision": "refuse", "vouch.refusal.reason": "credential not readable",
        "vouch.refusal.detail": "not valid JSON",
    });
    assert_eq!(
        guard(no, call, json!([])),
        json!({
            "name": "vouch.guard",
            "attributes": {
                "vouch.operation": "guard", "vouch.intent.action": "<action>",
                "vouch.guard.transport": "mcp", "vouch.guard.tier": "high",
                "vouch.decision": "refuse", "vouch.refusal.reason": "credential not readable",
                "vouch.refusal.detail": "not valid JSON",
            },
            "events": [{"name": "vouch.decision", "attributes": said}],
        })
    );
}

#[test]
fn a_verify_span_names_the_signer_only_when_the_credential_is_good() {
    let good =
        json!({"valid": true, "reason": null, "passport": passport(), "issuerKey": "SECRET"});
    let want = json!({
        "name": "vouch.verify",
        "attributes": {
            "vouch.operation": "verify", "vouch.decision": "allow", "vouch.did": AGENT,
            "vouch.intent.action": "read", "vouch.credential.id": "urn:uuid:1",
            "vouch.proof": "eddsa-jcs-2022",
        },
        "events": [{"name": "vouch.decision", "attributes": {"vouch.decision": "allow"}}],
    });
    for given in [credential(), json!(credential().to_string())] {
        let request =
            json!({"fn": "span", "kind": "verify", "decision": good, "credential": given});
        assert_eq!(span(request), want);
    }
    // The credential of a refused call is never read, whatever it is.
    let bad = json!({"valid": false, "reason": "a proof is not an object", "passport": passport()});
    for given in [credential(), json!("{not json"), json!(7), json!(null)] {
        let request = json!({"fn": "span", "kind": "verify", "decision": bad, "credential": given});
        assert_eq!(
            span(request)["attributes"],
            json!({
                "vouch.operation": "verify", "vouch.decision": "refuse",
                "vouch.refusal.reason": "a proof is not an object",
            })
        );
    }
}

#[test]
fn a_proof_set_is_named_by_its_suites() {
    let with = |proof: Value| {
        let mut signed = credential();
        signed["proof"] = proof;
        let decision = json!({"valid": true, "passport": passport()});
        let request =
            json!({"fn": "span", "kind": "verify", "decision": decision, "credential": signed});
        span(request)["attributes"]["vouch.proof"].clone()
    };
    let suite = |s: &str| json!({ "cryptosuite": s });
    let (ed, ml, slh) = ("eddsa-jcs-2022", "mldsa44-jcs-2024", "slhdsa128-jcs-2024");
    assert_eq!(
        with(json!([suite(ed), suite(ml), suite(slh)])),
        json!("eddsa-jcs-2022+mldsa44-jcs-2024+slhdsa128-jcs-2024")
    );
    // A name that is not a suite is somebody's text.
    assert_eq!(
        with(json!([suite(STRANGER), suite(ed), suite("customers/7")])),
        json!(ed)
    );
    assert_eq!(with(json!(vec![suite(ed); 5000])), json!(ed));
    for none in [
        json!(null),
        json!([]),
        json!("SECRET"),
        json!([null, 7]),
        suite("SECRET"),
    ] {
        assert_eq!(with(none), Value::Null);
    }
}

#[test]
fn a_live_pass_span_names_the_session_of_a_good_live_pass() {
    let live_pass = json!({
        "issuer": STRANGER, "proof": {"proofValue": "SECRET"},
        "credentialSubject": {"id": AGENT, "sessionId": "urn:uuid:s", "trust": "SECRET"},
    });
    let ask = |decision: Value, live_pass: &Value| {
        span(
            json!({"fn": "span", "kind": "live_pass.verify", "decision": decision, "livePass": live_pass}),
        )
    };
    let good = ask(json!({"ok": true, "reason": "live_pass_ok"}), &live_pass);
    assert_eq!(good["name"], json!("vouch.live_pass.verify"));
    assert_eq!(
        good["attributes"],
        json!({
            "vouch.operation": "live_pass.verify", "vouch.decision": "allow", "vouch.did": AGENT,
            "vouch.heartbeat.session_id": "urn:uuid:s",
        })
    );
    let bad = ask(
        json!({"ok": false, "reason": "live_pass_unverified:no key for SECRET"}),
        &live_pass,
    );
    assert_eq!(
        bad["attributes"],
        json!({
            "vouch.operation": "live_pass.verify", "vouch.decision": "refuse",
            "vouch.refusal.reason": "live_pass_unverified",
        })
    );
    let odd =
        json!({"credentialSubject": {"id": "did:web:a\nSECRET", "sessionId": "s".repeat(161)}});
    let odd = ask(json!({"ok": true}), &odd);
    assert_eq!(odd["attributes"]["vouch.did"], json!("<did>"));
    assert_eq!(
        odd["attributes"]["vouch.heartbeat.session_id"],
        json!("<session>")
    );
}

#[test]
fn a_sign_span_with_a_delegatee_is_a_delegation() {
    let intent = json!({"action": "read", "target": "SECRET", "resource": "SECRET"});
    let mut grant = intent.clone();
    grant["delegatee"] = json!("did:web:helper.example");
    // The intent says which of the two it is.
    for kind in ["sign", "delegate"] {
        let ask = |intent: &Value, credential: Value| {
            span(json!({
                "fn": "span", "kind": kind, "did": AGENT, "intent": intent, "credential": credential,
            }))
        };
        let sign = ask(&intent, credential());
        assert_eq!(sign["name"], json!("vouch.sign"));
        assert_eq!(sign["events"], json!([]));
        assert_eq!(
            sign["attributes"],
            json!({
                "vouch.operation": "sign", "vouch.did": AGENT, "vouch.intent.action": "read",
                "vouch.credential.id": "urn:uuid:1", "vouch.proof": "eddsa-jcs-2022",
            })
        );
        let before = ask(&grant, json!(null));
        assert_eq!(before["name"], json!("vouch.delegate"));
        assert_eq!(
            before["attributes"],
            json!({
                "vouch.operation": "delegate", "vouch.did": AGENT, "vouch.intent.action": "read",
                "vouch.delegation.delegatee": "did:web:helper.example",
            })
        );
    }
    for did in [json!(null), json!(7)] {
        assert!(span_json(&json!({"fn": "span", "kind": "sign", "did": did})).is_err());
    }
}

#[test]
fn a_reason_is_shown_in_fixed_words() {
    for (reason, shown) in [
        (
            "this credential was already used",
            "this credential was already used",
        ),
        (
            "live_pass_unverified:no vitals service key supplied",
            "live_pass_unverified",
        ),
        (
            "schema_invalid:Traceback stuff did:web:evil",
            "schema_invalid",
        ),
        (
            "the chain's starting point is not trusted: run `vouch trust did:web:evil.example`",
            "the chain's starting point is not trusted: run `vouch trust <did>`",
        ),
        (
            "grant 1 names delegatee 'did:web:a.example', but grant 2 is issued by 'did:web:b'",
            "grant 1 names delegatee '<did>', but grant 2 is issued by '<did>'",
        ),
        (
            "the credential is malformed (validFrom)",
            "the credential is malformed",
        ),
        ("  spaces\u{1f}\u{3000}", "spaces"),
        ("\u{0}\u{1}binary", "refused"),
        ("caf\u{e9}", "refused"),
        ("two\nlines", "refused"),
        ("did:", "did"),
        ("", "refused"),
        (" (only this)", "refused"),
    ] {
        assert_eq!(fixed_reason(reason), shown, "{reason:?}");
    }
    assert_eq!(fixed_reason(&"x".repeat(160)), "x".repeat(160));
    assert_eq!(fixed_reason(&"x".repeat(161)), "refused");
    // The part of a DID after a quote goes too.
    for tail in ["'SECRET", "\"SECRET`", "(SECRET)", "`SECRET'", "''SECRET"] {
        let reason = format!("run `vouch trust did:web:evil.example:a{tail}`");
        assert!(!fixed_reason(&reason).contains("SECRET"), "{reason}");
    }
}

/// Everyone may see what an accepted agent did. A refused caller chose the
/// action, and may have written a DID or anything else there.
#[test]
fn an_action_is_a_name_or_a_stand_in() {
    let shown = |allowed: bool, action: &Value| {
        let decision = json!({"allowed": allowed, "passport": passport()});
        let call = json!({ "action": action });
        guard(decision, call, json!(null))["attributes"]["vouch.intent.action"].take()
    };
    let (longest, too_long) = ("a".repeat(160), "a".repeat(161));
    for name in [
        "read",
        "files.read v2",
        "plugin:tool",
        "candid:take",
        "did:x",
        " ",
        &longest,
    ] {
        assert_eq!(shown(true, &json!(name)), json!(name));
        assert_eq!(shown(false, &json!(name)), json!("<action>"));
    }
    for text in [
        "",
        "read\nALLOW  admin",
        "read\u{0}",
        "l\u{e9}s",
        "\u{202e}read",
        &too_long,
    ] {
        for allowed in [true, false] {
            assert_eq!(shown(allowed, &json!(text)), json!("<action>"), "{text:?}");
        }
    }
    for text in [
        STRANGER,
        "read did:web:stranger.example",
        "readdid:web:stranger.example",
        "DID:WEB:stranger.example",
        "did:did:web:stranger.example",
    ] {
        assert_eq!(shown(false, &json!(text)), json!("<action>"), "{text}");
        assert_eq!(shown(true, &json!(text)), json!(text));
        let intent = json!({ "action": text });
        let request = json!({"fn": "span", "kind": "sign", "did": AGENT, "intent": intent});
        assert_eq!(
            span(request)["attributes"]["vouch.intent.action"],
            json!(text)
        );
        let passport = json!({"issuer": AGENT, "intent": {"action": text}});
        let decision = json!({"valid": true, "passport": passport});
        let request = json!({"fn": "span", "kind": "verify", "decision": decision});
        assert_eq!(
            span(request)["attributes"]["vouch.intent.action"],
            json!(text)
        );
    }
    for allowed in [true, false] {
        assert_eq!(shown(allowed, &json!(null)), Value::Null);
        assert_eq!(shown(allowed, &json!({"a": "SECRET"})), json!("<action>"));
    }
}

/// Anyone can claim to be anyone, so a refused call names its issuer only when
/// the operator asked for that exact DID.
#[test]
fn a_stranger_does_not_get_a_did_onto_a_span() {
    let partner = "did:web:partner.example";
    let call = json!({"action": "read"});
    let shown = |claimed: &str, partners: Value| {
        let detail = json!(format!("{claimed}, with no grant from a trusted root"));
        let span = guard(
            refused("untrusted issuer", detail, claimed),
            call.clone(),
            partners,
        );
        assert_eq!(span["attributes"]["vouch.refusal.detail"], Value::Null);
        assert!(!span["events"].to_string().contains("did:"));
        span["attributes"]["vouch.refusal.issuer"].clone()
    };
    assert_eq!(shown(partner, json!([STRANGER, partner])), json!(partner));
    for claimed in [
        STRANGER,
        "did:web:partner.example:evil",
        "did:web:partner.exampl",
        "did:web:Partner.example",
        " did:web:partner.example",
        "did:web:partner.example\n",
        "",
    ] {
        assert_eq!(shown(claimed, json!([partner])), Value::Null, "{claimed:?}");
        assert_eq!(shown(claimed, json!([])), Value::Null);
        assert_eq!(shown(claimed, json!(null)), Value::Null);
    }
    // An accepted call names its issuer once, as who it is.
    let yes = json!({"allowed": true, "issuer": partner, "passport": passport()});
    let span = guard(yes, call.clone(), json!([partner]));
    assert_eq!(span["attributes"]["vouch.refusal.issuer"], Value::Null);
    assert_eq!(span["attributes"]["vouch.did"], json!(AGENT));

    // A list that cannot be used is an error, on a yes and on a no.
    for partners in [
        json!(partner),
        json!({}),
        json!([7]),
        json!([null]),
        json!(["partner.example"]),
        json!([partner, "did:web:a\nb"]),
        json!([format!("did:web:{}", "a".repeat(160))]),
    ] {
        for allowed in [true, false] {
            assert!(
                span_json(&json!({
                    "fn": "span", "kind": "guard", "decision": {"allowed": allowed}, "call": call,
                    "recordRefusedIssuers": partners,
                }))
                .is_err(),
                "{partners}"
            );
        }
    }
}

/// An agent under a grant picks its own DID, and it can be very long.
#[test]
fn a_label_that_is_not_plain_text_gets_a_stand_in() {
    let ask = |text: &str| {
        let decision = json!({
            "allowed": true, "ruleId": text, "passport": {"issuer": text, "credentialId": text},
        });
        let call = json!({"action": text, "tier": text});
        let request = json!({
            "fn": "span", "kind": "guard", "decision": decision, "call": call, "transport": text,
        });
        let mut attributes = span(request)["attributes"].take();
        attributes
            .as_object_mut()
            .unwrap()
            .remove("vouch.operation");
        attributes.as_object_mut().unwrap().remove("vouch.decision");
        attributes
    };
    for text in [
        "a\nb".to_string(),
        "caf\u{e9}".into(),
        format!("did:web:a.example:{}", "a".repeat(160)),
    ] {
        assert_eq!(
            ask(&text),
            json!({
                "vouch.intent.action": "<action>", "vouch.guard.transport": "<transport>",
                "vouch.guard.tier": "<tier>", "vouch.guard.rule_id": "<rule>",
                "vouch.did": "<did>", "vouch.credential.id": "<credential>",
            }),
            "{text:?}"
        );
    }
    // Nothing to show is left off.
    assert_eq!(
        ask(""),
        json!({"vouch.intent.action": "<action>", "vouch.credential.id": "<credential>"})
    );
}

/// The detail of a refusal can hold the resource, an argument's name or a
/// DID. So can a reason that no guard gives.
#[test]
fn words_that_are_not_the_guards_own_stay_off_the_span() {
    let attributes = |reason: &str, detail: Value| {
        let mut span = guard(refused(reason, detail, STRANGER), json!({}), json!(null));
        span["attributes"].take()
    };
    let template = "an argument does not fit the resource template";
    let mismatch = "credential does not match request";
    for detail in [
        format!("{template}: SECRET is not text"),
        template.to_string(),
    ] {
        assert_eq!(
            attributes(mismatch, json!(detail))["vouch.refusal.detail"],
            json!(template)
        );
    }
    for detail in [
        format!("{template}SECRET"),
        format!("{template}:SECRET"),
        "no issuer SECRET".into(),
        "No Issuer".into(),
        STRANGER.into(),
        "customers/7".into(),
    ] {
        let shown = attributes(mismatch, json!(detail));
        assert_eq!(shown["vouch.refusal.detail"], Value::Null, "{detail}");
        assert_eq!(shown["vouch.refusal.reason"], json!(mismatch));
    }
    for reason in [
        "customers/7 is outside scope",
        STRANGER,
        "no credential\nSECRET",
        "",
    ] {
        assert_eq!(
            attributes(reason, json!(null))["vouch.refusal.reason"],
            json!("refused")
        );
    }
}

/// A trace that says "allow" for a call that was not allowed is worse than
/// none.
#[test]
fn a_decision_is_true_or_false() {
    for (kind, name) in [
        ("guard", "allowed"),
        ("verify", "valid"),
        ("live_pass.verify", "ok"),
    ] {
        let ask =
            |decision: Value| span_json(&json!({"fn": "span", "kind": kind, "decision": decision}));
        assert!(ask(json!({ name: true })).is_ok());
        assert!(ask(json!({ name: false })).is_ok());
        for odd in [json!(null), json!(1), json!("true"), json!([]), json!({})] {
            assert!(ask(json!({ name: odd })).is_err(), "{kind} {odd}");
        }
        for odd in [
            json!(null),
            json!(true),
            json!({}),
            json!([true]),
            json!({"Allowed": true}),
        ] {
            assert!(ask(odd.clone()).is_err(), "{kind} {odd}");
        }
        let extra = json!({"fn": "span", "kind": kind, "decision": {name: true}, "resource": "r"});
        assert!(span_json(&extra).is_err());
    }
    for kind in [json!(null), json!("heartbeat"), json!("Guard"), json!(7)] {
        assert!(
            span_json(&json!({"fn": "span", "kind": kind, "decision": {"allowed": true}})).is_err()
        );
    }
    // A credential that cannot be read leaves only its proof off.
    for given in [
        json!("{not json"),
        json!(7),
        json!([]),
        json!("{\"id\":1,\"id\":2}"),
    ] {
        let decision = json!({"valid": true, "passport": passport()});
        let request =
            json!({"fn": "span", "kind": "verify", "decision": decision, "credential": given});
        let attributes = span(request)["attributes"].take();
        assert_eq!(attributes["vouch.proof"], Value::Null, "{given}");
        assert_eq!(attributes["vouch.did"], json!(AGENT));
    }
}

/// A small random number generator (xorshift), so that each run is the same.
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }

    fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
        from[self.below(from.len())]
    }
}

/// Put a secret, a resource, an argument and a stranger's DID in every place
/// that a caller can write to, and look for them on the span.
#[test]
fn nothing_a_caller_writes_leaks_onto_a_span() {
    const LEAKS: &[&str] = &[
        "SECRET",
        "stranger",
        "customers/7",
        "\n",
        "\u{1b}",
        "\u{2028}",
    ];
    const DOCS: &str = "/../../docs/observability/opentelemetry.md";
    let docs = std::fs::read_to_string([env!("CARGO_MANIFEST_DIR"), DOCS].concat()).unwrap();
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    let text = |random: &mut Random| {
        let glue = [
            "",
            " ",
            "\n",
            ":",
            "'",
            "`",
            " (",
            ")",
            "\u{2028}",
            "\u{1b}[31m",
            ", ",
            "/",
        ];
        let words = [
            "SECRET",
            STRANGER,
            "customers/7",
            "no issuer",
            "untrusted issuer",
            "did:",
            "code_1",
            "an argument does not fit the resource template: ",
            "did:web:stranger.example'x",
        ];
        (0..random.below(5) + 1).fold(String::new(), |mut out, _| {
            out.push_str(random.pick(&words));
            out.push_str(random.pick(&glue));
            // A word that is only a prefix must not count as one of ours.
            out.push_str(random.pick(&["", "SECRET"]));
            out
        })
    };
    let own = ["read", "no issuer", "code_1", "refused"];
    for round in 0..20_000 {
        let any = |random: &mut Random| match random.below(8) {
            0 => json!(null),
            1 => json!({"SECRET": text(random), "customers/7": STRANGER}),
            2 => json!([text(random)]),
            3 => json!(random.pick(&own)),
            _ => json!(text(random)),
        };
        // Refused calls: everything in them is a claim.
        let mut decision = Map::new();
        for name in [
            "reason", "detail", "issuer", "ruleId", "passport", "note", "log", "help", "tier",
        ] {
            decision.insert(name.into(), any(&mut random));
        }
        for name in ["allowed", "valid", "ok"] {
            decision.insert(name.into(), json!(false));
        }
        let mut call = Map::new();
        for name in [
            "resource",
            "target",
            "livePass",
            "logResource",
            "resourceError",
            "amount",
        ] {
            call.insert(name.into(), any(&mut random));
        }
        // An action is shown. So here it holds a DID or a line break.
        let action = format!(
            "{}{}",
            text(&mut random),
            random.pick(&[STRANGER, "\n", "\u{e9}"])
        );
        call.insert("action".into(), json!(action));
        let request = match round % 3 {
            0 => json!({"fn": "span", "kind": "guard", "decision": decision, "call": call,
                "transport": "http", "recordRefusedIssuers": ["did:web:partner.example"]}),
            1 => json!({"fn": "span", "kind": "verify", "decision": decision,
                "credential": any(&mut random)}),
            _ => json!({"fn": "span", "kind": "live_pass.verify", "decision": decision,
                "livePass": any(&mut random)}),
        };
        let span = span(request.clone());
        let attributes = span["attributes"].as_object().unwrap();
        for (name, value) in attributes
            .iter()
            .chain(span["events"][0]["attributes"].as_object().unwrap())
        {
            assert!(docs.contains(&format!("| `{name}` |")), "{name}");
            let value = value.as_str().unwrap();
            assert!(
                (1..=160).contains(&value.len())
                    && value.bytes().all(|b| (0x20..0x7f).contains(&b))
            );
            // The words of a verifier's reason are its own. Only a DID and what
            // comes with it can be somebody else's.
            let leaks: &[&str] = if round % 3 == 0 { LEAKS } else { &LEAKS[1..2] };
            for leak in leaks {
                assert!(!value.contains(leak), "{name}: {value:?} from {request}");
            }
        }
    }
}
