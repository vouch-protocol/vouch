//! Sealed envelopes and signed route records, through the transport entry.
//!
//! Each test attacks one rule: a changed part, a record signed by the wrong
//! key, an old record played again, a record that lives too long, a reader
//! that is handed something that is not a record. The pinned values were made
//! by the Python reference (`vouch.profiles.transport`).

#![cfg(feature = "std")]

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use vouch_core::keys::Ed25519KeyPair;
use vouch_core::transport_rules::{rules_json, rules_json_text};

const NOW: &str = "2026-12-24T11:00:00Z";
/// NOW in microseconds since 1970.
const NOW_US: u64 = 1_798_110_000_000_000;
/// The number in PY_RECORD.
const PY_SEQ: u64 = 1_766_574_000_000_000;
const SEED: [u8; 32] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];
const OTHER_SEED: [u8; 32] = [7; 32];
/// The did:key of SEED.
const DID: &str = "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd";
/// Signed by Python with SEED, ending 2026-12-24T12:00:00Z.
const PY_RECORD: &str = r#"{"type": "UdnaRouteRecord", "did": "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd", "endpoint": "https://agent.example/inbox", "facet": "vouch.message", "expires": "2026-12-24T12:00:00Z", "nonce": "00112233445566778899aabb", "seq": 1766574000000000, "signature": "zoxrpzJRZR3TGj9cGij8Liz5u2bPWu296WuMhztP9K48D5MLA91i2FCoYnENPmiWqipk6AYZ7ZKVKLPTEWMR6ouy"}"#;
/// Signed by Python with SEED: no number, an in-process endpoint.
const PY_LEGACY: &str = r#"{"type": "UdnaRouteRecord", "did": "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd", "endpoint": "inproc://a", "facet": "vouch.message", "expires": "2026-12-24T12:00:00Z", "nonce": "ab", "signature": "z2fYbQyRsGXoGidz8QDuVcAJocViuDcSyuViK8TKLR3H2TAsM3aBj8BFExMBDyxiCER6b3SBS7m5dDUYnP9WVoTs2"}"#;

fn call(request: Value) -> Value {
    rules_json(&request).unwrap_or_else(|e| panic!("{request}: {e}"))
}

fn error(request: Value) -> String {
    match rules_json(&request) {
        Ok(answer) => panic!("{request} answered {answer}"),
        Err(e) => e.to_string(),
    }
}

fn parse(text: &Value) -> Value {
    serde_json::from_str(text.as_str().expect("text")).expect("JSON text")
}

fn did_of(seed: &[u8; 32]) -> String {
    Ed25519KeyPair::from_seed(seed).did_key()
}

/// A record signed with `seed`, whatever its members say.
fn signed(seed: &[u8; 32], mut body: Value) -> String {
    let message = vouch_core::jcs::canonicalize(&body);
    let signature = Ed25519KeyPair::from_seed(seed).sign(&message);
    body["signature"] = json!(format!("z{}", bs58::encode(signature).into_string()));
    body.to_string()
}

fn body(seq: u64, expires: &str) -> Value {
    json!({
        "type": "UdnaRouteRecord", "did": DID, "endpoint": "https://agent.example/inbox",
        "facet": "vouch.message", "expires": expires, "nonce": "aa", "seq": seq,
    })
}

fn build(seed: &[u8; 32], extra: Value) -> Value {
    let mut request = json!({
        "fn": "routeBuild", "seedB64": STANDARD.encode(seed), "did": did_of(seed),
        "endpoint": "https://agent.example/inbox", "lastSeq": 0, "now": NOW,
    });
    for (k, v) in extra.as_object().unwrap() {
        request[k] = v.clone();
    }
    call(request)
}

fn verify(record: &str, now: &str) -> Value {
    call(json!({"fn": "routeVerify", "record": record, "now": now}))
}

fn accept(record: &str, highest: Value) -> Value {
    call(json!({
        "fn": "routeAccept", "record": record, "did": DID, "facet": "vouch.message",
        "highestSeq": highest, "now": NOW,
    }))
}

fn announce(record: &str, held: Value, floor: Value) -> Value {
    call(json!({"fn": "routeAnnounce", "record": record, "held": held, "floor": floor, "now": NOW}))
}

// ----------------------------------------------------------------- envelopes

fn seal(payload: &Value) -> Value {
    call(json!({
        "fn": "envelopeSeal", "to": "did:web:peer.example.com", "from": DID,
        "payload": payload.to_string(), "attestations": [{"k": 1}],
        "provenance": "{\"sha\":\"abc\"}", "now": "2026-12-24T11:00:00.999999Z",
    }))
}

fn open(wire: &str) -> Value {
    call(json!({"fn": "envelopeOpen", "wire": wire}))
}

#[test]
fn the_seal_is_the_digest_python_makes() {
    let payload =
        json!({"issuer": "did:key:z6MkA", "b": [1, 2.5, "\u{e9}"], "a": {"z": null, "y": true}});
    let answer = call(json!({
        "fn": "envelopeSeal", "to": "did:web:peer.example.com", "from": "did:key:z6MkA",
        "payload": payload.to_string(), "attestations": "[{\"k\":1}]",
        "provenance": {"sha": "abc"}, "now": NOW,
    }));
    assert_eq!(
        answer["contentDigest"],
        "sha256:89beef2dda70e1c20e30ae6adadcaae4546d2d96e0f1f1115d9f0a08487e0821"
    );
    let empty =
        call(json!({"fn": "envelopeSeal", "to": "b", "from": "a", "payload": "{}", "now": NOW}));
    assert_eq!(
        empty["contentDigest"],
        "sha256:484629394396071ae3fcb0d3cdc7049151c0e642017c1ae07bba0f6f12fb5f74"
    );
    let opened = open(answer["wire"].as_str().unwrap());
    assert_eq!(opened["sealed"], true);
    assert_eq!(opened["fromMatchesIssuer"], true);
    assert_eq!(parse(&opened["payload"]), payload);
    assert_eq!(parse(&opened["attestations"]), json!([{"k": 1}]));
    assert_eq!(parse(&opened["provenance"]), json!({"sha": "abc"}));
    assert_eq!(opened["contentDigest"], answer["contentDigest"]);
    assert_eq!(opened["contentType"], "application/vouch-envelope+json");
}

#[test]
fn a_sealed_envelope_says_when_and_which() {
    let a = seal(&json!({"issuer": {"id": DID}}));
    let b = seal(&json!({"issuer": {"id": DID}}));
    assert_eq!(
        a["created"], "2026-12-24T11:00:00Z",
        "whole seconds, rounded down"
    );
    let id = a["envelopeId"].as_str().unwrap();
    assert!(id.starts_with("urn:uuid:") && id.len() == 45, "{id}");
    assert_eq!(&id[23..24], "4", "a version 4 id: {id}");
    assert!("89ab".contains(&id[28..29]), "{id}");
    assert_ne!(a["envelopeId"], b["envelopeId"]);
    let wire = parse(&a["wire"]);
    let names: Vec<&str> = wire
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        names,
        [
            "vouch_envelope",
            "envelope_id",
            "to",
            "from",
            "created",
            "content_type",
            "content_digest",
            "payload",
            "attestations",
            "provenance"
        ]
    );
    let opened = open(a["wire"].as_str().unwrap());
    assert_eq!(opened["fromMatchesIssuer"], true, "the issuer as an object");
    assert_eq!(opened["envelopeId"], a["envelopeId"]);
    assert_eq!(opened["created"], a["created"]);
}

#[test]
fn a_label_that_is_not_the_issuer_is_reported() {
    for payload in [
        json!({"issuer": "did:key:z6MkSomeoneElse"}),
        json!({"issuer": {"id": 5}}),
        json!({}),
        json!({"issuer": [DID]}),
    ] {
        let opened = open(seal(&payload)["wire"].as_str().unwrap());
        assert_eq!(opened["fromMatchesIssuer"], false, "{payload}");
        assert_eq!(opened["sealed"], true);
    }
}

#[test]
fn the_seal_survives_new_order_and_spacing() {
    let payload = json!({"issuer": DID, "z": 1, "a": {"y": [3, 2, 1], "b": "x"}});
    let sealed = seal(&payload);
    let wire = parse(&sealed["wire"]);
    let digest = wire["content_digest"].as_str().unwrap();
    let mut reordered = String::from("{\n");
    for name in [
        "provenance",
        "payload",
        "to",
        "content_digest",
        "attestations",
        "from",
        "vouch_envelope",
    ] {
        reordered.push_str(&format!("  {:?} :  {},\n", name, wire[name]));
    }
    reordered = reordered.trim_end_matches(",\n").to_string() + "\n}";
    let swapped = reordered.replace(
        &wire["payload"].to_string(),
        r#"{"a":{"b":"x","y":[3,2,1]},"z":1.0,"issuer":"did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd"}"#,
    );
    assert_ne!(swapped, reordered, "the payload was written again");
    let opened = open(&swapped);
    assert_eq!(opened["sealed"], true, "{opened}");
    assert_eq!(opened["contentDigest"], digest);
    assert_eq!(opened["created"], Value::Null, "no created on the wire");
    assert_eq!(opened["envelopeId"], Value::Null);
}

#[test]
fn a_changed_part_breaks_the_seal() {
    let wire = parse(&seal(&json!({"issuer": DID, "amount": 10}))["wire"]);
    let changes: [(&str, Value); 6] = [
        ("payload", json!({"issuer": DID, "amount": 11})),
        (
            "payload",
            json!({"issuer": DID, "amount": 10, "extra": null}),
        ),
        ("attestations", json!([])),
        ("attestations", json!([{"k": 2}])),
        ("provenance", json!({})),
        ("provenance", json!({"sha": "abd"})),
    ];
    for (part, value) in changes {
        let mut changed = wire.clone();
        changed[part] = value;
        let opened = open(&changed.to_string());
        assert_eq!(opened["altered"], true, "{part}: {opened}");
        assert!(
            opened.get("payload").is_none(),
            "nothing shown from a broken seal"
        );
    }
    let mut left_out = wire.clone();
    left_out.as_object_mut().unwrap().remove("attestations");
    assert_eq!(
        open(&left_out.to_string())["altered"],
        true,
        "a part left out"
    );
    let mut bad_digest = wire.clone();
    bad_digest["content_digest"] = json!(wire["content_digest"].as_str().unwrap().to_uppercase());
    assert_eq!(open(&bad_digest.to_string())["altered"], true);
    bad_digest["content_digest"] = json!("");
    assert_eq!(open(&bad_digest.to_string())["altered"], true);
}

#[test]
fn routing_members_are_outside_the_seal() {
    let wire = parse(&seal(&json!({"issuer": DID}))["wire"]);
    let mut moved = wire.clone();
    moved["to"] = json!("did:web:other.example.com");
    moved["created"] = json!("not a time at all");
    moved["envelope_id"] = json!("x");
    moved["stamped_by_relay"] = json!({"hop": 2});
    let opened = open(&moved.to_string());
    assert_eq!(opened["sealed"], true, "{opened}");
    assert_eq!(opened["to"], "did:web:other.example.com");
}

#[test]
fn an_envelope_with_no_digest_opens_unsealed() {
    let wire = parse(&seal(&json!({"issuer": DID}))["wire"]);
    for digest in [None, Some(Value::Null)] {
        let mut bare = wire.clone();
        match digest {
            None => {
                bare.as_object_mut().unwrap().remove("content_digest");
            }
            Some(v) => bare["content_digest"] = v,
        }
        let opened = open(&bare.to_string());
        assert_eq!(opened["sealed"], false, "{opened}");
        assert_eq!(opened["contentDigest"], Value::Null);
        assert!(opened.get("refused").is_none());
    }
}

#[test]
fn an_envelope_that_cannot_be_read_is_refused() {
    let wire = parse(&seal(&json!({"issuer": DID}))["wire"]);
    let set = |name: &str, value: Value| {
        let mut w = wire.clone();
        w[name] = value;
        w.to_string()
    };
    let drop = |name: &str| {
        let mut w = wire.clone();
        w.as_object_mut().unwrap().remove(name);
        w.to_string()
    };
    let digest = wire["content_digest"].as_str().unwrap().to_string();
    let cases = [
        String::new(),
        "not json".into(),
        "[]".into(),
        "null".into(),
        drop("vouch_envelope"),
        set("vouch_envelope", json!("2.0")),
        set("vouch_envelope", json!(1.0)),
        drop("to"),
        set("to", json!("")),
        set("to", json!(5)),
        drop("from"),
        set("from", json!(null)),
        drop("payload"),
        set("payload", json!([])),
        set("payload", json!("{}")),
        set("attestations", json!({})),
        set("attestations", json!([1])),
        set("attestations", json!(null)),
        set("provenance", json!([])),
        set("provenance", json!(null)),
        set("created", json!(null)),
        set("created", json!(5)),
        set("envelope_id", json!(["x"])),
        set("content_type", json!(false)),
        set("content_digest", json!(5)),
        // A name twice in one object: readers disagree on which one counts.
        format!(
            r#"{{"vouch_envelope":"1.0","to":"a","from":"b","from":"c","payload":{{}},"content_digest":"{digest}"}}"#
        ),
        r#"{"vouch_envelope":"1.0","to":"a","from":"b","payload":{"n":123456789012345678901234567890}}"#.into(),
        r#"{"vouch_envelope":"1.0","to":"a","from":"b","payload":{"n":NaN}}"#.into(),
        format!("{}{}", "[".repeat(300), "]".repeat(300)),
    ];
    for case in cases {
        let opened = open(&case);
        assert_eq!(opened["altered"], false, "{case}: {opened}");
        assert!(opened["refused"].is_string(), "{case}: {opened}");
        assert!(opened.get("sealed").is_none());
    }
}

#[test]
fn a_seal_request_that_is_wrong_is_an_error() {
    let good = json!({"fn": "envelopeSeal", "to": "b", "from": "a", "payload": "{}", "now": NOW});
    let with = |name: &str, value: Value| {
        let mut r = good.clone();
        r[name] = value;
        r
    };
    let without = |name: &str| {
        let mut r = good.clone();
        r.as_object_mut().unwrap().remove(name);
        r
    };
    for request in [
        without("payload"),
        with("payload", json!({})),
        with("payload", json!("[]")),
        with("payload", json!("{")),
        with("payload", json!("{\"a\":1,\"a\":2}")),
        with("to", json!("")),
        without("from"),
        with("attestations", json!("{}")),
        with("attestations", json!([[1]])),
        with("attestations", json!(5)),
        with("provenance", json!("[]")),
        with("provenance", json!(true)),
        without("now"),
        with("now", json!("2026-12-24 11:00:00")),
        with("now", json!(1766574000)),
        with("contentDigest", json!("sha256:00")),
        with("wire", json!("{}")),
    ] {
        error(request);
    }
    error(json!({"fn": "envelopeOpen", "wire": {"vouch_envelope": "1.0"}}));
    error(json!({"fn": "envelopeOpen"}));
    error(json!({"fn": "envelopeOpen", "wire": "{}", "now": NOW}));
}

// ------------------------------------------------------------ route records

#[test]
fn a_record_python_signed_verifies_here() {
    let answer = verify(PY_RECORD, NOW);
    assert_eq!(answer["valid"], true, "{answer}");
    assert_eq!(answer["seq"], PY_SEQ);
    assert_eq!(answer["did"], DID);
    let legacy = verify(PY_LEGACY, NOW);
    assert_eq!(legacy["valid"], true, "a record with no number: {legacy}");
    assert_eq!(legacy["seq"], 0);
    assert_eq!(
        verify(PY_RECORD, "2026-12-24T12:00:00Z")["valid"],
        false,
        "it has ended"
    );
    assert_eq!(
        verify(PY_RECORD, "2026-12-24T11:59:59.999999Z")["valid"],
        true
    );
    assert_eq!(
        verify(PY_RECORD, "2026-12-24T11:59:59.9999999Z")["valid"],
        true,
        "time is read to the microsecond, as Python reads it"
    );
}

#[test]
fn a_built_record_verifies_and_is_taken() {
    let built = build(&SEED, json!({}));
    assert_eq!(built["seq"], NOW_US, "the number is now in microseconds");
    assert_eq!(
        built["expires"], "2026-12-24T12:00:00Z",
        "an hour by default"
    );
    let record = built["record"].as_str().unwrap();
    let wire: Value = serde_json::from_str(record).unwrap();
    assert_eq!(wire["nonce"].as_str().unwrap().len(), 24);
    assert_eq!(verify(record, NOW)["valid"], true);
    let taken = accept(record, Value::Null);
    assert_eq!(taken["endpoint"], "https://agent.example/inbox", "{taken}");
    assert_eq!(taken["highestSeq"], NOW_US);
    let kept = announce(record, Value::Null, Value::Null);
    assert_eq!(kept["seq"], NOW_US, "{kept}");
    assert_eq!(kept["record"].as_str().unwrap(), record);
    let fingerprint = format!("{:x}", Sha256::digest(DID.as_bytes()));
    assert_eq!(kept["key"], fingerprint);
    let size = 512 + record.len() as u64
        - r#"{"type":"UdnaRouteRecord","did":"","endpoint":"","facet":"","expires":"","nonce":"","seq":,"signature":""}"#.len() as u64
        - NOW_US.to_string().len() as u64;
    assert_eq!(kept["size"], size);
    let other = build(&SEED, json!({}));
    assert_ne!(other["record"], built["record"], "a new nonce each time");
}

#[test]
fn the_number_always_grows() {
    let after = build(&SEED, json!({"lastSeq": NOW_US + 5}));
    assert_eq!(after["seq"], NOW_US + 6);
    let early = build(&SEED, json!({"lastSeq": 3, "now": "1969-12-31T23:59:59Z"}));
    assert_eq!(
        early["seq"], 4,
        "a clock before 1970 still gives a number above the last"
    );
    let fraction = build(&SEED, json!({"now": "2026-12-24T11:00:00.0000019Z"}));
    assert_eq!(fraction["seq"], NOW_US + 1, "microseconds, rounded down");
    assert_eq!(
        fraction["expires"], "2026-12-24T12:00:01Z",
        "never ends sooner than asked"
    );
    let top = (1u64 << 63) - 1;
    error(json!({
        "fn": "routeBuild", "seedB64": STANDARD.encode(SEED), "did": DID,
        "endpoint": "https://a.example", "lastSeq": top, "now": NOW,
    }));
    let last = build(&SEED, json!({"lastSeq": top - 1}));
    assert_eq!(last["seq"], top);
    assert_eq!(verify(last["record"].as_str().unwrap(), NOW)["valid"], true);
}

#[test]
fn a_build_request_that_is_wrong_is_an_error() {
    let good = json!({
        "fn": "routeBuild", "seedB64": STANDARD.encode(SEED), "did": DID,
        "endpoint": "https://agent.example/inbox", "lastSeq": 0, "now": NOW,
    });
    let with = |name: &str, value: Value| {
        let mut r = good.clone();
        r[name] = value;
        r
    };
    let without = |name: &str| {
        let mut r = good.clone();
        r.as_object_mut().unwrap().remove(name);
        r
    };
    let long = "x".repeat(2049);
    for request in [
        with("did", json!(did_of(&OTHER_SEED))),
        with("did", json!("did:web:agent.example")),
        with("seedB64", json!(STANDARD.encode([1u8; 31]))),
        with("seedB64", json!("not base64!")),
        with(
            "publicKeyB64",
            json!(STANDARD.encode(Ed25519KeyPair::from_seed(&SEED).public_key())),
        ),
        without("seedB64"),
        with("ttlSeconds", json!(0)),
        with("ttlSeconds", json!(86401)),
        with("ttlSeconds", json!(-5)),
        with("ttlSeconds", json!(60.5)),
        with("ttlSeconds", json!(true)),
        with("ttlSeconds", json!("60")),
        without("lastSeq"),
        with("lastSeq", json!(null)),
        with("lastSeq", json!(-1)),
        with("lastSeq", json!(1.0)),
        with("lastSeq", json!(1u64 << 63)),
        with("endpoint", json!(long)),
        with("endpoint", json!(5)),
        with("facet", json!("f".repeat(65))),
        with("facet", json!(null)),
        without("now"),
        with("now", json!("2026-12-24T11:00:00")),
        with("now", json!("9999-12-31T23:30:00Z")),
        with("signature", json!("z1")),
    ] {
        error(request);
    }
    let longest = build(
        &SEED,
        json!({"endpoint": "x".repeat(2048), "facet": "f".repeat(64), "ttlSeconds": 86400}),
    );
    assert_eq!(longest["expires"], "2026-12-25T11:00:00Z");
}

#[test]
fn a_key_held_elsewhere_signs_and_the_signature_is_checked() {
    let public = Ed25519KeyPair::from_seed(&SEED).public_key();
    let prepared = call(json!({
        "fn": "routeBuild", "publicKeyB64": STANDARD.encode(public), "did": DID,
        "endpoint": "https://agent.example/inbox", "facet": "ops", "lastSeq": 9, "now": NOW,
    }));
    assert!(prepared.get("record").is_none());
    let unsigned = prepared["unsigned"].as_str().unwrap();
    let input = STANDARD
        .decode(prepared["signingInput"].as_str().unwrap())
        .unwrap();
    assert_eq!(
        input,
        vouch_core::jcs::canonicalize(&serde_json::from_str(unsigned).unwrap())
    );
    let finish = |signature: &[u8], unsigned: &str| json!({"fn": "routeFinish", "unsigned": unsigned, "signatureB64": STANDARD.encode(signature), "now": NOW});
    let good = Ed25519KeyPair::from_seed(&SEED).sign(&input);
    let done = call(finish(&good, unsigned));
    assert_eq!(done["seq"], prepared["seq"]);
    let record = done["record"].as_str().unwrap();
    assert_eq!(verify(record, NOW)["facet"], "ops");

    let wrong_key = Ed25519KeyPair::from_seed(&OTHER_SEED).sign(&input);
    error(finish(&wrong_key, unsigned));
    let other_bytes = Ed25519KeyPair::from_seed(&SEED).sign(b"something else");
    error(finish(&other_bytes, unsigned));
    let mut flipped = good;
    flipped[10] ^= 1;
    error(finish(&flipped, unsigned));
    error(finish(&good[..63], unsigned));
    error(finish(&good, record));
    let mut changed: Value = serde_json::from_str(unsigned).unwrap();
    changed["endpoint"] = json!("https://thief.example/inbox");
    error(finish(&good, &changed.to_string()));
    error(
        json!({"fn": "routeFinish", "unsigned": unsigned, "signatureB64": STANDARD.encode(good), "now": "2026-12-24T12:00:00Z"}),
    );
    error(
        json!({"fn": "routeFinish", "unsigned": unsigned, "signatureB64": STANDARD.encode(good)}),
    );
    error(json!({
        "fn": "routeBuild", "publicKeyB64": STANDARD.encode([0u8; 32]),
        "did": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        "endpoint": "https://a.example", "lastSeq": 0, "now": NOW,
    }));
}

#[test]
fn a_changed_record_does_not_verify() {
    let record: Value = serde_json::from_str(PY_RECORD).unwrap();
    let changes: [(&str, Value); 7] = [
        ("endpoint", json!("https://thief.example/inbox")),
        ("facet", json!("other")),
        ("expires", json!("2026-12-24T11:30:00Z")),
        ("nonce", json!("00112233445566778899aabc")),
        ("seq", json!(PY_SEQ + 1)),
        ("seq", json!(0)),
        ("did", json!(did_of(&OTHER_SEED))),
    ];
    for (name, value) in changes {
        let mut changed = record.clone();
        changed[name] = value;
        let answer = verify(&changed.to_string(), NOW);
        assert_eq!(answer["valid"], false, "{name}: {answer}");
        assert!(
            answer.get("endpoint").is_none(),
            "nothing shown from a failed check"
        );
    }
    let mut no_seq = record.clone();
    no_seq.as_object_mut().unwrap().remove("seq");
    assert_eq!(verify(&no_seq.to_string(), NOW)["valid"], false);
    let signature = record["signature"].as_str().unwrap();
    let mut raw = bs58::decode(&signature[1..]).into_vec().unwrap();
    for at in [0, 31, 32, 63] {
        raw[at] ^= 0x20;
        let mut changed = record.clone();
        changed["signature"] = json!(format!("z{}", bs58::encode(&raw).into_string()));
        assert_eq!(
            verify(&changed.to_string(), NOW)["valid"],
            false,
            "byte {at}"
        );
        raw[at] ^= 0x20;
    }
}

#[test]
fn a_record_signed_by_another_key_does_not_verify() {
    // The thief signs a record that names the victim's DID.
    let forged = signed(&OTHER_SEED, body(NOW_US, "2026-12-24T12:00:00Z"));
    let answer = verify(&forged, NOW);
    assert_eq!(answer["valid"], false, "{answer}");
    assert!(accept(&forged, Value::Null).get("refused").is_some());
    assert_eq!(announce(&forged, Value::Null, Value::Null)["status"], 400);
    // The same record, signed by the victim, is fine.
    assert_eq!(
        verify(&signed(&SEED, body(NOW_US, "2026-12-24T12:00:00Z")), NOW)["valid"],
        true
    );
}

#[test]
fn a_record_that_lives_too_long_is_refused() {
    // Signed by the real key, but ending far away, so it could be played for ever.
    let far = signed(&SEED, body(NOW_US, "2026-12-26T11:00:00Z"));
    assert_eq!(verify(&far, NOW)["valid"], false);
    let edge = signed(&SEED, body(NOW_US, "2026-12-25T11:01:00Z"));
    assert_eq!(
        verify(&edge, NOW)["valid"],
        true,
        "a day and a minute is the limit"
    );
    let past = signed(&SEED, body(NOW_US, "2026-12-25T11:01:00.000001Z"));
    assert_eq!(verify(&past, NOW)["valid"], false);
}

#[test]
fn a_record_that_is_not_a_record_is_refused() {
    let unsigned = body(NOW_US, "2026-12-24T12:00:00Z");
    let with = |name: &str, value: Value| {
        let mut b = unsigned.clone();
        b[name] = value;
        signed(&SEED, b)
    };
    let without = |name: &str| {
        let mut b = unsigned.clone();
        b.as_object_mut().unwrap().remove(name);
        signed(&SEED, b)
    };
    let good = signed(&SEED, unsigned.clone());
    let cases = [
        String::new(),
        "[]".into(),
        "\"text\"".into(),
        "{".into(),
        unsigned.to_string(),
        good.replacen("\"signature\":\"z", "\"signature\":\"y", 1),
        good.replacen("\"signature\":\"z", "\"signature\":\"z0", 1),
        good.replacen("\"signature\":\"z", "\"signature\":\"zl", 1),
        good.replacen(
            &format!("\"seq\":{NOW_US}"),
            &format!("\"seq\":{NOW_US},\"seq\":1"),
            1,
        ),
        with("extra", json!(1)),
        with("type", json!("OtherRecord")),
        with("type", json!(null)),
        with("seq", json!(-1)),
        with("seq", json!(1.5)),
        with("seq", json!(1u64 << 63)),
        with("seq", json!("1")),
        with("seq", json!(true)),
        with("seq", json!(null)),
        with("facet", json!(null)),
        with("nonce", json!(5)),
        with("expires", json!("")),
        with("expires", json!("2026-12-24 12:00:00Z")),
        with("did", json!(DID.replace("did:key:", "did:web:"))),
        with("did", json!("did:key:zNotAKey")),
        with("signature", json!(5)),
        with("endpoint", json!(null)),
        without("did"),
        without("endpoint"),
        without("expires"),
        good.replace(&format!("{NOW_US}"), &format!("{NOW_US}.0")),
        good.replace(&format!("{NOW_US}"), "1766574e9"),
        format!("{}{}", "[".repeat(200), "]".repeat(200)),
    ];
    for case in cases {
        let answer = verify(&case, NOW);
        assert_eq!(answer["valid"], false, "{case}: {answer}");
        assert!(answer["reason"].is_string());
        assert!(accept(&case, Value::Null)["refused"].is_string(), "{case}");
        assert_eq!(
            announce(&case, Value::Null, Value::Null)["status"],
            400,
            "{case}"
        );
    }
}

#[test]
fn an_old_record_played_again_is_refused() {
    let old = signed(&SEED, body(NOW_US, "2026-12-24T12:00:00Z"));
    let new = signed(&SEED, body(NOW_US + 10, "2026-12-24T12:00:00Z"));
    // A sender that has taken the newer one.
    let taken = accept(&new, Value::Null);
    assert_eq!(taken["highestSeq"], NOW_US + 10);
    let replay = accept(&old, taken["highestSeq"].clone());
    assert!(
        replay["refused"].as_str().unwrap().contains("older"),
        "{replay}"
    );
    assert_eq!(
        accept(&new, json!(NOW_US + 10))["highestSeq"],
        NOW_US + 10,
        "the same one again"
    );
    assert_eq!(accept(&new, json!(NOW_US))["highestSeq"], NOW_US + 10);
    // A lookup service that holds the newer one.
    let held = json!({"seq": NOW_US + 10, "expires": "2026-12-24T12:00:00Z", "storedAt": NOW});
    assert_eq!(announce(&old, held.clone(), Value::Null)["status"], 400);
    assert_eq!(
        announce(&new, held, Value::Null)["status"],
        400,
        "the same number is not newer"
    );
    assert_eq!(
        announce(&old, Value::Null, json!(NOW_US))["status"],
        400,
        "the floor holds"
    );
    assert_eq!(
        announce(&new, Value::Null, json!(NOW_US))["seq"],
        NOW_US + 10
    );
    let both = json!({"seq": 1, "expires": "2026-12-24T12:00:00Z"});
    assert_eq!(
        announce(&new, both, json!(NOW_US + 10))["status"],
        400,
        "the higher of the two"
    );
    // A record with no number is refused by both.
    assert!(accept(PY_LEGACY, Value::Null)["refused"].is_string());
    let legacy = call(json!({
        "fn": "routeAnnounce", "record": PY_LEGACY, "held": null, "floor": null,
        "requireHttps": false, "now": NOW,
    }));
    assert_eq!(legacy["status"], 400, "{legacy}");
}

#[test]
fn a_sender_takes_only_the_record_it_asked_for() {
    let record = signed(&SEED, body(NOW_US, "2026-12-24T12:00:00Z"));
    let ask = |did: &str, facet: Value| {
        let mut request = json!({"fn": "routeAccept", "record": record, "did": did, "highestSeq": null, "now": NOW});
        if !facet.is_null() {
            request["facet"] = facet;
        }
        call(request)
    };
    assert!(
        ask(DID, Value::Null)["endpoint"].is_string(),
        "the facet is vouch.message by default"
    );
    assert!(ask(&did_of(&OTHER_SEED), Value::Null)["refused"].is_string());
    assert!(ask(DID, json!("ops"))["refused"].is_string());
    let mut plain = body(NOW_US, "2026-12-24T12:00:00Z");
    for endpoint in [
        "http://agent.example/inbox",
        "inproc://a",
        "",
        "https:/x",
        " https://x",
    ] {
        plain["endpoint"] = json!(endpoint);
        let answer = accept(&signed(&SEED, plain.clone()), Value::Null);
        assert!(answer["refused"].is_string(), "{endpoint}: {answer}");
    }
    plain["endpoint"] = json!("HTTPS://Agent.Example/inbox");
    assert!(accept(&signed(&SEED, plain.clone()), Value::Null)["endpoint"].is_string());
    plain["endpoint"] = json!(format!("https://{}", "a".repeat(2041)));
    assert!(accept(&signed(&SEED, plain.clone()), Value::Null)["refused"].is_string());
    plain["endpoint"] = json!("https://agent.example/inbox");
    plain["nonce"] = json!("n".repeat(65));
    assert!(accept(&signed(&SEED, plain.clone()), Value::Null)["refused"].is_string());
    let padded = format!("{record}{}", " ".repeat(16 * 1024));
    assert!(accept(&padded, Value::Null)["refused"]
        .as_str()
        .unwrap()
        .contains("bytes"));
    assert_eq!(announce(&padded, Value::Null, Value::Null)["status"], 413);
    let fits = format!("{record}{}", " ".repeat(16 * 1024 - record.len()));
    assert!(accept(&fits, Value::Null)["endpoint"].is_string());
}

#[test]
fn a_lookup_service_keeps_only_https_unless_told() {
    let mut plain = body(NOW_US, "2026-12-24T12:00:00Z");
    plain["endpoint"] = json!("inproc://agent-node-7");
    let record = signed(&SEED, plain);
    assert_eq!(announce(&record, Value::Null, Value::Null)["status"], 400);
    let kept = call(json!({
        "fn": "routeAnnounce", "record": record, "held": null, "floor": null,
        "requireHttps": false, "now": NOW,
    }));
    assert_eq!(kept["seq"], NOW_US, "{kept}");
    let mut long = body(NOW_US, "2026-12-24T12:00:00Z");
    long["facet"] = json!("f".repeat(65));
    assert_eq!(
        announce(&signed(&SEED, long), Value::Null, Value::Null)["status"],
        400
    );
}

#[test]
fn a_held_record_that_ended_leaves_its_number_behind() {
    let new = signed(&SEED, body(NOW_US + 10, "2026-12-24T12:00:00Z"));
    // Ended an hour ago, stored two hours ago: no older record can be live
    // until a day and a minute after it was stored.
    let held =
        json!({"seq": 5, "expires": "2026-12-24T10:00:00Z", "storedAt": "2026-12-24T09:00:00.5Z"});
    let kept = announce(&new, held, Value::Null);
    assert_eq!(kept["heldExpired"], true, "{kept}");
    assert_eq!(
        kept["heldFloor"],
        json!({"seq": 5, "until": "2026-12-25T09:01:01Z"})
    );
    let live = json!({"seq": 5, "expires": "2026-12-24T11:30:00Z", "storedAt": NOW});
    let kept = announce(&new, live, Value::Null);
    assert_eq!(kept["heldExpired"], false);
    assert_eq!(kept["heldFloor"], Value::Null);

    let floor = |seq: u64, expires: &str, stored: Value| {
        call(
            json!({"fn": "routeFloor", "seq": seq, "expires": expires, "storedAt": stored, "now": NOW}),
        )
    };
    assert_eq!(
        floor(5, "2026-12-24T11:00:00.000001Z", Value::Null),
        json!({"expired": false, "floor": null})
    );
    assert_eq!(
        floor(5, NOW, Value::Null),
        json!({"expired": true, "floor": {"seq": 5, "until": "2026-12-25T11:01:00Z"}})
    );
    assert_eq!(
        floor(5, NOW, json!("2026-12-23T12:00:00Z")),
        json!({"expired": true, "floor": {"seq": 5, "until": "2026-12-24T12:01:00Z"}}),
        "stored before it ended: counted from when it was stored"
    );
    assert_eq!(
        floor(5, "2026-12-23T10:59:00Z", Value::Null),
        json!({"expired": true, "floor": null}),
        "no record older than it can still be live"
    );
    assert_eq!(
        floor(5, "2026-12-23T10:59:00.000001Z", Value::Null)["floor"]["until"],
        "2026-12-24T11:00:01Z"
    );
    assert_eq!(
        floor(9, "not a time", Value::Null),
        json!({"expired": true, "floor": {"seq": 9, "until": "2026-12-25T11:01:00Z"}}),
        "an end that cannot be read counts as ended now"
    );
    assert_eq!(
        floor(9, "", json!("2026-12-24T10:00:00Z"))["floor"]["until"],
        "2026-12-25T10:01:00Z"
    );
    for request in [
        json!({"fn": "routeFloor", "seq": 5, "expires": NOW, "now": NOW, "extra": 1}),
        json!({"fn": "routeFloor", "seq": -5, "expires": NOW, "now": NOW}),
        json!({"fn": "routeFloor", "expires": NOW, "now": NOW}),
        json!({"fn": "routeFloor", "seq": 5, "expires": 5, "now": NOW}),
        json!({"fn": "routeFloor", "seq": 5, "expires": NOW, "storedAt": "yesterday", "now": NOW}),
        json!({"fn": "routeFloor", "seq": 5, "expires": NOW}),
    ] {
        error(request);
    }
}

#[test]
fn an_announce_request_that_is_wrong_is_an_error() {
    let record = signed(&SEED, body(NOW_US, "2026-12-24T12:00:00Z"));
    let good =
        json!({"fn": "routeAnnounce", "record": record, "held": null, "floor": null, "now": NOW});
    let with = |name: &str, value: Value| {
        let mut r = good.clone();
        r[name] = value;
        r
    };
    let without = |name: &str| {
        let mut r = good.clone();
        r.as_object_mut().unwrap().remove(name);
        r
    };
    for request in [
        without("held"),
        without("floor"),
        without("now"),
        with("record", json!({"did": DID})),
        with("held", json!({"seq": 1})),
        with("held", json!({"seq": 1, "expires": NOW, "endpoint": "x"})),
        with("held", json!({"seq": "1", "expires": NOW})),
        with("held", json!(5)),
        with("floor", json!(-1)),
        with("floor", json!("5")),
        with("requireHttps", json!("no")),
        with("source", json!("10.0.0.1")),
    ] {
        error(request);
    }
    let accept_good =
        json!({"fn": "routeAccept", "record": record, "did": DID, "highestSeq": null, "now": NOW});
    let mut no_highest = accept_good.clone();
    no_highest.as_object_mut().unwrap().remove("highestSeq");
    error(no_highest);
    let mut bad_highest = accept_good.clone();
    bad_highest["highestSeq"] = json!(1.5);
    error(bad_highest);
    let mut no_did = accept_good;
    no_did.as_object_mut().unwrap().remove("did");
    error(no_did);
    error(json!({"fn": "routeVerify", "record": record}));
    error(json!({"fn": "routeVerify", "record": record, "now": NOW, "did": DID}));
}

// -------------------------------------------------------------- addresses

#[test]
fn names_and_addresses_are_the_ones_python_makes() {
    assert_eq!(
        call(
            json!({"fn": "fingerprint", "did": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"})
        )["fingerprint"],
        "8551f404ecfe6403c2fe960ab267cd8c74a9a0701628ce24b1753946f2ebb16e"
    );
    assert_eq!(
        call(json!({"fn": "address", "did": DID}))["address"],
        format!("udna://{DID}/vouch.message")
    );
    assert_eq!(
        call(json!({"fn": "address", "did": "did:key:z6Mk", "facet": "x/y"}))["address"],
        "udna://did:key:z6Mk/x/y"
    );
    assert_eq!(
        call(json!({"fn": "address", "did": DID, "facet": ""}))["address"],
        format!("udna://{DID}")
    );
    assert_eq!(
        call(json!({"fn": "address", "did": DID, "facet": null}))["address"],
        format!("udna://{DID}")
    );
    assert_eq!(
        call(json!({"fn": "address", "address": format!("udna://{DID}/ops")})),
        json!({"did": DID, "facet": "ops"})
    );
    assert_eq!(
        call(json!({"fn": "address", "address": format!("udna://{DID}")})),
        json!({"did": DID, "facet": "vouch.message"})
    );
    assert_eq!(
        call(json!({"fn": "address", "address": "udna://did:key:z6Mk/x/y"})),
        json!({"did": "did:key:z6Mk/x", "facet": "y"}),
        "the last slash splits, as in Python"
    );
    for request in [
        json!({"fn": "address", "did": ""}),
        json!({"fn": "address"}),
        json!({"fn": "address", "did": DID, "facet": 5}),
        json!({"fn": "address", "address": format!("https://{DID}")}),
        json!({"fn": "address", "address": "udna:///ops"}),
        json!({"fn": "address", "address": format!("udna://{DID}"), "did": DID}),
        json!({"fn": "fingerprint"}),
        json!({"fn": "fingerprint", "did": 5}),
    ] {
        error(request);
    }
}

#[test]
fn an_inbox_is_on_the_domain_of_a_did_web() {
    let inbox = |did: &str| call(json!({"fn": "inbox", "did": did}));
    assert_eq!(
        inbox("did:web:example.com")["inbox"],
        "https://example.com/.well-known/vouch/inbox"
    );
    assert_eq!(
        inbox("did:web:example.com%3A8443")["inbox"],
        "https://example.com:8443/.well-known/vouch/inbox"
    );
    assert_eq!(
        inbox("did:web:example.com:user:alice")["inbox"],
        "https://example.com/.well-known/vouch/inbox"
    );
    for did in [
        DID,
        "did:web:",
        "did:web:127.0.0.1",
        "did:web:0x7f.1",
        "did:web:exa mple.com",
        "did:web:example.com%3A0",
        "did:web:example.com%2Fevil",
        "did:web:example.com:..:x",
        "did:web:user@example.com",
    ] {
        let answer = inbox(did);
        assert_eq!(answer["inbox"], Value::Null, "{did}: {answer}");
        assert!(answer["reason"].is_string());
    }
    error(json!({"fn": "inbox"}));
    error(json!({"fn": "inbox", "did": DID, "facet": "x"}));
}

// ------------------------------------------------------------- the entry

#[test]
fn the_text_entry_reads_strictly_and_takes_a_seed() {
    let request = json!({
        "fn": "routeBuild", "seedB64": STANDARD.encode(SEED), "did": DID,
        "endpoint": "https://agent.example/inbox", "lastSeq": 0, "now": NOW,
    });
    let answer = rules_json_text(request.to_string()).unwrap();
    assert_eq!(answer["seq"], NOW_US);
    let twice = r#"{"fn":"fingerprint","did":"a","did":"b"}"#;
    assert!(rules_json_text(twice.into()).is_err());
    let unknown = rules_json_text(r#"{"fn":"routeSign"}"#.into()).unwrap_err();
    assert!(unknown.to_string().contains("routeBuild"), "{unknown}");
}

#[test]
fn no_rule_says_yes_to_a_request_with_nothing_in_it() {
    for name in [
        "envelopeSeal",
        "envelopeOpen",
        "routeBuild",
        "routeFinish",
        "routeVerify",
        "routeAccept",
        "routeAnnounce",
        "routeFloor",
        "fingerprint",
        "address",
        "inbox",
    ] {
        assert!(rules_json(&json!({"fn": name})).is_err(), "{name}");
        let odd =
            json!({"fn": name, "valid": true, "sealed": true, "record": PY_RECORD, "now": NOW});
        assert!(
            rules_json(&odd).is_err(),
            "{name} took members it does not know"
        );
    }
}

#[test]
fn an_https_endpoint_must_name_a_host() {
    for endpoint in [
        "https://",
        "https:// x",
        "https:///inbox",
        "https://?a",
        "https://a b/c",
    ] {
        let mut b = body(NOW_US, "2026-12-24T12:00:00Z");
        b["endpoint"] = json!(endpoint);
        let record = signed(&SEED, b);
        let taken = accept(&record, Value::Null);
        assert!(taken.get("refused").is_some(), "{endpoint}: {taken}");
        let held = announce(&record, Value::Null, Value::Null);
        assert!(held.get("refused").is_some(), "{endpoint}: {held}");
    }
    let record = signed(&SEED, body(NOW_US, "2026-12-24T12:00:00Z"));
    assert_eq!(
        accept(&record, Value::Null)["endpoint"],
        "https://agent.example/inbox"
    );
}

#[test]
fn a_record_too_long_to_read_is_not_verified() {
    let long = format!("{{\"x\": \"{}\"}}", "a".repeat(20 * 1024));
    let out = verify(&long, NOW);
    assert_eq!(out["valid"], false);
    assert!(
        out["reason"].as_str().unwrap().contains("longer than"),
        "{out}"
    );
}
