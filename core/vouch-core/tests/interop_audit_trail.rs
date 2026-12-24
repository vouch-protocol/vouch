//! The audit trail in the core against the Python reference
//! (`vouch/accountability/audit_trail.py`): the exact line, the hash chain,
//! every way a trail is refused, signed heads, signed exports and
//! human-oversight attestations.
//!
//! `python_reference_cases` compares the core with Python over a file of
//! random cases that Python answered. It runs with `--ignored` and the file
//! named in `VOUCH_TRAIL_CASES`.

#![cfg(feature = "std")]

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use vouch_core::accountability_json::rules_json_text;
use vouch_core::audit_trail::{self, ChainState, LineProblem, NewEntry, GENESIS_HASH};
use vouch_core::keys::Ed25519KeyPair;

const SIGNED_AT: &str = "2026-07-01T12:00:00Z";

/// Four entries and the exact lines and hashes Python wrote for them.
const PYTHON_LINES: &str = r##"
{"entry": {"action": "ALLOWED", "actor": "did:web:agent.example.com", "resource": "read_file", "timestamp": "2026-06-14T00:00:00Z"}, "line": "{\"seq\": 0, \"timestamp\": \"2026-06-14T00:00:00Z\", \"action\": \"ALLOWED\", \"actor\": \"did:web:agent.example.com\", \"resource\": \"read_file\", \"prev_hash\": \"0000000000000000000000000000000000000000000000000000000000000000\", \"entry_hash\": \"9469586cff2015643fe187b26a6cb3b362d1ab1a97472b013e7ab0b08021fd26\"}", "hash": "9469586cff2015643fe187b26a6cb3b362d1ab1a97472b013e7ab0b08021fd26"}
{"entry": {"action": "BLOCKED", "actor": "did:web:agent.example.com", "resource": "run_command", "decision": "not_trusted", "timestamp": "2026-06-14T00:00:01Z"}, "line": "{\"seq\": 1, \"timestamp\": \"2026-06-14T00:00:01Z\", \"action\": \"BLOCKED\", \"actor\": \"did:web:agent.example.com\", \"resource\": \"run_command\", \"decision\": \"not_trusted\", \"prev_hash\": \"9469586cff2015643fe187b26a6cb3b362d1ab1a97472b013e7ab0b08021fd26\", \"entry_hash\": \"693faecfc32038de0760024f21c4dd24ac3f6bbd2ca886f930a2b7a1c7ca55bb\"}", "hash": "693faecfc32038de0760024f21c4dd24ac3f6bbd2ca886f930a2b7a1c7ca55bb"}
{"entry": {"action": "charge", "metadata": {"amount": 1e-07, "big": 1e+16, "whole": 1.0, "neg": -0.0, "max": 18446744073709551615, "min": -9223372036854775808}, "timestamp": "2026-07-01T12:00:00Z"}, "line": "{\"seq\": 2, \"timestamp\": \"2026-07-01T12:00:00Z\", \"action\": \"charge\", \"metadata\": {\"amount\": 1e-07, \"big\": 1e+16, \"whole\": 1.0, \"neg\": -0.0, \"max\": 18446744073709551615, \"min\": -9223372036854775808}, \"prev_hash\": \"693faecfc32038de0760024f21c4dd24ac3f6bbd2ca886f930a2b7a1c7ca55bb\", \"entry_hash\": \"e7fc4d305cd7d7d531325d61e48e1a78a9f26782fa84b0fb8b4edc4f4ec6146c\"}", "hash": "e7fc4d305cd7d7d531325d61e48e1a78a9f26782fa84b0fb8b4edc4f4ec6146c"}
{"entry": {"action": "caf\u00e9 \ud83d\ude00 \u2028 \"q\" \\ \u0001\u007f\t", "actor": "", "metadata": {"\u00e9": [true, false, null, [], {}], "z": {"a": "b"}, "a": 0.1}, "timestamp": "t"}, "line": "{\"seq\": 3, \"timestamp\": \"t\", \"action\": \"caf\\u00e9 \\ud83d\\ude00 \\u2028 \\\"q\\\" \\\\ \\u0001\\u007f\\t\", \"actor\": \"\", \"metadata\": {\"\\u00e9\": [true, false, null, [], {}], \"z\": {\"a\": \"b\"}, \"a\": 0.1}, \"prev_hash\": \"e7fc4d305cd7d7d531325d61e48e1a78a9f26782fa84b0fb8b4edc4f4ec6146c\", \"entry_hash\": \"b48b3a6af47f137114387b352d6c11979cf6759ec649f7c32c3bf56f6f1406f8\"}", "hash": "b48b3a6af47f137114387b352d6c11979cf6759ec649f7c32c3bf56f6f1406f8"}
"##;
const PYTHON_HEAD: &str = "b48b3a6af47f137114387b352d6c11979cf6759ec649f7c32c3bf56f6f1406f8";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn call(request: Value) -> Result<Value, String> {
    rules_json_text(request.to_string()).map_err(|e| e.to_string())
}

fn answer(request: Value) -> Value {
    call(request.clone()).unwrap_or_else(|e| panic!("{request}: {e}"))
}

fn refused(request: Value) -> String {
    match call(request.clone()) {
        Ok(a) => panic!("{request} was answered: {a}"),
        Err(e) => e,
    }
}

fn python_cases() -> Vec<Value> {
    PYTHON_LINES
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// The lines of a trail written by the core, one entry per item.
fn write(entries: &[Value]) -> (Vec<String>, Vec<Value>) {
    let mut state = Value::Null;
    let mut lines = Vec::new();
    let mut states = vec![json!({"count": 0, "head": GENESIS_HASH})];
    for entry in entries {
        let a = answer(json!({"fn": "trailAppend", "state": state, "entry": entry}));
        lines.push(a["line"].as_str().unwrap().to_string());
        state = a["state"].clone();
        states.push(state.clone());
    }
    (lines, states)
}

fn text(lines: &[String]) -> String {
    lines.iter().map(|l| format!("{l}\n")).collect()
}

fn sample(n: usize) -> Vec<Value> {
    (0..n)
        .map(|i| {
            json!({"timestamp": format!("2026-07-01T12:00:{i:02}Z"), "action": format!("act{i}"),
                   "actor": "did:web:agent.example", "metadata": {"i": i, "f": i as f64 / 4.0}})
        })
        .collect()
}

fn read(text: &str) -> Value {
    answer(json!({"fn": "trailRead", "text": text}))
}

fn reasons(a: &Value) -> Vec<String> {
    a["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap().to_string())
        .collect()
}

/// A refusal: not ok, no state, nothing proven, and these reasons.
fn assert_refused(a: &Value, want: &[&str]) {
    assert_eq!(a["ok"], json!(false), "{a}");
    assert_eq!(a["state"], Value::Null, "{a}");
    if a.get("provenCount").is_some() {
        assert_eq!(a["provenCount"], json!(0), "{a}");
    }
    assert_eq!(reasons(a), want, "{a}");
}

struct Keeper {
    pair: Ed25519KeyPair,
    did: String,
    method: String,
}

impl Keeper {
    fn web(seed: u8, host: &str) -> Self {
        let did = format!("did:web:{host}");
        Self {
            pair: Ed25519KeyPair::from_seed(&[seed; 32]),
            method: format!("{did}#key-1"),
            did,
        }
    }

    fn key(seed: u8) -> Self {
        let pair = Ed25519KeyPair::from_seed(&[seed; 32]);
        let mb = pair.public_multikey();
        Self {
            did: format!("did:key:{mb}"),
            method: format!("did:key:{mb}#{mb}"),
            pair,
        }
    }

    fn signer(&self) -> Value {
        json!({"did": self.did, "verificationMethod": self.method, "created": SIGNED_AT,
               "seed": STANDARD.encode(self.pair.seed())})
    }

    fn multikey(&self) -> Value {
        json!(self.pair.public_multikey())
    }

    fn head(&self, state: &Value) -> String {
        let a = answer(json!({"fn": "signedHead", "state": state, "signer": self.signer()}));
        assert_eq!(a["signed"], json!(true));
        a["document"].as_str().unwrap().to_string()
    }
}

fn with_head(text: &str, head: &str, key: Value) -> Value {
    answer(json!({"fn": "trailRead", "text": text, "signedHead": head, "publicKey": key}))
}

fn edit(document: &str, change: impl FnOnce(&mut Value)) -> String {
    let mut v: Value = serde_json::from_str(document).unwrap();
    change(&mut v);
    v.to_string()
}

// ---------------------------------------------------------------------------
// The line and the chain
// ---------------------------------------------------------------------------

#[test]
fn the_core_writes_pythons_lines() {
    let cases = python_cases();
    let entries: Vec<Value> = cases.iter().map(|c| c["entry"].clone()).collect();
    let (lines, states) = write(&entries);
    for (i, case) in cases.iter().enumerate() {
        assert_eq!(lines[i], case["line"].as_str().unwrap(), "entry {i}");
        assert_eq!(states[i + 1]["head"], case["hash"], "entry {i}");
        assert_eq!(states[i + 1]["count"], json!(i + 1));
    }
    assert_eq!(states[4]["head"], json!(PYTHON_HEAD));
    let a = read(&text(&lines));
    assert_eq!(a["ok"], json!(true));
    assert_eq!(a["state"], json!({"count": 4, "head": PYTHON_HEAD}));
    assert_eq!(a["provenCount"], json!(0));
    assert_eq!(a["brokenAt"], Value::Null);
}

#[test]
fn the_shared_vector_holds() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/audit-trail/vectors.json"
    );
    let vector: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut state = ChainState::genesis();
    for e in vector["entries"].as_array().unwrap() {
        let field = |n: &str| e.get(n).and_then(Value::as_str).map(String::from);
        let (_, after) = audit_trail::append(
            &state,
            NewEntry {
                timestamp: field("timestamp").unwrap(),
                action: field("action").unwrap(),
                actor: field("actor"),
                resource: field("resource"),
                decision: field("decision"),
                metadata: None,
            },
        )
        .unwrap();
        assert_eq!(after.head, e["entry_hash"].as_str().unwrap());
        state = after;
    }
    assert_eq!(state.head, vector["head"].as_str().unwrap());
}

#[test]
fn read_line_says_malformed_or_broken() {
    let case = &python_cases()[0];
    let line = case["line"].as_str().unwrap();
    let start = ChainState::genesis();
    let after = audit_trail::read_line(&start, line).unwrap();
    assert_eq!(after.count, 1);
    assert_eq!(after.head, case["hash"].as_str().unwrap());
    // Read again after itself: a line repeated.
    assert_eq!(
        audit_trail::read_line(&after, line),
        Err(LineProblem::Broken)
    );
    assert_eq!(
        audit_trail::read_line(&start, &line.replace(", ", ",")),
        Err(LineProblem::Malformed)
    );
    assert_eq!(
        audit_trail::read_line(&start, ""),
        Err(LineProblem::Malformed)
    );
    // A Windows line end is read as the line.
    assert_eq!(
        audit_trail::read_line(&start, &format!("{line}\r")),
        Ok(after.clone())
    );
    let (_, entry) = audit_trail::read_entry(&start, line).unwrap();
    assert_eq!(entry["action"], json!("ALLOWED"));
    assert_eq!(entry.keys().last().unwrap(), "entry_hash");
}

#[test]
fn every_change_to_a_line_is_refused() {
    let (lines, _) = write(&sample(3));
    let first = &lines[0];
    let numbers = lines[1].replace("\"f\": 0.25", "\"f\": 2.5e-1");
    assert_ne!(numbers, lines[1]);
    let changed = [
        first.replace(", ", ","),
        first.replace("{\"seq\"", "{ \"seq\""),
        first.replace("}", ", \"extra\": 1}"),
        first.replace("\"actor\"", "\"actor\": null, \"x\""),
        first.replace("{\"seq\": 0", "{\"seq\": 0, \"seq\": 0"),
        first.replace("\"i\": 0", "\"i\": 100000000000000000000"),
        first.replace("\"i\": 0", "\"i\": NaN"),
        first.replace("\"i\": 0", "\"i\": -0"),
        first.replace("act0", "caf\u{e9}"),
        first.replace("act0", "\\u00E9"),
        first.replace("act0", "\\ud800"),
        first.replace("act0", "a\\/b"),
        first.replace("{\"seq\": 0", "{\"seq\": 0.0"),
        first.replace("{\"seq\": 0", "{\"seq\": true"),
        format!("{first}\r\r"),
        format!(" {first}"),
        format!("\u{feff}{first}"),
        first[..first.len() - 1].to_string(),
    ];
    for (i, line) in changed.iter().enumerate() {
        assert_ne!(line, first, "change {i} changed nothing");
        let a = read(&format!("{line}\n{}\n", lines[1]));
        assert_refused(&a, &["line_malformed:1"]);
        assert_eq!(a["brokenAt"], json!(0), "change {i}");
    }
    let a = read(&format!("{}\n{numbers}\n", lines[0]));
    assert_refused(&a, &["line_malformed:2"]);
    // A line with only a carriage return is not an empty line.
    assert_refused(&read(&format!("{first}\n\r\n")), &["line_malformed:2"]);
}

#[test]
fn a_cut_edited_or_reordered_trail_is_refused() {
    let (lines, _) = write(&sample(5));
    let whole = text(&lines);
    // Empty lines are skipped, and counted in line numbers.
    let a = read(&format!("\n\n{}\n\n", lines.join("\n\n")));
    assert_eq!(a["ok"], json!(true), "{a}");

    // A torn last line: names the line, and where the good part ends.
    let torn = format!("{}{}", text(&lines[..4]), &lines[4][..30]);
    let a = read(&torn);
    assert_refused(&a, &["line_malformed:5"]);
    assert_eq!(a["brokenAt"], json!(4));

    // One entry edited.
    let edited = whole.replace("act2", "act9");
    let a = read(&edited);
    assert_refused(&a, &["chain_broken_at_seq:2"]);
    assert_eq!(a["brokenAt"], json!(2));

    // Reordered, one taken out, one repeated.
    let mut swapped = lines.clone();
    swapped.swap(1, 2);
    assert_refused(&read(&text(&swapped)), &["chain_broken_at_seq:1"]);
    let mut gone = lines.clone();
    gone.remove(3);
    assert_refused(&read(&text(&gone)), &["chain_broken_at_seq:3"]);
    let mut twice = lines.clone();
    twice.insert(2, lines[1].clone());
    assert_refused(&read(&text(&twice)), &["chain_broken_at_seq:2"]);

    // A malformed line wins over an earlier break, as in the reference.
    let both: String = edited.split_inclusive('\n').take(4).collect();
    let both = format!("{both}{}", &lines[4][..10]);
    assert_refused(&read(&both), &["line_malformed:5"]);

    // Cut at the end, whole lines gone: the rest is a good chain by itself.
    let cut = read(&text(&lines[..3]));
    assert_eq!(cut["ok"], json!(true));
    assert_eq!(cut["provenCount"], json!(0));
    assert_eq!(read("")["state"], json!({"count": 0, "head": GENESIS_HASH}));
}

#[test]
fn the_writer_refuses_what_a_reader_would_refuse() {
    let entry = |e: Value| json!({"fn": "trailAppend", "state": null, "entry": e});
    for bad in [
        json!({"timestamp": "", "action": "a"}),
        json!({"action": "a"}),
        json!({"timestamp": "t", "action": 5}),
        json!({"timestamp": "t", "action": null}),
        json!({"timestamp": 5, "action": "a"}),
        json!({"timestamp": "t", "action": "a", "actor": 5}),
        json!({"timestamp": "t", "action": "a", "metadata": [1]}),
        json!({"timestamp": "t", "action": "a", "metadata": "x"}),
        json!({"timestamp": "t", "action": "a", "seq": 0}),
        json!({"timestamp": "t", "action": "a", "prev_hash": GENESIS_HASH}),
        json!("not an entry"),
    ] {
        refused(entry(bad));
    }
    refused(json!({"fn": "trailAppend", "entry": {"timestamp": "t", "action": "a"}, "extra": 1}));
    refused(json!({"fn": "trailAppend"}));
    // A whole number past 64 bits is refused before anything is read.
    let wide = r#"{"fn":"trailAppend","entry":{"timestamp":"t","action":"a","metadata":{"wei":100000000000000000001}}}"#;
    assert!(rules_json_text(wide.into()).is_err());
    // A state that is not a chain state.
    for state in [
        json!({"count": 1, "head": "AB".repeat(32)}),
        json!({"count": 1, "head": "ab"}),
        json!({"count": 0, "head": "ab".repeat(32)}),
        json!({"count": -1, "head": GENESIS_HASH}),
        json!({"count": 1.0, "head": "ab".repeat(32)}),
        json!({"count": 1, "head": "ab".repeat(32), "more": 1}),
        json!({"head": GENESIS_HASH}),
        json!([0, GENESIS_HASH]),
    ] {
        refused(json!({"fn": "trailAppend", "state": state,
                       "entry": {"timestamp": "t", "action": "a"}}));
    }
    // The metadata nests at most 124 levels (the entry is level 1).
    // An object that nests `levels` levels.
    let nest = |levels: usize| {
        let mut v = json!({"x": 1});
        for _ in 1..levels {
            v = json!({"x": v});
        }
        v
    };
    let a = answer(entry(
        json!({"timestamp": "t", "action": "a", "metadata": nest(124)}),
    ));
    assert!(read(a["line"].as_str().unwrap())["ok"] == json!(true));
    refused(entry(
        json!({"timestamp": "t", "action": "a", "metadata": nest(125)}),
    ));
}

#[test]
fn the_state_carries_on_after_a_text() {
    let (lines, states) = write(&sample(4));
    let tail = text(&lines[2..]);
    let a = answer(json!({"fn": "trailRead", "text": tail, "after": states[2]}));
    assert_eq!(a["ok"], json!(true), "{a}");
    assert_eq!(a["state"], states[4]);
    // Not after this state.
    let a = answer(json!({"fn": "trailRead", "text": tail, "after": states[1]}));
    assert_refused(&a, &["chain_broken_at_seq:1"]);

    // Must hold: the writer's own chain.
    let whole = text(&lines);
    let hold =
        |states: Value| answer(json!({"fn": "trailRead", "text": whole, "mustHold": states}));
    assert_eq!(hold(json!([states[2], states[4]]))["ok"], json!(true));
    assert_eq!(hold(json!([states[0]]))["ok"], json!(true));
    assert_refused(
        &hold(json!([{"count": 5, "head": "ab".repeat(32)}])),
        &["truncated"],
    );
    assert_refused(
        &hold(
            json!([{"count": 2, "head": "ab".repeat(32)}, {"count": 3, "head": "cd".repeat(32)}]),
        ),
        &["head_mismatch"],
    );
    let a = answer(json!({"fn": "trailRead", "text": tail, "after": states[2],
                          "mustHold": [states[2], states[3]]}));
    assert_eq!(a["ok"], json!(true));
    // A count before `after` cannot be checked from the text.
    refused(json!({"fn": "trailRead", "text": tail, "after": states[2], "mustHold": [states[1]]}));
    refused(json!({"fn": "trailRead", "text": tail, "mustHold": states[1]}));
    refused(json!({"fn": "trailRead", "text": 5}));
    refused(json!({"fn": "trailRead", "text": "", "other": 1}));
}

// ---------------------------------------------------------------------------
// Signed heads
// ---------------------------------------------------------------------------

#[test]
fn a_signed_head_shows_a_cut_and_an_edit() {
    let keeper = Keeper::web(7, "keeper.example");
    let (lines, states) = write(&sample(4));
    let whole = text(&lines);
    let head = keeper.head(&states[4]);
    let raw = STANDARD.encode(keeper.pair.public_key());
    let jwk = json!({"kty": "OKP", "crv": "Ed25519",
                     "x": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(keeper.pair.public_key())});
    for key in [
        keeper.multikey(),
        json!(raw),
        jwk.clone(),
        json!(jwk.to_string()),
    ] {
        let a = with_head(&whole, &head, key);
        assert_eq!(a["ok"], json!(true), "{a}");
        assert_eq!(a["provenCount"], json!(4));
        assert_eq!(a["state"], states[4]);
    }
    let key = || keeper.multikey();
    // Entries after the head are fine; the head still covers 4.
    let more = format!("{whole}{}\n", write(&sample(5)).0[4]);
    let a = with_head(&more, &head, key());
    assert_eq!(
        (a["ok"].clone(), a["provenCount"].clone()),
        (json!(true), json!(4)),
        "{a}"
    );
    // Cut at the end, or the whole file gone.
    assert_refused(&with_head(&text(&lines[..3]), &head, key()), &["truncated"]);
    assert_refused(&with_head("", &head, key()), &["truncated"]);
    // One entry edited and every later hash redone: a good chain, another head.
    let mut forged = sample(4);
    forged[1]["action"] = json!("forged");
    let (forged, _) = write(&forged);
    let a = read(&text(&forged));
    assert_eq!(a["ok"], json!(true));
    assert_refused(&with_head(&text(&forged), &head, key()), &["head_mismatch"]);
    // An edit that breaks the chain, with the head.
    assert_refused(
        &with_head(&whole.replace("act1", "act7"), &head, key()),
        &["chain_broken_at_seq:1"],
    );
    // An older head with an older copy passes: keep the newest head.
    let old = keeper.head(&states[2]);
    let a = with_head(&text(&lines[..2]), &old, key());
    assert_eq!(
        (a["ok"].clone(), a["provenCount"].clone()),
        (json!(true), json!(2))
    );
    // A head of an empty trail.
    let empty = keeper.head(&states[0]);
    let a = with_head("", &empty, key());
    assert_eq!(
        (a["ok"].clone(), a["provenCount"].clone()),
        (json!(true), json!(0))
    );
}

#[test]
fn a_head_must_be_signed_by_the_party_it_names() {
    let keeper = Keeper::web(7, "keeper.example");
    let stranger = Keeper::web(9, "stranger.example");
    let (lines, states) = write(&sample(2));
    let whole = text(&lines);
    let head = keeper.head(&states[2]);
    // The wrong key.
    assert_refused(
        &with_head(&whole, &head, stranger.multikey()),
        &["head_proof_invalid"],
    );
    // Another party's name on the head.
    let renamed = edit(&head, |h| h["signedBy"] = json!(stranger.did));
    assert_refused(
        &with_head(&whole, &renamed, keeper.multikey()),
        &["head_proof_not_by_signer"],
    );
    // A changed count: the signature no longer holds.
    let recounted = edit(&head, |h| h["count"] = json!(1));
    assert_refused(
        &with_head(&whole, &recounted, keeper.multikey()),
        &["head_proof_invalid", "head_mismatch"],
    );
    // A did:key holds its one key: no other key signs for it.
    let k = Keeper::key(11);
    let kh = k.head(&states[2]);
    assert_eq!(with_head(&whole, &kh, k.multikey())["ok"], json!(true));
    assert_refused(
        &with_head(&whole, &kh, stranger.multikey()),
        &["head_proof_invalid"],
    );
    // A proof for another purpose.
    let purpose = edit(&head, |h| {
        h["proof"]["proofPurpose"] = json!("authentication")
    });
    assert_refused(
        &with_head(&whole, &purpose, keeper.multikey()),
        &["head_proof_not_by_signer"],
    );
    // A proof value that is not a signature.
    let garbled = edit(&head, |h| h["proof"]["proofValue"] = json!("z111"));
    assert_refused(
        &with_head(&whole, &garbled, keeper.multikey()),
        &["head_proof_error:ValueError"],
    );
    // A key that is not a key.
    for key in [
        json!("zzz"),
        json!("AAAA"),
        json!({"kty": "OKP"}),
        json!(5),
        json!(STANDARD.encode([0u8; 32])),
    ] {
        assert_refused(&with_head(&whole, &head, key), &["head_proof_invalid"]);
    }
    // No proof at all.
    let bare = edit(&head, |h| {
        h.as_object_mut().unwrap().remove("proof");
    });
    assert_refused(
        &with_head(&whole, &bare, keeper.multikey()),
        &["head_proof_invalid"],
    );
}

#[test]
fn a_head_that_is_not_a_head() {
    let keeper = Keeper::web(7, "keeper.example");
    let (lines, states) = write(&sample(2));
    let whole = text(&lines);
    let head = keeper.head(&states[2]);
    for bad in [
        "not json".to_string(),
        "[]".to_string(),
        head.replace("VouchAuditTrailHead", "VouchAuditTrailExport"),
        edit(&head, |h| h["count"] = json!(-1)),
        edit(&head, |h| h["count"] = json!(2.0)),
        edit(&head, |h| h["count"] = json!("2")),
        edit(&head, |h| h["head"] = json!(5)),
        head.replacen("\"count\":2", "\"count\":2,\"count\":2", 1),
    ] {
        assert_ne!(bad, head);
        assert_refused(
            &with_head(&whole, &bad, keeper.multikey()),
            &["head_malformed"],
        );
    }
    // A head is never taken unchecked, and a key alone means nothing.
    refused(json!({"fn": "trailRead", "text": whole, "signedHead": head}));
    refused(json!({"fn": "trailRead", "text": whole, "signedHead": head, "publicKey": null}));
    refused(json!({"fn": "trailRead", "text": whole, "publicKey": keeper.multikey()}));
    refused(
        json!({"fn": "trailRead", "text": whole, "signedHead": serde_json::from_str::<Value>(&head).unwrap(),
                   "publicKey": keeper.multikey()}),
    );
    // The Rust call.
    let want = ChainState {
        count: 2,
        head: states[2]["head"].as_str().unwrap().into(),
    };
    assert_eq!(
        audit_trail::check_head(&head, &keeper.pair.public_key()),
        Ok(want)
    );
    assert_eq!(
        audit_trail::check_head(&head, &[1u8; 31]),
        Err(vec!["head_proof_invalid".to_string()])
    );
    assert_eq!(
        audit_trail::check_head("{}", &keeper.pair.public_key()),
        Err(vec!["head_malformed".to_string()])
    );
}

#[test]
fn an_unsigned_record_is_handed_back_for_the_host_to_sign() {
    let keeper = Keeper::web(7, "keeper.example");
    let mut signer = keeper.signer();
    signer["seed"] = Value::Null;
    let (lines, states) = write(&sample(1));
    let a = answer(json!({"fn": "signedHead", "state": states[1], "signer": signer}));
    assert_eq!(a["signed"], json!(false));
    let doc: Value = serde_json::from_str(a["document"].as_str().unwrap()).unwrap();
    assert!(doc.get("proof").is_none());
    assert_refused(
        &with_head(
            &text(&lines),
            a["document"].as_str().unwrap(),
            keeper.multikey(),
        ),
        &["head_proof_invalid"],
    );
    let mut no_seed = keeper.signer();
    no_seed.as_object_mut().unwrap().remove("seed");
    let a = answer(json!({"fn": "signedExport", "text": text(&lines), "signer": no_seed}));
    assert_eq!(a["signed"], json!(false));
}

#[test]
fn the_signer_must_be_who_it_says() {
    let keeper = Keeper::web(7, "keeper.example");
    let state = json!({"count": 0, "head": GENESIS_HASH});
    let k = Keeper::key(11);
    let other = Keeper::key(12);
    let mut bad = Vec::new();
    for (name, value) in [
        ("verificationMethod", json!("did:web:other.example#key-1")),
        ("verificationMethod", json!(5)),
        ("did", json!("")),
        ("did", json!(null)),
        ("created", json!("yesterday")),
        ("created", json!("2026-07-01")),
        ("seed", json!(STANDARD.encode([1u8; 31]))),
        ("seed", json!("not base64!")),
        ("seed", json!(5)),
        ("extra", json!(1)),
    ] {
        let mut s = keeper.signer();
        s[name] = value;
        bad.push(s);
    }
    // A did:key signer whose seed is another key.
    let mut s = k.signer();
    s["seed"] = json!(STANDARD.encode(other.pair.seed()));
    bad.push(s);
    let mut s = k.signer();
    s["verificationMethod"] = json!(format!("{}#key-2", k.did));
    bad.push(s);
    bad.push(json!("did:web:keeper.example"));
    for signer in bad {
        refused(json!({"fn": "signedHead", "state": state, "signer": signer}));
        refused(
            json!({"fn": "buildOversight", "signer": signer, "reviewer": "r",
                       "actionRef": "a", "decision": "approved"}),
        );
    }
    // did:key and its #key-1 name both sign.
    let mut s = k.signer();
    s["verificationMethod"] = json!(format!("{}#key-1", k.did));
    answer(json!({"fn": "signedHead", "state": state, "signer": s}));
}

// ---------------------------------------------------------------------------
// Signed exports
// ---------------------------------------------------------------------------

fn export(keeper: &Keeper, text: &str) -> String {
    let a = answer(json!({"fn": "signedExport", "text": text, "signer": keeper.signer()}));
    assert_eq!(a["signed"], json!(true));
    a["document"].as_str().unwrap().to_string()
}

fn verify_export(document: &str, key: Value) -> Value {
    answer(json!({"fn": "verifyExport", "document": document, "publicKey": key}))
}

#[test]
fn a_signed_export_holds_the_whole_trail() {
    let keeper = Keeper::web(7, "keeper.example");
    let (lines, states) = write(&sample(3));
    let doc = export(&keeper, &text(&lines));
    let a = verify_export(&doc, keeper.multikey());
    assert_eq!(a["ok"], json!(true), "{a}");
    assert_eq!(a["state"], states[3]);
    let empty = export(&keeper, "");
    assert_eq!(verify_export(&empty, keeper.multikey())["state"], states[0]);
    // Every part is checked.
    let stranger = Keeper::web(9, "stranger.example");
    assert_refused(
        &verify_export(&doc, stranger.multikey()),
        &["proof_invalid"],
    );
    let changed = edit(&doc, |d| d["entries"][1]["action"] = json!("act7"));
    assert_refused(
        &verify_export(&changed, keeper.multikey()),
        &["proof_invalid", "chain_broken_at_seq:1"],
    );
    let recount = edit(&doc, |d| d["count"] = json!(2));
    assert_refused(
        &verify_export(&recount, keeper.multikey()),
        &["proof_invalid", "count_mismatch"],
    );
    let rehead = edit(&doc, |d| d["head"] = json!(states[2]["head"]));
    assert_refused(
        &verify_export(&rehead, keeper.multikey()),
        &["proof_invalid", "head_mismatch"],
    );
    let extra = edit(&doc, |d| d["entries"][0]["note"] = json!("x"));
    assert_refused(
        &verify_export(&extra, keeper.multikey()),
        &["proof_invalid", "entry_malformed:0"],
    );
    let null = edit(&doc, |d| d["entries"][2]["actor"] = Value::Null);
    assert_refused(
        &verify_export(&null, keeper.multikey()),
        &["proof_invalid", "entry_malformed:2"],
    );
    let renamed = edit(&doc, |d| d["exportedBy"] = json!(stranger.did));
    assert_refused(
        &verify_export(&renamed, keeper.multikey()),
        &["proof_not_by_signer"],
    );
    // Other records are not exports.
    let head = keeper.head(&states[3]);
    assert_refused(
        &verify_export(&head, keeper.multikey()),
        &["not_a_trail_export"],
    );
    let retyped = edit(&doc, |d| d["type"] = json!(["VouchAuditTrailExport"]));
    assert_refused(
        &verify_export(&retyped, keeper.multikey()),
        &["not_a_trail_export"],
    );
    let listless = edit(&doc, |d| d["entries"] = json!({}));
    assert_refused(
        &verify_export(&listless, keeper.multikey()),
        &["manifest_malformed"],
    );
    let gone = edit(&doc, |d| {
        d.as_object_mut().unwrap().remove("entries");
    });
    assert_refused(
        &verify_export(&gone, keeper.multikey()),
        &["manifest_malformed"],
    );
    assert_refused(
        &verify_export("[1]", keeper.multikey()),
        &["manifest_malformed"],
    );
    refused(json!({"fn": "verifyExport", "document": doc}));
    // Only a whole, good trail is exported.
    refused(
        json!({"fn": "signedExport", "text": text(&lines).replace("act1", "act7"),
                   "signer": keeper.signer()}),
    );
    refused(json!({"fn": "signedExport", "text": &text(&lines)[..40], "signer": keeper.signer()}));
}

#[test]
fn the_deepest_entry_still_exports() {
    let keeper = Keeper::web(7, "keeper.example");
    let mut v = json!(1);
    for _ in 0..123 {
        v = json!([v]);
    }
    let (lines, _) = write(&[json!({"timestamp": "t", "action": "a", "metadata": {"m": v}})]);
    let doc = export(&keeper, &text(&lines));
    assert_eq!(verify_export(&doc, keeper.multikey())["ok"], json!(true));
}

// ---------------------------------------------------------------------------
// Human oversight
// ---------------------------------------------------------------------------

#[test]
fn an_oversight_record_says_who_signed_it() {
    let reviewer = Keeper::web(7, "reviewer.example");
    let build = |who: &str, note: Value| {
        let a = answer(
            json!({"fn": "buildOversight", "signer": reviewer.signer(), "reviewer": who,
                              "actionRef": "b48b3a6a", "decision": "approved", "note": note}),
        );
        assert_eq!(a["signed"], json!(true));
        a["document"].as_str().unwrap().to_string()
    };
    let verify = |doc: &str, key: Value| {
        answer(json!({"fn": "verifyOversight", "document": doc, "publicKey": key}))
    };
    let own = build(&reviewer.did, json!("looked at it"));
    let a = verify(&own, reviewer.multikey());
    assert_eq!(
        (a["ok"].clone(), a["issuerIsReviewer"].clone()),
        (json!(true), json!(true))
    );
    let other = build("did:web:someone.example", json!(""));
    let doc: Value = serde_json::from_str(&other).unwrap();
    assert!(doc["credentialSubject"].get("note").is_none());
    assert_eq!(doc["validFrom"], json!(SIGNED_AT));
    let a = verify(&other, reviewer.multikey());
    assert_eq!(
        (a["ok"].clone(), a["issuerIsReviewer"].clone()),
        (json!(true), json!(false))
    );

    let stranger = Keeper::web(9, "stranger.example");
    let a = verify(&own, stranger.multikey());
    assert_eq!(
        (a["ok"].clone(), a["reasons"].clone()),
        (json!(false), json!(["proof_invalid"]))
    );
    assert_eq!(a["issuerIsReviewer"], json!(false));
    let renamed = edit(&own, |d| d["issuer"] = json!(stranger.did));
    assert_eq!(
        verify(&renamed, reviewer.multikey())["reasons"],
        json!(["proof_not_by_signer"])
    );
    let issuer_object = edit(&own, |d| d["issuer"] = json!({"id": stranger.did}));
    assert_eq!(
        verify(&issuer_object, reviewer.multikey())["reasons"],
        json!(["proof_not_by_signer"])
    );
    // Other records are not oversight records.
    let (lines, states) = write(&sample(1));
    let keeper_head = reviewer.head(&states[1]);
    assert_eq!(
        verify(&keeper_head, reviewer.multikey())["reasons"],
        json!(["not_an_oversight_attestation"])
    );
    let exported = export(&reviewer, &text(&lines));
    assert_eq!(verify(&exported, reviewer.multikey())["ok"], json!(false));
    let hollow = edit(&own, |d| d["credentialSubject"] = json!({}));
    assert_eq!(
        verify(&hollow, reviewer.multikey())["reasons"],
        json!(["oversight_malformed"])
    );
    assert_eq!(
        verify("x", reviewer.multikey())["reasons"],
        json!(["oversight_malformed"])
    );
    refused(json!({"fn": "verifyOversight", "document": own}));
    // What the builder refuses.
    for (name, value) in [
        ("reviewer", json!("")),
        ("decision", json!(null)),
        ("actionRef", json!(5)),
        ("reviewedAt", json!("soon")),
        ("note", json!(5)),
        ("more", json!(1)),
    ] {
        let mut req = json!({"fn": "buildOversight", "signer": reviewer.signer(), "reviewer": "r",
                             "actionRef": "a", "decision": "approved"});
        req[name] = value;
        refused(req);
    }
    let a = answer(
        json!({"fn": "buildOversight", "signer": reviewer.signer(), "reviewer": "r",
                          "actionRef": "a", "decision": "approved", "reviewedAt": "2026-06-30T09:00:00Z"}),
    );
    let doc: Value = serde_json::from_str(a["document"].as_str().unwrap()).unwrap();
    assert_eq!(doc["validFrom"], json!("2026-06-30T09:00:00Z"));
}

// ---------------------------------------------------------------------------
// No yes by mistake
// ---------------------------------------------------------------------------

/// Whether an answer holds a yes that a wrapper could act on.
fn says_yes(value: &Value) -> bool {
    match value {
        Value::Object(members) => members.iter().any(|(name, v)| {
            ([
                "ok",
                "valid",
                "allowed",
                "verified",
                "signed",
                "issuerIsReviewer",
            ]
            .contains(&name.as_str())
                && v == &json!(true))
                || says_yes(v)
        }),
        Value::Array(items) => items.iter().any(says_yes),
        _ => false,
    }
}

#[test]
fn a_rule_with_nothing_to_work_on_never_says_yes() {
    let rules = [
        "trailAppend",
        "trailRead",
        "signedHead",
        "signedExport",
        "verifyExport",
        "buildOversight",
        "verifyOversight",
    ];
    for name in rules {
        let mut requests = vec![json!({ "fn": name })];
        for odd in [
            json!(null),
            json!(true),
            json!(1),
            json!([]),
            json!({}),
            json!(""),
        ] {
            requests.push(
                json!({"fn": name, "ok": odd, "valid": odd, "publicKey": odd,
                                 "text": odd, "state": odd}),
            );
            requests
                .push(json!({"fn": name, "publicKey": odd, "document": odd, "signedHead": odd}));
            requests.push(json!({"fn": name, "document": odd, "publicKey": "z6Mk"}));
        }
        for request in requests {
            if let Ok(a) = call(request.clone()) {
                assert!(!says_yes(&a), "{request} got {a}");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Random cases answered by Python
// ---------------------------------------------------------------------------

/// What the core says of one line after a state: "ok", "malformed" or
/// "broken".
fn core_reads(line: &str, count: u64, head: &str) -> String {
    let after = if count == 0 {
        Value::Null
    } else {
        json!({"count": count, "head": head})
    };
    let a = answer(json!({"fn": "trailRead", "text": line, "after": after}));
    if a["ok"] == json!(true) {
        return "ok".into();
    }
    let reasons = reasons(&a);
    assert_eq!(reasons.len(), 1, "{a}");
    if reasons[0].starts_with("line_malformed:") {
        "malformed".into()
    } else {
        assert!(reasons[0].starts_with("chain_broken_at_seq:"), "{a}");
        "broken".into()
    }
}

/// A line Python reads and then fails to hash: a NaN, an infinity or a lone
/// surrogate. The core's reader refuses it before. Both refuse.
fn python_hashes_late(line: &str) -> bool {
    let not_a_number = ["NaN", "Infinity"].iter().any(|w| {
        line.match_indices(w)
            .any(|(i, _)| !line[..i].ends_with('"') && !line[i + w.len()..].starts_with('"'))
    });
    not_a_number || has_lone_surrogate(line)
}

/// Whether a JSON text holds a `\uXXXX` escape of a surrogate that is not
/// one half of a pair.
fn has_lone_surrogate(text: &str) -> bool {
    let units: Vec<Option<u16>> = text
        .match_indices("\\u")
        .map(|(i, _)| {
            let escaped = text[..i].chars().rev().take_while(|c| *c == '\\').count() % 2 == 1;
            text.get(i + 2..i + 6)
                .filter(|_| !escaped)
                .and_then(|h| u16::from_str_radix(h, 16).ok())
        })
        .collect();
    let at = |i: usize| -> Option<(usize, u16)> {
        let (pos, _) = text.match_indices("\\u").nth(i)?;
        Some((pos, units[i]?))
    };
    for i in 0..units.len() {
        let Some((pos, u)) = at(i) else { continue };
        let high = (0xD800..0xDC00).contains(&u);
        let low = (0xDC00..0xE000).contains(&u);
        let next_low =
            at(i + 1).is_some_and(|(p, n)| p == pos + 6 && (0xDC00..0xE000).contains(&n));
        let prev_high =
            i > 0 && at(i - 1).is_some_and(|(p, n)| p + 6 == pos && (0xD800..0xDC00).contains(&n));
        if (high && !next_low) || (low && !prev_high) {
            return true;
        }
    }
    false
}

#[test]
fn the_lone_surrogate_finder_finds_only_lone_ones() {
    assert!(!has_lone_surrogate(r#""\ud83d\ude00""#));
    assert!(has_lone_surrogate(r#""\ud800""#));
    assert!(has_lone_surrogate(r#""\ude00x""#));
    assert!(has_lone_surrogate(r#""\ud800\ud83d\ude00""#));
    assert!(!has_lone_surrogate(r#""\\ud800""#));
    assert!(!python_hashes_late(r#"{"a": "NaN"}"#));
    assert!(python_hashes_late(r#"{"a": NaN}"#));
}

#[test]
#[ignore = "needs VOUCH_TRAIL_CASES, a file of cases made by the Python reference"]
fn python_reference_cases() {
    let path = std::env::var("VOUCH_TRAIL_CASES").expect("VOUCH_TRAIL_CASES");
    let cases: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut differences = Vec::new();

    // Appending: the same line and hash, or both refuse.
    let (mut appended, mut refusals) = (0, 0);
    for chain in cases["appends"].as_array().unwrap() {
        for case in chain.as_array().unwrap() {
            let request = case["request"].as_str().unwrap();
            let ours = rules_json_text(request.to_string());
            match (&ours, case.get("line")) {
                (Ok(a), Some(line)) if &a["line"] == line && a["entryHash"] == case["hash"] => {
                    appended += 1
                }
                (Err(_), None) => refusals += 1,
                _ => differences.push(format!(
                    "append {request:.200}: core {ours:?}, python {case:.300}"
                )),
            }
        }
    }

    // Reading one line after a state.
    let (mut same, mut late) = (0, 0);
    for case in cases["reads"].as_array().unwrap() {
        let line = case["line"].as_str().unwrap();
        let want = case["want"].as_str().unwrap();
        let ours = core_reads(
            line,
            case["count"].as_u64().unwrap(),
            case["head"].as_str().unwrap(),
        );
        if ours == want {
            same += 1;
        } else if want == "broken" && ours == "malformed" && python_hashes_late(line) {
            late += 1;
        } else {
            differences.push(format!(
                "read {line:?} after {}: core {ours}, python {want}",
                case["count"]
            ));
        }
    }

    // Records Python signed, checked by the core.
    let mut signed = 0;
    for case in cases["signed"].as_array().unwrap() {
        let key = case["key"].clone();
        let doc = case["doc"].as_str().unwrap();
        let (ok, reasons_got) = match case["kind"].as_str().unwrap() {
            "head" => {
                let a = with_head(case["text"].as_str().unwrap(), doc, key);
                if a["ok"] == json!(true) {
                    let count = serde_json::from_str::<Value>(doc).unwrap()["count"].clone();
                    assert_eq!(a["provenCount"], count);
                }
                (a["ok"].clone(), Some(a["reasons"].clone()))
            }
            "export" => {
                let a = verify_export(doc, key);
                (a["ok"].clone(), Some(a["reasons"].clone()))
            }
            _ => {
                let a = answer(json!({"fn": "verifyOversight", "document": doc, "publicKey": key}));
                (a["ok"].clone(), None)
            }
        };
        let agrees = ok == case["ok"] && reasons_got.as_ref().is_none_or(|r| *r == case["reasons"]);
        if agrees {
            signed += 1;
        } else {
            differences.push(format!(
                "{} {doc:.200}: core {ok} {reasons_got:?}, python {} {}",
                case["kind"], case["ok"], case["reasons"]
            ));
        }
    }

    // Records the core signs are the records Python signs, byte for byte
    // once read.
    let mut made = 0;
    for case in cases["made"].as_array().unwrap() {
        let signer = case["signer"].clone();
        let python = &case["python"];
        let state = json!({"count": case["count"], "head": case["head"]});
        let doc =
            |a: Value| serde_json::from_str::<Value>(a["document"].as_str().unwrap()).unwrap();
        let head = doc(answer(
            json!({"fn": "signedHead", "state": state, "signer": signer}),
        ));
        let exported = doc(answer(
            json!({"fn": "signedExport", "text": case["text"], "signer": signer}),
        ));
        let over = doc(answer(
            json!({"fn": "buildOversight", "signer": signer, "reviewer": case["reviewer"],
                                     "actionRef": case["actionRef"], "decision": case["decision"],
                                     "note": case["note"]}),
        ));
        for (name, ours) in [("head", head), ("export", exported), ("oversight", over)] {
            if ours == python[name] {
                made += 1;
            } else {
                differences.push(format!(
                    "made {name}: core {ours:.300}, python {:.300}",
                    python[name]
                ));
            }
        }
    }

    eprintln!(
        "appended {appended}, both refused {refusals}, reads alike {same}, \
         reads refused by both in another way {late}, signed checks alike {signed}, \
         records alike {made}, differences {}",
        differences.len()
    );
    for d in differences.iter().take(20) {
        eprintln!("{d}");
    }
    assert!(differences.is_empty());
}
