//! The audit trail's file, through its JSON rules: `open`, `append`, `read`
//! and `truncateTornTail`.
//!
//! Each test makes its own folder. The trail written here must be the same
//! file the Python reference writes, byte for byte, and every change to it
//! that the chain or the writer can see must be refused with nothing written.

#![cfg(all(feature = "trail-file", unix))]

mod common;
use common::ed25519_only;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use vouch_core::data_integrity::{sign, BuildProofOptions};
use vouch_core::keys::Ed25519KeyPair;
use vouch_core::trail_file::rules_json;

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// The lines the Python reference writes for [`first_three`], with their
/// newlines.
const PYTHON_LINES: [&str; 3] = [
    r#"{"seq": 0, "timestamp": "2026-06-14T00:00:00Z", "action": "ALLOWED", "actor": "did:web:agent.example.com", "resource": "read_file", "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000", "entry_hash": "9469586cff2015643fe187b26a6cb3b362d1ab1a97472b013e7ab0b08021fd26"}"#,
    r#"{"seq": 1, "timestamp": "2026-06-14T00:00:01Z", "action": "BLOCKED", "actor": "did:web:agent.example.com", "resource": "run_command", "decision": "not_trusted", "prev_hash": "9469586cff2015643fe187b26a6cb3b362d1ab1a97472b013e7ab0b08021fd26", "entry_hash": "693faecfc32038de0760024f21c4dd24ac3f6bbd2ca886f930a2b7a1c7ca55bb"}"#,
    r#"{"seq": 2, "timestamp": "2026-06-14T00:00:02Z", "action": "charge", "resource": "invoices/42", "decision": "allowed", "metadata": {"amount": 12.5, "note": "caf\u00e9 \u2615 \"quoted\" \n\t\u0001\u007f", "tiny": 1e-07, "big": 1e+16, "n": -3, "nested": {"z": [1, 2.0, true, null], "a": {}}, "emoji": "\ud83d\ude00", "max": 18446744073709551615, "min": -9223372036854775808}, "prev_hash": "693faecfc32038de0760024f21c4dd24ac3f6bbd2ca886f930a2b7a1c7ca55bb", "entry_hash": "376c903ec7374f14c9b1e48ffa88e50ee975556b03e1edbb900212f929922312"}"#,
];

fn first_three() -> [Value; 3] {
    [
        json!({
            "timestamp": "2026-06-14T00:00:00Z",
            "action": "ALLOWED",
            "actor": "did:web:agent.example.com",
            "resource": "read_file",
        }),
        json!({
            "timestamp": "2026-06-14T00:00:01Z",
            "action": "BLOCKED",
            "actor": "did:web:agent.example.com",
            "resource": "run_command",
            "decision": "not_trusted",
        }),
        json!({
            "timestamp": "2026-06-14T00:00:02Z",
            "action": "charge",
            "resource": "invoices/42",
            "decision": "allowed",
            "metadata": {
                "amount": 12.5,
                "note": "caf\u{e9} \u{2615} \"quoted\" \n\t\u{1}\u{7f}",
                "tiny": 1e-07,
                "big": 1e16,
                "n": -3,
                "nested": {"z": [1, 2.0, true, null], "a": {}},
                "emoji": "\u{1F600}",
                "max": u64::MAX,
                "min": i64::MIN,
            },
        }),
    ]
}

/// A folder of its own for one test, removed when the test ends.
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "vouch-trail-file-{}-{}-{name}",
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Folder(path)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn text(path: &Path) -> String {
    path.to_str().unwrap().to_owned()
}

fn call(request: Value) -> Result<Value, String> {
    rules_json(&ed25519_only(&request)).map_err(|e| e.to_string())
}

fn open(path: &Path) -> Result<Value, String> {
    call(json!({"fn": "open", "path": text(path)}))
}

fn open_with_head(path: &Path, head: &str, key: &str) -> Result<Value, String> {
    call(json!({"fn": "open", "path": text(path), "signedHead": head, "publicKey": key}))
}

fn file_of(answer: &Value) -> String {
    answer["file"]
        .as_str()
        .expect("an answer with a file")
        .to_owned()
}

fn append(file: &str, entry: &Value) -> Result<Value, String> {
    call(json!({"fn": "append", "file": file, "entry": entry}))
}

fn entry(n: usize) -> Value {
    json!({
        "timestamp": format!("2026-06-14T00:{:02}:{:02}Z", n / 60 % 60, n % 60),
        "action": format!("act-{n}"),
        "actor": "did:web:agent.example.com",
    })
}

/// Write `n` entries to a new trail at `path`; the file text after the last.
fn write_trail(path: &Path, n: usize) -> String {
    let mut file = file_of(&open(path).unwrap());
    for i in 0..n {
        file = file_of(&append(&file, &entry(i)).unwrap());
    }
    file
}

fn count(answer: &Value) -> u64 {
    answer["state"]["count"].as_u64().unwrap()
}

fn lines(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// The refusal names one of these words.
fn refused_with(answer: Result<Value, String>, words: &[&str]) -> String {
    let refusal = answer.expect_err("a refusal");
    assert!(
        words.iter().any(|w| refusal.contains(w)),
        "{refusal:?} names none of {words:?}"
    );
    refusal
}

/// A signed head, made the way the Python reference makes one.
fn signed_head(keeper: &Ed25519KeyPair, count: u64, head: &str) -> String {
    let did = keeper.did_key();
    let document = json!({
        "@context": "https://vouch-protocol.com/audit/v1",
        "type": "VouchAuditTrailHead",
        "count": count,
        "head": head,
        "signedBy": did,
        "signedAt": "2026-06-14T01:00:00Z",
    });
    let method = format!("{did}#{}", did.trim_start_matches("did:key:"));
    sign(
        &document,
        &keeper.seed(),
        &BuildProofOptions::new(method, "2026-06-14T01:00:00Z"),
    )
    .unwrap()
    .to_string()
}

fn key_of(keeper: &Ed25519KeyPair) -> String {
    STANDARD.encode(keeper.public_key())
}

// ---------------------------------------------------------------------------
// Writing
// ---------------------------------------------------------------------------

#[test]
fn writes_the_lines_python_writes() {
    let folder = Folder::new("python-lines");
    let path = folder.join("trail.jsonl");
    let opened = open(&path).unwrap();
    assert_eq!(opened["state"], json!({"count": 0, "head": GENESIS}));
    assert_eq!(opened["provenCount"], 0);
    assert!(!path.exists(), "open made a file");

    let mut file = file_of(&opened);
    for (i, e) in first_three().iter().enumerate() {
        let answer = append(&file, e).unwrap();
        assert_eq!(answer["line"], PYTHON_LINES[i]);
        let hash = &PYTHON_LINES[i][PYTHON_LINES[i].len() - 66..PYTHON_LINES[i].len() - 2];
        assert_eq!(answer["entryHash"], hash);
        assert_eq!(answer["state"], json!({"count": i + 1, "head": hash}));
        file = file_of(&answer);
    }
    let want: String = PYTHON_LINES.iter().map(|l| format!("{l}\n")).collect();
    assert_eq!(fs::read_to_string(&path).unwrap(), want);

    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o077, 0, "a new trail is for its owner only");
}

#[test]
fn opening_again_continues_the_chain() {
    let folder = Folder::new("reopen");
    let path = folder.join("trail.jsonl");
    write_trail(&path, 3);
    let again = open(&path).unwrap();
    assert_eq!(count(&again), 3);
    let answer = append(&file_of(&again), &entry(3)).unwrap();
    assert!(answer["line"].as_str().unwrap().starts_with("{\"seq\": 3,"));
    assert_eq!(count(&open(&path).unwrap()), 4);
}

#[test]
fn a_python_file_with_its_last_newline_missing_goes_on() {
    let folder = Folder::new("no-newline");
    let path = folder.join("trail.jsonl");
    fs::write(&path, format!("{}\n{}", PYTHON_LINES[0], PYTHON_LINES[1])).unwrap();
    let opened = open(&path).unwrap();
    assert_eq!(count(&opened), 2);
    let removed = call(json!({"fn": "truncateTornTail", "path": text(&path)})).unwrap();
    assert_eq!(removed, json!({"removed": 0}));
    append(&file_of(&opened), &first_three()[2]).unwrap();
    let want: String = PYTHON_LINES.iter().map(|l| format!("{l}\n")).collect();
    assert_eq!(fs::read_to_string(&path).unwrap(), want);
}

#[test]
fn empty_lines_are_passed_over() {
    let folder = Folder::new("empty-lines");
    let path = folder.join("trail.jsonl");
    fs::write(
        &path,
        format!("\n{}\n\n\n{}\n\n", PYTHON_LINES[0], PYTHON_LINES[1]),
    )
    .unwrap();
    let opened = open(&path).unwrap();
    assert_eq!(count(&opened), 2);
    append(&file_of(&opened), &entry(2)).unwrap();
    assert_eq!(count(&open(&path).unwrap()), 3);
}

#[test]
fn two_writers_take_turns() {
    let folder = Folder::new("turns");
    let path = folder.join("trail.jsonl");
    let mut a = file_of(&open(&path).unwrap());
    let mut b = file_of(&open(&path).unwrap());
    for i in 0..10 {
        let answer = append(&a, &entry(2 * i)).unwrap();
        assert_eq!(count(&answer), 2 * i as u64 + 1);
        a = file_of(&answer);
        let answer = append(&b, &entry(2 * i + 1)).unwrap();
        assert_eq!(count(&answer), 2 * i as u64 + 2);
        b = file_of(&answer);
    }
    assert_eq!(count(&open(&path).unwrap()), 20);
    assert_eq!(lines(&path).len(), 20);
}

#[test]
fn a_refused_entry_writes_nothing() {
    let folder = Folder::new("bad-entry");
    let path = folder.join("trail.jsonl");
    let fresh = file_of(&open(&path).unwrap());
    for bad in [
        json!({"timestamp": "2026-06-14T00:00:00Z"}),
        json!({"timestamp": "2026-06-14T00:00:00Z", "action": 5}),
        json!({"timestamp": "2026-06-14T00:00:00Z", "action": null}),
        json!({"timestamp": 5, "action": "a"}),
        json!({"timestamp": "2026-06-14T00:00:00Z", "action": "a", "actor": 5}),
        json!({"timestamp": "2026-06-14T00:00:00Z", "action": "a", "metadata": [1]}),
        json!({"timestamp": "2026-06-14T00:00:00Z", "action": "a", "seq": 9}),
        json!({"timestamp": "2026-06-14T00:00:00Z", "action": "a", "entry_hash": GENESIS}),
        json!("a"),
        Value::Null,
    ] {
        assert!(append(&fresh, &bad).is_err(), "{bad}");
        assert!(!path.exists(), "{bad} made a file");
    }
    let written = write_trail(&path, 2);
    let before = fs::read(&path).unwrap();
    assert!(append(&written, &json!({"action": "a"})).is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn a_bad_file_text_is_refused_and_writes_nothing() {
    let folder = Folder::new("bad-file-text");
    let path = folder.join("trail.jsonl");
    let file = write_trail(&path, 2);
    let before = fs::read(&path).unwrap();
    let value: Value = serde_json::from_str(&file).unwrap();
    let mut changed = Vec::new();
    for (name, new) in [
        ("count", json!(1)),
        ("count", json!(3)),
        ("head", json!(GENESIS)),
        ("version", json!(1)),
        ("tailHash", json!("zz")),
        ("size", json!(0)),
        ("path", json!(text(&folder.join("other.jsonl")))),
        ("exists", json!(false)),
        ("openedCount", json!(5)),
        ("identity", json!([1, 2])),
        ("lastHash", json!("zz")),
    ] {
        let mut v = value.clone();
        v[name] = new;
        changed.push(v.to_string());
    }
    let mut extra = value.clone();
    extra["more"] = json!(1);
    changed.push(extra.to_string());
    let mut fewer = value.clone();
    fewer.as_object_mut().unwrap().remove("seen");
    changed.push(fewer.to_string());
    changed.extend(["".into(), "{}".into(), "not json".into(), "[1]".into()]);
    for bad in &changed {
        assert!(append(bad, &entry(2)).is_err(), "{bad} was taken");
        assert_eq!(fs::read(&path).unwrap(), before, "{bad} changed the file");
        assert!(!folder.join("other.jsonl").exists());
    }
    for request in [
        json!({"fn": "append", "file": file, "entry": entry(2), "more": 1}),
        json!({"fn": "append", "entry": entry(2)}),
        json!({"fn": "append", "file": file}),
        json!({"fn": "append", "file": 5, "entry": entry(2)}),
        json!({"fn": "open", "path": ""}),
        json!({"fn": "open", "path": 5}),
        json!({"fn": "open", "path": "a\u{0}b"}),
        json!({"fn": "open", "path": text(&path), "more": 1}),
        json!({"fn": "no such rule", "path": text(&path)}),
        json!({"path": text(&path)}),
    ] {
        assert!(call(request.clone()).is_err(), "{request}");
        assert_eq!(
            fs::read(&path).unwrap(),
            before,
            "{request} changed the file"
        );
    }
}

#[test]
fn a_file_text_that_only_forgets_what_it_saw_reads_the_file_again() {
    let folder = Folder::new("forgets");
    let path = folder.join("trail.jsonl");
    let file = write_trail(&path, 2);
    let mut value: Value = serde_json::from_str(&file).unwrap();
    value["seen"] = Value::Null;
    let answer = append(&value.to_string(), &entry(2)).unwrap();
    assert_eq!(count(&answer), 3);
    // A text that is wrong about the last newline is caught the same way,
    // and the line still goes on its own line.
    let mut value: Value = serde_json::from_str(&file_of(&answer)).unwrap();
    value["endsNewline"] = json!(false);
    let answer = append(&value.to_string(), &entry(3)).unwrap();
    assert_eq!(count(&answer), 4);
    assert_eq!(lines(&path).len(), 4);
    assert_eq!(count(&open(&path).unwrap()), 4);
}

// ---------------------------------------------------------------------------
// A file changed behind the writer's back
// ---------------------------------------------------------------------------

#[test]
fn a_file_cut_at_the_end_is_refused_by_its_writer() {
    let folder = Folder::new("cut");
    let path = folder.join("trail.jsonl");
    let file = write_trail(&path, 3);
    let kept: String = lines(&path)[..2].iter().map(|l| format!("{l}\n")).collect();
    fs::write(&path, &kept).unwrap();
    refused_with(append(&file, &entry(3)), &["truncated"]);
    assert_eq!(fs::read_to_string(&path).unwrap(), kept);
    // Someone who reads it later sees a valid, shorter chain.
    assert_eq!(count(&open(&path).unwrap()), 2);
}

#[test]
fn a_whole_file_gone_is_refused_and_not_made_again() {
    let folder = Folder::new("gone");
    let path = folder.join("trail.jsonl");
    let file = write_trail(&path, 2);
    fs::remove_file(&path).unwrap();
    refused_with(append(&file, &entry(2)), &["gone"]);
    assert!(!path.exists());
}

#[test]
fn a_rewritten_file_is_refused() {
    let folder = Folder::new("rewritten");
    let path = folder.join("trail.jsonl");
    let file = write_trail(&path, 3);
    // Another valid chain, written into the same file.
    let other = folder.join("other.jsonl");
    let mut other_file = file_of(&open(&other).unwrap());
    for i in 0..4 {
        let mut e = entry(i);
        e["action"] = json!(format!("other-{i}"));
        other_file = file_of(&append(&other_file, &e).unwrap());
    }
    let _ = other_file;
    let before = fs::read(&other).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&path)
        .unwrap()
        .write_all(&before)
        .unwrap();
    refused_with(append(&file, &entry(3)), &["rewritten", "forked"]);
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn one_entry_edited_and_every_later_hash_redone_is_refused() {
    let folder = Folder::new("redone");
    let path = folder.join("trail.jsonl");
    let file = write_trail(&path, 3);
    // The same first entry, then a different second and third, all valid.
    let mut copy = file_of(&open(&folder.join("copy.jsonl")).unwrap());
    for i in 0..3 {
        let mut e = entry(i);
        if i > 0 {
            e["decision"] = json!("changed");
        }
        copy = file_of(&append(&copy, &e).unwrap());
    }
    let _ = copy;
    let bytes = fs::read(folder.join("copy.jsonl")).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&path)
        .unwrap()
        .write_all(&bytes)
        .unwrap();
    refused_with(append(&file, &entry(3)), &["rewritten", "forked"]);
    assert_eq!(fs::read(&path).unwrap(), bytes);
}

#[test]
fn a_file_in_the_trails_place_must_hold_the_whole_chain() {
    let folder = Folder::new("swapped");
    let path = folder.join("trail.jsonl");
    let file = write_trail(&path, 2);
    // The same bytes, in a new file moved over the path.
    let copy = folder.join("copy.jsonl");
    fs::copy(&path, &copy).unwrap();
    fs::rename(&copy, &path).unwrap();
    let file = file_of(&append(&file, &entry(2)).unwrap());
    assert_eq!(lines(&path).len(), 3);
    // Another trail, as long as this one.
    let other = folder.join("other.jsonl");
    let mut its_file = file_of(&open(&other).unwrap());
    for i in 10..13 {
        its_file = file_of(&append(&its_file, &entry(i)).unwrap());
    }
    fs::rename(&other, &path).unwrap();
    let bytes = fs::read(&path).unwrap();
    refused_with(append(&file, &entry(3)), &["rewritten or forked"]);
    assert_eq!(fs::read(&path).unwrap(), bytes);
}

#[test]
fn an_edited_entry_is_refused_by_everyone() {
    let folder = Folder::new("edited");
    let path = folder.join("trail.jsonl");
    let file = write_trail(&path, 3);
    let edited = fs::read_to_string(&path)
        .unwrap()
        .replacen("act-1", "act-9", 1);
    fs::write(&path, &edited).unwrap();
    assert!(open(&path).is_err());
    assert!(append(&file, &entry(3)).is_err());
    assert_eq!(fs::read_to_string(&path).unwrap(), edited);
    let read = call(json!({"fn": "read", "path": text(&path)})).unwrap();
    assert_eq!(read["ok"], false);
    assert_eq!(read["text"], edited);
}

#[test]
fn a_file_that_is_not_a_trail_is_never_handed_back() {
    let folder = Folder::new("not-a-trail");
    let path = folder.join("secrets.txt");
    fs::write(&path, "api_key=SECRET-VALUE-123\nline2\n").unwrap();
    let read = call(json!({"fn": "read", "path": text(&path)})).unwrap();
    assert_eq!(read["ok"], false);
    assert_eq!(read["reasons"], json!(["line_malformed:1"]));
    assert_eq!(read["text"], Value::Null);
    assert!(!read.to_string().contains("SECRET"));
}

#[test]
fn a_line_not_exactly_as_written_is_refused() {
    let folder = Folder::new("not-exact");
    let path = folder.join("trail.jsonl");
    write_trail(&path, 2);
    let good = fs::read_to_string(&path).unwrap();
    let l = lines(&path);
    for bad in [
        format!("{}\n{}\n{}\n", l[0], l[1], l[1]),
        format!("{}\n{}\n{}\n", l[0], l[0], l[1]),
        format!("{}\n", l[1]),
        format!("{}\n{}\n", l[1], l[0]),
        good.replace(", \"", ",\""),
        good.replacen("{\"seq\"", "{\"extra\": 1, \"seq\"", 1),
        good.replacen("{\"seq\": 0", "{\"seq\": 0, \"seq\": 0", 1),
        good.replacen("\"seq\": 1", "\"seq\": 1.0", 1),
        good.replacen("did:web", "did:w\\u0065b", 1),
        format!(" {good}"),
        format!("{good}x\n"),
        format!("{good}{}\n", l[1]),
    ] {
        fs::write(&path, &bad).unwrap();
        assert!(open(&path).is_err(), "{bad}");
        let read = call(json!({"fn": "read", "path": text(&path)}));
        assert!(read.map(|r| r["ok"] == false).unwrap_or(true), "{bad}");
    }
    // One carriage return at a line's end is allowed: the same entries and
    // hashes, so the same chain, and nothing more.
    fs::write(&path, &good).unwrap();
    let plain = open(&path).unwrap();
    let with_returns = good.replace('\n', "\r\n");
    fs::write(&path, &with_returns).unwrap();
    let opened = open(&path).unwrap();
    assert_eq!(opened["state"], plain["state"]);
    let read = call(json!({"fn": "read", "path": text(&path)})).unwrap();
    assert_eq!(read["ok"], true);
    assert_eq!(read["state"], plain["state"]);
    // The next entry goes on as a plain line, and every rule agrees after.
    let appended = append(&file_of(&opened), &entry(7)).unwrap();
    assert_eq!(count(&appended), count(&plain) + 1);
    let bytes = fs::read_to_string(&path).unwrap();
    assert!(
        bytes.starts_with(&with_returns),
        "the old lines stay as they were"
    );
    let added = &bytes[with_returns.len()..];
    assert!(added.ends_with('\n') && !added.contains('\r'), "{added:?}");
    assert_eq!(added.matches('\n').count(), 1);
    assert_eq!(open(&path).unwrap()["state"], appended["state"]);
    let read = call(json!({"fn": "read", "path": text(&path)})).unwrap();
    assert_eq!(read["ok"], true);
    assert_eq!(read["state"], appended["state"]);
    let removed = call(json!({"fn": "truncateTornTail", "path": text(&path)})).unwrap();
    assert_eq!(removed, json!({"removed": 0}));
    assert_eq!(fs::read_to_string(&path).unwrap(), bytes);
}

#[test]
fn a_line_from_a_program_that_skips_the_lock_is_checked() {
    let folder = Folder::new("unlocked");
    let path = folder.join("trail.jsonl");
    let file = write_trail(&path, 2);
    // A valid next line from another writer that took no lock: taken on.
    let other = write_trail(&folder.join("other.jsonl"), 3);
    let _ = other;
    let third = lines(&folder.join("other.jsonl"))[2].clone();
    let mut mine = lines(&path);
    mine.push(third.clone());
    let same_start = lines(&folder.join("other.jsonl"))[..2] == mine[..2];
    assert!(same_start, "both trails start with the same entries");
    fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(format!("{third}\n").as_bytes())
        .unwrap();
    let answer = append(&file, &entry(9)).unwrap();
    assert_eq!(count(&answer), 4);
    // A line that does not follow: refused, nothing written.
    let file = file_of(&answer);
    fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(format!("{third}\n").as_bytes())
        .unwrap();
    let before = fs::read(&path).unwrap();
    refused_with(append(&file, &entry(10)), &["broken", "verify"]);
    assert_eq!(fs::read(&path).unwrap(), before);
}

// ---------------------------------------------------------------------------
// Links and other kinds of file
// ---------------------------------------------------------------------------

#[test]
fn a_symbolic_link_is_refused_by_every_rule() {
    let folder = Folder::new("symlink");
    let real = folder.join("real.jsonl");
    write_trail(&real, 2);
    let before = fs::read(&real).unwrap();
    let link = folder.join("link.jsonl");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    refused_with(open(&link), &["symbolic link"]);
    refused_with(
        call(json!({"fn": "read", "path": text(&link)})),
        &["symbolic link"],
    );
    refused_with(
        call(json!({"fn": "truncateTornTail", "path": text(&link)})),
        &["symbolic link"],
    );
    // A writer that opened the real file sees a link put in its place.
    let file = file_of(&open(&real).unwrap());
    let moved = folder.join("moved.jsonl");
    fs::rename(&real, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &real).unwrap();
    refused_with(append(&file, &entry(2)), &["symbolic link"]);
    assert_eq!(fs::read(&moved).unwrap(), before);
    // A link where a new trail would be made: nothing is made through it.
    let fresh = folder.join("fresh.jsonl");
    let file = file_of(&open(&fresh).unwrap());
    let target = folder.join("target.jsonl");
    std::os::unix::fs::symlink(&target, &fresh).unwrap();
    assert!(append(&file, &entry(0)).is_err());
    assert!(!target.exists());
}

#[test]
fn a_hard_link_is_refused_for_writing() {
    let folder = Folder::new("hardlink");
    let path = folder.join("trail.jsonl");
    let file = write_trail(&path, 2);
    let before = fs::read(&path).unwrap();
    fs::hard_link(&path, folder.join("second-name.jsonl")).unwrap();
    refused_with(append(&file, &entry(2)), &["hard link"]);
    refused_with(open(&path), &["hard link"]);
    refused_with(
        call(json!({"fn": "truncateTornTail", "path": text(&path)})),
        &["hard link"],
    );
    assert_eq!(fs::read(&path).unwrap(), before);
    // Someone who only reads it may.
    let read = call(json!({"fn": "read", "path": text(&path)})).unwrap();
    assert_eq!(read["ok"], true);
}

#[test]
fn a_folder_or_a_pipe_is_refused_at_once() {
    let folder = Folder::new("odd");
    let dir = folder.join("dir.jsonl");
    fs::create_dir(&dir).unwrap();
    refused_with(open(&dir), &["not a regular file"]);
    let pipe = folder.join("pipe.jsonl");
    let made = std::process::Command::new("mkfifo").arg(&pipe).status();
    if !made.map(|s| s.success()).unwrap_or(false) {
        eprintln!("mkfifo is not here; the pipe case is skipped");
        return;
    }
    // Opening a pipe to read waits for a writer, so this must refuse first.
    refused_with(open(&pipe), &["not a regular file"]);
    refused_with(
        call(json!({"fn": "read", "path": text(&pipe)})),
        &["not a regular file"],
    );
    refused_with(
        call(json!({"fn": "truncateTornTail", "path": text(&pipe)})),
        &["not a regular file"],
    );
}

#[test]
fn a_file_others_may_write_is_refused_for_writing() {
    use std::os::unix::fs::PermissionsExt;
    let folder = Folder::new("mode");
    let path = folder.join("trail.jsonl");
    let file = write_trail(&path, 2);
    let before = fs::read(&path).unwrap();
    for mode in [0o666, 0o620, 0o602] {
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        refused_with(append(&file, &entry(9)), &["can be written by other users"]);
        refused_with(open(&path), &["can be written by other users"]);
        refused_with(
            call(json!({"fn": "truncateTornTail", "path": text(&path)})),
            &["can be written by other users"],
        );
        assert_eq!(fs::read(&path).unwrap(), before);
    }
    // Someone who only reads it may.
    let read = call(json!({"fn": "read", "path": text(&path)})).unwrap();
    assert_eq!(read["ok"], true);
    // Readable by others is fine for the writer.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(count(&append(&file, &entry(2)).unwrap()), 3);
}

#[test]
fn the_first_append_makes_the_file_and_it_stays() {
    let folder = Folder::new("first");
    let path = folder.join("trail.jsonl");
    let file = file_of(&open(&path).unwrap());
    assert!(!path.exists());
    let answer = append(&file, &entry(0)).unwrap();
    assert_eq!(count(&answer), 1);
    assert_eq!(lines(&path).len(), 1);
    assert_eq!(count(&open(&path).unwrap()), 1);
}

#[test]
fn a_line_too_long_is_refused_before_it_is_read() {
    let limit = vouch_core::trail_file::MAX_TRAIL_BYTES;
    let folder = Folder::new("large");
    // A sparse file: no disk space is used, and no byte in it is a newline.
    let path = folder.join("trail.jsonl");
    fs::File::create(&path).unwrap().set_len(limit + 1).unwrap();
    // One line with no end is not a trail line once it passes the limit.
    let read = call(json!({"fn": "read", "path": text(&path)})).unwrap();
    assert_eq!(read["ok"], false);
    assert_eq!(read["reasons"], json!(["line_malformed:1"]));
    assert_eq!(read["text"], Value::Null);
    refused_with(open(&path), &["longer than"]);
    refused_with(
        call(json!({"fn": "truncateTornTail", "path": text(&path)})),
        &["longer than"],
    );
    assert_eq!(fs::metadata(&path).unwrap().len(), limit + 1);
    // A file at the limit is read; it is not a trail, so it is refused as one.
    let at = folder.join("at.jsonl");
    fs::File::create(&at).unwrap().set_len(limit).unwrap();
    let read = call(json!({"fn": "read", "path": text(&at)}));
    assert!(!read.unwrap_or(json!({"ok": false}))["ok"]
        .as_bool()
        .unwrap_or(false));
}

// ---------------------------------------------------------------------------
// A crash part way through a line
// ---------------------------------------------------------------------------

#[test]
fn a_torn_last_line_stops_the_file_until_a_person_removes_it() {
    let folder = Folder::new("torn");
    let path = folder.join("trail.jsonl");
    let file = write_trail(&path, 2);
    let whole = fs::read_to_string(&path).unwrap();
    let next = append(&file_of(&open(&folder.join("x.jsonl")).unwrap()), &entry(0)).unwrap();
    let part = &next["line"].as_str().unwrap()[..40];
    fs::write(&path, format!("{whole}{part}")).unwrap();

    refused_with(open(&path), &["line 3"]);
    let before = fs::read(&path).unwrap();
    assert!(append(&file, &entry(2)).is_err());
    assert_eq!(
        fs::read(&path).unwrap(),
        before,
        "a writer wrote after a torn line"
    );

    let removed = call(json!({"fn": "truncateTornTail", "path": text(&path)})).unwrap();
    assert_eq!(removed, json!({"removed": part.len()}));
    assert_eq!(fs::read_to_string(&path).unwrap(), whole);
    assert_eq!(count(&open(&path).unwrap()), 2);
    // The writer that held the file goes on from where it was.
    assert_eq!(count(&append(&file, &entry(2)).unwrap()), 3);

    // Nothing to remove the second time.
    let again = call(json!({"fn": "truncateTornTail", "path": text(&path)})).unwrap();
    assert_eq!(again, json!({"removed": 0}));
}

#[test]
fn torn_tails_of_every_length() {
    let folder = Folder::new("torn-lengths");
    let path = folder.join("trail.jsonl");
    write_trail(&path, 1);
    let whole = fs::read_to_string(&path).unwrap();
    let line = PYTHON_LINES[2];
    for end in 1..line.len() {
        if !line.is_char_boundary(end) {
            continue;
        }
        fs::write(&path, format!("{whole}{}", &line[..end])).unwrap();
        let removed = call(json!({"fn": "truncateTornTail", "path": text(&path)})).unwrap();
        assert_eq!(removed, json!({"removed": end}), "{}", &line[..end]);
        assert_eq!(fs::read_to_string(&path).unwrap(), whole);
    }
    // Whole text that the Python reader may take as an entry: a person looks.
    for odd in [
        "NaN",
        "{\"seq\": -0, \"timestamp\": \"t\", \"action\": \"a\"}",
        "{\"seq\": 0, \"timestamp\": \"t\", \"action\": \"a\", \"n\": 1e400}",
    ] {
        fs::write(&path, format!("{whole}{odd}")).unwrap();
        assert!(
            call(json!({"fn": "truncateTornTail", "path": text(&path)})).is_err(),
            "{odd}"
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), format!("{whole}{odd}"));
    }
    // Text that is surely no entry goes, as in the reference: a value, a
    // value with more after it, and the zero bytes a crash can leave.
    for plain in [
        "[1, 2]",
        "{\"seq\": 0} x",
        "\0\0\0\0\0\0",
        "{\"seq\": 2, \"ti\0\0\0",
    ] {
        fs::write(&path, format!("{whole}{plain}")).unwrap();
        let removed = call(json!({"fn": "truncateTornTail", "path": text(&path)})).unwrap();
        assert_eq!(removed, json!({"removed": plain.len()}), "{plain:?}");
        assert_eq!(fs::read_to_string(&path).unwrap(), whole);
    }
    // A long last line, longer than one block read from the end.
    let long = format!("{{\"seq\": 1, \"timestamp\": \"{}", "x".repeat(200_000));
    fs::write(&path, format!("{whole}{long}")).unwrap();
    let removed = call(json!({"fn": "truncateTornTail", "path": text(&path)})).unwrap();
    assert_eq!(removed, json!({"removed": long.len()}));
    assert_eq!(fs::read_to_string(&path).unwrap(), whole);
    // A file that is one torn line and nothing else.
    fs::write(&path, &line[..30]).unwrap();
    let removed = call(json!({"fn": "truncateTornTail", "path": text(&path)})).unwrap();
    assert_eq!(removed, json!({"removed": 30}));
    assert_eq!(fs::read(&path).unwrap().len(), 0);
}

// ---------------------------------------------------------------------------
// Signed heads
// ---------------------------------------------------------------------------

#[test]
fn a_signed_head_proves_its_entries_and_shows_a_cut() {
    let folder = Folder::new("head");
    let path = folder.join("trail.jsonl");
    let mut file = file_of(&open(&path).unwrap());
    let mut heads = vec![GENESIS.to_string()];
    for i in 0..4 {
        let answer = append(&file, &entry(i)).unwrap();
        heads.push(answer["entryHash"].as_str().unwrap().to_owned());
        file = file_of(&answer);
    }
    let keeper = Ed25519KeyPair::from_seed(&[7u8; 32]);
    let key = key_of(&keeper);
    let at_three = signed_head(&keeper, 3, &heads[3]);

    let opened = open_with_head(&path, &at_three, &key).unwrap();
    assert_eq!(opened["provenCount"], 3);
    assert_eq!(count(&opened), 4);
    let read =
        call(json!({"fn": "read", "path": text(&path), "signedHead": at_three, "publicKey": key}))
            .unwrap();
    assert_eq!(read["ok"], true);
    assert_eq!(read["provenCount"], 3);

    // An empty trail's head proves nothing and holds.
    let empty = signed_head(&keeper, 0, GENESIS);
    assert_eq!(
        open_with_head(&path, &empty, &key).unwrap()["provenCount"],
        0
    );

    // The wrong key, a head with its count changed, a head for a longer
    // trail, a head with another hash.
    let stranger = key_of(&Ed25519KeyPair::from_seed(&[8u8; 32]));
    assert!(open_with_head(&path, &at_three, &stranger).is_err());
    let changed = at_three.replace("\"count\":3", "\"count\":2");
    assert_ne!(changed, at_three);
    assert!(open_with_head(&path, &changed, &key).is_err());
    let longer = signed_head(&keeper, 5, &heads[4]);
    refused_with(open_with_head(&path, &longer, &key), &["truncated"]);
    let other_hash = signed_head(&keeper, 3, &heads[2]);
    refused_with(open_with_head(&path, &other_hash, &key), &["head_mismatch"]);
    let empty_with_hash = signed_head(&keeper, 0, &heads[1]);
    assert!(open_with_head(&path, &empty_with_hash, &key).is_err());

    // The file cut back to two entries: the head shows it.
    let kept: String = lines(&path)[..2].iter().map(|l| format!("{l}\n")).collect();
    fs::write(&path, kept).unwrap();
    refused_with(open_with_head(&path, &at_three, &key), &["truncated"]);
    let read =
        call(json!({"fn": "read", "path": text(&path), "signedHead": at_three, "publicKey": key}))
            .unwrap();
    assert_eq!(read["ok"], false);
    assert_eq!(read["provenCount"], 0);

    // The whole file gone: the head shows that too.
    fs::remove_file(&path).unwrap();
    refused_with(open_with_head(&path, &at_three, &key), &["truncated"]);
    assert!(!path.exists());
}

#[test]
fn a_head_needs_its_key() {
    let folder = Folder::new("head-key");
    let path = folder.join("trail.jsonl");
    write_trail(&path, 1);
    let keeper = Ed25519KeyPair::from_seed(&[7u8; 32]);
    let head = signed_head(&keeper, 1, GENESIS);
    for rule in ["open", "read"] {
        for request in [
            json!({"fn": rule, "path": text(&path), "signedHead": head}),
            json!({"fn": rule, "path": text(&path), "signedHead": head, "publicKey": null}),
            json!({"fn": rule, "path": text(&path), "signedHead": head, "publicKey": "not base64!"}),
            json!({"fn": rule, "path": text(&path), "signedHead": head, "publicKey": STANDARD.encode([1u8; 31])}),
            json!({"fn": rule, "path": text(&path), "signedHead": {"count": 1}, "publicKey": key_of(&keeper)}),
            json!({"fn": rule, "path": text(&path), "signedHead": "{}", "publicKey": key_of(&keeper)}),
            json!({"fn": rule, "path": text(&path), "signedHead": "not json", "publicKey": key_of(&keeper)}),
        ] {
            // A refusal, or for a reader an answer that is not a yes.
            let answer = call(request.clone());
            assert!(
                answer
                    .map(|a| rule == "read" && a["ok"] == false && a["provenCount"] == 0)
                    .unwrap_or(true),
                "{request}"
            );
        }
    }
    let fresh = folder.join("fresh.jsonl");
    assert!(call(json!({"fn": "open", "path": text(&fresh), "signedHead": head})).is_err());
    assert!(!fresh.exists());
    // A key with no head to check is a request that cannot be meant.
    for rule in ["open", "read"] {
        let request = json!({"fn": rule, "path": text(&path), "publicKey": key_of(&keeper)});
        assert!(call(request.clone()).is_err(), "{request}");
    }
}

#[test]
fn a_minus_zero_is_written_as_python_writes_it() {
    let folder = Folder::new("minus-zero");
    let path = folder.join("trail.jsonl");
    let file = file_of(&open(&path).unwrap());
    let request = format!(
        r#"{{"fn":"append","file":{},"entry":{{"timestamp":"2026-06-14T00:00:00Z","action":"a","actor":"did:web:agent.example.com","metadata":{{"i":-0,"f":-0.0}}}}}}"#,
        json!(file)
    );
    vouch_core::trail_file::rules_json_text(request).unwrap();
    // A name given twice is refused, as every rule refuses it.
    let twice = format!(
        r#"{{"fn":"open","path":{},"path":{}}}"#,
        json!(text(&path)),
        json!(text(&path))
    );
    assert!(vouch_core::trail_file::rules_json_text(twice).is_err());
    let line = &lines(&path)[0];
    assert!(
        line.contains(r#""metadata": {"i": 0, "f": -0.0}"#),
        "{line}"
    );
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

#[test]
fn reading_gives_the_check_and_the_text() {
    let folder = Folder::new("read");
    let path = folder.join("trail.jsonl");
    write_trail(&path, 3);
    let read = call(json!({"fn": "read", "path": text(&path)})).unwrap();
    assert_eq!(read["ok"], true);
    assert_eq!(read["text"], fs::read_to_string(&path).unwrap());
    assert_eq!(count(&read), 3);
    assert_eq!(read["provenCount"], 0);
    assert!(call(json!({"fn": "read", "path": text(&folder.join("none"))})).is_err());
    fs::write(&path, b"\xff\xfe\n").unwrap();
    assert!(call(json!({"fn": "read", "path": text(&path)})).is_err());
}

/// A trail larger than the most `read` hands back as text is still written,
/// opened and checked. Only its text is left out.
#[test]
fn a_trail_of_any_size_is_written_opened_and_checked() {
    let limit = vouch_core::trail_file::MAX_TRAIL_BYTES as usize;
    let folder = Folder::new("any-size");
    let path = folder.join("trail.jsonl");
    let mut file = file_of(&open(&path).unwrap());
    let blob = "a".repeat(limit / 3 + 1_000);
    for i in 0..3 {
        let mut e = entry(i);
        e["metadata"] = json!({"blob": blob});
        let answer = append(&file, &e).unwrap();
        assert_eq!(count(&answer), i as u64 + 1);
        file = file_of(&answer);
    }
    assert!(fs::metadata(&path).unwrap().len() > limit as u64);
    assert_eq!(count(&open(&path).unwrap()), 3);
    let read = call(json!({"fn": "read", "path": text(&path)})).unwrap();
    assert_eq!(read["ok"], true, "{}", read["reasons"]);
    assert_eq!(count(&read), 3);
    assert_eq!(read["text"], Value::Null);
    assert_eq!(read["textLeftOut"], true);
    // A trail within the limit comes back with its text.
    let small = folder.join("small.jsonl");
    write_trail(&small, 2);
    let read = call(json!({"fn": "read", "path": text(&small)})).unwrap();
    assert_eq!(read["textLeftOut"], false);
    assert_eq!(read["text"], fs::read_to_string(&small).unwrap());
}

/// Who signed the head is in the answer once the head and the trail agree.
#[test]
fn reading_names_who_signed_the_head() {
    let keeper = Ed25519KeyPair::from_seed(&[9; 32]);
    let folder = Folder::new("signed-by");
    let path = folder.join("trail.jsonl");
    write_trail(&path, 2);
    let state = &open(&path).unwrap()["state"];
    let head = signed_head(&keeper, 2, state["head"].as_str().unwrap());
    let read = call(
        json!({"fn": "read", "path": text(&path), "signedHead": head,
                           "publicKey": key_of(&keeper)}),
    )
    .unwrap();
    assert_eq!(read["ok"], true);
    assert_eq!(read["signedBy"], json!(keeper.did_key()));
    let unsigned = call(json!({"fn": "read", "path": text(&path)})).unwrap();
    assert_eq!(unsigned["signedBy"], Value::Null);
    let other = Ed25519KeyPair::from_seed(&[8; 32]);
    let wrong = call(
        json!({"fn": "read", "path": text(&path), "signedHead": head,
                            "publicKey": key_of(&other)}),
    )
    .unwrap();
    assert_eq!(wrong["ok"], false);
    assert_eq!(wrong["signedBy"], Value::Null);
}

/// A folder whose entries cannot be saved: the first append writes nothing,
/// and asking again writes nothing either. Once it can be saved, the entry is
/// written once.
#[cfg(unix)]
#[test]
fn a_new_file_whose_folder_cannot_be_saved_records_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let folder = Folder::new("folder-sync");
    let inner = folder.join("wx");
    fs::create_dir(&inner).unwrap();
    let path = inner.join("t.jsonl");
    let file = file_of(&open(&path).unwrap());
    // Files may be made in the folder, and the folder may not be opened.
    fs::set_permissions(&inner, fs::Permissions::from_mode(0o300)).unwrap();
    if fs::File::open(&inner).is_ok() {
        fs::set_permissions(&inner, fs::Permissions::from_mode(0o700)).unwrap();
        eprintln!("this user can open any folder; the case is skipped");
        return;
    }
    for _ in 0..2 {
        refused_with(append(&file, &entry(0)), &["Nothing was written"]);
        assert_eq!(fs::metadata(&path).map(|m| m.len()).unwrap_or(0), 0);
    }
    fs::set_permissions(&inner, fs::Permissions::from_mode(0o700)).unwrap();
    let answer = append(&file, &entry(0)).unwrap();
    assert_eq!(count(&answer), 1);
    assert_eq!(lines(&path).len(), 1);
    assert_eq!(count(&open(&path).unwrap()), 1);
}

/// A file that is not a trail loses nothing to truncateTornTail.
#[test]
fn a_file_that_is_not_a_trail_is_never_cut() {
    let folder = Folder::new("not-a-trail");
    let path = folder.join("notes.txt");
    for odd in [
        "line one\nimportant last line without newline",
        "{\n \"a\": 1\n}",
        "\nhello",
        "hello",
        "\0\0\0",
        "   ",
    ] {
        fs::write(&path, odd).unwrap();
        refused_with(
            call(json!({"fn": "truncateTornTail", "path": text(&path)})),
            &["Nothing was removed"],
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), odd, "{odd:?}");
    }
    // A broken chain before the cut line is not cut either.
    let trail = folder.join("trail.jsonl");
    write_trail(&trail, 3);
    let whole = fs::read_to_string(&trail).unwrap();
    let edited = whole.replacen("act-1", "act-9", 1);
    fs::write(&trail, format!("{edited}{{\"seq\": 3, \"ti")).unwrap();
    refused_with(
        call(json!({"fn": "truncateTornTail", "path": text(&trail)})),
        &["Nothing was removed"],
    );
    // The first line of a new trail, cut short, is removed.
    for torn in ["{\"seq\": 0, \"timest", "{\"se"] {
        fs::write(&trail, torn).unwrap();
        let removed = call(json!({"fn": "truncateTornTail", "path": text(&trail)})).unwrap();
        assert_eq!(removed, json!({"removed": torn.len()}));
        assert_eq!(fs::read(&trail).unwrap().len(), 0);
    }
}

// ---------------------------------------------------------------------------
// Many writers at once
// ---------------------------------------------------------------------------

#[test]
fn threads_with_their_own_writers_make_one_chain() {
    let folder = Folder::new("threads");
    let path = folder.join("trail.jsonl");
    let workers: Vec<_> = (0..4)
        .map(|t| {
            let path = path.clone();
            std::thread::spawn(move || {
                let mut file = file_of(&open(&path).unwrap());
                let mut last = 0;
                for i in 0..50 {
                    let answer = append(&file, &entry(t * 1000 + i)).unwrap();
                    assert!(count(&answer) > last);
                    last = count(&answer);
                    file = file_of(&answer);
                }
            })
        })
        .collect();
    for w in workers {
        w.join().unwrap();
    }
    assert_eq!(count(&open(&path).unwrap()), 200);
    assert_eq!(lines(&path).len(), 200);
}

/// Two writers that append back to back on one file: neither gives up, and
/// every entry is in one chain.
#[test]
fn writers_that_append_back_to_back_both_get_their_turn() {
    let folder = Folder::new("back-to-back");
    let path = folder.join("trail.jsonl");
    let started = std::time::Instant::now();
    let workers: Vec<_> = (0..2)
        .map(|t| {
            let path = path.clone();
            std::thread::spawn(move || {
                let mut file = file_of(&open(&path).unwrap());
                for i in 0..150 {
                    let answer = append(&file, &entry(t * 1000 + i));
                    file = file_of(&answer.unwrap_or_else(|e| panic!("writer {t}: {e}")));
                }
            })
        })
        .collect();
    for w in workers {
        w.join().unwrap();
    }
    assert_eq!(count(&open(&path).unwrap()), 300);
    assert!(started.elapsed() < Duration::from_secs(60));
}

#[test]
fn a_writer_waits_while_another_holds_the_lock() {
    let folder = Folder::new("waits");
    let path = folder.join("trail.jsonl");
    let file = write_trail(&path, 1);
    let holder = fs::File::open(&path).unwrap();
    holder.lock().unwrap();
    let writer = std::thread::spawn(move || append(&file, &entry(1)).map(|a| count(&a)));
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        !writer.is_finished(),
        "the writer did not wait for the lock"
    );
    assert_eq!(lines(&path).len(), 1);
    holder.unlock().unwrap();
    assert_eq!(writer.join().unwrap().unwrap(), 2);
}

const CHILD_PATH: &str = "TRAIL_FILE_TEST_CHILD_PATH";
const CHILD_TAG: &str = "TRAIL_FILE_TEST_CHILD_TAG";

/// Run by [`two_programs_share_one_file`] in a second program. It does nothing
/// when run alone.
#[test]
#[ignore]
fn child_writer() {
    let (Ok(path), Ok(tag)) = (std::env::var(CHILD_PATH), std::env::var(CHILD_TAG)) else {
        return;
    };
    let mut file = file_of(&open(Path::new(&path)).unwrap());
    for i in 0..100 {
        let mut e = entry(i);
        e["actor"] = json!(format!("child-{tag}"));
        file = file_of(&append(&file, &e).unwrap());
    }
}

#[test]
fn two_programs_share_one_file() {
    let folder = Folder::new("programs");
    let path = folder.join("trail.jsonl");
    let me = std::env::current_exe().unwrap();
    let children: Vec<_> = ["a", "b"]
        .iter()
        .map(|tag| {
            std::process::Command::new(&me)
                .args(["--exact", "child_writer", "--ignored", "--test-threads=1"])
                .env(CHILD_PATH, &path)
                .env(CHILD_TAG, tag)
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap()
        })
        .collect();
    let mut file = file_of(&open(&path).unwrap());
    for i in 0..100 {
        file = file_of(&append(&file, &entry(i)).unwrap());
    }
    for mut child in children {
        assert!(child.wait().unwrap().success());
    }
    assert_eq!(count(&open(&path).unwrap()), 300);
    let all = fs::read_to_string(&path).unwrap();
    assert_eq!(all.matches("child-a").count(), 100);
    assert_eq!(all.matches("child-b").count(), 100);
}

const FULL_PATH: &str = "TRAIL_FILE_TEST_FULL_PATH";

/// Run by [`a_full_disk_records_nothing`] in a second program whose files may
/// not grow past a few kilobytes. It does nothing when run alone.
#[test]
#[ignore]
fn child_full_disk() {
    let Ok(path) = std::env::var(FULL_PATH) else {
        return;
    };
    let path = PathBuf::from(path);
    let mut file = file_of(&open(&path).unwrap());
    for written in 0..1000 {
        match append(&file, &entry(written)) {
            Ok(answer) => file = file_of(&answer),
            Err(refusal) => {
                assert!(refusal.contains("not recorded"), "{refusal}");
                assert!(refusal.contains("as it was"), "{refusal}");
                assert_eq!(count(&open(&path).unwrap()), written as u64);
                assert!(fs::read(&path).unwrap().ends_with(b"\n"));
                return;
            }
        }
    }
    panic!("the file never filled up");
}

#[test]
fn a_full_disk_records_nothing() {
    let folder = Folder::new("full");
    let path = folder.join("trail.jsonl");
    let me = std::env::current_exe().unwrap();
    // A file size limit stands in for a full disk. The shell ignores the
    // signal for it, so a write that goes past the limit fails instead.
    let status = std::process::Command::new("sh")
        .arg("-c")
        .arg("trap '' XFSZ; ulimit -f 8 && exec \"$0\" --exact child_full_disk --ignored --test-threads=1")
        .arg(&me)
        .env(FULL_PATH, &path)
        .stdout(std::process::Stdio::null())
        .status();
    let Ok(status) = status else {
        eprintln!("there is no shell here to limit the file size; the full disk case is skipped");
        return;
    };
    assert!(
        status.success(),
        "the writer with a full disk failed its checks"
    );
    let opened = open(&path).unwrap();
    assert!(count(&opened) > 0);
    // With room again, the trail goes on.
    assert!(append(&file_of(&opened), &entry(999)).is_ok());
}

// ---------------------------------------------------------------------------
// The lock file every language takes around a write: `<trail>.lock`
// ---------------------------------------------------------------------------

fn this_host() -> String {
    fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|h| h.trim().to_owned())
        .unwrap_or_else(|_| {
            let out = std::process::Command::new("hostname").output().unwrap();
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        })
}

fn ended_pid() -> u32 {
    let mut child = std::process::Command::new("true").spawn().unwrap();
    let pid = child.id();
    child.wait().unwrap();
    pid
}

#[test]
fn an_append_lets_go_of_the_lock_file() {
    let folder = Folder::new("lock-released");
    let path = folder.join("trail.jsonl");
    write_trail(&path, 2);
    assert!(!folder.join("trail.jsonl.lock").exists());
}

#[test]
fn a_lock_of_another_computer_is_refused_at_once() {
    let folder = Folder::new("lock-other-host");
    let path = folder.join("trail.jsonl");
    let file = file_of(&open(&path).unwrap());
    let lock = folder.join("trail.jsonl.lock");
    fs::write(&lock, "4242@another-host.example").unwrap();
    let started = std::time::Instant::now();
    let said = refused_with(
        append(&file, &entry(0)),
        &[
            "locked by program 4242 on another-host.example",
            "If that program has surely ended, delete",
        ],
    );
    assert!(said.contains("trail.jsonl.lock"), "{said}");
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(!path.exists());
    assert_eq!(
        fs::read_to_string(&lock).unwrap(),
        "4242@another-host.example"
    );
}

#[test]
fn a_lock_left_by_an_ended_program_is_cleared() {
    let folder = Folder::new("lock-stale");
    let path = folder.join("trail.jsonl");
    let file = file_of(&open(&path).unwrap());
    let lock = folder.join("trail.jsonl.lock");
    fs::write(&lock, format!("{}@{}", ended_pid(), this_host())).unwrap();
    append(&file, &entry(0)).unwrap();
    assert!(!lock.exists());
    let left: Vec<_> = fs::read_dir(folder.join("."))
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".stale."))
        .collect();
    assert!(left.is_empty());
}

#[test]
fn a_lock_held_by_a_live_program_is_not_taken_or_removed() {
    let folder = Folder::new("lock-live");
    let path = folder.join("trail.jsonl");
    let file = file_of(&open(&path).unwrap());
    let lock = folder.join("trail.jsonl.lock");
    // This test's own process is alive, so its lock is never cleared. A
    // writer in another thread holds it for a moment, then lets go.
    let mine = format!("{}@{}", std::process::id(), this_host());
    fs::write(&lock, &mine).unwrap();
    let holder = {
        let lock = lock.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            fs::remove_file(lock).unwrap();
        })
    };
    let started = std::time::Instant::now();
    append(&file, &entry(0)).unwrap();
    assert!(started.elapsed() >= Duration::from_millis(250));
    holder.join().unwrap();
    assert!(!lock.exists());
}

/// The computer name another language gives, or None when it is not here.
fn name_from(program: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(program)
        .args(args)
        .output()
        .ok()?;
    let name = String::from_utf8(out.stdout).ok()?.trim().to_owned();
    (out.status.success() && !name.is_empty()).then_some(name)
}

#[test]
fn python_node_and_the_core_name_this_computer_the_same_way() {
    let names: Vec<(&str, String)> = [
        (
            "python",
            name_from(
                "python3",
                &["-c", "import socket; print(socket.gethostname())"],
            ),
        ),
        (
            "node",
            name_from(
                "node",
                &["-e", "process.stdout.write(require('os').hostname())"],
            ),
        ),
    ]
    .into_iter()
    .filter_map(|(who, name)| name.map(|n| (who, n)))
    .collect();
    for (who, name) in names {
        // A lock of an ended program, named the way this language names the
        // computer: the core clears it only if it sees the same computer.
        let folder = Folder::new(&format!("lock-host-{who}"));
        let path = folder.join("trail.jsonl");
        let file = file_of(&open(&path).unwrap());
        fs::write(
            folder.join("trail.jsonl.lock"),
            format!("{}@{name}", ended_pid()),
        )
        .unwrap();
        append(&file, &entry(0))
            .unwrap_or_else(|e| panic!("{who} names this computer {name:?}: {e}"));
    }
}

#[test]
fn a_lock_with_no_owner_waits_until_it_is_a_minute_old() {
    let folder = Folder::new("lock-orphan");
    let path = folder.join("trail.jsonl");
    let file = file_of(&open(&path).unwrap());
    let lock = folder.join("trail.jsonl.lock");
    fs::write(&lock, "").unwrap();
    let old = std::time::SystemTime::now() - Duration::from_secs(61);
    fs::File::options()
        .write(true)
        .open(&lock)
        .unwrap()
        .set_modified(old)
        .unwrap();
    append(&file, &entry(0)).unwrap();
    assert!(!lock.exists());
}

#[test]
fn no_part_made_lock_file_is_left_behind() {
    let folder = Folder::new("lock-parts");
    let path = folder.join("trail.jsonl");
    write_trail(&path, 3);
    let names: Vec<String> = fs::read_dir(folder.join("."))
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["trail.jsonl".to_owned()], "{names:?}");
}

fn is_root() -> bool {
    std::process::Command::new("id")
        .arg("-u")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(true)
}

#[test]
fn a_lock_this_user_cannot_read_is_refused_at_once_naming_it() {
    use std::os::unix::fs::PermissionsExt;
    if is_root() {
        return;
    }
    let folder = Folder::new("lock-unreadable");
    let path = folder.join("trail.jsonl");
    let file = file_of(&open(&path).unwrap());
    let lock = folder.join("trail.jsonl.lock");
    fs::write(&lock, "1@x").unwrap();
    let old = std::time::SystemTime::now() - Duration::from_secs(120);
    fs::File::options()
        .write(true)
        .open(&lock)
        .unwrap()
        .set_modified(old)
        .unwrap();
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o000)).unwrap();
    let said = refused_with(
        append(&file, &entry(0)),
        &["cannot be read, so another program may hold it"],
    );
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(said.contains("trail.jsonl.lock"), "{said}");
    assert!(lock.exists());
}

#[test]
fn leftover_part_files_of_its_own_are_cleared_once_a_minute_old() {
    let folder = Folder::new("lock-leftovers");
    let path = folder.join("trail.jsonl");
    let file = file_of(&open(&path).unwrap());
    let old = std::time::SystemTime::now() - Duration::from_secs(61);
    for name in [
        "trail.jsonl.lock.new.1.aa",
        "trail.jsonl.lock.stale.1.bb",
        "trail.jsonl.lock.new.2.cc",
    ] {
        fs::write(folder.join(name), "1@x").unwrap();
    }
    for name in ["trail.jsonl.lock.new.1.aa", "trail.jsonl.lock.stale.1.bb"] {
        fs::File::options()
            .write(true)
            .open(folder.join(name))
            .unwrap()
            .set_modified(old)
            .unwrap();
    }
    append(&file, &entry(0)).unwrap();
    let mut names: Vec<String> = fs::read_dir(folder.join("."))
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["trail.jsonl", "trail.jsonl.lock.new.2.cc"]);
}

#[test]
fn a_pipe_in_the_locks_place_is_refused_without_waiting_on_it() {
    let folder = Folder::new("lock-pipe");
    let path = folder.join("trail.jsonl");
    let file = file_of(&open(&path).unwrap());
    let lock = folder.join("trail.jsonl.lock");
    assert!(std::process::Command::new("mkfifo")
        .arg(&lock)
        .status()
        .unwrap()
        .success());
    let started = std::time::Instant::now();
    refused_with(
        append(&file, &entry(0)),
        &["cannot be read, so another program may hold it"],
    );
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn only_leftovers_named_the_way_writers_name_them_are_cleared() {
    let folder = Folder::new("lock-leftover-names");
    let path = folder.join("trail.jsonl");
    let file = file_of(&open(&path).unwrap());
    let old = std::time::SystemTime::now() - Duration::from_secs(61);
    let kept = [
        "trail.jsonl.lock.new.1.ab.c",
        "trail.jsonl.lock.new.important",
        "trail.jsonl.lock.stale.1.XYZ",
    ];
    for name in kept.iter().chain(&["trail.jsonl.lock.new.12.0af"]) {
        fs::write(folder.join(name), "1@x").unwrap();
        fs::File::options()
            .write(true)
            .open(folder.join(name))
            .unwrap()
            .set_modified(old)
            .unwrap();
    }
    append(&file, &entry(0)).unwrap();
    let mut names: Vec<String> = fs::read_dir(folder.join("."))
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    let mut want: Vec<String> = kept.iter().map(|s| s.to_string()).collect();
    want.push("trail.jsonl".into());
    want.sort();
    assert_eq!(names, want);
}

fn names_in(folder: &Folder) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(folder.join("."))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// A program ended in its turn: the next writer goes on with a copy, so
/// nothing can reach the trail through the file that program had open.
#[test]
fn a_turn_that_was_not_ended_gives_the_trail_a_new_file() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let folder = Folder::new("turn-left");
    let path = folder.join("trail.jsonl");
    let file = write_trail(&path, 2);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    let mut slow = fs::OpenOptions::new().append(true).open(&path).unwrap();
    fs::write(folder.join("trail.jsonl.lock.turn.7.aa"), "").unwrap();
    let file = file_of(&append(&file, &entry(2)).unwrap());
    let (old, new) = (slow.metadata().unwrap(), fs::metadata(&path).unwrap());
    assert_ne!(old.ino(), new.ino());
    assert_eq!(new.mode() & 0o777, 0o640);
    slow.write_all(b"late\n").unwrap();
    slow.set_len(0).unwrap();
    append(&file, &entry(3)).unwrap();
    assert_eq!(count(&open(&path).unwrap()), 4);
    assert_eq!(names_in(&folder), ["trail.jsonl"]);
}

/// While a copy is made, the old file can hold a line that the copy lacks. A
/// program that opens the trail then waits for the copy.
#[test]
fn a_trail_opened_while_a_copy_is_made_takes_what_the_copy_holds() {
    let folder = Folder::new("open-in-copy");
    let path = folder.join("trail.jsonl");
    let file = write_trail(&path, 2);
    let copied = fs::read(&path).unwrap();
    append(&file, &entry(2)).unwrap();
    let copy = folder.join("trail.jsonl.lock.copy.7.aa");
    fs::write(&copy, copied).unwrap();
    fs::set_permissions(&copy, fs::metadata(&path).unwrap().permissions()).unwrap();
    let to = path.clone();
    let moved = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        fs::rename(copy, to).unwrap();
    });
    let opened = open(&path).unwrap();
    moved.join().unwrap();
    assert_eq!(count(&opened), 2);
    append(&file_of(&opened), &entry(3)).unwrap();
    assert_eq!(count(&open(&path).unwrap()), 3);
}

/// A copy that is not in place yet after three seconds: the trail opens with a
/// line that the copy lacks, and the writer goes on once the copy is there.
#[test]
fn a_writer_goes_on_after_a_copy_that_took_seconds() {
    let (folder, path, copy, file) = opened_during_a_long_pause("long-copy", "");
    std::thread::sleep(Duration::from_secs(2));
    fs::rename(copy, &path).unwrap();
    let file = file_of(&append(&file, &entry(3)).unwrap());
    append(&file, &entry(4)).unwrap();
    assert_eq!(count(&open(&path).unwrap()), 4);
    assert_eq!(names_in(&folder), ["trail.jsonl"]);
}

#[test]
fn a_trail_that_ends_in_empty_lines_opens_during_a_copy() {
    let (_folder, path, copy, file) = opened_during_a_long_pause("long-copy-empty", "\n\n");
    fs::rename(copy, &path).unwrap();
    append(&file, &entry(3)).unwrap();
    assert_eq!(count(&open(&path).unwrap()), 3);
}

#[test]
fn a_fork_is_refused_after_a_copy_that_took_seconds() {
    // Another line, or none, where this writer read its second one.
    for other in [Some(entry(9)), None] {
        let (folder, path, copy, file) = opened_during_a_long_pause("long-copy-fork", "");
        fs::remove_file(copy).unwrap();
        let fork = folder.join("fork.jsonl");
        let text = fs::read_to_string(&path).unwrap();
        fs::write(&fork, format!("{}\n", text.lines().next().unwrap())).unwrap();
        fs::set_permissions(&fork, fs::metadata(&path).unwrap().permissions()).unwrap();
        if let Some(entry) = other {
            append(&file_of(&open(&fork).unwrap()), &entry).unwrap();
        }
        fs::rename(&fork, &path).unwrap();
        let before = fs::read(&path).unwrap();
        refused_with(
            append(&file, &entry(3)),
            &["rewritten or forked", "truncated"],
        );
        assert_eq!(fs::read(&path).unwrap(), before);
    }
    // The first append ends the doubt: its own line may not go any more.
    let (_folder, path, copy, file) = opened_during_a_long_pause("long-copy-later", "");
    let copied = fs::read(&copy).unwrap();
    fs::rename(copy, &path).unwrap();
    let file = file_of(&append(&file, &entry(3)).unwrap());
    fs::write(&path, copied).unwrap();
    refused_with(append(&file, &entry(4)), &["truncated"]);
}

fn opened_during_a_long_pause(name: &str, end: &str) -> (Folder, PathBuf, PathBuf, String) {
    let folder = Folder::new(name);
    let path = folder.join("trail.jsonl");
    let file = write_trail(&path, 2);
    let copied = fs::read(&path).unwrap();
    append(&file, &entry(2)).unwrap();
    let copy = folder.join("trail.jsonl.lock.copy.7.aa");
    fs::write(&copy, copied).unwrap();
    fs::set_permissions(&copy, fs::metadata(&path).unwrap().permissions()).unwrap();
    let mut trail = fs::OpenOptions::new().append(true).open(&path).unwrap();
    trail.write_all(end.as_bytes()).unwrap();
    let opened = open(&path).unwrap();
    assert_eq!(count(&opened), 3);
    (folder, path, copy, file_of(&opened))
}

/// Each line counts once, also when the lock goes while a writer has it.
#[test]
fn every_line_is_there_when_the_lock_goes_again_and_again() {
    let folder = Folder::new("lock-goes");
    let path = folder.join("trail.jsonl");
    write_trail(&path, 1);
    let lock = folder.join("trail.jsonl.lock");
    let writers: Vec<_> = (0..8)
        .map(|n| {
            let path = path.clone();
            std::thread::spawn(move || {
                let mut file = file_of(&open(&path).unwrap());
                for i in 0..25 {
                    file = file_of(&append(&file, &entry(100 * n + i)).unwrap());
                }
            })
        })
        .collect();
    for _ in 0..200 {
        // Whoever holds it now goes on, and its line counts once.
        let _ = fs::remove_file(&lock);
        std::thread::sleep(Duration::from_millis(1));
    }
    for writer in writers {
        writer.join().unwrap();
    }
    assert_eq!(count(&open(&path).unwrap()), 201);
    assert_eq!(names_in(&folder), ["trail.jsonl"]);
}
