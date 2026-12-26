//! The shared accountability vectors, run through the JSON rules every
//! binding calls: `test-vectors/audit-trail`, `test-vectors/transparency`
//! and `test-vectors/flight-recorder`.
//!
//! Each case must give the vector's answer. A few cases are listed in
//! [`SAFE_REFUSALS`]: there the core refuses where the reference gives
//! another refusal (an error, or another reason) or, for one recorder case,
//! writes a line. The core must still refuse each listed case. Any other
//! difference fails the test, and so does a listed case that no longer
//! differs, so the list stays true.

#![cfg(feature = "std")]

use std::collections::BTreeSet;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Value};

/// Cases where the core refuses in another way than the reference.
const SAFE_REFUSALS: &[&str] = &[
    // A signed record with no key to check it: the core answers with an
    // error, the reference with a reason. A check never runs without its key.
    "checks.reads/head_no_key",
    "signed.exportChecks/no_key",
    "signed.oversightChecks/no_key",
    // An export entry without entry_hash: the core says entry_malformed:0,
    // the reference chain_broken_at_seq:0.
    "signed.exportChecks/entry_hash_missing_then_signed",
    // An event that is not one of the five words: the core refuses it, the
    // reference writes a line with an empty event.
    "fr.cases/empty_texts_kept",
];

fn load(path: &str) -> Value {
    let path = format!("{}/../../test-vectors/{path}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn call(request: String) -> Result<Value, String> {
    vouch_core::accountability_json::rules_json_text(request).map_err(|e| e.to_string())
}

fn hex(u: &str) -> String {
    let bytes = URL_SAFE_NO_PAD.decode(&u[1..]).unwrap();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(h: &str) -> String {
    let bytes: Vec<u8> = (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect();
    format!("u{}", URL_SAFE_NO_PAD.encode(bytes))
}

/// The record a builder answered, read back, against the vector's text.
fn same_document(got: &Result<Value, String>, want: &Value) -> bool {
    let read = |text: &str| serde_json::from_str::<Value>(text).ok();
    match (got, want.as_str()) {
        (Ok(answer), Some(want)) => {
            answer["signed"] == json!(true)
                && answer["document"].as_str().and_then(read) == read(want)
        }
        _ => false,
    }
}

/// True when the core said no: an error, `ok` false, a reason, or a list
/// of reasons that is not empty.
fn refuses(got: &Result<Value, String>) -> bool {
    match got {
        Err(_) => true,
        Ok(answer) => {
            answer["ok"] == json!(false)
                || answer["reason"].is_string()
                || answer["reasons"].as_array().is_some_and(|r| !r.is_empty())
        }
    }
}

#[derive(Default)]
struct Run {
    passed: usize,
    differences: Vec<String>,
    refused_otherwise: BTreeSet<String>,
}

impl Run {
    fn record(
        &mut self,
        group: &str,
        name: &str,
        same: bool,
        got: &Result<Value, String>,
        detail: impl FnOnce() -> String,
    ) {
        let id = format!("{group}/{name}");
        if same {
            self.passed += 1;
        } else if SAFE_REFUSALS.contains(&id.as_str()) {
            // A listed case must still be a refusal from the core.
            assert!(refuses(got), "{id} is listed as a refusal, got {got:?}");
            self.refused_otherwise.insert(id);
        } else {
            let detail = detail();
            let cut: String = detail.chars().take(600).collect();
            self.differences.push(format!("{id}: {cut}"));
        }
    }
}

fn audit_trail(run: &mut Run) {
    let lines = load("audit-trail/lines.json");
    for case in lines["cases"].as_array().unwrap() {
        let request = format!(
            r#"{{"fn":"trailAppend","state":{},"entry":{}}}"#,
            case["state"],
            case["entry"].as_str().unwrap()
        );
        let got = call(request);
        let want = &case["expected"];
        let same = got.as_ref().is_ok_and(|v| {
            v["line"] == want["line"]
                && v["entryHash"] == want["entryHash"]
                && v["state"] == want["state"]
        });
        run.record(
            "lines.cases",
            case["name"].as_str().unwrap(),
            same,
            &got,
            || format!("expected {want}, got {got:?}"),
        );
    }
    for case in lines["refused"].as_array().unwrap() {
        let request = format!(
            r#"{{"fn":"trailAppend","state":{},"entry":{}}}"#,
            case["state"],
            case["entry"].as_str().unwrap()
        );
        let got = call(request);
        run.record(
            "lines.refused",
            case["name"].as_str().unwrap(),
            got.is_err(),
            &got,
            || format!("got {got:?}"),
        );
    }
    // The file of every line, byte for byte.
    let file: String = lines["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| format!("{}\n", c["expected"]["line"].as_str().unwrap()))
        .collect();
    let committed = std::fs::read_to_string(format!(
        "{}/../../test-vectors/audit-trail/trail.jsonl",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    run.record(
        "lines",
        "trail.jsonl",
        file == committed,
        &Ok(Value::Null),
        String::new,
    );

    let checks = load("audit-trail/checks.json");
    for (group, list) in [
        ("checks.reads", &checks["reads"]),
        ("checks.writer", &checks["writer"]),
    ] {
        for case in list.as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let want = &case["expected"];
            if case.get("textB64").is_some() {
                read_file(run, case);
                continue;
            }
            let mut request = json!({"fn": "trailRead", "text": case["text"]});
            for member in ["signedHead", "publicKey", "after", "mustHold"] {
                if let Some(v) = case.get(member).filter(|v| !v.is_null()) {
                    request[member] = v.clone();
                }
            }
            let got = call(request.to_string());
            let same = match &got {
                // The core gives the state only when everything passes.
                Ok(v) => {
                    ["ok", "reasons", "brokenAt", "malformedLine", "provenCount"]
                        .iter()
                        .all(|m| v[m] == want[m])
                        && (want["ok"] != json!(true) || v["state"] == want["state"])
                }
                Err(_) => false,
            };
            run.record(group, name, same, &got, || {
                format!("expected {want}, got {got:?}")
            });
        }
    }

    let signed = load("audit-trail/signed.json");
    for case in signed["heads"].as_array().unwrap() {
        let got = call(
            json!({"fn": "signedHead", "state": case["state"], "signer": case["signer"]})
                .to_string(),
        );
        run.record(
            "signed.heads",
            case["name"].as_str().unwrap(),
            same_document(&got, &case["expected"]),
            &got,
            || format!("got {got:?}"),
        );
    }
    for case in signed["exports"].as_array().unwrap() {
        let got = call(
            json!({"fn": "signedExport", "text": case["text"], "signer": case["signer"]})
                .to_string(),
        );
        run.record(
            "signed.exports",
            case["name"].as_str().unwrap(),
            same_document(&got, &case["expected"]),
            &got,
            || format!("got {got:?}"),
        );
    }
    for case in signed["exportChecks"].as_array().unwrap() {
        let got = call(
            json!({"fn": "verifyExport", "document": case["document"], "publicKey": case["publicKey"]}).to_string(),
        );
        let want = &case["expected"];
        let same = got.as_ref().is_ok_and(|v| {
            v["ok"] == want["ok"]
                && (want.get("reasons").is_none() || v["reasons"] == want["reasons"])
        });
        run.record(
            "signed.exportChecks",
            case["name"].as_str().unwrap(),
            same,
            &got,
            || format!("expected {want}, got {got:?}"),
        );
    }
    for case in signed["oversight"].as_array().unwrap() {
        let mut request = json!({"fn": "buildOversight"});
        for member in [
            "signer",
            "reviewer",
            "actionRef",
            "decision",
            "note",
            "reviewedAt",
        ] {
            request[member] = case[member].clone();
        }
        let got = call(request.to_string());
        run.record(
            "signed.oversight",
            case["name"].as_str().unwrap(),
            same_document(&got, &case["expected"]),
            &got,
            || format!("got {got:?}"),
        );
    }
    for case in signed["oversightChecks"].as_array().unwrap() {
        let got = call(
            json!({"fn": "verifyOversight", "document": case["document"], "publicKey": case["publicKey"]})
                .to_string(),
        );
        let want = &case["expected"];
        let same = got.as_ref().is_ok_and(|v| {
            v["ok"] == want["ok"]
                && (want.get("reasons").is_none() || v["reasons"] == want["reasons"])
                && (want.get("issuerIsReviewer").is_none()
                    || v["issuerIsReviewer"] == want["issuerIsReviewer"])
        });
        run.record(
            "signed.oversightChecks",
            case["name"].as_str().unwrap(),
            same,
            &got,
            || format!("expected {want}, got {got:?}"),
        );
    }
}

/// A read case given as bytes: written to a file and read by the trail
/// file. Bytes that are not UTF-8 text are an error there, which refuses.
#[cfg(feature = "trail-file")]
fn read_file(run: &mut Run, case: &Value) {
    use base64::engine::general_purpose::STANDARD;
    let name = case["name"].as_str().unwrap();
    let folder = std::env::temp_dir().join(format!("vouch-vectors-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let path = folder.join("trail.jsonl");
    std::fs::write(
        &path,
        STANDARD.decode(case["textB64"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let got =
        vouch_core::trail_file::rules_json(&json!({"fn": "read", "path": path.to_str().unwrap()}))
            .map_err(|e| e.to_string());
    std::fs::remove_dir_all(&folder).ok();
    let want = &case["expected"];
    let same = match &got {
        Ok(v) => {
            v["ok"] == want["ok"]
                && v["reasons"] == want["reasons"]
                && (want["ok"] != json!(true) || v["state"] == want["state"])
        }
        Err(_) => want["ok"] == json!(false),
    };
    run.record("checks.reads.file", name, same, &got, || {
        format!("expected {want}, got {got:?}")
    });
}

#[cfg(not(feature = "trail-file"))]
fn read_file(_run: &mut Run, _case: &Value) {}

fn transparency(run: &mut Run) {
    let vector = load("transparency/vector.json");
    let with_entry = |entry: &Value, request: &mut Value| {
        for (from, to) in [
            ("json", "entry"),
            ("text", "entryText"),
            ("bytesB64", "entryBytes"),
            ("digest", "digest"),
        ] {
            if let Some(v) = entry.get(from) {
                request[to] = v.clone();
            }
        }
    };
    let digest_of = |entry: &Value| {
        let mut request = json!({"fn": "entryDigest"});
        with_entry(entry, &mut request);
        call(request.to_string()).unwrap()["digest"].clone()
    };
    for case in vector["digests"].as_array().unwrap() {
        let mut request = json!({"fn": "entryDigest"});
        with_entry(&case["entry"], &mut request);
        let got = call(request.to_string());
        let same = match (&got, case["expected"].as_str()) {
            (Ok(v), Some(want)) => v["digest"].as_str().map(hex).as_deref() == Some(want),
            (Err(_), None) => true,
            _ => false,
        };
        run.record(
            "tl.digests",
            case["name"].as_str().unwrap(),
            same,
            &got,
            || format!("expected {}, got {got:?}", case["expected"]),
        );
    }
    let leaves: Vec<String> = vector["leaves"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| from_hex(h.as_str().unwrap()))
        .collect();
    for tree in vector["trees"].as_array().unwrap() {
        let n = tree["size"].as_u64().unwrap() as usize;
        let digests = &leaves[..n];
        let got = call(json!({"fn": "logRoot", "digests": digests}).to_string());
        let same = got.as_ref().is_ok_and(|v| v["rootHash"] == tree["root"]);
        run.record("tl.trees.root", &n.to_string(), same, &got, || {
            format!("got {got:?}")
        });
        for p in tree["inclusion"].as_array().unwrap() {
            let got = call(
                json!({"fn": "inclusionProof", "digests": digests, "index": p["index"]})
                    .to_string(),
            );
            let same = got.as_ref().is_ok_and(|v| v["proof"] == p["proof"]);
            run.record(
                "tl.trees.inclusion",
                &format!("{n}/{}", p["index"]),
                same,
                &got,
                || format!("got {got:?}"),
            );
        }
        for p in tree["consistency"].as_array().unwrap() {
            let got = call(
                json!({"fn": "consistencyProof", "digests": digests, "oldSize": p["oldSize"]})
                    .to_string(),
            );
            let same = got.as_ref().is_ok_and(|v| v["proof"] == p["proof"]);
            run.record(
                "tl.trees.consistency",
                &format!("{n}/{}", p["oldSize"]),
                same,
                &got,
                || format!("got {got:?}"),
            );
        }
    }
    let log = &vector["signedLog"];
    let log_digests: Vec<Value> = log["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(digest_of)
        .collect();
    for case in vector["heads"].as_array().unwrap() {
        let n = case["size"].as_u64().unwrap() as usize;
        let mut digests = log_digests[..n.min(log_digests.len())].to_vec();
        if case["name"] == "fork_7" {
            digests[1] = digest_of(&log["forkEntry1"]);
        }
        let got = call(
            json!({"fn": "signTreeHead", "digests": digests, "logId": log["logId"],
                   "signer": case["signer"], "credentialId": case["credentialId"]})
            .to_string(),
        );
        run.record(
            "tl.heads",
            case["name"].as_str().unwrap(),
            same_document(&got, &case["expected"]),
            &got,
            || format!("got {got:?}"),
        );
    }
    // Keys are given as the vector gives them: Multikey text.
    for case in vector["inclusionChecks"].as_array().unwrap() {
        let mut request = json!({"fn": "checkInclusion", "index": case["index"],
            "treeHead": case["treeHead"], "proof": case["proof"], "logPublicKey": case["publicKey"]});
        with_entry(&case["entry"], &mut request);
        let got = call(request.to_string());
        let same = match &got {
            Ok(v) => v["reason"] == case["expected"],
            Err(_) => !case["expected"].is_null(),
        };
        run.record(
            "tl.inclusionChecks",
            case["name"].as_str().unwrap(),
            same,
            &got,
            || format!("expected {}, got {got:?}", case["expected"]),
        );
    }
    for case in vector["consistencyChecks"].as_array().unwrap() {
        let request = json!({"fn": "checkConsistency", "oldHead": case["oldHead"],
            "newHead": case["newHead"], "proof": case["proof"], "logPublicKey": case["publicKey"]});
        let got = call(request.to_string());
        let same = match &got {
            Ok(v) => v["reason"] == case["expected"],
            Err(_) => !case["expected"].is_null(),
        };
        run.record(
            "tl.consistencyChecks",
            case["name"].as_str().unwrap(),
            same,
            &got,
            || format!("expected {}, got {got:?}", case["expected"]),
        );
    }
    for case in vector["treeHeadChecks"].as_array().unwrap() {
        let request = json!({"fn": "verifyTreeHead", "treeHead": case["treeHead"],
            "logPublicKey": case["publicKey"]});
        let got = call(request.to_string());
        let want = &case["expected"];
        let same = match &got {
            Ok(v) => {
                v["ok"] == want["ok"]
                    && (want["ok"] != json!(true)
                        || ["logId", "treeSize", "rootHash"]
                            .iter()
                            .all(|m| v[m] == want["subject"][m]))
                    && (want.get("reason").is_none() || v["reason"] == want["reason"])
            }
            Err(_) => want["ok"] == json!(false),
        };
        run.record(
            "tl.treeHeadChecks",
            case["name"].as_str().unwrap(),
            same,
            &got,
            || format!("expected {want}, got {got:?}"),
        );
    }
    for case in vector["builderRefusals"].as_array().unwrap() {
        let given = &case["request"];
        let n = given["size"].as_u64().unwrap() as usize;
        let mut request = json!({"fn": case["fn"], "digests": &leaves[..n]});
        for (k, v) in given.as_object().unwrap() {
            if k != "size" {
                request[k] = v.clone();
            }
        }
        if case["fn"] == "signTreeHead" {
            request["signer"] = vector["heads"][0]["signer"].clone();
        }
        let got = call(request.to_string());
        run.record(
            "tl.builderRefusals",
            case["name"].as_str().unwrap(),
            got.is_err(),
            &got,
            || format!("got {got:?}"),
        );
    }
}

fn flight_recorder(run: &mut Run) {
    let vector = load("flight-recorder/lines.json");
    for case in vector["cases"].as_array().unwrap() {
        // The event's own members, as the request's members.
        let event = case["event"].as_str().unwrap().trim();
        let request = if event == "{}" {
            r#"{"fn":"recorderLine"}"#.to_string()
        } else {
            format!(r#"{{"fn":"recorderLine",{}"#, &event[1..])
        };
        let got = call(request);
        let same = match (&got, &case["expected"]) {
            (Ok(v), Value::String(_)) => v["line"] == case["expected"],
            (Err(_), want) => !want.is_string(),
            _ => false,
        };
        run.record(
            "fr.cases",
            case["name"].as_str().unwrap(),
            same,
            &got,
            || format!("expected {}, got {got:?}", case["expected"]),
        );
    }
}

#[test]
fn the_shared_accountability_vectors_give_the_same_answers() {
    let mut run = Run::default();
    audit_trail(&mut run);
    transparency(&mut run);
    flight_recorder(&mut run);
    assert!(run.passed > 1_000, "only {} cases ran", run.passed);
    assert!(run.differences.is_empty(), "{}", run.differences.join("\n"));
    let listed: BTreeSet<String> = SAFE_REFUSALS.iter().map(|s| s.to_string()).collect();
    assert_eq!(
        run.refused_otherwise, listed,
        "a listed case no longer differs: take it off the list"
    );
}
