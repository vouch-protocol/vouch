//! Who wrote which line, and which model and context made an output: the
//! media rules `attribution*`, `provenance*`, `outputDigest`, `contextRoot`
//! and `replayCheck`, checked the way an attacker would try them.
//!
//! Set `VOUCH_WHO_CASES` to a file of steps written by the Python reference
//! (one JSON object per line: `name`, `request`, `expect`) to check that the
//! core gives the reference's answers.

#![cfg(feature = "std")]

mod common;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use common::ed25519_only;
use serde_json::{json, Value};
use vouch_core::keys::Ed25519KeyPair;
use vouch_core::media_rules::{rules_json, rules_json_text};

const NOW: &str = "2026-12-24T10:00:00Z";

fn call(request: Value) -> Value {
    rules_json(&ed25519_only(&request)).unwrap_or_else(|e| panic!("{e}: {request}"))
}

fn refused(request: Value) -> String {
    match rules_json(&ed25519_only(&request)) {
        Ok(answer) => panic!("expected a refusal, got {answer} for {request}"),
        Err(e) => e.to_string(),
    }
}

fn pair(byte: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed(&[byte; 32])
}

fn seed(byte: u8) -> String {
    STANDARD.encode([byte; 32])
}

fn jwk(pair: &Ed25519KeyPair) -> String {
    json!({"kty": "OKP", "crv": "Ed25519", "x": URL_SAFE_NO_PAD.encode(pair.public_key())})
        .to_string()
}

fn doc(text: &Value) -> Value {
    serde_json::from_str(text.as_str().expect("text")).expect("JSON text")
}

/// Sign `document` again as `pair` names it, after a change.
fn resign(mut document: Value, pair: &Ed25519KeyPair, method: &str) -> Value {
    document.as_object_mut().unwrap().remove("proof");
    let options = vouch_core::data_integrity::BuildProofOptions::new(method, NOW);
    vouch_core::data_integrity::sign(&document, &pair.seed(), &options).unwrap()
}

// ---------------------------------------------------------------------------
// Attribution
// ---------------------------------------------------------------------------

const AI: u8 = 1;
const PERSON: u8 = 2;
const STRANGER: u8 = 3;

fn record(state: Value, path: &str, before: Option<&str>, after: &str) -> (Value, Value) {
    let mut request = json!({
        "fn": "attributionRecord", "seedB64": seed(AI), "state": state,
        "path": path, "after": after, "model": "model-x", "now": NOW,
    });
    if let Some(b) = before {
        request["before"] = json!(b);
    }
    let answer = call(request);
    (answer["attestation"].clone(), answer["state"].clone())
}

fn finalize(state: &Value, files: Value) -> Value {
    let answer = call(json!({
        "fn": "attributionFinalize", "state": state, "files": files,
        "aiKey": pair(AI).did_key(), "humanSeedB64": seed(PERSON), "commit": "c1", "now": NOW,
    }));
    doc(&answer["manifest"])
}

fn verify_with(manifest: &Value, ai_key: Value, files: Option<Value>) -> Value {
    let mut request = json!({
        "fn": "attributionVerify", "manifest": manifest.to_string(),
        "humanKey": jwk(&pair(PERSON)), "aiKey": ai_key, "files": null,
    });
    if let Some(f) = files {
        request["files"] = f;
    }
    call(request)
}

fn verify(manifest: &Value) -> Value {
    verify_with(manifest, json!(pair(AI).did_key()), None)
}

fn reasons(answer: &Value) -> String {
    answer["reasons"].to_string()
}

/// The AI writes two lines, the person adds one: a manifest that holds.
fn honest() -> (Value, Value, Value) {
    let (_, state) = record(
        Value::Null,
        "app.py",
        Some("a\nb\n"),
        "a\nai one\nai two\nb\n",
    );
    let files = json!({"app.py": "a\nai one\nai two\nb\nmine\n"});
    let manifest = finalize(&state, files.clone());
    (state, manifest, files)
}

#[test]
fn an_honest_manifest_holds_and_names_each_writer() {
    let (_, manifest, files) = honest();
    let answer = verify_with(&manifest, json!(pair(AI).did_key()), Some(files.clone()));
    assert_eq!(
        answer,
        json!({"valid": true, "reasons": [], "filesCompared": true,
               "oneSignature": [pair(PERSON).did_key(), pair(AI).did_key()]})
    );
    let regions = &manifest["files"][0]["regions"];
    let sources: Vec<&str> = regions
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["source"].as_str().unwrap())
        .collect();
    assert_eq!(
        sources,
        ["preexisting", "ai-assistant", "preexisting", "human"]
    );
    assert_eq!(regions[1]["author"], json!(pair(AI).did_key()));
    assert_eq!(regions[3]["author"], json!(pair(PERSON).did_key()));
    assert_eq!(regions[1]["model"], json!("model-x"));

    // The AI key as a JWK and as a Multikey say the same.
    let jwk_answer = verify_with(&manifest, json!(jwk(&pair(AI))), None);
    assert_eq!(jwk_answer["valid"], json!(true));
    let mk = pair(AI).public_multikey();
    assert_eq!(
        verify_with(&manifest, json!(mk), None)["valid"],
        json!(true)
    );

    let blame = call(json!({
        "fn": "attributionBlame", "manifest": manifest.to_string(),
        "humanKey": jwk(&pair(PERSON)), "aiKey": pair(AI).did_key(), "path": "app.py",
        "files": files,
    }));
    assert_eq!(blame["valid"], json!(true));
    assert_eq!(blame["filesCompared"], json!(true));
    assert_eq!(blame["lines"].as_array().unwrap().len(), 5);
    assert_eq!(blame["lines"][1]["source"], json!("ai-assistant"));
    assert_eq!(
        blame["summary"],
        json!({"lines": {"ai-assistant": 2, "human": 1, "preexisting": 2},
               "aiPercent": 40.0, "humanPercent": 20.0})
    );
}

#[test]
fn a_state_changed_by_hand_is_refused() {
    let (_, state) = record(Value::Null, "app.py", None, "x\ny\n");
    // The snapshot edited, the signature kept.
    let mut edited = doc(&state);
    edited["files"]["app.py"]["snapshot"] = json!("x\nz\n");
    let request = |s: String| {
        json!({"fn": "attributionRecord", "seedB64": seed(AI), "state": s,
               "path": "app.py", "after": "x\n", "now": NOW})
    };
    assert!(refused(request(edited.to_string())).contains("does not verify"));
    // Signed again, by another key.
    let foreign = resign(edited.clone(), &pair(STRANGER), "did:key:x#attribution");
    assert!(refused(request(foreign.to_string())).contains("does not verify"));
    // Signed by the session key, but naming another session.
    let mut moved = edited.clone();
    moved["session"] = json!(pair(STRANGER).did_key());
    let moved = resign(moved, &pair(AI), "x#attribution");
    assert!(refused(request(moved.to_string())).contains("does not verify"));
    // An unsigned state, and text that is not JSON.
    let mut bare = edited;
    bare.as_object_mut().unwrap().remove("type");
    assert!(refused(request(bare.to_string())).contains("not signed"));
    assert!(refused(request("{".into())).contains("not signed"));
    // A name twice in one object.
    let twice = state.as_str().unwrap().replacen('{', "{\"type\":\"x\",", 1);
    assert!(refused(request(twice)).contains("not signed"));
    // Finalize checks it too, and the key it is told to expect.
    let files = json!({"app.py": "x\ny\n"});
    let mut f = json!({"fn": "attributionFinalize", "state": state, "files": files,
                       "humanSeedB64": seed(PERSON), "now": NOW});
    // Without the pinned key, a state is never taken on its own word.
    assert!(refused(f.clone()).contains("\"aiKey\""));
    f["aiKey"] = json!(pair(STRANGER).did_key());
    assert!(refused(f.clone()).contains("does not verify"));
    f["aiKey"] = json!(pair(AI).did_key());
    rules_json(&ed25519_only(&f)).unwrap();
}

#[test]
fn the_ai_lines_cannot_be_taken_while_the_attestation_is_there() {
    let (_, manifest, _) = honest();
    let person = pair(PERSON);
    let method = format!("{}#vouch", person.did_key());

    // The AI's lines called the person's, after the person changed the file.
    let mut taken = manifest.clone();
    let region = &mut taken["files"][0]["regions"][1];
    region["source"] = json!("human");
    region["author"] = json!(person.did_key());
    region.as_object_mut().unwrap().remove("lineDigests");
    let answer = verify(&resign(taken, &person, &method));
    assert_eq!(answer["valid"], json!(false));
    assert!(reasons(&answer).contains("the manifest gives no line to the AI"));

    // In the very text the AI attested, one of its lines taken.
    let ai_text = "a\nai one\nai two\nb\n";
    let (_, state) = record(Value::Null, "app.py", Some("a\nb\n"), ai_text);
    let exact = finalize(&state, json!({"app.py": ai_text}));
    assert_eq!(verify(&exact)["valid"], json!(true));
    let mut one = exact.clone();
    let regions = one["files"][0]["regions"].as_array_mut().unwrap();
    let digests = regions[1]["lineDigests"].clone();
    regions[1]["endLine"] = json!(2);
    regions[1]["lineDigests"] = json!([digests[0]]);
    let mine = json!({"startLine": 3, "endLine": 3, "source": "human",
                      "author": person.did_key(), "model": null});
    regions.insert(2, mine);
    let answer = verify(&resign(one, &person, &method));
    assert_eq!(
        answer["reasons"],
        json!([
            "app.py: the manifest does not give line 3 to the AI, and the AI attested \
                writing it in this very text"
        ])
    );

    // Given to a third person.
    let mut third = manifest.clone();
    third["files"][0]["regions"][3]["author"] = json!(pair(STRANGER).did_key());
    let answer = verify(&resign(third, &person, &method));
    assert!(reasons(&answer).contains("is not the one a human line has"));

    // A createdBy that is not the signer.
    let mut other = manifest.clone();
    other["createdBy"] = json!(pair(STRANGER).did_key());
    let answer = verify(&resign(other, &person, &method));
    assert!(reasons(&answer).contains("which is not the DID that signed"));

    // The same file twice, by another spelling of its path.
    let mut twice = manifest.clone();
    let mut copy = twice["files"][0].clone();
    copy["path"] = json!("./app.py");
    twice["files"].as_array_mut().unwrap().push(copy);
    let answer = verify(&resign(twice, &person, &method));
    assert!(reasons(&answer).contains("lists this file more than once"));

    // A source word nobody knows, and another document type.
    let mut word = manifest.clone();
    word["files"][0]["regions"][0]["source"] = json!("robot");
    let answer = verify(&resign(word, &person, &method));
    assert_eq!(
        answer["reasons"],
        json!(["app.py: lines 1-1 have an unknown source"])
    );
    let mut kind = manifest.clone();
    kind["type"] = json!("VouchAuthorshipAttestation");
    let answer = verify(&resign(kind, &person, &method));
    assert!(reasons(&answer).contains("not an attribution manifest"));

    // A region with no end.
    let mut open = manifest.clone();
    open["files"][0]["regions"][0]
        .as_object_mut()
        .unwrap()
        .remove("endLine");
    let answer = verify(&resign(open, &person, &method));
    assert!(reasons(&answer).contains("no startLine and endLine in order"));
}

#[test]
fn a_hash_has_one_spelling_and_every_listed_file_is_compared() {
    let person = pair(PERSON);
    let method = format!("{}#vouch", person.did_key());
    // The AI's lines given to the person in the very text the AI attested,
    // with the file's hash written in capitals.
    let ai_text = "a = 1\nb = 2\n";
    let (_, state) = record(Value::Null, "app.py", None, ai_text);
    let exact = finalize(&state, json!({"app.py": ai_text}));
    let mut upper = exact.clone();
    let sha = upper["files"][0]["sha256"].as_str().unwrap().to_uppercase();
    upper["files"][0]["sha256"] = json!(sha);
    let regions = upper["files"][0]["regions"].as_array_mut().unwrap();
    let digests = regions[0]["lineDigests"].clone();
    regions[0]["endLine"] = json!(1);
    regions[0]["lineDigests"] = json!([digests[0]]);
    regions.push(json!({"startLine": 2, "endLine": 2, "source": "human",
                        "author": person.did_key(), "model": null}));
    let answer = verify(&resign(upper.clone(), &person, &method));
    assert_eq!(
        answer["reasons"],
        json!(["app.py: the file has no sha256 (64 lower-case hex letters)"])
    );
    for bad in [
        json!("ab"),
        json!("zz".repeat(32)),
        json!(sha.to_lowercase() + "0"),
    ] {
        let mut m = upper.clone();
        m["files"][0]["sha256"] = bad.clone();
        assert_eq!(
            verify(&resign(m, &person, &method))["valid"],
            json!(false),
            "{bad}"
        );
    }
    // The attestation's own hash is held to the same rule.
    let mut att_upper = exact.clone();
    let mut att = att_upper["aiAttestations"][0].clone();
    att["sha256"] = json!(sha);
    att_upper["aiAttestations"][0] = resign(att, &pair(AI), "x#attribution");
    let answer = verify(&resign(att_upper, &person, &method));
    assert!(reasons(&answer).contains("it names no file"), "{answer}");

    // A listed file the caller did not hand over.
    let (_, manifest, files) = honest();
    let mut two = manifest.clone();
    let mut lib = two["files"][0].clone();
    lib["path"] = json!("lib.py");
    two["files"].as_array_mut().unwrap().push(lib);
    let two = resign(two, &person, &method);
    let answer = verify_with(&two, json!(pair(AI).did_key()), Some(files.clone()));
    assert_eq!(answer["valid"], json!(false));
    assert!(
        reasons(&answer).contains("lib.py: the file was not given, so it could not be compared")
    );
    assert_eq!(answer["filesCompared"], json!(true));
    let answer = verify_with(&two, json!(pair(AI).did_key()), None);
    assert_eq!(answer["filesCompared"], json!(false));
}

#[test]
fn one_file_under_two_spellings_is_refused() {
    let person = pair(PERSON);
    let method = format!("{}#vouch", person.did_key());
    let (_, manifest, _) = honest();
    for other in ["App.py", "APP.PY", ".\\app.py", "src/../app.py"] {
        let mut twice = manifest.clone();
        let mut copy = twice["files"][0].clone();
        copy["path"] = json!(other);
        twice["files"].as_array_mut().unwrap().push(copy);
        let answer = verify(&resign(twice, &person, &method));
        assert!(
            reasons(&answer).contains("lists this file more than once"),
            "{other}: {answer}"
        );
    }
    // Composed and decomposed letters: the core cannot tell, so it says no.
    let text = "x\n";
    let base = finalize(
        &Value::Null,
        json!({"caf\u{e9}.py": text, "cafe\u{301}.py": text}),
    );
    let answer = verify(&base);
    assert_eq!(answer["valid"], json!(false));
    assert!(
        reasons(&answer).contains("may be this same file"),
        "{answer}"
    );
    // A mark with a long slash over it, written as two characters or as
    // one, is one name to Python and to many disks: two answers for one
    // file are refused, with the files given or not. Python refuses these
    // too ("the manifest lists this file more than once").
    for (apart, joined) in [
        ("a<\u{338}b.py", "a\u{226e}b.py"),
        ("x=\u{338}.py", "x\u{2260}.py"),
        ("q>\u{338}", "q\u{226f}"),
    ] {
        let files = json!({apart: "x = 1\n", joined: "y = 2\nz = 3\n"});
        let manifest = finalize(&Value::Null, files.clone());
        for given in [None, Some(files)] {
            let answer = verify_with(&manifest, json!(pair(AI).did_key()), given);
            assert_eq!(answer["valid"], json!(false), "{apart:?}: {answer}");
            assert!(
                reasons(&answer).contains("may be this same file"),
                "{answer}"
            );
        }
        let answer = call(json!({
            "fn": "attributionBlame", "manifest": manifest.to_string(), "humanKey": jwk(&pair(PERSON)),
            "files": null,
        }));
        assert_eq!(answer["valid"], json!(false), "{answer}");
        assert_eq!(answer["summary"], Value::Null);
    }
}

#[test]
fn line_numbers_have_the_reference_s_limits() {
    let person = pair(PERSON);
    let method = format!("{}#vouch", person.did_key());
    let (_, manifest, _) = honest();
    let human = |end: u64| {
        json!([{"startLine": 1, "endLine": end, "source": "human",
                "author": person.did_key(), "model": null}])
    };
    let mut big = manifest.clone();
    big["aiAttestations"] = json!([]);
    big["files"][0]["lineCount"] = json!(2_000_000);
    big["files"][0]["regions"] = human(2_000_000);
    let answer = verify(&resign(big.clone(), &person, &method));
    assert_eq!(
        answer["reasons"],
        json!(["app.py: more than 1,000,000 lines, which no manifest describes"])
    );
    // No lineCount, and a region past the most a file may have.
    big["files"][0].as_object_mut().unwrap().remove("lineCount");
    let answer = verify(&resign(big.clone(), &person, &method));
    assert_eq!(
        answer["reasons"],
        json!(["app.py: lines 1-2000000 go past the end of the file"])
    );
    // A region past the lineCount.
    big["files"][0]["lineCount"] = json!(3);
    big["files"][0]["regions"] = human(4);
    let answer = verify(&resign(big.clone(), &person, &method));
    assert_eq!(
        answer["reasons"],
        json!(["app.py: lines 1-4 go past the end of the file"])
    );
    // Blame never builds more lines than a manifest may describe.
    big["files"][0].as_object_mut().unwrap().remove("lineCount");
    big["files"][0]["regions"] = human(9_007_199_254_740_991);
    let blame = call(json!({
        "fn": "attributionBlame", "manifest": resign(big, &person, &method).to_string(),
        "humanKey": jwk(&person), "aiKey": null, "path": "app.py", "files": null,
    }));
    assert_eq!(blame["valid"], json!(false));
    assert_eq!(blame["lines"], Value::Null);
    // An attestation span past the limit.
    let mut m = manifest.clone();
    let mut att = m["aiAttestations"][0].clone();
    att["aiLines"] = json!([[1, 1_000_001]]);
    m["aiAttestations"][0] = resign(att, &pair(AI), "x#attribution");
    let answer = verify(&resign(m, &person, &method));
    assert!(
        reasons(&answer).contains("its aiLines are not line ranges"),
        "{answer}"
    );
    // Finalize never writes such a manifest.
    let long = "x\n".repeat(1_000_001);
    let refusal = refused(json!({"fn": "attributionFinalize", "state": null,
        "aiKey": pair(AI).did_key(), "files": {"big.txt": long},
        "humanSeedB64": seed(PERSON), "now": NOW}));
    assert!(refusal.contains("more than 1,000,000 lines"), "{refusal}");
}

#[test]
fn created_by_must_be_a_did_in_its_one_spelling() {
    let person = pair(PERSON);
    let method = format!("{}#vouch", person.did_key());
    let (_, manifest, _) = honest();
    let upper = person.did_key().replacen("did:key:", "did:KEY:", 1);
    for created in [
        upper.as_str(),
        "did:x",
        "did:web:a b",
        "did:Web:example.com",
    ] {
        let mut m = manifest.clone();
        m["createdBy"] = json!(created);
        let answer = verify(&resign(m, &person, &method));
        assert_eq!(
            answer["reasons"],
            json!(["createdBy is not a DID"]),
            "{created}"
        );
    }
    refused(
        json!({"fn": "attributionFinalize", "state": null, "aiKey": pair(AI).did_key(),
        "files": {"a": "x\n"}, "humanSeedB64": seed(PERSON), "humanDid": upper, "now": NOW}),
    );
}

#[test]
fn ai_lines_need_the_pinned_key_and_the_attestation() {
    let (_, manifest, files) = honest();
    // No AI key: the manifest's own key is not used.
    let answer = verify_with(&manifest, Value::Null, None);
    assert!(reasons(&answer).contains("no AI key is pinned"));
    // The wrong AI key.
    let answer = verify_with(&manifest, json!(pair(STRANGER).did_key()), None);
    assert_eq!(answer["valid"], json!(false));
    // A key that is no key.
    let answer = verify_with(&manifest, json!("did:key:zNope"), None);
    assert!(reasons(&answer).contains("pinned AI key is not an Ed25519 key"));
    // The manifest's own key, only when asked, proves it agrees with itself.
    let trusted = call(json!({
        "fn": "attributionVerify", "manifest": manifest.to_string(),
        "humanKey": jwk(&pair(PERSON)), "trustManifestAiKey": true, "files": null,
    }));
    assert_eq!(trusted["valid"], json!(true));

    // The attestation left out: the AI regions have nothing behind them.
    let person = pair(PERSON);
    let method = format!("{}#vouch", person.did_key());
    let mut bare = manifest.clone();
    bare["aiAttestations"] = json!([]);
    let answer = verify(&resign(bare, &person, &method));
    assert!(reasons(&answer).contains("has no signed AI attestation"));

    // A line digest changed, and a file on disk that is not the one listed.
    let mut digest = manifest.clone();
    digest["files"][0]["regions"][1]["lineDigests"][0] = json!("00");
    let answer = verify(&resign(digest, &person, &method));
    assert!(reasons(&answer).contains("claim lines the AI attestation does not cover"));
    let mut disk = files.clone();
    disk["app.py"] = json!("a\nai one\nchanged\nb\nmine\n");
    let answer = verify_with(&manifest, json!(pair(AI).did_key()), Some(disk));
    assert!(reasons(&answer).contains("does not match the file's lines"));
    assert!(reasons(&answer).contains("content hash does not match"));

    // The human key wrong, or the signature broken.
    let mut wrong = json!({"fn": "attributionVerify", "manifest": manifest.to_string(),
                           "humanKey": jwk(&pair(STRANGER)), "aiKey": pair(AI).did_key(),
                           "files": null});
    assert!(reasons(&call(wrong.clone())).contains("human proof signature invalid"));
    wrong["humanKey"] = json!("not a key");
    assert!(reasons(&call(wrong)).contains("human proof error"));
    let mut broken = manifest.clone();
    broken["commit"] = json!("c2");
    assert!(reasons(&verify(&broken)).contains("human proof signature invalid"));
}

#[test]
fn an_attestation_from_elsewhere_does_not_count() {
    let (_, manifest, _) = honest();
    let person = pair(PERSON);
    let ai = pair(AI);
    let method = format!("{}#vouch", person.did_key());
    // The attestation for another file, signed by the AI key.
    let mut moved = manifest.clone();
    let mut att = moved["aiAttestations"][0].clone();
    att["path"] = json!("other.py");
    moved["aiAttestations"][0] = resign(att, &ai, "x#attribution");
    let answer = verify(&resign(moved, &person, &method));
    assert!(reasons(&answer).contains("which the manifest does not list"));
    assert!(reasons(&answer).contains("has no signed AI attestation"));
    // Two attestations for one file.
    let mut two = manifest.clone();
    let att = two["aiAttestations"][0].clone();
    two["aiAttestations"].as_array_mut().unwrap().push(att);
    let answer = verify(&resign(two, &person, &method));
    assert!(reasons(&answer).contains("more than one AI attestation"));
    // From another AI session.
    let mut stranger = manifest.clone();
    let mut att = stranger["aiAttestations"][0].clone();
    att["session"] = json!(pair(STRANGER).did_key());
    stranger["aiAttestations"][0] = resign(att, &ai, "x#attribution");
    let answer = verify(&resign(stranger, &person, &method));
    assert!(reasons(&answer).contains("from another AI session"));
}

#[test]
fn odd_manifests_give_reasons_and_never_a_yes() {
    let (_, manifest, _) = honest();
    let person = pair(PERSON);
    let method = format!("{}#vouch", person.did_key());
    let huge = u64::MAX;
    let mut cases = vec![
        json!(null),
        json!([]),
        json!({"type": "VouchAttributionManifest"}),
    ];
    for (field, value) in [
        ("startLine", json!(huge)),
        ("endLine", json!(huge)),
        ("startLine", json!(0)),
        ("startLine", json!(1.0)),
        ("lineDigests", json!("x")),
        ("lineDigests", json!([""])),
    ] {
        let mut m = manifest.clone();
        m["files"][0]["regions"][1][field] = value;
        cases.push(resign(m, &person, &method));
    }
    let mut m = manifest.clone();
    m["files"][0]["lineCount"] = json!(huge);
    m["files"][0]["regions"] = json!([{"startLine": 1, "endLine": huge, "source": "preexisting",
                                       "author": null, "model": null}]);
    cases.push(resign(m, &person, &method));
    let mut m = manifest.clone();
    m["aiAttestations"][0]["aiLines"] = json!([[1, huge]]);
    cases.push(resign(m, &person, &method));
    for case in cases {
        let answer = verify(&case);
        assert_eq!(answer["valid"], json!(false), "{case}");
        assert!(!answer["reasons"].as_array().unwrap().is_empty());
        let blame = call(json!({
            "fn": "attributionBlame", "manifest": case.to_string(),
            "humanKey": jwk(&person), "aiKey": pair(AI).did_key(), "path": "app.py",
            "files": null,
        }));
        assert_eq!(blame["lines"], Value::Null);
        assert_eq!(blame["summary"], Value::Null);
    }
    // Text that is not JSON, and a name twice in one object.
    for text in ["{", "{\"type\":1,\"type\":2}"] {
        let answer = call(json!({"fn": "attributionVerify", "manifest": text,
                                 "humanKey": jwk(&person), "files": null}));
        assert_eq!(answer["valid"], json!(false));
    }
}

#[test]
fn the_person_lines_and_the_ai_lines_follow_each_edit() {
    // The AI writes, the person changes a line, the AI writes again.
    let (_, s1) = record(Value::Null, "f.txt", None, "one\ntwo\n");
    let changed = call(json!({
        "fn": "attributionObserve", "seedB64": seed(AI), "state": s1, "path": "f.txt",
        "content": "one\nTWO\n", "now": NOW,
    }));
    assert_eq!(changed["changed"], json!(true));
    let same = call(json!({
        "fn": "attributionObserve", "seedB64": seed(AI), "state": changed["state"],
        "path": "f.txt", "content": "one\nTWO\n", "now": NOW,
    }));
    assert_eq!(same, json!({"changed": false, "state": changed["state"]}));
    let (att, s3) = record(changed["state"].clone(), "f.txt", None, "one\nTWO\nthree\n");
    let att = doc(&att);
    assert_eq!(att["aiLines"], json!([[1, 1], [3, 3]]));
    let tags: Vec<Value> = doc(&s3)["files"]["f.txt"]["authorship"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["source"].clone())
        .collect();
    assert_eq!(
        tags,
        [json!("ai-assistant"), json!("human"), json!("ai-assistant")]
    );
    // A file the AI never touched is all the person's.
    let manifest = finalize(&s3, json!({"f.txt": "one\nTWO\nthree\n", "new.md": "hi\n"}));
    assert_eq!(manifest["files"][1]["regions"][0]["source"], json!("human"));
    assert_eq!(verify(&manifest)["valid"], json!(true));
    // Finalizing never asks for the AI's seed.
    let with_seed = json!({"fn": "attributionFinalize", "state": s3, "files": {},
                           "humanSeedB64": seed(PERSON), "seedB64": seed(AI), "now": NOW});
    assert!(refused(with_seed).contains("does not know"));
}

#[test]
fn bad_requests_are_refused() {
    let base = json!({"fn": "attributionRecord", "seedB64": seed(AI), "state": null,
                      "path": "a", "after": "x", "now": NOW});
    for (field, value) in [
        ("now", json!("2026-12-24T10:00:00.5Z")),
        ("now", json!("2026-12-24 10:00:00")),
        ("seedB64", json!("AAAA")),
        ("seedB64", json!(STANDARD.encode([1u8; 31]))),
        ("path", json!("")),
        ("path", json!(5)),
        ("after", json!(null)),
        ("model", json!(5)),
        ("state", json!({})),
        ("extra", json!(1)),
    ] {
        let mut request = base.clone();
        request[field] = value;
        refused(request);
    }
    let finalize = json!({"fn": "attributionFinalize", "state": null, "aiKey": pair(AI).did_key(),
                          "files": {"a": "x"}, "humanSeedB64": seed(PERSON), "now": NOW});
    rules_json(&ed25519_only(&finalize)).unwrap();
    for (field, value) in [
        ("humanDid", json!(pair(STRANGER).did_key())),
        ("humanDid", json!("nobody")),
        ("files", json!({"a": 5})),
        ("files", json!({"": "x"})),
        ("aiKey", json!(null)),
        ("aiKey", json!("zBad")),
    ] {
        let mut request = finalize.clone();
        request[field] = value;
        refused(request);
    }
    refused(json!({"fn": "attributionVerify", "manifest": "{}"}));
    // Leaving the files out is an error: null says the caller chose not to
    // compare them.
    refused(json!({"fn": "attributionVerify", "manifest": "{}", "humanKey": "k"}));
    refused(
        json!({"fn": "attributionVerify", "manifest": "{}", "humanKey": "k", "files": {"a": 1}}),
    );
}

// ---------------------------------------------------------------------------
// Provenance
// ---------------------------------------------------------------------------

const AGENT: u8 = 9;

fn signed(extra: Value) -> Value {
    let mut request = json!({
        "fn": "provenanceSign", "seedB64": seed(AGENT), "output": "the answer",
        "modelWeightsHash": "uWeights", "id": "urn:uuid:1", "now": NOW,
    });
    for (k, v) in extra.as_object().unwrap() {
        request[k] = v.clone();
    }
    doc(&call(request)["credential"])
}

fn check(credential: &Value, key: Value) -> Value {
    call(json!({"fn": "provenanceVerify", "credential": credential.to_string(), "publicKey": key}))
}

#[test]
fn digests_match_the_reference() {
    // From vouch/profiles/media/provenance.py.
    for (request, want) in [
        (
            json!({"output": "the answer"}),
            "up8mYXUbKVxk1dSXMNlZB5F1ogvtmlJ1MCJiYg_gUjIs",
        ),
        (
            json!({"output": {"z": 1, "a": true}}),
            "ukDWWEj74WW0TLrcPrkwXHwEz7Xzb6ePmpn0BwIxcaZI",
        ),
        (
            json!({"outputB64": "AAE="}),
            "utBP0fRPuL-bIRbLuFBr4HehY307FSaWLeXC7lmRbyNI",
        ),
        (
            json!({"output": ""}),
            "u47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU",
        ),
    ] {
        let mut request = request;
        request["fn"] = json!("outputDigest");
        assert_eq!(call(request)["digest"], json!(want));
    }
    for bad in [
        json!({"fn": "outputDigest"}),
        json!({"fn": "outputDigest", "output": [1]}),
        json!({"fn": "outputDigest", "output": 5}),
        json!({"fn": "outputDigest", "output": "a", "outputB64": "AA=="}),
        json!({"fn": "outputDigest", "outputB64": "%%%"}),
    ] {
        refused(bad);
    }
}

#[test]
fn an_issuer_must_be_a_did_in_its_one_spelling() {
    let agent = pair(AGENT);
    let victim = pair(STRANGER);
    let upper = victim.did_key().replacen("did:key:", "did:KEY:", 1);
    // Signing refuses to write such an issuer.
    for did in [
        upper.as_str(),
        "did:x",
        "did:web:a b",
        "did:Web:example.com",
        "did:web:example.com\n",
    ] {
        refused(json!({
            "fn": "provenanceSign", "seedB64": seed(AGENT), "did": did, "output": "the answer",
            "modelWeightsHash": "uWeights", "id": "urn:uuid:1", "now": NOW,
        }));
    }
    // A credential written by hand with the victim's key in capitals, signed
    // by the attacker, is not taken with the attacker's own key.
    let mut forged = signed(json!({}));
    forged["issuer"] = json!(upper);
    let method = format!("{upper}#{}", upper.trim_start_matches("did:KEY:"));
    forged["proof"]["verificationMethod"] = json!(method);
    let forged = resign(forged, &agent, &method);
    let answer = check(&forged, json!(agent.did_key()));
    assert_eq!(answer["valid"], json!(false), "{answer}");
}

#[test]
fn a_statement_verifies_only_for_its_issuer_and_key() {
    let agent = pair(AGENT);
    let credential = signed(json!({}));
    assert_eq!(credential["issuer"], json!(agent.did_key()));
    for key in [
        json!(agent.did_key()),
        json!(agent.public_multikey()),
        json!(jwk(&agent)),
        serde_json::from_str::<Value>(&jwk(&agent)).unwrap(),
    ] {
        let answer = check(&credential, key);
        assert_eq!(answer["valid"], json!(true));
        assert_eq!(answer["subject"]["output"], json!("the answer"));
    }
    let stranger = pair(STRANGER);
    let no = json!({"valid": false, "reason": "invalid_proof", "subject": null});
    assert_eq!(check(&credential, json!(stranger.did_key())), no);
    assert_eq!(check(&credential, json!("not a key")), no);

    // Signed by the key given, but naming another issuer.
    let mut other = credential.clone();
    other["issuer"] = json!(stranger.did_key());
    let method = credential["proof"]["verificationMethod"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        check(&resign(other, &agent, &method), json!(agent.did_key())),
        no
    );
    // A did:web issuer signed by this key passes only for its own method.
    let web = signed(json!({"did": "did:web:agent.example"}));
    assert_eq!(
        web["proof"]["verificationMethod"],
        json!("did:web:agent.example#key-1")
    );
    assert_eq!(check(&web, json!(agent.did_key()))["valid"], json!(true));
    let mut elsewhere = web.clone();
    elsewhere["proof"]["verificationMethod"] = json!("did:web:other.example#key-1");
    let elsewhere = resign(elsewhere, &agent, "did:web:other.example#key-1");
    assert_eq!(check(&elsewhere, json!(agent.did_key())), no);
    // A changed output, a changed type, no bindings.
    let mut changed = credential.clone();
    changed["credentialSubject"]["output"] = json!("another answer");
    assert_eq!(check(&changed, json!(agent.did_key())), no);
    let mut kind = credential.clone();
    kind["type"] = json!(["VerifiableCredential"]);
    assert_eq!(
        check(&resign(kind, &agent, &method), json!(agent.did_key())),
        no
    );
    let mut empty = credential.clone();
    empty["credentialSubject"]["provenance"] = json!({});
    assert_eq!(
        check(&resign(empty, &agent, &method), json!(agent.did_key())),
        no
    );
    let mut number = credential.clone();
    number["credentialSubject"]["provenance"]["modelWeightsHash"] = json!(5);
    assert_eq!(
        check(&resign(number, &agent, &method), json!(agent.did_key())),
        no
    );
    // Text that is not JSON.
    let answer = call(json!({"fn": "provenanceVerify", "credential": "{",
                             "publicKey": agent.did_key()}));
    assert_eq!(answer, no);
}

#[test]
fn the_context_root_matches_the_reference_and_catches_a_swap() {
    // From vouch/profiles/media/provenance.py.
    let root = |request: Value| {
        let mut request = request;
        request["fn"] = json!("contextRoot");
        call(request)["root"].clone()
    };
    assert_eq!(
        root(json!({"chunks": ["a"]})),
        json!("uAippeebat6pa5MPl5F9-l3ESp-Y1k4INvsHsc4ok-Tw")
    );
    assert_eq!(
        root(json!({"chunks": ["a", "b", "c"]})),
        json!("uNmQuc8JUCrEh46a_lUWwokmCzYMOsT080Z3jzmwCHsE")
    );
    // An object is its JCS text; bytes come in base64. The reference's
    // [{"k": "v"}, b"x"].
    let mixed = json!("uPh_DuJklXiaTIhmRdUeWO5I_KSMUTk8gxZTcI45xkE4");
    let jcs = STANDARD.encode(br#"{"k":"v"}"#);
    assert_eq!(root(json!({"chunksB64": [jcs, "eA=="]})), mixed);
    for bad in [
        json!({"fn": "contextRoot", "chunks": []}),
        json!({"fn": "contextRoot", "chunks": [1]}),
        json!({"fn": "contextRoot", "chunks": "a"}),
        json!({"fn": "contextRoot", "chunks": ["a"], "chunksB64": ["YQ=="]}),
        json!({"fn": "contextRoot"}),
    ] {
        refused(bad);
    }

    let agent = pair(AGENT);
    let credential = signed(json!({"modelWeightsHash": null, "chunks": ["doc one", {"id": 2}]}));
    assert_eq!(
        credential["credentialSubject"]["provenance"]["contextRoot"]["algorithm"],
        json!("merkle-sha-256")
    );
    let context = |chunks: Value| {
        call(
            json!({"fn": "provenanceVerify", "credential": credential.to_string(),
                    "publicKey": agent.did_key(), "chunks": chunks}),
        )
    };
    assert_eq!(context(json!(["doc one", {"id": 2}]))["valid"], json!(true));
    assert_eq!(
        context(json!([{"id": 2}, "doc one"]))["reason"],
        json!("context_root_mismatch")
    );
    assert_eq!(
        context(json!(["doc one"]))["reason"],
        json!("context_root_mismatch")
    );
    assert_eq!(context(json!([]))["reason"], json!("context_root_mismatch"));
    // A statement with no context root cannot fit any context.
    let weights_only = signed(json!({}));
    let answer = call(
        json!({"fn": "provenanceVerify", "credential": weights_only.to_string(),
                             "publicKey": agent.did_key(), "chunks": ["doc one"]}),
    );
    assert_eq!(answer["reason"], json!("missing_binding"));
}

#[test]
fn a_run_again_must_fit() {
    let agent = pair(AGENT);
    let credential = signed(json!({"includeOutput": false}));
    assert!(credential["credentialSubject"].get("output").is_none());
    let replay = |extra: Value| {
        let mut request = json!({"fn": "replayCheck", "credential": credential.to_string(),
                                 "publicKey": agent.did_key()});
        for (k, v) in extra.as_object().unwrap() {
            request[k] = v.clone();
        }
        call(request)
    };
    assert_eq!(
        replay(json!({"output": "the answer"}))["valid"],
        json!(true)
    );
    assert_eq!(
        replay(json!({"output": "the answer", "modelWeightsHash": "uWeights"}))["reason"],
        Value::Null
    );
    assert_eq!(
        replay(json!({"output": "other"}))["reason"],
        json!("output_mismatch")
    );
    assert_eq!(
        replay(json!({"modelWeightsHash": "uOther"}))["reason"],
        json!("weights_mismatch")
    );
    // Asking nothing is no yes.
    refused(
        json!({"fn": "replayCheck", "credential": credential.to_string(),
                   "publicKey": agent.did_key()}),
    );
    // A forged statement fits nothing.
    let mut forged = credential.clone();
    forged["credentialSubject"]["outputDigest"]["digest"] = json!("uForged");
    let answer = call(
        json!({"fn": "replayCheck", "credential": forged.to_string(),
                             "publicKey": agent.did_key(), "output": "x"}),
    );
    assert_eq!(answer["reason"], json!("invalid_proof"));
}

#[test]
fn signing_refuses_what_cannot_be_checked() {
    let base = json!({"fn": "provenanceSign", "seedB64": seed(AGENT), "output": "x",
                      "modelWeightsHash": "uW", "now": NOW});
    for (field, value) in [
        ("modelWeightsHash", json!(null)),
        ("modelWeightsHash", json!("")),
        ("modelWeightsHash", json!(5)),
        ("did", json!(pair(STRANGER).did_key())),
        ("did", json!("agent")),
        ("output", json!([1])),
        ("outputB64", json!("AA==")),
        ("now", json!("yesterday")),
        ("sampler", json!("hot")),
        ("unknown", json!(1)),
    ] {
        let mut request = base.clone();
        request[field] = value;
        refused(request);
    }
    // Bytes are signed by digest only.
    let mut bytes = base.clone();
    bytes.as_object_mut().unwrap().remove("output");
    bytes["outputB64"] = json!("AAE=");
    refused(bytes.clone());
    bytes["includeOutput"] = json!(false);
    let credential = doc(&call(bytes)["credential"]);
    assert_eq!(
        credential["credentialSubject"]["outputDigest"]["digest"],
        json!("utBP0fRPuL-bIRbLuFBr4HehY307FSaWLeXC7lmRbyNI")
    );
    // The context as chunks and as a root at once.
    let mut both = base.clone();
    both["contextRoot"] = json!("uRoot");
    both["chunks"] = json!(["a"]);
    refused(both);
    // A fresh id each time when none is given.
    let one = doc(&call(base.clone())["credential"]);
    let two = doc(&call(base)["credential"]);
    assert_ne!(one["id"], two["id"]);
    assert!(one["id"].as_str().unwrap().starts_with("urn:uuid:"));
}

// ---------------------------------------------------------------------------
// The reference's own answers
// ---------------------------------------------------------------------------

/// The fields that hold a signed document as text: compared as JSON.
const DOCUMENTS: &[&str] = &["state", "attestation", "manifest", "credential"];

#[test]
#[ignore = "needs VOUCH_WHO_CASES, a file of cases from Python"]
fn the_core_gives_the_references_answers() {
    let path = std::env::var("VOUCH_WHO_CASES").expect("VOUCH_WHO_CASES");
    let text = std::fs::read_to_string(&path).expect("the cases file");
    let (mut count, mut wrong) = (0, Vec::new());
    for line in text.lines().filter(|l| !l.is_empty()) {
        let case: Value = serde_json::from_str(line).unwrap();
        let name = case["name"].as_str().unwrap_or("?").to_string();
        let got = rules_json_text(ed25519_only(&case["request"]).to_string());
        count += 1;
        let got = match got {
            Ok(got) => got,
            Err(e) => {
                wrong.push(format!("{name}: refused: {e}"));
                continue;
            }
        };
        for (field, want) in case["expect"].as_object().unwrap() {
            let have = &got[field];
            let same = if DOCUMENTS.contains(&field.as_str()) && want.is_string() {
                have.is_string()
                    && serde_json::from_str::<Value>(have.as_str().unwrap()).ok()
                        == serde_json::from_str::<Value>(want.as_str().unwrap()).ok()
            } else {
                have == want
            };
            if !same {
                wrong.push(format!("{name}: {field}: core {have} python {want}"));
            }
        }
    }
    assert!(count > 0, "no cases in {path}");
    eprintln!("{count} steps, {} differ", wrong.len());
    assert!(
        wrong.is_empty(),
        "{}",
        wrong[..wrong.len().min(20)].join("\n")
    );
}
