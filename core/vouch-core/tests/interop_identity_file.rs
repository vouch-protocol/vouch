//! Saved identities and key files, through the identity entry point.
//!
//! The files Python and TypeScript wrote open to the keys they hold, a file
//! the core locks opens again, and every request that could weaken a file
//! is refused. The cases the Python reference judged one by one are in the
//! unit tests of `identity_file.rs`. `answer_requests` at the end lets a
//! script compare the core with the Python reference on many random files.

#![cfg(feature = "std")]

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};
use vouch_core::identity::rules_json;
use vouch_core::keys::Ed25519KeyPair;
use vouch_core::pq::MlDsaKeyPair;
use vouch_core::slh::SlhDsa128KeyPair;

const PASSPHRASE: &str = "a long test passphrase";

fn call(request: Value) -> Value {
    rules_json(&request).unwrap_or_else(|e| panic!("{request}: {e}"))
}

fn refused(request: Value) -> String {
    match rules_json(&request) {
        Ok(answer) => panic!("{request} was answered: {answer}"),
        Err(e) => e.to_string(),
    }
}

fn b64(raw: &[u8]) -> String {
    STANDARD.encode(raw)
}

/// `K` for a new key, with the post-quantum keys asked for.
fn new_keys(did: Option<&str>, mldsa: bool, slhdsa128: bool) -> Value {
    let pair = Ed25519KeyPair::generate().unwrap();
    let did = did.map(str::to_string).unwrap_or_else(|| pair.did_key());
    let mut keys = json!({
        "did": did,
        "ed25519Seed": b64(&pair.seed()),
        "ed25519PublicKey": b64(&pair.public_key()),
    });
    if mldsa {
        let pq = MlDsaKeyPair::generate(vouch_core::pq::MlDsaLevel::L44).unwrap();
        keys["mldsaSecretKey"] = json!(b64(&pq.secret_key()));
        keys["mldsaPublicKey"] = json!(b64(&pq.public_key()));
    }
    if slhdsa128 {
        let slh = SlhDsa128KeyPair::generate().unwrap();
        keys["slhdsa128SecretKey"] = json!(b64(&slh.secret_key()));
        keys["slhdsa128PublicKey"] = json!(b64(&slh.public_key()));
    }
    keys
}

fn seal(keys: &Value, passphrase: &str) -> String {
    call(json!({"fn": "sealFile", "keys": keys, "passphrase": passphrase}))["text"]
        .as_str()
        .unwrap()
        .to_string()
}

fn open(text: &str, did: &str, passphrase: Option<&str>) -> Value {
    call(
        json!({"fn": "openFile", "textB64": b64(text.as_bytes()), "did": did, "passphrase": passphrase}),
    )
}

fn problem(answer: &Value) -> (String, String) {
    let problem = &answer["problem"];
    assert!(answer.get("keys").is_none(), "{answer}");
    (
        problem["kind"].as_str().unwrap().to_string(),
        problem["text"].as_str().unwrap().to_string(),
    )
}

#[test]
fn a_sealed_identity_opens_again() {
    let mut keys = new_keys(Some("did:web:agent.example"), true, true);
    keys["other"] = json!([
        {"id": "#key-7", "alg": "Future", "x": [1, 2.5, -3, 1e300, 0.0001, 18446744073709551615u64]},
        {"id": "#key-8", "note": "caf\u{e9} \u{1f600} \u{2028} \u{7f}", "deep": {"a": {"b": [null, true]}}},
    ]);
    let text = seal(&keys, PASSPHRASE);
    assert!(text.starts_with(
        "{\n  \"v\": 2,\n  \"id\": \"did:web:agent.example\",\n  \"algo\": \"Ed25519\",\n"
    ));
    assert!(text.contains("\"n\": 16384,\n      \"r\": 8,\n      \"p\": 1,"));
    assert!(!text.contains(keys["ed25519Seed"].as_str().unwrap()));
    // The text holds no character outside printable ASCII, as Python writes it.
    assert!(text
        .bytes()
        .all(|b| b == b'\n' || (0x20..0x7f).contains(&b)));

    let opened = open(&text, "did:web:agent.example", Some(PASSPHRASE));
    assert_eq!(opened["locked"], json!(true));
    assert_eq!(opened["keys"], keys);

    // Only Ed25519: no key list, version 1.
    let plain_keys = new_keys(Some("did:web:plain.example"), false, false);
    let text = seal(&plain_keys, PASSPHRASE);
    assert!(text.starts_with("{\n  \"v\": 1,"));
    assert!(!text.contains("\"keys\""));
    assert_eq!(
        open(&text, "did:web:plain.example", Some(PASSPHRASE))["keys"],
        plain_keys
    );

    // A did:key identity, and a DID outside ASCII.
    let key_did = new_keys(None, true, false);
    let did = key_did["did"].as_str().unwrap().to_string();
    assert_eq!(open(&seal(&key_did, "p"), &did, Some("p"))["keys"], key_did);
    let odd = new_keys(
        Some("did:web:caf\u{e9}.example:\u{1f600}:\u{2028}:\u{7f}"),
        true,
        false,
    );
    let text = seal(&odd, PASSPHRASE);
    assert!(text.contains("did:web:caf\\u00e9.example:\\ud83d\\ude00:\\u2028:\\u007f"));
    assert_eq!(
        open(&text, odd["did"].as_str().unwrap(), Some(PASSPHRASE))["keys"],
        odd
    );
}

#[test]
fn a_sealed_identity_is_refused_without_its_passphrase() {
    let keys = new_keys(Some("did:web:agent.example"), true, false);
    let text = seal(&keys, PASSPHRASE);
    let did = "did:web:agent.example";
    let wrong = (
        "password".into(),
        "Decryption failed. Invalid password or corrupted file.".into(),
    );
    let locked = (
        "locked".into(),
        "Password required to decrypt identity".into(),
    );
    assert_eq!(problem(&open(&text, did, Some("not it"))), wrong);
    assert_eq!(problem(&open(&text, did, None)), locked);
    assert_eq!(problem(&open(&text, did, Some(""))), locked);
    assert_eq!(
        problem(&open(&text, "did:web:other.example", Some(PASSPHRASE))),
        (
            "other".into(),
            "the keystore file for did:web:other.example names a different identity".into()
        )
    );
    // The same file with its DID changed and asked for under the new name:
    // the post-quantum row is bound to the old DID.
    let moved = text.replace("did:web:agent.example", "did:web:moved.example");
    assert_eq!(
        problem(&open(&moved, "did:web:moved.example", Some(PASSPHRASE))),
        (
            "damaged".into(),
            "identity file is damaged: its ML-DSA-44 key cannot be read".into()
        )
    );
}

#[test]
fn each_seal_has_its_own_salt_and_nonces() {
    let keys = new_keys(Some("did:web:agent.example"), true, true);
    let first: Value = serde_json::from_str(&seal(&keys, PASSPHRASE)).unwrap();
    let second: Value = serde_json::from_str(&seal(&keys, PASSPHRASE)).unwrap();
    let nonces = |file: &Value| {
        let mut all = vec![file["cipher"]["nonce"].as_str().unwrap().to_string()];
        for row in file["keys"].as_array().unwrap() {
            all.push(row["cipher"]["nonce"].as_str().unwrap().to_string());
        }
        all
    };
    assert_ne!(
        first["kdf"]["params"]["salt"],
        second["kdf"]["params"]["salt"]
    );
    let (a, b) = (nonces(&first), nonces(&second));
    assert_eq!(a.len(), 3);
    for nonce in &a {
        assert_eq!(STANDARD.decode(nonce).unwrap().len(), 12);
        assert_eq!(a.iter().filter(|n| *n == nonce).count(), 1);
        assert!(!b.contains(nonce));
    }
    assert_eq!(
        STANDARD
            .decode(first["kdf"]["params"]["salt"].as_str().unwrap())
            .unwrap()
            .len(),
        16
    );
}

#[test]
fn a_seal_never_takes_a_salt_a_nonce_or_keys_that_do_not_belong_together() {
    let keys = new_keys(Some("did:web:agent.example"), true, true);
    let seal_with = |request: Value| refused(request);
    for extra in ["salt", "nonce", "n", "settings"] {
        let mut request = json!({"fn": "sealFile", "keys": keys, "passphrase": PASSPHRASE});
        request[extra] = json!("AAAAAAAAAAAAAAAA");
        assert!(seal_with(request).contains("does not know"), "{extra}");
    }
    for passphrase in [json!(""), json!(null), json!(7)] {
        let request = json!({"fn": "sealFile", "keys": keys, "passphrase": passphrase});
        assert!(seal_with(request).contains("an identity file is saved locked"));
    }
    assert!(seal_with(json!({"fn": "sealFile", "keys": keys})).contains("saved locked"));

    let other = new_keys(Some("did:web:agent.example"), true, true);
    let changed = |name: &str, value: Value| {
        let mut k = keys.clone();
        if value.is_null() {
            k.as_object_mut().unwrap().remove(name);
        } else {
            k[name] = value;
        }
        seal_with(json!({"fn": "sealFile", "keys": k, "passphrase": PASSPHRASE}))
    };
    assert!(
        changed("ed25519PublicKey", other["ed25519PublicKey"].clone())
            .contains("is not the public key")
    );
    // A public half that is left out is worked out from its private half,
    // as load does: the one reader of K is the same everywhere.
    for name in ["ed25519PublicKey", "mldsaPublicKey", "slhdsa128PublicKey"] {
        let mut k = keys.clone();
        k.as_object_mut().unwrap().remove(name);
        let text = call(json!({"fn": "sealFile", "keys": k, "passphrase": PASSPHRASE}))["text"]
            .as_str()
            .unwrap()
            .to_string();
        let opened = open(&text, keys["did"].as_str().unwrap(), Some(PASSPHRASE));
        assert_eq!(opened["keys"], keys, "{name}");
        let loaded = call(json!({"fn": "load", "keys": k}));
        assert_eq!(loaded["keys"], keys, "{name}");
    }
    assert!(changed("did", json!("not a did")).contains("DID"));
    assert!(changed("ed25519Seed", json!("AAAA")).contains("32 bytes"));
    assert!(changed("ed25519Seed", json!(b64(&[1u8; 33]))).contains("32 bytes"));
    assert!(
        changed("mldsaPublicKey", other["mldsaPublicKey"].clone()).contains("does not match")
    );
    assert!(changed("mldsaSecretKey", Value::Null).contains("half of a key"));
    assert!(
        changed("slhdsa128PublicKey", other["slhdsa128PublicKey"].clone())
            .contains("does not match")
    );
    assert!(changed("slhdsa128SecretKey", Value::Null).contains("half of a key"));
    assert!(changed("did", json!("")).contains("DID"));
    assert!(changed("did", json!(7)).contains("DID"));
    assert!(changed("did", json!(new_keys(None, false, false)["did"]))
        .contains("did:key of another key"));
    assert!(changed("extra", json!(1)).contains("takes only"));
    assert!(changed("other", json!({"id": "#key-7"})).contains("list of key rows"));
    assert!(changed("other", json!(["row"])).contains("list of key rows"));
    for row in [
        json!({"id": "#key-2"}),
        json!({"alg": "ML-DSA-44", "id": "#key-9"}),
        json!({"alg": "SLH-DSA-SHA2-128s"}),
    ] {
        assert!(changed("other", json!([row])).contains("knows"), "{row}");
        // load and sign read K the same way.
        let mut k = keys.clone();
        k["other"] = json!([row]);
        assert!(
            refused(json!({"fn": "load", "keys": k})).contains("knows"),
            "{row}"
        );
    }
    // What sealFile refuses, load refuses, and the other way round.
    for (name, value) in [
        ("did", json!("not a did")),
        ("did", json!("")),
        ("ed25519Seed", json!("AAAA")),
        ("mldsaPublicKey", other["mldsaPublicKey"].clone()),
    ] {
        let mut k = keys.clone();
        k[name] = value.clone();
        let sealed = rules_json(&json!({"fn": "sealFile", "keys": k, "passphrase": PASSPHRASE}));
        let loaded = rules_json(&json!({"fn": "load", "keys": k}));
        assert!(sealed.is_err() && loaded.is_err(), "{name} {value}");
    }
    let mut deep = json!(1);
    for _ in 0..62 {
        deep = json!([deep]);
    }
    assert!(changed("other", json!([{"id": "#key-7", "x": deep}])).contains("nested too deeply"));
    assert!(
        seal_with(json!({"fn": "sealFile", "keys": "text", "passphrase": PASSPHRASE}))
            .contains("must be an object")
    );
}

#[test]
fn an_open_takes_only_what_it_names() {
    let text = seal(
        &new_keys(Some("did:web:agent.example"), false, false),
        PASSPHRASE,
    );
    let encoded = b64(text.as_bytes());
    let base = json!({"fn": "openFile", "textB64": encoded, "did": "did:web:agent.example", "passphrase": PASSPHRASE});
    let mut extra = base.clone();
    extra["keys"] = json!({});
    assert!(refused(extra).contains("does not know"));
    for (name, value) in [
        ("textB64", json!("not base64!")),
        ("textB64", json!(7)),
        ("did", json!(null)),
        ("passphrase", json!(7)),
    ] {
        let mut request = base.clone();
        request[name] = value;
        refused(request);
    }
    // Text past 1 MiB is a file too large to read.
    let big = json!({"fn": "openFile", "textB64": "A".repeat(1_500_000), "did": "did:web:x"});
    assert_eq!(
        problem(&call(big)),
        (
            "damaged".into(),
            "identity file is damaged: it is too large".into()
        )
    );
    let mut padded = text.clone().into_bytes();
    padded.resize((1 << 20) + 1, b' ');
    let answer =
        call(json!({"fn": "openFile", "textB64": b64(&padded), "did": "did:web:agent.example"}));
    assert_eq!(
        problem(&answer).1,
        "identity file is damaged: it is too large"
    );
}

#[test]
fn a_file_naming_a_did_key_must_hold_that_key() {
    let mine = new_keys(None, false, false);
    let theirs = new_keys(None, false, false);
    let did = mine["did"].as_str().unwrap();
    let their_did = theirs["did"].as_str().unwrap();
    let text = seal(&theirs, PASSPHRASE).replace(their_did, did);
    assert_eq!(
        problem(&open(&text, did, Some(PASSPHRASE))),
        (
            "damaged".into(),
            "identity file is damaged: its DID is the did:key of another key".into()
        )
    );
}

#[test]
fn key_files_are_written_and_read_as_python_does() {
    for (mldsa, slhdsa128) in [(false, false), (true, false), (true, true), (false, true)] {
        let keys = new_keys(Some("did:web:agent.example"), mldsa, slhdsa128);
        let text = call(json!({"fn": "writeKeyFile", "keys": keys}))["text"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(text.starts_with("{\n  \"id\": \"did:web:agent.example\",\n  \"verificationMethod\": [\n    {\n      \"id\": \"did:web:agent.example#key-1\",\n      \"type\": \"Multikey\","));
        assert!(text.ends_with("}\n"));
        assert_eq!(
            call(json!({"fn": "readKeyFile", "textB64": b64(text.as_bytes())}))["keys"],
            keys
        );
    }
    // Rows of unknown kinds have no place in a key file.
    let mut keys = new_keys(Some("did:web:agent.example"), false, false);
    keys["other"] = json!([{"id": "#key-7"}]);
    let text = call(json!({"fn": "writeKeyFile", "keys": keys}))["text"]
        .as_str()
        .unwrap()
        .to_string();
    keys.as_object_mut().unwrap().remove("other");
    assert_eq!(
        call(json!({"fn": "readKeyFile", "textB64": b64(text.as_bytes())}))["keys"],
        keys
    );
    // A key file names a DID.
    let mut not_did = new_keys(Some("agent"), false, false);
    assert!(refused(json!({"fn": "writeKeyFile", "keys": not_did}))
        .contains("names its identity with a DID"));
    not_did["did"] = json!("did:web:agent.example");
    assert!(call(json!({"fn": "writeKeyFile", "keys": not_did}))
        .get("text")
        .is_some());
}

#[test]
fn key_files_that_do_not_hold_together_are_refused() {
    let keys = new_keys(Some("did:web:a.example"), true, true);
    let text = call(json!({"fn": "writeKeyFile", "keys": keys}))["text"]
        .as_str()
        .unwrap()
        .to_string();
    let file: Value = serde_json::from_str(&text).unwrap();
    let read = |file: &Value| {
        refused(json!({"fn": "readKeyFile", "textB64": b64(file.to_string().as_bytes())}))
    };
    let reason = |e: String| e.trim_start_matches("json error: ").to_string();

    let mut f = file.clone();
    f["verificationMethod"][0]["id"] = json!("did:web:a.example#key-2");
    assert_eq!(
        reason(read(&f)),
        "key 1 of the key file: the Ed25519 key's id must be did:web:a.example#key-1"
    );
    let mut f = file.clone();
    f["verificationMethod"][1]["controller"] = json!("did:web:b.example");
    assert_eq!(
        reason(read(&f)),
        "key 2 of the key file: its controller is not did:web:a.example"
    );
    // A long or odd DID is not repeated: a key may have been pasted there.
    let odd = format!(
        "did:web:a.example\u{1b}[2J\u{202e}{}",
        "SECRET-PASTED-HERE".repeat(200)
    );
    let mut f = file.clone();
    f["id"] = json!(odd);
    for (i, method) in f["verificationMethod"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .enumerate()
    {
        method["controller"] = json!(odd);
        method["id"] = json!(format!("{odd}#key-{}", i + 1));
    }
    f["verificationMethod"][0]["id"] = json!(format!("{odd}#key-2"));
    let said = reason(read(&f));
    assert_eq!(
        said,
        "key 1 of the key file: the Ed25519 key's id must be the key file's DID with #key-1 \
         after it"
    );
    f["verificationMethod"][0]["id"] = json!(format!("{odd}#key-1"));
    f["verificationMethod"][1]["controller"] = json!("did:web:b.example");
    assert_eq!(
        reason(read(&f)),
        "key 2 of the key file: its controller is not the key file's DID"
    );
    let mut f = file.clone();
    let first = f["verificationMethod"][0].clone();
    f["verificationMethod"].as_array_mut().unwrap().push(first);
    assert_eq!(
        reason(read(&f)),
        "key 4 of the key file: the key file holds two Ed25519 keys"
    );
    let mut f = file.clone();
    let slh = f["verificationMethod"][2].clone();
    f["verificationMethod"].as_array_mut().unwrap().push(slh);
    assert_eq!(
        reason(read(&f)),
        "key 4 of the key file: the key file holds two SLH-DSA keys"
    );
    let mut f = file.clone();
    f["verificationMethod"][1]["publicKeyMultibase"] =
        f["verificationMethod"][0]["publicKeyMultibase"].clone();
    assert_eq!(
        reason(read(&f)),
        "key 2 of the key file: its publicKeyMultibase does not match its secret key"
    );
    let mut f = file.clone();
    f["verificationMethod"][0]["x'\"\n"] = json!(1);
    assert_eq!(
        reason(read(&f)),
        "key 1 of the key file: it has a member it does not know. A key takes: id, type, \
         controller, publicKeyMultibase, secretKeyMultibase"
    );
    let mut f = file.clone();
    f["b"] = json!(1);
    f["a\u{e9}"] = json!(1);
    assert_eq!(
        reason(read(&f)),
        "the key file has a member it does not know. It takes: @context, id, verificationMethod"
    );
    let mut f = file.clone();
    f["verificationMethod"] = json!([]);
    assert_eq!(
        reason(read(&f)),
        "the key file's \"verificationMethod\" must be a list of Multikey objects"
    );
    let mut f = file.clone();
    f["verificationMethod"].as_array_mut().unwrap().remove(0);
    assert_eq!(
        reason(read(&f)),
        "the key file holds no Ed25519 key (#key-1)"
    );
    assert!(
        reason(read(&json!({"kty": "OKP", "crv": "Ed25519", "d": "AA"})))
            .starts_with("this is an older key file")
    );
    assert_eq!(
        reason(read(&json!([1]))),
        "the key file must be a JSON object"
    );
    let lone = text.replacen(
        "did:web:a.example#key-1",
        "did:web:a.example#key-1\\ud800",
        1,
    );
    let answer = refused(json!({"fn": "readKeyFile", "textB64": b64(lone.as_bytes())}));
    assert_eq!(
        reason(answer),
        "the key file is not valid JSON: it holds text that is not valid Unicode"
    );
    let repeated = text.replacen(
        "\"id\": \"did:web:a.example\",",
        "\"id\": \"did:web:a.example\", \"id\": \"did:web:a.example\",",
        1,
    );
    assert_eq!(
        reason(refused(
            json!({"fn": "readKeyFile", "textB64": b64(repeated.as_bytes())})
        )),
        "the key file is not valid JSON: it repeats a member name"
    );

    // A did:key key file must hold that did:key's key.
    let mine = new_keys(None, false, false);
    let theirs = new_keys(None, false, false);
    let text = call(json!({"fn": "writeKeyFile", "keys": theirs}))["text"]
        .as_str()
        .unwrap()
        .to_string();
    let swapped = text.replace(
        theirs["did"].as_str().unwrap(),
        mine["did"].as_str().unwrap(),
    );
    assert_eq!(
        reason(refused(
            json!({"fn": "readKeyFile", "textB64": b64(swapped.as_bytes())})
        )),
        "the key file names the did:key of another key"
    );
}

#[test]
fn file_names_are_python_file_names() {
    for (did, name) in [
        ("did:web:agent.example", "did-web-agent.example.json"),
        ("did:web:caf\u{e9}.example", "did-web-caf-.example.json"),
        ("../x", "-x.json"),
        ("did:web:a/b\\c", "did-web-a-b-c.json"),
        (".hidden.", "hidden.json"),
        ("did:key:z6Mk_-.9", "did-key-z6Mk_-.9.json"),
    ] {
        assert_eq!(
            call(json!({"fn": "fileName", "did": did}))["name"],
            json!(name),
            "{did}"
        );
    }
    for (did, said) in [("", "''"), ("...", "'...'")] {
        let error = refused(json!({"fn": "fileName", "did": did}));
        assert!(
            error.ends_with(&format!("DID does not yield a safe filename: {said}")),
            "{error}"
        );
    }
    refused(json!({"fn": "fileName", "did": 7}));
    refused(json!({"fn": "fileName", "did": "x", "dir": "/tmp"}));
}

/// Answers every request in the file `VOUCH_IDENTITY_FILE_REQUESTS` (a JSON
/// list), into the file `VOUCH_IDENTITY_FILE_ANSWERS`: `{"ok": answer}` or
/// `{"error": text}` for each. A script compares them with the Python
/// reference.
#[test]
#[ignore]
fn answer_requests() {
    let requests =
        std::env::var("VOUCH_IDENTITY_FILE_REQUESTS").expect("set VOUCH_IDENTITY_FILE_REQUESTS");
    let answers =
        std::env::var("VOUCH_IDENTITY_FILE_ANSWERS").expect("set VOUCH_IDENTITY_FILE_ANSWERS");
    let requests: Vec<Value> =
        serde_json::from_str(&std::fs::read_to_string(requests).unwrap()).unwrap();
    let out: Vec<Value> = requests
        .iter()
        .map(|request| match rules_json(request) {
            Ok(answer) => json!({"ok": answer}),
            Err(e) => json!({"error": e.to_string()}),
        })
        .collect();
    std::fs::write(answers, serde_json::to_string(&out).unwrap()).unwrap();
}

/// The key files of the shared cases, read as the vector says: the keys, or
/// the reference's words.
#[test]
fn every_shared_key_file_reads_as_written() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/identity-file/vector.json"
    );
    let file: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = file["readKeyFile"].as_array().unwrap();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let text = case["text"].as_str().unwrap();
        let request = json!({"fn": "readKeyFile", "textB64": b64(text.as_bytes())});
        let expect = &case["expect"];
        match expect.get("error").and_then(Value::as_str) {
            Some(words) => {
                let got = rules_json(&request).expect_err(name).to_string();
                assert!(got.ends_with(words), "{name}: {got}");
            }
            None => assert_eq!(rules_json(&request).expect(name), *expect, "{name}"),
        }
    }
    assert!(cases.len() >= 50, "only {} cases", cases.len());
}
