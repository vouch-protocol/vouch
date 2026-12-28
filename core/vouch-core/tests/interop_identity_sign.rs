//! Identities and signing through the one JSON entry point: create, load,
//! addKey, publicKey, sign, prepare, attach and operatorGrant.
//!
//! The tests attack it: a changed signature, the wrong key, a prepared state
//! that was edited, options that make no sense. With `VOUCH_SIGN_CASES` set to
//! a file of cases the Python reference answered, every case must come out
//! the same: what Python refuses is refused here too.

#![cfg(feature = "std")]

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use vouch_core::identity::rules_json;
use vouch_core::keys::Ed25519KeyPair;

const NOW: &str = "2026-12-24T12:00:00.123456Z";
const ML: &str = "mldsa44-jcs-2024";
const SLH: &str = "slhdsa128-jcs-2024";

fn call(request: Value) -> Result<Value, String> {
    rules_json(&request).map_err(|e| e.to_string())
}

fn refused(request: Value, words: &str) {
    match call(request) {
        Ok(answer) => panic!("expected a refusal with {words:?}, got {answer}"),
        Err(e) => assert!(e.contains(words), "{e:?} does not say {words:?}"),
    }
}

/// The identity of a fixed seed, as K.
fn keys_of(seed: u8) -> Value {
    let pair = Ed25519KeyPair::from_seed(&[seed; 32]);
    json!({
        "did": pair.did_key(),
        "ed25519Seed": STANDARD.encode([seed; 32]),
        "ed25519PublicKey": STANDARD.encode(pair.public_key()),
    })
}

/// K without its secrets.
fn public(keys: &Value) -> Value {
    let mut out = json!({});
    for name in [
        "did",
        "ed25519PublicKey",
        "mldsaPublicKey",
        "slhdsa128PublicKey",
    ] {
        if let Some(v) = keys.get(name) {
            out[name] = v.clone();
        }
    }
    out
}

/// Sign with an Ed25519-only identity (as `keys_of` makes): it says so.
fn sign(keys: &Value, s: Value) -> String {
    let answer =
        call(json!({"fn": "sign", "keys": keys, "now": NOW, "sign": s, "postQuantum": false}))
            .unwrap();
    answer["credential"].to_string()
}

/// One verification as a host runs it: fetch from `host` when asked, and
/// answer the replay store with `store`.
fn verify(mut request: Value, host: &Value, store: &str) -> Value {
    request["fn"] = json!("verifyStep");
    request["now"] = request.get("now").cloned().unwrap_or(json!(NOW));
    request["can"] = json!(["documents", "logs", "statusLists"]);
    request["answers"] = json!({});
    for _ in 0..=64 {
        let step = call(request.clone()).unwrap();
        match step["next"].as_str().unwrap() {
            "fetch" => {
                for (kind, names) in step["fetch"].as_object().unwrap() {
                    for name in names.as_array().unwrap() {
                        let name = name.as_str().unwrap();
                        let got = host[kind].get(name).cloned().unwrap_or(Value::Null);
                        request["answers"][kind][name] = got;
                    }
                }
            }
            "mark" => {
                let pick = match store {
                    "used" => "ifUsed",
                    "fails" => "ifFailed",
                    _ => "ifFirst",
                };
                return step[pick].clone();
            }
            _ => return step["outcome"].clone(),
        }
    }
    panic!("more than 64 rounds")
}

/// Verify as the identity `keys`, on opt-out of the post-quantum default:
/// the credentials checked this way are Ed25519 only.
fn verify_own(keys: &Value, credential: &str) -> Value {
    let request = json!({"credential": credential, "own": public(keys), "trusted": {},
                         "checkStatus": false, "requirePostQuantum": false});
    verify(request, &json!({}), "fresh")
}

#[test]
fn an_identity_is_made_read_and_grown_but_never_changed() {
    let made = call(json!({"fn": "create", "domain": "agent.example", "postQuantumSuites": [ML]}))
        .unwrap();
    let keys = made["keys"].clone();
    assert_eq!(keys["did"], "did:web:agent.example");
    assert!(keys.get("mldsaSecretKey").is_some() && keys.get("slhdsa128SecretKey").is_none());
    assert_eq!(
        call(json!({"fn": "load", "keys": keys})).unwrap()["keys"],
        keys
    );

    let grown = call(json!({"fn": "addKey", "keys": keys, "suite": SLH})).unwrap()["keys"].clone();
    assert!(grown.get("slhdsa128PublicKey").is_some());
    assert_eq!(grown["mldsaSecretKey"], keys["mldsaSecretKey"]);
    refused(
        json!({"fn": "addKey", "keys": keys, "suite": ML}),
        "already holds an ML-DSA-44 key. A key is never replaced",
    );
    refused(
        json!({"fn": "addKey", "keys": grown, "suite": SLH}),
        "never replaced",
    );
    // One slot holds one ML-DSA key, of one level.
    refused(
        json!({"fn": "addKey", "keys": keys, "suite": "mldsa65-jcs-2024"}),
        "already holds an ML-DSA key. A key is never replaced",
    );
    refused(
        json!({"fn": "addKey", "keys": keys, "suite": "rsa"}),
        "suite is mldsa44-jcs-2024, mldsa65-jcs-2024 or slhdsa128-jcs-2024",
    );

    // A new identity holds an ML-DSA key by default; an empty list makes
    // an Ed25519-only one.
    let default = call(json!({"fn": "create"})).unwrap()["keys"].clone();
    assert!(default.get("mldsaSecretKey").is_some(), "{default}");
    let plain = call(json!({"fn": "create", "postQuantumSuites": []})).unwrap()["keys"].clone();
    assert!(plain.get("mldsaSecretKey").is_none(), "{plain}");
    refused(
        json!({"fn": "addKey", "keys": plain, "suite": SLH}),
        "holds no ML-DSA key yet. Add that one first",
    );
    assert!(plain["did"].as_str().unwrap().starts_with("did:key:z6Mk"));
    refused(json!({"fn": "create", "domain": "did:web:x.example"}), "");
    refused(json!({"fn": "create", "postQuantumSuites": [ML, ML]}), "");
}

#[test]
fn keys_that_do_not_belong_together_are_refused() {
    let one = keys_of(1);
    let two = keys_of(2);
    let mut wrong_half = one.clone();
    wrong_half["ed25519PublicKey"] = two["ed25519PublicKey"].clone();
    refused(
        json!({"fn": "load", "keys": wrong_half}),
        "is not the public key of",
    );
    let mut wrong_did = one.clone();
    wrong_did["did"] = two["did"].clone();
    refused(
        json!({"fn": "load", "keys": wrong_did}),
        "did:key of another key",
    );
    let mut short_seed = one.clone();
    short_seed["ed25519Seed"] = json!(STANDARD.encode([1u8; 31]));
    refused(json!({"fn": "load", "keys": short_seed}), "");
    let mut extra = one.clone();
    extra["password"] = json!("x");
    refused(json!({"fn": "load", "keys": extra}), "");

    // A post-quantum public key with no secret key, or another key's half.
    let a = call(json!({"fn": "create", "postQuantumSuites": [ML]})).unwrap()["keys"].clone();
    let b = call(json!({"fn": "create", "postQuantumSuites": [ML]})).unwrap()["keys"].clone();
    let mut lone = one.clone();
    lone["mldsaPublicKey"] = a["mldsaPublicKey"].clone();
    refused(json!({"fn": "load", "keys": lone}), "");
    let mut mixed = a.clone();
    mixed["mldsaPublicKey"] = b["mldsaPublicKey"].clone();
    refused(json!({"fn": "load", "keys": mixed}), "");
}

#[test]
fn a_public_key_reads_in_every_form_and_never_with_a_secret() {
    let pair = Ed25519KeyPair::from_seed(&[7; 32]);
    let raw = pair.public_key();
    let want = json!({"publicKey": STANDARD.encode(raw)});
    let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
    let mut der = hex_bytes("302a300506032b6570032100");
    der.extend_from_slice(&raw);
    let pem = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        STANDARD.encode(&der)
    );
    for text in [
        pair.public_multikey(),
        json!({"kty": "OKP", "crv": "Ed25519", "x": x}).to_string(),
        pem,
    ] {
        assert_eq!(
            call(json!({"fn": "publicKey", "text": text})).unwrap(),
            want
        );
    }
    assert_eq!(
        call(json!({"fn": "publicKey", "derB64": STANDARD.encode(&der)})).unwrap(),
        want
    );

    let jwk_with_secret = json!({"kty": "OKP", "crv": "Ed25519", "x": x, "d": x}).to_string();
    refused(json!({"fn": "publicKey", "text": jwk_with_secret}), "");
    let private_pem = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
    refused(json!({"fn": "publicKey", "text": private_pem}), "");
    refused(
        json!({"fn": "publicKey", "text": pair.public_multikey(), "derB64": "AA=="}),
        "",
    );
    // The neutral point is a key anyone can sign for.
    let mut weak = hex_bytes("302a300506032b6570032100");
    weak.push(1);
    weak.extend_from_slice(&[0; 31]);
    refused(
        json!({"fn": "publicKey", "derB64": STANDARD.encode(&weak)}),
        "",
    );
}

fn hex_bytes(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn a_credential_verifies_once_and_not_after_a_change() {
    let keys = keys_of(1);
    let s = json!({"action": "read", "target": "files", "resource": "reports/q3"});
    let credential = sign(&keys, s);
    let request = json!({"credential": credential, "own": public(&keys), "trusted": {},
                         "checkStatus": false, "requirePostQuantum": false});
    // The default verifier refuses the Ed25519-only credential.
    let mut strict = request.clone();
    strict.as_object_mut().unwrap().remove("requirePostQuantum");
    assert_eq!(
        verify(strict, &json!({}), "fresh")["reason"],
        "a post-quantum proof is required"
    );
    let first = verify(request.clone(), &json!({}), "fresh");
    assert_eq!(first["valid"], true, "{first}");
    assert_eq!(first["issuer"], keys["did"]);
    let again = verify(request.clone(), &json!({}), "used");
    assert_eq!(
        (again["valid"].clone(), again["reason"].clone()),
        (json!(false), json!("this credential was already used"))
    );
    let down = verify(request, &json!({}), "fails");
    assert_eq!(down["reason"], "the replay store could not answer");

    let mut changed: Value = serde_json::from_str(&credential).unwrap();
    changed["credentialSubject"]["intent"]["resource"] = json!("reports/q4");
    assert_eq!(verify_own(&keys, &changed.to_string())["valid"], false);
    let mut forged: Value = serde_json::from_str(&credential).unwrap();
    let value = forged["proof"]["proofValue"].as_str().unwrap().to_string();
    let last = if value.ends_with('A') { "B" } else { "A" };
    forged["proof"]["proofValue"] = json!(format!("{}{last}", &value[..value.len() - 1]));
    assert_eq!(verify_own(&keys, &forged.to_string())["valid"], false);
    // Another identity's credential is not this one's to accept.
    assert_eq!(
        verify_own(&keys_of(2), &credential)["reason"],
        "the issuer is not one of the trusted keys"
    );
    for odd in ["not json", "[1]", "{\"a\":1,\"a\":2}"] {
        assert_eq!(
            verify_own(&keys, odd)["reason"],
            "the credential is not a JSON object"
        );
    }
}

#[test]
fn the_sixteen_post_quantum_combinations() {
    let both =
        call(json!({"fn": "create", "postQuantumSuites": [ML, SLH]})).unwrap()["keys"].clone();
    let without = |names: &[&str]| {
        let mut k = both.clone();
        for n in names {
            k.as_object_mut().unwrap().remove(*n);
        }
        k
    };
    let holds = [
        without(&[
            "mldsaSecretKey",
            "mldsaPublicKey",
            "slhdsa128SecretKey",
            "slhdsa128PublicKey",
        ]),
        without(&["slhdsa128SecretKey", "slhdsa128PublicKey"]),
        without(&["mldsaSecretKey", "mldsaPublicKey"]),
        both.clone(),
    ];
    let s = json!({"action": "read", "target": "files", "resource": "reports"});
    for signed_with in [vec![], vec![ML], vec![SLH], vec![ML, SLH]] {
        let pq = if signed_with.is_empty() {
            json!(false)
        } else {
            json!(signed_with)
        };
        let answer =
            call(json!({"fn": "sign", "keys": both, "now": NOW, "sign": s, "postQuantum": pq}))
                .unwrap();
        let credential = answer["credential"].to_string();
        for own in &holds {
            let holds_ml = own.get("mldsaPublicKey").is_some();
            let holds_slh = own.get("slhdsa128PublicKey").is_some();
            let lacks_ml = signed_with.contains(&ML) && !holds_ml;
            let lacks_slh = signed_with.contains(&SLH) && !holds_slh;
            // The identity knows its own post-quantum keys, so their proofs
            // are required even on opt-out.
            let skips_known_ml = holds_ml && !signed_with.contains(&ML);
            let skips_known_slh = holds_slh && !signed_with.contains(&SLH);
            for opt_out in [false, true] {
                let mut request = json!({"credential": credential, "own": public(own),
                                         "trusted": {}, "checkStatus": false});
                if opt_out {
                    request["requirePostQuantum"] = json!(false);
                }
                let outcome = verify(request, &json!({}), "fresh");
                let no_pq = signed_with.is_empty() && !opt_out;
                assert_eq!(
                    outcome["valid"],
                    !(lacks_ml || lacks_slh || skips_known_ml || skips_known_slh || no_pq),
                    "{signed_with:?} opt-out {opt_out} holds ML {holds_ml}: {outcome}"
                );
                // With no post-quantum proof at all, that is what is named
                // (a known key asks for one even on opt-out); then a missing
                // proof of a known key.
                if signed_with.is_empty() && (no_pq || skips_known_ml || skips_known_slh) {
                    assert_eq!(outcome["reason"], "a post-quantum proof is required");
                } else if skips_known_ml || skips_known_slh {
                    assert_eq!(
                        outcome["reason"],
                        "the credential's proofs do not include a required cryptosuite"
                    );
                } else if lacks_ml {
                    assert_eq!(
                        outcome["reason"],
                        "no ML-DSA key to check the post-quantum proof with"
                    );
                } else if lacks_slh {
                    assert_eq!(
                        outcome["reason"],
                        "no SLH-DSA key to check the post-quantum proof with"
                    );
                }
            }
        }
    }
    // A suite the identity does not hold is never made up, and by default
    // an Ed25519-only identity refuses to sign.
    let plain = &holds[0];
    refused(
        json!({"fn": "sign", "keys": plain, "now": NOW, "sign": s, "postQuantum": true}),
        "holds no post-quantum key",
    );
    refused(
        json!({"fn": "sign", "keys": plain, "now": NOW, "sign": s}),
        "holds no post-quantum key, so it cannot sign with one",
    );
    refused(
        json!({"fn": "sign", "keys": holds[1], "now": NOW, "sign": s, "postQuantum": [SLH]}),
        "",
    );
    refused(
        json!({"fn": "sign", "keys": both, "now": NOW, "sign": s, "postQuantum": [ML, ML]}),
        "",
    );
}

#[test]
fn options_that_make_no_sense_are_refused() {
    let keys = keys_of(1);
    let base = json!({"action": "pay", "target": "bank", "resource": "accounts/7"});
    let with = |name: &str, v: Value| {
        let mut s = base.clone();
        s[name] = v;
        json!({"fn": "sign", "keys": keys, "now": NOW, "sign": s, "postQuantum": false})
    };
    refused(
        with("amount", json!(-1)),
        "amount must be a finite number of zero or more, not -1",
    );
    refused(with("amount", json!(null)), "not None");
    refused(
        with("amount", json!(9_007_199_254_740_992u64)),
        "at most 9007199254740991",
    );
    refused(with("maxSpend", json!(5)), "a grant needs delegatee");
    refused(with("validSeconds", json!(0)), "valid_seconds");
    refused(with("validSeconds", json!(1.5)), "valid_seconds");
    refused(
        with("parentCredential", json!(5)),
        "parent_credential must be a grant",
    );
    refused(
        with("parentCredential", json!("{}")),
        "parent_credential must be a grant",
    );
    refused(with("reputationScore", json!("x")), "reputationScore");
    refused(with("credentialStatus", json!("x")), "credentialStatus");
    refused(with("colour", json!("red")), "");
    let mut grant = base.clone();
    grant["delegatee"] = json!("did:web:helper.example");
    grant["amount"] = json!(5);
    refused(
        json!({"fn": "sign", "keys": keys, "now": NOW, "sign": grant, "postQuantum": false}),
        "maxSpend",
    );
    refused(
        json!({"fn": "sign", "keys": keys, "now": "yesterday", "sign": base, "postQuantum": false}),
        "",
    );
}

#[test]
fn a_grant_under_a_grant_comes_back_as_the_whole_chain() {
    let root = keys_of(3);
    let agent = keys_of(1);
    let s = json!({"action": "read", "target": "files", "resource": "reports", "delegatee": agent["did"]});
    let grant: Value = serde_json::from_str(&sign(&root, s)).unwrap();
    assert!(grant.is_object());
    let on = json!({"action": "read", "target": "files", "resource": "reports/2026",
                    "delegatee": "did:web:helper.example", "parentCredential": grant});
    let chain: Value = serde_json::from_str(&sign(&agent, on)).unwrap();
    assert_eq!(chain.as_array().map(Vec::len), Some(2), "{chain}");
    assert_eq!(chain[0], grant);
    let act = json!({"action": "read", "target": "files", "resource": "reports/q3", "parentCredential": grant});
    let one: Value = serde_json::from_str(&sign(&agent, act)).unwrap();
    assert!(one.is_object());
    let request = json!({"credential": one.to_string(), "own": public(&agent), "trusted": {},
                         "trustedRoot": root["did"], "checkStatus": false,
                         "requirePostQuantum": false});
    assert_eq!(verify(request, &json!({}), "fresh")["valid"], true);
    // Wider than the grant, or for someone else.
    let wide = json!({"action": "write", "target": "files", "resource": "reports", "parentCredential": grant});
    refused(
        json!({"fn": "sign", "keys": agent, "now": NOW, "sign": wide, "postQuantum": false}),
        "",
    );
    let other = json!({"action": "read", "target": "files", "resource": "reports", "parentCredential": grant});
    refused(
        json!({"fn": "sign", "keys": keys_of(2), "now": NOW, "sign": other, "postQuantum": false}),
        "",
    );
}

fn prepared(keys: &Value) -> Value {
    let s = json!({"action": "read", "target": "files", "resource": "reports/q3"});
    call(json!({"fn": "prepare", "did": keys["did"], "publicKey": keys["ed25519PublicKey"], "now": NOW, "sign": s}))
        .unwrap()
}

fn attach(keys: &Value, prepared: &Value, signature: &[u8]) -> Result<Value, String> {
    call(
        json!({"fn": "attach", "prepared": prepared["prepared"], "publicKey": keys["ed25519PublicKey"],
                "signature": STANDARD.encode(signature)}),
    )
}

#[test]
fn a_key_held_elsewhere_signs_only_what_was_prepared() {
    let keys = keys_of(1);
    let pair = Ed25519KeyPair::from_seed(&[1; 32]);
    let ready = prepared(&keys);
    let input = STANDARD
        .decode(ready["signingInput"].as_str().unwrap())
        .unwrap();
    assert_eq!(input.len(), 64);
    let signature = pair.sign(&input);
    let credential = attach(&keys, &ready, &signature).unwrap()["credential"].to_string();
    assert_eq!(verify_own(&keys, &credential)["valid"], true);

    let mut changed = signature;
    changed[10] ^= 1;
    assert!(attach(&keys, &ready, &changed)
        .unwrap_err()
        .contains("did not sign"));
    assert!(attach(&keys, &ready, &signature[..63])
        .unwrap_err()
        .contains("no valid Ed25519 signature"));
    let stranger = Ed25519KeyPair::from_seed(&[9; 32]).sign(&input);
    assert!(attach(&keys, &ready, &stranger)
        .unwrap_err()
        .contains("did not sign"));
    refused(
        json!({"fn": "attach", "prepared": ready["prepared"], "publicKey": keys_of(2)["ed25519PublicKey"],
                   "signature": STANDARD.encode(signature)}),
        "",
    );

    // A prepared state that was edited on the way back.
    let mut state = ready["prepared"].clone();
    state["credential"]["credentialSubject"]["intent"]["resource"] = json!("reports");
    let edited = json!({"prepared": state, "signingInput": ready["signingInput"]});
    assert!(attach(&keys, &edited, &signature)
        .unwrap_err()
        .contains("did not sign"));
    let mut signed_already = ready["prepared"].clone();
    signed_already["proof"]["proofValue"] = json!("z1");
    assert!(attach(&keys, &json!({"prepared": signed_already}), &signature).is_err());
    let mut more = ready["prepared"].clone();
    more["publicKey"] = keys["ed25519PublicKey"].clone();
    assert!(attach(&keys, &json!({"prepared": more}), &signature).is_err());
    assert!(attach(
        &keys,
        &json!({"prepared": ready["prepared"].to_string()}),
        &signature
    )
    .is_err());
    let mut wrong_key = keys.clone();
    wrong_key["ed25519PublicKey"] = keys_of(2)["ed25519PublicKey"].clone();
    refused(
        json!({"fn": "prepare", "did": keys["did"], "publicKey": wrong_key["ed25519PublicKey"], "now": NOW,
                   "sign": {"action": "read", "target": "files", "resource": "x"}}),
        "is the did:key of a different key",
    );
}

#[test]
fn an_operator_grant_is_for_the_identity_that_signs() {
    let grant = json!({"credentialSubject": {"intent": {"delegatee": "did:web:agent.example"}}});
    let text = grant.to_string();
    let ask = |raw: &[u8], did: &str| {
        call(json!({"fn": "operatorGrant", "textB64": STANDARD.encode(raw), "did": did})).unwrap()
    };
    assert_eq!(
        ask(text.as_bytes(), "did:web:AGENT.example")["parentCredential"],
        grant
    );
    let chain = json!([{"a": 1}, grant]);
    assert_eq!(
        ask(chain.to_string().as_bytes(), "did:web:agent.example")["parentCredential"],
        chain
    );
    assert_eq!(
        ask(text.as_bytes(), "did:web:other.example")["refusal"],
        "the grant VOUCH_GRANT names is for did:web:agent.example, and this signs as did:web:other.example"
    );
    let odd =
        json!({"credentialSubject": {"intent": {"delegatee": "did:web:\u{1b}[2J"}}}).to_string();
    assert!(ask(odd.as_bytes(), "did:web:a.example")["refusal"]
        .as_str()
        .unwrap()
        .contains("not shown"));
    for (raw, why) in [
        (&b"{]"[..], "it is not JSON"),
        (b"[]", "it is not a grant"),
        (b"\xff", "UTF-8"),
    ] {
        let answer = ask(raw, "did:web:a.example");
        assert!(
            answer["refusal"].as_str().unwrap().contains(why),
            "{answer}"
        );
    }
    let big = vec![b' '; 1024 * 1024 + 64 * 1024 + 1];
    assert!(ask(&big, "did:web:a.example")["refusal"]
        .as_str()
        .unwrap()
        .contains("too large"));
}

/// The credential, with what changes from one signing to the next taken out:
/// its id and the proof values.
fn steady(value: &Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.iter().map(steady).collect()),
        Value::Object(o) => {
            let mut o = o.clone();
            o.remove("id");
            match o.get_mut("proof") {
                Some(Value::Array(proofs)) => proofs
                    .iter_mut()
                    .for_each(|p| drop(p.as_object_mut().map(|p| p.remove("proofValue")))),
                Some(Value::Object(p)) => drop(p.remove("proofValue")),
                _ => {}
            }
            Value::Object(o)
        }
        other => other.clone(),
    }
}

#[test]
fn every_python_signing_case_comes_out_the_same() {
    let Ok(path) = std::env::var("VOUCH_SIGN_CASES") else {
        eprintln!("VOUCH_SIGN_CASES is not set: the Python cases are not run");
        return;
    };
    let file: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let (mut same, mut stricter, mut texts) = (0, Vec::new(), 0);
    let mut looser = Vec::new();
    for case in file["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let mut request = case["request"].clone();
        let mine = match call(request.clone()) {
            Ok(answer) if request["fn"] == "prepare" => {
                let seed: [u8; 32] = STANDARD
                    .decode(case["seed"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap();
                let input = STANDARD
                    .decode(answer["signingInput"].as_str().unwrap())
                    .unwrap();
                let signature = Ed25519KeyPair::from_seed(&seed).sign(&input);
                request = json!({"fn": "attach", "prepared": answer["prepared"], "publicKey": request["publicKey"],
                                 "signature": STANDARD.encode(signature)});
                call(request)
            }
            other => other,
        };
        match (&case["python"].get("credential"), mine) {
            (Some(theirs), Ok(answer)) => {
                assert_eq!(steady(&answer["credential"]), steady(theirs), "{name}");
                same += 1;
            }
            (Some(_), Err(e)) => stricter.push(format!("{name}: {e}")),
            (None, Ok(answer)) => looser.push(format!(
                "{name}: Python said {} and this signed {answer}",
                case["python"]["error"]
            )),
            (None, Err(e)) => {
                if e.ends_with(case["python"]["error"].as_str().unwrap_or("\u{0}")) {
                    texts += 1;
                }
                same += 1;
            }
        }
    }
    eprintln!(
        "{same} the same ({texts} refusals word for word), {} refused here only",
        stricter.len()
    );
    for s in &stricter {
        eprintln!("refused here only: {s}");
    }
    assert!(
        looser.is_empty(),
        "signed what Python refused:\n{}",
        looser.join("\n")
    );
}

fn shared(set: &str) -> Value {
    let path = format!(
        "{}/../../test-vectors/{set}/vector.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The words of an error, without the kind of error the core puts first.
fn words(error: &str) -> &str {
    error.split_once(": ").map_or(error, |(_, rest)| rest)
}

/// What a new signing changes taken out, as the shared cases write it: the
/// `id` of the last credential, and every proof value.
fn as_written(answer: &Value) -> Value {
    let mut out = answer.clone();
    let last = match &mut out {
        Value::Array(chain) => chain.last_mut().unwrap(),
        one => one,
    };
    let id = last["id"].as_str().unwrap_or_default();
    assert!(
        is_uuid4(id.strip_prefix("urn:uuid:").unwrap_or("")),
        "the id {id} is not a version 4 UUID"
    );
    last["id"] = Value::Null;
    match &mut last["proof"] {
        Value::Array(proofs) => proofs
            .iter_mut()
            .for_each(|p| p["proofValue"] = Value::Null),
        proof => proof["proofValue"] = Value::Null,
    }
    out
}

fn is_uuid4(id: &str) -> bool {
    let parts: Vec<&str> = id.split('-').collect();
    parts.iter().map(|p| p.len()).eq([8, 4, 4, 4, 12])
        && id
            .chars()
            .all(|c| c == '-' || c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        && parts[2].starts_with('4')
        && parts[3].starts_with(['8', '9', 'a', 'b'])
}

/// Every proof of the last credential verifies under K's keys.
fn proofs_verify(keys: &Value, answer: &Value) {
    let last = answer.as_array().and_then(|c| c.last()).unwrap_or(answer);
    let raw = |name: &str| {
        keys.get(name)
            .map(|k| STANDARD.decode(k.as_str().unwrap()).unwrap())
    };
    let ed = raw("ed25519PublicKey").unwrap();
    let ok = match last["proof"].as_array() {
        Some(set) => {
            let has = |suite: &str| set.iter().any(|p| p["cryptosuite"] == suite);
            let ml = raw("mldsaPublicKey").filter(|_| has(ML));
            let slh = raw("slhdsa128PublicKey").filter(|_| has(SLH));
            vouch_core::hybrid::verify_set(last, &ed, ml.as_deref(), slh.as_deref()).unwrap()
        }
        None => vouch_core::data_integrity::verify_proof(last, &ed).unwrap(),
    };
    assert!(ok, "a proof does not verify: {last}");
}

#[test]
fn every_shared_signing_case() {
    let file = shared("identity-sign");
    let mut ran = 0;
    for list in ["sign", "prepare", "attach", "operatorGrant", "load"] {
        for case in file[list].as_array().unwrap() {
            let name = format!("{list}: {}", case["name"].as_str().unwrap());
            let mut request = case["request"].clone();
            request["fn"] = json!(list);
            let got = call(request.clone());
            let expect = &case["expect"];
            let said = |key: &str| expect.get(key).and_then(Value::as_str);
            if let Some(text) = said("error") {
                assert_eq!(words(&got.expect_err(&name)), text, "{name}");
            } else if let Some(text) = said("errorStarts") {
                let error = got.expect_err(&name);
                assert!(words(&error).starts_with(text), "{name}: {error}");
            } else if expect.get("refused").is_some() {
                assert!(got.is_err(), "{name}: {got:?}");
            } else if let Some(text) = said("refusal") {
                assert_eq!(got.expect(&name)["refusal"], text, "{name}");
            } else if let Some(text) = said("refusalStarts") {
                let answer = got.expect(&name);
                assert!(
                    answer["refusal"]
                        .as_str()
                        .is_some_and(|r| r.starts_with(text)),
                    "{name}: {answer}"
                );
            } else {
                let answer = got.unwrap_or_else(|e| panic!("{name}: {e}"));
                match list {
                    "sign" => {
                        proofs_verify(&request["keys"], &answer["credential"]);
                        assert_eq!(
                            json!({"credential": as_written(&answer["credential"])}),
                            *expect,
                            "{name}"
                        );
                    }
                    "prepare" => {
                        let mut prepared = answer["prepared"].clone();
                        let input = vouch_core::data_integrity::hash_data(
                            &prepared["credential"],
                            prepared["proof"].as_object().unwrap(),
                        )
                        .unwrap();
                        assert_eq!(answer["signingInput"], STANDARD.encode(input), "{name}");
                        assert!(
                            is_uuid4(&prepared["credential"]["id"].as_str().unwrap()[9..]),
                            "{name}"
                        );
                        prepared["credential"]["id"] = Value::Null;
                        assert_eq!(json!({"prepared": prepared}), *expect, "{name}");
                    }
                    _ => assert_eq!(answer, *expect, "{name}"),
                }
            }
            ran += 1;
        }
    }
    assert!(ran >= 130, "only {ran} cases");
}
