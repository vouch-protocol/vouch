//! Proof sets (two separate proofs, eddsa-jcs-2022 and mldsa44-jcs-2024) and
//! strict Ed25519 against the shared vectors, Rust side. The Python reference, TypeScript and
//! Go read the SAME files and must give the SAME answer for every case.

use serde_json::Value;
use std::fs;
use std::path::Path;

use vouch_core::credentials::verify_with_keys;
use vouch_core::delegation::ChainOptions;
use vouch_core::{data_integrity, hybrid, multikey, proof_json, robotics};

fn load(rel: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors")
        .join(rel);
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {rel}: {e}"));
    serde_json::from_str(&text).expect("parse vector")
}

/// The full verifier over the proof-set profile vector
/// (`test-vectors/proof-set`). Supplying the ML-DSA-44 key is what makes
/// post-quantum required, so no other option is set. A proof set is exactly
/// one eddsa-jcs-2022 and one ML-DSA-44 member, each bound to the issuer.
#[test]
fn full_verifier_matches_proof_set_profile() {
    let v = load("proof-set/vector.json");
    let ed = multikey::decode(v["publicKey"].as_str().unwrap())
        .unwrap()
        .raw_key;
    let ml = multikey::decode(v["mldsa44PublicKey"].as_str().unwrap())
        .unwrap()
        .raw_key;
    let now = v["now"].as_str().unwrap();
    let opts = ChainOptions::default();
    for case in v["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let got = verify_with_keys(&case["credential"], &ed, Some(&ml), now, 30, &opts)
            .map(|(r, _)| r.is_valid())
            .unwrap_or(false);
        assert_eq!(Some(got), case["valid"].as_bool(), "case {name}");
    }
}

/// Who a proof speaks for (`test-vectors/proof-set/issuer.json`). Every
/// signature in the file is a real one. A proof set verifies only when every
/// proof in it names a key of the credential's issuer: in the check the C ABI,
/// UniFFI and WASM call, in the one Python, TypeScript and Go call, and in the
/// full verifier. The one-proof checks answer for the signature and the key.
#[test]
fn a_proof_set_speaks_for_the_issuer_it_names() {
    let v = load("proof-set/issuer.json");
    let key = |name: &str| multikey::decode(v[name].as_str().unwrap()).unwrap().raw_key;
    let (ed, ml, slh) = (
        key("publicKey"),
        key("mldsa44PublicKey"),
        key("slhdsa128PublicKey"),
    );
    let now = v["now"].as_str().unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 40);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let credential = &case["credential"];
        let has = |suite: &str| case["keys"].as_array().unwrap().iter().any(|k| k == suite);
        let ml_key = has(hybrid::MLDSA44_CRYPTOSUITE_ID).then_some(&ml[..]);
        let slh_key = has(hybrid::SLHDSA128_CRYPTOSUITE_ID).then_some(&slh[..]);

        let want = (case["valid"].as_bool(), case["dual"].as_bool());
        let typed = (
            hybrid::verify_set(credential, &ed, ml_key, slh_key).ok(),
            hybrid::verify_dual(credential, &ed, &ml).ok(),
        );
        assert_eq!(typed, want, "case {name}");
        let host = (
            proof_json::verify_proof_set(credential, &ed, ml_key, slh_key).ok(),
            proof_json::verify_dual(credential, &ed, &ml).ok(),
        );
        assert_eq!(host, want, "case {name}, for the language SDKs");
        assert_eq!(
            robotics::verify_pq(credential, &ed, &ml).ok(),
            want.1,
            "case {name}, as a robot credential"
        );
        if want.0 == Some(false) {
            // The form for grants, which may leave a proof unchecked, asks
            // the same question of every proof.
            assert!(
                !hybrid::verify_set_known_keys(credential, &ed, None, None).unwrap(),
                "case {name}, known keys"
            );
        }
        let opts = ChainOptions {
            slhdsa128_key: slh_key,
            ..Default::default()
        };
        let full = verify_with_keys(credential, &ed, ml_key, now, 30, &opts)
            .map(|(r, _)| r.is_valid())
            .unwrap_or(false);
        assert_eq!(Some(full), want.0, "case {name}, the full verifier");
    }

    let single = v["singleCases"].as_array().unwrap();
    assert!(single.len() >= 6);
    for case in single {
        let name = case["name"].as_str().unwrap();
        let want = case["valid"].as_bool();
        let credential = &case["credential"];
        assert_eq!(
            data_integrity::verify_proof(credential, &ed).ok(),
            want,
            "{name}"
        );
        assert_eq!(
            proof_json::verify_eddsa(credential, &ed).ok(),
            want,
            "{name}, for the language SDKs"
        );
    }
}

/// The proof-set checks of the two entry points and the one-proof checks say
/// yes to the same inputs, whatever is done to a member of a good set.
#[test]
fn both_entry_points_accept_the_same_proofs() {
    let v = load("proof-set/issuer.json");
    let key = |name: &str| multikey::decode(v[name].as_str().unwrap()).unwrap().raw_key;
    let (ed, ml) = (key("publicKey"), key("mldsa44PublicKey"));
    let good = &v["cases"][0]["credential"];
    let values = [
        Value::Null,
        Value::Bool(true),
        serde_json::json!(1),
        serde_json::json!(""),
        serde_json::json!("z"),
        serde_json::json!("u"),
        serde_json::json!("did:web:proof-set.example"),
        serde_json::json!("DataIntegrityProof "),
        serde_json::json!("2026-12-23T23:59:01Z"),
        serde_json::json!([]),
        serde_json::json!({}),
        serde_json::json!(["https://www.w3.org/ns/credentials/v2"]),
    ];
    let mut tried = 0;
    let mut accepted = 0;
    let mut check = |document: &Value, what: &str| {
        let yes = |r: vouch_core::Result<bool>| r.unwrap_or(false);
        let set = yes(hybrid::verify_dual(document, &ed, &ml));
        assert_eq!(
            set,
            yes(proof_json::verify_dual(document, &ed, &ml)),
            "{what}"
        );
        let mut one = document.clone();
        if let Some(first) = document["proof"].get(0) {
            one["proof"] = first.clone();
        }
        let single = yes(data_integrity::verify_proof(&one, &ed));
        assert_eq!(single, yes(proof_json::verify_eddsa(&one, &ed)), "{what}");
        tried += 1;
        accepted += usize::from(set);
    };
    check(good, "unchanged");
    for member in 0..2 {
        let names: Vec<String> = good["proof"][member]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .chain(["expires".to_string(), "nonce".to_string()])
            .collect();
        for name in names {
            for value in &values {
                let mut changed = good.clone();
                changed["proof"][member][&name] = value.clone();
                check(&changed, &format!("proof {member} {name} = {value}"));
            }
            let mut without = good.clone();
            without["proof"][member]
                .as_object_mut()
                .unwrap()
                .remove(&name);
            check(&without, &format!("proof {member} without {name}"));
        }
        // One character of the signature.
        let mut changed = good.clone();
        let mut text = good["proof"][member]["proofValue"]
            .as_str()
            .unwrap()
            .to_string();
        let last = text.pop().unwrap();
        text.push(if last == 'A' { 'B' } else { 'A' });
        changed["proof"][member]["proofValue"] = Value::String(text);
        check(&changed, &format!("proof {member}, another last character"));
    }
    for name in ["issuer", "@context", "validUntil", "credentialSubject"] {
        for value in &values {
            let mut changed = good.clone();
            changed[name] = value.clone();
            check(&changed, &format!("{name} = {value}"));
        }
    }
    assert!(tried > 200, "{tried} tried");
    // The unchanged set, and one whose signed @context is left to be read
    // from the document (it signs the same bytes).
    assert!(accepted >= 1, "{accepted} accepted");
}

fn unhex(h: &str) -> Vec<u8> {
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

/// Strict Ed25519 (`test-vectors/ed25519-strict`): weak and unreduced keys
/// are refused at decode time, small-order R and S >= L are refused.
#[test]
fn strict_ed25519_vector_matches_reference() {
    let v = load("ed25519-strict/vector.json");
    for k in v["publicKeys"].as_array().unwrap() {
        let name = k["name"].as_str().unwrap();
        let raw = unhex(k["hex"].as_str().unwrap());
        let got = vouch_core::keys::strict_verifying_key(&raw).is_ok();
        assert_eq!(Some(got), k["valid"].as_bool(), "public key {name}");
        let mk = multikey::encode_ed25519_public(&raw).unwrap();
        assert_eq!(multikey::decode(&mk).is_ok(), got, "multikey {name}");
    }
    for s in v["signatures"].as_array().unwrap() {
        let name = s["name"].as_str().unwrap();
        let got = vouch_core::keys::verify(
            &unhex(s["publicKey"].as_str().unwrap()),
            &unhex(s["message"].as_str().unwrap()),
            &unhex(s["signature"].as_str().unwrap()),
        )
        .unwrap_or(false);
        assert_eq!(Some(got), s["valid"].as_bool(), "signature {name}");
    }
    for c in v["credentials"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let cred = &c["credential"];
        let issuer = cred["issuer"].as_str().unwrap_or("");
        // With no key given the verifier resolves the did:key; a weak one never
        // resolves, so the credential never verifies.
        let got = match vouch_core::keys::did_key_to_ed25519(issuer) {
            Ok(k) => vouch_core::credentials::verify(cred, &k, c["now"].as_str().unwrap(), 30)
                .map(|r| r.is_valid())
                .unwrap_or(false),
            Err(_) => false,
        };
        assert_eq!(Some(got), c["valid"].as_bool(), "credential {name}");
    }
}
