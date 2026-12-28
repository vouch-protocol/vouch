//! Generate the post-quantum vectors that come from the Rust core:
//!
//!   test-vectors/slhdsa128-jcs-2024/vector.json   SLH-DSA-SHA2-128s keys,
//!       signatures, Multikeys and credentials (sign, verify, tamper, wrong
//!       key, truncated)
//!   test-vectors/proof-set/all-suites.json        a credential whose proof
//!       set carries all three proofs
//!   test-vectors/require-suites/vector.json       the verifier's
//!       requireSuites setting
//!
//! Run from core/vouch-core:
//!
//!     cargo run --release --example gen_pq_vectors
//!
//! The SLH-DSA key is read back from the existing vector when there is one,
//! and the bare SLH-DSA signatures are the deterministic variant, so those
//! bytes repeat. ML-DSA-44 signing and the SLH-DSA proofs inside credentials
//! are hedged (fresh randomness per signature), so a new run writes new
//! proof values for them. Every expected answer is checked against the core
//! before the file is written: a case the core answers differently stops the
//! run.

use std::fs;
use std::path::PathBuf;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::{json, Map, Value};

use vouch_core::decision::{decide_json, MISSING_MLDSA_KEY};
use vouch_core::hybrid::{self, PqSigner};
use vouch_core::keys::Ed25519KeyPair;
use vouch_core::multikey;
use vouch_core::pq::MlDsaKeyPair;
use vouch_core::slh::{self, SlhDsa128KeyPair};
use vouch_core::{data_integrity, jcs};

const DID: &str = "did:web:pq.example";
const FROM: &str = "2026-12-01T10:00:00Z";
const UNTIL: &str = "2026-12-01T10:05:00Z";
const NOW: &str = "2026-12-01T10:01:00Z";
const DRAFT: &str = "https://w3c.github.io/vc-di-quantum-resistant/";

const UNSUPPORTED: &str = hybrid::REASON_UNSUPPORTED_CRYPTOSUITE;
const REQUIRED_MISSING: &str = hybrid::REASON_REQUIRED_SUITE_MISSING;
const NOT_VERIFIED: &str = "the signature does not verify";
const MALFORMED: &str = "the credential is malformed (ValueError)";
const SET_SHAPE: &str = vouch_core::decision::REASON_PROOF_SET_SHAPE;
const PQ_REQUIRED: &str = "a post-quantum proof is required";
const NO_SLH_KEY: &str = "no SLH-DSA key to check the post-quantum proof with";

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors")
}

fn read_json(rel: &str) -> Option<Value> {
    let text = fs::read_to_string(vectors_dir().join(rel)).ok()?;
    serde_json::from_str(&text).ok()
}

fn write_json(rel: &str, value: &Value) {
    let path = vectors_dir().join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut text = serde_json::to_string_pretty(value).unwrap();
    text.push('\n');
    fs::write(&path, text).unwrap();
    println!("wrote {}", path.display());
}

fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

fn unb64(v: &Value) -> Vec<u8> {
    STANDARD.decode(v.as_str().unwrap()).unwrap()
}

fn body(id: &str) -> Value {
    json!({
        "@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
        "id": id,
        "type": ["VerifiableCredential", "VouchCredential"],
        "issuer": DID,
        "validFrom": FROM,
        "validUntil": UNTIL,
        "credentialSubject": {
            "id": DID,
            "vouchVersion": "1.0",
            "intent": {
                "action": "read",
                "target": "users",
                "resource": "https://api.example.com/v1/users"
            }
        }
    })
}

/// The answer a case expects: a verdict, or the name of an error.
enum Expect {
    Valid,
    Refused(&'static str),
    Error(&'static str),
}

struct Cases(Vec<Value>);

impl Cases {
    /// Add a case, after checking the core gives the expected answer.
    fn add(&mut self, name: &str, note: &str, request: Value, expect: Expect) {
        let answer = decide_json(&request);
        let stored = match (&expect, &answer) {
            (Expect::Valid, Ok(a)) => {
                assert_eq!(a["valid"], true, "{name}: {a}");
                json!({"valid": true, "reason": null})
            }
            (Expect::Refused(reason), Ok(a)) => {
                assert_eq!(a["valid"], false, "{name}: accepted");
                assert_eq!(a["reason"], *reason, "{name}");
                json!({"valid": false, "reason": reason})
            }
            (Expect::Error(kind), Err(e)) => {
                let missing = e.to_string().contains(MISSING_MLDSA_KEY);
                assert_eq!(missing, *kind == "missing_mldsa_key", "{name}: {e}");
                json!({ "error": kind })
            }
            (_, other) => panic!("{name}: unexpected answer {other:?}"),
        };
        self.0.push(json!({
            "name": name,
            "note": note,
            "request": request,
            "expect": stored,
        }));
    }
}

fn request(credential: &Value, keys: Value) -> Value {
    let mut r = Map::new();
    r.insert("credential".into(), credential.clone());
    r.insert("now".into(), json!(NOW));
    for (k, v) in keys.as_object().unwrap() {
        r.insert(k.clone(), v.clone());
    }
    Value::Object(r)
}

fn with_proof(credential: &Value, proof: Value) -> Value {
    let mut c = credential.clone();
    c["proof"] = proof;
    c
}

fn main() {
    // ---- keys -------------------------------------------------------------
    let hybrid_vector = read_json("hybrid-eddsa-mldsa44/vector.json").expect("hybrid vector");
    let ed_seed = unb64(&hybrid_vector["ed25519"]["seed_b64"]);
    let ed = Ed25519KeyPair::from_seed_slice(&ed_seed).unwrap();
    let ed_mk = multikey::encode_ed25519_public(&ed.public_key()).unwrap();
    let ml = MlDsaKeyPair::from_bytes(
        &unb64(&hybrid_vector["mldsa"]["secret_key_b64"]),
        &unb64(&hybrid_vector["mldsa"]["public_key_b64"]),
    )
    .unwrap();
    let ml_mk = multikey::encode_mldsa_public(&ml.public_key()).unwrap();

    let existing = read_json("slhdsa128-jcs-2024/vector.json");
    let saved = |name: &str| -> Option<SlhDsa128KeyPair> {
        let secret = existing.as_ref()?.get(name)?.get("secretKey_b64")?;
        SlhDsa128KeyPair::from_secret(&unb64(secret)).ok()
    };
    let slh = saved("keys").unwrap_or_else(|| SlhDsa128KeyPair::generate().unwrap());
    let other = saved("otherKeys").unwrap_or_else(|| SlhDsa128KeyPair::generate().unwrap());
    let slh_mk = multikey::encode_slhdsa128_public(&slh.public_key()).unwrap();
    let other_mk = multikey::encode_slhdsa128_public(&other.public_key()).unwrap();

    let vm = |slot: &str| format!("{DID}#{slot}");
    let ml_signer = PqSigner {
        key: &ml,
        verification_method: &vm("key-2"),
    };
    let slh_signer = PqSigner {
        key: &slh,
        verification_method: &vm("key-3"),
    };
    let sign = |id: &str, with_ml: bool, with_slh: bool| -> Value {
        hybrid::sign_set(
            &body(id),
            &ed_seed,
            &vm("key-1"),
            with_ml.then_some(ml_signer),
            with_slh.then_some(slh_signer),
            FROM,
        )
        .unwrap()
    };
    let classical = data_integrity::sign(
        &body("urn:uuid:00000000-0000-4000-8000-0000000000c1"),
        &ed_seed,
        &data_integrity::BuildProofOptions::new(vm("key-1"), FROM),
    )
    .unwrap();

    let key_json = |pair: &SlhDsa128KeyPair, mk: &str| {
        let mut secret_mk = multikey::SLHDSA128_PRIV_PREFIX.to_vec();
        secret_mk.extend_from_slice(&pair.secret_key());
        json!({
            "publicKey_b64": b64(&pair.public_key()),
            "secretKey_b64": b64(&pair.secret_key()),
            "publicKeyMultibase": mk,
            "secretKeyMultibase": format!(
                "u{}",
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret_mk)
            ),
        })
    };

    // ---- 1. slhdsa128-jcs-2024 --------------------------------------------
    let message = b"Vouch Protocol SLH-DSA-SHA2-128s test message".to_vec();
    let det = slh.sign_deterministic(&message).unwrap();
    let hedged = slh.sign(&message).unwrap();
    let empty = slh.sign_deterministic(b"").unwrap();
    let mut flipped = det.clone();
    flipped[1000] ^= 0x01;
    let mut tampered_message = message.clone();
    tampered_message[0] ^= 0x01;
    let mut signature_cases = Vec::new();
    let mut sig_case = |name: &str, note: &str, key: &[u8], msg: &[u8], sig: &[u8], valid: bool| {
        // A key or a signature of the wrong length is an error in the typed
        // call and "not valid" in the JSON entry point: never valid.
        let got = slh::verify(key, msg, sig).unwrap_or(false);
        assert_eq!(got, valid, "{name}");
        signature_cases.push(json!({
            "name": name,
            "note": note,
            "publicKey_b64": b64(key),
            "message_b64": b64(msg),
            "signature_b64": b64(sig),
            "valid": valid,
        }));
    };
    let pk = slh.public_key();
    sig_case(
        "valid, deterministic",
        "the deterministic variant: signing again gives these bytes",
        &pk,
        &message,
        &det,
        true,
    );
    sig_case(
        "valid, hedged",
        "the hedged variant: signing again gives other bytes",
        &pk,
        &message,
        &hedged,
        true,
    );
    sig_case("valid, empty message", "", &pk, b"", &empty, true);
    sig_case(
        "tampered message",
        "one bit of the message changed",
        &pk,
        &tampered_message,
        &det,
        false,
    );
    sig_case(
        "wrong key",
        "another key pair's public key",
        &other.public_key(),
        &message,
        &det,
        false,
    );
    sig_case(
        "one bit of the signature flipped",
        "",
        &pk,
        &message,
        &flipped,
        false,
    );
    sig_case(
        "truncated signature",
        "7855 bytes",
        &pk,
        &message,
        &det[..det.len() - 1],
        false,
    );
    sig_case(
        "signature with a byte added",
        "7857 bytes",
        &pk,
        &message,
        &[det.clone(), vec![0]].concat(),
        false,
    );
    sig_case("empty signature", "", &pk, &message, &[], false);
    sig_case(
        "truncated public key",
        "31 bytes",
        &pk[..31],
        &message,
        &det,
        false,
    );
    sig_case(
        "signature over another message",
        "the empty message's signature",
        &pk,
        &message,
        &empty,
        false,
    );

    let b64u = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let prefixed = |prefix: [u8; 2], raw: &[u8]| [prefix.to_vec(), raw.to_vec()].concat();
    let mut multikey_cases = Vec::new();
    let mut mk_case = |name: &str, text: String, ok: bool| {
        let decoded = multikey::decode(&text);
        let is_slh = decoded
            .as_ref()
            .is_ok_and(|d| d.algorithm == multikey::SLHDSA128 && d.raw_key == pk);
        assert_eq!(is_slh, ok, "{name}");
        multikey_cases.push(json!({"name": name, "multikey": text, "valid": ok}));
    };
    mk_case("the key", slh_mk.clone(), true);
    mk_case(
        "the same key in base58btc",
        format!(
            "z{}",
            bs58::encode(prefixed(multikey::SLHDSA128_PUB_PREFIX, &pk)).into_string()
        ),
        false,
    );
    mk_case(
        "the private-key codec",
        format!("u{}", b64u(&prefixed(multikey::SLHDSA128_PRIV_PREFIX, &pk))),
        false,
    );
    mk_case(
        "the secret key",
        format!(
            "u{}",
            b64u(&prefixed(
                multikey::SLHDSA128_PRIV_PREFIX,
                &slh.secret_key()
            ))
        ),
        false,
    );
    mk_case(
        "an Ed25519 codec in base64url",
        format!("u{}", b64u(&prefixed(multikey::ED25519_PUB_PREFIX, &pk))),
        false,
    );
    mk_case(
        "31 key bytes",
        format!(
            "u{}",
            b64u(&prefixed(multikey::SLHDSA128_PUB_PREFIX, &pk[..31]))
        ),
        false,
    );
    mk_case(
        "33 key bytes",
        format!(
            "u{}",
            b64u(&prefixed(
                multikey::SLHDSA128_PUB_PREFIX,
                &[pk.to_vec(), vec![0]].concat()
            ))
        ),
        false,
    );
    mk_case("padding added", format!("{slh_mk}="), false);
    mk_case("no multibase prefix", slh_mk[1..].to_string(), false);

    let ed_slh = sign("urn:uuid:00000000-0000-4000-8000-0000000000d1", false, true);
    let both = json!({"publicKey": ed_mk, "slhdsa128PublicKey": slh_mk});
    let mut cases = Cases(Vec::new());
    cases.add(
        "valid, keys handed over",
        "an eddsa-jcs-2022 proof and an slhdsa128-jcs-2024 proof, both verify",
        request(&ed_slh, both.clone()),
        Expect::Valid,
    );
    let mut tampered = ed_slh.clone();
    tampered["credentialSubject"]["intent"]["action"] = json!("write");
    cases.add(
        "tampered credential",
        "the action was changed after signing",
        request(&tampered, both.clone()),
        Expect::Refused(NOT_VERIFIED),
    );
    cases.add(
        "wrong SLH-DSA key",
        "another key pair's public key",
        request(
            &ed_slh,
            json!({"publicKey": ed_mk, "slhdsa128PublicKey": other_mk}),
        ),
        Expect::Refused(NOT_VERIFIED),
    );
    let proof_value = ed_slh["proof"][1]["proofValue"]
        .as_str()
        .unwrap()
        .to_string();
    let raw_sig = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&proof_value[1..])
        .unwrap();
    let mut truncated = ed_slh.clone();
    truncated["proof"][1]["proofValue"] =
        json!(format!("u{}", b64u(&raw_sig[..raw_sig.len() - 1])));
    cases.add(
        "truncated SLH-DSA proofValue",
        "7855 bytes",
        request(&truncated, both.clone()),
        Expect::Refused(MALFORMED),
    );
    let mut bit = ed_slh.clone();
    let mut changed = raw_sig.clone();
    changed[2000] ^= 0x80;
    bit["proof"][1]["proofValue"] = json!(format!("u{}", b64u(&changed)));
    cases.add(
        "one bit of the SLH-DSA signature flipped",
        "",
        request(&bit, both.clone()),
        Expect::Refused(NOT_VERIFIED),
    );
    let mut base58 = ed_slh.clone();
    base58["proof"][1]["proofValue"] =
        json!(format!("z{}", bs58::encode(&raw_sig[..64]).into_string()));
    cases.add(
        "SLH-DSA proofValue in base58btc",
        "a post-quantum proofValue is base64url (u) only",
        request(&base58, both.clone()),
        Expect::Refused(MALFORMED),
    );
    cases.add(
        "no SLH-DSA key",
        "only the Ed25519 key is handed over",
        request(&ed_slh, json!({"publicKey": ed_mk})),
        Expect::Refused(NO_SLH_KEY),
    );
    cases.add(
        "SLH-DSA key handed over is not one",
        "an Ed25519 Multikey in its place",
        request(
            &ed_slh,
            json!({"publicKey": ed_mk, "slhdsa128PublicKey": ed_mk}),
        ),
        Expect::Refused("the SLH-DSA public key given is not a 32-byte key"),
    );
    cases.add(
        "SLH-DSA proof on its own",
        "one proof object must be an eddsa-jcs-2022 proof",
        request(
            &with_proof(&ed_slh, ed_slh["proof"][1].clone()),
            both.clone(),
        ),
        Expect::Refused("an SLH-DSA proof needs its eddsa-jcs-2022 partner in a proof set"),
    );
    cases.add(
        "two SLH-DSA proofs in the set",
        "at most one proof of each suite",
        request(
            &with_proof(
                &ed_slh,
                json!([ed_slh["proof"][0], ed_slh["proof"][1], ed_slh["proof"][1]]),
            ),
            both.clone(),
        ),
        Expect::Refused(SET_SHAPE),
    );
    cases.add(
        "SLH-DSA proof without its Ed25519 partner",
        "a set of one post-quantum proof",
        request(
            &with_proof(&ed_slh, json!([ed_slh["proof"][1]])),
            both.clone(),
        ),
        Expect::Refused(SET_SHAPE),
    );
    cases.add(
        "classical credential, SLH-DSA key handed over",
        "handing over a post-quantum key requires that suite's proof",
        request(&classical, both.clone()),
        Expect::Refused(PQ_REQUIRED),
    );

    // The draft's own test vector, checked with this core.
    let draft = existing
        .as_ref()
        .and_then(|v| v.get("w3cDraftVector").cloned())
        .or_else(|| {
            let dir = std::env::var("W3C_DRAFT_VECTORS").ok()?;
            let read = |name: &str| -> Value {
                serde_json::from_str(&fs::read_to_string(format!("{dir}/{name}")).unwrap()).unwrap()
            };
            let keys = read("KeysSLHDSA.json");
            Some(json!({
                "source": format!("{DRAFT} (testVectors/, commit 358e9ca434f006fb92fcef39bc69fd8d482fe9fe)"),
                "note": "The draft's signed credential for slhdsa128-jcs-2024 and its public key, unchanged. The signature must verify over the 64-byte hashData (SHA-256 of the JCS proof configuration, then SHA-256 of the JCS document).",
                "publicKeyHex": keys["slh128s"]["publicKeyHex"],
                "publicKeyMultibase": keys["slh128s"]["publicKeyMultibase"],
                "signedCredential": read("signed-slhdsa128-jcs-2024.json"),
            }))
        })
        .expect("the draft's vector: set W3C_DRAFT_VECTORS to a folder holding KeysSLHDSA.json and signed-slhdsa128-jcs-2024.json");
    {
        let decoded = multikey::decode(draft["publicKeyMultibase"].as_str().unwrap()).unwrap();
        assert_eq!(decoded.algorithm, multikey::SLHDSA128);
        assert_eq!(
            hex::encode(&decoded.raw_key),
            draft["publicKeyHex"].as_str().unwrap()
        );
        let signed = &draft["signedCredential"];
        let mut base = signed.clone();
        base.as_object_mut().unwrap().remove("proof");
        let mut proof = signed["proof"].as_object().unwrap().clone();
        let value = proof.remove("proofValue").unwrap();
        let sig = hybrid::decode_slhdsa128_proof_value(value.as_str().unwrap()).unwrap();
        let input = data_integrity::hash_data(&base, &proof).unwrap();
        assert!(
            slh::verify(&decoded.raw_key, &input, &sig).unwrap(),
            "the draft's vector must verify"
        );
    }

    write_json(
        "slhdsa128-jcs-2024/vector.json",
        &json!({
            "description": "SLH-DSA-SHA2-128s (FIPS 205) as the slhdsa128-jcs-2024 cryptosuite of the W3C Quantum-Resistant Cryptosuites draft: keys, bare signatures, Multikeys, and Vouch Credentials whose proof set carries an eddsa-jcs-2022 proof and an slhdsa128-jcs-2024 proof. Generated from the Rust core (core/vouch-core/examples/gen_pq_vectors.rs). signatureCases: verify signature_b64 over message_b64 with publicKey_b64; the answer is `valid`. multikeyCases: decoding `multikey` gives the key in keys.publicKey_b64 as an SLH-DSA-SHA2-128s key when `valid`, and fails otherwise. credentialCases: each `request` is a verifier decision request, and `expect` its verdict and refusal text.",
            "version": "1.0",
            "spec": DRAFT,
            "cryptosuite": hybrid::SLHDSA128_CRYPTOSUITE_ID,
            "parameterSet": "SLH-DSA-SHA2-128s",
            "sizes": {"publicKey": slh::SLHDSA128_PUBLIC_LEN, "secretKey": slh::SLHDSA128_SECRET_LEN, "signature": slh::SLHDSA128_SIG_LEN},
            "multicodec": {"publicKey": "0x1220", "secretKey": "0x131d", "multibase": "u (base64url, no padding)"},
            "proofValueEncoding": "u (base64url, no padding)",
            "verificationMethodSlot": "#key-3",
            "now": NOW,
            "ed25519": {"seed_b64": b64(&ed_seed), "publicKeyMultibase": ed_mk},
            "keys": key_json(&slh, &slh_mk),
            "otherKeys": key_json(&other, &other_mk),
            "signatureCases": signature_cases,
            "multikeyCases": multikey_cases,
            "credentialCases": cases.0,
            "w3cDraftVector": draft,
        }),
    );

    // ---- 2. proof-set/all-suites.json -------------------------------------
    let all = sign("urn:uuid:00000000-0000-4000-8000-0000000000e1", true, true);
    let three = json!({"publicKey": ed_mk, "mldsaPublicKey": ml_mk, "slhdsa128PublicKey": slh_mk});
    let method = |slot: &str, mk: &str| json!({"id": vm(slot), "type": "Multikey", "controller": DID, "publicKeyMultibase": mk});
    let document = |slots: &[(&str, &str)]| {
        json!({
            "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
            "id": DID,
            "verificationMethod": slots.iter().map(|(s, k)| method(s, k)).collect::<Vec<_>>(),
            "assertionMethod": slots.iter().map(|(s, _)| vm(s)).collect::<Vec<_>>(),
        })
    };
    let full_doc = document(&[("key-1", &ed_mk), ("key-2", &ml_mk), ("key-3", &slh_mk)]);
    let proofs = all["proof"].as_array().unwrap().clone();
    let mut cases = Cases(Vec::new());
    cases.add(
        "all three proofs, keys handed over",
        "eddsa-jcs-2022, mldsa44-jcs-2024 and slhdsa128-jcs-2024, every one verifies",
        request(&all, three.clone()),
        Expect::Valid,
    );
    cases.add(
        "all three proofs, keys from the DID document",
        "the issuer's did:web document lists #key-1, #key-2 and #key-3 for assertions",
        request(&all, json!({"documents": {DID: full_doc}})),
        Expect::Valid,
    );
    cases.add(
        "proofs in another order",
        "the order of the set does not matter",
        request(
            &with_proof(&all, json!([proofs[2], proofs[0], proofs[1]])),
            three.clone(),
        ),
        Expect::Valid,
    );
    cases.add(
        "no SLH-DSA key",
        "a proof this verifier knows is never skipped",
        request(&all, json!({"publicKey": ed_mk, "mldsaPublicKey": ml_mk})),
        Expect::Refused(NO_SLH_KEY),
    );
    cases.add(
        "no ML-DSA-44 key",
        "the Ed25519 key was handed over and the set carries an ML-DSA-44 proof",
        request(
            &all,
            json!({"publicKey": ed_mk, "slhdsa128PublicKey": slh_mk}),
        ),
        Expect::Error("missing_mldsa_key"),
    );
    cases.add(
        "SLH-DSA proof dropped, its key handed over",
        "a post-quantum key that was handed over makes that suite's proof required",
        request(
            &with_proof(&all, json!([proofs[0], proofs[1]])),
            three.clone(),
        ),
        Expect::Refused(REQUIRED_MISSING),
    );
    cases.add(
        "ML-DSA-44 proof dropped, its key handed over",
        "",
        request(
            &with_proof(&all, json!([proofs[0], proofs[2]])),
            three.clone(),
        ),
        Expect::Refused(REQUIRED_MISSING),
    );
    cases.add(
        "SLH-DSA proof dropped, the DID document publishes its key",
        "a post-quantum key the issuer publishes for assertions makes that suite's proof required",
        request(
            &with_proof(&all, json!([proofs[0], proofs[1]])),
            json!({"documents": {DID: full_doc}}),
        ),
        Expect::Refused(REQUIRED_MISSING),
    );
    cases.add(
        "both post-quantum proofs dropped, keys handed over",
        "a single classical proof",
        request(&with_proof(&all, proofs[0].clone()), three.clone()),
        Expect::Refused(PQ_REQUIRED),
    );
    cases.add(
        "Ed25519 proof dropped",
        "the Ed25519 proof is always required",
        request(
            &with_proof(&all, json!([proofs[1], proofs[2]])),
            three.clone(),
        ),
        Expect::Refused(SET_SHAPE),
    );
    cases.add(
        "a fourth proof",
        "at most one proof of each suite",
        request(
            &with_proof(&all, json!([proofs[0], proofs[1], proofs[2], proofs[0]])),
            three.clone(),
        ),
        Expect::Refused(SET_SHAPE),
    );
    let mut tampered = all.clone();
    tampered["credentialSubject"]["intent"]["resource"] = json!("https://api.example.com/v1/admin");
    cases.add(
        "tampered credential",
        "the resource was changed after signing",
        request(&tampered, three.clone()),
        Expect::Refused(NOT_VERIFIED),
    );
    let mut swapped = all.clone();
    swapped["proof"][2]["verificationMethod"] = json!(vm("key-2"));
    cases.add(
        "SLH-DSA proof names another verificationMethod",
        "the verificationMethod is part of what the proof signs",
        request(&swapped, three.clone()),
        Expect::Refused(NOT_VERIFIED),
    );
    let mut relabelled = all.clone();
    relabelled["proof"][0]["cryptosuite"] = json!("hybrid-eddsa-mldsa44-jcs-2026");
    cases.add(
        "a member names the composite cryptosuite",
        "the earlier composite proof is refused by every verifier",
        request(&relabelled, three.clone()),
        Expect::Refused(UNSUPPORTED),
    );

    // The set primitives (verify_proof_set and the dual helper) on arrays
    // built from the proofs above and a few that do not belong in a set.
    let mut unknown = proofs[0].clone();
    unknown["cryptosuite"] = json!("some-unregistered-suite-2030");
    let mut relabelled_proof = proofs[0].clone();
    relabelled_proof["cryptosuite"] = json!("hybrid-eddsa-mldsa44-jcs-2026");
    let mut legacy_ml = proofs[1].clone();
    legacy_ml["cryptosuite"] = json!(hybrid::MLDSA44_LEGACY_CRYPTOSUITE_ID);
    let extra_proofs = json!({
        "unknown": unknown,
        // The proof of test-vectors/hybrid-eddsa-mldsa44, a real composite
        // proof (over that vector's own credential).
        "composite": hybrid_vector["signed_credential"]["proof"],
        "eddsaRelabelledComposite": relabelled_proof,
        "mldsa44Legacy": legacy_ml,
    });
    const ED: &str = hybrid::EDDSA_CRYPTOSUITE_ID;
    const ML: &str = hybrid::MLDSA44_CRYPTOSUITE_ID;
    const SLH: &str = hybrid::SLHDSA128_CRYPTOSUITE_ID;
    let member = |name: &str| -> Value {
        proofs
            .iter()
            .find(|p| p["cryptosuite"] == name)
            .cloned()
            .unwrap_or_else(|| extra_proofs[name].clone())
    };
    let ed_public = ed.public_key();
    let (ml_public, slh_public) = (ml.public_key(), slh.public_key());
    // (name, members, keys handed over, verify_proof_set, the dual helper)
    let set_table: Vec<(&str, Vec<&str>, Vec<&str>, bool, bool)> = vec![
        (
            "all three proofs",
            vec![ED, ML, SLH],
            vec![ED, ML, SLH],
            true,
            false,
        ),
        (
            "the Ed25519 and ML-DSA-44 proofs",
            vec![ED, ML],
            vec![ED, ML, SLH],
            true,
            true,
        ),
        (
            "the Ed25519 and SLH-DSA proofs",
            vec![ED, SLH],
            vec![ED, ML, SLH],
            true,
            false,
        ),
        (
            "another order",
            vec![SLH, ML, ED],
            vec![ED, ML, SLH],
            true,
            false,
        ),
        (
            "all three proofs, no SLH-DSA key",
            vec![ED, ML, SLH],
            vec![ED, ML],
            false,
            false,
        ),
        (
            "all three proofs, no ML-DSA-44 key",
            vec![ED, ML, SLH],
            vec![ED, SLH],
            false,
            false,
        ),
        (
            "a member of an unknown suite",
            vec![ED, ML, SLH, "unknown"],
            vec![ED, ML, SLH],
            false,
            false,
        ),
        (
            "an unknown suite next to the dual pair",
            vec![ED, ML, "unknown"],
            vec![ED, ML, SLH],
            false,
            false,
        ),
        (
            "an unknown suite in place of the post-quantum proof",
            vec![ED, "unknown"],
            vec![ED, ML, SLH],
            false,
            false,
        ),
        (
            "a composite member",
            vec![ED, ML, SLH, "composite"],
            vec![ED, ML, SLH],
            false,
            false,
        ),
        (
            "a composite member next to the dual pair",
            vec![ED, ML, "composite"],
            vec![ED, ML, SLH],
            false,
            false,
        ),
        (
            "a composite member first",
            vec!["composite", ED, ML],
            vec![ED, ML, SLH],
            false,
            false,
        ),
        (
            "a composite member alone",
            vec!["composite"],
            vec![ED, ML, SLH],
            false,
            false,
        ),
        (
            "the Ed25519 proof under the composite identifier",
            vec!["eddsaRelabelledComposite", ML, SLH],
            vec![ED, ML, SLH],
            false,
            false,
        ),
        (
            "no eddsa-jcs-2022 proof",
            vec![ML, SLH],
            vec![ED, ML, SLH],
            false,
            false,
        ),
        (
            "two eddsa-jcs-2022 proofs",
            vec![ED, ED, ML],
            vec![ED, ML, SLH],
            false,
            false,
        ),
        (
            "two ML-DSA-44 proofs",
            vec![ED, ML, ML],
            vec![ED, ML, SLH],
            false,
            false,
        ),
        (
            "two ML-DSA-44 proofs under both identifiers",
            vec![ED, ML, "mldsa44Legacy"],
            vec![ED, ML, SLH],
            false,
            false,
        ),
        (
            "two SLH-DSA proofs",
            vec![ED, SLH, SLH],
            vec![ED, ML, SLH],
            false,
            false,
        ),
        (
            "the Ed25519 proof alone",
            vec![ED],
            vec![ED, ML, SLH],
            false,
            false,
        ),
        ("an empty array", vec![], vec![ED, ML, SLH], false, false),
    ];
    let mut set_cases = Vec::new();
    for (name, members, keys, valid, dual) in set_table {
        let candidate = with_proof(
            &all,
            Value::Array(members.iter().map(|m| member(m)).collect()),
        );
        let got = hybrid::verify_set(
            &candidate,
            &ed_public,
            keys.contains(&ML).then_some(&ml_public[..]),
            keys.contains(&SLH).then_some(&slh_public[..]),
        )
        .unwrap();
        assert_eq!(got, valid, "set case {name}");
        let got_dual = hybrid::verify_dual(&candidate, &ed_public, &ml_public).unwrap();
        assert_eq!(got_dual, dual, "set case {name} (dual helper)");
        set_cases.push(json!({
            "name": name,
            "members": members,
            "keys": keys,
            "valid": valid,
            "dual": dual,
        }));
    }
    write_json(
        "proof-set/all-suites.json",
        &json!({
            "description": "A Vouch Credential whose proof set carries all three proofs: eddsa-jcs-2022, mldsa44-jcs-2024 and slhdsa128-jcs-2024, each over the same document. A proof set is exactly one eddsa-jcs-2022 proof and one proof of each post-quantum suite it carries; every proof in it must verify. Each `request` is a verifier decision request, and `expect` its verdict and refusal text, or the error. `setCases` are for the proof-set primitive (verify_proof_set and its bindings): put the named `members` into the credential's `proof` array (a cryptosuite identifier names that proof of `credential`, any other name a proof in `extraProofs`), hand over the keys of the suites in `keys`, and the answer is `valid`; `dual` is the answer of the two-proof helper given the Ed25519 and ML-DSA-44 keys. An array that is not a proof set is refused. Generated from the Rust core (core/vouch-core/examples/gen_pq_vectors.rs). The Ed25519 and ML-DSA-44 keys are those of test-vectors/hybrid-eddsa-mldsa44, the SLH-DSA key that of test-vectors/slhdsa128-jcs-2024.",
            "version": "1.0",
            "now": NOW,
            "publicKey": ed_mk,
            "mldsaPublicKey": ml_mk,
            "slhdsa128PublicKey": slh_mk,
            "credential": all,
            "cases": cases.0,
            "extraProofs": extra_proofs,
            "setCases": set_cases,
        }),
    );

    // ---- 3. require-suites/vector.json ------------------------------------
    let ed_ml = sign("urn:uuid:00000000-0000-4000-8000-0000000000f1", true, false);
    let ed_slh = sign("urn:uuid:00000000-0000-4000-8000-0000000000f2", false, true);
    let all = sign("urn:uuid:00000000-0000-4000-8000-0000000000f3", true, true);
    let (e, m, s) = (
        hybrid::EDDSA_CRYPTOSUITE_ID,
        hybrid::MLDSA44_CRYPTOSUITE_ID,
        hybrid::SLHDSA128_CRYPTOSUITE_ID,
    );
    let keyed = |credential: &Value, suites: Value| {
        let mut r = request(credential, json!({"publicKey": ed_mk}));
        let carried: Vec<String> = hybrid::proof_suites(credential)
            .iter()
            .map(|x| x.id().to_string())
            .collect();
        if carried.iter().any(|x| x == m) {
            r["mldsaPublicKey"] = json!(ml_mk);
        }
        if carried.iter().any(|x| x == s) {
            r["slhdsa128PublicKey"] = json!(slh_mk);
        }
        r["requireSuites"] = suites;
        // These cases are about requireSuites alone, so the verifier opts
        // out of the post-quantum default (a classical credential is then
        // judged by the suites rule only).
        r["requirePostQuantum"] = json!(false);
        r
    };
    let mut legacy = ed_ml.clone();
    legacy["proof"][1]["cryptosuite"] = json!(hybrid::MLDSA44_LEGACY_CRYPTOSUITE_ID);
    let mut tampered = classical.clone();
    tampered["credentialSubject"]["intent"]["action"] = json!("write");

    // The credentials are stored once, by name; a case names the one it
    // uses and its request holds everything else.
    let mut stored = Map::new();
    let mut named: Vec<Value> = Vec::new();
    let mut add = |name: String,
                   note: &str,
                   label: &str,
                   credential: &Value,
                   suites: Value,
                   expect: Expect| {
        let mut cases = Cases(Vec::new());
        cases.add(&name, note, keyed(credential, suites), expect);
        let mut case = cases.0.remove(0);
        case["request"]
            .as_object_mut()
            .unwrap()
            .remove("credential");
        case["credential"] = json!(label);
        stored.insert(label.to_string(), credential.clone());
        named.push(case);
    };
    let credentials: [(&str, &Value, Vec<&str>); 4] = [
        ("classical", &classical, vec![e]),
        ("Ed25519 and ML-DSA-44", &ed_ml, vec![e, m]),
        ("Ed25519 and SLH-DSA", &ed_slh, vec![e, s]),
        ("all three", &all, vec![e, m, s]),
    ];
    let settings: [Vec<&str>; 8] = [
        vec![],
        vec![e],
        vec![m],
        vec![s],
        vec![e, m],
        vec![e, s],
        vec![m, s],
        vec![e, m, s],
    ];
    for (label, credential, carried) in &credentials {
        for required in &settings {
            let met = required.iter().all(|x| carried.contains(x));
            add(
                format!("{label} credential, requireSuites {required:?}"),
                "",
                label,
                credential,
                json!(required),
                if met {
                    Expect::Valid
                } else {
                    Expect::Refused(REQUIRED_MISSING)
                },
            );
        }
    }
    add(
        "the pre-alignment ML-DSA-44 identifier counts as mldsa44-jcs-2024".into(),
        "the suite is required and present under its earlier name, so the rule is met; the proof then fails because its identifier was changed after signing",
        "Ed25519 and ML-DSA-44, pre-alignment identifier",
        &legacy,
        json!([m]),
        Expect::Refused(NOT_VERIFIED),
    );
    add(
        "the setting is checked before any signature".into(),
        "a tampered credential that lacks a required suite gets the suite refusal",
        "classical, tampered",
        &tampered,
        json!([e, s]),
        Expect::Refused(REQUIRED_MISSING),
    );
    for (name, bad) in [
        (
            "requireSuites names an unknown suite",
            json!([e, "rsa-jcs-2099"]),
        ),
        (
            "requireSuites names the composite suite",
            json!(["hybrid-eddsa-mldsa44-jcs-2026"]),
        ),
        (
            "requireSuites names the pre-alignment ML-DSA-44 identifier",
            json!(["mldsa44-jcs-2026"]),
        ),
        ("requireSuites names a suite twice", json!([m, m])),
        ("requireSuites is not a list", json!("mldsa44-jcs-2024")),
        ("requireSuites holds something that is not text", json!([1])),
    ] {
        add(
            name.into(),
            "a setting the verifier cannot read is an error, never ignored",
            "all three",
            &all,
            bad,
            Expect::Error("invalid_request"),
        );
    }
    write_json(
        "require-suites/vector.json",
        &json!({
            "description": "The verifier's requireSuites setting (credential.requireSuites in vouch-policy.json): a list of cryptosuite identifiers, from eddsa-jcs-2022, mldsa44-jcs-2024 and slhdsa128-jcs-2024, that a credential's proofs must include. A credential without one of them is refused with the reason in `reason`, before any signature is checked. Not set, or an empty list, is no rule. Every request sets requirePostQuantum false, so the cases test this setting alone. Each case names its credential (a member of `credentials`); its `request` is the rest of a verifier decision request (add the credential as `credential`), and `expect` the verdict and refusal text, or the error. Generated from the Rust core (core/vouch-core/examples/gen_pq_vectors.rs).",
            "version": "1.0",
            "now": NOW,
            "reason": REQUIRED_MISSING,
            "suites": [e, m, s],
            "publicKey": ed_mk,
            "mldsaPublicKey": ml_mk,
            "slhdsa128PublicKey": slh_mk,
            "credentials": stored,
            "cases": named,
        }),
    );

    // Keep the JCS import honest: the vectors are JSON any JCS reader takes.
    let _ = jcs::canonicalize_to_string(&json!({"ok": true}));
}
