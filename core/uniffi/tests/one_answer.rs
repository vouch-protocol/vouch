//! A rule gives Swift and Kotlin the answer it gives C, for a good request and
//! for a bad one.

use std::ffi::{c_char, CStr, CString};
use std::ptr;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use vouch_core_uniffi::c_api as c;
use vouch_core_uniffi::{self as uniffi_side, VouchError};

type CRule = extern "C" fn(*const c_char, *mut *mut c_char) -> *mut c_char;
type UniffiRule = fn(String) -> Result<String, VouchError>;

const NOW: &str = "2026-12-24T10:00:00Z";

fn call_c(rule: CRule, request: &str) -> Result<String, String> {
    let request = CString::new(request).unwrap();
    let mut err: *mut c_char = ptr::null_mut();
    let out = rule(request.as_ptr(), &mut err);
    let take = |p: *mut c_char| {
        let text = unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned();
        c::vouch_string_free(p);
        text
    };
    if out.is_null() {
        Err(take(err))
    } else {
        assert!(err.is_null());
        Ok(take(out))
    }
}

/// The one answer both sides give. A bad request must be an error on both.
fn same(c_rule: CRule, uniffi_rule: UniffiRule, request: &Value) -> Value {
    for bad in ["", "{", "[1", "{\"a\":1,\"a\":2}", "{\"a\":NaN}"] {
        assert!(call_c(c_rule, bad).is_err(), "C took {bad:?}");
        assert!(uniffi_rule(bad.into()).is_err(), "UniFFI took {bad:?}");
    }
    let text = request.to_string();
    let ours = call_c(c_rule, &text).unwrap_or_else(|e| panic!("{text}: {e}"));
    let theirs = uniffi_rule(text).unwrap();
    assert_eq!(ours, theirs);
    serde_json::from_str(&ours).unwrap()
}

fn key(byte: u8) -> (String, String) {
    let seed = [byte; 32];
    let pair = vouch_core::keys::Ed25519KeyPair::from_seed(&seed);
    (pair.did_key(), STANDARD.encode(seed))
}

fn issue(byte: u8, intent: Value, parent: Option<&Value>) -> Value {
    let (did, seed) = key(byte);
    let mut request = json!({
        "issuer": did, "ed25519Seed": seed, "intent": intent, "now": NOW, "validSeconds": 300,
    });
    if let Some(parent) = parent {
        request["parentCredential"] = parent.clone();
    }
    vouch_core::issuance::issue_json(&request).unwrap()
}

/// The call an agent makes, and the grant it has from the root.
fn intent() -> Value {
    json!({"action": "read", "target": "files", "resource": "https://files.example/a/b"})
}

fn grant_and_call() -> (Value, Value) {
    let mut granted = intent();
    granted["delegatee"] = json!(key(2).0);
    let grant = issue(1, granted, None);
    let call = issue(2, intent(), Some(&grant));
    (grant, call)
}

#[test]
fn structure_and_chain() {
    let (grant, call) = grant_and_call();
    let request = json!({"credential": call, "now": NOW, "clockSkewSeconds": 30});
    let ask = |r: &Value| {
        same(
            c::vouch_check_structure_only,
            uniffi_side::check_structure_only,
            r,
        )
    };
    assert_eq!(ask(&request)["problem"], Value::Null);
    let mut late = request.clone();
    late["now"] = json!("2027-12-24T10:00:00Z");
    assert!(ask(&late)["problem"].is_string());

    let ask = |root: &str| {
        // The grants carry the Ed25519 proof alone, so the check opts out
        // of the post-quantum proof.
        let request = json!({
            "credential": call, "now": NOW, "clockSkewSeconds": 30, "trustedRoots": [root],
            "requirePostQuantum": false,
        });
        same(
            c::vouch_verify_delegation_chain_request,
            uniffi_side::verify_delegation_chain_request,
            &request,
        )
    };
    assert_eq!(ask(&key(1).0)["reason"], Value::Null);
    assert!(ask(&key(3).0)["reason"].is_string(), "a root nobody trusts");

    let ask = |signer: u8| json!({"parentCredential": grant, "intent": intent(), "signerDid": key(signer).0, "now": NOW});
    let links = same(
        c::vouch_delegation_links,
        uniffi_side::delegation_links,
        &ask(2),
    );
    assert_eq!(links.as_array().map(Vec::len), Some(1));
    // Someone the grant does not name gets no links.
    let other = ask(3).to_string();
    assert!(call_c(c::vouch_delegation_links, &other).is_err());
    assert!(uniffi_side::delegation_links(other).is_err());
}

#[test]
fn rules_by_name() {
    let root = same(
        c::vouch_normalize_trusted_root,
        uniffi_side::normalize_trusted_root,
        &json!({"root": "example.com"}),
    );
    assert_eq!(root["did"], json!("did:web:example.com"));

    let ask = |child: &str| {
        let request =
            json!({"fn": "resourceWithin", "child": child, "parent": "https://a.example/x/"});
        same(
            c::vouch_attenuation_rules,
            uniffi_side::attenuation_rules,
            &request,
        )
    };
    assert_eq!(ask("https://a.example/x/y")["ok"], json!(true));
    assert_eq!(ask("https://a.example/z")["ok"], json!(false));

    let (grant, _) = grant_and_call();
    let digest = same(
        c::vouch_grant_chain_rules,
        uniffi_side::grant_chain_rules,
        &json!({"fn": "grantDigest", "grant": grant}),
    );
    assert_eq!(
        digest["ok"],
        json!(uniffi_side::grant_digest(grant.to_string()).unwrap())
    );

    let did = same(
        c::vouch_lineage_rules,
        uniffi_side::lineage_rules,
        &json!({"fn": "isDidSyntax", "value": "not a did"}),
    );
    assert_eq!(did["ok"], json!(false));
}

#[test]
fn live_passes() {
    let live_pass = json!({
        "type": ["VerifiableCredential", "LivePass"],
        "validFrom": NOW,
        "credentialSubject": {"id": key(2).0, "initialTrust": 1.0, "decayLambda": 0.01},
    });
    let trust = |now: &str| {
        same(
            c::vouch_evaluate_trust,
            uniffi_side::evaluate_trust,
            &json!({"livePass": live_pass, "threshold": 0.5, "now": now}),
        )
    };
    assert_eq!(trust(NOW)["passed"], json!(true));
    assert_eq!(trust("2026-12-24T11:00:00Z")["passed"], json!(false));

    // The live pass has no signature, so no check takes it.
    let verdict = same(
        c::vouch_verify_live_pass,
        uniffi_side::verify_live_pass,
        &json!({"livePass": live_pass, "vitals": [key(1).0], "now": NOW, "clockSkewSeconds": 30}),
    );
    assert_eq!(verdict["ok"], json!(false));
    let session = same(
        c::vouch_guard_session_refusal,
        uniffi_side::guard_session_refusal,
        &json!({
            "requireSession": true, "trustThreshold": 0.5, "livePass": live_pass,
            "issuer": key(2).0, "vitals": [key(1).0], "quorum": 1, "now": NOW,
            "clockSkewSeconds": 30,
        }),
    );
    assert!(session["refusal"]["reason"].is_string());
    let authority = same(
        c::vouch_guard_authority_refusal,
        uniffi_side::guard_authority_refusal,
        &json!({
            "tier": "critical", "enforceEpoch": true, "requireLiveCosign": true,
            "livePass": null, "issuer": key(2).0, "chain": [], "facts": {}, "now": NOW,
            "clockSkewSeconds": 30,
        }),
    );
    assert!(!authority["refusal"].is_null());
}

/// The first case of RFC 8032, section 7.1, and a message of our own.
#[test]
fn loose_bytes_signed_with_ed25519() {
    let sign = |seed: &str, message: &str| {
        let (seed, message) = (CString::new(seed).unwrap(), CString::new(message).unwrap());
        let mut err: *mut c_char = ptr::null_mut();
        let out = c::vouch_ed25519_sign(seed.as_ptr(), message.as_ptr(), &mut err);
        let take = |p: *mut c_char| {
            let text = unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned();
            c::vouch_string_free(p);
            text
        };
        if out.is_null() {
            Err(take(err))
        } else {
            Ok(take(out))
        }
    };
    let hex = |text: &str| -> Vec<u8> {
        (0..text.len() / 2)
            .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    };
    let seed = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let expected = hex(concat!(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    ));
    let seed_b64 = STANDARD.encode(&seed);
    assert_eq!(sign(&seed_b64, "").unwrap(), STANDARD.encode(expected));

    let message = b"loose bytes".to_vec();
    let signature = sign(&seed_b64, &STANDARD.encode(&message)).unwrap();
    let theirs = uniffi_side::ed25519_sign(seed.clone(), message.clone()).unwrap();
    assert_eq!(signature, STANDARD.encode(&theirs));
    let key = vouch_core::keys::Ed25519KeyPair::from_seed_slice(&seed).unwrap();
    let public = key.public_key().to_vec();
    assert!(uniffi_side::ed25519_verify(public.clone(), message, theirs.clone()).unwrap());
    assert!(!uniffi_side::ed25519_verify(public, b"other bytes".to_vec(), theirs).unwrap());

    for bad in ["", "AAAA", "not base64!", &STANDARD.encode([1u8; 33])] {
        assert!(sign(bad, "").is_err(), "{bad:?} was taken as a seed");
    }
    assert!(sign(&seed_b64, "not base64!").is_err());
}

#[test]
fn a_key_named_twice() {
    let check = uniffi_side::check_json_no_duplicates;
    for good in ["null", "{\"a\":1,\"b\":{\"a\":2}}"] {
        assert!(check(good.into()).is_ok());
        let answer = call_c(c::vouch_check_json_no_duplicates, good);
        assert_eq!(answer.as_deref(), Ok("true"));
    }
    for bad in ["", "{\"a\":1,\"a\":1}", "{\"a\":1,\"\\u0061\":2}", "NaN"] {
        assert!(check(bad.into()).is_err(), "{bad}");
        assert!(call_c(c::vouch_check_json_no_duplicates, bad).is_err());
    }
}

#[test]
fn the_public_half_of_a_saved_key() {
    let pair = uniffi_side::generate_slhdsa128().unwrap();
    let public = uniffi_side::slhdsa128_public_key(pair.secret_key.clone()).unwrap();
    assert_eq!(public, pair.public_key);
    let request = json!({"secretKey": STANDARD.encode(&pair.secret_key)});
    let answer = call_c(c::vouch_slhdsa128_public_key, &request.to_string()).unwrap();
    let answer: Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(answer["publicKey"], json!(STANDARD.encode(&public)));

    let mut mixed = pair.secret_key.clone();
    mixed[40] ^= 1;
    for bad in [Vec::new(), pair.secret_key[..63].to_vec(), mixed] {
        assert!(uniffi_side::slhdsa128_public_key(bad.clone()).is_err());
        let request = json!({"secretKey": STANDARD.encode(&bad)});
        assert!(call_c(c::vouch_slhdsa128_public_key, &request.to_string()).is_err());
    }
}
