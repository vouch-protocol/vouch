//! Robot credentials carry two proofs by default: the Ed25519 proof and the
//! ML-DSA proof beside it. Each check asks for both, unless the caller says
//! `requirePostQuantum: false`. These tests sign and check through the
//! robotics call by name, the way every SDK does.
#![cfg(feature = "std")]

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use vouch_core::keys::Ed25519KeyPair;
use vouch_core::multikey::encode_mldsa_public;
use vouch_core::pq::{MlDsaKeyPair, MlDsaLevel};
use vouch_core::robotics_call::call;

const NOW: &str = "2026-06-01T00:00:00Z";
const SEED: [u8; 32] = [0x51; 32];

struct Signer {
    ed: Ed25519KeyPair,
    pq: MlDsaKeyPair,
}

impl Signer {
    fn new() -> Self {
        Signer {
            ed: Ed25519KeyPair::from_seed(&SEED),
            pq: MlDsaKeyPair::generate(MlDsaLevel::L44).unwrap(),
        }
    }
    fn did(&self) -> String {
        self.ed.did_key()
    }
    fn mldsa_keys(&self) -> Value {
        json!({ self.did(): encode_mldsa_public(&self.pq.public_key()).unwrap() })
    }
}

fn scope_params(did: &str) -> Value {
    json!({"issuerDid": did, "subjectDid": did, "maxForceN": 10, "validFrom": NOW})
}

fn build(params: Value) -> vouch_core::error::Result<Value> {
    let req = json!({"signerSeed": STANDARD.encode(SEED), "params": params});
    call("build_physical_scope_credential", &req.to_string(), NOW)
        .map(|out| serde_json::from_str(&out).unwrap())
}

fn both(s: &Signer) -> Value {
    let mut p = scope_params(&s.did());
    p["mldsaSecretKey"] = json!(STANDARD.encode(&s.pq.secret_key()[..]));
    p["mldsaPublicKey"] = json!(STANDARD.encode(s.pq.public_key()));
    build(p).unwrap()
}

fn ed25519_alone(s: &Signer) -> Value {
    let mut p = scope_params(&s.did());
    p["postQuantum"] = json!(false);
    build(p).unwrap()
}

/// Check a credential with the kernel check; `rule` holds the members
/// mldsaKeys and requirePostQuantum.
fn check(s: &Signer, credential: &Value, rule: Value) -> Value {
    let mut req = json!({
        "params": {
            "credential": credential,
            "expectedType": "PhysicalCapabilityScope",
            "window": "fromRequired",
            "pinnedIssuer": s.did(),
        },
        "publicKey": STANDARD.encode(s.ed.public_key()),
    });
    for (k, v) in rule.as_object().unwrap() {
        req[k] = v.clone();
    }
    serde_json::from_str(&call("verify_robotics_credential", &req.to_string(), NOW).unwrap())
        .unwrap()
}

fn reasons(v: &Value) -> String {
    v["reason"].to_string()
}

#[test]
fn a_builder_signs_with_both_proofs() {
    let s = Signer::new();
    let cred = both(&s);
    let proofs = cred["proof"].as_array().expect("a proof set");
    assert_eq!(proofs.len(), 2);
    assert_eq!(proofs[0]["cryptosuite"], json!("eddsa-jcs-2022"));
    assert_eq!(proofs[1]["cryptosuite"], json!("mldsa44-jcs-2024"));
    assert_eq!(
        proofs[1]["verificationMethod"],
        json!(format!(
            "{}#key-2",
            proofs[0]["verificationMethod"]
                .as_str()
                .unwrap()
                .split('#')
                .next()
                .unwrap()
        ))
    );
    // The Ed25519 member is the same proof the Ed25519-alone build makes.
    assert_eq!(proofs[0], ed25519_alone(&s)["proof"]);
}

#[test]
fn a_builder_without_an_mldsa_key_is_refused_unless_it_opts_out() {
    let s = Signer::new();
    let e = build(scope_params(&s.did())).unwrap_err().to_string();
    assert!(e.contains("postQuantum false"), "{e}");
    // Half a key pair is refused too.
    let mut half = scope_params(&s.did());
    half["mldsaPublicKey"] = json!(STANDARD.encode(s.pq.public_key()));
    assert!(build(half).is_err());
    // A key pair that does not belong together is refused.
    let other = MlDsaKeyPair::generate(MlDsaLevel::L44).unwrap();
    let mut mixed = scope_params(&s.did());
    mixed["mldsaSecretKey"] = json!(STANDARD.encode(&s.pq.secret_key()[..]));
    mixed["mldsaPublicKey"] = json!(STANDARD.encode(other.public_key()));
    assert!(build(mixed).is_err());
    assert!(ed25519_alone(&s)["proof"].is_object());
}

#[test]
fn both_proofs_hold_under_the_issuers_mldsa_key() {
    let s = Signer::new();
    let v = check(&s, &both(&s), json!({"mldsaKeys": s.mldsa_keys()}));
    assert_eq!(v["ok"], json!(true), "{v}");
}

#[test]
fn a_set_without_a_known_mldsa_key_is_refused_by_default() {
    let s = Signer::new();
    let v = check(&s, &both(&s), json!({}));
    assert_eq!(v["ok"], json!(false));
    assert!(reasons(&v).contains("no ML-DSA key"), "{v}");
    // With the opt-out, the Ed25519 member carries the set.
    let v = check(&s, &both(&s), json!({"requirePostQuantum": false}));
    assert_eq!(v["ok"], json!(true), "{v}");
}

#[test]
fn the_ed25519_proof_alone_is_refused_by_default() {
    let s = Signer::new();
    let alone = ed25519_alone(&s);
    let v = check(&s, &alone, json!({}));
    assert_eq!(v["ok"], json!(false));
    assert!(reasons(&v).contains("post-quantum proof is missing"), "{v}");
    let v = check(&s, &alone, json!({"requirePostQuantum": false}));
    assert_eq!(v["ok"], json!(true), "{v}");
}

#[test]
fn a_known_mldsa_key_refuses_the_ed25519_proof_alone_even_with_the_opt_out() {
    // The issuer is known to hold an ML-DSA key, so a credential that drops
    // the ML-DSA proof is a downgrade.
    let s = Signer::new();
    let mut cut = both(&s);
    cut["proof"] = cut["proof"][0].clone();
    for rule in [
        json!({"mldsaKeys": s.mldsa_keys()}),
        json!({"mldsaKeys": s.mldsa_keys(), "requirePostQuantum": false}),
    ] {
        let v = check(&s, &cut, rule);
        assert_eq!(v["ok"], json!(false), "{v}");
        assert!(reasons(&v).contains("post-quantum proof is missing"), "{v}");
    }
}

#[test]
fn a_wrong_mldsa_key_or_a_changed_proof_is_refused() {
    let s = Signer::new();
    let cred = both(&s);
    let other = MlDsaKeyPair::generate(MlDsaLevel::L44).unwrap();
    let wrong = json!({ s.did(): encode_mldsa_public(&other.public_key()).unwrap() });
    let v = check(&s, &cred, json!({"mldsaKeys": wrong}));
    assert_eq!(v["ok"], json!(false), "{v}");

    // A changed ML-DSA signature.
    let mut bent = cred.clone();
    let pv = bent["proof"][1]["proofValue"].as_str().unwrap().to_string();
    let flip = if pv.ends_with('A') { "B" } else { "A" };
    bent["proof"][1]["proofValue"] = json!(format!("{}{}", &pv[..pv.len() - 1], flip));
    let v = check(&s, &bent, json!({"mldsaKeys": s.mldsa_keys()}));
    assert_eq!(v["ok"], json!(false), "{v}");

    // A changed claim breaks both proofs.
    let mut changed = cred.clone();
    changed["credentialSubject"]["maxForceN"] = json!(1000);
    let v = check(&s, &changed, json!({"mldsaKeys": s.mldsa_keys()}));
    assert_eq!(v["ok"], json!(false), "{v}");
}

#[test]
fn a_set_that_is_not_one_ed25519_and_one_mldsa_proof_is_refused() {
    let s = Signer::new();
    let cred = both(&s);
    let rule = json!({"mldsaKeys": s.mldsa_keys()});
    // Two Ed25519 proofs.
    let mut twin = cred.clone();
    twin["proof"] = json!([cred["proof"][0], cred["proof"][0]]);
    assert_eq!(check(&s, &twin, rule.clone())["ok"], json!(false));
    // A third proof.
    let mut three = cred.clone();
    three["proof"]
        .as_array_mut()
        .unwrap()
        .push(cred["proof"][1].clone());
    assert_eq!(check(&s, &three, rule.clone())["ok"], json!(false));
    // The ML-DSA proof alone.
    let mut pq_alone = cred.clone();
    pq_alone["proof"] = cred["proof"][1].clone();
    assert_eq!(check(&s, &pq_alone, rule.clone())["ok"], json!(false));
    // An empty set.
    let mut empty = cred.clone();
    empty["proof"] = json!([]);
    assert_eq!(check(&s, &empty, rule)["ok"], json!(false));
}

#[test]
fn a_typed_check_follows_the_same_rule() {
    let s = Signer::new();
    let cred = both(&s);
    let ask = |rule: Value| -> Value {
        let mut req = json!({
            "credential": cred,
            "publicKey": STANDARD.encode(s.ed.public_key()),
            "issuerDid": s.did(),
        });
        for (k, v) in rule.as_object().unwrap() {
            req[k] = v.clone();
        }
        serde_json::from_str(
            &call("verify_physical_scope_credential", &req.to_string(), NOW).unwrap(),
        )
        .unwrap()
    };
    assert!(!ask(json!({"mldsaKeys": s.mldsa_keys()})).is_null());
    assert!(ask(json!({})).is_null());
    assert!(!ask(json!({"requirePostQuantum": false})).is_null());
}

#[test]
fn the_rule_members_are_checked() {
    let s = Signer::new();
    let cred = both(&s);
    let req = |extra: Value| {
        let mut r = json!({
            "credential": cred,
            "publicKey": STANDARD.encode(s.ed.public_key()),
            "issuerDid": s.did(),
        });
        for (k, v) in extra.as_object().unwrap() {
            r[k] = v.clone();
        }
        call("verify_physical_scope_credential", &r.to_string(), NOW)
    };
    assert!(req(json!({"requirePostQuantum": "no"})).is_err());
    assert!(req(json!({"mldsaKeys": {s.did(): "not a key"}})).is_err());
    assert!(req(json!({"mldsaKeys": [1]})).is_err());
}

/// One side of the robot handshake: its Ed25519 seed and its ML-DSA key pair.
struct Side {
    seed: [u8; 32],
    ed: Ed25519KeyPair,
    pq: MlDsaKeyPair,
}

impl Side {
    fn new(b: u8) -> Self {
        Side {
            seed: [b; 32],
            ed: Ed25519KeyPair::from_seed(&[b; 32]),
            pq: MlDsaKeyPair::generate(MlDsaLevel::L44).unwrap(),
        }
    }
    fn did(&self) -> String {
        self.ed.did_key()
    }
    fn signer(&self) -> Value {
        json!({
            "mldsaSecretKey": STANDARD.encode(&self.pq.secret_key()[..]),
            "mldsaPublicKey": STANDARD.encode(self.pq.public_key()),
        })
    }
    fn mldsa_keys(&self) -> Value {
        json!({ self.did(): encode_mldsa_public(&self.pq.public_key()).unwrap() })
    }
}

fn ask(name: &str, req: Value) -> Value {
    let out = call(name, &req.to_string(), NOW).unwrap_or_else(|e| panic!("{name}: {e}"));
    serde_json::from_str(&out).unwrap()
}

fn with(mut base: Value, extra: Value) -> Value {
    for (k, v) in extra.as_object().unwrap() {
        base[k] = v.clone();
    }
    base
}

#[test]
fn the_handshake_signs_and_checks_each_step_with_both_proofs() {
    let a = Side::new(0x61);
    let b = Side::new(0x62);
    let policy = json!({"trustedDomains": [], "acceptUnknown": true});
    let hello = ask(
        "build_hello",
        json!({"signerSeed": STANDARD.encode(a.seed), "params": with(json!({
            "fromDid": a.did(), "proposedScope": ["carry"], "nonce": "n1", "issuedAt": NOW,
        }), a.signer())}),
    );
    assert_eq!(hello["proof"].as_array().map(Vec::len), Some(2));

    let accept_req = |rule: Value| {
        with(
            json!({
                "signerSeed": STANDARD.encode(b.seed),
                "hello": hello,
                "helloPublicKey": STANDARD.encode(a.ed.public_key()),
                "policy": policy,
                "params": with(json!({
                    "fromDid": b.did(), "offeredScope": ["carry"], "sessionId": "s1",
                    "validUntil": "2026-06-01T01:00:00Z", "created": NOW, "helloFromDid": a.did(),
                }), b.signer()),
            }),
            rule,
        )
    };
    // B checks A's HELLO under the default rule: without A's ML-DSA key it
    // refuses to answer.
    assert!(call("build_accept", &accept_req(json!({})).to_string(), NOW).is_err());
    let accept = ask(
        "build_accept",
        accept_req(json!({"mldsaKeys": a.mldsa_keys()})),
    );
    assert_eq!(accept["proof"].as_array().map(Vec::len), Some(2));

    let accept_check = |rule: Value| {
        ask(
            "verify_accept",
            with(
                json!({
                    "accept": accept,
                    "acceptPublicKey": STANDARD.encode(b.ed.public_key()),
                    "hello": hello,
                    "expectedNonce": "n1",
                    "policy": policy,
                    "responderDid": b.did(),
                }),
                rule,
            ),
        )
    };
    assert!(accept_check(json!({})).is_null());
    let session = accept_check(json!({"mldsaKeys": b.mldsa_keys()}));
    assert!(session.is_object(), "{session}");

    let confirm_req = |params: Value| {
        json!({
            "signerSeed": STANDARD.encode(a.seed),
            "fromDid": a.did(),
            "session": session,
            "created": NOW,
            "params": params,
        })
    };
    // The CONFIRM is signed with both proofs too, or refused without a key.
    assert!(call("build_confirm", &confirm_req(json!({})).to_string(), NOW).is_err());
    assert!(call(
        "build_confirm",
        &confirm_req(json!({"extra": 1})).to_string(),
        NOW
    )
    .is_err());
    let confirm = ask("build_confirm", confirm_req(a.signer()));
    assert_eq!(confirm["proof"].as_array().map(Vec::len), Some(2));
    let confirm_check = |rule: Value| {
        ask(
            "verify_confirm",
            with(
                json!({
                    "confirm": confirm,
                    "confirmPublicKey": STANDARD.encode(a.ed.public_key()),
                    "accept": accept,
                    "initiatorDid": a.did(),
                }),
                rule,
            ),
        )
    };
    assert_eq!(
        confirm_check(json!({"mldsaKeys": a.mldsa_keys()})),
        json!(true)
    );
    assert_eq!(confirm_check(json!({})), json!(false));
    assert_eq!(
        confirm_check(json!({"mldsaKeys": b.mldsa_keys()})),
        json!(false)
    );
    assert_eq!(
        confirm_check(json!({"requirePostQuantum": false})),
        json!(true)
    );
}

fn reference(record: &Value) -> Value {
    ask("proof_reference", json!({ "params": { "record": record } }))
}

#[test]
fn a_one_proof_reference_is_its_proof_value() {
    let s = Signer::new();
    let alone = ed25519_alone(&s);
    assert_eq!(reference(&alone), alone["proof"]["proofValue"]);
}

#[test]
fn a_two_proof_reference_changes_with_either_proof() {
    let s = Signer::new();
    let cred = both(&s);
    let r = reference(&cred);
    let text = r.as_str().expect("a reference");
    assert!(text.starts_with('u'), "{text}");
    // The order of the set does not change it.
    let mut swapped = cred.clone();
    swapped["proof"] = json!([cred["proof"][1], cred["proof"][0]]);
    assert_eq!(reference(&swapped), r);
    // Stripping the ML-DSA proof gives the Ed25519 proof's own value, never
    // the set's reference.
    let mut stripped = cred.clone();
    stripped["proof"] = cred["proof"][0].clone();
    assert_ne!(reference(&stripped), r);
    assert_eq!(reference(&stripped), cred["proof"][0]["proofValue"]);
    // A changed proof value of either member changes it.
    for i in 0..2 {
        let mut bent = cred.clone();
        let pv = bent["proof"][i]["proofValue"].as_str().unwrap().to_string();
        let flip = if pv.ends_with('A') { "B" } else { "A" };
        bent["proof"][i]["proofValue"] = json!(format!("{}{}", &pv[..pv.len() - 1], flip));
        assert_ne!(reference(&bent), r, "member {i}");
    }
    // A set that is not one Ed25519 and one ML-DSA proof has none.
    let mut twin = cred.clone();
    twin["proof"] = json!([cred["proof"][0], cred["proof"][0]]);
    assert_eq!(reference(&twin), Value::Null);
    let mut three = cred.clone();
    three["proof"]
        .as_array_mut()
        .unwrap()
        .push(cred["proof"][1].clone());
    assert_eq!(reference(&three), Value::Null);
    assert_eq!(reference(&json!({"proof": []})), Value::Null);
    assert_eq!(reference(&json!({})), Value::Null);
}

#[test]
fn a_handover_ack_binds_both_proofs_and_refuses_a_stripped_handover() {
    let robot = Side::new(0x71);
    let person = Side::new(0x72);
    let handover = ask(
        "build_human_handover",
        json!({"robotSeed": STANDARD.encode(robot.seed), "params": with(json!({
            "robotDid": robot.did(), "recipient": person.did(), "objectId": "box-1",
            "forceN": 5.0, "speedMps": 0.1, "validFrom": NOW,
        }), robot.signer())}),
    );
    let ack = ask(
        "build_handover_ack",
        json!({"recipientSeed": STANDARD.encode(person.seed), "params": with(json!({
            "handover": handover, "recipientDid": person.did(), "validFrom": NOW,
        }), person.signer())}),
    );
    assert_eq!(
        ack["credentialSubject"]["handoverRef"],
        reference(&handover)
    );
    let check = |handover: &Value| {
        ask(
            "verify_handover_ack",
            json!({
                "params": {
                    "credential": ack,
                    "handover": handover,
                    "publicKeys": {
                        person.did(): base64::engine::general_purpose::URL_SAFE_NO_PAD
                            .encode(person.ed.public_key()),
                    },
                },
                "mldsaKeys": person.mldsa_keys(),
            }),
        )
    };
    assert!(
        check(&handover)["ok"] == json!(true),
        "the ack holds for its handover"
    );
    let mut stripped = handover.clone();
    stripped["proof"] = handover["proof"][0].clone();
    assert!(
        check(&stripped)["ok"] == json!(false),
        "a stripped handover is another handover"
    );
}

#[test]
fn a_wear_chain_links_two_proof_attestations_by_their_reference() {
    let robot = Side::new(0x73);
    let wear = |level: f64, prev: Option<&Value>| {
        let mut p = with(
            json!({"robotDid": robot.did(), "wearLevel": level, "validFrom": NOW}),
            robot.signer(),
        );
        if let Some(prev) = prev {
            p["prevProof"] = reference(prev);
        }
        ask(
            "build_wear_attestation",
            json!({"robotSeed": STANDARD.encode(robot.seed), "params": p}),
        )
    };
    let w1 = wear(0.1, None);
    let w2 = wear(0.3, Some(&w1));
    let chain = |items: Value| {
        ask(
            "verify_wear_chain",
            json!({
                "params": {"attestations": items, "robotDid": robot.did()},
                "publicKey": STANDARD.encode(robot.ed.public_key()),
                "mldsaKeys": robot.mldsa_keys(),
            }),
        )
    };
    let ok = chain(json!([w1, w2]));
    assert_eq!(ok["ok"], json!(true), "{ok}");
    // A link made to the Ed25519 proof alone does not match the two-proof
    // attestation it names.
    let p = with(
        json!({"robotDid": robot.did(), "wearLevel": 0.3, "validFrom": NOW,
               "prevProof": w1["proof"][0]["proofValue"]}),
        robot.signer(),
    );
    let w2_bad = ask(
        "build_wear_attestation",
        json!({"robotSeed": STANDARD.encode(robot.seed), "params": p}),
    );
    let bad = chain(json!([w1, w2_bad]));
    assert_eq!(bad["ok"], json!(false), "{bad}");
}

#[test]
fn the_reference_vector_matches() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/robotics/proof_reference_vector.json"
    );
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = doc["cases"].as_array().unwrap();
    assert!(cases.len() >= 13);
    for c in cases {
        assert_eq!(reference(&c["record"]), c["expect"], "{}", c["name"]);
    }
}
