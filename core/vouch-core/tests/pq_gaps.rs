//! Post-quantum by default, carried into the places that signed or checked
//! the Ed25519 proof alone: fleet chains, an identity chain to a Vouch root,
//! a grant whose ML-DSA key nobody gave, and the policy builder's key pins.
//! Each test attacks the default: a stripped proof, a missing or wrong
//! ML-DSA key, an Ed25519-only credential with and without the opt-out.
#![cfg(feature = "sdk")]

use std::collections::BTreeMap;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};

use vouch_core::fleet::{verify_delegated_chain, FleetOptions, FleetResult};
use vouch_core::keys::{ed25519_to_did_key, Ed25519KeyPair};
use vouch_core::multikey::{encode_ed25519_public, encode_mldsa_public};
use vouch_core::pq::{MlDsaKeyPair, MlDsaLevel};
use vouch_core::root_of_trust::{
    build_agent_identity_credential, build_recognized_issuer, build_root_of_trust,
    verify_identity_chain, TrustPostQuantum, ACTION_ISSUE_AGENT_IDENTITY,
};
use vouch_core::sdk::{
    AgentIdentity, DelegateOptions, Guard, GuardOptions, MemoryReplayStore, Policy, Rules,
    SignOptions,
};

fn now() -> String {
    let ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as i128;
    vouch_core::issuance::format_protocol_time(ns).unwrap()
}

fn parse(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn classical() -> SignOptions<'static> {
    SignOptions {
        post_quantum: false,
        ..Default::default()
    }
}

// -- fleet chains -----------------------------------------------------------------

struct Fleet {
    root: AgentIdentity,
    device: AgentIdentity,
}

impl Fleet {
    fn new() -> Self {
        Fleet {
            root: AgentIdentity::create().unwrap(),
            device: AgentIdentity::create().unwrap(),
        }
    }

    /// A grant from the root to the device, and the device's action under it.
    fn chain(&self, post_quantum: bool) -> Vec<Value> {
        let grant = self
            .root
            .delegate_with(
                self.device.did(),
                "read",
                "crm",
                "customers",
                DelegateOptions {
                    post_quantum,
                    ..Default::default()
                },
            )
            .unwrap();
        let leaf = self
            .device
            .sign_with(
                "read",
                "crm",
                "customers/7",
                SignOptions {
                    parent_credential: Some(&grant),
                    post_quantum,
                    ..Default::default()
                },
            )
            .unwrap();
        vec![parse(&grant), parse(&leaf)]
    }

    fn roots(&self) -> BTreeMap<String, Vec<u8>> {
        BTreeMap::from([(self.root.did().to_string(), self.root.public_key().to_vec())])
    }

    fn mldsa(&self, who: &[&AgentIdentity]) -> BTreeMap<String, Vec<u8>> {
        who.iter()
            .map(|a| (a.did().to_string(), a.mldsa_public_key().unwrap()))
            .collect()
    }

    fn verify(
        &self,
        chain: &[Value],
        mldsa: Option<&BTreeMap<String, Vec<u8>>>,
        require: bool,
        revoked: &[String],
    ) -> FleetResult {
        let now = now();
        verify_delegated_chain(
            chain,
            &FleetOptions {
                trusted_roots: &self.roots(),
                revoked,
                now_iso: &now,
                clock_skew_seconds: 30,
                require_action: None,
                require_target: None,
                require_resource: None,
                check_status: true,
                status_lists: None,
                max_depth: None,
                mldsa_keys: mldsa,
                require_post_quantum: require,
            },
        )
    }
}

#[test]
fn a_default_fleet_chain_verifies_with_its_mldsa_keys() {
    let f = Fleet::new();
    let chain = f.chain(true);
    let both = f.mldsa(&[&f.root, &f.device]);
    let r = f.verify(&chain, Some(&both), true, &[]);
    assert!(r.ok, "{r:?}");

    // No ML-DSA key for the root: the root grant cannot be checked.
    let r = f.verify(&chain, None, true, &[]);
    assert_eq!(
        r.reason.as_deref(),
        Some("credential 0 needs an ML-DSA key")
    );
    assert!(!r.ok);
    // No ML-DSA key for the device: its action is refused.
    let only_root = f.mldsa(&[&f.root]);
    let r = f.verify(&chain, Some(&only_root), true, &[]);
    assert!(!r.ok);
    assert_eq!(
        r.reason.as_deref(),
        Some("credential 1 failed verification")
    );
    // Another identity's ML-DSA key pinned for the root.
    let stranger = AgentIdentity::create().unwrap();
    let mut wrong = both.clone();
    wrong.insert(f.root.did().into(), stranger.mldsa_public_key().unwrap());
    assert!(!f.verify(&chain, Some(&wrong), true, &[]).ok);
    // A key that is no ML-DSA key at all is refused, not read as none.
    let mut short = both.clone();
    short.insert(f.root.did().into(), vec![7; 31]);
    assert!(!f.verify(&chain, Some(&short), true, &[]).ok);
}

#[test]
fn a_stripped_or_swapped_proof_breaks_a_fleet_chain() {
    let f = Fleet::new();
    let both = f.mldsa(&[&f.root, &f.device]);
    let chain = f.chain(true);
    for (index, keep) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
        // Keep one proof of the set: the other one is stripped.
        let mut cut = chain.clone();
        let one = cut[index]["proof"][keep].clone();
        cut[index]["proof"] = if keep == 0 { one } else { json!([one]) };
        for require in [true, false] {
            let r = f.verify(&cut, Some(&both), require, &[]);
            assert!(
                !r.ok,
                "credential {index}, proof {keep} kept, require {require}"
            );
        }
    }
    // The ML-DSA proof of another chain's root grant, swapped in.
    let other = f.chain(true);
    let mut swapped = chain.clone();
    swapped[0]["proof"][1] = other[0]["proof"][1].clone();
    assert!(!f.verify(&swapped, Some(&both), true, &[]).ok);
    // A tampered byte in the ML-DSA proofValue.
    let mut tampered = chain.clone();
    let value = tampered[1]["proof"][1]["proofValue"]
        .as_str()
        .unwrap()
        .to_string();
    let flipped = if value.ends_with('A') { "B" } else { "A" };
    tampered[1]["proof"][1]["proofValue"] =
        json!(format!("{}{flipped}", &value[..value.len() - 1]));
    assert!(!f.verify(&tampered, Some(&both), true, &[]).ok);
}

#[test]
fn an_ed25519_only_fleet_chain_needs_the_opt_out_and_no_known_key() {
    let f = Fleet::new();
    let chain = f.chain(false);
    let both = f.mldsa(&[&f.root, &f.device]);
    assert!(!f.verify(&chain, None, true, &[]).ok);
    assert!(f.verify(&chain, None, false, &[]).ok);
    // A known ML-DSA key asks for its proof, even with the opt-out.
    assert!(!f.verify(&chain, Some(&both), false, &[]).ok);
}

#[test]
fn a_fleet_refusal_code_follows_the_verifier_settings() {
    // An Ed25519-only chain under the opt-out, its root revoked: the code is
    // the revocation's, not a signature's.
    let f = Fleet::new();
    let chain = f.chain(false);
    let revoked = [f.root.did().to_string()];
    let r = f.verify(&chain, None, false, &revoked);
    assert!(!r.ok);
    assert_eq!(r.code, Some("delegation_revoked"), "{r:?}");
    // The same chain, post-quantum required: refused for that.
    let r = f.verify(&chain, None, true, &revoked);
    assert!(!r.ok);
    assert_eq!(r.code, Some("link_signature_invalid"), "{r:?}");
}

// -- a grant whose ML-DSA key is not known -------------------------------------------

#[test]
fn a_grant_with_no_known_mldsa_key_says_so() {
    let f = Fleet::new();
    let chain = f.chain(true);
    let leaf = chain[1].to_string();
    let mut server = AgentIdentity::create().unwrap();
    // The root is trusted with its Ed25519 key alone; the device fully.
    server
        .trust(f.root.did(), &f.root.public_key(), None)
        .unwrap();
    server
        .trust(
            f.device.did(),
            &f.device.public_key(),
            f.device.mldsa_public_key().as_deref(),
        )
        .unwrap();
    let outcome = server.verify(&leaf);
    assert!(!outcome.valid);
    let reason = outcome.reason.unwrap();
    assert!(reason.contains("missing_mldsa_key"), "{reason}");
    assert!(!reason.contains("delegation_signature_invalid"), "{reason}");
    assert!(outcome.help.is_some());
}

// -- an identity chain to a Vouch root --------------------------------------------------

const FROM: &str = "2026-01-01T00:00:00Z";
const CREATED: &str = "2026-01-01T00:00:00Z";
const LONG: i64 = 100 * 365 * 24 * 3600;

struct Party {
    seed: [u8; 32],
    did: String,
    ml: MlDsaKeyPair,
}

impl Party {
    fn new(n: u8) -> Self {
        let seed = [n; 32];
        let did = ed25519_to_did_key(&Ed25519KeyPair::from_seed(&seed).public_key()).unwrap();
        Party {
            seed,
            did,
            ml: MlDsaKeyPair::generate(MlDsaLevel::L44).unwrap(),
        }
    }
}

struct Trust {
    root: Party,
    issuer: Party,
    agent: AgentIdentity,
}

impl Trust {
    fn new() -> Self {
        Trust {
            root: Party::new(0x41),
            issuer: Party::new(0x42),
            agent: AgentIdentity::create().unwrap(),
        }
    }

    /// The root's credential, its recognition of the issuer, and the
    /// issuer's identity credential for the agent: with ML-DSA proofs when
    /// `post_quantum`.
    fn chain(&self, post_quantum: bool) -> (Value, Value, Value) {
        fn ml(p: &Party, on: bool) -> Option<&MlDsaKeyPair> {
            on.then_some(&p.ml)
        }
        let root = build_root_of_trust(
            &self.root.seed,
            "root",
            None,
            LONG,
            FROM,
            CREATED,
            "urn:uuid:1",
            ml(&self.root, post_quantum),
        )
        .unwrap();
        let recognized = build_recognized_issuer(
            &self.root.seed,
            &self.issuer.did,
            None,
            LONG,
            FROM,
            CREATED,
            None,
            "urn:uuid:2",
            ml(&self.root, post_quantum),
        )
        .unwrap();
        let identity = build_agent_identity_credential(
            &self.issuer.seed,
            self.agent.did(),
            &json!({"owner": "Acme"}),
            LONG,
            FROM,
            CREATED,
            None,
            "urn:uuid:3",
            ml(&self.issuer, post_quantum),
        )
        .unwrap();
        (root, recognized, identity)
    }

    fn pins(&self, which: &[&str]) -> BTreeMap<String, Vec<u8>> {
        let mut out = BTreeMap::new();
        for w in which {
            let (did, key) = match *w {
                "root" => (self.root.did.clone(), self.root.ml.public_key()),
                "issuer" => (self.issuer.did.clone(), self.issuer.ml.public_key()),
                "agent" => (
                    self.agent.did().to_string(),
                    self.agent.mldsa_public_key().unwrap(),
                ),
                _ => unreachable!(),
            };
            out.insert(did, key);
        }
        out
    }

    fn verify(
        &self,
        (root, recognized, identity): &(Value, Value, Value),
        action: Option<&Value>,
        require: bool,
        pins: BTreeMap<String, Vec<u8>>,
    ) -> Result<(), String> {
        let r = verify_identity_chain(
            identity,
            recognized,
            &self.root.did,
            Some(root),
            action,
            ACTION_ISSUE_AGENT_IDENTITY,
            &now(),
            30,
            &TrustPostQuantum {
                require,
                mldsa_keys: pins,
            },
        );
        match r.ok {
            true => Ok(()),
            false => Err(r.reason.unwrap_or_default()),
        }
    }
}

#[test]
fn an_identity_chain_signs_both_proofs_and_needs_its_keys() {
    let t = Trust::new();
    let chain = t.chain(true);
    for credential in [&chain.0, &chain.1, &chain.2] {
        let suites: Vec<&str> = credential["proof"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["cryptosuite"].as_str().unwrap())
            .collect();
        assert_eq!(suites, ["eddsa-jcs-2022", "mldsa44-jcs-2024"]);
    }
    let all = t.pins(&["root", "issuer", "agent"]);
    assert_eq!(t.verify(&chain, None, true, all.clone()), Ok(()));
    // An issuer whose ML-DSA key nobody pinned: refused, even with the
    // opt-out.
    for require in [true, false] {
        assert_eq!(
            t.verify(&chain, None, require, t.pins(&["root"])),
            Err("identity_mldsa_key_missing".into())
        );
        assert_eq!(
            t.verify(&chain, None, require, t.pins(&["issuer"])),
            Err("recognized_issuer_mldsa_key_missing".into())
        );
    }
    // Another key pinned for the issuer.
    let mut wrong = all.clone();
    wrong.insert(t.issuer.did.clone(), t.root.ml.public_key());
    assert_eq!(
        t.verify(&chain, None, true, wrong),
        Err("identity_proof_invalid".into())
    );
}

#[test]
fn a_stripped_or_swapped_trust_proof_is_refused() {
    let t = Trust::new();
    let chain = t.chain(true);
    let all = t.pins(&["root", "issuer", "agent"]);
    // The ML-DSA proof stripped off: refused under the default and, the key
    // being pinned, under the opt-out too.
    let mut stripped = chain.clone();
    stripped.2["proof"] = chain.2["proof"][0].clone();
    for require in [true, false] {
        assert_eq!(
            t.verify(&stripped, None, require, all.clone()),
            Err("identity_post_quantum_required".into())
        );
    }
    // The Ed25519 proof stripped off: no proof set.
    let mut alone = chain.clone();
    alone.2["proof"] = json!([chain.2["proof"][1].clone()]);
    assert_eq!(
        t.verify(&alone, None, true, all.clone()),
        Err("identity_proof_malformed".into())
    );
    // The recognition's ML-DSA proof put on the identity credential.
    let mut swapped = chain.clone();
    swapped.2["proof"][1] = chain.1["proof"][1].clone();
    assert!(t.verify(&swapped, None, true, all.clone()).is_err());
    // An ML-DSA proof of the old composite suite name.
    let mut composite = chain.clone();
    composite.2["proof"][1]["cryptosuite"] = json!("hybrid-eddsa-mldsa44-jcs-2026");
    assert!(t.verify(&composite, None, true, all).is_err());
}

#[test]
fn an_ed25519_only_identity_chain_needs_the_opt_out() {
    let t = Trust::new();
    let chain = t.chain(false);
    assert_eq!(
        t.verify(&chain, None, true, BTreeMap::new()),
        Err("recognized_issuer_post_quantum_required".into())
    );
    assert_eq!(t.verify(&chain, None, false, BTreeMap::new()), Ok(()));
    // The root's ML-DSA key is known: its recognition needs that proof.
    assert_eq!(
        t.verify(&chain, None, false, t.pins(&["root"])),
        Err("recognized_issuer_post_quantum_required".into())
    );
}

#[test]
fn the_agent_action_needs_its_post_quantum_proof() {
    let t = Trust::new();
    let chain = t.chain(true);
    let all = t.pins(&["root", "issuer", "agent"]);
    let action = parse(&t.agent.sign("read", "crm", "customers/7").unwrap());
    assert_eq!(t.verify(&chain, Some(&action), true, all.clone()), Ok(()));
    // The agent's ML-DSA key not pinned.
    assert_eq!(
        t.verify(&chain, Some(&action), true, t.pins(&["root", "issuer"])),
        Err("action_proof_invalid".into())
    );
    // An Ed25519-only action: refused by default, and while the agent's key
    // is known; taken with the opt-out when it is not.
    let classical_action = parse(
        &t.agent
            .sign_with("read", "crm", "customers/7", classical())
            .unwrap(),
    );
    assert_eq!(
        t.verify(&chain, Some(&classical_action), true, all.clone()),
        Err("action_proof_invalid".into())
    );
    assert_eq!(
        t.verify(&chain, Some(&classical_action), false, all),
        Err("action_proof_invalid".into())
    );
    assert_eq!(
        t.verify(
            &chain,
            Some(&classical_action),
            false,
            t.pins(&["root", "issuer"])
        ),
        Ok(())
    );
}

#[test]
fn the_json_rules_sign_and_walk_with_the_post_quantum_settings() {
    use vouch_core::root_of_trust::rules_json;
    let keys = vouch_core::identity::rules_json(&json!({"fn": "create"})).unwrap()["keys"].clone();
    let did = keys["did"].as_str().unwrap().to_string();
    let built = rules_json(&json!({
        "op": "build", "kind": "root", "issuerDid": did, "credentialId": "urn:uuid:9",
        "validFrom": FROM, "name": "root",
    }))
    .unwrap()["credential"]
        .clone();
    let signed = rules_json(&json!({
        "op": "sign", "credential": built, "keys": keys, "created": CREATED,
    }))
    .unwrap()["credential"]
        .clone();
    assert_eq!(signed["proof"][1]["cryptosuite"], json!("mldsa44-jcs-2024"));
    let classical = rules_json(&json!({
        "op": "sign", "credential": built, "keys": keys, "created": CREATED, "postQuantum": false,
    }))
    .unwrap()["credential"]
        .clone();
    assert_eq!(classical["proof"]["cryptosuite"], json!("eddsa-jcs-2022"));
    // An identity with no ML-DSA key is refused by default.
    let alone = vouch_core::identity::rules_json(&json!({"fn": "create", "postQuantumSuites": []}))
        .unwrap()["keys"]
        .clone();
    let built_alone = rules_json(&json!({
        "op": "build", "kind": "root", "issuerDid": alone["did"], "credentialId": "urn:uuid:9",
        "validFrom": FROM, "name": "root",
    }))
    .unwrap()["credential"]
        .clone();
    let refused = rules_json(&json!({
        "op": "sign", "credential": built_alone, "keys": alone, "created": CREATED,
    }))
    .unwrap_err()
    .to_string();
    assert!(refused.contains("holds no post-quantum key"), "{refused}");
    // Another identity's credential, or one already signed, is refused.
    assert!(rules_json(&json!({
        "op": "sign", "credential": built_alone, "keys": keys, "created": CREATED,
    }))
    .is_err());
    assert!(rules_json(&json!({
        "op": "sign", "credential": signed, "keys": keys, "created": CREATED,
    }))
    .is_err());

    // The walk reads requirePostQuantum and mldsaKeys strictly.
    let ml = encode_mldsa_public(
        &STANDARD
            .decode(keys["mldsaPublicKey"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    let walk = |extra: Value| {
        let mut request = json!({
            "op": "verifyChain", "identity": {}, "recognized": {}, "trustedRoot": did,
            "now": now(),
        });
        for (k, v) in extra.as_object().unwrap() {
            request[k] = v.clone();
        }
        rules_json(&request)
    };
    assert!(walk(json!({"requirePostQuantum": "no"})).is_err());
    assert!(walk(json!({"mldsaKeys": {did.clone(): "zNotAKey"}})).is_err());
    assert!(walk(json!({"mldsaKeys": [ml.clone()]})).is_err());
    assert!(walk(json!({"mldsaKeys": {did.clone(): ml}, "requirePostQuantum": false})).is_ok());
}

// -- pinning an ML-DSA key in the policy builder ---------------------------------------

#[test]
fn the_rules_builder_pins_an_mldsa_key() {
    let boss = AgentIdentity::create().unwrap();
    let ed = encode_ed25519_public(&boss.public_key()).unwrap();
    let ml = encode_mldsa_public(&boss.mldsa_public_key().unwrap()).unwrap();
    let pinned = Rules::new("crm")
        .trusted_root(boss.did())
        .trust_key(boss.did(), &ed, Some(&ml))
        .allow("read_customer", "customers/**")
        .unwrap();
    let doc = parse(&pinned.to_json());
    assert_eq!(doc["trust"]["keys"][boss.did()]["mldsa"], json!(ml));
    let gate = Guard::with_options(
        pinned.clone(),
        GuardOptions::new().replay_store(MemoryReplayStore::new()),
    )
    .unwrap();
    let call = vouch_core::sdk::Call::new("read_customer", "customers/7");
    let both = boss.sign("read_customer", "crm", "customers/7").unwrap();
    assert!(gate.check(&both, &call).allowed);
    // With the ML-DSA key pinned, an Ed25519-only call is refused.
    let one = boss
        .sign_with("read_customer", "crm", "customers/7", classical())
        .unwrap();
    assert!(!gate.check(&one, &call).allowed);

    // Pinned with the Ed25519 key alone: the post-quantum call has no key to
    // be checked with.
    let ed_only = Rules::new("crm")
        .trusted_root(boss.did())
        .trust_key(boss.did(), &ed, None)
        .allow("read_customer", "customers/**")
        .unwrap();
    let gate = Guard::with_options(
        ed_only,
        GuardOptions::new().replay_store(MemoryReplayStore::new()),
    )
    .unwrap();
    let again = boss.sign("read_customer", "crm", "customers/7").unwrap();
    assert!(!gate.check(&again, &call).allowed);

    // The same DID pinned twice, or a key in the retired "z" form, is refused.
    let twice = Rules::new("crm")
        .trust_key(boss.did(), &ed, None)
        .trust_key(boss.did(), &ed, Some(&ml))
        .allow("read_customer", "customers/**");
    assert!(twice.is_err());
    let z = format!("z{}", &ml[1..]);
    let retired = Rules::new("crm")
        .trusted_root(boss.did())
        .trust_key(boss.did(), &ed, Some(&z));
    let refused = retired
        .clone()
        .allow("read_customer", "customers/**")
        .unwrap_err();
    assert!(refused.to_string().contains("base64url (u)"), "{refused}");
    assert!(Policy::try_from(retired).is_err());
}

#[test]
fn a_recognition_from_another_root_says_so_before_any_missing_key() {
    let t = Trust::new();
    let impostor = Party::new(0x43);
    // The impostor's recognition of the issuer, with both proofs, its
    // ML-DSA key not pinned.
    let forged = build_recognized_issuer(
        &impostor.seed,
        &t.issuer.did,
        None,
        LONG,
        FROM,
        CREATED,
        None,
        "urn:uuid:2",
        Some(&impostor.ml),
    )
    .unwrap();
    let (root, _, identity) = t.chain(true);
    let all = t.pins(&["root", "issuer", "agent"]);
    for require in [true, false] {
        assert_eq!(
            t.verify(
                &(root.clone(), forged.clone(), identity.clone()),
                None,
                require,
                all.clone()
            ),
            Err("recognized_issuer_not_from_root".into()),
            "require {require}"
        );
    }
}
