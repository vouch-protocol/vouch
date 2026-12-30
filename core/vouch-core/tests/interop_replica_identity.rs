//! Replica identities (Rust side of test-vectors/replica-identity): a parent
//! signs a replica grant through the identity rules, the replica acts inside
//! it, and asking for more, handing it on or signing as someone else is
//! refused with the reference's words.

#![cfg(feature = "std")]

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use vouch_core::identity::rules_json;

fn vector() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/replica-identity/vector.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The words of an error, without the kind of error the core puts first.
fn words(error: &str) -> String {
    error
        .split_once(": ")
        .map_or(error, |(_, rest)| rest)
        .to_string()
}

/// The answer with what is new each time (the id and the proof value) set
/// to null, after checking the proof verifies under `public`.
fn as_written(credential: &Value, public: &str) -> Value {
    let key = STANDARD.decode(public).unwrap();
    assert!(vouch_core::data_integrity::verify_proof(credential, &key).unwrap());
    assert!(credential["id"].as_str().unwrap().starts_with("urn:uuid:"));
    let mut out = credential.clone();
    out["id"] = Value::Null;
    out["proof"]["proofValue"] = Value::Null;
    out
}

fn run(case: &Value) {
    let name = case["name"].as_str().unwrap();
    let got = rules_json(&case["request"]).map_err(|e| e.to_string());
    let expect = &case["expect"];
    if let Some(text) = expect.get("error").and_then(Value::as_str) {
        assert_eq!(words(&got.expect_err(name)), text, "{name}");
        return;
    }
    let answer = got.unwrap_or_else(|e| panic!("{name}: {e}"));
    let public = case["request"]["keys"]["ed25519PublicKey"]
        .as_str()
        .unwrap();
    assert_eq!(
        as_written(&answer["credential"], public),
        expect["credential"],
        "{name}"
    );
}

#[test]
fn every_shared_issue_case() {
    let v = vector();
    assert_eq!(v["replicaOf"], vouch_core::grant_chain::REPLICA_OF);
    let cases = v["issue"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    cases.iter().for_each(run);
}

#[test]
fn every_shared_act_case() {
    let v = vector();
    let cases = v["act"].as_array().unwrap();
    assert_eq!(cases.len(), 5);
    cases.iter().for_each(run);
}

#[test]
fn the_shared_grant_is_a_replica_grant_signed_by_the_parent() {
    let v = vector();
    let grant = &v["grant"];
    assert!(vouch_core::grant_chain::is_replica_grant(grant));
    let parent = STANDARD
        .decode(v["parent"]["ed25519PublicKey"].as_str().unwrap())
        .unwrap();
    assert!(vouch_core::data_integrity::verify_proof(grant, &parent).unwrap());
    let mut changed = grant.clone();
    changed["credentialSubject"]["intent"]["resource"] = json!("salaries");
    assert!(!vouch_core::data_integrity::verify_proof(&changed, &parent).unwrap_or(false));
    let replica = STANDARD
        .decode(v["replica"]["ed25519PublicKey"].as_str().unwrap())
        .unwrap();
    assert!(!vouch_core::data_integrity::verify_proof(grant, &replica).unwrap_or(false));
}

#[test]
fn replica_of_must_name_the_signer() {
    let v = vector();
    let mut request = v["issue"][0]["request"].clone();
    request["sign"]["replicaOf"] = v["other"]["did"].clone();
    let e = rules_json(&request).unwrap_err().to_string();
    assert!(
        e.contains("replicaOf must be the DID of the identity that signs"),
        "{e}"
    );

    let mut no_delegatee = v["issue"][0]["request"].clone();
    no_delegatee["sign"]
        .as_object_mut()
        .unwrap()
        .remove("delegatee");
    let e = rules_json(&no_delegatee).unwrap_err().to_string();
    assert!(e.contains("a replica grant needs delegatee"), "{e}");

    let mut not_text = v["issue"][0]["request"].clone();
    not_text["sign"]["replicaOf"] = json!(true);
    assert!(rules_json(&not_text).is_err());

    // A null replicaOf still marks a replica grant, as in the reference:
    // it is refused, never signed as a grant that can be passed on.
    let mut null_of = v["issue"][0]["request"].clone();
    null_of["sign"]["replicaOf"] = Value::Null;
    let e = rules_json(&null_of).unwrap_err().to_string();
    assert!(
        e.contains("replicaOf must be the DID of the identity that signs"),
        "{e}"
    );
    let mut null_alone = null_of.clone();
    null_alone["sign"]
        .as_object_mut()
        .unwrap()
        .remove("delegatee");
    let e = rules_json(&null_alone).unwrap_err().to_string();
    assert!(e.contains("a replica grant needs delegatee"), "{e}");
}

#[cfg(feature = "sdk")]
mod sdk {
    use vouch_core::sdk::{AgentIdentity, DelegateOptions, ReplicaOptions, SignOptions};

    #[test]
    fn a_replica_acts_inside_its_grant_and_no_further() {
        let parent = AgentIdentity::create().unwrap();
        let (copy, grant) = parent
            .issue_replica("read", "crm", "customers", ReplicaOptions::default())
            .unwrap();
        assert_ne!(copy.did(), parent.did());
        let grant_value: serde_json::Value = serde_json::from_str(&grant).unwrap();
        assert!(vouch_core::grant_chain::is_replica_grant(&grant_value));
        assert_eq!(
            grant_value["credentialSubject"]["intent"]["replicaOf"],
            parent.did()
        );

        let under = || SignOptions {
            parent_credential: Some(&grant),
            ..Default::default()
        };
        let action = copy
            .sign_with("read", "crm", "customers/7", under())
            .unwrap();
        let mut verifier = AgentIdentity::create().unwrap();
        verifier
            .trust(
                parent.did(),
                &parent.public_key(),
                parent.mldsa_public_key().as_deref(),
            )
            .unwrap();
        verifier
            .trust(
                copy.did(),
                &copy.public_key(),
                copy.mldsa_public_key().as_deref(),
            )
            .unwrap();
        assert!(
            verifier.verify(&action).valid,
            "the replica's action verifies"
        );
        // The grant carries both proofs by default.
        let suites: Vec<&str> = grant_value["proof"]
            .as_array()
            .unwrap()
            .iter()
            .map(|proof| proof["cryptosuite"].as_str().unwrap())
            .collect();
        assert_eq!(suites, ["eddsa-jcs-2022", "mldsa44-jcs-2024"]);
        // A grant signed with the Ed25519 key alone is refused by a verifier
        // that knows the parent's ML-DSA key.
        let classical = ReplicaOptions {
            post_quantum: false,
            ..Default::default()
        };
        let (other_copy, classical_grant) = parent
            .issue_replica("read", "crm", "customers", classical)
            .unwrap();
        let action = other_copy
            .sign_with(
                "read",
                "crm",
                "customers/7",
                SignOptions {
                    parent_credential: Some(&classical_grant),
                    ..Default::default()
                },
            )
            .unwrap();
        let ml = other_copy.mldsa_public_key();
        verifier
            .trust(other_copy.did(), &other_copy.public_key(), ml.as_deref())
            .unwrap();
        assert!(!verifier.verify(&action).valid);

        // Wider than the grant: another resource, another action.
        assert!(copy
            .sign_with("read", "crm", "salaries/7", under())
            .is_err());
        assert!(copy
            .sign_with("delete", "crm", "customers/7", under())
            .is_err());
        // A replica cannot hand its grant on.
        let other = AgentIdentity::create().unwrap();
        let pass_on = DelegateOptions {
            parent_credential: Some(&grant),
            ..Default::default()
        };
        assert!(copy
            .delegate_with(other.did(), "read", "crm", "customers", pass_on)
            .is_err());
        // Someone else cannot sign under it.
        assert!(other
            .sign_with("read", "crm", "customers/7", under())
            .is_err());
    }

    #[test]
    fn a_replica_with_the_parents_did_is_refused() {
        let parent = AgentIdentity::create().unwrap();
        let seed = parent.seed().unwrap();
        let same = AgentIdentity::load(parent.did(), &seed).unwrap();
        let options = ReplicaOptions {
            replica: Some(same),
            ..Default::default()
        };
        let e = parent
            .issue_replica("read", "crm", "customers", options)
            .unwrap_err();
        assert!(e.to_string().contains("a replica needs a DID of its own"));
    }

    #[test]
    fn a_status_entry_and_a_lifetime_are_kept() {
        let parent = AgentIdentity::create().unwrap();
        let status = r#"{"id":"https://s.example.com/l#1","type":"BitstringStatusListEntry","statusPurpose":"revocation","statusListIndex":"1","statusListCredential":"https://s.example.com/l"}"#;
        let options = ReplicaOptions {
            valid_seconds: Some(600),
            credential_status: Some(status),
            ..Default::default()
        };
        let (_, grant) = parent
            .issue_replica("read", "crm", "customers", options)
            .unwrap();
        let g: serde_json::Value = serde_json::from_str(&grant).unwrap();
        assert_eq!(g["credentialStatus"]["statusListIndex"], "1");
        let bad = ReplicaOptions {
            credential_status: Some("7"),
            ..Default::default()
        };
        assert!(parent
            .issue_replica("read", "crm", "customers", bad)
            .is_err());
    }
}
