//! The Rust SDK's `AgentIdentity`: a key held elsewhere, a saved identity,
//! spending, delegating, and checking from a trusted root.

#![cfg(feature = "sdk")]

use serde_json::Value;
use vouch_core::keys::Ed25519KeyPair;
use vouch_core::sdk::{AgentIdentity, DelegateOptions, SignOptions, VerifyOptions, VerifyOutcome};

fn why(outcome: VerifyOutcome) -> String {
    assert!(!outcome.valid);
    outcome.reason.unwrap()
}

fn held_elsewhere(signer: Ed25519KeyPair, shown: [u8; 32]) -> vouch_core::Result<AgentIdentity> {
    let public = vouch_core::multikey::encode_ed25519_public(&shown)?;
    let did = format!("did:key:{public}");
    AgentIdentity::from_backend(&did, &public, move |input| Ok(signer.sign(input).to_vec()))
}

#[test]
fn a_key_held_elsewhere_signs_and_delegates() {
    let pair = Ed25519KeyPair::generate().unwrap();
    let public = pair.public_key();
    let agent = held_elsewhere(pair, public).unwrap();
    let credential = agent.sign("read", "files", "reports/q3").unwrap();
    assert!(agent.verify(&credential).valid);
    assert!(agent.seed().is_err());
    assert!(agent.save(None, None).is_err());
    let helper = AgentIdentity::create().unwrap();
    assert!(agent
        .delegate(helper.did(), "read", "files", "reports")
        .is_ok());
    let pq = SignOptions {
        post_quantum: true,
        ..Default::default()
    };
    assert!(agent.sign_with("read", "files", "reports", pq).is_err());
}

#[test]
fn a_backend_that_signs_with_another_key_is_refused() {
    let (mine, other) = (
        Ed25519KeyPair::generate().unwrap(),
        Ed25519KeyPair::generate().unwrap(),
    );
    let agent = held_elsewhere(other, mine.public_key()).unwrap();
    assert!(agent.sign("read", "files", "a").is_err());
    let broken = AgentIdentity::from_backend(
        "did:web:a.example",
        &vouch_core::multikey::encode_ed25519_public(&mine.public_key()).unwrap(),
        |_| Err("the service is down".into()),
    )
    .unwrap();
    assert!(broken.sign("read", "files", "a").is_err());
    assert!(AgentIdentity::from_backend("did:web:a.example", "nonsense", |_| Ok(vec![])).is_err());
}

#[test]
fn a_chain_is_checked_from_the_root_you_name() {
    let (boss, helper, checker) = (
        AgentIdentity::create().unwrap(),
        AgentIdentity::create().unwrap(),
        AgentIdentity::create().unwrap(),
    );
    let grant = boss
        .delegate_with(
            helper.did(),
            "pay",
            "bank",
            "accounts/7",
            DelegateOptions {
                max_spend: Some(50.0),
                ..Default::default()
            },
        )
        .unwrap();
    let pay = |amount| {
        helper.sign_with(
            "pay",
            "bank",
            "accounts/7",
            SignOptions {
                amount: Some(amount),
                parent_credential: Some(&grant),
                ..Default::default()
            },
        )
    };
    assert!(pay(80.0).is_err());
    let credential = pay(20.0).unwrap();
    let from = |root| VerifyOptions {
        trusted_root: vec![root],
        ..Default::default()
    };
    assert!(why(checker.verify_with(&credential, &from(checker.did()))).contains("starting point"));
    let ok = checker.verify_with(&credential, &from(boss.did()));
    assert!(ok.valid, "{ok:?}");
    assert_eq!(ok.passport.unwrap()["issuer"], helper.did());
    assert!(why(checker.verify_with(&credential, &from(boss.did()))).contains("already used"));
    let tampered = credential.replace("accounts/7", "accounts/8");
    assert!(!checker.verify_with(&tampered, &from(boss.did())).valid);
    let pq = VerifyOptions {
        trusted_root: vec![boss.did()],
        require_post_quantum: true,
        ..Default::default()
    };
    assert!(!checker.verify_with(&pay(1.0).unwrap(), &pq).valid);
}

#[test]
fn a_status_list_that_was_not_given_refuses() {
    let me = AgentIdentity::create().unwrap();
    let credential = me.sign("read", "files", "a").unwrap();
    assert!(me.verify_with(&credential, &VerifyOptions::default()).valid);
    let mut changed: Value = serde_json::from_str(&credential).unwrap();
    changed["credentialStatus"] = serde_json::json!({"type": "BitstringStatusListEntry"});
    assert!(
        !me.verify_with(&changed.to_string(), &VerifyOptions::default())
            .valid
    );
    assert!(!me.verify_with("not json", &VerifyOptions::default()).valid);
}

/// The identity signs post-quantum, and the proofs verify against its own keys.
fn signs_post_quantum(agent: &AgentIdentity) {
    let options = SignOptions {
        post_quantum: true,
        ..SignOptions::default()
    };
    let credential = agent.sign_with("read", "files", "a", options).unwrap();
    let checked = agent.verify_with(
        &credential,
        &VerifyOptions {
            require_post_quantum: true,
            ..VerifyOptions::default()
        },
    );
    assert!(checked.valid, "{:?}", checked.reason);
}

#[test]
fn a_saved_identity_opens_again() {
    let dir = std::env::temp_dir().join(format!("vouch-sdk-id-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("keys")).unwrap();
    let me = AgentIdentity::create().unwrap();
    let keys = dir.join("keys");
    let location = me.save(Some("pass"), keys.to_str()).unwrap();
    assert!(location.contains("encrypted"), "{location}");
    // Loading reads the environment, so the whole of it is set here, in the
    // one test that touches it.
    // The old names too: one left set on this computer is refused with a
    // note on what replaced it.
    for name in [
        "VOUCH_KEY",
        "VOUCH_DID",
        "VOUCH_GRANT",
        "VOUCH_PRIVATE_KEY",
        "VOUCH_ED25519_SEED",
        "VOUCH_PRIVATE_SEED",
        "VOUCH_KEYSTORE",
        "VOUCH_SIDECAR_KMS",
        "VOUCH_AUTO_IDENTITY",
        "VOUCH_AUTO_IDENTITY_DOMAIN",
        "VOUCH_KEY_PASSWORD",
    ] {
        std::env::remove_var(name);
    }
    std::env::set_var("VOUCH_DIR", &dir);
    std::env::set_var("VOUCH_KEY_PASSPHRASE", "pass");
    let again = AgentIdentity::load_saved(None).unwrap();
    assert_eq!(again.did(), me.did());
    assert_eq!(again.public_key(), me.public_key());
    assert!(AgentIdentity::load_saved(Some("did:web:other.example")).is_err());
    signs_post_quantum(&me);
    signs_post_quantum(&again);
    // A file the Python reference saved opens here and signs post-quantum.
    let vector: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/saved-identity/vector.json"
    ))
    .unwrap();
    let file = vector["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "one saved identity, with its post-quantum key")
        .unwrap();
    let python = dir.join("python");
    let path = python.join(
        file["files"][0]["path"]
            .as_str()
            .unwrap()
            .trim_start_matches(".vouch/"),
    );
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, file["files"][0]["text"].as_str().unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    std::env::set_var("VOUCH_DIR", &python);
    let theirs = AgentIdentity::load_saved(None).unwrap();
    assert_eq!(theirs.did(), file["expect"]["did"].as_str().unwrap());
    signs_post_quantum(&theirs);
    std::env::remove_var("VOUCH_DIR");
    std::env::remove_var("VOUCH_KEY_PASSPHRASE");
    std::fs::remove_dir_all(&dir).unwrap();
}
