//! The real OS vault of this computer: the macOS Keychain, Windows DPAPI, or
//! systemd-creds or the Secret Service on Linux. These tests write to it, so
//! they run only with VOUCH_TEST_REAL_VAULT=1. Every other test uses the
//! stand-in vault of test-vectors/fake-vault.
//!
//! The home folder is a new temporary one, so `~/.vouch` is never touched,
//! and every lock a test puts in the vault is taken out again at the end.

#![cfg(feature = "identity-store")]

use serde_json::{json, Value};
use vouch_core::identity_store::rules_json_text;

fn wanted() -> bool {
    std::env::var("VOUCH_TEST_REAL_VAULT").as_deref() == Ok("1")
}

/// This process's own environment for the vault, with a home of its own.
fn env(home: &std::path::Path) -> Value {
    let mut vars = json!({
        "HOME": home.to_str().unwrap(),
        "USERPROFILE": home.to_str().unwrap(),
    });
    for name in [
        "PATH",
        "VOUCH_VAULT",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
    ] {
        if let Ok(value) = std::env::var(name) {
            vars[name] = json!(value);
        }
    }
    vars
}

fn call(request: Value, env: &Value) -> Value {
    let mut request = request;
    request["env"] = env.clone();
    rules_json_text(request.to_string()).unwrap()
}

#[test]
fn the_real_vault_keeps_a_lock_and_gives_it_back() {
    if !wanted() {
        eprintln!("skipped: set VOUCH_TEST_REAL_VAULT=1 to use this computer's real OS vault");
        return;
    }
    let home = std::env::temp_dir().join(format!("vouch-real-vault-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    let env = env(&home);
    let keys = vouch_core::identity::rules_json(&json!({"fn": "create"})).unwrap()["keys"].clone();
    let saved = call(json!({"fn": "save", "keys": keys}), &env);
    if let Some(refusal) = saved["refusal"].as_str() {
        let _ = std::fs::remove_dir_all(&home);
        assert!(
            refusal.contains("no OS vault"),
            "the vault refused: {refusal}"
        );
        eprintln!("skipped: this computer has no OS vault ({refusal})");
        return;
    }
    let location = saved["location"].as_str().unwrap().to_string();
    assert!(location.contains("locked by"), "{saved}");
    let opened = call(json!({"fn": "load"}), &env);
    let file = std::fs::read_dir(home.join(".vouch").join("keys"))
        .unwrap()
        .flatten()
        .next()
        .unwrap()
        .path();
    let data: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    let params = data["kdf"]["params"].clone();
    call(json!({"fn": "vaultForget", "params": params}), &env);
    let _ = std::fs::remove_dir_all(&home);
    assert_eq!(opened["keys"], keys, "{opened} ({location})");
    eprintln!("the real vault kept the lock: {location}");
}
