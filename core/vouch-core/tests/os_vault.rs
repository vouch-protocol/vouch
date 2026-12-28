//! A saved identity's lock in the OS vault: saved, opened again, and refused
//! when the vault is missing, refuses, gives the wrong lock, or the file was
//! changed. The vault here is the stand-in `secret-tool` and `systemd-creds`
//! of test-vectors/fake-vault, so no test touches a real vault.

#![cfg(all(unix, feature = "identity-store"))]

use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use vouch_core::identity_store::rules_json_text;

struct Home {
    root: PathBuf,
    tools: PathBuf,
}

impl Home {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("vouch-vault-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let root = std::fs::canonicalize(root).unwrap();
        let tools = root.join("tools");
        std::fs::create_dir_all(&tools).unwrap();
        let fakes = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/fake-vault");
        for tool in ["secret-tool", "systemd-creds"] {
            // The copy is made runnable here: a checkout may not keep the
            // file's mode. A stand-in that cannot run would let the real
            // tool later on PATH be found, so that is checked too.
            use std::os::unix::fs::PermissionsExt;
            let to = tools.join(tool);
            std::fs::copy(fakes.join(tool), &to).unwrap();
            std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o755)).unwrap();
            let mode = std::fs::metadata(&to).unwrap().permissions().mode();
            assert_eq!(mode & 0o111, 0o111, "the stand-in {tool} cannot run");
        }
        Home { root, tools }
    }

    /// The environment: this home, the stand-in tools on PATH, a session
    /// bus, and `vault` as VOUCH_VAULT.
    fn env(&self, vault: &str, more: Value) -> Value {
        let mut vars = json!({
            "HOME": self.root.to_str().unwrap(),
            "PATH": format!("{}:/usr/bin:/bin", self.tools.to_str().unwrap()),
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=/nowhere",
            "VOUCH_VAULT": vault,
        });
        for (k, v) in more.as_object().unwrap() {
            vars[k] = v.clone();
        }
        vars
    }

    fn call(&self, mut request: Value, env: Value) -> Value {
        request["env"] = env;
        rules_json_text(request.to_string()).unwrap()
    }

    fn file(&self) -> PathBuf {
        let dir = self.root.join(".vouch/keys");
        let files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .collect();
        assert_eq!(files.len(), 1, "{files:?}");
        files[0].clone()
    }

    fn data(&self) -> Value {
        serde_json::from_str(&std::fs::read_to_string(self.file()).unwrap()).unwrap()
    }

    fn put(&self, data: &Value) {
        std::fs::write(self.file(), serde_json::to_string_pretty(data).unwrap()).unwrap();
    }

    fn kept(&self) -> Vec<PathBuf> {
        match std::fs::read_dir(self.tools.join("store")) {
            Ok(entries) => entries.flatten().map(|e| e.path()).collect(),
            Err(_) => Vec::new(),
        }
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn new_keys() -> Value {
    vouch_core::identity::rules_json(&json!({
        "fn": "create", "postQuantumSuites": ["mldsa44-jcs-2024"],
    }))
    .unwrap()["keys"]
        .clone()
}

fn refusal(answer: &Value) -> &str {
    answer["refusal"]
        .as_str()
        .unwrap_or_else(|| panic!("not refused: {answer}"))
}

#[test]
fn with_no_passphrase_the_lock_goes_to_the_vault() {
    for vault in ["secret-service", "systemd-creds", "auto"] {
        let home = Home::new(&format!("put-{vault}"));
        let keys = new_keys();
        let saved = home.call(
            json!({"fn": "save", "keys": keys}),
            home.env(vault, json!({})),
        );
        let location = saved["location"]
            .as_str()
            .unwrap_or_else(|| panic!("{saved}"));
        assert!(location.contains("locked by"), "{location}");
        let data = home.data();
        assert_eq!(data["encrypted"], true);
        assert_eq!(data["kdf"]["algo"], "os-vault");
        // auto tries the TPM first.
        let expected = if vault == "auto" {
            "systemd-creds"
        } else {
            vault
        };
        assert_eq!(data["kdf"]["params"]["vault"], expected, "{data}");
        // No private key is in the clear, the ML-DSA-44 one included.
        let text = std::fs::read_to_string(home.file()).unwrap();
        assert!(!text.contains("\"private_key\""), "{text}");
        assert!(!text.contains(keys["ed25519Seed"].as_str().unwrap()));
        // It opens again, with no passphrase, and one set is not used.
        for more in [json!({}), json!({"VOUCH_KEY_PASSPHRASE": "not this"})] {
            let got = home.call(json!({"fn": "load"}), home.env(vault, more));
            assert_eq!(got["keys"], keys, "{got}");
        }
    }
}

#[test]
fn with_no_vault_the_save_is_refused_unless_a_passphrase_or_plain_is_asked() {
    let home = Home::new("none");
    let keys = new_keys();
    for vault in ["none", "auto"] {
        let mut env = home.env(vault, json!({}));
        // No tool at all for auto.
        env["PATH"] = json!("/nonexistent-folder");
        let said = home.call(json!({"fn": "save", "keys": keys}), env.clone());
        let said = refusal(&said);
        assert!(said.contains("VOUCH_KEY_PASSPHRASE"), "{said}");
        assert!(said.contains("--no-passphrase"), "{said}");
        assert!(!home
            .root
            .join(".vouch/keys")
            .read_dir()
            .unwrap()
            .any(|_| true));
    }
    let env = home.env("none", json!({"VOUCH_KEY_PASSPHRASE": "pass"}));
    let saved = home.call(json!({"fn": "save", "keys": keys}), env.clone());
    assert!(saved["location"].as_str().unwrap().ends_with("(encrypted)"));
    assert_eq!(home.data()["kdf"]["algo"], "scrypt");
    assert_eq!(home.call(json!({"fn": "load"}), env)["keys"], keys);
    let saved = home.call(
        json!({"fn": "save", "keys": keys, "plain": true}),
        home.env("secret-service", json!({})),
    );
    assert!(saved["location"].as_str().unwrap().ends_with("(plaintext)"));
    assert_eq!(home.data()["encrypted"], false);
    assert!(home.kept().is_empty(), "plain stores no lock");
}

#[test]
fn a_vault_that_is_asked_for_by_name_and_refuses_is_not_passed_over() {
    let home = Home::new("refuse");
    std::fs::write(home.tools.join("refuse"), "").unwrap();
    let said = home.call(
        json!({"fn": "save", "keys": new_keys()}),
        home.env("secret-service", json!({"VOUCH_KEY_PASSPHRASE": "pass"})),
    );
    let said = refusal(&said);
    assert!(said.contains("VOUCH_VAULT is secret-service"), "{said}");
    assert!(said.contains("locked collection"), "{said}");
}

#[test]
fn a_vault_that_refuses_the_lock_back_is_said_plainly() {
    let home = Home::new("refuse-get");
    let keys = new_keys();
    let env = home.env("secret-service", json!({}));
    home.call(json!({"fn": "save", "keys": keys}), env.clone());
    std::fs::write(home.tools.join("refuse"), "").unwrap();
    let said = home.call(json!({"fn": "load"}), env.clone());
    let said = refusal(&said);
    assert!(said.contains("Secret Service"), "{said}");
    assert!(said.contains("locked collection"), "{said}");
    // A vault that is gone says so too.
    std::fs::remove_file(home.tools.join("refuse")).unwrap();
    let mut gone = env.clone();
    gone["PATH"] = json!("/nonexistent-folder");
    let said = home.call(json!({"fn": "load"}), gone);
    assert!(
        refusal(&said).contains("secret-tool is not installed"),
        "{said}"
    );
    // The lock taken out of the vault.
    for kept in home.kept() {
        std::fs::remove_file(kept).unwrap();
    }
    let said = home.call(json!({"fn": "load"}), env);
    assert!(refusal(&said).contains("could not be read"), "{said}");
}

#[test]
fn a_wrong_lock_opens_nothing() {
    let home = Home::new("wrong");
    let env = home.env("secret-service", json!({}));
    home.call(json!({"fn": "save", "keys": new_keys()}), env.clone());
    let kept = home.kept();
    assert_eq!(kept.len(), 1);
    // Another lock in the vault's place.
    std::fs::write(&kept[0], "ab".repeat(32)).unwrap();
    let said = home.call(json!({"fn": "load"}), env.clone());
    assert!(refusal(&said).contains("does not open it"), "{said}");
    // Something that is not a lock.
    std::fs::write(&kept[0], "not a lock").unwrap();
    let said = home.call(json!({"fn": "load"}), env);
    assert!(refusal(&said).contains("not a lock"), "{said}");
}

#[test]
fn a_changed_file_is_refused() {
    let home = Home::new("tamper");
    let keys = new_keys();
    let env = home.env("systemd-creds", json!({}));
    home.call(json!({"fn": "save", "keys": keys}), env.clone());
    let good = home.data();
    let flip = |text: &str| {
        let mut raw = base64_decode(text);
        raw[0] ^= 1;
        base64_encode(&raw)
    };
    let mut changes: Vec<(&str, Value)> = Vec::new();
    let mut data = good.clone();
    data["cipher"]["ciphertext"] = json!(flip(good["cipher"]["ciphertext"].as_str().unwrap()));
    changes.push(("damaged", data));
    let mut data = good.clone();
    data["keys"][0]["cipher"]["ciphertext"] = json!(flip(
        good["keys"][0]["cipher"]["ciphertext"].as_str().unwrap()
    ));
    changes.push(("damaged", data));
    let mut data = good.clone();
    data["kdf"]["params"]["item"] = json!("0".repeat(32));
    changes.push(("could not be read", data));
    let mut data = good.clone();
    data["kdf"]["params"]["wrapped"] = json!("Zm9v");
    changes.push(("could not be read", data));
    let mut data = good.clone();
    data["kdf"]["params"]["vault"] = json!("safe");
    changes.push(("malformed", data));
    let mut data = good.clone();
    data["kdf"]["params"] = json!("keychain");
    changes.push(("malformed", data));
    // A private key put back in the clear next to the sealed one.
    let mut data = good.clone();
    data["keys"][0]["private_key"] = json!("AAAA");
    changes.push(("damaged", data));
    for (said, data) in changes {
        home.put(&data);
        let got = home.call(json!({"fn": "load"}), env.clone());
        assert!(refusal(&got).contains(said), "{said}: {got}");
    }
    home.put(&good);
    assert_eq!(home.call(json!({"fn": "load"}), env)["keys"], keys);
}

#[test]
fn the_lock_of_one_identity_does_not_open_another() {
    let home = Home::new("swap");
    let env = home.env("secret-service", json!({}));
    let one = new_keys();
    home.call(json!({"fn": "save", "keys": one}), env.clone());
    let first = home.data();
    std::fs::remove_file(home.file()).unwrap();
    let two = new_keys();
    home.call(json!({"fn": "save", "keys": two}), env.clone());
    let mut second = home.data();
    second["kdf"] = first["kdf"].clone();
    home.put(&second);
    let got = home.call(json!({"fn": "load"}), env);
    assert!(refusal(&got).contains("does not open it"), "{got}");
}

#[test]
fn saving_again_takes_the_old_lock_out_of_the_vault() {
    let home = Home::new("again");
    let env = home.env("secret-service", json!({}));
    let keys = new_keys();
    home.call(json!({"fn": "save", "keys": keys}), env.clone());
    let before = home.kept();
    home.call(json!({"fn": "save", "keys": keys}), env.clone());
    let after = home.kept();
    assert_eq!(after.len(), 1);
    assert_ne!(before, after);
    assert_eq!(home.call(json!({"fn": "load"}), env)["keys"], keys);
}

/// A file planted where a new identity is saved, naming the lock of another
/// identity, does not make the save take that lock out of the vault.
#[test]
fn a_planted_file_does_not_make_a_save_forget_another_lock() {
    let home = Home::new("planted");
    let env = home.env("secret-service", json!({}));
    let one = new_keys();
    home.call(json!({"fn": "save", "keys": one}), env.clone());
    let first = home.file();
    let two = new_keys();
    let dir = first.parent().unwrap();
    let name = two["did"].as_str().unwrap().replace(':', "-");
    std::fs::copy(&first, dir.join(format!("{name}.json"))).unwrap();
    home.call(json!({"fn": "save", "keys": two}), env.clone());
    assert_eq!(home.kept().len(), 2);
    let did = one["did"].as_str().unwrap();
    let with = home.env("secret-service", json!({"VOUCH_DID": did}));
    assert_eq!(home.call(json!({"fn": "load"}), with)["keys"], one);
}

#[test]
fn files_saved_before_still_open() {
    let home = Home::new("old");
    let keys = new_keys();
    // A plain file and a passphrase file, as earlier releases wrote them,
    // open with the vault in place.
    let env = home.env("secret-service", json!({}));
    home.call(
        json!({"fn": "save", "keys": keys, "plain": true}),
        env.clone(),
    );
    assert_eq!(home.call(json!({"fn": "load"}), env.clone())["keys"], keys);
    home.call(
        json!({"fn": "save", "keys": keys, "passphrase": "old pass"}),
        env.clone(),
    );
    let got = home.call(json!({"fn": "load"}), env.clone());
    assert!(refusal(&got).contains("VOUCH_KEY_PASSPHRASE"), "{got}");
    let with = home.env(
        "secret-service",
        json!({"VOUCH_KEY_PASSPHRASE": "old pass"}),
    );
    assert_eq!(home.call(json!({"fn": "load"}), with)["keys"], keys);
    // The saved-identity vector files, written by the Python reference.
    let vector: Value = serde_json::from_str(
        &std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../test-vectors/saved-identity/vector.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(vector["scenarios"].as_array().unwrap().len() > 5);
}

#[test]
fn a_host_that_writes_its_own_files_asks_for_the_lock() {
    let home = Home::new("host");
    let env = home.env("secret-service", json!({}));
    let did = "did:web:agent.example";
    let put = home.call(json!({"fn": "vaultPut", "did": did}), env.clone());
    let lock = &put["lock"];
    assert_eq!(lock["vault"], "secret-service", "{put}");
    let key = lock["keyB64"].as_str().unwrap();
    assert_eq!(base64_decode(key).len(), 32);
    let got = home.call(
        json!({"fn": "vaultGet", "did": did, "params": lock["params"]}),
        env.clone(),
    );
    assert_eq!(got["keyB64"], key);
    let forgot = home.call(
        json!({"fn": "vaultForget", "params": lock["params"]}),
        env.clone(),
    );
    assert_eq!(forgot["forgotten"], true);
    let got = home.call(
        json!({"fn": "vaultGet", "did": did, "params": lock["params"]}),
        env.clone(),
    );
    assert!(refusal(&got).contains("could not be read"), "{got}");
    let none = home.call(
        json!({"fn": "vaultPut", "did": did}),
        home.env("none", json!({})),
    );
    assert!(none["lock"].is_null() && none["why"].is_string(), "{none}");
    let bad = home.call(
        json!({"fn": "vaultGet", "did": did, "params": {"vault": "keychain", "item": "../x"}}),
        env,
    );
    assert!(refusal(&bad).contains("malformed"), "{bad}");
}

#[test]
fn vouch_key_keyring_is_gone() {
    let home = Home::new("keyring");
    let got = home.call(
        json!({"fn": "load"}),
        home.env("none", json!({"VOUCH_KEY": "keyring:did:web:a.example"})),
    );
    assert!(refusal(&got).contains("was removed:"), "{got}");
}

fn base64_decode(text: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .unwrap()
}

fn base64_encode(raw: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(raw)
}
