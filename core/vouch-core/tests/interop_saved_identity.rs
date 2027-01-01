//! `AgentIdentity.load()`: the saved identity is found, opened and refused the
//! way the Python reference does it (test-vectors/saved-identity).

#![cfg(all(unix, feature = "identity-store"))]

use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use vouch_core::identity_store::rules_json_text;

fn vector() -> Value {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/saved-identity/vector.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

struct Home(PathBuf);

impl Home {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("vouch-id-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Home(std::fs::canonicalize(path).unwrap())
    }

    fn lay_out(&self, files: &[Value]) {
        for f in files {
            let path = self.0.join(f["path"].as_str().unwrap());
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            if let Some(to) = f["link"].as_str() {
                symlink(to, &path).unwrap();
            } else {
                std::fs::write(&path, f["text"].as_str().unwrap()).unwrap();
                let mode = f["mode"].as_u64().unwrap() as u32;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            }
        }
    }

    fn call(&self, mut request: Value, env: &Value) -> Value {
        let mut vars = env.as_object().cloned().unwrap_or_default();
        vars.insert("HOME".into(), self.0.to_str().unwrap().into());
        request["env"] = Value::Object(vars);
        rules_json_text(request.to_string()).unwrap()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn every_saved_identity_scenario_answers_as_python_does() {
    let vector = vector();
    let mut wrong = Vec::new();
    for (i, s) in vector["scenarios"].as_array().unwrap().iter().enumerate() {
        let home = Home::new(&i.to_string());
        home.lay_out(s["files"].as_array().unwrap());
        let got = home.call(json!({"fn": "load", "did": s["did"]}), &s["env"]);
        let shown = home.0.to_str().unwrap();
        let expect = &s["expect"];
        let ok = match expect["refusal"].as_str() {
            Some(said) => got["refusal"]
                .as_str()
                .is_some_and(|g| g.replace(shown, "{HOME}") == said),
            None => {
                got["keys"]["did"] == expect["did"]
                    && got["keys"].get("mldsaSecretKey").is_some()
                        == expect["mldsa"].as_bool().unwrap()
            }
        };
        if !ok {
            wrong.push(format!(
                "{}: expected {expect}, got {}",
                s["name"], got["refusal"]
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn what_is_saved_is_opened_again_and_keeps_its_keys() {
    let made = vouch_core::identity::rules_json(&json!({
        "fn": "create", "postQuantumSuites": ["mldsa44-jcs-2024", "slhdsa128-jcs-2024"],
    }))
    .unwrap();
    let keys = &made["keys"];
    for passphrase in [None, Some("pass phrase é")] {
        let home = Home::new(&format!("save-{}", passphrase.is_some()));
        let saved = home.call(
            json!({"fn": "save", "keys": keys, "passphrase": passphrase, "plain": passphrase.is_none()}),
            &json!({}),
        );
        assert!(saved["location"].is_string(), "{saved}");
        let dir = home.0.join(".vouch/keys");
        let files: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().collect();
        assert_eq!(files.len(), 1, "no temporary file stays");
        assert_eq!(
            files[0].metadata().unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let env = match passphrase {
            Some(p) => json!({"VOUCH_KEY_PASSPHRASE": p}),
            None => json!({}),
        };
        let got = home.call(json!({"fn": "load"}), &env);
        assert_eq!(&got["keys"], keys, "{got}");
    }
}

#[test]
fn every_key_in_a_key_files_text_comes_along() {
    let rules = |request| vouch_core::identity::rules_json(&request).unwrap();
    let made = rules(json!({
        "fn": "create", "postQuantumSuites": ["mldsa44-jcs-2024", "slhdsa128-jcs-2024"],
    }));
    let text = rules(json!({"fn": "writeKeyFile", "keys": made["keys"]}));
    let home = Home::new("inline");
    let got = home.call(json!({"fn": "load"}), &json!({"VOUCH_KEY": text["text"]}));
    assert_eq!(got["keys"], made["keys"], "{got}");
}

#[test]
fn a_save_never_goes_through_a_link() {
    let home = Home::new("link");
    let keys = vouch_core::identity::rules_json(&json!({"fn": "create"})).unwrap()["keys"].clone();
    let first = home.call(
        json!({"fn": "save", "keys": keys, "plain": true}),
        &json!({}),
    );
    assert!(first["location"].is_string());
    let dir = home.0.join(".vouch/keys");
    let file = std::fs::read_dir(&dir)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let target = home.0.join("victim");
    std::fs::write(&target, "keep me").unwrap();
    std::fs::remove_file(&file).unwrap();
    symlink(&target, &file).unwrap();
    let again = home.call(
        json!({"fn": "save", "keys": keys, "plain": true}),
        &json!({}),
    );
    assert!(
        again["refusal"].as_str().unwrap().contains("is a link"),
        "{again}"
    );
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep me");
}

#[test]
fn a_grant_is_read_from_the_file_vouch_grant_names() {
    let home = Home::new("grant");
    let did = "did:web:agent.example";
    let ask = |env: Value| home.call(json!({"fn": "grant", "did": did}), &env);
    assert_eq!(ask(json!({})), json!({"parentCredential": null}));
    for (value, said) in [
        ("", "set but empty"),
        ("{}", "takes the path of the grant file"),
        ("~/gone", "no such file or directory"),
    ] {
        let got = ask(json!({ "VOUCH_GRANT": value }));
        assert!(got["refusal"].as_str().unwrap().contains(said), "{got}");
    }
    let grant = json!({"credentialSubject": {"intent": {"delegatee": "did:web:other.example"}}});
    std::fs::write(home.0.join("g.json"), grant.to_string()).unwrap();
    let got = ask(json!({"VOUCH_GRANT": "~/g.json"}));
    assert!(got["refusal"].as_str().unwrap().contains("is for"), "{got}");
}
