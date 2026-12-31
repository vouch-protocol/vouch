//! Audit by default: the core's rules for where a guard records and what one
//! entry holds, against the shared vector (test-vectors/guard-audit), then the
//! Rust SDK's guard writing its trail.
#![cfg(all(unix, feature = "trail-file"))]

use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{json, Value};

use vouch_core::guard_audit::rules_json;

fn vector() -> Value {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/guard-audit/vector.json");
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

/// A new empty folder.
fn folder(name: &str) -> PathBuf {
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    let n = COUNT.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "vouch-guard-audit-{}-{n}-{name}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap()
}

fn mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn running_as_root() -> bool {
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: geteuid takes nothing and cannot fail.
    unsafe { geteuid() == 0 }
}

#[test]
fn every_entry_of_the_shared_vector() {
    for case in vector()["entries"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let mut request = json!({"fn": "entry"});
        for key in ["now", "policyId", "call", "decision"] {
            request[key] = case[key].clone();
        }
        let got = rules_json(&request).unwrap();
        assert_eq!(got["entry"], case["entry"], "{name}");
        // The writer gives the vector's line.
        let dir = folder("vector");
        let path = dir.join("trail.jsonl");
        request["fn"] = json!("record");
        request["path"] = json!(path.display().to_string());
        assert_eq!(rules_json(&request).unwrap()["written"], true, "{name}");
        let line = fs::read_to_string(&path).unwrap();
        assert_eq!(
            line,
            format!("{}\n", case["line"].as_str().unwrap()),
            "{name}"
        );
    }
}

#[test]
fn every_place_of_the_shared_vector() {
    for case in vector()["places"].as_array().unwrap() {
        let mut request = json!({"fn": "place"});
        for key in ["policy", "policyFile", "folder", "given"] {
            request[key] = case[key].clone();
        }
        let got = rules_json(&request).unwrap();
        for key in ["path", "required", "named", "policyId"] {
            assert_eq!(got[key], case[key], "{} {key}", case["name"]);
        }
    }
}

fn start(dir: &Path, given: Value) -> Value {
    rules_json(&json!({
        "fn": "start", "policy": r#"{"version": 1}"#, "folder": dir.display().to_string(),
        "given": given,
    }))
    .unwrap()
}

#[test]
fn a_default_place_that_cannot_be_written_is_a_warning_and_a_named_one_an_error() {
    if running_as_root() {
        return;
    }
    let dir = folder("locked");
    mode(&dir, 0o500);
    let default = start(&dir, Value::Null);
    let named = start(&dir, json!("named.jsonl"));
    mode(&dir, 0o700);
    assert_eq!(default["ok"], false);
    assert_eq!(default["error"], Value::Null);
    assert_eq!(default["say"]["level"], "warning");
    let text = default["say"]["text"].as_str().unwrap();
    assert!(text.contains("cannot record decisions in") && text.contains("\"audit\": false"));
    assert!(named["error"]
        .as_str()
        .unwrap()
        .contains("cannot record decisions in"));
}

#[test]
fn a_folder_others_can_write_to_is_refused_unless_it_is_sticky() {
    let dir = folder("open");
    mode(&dir, 0o777);
    let default = start(&dir, Value::Null);
    let named = start(&dir, json!("named.jsonl"));
    assert_eq!(default["ok"], false);
    let text = default["say"]["text"].as_str().unwrap();
    assert!(
        text.contains("other users can write to its folder"),
        "{text}"
    );
    assert!(named["error"]
        .as_str()
        .unwrap()
        .contains("other users can write to its folder"));
    // Nothing is made in a refused folder.
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    // Only a file's owner may remove or rename it in a sticky folder.
    let sticky = folder("sticky");
    mode(&sticky, 0o1777);
    assert_eq!(start(&sticky, json!("trail.jsonl"))["ok"], true);
    mode(&dir, 0o700);
    mode(&sticky, 0o700);
}

#[test]
fn concurrent_guards_writing_two_trails_lose_nothing() {
    let (a, b) = (
        folder("two-a").join("t.jsonl"),
        folder("two-b").join("t.jsonl"),
    );
    let handles: Vec<_> = (0..4)
        .map(|n| {
            let path = if n % 2 == 0 { a.clone() } else { b.clone() };
            std::thread::spawn(move || {
                for i in 0..25 {
                    let request = json!({
                        "fn": "record", "path": path.display().to_string(),
                        "now": "2026-12-27T00:00:00Z", "policyId": "sha256:00",
                        "call": {"action": format!("a{n}-{i}")},
                        "decision": {"allowed": true},
                    });
                    assert_eq!(rules_json(&request).unwrap()["written"], true);
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    for path in [a, b] {
        let opened = vouch_core::trail_file::rules_json(
            &json!({"fn": "open", "path": path.display().to_string()}),
        )
        .unwrap();
        assert_eq!(opened["state"]["count"], 50);
    }
}

#[test]
fn a_planted_link_is_refused_and_never_followed() {
    let dir = folder("link");
    let elsewhere = dir.join("elsewhere");
    fs::write(&elsewhere, "").unwrap();
    symlink(&elsewhere, dir.join("vouch-audit.jsonl")).unwrap();
    let got = start(&dir, Value::Null);
    assert_eq!(got["ok"], false);
    assert!(got["say"]["text"]
        .as_str()
        .unwrap()
        .contains("symbolic link"));
    let named = start(&dir, json!("vouch-audit.jsonl"));
    assert!(named["error"].as_str().unwrap().contains("symbolic link"));
    let record = rules_json(&json!({
        "fn": "record", "path": dir.join("vouch-audit.jsonl").display().to_string(),
        "now": "2026-12-27T00:00:00Z", "policyId": "sha256:00",
        "call": {"action": "a"}, "decision": {"allowed": true},
    }))
    .unwrap();
    assert_eq!(record["written"], false);
    assert_eq!(fs::read_to_string(&elsewhere).unwrap(), "");
}

#[test]
fn a_file_others_can_write_or_one_that_is_no_trail_is_refused() {
    let dir = folder("planted");
    let shared = dir.join("shared.jsonl");
    fs::write(&shared, "").unwrap();
    mode(&shared, 0o666);
    assert!(start(&dir, json!("shared.jsonl"))["error"]
        .as_str()
        .unwrap()
        .contains("other users"));
    let broken = dir.join("broken.jsonl");
    fs::write(&broken, "{\"not\": \"a trail\"}\n").unwrap();
    mode(&broken, 0o600);
    assert!(start(&dir, json!("broken.jsonl"))["error"].is_string());
    assert_eq!(
        fs::read_to_string(&broken).unwrap(),
        "{\"not\": \"a trail\"}\n"
    );
}

#[test]
fn off_starts_nothing() {
    let dir = folder("off");
    let got = start(&dir, json!(false));
    assert_eq!(got["path"], Value::Null);
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
}

#[cfg(feature = "sdk")]
mod sdk {
    use super::*;
    use vouch_core::sdk::{AgentIdentity, Audit, Call, Guard, GuardOptions, Policy, Rules};

    /// The agent's two public keys, as the policy file pins them. A did:key
    /// names only the Ed25519 key, so the ML-DSA key is pinned beside it.
    fn pins(agent: &AgentIdentity) -> Value {
        let ml = agent.mldsa_public_key().unwrap();
        json!({agent.did(): {
            "ed25519": vouch_core::multikey::encode_ed25519_public(&agent.public_key()).unwrap(),
            "mldsa": vouch_core::multikey::encode_mldsa_public(&ml).unwrap(),
        }})
    }

    fn lines(path: &Path) -> Vec<Value> {
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn server(dir: &Path, agent: &AgentIdentity, audit: Option<Value>) -> PathBuf {
        let policy = dir.join("vouch-policy.json");
        let mut text = json!({
            "version": 1, "target": "crm", "trust": {"issuers": [agent.did()], "keys": pins(agent)},
            "checks": {"revocation": false},
            "rules": [{"did": agent.did(), "allow": [{"action": "read", "resource": "customers/**"}]}],
        });
        if let Some(audit) = audit {
            text["audit"] = audit;
        }
        fs::write(&policy, text.to_string()).unwrap();
        mode(&policy, 0o600);
        policy
    }

    #[test]
    fn each_decision_is_one_entry_next_to_the_policy() {
        let dir = folder("sdk");
        let agent = AgentIdentity::create().unwrap();
        let policy = server(&dir, &agent, None);
        let gate = Guard::new(Policy::load_file(&policy).unwrap()).unwrap();
        let trail = dir.join("vouch-audit.jsonl");
        assert_eq!(gate.audit_path(), Some(trail.as_path()));
        let call = Call::new("read", "customers/7");
        let signed = agent.sign("read", "crm", "customers/7").unwrap();
        assert!(gate.check(&signed, &call).allowed);
        assert!(!gate.check(&signed, &call).allowed);
        let entries = lines(&trail);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["decision"], "allowed");
        assert_eq!(entries[0]["actor"], agent.did());
        assert_eq!(entries[1]["metadata"]["reason"], "credential already used");
        assert!(!fs::read_to_string(&trail).unwrap().contains("proofValue"));
    }

    #[test]
    fn a_tool_call_entry_never_holds_its_arguments() {
        let dir = folder("tool");
        let agent = AgentIdentity::create().unwrap();
        let rules = Rules::new("crm").trusted_root(agent.did());
        let file = dir.join("trail.jsonl");
        let gate = Guard::with_options(
            rules.allow("pay", "**").unwrap(),
            GuardOptions::new().audit(Audit::file(&file)),
        )
        .unwrap();
        let params = json!({"name": "pay", "arguments": {"card": "4111-1111-1111-1111"}});
        let _ = gate.check_tool_call(&params.to_string());
        let text = fs::read_to_string(&file).unwrap();
        assert!(!text.contains("4111-1111-1111-1111"), "{text}");
        assert_eq!(lines(&file)[0]["action"], "pay");
    }

    #[test]
    fn off_in_code_or_in_the_policy_records_nothing() {
        let dir = folder("sdk-off");
        let agent = AgentIdentity::create().unwrap();
        let policy = server(&dir, &agent, Some(json!(false)));
        let gate = Guard::new(Policy::load_file(&policy).unwrap()).unwrap();
        assert_eq!(gate.audit_path(), None);
        let in_code = Guard::with_options(
            Policy::load_file(server(&dir, &agent, None)).unwrap(),
            GuardOptions::new().audit(Audit::off()),
        )
        .unwrap();
        assert_eq!(in_code.audit_path(), None);
        let signed = agent.sign("read", "crm", "customers/7").unwrap();
        let _ = in_code.check(&signed, &Call::new("read", "customers/7"));
        assert!(!dir.join("vouch-audit.jsonl").exists());
    }

    #[test]
    fn required_refuses_a_call_whose_entry_is_not_written() {
        if running_as_root() {
            return;
        }
        let dir = folder("required");
        let agent = AgentIdentity::create().unwrap();
        let policy = server(&dir, &agent, Some(json!({"required": true})));
        mode(&dir, 0o500);
        let gate = Guard::new(Policy::load_file(&policy).unwrap());
        let signed = agent.sign("read", "crm", "customers/7").unwrap();
        let decision = gate
            .as_ref()
            .map(|gate| gate.check(&signed, &Call::new("read", "customers/7")));
        mode(&dir, 0o700);
        let decision = decision.unwrap();
        assert!(!decision.allowed);
        assert_eq!(decision.reason.as_deref(), Some("audit not written"));
        assert!(decision.help.is_some());
    }

    #[test]
    fn a_named_file_that_cannot_be_written_stops_the_start() {
        if running_as_root() {
            return;
        }
        let dir = folder("named");
        let agent = AgentIdentity::create().unwrap();
        let locked = dir.join("locked");
        fs::create_dir(&locked).unwrap();
        mode(&locked, 0o500);
        let policy = server(&dir, &agent, None);
        let refused = Guard::with_options(
            Policy::load_file(&policy).unwrap(),
            GuardOptions::new().audit(Audit::file(locked.join("a.jsonl"))),
        );
        mode(&locked, 0o700);
        assert!(refused
            .unwrap_err()
            .to_string()
            .contains("cannot record decisions in"));
    }

    #[test]
    fn many_writers_at_once_lose_nothing() {
        let dir = folder("many");
        let agent = AgentIdentity::create().unwrap();
        let policy = server(&dir, &agent, None);
        let gates: Vec<Guard> = (0..4)
            .map(|_| Guard::new(Policy::load_file(&policy).unwrap()).unwrap())
            .collect();
        std::thread::scope(|scope| {
            for (n, gate) in gates.iter().enumerate() {
                scope.spawn(move || {
                    for i in 0..25 {
                        let _ = gate.check("", &Call::new("read", format!("customers/{n}/{i}")));
                    }
                });
            }
        });
        let trail = dir.join("vouch-audit.jsonl");
        assert_eq!(lines(&trail).len(), 100);
        let read = vouch_core::sdk::AuditTrail::read(trail.to_str().unwrap(), None).unwrap();
        assert_eq!(read["ok"], true);
    }
}
