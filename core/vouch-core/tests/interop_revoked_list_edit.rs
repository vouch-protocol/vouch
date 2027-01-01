//! A server's revoked list, changed by the core's writer, against the shared
//! vector (test-vectors/revoked-list-edit): the same bytes Python's
//! `vouch revoke` writes, and the same refusals. Then the Rust SDK's
//! `Guard::revoke`, `unrevoke` and `revoked`.
#![cfg(all(unix, feature = "revoked-file"))]

use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{json, Value};

use vouch_core::revoked_file::rules_json;

/// A new empty folder for one case.
fn folder(name: &str) -> PathBuf {
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    let n = COUNT.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "vouch-revoked-edit-{}-{n}-{}",
        std::process::id(),
        name.replace(|c: char| !c.is_ascii_alphanumeric(), "-")
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap()
}

fn write(path: &Path, text: &str, mode: u32) {
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// The case's folder, as test-vectors/revoked-list-edit/README.md says.
fn set_up(case: &Value) -> (PathBuf, PathBuf) {
    let dir = folder(case["name"].as_str().unwrap());
    let policy = dir.join("vouch-policy.json");
    write(&policy, case["policy"].as_str().unwrap(), 0o600);
    let list = dir.join("vouch-revoked.json");
    match case["listLink"].as_str() {
        Some("nowhere") => symlink(dir.join("gone.json"), &list).unwrap(),
        Some("file") => {
            write(
                &dir.join("real-list.json"),
                case["list"].as_str().unwrap(),
                0o600,
            );
            symlink("real-list.json", &list).unwrap();
        }
        _ => {
            if let Some(text) = case["list"].as_str() {
                let mode = case["listMode"].as_str().unwrap_or("0600");
                write(&list, text, u32::from_str_radix(mode, 8).unwrap());
            }
        }
    }
    for named in [&case["grantFile"], &case["textFile"]] {
        if let Some(named) = named.as_str() {
            write(&dir.join(named), &case["grant"].to_string(), 0o600);
        }
    }
    if let Some(mode) = case["folderMode"].as_str() {
        let mode = u32::from_str_radix(mode, 8).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).unwrap();
    }
    (policy, list)
}

/// The request's `what`, or `grantFile`, for a case.
fn asked(case: &Value, dir: &Path) -> Value {
    let mut request = json!({});
    if let Some(named) = case["grantFile"].as_str() {
        request["grantFile"] = json!(dir.join(named).display().to_string());
    } else if let Some(named) = case["textFile"].as_str() {
        request["what"] = json!(dir.join(named).display().to_string());
    } else {
        request["what"] = case["what"].clone();
    }
    request
}

/// What each kind of refusal says, as the vector's README lists them.
fn words(kind: &str) -> &'static str {
    match kind {
        "gone" => "is not there",
        "link" => "leads nowhere",
        "others" => "can be changed by other users",
        "folder" => "other users can change files in this folder",
        "unconfirmed" => "could not be confirmed as its issuer signed it",
        "text" => "as a path",
        _ => panic!("no such kind {kind}"),
    }
}

fn vector() -> Value {
    let path = format!(
        "{}/../../test-vectors/revoked-list-edit/vector.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn the_core_writes_what_python_writes() {
    let v = vector();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 15);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let (policy, list) = set_up(case);
        let undo = case["undo"].as_bool().unwrap();
        let mut request = asked(case, policy.parent().unwrap());
        request["fn"] = json!(if undo { "unrevoke" } else { "revoke" });
        request["policy"] = json!(policy.display().to_string());
        request["new"] = case["new"].clone();
        request["now"] = v["now"].clone();
        let answer = rules_json(&request).unwrap();
        let dir = policy.parent().unwrap();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        let expect = &case["expect"];
        match expect["error"].as_str() {
            Some(kind) => {
                let error = answer["error"].as_str().unwrap_or_default();
                assert!(error.contains(words(kind)), "{name}: {answer}");
            }
            None => {
                assert!(answer.get("error").is_none(), "{name}: {answer}");
                assert_eq!(answer["changed"], expect["changed"], "{name}");
                assert_eq!(answer["entry"], case["entry"], "{name}");
            }
        }
        let after = fs::read_to_string(&list).ok();
        assert_eq!(json!(after), expect["list"], "{name}");
        assert_eq!(
            json!(fs::read_to_string(&policy).unwrap()),
            expect["policy"],
            "{name}"
        );
        fs::remove_dir_all(policy.parent().unwrap()).unwrap();
    }
}

#[test]
fn what_is_no_agent_or_grant_changes_nothing() {
    let v = vector();
    let case = &v["cases"][0];
    for (what, words) in [
        (json!(""), "not a DID or a domain name"),
        (json!("did:key:zNotAKey"), "is not a whole did:key"),
        (json!("did:FOO:x"), "cannot go on the revoked list"),
        (json!("example.com"), "example.com is not a DID"),
        (json!(42), "give an agent's DID"),
        (json!({"issuer": "did:key:a"}), "that grant holds no grant"),
    ] {
        let (policy, list) = set_up(case);
        let before = fs::read_to_string(&list).unwrap();
        let answer = rules_json(&json!({
            "fn": "revoke", "policy": policy.display().to_string(), "what": what,
        }))
        .unwrap();
        let error = answer["error"].as_str().unwrap_or_default();
        assert!(error.contains(words), "{what}: {answer}");
        assert_eq!(fs::read_to_string(&list).unwrap(), before);
        fs::remove_dir_all(policy.parent().unwrap()).unwrap();
    }
    // A file that holds no grant.
    let (policy, _) = set_up(case);
    let notes = policy.with_file_name("notes.json");
    fs::write(&notes, "{\"hello\": 1}").unwrap();
    let answer = rules_json(&json!({
        "fn": "revoke", "policy": policy.display().to_string(),
        "grantFile": notes.display().to_string(),
    }))
    .unwrap();
    assert!(
        answer["error"]
            .as_str()
            .unwrap()
            .ends_with("notes.json holds no grant"),
        "{answer}"
    );
    // Text is never read as a file, even when a file of that name is there.
    let answer = rules_json(&json!({
        "fn": "revoke", "policy": policy.display().to_string(), "what": notes.display().to_string(),
    }))
    .unwrap();
    assert!(
        answer["error"].as_str().unwrap().contains("as a path"),
        "{answer}"
    );
    let answer = rules_json(&json!({"fn": "revoke", "what": "did:web:example.com"})).unwrap();
    assert_eq!(
        answer["error"],
        json!(vouch_core::revoking::IN_MEMORY),
        "a policy in memory"
    );
}

#[test]
fn two_writers_at_once_lose_no_entry() {
    let v = vector();
    let case = &v["cases"][1]; // an empty list the policy names
    let (policy, list) = set_up(case);
    let dids: Vec<String> = (0..12)
        .map(|n| format!("did:web:agent{n}.example"))
        .collect();
    std::thread::scope(|scope| {
        for did in &dids {
            let policy = policy.display().to_string();
            scope.spawn(move || {
                // A writer told the folder is busy changed nothing, and does
                // what the refusal says: tries again. Up to 60 s, so a machine
                // busy with other work is not taken for a stuck holder.
                let until = std::time::Instant::now() + std::time::Duration::from_secs(60);
                loop {
                    let answer =
                        rules_json(&json!({"fn": "revoke", "policy": policy, "what": did}))
                            .unwrap();
                    let busy = answer["error"]
                        .as_str()
                        .is_some_and(|e| e.starts_with("another program keeps the folder"));
                    if busy && std::time::Instant::now() < until {
                        continue;
                    }
                    assert_eq!(answer["changed"], json!(true), "{answer}");
                    break;
                }
            });
        }
    });
    let text = fs::read_to_string(&list).unwrap();
    for did in &dids {
        assert!(text.contains(did.as_str()), "{did} is lost");
    }
    fs::remove_dir_all(policy.parent().unwrap()).unwrap();
}

#[test]
fn a_list_this_user_may_not_change() {
    if unsafe { geteuid() } == 0 {
        return; // root may write anywhere
    }
    let v = vector();
    let case = &v["cases"][3]; // the agent is on the list
    let (policy, list) = set_up(case);
    let dir = policy.parent().unwrap().to_path_buf();
    let before = fs::read_to_string(&list).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
    let answer = rules_json(&json!({
        "fn": "unrevoke", "policy": policy.display().to_string(), "what": case["what"],
    }))
    .unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        answer["error"],
        json!(format!(
            "cannot change {}: Permission denied",
            dir.display()
        ))
    );
    assert_eq!(fs::read_to_string(&list).unwrap(), before);
    fs::remove_dir_all(&dir).unwrap();
}

/// This program's host, boot id, namespace and start time, as a lock file
/// holds them.
fn place() -> [String; 4] {
    let asked = rules_json(&json!({"fn": "lockText", "flock": true})).unwrap();
    let text = asked["text"].as_str().unwrap();
    let parts: Vec<&str> = text.split_once('@').unwrap().1.split('/').collect();
    assert_eq!(parts[4], "flock");
    [0, 1, 2, 3].map(|n| parts[n].to_string())
}

#[test]
fn a_lock_its_program_left_behind_is_taken_away() {
    let v = vector();
    let case = &v["cases"][1];
    let (policy, list) = set_up(case);
    let dir = policy.parent().unwrap().to_path_buf();
    let lock = dir.join(".vouch-revoked.lock");
    // A program on this computer, in this namespace, that has ended (no
    // process has this id), and more than two seconds ago.
    let [host, boot, space, _] = place();
    fs::write(
        &lock,
        format!("2147483646@{host}/{boot}/{space}/1/none/0\n"),
    )
    .unwrap();
    let then = std::time::SystemTime::now() - std::time::Duration::from_secs(5);
    fs::File::options()
        .write(true)
        .open(&lock)
        .unwrap()
        .set_modified(then)
        .unwrap();
    let answer = rules_json(&json!({
        "fn": "revoke", "policy": policy.display().to_string(), "what": "did:web:left.example",
    }))
    .unwrap();
    assert_eq!(answer["changed"], json!(true), "{answer}");
    assert!(fs::read_to_string(&list)
        .unwrap()
        .contains("did:web:left.example"));
    // The lock is let go, and nothing else is left in the folder.
    let mut left: Vec<String> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    left.sort();
    assert_eq!(left, ["vouch-policy.json", "vouch-revoked.json"]);
    fs::remove_dir_all(&dir).unwrap();
}

/// A lock is waited for as long as its program may still run, however old it is.
#[cfg(target_os = "linux")]
#[test]
fn a_lock_whose_program_may_still_run_is_never_taken_away() {
    let v = vector();
    let (policy, list) = set_up(&v["cases"][1]);
    let dir = policy.parent().unwrap().to_path_buf();
    let lock = dir.join(".vouch-revoked.lock");
    let before = fs::read_to_string(&list).unwrap();
    let [host, boot, space, started] = place();
    let me = std::process::id();
    let made = |text: &str, seconds: u64| {
        fs::write(&lock, text).unwrap();
        let then = std::time::SystemTime::now() - std::time::Duration::from_secs(seconds);
        let file = fs::File::options().write(true).open(&lock).unwrap();
        file.set_modified(then).unwrap();
    };
    let asked = |flock: bool| {
        let path = lock.display().to_string();
        rules_json(&json!({"fn": "lockClear", "path": path, "flock": flock})).unwrap()
    };
    let delete = "delete that file";
    let one = "by itself a minute after";
    let elsewhere = format!("{host}/{boot}/1/1");
    // This program; the same with no start time; another computer; another
    // container, with no flock or with one nobody here can ask about; and one
    // Node made there, less than a minute ago.
    for (text, seconds, hinted) in [
        (
            format!("{me}@{host}/{boot}/{space}/{started}/none/0\n"),
            3600,
            "",
        ),
        (
            format!("{me}@{host}/{boot}/{space}//none/0\n"),
            3600,
            delete,
        ),
        (
            format!("7@another-computer/another-boot/{space}/1/none/0\n"),
            3600,
            delete,
        ),
        (format!("7@{elsewhere}/none/0\n"), 3600, delete),
        (format!("7@{elsewhere}/node/0\n"), 20, one),
        ("7@another-computer\n".into(), 20, one),
        (String::new(), 30, "by itself a minute after"),
    ] {
        for flock in [false, true] {
            made(&text, seconds);
            let answer = asked(flock);
            assert_eq!(answer["cleared"], json!(false), "{text}");
            let hint = answer["hint"].as_str().unwrap();
            assert!(hint.contains(hinted), "{text}: {hint}");
            let named = hint.contains(&lock.display().to_string());
            assert_eq!(named, !hinted.is_empty(), "{hint}");
            assert_eq!(fs::read_to_string(&lock).unwrap(), text);
        }
    }
    // One whose program held the flock: only who holds it now can tell.
    made(&format!("7@{elsewhere}/flock/0\n"), 3);
    assert_eq!(asked(false)["cleared"], json!(false));
    assert_eq!(asked(true), json!({"cleared": true, "hint": ""}));
    // The same in a container with a name and a boot id of its own, on a disk
    // of this computer: one kernel keeps every flock on it.
    use std::os::unix::fs::MetadataExt;
    if (fs::metadata(&dir).unwrap().dev() >> 8) & 0xfff != 0 {
        made(
            &format!("7@another-name/another-boot/{space}/1/flock/0\n"),
            3,
        );
        assert_eq!(asked(false)["cleared"], json!(false));
        assert_eq!(asked(true), json!({"cleared": true, "hint": ""}));
    }
    // One Node made, more than a minute ago.
    made(&format!("7@{elsewhere}/node/0\n"), 61);
    assert_eq!(asked(true), json!({"cleared": true, "hint": ""}));
    made(&format!("7@{elsewhere}/none/0\n"), 3600);
    let answer = rules_json(&json!({
        "fn": "revoke", "policy": policy.display().to_string(), "what": "did:web:held.example",
    }))
    .unwrap();
    let said = answer["error"].as_str().unwrap();
    assert!(said.contains("locked. Nothing was changed"), "{said}");
    assert!(said.contains("delete that file"), "{said}");
    assert_eq!(fs::read_to_string(&list).unwrap(), before);
    // The number of this program, given to it after another one ended.
    made(&format!("{me}@{host}/{boot}/{space}/1/none/0\n"), 5);
    assert_eq!(asked(false), json!({"cleared": true, "hint": ""}));
    assert!(!lock.exists());
    // Only a lock file is ever taken away.
    let asked = json!({"fn": "lockClear", "path": list.display().to_string(), "flock": true});
    assert!(rules_json(&asked).is_err());
    fs::remove_dir_all(&dir).unwrap();
}

extern "C" {
    fn geteuid() -> u32;
}

#[cfg(feature = "sdk")]
mod sdk {
    use super::*;
    use vouch_core::sdk::{AgentIdentity, Call, Guard, Policy, Rules};

    /// The agent's two public keys, as the policy file pins them. A did:key
    /// names only the Ed25519 key, so the ML-DSA key is pinned beside it.
    fn pins(agent: &AgentIdentity) -> Value {
        let ml = agent.mldsa_public_key().unwrap();
        json!({agent.did(): {
            "ed25519": vouch_core::multikey::encode_ed25519_public(&agent.public_key()).unwrap(),
            "mldsa": vouch_core::multikey::encode_mldsa_public(&ml).unwrap(),
        }})
    }

    fn server(agent: &AgentIdentity) -> (Guard, PathBuf) {
        let dir = folder("sdk");
        let policy = dir.join("vouch-policy.json");
        let text = json!({
            "version": 1, "target": "crm", "trust": {"issuers": [agent.did()], "keys": pins(agent)},
            "rules": [{"did": agent.did(), "allow": [{"action": "read", "resource": "customers/**"}]}],
        });
        write(&policy, &format!("{text:#}\n"), 0o600);
        (
            Guard::new(Policy::load_file(&policy).unwrap()).unwrap(),
            policy,
        )
    }

    #[test]
    fn a_guard_stops_an_agent_from_its_next_call_and_lets_it_in_again() {
        let agent = AgentIdentity::create().unwrap();
        let (gate, policy) = server(&agent);
        let call = Call::new("read", "customers/7");
        let signed = || agent.sign("read", "crm", "customers/7").unwrap();
        assert!(gate.check(&signed(), &call).allowed);
        let done = gate.revoke(agent.did()).unwrap();
        assert!(done.changed);
        assert_eq!(done.stopped, agent.did());
        assert_eq!(
            done.undo.as_deref(),
            Some(&*format!("guard.unrevoke(\"{}\")", agent.did()))
        );
        assert!(done
            .message
            .starts_with(&format!("Revoked: {}", agent.did())));
        let refused = gate.check(&signed(), &call);
        assert_eq!(refused.reason.as_deref(), Some("credential revoked"));
        // A guard made afterwards, as in a second process, refuses too.
        let other = Guard::new(Policy::load_file(&policy).unwrap()).unwrap();
        assert!(!other.check(&signed(), &call).allowed);
        assert_eq!(gate.revoked().unwrap().len(), 1);
        assert!(gate.unrevoke(agent.did()).unwrap().changed);
        assert!(gate.check(&signed(), &call).allowed);
        assert!(!gate.unrevoke(agent.did()).unwrap().changed);
        // A script with no guard.
        let done = vouch_core::sdk::revoke(agent.did(), &policy).unwrap();
        assert!(done
            .undo
            .unwrap()
            .starts_with(&format!("unrevoke(\"{}\", ", agent.did())));
        assert_eq!(vouch_core::sdk::revoked(&policy).unwrap().len(), 1);
        assert!(
            vouch_core::sdk::unrevoke(agent.did(), &policy)
                .unwrap()
                .changed
        );
        // A file named like the agent's DID does not stand in for the agent:
        // text is a DID, and a file is given as a path.
        let planted = policy.parent().unwrap().join("planted.json");
        fs::write(&planted, "{\"hello\": 1}").unwrap();
        let done = gate.revoke(agent.did()).unwrap();
        assert_eq!(done.entry["did"], json!(agent.did()));
        let refused = gate.revoke(planted.as_path()).unwrap_err();
        assert!(refused.to_string().contains("holds no grant"), "{refused}");
        fs::remove_dir_all(policy.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_policy_written_in_code_has_no_list() {
        let agent = AgentIdentity::create().unwrap();
        let rules = Rules::new("crm")
            .trusted_root(agent.did())
            .allow("read", "customers/**");
        let gate = Guard::new(rules.unwrap()).unwrap();
        let refused = gate.revoke(agent.did()).unwrap_err();
        assert_eq!(refused.to_string(), vouch_core::revoking::IN_MEMORY);
        assert!(gate.unrevoke(agent.did()).is_err() && gate.revoked().is_err());
    }
}
