//! No test reads or writes the real home folder.
//!
//! Some core paths read the saved identity and the sidecar token from the
//! home folder (`~/.vouch`): `AgentIdentity::load_saved`, `save` with no
//! folder, and the identity store's `load`, `save`, `grant` and
//! `sidecarToken` calls without an `env`. A test that runs one of them on a
//! developer's machine could read or rewrite that person's real identity.
//!
//! The first test reads every test source and fails when a file runs such a
//! path without pointing HOME or VOUCH_DIR at a fresh folder under the temp
//! directory (or giving the call its own `env`). The second checks that the
//! store honours HOME, which is what those files rely on.

use std::fs;
use std::path::{Path, PathBuf};

/// The calls that read or write the home folder when nothing else is given.
const HOME_PATHS: &[&str] = &["load_saved("];

/// The identity store's calls that do the same. Other rules take the same
/// names (the identity rules' `load` reads the keys it is handed), so these
/// count only in a file that calls the store.
const STORE_PATHS: &[&str] = &[
    "\"fn\": \"load\"",
    "\"fn\": \"save\"",
    "\"fn\": \"grant\"",
    "\"fn\": \"sidecarToken\"",
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The test code of a file: all of a file under tests/, the part after the
/// first `#[cfg(test)]` of a source file.
fn test_code(path: &Path, text: &str) -> Option<String> {
    if path.components().any(|c| c.as_os_str() == "tests") {
        return Some(text.to_string());
    }
    text.find("#[cfg(test)]").map(|at| text[at..].to_string())
}

/// `save(<passphrase>, None)`: a save into the default folder.
fn saves_to_the_default_folder(code: &str) -> bool {
    code.match_indices(".save(").any(|(at, _)| {
        let rest = &code[at..];
        let end = rest.find(')').unwrap_or(rest.len());
        rest[..end].trim_end().ends_with("None")
    })
}

/// The file points HOME or VOUCH_DIR at the temp directory, or gives its
/// store calls their own environment.
fn kept_off_the_real_home(code: &str) -> bool {
    let sets = code.contains("set_var(\"HOME\"") || code.contains("set_var(\"VOUCH_DIR\"");
    (sets && code.contains("temp_dir()")) || code.contains("\"env\"")
}

#[test]
fn no_test_reaches_the_real_home_folder() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    rust_files(&root.join("tests"), &mut files);
    let me = Path::new(file!()).file_name().unwrap();
    let mut reaching = Vec::new();
    let mut seen = 0;
    for path in files {
        if path.file_name() == Some(me) {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap();
        let Some(code) = test_code(&path, &text) else {
            continue;
        };
        let store = code.contains("identity_store") && STORE_PATHS.iter().any(|p| code.contains(p));
        let uses = store
            || HOME_PATHS.iter().any(|p| code.contains(p))
            || saves_to_the_default_folder(&code);
        if !uses {
            continue;
        }
        seen += 1;
        if !kept_off_the_real_home(&code) {
            reaching.push(path.strip_prefix(root).unwrap().display().to_string());
        }
    }
    assert!(
        reaching.is_empty(),
        "these tests run a path that reads the home folder without a temp HOME or \
         VOUCH_DIR (or their own env): {reaching:#?}"
    );
    assert!(
        seen > 0,
        "the scan found no test that uses the saved identity"
    );
}

#[cfg(feature = "identity-store")]
#[test]
fn the_store_reads_the_home_it_is_given() {
    let home = std::env::temp_dir().join(format!("vouch-home-guard-{}", std::process::id()));
    let _ = fs::remove_dir_all(&home);
    fs::create_dir_all(&home).unwrap();
    let request = serde_json::json!({
        "fn": "load",
        "env": {"HOME": home.to_str().unwrap()},
    });
    let answer = vouch_core::identity_store::rules_json_text(request.to_string()).unwrap();
    // Nothing is saved under that HOME, so nothing is found there; the
    // refusal names that folder, never the real home.
    let said = answer.to_string();
    assert!(answer.get("refusal").is_some(), "{said}");
    if let Some(real) = std::env::var_os("HOME") {
        let real = real.to_string_lossy().trim_end_matches('/').to_string();
        if !real.is_empty() && !home.starts_with(&real) {
            assert!(!said.contains(&format!("{real}/.vouch")), "{said}");
        }
    }
    let _ = fs::remove_dir_all(&home);
}
