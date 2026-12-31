//! The saved identity on this machine: finding it, opening it, saving it, and
//! reading the grant an operator hands over. Every SDK calls this, so the
//! same identity is found the same way in every language.
//!
//! The rules are the Python reference's (`vouch/agent.py` `AgentIdentity.load`,
//! `vouch/keys/`, `vouch/_operator_grant.py`), with the same words.
//!
//! Unlike the other rules this one reads files. The environment is what the
//! request says in `env`, or this process's when it says nothing, so a host
//! whose language keeps its own copy of the environment passes it.
//!
//! An answer is `{"keys": K}`, `{"location": text}`, `{"parentCredential": x}`
//! or `{"refusal": text}`. `K` holds private keys, so the caller wipes it.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::Path;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::authority_state::parse_json_no_duplicates;
use crate::error::{CoreError, Result};
use crate::identity::rules_json;
use crate::keys::Ed25519KeyPair;

const MAX_FILE: usize = 1 << 20;
const MAX_DEPTH: usize = 64;
const MAX_GRANT_FILE: usize = 1024 * 1024 + 64 * 1024;

const IS_A_LINK: &str =
    "is a link, and links are not followed there. Put the file itself in its place";
const LEADS_NOWHERE: &str = "is a link that leads to no file that can be opened. Put the file \
     itself in its place, or remove the link";
const OR_CONVERT: &str = ", or convert it with `vouch keys convert <file> --out <key file>` and \
     set VOUCH_KEY to the new file, which has no passphrase";
const RAW_KEY: &str = "VOUCH_KEY looks like raw key material, which it does not accept: give a \
     key file path, kms:aws:<key-arn>, kms:gcp:<resource>, a private Multikey \
     (z...), a private JWK ({...}), or ephemeral";
const REMOVED: [(&str, &str); 8] = [
    (
        "VOUCH_PRIVATE_KEY",
        "VOUCH_KEY (the key inline, or a file path)",
    ),
    (
        "VOUCH_ED25519_SEED",
        "VOUCH_KEY (a private Multikey inline, or a file path)",
    ),
    (
        "VOUCH_PRIVATE_SEED",
        "VOUCH_KEY (a private Multikey inline, or a file path)",
    ),
    ("VOUCH_KEYSTORE", "VOUCH_KEY (a key file path)"),
    (
        "VOUCH_SIDECAR_KMS",
        "VOUCH_KEY=kms:aws:<key-arn> or kms:gcp:<resource>",
    ),
    (
        "VOUCH_AUTO_IDENTITY",
        "VOUCH_KEY=ephemeral or ephemeral:<domain>",
    ),
    ("VOUCH_AUTO_IDENTITY_DOMAIN", "VOUCH_KEY=ephemeral:<domain>"),
    ("VOUCH_KEY_PASSWORD", "VOUCH_KEY_PASSPHRASE"),
];

const KEYRING_REMOVED: &str = "VOUCH_KEY=keyring:<did> was removed: a saved \
     identity now stays in ~/.vouch/keys, and its lock is kept in the OS vault (the macOS \
     Keychain, Windows DPAPI, or the TPM or Secret Service on Linux). Unset VOUCH_KEY to use \
     the identity `vouch init` saved, or run `vouch init` to make one";

/// A refusal in words, or an error of the request itself.
type Said<T> = core::result::Result<T, String>;

struct Env(Option<BTreeMap<String, String>>);

impl Env {
    fn get(&self, name: &str) -> Option<String> {
        match &self.0 {
            Some(given) => given.get(name).cloned(),
            None => std::env::var(name).ok(),
        }
    }

    /// A value that is set and not empty.
    fn set(&self, name: &str) -> Option<String> {
        self.get(name).filter(|v| !v.is_empty())
    }

    fn home(&self) -> Option<String> {
        let named = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
        self.set(named).or_else(|| {
            #[allow(deprecated)]
            std::env::home_dir().map(|p| p.to_string_lossy().into_owned())
        })
    }

    /// `~` and `~/x` read as the home folder, as `os.path.expanduser` does.
    fn expand(&self, path: &str) -> String {
        match path.strip_prefix('~') {
            Some(rest) if rest.is_empty() || rest.starts_with('/') => match self.home() {
                Some(home) => format!("{}{rest}", home.trim_end_matches('/')),
                None => path.into(),
            },
            _ => path.into(),
        }
    }

    /// What the OS vault reads: VOUCH_VAULT, PATH and the session bus.
    fn vault(&self) -> crate::os_vault::Setting {
        let bus = self.set("DBUS_SESSION_BUS_ADDRESS").is_some()
            || self
                .set("XDG_RUNTIME_DIR")
                .is_some_and(|run| Path::new(&join(&run, "bus")).exists());
        let passed = ["HOME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"]
            .into_iter()
            .filter_map(|name| self.set(name).map(|value| (name.to_string(), value)))
            .collect();
        crate::os_vault::Setting {
            choice: self.get("VOUCH_VAULT"),
            path: self.get("PATH"),
            bus,
            wait: std::time::Duration::from_secs(60),
            passed,
        }
    }

    fn keys_dir(&self) -> String {
        let folder = self.get("VOUCH_DIR").unwrap_or_default();
        let folder = folder.trim();
        let folder = self.expand(if folder.is_empty() {
            "~/.vouch"
        } else {
            folder
        });
        join(&folder, "keys")
    }
}

fn join(folder: &str, name: &str) -> String {
    if folder.is_empty() || folder.ends_with('/') {
        format!("{folder}{name}")
    } else {
        format!("{folder}/{name}")
    }
}

/// The word Python names an I/O error by.
fn error_name(e: &std::io::Error) -> &'static str {
    use std::io::ErrorKind as K;
    match e.kind() {
        K::NotFound => "FileNotFoundError",
        K::PermissionDenied => "PermissionError",
        _ if e.raw_os_error() == Some(21) => "IsADirectoryError",
        _ if e.raw_os_error() == Some(20) => "NotADirectoryError",
        _ => "OSError",
    }
}

fn words(e: &std::io::Error) -> String {
    let text = e.to_string();
    match text.rfind(" (os error") {
        Some(at) => text[..at].to_string(),
        None => text,
    }
}

fn file_name(did: &str) -> Option<String> {
    rules_json(&json!({"fn": "fileName", "did": did})).ok()?["name"]
        .as_str()
        .map(String::from)
}

fn too_deep(raw: &[u8]) -> bool {
    crate::nesting::text_too_deep(raw, MAX_DEPTH)
}

fn open_nonblocking(path: &str, follow: bool) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK | O_NOFOLLOW
        options.custom_flags(0o4000 | if follow { 0 } else { 0o400_000 });
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(0x4 | if follow { 0 } else { 0x100 });
    }
    let _ = follow;
    options.open(path)
}

fn read_up_to(file: std::fs::File, limit: usize) -> std::io::Result<Zeroizing<Vec<u8>>> {
    // Sized up front, so no grown buffer is left holding a key.
    let mut bytes = Zeroizing::new(Vec::with_capacity(limit + 1));
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}

#[cfg(unix)]
fn owner_rule(meta: &std::fs::Metadata) -> Said<()> {
    use std::os::unix::fs::MetadataExt;
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: geteuid takes nothing and cannot fail.
    let me = unsafe { geteuid() };
    let mode = meta.mode();
    if meta.uid() == 0 {
        if mode & 0o037 != 0 {
            return Err(
                "the key file belongs to root and its permissions are too open, so it is \
                        not used; give it to the user that runs this program (chown) and run \
                        chmod 600 on it, or in Kubernetes set defaultMode: 0440 on the Secret and \
                        fsGroup on the pod"
                    .into(),
            );
        }
        return Ok(());
    }
    if meta.uid() != me {
        return Err(
            "the key file belongs to another user, so it is not used; it must belong to \
                    you"
            .into(),
        );
    }
    if mode & 0o022 != 0 {
        return Err(
            "the key file can be changed by other users, so it is not used; make it \
                    private with chmod 600"
                .into(),
        );
    }
    if mode & 0o077 != 0 {
        return Err(
            "the key file can be read by other users, so it is not used; make it private \
                    with chmod 600"
                .into(),
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn owner_rule(_: &std::fs::Metadata) -> Said<()> {
    Ok(())
}

/// On Windows the opened file must belong to this user (or to the system
/// or the Administrators, who can take any file anyway), and its access list
/// must let no one else read or change it: the rule `chmod 600` sets on Unix.
#[cfg(windows)]
fn windows_owner(file: &std::fs::File, path: &str) -> Said<()> {
    let (owner, list) = crate::windows_acl::owner_and_list(file)
        .map_err(|e| format!("the owner of the key file cannot be read ({})", words(&e)))?;
    let me = crate::windows_acl::current_user().map_err(|e| {
        format!(
            "the user this program runs as cannot be read ({})",
            words(&e)
        )
    })?;
    owner_is_trusted(&owner, &me)?;
    windows_list_rule(path, &owner, list.as_deref(), &me)
}

#[cfg(not(windows))]
fn windows_owner(_: &std::fs::File, _: &str) -> Said<()> {
    Ok(())
}

/// Refuse a key file whose access list lets someone besides `me`, the
/// system and the Administrators read or change it, with the command that
/// makes it private.
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_list_rule(path: &str, owner: &str, list: Option<&[u8]>, me: &str) -> Said<()> {
    match crate::windows_acl::judge(owner, list, me, crate::windows_acl::Rights::Key) {
        None => Ok(()),
        Some(why) => Err(format!(
            "the key file can be read or changed by other users ({why}), so it is not used; \
             make it private with: {}",
            crate::windows_acl::fix(path, me, owner, list, crate::windows_acl::Rights::Key)
        )),
    }
}

/// Whether a file owned by `owner` may hold the key of `me` (both SIDs).
#[cfg_attr(not(windows), allow(dead_code))]
fn owner_is_trusted(owner: &str, me: &str) -> Said<()> {
    if owner == me || owner == "S-1-5-18" || owner == "S-1-5-32-544" {
        Ok(())
    } else {
        Err(
            "the key file belongs to another user, so it is not used; it must belong to \
             you"
            .into(),
        )
    }
}

/// A link on the way to a key file must belong to this user or to root.
#[cfg(unix)]
fn link_owner(path: &str) -> Said<()> {
    use std::os::unix::fs::MetadataExt;
    extern "C" {
        fn geteuid() -> u32;
    }
    let mut path = std::path::PathBuf::from(path);
    for _ in 0..255 {
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            return Ok(());
        };
        if !meta.file_type().is_symlink() {
            return Ok(());
        }
        // SAFETY: as above.
        if meta.uid() != 0 && meta.uid() != unsafe { geteuid() } {
            return Err(
                "the key file is reached through a link that belongs to another user, so \
                        it is not used"
                    .into(),
            );
        }
        let Ok(target) = std::fs::read_link(&path) else {
            return Ok(());
        };
        path = path.parent().map(|p| p.join(&target)).unwrap_or(target);
    }
    Ok(())
}

#[cfg(not(unix))]
fn link_owner(_: &str) -> Said<()> {
    Ok(())
}

fn is_link(path: &str) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

fn readable(path: &str) -> bool {
    open_nonblocking(path, true).is_ok()
}

// -- the identity files -------------------------------------------------------

fn damaged_words(what: &str) -> String {
    format!("identity file is damaged: {what}")
}

/// Why the identity file at `path` was not read.
enum Unread {
    Damaged(String),
    Exposed(String),
    Other(String),
}

/// Read an identity file: a regular file of at most 1 MiB, holding UTF-8 JSON
/// text that is an object. With `owner_only` the opened file must be this
/// user's alone. A link is never followed in the keystore.
fn read_identity(
    path: &str,
    owner_only: bool,
) -> core::result::Result<(Zeroizing<Vec<u8>>, Value), Unread> {
    let damaged = |what: &str| Unread::Damaged(damaged_words(what));
    let file = match open_nonblocking(path, false) {
        Ok(file) => file,
        Err(_) if is_link(path) => return Err(damaged("it is not a regular file")),
        Err(e) => return Err(Unread::Other(words(&e))),
    };
    let meta = file.metadata().map_err(|e| Unread::Other(words(&e)))?;
    if !meta.is_file() {
        return Err(damaged("it is not a regular file"));
    }
    if owner_only {
        if let Err(said) = owner_rule(&meta).and_then(|()| windows_owner(&file, path)) {
            let said = said
                .replacen("the key file", &format!("the identity file {path}"), 1)
                .replace(
                    "make it private with chmod 600",
                    &format!("run chmod 600 {}", shell_quote(path)),
                );
            return Err(Unread::Exposed(said));
        }
    }
    let raw = read_up_to(file, MAX_FILE).map_err(|e| Unread::Other(words(&e)))?;
    if raw.len() > MAX_FILE {
        return Err(damaged("it is too large"));
    }
    if too_deep(&raw) {
        return Err(damaged("it is nested too deeply (more than 64 levels)"));
    }
    let text = core::str::from_utf8(&raw).map_err(|_| damaged("it is not UTF-8 text"))?;
    let data = parse_json_no_duplicates(text).map_err(|_| damaged("it is not valid JSON"))?;
    if !data.is_object() {
        return Err(damaged("it is not a JSON object"));
    }
    Ok((raw, data))
}

fn shell_quote(path: &str) -> String {
    if !path.is_empty()
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@%+=:,./-_".contains(&b))
    {
        path.into()
    } else {
        format!("'{}'", path.replace('\'', "'\"'\"'"))
    }
}

/// Whether JSON data holds a private key, at any depth.
fn holds_a_private_key(data: &Value) -> bool {
    let mut waiting = vec![data];
    let mut seen = 0;
    while let Some(item) = waiting.pop() {
        if seen == 100_000 {
            return true;
        }
        seen += 1;
        match item {
            Value::Object(members) => {
                if [
                    "private_key",
                    "cipher",
                    "secretKeyMultibase",
                    "privateKeyJwk",
                ]
                .iter()
                .any(|n| members.contains_key(*n))
                    || (members.contains_key("kty") && members.contains_key("d"))
                {
                    return true;
                }
                waiting.extend(members.values());
            }
            Value::Array(items) => waiting.extend(items),
            _ => {}
        }
    }
    false
}

/// Whether a link among the saved identities hides none.
fn link_is_harmless(path: &str) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return true;
    }
    if let (Ok(target), Some(folder)) = (
        std::fs::canonicalize(path),
        Path::new(path)
            .parent()
            .and_then(|p| std::fs::canonicalize(p).ok()),
    ) {
        let name = target.file_name().map(|n| n.to_string_lossy().into_owned());
        if target.parent() == Some(folder.as_path())
            && name.is_some_and(|n| n.ends_with(".json") && !n.starts_with('.'))
        {
            return true;
        }
    }
    let Ok(raw) = open_nonblocking(path, true).and_then(|f| read_up_to(f, MAX_FILE)) else {
        return false;
    };
    let mut text: &[u8] = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&raw);
    while let [b' ' | b'\t' | b'\r' | b'\n', rest @ ..] = text {
        text = rest;
    }
    if text.is_empty() || text.starts_with(b"\xff\xfe") || text.starts_with(b"\xfe\xff") {
        return false;
    }
    if !text.starts_with(b"{") {
        return true;
    }
    if raw.len() > MAX_FILE || too_deep(&raw) {
        return false;
    }
    core::str::from_utf8(&raw)
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(t).ok())
        .is_some_and(|data| !holds_a_private_key(&data))
}

/// Why an identity file does not count, or None.
fn file_problem(path: &str, named: bool) -> Option<String> {
    if is_link(path) {
        if !named && link_is_harmless(path) {
            return None;
        }
        let what = if readable(path) {
            IS_A_LINK
        } else {
            LEADS_NOWHERE
        };
        return Some(format!("the identity file {path} {what}"));
    }
    if !std::fs::metadata(path).is_ok_and(|m| m.is_file()) {
        return None;
    }
    let read = open_nonblocking(path, true).and_then(|f| read_up_to(f, MAX_FILE));
    match read {
        Err(e) => Some(format!(
            "the identity file {path} cannot be opened: {}",
            words(&e)
        )),
        Ok(raw) => {
            let fine = !too_deep(&raw)
                && core::str::from_utf8(&raw)
                    .ok()
                    .is_some_and(|t| serde_json::from_str::<Value>(t).is_ok());
            (!fine).then(|| {
                format!("the identity file {path} cannot be read. Restore it from a backup")
            })
        }
    }
}

/// 0 for a damaged file, 1 for one that cannot be opened, 2 for a link.
fn how_bad(problem: &str) -> u8 {
    if problem.ends_with(IS_A_LINK) || problem.ends_with(LEADS_NOWHERE) {
        2
    } else {
        u8::from(problem.contains("cannot be opened"))
    }
}

struct Keystore {
    dir: String,
}

impl Keystore {
    fn open(dir: String) -> Said<Self> {
        if !Path::new(&dir).is_dir() {
            if std::fs::symlink_metadata(&dir).is_ok() {
                return Err(format!(
                    "cannot use the keystore {dir}: it is not a folder, or it is a link that \
                     loops or leads nowhere"
                ));
            }
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder
                .create(&dir)
                .map_err(|e| format!("cannot use the keystore {dir}: {}", words(&e)))?;
        }
        Ok(Keystore { dir })
    }

    /// `*.json` in the folder, hidden files aside, by name.
    fn files(&self) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        let mut names: Vec<String> = entries
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.ends_with(".json") && !n.starts_with('.'))
            .map(|n| join(&self.dir, &n))
            .collect();
        names.sort();
        names
    }

    fn path(&self, did: &str) -> Option<String> {
        file_name(did).map(|name| join(&self.dir, &name))
    }

    /// The path, refused when it is a link.
    fn filename(&self, did: &str) -> Said<String> {
        let path = self
            .path(did)
            .ok_or_else(|| format!("DID does not yield a safe filename: '{did}'"))?;
        if is_link(&path) {
            let what = if readable(&path) {
                IS_A_LINK
            } else {
                LEADS_NOWHERE
            };
            return Err(format!("the identity file {path} {what}"));
        }
        Ok(path)
    }

    fn problem(&self, did: Option<&str>) -> Option<String> {
        if std::fs::read_dir(&self.dir).is_err() {
            return Some(format!(
                "the folder {} cannot be opened: Permission denied",
                self.dir
            ));
        }
        let paths = match did {
            Some(did) => vec![self.path(did)?],
            None => self.files(),
        };
        let mut found: Vec<String> = paths
            .iter()
            .filter_map(|p| file_problem(p, did.is_some()))
            .collect();
        found.sort_by_key(|p| how_bad(p));
        found.into_iter().next()
    }

    fn damaged(&self) -> Option<String> {
        self.problem(None).filter(|p| how_bad(p) == 0)
    }

    fn saved(&self) -> Vec<String> {
        let mut dids: Vec<String> = self
            .files()
            .iter()
            .filter(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file()))
            .filter_map(|p| read_identity(p, false).ok())
            .filter_map(|(_, data)| data["id"].as_str().map(String::from))
            .filter(|id| !id.is_empty())
            .collect();
        dids.sort();
        dids.dedup();
        dids
    }

    /// The identity file read for its private key, and whether it is locked.
    fn read(&self, did: &str) -> core::result::Result<(Zeroizing<Vec<u8>>, Value), Unread> {
        let path = self.filename(did).map_err(Unread::Other)?;
        if std::fs::symlink_metadata(&path).is_err() {
            return Err(Unread::Other(format!("Identity {did} not found")));
        }
        read_identity(&path, true)
    }

    /// Whether the identity is locked with a passphrase. One locked by the
    /// OS vault is not: it opens without one.
    fn is_locked(&self, did: &str) -> bool {
        self.read(did).is_ok_and(|(_, data)| {
            data["encrypted"] == Value::Bool(true) && vault_params(&data).is_none()
        })
    }

    /// The keys of `did`, as the core opens its file. A file locked by the
    /// OS vault is opened with the lock the vault keeps, and `passphrase` is
    /// not used.
    fn load(
        &self,
        env: &Env,
        did: &str,
        passphrase: Option<&str>,
    ) -> core::result::Result<Value, Unopened> {
        let (raw, data) = self.read(did).map_err(|e| match e {
            Unread::Damaged(t) => Unopened::Damaged(t),
            Unread::Exposed(t) => Unopened::Exposed(t),
            Unread::Other(t) => Unopened::Other(t),
        })?;
        let mut answer = match vault_params(&data) {
            Some(params) => {
                let found = crate::os_vault::read_params(params).ok_or_else(|| {
                    Unopened::Damaged(damaged_words("its OS vault settings are malformed"))
                })?;
                let lock = crate::os_vault::get(&env.vault(), did, &found)
                    .map_err(|why| Unopened::Vault(vault_refused(did, found.kind(), &why)))?;
                crate::identity_file::open_with_lock(&raw, did, &lock)
            }
            None => rules_json(&json!({
                "fn": "openFile",
                "textB64": STANDARD.encode(&raw[..]),
                "did": did,
                "passphrase": passphrase,
            }))
            .map_err(|e| Unopened::Other(e.to_string()))?,
        };
        if let Some(problem) = answer.get("problem") {
            let text = problem["text"].as_str().unwrap_or_default().to_string();
            return Err(match problem["kind"].as_str() {
                Some("damaged") => Unopened::Damaged(text),
                Some("password") => Unopened::Password,
                _ => Unopened::Other(text),
            });
        }
        Ok(answer["keys"].take())
    }
}

enum Unopened {
    Damaged(String),
    Password,
    Exposed(String),
    /// The OS vault did not give the lock back: the text says why.
    Vault(String),
    Other(String),
}

/// The `kdf` params of an identity file locked by the OS vault, else None.
fn vault_params(data: &Value) -> Option<&Value> {
    (data["encrypted"] == Value::Bool(true) && data["kdf"]["algo"] == crate::os_vault::ALGO)
        .then(|| &data["kdf"]["params"])
}

/// Why the identity `did` was not opened: the vault `kind` said `why`.
fn vault_refused(did: &str, kind: crate::os_vault::Kind, why: &str) -> String {
    format!(
        "the identity {did} is locked with a lock kept in {}, and the lock could not be \
         read ({why}). Unlock the vault and try again. A file copied from another computer or \
         another user cannot be opened here: open it where it was saved, or run `vouch init` \
         to make a new identity here",
        kind.words()
    )
}

/// The saved identity to sign as: the one named, else VOUCH_DID's, else the
/// only one. None when nothing at all is saved.
fn open_saved(env: &Env, store: &Keystore, wanted_did: Option<&str>) -> Said<Option<Value>> {
    let saved = store.saved();
    let wanted = wanted_did
        .map(String::from)
        .or_else(|| env.set("VOUCH_DID"));
    let mut problem = store.damaged();
    let missing = match &wanted {
        Some(w) => !saved.contains(w),
        None => saved.is_empty(),
    };
    if problem.is_none() && missing {
        problem = store.problem(wanted.as_deref());
    }
    if let Some(problem) = problem {
        return Err(if problem.ends_with(IS_A_LINK) {
            problem + OR_CONVERT
        } else {
            problem
        });
    }
    if saved.is_empty() {
        return Ok(None);
    }
    let did = match wanted {
        Some(w) => {
            if !saved.contains(&w) {
                return Err(if wanted_did.is_none() {
                    format!(
                        "VOUCH_DID is {w}, but no identity is saved for it in {}. Set VOUCH_DID \
                         to a saved identity (`vouch whoami` prints it), or unset it",
                        store.dir
                    )
                } else {
                    format!(
                        "no identity is saved for {w} in {}. `vouch whoami` prints the saved one",
                        store.dir
                    )
                });
            }
            w
        }
        None if saved.len() > 1 => {
            return Err(format!(
                "several identities are saved ({}): set VOUCH_DID to the one to sign as",
                saved.join(", ")
            ))
        }
        None => saved[0].clone(),
    };
    let locked = store.is_locked(&did);
    let passphrase = locked.then(|| env.set("VOUCH_KEY_PASSPHRASE")).flatten();
    if locked && passphrase.is_none() {
        return Err(format!(
            "the identity {did} is locked with a passphrase: set VOUCH_KEY_PASSPHRASE to it"
        ));
    }
    match store.load(env, &did, passphrase.as_deref()) {
        Ok(keys) => Ok(Some(keys)),
        Err(Unopened::Damaged(e)) => Err(format!(
            "the identity in {} is damaged ({e}). Restore it from a backup",
            store.filename(&did)?
        )),
        Err(Unopened::Password) => Err(format!(
            "VOUCH_KEY_PASSPHRASE is not the passphrase of {did}"
        )),
        Err(Unopened::Exposed(e) | Unopened::Vault(e)) => Err(e),
        Err(Unopened::Other(e)) => Err(format!("the identity {did} cannot be read ({e})")),
    }
}

// -- VOUCH_KEY ----------------------------------------------------------------

enum Spec {
    Inline(Zeroizing<String>),
    File(String),
    Kms,
    Ephemeral,
}

fn multikey_seed(text: &str) -> Said<Zeroizing<[u8; 32]>> {
    let bad = || "VOUCH_KEY is not a private Ed25519 Multikey".to_string();
    let body = text.trim().strip_prefix('z').ok_or_else(bad)?;
    let raw = Zeroizing::new(crate::multikey::decode_base58_bounded(body).map_err(|_| bad())?);
    // The ed25519-priv multicodec, 0x1300, as a varint.
    if raw.len() != 34 || raw[..2] != [0x80, 0x26] {
        return Err(bad());
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&raw[2..]);
    Ok(seed)
}

fn looks_like_raw_key(text: &str) -> bool {
    if text.contains(['\n', '\r']) || text.starts_with("-----BEGIN") {
        return true;
    }
    if text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    let body = text.trim_end_matches('=');
    text.len() - body.len() <= 2
        && (43..=88).contains(&body.len())
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/_-".contains(&b))
}

fn key_spec(env: &Env) -> Said<Option<Spec>> {
    for (name, new) in REMOVED {
        if env.set(name).is_some() {
            return Err(format!("{name} was removed in release 4.0: use {new}"));
        }
    }
    let Some(value) = env.get("VOUCH_KEY").filter(|v| !v.trim().is_empty()) else {
        return Ok(None);
    };
    let value = Zeroizing::new(value);
    let text = value.trim();
    let spec = if text == "ephemeral" {
        Spec::Ephemeral
    } else if let Some(domain) = text.strip_prefix("ephemeral:") {
        if domain.trim().is_empty() {
            return Err("VOUCH_KEY=ephemeral: needs a domain after the colon".into());
        }
        Spec::Ephemeral
    } else if text.starts_with("keyring:") {
        return Err(KEYRING_REMOVED.into());
    } else if let Some(rest) = text.strip_prefix("kms:") {
        match rest.split_once(':') {
            Some(("aws" | "gcp", r)) if !r.is_empty() => Spec::Kms,
            _ => return Err("VOUCH_KEY=kms: needs kms:aws:<key-arn> or kms:gcp:<resource>".into()),
        }
    } else if text.starts_with('{') {
        let data: Value = serde_json::from_str(text)
            .map_err(|_| "VOUCH_KEY looks like a JWK but is not valid JSON".to_string())?;
        let has = |n: &str| {
            data.get(n)
                .is_some_and(|v| !matches!(v, Value::Null | Value::Bool(false)) && v != "")
        };
        if !data.is_object() || !(has("d") || has("verificationMethod")) {
            return Err("VOUCH_KEY is neither a private JWK nor a key file".into());
        }
        Spec::Inline(Zeroizing::new(text.into()))
    } else if text.starts_with('z') && !text.contains('/') && !Path::new(text).exists() {
        multikey_seed(text)?;
        Spec::Inline(Zeroizing::new(text.into()))
    } else {
        let path = env.expand(text);
        if looks_like_raw_key(text) && !Path::new(&path).exists() {
            return Err(RAW_KEY.into());
        }
        Spec::File(path)
    };
    Ok(Some(spec))
}

/// The seed of a key, the DID its key file names, and where it came from.
struct EnvKey {
    seed: Zeroizing<[u8; 32]>,
    did: Option<String>,
    /// The post-quantum keys of its key file, as members of `keys`. They
    /// come with the identity, so that it goes on signing with both.
    post_quantum: Map<String, Value>,
}

const POST_QUANTUM: [&str; 4] = [
    "mldsaSecretKey",
    "mldsaPublicKey",
    "slhdsa128SecretKey",
    "slhdsa128PublicKey",
];

fn b64url_seed(text: &str) -> Option<Zeroizing<[u8; 32]>> {
    let raw = Zeroizing::new(URL_SAFE_NO_PAD.decode(text.trim_end_matches('=')).ok()?);
    let mut seed = Zeroizing::new([0u8; 32]);
    if raw.len() != 32 {
        return None;
    }
    seed.copy_from_slice(&raw);
    Some(seed)
}

fn from_key_text(text: &str, where_: &str, place: &str) -> Said<EnvKey> {
    let stripped = text.trim();
    if stripped.starts_with('z') {
        return Ok(EnvKey {
            seed: multikey_seed(stripped)?,
            did: None,
            post_quantum: Map::new(),
        });
    }
    let data: Value =
        serde_json::from_str(stripped).map_err(|_| format!("VOUCH_KEY: {where_} holds no key"))?;
    if data["kty"] == "OKP" && data.get("d").is_some_and(|d| d != "" && !d.is_null()) {
        let broken = |half: &str, kind: &str| {
            format!(
                "{place} holds a key whose {half} is {kind} (ValueError): it must hold the whole \
                 private key, x and d"
            )
        };
        let seed = data["d"]
            .as_str()
            .and_then(b64url_seed)
            .ok_or_else(|| broken("private half (d)", "broken"))?;
        let public = Ed25519KeyPair::from_seed(&seed).public_key();
        let x = data["x"].as_str().and_then(b64url_seed);
        if x.is_none_or(|x| *x != public) {
            return Err(broken("public half (x)", "missing or broken"));
        }
        return Ok(EnvKey {
            seed,
            did: None,
            post_quantum: Map::new(),
        });
    }
    let read = rules_json(&json!({"fn": "readKeyFile", "textB64": STANDARD.encode(stripped)}));
    let answer = read.map_err(|e| {
        let text = e.to_string();
        match text.find("this is an older key file") {
            Some(at) => format!("VOUCH_KEY: {where_}: {}", &text[at..]),
            None => format!("VOUCH_KEY: {where_} is not a key file (KeyFileError)"),
        }
    })?;
    let keys = &answer["keys"];
    let seed = keys["ed25519Seed"]
        .as_str()
        .and_then(|s| STANDARD.decode(s).ok())
        .and_then(|s| <[u8; 32]>::try_from(s).ok())
        .ok_or_else(|| format!("VOUCH_KEY: {where_} is not a key file (KeyFileError)"))?;
    Ok(EnvKey {
        seed: Zeroizing::new(seed),
        did: keys["did"].as_str().map(String::from),
        post_quantum: POST_QUANTUM
            .iter()
            .filter_map(|name| Some((name.to_string(), keys.get(name)?.clone())))
            .collect(),
    })
}

fn load_env_key(spec: &Spec) -> Said<EnvKey> {
    match spec {
        Spec::Inline(value) => from_key_text(value, "the inline value", "VOUCH_KEY"),
        Spec::File(path) => {
            link_owner(path).map_err(|e| format!("VOUCH_KEY: {e}"))?;
            let cannot = |e: std::io::Error| {
                format!("VOUCH_KEY: cannot read the key file ({})", error_name(&e))
            };
            let file = open_nonblocking(path, true).map_err(cannot)?;
            let meta = file.metadata().map_err(cannot)?;
            if cfg!(unix) && !meta.is_file() {
                return Err("VOUCH_KEY: the key file is not a regular file".into());
            }
            owner_rule(&meta)
                .and_then(|()| windows_owner(&file, path))
                .map_err(|e| format!("VOUCH_KEY: {e}"))?;
            let raw = read_up_to(file, MAX_FILE).map_err(cannot)?;
            let text = core::str::from_utf8(&raw[..raw.len().min(MAX_FILE)]).map_err(|_| {
                "VOUCH_KEY: cannot read the key file (UnicodeDecodeError)".to_string()
            })?;
            from_key_text(text, "the key file", "the key file VOUCH_KEY names")
        }
        Spec::Kms | Spec::Ephemeral => Err("VOUCH_KEY names no key to read".into()),
    }
}

fn keys_of(did: &str, seed: &[u8; 32]) -> Value {
    let pair = Ed25519KeyPair::from_seed(seed);
    json!({
        "did": did,
        "ed25519Seed": STANDARD.encode(seed),
        "ed25519PublicKey": STANDARD.encode(pair.public_key()),
    })
}

/// The saved ML-DSA-44 key of the same identity, added to `keys`, when the
/// keystore holds it unlocked. Anything wrong leaves `keys` as it is.
fn attach_post_quantum(env: &Env, did: &str, keys: &mut Value) {
    let Ok(store) = Keystore::open(env.keys_dir()) else {
        return;
    };
    let Some(path) = store.path(did) else {
        return;
    };
    if is_link(&path) {
        return;
    }
    let Ok((_, data)) = read_identity(&path, false) else {
        return;
    };
    let public = data["public_key"]
        .as_str()
        .and_then(|t| serde_json::from_str::<Value>(t).ok())
        .and_then(|jwk| jwk["x"].as_str().and_then(b64url_seed));
    let ours = keys["ed25519PublicKey"]
        .as_str()
        .and_then(|k| STANDARD.decode(k).ok());
    if data["id"] != did || public.zip(ours).is_none_or(|(a, b)| a[..] != b[..]) {
        return;
    }
    let passphrase = store
        .is_locked(did)
        .then(|| env.set("VOUCH_KEY_PASSPHRASE"))
        .flatten();
    let Ok(saved) = store.load(env, did, passphrase.as_deref()) else {
        return;
    };
    for name in ["mldsaSecretKey", "mldsaPublicKey"] {
        if let Some(value) = saved.get(name) {
            keys[name] = value.clone();
        }
    }
}

fn load(env: &Env, did: Option<&str>) -> Said<Value> {
    let spec = key_spec(env)?;
    match &spec {
        Some(Spec::Ephemeral) if did.is_none() => {
            return Err(
                "VOUCH_KEY is 'ephemeral', which makes a new key on every run, so there \
                        is no saved identity to load. Unset VOUCH_KEY to load the one `vouch \
                        init` saved, or use AgentIdentity(persist=False) for a throwaway one"
                    .into(),
            )
        }
        Some(Spec::Kms) if did.is_none() => {
            return Err(
                "VOUCH_KEY names a cloud key (kms:), which only `vouch sidecar` signs \
                        with, so it cannot be loaded here. Sign through the sidecar"
                    .into(),
            )
        }
        Some(Spec::Ephemeral | Spec::Kms) | None => {}
        Some(spec) => {
            let found = load_env_key(spec)?;
            let public = Ed25519KeyPair::from_seed(&found.seed).public_key();
            let named = match env.set("VOUCH_DID").or(found.did.clone()) {
                Some(named) => named,
                None => {
                    let mk = crate::multikey::encode_ed25519_public(&public)
                        .map_err(|e| e.to_string())?;
                    format!("did:key:{mk}")
                }
            };
            if did.is_none_or(|d| d == named) {
                let mut keys = keys_of(&named, &found.seed);
                for (name, value) in &found.post_quantum {
                    keys[name] = value.clone();
                }
                rules_json(&json!({"fn": "load", "keys": keys})).map_err(|e| {
                    let both = if env.set("VOUCH_DID").is_some() {
                        "VOUCH_KEY and VOUCH_DID"
                    } else {
                        "VOUCH_KEY"
                    };
                    let why = if named.starts_with("did:key:") {
                        "the did:key does not belong to this private key".into()
                    } else {
                        e.to_string()
                    };
                    format!("{both} cannot sign: {why}")
                })?;
                attach_post_quantum(env, &named, &mut keys);
                return Ok(keys);
            }
        }
    }
    let dir = env.keys_dir();
    let store = Keystore::open(dir)?;
    let Some(keys) = open_saved(env, &store, did)? else {
        return Err(format!(
            "no identity is saved in {}. Run `vouch init` once to make one, and \
             AgentIdentity.load() opens it on every run after that.",
            store.dir
        ));
    };
    let did = keys["did"].as_str().unwrap_or_default().to_string();
    rules_json(&json!({"fn": "load", "keys": keys})).map_err(|e| {
        format!(
            "the identity in {} is damaged ({e}). Restore it from a backup",
            store.path(&did).unwrap_or_default()
        )
    })?;
    Ok(keys)
}

/// What a new identity file is locked with.
enum Seal {
    Passphrase(String),
    Vault(crate::os_vault::Lock),
    Plain,
}

/// Save `keys` in the keystore. The lock, in this order: the `passphrase`
/// given; none at all with `plain` (the `--no-passphrase` flag); a new lock
/// kept in the OS vault; `VOUCH_KEY_PASSPHRASE`. With none of these the save
/// is refused, and the refusal says how to go on.
fn save(
    env: &Env,
    keys: &Value,
    passphrase: Option<&str>,
    plain: bool,
    key_dir: Option<&str>,
) -> Said<String> {
    use crate::os_vault::{self, Put};
    let keys = crate::identity_file::keys_from_json(keys).map_err(|e| e.to_string())?;
    let dir = key_dir.map_or_else(|| env.keys_dir(), String::from);
    let store = Keystore::open(dir)?;
    let path = store.filename(&keys.did)?;
    let vault = env.vault();
    let seal = match passphrase.filter(|p| !p.is_empty()) {
        Some(p) => Seal::Passphrase(p.into()),
        None if plain => Seal::Plain,
        None => match os_vault::put(&vault, &keys.did)? {
            Put::Kept(lock) => Seal::Vault(lock),
            Put::NoVault(why) => match env.set("VOUCH_KEY_PASSPHRASE") {
                Some(p) => Seal::Passphrase(p),
                None => return Err(no_vault(&keys.did, &why)),
            },
        },
    };
    // The lock the file there now is opened with, to take out of the vault
    // once the new file is in place. Only a file that is this user's alone
    // and names this very identity counts: a file planted there, naming the
    // lock of another identity, must not make the save forget that lock.
    let old_lock = read_identity(&path, true)
        .ok()
        .filter(|(_, data)| data["id"] == keys.did.as_str())
        .and_then(|(_, data)| vault_params(&data).and_then(os_vault::read_params));
    let text = match &seal {
        Seal::Passphrase(p) => crate::identity_file::sealed_text(&keys, p),
        Seal::Vault(lock) => {
            crate::identity_file::vault_sealed_text(&keys, &lock.key, &lock.params)
        }
        Seal::Plain => crate::identity_file::plain_text(&keys),
    };
    let new_lock = match &seal {
        Seal::Vault(lock) => os_vault::read_params(&lock.params),
        _ => None,
    };
    let text = match text {
        Ok(text) => text,
        Err(e) => {
            if let Some(lock) = &new_lock {
                os_vault::forget(&vault, lock);
            }
            return Err(e.to_string());
        }
    };
    if let Err(e) = write_owner_only(&path, text.as_bytes()) {
        if let Some(lock) = &new_lock {
            os_vault::forget(&vault, lock);
        }
        return Err(format!(
            "cannot save the identity in {}: {}",
            store.dir,
            words(&e)
        ));
    }
    if let Some(old) = old_lock {
        os_vault::forget(&vault, &old);
    }
    Ok(format!(
        "{} ({})",
        store.dir,
        match &seal {
            Seal::Passphrase(_) => "encrypted".to_string(),
            Seal::Vault(lock) => format!("locked by {}", lock.kind.words()),
            Seal::Plain => "plaintext".to_string(),
        }
    ))
}

/// Why a save found no lock, and how to go on.
fn no_vault(did: &str, why: &str) -> String {
    format!(
        "the identity {did} was not saved: this computer has no OS vault to keep its lock in \
         ({why}), and no passphrase was given. Set VOUCH_KEY_PASSPHRASE to a passphrase to lock \
         it with, or save it with no lock at all with `vouch init --no-passphrase`. In CI and \
         containers, VOUCH_KEY can name a key from the platform's secret store instead"
    )
}

/// Write `bytes` to `path` through a new temporary file only its owner can
/// read or change, moved into place once it is on the disk.
fn write_owner_only(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    let mut suffix = [0u8; 4];
    crate::random::fill(&mut suffix).map_err(|e| std::io::Error::other(e.to_string()))?;
    let temporary = format!(
        "{path}.{}.{:08x}.tmp",
        std::process::id(),
        u32::from_le_bytes(suffix)
    );
    let write = || -> std::io::Result<()> {
        #[cfg(windows)]
        let mut file = crate::windows_acl::create_owner_only(Path::new(&temporary))?;
        #[cfg(not(windows))]
        let mut file = {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            options.open(&temporary)?
        };
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        #[cfg(windows)]
        crate::windows_acl::replace(Path::new(&temporary), Path::new(path))?;
        #[cfg(not(windows))]
        std::fs::rename(&temporary, path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    };
    let written = write();
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written
}

/// For a host that writes identity files itself (Python, and TypeScript
/// through the sidecar): a new lock kept in the OS vault for `did`, as
/// `{"lock": {"keyB64", "params", "vault"}}`, or `{"lock": null, "why"}`
/// when there is no vault.
fn vault_put(env: &Env, did: &str) -> Said<Value> {
    if !did.starts_with("did:") {
        return Err("vaultPut needs the DID of the identity".into());
    }
    Ok(match crate::os_vault::put(&env.vault(), did)? {
        crate::os_vault::Put::Kept(lock) => json!({"lock": {
            "keyB64": STANDARD.encode(&lock.key[..]),
            "params": lock.params,
            "vault": lock.kind.name(),
            "words": lock.kind.words(),
        }}),
        crate::os_vault::Put::NoVault(why) => {
            json!({"lock": null, "why": no_vault(did, &why), "reason": why})
        }
    })
}

/// The lock the OS vault keeps for `did`, found by the `params` of its
/// identity file's `kdf`: `{"keyB64"}`.
fn vault_get(env: &Env, did: &str, params: &Value) -> Said<Value> {
    let found = crate::os_vault::read_params(params)
        .ok_or_else(|| damaged_words("its OS vault settings are malformed"))?;
    let lock = crate::os_vault::get(&env.vault(), did, &found)
        .map_err(|why| vault_refused(did, found.kind(), &why))?;
    Ok(json!({"keyB64": STANDARD.encode(&lock[..])}))
}

/// For a host that writes identity files itself: put `text` at `path`, a
/// `.json` file in a folder that exists, through a new file only its owner
/// can read or change (on Windows an access list that names this user
/// alone). A link at `path` is refused, never followed.
fn write_identity_file(path: &str, text: &str) -> Said<Value> {
    let raw = Zeroizing::new(
        STANDARD
            .decode(text)
            .map_err(|_| "\"textB64\" must be standard base64".to_string())?,
    );
    if !path.ends_with(".json") || !Path::new(path).parent().is_some_and(Path::is_dir) {
        return Err(format!(
            "{path} is not an identity file in a folder that exists"
        ));
    }
    if is_link(path) {
        return Err(format!("the identity file {path} {IS_A_LINK}"));
    }
    write_owner_only(path, &raw).map_err(|e| format!("cannot save {path}: {}", words(&e)))?;
    Ok(Value::Bool(true))
}

/// Take a lock that is no longer used out of the vault.
fn vault_forget(env: &Env, params: &Value) -> Said<Value> {
    let found = crate::os_vault::read_params(params)
        .ok_or_else(|| damaged_words("its OS vault settings are malformed"))?;
    crate::os_vault::forget(&env.vault(), &found);
    Ok(Value::Bool(true))
}

/// The grant `VOUCH_GRANT` names for the agent `did`, or null when it names
/// none.
fn grant(env: &Env, did: &str) -> Said<Value> {
    let Some(source) = env.get("VOUCH_GRANT") else {
        return Ok(Value::Null);
    };
    let trimmed = source.trim();
    if trimmed.is_empty() {
        return Err("VOUCH_GRANT is set but empty: give it the path of the grant".into());
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return Err("VOUCH_GRANT takes the path of the grant file, not the grant".into());
    }
    let cannot = |why: &str| format!("the grant VOUCH_GRANT names cannot be used: {why}");
    let path = env.expand(&source);
    let file = open_nonblocking(&path, true).map_err(|e| {
        cannot(match e.kind() {
            std::io::ErrorKind::NotFound => "no such file or directory",
            std::io::ErrorKind::PermissionDenied => "permission denied",
            _ => "it is not a file that can be read",
        })
    })?;
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Err(cannot("it is not a file that can be read"));
    }
    let raw = read_up_to(file, MAX_GRANT_FILE)
        .map_err(|_| cannot("it is not a file that can be read"))?;
    let mut answer = rules_json(&json!({
        "fn": "operatorGrant",
        "textB64": STANDARD.encode(&raw[..]),
        "did": did,
    }))
    .map_err(|e| e.to_string())?;
    match answer["refusal"].as_str() {
        Some(said) => Err(said.into()),
        None => Ok(answer["parentCredential"].take()),
    }
}

/// The token the signing sidecar saved in `~/.vouch/sidecar-token`, or null
/// when there is none. It is a secret: it is read only when it is this user's
/// own and nobody else can read or change it, checked on the opened file.
fn sidecar_token(env: &Env) -> Said<Value> {
    let home = env.expand("~");
    if !std::path::Path::new(&home).is_absolute() {
        return Ok(Value::Null);
    }
    let path = join(&join(&home, ".vouch"), "sidecar-token");
    let refused = |why: String| format!("~/.vouch/sidecar-token is not used: {why}");
    link_owner(&path).map_err(refused)?;
    let Ok(file) = open_nonblocking(&path, true) else {
        return Ok(Value::Null);
    };
    let meta = match file.metadata() {
        Ok(meta) if meta.is_file() => meta,
        _ => return Ok(Value::Null),
    };
    owner_rule(&meta).map_err(refused)?;
    let Ok(raw) = read_up_to(file, 4096) else {
        return Ok(Value::Null);
    };
    let token = core::str::from_utf8(&raw[..raw.len().min(4096)])
        .map(str::trim)
        .unwrap_or_default();
    Ok(match token {
        "" => Value::Null,
        token => Value::String(token.into()),
    })
}

fn text<'a>(members: &'a Map<String, Value>, name: &str) -> Result<Option<&'a str>> {
    match members.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(CoreError::Json(format!("\"{name}\" must be text"))),
    }
}

/// Every rule of this area as one JSON request, with the rule's name in `fn`:
/// `load` ({"did"?}), `save` ({"keys", "passphrase"?, "plain"?, "keyDir"?}),
/// `grant` ({"did"}), `sidecarToken`, and for hosts that write identity files
/// themselves `vaultPut` ({"did"}), `vaultGet` ({"did", "params"}) and
/// `vaultForget` ({"params"}), and `writeIdentityFile` ({"path", "textB64"}). Each takes `env`, a map of the variables it reads, or reads this
/// process's when there is none.
pub fn rules_json_text(request: String) -> Result<Value> {
    crate::rule_request::with_secrets(request, rules)
}

fn rules(request: &Value) -> Result<Value> {
    let members = request
        .as_object()
        .ok_or_else(|| CoreError::Json("the request must be an object".into()))?;
    let env = Env(match members.get("env") {
        None | Some(Value::Null) => None,
        Some(Value::Object(vars)) => Some(
            vars.iter()
                .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string())))
                .collect(),
        ),
        Some(_) => return Err(CoreError::Json("\"env\" must be an object".into())),
    });
    let said = |answer: Said<Value>, name: &str| match answer {
        Ok(value) => crate::identity::answer_with(name, value),
        Err(why) => json!({ "refusal": why }),
    };
    Ok(match text(members, "fn")? {
        Some("load") => said(load(&env, text(members, "did")?), "keys"),
        Some("save") => said(
            save(
                &env,
                members.get("keys").unwrap_or(&Value::Null),
                text(members, "passphrase")?,
                match members.get("plain") {
                    None | Some(Value::Null) => false,
                    Some(Value::Bool(b)) => *b,
                    Some(_) => {
                        return Err(CoreError::Json("\"plain\" must be true or false".into()))
                    }
                },
                text(members, "keyDir")?,
            )
            .map(Value::String),
            "location",
        ),
        Some("vaultPut") => match vault_put(&env, text(members, "did")?.unwrap_or_default()) {
            Ok(answer) => answer,
            Err(why) => json!({ "refusal": why }),
        },
        Some("vaultGet") => match vault_get(
            &env,
            text(members, "did")?.unwrap_or_default(),
            members.get("params").unwrap_or(&Value::Null),
        ) {
            Ok(answer) => answer,
            Err(why) => json!({ "refusal": why }),
        },
        Some("writeIdentityFile") => said(
            write_identity_file(
                text(members, "path")?.unwrap_or_default(),
                text(members, "textB64")?.unwrap_or_default(),
            ),
            "written",
        ),
        Some("vaultForget") => said(
            vault_forget(&env, members.get("params").unwrap_or(&Value::Null)),
            "forgotten",
        ),
        Some("grant") => said(
            grant(&env, text(members, "did")?.unwrap_or_default()),
            "parentCredential",
        ),
        Some("sidecarToken") => said(sidecar_token(&env), "token"),
        _ => {
            return Err(CoreError::Json(
                "fn is \"load\", \"save\", \"grant\", \"sidecarToken\", \"vaultPut\", \
                 \"vaultGet\", \"vaultForget\" or \"writeIdentityFile\""
                    .into(),
            ))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_windows_key_file_others_can_read_is_refused() {
        let me = "S-1-5-21-1-2-3-1001";
        // An access list with one entry: Users (S-1-5-32-545) may read.
        let mut list = vec![2, 0, 0, 0, 1, 0, 0, 0];
        let users = [1u8, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x21, 2, 0, 0];
        list.extend_from_slice(&[0, 0, (8 + users.len()) as u8, 0]);
        list.extend_from_slice(&0x0012_0089u32.to_le_bytes());
        list.extend_from_slice(&users);
        let size = list.len() as u16;
        list[2..4].copy_from_slice(&size.to_le_bytes());
        let said = windows_list_rule("C:\\k.json", me, Some(&list), me).unwrap_err();
        assert!(said.contains("Users (S-1-5-32-545)"), "{said}");
        assert!(
            said.contains("icacls \"C:\\k.json\" /inheritance:r"),
            "{said}"
        );
        assert!(windows_list_rule("C:\\k.json", me, None, me).is_err());
    }

    #[test]
    fn a_key_file_of_another_windows_user_is_refused() {
        let me = "S-1-5-21-1-2-3-1001";
        for owner in [me, "S-1-5-18", "S-1-5-32-544"] {
            assert!(owner_is_trusted(owner, me).is_ok(), "{owner}");
        }
        for owner in ["S-1-5-21-1-2-3-1002", "S-1-1-0", "S-1-5-32-545"] {
            let said = owner_is_trusted(owner, me).unwrap_err();
            assert!(said.contains("belongs to another user"), "{said}");
        }
    }

    /// A host that writes identity files itself (Python on Windows) gets a
    /// file only this user can read or change.
    #[test]
    fn a_host_that_writes_its_own_file_gets_one_only_this_user_can_open() {
        let dir = std::env::temp_dir().join(format!("vouch-write-own-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("did-key-x.json");
        let path_text = path.to_str().unwrap();
        let ask = |path: &str, text: &str| {
            rules(&json!({"fn": "writeIdentityFile", "path": path, "textB64": text})).unwrap()
        };
        assert_eq!(ask(path_text, "e30=")["written"], true);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{}");
        #[cfg(windows)]
        {
            let opened = std::fs::File::open(&path).unwrap();
            let (owner, list) = crate::windows_acl::owner_and_list(&opened).unwrap();
            let me = crate::windows_acl::current_user().unwrap();
            assert_eq!(owner, me);
            assert_eq!(crate::windows_acl::allowed(&list.unwrap()), vec![me]);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Written again, it is replaced whole.
        assert_eq!(ask(path_text, "eyJhIjoxfQ==")["written"], true);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"a\":1}");
        // Only a .json file in a folder that exists, never through a link.
        assert!(ask(dir.join("x.txt").to_str().unwrap(), "e30=")["refusal"].is_string());
        assert!(
            ask(dir.join("no").join("x.json").to_str().unwrap(), "e30=")["refusal"].is_string()
        );
        assert!(ask(path_text, "not base64")["refusal"].is_string());
        #[cfg(unix)]
        {
            let link = dir.join("link.json");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(ask(link.to_str().unwrap(), "e30=")["refusal"].is_string());
            assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"a\":1}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// On Windows a key file that other users can read is refused, as
    /// `chmod 600` refuses it on Unix, and the command the refusal prints
    /// makes it private.
    #[cfg(windows)]
    #[test]
    fn on_windows_a_key_file_others_can_read_is_refused_until_it_is_fixed() {
        let home = std::env::temp_dir().join(format!("vouch-win-read-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        let keys = crate::identity::rules_json(&json!({"fn": "create"})).unwrap()["keys"].clone();
        let env = json!({"USERPROFILE": home.to_str().unwrap(), "VOUCH_VAULT": "none"});
        let ask = |request: Value| {
            let mut request = request;
            request["env"] = env.clone();
            rules(&request).unwrap()
        };
        let saved = ask(json!({"fn": "save", "keys": keys, "plain": true}));
        assert!(saved["location"].is_string(), "{saved}");
        assert_eq!(ask(json!({"fn": "load"}))["keys"], keys);
        let file = std::fs::read_dir(home.join(".vouch").join("keys"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let granted = std::process::Command::new("icacls")
            .arg(&file)
            .arg("/grant")
            .arg("*S-1-5-32-545:R")
            .output()
            .unwrap();
        assert!(granted.status.success(), "{granted:?}");
        let said = ask(json!({"fn": "load"}));
        let refusal = said["refusal"].as_str().unwrap_or_else(|| panic!("{said}"));
        assert!(refusal.contains("Users (S-1-5-32-545)"), "{refusal}");
        let fix = &refusal[refusal.find("icacls").unwrap()..];
        // As typed at a prompt: raw, so no quotes are added around it.
        use std::os::windows::process::CommandExt;
        let fixed = std::process::Command::new("cmd")
            .arg("/C")
            .raw_arg(fix)
            .output()
            .unwrap();
        assert!(fixed.status.success(), "{fix}: {fixed:?}");
        assert_eq!(ask(json!({"fn": "load"}))["keys"], keys);
        let _ = std::fs::remove_dir_all(&home);
    }

    /// On Windows a saved identity is locked by DPAPI, and its file lets in
    /// this user alone, whatever the folder hands down.
    #[cfg(windows)]
    #[test]
    fn on_windows_the_file_is_this_users_alone_and_dpapi_keeps_the_lock() {
        let home = std::env::temp_dir().join(format!("vouch-win-vault-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        let home_text = home.to_str().unwrap().to_string();
        let keys = crate::identity::rules_json(&json!({"fn": "create"})).unwrap()["keys"].clone();
        let env = json!({"USERPROFILE": home_text, "VOUCH_VAULT": "dpapi"});
        let ask = |request: Value| {
            let mut request = request;
            request["env"] = env.clone();
            rules(&request).unwrap()
        };
        let saved = ask(json!({"fn": "save", "keys": keys}));
        assert!(
            saved["location"].as_str().unwrap().contains("DPAPI"),
            "{saved}"
        );
        let dir = home.join(".vouch").join("keys");
        let file = std::fs::read_dir(&dir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let data: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        assert_eq!(data["kdf"]["params"]["vault"], "dpapi");
        let opened = std::fs::File::open(&file).unwrap();
        let (owner, list) = crate::windows_acl::owner_and_list(&opened).unwrap();
        drop(opened);
        let me = crate::windows_acl::current_user().unwrap();
        assert_eq!(owner, me);
        assert_eq!(crate::windows_acl::allowed(&list.unwrap()), vec![me]);
        assert_eq!(ask(json!({"fn": "load"}))["keys"], keys);
        // The wrapped lock of another identity does not open it.
        let other = crate::identity::rules_json(&json!({"fn": "create"})).unwrap()["keys"].clone();
        let mut other_env = env.clone();
        let elsewhere = home.join("other");
        other_env["USERPROFILE"] = json!(elsewhere.to_str().unwrap());
        let mut request = json!({"fn": "save", "keys": other});
        request["env"] = other_env;
        rules(&request).unwrap();
        let other_file = std::fs::read_dir(elsewhere.join(".vouch").join("keys"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let other_data: Value =
            serde_json::from_str(&std::fs::read_to_string(other_file).unwrap()).unwrap();
        let mut swapped = data.clone();
        swapped["kdf"] = other_data["kdf"].clone();
        std::fs::write(&file, serde_json::to_string(&swapped).unwrap()).unwrap();
        let said = ask(json!({"fn": "load"}));
        assert!(
            said["refusal"].as_str().unwrap().contains("DPAPI"),
            "{said}"
        );
        let _ = std::fs::remove_dir_all(&home);
    }
}
