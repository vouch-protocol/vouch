//! Changing a server's revoked list on disk, the way `vouch revoke` does.
//! Native builds only, behind the `revoked-file` feature.
//!
//! [`crate::revoked_list`] decides what a list is and writes its text. This
//! file finds the list, takes the locks, reads it, and puts the new text in
//! its place. Python's `vouch.policy._revoked.change` does the same, and the
//! two write the same bytes (test-vectors/revoked-list-edit).
//!
//! - The policy's folder is locked while the change is made, and the list's
//!   folder too when it is another one: the operating system's lock
//!   (`flock`) on the folder, the one Python takes. So two programs, in any
//!   language, never work from the same old list.
//! - The new text takes the old one's place in one step (a new file, then a
//!   rename), with the old file's owner and permissions.
//! - A list or a policy that another user may change is refused, and so is a
//!   link that leads nowhere.
//! - The first time a policy gets a list, it is made to name it
//!   (`checks.revokedList`). A list that is deleted afterwards then refuses
//!   every call, and never quietly lets them in.
//!
//! Status-list slots on the computer that gave a grant stay with the
//! terminal command `vouch revoke` there.
//!
//! One JSON entry point, [`rules_json_text`]: `{"fn": "revoke" | "unrevoke" |
//! "revoked", ...}`. A refusal is an answer: `{"error": text}`.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::error::{CoreError, Result};
use crate::lock_owner::{self, Owner};
use crate::revoked_list;
use crate::revoking::{self, DEFAULT_NAME, IN_MEMORY};
use crate::rule_request::{object, rule_from, Rule};

/// The largest policy or list read, in bytes.
const MAX_FILE_BYTES: u64 = 1024 * 1024;

/// The largest grant file read, in bytes (as `MAX_GRANT_FILE_BYTES` in
/// Python).
const MAX_GRANT_FILE_BYTES: u64 = 1024 * 1024 + 64 * 1024;

/// How long a change waits for another one on the same folder.
const LOCK_SECONDS: u64 = 10;

/// The request's text to an answer. See the module's notes.
pub fn rules_json_text(request: String) -> Result<Value> {
    rules_json(&crate::rule_request::read_json_text(&request)?)
}

/// `{"fn": "revoke" | "unrevoke", "policy": file | null, "list": name |
/// null, "what": DID or grant (an object, or a chain), "grantFile": the path of a
/// grant's file (in place of `what`), "new":
/// bool, "now": time, "undoCall": text, "redoCall": text}` to `{"stopped",
/// "entry", "path", "changed", "first", "byHand", "undo", "message"}`.
/// `path` and `undo` are null when nothing had to be done: a grant that
/// ended already.
///
/// `{"fn": "revoked", "policy", "list"}` to `{"path", "entries"}`.
///
/// `lockText` and `lockClear` are for Python, which makes the lock file
/// itself.
///
/// `policy` is the server's policy file. Without one, `list` names the list
/// (from the working folder when it is not a full path); without both, the
/// policy is in memory and there is no list. `undoCall` and `redoCall` are
/// how the caller's language writes the call that undoes or redoes this one,
/// with `{}` where the DID or digest goes; by default the terminal command.
pub fn rules_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    rule_from(RULES, request)?(request)
}

/// Every rule here, by its name in `fn`. This is the one list of them.
const RULES: &[(&str, Rule)] = &[
    ("revoke", |request| changed_json(request, false)),
    ("unrevoke", |request| changed_json(request, true)),
    ("revoked", listed_json),
    ("lockText", lock_text_json),
    ("lockClear", lock_clear_json),
];

/// `{"fn": "lockText", "flock": bool}` to `{"text"}`: what this program
/// writes in the lock file it makes ([`LOCK_NAME`]). Python makes the file
/// itself. `flock`: it holds the system's lock on the folder.
fn lock_text_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "flock"])?;
    Ok(json!({ "text": lock_owner::lock_text(flock_of(members)?) }))
}

/// Whether the caller holds the system's lock on the folder.
fn flock_of(members: &serde_json::Map<String, Value>) -> Result<bool> {
    members
        .get("flock")
        .and_then(Value::as_bool)
        .ok_or_else(|| CoreError::Json("\"flock\" must be true or false".into()))
}

/// `{"fn": "lockClear", "path", "flock": bool}` to `{"cleared": bool, "hint":
/// text}`: take the lock file at `path` away when its program has ended. When
/// it has not, `hint` is what a refusal says about it, empty when there is
/// nothing to add.
fn lock_clear_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "path", "flock"])?;
    let flock = flock_of(members)?;
    let path = Path::new(members.get("path").and_then(Value::as_str).unwrap_or(""));
    if path.file_name() != Some(LOCK_NAME.as_ref()) {
        return Err(CoreError::Json(format!(
            "\"path\" must be a lock file, named {LOCK_NAME}"
        )));
    }
    let cleared = clear_if_left_behind(path, flock);
    let hint = match cleared {
        true => String::new(),
        false => lock_owner::left_hint(path, flock),
    };
    Ok(json!({ "cleared": cleared, "hint": hint }))
}

/// The names a request may hold.
const MEMBERS: &[&str] = &[
    "fn",
    "policy",
    "list",
    "what",
    "grantFile",
    "new",
    "now",
    "undoCall",
    "redoCall",
];

/// Where the request says the list is.
fn place_of(request: &Value) -> Result<Place> {
    let members = object(request, MEMBERS)?;
    let text = |name: &str| members.get(name).and_then(Value::as_str);
    Ok(Place {
        policy: text("policy").map(PathBuf::from),
        named: text("list").map(str::to_string),
    })
}

fn changed_json(request: &Value, undo: bool) -> Result<Value> {
    let place = place_of(request)?;
    let now = match request.get("now").and_then(Value::as_str) {
        Some(now) => crate::time::parse_protocol_time_ns(now)?,
        None => system_now_ns(),
    };
    Ok(revoking::answer(change(&place, request, undo, now)))
}

fn listed_json(request: &Value) -> Result<Value> {
    Ok(revoking::answer(revoked(&place_of(request)?)))
}

/// Where the list is: the policy's file, and the name the caller gave.
struct Place {
    policy: Option<PathBuf>,
    named: Option<String>,
}

type Answer = core::result::Result<Value, String>;

/// The entry for what the request names. A grant file, given as
/// `grantFile`, is read here: text in `what` is never a file. `policy_text`
/// gives the keys a grant's signature is checked with.
fn entry_for(request: &Value, undo: bool, now: &str, policy_text: Option<&str>) -> Answer {
    let mut asked = json!({
        "what": request.get("what").cloned().unwrap_or(Value::Null), "undo": undo, "now": now,
        "undoCall": request.get("undoCall"), "redoCall": request.get("redoCall"),
        "policyText": policy_text,
    });
    match (request.get("grantFile"), request.get("what")) {
        (None | Some(Value::Null), _) => {}
        (Some(Value::String(file)), None | Some(Value::Null)) => {
            asked["what"] = read_grant_file(file)?;
            asked["shown"] = json!(file);
        }
        (Some(Value::String(_)), Some(_)) => {
            return Err("give what or grantFile, not both".into());
        }
        (Some(_), _) => return Err("grantFile must be the path of a grant's file".into()),
    }
    revoking::entry_json(&asked)
}

fn read_grant_file(file: &str) -> core::result::Result<Value, String> {
    let unreadable = |why: String| format!("Error reading {file}: {why}");
    let mut bytes = Vec::new();
    File::open(file)
        .and_then(|f| f.take(MAX_GRANT_FILE_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|e| unreadable(io_words(&e)))?;
    if bytes.len() as u64 > MAX_GRANT_FILE_BYTES {
        return Err(unreadable(
            "the file is too large to be a grant or a grant chain".into(),
        ));
    }
    let text = String::from_utf8(bytes).map_err(|_| unreadable("it is not UTF-8 text".into()))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let value = crate::authority_state::parse_json_no_duplicates(text)
        .map_err(|_| unreadable("it is not JSON".into()))?;
    let empty = match &value {
        Value::Object(o) => o.is_empty(),
        Value::Array(a) => a.is_empty(),
        _ => true,
    };
    if empty {
        return Err(unreadable(
            "it is not a grant (a JSON object) or a grant chain (a JSON list)".into(),
        ));
    }
    Ok(value)
}

// ---------------------------------------------------------------------------
// The change
// ---------------------------------------------------------------------------

fn change(place: &Place, request: &Value, undo: bool, now: i128) -> Answer {
    let at = crate::issuance::format_protocol_time(now).map_err(|e| e.to_string())?;
    // Read once before the locks, for the keys it pins. What is changed is
    // read again under them.
    let pinned = match &place.policy {
        Some(policy) => Some(policy_document(policy)?.1),
        None => None,
    };
    let ready = entry_for(request, undo, &at, pinned.as_deref())?;
    if !ready["ended"].is_null() {
        return Ok(json!({
            "stopped": ready["name"], "entry": ready["entry"], "path": null, "changed": false,
            "first": false, "byHand": null, "undo": null, "message": ready["ended"],
        }));
    }
    let mut asked = json!({
        "entry": ready["entry"], "name": ready["name"], "undo": undo, "now": at,
        "new": request.get("new").and_then(Value::as_bool).unwrap_or(false),
        "undoCall": request.get("undoCall"), "redoCall": request.get("redoCall"),
    });
    let mut beside = None;
    let (path, policy, locks) = match (&place.policy, &place.named) {
        (Some(policy), _) => {
            let policy_lock = one_at_a_time(policy)?;
            let (named, text) = policy_document(policy)?;
            let path = folder_of(policy).join(named.as_deref().unwrap_or(DEFAULT_NAME));
            let next_to = folder_of(policy).join(DEFAULT_NAME);
            if named.is_some() && next_to.is_file() && real_path(&next_to) != real_path(&path) {
                // A list the policy named before, which no longer counts.
                beside = Some(next_to);
            }
            let beside = named.as_deref().is_none_or(|n| !Path::new(n).is_absolute());
            refuse_mounted_alone(beside, policy, &path)?;
            let list_folder = parent_of(&real_path(&path));
            let mut locks = vec![policy_lock];
            if list_folder != folder_of(policy) {
                if !is_there(&list_folder)? {
                    if !asked["new"].as_bool().unwrap_or(false) {
                        return Err(revoking::gone(&path.display().to_string()));
                    }
                    fs::create_dir_all(&list_folder)
                        .map_err(|e| cannot_change(&list_folder, &e))?;
                }
                locks.push(one_at_a_time(&path)?);
            }
            asked["named"] = json!(named.is_some());
            if named.is_none() {
                asked["policy"] = json!(text);
            }
            asked["policyFile"] = json!(policy.display().to_string());
            (path, Some(policy.clone()), locks)
        }
        (None, Some(named)) => {
            let path =
                std::path::absolute(named).map_err(|e| cannot_change(Path::new(named), &e))?;
            let lock = one_at_a_time(&path)?;
            asked["named"] = json!(true);
            (path, None, vec![lock])
        }
        (None, None) => return Err(IN_MEMORY.into()),
    };
    refuse_open_folder(&parent_of(&real_path(&path)))?;
    let (there, list) = list_state(&path)?;
    asked["path"] = json!(path.display().to_string());
    asked["there"] = json!(there);
    asked["list"] = json!(list);
    let plan = revoking::change_json(&asked)?;
    if let Some(text) = plan["list"].as_str() {
        replace_text(&path, text, policy.as_deref(), &locks)?;
    }
    let mut by_hand = plan["byHand"].as_str().map(str::to_string);
    if let (Some(text), Some(policy)) = (plan["policy"].as_str(), &policy) {
        if let Err(why) = replace_text(policy, text, None, &locks) {
            by_hand = Some(why);
        }
    }
    let mut message = revoking::with_by_hand(
        plan["message"].as_str().unwrap_or_default(),
        by_hand.as_deref(),
    );
    if let (true, Some(beside)) = (undo, &beside) {
        // Else the next start would call it one that is let in by mistake.
        if take_off_too(beside, &ready["entry"], policy.as_deref(), &locks) {
            message += &match plan["changed"].as_bool().unwrap_or(false) {
                true => format!(
                    "\n   Taken off {} too, which this server does not read any more.",
                    beside.display()
                ),
                false => format!(
                    "\n   Taken off {}, which this server does not read.",
                    beside.display()
                ),
            };
        }
    }
    Ok(json!({
        "stopped": ready["name"], "entry": ready["entry"], "path": path.display().to_string(),
        "changed": plan["changed"], "first": plan["first"], "byHand": by_hand,
        "undo": plan["undo"], "message": message,
    }))
}

/// Take `entry` off the list next to the policy, which the policy no longer
/// names. Whether it was there and is gone now. A list there that cannot be
/// read or written is left as it is: the one that counts is done.
fn take_off_too(beside: &Path, entry: &Value, like: Option<&Path>, locks: &[Locked]) -> bool {
    let Some(entry) = entry.as_object() else {
        return false;
    };
    let Ok(("file", Some(text))) = list_state(beside) else {
        return false;
    };
    let Ok(edited) = revoked_list::edit_text(Some(&text), entry, true, system_now_ns()) else {
        return false;
    };
    edited.changed && replace_text(beside, &edited.text, like, locks).is_ok()
}

/// Refuse a list in a folder other users may change: they could put a list
/// of their own in its place.
fn refuse_open_folder(folder: &Path) -> core::result::Result<(), String> {
    #[cfg(unix)]
    if let Ok(info) = fs::metadata(folder) {
        if others_can_write(&info) {
            let name = folder.display().to_string();
            return Err(format!(
                "{name}: other users can change files in this folder, so the revoked list in \
                 it cannot be trusted. To fix it, run: chmod go-w {}",
                shell_word(&name)
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = folder;
    Ok(())
}

/// `("file", text)`, `("none", None)`, or `("link", None)` for a link that
/// leads nowhere.
fn list_state(path: &Path) -> core::result::Result<(&'static str, Option<String>), String> {
    match read_own_file(path, "revoked list")? {
        Some(bytes) => String::from_utf8(bytes)
            .map(|text| ("file", Some(text)))
            .map_err(|_| format!("{}: the revoked list is not UTF-8 text", path.display())),
        None if is_there(path)? => Ok(("link", None)),
        None => Ok(("none", None)),
    }
}

/// `{"path", "entries"}`: what the list holds.
fn revoked(place: &Place) -> Answer {
    let (path, named) = match (&place.policy, &place.named) {
        (Some(policy), _) => {
            let (named, _) = policy_document(policy)?;
            let path = folder_of(policy).join(named.as_deref().unwrap_or(DEFAULT_NAME));
            (path, named.is_some())
        }
        (None, Some(named)) => (
            std::path::absolute(named).map_err(|e| cannot_change(Path::new(named), &e))?,
            true,
        ),
        (None, None) => return Err(IN_MEMORY.into()),
    };
    let shown = path.display().to_string();
    let entries = match list_state(&path)? {
        ("file", Some(text)) => revoked_list::read_entries(&text)
            .map_err(|e| format!("{shown}: the revoked list cannot be used: {e}"))?,
        ("link", _) => {
            return Err(format!(
                "{shown} is a link that leads nowhere. Put back the file it leads to: it says \
                 who is stopped"
            ))
        }
        _ if named => return Err(revoking::gone(&shown)),
        _ => Vec::new(),
    };
    Ok(json!({ "path": shown, "entries": entries }))
}

/// The list the policy names, and the policy's text. It must load as a
/// policy, and be JSON: a YAML policy is changed with `vouch revoke`.
fn policy_document(policy: &Path) -> core::result::Result<(Option<String>, String), String> {
    let shown = policy.display().to_string();
    let ending = policy.extension().unwrap_or_default().to_ascii_lowercase();
    if ending == "yaml" || ending == "yml" {
        return Err(format!(
            "{shown} is YAML, which only the terminal command changes: vouch revoke --policy {}",
            shell_word(&shown)
        ));
    }
    let bytes = read_own_file(policy, "policy file")?.ok_or_else(|| {
        format!(
            "{shown}: there is no such file. To make it: vouch policy init {} --root \
             yourcompany.com",
            shell_word(&shown)
        )
    })?;
    let text = String::from_utf8(bytes)
        .map_err(|_| format!("{shown}: the policy file is not UTF-8 text"))?;
    let loaded = crate::policy::load(&text, &shown).map_err(|errors| match errors.is_empty() {
        true => "the policy did not load".to_string(),
        false => errors.join("; "),
    })?;
    Ok((loaded.checks.revoked_list.clone(), text))
}

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

/// The folder of the file a link leads to.
pub(crate) fn folder_of(file: &Path) -> PathBuf {
    parent_of(&real_path(file))
}

fn parent_of(path: &Path) -> PathBuf {
    path.parent()
        .map_or_else(|| PathBuf::from("/"), Path::to_path_buf)
}

/// `os.path.realpath`: the path with every link followed, also when the end
/// of it is not there.
pub(crate) fn real_path(path: &Path) -> PathBuf {
    if let Ok(real) = path.canonicalize() {
        return real;
    }
    let mut at = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    for _ in 0..40 {
        match fs::read_link(&at) {
            Ok(target) => at = parent_of(&at).join(target),
            Err(_) => break,
        }
    }
    match (at.parent(), at.file_name()) {
        (Some(parent), Some(name)) => real_path(parent).join(name),
        _ => at,
    }
}

/// Whether anything is at `path`, a link that leads nowhere included. A
/// folder this user may not look into is an error: what is there is not
/// known.
fn is_there(path: &Path) -> core::result::Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => Ok(false),
        Err(e) => Err(format!(
            "cannot look at {}: {}",
            path.display(),
            io_words(&e)
        )),
    }
}

/// The file that keeps changes to one folder apart, in every language: the
/// TypeScript SDK in Node cannot take the operating system's lock, and on
/// Windows nobody can.
pub const LOCK_NAME: &str = ".vouch-revoked.lock";

/// A lock file older than this that names no program, or a new file older
/// than this, was left by a change that never ended: a change takes
/// milliseconds.
const LOCK_STALE: Duration = Duration::from_secs(60);

/// A lock file younger than this is never taken away, even when its program
/// has ended.
const LOCK_MIN_AGE: Duration = Duration::from_secs(2);

/// The system's lock (`flock`) on a folder, let go when this is dropped.
/// Closing the folder is not enough: a child forked meanwhile has it open
/// too, and would keep the lock for as long as it runs.
pub(crate) struct Flock(pub(crate) File);

impl Drop for Flock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// The locks on a folder, let go when this is dropped: first the lock file,
/// then the operating system's (`flock`, where there is one). In that order,
/// because the file says that its program holds the other.
pub(crate) struct Locked {
    folder: Option<Flock>,
    file: Option<(PathBuf, String)>,
}

impl Locked {
    /// Refuses when the lock file is not this change's any more. Asked just
    /// before a new file takes the old one's place.
    pub(crate) fn still_ours(&self) -> core::result::Result<(), String> {
        let Some((file, ours)) = &self.file else {
            return Ok(());
        };
        still_ours(file, ours)
    }
}

/// Refuses when the lock file at `file` does not hold `ours` any more.
pub(crate) fn still_ours(file: &Path, ours: &str) -> core::result::Result<(), String> {
    match fs::read_to_string(file) {
        Ok(text) if text == ours => Ok(()),
        _ => Err(format!(
            "the lock {} was taken away while this change was made. Nothing was changed. \
             Try again",
            file.display()
        )),
    }
}

/// How long letting go of a lock file is tried again on Windows, where a
/// program that looks at it can keep it for a moment.
const RELEASE_WAIT: Duration = Duration::from_secs(2);

impl Drop for Locked {
    fn drop(&mut self) {
        if let Some((file, ours)) = &self.file {
            let_go(file, ours);
        }
        drop(self.folder.take());
    }
}

/// Take away a lock file that still holds `ours`: any other is another
/// change's.
pub(crate) fn let_go(lock: &Path, ours: &str) {
    let until = Instant::now() + RELEASE_WAIT;
    loop {
        let done = match fs::read_to_string(lock) {
            Ok(text) if text != ours => return,
            Ok(_) => fs::remove_file(lock),
            Err(e) => Err(e),
        };
        match done {
            Err(e) if cfg!(windows) && e.kind() != ErrorKind::NotFound => {}
            _ => return,
        }
        if Instant::now() >= until {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Hold the folder of `file` while the change is made: `flock` on the
/// folder, as Python's `one_at_a_time` takes it, and then the lock file in
/// it ([`LOCK_NAME`]), which Python and Node take too. Waits at most
/// [`LOCK_SECONDS`].
pub(crate) fn one_at_a_time(file: &Path) -> core::result::Result<Locked, String> {
    one_at_a_time_within(file, Duration::from_secs(LOCK_SECONDS))
}

/// [`one_at_a_time`], waiting at most `wait` for another program to let go.
pub(crate) fn one_at_a_time_within(
    file: &Path,
    wait: Duration,
) -> core::result::Result<Locked, String> {
    let folder = folder_of(file);
    let until = Instant::now() + wait;
    let lock = folder.join(LOCK_NAME);
    let busy = |hint: String| {
        format!(
            "another program keeps the folder {} locked. Nothing was changed. Try again \
             when it is done{hint}",
            folder.display()
        )
    };
    let mut held = Locked {
        folder: None,
        file: None,
    };
    // No such folder, or not readable: what follows says so.
    if let (true, Ok(opened)) = (cfg!(unix), File::open(&folder)) {
        held.folder = loop {
            match opened.try_lock() {
                Ok(()) => break Some(Flock(opened)),
                Err(std::fs::TryLockError::Error(_)) => break None, // no locks there
                Err(std::fs::TryLockError::WouldBlock) => {}
            }
            if Instant::now() >= until {
                return Err(busy(String::new())); // its program runs
            }
            std::thread::sleep(Duration::from_millis(50));
        };
    }
    let flock = held.folder.is_some();
    let ours = lock_owner::lock_text(flock);
    loop {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&lock) {
            Ok(mut made) => {
                if let Err(e) = made.write_all(ours.as_bytes()) {
                    drop(made);
                    // A full disk: take away what was written of it.
                    if fs::read_to_string(&lock).is_ok_and(|text| ours.starts_with(&text)) {
                        let _ = fs::remove_file(&lock);
                    }
                    return Err(cannot_change(&folder, &e));
                }
                held.file = Some((lock, ours));
                return Ok(held);
            }
            Err(e) => match after_failing(&e, &folder) {
                Next::Clear => {}
                Next::GoOn => return Ok(held),
                Next::Wait => {
                    if Instant::now() >= until {
                        return Err(busy(lock_owner::left_hint(&lock, flock)));
                    }
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                }
                Next::Refuse => return Err(cannot_change(&folder, &e)),
            },
        }
        if !clear_if_left_behind(&lock, flock) {
            if Instant::now() >= until {
                return Err(busy(lock_owner::left_hint(&lock, flock)));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// What to do when the lock file could not be made.
#[derive(Debug, PartialEq, Eq)]
enum Next {
    /// One is there: take it away when it was left behind, or wait.
    Clear,
    /// Go on with no lock file: what follows says why nothing can change.
    GoOn,
    /// Wait, as for a lock that is held.
    Wait,
    /// Refuse the change.
    Refuse,
}

/// What to do after making the lock file in `folder` failed with `e`. It
/// goes on with no lock file only when the folder is not there, or (with
/// `flock` held) when this user may not write it, so can change nothing in
/// it. Access denied otherwise, or a busy file system, is waited out like a
/// lock that is held: on Windows a lock file being let go refuses access for
/// a moment. Anything else refuses.
fn after_failing(e: &std::io::Error, folder: &Path) -> Next {
    match e.kind() {
        ErrorKind::AlreadyExists => Next::Clear,
        ErrorKind::NotFound | ErrorKind::NotADirectory => Next::GoOn,
        ErrorKind::PermissionDenied if !writable(folder) => Next::GoOn,
        ErrorKind::PermissionDenied => Next::Wait,
        _ if e.raw_os_error() == Some(EBUSY) => Next::Wait,
        _ => Next::Refuse,
    }
}

/// `EBUSY`, the same number on Linux, macOS and the BSDs; on Windows the
/// number means nothing else.
const EBUSY: i32 = 16;

/// Whether this user may write in `folder`. Only Unix asks; Windows says
/// yes, so access denied there is always waited out.
fn writable(folder: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        extern "C" {
            fn access(path: *const core::ffi::c_char, mode: i32) -> i32;
        }
        let Ok(name) = std::ffi::CString::new(folder.as_os_str().as_bytes()) else {
            return true;
        };
        // SAFETY: the name ends in a zero byte and lives for the call.
        unsafe { access(name.as_ptr(), 2) == 0 } // W_OK
    }
    #[cfg(not(unix))]
    {
        let _ = folder;
        true
    }
}

/// Take away a lock file whose change ended without letting go. Its program
/// has ended, as far as [`crate::lock_owner`] can tell; or it names no
/// program and is older than [`LOCK_STALE`]; or it had no `flock`, nobody
/// here can ask about it, and the file is older than
/// [`lock_owner::LOCK_PASSES`]. Never one whose program runs, however old the
/// file is, and never one younger than [`LOCK_MIN_AGE`]. `flock`: the caller
/// holds the system's lock on the folder. The file is renamed first; when
/// what was renamed is not what was judged, it is put back and this waits.
/// Whether the lock may be tried again at once.
pub(crate) fn clear_if_left_behind(lock: &Path, flock: bool) -> bool {
    let info = match fs::symlink_metadata(lock) {
        Ok(info) => info,
        Err(e) if e.kind() == ErrorKind::NotFound => return true, // gone already
        Err(_) => return false,
    };
    let text = match fs::read_to_string(lock) {
        Ok(text) => text,
        Err(e) if e.kind() == ErrorKind::NotFound => return true,
        Err(_) => return false, // being let go: wait
    };
    // None when the clock was set back since it was made.
    let age = info.modified().ok().and_then(|at| at.elapsed().ok());
    if age.is_some_and(|age| age < LOCK_MIN_AGE) {
        return false;
    }
    let left_behind = match lock_owner::owner_of(lock, &text, flock) {
        Owner::Gone => true,
        Owner::Unnamed => age.is_some_and(|age| age > LOCK_STALE),
        Owner::Unknown { passes: true } => age.is_some_and(|age| age > lock_owner::LOCK_PASSES),
        Owner::Running | Owner::Unknown { passes: false } => false,
    };
    if !left_behind {
        return false;
    }
    let mut random = [0u8; 8];
    if getrandom::getrandom(&mut random).is_err() {
        return false;
    }
    let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let name = lock
        .file_name()
        .map_or_else(|| LOCK_NAME.into(), |n| n.to_string_lossy().into_owned());
    let aside = lock.with_file_name(format!("{name}.{hex}.stale"));
    match fs::rename(lock, &aside) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => return true, // moved first
        Err(_) => return false,
    }
    let moved = fs::read_to_string(&aside).ok();
    if moved.as_ref().is_some_and(|moved| *moved != text) {
        // Another change's lock: put it back, and wait for it.
        let _ = fs::hard_link(&aside, lock); // not when a new one is there
        let _ = fs::remove_file(&aside);
        return false;
    }
    let _ = fs::remove_file(&aside);
    true
}

/// Read a file only this user (or root) can change. None when it is not
/// there. As `read_own_file` in vouch/policy/_file.py.
pub(crate) fn read_own_file(
    file: &Path,
    kind: &str,
) -> core::result::Result<Option<Vec<u8>>, String> {
    let shown = file.display();
    let unreadable =
        |why: &dyn std::fmt::Display| format!("{shown}: cannot read the {kind} ({why})");
    let not_a_file = || unreadable(&"not a regular file");
    // Looked at first, because opening a pipe waits for whoever writes to it.
    match fs::metadata(file) {
        Ok(info) if !info.is_file() => return Err(not_a_file()),
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(unreadable(&e.kind())),
    }
    let opened = match File::open(file) {
        Ok(opened) => opened,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(unreadable(&e.kind())),
    };
    // What counts is the file that is open now.
    let info = opened.metadata().map_err(|e| unreadable(&e.kind()))?;
    if !info.is_file() {
        return Err(not_a_file());
    }
    let changed_by = |who: String| format!("{shown}: {kind} can be changed by other users ({who})");
    if owned_by_another(&info) {
        return Err(changed_by("it belongs to another user".into()));
    }
    if others_can_write(&info) {
        let name = shell_word(&shown.to_string());
        return Err(changed_by(format!("to fix it, run: chmod go-w {name}")));
    }
    let mut bytes = Vec::new();
    opened
        .take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| unreadable(&e.kind()))?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(format!("{shown}: {kind} is larger than 1 MiB"));
    }
    Ok(Some(bytes))
}

/// Write `text` in place of `file` in one step. A link is followed to the
/// file it names, and the owner and permissions stay. A new file gets those
/// of `like`. Refuses when one of `locks` is not ours any more. As
/// `replace_text` in vouch/policy/_edit.py.
fn replace_text(
    file: &Path,
    text: &str,
    like: Option<&Path>,
    locks: &[Locked],
) -> core::result::Result<(), String> {
    let real = real_path(file);
    let folder = parent_of(&real);
    let name = real
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let old = match fs::metadata(&real) {
        Ok(info) => Some(info),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            create_private_folder(&folder)?;
            like.and_then(|like| fs::metadata(like).ok())
        }
        Err(e) => return Err(cannot_change(file, &e)),
    };
    // What a killed change left: its exact name, and old.
    if cfg!(unix) {
        if let Ok(entries) = fs::read_dir(&folder) {
            for entry in entries.flatten() {
                let left = entry.file_name().to_string_lossy().into_owned();
                // A young one may be a change at work in another language.
                let old = entry
                    .metadata()
                    .ok()
                    .and_then(|info| info.modified().ok())
                    .and_then(|at| at.elapsed().ok())
                    .is_some_and(|age| age > LOCK_STALE);
                if old && is_left_over(&left, &name) {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }
    let mut random = [0u8; 8];
    getrandom::getrandom(&mut random).map_err(|_| "no random bytes for a file name".to_string())?;
    let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let temporary = folder.join(format!("{name}.{hex}.tmp"));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    // Its name means nothing to anybody. The folder is what does not let us in.
    let mut handle = options
        .open(&temporary)
        .map_err(|e| cannot_change(&folder, &e))?;
    let written = (|| -> core::result::Result<(), String> {
        if let Some(old) = &old {
            keep_owner(&handle, file, old)?;
        }
        handle
            .write_all(text.as_bytes())
            .map_err(|e| cannot_change(file, &e))?;
        handle.sync_all().map_err(|e| cannot_change(file, &e))?;
        locks.iter().try_for_each(Locked::still_ours)?;
        fs::rename(&temporary, &real).map_err(|e| cannot_change(file, &e))
    })();
    if written.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    written
}

fn is_left_over(entry: &str, name: &str) -> bool {
    let Some(rest) = entry.strip_prefix(name).and_then(|r| r.strip_prefix('.')) else {
        return false;
    };
    let Some(hex) = rest.strip_suffix(".tmp") else {
        return false;
    };
    hex.len() == 16 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn create_private_folder(folder: &Path) -> core::result::Result<(), String> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(folder)
        .map_err(|e| cannot_change(folder, &e))
}

#[cfg(unix)]
fn keep_owner(handle: &File, file: &Path, old: &Metadata) -> core::result::Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let new = handle.metadata().map_err(|e| cannot_change(file, &e))?;
    if (new.uid(), new.gid()) != (old.uid(), old.gid())
        && std::os::unix::fs::fchown(handle, Some(old.uid()), Some(old.gid())).is_err()
    {
        return Err(format!(
            "{} belongs to another user or group, which this user cannot keep. Run the command \
             as the file's owner",
            file.display()
        ));
    }
    handle
        .set_permissions(fs::Permissions::from_mode(old.mode() & 0o7777))
        .map_err(|e| cannot_change(file, &e))
}

#[cfg(not(unix))]
fn keep_owner(_handle: &File, _file: &Path, _old: &Metadata) -> core::result::Result<(), String> {
    Ok(())
}

/// What the terminal says when a file cannot be changed.
fn cannot_change(where_: &Path, e: &std::io::Error) -> String {
    format!("cannot change {}: {}", where_.display(), io_words(e))
}

/// The words of an error from the system, as Python's `strerror` has them:
/// "Permission denied", without "(os error 13)".
fn io_words(e: &std::io::Error) -> String {
    let text = e.to_string();
    match text.rfind(" (os error ") {
        Some(at) => text[..at].to_string(),
        None => text,
    }
}

/// The policy or its list when a container has only that file and not its
/// folder: a change would be lost with the container.
fn refuse_mounted_alone(
    beside: bool,
    policy: &Path,
    list: &Path,
) -> core::result::Result<(), String> {
    let Ok(mounts) = fs::read_to_string("/proc/self/mountinfo") else {
        return Ok(()); // not Linux
    };
    let mounted: Vec<String> = mounts
        .lines()
        .filter_map(|line| line.split(' ').nth(4))
        .map(unescaped)
        .collect();
    let files = match beside {
        true => vec![policy, list],
        false => vec![list],
    };
    for file in files {
        let real = real_path(file).display().to_string();
        if mounted.contains(&real) {
            return Err(format!(
                "{real} is mounted here by itself, so a change would be lost with this \
                 container. Run vouch revoke where that file comes from, and mount its whole \
                 folder into the container"
            ));
        }
    }
    Ok(())
}

/// A folder as mountinfo writes it (`\040` is a space).
fn unescaped(mount: &str) -> String {
    let bytes = mount.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let octal = bytes
            .get(i + 1..i + 4)
            .filter(|d| d.iter().all(|b| (b'0'..=b'7').contains(b)));
        match (bytes[i], octal) {
            (b'\\', Some(d)) => {
                out.push((d[0] - b'0') * 64 + (d[1] - b'0') * 8 + (d[2] - b'0'));
                i += 4;
            }
            (b, _) => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A name as a shell reads it.
pub(crate) fn shell_word(name: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c);
    match name.chars().all(plain) {
        true => name.into(),
        false => format!("'{}'", name.replace('\'', r#"'"'"'"#)),
    }
}

/// Whether a file belongs to a user other than this one and root.
#[cfg(unix)]
pub(crate) fn owned_by_another(info: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: it takes nothing, touches no memory and never fails.
    let me = unsafe { geteuid() };
    info.uid() != 0 && info.uid() != me
}

/// Whether a user other than the file's owner and root may write to it.
#[cfg(unix)]
pub(crate) fn others_can_write(info: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    let names = |file| fs::read_to_string(file).unwrap_or_default();
    let by_group = |uid, gid| !own_group(uid, gid, &names("/etc/passwd"), &names("/etc/group"));
    info.mode() & 0o002 != 0 || info.mode() & 0o020 != 0 && by_group(info.uid(), info.gid())
}

/// The mode of a file does not hold the access rules here.
#[cfg(not(unix))]
pub(crate) fn owned_by_another(_info: &Metadata) -> bool {
    false
}

#[cfg(not(unix))]
pub(crate) fn others_can_write(_info: &Metadata) -> bool {
    false
}

/// Whether a group is this user's own: their main group, with nobody else in
/// it. When the two lists do not say, it is not.
#[cfg(unix)]
pub(crate) fn own_group(uid: u32, gid: u32, passwd: &str, group: &str) -> bool {
    let users: Vec<(&str, u32)> = passwd
        .lines()
        .filter_map(|line| {
            let mut parts = line.split(':');
            let (name, _, id, main) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
            (main.parse() == Ok(gid)).then_some((name, id.parse().ok()?))
        })
        .collect();
    let Some((owner, _)) = users.iter().find(|(_, id)| *id == uid) else {
        return false;
    };
    let mut lists = group
        .lines()
        .map(|line| line.split(':').collect::<Vec<_>>())
        .filter(|parts| parts.len() >= 4 && parts[2].parse() == Ok(gid))
        .peekable();
    users.iter().all(|(_, id)| *id == uid)
        && lists.peek().is_some()
        && lists.all(|parts| {
            let mut members = parts[3].split(',').map(str::trim);
            members.all(|member| member.is_empty() || member == *owner)
        })
}

fn system_now_ns() -> i128 {
    use std::time::{SystemTime, UNIX_EPOCH};
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(after) => after.as_nanos() as i128,
        Err(before) => -(before.duration().as_nanos() as i128),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// A forked child has the folder open too, as a second handle on it does.
    #[cfg(unix)]
    #[test]
    fn a_lock_that_is_let_go_is_free_whoever_has_the_folder_open() {
        let folder = std::env::temp_dir().join(format!("vouch-forked-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let file = folder.join("vouch-revoked.json");
        let held = one_at_a_time_within(&file, Duration::ZERO).unwrap();
        let child = held.folder.as_ref().unwrap().0.try_clone().unwrap();
        assert!(one_at_a_time_within(&file, Duration::ZERO).is_err());
        drop(held);
        assert!(one_at_a_time_within(&file, Duration::ZERO).is_ok());
        drop(child);
        fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn only_a_missing_or_unwritable_folder_goes_on_without_the_lock_file() {
        let here = std::env::temp_dir();
        let error = |n: i32| std::io::Error::from_raw_os_error(n);
        assert_eq!(after_failing(&error(17), &here), Next::Clear); // EEXIST
        assert_eq!(after_failing(&error(2), &here), Next::GoOn); // ENOENT
        assert_eq!(after_failing(&error(20), &here), Next::GoOn); // ENOTDIR
                                                                  // Access denied in a folder this user may write: wait, as on Windows.
        assert_eq!(after_failing(&error(13), &here), Next::Wait); // EACCES
        assert_eq!(after_failing(&error(1), &here), Next::Wait); // EPERM
        assert_eq!(after_failing(&error(EBUSY), &here), Next::Wait);
        for other in [5, 28, 30, 36] {
            // EIO, ENOSPC, EROFS, ENAMETOOLONG
            assert_eq!(after_failing(&error(other), &here), Next::Refuse, "{other}");
        }
    }
}
