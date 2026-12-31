//! An agent's history read from files: the host gives paths, this reads them
//! and hands their text to [`crate::history`]. Native builds only, behind the
//! `trail-file` feature.

use std::fs::{File, TryLockError};
use std::io::{self, Read};
use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use crate::error::Result;
use crate::history::HISTORY_OPTIONS;
use crate::rule_request::{object, refused};

/// The most bytes read from any one source file.
const MAX_SOURCE_BYTES: u64 = 64 * 1024 * 1024;

/// The name the reference gives the error a source failed with.
fn error_name(error: &io::Error) -> &'static str {
    match error.kind() {
        io::ErrorKind::NotFound => "FileNotFoundError",
        io::ErrorKind::PermissionDenied => "PermissionError",
        io::ErrorKind::InvalidData => "ValueError",
        io::ErrorKind::TimedOut => "TimeoutError",
        _ => "OSError",
    }
}

/// A file opened for reading without waiting (O_NONBLOCK where this file
/// knows the flag), so a pipe at the path cannot hold the open up.
fn open_nonblocking(path: &str) -> io::Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(0o4000);
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(0x4);
    }
    options.open(path)
}

/// How long a reader waits for a writer to finish a line, as the reference
/// waits.
const LOCK_WAIT: Duration = Duration::from_secs(60);

/// The pause between two tries for the lock.
const LOCK_PAUSE: Duration = Duration::from_millis(5);

type TryLock = fn(&File) -> core::result::Result<(), TryLockError>;

/// Take a reader's lock on a trail, as the reference takes it. A writer
/// part way through a line makes this wait, for at most `wait`, then give up
/// with `TimedOut`. A signal that cuts a try short is tried again. Any other
/// refusal means the file system has no locks, such as some network shares:
/// then the file is read without one, and false comes back. True when the
/// lock is held.
fn lock_for_reading(file: &File, lock: TryLock, wait: Duration) -> io::Result<bool> {
    let start = Instant::now();
    loop {
        match lock(file) {
            Ok(()) => return Ok(true),
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Error(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(TryLockError::Error(_)) => return Ok(false),
        }
        if start.elapsed() >= wait {
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(LOCK_PAUSE.min(wait.saturating_sub(start.elapsed())));
    }
}

/// A source file's text. `trail`: an audit trail, read between its writer's
/// writes.
fn read_source(path: &str, trail: bool) -> io::Result<String> {
    // Opened without waiting, then checked: only a regular file, because a
    // pipe would never end, and a path swapped after a look is caught too.
    let file = open_nonblocking(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > MAX_SOURCE_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let locked = trail && lock_for_reading(&file, File::try_lock_shared, LOCK_WAIT)?;
    let mut bytes = Vec::new();
    let read = (&file).take(MAX_SOURCE_BYTES + 1).read_to_end(&mut bytes);
    if locked {
        // Closing the file is not enough: a child forked meanwhile has it too.
        let _ = file.unlock();
    }
    read?;
    if bytes.len() as u64 > MAX_SOURCE_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn source(kind: &str, path: &str) -> Value {
    match read_source(path, kind == "auditTrail") {
        Ok(text) => json!({"kind": kind, "ref": path, "text": text}),
        Err(e) => json!({"kind": kind, "ref": path, "unreadable": error_name(&e)}),
    }
}

fn paths<'a>(request: &'a Map<String, Value>, name: &str) -> Result<Vec<&'a str>> {
    let wrong = || refused(format!("{name} must be a list of paths"));
    match request.get(name) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items.iter().map(|i| i.as_str().ok_or_else(wrong)).collect(),
        Some(_) => Err(wrong()),
    }
}

/// Files named, and the `.json` and `.jsonl` files inside folders named.
fn files(named: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for path in named {
        match std::fs::read_dir(path) {
            Ok(entries) => {
                let mut found: Vec<String> = entries
                    .filter_map(|e| e.ok())
                    .map(|e| e.path())
                    .filter(|p| p.is_file())
                    .filter_map(|p| p.to_str().map(String::from))
                    .filter(|p| p.ends_with(".json") || p.ends_with(".jsonl"))
                    .collect();
                found.sort();
                out.extend(found);
            }
            Err(_) => out.push(path.to_string()),
        }
    }
    out
}

/// `{"did", "auditTrails"?, "auditHeads"?, "flightRecorders"?,
/// "transparency"?, "grants"?, "vitalsDirs"?, "livePasses"?, "keys"?,
/// "auditHeadKey"?, "auditHeadSigners"?, "logPublicKey"?, "mldsaKeys"?}` to
/// `{"did", "counts", "records"}`. Every source is a path. The n-th head
/// covers the n-th audit trail; a head is a path, or the head itself as an
/// object.
pub(crate) fn history_files_json(request: &Value) -> Result<Value> {
    const SOURCES: [&str; 7] = [
        "auditTrails",
        "auditHeads",
        "flightRecorders",
        "transparency",
        "grants",
        "vitalsDirs",
        "livePasses",
    ];
    let mut names: Vec<&str> = HISTORY_OPTIONS.to_vec();
    names.extend(SOURCES);
    names.push("fn");
    let request = object(request, &names)?;

    let trails = paths(request, "auditTrails")?;
    let heads = match request.get("auditHeads") {
        None | Some(Value::Null) => &[][..],
        Some(Value::Array(heads)) => heads.as_slice(),
        Some(_) => return Err(refused("auditHeads must be a list")),
    };
    if heads.len() > trails.len() {
        return Err(refused(
            "each signed audit head goes with one audit trail: name the trails too",
        ));
    }

    let mut sources = Vec::new();
    for (n, path) in trails.iter().enumerate() {
        let mut found = source("auditTrail", path);
        match heads.get(n) {
            None | Some(Value::Null) => {}
            Some(Value::String(head)) => {
                found["head"] = match read_source(head, false) {
                    Ok(text) => json!({"text": text}),
                    Err(e) => json!({"unreadable": error_name(&e)}),
                }
            }
            Some(head @ Value::Object(_)) => found["head"] = json!({"text": head.to_string()}),
            Some(_) => return Err(refused("a signed head is a path or an object")),
        }
        sources.push(found);
    }
    for path in paths(request, "flightRecorders")? {
        sources.push(source("flightRecorder", path));
    }
    for path in paths(request, "transparency")? {
        sources.push(source("transparency", path));
    }
    for path in files(&paths(request, "grants")?) {
        sources.push(source("grant", &path));
    }
    for folder in paths(request, "vitalsDirs")? {
        for (kind, name) in [
            ("revocations", "revocations.json"),
            ("lineage", "lineage.jsonl"),
        ] {
            let path = Path::new(folder).join(name);
            // A vitals service that has written neither has no records.
            if let Some(path) = path.to_str().filter(|_| path.is_file()) {
                sources.push(source(kind, path));
            }
        }
    }
    for path in files(&paths(request, "livePasses")?) {
        sources.push(source("livePass", &path));
    }

    let mut call = Map::new();
    for name in HISTORY_OPTIONS {
        if let Some(value) = request.get(name) {
            call.insert(name.into(), value.clone());
        }
    }
    call.insert("sources".into(), Value::Array(sources));
    crate::history::history_json(&Value::Object(call))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// This test program itself: a file every system can open.
    fn a_file() -> File {
        File::open(std::env::current_exe().unwrap()).unwrap()
    }

    #[test]
    fn a_file_system_with_no_locks_is_read_without_one() {
        let no_locks: TryLock = |_| Err(TryLockError::Error(io::ErrorKind::Unsupported.into()));
        assert!(!lock_for_reading(&a_file(), no_locks, LOCK_WAIT).unwrap());
    }

    #[test]
    fn a_try_cut_short_by_a_signal_is_tried_again() {
        thread_local!(static TRIES: Cell<u32> = const { Cell::new(0) });
        let interrupted_once: TryLock = |_| {
            TRIES.with(|t| {
                t.set(t.get() + 1);
                if t.get() == 1 {
                    Err(TryLockError::Error(io::ErrorKind::Interrupted.into()))
                } else {
                    Ok(())
                }
            })
        };
        assert!(lock_for_reading(&a_file(), interrupted_once, LOCK_WAIT).unwrap());
        assert_eq!(TRIES.with(Cell::get), 2);
    }

    #[test]
    fn a_writer_that_keeps_the_lock_is_waited_for_then_given_up_on() {
        let busy: TryLock = |_| Err(TryLockError::WouldBlock);
        let err = lock_for_reading(&a_file(), busy, Duration::from_millis(30)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(error_name(&err), "TimeoutError");
    }

    #[test]
    fn a_free_trail_is_locked() {
        assert!(lock_for_reading(&a_file(), File::try_lock_shared, LOCK_WAIT).unwrap());
    }
}
