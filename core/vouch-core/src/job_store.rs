//! The job counter on one computer: one folder that every guard on the
//! computer counts a card's lines in, whatever language it is written in.
//!
//! The folder (`<VOUCH_DIR>/jobs/<store id>/`):
//!
//! ```text
//! store.json                 {"format": 1, "storeId": "st_..."}
//! stopped                    there: the owner stopped every card counted here
//! stops/<card digest>.json   the owner's signed stop of that one card, when
//!                            one came as a file
//! lines/<key hex>/count      {"n": calls taken, "total": amount taken}
//! lines/<key hex>/v/<hex>    one empty file per different value counted
//! lines/<key hex>/.vouch-job.lock
//! creds/<hex>                one empty file per credential counted
//! requests/<n>.json          a request filed for the owner
//! calls/<request key>        the number of the open request for that call by
//!                            that caller
//! approvals/<request id>.json  the owner's approval of one request, checked
//!                            again each time a take would use it
//! used/<request id>          the approval was used
//! members/<did hex>.json     {"did", "parent"}: who called under the card
//! ```
//!
//! One take is one locked step: the locks of every line it touches, taken in
//! the order of their key hex (so two takes never wait on each other), then
//! [`crate::job::take_step`] decides, then the writes. A line's lock is the
//! operating system's lock on its folder plus a lock file in it, the same
//! pair the revoked list uses, so Node (which has no `flock`) can join. On
//! Windows a folder cannot be opened as a file, so the lock file alone is the
//! lock there, as for the revoked list. There is no retry loop and no "busy":
//! a take waits for the lock while it changes hands, and gives up only when
//! one holder has kept it for 10 s.
//!
//! The folder keeps its state across restarts, so a request's id needs no
//! boot text here ([`crate::job::request_id`]). Deleting the folder forgets
//! the counts, the stops and the used yeses, as deleting any counter does:
//! only the computer's owner can do that, since nobody else may write in it
//! or in the folders above it.
//!
//! Writes go in this order: the credential, then the count, then the value.
//! A crash between two of them never lets more through: with the credential
//! kept and nothing counted, the same call sent again is refused as used, and
//! a new one takes the slot; with the count kept and not the value, the line
//! counts one more than was used, never one less.
//!
//! A lock can be taken away from a take that stood still for a long time. The
//! steps of a take therefore go in the order [`crate::revoked_file`] gives:
//! what an earlier take was writing in a line's folder is deleted before the
//! line is read, so that take can no longer put it in place.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use crate::error::{CoreError, Result};
use crate::job::{self, key_hex};
use crate::revoked_file::{
    clear_new_files, in_turns, is_hex16, random_hex, tmp_name, Flock, LockFile, NotPlaced, Turn,
};
use crate::rule_request::object;

/// The format of `store.json` this build reads.
const STORE_FORMAT: u64 = 1;
/// The lock file in each line's folder.
pub const LOCK_NAME: &str = ".vouch-job.lock";
/// How long a take waits for a line's lock while it does not change hands.
const LOCK_WAIT: Duration = Duration::from_secs(10);
/// For how many times that wait a take that lost its turn starts again.
const TURNS: u32 = 6;
/// The most requests a store files.
const MAX_REQUESTS: u64 = 100_000;

/// One store rule: its name and what it does with a request.
type StoreRule = (&'static str, fn(&Value) -> Result<Value>);

pub(crate) const RULES: &[StoreRule] = &[
    ("job.storeOpen", open_json),
    ("job.storeTake", take_json),
    ("job.storeFree", free_json),
    ("job.storeStop", stop_json),
    ("job.storeRead", read_json),
    ("job.storeApprove", approve_json),
];

fn bad(message: impl Into<String>) -> CoreError {
    CoreError::Json(message.into())
}

fn io(what: &str, path: &Path, e: &std::io::Error) -> String {
    format!("cannot {what} {}: {e}", path.display())
}

/// A folder made for this user alone (0700 on Unix; on Windows owned by this
/// user, with an access list that names this user alone, which what is made
/// inside takes on).
fn make_folder(path: &Path) -> core::result::Result<(), String> {
    #[cfg(windows)]
    {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|e| io("make", parent, &e))?;
        }
        return match crate::windows_acl::create_folder_owner_only(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(io("make", path, &e)),
        };
    }
    #[cfg(not(windows))]
    {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(path).map_err(|e| io("make", path, &e))
    }
}

/// The store's own folder must belong to this user, and nobody else may write
/// in it: anyone who could would change the counts.
fn check_owner(path: &Path) -> core::result::Result<(), String> {
    let info = fs::symlink_metadata(path).map_err(|e| io("look at", path, &e))?;
    if !info.is_dir() {
        return Err(format!("{} is not a folder", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        extern "C" {
            fn geteuid() -> u32;
        }
        // SAFETY: geteuid takes nothing and cannot fail.
        let me = unsafe { geteuid() };
        if info.uid() != me && info.uid() != 0 {
            return Err(format!("{} belongs to another user", path.display()));
        }
        if info.mode() & 0o022 != 0 {
            return Err(format!(
                "others may write in {}, so its counts cannot be trusted",
                path.display()
            ));
        }
        // The folders above it too: anyone who may rename an entry in one of
        // them could put another folder in the store's place. A folder with
        // the sticky bit (such as /tmp) lets nobody rename what is not theirs.
        let real = fs::canonicalize(path).map_err(|e| io("look at", path, &e))?;
        for above in real.ancestors().skip(1) {
            let info = fs::metadata(above).map_err(|e| io("look at", above, &e))?;
            if info.uid() != me && info.uid() != 0 {
                return Err(format!(
                    "{} belongs to another user, who could swap the job counter in {}",
                    above.display(),
                    path.display()
                ));
            }
            if info.mode() & 0o022 != 0 && info.mode() & 0o1000 == 0 {
                return Err(format!(
                    "others may write in {}, so they could swap the job counter in {}. \
                     Make it yours alone with: chmod go-w \"{}\"",
                    above.display(),
                    path.display(),
                    above.display()
                ));
            }
        }
    }
    #[cfg(windows)]
    windows_owner(path)?;
    Ok(())
}

/// On Windows the folder's owner must be this user (or the system or the
/// Administrators), and nobody else may change anything in it, or in what it
/// hands down to the files made in it. Nobody else may rename a folder above
/// it, or what is in one, since that would put another folder in the store's
/// place: the rule the limit file's folders follow.
#[cfg(windows)]
fn windows_owner(path: &Path) -> core::result::Result<(), String> {
    use crate::windows_acl::{self as acl, Described};
    let me = acl::current_user().map_err(|e| io("look at", path, &e))?;
    let described = |at: &Path, shown: &Path| -> core::result::Result<Described, String> {
        let folder = acl::open_folder(at).map_err(|e| io("open", at, &e))?;
        let (owner, list) = acl::owner_and_list(&folder).map_err(|e| io("look at", at, &e))?;
        Ok(Described {
            path: shown.display().to_string(),
            owner,
            list,
        })
    };
    let mut folders = vec![described(path, path)?];
    let real = fs::canonicalize(path).map_err(|e| io("look at", path, &e))?;
    for above in real.ancestors().skip(1) {
        folders.push(described(above, above)?);
    }
    match acl::jobs_folder_problem(&me, &folders) {
        Some(why) => Err(why),
        None => Ok(()),
    }
}

/// Make a file that must not be there yet. Ok(false) when it was.
fn make_new(path: &Path, text: &[u8]) -> core::result::Result<bool, String> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(mut file) => match file.write_all(text) {
            Ok(()) => Ok(true),
            Err(e) => {
                drop(file);
                // A full disk: take away what was written of it.
                let _ = fs::remove_file(path);
                Err(io("write", path, &e))
            }
        },
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(io("make", path, &e)),
    }
}

/// Replace a file whole: write a file beside it, then rename it over.
fn replace(path: &Path, text: &[u8]) -> core::result::Result<(), String> {
    let beside = write_beside(path, text)?;
    fs::rename(&beside, path).map_err(|e| {
        let _ = fs::remove_file(&beside);
        io("write", path, &e)
    })
}

/// `text` in a new file beside `path`, `<path>.<16 hex>.tmp`.
fn write_beside(path: &Path, text: &[u8]) -> core::result::Result<PathBuf, String> {
    let hex = random_hex().map_err(|e| io("write", path, &e))?;
    let mut beside = path.as_os_str().to_owned();
    beside.push(format!(".{hex}.tmp"));
    let beside = PathBuf::from(beside);
    if !make_new(&beside, text)? {
        return Err(format!("cannot write {}", beside.display()));
    }
    Ok(beside)
}

/// Replace `path` whole, as part of a take that holds `locks`. The new file is
/// first written beside `beside`, in the folder of a line that every take which
/// writes `path` locks: the next one deletes what is left of it there
/// ([`lock_line`]).
fn replace_under(
    turn: &Turn,
    path: &Path,
    beside: &Path,
    text: &[u8],
    locks: &[LineLock],
) -> core::result::Result<(), String> {
    let beside = write_beside(beside, text)?;
    let files = locks.iter().map(|lock| &lock.file);
    let done = turn.place(files, path, || fs::rename(&beside, path));
    done.map_err(|e| {
        let _ = fs::remove_file(&beside);
        match e {
            NotPlaced::Lost(why) => why,
            NotPlaced::Failed(e) => io("write", path, &e),
        }
    })
}

/// The file in a line's folder that holds its count.
const COUNT: &str = "count";
/// What a new file for the number of a call's open request is made for.
const CALL: &str = "call";

/// Whether the end of a name, after `count.`, is that of a new file:
/// `<16 hex>.tmp`, or `<pid>.tmp` as 5.0.0 named it.
fn new_count(end: &str) -> bool {
    let old = |pid: &str| (1..=10).contains(&pid.len()) && pid.bytes().all(|b| b.is_ascii_digit());
    end.strip_suffix(".tmp")
        .is_some_and(|end| is_hex16(end) || old(end))
}

fn there(path: &Path) -> core::result::Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io("look at", path, &e)),
    }
}

fn read_json_file(path: &Path) -> core::result::Result<Option<Value>, String> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| format!("{} is not JSON", path.display())),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io("read", path, &e)),
    }
}

/// The locks on one line's folder, let go when dropped: first the lock file,
/// then the folder's.
struct LineLock {
    file: LockFile,
    _folder: Option<Flock>,
    place: PathBuf,
}

/// Mark each lock in `held` as worked under, after a write: a take that is
/// slow because the disk is slow is not taken for a stuck one by those who
/// wait ([`LockWait`]).
fn working(held: &[LineLock]) {
    for lock in held {
        lock.file.touch();
    }
}

/// Which holder has the lock file now, and whether it still works: its
/// inode (Unix) and when it was last changed, or None when there is none. A
/// new holder makes a new file, and a holder marks it after each write.
fn holder_of(file: &Path) -> Option<(u64, Option<std::time::SystemTime>)> {
    let info = fs::symlink_metadata(file).ok()?;
    #[cfg(unix)]
    let ino = {
        use std::os::unix::fs::MetadataExt;
        info.ino()
    };
    #[cfg(not(unix))]
    let ino = 0;
    Some((ino, info.modified().ok()))
}

/// Waits for a line's lock. It gives up only when the lock file has not
/// changed for `wait`: a queue that moves, however long, is waited out, and so
/// is a holder that still writes, however slow the disk, as it marks its lock
/// file after each write ([`working`]). A holder that keeps it and does
/// nothing (a stuck program) is reported.
struct LockWait<'a> {
    file: &'a Path,
    wait: Duration,
    until: Instant,
    seen: Option<(u64, Option<std::time::SystemTime>)>,
    pause: Duration,
    /// The holder seen now: its lock file's text, which names its program
    /// and holds random bytes of its own, so a new holder is told from the
    /// last one even when the system gives the new file the same inode.
    holder: Option<String>,
    /// When that holder was first seen.
    held_since: Instant,
}

/// The text of the lock file, which is each holder's own; None when there is
/// none or it cannot be read.
fn holder_text(file: &Path) -> Option<String> {
    match crate::revoked_file::read_lock(file) {
        crate::revoked_file::LockText::Is(text) => Some(text),
        _ => None,
    }
}

/// How many times its wait a waiter lets one holder keep a line, however
/// busy that holder still is: past it, the holder is taken as stuck in a
/// loop that writes, and the waiter is told.
const MOST_HOLD: u32 = 6;

impl LockWait<'_> {
    /// `flock` when the system's lock on the folder is held already, and it is
    /// the lock file that is waited for.
    fn again(&mut self, folder: &Path, flock: bool) -> core::result::Result<(), String> {
        let now = holder_of(self.file);
        if now != self.seen {
            // Another holder, or the same one marked it after a write.
            self.seen = now;
            self.until = Instant::now() + self.wait;
            let holder = holder_text(self.file);
            if holder != self.holder {
                // Another holder, or none: the line is moving.
                self.holder = holder;
                self.held_since = Instant::now();
            }
        }
        let held_long = self.held_since.elapsed() >= self.wait * MOST_HOLD;
        if Instant::now() >= self.until || held_long {
            let kept = match held_long {
                true => self.wait * MOST_HOLD,
                false => self.wait,
            };
            return Err(format!(
                "the job counter at {} stayed locked by one holder for {} s{}",
                folder.display(),
                kept.as_secs(),
                match flock || cfg!(not(unix)) {
                    true => crate::lock_owner::left_hint(self.file, flock),
                    false => String::new(), // its program runs
                }
            ));
        }
        std::thread::sleep(self.pause);
        self.pause = (self.pause * 2).min(Duration::from_millis(8));
        Ok(())
    }
}

fn lock_line(folder: &Path, wait: Duration) -> core::result::Result<LineLock, String> {
    let file = folder.join(LOCK_NAME);
    let mut waiting = LockWait {
        file: &file,
        wait,
        until: Instant::now() + wait,
        seen: holder_of(&file),
        pause: Duration::from_micros(200),
        holder: holder_text(&file),
        held_since: Instant::now(),
    };
    // The operating system's lock on the folder, where a folder opens as a
    // file (Unix). Elsewhere the lock file below is the whole lock.
    let mut opened = None;
    if cfg!(unix) {
        let handle = File::open(folder).map_err(|e| io("open", folder, &e))?;
        loop {
            match handle.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) => waiting.again(folder, false)?,
                Err(std::fs::TryLockError::Error(e)) => return Err(io("lock", folder, &e)),
            }
        }
        opened = Some(Flock(handle));
    }
    let flock = opened.is_some();
    let made = loop {
        match LockFile::make(&file, flock) {
            Ok(made) => break made,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                if !crate::revoked_file::clear_if_left_behind(&file, flock) {
                    waiting.again(folder, flock)?;
                }
            }
            // On Windows a lock file being let go refuses access for a moment.
            Err(e) if cfg!(windows) && e.kind() == ErrorKind::PermissionDenied => {
                waiting.again(folder, flock)?;
            }
            Err(e) => return Err(io("make", &file, &e)),
        }
    };
    let held = LineLock {
        file: made,
        _folder: opened,
        place: folder.to_path_buf(),
    };
    // Before anything is read, so no earlier take can still write here.
    clear_new_files(&folder.join(COUNT), new_count)?;
    clear_new_files(&folder.join(CALL), tmp_name)?;
    Ok(held)
}

/// A store folder, opened and checked.
pub struct Store {
    root: PathBuf,
    id: String,
    /// [`LOCK_WAIT`], except in tests that run on a busy machine.
    lock_wait: Duration,
}

impl Store {
    /// Open the store at `root`, or make it when `create` is true. Its id must
    /// be `store_id`.
    pub fn open(root: &Path, store_id: &str, create: bool) -> core::result::Result<Self, String> {
        if !job::counter_id_ok(store_id) {
            return Err(
                "the store id must be \"st_\" and 16 bytes in base58, or the vitals service's DID"
                    .into(),
            );
        }
        let meta = root.join("store.json");
        if create {
            make_folder(root)?;
            check_owner(root)?;
            let text = serde_json::to_vec(&json!({"format": STORE_FORMAT, "storeId": store_id}))
                .map_err(|e| e.to_string())?;
            make_new(&meta, &text)?;
            for part in [
                "lines",
                "creds",
                "requests",
                "calls",
                "approvals",
                "used",
                "members",
            ] {
                make_folder(&root.join(part))?;
            }
        }
        check_owner(root)?;
        let Some(found) = read_json_file(&meta)? else {
            return Err(format!("no job counter at {}", root.display()));
        };
        if found.get("format").and_then(Value::as_u64) != Some(STORE_FORMAT) {
            return Err(format!(
                "{} is not a job counter this build reads",
                meta.display()
            ));
        }
        if found.get("storeId").and_then(Value::as_str) != Some(store_id) {
            return Err(job::CODE_WRONG_STORE.into());
        }
        Ok(Store {
            root: root.to_path_buf(),
            id: store_id.into(),
            lock_wait: LOCK_WAIT,
        })
    }

    /// The same store, waiting `wait` for a line's lock. Tests only: a
    /// machine busy with other work can keep a holder off the processor
    /// for longer than [`LOCK_WAIT`].
    #[cfg(test)]
    pub(crate) fn waiting(mut self, wait: Duration) -> Self {
        self.lock_wait = wait;
        self
    }

    /// The stop of every card counted here.
    fn stopped(&self) -> core::result::Result<bool, String> {
        there(&self.root.join("stopped"))
    }

    /// The file of the owner's signed stop of one card.
    fn stop_file(&self, card_digest: &str) -> core::result::Result<PathBuf, String> {
        if card_digest.is_empty()
            || card_digest.len() > 128
            || !card_digest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err("the card digest cannot name a file".into());
        }
        Ok(self.root.join("stops").join(format!("{card_digest}.json")))
    }

    /// True when calls under the card of `digest` may not run here.
    fn stopped_for(&self, digest: Option<&str>) -> core::result::Result<bool, String> {
        if self.stopped()? {
            return Ok(true);
        }
        match digest {
            Some(d) => there(&self.stop_file(d)?),
            None => Ok(false),
        }
    }

    /// The digests of the cards a signed stop ended here.
    fn stopped_cards(&self) -> core::result::Result<Vec<String>, String> {
        let folder = self.root.join("stops");
        if !there(&folder)? {
            return Ok(Vec::new());
        }
        Ok(files_in(&folder)?
            .iter()
            .filter_map(|p| {
                let name = p.file_name()?.to_string_lossy().into_owned();
                name.strip_suffix(".json").map(String::from)
            })
            .collect())
    }

    /// Keep each member of the check's family (the core lists the caller too)
    /// the first time it is seen.
    fn record_members(&self, check: &Value, held: &[LineLock]) -> core::result::Result<(), String> {
        let members = check
            .get("family")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for member in members {
            let Some(did) = member.get("did").and_then(Value::as_str) else {
                continue;
            };
            let path = self
                .root
                .join("members")
                .join(format!("{}.json", key_hex(did)));
            if there(&path)? {
                continue;
            }
            let text = serde_json::to_vec(&member).map_err(|e| e.to_string())?;
            make_new(&path, &text)?;
            working(held);
        }
        Ok(())
    }

    /// The open request kept under a request key, and the approval kept for
    /// it: both as they are on disk, for [`job::take_step`] to judge.
    fn open_request(&self, request_key: &str) -> core::result::Result<(Value, Value), String> {
        let pointer = self.root.join("calls").join(request_key);
        let n = match fs::read_to_string(&pointer) {
            Ok(text) => text.trim().parse::<u64>().ok(),
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => return Err(io("read", &pointer, &e)),
        };
        let Some(n) = n else {
            return Ok((Value::Null, Value::Null));
        };
        let Some(request) = read_json_file(&self.root.join("requests").join(format!("{n}.json")))?
        else {
            return Ok((Value::Null, Value::Null));
        };
        let id = request["requestId"].as_str().unwrap_or_default();
        if !job::card_id_ok(id) || there(&self.root.join("used").join(id))? {
            return Ok((Value::Null, Value::Null));
        }
        // A file that is not JSON is no approval.
        let approval = read_json_file(&self.root.join("approvals").join(format!("{id}.json")))
            .unwrap_or(None)
            .unwrap_or(Value::Null);
        Ok((request, approval))
    }

    /// File the request [`job::take_step`] made, under its request key.
    fn file_request(
        &self,
        turn: &Turn,
        held: &[LineLock],
        request_key: &str,
        made: &Value,
    ) -> core::result::Result<u64, String> {
        // At a device on its own the id comes from the request itself, so the
        // owner's yes can be made for it far away (see job::request_id).
        let alone = made.get("store").and_then(Value::as_str);
        let mut random = [0u8; 16];
        if alone.is_none() {
            crate::random::fill(&mut random).map_err(|_| "no random numbers on this computer")?;
        }
        let card_digest = made["cardDigest"].as_str().unwrap_or_default();
        let id_of = |n: u64| match alone {
            Some(store) => job::request_id(card_digest, store, request_key, n, ""),
            None => bs58::encode(random).into_string(),
        };
        let folder = self.root.join("requests");
        let mut n = fs::read_dir(&folder)
            .map_err(|e| io("read", &folder, &e))?
            .count() as u64
            + 1;
        let record = |n: u64| {
            let mut r = made.clone();
            r["n"] = json!(n);
            r["requestId"] = json!(id_of(n));
            r
        };
        loop {
            if n > MAX_REQUESTS {
                return Err("this job counter holds too many requests".into());
            }
            let text = serde_json::to_vec(&record(n)).map_err(|e| e.to_string())?;
            if make_new(&folder.join(format!("{n}.json")), &text)? {
                break;
            }
            n += 1;
        }
        turn.wrote();
        replace_under(
            turn,
            &self.root.join("calls").join(request_key),
            // The same call by the same caller always locks the same lines.
            &held[0].place.join(CALL),
            n.to_string().as_bytes(),
            held,
        )?;
        Ok(n)
    }

    /// One take, under the locks of every line it touches, at `now`.
    pub fn take(
        &self,
        check: &Value,
        arguments: &Value,
        now: &str,
    ) -> core::result::Result<Value, String> {
        if counting_store(check) != self.id {
            return Ok(json!({"answer": "wrong_store"}));
        }
        in_turns(self.lock_wait * TURNS, |turn| {
            self.take_once(turn, check, arguments, now)
        })
    }

    fn take_once(
        &self,
        turn: &Turn,
        check: &Value,
        arguments: &Value,
        now: &str,
    ) -> core::result::Result<Value, String> {
        let takes = check
            .get("takes")
            .and_then(Value::as_array)
            .filter(|t| !t.is_empty())
            .ok_or("the check has nothing for the counter to take")?;
        let mut keys: Vec<String> = takes
            .iter()
            .map(|t| t["keyHex"].as_str().unwrap_or_default().to_string())
            .collect();
        if keys
            .iter()
            .any(|k| k.len() != 64 || !k.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err("a take's key is not 64 hex digits".into());
        }
        keys.sort();
        keys.dedup();
        let mut held = Vec::with_capacity(keys.len());
        for key in &keys {
            let folder = self.root.join("lines").join(key);
            make_folder(&folder.join("v"))?;
            held.push(lock_line(&folder, self.lock_wait)?);
        }
        // Before anything is counted, so a member that cannot be kept refuses
        // the call with nothing used.
        self.record_members(check, &held)?;
        // Everything below is decided on what the store holds now.
        let mut stored = Map::new();
        for (take, key) in takes
            .iter()
            .map(|t| (t, t["keyHex"].as_str().unwrap_or_default()))
        {
            let folder = self.root.join("lines").join(key);
            let count = read_json_file(&folder.join(COUNT))?.unwrap_or(json!({}));
            let mut entry = json!({
                "n": count.get("n").cloned().unwrap_or(json!(0)),
                "total": count.get("total").cloned().unwrap_or(json!(0)),
            });
            if let Some(value) = take.get("valueDigest").and_then(Value::as_str) {
                if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err("a value digest is not 64 hex digits".into());
                }
                entry["valueSeen"] = json!(there(&folder.join("v").join(value))?);
            }
            stored.insert(key.to_string(), entry);
        }
        let cred = check["credentialKey"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        if cred.len() != 64 || !cred.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("the credential key is not 64 hex digits".into());
        }
        let cred_path = self.root.join("creds").join(&cred);
        let request_key = check["requestKey"].as_str().unwrap_or_default().to_string();
        if request_key.len() != 64 || !request_key.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("the request key is not 64 hex digits".into());
        }
        let (request, approval) = self.open_request(&request_key)?;
        let step = job::take_step(&json!({
            "check": check,
            "arguments": arguments,
            "stored": stored,
            "credentialSeen": there(&cred_path)?,
            "request": request,
            "approval": approval,
            "stopped": self.stopped_for(check.get("cardDigest").and_then(Value::as_str))?,
            "now": now,
        }))
        .map_err(|e| e.to_string())?;
        let answer = step["answer"].as_str().unwrap_or_default().to_string();
        let mut out = json!({"answer": answer});
        if let Some(full) = step.get("full") {
            out["full"] = full.clone();
        }
        if answer == "allowed" {
            turn.check(held.iter().map(|lock| &lock.file), &self.root)?;
            // The approval first: used once, whoever comes first.
            if let Some(id) = step.get("useApproval").and_then(Value::as_str) {
                turn.wrote();
                if !make_new(&self.root.join("used").join(id), b"")? {
                    return Ok(json!({"answer": "need_approval"}));
                }
                let _ = fs::remove_file(self.root.join("calls").join(&request_key));
                out["usedApproval"] = json!(id);
            }
            // The credential before the count: a take that ends between the
            // two has counted nothing, and the same call sent again is refused
            // as used, so it is never counted twice.
            if !make_new(&cred_path, b"")? {
                // Cannot happen under the locks; nothing is counted, so refuse.
                return Ok(json!({"answer": "already_used"}));
            }
            working(&held);
            let counted = self.write_counts(turn, &step, &held);
            if counted.is_err() && turn.starts_again() {
                // Another take has the lock and nothing was counted: the
                // credential goes, so this take can start again. Should it
                // stay, the take that starts again refuses the call as used.
                let _ = fs::remove_file(&cred_path);
            }
            counted?;
        } else if let Some(made) = step.get("newRequest") {
            out["request"] = json!(self.file_request(turn, &held, &request_key, made)?);
        } else if let Some(n) = step.get("request") {
            out["request"] = n.clone();
        }
        drop(held);
        Ok(out)
    }

    /// The counts and values a take that is allowed writes, under `held`.
    fn write_counts(
        &self,
        turn: &Turn,
        step: &Value,
        held: &[LineLock],
    ) -> core::result::Result<(), String> {
        for write in step["writes"].as_array().into_iter().flatten() {
            let key = write["keyHex"].as_str().unwrap_or_default();
            let folder = self.root.join("lines").join(key);
            let count = json!({"n": write["n"], "total": write["total"]});
            let count = count.to_string();
            let path = folder.join(COUNT);
            replace_under(turn, &path, &path, count.as_bytes(), held)?;
            working(held);
            if let Some(value) = write.get("value").and_then(Value::as_str) {
                make_new(&folder.join("v").join(value), b"")?;
                working(held);
            }
        }
        Ok(())
    }
}

/// The store a check is counted at: a device's own store when it counts on
/// its own (`countStore`), else the card's hub (`cardStore`).
fn counting_store(check: &Value) -> &str {
    check
        .get("countStore")
        .or_else(|| check.get("cardStore"))
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn folder_member(members: &Map<String, Value>) -> Result<PathBuf> {
    match members.get("folder").and_then(Value::as_str) {
        Some(folder) if !folder.is_empty() => Ok(PathBuf::from(folder)),
        _ => Err(bad("\"folder\" must be the store's folder")),
    }
}

fn store_member(members: &Map<String, Value>) -> Result<&str> {
    members
        .get("storeId")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("\"storeId\" must be text"))
}

/// `{folder, storeId, create}` to `{storeId, folder}`. Make the store, or
/// open the one there and check its id.
fn open_json(request: &Value) -> Result<Value> {
    let m = object(request, &["fn", "folder", "storeId", "create"])?;
    let folder = folder_member(m)?;
    let create = m.get("create").and_then(Value::as_bool).unwrap_or(false);
    let store = Store::open(&folder, store_member(m)?, create).map_err(bad)?;
    Ok(json!({"storeId": store.id, "folder": folder.to_string_lossy()}))
}

fn unavailable(why: String) -> Value {
    if why == job::CODE_WRONG_STORE {
        return json!({"answer": "wrong_store"});
    }
    json!({"answer": "unavailable", "why": why})
}

/// `{folder, check, arguments, now}` to the take's answer: `{answer, full?,
/// request?}`, ready for `job.answer`. A store that cannot be read or written
/// answers "unavailable", which refuses.
fn take_json(request: &Value) -> Result<Value> {
    let m = object(request, &["fn", "folder", "check", "arguments", "now"])?;
    let now = m
        .get("now")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("\"now\" must be a protocol time"))?;
    let folder = folder_member(m)?;
    let check = m.get("check").unwrap_or(&Value::Null);
    let store = counting_store(check);
    let empty = json!({});
    let arguments = m.get("arguments").unwrap_or(&empty);
    Ok(Store::open(&folder, store, false)
        .and_then(|s| s.take(check, arguments, now))
        .unwrap_or_else(unavailable))
}

/// `{folder, check}` for a free call: `{answer: "allowed" | "stopped" |
/// "unavailable"}`. Records the caller in the family.
fn free_json(request: &Value) -> Result<Value> {
    let m = object(request, &["fn", "folder", "check"])?;
    let folder = folder_member(m)?;
    let check = m.get("check").unwrap_or(&Value::Null);
    let store = counting_store(check);
    let result = Store::open(&folder, store, false).and_then(|s| {
        if s.stopped_for(check.get("cardDigest").and_then(Value::as_str))? {
            return Ok(json!({"answer": "stopped"}));
        }
        // No line is locked: nobody waits on these writes.
        s.record_members(check, &[])?;
        Ok(json!({"answer": "allowed"}))
    });
    Ok(result.unwrap_or_else(unavailable))
}

/// `{folder, storeId, stop?, card?, now?}`: stop every card counted here,
/// by the hand of whoever runs this computer. Every take after this is
/// refused, free calls too.
///
/// With `stop`, the owner's signed stop file (`job.stopBuild`), the store
/// stops that one card, when the file checks out against `card` at `now` and
/// the card is one counted here; the stop file is kept beside the counts.
/// This is how a stop reaches a device that counts on its own: the file
/// travels, the device checks it, and nothing else can stop it. A stop that
/// someone signed for a card of their own stops only that card.
fn stop_json(request: &Value) -> Result<Value> {
    let m = object(request, &["fn", "folder", "storeId", "stop", "card", "now"])?;
    let store = Store::open(&folder_member(m)?, store_member(m)?, false).map_err(bad)?;
    if let Some(stop) = m.get("stop").filter(|s| !s.is_null()) {
        let card = m.get("card").unwrap_or(&Value::Null);
        let now = m
            .get("now")
            .and_then(Value::as_str)
            .ok_or_else(|| bad("\"now\" must be a protocol time"))?;
        crate::job_approval::verify_stop_at(stop, card, &store.id, now)?;
        let digest = job::card_digest(card)?;
        let path = store.stop_file(&digest).map_err(bad)?;
        make_folder(&store.root.join("stops")).map_err(bad)?;
        let text = serde_json::to_vec(stop).map_err(|e| bad(e.to_string()))?;
        replace(&path, &text).map_err(bad)?;
        return Ok(json!({"stopped": true, "cardDigest": digest}));
    }
    make_new(&store.root.join("stopped"), b"").map_err(bad)?;
    Ok(json!({"stopped": true}))
}

fn files_in(folder: &Path) -> core::result::Result<Vec<PathBuf>, String> {
    let mut out: Vec<PathBuf> = fs::read_dir(folder)
        .map_err(|e| io("read", folder, &e))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| !p.to_string_lossy().ends_with(".tmp"))
        .collect();
    out.sort();
    Ok(out)
}

/// `{folder, storeId}` to what the store holds: `{storeId, stopped,
/// stoppedCards, lines:
/// [{keyHex, n, total, values}], requests: [...], members: [...]}`. Each
/// request says whether it was approved and used.
fn read_json(request: &Value) -> Result<Value> {
    let m = object(request, &["fn", "folder", "storeId"])?;
    let store = Store::open(&folder_member(m)?, store_member(m)?, false).map_err(bad)?;
    let result = (|| -> core::result::Result<Value, String> {
        let mut lines = Vec::new();
        for folder in files_in(&store.root.join("lines"))? {
            // A line a take only looked at (refused, nothing written) has no
            // count yet, and is not listed, as in every other store.
            let Some(count) = read_json_file(&folder.join(COUNT))? else {
                continue;
            };
            let values = files_in(&folder.join("v")).map(|v| v.len()).unwrap_or(0);
            lines.push(json!({
                "keyHex": folder.file_name().map(|n| n.to_string_lossy().into_owned()),
                "n": count.get("n").cloned().unwrap_or(json!(0)),
                "total": count.get("total").cloned().unwrap_or(json!(0)),
                "values": values,
            }));
        }
        let mut requests = Vec::new();
        for file in files_in(&store.root.join("requests"))? {
            if let Some(mut r) = read_json_file(&file)? {
                let id = r["requestId"].as_str().unwrap_or_default().to_string();
                r["approved"] = json!(there(
                    &store.root.join("approvals").join(format!("{id}.json"))
                )?);
                r["used"] = json!(there(&store.root.join("used").join(&id))?);
                requests.push(r);
            }
        }
        requests.sort_by_key(|r| r["n"].as_u64());
        let mut members = Vec::new();
        for file in files_in(&store.root.join("members"))? {
            if let Some(member) = read_json_file(&file)? {
                members.push(member);
            }
        }
        let mut out = json!({
            "storeId": store.id,
            "stopped": store.stopped()?,
            "lines": lines,
            "requests": requests,
            "members": members,
        });
        let stopped_cards = store.stopped_cards()?;
        if !stopped_cards.is_empty() {
            out["stoppedCards"] = json!(stopped_cards);
        }
        Ok(out)
    })();
    result.map_err(bad)
}

/// `{folder, storeId, n, approval, card}`: keep the owner's approval of
/// request `n`, once `approval.verify` says it is the card owner's yes to that
/// very call. The next take of that call uses it, once.
fn approve_json(request: &Value) -> Result<Value> {
    let m = object(
        request,
        &["fn", "folder", "storeId", "n", "approval", "card", "now"],
    )?;
    let store = Store::open(&folder_member(m)?, store_member(m)?, false).map_err(bad)?;
    let n = m
        .get("n")
        .and_then(Value::as_u64)
        .ok_or_else(|| bad("\"n\" must be the request's number"))?;
    let path = store.root.join("requests").join(format!("{n}.json"));
    let filed = read_json_file(&path)
        .map_err(bad)?
        .ok_or_else(|| bad(format!("there is no request {n}")))?;
    if store
        .stopped_for(filed.get("cardDigest").and_then(Value::as_str))
        .map_err(bad)?
    {
        return Err(bad("this job was stopped, so nothing can be approved"));
    }
    let approval = m.get("approval").unwrap_or(&Value::Null);
    let card = m.get("card").unwrap_or(&Value::Null);
    let now = m
        .get("now")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("\"now\" must be a protocol time"))?;
    crate::job_approval::verify(approval, card, &filed, now)?;
    let id = filed["requestId"].as_str().unwrap_or_default();
    if there(&store.root.join("used").join(id)).map_err(bad)? {
        return Err(bad(format!("request {n} was approved and used already")));
    }
    let text = serde_json::to_vec(approval).map_err(|e| bad(e.to_string()))?;
    let path = store.root.join("approvals").join(format!("{id}.json"));
    if !make_new(&path, &text).map_err(bad)? {
        // One that still checks out stays. Anything else there (a file that
        // only looks like an approval, or one that ran out) is replaced.
        let kept = read_json_file(&path).unwrap_or(None).unwrap_or(Value::Null);
        if crate::job_approval::verify(&kept, card, &filed, now).is_ok() {
            return Err(bad(format!("request {n} is approved already")));
        }
        replace(&path, &text).map_err(bad)?;
    }
    Ok(json!({"approved": n}))
}

#[cfg(test)]
#[path = "job_store_tests.rs"]
mod tests;
