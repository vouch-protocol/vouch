//! The file store of the limits, for the SDKs: running totals in one file, so
//! they survive a restart. Several programs on one computer can share it.
//!
//! The file is a JSON object of `key: record text`. A change takes the lock on
//! the file's folder that every language takes (see [`crate::revoked_file`]),
//! and the new file takes the old one's place in one step. A file that is not
//! there is made on the first write (or by `limits.fileCreate`), for its owner
//! alone. Every SDK keeps its
//! `FileLimitStore` in this file: Python through this module, like Go, .NET,
//! Java, C++ and Swift, and TypeScript reads and writes it the same way. A
//! change waits for the lock up to `waitSeconds` (ten when left out). A read
//! takes no lock: a change puts the whole new file in place at once.
//!
//! A file that cannot be read or written is an error, which a limit answers
//! with a refusal. It is never "nothing spent".
//!
//! The file never drops a record, and every change to a record adds one to its
//! number `n` (see [`crate::limit_record`]). So a program remembers each
//! record it has seen in a file, and refuses the file when one is missing or
//! went back. A new day or month in a budget is a change like any other. The
//! record under [`FILE_KEY`] is made with the file and never changes: another
//! file in this one's place has another one, or none.
//!
//! Who may change the file is checked on every read and change: every link on
//! the way, the file's folder and each folder above it, and the
//! file itself once it is open. A program that has used a file keeps to it: a
//! file that went away, or a folder put in its folder's place, is refused.
//! On Windows the same is read from the owner and the access list of each
//! (see [`crate::windows_acl`]), and a new file's access list names the
//! current user alone. On any other system who may change the file cannot be
//! checked, so the file store does not open there.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::error::{CoreError, Result};
use crate::limit_record;
use crate::revoked_file::{in_turns, is_hex16, one_at_a_time, random_hex, Locked, NotPlaced, Turn};
use crate::rule_request::object;

/// The largest file read or written, in bytes.
const MAX_BYTES: u64 = 16 * 1024 * 1024;

/// The key of the record that says which file this is: a random `id`, made
/// with the file.
const FILE_KEY: &str = "vouch:file";

/// How an SQLite database starts.
const SQLITE: &[u8] = b"SQLite format 3\0";

/// How long a change waits for another program to let go of the file's
/// folder, when the request does not say.
const WAIT_SECONDS: f64 = 10.0;

/// The longest wait a request may ask for: a day.
const MAX_WAIT_SECONDS: f64 = 86_400.0;

fn error(message: impl Into<String>) -> CoreError {
    CoreError::Json(message.into())
}

fn text<'a>(members: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    match members.get(name) {
        Some(Value::String(s)) if !s.is_empty() => Ok(s),
        _ => Err(error(format!("\"{name}\" must be a non-empty string"))),
    }
}

fn maybe_text<'a>(members: &'a Map<String, Value>, name: &str) -> Result<Option<&'a str>> {
    match members.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(error(format!("\"{name}\" must be text or null"))),
    }
}

fn path_of(members: &Map<String, Value>) -> Result<PathBuf> {
    let path = Path::new(text(members, "path")?);
    if !path.is_absolute() {
        return Err(error(
            "give the limit file's full path: a short name would start at zero in another folder",
        ));
    }
    Ok(path.to_path_buf())
}

/// What a program remembers of a record it has seen: its number `n`, when it
/// is a record of a limit, and the digest of its text.
#[derive(Clone, PartialEq)]
struct Mark {
    n: Option<u64>,
    text: [u8; 32],
}

/// The records seen in a file, by key. They are all in the file still, so
/// there are never more than one file can hold ([`MAX_BYTES`]).
type Seen = HashMap<String, Mark>;

fn mark(key: &str, text: &str, digest: [u8; 32]) -> Mark {
    Mark {
        n: limit_record::read(text, key).map(|record| record.n),
        text: digest,
    }
}

/// The marks of the records in the file that are new since `before`. An
/// error when one in `before` is missing or went back. A text that is no
/// record of a limit has no number: the limit refuses it itself.
fn news(path: &Path, records: &Map<String, Value>, before: &Seen) -> Result<Vec<(String, Mark)>> {
    let digest =
        |text: &Value| -> [u8; 32] { Sha256::digest(text.as_str().unwrap_or_default()).into() };
    // The file's own record first: it says that this is another file.
    if let Some(id) = before.get(FILE_KEY) {
        if records.get(FILE_KEY).map(digest) != Some(id.text) {
            return Err(replaced(path));
        }
    }
    let went_back = || {
        error(format!(
            "the limit file {} no longer holds what this program saw in it: a count is missing \
             or went back. Put the right file back, or start the program again to go on with \
             this one",
            path.display()
        ))
    };
    if before.keys().any(|key| !records.contains_key(key)) {
        return Err(went_back());
    }
    let mut found = Vec::new();
    for (key, text) in records {
        let new = digest(text);
        let old = before.get(key);
        if old.is_some_and(|old| old.text == new) {
            continue;
        }
        let new = mark(key, text.as_str().unwrap_or_default(), new);
        if let (Some(old), Some(n)) = (old.and_then(|old| old.n), new.n) {
            if n <= old {
                return Err(went_back());
            }
        }
        found.push((key.clone(), new));
    }
    Ok(found)
}

fn replaced(path: &Path) -> CoreError {
    error(format!(
        "the limit file {} is not the one this program used: it or its folder was \
         replaced. Put the same one back, or start the program again with the right file",
        path.display()
    ))
}

/// The file store on a system that cannot be checked.
#[cfg(not(any(unix, windows)))]
mod place {
    use super::*;

    pub(super) struct Place {
        pub(super) real: PathBuf,
    }

    pub(super) fn checked(path: &Path) -> Result<Place> {
        Err(error(format!(
            "cannot use the limit file {}: the file store works on Linux, macOS and Windows only, \
             because on this system it cannot check who else may change the file. Use a \
             MemoryLimitStore here",
            path.display()
        )))
    }

    pub(super) fn make_folders(_path: &Path) -> Result<Vec<PathBuf>> {
        Ok(Vec::new())
    }

    pub(super) fn seen(_path: &Path) -> Option<Arc<Seen>> {
        None
    }

    pub(super) fn saw(_path: &Path, _place: &Place, _marks: Vec<(String, Mark)>) {}

    pub(super) fn wrote(_path: &Path, _place: &Place, _marks: Vec<(String, Mark)>) {}

    pub(super) fn open(_path: &Path) -> std::io::Result<File> {
        Err(ErrorKind::Unsupported.into())
    }

    pub(super) fn check_file(_path: &Path, _file: &File, _info: &fs::Metadata) -> Result<()> {
        Ok(())
    }

    pub(super) fn create(_path: &Path) -> std::io::Result<File> {
        Err(ErrorKind::Unsupported.into())
    }

    pub(super) fn replace(_from: &Path, _to: &Path) -> std::io::Result<()> {
        Err(ErrorKind::Unsupported.into())
    }
}

/// Who may change the file: what every checked system shares.
#[cfg(any(unix, windows))]
mod place {
    use std::collections::VecDeque;
    use std::ffi::OsString;
    use std::path::Component;
    use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

    use super::*;
    use system::{check_above, check_folder};
    pub(super) use system::{check_file, create, open, replace};

    const MAX_LINKS: u32 = 40;

    /// The file a path leads to, and the folder that holds it.
    #[derive(Clone, PartialEq)]
    pub(super) struct Place {
        pub(super) real: PathBuf,
        folder: (u64, u64),
    }

    /// A file this program has read or written, and what it saw in it.
    struct Kept {
        place: Place,
        seen: Arc<Seen>,
    }

    /// The files this program has read or written, by the path it was given.
    fn kept() -> MutexGuard<'static, HashMap<PathBuf, Kept>> {
        static KEPT: OnceLock<Mutex<HashMap<PathBuf, Kept>>> = OnceLock::new();
        KEPT.get_or_init(Mutex::default)
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The names of a path, after its root.
    fn names(path: &Path) -> impl DoubleEndedIterator<Item = OsString> + '_ {
        path.components().filter_map(|part| match part {
            Component::Normal(name) => Some(name.to_owned()),
            Component::ParentDir => Some("..".into()),
            _ => None,
        })
    }

    /// `/`, or on Windows the drive or share a full path starts with.
    fn root_of(path: &Path) -> PathBuf {
        path.components()
            .take_while(|part| matches!(part, Component::Prefix(_) | Component::RootDir))
            .collect()
    }

    /// Every link on the way to the file sits in a folder that passes
    /// [`check_folder`], with folders above it that pass [`check_above`], so
    /// nobody else can point it at another file or put another folder with
    /// another link in its place.
    fn check_links(path: &Path) -> Result<()> {
        let mut at = root_of(path);
        let mut left: VecDeque<OsString> = names(path).collect();
        let mut links = 0;
        while let Some(part) = left.pop_front() {
            if part == ".." {
                at.pop();
                continue;
            }
            let step = at.join(part);
            let Ok(target) = fs::read_link(&step) else {
                at = step;
                continue;
            };
            links += 1;
            if links > MAX_LINKS {
                return Err(error("too many links on the way to the limit file"));
            }
            check_folder(&at)?;
            check_above(&at)?;
            // A target such as `\\folder` on Windows keeps the drive it is on.
            if target.is_absolute() {
                at = root_of(&target);
            } else if target.has_root() {
                at = root_of(&at).join(std::path::MAIN_SEPARATOR_STR);
            }
            for name in names(&target).rev() {
                left.push_front(name);
            }
        }
        Ok(())
    }

    /// Where `path` leads, once everything on the way has been checked, and
    /// only if it is still the place this program used before.
    pub(super) fn checked(path: &Path) -> Result<Place> {
        check_links(path)?;
        check_folder(path.parent().unwrap_or(Path::new("/")))?;
        let real = crate::revoked_file::real_path(path);
        let folder = real.parent().unwrap_or(Path::new("/"));
        let id = check_folder(folder)?;
        check_above(folder)?;
        let place = Place { folder: id, real };
        if kept().get(path).is_some_and(|before| before.place != place) {
            return Err(replaced(path));
        }
        Ok(place)
    }

    /// Make the folders of `path` that are not there, each for this user
    /// alone on POSIX, and answer which. Nothing is made through a link, or
    /// under a folder, that others may change.
    pub(super) fn make_folders(path: &Path) -> Result<Vec<PathBuf>> {
        check_links(path)?;
        let missing: Vec<&Path> = path
            .ancestors()
            .skip(1)
            .take_while(|folder| !folder.exists())
            .collect();
        let Some(first) = missing.last() else {
            return Ok(Vec::new());
        };
        check_above(first)?;
        let mut made = Vec::new();
        for folder in missing.iter().rev() {
            match system::make_folder(folder) {
                Ok(()) => made.push(folder.to_path_buf()),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
                Err(e) => {
                    remove_folders(&made);
                    return Err(error(format!(
                        "cannot make the limit file's folder {}: {}",
                        folder.display(),
                        e.kind()
                    )));
                }
            }
        }
        Ok(made)
    }

    /// What this program saw in the file so far. None when it has not used it.
    pub(super) fn seen(path: &Path) -> Option<Arc<Seen>> {
        kept().get(path).map(|before| before.seen.clone())
    }

    fn keep(
        path: &Path,
        place: &Place,
        marks: Vec<(String, Mark)>,
        newer: fn(&Mark, &Mark) -> bool,
    ) {
        let mut kept = kept();
        let held = kept.entry(path.to_path_buf()).or_insert_with(|| Kept {
            place: place.clone(),
            seen: Arc::default(),
        });
        if marks.is_empty() {
            return;
        }
        let seen = Arc::make_mut(&mut held.seen);
        for (key, mark) in marks {
            if seen.get(&key).is_none_or(|old| newer(&mark, old)) {
                seen.insert(key, mark);
            }
        }
    }

    /// Remember what was read. Another thread may have read a later file
    /// since, so a mark never goes back.
    pub(super) fn saw(path: &Path, place: &Place, marks: Vec<(String, Mark)>) {
        keep(path, place, marks, |new, old| {
            old.n.is_none_or(|old| new.n.is_some_and(|n| n > old))
        });
    }

    /// Remember what this program wrote, while it holds the lock.
    pub(super) fn wrote(path: &Path, place: &Place, marks: Vec<(String, Mark)>) {
        keep(path, place, marks, |_, _| true);
    }
}

/// Take away folders made for a file that cannot be used, the deepest first.
fn remove_folders(made: &[PathBuf]) {
    for folder in made.iter().rev() {
        let _ = fs::remove_dir(folder);
    }
}

/// Who may change the file, on Linux, macOS and other POSIX systems.
#[cfg(unix)]
mod system {
    use std::fs::Metadata;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};

    use super::*;
    use crate::revoked_file::owned_by_another;

    const ELSEWHERE: &str = "Run: mkdir -m 700 ~/limits, and keep the limit file in that folder";

    fn me() -> u32 {
        extern "C" {
            fn geteuid() -> u32;
        }
        // SAFETY: it takes nothing, touches no memory and never fails.
        unsafe { geteuid() }
    }

    /// A path as a shell takes it, quoted when it needs to be (as Python's
    /// `shlex.quote`).
    fn quoted(path: &Path) -> String {
        let text = path.display().to_string();
        let plain = |c: char| c.is_ascii_alphanumeric() || "@%+=:,./-_".contains(c);
        if !text.is_empty() && text.chars().all(plain) {
            return text;
        }
        format!("'{}'", text.replace('\'', "'\"'\"'"))
    }

    fn look(path: &Path) -> Result<Metadata> {
        fs::metadata(path).map_err(|e| {
            error(format!(
                "cannot look at the limit file's folder: {}",
                e.kind()
            ))
        })
    }

    /// The file's folder belongs to this user (or to root), and no other user
    /// can add a file to it.
    ///
    /// Answers which folder it is, so a program can tell it was not replaced.
    pub(super) fn check_folder(folder: &Path) -> Result<(u64, u64)> {
        let info = look(folder)?;
        if !info.is_dir() {
            return Err(error("the limit file's folder is not a folder"));
        }
        if owned_by_another(&info) || info.mode() & 0o022 != 0 {
            // Only a folder of this user's own, that is not meant to be
            // shared, gets the chmod. A shared folder such as /tmp stays as it is.
            let fix = if info.uid() == me() && info.mode() & 0o1000 == 0 {
                format!(
                    "Run: chmod go-w {}, and remove any file in it that you did not make, \
                     or keep the limit file in a folder of your own",
                    quoted(folder)
                )
            } else {
                ELSEWHERE.to_owned()
            };
            return Err(error(format!(
                "other users may change the folder of the limit file ({}). {fix}",
                folder.display()
            )));
        }
        Ok((info.dev(), info.ino()))
    }

    /// Every folder above the file's belongs to this user or to root, and no
    /// other user can rename what is in it. A shared folder with the sticky
    /// bit, such as /tmp, passes: only the owner of a folder in it may rename
    /// that folder.
    pub(super) fn check_above(folder: &Path) -> Result<()> {
        for above in folder.ancestors().skip(1) {
            let info = look(above)?;
            let shared = info.mode() & 0o022 != 0 && info.mode() & 0o1000 == 0;
            if owned_by_another(&info) || shared {
                let fix = if info.uid() == me() {
                    format!(
                        "Run: chmod go-w {}, or keep the limit file in a folder of your own",
                        quoted(above)
                    )
                } else {
                    ELSEWHERE.to_owned()
                };
                return Err(error(format!(
                    "other users may rename folders in {}, above the limit file. {fix}",
                    above.display()
                )));
            }
        }
        Ok(())
    }

    /// Open without following a link and without waiting on a pipe.
    pub(super) fn open(path: &Path) -> std::io::Result<File> {
        let mut options = OpenOptions::new();
        options.read(true);
        crate::trail_file::no_follow(&mut options);
        options.open(path)
    }

    /// The file that was opened is this user's alone.
    pub(super) fn check_file(path: &Path, _file: &File, info: &Metadata) -> Result<()> {
        if info.uid() != me() {
            return Err(error(format!(
                "the limit file belongs to another user. Run: sudo chown {} {}",
                me(),
                quoted(path)
            )));
        }
        if info.mode() & 0o022 != 0 {
            return Err(error(format!(
                "other users may change the limit file. Run: chmod 600 {}",
                quoted(path)
            )));
        }
        Ok(())
    }

    pub(super) fn make_folder(path: &Path) -> std::io::Result<()> {
        fs::DirBuilder::new().mode(0o700).create(path)
    }

    /// A new file for this user alone. It fails when one is there.
    pub(super) fn create(path: &Path) -> std::io::Result<File> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    }

    /// `from` in place of `to`, in one step, on the disk.
    pub(super) fn replace(from: &Path, to: &Path) -> std::io::Result<()> {
        fs::rename(from, to)?;
        if let Some(folder) = to.parent() {
            File::open(folder)?.sync_all()?;
        }
        Ok(())
    }
}

/// Who may change the file, on Windows: the owner and the access list.
#[cfg(windows)]
mod system {
    use std::fs::Metadata;
    use std::os::windows::fs::OpenOptionsExt;

    use super::*;
    use crate::windows_acl::{self as acl, Rights};

    /// A path as a person would type it, without the `\\?\` Windows adds.
    fn shown(path: &Path) -> String {
        let text = path.display().to_string();
        match text.strip_prefix(r"\\?\") {
            Some(rest) if !rest.starts_with("UNC") => rest.to_owned(),
            _ => text,
        }
    }

    fn unreadable(what: &str, path: &Path, e: std::io::Error) -> CoreError {
        error(format!(
            "cannot look at {what} ({}): {}",
            shown(path),
            e.kind()
        ))
    }

    /// Why the limit file cannot be trusted because of who may use `rights`
    /// on `file`, and what puts it right.
    fn problem(file: &File, path: &Path, rights: Rights) -> std::io::Result<Option<String>> {
        let user = acl::current_user()?;
        let (owner, list) = acl::owner_and_list(file)?;
        Ok(acl::limit_problem(
            &shown(path),
            &user,
            &owner,
            list.as_deref(),
            rights,
        ))
    }

    fn folder(path: &Path) -> std::io::Result<(File, Metadata)> {
        let file = acl::open_folder(path)?;
        let info = file.metadata()?;
        Ok((file, info))
    }

    /// The file's folder belongs to this user (or to the system or the
    /// Administrators), and no other user can add or delete a file in it.
    ///
    /// Answers which folder it is, so a program can tell it was not replaced.
    pub(super) fn check_folder(path: &Path) -> Result<(u64, u64)> {
        let what = "the limit file's folder";
        let (file, info) = folder(path).map_err(|e| unreadable(what, path, e))?;
        if !info.is_dir() {
            return Err(error("the limit file's folder is not a folder"));
        }
        if let Some(why) =
            problem(&file, path, Rights::Folder).map_err(|e| unreadable(what, path, e))?
        {
            return Err(error(why));
        }
        acl::identity(&file).map_err(|e| unreadable(what, path, e))
    }

    /// Nobody else can rename a folder above the file's, or what is in one.
    /// Adding to such a folder is allowed, as in the root of a drive.
    pub(super) fn check_above(path: &Path) -> Result<()> {
        for above in path.ancestors().skip(1) {
            let what = "a folder above the limit file";
            let (file, _) = folder(above).map_err(|e| unreadable(what, above, e))?;
            // The root of a drive cannot be renamed.
            let rights = match above.parent() {
                Some(_) => Rights::Above,
                None => Rights::Root,
            };
            if let Some(why) =
                problem(&file, above, rights).map_err(|e| unreadable(what, above, e))?
            {
                return Err(error(why));
            }
        }
        Ok(())
    }

    /// Open a link as itself, never what it leads to.
    pub(super) fn open(path: &Path) -> std::io::Result<File> {
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
    }

    /// The file that was opened can be changed by this user alone.
    pub(super) fn check_file(path: &Path, file: &File, _info: &Metadata) -> Result<()> {
        match problem(file, path, Rights::File)
            .map_err(|e| unreadable("the limit file", path, e))?
        {
            Some(why) => Err(error(why)),
            None => Ok(()),
        }
    }

    /// A new folder takes its access list from the folder above it.
    pub(super) fn make_folder(path: &Path) -> std::io::Result<()> {
        fs::create_dir(path)
    }

    /// A new file whose access list names this user alone. It is checked once
    /// made: a disk with no access lists (FAT) would let anyone change it.
    pub(super) fn create(path: &Path) -> std::io::Result<File> {
        let file = acl::create_owner_only(path)?;
        let checked = match problem(&file, path, Rights::File) {
            Ok(None) => return Ok(file),
            Ok(Some(_)) => Err(ErrorKind::PermissionDenied.into()),
            Err(e) => Err(e),
        };
        drop(file);
        let _ = fs::remove_file(path);
        checked
    }

    /// `from` in place of `to`, on the disk.
    pub(super) fn replace(from: &Path, to: &Path) -> std::io::Result<()> {
        acl::replace(from, to)
    }
}

/// The records in the file at `place`, which `path` led to. None when there is
/// no file yet.
fn load(path: &Path, place: &place::Place) -> Result<Option<Map<String, Value>>> {
    let unreadable = |e: std::io::Error| error(format!("cannot read the limit file: {}", e.kind()));
    // Taken before the file is opened: the file is at least as new as this,
    // whatever other threads read or write meanwhile.
    let before = place::seen(path);
    let file = match place::open(&place.real) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            // Right for a new file, never for one already used.
            return match before {
                Some(_) => Err(replaced(path)),
                None => Ok(None),
            };
        }
        // Windows does not open a folder as a file: say what is there.
        Err(_) if fs::symlink_metadata(&place.real).is_ok_and(|info| !info.is_file()) => {
            return Err(error("the limit file is not a file"))
        }
        Err(e) => return Err(unreadable(e)),
    };
    // What was opened is what is checked, so a file swapped in since the
    // folders were looked at is refused.
    let info = file.metadata().map_err(unreadable)?;
    if !info.is_file() {
        return Err(error("the limit file is not a file"));
    }
    place::check_file(&place.real, &file, &info)?;
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| error(format!("cannot read the limit file: {}", e.kind())))?;
    if bytes.starts_with(SQLITE) {
        return Err(error(
            "the limit file is an SQLite database, which Python kept its limits in before 5.1.0. \
             Give a new file, such as limits.json. Every limit in it starts again at zero",
        ));
    }
    if bytes.len() as u64 > MAX_BYTES {
        return Err(error("the limit file is too large"));
    }
    let text = String::from_utf8(bytes).map_err(|_| error("the limit file is not one of ours"))?;
    match crate::authority_state::parse_json_no_duplicates(&text) {
        Ok(Value::Object(records)) if records.values().all(Value::is_string) => {
            let marks = news(path, &records, before.as_deref().unwrap_or(&Seen::new()))?;
            place::saw(path, place, marks);
            Ok(Some(records))
        }
        _ => Err(error("the limit file is not one of ours")),
    }
}

/// `{"fn": "limits.fileRead", "path", "key"}` to `{"stored": text | null}`.
pub(crate) fn read_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "path", "key"])?;
    let path = path_of(members)?;
    let key = text(members, "key")?;
    let place = place::checked(&path)?;
    let stored = load(&path, &place)?.and_then(|mut records| records.remove(key));
    Ok(json!({ "stored": stored.unwrap_or(Value::Null) }))
}

/// How long to wait for the lock: `waitSeconds`, or ten seconds.
fn wait_of(members: &Map<String, Value>) -> Result<std::time::Duration> {
    let seconds = match members.get("waitSeconds") {
        None => WAIT_SECONDS,
        Some(Value::Number(n)) => n.as_f64().unwrap_or(-1.0),
        Some(_) => -1.0,
    };
    if !(0.0..=MAX_WAIT_SECONDS).contains(&seconds) {
        return Err(error(
            "\"waitSeconds\" must be a number of seconds, from 0 to 86400",
        ));
    }
    Ok(std::time::Duration::from_secs_f64(seconds))
}

/// `{"fn": "limits.fileSwap", "path", "key", "old": text | null, "new",
/// "waitSeconds"?}` to `{"swapped": bool}`: true only once the write is on the
/// disk. A change waits up to `waitSeconds` (ten when it is left out) for
/// another program to let go of the file's folder, and then fails, writing
/// nothing.
pub(crate) fn swap_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "path", "key", "old", "new", "waitSeconds"])?;
    let path = path_of(members)?;
    let key = text(members, "key")?;
    let old = maybe_text(members, "old")?;
    let new = text(members, "new")?;
    let wait = wait_of(members)?;
    in_turns(wait, |turn| {
        // Checked before the lock, so no lock file is made in a folder that fails.
        let place = place::checked(&path)?;
        let lock = one_at_a_time(&path, new_name, turn).map_err(error)?;
        let mut records = load(&path, &place)?.unwrap_or_default();
        if records.get(key).and_then(Value::as_str) != old {
            return Ok(json!({ "swapped": false }));
        }
        records.insert(key.to_owned(), Value::String(new.to_owned()));
        change(turn, &path, &place, &mut records, Some(key), &lock)?;
        Ok(json!({ "swapped": true }))
    })
}

/// Write the file whole: `records`, where the one under `key` is new, and the
/// file's own record when it has none yet.
fn change(
    turn: &Turn,
    path: &Path,
    place: &place::Place,
    records: &mut Map<String, Value>,
    key: Option<&str>,
    lock: &Locked,
) -> Result<()> {
    let mut new: Vec<&str> = key.into_iter().collect();
    if !records.contains_key(FILE_KEY) {
        let id = random_hex().map_err(|_| error("no random bytes for the limit file"))?;
        let fields = Map::from_iter([("id".to_owned(), json!(id))]);
        let text = limit_record::write(FILE_KEY, 0, fields)
            .ok_or_else(|| error("cannot write the limit file"))?;
        records.insert(FILE_KEY.to_owned(), json!(text));
        new.push(FILE_KEY);
    }
    let bytes = serde_json::to_vec(records).map_err(|_| error("cannot write the limit file"))?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(error("the limit file is full"));
    }
    write(turn, &place.real, &bytes, lock)?;
    let marks = new.into_iter().filter_map(|key| {
        let text = records.get(key)?.as_str()?;
        Some((key.to_owned(), mark(key, text, Sha256::digest(text).into())))
    });
    place::wrote(path, place, marks.collect());
    // The folder is still the one that was checked, or the write does not count.
    place::checked(path)?;
    Ok(())
}

/// `{"fn": "limits.fileCreate", "path", "waitSeconds"?, "folders"?}` to
/// `{"made": bool}`: a file with no limits in it, for its owner alone, when
/// none is there. False when one is there already. It takes the lock a change
/// takes, so it never writes over a file another program made, and it refuses
/// a file this program used that went away, as a read does. With `folders`
/// true, the folders on the way that are not there are made too, once the
/// links on the way are checked, and taken away again when the file cannot be
/// used. Python makes its file this way as its store is made; the other SDKs
/// make it on the first write.
pub(crate) fn create_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "path", "waitSeconds", "folders"])?;
    let path = path_of(members)?;
    let wait = wait_of(members)?;
    let folders = match members.get("folders") {
        None => false,
        Some(Value::Bool(folders)) => *folders,
        Some(_) => return Err(error("\"folders\" must be true or false")),
    };
    let new = match folders {
        true => place::make_folders(&path)?,
        false => Vec::new(),
    };
    let made = create(&path, wait);
    if made.is_err() {
        remove_folders(&new);
    }
    Ok(json!({ "made": made? }))
}

fn create(path: &Path, wait: std::time::Duration) -> Result<bool> {
    in_turns(wait, |turn| {
        let place = place::checked(path)?;
        let lock = one_at_a_time(path, new_name, turn).map_err(error)?;
        if load(path, &place)?.is_some() {
            return Ok(false);
        }
        change(turn, path, &place, &mut Map::new(), None, &lock)?;
        Ok(true)
    })
}

/// Whether the end of a name, after `<file>.`, is that of a write's new file:
/// `<pid>.<16 hex>.new`, or `<16 hex>.new` as 5.0.0 named it.
fn new_name(end: &str) -> bool {
    let Some(end) = end.strip_suffix(".new") else {
        return false;
    };
    let (pid, hex) = end.split_once('.').unwrap_or(("0", end));
    (1..=10).contains(&pid.len()) && pid.bytes().all(|b| b.is_ascii_digit()) && is_hex16(hex)
}

/// The new file in place of the old one, in one step, on the disk, while
/// `lock` is still held. Steps 4 to 6 of a change: why the order matters is in
/// [`crate::revoked_file`].
fn write(turn: &Turn, path: &Path, bytes: &[u8], lock: &Locked) -> Result<()> {
    let failed = |e: std::io::Error| error(format!("cannot write the limit file: {}", e.kind()));
    let mut name = path.file_name().unwrap_or_default().to_owned();
    let suffix = random_hex().map_err(failed)?;
    name.push(format!(".{}.{suffix}.new", std::process::id()));
    let aside = path.with_file_name(name);
    // Closed before it is moved, which Windows needs.
    let made = place::create(&aside).and_then(|mut file| {
        file.write_all(bytes)?;
        file.sync_all()
    });
    let written = made.map_err(failed).and_then(|()| {
        let mut tries = 0;
        loop {
            match turn.place(lock.file().into_iter(), path, || {
                place::replace(&aside, path)
            }) {
                Ok(()) => return Ok(()),
                Err(NotPlaced::Lost(why)) => return Err(error(why)),
                // Windows refuses for a moment while a reader or a virus
                // scanner has the old file open.
                Err(NotPlaced::Failed(e))
                    if cfg!(windows) && e.kind() == ErrorKind::PermissionDenied && tries < 40 =>
                {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(NotPlaced::Failed(e)) => return Err(failed(e)),
            }
        }
    });
    if written.is_err() {
        let _ = fs::remove_file(&aside);
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(rule: &str, path: &Path, more: Value) -> Result<Value> {
        let mut request = json!({"fn": rule, "path": path.to_str().unwrap()});
        for (name, value) in more.as_object().unwrap() {
            request[name] = value.clone();
        }
        match rule {
            "limits.fileRead" => read_json(&request),
            "limits.fileCreate" => create_json(&request),
            _ => swap_json(&request),
        }
    }

    /// A new folder of this user's own.
    fn own_folder() -> PathBuf {
        let mut random = [0u8; 8];
        getrandom::getrandom(&mut random).unwrap();
        let folder =
            std::env::temp_dir().join(format!("vouch-limit-{:x}", u64::from_le_bytes(random)));
        fs::create_dir_all(&folder).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
        }
        folder
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn a_swap_needs_the_old_text_and_survives() {
        let folder = own_folder();
        let path = folder.join("limits.json");
        let swap = |old: Value, new: &str| {
            call(
                "limits.fileSwap",
                &path,
                json!({"key": "k", "old": old, "new": new}),
            )
            .unwrap()
        };
        let read = || call("limits.fileRead", &path, json!({"key": "k"})).unwrap();
        assert_eq!(read(), json!({"stored": null}));
        assert_eq!(swap(Value::Null, "one"), json!({"swapped": true}));
        // A second writer that saw nothing loses.
        assert_eq!(swap(Value::Null, "two"), json!({"swapped": false}));
        assert_eq!(swap(json!("zero"), "two"), json!({"swapped": false}));
        assert_eq!(read(), json!({"stored": "one"}));
        // A file that is not ours is an error, never a fresh start.
        fs::write(&path, "not json").unwrap();
        assert!(call("limits.fileRead", &path, json!({"key": "k"})).is_err());
        assert!(call(
            "limits.fileSwap",
            &path,
            json!({"key": "k", "old": null, "new": "x"})
        )
        .is_err());
        fs::remove_dir_all(&folder).unwrap();
    }

    /// Another user could take the file away from a folder they may write
    /// to, and every total would start again at zero.
    #[cfg(unix)]
    #[test]
    fn a_folder_other_users_may_change_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let folder = own_folder();
        let path = folder.join("limits.json");
        let swap = || {
            call(
                "limits.fileSwap",
                &path,
                json!({"key": "k", "old": null, "new": "one"}),
            )
        };
        let read = || call("limits.fileRead", &path, json!({"key": "k"}));
        assert_eq!(swap().unwrap(), json!({"swapped": true}));
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(read().is_err(), "{:?}", read());
        fs::remove_file(&path).unwrap();
        // Gone from an open folder is not "nothing spent".
        assert!(read().is_err());
        assert!(swap().is_err());
        assert!(!path.exists());
        // A link in a folder of this user's own to a file in an open one.
        let own = own_folder();
        let link = own.join("limits.json");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(call("limits.fileRead", &link, json!({"key": "k"})).is_err());
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir_all(&folder).unwrap();
        fs::remove_dir_all(&own).unwrap();
    }

    /// A pipe in the file's place is refused at once: opening it would wait
    /// for a writer.
    #[cfg(unix)]
    #[test]
    fn a_pipe_is_not_a_limit_file() {
        let folder = own_folder();
        let path = folder.join("limits.json");
        let made = std::process::Command::new("mkfifo").arg(&path).status();
        if made.is_ok_and(|s| s.success()) {
            assert!(call("limits.fileRead", &path, json!({"key": "k"})).is_err());
        }
        fs::remove_dir_all(&folder).unwrap();
    }

    fn swapped(path: &Path) -> Result<Value> {
        call(
            "limits.fileSwap",
            path,
            json!({"key": "k", "old": null, "new": "one"}),
        )
    }

    fn stored(path: &Path) -> Result<Value> {
        call("limits.fileRead", path, json!({"key": "k"}))
    }

    #[cfg(unix)]
    fn set_mode(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Whoever may rename a folder above can put another in its place.
    #[cfg(unix)]
    #[test]
    fn a_folder_higher_up_that_others_may_change_is_refused() {
        let top = own_folder();
        let folder = top.join("mine");
        fs::create_dir(&folder).unwrap();
        set_mode(&folder, 0o700);
        let path = folder.join("limits.json");
        assert_eq!(swapped(&path).unwrap(), json!({"swapped": true}));
        for open in [0o777, 0o770] {
            set_mode(&top, open);
            assert!(stored(&path).is_err(), "{open:o}");
            assert!(swapped(&path).is_err(), "{open:o}");
        }
        // With the sticky bit only the owner may rename it, as in /tmp.
        set_mode(&top, 0o1777);
        assert_eq!(stored(&path).unwrap(), json!({"stored": "one"}));
        set_mode(&top, 0o700);
        fs::remove_dir_all(&top).unwrap();
    }

    /// Whoever may rename a folder above a link's folder can put another
    /// folder there, with a link to a file that is not there yet.
    #[cfg(unix)]
    #[test]
    fn a_link_under_a_folder_others_may_change_is_refused() {
        let top = own_folder();
        let safe = top.join("safe");
        let open = top.join("open");
        let mine = open.join("mine");
        fs::create_dir(&safe).unwrap();
        fs::create_dir_all(&mine).unwrap();
        for folder in [&safe, &mine] {
            set_mode(folder, 0o700);
        }
        let path = mine.join("limits.json");
        std::os::unix::fs::symlink(safe.join("limits.json"), &path).unwrap();
        set_mode(&open, 0o700);
        assert_eq!(swapped(&path).unwrap(), json!({"swapped": true}));
        set_mode(&open, 0o777);
        assert!(stored(&path).is_err());
        assert!(swapped(&path).is_err());
        // With the sticky bit only the owner may rename it, as in /tmp.
        set_mode(&open, 0o1777);
        assert_eq!(stored(&path).unwrap(), json!({"stored": "one"}));
        set_mode(&open, 0o700);
        fs::remove_dir_all(&top).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_file_or_folder_swapped_between_calls_is_refused() {
        let top = own_folder();
        let folder = top.join("mine");
        fs::create_dir(&folder).unwrap();
        set_mode(&folder, 0o700);
        let path = folder.join("limits.json");
        assert_eq!(swapped(&path).unwrap(), json!({"swapped": true}));
        // Taken away: never a new start at zero.
        let aside = folder.join("aside");
        fs::rename(&path, &aside).unwrap();
        assert!(stored(&path).is_err());
        assert!(swapped(&path).is_err());
        assert!(!path.exists());
        // A file others may write, put in its place.
        fs::copy(&aside, &path).unwrap();
        set_mode(&path, 0o666);
        assert!(stored(&path).is_err());
        // A link to another file.
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&aside, &path).unwrap();
        assert!(stored(&path).is_err());
        fs::remove_file(&path).unwrap();
        fs::rename(&aside, &path).unwrap();
        assert_eq!(stored(&path).unwrap(), json!({"stored": "one"}));
        // Another folder under the same name.
        fs::rename(&folder, top.join("old")).unwrap();
        fs::create_dir(&folder).unwrap();
        set_mode(&folder, 0o700);
        fs::copy(top.join("old").join("limits.json"), &path).unwrap();
        assert!(stored(&path).is_err());
        fs::remove_dir_all(&top).unwrap();
    }

    /// Change who may use `path`, with the `icacls` that comes with Windows.
    #[cfg(windows)]
    fn icacls(path: &Path, args: &[&str]) {
        let done = std::process::Command::new("icacls")
            .arg(path)
            .args(args)
            .output()
            .unwrap();
        assert!(done.status.success(), "{done:?}");
    }

    /// The SID of Everyone, the same on every Windows in every language.
    #[cfg(windows)]
    const EVERYONE: &str = "*S-1-1-0";

    #[cfg(windows)]
    #[test]
    fn a_new_file_is_for_its_owner_alone() {
        use crate::windows_acl as acl;
        let folder = own_folder();
        // The folder hands this entry down to new files, unless they refuse it.
        icacls(&folder, &["/grant", &format!("{EVERYONE}:(OI)(IO)R")]);
        let path = folder.join("limits.json");
        assert_eq!(swapped(&path).unwrap(), json!({"swapped": true}));
        let (_, list) = acl::owner_and_list(&File::open(&path).unwrap()).unwrap();
        assert_eq!(
            acl::allowed(&list.unwrap()),
            vec![acl::current_user().unwrap()]
        );
        assert_eq!(stored(&path).unwrap(), json!({"stored": "one"}));
        fs::remove_dir_all(&folder).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn a_file_everyone_may_write_is_refused() {
        let folder = own_folder();
        let path = folder.join("limits.json");
        assert_eq!(swapped(&path).unwrap(), json!({"swapped": true}));
        icacls(&path, &["/grant", &format!("{EVERYONE}:W")]);
        let why = stored(&path).unwrap_err().to_string();
        assert!(why.contains("S-1-1-0") && why.contains("icacls"), "{why}");
        assert!(swapped(&path).is_err());
        // The fix the refusal names.
        icacls(&path, &["/remove:g", EVERYONE]);
        assert_eq!(stored(&path).unwrap(), json!({"stored": "one"}));
        fs::remove_dir_all(&folder).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn a_folder_everyone_may_change_is_refused() {
        let top = own_folder();
        let folder = top.join("mine");
        fs::create_dir(&folder).unwrap();
        let path = folder.join("limits.json");
        assert_eq!(swapped(&path).unwrap(), json!({"swapped": true}));
        for changed in [&folder, &top] {
            icacls(changed, &["/grant", &format!("{EVERYONE}:F")]);
            assert!(stored(&path).is_err(), "{changed:?}");
            assert!(swapped(&path).is_err(), "{changed:?}");
            icacls(changed, &["/remove:g", EVERYONE]);
            assert_eq!(stored(&path).unwrap(), json!({"stored": "one"}));
        }
        fs::remove_dir_all(&top).unwrap();
    }

    /// Windows' own files belong to TrustedInstaller, so one of them stands
    /// for a file another user made: giving a file away takes rights a test
    /// does not have.
    #[cfg(windows)]
    #[test]
    fn a_file_owned_by_someone_else_is_refused() {
        let root = std::env::var_os("SystemRoot").unwrap();
        let path = Path::new(&root).join("System32").join("kernel32.dll");
        let file = place::open(&path).unwrap();
        let info = file.metadata().unwrap();
        let why = place::check_file(&path, &file, &info)
            .unwrap_err()
            .to_string();
        assert!(why.contains("it is owned by S-1-5-80-"), "{why}");
    }

    #[cfg(not(any(unix, windows)))]
    #[test]
    fn the_file_store_does_not_open_here() {
        let path = own_folder().join("limits.json");
        assert!(swapped(&path).is_err());
        assert!(stored(&path).is_err());
        assert!(!path.exists());
    }

    /// Another program holds the folder: the change waits as long as it was
    /// told, then fails and writes nothing.
    #[cfg(any(unix, windows))]
    #[test]
    fn a_change_waits_as_long_as_it_is_told() {
        let folder = own_folder();
        let path = folder.join("limits.json");
        assert_eq!(swapped(&path).unwrap(), json!({"swapped": true}));
        let lock = folder.join(crate::revoked_file::LOCK_NAME);
        fs::write(&lock, crate::lock_owner::lock_text(false)).unwrap();
        let swap = |wait: Value| {
            call(
                "limits.fileSwap",
                &path,
                json!({"key": "k", "old": "one", "new": "two", "waitSeconds": wait}),
            )
        };
        let started = std::time::Instant::now();
        let busy = swap(json!(0.2)).unwrap_err().to_string();
        assert!(busy.contains("locked. Nothing was changed"), "{busy}");
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        for bad in [json!(-1), json!(86_401), json!("10"), json!(null)] {
            assert!(swap(bad.clone()).is_err(), "{bad}");
        }
        assert_eq!(stored(&path).unwrap(), json!({"stored": "one"}));
        fs::remove_file(&lock).unwrap();
        assert_eq!(swap(json!(0)).unwrap(), json!({"swapped": true}));
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A new file holds no records, and one that is there is left as it is.
    #[cfg(any(unix, windows))]
    #[test]
    fn a_file_is_made_once_and_never_over_another() {
        let folder = own_folder();
        let path = folder.join("limits.json");
        let create = || call("limits.fileCreate", &path, json!({}));
        assert_eq!(create().unwrap(), json!({"made": true}));
        // Only the record that says which file it is.
        let held: Map<String, Value> = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(held.keys().collect::<Vec<_>>(), [FILE_KEY]);
        assert!(limit_record::read(held[FILE_KEY].as_str().unwrap(), FILE_KEY).is_some());
        assert_eq!(stored(&path).unwrap(), json!({"stored": null}));
        assert_eq!(swapped(&path).unwrap(), json!({"swapped": true}));
        assert_eq!(create().unwrap(), json!({"made": false}));
        assert_eq!(stored(&path).unwrap(), json!({"stored": "one"}));
        // Gone after it was used: never a new start at zero.
        fs::remove_file(&path).unwrap();
        assert!(create().is_err());
        assert!(!path.exists());
        // A file that is not one of ours is refused, and left as it is.
        let other = folder.join("other.json");
        fs::write(&other, "").unwrap();
        assert!(call("limits.fileCreate", &other, json!({})).is_err());
        assert_eq!(fs::read(&other).unwrap(), b"");
        assert!(call("limits.fileCreate", &other, json!({"waitSeconds": -1})).is_err());
        // A folder in the file's place, which Windows will not open as a file.
        let inside = folder.join("inside");
        fs::create_dir(&inside).unwrap();
        let why = stored(&inside).unwrap_err().to_string();
        assert!(why.contains("the limit file is not a file"), "{why}");
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A record of a limit with this number.
    #[cfg(unix)]
    fn record(key: &str, n: u64, spent: &str) -> String {
        let fields = Map::from_iter([("spent".to_owned(), json!(spent))]);
        limit_record::write(key, n, fields).unwrap()
    }

    #[cfg(unix)]
    fn change_to(path: &Path, old: Value, new: &str) -> Result<Value> {
        call(
            "limits.fileSwap",
            path,
            json!({"key": "k", "old": old, "new": new}),
        )
    }

    /// Put `text` in the file's place in one step, for its owner alone.
    #[cfg(unix)]
    fn put(path: &Path, text: &[u8]) {
        let aside = path.with_extension("put");
        fs::write(&aside, text).unwrap();
        set_mode(&aside, 0o600);
        fs::rename(&aside, path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_file_that_lost_a_count_or_went_back_is_refused() {
        let folder = own_folder();
        let path = folder.join("limits.json");
        let (one, two) = (record("k", 1, "60"), record("k", 2, "100"));
        change_to(&path, Value::Null, &one).unwrap();
        let earlier = fs::read(&path).unwrap();
        change_to(&path, json!(one), &two).unwrap();
        let right = fs::read(&path).unwrap();
        // The file's own record, which each of these files has to keep.
        let id = {
            let held: Value = serde_json::from_slice(&right).unwrap();
            held[FILE_KEY].clone()
        };
        let with = |k: Value| {
            let mut held = json!({ FILE_KEY: id });
            if !k.is_null() {
                held["k"] = k;
            }
            serde_json::to_vec(&held).unwrap()
        };
        for (wrong, why) in [
            (b"{}".to_vec(), "replaced"),
            (serde_json::to_vec(&json!({"k": two})).unwrap(), "replaced"),
            (earlier, "went back"),
            (with(Value::Null), "missing"),
            (with(json!(record("k", 2, "0"))), "went back"),
        ] {
            put(&path, &wrong);
            for said in [stored(&path), change_to(&path, Value::Null, "x")] {
                let said = said.unwrap_err().to_string();
                assert!(said.contains(why), "{said}");
            }
            assert_eq!(fs::read(&path).unwrap(), wrong);
        }
        // Another file, further on than the right one.
        let other = folder.join("other.json");
        change_to(&other, Value::Null, &record("k", 9, "0")).unwrap();
        put(&path, &fs::read(&other).unwrap());
        assert!(stored(&path).unwrap_err().to_string().contains("replaced"));
        // The right one, put back.
        put(&path, &right);
        assert_eq!(stored(&path).unwrap(), json!({ "stored": two }));
        // A count another program moved on, by any number of changes.
        put(&path, &with(json!(record("k", 7, "100"))));
        assert!(stored(&path).is_ok());
        // A text that is no record: the limit refuses it itself. The count
        // that was seen is still remembered.
        put(&path, &with(json!("broken")));
        assert_eq!(stored(&path).unwrap(), json!({"stored": "broken"}));
        put(&path, &with(json!(two)));
        assert!(stored(&path).is_err());
        fs::remove_dir_all(&folder).unwrap();
    }

    /// Threads that read while others write see files in any order.
    #[cfg(unix)]
    #[test]
    fn readers_and_writers_at_once_are_never_refused() {
        let folder = own_folder();
        let path = folder.join("limits.json");
        change_to(&path, Value::Null, &record("k", 1, "0")).unwrap();
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..300 {
                        stored(&path).unwrap();
                    }
                });
            }
            scope.spawn(|| {
                for n in 1..60 {
                    let (old, new) = (record("k", n, "0"), record("k", n + 1, "0"));
                    let done = change_to(&path, json!(old), &new).unwrap();
                    assert_eq!(done, json!({"swapped": true}));
                }
            });
        });
        fs::remove_dir_all(&folder).unwrap();
    }

    /// The new file does not take the old one's place without the lock.
    #[cfg(unix)]
    #[test]
    fn a_write_without_its_lock_changes_nothing() {
        let folder = own_folder();
        let path = folder.join("limits.json");
        assert_eq!(swapped(&path).unwrap(), json!({"swapped": true}));
        let before = fs::read(&path).unwrap();
        let file = folder.join(crate::revoked_file::LOCK_NAME);
        for other in [None, Some("another@change\n")] {
            let why = in_turns(std::time::Duration::ZERO, |turn| {
                let lock = one_at_a_time(&path, new_name, turn).unwrap();
                match other {
                    Some(text) => fs::write(&file, text).unwrap(),
                    None => fs::remove_file(&file).unwrap(),
                }
                write(turn, &path, b"{}", &lock)
            });
            let why = why.unwrap_err().to_string();
            assert!(why.contains("so it was not changed. Try again"), "{why}");
            // Another change's lock stays.
            assert_eq!(fs::read_to_string(&file).ok().as_deref(), other);
            assert_eq!(fs::read(&path).unwrap(), before);
            let _ = fs::remove_file(&file);
        }
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);
        fs::remove_dir_all(&folder).unwrap();
    }

    /// The new files of other writers are taken away before a write reads,
    /// whether their programs run or not, and nothing else is.
    #[cfg(any(unix, windows))]
    #[test]
    fn new_files_of_other_writers_are_cleared() {
        let folder = own_folder();
        let path = folder.join("limits.json");
        let me = std::process::id();
        let hex = "0123456789abcdef";
        let left = [
            format!("limits.json.2147483646.{hex}.new"),
            format!("limits.json.{me}.{hex}.new"),
            // As 5.0.0 named it.
            format!("limits.json.{hex}.new"),
        ];
        let kept = [
            "limits.json.2147483646.0123.new".to_owned(),
            // Windows and Macs take capitals and small letters as one name, so
            // this one differs from those above in its digits too.
            "limits.json.FEDCBA9876543210.new".to_owned(),
            format!("limits.json..{hex}.new"),
            format!("limits.json.x.{hex}.new"),
            format!("limits.json.{hex}.tmp"),
            format!("other.json.2147483646.{hex}.new"),
            format!("limits.json.2147483646.{hex}.new.txt"),
        ];
        for name in &left {
            fs::write(folder.join(name), "").unwrap();
        }
        for name in &kept {
            fs::write(folder.join(name), "").unwrap();
        }
        assert_eq!(swapped(&path).unwrap(), json!({"swapped": true}));
        for name in &left {
            assert!(!folder.join(name).exists(), "{name}");
        }
        for name in &kept {
            assert!(folder.join(name).exists(), "{name}");
        }
        assert_eq!(fs::read_dir(&folder).unwrap().count(), kept.len() + 1);
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A link or a folder with the name of a new file is not one, and what a
    /// link leads to is never touched.
    #[cfg(unix)]
    #[test]
    fn a_link_with_the_name_of_a_new_file_stays() {
        let folder = own_folder();
        let path = folder.join("limits.json");
        let mine = folder.join("mine");
        fs::write(&mine, "text").unwrap();
        let link = folder.join("limits.json.1.0123456789abcdef.new");
        std::os::unix::fs::symlink(&mine, &link).unwrap();
        fs::create_dir(folder.join("limits.json.2.0123456789abcdef.new")).unwrap();
        assert_eq!(swapped(&path).unwrap(), json!({"swapped": true}));
        assert_eq!(fs::read_to_string(&link).unwrap(), "text");
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 4);
        fs::remove_dir_all(&folder).unwrap();
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn a_database_is_named_with_what_to_do() {
        let folder = own_folder();
        let path = folder.join("limits.db");
        let mut database = SQLITE.to_vec();
        database.extend([0xff; 100]);
        fs::write(&path, &database).unwrap();
        #[cfg(unix)]
        set_mode(&path, 0o600);
        for said in [stored(&path), swapped(&path)] {
            let said = said.unwrap_err().to_string();
            assert!(said.contains("is an SQLite database"), "{said}");
            assert!(said.contains("starts again at zero"), "{said}");
        }
        assert_eq!(fs::read(&path).unwrap(), database);
        fs::remove_dir_all(&folder).unwrap();
    }

    /// Folders are made once the way there is checked, and never left behind
    /// for a file that is refused.
    #[cfg(unix)]
    #[test]
    fn folders_are_made_only_where_the_file_may_be() {
        use std::os::unix::fs::PermissionsExt;
        let top = own_folder();
        let create = |path: &Path| call("limits.fileCreate", path, json!({"folders": true}));
        let path = top.join("a").join("b").join("limits.json");
        assert!(call("limits.fileCreate", &path, json!({})).is_err());
        assert!(!top.join("a").exists());
        assert_eq!(create(&path).unwrap(), json!({"made": true}));
        for folder in ["a", "a/b"] {
            let mode = fs::metadata(top.join(folder)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700, "{folder}");
        }
        // A folder others may change, reached straight and through a link.
        let open = top.join("open");
        fs::create_dir(&open).unwrap();
        set_mode(&open, 0o777);
        std::os::unix::fs::symlink(&top, open.join("link")).unwrap();
        for path in ["open/new/limits.json", "open/link/new/limits.json"] {
            assert!(create(&top.join(path)).is_err(), "{path}");
        }
        assert!(!open.join("new").exists());
        assert!(!top.join("new").exists());
        // Another program keeps the new folder's file from being made.
        fs::write(top.join("text"), "").unwrap();
        assert!(create(&top.join("text").join("new").join("limits.json")).is_err());
        assert!(call("limits.fileCreate", &path, json!({"folders": 1})).is_err());
        fs::remove_dir_all(&top).unwrap();
    }

    #[test]
    fn a_short_path_is_refused() {
        assert!(
            read_json(&json!({"fn": "limits.fileRead", "path": "limits.json", "key": "k"}))
                .is_err()
        );
    }
}
