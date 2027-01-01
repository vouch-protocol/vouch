//! The one part of the audit trail that opens a file. Native builds only,
//! behind the `trail-file` feature.
//!
//! The chain rules are in `audit_trail.rs`. This file reads and writes the
//! bytes, and builds no line itself.
//!
//! The library keeps nothing between calls. What it knows about an open trail
//! goes back to the caller as text (`"file"`), and the caller hands that text
//! back, unread, with the next append. The caller keeps one lock around it and
//! replaces it only after a yes.
//!
//! A writer takes the same lock on the file as the Python writer (`flock` on
//! Linux and macOS), and the lock file `<trail>.lock` that Python and Node
//! take too, so programs in different languages can share one trail. What
//! holds when a writer stops part way, or loses its lock, is at [`Turn`].
//! Keep the trail on a local disk, in a folder only its writer can change: a
//! network drive may ignore the lock, and only the last part of the path is
//! checked for a link.
//!
//! When a trail is opened while a copy is being put in its place, its last line
//! is not certain yet: the copy may lack it. Until this writer's first append,
//! that one line may differ, and no other. Who can write to the folder could
//! put a copy file there to cause this. A signed head is what proves the trail.

use std::fs::{File, Metadata, OpenOptions, TryLockError};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Seek, SeekFrom, Write};
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::audit_trail::{self, ChainState, LineProblem};
use crate::error::{CoreError, Result};
use crate::rule_request::{object, refuse, refused, rule_from, Rule};

/// Every rule here, by its name in `fn`. This is the one list of them.
const RULES: &[(&str, Rule)] = &[
    ("open", open_json),
    ("append", append_json),
    ("read", read_json),
    ("truncateTornTail", truncate_torn_tail_json),
    ("history", crate::history_files::history_files_json),
];

/// The form of the `"file"` text. Any other number is refused.
const FILE_TEXT_VERSION: u64 = 2;

/// How much of the end of a file is read at a time, to find its last line.
const TAIL_BLOCK: u64 = 64 * 1024;

/// What `open` and `read` take: the file, and a signed head with the keys of
/// whoever signed it.
const HEAD_MEMBERS: [&str; 6] = [
    "fn",
    "path",
    "signedHead",
    "publicKey",
    "mldsaPublicKey",
    "requirePostQuantum",
];

/// The largest trail file whose text `read` hands back, and the longest
/// line, its newline included, that any rule here reads or writes: 64 MiB.
/// A longer line is refused before all of it is read into memory. A larger
/// file is still checked, one line at a time.
pub const MAX_TRAIL_BYTES: u64 = 64 * 1024 * 1024;

/// [`rules_json`] for a request given as JSON text, as every binding sends
/// it. The text is read strictly: a name given twice or a whole number past
/// 64 bits is an error, and `-0` is the whole number 0, as Python reads it.
/// So an entry is written to the file exactly as Python writes it.
pub fn rules_json_text(request: String) -> Result<Value> {
    rules_json(&crate::rule_request::read_json_text(&request)?)
}

/// Every rule that opens a trail file, as one JSON request: `{"fn": "open" |
/// "append" | "read" | "truncateTornTail", ...}`.
pub fn rules_json(request: &Value) -> Result<Value> {
    if !cfg!(any(unix, windows)) {
        return refuse(
            "this system has no file lock the library can use, so it writes no trail file",
        );
    }
    rule_from(RULES, request)?(request)
}

// ---------------------------------------------------------------------------
// The four rules
// ---------------------------------------------------------------------------

/// `{"path", "signedHead"?, "publicKey"?, "mldsaPublicKey"?,
/// "requirePostQuantum"?}` to `{"file", "state",
/// "provenCount"}`.
///
/// It reads the whole file and checks every line. A file that is not there is
/// a new, empty trail; the first append makes it. With a signed head, the file
/// must hold at least the head's entries, ending in the head's hash, and
/// `provenCount` is how many entries the head covers. Without one it is 0.
fn open_json(request: &Value) -> Result<Value> {
    let members = object(request, &HEAD_MEMBERS)?;
    let path = path_member(members)?;
    let head = match audit_trail::head_member(members)? {
        Some(head) => Some(checked_head(&head)?),
        None => None,
    };
    let marks: Vec<u64> = head.iter().map(|h| h.count).collect();

    let mut unsettled = false;
    let read = read_settled(&path, |file| {
        let meta = file
            .metadata()
            .map_err(|e| io_refusal("look at", &path, &e))?;
        check_owned(&meta, &path)?;
        let scan = scan(file, &marks, u64::MAX)?;
        let tail = tail_of(file, scan.size, &path)?;
        let after = file
            .metadata()
            .map_err(|e| io_refusal("look at", &path, &e))?;
        let seen = match after.len() == scan.size {
            true => fingerprint(&after),
            false => None,
        };
        Ok((scan, identity(&after), seen, true, tail))
    })?;
    let (scan, identity, seen, exists, tail) = match read {
        None => (
            Scan::empty(marks.len()),
            None,
            None,
            false,
            LastLine::of(b""),
        ),
        Some((read, settled)) => {
            unsettled = !settled;
            read
        }
    };

    let proven = match &head {
        None => 0,
        Some(h) => {
            if scan.chain.count < h.count {
                return refuse(format!(
                    "the audit trail does not match its signed head: truncated. The head \
                     covers {} entries and the file holds {}",
                    h.count, scan.chain.count
                ));
            }
            let at = match h.count {
                0 => Some(audit_trail::GENESIS_HASH.to_string()),
                _ => scan.at[0].clone(),
            };
            if at.as_deref() != Some(h.head.as_str()) {
                return refuse(format!(
                    "the audit trail does not match its signed head: head_mismatch. After {} \
                     entries the file does not carry the hash the head names",
                    h.count
                ));
            }
            h.count
        }
    };

    // The last line may be one that the copy lacks. What a signed head covers
    // is not in doubt.
    let mut opened = scan.chain.clone();
    unsettled = unsettled && proven < scan.chain.count;
    if unsettled {
        opened = scan.before.clone();
    }
    let tracked = Tracked {
        path,
        exists,
        identity,
        seen,
        size: scan.size,
        ends_newline: scan.ends_newline,
        last: LastLine::of(&scan.last),
        tail,
        chain: scan.chain.clone(),
        opened,
        unsettled,
    };
    Ok(json!({
        "file": tracked.to_text(),
        "state": audit_trail::state_json(&scan.chain),
        "provenCount": proven,
    }))
}

/// `{"file", "entry", "sync"?}` to `{"file", "line", "entryHash", "state"}`.
///
/// In order: take a [`Turn`], open without following a link (and make the
/// file only if it was not there at open), lock, check it is a regular file
/// with one link and this user as owner, check nothing
/// changed since this writer left it (or check only what other writers added
/// after this writer's last line, or read it all again and find this writer's
/// chain at its start), write one line, sync, check the size, and check that
/// the turn was this writer's to the end; else it takes another. With
/// `"sync": false` the line is handed to the system without waiting for the
/// disk: a power cut may then lose the last entries, never break the chain.
/// The first time this writer writes to a file that was not there at open,
/// the folder that holds it is synced before the line is written, so the
/// file is still there after a power cut. Only then does it say yes. Any
/// doubt refuses, and the entry is not recorded.
fn append_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "file", "entry", "sync"])?;
    let sync = match members.get("sync") {
        None | Some(Value::Null) => true,
        Some(Value::Bool(sync)) => *sync,
        Some(_) => return refuse("sync must be true or false"),
    };
    let text = members
        .get("file")
        .and_then(Value::as_str)
        .ok_or_else(|| refused("file must be the text that open or the last append gave back"))?;
    let entry = members
        .get("entry")
        .ok_or_else(|| refused("entry is required"))?;
    let mut tracked = Tracked::from_text(text)?;

    // Build the line once before the disk is touched, so an entry that is
    // refused leaves nothing behind.
    build_line(&tracked.chain, entry)?;

    let start = Instant::now();
    let mut wrote = None;
    let (line, entry_hash) = loop {
        let mut next = tracked.clone();
        if let Some(done) = append_in_turn(&mut next, entry, sync, &mut wrote)? {
            tracked = next;
            break done;
        }
        if start.elapsed() >= LOCK_WAIT {
            let end = match wrote {
                None => "Nothing was written. Try again",
                Some(_) => {
                    "This entry is not counted as recorded. Open the trail again to see \
                     whether it is there"
                }
            };
            return refuse(format!(
                "other programs keep taking over the audit trail {}. {end}",
                shown(&tracked.path)
            ));
        }
    };
    Ok(json!({
        "file": tracked.to_text(),
        "line": line,
        "entryHash": entry_hash,
        "state": audit_trail::state_json(&tracked.chain),
    }))
}

/// The line a writer wrote before it lost its turn.
struct Wrote {
    /// How many entries the trail holds with it.
    count: u64,
    line: String,
    hash: String,
}

/// One turn at an append: the line and its hash, or None when another program
/// took the turn over. `wrote` is what a turn that was lost had written: the
/// next one looks for it before it writes.
fn append_in_turn(
    tracked: &mut Tracked,
    entry: &Value,
    sync: bool,
    wrote: &mut Option<Wrote>,
) -> Result<Option<(String, String)>> {
    let Some(turn) = Turn::take(&tracked.path, sync)? else {
        return Ok(None);
    };
    let written = (|| {
        let file = open_for_append(tracked)?;
        let _held = Held::exclusive(&file)?;
        if turn.lost()? {
            return Ok(None);
        }
        // The file is new to this writer, and still empty or as another writer
        // left it. Its folder entry is saved first, so a failure here leaves
        // nothing of this entry behind, and the next try saves it again.
        if !tracked.exists {
            sync_folder(&tracked.path)?;
        }
        append_locked(tracked, &file, entry, sync, wrote).map(Some)
    })();
    match turn.lost()? {
        true => Ok(None),
        false => written,
    }
}

/// `{"path", "signedHead"?, "publicKey"?, "mldsaPublicKey"?,
/// "requirePostQuantum"?}` to the answer of `trailRead`,
/// the text and `textLeftOut`. The path is the caller's own, never text from
/// outside.
///
/// For someone who checks a trail they did not write: it refuses a link at
/// the path and anything that is not a regular file, and it reads under a
/// shared lock, so it never sees half of a line being written. A trail of
/// any size is checked, one line at a time. The text is handed back only
/// when every line is a trail line and the file is at most
/// [`MAX_TRAIL_BYTES`]; else it is null, and for a larger file `textLeftOut`
/// is true.
fn read_json(request: &Value) -> Result<Value> {
    let members = object(request, &HEAD_MEMBERS)?;
    let path = path_member(members)?;
    let head = audit_trail::head_member(members)?;
    let read = read_settled(&path, |file| {
        read_trail(file, head.as_ref(), MAX_TRAIL_BYTES)
    })?;
    let ((check, text), _) = read.ok_or_else(|| {
        refused(format!(
            "there is no trail file at {path}",
            path = shown(&path)
        ))
    })?;
    let left_out = matches!(text, Kept::LeftOut);
    let mut answer = audit_trail::check_answer(&check);
    answer["text"] = match (text, check.malformed_line) {
        (Kept::Text(text), None) => Value::String(text),
        _ => Value::Null,
    };
    answer["textLeftOut"] = Value::Bool(left_out);
    Ok(answer)
}

/// The text [`read_trail`] kept.
enum Kept {
    Text(String),
    /// The file is larger than the most it keeps.
    LeftOut,
}

/// Check a whole trail file from its start, one line at a time, and keep its
/// text when it is at most `keep` bytes. A line longer than
/// [`MAX_TRAIL_BYTES`] is a malformed line. A line that is not UTF-8 is an
/// error, as a file that is not UTF-8 text is.
fn read_trail(
    file: &File,
    head: Option<&audit_trail::HeadMember<'_>>,
    keep: u64,
) -> Result<(audit_trail::TrailCheck, Kept)> {
    let unreadable =
        |e: io::Error| refused(format!("could not read the trail file ({})", e.kind()));
    let mut checker = audit_trail::TextCheck::new(
        None,
        &[],
        head.map(|h| &h.head),
        head.map(|h| h.rule()).unwrap_or_default(),
    )?;
    let mut start = file;
    start.seek(SeekFrom::Start(0)).map_err(unreadable)?;
    let mut reader = BufReader::new(start);
    let mut kept: Option<Vec<u8>> = Some(Vec::new());
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = (&mut reader)
            .take(MAX_TRAIL_BYTES + 1)
            .read_until(b'\n', &mut buf)
            .map_err(unreadable)?;
        if n == 0 {
            break;
        }
        if n as u64 > MAX_TRAIL_BYTES {
            checker.malformed_line();
            break;
        }
        if let Some(text) = &mut kept {
            match text.len() as u64 + n as u64 > keep {
                true => kept = None,
                false => text.extend_from_slice(&buf),
            }
        }
        let body = buf.strip_suffix(b"\n").unwrap_or(&buf);
        let line = std::str::from_utf8(body)
            .map_err(|_| refused("entry_malformed: the trail file is not UTF-8 text"))?;
        if !checker.line(line)? {
            break;
        }
    }
    let kept = match kept {
        Some(bytes) => Kept::Text(
            String::from_utf8(bytes)
                .map_err(|_| refused("entry_malformed: the trail file is not UTF-8 text"))?,
        ),
        None => Kept::LeftOut,
    };
    Ok((checker.finish(), kept))
}

/// `{"path"}` to `{"removed"}`: how many bytes were cut from the end.
///
/// Remove a last line that was cut off by a crash. Only a person asks for
/// this, after looking at the file. It cuts the file back to the end of its
/// last whole line and touches nothing else. A last line that is a whole entry
/// and only lacks its newline stays, and so does everything when the file ends
/// with a newline: the answer is then 0. A last line that this library cannot
/// read as either is refused, for a person to look at.
///
/// Nothing is cut from a file that is not a trail: the whole lines before
/// the cut must be a good chain, and when they hold no entry, the cut line
/// must start the way an entry does.
fn truncate_torn_tail_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "path"])?;
    let path = path_member(members)?;
    // A file that is not there is refused before a lock is made next to it.
    open_to_cut(&path)?;
    let start = Instant::now();
    let mut before = 0;
    loop {
        if let Some(turn) = Turn::take(&path, true)? {
            let removed = cut_in_turn(&path, &turn);
            if !turn.lost()? {
                // What a turn that was lost took off may be off already.
                let removed = removed?;
                return Ok(json!({ "removed": if removed == 0 { before } else { removed } }));
            }
            before = removed.unwrap_or(before);
        }
        if start.elapsed() >= LOCK_WAIT {
            return refuse(format!(
                "other programs keep taking over the audit trail {}. Try again",
                shown(&path)
            ));
        }
    }
}

fn open_to_cut(path: &str) -> Result<File> {
    open_existing(path, true)?
        .ok_or_else(|| refused(format!("there is no trail file at {}", shown(path))))
}

/// The part of `truncateTornTail` done in a turn: how many bytes it took off.
fn cut_in_turn(path: &str, turn: &Turn) -> Result<u64> {
    let file = open_to_cut(path)?;
    let _held = Held::exclusive(&file)?;
    if turn.lost()? {
        return Ok(0);
    }
    let meta = file
        .metadata()
        .map_err(|e| io_refusal("look at", path, &e))?;
    check_writable(&meta, path)?;
    let size = meta.len();
    let (cut, fragment) = last_fragment(&file, size, path)?;
    if fragment.is_empty() {
        return Ok(0);
    }
    match judge_fragment(&fragment) {
        Tail::Keep => Ok(0),
        Tail::Remove => {
            check_before_cut(&file, cut, &fragment)?;
            file.set_len(cut)
                .and_then(|()| file.sync_all())
                .map_err(|e| io_refusal("cut", path, &e))?;
            Ok(size - cut)
        }
        Tail::Unsure => refuse(
            "the last line of the trail file is whole text that this library cannot \
             read as an entry or as a cut line. Nothing was removed: look at the file \
             and fix it by hand",
        ),
    }
}

/// How every line a writer writes begins.
const ENTRY_START: &[u8] = b"{\"seq\": ";

/// Refuse to cut a file that is not a trail: the `cut` bytes before the last
/// line must be a good chain, and when they hold no entry, the cut line must
/// start the way an entry does.
fn check_before_cut(file: &File, cut: u64, fragment: &[u8]) -> Result<()> {
    let nothing_removed = |why: String| {
        refused(format!(
            "{why}. Nothing was removed: this does not look like a trail file with a cut \
             last line"
        ))
    };
    let before = scan(file, &[], cut).map_err(|e| nothing_removed(e.to_string()))?;
    let starts_like_entry = fragment.starts_with(ENTRY_START) || ENTRY_START.starts_with(fragment);
    if before.chain.count == 0 && !starts_like_entry {
        return Err(nothing_removed(
            "the file holds no entry, and its last line does not start like one".into(),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// What the caller keeps between calls
// ---------------------------------------------------------------------------

/// Which file a writer opened: its device, inode and owner. Systems that do
/// not give these have none, and every append reads the file again.
type Identity = [u64; 3];

/// How a file looked: device, inode, size, and the seconds and nanoseconds of
/// its modification and change times.
type Fingerprint = [u64; 7];

/// The last line of the bytes a writer has checked, with its newline when it
/// has one: its length and SHA-256.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LastLine {
    len: u64,
    hash: String,
}

impl LastLine {
    fn of(bytes: &[u8]) -> Self {
        LastLine {
            len: bytes.len() as u64,
            hash: audit_trail::hex(&Sha256::digest(bytes)),
        }
    }
}

/// Everything the library knows about an open trail. It travels as the
/// `"file"` text.
#[derive(Debug, Clone)]
struct Tracked {
    path: String,
    /// Whether the file was there at open, or an append has made it since.
    exists: bool,
    identity: Option<Identity>,
    /// How the file looked when this writer last left it. None means read it
    /// all again before the next append.
    seen: Option<Fingerprint>,
    /// How many bytes of the file this writer has checked.
    size: u64,
    ends_newline: bool,
    last: LastLine,
    /// The last TAIL_BYTES of what this writer checked (all of it when it is
    /// shorter): an edit there made within one clock tick of the last write
    /// changes it, even when the file keeps its size and times.
    tail: LastLine,
    /// Where the chain stands now.
    chain: ChainState,
    /// Where the chain stood at open. A file that no longer holds it was
    /// rewritten.
    opened: ChainState,
    /// Whether a copy was still being put in the trail's place when the trail
    /// was read at open. Then `opened` stands before the last line, and the
    /// first append takes the file as it is after that line.
    unsettled: bool,
}

/// The members of the `"file"` text, all of them required.
const FILE_TEXT_MEMBERS: &[&str] = &[
    "version",
    "path",
    "exists",
    "identity",
    "seen",
    "size",
    "endsNewline",
    "lastLength",
    "lastHash",
    "tailLength",
    "tailHash",
    "count",
    "head",
    "openedCount",
    "openedHead",
    "unsettled",
];

impl Tracked {
    fn to_text(&self) -> String {
        json!({
            "version": FILE_TEXT_VERSION,
            "path": self.path,
            "exists": self.exists,
            "identity": self.identity,
            "seen": self.seen,
            "size": self.size,
            "endsNewline": self.ends_newline,
            "lastLength": self.last.len,
            "lastHash": self.last.hash,
            "tailLength": self.tail.len,
            "tailHash": self.tail.hash,
            "count": self.chain.count,
            "head": self.chain.head,
            "openedCount": self.opened.count,
            "openedHead": self.opened.head,
            "unsettled": self.unsettled,
        })
        .to_string()
    }

    /// Read the `"file"` text back. Anything that is not what
    /// [`Tracked::to_text`] writes, or that does not fit together, is refused.
    fn from_text(text: &str) -> Result<Self> {
        let bad = || refused("file is not the text that open or the last append gave back");
        let value = crate::authority_state::parse_json_no_duplicates(text).map_err(|_| bad())?;
        let members = object(&value, FILE_TEXT_MEMBERS).map_err(|_| bad())?;
        if members.len() != FILE_TEXT_MEMBERS.len() {
            return Err(bad());
        }
        let number = |name: &str| members.get(name).and_then(Value::as_u64).ok_or_else(bad);
        let flag = |name: &str| members.get(name).and_then(Value::as_bool).ok_or_else(bad);
        let hash = |name: &str| {
            members
                .get(name)
                .and_then(Value::as_str)
                .filter(|h| audit_trail::is_hash(h))
                .map(str::to_owned)
                .ok_or_else(bad)
        };
        let numbers = |name: &str, n: usize| -> Result<Option<Vec<u64>>> {
            match members.get(name) {
                Some(Value::Null) => Ok(None),
                Some(Value::Array(items)) if items.len() == n => items
                    .iter()
                    .map(|v| v.as_u64().ok_or_else(bad))
                    .collect::<Result<Vec<u64>>>()
                    .map(Some),
                _ => Err(bad()),
            }
        };
        if number("version")? != FILE_TEXT_VERSION {
            return Err(bad());
        }
        let path = members
            .get("path")
            .and_then(Value::as_str)
            .filter(|p| usable_path(p))
            .ok_or_else(bad)?
            .to_owned();
        let identity = numbers("identity", 3)?.map(|v| [v[0], v[1], v[2]]);
        let seen = numbers("seen", 7)?.map(|v| [v[0], v[1], v[2], v[3], v[4], v[5], v[6]]);
        let tracked = Tracked {
            path,
            exists: flag("exists")?,
            identity,
            seen,
            size: number("size")?,
            ends_newline: flag("endsNewline")?,
            last: LastLine {
                len: number("lastLength")?,
                hash: hash("lastHash")?,
            },
            tail: LastLine {
                len: number("tailLength")?,
                hash: hash("tailHash")?,
            },
            chain: ChainState {
                count: number("count")?,
                head: hash("head")?,
            },
            opened: ChainState {
                count: number("openedCount")?,
                head: hash("openedHead")?,
            },
            unsettled: flag("unsettled")?,
        };
        if !tracked.fits_together() {
            return Err(bad());
        }
        Ok(tracked)
    }

    fn fits_together(&self) -> bool {
        let empty_is_genesis = |c: &ChainState| c.count > 0 || c.head == audit_trail::GENESIS_HASH;
        let not_made_yet = self.size == 0 && self.identity.is_none() && self.seen.is_none();
        empty_is_genesis(&self.chain)
            && empty_is_genesis(&self.opened)
            && self.opened.count <= self.chain.count
            && (self.opened.count != self.chain.count || self.opened.head == self.chain.head)
            && (!self.unsettled || self.opened.count + 1 == self.chain.count)
            && self.last.len <= self.size
            && self.tail.len == self.size.min(TAIL_BYTES)
            && self.last.len <= MAX_TRAIL_BYTES
            && (self.chain.count == 0 || self.size > 0)
            && (self.exists || not_made_yet)
            && self.seen.is_none_or(|s| s[2] == self.size)
            && (cfg!(not(unix)) || self.exists == self.identity.is_some())
    }
}

// ---------------------------------------------------------------------------
// Request members
// ---------------------------------------------------------------------------

fn usable_path(path: &str) -> bool {
    !path.is_empty() && !path.contains('\0')
}

fn path_member(members: &Map<String, Value>) -> Result<String> {
    match members.get("path") {
        Some(Value::String(path)) if usable_path(path) => Ok(path.clone()),
        _ => refuse("path must be the trail file's path, as text"),
    }
}

/// Where a signed head says the chain stood, once its signature holds. A key
/// that cannot be used verifies nothing.
fn checked_head(given: &audit_trail::HeadMember<'_>) -> Result<ChainState> {
    let head = &given.head;
    let key = head.key.as_ref().map_or(&[][..], |k| &k[..]);
    let head =
        audit_trail::check_head_with(head.document, key, given.rule()).map_err(|reasons| {
            refused(format!(
                "the audit trail does not match its signed head: {}",
                reasons.join(", ")
            ))
        })?;
    if !audit_trail::is_hash(&head.head) {
        return refuse("the audit trail does not match its signed head: head_malformed");
    }
    Ok(head)
}

// ---------------------------------------------------------------------------
// Appending
// ---------------------------------------------------------------------------

/// The line for `entry` after `chain`, and where the chain stands after it.
/// The line must read back as exactly that next entry, and with its newline
/// it must fit in [`MAX_TRAIL_BYTES`], so a line that no reader takes is
/// never written.
fn build_line(chain: &ChainState, entry: &Value) -> Result<(String, ChainState)> {
    let (line, next) = audit_trail::append(chain, audit_trail::new_entry(Some(entry))?)?;
    let reads_back = !line.is_empty()
        && (line.len() as u64) < MAX_TRAIL_BYTES
        && !line.contains(['\n', '\r'])
        && next.count == chain.count + 1
        && audit_trail::read_line(chain, &line).as_ref() == Ok(&next);
    if !reads_back {
        return refuse("the new line does not read back as the next entry, so nothing was written");
    }
    Ok((line, next))
}

/// Open the trail file to append to it. It is made only when it was not
/// there at open and nobody has made it since.
fn open_for_append(tracked: &Tracked) -> Result<File> {
    if !tracked.exists {
        if let Some(file) = create_new(&tracked.path)? {
            return Ok(file);
        }
    }
    match open_existing(&tracked.path, true)? {
        Some(file) => Ok(file),
        None if tracked.exists => refuse(format!(
            "the trail file {} is gone. It was there when this trail was opened, so nothing \
             was written",
            shown(&tracked.path)
        )),
        None => refuse(format!(
            "the trail file {} was made and taken away again while it was opened, so nothing \
             was written",
            shown(&tracked.path)
        )),
    }
}

/// The part of an append done under the file's lock. On a yes, `tracked` is
/// where the file now stands. `wrote` is what a turn that was lost had written.
fn append_locked(
    tracked: &mut Tracked,
    file: &File,
    entry: &Value,
    sync: bool,
    wrote: &mut Option<Wrote>,
) -> Result<(String, String)> {
    let path = tracked.path.clone();
    let look = |file: &File| {
        file.metadata()
            .map_err(|e| io_refusal("look at", &path, &e))
    };
    let meta = look(file)?;
    check_writable(&meta, &path)?;
    let id = identity(&meta);
    if let Some(mine) = wrote {
        // Is the line in the file that is there now?
        let at = read_again(tracked, file, mine.count)?;
        if at.as_deref() == Some(mine.hash.as_str()) {
            tracked.exists = true;
            tracked.identity = id;
            tracked.seen = None;
            return Ok((mine.line.clone(), mine.hash.clone()));
        }
    } else if !unchanged(tracked, file, &meta)? && !read_tail(tracked, file, &meta)? {
        read_again(tracked, file, 0)?;
    }
    tracked.unsettled = false;
    if look(file)?.len() != tracked.size {
        return refuse(format!(
            "another program wrote to {path} without taking its lock, so nothing was written",
            path = shown(&path)
        ));
    }

    let (line, next) = build_line(&tracked.chain, entry)?;
    let mut bytes = Vec::with_capacity(line.len() + 2);
    if tracked.size > 0 && !tracked.ends_newline {
        bytes.push(b'\n');
    }
    bytes.extend_from_slice(line.as_bytes());
    bytes.push(b'\n');
    *wrote = Some(Wrote {
        count: next.count,
        line: line.clone(),
        hash: next.head.clone(),
    });
    write_and_sync(file, tracked.size, &bytes, &path, sync)?;

    let after = look(file)?;
    if after.len() != tracked.size + bytes.len() as u64 {
        return refuse(format!(
            "another program wrote to {path} at the same moment without taking its lock. \
             This entry may be out of place, so it is not counted as recorded. Open the \
             trail again to see where it stands",
            path = shown(&path)
        ));
    }
    tracked.size += bytes.len() as u64;
    tracked.ends_newline = true;
    tracked.last = LastLine::of(&bytes[bytes.len() - line.len() - 1..]);
    tracked.tail = tail_of(file, tracked.size, &path)?;
    tracked.chain = next;
    tracked.exists = true;
    tracked.identity = id;
    tracked.seen = fingerprint(&after);
    let head = tracked.chain.head.clone();
    Ok((line, head))
}

/// Whether the file is as this writer left it, judged without reading it all:
/// the same file, size and times, and the same last line. A rewrite that
/// leaves a valid chain must change the last line, because every entry's
/// hash feeds the next, so the last check catches one made within the clock
/// tick of the last write.
///
/// The last line must also be the entry the `"file"` text names: its place
/// and hash, and whether it ends with a newline. When any of this does not
/// agree, or cannot be told, the whole file is read again.
fn unchanged(tracked: &Tracked, file: &File, meta: &Metadata) -> Result<bool> {
    let (Some(seen), Some(now)) = (tracked.seen, fingerprint(meta)) else {
        return Ok(false);
    };
    if seen != now {
        return Ok(false);
    }
    if tracked.size == 0 {
        return Ok(tracked.chain.count == 0);
    }
    let mut last = vec![0u8; tracked.last.len as usize];
    read_at(file, tracked.size - tracked.last.len, &mut last)
        .map_err(|e| io_refusal("read", &tracked.path, &e))?;
    Ok(LastLine::of(&last) == tracked.last
        && tracked.ends_newline == last.ends_with(b"\n")
        && is_last_entry(&last, &tracked.chain)
        && tail_of(file, tracked.size, &tracked.path)? == tracked.tail)
}

/// Whether a line is the entry that brought a chain to `chain`: its `seq` is
/// one less than the count and its `entry_hash` is the head.
fn is_last_entry(line: &[u8], chain: &ChainState) -> bool {
    let body = line.strip_suffix(b"\n").unwrap_or(line);
    let Ok(text) = std::str::from_utf8(body) else {
        return false;
    };
    let Ok(entry) = crate::authority_state::parse_json_no_duplicates(text) else {
        return false;
    };
    chain.count > 0
        && entry.get("seq").and_then(Value::as_u64) == Some(chain.count - 1)
        && entry.get("entry_hash").and_then(Value::as_str) == Some(chain.head.as_str())
}

/// Read the whole file again and take on what other writers added, but only
/// when it still holds this writer's chain at its start: the entry at this
/// writer's count carries this writer's head, and the head seen at open is
/// still there. A file that was cut, rewritten or forked is refused. Gives the
/// head the file has after `also` entries.
///
/// When the trail was opened while a copy was being put in its place, the last
/// line read then may be missing from the copy: a writer that stood still wrote
/// it late, and it was never counted as recorded. This writer has added nothing
/// after it, so the file must hold every line before that one.
fn read_again(tracked: &mut Tracked, file: &File, also: u64) -> Result<Option<String>> {
    let opened = tracked.opened.count;
    let must_hold = match tracked.unsettled {
        true => tracked.opened.clone(),
        false => tracked.chain.clone(),
    };
    let mine = must_hold.count;
    let mut scan = scan(file, &[mine, opened, also], u64::MAX)?;
    if scan.chain.count < mine {
        return refuse(format!(
            "the audit trail file was truncated: it holds {} entries, this writer holds {mine}. \
             {LOOK_FIRST}",
            scan.chain.count
        ));
    }
    if mine > 0 && scan.at[0].as_deref() != Some(must_hold.head.as_str()) {
        return refuse(format!(
            "the audit trail file was rewritten or forked: entry {} no longer carries this \
             writer's head hash. {LOOK_FIRST}",
            mine - 1
        ));
    }
    if opened > 0 && scan.at[1].as_deref() != Some(tracked.opened.head.as_str()) {
        return refuse("the audit trail file was rewritten: the head seen at open is gone");
    }
    tracked.size = scan.size;
    tracked.ends_newline = scan.ends_newline;
    tracked.last = LastLine::of(&scan.last);
    tracked.tail = tail_of(file, scan.size, &tracked.path)?;
    tracked.chain = scan.chain;
    tracked.unsettled = false;
    Ok(scan.at[2].take())
}

/// What a person can do about a file that does not hold this writer's chain.
const LOOK_FIRST: &str =
    "Nothing was written. Look at the file, and open the trail again if it is the right one";

/// Take on what other writers added after this writer's last line, checking
/// only those bytes, when the file still ends where this writer left it: the
/// same file, no shorter, and this writer's last line still at its place,
/// byte for byte, ending in a newline and carrying this writer's `seq` and
/// head. The chain goes on from this writer's state. False when any of this
/// does not hold: the caller then reads the whole file again.
fn read_tail(tracked: &mut Tracked, file: &File, meta: &Metadata) -> Result<bool> {
    let same_file = tracked.identity.is_some() && tracked.identity == identity(meta);
    if !same_file
        || tracked.size == 0
        || tracked.chain.count == 0
        || !tracked.ends_newline
        || meta.len() < tracked.size
        // Another writer only ever adds. The same size with other times means
        // the file was written over: read it all. (Where there are no times
        // to compare, the same size is taken as nothing added.)
        || (meta.len() == tracked.size && fingerprint(meta).is_some())
        || tracked.last.len == 0
        || tracked.last.len > tracked.size
    {
        return Ok(false);
    }
    let mut last = vec![0u8; tracked.last.len as usize];
    read_at(file, tracked.size - tracked.last.len, &mut last)
        .map_err(|e| io_refusal("read", &tracked.path, &e))?;
    if LastLine::of(&last) != tracked.last
        || !last.ends_with(b"\n")
        || !is_last_entry(&last, &tracked.chain)
        || tail_of(file, tracked.size, &tracked.path)? != tracked.tail
    {
        return Ok(false);
    }
    let added = scan_from(file, tracked.size, tracked.chain.clone(), &[], u64::MAX)?;
    if added.size > tracked.size {
        tracked.last = LastLine::of(&added.last);
        tracked.ends_newline = added.ends_newline;
    }
    tracked.size = added.size;
    tracked.tail = tail_of(file, added.size, &tracked.path)?;
    tracked.chain = added.chain;
    Ok(true)
}

/// How much of the end of the trail each append compares byte for byte.
const TAIL_BYTES: u64 = 16 * 1024;

/// The last TAIL_BYTES of the first `size` bytes of the file (all of them
/// when there are fewer), as a length and a hash.
fn tail_of(file: &File, size: u64, path: &str) -> Result<LastLine> {
    let len = size.min(TAIL_BYTES);
    let mut bytes = vec![0u8; len as usize];
    read_at(file, size - len, &mut bytes).map_err(|e| io_refusal("read", path, &e))?;
    Ok(LastLine::of(&bytes))
}

/// Write every byte and sync. On any failure the bytes are taken off again
/// when nothing else was added, and the answer is an error: the entry is not
/// recorded.
fn write_and_sync(file: &File, size: u64, bytes: &[u8], path: &str, sync: bool) -> Result<()> {
    let mut done = 0usize;
    let mut writer = file;
    let mut failure = None;
    while done < bytes.len() {
        match writer.write(&bytes[done..]) {
            Ok(0) => {
                failure = Some(io::Error::from(ErrorKind::WriteZero));
                break;
            }
            Ok(n) => done += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => {
                failure = Some(e);
                break;
            }
        }
    }
    let failure = match failure {
        Some(e) => Some(("write to", e)),
        None if sync => file.sync_all().err().map(|e| ("save to disk", e)),
        None => None,
    };
    let Some((what, e)) = failure else {
        return Ok(());
    };
    let taken_back = file.metadata().is_ok_and(|m| m.len() == size + done as u64)
        && file.set_len(size).and_then(|()| file.sync_all()).is_ok();
    let after = match taken_back {
        true => "The entry is not recorded, and the file is as it was",
        false => {
            "The entry is not recorded. The file may now end in a cut line: look at it, then \
             call truncateTornTail"
        }
    };
    refuse(format!(
        "could not {what} {path} ({}). {after}",
        e.kind(),
        path = shown(path)
    ))
}

// ---------------------------------------------------------------------------
// Reading a trail one line at a time
// ---------------------------------------------------------------------------

/// What a pass over a file found.
struct Scan {
    chain: ChainState,
    /// Where the chain stood before the last entry read.
    before: ChainState,
    /// How many bytes were read.
    size: u64,
    ends_newline: bool,
    /// The last line, with its newline when it has one.
    last: Vec<u8>,
    /// The chain's head when it held each asked-for count of entries.
    at: Vec<Option<String>>,
}

impl Scan {
    fn empty(marks: usize) -> Self {
        let start = ChainState {
            count: 0,
            head: audit_trail::GENESIS_HASH.into(),
        };
        Scan {
            chain: start.clone(),
            before: start,
            size: 0,
            ends_newline: true,
            last: Vec::new(),
            at: vec![None; marks],
        }
    }
}

/// Read the first `end` bytes of a trail, one line at a time, so a trail of
/// any size is checked without holding it all. A line longer than
/// [`MAX_TRAIL_BYTES`] is refused before all of it is read. Each line must
/// continue the chain. Empty lines are passed over. `marks` are entry counts
/// whose head the caller wants to know.
fn scan(file: &File, marks: &[u64], end: u64) -> Result<Scan> {
    let genesis = Scan::empty(0).chain;
    scan_from(file, 0, genesis, marks, end)
}

/// [`scan`] from byte `from` on, going on from `chain`, the chain state the
/// bytes before `from` end in. Line numbers in a refusal count from `from`.
fn scan_from(file: &File, from: u64, chain: ChainState, marks: &[u64], end: u64) -> Result<Scan> {
    let unreadable =
        |e: io::Error| refused(format!("could not read the trail file ({})", e.kind()));
    let mut found = Scan::empty(marks.len());
    found.chain = chain;
    found.size = from;
    let mut start = file;
    start.seek(SeekFrom::Start(from)).map_err(unreadable)?;
    let mut reader = BufReader::new(start.take(end.saturating_sub(from)));
    let mut buf = Vec::new();
    let mut line_number = 0u64;
    loop {
        buf.clear();
        let n = (&mut reader)
            .take(MAX_TRAIL_BYTES + 1)
            .read_until(b'\n', &mut buf)
            .map_err(unreadable)?;
        if n == 0 {
            break;
        }
        if n as u64 > MAX_TRAIL_BYTES {
            return refuse(format!(
                "line {}: entry_malformed: the line is longer than {MAX_TRAIL_BYTES} bytes",
                line_number + 1
            ));
        }
        found.size += n as u64;
        line_number += 1;
        found.last.clear();
        found.last.extend_from_slice(&buf);
        let body = buf.strip_suffix(b"\n").unwrap_or(&buf);
        if body.is_empty() {
            continue;
        }
        let text = std::str::from_utf8(body).map_err(|_| {
            refused(format!(
                "line {line_number}: entry_malformed: the line is not UTF-8 text"
            ))
        })?;
        let next = match audit_trail::read_line(&found.chain, text) {
            Ok(next) => next,
            Err(LineProblem::Malformed) => {
                return refuse(format!(
                    "line {line_number}: entry_malformed: the line is not exactly the line \
                     this trail writes for its entry"
                ))
            }
            Err(LineProblem::Broken) => {
                return refuse(format!(
                    "the audit trail file does not verify (broken at seq {})",
                    found.chain.count
                ))
            }
        };
        if next.count != found.chain.count + 1 || !audit_trail::is_hash(&next.head) {
            return refuse("the trail rules gave back a chain state that does not follow");
        }
        found.before = std::mem::replace(&mut found.chain, next);
        for (mark, at) in marks.iter().zip(found.at.iter_mut()) {
            if *mark == found.chain.count {
                *at = Some(found.chain.head.clone());
            }
        }
    }
    found.ends_newline = found.size == from || found.last.ends_with(b"\n");
    Ok(found)
}

/// Where the last whole line ends, and the bytes after it. With a newline at
/// the end of the file there are none. A last line longer than
/// [`MAX_TRAIL_BYTES`] is refused before all of it is read.
fn last_fragment(file: &File, size: u64, path: &str) -> Result<(u64, Vec<u8>)> {
    let too_long = || {
        refuse(format!(
            "the last line of the trail file {path} is longer than {MAX_TRAIL_BYTES} bytes. \
             Nothing was removed: look at the file and fix it by hand",
            path = shown(path)
        ))
    };
    let mut tail: Vec<u8> = Vec::new();
    let mut end = size;
    while end > 0 {
        let start = end.saturating_sub(TAIL_BLOCK);
        let mut block = vec![0u8; (end - start) as usize];
        read_at(file, start, &mut block).map_err(|e| io_refusal("read", path, &e))?;
        let cut = block.iter().rposition(|&b| b == b'\n');
        if let Some(at) = cut {
            block.drain(..=at);
        }
        block.extend_from_slice(&tail);
        if block.len() as u64 > MAX_TRAIL_BYTES {
            return too_long();
        }
        if let Some(at) = cut {
            return Ok((start + at as u64 + 1, block));
        }
        tail = block;
        end = start;
    }
    Ok((0, tail))
}

/// What to do with the bytes after a file's last newline.
#[derive(Debug, PartialEq, Eq)]
enum Tail {
    /// A whole entry that only lacks its newline.
    Keep,
    /// Part of a line, or something that is surely not an entry.
    Remove,
    /// Whole text that this reader cannot settle. A person looks.
    Unsure,
}

/// How the first JSON value of a text reads.
enum FirstValue {
    /// It is whole, and only white space follows.
    Alone,
    /// It is whole, and more text follows.
    Followed,
    /// The text ends before the value does.
    CutShort,
    /// It cannot be read.
    Unreadable,
}

fn first_value(text: &str) -> FirstValue {
    let mut values = serde_json::Deserializer::from_str(text).into_iter::<serde::de::IgnoredAny>();
    match values.next() {
        Some(Ok(_))
            if text[values.byte_offset()..]
                .trim_start_matches([' ', '\t', '\r', '\n'])
                .is_empty() =>
        {
            FirstValue::Alone
        }
        Some(Ok(_)) => FirstValue::Followed,
        Some(Err(e)) if e.is_eof() => FirstValue::CutShort,
        Some(Err(_)) | None => FirstValue::Unreadable,
    }
}

/// Decide about a last line with no newline the way the Python reference
/// does, and refuse wherever the two readers of JSON could differ.
fn judge_fragment(fragment: &[u8]) -> Tail {
    // Python's bytes.strip() takes these six.
    if fragment
        .iter()
        .all(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c))
    {
        return Tail::Remove;
    }
    let Ok(text) = std::str::from_utf8(fragment) else {
        return Tail::Remove;
    };
    // No JSON reader takes these bytes as they are. A crash can leave zero
    // bytes where a line should be.
    if fragment
        .iter()
        .any(|b| matches!(b, 0x00..=0x08 | 0x0b | 0x0c | 0x0e..=0x1f))
    {
        return Tail::Remove;
    }
    // Near the depth where this reader stops and Python's does not.
    if crate::nesting::text_too_deep(fragment, 100) {
        return Tail::Unsure;
    }
    match first_value(text) {
        FirstValue::Alone => {}
        // A line cut by a crash ends before its JSON does, and Python finds
        // nothing whole either way when more text follows a value.
        FirstValue::CutShort | FirstValue::Followed => return Tail::Remove,
        // One cut part way through a number reads on with one more digit.
        FirstValue::Unreadable => {
            return match first_value(&format!("{text}0")) {
                FirstValue::Alone | FirstValue::CutShort => Tail::Remove,
                _ if python_may_read(text) => Tail::Unsure,
                _ => Tail::Remove,
            }
        }
    }
    let Ok(value) = crate::authority_state::parse_json_no_duplicates(text) else {
        return Tail::Unsure;
    };
    entry_shape(&value)
}

/// Whether the Python reader may read a text this reader cannot: NaN and
/// Infinity, a half of a surrogate pair, and numbers too large for a double.
fn python_may_read(text: &str) -> bool {
    let bytes = text.as_bytes();
    let exponent = bytes
        .windows(2)
        .any(|w| w[0].is_ascii_digit() && matches!(w[1], b'e' | b'E'));
    let long_number = bytes
        .split(|b| !b.is_ascii_digit())
        .any(|run| run.len() >= 300);
    ["NaN", "Infinity", "\\ud", "\\uD"]
        .iter()
        .any(|t| text.contains(t))
        || exponent
        || long_number
}

/// Whether a JSON value has the fields of an entry, with the types the Python
/// reference asks for.
fn entry_shape(value: &Value) -> Tail {
    let Some(entry) = value.as_object() else {
        return Tail::Remove;
    };
    match entry.get("seq") {
        Some(Value::Number(n)) if n.is_i64() || n.is_u64() => {}
        // "-0" reads as a fraction here and as a whole number in Python.
        Some(Value::Number(n)) if n.as_f64().is_some_and(|f| f == 0.0 && f.is_sign_negative()) => {
            return Tail::Unsure
        }
        _ => return Tail::Remove,
    }
    let text = |name: &str| matches!(entry.get(name), Some(Value::String(_)));
    let text_or_null = |name: &&str| {
        matches!(
            entry.get(*name),
            None | Some(Value::Null) | Some(Value::String(_))
        )
    };
    let fits = text("timestamp")
        && text("action")
        && ["actor", "resource", "decision"].iter().all(text_or_null)
        && matches!(
            entry.get("metadata"),
            None | Some(Value::Null) | Some(Value::Object(_))
        )
        && ["prev_hash", "entry_hash"]
            .iter()
            .all(|n| matches!(entry.get(*n), None | Some(Value::String(_))));
    match fits {
        true => Tail::Keep,
        false => Tail::Remove,
    }
}

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

/// `<trail>.lock`, the lock file every writer takes around a write, in every
/// language: Node has no system file lock, so this file is what makes writers
/// in Node, Python and the core take turns. It holds `pid@host`, is made only
/// when no other writer holds it, and is let go when this is dropped, only if
/// it still holds this writer's own text.
struct LockFile {
    path: String,
    me: String,
}

/// The longest text a lock file holds that this library reads.
const LOCK_TEXT_MAX: u64 = 1024;

impl LockFile {
    /// Take the lock. With `sync`, its text is saved to disk before it is
    /// linked into place. Without, a power cut can leave it empty: an empty
    /// lock counts as stale once ORPHAN_AGE has passed.
    fn take(trail: &str, sync: bool) -> Result<Self> {
        let path = format!("{trail}.lock");
        let me = format!("{}@{}", std::process::id(), host_name());
        let start = Instant::now();
        loop {
            match make_lock(&path, &me, sync) {
                Ok(true) => return Ok(LockFile { path, me }),
                Ok(false) => {}
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(io_refusal("make the lock file of", trail, &e)),
            }
            if clear_stale_lock(&path)? {
                continue;
            }
            if start.elapsed() >= LOCK_WAIT {
                return refuse(format!(
                    "the audit trail stays locked by another program. If no program is writing it, delete {}",
                    shown(&path)
                ));
            }
            std::thread::sleep(Duration::from_millis(20) + lock_pause());
        }
    }
}

/// One writer's turn at the trail: its lock, and a file next to it,
/// `<trail>.lock.turn.<pid>.<hex>`, that is there for as long as the turn is.
///
/// Why the order of the steps matters. A lock says who may write, but it can go
/// while its writer stands still: two writers may clear one old lock, or a
/// person deletes it. So a writer does this:
///
/// 1. take the lock;
/// 2. make its turn file;
/// 3. look for the turn files of others. There is one only when another turn
///    was not brought to its end. Then write a mark in it, delete the copy
///    that turn was making (`.copy.` in place of `.turn.`), make a copy of the
///    trail, move that over the trail, and only then delete the marked file;
/// 4. open the trail, and see that its own turn file has no mark;
/// 5. read, and write its line at the end;
/// 6. see that its turn file has no mark. Only then is the line recorded;
/// 7. delete its turn file, then its lock.
///
/// A writer that stood still finds its turn file marked or gone, whatever step
/// it was at. What it still writes goes to the old file, which nobody reads any
/// more, so it can add nothing to the trail and take nothing off. It takes
/// another turn and looks first whether the copy has its line. A copy that is
/// late cannot be moved over the trail, because it is gone.
///
/// A turn file is deleted only by its own writer, when it writes no more, or
/// once the trail is a copy. So whoever looks finds every writer that may still
/// have the trail open to write.
/// A lock is never put back once it was taken away.
struct Turn {
    file: String,
    copy: String,
    /// Last, so it is let go after the turn file is deleted.
    lock: LockFile,
}

impl Turn {
    /// Take a turn. None when another program took it over.
    fn take(trail: &str, sync: bool) -> Result<Option<Self>> {
        let lock = LockFile::take(trail, sync)?;
        let file = own_name(&lock.path, "turn");
        create_lock_part(&file).map_err(|e| io_refusal("make the turn file of", trail, &e))?;
        let copy = file.replacen(
            &format!("{}.turn.", lock.path),
            &format!("{}.copy.", lock.path),
            1,
        );
        let turn = Turn { file, copy, lock };
        let others = turn.others().map_err(|e| {
            refused(format!(
                "could not look through the folder of the trail file {} ({}). Nothing was written",
                shown(trail),
                e.kind()
            ))
        })?;
        let Some((first, _)) = others.first() else {
            return Ok(Some(turn));
        };
        match turn.replace_trail(trail, &others) {
            Ok(true) => {}
            Ok(false) => return Ok(None),
            Err(e) if e.kind() == ErrorKind::NotFound || in_use(&e) || turn.lost()? => {
                std::thread::sleep(Duration::from_millis(20));
                return Ok(None);
            }
            Err(e) => return Err(unfinished(trail, first, &e)),
        }
        for (other, _) in &others {
            let _ = std::fs::remove_file(other);
        }
        Ok(Some(turn))
    }

    /// Step 3, up to the move. False when this turn is lost.
    fn replace_trail(
        &self,
        trail: &str,
        others: &[(std::path::PathBuf, String)],
    ) -> io::Result<bool> {
        let gone = |e: io::Error| match e.kind() {
            ErrorKind::NotFound => Ok(()),
            _ => Err(e),
        };
        for (other, copy) in others {
            let mut options = OpenOptions::new();
            options.write(true);
            no_follow(&mut options);
            options
                .open(other)
                .and_then(|mut file| file.write_all(b"x"))
                .or_else(gone)?;
            std::fs::remove_file(copy).or_else(gone)?;
        }
        self.copy_over(trail)
    }

    /// Whether another program took this turn over.
    fn lost(&self) -> Result<bool> {
        match std::fs::symlink_metadata(&self.file) {
            Ok(meta) => Ok(meta.len() > 0),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(true),
            Err(e) => Err(io_refusal("look at the turn file of", &self.lock.path, &e)),
        }
    }

    /// The turn files of others, each with the name of its copy. Deletes the
    /// other files that writers left next to the lock, once they are a minute old.
    fn others(&self) -> io::Result<Vec<(std::path::PathBuf, String)>> {
        let lock = std::path::Path::new(&self.lock.path);
        let folder = folder_of(lock);
        let base = name_of(lock);
        let mine = name_of(std::path::Path::new(&self.file));
        let mut others = Vec::new();
        for entry in std::fs::read_dir(folder)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(end) = name_after(&name, &base) else {
                continue;
            };
            if is_leftover_end(end, ".turn.") {
                if name != mine {
                    let copy = format!("{}{}", self.lock.path, end.replacen("turn", "copy", 1));
                    others.push((entry.path(), copy));
                }
            } else if [".new.", ".stale.", ".copy."]
                .iter()
                .any(|kind| is_leftover_end(end, kind))
            {
                sweep(&entry.path());
            }
        }
        Ok(others)
    }

    /// Copy the trail and move the copy over it, if there is a trail. False
    /// when this turn is lost.
    fn copy_over(&self, trail: &str) -> io::Result<bool> {
        let refusal = |e: CoreError| io::Error::other(e.to_string());
        let Some(mut from) = open_existing(trail, false).map_err(refusal)? else {
            return Ok(true);
        };
        let meta = from.metadata()?;
        let mut to = create_lock_part(&self.copy)?;
        // Who takes this turn over marks it first, and then deletes the copy:
        // one made after that is seen here, one made before is gone when it is
        // moved.
        if self.lost().map_err(refusal)? {
            return Ok(false);
        }
        let mut last = [b'\n'];
        let mut size = 0;
        // A line that is being written at this moment is there in full soon.
        for _ in 0..20 {
            size += io::copy(&mut from, &mut to)?;
            if size > 0 {
                read_at(&from, size - 1, &mut last)?;
            }
            if last == [b'\n'] {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{fchown, MetadataExt};
            if to.metadata()?.gid() != meta.gid() {
                let _ = fchown(&to, None, Some(meta.gid()));
            }
        }
        to.set_permissions(meta.permissions())?;
        to.sync_all()?;
        drop((from, to));
        std::fs::rename(&self.copy, trail)?;
        sync_folder(trail).map_err(refusal)?;
        Ok(true)
    }
}

fn unfinished(trail: &str, left: &std::path::Path, e: &io::Error) -> CoreError {
    refused(format!(
        "a program stopped while it wrote to the audit trail {}, and its turn could not \
         be brought to an end ({}). Nothing was written. Try again; if this stays, and no \
         program is writing the trail, delete {}",
        shown(trail),
        match e.kind() {
            ErrorKind::Other => e.to_string(),
            kind => kind.to_string(),
        },
        shown(left.to_string_lossy())
    ))
}

impl Drop for Turn {
    fn drop(&mut self) {
        for file in [&self.copy, &self.file] {
            let _ = std::fs::remove_file(file);
        }
    }
}

/// Whether a file could not be moved because a program has it open, which
/// only Windows refuses.
fn in_use(error: &io::Error) -> bool {
    cfg!(windows) && matches!(error.raw_os_error(), Some(5 | 32))
}

fn folder_of(file: &std::path::Path) -> &std::path::Path {
    match file.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => std::path::Path::new("."),
    }
}

fn name_of(file: &std::path::Path) -> String {
    let name = file.file_name().unwrap_or_default();
    name.to_string_lossy().into_owned()
}

/// How long a release keeps trying to delete the lock.
const RELEASE_WAIT: Duration = Duration::from_secs(2);

/// A lock this old that holds no owner (empty, unreadable or garbled) is stale.
const ORPHAN_AGE: Duration = Duration::from_secs(60);

impl Drop for LockFile {
    /// Delete this writer's own lock. On Windows a delete can fail for a
    /// moment while another writer reads the lock, so it is tried again for
    /// up to two seconds; then a warning names the file to delete by hand.
    fn drop(&mut self) {
        if lock_text(&self.path).as_deref() != Some(self.me.as_str()) {
            return;
        }
        let start = Instant::now();
        loop {
            match std::fs::remove_file(&self.path) {
                Ok(()) => return,
                Err(e) if e.kind() == ErrorKind::NotFound => return,
                Err(e) if start.elapsed() >= RELEASE_WAIT => {
                    eprintln!(
                        "the audit trail's lock file {} could not be deleted ({e}). Delete it once no program is writing the trail.",
                        shown(&self.path)
                    );
                    return;
                }
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    }
}

/// A name of this writer's own next to `path`, for a file it moves or makes.
fn own_name(path: &str, kind: &str) -> String {
    use std::hash::BuildHasher;
    let tag = std::collections::hash_map::RandomState::new().hash_one(Instant::now());
    format!("{path}.{kind}.{}.{tag:x}", std::process::id())
}

/// A new file at `path`, only if there is none, readable by its owner only.
fn create_lock_part(path: &str) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Make the lock file holding `me`, only if there is none, and say whether
/// it did. The text goes to a file of its own first, which is then linked to
/// the lock's name: the link fails if a lock is there, and a lock is never
/// seen empty or half written. Where the folder takes no links, the lock is
/// made with create_new and written.
fn make_lock(path: &str, me: &str, sync: bool) -> io::Result<bool> {
    let own = own_name(path, "new");
    let saved = |file: &File| if sync { file.sync_all() } else { Ok(()) };
    {
        let mut file = create_lock_part(&own)?;
        if let Err(e) = file.write_all(me.as_bytes()).and_then(|()| saved(&file)) {
            let _ = std::fs::remove_file(&own);
            return Err(e);
        }
    }
    let linked = std::fs::hard_link(&own, path);
    let _ = std::fs::remove_file(&own);
    match linked {
        Ok(()) => return Ok(true),
        // Its own file is gone when it stood still for a minute: try again.
        Err(e) if busy(&e, path) || e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) if e.kind() == ErrorKind::PermissionDenied || no_links(&e) => {}
        Err(e) => return Err(e),
    }
    let mut file = match create_lock_part(path) {
        Ok(file) => file,
        Err(e) if busy(&e, path) => return Ok(false),
        Err(e) => return Err(e),
    };
    file.write_all(me.as_bytes()).and_then(|()| saved(&file))?;
    Ok(true)
}

/// Whether a failure to make the lock means another writer holds it: it is
/// there, or (on Windows) it is still there while being deleted.
fn busy(error: &io::Error, path: &str) -> bool {
    error.kind() == ErrorKind::AlreadyExists
        || (error.kind() == ErrorKind::PermissionDenied && std::fs::symlink_metadata(path).is_ok())
}

/// Whether `link` failed because the folder takes no hard links.
fn no_links(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::Unsupported
            | ErrorKind::CrossesDevices
            | ErrorKind::InvalidInput
            | ErrorKind::TooManyLinks
    ) || {
        // EPERM, ENOTSUP/EOPNOTSUPP, ENOSYS on Linux and macOS.
        #[cfg(unix)]
        {
            matches!(error.raw_os_error(), Some(1 | 38 | 45 | 78 | 95 | 102))
        }
        #[cfg(not(unix))]
        {
            false
        }
    }
}

/// Delete a file that is left of a lock, once it is a minute old and only
/// when it is this user's.
fn sweep(path: &std::path::Path) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    let age = meta.modified().ok().and_then(|m| m.elapsed().ok());
    if meta.is_file() && owned_by_me(&meta) && age.is_some_and(|age| age >= ORPHAN_AGE) {
        let _ = std::fs::remove_file(path);
    }
}

/// What follows `name` in the file name `found`. On a Mac and on Windows
/// `Limits.json` and `limits.json` are one file, so the case of `name` does
/// not count there. What follows it is given as it is: the programs write it
/// themselves, always in small letters, so a file whose random digits are
/// capitals is not one of theirs and stays, on every system.
pub(crate) fn name_after<'a>(found: &'a str, name: &str) -> Option<&'a str> {
    match cfg!(any(windows, target_os = "macos")) {
        true => after_any_case(found, name),
        false => found.strip_prefix(name),
    }
}

fn after_any_case<'a>(found: &'a str, name: &str) -> Option<&'a str> {
    let whole = found.to_lowercase();
    let end = whole.strip_prefix(&name.to_lowercase())?;
    found.get(found.len().checked_sub(end.len())?..)
}

/// Whether `end` is how writers end the names of the files they make next to
/// a lock: `<kind><pid>.<hex>`, where the kind is `.new.`, `.stale.` or
/// `.turn.`.
fn is_leftover_end(end: &str, kind: &str) -> bool {
    let Some((pid, tag)) = end.strip_prefix(kind).and_then(|rest| rest.split_once('.')) else {
        return false;
    };
    !pid.is_empty()
        && pid.bytes().all(|b| b.is_ascii_digit())
        && !tag.is_empty()
        && tag.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Whether this user owns the file (always yes where owners are not kept).
fn owned_by_me(meta: &Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        extern "C" {
            fn geteuid() -> u32;
        }
        // SAFETY: geteuid takes nothing and cannot fail.
        meta.uid() == unsafe { geteuid() }
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        true
    }
}

/// What reading a lock file found.
enum LockRead {
    /// Its text.
    Text(String),
    /// It is gone, or (on Windows) it is being deleted.
    Gone,
    /// It is there, but this user cannot read it, or it is not a file.
    Unreadable,
}

/// Read a lock file. On Windows the lock is opened so its owner can still
/// delete it while it is read.
fn read_lock(path: &str) -> LockRead {
    #[cfg(windows)]
    let opened = {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        match OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_ALL)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
        {
            Ok(file) if file.metadata().is_ok_and(|m| m.is_file()) => Ok(file),
            Ok(_) => return LockRead::Unreadable,
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::PermissionDenied) => {
                return LockRead::Gone
            }
            Err(_) => return LockRead::Unreadable,
        }
    };
    #[cfg(not(windows))]
    let opened = {
        // Not open_existing: a lock deleted and made again between its look
        // and its open is a busy lock here, not a changed one.
        let mut options = OpenOptions::new();
        options.read(true);
        no_follow(&mut options);
        match options.open(path) {
            Ok(file) if file.metadata().is_ok_and(|m| m.is_file()) => Ok(file),
            Ok(_) => return LockRead::Unreadable,
            Err(e) if e.kind() == ErrorKind::NotFound => return LockRead::Gone,
            Err(_) => return LockRead::Unreadable,
        }
    };
    let Ok::<File, ()>(file) = opened else {
        return LockRead::Unreadable;
    };
    let mut text = String::new();
    match file.take(LOCK_TEXT_MAX).read_to_string(&mut text) {
        Ok(_) => LockRead::Text(text),
        Err(_) => LockRead::Unreadable,
    }
}

/// The text of a lock file, or None when it cannot be read.
fn lock_text(path: &str) -> Option<String> {
    match read_lock(path) {
        LockRead::Text(text) => Some(text),
        LockRead::Gone | LockRead::Unreadable => None,
    }
}

/// Whether the file at `path` was last changed at least `age` ago.
fn older_than(path: &str, age: Duration) -> bool {
    std::fs::symlink_metadata(path)
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|changed| changed.elapsed().ok())
        .is_some_and(|elapsed| elapsed >= age)
}

/// The process number and computer a lock file names: `pid@host`.
fn lock_owner(text: &str) -> Option<(u32, &str)> {
    let (pid, host) = text.split_once('@')?;
    let well_formed = !pid.is_empty()
        && pid.len() <= 10
        && !pid.starts_with('0')
        && pid.bytes().all(|b| b.is_ascii_digit())
        && !host.is_empty()
        && host.chars().count() <= 255
        && !host.chars().any(char::is_control);
    match well_formed {
        true => Some((pid.parse().ok()?, host)),
        false => None,
    }
}

/// Clear a lock that names a program on this computer that has ended, and
/// say whether it was cleared. The lock is moved to a name of its own first,
/// so its name is free at once. It is never put back: when another writer took
/// the lock in between, that writer's [`Turn`] is over, and it takes another.
/// A lock of another computer, or one this user cannot read, is refused at once. Ok(false) means wait. A
/// lock with no owner in it (a writer of a folder without links, part way
/// through) is cleared only when it is a minute old.
fn clear_stale_lock(path: &str) -> Result<bool> {
    let text = match read_lock(path) {
        LockRead::Text(text) => text,
        LockRead::Gone => return Ok(false),
        LockRead::Unreadable => return refuse(format!(
            "the audit trail's lock file {lock} cannot be read, so another program may hold it. If no program is writing the trail, delete {lock}",
            lock = shown(path)
        )),
    };
    match lock_owner(&text) {
        None if !older_than(path, ORPHAN_AGE) => return Ok(false),
        None => {}
        Some((pid, host)) if !host.eq_ignore_ascii_case(&host_name()) => {
            return refuse(format!(
                "the audit trail is locked by program {pid} on {host}. If that program has surely ended, delete {}",
                shown(path)
            ));
        }
        Some((pid, _)) if !process_ended(pid) => return Ok(false),
        Some(_) => {}
    }
    let moved = own_name(path, "stale");
    if std::fs::rename(path, &moved).is_err() {
        // Gone already, or not ours to move (a shared folder): wait.
        return Ok(false);
    }
    let _ = std::fs::remove_file(&moved);
    Ok(true)
}

#[cfg(unix)]
extern "C" {
    fn gethostname(name: *mut core::ffi::c_char, len: usize) -> core::ffi::c_int;
    fn kill(pid: i32, sig: core::ffi::c_int) -> core::ffi::c_int;
}

/// "No such process", the same number on Linux and macOS.
#[cfg(unix)]
const ESRCH: i32 = 3;

/// This computer's name, as Node's `os.hostname()` and Python's
/// `socket.gethostname()` give it.
pub(crate) fn host_name() -> String {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        // SAFETY: the buffer is valid for its whole length, and gethostname
        // writes at most that many bytes.
        let done = unsafe { gethostname(buf.as_mut_ptr().cast(), buf.len()) };
        if done == 0 {
            let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            return String::from_utf8_lossy(&buf[..end]).into_owned();
        }
    }
    #[cfg(windows)]
    {
        // The DNS host name, as Python's socket.gethostname() and Node's
        // os.hostname() give it; COMPUTERNAME is cut to 15 characters.
        const COMPUTER_NAME_PHYSICAL_DNS_HOSTNAME: i32 = 5;
        let mut buf = [0u16; 256];
        let mut size = buf.len() as u32;
        // SAFETY: size holds the buffer's length in UTF-16 units, and the call
        // writes at most that many.
        let done = unsafe {
            GetComputerNameExW(
                COMPUTER_NAME_PHYSICAL_DNS_HOSTNAME,
                buf.as_mut_ptr(),
                &mut size,
            )
        };
        if done != 0 {
            return String::from_utf16_lossy(&buf[..(size as usize).min(buf.len())]);
        }
    }
    std::env::var("COMPUTERNAME").unwrap_or_default()
}

/// Whether no program on this computer has the number `pid`: signal 0 on
/// Unix, OpenProcess on Windows. Where this cannot be asked, the answer is
/// no, so the lock waits.
pub(crate) fn process_ended(pid: u32) -> bool {
    #[cfg(unix)]
    {
        let Ok(pid) = i32::try_from(pid) else {
            return false;
        };
        // SAFETY: signal 0 only asks whether the process is there.
        let done = unsafe { kill(pid, 0) };
        done != 0 && io::Error::last_os_error().raw_os_error() == Some(ESRCH)
    }
    #[cfg(windows)]
    {
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        const ERROR_INVALID_PARAMETER: i32 = 87;
        const STILL_ACTIVE: u32 = 259;
        // SAFETY: OpenProcess only asks for a handle; one it gives is closed
        // below.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            // No process has this number. Any other error (access denied)
            // means one does.
            return io::Error::last_os_error().raw_os_error() == Some(ERROR_INVALID_PARAMETER);
        }
        let mut code = 0u32;
        // SAFETY: handle is open, and code is a valid place to write to.
        let asked = unsafe { GetExitCodeProcess(handle, &mut code) };
        // SAFETY: handle is open and closed once.
        unsafe { CloseHandle(handle) };
        asked != 0 && code != STILL_ACTIVE
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        false
    }
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn GetComputerNameExW(name_type: i32, buffer: *mut u16, size: *mut u32) -> i32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut core::ffi::c_void;
    fn GetExitCodeProcess(process: *mut core::ffi::c_void, code: *mut u32) -> i32;
    fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
}

/// The lock on an open file, let go when this is dropped.
struct Held<'a>(&'a File);

/// How long a reader or a writer waits for the lock before it gives up.
const LOCK_WAIT: Duration = Duration::from_secs(60);

/// The shortest and the longest pause between two tries for the lock.
const LOCK_PAUSE_MIN: Duration = Duration::from_millis(1);
const LOCK_PAUSE_MAX: Duration = Duration::from_millis(5);

/// A pause picked at random between [`LOCK_PAUSE_MIN`] and
/// [`LOCK_PAUSE_MAX`]. A writer that appends again and again lets go of the
/// lock only for a moment between two lines. Short tries at times that do
/// not repeat find such a moment soon, so a waiting writer is not left
/// out until it gives up.
fn lock_pause() -> Duration {
    use std::hash::BuildHasher;
    let spread = (LOCK_PAUSE_MAX - LOCK_PAUSE_MIN).as_micros() as u64;
    let random = std::collections::hash_map::RandomState::new().hash_one(Instant::now());
    LOCK_PAUSE_MIN + Duration::from_micros(random % spread.max(1))
}

type TryLock = fn(&File) -> core::result::Result<(), TryLockError>;

impl<'a> Held<'a> {
    /// The writer's lock. It waits while another program holds the file.
    fn exclusive(file: &'a File) -> Result<Self> {
        Self::take(file, File::try_lock, LOCK_WAIT)
    }

    /// A reader's lock. It waits while a writer is part way through a line.
    fn shared(file: &'a File) -> Result<Self> {
        Self::take(file, File::try_lock_shared, LOCK_WAIT)
    }

    /// Try for the lock until `wait` is over, then give up with an error.
    fn take(file: &'a File, lock: TryLock, wait: Duration) -> Result<Self> {
        let start = Instant::now();
        loop {
            match lock(file) {
                Ok(()) => return Ok(Held(file)),
                Err(TryLockError::WouldBlock) => {}
                Err(TryLockError::Error(e)) if e.kind() == ErrorKind::Interrupted => continue,
                Err(TryLockError::Error(e)) => {
                    return refuse(format!("could not lock the trail file ({})", e.kind()))
                }
            }
            if start.elapsed() >= wait {
                return refuse(format!(
                    "another program holds the trail file; gave up after {} seconds",
                    wait.as_secs()
                ));
            }
            std::thread::sleep(lock_pause().min(wait.saturating_sub(start.elapsed())));
        }
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Open a file that is there, without following a link at the last part of
/// the path. None when nothing is at the path. A link, a folder, a pipe or
/// anything else that is not a regular file is refused before it is opened,
/// because opening a pipe can wait for ever. Where the system's flags are
/// known, the open itself does not follow a link and does not wait, so a
/// path swapped between the look and the open is not followed either: it is
/// looked at again.
fn open_existing(path: &str, write: bool) -> Result<Option<File>> {
    for _ in 0..OPEN_TRIES {
        if let Some(opened) = open_once(path, write)? {
            return Ok(opened);
        }
    }
    refuse(format!(
        "the audit trail path {path} changed while it was being opened; refusing it",
        path = shown(path)
    ))
}

/// How often a trail is read again while another program puts a copy in its
/// place, and the pause before each.
const READ_TRIES: usize = 100;
const READ_PAUSE: Duration = Duration::from_millis(10);

/// What `read` gives for the trail, or None when there is none, and whether no
/// copy was being put in its place at the end. Reads again
/// while another program puts a copy in the trail's place (see [`Turn`]). The
/// file that was read may then hold a line that the copy lacks: one written
/// late, by a writer that stood still.
fn read_settled<T>(path: &str, read: impl Fn(&File) -> Result<T>) -> Result<Option<(T, bool)>> {
    let mut left = READ_TRIES;
    loop {
        let Some(file) = open_existing(path, false)? else {
            return Ok(None);
        };
        let held = Held::shared(&file)?;
        let got = read(&file);
        drop(held);
        left -= 1;
        let settled = !replaced(path, &file);
        if settled || left == 0 {
            return got.map(|got| Some((got, settled)));
        }
        std::thread::sleep(READ_PAUSE);
    }
}

/// Whether another program is putting a copy in the trail's place, or has since
/// `file` was opened. The order matters: a copy that is gone by the first look
/// was moved over the trail, and the second look sees that.
fn replaced(path: &str, file: &File) -> bool {
    let trail = std::path::Path::new(path);
    let lock = format!("{}.lock", name_of(trail));
    let copied = std::fs::read_dir(folder_of(trail)).is_ok_and(|mut names| {
        names.any(|entry| {
            entry.is_ok_and(|entry| {
                name_after(&entry.file_name().to_string_lossy(), &lock)
                    .is_some_and(|end| is_leftover_end(end, ".copy."))
            })
        })
    });
    copied
        || !matches!(
            (std::fs::metadata(path), file.metadata()),
            (Ok(now), Ok(read)) if same_file(&now, &read)
        )
}

/// How often a file is opened again because the path named another one between
/// the look and the open: a writer may move a copy over the trail (see
/// [`Turn`]).
const OPEN_TRIES: usize = 10;

/// One try at [`open_existing`]: None when the path changed meanwhile.
fn open_once(path: &str, write: bool) -> Result<Option<Option<File>>> {
    let before = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Some(None)),
        Err(e) => return Err(io_refusal("look at", path, &e)),
    };
    if before.file_type().is_symlink() {
        return refuse(format!(
            "the audit trail path {path} is a symbolic link; refusing to follow it",
            path = shown(path)
        ));
    }
    if !before.is_file() {
        return refuse(format!(
            "the audit trail path {path} is not a regular file",
            path = shown(path)
        ));
    }
    let mut options = OpenOptions::new();
    options.read(true);
    if write {
        options.append(true);
    }
    platform_options(&mut options);
    no_follow(&mut options);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Some(None)),
        Err(e) => return Err(io_refusal("open", path, &e)),
    };
    let after = file
        .metadata()
        .map_err(|e| io_refusal("look at", path, &e))?;
    if after.file_type().is_symlink() || !after.is_file() || !same_file(&before, &after) {
        return Ok(None);
    }
    Ok(Some(Some(file)))
}

/// Make a new trail file, readable and writable by its owner only. None when
/// something is already at the path, a link included.
fn create_new(path: &str) -> Result<Option<File>> {
    let mut options = OpenOptions::new();
    options.read(true).append(true).create_new(true);
    platform_options(&mut options);
    match options.open(path) {
        Ok(file) => Ok(Some(file)),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(None),
        Err(e) => Err(io_refusal("make", path, &e)),
    }
}

/// The checks a writer makes on the file it holds: a regular file, and on
/// Linux and macOS one link only, this user as its owner, and no write for the
/// group or for others. Another name for the file, another owner or another
/// user who may write could change it behind the writer's back.
fn check_owned(meta: &Metadata, path: &str) -> Result<()> {
    if !meta.is_file() {
        return refuse(format!(
            "the audit trail path {path} is not a regular file",
            path = shown(path)
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() > 1 {
            return refuse(format!(
                "the audit trail file {path} has more than one hard link; refusing it",
                path = shown(path)
            ));
        }
        if meta.uid() != effective_user() {
            return refuse(format!(
                "the audit trail file {path} is owned by another user; refusing it",
                path = shown(path)
            ));
        }
        if meta.mode() & 0o022 != 0 {
            return refuse(format!(
                "the audit trail file {path} can be written by other users; refusing it. \
                 Take away write for the group and for others (chmod go-w) and try again",
                path = shown(path)
            ));
        }
    }
    Ok(())
}

/// [`check_owned`], and that the file still has a name: what is written to one
/// that was deleted or replaced after it was opened is lost.
fn check_writable(meta: &Metadata, path: &str) -> Result<()> {
    check_owned(meta, path)?;
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::nlink(meta) == 0 {
        return refuse(format!(
            "the audit trail file {path} was taken away while it was open, so nothing was written",
            path = shown(path)
        ));
    }
    Ok(())
}

/// Save the folder entry of a file that is new to this writer, so the file
/// is still there after a power cut. On systems other than Linux and macOS the
/// file system keeps the entry itself.
fn sync_folder(path: &str) -> Result<()> {
    #[cfg(unix)]
    {
        let folder = match std::path::Path::new(path).parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => std::path::Path::new("."),
        };
        File::open(folder).and_then(|f| f.sync_all()).map_err(|e| {
            refused(format!(
                "could not save the folder of the new trail file {path} to disk ({}). Nothing \
                 was written, and the entry is not recorded",
                e.kind(),
                path = shown(path)
            ))
        })?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Fill `buf` from `offset`.
fn read_at(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    let mut reader = file;
    reader.seek(SeekFrom::Start(offset))?;
    reader.read_exact(buf)
}

#[cfg(unix)]
fn effective_user() -> u32 {
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: it takes nothing, touches no memory and never fails.
    unsafe { geteuid() }
}

#[cfg(unix)]
fn platform_options(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    options.mode(0o600);
}

/// O_NOFOLLOW and O_NONBLOCK on the systems where this file knows their
/// values. Elsewhere it is None, and the look before the open and the compare
/// after it still refuse a link.
#[cfg(unix)]
fn no_follow_flags() -> Option<i32> {
    let bsd = cfg!(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ));
    let linux = cfg!(any(target_os = "linux", target_os = "android"));
    let common = cfg!(any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "riscv64",
        target_arch = "s390x",
        target_arch = "loongarch64"
    ));
    let arm_or_power = cfg!(any(
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    ));
    match (bsd, linux, common, arm_or_power) {
        (true, ..) => Some(0x0100 | 0x0004),
        (false, true, true, _) => Some(0o400_000 | 0o4_000),
        (false, true, false, true) => Some(0o100_000 | 0o4_000),
        _ => None,
    }
}

/// Open without following a link at the last part of the path, and without
/// waiting on a pipe or a device.
#[cfg(unix)]
pub(crate) fn no_follow(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(flags) = no_follow_flags() {
        options.custom_flags(flags);
    }
}

/// On Windows [`platform_options`] already opens a link as itself.
#[cfg(not(unix))]
pub(crate) fn no_follow(_options: &mut OpenOptions) {}

#[cfg(unix)]
fn same_file(a: &Metadata, b: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(unix)]
fn identity(meta: &Metadata) -> Option<Identity> {
    use std::os::unix::fs::MetadataExt;
    Some([meta.dev(), meta.ino(), u64::from(meta.uid())])
}

#[cfg(unix)]
fn fingerprint(meta: &Metadata) -> Option<Fingerprint> {
    use std::os::unix::fs::MetadataExt;
    // A time is kept as the bits of its signed value, so a time before 1970
    // is still compared exactly.
    Some([
        meta.dev(),
        meta.ino(),
        meta.size(),
        meta.mtime() as u64,
        meta.mtime_nsec() as u64,
        meta.ctime() as u64,
        meta.ctime_nsec() as u64,
    ])
}

/// On Windows the file is opened so that nobody else can delete or rename it
/// while it is held, and a link is opened as itself, never followed. Other
/// writers can still open it, and then wait for the lock.
#[cfg(windows)]
fn platform_options(options: &mut OpenOptions) {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ: u32 = 0x1;
    const FILE_SHARE_WRITE: u32 = 0x2;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    options
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
}

#[cfg(not(any(unix, windows)))]
fn platform_options(_options: &mut OpenOptions) {}

/// Elsewhere there is no file number here. On Windows a link is caught by the
/// way the file is opened, and every append reads the file again and finds
/// its own chain at the start. Other systems write no trail file at all.
#[cfg(not(unix))]
fn same_file(_a: &Metadata, _b: &Metadata) -> bool {
    cfg!(windows)
}

#[cfg(not(unix))]
fn identity(_meta: &Metadata) -> Option<Identity> {
    None
}

#[cfg(not(unix))]
fn fingerprint(_meta: &Metadata) -> Option<Fingerprint> {
    None
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

/// The longest part of a path that goes into a message.
const MAX_PATH_SHOWN: usize = 200;

/// A path as a message shows it: quoted, with control characters escaped, and
/// cut at [`MAX_PATH_SHOWN`] characters.
fn shown(path: impl AsRef<str>) -> String {
    let path = path.as_ref();
    match path.char_indices().nth(MAX_PATH_SHOWN) {
        Some((end, _)) => format!("{:?}...", &path[..end]),
        None => format!("{path:?}"),
    }
}

fn io_refusal(what: &str, path: &str, e: &io::Error) -> CoreError {
    refused(format!(
        "could not {what} the trail file {path} ({})",
        e.kind(),
        path = shown(path)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_in_another_case_is_the_same_file_on_a_mac_and_on_windows() {
        for (found, end) in [
            ("limits.json.ab", Some(".ab")),
            ("Limits.JSON.AB", Some(".AB")),
            ("limits.json", Some("")),
            ("limits.jso", None),
        ] {
            assert_eq!(after_any_case(found, "LIMITS.json"), end, "{found}");
        }
        assert_eq!(after_any_case("ÉTÉ.json.ab", "été.json"), Some(".ab"));
        let one_file = cfg!(any(windows, target_os = "macos"));
        assert_eq!(
            name_after("Limits.json.ab", "limits.json").is_some(),
            one_file
        );
        assert_eq!(name_after("limits.json.ab", "limits.json"), Some(".ab"));
    }

    /// The open does not follow a link and does not wait on a pipe, in one
    /// step. This checks the flag values for this system.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn the_open_itself_refuses_a_link_and_does_not_wait() {
        assert!(no_follow_flags().is_some());
        let dir = std::env::temp_dir().join(format!("vouch-nofollow-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let real = dir.join("real.jsonl");
        std::fs::write(&real, b"").unwrap();
        let link = dir.join("link.jsonl");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let mut options = OpenOptions::new();
        options.read(true);
        no_follow(&mut options);
        assert!(options.open(&real).is_ok());
        assert!(options.open(&link).is_err(), "a link was followed");
        let pipe = dir.join("pipe.jsonl");
        let made = std::process::Command::new("mkfifo").arg(&pipe).status();
        if made.map(|s| s.success()).unwrap_or(false) {
            // With no writer, a plain open to read would wait here for ever.
            let opened = options.open(&pipe).unwrap();
            assert!(!opened.metadata().unwrap().is_file());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_folder_of_a_bare_name_is_the_working_folder() {
        assert!(sync_folder("trail.jsonl").is_ok());
        assert!(sync_folder("/").is_ok());
        // Only Unix saves a folder entry as a step of its own. Windows keeps
        // the entry with the file, so there is no folder to open there, and
        // nothing that can fail (the Python reference does the same).
        if cfg!(unix) {
            let error = sync_folder("/no/such/folder/trail.jsonl")
                .unwrap_err()
                .to_string();
            assert!(error.contains("Nothing was written"), "{error}");
        } else {
            assert!(sync_folder("/no/such/folder/trail.jsonl").is_ok());
        }
    }

    #[test]
    fn a_held_lock_makes_the_wait_give_up() {
        let dir = std::env::temp_dir().join(format!("vouch-lock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("trail.jsonl");
        std::fs::write(&path, b"").unwrap();
        // A second open of the file, even for reading only, may hold the lock.
        let holder = File::open(&path).unwrap();
        holder.lock().unwrap();
        let other = File::open(&path).unwrap();
        let short = Duration::from_millis(200);
        for lock in [File::try_lock as TryLock, File::try_lock_shared] {
            let started = Instant::now();
            let error = Held::take(&other, lock, short).err().unwrap().to_string();
            assert!(
                error.contains("another program holds the trail file"),
                "{error}"
            );
            assert!(started.elapsed() >= short);
        }
        holder.unlock().unwrap();
        assert!(Held::take(&other, File::try_lock, short).is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A writer that appends again and again lets go of the lock only for a
    /// moment each time. A waiting writer still gets its turn well before it
    /// would give up.
    #[test]
    fn a_waiting_writer_finds_the_moment_a_busy_writer_lets_go() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        let dir = std::env::temp_dir().join(format!("vouch-busy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("trail.jsonl");
        std::fs::write(&path, b"").unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let busy = {
            let (path, stop) = (path.clone(), stop.clone());
            std::thread::spawn(move || {
                let holder = File::open(&path).unwrap();
                while !stop.load(Ordering::SeqCst) {
                    holder.lock().unwrap();
                    std::thread::sleep(Duration::from_millis(5));
                    holder.unlock().unwrap();
                    std::thread::sleep(Duration::from_micros(200));
                }
            })
        };
        std::thread::sleep(Duration::from_millis(20));
        let waiter = File::open(&path).unwrap();
        let got = Held::take(&waiter, File::try_lock, Duration::from_secs(2));
        let error = got.as_ref().err().map(ToString::to_string);
        drop(got);
        stop.store(true, Ordering::SeqCst);
        busy.join().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(error.is_none(), "{error:?}");
        for _ in 0..50 {
            let pause = lock_pause();
            assert!(pause >= LOCK_PAUSE_MIN && pause <= LOCK_PAUSE_MAX);
        }
    }

    /// A file larger than the most the reader keeps is checked in full, and
    /// only its text is left out.
    /// Open a trail and append to it through the rules, as a caller does.
    fn opened(path: &std::path::Path) -> String {
        let answer = rules_json(&json!({"fn": "open", "path": path.to_str().unwrap()})).unwrap();
        answer["file"].as_str().unwrap().to_string()
    }

    fn appended(file: &str, action: &str, sync: Option<bool>) -> Result<String> {
        let mut request = json!({"fn": "append", "file": file,
                                 "entry": {"timestamp": "2026-06-14T00:00:00Z", "action": action}});
        if let Some(sync) = sync {
            request["sync"] = json!(sync);
        }
        let answer = rules_json(&request)?;
        Ok(answer["file"].as_str().unwrap().to_string())
    }

    fn tail_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("vouch-tail-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    #[test]
    fn an_edit_within_one_clock_tick_is_still_refused() {
        let dir = tail_dir("tick");
        let path = dir.join("trail.jsonl");
        let mut one = opened(&path);
        for n in 0..3 {
            one = appended(&one, &format!("one-{n}"), None).unwrap();
        }
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, text.replacen("\"one-0\"", "\"one-Y\"", 1)).unwrap();
        // As if the edit came within the clock tick of the last write: the
        // file's size and times are the ones this writer saw.
        let mut tracked = Tracked::from_text(&one).unwrap();
        tracked.seen = fingerprint(&std::fs::metadata(&path).unwrap());
        assert!(appended(&tracked.to_text(), "next", None).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn after_another_writer_only_the_lines_it_added_are_checked() {
        let dir = tail_dir("added");
        let path = dir.join("trail.jsonl");
        let mut one = appended(&opened(&path), "one-1", None).unwrap();
        // More than the end each append compares, so the first line is out of it.
        for n in 0..120 {
            one = appended(&one, &format!("pad-{n}"), Some(false)).unwrap();
        }
        let mut two = opened(&path);
        for n in 0..3 {
            two = appended(&two, &format!("two-{n}"), None).unwrap();
            one = appended(&one, &format!("one-{n}"), Some(false)).unwrap();
        }
        // Change a line well before the first writer's last one, keeping its
        // length. The first writer goes on from its own last line, which is
        // still in place, and checks only what was added after it.
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.len() as u64 > TAIL_BYTES);
        let changed = text.replacen("\"one-1\"", "\"one-X\"", 1);
        assert_eq!(changed.len(), text.len());
        std::fs::write(&path, &changed).unwrap();
        two = appended(&two, "two-last", None).unwrap();
        appended(&one, "one-last", None).unwrap();
        // A full read still finds the changed line.
        assert!(rules_json(&json!({"fn": "open", "path": path.to_str().unwrap()})).is_err());
        let _ = two;
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_changed_last_line_or_a_shorter_file_is_read_in_full_and_refused() {
        let dir = tail_dir("refused");
        let path = dir.join("trail.jsonl");
        let mut one = opened(&path);
        for n in 0..3 {
            one = appended(&one, &format!("one-{n}"), None).unwrap();
        }
        let text = std::fs::read_to_string(&path).unwrap();
        // The writer's last line, changed.
        std::fs::write(&path, text.replacen("\"one-2\"", "\"one-Y\"", 1)).unwrap();
        let err = appended(&one, "next", None).unwrap_err().to_string();
        assert!(
            err.contains("does not verify") || err.contains("rewritten"),
            "{err}"
        );
        // A file cut short.
        let lines: Vec<&str> = text.split_inclusive('\n').collect();
        std::fs::write(&path, lines[..2].concat()).unwrap();
        let err = appended(&one, "next", None).unwrap_err().to_string();
        assert!(err.contains("truncated"), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_bad_line_another_writer_added_is_refused() {
        let dir = tail_dir("bad");
        let path = dir.join("trail.jsonl");
        let one = appended(&opened(&path), "one", None).unwrap();
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        std::io::Write::write_all(&mut f, b"{\"not\": \"an entry\"}\n").unwrap();
        assert!(appended(&one, "next", None).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sync_must_be_true_or_false() {
        let dir = tail_dir("sync");
        let path = dir.join("trail.jsonl");
        let file = opened(&path);
        let request = json!({"fn": "append", "file": file, "sync": "yes",
                             "entry": {"timestamp": "2026-06-14T00:00:00Z", "action": "a"}});
        assert!(rules_json(&request).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_larger_than_the_text_kept_is_checked_in_full() {
        let dir = std::env::temp_dir().join(format!("vouch-keep-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("trail.jsonl");
        let mut text = String::new();
        let mut chain = ChainState::genesis();
        for n in 0..4 {
            let entry = json!({"timestamp": "2026-06-14T00:00:00Z", "action": format!("a{n}")});
            let (line, next) = build_line(&chain, &entry).unwrap();
            text.push_str(&line);
            text.push('\n');
            chain = next;
        }
        std::fs::write(&path, &text).unwrap();
        let file = File::open(&path).unwrap();
        let size = text.len() as u64;
        let (check, kept) = read_trail(&file, None, size - 1).unwrap();
        assert!(check.ok && check.state == Some(chain.clone()));
        assert!(matches!(kept, Kept::LeftOut));
        let (check, kept) = read_trail(&file, None, size).unwrap();
        assert!(check.ok);
        assert!(matches!(kept, Kept::Text(t) if t == text));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_path_in_a_message_is_quoted_and_cut() {
        assert_eq!(shown("/x/trail\nFAKE: ok"), "\"/x/trail\\nFAKE: ok\"");
        let long = "a".repeat(5_000);
        assert_eq!(shown(&long).len(), MAX_PATH_SHOWN + 5);
    }

    #[test]
    fn a_cut_line_is_removed_and_a_whole_entry_stays() {
        let entry =
            br#"{"seq": 0, "timestamp": "t", "action": "a", "prev_hash": "x", "entry_hash": "y"}"#;
        assert_eq!(judge_fragment(entry), Tail::Keep);
        for end in 1..entry.len() {
            assert_eq!(judge_fragment(&entry[..end]), Tail::Remove, "{end}");
        }
        // `E` is the start of an entry with the fields it must have.
        let cases: &[(&str, Tail)] = &[
            (" \t\x0b\x0c\r", Tail::Remove),
            ("-", Tail::Remove),
            ("5", Tail::Remove),
            ("[]", Tail::Remove),
            ("\0\0\0\0", Tail::Remove),
            ("E, \"n\": \0\0\0", Tail::Remove),
            ("E, \"n\": -", Tail::Remove),
            ("E, \"n\": 1e", Tail::Remove),
            ("E, \"n\": 1e+", Tail::Remove),
            ("E, \"n\": 1.", Tail::Remove),
            ("E, \"n\": [1, 2.", Tail::Remove),
            ("E, \"n\": \"\\ud83d", Tail::Remove),
            ("E, \"n\": \"\\ud83d\\ude", Tail::Remove),
            ("E} x", Tail::Remove),
            ("E}}", Tail::Remove),
            ("E \"n\" 1}", Tail::Remove),
            ("{'seq': 0}", Tail::Remove),
            ("\u{feff}E}", Tail::Remove),
            (
                "{\"seq\": true, \"timestamp\": \"t\", \"action\": \"a\"}",
                Tail::Remove,
            ),
            (
                "{\"seq\": 1.5, \"timestamp\": \"t\", \"action\": \"a\"}",
                Tail::Remove,
            ),
            ("E, \"prev_hash\": null}", Tail::Remove),
            ("E, \"metadata\": []}", Tail::Remove),
            ("E, \"actor\": 5}", Tail::Remove),
            ("E, \"actor\": null}", Tail::Keep),
            ("E}", Tail::Keep),
            (
                "{\"seq\": -0, \"timestamp\": \"t\", \"action\": \"a\"}",
                Tail::Unsure,
            ),
            ("E, \"seq\": 0}", Tail::Unsure),
            ("E, \"n\": NaN}", Tail::Unsure),
            ("E, \"n\": -Infinity}", Tail::Unsure),
            ("E, \"n\": 1e400}", Tail::Unsure),
            ("E, \"n\": 1e, \"m\": 2", Tail::Unsure),
            ("E, \"n\": \"\\ud800\"}", Tail::Unsure),
            ("E, \"n\": 100000000000000000000}", Tail::Unsure),
        ];
        let start = r#"{"seq": 0, "timestamp": "t", "action": "a""#;
        for (fragment, want) in cases {
            let fragment = fragment.replacen('E', start, 1);
            assert_eq!(judge_fragment(fragment.as_bytes()), *want, "{fragment}");
        }
        assert_eq!(judge_fragment(b"\xff\xfe"), Tail::Remove);
        let deep = format!("E, \"n\": {}{}}}", "[".repeat(150), "]".repeat(150));
        assert_eq!(
            judge_fragment(deep.replacen('E', start, 1).as_bytes()),
            Tail::Unsure
        );
    }

    #[test]
    fn the_file_text_comes_back_exactly() {
        let tracked = Tracked {
            path: "/tmp/x".into(),
            exists: true,
            identity: Some([1, 2, 3]),
            seen: Some([1, 2, 10, 4, 5, 6, 7]),
            size: 10,
            ends_newline: true,
            last: LastLine::of(b"abc\n"),
            tail: LastLine::of(b"0123456abc"),
            chain: ChainState {
                count: 1,
                head: "a".repeat(64),
            },
            opened: ChainState {
                count: 0,
                head: audit_trail::GENESIS_HASH.into(),
            },
            unsettled: false,
        };
        let text = tracked.to_text();
        let back = Tracked::from_text(&text).unwrap();
        assert_eq!(back.to_text(), text);
        for bad in [
            text.replace("\"version\":2", "\"version\":1"),
            text.replace("\"count\":1", "\"count\":0"),
            text.replace("\"openedCount\":0", "\"openedCount\":2"),
            text.replace("\"size\":10", "\"size\":11"),
            text.replace("\"size\":10", "\"size\":-1"),
            text.replace("\"exists\":true", "\"exists\":false"),
            text.replace("\"path\":\"/tmp/x\"", "\"path\":\"\""),
            text.replacen('}', ",\"more\":1}", 1),
            text.replace("\"version\":2,", ""),
            "{}".into(),
            "[]".into(),
            String::new(),
        ] {
            assert!(Tracked::from_text(&bad).is_err(), "{bad}");
        }
    }
}
