//! Who holds a lock file: what a program writes in one, and whether the
//! program one names still runs.
//!
//! The text is `pid@host/boot/namespace/started/kind/tag` and a line end:
//!
//! - `boot` is the id this computer got when it started. It is never that of
//!   another computer. Most containers show it as it is; some, such as those
//!   of systemd-nspawn and LXC, get one of their own. Empty where there is
//!   none, as on Windows.
//! - `namespace` is the inode of `/proc/self/ns/pid`, empty where there is
//!   none. A program id means something only in its own namespace.
//! - `started` says when the program started, so that a program that was
//!   given the number of one that ended is told apart from it: on Linux the
//!   clock ticks after the computer started (field 22 of `/proc/<pid>/stat`),
//!   on Windows the creation time in 100 ns steps since 1601. Empty where it
//!   cannot be asked, as on macOS.
//! - `kind` is `flock` when the program holds the system's lock (`flock`) on
//!   the folder for as long as the file is there, `none` when it has none
//!   (Windows, some network folders), and `node` when Node made the file: it
//!   has no `flock`.
//! - `tag` is random, so no two locks hold the same text.
//!
//! What is decided here is only how long others wait. That no change is lost
//! does not rest on it: a program whose lock is taken away while it still runs
//! finds its new file gone, and starts again or changes nothing
//! ([`crate::revoked_file`] says how).
//!
//! When the program is one of another container, or ran on another computer,
//! its number says nothing here. Then:
//!
//! - **Rust or Python meets a `flock` lock** made since this computer started,
//!   or in a folder on a disk of this computer ([`own_disk`]). The system drops
//!   a `flock` when its program ends, and shares it between the containers of
//!   one computer. So whoever holds it now knows that the program that made the
//!   file is gone, and takes the file away.
//! - **Rust or Python meets a lock Node made.** Nothing can be asked. It is
//!   waited for, and taken away once it is [`LOCK_PASSES`] old: a change
//!   takes milliseconds. That is so even when the program still runs: one of
//!   its worker threads may have been ended in the middle of a change.
//! - **Node meets a `flock` lock** as above. It asks the system's `flock`
//!   command, where there is one, and that settles it. Where there is none, it
//!   waits as for a lock Node made.
//! - **Node meets a lock Node made.** As Rust and Python do.
//! - **Any of them meets another lock with this computer's name and another
//!   boot id.** On a disk of this computer the program went when the computer
//!   stopped, and the file is taken away. On any other file system, a computer
//!   with the same name may share the folder: a `flock` lock is then treated as
//!   one Node made.
//! - **Any of them meets a lock of version 5.0.0, or one this user may not
//!   read** (5.0.0 made them so). As one Node made.
//! - **Any other** (`none`, or a `flock` lock of another computer) is never
//!   taken away, however old it is. The refusal names the file to delete.
//!
//! Python asks this module, and the TypeScript SDK in Node does the same by
//! itself (packages/sdk-ts/src/guard/revoking.ts).

use std::fs;
use std::path::Path;
use std::time::Duration;

use crate::revoked_file::LockText;
use crate::trail_file::{host_name, process_ended};

/// What is known of the program that made a lock file.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Owner {
    /// It ran on this computer and has ended.
    Gone,
    /// It runs on this computer now.
    Running,
    /// It cannot be told: another computer, another container, a system that
    /// does not say when a program started, or a Node program whose worker
    /// thread may have ended. `passes`: its lock is taken away all the same
    /// once it is [`LOCK_PASSES`] old.
    Unknown { passes: bool },
    /// The file names no program: it is still being written, or it was left
    /// part written.
    Unnamed,
}

/// The start time of a program that has ended and still has its number,
/// until the program that started it asks how it went.
const ENDED: &str = "ended";

/// How old a lock must be before it is taken away when nobody can ask about its
/// program, and that program had no `flock` to show that it still runs, or when
/// the lock names no program. A program that only stood still loses its turn
/// and nothing else, so this need not be long.
pub(crate) const LOCK_PASSES: Duration = Duration::from_secs(60);

/// What this program writes in a lock file, new for every lock. `flock`: it
/// holds the system's lock on the folder, and keeps it until the file is gone.
pub(crate) fn lock_text(flock: bool) -> String {
    let pid = std::process::id();
    let mut tag = [0u8; 8];
    // Without random bytes the text is still this program's own.
    let _ = getrandom::getrandom(&mut tag);
    format!(
        "{pid}@{}/{}/{}/{}/{}/{:016x}\n",
        host_name(),
        boot_id(),
        namespace(),
        started(pid).unwrap_or_default(),
        if flock { "flock" } else { "none" },
        u64::from_be_bytes(tag)
    )
}

/// Who the text of the lock file at `lock` names. `flock`: this program holds
/// the system's lock on the folder the file is in.
pub(crate) fn owner_of(lock: &Path, text: &str, flock: bool) -> Owner {
    let named = text
        .strip_suffix('\n')
        .and_then(|line| line.split_once('@'))
        .and_then(|(pid, place)| Some((pid.parse::<u32>().ok().filter(|p| *p > 0)?, place)));
    let Some((pid, place)) = named else {
        return Owner::Unnamed;
    };
    let parts: Vec<&str> = place.split('/').collect();
    let [host, boot, space, at, kind, _tag] = parts[..] else {
        // Version 5.0.0 wrote the host and the namespace.
        return Owner::Unknown {
            passes: parts.len() <= 2,
        };
    };
    let here = boot == boot_id();
    let same_name = host.eq_ignore_ascii_case(&host_name());
    let before = same_name && !here && !boot.is_empty() && !boot_id().is_empty();
    if kind == "flock" {
        // One kernel keeps every `flock` on a disk of this computer.
        if flock && (here && !boot.is_empty() || own_disk(lock)) {
            return Owner::Gone;
        }
    } else if before && own_disk(lock) {
        return Owner::Gone;
    }
    let unknown = Owner::Unknown {
        passes: kind == "node" || (kind == "flock" && before),
    };
    // On Linux a program with no namespace to name may be in a container, and
    // one with no boot id may be on another computer: the first namespace has
    // the same number on every computer.
    let linux = cfg!(any(target_os = "linux", target_os = "android"));
    let nowhere = linux && (space.is_empty() || boot.is_empty());
    if nowhere || space != namespace() || !here || (boot.is_empty() && !same_name) {
        return unknown;
    }
    if process_ended(pid) {
        return Owner::Gone;
    }
    match started(pid) {
        Some(now) if now == ENDED => Owner::Gone,
        Some(now) if !at.is_empty() && now == at => match kind {
            // Its worker thread may have been ended.
            "node" => unknown,
            _ => Owner::Running,
        },
        Some(_) if !at.is_empty() => Owner::Gone,
        _ => unknown,
    }
}

/// What to add to a refusal when nobody here can tell whether the program
/// that made `lock` still runs. Empty when it does, or when there is none.
/// `flock` as for [`owner_of`].
pub(crate) fn left_hint(lock: &Path, flock: bool) -> String {
    let owner = match crate::revoked_file::read_lock(lock) {
        LockText::Is(text) => Ok(owner_of(lock, &text, flock)),
        LockText::Unreadable => Ok(Owner::Unknown { passes: true }),
        LockText::Gone => Err(()),
    };
    match owner {
        Ok(Owner::Unknown { passes: true } | Owner::Unnamed) => format!(
            ". If the program that made {} has ended, that file goes away by itself a minute \
             after it was made",
            lock.display()
        ),
        Ok(Owner::Unknown { passes: false }) => format!(
            ". If the program that made {} has ended (it may have run on another computer or \
             in another container), delete that file",
            lock.display()
        ),
        _ => String::new(),
    }
}

/// Whether the folder `lock` is in is on a disk of this computer, so that no
/// other computer changes files in it. Linux gives a file system that is not
/// on a disk, as every network folder, the device number 0:n. (So it does to
/// a few that are on one, such as Btrfs.) Not known elsewhere.
fn own_disk(lock: &Path) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::fs::MetadataExt;
        let folder = lock.parent().map(fs::metadata);
        folder.is_some_and(|info| info.is_ok_and(|info| (info.dev() >> 8) & 0xfff != 0))
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = lock;
        false
    }
}

/// The id this computer got when it started, or nothing.
fn boot_id() -> &'static str {
    static BOOT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    BOOT.get_or_init(read_boot_id)
}

#[cfg(not(target_os = "macos"))]
fn read_boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|id| id.trim().to_owned())
        .unwrap_or_default()
}

#[cfg(target_os = "macos")]
fn read_boot_id() -> String {
    use core::ffi::{c_char, c_int, c_void};
    extern "C" {
        fn sysctlbyname(
            name: *const c_char,
            old: *mut c_void,
            old_size: *mut usize,
            new: *mut c_void,
            new_size: usize,
        ) -> c_int;
    }
    let mut id = [0u8; 64];
    let mut size = id.len();
    // SAFETY: the name ends in a zero byte, and at most `size` bytes are
    // written, which is the buffer's length.
    let done = unsafe {
        sysctlbyname(
            c"kern.bootsessionuuid".as_ptr(),
            id.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    let end = id.iter().position(|&b| b == 0).unwrap_or(0);
    match done {
        0 => String::from_utf8_lossy(&id[..end]).into_owned(),
        _ => String::new(),
    }
}

/// The inode of this program's namespace of program ids, or nothing.
fn namespace() -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        fs::metadata("/proc/self/ns/pid")
            .map(|info| info.ino().to_string())
            .unwrap_or_default()
    }
    #[cfg(not(unix))]
    String::new()
}

/// When the program with this number started, or [`ENDED`]. None when it
/// cannot be told.
#[cfg(not(windows))]
fn started(pid: u32) -> Option<String> {
    // A /proc of another namespace counts other programs.
    let me = fs::read_link("/proc/self").ok()?;
    if me != Path::new(&std::process::id().to_string()) {
        return None;
    }
    let bytes = fs::read(format!("/proc/{pid}/stat")).ok()?;
    let text = String::from_utf8_lossy(&bytes);
    // The program's name, in brackets, may hold spaces and brackets itself.
    let fields: Vec<&str> = text.rsplit_once(") ")?.1.split(' ').collect();
    // Its first thread may end while others go on.
    let threads: u32 = fields.get(17)?.parse().ok()?;
    if matches!(*fields.first()?, "Z" | "X" | "x") && threads <= 1 {
        return Some(ENDED.into());
    }
    fields.get(19).map(|ticks| ticks.to_string())
}

#[cfg(windows)]
fn started(pid: u32) -> Option<String> {
    crate::windows_acl::process_started(pid)
        .ok()
        .map(|at| at.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A lock file in a folder that is on no disk.
    fn nowhere() -> &'static Path {
        Path::new("/proc/self/.vouch-revoked.lock")
    }

    /// A lock that never goes by itself, and one that does after a while.
    const STAYS: Owner = Owner::Unknown { passes: false };
    const PASSES: Owner = Owner::Unknown { passes: true };

    #[test]
    fn a_lock_names_its_program_its_computer_and_its_namespace() {
        let text = lock_text(false);
        assert_ne!(text, lock_text(false));
        let (pid, place) = text.trim_end().split_once('@').unwrap();
        assert_eq!(pid, std::process::id().to_string());
        let parts: Vec<&str> = place.split('/').collect();
        assert_eq!(parts.len(), 6, "{text}");
        assert_eq!(parts[..3], [&*host_name(), boot_id(), &*namespace()]);
        let (host, boot, space, at) = (parts[0], parts[1], parts[2], parts[3]);
        assert_eq!(boot.is_empty(), cfg!(windows), "{text}");
        let owner = |line: String| owner_of(nowhere(), &format!("{line}\n"), false);
        #[cfg(any(target_os = "linux", windows))]
        {
            assert!(at.parse::<u64>().unwrap() > 0, "{text}");
            assert_eq!(owner_of(nowhere(), &text, false), Owner::Running);
            // A worker thread of a Node program may have been ended.
            let node = text.replace("/none/", "/node/");
            assert_eq!(owner_of(nowhere(), &node, false), PASSES);
            // The same number, given to another program since.
            assert_eq!(
                owner(format!("{pid}@{host}/{boot}/{space}/1/none/0")),
                Owner::Gone
            );
        }
        // No start time in it: this program may be another one.
        assert_eq!(owner(format!("{pid}@{host}/{boot}/{space}//none/0")), STAYS);
        assert_eq!(
            owner(format!("{pid}@{host}/{boot}/{space}//node/0")),
            PASSES
        );
        // With no boot id it may be a program of another computer.
        #[cfg(target_os = "linux")]
        for (kind, expected) in [("none", STAYS), ("node", PASSES)] {
            let line = format!("2147483646@{host}//{space}/{at}/{kind}/0");
            assert_eq!(owner(line), expected, "{kind}");
        }
        // A number no program has.
        assert_eq!(
            owner(format!("2147483646@{host}/{boot}/{space}/{at}/none/0")),
            Owner::Gone
        );
        // Another computer, and another namespace.
        for place in [
            format!("another-computer/another-boot/{space}/1"),
            format!("{host}/{boot}/1/1"),
        ] {
            for (kind, expected) in [("none", STAYS), ("flock", STAYS), ("node", PASSES)] {
                assert_eq!(
                    owner(format!("2147483646@{place}/{kind}/0")),
                    expected,
                    "{kind}"
                );
            }
        }
        // As 5.0.0 wrote it, and a form of a later version.
        assert_eq!(owner(format!("2147483646@{host}")), PASSES);
        assert_eq!(owner(format!("2147483646@{host}/{space}")), PASSES);
        assert_eq!(owner(format!("2147483646@{host}/{space}/1/0")), STAYS);
        // Part written, or not ours.
        for text in ["", "12", "held", "0@h/1/1/1/none/0\n", text.trim_end()] {
            assert_eq!(owner_of(nowhere(), text, true), Owner::Unnamed, "{text}");
        }
    }

    /// Whoever holds the `flock` knows that a program that held it is gone.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn the_flock_says_that_a_program_of_another_container_is_gone() {
        let boot = boot_id();
        for (place, kind, expected) in [
            (format!("{}/{boot}/1", host_name()), "flock", Owner::Gone),
            (format!("another-name/{boot}/1"), "flock", Owner::Gone),
            // Another computer. One with this name may be this one, before it
            // was started again.
            ("another-name/another-boot/1".into(), "flock", STAYS),
            (format!("{}/another-boot/1", host_name()), "flock", PASSES),
            (format!("{}/another-boot/1", host_name()), "none", STAYS),
            (format!("{}//1", host_name()), "flock", STAYS),
            // One that had no flock.
            (format!("another-name/{boot}/1"), "none", STAYS),
            (format!("another-name/{boot}/1"), "node", PASSES),
        ] {
            let text = format!("7@{place}/1/{kind}/0\n");
            assert_eq!(owner_of(nowhere(), &text, true), expected, "{text}");
        }
        assert_eq!(
            owner_of(nowhere(), &format!("7@h/{boot}/1/1/flock/0\n"), false),
            STAYS
        );
    }

    /// On a disk of this computer, a lock from before it started is left behind.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_lock_from_before_the_computer_started_is_left_behind() {
        let lock = Path::new(env!("CARGO_MANIFEST_DIR")).join("a.lock");
        if !own_disk(&lock) {
            return; // built in a folder that is on no disk
        }
        for kind in ["node", "none"] {
            let text = format!("7@{}/another-boot/1/1/{kind}/0\n", host_name());
            assert_eq!(owner_of(&lock, &text, false), Owner::Gone, "{kind}");
            let text = format!("7@another-name/another-boot/1/1/{kind}/0\n");
            assert_ne!(owner_of(&lock, &text, true), Owner::Gone, "{kind}");
        }
        // A container with a boot id of its own, on this disk: the flock says it.
        for name in [&*host_name(), "another-name"] {
            let text = format!("7@{name}/another-boot/1/1/flock/0\n");
            assert_eq!(owner_of(&lock, &text, true), Owner::Gone, "{name}");
            assert_ne!(owner_of(&lock, &text, false), Owner::Gone, "{name}");
        }
    }

    /// A program that has ended keeps its number until it is asked about.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_program_that_ended_and_was_not_asked_about_is_gone() {
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let pid = child.id();
        let text = format!(
            "{pid}@{}/{}/{}/{}/none/0\n",
            host_name(),
            boot_id(),
            namespace(),
            started(pid).unwrap()
        );
        assert_eq!(owner_of(nowhere(), &text, false), Owner::Running);
        child.kill().unwrap();
        let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while owner_of(nowhere(), &text, false) != Owner::Gone && std::time::Instant::now() < until
        {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(owner_of(nowhere(), &text, false), Owner::Gone);
        assert!(!process_ended(pid));
        child.wait().unwrap();
        assert_eq!(owner_of(nowhere(), &text, false), Owner::Gone);
    }
}
