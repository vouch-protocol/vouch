//! Who holds a lock file: what a program writes in one, and whether the
//! program one names still runs.
//!
//! The text is `pid@host/namespace/started/tag` and a line end:
//!
//! - `namespace` is the inode of `/proc/self/ns/pid`, empty where there is
//!   none. A program id means something only in its own namespace.
//! - `started` says when the program started, so that a program that was
//!   given the number of one that ended is told apart from it: on Linux the
//!   clock ticks after the computer started (field 22 of `/proc/<pid>/stat`),
//!   on Windows the creation time in 100 ns steps since 1601. Empty where it
//!   cannot be asked, as on macOS.
//! - `tag` is random, so no two locks hold the same text.
//!
//! Python asks this module, and the TypeScript SDK in Node does the same by
//! itself (packages/sdk-ts/src/guard/revoking.ts).

use std::fs;
use std::path::Path;

use crate::trail_file::{host_name, process_ended};

/// What is known of the program that made a lock file.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Owner {
    /// It ran on this computer and has ended.
    Gone,
    /// It runs on this computer now.
    Running,
    /// It cannot be told: another computer, another container, or a system
    /// that does not say when a program started.
    Unknown,
    /// The file names no program: it is still being written, or it was left
    /// part written.
    Unnamed,
}

/// The start time of a program that has ended and still has its number,
/// until the program that started it asks how it went.
const ENDED: &str = "ended";

/// What this program writes in a lock file. New for every lock.
pub(crate) fn lock_text() -> String {
    let pid = std::process::id();
    let mut tag = [0u8; 8];
    // Without random bytes the text is still this program's own.
    let _ = getrandom::getrandom(&mut tag);
    format!(
        "{pid}@{}/{}/{}/{:016x}\n",
        host_name(),
        namespace(),
        started(pid).unwrap_or_default(),
        u64::from_be_bytes(tag)
    )
}

/// Who a lock file's text names.
pub(crate) fn owner_of(text: &str) -> Owner {
    let named = text
        .strip_suffix('\n')
        .and_then(|line| line.split_once('@'))
        .and_then(|(pid, place)| Some((pid.parse::<u32>().ok().filter(|p| *p > 0)?, place)));
    let Some((pid, place)) = named else {
        return Owner::Unnamed;
    };
    let mut parts = place.split('/');
    let host = parts.next().unwrap_or_default();
    let (Some(space), at) = (parts.next(), parts.next().unwrap_or_default()) else {
        return Owner::Unknown;
    };
    // On Linux a program with no namespace to name may be in a container.
    let nowhere = space.is_empty() && cfg!(any(target_os = "linux", target_os = "android"));
    if nowhere || space != namespace() || !host.eq_ignore_ascii_case(&host_name()) {
        return Owner::Unknown;
    }
    if process_ended(pid) {
        return Owner::Gone;
    }
    match started(pid) {
        Some(now) if now == ENDED => Owner::Gone,
        Some(now) if !at.is_empty() && now == at => Owner::Running,
        Some(_) if !at.is_empty() => Owner::Gone,
        _ => Owner::Unknown,
    }
}

/// What to add to a refusal when nobody here can tell whether the program
/// that made `lock` still runs. Empty when it does, or when there is none.
pub(crate) fn left_hint(lock: &Path) -> String {
    match fs::read_to_string(lock).map(|text| owner_of(&text)) {
        Ok(Owner::Unknown | Owner::Unnamed) => format!(
            ". If the program that made {} has ended (it may have run on another computer or \
             in another container), delete that file",
            lock.display()
        ),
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

    #[test]
    fn a_lock_names_its_program_its_computer_and_its_namespace() {
        let text = lock_text();
        assert_ne!(text, lock_text());
        let (pid, place) = text.trim_end().split_once('@').unwrap();
        assert_eq!(pid, std::process::id().to_string());
        let parts: Vec<&str> = place.split('/').collect();
        assert_eq!(parts.len(), 4, "{text}");
        assert_eq!((parts[0], parts[1]), (&*host_name(), &*namespace()));
        let (host, space, at) = (parts[0], parts[1], parts[2]);
        #[cfg(any(target_os = "linux", windows))]
        {
            assert!(at.parse::<u64>().unwrap() > 0, "{text}");
            assert_eq!(owner_of(&text), Owner::Running);
            // The same number, given to another program since.
            assert_eq!(
                owner_of(&format!("{pid}@{host}/{space}/1/0\n")),
                Owner::Gone
            );
        }
        // No start time in it: this program may be another one.
        assert_eq!(owner_of(&format!("{pid}@{host}/{space}\n")), Owner::Unknown);
        assert_eq!(
            owner_of(&format!("{pid}@{host}/{space}//0\n")),
            Owner::Unknown
        );
        // A number no program has.
        assert_eq!(
            owner_of(&format!("2147483646@{host}/{space}/{at}/0\n")),
            Owner::Gone
        );
        // Another computer, another namespace, and the old form with none.
        for place in [
            format!("another-computer/{space}/1/0"),
            format!("{host}/1/1/0"),
            host.to_string(),
        ] {
            assert_eq!(owner_of(&format!("2147483646@{place}\n")), Owner::Unknown);
        }
        // Part written, or not ours.
        for text in ["", "12", "held", "0@h/1/1/0\n", text.trim_end()] {
            assert_eq!(owner_of(text), Owner::Unnamed, "{text}");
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
            "{pid}@{}/{}/{}/0\n",
            host_name(),
            namespace(),
            started(pid).unwrap()
        );
        assert_eq!(owner_of(&text), Owner::Running);
        child.kill().unwrap();
        let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while owner_of(&text) != Owner::Gone && std::time::Instant::now() < until {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(owner_of(&text), Owner::Gone);
        assert!(!process_ended(pid));
        child.wait().unwrap();
        assert_eq!(owner_of(&text), Owner::Gone);
    }
}
