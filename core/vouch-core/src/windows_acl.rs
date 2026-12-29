//! Who may read or change a file or folder on Windows.
//!
//! File modes such as 0o600 do nothing there. What decides is the access list
//! (DACL): entries that each name a user or group by its SID, a string like
//! `S-1-5-21-...`, and what it may do. The owner, and everyone the list gives
//! a right that counts, must be the current user, the system or the
//! Administrators. The last two can take any file anyway, as root can on
//! Linux.
//!
//! Two files use it, with different rights that count ([`Rights`]):
//!
//! - A key file holds a secret, so reading it counts as much as changing it:
//!   the rule `chmod 600` sets on Unix ([`Rights::Key`]).
//! - The limit file and its folders only need to be safe from change, as the
//!   ROS 2 gate's replay store does it
//!   (`integrations/ros2/vouch_ros2/_winacl.py`): others may read them
//!   ([`Rights::File`], [`Rights::Folder`], [`Rights::Above`],
//!   [`Rights::Root`]).
//!
//! Reading a list is plain Rust over its bytes, so it is tested on every
//! system. Only the calls into Windows itself are in `calls`.

const SYSTEM: &str = "S-1-5-18";
const ADMINISTRATORS: &str = "S-1-5-32-544";
/// An entry that applies to whoever owns the file.
const OWNER_RIGHTS: &str = "S-1-3-4";
/// Owns Windows' own folders, the root of the system drive among them. Trusted
/// only in folders above the limit file.
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

const ACCESS_ALLOWED: u8 = 0;
const ACCESS_DENIED: [u8; 4] = [1, 6, 10, 12];
/// The entry is handed down to files, or to folders, made inside a folder.
const OBJECT_INHERIT: u8 = 0x01;
const CONTAINER_INHERIT: u8 = 0x02;
/// The entry applies only to what is made inside a folder, not to it.
const INHERIT_ONLY: u8 = 0x08;
/// In an entry handed down, it stands for whoever makes the new file.
const CREATOR_OWNER: &str = "S-1-3-0";

const FILE_WRITE_DATA: u32 = 0x0002; // on a folder: add a file
const FILE_APPEND_DATA: u32 = 0x0004; // on a folder: add a folder
const FILE_WRITE_EA: u32 = 0x0010;
const FILE_DELETE_CHILD: u32 = 0x0040;
const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
const DELETE: u32 = 0x0001_0000;
/// Ways to give oneself any right: WRITE_DAC, WRITE_OWNER, MAXIMUM_ALLOWED,
/// GENERIC_ALL.
const TAKE_OVER: u32 = 0x0004_0000 | 0x0008_0000 | 0x0200_0000 | 0x1000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;

/// Read the file, change it, delete it, or give oneself any right:
/// FILE_READ_DATA, FILE_WRITE_DATA, FILE_APPEND_DATA, FILE_WRITE_EA,
/// FILE_WRITE_ATTRIBUTES, DELETE, WRITE_DAC, WRITE_OWNER, MAXIMUM_ALLOWED,
/// GENERIC_ALL, GENERIC_WRITE and GENERIC_READ.
const READ_OR_CHANGE: u32 = 0x0001
    | FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES
    | DELETE
    | TAKE_OVER
    | GENERIC_WRITE
    | 0x8000_0000;

/// What only trusted users may hold.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum Rights {
    /// Read, change, delete or re-permission a key file, which holds a
    /// secret: the rule `chmod 600` sets on Unix.
    Key,
    /// Change, replace, delete or re-permission a file.
    File,
    /// Add or delete files or folders in the limit file's folder, or delete
    /// the folder. What the folder hands down to the files made in it, the
    /// lock file among them, counts as [`Rights::File`].
    Folder,
    /// Rename a folder above it, or what is in one. Adding to it is allowed.
    Above,
    /// The same for the root of a drive, which cannot be renamed.
    Root,
}

impl Rights {
    fn mask(self) -> u32 {
        match self {
            Rights::Key => READ_OR_CHANGE,
            Rights::File => {
                FILE_WRITE_DATA
                    | FILE_APPEND_DATA
                    | FILE_WRITE_EA
                    | FILE_DELETE_CHILD
                    | FILE_WRITE_ATTRIBUTES
                    | DELETE
                    | TAKE_OVER
                    | GENERIC_WRITE
            }
            Rights::Folder => {
                FILE_WRITE_DATA
                    | FILE_APPEND_DATA
                    | FILE_DELETE_CHILD
                    | DELETE
                    | TAKE_OVER
                    | GENERIC_WRITE
            }
            Rights::Above => FILE_DELETE_CHILD | DELETE | TAKE_OVER,
            Rights::Root => FILE_DELETE_CHILD | TAKE_OVER,
        }
    }

    fn trusts(self, sid: &str, user: &str) -> bool {
        // Above the folder, Windows itself puts entries for sandboxed apps
        // (`S-1-15-...`), on `AppData\Local` for one. Such an entry never lets
        // another user in: it only says what an app may do for a user who
        // already may.
        let above = matches!(self, Rights::Above | Rights::Root);
        sid == user
            || sid == SYSTEM
            || sid == ADMINISTRATORS
            || above && (sid == TRUSTED_INSTALLER || sid.starts_with("S-1-15-"))
    }

    /// What the rights let someone do, for the reason a file is refused.
    fn what(self) -> &'static str {
        match self {
            Rights::Key => "read or change",
            _ => "change",
        }
    }
}

/// A binary SID in its `S-1-...` form.
fn sid_string(data: &[u8]) -> Option<String> {
    let (&revision, &count) = (data.first()?, data.get(1)?);
    let authority = data
        .get(2..8)?
        .iter()
        .fold(0u64, |n, b| n << 8 | u64::from(*b));
    let parts = data.get(8..8 + 4 * usize::from(count))?;
    let mut text = format!("S-{revision}-{authority}");
    for part in parts.chunks_exact(4) {
        let part = u32::from_le_bytes(part.try_into().ok()?);
        text.push_str(&format!("-{part}"));
    }
    Some(text)
}

/// One entry of an access list. `rights` and `sid` are read for the allowed
/// and denied kinds only.
struct Entry {
    kind: u8,
    flags: u8,
    rights: u32,
    sid: String,
}

/// The entries of an access list, or None for bytes that are not a whole one.
fn entries(list: &[u8]) -> Option<Vec<Entry>> {
    let word = |at: usize| Some(u16::from_le_bytes(list.get(at..at + 2)?.try_into().ok()?));
    let size = usize::from(word(2)?);
    let count = word(4)?;
    let list = list.get(..size)?;
    let mut entries = Vec::new();
    let mut at = 8;
    for _ in 0..count {
        let header = list.get(at..at + 4)?;
        let (kind, flags) = (header[0], header[1]);
        let length = usize::from(u16::from_le_bytes([header[2], header[3]]));
        let body = list.get(at + 4..at.checked_add(length)?)?;
        let (mut rights, mut sid) = (0, String::new());
        if kind == ACCESS_ALLOWED || kind == 1 {
            rights = u32::from_le_bytes(body.get(..4)?.try_into().ok()?);
            sid = sid_string(body.get(4..)?)?;
        }
        entries.push(Entry {
            kind,
            flags,
            rights,
            sid,
        });
        at += length;
    }
    Some(entries)
}

/// Whether a folder's entry is handed down to what is made in it. Only the
/// limit file's folder is judged for that: a file made there, such as the
/// lock file, gets those entries.
fn handed_down(entry: &Entry, rights: Rights) -> bool {
    rights == Rights::Folder && entry.flags & (OBJECT_INHERIT | CONTAINER_INHERIT) != 0
}

/// Whether the entry gives any of `rights`, to the folder or file itself or
/// to what the folder hands it down to.
fn gives(entry: &Entry, rights: Rights) -> bool {
    let here = entry.flags & INHERIT_ONLY == 0 && entry.rights & rights.mask() != 0;
    // Whoever makes a file there gets the creator's entries, and only the
    // trusted may make one.
    let made = handed_down(entry, rights)
        && entry.sid != CREATOR_OWNER
        && entry.rights & Rights::File.mask() != 0;
    here || made
}

/// Who besides the trusted the list gives any of `rights`.
fn others(entries: &[Entry], user: &str, rights: Rights) -> Vec<String> {
    let mut others: Vec<String> = entries
        .iter()
        .filter(|e| e.kind == ACCESS_ALLOWED && gives(e, rights))
        .filter(|e| e.sid != OWNER_RIGHTS && !rights.trusts(&e.sid, user))
        .map(|e| e.sid.clone())
        .collect();
    others.sort();
    others.dedup();
    others
}

/// Why someone who is not trusted could use `rights`, or None. `list` is None
/// when there is no access list: then anyone may do anything. The owner can
/// always rewrite the list, so it has to be trusted too. An entry that cannot
/// be read counts against it.
pub(crate) fn judge(
    owner: &str,
    list: Option<&[u8]>,
    user: &str,
    rights: Rights,
) -> Option<String> {
    if !rights.trusts(owner, user) {
        return Some(format!("it is owned by {}", named(owner)));
    }
    let Some(list) = list else {
        let what = match rights {
            Rights::Key => "read and change",
            _ => "change",
        };
        return Some(format!("it has no access list, so everyone can {what} it"));
    };
    let Some(entries) = entries(list) else {
        return Some("its access list cannot be read".into());
    };
    let unknown = entries.iter().find(|e| {
        let applies = e.flags & INHERIT_ONLY == 0 || handed_down(e, rights);
        e.kind != ACCESS_ALLOWED && !ACCESS_DENIED.contains(&e.kind) && applies
    });
    if let Some(entry) = unknown {
        return Some(format!(
            "its access list has an entry of a kind this check does not read ({})",
            entry.kind
        ));
    }
    let others = others(&entries, user, rights);
    let named: Vec<String> = others.iter().map(|sid| named(sid)).collect();
    (!others.is_empty()).then(|| {
        format!(
            "other users or groups can {} it: {}",
            rights.what(),
            named.join(", ")
        )
    })
}

/// A SID with the name Windows gives it, for the groups every Windows has,
/// such as `Everyone (S-1-1-0)`. Other SIDs are shown as they are.
fn named(sid: &str) -> String {
    let name = match sid {
        "S-1-1-0" => "Everyone",
        "S-1-5-11" => "Authenticated Users",
        "S-1-5-32-545" => "Users",
        "S-1-5-32-546" => "Guests",
        "S-1-5-4" => "Interactive",
        "S-1-5-7" => "Anonymous",
        "S-1-3-0" => "Creator Owner",
        "S-1-3-1" => "Creator Group",
        _ => return sid.to_owned(),
    };
    format!("{name} ({sid})")
}

/// The `icacls` commands that leave `path` to `user`. They name users by SID,
/// so they work in Command Prompt and PowerShell.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn fix(
    path: &str,
    user: &str,
    owner: &str,
    list: Option<&[u8]>,
    rights: Rights,
) -> String {
    // A folder hands the entry down to what is made in it; a file has
    // nothing to hand it to.
    let inherit = match rights {
        Rights::Key | Rights::File => "",
        _ => "(OI)(CI)",
    };
    let mut command = format!("icacls \"{path}\" /inheritance:r /grant:r \"*{user}:{inherit}F\"");
    let others = others(&list.and_then(entries).unwrap_or_default(), user, rights);
    if !others.is_empty() {
        command.push_str(" /remove:g");
        for sid in others {
            command.push_str(&format!(" \"*{sid}\""));
        }
    }
    if !rights.trusts(owner, user) {
        command = format!(
            "icacls \"{path}\" /setowner \"*{user}\" (as an administrator), then {command}"
        );
    }
    command
}

/// Everyone the list allows anything, for tests.
#[cfg(all(test, windows))]
pub(crate) fn allowed(list: &[u8]) -> Vec<String> {
    entries(list)
        .unwrap()
        .into_iter()
        .filter(|e| e.kind == ACCESS_ALLOWED)
        .map(|e| e.sid)
        .collect()
}

#[cfg(windows)]
pub(crate) use calls::{
    create_owner_only, current_user, identity, open_folder, owner_and_list, replace,
};

/// The calls into Windows itself.
#[cfg(windows)]
mod calls {
    use std::ffi::c_void;
    use std::fs::{File, OpenOptions};
    use std::io::{Error, ErrorKind, Result};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::path::Path;
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{
        CloseHandle, LocalFree, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
        SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetLengthSid, GetTokenInformation, IsValidSid, TokenUser, ACL, DACL_SECURITY_INFORMATION,
        OWNER_SECURITY_INFORMATION, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFileInformationByHandle, MoveFileExW, BY_HANDLE_FILE_INFORMATION,
        CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_READ,
        FILE_SHARE_WRITE, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, READ_CONTROL,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    /// The path as Windows takes it: UTF-16, ending in a zero.
    fn wide(path: &Path) -> Result<Vec<u16>> {
        let mut text: Vec<u16> = path.as_os_str().encode_wide().collect();
        if text.contains(&0) {
            return Err(ErrorKind::InvalidInput.into());
        }
        text.push(0);
        Ok(text)
    }

    /// The string form of the SID at `sid`.
    ///
    /// # Safety
    /// `sid` is null or points to a SID that lives for the call.
    unsafe fn sid_at(sid: *mut c_void) -> Result<String> {
        if sid.is_null() || IsValidSid(sid) == 0 {
            return Err(Error::other("Windows returned no valid SID"));
        }
        let bytes = std::slice::from_raw_parts(sid.cast::<u8>(), GetLengthSid(sid) as usize);
        super::sid_string(bytes).ok_or_else(|| Error::other("Windows returned no valid SID"))
    }

    /// The SID of the user this process runs as.
    pub(crate) fn current_user() -> Result<String> {
        let mut token: HANDLE = null_mut();
        // SAFETY: the pseudo handle of this process is always good, and the
        // token is written to a local.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(Error::last_os_error());
        }
        // A TOKEN_USER and the SID it points to, which is at most 68 bytes.
        // In u64s, so that the pointer in it is aligned.
        let mut buffer = [0u64; 32];
        let mut needed = 0;
        // SAFETY: the length given is the buffer's, and the token is open.
        let got = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buffer.as_mut_ptr().cast(),
                std::mem::size_of_val(&buffer) as u32,
                &mut needed,
            )
        };
        let failed = Error::last_os_error();
        // SAFETY: the token was opened above and is not used again.
        unsafe { CloseHandle(token) };
        if got == 0 {
            return Err(failed);
        }
        // SAFETY: the call filled a TOKEN_USER, whose SID is in the buffer.
        unsafe { sid_at((*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid) }
    }

    /// The owner's SID and the access list of an open file or folder.
    pub(crate) fn owner_and_list(file: &File) -> Result<(String, Option<Vec<u8>>)> {
        let mut owner: *mut c_void = null_mut();
        let mut list: *mut ACL = null_mut();
        let mut descriptor: *mut c_void = null_mut();
        // SAFETY: the handle is open for the call and every out pointer is a
        // local. The descriptor holds the owner and the list, and is freed
        // below, after both are copied.
        let failed = unsafe {
            GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut list,
                null_mut(),
                &mut descriptor,
            )
        };
        if failed != 0 {
            return Err(Error::from_raw_os_error(failed as i32));
        }
        // SAFETY: a list that is there is AclSize bytes long, in the
        // descriptor.
        let found = unsafe {
            let bytes = (!list.is_null()).then(|| {
                std::slice::from_raw_parts(list.cast::<u8>(), usize::from((*list).AclSize)).to_vec()
            });
            sid_at(owner).map(|owner| (owner, bytes))
        };
        // SAFETY: GetSecurityInfo allocated it, and nothing points into it now.
        unsafe { LocalFree(descriptor) };
        found
    }

    /// Open a folder to read who may change it.
    pub(crate) fn open_folder(path: &Path) -> Result<File> {
        OpenOptions::new()
            .access_mode(READ_CONTROL)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
    }

    /// Which file or folder this is: its volume and its number there.
    pub(crate) fn identity(file: &File) -> Result<(u64, u64)> {
        // SAFETY: the struct is plain numbers, so zeros are a value of it.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: the handle is open and the struct is a local.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(Error::last_os_error());
        }
        Ok((
            u64::from(info.dwVolumeSerialNumber),
            u64::from(info.nFileIndexHigh) << 32 | u64::from(info.nFileIndexLow),
        ))
    }

    /// Make a file owned by the current user, whose access list names that
    /// user alone and takes nothing from the folder. The owner and the list
    /// are set as the file is made, so there is no moment when someone else
    /// could open it. The owner is named outright: for an administrator,
    /// Windows would otherwise give a new file to the Administrators group.
    pub(crate) fn create_owner_only(path: &Path) -> Result<File> {
        let name = wide(path)?;
        let user = current_user()?;
        // O: the owner. P: take no entries from the folder. FA: all access.
        let rule: Vec<u16> = format!("O:{user}D:P(A;;FA;;;{user})\0")
            .encode_utf16()
            .collect();
        let mut descriptor: *mut c_void = null_mut();
        // SAFETY: the text ends in a zero; the descriptor is freed below.
        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                rule.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        };
        if converted == 0 {
            return Err(Error::last_os_error());
        }
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        // SAFETY: the name ends in a zero, and the attributes and their
        // descriptor live for the call.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                &attributes,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        let failed = Error::last_os_error();
        // SAFETY: allocated by the conversion above and not used again.
        unsafe { LocalFree(descriptor) };
        if handle == INVALID_HANDLE_VALUE {
            return Err(failed);
        }
        // SAFETY: a new handle that nothing else owns or closes.
        Ok(unsafe { File::from_raw_handle(handle) })
    }

    /// Put `from` in place of `to`, on the disk before this returns.
    pub(crate) fn replace(from: &Path, to: &Path) -> Result<()> {
        let (from, to) = (wide(from)?, wide(to)?);
        // SAFETY: both names end in a zero and live for the call.
        let moved = unsafe {
            MoveFileExW(
                from.as_ptr(),
                to.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        match moved {
            0 => Err(Error::last_os_error()),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: &str = "S-1-5-21-1-2-3-1001";
    const EVERYONE: &str = "S-1-1-0";
    const FULL: u32 = 0x001F_01FF;

    fn sid(text: &str) -> Vec<u8> {
        let parts: Vec<u64> = text
            .split('-')
            .skip(1)
            .map(|p| p.parse().unwrap())
            .collect();
        let mut bytes = vec![parts[0] as u8, (parts.len() - 2) as u8];
        bytes.extend_from_slice(&parts[1].to_be_bytes()[2..]);
        for part in &parts[2..] {
            bytes.extend_from_slice(&(*part as u32).to_le_bytes());
        }
        bytes
    }

    fn list(entries: &[(u8, u8, u32, &str)]) -> Vec<u8> {
        let mut body = Vec::new();
        for (kind, flags, rights, who) in entries {
            let who = sid(who);
            body.extend_from_slice(&[*kind, *flags]);
            body.extend_from_slice(&((8 + who.len()) as u16).to_le_bytes());
            body.extend_from_slice(&rights.to_le_bytes());
            body.extend_from_slice(&who);
        }
        let mut list = vec![2, 0];
        list.extend_from_slice(&((8 + body.len()) as u16).to_le_bytes());
        list.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        list.extend_from_slice(&[0, 0]);
        list.extend(body);
        list
    }

    fn judged(owner: &str, entries: &[(u8, u8, u32, &str)], rights: Rights) -> Option<String> {
        judge(owner, Some(&list(entries)), USER, rights)
    }

    #[test]
    fn only_the_user_the_system_and_administrators_may_change_it() {
        let ours = [
            (0, 0, FULL, USER),
            (0, 0, FULL, SYSTEM),
            (0, 0, FULL, ADMINISTRATORS),
            (0, 0, 0x0012_0089, EVERYONE), // read only
        ];
        for owner in [USER, SYSTEM, ADMINISTRATORS] {
            assert_eq!(judged(owner, &ours, Rights::File), None);
        }
        assert!(judged(EVERYONE, &ours, Rights::File).is_some());
        for right in [0x2, 0x4, 0x1_0000, 0x4_0000, 0x4000_0000] {
            let why = judged(USER, &[(0, 0, right, EVERYONE)], Rights::File);
            assert!(why.unwrap().contains(EVERYONE), "{right:x}");
        }
        assert!(judge(USER, None, USER, Rights::File).is_some());
        assert!(judge(USER, Some(&[2, 0, 99, 0, 1, 0, 0, 0]), USER, Rights::File).is_some());
        assert!(judged(USER, &[(9, 0, FULL, EVERYONE)], Rights::File).is_some());
        // Denied, and handed down to new files only: neither gives anything.
        let nothing = [(1, 0, FULL, EVERYONE), (0, INHERIT_ONLY, FULL, EVERYONE)];
        assert_eq!(judged(USER, &nothing, Rights::File), None);
    }

    /// Adding a folder is adding to the folder, and what the folder hands
    /// down to new files, such as the lock file, counts too.
    #[test]
    fn a_folder_others_may_add_to_or_hand_rights_down_from_is_refused() {
        const OI_IO: u8 = OBJECT_INHERIT | INHERIT_ONLY;
        let why = judged(USER, &[(0, 0, FILE_APPEND_DATA, EVERYONE)], Rights::Folder);
        assert!(why.unwrap().contains("Everyone (S-1-1-0)"));
        let handed = [(0, OI_IO, 0x0013_01BF, "S-1-5-32-545")];
        assert!(judged(USER, &handed, Rights::Folder)
            .unwrap()
            .contains("Users (S-1-5-32-545)"));
        // Handed down to folders only, as to new files.
        let folders = [(0, CONTAINER_INHERIT | INHERIT_ONLY, FULL, EVERYONE)];
        assert!(judged(USER, &folders, Rights::Folder).is_some());
        // Read only, the creator, or the trusted: nothing to fear.
        let fine = [
            (0, OI_IO, 0x0012_0089, EVERYONE),
            (0, OI_IO, FULL, CREATOR_OWNER),
            (0, OBJECT_INHERIT | CONTAINER_INHERIT, FULL, USER),
            (0, OI_IO, FULL, SYSTEM),
        ];
        assert_eq!(judged(USER, &fine, Rights::Folder), None);
        // Above the folder, what is handed down is judged where it lands.
        assert_eq!(judged(USER, &handed, Rights::Above), None);
        // An entry of a kind this check does not read, handed down.
        assert!(judged(USER, &[(9, OI_IO, FULL, EVERYONE)], Rights::Folder).is_some());
        let fix = fix("C:\\l", USER, USER, Some(&list(&handed)), Rights::Folder);
        assert!(fix.contains("/remove:g \"*S-1-5-32-545\""), "{fix}");
    }

    /// The root of the system drive lets users add folders, and Windows' own
    /// folders belong to TrustedInstaller.
    #[test]
    fn a_folder_above_may_be_added_to_but_not_renamed_in() {
        let add = [(0, 0, 0x6, EVERYONE)];
        assert_eq!(judged(TRUSTED_INSTALLER, &add, Rights::Above), None);
        assert!(judged(TRUSTED_INSTALLER, &add, Rights::Folder).is_some());
        assert!(judged(USER, &add, Rights::Folder).is_some());
        let delete = [(0, 0, DELETE, EVERYONE)];
        assert!(judged(USER, &delete, Rights::Above).is_some());
        let app = [(0, 0, FULL, "S-1-15-3-1024-5")];
        assert_eq!(judged(USER, &app, Rights::Above), None);
        assert!(judged(USER, &app, Rights::File).is_some());
        assert_eq!(judged(USER, &delete, Rights::Root), None);
        let child = [(0, 0, FILE_DELETE_CHILD, EVERYONE)];
        assert!(judged(USER, &child, Rights::Root).is_some());
    }

    #[test]
    fn the_fix_names_who_to_remove() {
        let shared = list(&[(0, 0, FULL, EVERYONE)]);
        let fix = fix("C:\\l\\f", USER, EVERYONE, Some(&shared), Rights::File);
        assert!(fix.contains("/setowner"), "{fix}");
        assert!(fix.contains(&format!("/remove:g \"*{EVERYONE}\"")), "{fix}");
    }

    #[test]
    fn only_the_user_the_system_and_administrators_may_read_or_change_it() {
        let ours = [
            (0, 0, FULL, USER),
            (0, 0, FULL, SYSTEM),
            (0, 0, FULL, ADMINISTRATORS),
            (0, 0, FULL, OWNER_RIGHTS),
        ];
        for owner in [USER, SYSTEM, ADMINISTRATORS] {
            assert_eq!(judged(owner, &ours, Rights::Key), None);
        }
        let why = judged(EVERYONE, &ours, Rights::Key).unwrap();
        assert!(why.contains("owned by Everyone"), "{why}");
        // Reading counts, as on Unix with chmod 600: read only, FILE_READ_DATA
        // or GENERIC_READ.
        for right in [
            0x0012_0089,
            0x1,
            0x8000_0000,
            0x2,
            0x4,
            0x1_0000,
            0x4_0000,
            0x1000_0000,
        ] {
            let why = judged(USER, &[(0, 0, right, "S-1-5-32-545")], Rights::Key);
            assert!(why.unwrap().contains("Users (S-1-5-32-545)"), "{right:x}");
        }
        assert!(judge(USER, None, USER, Rights::Key).is_some());
        assert!(judge(USER, Some(&[2, 0, 99, 0, 1, 0, 0, 0]), USER, Rights::Key).is_some());
        assert!(judged(USER, &[(9, 0, FULL, EVERYONE)], Rights::Key).is_some());
        // Denied, handed down to new files only, or a right that reads only
        // the file's attributes or its access list: none lets anyone in.
        let nothing = [
            (1, 0, FULL, EVERYONE),
            (0, INHERIT_ONLY, FULL, EVERYONE),
            (0, 0, 0x0002_0080, EVERYONE),
        ];
        assert_eq!(judged(USER, &nothing, Rights::Key), None);
    }

    #[test]
    fn the_key_fix_names_who_to_remove() {
        let shared = list(&[(0, 0, FULL, EVERYONE)]);
        let fix = fix("C:\\l\\f", USER, EVERYONE, Some(&shared), Rights::Key);
        assert!(fix.contains("/setowner"), "{fix}");
        assert!(fix.contains(&format!("/remove:g \"*{EVERYONE}\"")), "{fix}");
        assert!(fix.contains("/inheritance:r"), "{fix}");
        assert!(fix.contains(&format!("\"*{USER}:F\"")), "{fix}");
    }

    /// The key file's rule stays the one main had: every right below.
    #[test]
    fn a_key_counts_reading_and_every_way_to_change_it() {
        assert_eq!(Rights::Key.mask(), 0xD20D_0117);
        // Every right that changes a limit file counts for a key file too.
        // FILE_DELETE_CHILD only means something on a folder.
        let file = Rights::File.mask() & !FILE_DELETE_CHILD;
        assert_eq!(Rights::Key.mask() & file, file);
    }

    /// The limit file's rule lets others read, a key file's does not: a key
    /// that another user can read is still refused.
    #[test]
    fn a_key_file_others_can_read_is_refused_and_a_limit_file_is_not() {
        let read = [(0, 0, 0x0012_0089, "S-1-5-32-545")];
        assert_eq!(judged(USER, &read, Rights::File), None);
        let why = judged(USER, &read, Rights::Key).unwrap();
        assert!(why.contains("can read or change it"), "{why}");
        let generic = [(0, 0, 0x8000_0000, EVERYONE)];
        assert_eq!(judged(USER, &generic, Rights::File), None);
        assert!(judged(USER, &generic, Rights::Key).is_some());
    }

    /// What is trusted above the limit file's folder is never trusted for a
    /// key: Windows' app SIDs and TrustedInstaller are refused there.
    #[test]
    fn what_is_trusted_above_the_limit_file_is_not_trusted_for_a_key() {
        let app = [(0, 0, FULL, "S-1-15-2-1")];
        let add = [(0, 0, 0x6, "S-1-15-3-1024-5")];
        for rights in [Rights::Above, Rights::Root] {
            assert_eq!(judged(USER, &app, rights), None, "{rights:?}");
            assert_eq!(judged(USER, &add, rights), None, "{rights:?}");
            assert_eq!(judged(TRUSTED_INSTALLER, &add, rights), None, "{rights:?}");
        }
        for rights in [Rights::Key, Rights::File, Rights::Folder] {
            assert!(judged(USER, &app, rights).is_some(), "{rights:?}");
            assert!(
                judged(TRUSTED_INSTALLER, &[], rights).is_some(),
                "{rights:?}"
            );
        }
        let trusted = [(0, 0, FULL, TRUSTED_INSTALLER)];
        assert!(judged(USER, &trusted, Rights::Key).is_some());
    }
}
