//! Who may read or change a key file on Windows.
//!
//! File modes such as 0o600 do nothing there. What decides is the access list
//! (DACL): entries that each name a user or group by its SID, a string like
//! `S-1-5-21-...`, and what it may do. The rule is the one `chmod 600` sets
//! on Unix: the owner, and everyone the list lets read or change the file,
//! must be the current user, the system or the Administrators. The last two
//! can take any file anyway, as root can on Linux.
//!
//! Reading a list is plain Rust over its bytes, so it is tested on every
//! system. Only the calls into Windows itself are in `calls`.

const SYSTEM: &str = "S-1-5-18";
const ADMINISTRATORS: &str = "S-1-5-32-544";
/// An entry that applies to whoever owns the file.
const OWNER_RIGHTS: &str = "S-1-3-4";

const ACCESS_ALLOWED: u8 = 0;
const ACCESS_DENIED: [u8; 4] = [1, 6, 10, 12];
/// The entry applies only to what is made inside a folder, not to it.
const INHERIT_ONLY: u8 = 0x08;

/// Read the file, change it, delete it, or give oneself any right:
/// FILE_READ_DATA, FILE_WRITE_DATA, FILE_APPEND_DATA, FILE_WRITE_EA,
/// FILE_WRITE_ATTRIBUTES, DELETE, WRITE_DAC, WRITE_OWNER, MAXIMUM_ALLOWED,
/// GENERIC_ALL, GENERIC_WRITE and GENERIC_READ.
const READ_OR_CHANGE: u32 = 0x0001
    | 0x0002
    | 0x0004
    | 0x0010
    | 0x0100
    | 0x0001_0000
    | 0x0004_0000
    | 0x0008_0000
    | 0x0200_0000
    | 0x1000_0000
    | 0x4000_0000
    | 0x8000_0000;

fn trusted(sid: &str, user: &str) -> bool {
    sid == user || sid == SYSTEM || sid == ADMINISTRATORS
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

/// Who besides the trusted the list lets read or change the file.
fn others(entries: &[Entry], user: &str) -> Vec<String> {
    let mut others: Vec<String> = entries
        .iter()
        .filter(|e| e.kind == ACCESS_ALLOWED && e.flags & INHERIT_ONLY == 0)
        .filter(|e| e.rights & READ_OR_CHANGE != 0)
        .filter(|e| e.sid != OWNER_RIGHTS && !trusted(&e.sid, user))
        .map(|e| e.sid.clone())
        .collect();
    others.sort();
    others.dedup();
    others
}

/// Why someone who is not trusted could read or change the file, or None.
/// `list` is None when there is no access list: then anyone may do anything.
/// The owner can always rewrite the list, so it has to be trusted too. An
/// entry that cannot be read counts against it.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn judge(owner: &str, list: Option<&[u8]>, user: &str) -> Option<String> {
    if !trusted(owner, user) {
        return Some(format!("it is owned by {}", named(owner)));
    }
    let Some(list) = list else {
        return Some("it has no access list, so everyone can read and change it".into());
    };
    let Some(entries) = entries(list) else {
        return Some("its access list cannot be read".into());
    };
    let unknown = entries.iter().find(|e| {
        e.kind != ACCESS_ALLOWED && !ACCESS_DENIED.contains(&e.kind) && e.flags & INHERIT_ONLY == 0
    });
    if let Some(entry) = unknown {
        return Some(format!(
            "its access list has an entry of a kind this check does not read ({})",
            entry.kind
        ));
    }
    let others = others(&entries, user);
    let named: Vec<String> = others.iter().map(|sid| named(sid)).collect();
    (!others.is_empty()).then(|| {
        format!(
            "other users or groups can read or change it: {}",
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

/// The `icacls` command that leaves `path` to `user` alone. It names users
/// by SID, so it works in Command Prompt and PowerShell.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn fix(path: &str, user: &str, owner: &str, list: Option<&[u8]>) -> String {
    let mut command = format!("icacls \"{path}\" /inheritance:r /grant:r \"*{user}:F\"");
    let others = others(&list.and_then(entries).unwrap_or_default(), user);
    if !others.is_empty() {
        command.push_str(" /remove:g");
        for sid in others {
            command.push_str(&format!(" \"*{sid}\""));
        }
    }
    if !trusted(owner, user) {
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
    create_folder_owner_only, create_owner_only, current_user, owner_and_list, replace,
};

/// The calls into Windows itself.
#[cfg(windows)]
mod calls {
    use std::ffi::c_void;
    use std::fs::File;
    use std::io::{Error, ErrorKind, Result};
    use std::os::windows::ffi::OsStrExt;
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
        CreateDirectoryW, CreateFileW, MoveFileExW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ, FILE_SHARE_WRITE, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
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

    /// Make a file whose access list names the current user alone, and takes
    /// nothing from the folder. The list is set as the file is made, so there
    /// is no moment when someone else could open it.
    pub(crate) fn create_owner_only(path: &Path) -> Result<File> {
        let name = wide(path)?;
        // P: take no entries from the folder. FA: all access.
        let rule: Vec<u16> = format!("D:P(A;;FA;;;{})\0", current_user()?)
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

    /// Make a folder whose access list names the current user alone, takes
    /// nothing from the folder above, and is passed on to everything made
    /// inside it. Set as the folder is made, so nobody else can get in first.
    pub(crate) fn create_folder_owner_only(path: &Path) -> Result<()> {
        let name = wide(path)?;
        // P: take no entries from above. OICI: files and folders made inside
        // take this entry on. FA: all access.
        let rule: Vec<u16> = format!("D:P(A;OICI;FA;;;{})\0", current_user()?)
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
        let made = unsafe { CreateDirectoryW(name.as_ptr(), &attributes) };
        let failed = Error::last_os_error();
        // SAFETY: allocated by the conversion above and not used again.
        unsafe { LocalFree(descriptor) };
        match made {
            0 => Err(failed),
            _ => Ok(()),
        }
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

    fn judged(owner: &str, entries: &[(u8, u8, u32, &str)]) -> Option<String> {
        judge(owner, Some(&list(entries)), USER)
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
            assert_eq!(judged(owner, &ours), None);
        }
        let why = judged(EVERYONE, &ours).unwrap();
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
            let why = judged(USER, &[(0, 0, right, "S-1-5-32-545")]);
            assert!(why.unwrap().contains("Users (S-1-5-32-545)"), "{right:x}");
        }
        assert!(judge(USER, None, USER).is_some());
        assert!(judge(USER, Some(&[2, 0, 99, 0, 1, 0, 0, 0]), USER).is_some());
        assert!(judged(USER, &[(9, 0, FULL, EVERYONE)]).is_some());
        // Denied, handed down to new files only, or a right that reads only
        // the file's attributes or its access list: none lets anyone in.
        let nothing = [
            (1, 0, FULL, EVERYONE),
            (0, INHERIT_ONLY, FULL, EVERYONE),
            (0, 0, 0x0002_0080, EVERYONE),
        ];
        assert_eq!(judged(USER, &nothing), None);
    }

    #[test]
    fn the_fix_names_who_to_remove() {
        let shared = list(&[(0, 0, FULL, EVERYONE)]);
        let fix = fix("C:\\l\\f", USER, EVERYONE, Some(&shared));
        assert!(fix.contains("/setowner"), "{fix}");
        assert!(fix.contains(&format!("/remove:g \"*{EVERYONE}\"")), "{fix}");
        assert!(fix.contains("/inheritance:r"), "{fix}");
    }
}
