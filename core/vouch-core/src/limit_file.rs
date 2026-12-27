//! The file store of the limits, for the SDKs: running totals in one file, so
//! they survive a restart. Several programs on one computer can share it.
//!
//! The file is a JSON object of `key: record text`. A change takes the lock on
//! the file's folder that every language takes (see [`crate::revoked_file`]),
//! and the new file takes the old one's place in one step. A file that is not
//! there is made on the first write, for its owner alone. Python keeps its own
//! `FileLimitStore` in a database file, so give Python and the other SDKs
//! different files.
//!
//! A file that cannot be read or written is an error, which a limit answers
//! with a refusal. It is never "nothing spent".

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::error::{CoreError, Result};
use crate::revoked_file::one_at_a_time;
use crate::rule_request::object;

/// The largest file read or written, in bytes.
const MAX_BYTES: u64 = 16 * 1024 * 1024;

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

/// Refuse a folder another user may change. They could take the file away,
/// and a file that is not there reads as "nothing spent", or put a file of
/// their own in its place. The folder of a link counts, and so does the
/// folder of the file it leads to. As Python's `FileLimitStore`.
fn check_folders(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use crate::revoked_file::{others_can_write, owned_by_another};
        // The folder the path names, and the folder of the file its links
        // lead to, also when that file is not there yet.
        let folders = [
            path.parent().unwrap_or(Path::new("/")).to_path_buf(),
            crate::revoked_file::folder_of(path),
        ];
        for folder in folders {
            let info = fs::metadata(&folder).map_err(|e| {
                error(format!(
                    "cannot look at the limit file's folder: {}",
                    e.kind()
                ))
            })?;
            if !info.is_dir() {
                return Err(error("the limit file's folder is not a folder"));
            }
            if owned_by_another(&info) || others_can_write(&info) {
                return Err(error(format!(
                    "other users may change the folder of the limit file ({}): give it a \
                     folder of this user's own",
                    folder.display()
                )));
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// The records in the file. None when there is no file yet.
fn load(path: &Path) -> Result<Option<Map<String, Value>>> {
    check_folders(path)?;
    let unreadable = |e: std::io::Error| error(format!("cannot read the limit file: {}", e.kind()));
    // Looked at first, because opening a pipe waits for whoever writes to it.
    match fs::metadata(path) {
        Ok(info) if !info.is_file() => return Err(error("the limit file is not a file")),
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(unreadable(e)),
    }
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(unreadable(e)),
    };
    let info = file.metadata().map_err(unreadable)?;
    if !info.is_file() {
        return Err(error("the limit file is not a file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if crate::revoked_file::owned_by_another(&info) {
            return Err(error("the limit file belongs to another user"));
        }
        if info.permissions().mode() & 0o022 != 0 {
            return Err(error("other users may change the limit file"));
        }
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| error(format!("cannot read the limit file: {}", e.kind())))?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(error("the limit file is too large"));
    }
    let text = String::from_utf8(bytes).map_err(|_| error("the limit file is not one of ours"))?;
    match crate::authority_state::parse_json_no_duplicates(&text) {
        Ok(Value::Object(records)) if records.values().all(Value::is_string) => Ok(Some(records)),
        _ => Err(error("the limit file is not one of ours")),
    }
}

/// `{"fn": "limits.fileRead", "path", "key"}` to `{"stored": text | null}`.
pub(crate) fn read_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "path", "key"])?;
    let path = path_of(members)?;
    let key = text(members, "key")?;
    let stored = load(&path)?.and_then(|mut records| records.remove(key));
    Ok(json!({ "stored": stored.unwrap_or(Value::Null) }))
}

/// `{"fn": "limits.fileSwap", "path", "key", "old": text | null, "new"}` to
/// `{"swapped": bool}`: true only once the write is on the disk.
pub(crate) fn swap_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "path", "key", "old", "new"])?;
    let path = path_of(members)?;
    let key = text(members, "key")?;
    let old = maybe_text(members, "old")?;
    let new = text(members, "new")?;
    let _lock = one_at_a_time(&path).map_err(error)?;
    let mut records = load(&path)?.unwrap_or_default();
    if records.get(key).and_then(Value::as_str) != old {
        return Ok(json!({ "swapped": false }));
    }
    records.insert(key.to_owned(), Value::String(new.to_owned()));
    let bytes = serde_json::to_vec(&records).map_err(|_| error("cannot write the limit file"))?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(error("the limit file is full"));
    }
    write(&path, &bytes)
        .map_err(|e| error(format!("cannot write the limit file: {}", e.kind())))?;
    Ok(json!({ "swapped": true }))
}

/// The new file in place of the old one, in one step, on the disk.
fn write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut random = [0u8; 8];
    getrandom::getrandom(&mut random).map_err(|_| std::io::Error::from(ErrorKind::Other))?;
    let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(format!(".{suffix}.new"));
    let aside = path.with_file_name(name);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let written = options.open(&aside).and_then(|mut file| {
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&aside, path)
    });
    if written.is_err() {
        let _ = fs::remove_file(&aside);
    }
    written?;
    #[cfg(unix)]
    if let Some(folder) = path.parent() {
        File::open(folder)?.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(rule: &str, path: &Path, more: Value) -> Result<Value> {
        let mut request = json!({"fn": rule, "path": path.to_str().unwrap()});
        for (name, value) in more.as_object().unwrap() {
            request[name] = value.clone();
        }
        if rule == "limits.fileRead" {
            read_json(&request)
        } else {
            swap_json(&request)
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

    #[test]
    fn a_short_path_is_refused() {
        assert!(
            read_json(&json!({"fn": "limits.fileRead", "path": "limits.json", "key": "k"}))
                .is_err()
        );
    }
}
