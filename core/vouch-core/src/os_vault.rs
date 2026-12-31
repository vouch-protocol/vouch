//! The OS vault: where the lock of a saved identity is kept.
//!
//! An identity file in `~/.vouch/keys` is sealed with ChaCha20-Poly1305
//! (`locked_box.rs`). By default its 32-byte key, the lock, is random, and
//! the operating system's own vault keeps it. The file itself stays where it
//! always was. Only the lock moves, and 32 bytes fit in every vault.
//!
//! The order this tries:
//!
//! 1. macOS: an item in the Keychain.
//! 2. Windows: DPAPI wraps the lock for this user, and the wrapped lock sits
//!    in the identity file.
//! 3. Linux and other Unix systems: `systemd-creds` wraps the lock with the
//!    TPM, when the tool and a TPM are there (systemd 256 or later). Else the
//!    Secret Service (GNOME Keyring, KWallet) keeps it, through `secret-tool`.
//!
//! When none of these works, there is no vault, and the caller falls back to
//! a passphrase. `VOUCH_VAULT` picks one vault (`keychain`, `dpapi`,
//! `systemd-creds`, `secret-service`), or `none` for no vault at all.
//!
//! The lock goes to a vault as 64 hex digits. The Linux tools are run with
//! the lock on their standard input, never in their arguments, and each one
//! has a minute to answer. They get a clean environment: only PATH, HOME,
//! the session bus and the runtime folder, so no key or passphrase in this
//! process's environment reaches them. The Keychain has a minute too.
//!
//! The TPM lock is bound to the TPM alone, never to PCR values, so a
//! firmware or Secure Boot update does not lock it out for good.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};
use zeroize::Zeroizing;

/// The `kdf` algorithm of an identity file whose lock is in the vault.
pub(crate) const ALGO: &str = "os-vault";

/// The service name the Keychain and the Secret Service file the lock under.
const SERVICE: &str = "vouch-protocol";

/// The most bytes a wrapped lock, or a tool's answer, may have.
const MAX_WRAPPED: usize = 16 * 1024;

/// A refusal in words.
type Said<T> = core::result::Result<T, String>;

/// One vault.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Kind {
    Keychain,
    Dpapi,
    SystemdCreds,
    SecretService,
}

impl Kind {
    const ALL: [Kind; 4] = [
        Kind::Keychain,
        Kind::Dpapi,
        Kind::SystemdCreds,
        Kind::SecretService,
    ];

    /// The name an identity file and `VOUCH_VAULT` use.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Kind::Keychain => "keychain",
            Kind::Dpapi => "dpapi",
            Kind::SystemdCreds => "systemd-creds",
            Kind::SecretService => "secret-service",
        }
    }

    fn named(name: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.name() == name)
    }

    /// The vault in plain words.
    pub(crate) fn words(self) -> &'static str {
        match self {
            Kind::Keychain => "the macOS Keychain",
            Kind::Dpapi => "Windows (DPAPI)",
            Kind::SystemdCreds => "the TPM (systemd-creds)",
            Kind::SecretService => "the Secret Service (your desktop keyring)",
        }
    }

    /// The vaults this system has, in the order they are tried.
    fn here() -> &'static [Kind] {
        if cfg!(target_os = "macos") {
            &[Kind::Keychain]
        } else if cfg!(windows) {
            &[Kind::Dpapi]
        } else if cfg!(unix) {
            &[Kind::SystemdCreds, Kind::SecretService]
        } else {
            &[]
        }
    }
}

/// What the vault reads from the environment.
pub(crate) struct Setting {
    /// `VOUCH_VAULT`.
    pub(crate) choice: Option<String>,
    /// `PATH`, where the Linux tools are looked for. Only folders named by
    /// a full path count.
    pub(crate) path: Option<String>,
    /// Whether there is a session bus for the Secret Service.
    pub(crate) bus: bool,
    /// How long a tool may take.
    pub(crate) wait: Duration,
    /// What else a tool is given of the environment: HOME, XDG_RUNTIME_DIR
    /// and DBUS_SESSION_BUS_ADDRESS, as the caller's environment says them.
    /// Nothing more is passed on.
    pub(crate) passed: Vec<(String, String)>,
}

/// A lock that is in a vault: the key, and what the identity file says to
/// find it again.
pub(crate) struct Lock {
    pub(crate) key: Zeroizing<[u8; 32]>,
    pub(crate) params: Value,
    pub(crate) kind: Kind,
}

/// What [`put`] did.
pub(crate) enum Put {
    Kept(Lock),
    /// No vault took it, and why, in words.
    NoVault(String),
}

enum Choice {
    Auto,
    Off,
    One(Kind),
}

fn choice(setting: &Setting) -> Said<Choice> {
    match setting.choice.as_deref().map(str::trim) {
        None | Some("" | "auto") => Ok(Choice::Auto),
        Some("none") => Ok(Choice::Off),
        Some(name) => Kind::named(name).map(Choice::One).ok_or_else(|| {
            format!(
                "VOUCH_VAULT is {name:?}: it takes auto, none, keychain, dpapi, systemd-creds or \
                 secret-service"
            )
        }),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// 64 hex digits (and nothing else but space around them) as 32 bytes.
fn lock_of(text: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    let text = core::str::from_utf8(text).ok()?.trim();
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut key = Zeroizing::new([0u8; 32]);
    for (at, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * at..2 * at + 2], 16).ok()?;
    }
    Some(key)
}

/// Make a new lock and keep it in the first vault that takes it.
pub(crate) fn put(setting: &Setting, did: &str) -> Said<Put> {
    let wanted = choice(setting)?;
    let kinds: Vec<Kind> = match wanted {
        Choice::Off => return Ok(Put::NoVault("VOUCH_VAULT is none".into())),
        Choice::Auto => Kind::here().to_vec(),
        Choice::One(kind) => vec![kind],
    };
    let mut key = Zeroizing::new([0u8; 32]);
    let mut item = [0u8; 16];
    crate::random::fill(&mut key[..]).map_err(|e| format!("no random bytes: {e}"))?;
    crate::random::fill(&mut item).map_err(|e| format!("no random bytes: {e}"))?;
    let item = hex(&item);
    let text = Zeroizing::new(hex(&key[..]));
    let mut why = Vec::new();
    for kind in kinds {
        match store(kind, setting, did, &item, text.as_bytes()) {
            Ok(params) => return Ok(Put::Kept(Lock { key, params, kind })),
            Err(said) => why.push(format!("{}: {said}", kind.words())),
        }
    }
    if let Choice::One(kind) = wanted {
        return Err(format!(
            "VOUCH_VAULT is {}, but {}",
            kind.name(),
            why.join("; ")
        ));
    }
    Ok(Put::NoVault(if why.is_empty() {
        "this system has no vault the core can use".into()
    } else {
        why.join("; ")
    }))
}

fn store(kind: Kind, setting: &Setting, did: &str, item: &str, lock: &[u8]) -> Said<Value> {
    match kind {
        Kind::Keychain => {
            keychain::set(&account(item), did, lock, setting.wait)?;
            Ok(json!({"vault": kind.name(), "item": item}))
        }
        Kind::Dpapi => {
            let wrapped = dpapi::protect(lock, did.as_bytes())?;
            Ok(json!({"vault": kind.name(), "wrapped": STANDARD.encode(&wrapped)}))
        }
        Kind::SystemdCreds => {
            if !cfg!(unix) {
                return Err("it is not on this system".into());
            }
            let tool = find(setting, "systemd-creds")?;
            run(&tool, &["has-tpm2"], b"", setting)
                .map_err(|_| "this computer has no TPM2 that systemd-creds can use".to_string())?;
            let name = format!("--name=vouch-{item}");
            let wrapped = run(&tool, &encrypt_args(&name), lock, setting)?;
            if wrapped.is_empty() || wrapped.len() > MAX_WRAPPED {
                return Err("systemd-creds gave back no wrapped lock".into());
            }
            Ok(json!({
                "vault": kind.name(),
                "item": item,
                "wrapped": STANDARD.encode(&wrapped[..]),
            }))
        }
        Kind::SecretService => {
            if !cfg!(unix) {
                return Err("it is not on this system".into());
            }
            if !setting.bus {
                return Err("there is no desktop session bus".into());
            }
            let tool = find(setting, "secret-tool")?;
            let label = format!("--label=Vouch Protocol identity lock ({did})");
            let args = ["store", &label, "service", SERVICE, "lock", item];
            run(&tool, &args, lock, setting)?;
            Ok(json!({"vault": kind.name(), "item": item}))
        }
    }
}

fn account(item: &str) -> String {
    format!("lock-{item}")
}

/// The arguments that wrap a lock with the TPM. `--tpm2-pcrs=` (empty) binds
/// it to no PCR: by default systemd binds to PCR 7, which a Secure Boot
/// update changes, and the lock would never open again. An empty
/// `--tpm2-public-key-pcrs=` stops a signed PCR policy from applying when
/// `/etc/systemd/tpm2-pcr-public-key.pem` exists. The TPM's own storage key
/// still holds it, so the lock opens on this computer only.
fn encrypt_args(name: &str) -> [&str; 8] {
    [
        "encrypt",
        "--user",
        "--with-key=tpm2",
        "--tpm2-pcrs=",
        "--tpm2-public-key-pcrs=",
        name,
        "-",
        "-",
    ]
}

/// What an identity file says about its lock, checked.
pub(crate) struct Where {
    kind: Kind,
    item: Option<String>,
    wrapped: Option<Zeroizing<Vec<u8>>>,
}

impl Where {
    pub(crate) fn kind(&self) -> Kind {
        self.kind
    }
}

/// Read the `params` of an identity file's `kdf`. None when they are not
/// the parameters of a vault lock this release reads.
pub(crate) fn read_params(params: &Value) -> Option<Where> {
    let params = params.as_object()?;
    let kind = Kind::named(params.get("vault")?.as_str()?)?;
    if params
        .keys()
        .any(|k| !["vault", "item", "wrapped"].contains(&k.as_str()))
    {
        return None;
    }
    let item = match params.get("item") {
        None => None,
        Some(Value::String(t))
            if t.len() == 32
                && t.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) =>
        {
            Some(t.clone())
        }
        Some(_) => return None,
    };
    let wrapped = match params.get("wrapped") {
        None => None,
        Some(Value::String(t)) if t.len() <= 4 * MAX_WRAPPED.div_ceil(3) => {
            let raw = Zeroizing::new(STANDARD.decode(t).ok()?);
            if raw.is_empty() || STANDARD.encode(&raw[..]) != *t {
                return None;
            }
            Some(raw)
        }
        Some(_) => return None,
    };
    let needs = match kind {
        Kind::Keychain | Kind::SecretService => item.is_some() && wrapped.is_none(),
        Kind::Dpapi => item.is_none() && wrapped.is_some(),
        Kind::SystemdCreds => item.is_some() && wrapped.is_some(),
    };
    needs.then_some(Where {
        kind,
        item,
        wrapped,
    })
}

/// The lock the vault keeps for the identity `did`.
pub(crate) fn get(setting: &Setting, did: &str, found: &Where) -> Said<Zeroizing<[u8; 32]>> {
    let item = found.item.as_deref().unwrap_or_default();
    let wrapped = found.wrapped.as_deref().map_or(&[][..], |w| &w[..]);
    let text: Zeroizing<Vec<u8>> = match found.kind {
        Kind::Keychain => keychain::get(&account(item), setting.wait)?,
        Kind::Dpapi => dpapi::unprotect(wrapped, did.as_bytes())?,
        Kind::SystemdCreds => {
            if !cfg!(unix) {
                return Err("it is not on this system".into());
            }
            let tool = find(setting, "systemd-creds")?;
            let name = format!("--name=vouch-{item}");
            run(
                &tool,
                &["decrypt", "--user", &name, "-", "-"],
                wrapped,
                setting,
            )?
        }
        Kind::SecretService => {
            if !cfg!(unix) {
                return Err("it is not on this system".into());
            }
            let tool = find(setting, "secret-tool")?;
            let answer = run(
                &tool,
                &["lookup", "service", SERVICE, "lock", item],
                b"",
                setting,
            )?;
            if answer.is_empty() {
                return Err("it holds no lock for this identity".into());
            }
            answer
        }
    };
    lock_of(&text).ok_or_else(|| "what it gave back is not a lock".to_string())
}

/// Take the lock out of the vault, when the vault keeps it apart from the
/// identity file. Nothing is said when that fails: the lock is no longer
/// used.
pub(crate) fn forget(setting: &Setting, found: &Where) {
    let item = found.item.as_deref().unwrap_or_default();
    match found.kind {
        Kind::Keychain => keychain::delete(&account(item), setting.wait),
        Kind::SecretService => {
            if let Ok(tool) = find(setting, "secret-tool") {
                let args = ["clear", "service", SERVICE, "lock", item];
                let _ = run(&tool, &args, b"", setting);
            }
        }
        // The wrapped lock is in the identity file itself.
        Kind::Dpapi | Kind::SystemdCreds => {}
    }
}

/// The tool `name` in a folder `PATH` names by its full path.
fn find(setting: &Setting, name: &str) -> Said<PathBuf> {
    let missing = || format!("{name} is not installed");
    let path = setting.path.as_deref().ok_or_else(missing)?;
    std::env::split_paths(path)
        .filter(|folder| folder.is_absolute())
        .map(|folder| folder.join(name))
        .find(|tool| runnable(tool))
        .ok_or_else(missing)
}

#[cfg(unix)]
fn runnable(tool: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(tool).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn runnable(tool: &Path) -> bool {
    std::fs::metadata(tool).is_ok_and(|m| m.is_file())
}

/// Read at most `limit` bytes, and the rest to nowhere, so a tool that says
/// too much never blocks.
fn drain(mut from: impl Read, limit: usize) -> Zeroizing<Vec<u8>> {
    let mut kept = Zeroizing::new(Vec::with_capacity(limit.min(4096)));
    let mut buffer = Zeroizing::new([0u8; 4096]);
    while let Ok(n) = from.read(&mut buffer[..]) {
        if n == 0 {
            break;
        }
        let room = limit.saturating_sub(kept.len());
        kept.extend_from_slice(&buffer[..n.min(room)]);
    }
    kept
}

/// Run `tool` with `input` on its standard input, and give back what it
/// wrote to its standard output. It has `setting.wait` to finish. Its
/// environment is cleared: it gets PATH, the few names in `setting.passed`,
/// and `LC_ALL=C`, never this process's keys, passphrases or cloud tokens.
fn run(tool: &Path, args: &[&str], input: &[u8], setting: &Setting) -> Said<Zeroizing<Vec<u8>>> {
    let wait = setting.wait;
    let shown = tool
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut command = Command::new(tool);
    command.env_clear().env("LC_ALL", "C");
    if let Some(path) = &setting.path {
        command.env("PATH", path);
    }
    for (name, value) in &setting.passed {
        command.env(name, value);
    }
    command
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // A tool that was written a moment ago can be "busy" for a moment while
    // another thread of this program starts a process (Linux ETXTBSY), so
    // that one error is tried again a few times.
    let mut tries = 0;
    let mut child = loop {
        match command.spawn() {
            Ok(child) => break child,
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 20 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => return Err(format!("{shown} could not be started ({e})")),
        }
    };
    let feed = {
        let mut stdin = child.stdin.take();
        let input = Zeroizing::new(input.to_vec());
        std::thread::spawn(move || {
            if let Some(stdin) = stdin.as_mut() {
                let _ = stdin.write_all(&input);
            }
        })
    };
    let out = child
        .stdout
        .take()
        .map(|o| std::thread::spawn(move || drain(o, MAX_WRAPPED)));
    let err = child
        .stderr
        .take()
        .map(|e| std::thread::spawn(move || drain(e, 1024)));
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() < wait => std::thread::sleep(Duration::from_millis(10)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "{shown} did not answer within {} seconds",
                    wait.as_secs()
                ));
            }
            Err(e) => return Err(format!("{shown} could not be waited for ({e})")),
        }
    };
    let _ = feed.join();
    let out = out.and_then(|t| t.join().ok()).unwrap_or_default();
    let err = err.and_then(|t| t.join().ok()).unwrap_or_default();
    if status.success() {
        return Ok(out);
    }
    let said = String::from_utf8_lossy(&err);
    let said: String = said
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect();
    Err(if said.is_empty() {
        format!("{shown} said no ({status})")
    } else {
        format!("{shown} said no: {said}")
    })
}

/// Run `job` on its own thread, and give up on it after `wait`. A Keychain
/// call can wait for a dialog ("allow this program?") that nobody answers;
/// this way the caller gets a refusal in words instead of waiting forever.
/// A job given up on finishes, or waits, on its own.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn within<T: Send + 'static>(
    wait: Duration,
    what: &str,
    job: impl FnOnce() -> Said<T> + Send + 'static,
) -> Said<T> {
    let (tell, told) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tell.send(job());
    });
    told.recv_timeout(wait).unwrap_or_else(|_| {
        Err(format!(
            "{what} did not answer within {} seconds; a dialog may be waiting for you to allow \
             this program",
            wait.as_secs()
        ))
    })
}

/// The macOS Keychain, through Apple's Security framework.
///
/// An item is a generic password under the service `vouch-protocol` with a
/// label that names the identity, kept on this Mac only (never synced to
/// iCloud). The login keychain trusts the program that made an item: a
/// different program (another SDK, or Python after an upgrade) gets a
/// dialog asking to allow it once. Each call has `wait` to finish.
#[cfg(target_os = "macos")]
mod keychain {
    use super::{within, Said, SERVICE};
    use security_framework::passwords::{self, PasswordOptions};
    use std::time::Duration;
    use zeroize::Zeroizing;

    const WHO: &str = "the Keychain";

    fn options(account: &str) -> PasswordOptions {
        let mut options = PasswordOptions::new_generic_password(SERVICE, account);
        options.set_access_synchronized(Some(false));
        options
    }

    // The options hold Core Foundation pointers, which may not cross
    // threads, so each is built inside the thread that makes the call.
    pub(super) fn set(account: &str, did: &str, lock: &[u8], wait: Duration) -> Said<()> {
        let (account, label) = (
            account.to_owned(),
            format!("Vouch Protocol identity lock ({did})"),
        );
        let lock = Zeroizing::new(lock.to_vec());
        within(wait, WHO, move || {
            let mut options = options(&account);
            options.set_label(&label);
            passwords::set_generic_password_options(&lock, options)
                .map_err(|e| format!("the Keychain said no ({e})"))
        })
    }

    pub(super) fn get(account: &str, wait: Duration) -> Said<Zeroizing<Vec<u8>>> {
        let account = account.to_owned();
        within(wait, WHO, move || {
            passwords::generic_password(options(&account))
                .map(Zeroizing::new)
                .map_err(|e| format!("the Keychain said no ({e})"))
        })
    }

    pub(super) fn delete(account: &str, wait: Duration) {
        let account = account.to_owned();
        let _ = within(wait, WHO, move || {
            passwords::delete_generic_password_options(options(&account)).map_err(|e| e.to_string())
        });
    }
}

#[cfg(not(target_os = "macos"))]
mod keychain {
    use super::Said;
    use std::time::Duration;
    use zeroize::Zeroizing;

    pub(super) fn set(_: &str, _: &str, _: &[u8], _: Duration) -> Said<()> {
        Err("it is not on this system".into())
    }

    pub(super) fn get(_: &str, _: Duration) -> Said<Zeroizing<Vec<u8>>> {
        Err("it is not on this system".into())
    }

    pub(super) fn delete(_: &str, _: Duration) {}
}

/// Windows DPAPI: `CryptProtectData` wraps the lock for this user, bound to
/// the identity's DID.
#[cfg(windows)]
mod dpapi {
    use super::Said;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    use zeroize::Zeroizing;

    fn blob(bytes: &[u8]) -> CRYPT_INTEGER_BLOB {
        CRYPT_INTEGER_BLOB {
            cbData: bytes.len() as u32,
            pbData: bytes.as_ptr().cast_mut(),
        }
    }

    /// Copy what Windows gave back, wipe it and free it.
    ///
    /// # Safety
    /// `out` is what a successful call filled.
    unsafe fn taken(out: CRYPT_INTEGER_BLOB) -> Zeroizing<Vec<u8>> {
        let bytes = std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize);
        let copy = Zeroizing::new(bytes.to_vec());
        zeroize::Zeroize::zeroize(bytes);
        LocalFree(out.pbData.cast());
        copy
    }

    pub(super) fn protect(data: &[u8], entropy: &[u8]) -> Said<Vec<u8>> {
        let (input, extra) = (blob(data), blob(entropy));
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };
        let what: Vec<u16> = "Vouch Protocol identity lock\0".encode_utf16().collect();
        // SAFETY: the blobs point at slices that live for the call, the
        // description ends in a zero, and `out` is a local.
        let ok = unsafe {
            CryptProtectData(
                &input,
                what.as_ptr(),
                &extra,
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(format!(
                "DPAPI said no ({})",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: the call succeeded and filled `out`.
        Ok(unsafe { taken(out) }.to_vec())
    }

    pub(super) fn unprotect(data: &[u8], entropy: &[u8]) -> Said<Zeroizing<Vec<u8>>> {
        let (input, extra) = (blob(data), blob(entropy));
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };
        // SAFETY: as in `protect`; no description is asked for.
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                null_mut(),
                &extra,
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(format!(
                "DPAPI said no ({}): the lock was made for another Windows user or another \
                 identity",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: the call succeeded and filled `out`.
        Ok(unsafe { taken(out) })
    }
}

#[cfg(not(windows))]
mod dpapi {
    use super::Said;
    use zeroize::Zeroizing;

    pub(super) fn protect(_: &[u8], _: &[u8]) -> Said<Vec<u8>> {
        Err("it is not on this system".into())
    }

    pub(super) fn unprotect(_: &[u8], _: &[u8]) -> Said<Zeroizing<Vec<u8>>> {
        Err("it is not on this system".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setting(choice: &str) -> Setting {
        Setting {
            choice: Some(choice.into()),
            path: None,
            bus: false,
            wait: Duration::from_secs(5),
            passed: Vec::new(),
        }
    }

    #[test]
    fn vouch_vault_names_a_vault_or_none() {
        assert!(matches!(
            put(&setting("none"), "did:key:z").unwrap(),
            Put::NoVault(_)
        ));
        let said = put(&setting("safe"), "did:key:z").err().unwrap();
        assert!(said.contains("VOUCH_VAULT"), "{said}");
        // A vault named that is not here is refused, not passed over.
        let other = if cfg!(target_os = "macos") {
            "dpapi"
        } else {
            "keychain"
        };
        let said = put(&setting(other), "did:key:z").err().unwrap();
        assert!(said.contains("not on this system"), "{said}");
    }

    #[test]
    fn a_lock_is_64_hex_digits() {
        let text = "ab".repeat(32);
        assert_eq!(lock_of(text.as_bytes()).unwrap()[..], [0xab; 32]);
        assert_eq!(
            lock_of(format!(" {text}\n").as_bytes()).unwrap()[..],
            [0xab; 32]
        );
        for bad in [
            "",
            "ab",
            &"ab".repeat(33),
            &"zz".repeat(32),
            &format!("{text}x"),
        ] {
            assert!(lock_of(bad.as_bytes()).is_none(), "{bad}");
        }
    }

    #[test]
    fn the_params_of_a_lock_are_read_strictly() {
        let item = "0123456789abcdef0123456789abcdef";
        let read = |v: Value| read_params(&v).map(|w| w.kind);
        assert_eq!(
            read(json!({"vault": "keychain", "item": item})),
            Some(Kind::Keychain)
        );
        assert_eq!(
            read(json!({"vault": "secret-service", "item": item})),
            Some(Kind::SecretService)
        );
        assert_eq!(
            read(json!({"vault": "dpapi", "wrapped": "AAEC"})),
            Some(Kind::Dpapi)
        );
        assert_eq!(
            read(json!({"vault": "systemd-creds", "item": item, "wrapped": "AAEC"})),
            Some(Kind::SystemdCreds)
        );
        for bad in [
            json!({"vault": "safe", "item": item}),
            json!({"vault": "keychain"}),
            json!({"vault": "keychain", "item": "../../x"}),
            json!({"vault": "keychain", "item": item.to_uppercase()}),
            json!({"vault": "keychain", "item": item, "wrapped": "AAEC"}),
            json!({"vault": "keychain", "item": item, "other": 1}),
            json!({"vault": "dpapi"}),
            json!({"vault": "dpapi", "wrapped": "AAF="}),
            json!({"vault": "dpapi", "wrapped": "AA EC"}),
            json!({"vault": "dpapi", "wrapped": ""}),
            json!({"vault": "dpapi", "wrapped": 7}),
            json!({"vault": "systemd-creds", "item": item}),
        ] {
            assert!(read(bad.clone()).is_none(), "{bad}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_tool_that_hangs_is_stopped() {
        let folder = std::env::temp_dir().join(format!("vouch-vault-hang-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let tool = folder.join("secret-tool");
        std::fs::write(&tool, "#!/bin/sh\nsleep 30\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).unwrap();
        let started = Instant::now();
        let mut quick = setting("auto");
        quick.wait = Duration::from_secs(1);
        let said = run(&tool, &["lookup"], b"", &quick).err().unwrap();
        assert!(said.contains("did not answer"), "{said}");
        assert!(started.elapsed() < Duration::from_secs(10));
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn what_a_tool_says_is_shown_as_plain_text() {
        let folder = std::env::temp_dir().join(format!("vouch-vault-says-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let tool = folder.join("secret-tool");
        std::fs::write(
            &tool,
            "#!/bin/sh\nprintf 'it is \\033[31mlocked\\007\\n' >&2\nexit 1\n",
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).unwrap();
        let said = run(&tool, &["lookup"], b"", &setting("auto"))
            .err()
            .unwrap();
        assert_eq!(said, "secret-tool said no: it is [31mlocked");
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// A tool gets PATH, the names passed on and LC_ALL, and nothing else
    /// of this process's environment: no inline key, passphrase or token.
    #[cfg(unix)]
    #[test]
    fn a_tool_gets_a_clean_environment() {
        let folder = std::env::temp_dir().join(format!("vouch-vault-env-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let tool = folder.join("secret-tool");
        std::fs::write(&tool, "#!/bin/sh\n/usr/bin/env\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut here = setting("auto");
        here.path = Some("/usr/bin:/bin".into());
        here.passed = vec![("HOME".into(), "/home/someone".into())];
        let out = run(&tool, &[], b"", &here).unwrap();
        let out = String::from_utf8_lossy(&out);
        // The shell the stand-in runs in adds PWD (and SHLVL) of its own.
        let mut names: Vec<&str> = out
            .lines()
            .filter_map(|l| l.split('=').next())
            .filter(|n| !["PWD", "SHLVL", "_"].contains(n))
            .collect();
        names.sort();
        assert_eq!(names, ["HOME", "LC_ALL", "PATH"], "{out}");
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn the_tpm_lock_is_bound_to_no_pcr() {
        let args = encrypt_args("--name=vouch-x");
        assert!(args.contains(&"--tpm2-pcrs="), "{args:?}");
        assert!(args.contains(&"--tpm2-public-key-pcrs="), "{args:?}");
    }

    #[test]
    fn a_call_that_waits_for_a_dialog_is_given_up_on() {
        let started = Instant::now();
        let said = within(Duration::from_millis(200), "the Keychain", || {
            std::thread::sleep(Duration::from_secs(5));
            Ok(())
        })
        .err()
        .unwrap();
        assert!(said.contains("did not answer"), "{said}");
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(within(Duration::from_secs(5), "x", || Ok(7)), Ok(7));
    }

    #[test]
    fn a_tool_is_looked_for_in_full_paths_only() {
        let mut here = setting("auto");
        here.path = Some(".:relative/bin".into());
        assert!(find(&here, "secret-tool").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn dpapi_wraps_for_one_identity() {
        let lock = "cd".repeat(32);
        let wrapped = dpapi::protect(lock.as_bytes(), b"did:key:one").unwrap();
        assert_ne!(&wrapped[..], lock.as_bytes());
        let back = dpapi::unprotect(&wrapped, b"did:key:one").unwrap();
        assert_eq!(&back[..], lock.as_bytes());
        // Another identity's DID does not open it, nor does a changed byte.
        assert!(dpapi::unprotect(&wrapped, b"did:key:two").is_err());
        let mut changed = wrapped.clone();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert!(dpapi::unprotect(&changed, b"did:key:one").is_err());
    }
}
