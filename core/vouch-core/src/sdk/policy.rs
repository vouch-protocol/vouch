//! `Policy` and `Rules`: from `vouch-policy.json`, or written in code.

use std::collections::BTreeSet;
use std::fs::{File, Metadata};
use std::io::{ErrorKind, Read};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{absolute, Path, PathBuf};
use std::sync::Mutex;

use serde_json::{json, Value};

use crate::authority_state::parse_json_no_duplicates;
use crate::help::help_for_message;
use crate::policy::{self as core, rules_json};
use crate::rules::RuleDecision;

/// The largest policy file, and the largest revoked list.
const MAX_FILE_BYTES: u64 = 1024 * 1024;
const POLICY_FILE: &str = "vouch-policy.json";
const REVOKED_LIST: &str = "vouch-revoked.json";
const NO_POLICY: &str = "no policy file: pass one in code, set VOUCH_POLICY, or put \
     vouch-policy.json in the working directory. To write one: pip install vouch-protocol, then \
     vouch policy init --root yourcompany.com";

/// A policy that cannot be used. It has one line for each problem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError(Vec<String>);

impl PolicyError {
    pub(super) fn new(line: impl Into<String>) -> Self {
        PolicyError(vec![line.into()])
    }

    /// The problems the core found.
    fn from_lines(lines: &[Value]) -> Self {
        let line = |line: &Value| line.as_str().unwrap_or("it cannot be used").to_string();
        PolicyError(lines.iter().map(line).collect())
    }

    /// Each problem, such as
    /// `vouch-policy.json: /rules/0/did: must be a DID or "*"`.
    pub fn errors(&self) -> &[String] {
        &self.0
    }

    /// What to do about it, in plain words.
    pub fn help(&self) -> &'static str {
        help_for_message(&self.to_string(), None)
    }
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0.join("\n"))
    }
}

impl std::error::Error for PolicyError {}

/// So that a [`Policy`] and [`Rules`] can both be given to a guard.
impl From<std::convert::Infallible> for PolicyError {
    fn from(never: std::convert::Infallible) -> Self {
        match never {}
    }
}

/// Who may call, and what they may do. Nothing is allowed unless a rule
/// allows it.
///
/// ```no_run
/// use vouch_core::sdk::{Guard, Policy};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let gate = Guard::new(Policy::load()?)?; // VOUCH_POLICY, else ./vouch-policy.json
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct Policy {
    /// The policy as text, which the guard hands to the core.
    pub(super) text: String,
    pub(super) read: core::Policy,
    /// The whole path of the file it came from.
    file: Option<PathBuf>,
}

impl Policy {
    /// The policy file that `VOUCH_POLICY` names, else `vouch-policy.json` in
    /// the working directory. The environment variable `VOUCH_REPLAY_STORE`
    /// wins over the store the policy names.
    pub fn load() -> Result<Self, PolicyError> {
        let named = std::env::var_os("VOUCH_POLICY").unwrap_or_default();
        match named.to_string_lossy().trim() {
            "" if Path::new(POLICY_FILE).symlink_metadata().is_err() => {
                Err(PolicyError::new(NO_POLICY))
            }
            "" => Self::load_file(POLICY_FILE),
            file => Self::load_file(file),
        }
    }

    /// The policy in this file. It must be a file that only its owner can
    /// change.
    pub fn load_file(file: impl AsRef<Path>) -> Result<Self, PolicyError> {
        let file = file.as_ref();
        let source = file.display().to_string();
        let ending = file.extension().unwrap_or_default().to_ascii_lowercase();
        if ending == "yaml" || ending == "yml" {
            return Err(PolicyError::new(format!(
                "{source}: the Rust SDK reads a policy as JSON only. Write it as {POLICY_FILE}"
            )));
        }
        let bytes = read_own_file(file, "policy file")?.ok_or_else(|| {
            PolicyError::new(format!(
                "{source}: there is no such file. To make it: pip install vouch-protocol, then \
                 vouch policy init {} --root yourcompany.com",
                shell_word(&source)
            ))
        })?;
        let mut policy = Self::read(&bytes, &source)?;
        // Links and ".." stay in it: only the system knows where they lead.
        policy.file = Some(absolute(file).map_err(|e| {
            PolicyError::new(format!("{source}: its folder is not known ({})", e.kind()))
        })?);
        Ok(policy)
    }

    /// The policy in this text, which is what a policy file holds.
    pub fn from_json(text: &str) -> Result<Self, PolicyError> {
        Self::read(text.as_bytes(), "<memory>")
    }

    /// Where it came from: a file's name, `<memory>` or `<rules>`.
    pub fn source(&self) -> &str {
        &self.read.source
    }

    /// What the rules alone say, without any credential. `chain` is the DIDs of
    /// the caller's grants, root first, and empty for a caller that has none.
    /// `None` means that nobody knows, and then every `except` counts.
    ///
    /// ```no_run
    /// use vouch_core::sdk::Policy;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let policy = Policy::load()?;
    /// let answer = policy.check_rules(
    ///     "did:web:agent.example.com", "read_customer", "crm", "customers/7", Some(&[]),
    /// );
    /// println!("{} {}", answer.allow, answer.reason); // such as: true allowed
    /// # Ok(())
    /// # }
    /// ```
    pub fn check_rules(
        &self,
        did: &str,
        action: &str,
        target: &str,
        resource: &str,
        chain: Option<&[String]>,
    ) -> RuleDecision {
        self.read.rules.check(did, action, target, resource, chain)
    }

    /// Have the core read a policy.
    pub(super) fn read(bytes: &[u8], source: &str) -> Result<Self, PolicyError> {
        let store = std::env::var_os("VOUCH_REPLAY_STORE");
        let store = store.map(|store| store.to_string_lossy().into_owned());
        let read = core::load_bytes(bytes, source, store.as_deref()).map_err(PolicyError)?;
        Ok(Policy {
            text: String::from_utf8_lossy(bytes).into_owned(),
            read,
            file: None,
        })
    }
}

#[cfg(test)]
impl Policy {
    /// A policy that no core has read, for the tests with another core.
    pub(super) fn of(read: core::Policy, file: Option<PathBuf>) -> Self {
        Policy {
            text: "the policy".into(),
            read,
            file,
        }
    }
}

/// Ask the core about a policy. What it finds wrong comes back as an error.
fn ask(request: &Value) -> Result<Value, PolicyError> {
    let answer = rules_json(request).map_err(|e| PolicyError::new(e.to_string()))?;
    no_errors(&answer).map(|()| answer)
}

/// The problems that an answer of the core lists, as an error.
pub(super) fn no_errors(answer: &Value) -> Result<(), PolicyError> {
    match answer.get("errors") {
        None => Ok(()),
        Some(Value::Array(lines)) if lines.is_empty() => Ok(()),
        Some(Value::Array(lines)) => Err(PolicyError::from_lines(lines)),
        Some(_) => Err(PolicyError::new("the policy cannot be used")),
    }
}

/// Shows where it came from. A policy can hold the address of a store.
impl std::fmt::Debug for Policy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Policy")
            .field("source", &self.read.source)
            .finish_non_exhaustive()
    }
}

/// One DID or several.
#[derive(Debug, Clone)]
pub struct DidList(Vec<String>);

impl From<&str> for DidList {
    fn from(did: &str) -> Self {
        DidList(vec![did.into()])
    }
}

impl From<String> for DidList {
    fn from(did: String) -> Self {
        DidList(vec![did])
    }
}

impl<T: Into<String>> From<Vec<T>> for DidList {
    fn from(dids: Vec<T>) -> Self {
        DidList(dids.into_iter().map(Into::into).collect())
    }
}

impl<T: Into<String>, const N: usize> From<[T; N]> for DidList {
    fn from(dids: [T; N]) -> Self {
        DidList(dids.into_iter().map(Into::into).collect())
    }
}

/// Rules written in code. They are checked as the policy file is, and nothing
/// is allowed until [`allow`](Self::allow) says so.
///
/// ```
/// use vouch_core::sdk::{AgentIdentity, Guard, RuleOptions, Rules};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let boss = AgentIdentity::create()?;
/// let rules = Rules::new("crm")
///     .trusted_root(boss.did())
///     .allow("read_customer", "customers/**")?
///     .allow_with(
///         "send_email",
///         "mail/**",
///         RuleOptions { tier: Some("sensitive"), ..Default::default() },
///     )?;
/// let gate = Guard::new(rules)?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct Rules {
    document: Value,
    /// What is wrong so far. `allow` and the policy give it back.
    problem: Option<PolicyError>,
}

/// What a rule can also say.
#[derive(Debug, Clone, Default)]
pub struct RuleOptions<'a> {
    /// Whose calls the rule is for. Without it: everyone who is trusted.
    pub did: Option<&'a str>,
    /// The target, when it is not the one [`Rules::new`] was given.
    pub target: Option<&'a str>,
    /// How much is at stake: `"routine"`, `"sensitive"` or `"critical"`.
    pub tier: Option<&'a str>,
    /// A name for the rule. A decision shows it.
    pub id: Option<&'a str>,
    /// What the rule does not cover, such as `["customers/vip/**"]`.
    pub except: &'a [&'a str],
}

/// No rules yet, and no target: each rule names its own.
impl Default for Rules {
    fn default() -> Self {
        Self::of(json!({"version": 1}))
    }
}

impl Rules {
    /// No rules yet, for the service that callers sign for as `target`.
    pub fn new(target: impl Into<String>) -> Self {
        Self::of(json!({"version": 1, "target": target.into()}))
    }

    /// Start from the text of a policy, for the parts that have no method here.
    pub fn from_json(text: &str) -> Result<Self, PolicyError> {
        Policy::read(text.as_bytes(), "<rules>")?;
        let document = parse_json_no_duplicates(text);
        Ok(Self::of(
            document.map_err(|e| PolicyError::new(e.to_string()))?,
        ))
    }

    fn of(document: Value) -> Self {
        let problem = None;
        Rules { document, problem }
    }

    /// Who you trust to start a chain: one DID, or a list. They may call, and
    /// so may everyone they gave a permission to.
    pub fn trusted_root(self, dids: impl Into<DidList>) -> Self {
        const TWICE: &str =
            "name the trusted root once, as trusted_root or trusted_roots, not both";
        self.trust("roots", dids.into(), TWICE)
    }

    /// Another spelling of [`trusted_root`](Self::trusted_root). Use one of
    /// the two.
    pub fn trusted_roots(self, dids: impl Into<DidList>) -> Self {
        self.trusted_root(dids)
    }

    /// Who may call on their own, without a grant: one DID, or a list.
    pub fn issuers(self, dids: impl Into<DidList>) -> Self {
        self.trust("issuers", dids.into(), "name the issuers once, as one list")
    }

    fn trust(mut self, member: &str, DidList(dids): DidList, twice: &str) -> Self {
        let trust = self
            .document
            .as_object_mut()
            .map(|d| d.entry("trust").or_insert(json!({})));
        match trust.and_then(Value::as_object_mut) {
            Some(trust) if !trust.contains_key(member) => {
                trust.insert(member.into(), dids.into());
            }
            _ => self.problem = Some(PolicyError::new(twice)),
        }
        self
    }

    /// The rules as `vouch-policy.json` holds them.
    pub fn to_json(&self) -> String {
        self.document.to_string()
    }

    /// Allow this action on what the pattern `resource` covers: `"reports/*"`
    /// is one level, `"reports/**"` any depth.
    pub fn allow(self, action: &str, resource: &str) -> Result<Self, PolicyError> {
        self.allow_with(action, resource, RuleOptions::default())
    }

    /// [`Self::allow`], and more about the rule.
    pub fn allow_with(
        mut self,
        action: &str,
        resource: &str,
        options: RuleOptions,
    ) -> Result<Self, PolicyError> {
        if let Some(problem) = self.problem {
            return Err(problem);
        }
        let mut entry = json!({"action": action, "resource": resource});
        for (name, value) in [
            ("target", options.target),
            ("tier", options.tier),
            ("id", options.id),
        ] {
            if let Some(value) = value {
                entry[name] = value.into();
            }
        }
        if !options.except.is_empty() {
            entry["except"] = options.except.into();
        }
        let answer = ask(&json!({
            "fn": "allow",
            "document": self.document,
            "did": options.did.unwrap_or(crate::rules::ANY),
            "entry": entry,
        }))?;
        match answer.get("document") {
            Some(document @ Value::Object(_)) => self.document = document.clone(),
            _ => return Err(PolicyError::new("<rules>: it cannot be read")),
        }
        Ok(self)
    }
}

impl TryFrom<Rules> for Policy {
    type Error = PolicyError;

    /// The policy these rules are, read as the policy file is.
    fn try_from(rules: Rules) -> Result<Self, PolicyError> {
        match rules.problem {
            Some(problem) => Err(problem),
            None => Self::read(rules.document.to_string().as_bytes(), "<rules>"),
        }
    }
}

// -- files ------------------------------------------------------------------------

/// Read a file that only its owner and root can change. `kind` names it in the
/// errors. `None` when there is no such file.
fn read_own_file(file: &Path, kind: &str) -> Result<Option<Vec<u8>>, PolicyError> {
    let shown = file.display();
    let unreadable = |why: &dyn std::fmt::Display| {
        PolicyError::new(format!("{shown}: cannot read the {kind} ({why})"))
    };
    let not_a_file = || unreadable(&"not a regular file");
    let failed = |e: std::io::Error| match e.kind() {
        ErrorKind::NotFound => Ok(None),
        why => Err(unreadable(&why)),
    };
    // Looked at first, because opening a pipe waits for whoever writes to it.
    match std::fs::metadata(file) {
        Ok(info) if !info.is_file() => return Err(not_a_file()),
        Ok(_) => {}
        Err(e) => return failed(e),
    }
    let opened = match File::open(file) {
        Ok(opened) => opened,
        Err(e) => return failed(e),
    };
    // What counts is the file that is open now.
    let info = opened.metadata().map_err(|e| unreadable(&e.kind()))?;
    if !info.is_file() {
        return Err(not_a_file());
    }
    let changed_by = |who: String| {
        PolicyError::new(format!(
            "{shown}: {kind} can be changed by other users ({who})"
        ))
    };
    if owned_by_another(&info) {
        return Err(changed_by("it belongs to another user".into()));
    }
    if others_can_write(&info) {
        let name = shell_word(&shown.to_string());
        return Err(changed_by(format!("to fix it, run: chmod go-w {name}")));
    }
    let mut bytes = Vec::new();
    opened
        .take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| unreadable(&e.kind()))?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(PolicyError::new(format!(
            "{shown}: {kind} is larger than 1 MiB"
        )));
    }
    Ok(Some(bytes))
}

/// A name as a shell reads it.
fn shell_word(name: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c);
    match name.chars().all(plain) {
        true => name.into(),
        false => format!("'{}'", name.replace('\'', r#"'"'"'"#)),
    }
}

/// Whether a file belongs to a user other than this one and root.
#[cfg(unix)]
fn owned_by_another(info: &Metadata) -> bool {
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: it takes nothing, touches no memory and never fails.
    let me = unsafe { geteuid() };
    info.uid() != 0 && info.uid() != me
}

/// Whether a user other than the file's owner and root may write to it.
#[cfg(unix)]
fn others_can_write(info: &Metadata) -> bool {
    let names = |file| std::fs::read_to_string(file).unwrap_or_default();
    let by_group = |uid, gid| !own_group(uid, gid, &names("/etc/passwd"), &names("/etc/group"));
    info.mode() & 0o002 != 0 || info.mode() & 0o020 != 0 && by_group(info.uid(), info.gid())
}

/// The mode of a file does not hold the access rules here.
#[cfg(not(unix))]
fn owned_by_another(_info: &Metadata) -> bool {
    false
}

#[cfg(not(unix))]
fn others_can_write(_info: &Metadata) -> bool {
    false
}

/// Whether a group is this user's own: their main group, with nobody else in
/// it. When the two lists do not say, it is not.
#[cfg(unix)]
fn own_group(uid: u32, gid: u32, passwd: &str, group: &str) -> bool {
    let users: Vec<(&str, u32)> = passwd
        .lines()
        .filter_map(|line| {
            let mut parts = line.split(':');
            let (name, _, id, main) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
            (main.parse() == Ok(gid)).then_some((name, id.parse().ok()?))
        })
        .collect();
    let Some((owner, _)) = users.iter().find(|(_, id)| *id == uid) else {
        return false;
    };
    let mut lists = group
        .lines()
        .map(|line| line.split(':').collect::<Vec<_>>())
        .filter(|parts| parts.len() >= 4 && parts[2].parse() == Ok(gid))
        .peekable();
    users.iter().all(|(_, id)| *id == uid)
        && lists.peek().is_some()
        && lists.all(|parts| {
            let mut members = parts[3].split(',').map(str::trim);
            members.all(|member| member.is_empty() || member == *owner)
        })
}

// -- the revoked list -------------------------------------------------------------

/// The file of agents and grants that a server revoked for itself. `vouch
/// revoke` writes it, next to the policy or where the policy says. It is read
/// again for each call, so a change counts from the next call on.
///
/// No list means nothing is revoked, until there has been one: once the policy
/// names it, or this program has read it, a list that is gone is an error.
pub(super) struct RevokedList {
    policy_file: Option<PathBuf>,
    named: Option<String>,
    folder: PathBuf,
}

/// The lists this program has read, and the policies they were read for.
static SEEN: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());

impl RevokedList {
    /// The list of a policy. `None` for one made in code that names no list: it
    /// has no folder to look in.
    pub(super) fn of(policy: &Policy) -> Result<Option<Self>, PolicyError> {
        let named = policy.read.checks.revoked_list.clone();
        if policy.file.is_none() && named.is_none() {
            return Ok(None);
        }
        let folder = std::env::current_dir().map_err(|e| {
            PolicyError::new(format!("the working directory is not known ({})", e.kind()))
        })?;
        Ok(Some(RevokedList {
            policy_file: policy.file.clone(),
            named,
            folder,
        }))
    }

    /// Where the list is. The policy's folder is the one of the file a link
    /// leads to, so `vouch revoke` and the server always mean one place.
    fn path(&self) -> PathBuf {
        let folder = |file: &PathBuf| {
            let beside = file.parent().unwrap_or(Path::new("/"));
            match file.canonicalize() {
                Ok(real) => real.parent().unwrap_or(Path::new("/")).to_path_buf(),
                Err(_) => beside.canonicalize().unwrap_or(beside.to_path_buf()),
            }
        };
        let folder = self
            .policy_file
            .as_ref()
            .map_or(self.folder.clone(), folder);
        folder.join(self.named.as_deref().unwrap_or(REVOKED_LIST))
    }

    /// The list's text, or `None` when there has never been one.
    pub(super) fn read(&self) -> Result<Option<String>, PolicyError> {
        let path = self.path();
        let bytes = read_own_file(&path, "revoked list")?;
        let mut seen = SEEN
            .lock()
            .map_err(|_| PolicyError::new("it is not known whether there is a revoked list"))?;
        let mut places = [Some(&path), self.policy_file.as_ref()]
            .into_iter()
            .flatten();
        let Some(bytes) = bytes else {
            let expected = self.named.is_some()
                || path.symlink_metadata().is_ok()
                || places.any(|place| seen.contains(place));
            return match expected {
                false => Ok(None),
                true => Err(PolicyError::new(format!(
                    "{}: the revoked list is not there, so every call is refused. Put the file \
                     back. In a container, mount the folder it is in, at the same path. If there \
                     never was one, start it: vouch revoke --new-list",
                    path.display()
                ))),
            };
        };
        seen.extend(places.cloned());
        String::from_utf8(bytes).map(Some).map_err(|_| {
            PolicyError::new(format!(
                "{}: the revoked list is not UTF-8 text",
                path.display()
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    struct Folder(PathBuf);

    impl Folder {
        fn new() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let n = NEXT.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!("vouch-sdk-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&path).unwrap();
            Folder(path.canonicalize().unwrap())
        }

        fn file(&self, name: &str, text: impl AsRef<[u8]>) -> PathBuf {
            let path = self.0.join(name);
            std::fs::write(&path, text).unwrap();
            chmod(&path, 0o600);
            path
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    fn chmod(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[cfg(not(unix))]
    fn chmod(_: &Path, _: u32) {}

    fn read(path: &Path) -> Result<Option<Vec<u8>>, String> {
        read_own_file(path, "policy file").map_err(|e| e.to_string())
    }

    fn policy(file: Option<PathBuf>, revoked_list: Option<&str>) -> Policy {
        let mut read = core::Policy::default();
        read.source = "<test>".into();
        read.checks.revoked_list = revoked_list.map(Into::into);
        Policy::of(read, file)
    }

    fn list(file: PathBuf, named: Option<&str>) -> RevokedList {
        RevokedList::of(&policy(Some(file), named))
            .unwrap()
            .unwrap()
    }

    #[test]
    fn a_plain_file_of_mine_is_read() {
        let folder = Folder::new();
        assert_eq!(read(&folder.file("p", "{}")), Ok(Some(b"{}".to_vec())));
        assert_eq!(read(&folder.0.join("none")), Ok(None));
        assert!(read(&folder.0).unwrap_err().contains("not a regular file"));
    }

    #[test]
    fn a_file_over_one_mib_is_refused() {
        let folder = Folder::new();
        let most = vec![b' '; MAX_FILE_BYTES as usize];
        assert!(read(&folder.file("p", &most)).is_ok());
        let more = vec![b' '; MAX_FILE_BYTES as usize + 1];
        assert!(read(&folder.file("p", &more))
            .unwrap_err()
            .contains("larger than 1 MiB"));
    }

    #[cfg(unix)]
    #[test]
    fn a_file_others_can_change_is_refused() {
        let folder = Folder::new();
        let path = folder.file("p", "{}");
        for mode in [0o602, 0o666, 0o622] {
            chmod(&path, mode);
            let error = read(&path).unwrap_err();
            assert!(
                error.contains(&format!("chmod go-w {}", path.display())),
                "{error}"
            );
        }
        chmod(&path, 0o644);
        assert!(read(&path).is_ok());
        // Through a link, it is the file that counts.
        chmod(&path, 0o602);
        std::os::unix::fs::symlink(&path, folder.0.join("link")).unwrap();
        assert!(read(&folder.0.join("link")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_pipe_is_refused_at_once() {
        let folder = Folder::new();
        let pipe = folder.0.join("p");
        let made = std::process::Command::new("mkfifo").arg(&pipe).status();
        if !made.is_ok_and(|status| status.success()) {
            return;
        }
        assert!(read(&pipe).unwrap_err().contains("not a regular file"));
    }

    #[cfg(unix)]
    #[test]
    fn a_group_is_ones_own_only_when_the_lists_say_so() {
        let passwd = "root:x:0:0::/root:/bin/sh\nann:x:1000:1000::/home/ann:/bin/sh\n";
        let own =
            |group: &str, more: &str| own_group(1000, 1000, &format!("{passwd}{more}"), group);
        assert!(own("ann:x:1000:\n", ""));
        assert!(own("ann:x:1000:ann\n", ""));
        assert!(!own("ann:x:1000:ann,bob\n", ""));
        assert!(!own("ann:x:1000:\nteam:x:1000:bob\n", ""));
        // Bob is in no list, but it is his main group.
        assert!(!own(
            "ann:x:1000:\n",
            "bob:x:1001:1000::/home/bob:/bin/sh\n"
        ));
        assert!(!own("", ""));
        assert!(!own("staff:x:50:\n", ""));
        // Not her main group, and a user nobody knows.
        assert!(!own_group(1000, 50, passwd, "staff:x:50:\n"));
        assert!(!own_group(4_000_000, 1000, passwd, "ann:x:1000:\n"));
        assert!(!own_group(1000, 1000, "", "ann:x:1000:\n"));
    }

    #[test]
    fn a_name_is_shown_as_a_shell_reads_it() {
        assert_eq!(shell_word("a/b-1.json"), "a/b-1.json");
        assert_eq!(shell_word("a b"), "'a b'");
        assert_eq!(shell_word("it's; rm"), r#"'it'"'"'s; rm'"#);
    }

    #[cfg(unix)]
    #[test]
    fn a_file_of_another_user_is_refused() {
        let folder = Folder::new();
        let mine = folder.file("p", "{}").metadata().unwrap();
        assert!(!owned_by_another(&mine));
        // Most systems have such a file here. Root counts as this user.
        let logs = std::fs::read_dir("/var/log")
            .into_iter()
            .flatten()
            .flatten();
        let theirs = logs
            .filter(|entry| entry.metadata().is_ok_and(|info| info.is_file()))
            .find(|entry| ![0, mine.uid()].contains(&entry.metadata().unwrap().uid()));
        if let Some(theirs) = theirs {
            let error = read(&theirs.path()).unwrap_err();
            assert!(error.contains("another user") || error.contains("permission denied"));
        }
    }

    #[test]
    fn a_policy_that_is_not_there_is_an_error() {
        let folder = Folder::new();
        let error = Policy::load_file(folder.0.join("p.json")).unwrap_err();
        assert!(error.to_string().contains("there is no such file"));
        assert!(!error.help().is_empty());
        for name in ["p.yaml", "p.YML"] {
            let error = Policy::load_file(folder.file(name, "version: 1")).unwrap_err();
            assert!(error.to_string().contains("JSON only"));
        }
    }

    #[test]
    fn the_trusted_root_is_named_once() {
        let want = "name the trusted root once, as trusted_root or trusted_roots, not both";
        let one = || Rules::new("crm").trusted_root("did:web:a.example");
        for twice in [
            one().trusted_roots("did:web:b.example"),
            one().trusted_root("did:web:b.example"),
        ] {
            assert_eq!(twice.clone().allow("a", "b").unwrap_err().to_string(), want);
            assert_eq!(Policy::try_from(twice).unwrap_err().to_string(), want);
        }
        let twice = Rules::new("crm")
            .issuers("did:web:a.example")
            .issuers("did:web:b.example");
        assert!(Policy::try_from(twice).is_err());
    }

    #[test]
    fn one_did_or_a_list_makes_the_same_policy() {
        let one = Rules::new("crm").trusted_root("did:web:a.example");
        let list = Rules::new("crm").trusted_roots(["did:web:a.example"]);
        assert_eq!(one.document, list.document);
        assert_eq!(
            list.issuers(vec!["did:web:c.example".to_string()]).document,
            json!({"version": 1, "target": "crm", "trust": {
                "roots": ["did:web:a.example"], "issuers": ["did:web:c.example"],
            }})
        );
    }

    #[test]
    fn a_policy_does_not_print_what_it_holds() {
        let shown = format!("{:?}", policy(None, None));
        assert_eq!(shown, r#"Policy { source: "<test>", .. }"#);
    }

    #[test]
    fn a_revoked_list_is_read_again_each_time() {
        let folder = Folder::new();
        let list = list(folder.0.join("p.json"), None);
        assert_eq!(list.read(), Ok(None));
        let path = folder.file(REVOKED_LIST, "one");
        assert_eq!(list.read(), Ok(Some("one".into())));
        folder.file(REVOKED_LIST, "two");
        assert_eq!(list.read(), Ok(Some("two".into())));
        // Once there has been one, it must stay.
        std::fs::remove_file(&path).unwrap();
        assert!(list
            .read()
            .unwrap_err()
            .to_string()
            .contains("is not there"));
        folder.file(REVOKED_LIST, [0xff, 0xfe]);
        assert!(list.read().is_err());
        #[cfg(unix)]
        {
            chmod(&path, 0o666);
            assert!(list
                .read()
                .unwrap_err()
                .to_string()
                .contains("changed by other users"));
        }
    }

    #[test]
    fn a_list_the_policy_names_must_be_there() {
        let folder = Folder::new();
        let list = list(folder.0.join("p.json"), Some("mine.json"));
        assert!(list.read().is_err());
        folder.file("mine.json", "one");
        assert_eq!(list.read(), Ok(Some("one".into())));
        assert!(RevokedList::of(&policy(None, None)).unwrap().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn the_list_is_next_to_the_file_a_link_leads_to() {
        let (real, linked) = (Folder::new(), Folder::new());
        let file = real.file("p.json", "{}");
        let link = linked.0.join("p.json");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let list = list(link, None);
        real.file(REVOKED_LIST, "real");
        linked.file(REVOKED_LIST, "beside the link");
        assert_eq!(list.read(), Ok(Some("real".into())));
    }

    #[cfg(unix)]
    #[test]
    fn a_path_with_a_link_and_two_dots_leads_to_the_real_folder() {
        use std::os::unix::fs::symlink;
        let folder = Folder::new();
        for name in ["releases/v1", "releases/shared", "shared"] {
            std::fs::create_dir_all(folder.0.join(name)).unwrap();
        }
        symlink(folder.0.join("releases/v1"), folder.0.join("current")).unwrap();
        folder.file("releases/shared/p.json", "{}");
        folder.file("releases/shared/vouch-revoked.json", "beside the policy");
        folder.file("shared/vouch-revoked.json", "another one");

        // The folder above the one that "current" leads to is "releases".
        let given = folder.0.join("current/../shared/p.json");
        let list = list(absolute(&given).unwrap(), None);
        assert_eq!(list.read(), Ok(Some("beside the policy".into())));
        // Also when the policy file is gone.
        std::fs::remove_file(&given).unwrap();
        assert_eq!(list.read(), Ok(Some("beside the policy".into())));
    }
}
