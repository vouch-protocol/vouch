//! Stopping an agent, or one grant, at this server from code, and letting it
//! in again (new in 5.0.0). The terminal does the same: `vouch revoke`.
//!
//! The change goes to the server's revoked list, the file next to its policy
//! or the one `checks.revokedList` names, through the core's writer
//! ([`crate::revoked_file`]): the same locks as `vouch revoke`, the new list
//! in place in one step, and a list another user may change refused. Every
//! guard reads the list again for each call, so a change counts from the
//! next call on, in every process.
//!
//! ```no_run
//! use vouch_core::sdk::{Guard, Policy};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let gate = Guard::new(Policy::load_file("vouch-policy.json")?)?;
//! let done = gate.revoke("did:key:z6Mk...")?; // stop this agent
//! println!("{}", done.message);
//! gate.unrevoke("did:key:z6Mk...")?; // let it in again
//! gate.revoke(std::path::Path::new("grant.json"))?; // stop the grant in a file
//! # Ok(())
//! # }
//! ```
//!
//! Status-list slots, which the computer that gave a grant publishes, stay
//! with the terminal command `vouch revoke` on that computer. These calls
//! change this server's list only.

use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use super::guard::Guard;
use super::policy::PolicyError;

/// What a call to revoke, or to let in again, came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokeResult {
    /// The agent's DID, or the grant (`the grant from A to B`).
    pub stopped: String,
    /// The revoked list. None when nothing had to be done: a grant that
    /// ended already.
    pub path: Option<String>,
    /// Whether the list now differs.
    pub changed: bool,
    /// The call that undoes this one. None when nothing was done.
    pub undo: Option<String>,
    /// What the terminal says.
    pub message: String,
    /// The list's entry for it.
    pub entry: Map<String, Value>,
}

/// What to revoke: an agent's DID (text), a grant (its JSON value), or the
/// file a grant is in (a [`Path`]). Text is never read as a file, so a file
/// named like an agent's DID cannot stand in for the agent.
#[derive(Debug, Clone, PartialEq)]
pub struct Revokable(Asked);

#[derive(Debug, Clone, PartialEq)]
enum Asked {
    Value(Value),
    File(PathBuf),
}

impl From<&str> for Revokable {
    fn from(text: &str) -> Self {
        Revokable(Asked::Value(Value::String(text.into())))
    }
}

impl From<String> for Revokable {
    fn from(text: String) -> Self {
        Revokable(Asked::Value(Value::String(text)))
    }
}

impl From<&String> for Revokable {
    fn from(text: &String) -> Self {
        Revokable(Asked::Value(Value::String(text.clone())))
    }
}

impl From<Value> for Revokable {
    fn from(value: Value) -> Self {
        Revokable(Asked::Value(value))
    }
}

impl From<&Value> for Revokable {
    fn from(value: &Value) -> Self {
        Revokable(Asked::Value(value.clone()))
    }
}

impl From<&Path> for Revokable {
    fn from(file: &Path) -> Self {
        Revokable(Asked::File(file.to_path_buf()))
    }
}

impl From<PathBuf> for Revokable {
    fn from(file: PathBuf) -> Self {
        Revokable(Asked::File(file))
    }
}

impl From<&PathBuf> for Revokable {
    fn from(file: &PathBuf) -> Self {
        Revokable(Asked::File(file.clone()))
    }
}

impl Revokable {
    /// Its members of the core's request: `what`, or `grantFile`.
    fn request(self, request: &mut Value) {
        match self.0 {
            Asked::Value(value) => request["what"] = value,
            Asked::File(file) => request["grantFile"] = json!(file.display().to_string()),
        }
    }
}

impl Guard {
    /// Stop an agent, or one grant, at this server, from its next call on.
    ///
    /// `what` is the agent's DID (it stops the agent and everything under
    /// it), or a grant: its JSON value, or its file as a [`Path`] (it stops
    /// that grant and every grant made from it). Text is always a DID.
    ///
    /// Errors when the policy was given in code and names no list, when
    /// `what` names no agent or grant, or when the list cannot be read or
    /// changed. The list is then as it was.
    ///
    /// ```
    /// use vouch_core::sdk::{Guard, Policy};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let folder = std::env::temp_dir().join(format!("vouch-doc-revoke-{}", std::process::id()));
    /// # std::fs::create_dir_all(&folder)?;
    /// # let file = folder.join("vouch-policy.json");
    /// # std::fs::write(&file, r#"{"version":1,"target":"crm",
    /// #     "trust":{"roots":["did:web:boss.example"]},
    /// #     "rules":[{"did":"*","allow":[{"action":"read","resource":"**"}]}]}"#)?;
    /// let gate = Guard::new(Policy::load_file(&file)?)?;
    /// let done = gate.revoke("did:web:rogue.example")?;
    /// println!("{}", done.message);
    /// assert_eq!(gate.revoked()?.len(), 1);
    /// gate.unrevoke("did:web:rogue.example")?;
    /// assert!(gate.revoked()?.is_empty());
    /// # Ok(())
    /// # }
    /// ```
    pub fn revoke(&self, what: impl Into<Revokable>) -> Result<RevokeResult, PolicyError> {
        self.revoked_list_call("revoke", what.into())
    }

    /// Let an agent or a grant in again, from its next call on: what
    /// [`Self::revoke`] was given, or the grant's digest that
    /// [`Self::revoked`] shows. Something that is not on the list is no
    /// error: `changed` is false.
    pub fn unrevoke(&self, what: impl Into<Revokable>) -> Result<RevokeResult, PolicyError> {
        self.revoked_list_call("unrevoke", what.into())
    }

    /// What this server has revoked: one entry for each agent (`did`) or
    /// grant (`grant`), as `vouch revoke` lists it.
    pub fn revoked(&self) -> Result<Vec<Map<String, Value>>, PolicyError> {
        let (policy, list) = self.revoked_place();
        entries(file_rule(
            json!({"fn": "revoked", "policy": policy, "list": list}),
        )?)
    }

    fn revoked_list_call(&self, name: &str, what: Revokable) -> Result<RevokeResult, PolicyError> {
        let (policy, list) = self.revoked_place();
        let mut request = json!({
            "fn": name, "policy": policy, "list": list,
            "undoCall": "guard.unrevoke({})", "redoCall": "guard.revoke({})",
        });
        what.request(&mut request);
        revocation(file_rule(request)?)
    }

    /// The policy's file, or the whole path of the list a policy written in
    /// code names: the one this guard reads.
    fn revoked_place(&self) -> (Option<String>, Option<String>) {
        let file = self.policy_used().file().map(|f| f.display().to_string());
        let list = match file {
            Some(_) => None,
            None => self
                .revoked_list_path()
                .map(|path| path.display().to_string()),
        };
        (file, list)
    }
}

/// [`Guard::revoke`] for a script with no guard: the server of the policy in
/// `policy_file`.
pub fn revoke(
    what: impl Into<Revokable>,
    policy_file: impl AsRef<Path>,
) -> Result<RevokeResult, PolicyError> {
    script_call("revoke", what.into(), policy_file.as_ref())
}

/// [`Guard::unrevoke`] for a script with no guard.
pub fn unrevoke(
    what: impl Into<Revokable>,
    policy_file: impl AsRef<Path>,
) -> Result<RevokeResult, PolicyError> {
    script_call("unrevoke", what.into(), policy_file.as_ref())
}

/// [`Guard::revoked`] for a script with no guard.
pub fn revoked(policy_file: impl AsRef<Path>) -> Result<Vec<Map<String, Value>>, PolicyError> {
    let policy = policy_file.as_ref().display().to_string();
    entries(file_rule(json!({"fn": "revoked", "policy": policy}))?)
}

fn script_call(
    name: &str,
    what: Revokable,
    policy_file: &Path,
) -> Result<RevokeResult, PolicyError> {
    let policy = policy_file.display().to_string();
    let more = format!(", {}", Value::String(policy.clone()));
    let mut request = json!({
        "fn": name, "policy": policy,
        "undoCall": format!("unrevoke({{}}{more})"), "redoCall": format!("revoke({{}}{more})"),
    });
    what.request(&mut request);
    revocation(file_rule(request)?)
}

fn file_rule(request: Value) -> Result<Value, PolicyError> {
    let answer =
        crate::revoked_file::rules_json(&request).map_err(|e| PolicyError::new(e.to_string()))?;
    match answer.get("error").and_then(Value::as_str) {
        Some(problem) => Err(PolicyError::new(problem)),
        None => Ok(answer),
    }
}

fn revocation(answer: Value) -> Result<RevokeResult, PolicyError> {
    let text = |name: &str| answer.get(name).and_then(Value::as_str).map(str::to_string);
    Ok(RevokeResult {
        stopped: text("stopped").unwrap_or_default(),
        path: text("path"),
        changed: answer["changed"].as_bool().unwrap_or(false),
        undo: text("undo"),
        message: text("message").unwrap_or_default(),
        entry: answer["entry"].as_object().cloned().unwrap_or_default(),
    })
}

fn entries(answer: Value) -> Result<Vec<Map<String, Value>>, PolicyError> {
    let listed = answer["entries"].as_array().cloned().unwrap_or_default();
    Ok(listed
        .into_iter()
        .filter_map(|e| e.as_object().cloned())
        .collect())
}
