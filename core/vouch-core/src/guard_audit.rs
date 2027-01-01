//! Audit by default (new in 5.0.0): a guard writes one entry for each
//! decision, allowed or refused, before its answer goes back.
//!
//! The trail is `vouch-audit.jsonl` next to the policy file, the same place
//! as the revoked list `vouch-revoked.json`. With no policy file it is in the
//! current folder. The policy's `"audit"` member changes it:
//!
//! - `"audit": false` turns recording off.
//! - `"audit": {"file": "logs/audit.jsonl"}` uses that file (next to the
//!   policy when it is not a whole path).
//! - `"audit": {"required": true}` refuses a call whose entry could not be
//!   written (`audit not written`).
//!
//! Every SDK has the same setting in code, and it wins over the policy's.
//!
//! An entry holds the time, the agent's DID, the tool or route, what it acts
//! on, the decision, the reason for a refusal, the credential's id and the
//! policy's id. It never holds the call's arguments, a request body or a
//! secret: a tool call's arguments are left out unless the tool's own
//! resource template made the resource from them.
//!
//! The rules, one JSON request with the rule's name in `fn`:
//!
//! - `place`: where the trail is, and what the guard says at start. No file
//!   is touched. The browser build uses it with its own writer.
//! - `entry`: the entry for one decision, the same bytes in every language.
//! - `start` (native builds): `place`, then the check that the trail can be
//!   written, once for each file in this process.
//! - `record` (native builds): build the entry and write it, through the
//!   trail writer of [`crate::trail_file`]: the same `<trail>.lock` and file
//!   lock as every other writer, so processes in any language share one file.

use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::error::Result;
use crate::rule_request::{object, refuse, refused, rule_from, Rule};

/// The trail's name when nothing names another.
pub const AUDIT_FILE: &str = "vouch-audit.jsonl";

/// The refusal when the policy requires an entry and it could not be written.
pub const REASON_AUDIT_NOT_WRITTEN: &str = "audit not written";

/// The longest text an entry keeps from a call, in characters.
const MAX_TEXT: usize = 256;

/// The longest file name the setting takes, in characters.
const MAX_FILE: usize = 4096;

/// Every rule here, by its name in `fn`.
const RULES: &[(&str, Rule)] = &[
    ("place", place_json),
    ("entry", entry_json),
    ("start", start_json),
    ("record", record_json),
    ("ready", ready_json),
];

/// [`rules_json`] for a request given as JSON text, as the bindings send it.
pub fn rules_json_text(request: String) -> Result<Value> {
    rules_json(&crate::rule_request::read_json_text(&request)?)
}

/// `{"fn": "place" | "entry" | "start" | "record" | "ready", ...}`.
pub fn rules_json(request: &Value) -> Result<Value> {
    rule_from(RULES, request)?(request)
}

// ---------------------------------------------------------------------------
// Where the trail is
// ---------------------------------------------------------------------------

/// What recording a guard does, from its setting in code or its policy.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Setting {
    on: bool,
    file: Option<String>,
    required: bool,
}

/// The setting given in code: null (the policy's), false, true, a file's
/// path, or `{"file"?, "required"?}`.
fn given_setting(given: Option<&Value>) -> Result<Option<Setting>> {
    let off = Setting {
        on: false,
        file: None,
        required: false,
    };
    let on = |file: Option<String>, required: bool| Setting {
        on: true,
        file,
        required,
    };
    Ok(match given {
        None | Some(Value::Null) => None,
        Some(Value::Bool(false)) => Some(off),
        Some(Value::Bool(true)) => Some(on(None, false)),
        Some(Value::String(file)) => Some(on(Some(file_name(file)?), false)),
        Some(Value::Object(members)) => {
            if let Some(name) = members.keys().find(|k| *k != "file" && *k != "required") {
                return refuse(format!(
                    "audit takes \"file\" and \"required\", not \"{}\"",
                    cut(name)
                ));
            }
            let file = match members.get("file") {
                None | Some(Value::Null) => None,
                Some(Value::String(file)) => Some(file_name(file)?),
                Some(_) => return refuse("audit.file must be a file's path"),
            };
            let required = match members.get("required") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(required)) => *required,
                Some(_) => return refuse("audit.required must be true or false"),
            };
            Some(on(file, required))
        }
        Some(_) => {
            return refuse("audit must be false, a file's path, or {\"file\", \"required\"}")
        }
    })
}

fn file_name(file: &str) -> Result<String> {
    if file.is_empty()
        || file.chars().count() > MAX_FILE
        || file.chars().any(|c| c < ' ' || c == '\u{7f}')
    {
        return refuse(format!(
            "the audit file must be a path of 1 to {MAX_FILE} characters, with no control characters"
        ));
    }
    Ok(file.to_string())
}

/// The folder of a policy file. It is the folder of the file a link leads
/// to, as for the revoked list, so the guard and `vouch history` mean one
/// place.
fn policy_folder(file: &Path) -> PathBuf {
    let beside = file.parent().unwrap_or(Path::new("/"));
    match file.canonicalize() {
        Ok(real) => real.parent().unwrap_or(Path::new("/")).to_path_buf(),
        Err(_) => beside.canonicalize().unwrap_or(beside.to_path_buf()),
    }
}

/// The policy's id: the SHA-256 of the policy with every default filled in,
/// in canonical JSON. Two programs that read the same rules give one id.
fn policy_id(policy: &crate::policy::Policy) -> String {
    let bytes = crate::jcs::canonicalize(&policy.to_json());
    format!("sha256:{}", crate::audit_trail::hex(&Sha256::digest(bytes)))
}

/// The words a guard says at start when it records.
pub fn records_in(path: &str) -> String {
    format!(
        "Vouch Protocol records every decision in {path}. To change it, set \"audit\" in the \
         policy file. To read it: vouch history <DID>."
    )
}

/// The words a guard says when it cannot record. `reason` is why.
pub fn cannot_record(path: &str, reason: &str) -> String {
    // The words alone: the error's kind means nothing to the person reading.
    let reason = reason.strip_prefix("json error: ").unwrap_or(reason);
    format!(
        "Vouch Protocol cannot record decisions in {path} ({reason}). Name a folder it can \
         write with \"audit\": {{\"file\": \"...\"}} in the policy file, or turn recording off \
         with \"audit\": false."
    )
}

/// The answer of `place`.
struct Place {
    policy_id: String,
    path: Option<String>,
    required: bool,
    named: bool,
}

impl Place {
    fn to_json(&self) -> Value {
        json!({
            // Null when the setting in code turned recording off: the
            // policy is then not read.
            "policyId": (!self.policy_id.is_empty()).then_some(&self.policy_id),
            "path": self.path,
            "required": self.required,
            "named": self.named,
            "info": self.path.as_deref().map(records_in),
            "cannotWrite": self.path.as_deref().map(|path| cannot_record(path, "{reason}")),
        })
    }
}

fn place(members: &Map<String, Value>) -> Result<Place> {
    let given = given_setting(members.get("given"))?;
    if given.as_ref().is_some_and(|setting| !setting.on) {
        // Off in code: the policy is not read at all.
        return Ok(Place {
            policy_id: String::new(),
            path: None,
            required: false,
            named: false,
        });
    }
    let text = match members.get("policy") {
        Some(Value::String(text)) => text,
        _ => return refuse("policy must be the policy's JSON text"),
    };
    let policy =
        crate::policy::load_bytes(text.as_bytes(), "<policy>", None).map_err(|problems| {
            refused(format!(
                "the policy cannot be read: {}",
                problems.join("; ")
            ))
        })?;
    let setting = match given {
        Some(setting) => setting,
        None => Setting {
            on: policy.audit.on,
            file: policy.audit.file.clone(),
            required: policy.audit.required,
        },
    };
    let policy_id = policy_id(&policy);
    if !setting.on {
        return Ok(Place {
            policy_id,
            path: None,
            required: false,
            named: false,
        });
    }
    let text_member = |name: &str| match members.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if !text.is_empty() => Ok(Some(text.as_str())),
        Some(_) => Err(refused(format!("{name} must be a path, or null"))),
    };
    let folder = match (text_member("policyFile")?, text_member("folder")?) {
        (Some(file), _) => policy_folder(Path::new(file)),
        (None, Some(folder)) => PathBuf::from(folder),
        (None, None) => {
            return refuse("folder (the current folder) is required with no policy file")
        }
    };
    let path = folder.join(setting.file.as_deref().unwrap_or(AUDIT_FILE));
    Ok(Place {
        policy_id,
        path: Some(path.display().to_string()),
        required: setting.required,
        named: setting.file.is_some(),
    })
}

/// `{"policy": its JSON text, "policyFile": path | null, "folder": the
/// current folder, "given": the setting in code | null}` to `{"policyId",
/// "path" | null, "required", "named", "info", "cannotWrite"}`.
/// `cannotWrite` holds `{reason}` for the caller to fill in.
fn place_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "policy", "policyFile", "folder", "given"])?;
    Ok(place(members)?.to_json())
}

// ---------------------------------------------------------------------------
// One entry
// ---------------------------------------------------------------------------

/// Text from a call, kept short and on one line.
fn clean(text: &str) -> String {
    let mut out: String = text
        .chars()
        .take(MAX_TEXT)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if text.chars().nth(MAX_TEXT).is_some() {
        out.push_str("...");
    }
    out
}

fn some_text(value: Option<&Value>) -> Option<&str> {
    value
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
}

/// The entry for one decision: `{"action", "actor"?, "resource"?, "decision",
/// "timestamp", "metadata"}`.
fn entry(members: &Map<String, Value>) -> Result<Value> {
    let now = some_text(members.get("now")).ok_or_else(|| refused("now is required"))?;
    crate::rule_request::protocol_time_ns(now, "now")?;
    let policy_id =
        some_text(members.get("policyId")).ok_or_else(|| refused("policyId is required"))?;
    let call = members
        .get("call")
        .and_then(Value::as_object)
        .ok_or_else(|| refused("call must be an object"))?;
    let decision = members
        .get("decision")
        .and_then(Value::as_object)
        .ok_or_else(|| refused("decision must be an object"))?;
    let allowed = match decision.get("allowed") {
        Some(Value::Bool(allowed)) => *allowed,
        _ => return refuse("decision.allowed must be true or false"),
    };
    if crate::decision::has_old_issuer(decision.get("passport")) {
        return refuse(crate::decision::RENAMED_ISSUER);
    }
    let passport = decision.get("passport").and_then(Value::as_object);

    let mut entry = Map::new();
    let action = some_text(call.get("action")).map_or_else(|| "-".to_string(), clean);
    entry.insert("action".into(), json!(action));
    // The agent: the signer of a credential that verified, or the DID a
    // refused one claims.
    let actor = some_text(passport.and_then(|p| p.get("issuer")))
        .or_else(|| some_text(decision.get("issuer")).filter(|did| did.starts_with("did:")));
    if let Some(actor) = actor {
        entry.insert("actor".into(), json!(clean(actor)));
    }
    // A tool call says what its log may show (`logResource`): the resource
    // its template made, never its arguments. Any other call shows its
    // resource.
    let resource = match call.get("logResource") {
        Some(shown) => some_text(Some(shown)),
        None => some_text(call.get("resource")),
    };
    if let Some(resource) = resource {
        entry.insert("resource".into(), json!(clean(resource)));
    }
    entry.insert(
        "decision".into(),
        json!(if allowed { "allowed" } else { "denied" }),
    );
    entry.insert("timestamp".into(), json!(now));

    let mut metadata = Map::new();
    metadata.insert("policyId".into(), json!(policy_id));
    metadata.insert("verified".into(), json!(passport.is_some()));
    if !allowed {
        if let Some(reason) = some_text(decision.get("reason")) {
            metadata.insert("reason".into(), json!(clean(reason)));
        }
        if let Some(code) = some_text(decision.get("code")) {
            metadata.insert("code".into(), json!(clean(code)));
        }
    }
    if let Some(id) = some_text(passport.and_then(|p| p.get("credentialId"))) {
        metadata.insert("credentialId".into(), json!(clean(id)));
    }
    if let Some(by) = some_text(passport.and_then(|p| p.get("keyNamedBy"))) {
        // Who said which post-quantum key is the agent's, when the server
        // has it from a grant alone.
        metadata.insert("keyNamedBy".into(), json!(clean(by)));
    }
    if let Some(rule) = some_text(decision.get("ruleId")) {
        metadata.insert("ruleId".into(), json!(clean(rule)));
    }
    entry.insert("metadata".into(), Value::Object(metadata));
    Ok(Value::Object(entry))
}

/// `{"now", "policyId", "call", "decision"}` to `{"entry"}`. `call` is the
/// call as the guard decided it (`action`, `resource`, and `logResource` for
/// a tool call). `decision` is the guard's decision (`allowed`, `reason`,
/// `code`, `issuer`, `ruleId`, `passport`). Other members of either are not
/// read.
fn entry_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "now", "policyId", "call", "decision"])?;
    Ok(json!({ "entry": entry(members)? }))
}

// ---------------------------------------------------------------------------
// Writing it (native builds)
// ---------------------------------------------------------------------------

#[cfg(feature = "trail-file")]
mod writing {
    use std::collections::{HashMap, HashSet};
    use std::io::ErrorKind;
    use std::sync::{Arc, Mutex, MutexGuard};

    use super::*;

    /// What this process knows about each trail it writes: the writer's
    /// text from [`crate::trail_file`], whether the last write failed, and
    /// whether a guard requires its entries (then each one is synced to disk
    /// before the answer goes back).
    #[derive(Default)]
    struct Known {
        file: Option<String>,
        failing: bool,
        required: bool,
    }

    /// One lock for each trail, so guards that write different trails never
    /// wait for each other. The map's own lock is held only to find a trail.
    type Trail = Arc<Mutex<Known>>;

    static TRAILS: Mutex<Option<HashMap<String, Trail>>> = Mutex::new(None);
    /// The trails this process has said it records in.
    static SAID: Mutex<Option<HashSet<String>>> = Mutex::new(None);

    /// The lock of the trail at `path`.
    fn trail(path: &str) -> Trail {
        let mut trails = TRAILS.lock().unwrap_or_else(|e| e.into_inner());
        trails
            .get_or_insert_with(HashMap::new)
            .entry(path.to_string())
            .or_default()
            .clone()
    }

    fn held(trail: &Trail) -> MutexGuard<'_, Known> {
        trail.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// True the first time this process says something about `path`.
    fn first_time(path: &str, what: &str) -> bool {
        let mut said = SAID.lock().unwrap_or_else(|e| e.into_inner());
        said.get_or_insert_with(HashSet::new)
            .insert(format!("{what}\n{path}"))
    }

    /// Why a file cannot be written, in a few words.
    fn why(error: &std::io::Error) -> String {
        match error.kind() {
            ErrorKind::PermissionDenied => "permission denied".into(),
            ErrorKind::NotFound => "the folder is not there".into(),
            ErrorKind::ReadOnlyFilesystem => "the disk is read-only".into(),
            ErrorKind::StorageFull => "the disk is full".into(),
            _ => error.to_string(),
        }
    }

    /// Make the folder (owner only) and an empty trail, when they are not
    /// there. A link or anything else already at the path is left alone:
    /// the writer refuses it when it opens.
    fn make(path: &Path) -> std::result::Result<(), String> {
        if let Some(folder) = path.parent().filter(|f| !f.as_os_str().is_empty()) {
            if !folder.is_dir() {
                let mut builder = std::fs::DirBuilder::new();
                builder.recursive(true);
                #[cfg(unix)]
                std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
                builder.create(folder).map_err(|e| why(&e))?;
            }
        }
        // Checked before the file is made, so a refused folder gets nothing.
        folder_kept_to_its_owner(path)?;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(path) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(why(&e)),
        }
    }

    /// A folder others may write to lets them swap the trail for a file of
    /// their own between two writes. Such a folder is refused, unless only a
    /// file's owner may remove or rename it there (the sticky bit, as on
    /// /tmp).
    fn folder_kept_to_its_owner(path: &Path) -> std::result::Result<(), String> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let folder = match path.parent() {
                Some(f) if !f.as_os_str().is_empty() => f,
                _ => Path::new("."),
            };
            let mode = std::fs::metadata(folder)
                .map_err(|e| why(&e))?
                .permissions()
                .mode();
            if mode & 0o002 != 0 && mode & 0o1000 == 0 {
                return Err("other users can write to its folder".into());
            }
        }
        #[cfg(not(unix))]
        let _ = path;
        Ok(())
    }

    /// Open the trail for this process: make it when it is not there, check
    /// every line, and check that this user can write it.
    fn open(path: &str) -> std::result::Result<String, String> {
        make(Path::new(path))?;
        let opened = crate::trail_file::rules_json(&json!({"fn": "open", "path": path}))
            .map_err(|e| e.to_string())?;
        // Opening reads. Writing is checked on its own: a read-only disk or a
        // file this user may only read opens fine.
        let mut options = std::fs::OpenOptions::new();
        options.append(true);
        crate::trail_file::no_follow(&mut options);
        options.open(path).map_err(|e| why(&e))?;
        opened["file"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| "the trail writer gave nothing back".into())
    }

    /// `place`, then the check that the trail can be written: `{"policyId",
    /// "path", "required", "named", "ok", "say": {"level", "text"} | null,
    /// "error": text | null}`. With an `error` the guard does not start: the
    /// file was named on purpose. `say` comes once for each file in this
    /// process.
    pub(super) fn start_json(request: &Value) -> Result<Value> {
        let members = object(request, &["fn", "policy", "policyFile", "folder", "given"])?;
        let place = place(members)?;
        let mut answer = place.to_json();
        let answer_map = answer.as_object_mut().expect("an object");
        answer_map.remove("info");
        answer_map.remove("cannotWrite");
        let Some(path) = place.path.clone() else {
            answer_map.insert("ok".into(), json!(false));
            answer_map.insert("say".into(), Value::Null);
            answer_map.insert("error".into(), Value::Null);
            return Ok(answer);
        };
        let trail = trail(&path);
        let mut known = held(&trail);
        if place.required {
            known.required = true;
        }
        let opened = match known.file.clone() {
            Some(file) => Ok(file),
            None => open(&path),
        };
        let (ok, say, error) = match opened {
            Ok(file) => {
                known.file = Some(file);
                known.failing = false;
                let say = first_time(&path, "info")
                    .then(|| json!({"level": "info", "text": records_in(&path)}));
                (true, say, None)
            }
            Err(reason) => {
                let text = cannot_record(&path, &reason);
                match place.named {
                    true => (false, None, Some(text)),
                    false => {
                        known.failing = true;
                        let say = first_time(&path, "warning")
                            .then(|| json!({"level": "warning", "text": text}));
                        (false, say, None)
                    }
                }
            }
        };
        answer_map.insert("ok".into(), json!(ok));
        answer_map.insert("say".into(), say.unwrap_or(Value::Null));
        answer_map.insert("error".into(), error.map_or(Value::Null, Value::from));
        Ok(answer)
    }

    /// `{"path", "now", "policyId", "call", "decision"}` to `{"written",
    /// "say": {"level", "text"} | null}`. The entry is written before this
    /// answers. When it cannot be, `say` comes once, until a write works
    /// again.
    pub(super) fn record_json(request: &Value) -> Result<Value> {
        let members = object(
            request,
            &["fn", "path", "now", "policyId", "call", "decision"],
        )?;
        let path = some_text(members.get("path"))
            .ok_or_else(|| refused("path is required"))?
            .to_string();
        let entry = entry(members)?;
        let trail = trail(&path);
        let mut state = held(&trail);
        let sync = state.required;
        let written = (|| {
            let file = match state.file.take() {
                Some(file) => file,
                None => open(&path)?,
            };
            let appended = crate::trail_file::rules_json(
                &json!({"fn": "append", "file": file, "entry": entry, "sync": sync}),
            )
            .map_err(|e| e.to_string())?;
            match appended["file"].as_str() {
                Some(file) => {
                    state.file = Some(file.to_string());
                    Ok(())
                }
                None => Err("the trail writer gave nothing back".to_string()),
            }
        })();
        let answer = match written {
            Ok(()) => {
                state.failing = false;
                json!({"written": true, "say": null})
            }
            Err(reason) => {
                // The next write opens the file again and reads it.
                state.file = None;
                let say = match state.failing {
                    true => Value::Null,
                    false => json!({"level": "warning", "text": cannot_record(&path, &reason)}),
                };
                state.failing = true;
                json!({"written": false, "say": say})
            }
        };
        Ok(answer)
    }

    /// `{"path"}` to `{"ready"}`: whether an entry could be written to the
    /// trail now: the file opens for appending (it is made, empty, when it is
    /// not there yet). A guard asks this before it takes a slot of a job card
    /// or uses an owner's yes, when the policy requires an entry: a call that
    /// would be refused for want of one then takes nothing.
    pub(super) fn ready_json(request: &Value) -> Result<Value> {
        let members = object(request, &["fn", "path"])?;
        let path = some_text(members.get("path"))
            .ok_or_else(|| refused("path is required"))?
            .to_string();
        let ready = (|| -> std::result::Result<(), String> {
            make(Path::new(&path))?;
            let mut options = std::fs::OpenOptions::new();
            options.append(true);
            crate::trail_file::no_follow(&mut options);
            options.open(&path).map(drop).map_err(|e| why(&e))
        })()
        .is_ok();
        Ok(json!({"ready": ready}))
    }
}

#[cfg(feature = "trail-file")]
use writing::{ready_json, record_json, start_json};

#[cfg(not(feature = "trail-file"))]
fn ready_json(_: &Value) -> Result<Value> {
    refuse("this build writes no trail file")
}

#[cfg(not(feature = "trail-file"))]
fn start_json(_: &Value) -> Result<Value> {
    refuse("this build writes no trail file: use place, and write the trail yourself")
}

#[cfg(not(feature = "trail-file"))]
fn record_json(_: &Value) -> Result<Value> {
    refuse("this build writes no trail file: use entry, and write the trail yourself")
}

fn cut(text: &str) -> String {
    text.chars().take(64).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: &str = r#"{"version": 1, "target": "crm"}"#;

    fn place_of(given: Value, policy: &str, file: Option<&str>) -> Value {
        rules_json(&json!({
            "fn": "place", "policy": policy, "policyFile": file,
            "folder": "/srv/app", "given": given,
        }))
        .unwrap()
    }

    /// A file in the folder of `place_of`, written as this system writes a
    /// path: Windows puts a `\` between the folder and the name.
    fn in_app(name: &str) -> String {
        Path::new("/srv/app").join(name).display().to_string()
    }

    #[test]
    fn by_default_the_trail_is_in_the_current_folder() {
        let got = place_of(Value::Null, POLICY, None);
        assert_eq!(got["path"], in_app("vouch-audit.jsonl"));
        assert_eq!(got["named"], false);
        assert_eq!(got["required"], false);
        assert!(got["info"]
            .as_str()
            .unwrap()
            .contains(&in_app("vouch-audit.jsonl")));
        assert!(got["policyId"].as_str().unwrap().starts_with("sha256:"));
    }

    #[test]
    fn the_policy_and_the_code_change_it() {
        let off = r#"{"version": 1, "audit": false}"#;
        assert_eq!(place_of(Value::Null, off, None)["path"], Value::Null);
        let named = r#"{"version": 1, "audit": {"file": "logs/a.jsonl", "required": true}}"#;
        let got = place_of(Value::Null, named, None);
        assert_eq!(got["path"], in_app("logs/a.jsonl"));
        assert_eq!(got["named"], true);
        assert_eq!(got["required"], true);
        // The code wins.
        assert_eq!(place_of(json!(false), named, None)["path"], Value::Null);
        let got = place_of(json!("/var/log/t.jsonl"), off, None);
        assert_eq!(got["path"], "/var/log/t.jsonl");
        assert_eq!(got["required"], false);
        let got = place_of(json!({"required": true}), POLICY, None);
        assert_eq!(got["required"], true);
        assert_eq!(got["named"], false);
    }

    #[test]
    fn a_bad_setting_is_refused() {
        for given in [
            json!(""),
            json!(7),
            json!({"file": 1}),
            json!({"other": 1}),
            json!("a\nb"),
        ] {
            let asked = json!({"fn": "place", "policy": POLICY, "folder": "/x", "given": given});
            assert!(rules_json(&asked).is_err(), "{given}");
        }
        for audit in [
            "7",
            "\"yes\"",
            "{\"file\": \"\"}",
            "{\"required\": 1}",
            "{\"x\": 1}",
        ] {
            let policy = format!(r#"{{"version": 1, "audit": {audit}}}"#);
            let asked = json!({"fn": "place", "policy": policy, "folder": "/x"});
            assert!(rules_json(&asked).is_err(), "{audit}");
        }
    }

    #[test]
    fn an_entry_never_holds_the_arguments() {
        let call = json!({"action": "pay", "resource": "{\"card\":\"4111\"}", "logResource": null,
                          "arguments": {"card": "4111"}});
        let decision = json!({"allowed": true, "issuer": "did:key:z6Mk", "ruleId": "r1",
                              "passport": {"issuer": "did:key:z6Mk", "credentialId": "urn:uuid:1"},
                              "note": "secret", "detail": "secret"});
        let got = rules_json(&json!({"fn": "entry", "now": "2026-12-27T00:00:00Z",
                                     "policyId": "sha256:00", "call": call, "decision": decision}))
        .unwrap();
        let text = got.to_string();
        assert!(!text.contains("4111") && !text.contains("secret"), "{text}");
        assert_eq!(got["entry"]["decision"], "allowed");
        assert_eq!(got["entry"]["actor"], "did:key:z6Mk");
        assert_eq!(got["entry"]["metadata"]["credentialId"], "urn:uuid:1");
        assert!(got["entry"].get("resource").is_none());
    }

    #[test]
    fn long_or_odd_text_from_a_caller_is_cut() {
        let call = json!({"action": "a\nb", "resource": "x".repeat(1000)});
        let decision = json!({"allowed": false, "reason": "no credential", "issuer": "not a did"});
        let got = rules_json(&json!({"fn": "entry", "now": "2026-12-27T00:00:00Z",
                                     "policyId": "sha256:00", "call": call, "decision": decision}))
        .unwrap();
        assert_eq!(got["entry"]["action"], "a b");
        assert_eq!(
            got["entry"]["resource"].as_str().unwrap().chars().count(),
            MAX_TEXT + 3
        );
        assert!(got["entry"].get("actor").is_none());
        assert_eq!(got["entry"]["metadata"]["reason"], "no credential");
    }
}

#[cfg(test)]
mod cannot_record_tests {
    #[test]
    fn the_reason_is_its_words_alone() {
        let said = super::cannot_record("a.jsonl", "json error: permission denied");
        assert!(said.contains("in a.jsonl (permission denied)."), "{said}");
    }
}

#[cfg(all(test, feature = "trail-file"))]
mod ready_tests {
    use serde_json::json;

    #[test]
    fn ready_says_whether_an_entry_could_be_written_now() {
        let mut random = [0u8; 8];
        crate::random::fill(&mut random).unwrap();
        let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let folder = std::env::temp_dir().join(format!("vouch-ready-{hex}"));
        let path = folder.join("trail.jsonl");
        let ask = |p: &str| super::rules_json(&json!({"fn": "ready", "path": p})).unwrap();
        assert_eq!(ask(path.to_str().unwrap())["ready"], true);
        assert_eq!(ask("/proc/no/such/place/trail.jsonl")["ready"], false);
        assert!(super::rules_json(&json!({"fn": "ready"})).is_err());
        let _ = std::fs::remove_dir_all(folder);
    }
}
