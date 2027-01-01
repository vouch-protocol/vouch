//! What `vouch revoke` decides and says, with no file opened: the entry for
//! an agent or a grant, the list's new text, the policy's new text, and the
//! words for a person. Built with `std`, where JSON members keep their order.
//!
//! [`crate::revoked_file`] reads and writes the files around these rules for
//! every native SDK. A host that cannot use it (the TypeScript SDK in Node)
//! does the same reading and writing itself and asks the same two rules,
//! through the grant chain rules:
//!
//! - `revokedEntry` ([`entry_json`]): what to put on the list;
//! - `revokedChange` ([`change_json`]): what the list and the policy become.
//!
//! Python's `vouch.policy._revoked.change` writes the same bytes
//! (test-vectors/revoked-list-edit).

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{json, Map, Value};

use crate::delegatee_keys;
use crate::revoked_list::{self, content_digest};

/// The list's name when the policy does not say.
pub const DEFAULT_NAME: &str = "vouch-revoked.json";

/// What a guard whose policy was given in code says.
pub const IN_MEMORY: &str = "This guard's policy is in memory, so it has no revoked list. Give \
                             the policy as a file, or name a list with checks.revokedList.";

/// A server may take a grant for two minutes after it ends
/// (`credential.clockSkew`), so one that ended before that has nothing to stop.
const ENDED_GRACE_NS: i128 = 120 * 1_000_000_000;

/// The two lines that follow a change the policy could not be made to say.
const BY_HAND_AFTER: &str = "   Until the policy names the list, a server that starts when the \
                             list is missing lets everyone on it in again";

/// How the caller writes the calls that undo and redo a change, with `{}`
/// where the DID or the digest goes. By default the terminal command.
pub struct Calls {
    undo: String,
    redo: String,
}

impl Calls {
    /// The calls a request names in `undoCall` and `redoCall`.
    pub fn of(request: &Value) -> Self {
        let text = |name: &str, usual: &str| {
            request
                .get(name)
                .and_then(Value::as_str)
                .unwrap_or(usual)
                .to_string()
        };
        Calls {
            undo: text("undoCall", "vouch revoke --undo {}"),
            redo: text("redoCall", "vouch revoke {}"),
        }
    }

    fn undo(&self, value: &str) -> String {
        self.undo.replacen("{}", &quoted(value), 1)
    }

    fn redo(&self, value: &str) -> String {
        self.redo.replacen("{}", &quoted(value), 1)
    }
}

/// A value as a call shows it: a string literal, which a shell reads too.
fn quoted(value: &str) -> String {
    Value::String(value.into()).to_string()
}

type Answer = core::result::Result<Value, String>;

/// A refusal as an answer: `{"error": text}`.
pub fn answer(result: Answer) -> Value {
    result.unwrap_or_else(|problem| json!({ "error": problem }))
}

// ---------------------------------------------------------------------------
// What to put on the list
// ---------------------------------------------------------------------------

/// `revokedEntry`: `{"what": DID or digest (text), or a grant or grant
/// chain, "shown": the grant's file, "policyText": the server's policy,
/// "undo", "now", "undoCall", "redoCall"}` to `{"entry", "name", "ended"}`.
/// `ended` is what to say when the grant ended already, so there is nothing
/// to stop.
///
/// Text is always a DID, a web address or a grant's digest, never a file:
/// a file named like an agent's DID must not stop a grant in its place. A
/// host that was given a file (as a path, not as text) reads it and hands
/// over the grant in it, with the file's name in `shown`.
///
/// A grant to revoke must be one its issuer signed, checked with the keys
/// the policy pins and then with the DID itself ([`signed_problem`]): a
/// copy someone changed is another grant, and listing it would leave the
/// real one working. Its dates do not matter here, and an undo needs no
/// check.
pub fn entry_json(request: &Value) -> Answer {
    let now = request
        .get("now")
        .and_then(Value::as_str)
        .ok_or("now must be a protocol time")?;
    let now_ns = crate::time::parse_protocol_time_ns(now).map_err(|e| core_words(&e))?;
    let undo = request
        .get("undo")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let calls = Calls::of(request);
    let what = request.get("what").unwrap_or(&Value::Null);
    let shown = request.get("shown").and_then(Value::as_str);
    let (entry, name, until) = match what {
        Value::String(text) => {
            let text = text.trim_matches(crate::did_web::py_space);
            if undo && is_digest(text) {
                let mut entry = Map::new();
                entry.insert("grant".into(), json!(text));
                (entry, format!("the grant {text}"), None)
            } else {
                agent(text, now, &undo_or_redo(&calls, undo))?
            }
        }
        Value::Object(_) | Value::Array(_) => {
            let pins = match request.get("policyText").and_then(Value::as_str) {
                Some(text) => pinned_keys(text),
                None => Value::Null,
            };
            let shown = shown.map(plain);
            let checked = (!undo).then_some(&pins);
            granted(what, shown.as_deref(), now, &calls, checked)?
        }
        _ => return Err(NOT_A_WHAT.into()),
    };
    let ended = match until.as_deref().filter(|_| !undo) {
        Some(until)
            if crate::time::parse_protocol_time_ns(until)
                .is_ok_and(|end| end < now_ns - ENDED_GRACE_NS) =>
        {
            Some(format!(
                "Nothing to do: that grant ended {}, so no server accepts it now.",
                day(until)
            ))
        }
        _ => None,
    };
    Ok(json!({ "entry": entry, "name": name, "ended": ended }))
}

/// The call that names an agent the same way this one does.
fn undo_or_redo(calls: &Calls, undo: bool) -> impl Fn(&str) -> String + '_ {
    move |value| {
        if undo {
            calls.undo(value)
        } else {
            calls.redo(value)
        }
    }
}

/// An entry, the name it is shown by, and when the grant ends (if it is one).
type Named = (Map<String, Value>, String, Option<String>);

/// The entry for an agent's DID (or a domain, typed as a web address).
fn agent(
    text: &str,
    now: &str,
    again: &dyn Fn(&str) -> String,
) -> core::result::Result<Named, String> {
    let did = typed_root(text).map_err(|e| format!("{e}\n   {GIVE}"))?;
    let lower = text.to_ascii_lowercase();
    if !lower.starts_with("did:") && !lower.starts_with("https://") {
        // A file name reads like a domain, and the grant in the file would
        // go on working.
        return Err(format!(
            "{} is not a DID\n   If you mean the agent at that domain: {}\n   If it is a \
             grant's file, give it as a path, not as text",
            plain(text),
            again(&did)
        ));
    }
    let mut entry = Map::new();
    entry.insert("did".into(), json!(did));
    entry.insert("at".into(), json!(now));
    if let Some(problem) = revoked_list::entry_problem(&entry) {
        return Err(format!(
            "{} cannot go on the revoked list (entry 1 {problem})",
            plain(&did)
        ));
    }
    Ok((entry, did, None))
}

/// What to give, said when the value is none of them.
const NOT_A_WHAT: &str = "give an agent's DID, a grant, or the grant's file as a path";

/// The second line under a DID that cannot be read.
const GIVE: &str = "Give an agent's DID, a grant, or the grant's file as a path";

/// The entry for a grant (or the last grant of a chain). `file` is where it
/// was read from. With `pins` (what [`pinned_keys`] reads), the grant must
/// hold its issuer's signature.
fn granted(
    held: &Value,
    file: Option<&str>,
    now: &str,
    calls: &Calls,
    pins: Option<&Value>,
) -> core::result::Result<Named, String> {
    let shown = file.unwrap_or("that grant");
    let (grant, above) = match held {
        Value::Array(chain) => match chain.split_last() {
            Some((grant, above)) => (grant, above),
            None => (&Value::Null, &[] as &[Value]),
        },
        other => (other, &[] as &[Value]),
    };
    let intent = grant
        .get("credentialSubject")
        .and_then(|s| s.get("intent"))
        .filter(|i| i.is_object());
    let Some(intent) = intent else {
        return Err(format!("{shown} holds no grant"));
    };
    let issuer = issuer_name(grant);
    let Some(delegatee) = intent.get("delegatee").and_then(Value::as_str) else {
        let signer = issuer
            .as_deref()
            .filter(|d| showable_did(d))
            .unwrap_or("did:...");
        return Err(format!(
            "{shown} holds a signed call, which works for a few minutes at most. To stop the \
             agent that signed it: {}",
            calls.redo(signer)
        ));
    };
    if let Some(pins) = pins {
        // The grant is checked as the policy's guard checks it: a policy that
        // takes a classical proof alone takes it here too.
        let require_post_quantum = pins.get(POST_QUANTUM).and_then(Value::as_bool) != Some(false);
        let keys = with_named_keys(pins, above);
        if let Some(problem) = signed_problem(grant, &keys, require_post_quantum) {
            let which = match file {
                Some(file) => format!("the grant in {file}"),
                None => "that grant".to_string(),
            };
            let mut words = format!(
                "nothing was revoked, because {which} could not be confirmed as its issuer \
                 signed it ({problem})"
            );
            if showable_did(delegatee) {
                words += &format!("\n   To stop the agent it names: {}", calls.redo(delegatee));
            }
            return Err(words);
        }
    }
    let digest = content_digest(grant).map_err(|e| e.0)?;
    let until = grant
        .get("validUntil")
        .and_then(Value::as_str)
        .map(str::to_string);
    let mut entry = Map::new();
    entry.insert("grant".into(), json!(digest));
    if let Some(issuer) = &issuer {
        entry.insert("issuer".into(), json!(issuer));
    }
    entry.insert("delegatee".into(), json!(delegatee));
    if let Some(until) = &until {
        entry.insert("until".into(), json!(until));
    }
    entry.insert("at".into(), json!(now));
    if let Some(problem) = revoked_list::entry_problem(&entry) {
        return Err(format!(
            "{shown} cannot go on the revoked list (entry 1 {problem})"
        ));
    }
    let giver = match issuer.as_deref().filter(|d| showable_did(d)) {
        Some(issuer) => format!("from {issuer} "),
        None => String::new(),
    };
    Ok((entry, format!("the grant {giver}to {delegatee}"), until))
}

/// Why `grant` does not hold its issuer's signature, or cannot be checked,
/// or None when it does. Its dates do not matter: it is checked at the time
/// it starts. The keys are those `pins` gives (`{did: {"ed25519",
/// "mldsa", "slhdsa128"}}`, the policy's `trust.keys`), and else the DID's
/// own (a did:key). As `signed_problem` in vouch/policy/revoking.py.
pub fn signed_problem(grant: &Value, pins: &Value, require_post_quantum: bool) -> Option<String> {
    let Some(start) = grant.get("validFrom").and_then(Value::as_str) else {
        return Some("it has no start date".into());
    };
    if crate::time::parse_protocol_time_ns(start).is_err() {
        return Some("it has no start date".into());
    }
    let mut keys = [Map::new(), Map::new(), Map::new()];
    if let Some(pins) = pins.as_object() {
        for (did, pin) in pins {
            for (at, suite) in ["ed25519", "mldsa", "slhdsa128"].iter().enumerate() {
                if let Some(key) = pin.get(*suite).filter(|k| k.is_string()) {
                    keys[at].insert(did.clone(), key.clone());
                }
            }
        }
    }
    let [ed25519, mldsa, slhdsa128] = keys;
    let request = json!({
        "credential": grant, "now": start, "checkStatus": false, "credentialRole": "grant",
        "resolvedKeys": ed25519, "mldsaKeys": mldsa, "slhdsa128Keys": slhdsa128,
        "requirePostQuantum": require_post_quantum,
    });
    match crate::decision::decide_json(&request) {
        Ok(decided) if decided["valid"] == json!(true) => None,
        Ok(decided) => Some(
            decided["reason"]
                .as_str()
                .unwrap_or("its signature could not be checked")
                .to_string(),
        ),
        Err(e) => Some(core_words(&e)),
    }
}

/// The keys in `pins` ([`pinned_keys`]) with the post-quantum keys that the
/// grants `above` a grant name, each for the agent it is for
/// ([`crate::delegatee_keys`]). A grant names keys only when its own
/// post-quantum proof holds, under a pinned key or one the grant above it
/// names. An agent the policy names itself has only the key pinned for it,
/// unless a trusted root's own grant is the one that names its key. A pinned
/// key stays as it is, and the walk stops at an agent that comes twice.
fn with_named_keys(pins: &Value, above: &[Value]) -> Value {
    let listed = |list: &str, did: &str| {
        let all = pins.get(list).and_then(Value::as_array);
        all.is_some_and(|all| all.iter().any(|one| one.as_str() == Some(did)))
    };
    let known = pins.get(KEYS).and_then(Value::as_object);
    let mut known = known.cloned().unwrap_or_default();
    let mut named = delegatee_keys::NamedKeys::new();
    let mut walked: Vec<String> = Vec::new();
    for grant in above {
        let issuer = issuer_name(grant).unwrap_or_default();
        if walked.last().is_some_and(|last| *last != issuer) {
            break;
        }
        let Some(delegatee) = crate::grant_chain::delegatee_of(grant).map(String::from) else {
            break;
        };
        if walked.is_empty() {
            walked.push(issuer);
        }
        if walked.contains(&delegatee) {
            break;
        }
        let roots_word = walked.len() == 1 && listed(ROOTS, &walked[0]);
        let by_name = !roots_word && listed(NAMES, &delegatee);
        let holds = signed_problem(grant, &Value::Object(known.clone()), true).is_none();
        let noted = holds
            && delegatee_keys::note_verified(&mut named, grant, true, by_name, None, None).is_ok();
        let names = noted.then(|| delegatee_keys::named_to_json(&named));
        if let Some(Ok(names)) = names {
            let pin = known.entry(&delegatee).or_insert_with(|| json!({}));
            if let (Some(pin), Some(names)) = (pin.as_object_mut(), names[&delegatee].as_object()) {
                for (suite, key) in names.iter().filter(|(name, _)| *name != "by") {
                    if !pin.get(suite).is_some_and(Value::is_string) {
                        pin.insert(suite.clone(), key.clone());
                    }
                }
            }
        }
        walked.push(delegatee);
    }
    Value::Object(known)
}

/// Where [`pinned_keys`] puts the keys, as [`signed_problem`] takes them.
const KEYS: &str = "keys";
/// Where [`pinned_keys`] puts the policy's `credential.requirePostQuantum`.
const POST_QUANTUM: &str = "requirePostQuantum";
/// Where [`pinned_keys`] puts the DIDs the policy names one by one.
const NAMES: &str = "callersByName";
/// Where [`pinned_keys`] puts the DIDs a chain may start from.
const ROOTS: &str = "roots";

/// The keys a policy pins, whether it requires the post-quantum proof, whom
/// it names and where a chain may start, or null when the text is no policy.
pub fn pinned_keys(policy_text: &str) -> Value {
    let Ok(loaded) = crate::policy::load(policy_text, "the policy") else {
        return Value::Null;
    };
    let mut pins = Map::new();
    for (did, key) in &loaded.trust.keys {
        pins.insert(
            did.clone(),
            json!({"ed25519": key.ed25519, "mldsa": key.mldsa, "slhdsa128": key.slhdsa128}),
        );
    }
    json!({
        KEYS: pins,
        POST_QUANTUM: loaded.credential.require_post_quantum,
        NAMES: loaded.callers_by_name(&[]),
        ROOTS: loaded.trust.chain_roots(),
    })
}

/// The issuer's DID, written as text or as `{"id": ...}`.
fn issuer_name(credential: &Value) -> Option<String> {
    match credential.get("issuer") {
        Some(Value::String(did)) => Some(did.clone()),
        Some(Value::Object(issuer)) => issuer.get("id").and_then(Value::as_str).map(str::to_string),
        _ => None,
    }
}

/// The DID a person means by what they typed, as `typed_root` in
/// vouch/policy/_edit.py reads it.
fn typed_root(value: &str) -> core::result::Result<String, String> {
    let shown = || py_text(&value.chars().take(80).collect::<String>());
    let mut text = value.trim_matches(crate::did_web::py_space).to_string();
    if text.len() > 8 && text[..8].eq_ignore_ascii_case("https://") {
        let host = &text[8..];
        let host = host.strip_suffix('/').unwrap_or(host);
        if !host.is_empty() && !host.contains(['/', '?', '#']) {
            text = host.to_string();
        }
    }
    if text.starts_with("did:") {
        text = text.split('#').next().unwrap_or_default().to_string();
    }
    if let Some(key) = text.strip_prefix("did:key:") {
        if crate::multikey::decode(key).is_err() {
            return Err(format!(
                "{} is not a whole did:key. Copy it again; `vouch whoami` prints it",
                py_text(&text.chars().take(80).collect::<String>())
            ));
        }
    }
    if let Some(rest) = text.strip_prefix("did:web:") {
        let (host, path) = rest
            .split_once(':')
            .map_or((rest, None), |(h, p)| (h, Some(p)));
        let host = host.to_lowercase().replace("%3a", "%3A");
        text = match path {
            Some(path) => format!("did:web:{host}:{path}"),
            None => format!("did:web:{host}"),
        };
    }
    if text.starts_with("did:") {
        return crate::did_web::normalize_root(&text)
            .map_err(|e| format!("{}: {}", core_words(&e), shown()));
    }
    let domain = text.to_lowercase();
    let host = domain.split(':').next().unwrap_or_default();
    let usable = !domain.is_empty()
        && domain.len() <= 2048
        && domain
            .chars()
            .all(|c| crate::py_printable::is_printable(c) && !crate::did_web::py_space(c))
        && (host.contains('.') || host == "localhost");
    match usable.then(|| crate::did_web::normalize_root(&domain)) {
        Some(Ok(did)) => Ok(did),
        _ => Err(format!(
            "not a DID or a domain name (for example yourcompany.com): {}",
            py_text(value)
        )),
    }
}

/// A core error's words, without its kind.
fn core_words(e: &crate::error::CoreError) -> String {
    use crate::error::CoreError::*;
    match e {
        Json(m) | InvalidDid(m) | Crypto(m) | InvalidMultikey(m) | UnknownMulticodec(m) => {
            m.clone()
        }
        other => other.to_string(),
    }
}

/// Python's `repr` of a string.
fn py_text(text: &str) -> String {
    crate::grant_chain::py_repr(Some(&Value::String(text.into())))
}

/// "u" and 46 base64url characters: the digest of a grant.
fn is_digest(text: &str) -> bool {
    text.len() == 47
        && text.starts_with("uEi")
        && text[1..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A DID made of plain characters, safe to print and to paste into a shell.
fn showable_did(did: &str) -> bool {
    let Some((method, id)) = did.strip_prefix("did:").and_then(|r| r.split_once(':')) else {
        return false;
    };
    !method.is_empty()
        && method
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && (1..=200).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:%-".contains(&b))
}

/// Text read from a file, on one line and without control characters.
fn plain(text: &str) -> String {
    text.chars()
        .map(|c| match crate::py_printable::is_printable(c) {
            true => c.to_string(),
            false => format!("\\u{:04x}", c as u32),
        })
        .collect()
}

/// `2026-12-26 15:04 UTC`.
fn day(moment: &str) -> String {
    format!(
        "{} UTC",
        moment
            .chars()
            .take(16)
            .collect::<String>()
            .replace('T', " ")
    )
}

// ---------------------------------------------------------------------------
// The change
// ---------------------------------------------------------------------------

/// `revokedChange`: what the list and the policy become.
///
/// The request: `{"entry", "name"}` from `revokedEntry`, `"undo"`, `"now"`,
/// `"new"` (make a list the policy names and that is not there), `"path"`
/// (the list), `"there"` (`"file"`, `"none"`, or `"link"` for a link that
/// leads nowhere), `"list"` (its text, when it is a file), `"named"` (the
/// policy names its list), `"policyFile"` and `"policy"` (the policy's text,
/// when it names no list), `"undoCall"` and `"redoCall"`.
///
/// The answer: `{"list"}` is the list's new text, null when the file stays
/// as it is; `{"policy"}` the policy's new text, null likewise; `"changed"`,
/// `"first"` (there was no list, and the policy named none), `"byHand"` (why
/// the policy could not be made to name its list), `"undo"` (the call that
/// undoes this one) and `"message"`, the words for a person. Use
/// [`with_by_hand`] when writing the policy fails.
pub fn change_json(request: &Value) -> Answer {
    let text = |name: &str| request.get(name).and_then(Value::as_str);
    let flag = |name: &str| request.get(name).and_then(Value::as_bool).unwrap_or(false);
    let Some(Value::Object(entry)) = request.get("entry") else {
        return Err("entry must be a JSON object".into());
    };
    let now = text("now").ok_or("now must be a protocol time")?;
    let now = crate::time::parse_protocol_time_ns(now).map_err(|e| core_words(&e))?;
    let path = text("path").ok_or("path must be the list's file")?;
    let (undo, named) = (flag("undo"), flag("named"));
    let there = text("there").unwrap_or("none");
    let (before, fresh) = match there {
        "link" if flag("new") => {
            return Err(format!(
                "{path} is a link that leads nowhere. Put back the file it leads to"
            ))
        }
        "link" => {
            return Err(format!(
                "{path} is a link that leads nowhere. Put back the file it leads to: it says \
                 who is stopped"
            ))
        }
        "none" if flag("new") => (None, true),
        "none" if named => return Err(gone(path)),
        "none" => (None, false),
        "file" => {
            let list = text("list").ok_or("list must be the list's text")?;
            revoked_list::read_entries(list)
                .map_err(|e| format!("{path}: the revoked list cannot be used: {e}"))?;
            (Some(list), false)
        }
        _ => return Err("there must be file, none or link".into()),
    };
    let edited = revoked_list::edit_text(before, entry, undo, now)?;
    let changed = edited.changed || fresh;
    let had = before.is_some_and(|t| revoked_list::read_entries(t).is_ok_and(|e| !e.is_empty()));
    let (mut policy, mut by_hand) = (None, None);
    if !named && (!undo || had) {
        // From now on the policy says there is a list, so one that is
        // deleted refuses calls and never quietly lets them in.
        let file = text("policyFile").unwrap_or("the policy");
        match text("policy").and_then(|t| policy_naming(t, file, DEFAULT_NAME)) {
            Some(Ok(new)) => policy = Some(new),
            Some(Err(why)) => by_hand = Some(why),
            None => by_hand = Some(by_hand_words(file, DEFAULT_NAME)),
        }
    }
    let first = !named && there == "none";
    let calls = Calls::of(request);
    let name = plain(text("name").unwrap_or_default());
    let value = entry
        .get("did")
        .or_else(|| entry.get("grant"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let (again, message) = match undo {
        true => (
            calls.redo(value),
            match changed {
                true => format!(
                    "No longer revoked: {name}\n   Taken off {path}, from the next call on."
                ),
                false => format!("Not on the list: {name} ({path})"),
            },
        ),
        false => (
            calls.undo(value),
            said(entry, &name, path, changed, first, &calls),
        ),
    };
    Ok(json!({
        "list": changed.then_some(edited.text), "policy": policy, "changed": changed,
        "first": first, "byHand": by_hand, "undo": again, "message": message,
    }))
}

/// `message` with the note that the policy does not name its list.
pub fn with_by_hand(message: &str, by_hand: Option<&str>) -> String {
    match by_hand {
        Some(why) => format!("{message}\nNote: {why}\n{BY_HAND_AFTER}"),
        None => message.to_string(),
    }
}

/// What the terminal says when a list that the policy names is not there.
pub fn gone(path: &str) -> String {
    format!(
        "{path}: the revoked list is not there, so every call is refused. Put the file back. In \
         a container, mount the folder it is in, at the same path. If there never was one, start \
         it: vouch revoke --new-list"
    )
}

/// What the terminal says for an entry that was put on the list.
fn said(
    entry: &Map<String, Value>,
    name: &str,
    path: &str,
    changed: bool,
    first: bool,
    calls: &Calls,
) -> String {
    let grant = entry.contains_key("grant");
    let value = entry
        .get("did")
        .or_else(|| entry.get("grant"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let what = match grant {
        true => "every call under it, and under any grant made from it",
        false => "every call it signs, and every call under a grant it gave or was given",
    };
    let mut lines = vec![
        format!(
            "{}: {name}",
            if changed {
                "Revoked"
            } else {
                "Already revoked"
            }
        ),
        format!("   Saved in {path}. A server that reads that file refuses, from the"),
        format!("   next call on, {what}."),
    ];
    if grant {
        let mut new = "   A new grant to the same agent works".to_string();
        if let Some(delegatee) = entry.get("delegatee").and_then(Value::as_str) {
            if showable_did(delegatee) {
                new += &format!(". To stop the agent: {}", calls.redo(delegatee));
            }
        }
        lines.push(new);
    }
    lines.push(format!("   To take it back: {}", calls.undo(value)));
    if first {
        lines.push(format!(
            "   This made a new revoked list, {path}, with only this entry in it."
        ));
    }
    lines.join("\n")
}

// ---------------------------------------------------------------------------
// The policy
// ---------------------------------------------------------------------------

fn by_hand_words(file: &str, name: &str) -> String {
    format!(
        "{file} is written in a way this call cannot change. Write revokedList: \"{name}\" \
         under \"checks\" yourself"
    )
}

/// The policy's text with `checks.revokedList` set to `name`, the rest as it
/// was written. None when the policy is not JSON this can change; an error
/// when it does not load as a policy afterwards.
fn policy_naming(
    text: &str,
    file: &str,
    name: &str,
) -> Option<core::result::Result<String, String>> {
    let body = text.strip_prefix('\u{feff}').unwrap_or(text);
    let Ok(Value::Object(mut wanted)) = crate::authority_state::parse_json_no_duplicates(body)
    else {
        return None;
    };
    let mut checks = match wanted.get("checks") {
        Some(Value::Object(checks)) => checks.clone(),
        _ => Map::new(),
    };
    checks.insert("revokedList".into(), json!(name));
    wanted.insert("checks".into(), Value::Object(checks));
    let wanted = Value::Object(wanted);
    let found = json_with_check(text, "revokedList", name)
        .into_iter()
        .find(|proposal| {
            let read = proposal.strip_prefix('\u{feff}').unwrap_or(proposal);
            crate::authority_state::parse_json_no_duplicates(read).is_ok_and(|r| r == wanted)
        })?;
    Some(match crate::policy::load(&found, file) {
        Ok(_) => Ok(found),
        Err(errors) => Err(errors.join("; ")),
    })
}

const SPACE: &[char] = &[' ', '\t', '\r', '\n'];

fn skip(text: &str, mut at: usize) -> Option<usize> {
    while SPACE.contains(&(*text.as_bytes().get(at)? as char)) {
        at += 1;
    }
    Some(at)
}

/// Where the JSON value that starts at `at` ends.
fn value_end(text: &str, at: usize) -> Option<usize> {
    let mut values =
        serde_json::Deserializer::from_str(text.get(at..)?).into_iter::<serde::de::IgnoredAny>();
    values.next()?.ok()?;
    Some(at + values.byte_offset())
}

/// A member of a JSON object: its name, the span of the whole member, and
/// where its value starts.
struct Part {
    name: String,
    start: usize,
    end: usize,
    value: usize,
}

/// The members of the object that starts at `at`, and where it closes.
fn json_parts(text: &str, at: usize) -> Option<(Vec<Part>, usize)> {
    if text.as_bytes().get(at) != Some(&b'{') {
        return None;
    }
    let mut parts = Vec::new();
    let mut here = skip(text, at + 1)?;
    while text.as_bytes().get(here)? != &b'}' {
        let start = here;
        let name_end = value_end(text, here)?;
        let name: String = serde_json::from_str(&text[here..name_end]).ok()?;
        here = skip(text, name_end)?;
        if text.as_bytes().get(here)? != &b':' {
            return None;
        }
        let value = skip(text, here + 1)?;
        let end = value_end(text, value)?;
        parts.push(Part {
            name,
            start,
            end,
            value,
        });
        here = skip(text, end)?;
        if text.as_bytes().get(here)? == &b',' {
            here = skip(text, here + 1)?;
        }
    }
    Some((parts, here))
}

fn json_member(text: &str, at: usize, name: &str) -> Option<usize> {
    json_parts(text, at)?
        .0
        .into_iter()
        .find(|p| p.name == name)
        .map(|p| p.value)
}

/// `part` as the last member of the object at `at`, on a line of its own
/// when the others are. As `_json_insert` in vouch/policy/_textedit.py.
fn json_insert(text: &str, at: usize, part: &str) -> Option<String> {
    let (parts, close) = json_parts(text, at)?;
    let (Some(first), Some(last)) = (parts.first(), parts.last()) else {
        return Some(format!("{}{part}{}", &text[..at + 1], &text[close..]));
    };
    let mut gap = &text[at + 1..first.start];
    if parts.len() > 1 {
        let between = text[parts[parts.len() - 2].end..last.start].trim_start_matches(SPACE);
        let after_comma = between.get(1..).unwrap_or_default();
        if !after_comma.is_empty() {
            gap = after_comma;
        }
    }
    let gap = if gap.is_empty() { " " } else { gap };
    Some(format!(
        "{},{gap}{part}{}",
        &text[..last.end],
        &text[last.end..]
    ))
}

/// `text` with `checks.<name>` set to `value`, best proposal first. As
/// `json_with_check` in vouch/policy/_textedit.py.
fn json_with_check(text: &str, name: &str, value: &str) -> Vec<String> {
    let mut proposals = Vec::new();
    let Some(top) = skip(text, 0) else {
        return proposals;
    };
    let member = format!("{}: {}", quoted(name), quoted(value));
    match json_member(text, top, "checks") {
        None => proposals.extend(json_insert(text, top, &format!("\"checks\": {{{member}}}"))),
        Some(checks) if text.as_bytes()[checks] == b'{' => {
            if let Some(old) = json_member(text, checks, name) {
                if let Some(end) = value_end(text, old) {
                    proposals.push(format!("{}{}{}", &text[..old], quoted(value), &text[end..]));
                }
            }
            proposals.extend(json_insert(text, checks, &member));
        }
        Some(checks) => {
            if let Some(end) = value_end(text, checks) {
                proposals.push(format!("{}{{{member}}}{}", &text[..checks], &text[end..]));
            }
        }
    }
    proposals
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: &str = "2026-12-26T10:00:00Z";
    const KEY: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

    fn entry(what: Value, undo: bool) -> Value {
        answer(entry_json(&json!({"what": what, "undo": undo, "now": NOW})))
    }

    #[test]
    fn an_agent_is_named_by_its_did() {
        let got = entry(json!(format!(" {KEY}#key-1 ")), false);
        assert_eq!(got["entry"], json!({"did": KEY, "at": NOW}));
        assert_eq!(got["name"], json!(KEY));
        let web = entry(json!("did:web:Example.COM:team"), false);
        assert_eq!(web["entry"]["did"], json!("did:web:example.com:team"));
        let site = entry(json!("https://Example.com/"), false);
        assert_eq!(site["entry"]["did"], json!("did:web:example.com"));
    }

    #[test]
    fn what_is_no_agent_is_refused() {
        for (what, says) in [
            (json!(""), "not a DID or a domain name"),
            (json!("did:key:zNotAKey"), "is not a whole did:key"),
            (json!("did:FOO:x"), "cannot go on the revoked list"),
            (json!("example.com"), "example.com is not a DID"),
            (json!("grant.json"), "give it as a path, not as text"),
            (json!(7), "give an agent's DID"),
            (json!({"issuer": "did:key:a"}), "that grant holds no grant"),
        ] {
            let got = entry(what.clone(), false);
            let error = got["error"].as_str().unwrap_or_default();
            assert!(error.contains(says), "{what}: {got}");
        }
        let call = json!({"issuer": KEY, "credentialSubject": {"intent": {"action": "read"}}});
        let got = entry(call, false);
        assert!(
            got["error"]
                .as_str()
                .unwrap()
                .contains("holds a signed call"),
            "{got}"
        );
    }

    #[test]
    fn a_grant_is_named_by_its_digest_and_an_ended_one_needs_nothing() {
        let grant = json!({"issuer": KEY, "validUntil": "2027-01-01T00:00:00Z",
            "credentialSubject": {"intent": {"action": "read", "delegatee": "did:key:b"}}});
        // One its issuer did not sign is refused, and the agent it names given.
        let refused = entry(grant.clone(), false);
        let error = refused["error"].as_str().unwrap();
        assert!(
            error.starts_with(
                "nothing was revoked, because that grant could not be confirmed as its issuer \
                 signed it ("
            ),
            "{error}"
        );
        assert!(error.ends_with("To stop the agent it names: vouch revoke \"did:key:b\""));
        // To take one off needs no signature.
        let got = entry(grant.clone(), true);
        let digest = content_digest(&grant).unwrap();
        assert_eq!(
            got["entry"],
            json!({"grant": digest, "issuer": KEY, "delegatee": "did:key:b",
                   "until": "2027-01-01T00:00:00Z", "at": NOW})
        );
        assert_eq!(
            got["name"],
            json!(format!("the grant from {KEY} to did:key:b"))
        );
        assert_eq!(got["ended"], Value::Null);
        let mut old = grant;
        old["validUntil"] = json!("2026-12-26T09:57:59Z");
        assert_eq!(entry(old, true)["ended"], Value::Null);
        assert_eq!(
            entry(json!(digest), true)["entry"],
            json!({"grant": digest})
        );
    }

    #[test]
    fn a_policy_is_made_to_name_its_list_and_keeps_its_look() {
        let text = "{\n  \"version\": 1,\n  \"trust\": {\"allowAnyIssuer\": true}\n}\n";
        let got = policy_naming(text, "p.json", DEFAULT_NAME)
            .unwrap()
            .unwrap();
        assert_eq!(
            got,
            "{\n  \"version\": 1,\n  \"trust\": {\"allowAnyIssuer\": true},\n  \"checks\": \
             {\"revokedList\": \"vouch-revoked.json\"}\n}\n"
        );
        let text = "{\"version\": 1, \"checks\": {\"chain\": \"optional\"}, \"trust\": \
                    {\"allowAnyIssuer\": true}}";
        let got = policy_naming(text, "p.json", DEFAULT_NAME)
            .unwrap()
            .unwrap();
        assert!(got.contains("{\"chain\": \"optional\", \"revokedList\": \"vouch-revoked.json\"}"));
        assert!(policy_naming("version: 1\n", "p.yaml", DEFAULT_NAME).is_none());
    }
}
