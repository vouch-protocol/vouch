//! The list of agents and grants a server has revoked for itself
//! (`vouch-revoked.json`, written by `vouch revoke`).
//!
//! It is a plain JSON file next to the server's policy:
//!
//! ```json
//! {"version": 1, "revoked": [
//!   {"did": "did:key:z6Mk...", "at": "2026-12-21T09:00:00Z"},
//!   {"grant": "uEi...", "issuer": "did:web:...", "delegatee": "did:key:...",
//!    "until": "2027-01-20T09:00:00Z", "at": "2026-12-21T09:05:00Z"}
//! ]}
//! ```
//!
//! - `did`: that agent is refused as the credential's issuer and as anyone in
//!   its delegation chain ([`crate::grant_chain::same_principal`]).
//! - `grant`: the credential with that [`content_digest`] is refused, and so
//!   is everything signed under it. The digest leaves the `proof` out, so a
//!   grant with its proof dropped, repeated or made again is still the one on
//!   the list.
//!
//! The host reads the file and hands its text over; the rules for what a
//! usable list is live here, so every language refuses the same files. A list
//! that is not usable refuses every credential: an entry nobody understands
//! may be the one that matters.

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::collections::BTreeSet;

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::credentials::issuer_did;
use crate::grant_chain::{delegatee_of, principal_id, GrantDigestError};
use crate::jcs;
use crate::time::parse_protocol_time_ns;

/// The refusal when the credential's issuer, or anyone above it in the
/// delegation chain, is on the list.
pub const REASON_AGENT: &str = "revoked_here:agent";
/// The refusal when the credential, or a grant it was signed under, is on
/// the list.
pub const REASON_GRANT: &str = "revoked_here:grant";
/// The refusal when the list cannot be used.
pub const REASON_UNAVAILABLE: &str = "revoked_list_unavailable";

/// The largest list read, in bytes.
pub const MAX_BYTES: usize = 1024 * 1024;

const GRANT_DIGEST_LEN: usize = 47;

/// The digest of a credential's content: as
/// [`crate::grant_chain::grant_digest`], over the credential without its
/// `proof`. What the issuer said, whoever signed it and how often.
pub fn content_digest(credential: &Value) -> Result<String, GrantDigestError> {
    crate::nesting::deep_guard!(Err(GrantDigestError(crate::nesting::TOO_DEEP.into())); credential);
    let Some(members) = credential.as_object() else {
        return Err(GrantDigestError("a grant must be a JSON object".into()));
    };
    let mut content = members.clone();
    content.remove("proof");
    Ok(crate::grant_chain::multihash_text(&Sha256::digest(
        jcs::canonicalize(&Value::Object(content)),
    )))
}

/// What a list names, ready to look up.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RevokedList {
    /// The agents, as [`principal_id`] writes them.
    dids: BTreeSet<String>,
    /// The grants, by [`content_digest`].
    grants: BTreeSet<String>,
}

/// Why a credential is refused, and which entry says so.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    pub reason: &'static str,
    /// The DID or the digest on the list.
    pub entry: String,
}

impl RevokedList {
    /// Read a list from its text.
    ///
    /// Errors, naming the first problem, when the text is not such a list: not
    /// JSON (a member named twice included), over [`MAX_BYTES`], another
    /// version, an unknown member, or an entry that names neither one DID nor
    /// one grant.
    pub fn from_text(text: &str) -> Result<Self, String> {
        let mut list = Self::default();
        for entry in read_entries(text)? {
            if let Some(did) = entry.get("did").and_then(Value::as_str) {
                list.dids.insert(principal_id(did));
            } else if let Some(digest) = entry.get("grant").and_then(Value::as_str) {
                list.grants.insert(digest.to_string());
            }
        }
        Ok(list)
    }

    /// The list a request hands over in its "revokedList" member: None when
    /// there is none. Errors when it is no such list, which refuses.
    pub(crate) fn of_request(value: Option<&Value>) -> Result<Option<Self>, String> {
        match value.filter(|v| !v.is_null()) {
            None => Ok(None),
            Some(Value::String(text)) => Self::from_text(text).map(Some),
            Some(_) => Err("revokedList must be the text of the list".into()),
        }
    }

    /// Whether the list names this DID.
    pub fn names(&self, did: &str) -> bool {
        self.dids.contains(&principal_id(did))
    }

    /// Why `credential` is refused, or None when nothing about it is on the
    /// list. Looks at the issuer, at everyone its delegation chain names, at
    /// the credential itself and at every grant in the chain.
    pub fn refuses(&self, credential: &Value) -> Option<Match> {
        crate::nesting::deep_guard!(Some(Match {
            reason: REASON_UNAVAILABLE,
            entry: String::new(),
        }); credential);
        let chain: &[Value] = credential
            .get("credentialSubject")
            .and_then(|s| s.get("delegationChain"))
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default();
        if !self.dids.is_empty() {
            let own = [issuer_did(credential), delegatee_of(credential)];
            let above = chain.iter().flat_map(|link| {
                let grant = link.get("parentCredential");
                [
                    link.get("issuer").and_then(Value::as_str),
                    link.get("subject").and_then(Value::as_str),
                    grant.and_then(issuer_did),
                    grant.and_then(delegatee_of),
                ]
            });
            for did in own.into_iter().chain(above).flatten() {
                let id = principal_id(did);
                if self.dids.contains(&id) {
                    return Some(Match {
                        reason: REASON_AGENT,
                        entry: id,
                    });
                }
            }
        }
        if !self.grants.is_empty() {
            let above = chain.iter().filter_map(|link| link.get("parentCredential"));
            for signed in core::iter::once(credential).chain(above) {
                // Anything without a digest is not a credential, and the
                // checks before this one refuse it.
                let Ok(digest) = content_digest(signed) else {
                    continue;
                };
                if self.grants.contains(&digest) {
                    return Some(Match {
                        reason: REASON_GRANT,
                        entry: digest,
                    });
                }
            }
        }
        None
    }
}

/// The entries of a list, checked.
pub fn read_entries(text: &str) -> Result<Vec<Map<String, Value>>, String> {
    if text.len() > MAX_BYTES {
        return Err("it is larger than 1 MiB".into());
    }
    // Some editors put a byte order mark in front of a text file.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let document = crate::authority_state::parse_json_no_duplicates(text)
        .map_err(|_| "it is not valid JSON".to_string())?;
    let Value::Object(mut document) = document else {
        return Err("it is not a JSON object".into());
    };
    if document.get("version") != Some(&json!(1)) {
        return Err("\"version\" must be 1".into());
    }
    let Some(Value::Array(items)) = document.remove("revoked") else {
        return Err("\"revoked\" must be a list".into());
    };
    if let Some(name) = document.keys().find(|k| *k != "version") {
        return Err(format!("it holds an unknown member {}", shown(name)));
    }
    let mut entries = Vec::with_capacity(items.len());
    for (i, item) in items.into_iter().enumerate() {
        let Value::Object(entry) = item else {
            return Err(format!("entry {} is not a JSON object", i + 1));
        };
        entry_problem(&entry).map_or(Ok(()), |p| Err(format!("entry {} {p}", i + 1)))?;
        entries.push(entry);
    }
    Ok(entries)
}

/// Why `entry` cannot be on a list, or None.
pub(crate) fn entry_problem(entry: &Map<String, Value>) -> Option<String> {
    let known: &[&str] = match (entry.contains_key("did"), entry.contains_key("grant")) {
        (true, false) => &["did", "at", "note"],
        (false, true) => &["grant", "issuer", "delegatee", "until", "at", "note"],
        _ => return Some("must name one \"did\" or one \"grant\"".into()),
    };
    if let Some(name) = entry.keys().find(|k| !known.contains(&k.as_str())) {
        return Some(format!("holds an unknown member {}", shown(name)));
    }
    if let Some(name) = entry.iter().find(|(_, v)| !v.is_string()).map(|(k, _)| k) {
        return Some(format!("has a {} that is not text", shown(name)));
    }
    let text = |name: &str| entry.get(name).and_then(Value::as_str);
    if text("did").is_some_and(|did| !is_did(did)) {
        return Some("has a \"did\" that is not a DID".into());
    }
    if text("grant").is_some_and(|digest| !is_digest(digest)) {
        return Some("has a \"grant\" that is not a grant's digest".into());
    }
    for name in ["at", "until"] {
        if text(name).is_some_and(|t| parse_protocol_time_ns(t).is_err()) {
            return Some(format!("has a {} that is not a time", shown(name)));
        }
    }
    None
}

/// `did:method:something`, with no white space around or inside.
fn is_did(text: &str) -> bool {
    let did = principal_id(text);
    let mut parts = did.splitn(3, ':');
    let method = |m: &str| {
        !m.is_empty()
            && m.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    };
    parts.next() == Some("did")
        && parts.next().is_some_and(method)
        && parts.next().is_some_and(|id| !id.is_empty())
        && !text.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// "u" and the base64url text of a SHA-256 multihash.
fn is_digest(text: &str) -> bool {
    text.len() == GRANT_DIGEST_LEN
        && text.starts_with("uEi")
        && text[1..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

// ---------------------------------------------------------------------------
// Changing a list
// ---------------------------------------------------------------------------

/// How long after its end a grant's entry may be dropped, to make room in a
/// full list: one day, in nanoseconds.
#[cfg(feature = "std")]
const ENDED_LONG_AGO_NS: i128 = 86_400 * 1_000_000_000;

/// Whether two entries name the same grant, or the same agent however its
/// DID is written. As `_same` in vouch/policy/_revoked.py.
#[cfg(feature = "std")]
pub(crate) fn same_entry(old: &Map<String, Value>, new: &Map<String, Value>) -> bool {
    let text = |entry: &Map<String, Value>, name: &str| {
        entry.get(name).and_then(Value::as_str).map(str::to_string)
    };
    if let Some(grant) = text(new, "grant") {
        return text(old, "grant").as_deref() == Some(grant.as_str());
    }
    match (text(old, "did"), text(new, "did")) {
        (Some(old), Some(new)) => principal_id(&old) == principal_id(&new),
        _ => false,
    }
}

/// The text of a list that holds `entries`, byte for byte as
/// vouch/policy/_revoked.py writes it: one entry on a line, so that people
/// can read and compare it. When that is over [`MAX_BYTES`], the entries of
/// grants that ended more than a day before `now_ns` are left out to make
/// room; when it still is, an error.
///
/// Built with `std` only: there the entries keep the order of their members,
/// as Python's do.
#[cfg(feature = "std")]
pub(crate) fn list_text(entries: &[Map<String, Value>], now_ns: i128) -> Result<String, String> {
    let text = as_text(entries.iter());
    if text.len() <= MAX_BYTES {
        return Ok(text);
    }
    let ended = |entry: &&Map<String, Value>| {
        entry
            .get("until")
            .and_then(Value::as_str)
            .and_then(|until| parse_protocol_time_ns(until).ok())
            .is_some_and(|until| until < now_ns - ENDED_LONG_AGO_NS)
    };
    let text = as_text(entries.iter().filter(|e| !ended(e)));
    if text.len() <= MAX_BYTES {
        return Ok(text);
    }
    Err(
        "the revoked list is full (1 MiB). Revoke the agent, or the DID that gave the \
         grants, in place of its single grants"
            .into(),
    )
}

#[cfg(feature = "std")]
fn as_text<'a>(entries: impl Iterator<Item = &'a Map<String, Value>>) -> String {
    let lines: Vec<String> = entries
        .map(|entry| format!("    {}", entry_text(entry)))
        .collect();
    let body = match lines.is_empty() {
        true => String::new(),
        false => format!("\n{}\n  ", lines.join(",\n")),
    };
    format!("{{\n  \"version\": 1,\n  \"revoked\": [{body}]\n}}\n")
}

/// One entry as Python's `json.dumps(entry, ensure_ascii=False)` writes it:
/// `{"did": "...", "at": "..."}`. Its members are all text.
#[cfg(feature = "std")]
fn entry_text(entry: &Map<String, Value>) -> String {
    let quoted = |text: &str| Value::String(text.into()).to_string();
    let members: Vec<String> = entry
        .iter()
        .map(|(name, value)| match value {
            Value::String(text) => format!("{}: {}", quoted(name), quoted(text)),
            other => format!("{}: {other}", quoted(name)),
        })
        .collect();
    format!("{{{}}}", members.join(", "))
}

/// What [`edit_text`] came to.
#[cfg(feature = "std")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Edited {
    /// The list's new text.
    pub text: String,
    /// Whether it differs from the old one. When it does not, the file is
    /// left as it is.
    pub changed: bool,
}

/// A list with `entry` added (or, with `undo`, taken off), as
/// vouch/policy/_revoked.py `change` makes it. `before` is the list's text,
/// None when there is none yet. An entry that is there already is not added
/// again, and the list does not change.
///
/// Errors when `before` is not a usable list, `entry` is not a usable entry,
/// or the list would be full.
#[cfg(feature = "std")]
pub(crate) fn edit_text(
    before: Option<&str>,
    entry: &Map<String, Value>,
    undo: bool,
    now_ns: i128,
) -> Result<Edited, String> {
    if let Some(problem) = entry_problem(entry) {
        return Err(format!("the entry {problem}"));
    }
    let before = match before {
        None => Vec::new(),
        Some(text) => read_entries(text)?,
    };
    let mut after: Vec<Map<String, Value>> = before
        .iter()
        .filter(|old| !same_entry(old, entry))
        .cloned()
        .collect();
    let mut changed = after.len() != before.len();
    if !undo {
        changed = !changed;
        after.push(entry.clone());
    }
    Ok(Edited {
        text: list_text(&after, now_ns)?,
        changed,
    })
}

fn shown(name: &str) -> String {
    format!("{:?}", name.chars().take(40).collect::<String>())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(entries: Value) -> RevokedList {
        RevokedList::from_text(&json!({"version": 1, "revoked": entries}).to_string()).unwrap()
    }

    fn grant(issuer: &str, delegatee: &str) -> Value {
        json!({"issuer": issuer,
               "credentialSubject": {"intent": {"action": "read", "delegatee": delegatee}},
               "proof": {"proofValue": "z1"}})
    }

    /// company -> agent -> helper, and the helper's own call.
    fn call() -> Value {
        let link = |g: &Value| {
            json!({"issuer": g["issuer"],
                   "subject": g["credentialSubject"]["intent"]["delegatee"],
                   "parentCredential": g})
        };
        let top = grant("did:web:company.com", "did:key:agent");
        let sub = grant("did:key:agent", "did:web:Helper.com");
        json!({"issuer": "did:web:Helper.com#key-1",
               "credentialSubject": {"intent": {"action": "read"},
                                     "delegationChain": [link(&top), link(&sub)]},
               "proof": {"proofValue": "z2"}})
    }

    fn reason(entries: Value) -> Option<&'static str> {
        list(entries).refuses(&call()).map(|m| m.reason)
    }

    #[test]
    fn everyone_in_the_chain_is_refused_however_the_did_is_written() {
        for did in [
            "did:web:company.com",
            "did:web:COMPANY.com",
            "did:web:company.com%3A443",
            "did:web:company.com.",
            "did:web:company.com?x=1",
            "did:web:company.com#key-1",
            "did:key:agent",
            "did:web:helper.com",
        ] {
            assert_eq!(reason(json!([{"did": did}])), Some(REASON_AGENT), "{did}");
        }
        assert_eq!(reason(json!([{"did": "did:key:Agent"}])), None);
        assert_eq!(reason(json!([{"did": "did:web:company.com:x"}])), None);
        assert_eq!(reason(json!([{"did": "did:web:company.com%3A8443"}])), None);
        assert_eq!(reason(json!([])), None);
    }

    #[test]
    fn a_grant_is_refused_whatever_its_proof_says() {
        let top = grant("did:web:company.com", "did:key:agent");
        let digest = content_digest(&top).unwrap();
        assert_eq!(reason(json!([{"grant": digest}])), Some(REASON_GRANT));
        let mut again = top.clone();
        again["proof"] = json!([{"proofValue": "z9"}, {"proofValue": "z8"}]);
        assert_eq!(content_digest(&again).unwrap(), digest);
        again.as_object_mut().unwrap().remove("proof");
        assert_eq!(content_digest(&again).unwrap(), digest);
        again["credentialSubject"]["intent"]["action"] = json!("write");
        assert_ne!(content_digest(&again).unwrap(), digest);
        // The call's own digest counts too.
        let own = content_digest(&call()).unwrap();
        assert_eq!(reason(json!([{"grant": own}])), Some(REASON_GRANT));
        let other = content_digest(&grant("did:web:company.com", "did:key:other")).unwrap();
        assert_eq!(reason(json!([{"grant": other}])), None);
        assert!(content_digest(&json!("x")).is_err());
    }

    #[test]
    fn a_list_that_is_not_understood_is_an_error() {
        let digest = content_digest(&json!({})).unwrap();
        for (text, says) in [
            ("".to_string(), "not valid JSON"),
            ("[]".into(), "not a JSON object"),
            ("{\"revoked\": []}".into(), "\"version\" must be 1"),
            (
                "{\"version\": 2, \"revoked\": []}".into(),
                "\"version\" must be 1",
            ),
            (
                "{\"version\": true, \"revoked\": []}".into(),
                "\"version\" must be 1",
            ),
            ("{\"version\": 1}".into(), "\"revoked\" must be a list"),
            (
                "{\"version\": 1, \"revoked\": [], \"x\": 1}".into(),
                "unknown member \"x\"",
            ),
            (
                "{\"version\": 1, \"revoked\": [], \"revoked\": []}".into(),
                "not valid JSON",
            ),
            (" ".repeat(MAX_BYTES + 1), "larger than 1 MiB"),
        ] {
            let got = RevokedList::from_text(&text).unwrap_err();
            assert!(got.contains(says), "{got}");
        }
        for (entry, says) in [
            (json!("did:key:a"), "entry 1 is not a JSON object"),
            (json!({}), "must name one"),
            (json!({"dId": "did:key:a"}), "must name one"),
            (
                json!({"did": "did:key:a", "grant": digest}),
                "must name one",
            ),
            (
                json!({"did": "did:key:a", "until": "2026-01-01T00:00:00Z"}),
                "unknown member \"until\"",
            ),
            (json!({"did": null}), "not text"),
            (json!({"did": "example.com"}), "not a DID"),
            (json!({"did": "did:key:"}), "not a DID"),
            (json!({"did": " did:key:a"}), "not a DID"),
            (json!({"did": "did:key:a\n"}), "not a DID"),
            (json!({"did": "did:key:#key-1"}), "not a DID"),
            (json!({"grant": "uEiShort"}), "not a grant's digest"),
            (json!({"did": "did:key:a", "at": "today"}), "not a time"),
        ] {
            let text = json!({"version": 1, "revoked": [entry]}).to_string();
            let got = RevokedList::from_text(&text).unwrap_err();
            assert!(got.contains(says), "{text}: {got}");
        }
        let good = json!({"version": 1, "revoked": [
            {"did": "did:key:a", "at": "2026-01-01T00:00:00Z", "note": "lost"},
            {"grant": digest, "issuer": "did:key:a", "delegatee": "did:key:b",
             "until": "2026-01-01T00:00:00Z", "at": "2026-01-01T00:00:00Z"}]});
        assert_eq!(read_entries(&format!("\u{feff}{good}")).unwrap().len(), 2);
    }
}
