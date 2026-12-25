//! Whether a set of tools can read private data, take in strange text and
//! send things out.
//!
//! An agent is in danger when one session gives it all three: a way to read
//! private data, text from people it does not know, and a way to send data
//! out. Any two are usually fine. With all three, a stranger's text can steer
//! the agent to read the private data and send it away. This check reads the
//! capabilities an agent holds and says which of the three are there, and
//! which capability brought each.
//!
//! A capability is cut into words at every character that is not a lowercase
//! letter or a digit (after lowercasing). A part is present when one of its
//! keywords is a whole word, so "widget" is not "get" and "monkey" is not
//! "key". One capability can bring more than one part.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Map, Value};

use crate::error::{CoreError, Result};
use crate::rule_request::object;
use crate::rule_text::py_str;
use crate::signed_tool::parse_text;

/// The part for reading private data.
pub const PRIVATE_DATA: &str = "private_data";
/// The part for taking in text from strangers.
pub const UNTRUSTED_INPUT: &str = "untrusted_input";
/// The part for sending data out.
pub const EXFILTRATION: &str = "exfiltration";
/// The three parts.
pub const CATEGORIES: [&str; 3] = [PRIVATE_DATA, UNTRUSTED_INPUT, EXFILTRATION];

const PRIVATE_DATA_WORDS: &[&str] = &[
    "read",
    "get",
    "query",
    "db",
    "database",
    "sql",
    "file",
    "files",
    "fs",
    "secret",
    "secrets",
    "credential",
    "key",
    "pii",
    "patient",
    "record",
    "inbox",
    "email_read",
    "read_email",
    "calendar",
    "contacts",
    "memory",
    "vault",
];

const UNTRUSTED_INPUT_WORDS: &[&str] = &[
    "web",
    "http_get",
    "fetch",
    "browse",
    "scrape",
    "crawl",
    "url",
    "search",
    "rss",
    "webhook",
    "inbox",
    "email_read",
    "read_email",
    "user_input",
    "prompt",
    "comment",
    "issue",
    "ticket",
    "untrusted",
    "email",
    "input",
];

const EXFILTRATION_WORDS: &[&str] = &[
    "http_post",
    "post",
    "put",
    "send",
    "send_email",
    "email_send",
    "publish",
    "upload",
    "write_external",
    "network",
    "request",
    "webhook_post",
    "dns",
    "exec",
    "shell",
    "command",
    "deploy",
    "tweet",
    "slack",
    "discord",
    "outbound",
    "write",
    "external",
];

/// Keyword rules: each part, and the words that bring it.
pub type Rules = Vec<(String, BTreeSet<String>)>;

/// The keyword rules the check uses when none are given.
pub fn default_rules() -> Rules {
    [
        (PRIVATE_DATA, PRIVATE_DATA_WORDS),
        (UNTRUSTED_INPUT, UNTRUSTED_INPUT_WORDS),
        (EXFILTRATION, EXFILTRATION_WORDS),
    ]
    .iter()
    .map(|(part, words)| {
        (
            (*part).to_string(),
            words.iter().map(|w| (*w).to_string()).collect(),
        )
    })
    .collect()
}

/// The words of a capability: lowercased, then cut at every character that is
/// not `a` to `z` or `0` to `9`.
fn words(capability: &str) -> BTreeSet<String> {
    capability
        .to_lowercase()
        .split(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit()))
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .collect()
}

/// The parts one capability brings under `rules`.
pub fn classify_capability(capability: &str, rules: &Rules) -> BTreeSet<String> {
    let words = words(capability);
    rules
        .iter()
        .filter(|(_, keywords)| !words.is_disjoint(keywords))
        .map(|(part, _)| part.clone())
        .collect()
}

/// What the check found in a set of capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrifectaResult {
    /// True when all three parts are there at once.
    pub lethal: bool,
    /// The parts that are there.
    pub present: BTreeSet<String>,
    /// Each part, and the capabilities that brought it (sorted).
    pub contributing: BTreeMap<String, Vec<String>>,
    /// The capabilities that brought no part (sorted).
    pub unclassified: Vec<String>,
}

impl TrifectaResult {
    /// The three parts that are not there, sorted.
    pub fn missing(&self) -> Vec<&'static str> {
        let mut missing: Vec<&'static str> = CATEGORIES
            .iter()
            .copied()
            .filter(|c| !self.present.contains(*c))
            .collect();
        missing.sort_unstable();
        missing
    }

    /// The result as the reference writes it: every list sorted.
    pub fn to_json(&self) -> Value {
        json!({
            "lethal": self.lethal,
            "present": self.present,
            "missing": self.missing(),
            "contributing": self.contributing,
            "unclassified": self.unclassified,
        })
    }
}

/// Check a set of capabilities. With no rules, or an empty set of rules, the
/// default rules are used, as in the reference.
pub fn analyze(capabilities: &[String], rules: Option<&Rules>) -> TrifectaResult {
    let defaults;
    let rules = match rules {
        Some(r) if !r.is_empty() => r,
        _ => {
            defaults = default_rules();
            &defaults
        }
    };
    let mut contributing: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut unclassified = Vec::new();
    for capability in capabilities {
        let parts = classify_capability(capability, rules);
        if parts.is_empty() {
            unclassified.push(capability.clone());
        }
        for part in parts {
            contributing
                .entry(part)
                .or_default()
                .push(capability.clone());
        }
    }
    for list in contributing.values_mut() {
        list.sort();
    }
    unclassified.sort();
    let present: BTreeSet<String> = contributing.keys().cloned().collect();
    TrifectaResult {
        lethal: CATEGORIES.iter().all(|c| present.contains(*c)),
        present,
        contributing,
        unclassified,
    }
}

/// The capabilities a credential names: its intent's action, target and
/// resource (each a text that is not empty) and every member of its scope
/// list; then the same of each grant in its delegation chain, root first.
/// A grant is read from the signed grant a link carries (`parentCredential`),
/// never from the link's own members. Anything else adds nothing.
pub fn capabilities_from_credential(credential: &Value) -> Vec<String> {
    crate::nesting::deep_guard!(Vec::new(); credential);
    fn subject(credential: &Value) -> Option<&Map<String, Value>> {
        credential.get("credentialSubject")?.as_object()
    }
    fn from_subject(subject: Option<&Map<String, Value>>, out: &mut Vec<String>) {
        let Some(subject) = subject else {
            return;
        };
        if let Some(Value::Object(intent)) = subject.get("intent") {
            for name in ["action", "target", "resource"] {
                if let Some(Value::String(v)) = intent.get(name) {
                    if !v.is_empty() {
                        out.push(v.clone());
                    }
                }
            }
        }
        if let Some(Value::Array(scope)) = subject.get("scope") {
            out.extend(scope.iter().map(|s| py_str(Some(s))));
        }
    }
    let mut out = Vec::new();
    let top = subject(credential);
    from_subject(top, &mut out);
    if let Some(Value::Array(chain)) = top.and_then(|s| s.get("delegationChain")) {
        for link in chain {
            if let Some(grant @ Value::Object(_)) = link.get("parentCredential") {
                from_subject(subject(grant), &mut out);
            }
        }
    }
    out
}

/// `{"capabilities": [text]}` or `{"credential": text}`, with `"rules"?:
/// {part: [keyword]} | null`, to `{"lethal", "present", "missing",
/// "contributing", "unclassified", "capabilities"}`.
pub(crate) fn trifecta_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let obj = object(request, &["fn", "capabilities", "credential", "rules"])?;
    let capabilities = match (obj.get("capabilities"), obj.get("credential")) {
        (Some(Value::Array(list)), None) => list
            .iter()
            .map(|c| {
                c.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| CoreError::Json("each capability must be a string".into()))
            })
            .collect::<Result<Vec<String>>>()?,
        (None, Some(Value::String(text))) => {
            let credential = parse_text(text)
                .map_err(|e| CoreError::Json(format!("\"credential\" is not JSON text: {e}")))?;
            capabilities_from_credential(&credential)
        }
        _ => {
            return Err(CoreError::Json(
                "give \"capabilities\" (a list of strings) or \"credential\" (JSON text), not both"
                    .into(),
            ))
        }
    };
    let rules = match obj.get("rules") {
        None | Some(Value::Null) => None,
        Some(Value::Object(given)) => Some(rules_from_json(given)?),
        Some(_) => {
            return Err(CoreError::Json(
                "\"rules\" must be an object of part to a list of keywords, or null".into(),
            ))
        }
    };
    let mut out = analyze(&capabilities, rules.as_ref()).to_json();
    out["capabilities"] = json!(capabilities);
    Ok(out)
}

fn rules_from_json(given: &Map<String, Value>) -> Result<Rules> {
    given
        .iter()
        .map(|(part, words)| {
            let list = words.as_array().ok_or_else(|| {
                CoreError::Json(format!("the keywords of \"{part}\" must be a list"))
            })?;
            let words = list
                .iter()
                .map(|w| {
                    w.as_str().map(str::to_string).ok_or_else(|| {
                        CoreError::Json(format!("each keyword of \"{part}\" must be a string"))
                    })
                })
                .collect::<Result<BTreeSet<String>>>()?;
            Ok((part.clone(), words))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn three_parts_are_lethal_and_two_are_not() {
        let r = analyze(&caps(&["read_db", "web_search", "http_post"]), None);
        assert!(r.lethal);
        let r = analyze(&caps(&["read_db", "web_search"]), None);
        assert!(!r.lethal);
        assert_eq!(r.missing(), vec![EXFILTRATION]);
    }

    #[test]
    fn whole_words_only() {
        assert!(classify_capability("widget", &default_rules()).is_empty());
        assert!(classify_capability("monkey", &default_rules()).is_empty());
        // The Kelvin sign lowercases to a plain "k", as in the reference.
        assert!(classify_capability("\u{212a}ey", &default_rules()).contains(PRIVATE_DATA));
    }

    #[test]
    fn empty_rules_mean_the_defaults() {
        let empty: Rules = Vec::new();
        let r = analyze(&caps(&["read"]), Some(&empty));
        assert!(r.present.contains(PRIVATE_DATA));
    }
}
