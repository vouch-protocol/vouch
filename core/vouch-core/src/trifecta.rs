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
/// resource and its scope, then the same of each grant in its delegation
/// chain, root first. Each of these is a text or a list of texts. A grant
/// chain (a list of grants, root first) is read grant by grant.
///
/// Each grant is read from the signed grant a link carries
/// (`parentCredential`), never from the link's own members, which only the
/// outer credential's signature covers.
///
/// A grant's `policy`, the lines of a job card included, is not read: it only
/// narrows what the action already names. A policy file's `except` lists are
/// never part of a grant.
///
/// # Errors
///
/// When part of the credential cannot be read, or when it (or a grant in it)
/// names nothing: the capabilities are then not known, and there is no answer
/// to give about them.
pub fn read_capabilities(credential: &Value) -> Result<Vec<String>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential);
    let mut out = Vec::new();
    match credential {
        Value::Array(grants) if grants.is_empty() => {
            return Err(CoreError::Json(
                "the list holds no grant, so there is nothing to check".into(),
            ))
        }
        Value::Array(grants) => {
            for (i, grant) in grants.iter().enumerate() {
                read_with_chain(grant, &format!("grant {} of the list", i + 1), &mut out)?;
            }
        }
        one => read_with_chain(one, "the credential", &mut out)?,
    }
    Ok(out)
}

/// What [`capabilities_from_credential`] adds for a credential it cannot read
/// in full. Its words bring all three parts under the default rules, so
/// [`analyze`] never calls such a credential safe with those rules.
const UNREAD: &str = "part of this credential could not be read, so it may allow \
                      secret data, untrusted text and external sending";

/// The capabilities a credential names, for code written for 5.0.0. New code
/// should call [`read_capabilities`], which gives an error when part of the
/// credential cannot be read.
///
/// Here the list then holds every name 5.0.0 found, the names in lists it did
/// not read, and one line that says a part could not be read. The words of
/// that line bring all three parts under the default rules. Your own rules may
/// not know those words, so with your own rules call [`read_capabilities`].
pub fn capabilities_from_credential(credential: &Value) -> Vec<String> {
    if let Ok(all) = read_capabilities(credential) {
        return all;
    }
    let mut out = vec![UNREAD.to_string()];
    crate::nesting::deep_guard!(out; credential);
    let mut add = |grant: &Value| {
        let subject = &grant["credentialSubject"];
        for name in ["action", "target", "resource"] {
            let part = &subject["intent"][name];
            let one = std::slice::from_ref(part);
            let texts = part.as_array().map_or(one, Vec::as_slice);
            let texts = texts.iter().filter_map(Value::as_str);
            out.extend(texts.filter(|t| !t.is_empty()).map(str::to_string));
        }
        match &subject["scope"] {
            // An item that is not a text is kept as text, as 5.0.0 kept it.
            Value::Array(items) => out.extend(items.iter().map(|s| py_str(Some(s)))),
            Value::String(one) if !one.is_empty() => out.push(one.clone()),
            _ => {}
        }
    };
    add(credential);
    let links = credential["credentialSubject"]["delegationChain"].as_array();
    for link in links.into_iter().flatten() {
        add(&link["parentCredential"]);
    }
    out
}

/// The refusal for a grant that has a part this check cannot read.
fn unread(place: &str, problem: &str) -> CoreError {
    CoreError::Json(format!("{place} could not be read in full: {problem}"))
}

/// Read a credential, then each grant its delegation chain carries. A grant's
/// own copy of the chain above it repeats the links before it, so it is not
/// read again.
fn read_with_chain(credential: &Value, place: &str, out: &mut Vec<String>) -> Result<()> {
    let subject = read_grant(credential, place, out)?;
    let links = match subject.get("delegationChain") {
        None => return Ok(()),
        Some(Value::Array(links)) => links,
        Some(_) => return Err(unread(place, "its delegationChain is not a list")),
    };
    for (i, link) in links.iter().enumerate() {
        let place = format!("{place}, link {} of its delegation chain,", i + 1);
        match link.get("parentCredential") {
            Some(grant @ Value::Object(_)) => read_grant(grant, &place, out)?,
            _ => return Err(unread(&place, "it carries no signed grant")),
        };
    }
    Ok(())
}

/// Add what one grant names, without its chain, and give back its subject.
fn read_grant<'a>(
    grant: &'a Value,
    place: &str,
    out: &mut Vec<String>,
) -> Result<&'a Map<String, Value>> {
    let subject = grant
        .get("credentialSubject")
        .and_then(Value::as_object)
        .ok_or_else(|| unread(place, "its credentialSubject is not an object"))?;
    let before = out.len();
    match subject.get("intent") {
        None => {}
        Some(Value::Object(intent)) => {
            if !intent.contains_key("action") {
                return Err(unread(place, "its intent names no action"));
            }
            for name in ["action", "target", "resource"] {
                read_texts(intent, name, place, out)?;
            }
        }
        Some(_) => return Err(unread(place, "its intent is not an object")),
    }
    read_texts(subject, "scope", place, out)?;
    if out.len() == before {
        return Err(CoreError::Json(format!(
            "{place} names no action, target, resource or scope, so there is nothing to check"
        )));
    }
    Ok(subject)
}

/// Add the texts of one member, which is left out, a text or a list of texts.
/// An empty text names nothing.
fn read_texts(
    members: &Map<String, Value>,
    name: &str,
    place: &str,
    out: &mut Vec<String>,
) -> Result<()> {
    let items = match members.get(name) {
        None => return Ok(()),
        Some(Value::Array(items)) => items.as_slice(),
        Some(one) => core::slice::from_ref(one),
    };
    for item in items {
        match item {
            Value::String(text) if text.is_empty() => {}
            Value::String(text) => out.push(text.clone()),
            _ => {
                return Err(unread(
                    place,
                    &format!("its {name} is not a text or a list of texts"),
                ))
            }
        }
    }
    Ok(())
}

/// `{"capabilities": [text]}` or `{"credential": text}`, with `"rules"?:
/// {part: [keyword]} | null`, to `{"lethal", "present", "missing",
/// "contributing", "unclassified", "capabilities"}`. An error when the
/// credential cannot be read in full ([`read_capabilities`]).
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
            read_capabilities(&credential)?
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

    #[test]
    fn code_written_for_5_0_0_never_gets_a_safe_answer_for_an_unread_grant() {
        let names: fn(&Value) -> Vec<String> = capabilities_from_credential;
        let whole = json!({"credentialSubject": {"intent": {"action": ["read_db", "greet"], "target": "crm"}}});
        assert_eq!(names(&whole), caps(&["read_db", "greet", "crm"]));
        assert!(!analyze(&names(&whole), None).lethal);

        let chain = |link: Value| json!({"credentialSubject": {"intent": {"action": "greet"}, "delegationChain": [link]}});
        let grant = json!({"credentialSubject": {"intent": {"action": "send"}, "scope": ["web"]}});
        let mixed = json!({"credentialSubject": {"intent": {"action": ["greet", 7]},
            "delegationChain": [{"parentCredential": grant}]}});
        assert_eq!(names(&mixed)[1..], caps(&["greet", "send", "web"]));
        for unread in [
            mixed,
            chain(json!({})),
            json!({}),
            json!([]),
            json!(null),
            json!("x"),
        ] {
            assert!(read_capabilities(&unread).is_err(), "{unread}");
            assert!(analyze(&names(&unread), None).lethal, "{unread}");
        }
    }

    #[test]
    fn your_own_rules_still_see_each_scope_item_as_5_0_0_did() {
        let rule = |part: &str, word: &str| (part.to_string(), BTreeSet::from([word.to_string()]));
        let rules = vec![
            rule(PRIVATE_DATA, "crm"),
            rule(UNTRUSTED_INPUT, "forum"),
            rule(EXFILTRATION, "wire"),
        ];
        let unread = json!({"credentialSubject": {"scope":
            [{"tool": "crm"}, {"tool": "forum"}, {"tool": "wire"}]}});
        assert!(read_capabilities(&unread).is_err());
        assert!(analyze(&capabilities_from_credential(&unread), Some(&rules)).lethal);
    }
}
