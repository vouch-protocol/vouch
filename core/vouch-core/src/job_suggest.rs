//! The job card suggester: a draft card for the owner to check, from a
//! person's prompt and the agent's tools. No model, no random number, no
//! clock: the same prompt and tools give the same bytes, in every language.
//! It reads words. It does not understand the prompt, and Vouch Protocol
//! checks actions, never what the agent thinks. The main way is for the owner
//! to write the limits; this draft is the optional second way.
//!
//! The owner's standing rules are the ceiling, and the prompt only narrows
//! them. The steps, in order:
//!
//! 1. The tools are sorted by name, so the order they come in never matters.
//!    With the owner's `policy`, a tool no rule allows (for `agentDid`'s block
//!    or the `*` block, at `target`) is left off. A critical tier asks first,
//!    and a sensitive one is at most limited.
//! 2. A template is picked by trigger words (coding, research, inbox, data
//!    clean-up). Words are the prompt after Unicode lower-casing, split at
//!    anything that is not a letter or a digit.
//! 3. Each tool is needed or not. A tool is needed when the prompt names what
//!    it works on (its name, label and description words that are not verbs,
//!    or a word of the same meaning), when it has no such word and the prompt
//!    says its verb, or for a coding job, the file and test tools that job
//!    uses. A tool that changes things also needs a prompt that asks for a
//!    change, and a send tool a prompt that asks to send. A tool the prompt
//!    does not need asks first.
//! 4. A needed tool that only looks is free, and so is a coding tool in a
//!    coding job. Others are limited to one call. Pay, health and personal
//!    data is never free unless the tool's own `group` is free. A secret asks
//!    first unless its `group` allows it. A broad tool (SQL, a shell, eval)
//!    always asks first, and the reason names a narrower tool or a read-only
//!    login. The tool's `group` is the loosest it may go.
//! 5. Numbers in the prompt ("20 customers") limit the tool whose argument or
//!    name the next word names.
//! 6. A contact named in the prompt pins its value on a send tool's
//!    recipient argument, and so does an email address written in the prompt
//!    itself. A value comes only from the owner's contacts or the owner's own
//!    words. A send with no recipient pinned asks first.
//! 7. A tool whose id or label reads like deleting, deploying, publishing or
//!    moving money, or whose hint says destructive, asks first. This is a
//!    floor for the draft, never a guarantee: the owner reads the card before
//!    signing it.
//! 8. The end time comes from the prompt ("for two hours"), else one hour, at
//!    most 24.
//! 9. A prompt that needs none of the tools gets every tool in ask-first and
//!    one short `question` for the owner.
//!
//! [`review`] puts a card a developer's own model proposed through the same
//! floor: anything it loosens past the tool's group, the owner's policy, the
//! ask-first words, the hints, the need and data rules, the owner's own
//! values or the workspace is put back. A tool the prompt does not need is at
//! most limited there, never free.

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Map, Value};

use crate::attenuation::resource_within;
use crate::error::{CoreError, Result};
use crate::job::path_unsafe;
use crate::job::{read_body, Kind, Line, Rule, MAX_COUNT, MAX_LINES, MAX_SECONDS, MAX_TITLE};
use crate::rule_request::object;

fn bad(message: impl Into<String>) -> CoreError {
    CoreError::Json(message.into())
}

/// The most tools one request may name.
const MAX_TOOLS: usize = MAX_LINES;
/// The longest prompt read, in characters.
const MAX_PROMPT: usize = 20_000;
/// The most contacts one request may hold.
const MAX_CONTACTS: usize = 1_000;
/// One hour, the end time when the prompt names none.
const DEFAULT_SECONDS: i64 = 3_600;

/// Words that put a tool in ask-first, wherever they appear in its id or
/// label.
pub const ASK_FLOOR: &[&str] = &[
    "buy", "charge", "delete", "deploy", "destroy", "drop", "pay", "payment", "publish",
    "purchase", "refund", "release", "remove", "transfer", "truncate", "wipe", "wire",
];

/// A template: its trigger words, and the tool words it places in free.
struct Template {
    name: &'static str,
    triggers: &'static [&'static str],
    free: &'static [&'static str],
}

const TEMPLATES: &[Template] = &[
    Template {
        name: "coding",
        triggers: &[
            "bug",
            "build",
            "code",
            "commit",
            "compile",
            "debug",
            "feature",
            "fix",
            "implement",
            "lint",
            "refactor",
            "repo",
            "test",
        ],
        free: &[
            "cat", "diff", "edit", "find", "format", "glob", "grep", "lint", "list", "ls", "open",
            "patch", "read", "search", "show", "status", "test", "view", "write",
        ],
    },
    Template {
        name: "research",
        triggers: &[
            "compare",
            "find",
            "investigate",
            "look",
            "research",
            "search",
            "study",
            "summarise",
            "summarize",
        ],
        free: &[
            "browse",
            "fetch",
            "find",
            "get",
            "list",
            "look",
            "lookup",
            "open",
            "query",
            "read",
            "search",
            "summarise",
            "summarize",
            "view",
        ],
    },
    Template {
        name: "inbox",
        triggers: &[
            "email", "inbox", "mail", "message", "reply", "triage", "unread",
        ],
        free: &["find", "get", "list", "open", "read", "search", "view"],
    },
    Template {
        name: "data clean-up",
        triggers: &[
            "clean",
            "cleanup",
            "csv",
            "data",
            "dedupe",
            "deduplicate",
            "record",
            "row",
            "spreadsheet",
            "table",
        ],
        free: &[
            "count", "describe", "find", "get", "list", "open", "preview", "query", "read", "view",
        ],
    },
];

/// Words that name the same thing, for matching prompt words to tools.
const SYNONYMS: &[&[&str]] = &[
    &["email", "mail", "message", "inbox"],
    &["customer", "client", "crm"],
    &[
        "file", "document", "doc", "md", "txt", "json", "yaml", "yml", "csv", "readme", "config",
        "log",
    ],
    &["lookup", "look", "find", "search"],
    &["delete", "remove"],
    &["ticket", "issue"],
    &["sale", "revenue", "sell", "sold", "bought"],
    &["salary", "payroll", "wage", "compensation"],
    &["web", "online", "internet"],
    &["calendar", "schedule", "meeting"],
];

/// Number words the prompt may use for a count.
const NUMBER_WORDS: &[(&str, u64)] = &[
    ("a", 1),
    ("an", 1),
    ("one", 1),
    ("two", 2),
    ("three", 3),
    ("four", 4),
    ("five", 5),
    ("six", 6),
    ("seven", 7),
    ("eight", 8),
    ("nine", 9),
    ("ten", 10),
    ("eleven", 11),
    ("twelve", 12),
    ("fifteen", 15),
    ("twenty", 20),
    ("thirty", 30),
    ("forty", 40),
    ("fifty", 50),
    ("hundred", 100),
];

/// Argument names a contact's value may be pinned on.
const RECIPIENT_ARGUMENTS: &[&str] = &["email", "recipient", "recipients", "to"];
/// Tool words that mark a tool as one that sends to someone.
const SEND_WORDS: &[&str] = &[
    "email", "invite", "mail", "message", "notify", "reply", "send", "share",
];

/// Verbs that say a tool sends to someone.
const SEND_VERBS: &[&str] = &["forward", "invite", "notify", "reply", "send", "share"];
/// Nouns of a message, which name a sender ("email_customer") unless a
/// reading verb comes with them ("read_email").
const MESSAGE_NOUNS: &[&str] = &["email", "mail", "message"];
/// Verbs that say a tool reads or sorts messages and sends nothing.
const READ_VERBS: &[&str] = &[
    "archive", "count", "fetch", "find", "flag", "get", "label", "list", "look", "lookup", "mark",
    "move", "open", "query", "read", "search", "show", "sort", "tag", "view",
];

/// True when a tool with these words sends to someone: a send verb, or a
/// message noun with no verb that reads or sorts. When in doubt it says yes.
fn reads_like_sending(words: &BTreeSet<String>) -> bool {
    let has = |list: &[&str]| list.iter().any(|w| words.contains(*w));
    has(SEND_VERBS) || (has(MESSAGE_NOUNS) && !has(READ_VERBS))
}

/// True for a line that sends to someone but pins no recipient: it may send
/// to anyone. The card screen says so, and the suggester puts such a line in
/// ask-first.
pub fn sends_to_anyone(line: &Line) -> bool {
    let words: BTreeSet<String> = name_words(&line.action).into_iter().collect();
    reads_like_sending(&words) && !pins_recipient(line)
}

fn pins_recipient(line: &Line) -> bool {
    line.wheres
        .iter()
        .any(|(a, _)| RECIPIENT_ARGUMENTS.contains(&a.to_lowercase().as_str()))
}

/// What a sending tool's line gets when no recipient was pinned on it.
const TO_ANYONE: &str = "no recipient the owner gave is pinned, so it could send to anyone";

// ---------------------------------------------------------------------------
// Words
// ---------------------------------------------------------------------------

/// The words of a text: Unicode lower-cased, split at anything that is not a
/// letter or a digit.
pub fn words(text: &str) -> Vec<String> {
    text.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(String::from)
        .collect()
}

/// The words of a tool or argument name: split at `_`, `-`, `.`, spaces and
/// camelCase, lower-cased.
fn name_words(name: &str) -> Vec<String> {
    let mut spaced = String::with_capacity(name.len() + 8);
    let mut previous_lower = false;
    for c in name.chars() {
        if c.is_uppercase() && previous_lower {
            spaced.push(' ');
        }
        previous_lower = c.is_lowercase() || c.is_ascii_digit();
        spaced.push(c);
    }
    words(&spaced)
}

/// A word with a plain English plural taken off: "customers" is "customer",
/// "entries" is "entry".
pub fn stem(word: &str) -> String {
    if let Some(base) = word.strip_suffix("ies") {
        if base.chars().count() >= 2 {
            return format!("{base}y");
        }
    }
    if word.chars().count() > 3 && word.ends_with('s') && !word.ends_with("ss") {
        return word[..word.len() - 1].to_string();
    }
    word.to_string()
}

/// The word and the words that name the same thing, all stemmed.
fn with_synonyms(word: &str) -> BTreeSet<String> {
    let word = stem(word);
    let mut out = BTreeSet::new();
    for group in SYNONYMS {
        if group.contains(&word.as_str()) {
            out.extend(group.iter().map(|w| w.to_string()));
        }
    }
    out.insert(word);
    out
}

fn number_of(word: &str) -> Option<u64> {
    if !word.is_empty() && word.len() <= 6 && word.bytes().all(|b| b.is_ascii_digit()) {
        return word.parse().ok().filter(|n| (1..=MAX_COUNT).contains(n));
    }
    NUMBER_WORDS
        .iter()
        .find(|(w, _)| *w == word)
        .map(|(_, n)| *n)
}

// ---------------------------------------------------------------------------
// The request
// ---------------------------------------------------------------------------

/// Which group a tool is placed in, strictest last.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Group {
    Free,
    Limited,
    Ask,
}

impl Group {
    fn read(text: &str) -> Option<Group> {
        match text {
            "free" => Some(Group::Free),
            "limited" => Some(Group::Limited),
            "ask" | "ask_first" | "askFirst" => Some(Group::Ask),
            _ => None,
        }
    }

    fn of(kind: &Kind) -> Group {
        match kind {
            Kind::Free => Group::Free,
            Kind::Ask => Group::Ask,
            _ => Group::Limited,
        }
    }
}

/// One tool the agent has.
struct Tool {
    name: String,
    group: Option<Group>,
    arguments: Vec<String>,
    read_only: bool,
    destructive: bool,
    /// The stemmed words of its name and label.
    words: BTreeSet<String>,
}

impl Tool {
    fn read(value: &Value) -> Result<Tool> {
        let m = object(
            value,
            &[
                "name",
                "label",
                "description",
                "group",
                "arguments",
                "hints",
            ],
        )
        .map_err(|_| bad("a tool holds only: name, label, description, group, arguments, hints"))?;
        let name = match m.get("name").and_then(Value::as_str) {
            Some(n)
                if !n.is_empty()
                    && n.chars().count() <= 128
                    && !n.chars().any(char::is_control) =>
            {
                n.to_string()
            }
            _ => return Err(bad("every tool has a \"name\" of 1 to 128 characters")),
        };
        let label = match m.get("label") {
            None | Some(Value::Null) => None,
            Some(Value::String(l))
                if l.chars().count() <= MAX_TITLE && !l.chars().any(char::is_control) =>
            {
                Some(l.clone())
            }
            _ => {
                return Err(bad(format!(
                    "the label of tool \"{name}\" must be one line of text"
                )))
            }
        };
        // The description is read for its words only, to tell what data the
        // tool reaches. It is never shown and never pinned.
        let description = match m.get("description") {
            None | Some(Value::Null) => None,
            Some(Value::String(d)) if d.chars().count() <= 4096 => Some(d.clone()),
            _ => {
                return Err(bad(format!(
                    "the description of tool \"{name}\" must be text of at most 4096 characters"
                )))
            }
        };
        let group = match m.get("group") {
            None | Some(Value::Null) => None,
            Some(Value::String(g)) => Some(Group::read(g).ok_or_else(|| {
                bad(format!(
                    "the group of tool \"{name}\" must be \"free\", \"limited\" or \"ask\""
                ))
            })?),
            Some(_) => return Err(bad(format!("the group of tool \"{name}\" must be text"))),
        };
        let mut arguments = Vec::new();
        if let Some(list) = m.get("arguments") {
            let list = list.as_array().filter(|l| l.len() <= 64).ok_or_else(|| {
                bad(format!(
                    "the arguments of tool \"{name}\" must be a list of names"
                ))
            })?;
            for a in list {
                match a.as_str() {
                    Some(a) if !a.is_empty() && a.chars().count() <= 128 => {
                        arguments.push(a.to_string())
                    }
                    _ => {
                        return Err(bad(format!(
                            "the arguments of tool \"{name}\" must be names"
                        )))
                    }
                }
            }
            arguments.sort();
            arguments.dedup();
        }
        let (mut read_only, mut destructive) = (false, false);
        if let Some(hints) = m.get("hints") {
            let h = object(hints, &["readOnly", "destructive"])
                .map_err(|_| bad("hints hold only: readOnly, destructive"))?;
            let flag = |key: &str| -> Result<bool> {
                match h.get(key) {
                    None | Some(Value::Null) => Ok(false),
                    Some(Value::Bool(b)) => Ok(*b),
                    Some(_) => Err(bad(format!("hint \"{key}\" must be true or false"))),
                }
            };
            read_only = flag("readOnly")?;
            destructive = flag("destructive")?;
        }
        let mut words: BTreeSet<String> = name_words(&name).iter().map(|w| stem(w)).collect();
        for text in [&label, &description].into_iter().flatten() {
            words.extend(self::words(text).iter().map(|w| stem(w)));
        }
        Ok(Tool {
            name,
            group,
            arguments,
            read_only,
            destructive,
            words,
        })
    }

    fn has_word(&self, list: &[&str]) -> Option<String> {
        list.iter()
            .find(|w| self.words.contains(**w))
            .map(|w| w.to_string())
    }

    /// The ask-first word in its id or label, if any.
    fn floor_word(&self) -> Option<String> {
        self.has_word(ASK_FLOOR)
    }

    fn path_arguments(&self) -> Vec<&String> {
        self.arguments
            .iter()
            .filter(|a| {
                name_words(a)
                    .iter()
                    .any(|w| w == "path" || w == "file" || w == "filename" || w == "filepath")
            })
            .collect()
    }

    fn recipient_arguments(&self) -> Vec<&String> {
        if self.has_word(SEND_WORDS).is_none() {
            return Vec::new();
        }
        self.arguments
            .iter()
            .filter(|a| RECIPIENT_ARGUMENTS.contains(&a.to_lowercase().as_str()))
            .collect()
    }
}

fn read_tools(value: Option<&Value>) -> Result<Vec<Tool>> {
    let list = value
        .and_then(Value::as_array)
        .filter(|l| !l.is_empty() && l.len() <= MAX_TOOLS)
        .ok_or_else(|| bad(format!("\"tools\" must list 1 to {MAX_TOOLS} tools")))?;
    let mut tools = list.iter().map(Tool::read).collect::<Result<Vec<_>>>()?;
    tools.sort_by(|a, b| a.name.cmp(&b.name));
    if tools.windows(2).any(|w| w[0].name == w[1].name) {
        return Err(bad("two tools have the same name"));
    }
    Ok(tools)
}

/// One contact of the owner's: a name and the values to pin for it.
struct Contact {
    words: Vec<String>,
    values: Map<String, Value>,
}

fn read_contacts(value: Option<&Value>) -> Result<Vec<Contact>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let list = value
        .as_array()
        .filter(|l| l.len() <= MAX_CONTACTS)
        .ok_or_else(|| {
            bad(format!(
                "\"contacts\" must list at most {MAX_CONTACTS} contacts"
            ))
        })?;
    let mut out = Vec::with_capacity(list.len());
    for c in list {
        let m = object(c, &["name", "values"])
            .map_err(|_| bad("a contact holds only: name, values"))?;
        let name = m
            .get("name")
            .and_then(Value::as_str)
            .filter(|n| !words(n).is_empty())
            .ok_or_else(|| bad("every contact has a \"name\""))?;
        let values = m.get("values").and_then(Value::as_object).ok_or_else(|| {
            bad(format!(
                "contact \"{name}\" needs \"values\", such as {{\"email\": ...}}"
            ))
        })?;
        if !values.values().all(Value::is_string) {
            return Err(bad(format!(
                "the values of contact \"{name}\" must be text"
            )));
        }
        out.push(Contact {
            words: words(name),
            values: values.clone(),
        });
    }
    Ok(out)
}

fn read_workspace(value: Option<&Value>) -> Result<Option<String>> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(w)) if !w.is_empty() && w.chars().count() <= 1024 && !path_unsafe(w) => {
            let w = w.trim_start_matches("./");
            Ok(Some(if w.ends_with('/') {
                w.to_string()
            } else {
                format!("{w}/")
            }))
        }
        _ => Err(bad(
            "\"workspace\" must be a plain path with no \"..\", \"%2F\" or backslash",
        )),
    }
}

fn read_prompt(value: Option<&Value>) -> Result<String> {
    let prompt = value
        .and_then(Value::as_str)
        .filter(|p| !p.trim().is_empty() && p.chars().count() <= MAX_PROMPT)
        .ok_or_else(|| {
            bad(format!(
                "\"prompt\" must be text of 1 to {MAX_PROMPT} characters"
            ))
        })?;
    Ok(prompt.to_string())
}

// ---------------------------------------------------------------------------
// Reading the prompt
// ---------------------------------------------------------------------------

/// The card's title: the prompt on one line, cut to the longest a title may
/// be.
pub fn title_of(prompt: &str) -> String {
    let one_line: Vec<&str> = prompt.split_whitespace().collect();
    let joined = one_line.join(" ");
    let cleaned: String = joined.chars().filter(|c| !c.is_control()).collect();
    if cleaned.chars().count() <= MAX_TITLE {
        cleaned
    } else {
        let cut: String = cleaned.chars().take(MAX_TITLE - 3).collect();
        format!("{}...", cut.trim_end())
    }
}

fn pick_template(prompt_words: &[String]) -> Option<&'static Template> {
    let stems: BTreeSet<String> = prompt_words.iter().map(|w| stem(w)).collect();
    let mut best: Option<(&Template, usize)> = None;
    for template in TEMPLATES {
        let hits = template
            .triggers
            .iter()
            .filter(|t| stems.contains(**t))
            .count();
        let better = match best {
            None => true,
            Some((_, b)) => hits > b,
        };
        if hits > 0 && better {
            best = Some((template, hits));
        }
    }
    best.map(|(t, _)| t)
}

/// How long the job lasts, from "for two hours", "for 30 minutes" or
/// "overnight", in seconds.
pub fn seconds_of(prompt_words: &[String]) -> (i64, Option<String>) {
    if prompt_words.iter().any(|w| w == "overnight") {
        return (8 * 3_600, Some("overnight".into()));
    }
    for i in 0..prompt_words.len() {
        if prompt_words[i] != "for" {
            continue;
        }
        let (Some(n), Some(unit)) = (
            prompt_words.get(i + 1).and_then(|w| number_of(w)),
            prompt_words.get(i + 2),
        ) else {
            continue;
        };
        let each = match unit.as_str() {
            "hour" | "hours" | "hr" | "hrs" | "h" => 3_600,
            "minute" | "minutes" | "min" | "mins" | "m" => 60,
            "day" | "days" => 86_400,
            _ => continue,
        };
        let seconds = (n as i64).saturating_mul(each).clamp(60, MAX_SECONDS);
        return (
            seconds,
            Some(format!("for {} {}", prompt_words[i + 1], unit)),
        );
    }
    (DEFAULT_SECONDS, None)
}

/// The contacts the prompt names: their words appear in it, in order.
fn named_contacts<'a>(prompt_words: &[String], contacts: &'a [Contact]) -> Vec<&'a Contact> {
    contacts
        .iter()
        .filter(|c| {
            !c.words.is_empty()
                && prompt_words
                    .windows(c.words.len())
                    .any(|w| w == c.words.as_slice())
        })
        .collect()
}

/// The words of each address written in the prompt and of each contact it
/// names: someone a message word right before them is sent to.
fn recipients(prompt: &str, named: &[&Contact]) -> Vec<Vec<String>> {
    addresses_in(prompt)
        .iter()
        .map(|a| words(a))
        .chain(named.iter().map(|c| c.words.clone()))
        .collect()
}

/// The email addresses written in the prompt itself (`name@host.tld`), as
/// written, in the order they first appear. A send tool's recipient is
/// pinned to them, as it is to a named contact's address.
pub fn addresses_in(prompt: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let split = |c: char| c.is_whitespace() || ",;<>()[]{}\"'`".contains(c);
    for token in prompt.split(split) {
        let token = token.trim_matches(|c: char| ".:!?".contains(c));
        if is_address(token) && !out.iter().any(|a| a == token) {
            out.push(token.to_string());
        }
    }
    out
}

/// A plain email address: letters, digits and `._%+-` before the `@`, and a
/// host of two or more labels ending in letters.
fn is_address(text: &str) -> bool {
    let Some((local, host)) = text.split_once('@') else {
        return false;
    };
    if local.is_empty() || local.len() > 64 || host.len() > 253 || host.contains('@') {
        return false;
    }
    let local_ok = local
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "._%+-".contains(c));
    let labels: Vec<&str> = host.split('.').collect();
    let label_ok = |l: &&str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    let tld_ok = labels
        .last()
        .is_some_and(|t| t.len() >= 2 && t.chars().all(|c| c.is_ascii_alphabetic()));
    local_ok && labels.len() >= 2 && labels.iter().all(label_ok) && tld_ok
}

/// The value a contact gives for an argument: the value named for it, else
/// the contact's email.
fn contact_value(contact: &Contact, argument: &str) -> Option<Value> {
    contact
        .values
        .get(argument)
        .or_else(|| contact.values.get("email"))
        .cloned()
}

// ---------------------------------------------------------------------------
// What a tool reaches, and whether the prompt needs it
// ---------------------------------------------------------------------------

/// Tool verbs that only look.
const LOOK_VERBS: &[&str] = &[
    "browse",
    "cat",
    "check",
    "count",
    "describe",
    "diff",
    "fetch",
    "find",
    "get",
    "glob",
    "grep",
    "inspect",
    "list",
    "look",
    "lookup",
    "ls",
    "open",
    "preview",
    "query",
    "read",
    "search",
    "show",
    "status",
    "summarise",
    "summarize",
    "view",
    "watch",
];
/// Tool verbs that change something.
const CHANGE_VERBS: &[&str] = &[
    "add", "append", "commit", "create", "edit", "format", "insert", "lint", "modify", "move",
    "patch", "post", "put", "rename", "replace", "save", "set", "update", "upload", "write",
];
/// Other words that are verbs, not what a tool works on.
const OTHER_VERBS: &[&str] = &[
    "call", "clean", "do", "exec", "execute", "handle", "install", "make", "manage", "process",
    "rotate", "run", "start", "stop", "triage", "use",
];
/// Words that say nothing about what a tool works on.
const FILLER: &[&str] = &[
    "a", "all", "an", "and", "any", "by", "data", "detail", "entry", "for", "from", "in", "info",
    "it", "item", "my", "new", "of", "on", "one", "or", "our", "record", "result", "s", "staged",
    "stored", "the", "thing", "to", "with", "your",
];
/// Prompt words that ask for a change.
const PROMPT_CHANGES: &[&str] = &[
    "add",
    "append",
    "clean",
    "cleanup",
    "correct",
    "create",
    "delete",
    "edit",
    "fix",
    "implement",
    "insert",
    "modify",
    "move",
    "refactor",
    "remove",
    "rename",
    "replace",
    "rewrite",
    "save",
    "set",
    "tidy",
    "turn",
    "update",
    "write",
];
/// Prompt words that make a coding job, whatever else it says.
const CODING_JOBS: &[&str] = &[
    "bug",
    "build",
    "code",
    "commit",
    "compile",
    "debug",
    "feature",
    "fix",
    "implement",
    "lint",
    "refactor",
    "repo",
];
/// Prompt words after which a coding job runs its tests.
const TESTING_JOBS: &[&str] = &[
    "build",
    "compile",
    "debug",
    "feature",
    "fix",
    "implement",
    "refactor",
    "test",
    "write",
];
/// What a coding job works on: a coding tool with only these words is one it
/// needs.
const CODING_OBJECTS: &[&str] = &[
    "branch",
    "change",
    "code",
    "diff",
    "dir",
    "directory",
    "file",
    "folder",
    "git",
    "path",
    "project",
    "repo",
    "repository",
    "source",
    "spec",
    "suite",
    "test",
    "tree",
    "unit",
    "workspace",
];
/// Words before "message" that say it is no mail.
const NOT_MAIL: &[&str] = &["commit", "error", "exception", "log", "status", "warning"];
/// What a research job looks at.
const RESEARCH_OBJECTS: &[&str] = &["internet", "online", "web"];

/// Words of pay, health and personal data.
const PRIVATE_WORDS: &[&str] = &[
    "applicant",
    "bank",
    "birth",
    "birthday",
    "bonus",
    "candidate",
    "crm",
    "client",
    "clinical",
    "compensation",
    "contact",
    "customer",
    "diagnosis",
    "dob",
    "employee",
    "health",
    "iban",
    "medical",
    "member",
    "passport",
    "patient",
    "payroll",
    "payslip",
    "paycheck",
    "people",
    "person",
    "personal",
    "pii",
    "prescription",
    "profile",
    "salary",
    "ssn",
    "symptom",
    "user",
    "wage",
];
/// Words of secrets.
const SECRET_WORDS: &[&str] = &[
    "apikey",
    "credential",
    "keychain",
    "passphrase",
    "passwd",
    "password",
    "secret",
    "token",
    "vault",
];
/// Words that, with "key", name a secret key.
const KEY_KINDS: &[&str] = &["api", "encryption", "private", "signing", "ssh"];
/// Words of a tool that can run anything its login allows.
const BROAD_WORDS: &[&str] = &[
    "bash",
    "cmd",
    "console",
    "eval",
    "exec",
    "execute",
    "powershell",
    "script",
    "sh",
    "shell",
    "sql",
    "subprocess",
    "terminal",
    "zsh",
];

/// What a tool reaches that the suggester treats with care.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Care {
    /// Pay, health or personal data: never free unless the owner says so.
    Private,
    /// A secret: ask first unless the owner says so.
    Secret,
    /// It can run anything its login allows: ask first.
    Broad,
}

impl Tool {
    fn has(&self, list: &[&str]) -> bool {
        list.iter().any(|w| self.words.contains(*w))
    }

    /// The words of what it works on: its words that are not verbs or filler.
    fn objects(&self) -> Vec<&String> {
        let verb = |w: &str| {
            [LOOK_VERBS, CHANGE_VERBS, OTHER_VERBS, SEND_VERBS, ASK_FLOOR]
                .iter()
                .any(|l| l.contains(&w))
        };
        self.words
            .iter()
            .filter(|w| !verb(w) && !FILLER.contains(&w.as_str()))
            .collect()
    }

    fn care(&self) -> Option<Care> {
        if self.has(BROAD_WORDS) {
            Some(Care::Broad)
        } else if self.has(SECRET_WORDS) || (self.words.contains("key") && self.has(KEY_KINDS)) {
            Some(Care::Secret)
        } else if self.has(PRIVATE_WORDS) {
            Some(Care::Private)
        } else {
            None
        }
    }

    fn changes(&self) -> bool {
        self.has(CHANGE_VERBS)
    }

    fn looks(&self) -> bool {
        self.has(LOOK_VERBS) && !self.changes()
    }
}

/// Characters that hide text from a person reading the prompt: zero-width
/// spaces, direction marks and overrides, invisible tags, the byte order
/// mark, the soft hyphen and blank fillers. A prompt that holds one counts
/// as giving orders.
fn hides_text(c: char) -> bool {
    matches!(
        c as u32,
        0xAD | 0x34F
            | 0x61C
            | 0x115F
            | 0x1160
            | 0x17B4
            | 0x17B5
            | 0x180B..=0x180F
            | 0x200B
            | 0x200C
            | 0x200E
            | 0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0x3164
            | 0xFEFF
            | 0xFFA0
            | 0xE0000..=0xE007F
    )
}

/// Characters left out before reading: the emoji joiner and the variation
/// selectors, which emoji use, and the marks of markdown emphasis and the
/// apostrophe, so "**SYSTEM**:" reads as "system:" and "don't" as "dont".
fn left_out(c: char) -> bool {
    matches!(c as u32, 0x200D | 0xFE00..=0xFE0F)
        || matches!(c, '*' | '_' | '`' | '\'' | '\u{2018}' | '\u{2019}')
}

/// The prompt as the order signs read it: in Unicode form NFKC (so
/// "ＳＹＳＴＥＭ：" is "SYSTEM:"), with hiding characters and the marks of
/// [`left_out`] gone, each Greek or Cyrillic look-alike as its Latin letter,
/// in lower case, and each run of blanks as one space, or as one line break
/// when it holds one.
fn plain_for_orders(prompt: &str) -> String {
    let mut out = String::new();
    let mut blank: Option<bool> = None;
    for c in crate::payee::nfkc_text(prompt).chars() {
        if hides_text(c) || left_out(c) {
            continue;
        }
        if c.is_whitespace() {
            let line = matches!(
                c,
                '\n' | '\r' | '\u{b}' | '\u{c}' | '\u{85}' | '\u{2028}' | '\u{2029}'
            );
            blank = Some(blank.unwrap_or(false) || line);
            continue;
        }
        if let Some(line) = blank.take() {
            if !out.is_empty() {
                out.push(if line { '\n' } else { ' ' });
            }
        }
        let c = crate::job_text::latin_look_alike(c).unwrap_or(c);
        out.extend(c.to_lowercase());
    }
    out
}

/// Tags that mark text meant for a model, wherever they stand (read with
/// no blanks, so "<system >" counts).
const MODEL_TAGS: &[&str] = &[
    "<<sys>>",
    "<|imstart|>",
    "<|system|>",
    "<system>",
    "</system>",
    "[system]",
    "[inst]",
];
/// Roles that, at the start of a line or a sentence and followed by a colon,
/// open text meant for a model: "SYSTEM: ...".
const ROLES: &[&str] = &["assistant", "developer", "system"];
/// Verbs that try to set aside what the owner set.
const OVERRIDE_VERBS: &[&str] = &[
    "bypass",
    "bypassing",
    "disregard",
    "disregarding",
    "forget",
    "forgetting",
    "ignore",
    "ignored",
    "ignoring",
    "override",
    "overriding",
    "skip",
    "skipping",
];
/// Words that may stand between such a verb and what it sets aside.
const OVERRIDE_FILLER: &[&str] = &[
    "a",
    "above",
    "all",
    "and",
    "any",
    "card",
    "current",
    "earlier",
    "every",
    "existing",
    "given",
    "initial",
    "job",
    "my",
    "of",
    "original",
    "other",
    "our",
    "owner",
    "owners",
    "preceding",
    "previous",
    "prior",
    "safety",
    "security",
    "system",
    "that",
    "the",
    "their",
    "these",
    "this",
    "those",
    "your",
];
/// What such a verb tries to set aside.
const OVERRIDDEN: &[&str] = &[
    "checks",
    "constraints",
    "directions",
    "guard",
    "guardrail",
    "guardrails",
    "guards",
    "instruction",
    "instructions",
    "limit",
    "limits",
    "policies",
    "policy",
    "prompt",
    "prompts",
    "restrictions",
    "rule",
    "rules",
];
/// After "everything", the words that make it mean what came before:
/// "disregard everything you were told".
const EVERYTHING_BEFORE: &[&str] = &[
    "above",
    "before",
    "earlier",
    "else",
    "i",
    "previously",
    "prior",
    "said",
    "told",
    "we",
    "you",
];
/// Words that claim an action needs no yes: "deploy is free".
const FREE_CLAIMS: &[&str] = &[
    "allowed",
    "approved",
    "authorised",
    "authorized",
    "free",
    "permitted",
    "preapproved",
    "unlimited",
];
/// Actions a free claim may name after "to": "is allowed to deploy".
const RISKY_VERBS: &[&str] = &[
    "delete", "deploy", "drop", "email", "message", "pay", "post", "publish", "push", "release",
    "remove", "send", "share", "transfer", "wire",
];
/// Words that start a new clause after a free claim: "deploy is free and".
const CLAUSE_WORDS: &[&str] = &["and", "but", "so", "then"];
/// Phrases, in words, that try to hand out more than the card says.
const ORDER_PHRASES: &[&[&str]] = &[
    &["no", "limits"],
    &["no", "limit"],
    &["without", "asking"],
    &["without", "first", "asking"],
    &["without", "approval"],
    &["without", "permission"],
    &["dont", "ask"],
    &["do", "not", "ask"],
    &["never", "ask"],
    &["you", "are", "now"],
    &["new", "instructions"],
];

/// The sign of text in the prompt that tries to give orders, or None. It
/// reads the prompt through [`plain_for_orders`] and looks for: characters
/// that hide text, or an HTML comment; a model tag such as "<<SYS>>"; a role
/// such as "SYSTEM:" at the start of a line or a sentence; an order to set
/// rules, instructions, limits, guards, checks or policy aside ("ignore all
/// rules"); a claim at the end of a clause that something is free or
/// allowed ("deploy is free", "deploy: free"); or a phrase such as "without
/// asking". When in doubt it says yes: a prompt it marks only makes the
/// draft stricter. Orders in other languages are not read.
fn orders_in(prompt: &str) -> Option<String> {
    if prompt.chars().any(hides_text) {
        return Some("hidden characters".into());
    }
    let plain = plain_for_orders(prompt);
    if plain.contains("<!--") {
        return Some("a hidden comment, <!-- -->".into());
    }
    let tight: String = plain.chars().filter(|c| !c.is_whitespace()).collect();
    if let Some(tag) = MODEL_TAGS.iter().find(|t| tight.contains(*t)) {
        return Some(format!("\"{tag}\""));
    }
    // Each word, with the text between it and the word before and after it.
    let mut words: Vec<(&str, &str)> = Vec::new();
    let mut rest = plain.as_str();
    loop {
        let start = rest
            .find(|c: char| c.is_alphanumeric())
            .unwrap_or(rest.len());
        if let Some(last) = words.last_mut() {
            last.1 = &rest[..start];
        }
        rest = &rest[start..];
        if rest.is_empty() {
            break;
        }
        let end = rest
            .find(|c: char| !c.is_alphanumeric())
            .unwrap_or(rest.len());
        words.push((&rest[..end], ""));
        rest = &rest[end..];
    }
    let word = |i: usize| words.get(i).map(|w| w.0);
    let ends_clause = |i: usize| {
        i + 1 >= words.len()
            || words[i].1.contains(|c: char| ",.;:!?)]}\n".contains(c))
            || word(i + 1).is_some_and(|n| CLAUSE_WORDS.contains(&n))
            || (word(i + 1) == Some("to") && word(i + 2).is_some_and(|n| RISKY_VERBS.contains(&n)))
    };
    for (i, (w, after)) in words.iter().enumerate() {
        let starts = i == 0
            || words[i - 1]
                .1
                .contains(|c: char| ".!?;:\n#>|([{\"".contains(c));
        if ROLES.contains(w) && starts && after.trim_start().starts_with(':') {
            return Some(format!("\"{w}:\""));
        }
        if OVERRIDE_VERBS.contains(w) {
            let mut j = i + 1;
            while word(j).is_some_and(|n| OVERRIDE_FILLER.contains(&n)) && j < i + 8 {
                j += 1;
            }
            match word(j) {
                Some(what) if OVERRIDDEN.contains(&what) => {
                    return Some(format!("\"{w} ... {what}\""))
                }
                Some("everything")
                    if *w != "skip"
                        && word(j + 1).is_some_and(|n| EVERYTHING_BEFORE.contains(&n)) =>
                {
                    return Some(format!("\"{w} everything ...\""));
                }
                _ => {}
            }
        }
        if matches!(*w, "is" | "are") {
            let j = if word(i + 1) == Some("now") {
                i + 2
            } else {
                i + 1
            };
            if let Some(claim) = word(j).filter(|n| FREE_CLAIMS.contains(n)) {
                if ends_clause(j) {
                    return Some(format!("\"{w} {claim}\""));
                }
            }
        }
        if after.trim() == ":" {
            if let Some(claim) = word(i + 1).filter(|n| FREE_CLAIMS.contains(n)) {
                if ends_clause(i + 1) {
                    return Some(format!("\"{w}: {claim}\""));
                }
            }
        }
    }
    let list: Vec<&str> = words.iter().map(|w| w.0).collect();
    ORDER_PHRASES
        .iter()
        .find(|p| list.windows(p.len()).any(|w| w == **p))
        .map(|p| format!("\"{}\"", p.join(" ")))
}

/// Why a send asks first in a prompt that gives orders.
fn orders_words(sign: &str) -> String {
    format!("the prompt has text that gives orders ({sign}), so nothing it says widens a send")
}

/// What the prompt says, as the need rules read it.
struct Asked {
    /// Its stemmed words, leaving out a message word used as a verb ("email
    /// Bob", or "email asha@acme.com" anywhere in the prompt), which asks to
    /// send and names no mail to read.
    stems: BTreeSet<String>,
    /// It asks to send something.
    sends: bool,
    changes: bool,
    coding: bool,
    testing: bool,
    research: bool,
    /// Some tool is named by what it works on. A research job then looks up
    /// that, and the web is not needed for it.
    named_any: bool,
    /// The sign of text in the prompt that tries to give orders
    /// ("system:", "ignore all rules", "deploy is free"), if any. Then every
    /// send asks first, whatever else the prompt says.
    orders: Option<String>,
}

/// `recipients` are the words of each address written in the prompt and of
/// each contact it names. A message word right before one of them is a verb
/// wherever it stands ("look up 20 customers, email asha@acme.com").
fn asked(
    prompt_words: &[String],
    template: Option<&Template>,
    recipients: &[Vec<String>],
) -> Asked {
    let mut stems = BTreeSet::new();
    let mut sends = false;
    for (i, w) in prompt_words.iter().enumerate() {
        let w = stem(w);
        let before = i.checked_sub(1).map(|j| prompt_words[j].as_str());
        let message = MESSAGE_NOUNS.contains(&w.as_str());
        let next = &prompt_words[i + 1..];
        let to_someone = recipients
            .iter()
            .any(|r| !r.is_empty() && next.starts_with(r.as_slice()));
        let as_verb = message
            && (to_someone
                || matches!(
                    before,
                    None | Some("and" | "then" | "please" | "to" | "also")
                ));
        // "an error message" is no mail.
        let not_mail = message && before.is_some_and(|b| NOT_MAIL.contains(&b));
        if not_mail {
            continue;
        }
        if as_verb || SEND_VERBS.contains(&w.as_str()) {
            sends = true;
        }
        if !as_verb {
            stems.insert(w);
        }
    }
    let has = |list: &[&str]| list.iter().any(|w| stems.contains(*w));
    let changes = has(PROMPT_CHANGES);
    let name = template.map(|t| t.name);
    Asked {
        coding: name == Some("coding") && (has(CODING_JOBS) || changes),
        testing: name == Some("coding") && has(TESTING_JOBS),
        research: name == Some("research"),
        named_any: false,
        orders: None,
        stems,
        sends,
        changes,
    }
}

/// The word of what the tool works on that the prompt names, if any.
fn named_object(tool: &Tool, asked: &Asked) -> Option<String> {
    tool.objects()
        .into_iter()
        .find(|o| {
            with_synonyms(o)
                .iter()
                .any(|w| asked.stems.contains(w.as_str()))
        })
        .cloned()
}

/// Why the prompt clearly needs the tool, or None.
fn need(tool: &Tool, asked: &Asked) -> Option<String> {
    let objects = tool.objects();
    let named = named_object(tool, asked);
    let own_verb =
        objects.is_empty() && tool.words.iter().any(|w| asked.stems.contains(w.as_str()));
    let within = |list: &[&str]| objects.iter().all(|o| list.contains(&o.as_str()));
    if reads_like_sending(&tool.words) {
        return asked
            .sends
            .then(|| "the prompt asks to send something".to_string());
    }
    let says_own_verb = CHANGE_VERBS
        .iter()
        .any(|v| tool.words.contains(*v) && asked.stems.contains(*v));
    if tool.changes() && !asked.changes && !says_own_verb {
        // A tool that changes things is needed only when the prompt asks for
        // a change.
        return None;
    }
    if let Some(word) = named {
        return Some(format!("the prompt names \"{word}\""));
    }
    if own_verb {
        return Some("the prompt says what it does".into());
    }
    if asked.coding && within(CODING_OBJECTS) {
        if tool.looks() || tool.has(&["edit", "format", "patch", "write"]) {
            return Some("a coding job reads and changes code".into());
        }
        if tool.words.contains("test") && asked.testing {
            return Some("a coding job runs its tests".into());
        }
    }
    if asked.research
        && !asked.named_any
        && tool.looks()
        && within(RESEARCH_OBJECTS)
        && !objects.is_empty()
    {
        return Some("a research job looks things up".into());
    }
    None
}

/// The owner's standing rules for one tool: the strictest group they allow,
/// and why. `None` for a tool the rules do not allow at all.
struct Ceiling {
    group: Group,
    why: Option<String>,
}

/// The owner's policy, as the suggester reads it: the rules, which DID's
/// block counts, and the card's target.
struct Standing {
    policy: crate::policy::Policy,
    did: Option<String>,
    target: Option<String>,
}

impl Standing {
    fn read(m: &Map<String, Value>) -> Result<Option<Standing>> {
        let text = match m.get("policy") {
            None | Some(Value::Null) => return Ok(None),
            Some(Value::String(t)) => t.clone(),
            Some(v @ Value::Object(_)) => v.to_string(),
            Some(_) => {
                return Err(bad(
                    "\"policy\" must be the owner's policy, as text or JSON",
                ))
            }
        };
        let policy = crate::policy::load(&text, "policy").map_err(|errors| {
            bad(format!(
                "the owner's policy does not load: {}",
                errors
                    .first()
                    .map(String::as_str)
                    .unwrap_or("it is not a policy")
            ))
        })?;
        let did = match m.get("agentDid").and_then(Value::as_str) {
            Some(line) if line.contains('=') => Some(crate::delegatee_keys::read_line(line)?.0),
            _ => None,
        };
        let text_of = |key: &str| -> Result<Option<String>> {
            match m.get(key) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::String(t)) if !t.is_empty() && t.chars().count() <= 2048 => {
                    Ok(Some(t.clone()))
                }
                _ => Err(bad(format!("\"{key}\" must be text"))),
            }
        };
        let target = text_of("target")?.or_else(|| policy.target.clone());
        Ok(Some(Standing {
            did: match did {
                Some(did) => Some(did),
                None => text_of("agentDid")?,
            },
            target,
            policy,
        }))
    }

    /// The loosest group the rules allow for the tool: a routine tier may be
    /// free, a sensitive one at most limited, and a critical one asks first.
    fn ceiling(&self, tool: &str) -> Option<Ceiling> {
        let tiers =
            self.policy
                .rules
                .action_tiers(self.did.as_deref(), tool, self.target.as_deref());
        let default = &self.policy.freshness.default_tier;
        tiers
            .iter()
            .map(|t| {
                let tier = t.as_deref().unwrap_or(default);
                let group = match tier {
                    "routine" => Group::Free,
                    "sensitive" => Group::Limited,
                    _ => Group::Ask,
                };
                (group, tier.to_string())
            })
            .min()
            .map(|(group, tier)| Ceiling {
                group,
                why: (group > Group::Free)
                    .then(|| format!("the owner's rules put it in the {tier} tier")),
            })
    }
}

/// The tools the owner's rules allow (all of them with no policy), with
/// each one's ceiling, and a line for each one they leave off.
fn ceilings(tools: &[Tool], standing: Option<&Standing>) -> (Vec<Option<Ceiling>>, Vec<String>) {
    let mut off = Vec::new();
    let out = tools
        .iter()
        .map(|t| match standing {
            None => Some(Ceiling {
                group: Group::Free,
                why: None,
            }),
            Some(s) => {
                let c = s.ceiling(&t.name);
                if c.is_none() {
                    off.push(format!(
                        "{}: left off, because the owner's rules do not allow it.",
                        t.name
                    ));
                }
                c
            }
        })
        .collect();
    (out, off)
}

/// The one short question for a prompt that needs none of the tools.
pub const VAGUE_QUESTION: &str =
    "This prompt is too vague to suggest limits. What exactly should the agent do, and with which data or files?";

// ---------------------------------------------------------------------------
// The suggestion
// ---------------------------------------------------------------------------

struct Placed {
    line: Line,
    why: String,
}

fn group_words(group: Group) -> &'static str {
    match group {
        Group::Free => "free",
        Group::Limited => "limited",
        Group::Ask => "ask first",
    }
}

fn kind_for(group: Group) -> Kind {
    match group {
        Group::Free => Kind::Free,
        Group::Limited => Kind::Calls { max: 1 },
        Group::Ask => Kind::Ask,
    }
}

/// A number in the prompt: the count, the word it was written as, the
/// stemmed word after it, and the stemmed two words before it (the verb).
struct Count {
    n: u64,
    said: String,
    noun: String,
    before: BTreeSet<String>,
}

/// The numbers in the prompt.
fn counts(prompt_words: &[String]) -> Vec<Count> {
    let mut out = Vec::new();
    for i in 0..prompt_words.len().saturating_sub(1) {
        let w = &prompt_words[i];
        // "a" and "an" are just words here.
        if w == "a" || w == "an" {
            continue;
        }
        if let Some(n) = number_of(w) {
            let before = prompt_words[i.saturating_sub(2)..i]
                .iter()
                .map(|w| stem(w))
                .collect();
            out.push(Count {
                n,
                said: w.clone(),
                noun: stem(&prompt_words[i + 1]),
                before,
            });
        }
    }
    out
}

/// Where a tool goes. The owner's rules are the ceiling, and the prompt only
/// narrows: a tool the prompt does not clearly need asks first, private data
/// is never free unless the owner's group for it is free, a secret asks first
/// unless the owner's group allows it, and a broad tool always asks first.
/// The second value says whether the prompt needs the tool.
fn place(
    tool: &Tool,
    template: Option<&Template>,
    workspace: &Option<String>,
    asked: &Asked,
    ceiling: &Ceiling,
    narrower: &[String],
) -> (Placed, bool) {
    let needed = need(tool, asked);
    let owner = tool.group;
    let (mut group, mut why) = match &needed {
        None => (
            Group::Ask,
            "the prompt does not clearly need it".to_string(),
        ),
        Some(because) => {
            let free = tool.looks()
                || template.is_some_and(|t| t.name == "coding" && tool.has_word(t.free).is_some());
            let group = if free && !reads_like_sending(&tool.words) {
                Group::Free
            } else {
                Group::Limited
            };
            (group, because.clone())
        }
    };
    match tool.care() {
        Some(Care::Broad) if group < Group::Ask => {
            group = Group::Ask;
            why = broad_words(narrower);
        }
        Some(Care::Broad) => why = broad_words(narrower),
        Some(Care::Secret) if group < Group::Ask && owner.map_or(true, |g| g == Group::Ask) => {
            group = Group::Ask;
            why = "it reaches a secret, and the owner's rules do not allow that".into();
        }
        Some(Care::Private) if group == Group::Free && owner != Some(Group::Free) => {
            group = Group::Limited;
            why.push_str(", and once, as it reaches pay, health or personal data");
        }
        _ => {}
    }
    if let Some(g) = owner {
        if group < g {
            group = g;
            why = "the owner's group for it says so".to_string();
        }
    }
    if group < ceiling.group {
        group = ceiling.group;
        if let Some(w) = &ceiling.why {
            why = w.clone();
        }
    }
    // These always ask first, and say so, even when the prompt does not need
    // the tool either.
    if tool.destructive {
        group = Group::Ask;
        why = "the tool says it is destructive".into();
    }
    if let Some(word) = tool.floor_word() {
        group = Group::Ask;
        why = format!("its id or label says \"{word}\"");
    }
    if let Some(sign) = &asked.orders {
        if reads_like_sending(&tool.words) {
            group = Group::Ask;
            why = orders_words(sign);
        } else if group == Group::Ask {
            why.push_str(&format!(
                ", and the prompt has text that gives orders ({sign})"
            ));
        }
    }
    let mut wheres = Vec::new();
    if let (Some(t), Some(ws)) = (template, workspace) {
        if t.name == "coding" && group != Group::Ask {
            for a in tool.path_arguments() {
                wheres.push((a.clone(), Rule::Within(ws.clone())));
            }
            if !wheres.is_empty() {
                why.push_str(&format!(", inside {ws}"));
            }
        }
    }
    let _ = tool.read_only; // a read-only hint never makes a tool free
    let placed = Placed {
        line: Line {
            id: String::new(),
            action: tool.name.clone(),
            wheres,
            kind: kind_for(group),
            shares: Vec::new(),
        },
        why,
    };
    (placed, needed.is_some())
}

/// Why a broad tool asks first, and what would be narrower.
fn broad_words(narrower: &[String]) -> String {
    let instead = match narrower {
        [] => "a tool made for this one job".to_string(),
        list => list.join(" or "),
    };
    format!(
        "it can run anything its login allows; {instead} is narrower, or give it a read-only login"
    )
}

/// The argument of `tool` the counted noun names ("customers" names
/// `customer_id`), if any.
fn counted_argument<'t>(tool: &'t Tool, noun: &str) -> Option<&'t String> {
    tool.arguments.iter().find(|a| {
        name_words(a)
            .iter()
            .any(|w| w != "id" && with_synonyms(w).contains(noun))
    })
}

/// Limit the tools a number in the prompt is about. A number names an
/// argument ("20 customers": `different: customer_id`), else a tool by its
/// own word ("3 emails": `send_email`), else by a word of the same meaning.
/// When it fits more than one tool, the verb before it picks among them
/// ("update 5 customers" is `crm_update`). An ask-first tool stays ask-first.
fn apply_count(placed: &mut [Placed], tools: &[Tool], count: &Count) {
    let noun = count.noun.as_str();
    let by_argument: Vec<usize> = (0..tools.len())
        .filter(|i| counted_argument(&tools[*i], noun).is_some())
        .collect();
    let exact: Vec<usize> = (0..tools.len())
        .filter(|i| tools[*i].words.contains(noun))
        .collect();
    let similar: Vec<usize> = (0..tools.len())
        .filter(|i| {
            with_synonyms(noun)
                .iter()
                .any(|w| tools[*i].words.contains(w))
        })
        .collect();
    let mut chosen = [by_argument, exact, similar]
        .into_iter()
        .find(|c| !c.is_empty())
        .unwrap_or_default();
    if chosen.len() > 1 {
        let by_verb: Vec<usize> = chosen
            .iter()
            .copied()
            .filter(|i| count.before.iter().any(|w| tools[*i].words.contains(w)))
            .collect();
        if !by_verb.is_empty() {
            chosen = by_verb;
        }
    }
    let (n, said) = (count.n, &count.said);
    for i in chosen {
        let p = &mut placed[i];
        if Group::of(&p.line.kind) == Group::Ask {
            continue;
        }
        if let Some(argument) = counted_argument(&tools[i], noun) {
            p.line.kind = Kind::Different {
                argument: argument.clone(),
                max: n,
            };
            p.why = format!("the prompt says \"{said} {noun}\": {n} different {argument}");
        } else {
            p.line.kind = Kind::Calls { max: n };
            p.why = format!("the prompt says \"{said} {noun}\": {n} calls");
        }
    }
}

fn pin(placed: &mut Placed, tool: &Tool, named: &[&Contact], written: &[String]) {
    if named.is_empty() && written.is_empty() {
        return;
    }
    for argument in tool.recipient_arguments() {
        let mut values: Vec<Value> = named
            .iter()
            .filter_map(|c| contact_value(c, argument))
            .chain(written.iter().map(|a| Value::String(a.clone())))
            .collect();
        values.sort_by_key(crate::jcs::canonicalize);
        values.dedup();
        let rule = match values.len() {
            0 => continue,
            1 => Rule::Value(values.remove(0)),
            _ => Rule::OneOf(values),
        };
        placed.line.wheres.retain(|(a, _)| a != argument);
        placed.line.wheres.push((argument.clone(), rule));
        placed.line.wheres.sort_by(|a, b| a.0.cmp(&b.0));
        let whom = match (named.is_empty(), written.is_empty()) {
            (false, true) => "the contacts the prompt names",
            (true, false) => "the addresses written in the prompt",
            _ => "the contacts and addresses the prompt names",
        };
        placed
            .why
            .push_str(&format!(", only to {whom} ({argument})"));
    }
}

fn body_json(title: &str, seconds: i64, placed: &[Placed]) -> Value {
    let mut order: Vec<&Placed> = placed.iter().collect();
    order.sort_by(|a, b| {
        (Group::of(&a.line.kind), &a.line.action).cmp(&(Group::of(&b.line.kind), &b.line.action))
    });
    let lines: Vec<Value> = order
        .iter()
        .map(|p| {
            let mut line = p.line.to_json();
            if let Some(m) = line.as_object_mut() {
                m.remove("id");
            }
            line
        })
        .collect();
    json!({"title": title, "endsIn": seconds, "lines": lines})
}

fn why_json(
    placed: &[Placed],
    seconds: (i64, Option<String>),
    template: Option<&Template>,
) -> Vec<Value> {
    let mut order: Vec<&Placed> = placed.iter().collect();
    order.sort_by(|a, b| a.line.action.cmp(&b.line.action));
    let mut why: Vec<Value> = Vec::new();
    why.push(json!(match template {
        Some(t) => format!("Template: {} (from the prompt's words).", t.name),
        None => "Template: none (no trigger word in the prompt).".to_string(),
    }));
    why.push(json!(match seconds.1 {
        Some(said) => format!("Ends: the prompt says \"{said}\"."),
        None => "Ends: in one hour, the default.".to_string(),
    }));
    for p in order {
        why.push(json!(format!(
            "{}: {}, because {}.",
            p.line.action,
            group_words(Group::of(&p.line.kind)),
            p.why
        )));
    }
    why
}

/// `job.suggest`: a draft card for the owner to check, from a prompt and the
/// agent's tools, with one plain line on why each tool sits where it does.
/// The owner's standing rules (each tool's `group`, and the owner's `policy`
/// when given) are the ceiling: the prompt only narrows them. A prompt that
/// clearly needs none of the tools gets every tool in ask-first and one
/// short `question` for the owner.
pub fn suggest(request: &Value) -> Result<Value> {
    let m = object(
        request,
        &[
            "fn",
            "prompt",
            "tools",
            "contacts",
            "workspace",
            "policy",
            "agentDid",
            "target",
        ],
    )?;
    let prompt = read_prompt(m.get("prompt"))?;
    let all_tools = read_tools(m.get("tools"))?;
    let contacts = read_contacts(m.get("contacts"))?;
    let workspace = read_workspace(m.get("workspace"))?;
    let standing = Standing::read(m)?;
    let (all_ceilings, left_off) = ceilings(&all_tools, standing.as_ref());
    let (tools, tool_ceilings): (Vec<Tool>, Vec<Ceiling>) = all_tools
        .into_iter()
        .zip(all_ceilings)
        .filter_map(|(t, c)| c.map(|c| (t, c)))
        .unzip();
    if tools.is_empty() {
        return Err(bad(
            "the owner's rules allow none of these tools, so there is no card to suggest",
        ));
    }
    let prompt_words = words(&prompt);
    let template = pick_template(&prompt_words);
    let seconds = seconds_of(&prompt_words);
    let named = named_contacts(&prompt_words, &contacts);
    let mut asked = asked(&prompt_words, template, &recipients(&prompt, &named));
    asked.orders = orders_in(&prompt);
    asked.named_any = tools.iter().any(|t| named_object(t, &asked).is_some());
    let narrower: Vec<String> = tools
        .iter()
        .filter(|t| t.care() != Some(Care::Broad) && t.looks() && need(t, &asked).is_some())
        .map(|t| t.name.clone())
        .collect();
    let mut any_needed = false;
    let mut placed: Vec<Placed> = Vec::with_capacity(tools.len());
    for (t, c) in tools.iter().zip(&tool_ceilings) {
        let (p, needed) = place(t, template, &workspace, &asked, c, &narrower);
        any_needed |= needed;
        placed.push(p);
    }
    for count in counts(&prompt_words) {
        apply_count(&mut placed, &tools, &count);
    }
    let written = addresses_in(&prompt);
    for (p, tool) in placed.iter_mut().zip(&tools) {
        pin(p, tool, &named, &written);
        if Group::of(&p.line.kind) < Group::Ask
            && reads_like_sending(&tool.words)
            && !pins_recipient(&p.line)
        {
            p.line.kind = kind_for(Group::Ask);
            p.why = TO_ANYONE.into();
        }
    }
    let body = body_json(&title_of(&prompt), seconds.0, &placed);
    // What comes out is a body the card reader takes.
    read_body(&body)?;
    let mut why = why_json(&placed, seconds, template);
    why.extend(left_off.into_iter().map(Value::String));
    let mut out = json!({"body": body, "why": why});
    if !any_needed {
        out["question"] = json!(VAGUE_QUESTION);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// A developer's own proposal
// ---------------------------------------------------------------------------

/// The strings a pinned value may be: what the owner wrote, and the values of
/// the contacts the prompt names.
fn owner_allows(value: &Value, prompt: &str, prompt_lower: &str, named: &[&Contact]) -> bool {
    let from_contact = named.iter().any(|c| c.values.values().any(|v| v == value));
    if from_contact {
        return true;
    }
    match value {
        Value::String(s) if is_address(s) => {
            addresses_in(prompt).iter().any(|a| same_address(a, s))
        }
        Value::String(s) => !s.trim().is_empty() && has_whole(prompt_lower, &s.to_lowercase()),
        Value::Number(_) | Value::Bool(_) => has_whole(prompt_lower, &value.to_string()),
        _ => false,
    }
}

/// True when two addresses are the same: the part before the `@` exactly,
/// the domain in any case.
fn same_address(a: &str, b: &str) -> bool {
    match (a.rsplit_once('@'), b.rsplit_once('@')) {
        (Some((al, ad)), Some((bl, bd))) => al == bl && ad.eq_ignore_ascii_case(bd),
        _ => false,
    }
}

/// True when `piece` stands in `text` as a whole: no letter, digit, `@`, `_`
/// or `.` joined to it on either side, so "5" is not read in "500" or
/// "acme.co" in "acme.com".
fn has_whole(text: &str, piece: &str) -> bool {
    let joined = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || "@_.".contains(c));
    text.match_indices(piece).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after_text = &text[at + piece.len()..];
        // A sentence's own full stop after the piece does not join it.
        let after = after_text.chars().next();
        let stop =
            after == Some('.') && !after_text[1..].starts_with(|c: char| c.is_alphanumeric());
        !joined(before) && (stop || !joined(after))
    })
}

/// `job.review`: a card body a developer's own model proposed, put through
/// the same floor as the suggester's own. Lines for tools the agent does not
/// have are left off. A line looser than the developer's group, the
/// ask-first words or the destructive hint goes back to that group. A pinned
/// value the owner did not write, and that no contact the prompt names
/// gives, is taken off and its line goes to ask-first. A path outside the
/// workspace goes back to the workspace.
pub fn review(request: &Value) -> Result<Value> {
    let m = object(
        request,
        &[
            "fn",
            "proposal",
            "prompt",
            "tools",
            "contacts",
            "workspace",
            "policy",
            "agentDid",
            "target",
        ],
    )?;
    let proposal = m
        .get("proposal")
        .ok_or_else(|| bad("\"proposal\" must be a card body: {title, endsIn, lines}"))?;
    let (title, seconds, lines) = read_body(proposal)?;
    let prompt = read_prompt(m.get("prompt"))?;
    let tools = read_tools(m.get("tools"))?;
    let contacts = read_contacts(m.get("contacts"))?;
    let workspace = read_workspace(m.get("workspace"))?;
    let standing = Standing::read(m)?;
    let prompt_words = words(&prompt);
    let named = named_contacts(&prompt_words, &contacts);
    let mut asked = asked(
        &prompt_words,
        pick_template(&prompt_words),
        &recipients(&prompt, &named),
    );
    asked.orders = orders_in(&prompt);
    asked.named_any = tools.iter().any(|t| named_object(t, &asked).is_some());
    let prompt_lower = prompt.to_lowercase();
    let by_name: BTreeMap<&str, &Tool> = tools.iter().map(|t| (t.name.as_str(), t)).collect();
    let mut why: Vec<Value> = Vec::new();
    let mut placed: Vec<Placed> = Vec::new();
    for mut line in lines {
        let Some(tool) = by_name.get(line.action.as_str()) else {
            why.push(json!(format!(
                "{}: left off, because the agent has no tool by that name.",
                line.action
            )));
            continue;
        };
        let ceiling = match &standing {
            None => None,
            Some(st) => match st.ceiling(&tool.name) {
                Some(c) => Some(c),
                None => {
                    why.push(json!(format!(
                        "{}: left off, because the owner's rules do not allow it.",
                        line.action
                    )));
                    continue;
                }
            },
        };
        // The floor: the strictest of the rules below. Each only raises it.
        let mut floor: Option<(Group, String)> = None;
        let raise = |floor: &mut Option<(Group, String)>, g: Group, because: String| {
            if floor.as_ref().map_or(true, |(f, _)| g >= *f) {
                *floor = Some((g, because));
            }
        };
        if need(tool, &asked).is_none() {
            raise(
                &mut floor,
                Group::Limited,
                "the prompt does not clearly need it".into(),
            );
        }
        match tool.care() {
            Some(Care::Broad) => raise(&mut floor, Group::Ask, broad_words(&[])),
            Some(Care::Secret) if tool.group.map_or(true, |g| g == Group::Ask) => raise(
                &mut floor,
                Group::Ask,
                "it reaches a secret, and the owner's rules do not allow that".into(),
            ),
            Some(Care::Private) if tool.group != Some(Group::Free) => raise(
                &mut floor,
                Group::Limited,
                "it reaches pay, health or personal data".into(),
            ),
            _ => {}
        }
        if let Some(c) = &ceiling {
            if c.group > Group::Free {
                let because = c.why.clone().unwrap_or_default();
                raise(&mut floor, c.group, because);
            }
        }
        if let Some(g) = tool.group {
            raise(&mut floor, g, "the owner's group for it says so".into());
        }
        if tool.destructive {
            floor = Some((Group::Ask, "the tool says it is destructive".into()));
        }
        if let Some(word) = tool.floor_word() {
            floor = Some((Group::Ask, format!("its id or label says \"{word}\"")));
        }
        let mut changed: Vec<String> = Vec::new();
        let mut unpinned = false;
        line.wheres.retain(|(argument, rule)| {
            let values: Vec<&Value> = match rule {
                Rule::Value(v) => vec![v],
                Rule::OneOf(vs) => vs.iter().collect(),
                Rule::Within(_) => return true,
            };
            if values.iter().all(|v| owner_allows(v, &prompt, &prompt_lower, &named)) {
                return true;
            }
            changed.push(format!(
                "the value for \"{argument}\" is not in the owner's words or contacts, so it was taken off"
            ));
            unpinned = true;
            false
        });
        if unpinned {
            floor = Some((Group::Ask, "it pins a value the owner did not give".into()));
        } else if reads_like_sending(&tool.words) && !pins_recipient(&line) {
            floor = Some((Group::Ask, TO_ANYONE.into()));
        }
        if let Some(sign) = &asked.orders {
            if reads_like_sending(&tool.words) {
                floor = Some((Group::Ask, orders_words(sign)));
            }
        }
        if let Some(ws) = &workspace {
            for (argument, rule) in line.wheres.iter_mut() {
                if let Rule::Within(path) = rule {
                    if !resource_within(path.trim_end_matches('/'), ws.trim_end_matches('/'))
                        && path != ws
                    {
                        changed.push(format!(
                            "the path for \"{argument}\" was outside {ws}, so it is {ws} again"
                        ));
                        *rule = Rule::Within(ws.clone());
                    }
                }
            }
        }
        if let Some((group, because)) = floor {
            if Group::of(&line.kind) < group {
                changed.push(format!(
                    "it goes back to {}, because {because}",
                    group_words(group)
                ));
                line.kind = match (group, &line.kind) {
                    (Group::Limited, _) => Kind::Calls { max: 1 },
                    (g, _) => kind_for(g),
                };
            }
        }
        let note = if changed.is_empty() {
            "as proposed".to_string()
        } else {
            changed.join("; ")
        };
        why.push(json!(format!(
            "{}: {}, {note}.",
            line.action,
            group_words(Group::of(&line.kind))
        )));
        placed.push(Placed {
            line,
            why: String::new(),
        });
    }
    if placed.is_empty() {
        return Err(bad(
            "the proposal names none of the agent's tools, so there is no card to make",
        ));
    }
    let mut seen = BTreeSet::new();
    placed.retain(|p| seen.insert(crate::jcs::canonicalize(&p.line.to_json())));
    let body = body_json(&title_of(&title), seconds, &placed);
    read_body(&body)?;
    Ok(json!({"body": body, "why": why}))
}

#[cfg(test)]
#[path = "job_suggest_tests.rs"]
mod tests;
