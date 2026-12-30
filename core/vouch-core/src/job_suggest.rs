//! The job card suggester: a person's prompt and the agent's tools in, a card
//! body out. No model, no random number, no clock: the same prompt and tools
//! give the same bytes, in every language.
//!
//! The steps, in order:
//!
//! 1. The tools are sorted by name, so the order they come in never matters.
//! 2. A template is picked by trigger words (coding, research, inbox, data
//!    clean-up). Words are the prompt after Unicode lower-casing, split at
//!    anything that is not a letter or a digit.
//! 3. Each tool is placed: the developer's own group if set, else the
//!    template's, else limited to one call. A hint only ever moves a tool to a
//!    stricter group.
//! 4. Numbers in the prompt ("20 customers") limit the tool whose argument or
//!    name the next word names.
//! 5. A contact named in the prompt pins its value on a send tool's
//!    recipient argument, and so does an email address written in the prompt
//!    itself. A value comes only from the owner's contacts or the owner's own
//!    words.
//! 6. A tool whose id or label reads like deleting, deploying, publishing or
//!    moving money is put in ask-first. This is a floor for the suggestion,
//!    never a guarantee: the owner reads the card before signing it.
//! 7. The end time comes from the prompt ("for two hours"), else one hour, at
//!    most 24.
//!
//! [`review`] puts a card a developer's own model proposed through the same
//! floor: anything it loosens past the developer's groups, the ask-first
//! words, the hints, the owner's own values or the workspace is put back.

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
    &["email", "mail", "message"],
    &["customer", "client"],
    &["file", "document", "doc"],
    &["lookup", "look", "find", "search"],
    &["delete", "remove"],
    &["ticket", "issue"],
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
const TO_ANYONE: &str = "a send with no recipient the owner gave, so it could go to anyone";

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
        let m = object(value, &["name", "label", "group", "arguments", "hints"])
            .map_err(|_| bad("a tool holds only: name, label, group, arguments, hints"))?;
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
        if let Some(label) = &label {
            words.extend(self::words(label).iter().map(|w| stem(w)));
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

fn place(tool: &Tool, template: Option<&Template>, workspace: &Option<String>) -> Placed {
    let (mut group, mut why) = match (tool.group, template) {
        (Some(g), _) => (g, "the developer's group".to_string()),
        (None, Some(t)) if tool.has_word(t.free).is_some() => {
            (Group::Free, format!("the {} template", t.name))
        }
        _ => (
            Group::Limited,
            "the default: one call for a tool the prompt does not cover".to_string(),
        ),
    };
    if tool.destructive && group < Group::Ask {
        group = Group::Ask;
        why = "the tool says it is destructive".into();
    }
    if let Some(word) = tool.floor_word() {
        if group < Group::Ask {
            group = Group::Ask;
            why = format!("its id or label says \"{word}\"");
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
    Placed {
        line: Line {
            id: String::new(),
            action: tool.name.clone(),
            wheres,
            kind: kind_for(group),
            shares: Vec::new(),
        },
        why,
    }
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
            "{}: {}, because of {}.",
            p.line.action,
            group_words(Group::of(&p.line.kind)),
            p.why
        )));
    }
    why
}

/// `job.suggest`: the card body for a prompt and the agent's tools, and one
/// plain line on why each tool sits where it does.
pub fn suggest(request: &Value) -> Result<Value> {
    let m = object(request, &["fn", "prompt", "tools", "contacts", "workspace"])?;
    let prompt = read_prompt(m.get("prompt"))?;
    let tools = read_tools(m.get("tools"))?;
    let contacts = read_contacts(m.get("contacts"))?;
    let workspace = read_workspace(m.get("workspace"))?;
    let prompt_words = words(&prompt);
    let template = pick_template(&prompt_words);
    let seconds = seconds_of(&prompt_words);
    let named = named_contacts(&prompt_words, &contacts);
    let mut placed: Vec<Placed> = tools
        .iter()
        .map(|t| place(t, template, &workspace))
        .collect();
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
    Ok(json!({"body": body, "why": why_json(&placed, seconds, template)}))
}

// ---------------------------------------------------------------------------
// A developer's own proposal
// ---------------------------------------------------------------------------

/// The strings a pinned value may be: what the owner wrote, and the values of
/// the contacts the prompt names.
fn owner_allows(value: &Value, prompt_lower: &str, named: &[&Contact]) -> bool {
    let from_contact = named.iter().any(|c| c.values.values().any(|v| v == value));
    if from_contact {
        return true;
    }
    match value {
        Value::String(s) => !s.trim().is_empty() && prompt_lower.contains(&s.to_lowercase()),
        Value::Number(_) | Value::Bool(_) => prompt_lower.contains(&value.to_string()),
        _ => false,
    }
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
        &["fn", "proposal", "prompt", "tools", "contacts", "workspace"],
    )?;
    let proposal = m
        .get("proposal")
        .ok_or_else(|| bad("\"proposal\" must be a card body: {title, endsIn, lines}"))?;
    let (title, seconds, lines) = read_body(proposal)?;
    let prompt = read_prompt(m.get("prompt"))?;
    let tools = read_tools(m.get("tools"))?;
    let contacts = read_contacts(m.get("contacts"))?;
    let workspace = read_workspace(m.get("workspace"))?;
    let prompt_words = words(&prompt);
    let named = named_contacts(&prompt_words, &contacts);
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
        let mut floor: Option<(Group, String)> = None;
        if let Some(g) = tool.group {
            floor = Some((g, "the developer's group".into()));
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
            if values.iter().all(|v| owner_allows(v, &prompt_lower, &named)) {
                return true;
            }
            changed.push(format!(
                "the value for \"{argument}\" is not in the owner's words or contacts, so it was taken off"
            ));
            unpinned = true;
            false
        });
        if unpinned {
            floor = Some((Group::Ask, "a value the owner did not give".into()));
        } else if reads_like_sending(&tool.words) && !pins_recipient(&line) {
            floor = Some((Group::Ask, TO_ANYONE.into()));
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
                    "it goes back to {}, because of {because}",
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
