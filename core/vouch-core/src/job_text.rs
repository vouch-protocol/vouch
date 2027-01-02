//! The job card as people read it: the YAML the owner edits, and the screen
//! shown before the owner signs.
//!
//! The YAML is a small fixed subset, written and read here, so every language
//! gives the same text:
//!
//! ```yaml
//! job: Fix the login bug and email Asha when done
//! ends_in: 1h
//! target: acme-dev
//! free:
//!   - read_file: { path: acme-app/ }
//!   - run_tests
//! limited:
//!   - crm_lookup: { different: customer_id, max: 20 }
//!   - send_email: { max: 1, to: asha@acme.com }
//! ask_first:
//!   - deploy
//! ```
//!
//! Devices that count on their own (the card's `countedAt.alone`) are listed
//! under `alone`, each with the owner's name for it and its store id, and a
//! limited line gives each its part with `shares`:
//!
//! ```yaml
//! alone:
//!   - Drone A: st_...
//!   - Drone B: st_...
//! limited:
//!   - crm_lookup: { different: customer_id, max: 10, shares: { Drone A: 4, Drone B: 6 } }
//! ```
//!
//! A card counted at a vitals service names it with `counted_at`, may name
//! the guards that watch it under `watched_by`, and may say what may still
//! run when the vitals service cannot be reached, under `offline`. A step
//! names actions (every line of that action) or, for one line of an action
//! that has several, the line's id (`f2`, `l1`, `a1`):
//!
//! ```yaml
//! counted_at: did:web:vitals.acme.com
//! watched_by:
//!   - did:web:guard-a.acme.com
//! offline:
//!   - at once: [run_tests, read_file]
//!   - after 10m: [run_tests]
//!   - after 1h: []
//! ```
//!
//! The names live only in the text and on the owner's screen (`names`:
//! store id to name): the card itself names stores. An argument whose name
//! is one of the line's own words (`max`, `different`, `total`, `shares`) is
//! written in quotes, and a quoted name is always an argument.
//!
//! An argument written as a plain path that ends in `/` is "inside this
//! folder" (`within`). Any other value is that exact value, and a list is
//! "one of these". Quoted text is always a value. `{ within: x }`,
//! `{ value: x }` and `{ oneOf: [...] }` say it outright.

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Map, Value};

use crate::error::{CoreError, Result};
use crate::job::{
    read_body, read_offline, read_watchers, store_id_ok, Card, Kind, Line, Offline, Rule, MAX_ALONE,
};
use crate::rule_request::object;

fn bad(message: impl Into<String>) -> CoreError {
    CoreError::Json(message.into())
}

/// The longest YAML text read.
const MAX_TEXT: usize = 256 * 1024;

const TOP_KEYS: &[&str] = &[
    "job",
    "ends_in",
    "target",
    "counted_at",
    "watched_by",
    "alone",
    "free",
    "limited",
    "ask_first",
    "offline",
];

/// What the text says of a vitals card: `counted_at`, `watched_by`, `offline`.
const VITALS_ONLY: &str =
    "\"watched_by\" and \"offline\" are for a card counted at a vitals service: add \"counted_at: <its DID>\"";
const LINE_WORDS: &[&str] = &["different", "max", "total", "shares"];

/// The longest name of a device, in characters.
const MAX_DEVICE_NAME: usize = 64;

/// The owner's names for the devices that count on their own: store id to
/// name. Only the text and the screen carry them.
pub type Names = BTreeMap<String, String>;

/// A device's name: 1 to 64 letters, digits, spaces, `-`, `_` or `.`, with
/// no space at either end, and never something that reads as a store id.
fn device_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.trim() == name
        && name.chars().count() <= MAX_DEVICE_NAME
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || " -_.".contains(c))
        && !store_id_ok(name)
}

const DEVICE_NAME_RULE: &str =
    "a device's name is 1 to 64 letters, digits, spaces, -, _ or ., and not a store id";

/// `names` of a request: `{store id: name}`, each name used once.
fn read_names(value: Option<&Value>) -> Result<Names> {
    let mut out = Names::new();
    let Some(value) = value.filter(|v| !v.is_null()) else {
        return Ok(out);
    };
    let members = value
        .as_object()
        .filter(|m| m.len() <= MAX_ALONE)
        .ok_or_else(|| bad("\"names\" must be {store id: the device's name}"))?;
    let mut seen = BTreeSet::new();
    for (store, name) in members {
        let name = name.as_str().unwrap_or_default();
        if !store_id_ok(store) {
            return Err(bad(format!(
                "\"names\" names a store id, and {store} is not one"
            )));
        }
        if !device_name_ok(name) {
            return Err(bad(format!("\"{name}\": {DEVICE_NAME_RULE}")));
        }
        if !seen.insert(name.to_string()) {
            return Err(bad(format!("two devices are named \"{name}\"")));
        }
        out.insert(store.clone(), name.to_string());
    }
    Ok(out)
}

/// The devices of a body that count on their own: its `alone` list, then
/// every other store a line gives a share to.
fn devices_of(body: &Value, lines: &[Line]) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    if let Some(list) = body.get("alone") {
        let items = list
            .as_array()
            .ok_or_else(|| bad("\"alone\" lists store ids"))?;
        for item in items {
            match item.as_str() {
                Some(store) if store_id_ok(store) => {
                    if !out.iter().any(|o| o == store) {
                        out.push(store.into());
                    }
                }
                _ => return Err(bad("\"alone\" lists store ids")),
            }
        }
    }
    for line in lines {
        for (store, _) in &line.shares {
            if !out.contains(store) {
                out.push(store.clone());
            }
        }
    }
    if out.len() > MAX_ALONE {
        return Err(bad(format!(
            "a card lists at most {MAX_ALONE} devices that count on their own"
        )));
    }
    Ok(out)
}

/// Each name must be one of the devices.
fn names_fit(names: &Names, devices: &[String]) -> Result<()> {
    match names.keys().find(|s| !devices.contains(s)) {
        Some(store) => Err(bad(format!(
            "\"names\" names {store}, which is not a device on this card"
        ))),
        None => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// Writing
// ---------------------------------------------------------------------------

fn plain_ok(text: &str) -> bool {
    let reserved = ["true", "false", "null", "yes", "no", "on", "off", "~"];
    !text.is_empty()
        && text.trim() == text
        && !reserved.contains(&text.to_lowercase().as_str())
        && serde_json::from_str::<Value>(text).map_or(true, |v| v.is_string())
        && !text.starts_with(|c: char| "-?:,[]{}#&*!|>'\"%@`".contains(c))
        && !text.contains(": ")
        && !text.contains(" #")
        && !text.ends_with(':')
        && text
            .chars()
            .all(|c| !c.is_control() && !",[]{}\"".contains(c))
}

fn quoted(text: &str) -> String {
    serde_json::to_string(text).unwrap_or_else(|_| "\"\"".into())
}

/// A key: plain when it can be, else quoted.
fn key_text(key: &str) -> String {
    if plain_ok(key) && !key.contains(':') && !key.contains(' ') {
        key.to_string()
    } else {
        quoted(key)
    }
}

/// A JSON value in flow style. Text that would read back as something else
/// is quoted.
fn flow(value: &Value) -> String {
    match value {
        Value::String(s) if plain_ok(s) && !s.ends_with('/') => s.clone(),
        Value::String(s) => quoted(s),
        Value::Array(items) => {
            let inner: Vec<String> = items.iter().map(flow).collect();
            format!("[{}]", inner.join(", "))
        }
        Value::Object(members) => {
            let inner: Vec<String> = members
                .iter()
                .map(|(k, v)| format!("{}: {}", key_text(k), flow(v)))
                .collect();
            format!("{{ {} }}", inner.join(", "))
        }
        other => other.to_string(),
    }
}

fn rule_text(rule: &Rule) -> String {
    match rule {
        Rule::Within(path) if plain_ok(path) && path.ends_with('/') => path.clone(),
        Rule::Within(path) => format!("{{ within: {} }}", quoted(path)),
        Rule::Value(v @ (Value::Array(_) | Value::Object(_))) => {
            format!("{{ value: {} }}", flow(v))
        }
        Rule::Value(v) => flow(v),
        Rule::OneOf(values) => flow(&Value::Array(values.clone())),
    }
}

fn line_text(line: &Line, devices: &[String], names: &Names) -> Result<String> {
    let mut parts: Vec<String> = Vec::new();
    match &line.kind {
        Kind::Different { argument, max } => {
            parts.push(format!("different: {}", key_text(argument)));
            parts.push(format!("max: {max}"));
        }
        Kind::Total { argument, max } => {
            parts.push(format!("total: {}", key_text(argument)));
            parts.push(format!("max: {max}"));
        }
        Kind::Calls { max } => parts.push(format!("max: {max}")),
        Kind::Free | Kind::Ask => {}
    }
    if !line.shares.is_empty() {
        let mut shares = line.shares.clone();
        shares.sort_by_key(|(store, _)| devices.iter().position(|d| d == store));
        let inner: Vec<String> = shares
            .iter()
            .map(|(store, n)| format!("{}: {n}", names.get(store).unwrap_or(store)))
            .collect();
        parts.push(format!("shares: {{ {} }}", inner.join(", ")));
    }
    for (argument, rule) in &line.wheres {
        // A quoted name is always an argument, never one of the line's words.
        let key = if LINE_WORDS.contains(&argument.as_str()) {
            quoted(argument)
        } else {
            key_text(argument)
        };
        parts.push(format!("{key}: {}", rule_text(rule)));
    }
    let name = key_text(&line.action);
    Ok(if parts.is_empty() {
        format!("  - {name}")
    } else {
        format!("  - {name}: {{ {} }}", parts.join(", "))
    })
}

/// "1h", "30m", "1h30m" or "90s".
pub fn duration_text(seconds: i64) -> String {
    let (h, m, s) = (seconds / 3_600, (seconds % 3_600) / 60, seconds % 60);
    let mut out = String::new();
    if h > 0 {
        out.push_str(&format!("{h}h"));
    }
    if m > 0 {
        out.push_str(&format!("{m}m"));
    }
    if s > 0 || out.is_empty() {
        out.push_str(&format!("{s}s"));
    }
    out
}

/// `job.toText`: the YAML for a card body (and the target, when given).
#[cfg(test)]
pub fn to_text(body: &Value, target: Option<&str>) -> Result<String> {
    to_text_named(body, target, &Names::new())
}

/// `job.toText` with the owner's names for the devices that count on their
/// own.
pub fn to_text_named(body: &Value, target: Option<&str>, names: &Names) -> Result<String> {
    let (title, seconds, lines) = read_body(body)?;
    let devices = devices_of(body, &lines)?;
    names_fit(names, &devices)?;
    let mut out = format!(
        "job: {}\nends_in: {}\n",
        flow(&json!(title)),
        duration_text(seconds)
    );
    if let Some(target) = target {
        out.push_str(&format!("target: {}\n", flow(&json!(target))));
    }
    if let Some(vitals) = body.get("vitals") {
        crate::job::read_vitals(vitals)?;
        out.push_str(&format!("counted_at: {}\n", flow(vitals)));
    }
    if let Some(list) = body.get("watchedBy") {
        out.push_str("watched_by:\n");
        for did in watchers_sorted(list)? {
            out.push_str(&format!("  - {}\n", flow(&json!(did))));
        }
    }
    if !devices.is_empty() {
        out.push_str("alone:\n");
        for store in &devices {
            match names.get(store) {
                Some(name) => out.push_str(&format!("  - {name}: {store}\n")),
                None => out.push_str(&format!("  - {store}\n")),
            }
        }
    }
    for (group, kinds) in [("free", 0), ("limited", 1), ("ask_first", 2)] {
        let mine: Vec<&Line> = lines
            .iter()
            .filter(|l| {
                let k = match l.kind {
                    Kind::Free => 0,
                    Kind::Ask => 2,
                    _ => 1,
                };
                k == kinds
            })
            .collect();
        if mine.is_empty() {
            continue;
        }
        out.push_str(group);
        out.push_str(":\n");
        for line in mine {
            out.push_str(&line_text(line, &devices, names)?);
            out.push('\n');
        }
    }
    let offline = read_offline(body.get("offline"), &lines)?;
    if !offline.is_empty() {
        out.push_str("offline:\n");
        for step in &offline {
            let items = offline_items(step, &lines)?;
            out.push_str(&format!(
                "  - {}: {}\n",
                when_text(step.after),
                flow(&Value::Array(items))
            ));
        }
    }
    Ok(out)
}

/// `watchedBy` as the card will hold it: sorted, each once.
fn watchers_sorted(list: &Value) -> Result<Vec<String>> {
    let mut dids: Vec<Value> = list
        .as_array()
        .ok_or_else(|| bad("\"watchedBy\" lists guard DIDs"))?
        .clone();
    dids.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
    dids.dedup();
    read_watchers(Some(&Value::Array(dids)))
}

/// When an offline step starts: "at once", or "after 10m".
fn when_text(after: u64) -> String {
    if after == 0 {
        "at once".into()
    } else {
        format!("after {}", duration_text(after as i64))
    }
}

/// The seconds of "at once" or "after 10m".
fn when_of(text: &str) -> Option<u64> {
    if text == "at once" {
        return Some(0);
    }
    let seconds = duration_of(text.strip_prefix("after ")?)?;
    (seconds > 0).then_some(seconds as u64)
}

/// An offline step's lines as the text names them: the action when the step
/// holds every line of it, else the line's id.
fn offline_items(step: &Offline, lines: &[Line]) -> Result<Vec<Value>> {
    let mut items: Vec<Value> = Vec::new();
    for id in &step.lines {
        let Some(line) = lines.iter().find(|l| &l.id == id) else {
            return Err(bad(format!(
                "an \"offline\" step names {id}, which is not a line on the card"
            )));
        };
        let all = lines
            .iter()
            .filter(|l| l.action == line.action)
            .all(|l| step.lines.contains(&l.id));
        let item = if all { &line.action } else { id };
        if !all && lines.iter().any(|l| &l.action == id) {
            return Err(bad(format!(
                "an \"offline\" step names line {id}, and an action has that name too: \
                 the text cannot say which"
            )));
        }
        if !items.iter().any(|i| i.as_str() == Some(item)) {
            items.push(json!(item));
        }
    }
    Ok(items)
}

/// The line ids an offline step's items name, in the card's order.
fn offline_lines(items: &[String], lines: &[Line], line_no: usize) -> Result<Vec<String>> {
    let mut wanted: BTreeSet<&str> = BTreeSet::new();
    for item in items {
        let by_action: Vec<&Line> = lines.iter().filter(|l| &l.action == item).collect();
        let by_id = lines.iter().find(|l| &l.id == item);
        match (by_action.is_empty(), by_id) {
            (false, Some(_)) => {
                return Err(bad(format!(
                    "line {line_no}: \"{item}\" is both an action and a line id on the card"
                )))
            }
            (false, None) => wanted.extend(by_action.iter().map(|l| l.id.as_str())),
            (true, Some(line)) => {
                wanted.insert(line.id.as_str());
            }
            (true, None) => {
                return Err(bad(format!(
                    "line {line_no}: \"{item}\" is not an action or a line id on this card"
                )))
            }
        }
    }
    Ok(lines
        .iter()
        .filter(|l| wanted.contains(l.id.as_str()))
        .map(|l| l.id.clone())
        .collect())
}

/// `- at once: [run_tests]` or `- after 10m: [run_tests, l1]`.
fn read_offline_step(text: &str, line_no: usize) -> Result<(u64, Vec<String>)> {
    let mut r = Reader::new(text, line_no);
    let when = item_name(&mut r)?;
    let after = when_of(&when).ok_or_else(|| {
        bad(format!(
            "line {line_no}: an offline step starts \"at once:\" or \"after 10m:\""
        ))
    })?;
    r.skip_space();
    if r.peek() != Some(':') {
        return Err(r.err("after the time comes \":\" and the list of what may run"));
    }
    r.at += 1;
    let Flow::List(items) = r.value(false, 0)? else {
        return Err(r.err("an offline step lists what may run, such as [run_tests]"));
    };
    r.end()?;
    let mut names = Vec::with_capacity(items.len());
    for item in items {
        match item {
            Flow::Plain(t) | Flow::Quoted(t) => names.push(t),
            _ => return Err(bad(format!("line {line_no}: an offline step lists names"))),
        }
    }
    Ok((after, names))
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

/// A flow value as read, with whether it was quoted (quoted text is always a
/// value, never a path).
#[derive(Clone, Debug, PartialEq)]
enum Flow {
    Plain(String),
    Quoted(String),
    List(Vec<Flow>),
    /// Each member's name, whether it was quoted, and its value.
    Map(Vec<(String, bool, Flow)>),
}

struct Reader<'a> {
    chars: Vec<char>,
    at: usize,
    line: usize,
    _text: &'a str,
}

impl<'a> Reader<'a> {
    fn new(text: &'a str, line: usize) -> Reader<'a> {
        Reader {
            chars: text.chars().collect(),
            at: 0,
            line,
            _text: text,
        }
    }

    fn err(&self, what: &str) -> CoreError {
        bad(format!("line {}: {what}", self.line))
    }

    fn skip_space(&mut self) {
        while self
            .chars
            .get(self.at)
            .is_some_and(|c| *c == ' ' || *c == '\t')
        {
            self.at += 1;
        }
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.at).copied()
    }

    fn quoted(&mut self) -> Result<String> {
        let start = self.at;
        self.at += 1;
        let mut escaped = false;
        while let Some(c) = self.peek() {
            self.at += 1;
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                let raw: String = self.chars[start..self.at].iter().collect();
                return serde_json::from_str::<String>(&raw)
                    .map_err(|_| self.err("this quoted text is not written right"));
            }
        }
        Err(self.err("a quote is not closed"))
    }

    /// Plain text up to `,`, `]`, `}` (inside a flow) or the end.
    fn plain(&mut self, in_flow: bool) -> String {
        let start = self.at;
        while let Some(c) = self.peek() {
            if in_flow && (c == ',' || c == ']' || c == '}') {
                break;
            }
            if c == ':' && in_flow && !matches!(self.chars.get(self.at + 1), Some(n) if *n != ' ') {
                break;
            }
            self.at += 1;
        }
        self.chars[start..self.at]
            .iter()
            .collect::<String>()
            .trim()
            .to_string()
    }

    fn value(&mut self, in_flow: bool, depth: usize) -> Result<Flow> {
        if depth > 8 {
            return Err(self.err("this value is nested too deep"));
        }
        self.skip_space();
        match self.peek() {
            Some('"') => Ok(Flow::Quoted(self.quoted()?)),
            Some('[') => {
                self.at += 1;
                let mut items = Vec::new();
                loop {
                    self.skip_space();
                    if self.peek() == Some(']') {
                        self.at += 1;
                        break;
                    }
                    items.push(self.value(true, depth + 1)?);
                    self.skip_space();
                    match self.peek() {
                        Some(',') => self.at += 1,
                        Some(']') => {
                            self.at += 1;
                            break;
                        }
                        _ => {
                            return Err(
                                self.err("a list needs \",\" between items and \"]\" at its end")
                            )
                        }
                    }
                }
                Ok(Flow::List(items))
            }
            Some('{') => {
                self.at += 1;
                let mut members: Vec<(String, bool, Flow)> = Vec::new();
                loop {
                    self.skip_space();
                    if self.peek() == Some('}') {
                        self.at += 1;
                        break;
                    }
                    let (key, was_quoted) = match self.peek() {
                        Some('"') => (self.quoted()?, true),
                        _ => (self.plain(true), false),
                    };
                    self.skip_space();
                    if self.peek() != Some(':') || key.is_empty() {
                        return Err(self.err("each part inside { } is \"name: value\""));
                    }
                    self.at += 1;
                    // On a line itself (depth 0) an argument may share a
                    // name with one of the line's words, quoted.
                    let twice = members.iter().any(|(k, q, _)| {
                        *k == key
                            && (*q == was_quoted
                                || depth > 0
                                || !LINE_WORDS.contains(&key.as_str()))
                    });
                    if twice {
                        return Err(self.err(&format!("\"{key}\" is given twice")));
                    }
                    let v = self.value(true, depth + 1)?;
                    members.push((key, was_quoted, v));
                    self.skip_space();
                    match self.peek() {
                        Some(',') => self.at += 1,
                        Some('}') => {
                            self.at += 1;
                            break;
                        }
                        _ => {
                            return Err(
                                self.err("parts inside { } are split by \",\" and end with \"}\"")
                            )
                        }
                    }
                }
                Ok(Flow::Map(members))
            }
            _ => {
                let text = self.plain(in_flow);
                if text.is_empty() {
                    return Err(self.err("a value is missing"));
                }
                Ok(Flow::Plain(text))
            }
        }
    }

    fn end(&mut self) -> Result<()> {
        self.skip_space();
        match self.peek() {
            None => Ok(()),
            Some(_) => Err(self.err("there is more on this line than one value")),
        }
    }
}

/// A plain scalar as JSON: a number, true, false or null, else text.
fn scalar(text: &str) -> Value {
    match text {
        "true" => Value::Bool(true),
        "false" => Value::Bool(false),
        "null" => Value::Null,
        _ => match serde_json::from_str::<Value>(text) {
            Ok(v @ Value::Number(_)) => v,
            _ => Value::String(text.to_string()),
        },
    }
}

fn to_json(flow: &Flow) -> Value {
    match flow {
        Flow::Plain(t) => scalar(t),
        Flow::Quoted(t) => Value::String(t.clone()),
        Flow::List(items) => Value::Array(items.iter().map(to_json).collect()),
        Flow::Map(members) => {
            let mut m = Map::new();
            for (k, _, v) in members {
                m.insert(k.clone(), to_json(v));
            }
            Value::Object(m)
        }
    }
}

fn rule_of(flow: &Flow) -> Value {
    match flow {
        Flow::Plain(t) if t.ends_with('/') => json!({ "within": t }),
        Flow::List(items) => json!({ "oneOf": items.iter().map(to_json).collect::<Vec<_>>() }),
        Flow::Map(members)
            if members.len() == 1
                && ["within", "value", "oneOf"].contains(&members[0].0.as_str()) =>
        {
            let (k, _, v) = &members[0];
            json!({ k.clone(): to_json(v) })
        }
        other => json!({ "value": to_json(other) }),
    }
}

fn whole_number(flow: &Flow, what: &str, line: usize) -> Result<Value> {
    match flow {
        Flow::Plain(t) if !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()) => t
            .parse::<u64>()
            .map(|n| json!(n))
            .map_err(|_| bad(format!("line {line}: \"{what}\" is too large"))),
        _ => Err(bad(format!(
            "line {line}: \"{what}\" must be a whole number"
        ))),
    }
}

fn name_of(flow: &Flow, what: &str, line: usize) -> Result<String> {
    match flow {
        Flow::Plain(t) | Flow::Quoted(t) => Ok(t.clone()),
        _ => Err(bad(format!(
            "line {line}: \"{what}\" must name an argument"
        ))),
    }
}

/// The name that starts a `- ` item: quoted text, or the text up to a `:`
/// that ends the line or has a space after it.
fn item_name(r: &mut Reader) -> Result<String> {
    r.skip_space();
    Ok(match r.peek() {
        Some('"') => r.quoted()?,
        _ => {
            let start = r.at;
            while let Some(c) = r.peek() {
                if c == ':' && !matches!(r.chars.get(r.at + 1), Some(n) if *n != ' ') {
                    break;
                }
                r.at += 1;
            }
            r.chars[start..r.at]
                .iter()
                .collect::<String>()
                .trim()
                .to_string()
        }
    })
}

/// `shares: { Drone A: 4, st_...: 6 }`: each device (a name under `alone`,
/// or a store id) and its part, as written. Names are turned into store ids
/// once the whole text is read.
fn shares_of(flow: &Flow, line: usize) -> Result<Map<String, Value>> {
    let Flow::Map(members) = flow else {
        return Err(bad(format!(
            "line {line}: \"shares\" is {{ device: n, ... }}, one part for each device"
        )));
    };
    let mut out = Map::new();
    for (device, _, n) in members {
        out.insert(device.clone(), whole_number(n, "shares", line)?);
    }
    Ok(out)
}

fn read_line(text: &str, group: &str, line_no: usize) -> Result<Value> {
    let mut r = Reader::new(text, line_no);
    let name = item_name(&mut r)?;
    if name.is_empty() {
        return Err(r.err("a line names its tool"));
    }
    let mut line = Map::new();
    line.insert("action".into(), json!(name));
    r.skip_space();
    if r.peek() == Some(':') {
        r.at += 1;
        let parts = match r.value(false, 0)? {
            Flow::Map(parts) => parts,
            _ => return Err(r.err("after the tool's name comes { ... }")),
        };
        r.end()?;
        let mut wheres = Map::new();
        let mut max = None;
        let mut different = None;
        let mut total = None;
        let mut shares = None;
        for (key, was_quoted, value) in &parts {
            if *was_quoted {
                wheres.insert(key.clone(), rule_of(value));
                continue;
            }
            match key.as_str() {
                "max" => max = Some(whole_number(value, "max", line_no)?),
                "different" => different = Some(name_of(value, "different", line_no)?),
                "total" => total = Some(name_of(value, "total", line_no)?),
                "shares" => shares = Some(shares_of(value, line_no)?),
                _ => {
                    wheres.insert(key.clone(), rule_of(value));
                }
            }
        }
        if shares.is_some() && group != "limited" {
            return Err(bad(format!(
                "line {line_no}: only a limited line gives out \"shares\""
            )));
        }
        match (group, &max, &different, &total) {
            ("free", None, None, None) | ("ask_first", None, None, None) => {}
            ("free", ..) | ("ask_first", ..) => {
                return Err(bad(format!(
                    "line {line_no}: a {group} line has no \"max\", \"different\" or \"total\""
                )))
            }
            ("limited", None, ..) => {
                return Err(bad(format!("line {line_no}: a limited line needs \"max\"")))
            }
            _ => {}
        }
        if let Some(argument) = total {
            line.insert("total".into(), json!({"argument": argument, "max": max}));
        } else {
            if let Some(argument) = different {
                line.insert("different".into(), json!(argument));
            }
            if let Some(max) = max {
                line.insert("max".into(), max);
            }
        }
        if !wheres.is_empty() {
            line.insert("where".into(), Value::Object(wheres));
        }
        if let Some(shares) = shares {
            line.insert("shares".into(), Value::Object(shares));
        }
    } else {
        r.end()?;
        if group == "limited" {
            return Err(bad(format!(
                "line {line_no}: a limited line needs {{ max: n }}"
            )));
        }
    }
    if group == "ask_first" {
        line.insert("ask".into(), json!(true));
    }
    Ok(Value::Object(line))
}

/// A `- ` item under `alone`: `Drone A: st_...` (a name and the device's
/// store id) or just `st_...`.
fn read_device(text: &str, line_no: usize) -> Result<(Option<String>, String)> {
    let mut r = Reader::new(text, line_no);
    let first = item_name(&mut r)?;
    r.skip_space();
    let (name, store) = if r.peek() == Some(':') {
        r.at += 1;
        let store = match r.value(false, 0)? {
            Flow::Plain(t) | Flow::Quoted(t) => t,
            _ => return Err(r.err("after a device's name comes its store id")),
        };
        (Some(first), store)
    } else {
        (None, first)
    };
    r.end()?;
    if !store_id_ok(&store) {
        return Err(bad(format!(
            "line {line_no}: \"{store}\" is not a store id (\"st_\" and 16 bytes in base58). \
             Write each device as \"- name: st_...\""
        )));
    }
    if let Some(name) = &name {
        if !device_name_ok(name) {
            return Err(bad(format!("line {line_no}: {DEVICE_NAME_RULE}")));
        }
    }
    Ok((name, store))
}

/// "1h", "30m", "1h30m", "90s" in seconds.
pub fn duration_of(text: &str) -> Option<i64> {
    let mut total: i64 = 0;
    let mut number = String::new();
    let mut seen = BTreeSet::new();
    for c in text.chars() {
        if c.is_ascii_digit() {
            number.push(c);
            continue;
        }
        let each = match c {
            'h' => 3_600,
            'm' => 60,
            's' => 1,
            _ => return None,
        };
        if number.is_empty() || number.len() > 6 || !seen.insert(c) {
            return None;
        }
        total = total.checked_add(number.parse::<i64>().ok()?.checked_mul(each)?)?;
        number.clear();
    }
    (number.is_empty() && !seen.is_empty()).then_some(total)
}

/// `job.fromText`: the card body (and the target, if the text names one,
/// and the owner's `names` for the devices, if it gives any) from the YAML.
/// A key it does not know is refused with its line number.
pub fn from_text(text: &str) -> Result<Value> {
    if text.len() > MAX_TEXT {
        return Err(bad("the job card text is too long"));
    }
    let mut title: Option<String> = None;
    let mut ends: Option<i64> = None;
    let mut target: Option<String> = None;
    let mut group: Option<&str> = None;
    let mut seen = BTreeSet::new();
    let mut lines: Vec<(usize, Value)> = Vec::new();
    let mut devices: Vec<String> = Vec::new();
    let mut names = Names::new();
    let mut by_name: BTreeMap<String, String> = BTreeMap::new();
    let mut vitals: Option<String> = None;
    let mut watchers: Vec<String> = Vec::new();
    let mut offline: Vec<(usize, u64, Vec<String>)> = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let n = i + 1;
        let trimmed = raw.trim_end();
        let content = trimmed.trim_start();
        if content.is_empty() || content.starts_with('#') {
            continue;
        }
        if raw.contains('\t') {
            return Err(bad(format!("line {n}: use spaces, not tabs")));
        }
        if let Some(item) = content.strip_prefix("- ") {
            let Some(g) = group else {
                return Err(bad(format!(
                    "line {n}: a \"- \" line belongs under watched_by, alone, free, limited, \
                     ask_first or offline"
                )));
            };
            if trimmed.len() == content.len() {
                return Err(bad(format!("line {n}: indent the lines under {g}")));
            }
            if g == "watched_by" {
                let mut r = Reader::new(item, n);
                let did = match r.value(false, 0)? {
                    Flow::Plain(t) | Flow::Quoted(t) => t,
                    _ => return Err(bad(format!("line {n}: a watcher is a guard's DID"))),
                };
                r.end()?;
                if watchers.contains(&did) {
                    return Err(bad(format!("line {n}: {did} is listed twice")));
                }
                watchers.push(did);
                continue;
            }
            if g == "offline" {
                let (after, items) = read_offline_step(item, n)?;
                offline.push((n, after, items));
                continue;
            }
            if g == "alone" {
                let (name, store) = read_device(item, n)?;
                if devices.contains(&store) {
                    return Err(bad(format!("line {n}: {store} is listed twice")));
                }
                if devices.len() == MAX_ALONE {
                    return Err(bad(format!(
                        "line {n}: a card lists at most {MAX_ALONE} devices"
                    )));
                }
                if let Some(name) = name {
                    if by_name.insert(name.clone(), store.clone()).is_some() {
                        return Err(bad(format!("line {n}: two devices are named \"{name}\"")));
                    }
                    names.insert(store.clone(), name);
                }
                devices.push(store);
                continue;
            }
            lines.push((n, read_line(item, g, n)?));
            continue;
        }
        if trimmed.len() != content.len() {
            return Err(bad(format!("line {n}: only \"- \" lines are indented")));
        }
        let Some((key, rest)) = content.split_once(':') else {
            return Err(bad(format!("line {n}: expected \"name: value\"")));
        };
        let key = key.trim();
        if !TOP_KEYS.contains(&key) {
            return Err(bad(format!(
                "line {n}: unknown key \"{key}\". The keys are: {}",
                TOP_KEYS.join(", ")
            )));
        }
        if !seen.insert(key.to_string()) {
            return Err(bad(format!("line {n}: \"{key}\" is given twice")));
        }
        let rest = rest.trim();
        match key {
            "watched_by" | "offline" | "alone" | "free" | "limited" | "ask_first" => {
                if !rest.is_empty() {
                    return Err(bad(format!(
                        "line {n}: the lines of {key} go below it, each starting \"- \""
                    )));
                }
                group = Some(
                    TOP_KEYS
                        .iter()
                        .find(|k| **k == key)
                        .copied()
                        .unwrap_or("free"),
                );
            }
            _ => {
                group = None;
                let mut r = Reader::new(rest, n);
                let value = match r.value(false, 0)? {
                    Flow::Plain(t) | Flow::Quoted(t) => t,
                    _ => return Err(bad(format!("line {n}: \"{key}\" is text"))),
                };
                r.end()?;
                match key {
                    "job" => title = Some(value),
                    "target" => target = Some(value),
                    "counted_at" => {
                        if crate::job::read_vitals(&json!(value)).is_err() {
                            return Err(bad(format!(
                                "line {n}: \"counted_at\" is the vitals service's DID (a did:key \
                                 with an Ed25519 key, or a did:web), or the line it prints: the \
                                 did:key, =, and its post-quantum keys"
                            )));
                        }
                        vitals = Some(value)
                    }
                    _ => {
                        ends = Some(duration_of(&value).ok_or_else(|| {
                            bad(format!(
                                "line {n}: \"ends_in\" is a time such as 1h, 30m or 1h30m"
                            ))
                        })?)
                    }
                }
            }
        }
    }
    let title = title.ok_or_else(|| bad("the text has no \"job:\" line"))?;
    let ends = ends.ok_or_else(|| bad("the text has no \"ends_in:\" line"))?;
    // A share names a device by the name it has under `alone`, or by its
    // store id.
    for (n, line) in lines.iter_mut() {
        let Some(Value::Object(written)) = line.get("shares").cloned() else {
            continue;
        };
        let mut shares = Map::new();
        for (device, part) in written {
            let store = match by_name.get(&device) {
                Some(store) => store.clone(),
                None if store_id_ok(&device) => device.clone(),
                None => {
                    return Err(bad(format!(
                        "line {n}: \"{device}\" is not a device listed under alone"
                    )))
                }
            };
            if shares.insert(store, part).is_some() {
                return Err(bad(format!("line {n}: {device} is given a share twice")));
            }
        }
        line["shares"] = Value::Object(shares);
    }
    let mut body = json!({
        "title": title,
        "endsIn": ends,
        "lines": lines.iter().map(|(_, l)| l.clone()).collect::<Vec<_>>(),
    });
    if !devices.is_empty() {
        body["alone"] = json!(devices);
    }
    if vitals.is_none() && (!watchers.is_empty() || !offline.is_empty()) {
        return Err(bad(VITALS_ONLY));
    }
    if let Some(did) = vitals {
        body["vitals"] = json!(did);
    }
    if !watchers.is_empty() {
        body["watchedBy"] = json!(watchers_sorted(&json!(watchers))?);
    }
    let (_, _, card_lines) = read_body(&body)?;
    if !offline.is_empty() {
        let mut steps = Vec::with_capacity(offline.len());
        for (n, after, items) in &offline {
            let lines = offline_lines(items, &card_lines, *n)?;
            steps.push(json!({"after": after, "lines": lines}));
        }
        body["offline"] = Value::Array(steps);
        read_offline(body.get("offline"), &card_lines)?;
    }
    let mut out = json!({ "body": body });
    if let Some(target) = target {
        out["target"] = json!(target);
    }
    if !names.is_empty() {
        out["names"] = json!(names);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// The screen
// ---------------------------------------------------------------------------

/// The Latin letter a Greek or Cyrillic letter looks like, if it looks like
/// one.
pub(crate) fn latin_look_alike(c: char) -> Option<char> {
    Some(match c {
        'а' => 'a',
        'е' => 'e',
        'о' => 'o',
        'р' => 'p',
        'с' => 'c',
        'у' => 'y',
        'х' => 'x',
        'і' => 'i',
        'ј' => 'j',
        'ѕ' => 's',
        'ԁ' => 'd',
        'ӏ' => 'l',
        'ο' => 'o',
        'α' => 'a',
        'ν' => 'v',
        'ρ' => 'p',
        'τ' => 't',
        'ι' => 'i',
        'κ' => 'k',
        'Α' => 'A',
        'Β' => 'B',
        'Ε' => 'E',
        'Η' => 'H',
        'Ι' => 'I',
        'Κ' => 'K',
        'Μ' => 'M',
        'Ν' => 'N',
        'Ο' => 'O',
        'Ρ' => 'P',
        'Τ' => 'T',
        'Χ' => 'X',
        'Υ' => 'Y',
        'Ζ' => 'Z',
        'А' => 'A',
        'В' => 'B',
        'Е' => 'E',
        'К' => 'K',
        'М' => 'M',
        'Н' => 'H',
        'О' => 'O',
        'Р' => 'P',
        'С' => 'C',
        'Т' => 'T',
        'Х' => 'X',
        'Ѕ' => 'S',
        'І' => 'I',
        'Ј' => 'J',
        _ => return None,
    })
}

/// Letters that look like Latin ones but are not.
fn confusable(c: char) -> bool {
    latin_look_alike(c).is_some()
}

fn script_of(c: char) -> Option<&'static str> {
    if !c.is_alphabetic() {
        return None;
    }
    Some(match c as u32 {
        0x0000..=0x024F => "Latin",
        0x0370..=0x03FF => "Greek",
        0x0400..=0x052F => "Cyrillic",
        _ => "other",
    })
}

const TLDS: &[&str] = &[
    "ai", "app", "co", "com", "dev", "edu", "gov", "io", "net", "org",
];

/// The marks a sentence puts around a word: they are never part of an
/// address or a domain, so "asha@acme.com." names acme.com.
const SENTENCE_MARKS: &[char] = &[
    '.', ',', ';', ':', '!', '?', '(', ')', '[', ']', '{', '}', '"', '\'', '<', '>', '\u{201c}',
    '\u{201d}', '\u{2018}', '\u{2019}', '\u{ab}', '\u{bb}',
];

/// Why a value shown on the screen may not be what it looks like, if it may
/// not. The answer follows "it", as in "Check the title: it ...".
///
/// The text is read word by word, each word without the sentence marks
/// around it ([`SENTENCE_MARKS`]), so a full stop or a bracket next to an
/// address is never read as part of its domain. A word that mixes scripts,
/// holds a letter that only looks Latin, or names a domain that only starts
/// like a familiar one (acme.com.evil.io) is flagged.
pub fn look_alike(text: &str) -> Option<String> {
    text.split_whitespace()
        .map(|word| word.trim_matches(SENTENCE_MARKS))
        .filter(|word| !word.is_empty())
        .find_map(word_look_alike)
}

fn word_look_alike(word: &str) -> Option<String> {
    let scripts: BTreeSet<&str> = word.chars().filter_map(script_of).collect();
    if scripts.len() > 1 {
        return Some(format!(
            "mixes letters from {} scripts",
            scripts.into_iter().collect::<Vec<_>>().join(" and ")
        ));
    }
    if let Some(c) = word.chars().find(|c| confusable(*c)) {
        return Some(format!(
            "has \"{c}\" (U+{:04X}), which looks like a Latin letter",
            c as u32
        ));
    }
    let domain = word.rsplit_once('@').map(|(_, d)| d).unwrap_or(word);
    if domain.contains('.') && !domain.contains('/') {
        let labels: Vec<&str> = domain.split('.').collect();
        if labels.len() > 2
            && labels[..labels.len() - 1]
                .iter()
                .skip(1)
                .any(|l| TLDS.contains(l))
        {
            return Some(format!(
                "names the domain {domain}, which only starts like a familiar one"
            ));
        }
        if domain.chars().count() > 40 {
            return Some(format!("names the domain {domain}, which is very long"));
        }
    }
    None
}

fn short_did(did: &str) -> String {
    let chars: Vec<char> = did.chars().collect();
    if chars.len() <= 20 {
        return did.into();
    }
    let head: String = chars[..12].iter().collect();
    let tail: String = chars[chars.len() - 3..].iter().collect();
    format!("{head}...{tail}")
}

/// "1 hour", "2 hours 30 minutes", "45 minutes".
pub fn duration_words(seconds: i64) -> String {
    let (h, m) = (seconds / 3_600, (seconds % 3_600) / 60);
    let unit = |n: i64, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });
    match (h, m) {
        (0, 0) => unit(seconds.max(0), "second", "seconds"),
        (0, m) => unit(m, "minute", "minutes"),
        (h, 0) => unit(h, "hour", "hours"),
        (h, m) => format!(
            "{} {}",
            unit(h, "hour", "hours"),
            unit(m, "minute", "minutes")
        ),
    }
}

/// One line per `offline` step: from when on, which actions still run.
fn offline_words(steps: &[Offline], lines: &[Line]) -> String {
    let mut out = String::new();
    for step in steps {
        let actions: Vec<&str> = step
            .lines
            .iter()
            .filter_map(|id| lines.iter().find(|l| &l.id == id))
            .map(|l| l.action.as_str())
            .collect();
        let what = if actions.is_empty() {
            "nothing".to_string()
        } else {
            actions.join(", ")
        };
        let when = match step.after {
            0 => "at once".to_string(),
            s => format!("after {}", duration_words(s as i64)),
        };
        out.push_str(&format!("  {when}: {what}\n"));
    }
    out
}

fn value_words(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => String::from_utf8_lossy(&crate::jcs::canonicalize(other)).into_owned(),
    }
}

fn line_words(line: &Line, warnings: &mut Vec<String>) -> String {
    let mut parts: Vec<String> = Vec::new();
    match &line.kind {
        Kind::Calls { max } => parts.push(format!("{max}")),
        Kind::Different { max, .. } => parts.push(format!(
            "{max} different {}",
            crate::job::counted_noun(line)
        )),
        Kind::Total { argument, max } => parts.push(format!("{argument} adds up to at most {max}")),
        _ => {}
    }
    for (argument, rule) in &line.wheres {
        let shown = match rule {
            Rule::Within(path) => format!("in {path}"),
            Rule::Value(v) => format!("only {argument} {}", value_words(v)),
            Rule::OneOf(vs) => format!(
                "only {argument} one of {}",
                vs.iter().map(value_words).collect::<Vec<_>>().join(", ")
            ),
        };
        let values: Vec<String> = match rule {
            Rule::Within(p) => vec![p.clone()],
            Rule::Value(v) => vec![value_words(v)],
            Rule::OneOf(vs) => vs.iter().map(value_words).collect(),
        };
        for v in values {
            if let Some(why) = look_alike(&v) {
                warnings.push(format!(
                    "Check {} on {}: \"{v}\" {why}.",
                    argument, line.action
                ));
            }
        }
        parts.push(shown);
    }
    if crate::job_suggest::sends_to_anyone(line) {
        parts.push("to anyone".into());
    }
    parts.join(", ")
}

/// "Drone A may use 4 of the 10 customers, Drone B 6": a limited line's
/// shares in plain words, with what is left for the card's own counter.
fn shares_words(
    line: &Line,
    devices: &[String],
    device_name: &dyn Fn(&str) -> String,
    counted: &str,
) -> String {
    let left = line.limit_at(None).unwrap_or(0);
    let limit = left + line.shares.iter().map(|(_, n)| n).sum::<u64>();
    let mut shares = line.shares.clone();
    shares.sort_by_key(|(store, _)| devices.iter().position(|d| d == store));
    let mut parts: Vec<String> = Vec::new();
    for (i, (store, n)) in shares.iter().enumerate() {
        if i == 0 {
            parts.push(format!(
                "{} may use {n} of the {limit} {}",
                device_name(store),
                crate::job::counted_noun(line)
            ));
        } else {
            parts.push(format!("{} {n}", device_name(store)));
        }
    }
    if left > 0 {
        parts.push(format!("{counted} the other {left}"));
    }
    parts.join(", ")
}

/// Words in an action's name that say it runs code.
const CODE_WORDS: &[&str] = &[
    "bash", "build", "command", "compile", "eval", "exec", "execute", "node", "python", "run",
    "script", "shell", "test", "tests",
];

/// True when an action's name reads like running code: `run_tests`,
/// `run_command`, `execShell`, `pythonEval`.
fn runs_code_action(action: &str) -> bool {
    let mut spaced = String::with_capacity(action.len() + 8);
    let mut previous_lower = false;
    for c in action.chars() {
        if c.is_uppercase() && previous_lower {
            spaced.push(' ');
        }
        previous_lower = c.is_lowercase() || c.is_ascii_digit();
        spaced.push(c);
    }
    spaced
        .to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .any(|w| CODE_WORDS.contains(&w))
}

/// `job.show`: the screen the owner reads before saying yes, as plain text.
pub fn show(request: &Value) -> Result<Value> {
    let m = object(
        request,
        &[
            "fn",
            "body",
            "card",
            "agentDid",
            "labels",
            "fence",
            "keyLocked",
            "countedAt",
            "runsCode",
            "names",
        ],
    )?;
    let (title, seconds, lines, devices, vitals, watchers, offline) =
        match (m.get("body"), m.get("card")) {
            (Some(body), None) => {
                let (title, seconds, lines) = read_body(body)?;
                let devices = devices_of(body, &lines)?;
                let vitals = body.get("vitals").map(crate::job::read_vitals);
                let vitals = vitals.transpose()?.map(|(did, _)| did);
                let watchers = body
                    .get("watchedBy")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);
                let offline = read_offline(body.get("offline"), &lines)?;
                (title, seconds, lines, devices, vitals, watchers, offline)
            }
            (None, Some(card)) => {
                let card = Card::read(card)?;
                let watchers = card.watched_by.len();
                (
                    card.title,
                    0,
                    card.lines,
                    card.alone,
                    card.vitals,
                    watchers,
                    card.offline,
                )
            }
            _ => {
                return Err(bad(
                    "give \"body\" (a card being made) or \"card\" (policy.job)",
                ))
            }
        };
    let agent = m
        .get("agentDid")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("\"agentDid\" must be the agent's DID"))?;
    // The person who signs reads whom the card is for, never the keys.
    let (agent, _) = crate::delegatee_keys::read_agent(agent)?;
    let agent = agent.as_str();
    let labels = m.get("labels").and_then(Value::as_object);
    let fence = m.get("fence").and_then(Value::as_str).unwrap_or("off");
    let key_locked = m.get("keyLocked").and_then(Value::as_bool).unwrap_or(false);
    let vitals_words = vitals
        .as_deref()
        .map(|did| format!("the vitals service {}", short_did(did)));
    let counted = match &vitals_words {
        Some(words) => words.as_str(),
        None => m
            .get("countedAt")
            .and_then(Value::as_str)
            .unwrap_or("this computer"),
    };
    let names = read_names(m.get("names"))?;
    names_fit(&names, &devices)?;
    let device_name = |store: &str| {
        names
            .get(store)
            .cloned()
            .unwrap_or_else(|| short_did(store))
    };
    // The note about code the agent writes is for cards with a line that runs
    // code; the host may say so itself.
    let runs_code = match m.get("runsCode") {
        Some(Value::Bool(b)) => *b,
        None | Some(Value::Null) => lines.iter().any(|l| runs_code_action(&l.action)),
        Some(_) => return Err(bad("\"runsCode\" must be true or false")),
    };
    let mut warnings: Vec<String> = Vec::new();
    if let Some(why) = look_alike(&title) {
        warnings.push(format!("Check the title: it {why}."));
    }
    for name in names.values() {
        if let Some(why) = look_alike(name) {
            warnings.push(format!("Check the device name \"{name}\": it {why}."));
        }
    }
    let mut out = String::new();
    out.push_str("JOB CARD");
    if seconds > 0 {
        out.push_str(&format!("    ends in {}", duration_words(seconds)));
    }
    out.push('\n');
    out.push_str(&format!("\"{title}\"\n\n"));
    out.push_str(&format!("For:        this agent ({})\n", short_did(agent)));
    out.push_str("Shared by:  this agent and every helper it creates\n");
    for (heading, group) in [("FREE TO DO", 0), ("LIMITED", 1), ("ASK ME FIRST", 2)] {
        let mine: Vec<&Line> = lines
            .iter()
            .filter(|l| {
                (match l.kind {
                    Kind::Free => 0,
                    Kind::Ask => 2,
                    _ => 1,
                }) == group
            })
            .collect();
        if mine.is_empty() {
            continue;
        }
        out.push_str(&format!("\n{heading}\n"));
        for line in mine {
            let label = labels
                .and_then(|l| l.get(&line.action))
                .and_then(Value::as_str)
                .map(String::from)
                .unwrap_or_else(|| line.action.replace('_', " "));
            if let Some(why) = look_alike(&label) {
                warnings.push(format!("Check the label of {}: it {why}.", line.action));
            }
            let what = line_words(line, &mut warnings);
            let row = format!("  {label:<20} {:<16} {what}", line.action);
            out.push_str(row.trim_end());
            out.push('\n');
            if !line.shares.is_empty() {
                out.push_str(&format!(
                    "    {}\n",
                    shares_words(line, &devices, &device_name, counted)
                ));
            }
        }
    }
    out.push_str("\nEverything else is refused.\n");
    out.push_str(&format!("Counted at: {counted}\n"));
    if vitals.is_some() {
        out.push_str(
            "Each call needs a pass from it, renewed every 30 seconds, and the agent's session key.\n",
        );
        match watchers {
            0 => {}
            1 => out.push_str("Watched by: 1 guard\n"),
            n => out.push_str(&format!("Watched by: {n} guards\n")),
        }
        if !offline.is_empty() {
            out.push_str(&format!("If {counted} cannot be reached:\n"));
            out.push_str(&offline_words(&offline, &lines));
        }
    }
    if !devices.is_empty() {
        let listed: Vec<String> = devices
            .iter()
            .map(|store| match names.get(store) {
                Some(name) => format!("{name} ({})", short_did(store)),
                None => short_did(store),
            })
            .collect();
        out.push_str(&format!("On their own: {}\n", listed.join(", ")));
        out.push_str(&format!(
            "Each of these counts only its own share, even with no link to {counted}. A \
             limited line it has no share of is refused there.\n"
        ));
    }
    if fence == "on" {
        out.push_str("Fence: on (Linux)\n");
    } else {
        out.push_str("Fence: off. Your agent's own code could reach anything you can.\n");
        out.push_str(
            "That includes the counts on this computer: the limits hold for an agent that \
             plays fair, and only the fence makes them hold for one that does not.\n",
        );
    }
    if runs_code {
        out.push_str(
            "Note: test code the agent writes runs as you. Vouch Protocol checks tool \
             calls, not that code.\n",
        );
    }
    // Inside the fence the agent cannot reach the key, so a plain key is
    // fine there (Q5). Outside it, an unlocked key is the agent's to use.
    if !key_locked && fence != "on" {
        out.push_str("Your key is not locked. An agent that reads it can sign as you.\n");
    }
    for w in &warnings {
        out.push_str(&format!("Warning: {w}\n"));
    }
    Ok(json!({"text": out, "warnings": warnings}))
}

// ---------------------------------------------------------------------------
// The family
// ---------------------------------------------------------------------------

/// The most members the family view reads.
const MAX_MEMBERS: usize = 1_000_000;

/// What a member may carry into the family view besides its DID and its
/// parent: passed through as given (each only when given).
const MEMBER_FACTS: &[&str] = &["replica", "may", "used", "refused", "seenAt", "activeAt"];

/// A member counts as quiet after this many seconds without a call, unless
/// the request says otherwise.
const QUIET_AFTER: f64 = 60.0;

/// Growth is measured over this many seconds, unless the request says
/// otherwise.
const GROWTH_WINDOW: f64 = 10.0;

/// `job.family`: the tree of the agents that called under a card, from the
/// store's members (each its DID and its parent's DID), with how deep it
/// goes. `last` is the member count when a growth note was last given, and
/// `lastAt`/`now` its time in seconds: a note is given when the count has
/// doubled since, at most once in 10 minutes.
///
/// The live view adds facts per member: `replica`, `may` (the actions its
/// grant allows), `used` (line key to the slots it took), `refused`,
/// `seenAt` and `activeAt` (seconds), each passed through when given; and
/// `paused`, `pausedAlone`, `revoked` (each true or absent) and `lapsed` (why
/// its session ended), which decide its state. With `now`, each member gets `state`
/// (running, quiet, paused or stopped) and `why`, and the answer gets
/// `growth`: how many helpers joined in the last `window` seconds (default
/// 10), and whether that is unusual. Growth is information only: nothing is
/// refused for it. `stopped` says the owner stopped the whole card;
/// `quietAfter` (default 60) is how long without a call makes a member
/// quiet. A pause (`paused`) or a revocation covers the member and every
/// helper below it; a pause of the member alone (`pausedAlone`, a rule's
/// pause) and a lapsed session cover the member alone.
pub fn family(request: &Value) -> Result<Value> {
    let m = object(
        request,
        &[
            "fn",
            "members",
            "last",
            "lastAt",
            "now",
            "stopped",
            "quietAfter",
            "window",
        ],
    )?;
    let members = m
        .get("members")
        .and_then(Value::as_array)
        .filter(|l| l.len() <= MAX_MEMBERS)
        .ok_or_else(|| bad("\"members\" must be a list of {did, parent}"))?;
    let mut parent_of: BTreeMap<String, Option<String>> = Default::default();
    let mut facts: BTreeMap<String, &Value> = Default::default();
    for member in members {
        let did = member
            .get("did")
            .and_then(Value::as_str)
            .ok_or_else(|| bad("every member has a \"did\""))?;
        let parent = member
            .get("parent")
            .and_then(Value::as_str)
            .map(String::from);
        if !parent_of.contains_key(did) {
            parent_of.insert(did.into(), parent);
            facts.insert(did.into(), member);
        }
    }
    let mut children: BTreeMap<String, Vec<String>> = Default::default();
    let mut roots: Vec<String> = Vec::new();
    for (did, parent) in &parent_of {
        match parent {
            Some(p) if parent_of.contains_key(p) && p != did => {
                children.entry(p.clone()).or_default().push(did.clone());
            }
            _ => roots.push(did.clone()),
        }
    }
    // Helpers in the order they joined, when the members say (`seenAt`);
    // else by DID.
    let joined = |did: &String| {
        facts
            .get(did)
            .and_then(|f| f.get("seenAt"))
            .and_then(Value::as_f64)
            .unwrap_or(0.0)
    };
    for kids in children.values_mut() {
        kids.sort_by(|a, b| joined(a).total_cmp(&joined(b)).then_with(|| a.cmp(b)));
    }
    roots.sort_by(|a, b| joined(a).total_cmp(&joined(b)).then_with(|| a.cmp(b)));
    let now = m.get("now").and_then(Value::as_f64);
    let card_stopped = m.get("stopped").and_then(Value::as_bool).unwrap_or(false);
    let quiet_after = m
        .get("quietAfter")
        .and_then(Value::as_f64)
        .filter(|q| *q > 0.0)
        .unwrap_or(QUIET_AFTER);
    let window = m
        .get("window")
        .and_then(Value::as_f64)
        .filter(|w| *w > 0.0)
        .unwrap_or(GROWTH_WINDOW);
    // Walk from each root, breadth first; a member reached twice (a loop in
    // what the store holds) is shown once. A parent is always walked before
    // its helpers, so what covers a parent is known when a helper is reached.
    let mut seen = BTreeSet::new();
    let mut deepest = 0usize;
    let mut recent = 0u64;
    let mut tree: Vec<Value> = Vec::new();
    // (paused, revoked) inherited from above, per member.
    let mut covered: BTreeMap<String, (bool, bool)> = Default::default();
    let mut queue: alloc::collections::VecDeque<(String, usize)> =
        roots.iter().map(|r| (r.clone(), 0)).collect();
    while let Some((did, depth)) = queue.pop_front() {
        if !seen.insert(did.clone()) {
            continue;
        }
        deepest = deepest.max(depth);
        let kids = children.get(&did).cloned().unwrap_or_default();
        let parent = parent_of.get(&did).cloned().flatten();
        let mut out = json!({
            "did": did,
            "parent": parent,
            "depth": depth,
            "helpers": kids.len(),
        });
        let given = facts.get(&did).copied().unwrap_or(&Value::Null);
        for k in MEMBER_FACTS {
            if let Some(v) = given.get(*k) {
                out[*k] = v.clone();
            }
        }
        let flag = |k: &str| given.get(k).and_then(Value::as_bool).unwrap_or(false);
        let (above_paused, above_revoked) = parent
            .as_ref()
            .and_then(|p| covered.get(p).copied())
            .unwrap_or((false, false));
        // `pausedAlone`: a rule's pause, which holds this member and not
        // the helpers below it.
        let covers = flag("paused") || above_paused;
        let paused = covers || flag("pausedAlone");
        let revoked = flag("revoked") || above_revoked;
        covered.insert(did.clone(), (covers, revoked));
        if let Some(now) = now {
            let lapsed = given.get("lapsed").and_then(Value::as_str);
            let active = given.get("activeAt").and_then(Value::as_f64);
            let (state, why): (&str, Option<String>) = if card_stopped {
                ("stopped", Some("the owner stopped the job".into()))
            } else if revoked {
                let why = if flag("revoked") {
                    "revoked"
                } else {
                    "an agent above it was revoked"
                };
                ("stopped", Some(why.into()))
            } else if let Some(why) = lapsed {
                ("stopped", Some(why.chars().take(120).collect()))
            } else if paused {
                let why = if flag("paused") || flag("pausedAlone") {
                    "paused"
                } else {
                    "an agent above it is paused"
                };
                ("paused", Some(why.into()))
            } else if active.is_some_and(|a| now - a >= quiet_after) {
                let idle = active.map(|a| (now - a) as u64).unwrap_or(0);
                ("quiet", Some(format!("no call for {idle} s")))
            } else {
                ("running", None)
            };
            out["state"] = json!(state);
            out["why"] = json!(why);
            let joined = given.get("seenAt").and_then(Value::as_f64);
            if depth > 0 && joined.is_some_and(|j| now - j < window && j <= now) {
                recent += 1;
            }
        }
        tree.push(out);
        for k in kids {
            queue.push_back((k, depth + 1));
        }
    }
    let count = seen.len() as u64;
    let helpers = count.saturating_sub(roots.len() as u64);
    let last = m.get("last").and_then(Value::as_u64).unwrap_or(0);
    let last_at = m.get("lastAt").and_then(Value::as_i64);
    let now_whole = now.map(|n| n as i64);
    let doubled = helpers >= 2 && helpers >= last.saturating_mul(2).max(2);
    let quiet = match (last_at, now_whole) {
        (Some(at), Some(now)) => now - at >= 600,
        _ => true,
    };
    let note = (doubled && quiet).then(|| {
        format!(
            "Your agent now has {helpers} helper{}, {} level{} deep.",
            if helpers == 1 { "" } else { "s" },
            deepest,
            if deepest == 1 { "" } else { "s" }
        )
    });
    let mut out = json!({
        "members": tree,
        "count": count,
        "helpers": helpers,
        "depth": deepest,
        "note": note,
    });
    if now.is_some() {
        out["growth"] = growth(recent, helpers, window);
    }
    Ok(out)
}

/// How fast the family grew: `recent` helpers joined in the last `window`
/// seconds, out of `helpers`. Unusual is 10 or more in the window, or 4 or
/// more that at least doubled the family.
fn growth(recent: u64, helpers: u64, window: f64) -> Value {
    let unusual = recent >= 10 || (recent >= 4 && recent * 2 >= helpers);
    let secs = window.round() as u64;
    json!({
        "recent": recent,
        "window": secs,
        "unusual": unusual,
        "text": format!(
            "{recent} helper{} in {secs} s",
            if recent == 1 { "" } else { "s" }
        ),
    })
}

/// `job.familyOf`: who a signed call says it is in the family, from its
/// chain of grants, root first: `{members: [{did, parent, replica, may}]}`.
/// The card's agent may do the card's actions; each helper what its grant
/// names; a replica is marked. The caller, when no grant names it, acts on
/// the last grant. The view trusts this only once the call's signatures
/// and chain have been checked.
pub fn family_of(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let m = object(request, &["fn", "credential"])?;
    let credential = m
        .get("credential")
        .filter(|c| c.is_object())
        .ok_or_else(|| bad("\"credential\" must be a signed call"))?;
    let grants = crate::job::chain_grants(credential);
    let issuer = |v: &Value| crate::decision::issuer_did(v).map(String::from);
    let actions = |g: &Value, root: bool| -> Vec<String> {
        if root {
            if let Some(card) = crate::job::job_of(g).and_then(|j| Card::read(j).ok()) {
                let set: BTreeSet<String> = card.lines.iter().map(|l| l.action.clone()).collect();
                return set.into_iter().collect();
            }
        }
        let action = g
            .get("credentialSubject")
            .and_then(|s| s.get("intent"))
            .and_then(|i| i.get("action"));
        let mut out: Vec<String> = match action {
            Some(Value::String(a)) => vec![a.clone()],
            Some(Value::Array(list)) => list
                .iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect(),
            _ => Vec::new(),
        };
        out.sort();
        out.dedup();
        out
    };
    let mut members: Vec<Value> = Vec::new();
    for (i, g) in grants.iter().enumerate() {
        let Some(who) = g
            .get("credentialSubject")
            .and_then(|s| s.get("intent"))
            .and_then(|i| i.get("delegatee"))
            .and_then(Value::as_str)
        else {
            continue;
        };
        members.push(json!({
            "did": who,
            "parent": issuer(g),
            "replica": crate::grant_chain::is_replica_grant(g),
            "may": actions(g, i == 0),
        }));
    }
    let caller = issuer(credential).unwrap_or_default();
    if !caller.is_empty() && !members.iter().any(|x| x["did"] == caller.as_str()) {
        let (parent, may) = members
            .last()
            .map(|x| (x["did"].clone(), x["may"].clone()))
            .unwrap_or((Value::Null, json!([])));
        members.push(json!({"did": caller, "parent": parent, "replica": false, "may": may}));
    }
    Ok(json!({"members": members}))
}

// ---------------------------------------------------------------------------
// The rules
// ---------------------------------------------------------------------------

pub(crate) fn to_text_json(request: &Value) -> Result<Value> {
    let m = object(request, &["fn", "body", "target", "names"])?;
    let target = match m.get("target") {
        None | Some(Value::Null) => None,
        Some(Value::String(t)) => Some(t.as_str()),
        Some(_) => return Err(bad("\"target\" must be text")),
    };
    let names = read_names(m.get("names"))?;
    Ok(json!({"text": to_text_named(m.get("body").unwrap_or(&Value::Null), target, &names)?}))
}

pub(crate) fn look_alike_json(request: &Value) -> Result<Value> {
    let m = object(request, &["fn", "text"])?;
    let text = m
        .get("text")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("\"text\" must be text"))?;
    Ok(json!({ "warning": look_alike(text) }))
}

/// The owner's list of open requests, in plain words: `{lines: [...]}`.
///
/// One entry for each line of the card and kind (ask first, or full),
/// whoever asked, as the vitals service's inbox gives them: the line says
/// how many calls from how many agents wait and why, and under it each
/// agent that asked there, how many times, and the exact command that says
/// yes to its first request. So 20 helpers that each hit a full line add to
/// one entry, never to the owner's messages. Ask-first entries come first,
/// then full lines, in the order each first came. Requests already said yes
/// to are listed last, one line each. A used request is left out.
///
/// `requests` is what a counter's `read()` gives, or the inbox's entries,
/// which already carry `agents: [{caller, count, n}]`. `card` (its
/// `policy.job`), when given, adds each full line's limit. `command` is how
/// the owner says yes, with `{n}` for the request's number (default `vouch
/// job approve {n}`).
pub fn requests_lines(requests: &[Value], card: Option<&Card>, command: &str) -> Vec<String> {
    let open: Vec<&Value> = requests
        .iter()
        .filter(|r| !r.get("used").and_then(Value::as_bool).unwrap_or(false))
        .collect();
    let text = |r: &Value, name: &str| {
        r.get(name)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let number = |r: &Value| r.get("n").and_then(Value::as_u64).unwrap_or(0);
    let approved = |r: &Value| r.get("approved").and_then(Value::as_bool).unwrap_or(false);
    let say_yes = |n: u64| command.replace("{n}", &n.to_string());
    let plural = |n: u64, one: &str| {
        if n == 1 {
            format!("{n} {one}")
        } else {
            format!("{n} {one}s")
        }
    };
    // (kind, line, action) -> [(caller, count, first n)], in the order each came.
    type Entry = (bool, String, String, Vec<(String, u64, u64)>);
    let mut entries: Vec<Entry> = Vec::new();
    for r in open.iter().filter(|r| !approved(r)) {
        let full = text(r, "kind") == "full";
        let (line, action) = (text(r, "lineId"), text(r, "action"));
        let at = match entries
            .iter()
            .position(|(f, l, a, _)| *f == full && *l == line && *a == action)
        {
            Some(at) => at,
            None => {
                entries.push((full, line, action, Vec::new()));
                entries.len() - 1
            }
        };
        let asked: Vec<(String, u64, u64)> = match r.get("agents").and_then(Value::as_array) {
            Some(agents) => agents
                .iter()
                .map(|a| {
                    let count = a.get("count").and_then(Value::as_u64).unwrap_or(1).max(1);
                    (text(a, "caller"), count, number(a))
                })
                .collect(),
            None => vec![(text(r, "caller"), 1, number(r))],
        };
        let agents = &mut entries[at].3;
        for (caller, count, n) in asked {
            match agents.iter_mut().find(|(c, _, _)| *c == caller) {
                Some((_, held, first)) => {
                    *held += count;
                    *first = (*first).min(n);
                }
                None => agents.push((caller, count, n)),
            }
        }
    }
    entries.sort_by_key(|(full, ..)| *full);
    let mut out = Vec::new();
    for (full, line, action, agents) in entries {
        let calls: u64 = agents.iter().map(|(_, count, _)| count).sum();
        let why = if full {
            match card
                .and_then(|c| c.line(&line))
                .and_then(|l| l.kind.limit())
            {
                Some(max) => format!("its limit of {max} is reached"),
                None => "its line is full".to_string(),
            }
        } else {
            "it needs your yes".to_string()
        };
        out.push(format!(
            "{action}: {} from {} {} for you, because {why}.",
            plural(calls, "call"),
            plural(agents.len() as u64, "agent"),
            if calls == 1 { "waits" } else { "wait" },
        ));
        for (caller, count, n) in agents {
            let who = if caller.is_empty() {
                "an agent"
            } else {
                caller.as_str()
            };
            out.push(format!(
                "  - {who} asked {}. Say yes to its first with: {}",
                plural(count, "time"),
                say_yes(n)
            ));
        }
    }
    for r in open.iter().filter(|r| approved(r)) {
        let arguments = r
            .get("arguments")
            .map(crate::jcs::canonicalize_to_string)
            .unwrap_or_else(|| "{}".into());
        out.push(format!(
            "request {} (approved): {} {arguments}. The agent's next try of it runs once",
            number(r),
            text(r, "action")
        ));
    }
    out
}

pub(crate) fn requests_json(request: &Value) -> Result<Value> {
    let m = object(request, &["fn", "requests", "card", "command"])?;
    let requests = match m.get("requests") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(r)) if r.iter().all(Value::is_object) => r.clone(),
        Some(_) => return Err(bad("\"requests\" must be the list a counter's read gives")),
    };
    let card = match m.get("card") {
        None | Some(Value::Null) => None,
        Some(card) => Some(Card::read(card)?),
    };
    let command = match m.get("command") {
        None | Some(Value::Null) => "vouch job approve {n}",
        Some(Value::String(c)) if c.contains("{n}") && !c.contains(['\n', '\r']) => c.as_str(),
        Some(_) => return Err(bad("\"command\" must be one line of text with {n} in it")),
    };
    Ok(json!({"lines": requests_lines(&requests, card.as_ref(), command)}))
}

pub(crate) fn from_text_json(request: &Value) -> Result<Value> {
    let m = object(request, &["fn", "text"])?;
    let text = m
        .get("text")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("\"text\" must be the card's YAML"))?;
    from_text(text)
}

#[cfg(test)]
#[path = "job_text_tests.rs"]
mod tests;
