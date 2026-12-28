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
//! An argument written as a plain path that ends in `/` is "inside this
//! folder" (`within`). Any other value is that exact value, and a list is
//! "one of these". Quoted text is always a value. `{ within: x }`,
//! `{ value: x }` and `{ oneOf: [...] }` say it outright.

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::collections::BTreeSet;

use serde_json::{json, Map, Value};

use crate::error::{CoreError, Result};
use crate::job::{read_body, Card, Kind, Line, Rule};
use crate::rule_request::object;

fn bad(message: impl Into<String>) -> CoreError {
    CoreError::Json(message.into())
}

/// The longest YAML text read.
const MAX_TEXT: usize = 256 * 1024;

const TOP_KEYS: &[&str] = &["job", "ends_in", "target", "free", "limited", "ask_first"];
const LINE_WORDS: &[&str] = &["different", "max", "total"];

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

fn line_text(line: &Line) -> Result<String> {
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
    for (argument, rule) in &line.wheres {
        if LINE_WORDS.contains(&argument.as_str()) {
            return Err(bad(format!(
                "argument \"{argument}\" of {} has a name the YAML uses for itself",
                line.action
            )));
        }
        parts.push(format!("{}: {}", key_text(argument), rule_text(rule)));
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
pub fn to_text(body: &Value, target: Option<&str>) -> Result<String> {
    let (title, seconds, lines) = read_body(body)?;
    let mut out = format!(
        "job: {}\nends_in: {}\n",
        flow(&json!(title)),
        duration_text(seconds)
    );
    if let Some(target) = target {
        out.push_str(&format!("target: {}\n", flow(&json!(target))));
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
            out.push_str(&line_text(line)?);
            out.push('\n');
        }
    }
    Ok(out)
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
    Map(Vec<(String, Flow)>),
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
                let mut members: Vec<(String, Flow)> = Vec::new();
                loop {
                    self.skip_space();
                    if self.peek() == Some('}') {
                        self.at += 1;
                        break;
                    }
                    let key = match self.peek() {
                        Some('"') => self.quoted()?,
                        _ => self.plain(true),
                    };
                    self.skip_space();
                    if self.peek() != Some(':') || key.is_empty() {
                        return Err(self.err("each part inside { } is \"name: value\""));
                    }
                    self.at += 1;
                    if members.iter().any(|(k, _)| *k == key) {
                        return Err(self.err(&format!("\"{key}\" is given twice")));
                    }
                    let v = self.value(true, depth + 1)?;
                    members.push((key, v));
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
            for (k, v) in members {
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
            let (k, v) = &members[0];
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

fn read_line(text: &str, group: &str, line_no: usize) -> Result<Value> {
    let mut r = Reader::new(text, line_no);
    r.skip_space();
    let name = match r.peek() {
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
    };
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
        for (key, value) in &parts {
            match key.as_str() {
                "max" => max = Some(whole_number(value, "max", line_no)?),
                "different" => different = Some(name_of(value, "different", line_no)?),
                "total" => total = Some(name_of(value, "total", line_no)?),
                _ => {
                    wheres.insert(key.clone(), rule_of(value));
                }
            }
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

/// `job.fromText`: the card body (and the target, if the text names one)
/// from the YAML. A key it does not know is refused with its line number.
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
                    "line {n}: a \"- \" line belongs under free, limited or ask_first"
                )));
            };
            if trimmed.len() == content.len() {
                return Err(bad(format!("line {n}: indent the lines under {g}")));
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
            "free" | "limited" | "ask_first" => {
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
    let body = json!({
        "title": title,
        "endsIn": ends,
        "lines": lines.iter().map(|(_, l)| l.clone()).collect::<Vec<_>>(),
    });
    read_body(&body)?;
    let mut out = json!({ "body": body });
    if let Some(target) = target {
        out["target"] = json!(target);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// The screen
// ---------------------------------------------------------------------------

/// Letters that look like Latin ones but are not.
fn confusable(c: char) -> bool {
    matches!(
        c,
        'а' | 'е'
            | 'о'
            | 'р'
            | 'с'
            | 'у'
            | 'х'
            | 'і'
            | 'ј'
            | 'ѕ'
            | 'ԁ'
            | 'ӏ'
            | 'ο'
            | 'α'
            | 'ν'
            | 'ρ'
            | 'τ'
            | 'ι'
            | 'κ'
            | 'Α'
            | 'Β'
            | 'Ε'
            | 'Η'
            | 'Ι'
            | 'Κ'
            | 'Μ'
            | 'Ν'
            | 'Ο'
            | 'Ρ'
            | 'Τ'
            | 'Χ'
            | 'Υ'
            | 'Ζ'
            | 'А'
            | 'В'
            | 'Е'
            | 'К'
            | 'М'
            | 'Н'
            | 'О'
            | 'Р'
            | 'С'
            | 'Т'
            | 'Х'
    )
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

/// Why a value shown on the screen may not be what it looks like, if it may
/// not.
pub fn look_alike(text: &str) -> Option<String> {
    let scripts: BTreeSet<&str> = text.chars().filter_map(script_of).collect();
    if scripts.len() > 1 {
        return Some(format!(
            "mixes letters from {} scripts",
            scripts.into_iter().collect::<Vec<_>>().join(" and ")
        ));
    }
    if let Some(c) = text.chars().find(|c| confusable(*c)) {
        return Some(format!(
            "has \"{c}\" (U+{:04X}), which looks like a Latin letter",
            c as u32
        ));
    }
    let domain = text.rsplit_once('@').map(|(_, d)| d).unwrap_or(text);
    if domain.contains('.') && !domain.contains('/') {
        let labels: Vec<&str> = domain.split('.').collect();
        if labels.len() > 2
            && labels[..labels.len() - 1]
                .iter()
                .skip(1)
                .any(|l| TLDS.contains(l))
        {
            return Some(format!(
                "the domain {domain} only starts like a familiar one"
            ));
        }
        if domain.chars().count() > 40 {
            return Some(format!("the domain {domain} is very long"));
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
    parts.join(", ")
}

/// `job.show`: the screen the owner reads before saying yes, as plain text.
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
        ],
    )?;
    let (title, seconds, lines) = match (m.get("body"), m.get("card")) {
        (Some(body), None) => read_body(body)?,
        (None, Some(card)) => {
            let card = Card::read(card)?;
            let seconds = 0;
            (card.title, seconds, card.lines)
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
    let labels = m.get("labels").and_then(Value::as_object);
    let fence = m.get("fence").and_then(Value::as_str).unwrap_or("off");
    let key_locked = m.get("keyLocked").and_then(Value::as_bool).unwrap_or(false);
    let counted = m
        .get("countedAt")
        .and_then(Value::as_str)
        .unwrap_or("this computer");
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
        }
    }
    out.push_str("\nEverything else is refused.\n");
    out.push_str(&format!("Counted at: {counted}\n"));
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

/// `job.family`: the tree of the agents that called under a card, from the
/// store's members (each its DID and its parent's DID), with how deep it
/// goes. `last` is the member count when a growth note was last given, and
/// `lastAt`/`now` its time in seconds: a note is given when the count has
/// doubled since, at most once in 10 minutes.
pub fn family(request: &Value) -> Result<Value> {
    let m = object(request, &["fn", "members", "last", "lastAt", "now"])?;
    let members = m
        .get("members")
        .and_then(Value::as_array)
        .filter(|l| l.len() <= MAX_MEMBERS)
        .ok_or_else(|| bad("\"members\" must be a list of {did, parent}"))?;
    let mut parent_of: alloc::collections::BTreeMap<String, Option<String>> = Default::default();
    for member in members {
        let did = member
            .get("did")
            .and_then(Value::as_str)
            .ok_or_else(|| bad("every member has a \"did\""))?;
        let parent = member
            .get("parent")
            .and_then(Value::as_str)
            .map(String::from);
        parent_of.entry(did.into()).or_insert(parent);
    }
    let mut children: alloc::collections::BTreeMap<String, Vec<String>> = Default::default();
    let mut roots: Vec<String> = Vec::new();
    for (did, parent) in &parent_of {
        match parent {
            Some(p) if parent_of.contains_key(p) && p != did => {
                children.entry(p.clone()).or_default().push(did.clone());
            }
            _ => roots.push(did.clone()),
        }
    }
    // Walk from each root, breadth first; a member reached twice (a loop in
    // what the store holds) is shown once.
    let mut seen = BTreeSet::new();
    let mut deepest = 0usize;
    let mut tree: Vec<Value> = Vec::new();
    let mut queue: alloc::collections::VecDeque<(String, usize)> =
        roots.iter().map(|r| (r.clone(), 0)).collect();
    while let Some((did, depth)) = queue.pop_front() {
        if !seen.insert(did.clone()) {
            continue;
        }
        deepest = deepest.max(depth);
        let kids = children.get(&did).cloned().unwrap_or_default();
        tree.push(json!({
            "did": did,
            "parent": parent_of.get(&did).cloned().flatten(),
            "depth": depth,
            "helpers": kids.len(),
        }));
        for k in kids {
            queue.push_back((k, depth + 1));
        }
    }
    let count = seen.len() as u64;
    let helpers = count.saturating_sub(roots.len() as u64);
    let last = m.get("last").and_then(Value::as_u64).unwrap_or(0);
    let last_at = m.get("lastAt").and_then(Value::as_i64);
    let now = m.get("now").and_then(Value::as_i64);
    let doubled = helpers >= 2 && helpers >= last.saturating_mul(2).max(2);
    let quiet = match (last_at, now) {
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
    Ok(json!({
        "members": tree,
        "count": count,
        "helpers": helpers,
        "depth": deepest,
        "note": note,
    }))
}

// ---------------------------------------------------------------------------
// The rules
// ---------------------------------------------------------------------------

pub(crate) fn to_text_json(request: &Value) -> Result<Value> {
    let m = object(request, &["fn", "body", "target"])?;
    let target = match m.get("target") {
        None | Some(Value::Null) => None,
        Some(Value::String(t)) => Some(t.as_str()),
        Some(_) => return Err(bad("\"target\" must be text")),
    };
    Ok(json!({"text": to_text(m.get("body").unwrap_or(&Value::Null), target)?}))
}

pub(crate) fn look_alike_json(request: &Value) -> Result<Value> {
    let m = object(request, &["fn", "text"])?;
    let text = m
        .get("text")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("\"text\" must be text"))?;
    Ok(json!({ "warning": look_alike(text) }))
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
