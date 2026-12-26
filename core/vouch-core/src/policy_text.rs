//! Reads the text of a policy file: strict JSON, with the line of an error.
//!
//! It refuses a key named twice, `NaN`, `Infinity`, a byte-order mark, half a
//! surrogate pair, very long whole numbers and deep nesting. A key named twice
//! and a number that is not finite are reported with where they are, and the
//! rest of the policy is still read, so one look shows every mistake.
//!
//! The same text gives the same answer as the Python reference
//! (`vouch/policy/_file.py`), the line number included.

use std::collections::HashMap;

use serde_json::Value;

use crate::grant_chain::{py_repr_float, py_repr_str};
use crate::nesting::text_too_deep;

/// The deepest nesting a policy file may have.
pub(crate) const MAX_DEPTH: usize = 64;

/// The longest whole number a policy file may hold, in digits.
const MAX_INT_DIGITS: usize = 4300;

/// The members of an object, in the order written.
pub(crate) type Members = [(String, Json)];

/// A JSON value as the file wrote it.
pub(crate) enum Json {
    Null,
    Bool(bool),
    /// A whole number, by its digits, so that a very big one stays exact.
    Int(String),
    /// A number written with a point or an exponent. It is always finite.
    Float(f64),
    Text(String),
    List(Vec<Json>),
    Object(Vec<(String, Json)>),
}

/// A policy text that was read: its value, and the problems inside it, each
/// with its JSON pointer.
pub(crate) struct Document {
    pub value: Json,
    pub problems: Vec<(String, String)>,
}

/// The value of a member, or `None` when it is not written.
pub(crate) fn member<'a>(members: &'a Members, key: &str) -> Option<&'a Json> {
    members.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

/// One token of a JSON pointer (RFC 6901).
pub(crate) fn pointer_token(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

/// A text for a message: at most 80 characters.
pub(crate) fn cut(text: &str) -> String {
    if text.chars().nth(80).is_none() {
        return text.to_string();
    }
    let short: String = text.chars().take(77).collect();
    format!("{short}...")
}

impl Json {
    /// The value as Python's `str` writes it, for a message.
    pub fn shown(&self) -> String {
        match self {
            Json::Text(text) => text.clone(),
            other => other.repr(),
        }
    }

    fn repr(&self) -> String {
        match self {
            Json::Null => "None".into(),
            Json::Bool(true) => "True".into(),
            Json::Bool(false) => "False".into(),
            Json::Int(digits) => digits.clone(),
            Json::Float(f) => py_repr_float(*f),
            Json::Text(text) => py_repr_str(text),
            Json::List(items) => {
                let items: Vec<String> = items.iter().map(Json::repr).collect();
                format!("[{}]", items.join(", "))
            }
            Json::Object(members) => {
                let members: Vec<String> = members
                    .iter()
                    .map(|(k, v)| format!("{}: {}", py_repr_str(k), v.repr()))
                    .collect();
                format!("{{{}}}", members.join(", "))
            }
        }
    }

    /// The same value for a rule that takes a [`Value`]. A whole number that
    /// does not fit becomes the nearest number that does.
    pub fn to_value(&self) -> Value {
        match self {
            Json::Null => Value::Null,
            Json::Bool(b) => (*b).into(),
            Json::Int(digits) => match digits.parse::<i64>() {
                Ok(n) => n.into(),
                Err(_) => digits
                    .parse::<f64>()
                    .unwrap_or(f64::MAX)
                    .clamp(f64::MIN, f64::MAX)
                    .into(),
            },
            Json::Float(f) => (*f).into(),
            Json::Text(text) => text.as_str().into(),
            Json::List(items) => items.iter().map(Json::to_value).collect(),
            Json::Object(members) => members
                .iter()
                .map(|(k, v)| (k.clone(), v.to_value()))
                .collect(),
        }
    }
}

/// Read a policy text that nests at most `max_depth` deep. The error is the
/// one thing to say about a text that cannot be read at all.
pub(crate) fn parse(bytes: &[u8], max_depth: usize) -> Result<Document, String> {
    if bytes.starts_with(b"\xef\xbb\xbf") {
        return Err("not valid JSON (it starts with a byte-order mark)".into());
    }
    let text =
        std::str::from_utf8(bytes).map_err(|_| "not valid JSON (not UTF-8 text)".to_string())?;
    if text_too_deep(bytes, max_depth) {
        return Err(format!("nested more than {MAX_DEPTH} levels"));
    }
    let raw = Scanner { text, at: 0 }
        .document()
        .map_err(|stop| match stop {
            Stop::At(at) => {
                let line = 1 + bytes[..at].iter().filter(|b| **b == b'\n').count();
                format!("not valid JSON (near line {line})")
            }
            Stop::LongNumber => "not valid JSON".into(),
        })?;
    let mut problems = Vec::new();
    match plain(raw, &mut String::new(), &mut problems) {
        Some(value) => Ok(Document { value, problems }),
        None => Err("not valid JSON".into()),
    }
}

/// A value as it was read, before the checks that need the whole of it: a key
/// written twice keeps its last value, and nothing is said about the first.
enum Raw {
    Plain(Json),
    /// `NaN`, `Infinity`, or a number too big to be finite.
    NotFinite,
    /// A text, or an object with a key, that holds half a surrogate pair.
    NotText,
    List(Vec<Raw>),
    Object {
        members: Vec<(String, Raw)>,
        /// The keys written more than once.
        twice: Vec<String>,
    },
}

/// Why the reader stopped.
enum Stop {
    /// What stands here is not JSON.
    At(usize),
    /// A whole number of more than [`MAX_INT_DIGITS`] digits.
    LongNumber,
}

/// Reads JSON the way Python's `json` module does. Each step stops at the
/// same place, so the line in a message is the same too.
struct Scanner<'a> {
    text: &'a str,
    at: usize,
}

impl Scanner<'_> {
    fn byte(&self, at: usize) -> Option<u8> {
        self.text.as_bytes().get(at).copied()
    }

    fn space(&mut self) {
        while matches!(self.byte(self.at), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    /// Step over `byte` when it is next.
    fn take(&mut self, byte: u8) -> bool {
        let found = self.byte(self.at) == Some(byte);
        self.at += usize::from(found);
        found
    }

    fn document(mut self) -> Result<Raw, Stop> {
        self.space();
        let value = self.value()?;
        self.space();
        if self.at != self.text.len() {
            return Err(Stop::At(self.at));
        }
        Ok(value)
    }

    fn value(&mut self) -> Result<Raw, Stop> {
        match self.byte(self.at) {
            Some(b'{') => return self.object(),
            Some(b'[') => return self.list(),
            Some(b'"') => {
                let text = self.string()?;
                return Ok(text.map_or(Raw::NotText, |t| Raw::Plain(Json::Text(t))));
            }
            Some(b'0'..=b'9') => return self.number(),
            _ => {}
        }
        for (word, value) in [
            ("null", Raw::Plain(Json::Null)),
            ("true", Raw::Plain(Json::Bool(true))),
            ("false", Raw::Plain(Json::Bool(false))),
            ("NaN", Raw::NotFinite),
            ("Infinity", Raw::NotFinite),
            ("-Infinity", Raw::NotFinite),
        ] {
            if self.text[self.at..].starts_with(word) {
                self.at += word.len();
                return Ok(value);
            }
        }
        self.number()
    }

    fn object(&mut self) -> Result<Raw, Stop> {
        self.at += 1;
        let mut members: Vec<(String, Raw)> = Vec::new();
        let mut twice = Vec::new();
        // Where each key is in `members`, and whether it was seen again.
        let mut seen: HashMap<String, (usize, bool)> = HashMap::new();
        let mut not_text = false;
        self.space();
        let mut more = !self.take(b'}');
        while more {
            if self.byte(self.at) != Some(b'"') {
                return Err(Stop::At(self.at));
            }
            let key = self.string()?;
            self.space();
            if !self.take(b':') {
                return Err(Stop::At(self.at));
            }
            self.space();
            let value = self.value()?;
            match key {
                None => not_text = true,
                Some(key) => match seen.get_mut(&key) {
                    None => {
                        seen.insert(key.clone(), (members.len(), false));
                        members.push((key, value));
                    }
                    Some((index, again)) => {
                        members[*index].1 = value;
                        if !*again {
                            *again = true;
                            twice.push(key);
                        }
                    }
                },
            }
            more = self.next_or(b'}')?;
        }
        Ok(if not_text {
            Raw::NotText
        } else {
            Raw::Object { members, twice }
        })
    }

    fn list(&mut self) -> Result<Raw, Stop> {
        self.at += 1;
        let mut items = Vec::new();
        self.space();
        let mut more = !self.take(b']');
        while more {
            items.push(self.value()?);
            more = self.next_or(b']')?;
        }
        Ok(Raw::List(items))
    }

    /// After an item: true for a comma, with the next item in front, and
    /// false for `end`.
    fn next_or(&mut self, end: u8) -> Result<bool, Stop> {
        self.space();
        if self.take(end) {
            return Ok(false);
        }
        if !self.take(b',') {
            return Err(Stop::At(self.at));
        }
        self.space();
        Ok(true)
    }

    /// A string, or `None` when it holds half a surrogate pair. No string
    /// runs over a line end, so an error in it is on the line it starts on.
    fn string(&mut self) -> Result<Option<String>, Stop> {
        let start = self.at;
        let stop = || Stop::At(start);
        self.at += 1;
        let mut out = String::new();
        let mut whole = true;
        loop {
            let from = self.at;
            while !matches!(self.byte(self.at), None | Some(b'"' | b'\\' | 0..=0x1f)) {
                self.at += 1;
            }
            out.push_str(&self.text[from..self.at]);
            if self.take(b'"') {
                return Ok(whole.then_some(out));
            }
            if !self.take(b'\\') {
                return Err(stop());
            }
            let escape = self.byte(self.at).ok_or_else(stop)?;
            self.at += 1;
            out.push(match escape {
                b'"' | b'\\' | b'/' => char::from(escape),
                b'b' => '\u{8}',
                b'f' => '\u{c}',
                b'n' => '\n',
                b'r' => '\r',
                b't' => '\t',
                b'u' => match char::from_u32(self.unit().ok_or_else(stop)?) {
                    Some(c) => c,
                    None => {
                        whole = false;
                        continue;
                    }
                },
                _ => return Err(stop()),
            });
        }
    }

    /// The code point after a `\u`, read from two escapes for a surrogate
    /// pair. Half a pair comes back as it is. `None` without four hex digits.
    fn unit(&mut self) -> Option<u32> {
        let unit = self.hex4(self.at)?;
        self.at += 4;
        if (0xd800..0xdc00).contains(&unit) && self.text[self.at..].starts_with("\\u") {
            let low = self.hex4(self.at + 2)?;
            if (0xdc00..0xe000).contains(&low) {
                self.at += 6;
                return Some(0x10000 + ((unit - 0xd800) << 10) + (low - 0xdc00));
            }
        }
        Some(unit)
    }

    fn hex4(&self, at: usize) -> Option<u32> {
        (at..at + 4).try_fold(0, |unit, i| {
            Some(unit * 16 + char::from(self.byte(i)?).to_digit(16)?)
        })
    }

    /// Where the digits that start at `at` end.
    fn digits(&self, mut at: usize) -> usize {
        while self.byte(at).is_some_and(|b| b.is_ascii_digit()) {
            at += 1;
        }
        at
    }

    fn number(&mut self) -> Result<Raw, Stop> {
        let start = self.at;
        let first = start + usize::from(self.byte(start) == Some(b'-'));
        let whole = match self.byte(first) {
            Some(b'0') => first + 1,
            Some(b'1'..=b'9') => self.digits(first),
            _ => return Err(Stop::At(start)),
        };
        // A point or an exponent counts only with digits after it.
        let mut end = whole;
        if self.byte(end) == Some(b'.') && self.digits(end + 1) > end + 1 {
            end = self.digits(end + 1);
        }
        if matches!(self.byte(end), Some(b'e' | b'E')) {
            let signed = matches!(self.byte(end + 1), Some(b'+' | b'-'));
            let power = end + 1 + usize::from(signed);
            if self.digits(power) > power {
                end = self.digits(power);
            }
        }
        self.at = end;
        let text = &self.text[start..end];
        if end == whole {
            if end - first > MAX_INT_DIGITS {
                return Err(Stop::LongNumber);
            }
            let digits = if text == "-0" { "0" } else { text };
            return Ok(Raw::Plain(Json::Int(digits.into())));
        }
        Ok(match text.parse::<f64>() {
            Ok(f) if f.is_finite() => Raw::Plain(Json::Float(f)),
            _ => Raw::NotFinite,
        })
    }
}

/// The plain value of what was read, with its problems. A number that is not
/// finite becomes null, so it also fails the check of what goes there. `None`
/// when a text in it holds half a surrogate pair.
fn plain(raw: Raw, path: &mut String, problems: &mut Vec<(String, String)>) -> Option<Json> {
    let mut problem = |path: &str, message: String| {
        let at = if path.is_empty() { "/" } else { path };
        problems.push((at.into(), message));
    };
    let depth = path.len();
    Some(match raw {
        Raw::Plain(value) => value,
        Raw::NotText => return None,
        Raw::NotFinite => {
            problem(path, "NaN and Infinity are not allowed".into());
            Json::Null
        }
        Raw::List(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (index, item) in items.into_iter().enumerate() {
                path.push_str(&format!("/{index}"));
                out.push(plain(item, path, problems)?);
                path.truncate(depth);
            }
            Json::List(out)
        }
        Raw::Object { members, twice } => {
            for key in twice {
                problem(path, format!("duplicate key \"{}\"", cut(&key)));
            }
            let mut out = Vec::with_capacity(members.len());
            for (key, item) in members {
                path.push('/');
                path.push_str(&pointer_token(&key));
                out.push((key, plain(item, path, problems)?));
                path.truncate(depth);
            }
            Json::Object(out)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Document {
        match parse(text.as_bytes(), MAX_DEPTH) {
            Ok(document) => document,
            Err(why) => panic!("{text:?}: {why}"),
        }
    }

    fn refusal(bytes: &[u8]) -> String {
        match parse(bytes, MAX_DEPTH) {
            Ok(_) => "read".into(),
            Err(why) => why,
        }
    }

    #[test]
    fn a_text_that_is_not_json_names_its_line() {
        for (text, line) in [
            ("", 1),
            ("\n \n", 3),
            ("{\n  \"a\" 1\n}", 2),
            ("{\n  \"a\": 1,\n}", 3),
            ("{\n  \"a\": 1\n", 3),
            ("{\n1: 2}", 2),
            ("[1\n2]", 2),
            ("[1,\n\n]", 3),
            ("{} \n x", 2),
            ("[\n\"a\nb\"]", 2),
            ("[\n\"a", 2),
            ("[\"\\x\"]", 1),
            ("[\"\\é\"]", 1),
            ("[\"\\u+123\"]", 1),
            ("[\"\\u12\"]", 1),
            ("[\"\\u12é\"]", 1),
            ("[\"\\ud800\\u12\"]", 1),
            ("[\"\\ud800\\u\"]", 1),
            ("[\"\\", 1),
            ("[\"\\u", 1),
            ("'a'", 1),
            ("nul", 1),
            ("nullx", 1),
            ("é", 1),
            ("-", 1),
            ("-Infinit", 1),
            ("+1", 1),
            ("01", 1),
            ("1.", 1),
            (".5", 1),
            ("1e", 1),
            ("1e+", 1),
            ("1.e5", 1),
            ("[1,2", 1),
            ("// a\n1", 1),
        ] {
            let want = format!("not valid JSON (near line {line})");
            assert_eq!(refusal(text.as_bytes()), want, "{text:?}");
        }
    }

    #[test]
    fn half_a_surrogate_pair_is_refused_and_a_whole_one_is_read() {
        for text in [
            r#""\ud800""#,
            r#""\udc00""#,
            r#""\udc00\ud800""#,
            r#""\ud800\u0041""#,
            r#""\ud800\ud83d\ude00""#,
            r#"{"\ud800": 1}"#,
            r#"[{"a": {"b\udfff": 1}}]"#,
        ] {
            assert_eq!(refusal(text.as_bytes()), "not valid JSON", "{text}");
        }
        assert_eq!(read(r#""\ud83d\ude00é\n\u00e9""#).value.shown(), "😀é\né");
        // The last value of a key is the one that counts.
        let doc = read(r#"{"a": "\ud800", "a": 1}"#);
        assert_eq!(doc.problems, [("/".into(), "duplicate key \"a\"".into())]);
    }

    #[test]
    fn a_long_whole_number_is_refused_and_a_big_one_stays_exact() {
        let digits = "9".repeat(4300);
        assert_eq!(read(&digits).value.shown(), digits);
        for text in [format!("{digits}9"), format!("[1, -{digits}9]")] {
            assert_eq!(refusal(text.as_bytes()), "not valid JSON");
        }
        // With a point it is no whole number.
        assert_eq!(read(&format!("0.{digits}9")).value.shown(), "1.0");
    }

    #[test]
    fn problems_name_where_they_are() {
        let doc = read(
            r#"{"a/b": {"x~": [1, NaN, {"k": 1, "k": 2, "k": 3}]}, "z": 1e999,
                "a/b": {"x~": [Infinity, {"k": 1, "k": -Infinity}]}}"#,
        );
        let got: Vec<(&str, &str)> = doc
            .problems
            .iter()
            .map(|(p, m)| (p.as_str(), m.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("/", "duplicate key \"a/b\""),
                ("/a~1b/x~0/0", "NaN and Infinity are not allowed"),
                ("/a~1b/x~0/1", "duplicate key \"k\""),
                ("/a~1b/x~0/1/k", "NaN and Infinity are not allowed"),
                ("/z", "NaN and Infinity are not allowed"),
            ]
        );
        assert_eq!(read("NaN").problems[0].0, "/");
    }

    #[test]
    fn deep_nesting_is_refused_before_it_is_read() {
        let deep = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
        read(&deep(64));
        // Brackets in a string are only text.
        read(&format!("\"{}\"", "[".repeat(1000)));
        for text in [deep(65), "[".repeat(1 << 20), "{\"a\":".repeat(1 << 17)] {
            assert_eq!(refusal(text.as_bytes()), "nested more than 64 levels");
        }
    }

    #[test]
    fn a_byte_order_mark_and_bad_bytes_are_refused() {
        let mark = "not valid JSON (it starts with a byte-order mark)";
        assert_eq!(refusal(b"\xef\xbb\xbf\xff{}"), mark);
        // The last one is half a surrogate pair, written straight.
        for bytes in [&b"\"\xff\""[..], b"\"\xc0\x80\"", b"\"\xed\xa0\x80\""] {
            assert_eq!(refusal(bytes), "not valid JSON (not UTF-8 text)");
        }
    }

    #[test]
    fn values_are_shown_as_python_shows_them() {
        for (text, want) in [
            ("null", "None"),
            ("true", "True"),
            ("-0", "0"),
            ("-0.0", "-0.0"),
            ("1e16", "1e+16"),
            ("1.50", "1.5"),
            ("\"it's\"", "it's"),
            (
                r#"["it's", {"a": null, "b": [false, 2.0]}, "\n"]"#,
                r#"["it's", {'a': None, 'b': [False, 2.0]}, '\n']"#,
            ),
        ] {
            assert_eq!(read(text).value.shown(), want, "{text}");
        }
        assert_eq!(cut(&"é".repeat(80)), "é".repeat(80));
        assert_eq!(cut(&"é".repeat(81)), "é".repeat(77) + "...");
    }

    #[test]
    fn a_number_that_does_not_fit_stays_a_number() {
        let doc = read(&format!("[7, -7, 1.5, 1{0}, -1{0}]", "0".repeat(400)));
        assert_eq!(
            doc.value.to_value(),
            serde_json::json!([7, -7, 1.5, f64::MAX, f64::MIN])
        );
    }
}
