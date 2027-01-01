//! Whether a value stands in the owner's own text.
//!
//! An argument pinned by a task must be a value somebody wrote. The rule, as
//! the reference has it (`vouch/profiles/governor/matching.py`):
//!
//! - letters are folded so case does not count, and each run of white space is
//!   one space;
//! - quotes around the value and `. ! ? ; : ,` at its end are taken off;
//! - the value is found in the text, with no letter, digit or underscore next
//!   to an end of it that is one;
//! - a number is looked for in its plain decimal form, so 100 matches "100"
//!   and not "1000".
//!
//! True, false, null, objects and lists never match.

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::Value;

use crate::python_word::WORD;

const QUOTES: &[char] = &[
    '"', '\'', '`', '\u{201c}', '\u{201d}', '\u{2018}', '\u{2019}',
];
const TRAILING: &[char] = &['.', '!', '?', ';', ':', ','];

/// Full case folding, one character at a time, as Python's `str.casefold`.
fn fold_char(c: char, out: &mut String) {
    match c {
        // Dotless i stays itself: it is not an i.
        '\u{131}' => out.push(c),
        '\u{1e9e}' => out.push_str("ss"),
        // Cherokee folds to its capital letters.
        '\u{13a0}'..='\u{13f5}' => out.push(c),
        '\u{13f8}'..='\u{13fd}' | '\u{ab70}'..='\u{abbf}' => out.extend(c.to_uppercase()),
        _ => {
            for upper in c.to_uppercase() {
                out.extend(upper.to_lowercase());
            }
        }
    }
}

fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// Folded, with each run of white space one space and none at the ends.
pub(crate) fn fold(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for word in text.split(is_space).filter(|w| !w.is_empty()) {
        if !out.is_empty() {
            out.push(' ');
        }
        word.chars().for_each(|c| fold_char(c, &mut out));
    }
    out
}

/// A float as plain decimal text: no exponent, no trailing zeros.
fn plain_float(f: f64) -> String {
    let shown = crate::grant_chain::py_repr_float(f);
    let (sign, shown) = match shown.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", shown.as_str()),
    };
    let (mantissa, exponent) = match shown.split_once('e') {
        Some((m, e)) => (m, e.parse::<i64>().unwrap_or(0)),
        None => (shown, 0),
    };
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = format!("{whole}{fraction}");
    let point = whole.len() as i64 + exponent;
    let mut text = if point <= 0 {
        format!("0.{}{digits}", "0".repeat(point.unsigned_abs() as usize))
    } else if point as usize >= digits.len() {
        format!("{digits}{}", "0".repeat(point as usize - digits.len()))
    } else {
        let (a, b) = digits.split_at(point as usize);
        format!("{a}.{b}")
    };
    if text.contains('.') {
        text = text.trim_end_matches('0').trim_end_matches('.').to_string();
    }
    let text = format!("{sign}{text}");
    if text == "-0" || text.is_empty() {
        "0".into()
    } else {
        text
    }
}

/// The form of `value` that is looked for, or None when it has none.
fn value_text(value: &Value) -> Option<String> {
    match value {
        Value::Number(n) => match (n.as_i64(), n.as_u64(), n.as_f64()) {
            (Some(i), _, _) => Some(i.to_string()),
            (_, Some(u), _) => Some(u.to_string()),
            (_, _, Some(f)) if f.is_finite() => Some(plain_float(f)),
            _ => None,
        },
        Value::String(s) => {
            let mut text = fold(s);
            loop {
                let next = text
                    .trim_matches(|c| QUOTES.contains(&c))
                    .trim_end_matches(|c| TRAILING.contains(&c))
                    .trim_matches(is_space)
                    .to_string();
                if next == text {
                    break;
                }
                text = next;
            }
            Some(text).filter(|t| !t.is_empty())
        }
        _ => None,
    }
}

/// Python's `\w` for text: `str.isalnum` or `_`. Rust's `is_alphanumeric`
/// takes more (vowel signs and other marks), so the reference's own list is
/// used.
pub(crate) fn word(c: char) -> bool {
    let c = u32::from(c);
    let at = WORD.partition_point(|&(_, last)| last < c);
    WORD.get(at).is_some_and(|&(first, _)| first <= c)
}

/// True when `value` is written in `text` by the rule above.
pub(crate) fn value_appears_in(value: &Value, text: &str) -> bool {
    let Some(needle) = value_text(value) else {
        return false;
    };
    let text = fold(text);
    let left = needle.chars().next().is_some_and(word);
    let right = needle.chars().next_back().is_some_and(word);
    let mut from = 0;
    while let Some(at) = text[from..].find(&needle) {
        let start = from + at;
        let end = start + needle.len();
        let before = text[..start].chars().next_back();
        let after = text[end..].chars().next();
        if !(left && before.is_some_and(word) || right && after.is_some_and(word)) {
            return true;
        }
        from = start + needle.chars().next().map_or(1, char::len_utf8);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_value_is_found_only_whole() {
        for (value, text) in [
            (json!(100), "send 100 to them"),
            (json!("LANDLORD-7"), "Pay \u{201c}landlord-7\u{201d}."),
            (json!(1200.0), "rent is 1200"),
            (json!("STRASSE"), "Stra\u{df}e 4"),
        ] {
            assert!(value_appears_in(&value, text), "{value} {text}");
        }
        for (value, text) in [
            (json!(100), "send 1000"),
            (json!("ana@example.com"), "juana@example.com"),
            (json!("i"), "\u{131}"),
            (json!(true), "true"),
            (json!(null), "null"),
            (json!("..."), "..."),
        ] {
            assert!(!value_appears_in(&value, text), "{value} {text}");
        }
    }

    /// Python's answers, from `scripts/gen_governor_vectors.py`.
    #[test]
    fn values_are_found_as_python_finds_them() {
        let vector: Value =
            serde_json::from_str(include_str!("../../../test-vectors/governor/vector.json"))
                .unwrap();
        for case in vector["matching"].as_array().unwrap() {
            let found = value_appears_in(&case["value"], case["text"].as_str().unwrap());
            assert_eq!(Value::Bool(found), case["found"], "{case}");
        }
        // Every character folds as Python's `casefold` folds it.
        let folds = vector["casefold"].as_object().unwrap();
        assert!(folds.len() > 1000);
        let mut wrong = Vec::new();
        let unknown = vector["unassigned"].as_array().unwrap();
        let known = |c: char| {
            !unknown
                .iter()
                .any(|r| (r[0].as_u64().unwrap()..=r[1].as_u64().unwrap()).contains(&u64::from(c)))
        };
        for c in (0..=0x10_FFFF).filter_map(char::from_u32) {
            let mut ours = String::new();
            fold_char(c, &mut ours);
            let theirs = folds
                .get(&c.to_string())
                .and_then(Value::as_str)
                .map_or_else(|| c.to_string(), String::from);
            if ours != theirs && known(c) {
                wrong.push(format!("U+{:04X}", u32::from(c)));
            }
        }
        assert!(wrong.is_empty(), "{wrong:?}");
        // A word character is exactly what Python's `\w` matches.
        let ranges = vector["word"].as_array().unwrap();
        let theirs = |c: u32| {
            ranges
                .iter()
                .any(|r| (r[0].as_u64().unwrap()..=r[1].as_u64().unwrap()).contains(&u64::from(c)))
        };
        let wrong: Vec<u32> = (0..=0x10_FFFF)
            .filter_map(char::from_u32)
            .filter(|c| word(*c) != theirs(u32::from(*c)))
            .map(u32::from)
            .collect();
        assert!(wrong.is_empty(), "{wrong:?}");
    }
}
