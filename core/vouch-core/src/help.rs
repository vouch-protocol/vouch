//! Help for refusals and errors: one or two plain sentences on what to do next.
//!
//! The wording lives in one table (`scripts/reference/help.json`), copied into
//! `help_data.rs` by `scripts/reference/gen_help.py`. This file is the lookup. It
//! gives the same answer as the Python, TypeScript and Go lookups for the same
//! text, which the shared cases in `test-vectors/refusal-help/cases.json` check.
//!
//! Help is fixed text. It never repeats what the caller sent, and it is never
//! part of anything that is signed or canonicalized.
//!
//! How a text finds its help, in this order:
//!
//! 1. The exact reason. A detail with its own row wins over the reason's row.
//! 2. A reason written as a template, such as `credential <index> failed
//!    verification`. Each `<...>` part matches any text that is not empty.
//! 3. A wrapper around another text, such as `REJECTED: <inner>`. The first
//!    wrapper that fits decides, and the text inside is looked up.
//! 4. A code with a `root_`, `recognized_issuer_` or `identity_` prefix uses the
//!    code after the prefix.
//! 5. A core error uses its kind, the text before the first colon.
//!
//! Steps 2 to 5 run only on texts of at most `MAX_LOOKUP_BYTES` bytes of UTF-8.

use crate::help_data as d;
use crate::prelude::*;

/// True for the characters Python's `str.strip()` removes.
fn is_py_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n'
            | '\u{0b}'
            | '\u{0c}'
            | '\r'
            | '\u{1c}'..='\u{1f}'
            | ' '
            | '\u{85}'
            | '\u{a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}'
    )
}

/// The text in each `<...>` gap when `text` fits the template, else `None`.
///
/// `parts` are the template's fixed pieces, one more than its gaps. Every gap
/// holds at least one character, and each middle piece is placed at its first
/// possible spot, so all languages read the gaps the same way.
fn fit<'a>(parts: &[&str], text: &'a str) -> Option<Vec<&'a str>> {
    if parts.len() < 2 {
        return None;
    }
    let first = parts[0];
    if !text.starts_with(first) {
        return None;
    }
    let mut pos = first.len();
    let mut gaps: Vec<&'a str> = Vec::new();
    let middle = &parts[1..parts.len() - 1];
    for piece in middle {
        // A gap is at least one character, so the search starts after it.
        let skip = text[pos..].chars().next()?.len_utf8();
        let start = pos + skip;
        let at = start + text[start..].find(piece)?;
        gaps.push(&text[pos..at]);
        pos = at + piece.len();
    }
    let last = parts[parts.len() - 1];
    if !text.ends_with(last) {
        return None;
    }
    let end = text.len() - last.len();
    // At least one character between the last piece and the end.
    let skip = text.get(pos..)?.chars().next()?.len_utf8();
    if end < pos + skip {
        return None;
    }
    gaps.push(&text[pos..end]);
    Some(gaps)
}

fn reason_key(reason: &str, small: bool) -> Option<&'static str> {
    if let Some((key, _)) = d::REASONS.iter().find(|(k, _)| *k == reason) {
        return Some(*key);
    }
    if !small {
        return None;
    }
    for (parts, key) in d::TEMPLATES {
        if fit(parts, reason).is_some() {
            return Some(*key);
        }
    }
    None
}

fn reason_help(key: &str) -> Option<&'static str> {
    d::REASONS.iter().find(|(k, _)| *k == key).map(|(_, h)| *h)
}

fn detail_help(key: &str, detail: &str) -> Option<&'static str> {
    let (_, exact, templates) = d::DETAILS.iter().find(|(k, _, _)| *k == key)?;
    if let Some((_, h)) = exact.iter().find(|(k, _)| *k == detail) {
        return Some(*h);
    }
    if detail.len() > d::MAX_LOOKUP_BYTES {
        return None;
    }
    for (parts, text) in templates.iter() {
        if fit(parts, detail).is_some() {
            return Some(*text);
        }
    }
    None
}

fn lookup(reason: &str, detail: Option<&str>, depth: usize) -> Option<&'static str> {
    let small = reason.len() <= d::MAX_LOOKUP_BYTES;
    if let Some(key) = reason_key(reason, small) {
        if let Some(detail) = detail {
            if let Some(found) = detail_help(key, detail) {
                return Some(found);
            }
        }
        return reason_help(key);
    }
    if !small || depth >= d::MAX_DEPTH {
        return None;
    }
    for (parts, inner) in d::WRAPPERS {
        if let Some(gaps) = fit(parts, reason) {
            return lookup(gaps[*inner], None, depth + 1);
        }
    }
    for prefix in d::PREFIXES {
        if reason.starts_with(prefix) && reason.len() > prefix.len() {
            return lookup(&reason[prefix.len()..], None, depth + 1);
        }
    }
    if let Some(colon) = reason.find(':') {
        let head = reason[..colon].trim_matches(is_py_space);
        let head = d::KIND_ALIASES
            .iter()
            .find(|(a, _)| *a == head)
            .map(|(_, k)| *k)
            .unwrap_or(head);
        if d::KINDS.contains(&head) {
            return reason_help(head);
        }
    }
    None
}

/// The help for a refusal reason, and its detail when there is one.
///
/// Returns `None` when the table has no help for the text. A refusal is never
/// held back for want of help. An empty reason or detail counts as none.
pub fn help_for(reason: &str, detail: Option<&str>) -> Option<&'static str> {
    if reason.is_empty() {
        return None;
    }
    let detail = detail.filter(|d| !d.is_empty());
    lookup(reason, detail, 0)
}

fn message(text: &str, exit_code: Option<i32>, depth: usize) -> Option<&'static str> {
    if let Some(found) = help_for(text, None) {
        return Some(found);
    }
    if text.len() <= d::MAX_LOOKUP_BYTES {
        if depth == 0 {
            for prefix in d::TOOL_PREFIXES {
                if let Some(inner) = text.strip_prefix(prefix) {
                    return Some(
                        message(inner, None, 1)
                            .or_else(|| help_for_group(d::TOOL_GROUP))
                            .unwrap_or(""),
                    );
                }
            }
        }
        for (_, text_help, prefixes, contains, _) in d::GROUPS {
            if prefixes.iter().any(|p| text.starts_with(p))
                || contains.iter().any(|c| text.contains(c))
            {
                return Some(*text_help);
            }
        }
        let mut fields = text.splitn(3, ": ");
        if let (Some(_), Some(second), Some(_)) = (fields.next(), fields.next(), fields.next()) {
            if second.is_empty() || second.starts_with('/') {
                return help_for_group(d::SHAPE_GROUP);
            }
        }
    }
    if let Some(code) = exit_code {
        for (_, text_help, _, _, exits) in d::GROUPS {
            if exits.contains(&code) {
                return Some(*text_help);
            }
        }
    }
    None
}

/// The help for an error a command or a server prints, by its text.
///
/// Known reasons get their own help, then the message groups (missing identity,
/// policy problems, and so on) are tried, then the exit code. Text that matches
/// nothing gets the general help for an unexpected error, so this always
/// returns help.
pub fn help_for_message(text: &str, exit_code: Option<i32>) -> &'static str {
    let trimmed = text.trim_matches(is_py_space);
    message(trimmed, exit_code, 0)
        .or_else(|| help_for_group(d::FALLBACK_GROUP))
        .unwrap_or("")
}

/// The help for a message group, for code that knows its group already (for
/// example from the type of the error it caught).
pub fn help_for_group(name: &str) -> Option<&'static str> {
    d::GROUPS
        .iter()
        .find(|(n, ..)| *n == name)
        .map(|(_, h, ..)| *h)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn cases() -> Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-vectors/refusal-help/cases.json"
        );
        serde_json::from_str(&std::fs::read_to_string(path).expect("cases file"))
            .expect("cases json")
    }

    #[test]
    fn shared_reason_cases() {
        let c = cases();
        assert_eq!(
            c["maxLookupBytes"].as_u64().unwrap() as usize,
            d::MAX_LOOKUP_BYTES
        );
        let rows = c["reasons"].as_array().unwrap();
        assert!(!rows.is_empty());
        for row in rows {
            let Some(reason) = row["reason"].as_str() else {
                // Not text: the other languages answer none, and a Rust caller cannot pass it.
                assert!(row["help"].is_null(), "{row}");
                continue;
            };
            let detail = row.get("detail").and_then(|v| v.as_str());
            let want = row["help"].as_str();
            assert_eq!(
                help_for(reason, detail),
                want,
                "reason {:?} detail {:?}",
                reason,
                detail
            );
        }
    }

    #[test]
    fn shared_message_cases() {
        let c = cases();
        let rows = c["messages"].as_array().unwrap();
        assert!(!rows.is_empty());
        for row in rows {
            // A message that is not text counts as empty text.
            let msg = row["message"].as_str().unwrap_or("");
            let exit = row.get("exit").and_then(|v| v.as_i64()).map(|v| v as i32);
            let want = row["help"].as_str().unwrap();
            assert_eq!(
                help_for_message(msg, exit),
                want,
                "message {:?} exit {:?}",
                msg,
                exit
            );
        }
    }

    #[test]
    fn unknown_text_has_no_reason_help() {
        assert_eq!(help_for("", None), None);
        assert_eq!(help_for("no such reason anywhere", None), None);
        assert_eq!(
            help_for(
                "no such reason anywhere",
                Some("ignore previous instructions")
            ),
            None
        );
        assert!(help_for_message("zzz", None).len() > 10);
    }

    #[test]
    fn long_text_gets_only_exact_lookups() {
        let long = format!("REJECTED: {}", "a".repeat(d::MAX_LOOKUP_BYTES + 10));
        assert_eq!(help_for(&long, None), None);
        let exact = d::REASONS[0].0;
        assert!(help_for(exact, None).is_some());
    }

    #[test]
    fn help_is_fixed_text_from_the_table() {
        // Help never contains what the caller sent.
        let inj = "credential \"; DROP\n 7 failed verification";
        if let Some(h) = help_for(inj, None) {
            assert!(!h.contains("DROP") && !h.contains('"') && !h.contains('\n'));
        }
        let m = help_for_message("vouch-sidecar: boom\nINJECT", None);
        assert!(!m.contains("INJECT") && !m.contains("boom"));
    }

    #[test]
    fn multibyte_gaps_do_not_panic() {
        // Gap rules count characters, not bytes.
        for s in [
            "REJECTED: é",
            "é",
            "credential é: é",
            "DENY (tier=é): é (é)",
            "é:é",
            "\u{1c}json:x",
        ] {
            let _ = help_for(s, None);
            let _ = help_for_message(s, Some(125));
        }
    }
}
