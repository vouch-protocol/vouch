//! Help and codes for refusals and errors.
//!
//! Help is one or two plain sentences on what to do next ([`help_for`]). A code
//! is one fixed word for a refused chain of grants or a credential used again
//! ([`code_for`], [`REFUSAL_CODES`]), spelled the same in every language, so a
//! program can match on it.
//!
//! Both live in one table (`scripts/reference/help.json`), copied into
//! `help_data.rs` by `scripts/reference/gen_help.py`. This file is the lookup. It
//! gives the same answer as the Python, TypeScript and Go lookups for the same
//! text, which the shared cases in `test-vectors/refusal-help/cases.json` check.
//!
//! Help and codes are fixed text. They never repeat what the caller sent, they
//! are never part of anything that is signed or canonicalized, and nothing reads
//! a code to decide whether a call may run.
//!
//! How a text finds its row, in this order. The help and the code are both read
//! from that one row:
//!
//! 1. The exact reason. A detail with its own row wins over the reason's row.
//! 2. A reason written as a template, such as `credential <index> failed
//!    verification`. Each `<...>` part matches any text that is not empty.
//! 3. A wrapper around another text, such as `REJECTED: <inner>`. The first
//!    wrapper that fits decides, and the text inside is looked up.
//! 4. A code with a `root_`, `recognized_issuer_` or `identity_` prefix uses the
//!    code after the prefix.
//! 5. A core error, such as `json error: <text>`, uses the row of the text
//!    after its kind (one space after the colon is skipped) when that text has
//!    one, and else the row of its kind, the text before the first colon.
//!
//! A detail with a row of its own gives that row's help. The detail row is the
//! exact detail, or else the detail template it fits. A code comes from an
//! exact detail only.
//!
//! Steps 2 to 5 run only on texts of at most `MAX_LOOKUP_BYTES` bytes of UTF-8.
//!
//! A few reasons also have help for one case, such as which check failed
//! ([`help_for_case`], [`verifier_help_case`]). The reason, detail and code
//! stay as they are.

use crate::help_data as d;
use crate::prelude::*;

/// The fixed codes a refusal can carry, spelled the same in every language.
pub static REFUSAL_CODES: &[&str] = d::REFUSAL_CODES;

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

/// The table row a text belongs to: its key, and the detail that still counts.
type Row<'a> = (&'static str, Option<&'a str>);

/// The one walk through the table. Help and code both start from the row it
/// finds, so they never disagree on which row a text belongs to.
fn find<'a>(reason: &'a str, detail: Option<&'a str>, depth: usize) -> Option<Row<'a>> {
    let small = reason.len() <= d::MAX_LOOKUP_BYTES;
    if let Some(key) = reason_key(reason, small) {
        return Some((key, detail));
    }
    if !small || depth >= d::MAX_DEPTH {
        return None;
    }
    for (parts, inner) in d::WRAPPERS {
        if let Some(gaps) = fit(parts, reason) {
            return find(gaps[*inner], None, depth + 1);
        }
    }
    for prefix in d::PREFIXES {
        if reason.starts_with(prefix) && reason.len() > prefix.len() {
            return find(&reason[prefix.len()..], None, depth + 1);
        }
    }
    if let Some(colon) = reason.find(':') {
        let head = reason[..colon].trim_matches(is_py_space);
        let head = d::KIND_ALIASES
            .iter()
            .find(|(a, _)| *a == head)
            .map(|(_, k)| *k)
            .unwrap_or(head);
        if let Some(kind) = d::KINDS.iter().find(|k| **k == head) {
            // The text after the kind has the row when it has one.
            let rest = &reason[colon + 1..];
            let rest = rest.strip_prefix(' ').unwrap_or(rest);
            if !rest.is_empty() {
                if let Some((key, _)) = find(rest, None, depth + 1) {
                    return Some((key, None));
                }
            }
            return Some((*kind, None));
        }
    }
    None
}

/// [`find`] for what a caller gives: an empty reason has no row, and an empty
/// detail counts as none. A reason or detail that holds a zero byte has no row,
/// because the C ABI reads a text only up to a zero byte.
fn row<'a>(reason: &'a str, detail: Option<&'a str>) -> Option<Row<'a>> {
    if reason.is_empty() || reason.contains('\0') || detail.is_some_and(|d| d.contains('\0')) {
        return None;
    }
    find(reason, detail.filter(|d| !d.is_empty()), 0)
}

/// The help for a refusal reason, and its detail when there is one.
///
/// Returns `None` when the table has no help for the text. A refusal is never
/// held back for want of help. An empty reason or detail counts as none.
pub fn help_for(reason: &str, detail: Option<&str>) -> Option<&'static str> {
    let (key, detail) = row(reason, detail)?;
    detail
        .and_then(|detail| detail_help(key, detail))
        .or_else(|| reason_help(key))
}

/// The fixed code for a refusal reason, and its detail when there is one: one
/// of [`REFUSAL_CODES`], or `None` when the refusal has no code.
///
/// A code names a problem with a chain of grants, or a credential that was
/// already used. It is for showing, logging and testing. Never decide on it
/// whether a call may run. An empty reason or detail counts as none.
///
/// ```
/// use vouch_core::help::code_for;
///
/// assert_eq!(code_for("scope_exceeds_parent:resource", None), Some("scope_exceeds_parent"));
/// assert_eq!(code_for("credential already used", None), Some("nonce_replay"));
/// assert_eq!(code_for("no credential", None), None);
/// ```
pub fn code_for(reason: &str, detail: Option<&str>) -> Option<&'static str> {
    let (key, detail) = row(reason, detail)?;
    detail
        .and_then(|detail| {
            d::DETAIL_CODES
                .iter()
                .find(|(k, text, _)| *k == key && *text == detail)
                .map(|(_, _, code)| *code)
        })
        .or_else(|| reason_code(key))
}

fn reason_code(key: &str) -> Option<&'static str> {
    d::CODES.iter().find(|(k, _)| *k == key).map(|(_, c)| *c)
}

/// The fixed code when `reason` refuses a grant handed over as part of a
/// chain.
///
/// A text that says nothing about chains on its own, such as "the signature
/// does not verify", has a code here because the credential it refuses is a
/// grant. The few reasons no code fits stay without one. A text the table does
/// not list is about the grant's shape. An empty reason has none.
pub(crate) fn grant_code_for(reason: &str) -> Option<&'static str> {
    if reason.is_empty() {
        return None;
    }
    let key = row(reason, None).map(|(key, _)| key);
    if let Some(code) = key.and_then(reason_code) {
        return Some(code);
    }
    match key.and_then(|key| d::GRANT_CODES.iter().find(|(k, _)| *k == key)) {
        Some((_, code)) => *code,
        None => Some("malformed_delegation"),
    }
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

/// The help for one case of a refusal reason, such as which check failed,
/// when the caller knows the case ([`verifier_help_case`]). The case's help is
/// used when the table has it for this exact reason and detail; otherwise it is
/// [`help_for`]. An empty detail counts as none.
pub fn help_for_case(
    reason: &str,
    detail: Option<&str>,
    case: Option<&str>,
) -> Option<&'static str> {
    let given = detail.filter(|d| !d.is_empty());
    if let Some(case) = case {
        if !reason.contains('\0') {
            let found = d::CASES
                .iter()
                .find(|(r, c, _, _)| *r == reason && *c == case);
            if let Some((_, _, wanted, text)) = found {
                if wanted.is_none() || *wanted == given {
                    return Some(text);
                }
            }
        }
    }
    help_for(reason, detail)
}

/// [`help_for_case`], with a time the case's help may name, such as when a
/// request stopped being valid. The table's sentence for it is added only after
/// the case's own help, and only when `time` is written exactly as UTC ISO 8601
/// with Z. A caller hands over only a time it has checked: one from a signature
/// that holds.
pub fn help_for_case_at(
    reason: &str,
    detail: Option<&str>,
    case: Option<&str>,
    time: Option<&str>,
) -> Option<alloc::string::String> {
    let found = help_for_case(reason, detail, case)?;
    let given = detail.filter(|d| !d.is_empty());
    let own = case.and_then(|case| {
        d::CASES.iter().find(|(r, c, wanted, _)| {
            *r == reason && *c == case && (wanted.is_none() || *wanted == given)
        })
    });
    let sentence = case.and_then(|case| {
        d::CASE_TIMES
            .iter()
            .find(|(r, c, _, _)| *r == reason && *c == case)
    });
    match (own, sentence, time.filter(|t| is_utc_time(t))) {
        (Some(_), Some((_, _, before, after)), Some(time)) => {
            Some(alloc::format!("{found} {before}{time}{after}"))
        }
        _ => Some(found.into()),
    }
}

/// True when `text` is UTC ISO 8601 with Z, as the help names a time:
/// `YYYY-MM-DDTHH:MM:SS`, at most nine ASCII digits of fraction, then `Z`.
fn is_utc_time(text: &str) -> bool {
    let b = text.as_bytes();
    let digits =
        |r: core::ops::Range<usize>| b.get(r).is_some_and(|s| s.iter().all(u8::is_ascii_digit));
    if b.len() < 20 || !digits(0..4) || b[4] != b'-' || !digits(5..7) || b[7] != b'-' {
        return false;
    }
    if !digits(8..10) || b[10] != b'T' || !digits(11..13) || b[13] != b':' {
        return false;
    }
    if !digits(14..16) || b[16] != b':' || !digits(17..19) {
        return false;
    }
    match &b[19..] {
        [b'Z'] => true,
        [b'.', rest @ .., b'Z'] => {
            (1..=9).contains(&rest.len()) && rest.iter().all(u8::is_ascii_digit)
        }
        _ => false,
    }
}

/// The case of `credential did not verify` that fits what the verifier found:
/// its refusal text, and its cause (for the log) when it gave one. `None`
/// when no case fits, so the general help stays. A refusal for the validity
/// window has a case only when the signature was checked too, because only
/// then are the times the signer's.
pub fn verifier_help_case(reason: &str, cause: Option<&str>) -> Option<&'static str> {
    let cause = cause.filter(|c| !c.is_empty());
    d::VERIFIER_CASES
        .iter()
        .find(|(r, c, _)| *r == reason && *c == cause)
        .map(|(_, _, case)| *case)
}

/// The reason whose case [`verifier_help_case`] picks.
pub const VERIFIER_REASON: &str = d::VERIFIER_REASON;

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
                assert!(row["help"].is_null() && row["code"].is_null(), "{row}");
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
            assert!(row.get("code").is_some(), "{row}");
            assert_eq!(
                code_for(reason, detail),
                row["code"].as_str(),
                "reason {:?} detail {:?}",
                reason,
                detail
            );
        }
    }

    #[test]
    fn shared_case_lookups() {
        let c = cases();
        let rows = c["caseLookups"].as_array().unwrap();
        assert!(rows.len() >= d::CASES.len());
        for row in rows {
            let (Some(reason), Some(case)) = (row["reason"].as_str(), row["case"].as_str()) else {
                // A case that is not text is no case.
                if let Some(reason) = row["reason"].as_str() {
                    assert_eq!(
                        help_for_case(reason, None, None),
                        row["help"].as_str(),
                        "{row}"
                    );
                }
                continue;
            };
            let detail = row.get("detail").and_then(|v| v.as_str());
            assert_eq!(
                help_for_case(reason, detail, Some(case)),
                row["help"].as_str(),
                "{row}"
            );
        }
        let rows = c["caseTimeLookups"].as_array().unwrap();
        assert!(rows.len() >= 2 * d::CASE_TIMES.len());
        for row in rows {
            let Some(reason) = row["reason"].as_str() else {
                continue;
            };
            let detail = row.get("detail").and_then(|v| v.as_str());
            assert_eq!(
                help_for_case_at(reason, detail, row["case"].as_str(), row["time"].as_str())
                    .as_deref(),
                row["help"].as_str(),
                "{row}"
            );
        }
        let rows = c["verifierCases"].as_array().unwrap();
        assert!(rows.len() >= d::VERIFIER_CASES.len());
        for row in rows {
            let Some(reason) = row["reason"].as_str() else {
                continue;
            };
            let cause = row.get("cause").and_then(|v| v.as_str());
            assert_eq!(
                verifier_help_case(reason, cause),
                row["case"].as_str(),
                "{row}"
            );
        }
    }

    #[test]
    fn shared_code_list_and_grant_cases() {
        let c = cases();
        let words: Vec<&str> = c["refusalCodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w.as_str().unwrap())
            .collect();
        assert_eq!(REFUSAL_CODES, &words[..]);
        assert_eq!(words.len(), 12);
        let rows = c["grantCodes"].as_array().unwrap();
        assert!(rows.len() > d::GRANT_CODES.len());
        for row in rows {
            let want = row["code"].as_str();
            match row["reason"].as_str() {
                Some(reason) => assert_eq!(grant_code_for(reason), want, "{reason:?}"),
                None => assert_eq!(want, None, "{row}"),
            }
        }
    }

    #[test]
    fn a_code_is_always_a_word_of_the_list() {
        for (key, _) in d::REASONS {
            for code in [code_for(key, None), grant_code_for(key)]
                .into_iter()
                .flatten()
            {
                assert!(REFUSAL_CODES.contains(&code), "{key}: {code}");
            }
        }
        // What a caller sent never becomes a code, and never adds to one.
        for text in [
            "INJECT",
            "credential INJECT failed verification",
            "link 0: resource 'INJECT\n' is not within the granted 'x'",
            "scope_exceeds_parent:INJECT",
            "nonce_replay INJECT",
        ] {
            for code in [code_for(text, Some("INJECT")), grant_code_for(text)]
                .into_iter()
                .flatten()
            {
                assert!(REFUSAL_CODES.contains(&code), "{text}: {code}");
            }
        }
        assert_eq!(code_for("", Some("not valid JSON")), None);
        assert_eq!(code_for("no such reason anywhere", None), None);
        assert_eq!(grant_code_for(""), None);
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
        assert_eq!(code_for(&long, None), None);
        let wrapped = format!("REJECTED: {}", "credential already used");
        assert_eq!(code_for(&wrapped, None), Some("nonce_replay"));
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
            let _ = code_for(s, Some(s));
            let _ = grant_code_for(s);
        }
    }
}
