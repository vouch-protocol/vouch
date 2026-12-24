//! Whether a text is in its one Unicode form and holds no letter that cannot
//! be seen.
//!
//! Unicode can write some texts in more than one way. An accented letter can
//! be one character, or a letter and a separate accent. A full-width `/` reads
//! as a plain `/` to some programs. A signer and a guard could then each see a
//! different thing, so a signed call refuses such a text.
//!
//! Python, the reference, asks `unicodedata.normalize("NFC", text) == text`
//! and the same for NFKC. This file asks the same questions with the tables in
//! `text_form_data.rs`, which `scripts/gen_text_form.py` takes from Python's
//! own `unicodedata`. NFC is worked out in full: split every character, put
//! the accents in their fixed order, join them again, and compare. NFKC needs
//! one more table: the characters NFKC writes otherwise than NFC does.

#[allow(unused_imports)]
use crate::prelude::*;

use crate::py_printable::is_printable;
use crate::text_form_data::{COMBINING, COMPATIBLE, COMPOSE, DECOMPOSE};

/// What is wrong with a text, in the order the checks run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TextProblem {
    /// A character that cannot be seen: a control character, a line break or
    /// an invisible mark (Python's `str.isprintable()` is false).
    Unseen,
    /// A letter and its accent written as two characters where Unicode also
    /// writes them as one (the text is not in NFC).
    TwoForms,
    /// A character Unicode reads as another one, such as a full-width `/` or a
    /// ligature (the text is in NFC, and not in NFKC).
    ReadAsAnother,
}

/// The first problem `text` has, or None when it is plain.
pub(crate) fn text_problem(text: &str) -> Option<TextProblem> {
    if !text.chars().all(is_printable) {
        return Some(TextProblem::Unseen);
    }
    if !is_nfc(text) {
        return Some(TextProblem::TwoForms);
    }
    if !is_nfkc(text) {
        return Some(TextProblem::ReadAsAnother);
    }
    None
}

/// Whether `text` is already in NFC: `unicodedata.normalize("NFC", text) ==
/// text` in Python.
pub(crate) fn is_nfc(text: &str) -> bool {
    if text.is_ascii() {
        return true;
    }
    let given: Vec<u32> = text.chars().map(u32::from).collect();
    nfc(&given) == given
}

/// Whether `text` is already in NFKC.
///
/// NFKC is NFC after one more step, and that step changes only the characters
/// in `COMPATIBLE`. So a text is in NFKC when it is in NFC and holds none of
/// them.
pub(crate) fn is_nfkc(text: &str) -> bool {
    !text.chars().any(|c| in_ranges(COMPATIBLE, u32::from(c))) && is_nfc(text)
}

// Hangul syllables are split and joined by a formula (Unicode, section 3.12).
const S_BASE: u32 = 0xAC00;
const L_BASE: u32 = 0x1100;
const V_BASE: u32 = 0x1161;
const T_BASE: u32 = 0x11A7;
const L_COUNT: u32 = 19;
const V_COUNT: u32 = 21;
const T_COUNT: u32 = 28;
const N_COUNT: u32 = V_COUNT * T_COUNT;
const S_COUNT: u32 = L_COUNT * N_COUNT;

/// The NFC form of the code points `given`.
fn nfc(given: &[u32]) -> Vec<u32> {
    let mut split = Vec::with_capacity(given.len() + 8);
    for &c in given {
        decompose(c, &mut split);
    }
    order_accents(&mut split);
    compose(&split)
}

/// Every part of `c`, at every level, added to `out`.
fn decompose(c: u32, out: &mut Vec<u32>) {
    if (S_BASE..S_BASE + S_COUNT).contains(&c) {
        let index = c - S_BASE;
        out.push(L_BASE + index / N_COUNT);
        out.push(V_BASE + (index % N_COUNT) / T_COUNT);
        if !index.is_multiple_of(T_COUNT) {
            out.push(T_BASE + index % T_COUNT);
        }
        return;
    }
    match DECOMPOSE.binary_search_by_key(&c, |row| row.0) {
        Ok(at) => {
            let (_, first, second) = DECOMPOSE[at];
            decompose(first, out);
            if second != 0 {
                decompose(second, out);
            }
        }
        Err(_) => out.push(c),
    }
}

/// The combining class of `c`: 0 for a character that is not an accent.
fn class(c: u32) -> u8 {
    let at = COMBINING.partition_point(|row| row.0 <= c);
    match at.checked_sub(1).map(|i| COMBINING[i]) {
        Some((_, last, class)) if c <= last => class,
        _ => 0,
    }
}

/// Whether one of the `(first, last)` ranges holds `c`.
fn in_ranges(ranges: &[(u32, u32)], c: u32) -> bool {
    let at = ranges.partition_point(|row| row.0 <= c);
    at.checked_sub(1).is_some_and(|i| c <= ranges[i].1)
}

/// Put each run of accents in the order of their classes. Accents of one
/// class keep their order (a stable sort, as Unicode asks).
fn order_accents(text: &mut [u32]) {
    let mut at = 0;
    while at < text.len() {
        if class(text[at]) == 0 {
            at += 1;
            continue;
        }
        let start = at;
        while at < text.len() && class(text[at]) != 0 {
            at += 1;
        }
        text[start..at].sort_by_key(|&c| class(c));
    }
}

/// The one character NFC writes for `first` then `second`, or None.
fn join(first: u32, second: u32) -> Option<u32> {
    let leading = (L_BASE..L_BASE + L_COUNT).contains(&first);
    if leading && (V_BASE..V_BASE + V_COUNT).contains(&second) {
        return Some(S_BASE + (first - L_BASE) * N_COUNT + (second - V_BASE) * T_COUNT);
    }
    let syllable = first.wrapping_sub(S_BASE);
    let trailing = second > T_BASE && second < T_BASE + T_COUNT;
    if syllable < S_COUNT && syllable.is_multiple_of(T_COUNT) && trailing {
        return Some(first + (second - T_BASE));
    }
    COMPOSE
        .binary_search_by_key(&(first, second), |row| (row.0, row.1))
        .ok()
        .map(|at| COMPOSE[at].2)
}

/// Join what can be joined, as Unicode's canonical composition does. Each
/// character joins the last character of class 0 before it, unless a
/// character between them is in the way: one of class 0, or of a class at
/// least its own.
fn compose(split: &[u32]) -> Vec<u32> {
    let mut out: Vec<u32> = Vec::with_capacity(split.len());
    // Where the last character of class 0 is in `out`, and the class of the
    // last character after it that did not join it.
    let mut starter: Option<usize> = None;
    let mut last: Option<u8> = None;
    for &c in split {
        let own = class(c);
        if let Some(at) = starter {
            let blocked = last.is_some_and(|before| before >= own);
            if !blocked {
                if let Some(joined) = join(out[at], c) {
                    out[at] = joined;
                    continue;
                }
            }
        }
        if own == 0 {
            starter = Some(out.len());
            last = None;
        } else {
            last = Some(own);
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rising<T: PartialOrd>(rows: &[T]) -> bool {
        rows.windows(2).all(|w| w[0] < w[1])
    }

    #[test]
    fn the_tables_are_sorted() {
        assert!(COMBINING.iter().all(|r| r.0 <= r.1 && r.2 != 0));
        assert!(COMBINING.windows(2).all(|w| w[0].1 < w[1].0));
        assert!(rising(&DECOMPOSE.iter().map(|r| r.0).collect::<Vec<_>>()));
        assert!(rising(
            &COMPOSE.iter().map(|r| (r.0, r.1)).collect::<Vec<_>>()
        ));
        assert!(COMPATIBLE.iter().all(|r| r.0 <= r.1));
        assert!(COMPATIBLE.windows(2).all(|w| w[0].1 < w[1].0));
        assert_eq!(crate::text_form_data::UNICODE_VERSION.split('.').count(), 3);
        // One Unicode version for every table in the core.
        assert_eq!(crate::text_form_data::UNICODE_VERSION, "15.0.0");
    }

    #[test]
    fn plain_text_in_any_script_is_fine() {
        for text in [
            "",
            "q3.txt",
            "résumé-日本語",
            "Ελληνικά",
            "русский",
            "한국어",
            "தமிழ் கா",
            "ಕನ್ನಡ",
            "മലയാളം",
            "हिन्दी",
            // An accent with no one-character form stays two characters.
            "x\u{301}",
        ] {
            assert_eq!(text_problem(text), None, "{text:?}");
        }
    }

    #[test]
    fn each_problem_is_found_in_its_order() {
        let cases = [
            ("q\u{200b}3", TextProblem::Unseen),
            ("q3\u{202e}txt", TextProblem::Unseen),
            ("\u{feff}q3", TextProblem::Unseen),
            ("q3\nq4", TextProblem::Unseen),
            ("q3\u{0}", TextProblem::Unseen),
            ("q\u{a0}3", TextProblem::Unseen),
            ("re\u{301}sume\u{301}", TextProblem::TwoForms),
            ("\u{1100}\u{1161}", TextProblem::TwoForms),
            ("\u{ac00}\u{11a8}", TextProblem::TwoForms),
            ("a\u{323}\u{302}", TextProblem::TwoForms),
            ("\u{212b}", TextProblem::TwoForms),
            (
                "\u{ff0e}\u{ff0e}\u{ff0f}payroll",
                TextProblem::ReadAsAnother,
            ),
            ("\u{fb01}le", TextProblem::ReadAsAnother),
            ("\u{2024}\u{2024}/payroll", TextProblem::ReadAsAnother),
            ("\u{1e9b}", TextProblem::ReadAsAnother),
            // A character that cannot be seen is found first, then NFC.
            ("e\u{301}\u{200b}", TextProblem::Unseen),
            ("\u{fb01}e\u{301}", TextProblem::TwoForms),
        ];
        for (text, want) in cases {
            assert_eq!(text_problem(text), Some(want), "{text:?}");
        }
    }

    #[test]
    fn accents_are_put_in_order_before_they_join() {
        // a, dot below (class 220), circumflex (230): NFC is one character.
        assert_eq!(nfc(&[0x61, 0x323, 0x302]), vec![0x1EAD]);
        // The other order gives the same.
        assert_eq!(nfc(&[0x61, 0x302, 0x323]), vec![0x1EAD]);
        // Two accents of one class keep their order: the second is blocked.
        assert_eq!(nfc(&[0x61, 0x301, 0x300]), vec![0xE1, 0x300]);
        // A Hangul syllable, joined in two steps.
        assert_eq!(nfc(&[0x1100, 0x1161, 0x11A8]), vec![0xAC01]);
        // A character NFC never writes is split for good.
        assert_eq!(nfc(&[0x2126]), vec![0x3A9]);
    }

    fn letter(text: &str) -> char {
        match text_problem(text) {
            None => 'p',
            Some(TextProblem::Unseen) => 'u',
            Some(TextProblem::TwoForms) => 't',
            Some(TextProblem::ReadAsAnother) => 'r',
        }
    }

    /// With `VOUCH_TEXT_FORM_CASES` set to a file of Python's answers, every
    /// character alone, after "a" and before an accent, and many random
    /// texts, get the same answer. The answers from Python 3.13 (Unicode
    /// 15.1) may differ in one way only: a text that holds a character
    /// Unicode 15.1 added is one that cannot be seen here, as in Python 3.12.
    /// Those are counted.
    #[test]
    fn every_character_gets_the_python_answer() {
        let Ok(path) = std::env::var("VOUCH_TEXT_FORM_CASES") else {
            return;
        };
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).expect("read the cases"))
                .expect("cases");
        let added = |c: char| matches!(c as u32, 0x2FFC..=0x2FFF | 0x31EF | 0x2EBF0..=0x2EE5D);
        let mut stricter: Vec<String> = Vec::new();
        let mut check = |text: &str, want: char| {
            let got = letter(text);
            if got == want {
                return;
            }
            // Unseen here only for the characters Unicode 15.1 added.
            let others_seen = text.chars().filter(|c| !added(*c)).all(is_printable);
            let newer = got == 'u' && text.chars().any(added) && others_seen;
            assert!(newer, "{text:?}: Python {want}, the core {got}");
            stricter.push(text.escape_unicode().to_string());
        };
        let mut compared = 0usize;
        for (key, around) in [
            ("singles", ("", "")),
            ("afterA", ("a", "")),
            ("beforeAccent", ("", "\u{301}")),
        ] {
            let answers: Vec<char> = doc[key].as_str().expect(key).chars().collect();
            assert_eq!(answers.len(), 0x110000, "{key}");
            for (point, want) in answers.into_iter().enumerate() {
                let Some(c) = char::from_u32(point as u32) else {
                    assert_eq!(want, 'x');
                    continue;
                };
                check(&format!("{}{c}{}", around.0, around.1), want);
                compared += 1;
            }
        }
        for row in doc["texts"].as_array().expect("texts") {
            let want = row[1].as_str().unwrap().chars().next().unwrap();
            check(row[0].as_str().unwrap(), want);
            compared += 1;
        }
        println!(
            "{compared} texts compared with Python's Unicode {}; {} differ only by a character Unicode 15.1 added",
            doc["unicode"],
            stricter.len()
        );
        let first: Vec<_> = stricter.iter().take(4).collect();
        let last: Vec<_> = stricter.iter().rev().take(4).collect();
        println!("first {first:?}, last {last:?}");
    }
}
