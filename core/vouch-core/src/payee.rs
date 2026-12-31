//! One key for each payee, however its name is spelled.
//!
//! A budget can cap what one payee gets. That only works when every spelling
//! of one payee gives one key: `Acme.com`, `ＡＣＭＥ.com`, `acme。com`,
//! `https://acme.com:443` and `did:web:acme.com` are all `acme.com`. A name that
//! cannot be read safely is refused, never cleaned up in silence.
//!
//! This is the rule of `_norm_cp` in `vouch/profiles/budgets`, step by step,
//! with the same Unicode tables (`payee_letters.rs`, made from Python's own
//! data). It also follows the parts of Python's standard library that rule
//! uses: NFKC, case folding, the IDNA 2003 codec with nameprep and Punycode,
//! and the parts of `urllib.parse` that find a host and a port.
//!
//! Python is the reference. This file never takes a name Python refuses, and
//! gives the same key for every name Python takes.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::error::{CoreError, Result};
use crate::payee_letters as letters;
use crate::rule_request::object;

/// A payee name that cannot be read. Budgets give the same reason.
pub(crate) const COUNTERPARTY_INVALID: &str = "counterparty_invalid";

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[COUNTERPARTY_INVALID];

/// The longest name taken, in characters, counted before anything else.
const MAX_PAYEE_LENGTH: usize = 1024;

/// A run of more than this many combining marks is refused.
const MAX_MARK_RUN: usize = 3;

/// Characters that mark a DID, a web address, an email address or a port.
/// A name without them, with dots, is read as a domain name.
const NOT_DOMAIN: &[char] = &[':', '/', '@', '\\', '?', '#', '[', ']'];

/// The full stops of other scripts. They become `.` before labels are split.
const IDEOGRAPHIC_STOPS: &[char] = &['\u{3002}', '\u{ff0e}', '\u{ff61}'];

/// The full stops the IDNA codec splits labels on.
const IDNA_DOTS: &[char] = &['.', '\u{3002}', '\u{ff0e}', '\u{ff61}'];

/// `{"fn": "budget.payeeKey", "counterparty": name}` to
/// `{"payee": "acme.com", "key": "<digest>", "reasons": []}`. `key` is the
/// payee's name in a limit record: base64url of the SHA-256 of `payee`. A
/// name that cannot be read, or one that is not text, gives `null` for both
/// and the reason `counterparty_invalid`.
pub(crate) fn payee_key_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "counterparty"])?;
    let given = members
        .get("counterparty")
        .ok_or_else(|| CoreError::Json("\"counterparty\" is required".into()))?;
    Ok(match given.as_str().and_then(normalize) {
        Some(payee) => {
            let key = record_key(&payee);
            json!({ "payee": payee, "key": key, "reasons": [] })
        }
        None => json!({ "payee": null, "key": null, "reasons": [COUNTERPARTY_INVALID] }),
    })
}

/// The name a payee has in a limit record: base64url, without padding, of the
/// SHA-256 of its normalised name. The store never shows the name itself.
pub(crate) fn record_key(payee: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(payee.as_bytes()))
}

/// One payee's name in one form, or `None` to refuse it.
///
/// In order: at most 1,024 characters; no misplaced combining mark; NFKC; no
/// refused character; case folding with the IDNA 2003 case map; NFKC again;
/// no refused character; other full stops become `.`; spaces and trailing
/// dots are trimmed; no space and no misplaced mark is left. Then a DID, a
/// web address, a host with a port or an email address is read for its host,
/// and a domain name is written in its ASCII form, one label at a time.
pub(crate) fn normalize(name: &str) -> Option<String> {
    if name.chars().nth(MAX_PAYEE_LENGTH).is_some() {
        return None;
    }
    let given: Vec<char> = name.chars().collect();
    if misplaced_mark(&given) {
        return None;
    }
    let text = nfkc(&given, Version::Now);
    if text.iter().any(|&c| refused(c)) {
        return None;
    }
    let mut folded = Vec::with_capacity(text.len());
    for &c in &text {
        push_text(&mut folded, c, fold(c));
    }
    let text = nfkc(&folded, Version::Now);
    if text.iter().any(|&c| refused(c)) {
        return None;
    }
    let text: Vec<char> = text
        .into_iter()
        .map(|c| {
            if IDEOGRAPHIC_STOPS.contains(&c) {
                '.'
            } else {
                c
            }
        })
        .collect();
    let mut text = strip_spaces(&text);
    while text.last() == Some(&'.') {
        let end = text.iter().rposition(|&c| c != '.').map_or(0, |i| i + 1);
        text = strip_spaces(&text[..end]);
    }
    if text.is_empty() || text.iter().any(|&c| is_space(c)) || misplaced_mark(text) {
        return None;
    }
    if text.iter().any(|c| NOT_DOMAIN.contains(c)) {
        return structured_name(text);
    }
    if text.contains(&'.') {
        return ace_name(text);
    }
    Some(text.iter().collect())
}

// ---------------------------------------------------------------------------
// Letter classes

/// True when `c` is in a set given as bounds (see `payee_letters.rs`).
fn in_set(bounds: &[u32], c: char) -> bool {
    bounds.partition_point(|&b| b <= c as u32) % 2 == 1
}

fn refused(c: char) -> bool {
    in_set(letters::REFUSED, c)
}

fn is_space(c: char) -> bool {
    in_set(letters::SPACES, c)
}

pub(crate) fn is_mark(c: char) -> bool {
    in_set(letters::MARKS, c)
}

/// The text a map gives `c`, or `None` when `c` stays as it is.
fn mapped(keys: &[u32], ends: &[u16], text: &'static str, c: char) -> Option<&'static str> {
    let i = keys.binary_search(&(c as u32)).ok()?;
    let start = match i.checked_sub(1) {
        Some(before) => usize::from(*ends.get(before)?),
        None => 0,
    };
    text.get(start..usize::from(*ends.get(i)?))
}

/// Case folding, then the IDNA 2003 case map.
fn fold(c: char) -> Option<&'static str> {
    mapped(
        letters::FOLD_KEYS,
        letters::FOLD_ENDS,
        letters::FOLD_TEXT,
        c,
    )
    .or_else(|| case_map_32(c))
}

/// The IDNA 2003 case map (stringprep table B.2).
fn case_map_32(c: char) -> Option<&'static str> {
    mapped(
        letters::CASE_MAP_32_KEYS,
        letters::CASE_MAP_32_ENDS,
        letters::CASE_MAP_32_TEXT,
        c,
    )
}

fn push_text(out: &mut Vec<char>, c: char, text: Option<&str>) {
    match text {
        Some(text) => out.extend(text.chars()),
        None => out.push(c),
    }
}

/// Python's `str.strip()`: whitespace off both ends.
fn strip_spaces(text: &[char]) -> &[char] {
    let start = text
        .iter()
        .position(|&c| !is_space(c))
        .unwrap_or(text.len());
    let end = text
        .iter()
        .rposition(|&c| !is_space(c))
        .map_or(start, |i| i + 1);
    &text[start..end.max(start)]
}

/// True when a combining mark sits where it can disguise a name: at the
/// start, in a run of more than three, or after a Latin, Greek, Cyrillic or
/// ASCII character, or after anything that is not a letter (a digit,
/// punctuation, a symbol, a space). Marks that follow letters of scripts such
/// as Devanagari or Thai are how those scripts are written, so they pass.
fn misplaced_mark(text: &[char]) -> bool {
    let mut base: Option<char> = None;
    let mut run = 0;
    for &c in text {
        if is_mark(c) {
            run += 1;
            let Some(b) = base else { return true };
            if run > MAX_MARK_RUN
                || in_set(letters::MARK_REFUSED_BASES, b)
                || !in_set(letters::LETTERS, b)
            {
                return true;
            }
        } else {
            base = Some(c);
            run = 0;
        }
    }
    false
}

/// A label may hold no whitespace, refused character or misplaced mark.
fn label_ok(label: &[char]) -> bool {
    !label.is_empty() && !label.iter().any(|&c| is_space(c) || refused(c)) && !misplaced_mark(label)
}

// ---------------------------------------------------------------------------
// NFKC, as Python's `unicodedata` does it

/// Which Unicode tables to normalise with: today's, or Unicode 3.2 for
/// nameprep. Python's 3.2 tables differ only in what decomposes; the joining
/// pairs and the combining classes are today's.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Version {
    Now,
    Old,
}

const S_BASE: u32 = 0xAC00;
const L_BASE: u32 = 0x1100;
const V_BASE: u32 = 0x1161;
const T_BASE: u32 = 0x11A7;
const L_COUNT: u32 = 19;
const V_COUNT: u32 = 21;
const T_COUNT: u32 = 28;
const N_COUNT: u32 = V_COUNT * T_COUNT;
const S_COUNT: u32 = L_COUNT * N_COUNT;

/// The text in Unicode normal form KC, with the tables the payee rules use.
pub(crate) fn nfkc_text(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    nfkc(&chars, Version::Now).into_iter().collect()
}

fn nfkc(text: &[char], version: Version) -> Vec<char> {
    let mut out = Vec::with_capacity(text.len());
    for &c in text {
        decompose(c, version, &mut out);
    }
    reorder(&mut out);
    compose(&out)
}

/// The full compatibility decomposition of one character.
fn decompose(c: char, version: Version, out: &mut Vec<char>) {
    let code = c as u32;
    if (S_BASE..S_BASE + S_COUNT).contains(&code) {
        let index = code - S_BASE;
        out.push(hangul(L_BASE + index / N_COUNT));
        out.push(hangul(V_BASE + (index % N_COUNT) / T_COUNT));
        if !index.is_multiple_of(T_COUNT) {
            out.push(hangul(T_BASE + index % T_COUNT));
        }
        return;
    }
    if version == Version::Old {
        if let Some(text) = mapped(
            letters::DECOMPOSE_32_KEYS,
            letters::DECOMPOSE_32_ENDS,
            letters::DECOMPOSE_32_TEXT,
            c,
        ) {
            out.extend(text.chars());
            return;
        }
    }
    let text = mapped(
        letters::DECOMPOSE_KEYS,
        letters::DECOMPOSE_ENDS,
        letters::DECOMPOSE_TEXT,
        c,
    );
    push_text(out, c, text);
}

/// A Hangul jamo or syllable worked out from its parts. Every code point it
/// is given is a real character.
fn hangul(code: u32) -> char {
    char::from_u32(code).unwrap_or('\u{fffd}')
}

fn combining(c: char) -> u8 {
    let code = c as u32;
    let i = letters::COMBINING.partition_point(|&(first, _, _)| first <= code);
    match i.checked_sub(1).map(|i| letters::COMBINING[i]) {
        Some((_, last, class)) if code <= last => class,
        _ => 0,
    }
}

/// Canonical order: combining marks sorted by class, keeping the order of
/// equal classes. The same insertion sort as Python's.
fn reorder(text: &mut [char]) {
    let Some(&first) = text.first() else { return };
    let mut prev = combining(first);
    for i in 1..text.len() {
        let cur = combining(text[i]);
        if prev == 0 || cur == 0 || prev <= cur {
            prev = cur;
            continue;
        }
        let mut o = i - 1;
        loop {
            text.swap(o, o + 1);
            if o == 0 {
                break;
            }
            o -= 1;
            let before = combining(text[o]);
            if before == 0 || before <= cur {
                break;
            }
        }
        prev = combining(text[i]);
    }
}

/// The character two characters join into, if they do.
fn joined(first: u32, second: u32) -> Option<u32> {
    letters::COMPOSE
        .binary_search_by(|&(a, b, _)| (a, b).cmp(&(first, second)))
        .ok()
        .map(|i| letters::COMPOSE[i].2)
}

fn starts_a_pair(first: u32) -> bool {
    let i = letters::COMPOSE.partition_point(|&(a, _, _)| a < first);
    letters::COMPOSE.get(i).is_some_and(|&(a, _, _)| a == first)
}

/// Canonical composition, walked the way Python's `nfc_nfkc` walks it.
fn compose(text: &[char]) -> Vec<char> {
    let len = text.len();
    let mut out = Vec::with_capacity(len);
    let mut skipped: Vec<usize> = Vec::new();
    let mut i = 0;
    while i < len {
        if let Some(k) = skipped.iter().position(|&s| s == i) {
            skipped.swap_remove(k);
            i += 1;
            continue;
        }
        let code = text[i] as u32;
        if (L_BASE..L_BASE + L_COUNT).contains(&code) && i + 1 < len {
            let v = text[i + 1] as u32;
            if (V_BASE..V_BASE + V_COUNT).contains(&v) {
                let mut s = S_BASE + ((code - L_BASE) * V_COUNT + (v - V_BASE)) * T_COUNT;
                i += 2;
                if let Some(&t) = text.get(i) {
                    let t = t as u32;
                    if T_BASE < t && t < T_BASE + T_COUNT {
                        s += t - T_BASE;
                        i += 1;
                    }
                }
                out.push(hangul(s));
                continue;
            }
        }
        if !starts_a_pair(code) {
            out.push(text[i]);
            i += 1;
            continue;
        }
        let mut current = code;
        let mut comb = 0u8;
        let mut i1 = i + 1;
        while i1 < len {
            let next = text[i1];
            let comb1 = combining(next);
            if comb != 0 {
                if comb1 == 0 {
                    break;
                }
                if comb >= comb1 {
                    i1 += 1;
                    continue;
                }
            }
            match joined(current, next as u32) {
                Some(both) => {
                    current = both;
                    skipped.push(i1);
                    i1 += 1;
                    if !starts_a_pair(current) {
                        break;
                    }
                }
                None => {
                    if comb1 == 0 {
                        break;
                    }
                    comb = comb1;
                    i1 += 1;
                }
            }
        }
        out.push(hangul(current));
        i += 1;
    }
    out
}

// ---------------------------------------------------------------------------
// Names with a DID, a web address, a port or an email address

/// The characters of a DID's method-specific id, with `:`.
fn did_id_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '%' | ':')
}

/// The key of a name that holds DID, web address or email punctuation, or
/// `None` to refuse it. A web address, a host with a port or a trailing `/`,
/// `?` or `#`, and a did:web DID without a path all share the key of their
/// host. A did:web DID with a path is host and path. An email address is
/// local part, `@`, host. Another DID is kept as it is when it holds DID
/// characters only. Anything else is refused.
fn structured_name(text: &[char]) -> Option<String> {
    if let Some(rest) = strip_prefix(text, "did:") {
        let Some(rest) = strip_prefix(rest, "web:") else {
            return text
                .iter()
                .all(|&c| did_id_char(c))
                .then(|| text.iter().collect());
        };
        let mut parts = rest.split(|&c| c == ':');
        let first = unquote(parts.next().unwrap_or_default())?;
        let (host, port) = partition(&first, ':');
        if !port.is_empty() && !port.iter().all(|&c| in_set(letters::DIGITS, c)) {
            return None;
        }
        let mut key = host_key(host)?;
        let path: Vec<&[char]> = parts.collect();
        if path
            .iter()
            .any(|segment| segment.is_empty() || !segment.iter().all(|&c| did_id_char(c)))
        {
            return None;
        }
        for segment in path {
            key.push('/');
            key.extend(segment.iter());
        }
        return Some(key);
    }
    if text.iter().any(|c| matches!(c, '\\' | '[' | ']')) {
        return None;
    }
    if contains(text, "://") {
        let url = url_split(text)?;
        let port = url.port()?;
        if !matches!(url.scheme.as_str(), "http" | "https")
            || url.netloc.contains(&'@')
            || port == Some(0)
        {
            return None;
        }
        return host_key(url.hostname());
    }
    let ats = text.iter().filter(|&&c| c == '@').count();
    if ats == 1 && !text.iter().any(|c| matches!(c, ':' | '/' | '?' | '#')) {
        let (local, host) = partition(text, '@');
        let key = host_key(host)?;
        if local.is_empty() {
            return None;
        }
        let mut out: String = local.iter().collect();
        out.push('@');
        out.push_str(&key);
        return Some(out);
    }
    if ats > 0 {
        return None;
    }
    // A host with a port, or with a trailing path, query or fragment.
    let mut url = vec!['/', '/'];
    url.extend_from_slice(text);
    let url = url_split(&url)?;
    let port = url.port()?;
    if port == Some(0) || (url.netloc.contains(&':') && port.is_none()) {
        return None;
    }
    host_key(url.hostname())
}

fn strip_prefix<'a>(text: &'a [char], prefix: &str) -> Option<&'a [char]> {
    let n = prefix.chars().count();
    let head = text.get(..n)?;
    head.iter().copied().eq(prefix.chars()).then(|| &text[n..])
}

fn contains(text: &[char], piece: &str) -> bool {
    let piece: Vec<char> = piece.chars().collect();
    text.windows(piece.len()).any(|w| w == piece.as_slice())
}

/// Python's `str.partition`: before the first `mark`, and after it.
fn partition(text: &[char], mark: char) -> (&[char], &[char]) {
    match text.iter().position(|&c| c == mark) {
        Some(i) => (&text[..i], &text[i + 1..]),
        None => (text, &[]),
    }
}

/// A host name in its ASCII form, or `None` when it is not a domain name.
fn host_key(host: &[char]) -> Option<String> {
    if host.is_empty() || !host.contains(&'.') || host.iter().any(|c| NOT_DOMAIN.contains(c)) {
        return None;
    }
    ace_name(host)
}

/// Python's `urllib.parse.unquote`: `%xx` escapes in each ASCII run become
/// bytes read as UTF-8. Python puts U+FFFD where the bytes are not UTF-8. The
/// payee rule then always refuses (U+FFFD is no host letter and no digit), so
/// this refuses at once.
fn unquote(text: &[char]) -> Option<Vec<char>> {
    if !text.contains(&'%') {
        return Some(text.to_vec());
    }
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        if !text[i].is_ascii() {
            out.push(text[i]);
            i += 1;
            continue;
        }
        let start = i;
        while i < text.len() && text[i].is_ascii() {
            i += 1;
        }
        let run: Vec<u8> = text[start..i].iter().map(|&c| c as u8).collect();
        out.extend(String::from_utf8(percent_decode(&run)).ok()?.chars());
    }
    Some(out)
}

fn percent_decode(run: &[u8]) -> Vec<u8> {
    let mut pieces = run.split(|&b| b == b'%');
    let mut out = pieces.next().unwrap_or_default().to_vec();
    for piece in pieces {
        match (piece.first(), piece.get(1)) {
            (Some(&a), Some(&b)) if a.is_ascii_hexdigit() && b.is_ascii_hexdigit() => {
                out.push(hex(a) << 4 | hex(b));
                out.extend_from_slice(&piece[2..]);
            }
            _ => {
                out.push(b'%');
                out.extend_from_slice(piece);
            }
        }
    }
    out
}

fn hex(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        _ => b - b'A' + 10,
    }
}

/// The parts of `urllib.parse.urlsplit` the payee rule reads.
struct Split {
    scheme: String,
    netloc: Vec<char>,
}

impl Split {
    /// Host and port, after any `user@`.
    fn host_info(&self) -> (&[char], &[char]) {
        let after = match self.netloc.iter().rposition(|&c| c == '@') {
            Some(i) => &self.netloc[i + 1..],
            None => &self.netloc[..],
        };
        partition(after, ':')
    }

    /// The host. Python also lowercases it. That changes no key, because
    /// nameprep maps a letter and its lowercase form to one text, and the
    /// table script checks this for every character.
    fn hostname(&self) -> &[char] {
        self.host_info().0
    }

    /// `Some(None)` for no port, `Some(Some(n))` for a port, and `None` where
    /// Python raises: a port that is not ASCII digits, or above 65535.
    fn port(&self) -> Option<Option<u32>> {
        let port = self.host_info().1;
        if port.is_empty() {
            return Some(None);
        }
        if !port.iter().all(char::is_ascii_digit) {
            return None;
        }
        let mut value: u32 = 0;
        for &c in port {
            value = value
                .saturating_mul(10)
                .saturating_add(c as u32 - '0' as u32);
        }
        (value <= 65535).then_some(Some(value))
    }
}

/// `urllib.parse.urlsplit`, up to the network location.
fn url_split(url: &[char]) -> Option<Split> {
    let start = url
        .iter()
        .position(|&c| c as u32 > 0x20)
        .unwrap_or(url.len());
    let url: Vec<char> = url[start..]
        .iter()
        .copied()
        .filter(|c| !matches!(c, '\t' | '\r' | '\n'))
        .collect();
    let mut rest: &[char] = &url;
    let mut scheme = String::new();
    if let Some(i) = url.iter().position(|&c| c == ':') {
        let scheme_char = |c: &char| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.');
        if i > 0 && url[0].is_ascii_alphabetic() && url[..i].iter().all(scheme_char) {
            scheme = url[..i].iter().collect::<String>().to_ascii_lowercase();
            rest = &url[i + 1..];
        }
    }
    let mut netloc: &[char] = &[];
    if rest.starts_with(&['/', '/']) {
        let tail = &rest[2..];
        let end = tail
            .iter()
            .position(|c| matches!(c, '/' | '?' | '#'))
            .unwrap_or(tail.len());
        netloc = &tail[..end];
        // Python reads a host in brackets here. A payee name with a bracket
        // is refused before it gets this far.
        if netloc.iter().any(|c| matches!(c, '[' | ']')) {
            return None;
        }
    }
    check_netloc(netloc)?;
    Some(Split {
        scheme,
        netloc: netloc.to_vec(),
    })
}

/// Python refuses a network location that NFKC turns into one with `/`, `?`,
/// `#`, `@` or `:`.
fn check_netloc(netloc: &[char]) -> Option<()> {
    if netloc.is_empty() || netloc.iter().all(char::is_ascii) {
        return Some(());
    }
    let plain: Vec<char> = netloc
        .iter()
        .copied()
        .filter(|c| !matches!(c, '@' | ':' | '#' | '?'))
        .collect();
    let normal = nfkc(&plain, Version::Now);
    if normal == plain
        || !normal
            .iter()
            .any(|c| matches!(c, '/' | '?' | '#' | '@' | ':'))
    {
        return Some(());
    }
    None
}

// ---------------------------------------------------------------------------
// Domain names: the IDNA 2003 codec of Python's standard library

/// A domain-like name with each label in its ASCII form, or `None`. A label
/// that does not convert, or whose ASCII form does not read back to a label
/// that converts to the same ASCII form, is refused. So is a label whose
/// Unicode form holds whitespace, a refused character or a misplaced mark.
fn ace_name(text: &[char]) -> Option<String> {
    let mut out: Vec<String> = Vec::new();
    for label in text.split(|&c| c == '.') {
        if label.is_empty() {
            return None;
        }
        let ace = idna_encode(label)?.to_ascii_lowercase();
        let unicode_label: Vec<char> = idna_decode(&ace)?.chars().collect();
        let again = idna_encode(&unicode_label)?.to_ascii_lowercase();
        if again != ace || !label_ok(&unicode_label) {
            return None;
        }
        out.push(ace);
    }
    Some(out.join("."))
}

/// `text.encode("idna")`.
fn idna_encode(input: &[char]) -> Option<String> {
    if input.is_empty() {
        return Some(String::new());
    }
    if input.iter().all(char::is_ascii) {
        let labels: Vec<&[char]> = input.split(|&c| c == '.').collect();
        let (_, before_last) = labels.split_last()?;
        if before_last.iter().any(|l| l.is_empty()) || labels.iter().any(|l| l.len() >= 64) {
            return None;
        }
        return Some(input.iter().collect());
    }
    let mut labels: Vec<&[char]> = input.split(|c| IDNA_DOTS.contains(c)).collect();
    let trailing_dot = labels.last().is_some_and(|l| l.is_empty());
    if trailing_dot {
        labels.pop();
    }
    let mut out = String::new();
    for (i, label) in labels.into_iter().enumerate() {
        if i > 0 {
            out.push('.');
        }
        out.push_str(&to_ascii(label)?);
    }
    if trailing_dot {
        out.push('.');
    }
    Some(out)
}

/// One label of 1 to 63 characters, as text.
fn short_label(label: &[char]) -> Option<String> {
    (!label.is_empty() && label.len() < 64).then(|| label.iter().collect())
}

/// `ToASCII` of RFC 3490, as Python's `encodings.idna` does it.
fn to_ascii(label: &[char]) -> Option<String> {
    if label.iter().all(char::is_ascii) {
        return short_label(label);
    }
    let label = nameprep(label)?;
    if label.iter().all(char::is_ascii) {
        return short_label(&label);
    }
    let prefix = label.get(..4).unwrap_or_default();
    if prefix.iter().all(char::is_ascii)
        && prefix
            .iter()
            .map(char::to_ascii_lowercase)
            .eq("xn--".chars())
    {
        return None;
    }
    // Punycode writes at least one letter for each character, so a label of
    // 60 or more can never fit in 63. Python finds that out after the work;
    // the answer is the same.
    if label.len() >= 60 {
        return None;
    }
    let ace = format!("xn--{}", punycode_encode(&label)?);
    (ace.len() < 64).then_some(ace)
}

/// Nameprep (RFC 3491) with Python's Unicode 3.2 tables.
fn nameprep(label: &[char]) -> Option<Vec<char>> {
    let mut mapped_text = Vec::with_capacity(label.len());
    for &c in label {
        if !in_set(letters::MAPPED_OUT_32, c) {
            push_text(&mut mapped_text, c, case_map_32(c));
        }
    }
    let text = nfkc(&mapped_text, Version::Old);
    if text.iter().any(|&c| in_set(letters::PROHIBITED_32, c)) {
        return None;
    }
    let right_to_left = |c: &char| in_set(letters::RIGHT_TO_LEFT_32, *c);
    if text.iter().any(right_to_left) {
        if text.iter().any(|&c| in_set(letters::LEFT_TO_RIGHT_32, c)) {
            return None;
        }
        if !text.first().is_some_and(right_to_left) || !text.last().is_some_and(right_to_left) {
            return None;
        }
    }
    Some(text)
}

/// `bytes.decode("idna")` of an ASCII name.
fn idna_decode(input: &str) -> Option<String> {
    if input.is_empty() {
        return Some(String::new());
    }
    if !input.to_ascii_lowercase().contains("xn--") {
        return Some(input.to_string());
    }
    let mut labels: Vec<&str> = input.split('.').collect();
    let trailing_dot = labels.last() == Some(&"");
    if trailing_dot {
        labels.pop();
    }
    let mut out = Vec::with_capacity(labels.len());
    for label in labels {
        out.push(to_unicode(label)?);
    }
    let mut out = out.join(".");
    if trailing_dot {
        out.push('.');
    }
    Some(out)
}

/// `ToUnicode` of RFC 3490, as Python's `encodings.idna` does it.
fn to_unicode(label: &str) -> Option<String> {
    if label.len() > 1024 {
        return None;
    }
    let lower = label.to_ascii_lowercase();
    if !lower.starts_with("xn--") {
        return Some(label.to_string());
    }
    // A surrogate cannot be a `char`. Python refuses one as well: nameprep
    // prohibits it when the label is converted back just below.
    let decoded: Vec<char> = punycode_decode(label.get(4..)?)?
        .into_iter()
        .map(char::from_u32)
        .collect::<Option<_>>()?;
    if to_ascii(&decoded)? != lower {
        return None;
    }
    Some(decoded.into_iter().collect())
}

// ---------------------------------------------------------------------------
// Punycode (RFC 3492), as Python's `encodings.punycode` does it

const PUNY_DIGITS: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";

fn threshold(j: i128, bias: i128) -> i128 {
    (36 * (j + 1) - bias).clamp(1, 26)
}

fn adapt(delta: i128, first: bool, count: i128) -> i128 {
    let mut delta = if first { delta / 700 } else { delta / 2 };
    delta += delta / count;
    let mut divisions = 0;
    while delta > 455 {
        delta /= 35;
        divisions += 36;
    }
    divisions + 36 * delta / (delta + 38)
}

/// Punycode of a label with at least one non-ASCII character. `None` only if
/// a step would go below zero, which Python never meets either.
pub(crate) fn punycode_encode(text: &[char]) -> Option<String> {
    let base: String = text.iter().filter(|c| c.is_ascii()).collect();
    let mut extended: Vec<char> = text.iter().copied().filter(|c| !c.is_ascii()).collect();
    extended.sort_unstable();
    extended.dedup();

    let mut deltas: Vec<i128> = Vec::new();
    let mut old_char: i128 = 0x80;
    let mut old_index: i128 = -1;
    for &c in &extended {
        let code = i128::from(u32::from(c));
        let below = text.iter().filter(|&&x| x < c).count() as i128;
        let mut delta = (below + 1) * (code - old_char);
        // Python's selective_find: walk to each `c` in turn, counting what
        // sorts below it.
        let mut index: i128 = -1;
        for &x in text {
            if x < c {
                index += 1;
            } else if x == c {
                index += 1;
                delta += index - old_index;
                deltas.push(delta - 1);
                old_index = index;
                delta = 0;
            }
        }
        old_char = code;
    }

    let mut out = String::new();
    let mut bias: i128 = 72;
    let base_len = base.len() as i128;
    for (points, &delta) in deltas.iter().enumerate() {
        if delta < 0 {
            return None;
        }
        let mut n = delta;
        let mut j: i128 = 0;
        loop {
            let t = threshold(j, bias);
            if n < t {
                out.push(char::from(PUNY_DIGITS[n as usize]));
                break;
            }
            out.push(char::from(PUNY_DIGITS[(t + (n - t) % (36 - t)) as usize]));
            n = (n - t) / (36 - t);
            j += 1;
        }
        bias = adapt(delta, points == 0, base_len + points as i128 + 1);
    }
    Some(if base.is_empty() {
        out
    } else {
        format!("{base}-{out}")
    })
}

/// Code points of a Punycode text, or `None` where Python raises. They may
/// hold a surrogate, which the caller refuses.
pub(crate) fn punycode_decode(text: &str) -> Option<Vec<u32>> {
    let (base, extended) = match text.rfind('-') {
        Some(p) => (&text[..p], &text[p + 1..]),
        None => ("", text),
    };
    let mut out: Vec<u32> = base.chars().map(u32::from).collect();
    let extended = extended.to_ascii_uppercase().into_bytes();
    let mut code: i128 = 0x80;
    let mut pos: i128 = -1;
    let mut bias: i128 = 72;
    let mut at = 0;
    while at < extended.len() {
        let (next, delta) = decode_number(&extended, at, bias)?;
        // Python's numbers have no end. A number this large always gives a
        // code point past U+10FFFF just below, which Python refuses.
        let delta = i128::try_from(delta).ok().filter(|&d| d < 1i128 << 64)?;
        pos += delta + 1;
        let slots = out.len() as i128 + 1;
        code += pos / slots;
        if code > 0x10FFFF {
            return None;
        }
        pos %= slots;
        out.insert(pos as usize, code as u32);
        bias = adapt(delta, at == 0, out.len() as i128);
        at = next;
    }
    Some(out)
}

/// One variable-length number. It stops growing at the top instead of
/// wrapping; see `punycode_decode` for why that gives Python's answer.
fn decode_number(extended: &[u8], mut at: usize, bias: i128) -> Option<(usize, u128)> {
    let mut result: u128 = 0;
    let mut weight: u128 = 1;
    let mut j: i128 = 0;
    loop {
        let byte = *extended.get(at)?;
        at += 1;
        let digit = u128::from(match byte {
            b'A'..=b'Z' => byte - b'A',
            b'0'..=b'9' => byte - 22,
            _ => return None,
        });
        let t = threshold(j, bias) as u128;
        result = result.saturating_add(digit.saturating_mul(weight));
        if digit < t {
            return Some((at, result));
        }
        weight = weight.saturating_mul(36 - t);
        j += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spellings_of_one_payee_share_a_key() {
        for name in [
            "acme.com",
            "Acme.com",
            "ACME.COM",
            "\u{ff21}\u{ff23}\u{ff2d}\u{ff25}.com",
            "acme\u{3002}com",
            "acme.com.",
            "acme.com..",
            " acme.com ",
            "https://acme.com",
            "https://acme.com:443/pay",
            "acme.com:443",
            "acme.com/",
            "did:web:acme.com",
            "DID:WEB:ACME.COM",
        ] {
            assert_eq!(normalize(name).as_deref(), Some("acme.com"), "{name:?}");
        }
    }

    #[test]
    fn a_domain_is_written_in_its_ascii_form() {
        assert_eq!(
            normalize("bücher.example").as_deref(),
            Some("xn--bcher-kva.example")
        );
        assert_eq!(
            normalize("xn--bcher-kva.example").as_deref(),
            Some("xn--bcher-kva.example")
        );
    }

    #[test]
    fn a_name_that_cannot_be_read_is_refused() {
        for name in [
            "",
            " ",
            "acme..com",
            "acme .com",
            "ac\u{200b}me.com",
            "acme\u{301}.com",
            "\u{301}acme",
            "@acme.com",
            "acme.com@",
            "[acme.com]",
            "acme.com\\",
            "ftp://acme.com",
            "https://user@acme.com",
            "acme.com:0",
            "acme.com:65536",
            "acme.com:",
            "\u{2800}",
        ] {
            assert_eq!(normalize(name), None, "{name:?}");
        }
        assert_eq!(normalize(&"a".repeat(1025)), None);
        assert!(normalize(&"a".repeat(1024)).is_some());
    }

    #[test]
    fn the_record_key_is_a_digest() {
        assert_eq!(record_key("acme.com").len(), 43);
        assert_ne!(record_key("acme.com"), record_key("acme.org"));
    }

    #[test]
    fn punycode_matches_rfc_3492() {
        let text: Vec<char> = "bücher".chars().collect();
        assert_eq!(punycode_encode(&text).as_deref(), Some("bcher-kva"));
        let back: String = punycode_decode("bcher-kva")
            .unwrap_or_default()
            .into_iter()
            .filter_map(char::from_u32)
            .collect();
        assert_eq!(back, "bücher");
    }

    #[test]
    fn nfkc_joins_and_splits() {
        let text: Vec<char> = "e\u{301}\u{fb01}\u{1100}\u{1161}\u{11a8}".chars().collect();
        let out: String = nfkc(&text, Version::Now).into_iter().collect();
        assert_eq!(out, "\u{e9}fi\u{ac01}");
    }
}
