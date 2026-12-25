//! Finds a private key in a text. The answer never holds a letter of the
//! key.
//!
//! This is the scan of `vouch scan` (Python, `vouch.tools.scan`) for one
//! text: check a prompt, a log line or a file's text before it leaves. It
//! finds every private key form this SDK writes or reads: a private JWK with
//! its members in any order, a private Multikey (named or on its own), a key
//! file's `secretKeyMultibase`, an identity file's keys, an Ed25519 key in
//! PEM or OpenSSH form, a seed given to a setting, recovery shares, a locked
//! identity file, a DID document that holds a private key, and a line shaped
//! like a recovery phrase. A key is read in JSON (also JSON held in a
//! string), YAML, TOML, settings lines, tables, a CSV cell and a web address.
//!
//! Each finding says what kind of key it is, how bad that is, where it starts
//! (line and column, counted in characters from 1), the name of the field
//! with `[hidden]` in place of the key, and a short hash of the key's
//! letters, so one key has one hash in every file. The hash is left
//! empty for a key that someone could find by hashing guesses (a seed in a
//! setting, a phrase, a key of repeated or counted letters). No letter of a
//! key is in the answer.
//!
//! The rules follow the Python reference exactly, its patterns included, so
//! both find the same keys at the same places. Python is checked against
//! this code over many random texts.
//!
//! ```text
//! scanText {"fn","text"} -> {"findings":[{"kind","severity","line","column",
//!          "snippet","matchedHash","description","remediation"}]}
//! ```

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet};
use std::hash::BuildHasher;
use std::sync::OnceLock;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};
use crate::rule_request::object;

use pyre::{is_space, Regex};

/// The longest text one call scans, in bytes (the same limit as a file in
/// `vouch scan`).
pub const MAX_TEXT_BYTES: usize = 5 * 1024 * 1024;

/// What is shown in place of a key.
const HIDDEN: &str = "[hidden]";

/// The kinds of finding, in the order the scan looks for them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Jwk,
    Multibase,
    Hybrid,
    Seed,
    DidDocument,
    Phrase,
    Pem,
    PostQuantum,
    Locked,
    ShareSet,
    Share,
}

const ORDER: [Kind; 11] = [
    Kind::Jwk,
    Kind::Multibase,
    Kind::Hybrid,
    Kind::Seed,
    Kind::DidDocument,
    Kind::Phrase,
    Kind::Pem,
    Kind::PostQuantum,
    Kind::Locked,
    Kind::ShareSet,
    Kind::Share,
];

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Jwk => "vouch_ed25519_private_jwk",
            Kind::Multibase => "vouch_ed25519_private_multibase",
            Kind::Hybrid => "vouch_hybrid_pq_private_key",
            Kind::Seed => "vouch_seed_env_var",
            Kind::DidDocument => "vouch_did_doc_with_private_key",
            Kind::Phrase => "vouch_mnemonic_near_config",
            Kind::Pem => "vouch_ed25519_private_pem",
            Kind::PostQuantum => "vouch_post_quantum_private_key",
            Kind::Locked => "vouch_locked_identity_file",
            Kind::ShareSet => "vouch_recovery_share_set",
            Kind::Share => "vouch_recovery_share",
        }
    }

    fn severity(self) -> &'static str {
        match self {
            Kind::Phrase | Kind::Share => "high",
            Kind::Locked => "medium",
            _ => "critical",
        }
    }

    fn description(self) -> &'static str {
        match self {
            Kind::Jwk => "Ed25519 private JWK detected (JWK with crv=Ed25519 and private 'd' field)",
            Kind::Multibase => "Ed25519 private key in multibase form (a private Multikey, on its own or in a privateKeyMultibase or secretKeyMultibase field)",
            Kind::Hybrid => "Hybrid Ed25519+ML-DSA-44 private keypair (PAD-040 cryptosuite)",
            Kind::Seed => "Ed25519 seed in an environment-variable assignment",
            Kind::DidDocument => "DID Document carrying a private key field in verificationMethod",
            Kind::Phrase => "Word sequence shaped like a 12/24-word mnemonic phrase",
            Kind::Pem => "Ed25519 private key in a PEM file, such as the commit signing key vouch git init writes",
            Kind::PostQuantum => "Post-quantum private key (ML-DSA-44 or SLH-DSA) from a key file or an identity file",
            Kind::Locked => "Identity file locked with a passphrase",
            Kind::ShareSet => "Recovery shares of one identity, enough of them in one place to rebuild its keys",
            Kind::Share => "Recovery share of an identity: one piece of its private keys",
        }
    }

    fn remediation(self) -> &'static str {
        match self {
            Kind::Jwk => "Rotate the corresponding DID immediately. Generate a new Ed25519 keypair, update the DID Document, and revoke the leaked DID via the revocation registry.",
            Kind::Multibase => "Rotate the corresponding DID immediately. Multibase private keys are equivalent to JWK 'd' material: same urgency, same response.",
            Kind::Hybrid => "Rotate to a fresh hybrid keypair. Per PAD-058's never-downgrade rule, the replacement MUST be at least hybrid; do not downgrade to classical Ed25519.",
            Kind::Seed => "Move the seed to a secret manager (AWS Secrets Manager, HashiCorp Vault, Kubernetes Secrets). Do not commit raw seeds. Rotate the DID after removal.",
            Kind::DidDocument => "Strip the private key field. A published DID Document MUST only contain publicKey* fields. Rotate immediately since the document is publicly resolvable.",
            Kind::Phrase => "If this is a real mnemonic, treat it as compromised: rotate the derived DID and migrate. Mnemonic phrases must never appear in tracked code.",
            Kind::Pem => "Make a new signing key, take the old public key out of every place that trusts it, and keep the new private key out of tracked files.",
            Kind::PostQuantum => "Rotate the identity's keys and publish the new ones in its DID Document. Replace a post-quantum key with a post-quantum key.",
            Kind::Locked => "Keep it out of tracked files: its passphrase is all that protects the key. If others could read it, rotate the identity.",
            Kind::ShareSet => "Rotate the identity: these shares together are its private keys. Split the new identity again and keep each share in a place of its own.",
            Kind::Share => "Keep each share in a place of its own, out of tracked files. If others could read enough shares to reach the threshold, rotate the identity and split it again.",
        }
    }
}

/// One key in a text. `label` is fixed words, never text from the key.
struct Found {
    start: usize,
    end: usize,
    label: String,
    /// Where the key itself is, for hiding it in a line of text.
    secret: Option<(usize, usize)>,
    /// True only for a full-size key that looks random, so nobody can find
    /// the key by hashing guesses.
    hash_ok: bool,
}

impl Found {
    fn new(start: usize, end: usize, label: impl Into<String>) -> Found {
        Found {
            start,
            end,
            label: label.into(),
            secret: None,
            hash_ok: false,
        }
    }

    fn with_secret(mut self, span: (usize, usize)) -> Found {
        self.secret = Some(span);
        self
    }

    fn with_hash(mut self, ok: bool) -> Found {
        self.hash_ok = ok;
        self
    }
}

// --------------------------------------------------------------------------
// Text helpers. Positions count characters (code points), as Python does.
// --------------------------------------------------------------------------

type Text = [char];

fn chars_of(s: &str) -> Vec<char> {
    s.chars().collect()
}

fn string_of(text: &Text) -> Zeroizing<String> {
    Zeroizing::new(text.iter().collect())
}

/// Where `needle` first appears in `hay` at or after `from`.
fn find_in(hay: &Text, needle: &[char], from: usize) -> Option<usize> {
    if needle.is_empty() {
        return (from <= hay.len()).then_some(from);
    }
    if needle.len() > hay.len() {
        return None;
    }
    (from..=hay.len() - needle.len()).find(|&i| hay[i..i + needle.len()] == *needle)
}

fn contains(hay: &Text, needle: &str) -> bool {
    find_in(hay, &chars_of(needle), 0).is_some()
}

/// Python's `str.strip()` test: whether a text holds anything but white
/// space.
fn has_ink(text: &Text) -> bool {
    text.iter().any(|&c| !is_space(c))
}

// --------------------------------------------------------------------------
// Base64 and base58 the way the Python reference reads them.
// --------------------------------------------------------------------------

fn base64_value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Python's `binascii.a2b_base64`. Without `strict` it skips letters outside
/// the alphabet and stops at the first full padding; with it (the
/// `validate=True` of `base64.b64decode`) both are refused.
fn a2b_base64(data: &[u8], strict: bool) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(data.len() / 4 * 3 + 3));
    if strict && data.first() == Some(&b'=') {
        return None;
    }
    let mut quad = 0u8;
    let mut left = 0u8;
    let mut pads = 0u8;
    let mut padding = false;
    for (i, &c) in data.iter().enumerate() {
        if c == b'=' {
            padding = true;
            if strict && quad == 0 {
                return None;
            }
            if quad >= 2 {
                pads += 1;
                if quad + pads >= 4 {
                    if strict && i + 1 < data.len() {
                        return None;
                    }
                    return Some(out);
                }
            }
            continue;
        }
        let Some(v) = base64_value(c) else {
            if strict {
                return None;
            }
            continue;
        };
        if strict && padding {
            return None;
        }
        pads = 0;
        match quad {
            0 => {
                quad = 1;
                left = v;
            }
            1 => {
                quad = 2;
                out.push((left << 2) | (v >> 4));
                left = v & 0x0f;
            }
            2 => {
                quad = 3;
                out.push((left << 4) | (v >> 2));
                left = v & 0x03;
            }
            _ => {
                quad = 0;
                out.push((left << 6) | v);
                left = 0;
            }
        }
    }
    (quad == 0).then_some(out)
}

/// Python's `base64.b64decode(text, validate=strict)`: `None` where Python
/// raises.
fn b64decode(text: &str, strict: bool) -> Option<Zeroizing<Vec<u8>>> {
    if !text.is_ascii() {
        return None;
    }
    a2b_base64(text.as_bytes(), strict)
}

/// The reference's `_b64u_bytes`: base64url with or without its padding.
fn b64u_bytes(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let text = text.trim_end_matches('=');
    if !text.is_ascii() {
        return None;
    }
    let mut data = Zeroizing::new(
        text.bytes()
            .map(|b| match b {
                b'-' => b'+',
                b'_' => b'/',
                other => other,
            })
            .collect::<Vec<u8>>(),
    );
    let pad = (4 - data.len() % 4) % 4;
    data.extend(core::iter::repeat_n(b'=', pad));
    a2b_base64(&data, false)
}

fn b58_bytes(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    crate::multikey::decode_base58_bounded(text)
        .ok()
        .map(Zeroizing::new)
}

// --------------------------------------------------------------------------
// Looks random
// --------------------------------------------------------------------------

/// True for a key of 32 bytes or more that no one could guess by its look.
/// `written` is the same key in the letters it has in the text (empty when
/// there are none to check).
fn looks_random(raw: Option<&[u8]>, written: &Text) -> bool {
    let Some(raw) = raw else {
        return false;
    };
    if raw.len() < 32 {
        return false;
    }
    let head = &raw[..raw.len().min(64)];
    let distinct: HashSet<u8> = head.iter().copied().collect();
    let steps: HashSet<u8> = head.windows(2).map(|w| w[1].wrapping_sub(w[0])).collect();
    let typed = head.iter().filter(|&&b| (0x20..0x7f).contains(&b)).count();
    if distinct.len() < 20 || steps.len() < 16 || typed * 4 >= head.len() * 3 {
        return false;
    }
    written.is_empty() || written_at_random(written)
}

/// True when the letters of an encoded key are mixed the way chance mixes
/// them.
fn written_at_random(written: &Text) -> bool {
    let head = &written[..written.len().min(64)];
    let size = head.len();
    let distinct: HashSet<char> = head.iter().copied().collect();
    let steps: HashSet<i64> = head.windows(2).map(|w| w[1] as i64 - w[0] as i64).collect();
    let small = head.iter().filter(|c| c.is_ascii_lowercase()).count();
    let capital = head.iter().filter(|c| c.is_ascii_uppercase()).count();
    let digits = head.iter().filter(|c| c.is_ascii_digit()).count();
    let marks = size - small - capital - digits;
    let in_words = head
        .iter()
        .filter(|c| "etaoinshrETAOINSHR".contains(**c))
        .count();
    // `size * 20 / 3` in the reference is a float; three times each side is
    // the same test in whole numbers.
    size >= 40
        && distinct.len() >= 20
        && steps.len() >= 20
        && size <= small * 10
        && small * 30 <= size * 20
        && size <= capital * 10
        && capital * 30 <= size * 20
        && marks * 6 <= size
        && in_words * 2 <= size
}

// --------------------------------------------------------------------------
// The patterns, written as the reference writes them.
// --------------------------------------------------------------------------

// A quote may also be written twice, as in a CSV cell.
const Q: &str = r#"(?:""|\\{0,15}[\"'`]|&quot;|&\#(?:34|39|x22|x27);|\\{1,15}u002[27])"#;
const WS: &str = r"(?:\s|\\{1,15}[nrt]){0,200}";
const B58: &str = "[1-9A-HJ-NP-Za-km-z]";
const B64U: &str = "[A-Za-z0-9_-]";
const FREE: &str = r"(?:(?<![A-Za-z0-9])|(?<=\\[nrt]))";
/// Where the name of a member may begin: not inside a longer name. In JSON
/// held in a string, a line break before the name is written "\n".
const MEMBER_START: &str = r"(?:(?<![\w$])|(?<=\\[nrt]))";
/// The name of a member of a JWK may also end a longer name that says
/// "jwk", as in a settings line such as JWK_D=... beside JWK_CRV=Ed25519
/// (see `named_for_a_jwk`).
const JWK_MEMBER_START: &str = r"(?:(?<![\w$])|(?<=\\[nrt])|(?<=[A-Za-z0-9]_))";
/// True for a member found at `start` that begins a name of its own, or that
/// ends a longer name holding "jwk" (in any case), as JWK_D does. A setting
/// such as build_id_d is some other value.
fn named_for_a_jwk(text: &Text, start: usize) -> bool {
    if start < 2 || text[start - 1] != '_' || !text[start - 2].is_alphanumeric() {
        return true;
    }
    let mut begin = start - 1;
    while begin > 0
        && start - begin < 128
        && (text[begin - 1].is_ascii_alphanumeric() || matches!(text[begin - 1], '_' | '$'))
    {
        begin -= 1;
    }
    text[begin..start]
        .windows(3)
        .any(|w| w.iter().map(char::to_ascii_lowercase).eq("jwk".chars()))
}

/// A quoted string that holds one of these is read for a JWK. Any other
/// quoted string on one line is passed over whole.
const READ_IN_STRING: &str = r"(?:ed25519|&quot;|&\#34;)";

struct Patterns {
    jwk_token: Regex,
    has_d: Regex,
    named_multibase: Regex,
    bare_multikey: Regex,
    private_row: Regex,
    pem: Regex,
    pem_space: Regex,
    share: Regex,
    seed: Regex,
    hybrid: Regex,
    phrase: Regex,
    locked: Regex,
    methods: Regex,
    private_name: Regex,
    broken: Regex,
    proof_value: Regex,
    diff: Regex,
    share_break: Regex,
    layout: Regex,
}

fn patterns() -> &'static Patterns {
    static PATTERNS: OnceLock<Patterns> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        // Between a name and its value: ":", "=", ":=", "=>", the "|" of a
        // table, or the word "to" of a Kotlin map.
        let sep = format!(r"(?:{WS}(?::=|=>|[:=|]){WS}|\s{{1,20}}to\s{{1,20}})");
        Patterns {
            jwk_token: Regex::new(
                &format!(
                    r#"(?P<open>[(\[{{])|(?P<close>[)\]}}])|{JWK_MEMBER_START}{Q}?(?:(?P<crv>crv{Q}?{sep}{Q}?Ed25519(?!\w){Q}?)|(?P<kty>kty{Q}?{sep}{Q}?OKP(?!\w){Q}?)|(?P<d>d{Q}?{sep}{Q}?(?P<value>{B64U}{{43,44}}=?)(?![A-Za-z0-9_=-]){Q}?))|(?P<string>"(?![^"\n]*{READ_IN_STRING})[^"'\\\n]*"|'(?![^'\n]*{READ_IN_STRING})[^"'\\\n]*')"#
                ),
                "i",
            ),
            has_d: Regex::new(&format!(r"d{Q}?{sep}{Q}?{B64U}{{43}}"), "i"),
            named_multibase: Regex::new(
                &format!(
                    r"(?P<name>private|secret)KeyMultibase{Q}?{sep}{Q}?(?P<value>z{B58}{{40,8000}}|u{B64U}{{40,8000}})(?![A-Za-z0-9_-]){Q}?"
                ),
                "",
            ),
            bare_multikey: Regex::new(
                &format!(
                    r"{FREE}(?P<value>(?:z3u2{B58}{{44}}|zHF[TU]{B58}{{3496}})(?![A-Za-z0-9])|unS[YZab]{B64U}{{85}}(?!{B64U}))"
                ),
                "",
            ),
            private_row: Regex::new(
                &format!(
                    r"private_key{Q}?{sep}{Q}(?P<value>[A-Za-z0-9+/]{{3414,3415}}={{1,2}}|[A-Za-z0-9+/]{{86}}==)(?![A-Za-z0-9+/=])"
                ),
                "",
            ),
            pem: Regex::new(
                r"-----BEGIN (?P<form>OPENSSH )?PRIVATE KEY-----(?P<body>[A-Za-z0-9+/=\s\\]{40,4000})-----END (?:OPENSSH )?PRIVATE KEY-----",
                "",
            ),
            pem_space: Regex::new(r"\\{1,15}[nrt]|\s", ""),
            share: Regex::new(
                r"vouch-recovery-2:(?P<value>[A-Za-z0-9+/]{40,}={0,2}(?:(?:[^\S\n]*(?:\r?\n|\\{1,15}n)[^\S\n]*)[A-Za-z0-9+/]{4,}={0,2}(?![^\s\\])){0,400})(?![A-Za-z0-9+/=])",
                "",
            ),
            seed: Regex::new(
                &format!(
                    r"(?<![A-Za-z0-9])(?P<name>(?:vouch[_-]?)?ed25519[_-]?(?:seed|private[_-]?key(?:[_-]?hex)?)|vouch[_-]?private[_-]?seed)(?:(?:{Q}\]?)?{sep}|\s+is\s+){Q}?(?:0x)?(?P<value>[0-9a-fA-F]{{64}}){Q}?"
                ),
                "i",
            ),
            hybrid: Regex::new(
                &format!(
                    r"privateKeyHybridMultibase{Q}?{sep}{Q}?(?P<value>u{B64U}{{3300,3500}}){Q}?"
                ),
                "",
            ),
            phrase: Regex::new(
                r"^[^\S\n]*(?=[a-z])(?:(?:[a-z]{3,8}[^\S\n]+){11,23}[a-z]{3,8}|(?:[a-z]{3,8}[^\S\n]*\r?\n[^\S\n]*){11,23}[a-z]{3,8})[^\S\n]*$",
                "m",
            ),
            locked: Regex::new(
                &format!(
                    r"algo{Q}?{sep}{Q}?chacha20-poly1305{Q}?.{{0,200}}?ciphertext{Q}?{sep}{Q}[A-Za-z0-9+/=]{{40}}"
                ),
                "s",
            ),
            methods: Regex::new(r#""verificationMethod"\s{0,200}:\s{0,200}\["#, ""),
            private_name: Regex::new(
                r#""private(?:KeyJwk|KeyMultibase|KeyHybridMultibase|KeyHex)""#,
                "",
            ),
            broken: Regex::new(
                &format!(
                    r#"(?<![A-Za-z0-9])(?P<multikey>(?:z3u2[A-Za-z0-9]{{12,}}|zHF[TU][A-Za-z0-9]{{60,}}|unS[YZab]{B64U}{{40,}}))|{MEMBER_START}{Q}d{Q}{sep}[\[\s]{{0,20}}{Q}?(?P<d>(?:[A-Za-z0-9_+/-]|\\{{1,15}}u[0-9a-fA-F]{{4}}){{16,}}=*)|private_key{Q}{sep}{Q}(?P<row>[A-Za-z0-9+/]{{40,}}=*)|PRIVATE KEY-----(?P<pem>[A-Za-z0-9+/=\s\\]{{20,}})|vouch-recovery-2:(?P<share>[^\s"'`]{{8,}}(?:\s+[A-Za-z0-9+/=]{{16,}}(?![^\s"'`]))*)"#
                ),
                "",
            ),
            proof_value: Regex::new(&format!(r"proofValue{Q}?{sep}{Q}?(?=[zu])"), ""),
            diff: Regex::new(r"^@@[ \n]", "m"),
            share_break: Regex::new(r"[^\S\n]*(?:\r?\n|\\{1,15}n)[^\S\n]*", ""),
            layout: Regex::new(r"\s|\\{1,15}[nrt]", ""),
        }
    })
}

// --------------------------------------------------------------------------
// Private JWK
// --------------------------------------------------------------------------

/// How far apart the members of one JWK may be inside its brackets, and how
/// many lines apart where nothing encloses them (YAML, TOML).
const JWK_SPAN: usize = 8192;
const JWK_LINES: usize = 10;
/// The most letters before a member on its line where nothing encloses it.
const LINE_HEAD: usize = 256;

/// The members seen directly inside one pair of brackets. The bracket is
/// `None` for the text outside every bracket.
struct Frame {
    bracket: Option<char>,
    crv: Vec<(usize, usize)>,
    kty: Vec<(usize, usize)>,
    d: Vec<(usize, usize, usize, usize)>,
}

impl Frame {
    fn new(bracket: Option<char>) -> Frame {
        Frame {
            bracket,
            crv: Vec::new(),
            kty: Vec::new(),
            d: Vec::new(),
        }
    }
}

enum Slot {
    Bracket(char),
    Frame(Box<Frame>),
}

/// The span that starts nearest to `at` (the earlier one on a tie).
/// `spans` is in order.
fn nearest(spans: &[(usize, usize)], at: usize) -> Option<(usize, usize)> {
    let index = spans.partition_point(|span| span.0 < at);
    let low = index.saturating_sub(1);
    let high = (index + 1).min(spans.len());
    let mut best: Option<(usize, usize)> = None;
    for &span in &spans[low..high] {
        let gap = span.0.abs_diff(at);
        if best.is_none_or(|b| gap < b.0.abs_diff(at)) {
            best = Some(span);
        }
    }
    best
}

fn indent(line: &Text) -> usize {
    line.iter().take_while(|&&c| c == ' ' || c == '\t').count()
}

/// Where each line of a text ends, worked out once.
struct Lines<'t> {
    text: &'t Text,
    breaks: Vec<usize>,
}

impl<'t> Lines<'t> {
    fn new(text: &'t Text) -> Lines<'t> {
        let breaks = text
            .iter()
            .enumerate()
            .filter(|(_, &c)| c == '\n')
            .map(|(i, _)| i)
            .collect();
        Lines { text, breaks }
    }
}

/// True when the lines of one block hold both places, where no bracket
/// does: YAML, TOML, settings, or a part of a diff. No line between them may
/// step out of the block or start a new list item. `diff` is true when the
/// text is a diff: each line then opens with a mark of one letter.
fn same_block(lines: &Lines, low: usize, high: usize, diff: bool) -> bool {
    let text = lines.text;
    let breaks = &lines.breaks;
    let first = breaks.partition_point(|&b| b < low);
    let count = breaks.partition_point(|&b| b < high) - first;
    if count == 0 {
        return true;
    }
    if count > JWK_LINES {
        return false;
    }
    // Only the start of the first line is read, so a long line costs little.
    // A line of YAML, TOML or settings is short.
    let from = low.saturating_sub(LINE_HEAD + 1);
    let begin = match first.checked_sub(1).map(|i| breaks[i]) {
        Some(b) if b >= from => b + 1,
        _ => 0,
    };
    if begin == 0 && low > LINE_HEAD {
        return false;
    }
    let mut rows: Vec<Zeroizing<Vec<char>>> = text[begin..high]
        .split(|&c| c == '\n')
        .map(|row| Zeroizing::new(row.to_vec()))
        .collect();
    if diff
        && rows
            .iter()
            .all(|row| row.first().is_none_or(|c| matches!(c, '+' | '-' | ' ')))
    {
        // The mark of an added, removed or unchanged line stands for a space.
        for row in rows.iter_mut() {
            match row.first_mut() {
                Some(c) => *c = ' ',
                None => row.push(' '),
            }
        }
    } else {
        // The mark of an added line stands for a space, and so does the mark
        // of a removed one where the lines are JSON (each but the last ends
        // in a comma).
        let json_lines = rows[..rows.len() - 1].iter().all(|row| {
            row.iter()
                .rposition(|&c| !is_space(c))
                .is_some_and(|j| row[j] == ',')
        });
        for row in rows.iter_mut() {
            if let Some(c) = row.first_mut() {
                if *c == '+' || *c == '>' || (json_lines && *c == '-') {
                    *c = ' ';
                }
            }
        }
    }
    let before = &rows[0][..low - begin];
    let column = if before.iter().all(|c| matches!(c, ' ' | '\t' | '-')) {
        before.len()
    } else {
        indent(before)
    };
    rows[1..]
        .iter()
        .all(|row| !has_ink(row) || indent(row) >= column)
}

fn frame_keys(frame: &Frame, lines: &Lines, diff: bool, out: &mut Vec<Found>) {
    let text = lines.text;
    for &(start, end, value_start, value_end) in &frame.d {
        let mut spans = vec![(start, end)];
        for (is_crv, members) in [(true, &frame.crv), (false, &frame.kty)] {
            let Some(near) = nearest(members, start) else {
                continue;
            };
            let low = near.0.min(start);
            let high = near.1.max(end);
            if high - low > JWK_SPAN {
                continue;
            }
            if frame.bracket.is_none() && !same_block(lines, low, high, diff) {
                continue;
            }
            if is_crv || spans.len() > 1 {
                spans.push(near);
            }
        }
        if spans.len() == 1 {
            continue; // no Ed25519 curve beside it: some other key, or a digest
        }
        let value = &text[value_start..value_end];
        let raw = b64u_bytes(&string_of(value));
        out.push(
            Found::new(
                spans.iter().map(|s| s.0).min().unwrap_or(start),
                spans.iter().map(|s| s.1).max().unwrap_or(end),
                format!("\"d\": {HIDDEN}"),
            )
            .with_secret((value_start, value_end))
            .with_hash(looks_random(raw.as_deref().map(|v| v.as_slice()), value)),
        );
    }
}

fn jwks_by_brackets(text: &Text) -> Vec<Found> {
    let re = &patterns().jwk_token;
    let (open, close, crv, kty) = (
        re.group("open"),
        re.group("close"),
        re.group("crv"),
        re.group("kty"),
    );
    let value = re.group("value");
    let string = re.group("string");
    // An opening bracket is kept as its own letter until a member is seen in
    // it, so a text of brackets costs little.
    let mut stack: Vec<Slot> = vec![Slot::Frame(Box::new(Frame::new(None)))];
    let mut done: Vec<Frame> = Vec::new();
    let finish = |slot: Slot, done: &mut Vec<Frame>| {
        if let Slot::Frame(frame) = slot {
            if !frame.d.is_empty() && !frame.crv.is_empty() {
                done.push(*frame);
            }
        }
    };
    for token in re.find_iter(text) {
        // A quoted string on one line that cannot hold a JWK is passed over
        // whole, so a bracket inside it does not close the JWK around it.
        if token.span(string).is_some() {
            continue;
        }
        if token.span(open).is_some() {
            stack.push(Slot::Bracket(text[token.start]));
            continue;
        }
        if token.span(close).is_some() {
            let pair = match text[token.start] {
                ')' => '(',
                ']' => '[',
                _ => '{',
            };
            let top = match stack.last() {
                Some(Slot::Frame(frame)) => frame.bracket,
                Some(Slot::Bracket(bracket)) => Some(*bracket),
                None => None,
            };
            // A closing bracket with no partner on top is prose or a string.
            if stack.len() > 1 && top == Some(pair) {
                if let Some(slot) = stack.pop() {
                    finish(slot, &mut done);
                }
            }
            continue;
        }
        if !named_for_a_jwk(text, token.start) {
            continue;
        }
        let last = stack.len() - 1;
        if let Slot::Bracket(bracket) = stack[last] {
            stack[last] = Slot::Frame(Box::new(Frame::new(Some(bracket))));
        }
        let Slot::Frame(frame) = &mut stack[last] else {
            continue;
        };
        let span = (token.start, token.end);
        if token.span(crv).is_some() {
            frame.crv.push(span);
        } else if token.span(kty).is_some() {
            frame.kty.push(span);
        } else if let Some((value_start, value_end)) = token.span(value) {
            frame
                .d
                .push((token.start, token.end, value_start, value_end));
        }
    }
    for slot in stack {
        finish(slot, &mut done);
    }
    let mut out = Vec::new();
    if !done.is_empty() {
        let lines = Lines::new(text);
        let diff = done.iter().any(|frame| frame.bracket.is_none())
            && patterns().diff.search(text, 0).is_some();
        for frame in &done {
            frame_keys(frame, &lines, diff, &mut out);
        }
    }
    out
}

/// The keys of a JSON text that the brackets do not show, such as one whose
/// `kid` holds a bracket, or one in JSON held in a string.
fn jwks_by_json(text: &Text, seen: &[(usize, usize)]) -> Vec<Found> {
    let mut known = TextSet::default();
    for &(start, end) in seen {
        known.insert(&text[start..end]);
    }
    let fresh: Vec<Zeroizing<Vec<char>>> = pyjson::private_values(text)
        .iter()
        .map(|value| Zeroizing::new(chars_of(value)))
        .filter(|letters| known.insert(letters))
        .collect();
    let places = first_places(text, &fresh);
    fresh
        .iter()
        .zip(places)
        .map(|(letters, place)| {
            let Some(start) = place else {
                // The key is written with escapes, so its letters are not in
                // the text as they are: the finding covers the whole JSON
                // text, and has no hash.
                let begin = text
                    .iter()
                    .take_while(|&&c| matches!(c, '\u{feff}' | ' ' | '\t' | '\r' | '\n'))
                    .count();
                let end = text
                    .iter()
                    .rposition(|&c| !is_space(c))
                    .map_or(0, |j| j + 1);
                return Found::new(begin, end, format!("\"d\": {HIDDEN}"));
            };
            let end = start + letters.len();
            let raw = b64u_bytes(&string_of(letters));
            Found::new(start, end, format!("\"d\": {HIDDEN}"))
                .with_secret((start, end))
                .with_hash(looks_random(raw.as_deref().map(|v| v.as_slice()), letters))
        })
        .collect()
}

/// A set of texts. A text is kept with its letters wiped when the set goes.
#[derive(Default)]
struct TextSet {
    state: RandomState,
    by_hash: HashMap<u64, Vec<Zeroizing<Vec<char>>>>,
}

impl TextSet {
    /// Adds `letters`. True when they were not in the set before.
    fn insert(&mut self, letters: &Text) -> bool {
        let bucket = self
            .by_hash
            .entry(self.state.hash_one(letters))
            .or_default();
        if bucket.iter().any(|kept| **kept == *letters) {
            return false;
        }
        bucket.push(Zeroizing::new(letters.to_vec()));
        true
    }
}

/// Where each of `needles` first appears in `text`, found in one pass over
/// the text for each length of needle.
fn first_places(text: &Text, needles: &[Zeroizing<Vec<char>>]) -> Vec<Option<usize>> {
    let mut places = vec![None; needles.len()];
    let mut lengths: Vec<usize> = needles.iter().map(|n| n.len()).collect();
    lengths.sort_unstable();
    lengths.dedup();
    // A rolling hash with a base no one can know ahead.
    let base = RandomState::new().hash_one(0u8) | 1;
    let roll = |part: &Text| {
        part.iter().fold(0u64, |h, &c| {
            h.wrapping_mul(base).wrapping_add(u64::from(c))
        })
    };
    for size in lengths {
        if size == 0 || size > text.len() {
            for (i, needle) in needles.iter().enumerate() {
                if needle.len() == size && size == 0 {
                    places[i] = Some(0);
                }
            }
            continue;
        }
        let mut wanted: HashMap<u64, Vec<usize>> = HashMap::new();
        for (i, needle) in needles.iter().enumerate() {
            if needle.len() == size {
                wanted.entry(roll(needle)).or_default().push(i);
            }
        }
        let mut left: usize = wanted.values().map(Vec::len).sum();
        let top = base.wrapping_pow((size - 1) as u32);
        let mut hash = roll(&text[..size]);
        for at in 0..=text.len() - size {
            if at > 0 {
                hash = hash
                    .wrapping_sub(u64::from(text[at - 1]).wrapping_mul(top))
                    .wrapping_mul(base)
                    .wrapping_add(u64::from(text[at + size - 1]));
            }
            let Some(list) = wanted.get(&hash) else {
                continue;
            };
            for &i in list {
                if places[i].is_none() && text[at..at + size] == needles[i][..] {
                    places[i] = Some(at);
                    left -= 1;
                }
            }
            if left == 0 {
                break;
            }
        }
    }
    places
}

/// Every Ed25519 private JWK, its members in any order. A JWK written in a
/// web address, with "%22" for each quote, is found as well.
fn find_private_jwks(text: &Text) -> Vec<Found> {
    let mut out = jwks_in(text);
    let mut seen: HashSet<(usize, usize)> = out.iter().filter_map(|f| f.secret).collect();
    let Some((plain, places)) = percent_decoded(text) else {
        return out;
    };
    for found in jwks_in(&plain) {
        let mut secret = None;
        let mut same_letters = false;
        if let Some((low, mut high)) = found.secret {
            // The "=" of padding is left out, as it may be written "%3D".
            while high > low && plain[high - 1] == '=' {
                high -= 1;
            }
            let mapped = (places[low], places[high]);
            if !seen.insert(mapped) {
                continue;
            }
            // The hash is of the letters as the file has them, so it is shown
            // only where they are the same as the key's own.
            same_letters = text[mapped.0..mapped.1] == plain[low..high];
            secret = Some(mapped);
        }
        let mut shown = Found::new(places[found.start], places[found.end], found.label)
            .with_hash(found.hash_ok && same_letters);
        shown.secret = secret;
        out.push(shown);
    }
    out
}

/// How many times a text written for a web address is read back: a JWK in a
/// web address that is itself put in a web address is written twice.
const PERCENT_ROUNDS: usize = 3;

fn holds_escaped_quote(text: &Text) -> bool {
    contains(text, "%22") || contains(text, "%27") || contains(text, "%25")
}

/// The text with each "%" and two hex digits read as the letter it stands
/// for, and "+" as a space, and where each letter of it starts in `text`
/// (with one more place for the end). A text written that way twice or more
/// ("%2522" for a quote) is read back each time. `None` when the text holds
/// no quote written that way.
fn percent_decoded(text: &Text) -> Option<(Zeroizing<Vec<char>>, Vec<usize>)> {
    if !holds_escaped_quote(text) {
        return None;
    }
    let mut plain = Zeroizing::new(text.to_vec());
    let mut places: Vec<usize> = (0..=text.len()).collect();
    for _ in 0..PERCENT_ROUNDS {
        if !holds_escaped_quote(&plain) {
            break;
        }
        let (next, inner) = percent_decoded_once(&plain);
        places = inner.iter().map(|&at| places[at]).collect();
        plain = next;
    }
    (plain[..] != *text).then_some((plain, places))
}

/// `percent_decoded`, read back once.
fn percent_decoded_once(text: &Text) -> (Zeroizing<Vec<char>>, Vec<usize>) {
    let mut out = Zeroizing::new(Vec::with_capacity(text.len()));
    let mut places = Vec::with_capacity(text.len() + 1);
    let mut at = 0;
    while at < text.len() {
        let c = text[at];
        let hex = |i: usize| text.get(i).filter(|d| d.is_ascii_hexdigit())?.to_digit(16);
        let digits = if c == '%' {
            hex(at + 1).zip(hex(at + 2))
        } else {
            None
        };
        places.push(at);
        if let Some((high, low)) = digits {
            // Two hex digits make one byte, read as the letter of that number.
            out.push(char::from(u8::try_from(high * 16 + low).unwrap_or(0)));
            at += 3;
        } else {
            out.push(if c == '+' { ' ' } else { c });
            at += 1;
        }
    }
    places.push(text.len());
    (out, places)
}

fn jwks_in(text: &Text) -> Vec<Found> {
    // The reference looks in `text.lower()`. Only E and D lower to letters
    // of "ed25519", so a test without regard to ASCII case is the same.
    let target = b"ed25519";
    let named = text.windows(target.len()).any(|w| {
        w.iter()
            .zip(target)
            .all(|(c, t)| c.to_ascii_lowercase() == char::from(*t))
    });
    if !named {
        return Vec::new();
    }
    // JSON can write any letter as an escape, such as "\u0064" for "d".
    if patterns().has_d.search(text, 0).is_none() && !contains(text, "\\u00") {
        return Vec::new();
    }
    let mut out = jwks_by_brackets(text);
    let seen: Vec<(usize, usize)> = out.iter().filter_map(|f| f.secret).collect();
    out.extend(jwks_by_json(text, &seen));
    out
}

// --------------------------------------------------------------------------
// Private keys in multibase
// --------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyKind {
    Ed25519,
    PostQuantum,
    Public,
}

/// What a multibase key is: (kind, key bytes). The kind is `None` when the
/// codec is not one this SDK knows (then the bytes are all of it).
fn multikey(value: &Text) -> (Option<KeyKind>, Option<Zeroizing<Vec<u8>>>) {
    let body = string_of(&value[1..]);
    let raw = if value[0] == 'z' {
        b58_bytes(&body)
    } else {
        b64u_bytes(&body)
    };
    let Some(raw) = raw else {
        return (None, None);
    };
    if raw.len() < 3 {
        return (None, None);
    }
    let prefix = [raw[0], raw[1]];
    let key = Zeroizing::new(raw[2..].to_vec());
    use crate::multikey as mk;
    if prefix == mk::ED25519_PRIV_PREFIX {
        (Some(KeyKind::Ed25519), Some(key))
    } else if prefix == mk::MLDSA44_PRIV_PREFIX || prefix == mk::SLHDSA128_PRIV_PREFIX {
        (Some(KeyKind::PostQuantum), Some(key))
    } else if prefix == mk::ED25519_PUB_PREFIX
        || prefix == mk::MLDSA44_PUB_PREFIX
        || prefix == mk::SLHDSA128_PUB_PREFIX
    {
        (Some(KeyKind::Public), Some(key))
    } else {
        (None, Some(raw))
    }
}

fn quoted_before(text: &Text, at: usize) -> bool {
    at > 0 && matches!(text[at - 1], '"' | '\'')
}

fn find_multikeys(text: &Text, wanted: KeyKind) -> Vec<Found> {
    let p = patterns();
    let mut out = Vec::new();
    let mut named: Vec<(usize, usize)> = Vec::new();
    if contains(text, "KeyMultibase") {
        let (name_group, value_group) = (
            p.named_multibase.group("name"),
            p.named_multibase.group("value"),
        );
        for m in p.named_multibase.find_iter(text) {
            let Some((start, end)) = m.span(value_group) else {
                continue;
            };
            named.push((start, end));
            let value = &text[start..end];
            let (kind, raw) = multikey(value);
            if kind == Some(KeyKind::Public) {
                continue;
            }
            // Only the "z" form was ever used for a key of an unknown type.
            if kind.is_none() && (value[0] == 'u' || end - start > 120) {
                continue;
            }
            if kind.unwrap_or(KeyKind::Ed25519) != wanted {
                continue;
            }
            let name: String = m
                .span(name_group)
                .map(|(s, e)| text[s..e].iter().collect())
                .unwrap_or_default();
            let shift = usize::from(quoted_before(text, m.start));
            out.push(
                Found::new(
                    m.start - shift,
                    m.end,
                    format!("\"{name}KeyMultibase\": {HIDDEN}"),
                )
                .with_secret((start, end))
                .with_hash(looks_random(raw.as_deref().map(|v| v.as_slice()), value)),
            );
        }
    }
    let value_group = p.bare_multikey.group("value");
    for m in p.bare_multikey.find_iter(text) {
        let Some((start, end)) = m.span(value_group) else {
            continue;
        };
        let at = named.partition_point(|span| span.0 <= start);
        if at > 0 && named[at - 1].1 > start {
            continue;
        }
        let value = &text[start..end];
        let (kind, raw) = multikey(value);
        if kind != Some(wanted) {
            continue;
        }
        out.push(
            Found::new(start, end, format!("private Multikey: {HIDDEN}"))
                .with_secret((start, end))
                .with_hash(looks_random(raw.as_deref().map(|v| v.as_slice()), value)),
        );
    }
    out
}

/// Every Ed25519 private key in multibase, named or on its own.
fn find_ed25519_multikeys(text: &Text) -> Vec<Found> {
    find_multikeys(text, KeyKind::Ed25519)
}

/// Every post-quantum private key of a key file or an identity file.
fn find_post_quantum_keys(text: &Text) -> Vec<Found> {
    let mut out = find_multikeys(text, KeyKind::PostQuantum);
    if !contains(text, "private_key") {
        return out;
    }
    let re = &patterns().private_row;
    let value_group = re.group("value");
    for m in re.find_iter(text) {
        let Some((start, end)) = m.span(value_group) else {
            continue;
        };
        let value = &text[start..end];
        // A value whose padding is one letter short cannot be read. It is
        // still reported, without a hash.
        let raw = b64decode(&string_of(value), true);
        out.push(
            Found::new(m.start, m.end, format!("\"private_key\": {HIDDEN}"))
                .with_secret((start, end))
                .with_hash(looks_random(raw.as_deref().map(|v| v.as_slice()), value)),
        );
    }
    out
}

// --------------------------------------------------------------------------
// PEM, as `vouch git init` writes the commit signing key
// --------------------------------------------------------------------------

const PKCS8_ED25519: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
const PKCS8_ED25519_V2: [u8; 14] = [
    0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
const OPENSSH_OPEN: &[u8] = b"openssh-key-v1\0\0\0\0\x04none\0\0\0\x04none";
const OPENSSH_ED25519: &[u8] = b"\0\0\0\x0bssh-ed25519\0\0\0 ";

/// The Ed25519 seed of an unlocked PEM key.
fn pem_seed(body: &Text) -> Option<Zeroizing<Vec<u8>>> {
    let p = patterns();
    let mut kept: Vec<char> = Vec::with_capacity(body.len());
    let mut at = 0;
    for m in p.pem_space.find_iter(body) {
        kept.extend_from_slice(&body[at..m.start]);
        at = m.end;
    }
    kept.extend_from_slice(&body[at..]);
    let raw = b64decode(&string_of(&kept), true)?;
    if raw.len() >= 48 && raw.starts_with(&PKCS8_ED25519) {
        return Some(Zeroizing::new(raw[16..48].to_vec()));
    }
    if raw.len() >= 48 && raw[2..16] == PKCS8_ED25519_V2 {
        return Some(Zeroizing::new(raw[16..48].to_vec()));
    }
    if raw.starts_with(OPENSSH_OPEN) {
        // The private part names the key type again, then holds the public
        // key (32 bytes) and the seed with the public key behind it.
        let at = raw
            .windows(OPENSSH_ED25519.len())
            .rposition(|w| w == OPENSSH_ED25519)?;
        let from = at + OPENSSH_ED25519.len() + 36;
        if at > 0 && raw.len() >= from + 32 {
            return Some(Zeroizing::new(raw[from..from + 32].to_vec()));
        }
    }
    None
}

/// Every unlocked Ed25519 private key in PEM or OpenSSH form.
fn find_ed25519_pem_keys(text: &Text) -> Vec<Found> {
    if !contains(text, "PRIVATE KEY-----") {
        return Vec::new();
    }
    let re = &patterns().pem;
    let (form, body) = (re.group("form"), re.group("body"));
    let mut out = Vec::new();
    for m in re.find_iter(text) {
        let Some((body_start, body_end)) = m.span(body) else {
            continue;
        };
        let Some(seed) = pem_seed(&text[body_start..body_end]) else {
            continue;
        };
        let form = if m.span(form).is_some() {
            "OPENSSH "
        } else {
            ""
        };
        out.push(
            Found::new(
                m.start,
                m.end,
                format!("-----BEGIN {form}PRIVATE KEY----- {HIDDEN}"),
            )
            .with_secret((body_start, body_end))
            .with_hash(looks_random(Some(&seed), &[])),
        );
    }
    out
}

// --------------------------------------------------------------------------
// Recovery shares
// --------------------------------------------------------------------------

/// The widest lines a share is wrapped to.
const SHARE_WRAP_WIDTH: usize = 128;

/// What the letters after "vouch-recovery-2:" hold.
enum Share {
    /// A share: its bytes.
    Bytes(Zeroizing<Vec<u8>>),
    /// Base64 with no share in it, such as a made-up example of zeros.
    Example,
    /// Not even the first line is base64, as when the share was cut short.
    Damaged,
}

/// The parts of `text` between the matches of `re`, as Python's
/// `re.split` gives them, and where each match ends.
fn split_at(re: &Regex, text: &Text) -> (Vec<(usize, usize)>, Vec<usize>) {
    let mut parts = Vec::new();
    let mut ends = Vec::new();
    let mut at = 0;
    for m in re.find_iter(text) {
        parts.push((at, m.start));
        ends.push(m.end);
        at = m.end;
    }
    parts.push((at, text.len()));
    (parts, ends)
}

/// The bytes of a share, and how many letters of `value` it took. A wrapped
/// share takes as many of its lines as decode as one share.
fn share_bytes(value: &Text) -> (Share, usize) {
    let (lines, breaks) = split_at(&patterns().share_break, value);
    let size = |i: usize| lines[i].1 - lines[i].0;
    // A wrapped share has short lines of one width, and a last line no longer
    // than them. Any line after that is other text.
    let width = size(0);
    let mut most = 1;
    if width <= SHARE_WRAP_WIDTH {
        while most < lines.len() && size(most) <= width {
            most += 1;
            if size(most - 1) < width {
                break;
            }
        }
    }
    let mut decoded = false;
    for count in (1..=most).rev() {
        let joined: Zeroizing<String> = Zeroizing::new(
            lines[..count]
                .iter()
                .flat_map(|&(a, b)| value[a..b].iter())
                .collect(),
        );
        let Some(raw) = b64decode(&joined, true) else {
            continue;
        };
        decoded = true;
        if raw.len() >= 11 && raw[8] >= 2 && raw[9] != 0 {
            let used = if count > 1 {
                breaks[count - 2] + size(count - 1)
            } else {
                width
            };
            return (Share::Bytes(raw), used);
        }
    }
    (
        if decoded {
            Share::Example
        } else {
            Share::Damaged
        },
        width,
    )
}

/// Every recovery share in a text, and whether the text holds enough shares
/// of its backup to rebuild the keys. A share is this text and the base64
/// of: the id of its backup (8 bytes), how many shares rebuild the keys (1
/// byte), its own number (1 byte), its body. It may be wrapped over lines. A
/// share that is cut short or mistyped is listed as one share, with no hash.
fn recovery_shares(text: &Text) -> Vec<(Found, bool)> {
    if !contains(text, "vouch-recovery-2:") {
        return Vec::new();
    }
    let p = patterns();
    let re = &p.share;
    let value_group = re.group("value");
    let mut shares: Vec<(Found, Option<[u8; 9]>)> = Vec::new();
    let mut numbers: HashMap<[u8; 9], HashSet<u8>> = HashMap::new();
    for m in re.find_iter(text) {
        let Some((start, end)) = m.span(value_group) else {
            continue;
        };
        let (share, used) = share_bytes(&text[start..end]);
        let label = format!("recovery share: {HIDDEN}");
        let raw = match share {
            Share::Example => continue,
            Share::Damaged => {
                // Part of a share is part of the keys, so it is listed too.
                let found =
                    Found::new(m.start, start + used, label).with_secret((start, start + used));
                shares.push((found, None));
                continue;
            }
            Share::Bytes(raw) => raw,
        };
        let mut backup = [0u8; 9];
        backup.copy_from_slice(&raw[..9]);
        numbers.entry(backup).or_default().insert(raw[9]);
        let written = without_matches(&p.share_break, &text[start..start + used]);
        // A share by itself is random, whatever the keys are, so its hash
        // tells nothing of them. A share someone typed as an example gets no
        // hash.
        let found = Found::new(m.start, start + used, label)
            .with_secret((start, start + used))
            .with_hash(looks_random(Some(&raw[10..]), &written));
        shares.push((found, Some(backup)));
    }
    shares
        .into_iter()
        .map(|(found, backup)| {
            let enough = backup.is_some_and(|b| numbers[&b].len() >= usize::from(b[8]));
            (found, enough)
        })
        .collect()
}

/// `text` with every match of `re` taken out.
fn without_matches(re: &Regex, text: &Text) -> Zeroizing<Vec<char>> {
    let (parts, _) = split_at(re, text);
    Zeroizing::new(
        parts
            .iter()
            .flat_map(|&(a, b)| text[a..b].iter().copied())
            .collect(),
    )
}

// --------------------------------------------------------------------------
// Settings, hybrid keys, phrases, locked identity files, DID documents
// --------------------------------------------------------------------------

/// Every Ed25519 seed (64 hex letters) given to a setting. Its hash is never
/// shown: a seed in a setting is often made by hand.
fn find_seed_settings(text: &Text) -> Vec<Found> {
    let re = &patterns().seed;
    let (name_group, value_group) = (re.group("name"), re.group("value"));
    re.find_iter(text)
        .filter_map(|m| {
            let (name_start, name_end) = m.span(name_group)?;
            let value = m.span(value_group)?;
            let name: String = text[name_start..name_end].iter().collect();
            Some(Found::new(m.start, m.end, format!("{name}={HIDDEN}")).with_secret(value))
        })
        .collect()
}

/// Every Ed25519 and ML-DSA-44 key pair written as one multibase value.
fn find_hybrid_keys(text: &Text) -> Vec<Found> {
    let re = &patterns().hybrid;
    let value_group = re.group("value");
    let mut out = Vec::new();
    for m in re.find_iter(text) {
        let Some((start, end)) = m.span(value_group) else {
            continue;
        };
        let letters = &text[start + 1..end];
        let raw = b64u_bytes(&string_of(letters));
        let shift = usize::from(quoted_before(text, m.start));
        out.push(
            Found::new(
                m.start - shift,
                m.end,
                format!("\"privateKeyHybridMultibase\": {HIDDEN}"),
            )
            .with_secret((start, end))
            .with_hash(looks_random(raw.as_deref().map(|v| v.as_slice()), letters)),
        );
    }
    out
}

/// Every run of words shaped like a 12 to 24 word recovery phrase, on one
/// line or one word to a line. A run in which one word makes up more than a
/// quarter of the words is passed over: that is code or a list, not a
/// phrase. Its hash is never shown: a phrase can be a sentence someone made
/// up.
fn find_word_phrases(text: &Text) -> Vec<Found> {
    patterns()
        .phrase
        .find_iter(text)
        .filter(|m| {
            let words: Vec<&Text> = text[m.start..m.end]
                .split(|&c| is_space(c))
                .filter(|word| !word.is_empty())
                .collect();
            let most = words
                .iter()
                .map(|word| words.iter().filter(|other| *other == word).count())
                .max()
                .unwrap_or(0);
            most * 4 <= words.len()
        })
        .map(|m| {
            Found::new(m.start, m.end, format!("word phrase: {HIDDEN}"))
                .with_secret((m.start, m.end))
        })
        .collect()
}

/// The first locked key of an identity file saved with a passphrase.
fn find_locked_identity(text: &Text) -> Vec<Found> {
    if !contains(text, "kdf")
        || !contains(text, "public_key")
        || !contains(text, "chacha20-poly1305")
    {
        return Vec::new();
    }
    patterns()
        .locked
        .search(text, 0)
        .map(|m| Found::new(m.start, m.end, format!("\"ciphertext\": {HIDDEN}")).with_hash(true))
        .into_iter()
        .collect()
}

/// A DID document whose `verificationMethod` list has a private key member.
/// The match ends at that member's name, before its value.
fn find_did_document_keys(text: &Text) -> Vec<Found> {
    let p = patterns();
    let names: Vec<(usize, usize)> = p
        .private_name
        .find_iter(text)
        .map(|m| (m.start, m.end))
        .collect();
    let mut out = Vec::new();
    if names.is_empty() {
        return out;
    }
    let mut behind = 0usize;
    let mut bracket: Option<usize> = None;
    for methods in p.methods.find_iter(text) {
        if methods.start < behind {
            continue;
        }
        if bracket.is_none_or(|b| b < methods.end) {
            bracket = Some(find_in(text, &[']'], methods.end).unwrap_or(text.len()));
        }
        let index = names.partition_point(|span| span.0 < methods.end);
        let Some(&(start, end)) = names.get(index) else {
            return out;
        };
        if bracket.is_some_and(|b| start < b) {
            behind = end;
            let part = &text[methods.start..end];
            let name: String = text[start..end].iter().collect();
            out.push(
                Found::new(methods.start, end, format!("{name}: {HIDDEN}"))
                    .with_hash(*hide_secrets(part) == *part),
            );
        }
    }
    out
}

// --------------------------------------------------------------------------
// Hiding keys in a text
// --------------------------------------------------------------------------

/// The text with every private key in it replaced by `[hidden]`, keys cut
/// short or mistyped included. A bare hex or base64url value is left as it
/// is: it looks the same as a hash. So is a signature's `proofValue`.
fn hide_secrets(text: &Text) -> Zeroizing<Vec<char>> {
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let finders: [fn(&Text) -> Vec<Found>; 6] = [
        find_private_jwks,
        find_ed25519_multikeys,
        find_post_quantum_keys,
        find_hybrid_keys,
        find_ed25519_pem_keys,
        find_seed_settings,
    ];
    // A key written with escapes has no place of its own: all its match is
    // hidden.
    let place = |f: Found| f.secret.unwrap_or((f.start, f.end));
    for finder in finders {
        spans.extend(finder(text).into_iter().map(place));
    }
    spans.extend(recovery_shares(text).into_iter().map(|(f, _)| place(f)));
    let p = patterns();
    // A signature's value is left as it is: a cut Multikey is not read in it.
    let proofs: HashSet<usize> = if contains(text, "proofValue") {
        p.proof_value.find_iter(text).map(|m| m.end).collect()
    } else {
        HashSet::new()
    };
    let re = &p.broken;
    let multikey = re.group("multikey");
    let groups = ["multikey", "d", "row", "pem", "share"].map(|name| re.group(name));
    for m in re.find_iter(text) {
        if m.span(multikey).is_some() && proofs.contains(&m.start) {
            continue;
        }
        if let Some(span) = groups.iter().find_map(|&g| m.span(g)) {
            spans.push(span);
        }
    }
    spans.sort_unstable();
    let hidden = chars_of(HIDDEN);
    let mut out = Zeroizing::new(Vec::with_capacity(text.len()));
    let mut at = 0;
    for (start, end) in spans {
        if end <= at {
            continue;
        }
        if start >= at {
            out.extend_from_slice(&text[at..start]);
            out.extend_from_slice(&hidden);
        }
        at = end;
    }
    out.extend_from_slice(&text[at..]);
    out
}

// --------------------------------------------------------------------------
// The scan
// --------------------------------------------------------------------------

fn find(kind: Kind, text: &Text) -> Vec<Found> {
    match kind {
        Kind::Jwk => find_private_jwks(text),
        Kind::Multibase => find_ed25519_multikeys(text),
        Kind::Hybrid => find_hybrid_keys(text),
        Kind::Seed => find_seed_settings(text),
        Kind::DidDocument => find_did_document_keys(text),
        Kind::Phrase => find_word_phrases(text),
        Kind::Pem => find_ed25519_pem_keys(text),
        Kind::PostQuantum => find_post_quantum_keys(text),
        Kind::Locked => find_locked_identity(text),
        Kind::ShareSet => recovery_shares(text)
            .into_iter()
            .filter_map(|(f, enough)| enough.then_some(f))
            .collect(),
        Kind::Share => recovery_shares(text)
            .into_iter()
            .filter_map(|(f, enough)| (!enough).then_some(f))
            .collect(),
    }
}

/// The letters a finding's hash is of: the key itself where the finder knows
/// where it is, else the whole match. Spaces, line breaks and their escapes
/// are taken out, and so is the "=" of padding at the end, written or not:
/// one key has one hash in every file.
fn key_letters(text: &Text, found: &Found) -> Zeroizing<String> {
    let (start, end) = found.secret.unwrap_or((found.start, found.end));
    let mut letters = without_matches(&patterns().layout, &text[start..end]);
    while letters.last() == Some(&'=') {
        letters.pop();
    }
    string_of(&letters)
}

/// Every finding in a text, in the reference's order.
fn scan(text: &Text) -> Vec<Value> {
    let mut line_starts: Vec<usize> = Vec::new();
    let mut findings = Vec::new();
    let mut seen: HashSet<(usize, usize)> = HashSet::new();
    for (index, kind) in ORDER.into_iter().enumerate() {
        for found in find(kind, text) {
            // One key of one kind is listed once.
            let place = found.secret.map_or(found.start, |s| s.0);
            if !seen.insert((index, place)) {
                continue;
            }
            if line_starts.is_empty() {
                line_starts.push(0);
                line_starts.extend(
                    text.iter()
                        .enumerate()
                        .filter(|(_, &c)| c == '\n')
                        .map(|(i, _)| i + 1),
                );
            }
            let line = line_starts.partition_point(|&s| s <= found.start);
            let column = found.start - line_starts[line - 1] + 1;
            let matched_hash = if found.hash_ok {
                let part = key_letters(text, &found);
                let digest = Sha256::digest(part.as_bytes());
                let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
                format!("sha256:{hex}")
            } else {
                String::new()
            };
            findings.push(json!({
                "kind": kind.name(),
                "severity": kind.severity(),
                "line": line,
                "column": column,
                "snippet": found.label,
                "matchedHash": matched_hash,
                "description": kind.description(),
                "remediation": kind.remediation(),
            }));
        }
    }
    findings
}

/// What was found, and where.
pub(crate) fn scan_text_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "text"])?;
    let text = members
        .get("text")
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::Json("\"text\" must be a string".into()))?;
    if text.len() > MAX_TEXT_BYTES {
        return Err(CoreError::Json(format!(
            "\"text\" is longer than {MAX_TEXT_BYTES} bytes: scan it in parts"
        )));
    }
    let letters = Zeroizing::new(chars_of(text));
    Ok(json!({ "findings": scan(&letters) }))
}

// --------------------------------------------------------------------------
// A small regular-expression engine with the rules of Python's `re`
// --------------------------------------------------------------------------

mod pyre {
    //! Runs the reference's patterns with the rules of Python's `re`: the
    //! leftmost match, alternatives tried in order, greedy and lazy counts
    //! that give back one step at a time, lookaround of fixed width,
    //! Unicode `\w`, `\s` and `\b` as Python 3.13 has them, and the flags
    //! IGNORECASE (`i`), MULTILINE (`m`) and DOTALL (`s`). Only the syntax
    //! the scan's patterns use is read. Anything else stops at the first
    //! use, which the tests reach.

    /// One test on a character.
    #[derive(Clone, Debug)]
    enum Item {
        Range(char, char),
        Word,
        NotWord,
        Space,
        NotSpace,
        Any,
    }

    #[derive(Clone, Debug)]
    struct Class {
        items: Vec<Item>,
        negate: bool,
    }

    impl Class {
        fn one(c: char) -> Class {
            Class {
                items: vec![Item::Range(c, c)],
                negate: false,
            }
        }

        fn matches(&self, c: char) -> bool {
            let hit = self.items.iter().any(|item| match *item {
                Item::Range(lo, hi) => lo <= c && c <= hi,
                Item::Word => is_word(c),
                Item::NotWord => !is_word(c),
                Item::Space => is_space(c),
                Item::NotSpace => !is_space(c),
                Item::Any => true,
            });
            hit != self.negate
        }
    }

    #[derive(Debug)]
    enum Node {
        Char(Class),
        Seq(Vec<Node>),
        Alt(Vec<Node>),
        Repeat {
            node: Box<Node>,
            min: usize,
            max: usize,
            greedy: bool,
            /// No group inside, so its ends can be worked out ahead.
            plain: bool,
        },
        Group {
            index: usize,
            node: Box<Node>,
        },
        Look {
            behind: bool,
            negate: bool,
            width: usize,
            node: Box<Node>,
        },
        Start,
        End,
        WordEdge,
    }

    fn has_group(node: &Node) -> bool {
        match node {
            Node::Group { .. } => true,
            Node::Seq(items) | Node::Alt(items) => items.iter().any(has_group),
            Node::Repeat { node, .. } | Node::Look { node, .. } => has_group(node),
            _ => false,
        }
    }

    fn width(node: &Node) -> usize {
        match node {
            Node::Char(_) => 1,
            Node::Seq(items) => items.iter().map(width).sum(),
            Node::Alt(items) => {
                let first = width(&items[0]);
                assert!(items.iter().all(|i| width(i) == first), "lookbehind width");
                first
            }
            Node::Repeat { node, min, max, .. } => {
                assert_eq!(min, max, "lookbehind width");
                width(node) * min
            }
            Node::Group { node, .. } => width(node),
            _ => 0,
        }
    }

    /// The characters a letter matches under IGNORECASE, as Python's
    /// simple case mapping and its few extra pairs give them.
    fn case_variants(c: char) -> Vec<char> {
        if !c.is_ascii_alphabetic() {
            return vec![c];
        }
        let lower = c.to_ascii_lowercase();
        let mut out = vec![lower, lower.to_ascii_uppercase()];
        match lower {
            'k' => out.push('\u{212a}'),
            's' => out.push('\u{17f}'),
            'i' => out.extend(['\u{130}', '\u{131}']),
            _ => {}
        }
        out
    }

    struct Parser {
        chars: Vec<char>,
        at: usize,
        icase: bool,
        dotall: bool,
        groups: usize,
        names: Vec<(String, usize)>,
    }

    impl Parser {
        fn peek(&self) -> Option<char> {
            self.chars.get(self.at).copied()
        }

        fn next(&mut self) -> char {
            let c = self.chars[self.at];
            self.at += 1;
            c
        }

        fn eat(&mut self, s: &str) -> bool {
            let want: Vec<char> = s.chars().collect();
            if self.chars[self.at..].starts_with(&want) {
                self.at += want.len();
                true
            } else {
                false
            }
        }

        fn literal(&self, c: char) -> Node {
            if self.icase {
                Node::Char(Class {
                    items: case_variants(c)
                        .into_iter()
                        .map(|v| Item::Range(v, v))
                        .collect(),
                    negate: false,
                })
            } else {
                Node::Char(Class::one(c))
            }
        }

        fn alt(&mut self) -> Node {
            let mut alts = vec![self.seq()];
            while self.peek() == Some('|') {
                self.at += 1;
                alts.push(self.seq());
            }
            if alts.len() == 1 {
                alts.remove(0)
            } else {
                Node::Alt(alts)
            }
        }

        fn seq(&mut self) -> Node {
            let mut items = Vec::new();
            while let Some(c) = self.peek() {
                if c == '|' || c == ')' {
                    break;
                }
                let atom = self.atom();
                items.push(self.quantified(atom));
            }
            Node::Seq(items)
        }

        fn number(&mut self) -> Option<usize> {
            let start = self.at;
            while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                self.at += 1;
            }
            let digits: String = self.chars[start..self.at].iter().collect();
            digits.parse().ok()
        }

        /// `{m}`, `{m,n}`, `{m,}` or `{,n}`, or `None` (and nothing read)
        /// when the brace is a plain letter.
        fn counts(&mut self) -> Option<(usize, usize)> {
            let start = self.at;
            self.at += 1;
            let min = self.number();
            let out = if self.peek() == Some(',') {
                self.at += 1;
                let max = self.number();
                (self.peek() == Some('}')).then(|| (min.unwrap_or(0), max.unwrap_or(usize::MAX)))
            } else {
                (self.peek() == Some('}'))
                    .then_some(())
                    .and(min.map(|m| (m, m)))
            };
            match out {
                Some(counts) => {
                    self.at += 1;
                    Some(counts)
                }
                None => {
                    self.at = start;
                    None
                }
            }
        }

        fn quantified(&mut self, atom: Node) -> Node {
            let (min, max) = match self.peek() {
                Some('?') => {
                    self.at += 1;
                    (0, 1)
                }
                Some('*') => {
                    self.at += 1;
                    (0, usize::MAX)
                }
                Some('+') => {
                    self.at += 1;
                    (1, usize::MAX)
                }
                Some('{') => match self.counts() {
                    Some(counts) => counts,
                    None => return atom,
                },
                _ => return atom,
            };
            let greedy = !self.eat("?");
            let plain = !has_group(&atom);
            Node::Repeat {
                node: Box::new(atom),
                min,
                max,
                greedy,
                plain,
            }
        }

        fn escaped(&mut self) -> Result<char, Item> {
            match self.next() {
                's' => Err(Item::Space),
                'S' => Err(Item::NotSpace),
                'w' => Err(Item::Word),
                'W' => Err(Item::NotWord),
                'n' => Ok('\n'),
                't' => Ok('\t'),
                'r' => Ok('\r'),
                c if c.is_ascii_alphanumeric() => panic!("escape \\{c} is not read here"),
                c => Ok(c),
            }
        }

        fn class(&mut self) -> Node {
            let negate = self.eat("^");
            let mut items = Vec::new();
            let mut first = true;
            loop {
                let c = self.next();
                if c == ']' && !first {
                    break;
                }
                first = false;
                let lo = if c == '\\' {
                    match self.escaped() {
                        Ok(c) => c,
                        Err(item) => {
                            items.push(item);
                            continue;
                        }
                    }
                } else {
                    c
                };
                if self.peek() == Some('-')
                    && self.chars.get(self.at + 1).is_some_and(|&n| n != ']')
                {
                    self.at += 1;
                    let mut hi = self.next();
                    if hi == '\\' {
                        hi = self.escaped().expect("a range ends in a letter");
                    }
                    items.push(Item::Range(lo, hi));
                } else {
                    items.push(Item::Range(lo, lo));
                }
            }
            if self.icase {
                let mut more = Vec::new();
                for item in &items {
                    if let Item::Range(lo, hi) = *item {
                        for c in (lo as u32..=hi as u32).filter_map(char::from_u32) {
                            if c.is_ascii_alphabetic() {
                                more.extend(
                                    case_variants(c).into_iter().map(|v| Item::Range(v, v)),
                                );
                            }
                        }
                    }
                }
                items.extend(more);
            }
            Node::Char(Class { items, negate })
        }

        fn atom(&mut self) -> Node {
            match self.next() {
                '(' => {
                    let node = if self.eat("?:") {
                        self.alt()
                    } else if self.eat("?P<") {
                        let mut name = String::new();
                        while self.peek() != Some('>') {
                            name.push(self.next());
                        }
                        self.at += 1;
                        self.groups += 1;
                        let index = self.groups;
                        self.names.push((name, index));
                        Node::Group {
                            index,
                            node: Box::new(self.alt()),
                        }
                    } else if let Some((behind, negate)) = [
                        ("?<=", true, false),
                        ("?<!", true, true),
                        ("?=", false, false),
                        ("?!", false, true),
                    ]
                    .into_iter()
                    .find(|(s, _, _)| self.eat(s))
                    .map(|(_, b, n)| (b, n))
                    {
                        let node = self.alt();
                        let width = if behind { width(&node) } else { 0 };
                        Node::Look {
                            behind,
                            negate,
                            width,
                            node: Box::new(node),
                        }
                    } else {
                        self.groups += 1;
                        Node::Group {
                            index: self.groups,
                            node: Box::new(self.alt()),
                        }
                    };
                    assert_eq!(self.next(), ')', "a group ends in )");
                    node
                }
                '[' => self.class(),
                '.' => Node::Char(if self.dotall {
                    Class {
                        items: vec![Item::Any],
                        negate: false,
                    }
                } else {
                    Class {
                        items: vec![Item::Range('\n', '\n')],
                        negate: true,
                    }
                }),
                '^' => Node::Start,
                '$' => Node::End,
                '\\' => {
                    if self.peek() == Some('b') {
                        self.at += 1;
                        return Node::WordEdge;
                    }
                    match self.escaped() {
                        Ok(c) => self.literal(c),
                        Err(item) => Node::Char(Class {
                            items: vec![item],
                            negate: false,
                        }),
                    }
                }
                c => self.literal(c),
            }
        }
    }

    /// One match: where it starts and ends, and where each group matched.
    pub(super) struct Match {
        pub start: usize,
        pub end: usize,
        caps: Vec<Option<(usize, usize)>>,
    }

    impl Match {
        /// Where group `index` (from [`Regex::group`]) matched, if it did.
        pub fn span(&self, index: usize) -> Option<(usize, usize)> {
            self.caps.get(index).copied().flatten()
        }
    }

    /// The matches of [`Regex::find_iter`].
    pub(super) struct Matches<'r, 't> {
        regex: &'r Regex,
        text: &'t [char],
        pos: usize,
    }

    impl Iterator for Matches<'_, '_> {
        type Item = Match;

        fn next(&mut self) -> Option<Match> {
            let mut caps = Vec::new();
            while self.pos <= self.text.len() {
                let start = self.pos;
                match self.regex.match_at(self.text, start, &mut caps) {
                    Some(end) => {
                        self.pos = if end > start { end } else { start + 1 };
                        return Some(Match { start, end, caps });
                    }
                    None => self.pos += 1,
                }
            }
            None
        }
    }

    pub(super) struct Regex {
        root: Node,
        groups: usize,
        names: Vec<(String, usize)>,
        multiline: bool,
    }

    type Cont<'k> = dyn FnMut(&mut Vec<Option<(usize, usize)>>, usize) -> bool + 'k;

    impl Regex {
        /// A pattern in Python's syntax, with flags among `i`, `m` and `s`.
        pub fn new(pattern: &str, flags: &str) -> Regex {
            let mut parser = Parser {
                chars: pattern.chars().collect(),
                at: 0,
                icase: flags.contains('i'),
                dotall: flags.contains('s'),
                groups: 0,
                names: Vec::new(),
            };
            let root = parser.alt();
            assert_eq!(parser.at, parser.chars.len(), "the whole pattern is read");
            Regex {
                root,
                groups: parser.groups,
                names: parser.names,
                multiline: flags.contains('m'),
            }
        }

        /// The index of a named group.
        pub fn group(&self, name: &str) -> usize {
            self.names
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, i)| *i)
                .unwrap_or_else(|| panic!("no group {name}"))
        }

        /// The match that starts exactly at `pos`, if there is one.
        fn match_at(
            &self,
            text: &[char],
            pos: usize,
            caps: &mut Vec<Option<(usize, usize)>>,
        ) -> Option<usize> {
            caps.clear();
            caps.resize(self.groups + 1, None);
            let mut end = None;
            self.walk(text, &self.root, pos, caps, &mut |_, e| {
                end = Some(e);
                true
            });
            end
        }

        /// The first match at or after `from`.
        pub fn search(&self, text: &[char], from: usize) -> Option<Match> {
            let mut caps = Vec::new();
            for pos in from..=text.len() {
                if let Some(end) = self.match_at(text, pos, &mut caps) {
                    return Some(Match {
                        start: pos,
                        end,
                        caps,
                    });
                }
            }
            None
        }

        /// Every match that does not overlap the one before, left to right.
        /// Matches are found one at a time, as they are asked for.
        pub fn find_iter<'r, 't>(&'r self, text: &'t [char]) -> Matches<'r, 't> {
            Matches {
                regex: self,
                text,
                pos: 0,
            }
        }

        fn walk(
            &self,
            text: &[char],
            node: &Node,
            pos: usize,
            caps: &mut Vec<Option<(usize, usize)>>,
            k: &mut Cont,
        ) -> bool {
            match node {
                Node::Char(class) => {
                    pos < text.len() && class.matches(text[pos]) && k(caps, pos + 1)
                }
                Node::Seq(items) => self.seq(text, items, pos, caps, k),
                Node::Alt(alts) => {
                    for alt in alts {
                        if self.walk(text, alt, pos, caps, k) {
                            return true;
                        }
                    }
                    false
                }
                Node::Group { index, node } => {
                    let index = *index;
                    self.walk(text, node, pos, caps, &mut |caps, end| {
                        let old = caps[index];
                        caps[index] = Some((pos, end));
                        if k(caps, end) {
                            return true;
                        }
                        caps[index] = old;
                        false
                    })
                }
                Node::Repeat {
                    node,
                    min,
                    max,
                    greedy,
                    plain,
                } => self.repeat(text, node, (*min, *max, *greedy, *plain), pos, caps, k),
                Node::Look {
                    behind,
                    negate,
                    width,
                    node,
                } => {
                    let hit = if *behind {
                        pos >= *width
                            && self.walk(text, node, pos - width, caps, &mut |_, end| end == pos)
                    } else {
                        self.walk(text, node, pos, caps, &mut |_, _| true)
                    };
                    hit != *negate && k(caps, pos)
                }
                Node::Start => {
                    let ok = pos == 0 || (self.multiline && text[pos - 1] == '\n');
                    ok && k(caps, pos)
                }
                Node::End => {
                    // The end, or a line break: any one with "m", else the
                    // last letter only.
                    let ok = pos == text.len()
                        || (text[pos] == '\n' && (self.multiline || pos + 1 == text.len()));
                    ok && k(caps, pos)
                }
                Node::WordEdge => {
                    let before = pos > 0 && is_word(text[pos - 1]);
                    let after = pos < text.len() && is_word(text[pos]);
                    before != after && k(caps, pos)
                }
            }
        }

        fn seq(
            &self,
            text: &[char],
            items: &[Node],
            pos: usize,
            caps: &mut Vec<Option<(usize, usize)>>,
            k: &mut Cont,
        ) -> bool {
            match items.split_first() {
                None => k(caps, pos),
                Some((first, rest)) => self.walk(text, first, pos, caps, &mut |caps, p| {
                    self.seq(text, rest, p, caps, k)
                }),
            }
        }

        fn repeat(
            &self,
            text: &[char],
            node: &Node,
            (min, max, greedy, plain): (usize, usize, bool, bool),
            pos: usize,
            caps: &mut Vec<Option<(usize, usize)>>,
            k: &mut Cont,
        ) -> bool {
            if let Node::Char(class) = node {
                let mut n = 0;
                while n < max && pos + n < text.len() && class.matches(text[pos + n]) {
                    n += 1;
                }
                if n < min {
                    return false;
                }
                if greedy {
                    (min..=n).rev().any(|c| k(caps, pos + c))
                } else {
                    (min..=n).any(|c| k(caps, pos + c))
                }
            } else if greedy && plain {
                self.chain(text, node, min, max, pos, caps, k)
            } else {
                self.again(text, node, (min, max, greedy), 0, pos, caps, k)
            }
        }

        /// A count of a group, one step at a time.
        #[allow(clippy::too_many_arguments)]
        fn again(
            &self,
            text: &[char],
            node: &Node,
            (min, max, greedy): (usize, usize, bool),
            count: usize,
            pos: usize,
            caps: &mut Vec<Option<(usize, usize)>>,
            k: &mut Cont,
        ) -> bool {
            let counts = (min, max, greedy);
            if greedy {
                if count < max
                    && self.walk(text, node, pos, caps, &mut |caps, end| {
                        end != pos && self.again(text, node, counts, count + 1, end, caps, k)
                    })
                {
                    return true;
                }
                count >= min && k(caps, pos)
            } else {
                if count >= min && k(caps, pos) {
                    return true;
                }
                count < max
                    && self.walk(text, node, pos, caps, &mut |caps, end| {
                        end != pos && self.again(text, node, counts, count + 1, end, caps, k)
                    })
            }
        }

        /// A greedy count of a group with no group inside, where each step
        /// can end in one place only (such as `(?:\s|\\{1,15}[nrt]){0,200}`).
        /// Its ends are worked out ahead and tried from the last, which is
        /// the order Python tries them in, with a call stack that does not
        /// grow with the count. Where a step could end in two places the
        /// step-at-a-time search takes over.
        #[allow(clippy::too_many_arguments)]
        fn chain(
            &self,
            text: &[char],
            node: &Node,
            min: usize,
            max: usize,
            pos: usize,
            caps: &mut Vec<Option<(usize, usize)>>,
            k: &mut Cont,
        ) -> bool {
            let mut ends = vec![pos];
            while ends.len() - 1 < max {
                let here = ends[ends.len() - 1];
                let mut found = [0usize; 2];
                let mut n = 0;
                self.walk(text, node, here, caps, &mut |_, end| {
                    found[n] = end;
                    n += 1;
                    n == 2
                });
                if n == 0 || found[0] == here {
                    break;
                }
                if n == 2 {
                    let count = ends.len() - 1;
                    if self.again(text, node, (min, max, true), count, here, caps, k) {
                        return true;
                    }
                    ends.pop();
                    break;
                }
                ends.push(found[0]);
            }
            (min..ends.len()).rev().any(|count| k(caps, ends[count]))
        }
    }

    /// Python's `\s`: `str.isspace()`.
    pub(super) fn is_space(c: char) -> bool {
        matches!(
            c,
            '\t'..='\r'
                | '\x1c'..='\x1f'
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

    /// Python's `\w`: a letter, a digit or a number of any script, or `_`
    /// (`str.isalnum()`).
    pub(super) fn is_word(c: char) -> bool {
        if c.is_ascii() {
            return c.is_ascii_alphanumeric() || c == '_';
        }
        let c = c as u32;
        // The first range whose last code point is at or above `c`.
        let (mut low, mut high) = (0, WORD.len() / 2);
        while low < high {
            let mid = (low + high) / 2;
            if WORD[2 * mid + 1] < c {
                low = mid + 1;
            } else {
                high = mid;
            }
        }
        low < WORD.len() / 2 && WORD[2 * low] <= c
    }

    /// Inclusive `(first, last)` ranges of the code points at or above 0x80
    /// that Python's `\w` matches, as flat pairs (745 ranges, Python 3.13,
    /// Unicode 15.1), from:
    ///
    /// ```text
    /// [c for c in range(0x80, 0x110000) if re.fullmatch(r"\w", chr(c))]
    /// ```
    #[rustfmt::skip]
    const WORD: &[u32] = &[
        0x000AA, 0x000AA, 0x000B2, 0x000B3, 0x000B5, 0x000B5, 0x000B9, 0x000BA, 0x000BC, 0x000BE, 0x000C0, 0x000D6,
        0x000D8, 0x000F6, 0x000F8, 0x002C1, 0x002C6, 0x002D1, 0x002E0, 0x002E4, 0x002EC, 0x002EC, 0x002EE, 0x002EE,
        0x00370, 0x00374, 0x00376, 0x00377, 0x0037A, 0x0037D, 0x0037F, 0x0037F, 0x00386, 0x00386, 0x00388, 0x0038A,
        0x0038C, 0x0038C, 0x0038E, 0x003A1, 0x003A3, 0x003F5, 0x003F7, 0x00481, 0x0048A, 0x0052F, 0x00531, 0x00556,
        0x00559, 0x00559, 0x00560, 0x00588, 0x005D0, 0x005EA, 0x005EF, 0x005F2, 0x00620, 0x0064A, 0x00660, 0x00669,
        0x0066E, 0x0066F, 0x00671, 0x006D3, 0x006D5, 0x006D5, 0x006E5, 0x006E6, 0x006EE, 0x006FC, 0x006FF, 0x006FF,
        0x00710, 0x00710, 0x00712, 0x0072F, 0x0074D, 0x007A5, 0x007B1, 0x007B1, 0x007C0, 0x007EA, 0x007F4, 0x007F5,
        0x007FA, 0x007FA, 0x00800, 0x00815, 0x0081A, 0x0081A, 0x00824, 0x00824, 0x00828, 0x00828, 0x00840, 0x00858,
        0x00860, 0x0086A, 0x00870, 0x00887, 0x00889, 0x0088E, 0x008A0, 0x008C9, 0x00904, 0x00939, 0x0093D, 0x0093D,
        0x00950, 0x00950, 0x00958, 0x00961, 0x00966, 0x0096F, 0x00971, 0x00980, 0x00985, 0x0098C, 0x0098F, 0x00990,
        0x00993, 0x009A8, 0x009AA, 0x009B0, 0x009B2, 0x009B2, 0x009B6, 0x009B9, 0x009BD, 0x009BD, 0x009CE, 0x009CE,
        0x009DC, 0x009DD, 0x009DF, 0x009E1, 0x009E6, 0x009F1, 0x009F4, 0x009F9, 0x009FC, 0x009FC, 0x00A05, 0x00A0A,
        0x00A0F, 0x00A10, 0x00A13, 0x00A28, 0x00A2A, 0x00A30, 0x00A32, 0x00A33, 0x00A35, 0x00A36, 0x00A38, 0x00A39,
        0x00A59, 0x00A5C, 0x00A5E, 0x00A5E, 0x00A66, 0x00A6F, 0x00A72, 0x00A74, 0x00A85, 0x00A8D, 0x00A8F, 0x00A91,
        0x00A93, 0x00AA8, 0x00AAA, 0x00AB0, 0x00AB2, 0x00AB3, 0x00AB5, 0x00AB9, 0x00ABD, 0x00ABD, 0x00AD0, 0x00AD0,
        0x00AE0, 0x00AE1, 0x00AE6, 0x00AEF, 0x00AF9, 0x00AF9, 0x00B05, 0x00B0C, 0x00B0F, 0x00B10, 0x00B13, 0x00B28,
        0x00B2A, 0x00B30, 0x00B32, 0x00B33, 0x00B35, 0x00B39, 0x00B3D, 0x00B3D, 0x00B5C, 0x00B5D, 0x00B5F, 0x00B61,
        0x00B66, 0x00B6F, 0x00B71, 0x00B77, 0x00B83, 0x00B83, 0x00B85, 0x00B8A, 0x00B8E, 0x00B90, 0x00B92, 0x00B95,
        0x00B99, 0x00B9A, 0x00B9C, 0x00B9C, 0x00B9E, 0x00B9F, 0x00BA3, 0x00BA4, 0x00BA8, 0x00BAA, 0x00BAE, 0x00BB9,
        0x00BD0, 0x00BD0, 0x00BE6, 0x00BF2, 0x00C05, 0x00C0C, 0x00C0E, 0x00C10, 0x00C12, 0x00C28, 0x00C2A, 0x00C39,
        0x00C3D, 0x00C3D, 0x00C58, 0x00C5A, 0x00C5D, 0x00C5D, 0x00C60, 0x00C61, 0x00C66, 0x00C6F, 0x00C78, 0x00C7E,
        0x00C80, 0x00C80, 0x00C85, 0x00C8C, 0x00C8E, 0x00C90, 0x00C92, 0x00CA8, 0x00CAA, 0x00CB3, 0x00CB5, 0x00CB9,
        0x00CBD, 0x00CBD, 0x00CDD, 0x00CDE, 0x00CE0, 0x00CE1, 0x00CE6, 0x00CEF, 0x00CF1, 0x00CF2, 0x00D04, 0x00D0C,
        0x00D0E, 0x00D10, 0x00D12, 0x00D3A, 0x00D3D, 0x00D3D, 0x00D4E, 0x00D4E, 0x00D54, 0x00D56, 0x00D58, 0x00D61,
        0x00D66, 0x00D78, 0x00D7A, 0x00D7F, 0x00D85, 0x00D96, 0x00D9A, 0x00DB1, 0x00DB3, 0x00DBB, 0x00DBD, 0x00DBD,
        0x00DC0, 0x00DC6, 0x00DE6, 0x00DEF, 0x00E01, 0x00E30, 0x00E32, 0x00E33, 0x00E40, 0x00E46, 0x00E50, 0x00E59,
        0x00E81, 0x00E82, 0x00E84, 0x00E84, 0x00E86, 0x00E8A, 0x00E8C, 0x00EA3, 0x00EA5, 0x00EA5, 0x00EA7, 0x00EB0,
        0x00EB2, 0x00EB3, 0x00EBD, 0x00EBD, 0x00EC0, 0x00EC4, 0x00EC6, 0x00EC6, 0x00ED0, 0x00ED9, 0x00EDC, 0x00EDF,
        0x00F00, 0x00F00, 0x00F20, 0x00F33, 0x00F40, 0x00F47, 0x00F49, 0x00F6C, 0x00F88, 0x00F8C, 0x01000, 0x0102A,
        0x0103F, 0x01049, 0x01050, 0x01055, 0x0105A, 0x0105D, 0x01061, 0x01061, 0x01065, 0x01066, 0x0106E, 0x01070,
        0x01075, 0x01081, 0x0108E, 0x0108E, 0x01090, 0x01099, 0x010A0, 0x010C5, 0x010C7, 0x010C7, 0x010CD, 0x010CD,
        0x010D0, 0x010FA, 0x010FC, 0x01248, 0x0124A, 0x0124D, 0x01250, 0x01256, 0x01258, 0x01258, 0x0125A, 0x0125D,
        0x01260, 0x01288, 0x0128A, 0x0128D, 0x01290, 0x012B0, 0x012B2, 0x012B5, 0x012B8, 0x012BE, 0x012C0, 0x012C0,
        0x012C2, 0x012C5, 0x012C8, 0x012D6, 0x012D8, 0x01310, 0x01312, 0x01315, 0x01318, 0x0135A, 0x01369, 0x0137C,
        0x01380, 0x0138F, 0x013A0, 0x013F5, 0x013F8, 0x013FD, 0x01401, 0x0166C, 0x0166F, 0x0167F, 0x01681, 0x0169A,
        0x016A0, 0x016EA, 0x016EE, 0x016F8, 0x01700, 0x01711, 0x0171F, 0x01731, 0x01740, 0x01751, 0x01760, 0x0176C,
        0x0176E, 0x01770, 0x01780, 0x017B3, 0x017D7, 0x017D7, 0x017DC, 0x017DC, 0x017E0, 0x017E9, 0x017F0, 0x017F9,
        0x01810, 0x01819, 0x01820, 0x01878, 0x01880, 0x01884, 0x01887, 0x018A8, 0x018AA, 0x018AA, 0x018B0, 0x018F5,
        0x01900, 0x0191E, 0x01946, 0x0196D, 0x01970, 0x01974, 0x01980, 0x019AB, 0x019B0, 0x019C9, 0x019D0, 0x019DA,
        0x01A00, 0x01A16, 0x01A20, 0x01A54, 0x01A80, 0x01A89, 0x01A90, 0x01A99, 0x01AA7, 0x01AA7, 0x01B05, 0x01B33,
        0x01B45, 0x01B4C, 0x01B50, 0x01B59, 0x01B83, 0x01BA0, 0x01BAE, 0x01BE5, 0x01C00, 0x01C23, 0x01C40, 0x01C49,
        0x01C4D, 0x01C7D, 0x01C80, 0x01C88, 0x01C90, 0x01CBA, 0x01CBD, 0x01CBF, 0x01CE9, 0x01CEC, 0x01CEE, 0x01CF3,
        0x01CF5, 0x01CF6, 0x01CFA, 0x01CFA, 0x01D00, 0x01DBF, 0x01E00, 0x01F15, 0x01F18, 0x01F1D, 0x01F20, 0x01F45,
        0x01F48, 0x01F4D, 0x01F50, 0x01F57, 0x01F59, 0x01F59, 0x01F5B, 0x01F5B, 0x01F5D, 0x01F5D, 0x01F5F, 0x01F7D,
        0x01F80, 0x01FB4, 0x01FB6, 0x01FBC, 0x01FBE, 0x01FBE, 0x01FC2, 0x01FC4, 0x01FC6, 0x01FCC, 0x01FD0, 0x01FD3,
        0x01FD6, 0x01FDB, 0x01FE0, 0x01FEC, 0x01FF2, 0x01FF4, 0x01FF6, 0x01FFC, 0x02070, 0x02071, 0x02074, 0x02079,
        0x0207F, 0x02089, 0x02090, 0x0209C, 0x02102, 0x02102, 0x02107, 0x02107, 0x0210A, 0x02113, 0x02115, 0x02115,
        0x02119, 0x0211D, 0x02124, 0x02124, 0x02126, 0x02126, 0x02128, 0x02128, 0x0212A, 0x0212D, 0x0212F, 0x02139,
        0x0213C, 0x0213F, 0x02145, 0x02149, 0x0214E, 0x0214E, 0x02150, 0x02189, 0x02460, 0x0249B, 0x024EA, 0x024FF,
        0x02776, 0x02793, 0x02C00, 0x02CE4, 0x02CEB, 0x02CEE, 0x02CF2, 0x02CF3, 0x02CFD, 0x02CFD, 0x02D00, 0x02D25,
        0x02D27, 0x02D27, 0x02D2D, 0x02D2D, 0x02D30, 0x02D67, 0x02D6F, 0x02D6F, 0x02D80, 0x02D96, 0x02DA0, 0x02DA6,
        0x02DA8, 0x02DAE, 0x02DB0, 0x02DB6, 0x02DB8, 0x02DBE, 0x02DC0, 0x02DC6, 0x02DC8, 0x02DCE, 0x02DD0, 0x02DD6,
        0x02DD8, 0x02DDE, 0x02E2F, 0x02E2F, 0x03005, 0x03007, 0x03021, 0x03029, 0x03031, 0x03035, 0x03038, 0x0303C,
        0x03041, 0x03096, 0x0309D, 0x0309F, 0x030A1, 0x030FA, 0x030FC, 0x030FF, 0x03105, 0x0312F, 0x03131, 0x0318E,
        0x03192, 0x03195, 0x031A0, 0x031BF, 0x031F0, 0x031FF, 0x03220, 0x03229, 0x03248, 0x0324F, 0x03251, 0x0325F,
        0x03280, 0x03289, 0x032B1, 0x032BF, 0x03400, 0x04DBF, 0x04E00, 0x0A48C, 0x0A4D0, 0x0A4FD, 0x0A500, 0x0A60C,
        0x0A610, 0x0A62B, 0x0A640, 0x0A66E, 0x0A67F, 0x0A69D, 0x0A6A0, 0x0A6EF, 0x0A717, 0x0A71F, 0x0A722, 0x0A788,
        0x0A78B, 0x0A7CA, 0x0A7D0, 0x0A7D1, 0x0A7D3, 0x0A7D3, 0x0A7D5, 0x0A7D9, 0x0A7F2, 0x0A801, 0x0A803, 0x0A805,
        0x0A807, 0x0A80A, 0x0A80C, 0x0A822, 0x0A830, 0x0A835, 0x0A840, 0x0A873, 0x0A882, 0x0A8B3, 0x0A8D0, 0x0A8D9,
        0x0A8F2, 0x0A8F7, 0x0A8FB, 0x0A8FB, 0x0A8FD, 0x0A8FE, 0x0A900, 0x0A925, 0x0A930, 0x0A946, 0x0A960, 0x0A97C,
        0x0A984, 0x0A9B2, 0x0A9CF, 0x0A9D9, 0x0A9E0, 0x0A9E4, 0x0A9E6, 0x0A9FE, 0x0AA00, 0x0AA28, 0x0AA40, 0x0AA42,
        0x0AA44, 0x0AA4B, 0x0AA50, 0x0AA59, 0x0AA60, 0x0AA76, 0x0AA7A, 0x0AA7A, 0x0AA7E, 0x0AAAF, 0x0AAB1, 0x0AAB1,
        0x0AAB5, 0x0AAB6, 0x0AAB9, 0x0AABD, 0x0AAC0, 0x0AAC0, 0x0AAC2, 0x0AAC2, 0x0AADB, 0x0AADD, 0x0AAE0, 0x0AAEA,
        0x0AAF2, 0x0AAF4, 0x0AB01, 0x0AB06, 0x0AB09, 0x0AB0E, 0x0AB11, 0x0AB16, 0x0AB20, 0x0AB26, 0x0AB28, 0x0AB2E,
        0x0AB30, 0x0AB5A, 0x0AB5C, 0x0AB69, 0x0AB70, 0x0ABE2, 0x0ABF0, 0x0ABF9, 0x0AC00, 0x0D7A3, 0x0D7B0, 0x0D7C6,
        0x0D7CB, 0x0D7FB, 0x0F900, 0x0FA6D, 0x0FA70, 0x0FAD9, 0x0FB00, 0x0FB06, 0x0FB13, 0x0FB17, 0x0FB1D, 0x0FB1D,
        0x0FB1F, 0x0FB28, 0x0FB2A, 0x0FB36, 0x0FB38, 0x0FB3C, 0x0FB3E, 0x0FB3E, 0x0FB40, 0x0FB41, 0x0FB43, 0x0FB44,
        0x0FB46, 0x0FBB1, 0x0FBD3, 0x0FD3D, 0x0FD50, 0x0FD8F, 0x0FD92, 0x0FDC7, 0x0FDF0, 0x0FDFB, 0x0FE70, 0x0FE74,
        0x0FE76, 0x0FEFC, 0x0FF10, 0x0FF19, 0x0FF21, 0x0FF3A, 0x0FF41, 0x0FF5A, 0x0FF66, 0x0FFBE, 0x0FFC2, 0x0FFC7,
        0x0FFCA, 0x0FFCF, 0x0FFD2, 0x0FFD7, 0x0FFDA, 0x0FFDC, 0x10000, 0x1000B, 0x1000D, 0x10026, 0x10028, 0x1003A,
        0x1003C, 0x1003D, 0x1003F, 0x1004D, 0x10050, 0x1005D, 0x10080, 0x100FA, 0x10107, 0x10133, 0x10140, 0x10178,
        0x1018A, 0x1018B, 0x10280, 0x1029C, 0x102A0, 0x102D0, 0x102E1, 0x102FB, 0x10300, 0x10323, 0x1032D, 0x1034A,
        0x10350, 0x10375, 0x10380, 0x1039D, 0x103A0, 0x103C3, 0x103C8, 0x103CF, 0x103D1, 0x103D5, 0x10400, 0x1049D,
        0x104A0, 0x104A9, 0x104B0, 0x104D3, 0x104D8, 0x104FB, 0x10500, 0x10527, 0x10530, 0x10563, 0x10570, 0x1057A,
        0x1057C, 0x1058A, 0x1058C, 0x10592, 0x10594, 0x10595, 0x10597, 0x105A1, 0x105A3, 0x105B1, 0x105B3, 0x105B9,
        0x105BB, 0x105BC, 0x10600, 0x10736, 0x10740, 0x10755, 0x10760, 0x10767, 0x10780, 0x10785, 0x10787, 0x107B0,
        0x107B2, 0x107BA, 0x10800, 0x10805, 0x10808, 0x10808, 0x1080A, 0x10835, 0x10837, 0x10838, 0x1083C, 0x1083C,
        0x1083F, 0x10855, 0x10858, 0x10876, 0x10879, 0x1089E, 0x108A7, 0x108AF, 0x108E0, 0x108F2, 0x108F4, 0x108F5,
        0x108FB, 0x1091B, 0x10920, 0x10939, 0x10980, 0x109B7, 0x109BC, 0x109CF, 0x109D2, 0x10A00, 0x10A10, 0x10A13,
        0x10A15, 0x10A17, 0x10A19, 0x10A35, 0x10A40, 0x10A48, 0x10A60, 0x10A7E, 0x10A80, 0x10A9F, 0x10AC0, 0x10AC7,
        0x10AC9, 0x10AE4, 0x10AEB, 0x10AEF, 0x10B00, 0x10B35, 0x10B40, 0x10B55, 0x10B58, 0x10B72, 0x10B78, 0x10B91,
        0x10BA9, 0x10BAF, 0x10C00, 0x10C48, 0x10C80, 0x10CB2, 0x10CC0, 0x10CF2, 0x10CFA, 0x10D23, 0x10D30, 0x10D39,
        0x10E60, 0x10E7E, 0x10E80, 0x10EA9, 0x10EB0, 0x10EB1, 0x10F00, 0x10F27, 0x10F30, 0x10F45, 0x10F51, 0x10F54,
        0x10F70, 0x10F81, 0x10FB0, 0x10FCB, 0x10FE0, 0x10FF6, 0x11003, 0x11037, 0x11052, 0x1106F, 0x11071, 0x11072,
        0x11075, 0x11075, 0x11083, 0x110AF, 0x110D0, 0x110E8, 0x110F0, 0x110F9, 0x11103, 0x11126, 0x11136, 0x1113F,
        0x11144, 0x11144, 0x11147, 0x11147, 0x11150, 0x11172, 0x11176, 0x11176, 0x11183, 0x111B2, 0x111C1, 0x111C4,
        0x111D0, 0x111DA, 0x111DC, 0x111DC, 0x111E1, 0x111F4, 0x11200, 0x11211, 0x11213, 0x1122B, 0x1123F, 0x11240,
        0x11280, 0x11286, 0x11288, 0x11288, 0x1128A, 0x1128D, 0x1128F, 0x1129D, 0x1129F, 0x112A8, 0x112B0, 0x112DE,
        0x112F0, 0x112F9, 0x11305, 0x1130C, 0x1130F, 0x11310, 0x11313, 0x11328, 0x1132A, 0x11330, 0x11332, 0x11333,
        0x11335, 0x11339, 0x1133D, 0x1133D, 0x11350, 0x11350, 0x1135D, 0x11361, 0x11400, 0x11434, 0x11447, 0x1144A,
        0x11450, 0x11459, 0x1145F, 0x11461, 0x11480, 0x114AF, 0x114C4, 0x114C5, 0x114C7, 0x114C7, 0x114D0, 0x114D9,
        0x11580, 0x115AE, 0x115D8, 0x115DB, 0x11600, 0x1162F, 0x11644, 0x11644, 0x11650, 0x11659, 0x11680, 0x116AA,
        0x116B8, 0x116B8, 0x116C0, 0x116C9, 0x11700, 0x1171A, 0x11730, 0x1173B, 0x11740, 0x11746, 0x11800, 0x1182B,
        0x118A0, 0x118F2, 0x118FF, 0x11906, 0x11909, 0x11909, 0x1190C, 0x11913, 0x11915, 0x11916, 0x11918, 0x1192F,
        0x1193F, 0x1193F, 0x11941, 0x11941, 0x11950, 0x11959, 0x119A0, 0x119A7, 0x119AA, 0x119D0, 0x119E1, 0x119E1,
        0x119E3, 0x119E3, 0x11A00, 0x11A00, 0x11A0B, 0x11A32, 0x11A3A, 0x11A3A, 0x11A50, 0x11A50, 0x11A5C, 0x11A89,
        0x11A9D, 0x11A9D, 0x11AB0, 0x11AF8, 0x11C00, 0x11C08, 0x11C0A, 0x11C2E, 0x11C40, 0x11C40, 0x11C50, 0x11C6C,
        0x11C72, 0x11C8F, 0x11D00, 0x11D06, 0x11D08, 0x11D09, 0x11D0B, 0x11D30, 0x11D46, 0x11D46, 0x11D50, 0x11D59,
        0x11D60, 0x11D65, 0x11D67, 0x11D68, 0x11D6A, 0x11D89, 0x11D98, 0x11D98, 0x11DA0, 0x11DA9, 0x11EE0, 0x11EF2,
        0x11F02, 0x11F02, 0x11F04, 0x11F10, 0x11F12, 0x11F33, 0x11F50, 0x11F59, 0x11FB0, 0x11FB0, 0x11FC0, 0x11FD4,
        0x12000, 0x12399, 0x12400, 0x1246E, 0x12480, 0x12543, 0x12F90, 0x12FF0, 0x13000, 0x1342F, 0x13441, 0x13446,
        0x14400, 0x14646, 0x16800, 0x16A38, 0x16A40, 0x16A5E, 0x16A60, 0x16A69, 0x16A70, 0x16ABE, 0x16AC0, 0x16AC9,
        0x16AD0, 0x16AED, 0x16B00, 0x16B2F, 0x16B40, 0x16B43, 0x16B50, 0x16B59, 0x16B5B, 0x16B61, 0x16B63, 0x16B77,
        0x16B7D, 0x16B8F, 0x16E40, 0x16E96, 0x16F00, 0x16F4A, 0x16F50, 0x16F50, 0x16F93, 0x16F9F, 0x16FE0, 0x16FE1,
        0x16FE3, 0x16FE3, 0x17000, 0x187F7, 0x18800, 0x18CD5, 0x18D00, 0x18D08, 0x1AFF0, 0x1AFF3, 0x1AFF5, 0x1AFFB,
        0x1AFFD, 0x1AFFE, 0x1B000, 0x1B122, 0x1B132, 0x1B132, 0x1B150, 0x1B152, 0x1B155, 0x1B155, 0x1B164, 0x1B167,
        0x1B170, 0x1B2FB, 0x1BC00, 0x1BC6A, 0x1BC70, 0x1BC7C, 0x1BC80, 0x1BC88, 0x1BC90, 0x1BC99, 0x1D2C0, 0x1D2D3,
        0x1D2E0, 0x1D2F3, 0x1D360, 0x1D378, 0x1D400, 0x1D454, 0x1D456, 0x1D49C, 0x1D49E, 0x1D49F, 0x1D4A2, 0x1D4A2,
        0x1D4A5, 0x1D4A6, 0x1D4A9, 0x1D4AC, 0x1D4AE, 0x1D4B9, 0x1D4BB, 0x1D4BB, 0x1D4BD, 0x1D4C3, 0x1D4C5, 0x1D505,
        0x1D507, 0x1D50A, 0x1D50D, 0x1D514, 0x1D516, 0x1D51C, 0x1D51E, 0x1D539, 0x1D53B, 0x1D53E, 0x1D540, 0x1D544,
        0x1D546, 0x1D546, 0x1D54A, 0x1D550, 0x1D552, 0x1D6A5, 0x1D6A8, 0x1D6C0, 0x1D6C2, 0x1D6DA, 0x1D6DC, 0x1D6FA,
        0x1D6FC, 0x1D714, 0x1D716, 0x1D734, 0x1D736, 0x1D74E, 0x1D750, 0x1D76E, 0x1D770, 0x1D788, 0x1D78A, 0x1D7A8,
        0x1D7AA, 0x1D7C2, 0x1D7C4, 0x1D7CB, 0x1D7CE, 0x1D7FF, 0x1DF00, 0x1DF1E, 0x1DF25, 0x1DF2A, 0x1E030, 0x1E06D,
        0x1E100, 0x1E12C, 0x1E137, 0x1E13D, 0x1E140, 0x1E149, 0x1E14E, 0x1E14E, 0x1E290, 0x1E2AD, 0x1E2C0, 0x1E2EB,
        0x1E2F0, 0x1E2F9, 0x1E4D0, 0x1E4EB, 0x1E4F0, 0x1E4F9, 0x1E7E0, 0x1E7E6, 0x1E7E8, 0x1E7EB, 0x1E7ED, 0x1E7EE,
        0x1E7F0, 0x1E7FE, 0x1E800, 0x1E8C4, 0x1E8C7, 0x1E8CF, 0x1E900, 0x1E943, 0x1E94B, 0x1E94B, 0x1E950, 0x1E959,
        0x1EC71, 0x1ECAB, 0x1ECAD, 0x1ECAF, 0x1ECB1, 0x1ECB4, 0x1ED01, 0x1ED2D, 0x1ED2F, 0x1ED3D, 0x1EE00, 0x1EE03,
        0x1EE05, 0x1EE1F, 0x1EE21, 0x1EE22, 0x1EE24, 0x1EE24, 0x1EE27, 0x1EE27, 0x1EE29, 0x1EE32, 0x1EE34, 0x1EE37,
        0x1EE39, 0x1EE39, 0x1EE3B, 0x1EE3B, 0x1EE42, 0x1EE42, 0x1EE47, 0x1EE47, 0x1EE49, 0x1EE49, 0x1EE4B, 0x1EE4B,
        0x1EE4D, 0x1EE4F, 0x1EE51, 0x1EE52, 0x1EE54, 0x1EE54, 0x1EE57, 0x1EE57, 0x1EE59, 0x1EE59, 0x1EE5B, 0x1EE5B,
        0x1EE5D, 0x1EE5D, 0x1EE5F, 0x1EE5F, 0x1EE61, 0x1EE62, 0x1EE64, 0x1EE64, 0x1EE67, 0x1EE6A, 0x1EE6C, 0x1EE72,
        0x1EE74, 0x1EE77, 0x1EE79, 0x1EE7C, 0x1EE7E, 0x1EE7E, 0x1EE80, 0x1EE89, 0x1EE8B, 0x1EE9B, 0x1EEA1, 0x1EEA3,
        0x1EEA5, 0x1EEA9, 0x1EEAB, 0x1EEBB, 0x1F100, 0x1F10C, 0x1FBF0, 0x1FBF9, 0x20000, 0x2A6DF, 0x2A700, 0x2B739,
        0x2B740, 0x2B81D, 0x2B820, 0x2CEA1, 0x2CEB0, 0x2EBE0, 0x2EBF0, 0x2EE5D, 0x2F800, 0x2FA1D, 0x30000, 0x3134A,
        0x31350, 0x323AF,
    ];
}

// --------------------------------------------------------------------------
// JSON read the way Python's `json.loads` reads it
// --------------------------------------------------------------------------

mod pyjson {
    //! Reads JSON with the rules of Python's `json.loads`: `NaN`,
    //! `Infinity` and `-Infinity` are numbers, a name given twice keeps its
    //! first place and its last value, and control characters in a string
    //! are refused. A lone surrogate escape becomes U+FFFD, which matches
    //! nothing the scan looks for, as the surrogate itself would not.
    //! Values are kept in one flat list, so neither reading nor dropping
    //! them needs a call stack as deep as the text nests.

    use std::collections::hash_map::RandomState;
    use std::collections::HashMap;
    use std::hash::BuildHasher;

    use zeroize::Zeroizing;

    use super::{chars_of, Text};

    /// Nesting deeper than Python's own limit (about 10,000) is not read.
    const MAX_DEPTH: usize = 10_000;

    enum Node {
        Str(Zeroizing<String>),
        Obj(Vec<(Zeroizing<String>, usize)>),
        Arr(Vec<usize>),
    }

    /// The place of a number, `true`, `false` or `null`: these hold no key,
    /// so they are not kept. A list leaves them out; an object keeps the
    /// name with this mark.
    const OTHER: usize = usize::MAX;

    fn ws(s: &Text, mut i: usize) -> usize {
        while i < s.len() && matches!(s[i], ' ' | '\t' | '\n' | '\r') {
            i += 1;
        }
        i
    }

    fn hex4(s: &Text, i: usize) -> Option<u32> {
        if i + 4 > s.len() {
            return None;
        }
        let mut v = 0;
        for &c in &s[i..i + 4] {
            v = v * 16 + c.to_digit(16).filter(|_| c.is_ascii_hexdigit())?;
        }
        Some(v)
    }

    /// A string that starts after the quote at `i`: its text and where it
    /// ends.
    fn string(s: &Text, mut i: usize) -> Option<(Zeroizing<String>, usize)> {
        let mut out = Zeroizing::new(String::new());
        loop {
            let c = *s.get(i)?;
            i += 1;
            match c {
                '"' => return Some((out, i)),
                '\\' => {
                    let e = *s.get(i)?;
                    i += 1;
                    let ch = match e {
                        '"' => '"',
                        '\\' => '\\',
                        '/' => '/',
                        'b' => '\u{8}',
                        'f' => '\u{c}',
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        'u' => {
                            let mut v = hex4(s, i)?;
                            i += 4;
                            if (0xd800..=0xdbff).contains(&v)
                                && s.get(i) == Some(&'\\')
                                && s.get(i + 1) == Some(&'u')
                            {
                                if let Some(low) =
                                    hex4(s, i + 2).filter(|l| (0xdc00..=0xdfff).contains(l))
                                {
                                    v = 0x10000 + ((v - 0xd800) << 10) + (low - 0xdc00);
                                    i += 6;
                                }
                            }
                            char::from_u32(v).unwrap_or('\u{fffd}')
                        }
                        _ => return None,
                    };
                    out.push(ch);
                }
                c if (c as u32) < 0x20 => return None,
                c => out.push(c),
            }
        }
    }

    /// A number, `true`, `false`, `null`, `NaN` or `Infinity` at `i`: where
    /// it ends.
    fn scalar(s: &Text, i: usize) -> Option<usize> {
        for word in ["null", "true", "false", "NaN", "Infinity", "-Infinity"] {
            let w = chars_of(word);
            if s[i..].starts_with(&w) {
                return Some(i + w.len());
            }
        }
        let digit = |j: usize| s.get(j).is_some_and(|c| c.is_ascii_digit());
        let mut j = i;
        if s.get(j) == Some(&'-') {
            j += 1;
        }
        match s.get(j) {
            Some('0') => j += 1,
            Some('1'..='9') => {
                while digit(j) {
                    j += 1;
                }
            }
            _ => return None,
        }
        if s.get(j) == Some(&'.') && digit(j + 1) {
            j += 1;
            while digit(j) {
                j += 1;
            }
        }
        if matches!(s.get(j), Some('e' | 'E')) {
            let mut e = j + 1;
            if matches!(s.get(e), Some('+' | '-')) {
                e += 1;
            }
            if digit(e) {
                while digit(e) {
                    e += 1;
                }
                j = e;
            }
        }
        Some(j)
    }

    /// The values of one JSON text, the top one first, or `None` where
    /// Python's `json.loads` raises.
    fn loads(s: &Text) -> Option<Vec<Node>> {
        struct Open {
            node: usize,
            key: Option<Zeroizing<String>>,
            /// The members of an object by the hash of their names.
            names: HashMap<u64, Vec<usize>>,
        }
        let state = RandomState::new();
        let mut nodes: Vec<Node> = Vec::new();
        let mut stack: Vec<Open> = Vec::new();
        let mut i = ws(s, 0);
        'value: loop {
            // A value starts at `i`.
            let (mut done, mut after) = match *s.get(i)? {
                '{' | '[' => {
                    if stack.len() >= MAX_DEPTH {
                        return None;
                    }
                    let object = s[i] == '{';
                    let node = nodes.len();
                    nodes.push(if object {
                        Node::Obj(Vec::new())
                    } else {
                        Node::Arr(Vec::new())
                    });
                    i = ws(s, i + 1);
                    let close = if object { '}' } else { ']' };
                    if s.get(i) == Some(&close) {
                        (node, i + 1)
                    } else {
                        let key = if object {
                            if s.get(i) != Some(&'"') {
                                return None;
                            }
                            let (key, end) = string(s, i + 1)?;
                            i = ws(s, end);
                            if s.get(i) != Some(&':') {
                                return None;
                            }
                            i = ws(s, i + 1);
                            Some(key)
                        } else {
                            None
                        };
                        stack.push(Open {
                            node,
                            key,
                            names: HashMap::new(),
                        });
                        continue 'value;
                    }
                }
                '"' => {
                    let (text, end) = string(s, i + 1)?;
                    nodes.push(Node::Str(text));
                    (nodes.len() - 1, end)
                }
                _ => (OTHER, scalar(s, i)?),
            };
            // A value is complete: hand it to the list or object it is in.
            loop {
                let Some(open) = stack.last_mut() else {
                    return (ws(s, after) == s.len()).then_some(nodes);
                };
                match open.key.take() {
                    Some(key) => {
                        let Node::Obj(members) = &mut nodes[open.node] else {
                            return None;
                        };
                        let same = open.names.entry(state.hash_one(key.as_str())).or_default();
                        match same.iter().find(|&&m| *members[m].0 == *key) {
                            Some(&m) => members[m].1 = done,
                            None => {
                                same.push(members.len());
                                members.push((key, done));
                            }
                        }
                    }
                    None => {
                        let Node::Arr(items) = &mut nodes[open.node] else {
                            return None;
                        };
                        if done != OTHER {
                            items.push(done);
                        }
                    }
                }
                let object = matches!(nodes[open.node], Node::Obj(_));
                i = ws(s, after);
                match s.get(i) {
                    Some(',') => {
                        i = ws(s, i + 1);
                        if object {
                            if s.get(i) != Some(&'"') {
                                return None;
                            }
                            let (key, end) = string(s, i + 1)?;
                            i = ws(s, end);
                            if s.get(i) != Some(&':') {
                                return None;
                            }
                            i = ws(s, i + 1);
                            open.key = Some(key);
                        }
                        continue 'value;
                    }
                    Some('}') if object => {}
                    Some(']') if !object => {}
                    _ => return None,
                }
                done = open.node;
                after = i + 1;
                stack.pop();
            }
        }
    }

    /// The values of a text that opens a JSON object or list (after byte
    /// order marks and white space), read after its leading byte order
    /// marks.
    fn read(text: &Text) -> Option<Vec<Node>> {
        let first = text
            .iter()
            .find(|&&c| !matches!(c, '\u{feff}' | ' ' | '\t' | '\r' | '\n'))?;
        if *first != '{' && *first != '[' {
            return None;
        }
        let start = text.iter().take_while(|&&c| c == '\u{feff}').count();
        loads(&text[start..])
    }

    /// Whether `d` is 43 or 44 base64url letters and at most one `=`.
    fn private_shape(d: &str) -> bool {
        let body = d.strip_suffix('=').unwrap_or(d);
        (body.len() == 43 || body.len() == 44)
            && body
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    }

    /// The `d` of every object with `"crv": "Ed25519"` (any letter case)
    /// and a `d` of 43 or 44 base64url letters, in the order the reference
    /// finds them. JSON held in a string is read too, three levels deep.
    pub(super) fn private_values(text: &Text) -> Vec<Zeroizing<String>> {
        let mut out = Vec::new();
        let mut docs: Vec<Vec<Node>> = Vec::new();
        // (document, value, depth); the top text is depth 0, so its values
        // are depth 1.
        let mut waiting: Vec<(usize, usize, usize)> = Vec::new();
        if let Some(nodes) = read(text) {
            docs.push(nodes);
            waiting.push((0, 0, 1));
        }
        while let Some((doc, node, depth)) = waiting.pop() {
            let inner: Option<Zeroizing<Vec<char>>> = match &docs[doc][node] {
                Node::Str(s) => (depth <= 3).then(|| Zeroizing::new(chars_of(s))),
                Node::Obj(members) => {
                    let get = |name: &str| {
                        members
                            .iter()
                            .find(|(k, _)| k.as_str() == name)
                            .and_then(|m| docs[doc].get(m.1))
                    };
                    let ed25519 =
                        matches!(get("crv"), Some(Node::Str(c)) if c.to_lowercase() == "ed25519");
                    if ed25519 {
                        if let Some(Node::Str(d)) = get("d") {
                            if private_shape(d) {
                                out.push(d.clone());
                            }
                        }
                    }
                    waiting.extend(
                        members
                            .iter()
                            .filter(|m| m.1 != OTHER)
                            .map(|m| (doc, m.1, depth)),
                    );
                    None
                }
                Node::Arr(items) => {
                    waiting.extend(items.iter().map(|&child| (doc, child, depth)));
                    None
                }
            };
            if let Some(nodes) = inner.and_then(|letters| read(&letters)) {
                docs.push(nodes);
                waiting.push((docs.len() - 1, 0, depth + 1));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(text: &str) -> Vec<String> {
        scan(&chars_of(text))
            .iter()
            .map(|f| f["kind"].as_str().unwrap().to_string())
            .collect()
    }

    /// A random-looking key of `n` bytes, built from a seed so tests are
    /// fixed. Keys are made at run time, never written in the source.
    fn bytes(n: usize, seed: u8) -> Vec<u8> {
        let mut out = Vec::with_capacity(n);
        let mut x: u32 = 0x9e37_79b9 ^ u32::from(seed);
        for _ in 0..n {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            out.push((x >> 8) as u8);
        }
        out
    }

    fn b64u(raw: &[u8]) -> String {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
    }

    fn b64(raw: &[u8]) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(raw)
    }

    fn multikey_text(prefix: [u8; 2], raw: &[u8]) -> String {
        let mut all = prefix.to_vec();
        all.extend_from_slice(raw);
        format!("z{}", bs58::encode(all).into_string())
    }

    fn assert_no_key_letters(answer: &Value, key: &str) {
        let text = answer.to_string();
        // No run of 8 letters of the key appears in the answer.
        let key: Vec<char> = key.chars().collect();
        for window in key.windows(8) {
            let part: String = window.iter().collect();
            assert!(!text.contains(&part), "the answer holds part of the key");
        }
    }

    #[test]
    fn a_jwk_in_any_member_order_is_found_and_hidden() {
        let d = b64u(&bytes(32, 1));
        for text in [
            format!(r#"{{"crv": "Ed25519", "d": "{d}", "kty": "OKP", "x": "abc"}}"#),
            format!(r#"{{"kty":"OKP","crv":"Ed25519","d":"{d}"}}"#),
            format!("key:\n  crv: Ed25519\n  d: {d}\n  kty: OKP\n"),
            format!(r#""{{\"crv\":\"Ed25519\",\"d\":\"{d}\"}}""#),
        ] {
            let answer = scan_text_json(&json!({"fn": "scanText", "text": text})).unwrap();
            let findings = answer["findings"].as_array().unwrap();
            assert!(
                findings
                    .iter()
                    .any(|f| f["kind"] == "vouch_ed25519_private_jwk"),
                "{text}"
            );
            assert_no_key_letters(&answer, &d);
        }
    }

    #[test]
    fn a_public_jwk_or_a_digest_is_not_a_key() {
        let x = b64u(&bytes(32, 2));
        assert!(kinds(&format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#)).is_empty());
        assert!(kinds(&format!(r#"{{"alg":"sha256","d":"{x}"}}"#)).is_empty());
    }

    #[test]
    fn multikeys_pem_seeds_and_shares_are_found() {
        use crate::multikey as mk;
        let seed = bytes(32, 3);
        let priv_mk = multikey_text(mk::ED25519_PRIV_PREFIX, &seed);
        let pub_mk = multikey_text(mk::ED25519_PUB_PREFIX, &bytes(32, 4));
        assert_eq!(
            kinds(&format!(r#"{{"privateKeyMultibase": "{priv_mk}"}}"#)),
            ["vouch_ed25519_private_multibase"]
        );
        assert_eq!(
            kinds(&format!("key {priv_mk} here")),
            ["vouch_ed25519_private_multibase"]
        );
        assert!(kinds(&format!(r#"{{"publicKeyMultibase": "{pub_mk}"}}"#)).is_empty());

        let mut der = PKCS8_ED25519.to_vec();
        der.extend_from_slice(&seed);
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            b64(&der)
        );
        assert_eq!(kinds(&pem), ["vouch_ed25519_private_pem"]);

        let hex: String = seed.iter().map(|b| format!("{b:02x}")).collect();
        let answer =
            scan_text_json(&json!({"fn": "scanText", "text": format!("ED25519_SEED={hex}")}))
                .unwrap();
        assert_eq!(answer["findings"][0]["kind"], "vouch_seed_env_var");
        assert_eq!(answer["findings"][0]["matchedHash"], "");
        assert_no_key_letters(&answer, &hex);

        let share = |n: u8| {
            let mut raw = vec![7u8; 8];
            raw.extend([2, n]);
            raw.extend(bytes(40, n));
            format!("vouch-recovery-2:{}", b64(&raw))
        };
        assert_eq!(kinds(&share(1)), ["vouch_recovery_share"]);
        assert_eq!(
            kinds(&format!("{}\n{}", share(1), share(2))),
            ["vouch_recovery_share_set", "vouch_recovery_share_set"]
        );
    }

    #[test]
    fn places_count_characters_from_one() {
        let d = b64u(&bytes(32, 5));
        let text = format!("é\n  {{\"crv\":\"Ed25519\",\"d\":\"{d}\"}}");
        let found = scan(&chars_of(&text));
        assert_eq!(found[0]["line"], 2);
        assert_eq!(found[0]["column"], 4);
        assert!(found[0]["matchedHash"]
            .as_str()
            .unwrap()
            .starts_with("sha256:"));
    }

    #[test]
    fn a_key_of_counted_letters_shows_no_hash() {
        let d: String = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq".into();
        let found = scan(&chars_of(&format!(r#"{{"crv":"Ed25519","d":"{d}"}}"#)));
        assert_eq!(found[0]["kind"], "vouch_ed25519_private_jwk");
        assert_eq!(found[0]["matchedHash"], "");
    }

    #[test]
    fn the_request_is_checked() {
        assert!(scan_text_json(&json!({"fn": "scanText"})).is_err());
        assert!(scan_text_json(&json!({"fn": "scanText", "text": 1})).is_err());
        assert!(scan_text_json(&json!({"fn": "scanText", "text": "", "label": "x"})).is_err());
        let big = "a".repeat(MAX_TEXT_BYTES + 1);
        assert!(scan_text_json(&json!({"fn": "scanText", "text": big})).is_err());
        let answer = scan_text_json(&json!({"fn": "scanText", "text": "nothing here"})).unwrap();
        assert_eq!(answer, json!({"findings": []}));
    }

    #[test]
    fn base64_reads_as_python_reads() {
        assert_eq!(b64decode("QR==", true).unwrap().as_slice(), b"A");
        for bad in [
            "QQ==QQ==", "=QQ==", "QQ=", "QUJD=", "QQ===", "Q===", "QUI=x", "QQ",
        ] {
            assert!(b64decode(bad, true).is_none(), "{bad}");
        }
        assert_eq!(b64decode("QQ==QUJD", false).unwrap().as_slice(), b"A");
        assert_eq!(b64decode("Q!Q==", false).unwrap().as_slice(), b"A");
        assert!(b64decode("QUI=", false).is_some());
        assert!(b64decode("QUI", false).is_none());
    }

    #[test]
    fn the_engine_follows_python() {
        let t = |p: &str, f: &str, s: &str| -> Vec<(usize, usize)> {
            Regex::new(p, f)
                .find_iter(&chars_of(s))
                .map(|m| (m.start, m.end))
                .collect()
        };
        assert_eq!(t("a{2,3}", "", "aaaaaaa"), [(0, 3), (3, 6)]);
        assert_eq!(t("a{2,3}?", "", "aaaaa"), [(0, 2), (2, 4)]);
        assert_eq!(t(r"(?<![\w$])x", "", "ax $x x éx"), [(6, 7)]);
        assert_eq!(
            t("okp", "i", "OKP oKp O\u{212a}P"),
            [(0, 3), (4, 7), (8, 11)]
        );
        assert_eq!(t(r"^ab$", "m", "ab\nab\nabc"), [(0, 2), (3, 5)]);
        assert_eq!(
            t(r"(?:\s|\\{1,15}[nrt]){0,200}x", "", "  \\n\\\\tx"),
            [(0, 8)]
        );
        assert_eq!(t(r"\bA\b", "", "A éA A_ A"), [(0, 1), (8, 9)]);
        assert_eq!(t("a.{0,3}?b", "s", "a\n\nb"), [(0, 4)]);
        assert_eq!(t("a.{0,3}?b", "", "a\n\nb"), []);
    }

    #[test]
    fn json_reads_as_python_reads() {
        let values = |s: &str| -> Vec<String> {
            pyjson::private_values(&chars_of(s))
                .iter()
                .map(|v| v.to_string())
                .collect()
        };
        let d = "A".repeat(43);
        assert_eq!(
            values(&format!(r#"{{"crv":"ED25519","d":"{d}","n":NaN}}"#)),
            [d.clone()]
        );
        assert_eq!(
            values(&format!(r#"{{"crv":"Ed25519","d":"x","d":"{d}"}}"#)),
            [d.clone()]
        );
        assert!(values(&format!(r#"{{"crv":"Ed25519","d":"{d}",}}"#)).is_empty());
        let inner = format!(r#"{{\"crv\":\"Ed25519\",\"d\":\"{d}\"}}"#);
        assert_eq!(values(&format!(r#"["{inner}"]"#)), [d.clone()]);
        let deep = format!(
            "{}{}{}",
            "[".repeat(5000),
            format_args!(r#"{{"crv":"Ed25519","d":"{d}"}}"#),
            "]".repeat(5000)
        );
        assert_eq!(values(&deep), [d]);
    }
}
