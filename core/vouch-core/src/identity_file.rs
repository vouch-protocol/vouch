//! The text of a saved identity and of a key file. Reading a file is the
//! host's job.
//!
//! A saved identity is the file `vouch init` writes in `~/.vouch/keys`. Its
//! Ed25519 key is a private JWK, locked with ChaCha20-Poly1305 under a key
//! that scrypt makes from the passphrase (`locked_box.rs`), or kept as it is
//! when the file has no passphrase. Further keys (ML-DSA-44 in "#key-2",
//! SLH-DSA-SHA2-128s in "#key-3") sit in a "keys" list, each locked on its
//! own and bound to the DID, its slot, its algorithm and its public key.
//!
//! Every check is the Python reference's (`vouch/keys/__init__.py`), in the
//! same order and with the same words, so a file is judged the same way in
//! every language. One check is added: a file that names another DID than
//! the one asked for is refused, as TypeScript and Go refuse it.
//!
//! A key file is the small Multikey file `VOUCH_KEY` names
//! (`vouch/keys/keyfile.py`).
//!
//! The keys travel to and from the host as one object, written `K` in the
//! design:
//!
//! ```text
//! {"did", "ed25519Seed", "ed25519PublicKey", "mldsaSecretKey"?, "mldsaPublicKey"?,
//!  "slhdsa128SecretKey"?, "slhdsa128PublicKey"?, "other"?: [rows]}
//! ```
//!
//! Bytes are standard base64. "other" holds the key rows of kinds this
//! release does not know, kept so a save does not drop them.

#[allow(unused_imports)]
use crate::prelude::*;

use std::collections::{HashMap, HashSet};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde_json::{json, Map, Number, Value};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{CoreError, Result};
use crate::grant_chain::py_repr_str;
use crate::identity::answer_with;
use crate::keys::Ed25519KeyPair;
use crate::locked_box::{self, KEY_LEN, NONCE_LEN};
use crate::rule_request::object;

// ---------------------------------------------------------------------------
// Names, sizes and limits
// ---------------------------------------------------------------------------

/// The ML-DSA key of an identity sits in one slot, whatever its level; its
/// row names the level ("ML-DSA-44", "ML-DSA-65" or "ML-DSA-87").
const MLDSA_SLOT: &str = "#key-2";
const MLDSA_PUBLIC_LENS: [usize; 3] = [
    crate::pq::MLDSA44_PUBLIC_LEN,
    crate::pq::MLDSA65_PUBLIC_LEN,
    crate::pq::MLDSA87_PUBLIC_LEN,
];
const MLDSA_SECRET_LENS: [usize; 3] = [
    crate::pq::MLDSA44_SECRET_LEN,
    crate::pq::MLDSA65_SECRET_LEN,
    crate::pq::MLDSA87_SECRET_LEN,
];

/// The ML-DSA level a row's algorithm names.
fn mldsa_named(alg: Option<&J>) -> Option<crate::pq::MlDsaLevel> {
    alg.and_then(J::text)
        .and_then(crate::pq::MlDsaLevel::of_name)
}

/// The ML-DSA algorithm name of a public key, by its length.
fn mldsa_name_of(public: &[u8]) -> &'static str {
    crate::pq::MlDsaLevel::of_public_len(public.len())
        .unwrap_or(crate::pq::MlDsaLevel::L44)
        .name()
}

const SLHDSA128: &str = "SLH-DSA-SHA2-128s";
const SLHDSA128_SLOT: &str = "#key-3";
const SLHDSA128_PUBLIC_LEN: usize = 32;
const SLHDSA128_SECRET_LEN: usize = 64;

/// The largest identity file or key file read: 1 MiB.
const MAX_FILE_BYTES: usize = 1 << 20;

/// How deeply the JSON text of a file may nest objects and lists.
const MAX_JSON_DEPTH: usize = 64;

/// The longest whole number read, in digits.
const MAX_INTEGER_DIGITS: usize = 4300;

/// The scrypt settings a new file is locked with: N, r and p.
const SEAL_N: u64 = 16384;
const SEAL_R: u64 = 8;
const SEAL_P: u64 = 1;
const SALT_LEN: usize = 16;

const DECRYPT_FAILED: &str = "Decryption failed. Invalid password or corrupted file.";
const LOCKED: &str = "Password required to decrypt identity";
const VAULT_LOCKED: &str = "this identity file is locked with a lock kept in the OS vault, so \
     only the keystore of the computer that saved it opens it";

/// Whether an identity file is locked by a lock in the OS vault
/// (`os_vault.rs`), not by a passphrase.
fn is_vault_locked(data: &J) -> bool {
    matches!(data.get("encrypted"), Some(J::Bool(true)))
        && data
            .get("kdf")
            .and_then(|kdf| kdf.get("algo"))
            .is_some_and(|algo| algo.is("os-vault"))
}

/// What is said of a key file in the older formats.
const OLDER_FORMAT: &str =
    "this is an older key file (a JWK or an identity file); convert it once \
     with `vouch keys convert <file> --out <new file>`";

// ---------------------------------------------------------------------------
// JSON read the way the Python reference reads it
// ---------------------------------------------------------------------------

/// A JSON string. Text with a lone surrogate (an escape such as `\ud800`
/// with no partner) cannot be a Rust string, so it is kept as its UTF-16
/// units. Python reads such text, and the file reader then refuses it.
#[derive(Clone, PartialEq, Eq, Hash)]
enum Text {
    Plain(String),
    Odd(Vec<u16>),
}

impl Drop for Text {
    fn drop(&mut self) {
        match self {
            Text::Plain(text) => text.zeroize(),
            Text::Odd(units) => units.zeroize(),
        }
    }
}

/// A JSON value as Python's `json.loads` gives it. A whole number keeps its
/// digits, of any length; a number with a fraction or an exponent is a
/// float. The strings are wiped when the value is dropped, since a file can
/// hold private keys.
#[derive(Clone)]
enum J {
    Null,
    Bool(bool),
    Int(String),
    Float(f64),
    Str(Text),
    Arr(Vec<J>),
    Obj(Vec<(Text, J)>),
}

impl J {
    /// The member `name` of an object (the last one, when the text named it
    /// twice and repeats were allowed).
    fn get(&self, name: &str) -> Option<&J> {
        match self {
            J::Obj(members) => members
                .iter()
                .rev()
                .find(|(key, _)| matches!(key, Text::Plain(k) if k == name))
                .map(|(_, value)| value),
            _ => None,
        }
    }

    fn has(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    /// The text of a string that is valid Unicode.
    fn text(&self) -> Option<&str> {
        match self {
            J::Str(Text::Plain(text)) => Some(text),
            _ => None,
        }
    }

    /// Python's `value == text`.
    fn is(&self, text: &str) -> bool {
        self.text() == Some(text)
    }
}

/// Why JSON text could not be read, in the words a damaged file is described
/// with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Problem {
    TooDeep,
    TooLong,
    Repeats,
    NotJson,
}

impl Problem {
    fn text(self) -> &'static str {
        match self {
            Problem::TooDeep => "it is nested too deeply (more than 64 levels)",
            Problem::TooLong => "it holds a number that is too long",
            Problem::Repeats => "it repeats a member name",
            Problem::NotJson => "it is not valid JSON",
        }
    }
}

/// Read JSON text the strict way every identity reader shares. Depth comes
/// first, then the text is parsed: NaN and Infinity are refused, so are
/// whole numbers longer than 4300 digits and, with `unique`, a member name
/// repeated in one object. The first problem met in the text decides, and a
/// repeat is met where its object closes. The answer also says whether the
/// text holds a lone surrogate.
fn read_json(text: &str, unique: bool) -> core::result::Result<(J, bool), Problem> {
    if crate::nesting::text_too_deep(text.as_bytes(), MAX_JSON_DEPTH) {
        return Err(Problem::TooDeep);
    }
    // Python refuses a byte order mark at the start of the text.
    if text.starts_with('\u{feff}') {
        return Err(Problem::NotJson);
    }
    let mut reader = Reader {
        text,
        at: 0,
        unique,
        lone: false,
        depth: 0,
    };
    reader.space();
    let value = reader.value()?;
    reader.space();
    if reader.at != text.len() {
        return Err(Problem::NotJson);
    }
    Ok((value, reader.lone))
}

struct Reader<'a> {
    text: &'a str,
    at: usize,
    unique: bool,
    lone: bool,
    depth: usize,
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn rest(&self) -> &[u8] {
        &self.text.as_bytes()[self.at..]
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn value(&mut self) -> core::result::Result<J, Problem> {
        match self.peek() {
            Some(b'"') => Ok(J::Str(self.string()?)),
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'n') if self.rest().starts_with(b"null") => {
                self.at += 4;
                Ok(J::Null)
            }
            Some(b't') if self.rest().starts_with(b"true") => {
                self.at += 4;
                Ok(J::Bool(true))
            }
            Some(b'f') if self.rest().starts_with(b"false") => {
                self.at += 5;
                Ok(J::Bool(false))
            }
            Some(b'-' | b'0'..=b'9') => self.number(),
            // NaN, Infinity and everything else.
            _ => Err(Problem::NotJson),
        }
    }

    fn digits(&mut self) {
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
    }

    fn number(&mut self) -> core::result::Result<J, Problem> {
        let start = self.at;
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        match self.peek() {
            Some(b'1'..=b'9') => self.digits(),
            Some(b'0') => self.at += 1,
            _ => return Err(Problem::NotJson),
        }
        let mut float = false;
        let bytes = self.text.as_bytes();
        if self.peek() == Some(b'.') && matches!(bytes.get(self.at + 1), Some(b'0'..=b'9')) {
            float = true;
            self.at += 1;
            self.digits();
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            let mark = self.at;
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            let first = self.at;
            self.digits();
            if self.at > first {
                float = true;
            } else {
                self.at = mark;
            }
        }
        let number = &self.text[start..self.at];
        if float {
            // Python's float(): a value past the largest float is infinity.
            let value = number.parse::<f64>().map_err(|_| Problem::NotJson)?;
            return Ok(J::Float(value));
        }
        if number.len() - usize::from(number.starts_with('-')) > MAX_INTEGER_DIGITS {
            return Err(Problem::TooLong);
        }
        Ok(J::Int(if number == "-0" {
            "0".into()
        } else {
            number.into()
        }))
    }

    /// How many bytes the string that starts here holds before its closing
    /// quote (or to the end of the text, when it has none).
    fn string_bytes(&self) -> usize {
        let rest = &self.text.as_bytes()[self.at.min(self.text.len())..];
        let mut i = 0;
        while i < rest.len() {
            match rest[i] {
                b'"' => return i,
                b'\\' => i += 2,
                _ => i += 1,
            }
        }
        rest.len()
    }

    fn hex4(&self, at: usize) -> Option<u16> {
        let digits = self.text.as_bytes().get(at..at + 4)?;
        let mut value = 0u16;
        for digit in digits {
            value = value * 16 + (*digit as char).to_digit(16)? as u16;
        }
        Some(value)
    }

    fn string(&mut self) -> core::result::Result<Text, Problem> {
        self.at += 1;
        // Room for the whole string from the start, so the buffer never
        // grows: a grown buffer would leave a copy of a key behind, unwiped.
        // Each byte up to the closing quote gives at most one unit.
        let mut units: Zeroizing<Vec<u16>> =
            Zeroizing::new(Vec::with_capacity(self.string_bytes()));
        loop {
            let Some(byte) = self.peek() else {
                return Err(Problem::NotJson);
            };
            match byte {
                b'"' => {
                    self.at += 1;
                    break;
                }
                b'\\' => {
                    let Some(kind) = self.text.as_bytes().get(self.at + 1).copied() else {
                        return Err(Problem::NotJson);
                    };
                    self.at += 2;
                    let unit = match kind {
                        b'"' => 0x22,
                        b'\\' => 0x5c,
                        b'/' => 0x2f,
                        b'b' => 0x08,
                        b'f' => 0x0c,
                        b'n' => 0x0a,
                        b'r' => 0x0d,
                        b't' => 0x09,
                        b'u' => {
                            let unit = self.hex4(self.at).ok_or(Problem::NotJson)?;
                            self.at += 4;
                            if (0xd800..0xdc00).contains(&unit) && self.rest().starts_with(b"\\u") {
                                // A high surrogate and the escape after it.
                                let low = self.hex4(self.at + 2).ok_or(Problem::NotJson)?;
                                if (0xdc00..0xe000).contains(&low) {
                                    units.push(unit);
                                    self.at += 6;
                                    low
                                } else {
                                    unit
                                }
                            } else {
                                unit
                            }
                        }
                        _ => return Err(Problem::NotJson),
                    };
                    units.push(unit);
                }
                0x00..=0x1f => return Err(Problem::NotJson),
                _ => {
                    let c = self.text[self.at..]
                        .chars()
                        .next()
                        .ok_or(Problem::NotJson)?;
                    let mut pair = [0u16; 2];
                    units.extend_from_slice(c.encode_utf16(&mut pair));
                    self.at += c.len_utf8();
                }
            }
        }
        match String::from_utf16(&units) {
            Ok(text) => Ok(Text::Plain(text)),
            Err(_) => {
                self.lone = true;
                Ok(Text::Odd(core::mem::take(&mut *units)))
            }
        }
    }

    fn enter(&mut self) -> core::result::Result<(), Problem> {
        self.depth += 1;
        // The scan before parsing already refused deeper text.
        if self.depth > MAX_JSON_DEPTH {
            return Err(Problem::TooDeep);
        }
        self.at += 1;
        self.space();
        Ok(())
    }

    fn object(&mut self) -> core::result::Result<J, Problem> {
        self.enter()?;
        let mut members: Vec<(Text, J)> = Vec::new();
        // Where each name sits, for a reader that keeps the last of a repeat.
        let mut seen: HashMap<Text, usize> = HashMap::new();
        if self.peek() == Some(b'}') {
            self.at += 1;
            self.depth -= 1;
            return Ok(J::Obj(members));
        }
        loop {
            if self.peek() != Some(b'"') {
                return Err(Problem::NotJson);
            }
            let name = self.string()?;
            self.space();
            if self.peek() != Some(b':') {
                return Err(Problem::NotJson);
            }
            self.at += 1;
            self.space();
            let value = self.value()?;
            if self.unique {
                members.push((name, value));
            } else if let Some(&index) = seen.get(&name) {
                // Python's dict: the place of the first, the value of the last.
                members[index].1 = value;
            } else {
                seen.insert(name.clone(), members.len());
                members.push((name, value));
            }
            self.space();
            match self.peek() {
                Some(b',') => {
                    self.at += 1;
                    self.space();
                }
                Some(b'}') => {
                    self.at += 1;
                    break;
                }
                _ => return Err(Problem::NotJson),
            }
        }
        if self.unique {
            let mut names: HashSet<&Text> = HashSet::new();
            if !members.iter().all(|(name, _)| names.insert(name)) {
                return Err(Problem::Repeats);
            }
        }
        self.depth -= 1;
        Ok(J::Obj(members))
    }

    fn array(&mut self) -> core::result::Result<J, Problem> {
        self.enter()?;
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.at += 1;
            self.depth -= 1;
            return Ok(J::Arr(items));
        }
        loop {
            items.push(self.value()?);
            self.space();
            match self.peek() {
                Some(b',') => {
                    self.at += 1;
                    self.space();
                }
                Some(b']') => {
                    self.at += 1;
                    break;
                }
                _ => return Err(Problem::NotJson),
            }
        }
        self.depth -= 1;
        Ok(J::Arr(items))
    }
}

// ---------------------------------------------------------------------------
// JSON written the way the Python reference writes it
// ---------------------------------------------------------------------------

/// Python's `json.dumps(value, indent=2)`, or with `indent` None the compact
/// `separators=(",", ":")`. Every character outside printable ASCII is
/// written as a `\u` escape (Python's `ensure_ascii`).
fn write_json(value: &J, indent: Option<usize>, out: &mut String) {
    write_at(value, indent, 0, out);
}

fn write_at(value: &J, indent: Option<usize>, level: usize, out: &mut String) {
    let open_line = |out: &mut String, level: usize| {
        if let Some(step) = indent {
            out.push('\n');
            out.extend(core::iter::repeat_n(' ', step * level));
        }
    };
    match value {
        J::Null => out.push_str("null"),
        J::Bool(true) => out.push_str("true"),
        J::Bool(false) => out.push_str("false"),
        J::Int(digits) => out.push_str(digits),
        J::Float(number) => out.push_str(&py_float(*number)),
        J::Str(text) => write_text(text, out),
        J::Arr(items) if items.is_empty() => out.push_str("[]"),
        J::Obj(members) if members.is_empty() => out.push_str("{}"),
        J::Arr(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                open_line(out, level + 1);
                write_at(item, indent, level + 1, out);
            }
            open_line(out, level);
            out.push(']');
        }
        J::Obj(members) => {
            out.push('{');
            for (index, (name, item)) in members.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                open_line(out, level + 1);
                write_text(name, out);
                out.push_str(if indent.is_some() { ": " } else { ":" });
                write_at(item, indent, level + 1, out);
            }
            open_line(out, level);
            out.push('}');
        }
    }
}

fn write_text(text: &Text, out: &mut String) {
    out.push('"');
    let mut write_unit = |unit: u16| match unit {
        0x22 => out.push_str("\\\""),
        0x5c => out.push_str("\\\\"),
        0x0a => out.push_str("\\n"),
        0x0d => out.push_str("\\r"),
        0x09 => out.push_str("\\t"),
        0x08 => out.push_str("\\b"),
        0x0c => out.push_str("\\f"),
        0x20..=0x7e => out.push(unit as u8 as char),
        _ => out.push_str(&format!("\\u{unit:04x}")),
    };
    match text {
        Text::Plain(text) => text.encode_utf16().for_each(&mut write_unit),
        Text::Odd(units) => units.iter().copied().for_each(&mut write_unit),
    }
    out.push('"');
}

/// A float as `json.dumps` writes it: Python's `repr`, with NaN, Infinity
/// and -Infinity written as `json.dumps` writes them.
fn py_float(number: f64) -> String {
    match number {
        n if n.is_nan() => "NaN".into(),
        n if n == f64::INFINITY => "Infinity".into(),
        n if n == f64::NEG_INFINITY => "-Infinity".into(),
        n => crate::grant_chain::py_repr_float(n),
    }
}

/// A plain value as the JSON writer takes it.
fn from_value(value: &Value) -> J {
    match value {
        Value::Null => J::Null,
        Value::Bool(b) => J::Bool(*b),
        Value::Number(n) if n.is_f64() => J::Float(n.as_f64().unwrap_or(f64::NAN)),
        Value::Number(n) => J::Int(n.to_string()),
        Value::String(s) => J::Str(Text::Plain(s.clone())),
        Value::Array(items) => J::Arr(items.iter().map(from_value).collect()),
        Value::Object(members) => J::Obj(
            members
                .iter()
                .map(|(k, v)| (Text::Plain(k.clone()), from_value(v)))
                .collect(),
        ),
    }
}

/// A read value as a plain value, when it can be held as one: every string
/// valid Unicode, every whole number within 64 bits, every float finite.
fn to_value(value: &J) -> Option<Value> {
    Some(match value {
        J::Null => Value::Null,
        J::Bool(b) => Value::Bool(*b),
        J::Int(digits) => {
            if let Ok(n) = digits.parse::<u64>() {
                Value::from(n)
            } else {
                Value::from(digits.parse::<i64>().ok()?)
            }
        }
        J::Float(n) => Value::Number(Number::from_f64(*n)?),
        J::Str(Text::Plain(s)) => Value::String(s.clone()),
        J::Str(Text::Odd(_)) => return None,
        J::Arr(items) => Value::Array(items.iter().map(to_value).collect::<Option<_>>()?),
        J::Obj(members) => {
            let mut out = Map::new();
            for (name, item) in members {
                let Text::Plain(name) = name else { return None };
                out.insert(name.clone(), to_value(item)?);
            }
            Value::Object(out)
        }
    })
}

fn plain(text: &str) -> J {
    J::Str(Text::Plain(text.into()))
}

fn members(pairs: Vec<(&str, J)>) -> J {
    J::Obj(
        pairs
            .into_iter()
            .map(|(k, v)| (Text::Plain(k.into()), v))
            .collect(),
    )
}

// ---------------------------------------------------------------------------
// The keys of an identity
// ---------------------------------------------------------------------------

/// The keys of an identity, as the core holds them. Private halves are wiped
/// when dropped.
pub(crate) struct Keys {
    pub(crate) did: String,
    pub(crate) seed: Zeroizing<[u8; 32]>,
    pub(crate) public: [u8; 32],
    /// The ML-DSA key (of any level): its public half and its private half.
    pub(crate) mldsa: Option<(Vec<u8>, Zeroizing<Vec<u8>>)>,
    /// The SLH-DSA-SHA2-128s key: its public half and its private half.
    pub(crate) slhdsa128: Option<(Vec<u8>, Zeroizing<Vec<u8>>)>,
    /// Key rows of kinds this release does not know, as they were read.
    pub(crate) other: Vec<Value>,
}

const KEY_MEMBERS: &[&str] = &[
    "did",
    "ed25519Seed",
    "ed25519PublicKey",
    "mldsaSecretKey",
    "mldsaPublicKey",
    "slhdsa128SecretKey",
    "slhdsa128PublicKey",
    "other",
];

fn keys_error(text: impl Into<String>) -> CoreError {
    CoreError::Json(text.into())
}

/// Standard base64, written the one canonical way.
fn canonical(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let raw = Zeroizing::new(STANDARD.decode(text).ok()?);
    let again = Zeroizing::new(STANDARD.encode(&raw[..]));
    (*again == text).then_some(raw)
}

fn key_bytes(
    members: &Map<String, Value>,
    name: &str,
    size: usize,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    key_bytes_of(members, name, &[size])
}

/// A key member of one of `sizes` bytes in standard base64.
fn key_bytes_of(
    members: &Map<String, Value>,
    name: &str,
    sizes: &[usize],
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let shown = sizes
        .iter()
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let wrong = || {
        keys_error(match sizes.len() {
            1 => format!("\"keys.{name}\" must be {shown} bytes in standard base64"),
            _ => format!("\"keys.{name}\" must be one of {shown} bytes in standard base64"),
        })
    };
    match members.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => match canonical(text) {
            Some(raw) if sizes.contains(&raw.len()) => Ok(Some(raw)),
            _ => Err(wrong()),
        },
        Some(_) => Err(wrong()),
    }
}

/// A public key and the secret key it goes with.
type KeyPair = (Vec<u8>, Zeroizing<Vec<u8>>);

/// A post-quantum key from its two members. A public half that is left out
/// is worked out from the private half (`public_of`).
fn pair(
    members: &Map<String, Value>,
    secret_name: &str,
    public_name: &str,
    sizes: (&[usize], &[usize]),
    public_of: impl Fn(&[u8]) -> Option<Vec<u8>>,
) -> Result<Option<KeyPair>> {
    match (
        key_bytes_of(members, secret_name, sizes.0)?,
        key_bytes_of(members, public_name, sizes.1)?,
    ) {
        (None, None) => Ok(None),
        (Some(secret), Some(public)) => Ok(Some((public.to_vec(), secret))),
        (Some(secret), None) => match public_of(&secret) {
            Some(public) => Ok(Some((public, secret))),
            None => Err(keys_error(format!(
                "\"keys.{secret_name}\" is not a private key of its kind"
            ))),
        },
        (None, Some(_)) => Err(keys_error(format!(
            "\"keys\" holds half of a key: give both \"{secret_name}\" and \"{public_name}\""
        ))),
    }
}

/// Whether a key row is one this release knows: it names an ML-DSA level or
/// SLH-DSA-SHA2-128s, or it sits in the ML-DSA slot. The reader judges every
/// such row, and keeps every other row as it is.
fn known_row(alg: Option<&J>, id: Option<&J>) -> bool {
    mldsa_named(alg).is_some()
        || alg.is_some_and(|a| a.is(SLHDSA128))
        || id.is_some_and(|i| i.is(MLDSA_SLOT))
}

/// The did:key of an Ed25519 public key.
fn did_key_of(public: &[u8; 32]) -> Result<String> {
    crate::keys::ed25519_to_did_key(public)
}

/// Read `K`. This is the one reader of `K`: every function that takes keys
/// uses it, so what one accepts, every other accepts too.
///
/// - `did` is a DID (the issuer rule), and a did:key must be the Ed25519
///   key's own.
/// - A public half may be left out: it is worked out from its private half.
///   One that is given must be the one its private half makes. A public half
///   without its private half is refused.
/// - `other` holds rows of key kinds this release does not know, kept as
///   they are. A row of a kind it knows, or nested too deeply, is refused.
pub(crate) fn keys_from_json(value: &Value) -> Result<Keys> {
    let Some(_) = value.as_object() else {
        return Err(keys_error("\"keys\" must be an object"));
    };
    let members = object(value, KEY_MEMBERS)
        .map_err(|_| keys_error(format!("\"keys\" takes only: {}", KEY_MEMBERS.join(", "))))?;
    let did = match members.get("did") {
        Some(Value::String(did)) if !did.is_empty() => did.clone(),
        _ => return Err(keys_error("\"keys.did\" must be the identity's DID")),
    };
    crate::issuance::check_issuer(&did)?;
    let seed_bytes = key_bytes(members, "ed25519Seed", 32)?
        .ok_or_else(|| keys_error("\"keys.ed25519Seed\" must be 32 bytes in standard base64"))?;
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&seed_bytes);
    let public = Ed25519KeyPair::from_seed(&seed).public_key();
    if let Some(given) = key_bytes(members, "ed25519PublicKey", 32)? {
        if public[..] != given[..] {
            return Err(keys_error(
                "\"keys.ed25519PublicKey\" is not the public key of \"keys.ed25519Seed\"",
            ));
        }
    }
    if did.starts_with("did:key:") && did != did_key_of(&public)? {
        return Err(keys_error("\"keys.did\" is the did:key of another key"));
    }
    let mldsa = pair(
        members,
        "mldsaSecretKey",
        "mldsaPublicKey",
        (&MLDSA_SECRET_LENS, &MLDSA_PUBLIC_LENS),
        crate::mldsa_check::mldsa_public_from_secret,
    )?;
    if let Some((public, secret)) = &mldsa {
        if !crate::mldsa_check::mldsa_keys_match(public, secret) {
            return Err(keys_error(
                "\"keys.mldsaPublicKey\" does not match \"keys.mldsaSecretKey\"",
            ));
        }
    }
    let slhdsa128 = pair(
        members,
        "slhdsa128SecretKey",
        "slhdsa128PublicKey",
        (&[SLHDSA128_SECRET_LEN], &[SLHDSA128_PUBLIC_LEN]),
        |secret| {
            crate::slh::SlhDsa128KeyPair::from_secret(secret)
                .ok()
                .map(|pair| pair.public_key().to_vec())
        },
    )?;
    if let Some((public, secret)) = &slhdsa128 {
        if crate::slh::SlhDsa128KeyPair::from_bytes(secret, public).is_err() {
            return Err(keys_error(
                "\"keys.slhdsa128PublicKey\" does not match \"keys.slhdsa128SecretKey\"",
            ));
        }
    }
    let other = match members.get("other") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(rows)) => rows.clone(),
        Some(_) => return Err(keys_error("\"keys.other\" must be a list of key rows")),
    };
    for row in &other {
        // A row sits three levels deep in the file, which nests at most 64.
        let fits = !crate::nesting::Nested::nests_past(row, MAX_JSON_DEPTH - 2);
        let Value::Object(row_members) = row else {
            return Err(keys_error("\"keys.other\" must be a list of key rows"));
        };
        if !fits {
            return Err(keys_error("a row of \"keys.other\" is nested too deeply"));
        }
        let alg = row_members.get("alg").map(from_value);
        let id = row_members.get("id").map(from_value);
        if known_row(alg.as_ref(), id.as_ref()) {
            return Err(keys_error(
                "a row of \"keys.other\" is a kind of key this release knows; give it in its own member",
            ));
        }
    }
    Ok(Keys {
        did,
        seed,
        public,
        mldsa,
        slhdsa128,
        other,
    })
}

/// `K` for these keys. It holds private keys: the caller wipes it.
pub(crate) fn keys_to_json(keys: &Keys) -> Value {
    let mut out = Map::new();
    out.insert("did".into(), Value::String(keys.did.clone()));
    out.insert(
        "ed25519Seed".into(),
        Value::String(STANDARD.encode(&keys.seed[..])),
    );
    out.insert(
        "ed25519PublicKey".into(),
        Value::String(STANDARD.encode(keys.public)),
    );
    if let Some((public, secret)) = &keys.mldsa {
        out.insert(
            "mldsaSecretKey".into(),
            Value::String(STANDARD.encode(&secret[..])),
        );
        out.insert(
            "mldsaPublicKey".into(),
            Value::String(STANDARD.encode(public)),
        );
    }
    if let Some((public, secret)) = &keys.slhdsa128 {
        out.insert(
            "slhdsa128SecretKey".into(),
            Value::String(STANDARD.encode(&secret[..])),
        );
        out.insert(
            "slhdsa128PublicKey".into(),
            Value::String(STANDARD.encode(public)),
        );
    }
    if !keys.other.is_empty() {
        out.insert("other".into(), Value::Array(keys.other.clone()));
    }
    Value::Object(out)
}

fn same_keys(a: &Keys, b: &Keys) -> bool {
    let pair_eq = |x: &Option<(Vec<u8>, Zeroizing<Vec<u8>>)>,
                   y: &Option<(Vec<u8>, Zeroizing<Vec<u8>>)>| match (x, y) {
        (None, None) => true,
        (Some((p1, s1)), Some((p2, s2))) => p1 == p2 && s1[..] == s2[..],
        _ => false,
    };
    a.did == b.did
        && a.seed[..] == b.seed[..]
        && a.public == b.public
        && pair_eq(&a.mldsa, &b.mldsa)
        && pair_eq(&a.slhdsa128, &b.slhdsa128)
        && a.other == b.other
}

// ---------------------------------------------------------------------------
// Opening a saved identity
// ---------------------------------------------------------------------------

/// Why a saved identity cannot be opened. Each kind is one of the Python
/// reference's errors, and the text is its text.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Refusal {
    /// `IdentityLockedError`: locked, and no passphrase was given.
    Locked(String),
    /// `WrongPasswordError`: the passphrase does not open it, or one was
    /// given for a file that is not locked.
    Password(String),
    /// `IdentityDamagedError`.
    Damaged(String),
    /// The file names another identity.
    Other(String),
    /// Its lock is in the OS vault, which only the keystore reaches.
    Vault(String),
}

impl Refusal {
    fn answer(&self) -> Value {
        let (kind, text) = match self {
            Refusal::Locked(t) => ("locked", t),
            Refusal::Password(t) => ("password", t),
            Refusal::Damaged(t) => ("damaged", t),
            Refusal::Other(t) => ("other", t),
            Refusal::Vault(t) => ("vault", t),
        };
        json!({"problem": {"kind": kind, "text": text}})
    }
}

type Opened<T> = core::result::Result<T, Refusal>;

fn damaged(what: &str) -> Refusal {
    Refusal::Damaged(format!("identity file is damaged: {what}"))
}

/// Open the bytes of a saved identity for `did`.
fn open_bytes(raw: &[u8], did: &str, passphrase: Option<&str>) -> Opened<(Keys, bool)> {
    open_bytes_with(raw, did, passphrase, None)
}

#[cfg(feature = "identity-store")]
/// Open the bytes of an identity file locked by `lock`, the lock the OS
/// vault gave back. The answer is the one of `openFile`: `{"keys",
/// "locked"}` or `{"problem": {"kind", "text"}}`.
pub(crate) fn open_with_lock(raw: &[u8], did: &str, lock: &[u8; KEY_LEN]) -> Value {
    match open_bytes_with(raw, did, None, Some(lock)) {
        Ok((keys, locked)) => {
            let mut answer = answer_with("keys", keys_to_json(&keys));
            answer["locked"] = Value::Bool(locked);
            answer
        }
        Err(Refusal::Password(_)) => Refusal::Damaged(format!(
            "identity file is damaged: {}",
            "the lock the OS vault keeps does not open it, so it was changed, or its lock was \
             replaced"
        ))
        .answer(),
        Err(refusal) => refusal.answer(),
    }
}

fn open_bytes_with(
    raw: &[u8],
    did: &str,
    passphrase: Option<&str>,
    known_key: Option<&[u8; KEY_LEN]>,
) -> Opened<(Keys, bool)> {
    if raw.len() > MAX_FILE_BYTES {
        return Err(damaged("it is too large"));
    }
    if crate::nesting::text_too_deep(raw, MAX_JSON_DEPTH) {
        return Err(damaged(Problem::TooDeep.text()));
    }
    let text = core::str::from_utf8(raw).map_err(|_| damaged("it is not UTF-8 text"))?;
    let (data, lone) = read_json(text, true).map_err(|p| damaged(p.text()))?;
    if !matches!(data, J::Obj(_)) {
        return Err(damaged("it is not a JSON object"));
    }
    if lone {
        return Err(damaged("it holds text that is not valid Unicode"));
    }
    // Different DIDs can share a file name, and a file can be put in the
    // place of another: it has to name this exact DID.
    if data.get("id").is_some_and(|id| !id.is(did)) {
        return Err(Refusal::Other(format!(
            "the keystore file for {} names a different identity",
            crate::sign_request::plain_did(did)
        )));
    }
    open_data(&data, did, passphrase, known_key)
}

/// Open an identity file already read as JSON. With `known_key`, that key
/// opens a locked file and no passphrase key is made (the check after a
/// seal).
fn open_data(
    data: &J,
    did: &str,
    passphrase: Option<&str>,
    known_key: Option<&[u8; KEY_LEN]>,
) -> Opened<(Keys, bool)> {
    let passphrase = passphrase.filter(|p| !p.is_empty());
    let public_jwk = match data.get("public_key").and_then(J::text) {
        Some(text) if !text.is_empty() => text,
        _ => return Err(damaged("it has no public key")),
    };
    let locked = match data.get("encrypted") {
        None => false,
        Some(J::Bool(b)) => *b,
        Some(_) => return Err(damaged("its 'encrypted' member is not true or false")),
    };
    let mut row_key: Option<Zeroizing<[u8; KEY_LEN]>> = None;
    let private_jwk: Option<Zeroizing<String>>;
    if locked {
        let in_vault = is_vault_locked(data);
        // A vault lock opens only with the lock itself: a passphrase given
        // with it is not used.
        let passphrase = match (in_vault, known_key) {
            (true, Some(_)) => "",
            (true, None) => return Err(Refusal::Vault(VAULT_LOCKED.into())),
            (false, _) => match passphrase {
                Some(passphrase) => passphrase,
                None => return Err(Refusal::Locked(LOCKED.into())),
            },
        };
        // The cheap parts first, so a crafted file cannot make the reader
        // run scrypt before it can say no.
        let params = match data.get("kdf") {
            Some(kdf @ J::Obj(_)) => kdf.get("params"),
            _ => None,
        };
        let (salt, n, r, p) = if in_vault {
            (Zeroizing::new(Vec::new()), 0, 0, 0)
        } else {
            scrypt_settings(params)?
        };
        let cipher = data.get("cipher");
        let (Some(nonce), Some(sealed)) = (
            cipher
                .and_then(|c| c.get("nonce"))
                .filter(|v| v.text().is_some()),
            cipher
                .and_then(|c| c.get("ciphertext"))
                .filter(|v| v.text().is_some()),
        ) else {
            return Err(damaged("its locked key is missing"));
        };
        let nonce = canonical_b64(Some(nonce), "its locked key is malformed")?;
        let sealed = canonical_b64(Some(sealed), "its locked key is malformed")?;
        let key = match known_key {
            Some(key) => Zeroizing::new(*key),
            None => locked_box::passphrase_key(passphrase.as_bytes(), &salt, n, r, p)
                .ok_or_else(|| Refusal::Password(DECRYPT_FAILED.into()))?,
        };
        let plain = locked_box::open(&key, &nonce, &sealed, b"")
            .ok_or_else(|| Refusal::Password(DECRYPT_FAILED.into()))?;
        let text = String::from_utf8(plain.to_vec()).map_err(|e| {
            e.into_bytes().zeroize();
            Refusal::Password(DECRYPT_FAILED.into())
        })?;
        private_jwk = Some(Zeroizing::new(text));
        row_key = Some(key);
    } else {
        if passphrase.is_some() {
            return Err(Refusal::Password(format!(
                "the identity file for {} is not locked, but a passphrase was given. If it \
                 was saved without a passphrase, unset VOUCH_KEY_PASSPHRASE. Otherwise it may \
                 have been replaced; check it before using it",
                crate::sign_request::plain_did(did)
            )));
        }
        private_jwk = match data.get("private_key") {
            None => return Err(damaged("it has no private key")),
            Some(value) => value.text().map(|t| Zeroizing::new(t.to_string())),
        };
    }
    let seed = check_ed25519_halves(private_jwk.as_deref().map(String::as_str), public_jwk)?;
    let binding_did = data.get("id").and_then(J::text);
    let rows = read_rows(data, row_key.as_deref(), binding_did)?;
    let Some(file_did) = data.get("id") else {
        return Err(damaged("it has no 'id' field"));
    };
    let file_did = file_did.text().unwrap_or(did).to_string();
    // Past here every check is the core's own, after all of the reference's.
    let public = Ed25519KeyPair::from_seed(&seed).public_key();
    if file_did.starts_with("did:key:")
        && did_key_of(&public).ok().as_deref() != Some(file_did.as_str())
    {
        return Err(damaged("its DID is the did:key of another key"));
    }
    // A kept row must travel as plain JSON. A whole number past 64 bits or a
    // float past the largest one cannot, so such a file is refused rather
    // than changed on its next save.
    let mut other = Vec::new();
    for row in rows.other {
        other.push(to_value(row).ok_or_else(|| {
            damaged(
                "a key entry of a kind this release does not know holds a number it cannot keep",
            )
        })?);
    }
    Ok((
        Keys {
            did: file_did,
            seed,
            public,
            mldsa: rows.mldsa,
            slhdsa128: rows.slhdsa128,
            other,
        },
        locked,
    ))
}

/// A whole number as Python holds it: its sign, and its size in 32-bit
/// parts, lowest first.
struct Whole {
    negative: bool,
    parts: Vec<u32>,
}

impl Whole {
    fn read(digits: &str) -> Whole {
        let (negative, digits) = match digits.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, digits),
        };
        let mut parts: Vec<u32> = Vec::new();
        for digit in digits.bytes() {
            let mut carry = u64::from(digit - b'0');
            for part in parts.iter_mut() {
                let next = u64::from(*part) * 10 + carry;
                *part = next as u32;
                carry = next >> 32;
            }
            if carry > 0 {
                parts.push(carry as u32);
            }
        }
        while parts.last() == Some(&0) {
            parts.pop();
        }
        Whole {
            negative: negative && !parts.is_empty(),
            parts,
        }
    }

    /// How many bits the size takes: 0 for zero.
    fn bits(&self) -> u64 {
        match self.parts.last() {
            None => 0,
            Some(top) => 32 * (self.parts.len() as u64 - 1) + u64::from(32 - top.leading_zeros()),
        }
    }

    fn small(&self) -> Option<u64> {
        if self.negative || self.parts.len() > 2 {
            return None;
        }
        let low = u64::from(self.parts.first().copied().unwrap_or(0));
        let high = u64::from(self.parts.get(1).copied().unwrap_or(0));
        Some(high << 32 | low)
    }

    /// At least one, as Python's `value >= 1`.
    fn positive(&self) -> bool {
        !self.negative && !self.parts.is_empty()
    }

    fn power_of_two(&self) -> bool {
        self.positive() && self.parts.iter().map(|p| p.count_ones()).sum::<u32>() == 1
    }
}

/// The salt and scrypt cost a locked file names, refused when malformed or
/// when they would take too much memory or time.
fn scrypt_settings(params: Option<&J>) -> Opened<(Zeroizing<Vec<u8>>, u64, u64, u64)> {
    let malformed = || damaged("its passphrase settings are malformed");
    let Some(params @ J::Obj(_)) = params else {
        return Err(malformed());
    };
    let whole = |name: &str| match params.get(name) {
        Some(J::Int(digits)) => Some(Whole::read(digits)),
        _ => None,
    };
    let (Some(n), Some(r), Some(p)) = (whole("n"), whole("r"), whole("p")) else {
        return Err(malformed());
    };
    // n at least 2 and a power of two; r and p at least 1.
    if !n.power_of_two() || n.bits() < 2 || !r.positive() || !p.positive() {
        return Err(malformed());
    }
    // scrypt (RFC 7914) needs N < 2^(16 r).
    if r.bits() <= 2 && n.bits() > 16 * r.small().unwrap_or(4) {
        return Err(malformed());
    }
    let too_much = || damaged("its passphrase settings ask for too much memory or time");
    let (Some(n), Some(r), Some(p)) = (n.small(), r.small(), p.small()) else {
        return Err(too_much());
    };
    let product = |values: [u64; 3]| {
        values
            .iter()
            .try_fold(1u128, |total, v| total.checked_mul(u128::from(*v)))
            .unwrap_or(u128::MAX)
    };
    if product([128, n, r]) > locked_box::MAX_MEMORY
        || product([128, r, p]) > locked_box::MAX_MEMORY
        || product([n, r, p]) > locked_box::MAX_WORK
    {
        return Err(too_much());
    }
    let salt = canonical_b64(params.get("salt"), "its passphrase settings are malformed")?;
    Ok((salt, n, r, p))
}

/// Standard, padded base64 written the one canonical way, else damage.
fn canonical_b64(value: Option<&J>, what: &str) -> Opened<Zeroizing<Vec<u8>>> {
    value
        .and_then(J::text)
        .and_then(canonical)
        .ok_or_else(|| damaged(what))
}

/// Strict base64url (a JWK member): unpadded, or with exactly the padding
/// its length needs, written the canonical way.
fn strict_b64url(value: Option<&J>) -> Option<Zeroizing<Vec<u8>>> {
    let value = value?.text()?;
    let text = value.trim_end_matches('=');
    if text.is_empty()
        || !text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return None;
    }
    let need = (4 - text.len() % 4) % 4;
    let padding = value.len() - text.len();
    if (padding != 0 && padding != need) || text.len() % 4 == 1 {
        return None;
    }
    let raw = Zeroizing::new(URL_SAFE_NO_PAD.decode(text).ok()?);
    (*Zeroizing::new(URL_SAFE_NO_PAD.encode(&raw[..])) == text).then_some(raw)
}

/// The stated public key must be the one the private key makes. The answer
/// is the private key's seed.
fn check_ed25519_halves(
    private_jwk: Option<&str>,
    public_jwk: &str,
) -> Opened<Zeroizing<[u8; 32]>> {
    let cannot = || damaged("its Ed25519 key cannot be read");
    let Some(private_jwk) = private_jwk else {
        return Err(cannot());
    };
    // The JWK texts are read as strictly as the file around them, but a
    // repeated member is allowed there.
    let read = |text: &str| match read_json(text, false) {
        Ok((value, _)) => Ok(value),
        Err(p @ (Problem::TooDeep | Problem::TooLong)) => Err(damaged(p.text())),
        Err(_) => Err(cannot()),
    };
    let private = read(private_jwk)?;
    let public = read(public_jwk)?;
    let raw = strict_b64url(private.get("d"))
        .filter(|raw| raw.len() == 32)
        .ok_or_else(cannot)?;
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&raw);
    let x = URL_SAFE_NO_PAD.encode(Ed25519KeyPair::from_seed(&seed).public_key());
    let matches = matches!(public, J::Obj(_))
        && public.get("kty").is_some_and(|v| v.is("OKP"))
        && public.get("crv").is_some_and(|v| v.is("Ed25519"))
        && public.get("x").is_some_and(|v| v.is(&x))
        && private.get("x").is_none_or(|v| v.is(&x));
    if !matches {
        return Err(damaged("its public key does not match its private key"));
    }
    Ok(seed)
}

/// What an encrypted key row is bound to: the DID, the slot, the algorithm
/// and the stated public key, as Python's `json.dumps(..., sort_keys=True,
/// separators=(",", ":"))` writes them.
fn row_binding(did: &str, slot: &str, alg: &str, public_key: &str) -> Vec<u8> {
    let mut out = String::new();
    write_json(
        &members(vec![
            ("alg", plain(alg)),
            ("did", plain(did)),
            ("id", plain(slot)),
            ("public_key", plain(public_key)),
        ]),
        None,
        &mut out,
    );
    out.into_bytes()
}

struct Rows<'a> {
    mldsa: Option<(Vec<u8>, Zeroizing<Vec<u8>>)>,
    slhdsa128: Option<(Vec<u8>, Zeroizing<Vec<u8>>)>,
    other: Vec<&'a J>,
}

/// The further keys of an identity file, each one checked. Rows of kinds
/// this release does not know are kept as they are.
fn read_rows<'a>(
    data: &'a J,
    row_key: Option<&[u8; KEY_LEN]>,
    binding_did: Option<&str>,
) -> Opened<Rows<'a>> {
    let mut found = Rows {
        mldsa: None,
        slhdsa128: None,
        other: Vec::new(),
    };
    let rows = match data.get("keys") {
        None | Some(J::Null) => {
            let version_one = match data.get("v") {
                None => true,
                Some(J::Int(digits)) => digits == "1",
                Some(_) => false,
            };
            if data.has("keys") || !version_one {
                return Err(damaged("its key list is missing"));
            }
            return Ok(found);
        }
        Some(J::Arr(rows)) => rows,
        Some(_) => return Err(damaged("its key list is not a list")),
    };
    let mut unknown: Vec<&J> = Vec::new();
    for row in rows {
        if !matches!(row, J::Obj(_)) {
            return Err(damaged("a key entry is not an object"));
        }
        let (alg, slot, public_key) = (row.get("alg"), row.get("id"), row.get("public_key"));
        let known_alg = mldsa_named(alg).is_some() || alg.is_some_and(|a| a.is(SLHDSA128));
        if !known_row(alg, slot) {
            // A key type this release does not know. Keep it as it is.
            unknown.push(row);
            continue;
        }
        let is_mldsa = !alg.is_some_and(|a| a.is(SLHDSA128));
        let name = match mldsa_named(alg) {
            Some(level) => level.name(),
            None if is_mldsa => "ML-DSA",
            None => SLHDSA128,
        };
        let wanted_slot = if name == SLHDSA128 {
            SLHDSA128_SLOT
        } else {
            MLDSA_SLOT
        };
        let public_key = match public_key.and_then(J::text) {
            Some(text) if known_alg && slot.is_some_and(|s| s.is(wanted_slot)) => text,
            _ => return Err(damaged(&format!("its {name} entry is malformed"))),
        };
        let taken = if is_mldsa {
            found.mldsa.is_some()
        } else {
            found.slhdsa128.is_some()
        };
        if taken {
            let kind = if is_mldsa { "ML-DSA" } else { name };
            return Err(damaged(&format!("it holds two {kind} keys")));
        }
        let cannot = || damaged(&format!("its {name} key cannot be read"));
        let private: Zeroizing<Vec<u8>> = match row_key {
            Some(key) => {
                // A locked file keeps every private key locked: a row that
                // also carries one in the clear has been altered.
                if row.has("private_key") || row.has("private_key_sha256") {
                    return Err(cannot());
                }
                let sealed = row
                    .get("cipher")
                    .filter(|c| matches!(c, J::Obj(_)))
                    .ok_or_else(cannot)?;
                let nonce = canonical_b64(sealed.get("nonce"), "").map_err(|_| cannot())?;
                let text = canonical_b64(sealed.get("ciphertext"), "").map_err(|_| cannot())?;
                let did = binding_did.ok_or_else(cannot)?;
                let bound = row_binding(did, wanted_slot, name, public_key);
                locked_box::open(key, &nonce, &text, &bound).ok_or_else(cannot)?
            }
            None => {
                if row.has("cipher") {
                    return Err(cannot());
                }
                let raw = canonical_b64(row.get("private_key"), "").map_err(|_| cannot())?;
                let digest = hex(&Sha256::digest(&raw[..]));
                let stated = row
                    .get("private_key_sha256")
                    .and_then(J::text)
                    .ok_or_else(cannot)?;
                if !stated.is_ascii() || stated.to_ascii_lowercase() != digest {
                    return Err(cannot());
                }
                raw
            }
        };
        let public = check_stored_key(name, public_key, &private)?;
        if is_mldsa {
            found.mldsa = Some((public, private));
        } else {
            found.slhdsa128 = Some((public, private));
        }
    }
    found.other = unknown;
    Ok(found)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A saved key must be whole, and its two halves must belong together. The
/// answer is its public half.
fn check_stored_key(alg: &str, public_key: &str, private: &[u8]) -> Opened<Vec<u8>> {
    let said = |what: &str| Refusal::Damaged(format!("saved {alg} {what}"));
    let (decoded_alg, public) =
        crate::proof_json::multikey_decode(public_key).map_err(|e| match e {
            // An ML-DSA key in the retired base58btc form is named plainly.
            CoreError::Json(t) if t == crate::multikey::REASON_PQ_KEY_NOT_BASE64URL => {
                Refusal::Damaged(format!("saved {alg} public key: {t}"))
            }
            _ => said("public key is not a Multikey"),
        })?;
    let level = crate::pq::MlDsaLevel::of_name(alg);
    let (public_len, secret_len) = match level {
        Some(level) => (level.public_len(), level.secret_len()),
        None => (SLHDSA128_PUBLIC_LEN, SLHDSA128_SECRET_LEN),
    };
    if decoded_alg != alg || public.len() != public_len {
        return Err(said(&format!("public key is not an {alg} key")));
    }
    if private.len() != secret_len {
        return Err(said("private key is the wrong size"));
    }
    let belong = if level.is_some() {
        crate::mldsa_check::mldsa_keys_match(&public, private)
    } else {
        crate::slh::SlhDsa128KeyPair::from_secret(private)
            .is_ok_and(|pair| pair.public_key()[..] == public[..])
    };
    if !belong {
        return Err(said("public key does not match its private key"));
    }
    Ok(public)
}

// ---------------------------------------------------------------------------
// Sealing an identity
// ---------------------------------------------------------------------------

fn fresh<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    crate::random::fill(&mut bytes)
        .map_err(|e| CoreError::Crypto(format!("no random bytes: {e}")))?;
    Ok(bytes)
}

/// The two JWK texts of an Ed25519 key, written as the reference writes
/// them (members sorted, no spaces).
fn ed25519_jwks(seed: &[u8; 32], public: &[u8; 32]) -> (Zeroizing<String>, String) {
    let d = Zeroizing::new(URL_SAFE_NO_PAD.encode(seed));
    let x = URL_SAFE_NO_PAD.encode(public);
    // Sized up front, so no grown buffer is left holding the key.
    let mut private = Zeroizing::new(String::with_capacity(160));
    for part in [
        "{\"crv\":\"Ed25519\",\"d\":\"",
        d.as_str(),
        "\",\"kty\":\"OKP\",\"x\":\"",
        &x,
        "\"}",
    ] {
        private.push_str(part);
    }
    (
        private,
        format!("{{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"{x}\"}}"),
    )
}

fn sealed_box(nonce: &[u8; NONCE_LEN], sealed: &[u8]) -> J {
    members(vec![
        ("algo", plain("chacha20-poly1305")),
        ("nonce", plain(&STANDARD.encode(nonce))),
        ("ciphertext", plain(&STANDARD.encode(sealed))),
    ])
}

#[cfg(feature = "identity-store")]
/// The text of an identity file with no passphrase, as the reference writes
/// it: the private keys are in the clear.
pub(crate) fn plain_text(keys: &Keys) -> Result<Zeroizing<String>> {
    let (private_jwk, public_jwk) = ed25519_jwks(&keys.seed, &keys.public);
    let mut list: Vec<J> = Vec::new();
    for (alg, slot, found) in [
        (None, MLDSA_SLOT, keys.mldsa.as_ref()),
        (Some(SLHDSA128), SLHDSA128_SLOT, keys.slhdsa128.as_ref()),
    ] {
        let Some((public, secret)) = found else {
            continue;
        };
        let alg = alg.unwrap_or_else(|| mldsa_name_of(public));
        let public_key = if alg != SLHDSA128 {
            crate::multikey::encode_mldsa_public(public)?
        } else {
            crate::multikey::encode_slhdsa128_public(public)?
        };
        list.push(members(vec![
            ("id", plain(slot)),
            ("alg", plain(alg)),
            ("public_key", plain(&public_key)),
            ("private_key", plain(&STANDARD.encode(&secret[..]))),
            (
                "private_key_sha256",
                plain(&hex(&Sha256::digest(&secret[..]))),
            ),
        ]));
    }
    list.extend(keys.other.iter().map(from_value));
    let mut file = vec![
        ("v", J::Int(if list.is_empty() { "1" } else { "2" }.into())),
        ("id", plain(&keys.did)),
        ("algo", plain("Ed25519")),
        ("public_key", plain(&public_jwk)),
        ("encrypted", J::Bool(false)),
        ("private_key", plain(&private_jwk)),
    ];
    if !list.is_empty() {
        file.push(("keys", J::Arr(list)));
    }
    let mut text = Zeroizing::new(String::new());
    write_json(&members(file), Some(2), &mut text);
    Ok(text)
}

#[cfg(feature = "identity-store")]
/// [`seal_keys`], for the host module that writes the file.
pub(crate) fn sealed_text(keys: &Keys, passphrase: &str) -> Result<Zeroizing<String>> {
    seal_keys(keys, passphrase)
}

#[cfg(feature = "identity-store")]
/// The text of an identity file locked with `lock`, a random key the OS
/// vault keeps. `params` say where the vault keeps it (`os_vault.rs`).
pub(crate) fn vault_sealed_text(
    keys: &Keys,
    lock: &[u8; KEY_LEN],
    params: &Value,
) -> Result<Zeroizing<String>> {
    let kdf = members(vec![
        ("algo", plain("os-vault")),
        ("params", from_value(params)),
    ]);
    seal_with(keys, lock, kdf, None)
}

/// The text of a locked identity file, as the reference writes it.
fn seal_keys(keys: &Keys, passphrase: &str) -> Result<Zeroizing<String>> {
    let fail = || CoreError::Crypto("the identity could not be locked".into());
    let salt: [u8; SALT_LEN] = fresh()?;
    let key = locked_box::passphrase_key(passphrase.as_bytes(), &salt, SEAL_N, SEAL_R, SEAL_P)
        .ok_or_else(fail)?;
    let kdf = members(vec![
        ("algo", plain("scrypt")),
        (
            "params",
            members(vec![
                ("n", J::Int(SEAL_N.to_string())),
                ("r", J::Int(SEAL_R.to_string())),
                ("p", J::Int(SEAL_P.to_string())),
                ("salt", plain(&STANDARD.encode(salt))),
            ]),
        ),
    ]);
    seal_with(keys, &key, kdf, Some(passphrase))
}

/// The text of an identity file locked with `key`, whose `kdf` member says
/// how the key is found again.
fn seal_with(
    keys: &Keys,
    key: &[u8; KEY_LEN],
    kdf: J,
    passphrase: Option<&str>,
) -> Result<Zeroizing<String>> {
    let fail = || CoreError::Crypto("the identity could not be locked".into());
    let rows: Vec<(&str, &str, Vec<u8>, &[u8])> = [
        keys.mldsa.as_ref().map(|(public, secret)| {
            (
                mldsa_name_of(public),
                MLDSA_SLOT,
                public.clone(),
                &secret[..],
            )
        }),
        keys.slhdsa128
            .as_ref()
            .map(|(public, secret)| (SLHDSA128, SLHDSA128_SLOT, public.clone(), &secret[..])),
    ]
    .into_iter()
    .flatten()
    .collect();
    // A fresh nonce for every sealed key, and never the same one twice in
    // one file.
    let mut nonces: Vec<[u8; NONCE_LEN]> = Vec::new();
    while nonces.len() < rows.len() + 1 {
        let nonce: [u8; NONCE_LEN] = fresh()?;
        if !nonces.contains(&nonce) {
            nonces.push(nonce);
        }
    }
    let (private_jwk, public_jwk) = ed25519_jwks(&keys.seed, &keys.public);
    let main = locked_box::seal(key, &nonces[0], private_jwk.as_bytes(), b"").ok_or_else(fail)?;
    let mut list: Vec<J> = Vec::new();
    for ((alg, slot, public, secret), nonce) in rows.iter().zip(&nonces[1..]) {
        let public_key = if *alg != SLHDSA128 {
            crate::multikey::encode_mldsa_public(public)?
        } else {
            crate::multikey::encode_slhdsa128_public(public)?
        };
        let bound = row_binding(&keys.did, slot, alg, &public_key);
        let sealed = locked_box::seal(key, nonce, secret, &bound).ok_or_else(fail)?;
        list.push(members(vec![
            ("id", plain(slot)),
            ("alg", plain(alg)),
            ("public_key", plain(&public_key)),
            ("cipher", sealed_box(nonce, &sealed)),
        ]));
    }
    list.extend(keys.other.iter().map(from_value));
    let mut file = vec![
        ("v", J::Int(if list.is_empty() { "1" } else { "2" }.into())),
        ("id", plain(&keys.did)),
        ("algo", plain("Ed25519")),
        ("public_key", plain(&public_jwk)),
        ("encrypted", J::Bool(true)),
        ("kdf", kdf),
        ("cipher", sealed_box(&nonces[0], &main)),
    ];
    if !list.is_empty() {
        file.push(("keys", J::Arr(list)));
    }
    let mut text = Zeroizing::new(String::new());
    write_json(&members(file), Some(2), &mut text);
    // What was written must open again to the same keys.
    let opened = read_json(&text, true)
        .ok()
        .filter(|(_, lone)| !lone)
        .and_then(|(data, _)| open_data(&data, &keys.did, passphrase, Some(key)).ok());
    match opened {
        Some((again, true)) if same_keys(&again, keys) => Ok(text),
        _ => Err(fail()),
    }
}

// ---------------------------------------------------------------------------
// Key files
// ---------------------------------------------------------------------------

const KEY_FILE_TOP: &[&str] = &["@context", "id", "verificationMethod"];

/// Whether a member name is short and plain enough to repeat in an error.
/// Any other name is not repeated: it may be a key pasted in the wrong
/// place, and errors end up in logs.
fn plain_name(name: &Text) -> bool {
    let Text::Plain(name) = name else {
        return false;
    };
    (1..=20).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'@')
}

const KEY_FILE_METHOD: &[&str] = &[
    "id",
    "type",
    "controller",
    "publicKeyMultibase",
    "secretKeyMultibase",
];

/// A refusal's words without the kind the core puts in front.
fn core_words(error: CoreError) -> String {
    match error {
        CoreError::Json(text) | CoreError::Crypto(text) | CoreError::InvalidMultikey(text) => text,
        other => other.to_string(),
    }
}

/// The first member, in Python's sorted order, that `allowed` does not hold.
fn first_unknown<'a>(members: &'a [(Text, J)], allowed: &[&str]) -> Option<&'a Text> {
    members
        .iter()
        .map(|(name, _)| name)
        .filter(|name| !matches!(name, Text::Plain(n) if allowed.contains(&n.as_str())))
        .min_by(|a, b| units_of(a).cmp(&units_of(b)))
}

fn units_of(text: &Text) -> Vec<u32> {
    match text {
        Text::Plain(t) => t.chars().map(u32::from).collect(),
        Text::Odd(units) => units.iter().map(|u| u32::from(*u)).collect(),
    }
}

fn repr(text: &Text) -> String {
    match text {
        Text::Plain(t) => py_repr_str(t),
        Text::Odd(units) => py_repr_str(&String::from_utf16_lossy(units)),
    }
}

/// Read a `secretKeyMultibase` value with the reference's refusals. A value
/// that is not a string reads as no value.
fn decode_secret(
    value: Option<&J>,
) -> core::result::Result<(&'static str, Zeroizing<Vec<u8>>), String> {
    let Some(text) = value.and_then(J::text) else {
        return crate::proof_json::secret_multikey_decode(None).map_err(core_words);
    };
    let mut copy = Value::String(text.to_string());
    let read = crate::proof_json::secret_multikey_decode(Some(&copy));
    crate::jcs::wipe_strings(&mut copy);
    read.map_err(core_words)
}

/// Read and check the text of a key file (`keyfile.loads`).
fn read_key_file(text: &str) -> core::result::Result<Keys, String> {
    if text.len() > MAX_FILE_BYTES {
        return Err("the key file is damaged: identity file is damaged: it is too large".into());
    }
    let (data, lone) = read_json(text, true)
        .map_err(|p| format!("the key file is not valid JSON: {}", p.text()))?;
    let J::Obj(top) = &data else {
        return Err("the key file must be a JSON object".into());
    };
    if lone {
        return Err(
            "the key file is not valid JSON: it holds text that is not valid Unicode".into(),
        );
    }
    if !data.has("verificationMethod")
        && ["kty", "d", "private_key", "public_key", "encrypted"]
            .iter()
            .any(|n| data.has(n))
    {
        return Err(OLDER_FORMAT.into());
    }
    if let Some(name) = first_unknown(top, KEY_FILE_TOP) {
        return Err(match plain_name(name) {
            true => format!("the key file has an unknown member {}", repr(name)),
            false => format!(
                "the key file has a member it does not know. It takes: {}",
                KEY_FILE_TOP.join(", ")
            ),
        });
    }
    let did = match data.get("id").and_then(J::text) {
        Some(did) if did.starts_with("did:") => did.to_string(),
        _ => return Err("the key file must name its identity: \"id\" is a DID".into()),
    };
    let methods = match data.get("verificationMethod") {
        Some(J::Arr(methods)) if !methods.is_empty() => methods,
        _ => {
            return Err(
                "the key file's \"verificationMethod\" must be a list of Multikey objects".into(),
            )
        }
    };
    let mut seed: Option<Zeroizing<[u8; 32]>> = None;
    let mut mldsa: Option<(Vec<u8>, Zeroizing<Vec<u8>>)> = None;
    let mut slhdsa128: Option<(Vec<u8>, Zeroizing<Vec<u8>>)> = None;
    for (index, method) in methods.iter().enumerate() {
        read_method(&did, method, &mut seed, &mut mldsa, &mut slhdsa128)
            .map_err(|e| format!("key {} of the key file: {e}", index + 1))?;
    }
    let Some(seed) = seed else {
        return Err("the key file holds no Ed25519 key (#key-1)".into());
    };
    let public = Ed25519KeyPair::from_seed(&seed).public_key();
    if did.starts_with("did:key:") && did_key_of(&public).ok().as_deref() != Some(&did) {
        return Err("the key file names the did:key of another key".into());
    }
    Ok(Keys {
        did,
        seed,
        public,
        mldsa,
        slhdsa128,
        other: Vec::new(),
    })
}

/// One verification method of a key file.
fn read_method(
    did: &str,
    method: &J,
    seed: &mut Option<Zeroizing<[u8; 32]>>,
    mldsa: &mut Option<(Vec<u8>, Zeroizing<Vec<u8>>)>,
    slhdsa128: &mut Option<(Vec<u8>, Zeroizing<Vec<u8>>)>,
) -> core::result::Result<(), String> {
    let J::Obj(fields) = method else {
        return Err("it is not an object".into());
    };
    if let Some(name) = first_unknown(fields, KEY_FILE_METHOD) {
        return Err(match plain_name(name) {
            true => format!("unknown member {}", repr(name)),
            false => format!(
                "it has a member it does not know. A key takes: {}",
                KEY_FILE_METHOD.join(", ")
            ),
        });
    }
    if !method.get("type").is_some_and(|t| t.is("Multikey")) {
        return Err("its \"type\" must be \"Multikey\"".into());
    }
    // The DID is said only when it is short and plain: errors end up in
    // logs, and a key may have been pasted in the wrong place.
    let named = |slot: Option<&str>| match (crate::decision::showable_did(did), slot) {
        (true, None) => did.to_string(),
        (true, Some(slot)) => format!("{did}#{slot}"),
        (false, None) => "the key file's DID".to_string(),
        (false, Some(slot)) => format!("the key file's DID with #{slot} after it"),
    };
    if !method.get("controller").is_some_and(|c| c.is(did)) {
        return Err(format!("its controller is not {}", named(None)));
    }
    let (algorithm, raw) = decode_secret(method.get("secretKeyMultibase"))?;
    let slh = algorithm == SLHDSA128;
    if slh && slhdsa128.is_some() {
        return Err("the key file holds two SLH-DSA keys".into());
    }
    let id_is = |slot: &str| {
        method
            .get("id")
            .is_some_and(|i| i.is(&format!("{did}#{slot}")))
    };
    let stated = method.get("publicKeyMultibase");
    let mismatch = || "its publicKeyMultibase does not match its secret key".to_string();
    if slh {
        if !id_is("key-3") {
            return Err(format!(
                "the SLH-DSA key's id must be {}",
                named(Some("key-3"))
            ));
        }
        let pair = crate::slh::SlhDsa128KeyPair::from_secret(&raw)
            .map_err(|_| "its secret key does not hold its own public key".to_string())?;
        let public = pair.public_key().to_vec();
        let expected = crate::multikey::encode_slhdsa128_public(&public).map_err(core_words)?;
        if !stated.is_some_and(|s| s.is(&expected)) {
            return Err(mismatch());
        }
        *slhdsa128 = Some((public, raw));
        return Ok(());
    }
    if algorithm == "Ed25519" {
        if seed.is_some() {
            return Err("the key file holds two Ed25519 keys".into());
        }
        if !id_is("key-1") {
            return Err(format!(
                "the Ed25519 key's id must be {}",
                named(Some("key-1"))
            ));
        }
        let mut bytes = Zeroizing::new([0u8; 32]);
        if raw.len() != 32 {
            return Err(mismatch());
        }
        bytes.copy_from_slice(&raw);
        let public = Ed25519KeyPair::from_seed(&bytes).public_key();
        let expected = crate::multikey::encode_ed25519_public(&public).map_err(core_words)?;
        if !stated.is_some_and(|s| s.is(&expected)) {
            return Err(mismatch());
        }
        *seed = Some(bytes);
        return Ok(());
    }
    if mldsa.is_some() {
        return Err("the key file holds two ML-DSA keys".into());
    }
    if !id_is("key-2") {
        return Err(format!(
            "the ML-DSA key's id must be {}",
            named(Some("key-2"))
        ));
    }
    let decoded = stated
        .and_then(J::text)
        .map(crate::proof_json::multikey_decode);
    if let Some(Err(CoreError::Json(t))) = &decoded {
        if t == crate::multikey::REASON_PQ_KEY_NOT_BASE64URL {
            return Err(t.clone());
        }
    }
    let (public_alg, public) = decoded.and_then(|d| d.ok()).unwrap_or(("", Vec::new()));
    // The public half names the same level as the secret half.
    if public_alg != algorithm || !crate::mldsa_check::mldsa_keys_match(&public, &raw) {
        return Err(mismatch());
    }
    *mldsa = Some((public, raw));
    Ok(())
}

/// The text of a key file for these keys (`keyfile.dumps`). It holds
/// private keys.
fn write_key_file(keys: &Keys) -> Result<Zeroizing<String>> {
    if !keys.did.starts_with("did:") {
        return Err(keys_error("a key file names its identity with a DID"));
    }
    let did = &keys.did;
    let secret = |alg: &str, raw: &[u8]| -> Result<J> {
        let text = crate::proof_json::secret_multikey_encode(alg, raw)?;
        Ok(plain(text.as_str()))
    };
    let method = |slot: &str, public: String, secret: J| {
        members(vec![
            ("id", plain(&format!("{did}#{slot}"))),
            ("type", plain("Multikey")),
            ("controller", plain(did)),
            ("publicKeyMultibase", plain(&public)),
            ("secretKeyMultibase", secret),
        ])
    };
    let mut methods = vec![method(
        "key-1",
        crate::multikey::encode_ed25519_public(&keys.public)?,
        secret("Ed25519", &keys.seed[..])?,
    )];
    if let Some((public, raw)) = &keys.mldsa {
        methods.push(method(
            "key-2",
            crate::multikey::encode_mldsa_public(public)?,
            secret(mldsa_name_of(public), raw)?,
        ));
    }
    if let Some((public, raw)) = &keys.slhdsa128 {
        methods.push(method(
            "key-3",
            crate::multikey::encode_slhdsa128_public(public)?,
            secret(SLHDSA128, raw)?,
        ));
    }
    // Sized up front, so no grown buffer is left holding a key: the keys
    // take under 8 KiB, and the DID is written ten times, each character as
    // at most six.
    let mut text = Zeroizing::new(String::with_capacity(16 * 1024 + 60 * did.len()));
    write_json(
        &members(vec![
            ("id", plain(did)),
            ("verificationMethod", J::Arr(methods)),
        ]),
        Some(2),
        &mut text,
    );
    text.push('\n');
    Ok(text)
}

// ---------------------------------------------------------------------------
// The rules
// ---------------------------------------------------------------------------

fn text_member<'a>(members: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    match members.get(name) {
        Some(Value::String(text)) => Ok(text),
        _ => Err(CoreError::Json(format!("\"{name}\" must be a string"))),
    }
}

/// The file name an identity is saved under: every character outside
/// letters, digits, ".", "_" and "-" becomes "-", and dots at either end
/// go.
fn file_name(did: &str) -> Result<String> {
    let safe: String = did
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let safe = safe.trim_matches('.');
    if safe.is_empty() {
        return Err(CoreError::Json(format!(
            "DID does not yield a safe filename: {}",
            py_repr_str(did)
        )));
    }
    Ok(format!("{safe}.json"))
}

/// `{"did"}` to `{"name"}`, such as `did-web-agent.example.json`.
pub(crate) fn file_name_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "did"])?;
    Ok(json!({"name": file_name(text_member(members, "did")?)?}))
}

/// `{"textB64", "did", "passphrase"}` to `{"keys", "locked"}`, or to
/// `{"problem": {"kind", "text"}}`. A file that names another DID is
/// refused.
pub(crate) fn open_file_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "textB64", "did", "passphrase"])?;
    let did = text_member(members, "did")?;
    let passphrase = match members.get("passphrase") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(text.as_str()),
        Some(_) => {
            return Err(CoreError::Json(
                "\"passphrase\" must be a string or null".into(),
            ))
        }
    };
    let encoded = text_member(members, "textB64")?;
    // Base64 of more than 1 MiB is a file too large to read.
    if encoded.len() > 4 * MAX_FILE_BYTES.div_ceil(3) + 4 {
        return Ok(damaged("it is too large").answer());
    }
    let raw = canonical(encoded)
        .ok_or_else(|| CoreError::Json("\"textB64\" must be standard base64".into()))?;
    Ok(match open_bytes(&raw, did, passphrase) {
        Ok((keys, locked)) => {
            let mut answer = answer_with("keys", keys_to_json(&keys));
            answer["locked"] = Value::Bool(locked);
            answer
        }
        Err(refusal) => refusal.answer(),
    })
}

/// `{"keys", "passphrase"}` to `{"text"}`. The salt and the nonces are made
/// here, and no caller can give one.
pub(crate) fn seal_file_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "keys", "passphrase"])?;
    let passphrase = match members.get("passphrase") {
        Some(Value::String(text)) if !text.is_empty() => text,
        _ => {
            return Err(CoreError::Json(
                "\"passphrase\" must be a passphrase: an identity file is saved locked".into(),
            ))
        }
    };
    let keys = keys_from_json(members.get("keys").unwrap_or(&Value::Null))?;
    let mut text = seal_keys(&keys, passphrase)?;
    Ok(answer_with(
        "text",
        Value::String(core::mem::take(&mut *text)),
    ))
}

/// `{"textB64"}` to `{"keys"}`. The file comes as base64, as for
/// `openFile`: base64 holds no escapes, so reading the request makes no
/// copy of the secret keys in it.
pub(crate) fn read_key_file_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "textB64"])?;
    let encoded = text_member(members, "textB64")?;
    if encoded.len() > 4 * MAX_FILE_BYTES.div_ceil(3) + 4 {
        return Err(CoreError::Json(
            "the key file is damaged: identity file is damaged: it is too large".into(),
        ));
    }
    let raw = canonical(encoded)
        .ok_or_else(|| CoreError::Json("\"textB64\" must be standard base64".into()))?;
    let text = core::str::from_utf8(&raw).map_err(|_| {
        CoreError::Json(
            "the key file is not valid JSON: it holds text that is not valid Unicode".into(),
        )
    })?;
    let keys = read_key_file(text).map_err(CoreError::Json)?;
    Ok(answer_with("keys", keys_to_json(&keys)))
}

/// `{"keys"}` to `{"text"}`.
pub(crate) fn write_key_file_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "keys"])?;
    let given = members.get("keys").unwrap_or(&Value::Null);
    // The key file's own words first, as the reference checks the DID there.
    if given["did"]
        .as_str()
        .is_some_and(|did| !did.starts_with("did:"))
    {
        return Err(keys_error("a key file names its identity with a DID"));
    }
    let keys = keys_from_json(given)?;
    let mut text = write_key_file(&keys)?;
    Ok(answer_with(
        "text",
        Value::String(core::mem::take(&mut *text)),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> core::result::Result<J, Problem> {
        read_json(text, true).map(|(value, _)| value)
    }

    fn dumps(value: &J, indent: Option<usize>) -> String {
        let mut out = String::new();
        write_json(value, indent, &mut out);
        out
    }

    #[test]
    fn json_is_read_as_python_reads_it() {
        let refused: [(&str, Problem); 22] = [
            ("\u{feff}{}", Problem::NotJson),
            ("NaN", Problem::NotJson),
            ("[Infinity]", Problem::NotJson),
            ("[-Infinity]", Problem::NotJson),
            ("[1,]", Problem::NotJson),
            ("{\"a\":1,}", Problem::NotJson),
            ("[01]", Problem::NotJson),
            ("[1.]", Problem::NotJson),
            ("[.5]", Problem::NotJson),
            ("[1e]", Problem::NotJson),
            ("[-]", Problem::NotJson),
            ("[+1]", Problem::NotJson),
            ("\"a\u{1}b\"", Problem::NotJson),
            ("\"\\x41\"", Problem::NotJson),
            ("\"\\u12g4\"", Problem::NotJson),
            ("\"\\ud800\\u12g4\"", Problem::NotJson),
            ("{\"a\":1} x", Problem::NotJson),
            ("{\"a\":1,\"a\":1}", Problem::Repeats),
            // NaN is met before the object with the repeat closes.
            ("{\"a\":1,\"a\":2,\"b\":NaN}", Problem::NotJson),
            // The inner object closes first.
            ("{\"a\":{\"x\":1,\"x\":2},\"b\":NaN}", Problem::Repeats),
            ("[1, 2, 3, NaN, {\"a\": 1, \"a\": 2}]", Problem::NotJson),
            ("[{\"a\": 1, \"a\": 2}, NaN]", Problem::Repeats),
        ];
        for (text, problem) in refused {
            assert_eq!(read(text).err(), Some(problem), "{text:?}");
        }
        let long = format!("[{}]", "9".repeat(4301));
        assert_eq!(read(&long).err(), Some(Problem::TooLong));
        assert!(read(&format!("[-{}]", "9".repeat(4300))).is_ok());
        // Long digits in a float are no whole number.
        assert!(read(&format!("[{}.5]", "9".repeat(5000))).is_ok());
        let deep = format!("{}{}", "[".repeat(65), "]".repeat(65));
        assert_eq!(read(&deep).err(), Some(Problem::TooDeep));
        assert!(read(&format!("{}{}", "[".repeat(64), "]".repeat(64))).is_ok());

        let (value, lone) = read_json(
            "{\"a\" : [ -0, 1E5, 1e400, \"\\ud83d\\ude00\\u00e9\" ] }",
            true,
        )
        .unwrap();
        assert!(!lone);
        let J::Arr(items) = value.get("a").unwrap() else {
            panic!()
        };
        assert!(matches!(&items[0], J::Int(d) if d == "0"));
        assert!(matches!(&items[1], J::Float(f) if *f == 100000.0));
        assert!(matches!(&items[2], J::Float(f) if f.is_infinite()));
        assert!(items[3].is("\u{1f600}\u{e9}"));
        // A lone surrogate is read, and said.
        let (value, lone) = read_json("[\"\\ud83d\\u0041\", \"\\udc00\"]", true).unwrap();
        assert!(lone);
        assert_eq!(dumps(&value, None), "[\"\\ud83dA\",\"\\udc00\"]");
        // Two names that differ only in their lone surrogate are two names.
        assert!(read("{\"x\\ud800\":1,\"x\\udc00\":2}").is_ok());
        // Without the repeat rule the last value counts, as in a dict.
        let (value, _) = read_json("{\"d\":\"a\",\"x\":1,\"d\":\"b\"}", false).unwrap();
        assert!(value.get("d").unwrap().is("b"));
    }

    #[test]
    fn json_is_written_as_python_writes_it() {
        let (value, _) = read_json(
            "{\"a\":[1,{}],\"b\":[],\"c\":{\"d\":\"\\u007f\\u2028\\ud83d\\ude00\\u00e9\\\"\\\\\\n\\b\\f\\u0001/\"},\"e\":-0.0,\"f\":true,\"g\":null}",
            true,
        )
        .unwrap();
        assert_eq!(
            dumps(&value, Some(2)),
            "{\n  \"a\": [\n    1,\n    {}\n  ],\n  \"b\": [],\n  \"c\": {\n    \"d\": \"\\u007f\\u2028\\ud83d\\ude00\\u00e9\\\"\\\\\\n\\b\\f\\u0001/\"\n  },\n  \"e\": -0.0,\n  \"f\": true,\n  \"g\": null\n}"
        );
        assert_eq!(
            row_binding("did:web:caf\u{e9}", "#key-2", "ML-DSA-44", "z1"),
            b"{\"alg\":\"ML-DSA-44\",\"did\":\"did:web:caf\\u00e9\",\"id\":\"#key-2\",\"public_key\":\"z1\"}"
        );
    }

    #[test]
    fn floats_are_written_as_python_repr_writes_them() {
        let cases: [(f64, &str); 16] = [
            (1e16, "1e+16"),
            (1e15, "1000000000000000.0"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (1.5e-7, "1.5e-07"),
            (123456789012345678.0, "1.2345678901234568e+17"),
            (2.0, "2.0"),
            (-0.0, "-0.0"),
            (0.0, "0.0"),
            (1e22, "1e+22"),
            (5e-324, "5e-324"),
            (1.7976931348623157e308, "1.7976931348623157e+308"),
            (0.1, "0.1"),
            (1.0 / 3.0, "0.3333333333333333"),
            (-123.456, "-123.456"),
            (f64::INFINITY, "Infinity"),
        ];
        for (number, text) in cases {
            assert_eq!(py_float(number), text);
        }
    }

    #[test]
    fn whole_numbers_of_any_size() {
        let big = Whole::read(&(1u128 << 100).to_string());
        assert!(big.power_of_two());
        assert_eq!(big.bits(), 101);
        assert_eq!(big.small(), None);
        let odd = Whole::read(&((1u128 << 53) + 1).to_string());
        assert!(!odd.power_of_two());
        assert_eq!(Whole::read("16384").small(), Some(16384));
        assert!(!Whole::read("-16384").positive());
        assert!(!Whole::read("0").positive());
        assert!(!Whole::read("-0").negative);
        assert_eq!(Whole::read(&u64::MAX.to_string()).small(), Some(u64::MAX));
    }

    // ---- The keystore cases the Python reference judged ----

    fn fixtures() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../packages/sdk-ts/tests/fixtures/keystore")
    }

    fn fixture(name: &str) -> J {
        let text = std::fs::read_to_string(fixtures().join(name)).unwrap();
        read(&text).unwrap()
    }

    /// The parent of the last step of `path`, to change it.
    fn walk<'a>(data: &'a mut J, path: &[J]) -> (&'a mut J, J) {
        let mut at = data;
        for step in &path[..path.len() - 1] {
            at = child(at, step);
        }
        (at, path[path.len() - 1].clone())
    }

    fn child<'a>(at: &'a mut J, step: &J) -> &'a mut J {
        match (at, step) {
            (J::Obj(members), J::Str(name)) => members
                .iter_mut()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v)
                .unwrap(),
            (J::Arr(items), J::Int(index)) => &mut items[index.parse::<usize>().unwrap()],
            _ => panic!("no such step"),
        }
    }

    fn set(parent: &mut J, step: &J, value: J) {
        match (parent, step) {
            (J::Obj(members), J::Str(name)) => match members.iter_mut().find(|(k, _)| k == name) {
                Some((_, v)) => *v = value,
                None => members.push((name.clone(), value)),
            },
            (J::Arr(items), J::Int(index)) => items[index.parse::<usize>().unwrap()] = value,
            _ => panic!("no such step"),
        }
    }

    fn remove(parent: &mut J, step: &J) {
        let J::Obj(members) = parent else { panic!() };
        let J::Str(name) = step else { panic!() };
        members.retain(|(k, _)| k != name);
    }

    fn string_of(value: &J) -> String {
        value.text().unwrap().to_string()
    }

    fn number(value: &J) -> usize {
        match value {
            J::Int(d) => d.parse().unwrap(),
            _ => panic!("not a number"),
        }
    }

    const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    fn next_letter(alphabet: &str, c: char) -> char {
        alphabet.chars().nth(alphabet.find(c).unwrap() + 1).unwrap()
    }

    /// `apply_ops` of `make_python_fixtures.py`: the changed file's bytes.
    fn apply_ops(mut data: J, ops: &J) -> Vec<u8> {
        let mut prefix = String::new();
        let mut replacements: Vec<(String, String)> = Vec::new();
        let J::Arr(ops) = ops else { panic!() };
        for op in ops {
            let J::Arr(op) = op else { panic!() };
            let kind = string_of(&op[0]);
            let path = || match &op[1] {
                J::Arr(path) => path.clone(),
                _ => panic!(),
            };
            match kind.as_str() {
                "raw" => return string_of(&op[1]).into_bytes(),
                "raw_b64" => return STANDARD.decode(string_of(&op[1])).unwrap(),
                "prefix" => prefix = string_of(&op[1]),
                "text_replace" => replacements.push((string_of(&op[1]), string_of(&op[2]))),
                "non_canonical" => {
                    let (parent, last) = walk(&mut data, &path());
                    let text = string_of(child(parent, &last));
                    let body = text.trim_end_matches('=');
                    let last_char = body.chars().last().unwrap();
                    let changed = format!(
                        "{}{}{}",
                        &body[..body.len() - 1],
                        next_letter(ALPHABET, last_char),
                        &text[body.len()..]
                    );
                    set(parent, &last, plain(&changed));
                }
                "jwk_append" | "jwk_nudge" | "set_jwk" => {
                    let (parent, last) = walk(&mut data, &path());
                    let (mut jwk, _) = read_json(&string_of(child(parent, &last)), false).unwrap();
                    let member = op[2].clone();
                    if kind == "set_jwk" {
                        if op.len() > 3 {
                            set(&mut jwk, &member, op[3].clone());
                        } else {
                            remove(&mut jwk, &member);
                        }
                    } else {
                        let text = string_of(child(&mut jwk, &member));
                        let changed = if kind == "jwk_append" {
                            format!("{text}{}", string_of(&op[3]))
                        } else {
                            let url = ALPHABET.replace('+', "-").replace('/', "_");
                            let last_char = text.chars().last().unwrap();
                            format!(
                                "{}{}",
                                &text[..text.len() - 1],
                                next_letter(&url, last_char)
                            )
                        };
                        set(&mut jwk, &member, plain(&changed));
                    }
                    set(parent, &last, plain(&dumps(&jwk, None)));
                }
                "set" => {
                    let (parent, last) = walk(&mut data, &path());
                    set(parent, &last, op[2].clone());
                }
                "delete" => {
                    let (parent, last) = walk(&mut data, &path());
                    remove(parent, &last);
                }
                "append_copy" | "insert" => {
                    let (parent, last) = walk(&mut data, &path());
                    let J::Arr(items) = child(parent, &last) else {
                        panic!()
                    };
                    if kind == "insert" {
                        items.insert(number(&op[2]), op[3].clone());
                    } else {
                        let copy = items[number(&op[2])].clone();
                        items.push(copy);
                    }
                }
                "flip_byte" | "drop_bytes" => {
                    let (parent, last) = walk(&mut data, &path());
                    let mut raw = STANDARD.decode(string_of(child(parent, &last))).unwrap();
                    if kind == "flip_byte" {
                        raw[number(&op[2])] ^= 1;
                    } else {
                        raw.truncate(raw.len() - number(&op[2]));
                    }
                    set(parent, &last, plain(&STANDARD.encode(raw)));
                }
                "chop" | "insert_text" | "upper" => {
                    let (parent, last) = walk(&mut data, &path());
                    let text = string_of(child(parent, &last));
                    let changed = match kind.as_str() {
                        "chop" => text[..text.len() - number(&op[2])].to_string(),
                        "upper" => text.to_uppercase(),
                        _ => {
                            let at = number(&op[2]).min(text.len());
                            format!("{}{}{}", &text[..at], string_of(&op[3]), &text[at..])
                        }
                    };
                    set(parent, &last, plain(&changed));
                }
                "fix_digest" => {
                    let row = child(child(&mut data, &plain("keys")), &J::Int("0".into()));
                    let raw = STANDARD
                        .decode(string_of(row.get("private_key").unwrap()))
                        .unwrap();
                    set(
                        row,
                        &plain("private_key_sha256"),
                        plain(&hex(&Sha256::digest(&raw))),
                    );
                }
                other => panic!("unknown op {other}"),
            }
        }
        let mut text = dumps(&data, Some(2));
        for (old, new) in replacements {
            assert!(text.contains(&old), "{old}");
            text = text.replacen(&old, &new, 1);
        }
        format!("{prefix}{text}").into_bytes()
    }

    #[test]
    fn every_python_keystore_case_gets_the_same_answer() {
        let cases = fixture("tamper-cases.json");
        let identity = fixture("python-identity.json");
        let passphrase = string_of(identity.get("passphrase").unwrap());
        let main = identity.get("main").unwrap();
        let did = string_of(main.get("did").unwrap());
        let J::Arr(cases) = cases else { panic!() };
        assert_eq!(cases.len(), 175);
        let (mut ok, mut refused) = (0, 0);
        for case in &cases {
            let name = string_of(case.get("name").unwrap());
            let base = fixture(&format!(
                "python-{}.json",
                string_of(case.get("base").unwrap())
            ));
            let raw = apply_ops(base, case.get("ops").unwrap());
            let password = case.get("password").and_then(J::text);
            assert!(password.is_none_or(|p| p == passphrase || p == "not the passphrase"));
            let got = open_bytes(&raw, &did, password);
            let expect = case.get("expect").unwrap();
            if let Some(summary) = expect.get("ok") {
                let (keys, _) = got.unwrap_or_else(|e| panic!("{name}: {e:?}"));
                assert_eq!(keys.did, string_of(summary.get("did").unwrap()), "{name}");
                let (jwk, _) =
                    read_json(&string_of(summary.get("private_key_jwk").unwrap()), false).unwrap();
                let seed = strict_b64url(jwk.get("d")).unwrap();
                assert_eq!(&keys.seed[..], &seed[..], "{name}");
                let pq = keys
                    .mldsa
                    .as_ref()
                    .map(|(_, secret)| hex(&Sha256::digest(&secret[..])));
                let want = summary
                    .get("mldsa44_private_key_sha256")
                    .and_then(J::text)
                    .map(str::to_string);
                assert_eq!(pq, want, "{name}");
                assert_eq!(
                    keys.other.len(),
                    number(summary.get("other_keys").unwrap()),
                    "{name}"
                );
                ok += 1;
                continue;
            }
            let error = string_of(expect.get("error").unwrap());
            let message = string_of(expect.get("message").unwrap());
            let want = match (name.as_str(), error.as_str()) {
                // The Python reference this table was made with opened a file
                // that names another DID. The core refuses it, as
                // TypeScript and Go do.
                ("locked: row moved to another DID", _) => Refusal::Other(format!(
                    "the keystore file for {did} names a different identity"
                )),
                (_, "IdentityLockedError") => Refusal::Locked(message),
                (_, "WrongPasswordError") => Refusal::Password(message),
                (_, "IdentityDamagedError") => Refusal::Damaged(message),
                (_, other) => panic!("{name}: {other}"),
            };
            assert_eq!(got.err(), Some(want), "{name}");
            refused += 1;
        }
        assert_eq!((ok, refused), (20, 155));
    }

    #[test]
    fn the_python_and_typescript_files_open() {
        for (file, maker, which) in [
            ("python-unlocked.json", "python-identity.json", "main"),
            ("python-locked.json", "python-identity.json", "main"),
            (
                "python-locked-unicode.json",
                "python-identity.json",
                "unicode",
            ),
            ("ts-unlocked.json", "ts-identity.json", "main"),
            ("ts-locked.json", "ts-identity.json", "main"),
            ("ts-locked-unicode.json", "ts-identity.json", "unicode"),
        ] {
            let raw = std::fs::read(fixtures().join(file)).unwrap();
            let identity = fixture(maker);
            let summary = identity.get(which).unwrap();
            let did = string_of(summary.get("did").unwrap());
            let passphrase = string_of(identity.get("passphrase").unwrap());
            let locked_file = file.contains("-locked");
            let (keys, locked) = open_bytes(&raw, &did, locked_file.then_some(passphrase.as_str()))
                .unwrap_or_else(|e| panic!("{file}: {e:?}"));
            assert_eq!(locked, locked_file);
            assert_eq!(
                hex(&keys.seed[..]),
                string_of(summary.get("ed25519_seed_hex").unwrap()),
                "{file}"
            );
            let (public, secret) = keys.mldsa.as_ref().unwrap();
            assert_eq!(
                crate::multikey::encode_mldsa_public(public).unwrap(),
                string_of(summary.get("mldsa_public_key").unwrap())
            );
            assert_eq!(
                hex(&Sha256::digest(&secret[..])),
                string_of(summary.get("mldsa44_private_key_sha256").unwrap())
            );
            // Asked for under another name, the file is refused.
            let other = open_bytes(&raw, "did:web:someone.else", None).err();
            assert!(matches!(other, Some(Refusal::Other(_))), "{file}");
        }
    }
}
