//! The audit trail: a file where each line is chained to the one before.
//!
//! Nothing here opens a file. The host, or `trail_file.rs`, does that.
//!
//! One line is one entry, written exactly as Python's `json.dumps` writes it
//! (see `py_json_line.rs`): `seq`, `timestamp`, `action`, `actor`,
//! `resource`, `decision`, `metadata`, `prev_hash`, `entry_hash`, in that
//! order, with absent values left out. `entry_hash` is SHA-256 of the
//! canonical JSON (RFC 8785) of the rest. `prev_hash` is the hash of the
//! entry before, and 64 zeros for the first. So a trail written in any
//! language is the same file, byte for byte.
//!
//! A reader takes a line only when it is exactly the line a writer writes
//! for its entry. A whole number outside 64 bits is refused, because the
//! hash cannot tell such numbers apart.
//!
//! What a trail alone cannot show: that entries were cut from its end. The
//! rest is still a good chain. Only a signed head, kept where the writer
//! cannot reach it, shows the cut. So every check says how many entries a
//! signed head covers (`provenCount`), and that is 0 without one. An older
//! head also passes with an older copy of the trail, so keep the newest head.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::error::Result;
use crate::py_json_line::dumps;
use crate::record_proof::{ProofRule, SecondProof};
use crate::rule_request::{object, optional_text, protocol_time_ns, refused, text_member};
use crate::signed_record::{signer_member, Created, ProofProblem, SignerKeys};

/// The `prev_hash` of the first entry.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// The `@context` of every record here.
pub const CONTEXT: &str = "https://vouch-protocol.com/audit/v1";
/// The type of a signed export of a whole trail.
pub const TRAIL_EXPORT_TYPE: &str = "VouchAuditTrailExport";
/// The type of a signed head.
pub const TRAIL_HEAD_TYPE: &str = "VouchAuditTrailHead";
/// The type of a human-oversight attestation.
pub const OVERSIGHT_TYPE: &str = "VouchHumanOversightAttestation";
const CREDENTIALS_CONTEXT: &str = "https://www.w3.org/ns/credentials/v2";

/// The deepest an entry may nest when it is written (the entry itself is
/// level 1). A signed export puts it two levels down, inside a document the
/// strict reader every SDK shares must take back.
pub const MAX_ENTRY_NESTING: usize = crate::rule_request::MAX_NESTING - 2;

/// Where a chain stands: how many entries it has, and the hash of the last.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainState {
    pub count: u64,
    pub head: String,
}

impl ChainState {
    /// A chain with no entries.
    pub fn genesis() -> Self {
        Self {
            count: 0,
            head: GENESIS_HASH.into(),
        }
    }
}

/// What the caller says about one new entry.
#[derive(Debug, Clone, Default)]
pub struct NewEntry {
    pub timestamp: String,
    pub action: String,
    pub actor: Option<String>,
    pub resource: Option<String>,
    pub decision: Option<String>,
    pub metadata: Option<Map<String, Value>>,
}

/// Why a line does not continue a chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineProblem {
    /// It is not a line this trail would write.
    Malformed,
    /// It is a line, and it does not follow the one before.
    Broken,
}

/// What a reader found in a trail. `ok` is true only when every check
/// passed, and only then is `state` given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrailCheck {
    pub ok: bool,
    /// Why not, in fixed words (see [`check_text`]). Empty when `ok`.
    pub reasons: Vec<String>,
    /// The `seq` of the first entry that is not a good link, if any. None
    /// when a line is malformed: then nothing else is checked.
    pub broken_at: Option<u64>,
    /// The first line that is not a line a writer writes, counted from 1
    /// with empty lines too. Its reason is `line_malformed:<line number>`.
    pub malformed_line: Option<usize>,
    /// Where the chain stands at the end of the text. Only when `ok`.
    pub state: Option<ChainState>,
    /// How many entries a signed head covers: its count when `ok`, else 0.
    pub proven_count: u64,
    /// Who signed the head (its `signedBy`). Only when `ok` and a head was
    /// given.
    pub signed_by: Option<String>,
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0xf)]));
    }
    out
}

/// True for 64 lowercase hex characters, the form of every entry hash.
pub(crate) fn is_hash(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// SHA-256 of the canonical JSON of an entry's content, in hex.
fn content_hash(content: &Value) -> String {
    hex(&Sha256::digest(crate::jcs::canonicalize(content)))
}

/// A chain state is a count and the hash of its last entry. With no entries
/// the hash is 64 zeros.
fn check_state(state: &ChainState) -> Result<()> {
    if !is_hash(&state.head) {
        return Err(refused(
            "a chain state's head must be 64 lowercase hex characters",
        ));
    }
    if state.count == 0 && state.head != GENESIS_HASH {
        return Err(refused(
            "a chain state with no entries has the head of 64 zeros",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// One line
// ---------------------------------------------------------------------------

/// One line read and found to be in the exact form a writer writes.
struct Line {
    /// Every field but `entry_hash`, in the writer's order.
    content: Value,
    entry_hash: String,
}

/// An entry object rebuilt the way the reference reads one: `seq` a whole
/// number, `timestamp` and `action` text, `actor`, `resource` and `decision`
/// text or absent, `metadata` an object or absent, `prev_hash` text (64
/// zeros when absent) and `entry_hash` text (empty when absent). Members it
/// does not know, and nulls, are left out. None when a member has the wrong
/// type.
fn rebuild(mut given: Map<String, Value>) -> Option<(Map<String, Value>, String)> {
    let mut content = Map::new();
    let seq = given.remove("seq")?;
    if !(seq.is_u64() || seq.is_i64()) {
        return None;
    }
    content.insert("seq".into(), seq);
    for name in ["timestamp", "action"] {
        match given.remove(name)? {
            text @ Value::String(_) => content.insert(name.into(), text),
            _ => return None,
        };
    }
    for name in ["actor", "resource", "decision"] {
        match given.remove(name) {
            None | Some(Value::Null) => {}
            Some(text @ Value::String(_)) => {
                content.insert(name.into(), text);
            }
            Some(_) => return None,
        }
    }
    match given.remove("metadata") {
        None | Some(Value::Null) => {}
        Some(object @ Value::Object(_)) => {
            content.insert("metadata".into(), object);
        }
        Some(_) => return None,
    }
    let prev_hash = match given.remove("prev_hash") {
        None => Value::String(GENESIS_HASH.into()),
        Some(text @ Value::String(_)) => text,
        Some(_) => return None,
    };
    content.insert("prev_hash".into(), prev_hash);
    let entry_hash = match given.remove("entry_hash") {
        None => String::new(),
        Some(Value::String(text)) => text,
        Some(_) => return None,
    };
    Some((content, entry_hash))
}

/// The line a writer writes for `content` and its hash, without a newline.
fn line_text(content: &Value, entry_hash: &str) -> String {
    let mut line = dumps(content);
    // The content always has members, so its text ends with "}".
    line.pop();
    line.push_str(", \"entry_hash\": ");
    line.push_str(&dumps(&Value::String(entry_hash.into())));
    line.push('}');
    line
}

/// Read one line. None unless it is exactly the line a writer writes for
/// its entry. One carriage return at its end is allowed.
fn parse_line(line: &str) -> Option<Line> {
    let line = line.strip_suffix('\r').unwrap_or(line);
    // Every line a writer writes is plain ASCII.
    if line.is_empty() || !line.is_ascii() {
        return None;
    }
    let Ok(Value::Object(given)) = crate::authority_state::parse_json_no_duplicates(line) else {
        return None;
    };
    let (content, entry_hash) = rebuild(given)?;
    let content = Value::Object(content);
    (line_text(&content, &entry_hash) == line).then_some(Line {
        content,
        entry_hash,
    })
}

/// Whether a read line is the entry that comes after `state`: the next
/// `seq`, the hash before it, and a hash that matches its content.
fn follows(line: &Line, state: &ChainState) -> bool {
    line.content.get("seq").and_then(Value::as_u64) == Some(state.count)
        && line.content.get("prev_hash").and_then(Value::as_str) == Some(state.head.as_str())
        && content_hash(&line.content) == line.entry_hash
}

/// Why the first float in `value`, in document order, has no place in a new
/// entry, or None. RFC 8785 writes a whole float below 1e21 with every digit:
/// from 2^64 up (or below -2^63) that text reads back as a whole number
/// outside the 64-bit range, and from 2^53 up its shortest digits may not be
/// its exact value. From 1e21 up the exponent is kept, so it reads back as
/// the double it is. Python's `check_whole_numbers(..., floats=True)`.
pub(crate) fn first_wide_float(value: &Value) -> Option<String> {
    match value {
        Value::Number(n) if n.is_f64() => {
            let f = n.as_f64()?;
            if f.fract() != 0.0 || !f.is_finite() || f.abs() >= 1e21 {
                return None;
            }
            let digits = crate::jcs::format_number(n);
            if !(-(2f64.powi(63))..2f64.powi(64)).contains(&f) {
                return Some(format!(
                    "the whole number {} is outside the 64-bit range, so it has no exact JSON \
                     reading",
                    digits.chars().take(40).collect::<String>()
                ));
            }
            let exact = if f < 0.0 {
                (f as i64).to_string()
            } else {
                (f as u64).to_string()
            };
            (f.abs() >= 2f64.powi(53) && digits != exact).then(|| {
                format!(
                    "the float {} is written in JSON as {digits}, which is not its exact value: \
                     write it as an int or as text",
                    crate::grant_chain::py_repr_float(f)
                )
            })
        }
        Value::Array(items) => items.iter().find_map(first_wide_float),
        Value::Object(members) => members.values().find_map(first_wide_float),
        _ => None,
    }
}

/// The line for a new entry, with no newline, and where the chain stands
/// after it.
///
/// The host gives the time: `timestamp` may not be empty. The entry nests at
/// most [`MAX_ENTRY_NESTING`] levels. The line is read back before it is
/// handed out, so no line is written that a reader would refuse.
pub fn append(state: &ChainState, entry: NewEntry) -> Result<(String, ChainState)> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); entry.metadata);
    check_state(state)?;
    if entry.timestamp.is_empty() {
        return Err(refused(
            "timestamp must be given: the host passes the time of the entry",
        ));
    }
    let mut content = Map::new();
    content.insert("seq".into(), Value::from(state.count));
    content.insert("timestamp".into(), Value::String(entry.timestamp));
    content.insert("action".into(), Value::String(entry.action));
    for (name, value) in [
        ("actor", entry.actor),
        ("resource", entry.resource),
        ("decision", entry.decision),
    ] {
        if let Some(text) = value {
            content.insert(name.into(), Value::String(text));
        }
    }
    if let Some(metadata) = entry.metadata {
        content.insert("metadata".into(), Value::Object(metadata));
    }
    content.insert("prev_hash".into(), Value::String(state.head.clone()));
    let content = Value::Object(content);
    if crate::attenuation::json_nesting_exceeds(&content, MAX_ENTRY_NESTING) {
        return Err(refused(
            "entry_malformed: the metadata is nested too deeply",
        ));
    }
    // A new entry holds only what a signed export can carry: a float such as
    // 1e20 is written with every digit there, so it is refused here, as it is
    // when signed. Old entries still open. The same rule as the reference.
    if let Some(why) = content.get("metadata").and_then(first_wide_float) {
        return Err(refused(format!("entry_malformed: {why}")));
    }
    let entry_hash = content_hash(&content);
    let line = line_text(&content, &entry_hash);
    match read_line(state, &line) {
        Ok(after) if after.head == entry_hash => Ok((line, after)),
        _ => Err(refused(
            "entry_malformed: the entry has no line a reader would accept",
        )),
    }
}

/// Read the next line of a trail. The answer is where the chain stands after
/// it.
///
/// `line` is one line of the file without its newline. A reader skips empty
/// lines, as the reference does; this refuses one.
pub fn read_line(state: &ChainState, line: &str) -> core::result::Result<ChainState, LineProblem> {
    read_entry(state, line).map(|(after, _)| after)
}

/// [`read_line`], with the entry: every member of the line, in its order.
pub fn read_entry(
    state: &ChainState,
    line: &str,
) -> core::result::Result<(ChainState, Map<String, Value>), LineProblem> {
    let read = parse_line(line).ok_or(LineProblem::Malformed)?;
    if !follows(&read, state) {
        return Err(LineProblem::Broken);
    }
    let count = state.count.checked_add(1).ok_or(LineProblem::Broken)?;
    let Value::Object(mut entry) = read.content else {
        return Err(LineProblem::Malformed);
    };
    entry.insert("entry_hash".into(), Value::String(read.entry_hash.clone()));
    Ok((
        ChainState {
            count,
            head: read.entry_hash,
        },
        entry,
    ))
}

// ---------------------------------------------------------------------------
// Keys and proofs
// ---------------------------------------------------------------------------

/// A trail line on its own: its members (without `entry_hash`), the hash it
/// carries and the hash its members give. None when it is not a line a
/// writer writes. For a reader that judges each link itself.
pub(crate) fn parse_entry(line: &str) -> Option<(Map<String, Value>, String, String)> {
    let read = parse_line(line)?;
    let computed = content_hash(&read.content);
    match read.content {
        Value::Object(content) => Some((content, read.entry_hash, computed)),
        _ => None,
    }
}

/// An Ed25519 public key in any form a request may give it: Multikey text, a
/// JWK (object or text), or the 32 raw bytes in standard base64.
pub use crate::signed_record::public_key;

/// Why `document` is not one `party` signed with its keys, as the reference
/// says it: `<prefix>proof_invalid` when there is no usable key or proof or
/// a signature fails, `<prefix>proof_not_by_signer` when a proof does not
/// name a key of `party`, `<prefix>post_quantum_required` when it carries the
/// Ed25519 proof alone and both are asked for, `<prefix>mldsa_key_missing`
/// when it carries both and the ML-DSA key is not given, and
/// `<prefix>proof_error:<kind>` when a proof cannot be checked. Empty when it
/// verifies.
fn proof_reasons(
    document: &Value,
    party: Option<&Value>,
    key: Option<&[u8; 32]>,
    rule: ProofRule<'_>,
    prefix: &str,
) -> Vec<String> {
    let party = party.and_then(Value::as_str);
    let Some(problem) = crate::signed_record::record_problem(document, party, key, rule) else {
        return Vec::new();
    };
    let word = match problem {
        ProofProblem::Missing | ProofProblem::Invalid => "proof_invalid",
        ProofProblem::NotByParty => "proof_not_by_signer",
        ProofProblem::Malformed => "proof_error:ValueError",
        ProofProblem::WeakKey => "proof_error:WeakKeyError",
        ProofProblem::PostQuantumRequired | ProofProblem::MldsaKeyMissing => problem.word(),
    };
    vec![format!("{prefix}{word}")]
}

// ---------------------------------------------------------------------------
// Signed heads and whole trails
// ---------------------------------------------------------------------------

/// A head read from its text: where it says the chain stood (when it is
/// well formed), and why it does not verify.
struct HeadCheck {
    declared: Option<ChainState>,
    reasons: Vec<String>,
    /// Its `signedBy`, when its proof verifies.
    signed_by: Option<String>,
}

fn read_head(document: &str, key: Option<&[u8; 32]>, rule: ProofRule<'_>) -> HeadCheck {
    let malformed = || HeadCheck {
        declared: None,
        reasons: vec!["head_malformed".into()],
        signed_by: None,
    };
    let Ok(head) = crate::authority_state::parse_json_no_duplicates(document) else {
        return malformed();
    };
    let count = head.get("count").and_then(Value::as_u64);
    let declared = head.get("head").and_then(Value::as_str);
    let (Some(count), Some(declared), Some(TRAIL_HEAD_TYPE)) =
        (count, declared, head.get("type").and_then(Value::as_str))
    else {
        return malformed();
    };
    let reasons = proof_reasons(&head, head.get("signedBy"), key, rule, "head_");
    let signed_by = match reasons.is_empty() {
        true => head
            .get("signedBy")
            .and_then(Value::as_str)
            .map(String::from),
        false => None,
    };
    HeadCheck {
        declared: Some(ChainState {
            count,
            head: declared.into(),
        }),
        reasons,
        signed_by,
    }
}

/// Where a signed head says the chain stood, once its signature verifies
/// under `key`, and its proof names a key of its `signedBy`. Else the
/// reasons.
pub fn check_head(document: &str, key: &[u8]) -> core::result::Result<ChainState, Vec<String>> {
    check_head_with(document, key, ProofRule::default())
}

/// [`check_head`] with what is asked of the head's ML-DSA proof.
pub fn check_head_with(
    document: &str,
    key: &[u8],
    rule: ProofRule<'_>,
) -> core::result::Result<ChainState, Vec<String>> {
    let key = <[u8; 32]>::try_from(key)
        .ok()
        .filter(|k| crate::keys::strict_verifying_key(k).is_ok());
    let head = read_head(document, key.as_ref(), rule);
    match head.declared {
        Some(state) if head.reasons.is_empty() => Ok(state),
        _ => Err(head.reasons),
    }
}

/// A signed head to check a trail against: its text and the key of the
/// party it names. A key that is not usable is `None`, and the head then
/// does not verify.
pub struct HeadToCheck<'a> {
    pub document: &'a str,
    pub key: Option<[u8; 32]>,
}

/// A signed head from a request, with what is asked of its ML-DSA proof.
pub(crate) struct HeadMember<'a> {
    pub(crate) head: HeadToCheck<'a>,
    mldsa: Option<Vec<u8>>,
    second: SecondProof,
}

impl HeadMember<'_> {
    pub(crate) fn rule(&self) -> ProofRule<'_> {
        self.second.with_key(self.mldsa.as_deref())
    }
}

/// Check the text of a trail.
///
/// - `after`: the text holds the entries that come after this state. None
///   is the start of a trail.
/// - `must_hold`: states the trail must still hold. A count it does not
///   reach is `truncated`; another hash at that count is `head_mismatch`.
/// - `head`: a signed head. Its proof is checked, then the trail against
///   it, the same two words. Entries after the head are fine.
///
/// The reasons, in the reference's order: a line that is not a line a
/// writer writes is `line_malformed:<line number>` (counted from 1, empty
/// lines too), and then nothing else is checked: `brokenAt` is None and
/// the line number is also in `malformed_line`. Else, with a head:
/// `head_malformed` alone, or the head's proof reasons
/// (`head_proof_invalid`, `head_proof_not_by_signer`,
/// `head_post_quantum_required`, `head_mldsa_key_missing`,
/// `head_proof_error:<kind>`), `chain_broken_at_seq:<seq>`, and `truncated`
/// or `head_mismatch`. Without a head: `chain_broken_at_seq:<seq>`. Last,
/// the reasons of `must_hold`.
///
/// An error, not an answer, when a state is not well formed or a count to
/// check lies before `after`.
pub fn check_text(
    text: &str,
    after: Option<&ChainState>,
    must_hold: &[ChainState],
    head: Option<&HeadToCheck<'_>>,
) -> Result<TrailCheck> {
    check_text_with(text, after, must_hold, head, ProofRule::default())
}

/// [`check_text`] with what is asked of the head's ML-DSA proof.
pub fn check_text_with(
    text: &str,
    after: Option<&ChainState>,
    must_hold: &[ChainState],
    head: Option<&HeadToCheck<'_>>,
    rule: ProofRule<'_>,
) -> Result<TrailCheck> {
    let mut checker = TextCheck::new(after, must_hold, head, rule)?;
    for raw in text.split('\n') {
        if !checker.line(raw)? {
            break;
        }
    }
    Ok(checker.finish())
}

/// [`check_text`] one line at a time, so a trail of any size is checked
/// without holding all of it.
pub(crate) struct TextCheck<'a> {
    start: ChainState,
    after_given: bool,
    must_hold: &'a [ChainState],
    head: Option<HeadCheck>,
    wanted: BTreeSet<u64>,
    /// Where the good part of the chain stands.
    chain: ChainState,
    broken_at: Option<u64>,
    /// How many entries were read, the good ones and the rest.
    total: u64,
    /// The hash of the entry at each count to check.
    found: BTreeMap<u64, String>,
    /// How many lines were given, empty ones too.
    lines: usize,
    malformed: Option<usize>,
}

impl<'a> TextCheck<'a> {
    /// A check with no line given yet. See [`check_text`].
    pub(crate) fn new(
        after: Option<&ChainState>,
        must_hold: &'a [ChainState],
        head: Option<&HeadToCheck<'_>>,
        rule: ProofRule<'_>,
    ) -> Result<Self> {
        let start = after.cloned().unwrap_or_else(ChainState::genesis);
        check_state(&start)?;
        for state in must_hold {
            check_state(state)?;
        }
        let head = head.map(|h| read_head(h.document, h.key.as_ref(), rule));
        let mut wanted: BTreeSet<u64> = must_hold.iter().map(|s| s.count).collect();
        wanted.extend(
            head.iter()
                .filter_map(|h| h.declared.as_ref().map(|d| d.count)),
        );
        if wanted.iter().any(|&c| c != 0 && c < start.count) {
            return Err(refused(
                "a count to check lies before `after`: read the trail from its start",
            ));
        }
        Ok(TextCheck {
            chain: start.clone(),
            total: start.count,
            start,
            after_given: after.is_some(),
            must_hold,
            head,
            wanted,
            broken_at: None,
            found: BTreeMap::new(),
            lines: 0,
            malformed: None,
        })
    }

    /// The next line, without its newline. False once a line is malformed:
    /// nothing after it is checked, so give no more.
    pub(crate) fn line(&mut self, raw: &str) -> Result<bool> {
        if self.malformed.is_some() {
            return Ok(false);
        }
        self.lines += 1;
        if raw.is_empty() {
            return Ok(true);
        }
        let Some(line) = parse_line(raw) else {
            self.malformed = Some(self.lines);
            return Ok(false);
        };
        let next = self
            .total
            .checked_add(1)
            .ok_or_else(|| refused("the trail is too long to count"))?;
        if self.broken_at.is_none() {
            if follows(&line, &self.chain) {
                // The good part never runs past the lines read.
                self.chain = ChainState {
                    count: next,
                    head: line.entry_hash.clone(),
                };
            } else {
                self.broken_at = Some(self.total);
            }
        }
        self.total = next;
        if self.wanted.contains(&self.total) {
            self.found.insert(self.total, line.entry_hash);
        }
        Ok(true)
    }

    /// The next line is one that no writer writes, such as one too long to
    /// read. Nothing after it is checked. Only the trail file reader meets one.
    #[cfg(feature = "trail-file")]
    pub(crate) fn malformed_line(&mut self) {
        if self.malformed.is_none() {
            self.lines += 1;
            self.malformed = Some(self.lines);
        }
    }

    /// What the check found.
    pub(crate) fn finish(self) -> TrailCheck {
        if let Some(number) = self.malformed {
            return TrailCheck {
                ok: false,
                reasons: vec![format!("line_malformed:{number}")],
                broken_at: None,
                malformed_line: Some(number),
                state: None,
                proven_count: 0,
                signed_by: None,
            };
        }
        let start = &self.start;
        let total = self.total;
        let found = &self.found;
        let hash_at = |count: u64| -> Option<&str> {
            if count == 0 {
                Some(GENESIS_HASH)
            } else if count == start.count {
                Some(start.head.as_str())
            } else {
                found.get(&count).map(String::as_str)
            }
        };
        // Whether the trail holds `state`: None when it does, else the word.
        let holds = |state: &ChainState| -> Option<&'static str> {
            if total < state.count {
                Some("truncated")
            } else if hash_at(state.count) != Some(state.head.as_str()) {
                Some("head_mismatch")
            } else {
                None
            }
        };

        let mut reasons: Vec<String> = Vec::new();
        let mut proven = 0;
        let mut signed_by = None;
        let chain_reason = self
            .broken_at
            .map(|seq| format!("chain_broken_at_seq:{seq}"));
        match self.head {
            Some(HeadCheck {
                declared: Some(declared),
                reasons: head_reasons,
                signed_by: by,
            }) => {
                reasons.extend(head_reasons);
                reasons.extend(chain_reason);
                reasons.extend(holds(&declared).map(String::from));
                // With `after`, the head proves something only when the entry
                // it names was read here: a head at or before `after` would
                // match the caller's own word, and no line of it was checked.
                if !self.after_given || declared.count > start.count {
                    proven = declared.count;
                }
                signed_by = by;
            }
            Some(HeadCheck {
                declared: None,
                reasons: head_reasons,
                ..
            }) => reasons.extend(head_reasons),
            None => reasons.extend(chain_reason),
        }
        for state in self.must_hold {
            if let Some(word) = holds(state) {
                if !reasons.iter().any(|r| r == word) {
                    reasons.push(word.into());
                }
            }
        }
        let ok = reasons.is_empty() && self.broken_at.is_none();
        TrailCheck {
            ok,
            reasons,
            broken_at: self.broken_at,
            malformed_line: None,
            state: ok.then_some(self.chain),
            proven_count: if ok { proven } else { 0 },
            signed_by: signed_by.filter(|_| ok),
        }
    }
}

/// Every entry of a trail's text, each with every member of its line. An
/// error unless the text is a whole, good chain from its start.
fn whole_trail(text: &str) -> Result<(Vec<Value>, ChainState)> {
    let mut state = ChainState::genesis();
    let mut entries = Vec::new();
    for (number, raw) in text.split('\n').enumerate() {
        if raw.is_empty() {
            continue;
        }
        let (after, entry) = read_entry(&state, raw).map_err(|problem| {
            refused(match problem {
                LineProblem::Malformed => {
                    format!("the trail does not verify: line_malformed:{}", number + 1)
                }
                LineProblem::Broken => format!(
                    "the trail does not verify: chain_broken_at_seq:{}",
                    state.count
                ),
            })
        })?;
        entries.push(Value::Object(entry));
        state = after;
    }
    Ok((entries, state))
}

/// One entry of a signed export, exactly as a writer puts it there: the
/// members of its line and no others, no nulls, `prev_hash` and
/// `entry_hash` given.
fn export_entry(given: &Value) -> Option<Line> {
    const NAMES: [&str; 9] = [
        "seq",
        "timestamp",
        "action",
        "actor",
        "resource",
        "decision",
        "metadata",
        "prev_hash",
        "entry_hash",
    ];
    let object = given.as_object()?;
    let exact = object
        .iter()
        .all(|(name, value)| NAMES.contains(&name.as_str()) && !value.is_null())
        && object.contains_key("prev_hash")
        && object.contains_key("entry_hash");
    if !exact {
        return None;
    }
    let (content, entry_hash) = rebuild(object.clone())?;
    Some(Line {
        content: Value::Object(content),
        entry_hash,
    })
}

/// Check a signed export of a whole trail, in the reference's order: that it
/// is one (`manifest_malformed`, `not_a_trail_export`), its proof, which
/// must name a key of its `exportedBy` (the reasons of [`check_text`]'s
/// head, with no prefix), each entry (`entry_malformed:<index>`, and then
/// nothing more), the chain (`chain_broken_at_seq:<seq>`), the head it
/// declares (`head_mismatch`) and its count (`count_mismatch`).
pub fn verify_export(document: &str, key: Option<&[u8; 32]>) -> ExportCheck {
    verify_export_with(document, key, ProofRule::default())
}

/// [`verify_export`] with what is asked of the export's ML-DSA proof.
pub fn verify_export_with(
    document: &str,
    key: Option<&[u8; 32]>,
    rule: ProofRule<'_>,
) -> ExportCheck {
    let no = |word: &str| ExportCheck {
        reasons: vec![word.to_string()],
        state: None,
        exported_by: None,
    };
    let export = match crate::authority_state::parse_json_no_duplicates(document) {
        Ok(export @ Value::Object(_)) => export,
        _ => return no("manifest_malformed"),
    };
    if export.get("entries").is_some_and(|e| !e.is_array()) {
        return no("manifest_malformed");
    }
    if export.get("type").and_then(Value::as_str) != Some(TRAIL_EXPORT_TYPE) {
        return no("not_a_trail_export");
    }
    // An export always lists its entries, even when there are none.
    let Some(entries) = export.get("entries").and_then(Value::as_array) else {
        return no("manifest_malformed");
    };
    let mut reasons = proof_reasons(&export, export.get("exportedBy"), key, rule, "");
    let mut chain = ChainState::genesis();
    let mut broken = false;
    for (index, given) in entries.iter().enumerate() {
        let Some(line) = export_entry(given) else {
            reasons.push(format!("entry_malformed:{index}"));
            return ExportCheck {
                reasons,
                state: None,
                exported_by: None,
            };
        };
        if broken {
            continue;
        }
        if follows(&line, &chain) {
            chain = ChainState {
                count: chain.count + 1,
                head: line.entry_hash,
            };
        } else {
            reasons.push(format!("chain_broken_at_seq:{index}"));
            broken = true;
        }
    }
    let actual = entries
        .last()
        .and_then(|e| e.get("entry_hash"))
        .and_then(Value::as_str)
        .unwrap_or(GENESIS_HASH);
    if export.get("head").and_then(Value::as_str) != Some(actual) {
        reasons.push("head_mismatch".into());
    }
    if export.get("count").and_then(Value::as_u64) != Some(entries.len() as u64) {
        reasons.push("count_mismatch".into());
    }
    let ok = reasons.is_empty() && !broken;
    ExportCheck {
        reasons,
        state: ok.then_some(chain),
        exported_by: export
            .get("exportedBy")
            .and_then(Value::as_str)
            .filter(|_| ok)
            .map(String::from),
    }
}

/// What [`verify_export`] found. `state` and `exported_by` are given only
/// when every check passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportCheck {
    pub reasons: Vec<String>,
    /// Where the exported chain stands.
    pub state: Option<ChainState>,
    /// Who signed the export (its `exportedBy`).
    pub exported_by: Option<String>,
}

/// Check a human-oversight attestation: that it is one, that its subject
/// names a reviewer, an action and a decision (`oversight_malformed`), and
/// its proof, which must name a key of its `issuer`.
///
/// A yes means the issuer signed it. It does not mean the named reviewer
/// reviewed anything: the issuer can name anyone. Ask that the issuer is
/// the reviewer, or a party you trust to speak for them.
pub fn verify_oversight(document: &str, key: Option<&[u8; 32]>) -> OversightCheck {
    verify_oversight_with(document, key, ProofRule::default())
}

/// [`verify_oversight`] with what is asked of the attestation's ML-DSA proof.
pub fn verify_oversight_with(
    document: &str,
    key: Option<&[u8; 32]>,
    rule: ProofRule<'_>,
) -> OversightCheck {
    let no = |word: &str| OversightCheck {
        reasons: vec![word.into()],
        issuer_is_reviewer: false,
        subject: None,
    };
    let Ok(record) = crate::authority_state::parse_json_no_duplicates(document) else {
        return no("oversight_malformed");
    };
    let is_oversight = match record.get("type") {
        Some(Value::String(t)) => t == OVERSIGHT_TYPE,
        Some(Value::Array(types)) => types.iter().any(|t| t == OVERSIGHT_TYPE),
        _ => false,
    };
    if !is_oversight {
        return no("not_an_oversight_attestation");
    }
    let subject = record.get("credentialSubject");
    let named = |name: &str| subject.and_then(|s| s.get(name)).and_then(Value::as_str);
    if ["reviewer", "actionRef", "decision"]
        .iter()
        .any(|n| named(n).is_none_or(str::is_empty))
    {
        return no("oversight_malformed");
    }
    let issuer = match record.get("issuer") {
        Some(Value::Object(o)) => o.get("id"),
        other => other,
    };
    let reasons = proof_reasons(&record, issuer, key, rule, "");
    let ok = reasons.is_empty();
    OversightCheck {
        issuer_is_reviewer: ok && issuer.and_then(Value::as_str) == named("reviewer"),
        subject: subject.filter(|_| ok).map(Value::to_string),
        reasons,
    }
}

/// What [`verify_oversight`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OversightCheck {
    /// Why it does not verify. Empty when it does.
    pub reasons: Vec<String>,
    /// Whether the issuer is the reviewer the record names.
    pub issuer_is_reviewer: bool,
    /// The JSON text of what was signed (`credentialSubject`: reviewer,
    /// actionRef, decision and note), only when it verifies. Read the
    /// decision from here: a signed "rejected" verifies too.
    pub subject: Option<String>,
}

// ---------------------------------------------------------------------------
// The JSON rules
// ---------------------------------------------------------------------------

/// The members of an object that holds only `allowed` names.
fn members<'a>(
    given: Option<&'a Value>,
    what: &str,
    allowed: &[&str],
) -> Result<&'a Map<String, Value>> {
    let object = given
        .and_then(Value::as_object)
        .ok_or_else(|| refused(format!("{what} must be an object")))?;
    if let Some(name) = object.keys().find(|n| !allowed.contains(&n.as_str())) {
        let shown: String = name.chars().take(40).collect();
        return Err(refused(format!(
            "{what} holds {shown:?}, a member it does not take. It takes: {}",
            allowed.join(", ")
        )));
    }
    Ok(object)
}

/// A chain state from `{"count", "head"}`.
fn state_from(given: &Value, what: &str) -> Result<ChainState> {
    let object = members(Some(given), what, &["count", "head"])?;
    let count = object
        .get("count")
        .and_then(Value::as_u64)
        .ok_or_else(|| refused(format!("{what}.count must be a whole number from 0")))?;
    let head = text_at(object, what, "head")?.to_string();
    let state = ChainState { count, head };
    check_state(&state)?;
    Ok(state)
}

fn optional_state(given: Option<&Value>, what: &str) -> Result<Option<ChainState>> {
    match given {
        None | Some(Value::Null) => Ok(None),
        Some(v) => state_from(v, what).map(Some),
    }
}

pub(crate) fn state_json(state: &ChainState) -> Value {
    json!({"count": state.count, "head": state.head})
}

pub(crate) fn new_entry(given: Option<&Value>) -> Result<NewEntry> {
    let entry = members(
        given,
        "entry",
        &[
            "timestamp",
            "action",
            "actor",
            "resource",
            "decision",
            "metadata",
        ],
    )?;
    let metadata = match entry.get("metadata") {
        None | Some(Value::Null) => None,
        Some(Value::Object(m)) => Some(m.clone()),
        Some(_) => return Err(refused("entry.metadata must be an object or null")),
    };
    Ok(NewEntry {
        timestamp: text_at(entry, "entry", "timestamp")?.to_string(),
        action: text_at(entry, "entry", "action")?.to_string(),
        actor: optional_text_at(entry, "entry", "actor")?,
        resource: optional_text_at(entry, "entry", "resource")?,
        decision: optional_text_at(entry, "entry", "decision")?,
        metadata,
    })
}

/// [`text_member`], with where the member sits in the message, such as
/// `entry.timestamp` or `after.head`.
fn text_at<'a>(object: &'a Map<String, Value>, what: &str, name: &str) -> Result<&'a str> {
    text_member(object, name).map_err(|_| refused(format!("{what}.{name} must be text")))
}

/// [`optional_text`], with where the member sits in the message.
fn optional_text_at(object: &Map<String, Value>, what: &str, name: &str) -> Result<Option<String>> {
    optional_text(object, name)
        .map(|text| text.map(String::from))
        .map_err(|_| refused(format!("{what}.{name} must be text or null")))
}

/// `{"state": C | null, "entry": E}` to `{"line", "entryHash", "state"}`.
pub(crate) fn trail_append_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let request = object(request, &["fn", "state", "entry"])?;
    let state = optional_state(request.get("state"), "state")?.unwrap_or_else(ChainState::genesis);
    let entry = new_entry(request.get("entry"))?;
    let (line, after) = append(&state, entry)?;
    Ok(json!({"line": line, "entryHash": after.head, "state": state_json(&after)}))
}

/// `{"text", "after", "mustHold", "signedHead", "publicKey",
/// "mldsaPublicKey", "requirePostQuantum"}` to `{"ok", "reasons", "brokenAt", "malformedLine", "state", "provenCount",
/// "signedBy"}`.
pub(crate) fn trail_read_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let request = object(
        request,
        &[
            "fn",
            "text",
            "after",
            "mustHold",
            "signedHead",
            "publicKey",
            "mldsaPublicKey",
            "requirePostQuantum",
        ],
    )?;
    let text = request
        .get("text")
        .and_then(Value::as_str)
        .ok_or_else(|| refused("text must be the trail's text"))?;
    let after = optional_state(request.get("after"), "after")?;
    let must_hold = match request.get("mustHold") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(states)) => states
            .iter()
            .enumerate()
            .map(|(i, s)| state_from(s, &format!("mustHold[{i}]")))
            .collect::<Result<Vec<_>>>()?,
        Some(_) => return Err(refused("mustHold must be a list of chain states")),
    };
    let head = head_member(request)?;
    let check = check_text_with(
        text,
        after.as_ref(),
        &must_hold,
        head.as_ref().map(|h| &h.head),
        head.as_ref().map(HeadMember::rule).unwrap_or_default(),
    )?;
    Ok(check_answer(&check))
}

/// The `signedHead`, `publicKey`, `mldsaPublicKey` and `requirePostQuantum`
/// members of a request. A head needs its key, and a key needs a head:
/// neither is ever skipped without a word.
pub(crate) fn head_member(request: &Map<String, Value>) -> Result<Option<HeadMember<'_>>> {
    match request.get("signedHead") {
        None | Some(Value::Null) => {
            for name in ["publicKey", "mldsaPublicKey"] {
                if !matches!(request.get(name), None | Some(Value::Null)) {
                    return Err(refused(format!(
                        "{name} checks signedHead, and no signedHead is given"
                    )));
                }
            }
            Ok(None)
        }
        Some(Value::String(document)) => {
            let keys = SignerKeys::required(request, "publicKey", "mldsaPublicKey")?;
            Ok(Some(HeadMember {
                head: HeadToCheck {
                    document,
                    key: keys.ed25519,
                },
                mldsa: keys.mldsa,
                second: keys.second,
            }))
        }
        Some(_) => Err(refused("signedHead must be the head's text")),
    }
}

/// The answer to a check of a trail's text. `signedBy` is who signed the
/// head, null unless `ok` and a head was given.
pub(crate) fn check_answer(check: &TrailCheck) -> Value {
    json!({
        "ok": check.ok,
        "reasons": check.reasons,
        "brokenAt": check.broken_at,
        "malformedLine": check.malformed_line,
        "state": check.state.as_ref().map(state_json),
        "provenCount": check.proven_count,
        "signedBy": check.signed_by,
    })
}

/// A signed statement of where a chain stands: `{"state", "signer"}` to
/// `{"document", "signed"}`.
pub(crate) fn signed_head_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let request = object(request, &["fn", "state", "signer"])?;
    let state = state_from(
        request
            .get("state")
            .ok_or_else(|| refused("state is required"))?,
        "state",
    )?;
    let signer = signer_member(request, Created::Required)?;
    let created = signer.created();
    let mut head = Map::new();
    head.insert("@context".into(), CONTEXT.into());
    head.insert("type".into(), TRAIL_HEAD_TYPE.into());
    head.insert("count".into(), state.count.into());
    head.insert("head".into(), state.head.into());
    head.insert("signedBy".into(), signer.did.clone().into());
    head.insert("signedAt".into(), created.into());
    signer.answer(Value::Object(head))
}

/// A whole trail as one signed document: `{"text", "signer"}` to
/// `{"document", "signed", "state"}`. The text must be a good chain from its
/// start.
pub(crate) fn signed_export_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let request = object(request, &["fn", "text", "signer"])?;
    let text = request
        .get("text")
        .and_then(Value::as_str)
        .ok_or_else(|| refused("text must be the trail's text"))?;
    let signer = signer_member(request, Created::Required)?;
    let (entries, state) = whole_trail(text)?;
    let mut export = Map::new();
    export.insert("@context".into(), CONTEXT.into());
    export.insert("type".into(), TRAIL_EXPORT_TYPE.into());
    export.insert("count".into(), state.count.into());
    export.insert("head".into(), state.head.clone().into());
    export.insert("exportedBy".into(), signer.did.clone().into());
    export.insert("exportedAt".into(), signer.created().into());
    export.insert("entries".into(), Value::Array(entries));
    let mut answer = signer.answer(Value::Object(export))?;
    answer["state"] = state_json(&state);
    Ok(answer)
}

/// Whether a signed export is whole and signed by these keys: `{"document",
/// "publicKey", "mldsaPublicKey"?, "requirePostQuantum"?}` to `{"ok", "reasons", "state", "exportedBy"}`. `state` and
/// `exportedBy`, who signed the export, are null unless `ok`.
pub(crate) fn verify_export_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let request = object(
        request,
        &[
            "fn",
            "document",
            "publicKey",
            "mldsaPublicKey",
            "requirePostQuantum",
        ],
    )?;
    let document = request
        .get("document")
        .and_then(Value::as_str)
        .ok_or_else(|| refused("document must be the export's text"))?;
    let keys = SignerKeys::required(request, "publicKey", "mldsaPublicKey")?;
    let check = verify_export_with(document, keys.ed25519.as_ref(), keys.rule());
    let ok = check.reasons.is_empty() && check.state.is_some();
    Ok(json!({
        "ok": ok,
        "reasons": check.reasons,
        "state": check.state.filter(|_| ok).as_ref().map(state_json),
        "exportedBy": check.exported_by.filter(|_| ok),
    }))
}

/// A signed record that a person looked at something: `{"signer",
/// "reviewer", "actionRef", "decision", "note"?, "reviewedAt"?}` to
/// `{"document", "signed"}`. It says what its signer states, and proves
/// nothing about the reviewer.
pub(crate) fn build_oversight_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let request = object(
        request,
        &[
            "fn",
            "signer",
            "reviewer",
            "actionRef",
            "decision",
            "note",
            "reviewedAt",
        ],
    )?;
    let signer = signer_member(request, Created::Required)?;
    let mut subject = Map::new();
    for name in ["reviewer", "actionRef", "decision"] {
        let text = text_member(request, name)?;
        if text.is_empty() {
            return Err(refused(format!("{name} must not be empty")));
        }
        subject.insert(name.into(), text.into());
    }
    if let Some(note) = optional_text(request, "note")?.filter(|n| !n.is_empty()) {
        subject.insert("note".into(), note.into());
    }
    let reviewed_at = match optional_text(request, "reviewedAt")?.filter(|t| !t.is_empty()) {
        Some(time) => {
            protocol_time_ns(time, "reviewedAt")?;
            time.to_string()
        }
        None => signer.created().to_string(),
    };
    let mut record = Map::new();
    record.insert("@context".into(), json!([CREDENTIALS_CONTEXT, CONTEXT]));
    record.insert(
        "type".into(),
        json!(["VerifiableCredential", OVERSIGHT_TYPE]),
    );
    record.insert("issuer".into(), signer.did.clone().into());
    record.insert("validFrom".into(), reviewed_at.into());
    record.insert("credentialSubject".into(), Value::Object(subject));
    signer.answer(Value::Object(record))
}

/// Whether a human-oversight attestation is signed by these keys:
/// `{"document", "publicKey", "mldsaPublicKey"?, "requirePostQuantum"?}` to `{"ok", "reasons", "issuerIsReviewer",
/// "subject"}`. `subject` is the JSON text of what was signed (reviewer,
/// actionRef, decision, note), null unless `ok`. A signed "rejected" is ok
/// too, so read the decision from it.
pub(crate) fn verify_oversight_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let request = object(
        request,
        &[
            "fn",
            "document",
            "publicKey",
            "mldsaPublicKey",
            "requirePostQuantum",
        ],
    )?;
    let document = request
        .get("document")
        .and_then(Value::as_str)
        .ok_or_else(|| refused("document must be the attestation's text"))?;
    let keys = SignerKeys::required(request, "publicKey", "mldsaPublicKey")?;
    let check = verify_oversight_with(document, keys.ed25519.as_ref(), keys.rule());
    Ok(json!({
        "ok": check.reasons.is_empty(),
        "reasons": check.reasons,
        "issuerIsReviewer": check.issuer_is_reviewer,
        "subject": check.subject,
    }))
}
