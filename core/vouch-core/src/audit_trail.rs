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

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::data_integrity::{self, BuildProofOptions};
use crate::error::{CoreError, Result};
use crate::py_json_line::dumps;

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
/// level 1). A signed export puts it two levels down, and the strict reader
/// every SDK shares takes a document of 127 levels.
pub const MAX_ENTRY_NESTING: usize = 125;
/// The deepest a signed document may nest and still be read back.
const MAX_DOCUMENT_NESTING: usize = 127;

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
    /// The `seq` of the first entry that is not a good link, if any.
    pub broken_at: Option<u64>,
    /// Where the chain stands at the end of the text. Only when `ok`.
    pub state: Option<ChainState>,
    /// How many entries a signed head covers: its count when `ok`, else 0.
    pub proven_count: u64,
}

fn refuse(message: impl Into<String>) -> CoreError {
    CoreError::Json(message.into())
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0xf)]));
    }
    out
}

/// True for 64 lowercase hex characters, the form of every entry hash.
fn is_hash(text: &str) -> bool {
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
        return Err(refuse(
            "a chain state's head must be 64 lowercase hex characters",
        ));
    }
    if state.count == 0 && state.head != GENESIS_HASH {
        return Err(refuse(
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
/// its entry. One carriage return at its end is allowed, as Windows wrote
/// lines before.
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
        return Err(refuse(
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
        return Err(refuse("entry_malformed: the metadata is nested too deeply"));
    }
    let entry_hash = content_hash(&content);
    let line = line_text(&content, &entry_hash);
    match read_line(state, &line) {
        Ok(after) if after.head == entry_hash => Ok((line, after)),
        _ => Err(refuse(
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

/// An Ed25519 public key as a caller gives one: Multikey text, a JWK (an
/// object or its text), or the 32 raw bytes in standard base64. None when it
/// is not a key the strict Ed25519 rules accept.
pub fn public_key(given: &Value) -> Option<[u8; 32]> {
    crate::nesting::deep_guard!(None; given);
    let raw = match given {
        Value::String(text) if text.len() == 44 && text.ends_with('=') => {
            STANDARD.decode(text).ok()?
        }
        other => match crate::decision::key_entry_from_json(other) {
            crate::decision::KeyEntry::Ed25519(raw) => raw,
            _ => return None,
        },
    };
    crate::keys::strict_verifying_key(&raw).ok()?;
    raw.try_into().ok()
}

/// The key a did:key DID holds, under the strict Ed25519 rules.
fn did_key_key(did: &str) -> Option<Vec<u8>> {
    let raw = crate::authority_state::did_key_ed25519(did)?;
    crate::keys::strict_verifying_key(&raw).ok()?;
    Some(raw)
}

/// Why `document` is not one `party` signed with `key`, as the reference
/// says it: `<prefix>proof_invalid` when there is no usable key or proof or
/// the signature fails, `<prefix>proof_not_by_signer` when the proof does
/// not name a key of `party`, and `<prefix>proof_error:<kind>` when the
/// proof cannot be checked. Empty when it verifies.
fn proof_reasons(
    document: &Value,
    party: Option<&Value>,
    key: Option<&[u8; 32]>,
    prefix: &str,
) -> Vec<String> {
    let proof = document.get("proof").and_then(Value::as_object);
    let (Some(key), Some(proof)) = (key, proof) else {
        return vec![format!("{prefix}proof_invalid")];
    };
    let party = party.and_then(Value::as_str).filter(|p| !p.is_empty());
    let names = party.is_some_and(|party| {
        proof.get("proofPurpose").and_then(Value::as_str) == Some("assertionMethod")
            && crate::verification_method::proof_method_names(proof, party)
    });
    let Some(party) = party.filter(|_| names) else {
        return vec![format!("{prefix}proof_not_by_signer")];
    };
    // A did:key holds its one key, so no other key signs for it. The key of
    // any other DID is the caller's to know.
    if party.starts_with("did:key:") && did_key_key(party).as_deref() != Some(&key[..]) {
        return vec![format!("{prefix}proof_invalid")];
    }
    match crate::proof_json::verify_eddsa(document, key) {
        Ok(true) => Vec::new(),
        Ok(false) => vec![format!("{prefix}proof_invalid")],
        Err(CoreError::Crypto(_)) => vec![format!("{prefix}proof_error:WeakKeyError")],
        Err(_) => vec![format!("{prefix}proof_error:ValueError")],
    }
}

/// Who signs a record: `{"did", "verificationMethod", "created", "seed"}`.
/// With no seed the record is handed back unsigned, for the host to sign.
struct Signer {
    did: String,
    verification_method: String,
    created: String,
    seed: Option<Zeroizing<Vec<u8>>>,
}

fn signer_from(given: Option<&Value>) -> Result<Signer> {
    let signer = members(
        given,
        "signer",
        &["did", "verificationMethod", "created", "seed"],
    )?;
    let did = text_member(signer, "did", "signer")?;
    let verification_method = text_member(signer, "verificationMethod", "signer")?;
    let created = text_member(signer, "created", "signer")?;
    if did.is_empty() {
        return Err(refuse("signer.did must not be empty"));
    }
    if !crate::verification_method::ed25519_method_names(&verification_method, &did) {
        return Err(refuse(
            "signer.verificationMethod must name a key of signer.did",
        ));
    }
    crate::time::parse_protocol_time_ns(&created).map_err(|_| {
        refuse("signer.created must be a protocol time such as 2026-01-01T00:00:00Z")
    })?;
    let seed = match signer.get("seed") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => {
            let mut seed = Zeroizing::new(Vec::with_capacity(48));
            STANDARD
                .decode_vec(text, &mut seed)
                .map_err(|_| refuse("signer.seed must be standard base64"))?;
            if seed.len() != 32 {
                return Err(refuse("signer.seed must be 32 bytes"));
            }
            if did.starts_with("did:key:") {
                let pair = crate::keys::Ed25519KeyPair::from_seed_slice(&seed)?;
                if did_key_key(&did).as_deref() != Some(&pair.public_key()[..]) {
                    return Err(refuse("signer.seed is not the key of signer.did"));
                }
            }
            Some(seed)
        }
        Some(_) => return Err(refuse("signer.seed must be standard base64 or null")),
    };
    Ok(Signer {
        did,
        verification_method,
        created,
        seed,
    })
}

/// The record with its proof when the signer has a seed, and whether it is
/// signed. A record that would not read back, or whose proof does not
/// verify, is refused.
fn sign(record: Map<String, Value>, signer: &Signer) -> Result<Value> {
    let mut record = Value::Object(record);
    if crate::attenuation::json_nesting_exceeds(&record, MAX_DOCUMENT_NESTING) {
        return Err(refuse(
            "the record nests too deeply for a reader to take it back",
        ));
    }
    let signed = match &signer.seed {
        None => false,
        Some(seed) => {
            let options = BuildProofOptions::new(&signer.verification_method, &signer.created);
            let proof = data_integrity::build_proof(&record, seed, &options)?;
            if let Value::Object(members) = &mut record {
                members.insert("proof".into(), proof);
            }
            let pair = crate::keys::Ed25519KeyPair::from_seed_slice(seed)?;
            if !crate::proof_json::verify_eddsa(&record, &pair.public_key())? {
                return Err(refuse("the record's proof does not verify"));
            }
            true
        }
    };
    Ok(json!({"document": record.to_string(), "signed": signed}))
}

// ---------------------------------------------------------------------------
// Signed heads and whole trails
// ---------------------------------------------------------------------------

/// A head read from its text: where it says the chain stood (when it is
/// well formed), and why it does not verify.
struct HeadCheck {
    declared: Option<ChainState>,
    reasons: Vec<String>,
}

fn read_head(document: &str, key: Option<&[u8; 32]>) -> HeadCheck {
    let malformed = || HeadCheck {
        declared: None,
        reasons: vec!["head_malformed".into()],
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
    HeadCheck {
        declared: Some(ChainState {
            count,
            head: declared.into(),
        }),
        reasons: proof_reasons(&head, head.get("signedBy"), key, "head_"),
    }
}

/// Where a signed head says the chain stood, once its signature verifies
/// under `key` and its proof names a key of its `signedBy`. Else the
/// reasons.
pub fn check_head(document: &str, key: &[u8]) -> core::result::Result<ChainState, Vec<String>> {
    let key = <[u8; 32]>::try_from(key)
        .ok()
        .filter(|k| crate::keys::strict_verifying_key(k).is_ok());
    let head = read_head(document, key.as_ref());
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
/// lines too), and then nothing else is checked. Else, with a head:
/// `head_malformed` alone, or the head's proof reasons
/// (`head_proof_invalid`, `head_proof_not_by_signer`,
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
    let start = after.cloned().unwrap_or_else(ChainState::genesis);
    check_state(&start)?;
    for state in must_hold {
        check_state(state)?;
    }
    let head = head.map(|h| read_head(h.document, h.key.as_ref()));
    let mut wanted: BTreeSet<u64> = must_hold.iter().map(|s| s.count).collect();
    wanted.extend(
        head.iter()
            .filter_map(|h| h.declared.as_ref().map(|d| d.count)),
    );
    if wanted.iter().any(|&c| c != 0 && c < start.count) {
        return Err(refuse(
            "a count to check lies before `after`: read the trail from its start",
        ));
    }

    let mut chain = start.clone();
    let mut broken_at: Option<u64> = None;
    let mut total = start.count;
    // The hash of the entry at each count to check.
    let mut found: BTreeMap<u64, String> = BTreeMap::new();
    let mut malformed: Option<usize> = None;
    for (number, raw) in text.split('\n').enumerate() {
        if raw.is_empty() {
            continue;
        }
        let Some(line) = parse_line(raw) else {
            malformed = Some(number + 1);
            break;
        };
        let next = total
            .checked_add(1)
            .ok_or_else(|| refuse("the trail is too long to count"))?;
        if broken_at.is_none() {
            if follows(&line, &chain) {
                // The good part never runs past the lines read.
                chain = ChainState {
                    count: next,
                    head: line.entry_hash.clone(),
                };
            } else {
                broken_at = Some(total);
            }
        }
        total = next;
        if wanted.contains(&total) {
            found.insert(total, line.entry_hash);
        }
    }
    if let Some(number) = malformed {
        return Ok(TrailCheck {
            ok: false,
            reasons: vec![format!("line_malformed:{number}")],
            broken_at: Some(broken_at.unwrap_or(total)),
            state: None,
            proven_count: 0,
        });
    }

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
    let chain_reason = broken_at.map(|seq| format!("chain_broken_at_seq:{seq}"));
    match head {
        Some(HeadCheck {
            declared: Some(declared),
            reasons: head_reasons,
        }) => {
            reasons.extend(head_reasons);
            reasons.extend(chain_reason);
            reasons.extend(holds(&declared).map(String::from));
            proven = declared.count;
        }
        Some(HeadCheck {
            declared: None,
            reasons: head_reasons,
        }) => reasons.extend(head_reasons),
        None => reasons.extend(chain_reason),
    }
    for state in must_hold {
        if let Some(word) = holds(state) {
            if !reasons.iter().any(|r| r == word) {
                reasons.push(word.into());
            }
        }
    }
    let ok = reasons.is_empty() && broken_at.is_none();
    Ok(TrailCheck {
        ok,
        reasons,
        broken_at,
        state: ok.then_some(chain),
        proven_count: if ok { proven } else { 0 },
    })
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
            refuse(match problem {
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
/// declares (`head_mismatch`) and its count (`count_mismatch`). The state
/// is given only when every check passed.
pub fn verify_export(document: &str, key: Option<&[u8; 32]>) -> (Vec<String>, Option<ChainState>) {
    let refused = |word: &str| (vec![word.to_string()], None);
    let export = match crate::authority_state::parse_json_no_duplicates(document) {
        Ok(export @ Value::Object(_)) => export,
        _ => return refused("manifest_malformed"),
    };
    if export.get("entries").is_some_and(|e| !e.is_array()) {
        return refused("manifest_malformed");
    }
    if export.get("type").and_then(Value::as_str) != Some(TRAIL_EXPORT_TYPE) {
        return refused("not_a_trail_export");
    }
    // An export always lists its entries, even when there are none.
    let Some(entries) = export.get("entries").and_then(Value::as_array) else {
        return refused("manifest_malformed");
    };
    let mut reasons = proof_reasons(&export, export.get("exportedBy"), key, "");
    let mut chain = ChainState::genesis();
    let mut broken = false;
    for (index, given) in entries.iter().enumerate() {
        let Some(line) = export_entry(given) else {
            reasons.push(format!("entry_malformed:{index}"));
            return (reasons, None);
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
    let state = (reasons.is_empty() && !broken).then_some(chain);
    (reasons, state)
}

/// Check a human-oversight attestation: that it is one, that its subject
/// names a reviewer, an action and a decision (`oversight_malformed`), and
/// its proof, which must name a key of its `issuer`. The answer is the
/// reasons and whether the issuer is the reviewer it names.
///
/// A yes means the issuer signed it. It does not mean the named reviewer
/// reviewed anything: the issuer can name anyone. Ask that the issuer is
/// the reviewer, or a party you trust to speak for them.
pub fn verify_oversight(document: &str, key: Option<&[u8; 32]>) -> (Vec<String>, bool) {
    let Ok(record) = crate::authority_state::parse_json_no_duplicates(document) else {
        return (vec!["oversight_malformed".into()], false);
    };
    let is_oversight = match record.get("type") {
        Some(Value::String(t)) => t == OVERSIGHT_TYPE,
        Some(Value::Array(types)) => types.iter().any(|t| t == OVERSIGHT_TYPE),
        _ => false,
    };
    if !is_oversight {
        return (vec!["not_an_oversight_attestation".into()], false);
    }
    let subject = record.get("credentialSubject");
    let named = |name: &str| subject.and_then(|s| s.get(name)).and_then(Value::as_str);
    if ["reviewer", "actionRef", "decision"]
        .iter()
        .any(|n| named(n).is_none_or(str::is_empty))
    {
        return (vec!["oversight_malformed".into()], false);
    }
    let issuer = match record.get("issuer") {
        Some(Value::Object(o)) => o.get("id"),
        other => other,
    };
    let reasons = proof_reasons(&record, issuer, key, "");
    let issuer_is_reviewer =
        reasons.is_empty() && issuer.and_then(Value::as_str) == named("reviewer");
    (reasons, issuer_is_reviewer)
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
        .ok_or_else(|| refuse(format!("{what} must be an object")))?;
    if let Some(name) = object.keys().find(|n| !allowed.contains(&n.as_str())) {
        let shown: String = name.chars().take(40).collect();
        return Err(refuse(format!(
            "{what} holds {shown:?}, a member it does not take. It takes: {}",
            allowed.join(", ")
        )));
    }
    Ok(object)
}

fn text_member(object: &Map<String, Value>, name: &str, what: &str) -> Result<String> {
    object
        .get(name)
        .and_then(Value::as_str)
        .map(String::from)
        .ok_or_else(|| refuse(format!("{what}.{name} must be text")))
}

fn optional_text(object: &Map<String, Value>, name: &str, what: &str) -> Result<Option<String>> {
    match object.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(refuse(format!("{what}.{name} must be text or null"))),
    }
}

/// A chain state from `{"count", "head"}`.
fn state_from(given: &Value, what: &str) -> Result<ChainState> {
    let object = members(Some(given), what, &["count", "head"])?;
    let count = object
        .get("count")
        .and_then(Value::as_u64)
        .ok_or_else(|| refuse(format!("{what}.count must be a whole number from 0")))?;
    let head = text_member(object, "head", what)?;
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

fn state_json(state: &ChainState) -> Value {
    json!({"count": state.count, "head": state.head})
}

/// The key a check needs. Leaving it out is an error, never a skipped
/// check. A key that is not usable is `None`, and nothing verifies.
fn required_key(request: &Map<String, Value>, name: &str) -> Result<Option<[u8; 32]>> {
    match request.get(name) {
        None | Some(Value::Null) => Err(refuse(format!(
            "{name} is required: a signature is never taken unchecked"
        ))),
        Some(given) => Ok(public_key(given)),
    }
}

fn new_entry(given: Option<&Value>) -> Result<NewEntry> {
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
        Some(_) => return Err(refuse("entry.metadata must be an object or null")),
    };
    Ok(NewEntry {
        timestamp: text_member(entry, "timestamp", "entry")?,
        action: text_member(entry, "action", "entry")?,
        actor: optional_text(entry, "actor", "entry")?,
        resource: optional_text(entry, "resource", "entry")?,
        decision: optional_text(entry, "decision", "entry")?,
        metadata,
    })
}

fn request_members<'a>(request: &'a Value, allowed: &[&str]) -> Result<&'a Map<String, Value>> {
    crate::rule_request::object(request, allowed)
}

/// `{"state": C | null, "entry": E}` to `{"line", "entryHash", "state"}`.
pub(crate) fn trail_append_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let request = request_members(request, &["fn", "state", "entry"])?;
    let state = optional_state(request.get("state"), "state")?.unwrap_or_else(ChainState::genesis);
    let entry = new_entry(request.get("entry"))?;
    let (line, after) = append(&state, entry)?;
    Ok(json!({"line": line, "entryHash": after.head, "state": state_json(&after)}))
}

/// `{"text", "after", "mustHold", "signedHead", "publicKey"}` to `{"ok",
/// "reasons", "brokenAt", "state", "provenCount"}`.
pub(crate) fn trail_read_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let request = request_members(
        request,
        &["fn", "text", "after", "mustHold", "signedHead", "publicKey"],
    )?;
    let text = request
        .get("text")
        .and_then(Value::as_str)
        .ok_or_else(|| refuse("text must be the trail's text"))?;
    let after = optional_state(request.get("after"), "after")?;
    let must_hold = match request.get("mustHold") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(states)) => states
            .iter()
            .map(|s| state_from(s, "mustHold[]"))
            .collect::<Result<Vec<_>>>()?,
        Some(_) => return Err(refuse("mustHold must be a list of chain states")),
    };
    let head = match request.get("signedHead") {
        None | Some(Value::Null) => {
            if !matches!(request.get("publicKey"), None | Some(Value::Null)) {
                return Err(refuse(
                    "publicKey checks signedHead, and no signedHead is given",
                ));
            }
            None
        }
        Some(Value::String(document)) => Some(HeadToCheck {
            document,
            key: required_key(request, "publicKey")?,
        }),
        Some(_) => return Err(refuse("signedHead must be the head's text")),
    };
    let check = check_text(text, after.as_ref(), &must_hold, head.as_ref())?;
    Ok(json!({
        "ok": check.ok,
        "reasons": check.reasons,
        "brokenAt": check.broken_at,
        "state": check.state.as_ref().map(state_json),
        "provenCount": check.proven_count,
    }))
}

/// A signed statement of where a chain stands: `{"state", "signer"}` to
/// `{"document", "signed"}`.
pub(crate) fn signed_head_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let request = request_members(request, &["fn", "state", "signer"])?;
    let state = state_from(
        request
            .get("state")
            .ok_or_else(|| refuse("state is required"))?,
        "state",
    )?;
    let signer = signer_from(request.get("signer"))?;
    let mut head = Map::new();
    head.insert("@context".into(), CONTEXT.into());
    head.insert("type".into(), TRAIL_HEAD_TYPE.into());
    head.insert("count".into(), state.count.into());
    head.insert("head".into(), state.head.into());
    head.insert("signedBy".into(), signer.did.clone().into());
    head.insert("signedAt".into(), signer.created.clone().into());
    sign(head, &signer)
}

/// A whole trail as one signed document: `{"text", "signer"}` to
/// `{"document", "signed", "state"}`. The text must be a good chain from its
/// start.
pub(crate) fn signed_export_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let request = request_members(request, &["fn", "text", "signer"])?;
    let text = request
        .get("text")
        .and_then(Value::as_str)
        .ok_or_else(|| refuse("text must be the trail's text"))?;
    let signer = signer_from(request.get("signer"))?;
    let (entries, state) = whole_trail(text)?;
    let mut export = Map::new();
    export.insert("@context".into(), CONTEXT.into());
    export.insert("type".into(), TRAIL_EXPORT_TYPE.into());
    export.insert("count".into(), state.count.into());
    export.insert("head".into(), state.head.clone().into());
    export.insert("exportedBy".into(), signer.did.clone().into());
    export.insert("exportedAt".into(), signer.created.clone().into());
    export.insert("entries".into(), Value::Array(entries));
    let mut answer = sign(export, &signer)?;
    answer["state"] = state_json(&state);
    Ok(answer)
}

/// Whether a signed export is whole and signed by this key: `{"document",
/// "publicKey"}` to `{"ok", "reasons", "state"}`.
pub(crate) fn verify_export_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let request = request_members(request, &["fn", "document", "publicKey"])?;
    let document = request
        .get("document")
        .and_then(Value::as_str)
        .ok_or_else(|| refuse("document must be the export's text"))?;
    let key = required_key(request, "publicKey")?;
    let (reasons, state) = verify_export(document, key.as_ref());
    let ok = reasons.is_empty() && state.is_some();
    Ok(json!({
        "ok": ok,
        "reasons": reasons,
        "state": state.filter(|_| ok).as_ref().map(state_json),
    }))
}

/// A signed record that a person looked at something: `{"signer",
/// "reviewer", "actionRef", "decision", "note"?, "reviewedAt"?}` to
/// `{"document", "signed"}`. It says what its signer states, and proves
/// nothing about the reviewer.
pub(crate) fn build_oversight_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let request = request_members(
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
    let signer = signer_from(request.get("signer"))?;
    let mut subject = Map::new();
    for name in ["reviewer", "actionRef", "decision"] {
        let text = text_member(request, name, "request")?;
        if text.is_empty() {
            return Err(refuse(format!("{name} must not be empty")));
        }
        subject.insert(name.into(), text.into());
    }
    if let Some(note) = optional_text(request, "note", "request")?.filter(|n| !n.is_empty()) {
        subject.insert("note".into(), note.into());
    }
    let reviewed_at =
        match optional_text(request, "reviewedAt", "request")?.filter(|t| !t.is_empty()) {
            Some(time) => {
                crate::time::parse_protocol_time_ns(&time).map_err(|_| {
                    refuse("reviewedAt must be a protocol time such as 2026-01-01T00:00:00Z")
                })?;
                time
            }
            None => signer.created.clone(),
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
    sign(record, &signer)
}

/// Whether a human-oversight attestation is signed by this key:
/// `{"document", "publicKey"}` to `{"ok", "reasons", "issuerIsReviewer"}`.
pub(crate) fn verify_oversight_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let request = request_members(request, &["fn", "document", "publicKey"])?;
    let document = request
        .get("document")
        .and_then(Value::as_str)
        .ok_or_else(|| refuse("document must be the attestation's text"))?;
    let key = required_key(request, "publicKey")?;
    let (reasons, issuer_is_reviewer) = verify_oversight(document, key.as_ref());
    Ok(json!({
        "ok": reasons.is_empty(),
        "reasons": reasons,
        "issuerIsReviewer": issuer_is_reviewer,
    }))
}
