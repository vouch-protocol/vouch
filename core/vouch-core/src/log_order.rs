//! Which record came first, shown by a public log.
//!
//! A verifier names a log it trusts by the log's key and its identifier, and
//! holds a current signed tree head of its own. A record's place is proven by
//! evidence (its index, a signed tree head and an inclusion proof), or read
//! from the verifier's own read of the whole log. A record's place is keyed by
//! its signed form, never by the `id` its signer chose.
//!
//! This is the same as `vouch/profiles/pacing/ordering.py`. Times stay as the
//! text the tree head carries. A log entry is a record (a JSON object), a
//! string, or a 32-byte digest, which a request marks in `digestEntries`.
//!
//! One narrow difference, on the refusing side: text holding a whole number
//! outside the 64-bit range cannot be read back here, so it counts as an
//! entry that could be anything.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::decision::{key_entry_from_json, KeyEntry};
use crate::error::{CoreError, Result};
use crate::merkle::{self, Hash};
use crate::pace::Proofs;
use crate::robotics::mb64;
use crate::rule_request::{object, refuse, refused, unknown_rule};

pub(crate) const ORDERING_PROVEN: &str = "proven";
pub(crate) const ORDERING_OBSERVED: &str = "observed";
pub(crate) const ORDERING_ASSERTED: &str = "asserted";

pub(crate) const REASON_ORDERING_UNPROVEN: &str = "ordering_not_proven";
pub(crate) const REASON_LOG_EVIDENCE_INVALID: &str = "log_inclusion_not_proven";
pub(crate) const REASON_LOG_INDEX_MISMATCH: &str = "log_index_mismatch";
pub(crate) const REASON_TRUSTED_HEAD_MISSING: &str = "trusted_head_missing";
pub(crate) const REASON_TRUSTED_HEAD_EMPTY: &str = "trusted_head_empty";
pub(crate) const REASON_LOG_SCAN_MISSING: &str = "log_scan_not_supplied";
pub(crate) const REASON_LOG_SCAN_MISMATCH: &str = "log_scan_mismatch";
pub(crate) const REASON_LOG_SCAN_INCOMPLETE: &str = "log_scan_incomplete";

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[
    REASON_LOG_EVIDENCE_INVALID,
    REASON_LOG_INDEX_MISMATCH,
    REASON_LOG_SCAN_INCOMPLETE,
    REASON_LOG_SCAN_MISMATCH,
    REASON_LOG_SCAN_MISSING,
    REASON_ORDERING_UNPROVEN,
    REASON_TRUSTED_HEAD_EMPTY,
    REASON_TRUSTED_HEAD_MISSING,
];

/// The rules of `pacing.ordering`.
const RULES: &[&str] = &[
    "pacing.ordering.headFailure",
    "pacing.ordering.currentSize",
    "pacing.ordering.verifiedHead",
    "pacing.ordering.consistentWithHead",
    "pacing.ordering.logEvidence",
    "pacing.ordering.asRecord",
    "pacing.ordering.isOpaque",
    "pacing.ordering.signedForm",
    "pacing.ordering.positionKey",
    "pacing.ordering.contentKey",
    "pacing.ordering.provenPositions",
    "pacing.ordering.provePosition",
    "pacing.ordering.scanEvidence",
    "pacing.ordering.readLog",
    "pacing.ordering.assertedIndex",
    "pacing.ordering.claimedIndexConflicts",
    "pacing.ordering.evidenceFor",
];

/// Python's `vouch._limits.MAX_NESTING`.
const MAX_NESTING: usize = 128;

/// The longest whole number Python reads from text, in digits.
const MAX_INT_DIGITS: usize = 4300;

const SIGNED_TREE_HEAD_TYPE: &str = crate::transparency::SIGNED_TREE_HEAD_TYPE;

fn too_deep(value: &Value) -> bool {
    crate::attenuation::json_nesting_exceeds(value, MAX_NESTING)
}

// ---------------------------------------------------------------------------
// The trusted log
// ---------------------------------------------------------------------------

/// The verifier's trust anchor for an append-only log.
pub(crate) struct TrustedLog<'a> {
    key: Option<Vec<u8>>,
    mldsa: Option<Vec<u8>>,
    proofs: Proofs,
    log_id: &'a str,
    head: &'a Value,
}

/// What a verified tree head says.
#[derive(Clone, Copy)]
pub(crate) struct Head<'a> {
    pub(crate) issuer: &'a str,
    pub(crate) size: u64,
    pub(crate) root: &'a str,
    subject: &'a Value,
}

/// Where a record sits in the trusted log.
#[derive(Clone, Debug)]
pub(crate) struct LogPosition {
    pub(crate) index: u64,
    pub(crate) tree_size: u64,
    /// The time of the tree head, as it is written.
    pub(crate) logged_by: String,
    /// The same time in microseconds, which is what Python compares.
    pub(crate) logged_by_us: i128,
}

impl LogPosition {
    pub(crate) fn to_json(&self) -> Value {
        json!({
            "index": self.index,
            "treeSize": self.tree_size,
            "loggedBy": self.logged_by,
        })
    }
}

/// A protocol time in whole microseconds, as Python's `parse_iso` keeps it.
pub(crate) fn micros(text: &str) -> Option<i128> {
    let ns = crate::time::parse_protocol_time_ns(text).ok()?;
    Some(ns.div_euclid(1000))
}

/// The protocol time of `micros`, with a fraction only when there is one.
/// `None` outside the years Python can hold.
pub(crate) fn micros_text(micros: i128) -> Option<String> {
    let seconds = i64::try_from(micros.div_euclid(1_000_000)).ok()?;
    // 0001-01-01T00:00:00Z to 9999-12-31T23:59:59Z.
    if !(-62_135_596_800..=253_402_300_799).contains(&seconds) {
        return None;
    }
    let whole = crate::time::epoch_seconds_to_iso(seconds);
    Some(match micros.rem_euclid(1_000_000) {
        0 => whole,
        fraction => format!("{}.{fraction:06}Z", whole.trim_end_matches('Z')),
    })
}

/// The time of a tree head: its text and its microseconds.
fn head_time(head: &Value) -> Option<(&str, i128)> {
    let text = head.get("validFrom")?.as_str()?;
    Some((text, micros(text)?))
}

impl<'a> TrustedLog<'a> {
    /// `{"publicKey", "logId", "head"?, "mldsaPublicKey"?,
    /// "requirePostQuantum"?}`. A log needs its `logId`. With an
    /// `mldsaPublicKey` every tree head needs both proofs. Without one,
    /// `requirePostQuantum` decides as it does for a pacing record.
    pub(crate) fn from_json(value: &'a Value) -> Result<TrustedLog<'a>> {
        let members = object(
            value,
            &[
                "publicKey",
                "logId",
                "head",
                "mldsaPublicKey",
                "requirePostQuantum",
            ],
        )?;
        let log_id = members
            .get("logId")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
            .ok_or_else(|| refused("a trusted log needs its log_id"))?;
        let key = members
            .get("publicKey")
            .and_then(|key| match key_entry_from_json(key) {
                KeyEntry::Ed25519(raw) => Some(raw),
                _ => None,
            });
        let mldsa = match members.get("mldsaPublicKey") {
            None | Some(Value::Null) => None,
            Some(key) => Some(
                crate::decision::mldsa_key_from_json(key)
                    .ok_or_else(|| refused("a trusted log's ML-DSA key is not a usable one"))?,
            ),
        };
        if !matches!(
            members.get("requirePostQuantum"),
            None | Some(Value::Null | Value::Bool(_))
        ) {
            return refuse("a trusted log's post-quantum rule is true or false");
        }
        Ok(TrustedLog {
            key,
            mldsa,
            proofs: Proofs::of(members)?,
            log_id,
            head: members.get("head").unwrap_or(&Value::Null),
        })
    }

    /// A tree head's subject, if this log signed it for this `logId`.
    pub(crate) fn verified_head<'h>(&self, tree_head: &'h Value) -> Option<Head<'h>> {
        let members = tree_head.as_object()?;
        if too_deep(tree_head) {
            return None;
        }
        let is_head = match members.get("type") {
            Some(Value::String(t)) => t == SIGNED_TREE_HEAD_TYPE,
            Some(Value::Array(types)) => types
                .iter()
                .any(|t| t.as_str() == Some(SIGNED_TREE_HEAD_TYPE)),
            _ => false,
        };
        let issuer = match members.get("issuer") {
            Some(Value::Object(issuer)) => issuer.get("id"),
            other => other,
        }
        .and_then(Value::as_str)
        .filter(|issuer| !issuer.is_empty())?;
        let names_issuer = |proof: &Value| {
            proof.as_object().is_some_and(|proof| {
                proof.get("proofPurpose").and_then(Value::as_str) == Some("assertionMethod")
                    && crate::verification_method::proof_method_names(proof, issuer)
            })
        };
        let named = match members.get("proof")? {
            Value::Array(set) => set.iter().all(names_issuer),
            one => names_issuer(one),
        };
        if !is_head || !named {
            return None;
        }
        let subject = members.get("credentialSubject")?;
        let size = subject.as_object()?.get("treeSize")?.as_u64()?;
        let root = subject.get("rootHash")?.as_str()?;
        let key = self.key.as_ref()?;
        if root.is_empty()
            || !crate::signed_record::did_key_allows(issuer, key)
            || subject.get("logId").and_then(Value::as_str) != Some(self.log_id)
            || self
                .proofs
                .signature_refusal(tree_head, Some(issuer), key, self.mldsa.as_deref(), false)
                .is_some()
        {
            return None;
        }
        Some(Head {
            issuer,
            size,
            root,
            subject,
        })
    }

    /// The verifier's own head, when it verifies.
    fn own_head(&self) -> Option<Head<'a>> {
        self.verified_head(self.head)
    }

    /// The log size the verifier's own head proves.
    pub(crate) fn current_size(&self) -> Option<u64> {
        self.own_head().map(|head| head.size)
    }

    /// Why the verifier's own head pins no history, or `None`.
    pub(crate) fn head_failure(&self) -> Option<&'static str> {
        match self.current_size() {
            None => Some(REASON_TRUSTED_HEAD_MISSING),
            Some(0) => Some(REASON_TRUSTED_HEAD_EMPTY),
            Some(_) => None,
        }
    }

    /// True when `tree_head` describes a prefix of the verifier's own head.
    pub(crate) fn consistent_with_head(&self, tree_head: &Value, proof: &Value) -> bool {
        match self.own_head() {
            Some(mine) => self.consistent(mine, tree_head, proof),
            None => false,
        }
    }

    fn consistent(&self, mine: Head<'_>, tree_head: &Value, proof: &Value) -> bool {
        let Some(theirs) = self.verified_head(tree_head) else {
            return false;
        };
        if theirs.size > mine.size {
            return false;
        }
        if theirs.size == mine.size {
            return theirs.root == mine.root;
        }
        let Some(steps) = proof.as_array().and_then(|steps| {
            steps
                .iter()
                .map(|step| step.as_str().and_then(merkle::decode_hash))
                .collect::<Option<Vec<_>>>()
        }) else {
            return false;
        };
        let (Some(old), Some(new)) = (
            merkle::decode_hash(theirs.root),
            merkle::decode_hash(mine.root),
        ) else {
            return false;
        };
        theirs.issuer == mine.issuer
            && theirs.subject.get("logId") == mine.subject.get("logId")
            && merkle::verify_consistency(theirs.size, mine.size, &steps, &old, &new)
    }

    /// One piece of evidence for one log entry (an object or a string).
    fn prove_one(&self, entry: &Value, evidence: &Map<String, Value>) -> Option<LogPosition> {
        let index = evidence.get("index")?.as_u64()?;
        let path = evidence.get("inclusionProof")?.as_array()?;
        if !path.iter().all(Value::is_string) {
            return None;
        }
        let mine = self.own_head()?;
        if index >= mine.size {
            return None;
        }
        let tree_head = evidence.get("treeHead")?;
        let subject = self.verified_head(tree_head)?;
        let proof = evidence.get("consistencyProof").unwrap_or(&Value::Null);
        if !self.consistent(mine, tree_head, proof) {
            return None;
        }
        let mut logged = entry;
        if let Some(given) = evidence.get("entry") {
            logged = given;
            if position_key(logged)? != position_key(entry)? {
                return None;
            }
        }
        let leaf = leaf(logged)?;
        let steps = path
            .iter()
            .map(|step| step.as_str().and_then(merkle::decode_hash))
            .collect::<Option<Vec<_>>>()?;
        let root = merkle::decode_hash(subject.root)?;
        if !merkle::verify_audit_path(&leaf, index, subject.size, &steps, &root) {
            return None;
        }
        let (logged_by, logged_by_us) = head_time(tree_head)?;
        Some(LogPosition {
            index,
            tree_size: subject.size,
            logged_by: logged_by.to_string(),
            logged_by_us,
        })
    }

    /// Every index at which `entry`, in any of its forms, is proven to sit.
    pub(crate) fn proven_positions(&self, entry: &Value, evidence: &Value) -> Vec<LogPosition> {
        match entry {
            Value::Object(_) if !too_deep(entry) => {}
            Value::String(_) => {}
            _ => return Vec::new(),
        }
        let items: Vec<&Map<String, Value>> = match evidence {
            Value::Object(one) => vec![one],
            Value::Array(items) => items.iter().filter_map(Value::as_object).collect(),
            _ => Vec::new(),
        };
        let mut found: BTreeMap<u64, LogPosition> = BTreeMap::new();
        for item in items {
            let Some(position) = self.prove_one(entry, item) else {
                continue;
            };
            if found
                .get(&position.index)
                .is_none_or(|known| position.logged_by_us < known.logged_by_us)
            {
                found.insert(position.index, position);
            }
        }
        found.into_values().collect()
    }

    /// The record's first proven position. Only an object is a record.
    pub(crate) fn prove_position(&self, record: &Value, evidence: &Value) -> Option<LogPosition> {
        if !record.is_object() {
            return None;
        }
        self.proven_positions(record, evidence).into_iter().next()
    }
}

// ---------------------------------------------------------------------------
// Log entries
// ---------------------------------------------------------------------------

/// The exact log entry (32 bytes) for an object or a string. For an object it
/// is also Python's `digest_of`. A float such as `1e20` is hashed as RFC 8785
/// writes it, in full digits, as Python's `exact_canonical_text(floats=False)`
/// does: a whole number past 64 bits never gets this far, because the request
/// reader refuses it.
pub(crate) fn leaf(entry: &Value) -> Option<Hash> {
    match entry {
        Value::Object(_) => Some(Sha256::digest(crate::jcs::canonicalize(entry)).into()),
        Value::String(text) => Some(Sha256::digest(text.as_bytes()).into()),
        _ => None,
    }
}

/// How deep the value nests, when Python's `json.loads` would read the text.
/// It takes `NaN`, `Infinity` and any `\u` escape. The walk keeps its own
/// stack.
fn python_json_depth(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut at = 0usize;
    let mut open: Vec<u8> = Vec::new();
    let mut deepest = 0usize;
    let space = |at: &mut usize| {
        while matches!(bytes.get(*at), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            *at += 1;
        }
    };
    let string = |at: &mut usize| -> Option<()> {
        if bytes.get(*at) != Some(&b'"') {
            return None;
        }
        *at += 1;
        loop {
            match *bytes.get(*at)? {
                b'"' => break,
                b'\\' => match *bytes.get(*at + 1)? {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => *at += 2,
                    b'u' => {
                        let hex = bytes.get(*at + 2..*at + 6)?;
                        if !hex.iter().all(u8::is_ascii_hexdigit) {
                            return None;
                        }
                        *at += 6;
                    }
                    _ => return None,
                },
                0..=0x1f => return None,
                _ => *at += 1,
            }
        }
        *at += 1;
        Some(())
    };
    let digits = |at: &mut usize| {
        let start = *at;
        while bytes.get(*at).is_some_and(u8::is_ascii_digit) {
            *at += 1;
        }
        *at - start
    };
    // A member's name and its colon.
    let name = |at: &mut usize| -> Option<()> {
        space(at);
        string(at)?;
        space(at);
        if bytes.get(*at) != Some(&b':') {
            return None;
        }
        *at += 1;
        Some(())
    };
    'value: loop {
        space(&mut at);
        match *bytes.get(at)? {
            opener @ (b'{' | b'[') => {
                at += 1;
                open.push(opener);
                deepest = deepest.max(open.len());
                space(&mut at);
                let closer = if opener == b'{' { b'}' } else { b']' };
                if bytes.get(at) != Some(&closer) {
                    if opener == b'{' {
                        name(&mut at)?;
                    }
                    continue 'value;
                }
            }
            b'"' => string(&mut at)?,
            _ => {
                let rest = &bytes[at..];
                let word = [
                    &b"true"[..],
                    b"false",
                    b"null",
                    b"NaN",
                    b"Infinity",
                    b"-Infinity",
                ]
                .into_iter()
                .find(|word| rest.starts_with(word));
                if let Some(word) = word {
                    at += word.len();
                } else {
                    if bytes.get(at) == Some(&b'-') {
                        at += 1;
                    }
                    let whole = if bytes.get(at) == Some(&b'0') {
                        at += 1;
                        1
                    } else {
                        digits(&mut at)
                    };
                    if whole == 0 {
                        return None;
                    }
                    let mut float = false;
                    if bytes.get(at) == Some(&b'.')
                        && bytes.get(at + 1).is_some_and(u8::is_ascii_digit)
                    {
                        at += 1;
                        digits(&mut at);
                        float = true;
                    }
                    if matches!(bytes.get(at), Some(b'e' | b'E')) {
                        let mut after = at + 1;
                        if matches!(bytes.get(after), Some(b'+' | b'-')) {
                            after += 1;
                        }
                        if digits(&mut after) > 0 {
                            at = after;
                            float = true;
                        }
                    }
                    if !float && whole > MAX_INT_DIGITS {
                        return None;
                    }
                }
            }
        }
        // After a value: close what is open, or go on to the next one.
        loop {
            space(&mut at);
            let Some(&opener) = open.last() else {
                return (at == bytes.len()).then_some(deepest);
            };
            let closer = if opener == b'{' { b'}' } else { b']' };
            match *bytes.get(at)? {
                b',' => {
                    at += 1;
                    if opener == b'{' {
                        name(&mut at)?;
                    }
                    continue 'value;
                }
                byte if byte == closer => {
                    at += 1;
                    open.pop();
                }
                _ => return None,
            }
        }
    }
}

/// The object a string stands for: its bytes are exactly the object's
/// canonical JSON, and it nests no deeper than a record may.
fn record_in(text: &str) -> Option<Value> {
    if !text.starts_with('{') || python_json_depth(text)? > MAX_NESTING {
        return None;
    }
    let value = crate::jcs::parse_deep(text).ok()?;
    (value.is_object() && crate::jcs::canonicalize(&value) == text.as_bytes()).then_some(value)
}

/// The JSON object a log entry stands for, or `None`.
pub(crate) fn as_record(entry: &Value) -> Option<Value> {
    match entry {
        Value::Object(_) => (!too_deep(entry)).then(|| entry.clone()),
        Value::String(text) => record_in(text),
        _ => None,
    }
}

/// True when a string holds a JSON object that is not in canonical form, so
/// it could be any record.
fn is_opaque_text(text: &str) -> bool {
    text.trim_start_matches([' ', '\t', '\r', '\n'])
        .starts_with('{')
        && python_json_depth(text).is_some_and(|depth| depth <= MAX_NESTING)
        && record_in(text).is_none()
}

/// A record with every proof `@context` that equals the document's removed.
pub(crate) fn signed_form(record: &Value) -> Value {
    let mut copy = record.clone();
    let Some(members) = copy.as_object_mut() else {
        return copy;
    };
    let context = members.get("@context").cloned().unwrap_or(Value::Null);
    let strip = |proof: &mut Value| {
        if let Some(proof) = proof.as_object_mut() {
            if proof
                .get("@context")
                .is_some_and(|own| crate::pace::py_eq(own, &context))
            {
                proof.shift_remove("@context");
            }
        }
    };
    match members.get_mut("proof") {
        Some(Value::Array(proofs)) => proofs.iter_mut().for_each(strip),
        Some(proof) => strip(proof),
        None => {}
    }
    copy
}

/// The key that gives a record its place in the log.
pub(crate) fn position_key(record: &Value) -> Option<String> {
    match record {
        Value::Object(_) => {
            if too_deep(record) {
                return None;
            }
            leaf(&signed_form(record)).map(|digest| mb64(&digest))
        }
        Value::String(text) => match record_in(text) {
            Some(parsed) => position_key(&parsed),
            None => leaf(record).map(|digest| mb64(&digest)),
        },
        _ => None,
    }
}

/// A record's identity: the digest of its canonical JSON without its proof.
pub(crate) fn content_key(record: &Value) -> Option<String> {
    if !record.is_object() || too_deep(record) {
        return None;
    }
    let content = crate::proof_json::unsecured_document(record).ok()?;
    leaf(&content).map(|digest| mb64(&digest))
}

/// A record's evidence in a map filed by position key.
pub(crate) fn evidence_for<'a>(evidence: &'a Value, record: &Value) -> Option<&'a Value> {
    evidence.as_object()?.get(&position_key(record)?)
}

/// A signer-written log index, when it is a whole number of zero or more.
pub(crate) fn asserted_index(subject: &Value, field: &str) -> Option<u64> {
    subject.as_object()?.get(field)?.as_u64()
}

/// True when a record names a log index and it is not the proven one.
pub(crate) fn claimed_index_conflicts(subject: &Value, proven: u64, field: &str) -> bool {
    subject.as_object().is_some_and(|s| s.contains_key(field))
        && asserted_index(subject, field) != Some(proven)
}

// ---------------------------------------------------------------------------
// The verifier's own read of the log
// ---------------------------------------------------------------------------

/// Every entry of the log up to the verifier's head, which hashes to its root.
pub(crate) struct LogScan<'a> {
    pub(crate) size: u64,
    pub(crate) logged_by: String,
    entries: &'a [Value],
    digests: BTreeSet<u64>,
    first: BTreeMap<String, u64>,
    pub(crate) opaque: Vec<u64>,
}

/// Why a scan cannot be built, and the entry at fault when one is.
pub(crate) type ScanRefusal = (&'static str, Option<u64>);

/// Multibase text read as Python's `_common.unmb64` reads it: letters outside
/// the alphabet are passed over.
pub(crate) fn unmb64(text: &str) -> Option<Vec<u8>> {
    let body = text.strip_prefix('u')?;
    let mut standard = body.replace('-', "+").replace('_', "/");
    for _ in 0..(4 - body.chars().count() % 4) % 4 {
        standard.push('=');
    }
    crate::rule_text::py_b64decode(&standard, false).map(|bytes| bytes.to_vec())
}

/// The verifier's [`LogScan`], or why it cannot be built. `entries` that is
/// null means none were supplied. `digests` lists the indexes held only by
/// digest, each entry there being the digest in multibase.
pub(crate) fn read_log<'a>(
    log: &TrustedLog<'_>,
    entries: &'a Value,
    digests: &[u64],
) -> core::result::Result<LogScan<'a>, ScanRefusal> {
    if let Some(reason) = log.head_failure() {
        return Err((reason, None));
    }
    let missing = (REASON_TRUSTED_HEAD_MISSING, None);
    let mismatch = (REASON_LOG_SCAN_MISMATCH, None);
    let head = log.own_head().ok_or(missing)?;
    let entries = match entries {
        Value::Null => return Err((REASON_LOG_SCAN_MISSING, None)),
        Value::Array(entries) => entries,
        _ => return Err(mismatch),
    };
    let entries = usize::try_from(head.size)
        .ok()
        .and_then(|size| entries.get(..size))
        .ok_or(mismatch)?;
    let digests: BTreeSet<u64> = digests.iter().copied().collect();
    let mut leaves = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let index = index as u64;
        let found = if digests.contains(&index) {
            entry.as_str().and_then(merkle::decode_hash)
        } else {
            leaf(entry)
        };
        leaves.push(found.ok_or((REASON_LOG_SCAN_MISMATCH, Some(index)))?);
    }
    let root = unmb64(head.root).ok_or(mismatch)?;
    if merkle::tree_hash(&leaves)[..] != root[..] {
        return Err(mismatch);
    }
    let (logged_by, _) = head_time(log.head).ok_or(mismatch)?;
    let mut first = BTreeMap::new();
    let mut opaque = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        let index = index as u64;
        if digests.contains(&index) || entry.as_str().is_some_and(is_opaque_text) {
            opaque.push(index);
            continue;
        }
        if let Some(key) = position_key(entry) {
            first.entry(key).or_insert(index);
        }
    }
    Ok(LogScan {
        size: head.size,
        logged_by: logged_by.to_string(),
        entries,
        digests,
        first,
        opaque,
    })
}

impl LogScan<'_> {
    /// The first index at which the record, in any signed form, sits.
    pub(crate) fn first_index(&self, record: &Value) -> Option<u64> {
        self.first.get(&position_key(record)?).copied()
    }

    pub(crate) fn opaque_below(&self, index: u64) -> bool {
        self.opaque.iter().any(|&found| found < index)
    }

    /// Every entry that is a JSON object, with its index, in its signed form.
    pub(crate) fn records(&self) -> impl Iterator<Item = (u64, Value)> + '_ {
        self.entries
            .iter()
            .enumerate()
            .map(|(index, entry)| (index as u64, entry))
            .filter(|(index, _)| !self.digests.contains(index))
            .filter_map(|(index, entry)| Some((index, signed_form(&as_record(entry)?))))
    }
}

// ---------------------------------------------------------------------------
// The rules
// ---------------------------------------------------------------------------

/// The rules of `pacing.ordering`, by the name after it.
pub(crate) fn log_order_rule(name: &str, request: &Value) -> Result<Value> {
    match name {
        "headFailure" => {
            let members = object(request, &["fn", "log"])?;
            Ok(json!({ "reason": log_of(members)?.head_failure() }))
        }
        "currentSize" => {
            let members = object(request, &["fn", "log"])?;
            Ok(json!({ "size": log_of(members)?.current_size() }))
        }
        "verifiedHead" => {
            let members = object(request, &["fn", "log", "treeHead"])?;
            let head = log_of(members)?.verified_head(member(members, "treeHead"));
            Ok(json!({ "subject": head.map(|head| head.subject) }))
        }
        "consistentWithHead" => {
            let members = object(request, &["fn", "log", "treeHead", "proof"])?;
            let consistent = log_of(members)?
                .consistent_with_head(member(members, "treeHead"), member(members, "proof"));
            Ok(json!({ "consistent": consistent }))
        }
        "logEvidence" => log_evidence_json(request),
        "asRecord" => {
            let members = object(request, &["fn", "entry"])?;
            Ok(json!({ "record": as_record(member(members, "entry")) }))
        }
        "isOpaque" => {
            // An entry held only by its digest is always opaque; the host
            // knows which those are.
            let members = object(request, &["fn", "entry"])?;
            let opaque = member(members, "entry")
                .as_str()
                .is_some_and(is_opaque_text);
            Ok(json!({ "opaque": opaque }))
        }
        "signedForm" => {
            let members = object(request, &["fn", "record"])?;
            Ok(json!({ "record": signed_form(member(members, "record")) }))
        }
        "positionKey" => {
            let members = object(request, &["fn", "record"])?;
            Ok(json!({ "key": position_key(member(members, "record")) }))
        }
        "contentKey" => {
            let members = object(request, &["fn", "record"])?;
            Ok(json!({ "key": content_key(member(members, "record")) }))
        }
        "provenPositions" => {
            let members = object(request, &["fn", "log", "entry", "evidence"])?;
            let positions = log_of(members)?
                .proven_positions(member(members, "entry"), member(members, "evidence"));
            let positions: Vec<Value> = positions.iter().map(LogPosition::to_json).collect();
            Ok(json!({ "positions": positions }))
        }
        "provePosition" => {
            let members = object(request, &["fn", "log", "record", "evidence"])?;
            let position = log_of(members)?
                .prove_position(member(members, "record"), member(members, "evidence"));
            Ok(json!({ "position": position.as_ref().map(LogPosition::to_json) }))
        }
        "scanEvidence" => scan_evidence_json(request),
        "readLog" => read_log_json(request),
        "assertedIndex" => {
            let members = object(request, &["fn", "subject", "field"])?;
            let index = asserted_index(member(members, "subject"), field(members)?);
            Ok(json!({ "index": index }))
        }
        "claimedIndexConflicts" => {
            let members = object(request, &["fn", "subject", "proven", "field"])?;
            let proven = whole(members, "proven")?;
            let conflicts =
                claimed_index_conflicts(member(members, "subject"), proven, field(members)?);
            Ok(json!({ "conflicts": conflicts }))
        }
        "evidenceFor" => {
            let members = object(request, &["fn", "evidence", "record"])?;
            let found = evidence_for(member(members, "evidence"), member(members, "record"));
            Ok(json!({ "evidence": found }))
        }
        _ => unknown_rule(RULES),
    }
}

/// A member, null when it is left out.
fn member<'a>(members: &'a Map<String, Value>, name: &str) -> &'a Value {
    members.get(name).unwrap_or(&Value::Null)
}

fn log_of(members: &Map<String, Value>) -> Result<TrustedLog<'_>> {
    TrustedLog::from_json(member(members, "log"))
}

fn field(members: &Map<String, Value>) -> Result<&str> {
    match members.get("field") {
        None => Ok("logIndex"),
        Some(Value::String(field)) => Ok(field),
        Some(_) => refuse("\"field\" must be a string"),
    }
}

fn whole(members: &Map<String, Value>, name: &str) -> Result<u64> {
    member(members, name)
        .as_u64()
        .ok_or_else(|| refused(format!("\"{name}\" must be a whole number")))
}

/// `logDigests`: the log's entry digests, in multibase and in log order.
fn log_digests(members: &Map<String, Value>) -> Result<Vec<Hash>> {
    merkle::hash_list_member(members, "logDigests")
}

/// The `treeSize` a tree head writes, unchecked.
fn written_size(head: &Value) -> Result<u64> {
    head.get("credentialSubject")
        .and_then(|subject| subject.get("treeSize"))
        .and_then(Value::as_u64)
        .ok_or_else(|| CoreError::Json("tree_head carries no tree size".into()))
}

/// The inclusion evidence for the entry at `index`, as Python's
/// `log_evidence` builds it.
fn log_evidence(
    digests: &[Hash],
    index: u64,
    tree_head: &Value,
    trusted_head: &Value,
    entry: &Value,
) -> Result<Value> {
    let outside = || refused("index is not inside the tree head");
    let size = written_size(tree_head).map_err(|_| outside())?;
    if index >= size {
        return Err(outside());
    }
    let tree = usize::try_from(size)
        .ok()
        .and_then(|size| digests.get(..size))
        .ok_or_else(|| refused("tree_size must be in (0, log size]"))?;
    let path = merkle::inclusion_proof(index as usize, tree)
        .ok_or_else(|| refused("index out of range"))?;
    let mut evidence = Map::new();
    evidence.insert("index".into(), index.into());
    evidence.insert("treeHead".into(), tree_head.clone());
    evidence.insert("inclusionProof".into(), multibase(&path));
    if !entry.is_null() {
        evidence.insert("entry".into(), entry.clone());
    }
    if !trusted_head.is_null() {
        let other = written_size(trusted_head)
            .ok()
            .and_then(|other| usize::try_from(other).ok())
            .filter(|other| *other <= digests.len())
            .ok_or_else(|| refused("trusted_head is not a head of this log"))?;
        if other != tree.len() {
            let (smaller, larger) = (other.min(tree.len()), other.max(tree.len()));
            let proof = digests
                .get(..larger)
                .filter(|_| smaller > 0)
                .and_then(|prefix| merkle::consistency_proof(smaller, prefix))
                .ok_or_else(|| refused("old_size must be in (0, len(entries)]"))?;
            evidence.insert("consistencyProof".into(), multibase(&proof));
        }
    }
    Ok(Value::Object(evidence))
}

fn multibase(hashes: &[Hash]) -> Value {
    hashes.iter().map(|hash| Value::from(mb64(hash))).collect()
}

/// `{"logDigests", "index", "treeHead", "trustedHead"?, "entry"?}` to
/// `{"evidence"}`.
fn log_evidence_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "logDigests",
            "index",
            "treeHead",
            "trustedHead",
            "entry",
        ],
    )?;
    let evidence = log_evidence(
        &log_digests(members)?,
        whole(members, "index")?,
        member(members, "treeHead"),
        member(members, "trustedHead"),
        member(members, "entry"),
    )?;
    Ok(json!({ "evidence": evidence }))
}

/// `{"logDigests", "entries", "treeHead", "trustedHead"?, "everyIndex"?}` to
/// `{"evidence": {key: evidence, or a list of them}}`. An entry held only by
/// its digest is given as null.
fn scan_evidence_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "logDigests",
            "entries",
            "treeHead",
            "trustedHead",
            "everyIndex",
        ],
    )?;
    let tree_head = member(members, "treeHead");
    let size = written_size(tree_head)?;
    let every = match members.get("everyIndex") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(every)) => *every,
        Some(_) => return refuse("\"everyIndex\" must be true or false"),
    };
    let entries = member(members, "entries")
        .as_array()
        .ok_or_else(|| refused("\"entries\" must be a list"))?;
    let digests = log_digests(members)?;
    let trusted = member(members, "trustedHead");
    let mut found = Map::new();
    for (index, entry) in (0..size).zip(entries) {
        let Some(key) = position_key(entry) else {
            continue;
        };
        if !every && found.contains_key(&key) {
            continue;
        }
        let evidence = log_evidence(&digests, index, tree_head, trusted, entry)?;
        if !every {
            found.insert(key, evidence);
        } else if let Value::Array(list) = found.entry(key).or_insert_with(|| json!([])) {
            list.push(evidence);
        }
    }
    Ok(json!({ "evidence": found }))
}

/// The `digestEntries` member: the indexes held only by digest.
pub(crate) fn digest_entries(value: &Value) -> Result<Vec<u64>> {
    let bad = || refused("\"digestEntries\" must be a list of indexes");
    match value {
        Value::Null => Ok(Vec::new()),
        Value::Array(items) => items
            .iter()
            .map(|item| item.as_u64().ok_or_else(bad))
            .collect(),
        _ => Err(bad()),
    }
}

/// `{"log", "entries"?, "digestEntries"?}` to `{"reason", "index", "size",
/// "loggedBy", "opaque", "firstIndexes"}`. With a reason, the last four are
/// null; `index` names the entry at fault when one is.
fn read_log_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "log", "entries", "digestEntries"])?;
    let digests = digest_entries(member(members, "digestEntries"))?;
    Ok(
        match read_log(&log_of(members)?, member(members, "entries"), &digests) {
            Ok(scan) => json!({
                "reason": null,
                "index": null,
                "size": scan.size,
                "loggedBy": scan.logged_by,
                "opaque": scan.opaque,
                "firstIndexes": scan.first,
            }),
            Err((reason, index)) => json!({
                "reason": reason,
                "index": index,
                "size": null,
                "loggedBy": null,
                "opaque": null,
                "firstIndexes": null,
            }),
        },
    )
}
