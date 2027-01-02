//! One agent's history, from several sources, in one list.
//!
//! An agent leaves records in many places: the audit trail, the flight
//! recorder's log, transparency log receipts, delegation grants, a
//! vitals service's revocation list and lineage journal, and live passes.
//! [`history_json`] reads them all for one DID, checks each one and puts them
//! in order of time. A record that fails is shown, never dropped.
//!
//! Every record has a status: `verified`, `failed`, `unverifiable` (signed or
//! chained, but nothing here can vouch for it) or `unsigned` (the format
//! carries nothing to check).
//!
//! Nothing here opens a file. The host reads the sources and gives their
//! text; `trail_file` has a rule that reads them on native builds. The
//! reference is `vouch/accountability/history.py`.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Map, Value};

use crate::audit_trail::{self, GENESIS_HASH, TRAIL_HEAD_TYPE};
use crate::error::{CoreError, Result};
use crate::record_proof::{ProofRule, SecondProof};
use crate::rule_request::{object, refused, strict_json};
use crate::signed_record::{record_problem, ProofProblem};
use crate::transparency::{receipt_problem, ReceiptProblem, REASON_INVALID_STH};

const VERIFIED: &str = "verified";
const FAILED: &str = "failed";
const UNVERIFIABLE: &str = "unverifiable";
const UNSIGNED: &str = "unsigned";

/// The most records one source may add (the rest are reported as one).
const MAX_RECORDS_PER_SOURCE: usize = 100_000;

const EDDSA: &str = "eddsa-jcs-2022";
const SLHDSA128: &str = "slhdsa128-jcs-2024";

struct Record {
    time: Option<String>,
    source: &'static str,
    event: &'static str,
    status: &'static str,
    summary: String,
    reason: Option<String>,
    at: String,
}

impl Record {
    /// A record with no time and nothing to summarise.
    fn bare(
        source: &'static str,
        event: &'static str,
        status: &'static str,
        reason: &str,
        at: &str,
    ) -> Record {
        Record {
            time: None,
            source,
            event,
            status,
            summary: String::new(),
            reason: Some(reason.into()),
            at: at.into(),
        }
    }

    fn to_json(&self) -> Value {
        let mut out = Map::new();
        out.insert("time".into(), json!(self.time));
        out.insert("source".into(), self.source.into());
        out.insert("event".into(), self.event.into());
        out.insert("status".into(), self.status.into());
        out.insert("summary".into(), self.summary.clone().into());
        if let Some(reason) = &self.reason {
            out.insert("reason".into(), reason.clone().into());
        }
        out.insert("ref".into(), self.at.clone().into());
        Value::Object(out)
    }
}

/// `(status, reason)`.
type Verdict = (&'static str, Option<String>);

fn verdict(status: &'static str, reason: &str) -> Verdict {
    (status, Some(reason.to_string()))
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

/// Plain printable text, at most `limit` characters.
fn short_text(text: &str, limit: usize) -> String {
    let clean: Vec<char> = text
        .chars()
        .map(|c| match crate::py_printable::is_printable(c) {
            true => c,
            false => '?',
        })
        .collect();
    if clean.len() <= limit {
        return clean.into_iter().collect();
    }
    let mut out: String = clean[..limit - 3].iter().collect();
    out.push_str("...");
    out
}

fn short(value: &Value, limit: usize) -> String {
    match value {
        Value::String(text) => short_text(text, limit),
        other => short_text(&crate::py_json_line::dumps(other), limit),
    }
}

/// A time as protocol time (UTC, whole seconds) from protocol-time text, a
/// date with or without a time (UTC when it names no timezone, a space for
/// the `T` accepted), or a Unix timestamp. None when unreadable.
fn time_of(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::Number(n) => {
            let seconds = n.as_f64()?.floor();
            // Years 1 to 9999, as the reference's datetime holds.
            (-62_135_596_800.0..=253_402_300_799.0)
                .contains(&seconds)
                .then(|| crate::time::epoch_seconds_to_iso(seconds as i64))
        }
        Value::String(text) => plain_time(text),
        _ => None,
    }
}

fn plain_time(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    // `shape` matches from `from`: '0' is any digit, another byte is itself.
    let matches = |from: usize, shape: &[u8]| {
        bytes.get(from..from + shape.len()).is_some_and(|part| {
            part.iter().zip(shape).all(|(b, s)| match s {
                b'0' => b.is_ascii_digit(),
                _ => b == s,
            })
        })
    };
    if !matches(0, b"0000-00-00") {
        return None;
    }
    let mut clock = "00:00:00";
    let mut zone = "Z";
    if bytes.len() > 10 {
        if !(matches!(bytes[10], b'T' | b' ') && matches(11, b"00:00:00")) {
            return None;
        }
        let mut end = 19;
        if matches(end, b".") {
            let mut n = 0;
            while n < 9 && matches(end + 1 + n, b"0") {
                n += 1;
            }
            if n == 0 {
                return None;
            }
            end += 1 + n;
        }
        clock = text.get(11..end)?;
        if end < bytes.len() {
            let offset =
                bytes.len() == end + 6 && (matches(end, b"+00:00") || matches(end, b"-00:00"));
            if &bytes[end..] != b"Z" && !offset {
                return None;
            }
            zone = text.get(end..)?;
        }
    }
    let whole = format!("{}T{clock}{zone}", &text[..10]);
    let ns = crate::time::parse_protocol_time_ns(&whole).ok()?;
    let seconds = i64::try_from(ns.div_euclid(1_000_000_000)).ok()?;
    Some(crate::time::epoch_seconds_to_iso(seconds))
}

/// A JSON file of one object, a JSON list, or JSON lines: (ref, item). None
/// is a line that is not JSON.
fn json_items(at: &str, text: &str) -> Vec<(String, Option<Value>)> {
    let stripped = text.trim();
    if stripped.is_empty() {
        return Vec::new();
    }
    if let Ok(whole) = strict_json(stripped) {
        return match whole {
            Value::Array(items) => items
                .into_iter()
                .enumerate()
                .map(|(i, item)| (format!("{at}#{i}"), Some(item)))
                .collect(),
            other => vec![(at.to_string(), Some(other))],
        };
    }
    text.split('\n')
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(n, line)| (format!("{at}:{}", n + 1), strict_json(line.trim()).ok()))
        .collect()
}

/// The items of a file where each may itself be a list: (place, item,
/// whether the line it came from was unreadable).
fn nested_items(at: &str, text: &str) -> Vec<(String, Option<Value>)> {
    let mut out = Vec::new();
    for (place, item) in json_items(at, text) {
        match item {
            Some(Value::Array(items)) if items.len() != 1 => out.extend(
                items
                    .into_iter()
                    .enumerate()
                    .map(|(i, item)| (format!("{place}[{i}]"), Some(item))),
            ),
            Some(Value::Array(mut items)) => out.push((place, items.pop())),
            other => out.push((place, other)),
        }
    }
    out
}

fn issuer_of(credential: &Value) -> Option<&str> {
    match credential.get("issuer") {
        Some(Value::Object(o)) => o.get("id").and_then(Value::as_str),
        Some(Value::String(s)) => Some(s),
        _ => None,
    }
}

fn text_of<'a>(value: &'a Value, name: &str) -> Option<&'a str> {
    value.get(name).and_then(Value::as_str)
}

// ---------------------------------------------------------------------------
// Keys and proofs
// ---------------------------------------------------------------------------

/// Ed25519 keys by DID: those given, then a did:key's own. ML-DSA-44 keys
/// only as given.
struct Keys {
    ed25519: BTreeMap<String, [u8; 32]>,
    mldsa: BTreeMap<String, Vec<u8>>,
    /// What is asked of a signed head's ML-DSA proof.
    second: SecondProof,
}

fn optional_map<'a>(
    request: &'a Map<String, Value>,
    name: &str,
) -> Result<Option<&'a Map<String, Value>>> {
    match request.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(map)) => Ok(Some(map)),
        Some(_) => Err(refused(format!("{name} must be an object of DID to key"))),
    }
}

fn key_error(did: &str, what: &str) -> CoreError {
    refused(format!(
        "the key given for {} is not {what}",
        short_text(did, 80)
    ))
}

impl Keys {
    fn read(request: &Map<String, Value>) -> Result<Keys> {
        let mut ed25519 = BTreeMap::new();
        for (did, key) in optional_map(request, "keys")?.into_iter().flatten() {
            let raw = audit_trail::public_key(key)
                .ok_or_else(|| key_error(did, "an Ed25519 public key"))?;
            ed25519.insert(did.clone(), raw);
        }
        let mut mldsa = BTreeMap::new();
        for (did, key) in optional_map(request, "mldsaKeys")?.into_iter().flatten() {
            let raw = key
                .as_str()
                .and_then(|k| crate::multikey::decode(k).ok())
                .filter(|k| crate::multikey::mldsa_level_of(&k.algorithm).is_some())
                .ok_or_else(|| key_error(did, "an ML-DSA Multikey"))?;
            mldsa.insert(did.clone(), raw.raw_key);
        }
        let second = SecondProof::from_json(request.get("requirePostQuantum"))?;
        Ok(Keys {
            ed25519,
            mldsa,
            second,
        })
    }

    /// How a signed head of `did` is checked: its ML-DSA proof with the key
    /// given for `did`.
    fn rule(&self, did: Option<&str>) -> ProofRule<'_> {
        self.second
            .with_key(did.and_then(|d| self.mldsa.get(d)).map(Vec::as_slice))
    }

    /// The key the caller gave, never one read from a did:key.
    fn given(&self, did: Option<&str>) -> Option<[u8; 32]> {
        self.ed25519.get(did?).copied()
    }

    fn get(&self, did: Option<&str>) -> Option<[u8; 32]> {
        if let Some(key) = self.given(did) {
            return Some(key);
        }
        let did = did.filter(|d| d.starts_with("did:key:"))?;
        let raw = crate::authority_state::did_key_ed25519(did)?;
        crate::keys::strict_verifying_key(&raw).ok()?;
        raw.try_into().ok()
    }
}

/// The verdict for a signed head, or a log's tree head, when all that is
/// wrong is its post-quantum proof. With both proofs asked for, a head with
/// the Ed25519 proof alone failed when its signer's ML-DSA key is known, and
/// is not verified when it is not. A head with both proofs and no ML-DSA key to
/// check the second is not verified either. None for any other problem.
fn post_quantum_verdict(problem: ProofProblem, rule: ProofRule<'_>) -> Option<Verdict> {
    match problem {
        ProofProblem::PostQuantumRequired => Some(verdict(
            match rule.mldsa_public {
                Some(_) => FAILED,
                None => UNVERIFIABLE,
            },
            "post_quantum_proof_missing",
        )),
        ProofProblem::MldsaKeyMissing => {
            Some(verdict(UNVERIFIABLE, "post_quantum_proof_not_checked"))
        }
        _ => None,
    }
}

/// The verdict for a document's eddsa-jcs-2022 proof by `signer`, as the
/// reference's `_proof_check` gives it.
fn proof_check(
    document: &Value,
    signer: Option<&str>,
    keys: &Keys,
    missing: &str,
    given_only: bool,
) -> Verdict {
    let mldsa = signer.and_then(|s| keys.mldsa.get(s));
    let mut classical = document.clone();
    let members = document.get("proof").and_then(Value::as_array);
    if let Some(members) = members {
        let suites = crate::proof_json::proof_suites(document);
        if suites.is_empty() {
            return verdict(FAILED, "proof_malformed");
        }
        if mldsa.is_some() && !suites.iter().any(|s| s.starts_with("mldsa")) {
            return verdict(FAILED, "post_quantum_proof_missing");
        }
        let mut eddsa = members
            .iter()
            .filter(|p| text_of(p, "cryptosuite") == Some(EDDSA));
        let (Some(only), None) = (eddsa.next(), eddsa.next()) else {
            return verdict(FAILED, "proof_malformed");
        };
        classical["proof"] = only.clone();
    }
    let Some(proof) = classical.get("proof").filter(|p| p.is_object()) else {
        return verdict(FAILED, "proof_missing");
    };
    if !signer.is_some_and(|s| crate::credentials::proof_bound_to_issuer(proof, s)) {
        return verdict(FAILED, "proof_not_by_signer");
    }
    let key = match given_only {
        true => keys.given(signer),
        false => keys.get(signer),
    };
    let Some(key) = key else {
        return verdict(UNVERIFIABLE, missing);
    };
    if !matches!(crate::proof_json::verify_eddsa(&classical, &key), Ok(true)) {
        return verdict(FAILED, "signature_invalid");
    }
    let Some(members) = members else {
        return match mldsa {
            Some(_) => verdict(FAILED, "post_quantum_proof_missing"),
            None => (VERIFIED, None),
        };
    };
    let Some(mldsa) = mldsa else {
        return verdict(UNVERIFIABLE, "post_quantum_proof_not_checked");
    };
    // The Ed25519 and ML-DSA-44 proofs together. Each proof signs the
    // document on its own, so leaving out an SLH-DSA proof (history takes no
    // key for it) does not change what the others sign.
    let checked: Vec<Value> = members
        .iter()
        .filter(|p| p.is_object() && text_of(p, "cryptosuite") != Some(SLHDSA128))
        .cloned()
        .collect();
    let left_out = checked.len() != members.len();
    let mut pair = document.clone();
    pair["proof"] = Value::Array(checked);
    let holds = crate::proof_json::verify_proof_set(&pair, &key, Some(mldsa), None);
    if !matches!(holds, Ok(true)) {
        return verdict(FAILED, "signature_invalid");
    }
    match left_out {
        true => verdict(UNVERIFIABLE, "post_quantum_proof_not_checked"),
        false => (VERIFIED, None),
    }
}

// ---------------------------------------------------------------------------
// The audit trail and its signed head
// ---------------------------------------------------------------------------

/// One line of a trail that reads.
struct Entry {
    fields: Value,
    entry_hash: String,
    computed: String,
}

impl Entry {
    fn read(line: &str) -> Option<Entry> {
        let (fields, entry_hash, computed) = audit_trail::parse_entry(line)?;
        Some(Entry {
            fields: Value::Object(fields),
            entry_hash,
            computed,
        })
    }

    /// True when the entry's `seq` is `index`.
    fn at(&self, index: u64) -> bool {
        self.fields.get("seq").and_then(Value::as_u64) == Some(index)
    }
}

/// How the signed head stands for the entries it covers: the verdict and how
/// many entries, from the start, the head covers.
fn head_verdict(
    entries: &[(String, Option<Entry>)],
    head: Option<&Value>,
    head_key: Option<[u8; 32]>,
    keys: &Keys,
    did: &str,
    head_signers: &[String],
) -> (Verdict, usize) {
    let none = |status, reason: &str| (verdict(status, reason), 0);
    let Some(head) = head else {
        return none(UNVERIFIABLE, "no_signed_head");
    };
    let unreadable = || none(FAILED, "signed_head_unreadable");
    // The host gives the head's text, or says it could not read it.
    let Some(Ok(doc)) = text_of(head, "text").map(strict_json) else {
        return unreadable();
    };
    if text_of(&doc, "type") != Some(TRAIL_HEAD_TYPE) {
        return unreadable();
    }
    let (Some(count), Some(declared)) = (
        doc.get("count").and_then(Value::as_u64),
        text_of(&doc, "head"),
    ) else {
        return unreadable();
    };
    let signer = text_of(&doc, "signedBy");
    if signer == Some(did) {
        return none(UNVERIFIABLE, "head_signed_by_agent");
    }
    let key = match (head_key, signer) {
        (Some(key), _) => Some(key),
        (None, Some(s)) if head_signers.iter().any(|h| h == s) => keys.given(Some(s)),
        _ => None,
    };
    let Some(key) = key else {
        return none(UNVERIFIABLE, "no_key_for_signed_head");
    };
    if keys.get(Some(did)) == Some(key) {
        return none(UNVERIFIABLE, "head_signed_by_agent");
    }
    let rule = keys.rule(signer);
    if let Some(problem) = record_problem(&doc, signer, Some(&key), rule) {
        let (status, reason) = match post_quantum_verdict(problem, rule) {
            Some(found) => found,
            None => verdict(FAILED, "signed_head_invalid"),
        };
        return ((status, reason), 0);
    }
    let Some(count) = usize::try_from(count).ok().filter(|c| *c <= entries.len()) else {
        return none(FAILED, "truncated");
    };
    let mut prev = GENESIS_HASH.to_string();
    for (index, (_, entry)) in entries.iter().take(count).enumerate() {
        let holds = entry.as_ref().filter(|e| {
            e.at(index as u64)
                && text_of(&e.fields, "prev_hash") == Some(prev.as_str())
                && e.computed == e.entry_hash
        });
        let Some(entry) = holds else {
            return (verdict(FAILED, "head_chain_broken"), count);
        };
        prev = entry.computed.clone();
    }
    if prev != declared {
        return none(FAILED, "head_mismatch");
    }
    ((VERIFIED, None), count)
}

/// What a history request says about checking: the keys and the heads'.
struct Trust {
    keys: Keys,
    head_key: Option<[u8; 32]>,
    head_signers: Vec<String>,
    log_key: Option<[u8; 32]>,
}

fn audit_trail_records(did: &str, source: &Source, text: &str, trust: &Trust) -> Vec<Record> {
    let parsed: Vec<(String, Option<Entry>)> = text
        .split('\n')
        .enumerate()
        .filter(|(_, line)| !line.is_empty())
        .map(|(n, line)| (format!("{}:{}", source.at, n + 1), Entry::read(line)))
        .collect();
    let ((head_status, head_reason), covered) = head_verdict(
        &parsed,
        source.head,
        trust.head_key,
        &trust.keys,
        did,
        &trust.head_signers,
    );
    let chain_broken = head_reason.as_deref() == Some("head_chain_broken");

    let mut out = Vec::new();
    let mut prev = GENESIS_HASH.to_string();
    let mut broken = false;
    for (index, (line, entry)) in parsed.iter().enumerate() {
        let Some(entry) = entry else {
            out.push(Record::bare(
                "audit-trail",
                "unreadable entry",
                FAILED,
                "entry_malformed",
                line,
            ));
            broken = true;
            continue;
        };
        let reason = if broken {
            Some("after_broken_link")
        } else if !entry.at(index as u64) {
            Some("sequence_broken")
        } else if text_of(&entry.fields, "prev_hash") != Some(prev.as_str()) {
            Some("link_broken")
        } else if entry.computed != entry.entry_hash {
            Some("hash_mismatch")
        } else {
            None
        };
        broken = broken || reason.is_some();
        prev = entry.entry_hash.clone();
        let fields = &entry.fields;
        let meta_did = fields.get("metadata").and_then(|m| text_of(m, "did"));
        if text_of(fields, "actor") != Some(did) && meta_did != Some(did) {
            continue;
        }
        let (status, reason) = if chain_broken && index < covered {
            (FAILED, head_reason.clone())
        } else if let Some(reason) = reason {
            verdict(FAILED, reason)
        } else if head_status == VERIFIED && index >= covered {
            verdict(UNVERIFIABLE, "after_signed_head")
        } else {
            (head_status, head_reason.clone())
        };
        let mut summary = text_of(fields, "action").unwrap_or_default().to_string();
        if let Some(decision) = text_of(fields, "decision").filter(|d| !d.is_empty()) {
            summary.push_str(&format!(" -> {decision}"));
        }
        if let Some(resource) = text_of(fields, "resource").filter(|r| !r.is_empty()) {
            summary.push_str(&format!(" on {}", short_text(resource, 60)));
        }
        let seq = fields.get("seq").and_then(Value::as_u64).unwrap_or(0);
        out.push(Record {
            time: time_of(fields.get("timestamp")),
            source: "audit-trail",
            event: "audit entry",
            status,
            summary: short_text(&summary, 120),
            reason,
            at: format!("{line} seq {seq}"),
        });
    }
    out
}

// ---------------------------------------------------------------------------
// The other sources
// ---------------------------------------------------------------------------

fn flight_recorder_records(did: &str, at: &str, text: &str) -> Vec<Record> {
    let mut out = Vec::new();
    for (line, item) in json_items(at, text) {
        let Some(item) = item.filter(Value::is_object) else {
            out.push(Record::bare(
                "flight-recorder",
                "unreadable line",
                FAILED,
                "line_malformed",
                &line,
            ));
            continue;
        };
        if text_of(&item, "did") != Some(did) {
            continue;
        }
        let mut summary = short_text(text_of(&item, "event").unwrap_or("?"), 20);
        if let Some(tool) = text_of(&item, "tool") {
            summary.push_str(&format!(" {}", short_text(tool, 60)));
        }
        if let Some(reason) = text_of(&item, "reason") {
            summary.push_str(&format!(" ({})", short_text(reason, 60)));
        }
        out.push(Record {
            time: time_of(item.get("timestamp")),
            summary,
            ..Record::bare(
                "flight-recorder",
                "tool call logged",
                UNSIGNED,
                "log_has_no_signature",
                &line,
            )
        });
    }
    out
}

fn transparency_records(did: &str, at: &str, text: &str, trust: &Trust) -> Vec<Record> {
    let mut out = Vec::new();
    for (line, item) in json_items(at, text) {
        let entry = item
            .as_ref()
            .and_then(|i| i.get("entry"))
            .filter(|e| e.is_object());
        let (Some(item), Some(entry)) = (item.as_ref(), entry) else {
            out.push(Record::bare(
                "transparency",
                "unreadable receipt",
                FAILED,
                "receipt_malformed",
                &line,
            ));
            continue;
        };
        let subject = entry.get("credentialSubject");
        let issuer = issuer_of(entry);
        if issuer != Some(did) && subject.and_then(|s| text_of(s, "id")) != Some(did) {
            continue;
        }
        let sth = item.get("sth").filter(|s| s.is_object());
        let index = item.get("index").and_then(Value::as_i64);
        let proof = item.get("proof").filter(|p| p.is_array());
        let (mut status, mut reason): Verdict = match (sth, index, proof) {
            (Some(sth), Some(index), Some(proof)) => {
                let rule = trust.keys.rule(issuer_of(sth));
                match receipt_problem(entry, index, sth, proof, trust.log_key, rule) {
                    Some(ReceiptProblem::Reason(problem)) => verdict(FAILED, problem),
                    Some(ReceiptProblem::PostQuantum(problem)) => {
                        post_quantum_verdict(problem, rule)
                            .unwrap_or_else(|| verdict(FAILED, REASON_INVALID_STH))
                    }
                    None if trust.log_key.is_none() => verdict(UNVERIFIABLE, "no_log_key"),
                    None => (VERIFIED, None),
                }
            }
            _ => verdict(FAILED, "receipt_malformed"),
        };
        if status != FAILED && (issuer.is_none() || entry.get("proof").is_none()) {
            // A log takes whatever is submitted: an inclusion proof says the
            // entry is in the log, never who wrote it.
            (status, reason) = verdict(UNVERIFIABLE, "entry_not_signed");
        } else if status != FAILED {
            // Only the agent's own key, or a key the caller gave, says who
            // wrote the entry.
            let (entry_status, entry_reason) = proof_check(
                entry,
                issuer,
                &trust.keys,
                "issuer_not_given",
                issuer != Some(did),
            );
            if entry_status == FAILED || (entry_status == UNVERIFIABLE && status == VERIFIED) {
                (status, reason) = (entry_status, entry_reason);
            }
        }
        let action = subject
            .and_then(|s| s.get("intent"))
            .and_then(|i| text_of(i, "action"));
        let mut summary = match index {
            Some(index) => format!("logged at index {index}"),
            None => "logged".to_string(),
        };
        if let Some(action) = action {
            summary = format!("{}, {summary}", short_text(action, 40));
        }
        let time = time_of(entry.get("validFrom"))
            .or_else(|| time_of(sth.and_then(|s| s.get("validFrom"))));
        out.push(Record {
            time,
            source: "transparency",
            event: "action logged",
            status,
            summary,
            reason,
            at: line,
        });
    }
    out
}

/// Delegation grants (credentials whose intent names a delegatee), alone or
/// in grant chains, issued by or to `did`. `files` is (ref, text) of each.
fn grant_records(did: &str, files: &[(&str, &str)], keys: &Keys) -> Vec<Record> {
    let mut out = Vec::new();
    let mut seen: BTreeSet<Vec<u8>> = BTreeSet::new();
    for (path, text) in files {
        for (place, grant) in nested_items(path, text) {
            let Some(grant) = grant else {
                out.push(Record::bare(
                    "grant",
                    "unreadable grant",
                    FAILED,
                    "grant_malformed",
                    &place,
                ));
                continue;
            };
            let intent = grant.get("credentialSubject").and_then(|s| s.get("intent"));
            let Some(delegatee) = intent.and_then(|i| text_of(i, "delegatee")) else {
                continue;
            };
            let issuer = issuer_of(&grant);
            if issuer != Some(did) && delegatee != did {
                continue;
            }
            let key = crate::jcs::canonicalize(&json!([grant.get("id"), grant.get("proof")]));
            if !seen.insert(key) {
                continue;
            }
            // Anyone can make a did:key and sign a grant to the agent with
            // it, so a grant from someone else counts only under a key the
            // caller gave for that issuer.
            let (status, reason) = proof_check(
                &grant,
                issuer,
                keys,
                "issuer_not_given",
                issuer != Some(did),
            );
            let actions: Vec<&Value> = match intent.and_then(|i| i.get("action")) {
                Some(Value::Array(a)) => a.iter().collect(),
                other => other.into_iter().collect(),
            };
            let what = actions
                .iter()
                .filter_map(|a| a.as_str())
                .map(|a| short_text(a, 30))
                .collect::<Vec<_>>()
                .join(", ");
            let what = if what.is_empty() { "?".into() } else { what };
            let (event, mut summary) = if issuer == Some(did) {
                let to = short_text(delegatee, 60);
                ("grant issued", format!("{what} to {to}"))
            } else {
                let from = issuer.map_or("null".to_string(), |i| short_text(i, 60));
                ("grant received", format!("{what} from {from}"))
            };
            if let Some(until) = time_of(grant.get("validUntil")) {
                summary.push_str(&format!(", until {until}"));
            }
            out.push(Record {
                time: time_of(grant.get("validFrom")),
                source: "grant",
                event,
                status,
                summary,
                reason,
                at: place,
            });
        }
    }
    out
}

/// The vitals service's revocation list: the operator's own records, unsigned.
fn revocation_records(did: &str, at: &str, text: &str) -> Vec<Record> {
    let items = strict_json(text.trim())
        .ok()
        .and_then(|d| d.get("revocations").and_then(Value::as_array).cloned());
    let Some(items) = items else {
        return vec![Record::bare(
            "revocation",
            "unreadable revocation list",
            FAILED,
            "file_malformed",
            at,
        )];
    };
    let mut out = Vec::new();
    for (number, item) in items.iter().enumerate() {
        if text_of(item, "did") != Some(did) {
            continue;
        }
        let mut summary = "revoked".to_string();
        if let Some(reason) = text_of(item, "reason").filter(|r| !r.is_empty()) {
            summary.push_str(&format!(": {}", short_text(reason, 60)));
        }
        if let Some(by) = text_of(item, "revoked_by") {
            summary.push_str(&format!(" (by {})", short_text(by, 60)));
        }
        out.push(Record {
            time: time_of(item.get("revoked_at")),
            summary,
            ..Record::bare(
                "revocation",
                "revocation seen",
                UNSIGNED,
                "local_record_has_no_signature",
                &format!("{at}#{number}"),
            )
        });
    }
    out
}

fn opening_check(opening: &Map<String, Value>, did: &str, keys: &Keys) -> Verdict {
    if opening.get("subject_did").and_then(Value::as_str) != Some(did) {
        return verdict(FAILED, "opening_names_another_agent");
    }
    let signed = Value::Object(crate::lineage::strip_sidecars(opening));
    proof_check(&signed, Some(did), keys, "no_key_for_signer", false)
}

/// One opening as a record. `text` is the opening as the journal keeps it.
fn opening_record(
    did: &str,
    session: &Value,
    text: Option<&str>,
    summary: String,
    line: &str,
    keys: &Keys,
) -> Record {
    let bare = |status, reason: &str| Record {
        summary: summary.clone(),
        ..Record::bare("lineage", "session opened", status, reason, line)
    };
    let Some(text) = text else {
        return bare(UNSIGNED, "opening_not_kept");
    };
    let Ok(Value::Object(opening)) = strict_json(text) else {
        return bare(FAILED, "opening_malformed");
    };
    let (mut status, mut reason) = opening_check(&opening, did, keys);
    if opening.get("session_id").unwrap_or(&Value::Null) != session && status != FAILED {
        (status, reason) = verdict(FAILED, "opening_names_another_session");
    }
    Record {
        time: time_of(opening.get("issued_at")),
        source: "lineage",
        event: "session opened",
        status,
        summary,
        reason,
        at: line.into(),
    }
}

/// The equivocation proofs of one freeze entry.
fn freeze_records(did: &str, body: &Value, line: &str, keys: &Keys) -> Vec<Record> {
    let Some(frozen) = body.get("keys").and_then(Value::as_object) else {
        return Vec::new();
    };
    let agent_key = keys.get(Some(did));
    let mut out = Vec::new();
    for (frozen_key, proof) in frozen {
        let beats: Vec<&Value> = proof
            .get("heartbeats")
            .and_then(Value::as_array)
            .map(|b| b.iter().filter(|b| b.is_object()).collect())
            .unwrap_or_default();
        let when = beats
            .iter()
            .filter_map(|b| time_of(b.get("issued_at")))
            .max();
        let sessions: Vec<String> = beats
            .iter()
            .map(|b| short(b.get("session_id").unwrap_or(&Value::Null), 40))
            .collect();
        let got = match agent_key {
            Some(key) => {
                let rule = keys.second.with_key(keys.mldsa.get(did).map(Vec::as_slice));
                crate::lineage::verify_equivocation_proof_with(proof, &key, rule)
            }
            // No key of the agent's own was given, so this only asks whether
            // the proof holds together.
            None => crate::lineage::verify_equivocation_proof_text_key_with(
                proof,
                frozen_key,
                SecondProof::Skipped.with_key(None),
            ),
        };
        let lacks = |problem| {
            let rule = keys.second.with_key(keys.mldsa.get(did).map(Vec::as_slice));
            post_quantum_verdict(problem, rule).expect("a second signature")
        };
        let (status, reason) = match (got.valid, agent_key) {
            (false, _) if got.reason == crate::record_proof::POST_QUANTUM_REQUIRED => {
                lacks(ProofProblem::PostQuantumRequired)
            }
            (false, _) if got.reason == crate::record_proof::MLDSA_KEY_MISSING => {
                lacks(ProofProblem::MldsaKeyMissing)
            }
            (false, _) => verdict(FAILED, &got.reason),
            (true, Some(_)) => (VERIFIED, None),
            (true, None) => verdict(UNVERIFIABLE, "no_key_for_agent"),
        };
        out.push(Record {
            time: when,
            source: "lineage",
            event: "equivocation proven",
            status,
            summary: format!("key held twice: sessions {}", sessions.join(" and ")),
            reason,
            at: line.into(),
        });
    }
    out
}

/// The vitals service's lineage journal: sessions opened, freezes with their
/// equivocation proofs, and the operator's resets.
fn lineage_records(did: &str, at: &str, text: &str, keys: &Keys) -> Vec<Record> {
    let mut out: Vec<Record> = Vec::new();
    // A session's opening is journalled twice; it is shown once.
    let mut openings: BTreeMap<(String, Option<String>), usize> = BTreeMap::new();
    for (line, entry) in json_items(at, text) {
        let Some(entry) = entry.filter(Value::is_object) else {
            out.push(Record::bare(
                "lineage",
                "unreadable journal line",
                FAILED,
                "line_malformed",
                &line,
            ));
            continue;
        };
        if text_of(&entry, "did") != Some(did) {
            continue;
        }
        let body = entry.get("entry").filter(|b| b.is_object());
        let reset = |event: &'static str, summary: &str| Record {
            summary: summary.into(),
            ..Record::bare(
                "lineage",
                event,
                UNSIGNED,
                "journal_entry_has_no_signature",
                &line,
            )
        };
        match (text_of(&entry, "op").unwrap_or_default(), body) {
            ("head" | "succ", Some(body)) => {
                let session = body.get("session").cloned().unwrap_or(Value::Null);
                let opening = body.get("opening").filter(|t| !t.is_null());
                let mut follows = String::new();
                if let Some(pred) = text_of(&entry, "pred") {
                    let pred = pred.strip_prefix("session:").unwrap_or(pred);
                    follows = format!(" follows {}", short_text(pred, 60));
                }
                let known = match (&session, opening) {
                    (Value::String(s), None) => Some((s.clone(), None)),
                    (Value::String(s), Some(Value::String(t))) => {
                        Some((s.clone(), Some(t.clone())))
                    }
                    _ => None,
                };
                if let Some(held) = known.as_ref().and_then(|k| openings.get(k)) {
                    let held = &mut out[*held];
                    if !follows.is_empty() && !held.summary.contains(" follows ") {
                        held.summary.push_str(&follows);
                    }
                    continue;
                }
                let summary = format!("session {}{follows}", short(&session, 60));
                let text = opening.and_then(Value::as_str);
                out.push(opening_record(did, &session, text, summary, &line, keys));
                if let Some(key) = known {
                    openings.insert(key, out.len() - 1);
                }
            }
            ("freeze", Some(body)) => out.extend(freeze_records(did, body, &line, keys)),
            ("drop_head", _) => out.push(reset(
                "lineage reset",
                "the vitals service dropped its chain head",
            )),
            ("unfreeze", _) => out.push(reset(
                "freeze dropped",
                "the vitals service dropped a freeze",
            )),
            _ => {}
        }
    }
    // Each opening is written once, so the other line of its session holds
    // none: that line is shown only when no line holds the opening.
    let spare: Vec<usize> = openings
        .iter()
        .filter(|((session, text), _)| {
            text.is_none()
                && openings
                    .keys()
                    .any(|(other, held)| other == session && held.is_some())
        })
        .map(|(_, at)| *at)
        .collect();
    let mut at = 0;
    out.retain(|_| {
        at += 1;
        !spare.contains(&(at - 1))
    });
    out
}

/// LivePasses for `did`, each checked with its vitals service's key at the
/// live pass's own start time. `files` is (ref, text) of each.
fn live_pass_records(did: &str, files: &[(&str, &str)], keys: &Keys) -> Result<Vec<Record>> {
    let mut out = Vec::new();
    for (path, text) in files {
        for (place, live_pass) in nested_items(path, text) {
            let Some(live_pass) = live_pass.filter(Value::is_object) else {
                out.push(Record::bare(
                    "livePass",
                    "unreadable live pass",
                    FAILED,
                    "live_pass_malformed",
                    &place,
                ));
                continue;
            };
            let subject = live_pass.get("credentialSubject");
            let Some(subject) = subject.filter(|s| text_of(s, "id") == Some(did)) else {
                continue;
            };
            // A live pass names one vitals service, or several (a quorum).
            let issuers: Vec<&str> = match live_pass.get("issuer") {
                Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
                _ => issuer_of(&live_pass).into_iter().collect(),
            };
            // Only a vitals service whose key the caller gave counts.
            let key = issuers.iter().find_map(|i| keys.given(Some(i)));
            let start = live_pass.get("validFrom");
            let at_us = start
                .and_then(Value::as_str)
                .and_then(|s| crate::time::parse_protocol_time_ns(s).ok())
                .map(|ns| ns.div_euclid(1_000));
            let (status, reason) = match (key, at_us) {
                (None, _) => verdict(UNVERIFIABLE, "vitals_not_given"),
                (Some(_), None) => verdict(FAILED, "live_pass_malformed"),
                (Some(key), Some(at_us)) => {
                    let signer = issuers.iter().find(|i| keys.given(Some(i)).is_some());
                    let mldsa = signer.and_then(|i| keys.mldsa.get(*i));
                    let pin = json!({
                        "ed25519": crate::multikey::encode_ed25519_public(&key)?,
                        "mldsa": mldsa.map(|k| crate::multikey::encode_mldsa_public(k)).transpose()?,
                    });
                    let answer = crate::live_pass::verify_live_pass_with(
                        &live_pass,
                        Some(&pin),
                        keys.second,
                        at_us,
                        0,
                        false,
                        None,
                    )?;
                    let lacks = |problem| {
                        let rule = keys.second.with_key(mldsa.map(Vec::as_slice));
                        post_quantum_verdict(problem, rule).expect("a second signature")
                    };
                    match answer {
                        Ok(()) => (VERIFIED, None),
                        Err(why) if why == crate::record_proof::POST_QUANTUM_REQUIRED => {
                            lacks(ProofProblem::PostQuantumRequired)
                        }
                        Err(why) if why == crate::record_proof::MLDSA_KEY_MISSING => {
                            lacks(ProofProblem::MldsaKeyMissing)
                        }
                        Err(why) => verdict(FAILED, why.split(':').next().unwrap_or_default()),
                    }
                }
            };
            let names = match issuers.is_empty() {
                true => "?".to_string(),
                false => issuers.join(", "),
            };
            let mut summary = format!("from {}", short_text(&names, 60));
            if let Some(session) = text_of(subject, "sessionId") {
                summary.push_str(&format!(", session {}", short_text(session, 40)));
            }
            if let Some(until) = time_of(live_pass.get("validUntil")) {
                summary.push_str(&format!(", until {until}"));
            }
            out.push(Record {
                time: time_of(start),
                source: "livePass",
                event: "live pass issued",
                status,
                summary,
                reason,
                at: place,
            });
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// The timeline
// ---------------------------------------------------------------------------

struct Source<'a> {
    kind: &'a str,
    at: &'a str,
    /// The file's text, or why it could not be read (an error's name).
    text: core::result::Result<&'a str, &'a str>,
    head: Option<&'a Value>,
}

/// The source kinds and the name each record carries.
const KINDS: [(&str, &str); 7] = [
    ("auditTrail", "audit-trail"),
    ("flightRecorder", "flight-recorder"),
    ("transparency", "transparency"),
    ("grant", "grant"),
    ("revocations", "revocation"),
    ("lineage", "lineage"),
    ("livePass", "livePass"),
];

fn sources(request: &Map<String, Value>) -> Result<Vec<Source<'_>>> {
    let list = match request.get("sources") {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(list)) => list,
        Some(_) => return Err(refused("sources must be a list")),
    };
    list.iter()
        .map(|source| {
            let source = object(source, &["kind", "ref", "text", "unreadable", "head"])?;
            let kind = source.get("kind").and_then(Value::as_str);
            let Some(kind) = kind.filter(|k| KINDS.iter().any(|(known, _)| known == k)) else {
                return Err(refused(
                    "a source's kind must be auditTrail, flightRecorder, transparency, grant, \
                     revocations, lineage or live_pass",
                ));
            };
            let Some(at) = source.get("ref").and_then(Value::as_str) else {
                return Err(refused("a source's ref must be text"));
            };
            let text = match (
                source.get("text").and_then(Value::as_str),
                source.get("unreadable").and_then(Value::as_str),
            ) {
                (_, Some(why)) => Err(why),
                (Some(text), None) => Ok(text),
                (None, None) => return Err(refused("a source needs text or unreadable")),
            };
            Ok(Source {
                kind,
                at,
                text,
                head: source.get("head").filter(|h| !h.is_null()),
            })
        })
        .collect()
}

fn not_readable(source: &'static str, place: &str, why: &str) -> Record {
    Record {
        summary: short_text(why, 80),
        ..Record::bare(
            source,
            "source not readable",
            FAILED,
            "source_unreadable",
            place,
        )
    }
}

/// The records of the sources read together: one file, or every grant or
/// live pass file.
fn read_group(did: &str, group: &[&Source], trust: &Trust) -> Result<Vec<Record>> {
    let first = group[0];
    let name = KINDS
        .iter()
        .find(|(kind, _)| *kind == first.kind)
        .map_or("", |(_, name)| name);
    let place = group.iter().map(|s| s.at).collect::<Vec<_>>().join(", ");
    let mut texts = Vec::with_capacity(group.len());
    for source in group {
        match source.text {
            Ok(text) => texts.push((source.at, text)),
            Err(why) => return Ok(vec![not_readable(name, &place, why)]),
        }
    }
    let (at, text) = texts[0];
    let mut found = match first.kind {
        "auditTrail" => audit_trail_records(did, first, text, trust),
        "flightRecorder" => flight_recorder_records(did, at, text),
        "transparency" => transparency_records(did, at, text, trust),
        "grant" => grant_records(did, &texts, &trust.keys),
        "revocations" => revocation_records(did, at, text),
        "lineage" => lineage_records(did, at, text, &trust.keys),
        _ => live_pass_records(did, &texts, &trust.keys)?,
    };
    if found.len() > MAX_RECORDS_PER_SOURCE {
        let more = found.len() - MAX_RECORDS_PER_SOURCE;
        found.truncate(MAX_RECORDS_PER_SOURCE);
        found.push(Record {
            summary: format!("{more} more not shown"),
            ..Record::bare(name, "more records", FAILED, "too_many_records", &place)
        });
    }
    Ok(found)
}

fn trust(request: &Map<String, Value>) -> Result<Trust> {
    let keys = Keys::read(request)?;
    let one_key = |name: &str, what: &str| -> Result<Option<[u8; 32]>> {
        match request.get(name).filter(|v| !v.is_null()) {
            None => Ok(None),
            Some(given) => audit_trail::public_key(given)
                .map(Some)
                .ok_or_else(|| refused(format!("the {what} key is not an Ed25519 public key"))),
        }
    };
    let head_signers = match request.get("auditHeadSigners") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(a)) if a.iter().all(Value::is_string) => a
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect(),
        Some(_) => return Err(refused("auditHeadSigners must be a list of DIDs")),
    };
    Ok(Trust {
        keys,
        head_key: one_key("auditHeadKey", "audit head")?,
        head_signers,
        log_key: one_key("logPublicKey", "transparency log")?,
    })
}

/// The members a history request takes, apart from its sources.
pub(crate) const HISTORY_OPTIONS: [&str; 7] = [
    "did",
    "keys",
    "auditHeadKey",
    "auditHeadSigners",
    "logPublicKey",
    "mldsaKeys",
    "requirePostQuantum",
];

/// `{"did", "sources", "keys"?, "auditHeadKey"?, "auditHeadSigners"?,
/// "logPublicKey"?, "mldsaKeys"?, "requirePostQuantum"?}` to `{"did",
/// "counts", "records"}`.
///
/// `mldsaKeys` gives each signer's ML-DSA key by its DID. It checks the ML-DSA
/// proof of a signed head of an audit trail, and of a log's tree head, that
/// has one. A head with the Ed25519 proof alone is not verified, unless
/// `requirePostQuantum` is false.
///
/// Each source is `{"kind", "ref", "text" | "unreadable"}`; an audit trail
/// may carry its signed `head`, `{"text"}` or `{"unreadable"}`. A grant or a
/// live pass source is one file, and the files of one kind are read together.
pub(crate) fn history_json(request: &Value) -> Result<Value> {
    let mut names: Vec<&str> = HISTORY_OPTIONS.to_vec();
    names.extend(["fn", "sources"]);
    let request = object(request, &names)?;
    let did = request.get("did").and_then(Value::as_str);
    let Some(did) = did.filter(|d| d.starts_with("did:")) else {
        return Err(refused(
            "history needs an agent DID, such as did:key:z6Mk...",
        ));
    };
    let trust = trust(request)?;
    let sources = sources(request)?;
    let of = |kind: &str| {
        sources
            .iter()
            .filter(|s| s.kind == kind)
            .collect::<Vec<_>>()
    };

    // In the reference's order: trails, recorders, logs, grants, each
    // vitals service folder's two files, then live passes.
    let mut groups: Vec<Vec<&Source>> = Vec::new();
    for kind in ["auditTrail", "flightRecorder", "transparency"] {
        groups.extend(of(kind).into_iter().map(|s| vec![s]));
    }
    groups.push(of("grant"));
    groups.extend(
        sources
            .iter()
            .filter(|s| matches!(s.kind, "revocations" | "lineage"))
            .map(|s| vec![s]),
    );
    groups.push(of("livePass"));

    let mut records: Vec<Record> = Vec::new();
    for group in groups.iter().filter(|g| !g.is_empty()) {
        records.extend(read_group(did, group, &trust)?);
    }
    // Stable, so records of one time keep the order they were read in.
    records.sort_by(|a, b| (a.time.is_none(), &a.time).cmp(&(b.time.is_none(), &b.time)));
    let count = |status: &str| records.iter().filter(|r| r.status == status).count();
    Ok(json!({
        "did": did,
        "counts": {
            "verified": count(VERIFIED),
            "failed": count(FAILED),
            "unverifiable": count(UNVERIFIABLE),
            "unsigned": count(UNSIGNED),
        },
        "records": records.iter().map(Record::to_json).collect::<Vec<_>>(),
    }))
}

/// `{"did", "records"}` to `{"table"}`: the history as plain text in columns,
/// failures marked `FAILED` with their reason.
pub(crate) fn history_table_json(request: &Value) -> Result<Value> {
    let request = object(request, &["fn", "did", "records"])?;
    let did = request.get("did").and_then(Value::as_str).unwrap_or("");
    let Some(records) = request.get("records").and_then(Value::as_array) else {
        return Err(refused("records must be the list history gave"));
    };
    let mut lines = vec![format!("History of {did}"), String::new()];
    if records.is_empty() {
        lines.push("No records found for this DID in the sources given.".into());
        return Ok(json!({"table": lines.join("\n") + "\n"}));
    }
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut rows: Vec<[String; 5]> = Vec::new();
    for r in records {
        let get = |name: &str| text_of(r, name);
        let status = get("status").unwrap_or("");
        *counts.entry(status).or_default() += 1;
        let mut mark = match status {
            VERIFIED => "ok",
            UNVERIFIABLE => "unchecked",
            other if other == FAILED => "FAILED",
            other => other,
        }
        .to_string();
        if let Some(reason) = get("reason").filter(|r| !r.is_empty()) {
            if status == FAILED || status == UNVERIFIABLE {
                mark.push_str(&format!(" ({reason})"));
            }
        }
        rows.push([
            get("time").unwrap_or("-").to_string(),
            get("source").unwrap_or("").to_string(),
            get("event").unwrap_or("").to_string(),
            mark,
            get("summary").unwrap_or("").to_string(),
        ]);
    }
    let headers = ["TIME", "SOURCE", "EVENT", "CHECK", "DETAIL"];
    let widths: Vec<usize> = (0..4)
        .map(|i| {
            rows.iter()
                .map(|r| r[i].chars().count())
                .max()
                .unwrap_or(0)
                .max(headers[i].len())
        })
        .collect();
    let line = |cells: [&str; 5]| {
        let mut out = String::new();
        for (cell, width) in cells.iter().zip(&widths) {
            out.push_str(&format!("{cell:<width$}  "));
        }
        out.push_str(cells[4]);
        out
    };
    lines.push(line(headers));
    for r in &rows {
        lines.push(line([&r[0], &r[1], &r[2], &r[3], &r[4]]));
    }
    let n = |status: &str| counts.get(status).copied().unwrap_or(0);
    lines.push(String::new());
    lines.push(format!(
        "{} records: {} verified, {} failed, {} not checkable here, {} unsigned",
        records.len(),
        n(VERIFIED),
        n(FAILED),
        n(UNVERIFIABLE),
        n(UNSIGNED)
    ));
    Ok(json!({"table": lines.join("\n") + "\n"}))
}
