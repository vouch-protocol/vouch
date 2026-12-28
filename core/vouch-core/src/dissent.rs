//! Sealed concerns that open only when enough people agree or nobody
//! answers.
//!
//! A concern is sealed to an escrow and registered as a blinded commitment,
//! which shows nothing of its content or author. It opens only on a condition
//! the concern itself declares, and what is revealed is checked against the
//! commitment.
//!
//! This is the same as `vouch/profiles/pacing/dissent.py`. The author's
//! liveness chain is carried in the request and given back. A rule never reads
//! a clock: the caller passes the times. Sealing and keys need the `std`
//! feature.

use std::collections::BTreeSet;

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::Result;
use crate::grant_chain::truthy;
use crate::robotics::{mb64, unmb64};
use crate::robotics_segment::hmac_sha256;
use crate::rule_request::{
    object, present, protocol_time_ns, refuse, refused, text_member, too_deep, unknown_rule,
};
use crate::rule_text::py_str;

const RELEASE_AUTHOR: &str = "author-release";
const RELEASE_QUORUM: &str = "escrow-quorum-release";
const RELEASE_TIME_LOCK: &str = "time-lock-expiry";
const RELEASE_LIVENESS_LAPSE: &str = "author-liveness-lapse";
const RELEASE_CORROBORATION: &str = "corroboration-threshold";

const KNOWN_CONDITIONS: [&str; 5] = [
    RELEASE_AUTHOR,
    RELEASE_QUORUM,
    RELEASE_TIME_LOCK,
    RELEASE_LIVENESS_LAPSE,
    RELEASE_CORROBORATION,
];

const REASON_COMMITMENT_MISMATCH: &str = "commitment_mismatch";

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[REASON_COMMITMENT_MISMATCH];

/// The rules of `pacing.dissent`.
const RULES: &[&str] = &[
    "pacing.dissent.concernObject",
    "pacing.dissent.subjectTag",
    "pacing.dissent.sealConcern",
    "pacing.dissent.unsealConcern",
    "pacing.dissent.escrowKeypair",
    "pacing.dissent.registerConcern",
    "pacing.dissent.corroborationCount",
    "pacing.dissent.livenessChain",
    "pacing.dissent.pulse",
    "pacing.dissent.lapsed",
    "pacing.dissent.evaluateRelease",
    "pacing.dissent.verifyRelease",
];

const SEAL_ALGORITHM: &str = "x25519-hkdf-sha256-aes256gcm";
/// How far ahead of `now` a sign of life may be dated, in microseconds.
const MAX_SKEW_MICROS: i128 = 120_000_000;

/// The rules of `pacing.dissent`, by the name after it.
pub(crate) fn dissent_rule(name: &str, request: &Value) -> Result<Value> {
    match name {
        "concernObject" => concern_object_json(request),
        "subjectTag" => subject_tag_json(request),
        "sealConcern" => seal_concern_json(request),
        "unsealConcern" => unseal_concern_json(request),
        "escrowKeypair" => escrow_keypair_json(request),
        "registerConcern" => register_concern_json(request),
        "corroborationCount" => corroboration_count_json(request),
        "livenessChain" => liveness_chain_json(request),
        "pulse" => pulse_json(request),
        "lapsed" => lapsed_json(request),
        "evaluateRelease" => evaluate_release_json(request),
        "verifyRelease" => verify_release_json(request),
        _ => unknown_rule(RULES),
    }
}

/// `{"subjectDescriptor", "statement", "evidenceAnchors"?,
/// "releaseConditions"?, "timeLock"?, "corroborationThreshold"?,
/// "maxGapSeconds"?}` to `{"concern"}`.
fn concern_object_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "subjectDescriptor",
            "statement",
            "evidenceAnchors",
            "releaseConditions",
            "timeLock",
            "corroborationThreshold",
            "maxGapSeconds",
        ],
    )?;
    let (subject, statement) = match (members.get("subjectDescriptor"), members.get("statement")) {
        (Some(subject), Some(statement)) if truthy(Some(subject)) && truthy(Some(statement)) => {
            (subject, statement)
        }
        _ => return refuse("a concern needs a subject descriptor and a statement"),
    };
    let mut conditions = condition_names(members.get("releaseConditions"))?;
    if conditions.is_empty() {
        conditions.push(RELEASE_AUTHOR);
    }
    if conditions
        .iter()
        .any(|name| !KNOWN_CONDITIONS.contains(name))
    {
        return refuse("unknown release conditions");
    }
    let gap = present(members, "maxGapSeconds");
    let threshold = present(members, "corroborationThreshold");
    if conditions.contains(&RELEASE_LIVENESS_LAPSE) && positive_int(gap).is_none() {
        return refuse("the liveness-lapse condition needs a positive max_gap_seconds");
    }
    if conditions.contains(&RELEASE_CORROBORATION) && positive_int(threshold).is_none_or(|t| t < 2)
    {
        return refuse("the corroboration condition needs a threshold of at least 2");
    }
    conditions.sort_unstable();
    let mut concern = Map::new();
    concern.insert("subjectDescriptor".into(), subject.clone());
    concern.insert("statement".into(), statement.clone());
    concern.insert("releaseConditions".into(), json!(conditions));
    match members.get("evidenceAnchors") {
        Some(Value::Object(anchors)) if !anchors.is_empty() => {
            if anchors.values().any(too_deep) {
                return refuse("an evidence anchor nests too deeply");
            }
            let anchors: Map<String, Value> = anchors
                .iter()
                .map(|(name, digest)| (name.clone(), py_str(Some(digest)).into()))
                .collect();
            concern.insert("evidenceAnchors".into(), anchors.into());
        }
        other if truthy(other) => return refuse("evidenceAnchors must be an object"),
        _ => {}
    }
    if let Some(time) = present(members, "timeLock") {
        let text = time
            .as_str()
            .ok_or_else(|| refused("timeLock must be a protocol time"))?;
        let seconds = protocol_time_ns(text, "timeLock")?.div_euclid(1_000_000_000);
        concern.insert("timeLock".into(), time_text(seconds * 1_000_000).into());
    }
    for (name, value) in [
        ("corroborationThreshold", threshold),
        ("maxGapSeconds", gap),
    ] {
        if let Some(value) = value {
            let number = crate::recursion::py_int(value)?;
            let number = i64::try_from(number)
                .map_err(|_| refused(format!("{name} is outside the 64-bit range")))?;
            concern.insert(name.into(), number.into());
        }
    }
    Ok(json!({ "concern": concern }))
}

/// `{"subjectDescriptor", "registrySalt"}` to `{"subjectTag"}`.
fn subject_tag_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "subjectDescriptor", "registrySalt"])?;
    let descriptor = text_member(members, "subjectDescriptor")?;
    let salt = bytes_member(members, "registrySalt")?;
    Ok(json!({ "subjectTag": subject_tag(descriptor, &salt)? }))
}

/// `{"concern", "escrowPublicKey"}` to `{"sealed"}`.
fn seal_concern_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "concern", "escrowPublicKey"])?;
    let key = bytes_member(members, "escrowPublicKey")?;
    let concern = members.get("concern").unwrap_or(&Value::Null);
    Ok(json!({ "sealed": seal(concern, &key)? }))
}

/// `{"sealed", "escrowPrivateKey"}` to `{"concern"}`.
fn unseal_concern_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "sealed", "escrowPrivateKey"])?;
    let key = Zeroizing::new(bytes_member(members, "escrowPrivateKey")?);
    let sealed = members.get("sealed").unwrap_or(&Value::Null);
    Ok(json!({ "concern": unseal(sealed, &key)? }))
}

/// `{}` to `{"privateKey", "publicKey"}`: a new X25519 escrow key pair.
fn escrow_keypair_json(request: &Value) -> Result<Value> {
    object(request, &["fn"])?;
    let private = random_32()?;
    Ok(json!({
        "privateKey": mb64(&private[..]),
        "publicKey": mb64(&public_key(&private)?),
    }))
}

/// `{"concern", "escrowPublicKey", "registrySalt", "blinding"?}` to
/// `{"commitment", "sealed", "subjectTag", "blinding", "entryDigest"}`. The
/// registry entry is the commitment, the sealed object and the subject tag;
/// `entryDigest` is its log leaf value.
fn register_concern_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "concern",
            "escrowPublicKey",
            "registrySalt",
            "blinding",
        ],
    )?;
    let concern = members.get("concern").unwrap_or(&Value::Null);
    let mut blinding = match present(members, "blinding") {
        None => Zeroizing::new(Vec::new()),
        Some(_) => Zeroizing::new(bytes_member(members, "blinding")?),
    };
    if blinding.is_empty() {
        blinding = Zeroizing::new(random_32()?.to_vec());
    }
    let commitment = blinded_commitment(concern, &blinding, true)?;
    let key = bytes_member(members, "escrowPublicKey")?;
    let sealed = seal(concern, &key)?;
    let descriptor = concern
        .as_object()
        .map(|concern| py_str(concern.get("subjectDescriptor")))
        .ok_or_else(|| refused("a concern must be an object"))?;
    let tag = subject_tag(&descriptor, &bytes_member(members, "registrySalt")?)?;
    let entry = json!({
        "commitment": commitment,
        "sealed": sealed,
        "subjectTag": tag,
    });
    let digest = mb64(&Sha256::digest(crate::jcs::canonicalize(&entry)));
    Ok(json!({
        "commitment": commitment,
        "sealed": sealed,
        "subjectTag": tag,
        "blinding": mb64(&blinding),
        "entryDigest": digest,
    }))
}

/// `{"entries", "tag", "authors"?}` to `{"count"}`. `authors` maps a
/// commitment to the author the registry knows submitted it.
fn corroboration_count_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "entries", "tag", "authors"])?;
    let entries = members
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| refused("entries must be a list"))?;
    let count = corroboration_count(
        entries,
        text_member(members, "tag")?,
        authors(members, "authors")?,
    )?;
    Ok(json!({ "count": count }))
}

/// `{"commitment"?, "lastSeen"?, "now"}` to `{"chain"}`: a saved chain
/// checked, or a new one.
fn liveness_chain_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "commitment", "lastSeen", "now"])?;
    let chain = Chain::read(members)?;
    if let Some(seen) = chain.last_seen {
        not_ahead(seen, time(members, "now")?, "lastSeen")?;
    }
    Ok(json!({ "chain": chain.to_json() }))
}

/// `{"chain", "secret", "nextSecret", "atTime"?, "now"}` to `{"ok",
/// "chain"}`. `ok` is false, and the chain unchanged, when the secret does
/// not open the last commitment.
fn pulse_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &["fn", "chain", "secret", "nextSecret", "atTime", "now"],
    )?;
    let mut chain = Chain::of(members.get("chain"))?;
    let now = time(members, "now")?;
    if let Some(seen) = chain.last_seen {
        not_ahead(seen, now, "lastSeen")?;
    }
    let seen = match present(members, "atTime") {
        None => now,
        Some(_) => time(members, "atTime")?,
    };
    not_ahead(seen, now, "atTime")?;
    let secret = Zeroizing::new(bytes_member(members, "secret")?);
    let next = Zeroizing::new(bytes_member(members, "nextSecret")?);
    let commit = |secret: &[u8]| {
        if secret.is_empty() {
            return refuse("secret must be non-empty");
        }
        Ok(mb64(&Sha256::digest(secret)))
    };
    if let Some(prior) = &chain.commitment {
        if prior.is_empty() {
            return refuse("prior_commitment is required");
        }
        if !same_text(&commit(&secret)?, prior) {
            return Ok(json!({ "ok": false, "chain": chain.to_json() }));
        }
    }
    chain.commitment = Some(commit(&next)?);
    // A clock that was moved back must not make the author look silent.
    chain.last_seen = Some(chain.last_seen.map_or(seen, |last| last.max(seen)));
    Ok(json!({ "ok": true, "chain": chain.to_json() }))
}

/// `{"chain", "maxGapSeconds", "atTime"}` to `{"lapsed"}`.
fn lapsed_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "chain", "maxGapSeconds", "atTime"])?;
    let chain = Chain::of(members.get("chain"))?;
    let moment = time(members, "atTime")?;
    let gap = match members.get("maxGapSeconds") {
        _ if chain.last_seen.is_none() => 0.0,
        Some(Value::Bool(b)) => f64::from(u8::from(*b)),
        other => other
            .and_then(Value::as_f64)
            .ok_or_else(|| refused("maxGapSeconds must be a number"))?,
    };
    Ok(json!({ "lapsed": chain.lapsed(gap, moment) }))
}

/// `{"concern", "authorReleased"?, "escrowQuorumReleased"?,
/// "registryEntries"?, "tag"?, "liveness"?, "maxGapSeconds"?, "atTime",
/// "registryAuthors"?}` to `{"released", "conditionsMet"}`.
fn evaluate_release_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "concern",
            "authorReleased",
            "escrowQuorumReleased",
            "registryEntries",
            "tag",
            "liveness",
            "maxGapSeconds",
            "atTime",
            "registryAuthors",
        ],
    )?;
    let concern = members
        .get("concern")
        .and_then(Value::as_object)
        .ok_or_else(|| refused("a concern must be an object"))?;
    let declared = condition_names(concern.get("releaseConditions"))?;
    let declared: BTreeSet<&str> = declared.into_iter().collect();
    let moment = time(members, "atTime")?;
    let liveness = match present(members, "liveness") {
        None => None,
        chain => Some(Chain::of(chain)?),
    };
    let mut met = Vec::new();
    for (name, member) in [
        (RELEASE_AUTHOR, "authorReleased"),
        (RELEASE_QUORUM, "escrowQuorumReleased"),
    ] {
        if truthy(members.get(member)) && declared.contains(name) {
            met.push(name);
        }
    }
    let lock = concern.get("timeLock").filter(|lock| truthy(Some(lock)));
    if let Some(lock) = lock.filter(|_| declared.contains(RELEASE_TIME_LOCK)) {
        let lock = lock
            .as_str()
            .ok_or_else(|| refused("timeLock must be a protocol time"))?;
        if moment >= protocol_time_ns(lock, "timeLock")?.div_euclid(1000) {
            met.push(RELEASE_TIME_LOCK);
        }
    }
    if let Some(chain) = liveness.filter(|_| declared.contains(RELEASE_LIVENESS_LAPSE)) {
        if let Some(committed) = positive_int(concern.get("maxGapSeconds")) {
            let longer = positive_int(members.get("maxGapSeconds")).unwrap_or(0);
            if chain.lapsed(committed.max(longer) as f64, moment) {
                met.push(RELEASE_LIVENESS_LAPSE);
            }
        }
    }
    if let Some(tag) = present(members, "tag").filter(|_| declared.contains(RELEASE_CORROBORATION))
    {
        let threshold = positive_int(concern.get("corroborationThreshold"));
        if let Some(threshold) = threshold.filter(|t| *t >= 2) {
            let tag = tag.as_str().ok_or_else(|| refused("tag must be text"))?;
            let entries = match members.get("registryEntries") {
                Some(Value::Array(entries)) => entries.as_slice(),
                other if truthy(other) => return refuse("registryEntries must be a list"),
                _ => &[],
            };
            let count = corroboration_count(entries, tag, authors(members, "registryAuthors")?)?;
            if count >= threshold {
                met.push(RELEASE_CORROBORATION);
            }
        }
    }
    Ok(json!({ "released": !met.is_empty(), "conditionsMet": met }))
}

/// `{"revealedConcern", "blinding", "registrationEntry"}` to `{"reasons"}`.
/// No reasons means the revealed concern is the one registered.
fn verify_release_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &["fn", "revealedConcern", "blinding", "registrationEntry"],
    )?;
    let entry = members
        .get("registrationEntry")
        .and_then(Value::as_object)
        .ok_or_else(|| refused("registrationEntry must be an object"))?;
    if entry.get("commitment").is_some_and(too_deep) {
        return refuse("the commitment nests too deeply");
    }
    let commitment = py_str(entry.get("commitment"));
    let blinding = Zeroizing::new(bytes_member(members, "blinding")?);
    let concern = members.get("revealedConcern").unwrap_or(&Value::Null);
    let matches = blinded_commitment(concern, &blinding, false)
        .is_ok_and(|recomputed| same_text(&recomputed, &commitment));
    let reasons: &[&str] = if matches {
        &[]
    } else {
        &[REASON_COMMITMENT_MISMATCH]
    };
    Ok(json!({ "reasons": reasons }))
}

/// Commit to a JSON value under a blinding secret: Python's
/// `blinded_commitment`. `new` is set when making a commitment, not checking
/// one.
pub(crate) fn blinded_commitment(value: &Value, blinding: &[u8], new: bool) -> Result<String> {
    if blinding.len() < 16 {
        return refuse("blinding must be at least 16 bytes");
    }
    // Fixed text: the value may be secret until it is revealed.
    if too_deep(value) || (new && crate::audit_trail::first_wide_float(value).is_some()) {
        return refuse(
            "the value has no exact JSON form: write a whole number past 64 bits \
             as text, and a large whole float as an int",
        );
    }
    let canonical = Zeroizing::new(crate::jcs::canonicalize(value));
    let mut hash = Sha256::new();
    hash.update(b"vouch-pacing-commitment\x00");
    hash.update(blinding);
    hash.update([0]);
    hash.update(&canonical[..]);
    Ok(mb64(&hash.finalize()))
}

/// The blinded tag of a concern's subject: HMAC-SHA256 under the registry's
/// salt.
fn subject_tag(descriptor: &str, salt: &[u8]) -> Result<String> {
    if salt.len() < 16 {
        return refuse("registry_salt must be at least 16 bytes");
    }
    Ok(mb64(&hmac_sha256(salt, descriptor.as_bytes())))
}

fn corroboration_count(
    entries: &[Value],
    tag: &str,
    authors: Option<&Map<String, Value>>,
) -> Result<i128> {
    let mut commitments = BTreeSet::new();
    let mut counted = BTreeSet::new();
    let mut count = 0;
    for entry in entries {
        if too_deep(entry) {
            return refuse("a registry entry nests too deeply");
        }
        let Some(entry) = entry.as_object() else {
            continue;
        };
        if py_str(entry.get("subjectTag")) != tag {
            continue;
        }
        let Some(commitment) = entry.get("commitment").and_then(Value::as_str) else {
            continue;
        };
        if commitments.contains(commitment) {
            continue;
        }
        if let Some(authors) = authors {
            match authors.get(commitment).and_then(Value::as_str) {
                Some(author) if !author.is_empty() && counted.insert(author) => {}
                _ => continue,
            }
        }
        commitments.insert(commitment);
        count += 1;
    }
    Ok(count)
}

/// What the author's liveness chain holds.
struct Chain {
    commitment: Option<String>,
    /// Microseconds since 1970.
    last_seen: Option<i128>,
}

impl Chain {
    /// A chain object: `{"commitment", "lastSeen"}`.
    fn of(value: Option<&Value>) -> Result<Chain> {
        let value = value.ok_or_else(|| refused("chain is required"))?;
        Chain::read(object(value, &["commitment", "lastSeen"])?)
    }

    fn read(members: &Map<String, Value>) -> Result<Chain> {
        let commitment = match present(members, "commitment") {
            None => None,
            Some(Value::String(text)) => Some(text.clone()),
            Some(_) => return refuse("a saved commitment must be text"),
        };
        let last_seen = match present(members, "lastSeen") {
            None => None,
            Some(_) => Some(time(members, "lastSeen")?),
        };
        Ok(Chain {
            commitment,
            last_seen,
        })
    }

    fn to_json(&self) -> Value {
        json!({
            "commitment": self.commitment,
            "lastSeen": self.last_seen.map(time_text),
        })
    }

    /// True when the chain has been quiet for longer than the gap. A chain
    /// that has seen no sign of life has not lapsed.
    fn lapsed(&self, gap_seconds: f64, moment: i128) -> bool {
        self.last_seen
            .is_some_and(|seen| (moment - seen) as f64 / 1e6 > gap_seconds)
    }
}

/// A protocol time member in microseconds, as a Python `datetime` holds it.
fn time(members: &Map<String, Value>, name: &str) -> Result<i128> {
    let text = text_member(members, name)?;
    Ok(protocol_time_ns(text, name)?.div_euclid(1000))
}

/// A time in microseconds as protocol text, with the fraction only when
/// there is one.
fn time_text(micros: i128) -> String {
    let mut text = crate::time::epoch_seconds_to_iso(micros.div_euclid(1_000_000) as i64);
    let fraction = micros.rem_euclid(1_000_000);
    if fraction != 0 {
        text.pop();
        text.push_str(&format!(".{fraction:06}Z"));
    }
    text
}

fn not_ahead(moment: i128, now: i128, name: &str) -> Result<()> {
    if moment > now + MAX_SKEW_MICROS {
        return refuse(format!(
            "{name} cannot lie ahead of this clock: a sign of life is in the past"
        ));
    }
    Ok(())
}

/// The names in a `releaseConditions` value, as Python's `list()` reads it.
/// Anything empty is no names.
fn condition_names(value: Option<&Value>) -> Result<Vec<&str>> {
    let bad = || refused("unknown release conditions");
    match value {
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| match item {
                Value::Array(_) | Value::Object(_) => Err(bad()),
                // No condition has this name, as for any other value that is
                // not text.
                other => Ok(other.as_str().unwrap_or("")),
            })
            .collect(),
        Some(Value::Object(map)) => Ok(map.keys().map(String::as_str).collect()),
        // The letters of a text are never condition names.
        Some(Value::String(text)) if !text.is_empty() => Ok(vec![""]),
        other if truthy(other) => Err(bad()),
        _ => Ok(Vec::new()),
    }
}

/// An int above zero that is not a bool.
fn positive_int(value: Option<&Value>) -> Option<i128> {
    let number = value?;
    number
        .as_i64()
        .map(i128::from)
        .or_else(|| number.as_u64().map(i128::from))
        .filter(|n| *n > 0)
}

/// `authors` or `registryAuthors`: an object, or nothing.
fn authors<'a>(
    members: &'a Map<String, Value>,
    name: &str,
) -> Result<Option<&'a Map<String, Value>>> {
    match present(members, name) {
        None => Ok(None),
        Some(Value::Object(authors)) => Ok(Some(authors)),
        Some(_) => refuse(format!("{name} must be an object")),
    }
}

/// Bytes, given in multibase.
fn bytes_member(members: &Map<String, Value>, name: &str) -> Result<Vec<u8>> {
    unmb64(text_member(members, name)?)
        .map_err(|_| refused(format!("{name} must be bytes in multibase")))
}

/// Equality of two texts that takes as long whatever they hold.
fn same_text(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |diff, (x, y)| diff | (x ^ y))
            == 0
}

fn random_32() -> Result<Zeroizing<[u8; 32]>> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    crate::random::fill(&mut bytes[..]).map_err(|_| refused("no random bytes"))?;
    Ok(bytes)
}

/// HKDF-SHA256 with no salt, one block (RFC 5869).
#[cfg(feature = "std")]
fn seal_key(shared: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let prk = Zeroizing::new(hmac_sha256(&[0; 32], shared));
    Zeroizing::new(hmac_sha256(&prk[..], b"vouch-pacing-dissent/v1\x01"))
}

/// X25519. A public key that gives an all-zero secret is refused.
#[cfg(feature = "std")]
fn exchange(private: &[u8], public: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let private: Zeroizing<[u8; 32]> = Zeroizing::new(
        private
            .try_into()
            .map_err(|_| refused("a private key must be 32 bytes"))?,
    );
    let public: [u8; 32] = public
        .try_into()
        .map_err(|_| refused("a public key must be 32 bytes"))?;
    let shared = Zeroizing::new(
        curve25519_dalek::MontgomeryPoint(public)
            .mul_clamped(*private)
            .0,
    );
    if *shared == [0; 32] {
        return refuse("the public key gives no shared secret");
    }
    Ok(shared)
}

#[cfg(feature = "std")]
fn public_key(private: &[u8; 32]) -> Result<[u8; 32]> {
    Ok(curve25519_dalek::MontgomeryPoint::mul_base_clamped(*private).0)
}

#[cfg(feature = "std")]
fn seal(concern: &Value, escrow_public_key: &[u8]) -> Result<Value> {
    use aes_gcm::aead::{Aead, Payload};
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce};

    if escrow_public_key.len() != 32 {
        return refuse("escrow_public_key must be 32 raw X25519 bytes");
    }
    if too_deep(concern) {
        return refuse("the concern nests too deeply");
    }
    let plaintext = Zeroizing::new(crate::jcs::canonicalize(concern));
    let ephemeral = random_32()?;
    let shared = exchange(&ephemeral[..], escrow_public_key)?;
    let cipher =
        Aes256Gcm::new_from_slice(&seal_key(&shared)[..]).map_err(|_| refused("bad key"))?;
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&random_32()?[..12]);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &plaintext,
                aad: b"vouch-pacing-dissent",
            },
        )
        .map_err(|_| refused("the concern could not be sealed"))?;
    Ok(json!({
        "algorithm": SEAL_ALGORITHM,
        "ephemeralPublicKey": mb64(&public_key(&ephemeral)?),
        "nonce": mb64(&nonce),
        "ciphertext": mb64(&ciphertext),
    }))
}

#[cfg(feature = "std")]
fn unseal(sealed: &Value, escrow_private_key: &[u8]) -> Result<Value> {
    use aes_gcm::aead::{Aead, Payload};
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce};

    let sealed = sealed
        .as_object()
        .filter(|s| s.get("algorithm").and_then(Value::as_str) == Some(SEAL_ALGORITHM))
        .ok_or_else(|| refused("unsupported seal algorithm"))?;
    let closed = || refused("sealed concern does not open");
    // Read as leniently as Python reads them.
    let part = |name: &str| {
        sealed
            .get(name)
            .and_then(Value::as_str)
            .and_then(crate::fuse::unmb64)
            .ok_or_else(closed)
    };
    let shared = exchange(escrow_private_key, &part("ephemeralPublicKey")?)?;
    let cipher = Aes256Gcm::new_from_slice(&seal_key(&shared)[..]).map_err(|_| closed())?;
    let nonce = part("nonce")?;
    if nonce.len() != 12 {
        return Err(closed());
    }
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &part("ciphertext")?,
                    aad: b"vouch-pacing-dissent",
                },
            )
            .map_err(|_| closed())?,
    );
    let text = core::str::from_utf8(&plaintext).map_err(|_| closed())?;
    crate::rule_request::read_json_text(text)
}

#[cfg(not(feature = "std"))]
const NEEDS_STD: &str = "sealing a concern needs the std build";

#[cfg(not(feature = "std"))]
fn public_key(_private: &[u8; 32]) -> Result<[u8; 32]> {
    refuse(NEEDS_STD)
}

#[cfg(not(feature = "std"))]
fn seal(_concern: &Value, _escrow_public_key: &[u8]) -> Result<Value> {
    refuse(NEEDS_STD)
}

#[cfg(not(feature = "std"))]
fn unseal(_sealed: &Value, _escrow_private_key: &[u8]) -> Result<Value> {
    refuse(NEEDS_STD)
}
