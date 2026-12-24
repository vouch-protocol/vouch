//! Outcomes: say what you expect first, settle it later.
//!
//! A committer signs a claim before anyone knows how it turns out (a
//! commitment). Later a settler, who may be someone else, signs what happened
//! and shows the claim again (an attestation). Anyone can then check that the
//! claim shown at the end is the one fixed at the start.
//!
//! The commitment holds a SHA-256 digest of the claim in its canonical JSON
//! form, with a salt after it when the claim stays private. The canonical
//! claim is one JSON object, which says where it ends, so the claim and the
//! salt stay apart.
//!
//! The commitment's own date is the committer's word. Only an outside time
//! stamp that you check yourself shows that it came first. A record that holds
//! only wins looks perfect, so a pointer to a record says whether its ledger
//! publishes losses too, and that is the ledger's claim.
//!
//! Signed records come in and go out as JSON text, so no number changes on the
//! way. Text from outside is read strictly: a name twice in one object, or a
//! whole number outside 64 bits, never verifies. Nothing here reads a file, the
//! clock or the network. The host gives every time.

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};
use crate::rule_request::object;

/// The type of a signed commitment.
pub const COMMITMENT_TYPE: &str = "OutcomeCommitmentCredential";
/// The type of a signed settlement.
pub const ATTESTATION_TYPE: &str = "OutcomeAttestationCredential";
/// The type of a pointer to an agent's record.
pub const RECORD_TYPE: &str = "AccountabilityRecord";
/// How a commitment's digest is made: SHA-256 over the canonical claim.
pub const COMMITMENT_ALGORITHM: &str = "sha-256-jcs";
/// An anchor whose stamp was made before the outcome.
pub const PRE_OUTCOME: &str = "pre-outcome-ordering";
/// An anchor that shows only that the commitment existed by its time.
pub const EXISTENCE_ONLY: &str = "existence-only";

const VC_CONTEXT_V2: &str = "https://www.w3.org/ns/credentials/v2";
const VOUCH_CONTEXT_V1: &str = "https://vouch-protocol.com/contexts/v1";

/// The deepest a signed record may nest. The strict reader stops one level
/// before the reference does, so this is the most it reads.
const MAX_RECORD_NESTING: usize = 127;

fn refuse<T>(message: impl Into<String>) -> Result<T> {
    Err(CoreError::Json(message.into()))
}

fn json_text(value: &impl serde::Serialize) -> Result<String> {
    serde_json::to_string(value).map_err(|e| CoreError::Json(e.to_string()))
}

// ---------------------------------------------------------------------------
// Encodings and the digest
// ---------------------------------------------------------------------------

/// Bytes as multibase base64url with no padding: "u" and then the text.
pub fn mb64(bytes: &[u8]) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    format!("u{}", URL_SAFE_NO_PAD.encode(bytes))
}

/// The bytes of a multibase base64url text, read strictly: the "u" first,
/// only the URL-safe letters, no padding, and the one form that encodes these
/// bytes. None for anything else.
pub fn unmb64(text: &str) -> Option<Vec<u8>> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    let payload = text.strip_prefix('u')?;
    if payload.contains(['+', '/', '=']) {
        return None;
    }
    let raw = URL_SAFE_NO_PAD.decode(payload).ok()?;
    (mb64(&raw) == text).then_some(raw)
}

/// The digest that fixes a claim: SHA-256 over the claim's canonical JSON
/// (RFC 8785), with the salt after it. An empty salt is no salt.
pub fn commitment_digest(claim: &Value, salt: &[u8]) -> Result<[u8; 32]> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); claim);
    if !claim.is_object() {
        return refuse("claim must be a JSON object");
    }
    let mut hasher = Sha256::new();
    hasher.update(crate::jcs::canonicalize(claim));
    hasher.update(salt);
    Ok(hasher.finalize().into())
}

/// The digest of a claim read from a record, as text. None when the claim is
/// no JSON object.
fn digest_text(claim: &Value, salt: &[u8]) -> Option<String> {
    commitment_digest(claim, salt).ok().map(|d| mb64(&d))
}

/// Whether a commitment carries an anchor that says its stamp came before the
/// outcome. This shows the claim only. You still check the stamp yourself.
pub fn claims_precedence(commitment: &Value) -> bool {
    crate::nesting::deep_guard!(false; commitment);
    let anchors = commitment
        .get("credentialSubject")
        .and_then(|s| s.get("commitment"))
        .and_then(|c| c.get("anchor"))
        .and_then(Value::as_array);
    anchors.is_some_and(|list| {
        list.iter()
            .any(|a| a.get("establishes").and_then(Value::as_str) == Some(PRE_OUTCOME))
    })
}

// ---------------------------------------------------------------------------
// Reading a request
// ---------------------------------------------------------------------------

/// A member that is absent or null is not there.
fn member<'a>(request: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    request.get(name).filter(|v| !v.is_null())
}

fn opt_text<'a>(request: &'a Map<String, Value>, name: &str) -> Result<Option<&'a str>> {
    match member(request, name) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => refuse(format!("{name} must be text")),
    }
}

fn text<'a>(request: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    opt_text(request, name)?.ok_or_else(|| CoreError::Json(format!("{name} is required")))
}

fn opt_bool(request: &Map<String, Value>, name: &str) -> Result<Option<bool>> {
    match member(request, name) {
        None => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => refuse(format!("{name} must be true or false")),
    }
}

fn opt_object<'a>(
    request: &'a Map<String, Value>,
    name: &str,
) -> Result<Option<&'a Map<String, Value>>> {
    match member(request, name) {
        None => Ok(None),
        Some(Value::Object(o)) => Ok(Some(o)),
        Some(_) => refuse(format!("{name} must be a JSON object")),
    }
}

/// A protocol time, written the way the reference writes it: whole seconds,
/// UTC, `YYYY-MM-DDTHH:MM:SSZ`.
fn whole_seconds(value: &str, name: &str) -> Result<String> {
    let seconds = crate::time::iso_to_epoch_seconds(value)
        .map_err(|_| CoreError::Json(format!("{name} must be a protocol time")))?;
    Ok(crate::time::epoch_seconds_to_iso(seconds))
}

/// Python's idea of an empty value: null, false, 0, "", [] and {}.
fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

/// A public key as the request gives it: standard base64 of 32 bytes. The
/// outer None is a key that is not there. The inner None is a key that is
/// there and cannot be used.
fn key_member(request: &Map<String, Value>, name: &str) -> Result<Option<Option<[u8; 32]>>> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let Some(text) = opt_text(request, name)? else {
        return Ok(None);
    };
    let usable = STANDARD
        .decode(text)
        .ok()
        .filter(|raw| crate::proof_json::ed25519_public_key_problem(raw).is_none())
        .and_then(|raw| <[u8; 32]>::try_from(raw.as_slice()).ok());
    Ok(Some(usable))
}

fn required_key(request: &Map<String, Value>, name: &str) -> Result<Option<[u8; 32]>> {
    key_member(request, name)?.ok_or_else(|| {
        CoreError::Json(format!(
            "{name} is required: a check is never made without its key"
        ))
    })
}

/// A signed record given as text. Its JSON is read here, strictly.
fn record_text<'a>(request: &'a Map<String, Value>, name: &str) -> Result<Option<&'a str>> {
    match member(request, name) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => refuse(format!(
            "{name} must be the record's JSON text, so no number changes on the way"
        )),
    }
}

// ---------------------------------------------------------------------------
// Signing
// ---------------------------------------------------------------------------

/// Who signs: `{"did", "verificationMethod", "created", "seed"}`. With no
/// seed the record is answered unsigned, for the host to sign.
struct Signer {
    did: String,
    verification_method: String,
    created: String,
    seed: Option<Zeroizing<Vec<u8>>>,
}

fn signer_member(request: &Map<String, Value>) -> Result<Signer> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let given =
        member(request, "signer").ok_or_else(|| CoreError::Json("signer is required".into()))?;
    let signer =
        object(given, &["did", "verificationMethod", "created", "seed"]).map_err(|_| {
            CoreError::Json(
                "signer must be {\"did\", \"verificationMethod\", \"created\", \"seed\"}".into(),
            )
        })?;
    let did = text(signer, "did")?;
    if did.is_empty() {
        return refuse("signer.did must not be empty");
    }
    let verification_method = text(signer, "verificationMethod")?;
    if !crate::verification_method::ed25519_method_names(verification_method, did) {
        return refuse("signer.verificationMethod must name a key of signer.did");
    }
    let created = whole_seconds(text(signer, "created")?, "signer.created")?;
    let seed = match opt_text(signer, "seed")? {
        None => None,
        Some(encoded) => {
            let mut seed = Zeroizing::new(Vec::with_capacity(48));
            STANDARD
                .decode_vec(encoded, &mut seed)
                .map_err(|_| CoreError::Json("signer.seed must be standard base64".into()))?;
            let pair = crate::keys::Ed25519KeyPair::from_seed_slice(&seed)
                .map_err(|_| CoreError::Json("signer.seed must be 32 bytes".into()))?;
            if did.starts_with("did:key:")
                && crate::authority_state::did_key_ed25519(did).as_deref()
                    != Some(&pair.public_key()[..])
            {
                return refuse("signer.seed is not the key of signer.did");
            }
            Some(seed)
        }
    };
    Ok(Signer {
        did: did.to_string(),
        verification_method: verification_method.to_string(),
        created,
        seed,
    })
}

/// The answer of a builder: the record's JSON text, signed when the signer
/// has a seed.
fn signed_answer(mut credential: Value, signer: &Signer) -> Result<Map<String, Value>> {
    let signed = match &signer.seed {
        Some(seed) => {
            let options = crate::data_integrity::BuildProofOptions::new(
                signer.verification_method.clone(),
                signer.created.clone(),
            );
            let proof = crate::data_integrity::build_proof(&credential, seed, &options)?;
            credential
                .as_object_mut()
                .ok_or_else(|| CoreError::Json("credential must be a JSON object".into()))?
                .insert("proof".into(), proof);
            true
        }
        None => false,
    };
    let mut answer = Map::new();
    answer.insert("document".into(), Value::String(json_text(&credential)?));
    answer.insert("signed".into(), Value::Bool(signed));
    Ok(answer)
}

/// A credential id: the one given, else a new `urn:uuid` (version 4).
fn credential_id(given: Option<&str>) -> Result<String> {
    if let Some(id) = given.filter(|id| !id.is_empty()) {
        return Ok(id.to_string());
    }
    let mut b = [0u8; 16];
    crate::random::fill(&mut b).map_err(|e| CoreError::Crypto(e.to_string()))?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    ))
}

fn credential_shell(
    kind: &str,
    id: String,
    issuer: &str,
    valid_from: String,
) -> Map<String, Value> {
    let mut credential = Map::new();
    credential.insert("@context".into(), json!([VC_CONTEXT_V2, VOUCH_CONTEXT_V1]));
    credential.insert("type".into(), json!(["VerifiableCredential", kind]));
    credential.insert("id".into(), Value::String(id));
    credential.insert("issuer".into(), Value::String(issuer.to_string()));
    credential.insert("validFrom".into(), Value::String(valid_from));
    credential
}

/// The salt member of a request, read strictly. An empty salt is refused: it
/// would make a record that no check accepts.
fn salt_member(request: &Map<String, Value>) -> Result<Option<Zeroizing<Vec<u8>>>> {
    match opt_text(request, "salt")? {
        None => Ok(None),
        Some(text) => {
            let raw = Zeroizing::new(
                unmb64(text)
                    .ok_or_else(|| CoreError::Json("salt must be multibase base64url".into()))?,
            );
            if raw.is_empty() {
                return refuse("salt must not be empty");
            }
            Ok(Some(raw))
        }
    }
}

// ---------------------------------------------------------------------------
// Commitments
// ---------------------------------------------------------------------------

/// The anchors as the commitment will hold them: each one an object with a
/// method and a reference, and what it shows (`existence-only` unless it
/// says).
fn anchors(given: Option<&Value>) -> Result<Option<Vec<Value>>> {
    let items: Vec<&Value> = match given {
        None => return Ok(None),
        Some(Value::Array(list)) => list.iter().collect(),
        Some(one) => vec![one],
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(anchor) = item.as_object() else {
            return refuse("each anchor needs a method and a reference");
        };
        if !truthy(anchor.get("method")) || !truthy(anchor.get("reference")) {
            return refuse("each anchor needs a method and a reference");
        }
        let mut entry = anchor.clone();
        if !entry.contains_key("establishes") {
            entry.insert("establishes".into(), Value::String(EXISTENCE_ONLY.into()));
        }
        match entry.get("establishes").and_then(Value::as_str) {
            Some(PRE_OUTCOME | EXISTENCE_ONLY) => {}
            _ => {
                return refuse(
                    "anchor establishes must be 'pre-outcome-ordering' or 'existence-only'",
                )
            }
        }
        out.push(Value::Object(entry));
    }
    Ok(Some(out))
}

/// `commitOutcome`: `{"signer", "claim", "settlement", "subject"?,
/// "claimType"?, "private"?, "salt"?, "anchor"?, "validFrom"?,
/// "credentialId"?}` to `{"document", "signed", "secret"}`.
///
/// `secret` is the JSON text `{"claim", "salt"}` that settles the commitment
/// later. Keep it. A private commitment with no salt given gets 32 random
/// bytes. `validFrom` is the signer's `created` unless given.
pub(crate) fn commit_outcome_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let request = object(
        request,
        &[
            "fn",
            "signer",
            "claim",
            "settlement",
            "subject",
            "claimType",
            "private",
            "salt",
            "anchor",
            "validFrom",
            "credentialId",
        ],
    )?;
    let signer = signer_member(request)?;
    let claim = match member(request, "claim") {
        Some(c @ Value::Object(_)) => c,
        _ => return refuse("claim must be a JSON object"),
    };
    let settlement = opt_object(request, "settlement")?
        .ok_or_else(|| CoreError::Json("settlement must be a JSON object".into()))?;
    for required in ["method", "resolutionCriteria"] {
        if !truthy(settlement.get(required)) {
            return refuse(format!("settlement.{required} is required"));
        }
    }
    let private = opt_bool(request, "private")?.unwrap_or(false);
    let mut salt = salt_member(request)?;
    if salt.is_some() && !private {
        return refuse(
            "a salted commitment must be private: a public claim could not be checked against \
             a salted digest",
        );
    }
    if salt.is_none() && private {
        let mut fresh = Zeroizing::new(vec![0u8; 32]);
        crate::random::fill(&mut fresh).map_err(|e| CoreError::Crypto(e.to_string()))?;
        salt = Some(fresh);
    }
    let salt_bytes: &[u8] = salt.as_deref().map_or(&[], |s| s.as_slice());
    let digest = commitment_digest(claim, salt_bytes)?;
    let anchor = anchors(member(request, "anchor"))?;
    let subject = opt_text(request, "subject")?.filter(|s| !s.is_empty());
    let claim_type = opt_text(request, "claimType")?.unwrap_or("prediction");
    let valid_from = match opt_text(request, "validFrom")? {
        Some(t) => whole_seconds(t, "validFrom")?,
        None => signer.created.clone(),
    };

    let mut block = Map::new();
    block.insert("algorithm".into(), json!(COMMITMENT_ALGORITHM));
    block.insert("digest".into(), Value::String(mb64(&digest)));
    block.insert("salted".into(), Value::Bool(salt.is_some()));
    if let Some(list) = anchor {
        block.insert("anchor".into(), Value::Array(list));
    }
    let mut credential_subject = Map::new();
    credential_subject.insert(
        "id".into(),
        Value::String(subject.unwrap_or(&signer.did).to_string()),
    );
    credential_subject.insert("claimType".into(), json!(claim_type));
    credential_subject.insert("commitment".into(), Value::Object(block));
    credential_subject.insert("settlement".into(), Value::Object(settlement.clone()));
    if !private {
        credential_subject.insert("claim".into(), claim.clone());
    }
    let mut credential = credential_shell(
        COMMITMENT_TYPE,
        credential_id(opt_text(request, "credentialId")?)?,
        &signer.did,
        valid_from,
    );
    credential.insert(
        "credentialSubject".into(),
        Value::Object(credential_subject),
    );

    let mut answer = signed_answer(Value::Object(credential), &signer)?;
    let mut secret = json!({
        "claim": claim,
        "salt": salt.as_deref().map(|s| mb64(s)),
    });
    let secret_text = json_text(&secret);
    crate::jcs::wipe_strings(&mut secret);
    answer.insert("secret".into(), Value::String(secret_text?));
    Ok(Value::Object(answer))
}

// ---------------------------------------------------------------------------
// Reading a signed record
// ---------------------------------------------------------------------------

/// A signed record's text, as the checks see it.
enum Record {
    /// Read. `exact` is false when only a lenient reader could read it (a name
    /// twice, or a whole number outside 64 bits): then no proof over it holds.
    Read { value: Value, exact: bool },
    /// Nested deeper than a record may. `object` says whether it is an object.
    TooDeep { object: bool },
    /// Not JSON at all.
    NotJson,
}

/// Read an input record strictly for a builder. Text nested past
/// [`MAX_RECORD_NESTING`] is refused by name.
fn strict_input(text: &str, what: &str) -> Result<Value> {
    if crate::nesting::text_too_deep(text.as_bytes(), MAX_RECORD_NESTING) {
        return refuse(format!("{what} is nested too deeply"));
    }
    crate::authority_state::parse_json_no_duplicates(text)
}

fn read_record(text: &str) -> Record {
    if crate::nesting::text_too_deep(text.as_bytes(), MAX_RECORD_NESTING) {
        let object = text.trim_start().starts_with('{');
        return Record::TooDeep { object };
    }
    match crate::authority_state::parse_json_no_duplicates(text) {
        Ok(value) => Record::Read { value, exact: true },
        // Read once more without the strict rules, only to name the reason
        // the reference would give. Such a record never verifies.
        Err(_) => match serde_json::from_str::<Value>(text) {
            Ok(value) => Record::Read {
                value,
                exact: false,
            },
            Err(_) => Record::NotJson,
        },
    }
}

fn type_names(record: &Value) -> Vec<&str> {
    match record.get("type") {
        Some(Value::String(s)) => vec![s.as_str()],
        Some(Value::Array(list)) => list.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    }
}

/// Why a record is not one its issuer signed with `key`, or None when it is.
/// The proof must name a key of the record's issuer. A did:key issuer holds
/// its one key, so no other key signs for it.
fn proof_problem(record: &Value, exact: bool, key: &[u8; 32]) -> Option<&'static str> {
    let Some(proof) = record.get("proof").filter(|p| p.is_object()) else {
        return Some("proof_malformed");
    };
    let Some(issuer) = crate::credentials::issuer_did(record) else {
        return Some("proof_not_by_issuer");
    };
    if !crate::credentials::proof_bound_to_issuer(proof, issuer) {
        return Some("proof_not_by_issuer");
    }
    if issuer.starts_with("did:key:")
        && crate::authority_state::did_key_ed25519(issuer).as_deref() != Some(&key[..])
    {
        return Some("proof_invalid");
    }
    if !exact {
        return Some("proof_malformed");
    }
    match crate::proof_json::verify_eddsa(record, key) {
        Ok(true) => None,
        Ok(false) => Some("proof_invalid"),
        Err(_) => Some("proof_malformed"),
    }
}

/// Two values the reference would call equal. Absent is null. Values are
/// compared by their canonical JSON, so `1` and `1.0` are equal and member
/// order does not matter.
fn same(a: Option<&Value>, b: Option<&Value>) -> bool {
    let a = a.unwrap_or(&Value::Null);
    let b = b.unwrap_or(&Value::Null);
    a == b || crate::jcs::canonicalize(a) == crate::jcs::canonicalize(b)
}

/// The checks of a commitment, in the reference's order. The subject when
/// it holds, else the reasons.
fn commitment_check(
    record: &Record,
    key: Option<[u8; 32]>,
) -> core::result::Result<&Map<String, Value>, Vec<String>> {
    let no = |reason: &str| Err(vec![reason.to_string()]);
    let (credential, exact) = match record {
        Record::NotJson | Record::TooDeep { object: false } => return no("not_a_commitment"),
        Record::TooDeep { object: true } => return no("nesting_too_deep"),
        Record::Read { value, exact } => (value, *exact),
    };
    if !credential.is_object() || !type_names(credential).contains(&COMMITMENT_TYPE) {
        return no("not_a_commitment");
    }
    let Some(key) = key else {
        return no("public_key_unusable");
    };
    if let Some(problem) = proof_problem(credential, exact, &key) {
        return no(problem);
    }
    let Some(subject) = credential
        .get("credentialSubject")
        .and_then(Value::as_object)
    else {
        return no("subject_malformed");
    };
    let block = subject.get("commitment").and_then(Value::as_object);
    let digest = block
        .and_then(|c| c.get("digest"))
        .and_then(Value::as_str)
        .filter(|d| !d.is_empty());
    let (Some(block), Some(digest)) = (block, digest) else {
        return no("commitment_digest_missing");
    };
    if let Some(claim) = member(subject, "claim") {
        // A salted digest cannot be checked against a public claim.
        if truthy(block.get("salted")) {
            return no("public_claim_with_salted_commitment");
        }
        let Some(recomputed) = digest_text(claim, &[]) else {
            return no("claim_malformed");
        };
        if recomputed != digest {
            return no("claim_digest_mismatch");
        }
    }
    Ok(subject)
}

fn subject_text(subject: &Map<String, Value>) -> Result<Value> {
    Ok(Value::String(json_text(subject)?))
}

/// `verifyCommitment`: `{"commitment": text, "publicKey"}` to `{"ok",
/// "reasons", "subject", "claimsPrecedence"}`.
///
/// `publicKey` is the committer's Ed25519 key (standard base64), as you know
/// it. The proof must name a key of the commitment's issuer. `subject` is the
/// credential subject's JSON text when the commitment holds.
/// `claimsPrecedence` is true only for a commitment that holds and carries an
/// anchor that says it came before the outcome; you still check that anchor.
pub(crate) fn verify_commitment_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let request = object(request, &["fn", "commitment", "publicKey"])?;
    let text = record_text(request, "commitment")?
        .ok_or_else(|| CoreError::Json("commitment is required".into()))?;
    let key = required_key(request, "publicKey")?;
    let record = read_record(text);
    let (subject, reasons, precedence) = match commitment_check(&record, key) {
        Ok(subject) => {
            let precedence = match &record {
                Record::Read { value, .. } => claims_precedence(value),
                _ => false,
            };
            (subject_text(subject)?, Vec::new(), precedence)
        }
        Err(reasons) => (Value::Null, reasons, false),
    };
    Ok(json!({
        "ok": reasons.is_empty(),
        "reasons": reasons,
        "subject": subject,
        "claimsPrecedence": precedence,
    }))
}

// ---------------------------------------------------------------------------
// Attestations
// ---------------------------------------------------------------------------

/// `attestOutcome`: `{"signer", "commitment": text, "outcome", "secret"?:
/// text, "claim"?, "salt"?, "matches"?, "settlementVenue"?,
/// "settlementRef"?, "validFrom"?, "credentialId"?}` to `{"document",
/// "signed"}`.
///
/// The claim shown is `claim`, else the secret's, else the commitment's
/// public one. It must give the commitment's digest, or nothing is signed.
/// The commitment's own proof is the settler's to check first, with
/// `verifyCommitment` and the committer's key.
pub(crate) fn attest_outcome_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let request = object(
        request,
        &[
            "fn",
            "signer",
            "commitment",
            "outcome",
            "secret",
            "claim",
            "salt",
            "matches",
            "settlementVenue",
            "settlementRef",
            "validFrom",
            "credentialId",
        ],
    )?;
    let signer = signer_member(request)?;
    let outcome = opt_object(request, "outcome")?
        .ok_or_else(|| CoreError::Json("outcome must be a JSON object".into()))?;
    let commitment_text = record_text(request, "commitment")?
        .ok_or_else(|| CoreError::Json("commitment is required".into()))?;
    let commitment = strict_input(commitment_text, "commitment")?;
    let commitment = commitment
        .as_object()
        .ok_or_else(|| CoreError::Json("commitment must be a JSON object".into()))?;
    let no_digest = || CoreError::Json("commitment carries no digest".into());
    let csubject = match member(commitment, "credentialSubject") {
        None => None,
        Some(Value::Object(s)) => Some(s),
        Some(_) => return Err(no_digest()),
    };
    let ccommit = match csubject.and_then(|s| member(s, "commitment")) {
        None => None,
        Some(Value::Object(c)) => Some(c),
        Some(_) => return Err(no_digest()),
    };
    let committed = ccommit
        .and_then(|c| c.get("digest"))
        .and_then(Value::as_str)
        .filter(|d| !d.is_empty())
        .ok_or_else(no_digest)?;

    let mut secret = match record_text(request, "secret")? {
        None => None,
        Some(text) => match strict_input(text, "secret")? {
            Value::Object(s) => Some(s),
            _ => return refuse("secret must be a JSON object"),
        },
    };
    let settled = settle(
        request, &signer, commitment, csubject, ccommit, committed, outcome, &secret,
    );
    if let Some(s) = secret.as_mut() {
        s.values_mut().for_each(crate::jcs::wipe_strings);
    }
    Ok(Value::Object(signed_answer(
        Value::Object(settled?),
        &signer,
    )?))
}

/// The unsigned attestation, once the claim shown gives the commitment's
/// digest.
#[allow(clippy::too_many_arguments)]
fn settle(
    request: &Map<String, Value>,
    signer: &Signer,
    commitment: &Map<String, Value>,
    csubject: Option<&Map<String, Value>>,
    ccommit: Option<&Map<String, Value>>,
    committed: &str,
    outcome: &Map<String, Value>,
    secret: &Option<Map<String, Value>>,
) -> Result<Map<String, Value>> {
    let claim = member(request, "claim")
        .or_else(|| secret.as_ref().and_then(|s| member(s, "claim")))
        .or_else(|| csubject.and_then(|s| member(s, "claim")))
        .ok_or_else(|| {
            CoreError::Json("the revealed claim is required to settle a commitment".into())
        })?;

    let mut salt = salt_member(request)?;
    if salt.is_none() {
        if let Some(given) = secret.as_ref().and_then(|s| s.get("salt")) {
            if truthy(Some(given)) {
                let raw = given.as_str().and_then(unmb64).ok_or_else(|| {
                    CoreError::Json("the secret's salt must be multibase base64url".into())
                })?;
                if raw.is_empty() {
                    return refuse("salt must not be empty");
                }
                salt = Some(Zeroizing::new(raw));
            }
        }
    }
    if salt.is_none() && truthy(ccommit.and_then(|c| c.get("salted"))) {
        return refuse("the salt is required to settle a salted commitment");
    }
    let salt_bytes: &[u8] = salt.as_deref().map_or(&[], |s| s.as_slice());
    if mb64(&commitment_digest(claim, salt_bytes)?) != committed {
        return refuse("revealed claim does not match the commitment digest");
    }

    let valid_from = match opt_text(request, "validFrom")? {
        Some(t) => whole_seconds(t, "validFrom")?,
        None => signer.created.clone(),
    };
    let mut reveal = Map::new();
    reveal.insert("claim".into(), claim.clone());
    if let Some(s) = salt.as_deref() {
        reveal.insert("salt".into(), Value::String(mb64(s)));
    }
    let mut outcome_block = outcome.clone();
    if let Some(matches) = opt_bool(request, "matches")? {
        outcome_block.insert("matchesCommitment".into(), Value::Bool(matches));
    }
    let of_commitment = |name: &str| commitment.get(name).cloned().unwrap_or(Value::Null);
    let subject_id = match csubject.and_then(|s| s.get("id")) {
        Some(id) => id.clone(),
        None => of_commitment("issuer"),
    };
    let mut cited = Map::new();
    cited.insert("credentialId".into(), of_commitment("id"));
    cited.insert("issuer".into(), of_commitment("issuer"));
    cited.insert("digest".into(), Value::String(committed.to_string()));
    cited.insert("committedAt".into(), of_commitment("validFrom"));
    let mut credential_subject = Map::new();
    credential_subject.insert("id".into(), subject_id);
    credential_subject.insert("commitment".into(), Value::Object(cited));
    credential_subject.insert("reveal".into(), Value::Object(reveal));
    credential_subject.insert("outcome".into(), Value::Object(outcome_block));
    let venue = opt_text(request, "settlementVenue")?;
    let reference = opt_text(request, "settlementRef")?;
    if venue.is_some() || reference.is_some() {
        let mut settlement = Map::new();
        if let Some(v) = venue {
            settlement.insert("venue".into(), json!(v));
        }
        if let Some(r) = reference {
            settlement.insert("reference".into(), json!(r));
        }
        credential_subject.insert("settlement".into(), Value::Object(settlement));
    }
    let mut credential = credential_shell(
        ATTESTATION_TYPE,
        credential_id(opt_text(request, "credentialId")?)?,
        &signer.did,
        valid_from,
    );
    credential.insert(
        "credentialSubject".into(),
        Value::Object(credential_subject),
    );
    Ok(credential)
}

/// The checks of an attestation, in the reference's order. The subject when
/// it holds, else the reasons.
fn attestation_check<'a>(
    record: &'a Record,
    key: Option<[u8; 32]>,
    commitment: Option<(&Record, Option<[u8; 32]>)>,
) -> core::result::Result<&'a Map<String, Value>, Vec<String>> {
    let no = |reason: &str| Err(vec![reason.to_string()]);
    let (attestation, exact) = match record {
        Record::NotJson | Record::TooDeep { object: false } => return no("not_an_attestation"),
        Record::TooDeep { object: true } => return no("nesting_too_deep"),
        Record::Read { value, exact } => (value, *exact),
    };
    if !attestation.is_object() {
        return no("not_an_attestation");
    }
    if matches!(commitment, Some((Record::TooDeep { .. }, _))) {
        return no("nesting_too_deep");
    }
    if !type_names(attestation).contains(&ATTESTATION_TYPE) {
        return no("not_an_attestation");
    }
    let Some(key) = key else {
        return no("public_key_unusable");
    };
    if let Some(problem) = proof_problem(attestation, exact, &key) {
        return no(problem);
    }
    let Some(subject) = attestation
        .get("credentialSubject")
        .and_then(Value::as_object)
    else {
        return no("subject_malformed");
    };
    let reveal = subject.get("reveal").and_then(Value::as_object);
    let cited = subject.get("commitment").and_then(Value::as_object);
    let (Some(reveal), Some(cited)) = (reveal, cited) else {
        return no("reveal_or_commitment_missing");
    };
    let claim = member(reveal, "claim");
    let cited_digest = cited
        .get("digest")
        .and_then(Value::as_str)
        .filter(|d| !d.is_empty());
    let (Some(claim), Some(cited_digest)) = (claim, cited_digest) else {
        return no("reveal_or_commitment_missing");
    };
    let salt = match member(reveal, "salt") {
        None => Vec::new(),
        Some(given) => match given.as_str().and_then(unmb64) {
            None => return no("reveal_malformed"),
            Some(raw) if raw.is_empty() => return no("salt_empty"),
            Some(raw) => raw,
        },
    };
    let Some(recomputed) = digest_text(claim, &salt) else {
        return no("reveal_malformed");
    };
    if recomputed != cited_digest {
        return no("reveal_digest_mismatch");
    }

    let Some((commitment, committer_key)) = commitment else {
        return Ok(subject);
    };
    let Record::Read {
        value: committed, ..
    } = commitment
    else {
        return no("commitment_malformed");
    };
    if !committed.is_object() {
        return no("commitment_malformed");
    }
    let csubject = commitment_check(commitment, committer_key).map_err(|why| {
        why.iter()
            .map(|w| format!("commitment_invalid:{w}"))
            .collect::<Vec<_>>()
    })?;
    let Some(ccommit) = csubject.get("commitment").and_then(Value::as_object) else {
        return no("commitment_malformed");
    };
    let mut reasons = Vec::new();
    if ccommit.get("digest").and_then(Value::as_str) != Some(cited_digest) {
        reasons.push("digest_mismatch");
    }
    if !same(csubject.get("id"), subject.get("id")) {
        reasons.push("subject_mismatch");
    }
    if !same(cited.get("credentialId"), committed.get("id")) {
        reasons.push("credential_id_mismatch");
    }
    if !same(cited.get("issuer"), committed.get("issuer")) {
        reasons.push("committer_mismatch");
    }
    if !same(cited.get("committedAt"), committed.get("validFrom")) {
        reasons.push("committed_at_mismatch");
    }
    // The claim the commitment shows in public must be the claim revealed.
    if let Some(public) = member(csubject, "claim") {
        if !same(Some(public), Some(claim)) {
            reasons.push("revealed_claim_differs_from_public_claim");
        }
    }
    let time = |v: Option<&Value>| {
        v.and_then(Value::as_str)
            .and_then(|s| crate::time::parse_protocol_time_ns(s).ok())
    };
    match (
        time(attestation.get("validFrom")),
        time(committed.get("validFrom")),
    ) {
        (Some(settled), Some(made)) if settled < made => reasons.push("settled_before_committed"),
        (Some(_), Some(_)) => {}
        _ => reasons.push("time_malformed"),
    }
    if reasons.is_empty() {
        Ok(subject)
    } else {
        Err(reasons.into_iter().map(String::from).collect())
    }
}

/// `verifyAttestation`: `{"attestation": text, "publicKey", "commitment"?:
/// text, "committerPublicKey"?}` to `{"ok", "reasons", "subject",
/// "checked"}`.
///
/// `publicKey` is the settler's key, and always checked. A commitment needs
/// the committer's key too, or the request is refused: no default skips a
/// check. `checked` names whose proofs held: `["settler"]`, or `["settler",
/// "committer"]` when a commitment was checked as well. It is empty when the
/// answer is no.
pub(crate) fn verify_attestation_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let request = object(
        request,
        &[
            "fn",
            "attestation",
            "publicKey",
            "commitment",
            "committerPublicKey",
        ],
    )?;
    let text = record_text(request, "attestation")?
        .ok_or_else(|| CoreError::Json("attestation is required".into()))?;
    let key = required_key(request, "publicKey")?;
    let commitment_text = record_text(request, "commitment")?;
    let committer_key = match (commitment_text, key_member(request, "committerPublicKey")?) {
        (Some(_), None) => {
            return refuse(
                "committerPublicKey is required with a commitment: a check is never made \
                 without its key",
            )
        }
        (None, Some(_)) => return refuse("committerPublicKey needs the commitment it checks"),
        (_, key) => key.flatten(),
    };
    let record = read_record(text);
    let commitment = commitment_text.map(read_record);
    let (subject, reasons, checked) = match attestation_check(
        &record,
        key,
        commitment.as_ref().map(|c| (c, committer_key)),
    ) {
        Ok(subject) => {
            let mut checked = vec!["settler"];
            if commitment.is_some() {
                checked.push("committer");
            }
            (subject_text(subject)?, Vec::new(), checked)
        }
        Err(reasons) => (Value::Null, reasons, Vec::new()),
    };
    Ok(json!({
        "ok": reasons.is_empty(),
        "reasons": reasons,
        "subject": subject,
        "checked": checked,
    }))
}

// ---------------------------------------------------------------------------
// Anchors and pointers
// ---------------------------------------------------------------------------

/// `timestampAnchor`: `{"method", "reference", "recomputeCmd"?,
/// "establishes"?}` to `{"anchor"}`. An anchor shows that the commitment
/// existed by the stamped time (`existence-only`, the default).
/// `pre-outcome-ordering` says the stamp was made before the outcome; you
/// confirm that with `recomputeCmd`.
pub(crate) fn timestamp_anchor_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let request = object(
        request,
        &["fn", "method", "reference", "recomputeCmd", "establishes"],
    )?;
    let method = opt_text(request, "method")?.unwrap_or("");
    let reference = opt_text(request, "reference")?.unwrap_or("");
    if method.is_empty() || reference.is_empty() {
        return refuse("an anchor needs a method and a reference");
    }
    let establishes = opt_text(request, "establishes")?.unwrap_or(EXISTENCE_ONLY);
    if establishes != PRE_OUTCOME && establishes != EXISTENCE_ONLY {
        return refuse("establishes must be 'pre-outcome-ordering' or 'existence-only'");
    }
    let mut anchor = Map::new();
    anchor.insert("method".into(), json!(method));
    anchor.insert("reference".into(), json!(reference));
    anchor.insert("establishes".into(), json!(establishes));
    if let Some(cmd) = opt_text(request, "recomputeCmd")? {
        anchor.insert("recomputeCmd".into(), json!(cmd));
    }
    Ok(json!({ "anchor": anchor }))
}

/// `accountabilityPointer`: `{"ledger", "record"?, "subject"?, "digest"?,
/// "verifierKey"?, "recordPointer"?, "verifyEndpoint"?, "reputationModel"?,
/// "publishesLosses"?}` to `{"pointer"}`, an `AccountabilityRecord` another
/// credential can hold. `publishesLosses` is the ledger's own claim.
pub(crate) fn accountability_pointer_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    const OPTIONAL: [&str; 6] = [
        "record",
        "subject",
        "digest",
        "verifierKey",
        "recordPointer",
        "verifyEndpoint",
    ];
    let request = object(
        request,
        &[
            "fn",
            "ledger",
            "record",
            "subject",
            "digest",
            "verifierKey",
            "recordPointer",
            "verifyEndpoint",
            "reputationModel",
            "publishesLosses",
        ],
    )?;
    let ledger = opt_text(request, "ledger")?.unwrap_or("");
    if ledger.is_empty() {
        return refuse("ledger is required");
    }
    let model = opt_text(request, "reputationModel")?;
    if model.is_some_and(|m| m != "recomputable" && m != "asserted-score") {
        return refuse("reputationModel must be 'recomputable' or 'asserted-score'");
    }
    let mut pointer = Map::new();
    pointer.insert("type".into(), json!(RECORD_TYPE));
    pointer.insert("ledger".into(), json!(ledger));
    for name in OPTIONAL {
        if let Some(value) = opt_text(request, name)? {
            pointer.insert(name.into(), json!(value));
        }
    }
    if let Some(m) = model {
        pointer.insert("reputationModel".into(), json!(m));
    }
    if let Some(losses) = opt_bool(request, "publishesLosses")? {
        pointer.insert("publishesLosses".into(), Value::Bool(losses));
    }
    Ok(json!({ "pointer": pointer }))
}
