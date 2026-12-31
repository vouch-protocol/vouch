//! Authority Freshness: authority state as a first-class input to trust freshness.
//!
//! Time-decay trust answers "how long ago was this trust established". That is
//! not enough for a high-consequence agent whose mandate can be suspended
//! seconds after a valid credential is issued. This module adds the state axis:
//! a signed `AuthorityState` credential carrying a monotonic `authorityEpoch`
//! and a `status`, plus the collapse rule that rejects a live pass minted under a
//! stale epoch for a state-freshness action, even when its time-decay trust
//! still passes.
//!
//! The credential is a plain VC Data Model 2.0 object signed with the shared
//! `eddsa-jcs-2022` path, so it canonicalizes byte-identically across every
//! language binding. This is the canonical implementation; the TypeScript, Go,
//! and Python ports mirror it and share the interop vector in
//! `test-vectors/authority-state/`.

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::collections::BTreeMap;

use serde_json::{json, Map, Value};

use crate::credentials::{verify_temporal, VerifyResult, VC_CONTEXT_V2, VC_TYPE, VOUCH_CONTEXT_V1};
use crate::data_integrity::{self, BuildProofOptions};
use crate::error::{CoreError, Result};
use crate::record_proof::{pin_keys, record_problem, ProofProblem, ProofRule, SecondProof};

mod live_cosign;
pub use live_cosign::{
    attach_live_cosign, build_live_cosign, prepare_live_cosign, verify_live_cosign,
    LiveCosignResult, DEFAULT_COSIGN_MAX_AGE,
};

pub const AUTHORITY_STATE_TYPE: &str = "AuthorityState";

pub const STATUS_ACTIVE: &str = "active";
pub const STATUS_SUSPENDED: &str = "suspended";
pub const STATUS_INCIDENT: &str = "incident";
pub const STATUS_EXPOSURE_BREACHED: &str = "exposure_breached";
pub const STATUS_REVOKED: &str = "revoked";

/// The status as a reason shows it: a short status word as it is, anything
/// else as `other`. A status comes from the caller, who may have pasted a key
/// there by mistake, and a reason is often logged.
fn shown_status(status: &str) -> &str {
    let word = status.len() <= 32 && status.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
    if word {
        status
    } else {
        "other"
    }
}

// Refusal reasons of the authority-state-by-reference rules, the same text in
// every language binding.
pub const AUTHORITY_STATE_MISSING: &str = "authority_state_missing";
pub const AUTHORITY_STATE_DIGEST_MISMATCH: &str = "authority_state_digest_mismatch";
pub const AUTHORITY_ISSUER_UNTRUSTED: &str = "authority_issuer_untrusted";
/// The largest AuthorityState a heartbeat carries or a vitals service takes (JCS
/// bytes).
pub const MAX_AUTHORITY_STATE_BYTES: usize = 8192;

pub const VALID_AUTHORITY_STATUSES: [&str; 5] = [
    STATUS_ACTIVE,
    STATUS_SUSPENDED,
    STATUS_INCIDENT,
    STATUS_EXPOSURE_BREACHED,
    STATUS_REVOKED,
];

// Consequence tiers, ordered by how much a stale authority view is tolerated.
// Shared vocabulary with bounded-staleness revocation.
pub const CONSEQUENCE_ROUTINE: &str = "routine";
pub const CONSEQUENCE_SENSITIVE: &str = "sensitive";
pub const CONSEQUENCE_CRITICAL: &str = "critical";

fn is_valid_status(status: &str) -> bool {
    VALID_AUTHORITY_STATUSES.contains(&status)
}

/// Render an epoch for a reason code; "?" when absent, so the string is
/// identical across every language binding.
fn epoch_str(epoch: Option<i64>) -> String {
    match epoch {
        Some(e) => e.to_string(),
        None => "?".to_string(),
    }
}

/// Inputs to build an unsigned AuthorityState credential. Deterministic and
/// clock-free: the caller supplies the id and validity window.
#[derive(Debug, Clone)]
pub struct BuildAuthorityStateOptions {
    pub issuer_did: String,
    pub credential_id: String,
    pub authority_epoch: i64,
    pub status: String,
    pub valid_from: String,
    pub valid_until: String,
    /// The DID the state is about; defaults to `issuer_did` when None.
    pub subject_did: Option<String>,
}

/// Construct an unsigned AuthorityState credential.
pub fn build_authority_state(opts: &BuildAuthorityStateOptions) -> Result<Value> {
    if !(0..=MAX_AUTHORITY_EPOCH).contains(&opts.authority_epoch) {
        return Err(CoreError::Json(
            "authorityEpoch must be a whole number from 0 to 2^53-1".into(),
        ));
    }
    if !is_valid_status(&opts.status) {
        return Err(CoreError::Json(format!(
            "status must be one of {VALID_AUTHORITY_STATUSES:?}"
        )));
    }
    if opts.issuer_did.is_empty() {
        return Err(CoreError::Json("issuer_did is required".into()));
    }

    let subject_did = opts
        .subject_did
        .clone()
        .unwrap_or_else(|| opts.issuer_did.clone());

    let mut subject = Map::new();
    subject.insert("id".into(), json!(subject_did));
    subject.insert("authorityEpoch".into(), json!(opts.authority_epoch));
    subject.insert("status".into(), json!(opts.status));

    let mut vc = Map::new();
    vc.insert("@context".into(), json!([VC_CONTEXT_V2, VOUCH_CONTEXT_V1]));
    vc.insert("id".into(), json!(opts.credential_id));
    vc.insert("type".into(), json!([VC_TYPE, AUTHORITY_STATE_TYPE]));
    vc.insert("issuer".into(), json!(opts.issuer_did));
    vc.insert("validFrom".into(), json!(opts.valid_from));
    vc.insert("validUntil".into(), json!(opts.valid_until));
    vc.insert("credentialSubject".into(), Value::Object(subject));
    Ok(Value::Object(vc))
}

/// An error: this function of 5.0.0 takes no ML-DSA key, and a record is signed
/// with both keys. Call [`sign_authority_state_with`].
pub fn sign_authority_state(
    _opts: &BuildAuthorityStateOptions,
    _raw_private_seed: &[u8],
    _proof_opts: &BuildProofOptions,
) -> Result<Value> {
    Err(crate::hybrid::needs_both_keys("sign_authority_state"))
}

/// Build and sign a state with both proofs, or with `mldsa` None with the
/// Ed25519 one alone. A verifier needs the issuer's ML-DSA key too.
pub fn sign_authority_state_with(
    opts: &BuildAuthorityStateOptions,
    raw_private_seed: &[u8],
    verification_method: &str,
    mldsa: Option<&crate::pq::MlDsaKeyPair>,
    created: &str,
) -> Result<Value> {
    let cred = build_authority_state(opts)?;
    crate::hybrid::sign_record(&cred, raw_private_seed, verification_method, mldsa, created)
}

/// The JSON answer of [`verify_authority_state_bound_text_with`]: `{"valid",
/// "passport"}`, and [`crate::record_proof::ONE_SIGNATURE`] when a state holds
/// and `second` asked for its Ed25519 proof alone.
pub fn bound_answer(passport: Option<&AuthorityStatePassport>, second: SecondProof) -> Value {
    let answer = json!({"valid": passport.is_some(), "passport": passport.map(|p| p.to_json())});
    with_one_signature(answer, passport, second)
}

/// The JSON answer of [`check_attached_authority_state_text_with`]: `{"ok",
/// "reason", "passport"}`, with `oneSignature` as [`bound_answer`] has it.
pub fn attached_answer(
    verdict: core::result::Result<&AuthorityStatePassport, &str>,
    second: SecondProof,
) -> Value {
    let passport = verdict.ok();
    let answer = json!({
        "ok": passport.is_some(),
        "reason": verdict.err(),
        "passport": passport.map(|p| p.to_json()),
    });
    with_one_signature(answer, passport, second)
}

fn with_one_signature(
    mut answer: Value,
    passport: Option<&AuthorityStatePassport>,
    second: SecondProof,
) -> Value {
    if let (Some(passport), SecondProof::Skipped) = (passport, second) {
        answer[crate::record_proof::ONE_SIGNATURE] = json!([passport.issuer_did]);
    }
    answer
}

/// The largest epoch every language binding can hold exactly (2^53 - 1).
pub const MAX_AUTHORITY_EPOCH: i64 = (1 << 53) - 1;

/// An epoch value read as the reference reads it: a whole number from 0 to
/// 2^53 - 1. A float, a boolean, a string and a negative number are refused.
/// `-0` reads as 0, as a JSON integer does in the reference.
fn epoch_of(v: &Value) -> Option<i64> {
    let Value::Number(n) = v else {
        return None;
    };
    if let Some(i) = n.as_i64() {
        return (0..=MAX_AUTHORITY_EPOCH).contains(&i).then_some(i);
    }
    // serde_json reads the literal `-0` as the float -0.0.
    match n.as_f64() {
        Some(f) if f == 0.0 && f.is_sign_negative() => Some(0),
        _ => None,
    }
}

/// Refuse an `authorityEpoch` written as a float literal (`-0.0`, `5.0`, `1e2`)
/// in the credential's JSON text. A parsed `Value` cannot tell `-0` from `-0.0`,
/// so a caller that holds the text runs this before `verify` or
/// `read_authority_epoch`, as the reference refuses any float epoch. Text with
/// no epoch literal passes here and is refused by the later shape check.
pub fn check_epoch_literal(credential_text: &str) -> Result<()> {
    let json_err = |e: serde_json::Error| CoreError::Json(e.to_string());
    crate::nesting::check_text(credential_text.as_bytes())?;
    // Read the whole text first, so the scan below only ever sees valid JSON.
    let top: Value = serde_json::from_str(credential_text).map_err(json_err)?;
    if !top.is_object() {
        return Err(CoreError::Json("a credential must be a JSON object".into()));
    }
    let Some(subject) = member_text(credential_text, "credentialSubject")? else {
        return Ok(());
    };
    if !subject.starts_with('{') {
        return Ok(());
    }
    let Some(epoch) = member_text(subject, "authorityEpoch")? else {
        return Ok(());
    };
    let lit = epoch.trim();
    let digits = lit.strip_prefix('-').unwrap_or(lit);
    let is_int = !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && (digits.len() == 1 || !digits.starts_with('0'));
    if lit.starts_with(|c: char| c == '-' || c.is_ascii_digit()) && !is_int {
        return Err(CoreError::Json(
            "authorityEpoch must be written as an integer".into(),
        ));
    }
    Ok(())
}

/// The JSON text of the member named `key` in the object that `text` holds,
/// or `None` when it has no such member (the last one wins when a name
/// repeats). `text` is one valid JSON object, possibly with spaces around it.
/// Member names are compared after their escapes are decoded, and the scan
/// uses no recursion.
fn member_text<'a>(text: &'a str, key: &str) -> Result<Option<&'a str>> {
    let bad = || CoreError::Json("malformed JSON object".into());
    let b = text.as_bytes();
    let mut i = skip_ws(b, 0);
    if b.get(i) != Some(&b'{') {
        return Err(bad());
    }
    i = skip_ws(b, i + 1);
    let mut found = None;
    if b.get(i) == Some(&b'}') {
        return Ok(None);
    }
    loop {
        let name_end = skip_json_value(b, i).ok_or_else(bad)?;
        let name: String =
            serde_json::from_str(&text[i..name_end]).map_err(|e| CoreError::Json(e.to_string()))?;
        i = skip_ws(b, name_end);
        if b.get(i) != Some(&b':') {
            return Err(bad());
        }
        let start = skip_ws(b, i + 1);
        let end = skip_json_value(b, start).ok_or_else(bad)?;
        if name == key {
            found = Some(&text[start..end]);
        }
        i = skip_ws(b, end);
        match b.get(i) {
            Some(b',') => i = skip_ws(b, i + 1),
            Some(b'}') => return Ok(found),
            _ => return Err(bad()),
        }
    }
}

fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while matches!(b.get(i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
        i += 1;
    }
    i
}

/// The index just past the JSON value that starts at `i`, or `None` when the
/// text ends first. Strings honour escapes; objects and lists are skipped by
/// counting brackets outside strings.
fn skip_json_value(b: &[u8], i: usize) -> Option<usize> {
    let skip_string = |mut j: usize| -> Option<usize> {
        j += 1;
        loop {
            match *b.get(j)? {
                b'\\' => j += 2,
                b'"' => return Some(j + 1),
                _ => j += 1,
            }
        }
    };
    match *b.get(i)? {
        b'"' => skip_string(i),
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut j = i;
            loop {
                match *b.get(j)? {
                    b'"' => {
                        j = skip_string(j)?;
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(j + 1);
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
        }
        _ => {
            let mut j = i;
            while j < b.len() && !matches!(b[j], b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r')
            {
                j += 1;
            }
            (j > i).then_some(j)
        }
    }
}

/// The issuer DID as the reference reads it for an AuthorityState: a non-empty
/// string, or the first entry of a non-empty list when that is one. An issuer
/// object is refused.
pub(crate) fn authority_issuer(credential: &Value) -> Option<&str> {
    let s = match credential.get("issuer")? {
        Value::String(s) => s.as_str(),
        Value::Array(a) => a.first()?.as_str()?,
        _ => return None,
    };
    (!s.is_empty()).then_some(s)
}

/// Verify an AuthorityState credential's Data Integrity proof and validity
/// window. Same shape as `credentials::verify`: proof and time are reported
/// separately so "bad signature" is distinguished from "expired".
///
/// `proof_valid` also requires each proof to be bound to the issuer:
/// proofPurpose "assertionMethod" and a verificationMethod
/// of the issuer's DID, the issuer being a string. A credential whose
/// validFrom or validUntil is not a string, whose subject is not an object,
/// or whose epoch or status is malformed is refused with an error.
pub fn verify(
    credential: &Value,
    raw_public_key: &[u8],
    now_iso: &str,
    clock_skew_seconds: i64,
) -> Result<VerifyResult> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential);
    let rule = ProofRule::default();
    verify_with(
        credential,
        raw_public_key,
        rule,
        now_iso,
        clock_skew_seconds,
    )
}

/// [`verify`] with what is asked of the credential's ML-DSA proof.
pub fn verify_with(
    credential: &Value,
    raw_public_key: &[u8],
    rule: ProofRule<'_>,
    now_iso: &str,
    clock_skew_seconds: i64,
) -> Result<VerifyResult> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential);
    let is_authority_state = match credential.get("type") {
        // Every entry must be a string, as the reference requires.
        Some(Value::Array(arr)) => {
            arr.iter().all(Value::is_string)
                && arr.iter().any(|t| t.as_str() == Some(AUTHORITY_STATE_TYPE))
        }
        Some(Value::String(s)) => s == AUTHORITY_STATE_TYPE,
        _ => false,
    };
    if !is_authority_state {
        return Err(CoreError::Json(
            "credential is not an AuthorityState".into(),
        ));
    }
    // A did:key names its own key: nothing else can sign for it, whatever key
    // the caller passed.
    let key = <&[u8; 32]>::try_from(raw_public_key).ok();
    let issuer = authority_issuer(credential);
    let proof_valid = match record_problem(credential, issuer, key, rule) {
        None => true,
        // One proof, and nothing asks for a second: the proof's own check
        // says what is wrong with it.
        Some(_) if !rule.needs_both() && !credential.get("proof").is_some_and(Value::is_array) => {
            data_integrity::verify_proof(credential, raw_public_key)?;
            false
        }
        Some(ProofProblem::MldsaKeyMissing) => {
            return Err(CoreError::Json(
                crate::record_proof::note_mldsa_key_missing(issuer.unwrap_or_default()),
            ))
        }
        Some(ProofProblem::Missing | ProofProblem::Malformed | ProofProblem::WeakKey) => {
            return Err(CoreError::Json(
                "the credential has no proof that can be checked with this key".into(),
            ))
        }
        Some(_) => false,
    };
    // The shape the reference enforces at verify time.
    if !credential
        .get("credentialSubject")
        .map(Value::is_object)
        .unwrap_or(false)
    {
        return Err(CoreError::Json(
            "credentialSubject must be an object".into(),
        ));
    }
    read_authority_epoch(credential)?;
    read_authority_status(credential)?;
    // A window that is missing or not protocol times is not valid (never an
    // error): only a bad clock skew or `now` is the caller's mistake.
    crate::time::check_clock_skew(clock_skew_seconds)?;
    crate::time::parse_protocol_time_ns(now_iso)?;
    let time_valid = verify_temporal(credential, now_iso, clock_skew_seconds).unwrap_or(false);
    Ok(VerifyResult {
        proof_valid,
        time_valid,
        // An AuthorityState credential carries no delegation chain.
        chain_valid: true,
    })
}

/// Read `credentialSubject.authorityEpoch` without verifying the proof. For
/// deciding which of two credentials is newer; never a substitute for `verify`.
/// The epoch is a whole number from 0 to 2^53 - 1.
pub fn read_authority_epoch(credential: &Value) -> Result<i64> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential);
    credential
        .get("credentialSubject")
        .and_then(|s| s.get("authorityEpoch"))
        .and_then(epoch_of)
        .ok_or_else(|| CoreError::Json("missing or invalid authorityEpoch".into()))
}

/// Read `credentialSubject.status` without verifying the proof.
pub fn read_authority_status(credential: &Value) -> Result<String> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential);
    credential
        .get("credentialSubject")
        .and_then(|s| s.get("status"))
        .and_then(|v| v.as_str())
        .filter(|s| is_valid_status(s))
        .map(|s| s.to_string())
        .ok_or_else(|| CoreError::Json("missing or invalid status".into()))
}

// --------------------------------------------------------------------------- //
// Authority state by reference: issuer binding, content digest, live_pass fields
// --------------------------------------------------------------------------- //

/// The Ed25519 key a `did:key` DID names, or None (not a did:key, not
/// Ed25519, or not decodable).
pub fn did_key_ed25519(did: &str) -> Option<Vec<u8>> {
    let mk = did.strip_prefix("did:key:")?;
    let decoded = crate::multikey::decode(mk).ok()?;
    (decoded.algorithm == "Ed25519" && decoded.raw_key.len() == 32).then_some(decoded.raw_key)
}

/// Parse JSON text with a key named twice in one object refused (JSON readers
/// resolve that differently, so every reader must see the same object). NaN
/// and Infinity are not JSON and are refused too.
pub fn parse_json_no_duplicates(text: &str) -> Result<Value> {
    struct NoDup(Value);
    struct Visit;
    impl<'de> serde::de::Visitor<'de> for Visit {
        type Value = Value;
        fn expecting(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
            f.write_str("JSON")
        }
        fn visit_bool<E>(self, v: bool) -> core::result::Result<Value, E> {
            Ok(Value::Bool(v))
        }
        fn visit_i64<E>(self, v: i64) -> core::result::Result<Value, E> {
            Ok(Value::from(v))
        }
        fn visit_u64<E>(self, v: u64) -> core::result::Result<Value, E> {
            Ok(Value::from(v))
        }
        fn visit_f64<E: serde::de::Error>(self, v: f64) -> core::result::Result<Value, E> {
            serde_json::Number::from_f64(v)
                .map(Value::Number)
                .ok_or_else(|| E::custom("a number that is not finite"))
        }
        fn visit_str<E>(self, v: &str) -> core::result::Result<Value, E> {
            Ok(Value::String(v.to_owned()))
        }
        fn visit_string<E>(self, v: String) -> core::result::Result<Value, E> {
            Ok(Value::String(v))
        }
        fn visit_unit<E>(self) -> core::result::Result<Value, E> {
            Ok(Value::Null)
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> core::result::Result<Value, A::Error> {
            let mut out = Vec::new();
            while let Some(NoDup(v)) = seq.next_element()? {
                out.push(v);
            }
            Ok(Value::Array(out))
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> core::result::Result<Value, A::Error> {
            let mut out = Map::new();
            while let Some(key) = map.next_key::<String>()? {
                if out.contains_key(&key) {
                    return Err(serde::de::Error::custom(format!("duplicate key {key:?}")));
                }
                let NoDup(v) = map.next_value()?;
                out.insert(key, v);
            }
            Ok(Value::Object(out))
        }
    }
    impl<'de> serde::Deserialize<'de> for NoDup {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> core::result::Result<Self, D::Error> {
            d.deserialize_any(Visit).map(NoDup)
        }
    }
    crate::jcs::check_whole_numbers(text)?;
    crate::nesting::check_text(text.as_bytes())?;
    serde_json::from_str::<NoDup>(text)
        .map(|NoDup(v)| v)
        .map_err(|e| CoreError::Json(e.to_string()))
}

/// Parse an AuthorityState sent as JSON text: duplicate keys refused (see
/// [`parse_json_no_duplicates`]) and the epoch's literal checked
/// ([`check_epoch_literal`]).
pub fn parse_authority_state_text(text: &str) -> Result<Value> {
    let value = parse_json_no_duplicates(text)?;
    check_epoch_literal(text)?;
    Ok(value)
}

/// The content digest of an AuthorityState: what a heartbeat signs as
/// `authorityStateDigest` and a LivePass records.
///
/// `"u" + base64url_nopad(0x12 0x20 || SHA-256(JCS(credential)))` over the
/// credential without its `proof`, the same encoding as
/// [`crate::grant_chain::grant_digest`]. Errors when the credential is not a
/// JSON object.
pub fn authority_state_digest(credential: &Value) -> Result<String> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential);
    let Some(obj) = credential.as_object() else {
        return Err(CoreError::Json(
            "an AuthorityState must be a JSON object".into(),
        ));
    };
    let mut body = obj.clone();
    body.remove("proof");
    crate::grant_chain::grant_digest(&Value::Object(body))
        .map_err(|e| CoreError::Json(e.to_string()))
}

/// [`authority_state_digest`] of JSON text, parsed with duplicate keys refused.
pub fn authority_state_digest_text(text: &str) -> Result<String> {
    authority_state_digest(&parse_json_no_duplicates(text)?)
}

/// The error for an empty trusted-authority map or list: a configuration
/// error in every language (it would trust no one while looking set up).
pub const EMPTY_TRUSTED_AUTHORITIES: &str = "the trusted-authority list is empty: name at least one authority, or leave trusted_authorities out";

fn empty_trusted_authorities() -> CoreError {
    CoreError::Json(EMPTY_TRUSTED_AUTHORITIES.into())
}

/// The keys one trusted authority signs with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityKeys {
    /// The raw Ed25519 key.
    pub ed25519: Vec<u8>,
    /// The raw ML-DSA key, when the verifier knows it. A state with both
    /// proofs is refused without it.
    pub mldsa: Option<Vec<u8>>,
}

/// One trusted authority as a caller names it: its DID, its raw Ed25519 key
/// (None for a did:key), and its raw ML-DSA key when it is known.
pub type AuthorityEntry = (String, Option<Vec<u8>>, Option<Vec<u8>>);

/// Normalise trusted authorities to {authority DID: Ed25519 key}.
///
/// Each entry is a DID and an optional raw key. A did:key entry with no key
/// takes the key its DID names; a did:key entry given another key is refused.
/// An authority is always a DID bound to one key: a state counts only when it
/// verifies under the key of the DID it names as its issuer. No entries at all
/// is an error ([`EMPTY_TRUSTED_AUTHORITIES`]).
pub fn trusted_authority_keys(
    entries: &[(String, Option<Vec<u8>>)],
) -> Result<BTreeMap<String, Vec<u8>>> {
    let entries: Vec<AuthorityEntry> = entries
        .iter()
        .map(|(did, key)| (did.clone(), key.clone(), None))
        .collect();
    Ok(ed25519_keys(trusted_authority_pins(&entries)?))
}

fn ed25519_keys(pins: BTreeMap<String, AuthorityKeys>) -> BTreeMap<String, Vec<u8>> {
    pins.into_iter().map(|(did, k)| (did, k.ed25519)).collect()
}

/// Trusted authorities whose Ed25519 keys alone are known, as pins.
fn without_mldsa(keys: &BTreeMap<String, Vec<u8>>) -> BTreeMap<String, AuthorityKeys> {
    keys.iter()
        .map(|(did, key)| {
            let keys = AuthorityKeys {
                ed25519: key.clone(),
                mldsa: None,
            };
            (did.clone(), keys)
        })
        .collect()
}

/// [`trusted_authority_keys`] with each authority's ML-DSA key beside its
/// Ed25519 key ([`AuthorityEntry`]).
pub fn trusted_authority_pins(
    entries: &[AuthorityEntry],
) -> Result<BTreeMap<String, AuthorityKeys>> {
    if entries.is_empty() {
        return Err(empty_trusted_authorities());
    }
    let mut out = BTreeMap::new();
    for (did, key, mldsa) in entries {
        if !did.starts_with("did:") {
            return Err(CoreError::Json(format!(
                "trusted authority {did:?} is not a DID"
            )));
        }
        let own = if did.starts_with("did:key:") {
            did_key_ed25519(did)
        } else {
            None
        };
        let resolved = match key {
            Some(k) if k.len() == 32 && crate::keys::strict_verifying_key(k).is_ok() => {
                Some(k.clone())
            }
            Some(_) => None,
            None => own.clone(),
        };
        let Some(resolved) = resolved else {
            return Err(CoreError::Json(format!(
                "trusted authority {did}: no usable Ed25519 key"
            )));
        };
        if let Some(own) = own {
            if own != resolved {
                return Err(CoreError::Json(format!(
                    "trusted authority {did}: the key is not the one its DID names"
                )));
            }
        }
        if let Some(mldsa) = mldsa {
            if crate::pq::MlDsaLevel::of_public_len(mldsa.len()).is_none() {
                return Err(CoreError::Json(format!(
                    "trusted authority {did}: no usable ML-DSA key"
                )));
            }
        }
        out.insert(
            did.clone(),
            AuthorityKeys {
                ed25519: resolved,
                mldsa: mldsa.clone(),
            },
        );
    }
    Ok(out)
}

/// The verified content of an AuthorityState credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityStatePassport {
    pub issuer_did: String,
    pub subject_did: String,
    pub authority_epoch: i64,
    pub status: String,
    pub valid_from: String,
    pub valid_until: String,
}

impl AuthorityStatePassport {
    pub fn is_active(&self) -> bool {
        self.status == STATUS_ACTIVE
    }

    /// The passport as JSON: {issuerDid, subjectDid, authorityEpoch, status,
    /// validFrom, validUntil}.
    pub fn to_json(&self) -> Value {
        json!({
            "issuerDid": self.issuer_did,
            "subjectDid": self.subject_did,
            "authorityEpoch": self.authority_epoch,
            "status": self.status,
            "validFrom": self.valid_from,
            "validUntil": self.valid_until,
        })
    }
}

/// Trusted authorities from JSON, for the bindings: an object {DID: base64
/// raw Ed25519 key, or null for a did:key} or a list of did:key DIDs. See
/// [`trusted_authority_keys`].
pub fn trusted_authorities_from_json(value: &Value) -> Result<BTreeMap<String, Vec<u8>>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); value);
    Ok(ed25519_keys(trusted_authority_pins_from_json(value)?))
}

/// [`trusted_authorities_from_json`] where a value may also name both keys of
/// an authority: `{"ed25519": base64 raw key, or null for a did:key, "mldsa":
/// "u" Multikey}`.
pub fn trusted_authority_pins_from_json(value: &Value) -> Result<BTreeMap<String, AuthorityKeys>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); value);
    use base64::{engine::general_purpose::STANDARD, Engine};
    let mut entries: Vec<AuthorityEntry> = Vec::new();
    match value {
        Value::Object(map) => {
            for (did, given) in map {
                let (key, mldsa) = pin_keys(given).ok_or_else(|| {
                    CoreError::Json(format!("trusted authority {did}: no usable ML-DSA key"))
                })?;
                let key = match key {
                    Value::Null => None,
                    Value::String(k) => Some(STANDARD.decode(k).map_err(|_| {
                        CoreError::Json(format!("trusted authority {did}: the key is not base64"))
                    })?),
                    _ => {
                        return Err(CoreError::Json(format!(
                            "trusted authority {did}: the key must be base64 text or null"
                        )))
                    }
                };
                entries.push((did.clone(), key, mldsa));
            }
        }
        Value::Array(list) => {
            for did in list {
                let Some(did) = did.as_str() else {
                    return Err(CoreError::Json("trusted authorities must be DIDs".into()));
                };
                entries.push((did.to_string(), None, None));
            }
        }
        _ => {
            return Err(CoreError::Json(
                "trusted authorities must be {DID: key} or a list of did:key DIDs".into(),
            ))
        }
    }
    trusted_authority_pins(&entries)
}

/// A live pass's authority record as JSON ({digest, epoch, status, issuer}), or
/// null.
pub fn live_pass_authority_json(live_pass: &Value) -> Value {
    crate::nesting::deep_guard!(Value::Null; live_pass);
    match live_pass_authority(live_pass) {
        Some(a) => json!({
            "digest": a.digest,
            "epoch": a.epoch,
            "status": a.status,
            "issuer": a.issuer,
        }),
        None => Value::Null,
    }
}

/// Verify an AuthorityState under its own issuer's key.
///
/// - With `trusted_authorities` ({DID: key}, see [`trusted_authority_keys`])
///   the key is the one trusted for the DID the state names as its issuer,
///   and a state from any other issuer is refused (`public_key` is then not
///   used).
/// - With `public_key`, pass `issuer_did` too: the state must name that
///   issuer. Without `issuer_did`, the key is taken as the issuer's on the
///   caller's word (the old form, for callers that bind it themselves).
/// - With neither, only a did:key issuer verifies, under the key its DID
///   names.
///
/// A did:key issuer's state verifies only under its own key, whatever key is
/// passed.
///
/// Returns the passport, or None for any refusal (however malformed
/// the credential). Errors when `clock_skew_seconds` is not 0 to 120, and
/// when `trusted_authorities` is an empty map (a configuration error).
pub fn verify_authority_state_bound(
    credential: &Value,
    public_key: Option<&[u8]>,
    trusted_authorities: Option<&BTreeMap<String, Vec<u8>>>,
    issuer_did: Option<&str>,
    now_iso: &str,
    clock_skew_seconds: i64,
) -> Result<Option<AuthorityStatePassport>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential);
    verify_authority_state_bound_with(
        credential,
        public_key,
        trusted_authorities.map(without_mldsa).as_ref(),
        issuer_did,
        ProofRule::default(),
        now_iso,
        clock_skew_seconds,
    )
}

/// [`verify_authority_state_bound`] with what is asked of the state's ML-DSA
/// proof. With trusted authorities, the ML-DSA key is the authority's own
/// ([`AuthorityKeys`]), never `rule`'s.
pub fn verify_authority_state_bound_with(
    credential: &Value,
    public_key: Option<&[u8]>,
    trusted_authorities: Option<&BTreeMap<String, AuthorityKeys>>,
    issuer_did: Option<&str>,
    rule: ProofRule<'_>,
    now_iso: &str,
    clock_skew_seconds: i64,
) -> Result<Option<AuthorityStatePassport>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential);
    crate::time::check_clock_skew(clock_skew_seconds)?;
    if trusted_authorities.is_some_and(BTreeMap::is_empty) {
        return Err(empty_trusted_authorities());
    }
    if !credential.is_object() {
        return Ok(None);
    }
    let Some(claimed) = authority_issuer(credential) else {
        return Ok(None);
    };
    if issuer_did.is_some_and(|expected| expected != claimed) {
        return Ok(None);
    }
    let mut rule = rule;
    let key: Vec<u8> = if let Some(trusted) = trusted_authorities {
        let Some(keys) = trusted.get(claimed) else {
            return Ok(None);
        };
        rule.mldsa_public = keys.mldsa.as_deref();
        keys.ed25519.clone()
    } else if let Some(k) = public_key {
        k.to_vec()
    } else {
        match did_key_ed25519(claimed) {
            Some(k) => k,
            None => return Ok(None),
        }
    };
    let Ok(result) = verify_with(credential, &key, rule, now_iso, clock_skew_seconds) else {
        return Ok(None);
    };
    if !result.is_valid() {
        return Ok(None);
    }
    let (Ok(epoch), Ok(status)) = (
        read_authority_epoch(credential),
        read_authority_status(credential),
    ) else {
        return Ok(None);
    };
    let subject_did = credential["credentialSubject"]
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(claimed)
        .to_string();
    Ok(Some(AuthorityStatePassport {
        issuer_did: claimed.to_string(),
        subject_did,
        authority_epoch: epoch,
        status,
        valid_from: credential["validFrom"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        valid_until: credential["validUntil"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
    }))
}

/// [`verify_authority_state_bound`] on JSON text: text with a key named twice,
/// or an epoch written as a float literal, is refused (None).
pub fn verify_authority_state_bound_text(
    credential_text: &str,
    public_key: Option<&[u8]>,
    trusted_authorities: Option<&BTreeMap<String, Vec<u8>>>,
    issuer_did: Option<&str>,
    now_iso: &str,
    clock_skew_seconds: i64,
) -> Result<Option<AuthorityStatePassport>> {
    verify_authority_state_bound_text_with(
        credential_text,
        public_key,
        trusted_authorities.map(without_mldsa).as_ref(),
        issuer_did,
        ProofRule::default(),
        now_iso,
        clock_skew_seconds,
    )
}

/// [`verify_authority_state_bound_with`] on JSON text, as
/// [`verify_authority_state_bound_text`] reads it.
pub fn verify_authority_state_bound_text_with(
    credential_text: &str,
    public_key: Option<&[u8]>,
    trusted_authorities: Option<&BTreeMap<String, AuthorityKeys>>,
    issuer_did: Option<&str>,
    rule: ProofRule<'_>,
    now_iso: &str,
    clock_skew_seconds: i64,
) -> Result<Option<AuthorityStatePassport>> {
    crate::time::check_clock_skew(clock_skew_seconds)?;
    if trusted_authorities.is_some_and(BTreeMap::is_empty) {
        return Err(empty_trusted_authorities());
    }
    let Ok(credential) = parse_authority_state_text(credential_text) else {
        return Ok(None);
    };
    verify_authority_state_bound_with(
        &credential,
        public_key,
        trusted_authorities,
        issuer_did,
        rule,
        now_iso,
        clock_skew_seconds,
    )
}

/// The fields a LivePass records from a verified AuthorityState: all
/// four or none. A lone `authorityEpoch` (written by vitals services before
/// authority state by reference) is an agent's own claim: it is ignored,
/// never trusted.
pub const LIVE_PASS_AUTHORITY_FIELDS: [&str; 4] = [
    "authorityStateDigest",
    "authorityEpoch",
    "authorityStatus",
    "authorityIssuer",
];

/// Why a live pass's authority fields (in its `credentialSubject`) are not well
/// formed, or None. A live pass verifier refuses such a live pass as
/// `live_pass_malformed:<problem>`. The epoch's own range is checked apart, as
/// for any live pass epoch.
pub fn live_pass_authority_problem(subject: &Value) -> Option<String> {
    crate::nesting::deep_guard!(Some(crate::nesting::TOO_DEEP.into()); subject);
    let obj = subject.as_object()?;
    let present: Vec<&str> = LIVE_PASS_AUTHORITY_FIELDS
        .iter()
        .copied()
        .filter(|name| obj.contains_key(*name))
        .collect();
    if present.is_empty() || present == ["authorityEpoch"] {
        return None;
    }
    if present.len() != LIVE_PASS_AUTHORITY_FIELDS.len() {
        return Some("the authority fields must be all present or all absent".into());
    }
    for name in ["authorityStateDigest", "authorityStatus", "authorityIssuer"] {
        if obj[name].as_str().is_none_or(str::is_empty) {
            return Some(format!("{name} must be a non-empty string"));
        }
    }
    None
}

/// The authority record of a LivePass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LivePassAuthority {
    pub digest: String,
    pub epoch: i64,
    pub status: String,
    pub issuer: String,
}

/// The authority record of a live pass, or None when it carries none. A lone
/// `authorityEpoch` counts as none: a live pass's epoch counts only with its
/// `authorityStateDigest` (a state the vitals service verified). Read only after
/// the live pass verified.
pub fn live_pass_authority(live_pass: &Value) -> Option<LivePassAuthority> {
    crate::nesting::deep_guard!(None; live_pass);
    let subject = live_pass.get("credentialSubject")?;
    let obj = subject.as_object()?;
    if live_pass_authority_problem(subject).is_some() || !obj.contains_key("authorityStateDigest") {
        return None;
    }
    Some(LivePassAuthority {
        digest: obj["authorityStateDigest"].as_str()?.to_string(),
        epoch: epoch_of(&obj["authorityEpoch"])?,
        status: obj["authorityStatus"].as_str()?.to_string(),
        issuer: obj["authorityIssuer"].as_str()?.to_string(),
    })
}

/// The epoch a verifier may take from a live pass for Authority Freshness: the
/// recorded one, or None for a live pass without the four authority fields.
pub fn live_pass_authority_epoch(live_pass: &Value) -> Option<i64> {
    crate::nesting::deep_guard!(None; live_pass);
    live_pass_authority(live_pass).map(|a| a.epoch)
}

/// Check the AuthorityState attached to a call against the trusted
/// authorities and the call's live pass, as a verifier does before Authority
/// Freshness:
///
/// - no state, or one that is not a JSON object: `authority_state_missing`;
/// - its issuer is not a trusted authority: `authority_issuer_untrusted`;
/// - it does not verify under that issuer's key, or its subject is not the
///   caller: `authority_state_missing`;
/// - the live pass records no authority, another digest or another issuer:
///   `authority_state_digest_mismatch`.
///
/// On success the passport's epoch and status are what Authority Freshness
/// compares; an epoch is never learned from a live pass. The outer error is a
/// clock skew outside 0 to 120, or an empty `trusted_authorities` (a
/// configuration error).
pub fn check_attached_authority_state(
    state: Option<&Value>,
    trusted_authorities: &BTreeMap<String, Vec<u8>>,
    live_pass: Option<&Value>,
    caller: Option<&str>,
    now_iso: &str,
    clock_skew_seconds: i64,
) -> Result<core::result::Result<AuthorityStatePassport, &'static str>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); state, live_pass);
    check_attached_authority_state_with(
        state,
        &without_mldsa(trusted_authorities),
        live_pass,
        caller,
        SecondProof::Required,
        now_iso,
        clock_skew_seconds,
    )
}

/// [`check_attached_authority_state`] with what is asked of the state's
/// ML-DSA proof, which the authority's own ML-DSA key checks.
pub fn check_attached_authority_state_with(
    state: Option<&Value>,
    trusted_authorities: &BTreeMap<String, AuthorityKeys>,
    live_pass: Option<&Value>,
    caller: Option<&str>,
    second: SecondProof,
    now_iso: &str,
    clock_skew_seconds: i64,
) -> Result<core::result::Result<AuthorityStatePassport, &'static str>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); state, live_pass);
    crate::time::check_clock_skew(clock_skew_seconds)?;
    if trusted_authorities.is_empty() {
        return Err(empty_trusted_authorities());
    }
    let Some(state) = state.filter(|s| s.is_object()) else {
        return Ok(Err(AUTHORITY_STATE_MISSING));
    };
    let Some(issuer) = authority_issuer(state).filter(|i| trusted_authorities.contains_key(*i))
    else {
        return Ok(Err(AUTHORITY_ISSUER_UNTRUSTED));
    };
    let passport = verify_authority_state_bound_with(
        state,
        None,
        Some(trusted_authorities),
        None,
        second.with_key(None),
        now_iso,
        clock_skew_seconds,
    )?;
    let Some(passport) = passport.filter(|p| caller == Some(p.subject_did.as_str())) else {
        return Ok(Err(AUTHORITY_STATE_MISSING));
    };
    let Ok(digest) = authority_state_digest(state) else {
        return Ok(Err(AUTHORITY_STATE_MISSING));
    };
    match live_pass.and_then(live_pass_authority) {
        Some(recorded) if recorded.digest == digest && recorded.issuer == issuer => {
            Ok(Ok(passport))
        }
        _ => Ok(Err(AUTHORITY_STATE_DIGEST_MISMATCH)),
    }
}

/// [`check_attached_authority_state`] with the state as JSON text: text that
/// does not parse (a key named twice included) is `authority_state_missing`.
pub fn check_attached_authority_state_text(
    state_text: Option<&str>,
    trusted_authorities: &BTreeMap<String, Vec<u8>>,
    live_pass: Option<&Value>,
    caller: Option<&str>,
    now_iso: &str,
    clock_skew_seconds: i64,
) -> Result<core::result::Result<AuthorityStatePassport, &'static str>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); live_pass);
    check_attached_authority_state_text_with(
        state_text,
        &without_mldsa(trusted_authorities),
        live_pass,
        caller,
        SecondProof::Required,
        now_iso,
        clock_skew_seconds,
    )
}

/// [`check_attached_authority_state_with`] with the state as JSON text.
pub fn check_attached_authority_state_text_with(
    state_text: Option<&str>,
    trusted_authorities: &BTreeMap<String, AuthorityKeys>,
    live_pass: Option<&Value>,
    caller: Option<&str>,
    second: SecondProof,
    now_iso: &str,
    clock_skew_seconds: i64,
) -> Result<core::result::Result<AuthorityStatePassport, &'static str>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); live_pass);
    crate::time::check_clock_skew(clock_skew_seconds)?;
    if trusted_authorities.is_empty() {
        return Err(empty_trusted_authorities());
    }
    let parsed = match state_text {
        None => None,
        Some(text) => match parse_authority_state_text(text) {
            Ok(v) => Some(v),
            Err(_) => return Ok(Err(AUTHORITY_STATE_MISSING)),
        },
    };
    check_attached_authority_state_with(
        parsed.as_ref(),
        trusted_authorities,
        live_pass,
        caller,
        second,
        now_iso,
        clock_skew_seconds,
    )
}

/// How a consequence tier treats authority state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreshnessRule {
    pub enforce_epoch: bool,
    pub require_live_cosign: bool,
}

/// The consequence -> policy map. Unknown tiers coerce to the strictest rule.
pub fn freshness_rule(tier: &str) -> FreshnessRule {
    match tier {
        CONSEQUENCE_ROUTINE => FreshnessRule {
            enforce_epoch: false,
            require_live_cosign: false,
        },
        CONSEQUENCE_SENSITIVE => FreshnessRule {
            enforce_epoch: true,
            require_live_cosign: false,
        },
        // critical and any unknown tier
        _ => FreshnessRule {
            enforce_epoch: true,
            require_live_cosign: true,
        },
    }
}

/// The outcome of an Authority Freshness evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityFreshnessVerdict {
    pub allow: bool,
    pub tier: String,
    pub reason: String,
}

/// Decide whether an action passes the Authority Freshness gate.
///
/// `live_pass_epoch` and `last_seen_epoch` are None when unknown. `current_status`
/// is None when the verifier does not hold a current AuthorityState.
/// `live_cosign_ok` is the verified-fresh state of a live co-sign, for the
/// critical tier only.
///
/// An epoch below 0 or above 2^53 - 1 is refused with an error, as the
/// reference refuses it.
pub fn evaluate_authority_freshness(
    tier: &str,
    live_pass_epoch: Option<i64>,
    last_seen_epoch: Option<i64>,
    current_status: Option<&str>,
    live_cosign_ok: Option<bool>,
) -> Result<AuthorityFreshnessVerdict> {
    let policy: BTreeMap<String, FreshnessRule> = [
        CONSEQUENCE_ROUTINE,
        CONSEQUENCE_SENSITIVE,
        CONSEQUENCE_CRITICAL,
    ]
    .iter()
    .map(|t| (t.to_string(), freshness_rule(t)))
    .collect();
    evaluate_authority_freshness_with(
        tier,
        live_pass_epoch,
        last_seen_epoch,
        current_status,
        live_cosign_ok,
        &policy,
    )
}

/// [`evaluate_authority_freshness`] with the caller's consequence -> rule
/// map in place of the default one (the reference's `policy` argument). An
/// unknown tier is read as critical, and a tier the map does not name takes
/// the strictest rule.
pub fn evaluate_authority_freshness_with(
    tier: &str,
    live_pass_epoch: Option<i64>,
    last_seen_epoch: Option<i64>,
    current_status: Option<&str>,
    live_cosign_ok: Option<bool>,
    policy: &BTreeMap<String, FreshnessRule>,
) -> Result<AuthorityFreshnessVerdict> {
    for (name, e) in [
        ("live_pass_epoch", live_pass_epoch),
        ("last_seen_epoch", last_seen_epoch),
    ] {
        if let Some(e) = e {
            if !(0..=MAX_AUTHORITY_EPOCH).contains(&e) {
                return Err(CoreError::Json(format!(
                    "{name} must be a whole number from 0 to 2^53 - 1"
                )));
            }
        }
    }
    let canonical_tier = match tier {
        CONSEQUENCE_ROUTINE | CONSEQUENCE_SENSITIVE | CONSEQUENCE_CRITICAL => tier,
        _ => CONSEQUENCE_CRITICAL,
    };
    let rule = policy
        .get(canonical_tier)
        .copied()
        .unwrap_or(FreshnessRule {
            enforce_epoch: true,
            require_live_cosign: true,
        });
    let mk = |allow: bool, reason: String| AuthorityFreshnessVerdict {
        allow,
        tier: canonical_tier.to_string(),
        reason,
    };

    if !rule.enforce_epoch && !rule.require_live_cosign {
        return Ok(mk(true, "routine tier: time-decay only".into()));
    }

    if let Some(status) = current_status {
        if status != STATUS_ACTIVE {
            return Ok(mk(
                false,
                format!(
                    "authority_status_not_active:status={}",
                    shown_status(status)
                ),
            ));
        }
    }

    if rule.require_live_cosign && live_cosign_ok != Some(true) {
        return Ok(mk(
            false,
            format!("live_cosign_required:tier={canonical_tier}"),
        ));
    }

    if rule.enforce_epoch {
        // Why an epoch and not a fresher timestamp: a timestamp says when the
        // live pass was minted, never whether authority has changed since, so time
        // alone forces the verifier to guess a safe staleness window. A new epoch
        // is proof that a real transition happened, published and signed by the
        // authority. A live pass minted under epoch 7 is refused once this verifier
        // has seen epoch 8, even six seconds later with time-decay trust still
        // passing. The limit: this only bites once the verifier has learned of the
        // newer epoch, which is why the critical tier falls back to a live co-sign.
        match (live_pass_epoch, last_seen_epoch) {
            (Some(v), Some(seen)) => {
                if v < seen {
                    return Ok(mk(
                        false,
                        format!("authority_epoch_stale:seen={seen},live_pass={v}"),
                    ));
                }
            }
            _ => {
                // An absent epoch renders as "?" so the reason code is identical
                // in every language binding. Pinned by the interop vector.
                return Ok(mk(
                    false,
                    format!(
                        "authority_epoch_unknown:live_pass={},seen={}",
                        epoch_str(live_pass_epoch),
                        epoch_str(last_seen_epoch)
                    ),
                ));
            }
        }
    }

    Ok(mk(
        true,
        format!("{canonical_tier} tier: authority state fresh"),
    ))
}

/// Authority Freshness as JSON: {"tier", "livePassEpoch", "lastSeenEpoch",
/// "currentStatus", "liveCosignOk", "policy"} to {allow, tier, reason}.
/// "policy" ({tier: {enforceEpoch, requireLiveCosign}}) replaces the default
/// rules; without it the default rules apply. Null members are unknown.
pub fn freshness_json(req: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); req);
    let epoch = |name: &str| -> Result<Option<i64>> {
        match req.get(name).filter(|v| !v.is_null()) {
            None => Ok(None),
            Some(v) => v
                .as_i64()
                .filter(|e| (0..=MAX_AUTHORITY_EPOCH).contains(e))
                .map(Some)
                .ok_or_else(|| {
                    CoreError::Json(format!("{name} must be a whole number from 0 to 2^53-1"))
                }),
        }
    };
    let wrong = |what: String| CoreError::Json(what);
    let tier = match req.get("tier") {
        Some(Value::String(t)) => t.as_str(),
        _ => return Err(wrong("tier must be text".into())),
    };
    let status = match req.get("currentStatus") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => return Err(wrong("currentStatus must be text or null".into())),
    };
    let cosign = match req.get("liveCosignOk") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => return Err(wrong("liveCosignOk must be true, false or null".into())),
    };
    let policy_map = match req.get("policy") {
        None | Some(Value::Null) => None,
        Some(Value::Object(map)) => Some(map),
        Some(_) => return Err(wrong("policy must be an object".into())),
    };
    let verdict = match policy_map {
        None => evaluate_authority_freshness(
            tier,
            epoch("livePassEpoch")?,
            epoch("lastSeenEpoch")?,
            status,
            cosign,
        )?,
        Some(map) => {
            let mut policy = BTreeMap::new();
            for (name, rule) in map {
                let flag = |k: &str| -> Result<bool> {
                    rule.get(k)
                        .and_then(Value::as_bool)
                        .ok_or_else(|| wrong(format!("policy.{name}.{k} must be true or false")))
                };
                policy.insert(
                    name.clone(),
                    FreshnessRule {
                        enforce_epoch: flag("enforceEpoch")?,
                        require_live_cosign: flag("requireLiveCosign")?,
                    },
                );
            }
            evaluate_authority_freshness_with(
                tier,
                epoch("livePassEpoch")?,
                epoch("lastSeenEpoch")?,
                status,
                cosign,
                &policy,
            )?
        }
    };
    Ok(json!({
        "allow": verdict.allow,
        "tier": verdict.tier,
        "reason": verdict.reason,
    }))
}

/// AuthorityState rules as one JSON request {"fn", ...}:
///
/// - "build" {issuerDid, credentialId, authorityEpoch, status, validFrom,
///   validUntil, subjectDid?} to the unsigned credential;
/// - "verify" {credential (JSON text), publicKey (base64), now,
///   clockSkewSeconds} to {proofValid, timeValid, valid};
/// - "readEpoch" / "readStatus" {credential (JSON text)} to the value;
/// - "freshnessRule" {tier} to {enforceEpoch, requireLiveCosign};
/// - "cosignSigningInput", "verifyLiveCosign", and "liveCosignPrepare" and
///   "liveCosignAttach" (see [`prepare_live_cosign`]) for a live co-sign.
pub fn rules_json(req: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); req);
    let text = |name: &str| {
        req.get(name)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let parse = |t: &str| -> Result<Value> { parse_json_no_duplicates(t) };
    match req.get("fn").and_then(Value::as_str).unwrap_or("") {
        "build" => {
            let epoch = match req.get("authorityEpoch") {
                Some(Value::Number(n)) => n.as_i64().ok_or_else(|| {
                    CoreError::Json("authorityEpoch must be a whole number from 0 to 2^53-1".into())
                })?,
                _ => {
                    return Err(CoreError::Json(
                        "authorityEpoch must be a whole number from 0 to 2^53-1".into(),
                    ))
                }
            };
            let opts = BuildAuthorityStateOptions {
                issuer_did: text("issuerDid"),
                credential_id: text("credentialId"),
                authority_epoch: epoch,
                status: text("status"),
                valid_from: text("validFrom"),
                valid_until: text("validUntil"),
                subject_did: req
                    .get("subjectDid")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
            };
            build_authority_state(&opts)
        }
        "verify" => {
            let cred_text = text("credential");
            check_epoch_literal(&cred_text)?;
            let key = {
                use base64::{engine::general_purpose::STANDARD, Engine};
                STANDARD
                    .decode(text("publicKey"))
                    .map_err(|e| CoreError::Json(format!("base64: {e}")))?
            };
            let skew = match req.get("clockSkewSeconds") {
                None | Some(Value::Null) => 30,
                Some(v) => crate::time::clock_skew_from_json(v)?,
            };
            let mldsa = crate::hybrid::mldsa_public_of(req, "mldsaPublicKey")?;
            let rule =
                SecondProof::from_json(req.get("requirePostQuantum"))?.with_key(mldsa.as_deref());
            let r = verify_with(&parse(&cred_text)?, &key, rule, &text("now"), skew)?;
            let answer = json!({"proofValid": r.proof_valid, "timeValid": r.time_valid, "valid": r.is_valid()});
            Ok(crate::record_proof::say_one_signature(req, answer))
        }
        "readEpoch" => {
            let cred_text = text("credential");
            check_epoch_literal(&cred_text)?;
            Ok(json!(read_authority_epoch(&parse(&cred_text)?)?))
        }
        "readStatus" => Ok(json!(read_authority_status(&parse(&text("credential"))?)?)),
        "freshnessRule" => {
            let r = freshness_rule(&text("tier"));
            Ok(json!({"enforceEpoch": r.enforce_epoch, "requireLiveCosign": r.require_live_cosign}))
        }
        "cosignSigningInput" => {
            // {authority, authorityEpoch, status, nonce, created} to the JCS
            // bytes a quorum co-signs (standard base64); `created` is written
            // in whole seconds.
            let created = crate::time::parse_protocol_time_ns(&text("created"))?;
            let epoch = req
                .get("authorityEpoch")
                .and_then(epoch_of)
                .ok_or_else(|| {
                    CoreError::Json("authorityEpoch must be a whole number from 0 to 2^53-1".into())
                })?;
            let input = cosign_signing_input(
                &json!(text("authority")),
                epoch,
                &text("status"),
                &text("nonce"),
                created,
            );
            use base64::{engine::general_purpose::STANDARD, Engine};
            Ok(json!({ "signingInput": STANDARD.encode(input) }))
        }
        "verifyLiveCosign" => Ok(verify_live_cosign_json(req)?),
        name @ ("liveCosignPrepare" | "liveCosignAttach") => live_cosign::rules_json(name, req),
        other => Err(CoreError::Json(format!(
            "unknown authority state rule {:?}",
            other.chars().take(40).collect::<String>()
        ))),
    }
}

/// The type a live authority co-sign carries.
pub const LIVE_COSIGN_TYPE: &str = "AuthorityStateCosign";
/// The default freshness window of a live co-sign.
pub const DEFAULT_COSIGN_MAX_AGE_SECONDS: i64 = 30;

/// The canonical bytes an authority quorum co-signs to attest its current
/// state at action time (domain-separated by `type`), with `created` written
/// in whole seconds.
pub fn cosign_signing_input(
    authority: &Value,
    authority_epoch: i64,
    status: &str,
    nonce: &str,
    created_ns: i128,
) -> Vec<u8> {
    crate::nesting::deep_guard!(Vec::new(); authority);
    signing_input_any_nonce(
        authority,
        authority_epoch,
        status,
        &Value::String(nonce.into()),
        created_ns,
    )
}

/// The signing input with the nonce as the co-sign carries it (the
/// reference signs any JSON nonce as it is).
fn signing_input_any_nonce(
    authority: &Value,
    authority_epoch: i64,
    status: &str,
    nonce: &Value,
    created_ns: i128,
) -> Vec<u8> {
    let created = crate::time::epoch_seconds_to_iso(created_ns.div_euclid(1_000_000_000) as i64);
    crate::jcs::canonicalize(&json!({
        "type": LIVE_COSIGN_TYPE,
        "authority": authority,
        "authorityEpoch": authority_epoch,
        "status": status,
        "nonce": nonce,
        "created": created,
    }))
}

/// A live co-sign's age limit in seconds, as the caller gave it.
#[derive(Clone, Copy)]
enum MaxAge {
    Whole(i64),
    Float(f64),
}

/// Verify a live authority co-sign, the reference's checks in its order:
/// shape, type, nonce, status, epoch, created, age (stale, then future-dated),
/// proofValue, key, signature (strict Ed25519), then an active status.
///
/// Request `{cosign, groupPublicKey (raw, standard base64) or null,
/// expectedNonce, maxAgeSeconds? (30; a whole number, or a float compared
/// with the age in seconds as a float), now}` to `{ok, reason,
/// authorityEpoch, status}`.
fn verify_live_cosign_json(req: &Value) -> Result<Value> {
    let now = crate::time::parse_protocol_time_ns(
        req.get("now")
            .and_then(Value::as_str)
            .ok_or_else(|| CoreError::Json("now is required".into()))?,
    )?;
    verify_live_cosign_at(req, now)
}

/// [`verify_live_cosign_json`] with the time now already read (nanoseconds
/// since the Unix epoch); the request's "now" is not read.
fn verify_live_cosign_at(req: &Value, now: i128) -> Result<Value> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let out = |ok: bool, reason: String, epoch: Option<i64>, status: Option<&str>| json!({"ok": ok, "reason": reason, "authorityEpoch": epoch, "status": status});
    let fail = |reason: &str| Ok(out(false, reason.to_string(), None, None));
    // A whole number is compared exactly; a float as the reference compares
    // it, against the age in seconds as a float.
    let max_age = match req.get("maxAgeSeconds") {
        None | Some(Value::Null) => MaxAge::Whole(DEFAULT_COSIGN_MAX_AGE_SECONDS),
        Some(Value::Number(n)) if n.is_f64() => MaxAge::Float(n.as_f64().unwrap_or(f64::NAN)),
        Some(v) => MaxAge::Whole(
            v.as_i64()
                .ok_or_else(|| CoreError::Json("maxAgeSeconds must be a number".into()))?,
        ),
    };
    let Some(cosign) = req.get("cosign").and_then(Value::as_object) else {
        return fail("cosign_malformed");
    };
    if cosign.get("type").and_then(Value::as_str) != Some(LIVE_COSIGN_TYPE) {
        return fail("cosign_wrong_type");
    }
    let nonce = cosign.get("nonce").unwrap_or(&Value::Null);
    if Some(nonce) != req.get("expectedNonce") || req.get("expectedNonce").is_none() {
        return fail("cosign_nonce_mismatch");
    }
    let status = match cosign.get("status").and_then(Value::as_str) {
        Some(s) if VALID_AUTHORITY_STATUSES.contains(&s) => s,
        _ => return fail("cosign_bad_status"),
    };
    let Some(epoch) = cosign.get("authorityEpoch").and_then(epoch_of) else {
        return fail("cosign_bad_epoch");
    };
    let Some(created) = cosign
        .get("created")
        .and_then(Value::as_str)
        .and_then(|t| crate::time::parse_protocol_time_ns(t).ok())
    else {
        return fail("cosign_bad_created");
    };
    // The reference compares at microseconds (its clock and its parse).
    let micros = |ns: i128| ns.div_euclid(1_000);
    let age_us = micros(now) - micros(created);
    let (stale, future) = match max_age {
        MaxAge::Whole(m) => (
            age_us > i128::from(m) * 1_000_000,
            age_us < -i128::from(m) * 1_000_000,
        ),
        MaxAge::Float(m) => {
            let age = age_us as f64 / 1e6;
            (age > m, age < -m)
        }
    };
    if stale {
        let whole = age_us / 1_000_000; // toward zero, as int() does
        let limit = match max_age {
            MaxAge::Whole(m) => m.to_string(),
            MaxAge::Float(m) => crate::grant_chain::py_repr_float(m),
        };
        return fail(&format!("cosign_stale:age={whole}s>{limit}s"));
    }
    if future {
        return fail("cosign_future_dated");
    }
    let signature = match cosign.get("proofValue").and_then(Value::as_str) {
        Some(pv) if pv.starts_with('z') => match crate::multikey::decode_base58_bounded(&pv[1..]) {
            Ok(sig) => sig,
            Err(_) => return fail("cosign_bad_proof_value"),
        },
        _ => return fail("cosign_bad_proof_value"),
    };
    let key = req
        .get("groupPublicKey")
        .and_then(Value::as_str)
        .and_then(|k| STANDARD.decode(k).ok())
        .filter(|k| crate::proof_json::ed25519_public_key_problem(k).is_none());
    let Some(key) = key else {
        return fail("cosign_bad_key");
    };
    // Any JSON authority is written as it is (the reference signs what it
    // was given; a wrong one fails the signature).
    let authority = cosign.get("authority").cloned().unwrap_or(json!(""));
    // Any JSON nonce (it matched the expected one) is signed as it is.
    let input = signing_input_any_nonce(&authority, epoch, status, nonce, created);
    if !crate::keys::verify(&key, &input, &signature).unwrap_or(false) {
        return fail("cosign_signature_invalid");
    }
    if status != STATUS_ACTIVE {
        return Ok(out(
            false,
            format!("cosign_status_not_active:status={status}"),
            Some(epoch),
            Some(status),
        ));
    }
    Ok(out(
        true,
        "live co-sign fresh and valid".into(),
        Some(epoch),
        Some(status),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A live co-sign created at 10:00:00, checked `age` seconds later.
    fn cosign_at(max_age: Value, now: &str) -> Value {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use ed25519_dalek::{Signer, SigningKey};
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let created = "2026-08-02T10:00:00Z";
        let created_ns = crate::time::parse_protocol_time_ns(created).unwrap();
        let input =
            cosign_signing_input(&json!("did:web:a.example"), 3, "active", "n1", created_ns);
        let signature = key.sign(&input).to_bytes();
        let cosign = json!({
            "type": LIVE_COSIGN_TYPE, "authority": "did:web:a.example", "authorityEpoch": 3,
            "status": "active", "nonce": "n1", "created": created,
            "proofValue": format!("z{}", bs58::encode(signature).into_string()),
        });
        verify_live_cosign_json(&json!({
            "cosign": cosign,
            "groupPublicKey": STANDARD.encode(key.verifying_key().to_bytes()),
            "expectedNonce": "n1", "maxAgeSeconds": max_age, "now": now,
        }))
        .unwrap()
    }

    #[test]
    fn a_float_cosign_age_limit_is_read_as_the_reference_reads_it() {
        let reason = |max_age: Value, now: &str| cosign_at(max_age, now)["reason"].clone();
        let fresh = json!("live co-sign fresh and valid");
        assert_eq!(reason(json!(2.5), "2026-08-02T10:00:02.400000Z"), fresh);
        assert_eq!(reason(json!(2.5), "2026-08-02T09:59:57.600000Z"), fresh);
        assert_eq!(reason(json!(5.0), "2026-08-02T10:00:02Z"), fresh);
        assert_eq!(
            reason(json!(2.5), "2026-08-02T10:00:02.600000Z"),
            json!("cosign_stale:age=2s>2.5s")
        );
        assert_eq!(
            reason(json!(1.5), "2026-08-02T10:00:02Z"),
            json!("cosign_stale:age=2s>1.5s")
        );
        assert_eq!(
            reason(json!(2.5), "2026-08-02T09:59:57.400000Z"),
            json!("cosign_future_dated")
        );
        assert_eq!(
            reason(json!(1), "2026-08-02T10:00:02Z"),
            json!("cosign_stale:age=2s>1s")
        );
        assert_eq!(reason(json!(null), "2026-08-02T10:00:02Z"), fresh);
        assert!(verify_live_cosign_json(
            &json!({"maxAgeSeconds": "5", "now": "2026-08-02T10:00:02Z"})
        )
        .is_err());
    }

    #[test]
    fn a_nonce_that_is_not_text_is_signed_as_it_is() {
        // It matched the expected nonce, so the signature decides.
        for nonce in [json!(null), json!(5), json!(["n1"])] {
            let mut request = json!({
                "cosign": {"type": LIVE_COSIGN_TYPE, "authority": "did:web:a.example",
                           "authorityEpoch": 3, "status": "active", "nonce": nonce,
                           "created": "2026-08-02T10:00:00Z", "proofValue": "z2"},
                "groupPublicKey": "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=",
                "expectedNonce": nonce, "now": "2026-08-02T10:00:02Z",
            });
            request["cosign"]["proofValue"] =
                json!(format!("z{}", bs58::encode([1u8; 64]).into_string()));
            let got = verify_live_cosign_json(&request).unwrap();
            assert_eq!(got["reason"], json!("cosign_signature_invalid"), "{nonce}");
        }
    }

    #[test]
    fn freshness_options_are_read_strictly() {
        let ok = json!({"tier": "critical", "livePassEpoch": 3, "lastSeenEpoch": 3,
                        "currentStatus": "active", "liveCosignOk": true});
        assert_eq!(freshness_json(&ok).unwrap()["allow"], json!(true));
        let policy = json!({"critical": {"enforceEpoch": true, "requireLiveCosign": false}});
        let mut with_policy = ok.clone();
        with_policy["policy"] = policy;
        assert_eq!(freshness_json(&with_policy).unwrap()["allow"], json!(true));
        for (name, value) in [
            ("tier", json!(null)),
            ("tier", json!(1)),
            ("currentStatus", json!(true)),
            ("liveCosignOk", json!("true")),
            ("liveCosignOk", json!(1)),
            ("policy", json!([])),
            (
                "policy",
                json!({"critical": {"enforceEpoch": "yes", "requireLiveCosign": false}}),
            ),
            ("policy", json!({"critical": {"enforceEpoch": true}})),
            (
                "policy",
                json!({"critical": {"requireLiveCosign": 0, "enforceEpoch": true}}),
            ),
        ] {
            let mut request = ok.clone();
            request[name] = value.clone();
            assert!(freshness_json(&request).is_err(), "{name} {value}");
        }
        let mut no_tier = ok.clone();
        no_tier.as_object_mut().unwrap().remove("tier");
        assert!(freshness_json(&no_tier).is_err());
    }

    fn opts() -> BuildAuthorityStateOptions {
        BuildAuthorityStateOptions {
            issuer_did: "did:web:treasury.example.com".into(),
            credential_id: "urn:uuid:00000000-0000-4000-8000-000000000000".into(),
            authority_epoch: 7,
            status: STATUS_ACTIVE.into(),
            valid_from: "2026-07-26T10:00:00Z".into(),
            valid_until: "2026-07-26T10:05:00Z".into(),
            subject_did: None,
        }
    }

    #[test]
    fn builds_expected_shape() {
        let vc = build_authority_state(&opts()).unwrap();
        assert_eq!(
            vc["type"],
            json!(["VerifiableCredential", "AuthorityState"])
        );
        assert_eq!(vc["credentialSubject"]["authorityEpoch"], json!(7));
        assert_eq!(vc["credentialSubject"]["status"], json!("active"));
    }

    #[test]
    fn rejects_bad_status() {
        let mut o = opts();
        o.status = "bogus".into();
        assert!(build_authority_state(&o).is_err());
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn sign_and_verify_within_window() {
        let seed = [7u8; 32];
        let (method, at) = ("did:web:treasury.example.com#key-1", "2026-07-26T10:00:00Z");
        let mldsa = crate::pq::MlDsaKeyPair::generate(crate::pq::MlDsaLevel::L44).unwrap();
        let signed = sign_authority_state_with(&opts(), &seed, method, Some(&mldsa), at).unwrap();
        let pk = crate::keys::Ed25519KeyPair::from_seed(&seed).public_key();
        let key = mldsa.public_key();
        let checked = |state: &Value, rule: ProofRule<'_>| {
            verify_with(state, &pk, rule, "2026-07-26T10:02:00Z", 30)
                .unwrap()
                .is_valid()
        };
        assert!(checked(&signed, ProofRule::both(&key)));
        // The old form takes no ML-DSA key, so it signs nothing and says what does.
        let proof_opts = BuildProofOptions::new(method, at);
        let refused = sign_authority_state(&opts(), &seed, &proof_opts).unwrap_err();
        assert!(
            refused.to_string().contains("sign_authority_state_with"),
            "{refused}"
        );
        // One signature is refused, and read when the caller says so.
        let one = sign_authority_state_with(&opts(), &seed, method, None, at).unwrap();
        assert!(!checked(&one, ProofRule::default()));
        assert!(!checked(&one, ProofRule::both(&key)));
        assert!(checked(&one, SecondProof::Skipped.with_key(None)));
        assert_eq!(read_authority_epoch(&signed).unwrap(), 7);
        assert_eq!(read_authority_status(&signed).unwrap(), "active");
    }

    fn cred_with_epoch(text: &str) -> Value {
        serde_json::from_str(&format!(
            r#"{{"credentialSubject":{{"authorityEpoch":{text},"status":"active"}}}}"#
        ))
        .unwrap()
    }

    #[test]
    fn epoch_must_be_an_integer_in_range() {
        assert_eq!(read_authority_epoch(&cred_with_epoch("0")).unwrap(), 0);
        assert_eq!(read_authority_epoch(&cred_with_epoch("-0")).unwrap(), 0);
        assert_eq!(
            read_authority_epoch(&cred_with_epoch("9007199254740991")).unwrap(),
            MAX_AUTHORITY_EPOCH
        );
        for bad in [
            "9007199254740992",
            "9223372036854775807",
            "18446744073709551616",
            "-1",
            "5.0",
            "5.5",
            "1e2",
            "\"5\"",
            "true",
            "null",
        ] {
            assert!(
                read_authority_epoch(&cred_with_epoch(bad)).is_err(),
                "{bad} must be refused"
            );
        }
    }

    fn signed_with(mutate: impl Fn(&mut Value)) -> (Value, Vec<u8>) {
        let seed = [7u8; 32];
        let proof_opts =
            BuildProofOptions::new("did:web:treasury.example.com#key-1", "2026-07-26T10:00:00Z");
        let mut vc = build_authority_state(&opts()).unwrap();
        mutate(&mut vc);
        let signed = data_integrity::sign(&vc, &seed, &proof_opts).unwrap();
        let pk = crate::keys::Ed25519KeyPair::from_seed(&seed).public_key();
        (signed, pk.to_vec())
    }

    #[test]
    fn verify_refuses_unbound_or_malformed_states() {
        let now = "2026-07-26T10:02:00Z";
        let ok = |m: &dyn Fn(&mut Value)| {
            let (c, pk) = signed_with(|v| m(v));
            verify_with(&c, &pk, SecondProof::Skipped.with_key(None), now, 30)
                .map(|r| r.is_valid())
                .unwrap_or(false)
        };
        assert!(ok(&|_| {}));
        // Asked for both signatures, the same good state is refused.
        let (one, pk) = signed_with(|_| {});
        assert!(!verify(&one, &pk, now, 30).is_ok_and(|r| r.is_valid()));
        assert!(ok(&|v| v["type"] = json!("AuthorityState")));
        assert!(!ok(
            &|v| v["issuer"] = json!({"id": "did:web:treasury.example.com"})
        ));
        assert!(!ok(&|v| v["issuer"] = json!("did:web:other.example")));
        assert!(!ok(&|v| v["validFrom"] = Value::Null));
        assert!(!ok(&|v| v["validUntil"] = Value::Null));
        assert!(!ok(&|v| v["credentialSubject"]["status"] = json!("bogus")));
        assert!(!ok(
            &|v| v["credentialSubject"]["authorityEpoch"] = json!(5.5)
        ));
        assert!(!ok(&|v| v["credentialSubject"] = json!([])));
    }

    #[test]
    fn epoch_literal_floats_are_refused() {
        let text = |lit: &str| {
            format!(r#"{{"credentialSubject":{{"authorityEpoch":{lit},"status":"active"}}}}"#)
        };
        for ok in ["0", "-0", "5", "9007199254740991"] {
            assert!(check_epoch_literal(&text(ok)).is_ok(), "{ok}");
        }
        for bad in ["-0.0", "0.0", "5.0", "1e2", "1E2", "-0e0", "5.5", "01"] {
            assert!(check_epoch_literal(&text(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn epoch_literal_is_found_however_the_text_is_written() {
        // Escaped names, spacing, strings holding brackets and quotes, nested
        // members with the same name, and a repeated name (the last one wins).
        let bad = [
            r#" { "credentialSubject" : { "authorityEpoch" : 5.0 } } "#,
            r#"{"credentialSubject":{"authorityEpoch":1e2}}"#,
            r#"{"x":"}{\"[","credentialSubject":{"n":{"authorityEpoch":1},"authorityEpoch":-0.0}}"#,
            r#"{"credentialSubject":{"authorityEpoch":1,"authorityEpoch":2.5}}"#,
        ];
        for t in bad {
            assert!(check_epoch_literal(t).is_err(), "{t}");
        }
        let ok = [
            r#"{"credentialSubject":{"n":{"authorityEpoch":1.5},"authorityEpoch":3}}"#,
            r#"{"credentialSubject":{"authorityEpoch":2.5,"authorityEpoch":2}}"#,
            r#"{"credentialSubject":"not an object"}"#,
            r#"{"credentialSubject":{}}"#,
        ];
        for t in ok {
            assert!(check_epoch_literal(t).is_ok(), "{t}");
        }
        assert!(check_epoch_literal("[1]").is_err());
        assert!(check_epoch_literal(r#"{"credentialSubject":{"#).is_err());
    }

    #[test]
    fn every_member_name_is_read_as_written() {
        let text = r#"{"$serde_json::private::RawValue":"{\"authorityEpoch\":1.5}"}"#;
        let v: Value = serde_json::from_str(text).unwrap();
        assert_eq!(
            v["$serde_json::private::RawValue"],
            json!("{\"authorityEpoch\":1.5}")
        );
        let wrapped = format!(r#"{{"credentialSubject":{text}}}"#);
        assert!(check_epoch_literal(&wrapped).is_ok());
    }

    #[test]
    fn type_array_entries_must_be_strings() {
        let now = "2026-07-26T10:02:00Z";
        let (c, pk) = signed_with(|v| v["type"] = json!([1, "AuthorityState"]));
        assert!(verify(&c, &pk, now, 30).is_err());
        let (c, pk) = signed_with(|v| v["type"] = json!(["AuthorityState", null]));
        assert!(verify(&c, &pk, now, 30).is_err());
    }

    #[test]
    fn freshness_refuses_out_of_range_epochs() {
        for bad in [-1, MAX_AUTHORITY_EPOCH + 1, i64::MIN, i64::MAX] {
            for tier in [
                CONSEQUENCE_ROUTINE,
                CONSEQUENCE_SENSITIVE,
                CONSEQUENCE_CRITICAL,
            ] {
                assert!(
                    evaluate_authority_freshness(tier, Some(bad), Some(5), None, None).is_err()
                );
                assert!(
                    evaluate_authority_freshness(tier, Some(5), Some(bad), None, None).is_err()
                );
            }
        }
        assert!(evaluate_authority_freshness(
            CONSEQUENCE_SENSITIVE,
            Some(MAX_AUTHORITY_EPOCH),
            Some(0),
            None,
            None
        )
        .is_ok());
    }

    #[test]
    fn routine_ignores_stale_epoch() {
        let v = evaluate_authority_freshness(CONSEQUENCE_ROUTINE, Some(1), Some(9), None, None)
            .unwrap();
        assert!(v.allow);
    }

    #[test]
    fn sensitive_rejects_stale_epoch() {
        let v = evaluate_authority_freshness(CONSEQUENCE_SENSITIVE, Some(5), Some(7), None, None)
            .unwrap();
        assert!(!v.allow);
        assert_eq!(v.reason, "authority_epoch_stale:seen=7,live_pass=5");
    }

    #[test]
    fn sensitive_rejects_unknown_epoch() {
        // An absent epoch renders as "?" so the reason code is identical in
        // every language binding. Pinned by the shared interop vector.
        let v =
            evaluate_authority_freshness(CONSEQUENCE_SENSITIVE, None, Some(3), None, None).unwrap();
        assert!(!v.allow);
        assert_eq!(v.reason, "authority_epoch_unknown:live_pass=?,seen=3");
        let v2 =
            evaluate_authority_freshness(CONSEQUENCE_SENSITIVE, Some(5), None, None, None).unwrap();
        assert_eq!(v2.reason, "authority_epoch_unknown:live_pass=5,seen=?");
    }

    #[test]
    fn sensitive_allows_current_epoch() {
        let v = evaluate_authority_freshness(CONSEQUENCE_SENSITIVE, Some(9), Some(9), None, None)
            .unwrap();
        assert!(v.allow);
    }

    #[test]
    fn non_active_status_fails_closed() {
        let v = evaluate_authority_freshness(
            CONSEQUENCE_SENSITIVE,
            Some(9),
            Some(9),
            Some(STATUS_SUSPENDED),
            None,
        )
        .unwrap();
        assert!(!v.allow);
        assert_eq!(v.reason, "authority_status_not_active:status=suspended");
    }

    #[test]
    fn a_status_that_is_no_status_word_is_not_repeated() {
        let seed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
        let jwk = r#"{"crv":"Ed25519","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"}"#;
        let multikey = "z3u2en7t5LR2WtQH5PfsqxkYrcWDRmS1iqbVJm9u5dMzpxsJ";
        let long = "a".repeat(33);
        for status in [seed, jwk, multikey, "Suspended", long.as_str()] {
            let v = evaluate_authority_freshness(
                CONSEQUENCE_SENSITIVE,
                Some(9),
                Some(9),
                Some(status),
                None,
            )
            .unwrap();
            assert!(!v.allow);
            assert_eq!(v.reason, "authority_status_not_active:status=other");
        }
        for status in ["", "paused", "exposure_breached"] {
            let v = evaluate_authority_freshness(
                CONSEQUENCE_SENSITIVE,
                Some(9),
                Some(9),
                Some(status),
                None,
            )
            .unwrap();
            assert_eq!(
                v.reason,
                format!("authority_status_not_active:status={status}")
            );
        }
    }

    #[test]
    fn critical_requires_live_cosign() {
        let denied =
            evaluate_authority_freshness(CONSEQUENCE_CRITICAL, Some(9), Some(9), None, None)
                .unwrap();
        assert!(!denied.allow);
        assert!(denied.reason.starts_with("live_cosign_required"));
        let allowed =
            evaluate_authority_freshness(CONSEQUENCE_CRITICAL, Some(9), Some(9), None, Some(true))
                .unwrap();
        assert!(allowed.allow);
    }

    #[test]
    fn unknown_tier_coerces_to_critical() {
        let v = evaluate_authority_freshness("made-up", Some(9), Some(9), None, None).unwrap();
        assert_eq!(v.tier, "critical");
        assert!(!v.allow);
    }

    #[test]
    fn whole_numbers_outside_64_bits_are_refused() {
        for text in [
            r#"{"a":18446744073709551616}"#,
            r#"{"a":-9223372036854775809}"#,
            r#"{"a":[1,2,99999999999999999999]}"#,
        ] {
            assert!(parse_json_no_duplicates(text).is_err(), "{text}");
        }
        for text in [
            r#"{"a":18446744073709551615}"#,
            r#"{"a":-9223372036854775808}"#,
            r#"{"a":1.8446744073709552e19}"#,
            r#"{"a":"18446744073709551616"}"#,
            r#"{"a\"":18446744073709551615}"#,
        ] {
            assert!(parse_json_no_duplicates(text).is_ok(), "{text}");
        }
    }
}
