//! Reasoned Action Proofs and event-triggered intent recheck.
//!
//! A standard credential answers *who* acted and *under what authority*. It says
//! nothing about *why*. This module adds the missing "why" layer: before acting,
//! an agent states a structured **justification** (an intent plus a set of
//! **evidence anchors**, each a claim tied to a real artifact by that artifact's
//! hash). The justification is committed by digest, optionally deposited with a
//! neutral **escrow** that timestamps it, and the executed action credential
//! carries the commitment. Four properties then hold: no fabrication (each
//! reason names an artifact a verifier re-resolves and hashes), no post-hoc
//! rewrite (the credential carries the digest), no borrowed reason (the
//! justification names the action in the credential), and, with escrow,
//! committed before execution (the deposit time is not after execution).
//!
//! This is the canonical port of the Python reference `vouch/reasoning.py`. The
//! digest algorithm and every stable reason string match byte for byte, so a
//! seal built in one language verifies in another. Everything here is an ordinary
//! `eddsa-jcs-2022` Verifiable Credential.
//!
//! ## Intent recheck (event-triggered)
//!
//! A heartbeat proves the agent is alive across an interval; it does not prove the
//! agent's intent is current at the moment of a sensitive action. A justification
//! sealed early in an interval still passes for an action executed much later in
//! the same interval, so a sophisticated actor can time a sensitive action to land
//! after a pulse boundary while reusing an intent sealed before it. The intent
//! recheck binds seal freshness to the action: for a sensitive consequence tier
//! the seal must post-date the last pulse boundary and be within a configurable
//! max age, not merely predate execution. See [`verify_intent_freshness`] and
//! [`reseal_intent`].

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::error::{CoreError, Result};
use crate::hybrid;
pub use crate::hybrid::RecordRule;
use crate::jcs;
use crate::pq::MlDsaKeyPair;
use crate::time::{check_clock_skew, parse_protocol_time_ns, seconds_to_ns};

pub const VC_CONTEXT_V2: &str = "https://www.w3.org/ns/credentials/v2";
pub const VOUCH_CONTEXT_V1: &str = "https://vouch-protocol.com/contexts/v1";

pub const REASONED_ACTION_TYPE: &str = "ReasonedActionCredential";
pub const ESCROW_RECEIPT_TYPE: &str = "JustificationEscrowReceipt";

pub const JUSTIFICATION_ALGORITHM: &str = "sha-256-jcs";

// Structured verification reasons (stable strings, mirrored by every SDK).
pub const REASON_INVALID_PROOF: &str = "invalid_proof";
pub const REASON_NOT_REASONED_ACTION: &str = "not_reasoned_action";
pub const REASON_MISSING_COMMITMENT: &str = "missing_commitment";
pub const REASON_MISSING_ESCROW: &str = "missing_escrow";
pub const REASON_ESCROW_INVALID: &str = "escrow_receipt_invalid";
pub const REASON_ESCROW_DIGEST_MISMATCH: &str = "escrow_digest_mismatch";
pub const REASON_ESCROW_AFTER_EXECUTION: &str = "escrow_after_execution";
pub const REASON_JUSTIFICATION_DIGEST_MISMATCH: &str = "justification_digest_mismatch";
pub const REASON_EVIDENCE_UNRESOLVED: &str = "evidence_unresolved";
pub const REASON_EVIDENCE_HASH_MISMATCH: &str = "evidence_hash_mismatch";
pub const REASON_UNANCHORED_CLAIM: &str = "unanchored_claim";
/// The justification names another action than the one it is given for.
pub const REASON_JUSTIFICATION_INTENT_MISMATCH: &str = "justification_intent_mismatch";

// Intent-recheck reasons (stable prefixes; carry a structured suffix).
pub const REASON_INTENT_SEAL_STALE: &str = "intent_seal_stale";
pub const REASON_INTENT_SEAL_EXPIRED: &str = "intent_seal_expired";
pub const REASON_INTENT_SEAL_MISSING: &str = "intent_seal_missing";
/// The receipt names another agent than the credential's issuer.
pub const REASON_ESCROW_AGENT_MISMATCH: &str = "escrow_agent_mismatch";
/// The agent's own `sealedAt` is later than the escrow's `depositedAt`.
pub const REASON_SEAL_AFTER_DEPOSIT: &str = "seal_after_deposit";
/// The agent's own `sealedAt` is later than the execution time (`validFrom`).
pub const REASON_SEAL_AFTER_EXECUTION: &str = "seal_after_execution";
/// A seal is later than the verifier's clock plus skew.
pub const REASON_SEAL_IN_FUTURE: &str = "seal_in_future";
/// `validFrom`, `sealedAt` or `depositedAt` does not follow the time grammar.
pub const REASON_MALFORMED_TIME: &str = "malformed_time";
/// Intent recheck: the witnessed seal is later than the verifier's clock plus
/// skew (carries `:sealed_at=<depositedAt>`).
pub const REASON_INTENT_SEAL_FUTURE: &str = "intent_seal_future";
/// Intent recheck: the execution time is not within the verifier's clock +/-
/// skew (carries `:valid_from=<validFrom>`).
pub const REASON_INTENT_EXECUTION_NOT_CURRENT: &str = "intent_execution_not_current";

// ---------------------------------------------------------------------------
// Low-level helpers
// ---------------------------------------------------------------------------

/// Multibase base64url-no-pad of raw bytes, matching the Python `_mb64` helper
/// (`"u"` prefix + RFC 4648 base64url without padding).
fn mb64(bytes: &[u8]) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    format!("u{}", URL_SAFE_NO_PAD.encode(bytes))
}

/// Canonical bytes of an evidence artifact, for content addressing. A JSON string
/// is hashed as its UTF-8 bytes; a JSON object is JCS-canonicalized. This matches
/// the `str`/`dict` cases of the Python `_artifact_bytes`. Raw byte artifacts use
/// [`artifact_digest_bytes`].
fn artifact_bytes(artifact: &Value) -> Result<Vec<u8>> {
    match artifact {
        Value::String(s) => Ok(s.as_bytes().to_vec()),
        Value::Object(_) => Ok(jcs::canonicalize(artifact)),
        _ => Err(CoreError::Json(
            "evidence artifact must be a JSON object or string".into(),
        )),
    }
}

/// Multibase SHA-256 of an evidence artifact (JSON object or string).
pub fn artifact_digest(artifact: &Value) -> Result<String> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); artifact);
    Ok(mb64(&Sha256::digest(&artifact_bytes(artifact)?)))
}

/// Multibase SHA-256 of a raw-byte evidence artifact.
pub fn artifact_digest_bytes(artifact: &[u8]) -> String {
    mb64(&Sha256::digest(artifact))
}

fn type_list(credential: &Value) -> Vec<String> {
    match credential.get("type") {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect(),
        _ => Vec::new(),
    }
}

/// Sign `credential` in place with the raw Ed25519 seed, stamping `created`:
/// the `eddsa-jcs-2022` proof, and with `mldsa` the ML-DSA proof beside it.
fn attach_proof(
    credential: &mut Value,
    seed: Option<&[u8]>,
    verification_method: &str,
    created: &str,
    mldsa: Option<&MlDsaKeyPair>,
) -> Result<()> {
    // No seed: the host signs (it attaches a proof with this
    // verificationMethod and `created` through the proof rules).
    let Some(seed) = seed else {
        return Ok(());
    };
    if !credential.is_object() {
        return Err(CoreError::Json("credential must be a JSON object".into()));
    }
    *credential = hybrid::sign_record(credential, seed, verification_method, mldsa, created)?;
    Ok(())
}

/// The proofs of a record bound to its issuer: one proof, or every member of
/// a proof set, made by a key of the issuer for an assertion.
pub(crate) fn proofs_bound(record: &Value) -> bool {
    match (crate::credentials::issuer_did(record), record.get("proof")) {
        (Some(_), Some(Value::Array(items))) => {
            !items.is_empty() && crate::credentials::proofs_bound_to_issuer(record, items)
        }
        (Some(issuer), Some(proof)) => crate::credentials::proof_bound_to_issuer(proof, issuer),
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Justification: the structured "why", anchored to real evidence
// ---------------------------------------------------------------------------

/// Build one evidence anchor: a claim tied to a verifiable artifact. Supply
/// `evidence` (its hash is computed) OR a precomputed `evidence_hash`.
pub fn evidence_anchor(
    claim: &str,
    reference: &str,
    evidence: Option<&Value>,
    evidence_hash: Option<&str>,
    anchor_type: &str,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); evidence);
    if claim.is_empty() || reference.is_empty() {
        return Err(CoreError::Json(
            "an evidence anchor needs a claim and a ref".into(),
        ));
    }
    let hash = match evidence_hash {
        Some(h) => h.to_string(),
        None => match evidence {
            Some(e) => artifact_digest(e)?,
            None => {
                return Err(CoreError::Json(
                    "supply evidence or evidence_hash for the anchor".into(),
                ))
            }
        },
    };
    let mut anchor = Map::new();
    anchor.insert("type".into(), Value::String(anchor_type.to_string()));
    anchor.insert("claim".into(), Value::String(claim.to_string()));
    anchor.insert("ref".into(), Value::String(reference.to_string()));
    anchor.insert("evidenceHash".into(), Value::String(hash));
    Ok(Value::Object(anchor))
}

/// Assemble a justification: the intent plus its evidence anchors. `intent` must
/// carry at least `action` and `target`; at least one anchor is required.
pub fn build_justification(
    intent: &Value,
    anchors: &[Value],
    commitment_level: Option<i64>,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); intent, anchors);
    if !intent.is_object()
        || intent.get("action").and_then(|v| v.as_str()).is_none()
        || intent.get("target").and_then(|v| v.as_str()).is_none()
    {
        return Err(CoreError::Json(
            "intent must be an object with at least action and target".into(),
        ));
    }
    if anchors.is_empty() {
        return Err(CoreError::Json(
            "a justification needs at least one evidence anchor".into(),
        ));
    }
    let mut just = Map::new();
    just.insert("intent".into(), intent.clone());
    just.insert("evidenceAnchors".into(), Value::Array(anchors.to_vec()));
    if let Some(level) = commitment_level {
        just.insert("commitmentLevel".into(), Value::from(level));
    }
    Ok(Value::Object(just))
}

/// Multibase SHA-256 over the JCS-canonical justification.
pub fn justification_digest(justification: &Value) -> Result<String> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); justification);
    if !justification.is_object() {
        return Err(CoreError::Json(
            "justification must be a JSON object".into(),
        ));
    }
    Ok(mb64(&Sha256::digest(jcs::canonicalize(justification))))
}

/// Whether `justification` is for the action in `intent`: both are JSON objects
/// and their canonical JSON is the same, so the action, target, resource and
/// every other member agree. Anything else is another action.
pub(crate) fn is_for_action(justification: &Value, intent: Option<&Value>) -> bool {
    match (intent, justification.get("intent")) {
        (Some(taken), Some(named)) => {
            taken.is_object()
                && named.is_object()
                && jcs::canonicalize(taken) == jcs::canonicalize(named)
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Escrow: a neutral timestamp that fixes the commitment before execution
// ---------------------------------------------------------------------------

/// Issue a signed `JustificationEscrowReceipt` fixing a commitment in time. The
/// escrow sees only the digest, never the plaintext justification.
#[allow(clippy::too_many_arguments)]
pub fn build_escrow_receipt(
    escrow_seed: &[u8],
    escrow_mldsa: Option<&MlDsaKeyPair>,
    escrow_did: &str,
    escrow_verification_method: &str,
    agent_did: &str,
    committed_digest: &str,
    deposited_at: &str,
    credential_id: &str,
) -> Result<Value> {
    build_escrow_receipt_with(
        Some(escrow_seed),
        escrow_did,
        escrow_verification_method,
        agent_did,
        committed_digest,
        deposited_at,
        credential_id,
        None,
        escrow_mldsa,
    )
}

/// [`build_escrow_receipt`] with the seed optional (without one the receipt
/// comes back unsigned, for a host whose key lives elsewhere to sign) and the
/// proof's `created`, the time of signing (None keeps `deposited_at`). With
/// `escrow_mldsa` the receipt carries the escrow's ML-DSA proof beside its
/// Ed25519 proof, as every SDK signs it by default.
#[allow(clippy::too_many_arguments)]
pub fn build_escrow_receipt_with(
    escrow_seed: Option<&[u8]>,
    escrow_did: &str,
    escrow_verification_method: &str,
    agent_did: &str,
    committed_digest: &str,
    deposited_at: &str,
    credential_id: &str,
    created: Option<&str>,
    escrow_mldsa: Option<&MlDsaKeyPair>,
) -> Result<Value> {
    let mut subject = Map::new();
    subject.insert("agent".into(), Value::String(agent_did.to_string()));
    subject.insert(
        "committedDigest".into(),
        Value::String(committed_digest.to_string()),
    );
    subject.insert(
        "depositedAt".into(),
        Value::String(deposited_at.to_string()),
    );

    let mut receipt = Map::new();
    receipt.insert(
        "@context".into(),
        Value::Array(vec![
            Value::String(VC_CONTEXT_V2.into()),
            Value::String(VOUCH_CONTEXT_V1.into()),
        ]),
    );
    receipt.insert(
        "type".into(),
        Value::Array(vec![
            Value::String("VerifiableCredential".into()),
            Value::String(ESCROW_RECEIPT_TYPE.into()),
        ]),
    );
    receipt.insert("id".into(), Value::String(credential_id.to_string()));
    receipt.insert("issuer".into(), Value::String(escrow_did.to_string()));
    receipt.insert("validFrom".into(), Value::String(deposited_at.to_string()));
    receipt.insert("credentialSubject".into(), Value::Object(subject));

    let mut receipt = Value::Object(receipt);
    attach_proof(
        &mut receipt,
        escrow_seed,
        escrow_verification_method,
        created.unwrap_or(deposited_at),
        escrow_mldsa,
    )?;
    Ok(receipt)
}

/// Verify an escrow receipt's proof and structure against the escrow's raw
/// Ed25519 public key. The proof must be bound to the receipt's issuer
/// (proofPurpose "assertionMethod", a verificationMethod of the escrow's DID),
/// the subject must name the `agent` and carry the `committedDigest`, and
/// `depositedAt` must be a protocol time. A proof `@context` must be an exact
/// copy of the receipt's `@context` (the form an escrow writes); any other
/// proof `@context` is refused. A receipt whose proof has none (signed before
/// proofs carried it) is checked as before. Returns `(ok, subject)`.
///
/// The receipt needs the escrow's ML-DSA proof beside its Ed25519 proof
/// (the 5.0 default); [`verify_escrow_receipt_with`] takes the escrow's
/// ML-DSA key and the opt-out.
pub fn verify_escrow_receipt(receipt: &Value, escrow_public_key: &[u8]) -> (bool, Option<Value>) {
    crate::nesting::deep_guard!((false, None); receipt);
    verify_escrow_receipt_with(receipt, escrow_public_key, RecordRule::default())
}

/// [`verify_escrow_receipt`] under `rule`: the escrow's ML-DSA key, when the
/// verifier knows it, and whether a receipt with the Ed25519 proof alone is
/// refused ([`hybrid::verify_record`]).
pub fn verify_escrow_receipt_with(
    receipt: &Value,
    escrow_public_key: &[u8],
    rule: RecordRule<'_>,
) -> (bool, Option<Value>) {
    crate::nesting::deep_guard!((false, None); receipt);
    if !type_list(receipt).iter().any(|t| t == ESCROW_RECEIPT_TYPE) {
        return (false, None);
    }
    // The only proof @context accepted is an exact copy of the receipt's own,
    // the form a signer writes; a receipt signed before proofs carried it has
    // none.
    let document_context = receipt.get("@context");
    let has_context = |item: &Value| {
        item.as_object()
            .and_then(|proof| proof.get("@context"))
            .is_some_and(|ctx| Some(ctx) != document_context)
    };
    let proof_carries_context = match receipt.get("proof") {
        Some(Value::Array(items)) => items.iter().any(has_context),
        Some(item) => has_context(item),
        None => false,
    };
    if proof_carries_context {
        return (false, None);
    }
    // The receipt's proofs must be the escrow's own assertions.
    if !proofs_bound(receipt) {
        return (false, None);
    }
    match hybrid::verify_record(receipt, escrow_public_key, rule) {
        Ok(true) => {}
        _ => return (false, None),
    }
    let subject = match receipt.get("credentialSubject").and_then(|s| s.as_object()) {
        Some(s) => s,
        None => return (false, None),
    };
    let has_digest = subject
        .get("committedDigest")
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.is_empty());
    let has_agent = subject.get("agent").is_some_and(|v| v.is_string());
    let has_deposited = subject
        .get("depositedAt")
        .and_then(|v| v.as_str())
        .is_some_and(|s| parse_protocol_time_ns(s).is_ok());
    if !has_digest || !has_agent || !has_deposited {
        return (false, None);
    }
    (true, Some(Value::Object(subject.clone())))
}

// ---------------------------------------------------------------------------
// Reasoned action credential: the executed action, carrying its commitment
// ---------------------------------------------------------------------------

/// Options for [`sign_reasoned_action`].
#[derive(Debug, Clone, Default)]
pub struct SignReasonedActionOptions {
    /// If false, publish only the digest (private reasoning); reveal anchors out
    /// of band at audit time. Defaults to true.
    pub include_reasoning: bool,
    /// Attach an escrow receipt proving the commitment was fixed before this
    /// action.
    pub escrow_receipt: Option<Value>,
    /// The moment the intent was sealed. Read by the intent recheck. When escrow
    /// is used this SHOULD equal the receipt's `depositedAt`; without escrow the
    /// signer stamps it. Absent by default (backward compatible).
    pub sealed_at: Option<String>,
    /// The proof's `created`: the time of signing, as the reference stamps
    /// it. None keeps `valid_from` (this call reads no clock; the JSON entry
    /// gives the host clock).
    pub created: Option<String>,
}

impl SignReasonedActionOptions {
    pub fn new() -> Self {
        Self {
            include_reasoning: true,
            escrow_receipt: None,
            sealed_at: None,
            created: None,
        }
    }
}

/// Issue a `ReasonedActionCredential`: the action bound to its justification.
/// `valid_from` is the execution time and also the proof `created`. The
/// justification's `intent` must be `intent`, or this is an error whose
/// message names `justification_intent_mismatch`.
#[allow(clippy::too_many_arguments)]
pub fn sign_reasoned_action(
    seed: &[u8],
    mldsa: Option<&MlDsaKeyPair>,
    issuer_did: &str,
    verification_method: &str,
    intent: &Value,
    justification: &Value,
    valid_from: &str,
    credential_id: &str,
    opts: &SignReasonedActionOptions,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); intent, justification, opts);
    sign_reasoned_action_with(
        Some(seed),
        issuer_did,
        verification_method,
        intent,
        justification,
        valid_from,
        credential_id,
        opts,
        mldsa,
    )
}

/// [`sign_reasoned_action`] with the seed optional: without one the
/// credential comes back unsigned, for a host whose key lives elsewhere to
/// sign (proof `created` = `valid_from`, verificationMethod as given). With
/// `mldsa` the credential carries the agent's ML-DSA proof beside its
/// Ed25519 proof, as every SDK signs it by default.
#[allow(clippy::too_many_arguments)]
pub fn sign_reasoned_action_with(
    seed: Option<&[u8]>,
    issuer_did: &str,
    verification_method: &str,
    intent: &Value,
    justification: &Value,
    valid_from: &str,
    credential_id: &str,
    opts: &SignReasonedActionOptions,
    mldsa: Option<&MlDsaKeyPair>,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); intent, justification, opts);
    if !intent.is_object()
        || intent.get("action").and_then(|v| v.as_str()).is_none()
        || intent.get("target").and_then(|v| v.as_str()).is_none()
    {
        return Err(CoreError::Json(
            "intent must be an object with at least action and target".into(),
        ));
    }
    let digest = justification_digest(justification)?;
    if !is_for_action(justification, Some(intent)) {
        return Err(CoreError::Json(format!(
            "{REASON_JUSTIFICATION_INTENT_MISMATCH}: the justification is for another action; \
             build it with the same intent that is signed"
        )));
    }

    let mut commitment = Map::new();
    commitment.insert(
        "algorithm".into(),
        Value::String(JUSTIFICATION_ALGORITHM.into()),
    );
    commitment.insert("digest".into(), Value::String(digest));

    let mut jblock = Map::new();
    jblock.insert("commitment".into(), Value::Object(commitment));
    if let Some(sealed) = &opts.sealed_at {
        jblock.insert("sealedAt".into(), Value::String(sealed.clone()));
    }
    if let Some(level) = justification.get("commitmentLevel") {
        jblock.insert("commitmentLevel".into(), level.clone());
    }
    if let Some(receipt) = &opts.escrow_receipt {
        jblock.insert("escrowReceipt".into(), receipt.clone());
    }
    if opts.include_reasoning {
        let anchors = justification
            .get("evidenceAnchors")
            .cloned()
            .unwrap_or_else(|| Value::Array(Vec::new()));
        jblock.insert("evidenceAnchors".into(), anchors);
    }

    let mut subject = Map::new();
    subject.insert("intent".into(), intent.clone());
    subject.insert("justification".into(), Value::Object(jblock));

    let mut credential = Map::new();
    credential.insert(
        "@context".into(),
        Value::Array(vec![
            Value::String(VC_CONTEXT_V2.into()),
            Value::String(VOUCH_CONTEXT_V1.into()),
        ]),
    );
    credential.insert(
        "type".into(),
        Value::Array(vec![
            Value::String("VerifiableCredential".into()),
            Value::String(REASONED_ACTION_TYPE.into()),
        ]),
    );
    credential.insert("id".into(), Value::String(credential_id.to_string()));
    credential.insert("issuer".into(), Value::String(issuer_did.to_string()));
    credential.insert("validFrom".into(), Value::String(valid_from.to_string()));
    credential.insert("credentialSubject".into(), Value::Object(subject));

    let mut credential = Value::Object(credential);
    let created = opts.created.as_deref().unwrap_or(valid_from);
    attach_proof(&mut credential, seed, verification_method, created, mldsa)?;
    Ok(credential)
}

fn time_of(v: Option<&Value>) -> core::result::Result<i128, ()> {
    match v.and_then(|v| v.as_str()) {
        Some(s) => parse_protocol_time_ns(s).map_err(|_| ()),
        None => Err(()),
    }
}

/// The checks of [`check_reasoned_action_at`]; `clock` is the verifier's
/// `(now, skew)` in nanoseconds, or `None` to skip the clock comparisons.
/// The answer of [`check_reasoned_action`] for a credential the host could
/// not hand over as it is (a value with no JSON form): not a reasoned action
/// when its type says so, else `invalid_proof`, the reference's answer when it
/// cannot compute the signing input. No signature is checked over the copy.
pub fn check_unreadable_reasoned_action(credential: &Value) -> String {
    crate::nesting::deep_guard!(crate::nesting::TOO_DEEP.into(); credential);
    if !type_list(credential)
        .iter()
        .any(|t| t == REASONED_ACTION_TYPE)
    {
        return REASON_NOT_REASONED_ACTION.into();
    }
    REASON_INVALID_PROOF.into()
}

/// The post-quantum rule a reasoned-action check applies to the agent's
/// credential and to its escrow receipt: both need their ML-DSA proof by
/// default. A key given here is the signer's ML-DSA public key (raw), and
/// its proof is then required even with `require_post_quantum` off.
#[derive(Debug, Clone, Copy)]
pub struct ReasonedActionRule<'a> {
    pub require_post_quantum: bool,
    /// The agent's ML-DSA public key.
    pub mldsa_public: Option<&'a [u8]>,
    /// The escrow's ML-DSA public key.
    pub escrow_mldsa_public: Option<&'a [u8]>,
}

impl Default for ReasonedActionRule<'_> {
    fn default() -> Self {
        ReasonedActionRule {
            require_post_quantum: true,
            mldsa_public: None,
            escrow_mldsa_public: None,
        }
    }
}

impl<'a> ReasonedActionRule<'a> {
    fn agent(&self) -> RecordRule<'a> {
        RecordRule {
            require_post_quantum: self.require_post_quantum,
            mldsa_public: self.mldsa_public,
        }
    }

    fn escrow(&self) -> RecordRule<'a> {
        RecordRule {
            require_post_quantum: self.require_post_quantum,
            mldsa_public: self.escrow_mldsa_public,
        }
    }
}

fn check_reasoned_action_inner(
    credential: &Value,
    public_key: &[u8],
    escrow_public_key: Option<&[u8]>,
    require_escrow: bool,
    clock: Option<(i128, i128)>,
    rule: ReasonedActionRule<'_>,
) -> Option<String> {
    if !type_list(credential)
        .iter()
        .any(|t| t == REASONED_ACTION_TYPE)
    {
        return Some(REASON_NOT_REASONED_ACTION.into());
    }
    if !proofs_bound(credential) {
        return Some(REASON_INVALID_PROOF.into());
    }
    match hybrid::verify_record(credential, public_key, rule.agent()) {
        Ok(true) => {}
        _ => return Some(REASON_INVALID_PROOF.into()),
    }

    let jblock = credential
        .get("credentialSubject")
        .and_then(|s| s.get("justification"))
        .filter(|j| j.is_object());
    let Some(jblock) = jblock else {
        return Some(REASON_MISSING_COMMITMENT.into());
    };
    let commitment_digest = jblock
        .get("commitment")
        .and_then(|c| c.get("digest"))
        .and_then(|d| d.as_str());
    let commitment_digest = match commitment_digest {
        Some(d) if !d.is_empty() => d,
        _ => return Some(REASON_MISSING_COMMITMENT.into()),
    };

    let Ok(executed) = time_of(credential.get("validFrom")) else {
        return Some(REASON_MALFORMED_TIME.into());
    };
    let sealed = match jblock.get("sealedAt") {
        None => None,
        Some(v) => match time_of(Some(v)) {
            Ok(t) => Some(t),
            Err(()) => return Some(REASON_MALFORMED_TIME.into()),
        },
    };
    if let Some(t) = sealed {
        if t > executed {
            return Some(REASON_SEAL_AFTER_EXECUTION.into());
        }
        if let Some((now, skew)) = clock {
            if t > now + skew {
                return Some(REASON_SEAL_IN_FUTURE.into());
            }
        }
    }

    let receipt = match jblock.get("escrowReceipt") {
        None => {
            return if require_escrow {
                Some(REASON_MISSING_ESCROW.into())
            } else {
                None
            };
        }
        Some(r) => r,
    };
    let escrow_key = match escrow_public_key {
        Some(k) => k,
        None => return Some(REASON_ESCROW_INVALID.into()),
    };
    let (ok, rsubject) = verify_escrow_receipt_with(receipt, escrow_key, rule.escrow());
    let Some(rsubject) = rsubject.filter(|_| ok) else {
        return Some(REASON_ESCROW_INVALID.into());
    };
    // The receipt must witness THIS agent's commitment.
    if rsubject.get("agent").and_then(|v| v.as_str()) != crate::credentials::issuer_did(credential)
    {
        return Some(REASON_ESCROW_AGENT_MISMATCH.into());
    }
    if rsubject.get("committedDigest").and_then(|v| v.as_str()) != Some(commitment_digest) {
        return Some(REASON_ESCROW_DIGEST_MISMATCH.into());
    }
    let Ok(deposited) = time_of(rsubject.get("depositedAt")) else {
        return Some(REASON_ESCROW_INVALID.into());
    };
    if let Some(t) = sealed {
        if t > deposited {
            return Some(REASON_SEAL_AFTER_DEPOSIT.into());
        }
    }
    if deposited > executed {
        return Some(REASON_ESCROW_AFTER_EXECUTION.into());
    }
    if let Some((now, skew)) = clock {
        if deposited > now + skew {
            return Some(REASON_SEAL_IN_FUTURE.into());
        }
    }
    None
}

/// Verify a reasoned-action credential. Returns `None` on success or a
/// structured reason string on failure. Checks, in order:
///
/// 1. The type, and the agent's proof (proofPurpose "assertionMethod", a key
///    of the issuer's DID, valid under `public_key`): `invalid_proof`.
/// 2. A commitment digest (`missing_commitment`); `validFrom` and any
///    `sealedAt` follow the time grammar (`malformed_time`).
/// 3. `sealedAt`, when present, is no later than `validFrom`
///    (`seal_after_execution`).
/// 4. With an escrow receipt: it verifies under `escrow_public_key`
///    (`escrow_receipt_invalid`), names this credential's issuer as its agent
///    (`escrow_agent_mismatch`) and its commitment (`escrow_digest_mismatch`);
///    `sealedAt <= depositedAt` (`seal_after_deposit`) and `depositedAt <=
///    validFrom` (`escrow_after_execution`).
///
/// This form has no clock; [`check_reasoned_action_at`] also refuses a seal
/// later than the verifier's `now` plus skew (`seal_in_future`).
///
/// The credential and its receipt need their ML-DSA proofs (the 5.0
/// default): a credential with the Ed25519 proof alone is `invalid_proof`,
/// a receipt with it alone `escrow_receipt_invalid`.
/// [`check_reasoned_action_with`] takes the ML-DSA keys and the opt-out.
pub fn check_reasoned_action(
    credential: &Value,
    public_key: &[u8],
    escrow_public_key: Option<&[u8]>,
    require_escrow: bool,
) -> Option<String> {
    crate::nesting::deep_guard!(Some(crate::nesting::TOO_DEEP.into()); credential);
    check_reasoned_action_inner(
        credential,
        public_key,
        escrow_public_key,
        require_escrow,
        None,
        ReasonedActionRule::default(),
    )
}

/// [`check_reasoned_action`] under `rule`, with the verifier's clock when
/// `now_iso` is given (as [`check_reasoned_action_at`]).
pub fn check_reasoned_action_with(
    credential: &Value,
    public_key: &[u8],
    escrow_public_key: Option<&[u8]>,
    require_escrow: bool,
    now: Option<(&str, i64)>,
    rule: ReasonedActionRule<'_>,
) -> Result<Option<String>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential);
    let clock = match now {
        None => None,
        Some((now_iso, clock_skew_seconds)) => {
            let skew = check_clock_skew(clock_skew_seconds)?;
            Some((parse_protocol_time_ns(now_iso)?, skew))
        }
    };
    Ok(check_reasoned_action_inner(
        credential,
        public_key,
        escrow_public_key,
        require_escrow,
        clock,
        rule,
    ))
}

/// [`check_reasoned_action`] with the verifier's clock: a `sealedAt` or a
/// `depositedAt` later than `now_iso` plus the skew is refused
/// (`seal_in_future`). Errors on a malformed `now_iso` or a skew outside
/// 0..120 seconds (a caller error, not a verdict).
pub fn check_reasoned_action_at(
    credential: &Value,
    public_key: &[u8],
    escrow_public_key: Option<&[u8]>,
    require_escrow: bool,
    now_iso: &str,
    clock_skew_seconds: i64,
) -> Result<Option<String>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential);
    check_reasoned_action_with(
        credential,
        public_key,
        escrow_public_key,
        require_escrow,
        Some((now_iso, clock_skew_seconds)),
        ReasonedActionRule::default(),
    )
}

/// Convenience wrapper over [`check_reasoned_action`] returning
/// `(ok, credentialSubject)`.
pub fn verify_reasoned_action(
    credential: &Value,
    public_key: &[u8],
    escrow_public_key: Option<&[u8]>,
    require_escrow: bool,
) -> (bool, Option<Value>) {
    crate::nesting::deep_guard!((false, None); credential);
    if check_reasoned_action(credential, public_key, escrow_public_key, require_escrow).is_some() {
        return (false, None);
    }
    (true, credential.get("credentialSubject").cloned())
}

/// Check a revealed justification against a verified credential's commitment: the
/// justification must recompute to the committed digest, it must be for the
/// action in the credential (`justification_intent_mismatch`), and every anchor
/// must resolve (via `resolver`) to an artifact whose hash matches. Returns
/// `(true, None)` on success, else `(false, Some(reason))`.
pub fn verify_justification<F>(
    presented_justification: &Value,
    credential_subject: &Value,
    resolver: F,
) -> (bool, Option<String>)
where
    F: Fn(&str) -> Option<Value>,
{
    crate::nesting::deep_guard!((false, Some(crate::nesting::TOO_DEEP.into())); presented_justification, credential_subject);
    let committed = credential_subject
        .get("justification")
        .and_then(|j| j.get("commitment"))
        .and_then(|c| c.get("digest"))
        .and_then(|d| d.as_str());
    let committed = match committed {
        Some(d) if !d.is_empty() => d,
        _ => return (false, Some(REASON_MISSING_COMMITMENT.into())),
    };

    match justification_digest(presented_justification) {
        Ok(d) if d == committed => {}
        _ => return (false, Some(REASON_JUSTIFICATION_DIGEST_MISMATCH.into())),
    }
    if !is_for_action(presented_justification, credential_subject.get("intent")) {
        return (false, Some(REASON_JUSTIFICATION_INTENT_MISMATCH.into()));
    }

    let anchors = presented_justification
        .get("evidenceAnchors")
        .and_then(|a| a.as_array());
    let anchors = match anchors {
        Some(a) if !a.is_empty() => a,
        _ => return (false, Some(REASON_UNANCHORED_CLAIM.into())),
    };
    for anchor in anchors {
        let reference = anchor.get("ref").and_then(|v| v.as_str());
        let artifact = reference.and_then(&resolver);
        let artifact = match artifact {
            Some(a) => a,
            None => return (false, Some(REASON_EVIDENCE_UNRESOLVED.into())),
        };
        let expected = anchor.get("evidenceHash").and_then(|v| v.as_str());
        match artifact_digest(&artifact) {
            Ok(actual) if Some(actual.as_str()) == expected => {}
            _ => return (false, Some(REASON_EVIDENCE_HASH_MISMATCH.into())),
        }
    }
    (true, None)
}

// ---------------------------------------------------------------------------
// Intent recheck: bind seal freshness to the action, not the interval alone
// ---------------------------------------------------------------------------

/// Where an action's execution time falls relative to the current pulse window
/// `[last_pulse, last_pulse + interval)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PulseWindow {
    /// Execution is inside the current window (a pulse is not yet due).
    pub in_window: bool,
    /// Execution is in the gap past the window's end (the next pulse is overdue).
    pub in_gap: bool,
    /// Seconds from `last_pulse` to execution (negative if execution precedes it).
    pub seconds_into_window: i64,
}

/// Classify an action's execution time against the pulse schedule. `last_pulse`
/// is the issue time of the most recent heartbeat; `interval_seconds` is the
/// heartbeat period.
pub fn pulse_window(
    last_pulse: &str,
    interval_seconds: i64,
    exec_time: &str,
) -> Result<PulseWindow> {
    let pulse = parse_protocol_time_ns(last_pulse)?;
    let exec = parse_protocol_time_ns(exec_time)?;
    let delta = exec - pulse;
    let interval = seconds_to_ns(interval_seconds);
    let in_window = delta >= 0 && delta < interval;
    Ok(PulseWindow {
        in_window,
        in_gap: delta >= interval,
        seconds_into_window: delta.div_euclid(1_000_000_000) as i64,
    })
}

/// The freshness requirement a consequence tier imposes on an intent seal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreshnessRequirement {
    /// The seal must post-date the last pulse boundary (be sealed in the current
    /// window), not merely predate execution.
    pub require_fresh_seal: bool,
    /// The seal must be at most this many seconds older than execution. `i64::MAX`
    /// means no age bound.
    pub max_age_seconds: i64,
    /// A caller's own age limit when it is not a whole number of seconds
    /// (a fraction, a negative number, a number past i64): it replaces
    /// `max_age_seconds`.
    pub max_age: Option<MaxAge>,
}

/// An age limit as a caller wrote it: the limit in nanoseconds the elapsed
/// time is compared with (the floor of the reference's `max_age * 1e9`, which
/// compares the same for a whole number of nanoseconds), and its text for the
/// refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaxAge {
    pub limit_ns: i128,
    pub text: String,
}

impl FreshnessRequirement {
    pub const NONE: FreshnessRequirement = FreshnessRequirement {
        require_fresh_seal: false,
        max_age_seconds: i64::MAX,
        max_age: None,
    };
}

/// Consequence tiers, aligned with PAD-017 commitment levels (0..4) and the
/// trust-entropy stakes bands. Higher tiers demand a fresher seal.
pub const TIER_ROUTINE: i64 = 0;
pub const TIER_LOW: i64 = 1;
pub const TIER_MEDIUM: i64 = 2;
pub const TIER_HIGH: i64 = 3;
pub const TIER_CRITICAL: i64 = 4;

/// The intent-freshness policy a verifier applies when its deployment sets
/// none: routine/low/medium tiers inherit the last pulse's assurance; high and
/// critical tiers require a seal made after the last pulse boundary. A max
/// age is opt-in: none applies unless the deployment sets one (for example
/// [`reference_requirement`], or the guard policy's `intentSealMaxAge`).
pub fn default_requirement(tier: i64) -> FreshnessRequirement {
    if tier >= TIER_HIGH {
        FreshnessRequirement {
            require_fresh_seal: true,
            ..FreshnessRequirement::NONE
        }
    } else {
        FreshnessRequirement::NONE
    }
}

/// Reference max ages a deployment may choose explicitly (never applied
/// unless asked for): high tier 300 seconds, critical tier 60 seconds, each
/// with a seal made after the last pulse boundary; lower tiers none.
pub fn reference_requirement(tier: i64) -> FreshnessRequirement {
    match tier {
        t if t >= TIER_CRITICAL => FreshnessRequirement {
            require_fresh_seal: true,
            max_age_seconds: 60,
            max_age: None,
        },
        TIER_HIGH => FreshnessRequirement {
            require_fresh_seal: true,
            max_age_seconds: 300,
            max_age: None,
        },
        _ => FreshnessRequirement::NONE,
    }
}

/// Read the seal timestamp from a reasoned-action credential: the attached
/// escrow receipt's `depositedAt` when there is a receipt (a neutral witness),
/// else the justification's own `sealedAt`.
///
/// This reads the receipt without verifying it; [`recheck_intent_freshness`]
/// verifies the receipt first and is what a verifier should call.
pub fn seal_timestamp(credential: &Value) -> Option<String> {
    crate::nesting::deep_guard!(None; credential);
    let jblock = credential
        .get("credentialSubject")
        .and_then(|s| s.get("justification"))?;
    // A receipt (an object) decides: its depositedAt, or nothing when it
    // carries none, never the agent's own sealedAt.
    if let Some(receipt) = jblock.get("escrowReceipt").filter(|r| r.is_object()) {
        return receipt
            .get("credentialSubject")
            .and_then(|s| s.get("depositedAt"))
            .and_then(|v| v.as_str())
            .filter(|d| !d.is_empty())
            .map(str::to_string);
    }
    jblock
        .get("sealedAt")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
}

/// The core intent-recheck rule. Given a seal time, the action's execution time,
/// the last pulse boundary, and a tier's freshness requirement, return `None` if
/// the seal is fresh enough, else a stable reason string.
///
/// - `intent_seal_stale:sealed_at=<t>,last_pulse=<t>`: a pulse boundary elapsed
///   between sealing and execution; the action inherited a prior pulse's
///   assurance. This is the timing-the-gap case.
/// - `intent_seal_expired:sealed_at=<t>,max_age=<n>s`: the seal is within the
///   current window but older than the tier's max age.
///
/// This compares the timestamps it is given; it does not know the verifier's
/// clock or verify an escrow receipt. [`recheck_intent_freshness`] does both.
pub fn check_seal_freshness(
    sealed_at: &str,
    exec_time: &str,
    last_pulse: &str,
    requirement: FreshnessRequirement,
) -> Result<Option<String>> {
    if !requirement.require_fresh_seal {
        return Ok(None);
    }
    let sealed = parse_protocol_time_ns(sealed_at)?;
    let exec = parse_protocol_time_ns(exec_time)?;
    let pulse = parse_protocol_time_ns(last_pulse)?;
    if sealed < pulse {
        return Ok(Some(format!(
            "{REASON_INTENT_SEAL_STALE}:sealed_at={sealed_at},last_pulse={last_pulse}"
        )));
    }
    if let Some(limit) = &requirement.max_age {
        if exec - sealed > limit.limit_ns {
            return Ok(Some(format!(
                "{REASON_INTENT_SEAL_EXPIRED}:sealed_at={sealed_at},max_age={}s",
                limit.text
            )));
        }
        return Ok(None);
    }
    if requirement.max_age_seconds != i64::MAX
        && exec - sealed > seconds_to_ns(requirement.max_age_seconds)
    {
        return Ok(Some(format!(
            "{REASON_INTENT_SEAL_EXPIRED}:sealed_at={sealed_at},max_age={}s",
            requirement.max_age_seconds
        )));
    }
    Ok(None)
}

/// Verify intent freshness for a reasoned-action credential at a given tier,
/// without an escrow key or a clock. A tier that requires a fresh seal needs a
/// verified escrow receipt, which this form cannot check, so it refuses
/// (`intent_seal_missing:tier=<n>` with no receipt, else
/// `escrow_receipt_invalid`); a tier with no requirement returns `None`. A
/// verifier calls [`recheck_intent_freshness`].
pub fn verify_intent_freshness(
    credential: &Value,
    tier: i64,
    last_pulse: &str,
    requirement: FreshnessRequirement,
) -> Result<Option<String>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential);
    if !requirement.require_fresh_seal {
        return Ok(None);
    }
    parse_protocol_time_ns(last_pulse)?;
    let receipt = credential
        .get("credentialSubject")
        .and_then(|s| s.get("justification"))
        .and_then(|j| j.get("escrowReceipt"));
    Ok(Some(match receipt {
        None => format!("{REASON_INTENT_SEAL_MISSING}:tier={tier}"),
        Some(_) => REASON_ESCROW_INVALID.to_string(),
    }))
}

/// The intent recheck a verifier runs at a consequence tier. A tier that
/// requires a fresh seal (high and critical in the reference policy) requires
/// an escrow receipt, because the agent's own `sealedAt` is only its word; the
/// seal time is the receipt's VERIFIED `depositedAt`. Checks, in order (the
/// first failure is returned):
///
/// 1. No escrow receipt: `intent_seal_missing:tier=<n>`.
/// 2. The receipt does not verify under `escrow_public_key`:
///    `escrow_receipt_invalid`; it names another agent than the credential's
///    issuer: `escrow_agent_mismatch`; it commits to another digest:
///    `escrow_digest_mismatch`.
/// 3. `validFrom` or `sealedAt` is malformed: `malformed_time`.
/// 4. `sealedAt` is later than `depositedAt`: `seal_after_deposit`;
///    `depositedAt` is later than `validFrom`: `escrow_after_execution`.
/// 5. `depositedAt` is later than `now` + skew:
///    `intent_seal_future:sealed_at=<depositedAt>`.
/// 6. `validFrom` (the execution time) is not within `now` +/- skew:
///    `intent_execution_not_current:valid_from=<validFrom>`.
/// 7. [`check_seal_freshness`] with `depositedAt` as the seal time
///    (`intent_seal_stale` / `intent_seal_expired`).
///
/// This checks the escrow receipt's signature, not the agent's own proof: run
/// [`check_reasoned_action_at`] for that. Returns `None` when accepted (or the
/// tier imposes no requirement). Errors on a malformed `now`, `last_pulse` or a
/// skew outside 0..120 seconds.
#[allow(clippy::too_many_arguments)]
pub fn recheck_intent_freshness(
    credential: &Value,
    tier: i64,
    last_pulse: &str,
    requirement: FreshnessRequirement,
    now_iso: &str,
    clock_skew_seconds: i64,
    escrow_public_key: Option<&[u8]>,
) -> Result<Option<String>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential);
    recheck_intent_freshness_with(
        credential,
        tier,
        last_pulse,
        requirement,
        now_iso,
        clock_skew_seconds,
        escrow_public_key,
        false,
        RecordRule::default(),
    )
}

/// [`recheck_intent_freshness`] for a host whose receipt had no JSON form
/// (`receipt_unreadable`): the host sends the credential with those values
/// as null, and the receipt never verifies (`escrow_receipt_invalid` at its
/// step); its signature is never checked over the changed copy. `escrow_rule`
/// is the post-quantum rule for the receipt ([`verify_escrow_receipt_with`]).
#[allow(clippy::too_many_arguments)]
pub fn recheck_intent_freshness_with(
    credential: &Value,
    tier: i64,
    last_pulse: &str,
    requirement: FreshnessRequirement,
    now_iso: &str,
    clock_skew_seconds: i64,
    escrow_public_key: Option<&[u8]>,
    receipt_unreadable: bool,
    escrow_rule: RecordRule<'_>,
) -> Result<Option<String>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential);
    if !requirement.require_fresh_seal {
        return Ok(None);
    }
    let skew = check_clock_skew(clock_skew_seconds)?;
    let now = parse_protocol_time_ns(now_iso)?;
    parse_protocol_time_ns(last_pulse)?;

    let jblock = credential
        .get("credentialSubject")
        .and_then(|s| s.get("justification"))
        .filter(|j| j.is_object());
    let Some(receipt) = jblock.and_then(|j| j.get("escrowReceipt")) else {
        return Ok(Some(format!("{REASON_INTENT_SEAL_MISSING}:tier={tier}")));
    };
    let (ok, rsubject) = match escrow_public_key {
        Some(_) if receipt_unreadable => (false, None),
        Some(k) => verify_escrow_receipt_with(receipt, k, escrow_rule),
        None => (false, None),
    };
    let Some(rsubject) = rsubject.filter(|_| ok) else {
        return Ok(Some(REASON_ESCROW_INVALID.into()));
    };
    if rsubject.get("agent").and_then(|v| v.as_str()) != crate::credentials::issuer_did(credential)
    {
        return Ok(Some(REASON_ESCROW_AGENT_MISMATCH.into()));
    }
    let digest = jblock
        .and_then(|j| j.get("commitment"))
        .and_then(|c| c.get("digest"))
        .and_then(|d| d.as_str())
        .filter(|d| !d.is_empty());
    if digest.is_none() || rsubject.get("committedDigest").and_then(|v| v.as_str()) != digest {
        return Ok(Some(REASON_ESCROW_DIGEST_MISMATCH.into()));
    }

    let exec_str = credential
        .get("validFrom")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let deposited_str = rsubject
        .get("depositedAt")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let (Ok(executed), Ok(deposited)) = (
        time_of(credential.get("validFrom")),
        time_of(rsubject.get("depositedAt")),
    ) else {
        return Ok(Some(REASON_MALFORMED_TIME.into()));
    };
    let sealed = match jblock.and_then(|j| j.get("sealedAt")) {
        None => None,
        Some(v) => match time_of(Some(v)) {
            Ok(t) => Some(t),
            Err(()) => return Ok(Some(REASON_MALFORMED_TIME.into())),
        },
    };
    if sealed.is_some_and(|t| t > deposited) {
        return Ok(Some(REASON_SEAL_AFTER_DEPOSIT.into()));
    }
    if deposited > executed {
        return Ok(Some(REASON_ESCROW_AFTER_EXECUTION.into()));
    }
    if deposited > now + skew {
        return Ok(Some(format!(
            "{REASON_INTENT_SEAL_FUTURE}:sealed_at={deposited_str}"
        )));
    }
    if (executed - now).abs() > skew {
        return Ok(Some(format!(
            "{REASON_INTENT_EXECUTION_NOT_CURRENT}:valid_from={exec_str}"
        )));
    }
    check_seal_freshness(&deposited_str, exec_str, last_pulse, requirement)
}

/// Execution-time reseal helper: seal the intent right now and issue a fresh
/// `ReasonedActionCredential` whose `sealedAt` and `validFrom` are both `now`, so
/// a sensitive action carries a seal made in the current pulse window. Reuses
/// [`build_justification`] and [`sign_reasoned_action`]; no new cryptography.
#[allow(clippy::too_many_arguments)]
pub fn reseal_intent(
    seed: &[u8],
    issuer_did: &str,
    verification_method: &str,
    intent: &Value,
    anchors: &[Value],
    commitment_level: Option<i64>,
    now: &str,
    credential_id: &str,
    include_reasoning: bool,
    mldsa: Option<&MlDsaKeyPair>,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); intent, anchors);
    reseal_intent_with(
        Some(seed),
        issuer_did,
        verification_method,
        intent,
        anchors,
        commitment_level,
        now,
        credential_id,
        include_reasoning,
        None,
        mldsa,
    )
}

/// [`reseal_intent`] with the seed optional (unsigned without one) and the
/// proof's `created`, the time of signing (None keeps `now`).
#[allow(clippy::too_many_arguments)]
pub fn reseal_intent_with(
    seed: Option<&[u8]>,
    issuer_did: &str,
    verification_method: &str,
    intent: &Value,
    anchors: &[Value],
    commitment_level: Option<i64>,
    now: &str,
    credential_id: &str,
    include_reasoning: bool,
    created: Option<&str>,
    mldsa: Option<&MlDsaKeyPair>,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); intent, anchors);
    let justification = build_justification(intent, anchors, commitment_level)?;
    let opts = SignReasonedActionOptions {
        include_reasoning,
        escrow_receipt: None,
        sealed_at: Some(now.to_string()),
        created: created.map(str::to_string),
    };
    sign_reasoned_action_with(
        seed,
        issuer_did,
        verification_method,
        intent,
        &justification,
        now,
        credential_id,
        &opts,
        mldsa,
    )
}

// What the no_std depth guard checks in the JSON these types carry.
crate::nesting::nested_fields!(SignReasonedActionOptions; escrow_receipt);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::Ed25519KeyPair;
    use serde_json::json;

    fn seed() -> [u8; 32] {
        [7u8; 32]
    }

    /// The opt-out: records signed with the Ed25519 key alone, as these
    /// tests sign them. The 5.0 default is checked in the tests below them.
    const CLASSIC: ReasonedActionRule<'static> = ReasonedActionRule {
        require_post_quantum: false,
        mldsa_public: None,
        escrow_mldsa_public: None,
    };

    fn check_classic(
        credential: &Value,
        key: &[u8],
        escrow: Option<&[u8]>,
        require_escrow: bool,
    ) -> Option<String> {
        check_reasoned_action_with(credential, key, escrow, require_escrow, None, CLASSIC).unwrap()
    }

    fn check_classic_at(
        credential: &Value,
        key: &[u8],
        escrow: Option<&[u8]>,
        require_escrow: bool,
        now: &str,
        skew: i64,
    ) -> Result<Option<String>> {
        check_reasoned_action_with(
            credential,
            key,
            escrow,
            require_escrow,
            Some((now, skew)),
            CLASSIC,
        )
    }

    fn receipt_classic(receipt: &Value, key: &[u8]) -> (bool, Option<Value>) {
        verify_escrow_receipt_with(receipt, key, CLASSIC.escrow())
    }

    #[allow(clippy::too_many_arguments)]
    fn recheck_classic(
        credential: &Value,
        tier: i64,
        last_pulse: &str,
        requirement: FreshnessRequirement,
        now: &str,
        skew: i64,
        escrow: Option<&[u8]>,
    ) -> Result<Option<String>> {
        recheck_intent_freshness_with(
            credential,
            tier,
            last_pulse,
            requirement,
            now,
            skew,
            escrow,
            false,
            CLASSIC.escrow(),
        )
    }

    fn pubkey() -> [u8; 32] {
        Ed25519KeyPair::from_seed_slice(&seed())
            .unwrap()
            .public_key()
    }

    fn sample_intent() -> Value {
        json!({"action": "transfer_funds", "target": "account:9911", "resource": "https://bank.example/v1/xfer"})
    }

    #[test]
    fn a_justification_for_another_action_is_refused() {
        let justification = sample_justification();
        let digest = justification_digest(&justification).unwrap();
        let subject = |intent: Value| json!({"intent": intent, "justification": {"commitment": {"digest": digest}}});
        let artifact = json!({"text": "please move $500 to savings"});
        let resolve = |_: &str| Some(artifact.clone());
        assert_eq!(
            verify_justification(&justification, &subject(sample_intent()), resolve),
            (true, None)
        );
        let mut other = sample_intent();
        other["target"] = json!("account:0001");
        for taken in [other, json!(null), json!("transfer_funds")] {
            assert_eq!(
                verify_justification(&justification, &subject(taken), resolve),
                (false, Some(REASON_JUSTIFICATION_INTENT_MISMATCH.into()))
            );
        }
    }

    fn sample_justification() -> Value {
        let anchor = evidence_anchor(
            "user approved the transfer",
            "urn:msg:42",
            Some(&json!({"text": "please move $500 to savings"})),
            None,
            "user_message",
        )
        .unwrap();
        build_justification(&sample_intent(), &[anchor], Some(TIER_HIGH)).unwrap()
    }

    #[test]
    fn a_seal_max_age_applies_only_when_asked_for() {
        assert_eq!(
            default_requirement(TIER_ROUTINE),
            FreshnessRequirement::NONE
        );
        for tier in [TIER_HIGH, TIER_CRITICAL] {
            let d = default_requirement(tier);
            assert!(d.require_fresh_seal);
            assert_eq!(d.max_age_seconds, i64::MAX);
            assert!(d.max_age.is_none());
        }
        assert_eq!(reference_requirement(TIER_HIGH).max_age_seconds, 300);
        assert_eq!(reference_requirement(TIER_CRITICAL).max_age_seconds, 60);
    }

    #[test]
    fn justification_digest_is_multibase_b64url() {
        let d = justification_digest(&sample_justification()).unwrap();
        assert!(d.starts_with('u'));
    }

    #[test]
    fn sign_then_verify_reasoned_action() {
        let cred = sign_reasoned_action(
            &seed(),
            None,
            "did:web:agent.example",
            "did:web:agent.example#key-1",
            &sample_intent(),
            &sample_justification(),
            "2026-08-02T10:00:00Z",
            "urn:uuid:11111111-1111-1111-1111-111111111111",
            &SignReasonedActionOptions::new(),
        )
        .unwrap();
        assert!(check_classic(&cred, &pubkey(), None, false).is_none());
        assert_eq!(
            check_classic(&cred, &pubkey(), None, true),
            Some(REASON_MISSING_ESCROW.into())
        );
    }

    #[test]
    fn tampered_action_fails() {
        let mut cred = sign_reasoned_action(
            &seed(),
            None,
            "did:web:agent.example",
            "did:web:agent.example#key-1",
            &sample_intent(),
            &sample_justification(),
            "2026-08-02T10:00:00Z",
            "urn:uuid:11111111-1111-1111-1111-111111111111",
            &SignReasonedActionOptions::new(),
        )
        .unwrap();
        cred["credentialSubject"]["intent"]["action"] = json!("drain_account");
        assert_eq!(
            check_classic(&cred, &pubkey(), None, false),
            Some(REASON_INVALID_PROOF.into())
        );
    }

    #[test]
    fn pulse_window_classifies_window_and_gap() {
        // interval 60s, last pulse at 10:00:00.
        let w = pulse_window("2026-08-02T10:00:00Z", 60, "2026-08-02T10:00:30Z").unwrap();
        assert!(w.in_window && !w.in_gap);
        let g = pulse_window("2026-08-02T10:00:00Z", 60, "2026-08-02T10:02:00Z").unwrap();
        assert!(g.in_gap && !g.in_window);
    }

    // --- Intent recheck acceptance/rejection matrix ---

    fn reasoned_with_seal(sealed_at: &str, exec: &str, level: i64) -> Value {
        let anchor = evidence_anchor(
            "user approved",
            "urn:msg:42",
            Some(&json!({"text": "go"})),
            None,
            "user_message",
        )
        .unwrap();
        let just = build_justification(&sample_intent(), &[anchor], Some(level)).unwrap();
        let opts = SignReasonedActionOptions {
            include_reasoning: true,
            escrow_receipt: None,
            sealed_at: Some(sealed_at.to_string()),
            created: None,
        };
        sign_reasoned_action(
            &seed(),
            None,
            "did:web:agent.example",
            "did:web:agent.example#key-1",
            &sample_intent(),
            &just,
            exec,
            "urn:uuid:22222222-2222-2222-2222-222222222222",
            &opts,
        )
        .unwrap()
    }

    #[test]
    fn agent_seal_alone_does_not_meet_a_high_tier() {
        // High tier, sealed at 10:00:10 by the agent itself, no escrow receipt:
        // the agent's own word is not a witnessed seal.
        let cred = reasoned_with_seal("2026-08-02T10:00:10Z", "2026-08-02T10:00:20Z", TIER_HIGH);
        let r = recheck_classic(
            &cred,
            TIER_HIGH,
            "2026-08-02T10:00:00Z",
            reference_requirement(TIER_HIGH),
            "2026-08-02T10:00:20Z",
            30,
            Some(&pubkey()),
        )
        .unwrap();
        assert_eq!(
            r,
            Some(format!("{REASON_INTENT_SEAL_MISSING}:tier={TIER_HIGH}"))
        );
    }

    #[test]
    fn stale_seal_across_boundary_rejects() {
        // Sealed 09:59:50 (before the 10:00:00 pulse), executed at 10:00:20 in
        // the gap after the boundary: the timestamp rule refuses it.
        let r = check_seal_freshness(
            "2026-08-02T09:59:50Z",
            "2026-08-02T10:00:20Z",
            "2026-08-02T10:00:00Z",
            reference_requirement(TIER_HIGH),
        )
        .unwrap();
        assert_eq!(
            r,
            Some(
                "intent_seal_stale:sealed_at=2026-08-02T09:59:50Z,last_pulse=2026-08-02T10:00:00Z"
                    .into()
            )
        );
        assert_eq!(
            check_seal_freshness(
                "2026-08-02T10:00:10Z",
                "2026-08-02T10:00:20Z",
                "2026-08-02T10:00:00Z",
                reference_requirement(TIER_HIGH),
            )
            .unwrap(),
            None
        );
    }

    #[test]
    fn reseal_in_gap_is_a_valid_action() {
        // Even executing at 10:05:00, a reseal at 10:05:00 with a pulse boundary
        // advanced to 10:05:00 is fresh.
        let cred = reseal_intent(
            &seed(),
            "did:web:agent.example",
            "did:web:agent.example#key-1",
            &sample_intent(),
            &[evidence_anchor(
                "user approved",
                "urn:msg:42",
                Some(&json!({"text": "go"})),
                None,
                "user_message",
            )
            .unwrap()],
            Some(TIER_HIGH),
            "2026-08-02T10:05:00Z",
            "urn:uuid:33333333-3333-3333-3333-333333333333",
            true,
            None,
        )
        .unwrap();
        // The reseal itself is a valid action credential; a high tier still
        // needs an escrow receipt for the seal.
        assert!(check_classic(&cred, &pubkey(), None, false).is_none());
        let r = verify_intent_freshness(
            &cred,
            TIER_HIGH,
            "2026-08-02T10:05:00Z",
            reference_requirement(TIER_HIGH),
        )
        .unwrap();
        assert_eq!(
            r,
            Some(format!("{REASON_INTENT_SEAL_MISSING}:tier={TIER_HIGH}"))
        );
    }

    #[test]
    fn non_sensitive_tier_ignores_stale_seal() {
        // Same stale seal, but a routine tier does not require freshness.
        let cred = reasoned_with_seal("2026-08-02T09:59:50Z", "2026-08-02T10:00:20Z", TIER_ROUTINE);
        let r = verify_intent_freshness(
            &cred,
            TIER_ROUTINE,
            "2026-08-02T10:00:00Z",
            reference_requirement(TIER_ROUTINE),
        )
        .unwrap();
        assert_eq!(r, None);
    }

    #[test]
    fn sensitive_tier_without_seal_is_missing() {
        // A high-tier action with no seal timestamp at all.
        let cred = sign_reasoned_action(
            &seed(),
            None,
            "did:web:agent.example",
            "did:web:agent.example#key-1",
            &sample_intent(),
            &sample_justification(),
            "2026-08-02T10:00:20Z",
            "urn:uuid:44444444-4444-4444-4444-444444444444",
            &SignReasonedActionOptions::new(),
        )
        .unwrap();
        let r = verify_intent_freshness(
            &cred,
            TIER_HIGH,
            "2026-08-02T10:00:00Z",
            reference_requirement(TIER_HIGH),
        )
        .unwrap();
        assert_eq!(r, Some("intent_seal_missing:tier=3".into()));
    }

    #[test]
    fn escrow_roundtrip_and_seal_from_deposit() {
        let escrow_seed = [3u8; 32];
        let escrow_pub = Ed25519KeyPair::from_seed_slice(&escrow_seed)
            .unwrap()
            .public_key();
        let digest = justification_digest(&sample_justification()).unwrap();
        let receipt = build_escrow_receipt(
            &escrow_seed,
            None,
            "did:web:escrow.example",
            "did:web:escrow.example#key-1",
            "did:web:agent.example",
            &digest,
            "2026-08-02T10:00:05Z",
            "urn:uuid:55555555-5555-5555-5555-555555555555",
        )
        .unwrap();
        let (ok, _) = receipt_classic(&receipt, &escrow_pub);
        assert!(ok);

        // The escrow writes the receipt's @context into its proof. The same
        // signed receipt without it (the form written before proofs carried
        // it) still verifies.
        let context = receipt["@context"].clone();
        assert_eq!(receipt["proof"]["@context"], context);
        let mut older = receipt.clone();
        older["proof"].as_object_mut().unwrap().remove("@context");
        assert!(receipt_classic(&older, &escrow_pub).0);
        // A proof @context that is only the start of the receipt's passes
        // general Data Integrity verification, but the escrow receipt check
        // takes only an exact copy.
        let mut second = receipt.clone();
        {
            let proof = second["proof"].as_object_mut().unwrap();
            proof.remove("proofValue");
            proof.insert("@context".into(), json!([context[0].clone()]));
        }
        let unsigned = second["proof"].as_object().unwrap().clone();
        let input = crate::data_integrity::hash_data(&second, &unsigned).unwrap();
        let sig = Ed25519KeyPair::from_seed(&escrow_seed).sign(&input);
        second["proof"]["proofValue"] = json!(format!("z{}", bs58::encode(sig).into_string()));
        assert!(crate::data_integrity::verify_proof(&second, &escrow_pub).unwrap());
        assert_eq!(receipt_classic(&second, &escrow_pub), (false, None));
        let mut in_a_list = receipt.clone();
        let mut listed = in_a_list["proof"].clone();
        listed["@context"] = json!(["https://example.com/other"]);
        in_a_list["proof"] = Value::Array(vec![listed]);
        assert_eq!(receipt_classic(&in_a_list, &escrow_pub), (false, None));

        let opts = SignReasonedActionOptions {
            include_reasoning: true,
            escrow_receipt: Some(receipt),
            sealed_at: None,
            created: None,
        };
        let cred = sign_reasoned_action(
            &seed(),
            None,
            "did:web:agent.example",
            "did:web:agent.example#key-1",
            &sample_intent(),
            &sample_justification(),
            "2026-08-02T10:00:20Z",
            "urn:uuid:66666666-6666-6666-6666-666666666666",
            &opts,
        )
        .unwrap();
        // Seal timestamp falls back to the escrow depositedAt.
        assert_eq!(
            seal_timestamp(&cred).as_deref(),
            Some("2026-08-02T10:00:05Z")
        );
        assert!(check_classic(&cred, &pubkey(), Some(&escrow_pub), true).is_none());
    }

    // --- Recheck against a verified escrow receipt and the verifier's clock ---

    fn escrow_seed() -> [u8; 32] {
        [9u8; 32]
    }

    fn escrow_pub() -> [u8; 32] {
        Ed25519KeyPair::from_seed(&escrow_seed()).public_key()
    }

    /// A critical-tier action executed at `exec`, carrying an escrow receipt
    /// deposited at `deposited` for `agent`, and (optionally) the agent's own
    /// `sealedAt`.
    fn escrowed(agent: &str, deposited: &str, exec: &str, sealed: Option<&str>) -> Value {
        let just = sample_justification();
        let digest = justification_digest(&just).unwrap();
        let receipt = build_escrow_receipt(
            &escrow_seed(),
            None,
            "did:web:escrow.example",
            "did:web:escrow.example#key-1",
            agent,
            &digest,
            deposited,
            "urn:uuid:33333333-3333-3333-3333-333333333333",
        )
        .unwrap();
        let opts = SignReasonedActionOptions {
            include_reasoning: true,
            escrow_receipt: Some(receipt),
            sealed_at: sealed.map(String::from),
            created: None,
        };
        sign_reasoned_action(
            &seed(),
            None,
            "did:web:agent.example",
            "did:web:agent.example#key-1",
            &sample_intent(),
            &just,
            exec,
            "urn:uuid:44444444-4444-4444-4444-444444444444",
            &opts,
        )
        .unwrap()
    }

    fn recheck(cred: &Value, now: &str) -> Option<String> {
        recheck_classic(
            cred,
            TIER_CRITICAL,
            "2026-04-26T10:00:00Z",
            reference_requirement(TIER_CRITICAL),
            now,
            30,
            Some(&escrow_pub()),
        )
        .unwrap()
    }

    #[test]
    fn recheck_accepts_a_fresh_witnessed_seal() {
        let cred = escrowed(
            "did:web:agent.example",
            "2026-04-26T10:02:30Z",
            "2026-04-26T10:03:00Z",
            None,
        );
        assert_eq!(recheck(&cred, "2026-04-26T10:03:05Z"), None);
        assert!(check_classic(&cred, &pubkey(), Some(&escrow_pub()), true).is_none());
    }

    #[test]
    fn recheck_uses_the_escrow_time_not_the_agents_claim() {
        // Deposited before the pulse; the agent claims a fresh sealedAt.
        let honest = escrowed(
            "did:web:agent.example",
            "2026-04-26T09:55:00Z",
            "2026-04-26T10:03:00Z",
            None,
        );
        assert!(recheck(&honest, "2026-04-26T10:03:00Z")
            .unwrap()
            .starts_with(REASON_INTENT_SEAL_STALE));
        let lying = escrowed(
            "did:web:agent.example",
            "2026-04-26T09:55:00Z",
            "2026-04-26T10:03:00Z",
            Some("2026-04-26T10:02:30Z"),
        );
        assert_eq!(
            recheck(&lying, "2026-04-26T10:03:00Z"),
            Some(REASON_SEAL_AFTER_DEPOSIT.into())
        );
        assert_eq!(
            check_classic(&lying, &pubkey(), Some(&escrow_pub()), true),
            Some(REASON_SEAL_AFTER_DEPOSIT.into())
        );
        // The form without an escrow key cannot verify a receipt, so it refuses.
        let old = verify_intent_freshness(
            &lying,
            TIER_CRITICAL,
            "2026-04-26T10:00:00Z",
            reference_requirement(TIER_CRITICAL),
        )
        .unwrap();
        assert_eq!(old, Some(REASON_ESCROW_INVALID.into()));
    }

    #[test]
    fn recheck_refuses_forward_dated_and_late_seals() {
        let future = escrowed(
            "did:web:agent.example",
            "2099-01-01T00:00:00Z",
            "2099-01-01T00:00:00Z",
            Some("2099-01-01T00:00:00Z"),
        );
        assert_eq!(
            recheck(&future, "2026-04-26T10:03:00Z"),
            Some(format!(
                "{REASON_INTENT_SEAL_FUTURE}:sealed_at=2099-01-01T00:00:00Z"
            ))
        );
        assert_eq!(
            check_classic_at(
                &future,
                &pubkey(),
                Some(&escrow_pub()),
                true,
                "2026-04-26T10:03:00Z",
                30
            )
            .unwrap(),
            Some(REASON_SEAL_IN_FUTURE.into())
        );
        // Deposited after execution.
        let late = escrowed(
            "did:web:agent.example",
            "2026-04-26T10:10:00Z",
            "2026-04-26T10:03:00Z",
            None,
        );
        assert_eq!(
            recheck(&late, "2026-04-26T10:03:00Z"),
            Some(REASON_ESCROW_AFTER_EXECUTION.into())
        );
        // A seal later than the verifier's clock.
        let ahead = escrowed(
            "did:web:agent.example",
            "2026-04-26T10:03:20Z",
            "2026-04-26T10:03:20Z",
            None,
        );
        assert_eq!(recheck(&ahead, "2026-04-26T10:03:00Z"), None, "inside skew");
        assert!(recheck(&ahead, "2026-04-26T10:02:40Z").is_some());
        // An agent seal made after execution is refused, escrow or not.
        let after =
            reasoned_with_seal("2026-04-26T10:10:00Z", "2026-04-26T10:03:00Z", TIER_ROUTINE);
        assert_eq!(
            check_classic(&after, &pubkey(), None, false),
            Some(REASON_SEAL_AFTER_EXECUTION.into())
        );
        // Executed well away from the verifier's clock.
        let fresh = escrowed(
            "did:web:agent.example",
            "2026-04-26T10:02:30Z",
            "2026-04-26T10:03:00Z",
            None,
        );
        assert_eq!(
            recheck(&fresh, "2026-04-26T10:09:00Z"),
            Some(format!(
                "{REASON_INTENT_EXECUTION_NOT_CURRENT}:valid_from=2026-04-26T10:03:00Z"
            ))
        );
    }

    #[test]
    fn recheck_binds_the_receipt_to_the_agent_and_key() {
        let stolen = escrowed(
            "did:web:someone-else.example",
            "2026-04-26T10:02:30Z",
            "2026-04-26T10:03:00Z",
            None,
        );
        assert_eq!(
            recheck(&stolen, "2026-04-26T10:03:00Z"),
            Some(REASON_ESCROW_AGENT_MISMATCH.into())
        );
        assert_eq!(
            check_classic(&stolen, &pubkey(), Some(&escrow_pub()), true),
            Some(REASON_ESCROW_AGENT_MISMATCH.into())
        );
        let good = escrowed(
            "did:web:agent.example",
            "2026-04-26T10:02:30Z",
            "2026-04-26T10:03:00Z",
            None,
        );
        // Wrong escrow key, no escrow key, no receipt at a critical tier.
        let wrong = recheck_classic(
            &good,
            TIER_CRITICAL,
            "2026-04-26T10:00:00Z",
            reference_requirement(TIER_CRITICAL),
            "2026-04-26T10:03:00Z",
            30,
            Some(&pubkey()),
        )
        .unwrap();
        assert_eq!(wrong, Some(REASON_ESCROW_INVALID.into()));
        let none = recheck_classic(
            &good,
            TIER_CRITICAL,
            "2026-04-26T10:00:00Z",
            reference_requirement(TIER_CRITICAL),
            "2026-04-26T10:03:00Z",
            30,
            None,
        )
        .unwrap();
        assert_eq!(none, Some(REASON_ESCROW_INVALID.into()));
        let bare = reasoned_with_seal(
            "2026-04-26T10:02:30Z",
            "2026-04-26T10:03:00Z",
            TIER_CRITICAL,
        );
        assert_eq!(
            recheck(&bare, "2026-04-26T10:03:00Z"),
            Some(format!("{REASON_INTENT_SEAL_MISSING}:tier={TIER_CRITICAL}"))
        );
        // A skew outside 0..120 seconds is a caller error.
        assert!(recheck_classic(
            &good,
            TIER_CRITICAL,
            "2026-04-26T10:00:00Z",
            reference_requirement(TIER_CRITICAL),
            "2026-04-26T10:03:00Z",
            121,
            Some(&escrow_pub()),
        )
        .is_err());
    }

    #[test]
    fn proof_bound_to_another_did_is_refused() {
        let cred = sign_reasoned_action(
            &seed(),
            None,
            "did:web:agent.example",
            "did:web:other.example#key-1",
            &sample_intent(),
            &sample_justification(),
            "2026-08-02T10:00:00Z",
            "urn:uuid:11111111-1111-1111-1111-111111111111",
            &SignReasonedActionOptions::new(),
        )
        .unwrap();
        assert_eq!(
            check_classic(&cred, &pubkey(), None, false),
            Some(REASON_INVALID_PROOF.into())
        );
    }

    // -- Post-quantum by default ---------------------------------------------

    fn agent_ml() -> &'static MlDsaKeyPair {
        static KEY: std::sync::OnceLock<MlDsaKeyPair> = std::sync::OnceLock::new();
        KEY.get_or_init(|| MlDsaKeyPair::generate(crate::pq::MlDsaLevel::L44).unwrap())
    }

    fn escrow_ml() -> &'static MlDsaKeyPair {
        static KEY: std::sync::OnceLock<MlDsaKeyPair> = std::sync::OnceLock::new();
        KEY.get_or_init(|| MlDsaKeyPair::generate(crate::pq::MlDsaLevel::L44).unwrap())
    }

    fn escrow_seed_pq() -> [u8; 32] {
        [9u8; 32]
    }

    fn escrow_pub_pq() -> [u8; 32] {
        Ed25519KeyPair::from_seed_slice(&escrow_seed_pq())
            .unwrap()
            .public_key()
    }

    fn pq_receipt(mldsa: Option<&MlDsaKeyPair>, digest: &str) -> Value {
        build_escrow_receipt(
            &escrow_seed_pq(),
            mldsa,
            "did:web:escrow.example",
            "did:web:escrow.example#key-1",
            "did:web:agent.example",
            digest,
            "2026-08-02T10:00:00Z",
            "urn:uuid:receipt-pq",
        )
        .unwrap()
    }

    fn pq_action(mldsa: Option<&MlDsaKeyPair>, receipt: Option<Value>) -> Value {
        let anchor = evidence_anchor(
            "user approved",
            "urn:msg:42",
            Some(&json!({"text": "go"})),
            None,
            "user_message",
        )
        .unwrap();
        let justification = build_justification(&sample_intent(), &[anchor], None).unwrap();
        let mut opts = SignReasonedActionOptions::new();
        opts.escrow_receipt = receipt;
        sign_reasoned_action(
            &seed(),
            mldsa,
            "did:web:agent.example",
            "did:web:agent.example#key-1",
            &sample_intent(),
            &justification,
            "2026-08-02T10:01:00Z",
            "urn:uuid:action-pq",
            &opts,
        )
        .unwrap()
    }

    fn digest_of(action: &Value) -> String {
        action["credentialSubject"]["justification"]["commitment"]["digest"]
            .as_str()
            .unwrap()
            .to_string()
    }

    fn with_keys() -> ReasonedActionRule<'static> {
        ReasonedActionRule {
            require_post_quantum: true,
            mldsa_public: Some(Box::leak(agent_ml().public_key().into_boxed_slice())),
            escrow_mldsa_public: Some(Box::leak(escrow_ml().public_key().into_boxed_slice())),
        }
    }

    fn check(action: &Value, rule: ReasonedActionRule<'_>) -> Option<String> {
        check_reasoned_action_with(action, &pubkey(), Some(&escrow_pub_pq()), false, None, rule)
            .unwrap()
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn a_reasoned_action_and_its_receipt_carry_two_proofs() {
        let digest = digest_of(&pq_action(Some(agent_ml()), None));
        let receipt = pq_receipt(Some(escrow_ml()), &digest);
        let action = pq_action(Some(agent_ml()), Some(receipt.clone()));
        for record in [&receipt, &action] {
            let suites: Vec<&str> = record["proof"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| p["cryptosuite"].as_str().unwrap())
                .collect();
            assert_eq!(suites, ["eddsa-jcs-2022", "mldsa44-jcs-2024"]);
        }
        assert_eq!(check(&action, with_keys()), None);
    }

    #[test]
    fn the_default_check_refuses_records_with_the_ed25519_proof_alone() {
        let digest = digest_of(&pq_action(None, None));
        let action = pq_action(None, None);
        assert_eq!(
            check(&action, ReasonedActionRule::default()).as_deref(),
            Some(REASON_INVALID_PROOF)
        );
        let receipt = pq_receipt(None, &digest);
        assert!(!verify_escrow_receipt(&receipt, &escrow_pub_pq()).0);
        // The opt-out takes both, while no ML-DSA key is known.
        let rule = RecordRule {
            require_post_quantum: false,
            mldsa_public: None,
        };
        assert!(verify_escrow_receipt_with(&receipt, &escrow_pub_pq(), rule).0);
        let classic = pq_action(None, Some(receipt));
        assert_eq!(check(&classic, CLASSIC), None);
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn a_known_ml_dsa_key_needs_its_proof_even_on_the_opt_out() {
        let action = pq_action(None, None);
        let ml = agent_ml().public_key();
        let rule = ReasonedActionRule {
            require_post_quantum: false,
            mldsa_public: Some(&ml),
            escrow_mldsa_public: None,
        };
        assert_eq!(check(&action, rule).as_deref(), Some(REASON_INVALID_PROOF));
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn a_stripped_or_swapped_ml_dsa_proof_is_refused() {
        let action = pq_action(Some(agent_ml()), None);
        let mut stripped = action.clone();
        let ed = stripped["proof"][0].clone();
        stripped["proof"] = ed;
        assert_eq!(
            check(&stripped, with_keys()).as_deref(),
            Some(REASON_INVALID_PROOF)
        );
        let mut only_ml = action.clone();
        only_ml["proof"] = Value::Array(vec![action["proof"][1].clone()]);
        assert_eq!(
            check(&only_ml, with_keys()).as_deref(),
            Some(REASON_INVALID_PROOF)
        );
        // The ML-DSA proof of another credential does not fit this one.
        let mut other_intent = sample_intent();
        other_intent["resource"] = json!("https://bank.example/v1/other");
        let mut swapped = action.clone();
        swapped["credentialSubject"]["intent"] = other_intent;
        assert_eq!(
            check(&swapped, with_keys()).as_deref(),
            Some(REASON_INVALID_PROOF)
        );
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn a_wrong_ml_dsa_key_or_no_key_refuses_a_post_quantum_record() {
        let action = pq_action(Some(agent_ml()), None);
        let other = escrow_ml().public_key();
        let wrong = ReasonedActionRule {
            require_post_quantum: true,
            mldsa_public: Some(&other),
            escrow_mldsa_public: None,
        };
        assert_eq!(check(&action, wrong).as_deref(), Some(REASON_INVALID_PROOF));
        assert_eq!(
            check(&action, ReasonedActionRule::default()).as_deref(),
            Some(REASON_INVALID_PROOF)
        );
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn a_receipt_with_the_ed25519_proof_alone_is_refused_inside_an_action() {
        let digest = digest_of(&pq_action(Some(agent_ml()), None));
        let receipt = pq_receipt(None, &digest);
        let action = pq_action(Some(agent_ml()), Some(receipt));
        assert_eq!(
            check(&action, with_keys()).as_deref(),
            Some(REASON_ESCROW_INVALID)
        );
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn the_json_builders_need_the_ml_dsa_key_or_the_opt_out() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let request = json!({
            "fn": "buildEscrowReceipt",
            "escrowSeed": STANDARD.encode(escrow_seed_pq()),
            "escrowDid": "did:web:escrow.example",
            "escrowVerificationMethod": "did:web:escrow.example#key-1",
            "agentDid": "did:web:agent.example",
            "committedDigest": "zabc",
            "depositedAt": "2026-08-02T10:00:00Z",
            "credentialId": "urn:uuid:r",
        });
        let refused = crate::reasoning_json::rules_at(&request, "2026-08-02T10:00:00Z");
        assert!(refused.unwrap_err().contains("holds no post-quantum key"));
        let mut opted_out = request.clone();
        opted_out["postQuantum"] = json!(false);
        let receipt = crate::reasoning_json::rules_at(&opted_out, "2026-08-02T10:00:00Z").unwrap();
        assert!(receipt["proof"].is_object());
        let mut both = request.clone();
        both["mldsaSecretKey"] = json!(STANDARD.encode(&*escrow_ml().secret_key()));
        both["mldsaPublicKey"] = json!(STANDARD.encode(escrow_ml().public_key()));
        let receipt = crate::reasoning_json::rules_at(&both, "2026-08-02T10:00:00Z").unwrap();
        assert_eq!(receipt["proof"].as_array().map(Vec::len), Some(2));
        let multikey = crate::multikey::encode_mldsa_public(&escrow_ml().public_key()).unwrap();
        let checked = crate::reasoning_json::rules_at(
            &json!({"fn": "verifyEscrowReceipt", "receipt": receipt,
                    "escrowPublicKey": STANDARD.encode(escrow_pub_pq()),
                    "escrowMldsaPublicKey": multikey}),
            "2026-08-02T10:00:00Z",
        )
        .unwrap();
        assert_eq!(checked["valid"], json!(true));
    }
}
