//! UniFFI bindings for the Vouch Protocol core.
//!
//! A thin layer over `vouch-core` exposing the protocol primitives to Swift,
//! Kotlin/Java, and (via the generated C header) .NET and C/C++. Binary values
//! are `Vec<u8>`; credentials and proofs are JSON strings. Every function
//! delegates to the canonical core, so all platforms produce identical bytes.

use std::collections::{BTreeMap, HashMap};

use serde_json::Value;

use vouch_core::{
    credentials, data_integrity, delegation, hybrid, keys, multikey, pq, recovery_json,
    robotics_json as rjson, status_list, threshold_json,
};

// Clean C ABI (cbindgen generates vouch_core.h) for .NET and C/C++ consumers.
pub mod c_api;

/// Flat error surfaced across the FFI boundary; the message carries the detail.
#[derive(Debug, thiserror::Error)]
pub enum VouchError {
    #[error("{0}")]
    Core(String),
}

/// An error's text as the native SDKs show it. The core names the kind of
/// its JSON errors ("json error: "), which reads as noise in front of a
/// refusal meant for a person, so it is taken off here. Text that could not
/// be read as JSON says so, as "json: ...".
pub(crate) fn error_words(text: String) -> String {
    const KIND: &str = "json error: ";
    let read = text.strip_prefix("json: ");
    let mut rest = read.unwrap_or(&text);
    if !rest.starts_with(KIND) {
        return text;
    }
    // One error wrapped in another names the kind twice.
    while let Some(inner) = rest.strip_prefix(KIND) {
        rest = inner;
    }
    // A name given twice is refused in the same words in every language, even
    // though the JSON reader is what finds it.
    let unreadable = ends_at_a_position(rest) && !rest.starts_with("duplicate key");
    if !rest.starts_with("json: ") && (read.is_some() || unreadable) {
        format!("json: {rest}")
    } else {
        rest.to_string()
    }
}

/// Whether the text ends as the JSON reader's own errors do: "at line 1 column 7".
fn ends_at_a_position(text: &str) -> bool {
    let digits = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
    text.rsplit_once(" at line ")
        .and_then(|(_, at)| at.split_once(" column "))
        .is_some_and(|(line, column)| digits(line) && digits(column))
}

impl From<vouch_core::CoreError> for VouchError {
    fn from(e: vouch_core::CoreError) -> Self {
        VouchError::Core(error_words(e.to_string()))
    }
}

/// JSON text from the caller, read strictly: a key named twice in one object
/// is refused (readers disagree on which copy wins), as are NaN and Infinity.
fn parse(s: &str) -> Result<Value, VouchError> {
    vouch_core::authority_state::parse_json_no_duplicates(s)
        .map_err(|e| VouchError::Core(error_words(format!("json: {e}"))))
}

/// A credential's JSON text, read strictly: a key named twice in one object
/// is refused (readers disagree on which copy wins), so the verifier and
/// whoever reads the credential after it see the same values.
fn parse_credential(s: &str) -> Result<Value, VouchError> {
    vouch_core::authority_state::parse_json_no_duplicates(s)
        .map_err(|e| VouchError::Core(error_words(format!("json: {e}"))))
}

// Records returned to the foreign side (match the UDL dictionaries).
pub struct Ed25519KeyPair {
    pub seed: Vec<u8>,
    pub public_key: Vec<u8>,
    pub multikey: String,
    pub did_key: String,
}
pub struct MlDsaKeyPair {
    pub secret_key: Vec<u8>,
    pub public_key: Vec<u8>,
}
pub struct SlhDsaKeyPair {
    pub secret_key: Vec<u8>,
    pub public_key: Vec<u8>,
    pub multikey: String,
}
/// The answer of [`media_bytes`].
pub struct MediaBytes {
    pub json: String,
    pub data: Option<Vec<u8>>,
}
pub struct DecodedKey {
    pub algorithm: String,
    pub raw_key: Vec<u8>,
}
pub struct VerifyResult {
    pub proof_valid: bool,
    pub time_valid: bool,
    /// True when the credential carries no delegation chain, or its chain
    /// verifies from a trusted root.
    pub chain_valid: bool,
    /// Why the chain was refused, when it was.
    pub chain_reason: Option<String>,
    pub valid: bool,
}

fn verify_result(r: credentials::VerifyResult, reason: Option<String>) -> VerifyResult {
    VerifyResult {
        proof_valid: r.proof_valid,
        time_valid: r.time_valid,
        chain_valid: r.chain_valid,
        chain_reason: reason,
        valid: r.is_valid(),
    }
}

/// The shared body of the verify entry points; `roots` None means the caller
/// named no trusted roots at all.
#[allow(clippy::too_many_arguments)]
fn verify_inner(
    credential_json: &str,
    ed25519_public_key: &[u8],
    mldsa_public_key: Option<&[u8]>,
    slhdsa128_public_key: Option<&[u8]>,
    now_iso: &str,
    clock_skew_seconds: i64,
    roots: Option<&[String]>,
    grant_keys: Option<&BTreeMap<String, Vec<u8>>>,
    grant_mldsa_keys: Option<&BTreeMap<String, Vec<u8>>>,
    require_post_quantum: bool,
) -> Result<VerifyResult, VouchError> {
    let opts = delegation::ChainOptions {
        trusted_roots: roots,
        grant_keys,
        mldsa_keys: grant_mldsa_keys,
        require_pq: require_post_quantum,
        slhdsa128_key: slhdsa128_public_key,
        ..Default::default()
    };
    let (r, reason) = credentials::verify_with_keys(
        &parse_credential(credential_json)?,
        ed25519_public_key,
        mldsa_public_key,
        now_iso,
        clock_skew_seconds,
        &opts,
    )?;
    Ok(verify_result(r, reason))
}

pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// The help for a refusal reason (and its detail), or None when the table has
/// none. Fixed text: it never repeats what the caller sent.
pub fn help_for(reason: String, detail: Option<String>) -> Option<String> {
    vouch_core::help::help_for(&reason, detail.as_deref()).map(str::to_owned)
}

/// The help for an error a command or server prints, by its text and, when
/// known, its exit code. Always returns help.
pub fn help_for_message(text: String, exit_code: Option<i32>) -> String {
    vouch_core::help::help_for_message(&text, exit_code).to_owned()
}

/// The fixed code of a refusal, by its reason (and its detail), such as
/// `scope_exceeds_parent` or `nonce_replay`: one word, spelled the same in
/// every language. None when the refusal has no code. It is for showing,
/// logging and testing, never for deciding whether a call may run.
pub fn code_for(reason: String, detail: Option<String>) -> Option<String> {
    vouch_core::help::code_for(&reason, detail.as_deref()).map(str::to_owned)
}

pub fn canonicalize(json: String) -> Result<String, VouchError> {
    // JCS reads any JSON number (an integer past 64 bits as its nearest
    // double), so canonicalization keeps the plain reader.
    let value: Value =
        serde_json::from_str(&json).map_err(|e| VouchError::Core(format!("json: {e}")))?;
    Ok(vouch_core::jcs::canonicalize_to_string(&value))
}

pub fn generate_ed25519() -> Result<Ed25519KeyPair, VouchError> {
    let kp = keys::Ed25519KeyPair::generate()?;
    Ok(Ed25519KeyPair {
        seed: kp.seed().to_vec(),
        public_key: kp.public_key().to_vec(),
        multikey: kp.public_multikey(),
        did_key: kp.did_key(),
    })
}

pub fn ed25519_sign(seed: Vec<u8>, message: Vec<u8>) -> Result<Vec<u8>, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    let kp = keys::Ed25519KeyPair::from_seed_slice(&seed)?;
    Ok(kp.sign(&message).to_vec())
}

pub fn ed25519_verify(
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
) -> Result<bool, VouchError> {
    Ok(keys::verify(&public_key, &message, &signature)?)
}

pub fn encode_ed25519_multikey(public_key: Vec<u8>) -> Result<String, VouchError> {
    Ok(multikey::encode_ed25519_public(&public_key)?)
}

pub fn decode_multikey(multikey: String) -> Result<DecodedKey, VouchError> {
    let d = multikey::decode(&multikey)?;
    Ok(DecodedKey {
        algorithm: d.algorithm,
        raw_key: d.raw_key,
    })
}

pub fn did_key_from_ed25519(public_key: Vec<u8>) -> Result<String, VouchError> {
    Ok(keys::ed25519_to_did_key(&public_key)?)
}

pub fn ed25519_from_did_key(did: String) -> Result<Vec<u8>, VouchError> {
    Ok(keys::did_key_to_ed25519(&did)?)
}

pub fn build_proof(
    credential_json: String,
    seed: Vec<u8>,
    verification_method: String,
    created: String,
) -> Result<String, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    let opts = data_integrity::BuildProofOptions::new(verification_method, created);
    Ok(
        data_integrity::build_proof(&parse_credential(&credential_json)?, &seed, &opts)?
            .to_string(),
    )
}

pub fn sign(
    credential_json: String,
    seed: Vec<u8>,
    verification_method: String,
    created: String,
) -> Result<String, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    let opts = data_integrity::BuildProofOptions::new(verification_method, created);
    Ok(data_integrity::sign(&parse_credential(&credential_json)?, &seed, &opts)?.to_string())
}

pub fn verify_proof(credential_json: String, public_key: Vec<u8>) -> Result<bool, VouchError> {
    Ok(data_integrity::verify_proof(
        &parse_credential(&credential_json)?,
        &public_key,
    )?)
}

/// Verify a credential's proof, validity window and delegation chain. The
/// post-quantum proof is required, and this call takes no ML-DSA key, so a
/// proof set's ML-DSA member has no key and is refused: use
/// [`verify_with_keys`] (the ML-DSA key, or `require_post_quantum` false to
/// accept an Ed25519-only credential). A credential that carries a delegation
/// chain is refused here because no trusted starting point is named: use
/// [`verify_with_roots`] for those.
/// `credentialStatus` is not checked here (call [`check_credential_status`]),
/// and the core keeps no replay store: the caller keeps one.
pub fn verify(
    credential_json: String,
    public_key: Vec<u8>,
    now_iso: String,
    clock_skew_seconds: i64,
) -> Result<VerifyResult, VouchError> {
    verify_inner(
        &credential_json,
        &public_key,
        None,
        None,
        &now_iso,
        clock_skew_seconds,
        None,
        None,
        None,
        true,
    )
}

/// [`verify`] with the trusted starting points (root DIDs, or bare domains for
/// their did:web) a delegation chain must begin from; an empty list trusts
/// nobody. A credential without a chain needs none. Status and replay are the
/// caller's, as for [`verify`]. `mldsa_public_key` is the issuer's ML-DSA
/// key, `grant_mldsa_keys` the ML-DSA keys of the chain's grant issuers by
/// DID, and `require_post_quantum` (true is the default rule) refuses a
/// credential or grant without its ML-DSA proof. A known ML-DSA key always
/// needs its proof.
#[allow(clippy::too_many_arguments)]
pub fn verify_with_roots(
    credential_json: String,
    public_key: Vec<u8>,
    mldsa_public_key: Option<Vec<u8>>,
    now_iso: String,
    clock_skew_seconds: i64,
    trusted_roots: Vec<String>,
    grant_mldsa_keys: Option<HashMap<String, Vec<u8>>>,
    require_post_quantum: bool,
) -> Result<VerifyResult, VouchError> {
    let grant_mldsa: Option<BTreeMap<String, Vec<u8>>> =
        grant_mldsa_keys.map(|m| m.into_iter().collect());
    verify_inner(
        &credential_json,
        &public_key,
        mldsa_public_key.as_deref(),
        None,
        &now_iso,
        clock_skew_seconds,
        Some(&trusted_roots),
        None,
        grant_mldsa.as_ref(),
        require_post_quantum,
    )
}

/// [`verify_with_roots`] the way a fleet verifier checks each presented
/// credential: `root_keys` is the fleet's trusted roots, a map of root DID to
/// its Ed25519 public key. Its DIDs are the trusted starting points an
/// embedded delegation chain must begin from, and its keys resolve chain
/// grants whose issuer is not a `did:key` (a `did:key` issuer resolves from
/// the DID itself, and a key given for one must be that key). Status and
/// replay are the caller's, as for [`verify`]. Every key here also makes its
/// DID a trusted root: to give keys for grant issuers that are not trusted
/// roots, use [`verify_credential_request`] (`grantKeys`).
/// `mldsa_public_key`, `grant_mldsa_keys` and `require_post_quantum` are as
/// for [`verify_with_roots`].
#[allow(clippy::too_many_arguments)]
pub fn verify_with_root_keys(
    credential_json: String,
    public_key: Vec<u8>,
    mldsa_public_key: Option<Vec<u8>>,
    now_iso: String,
    clock_skew_seconds: i64,
    root_keys: HashMap<String, Vec<u8>>,
    grant_mldsa_keys: Option<HashMap<String, Vec<u8>>>,
    require_post_quantum: bool,
) -> Result<VerifyResult, VouchError> {
    let grant_keys: BTreeMap<String, Vec<u8>> = root_keys.into_iter().collect();
    let roots: Vec<String> = grant_keys.keys().cloned().collect();
    let grant_mldsa: Option<BTreeMap<String, Vec<u8>>> =
        grant_mldsa_keys.map(|m| m.into_iter().collect());
    verify_inner(
        &credential_json,
        &public_key,
        mldsa_public_key.as_deref(),
        None,
        &now_iso,
        clock_skew_seconds,
        Some(&roots),
        Some(&grant_keys),
        grant_mldsa.as_ref(),
        require_post_quantum,
    )
}

/// The top-level verifier for every proof shape (see
/// `vouch_core::credentials::verify_with_keys`): pass the ML-DSA-44 key and
/// the SLH-DSA-SHA2-128s key for the post-quantum proofs a proof set carries.
/// The earlier composite proof is refused. A supplied ML-DSA-44 key (1312
/// bytes) or SLH-DSA key (32 bytes) means that suite's proof is required for
/// this credential, and a set member with no key is refused;
/// `require_post_quantum` also requires a post-quantum proof of every grant.
/// Status and replay are the caller's, as for [`verify`].
#[allow(clippy::too_many_arguments)]
pub fn verify_with_keys(
    credential_json: String,
    ed25519_public_key: Vec<u8>,
    mldsa_public_key: Option<Vec<u8>>,
    slhdsa128_public_key: Option<Vec<u8>>,
    now_iso: String,
    clock_skew_seconds: i64,
    trusted_roots: Vec<String>,
    require_post_quantum: bool,
) -> Result<VerifyResult, VouchError> {
    verify_inner(
        &credential_json,
        &ed25519_public_key,
        mldsa_public_key.as_deref(),
        slhdsa128_public_key.as_deref(),
        &now_iso,
        clock_skew_seconds,
        Some(&trusted_roots),
        None,
        None,
        require_post_quantum,
    )
}

/// The replay key for a credential: lowercase hex of SHA-256(issuer || 0x00 ||
/// SHA-256(proofValue)). The core keeps no state; the caller's replay store
/// marks this key once a credential verifies.
pub fn replay_key(issuer: String, proof_value: String) -> Result<String, VouchError> {
    Ok(credentials::replay_key(&issuer, &proof_value)?)
}

/// The digest of a signed grant (a JSON object, proof included), the value a
/// sub-grant carries in `credentialSubject.parentGrantDigest`: "u" +
/// base64url_nopad(0x12 0x20 || SHA-256(JCS(grant))). Digests compare as exact
/// strings. Errors when the JSON does not parse or is not an object.
pub fn grant_digest(grant_json: String) -> Result<String, VouchError> {
    vouch_core::grant_chain::grant_digest(&parse(&grant_json)?)
        .map_err(|e| VouchError::Core(error_words(e.to_string())))
}

/// The fields of an authority request: (trusted authorities, nowIso, clock
/// skew, default 30).
#[allow(clippy::type_complexity)]
fn authority_request(
    request: &Value,
) -> Result<
    (
        Option<std::collections::BTreeMap<String, Vec<u8>>>,
        String,
        i64,
    ),
    VouchError,
> {
    use vouch_core::authority_state::trusted_authorities_from_json;
    let trusted = match request.get("trustedAuthorities") {
        None | Some(Value::Null) => None,
        Some(t) => Some(trusted_authorities_from_json(t)?),
    };
    let now = request
        .get("nowIso")
        .and_then(Value::as_str)
        .ok_or_else(|| VouchError::Core("nowIso is required".into()))?
        .to_string();
    let skew = match request.get("clockSkewSeconds") {
        None | Some(Value::Null) => 30,
        Some(v) => vouch_core::time::clock_skew_from_json(v)?,
    };
    Ok((trusted, now, skew))
}

/// The content digest of an AuthorityState (JSON text; a key named twice is
/// refused): "u" + base64url_nopad(0x12 0x20 || SHA-256(JCS(credential without
/// proof))).
pub fn authority_state_digest(credential_json: String) -> Result<String, VouchError> {
    Ok(vouch_core::authority_state::authority_state_digest_text(
        &credential_json,
    )?)
}

/// Verify an AuthorityState (JSON text) under its own issuer's key. The
/// request is JSON {trustedAuthorities?, publicKeyB64?, issuerDid?, nowIso,
/// clockSkewSeconds?}. Returns JSON {valid, passport}.
pub fn verify_authority_state_bound(
    credential_json: String,
    request_json: String,
) -> Result<String, VouchError> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let request = parse(&request_json)?;
    let (trusted, now, skew) = authority_request(&request)?;
    let key = match request.get("publicKeyB64").and_then(Value::as_str) {
        Some(k) => Some(
            STANDARD
                .decode(k)
                .map_err(|e| VouchError::Core(format!("base64: {e}")))?,
        ),
        None => None,
    };
    let issuer = request.get("issuerDid").and_then(Value::as_str);
    let passport = vouch_core::authority_state::verify_authority_state_bound_text(
        &credential_json,
        key.as_deref(),
        trusted.as_ref(),
        issuer,
        &now,
        skew,
    )?;
    Ok(serde_json::json!({
        "valid": passport.is_some(),
        "passport": passport.map(|p| p.to_json()),
    })
    .to_string())
}

/// A LivePass's authority fields: JSON {authority, problem}.
pub fn live_pass_authority(live_pass_json: String) -> Result<String, VouchError> {
    let live_pass = parse(&live_pass_json)?;
    let problem = live_pass
        .get("credentialSubject")
        .and_then(vouch_core::authority_state::live_pass_authority_problem);
    Ok(serde_json::json!({
        "authority": vouch_core::authority_state::live_pass_authority_json(&live_pass),
        "problem": problem,
    })
    .to_string())
}

/// Check the AuthorityState attached to a call (JSON text, or none) against
/// the request {trustedAuthorities, live_pass?, caller?, nowIso,
/// clockSkewSeconds?}. Returns JSON {ok, reason, passport}.
pub fn check_attached_authority_state(
    state_json: Option<String>,
    request_json: String,
) -> Result<String, VouchError> {
    let request = parse(&request_json)?;
    let (trusted, now, skew) = authority_request(&request)?;
    let trusted =
        trusted.ok_or_else(|| VouchError::Core("trustedAuthorities is required".into()))?;
    let live_pass = request.get("livePass").filter(|v| !v.is_null());
    let caller = request.get("caller").and_then(Value::as_str);
    let verdict = vouch_core::authority_state::check_attached_authority_state_text(
        state_json.as_deref(),
        &trusted,
        live_pass,
        caller,
        &now,
        skew,
    )?;
    Ok(match verdict {
        Ok(p) => serde_json::json!({"ok": true, "reason": null, "passport": p.to_json()}),
        Err(reason) => serde_json::json!({"ok": false, "reason": reason, "passport": null}),
    }
    .to_string())
}

/// Check a heartbeat equivocation proof (JSON) against the agent's key (a
/// did:key DID or the raw key in base64). Returns JSON {valid, reason}.
pub fn verify_equivocation_proof(
    proof_json: String,
    public_key: String,
) -> Result<String, VouchError> {
    let proof = parse(&proof_json)?;
    Ok(
        vouch_core::lineage::verify_equivocation_proof_text_key(&proof, &public_key)
            .to_json()
            .to_string(),
    )
}

/// A did:webvh DID split into its parts (DIF did:webvh v1.0), as JSON:
/// `{"scid", "host", "port", "path", "url"}`, where `url` is the HTTPS URL
/// of its log (`did.jsonl`), or `{"error": {"code", "text"}}` for a refused
/// DID. The core never fetches: the caller fetches the log from `url`.
pub fn parse_did_webvh(did: String) -> String {
    vouch_core::did_webvh::parse_json(&did).to_string()
}

/// Verify a did:webvh log the caller fetched and resolve one version of it,
/// offline. The request is JSON `{"did", "log" or "logB64", "now",
/// "options"}`: `log` is the log as text (`logB64` its bytes in base64),
/// `now` a protocol time, and `options` (optional) at most one of
/// `versionId`, `versionTime` and `versionNumber`, plus `seenVersionId` and
/// `limits`. Returns JSON `{"document", "metadata", "versionNumber",
/// "latestVersionId"}`, or `{"error": {"code", "text", "entry"}}` when the
/// DID or the log is refused. Errors on a malformed request.
pub fn verify_did_webvh_log(request_json: String) -> Result<String, VouchError> {
    Ok(vouch_core::did_webvh::verify_log_json(&parse(&request_json)?)?.to_string())
}

/// Create a new did:webvh DID for an Ed25519 key, with its log. The request
/// is JSON `{"seed", "domain", "path", "now"}` (see
/// `vouch_create_did_webvh_log`). Returns JSON `{"did", "log", "url"}` or
/// `{"error": {"code", "text"}}`. The request and the answer hold the seed's
/// work: every copy the library made is wiped.
pub fn create_did_webvh_log(request_json: String) -> Result<String, VouchError> {
    secret_json_rule(request_json, vouch_core::did_webvh::create_log_json_text)
}

/// Verify a credential whose issuer is a did:webvh DID, with the issuer's log
/// (fetched by the caller): the issuer's key comes from the latest verified
/// state, listed in its assertionMethod, and a state that lists an ML-DSA-44
/// assertion key requires the post-quantum proof. The request is JSON
/// `{"credential", "issuerLog" or "issuerLogB64", "seenVersionId"}` plus the
/// members every verify request shares (see `verify_credential_request`).
/// Every log is checked against the system clock (or `logNow`), never against
/// the credential's `now`. Returns JSON `{"proofValid", "timeValid",
/// "chainValid", "valid", "chainReason", "issuerVersionId", "issuerLogError",
/// "grantVersionIds", "grantLogErrors"}`: remember `issuerVersionId` and each
/// of `grantVersionIds` as the version seen for that DID. Errors on a
/// malformed request or an issuer that is not a did:webvh DID.
pub fn verify_with_did_webvh_log(request_json: String) -> Result<String, VouchError> {
    Ok(vouch_core::did_webvh::verify_credential_json(&parse(&request_json)?)?.to_string())
}

/// Verify a credential with the issuer's keys the caller holds, as one JSON
/// request that keeps the delegation chain's grant keys apart from its
/// trusted roots: `{"credential", "publicKey" (base64 Ed25519),
/// "mldsaPublicKey" (optional; giving it requires the post-quantum proof),
/// "now", "clockSkewSeconds", "trustedRoots", "requirePostQuantum",
/// "grantKeys", "grantMldsaKeys", "grantLogs" or "grantLogsB64",
/// "grantSeenVersionIds", "limits", "logNow"}`. A key in `grantKeys` (DID to
/// base64 Ed25519 key) resolves a grant signature and never makes its DID a
/// trusted root. A did:webvh grant issuer with no key there takes its keys
/// from its log in `grantLogs` (DID to `did.jsonl` text, fetched by the
/// caller), checked against the system clock (or `logNow`). Returns JSON
/// `{"proofValid", "timeValid", "chainValid", "valid", "chainReason",
/// "grantVersionIds", "grantLogErrors"}`. Errors on a malformed request.
pub fn verify_credential_request(request_json: String) -> Result<String, VouchError> {
    Ok(credentials::verify_request_json(&parse(&request_json)?)?.to_string())
}

/// The binding rule for credentials presented one by one, root first (a fleet
/// chain), each given as its JSON text (see
/// `vouch_core::grant_chain::presented_chain_problem`): credential 0 is a root
/// grant (no `parentGrantDigest`, no non-empty `delegationChain`); a later
/// credential with a digest carries the digest of the credential before it;
/// one with a non-empty `delegationChain` ends it with a link whose grant is
/// JCS-equal to the credential before it. Returns "null" when the chain is
/// bound, else `{"index": i, "code": c, "reason": "credential {i}: {c}"}` for
/// the first credential that breaks it (`c` is "delegation_parent_mismatch",
/// or "malformed_delegation" for a text that is not a JSON object, a digest
/// that is not a string, a `delegationChain` that is not a list, or a digest
/// together with a non-empty `delegationChain`). A fleet verifier runs it
/// before any credential is verified, after refusing a text that is not a JSON
/// object ("credential {i} is not a JSON object").
pub fn presented_chain_problem(credentials: Vec<String>) -> String {
    let parsed: Vec<Value> = credentials
        .iter()
        .map(|c| vouch_core::authority_state::parse_json_no_duplicates(c).unwrap_or(Value::Null))
        .collect();
    match vouch_core::grant_chain::presented_chain_problem(&parsed) {
        None => "null".into(),
        Some((index, code)) => serde_json::json!({
            "index": index,
            "code": code,
            "reason": format!("credential {index}: {code}"),
        })
        .to_string(),
    }
}

/// Options for [`verify_delegated_chain`] (see `vouch_core::fleet::FleetOptions`).
pub struct FleetOptions {
    pub now_iso: String,
    pub clock_skew_seconds: i64,
    pub revoked: Vec<String>,
    pub require_action: Option<String>,
    pub require_target: Option<String>,
    pub require_resource: Option<String>,
    pub check_status: bool,
    pub status_lists_json: Option<String>,
    pub max_depth: Option<u32>,
    /// ML-DSA public keys by DID, for issuers whose ML-DSA key you pinned (a
    /// did:key names only its Ed25519 key). A credential whose issuer has a
    /// key here must carry its ML-DSA proof.
    pub mldsa_keys: Option<HashMap<String, Vec<u8>>>,
    /// Refuse a credential or grant without a post-quantum proof (the
    /// default); `false` accepts Ed25519-only chains.
    pub require_post_quantum: bool,
}

/// The outcome of [`verify_delegated_chain`]: `leaf_json` is the leaf
/// credential (on success, and when only the leaf policy failed), and `code`
/// is the fixed code of a refusal that has one.
pub struct FleetResult {
    pub ok: bool,
    pub reason: Option<String>,
    pub leaf_json: Option<String>,
    pub root_did: Option<String>,
    pub limit: Option<String>,
    pub code: Option<String>,
}

/// The shared body of the fleet entry points: caller mistakes (a clock skew
/// outside 0..120, a malformed now, status lists that are not a JSON object)
/// are errors; everything about the credentials is a verdict.
#[allow(clippy::too_many_arguments)]
pub(crate) fn fleet_verify(
    credentials: &[String],
    trusted_roots: &BTreeMap<String, Vec<u8>>,
    now_iso: &str,
    clock_skew_seconds: i64,
    revoked: &[String],
    require: [Option<&str>; 3],
    check_status: bool,
    status_lists: Option<&serde_json::Map<String, Value>>,
    max_depth: Option<usize>,
    mldsa_keys: Option<&BTreeMap<String, Vec<u8>>>,
    require_post_quantum: bool,
) -> Result<vouch_core::fleet::FleetResult, VouchError> {
    vouch_core::time::check_clock_skew(clock_skew_seconds)?;
    for (did, key) in mldsa_keys.into_iter().flatten() {
        if vouch_core::pq::MlDsaLevel::of_public_len(key.len()).is_none() {
            return Err(VouchError::Core(format!(
                "the ML-DSA key given for {did} is not an ML-DSA-44, ML-DSA-65 or ML-DSA-87 public key"
            )));
        }
    }
    vouch_core::time::parse_protocol_time_ns(now_iso)?;
    let parsed: Vec<Value> = credentials
        .iter()
        .map(|c| vouch_core::authority_state::parse_json_no_duplicates(c).unwrap_or(Value::Null))
        .collect();
    Ok(vouch_core::fleet::verify_delegated_chain(
        &parsed,
        &vouch_core::fleet::FleetOptions {
            trusted_roots,
            revoked,
            now_iso,
            clock_skew_seconds,
            require_action: require[0],
            require_target: require[1],
            require_resource: require[2],
            check_status,
            status_lists,
            max_depth,
            mldsa_keys,
            require_post_quantum,
        },
    ))
}

/// Verify a fleet chain: credentials presented one by one (each its JSON
/// text), root grant first, leaf action last, mirroring the reference
/// `vouch.fleet.verify_delegated_chain`. `trusted_roots` maps each accepted
/// root DID to its Ed25519 key; `options.revoked` lists revoked identifiers
/// (device DIDs, credential ids). A text that is not a JSON object is refused
/// before anything else ("credential {i} is not a JSON object"). The core
/// keeps no replay state: mark the returned leaf in your replay store.
pub fn verify_delegated_chain(
    credentials: Vec<String>,
    trusted_roots: HashMap<String, Vec<u8>>,
    options: FleetOptions,
) -> Result<FleetResult, VouchError> {
    let roots: BTreeMap<String, Vec<u8>> = trusted_roots.into_iter().collect();
    let lists = match &options.status_lists_json {
        None => None,
        Some(s) => match parse(s)? {
            Value::Object(m) => Some(m),
            _ => {
                return Err(VouchError::Core(
                    "status_lists_json must be a JSON object".into(),
                ))
            }
        },
    };
    let r = fleet_verify(
        &credentials,
        &roots,
        &options.now_iso,
        options.clock_skew_seconds,
        &options.revoked,
        [
            options.require_action.as_deref(),
            options.require_target.as_deref(),
            options.require_resource.as_deref(),
        ],
        options.check_status,
        lists.as_ref(),
        options.max_depth.map(|d| d as usize),
        options
            .mldsa_keys
            .map(|keys| keys.into_iter().collect::<BTreeMap<_, _>>())
            .as_ref(),
        options.require_post_quantum,
    )?;
    Ok(FleetResult {
        ok: r.ok,
        reason: r.reason,
        leaf_json: r.leaf.map(|l| l.to_string()),
        root_did: r.root_did,
        limit: r.limit.map(String::from),
        code: r.code.map(String::from),
    })
}

/// Every identifier the fleet revocation check asks about (each credential's
/// issuer and id, then each delegatee). A caller with a revocation callback
/// passes the ones it reports as revoked to [`verify_delegated_chain`].
pub fn fleet_revocation_candidates(credentials: Vec<String>) -> Vec<String> {
    let parsed: Vec<Value> = credentials
        .iter()
        .map(|c| vouch_core::authority_state::parse_json_no_duplicates(c).unwrap_or(Value::Null))
        .collect();
    vouch_core::fleet::revocation_candidates(&parsed)
}

pub fn verify_chain_time_bound(
    chain_json: String,
    now_iso: String,
    clock_skew_seconds: i64,
) -> Result<bool, VouchError> {
    let chain = parse(&chain_json)?;
    let arr = chain
        .as_array()
        .ok_or_else(|| VouchError::Core("chain must be a JSON array".into()))?;
    Ok(delegation::verify_chain_time_bound(
        arr,
        &now_iso,
        clock_skew_seconds,
    )?)
}

/// v1.7 capability-attenuation chain validation. Infallible JSON boundary:
/// returns a `{"valid": bool, ...}` verdict string (see core::attenuation).
pub fn validate_delegation_chain(request_json: String) -> String {
    vouch_core::attenuation::validate_chain_json(&request_json)
}

#[allow(clippy::too_many_arguments)]
pub fn build_delegation_link(
    issuer: String,
    subject: String,
    intent_json: String,
    valid_from: Option<String>,
    valid_until: Option<String>,
    parent_proof_value: Option<String>,
) -> Result<String, VouchError> {
    let intent = parse(&intent_json)?;
    let input = delegation::DelegationLinkInput {
        issuer,
        subject,
        intent,
        valid_from,
        valid_until,
        parent_proof_value,
    };
    Ok(delegation::build_delegation_link(&input).to_string())
}

pub fn threshold_generate_key(min_signers: u16, max_signers: u16) -> Result<String, VouchError> {
    Ok(threshold_json::generate_key(min_signers, max_signers)?)
}

pub fn threshold_commit(key_share_json: String) -> Result<String, VouchError> {
    let key_share_json = zeroize::Zeroizing::new(key_share_json);
    Ok(threshold_json::commit(&key_share_json)?)
}

pub fn threshold_sign_share(
    message: Vec<u8>,
    key_share_json: String,
    nonces_b64: String,
    commitments_json: String,
) -> Result<String, VouchError> {
    let key_share_json = zeroize::Zeroizing::new(key_share_json);
    let nonces_b64 = zeroize::Zeroizing::new(nonces_b64);
    Ok(threshold_json::sign_share(
        &message,
        &key_share_json,
        &nonces_b64,
        &commitments_json,
    )?)
}

pub fn threshold_aggregate(
    message: Vec<u8>,
    commitments_json: String,
    shares_json: String,
    group_public_key_json: String,
) -> Result<Vec<u8>, VouchError> {
    Ok(threshold_json::aggregate(
        &message,
        &commitments_json,
        &shares_json,
        &group_public_key_json,
    )?)
}

pub fn recovery_split_secret(
    secret_b64: String,
    threshold: u16,
    shares: u16,
) -> Result<String, VouchError> {
    let secret_b64 = zeroize::Zeroizing::new(secret_b64);
    Ok(recovery_json::split_secret(&secret_b64, threshold, shares)?)
}

pub fn recovery_combine_shares(shares_json: String) -> Result<String, VouchError> {
    let shares_json = zeroize::Zeroizing::new(shares_json);
    Ok(recovery_json::combine_shares(&shares_json)?)
}

pub fn recovery_split_identity(
    seed_b64: String,
    threshold: u16,
    shares: u16,
) -> Result<String, VouchError> {
    let seed_b64 = zeroize::Zeroizing::new(seed_b64);
    Ok(recovery_json::split_identity(&seed_b64, threshold, shares)?)
}

pub fn recovery_split_identity_keys(
    identity_json: String,
    threshold: u16,
    shares: u16,
) -> Result<String, VouchError> {
    let identity_json = zeroize::Zeroizing::new(identity_json);
    Ok(recovery_json::split_identity_keys(
        &identity_json,
        threshold,
        shares,
    )?)
}

pub fn recovery_recover_identity(shares_json: String, did: String) -> Result<String, VouchError> {
    let shares_json = zeroize::Zeroizing::new(shares_json);
    Ok(recovery_json::recover_identity(&shares_json, &did)?)
}

/// The ML-DSA level a name gives: "ML-DSA-44" (also when none is given),
/// "ML-DSA-65" or "ML-DSA-87".
fn mldsa_level(level: Option<&str>) -> Result<vouch_core::pq::MlDsaLevel, VouchError> {
    match level {
        None => Ok(vouch_core::pq::MlDsaLevel::L44),
        Some(name) => vouch_core::pq::MlDsaLevel::of_name(name).ok_or_else(|| {
            VouchError::from(vouch_core::CoreError::Json(
                "the ML-DSA level is ML-DSA-44, ML-DSA-65 or ML-DSA-87".into(),
            ))
        }),
    }
}

/// A new ML-DSA key pair of a level (ML-DSA-44 when none is named).
pub fn generate_mldsa(level: Option<String>) -> Result<MlDsaKeyPair, VouchError> {
    let kp = pq::MlDsaKeyPair::generate(mldsa_level(level.as_deref())?)?;
    Ok(MlDsaKeyPair {
        secret_key: kp.secret_key().to_vec(),
        public_key: kp.public_key().to_vec(),
    })
}

/// Sign raw bytes with an ML-DSA key; the key's length says its level. The
/// signature carries the fixed FIPS 204 context "vouch-raw-v1", so it never
/// checks as a credential proof (which signs with an empty context). Check it
/// with [`mldsa_verify`].
pub fn mldsa_sign(
    secret: Vec<u8>,
    public_key: Vec<u8>,
    message: Vec<u8>,
) -> Result<Vec<u8>, VouchError> {
    let secret = zeroize::Zeroizing::new(secret);
    let kp = pq::MlDsaKeyPair::from_bytes(&secret, &public_key)?;
    Ok(kp.sign_raw(&message)?)
}

/// Verify a raw ML-DSA signature made by [`mldsa_sign`] (the context
/// "vouch-raw-v1"); the key's length says its level. A key of no ML-DSA level
/// is an error.
pub fn mldsa_verify(
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
) -> Result<bool, VouchError> {
    let level = vouch_core::pq::MlDsaLevel::of_public_len(public_key.len()).ok_or_else(|| {
        VouchError::from(vouch_core::CoreError::InvalidKeyLength {
            expected: vouch_core::pq::MLDSA44_PUBLIC_LEN,
            got: public_key.len(),
        })
    })?;
    Ok(pq::verify_raw(level, &public_key, &message, &signature)?)
}

#[allow(clippy::too_many_arguments)]
pub fn sign_dual(
    credential_json: String,
    ed25519_seed: Vec<u8>,
    mldsa_secret: Vec<u8>,
    mldsa_public: Vec<u8>,
    ed25519_vm: String,
    mldsa_vm: String,
    created: String,
) -> Result<String, VouchError> {
    let ed25519_seed = zeroize::Zeroizing::new(ed25519_seed);
    let mldsa_secret = zeroize::Zeroizing::new(mldsa_secret);
    let ml = pq::MlDsaKeyPair::from_bytes(&mldsa_secret, &mldsa_public)?;
    Ok(hybrid::sign_dual(
        &parse_credential(&credential_json)?,
        &ed25519_seed,
        &ml,
        &ed25519_vm,
        &mldsa_vm,
        &created,
    )?
    .to_string())
}

pub fn verify_dual(
    credential_json: String,
    ed25519_public: Vec<u8>,
    mldsa_public: Vec<u8>,
) -> Result<bool, VouchError> {
    Ok(hybrid::verify_dual(
        &parse_credential(&credential_json)?,
        &ed25519_public,
        &mldsa_public,
    )?)
}

/// Generate an SLH-DSA-SHA2-128s (FIPS 205) key pair: a 64-byte secret key
/// and a 32-byte public key.
pub fn generate_slhdsa128() -> Result<SlhDsaKeyPair, VouchError> {
    let kp = vouch_core::slh::SlhDsa128KeyPair::generate()?;
    Ok(SlhDsaKeyPair {
        secret_key: kp.secret_key().to_vec(),
        public_key: kp.public_key().to_vec(),
        multikey: vouch_core::multikey::encode_slhdsa128_public(&kp.public_key())?,
    })
}

/// Sign a message with an SLH-DSA-SHA2-128s secret key (64 bytes; it must
/// hold its own public key). Returns the 7856-byte signature. Signing is
/// hedged, so two signatures over one message differ.
pub fn slhdsa128_sign(secret: Vec<u8>, message: Vec<u8>) -> Result<Vec<u8>, VouchError> {
    let secret = zeroize::Zeroizing::new(secret);
    let kp = vouch_core::slh::SlhDsa128KeyPair::from_secret(&secret)?;
    Ok(kp.sign(&message)?)
}

/// Verify an SLH-DSA-SHA2-128s signature (7856 bytes) over a message with a
/// 32-byte public key. A key or a signature of another length is an error.
pub fn slhdsa128_verify(
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
) -> Result<bool, VouchError> {
    Ok(vouch_core::slh::verify(&public_key, &message, &signature)?)
}

/// Encode a 32-byte SLH-DSA-SHA2-128s public key as a Multikey ("u" plus
/// base64url, the form the cryptosuite's draft uses).
pub fn encode_slhdsa128_multikey(public_key: Vec<u8>) -> Result<String, VouchError> {
    Ok(vouch_core::multikey::encode_slhdsa128_public(&public_key)?)
}

/// Verify a proof set with the issuer's keys: the Ed25519 proof and every
/// post-quantum proof in it must verify, and a post-quantum proof whose key
/// is not given fails the set (see `vouch_core::hybrid::verify_set`).
pub fn verify_proof_set(
    credential_json: String,
    ed25519_public: Vec<u8>,
    mldsa_public: Option<Vec<u8>>,
    slhdsa_public: Option<Vec<u8>>,
) -> Result<bool, VouchError> {
    Ok(hybrid::verify_set(
        &parse_credential(&credential_json)?,
        &ed25519_public,
        mldsa_public.as_deref(),
        slhdsa_public.as_deref(),
    )?)
}

/// Apply the strict status list profile and read the bit. This does not check
/// the list's signature, issuer or window: a verifier must call
/// [`check_credential_status`] instead.
pub fn verify_status(
    credential_status_json: String,
    status_list_credential_json: String,
) -> Result<bool, VouchError> {
    Ok(status_list::verify_status(
        &parse(&credential_status_json)?,
        &parse(&status_list_credential_json)?,
    )?)
}

/// The full status check a verifier must run for a credential that carries
/// `credentialStatus`: `status_lists_json` is a JSON object mapping each
/// statusListCredential URL to the list fetched from it. Pass no issuer key
/// for a did:key issuer. Returns JSON {ok, reason, detail}.
pub fn check_credential_status(
    credential_json: String,
    status_lists_json: String,
    issuer_public_key: Option<Vec<u8>>,
    issuer_mldsa_public_key: Option<Vec<u8>>,
    now_iso: String,
    clock_skew_seconds: i64,
) -> Result<String, VouchError> {
    let lists = parse(&status_lists_json)?;
    let lists = lists
        .as_object()
        .ok_or_else(|| VouchError::Core("status lists must be a JSON object".into()))?;
    let r = status_list::check_credential_status(
        &parse_credential(&credential_json)?,
        lists,
        issuer_public_key.as_deref(),
        issuer_mldsa_public_key.as_deref(),
        &now_iso,
        clock_skew_seconds,
    )?;
    Ok(serde_json::json!({"ok": r.ok, "reason": r.reason, "detail": r.detail}).to_string())
}

// ---------------------------------------------------------------------------
// Robotics (Phase 5). Thin pass-throughs to the shared JSON facades, so Swift,
// Kotlin/JVM, .NET, and C/C++ get the same robotics surface as Python/TS/Go.
// ---------------------------------------------------------------------------

pub fn robotics_mint_identity(
    robot_seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let robot_seed = zeroize::Zeroizing::new(robot_seed);
    Ok(rjson::mint_robot_identity(&robot_seed, &params_json)?)
}
pub fn robotics_verify_identity(
    credential_json: String,
    robot_public_key: Vec<u8>,
    issuer_did: Option<String>,
    hardware_root_mb: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::verify_robot_identity(
        &credential_json,
        &robot_public_key,
        issuer_did.as_deref(),
        hardware_root_mb.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_config_hash(config_json: String) -> Result<String, VouchError> {
    Ok(rjson::config_hash(&config_json)?)
}
pub fn robotics_build_provenance(
    signer_seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let signer_seed = zeroize::Zeroizing::new(signer_seed);
    Ok(rjson::build_provenance_attestation(
        &signer_seed,
        &params_json,
    )?)
}
pub fn robotics_verify_provenance(
    attestation_json: String,
    public_key: Vec<u8>,
    config_json: Option<String>,
    issuer_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::verify_provenance_attestation(
        &attestation_json,
        &public_key,
        config_json.as_deref(),
        issuer_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_build_scope(
    signer_seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let signer_seed = zeroize::Zeroizing::new(signer_seed);
    Ok(rjson::build_physical_scope_credential(
        &signer_seed,
        &params_json,
    )?)
}
pub fn robotics_check_action(
    scope_credential_json: String,
    action_json: String,
    public_key: Vec<u8>,
    issuer_did: Option<String>,
    robot_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::check_physical_action(
        &scope_credential_json,
        &action_json,
        &public_key,
        issuer_did.as_deref(),
        robot_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_attenuates(parent_json: String, child_json: String) -> Result<bool, VouchError> {
    Ok(rjson::attenuates(&parent_json, &child_json)?)
}
pub fn robotics_build_hello(
    signer_seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let signer_seed = zeroize::Zeroizing::new(signer_seed);
    Ok(rjson::build_hello(&signer_seed, &params_json)?)
}
#[allow(clippy::too_many_arguments)]
pub fn robotics_build_accept(
    signer_seed: Vec<u8>,
    hello_json: String,
    hello_public_key: Vec<u8>,
    policy_json: String,
    params_json: String,
    post_quantum_json: Option<String>,
) -> Result<String, VouchError> {
    let signer_seed = zeroize::Zeroizing::new(signer_seed);
    Ok(rjson::build_accept(
        &signer_seed,
        &hello_json,
        &hello_public_key,
        &policy_json,
        &params_json,
        post_quantum_json.as_deref(),
    )?)
}
#[allow(clippy::too_many_arguments)]
pub fn robotics_verify_accept(
    accept_json: String,
    accept_public_key: Vec<u8>,
    hello_json: String,
    expected_nonce: Option<String>,
    policy_json: Option<String>,
    responder_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::verify_accept(
        &accept_json,
        &accept_public_key,
        &hello_json,
        expected_nonce.as_deref(),
        policy_json.as_deref(),
        responder_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_build_confirm(
    signer_seed: Vec<u8>,
    from_did: String,
    session_json: String,
    created: String,
    params_json: String,
) -> Result<String, VouchError> {
    let signer_seed = zeroize::Zeroizing::new(signer_seed);
    Ok(rjson::build_confirm(
        &signer_seed,
        &from_did,
        &session_json,
        &created,
        &params_json,
    )?)
}
pub fn robotics_verify_confirm(
    confirm_json: String,
    confirm_public_key: Vec<u8>,
    accept_json: String,
    initiator_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<bool, VouchError> {
    Ok(rjson::verify_confirm(
        &confirm_json,
        &confirm_public_key,
        &accept_json,
        initiator_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_genesis_prev_hash() -> String {
    rjson::genesis_prev_hash()
}
#[allow(clippy::too_many_arguments)]
pub fn robotics_blackbox_append(
    key: Vec<u8>,
    seq: u64,
    event: String,
    payload_json: String,
    timestamp: String,
    prev_hash: String,
) -> Result<String, VouchError> {
    Ok(rjson::blackbox_append_entry(
        &key,
        seq,
        &event,
        &payload_json,
        &timestamp,
        &prev_hash,
    )?)
}
pub fn robotics_blackbox_open(entry_json: String, key: Vec<u8>) -> Result<String, VouchError> {
    Ok(rjson::blackbox_open_entry(&entry_json, &key)?)
}
pub fn robotics_verify_chain(
    entries_json: String,
    genesis_prev_hash: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::verify_blackbox_chain(
        &entries_json,
        genesis_prev_hash.as_deref(),
    )?)
}
pub fn robotics_build_killswitch(
    authority_seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let authority_seed = zeroize::Zeroizing::new(authority_seed);
    Ok(rjson::build_killswitch_credential(
        &authority_seed,
        &params_json,
    )?)
}
pub fn robotics_verify_killswitch(
    credential_json: String,
    public_key: Vec<u8>,
    trusted_authorities_json: Option<String>,
    issuer_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::verify_killswitch_credential(
        &credential_json,
        &public_key,
        trusted_authorities_json.as_deref(),
        issuer_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_build_passport(
    signer_seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let signer_seed = zeroize::Zeroizing::new(signer_seed);
    Ok(rjson::build_passport(&signer_seed, &params_json)?)
}
pub fn robotics_encode_passport(passport_json: String) -> Result<String, VouchError> {
    Ok(rjson::encode_passport(&passport_json)?)
}
pub fn robotics_decode_passport(uri: String) -> Result<String, VouchError> {
    Ok(rjson::decode_passport(&uri)?)
}
pub fn robotics_verify_passport(
    passport_json: String,
    public_key: Vec<u8>,
    now_iso: String,
    issuer_did: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::verify_passport(
        &passport_json,
        &public_key,
        &now_iso,
        issuer_did.as_deref(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_verify_passport_uri(
    uri: String,
    public_key: Vec<u8>,
    now_iso: String,
    issuer_did: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::verify_passport_uri(
        &uri,
        &public_key,
        &now_iso,
        issuer_did.as_deref(),
        post_quantum_json.as_deref(),
    )?)
}

// Liveness heartbeat (Phase 5.7).
pub fn robotics_motion_digest(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::motion_digest(&params_json)?)
}
pub fn robotics_validate_motion_digest(digest_json: String) -> Result<bool, VouchError> {
    Ok(rjson::validate_motion_digest(&digest_json)?)
}
pub fn robotics_build_heartbeat(
    robot_seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let robot_seed = zeroize::Zeroizing::new(robot_seed);
    Ok(rjson::build_robot_heartbeat(&robot_seed, &params_json)?)
}
pub fn robotics_verify_heartbeat(
    credential_json: String,
    robot_public_key: Vec<u8>,
    issuer_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::verify_robot_heartbeat(
        &credential_json,
        &robot_public_key,
        issuer_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_is_live(
    credential_json: String,
    now_iso: String,
    interval_seconds: Option<i64>,
    grace_intervals: i64,
) -> Result<bool, VouchError> {
    Ok(rjson::is_live(
        &credential_json,
        &now_iso,
        interval_seconds,
        grace_intervals,
    )?)
}

// Per-credential revocation (Phase 5.8).
pub fn robotics_build_status_entry(
    status_list_credential: String,
    status_list_index: i64,
    status_purpose: String,
    entry_id: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::build_status_list_entry(
        &status_list_credential,
        status_list_index,
        &status_purpose,
        entry_id.as_deref(),
    )?)
}
pub fn robotics_attach_status(
    credential_json: String,
    signer_seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let signer_seed = zeroize::Zeroizing::new(signer_seed);
    Ok(rjson::attach_credential_status(
        &credential_json,
        &signer_seed,
        &params_json,
    )?)
}
pub fn robotics_check_status(
    credential_json: String,
    status_list_credential_json: String,
    status_purpose: String,
) -> Result<bool, VouchError> {
    Ok(rjson::check_credential_status(
        &credential_json,
        &status_list_credential_json,
        &status_purpose,
    )?)
}

// Accountable safety record (Phase 5.9).
pub fn robotics_safety_append(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::safety_append_entry(&params_json)?)
}
pub fn robotics_verify_safety_log(
    entries_json: String,
    genesis_prev_hash: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::verify_safety_log(
        &entries_json,
        genesis_prev_hash.as_deref(),
    )?)
}
pub fn robotics_summarize_safety(
    entries_json: String,
    head: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::summarize_entries(&entries_json, head.as_deref())?)
}
pub fn robotics_build_safety_record(
    signer_seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let signer_seed = zeroize::Zeroizing::new(signer_seed);
    Ok(rjson::build_safety_record(&signer_seed, &params_json)?)
}
pub fn robotics_verify_safety_record(
    credential_json: String,
    public_key: Vec<u8>,
    entries_json: Option<String>,
    issuer_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::verify_safety_record(
        &credential_json,
        &public_key,
        entries_json.as_deref(),
        issuer_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )?)
}

// Perception provenance (Phase 5.10).
pub fn robotics_hash_frame(frame: Vec<u8>) -> String {
    rjson::hash_frame(&frame)
}
pub fn robotics_perception_record(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::perception_record_entry(&params_json)?)
}
pub fn robotics_verify_perception_log(
    entries_json: String,
    genesis_prev_hash: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::verify_perception_log(
        &entries_json,
        genesis_prev_hash.as_deref(),
    )?)
}
pub fn robotics_build_perception(
    robot_seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let robot_seed = zeroize::Zeroizing::new(robot_seed);
    Ok(rjson::build_perception_attestation(
        &robot_seed,
        &params_json,
    )?)
}
pub fn robotics_verify_perception(
    credential_json: String,
    public_key: Vec<u8>,
    frame_mb: Option<String>,
    issuer_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::verify_perception_attestation(
        &credential_json,
        &public_key,
        frame_mb.as_deref(),
        issuer_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_build_lease(
    signer_seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let signer_seed = zeroize::Zeroizing::new(signer_seed);
    Ok(rjson::build_delegation_lease(&signer_seed, &params_json)?)
}
/// The host clock as a protocol time, for robotics verifiers whose caller gives
/// no `now`. The core needs a clock for every window check and never skips one.
/// A caller's `now`, or the host clock when none is given.
fn now_or_host(now_iso: Option<String>) -> String {
    now_iso.unwrap_or_else(host_now_iso)
}

pub(crate) fn host_now_iso() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    vouch_core::time::epoch_seconds_to_iso(secs)
}

pub fn robotics_verify_lease(
    credential_json: String,
    public_key: Vec<u8>,
    now_iso: Option<String>,
    parent_scope_json: Option<String>,
    issuer_did: Option<String>,
    expected_robot: String,
    post_quantum_json: Option<String>,
) -> Result<String, VouchError> {
    // No `now` means the host clock; an empty or malformed `now` is an error.
    Ok(rjson::verify_delegation_lease(
        &credential_json,
        &public_key,
        &now_or_host(now_iso),
        parent_scope_json.as_deref(),
        issuer_did.as_deref(),
        &expected_robot,
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_lease_permits(params_json: String, post_quantum_json: Option<String>) -> Result<bool, VouchError> {
    Ok(rjson::lease_permits(&params_json, &host_now_iso(), post_quantum_json.as_deref())?)
}
pub fn robotics_build_action_approval(
    approver_seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let approver_seed = zeroize::Zeroizing::new(approver_seed);
    Ok(rjson::build_action_approval(&approver_seed, &params_json)?)
}
// ---- robotics parity -------------------------------------------------------

pub fn robotics_build_blackbox_head(
    robot_seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let robot_seed = zeroize::Zeroizing::new(robot_seed);
    Ok(rjson::build_blackbox_head(&robot_seed, &params_json)?)
}
pub fn robotics_verify_blackbox_head(
    params_json: String,
    robot_public_key: Vec<u8>,
    issuer_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::verify_blackbox_head(
        &params_json,
        &robot_public_key,
        issuer_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_verify_perception_segment(
    params_json: String,
    public_key: Vec<u8>,
    issuer_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::verify_perception_segment(
        &params_json,
        &public_key,
        issuer_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_build_release(
    releaser_seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let releaser_seed = zeroize::Zeroizing::new(releaser_seed);
    Ok(rjson::build_release(&releaser_seed, &params_json)?)
}
pub fn robotics_verify_lease_chain(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_lease_chain(&params_json, &host_now_iso(), post_quantum_json.as_deref())?)
}
pub fn robotics_build_revocation_accumulator_root(
    seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    Ok(rjson::build_revocation_accumulator_root(
        &seed,
        &params_json,
        &host_now_iso(),
    )?)
}
pub fn robotics_build_conditional_revocation(
    seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    Ok(rjson::build_conditional_revocation(
        &seed,
        &params_json,
        &host_now_iso(),
    )?)
}
pub fn robotics_build_revocation_renewal(
    seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    Ok(rjson::build_revocation_renewal(
        &seed,
        &params_json,
        &host_now_iso(),
    )?)
}
pub fn robotics_bind_credential_to_bundle(
    seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    Ok(rjson::bind_credential_to_bundle(
        &seed,
        &params_json,
        &host_now_iso(),
    )?)
}
pub fn robotics_build_custody_transfer(
    seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    Ok(rjson::build_custody_transfer(
        &seed,
        &params_json,
        &host_now_iso(),
    )?)
}
pub fn robotics_build_time_quality_attestation(
    seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    Ok(rjson::build_time_quality_attestation(
        &seed,
        &params_json,
        &host_now_iso(),
    )?)
}
pub fn robotics_build_autonomy_schedule(
    seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    Ok(rjson::build_autonomy_schedule(
        &seed,
        &params_json,
        &host_now_iso(),
    )?)
}
pub fn robotics_build_integrity_risk_attestation(
    seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    Ok(rjson::build_integrity_risk_attestation(
        &seed,
        &params_json,
        &host_now_iso(),
    )?)
}
pub fn robotics_build_freshness_token(
    seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    Ok(rjson::build_freshness_token(
        &seed,
        &params_json,
        &host_now_iso(),
    )?)
}
pub fn robotics_build_geoscoped_grant(
    seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    Ok(rjson::build_geoscoped_grant(
        &seed,
        &params_json,
        &host_now_iso(),
    )?)
}
pub fn robotics_build_range_observation(
    seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    Ok(rjson::build_range_observation(
        &seed,
        &params_json,
        &host_now_iso(),
    )?)
}
pub fn robotics_build_proof_of_location(
    seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    Ok(rjson::build_proof_of_location(
        &seed,
        &params_json,
        &host_now_iso(),
    )?)
}
pub fn robotics_build_beam_presence(
    seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    Ok(rjson::build_beam_presence(
        &seed,
        &params_json,
        &host_now_iso(),
    )?)
}
pub fn robotics_build_perception_claim(
    seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    Ok(rjson::build_perception_claim(
        &seed,
        &params_json,
        &host_now_iso(),
    )?)
}
pub fn robotics_build_interaction_attestation(
    seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    Ok(rjson::build_interaction_attestation(
        &seed,
        &params_json,
        &host_now_iso(),
    )?)
}
pub fn robotics_build_presence_attestation(
    seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    Ok(rjson::build_presence_attestation(
        &seed,
        &params_json,
        &host_now_iso(),
    )?)
}
pub fn robotics_build_distress_attestation(
    seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    Ok(rjson::build_distress_attestation(
        &seed,
        &params_json,
        &host_now_iso(),
    )?)
}
pub fn robotics_build_trust_state_update(
    seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    Ok(rjson::build_trust_state_update(
        &seed,
        &params_json,
        &host_now_iso(),
    )?)
}
pub fn robotics_build_key_continuity_predelegation(
    seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    Ok(rjson::build_key_continuity_predelegation(
        &seed,
        &params_json,
        &host_now_iso(),
    )?)
}
pub fn robotics_build_continuity_approval(
    seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    Ok(rjson::build_continuity_approval(
        &seed,
        &params_json,
        &host_now_iso(),
    )?)
}
pub fn robotics_build_robot_identity(
    seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    Ok(rjson::build_robot_identity(
        &seed,
        &params_json,
        &host_now_iso(),
    )?)
}
pub fn robotics_sparse_merkle_root(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::sparse_merkle_root(&params_json, &host_now_iso())?)
}
pub fn robotics_build_non_revocation_proof(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::build_non_revocation_proof(
        &params_json,
        &host_now_iso(),
    )?)
}
pub fn robotics_verify_non_revocation_proof(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::verify_non_revocation_proof(
        &params_json,
        &host_now_iso(),
    )?)
}
pub fn robotics_verify_conditional_revocation(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_conditional_revocation(
        &params_json,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_conditional_revocation_active(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::conditional_revocation_active(
        &params_json,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_verify_non_revocation(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_non_revocation(&params_json, &host_now_iso(), post_quantum_json.as_deref())?)
}
pub fn robotics_verify_bundle_trust(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_bundle_trust(&params_json, &host_now_iso(), post_quantum_json.as_deref())?)
}
pub fn robotics_verify_custody_transfer(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_custody_transfer(
        &params_json,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_custody_chain_ok(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::custody_chain_ok(&params_json, &host_now_iso(), post_quantum_json.as_deref())?)
}
pub fn robotics_verify_time_quality_attestation(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_time_quality_attestation(
        &params_json,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_time_quality_permits(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::time_quality_permits(&params_json, &host_now_iso())?)
}
pub fn robotics_schedule_problem(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::schedule_problem(&params_json, &host_now_iso())?)
}
pub fn robotics_verify_autonomy_schedule(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_autonomy_schedule(
        &params_json,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_select_envelope(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::select_envelope(&params_json, &host_now_iso())?)
}
pub fn robotics_autonomy_permits(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::autonomy_permits(&params_json, &host_now_iso())?)
}
pub fn robotics_integrity_attestation_hash(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::integrity_attestation_hash(
        &params_json,
        &host_now_iso(),
    )?)
}
pub fn robotics_verify_integrity_risk_attestation(
    params_json: String,
    post_quantum_json: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::verify_integrity_risk_attestation(
        &params_json,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_verify_integrity_chain(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_integrity_chain(
        &params_json,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_integrity_authority_level(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::integrity_authority_level(
        &params_json,
        &host_now_iso(),
    )?)
}
pub fn robotics_verify_freshness_token(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_freshness_token(
        &params_json,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_epoch_gap_budget(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::epoch_gap_budget(&params_json, &host_now_iso())?)
}
pub fn robotics_epoch_acceptable(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::epoch_acceptable(&params_json, &host_now_iso())?)
}
pub fn robotics_nonce_acceptable(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::nonce_acceptable(&params_json, &host_now_iso())?)
}
pub fn robotics_decay_weight(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::decay_weight(&params_json, &host_now_iso())?)
}
pub fn robotics_decay_permits(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::decay_permits(&params_json, &host_now_iso())?)
}
pub fn robotics_region_contains(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::region_contains(&params_json, &host_now_iso())?)
}
pub fn robotics_region_attenuates(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::region_attenuates(&params_json, &host_now_iso())?)
}
pub fn robotics_verify_geoscoped_grant(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_geoscoped_grant(
        &params_json,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_geoscope_permits(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::geoscope_permits(&params_json, &host_now_iso())?)
}
pub fn robotics_verify_range_observation(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_range_observation(
        &params_json,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_count_consistent(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::count_consistent(&params_json, &host_now_iso(), post_quantum_json.as_deref())?)
}
pub fn robotics_location_confirmed(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::location_confirmed(&params_json, &host_now_iso(), post_quantum_json.as_deref())?)
}
pub fn robotics_kinematically_reachable(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::kinematically_reachable(
        &params_json,
        &host_now_iso(),
    )?)
}
pub fn robotics_within_beam(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::within_beam(&params_json, &host_now_iso())?)
}
pub fn robotics_verify_beam_presence(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_beam_presence(&params_json, &host_now_iso(), post_quantum_json.as_deref())?)
}
pub fn robotics_propagate_two_body(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::propagate_two_body(&params_json, &host_now_iso())?)
}
pub fn robotics_reachable_two_body(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::reachable_two_body(&params_json, &host_now_iso())?)
}
pub fn robotics_verify_perception_claim(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_perception_claim(
        &params_json,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_cross_check_perception(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::cross_check_perception(
        &params_json,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_verify_interaction_attestation(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_interaction_attestation(
        &params_json,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_node_standing(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::node_standing(&params_json, &host_now_iso(), post_quantum_json.as_deref())?)
}
pub fn robotics_expected_range_m(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::expected_range_m(&params_json, &host_now_iso())?)
}
pub fn robotics_radial_velocity_mps(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::radial_velocity_mps(&params_json, &host_now_iso())?)
}
pub fn robotics_expected_doppler_hz(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::expected_doppler_hz(&params_json, &host_now_iso())?)
}
pub fn robotics_check_presence(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::check_presence(&params_json, &host_now_iso())?)
}
pub fn robotics_verify_presence_attestation(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_presence_attestation(
        &params_json,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_provenance_attestation_id(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::provenance_attestation_id(
        &params_json,
        &host_now_iso(),
    )?)
}
pub fn robotics_verify_provenance_chain(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_provenance_chain(
        &params_json,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_verify_distress_attestation(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_distress_attestation(
        &params_json,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_is_quarantined(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::is_quarantined(&params_json, &host_now_iso(), post_quantum_json.as_deref())?)
}
pub fn robotics_verify_trust_state_update(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_trust_state_update(
        &params_json,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_accept_trust_state_update(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::accept_trust_state_update(
        &params_json,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_verify_key_continuity(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_key_continuity(&params_json, &host_now_iso(), post_quantum_json.as_deref())?)
}
pub fn robotics_preserves_or_narrows(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::preserves_or_narrows(&params_json, &host_now_iso())?)
}
pub fn robotics_verify_robot_identity_chain(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::verify_robot_identity_chain(
        &params_json,
        &host_now_iso(),
    )?)
}
pub fn robotics_verify_chain_against_head(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::verify_chain_against_head(
        &params_json,
        &host_now_iso(),
    )?)
}
pub fn robotics_validate_safety_summary(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::validate_safety_summary(
        &params_json,
        &host_now_iso(),
    )?)
}
pub fn robotics_build_safety_evidence(
    robot_seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let robot_seed = zeroize::Zeroizing::new(robot_seed);
    Ok(rjson::build_safety_evidence(&robot_seed, &params_json)?)
}
pub fn robotics_verify_safety_evidence(
    credential_json: String,
    robot_public_key: Vec<u8>,
    entries_json: String,
    issuer_did: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::verify_safety_evidence(
        &credential_json,
        &robot_public_key,
        &entries_json,
        issuer_did.as_deref(),
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_build_odd_credential(
    seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    Ok(rjson::build_odd_credential(&seed, &params_json)?)
}
pub fn robotics_build_odd_conformance(
    seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    Ok(rjson::build_odd_conformance(&seed, &params_json)?)
}
pub fn robotics_build_human_handover(
    seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    Ok(rjson::build_human_handover(&seed, &params_json)?)
}
pub fn robotics_build_handover_ack(
    seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    Ok(rjson::build_handover_ack(&seed, &params_json)?)
}
pub fn robotics_build_validity_root(
    seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    Ok(rjson::build_validity_root(&seed, &params_json)?)
}
pub fn robotics_verify_odd_credential(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_odd_credential(&params_json, &host_now_iso(), post_quantum_json.as_deref())?)
}
pub fn robotics_verify_odd_conformance(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_odd_conformance(
        &params_json,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_verify_human_handover(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_human_handover(&params_json, &host_now_iso(), post_quantum_json.as_deref())?)
}
pub fn robotics_verify_handover_ack(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_handover_ack(&params_json, &host_now_iso(), post_quantum_json.as_deref())?)
}
pub fn robotics_verify_validity_witness(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_validity_witness(
        &params_json,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_evaluate_snapshot_freshness(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::evaluate_snapshot_freshness(
        &params_json,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_check_credential_status_signed(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::check_credential_status_signed(
        &params_json,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_verify_passport_summary(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_passport_summary(
        &params_json,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_check_in_domain(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::check_in_domain(&params_json)?)
}
pub fn robotics_build_validity_witness(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::build_validity_witness(&params_json)?)
}
pub fn robotics_build_swarm_membership(
    seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    Ok(rjson::build_swarm_membership(&seed, &params_json)?)
}
pub fn robotics_verify_swarm_membership(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_swarm_membership(
        &params_json,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_build_collective_action(
    seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    Ok(rjson::build_collective_action(&seed, &params_json)?)
}
pub fn robotics_verify_collective_action(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_collective_action(
        &params_json,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_build_control_handoff(
    seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let seed = zeroize::Zeroizing::new(seed);
    Ok(rjson::build_control_handoff(&seed, &params_json)?)
}
pub fn robotics_verify_control_handoff(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_control_handoff(
        &params_json,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_verify_control_chain(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_control_chain(&params_json, &host_now_iso(), post_quantum_json.as_deref())?)
}
pub fn robotics_controller_at(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::controller_at(&params_json)?)
}
pub fn robotics_check_control_continuity(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::check_control_continuity(&params_json)?)
}
pub fn robotics_verify_action_authorization(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_action_authorization(
        &params_json,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_build_ownership_transfer(
    current_owner_seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let current_owner_seed = zeroize::Zeroizing::new(current_owner_seed);
    Ok(rjson::build_ownership_transfer(
        &current_owner_seed,
        &params_json,
    )?)
}
pub fn robotics_verify_ownership_transfer(
    credential_json: String,
    public_key: Vec<u8>,
    issuer_did: Option<String>,
    robot_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::verify_ownership_transfer(
        &credential_json,
        &public_key,
        issuer_did.as_deref(),
        robot_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_verify_custody_chain(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_custody_chain(&params_json, &host_now_iso(), post_quantum_json.as_deref())?)
}
pub fn robotics_build_key_rotation(
    old_key_seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let old_key_seed = zeroize::Zeroizing::new(old_key_seed);
    Ok(rjson::build_key_rotation(&old_key_seed, &params_json)?)
}
pub fn robotics_verify_key_rotation(
    credential_json: String,
    old_public_key: Vec<u8>,
    robot_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::verify_key_rotation(
        &credential_json,
        &old_public_key,
        robot_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_verify_key_history(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_key_history(&params_json, &host_now_iso(), post_quantum_json.as_deref())?)
}
pub fn robotics_build_decommission(
    signer_seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let signer_seed = zeroize::Zeroizing::new(signer_seed);
    Ok(rjson::build_decommission(&signer_seed, &params_json)?)
}
pub fn robotics_verify_decommission(
    credential_json: String,
    public_key: Vec<u8>,
    trusted_authorities_json: Option<String>,
    issuer_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::verify_decommission(
        &credential_json,
        &public_key,
        trusted_authorities_json.as_deref(),
        issuer_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_check_conformance(
    credentials_json: String,
    profile_id: String,
) -> Result<String, VouchError> {
    Ok(rjson::check_conformance(&credentials_json, &profile_id)?)
}
pub fn robotics_report_digest(report_json: String) -> Result<String, VouchError> {
    Ok(rjson::report_digest(&report_json)?)
}
pub fn robotics_build_conformance_attestation(
    signer_seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let signer_seed = zeroize::Zeroizing::new(signer_seed);
    Ok(rjson::build_conformance_attestation(
        &signer_seed,
        &params_json,
    )?)
}
pub fn robotics_verify_conformance_attestation(
    credential_json: String,
    public_key: Vec<u8>,
    issuer_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::verify_conformance_attestation(
        &credential_json,
        &public_key,
        issuer_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_sign_pq(
    credential_json: String,
    ed25519_seed: Vec<u8>,
    mldsa_secret: Vec<u8>,
    mldsa_public: Vec<u8>,
    created: String,
) -> Result<String, VouchError> {
    let ed25519_seed = zeroize::Zeroizing::new(ed25519_seed);
    let mldsa_secret = zeroize::Zeroizing::new(mldsa_secret);
    Ok(rjson::sign_pq(
        &credential_json,
        &ed25519_seed,
        &mldsa_secret,
        &mldsa_public,
        &created,
    )?)
}
pub fn robotics_is_pq(credential_json: String) -> Result<bool, VouchError> {
    Ok(rjson::is_pq(&credential_json)?)
}
pub fn robotics_verify_pq(
    credential_json: String,
    ed25519_public: Vec<u8>,
    mldsa_public: Vec<u8>,
) -> Result<bool, VouchError> {
    Ok(rjson::verify_pq(
        &credential_json,
        &ed25519_public,
        &mldsa_public,
    )?)
}
pub fn robotics_verify_robot_credential(
    credential_json: String,
    ed25519_public: Vec<u8>,
    mldsa_public: Option<Vec<u8>>,
    issuer_did: Option<String>,
    now_iso: Option<String>,
    require_post_quantum: Option<bool>,
) -> Result<bool, VouchError> {
    Ok(rjson::verify_robot_credential(
        &credential_json,
        &ed25519_public,
        mldsa_public.as_deref(),
        issuer_did.as_deref(),
        &now_or_host(now_iso),
        require_post_quantum.unwrap_or(true),
    )?)
}
pub fn robotics_migrate_to_pq(
    credential_json: String,
    ed25519_seed: Vec<u8>,
    mldsa_secret: Vec<u8>,
    mldsa_public: Vec<u8>,
    created: String,
) -> Result<String, VouchError> {
    let ed25519_seed = zeroize::Zeroizing::new(ed25519_seed);
    let mldsa_secret = zeroize::Zeroizing::new(mldsa_secret);
    Ok(rjson::migrate_to_pq(
        &credential_json,
        &ed25519_seed,
        &mldsa_secret,
        &mldsa_public,
        &created,
    )?)
}
pub fn robotics_build_embodiment(
    agent_seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let agent_seed = zeroize::Zeroizing::new(agent_seed);
    Ok(rjson::build_embodiment(&agent_seed, &params_json)?)
}
pub fn robotics_verify_embodiment(
    credential_json: String,
    agent_public_key: Vec<u8>,
    issuer_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::verify_embodiment(
        &credential_json,
        &agent_public_key,
        issuer_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_verify_continuity_chain(
    params_json: String,
    agent_public_key: Vec<u8>,
    post_quantum_json: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::verify_continuity_chain(
        &params_json,
        &agent_public_key,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_check_no_fork(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::check_no_fork(&params_json)?)
}
/// Every robotics facade through one entry point (see
/// `vouch_core::robotics_call`). The request may carry a seed: this copy is
/// wiped.
pub fn robotics_call(name: String, request_json: String) -> Result<String, VouchError> {
    robotics_call_limited(name, request_json, 0, 0)
}
/// [`robotics_call`] with the host's limits for the log and history facades
/// (0 keeps the default of 64 MiB and 1,000,000 items; refused above the
/// hard ceiling of 1 GiB and 50,000,000 items).
pub fn robotics_call_limited(
    name: String,
    request_json: String,
    max_input_bytes: u64,
    max_items: u64,
) -> Result<String, VouchError> {
    // The request can carry key material: it is wiped when dropped, on every
    // path out of this function.
    let request = zeroize::Zeroizing::new(request_json);
    let defaults = vouch_core::robotics_json::LogLimits::DEFAULT;
    let out = vouch_core::robotics_json::LogLimits::new(
        if max_input_bytes == 0 {
            defaults.max_bytes as u64
        } else {
            max_input_bytes
        },
        if max_items == 0 {
            defaults.max_items as u64
        } else {
            max_items
        },
    )
    .and_then(|limits| {
        vouch_core::robotics_call::call_limited(&name, &request, &host_now_iso(), limits)
    });
    Ok(out?)
}
pub fn robotics_build_handoff(
    receiver_seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let receiver_seed = zeroize::Zeroizing::new(receiver_seed);
    Ok(rjson::build_handoff(&receiver_seed, &params_json)?)
}
pub fn robotics_verify_handoff(
    credential_json: String,
    receiver_public_key: Vec<u8>,
    issuer_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::verify_handoff(
        &credential_json,
        &receiver_public_key,
        issuer_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_verify_handoff_chain(params_json: String, post_quantum_json: Option<String>) -> Result<String, VouchError> {
    Ok(rjson::verify_handoff_chain(&params_json, &host_now_iso(), post_quantum_json.as_deref())?)
}
pub fn robotics_holder_at(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::holder_at(&params_json)?)
}
pub fn robotics_locate_condition_change(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::locate_condition_change(&params_json)?)
}
pub fn robotics_build_access_grant(
    operator_seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let operator_seed = zeroize::Zeroizing::new(operator_seed);
    Ok(rjson::build_access_grant(&operator_seed, &params_json)?)
}
pub fn robotics_verify_access_grant(
    credential_json: String,
    operator_public_key: Vec<u8>,
    post_quantum_json: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::verify_access_grant(
        &credential_json,
        &operator_public_key,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_build_access_request(
    robot_seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let robot_seed = zeroize::Zeroizing::new(robot_seed);
    Ok(rjson::build_access_request(&robot_seed, &params_json)?)
}
pub fn robotics_authorize_access(
    params_json: String,
    operator_public_key: Vec<u8>,
    robot_public_key: Vec<u8>,
    post_quantum_json: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::authorize_access(
        &params_json,
        &operator_public_key,
        &robot_public_key,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_attenuates_grant(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::attenuates_grant(&params_json)?)
}

// Fused-sensor provenance (Phase 5.18).
pub fn robotics_fusion_inputs_digest(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::fusion_inputs_digest(&params_json)?)
}
pub fn robotics_hash_fused_output(output: Vec<u8>) -> String {
    rjson::hash_fused_output(&output)
}
pub fn robotics_build_fused_attestation(
    robot_seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let robot_seed = zeroize::Zeroizing::new(robot_seed);
    Ok(rjson::build_fused_attestation(&robot_seed, &params_json)?)
}
pub fn robotics_verify_fused_attestation(
    credential_json: String,
    public_key: Vec<u8>,
    fused_output_mb: Option<String>,
    issuer_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::verify_fused_attestation(
        &credential_json,
        &public_key,
        fused_output_mb.as_deref(),
        issuer_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_verify_fusion_inputs(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::verify_fusion_inputs(&params_json)?)
}

// Wear and degradation attestation (Phase 5.19).
pub fn robotics_build_wear_attestation(
    robot_seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let robot_seed = zeroize::Zeroizing::new(robot_seed);
    Ok(rjson::build_wear_attestation(&robot_seed, &params_json)?)
}
pub fn robotics_verify_wear_attestation(
    credential_json: String,
    public_key: Vec<u8>,
    issuer_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::verify_wear_attestation(
        &credential_json,
        &public_key,
        issuer_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_verify_wear_chain(
    params_json: String,
    public_key: Vec<u8>,
    post_quantum_json: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::verify_wear_chain(
        &params_json,
        &public_key,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_attenuate_for_wear(params_json: String) -> Result<String, VouchError> {
    Ok(rjson::attenuate_for_wear(&params_json)?)
}

// Bystander-consent evidence (Phase 5.20).
pub fn robotics_hash_capture(capture: Vec<u8>) -> String {
    rjson::hash_capture(&capture)
}
pub fn robotics_build_consent_token(
    bystander_seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let bystander_seed = zeroize::Zeroizing::new(bystander_seed);
    Ok(rjson::build_consent_token(&bystander_seed, &params_json)?)
}
pub fn robotics_verify_consent_token(
    params_json: String,
    bystander_public_key: Vec<u8>,
    post_quantum_json: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::verify_consent_token(
        &params_json,
        &bystander_public_key,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}
pub fn robotics_build_consent_evidence(
    robot_seed: Vec<u8>,
    params_json: String,
) -> Result<String, VouchError> {
    let robot_seed = zeroize::Zeroizing::new(robot_seed);
    Ok(rjson::build_consent_evidence(&robot_seed, &params_json)?)
}
pub fn robotics_verify_consent_evidence(
    params_json: String,
    robot_public_key: Vec<u8>,
    post_quantum_json: Option<String>,
) -> Result<String, VouchError> {
    Ok(rjson::verify_consent_evidence(
        &params_json,
        &robot_public_key,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )?)
}

// ---------------------------------------------------------------------------
// The verifier's decision, the reference issuer, authority state and reasoned
// actions: JSON in, JSON out, the same entry points as the C ABI, WASM and the
// Go sidecar.
// ---------------------------------------------------------------------------

/// Decide whether to accept a credential (see `vouch_verify_decision`).
pub fn verify_decision(request_json: String) -> Result<String, VouchError> {
    Ok(vouch_core::decision::decide_json(&parse(&request_json)?)?.to_string())
}

/// What to fetch before `verify_decision` (see `vouch_verify_inputs_needed`).
pub fn verify_inputs_needed(request_json: String) -> Result<String, VouchError> {
    Ok(vouch_core::decision::fetch_plan_json(&parse(&request_json)?)?.to_string())
}

/// The replay key and keep-until of a verified credential.
pub fn replay_identity(request_json: String) -> Result<String, VouchError> {
    Ok(vouch_core::decision::replay_identity_json(&parse(&request_json)?)?.to_string())
}

/// Issue a Vouch Credential as the reference Signer does (see
/// `vouch_issue_credential`). The core wipes its copy of the request.
pub fn issue_credential(request_json: String) -> Result<String, VouchError> {
    Ok(vouch_core::issuance::issue_json_text(request_json)?.to_string())
}

/// Check the proofs of a parent grant or grant chain with the keys at hand
/// (see `vouch_check_parent_grants`).
pub fn check_parent_grants(request_json: String) -> Result<String, VouchError> {
    Ok(vouch_core::issuance::check_parent_grants_json(&parse(&request_json)?)?.to_string())
}

/// AuthorityState rules, {"fn": "build" | "verify" | "readEpoch" |
/// "readStatus" | "freshnessRule", ...}.
pub fn authority_state_rules(request_json: String) -> Result<String, VouchError> {
    Ok(vouch_core::authority_state::rules_json(&parse(&request_json)?)?.to_string())
}

/// Authority Freshness from a JSON request (see
/// `vouch_evaluate_authority_freshness`).
pub fn evaluate_authority_freshness_json(request_json: String) -> Result<String, VouchError> {
    Ok(vouch_core::authority_state::freshness_json(&parse(&request_json)?)?.to_string())
}

/// Build and sign an AuthorityState (see `vouch_sign_authority_state`).
pub fn sign_authority_state(request_json: String) -> Result<String, VouchError> {
    // The request carries the seed: the text and every parsed string are
    // wiped once the state is signed.
    let request_json = zeroize::Zeroizing::new(request_json);
    let mut request = parse(&request_json)?;
    let out = c_api::sign_authority_state_json(&request).map_err(VouchError::Core);
    vouch_core::jcs::wipe_strings(&mut request);
    out
}

/// Why a live pass's authority fields are not well formed, or None.
pub fn live_pass_authority_problem(subject_json: String) -> Result<Option<String>, VouchError> {
    Ok(vouch_core::authority_state::live_pass_authority_problem(
        &parse(&subject_json)?,
    ))
}

/// Reasoned actions and the event-triggered intent recheck (see
/// `vouch_reasoning_rules`).
pub fn reasoning_rules(request_json: String) -> Result<String, VouchError> {
    let deep = vouch_core::jcs::needs_deep_stack(&request_json);
    vouch_core::jcs::on_deep_stack(deep, || {
        Ok(vouch_core::jcs::secret_json_text(
            vouch_core::reasoning_json::rules_json_text(request_json)?,
        ))
    })
}

/// Data Integrity proofs and key formats (see `vouch_proof_rules`). The core
/// wipes its copy of the request.
pub fn proof_rules(request_json: String) -> Result<String, VouchError> {
    let deep = vouch_core::jcs::needs_deep_stack(&request_json);
    vouch_core::jcs::on_deep_stack(deep, || {
        Ok(vouch_core::jcs::secret_json_text(
            vouch_core::proof_json::rules_json_text(request_json)?,
        ))
    })
}

/// The protocol time rules (see `vouch_time_rules`).
pub fn time_rules(request_json: String) -> Result<String, VouchError> {
    Ok(vouch_core::time_json::rules_json(&parse(&request_json)?)?.to_string())
}

/// The root of trust rules (see `vouch_root_of_trust_rules`).
pub fn root_of_trust_rules(request_json: String) -> Result<String, VouchError> {
    vouch_core::jcs::on_deep_stack(vouch_core::jcs::needs_deep_stack(&request_json), || {
        Ok(vouch_core::root_of_trust::rules_json_text(&request_json)?.to_string())
    })
}

/// The recovery rules (see `vouch_recovery_rules`). The core wipes its copy
/// of the request.
pub fn recovery_rules(request_json: String) -> Result<String, VouchError> {
    Ok(vouch_core::jcs::secret_json_text(
        vouch_core::recovery_json::rules_json_text(request_json)?,
    ))
}

/// The status list rules (see `vouch_status_list_rules`).
pub fn status_list_rules(request_json: String) -> Result<String, VouchError> {
    Ok(vouch_core::status_list::rules_json(&parse(&request_json)?)?.to_string())
}

/// Run one rule of the core over a JSON request.
fn json_rule(
    request_json: String,
    rule: fn(&Value) -> vouch_core::Result<Value>,
) -> Result<String, VouchError> {
    Ok(rule(&parse(&request_json)?)?.to_string())
}

/// [`json_rule`] for a rule whose request or answer may hold a secret.
fn secret_json_rule(
    request_json: String,
    rule: fn(String) -> vouch_core::Result<Value>,
) -> Result<String, VouchError> {
    Ok(vouch_core::jcs::secret_json_text(rule(request_json)?))
}

/// A credential's shape, dates and proof fields, with no signature checked
/// (see `vouch_check_structure_only`).
pub fn check_structure_only(request_json: String) -> Result<String, VouchError> {
    json_rule(request_json, vouch_core::decision::structure_only_json)
}

/// Only the delegation chain of a decision request (see
/// `vouch_verify_delegation_chain_request`).
pub fn verify_delegation_chain_request(request_json: String) -> Result<String, VouchError> {
    json_rule(request_json, |request| {
        vouch_core::decision::delegation_chain_json_with_clock(
            request,
            vouch_core::did_webvh::LogClock::System,
        )
    })
}

/// A trusted root as a DID (see `vouch_normalize_trusted_root`).
pub fn normalize_trusted_root(request_json: String) -> Result<String, VouchError> {
    json_rule(request_json, vouch_core::decision::normalize_root_json)
}

/// The guard's session check (see `vouch_guard_session_refusal`).
pub fn guard_session_refusal(request_json: String) -> Result<String, VouchError> {
    json_rule(request_json, vouch_core::live_pass::session_refusal_json)
}

/// The guard's authority check (see `vouch_guard_authority_refusal`).
pub fn guard_authority_refusal(request_json: String) -> Result<String, VouchError> {
    json_rule(request_json, vouch_core::live_pass::authority_refusal_json)
}

/// Verify a LivePass (see `vouch_verify_live_pass`).
pub fn verify_live_pass(request_json: String) -> Result<String, VouchError> {
    json_rule(request_json, vouch_core::live_pass::verify_live_pass_json)
}

/// A LivePass's trust at a moment (see `vouch_evaluate_trust`).
pub fn evaluate_trust(request_json: String) -> Result<String, VouchError> {
    json_rule(request_json, vouch_core::live_pass::evaluate_trust_json)
}

/// The heartbeat lineage rules (see `vouch_lineage_rules`).
pub fn lineage_rules(request_json: String) -> Result<String, VouchError> {
    json_rule(request_json, vouch_core::lineage::rules_json)
}

/// The delegation links for signing under a parent grant (see
/// `vouch_delegation_links`).
pub fn delegation_links(request_json: String) -> Result<String, VouchError> {
    json_rule(request_json, vouch_core::issuance::delegation_links_json)
}

/// The grant chain rules (see `vouch_grant_chain_rules`).
pub fn grant_chain_rules(request_json: String) -> Result<String, VouchError> {
    json_rule(request_json, vouch_core::grant_chain::rules_json)
}

/// The capability rules (see `vouch_attenuation_rules`).
pub fn attenuation_rules(request_json: String) -> Result<String, VouchError> {
    json_rule(request_json, vouch_core::attenuation::rules_json)
}

/// An error when the text is not JSON or names a key twice in one object. Keys
/// are compared after unescaping.
pub fn check_json_no_duplicates(text: String) -> Result<(), VouchError> {
    vouch_core::authority_state::parse_json_no_duplicates(&text)?;
    Ok(())
}

/// The 32-byte public key of a saved SLH-DSA-SHA2-128s secret key (64 bytes).
/// A secret key that does not hold its own public key is an error.
pub fn slhdsa128_public_key(secret: Vec<u8>) -> Result<Vec<u8>, VouchError> {
    let secret = zeroize::Zeroizing::new(secret);
    let kp = vouch_core::slh::SlhDsa128KeyPair::from_secret(&secret)?;
    Ok(kp.public_key().to_vec())
}

/// The policy rules (see `vouch_policy_rules`).
pub fn policy_rules(request_json: String) -> Result<String, VouchError> {
    json_rule(request_json, vouch_core::policy::rules_json)
}

/// The guard rules (see `vouch_guard_rules`).
pub fn guard_rules(request_json: String) -> Result<String, VouchError> {
    json_rule(request_json, vouch_core::guard::rules_json)
}

/// The accountability rules (see `vouch_accountability_rules`).
pub fn accountability_rules(request_json: String) -> Result<String, VouchError> {
    secret_json_rule(
        request_json,
        vouch_core::accountability_json::rules_json_text,
    )
}

/// The audit trail's file (see `vouch_trail_file`).
pub fn trail_file(request_json: String) -> Result<String, VouchError> {
    secret_json_rule(request_json, vouch_core::trail_file::rules_json_text)
}

/// Where a guard records its decisions, and the writing (see
/// `vouch_guard_audit`).
pub fn guard_audit(request_json: String) -> Result<String, VouchError> {
    json_rule(request_json, vouch_core::guard_audit::rules_json)
}

/// A server's revoked list on disk (see `vouch_revoked_list_file`).
pub fn revoked_list_file(request_json: String) -> Result<String, VouchError> {
    json_rule(request_json, vouch_core::revoked_file::rules_json)
}

/// The identity rules (see `vouch_identity_rules`).
pub fn identity_rules(request_json: String) -> Result<String, VouchError> {
    secret_json_rule(request_json, vouch_core::identity::rules_json_text)
}

/// The saved identity on this machine (see `vouch_identity_store`).
pub fn identity_store(request_json: String) -> Result<String, VouchError> {
    secret_json_rule(request_json, vouch_core::identity_store::rules_json_text)
}

/// The rules of every limit (see `vouch_limits_rules`).
pub fn limits_rules(request_json: String) -> Result<String, VouchError> {
    secret_json_rule(request_json, vouch_core::limits::rules_json_text)
}

/// The media rules (see `vouch_media_rules`).
pub fn media_rules(request_json: String) -> Result<String, VouchError> {
    secret_json_rule(request_json, vouch_core::media_rules::rules_json_text)
}

/// The transport rules (see `vouch_transport_rules`).
pub fn transport_rules(request_json: String) -> Result<String, VouchError> {
    secret_json_rule(request_json, vouch_core::transport_rules::rules_json_text)
}

/// The tool rules (see `vouch_tool_rules`).
pub fn tool_rules(request_json: String) -> Result<String, VouchError> {
    secret_json_rule(request_json, vouch_core::tool_rules::rules_json_text)
}

/// The guard for a robot's tools (see `vouch_robot_tools_rules`).
pub fn robot_tools_rules(request_json: String) -> Result<String, VouchError> {
    secret_json_rule(request_json, vouch_core::robot_tools::rules_json_text)
}

/// The media rules that read a whole file or sound (see `vouch_media_bytes`).
/// `data` in the answer is the marked sound of "watermarkEmbed", else None.
pub fn media_bytes(request_json: String, data: Vec<u8>) -> Result<MediaBytes, VouchError> {
    let (answer, data) = vouch_core::media_rules::bytes_json_text(&request_json, &data)?;
    Ok(MediaBytes {
        json: answer.to_string(),
        data,
    })
}

/// The heartbeat rules (see `vouch_heartbeat_rules`).
pub fn heartbeat_rules(request_json: String) -> Result<String, VouchError> {
    json_rule(request_json, vouch_core::heartbeat::rules_json)
}

/// A new canary secret: its text, as bytes the caller can wipe (see
/// `vouch_canary_secret`).
pub fn canary_secret() -> Result<Vec<u8>, VouchError> {
    Ok(vouch_core::canary::new_secret()?.as_bytes().to_vec())
}

/// The commitment to a canary secret (see `vouch_canary_commitment`).
pub fn canary_commitment(secret: Vec<u8>) -> Result<String, VouchError> {
    let secret = zeroize::Zeroizing::new(secret);
    let text = std::str::from_utf8(&secret)
        .map_err(|_| VouchError::Core("the secret is not text".into()))?;
    Ok(vouch_core::canary::commitment(text)?)
}

uniffi::include_scaffolding!("vouch_core");

#[cfg(test)]
mod error_words_tests {
    use super::error_words;

    #[test]
    fn a_refusal_is_its_words_and_a_reading_failure_says_json() {
        for (text, words) in [
            (
                "json error: * means nothing special",
                "* means nothing special",
            ),
            (
                "json error: expected value at line 1 column 1",
                "json: expected value at line 1 column 1",
            ),
            (
                "json: json error: expected value at line 1 column 1",
                "json: expected value at line 1 column 1",
            ),
            (
                "json: expected value at line 1 column 1",
                "json: expected value at line 1 column 1",
            ),
            (
                "json error: json: nested too deeply",
                "json: nested too deeply",
            ),
            (
                "json error: json error: * means nothing special",
                "* means nothing special",
            ),
            (
                "json error: duplicate key \"a\" at line 1 column 10",
                "duplicate key \"a\" at line 1 column 10",
            ),
            ("crypto error: bad key", "crypto error: bad key"),
        ] {
            assert_eq!(error_words(text.to_string()), words, "{text}");
        }
    }
}
