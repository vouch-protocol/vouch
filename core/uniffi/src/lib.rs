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
pub enum CoreError {
    #[error("{0}")]
    Core(String),
}

impl From<vouch_core::CoreError> for CoreError {
    fn from(e: vouch_core::CoreError) -> Self {
        CoreError::Core(e.to_string())
    }
}

fn parse(s: &str) -> Result<Value, CoreError> {
    serde_json::from_str(s).map_err(|e| CoreError::Core(format!("json: {e}")))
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
    mldsa44_public_key: Option<&[u8]>,
    now_iso: &str,
    clock_skew_seconds: i64,
    roots: Option<&[String]>,
    grant_keys: Option<&BTreeMap<String, Vec<u8>>>,
    require_post_quantum: bool,
) -> Result<VerifyResult, CoreError> {
    let opts = delegation::ChainOptions {
        trusted_roots: roots,
        grant_keys,
        require_pq: require_post_quantum,
        ..Default::default()
    };
    let (r, reason) = credentials::verify_with_keys(
        &parse(credential_json)?,
        ed25519_public_key,
        mldsa44_public_key,
        now_iso,
        clock_skew_seconds,
        &opts,
    )?;
    Ok(verify_result(r, reason))
}

pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

pub fn canonicalize(json: String) -> Result<String, CoreError> {
    Ok(vouch_core::jcs::canonicalize_to_string(&parse(&json)?))
}

pub fn generate_ed25519() -> Result<Ed25519KeyPair, CoreError> {
    let kp = keys::Ed25519KeyPair::generate()?;
    Ok(Ed25519KeyPair {
        seed: kp.seed().to_vec(),
        public_key: kp.public_key().to_vec(),
        multikey: kp.public_multikey(),
        did_key: kp.did_key(),
    })
}

pub fn ed25519_sign(seed: Vec<u8>, message: Vec<u8>) -> Result<Vec<u8>, CoreError> {
    let kp = keys::Ed25519KeyPair::from_seed_slice(&seed)?;
    Ok(kp.sign(&message).to_vec())
}

pub fn ed25519_verify(
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
) -> Result<bool, CoreError> {
    Ok(keys::verify(&public_key, &message, &signature)?)
}

pub fn encode_ed25519_multikey(public_key: Vec<u8>) -> Result<String, CoreError> {
    Ok(multikey::encode_ed25519_public(&public_key)?)
}

pub fn decode_multikey(multikey: String) -> Result<DecodedKey, CoreError> {
    let d = multikey::decode(&multikey)?;
    Ok(DecodedKey {
        algorithm: d.algorithm,
        raw_key: d.raw_key,
    })
}

pub fn did_key_from_ed25519(public_key: Vec<u8>) -> Result<String, CoreError> {
    Ok(keys::ed25519_to_did_key(&public_key)?)
}

pub fn ed25519_from_did_key(did: String) -> Result<Vec<u8>, CoreError> {
    Ok(keys::did_key_to_ed25519(&did)?)
}

pub fn build_proof(
    credential_json: String,
    seed: Vec<u8>,
    verification_method: String,
    created: String,
) -> Result<String, CoreError> {
    let opts = data_integrity::BuildProofOptions::new(verification_method, created);
    Ok(data_integrity::build_proof(&parse(&credential_json)?, &seed, &opts)?.to_string())
}

pub fn sign(
    credential_json: String,
    seed: Vec<u8>,
    verification_method: String,
    created: String,
) -> Result<String, CoreError> {
    let opts = data_integrity::BuildProofOptions::new(verification_method, created);
    Ok(data_integrity::sign(&parse(&credential_json)?, &seed, &opts)?.to_string())
}

pub fn verify_proof(credential_json: String, public_key: Vec<u8>) -> Result<bool, CoreError> {
    Ok(data_integrity::verify_proof(
        &parse(&credential_json)?,
        &public_key,
    )?)
}

/// Verify a credential's proof, validity window and delegation chain. A
/// credential that carries a delegation chain is refused here because no
/// trusted starting point is named: use [`verify_with_roots`] for those.
/// `credentialStatus` is not checked here (call [`check_credential_status`]),
/// and the core keeps no replay store: the caller keeps one.
pub fn verify(
    credential_json: String,
    public_key: Vec<u8>,
    now_iso: String,
    clock_skew_seconds: i64,
) -> Result<VerifyResult, CoreError> {
    verify_inner(
        &credential_json,
        &public_key,
        None,
        &now_iso,
        clock_skew_seconds,
        None,
        None,
        false,
    )
}

/// [`verify`] with the trusted starting points (root DIDs, or bare domains for
/// their did:web) a delegation chain must begin from; an empty list trusts
/// nobody. A credential without a chain needs none. Status and replay are the
/// caller's, as for [`verify`].
pub fn verify_with_roots(
    credential_json: String,
    public_key: Vec<u8>,
    now_iso: String,
    clock_skew_seconds: i64,
    trusted_roots: Vec<String>,
) -> Result<VerifyResult, CoreError> {
    verify_inner(
        &credential_json,
        &public_key,
        None,
        &now_iso,
        clock_skew_seconds,
        Some(&trusted_roots),
        None,
        false,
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
pub fn verify_with_root_keys(
    credential_json: String,
    public_key: Vec<u8>,
    now_iso: String,
    clock_skew_seconds: i64,
    root_keys: HashMap<String, Vec<u8>>,
) -> Result<VerifyResult, CoreError> {
    let grant_keys: BTreeMap<String, Vec<u8>> = root_keys.into_iter().collect();
    let roots: Vec<String> = grant_keys.keys().cloned().collect();
    verify_inner(
        &credential_json,
        &public_key,
        None,
        &now_iso,
        clock_skew_seconds,
        Some(&roots),
        Some(&grant_keys),
        false,
    )
}

/// The top-level verifier for every proof shape (see
/// `vouch_core::credentials::verify_with_keys`): pass the ML-DSA-44 key for a
/// proof set or the earlier composite proof. A supplied ML-DSA-44 key (1312
/// bytes) means post-quantum is required for this credential;
/// `require_post_quantum` also requires it of every grant. Status and replay
/// are the caller's, as for [`verify`].
pub fn verify_with_keys(
    credential_json: String,
    ed25519_public_key: Vec<u8>,
    mldsa44_public_key: Option<Vec<u8>>,
    now_iso: String,
    clock_skew_seconds: i64,
    trusted_roots: Vec<String>,
    require_post_quantum: bool,
) -> Result<VerifyResult, CoreError> {
    verify_inner(
        &credential_json,
        &ed25519_public_key,
        mldsa44_public_key.as_deref(),
        &now_iso,
        clock_skew_seconds,
        Some(&trusted_roots),
        None,
        require_post_quantum,
    )
}

/// The replay key for a credential: lowercase hex of SHA-256(issuer || 0x00 ||
/// SHA-256(proofValue)). The core keeps no state; the caller's replay store
/// marks this key once a credential verifies.
pub fn replay_key(issuer: String, proof_value: String) -> Result<String, CoreError> {
    Ok(credentials::replay_key(&issuer, &proof_value)?)
}

/// The digest of a signed grant (a JSON object, proof included), the value a
/// sub-grant carries in `credentialSubject.parentGrantDigest`: "u" +
/// base64url_nopad(0x12 0x20 || SHA-256(JCS(grant))). Digests compare as exact
/// strings. Errors when the JSON does not parse or is not an object.
pub fn grant_digest(grant_json: String) -> Result<String, CoreError> {
    vouch_core::grant_chain::grant_digest(&parse(&grant_json)?)
        .map_err(|e| CoreError::Core(e.to_string()))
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
pub fn verify_did_webvh_log(request_json: String) -> Result<String, CoreError> {
    Ok(vouch_core::did_webvh::verify_log_json(&parse(&request_json)?)?.to_string())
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
pub fn verify_with_did_webvh_log(request_json: String) -> Result<String, CoreError> {
    Ok(vouch_core::did_webvh::verify_credential_json(&parse(&request_json)?)?.to_string())
}

/// Verify a credential with the issuer's keys the caller holds, as one JSON
/// request that keeps the delegation chain's grant keys apart from its
/// trusted roots: `{"credential", "publicKey" (base64 Ed25519),
/// "mldsa44PublicKey" (optional; giving it requires the post-quantum proof),
/// "now", "clockSkewSeconds", "trustedRoots", "requirePostQuantum",
/// "grantKeys", "grantMldsa44Keys", "grantLogs" or "grantLogsB64",
/// "grantSeenVersionIds", "limits", "logNow"}`. A key in `grantKeys` (DID to
/// base64 Ed25519 key) resolves a grant signature and never makes its DID a
/// trusted root. A did:webvh grant issuer with no key there takes its keys
/// from its log in `grantLogs` (DID to `did.jsonl` text, fetched by the
/// caller), checked against the system clock (or `logNow`). Returns JSON
/// `{"proofValid", "timeValid", "chainValid", "valid", "chainReason",
/// "grantVersionIds", "grantLogErrors"}`. Errors on a malformed request.
pub fn verify_credential_request(request_json: String) -> Result<String, CoreError> {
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
        .map(|c| serde_json::from_str(c).unwrap_or(Value::Null))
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
}

/// The outcome of [`verify_delegated_chain`]: `leaf_json` is the leaf
/// credential (on success, and when only the leaf policy failed).
pub struct FleetResult {
    pub ok: bool,
    pub reason: Option<String>,
    pub leaf_json: Option<String>,
    pub root_did: Option<String>,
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
) -> Result<vouch_core::fleet::FleetResult, CoreError> {
    vouch_core::time::check_clock_skew(clock_skew_seconds)?;
    vouch_core::time::parse_protocol_time_ns(now_iso)?;
    let parsed: Vec<Value> = credentials
        .iter()
        .map(|c| serde_json::from_str(c).unwrap_or(Value::Null))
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
) -> Result<FleetResult, CoreError> {
    let roots: BTreeMap<String, Vec<u8>> = trusted_roots.into_iter().collect();
    let lists = match &options.status_lists_json {
        None => None,
        Some(s) => match parse(s)? {
            Value::Object(m) => Some(m),
            _ => {
                return Err(CoreError::Core(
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
    )?;
    Ok(FleetResult {
        ok: r.ok,
        reason: r.reason,
        leaf_json: r.leaf.map(|l| l.to_string()),
        root_did: r.root_did,
    })
}

/// Every identifier the fleet revocation check asks about (each credential's
/// issuer and id, then each delegatee). A caller with a revocation callback
/// passes the ones it reports as revoked to [`verify_delegated_chain`].
pub fn fleet_revocation_candidates(credentials: Vec<String>) -> Vec<String> {
    let parsed: Vec<Value> = credentials
        .iter()
        .map(|c| serde_json::from_str(c).unwrap_or(Value::Null))
        .collect();
    vouch_core::fleet::revocation_candidates(&parsed)
}

pub fn verify_chain_time_bound(
    chain_json: String,
    now_iso: String,
    clock_skew_seconds: i64,
) -> Result<bool, CoreError> {
    let chain = parse(&chain_json)?;
    let arr = chain
        .as_array()
        .ok_or_else(|| CoreError::Core("chain must be a JSON array".into()))?;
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
) -> Result<String, CoreError> {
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

pub fn threshold_generate_key(min_signers: u16, max_signers: u16) -> Result<String, CoreError> {
    Ok(threshold_json::generate_key(min_signers, max_signers)?)
}

pub fn threshold_commit(key_share_json: String) -> Result<String, CoreError> {
    Ok(threshold_json::commit(&key_share_json)?)
}

pub fn threshold_sign_share(
    message: Vec<u8>,
    key_share_json: String,
    nonces_b64: String,
    commitments_json: String,
) -> Result<String, CoreError> {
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
) -> Result<Vec<u8>, CoreError> {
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
) -> Result<String, CoreError> {
    Ok(recovery_json::split_secret(&secret_b64, threshold, shares)?)
}

pub fn recovery_combine_shares(shares_json: String) -> Result<String, CoreError> {
    Ok(recovery_json::combine_shares(&shares_json)?)
}

pub fn recovery_split_identity(
    seed_b64: String,
    threshold: u16,
    shares: u16,
) -> Result<String, CoreError> {
    Ok(recovery_json::split_identity(&seed_b64, threshold, shares)?)
}

pub fn recovery_split_identity_keys(
    identity_json: String,
    threshold: u16,
    shares: u16,
) -> Result<String, CoreError> {
    Ok(recovery_json::split_identity_keys(
        &identity_json,
        threshold,
        shares,
    )?)
}

pub fn recovery_recover_identity(shares_json: String, did: String) -> Result<String, CoreError> {
    Ok(recovery_json::recover_identity(&shares_json, &did)?)
}

pub fn generate_mldsa44() -> Result<MlDsaKeyPair, CoreError> {
    let kp = pq::MlDsa44KeyPair::generate()?;
    Ok(MlDsaKeyPair {
        secret_key: kp.secret_key().to_vec(),
        public_key: kp.public_key().to_vec(),
    })
}

pub fn mldsa44_sign(
    secret: Vec<u8>,
    public_key: Vec<u8>,
    message: Vec<u8>,
) -> Result<Vec<u8>, CoreError> {
    let kp = pq::MlDsa44KeyPair::from_bytes(&secret, &public_key)?;
    Ok(kp.sign(&message)?)
}

pub fn mldsa44_verify(
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
) -> Result<bool, CoreError> {
    Ok(pq::verify(&public_key, &message, &signature)?)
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
) -> Result<String, CoreError> {
    let ml = pq::MlDsa44KeyPair::from_bytes(&mldsa_secret, &mldsa_public)?;
    Ok(hybrid::sign_dual(
        &parse(&credential_json)?,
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
) -> Result<bool, CoreError> {
    Ok(hybrid::verify_dual(
        &parse(&credential_json)?,
        &ed25519_public,
        &mldsa_public,
    )?)
}

pub fn verify_composite(
    credential_json: String,
    ed25519_public: Vec<u8>,
    mldsa_public: Vec<u8>,
) -> Result<bool, CoreError> {
    Ok(hybrid::verify_composite(
        &parse(&credential_json)?,
        &ed25519_public,
        &mldsa_public,
    )?)
}

/// Apply the strict status list profile and read the bit. This does not check
/// the list's signature, issuer or window: a verifier must call
/// [`check_credential_status`] instead.
pub fn verify_status(
    credential_status_json: String,
    status_list_credential_json: String,
) -> Result<bool, CoreError> {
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
    issuer_mldsa44_public_key: Option<Vec<u8>>,
    now_iso: String,
    clock_skew_seconds: i64,
) -> Result<String, CoreError> {
    let lists = parse(&status_lists_json)?;
    let lists = lists
        .as_object()
        .ok_or_else(|| CoreError::Core("status lists must be a JSON object".into()))?;
    let r = status_list::check_credential_status(
        &parse(&credential_json)?,
        lists,
        issuer_public_key.as_deref(),
        issuer_mldsa44_public_key.as_deref(),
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
) -> Result<String, CoreError> {
    Ok(rjson::mint_robot_identity(&robot_seed, &params_json)?)
}
pub fn robotics_verify_identity(
    credential_json: String,
    robot_public_key: Vec<u8>,
) -> Result<String, CoreError> {
    Ok(rjson::verify_robot_identity(
        &credential_json,
        &robot_public_key,
    )?)
}
pub fn robotics_config_hash(config_json: String) -> Result<String, CoreError> {
    Ok(rjson::config_hash(&config_json)?)
}
pub fn robotics_build_provenance(
    signer_seed: Vec<u8>,
    params_json: String,
) -> Result<String, CoreError> {
    Ok(rjson::build_provenance_attestation(
        &signer_seed,
        &params_json,
    )?)
}
pub fn robotics_verify_provenance(
    attestation_json: String,
    public_key: Vec<u8>,
    config_json: Option<String>,
) -> Result<String, CoreError> {
    Ok(rjson::verify_provenance_attestation(
        &attestation_json,
        &public_key,
        config_json.as_deref(),
    )?)
}
pub fn robotics_build_scope(
    signer_seed: Vec<u8>,
    params_json: String,
) -> Result<String, CoreError> {
    Ok(rjson::build_physical_scope_credential(
        &signer_seed,
        &params_json,
    )?)
}
pub fn robotics_check_action(scope_json: String, action_json: String) -> Result<String, CoreError> {
    Ok(rjson::check_physical_action(&scope_json, &action_json)?)
}
pub fn robotics_attenuates(parent_json: String, child_json: String) -> Result<bool, CoreError> {
    Ok(rjson::attenuates(&parent_json, &child_json)?)
}
pub fn robotics_build_hello(
    signer_seed: Vec<u8>,
    params_json: String,
) -> Result<String, CoreError> {
    Ok(rjson::build_hello(&signer_seed, &params_json)?)
}
#[allow(clippy::too_many_arguments)]
pub fn robotics_build_accept(
    signer_seed: Vec<u8>,
    hello_json: String,
    hello_public_key: Vec<u8>,
    policy_json: String,
    params_json: String,
) -> Result<String, CoreError> {
    Ok(rjson::build_accept(
        &signer_seed,
        &hello_json,
        &hello_public_key,
        &policy_json,
        &params_json,
    )?)
}
pub fn robotics_verify_accept(
    accept_json: String,
    accept_public_key: Vec<u8>,
    expected_nonce: String,
    policy_json: Option<String>,
) -> Result<String, CoreError> {
    Ok(rjson::verify_accept(
        &accept_json,
        &accept_public_key,
        &expected_nonce,
        policy_json.as_deref(),
    )?)
}
pub fn robotics_build_confirm(
    signer_seed: Vec<u8>,
    from_did: String,
    session_json: String,
    created: String,
) -> Result<String, CoreError> {
    Ok(rjson::build_confirm(
        &signer_seed,
        &from_did,
        &session_json,
        &created,
    )?)
}
pub fn robotics_verify_confirm(
    confirm_json: String,
    confirm_public_key: Vec<u8>,
    session_id: String,
    expected_nonce: String,
) -> Result<bool, CoreError> {
    Ok(rjson::verify_confirm(
        &confirm_json,
        &confirm_public_key,
        &session_id,
        &expected_nonce,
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
) -> Result<String, CoreError> {
    Ok(rjson::blackbox_append_entry(
        &key,
        seq,
        &event,
        &payload_json,
        &timestamp,
        &prev_hash,
    )?)
}
pub fn robotics_blackbox_open(entry_json: String, key: Vec<u8>) -> Result<String, CoreError> {
    Ok(rjson::blackbox_open_entry(&entry_json, &key)?)
}
pub fn robotics_verify_chain(
    entries_json: String,
    genesis_prev_hash: Option<String>,
) -> Result<String, CoreError> {
    Ok(rjson::verify_blackbox_chain(
        &entries_json,
        genesis_prev_hash.as_deref(),
    )?)
}
pub fn robotics_build_killswitch(
    authority_seed: Vec<u8>,
    params_json: String,
) -> Result<String, CoreError> {
    Ok(rjson::build_killswitch_credential(
        &authority_seed,
        &params_json,
    )?)
}
pub fn robotics_verify_killswitch(
    credential_json: String,
    public_key: Vec<u8>,
    trusted_authorities_json: Option<String>,
) -> Result<String, CoreError> {
    Ok(rjson::verify_killswitch_credential(
        &credential_json,
        &public_key,
        trusted_authorities_json.as_deref(),
    )?)
}
pub fn robotics_build_passport(
    signer_seed: Vec<u8>,
    params_json: String,
) -> Result<String, CoreError> {
    Ok(rjson::build_passport(&signer_seed, &params_json)?)
}
pub fn robotics_encode_passport(passport_json: String) -> Result<String, CoreError> {
    Ok(rjson::encode_passport(&passport_json)?)
}
pub fn robotics_decode_passport(uri: String) -> Result<String, CoreError> {
    Ok(rjson::decode_passport(&uri)?)
}
pub fn robotics_verify_passport(
    passport_json: String,
    public_key: Vec<u8>,
    now_iso: String,
) -> Result<String, CoreError> {
    Ok(rjson::verify_passport(
        &passport_json,
        &public_key,
        &now_iso,
    )?)
}
pub fn robotics_verify_passport_uri(
    uri: String,
    public_key: Vec<u8>,
    now_iso: String,
) -> Result<String, CoreError> {
    Ok(rjson::verify_passport_uri(&uri, &public_key, &now_iso)?)
}

// Liveness heartbeat (Phase 5.7).
pub fn robotics_motion_digest(params_json: String) -> Result<String, CoreError> {
    Ok(rjson::motion_digest(&params_json)?)
}
pub fn robotics_validate_motion_digest(digest_json: String) -> Result<bool, CoreError> {
    Ok(rjson::validate_motion_digest(&digest_json)?)
}
pub fn robotics_build_heartbeat(
    robot_seed: Vec<u8>,
    params_json: String,
) -> Result<String, CoreError> {
    Ok(rjson::build_robot_heartbeat(&robot_seed, &params_json)?)
}
pub fn robotics_verify_heartbeat(
    credential_json: String,
    robot_public_key: Vec<u8>,
) -> Result<String, CoreError> {
    Ok(rjson::verify_robot_heartbeat(
        &credential_json,
        &robot_public_key,
    )?)
}
pub fn robotics_is_live(
    credential_json: String,
    now_iso: String,
    interval_seconds: Option<i64>,
    grace_intervals: i64,
) -> Result<bool, CoreError> {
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
) -> Result<String, CoreError> {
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
) -> Result<String, CoreError> {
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
) -> Result<bool, CoreError> {
    Ok(rjson::check_credential_status(
        &credential_json,
        &status_list_credential_json,
        &status_purpose,
    )?)
}

// Accountable safety record (Phase 5.9).
pub fn robotics_safety_append(params_json: String) -> Result<String, CoreError> {
    Ok(rjson::safety_append_entry(&params_json)?)
}
pub fn robotics_verify_safety_log(
    entries_json: String,
    genesis_prev_hash: Option<String>,
) -> Result<String, CoreError> {
    Ok(rjson::verify_safety_log(
        &entries_json,
        genesis_prev_hash.as_deref(),
    )?)
}
pub fn robotics_summarize_safety(
    entries_json: String,
    head: Option<String>,
) -> Result<String, CoreError> {
    Ok(rjson::summarize_entries(&entries_json, head.as_deref())?)
}
pub fn robotics_build_safety_record(
    signer_seed: Vec<u8>,
    params_json: String,
) -> Result<String, CoreError> {
    Ok(rjson::build_safety_record(&signer_seed, &params_json)?)
}
pub fn robotics_verify_safety_record(
    credential_json: String,
    public_key: Vec<u8>,
) -> Result<String, CoreError> {
    Ok(rjson::verify_safety_record(&credential_json, &public_key)?)
}

// Perception provenance (Phase 5.10).
pub fn robotics_hash_frame(frame: Vec<u8>) -> String {
    rjson::hash_frame(&frame)
}
pub fn robotics_perception_record(params_json: String) -> Result<String, CoreError> {
    Ok(rjson::perception_record_entry(&params_json)?)
}
pub fn robotics_verify_perception_log(
    entries_json: String,
    genesis_prev_hash: Option<String>,
) -> Result<String, CoreError> {
    Ok(rjson::verify_perception_log(
        &entries_json,
        genesis_prev_hash.as_deref(),
    )?)
}
pub fn robotics_build_perception(
    robot_seed: Vec<u8>,
    params_json: String,
) -> Result<String, CoreError> {
    Ok(rjson::build_perception_attestation(
        &robot_seed,
        &params_json,
    )?)
}
pub fn robotics_verify_perception(
    credential_json: String,
    public_key: Vec<u8>,
    frame_mb: Option<String>,
) -> Result<String, CoreError> {
    Ok(rjson::verify_perception_attestation(
        &credential_json,
        &public_key,
        frame_mb.as_deref(),
    )?)
}
pub fn robotics_build_lease(
    signer_seed: Vec<u8>,
    params_json: String,
) -> Result<String, CoreError> {
    Ok(rjson::build_delegation_lease(&signer_seed, &params_json)?)
}
pub fn robotics_verify_lease(
    credential_json: String,
    public_key: Vec<u8>,
    now_iso: Option<String>,
    parent_scope_json: Option<String>,
) -> Result<String, CoreError> {
    Ok(rjson::verify_delegation_lease(
        &credential_json,
        &public_key,
        now_iso.as_deref(),
        parent_scope_json.as_deref(),
    )?)
}
pub fn robotics_lease_permits(params_json: String) -> Result<bool, CoreError> {
    Ok(rjson::lease_permits(&params_json)?)
}
pub fn robotics_build_action_approval(
    approver_seed: Vec<u8>,
    params_json: String,
) -> Result<String, CoreError> {
    Ok(rjson::build_action_approval(&approver_seed, &params_json)?)
}
pub fn robotics_verify_action_authorization(params_json: String) -> Result<String, CoreError> {
    Ok(rjson::verify_action_authorization(&params_json)?)
}
pub fn robotics_build_ownership_transfer(
    current_owner_seed: Vec<u8>,
    params_json: String,
) -> Result<String, CoreError> {
    Ok(rjson::build_ownership_transfer(
        &current_owner_seed,
        &params_json,
    )?)
}
pub fn robotics_verify_ownership_transfer(
    credential_json: String,
    public_key: Vec<u8>,
) -> Result<String, CoreError> {
    Ok(rjson::verify_ownership_transfer(
        &credential_json,
        &public_key,
    )?)
}
pub fn robotics_verify_custody_chain(params_json: String) -> Result<String, CoreError> {
    Ok(rjson::verify_custody_chain(&params_json)?)
}
pub fn robotics_build_key_rotation(
    old_key_seed: Vec<u8>,
    params_json: String,
) -> Result<String, CoreError> {
    Ok(rjson::build_key_rotation(&old_key_seed, &params_json)?)
}
pub fn robotics_verify_key_rotation(
    credential_json: String,
    old_public_key: Vec<u8>,
) -> Result<String, CoreError> {
    Ok(rjson::verify_key_rotation(
        &credential_json,
        &old_public_key,
    )?)
}
pub fn robotics_verify_key_history(params_json: String) -> Result<String, CoreError> {
    Ok(rjson::verify_key_history(&params_json)?)
}
pub fn robotics_build_decommission(
    signer_seed: Vec<u8>,
    params_json: String,
) -> Result<String, CoreError> {
    Ok(rjson::build_decommission(&signer_seed, &params_json)?)
}
pub fn robotics_verify_decommission(
    credential_json: String,
    public_key: Vec<u8>,
    trusted_authorities_json: Option<String>,
) -> Result<String, CoreError> {
    Ok(rjson::verify_decommission(
        &credential_json,
        &public_key,
        trusted_authorities_json.as_deref(),
    )?)
}
pub fn robotics_check_conformance(
    credentials_json: String,
    profile_id: String,
) -> Result<String, CoreError> {
    Ok(rjson::check_conformance(&credentials_json, &profile_id)?)
}
pub fn robotics_report_digest(report_json: String) -> Result<String, CoreError> {
    Ok(rjson::report_digest(&report_json)?)
}
pub fn robotics_build_conformance_attestation(
    signer_seed: Vec<u8>,
    params_json: String,
) -> Result<String, CoreError> {
    Ok(rjson::build_conformance_attestation(
        &signer_seed,
        &params_json,
    )?)
}
pub fn robotics_verify_conformance_attestation(
    credential_json: String,
    public_key: Vec<u8>,
) -> Result<String, CoreError> {
    Ok(rjson::verify_conformance_attestation(
        &credential_json,
        &public_key,
    )?)
}
pub fn robotics_sign_pq(
    credential_json: String,
    ed25519_seed: Vec<u8>,
    mldsa_secret: Vec<u8>,
    mldsa_public: Vec<u8>,
    created: String,
) -> Result<String, CoreError> {
    Ok(rjson::sign_pq(
        &credential_json,
        &ed25519_seed,
        &mldsa_secret,
        &mldsa_public,
        &created,
    )?)
}
pub fn robotics_is_pq(credential_json: String) -> Result<bool, CoreError> {
    Ok(rjson::is_pq(&credential_json)?)
}
pub fn robotics_verify_pq(
    credential_json: String,
    ed25519_public: Vec<u8>,
    mldsa44_public: Vec<u8>,
) -> Result<bool, CoreError> {
    Ok(rjson::verify_pq(
        &credential_json,
        &ed25519_public,
        &mldsa44_public,
    )?)
}
pub fn robotics_verify_robot_credential(
    credential_json: String,
    ed25519_public: Vec<u8>,
    mldsa44_public: Option<Vec<u8>>,
) -> Result<bool, CoreError> {
    Ok(rjson::verify_robot_credential(
        &credential_json,
        &ed25519_public,
        mldsa44_public.as_deref(),
    )?)
}
pub fn robotics_migrate_to_pq(
    credential_json: String,
    ed25519_seed: Vec<u8>,
    mldsa_secret: Vec<u8>,
    mldsa_public: Vec<u8>,
    created: String,
) -> Result<String, CoreError> {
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
) -> Result<String, CoreError> {
    Ok(rjson::build_embodiment(&agent_seed, &params_json)?)
}
pub fn robotics_verify_embodiment(
    credential_json: String,
    agent_public_key: Vec<u8>,
) -> Result<String, CoreError> {
    Ok(rjson::verify_embodiment(
        &credential_json,
        &agent_public_key,
    )?)
}
pub fn robotics_verify_continuity_chain(
    params_json: String,
    agent_public_key: Vec<u8>,
) -> Result<String, CoreError> {
    Ok(rjson::verify_continuity_chain(
        &params_json,
        &agent_public_key,
    )?)
}
pub fn robotics_check_no_fork(params_json: String) -> Result<String, CoreError> {
    Ok(rjson::check_no_fork(&params_json)?)
}
pub fn robotics_build_handoff(
    receiver_seed: Vec<u8>,
    params_json: String,
) -> Result<String, CoreError> {
    Ok(rjson::build_handoff(&receiver_seed, &params_json)?)
}
pub fn robotics_verify_handoff(
    credential_json: String,
    receiver_public_key: Vec<u8>,
) -> Result<String, CoreError> {
    Ok(rjson::verify_handoff(
        &credential_json,
        &receiver_public_key,
    )?)
}
pub fn robotics_verify_handoff_chain(params_json: String) -> Result<String, CoreError> {
    Ok(rjson::verify_handoff_chain(&params_json)?)
}
pub fn robotics_holder_at(params_json: String) -> Result<String, CoreError> {
    Ok(rjson::holder_at(&params_json)?)
}
pub fn robotics_locate_condition_change(params_json: String) -> Result<String, CoreError> {
    Ok(rjson::locate_condition_change(&params_json)?)
}
pub fn robotics_build_access_grant(
    operator_seed: Vec<u8>,
    params_json: String,
) -> Result<String, CoreError> {
    Ok(rjson::build_access_grant(&operator_seed, &params_json)?)
}
pub fn robotics_verify_access_grant(
    credential_json: String,
    operator_public_key: Vec<u8>,
) -> Result<String, CoreError> {
    Ok(rjson::verify_access_grant(
        &credential_json,
        &operator_public_key,
    )?)
}
pub fn robotics_build_access_request(
    robot_seed: Vec<u8>,
    params_json: String,
) -> Result<String, CoreError> {
    Ok(rjson::build_access_request(&robot_seed, &params_json)?)
}
pub fn robotics_authorize_access(
    params_json: String,
    operator_public_key: Vec<u8>,
    robot_public_key: Vec<u8>,
) -> Result<String, CoreError> {
    Ok(rjson::authorize_access(
        &params_json,
        &operator_public_key,
        &robot_public_key,
    )?)
}
pub fn robotics_attenuates_grant(params_json: String) -> Result<String, CoreError> {
    Ok(rjson::attenuates_grant(&params_json)?)
}

// Fused-sensor provenance (Phase 5.18).
pub fn robotics_fusion_inputs_digest(params_json: String) -> Result<String, CoreError> {
    Ok(rjson::fusion_inputs_digest(&params_json)?)
}
pub fn robotics_hash_fused_output(output: Vec<u8>) -> String {
    rjson::hash_fused_output(&output)
}
pub fn robotics_build_fused_attestation(
    robot_seed: Vec<u8>,
    params_json: String,
) -> Result<String, CoreError> {
    Ok(rjson::build_fused_attestation(&robot_seed, &params_json)?)
}
pub fn robotics_verify_fused_attestation(
    credential_json: String,
    public_key: Vec<u8>,
    fused_output_mb: Option<String>,
) -> Result<String, CoreError> {
    Ok(rjson::verify_fused_attestation(
        &credential_json,
        &public_key,
        fused_output_mb.as_deref(),
    )?)
}
pub fn robotics_verify_fusion_inputs(params_json: String) -> Result<String, CoreError> {
    Ok(rjson::verify_fusion_inputs(&params_json)?)
}

// Wear and degradation attestation (Phase 5.19).
pub fn robotics_build_wear_attestation(
    robot_seed: Vec<u8>,
    params_json: String,
) -> Result<String, CoreError> {
    Ok(rjson::build_wear_attestation(&robot_seed, &params_json)?)
}
pub fn robotics_verify_wear_attestation(
    credential_json: String,
    public_key: Vec<u8>,
) -> Result<String, CoreError> {
    Ok(rjson::verify_wear_attestation(
        &credential_json,
        &public_key,
    )?)
}
pub fn robotics_verify_wear_chain(
    params_json: String,
    public_key: Vec<u8>,
) -> Result<String, CoreError> {
    Ok(rjson::verify_wear_chain(&params_json, &public_key)?)
}
pub fn robotics_attenuate_for_wear(params_json: String) -> Result<String, CoreError> {
    Ok(rjson::attenuate_for_wear(&params_json)?)
}

// Bystander-consent evidence (Phase 5.20).
pub fn robotics_hash_capture(capture: Vec<u8>) -> String {
    rjson::hash_capture(&capture)
}
pub fn robotics_build_consent_token(
    bystander_seed: Vec<u8>,
    params_json: String,
) -> Result<String, CoreError> {
    Ok(rjson::build_consent_token(&bystander_seed, &params_json)?)
}
pub fn robotics_verify_consent_token(
    params_json: String,
    bystander_public_key: Vec<u8>,
) -> Result<String, CoreError> {
    Ok(rjson::verify_consent_token(
        &params_json,
        &bystander_public_key,
    )?)
}
pub fn robotics_build_consent_evidence(
    robot_seed: Vec<u8>,
    params_json: String,
) -> Result<String, CoreError> {
    Ok(rjson::build_consent_evidence(&robot_seed, &params_json)?)
}
pub fn robotics_verify_consent_evidence(
    params_json: String,
    robot_public_key: Vec<u8>,
) -> Result<String, CoreError> {
    Ok(rjson::verify_consent_evidence(
        &params_json,
        &robot_public_key,
    )?)
}

uniffi::include_scaffolding!("vouch_core");
