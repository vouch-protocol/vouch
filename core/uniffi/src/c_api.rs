//! Clean C ABI for the Vouch Protocol core (for .NET P/Invoke and C/C++).
//!
//! All arguments and return values are NUL-terminated UTF-8 C strings: JSON for
//! credentials/proofs, base64 for binary (keys, signatures). Returned strings
//! are heap allocated by Rust and MUST be freed with `vouch_string_free`. A
//! function returns NULL on error and writes the message to `*err_out` (also
//! freed with `vouch_string_free`); on success `*err_out` is set to NULL.
//! cbindgen generates `vouch_core.h` from this.
//!
//! Safety: every fallible function runs its body inside `catch_unwind`, so a
//! Rust panic can never unwind across the C boundary (which would be undefined
//! behavior for the C/.NET caller). Functions are written explicitly (no macro)
//! so cbindgen, which does not expand macros, emits a declaration for each.

use std::collections::BTreeMap;
use std::ffi::{c_char, CStr, CString};
use std::panic::{catch_unwind, UnwindSafe};
use std::ptr;

use crate as core;

/// Copy a C string argument into an owned `String` (sound: no borrow escapes).
fn cstr_in(p: *const c_char) -> Result<String, String> {
    if p.is_null() {
        return Err("null argument".into());
    }
    unsafe { CStr::from_ptr(p) }
        .to_str()
        .map(|s| s.to_owned())
        .map_err(|e| format!("invalid utf-8: {e}"))
}

/// Like `cstr_in`, but a NULL pointer maps to None (an optional argument).
fn cstr_in_opt(p: *const c_char) -> Result<Option<String>, String> {
    if p.is_null() {
        Ok(None)
    } else {
        cstr_in(p).map(Some)
    }
}

fn cstr_out(s: String) -> *mut c_char {
    CString::new(s)
        .map(|c| c.into_raw())
        .unwrap_or(ptr::null_mut())
}

fn set_err(err_out: *mut *mut c_char, msg: String) {
    if !err_out.is_null() {
        unsafe { *err_out = cstr_out(msg) };
    }
}

fn b64(b: &[u8]) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine};
    STANDARD.encode(b)
}
fn unb64(s: &str) -> Result<Vec<u8>, String> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    STANDARD.decode(s).map_err(|e| format!("base64: {e}"))
}
fn bool_str(b: bool) -> String {
    if b {
        "true".into()
    } else {
        "false".into()
    }
}

/// Run `body`, catching any panic, and marshal the result to a C string. Always
/// initializes `*err_out` to NULL first so a caller never reads stale memory.
fn guard<F>(err_out: *mut *mut c_char, body: F) -> *mut c_char
where
    F: FnOnce() -> Result<String, String> + UnwindSafe,
{
    if !err_out.is_null() {
        unsafe { *err_out = ptr::null_mut() };
    }
    match catch_unwind(body) {
        Ok(Ok(s)) => cstr_out(s),
        Ok(Err(e)) => {
            set_err(err_out, e);
            ptr::null_mut()
        }
        Err(_) => {
            set_err(err_out, "internal error".into());
            ptr::null_mut()
        }
    }
}

/// Free a string returned by this library.
#[no_mangle]
pub extern "C" fn vouch_string_free(s: *mut c_char) {
    if !s.is_null() {
        unsafe { drop(CString::from_raw(s)) };
    }
}

/// Library version (caller frees).
#[no_mangle]
pub extern "C" fn vouch_version() -> *mut c_char {
    cstr_out(core::version())
}

/// RFC 8785 canonicalization of a JSON string. NULL on error.
#[no_mangle]
pub extern "C" fn vouch_canonicalize(
    json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let json = cstr_in(json)?;
        core::canonicalize(json).map_err(|e| e.to_string())
    })
}

/// Generate an Ed25519 key pair. Returns JSON {seed_b64, public_b64, multikey, did_key}.
#[no_mangle]
pub extern "C" fn vouch_generate_ed25519(err_out: *mut *mut c_char) -> *mut c_char {
    guard(err_out, move || {
        let kp = core::generate_ed25519().map_err(|e| e.to_string())?;
        Ok(serde_json::json!({
            "seed_b64": b64(&kp.seed), "public_b64": b64(&kp.public_key),
            "multikey": kp.multikey, "did_key": kp.did_key
        })
        .to_string())
    })
}

/// Sign a credential (eddsa-jcs-2022). seed_b64 is the 32-byte Ed25519 seed.
#[no_mangle]
pub extern "C" fn vouch_sign(
    credential_json: *const c_char,
    seed_b64: *const c_char,
    verification_method: *const c_char,
    created: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let vm = cstr_in(verification_method)?;
        let created = cstr_in(created)?;
        core::sign(cred, seed, vm, created).map_err(|e| e.to_string())
    })
}

/// Build a detached eddsa-jcs-2022 proof object (JSON).
#[no_mangle]
pub extern "C" fn vouch_build_proof(
    credential_json: *const c_char,
    seed_b64: *const c_char,
    verification_method: *const c_char,
    created: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let vm = cstr_in(verification_method)?;
        let created = cstr_in(created)?;
        core::build_proof(cred, seed, vm, created).map_err(|e| e.to_string())
    })
}

/// Verify an eddsa-jcs-2022 proof. Returns "true"/"false".
#[no_mangle]
pub extern "C" fn vouch_verify_proof(
    credential_json: *const c_char,
    public_b64: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let pk = unb64(&cstr_in(public_b64)?)?;
        Ok(bool_str(
            core::verify_proof(cred, pk).map_err(|e| e.to_string())?,
        ))
    })
}

/// Run the full credential verifier and return its JSON verdict
/// {proofValid, timeValid, chainValid, valid, chainReason}.
fn verify_json(
    cred: &str,
    pk: &[u8],
    now: &str,
    clock_skew_seconds: i64,
    roots: Option<&[String]>,
) -> Result<String, String> {
    verify_keys_json(cred, pk, None, now, clock_skew_seconds, roots, None, false)
}

#[allow(clippy::too_many_arguments)]
fn verify_keys_json(
    cred: &str,
    pk: &[u8],
    mldsa: Option<&[u8]>,
    now: &str,
    clock_skew_seconds: i64,
    roots: Option<&[String]>,
    grant_keys: Option<&BTreeMap<String, Vec<u8>>>,
    require_pq: bool,
) -> Result<String, String> {
    let cred: serde_json::Value = serde_json::from_str(cred).map_err(|e| format!("json: {e}"))?;
    let opts = vouch_core::delegation::ChainOptions {
        trusted_roots: roots,
        grant_keys,
        require_pq,
        ..Default::default()
    };
    let (r, reason) =
        vouch_core::credentials::verify_with_keys(&cred, pk, mldsa, now, clock_skew_seconds, &opts)
            .map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
        "proofValid": r.proof_valid,
        "timeValid": r.time_valid,
        "chainValid": r.chain_valid,
        "valid": r.is_valid(),
        "chainReason": reason,
    })
    .to_string())
}

/// Verify a credential's proof, validity window and delegation chain. Returns
/// JSON {proofValid, timeValid, chainValid, valid, chainReason}. A credential
/// that carries a delegation chain is refused here because no trusted starting
/// point is named: use vouch_verify_with_roots for those. credentialStatus is
/// not checked here (call vouch_check_credential_status), and the core keeps no
/// replay store: the caller keeps one, keyed by vouch_replay_key.
#[no_mangle]
pub extern "C" fn vouch_verify(
    credential_json: *const c_char,
    public_b64: *const c_char,
    now_iso: *const c_char,
    clock_skew_seconds: i64,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let pk = unb64(&cstr_in(public_b64)?)?;
        let now = cstr_in(now_iso)?;
        verify_json(&cred, &pk, &now, clock_skew_seconds, None)
    })
}

/// vouch_verify with the trusted starting points a delegation chain must begin
/// from: trusted_roots_json is a JSON array of root DID strings, for example
/// ["did:web:yourcompany.com"] (a bare domain means its did:web); an empty list
/// trusts nobody. A credential without a chain needs none. Returns JSON
/// {proofValid, timeValid, chainValid, valid, chainReason}. Status and replay
/// are the caller's, as for vouch_verify.
#[no_mangle]
pub extern "C" fn vouch_verify_with_roots(
    credential_json: *const c_char,
    public_b64: *const c_char,
    now_iso: *const c_char,
    clock_skew_seconds: i64,
    trusted_roots_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let pk = unb64(&cstr_in(public_b64)?)?;
        let now = cstr_in(now_iso)?;
        let roots: Vec<String> = serde_json::from_str(&cstr_in(trusted_roots_json)?)
            .map_err(|_| "trusted_roots_json must be a JSON array of strings".to_string())?;
        verify_json(&cred, &pk, &now, clock_skew_seconds, Some(&roots))
    })
}

/// The top-level verifier for every proof shape: one eddsa-jcs-2022 proof, a
/// proof set (Ed25519 and ML-DSA-44) or the earlier composite proof. Pass the
/// ML-DSA-44 key (base64, 1312 bytes) for the last two, or NULL; a supplied
/// ML-DSA-44 key means post-quantum is required for this credential, and
/// require_post_quantum non-zero also requires it of every grant.
/// trusted_roots_json is a JSON array of root DIDs ("[]" trusts nobody).
/// Returns JSON {proofValid, timeValid, chainValid, valid, chainReason}. Status
/// and replay are the caller's, as for vouch_verify.
#[no_mangle]
pub extern "C" fn vouch_verify_with_keys(
    credential_json: *const c_char,
    ed25519_public_b64: *const c_char,
    mldsa44_public_b64: *const c_char,
    now_iso: *const c_char,
    clock_skew_seconds: i64,
    trusted_roots_json: *const c_char,
    require_post_quantum: i32,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let ed = unb64(&cstr_in(ed25519_public_b64)?)?;
        let ml = match cstr_in_opt(mldsa44_public_b64)? {
            Some(s) => Some(unb64(&s)?),
            None => None,
        };
        let now = cstr_in(now_iso)?;
        let roots: Vec<String> = serde_json::from_str(&cstr_in(trusted_roots_json)?)
            .map_err(|_| "trusted_roots_json must be a JSON array of strings".to_string())?;
        verify_keys_json(
            &cred,
            &ed,
            ml.as_deref(),
            &now,
            clock_skew_seconds,
            Some(&roots),
            None,
            require_post_quantum != 0,
        )
    })
}

/// Verify a fleet chain the way the reference vouch.fleet.verify_delegated_chain
/// does: credentials presented one by one, root grant first, leaf action last.
/// credentials_json is a JSON array of strings, each one credential's JSON
/// text. trusted_roots_json is a JSON object of root DID to base64 Ed25519
/// key: the first issuer must be there, its DIDs are the trusted starting
/// points of any embedded chain, and its keys resolve later issuers and grants
/// before a did:key is decoded. options_json is a JSON object:
/// {"nowIso": (required), "clockSkewSeconds": 0..120 (default 30),
/// "revoked": [revoked device DIDs and credential ids], "requireAction",
/// "requireTarget", "requireResource": exact leaf intent fields,
/// "checkStatus": true (default), "statusLists": {statusListCredential URL:
/// the list fetched from it}}; an option that is present must be well formed.
/// Returns JSON {"ok", "reason", "leaf", "rootDid"}. Before any credential is
/// verified, a text that is not a JSON object is refused ("credential {i} is
/// not a JSON object"), then the binding rule runs (see
/// vouch_presented_chain_problem). The core keeps no replay state: mark the
/// returned leaf in your replay store.
#[no_mangle]
pub extern "C" fn vouch_verify_delegated_chain(
    credentials_json: *const c_char,
    trusted_roots_json: *const c_char,
    options_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let creds: Vec<String> = serde_json::from_str(&cstr_in(credentials_json)?)
            .map_err(|_| "credentials_json must be a JSON array of strings".to_string())?;
        let given: BTreeMap<String, String> = serde_json::from_str(&cstr_in(trusted_roots_json)?)
            .map_err(|_| {
            "trusted_roots_json must be a JSON object of root DID to base64 key".to_string()
        })?;
        let mut roots = BTreeMap::new();
        for (did, b64key) in given {
            roots.insert(did, unb64(&b64key)?);
        }
        let opts: serde_json::Value = serde_json::from_str(&cstr_in(options_json)?)
            .map_err(|_| "options_json must be a JSON object".to_string())?;
        let opts = opts
            .as_object()
            .ok_or_else(|| "options_json must be a JSON object".to_string())?;
        let text = |k: &str| -> Result<Option<String>, String> {
            match opts.get(k) {
                None => Ok(None),
                Some(serde_json::Value::String(s)) => Ok(Some(s.clone())),
                Some(_) => Err(format!("options.{k} must be a string")),
            }
        };
        let now = text("nowIso")?.ok_or_else(|| "options.nowIso is required".to_string())?;
        let skew = match opts.get("clockSkewSeconds") {
            None => 30,
            Some(v) => v
                .as_i64()
                .ok_or_else(|| "options.clockSkewSeconds must be an integer".to_string())?,
        };
        let revoked: Vec<String> = match opts.get("revoked") {
            None => Vec::new(),
            Some(v) => serde_json::from_value(v.clone())
                .map_err(|_| "options.revoked must be a list of strings".to_string())?,
        };
        let check_status = match opts.get("checkStatus") {
            None => true,
            Some(v) => v
                .as_bool()
                .ok_or_else(|| "options.checkStatus must be true or false".to_string())?,
        };
        let lists = match opts.get("statusLists") {
            None => None,
            Some(serde_json::Value::Object(m)) => Some(m),
            Some(_) => return Err("options.statusLists must be a JSON object".to_string()),
        };
        let (action, target, resource) = (
            text("requireAction")?,
            text("requireTarget")?,
            text("requireResource")?,
        );
        let r = core::fleet_verify(
            &creds,
            &roots,
            &now,
            skew,
            &revoked,
            [action.as_deref(), target.as_deref(), resource.as_deref()],
            check_status,
            lists,
        )
        .map_err(|e| e.to_string())?;
        Ok(r.to_json().to_string())
    })
}

/// The identifiers the fleet revocation check asks about (each credential's
/// issuer and id, then each delegatee), as a JSON array of strings, for a
/// caller that decides revocation with a callback: pass the ones it reports
/// as revoked in vouch_verify_delegated_chain's options.revoked.
/// credentials_json is a JSON array of credential JSON texts.
#[no_mangle]
pub extern "C" fn vouch_fleet_revocation_candidates(
    credentials_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let creds: Vec<String> = serde_json::from_str(&cstr_in(credentials_json)?)
            .map_err(|_| "credentials_json must be a JSON array of strings".to_string())?;
        Ok(serde_json::json!(core::fleet_revocation_candidates(creds)).to_string())
    })
}

/// vouch_verify_with_roots the way a fleet verifier checks each presented
/// credential: root_keys_json is the fleet's trusted roots, a JSON object of
/// root DID to its base64 Ed25519 public key, for example
/// {"did:web:yourcompany.com": "<base64>"}. Its DIDs are the trusted starting
/// points an embedded delegation chain must begin from, and its keys resolve
/// chain grants whose issuer is not a did:key (a did:key issuer resolves from
/// the DID itself, and a key given for one must be that key). Every key here
/// also makes its DID a trusted root: to give keys for grant issuers that are
/// not trusted roots, use vouch_verify_credential_request ("grantKeys").
/// Returns JSON {proofValid, timeValid, chainValid, valid, chainReason}.
/// Status and replay are the caller's, as for vouch_verify.
#[no_mangle]
pub extern "C" fn vouch_verify_with_root_keys(
    credential_json: *const c_char,
    public_b64: *const c_char,
    now_iso: *const c_char,
    clock_skew_seconds: i64,
    root_keys_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let pk = unb64(&cstr_in(public_b64)?)?;
        let now = cstr_in(now_iso)?;
        let given: BTreeMap<String, String> = serde_json::from_str(&cstr_in(root_keys_json)?)
            .map_err(|_| {
                "root_keys_json must be a JSON object of root DID to base64 key".to_string()
            })?;
        let mut keys = BTreeMap::new();
        for (did, b64key) in given {
            keys.insert(did, unb64(&b64key)?);
        }
        let roots: Vec<String> = keys.keys().cloned().collect();
        verify_keys_json(
            &cred,
            &pk,
            None,
            &now,
            clock_skew_seconds,
            Some(&roots),
            Some(&keys),
            false,
        )
    })
}

/// The replay key for a credential: lowercase hex of SHA-256(issuer || 0x00 ||
/// SHA-256(proofValue)). The core keeps no state; the caller's replay store
/// marks this key once a credential verifies.
#[no_mangle]
pub extern "C" fn vouch_replay_key(
    issuer: *const c_char,
    proof_value: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let issuer = cstr_in(issuer)?;
        let pv = cstr_in(proof_value)?;
        core::replay_key(issuer, pv).map_err(|e| e.to_string())
    })
}

/// The digest of a signed grant (a JSON object, proof included), the value a
/// sub-grant carries in credentialSubject.parentGrantDigest: "u" +
/// base64url_nopad(0x12 0x20 || SHA-256(JCS(grant))). Digests compare as exact
/// strings. NULL (with *err_out set) when the JSON does not parse or is not an
/// object.
#[no_mangle]
pub extern "C" fn vouch_grant_digest(
    grant_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let grant = cstr_in(grant_json)?;
        core::grant_digest(grant).map_err(|e| e.to_string())
    })
}

/// A did:webvh DID (DIF did:webvh v1.0) split into its parts. Returns JSON
/// {"scid", "host", "port", "path", "url"}, where url is the HTTPS URL of the
/// DID's log (did.jsonl), or {"error": {"code", "text"}} for a refused DID
/// (codes: invalidDid, unsupported). The core never fetches: the caller
/// fetches the log from url (https only, no redirects, a size cap).
#[no_mangle]
pub extern "C" fn vouch_parse_did_webvh(
    did: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || Ok(core::parse_did_webvh(cstr_in(did)?)))
}

/// Verify a did:webvh log the caller fetched and resolve one version of it,
/// offline. request_json is {"did", "log" or "logB64", "now", "options"}:
/// log is the log as text (logB64 its bytes in base64), now a protocol time,
/// and options (optional) at most one of versionId, versionTime and
/// versionNumber, plus seenVersionId (the latest versionId seen before for
/// this DID) and limits ({"maxBytes", "maxEntries", "maxLineBytes",
/// "maxProofs", "maxUpdateKeys", "maxNextKeyHashes"}, any of them). Returns
/// JSON {"document", "metadata", "versionNumber", "latestVersionId"}, or
/// {"error": {"code", "text", "entry"}} when the DID or the log is refused
/// (codes: invalidDid, notFound, unsupported, deactivated, tooLarge). NULL
/// (with *err_out set) on a malformed request.
#[no_mangle]
pub extern "C" fn vouch_verify_did_webvh_log(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        core::verify_did_webvh_log(cstr_in(request_json)?).map_err(|e| e.to_string())
    })
}

/// Verify a credential whose issuer is a did:webvh DID, with the issuer's
/// log, which the caller fetched. The issuer's key comes from the latest
/// verified state and must be listed in its assertionMethod; a state that
/// lists an ML-DSA-44 assertion key requires the post-quantum proof.
/// request_json is {"credential", "issuerLog" or "issuerLogB64",
/// "seenVersionId"} plus the members of vouch_verify_credential_request
/// ("now", "clockSkewSeconds", "trustedRoots", "requirePostQuantum",
/// "grantKeys", "grantMldsa44Keys", "grantLogs" or "grantLogsB64",
/// "grantSeenVersionIds", "limits", "logNow"). Every log is checked against
/// the system clock (or logNow), never against the credential's now. Returns
/// JSON {"proofValid", "timeValid", "chainValid", "valid", "chainReason",
/// "issuerVersionId", "issuerLogError", "grantVersionIds",
/// "grantLogErrors"}: remember issuerVersionId, and each DID's entry in
/// grantVersionIds, as the version seen for that DID. NULL (with *err_out
/// set) on a malformed request or an issuer that is not a did:webvh DID.
#[no_mangle]
pub extern "C" fn vouch_verify_with_did_webvh_log(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        core::verify_with_did_webvh_log(cstr_in(request_json)?).map_err(|e| e.to_string())
    })
}

/// Verify a credential with the issuer's keys the caller holds, as one JSON
/// request that keeps a delegation chain's grant keys apart from its trusted
/// roots. request_json is {"credential", "publicKey" (base64 Ed25519),
/// "mldsa44PublicKey" (optional, base64; giving it requires the
/// post-quantum proof), "now", "clockSkewSeconds" (0 to 120, default 0),
/// "trustedRoots" (the DIDs a chain must start from; without it a chain is
/// refused), "requirePostQuantum", "grantKeys" (DID to base64 Ed25519 key:
/// resolves a grant signature, never makes its DID a trusted root),
/// "grantMldsa44Keys", "grantLogs" or "grantLogsB64" (DID to the did:webvh
/// grant issuer's did.jsonl, fetched by the caller), "grantSeenVersionIds"
/// (DID to the versionId seen before), "limits", "logNow" (a fixed log
/// clock for tests; the system clock otherwise)}. Returns JSON
/// {"proofValid", "timeValid", "chainValid", "valid", "chainReason",
/// "grantVersionIds", "grantLogErrors"}. NULL (with *err_out set) on a
/// malformed request.
#[no_mangle]
pub extern "C" fn vouch_verify_credential_request(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        core::verify_credential_request(cstr_in(request_json)?).map_err(|e| e.to_string())
    })
}

/// The binding rule for credentials presented one by one, root first (a fleet
/// chain). credentials_json is a JSON array of strings, each one credential's
/// JSON text. Returns "null" when the chain is bound, else JSON {"index",
/// "code", "reason"} for the first credential that breaks it, where reason is
/// "credential {index}: {code}". Per credential, in order: a text that is not
/// a JSON object, a parentGrantDigest that is not a string, a delegationChain
/// that is not a list, or a digest together with a non-empty delegationChain
/// is "malformed_delegation"; credential 0 carrying a digest or a non-empty
/// delegationChain, a later digest that is not the digest of the credential
/// before it, or a later non-empty delegationChain whose last link's
/// parentCredential is not JCS-equal to the credential before it is
/// "delegation_parent_mismatch". A credential with neither binding is read as
/// before. Run it before any credential is verified.
#[no_mangle]
pub extern "C" fn vouch_presented_chain_problem(
    credentials_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let creds: Vec<String> = serde_json::from_str(&cstr_in(credentials_json)?)
            .map_err(|_| "credentials_json must be a JSON array of strings".to_string())?;
        Ok(core::presented_chain_problem(creds))
    })
}

/// Verify a dual proof (Ed25519 + ML-DSA-44). Returns "true"/"false".
#[no_mangle]
pub extern "C" fn vouch_verify_dual(
    credential_json: *const c_char,
    ed25519_public_b64: *const c_char,
    mldsa_public_b64: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let ed = unb64(&cstr_in(ed25519_public_b64)?)?;
        let ml = unb64(&cstr_in(mldsa_public_b64)?)?;
        Ok(bool_str(
            core::verify_dual(cred, ed, ml).map_err(|e| e.to_string())?,
        ))
    })
}

/// Verify a v1.6.x composite hybrid proof. Returns "true"/"false".
#[no_mangle]
pub extern "C" fn vouch_verify_composite(
    credential_json: *const c_char,
    ed25519_public_b64: *const c_char,
    mldsa_public_b64: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let ed = unb64(&cstr_in(ed25519_public_b64)?)?;
        let ml = unb64(&cstr_in(mldsa_public_b64)?)?;
        Ok(bool_str(
            core::verify_composite(cred, ed, ml).map_err(|e| e.to_string())?,
        ))
    })
}

/// Apply the strict BitstringStatusList profile and read the credential's bit.
/// Returns "true" (set/revoked) or "false". This does not check the list's
/// signature, issuer or validity window: a verifier must call
/// vouch_check_credential_status instead.
#[no_mangle]
pub extern "C" fn vouch_verify_status(
    credential_status_json: *const c_char,
    status_list_credential_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cs = cstr_in(credential_status_json)?;
        let sl = cstr_in(status_list_credential_json)?;
        Ok(bool_str(
            core::verify_status(cs, sl).map_err(|e| e.to_string())?,
        ))
    })
}

/// The full status check a verifier must run for a credential that carries
/// credentialStatus. status_lists_json is a JSON object mapping each
/// statusListCredential URL to the list fetched from it. issuer_public_b64 and
/// issuer_mldsa44_public_b64 are optional (NULL): with no Ed25519 key a did:key
/// issuer's key comes from the DID; the ML-DSA-44 key is needed only for a
/// list with a dual proof. Returns JSON {ok, reason, detail}, where reason is
/// status_ok, no_status, revoked, suspended or status_unavailable.
#[no_mangle]
pub extern "C" fn vouch_check_credential_status(
    credential_json: *const c_char,
    status_lists_json: *const c_char,
    issuer_public_b64: *const c_char,
    issuer_mldsa44_public_b64: *const c_char,
    now_iso: *const c_char,
    clock_skew_seconds: i64,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let lists = cstr_in(status_lists_json)?;
        let ed = match cstr_in_opt(issuer_public_b64)? {
            Some(s) => Some(unb64(&s)?),
            None => None,
        };
        let ml = match cstr_in_opt(issuer_mldsa44_public_b64)? {
            Some(s) => Some(unb64(&s)?),
            None => None,
        };
        let now = cstr_in(now_iso)?;
        core::check_credential_status(cred, lists, ed, ml, now, clock_skew_seconds)
            .map_err(|e| e.to_string())
    })
}

/// Build a delegation link. The valid_from / valid_until / parent_proof_value
/// arguments are optional: pass NULL to omit them. Returns the link as JSON.
#[no_mangle]
pub extern "C" fn vouch_build_delegation_link(
    issuer: *const c_char,
    subject: *const c_char,
    intent_json: *const c_char,
    valid_from: *const c_char,
    valid_until: *const c_char,
    parent_proof_value: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let issuer = cstr_in(issuer)?;
        let subject = cstr_in(subject)?;
        let intent = cstr_in(intent_json)?;
        let vf = cstr_in_opt(valid_from)?;
        let vu = cstr_in_opt(valid_until)?;
        let ppv = cstr_in_opt(parent_proof_value)?;
        core::build_delegation_link(issuer, subject, intent, vf, vu, ppv).map_err(|e| e.to_string())
    })
}

/// Validate the time-bound rule over a delegation chain (a JSON array of links).
/// Returns "true"/"false".
#[no_mangle]
pub extern "C" fn vouch_verify_chain_time_bound(
    chain_json: *const c_char,
    now_iso: *const c_char,
    clock_skew_seconds: i64,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let chain = cstr_in(chain_json)?;
        let now = cstr_in(now_iso)?;
        Ok(bool_str(
            core::verify_chain_time_bound(chain, now, clock_skew_seconds)
                .map_err(|e| e.to_string())?,
        ))
    })
}

// ---------------------------------------------------------------------------
// FROST(Ed25519, SHA-512) threshold signing (RFC 9591). The aggregated
// signature is a standard Ed25519 signature: verify it with
// vouch_verify_proof / vouch_verify like any other credential, no
// new proof type. JSON in, JSON out; keys and shares are base64 inside the
// JSON, matching the rest of this file. See vouch_core::threshold for the
// ceremony and why the full private key is never reconstructed.
// ---------------------------------------------------------------------------

/// Mint a fresh threshold-native Ed25519 identity: max_signers key shares, any
/// min_signers of which can sign together. Returns JSON
/// {shares: [{identifier, key_package}, ...], group_public_key: {verifying_key, public_key_package}}.
#[no_mangle]
pub extern "C" fn vouch_threshold_generate_key(
    min_signers: u16,
    max_signers: u16,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        core::threshold_generate_key(min_signers, max_signers).map_err(|e| e.to_string())
    })
}

/// Round 1 for one signer (one entry from generate_key's shares array).
/// Returns JSON {nonces, commitments}. `nonces` is SECRET: keep it on this
/// signer's device only, use it for exactly one vouch_threshold_sign_share
/// call, then discard it.
#[no_mangle]
pub extern "C" fn vouch_threshold_commit(
    key_share_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let key_share = cstr_in(key_share_json)?;
        core::threshold_commit(key_share).map_err(|e| e.to_string())
    })
}

/// Round 2 for one signer. message is the raw bytes to sign (base64).
/// commitments_json maps every participating signer's base64 identifier to
/// its base64 commitment, including this signer's own. Returns the
/// base64-encoded signature share.
#[no_mangle]
pub extern "C" fn vouch_threshold_sign_share(
    message_b64: *const c_char,
    key_share_json: *const c_char,
    nonces_b64: *const c_char,
    commitments_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let message = unb64(&cstr_in(message_b64)?)?;
        let key_share = cstr_in(key_share_json)?;
        let nonces = cstr_in(nonces_b64)?;
        let commitments = cstr_in(commitments_json)?;
        core::threshold_sign_share(message, key_share, nonces, commitments)
            .map_err(|e| e.to_string())
    })
}

/// Combine signature shares into the final signature. commitments_json and
/// shares_json map each signer's base64 identifier to its base64 commitment /
/// signature share. group_public_key_json is the group_public_key object from
/// vouch_threshold_generate_key. Returns the base64-encoded 64-byte Ed25519
/// signature.
#[no_mangle]
pub extern "C" fn vouch_threshold_aggregate(
    message_b64: *const c_char,
    commitments_json: *const c_char,
    shares_json: *const c_char,
    group_public_key_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let message = unb64(&cstr_in(message_b64)?)?;
        let commitments = cstr_in(commitments_json)?;
        let shares = cstr_in(shares_json)?;
        let group_public_key = cstr_in(group_public_key_json)?;
        let sig = core::threshold_aggregate(message, commitments, shares, group_public_key)
            .map_err(|e| e.to_string())?;
        Ok(b64(&sig))
    })
}

// ---------------------------------------------------------------------------
// Root-identity recovery by Shamir secret sharing. Distinct from FROST above:
// the seed IS reconstructed here, deliberately, for cold recovery of a root
// identity, not for hot signing. See vouch_core::recovery.
// ---------------------------------------------------------------------------

/// Split a base64-encoded secret into `shares` pieces; any `threshold` of them
/// reconstruct it. Returns a JSON array of base64-encoded shares.
#[no_mangle]
pub extern "C" fn vouch_recovery_split_secret(
    secret_b64: *const c_char,
    threshold: u16,
    shares: u16,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let secret = cstr_in(secret_b64)?;
        core::recovery_split_secret(secret, threshold, shares).map_err(|e| e.to_string())
    })
}

/// Reconstruct a secret from a JSON array of base64-encoded shares. Returns
/// the base64-encoded secret. Fewer than the original threshold returns a
/// wrong value, not an error.
#[no_mangle]
pub extern "C" fn vouch_recovery_combine_shares(
    shares_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let shares = cstr_in(shares_json)?;
        core::recovery_combine_shares(shares).map_err(|e| e.to_string())
    })
}

/// Split a root identity's base64-encoded Ed25519 seed into recovery shares.
/// Returns a JSON array of "vouch-recovery-2:" shares, which carry a check
/// value that catches a damaged share.
#[no_mangle]
pub extern "C" fn vouch_recovery_split_identity(
    seed_b64: *const c_char,
    threshold: u16,
    shares: u16,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = cstr_in(seed_b64)?;
        core::recovery_split_identity(seed, threshold, shares).map_err(|e| e.to_string())
    })
}

/// Split a whole identity into recovery shares. `identity_json` is
/// {"did"?: string, "seed": b64, "keys"?: [{"id", "alg", "public_key",
/// "private_key": b64}]}, so the DID and further keys such as the ML-DSA-44
/// key in "#key-2" come back on recovery. Returns a JSON array of
/// "vouch-recovery-2:" shares.
#[no_mangle]
pub extern "C" fn vouch_recovery_split_identity_keys(
    identity_json: *const c_char,
    threshold: u16,
    shares: u16,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let identity = cstr_in(identity_json)?;
        core::recovery_split_identity_keys(identity, threshold, shares).map_err(|e| e.to_string())
    })
}

/// Recover a root identity from a JSON array of recovery shares (the
/// "vouch-recovery-2:" format, or the earlier base64 seed-only format). Pass
/// an empty string for `did` to use the DID the shares carry, or a did:key of
/// the recovered public key when they carry none; a DID that disagrees with
/// the shares is an error. Shares in the earlier format do not hold the DID,
/// so they need `did`; with an empty one they are refused. Returns JSON
/// {did, seed, public_key, keys} (seed, public_key and each key's private_key
/// are base64).
#[no_mangle]
pub extern "C" fn vouch_recovery_recover_identity(
    shares_json: *const c_char,
    did: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let shares = cstr_in(shares_json)?;
        let did = cstr_in(did)?;
        core::recovery_recover_identity(shares, did).map_err(|e| e.to_string())
    })
}

// ---------------------------------------------------------------------------
// Robotics: a curated set of the robot-credential operations, for C/C++/.NET/JVM/Swift.
// JSON in, JSON out; keys are base64. Same shapes as the Python, TypeScript, Go,
// and Rust reference implementations.
// ---------------------------------------------------------------------------

/// Mint a RobotIdentityCredential.  carries make/model/serial and
/// the hardware root; returns the signed credential JSON.
#[no_mangle]
pub extern "C" fn vouch_robotics_mint_identity(
    robot_seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(robot_seed_b64)?)?;
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::mint_robot_identity(&seed, &params).map_err(|e| e.to_string())
    })
}

/// Verify a RobotIdentityCredential. Returns the credentialSubject JSON.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_identity(
    credential_json: *const c_char,
    public_b64: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let pk = unb64(&cstr_in(public_b64)?)?;
        vouch_core::robotics_json::verify_robot_identity(&cred, &pk).map_err(|e| e.to_string())
    })
}

/// Check a physical action against a physical capability scope. Returns JSON
/// {ok, reasons}.
#[no_mangle]
pub extern "C" fn vouch_robotics_check_action(
    scope_json: *const c_char,
    action_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let scope = cstr_in(scope_json)?;
        let action = cstr_in(action_json)?;
        vouch_core::robotics_json::check_physical_action(&scope, &action).map_err(|e| e.to_string())
    })
}

/// Verify a scannable robot passport URI. Returns the passport summary JSON.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_passport(
    uri: *const c_char,
    public_b64: *const c_char,
    now_iso: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let uri = cstr_in(uri)?;
        let pk = unb64(&cstr_in(public_b64)?)?;
        let now = cstr_in(now_iso)?;
        vouch_core::robotics_json::verify_passport_uri(&uri, &pk, &now).map_err(|e| e.to_string())
    })
}

/// Check a set of robot credentials against a named regulatory profile.
///  is a JSON array; returns the deterministic report JSON.
#[no_mangle]
pub extern "C" fn vouch_robotics_check_conformance(
    credentials_json: *const c_char,
    profile_id: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let creds = cstr_in(credentials_json)?;
        let profile = cstr_in(profile_id)?;
        vouch_core::robotics_json::check_conformance(&creds, &profile).map_err(|e| e.to_string())
    })
}

/// Sign a point-in-time conformance attestation over a report.
/// carries issuerDid/robotDid/report; returns the signed credential JSON.
#[no_mangle]
pub extern "C" fn vouch_robotics_build_conformance_attestation(
    signer_seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(signer_seed_b64)?)?;
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::build_conformance_attestation(&seed, &params)
            .map_err(|e| e.to_string())
    })
}

/// Verify a conformance attestation and its bound report digest. Returns the
/// credentialSubject JSON.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_conformance_attestation(
    credential_json: *const c_char,
    public_b64: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let pk = unb64(&cstr_in(public_b64)?)?;
        vouch_core::robotics_json::verify_conformance_attestation(&cred, &pk)
            .map_err(|e| e.to_string())
    })
}

/// Attach a hybrid post-quantum proof (Ed25519 + ML-DSA-44) to a robot
/// credential. Returns the re-signed credential JSON.
#[no_mangle]
pub extern "C" fn vouch_robotics_sign_pq(
    credential_json: *const c_char,
    ed25519_seed_b64: *const c_char,
    mldsa_secret_b64: *const c_char,
    mldsa_public_b64: *const c_char,
    created_iso: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let ed_seed = unb64(&cstr_in(ed25519_seed_b64)?)?;
        let ml_sec = unb64(&cstr_in(mldsa_secret_b64)?)?;
        let ml_pub = unb64(&cstr_in(mldsa_public_b64)?)?;
        let created = cstr_in(created_iso)?;
        vouch_core::robotics_json::sign_pq(&cred, &ed_seed, &ml_sec, &ml_pub, &created)
            .map_err(|e| e.to_string())
    })
}

/// Verify a robot credential whether it carries a classical or a hybrid proof,
/// auto-detected from the proof. Pass the ML-DSA-44 public key (base64) for a
/// hybrid credential, or NULL for a classical one. Returns "true"/"false".
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_robot_credential(
    credential_json: *const c_char,
    ed25519_public_b64: *const c_char,
    mldsa44_public_b64: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let ed_pub = unb64(&cstr_in(ed25519_public_b64)?)?;
        let ml_pub = match cstr_in_opt(mldsa44_public_b64)? {
            Some(s) => Some(unb64(&s)?),
            None => None,
        };
        Ok(bool_str(
            vouch_core::robotics_json::verify_robot_credential(&cred, &ed_pub, ml_pub.as_deref())
                .map_err(|e| e.to_string())?,
        ))
    })
}

/// Authorize an infrastructure access request offline against an operator grant.
/// params_json carries {grant, request, now?}. Pass the operator and robot public
/// keys (base64). Returns the authorize result JSON {ok, reasons}.
#[no_mangle]
pub extern "C" fn vouch_robotics_authorize_access(
    params_json: *const c_char,
    operator_public_b64: *const c_char,
    robot_public_b64: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        let op = unb64(&cstr_in(operator_public_b64)?)?;
        let robot = unb64(&cstr_in(robot_public_b64)?)?;
        vouch_core::robotics_json::authorize_access(&params, &op, &robot).map_err(|e| e.to_string())
    })
}

/// Verify a fused-sensor provenance attestation. Pass the robot public key
/// (base64) and, optionally, the raw fused output as multibase (or NULL) to
/// reproduce its hash. Returns the subject JSON or "null".
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_fused_attestation(
    credential_json: *const c_char,
    public_b64: *const c_char,
    fused_output_mb: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let pk = unb64(&cstr_in(public_b64)?)?;
        let fused = cstr_in_opt(fused_output_mb)?;
        vouch_core::robotics_json::verify_fused_attestation(&cred, &pk, fused.as_deref())
            .map_err(|e| e.to_string())
    })
}

/// Verify a robot wear attestation. Pass the robot public key (base64). Returns
/// the subject JSON or "null".
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_wear_attestation(
    credential_json: *const c_char,
    public_b64: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let pk = unb64(&cstr_in(public_b64)?)?;
        vouch_core::robotics_json::verify_wear_attestation(&cred, &pk).map_err(|e| e.to_string())
    })
}

/// Derive a physical capability scope narrowed for a wear level. params_json
/// carries {scope, wearLevel}. Returns the narrowed scope JSON.
#[no_mangle]
pub extern "C" fn vouch_robotics_attenuate_for_wear(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::attenuate_for_wear(&params).map_err(|e| e.to_string())
    })
}

/// Verify bystander-consent evidence. params_json carries {evidence, capture?,
/// consentTokens?, bystanderKeys?, now?}. Pass the robot public key (base64).
/// Returns the subject JSON or "null".
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_consent_evidence(
    params_json: *const c_char,
    robot_public_b64: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        let robot = unb64(&cstr_in(robot_public_b64)?)?;
        vouch_core::robotics_json::verify_consent_evidence(&params, &robot)
            .map_err(|e| e.to_string())
    })
}

/// Verify a cross-embodiment continuity chain. params_json carries the chain and
/// options. Pass the agent public key (base64). Returns the result JSON.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_continuity_chain(
    params_json: *const c_char,
    agent_public_b64: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        let agent = unb64(&cstr_in(agent_public_b64)?)?;
        vouch_core::robotics_json::verify_continuity_chain(&params, &agent)
            .map_err(|e| e.to_string())
    })
}

/// Verify a physical custody handoff chain. params_json carries the chain, the
/// actor keys, and options. Returns the result JSON.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_handoff_chain(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::verify_handoff_chain(&params).map_err(|e| e.to_string())
    })
}

/// Seal a robot's Halos safety-event record into a signed
/// HalosSafetyEvidenceCredential. params_json carries {halosStack, window,
/// blackboxHead, entryCount, robotIdentity?, validSeconds?, validFrom, created}.
/// The robot DID is derived from the signer seed. Returns the signed credential JSON.
#[no_mangle]
pub extern "C" fn vouch_robotics_build_safety_evidence(
    signer_seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(signer_seed_b64)?)?;
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::build_safety_evidence(&seed, &params).map_err(|e| e.to_string())
    })
}

/// Verify a Halos safety-evidence credential. Pass the robot public key (base64)
/// and, optionally, the black-box entries as a JSON array (or NULL) to check the
/// chain against the sealed head and entry count. Returns JSON {ok, subject}.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_safety_evidence(
    credential_json: *const c_char,
    robot_public_b64: *const c_char,
    entries_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let pk = unb64(&cstr_in(robot_public_b64)?)?;
        let entries = cstr_in_opt(entries_json)?.unwrap_or_default();
        vouch_core::robotics_json::verify_safety_evidence(&cred, &pk, &entries)
            .map_err(|e| e.to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    /// Call a one-argument C function and take its result or error.
    fn call(
        f: extern "C" fn(*const c_char, *mut *mut c_char) -> *mut c_char,
        arg: &str,
    ) -> Result<String, String> {
        let arg = CString::new(arg).unwrap();
        let mut err: *mut c_char = ptr::null_mut();
        let out = f(arg.as_ptr(), &mut err);
        let take = |p: *mut c_char| {
            let s = unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned();
            vouch_string_free(p);
            s
        };
        if out.is_null() {
            Err(take(err))
        } else {
            assert!(err.is_null());
            Ok(take(out))
        }
    }

    fn flat() -> Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-vectors/delegation-chain/flat.json"
        );
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    fn did_webvh_vector() -> serde_json::Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-vectors/did-webvh/vector.json"
        );
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    #[test]
    fn did_webvh_matches_every_shared_case() {
        let v = did_webvh_vector();
        let parse_cases = v["parse"].as_array().unwrap();
        for case in parse_cases {
            let got = call(vouch_parse_did_webvh, case["did"].as_str().unwrap()).unwrap();
            let got: serde_json::Value = serde_json::from_str(&got).unwrap();
            assert_eq!(got, case["expected"], "{}", case["name"]);
        }
        let log_cases = v["logs"].as_array().unwrap();
        for case in log_cases {
            let mut req = serde_json::json!({
                "did": case["did"], "now": case["now"], "options": case["options"],
            });
            match case.get("log_b64") {
                Some(b64) => req["logB64"] = b64.clone(),
                None => req["log"] = case["log"].clone(),
            }
            let got = call(vouch_verify_did_webvh_log, &req.to_string()).unwrap();
            let got: serde_json::Value = serde_json::from_str(&got).unwrap();
            // The exact code, text and entry, or the document and metadata.
            assert_eq!(got, case["expected"], "{}", case["name"]);
        }
        assert_eq!((parse_cases.len(), log_cases.len()), (86, 185));

        // A malformed request is an error, never a refusal.
        assert!(call(vouch_verify_did_webvh_log, "[]").is_err());
        assert!(call(
            vouch_verify_did_webvh_log,
            r#"{"did":"x","log":"","now":"bad"}"#
        )
        .is_err());
        let mut err = ptr::null_mut();
        assert!(vouch_parse_did_webvh(ptr::null(), &mut err).is_null());
        assert!(!err.is_null());
        vouch_string_free(err);

        // The credential path: an issuer's key from its verified log.
        let create = v["logs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "create")
            .unwrap();
        let did = create["did"].as_str().unwrap();
        let mut seed = [0u8; 32];
        seed[31] = 100; // the vector's assertion key
        let cred = vouch_core::credentials::build_vouch_credential(
            &vouch_core::credentials::BuildCredentialOptions {
                issuer_did: did.into(),
                credential_id: "urn:uuid:00000000-0000-4000-8000-000000000002".into(),
                intent: serde_json::json!({"action": "read", "target": "t", "resource": "r"}),
                valid_from: "2026-11-29T23:59:00Z".into(),
                valid_until: "2026-11-30T00:04:00Z".into(),
                reputation_score: None,
                delegation_chain: None,
                credential_status: None,
            },
        )
        .unwrap();
        let signed = vouch_core::data_integrity::sign(
            &cred,
            &seed,
            &vouch_core::data_integrity::BuildProofOptions::new(
                format!("{did}#key-1"),
                "2026-11-30T00:00:00Z",
            ),
        )
        .unwrap();
        let req = serde_json::json!({
            "credential": signed, "issuerLog": create["log"],
            "now": "2026-11-30T00:00:00Z", "trustedRoots": [],
        });
        let out: serde_json::Value =
            serde_json::from_str(&call(vouch_verify_with_did_webvh_log, &req.to_string()).unwrap())
                .unwrap();
        assert_eq!(out["valid"], true, "{out}");
        assert_eq!(
            out["issuerVersionId"],
            create["expected"]["latestVersionId"]
        );
        let mut wrong = req.clone();
        wrong["issuerLog"] = serde_json::json!("{}\n");
        let out: serde_json::Value = serde_json::from_str(
            &call(vouch_verify_with_did_webvh_log, &wrong.to_string()).unwrap(),
        )
        .unwrap();
        assert_eq!(out["valid"], false);
        assert_eq!(out["issuerLogError"]["code"], "invalidDid");
        assert_eq!(out["grantVersionIds"], serde_json::json!({}));

        // The log is checked against the system clock, not the credential's
        // now; logNow fixes the log clock.
        let mut early = req.clone();
        early["logNow"] = serde_json::json!("2025-06-01T00:00:00Z");
        let out: serde_json::Value = serde_json::from_str(
            &call(vouch_verify_with_did_webvh_log, &early.to_string()).unwrap(),
        )
        .unwrap();
        assert_eq!(
            out["issuerLogError"]["text"],
            "a versionTime is more than five minutes in the future"
        );

        // The general request: the did:webvh DID as a grant issuer, its key
        // from its log, and grant keys that never make a trusted root.
        let leaf_seed = [7u8; 32];
        let leaf = vouch_core::keys::Ed25519KeyPair::from_seed(&leaf_seed);
        let leaf_did = leaf.did_key();
        let grant = vouch_core::data_integrity::sign(
            &serde_json::json!({
                "@context": ["https://www.w3.org/ns/credentials/v2"],
                "type": ["VerifiableCredential", "VouchCredential"],
                "issuer": did,
                "validFrom": "2026-04-26T09:00:00Z",
                "validUntil": "2026-04-26T12:00:00Z",
                "credentialSubject": {"id": did, "vouchVersion": "1.0", "intent": {
                    "action": "read", "target": "t", "resource": "https://x/a",
                    "delegatee": leaf_did}}
            }),
            &seed,
            &vouch_core::data_integrity::BuildProofOptions::new(
                format!("{did}#key-1"),
                "2026-04-26T09:00:00Z",
            ),
        )
        .unwrap();
        let leaf_cred = vouch_core::data_integrity::sign(
            &serde_json::json!({
                "@context": ["https://www.w3.org/ns/credentials/v2"],
                "type": ["VerifiableCredential", "VouchCredential"],
                "issuer": leaf_did,
                "validFrom": "2026-04-26T10:00:00Z",
                "validUntil": "2026-04-26T10:05:00Z",
                "credentialSubject": {"id": leaf_did, "vouchVersion": "1.0",
                    "intent": {"action": "read", "target": "t", "resource": "https://x/a/b"},
                    "delegationChain": [
                        {"issuer": did, "subject": leaf_did, "parentCredential": grant}]}
            }),
            &leaf_seed,
            &vouch_core::data_integrity::BuildProofOptions::new(
                format!("{leaf_did}#{}", leaf_did.trim_start_matches("did:key:")),
                "2026-04-26T10:00:00Z",
            ),
        )
        .unwrap();
        let general = |extra: serde_json::Value| -> serde_json::Value {
            let mut r = serde_json::json!({
                "credential": leaf_cred, "publicKey": b64(&leaf.public_key()),
                "now": "2026-04-26T10:01:00Z", "clockSkewSeconds": 30,
            });
            for (k, v) in extra.as_object().unwrap() {
                r[k] = v.clone();
            }
            serde_json::from_str(&call(vouch_verify_credential_request, &r.to_string()).unwrap())
                .unwrap()
        };
        let out =
            general(serde_json::json!({"trustedRoots": [did], "grantLogs": {did: create["log"]}}));
        assert_eq!(out["valid"], true, "{out}");
        assert_eq!(
            out["grantVersionIds"][did],
            create["expected"]["latestVersionId"]
        );
        let out = general(serde_json::json!({"trustedRoots": [did]}));
        assert_eq!(out["chainReason"], "delegation_issuer_key_unresolved");
        let root_key = b64(&vouch_core::keys::Ed25519KeyPair::from_seed(&seed).public_key());
        let out = general(serde_json::json!({"trustedRoots": [], "grantKeys": {did: root_key}}));
        assert_eq!(out["chainReason"], "untrusted_principal");
        assert!(call(vouch_verify_credential_request, "{}").is_err());
    }

    #[test]
    fn grant_digest_matches_the_shared_digests() {
        let v = flat();
        for d in v["digests"].as_array().unwrap() {
            let got = call(vouch_grant_digest, &d["grant"].to_string()).unwrap();
            assert_eq!(got, d["digest"].as_str().unwrap(), "{}", d["name"]);
        }
        for bad in ["[]", "\"grant\"", "null", "{\"a\":"] {
            assert!(call(vouch_grant_digest, bad).is_err(), "{bad}");
        }
        let mut err: *mut c_char = ptr::null_mut();
        assert!(vouch_grant_digest(ptr::null(), &mut err).is_null());
        assert!(!err.is_null());
        vouch_string_free(err);
    }

    #[test]
    fn presented_chain_problem_matches_the_shared_fleet_cases() {
        let v = flat();
        for case in v["fleet"].as_array().unwrap() {
            let texts: Vec<String> = case["credentials"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c.to_string())
                .collect();
            let got: Value = serde_json::from_str(
                &call(
                    vouch_presented_chain_problem,
                    &serde_json::to_string(&texts).unwrap(),
                )
                .unwrap(),
            )
            .unwrap();
            match case["expected"].as_str() {
                None => assert!(got.is_null(), "{}", case["name"]),
                Some(code) => {
                    let i = case["index"].as_u64().unwrap();
                    assert_eq!(got["index"].as_u64(), Some(i), "{}", case["name"]);
                    assert_eq!(got["code"].as_str(), Some(code), "{}", case["name"]);
                    assert_eq!(
                        got["reason"].as_str().unwrap(),
                        format!("credential {i}: {code}")
                    );
                }
            }
        }
        // The argument is an array of credential texts; a text that is not a
        // JSON object (or not JSON at all) is malformed, wherever it sits.
        assert!(call(vouch_presented_chain_problem, "[{}]").is_err());
        assert!(call(vouch_presented_chain_problem, "{}").is_err());
        for (texts, index) in [
            ("[\"not json\", \"{}\"]", 0),
            ("[\"{}\", \"[]\"]", 1),
            ("[\"{}\", \"{}\", \"null\"]", 2),
            ("[\"{}\", \"\\\"{}\\\"\"]", 1),
        ] {
            let got: Value =
                serde_json::from_str(&call(vouch_presented_chain_problem, texts).unwrap()).unwrap();
            assert_eq!(
                got,
                serde_json::json!({"index": index, "code": "malformed_delegation",
                    "reason": format!("credential {index}: malformed_delegation")}),
                "{texts}"
            );
        }
        assert_eq!(
            call(vouch_presented_chain_problem, "[\"{}\", \"{}\"]").unwrap(),
            "null"
        );
    }

    #[test]
    fn verify_with_roots_matches_the_shared_chain_cases() {
        // Every flat case through the C ABI verifier: the chain reason is the
        // case's code, and the credential's own binding fields (the top_level
        // cases) are refused whatever roots are named.
        let v = flat();
        let run = |cred: &Value, now: &str, roots: &str| -> Value {
            let key = did_key_b64(cred["issuer"].as_str().unwrap());
            let args = [
                CString::new(cred.to_string()).unwrap(),
                CString::new(key).unwrap(),
                CString::new(now).unwrap(),
                CString::new(roots).unwrap(),
            ];
            let mut err: *mut c_char = ptr::null_mut();
            let out = vouch_verify_with_roots(
                args[0].as_ptr(),
                args[1].as_ptr(),
                args[2].as_ptr(),
                30,
                args[3].as_ptr(),
                &mut err,
            );
            assert!(!out.is_null() && err.is_null());
            let s = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_owned();
            vouch_string_free(out);
            serde_json::from_str(&s).unwrap()
        };
        let mut top_level = 0;
        for case in v["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let cred = &case["credential"];
            let now = case["now"].as_str().unwrap();
            let got = run(cred, now, &case["trustedRoots"].to_string());
            assert_eq!(got["chainReason"], case["expected"], "{name}");
            assert_eq!(
                got["valid"],
                Value::Bool(case["expected"].is_null()),
                "{name}"
            );
            if name.starts_with("top_level_") {
                top_level += 1;
                let bare = run(cred, now, "[]");
                assert_eq!(
                    bare["chainReason"], case["expected"],
                    "{name} with no roots"
                );
                assert_eq!(bare["proofValid"], Value::Bool(true), "{name}");
                assert_eq!(bare["timeValid"], Value::Bool(true), "{name}");
            }
        }
        assert_eq!(top_level, 4);
    }

    /// vouch_verify_with_root_keys on one credential, as a verdict object.
    fn verify_root_keys(cred: &Value, key_b64: &str, roots: &Value) -> Result<Value, String> {
        let args = [
            CString::new(cred.to_string()).unwrap(),
            CString::new(key_b64).unwrap(),
            CString::new("2026-11-10T12:00:00Z").unwrap(),
            CString::new(roots.to_string()).unwrap(),
        ];
        let mut err: *mut c_char = ptr::null_mut();
        let out = vouch_verify_with_root_keys(
            args[0].as_ptr(),
            args[1].as_ptr(),
            args[2].as_ptr(),
            30,
            args[3].as_ptr(),
            &mut err,
        );
        let take = |p: *mut c_char| {
            let s = unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned();
            vouch_string_free(p);
            s
        };
        if out.is_null() {
            Err(take(err))
        } else {
            Ok(serde_json::from_str(&take(out)).unwrap())
        }
    }

    fn did_key_b64(did: &str) -> String {
        b64(&vouch_core::keys::did_key_to_ed25519(did).unwrap())
    }

    /// The issuer a fleet reads: the `issuer` string, the first entry of an
    /// issuer list, or an issuer object's `id`.
    fn fleet_issuer(cred: &Value) -> &str {
        match &cred["issuer"] {
            Value::Array(items) => items[0].as_str().unwrap(),
            Value::Object(o) => o["id"].as_str().unwrap(),
            other => other.as_str().unwrap(),
        }
    }

    #[test]
    fn root_keys_verify_every_presented_credential_of_a_fleet_chain() {
        // The shared fleet chains that are bound: every credential verifies with
        // the fleet's roots as the trusted starting points of its own chain.
        let v = flat();
        for case in v["fleet"].as_array().unwrap() {
            if !case["expected"].is_null() {
                continue;
            }
            let mut roots = serde_json::Map::new();
            for did in case["trustedRoots"].as_object().unwrap().keys() {
                roots.insert(did.clone(), Value::String(did_key_b64(did)));
            }
            let roots = Value::Object(roots);
            for (i, cred) in case["credentials"].as_array().unwrap().iter().enumerate() {
                let key = did_key_b64(fleet_issuer(cred));
                let got = verify_root_keys(cred, &key, &roots).unwrap();
                assert_eq!(
                    got["valid"],
                    Value::Bool(true),
                    "{} {i}: {got}",
                    case["name"]
                );
                // Without the roots, a credential that carries a chain is refused.
                let no_roots = verify_root_keys(cred, &key, &serde_json::json!({})).unwrap();
                let has_chain = cred["credentialSubject"].get("delegationChain").is_some();
                assert_eq!(
                    no_roots["valid"],
                    Value::Bool(!has_chain),
                    "{} {i}",
                    case["name"]
                );
            }
        }
        assert!(verify_root_keys(&serde_json::json!({}), "AAAA", &serde_json::json!([])).is_err());
        assert!(verify_root_keys(
            &serde_json::json!({}),
            "AAAA",
            &serde_json::json!({"did:web:a": "!"})
        )
        .is_err());
    }

    #[test]
    fn root_keys_resolve_a_did_web_root_grant() {
        use vouch_core::credentials::{sign_vouch_credential, BuildCredentialOptions};
        use vouch_core::data_integrity::BuildProofOptions;
        use vouch_core::keys::Ed25519KeyPair;
        let (root_seed, device_seed) = ([21u8; 32], [22u8; 32]);
        let root_did = "did:web:root.example".to_string();
        let root_pub = Ed25519KeyPair::from_seed(&root_seed).public_key();
        let device_did = Ed25519KeyPair::from_seed(&device_seed).did_key();
        let opts = |issuer: &str, intent: Value, chain: Option<Value>| BuildCredentialOptions {
            issuer_did: issuer.into(),
            credential_id: "urn:uuid:00000000-0000-4000-8000-000000000001".into(),
            intent,
            valid_from: "2026-11-10T00:00:00Z".into(),
            valid_until: "2026-11-11T00:00:00Z".into(),
            reputation_score: None,
            delegation_chain: chain,
            credential_status: None,
        };
        let intent =
            serde_json::json!({"action": "read", "target": "t", "resource": "https://x/a"});
        let mut grant_intent = intent.clone();
        grant_intent["delegatee"] = Value::String(device_did.clone());
        let grant = sign_vouch_credential(
            &opts(&root_did, grant_intent, None),
            &root_seed,
            &BuildProofOptions::new(format!("{root_did}#key-1"), "2026-11-10T00:00:00Z"),
        )
        .unwrap();
        let links =
            vouch_core::grant_chain::check_grant_chain(std::slice::from_ref(&grant), &intent)
                .unwrap();
        let leaf = sign_vouch_credential(
            &opts(&device_did, intent, Some(Value::Array(links))),
            &device_seed,
            &BuildProofOptions::new(
                format!("{device_did}#{}", device_did.trim_start_matches("did:key:")),
                "2026-11-10T00:00:00Z",
            ),
        )
        .unwrap();
        let device_key = did_key_b64(&device_did);
        let roots = serde_json::json!({ root_did.clone(): b64(&root_pub) });
        let ok = verify_root_keys(&leaf, &device_key, &roots).unwrap();
        assert_eq!(ok["valid"], Value::Bool(true), "{ok}");
        // The root grant's key comes from the fleet's roots: a wrong one fails.
        let wrong = serde_json::json!({ root_did: b64(&[9u8; 32]) });
        let bad = verify_root_keys(&leaf, &device_key, &wrong).unwrap();
        assert_eq!(bad["valid"], Value::Bool(false));
        assert_eq!(bad["chainReason"], "delegation_signature_invalid");
    }

    /// Call a three-argument C function and take its result or error.
    fn call3(
        f: extern "C" fn(
            *const c_char,
            *const c_char,
            *const c_char,
            *mut *mut c_char,
        ) -> *mut c_char,
        a: &str,
        b: &str,
        c: &str,
    ) -> Result<String, String> {
        let (a, b, c) = (
            CString::new(a).unwrap(),
            CString::new(b).unwrap(),
            CString::new(c).unwrap(),
        );
        let mut err: *mut c_char = ptr::null_mut();
        let out = f(a.as_ptr(), b.as_ptr(), c.as_ptr(), &mut err);
        let take = |p: *mut c_char| {
            let s = unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned();
            vouch_string_free(p);
            s
        };
        if out.is_null() {
            Err(take(err))
        } else {
            Ok(take(out))
        }
    }

    #[test]
    fn fleet_chains_through_the_c_abi_match_the_shared_cases() {
        let v = flat();
        assert!(v["fleet"].as_array().unwrap().len() >= 12);
        let opts = serde_json::json!({"nowIso": "2026-11-10T12:00:00Z"}).to_string();
        for case in v["fleet"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let texts: Vec<String> = case["credentials"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c.to_string())
                .collect();
            let creds = serde_json::to_string(&texts).unwrap();
            let mut roots = serde_json::Map::new();
            for did in case["trustedRoots"].as_object().unwrap().keys() {
                roots.insert(did.clone(), Value::String(did_key_b64(did)));
            }
            let roots = Value::Object(roots).to_string();
            let got: Value = serde_json::from_str(
                &call3(vouch_verify_delegated_chain, &creds, &roots, &opts).unwrap(),
            )
            .unwrap();
            // A text that is not a JSON object is refused first, wherever it
            // sits, even with no roots.
            for i in 0..texts.len() {
                for odd in ["not json", "null", "[]", "5"] {
                    let mut bent = texts.clone();
                    bent[i] = odd.to_string();
                    let r: Value = serde_json::from_str(
                        &call3(
                            vouch_verify_delegated_chain,
                            &serde_json::to_string(&bent).unwrap(),
                            "{}",
                            &opts,
                        )
                        .unwrap(),
                    )
                    .unwrap();
                    assert_eq!(
                        r["reason"].as_str().unwrap(),
                        format!("credential {i} is not a JSON object"),
                        "{name} {i} {odd}"
                    );
                }
            }
            match case["expected"].as_str() {
                Some(code) => {
                    assert_eq!(got["ok"], Value::Bool(false), "{name}");
                    assert_eq!(
                        got["reason"].as_str().unwrap(),
                        format!("credential {}: {code}", case["index"]),
                        "{name}"
                    );
                    // Refused from the fields alone: no root key is needed.
                    let bare: Value = serde_json::from_str(
                        &call3(vouch_verify_delegated_chain, &creds, "{}", &opts).unwrap(),
                    )
                    .unwrap();
                    assert_eq!(bare["reason"], got["reason"], "{name} without roots");
                }
                None => {
                    assert_eq!(got["ok"], Value::Bool(true), "{name}: {got}");
                    assert_eq!(
                        &got["leaf"],
                        case["credentials"].as_array().unwrap().last().unwrap()
                    );
                    assert_eq!(
                        got["rootDid"].as_str(),
                        Some(fleet_issuer(&case["credentials"][0])),
                        "{name}"
                    );
                    // A revoked device, and a leaf policy the leaf does not meet.
                    let device = case["credentials"][1]["issuer"].as_str().unwrap();
                    let revoked = serde_json::json!({"nowIso": "2026-11-10T12:00:00Z",
                        "revoked": [device]})
                    .to_string();
                    let r: Value = serde_json::from_str(
                        &call3(vouch_verify_delegated_chain, &creds, &roots, &revoked).unwrap(),
                    )
                    .unwrap();
                    assert_eq!(
                        r["reason"].as_str().unwrap(),
                        format!("credential 1 issuer '{device}' is revoked")
                    );
                    let policy = serde_json::json!({"nowIso": "2026-11-10T12:00:00Z",
                        "requireAction": "write"})
                    .to_string();
                    let r: Value = serde_json::from_str(
                        &call3(vouch_verify_delegated_chain, &creds, &roots, &policy).unwrap(),
                    )
                    .unwrap();
                    assert_eq!(r["reason"], "leaf intent.action != 'write'");
                    assert!(r["leaf"].is_object());
                    let ids: Vec<String> = serde_json::from_str(
                        &call(vouch_fleet_revocation_candidates, &creds).unwrap(),
                    )
                    .unwrap();
                    assert!(ids.contains(&device.to_string()));
                }
            }
        }
        // Caller mistakes are errors, not verdicts.
        let creds = "[\"{}\"]";
        for bad in [
            "{}",
            "[]",
            "{\"nowIso\": 5}",
            "{\"nowIso\": \"yesterday\"}",
            "{\"nowIso\": \"2026-11-10T12:00:00Z\", \"clockSkewSeconds\": 121}",
            "{\"nowIso\": \"2026-11-10T12:00:00Z\", \"revoked\": \"did:web:a\"}",
            "{\"nowIso\": \"2026-11-10T12:00:00Z\", \"checkStatus\": \"no\"}",
            "{\"nowIso\": \"2026-11-10T12:00:00Z\", \"requireAction\": null}",
            "{\"nowIso\": \"2026-11-10T12:00:00Z\", \"statusLists\": []}",
        ] {
            assert!(
                call3(vouch_verify_delegated_chain, creds, "{}", bad).is_err(),
                "{bad}"
            );
        }
        assert!(call3(
            vouch_verify_delegated_chain,
            "[{}]",
            "{}",
            "{\"nowIso\": \"2026-11-10T12:00:00Z\"}"
        )
        .is_err());
        assert!(call3(
            vouch_verify_delegated_chain,
            creds,
            "{\"did:web:a\": \"!\"}",
            "{\"nowIso\": \"2026-11-10T12:00:00Z\"}"
        )
        .is_err());
        let empty: Value = serde_json::from_str(
            &call3(
                vouch_verify_delegated_chain,
                "[]",
                "{}",
                "{\"nowIso\": \"2026-11-10T12:00:00Z\"}",
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            empty,
            serde_json::json!({"ok": false, "reason": "empty chain", "leaf": null, "rootDid": null})
        );
    }
}
