//! Clean C ABI for the Vouch Protocol core (for .NET P/Invoke and C/C++).
//!
//! All arguments and return values are NUL-terminated UTF-8 C strings: JSON for
//! credentials/proofs, base64 for binary (keys, signatures). Returned strings
//! are heap allocated by Rust and MUST be freed with `vouch_string_free`. A
//! function returns NULL on error and writes the message to `*err_out` (also
//! freed with `vouch_string_free`); on success `*err_out` is set to NULL.
//! cbindgen generates `vouch_core.h` from this.
//!
//! Robotics inputs: each JSON argument to a `vouch_robotics_*` function is at
//! most 1 MiB and no list in it holds more than 10,000 items
//! (`robotics_json::MAX_INPUT_BYTES`, `robotics_json::MAX_LIST_ITEMS`); a field
//! present with the wrong type is an error. Verifiers that check a validity
//! window use the request's `now` when given, else the host clock.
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
        // A NUL inside the text would cut it short in C, so it is replaced;
        // the error pointer is never left NULL for a failed call.
        let text = msg.replace('\0', "\u{fffd}");
        let out = CString::new(text)
            .or_else(|_| CString::new("error"))
            .map(|c| c.into_raw())
            .unwrap_or(ptr::null_mut());
        unsafe { *err_out = out };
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
        Ok(Ok(s)) => {
            let out = cstr_out(s);
            if out.is_null() {
                // A result that cannot be a C string is a failure with a reason.
                set_err(err_out, "the result holds a NUL byte".into());
            }
            out
        }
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

/// The top-level verifier for every proof shape: one eddsa-jcs-2022 proof or a
/// proof set (Ed25519 and ML-DSA-44). The earlier composite proof is refused.
/// Pass the ML-DSA-44 key (base64, 1312 bytes) for a proof set, or NULL; a supplied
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

/// Verify a RobotIdentityCredential. Pass the robot public key (base64) and the
/// robot DID it is trusted for (`issuer_did`, NULL only for a did:key robot).
/// Checked at the host clock. Returns the subject JSON or "null".
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_identity(
    credential_json: *const c_char,
    robot_public_b64: *const c_char,
    issuer_did: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let pk = unb64(&cstr_in(robot_public_b64)?)?;
        let did = cstr_in_opt(issuer_did)?;
        vouch_core::robotics_json::verify_robot_identity(
            &cred,
            &pk,
            did.as_deref(),
            None,
            &crate::host_now_iso(),
        )
        .map_err(|e| e.to_string())
    })
}

/// Build a signed PhysicalCapabilityScope credential. Pass the signer seed
/// (base64) and params_json {issuerDid, subjectDid, maxForceN?, maxSpeedMps?,
/// maxSpeedNearHumansMps?, allowedZones?, shiftWindows?, validFrom,
/// validUntil?}. Returns the signed credential JSON.
#[no_mangle]
pub extern "C" fn vouch_robotics_build_scope(
    signer_seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(signer_seed_b64)?)?;
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::build_physical_scope_credential(&seed, &params)
            .map_err(|e| e.to_string())
    })
}

/// Check an action against a SIGNED PhysicalCapabilityScope credential: the
/// credential is verified first (bound to its issuer, `public_b64` trusted for
/// `issuer_did`, NULL only for a did:key issuer; in its window at the host
/// clock; well-formed scope; for `robot_did` when not NULL). The action may
/// carry only forceN / speedMps / nearHumans / zone / timeHm. Returns
/// {ok, reasons}.
#[no_mangle]
pub extern "C" fn vouch_robotics_check_action(
    scope_credential_json: *const c_char,
    action_json: *const c_char,
    public_b64: *const c_char,
    issuer_did: *const c_char,
    robot_did: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let scope = cstr_in(scope_credential_json)?;
        let action = cstr_in(action_json)?;
        let pk = unb64(&cstr_in(public_b64)?)?;
        let did = cstr_in_opt(issuer_did)?;
        let robot = cstr_in_opt(robot_did)?;
        vouch_core::robotics_json::check_physical_action(
            &scope,
            &action,
            &pk,
            did.as_deref(),
            robot.as_deref(),
            &crate::host_now_iso(),
        )
        .map_err(|e| e.to_string())
    })
}

/// Verify a vouch-passport: URI at `now_iso`. Pass the issuer public key
/// (base64) and the issuer DID it is trusted for (`issuer_did`, NULL only for a
/// did:key issuer). Returns the subject JSON or "null".
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_passport(
    uri: *const c_char,
    public_b64: *const c_char,
    now_iso: *const c_char,
    issuer_did: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let uri = cstr_in(uri)?;
        let pk = unb64(&cstr_in(public_b64)?)?;
        let now = cstr_in(now_iso)?;
        let did = cstr_in_opt(issuer_did)?;
        vouch_core::robotics_json::verify_passport_uri(&uri, &pk, &now, did.as_deref())
            .map_err(|e| e.to_string())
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

/// Verify a conformance attestation. Pass the public key (base64) and the issuer DID it is trusted for
/// (`issuer_did`, NULL only for a did:key issuer). Checked at the host clock.
/// Returns the subject JSON or "null".
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_conformance_attestation(
    credential_json: *const c_char,
    public_b64: *const c_char,
    issuer_did: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let pk = unb64(&cstr_in(public_b64)?)?;
        let did = cstr_in_opt(issuer_did)?;
        vouch_core::robotics_json::verify_conformance_attestation(
            &cred,
            &pk,
            did.as_deref(),
            &crate::host_now_iso(),
        )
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

/// Dual verify a robot credential (auto-detected hybrid proof set). Pass the
/// Ed25519 public key (base64), the issuer DID it is trusted for (`issuer_did`,
/// NULL only for a did:key issuer) and, for a hybrid credential, the ML-DSA-44
/// public key (base64, or NULL). `now_iso` is the moment to check at (an
/// RFC 3339 UTC time), or NULL for the host clock. Returns "true" or "false".
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_robot_credential(
    credential_json: *const c_char,
    ed25519_public_b64: *const c_char,
    mldsa44_public_b64: *const c_char,
    issuer_did: *const c_char,
    now_iso: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let ed_pub = unb64(&cstr_in(ed25519_public_b64)?)?;
        let ml_pub = match cstr_in_opt(mldsa44_public_b64)? {
            Some(b) => Some(unb64(&b)?),
            None => None,
        };
        let did = cstr_in_opt(issuer_did)?;
        let now = cstr_in_opt(now_iso)?.unwrap_or_else(crate::host_now_iso);
        vouch_core::robotics_json::verify_robot_credential(
            &cred,
            &ed_pub,
            ml_pub.as_deref(),
            did.as_deref(),
            &now,
        )
        .map(bool_str)
        .map_err(|e| e.to_string())
    })
}

/// Authorize an infrastructure access request offline against an operator grant.
/// params_json carries {grant, request, now?}; without `now` the grant window is
/// checked against the host clock. Pass the operator and robot public keys
/// (base64). Returns the authorize result JSON {ok, reasons}.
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
        vouch_core::robotics_json::authorize_access(&params, &op, &robot, &crate::host_now_iso())
            .map_err(|e| e.to_string())
    })
}

/// Verify a fused-sensor provenance attestation. Pass the robot public key
/// (base64), the robot DID it is trusted for (`issuer_did`, NULL only for a
/// did:key robot) and, optionally, the raw fused output as multibase (or NULL)
/// to reproduce its hash. Checked at the host clock. Returns the subject JSON
/// or "null".
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_fused_attestation(
    credential_json: *const c_char,
    public_b64: *const c_char,
    fused_output_mb: *const c_char,
    issuer_did: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let pk = unb64(&cstr_in(public_b64)?)?;
        let fused = cstr_in_opt(fused_output_mb)?;
        let did = cstr_in_opt(issuer_did)?;
        vouch_core::robotics_json::verify_fused_attestation(
            &cred,
            &pk,
            fused.as_deref(),
            did.as_deref(),
            &crate::host_now_iso(),
        )
        .map_err(|e| e.to_string())
    })
}

/// Verify a robot wear attestation. Pass the public key (base64) and the issuer DID it is trusted for
/// (`issuer_did`, NULL only for a did:key issuer). Checked at the host clock.
/// Returns the subject JSON or "null".
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_wear_attestation(
    credential_json: *const c_char,
    public_b64: *const c_char,
    issuer_did: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let pk = unb64(&cstr_in(public_b64)?)?;
        let did = cstr_in_opt(issuer_did)?;
        vouch_core::robotics_json::verify_wear_attestation(
            &cred,
            &pk,
            did.as_deref(),
            &crate::host_now_iso(),
        )
        .map_err(|e| e.to_string())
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
/// consentTokens?, bystanderKeys?, now?}; without `now` token windows are
/// checked against the host clock. Pass the robot public key (base64). Returns
/// the subject JSON or "null".
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_consent_evidence(
    params_json: *const c_char,
    robot_public_b64: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        let robot = unb64(&cstr_in(robot_public_b64)?)?;
        vouch_core::robotics_json::verify_consent_evidence(&params, &robot, &crate::host_now_iso())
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
        vouch_core::robotics_json::verify_continuity_chain(&params, &agent, &crate::host_now_iso())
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
        vouch_core::robotics_json::verify_handoff_chain(&params, &crate::host_now_iso())
            .map_err(|e| e.to_string())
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

/// Verify a Halos safety-evidence credential. Pass the robot public key
/// (base64), the black-box entries as a JSON array (or "" / "null" for none),
/// and the robot DID the key is trusted for (`issuer_did`, NULL only for a
/// did:key robot). Checked at the host clock. Returns {ok, subject}.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_safety_evidence(
    credential_json: *const c_char,
    robot_public_b64: *const c_char,
    entries_json: *const c_char,
    issuer_did: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let pk = unb64(&cstr_in(robot_public_b64)?)?;
        let entries = cstr_in(entries_json)?;
        let did = cstr_in_opt(issuer_did)?;
        vouch_core::robotics_json::verify_safety_evidence(
            &cred,
            &pk,
            &entries,
            did.as_deref(),
            &crate::host_now_iso(),
        )
        .map_err(|e| e.to_string())
    })
}

// ---- robotics parity -------------------------------------------------------
//
// Builders take the signer seed (base64) and a params object. Verifiers take
// one params object carrying the credential(s), `publicKeys` {did: base64url
// raw Ed25519 key} and an optional `now` (else the host clock). All return a
// JSON object; see vouch_core::robotics_json for each params shape.

/// Sign a black-box head {robotDid, logHead, entryCount, validFrom, validUntil?}.
#[no_mangle]
pub extern "C" fn vouch_robotics_build_blackbox_head(
    seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::build_blackbox_head(&seed, &params).map_err(|e| e.to_string())
    })
}

/// Sign a custody release {releaserDid, taskId, toActor, releasedAt}.
#[no_mangle]
pub extern "C" fn vouch_robotics_build_release(
    seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::build_release(&seed, &params).map_err(|e| e.to_string())
    })
}

/// Sign an OperatingDomainCredential {operatorDid, robotDid, domain, validFrom, validUntil?}.
#[no_mangle]
pub extern "C" fn vouch_robotics_build_odd_credential(
    seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::build_odd_credential(&seed, &params).map_err(|e| e.to_string())
    })
}

/// Sign an ODDConformanceAttestation {robotDid, domain, observed, intervalIndex, validFrom, validUntil?}.
#[no_mangle]
pub extern "C" fn vouch_robotics_build_odd_conformance(
    seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::build_odd_conformance(&seed, &params).map_err(|e| e.to_string())
    })
}

/// Sign a HumanHandoverCredential {robotDid, recipient, objectId, forceN, speedMps, scope?, validFrom, validUntil?}.
#[no_mangle]
pub extern "C" fn vouch_robotics_build_human_handover(
    seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::build_human_handover(&seed, &params).map_err(|e| e.to_string())
    })
}

/// Sign a HandoverAcknowledgement {recipientDid, handover, validFrom}.
#[no_mangle]
pub extern "C" fn vouch_robotics_build_handover_ack(
    seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::build_handover_ack(&seed, &params).map_err(|e| e.to_string())
    })
}

/// Sign a PAD-120 valid-set root {authorityDid, validIds, epoch, created}.
#[no_mangle]
pub extern "C" fn vouch_robotics_build_validity_root(
    seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::build_validity_root(&seed, &params).map_err(|e| e.to_string())
    })
}

/// Verify a lease chain {leases, publicKeys, expectedRobot, rootIssuers, now?} -> {ok, leaf}.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_lease_chain(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::verify_lease_chain(&params, &crate::host_now_iso())
            .map_err(|e| e.to_string())
    })
}

/// {credential, publicKeys, robotDid?, trustedOperators?, now?} -> {ok, domain}.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_odd_credential(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::verify_odd_credential(&params, &crate::host_now_iso())
            .map_err(|e| e.to_string())
    })
}

/// {credential, publicKeys, domain, now?} -> {ok, subject}.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_odd_conformance(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::verify_odd_conformance(&params, &crate::host_now_iso())
            .map_err(|e| e.to_string())
    })
}

/// {credential, publicKeys, scope?, now?} -> {ok, subject}.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_human_handover(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::verify_human_handover(&params, &crate::host_now_iso())
            .map_err(|e| e.to_string())
    })
}

/// {credential, publicKeys, handover, now?} -> {ok, subject}.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_handover_ack(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::verify_handover_ack(&params, &crate::host_now_iso())
            .map_err(|e| e.to_string())
    })
}

/// {witness, signedRoot, publicKeys, credentialId, verifierEpoch, tier?, maxEpochGap?, seenEpoch?, now?} -> {ok, epoch}.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_validity_witness(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::verify_validity_witness(&params, &crate::host_now_iso())
            .map_err(|e| e.to_string())
    })
}

/// {tier, credentialStatus?, snapshot?, credentialIssuer, publicKeys, now?, budgetSeconds?, clockSkewSeconds?} -> verdict.
#[no_mangle]
pub extern "C" fn vouch_robotics_evaluate_snapshot_freshness(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::evaluate_snapshot_freshness(&params, &crate::host_now_iso())
            .map_err(|e| e.to_string())
    })
}

/// {credential, statusList, statusPurpose?, publicKeys?, now?} -> {result}; a wrong list, issuer or signature is an error.
#[no_mangle]
pub extern "C" fn vouch_robotics_check_credential_status_signed(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::check_credential_status_signed(&params, &crate::host_now_iso())
            .map_err(|e| e.to_string())
    })
}

/// {passport (object or URI), publicKeys, trustedIssuers?, now?} -> {ok, summary}.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_passport_summary(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::verify_passport_summary(&params, &crate::host_now_iso())
            .map_err(|e| e.to_string())
    })
}

/// Verify an AuthorityState (JSON text; a key named twice is refused) under its
/// own issuer's key. request_json is {trustedAuthorities?, publicKeyB64?,
/// issuerDid?, nowIso, clockSkewSeconds?}: trustedAuthorities is {DID: base64
/// key, or null for a did:key} or a list of did:key DIDs, and a state then
/// verifies only under the key of the DID it names as its issuer; a
/// publicKeyB64 is taken on the caller's word, with issuerDid naming the issuer
/// the state must name; with neither, only a did:key issuer verifies, under
/// its own key. Returns JSON {valid, passport}, passport being {issuerDid,
/// subjectDid, authorityEpoch, status, validFrom, validUntil} or null.
#[no_mangle]
pub extern "C" fn vouch_verify_authority_state_bound(
    credential_json: *const c_char,
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let request = cstr_in(request_json)?;
        core::verify_authority_state_bound(cred, request).map_err(|e| e.to_string())
    })
}

/// The content digest of an AuthorityState: "u" + base64url_nopad(0x12 0x20 ||
/// SHA-256(JCS(credential without proof))), what a heartbeat signs as
/// authorityStateDigest and a SessionVoucher records. NULL (with *err_out set)
/// when the text is not a JSON object or names a key twice.
#[no_mangle]
pub extern "C" fn vouch_authority_state_digest(
    credential_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        core::authority_state_digest(cred).map_err(|e| e.to_string())
    })
}

/// A SessionVoucher's authority fields. Returns JSON {authority, problem}:
/// authority is {digest, epoch, status, issuer}, or null when the voucher
/// carries none (a lone authorityEpoch counts as none); problem is why the four
/// fields (all or nothing) are not well formed, or null. A verifier refuses a
/// voucher with a problem as voucher_malformed:<problem>.
#[no_mangle]
pub extern "C" fn vouch_voucher_authority(
    voucher_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let voucher = cstr_in(voucher_json)?;
        core::voucher_authority(voucher).map_err(|e| e.to_string())
    })
}

/// Check the AuthorityState attached to a call (JSON text, or NULL) against the
/// trusted authorities and the call's voucher. request_json is
/// {trustedAuthorities, voucher?, caller?, nowIso, clockSkewSeconds?}. Returns
/// JSON {ok, reason, passport}; reasons: authority_state_missing,
/// authority_issuer_untrusted, authority_state_digest_mismatch.
#[no_mangle]
pub extern "C" fn vouch_check_attached_authority_state(
    state_json: *const c_char,
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let state = cstr_in_opt(state_json)?;
        let request = cstr_in(request_json)?;
        core::check_attached_authority_state(state, request).map_err(|e| e.to_string())
    })
}

/// Check a heartbeat equivocation proof (JSON) against the agent's key, given
/// as a did:key DID or the raw Ed25519 key in base64. Returns JSON {valid,
/// reason}: reason is equivocation_proven, or the shared refusal reason.
#[no_mangle]
pub extern "C" fn vouch_verify_equivocation_proof(
    proof_json: *const c_char,
    public_key: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let proof = cstr_in(proof_json)?;
        let key = cstr_in(public_key)?;
        core::verify_equivocation_proof(proof, key).map_err(|e| e.to_string())
    })
}

/// {domain, observed} -> {ok, reasons}.
#[no_mangle]
pub extern "C" fn vouch_robotics_check_in_domain(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::check_in_domain(&params).map_err(|e| e.to_string())
    })
}

/// {validIds, credentialId} -> the witness object.
#[no_mangle]
pub extern "C" fn vouch_robotics_build_validity_witness(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::build_validity_witness(&params).map_err(|e| e.to_string())
    })
}

/// Verify a black-box log against the robot's signed head. params_json is
/// {head, entries, genesisPrevHash?}; pass the robot public key (base64) and
/// the robot DID it is trusted for (NULL only for a did:key robot), and the
/// moment to check at (`now_iso`, RFC 3339 UTC) or NULL for the host clock.
/// Returns {ok, reason}.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_blackbox_head(
    params_json: *const c_char,
    robot_public_b64: *const c_char,
    issuer_did: *const c_char,
    now_iso: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        let pk = unb64(&cstr_in(robot_public_b64)?)?;
        let did = cstr_in_opt(issuer_did)?;
        let now = cstr_in_opt(now_iso)?.unwrap_or_else(crate::host_now_iso);
        vouch_core::robotics_json::verify_blackbox_head(&params, &pk, did.as_deref(), &now)
            .map_err(|e| e.to_string())
    })
}

/// Verify a perception log segment against its signed attestation. params_json
/// is {entries, attestation, genesisPrevHash?}; pass the robot public key
/// (base64), its DID (NULL only for a did:key robot), and the moment to check
/// at (`now_iso`, RFC 3339 UTC) or NULL for the host clock. Returns {ok, reason}.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_perception_segment(
    params_json: *const c_char,
    public_b64: *const c_char,
    issuer_did: *const c_char,
    now_iso: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        let pk = unb64(&cstr_in(public_b64)?)?;
        let did = cstr_in_opt(issuer_did)?;
        let now = cstr_in_opt(now_iso)?.unwrap_or_else(crate::host_now_iso);
        vouch_core::robotics_json::verify_perception_segment(&params, &pk, did.as_deref(), &now)
            .map_err(|e| e.to_string())
    })
}

/// Sign a SwarmMembershipCredential. params: {coordinatorDid, swarmId, robotDid, role?, validFrom, validUntil?}.
#[no_mangle]
pub extern "C" fn vouch_robotics_build_swarm_membership(
    seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::build_swarm_membership(&seed, &params).map_err(|e| e.to_string())
    })
}

/// Verify a SwarmMembershipCredential. params: {credential, publicKeys, swarmId?, coordinatorDid?, now?}. Returns {ok, subject}.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_swarm_membership(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::verify_swarm_membership(&params, &crate::host_now_iso())
            .map_err(|e| e.to_string())
    })
}

/// Sign a CollectiveActionAttestation. params: {coordinatorDid, swarmId, action, participants, validFrom, validUntil?}.
#[no_mangle]
pub extern "C" fn vouch_robotics_build_collective_action(
    seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::build_collective_action(&seed, &params)
            .map_err(|e| e.to_string())
    })
}

/// Verify a CollectiveActionAttestation. params: {credential, publicKeys, memberships?, now?}. Returns {ok, unverified}.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_collective_action(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::verify_collective_action(&params, &crate::host_now_iso())
            .map_err(|e| e.to_string())
    })
}

/// Sign a ControlHandoffCredential. params: {robotDid, fromController, toController, mode, validFrom, validUntil?, prevHandoffId?, credentialId}.
#[no_mangle]
pub extern "C" fn vouch_robotics_build_control_handoff(
    seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::build_control_handoff(&seed, &params).map_err(|e| e.to_string())
    })
}

/// Verify a ControlHandoffCredential. params: {credential, publicKeys, robotDid?, now?}. Returns {ok, subject}.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_control_handoff(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::verify_control_handoff(&params, &crate::host_now_iso())
            .map_err(|e| e.to_string())
    })
}

/// Verify a control handoff chain. params: {handoffs, publicKeys, robotDid, originController?, now?}. Returns {ok, currentController}.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_control_chain(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::verify_control_chain(&params, &crate::host_now_iso())
            .map_err(|e| e.to_string())
    })
}

/// The controller in charge at a time. params: {handoffs, at}. Returns {controller}.
#[no_mangle]
pub extern "C" fn vouch_robotics_controller_at(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::controller_at(&params).map_err(|e| e.to_string())
    })
}

/// Check the control timeline is continuous. params: {handoffs}. Returns {ok, gaps, overlaps}.
#[no_mangle]
pub extern "C" fn vouch_robotics_check_control_continuity(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::check_control_continuity(&params).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_config_hash` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_config_hash(
    config_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let config_json = cstr_in(config_json)?;
        crate::robotics_config_hash(config_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_provenance` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_provenance(
    signer_seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let signer_seed = unb64(&cstr_in(signer_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_provenance(signer_seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_provenance` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_provenance(
    attestation_json: *const c_char,
    public_key_b64: *const c_char,
    config_json: *const c_char,
    issuer_did: *const c_char,
    now_iso: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let attestation_json = cstr_in(attestation_json)?;
        let public_key = unb64(&cstr_in(public_key_b64)?)?;
        let config_json = cstr_in_opt(config_json)?;
        let issuer_did = cstr_in_opt(issuer_did)?;
        let now_iso = cstr_in_opt(now_iso)?;
        crate::robotics_verify_provenance(
            attestation_json,
            public_key,
            config_json,
            issuer_did,
            now_iso,
        )
        .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_attenuates` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_attenuates(
    parent_json: *const c_char,
    child_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let parent_json = cstr_in(parent_json)?;
        let child_json = cstr_in(child_json)?;
        crate::robotics_attenuates(parent_json, child_json)
            .map(bool_str)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_hello` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_hello(
    signer_seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let signer_seed = unb64(&cstr_in(signer_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_hello(signer_seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_accept` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_accept(
    signer_seed_b64: *const c_char,
    hello_json: *const c_char,
    hello_public_key_b64: *const c_char,
    policy_json: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let signer_seed = unb64(&cstr_in(signer_seed_b64)?)?;
        let hello_json = cstr_in(hello_json)?;
        let hello_public_key = unb64(&cstr_in(hello_public_key_b64)?)?;
        let policy_json = cstr_in(policy_json)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_accept(
            signer_seed,
            hello_json,
            hello_public_key,
            policy_json,
            params_json,
        )
        .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_accept` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_accept(
    accept_json: *const c_char,
    accept_public_key_b64: *const c_char,
    hello_json: *const c_char,
    expected_nonce: *const c_char,
    policy_json: *const c_char,
    responder_did: *const c_char,
    now_iso: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let accept_json = cstr_in(accept_json)?;
        let accept_public_key = unb64(&cstr_in(accept_public_key_b64)?)?;
        let hello_json = cstr_in(hello_json)?;
        let expected_nonce = cstr_in_opt(expected_nonce)?;
        let policy_json = cstr_in_opt(policy_json)?;
        let responder_did = cstr_in_opt(responder_did)?;
        let now_iso = cstr_in_opt(now_iso)?;
        crate::robotics_verify_accept(
            accept_json,
            accept_public_key,
            hello_json,
            expected_nonce,
            policy_json,
            responder_did,
            now_iso,
        )
        .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_confirm` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_confirm(
    signer_seed_b64: *const c_char,
    from_did: *const c_char,
    session_json: *const c_char,
    created: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let signer_seed = unb64(&cstr_in(signer_seed_b64)?)?;
        let from_did = cstr_in(from_did)?;
        let session_json = cstr_in(session_json)?;
        let created = cstr_in(created)?;
        crate::robotics_build_confirm(signer_seed, from_did, session_json, created)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_confirm` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_confirm(
    confirm_json: *const c_char,
    confirm_public_key_b64: *const c_char,
    accept_json: *const c_char,
    initiator_did: *const c_char,
    now_iso: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let confirm_json = cstr_in(confirm_json)?;
        let confirm_public_key = unb64(&cstr_in(confirm_public_key_b64)?)?;
        let accept_json = cstr_in(accept_json)?;
        let initiator_did = cstr_in_opt(initiator_did)?;
        let now_iso = cstr_in_opt(now_iso)?;
        crate::robotics_verify_confirm(
            confirm_json,
            confirm_public_key,
            accept_json,
            initiator_did,
            now_iso,
        )
        .map(bool_str)
        .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_genesis_prev_hash` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_genesis_prev_hash(err_out: *mut *mut c_char) -> *mut c_char {
    guard(err_out, move || Ok(crate::robotics_genesis_prev_hash()))
}

/// C entry point for `robotics_blackbox_append` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_blackbox_append(
    key_b64: *const c_char,
    seq: u64,
    event: *const c_char,
    payload_json: *const c_char,
    timestamp: *const c_char,
    prev_hash: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let key = unb64(&cstr_in(key_b64)?)?;
        let event = cstr_in(event)?;
        let payload_json = cstr_in(payload_json)?;
        let timestamp = cstr_in(timestamp)?;
        let prev_hash = cstr_in(prev_hash)?;
        crate::robotics_blackbox_append(key, seq, event, payload_json, timestamp, prev_hash)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_blackbox_open` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_blackbox_open(
    entry_json: *const c_char,
    key_b64: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let entry_json = cstr_in(entry_json)?;
        let key = unb64(&cstr_in(key_b64)?)?;
        crate::robotics_blackbox_open(entry_json, key).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_chain` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_chain(
    entries_json: *const c_char,
    genesis_prev_hash: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let entries_json = cstr_in(entries_json)?;
        let genesis_prev_hash = cstr_in_opt(genesis_prev_hash)?;
        crate::robotics_verify_chain(entries_json, genesis_prev_hash).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_killswitch` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_killswitch(
    authority_seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let authority_seed = unb64(&cstr_in(authority_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_killswitch(authority_seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_killswitch` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_killswitch(
    credential_json: *const c_char,
    public_key_b64: *const c_char,
    trusted_authorities_json: *const c_char,
    issuer_did: *const c_char,
    now_iso: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let credential_json = cstr_in(credential_json)?;
        let public_key = unb64(&cstr_in(public_key_b64)?)?;
        let trusted_authorities_json = cstr_in_opt(trusted_authorities_json)?;
        let issuer_did = cstr_in_opt(issuer_did)?;
        let now_iso = cstr_in_opt(now_iso)?;
        crate::robotics_verify_killswitch(
            credential_json,
            public_key,
            trusted_authorities_json,
            issuer_did,
            now_iso,
        )
        .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_passport` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_passport(
    signer_seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let signer_seed = unb64(&cstr_in(signer_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_passport(signer_seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_encode_passport` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_encode_passport(
    passport_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let passport_json = cstr_in(passport_json)?;
        crate::robotics_encode_passport(passport_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_decode_passport` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_decode_passport(
    uri: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let uri = cstr_in(uri)?;
        crate::robotics_decode_passport(uri).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_passport_uri` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_passport_uri(
    uri: *const c_char,
    public_key_b64: *const c_char,
    now_iso: *const c_char,
    issuer_did: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let uri = cstr_in(uri)?;
        let public_key = unb64(&cstr_in(public_key_b64)?)?;
        let now_iso = cstr_in(now_iso)?;
        let issuer_did = cstr_in_opt(issuer_did)?;
        crate::robotics_verify_passport_uri(uri, public_key, now_iso, issuer_did)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_motion_digest` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_motion_digest(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_motion_digest(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_validate_motion_digest` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_validate_motion_digest(
    digest_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let digest_json = cstr_in(digest_json)?;
        crate::robotics_validate_motion_digest(digest_json)
            .map(bool_str)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_heartbeat` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_heartbeat(
    robot_seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let robot_seed = unb64(&cstr_in(robot_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_heartbeat(robot_seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_heartbeat` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_heartbeat(
    credential_json: *const c_char,
    robot_public_key_b64: *const c_char,
    issuer_did: *const c_char,
    now_iso: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let credential_json = cstr_in(credential_json)?;
        let robot_public_key = unb64(&cstr_in(robot_public_key_b64)?)?;
        let issuer_did = cstr_in_opt(issuer_did)?;
        let now_iso = cstr_in_opt(now_iso)?;
        crate::robotics_verify_heartbeat(credential_json, robot_public_key, issuer_did, now_iso)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_is_live`. `interval_seconds` is used only when
/// `has_interval_seconds` is true; returns "true"/"false".
#[no_mangle]
pub extern "C" fn vouch_robotics_is_live(
    credential_json: *const c_char,
    now_iso: *const c_char,
    interval_seconds: i64,
    has_interval_seconds: bool,
    grace_intervals: i64,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let credential_json = cstr_in(credential_json)?;
        let now_iso = cstr_in(now_iso)?;
        let interval_seconds = has_interval_seconds.then_some(interval_seconds);
        crate::robotics_is_live(credential_json, now_iso, interval_seconds, grace_intervals)
            .map(bool_str)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_status_entry` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_status_entry(
    status_list_credential: *const c_char,
    status_list_index: i64,
    status_purpose: *const c_char,
    entry_id: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let status_list_credential = cstr_in(status_list_credential)?;
        let status_purpose = cstr_in(status_purpose)?;
        let entry_id = cstr_in_opt(entry_id)?;
        crate::robotics_build_status_entry(
            status_list_credential,
            status_list_index,
            status_purpose,
            entry_id,
        )
        .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_attach_status` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_attach_status(
    credential_json: *const c_char,
    signer_seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let credential_json = cstr_in(credential_json)?;
        let signer_seed = unb64(&cstr_in(signer_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_attach_status(credential_json, signer_seed, params_json)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_check_status` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_check_status(
    credential_json: *const c_char,
    status_list_credential_json: *const c_char,
    status_purpose: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let credential_json = cstr_in(credential_json)?;
        let status_list_credential_json = cstr_in(status_list_credential_json)?;
        let status_purpose = cstr_in(status_purpose)?;
        crate::robotics_check_status(credential_json, status_list_credential_json, status_purpose)
            .map(bool_str)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_safety_append` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_safety_append(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_safety_append(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_safety_log` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_safety_log(
    entries_json: *const c_char,
    genesis_prev_hash: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let entries_json = cstr_in(entries_json)?;
        let genesis_prev_hash = cstr_in_opt(genesis_prev_hash)?;
        crate::robotics_verify_safety_log(entries_json, genesis_prev_hash)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_summarize_safety` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_summarize_safety(
    entries_json: *const c_char,
    head: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let entries_json = cstr_in(entries_json)?;
        let head = cstr_in_opt(head)?;
        crate::robotics_summarize_safety(entries_json, head).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_safety_record` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_safety_record(
    signer_seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let signer_seed = unb64(&cstr_in(signer_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_safety_record(signer_seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_safety_record` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_safety_record(
    credential_json: *const c_char,
    public_key_b64: *const c_char,
    entries_json: *const c_char,
    issuer_did: *const c_char,
    now_iso: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let credential_json = cstr_in(credential_json)?;
        let public_key = unb64(&cstr_in(public_key_b64)?)?;
        let entries_json = cstr_in_opt(entries_json)?;
        let issuer_did = cstr_in_opt(issuer_did)?;
        let now_iso = cstr_in_opt(now_iso)?;
        crate::robotics_verify_safety_record(
            credential_json,
            public_key,
            entries_json,
            issuer_did,
            now_iso,
        )
        .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_hash_frame` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_hash_frame(
    frame_b64: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let frame = unb64(&cstr_in(frame_b64)?)?;
        Ok(crate::robotics_hash_frame(frame))
    })
}

/// C entry point for `robotics_perception_record` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_perception_record(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_perception_record(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_perception_log` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_perception_log(
    entries_json: *const c_char,
    genesis_prev_hash: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let entries_json = cstr_in(entries_json)?;
        let genesis_prev_hash = cstr_in_opt(genesis_prev_hash)?;
        crate::robotics_verify_perception_log(entries_json, genesis_prev_hash)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_perception` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_perception(
    robot_seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let robot_seed = unb64(&cstr_in(robot_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_perception(robot_seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_perception` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_perception(
    credential_json: *const c_char,
    public_key_b64: *const c_char,
    frame_mb: *const c_char,
    issuer_did: *const c_char,
    now_iso: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let credential_json = cstr_in(credential_json)?;
        let public_key = unb64(&cstr_in(public_key_b64)?)?;
        let frame_mb = cstr_in_opt(frame_mb)?;
        let issuer_did = cstr_in_opt(issuer_did)?;
        let now_iso = cstr_in_opt(now_iso)?;
        crate::robotics_verify_perception(
            credential_json,
            public_key,
            frame_mb,
            issuer_did,
            now_iso,
        )
        .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_lease` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_lease(
    signer_seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let signer_seed = unb64(&cstr_in(signer_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_lease(signer_seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_lease` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_lease(
    credential_json: *const c_char,
    public_key_b64: *const c_char,
    now_iso: *const c_char,
    parent_scope_json: *const c_char,
    issuer_did: *const c_char,
    expected_robot: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let credential_json = cstr_in(credential_json)?;
        let public_key = unb64(&cstr_in(public_key_b64)?)?;
        let now_iso = cstr_in_opt(now_iso)?;
        let parent_scope_json = cstr_in_opt(parent_scope_json)?;
        let issuer_did = cstr_in_opt(issuer_did)?;
        let expected_robot = cstr_in(expected_robot)?;
        crate::robotics_verify_lease(
            credential_json,
            public_key,
            now_iso,
            parent_scope_json,
            issuer_did,
            expected_robot,
        )
        .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_lease_permits` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_lease_permits(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_lease_permits(params_json)
            .map(bool_str)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_action_approval` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_action_approval(
    approver_seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let approver_seed = unb64(&cstr_in(approver_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_action_approval(approver_seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_action_authorization` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_action_authorization(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_verify_action_authorization(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_ownership_transfer` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_ownership_transfer(
    current_owner_seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let current_owner_seed = unb64(&cstr_in(current_owner_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_ownership_transfer(current_owner_seed, params_json)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_ownership_transfer` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_ownership_transfer(
    credential_json: *const c_char,
    public_key_b64: *const c_char,
    issuer_did: *const c_char,
    robot_did: *const c_char,
    now_iso: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let credential_json = cstr_in(credential_json)?;
        let public_key = unb64(&cstr_in(public_key_b64)?)?;
        let issuer_did = cstr_in_opt(issuer_did)?;
        let robot_did = cstr_in_opt(robot_did)?;
        let now_iso = cstr_in_opt(now_iso)?;
        crate::robotics_verify_ownership_transfer(
            credential_json,
            public_key,
            issuer_did,
            robot_did,
            now_iso,
        )
        .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_custody_chain` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_custody_chain(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_verify_custody_chain(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_key_rotation` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_key_rotation(
    old_key_seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let old_key_seed = unb64(&cstr_in(old_key_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_key_rotation(old_key_seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_key_rotation` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_key_rotation(
    credential_json: *const c_char,
    old_public_key_b64: *const c_char,
    robot_did: *const c_char,
    now_iso: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let credential_json = cstr_in(credential_json)?;
        let old_public_key = unb64(&cstr_in(old_public_key_b64)?)?;
        let robot_did = cstr_in_opt(robot_did)?;
        let now_iso = cstr_in_opt(now_iso)?;
        crate::robotics_verify_key_rotation(credential_json, old_public_key, robot_did, now_iso)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_key_history` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_key_history(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_verify_key_history(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_decommission` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_decommission(
    signer_seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let signer_seed = unb64(&cstr_in(signer_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_decommission(signer_seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_decommission` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_decommission(
    credential_json: *const c_char,
    public_key_b64: *const c_char,
    trusted_authorities_json: *const c_char,
    issuer_did: *const c_char,
    now_iso: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let credential_json = cstr_in(credential_json)?;
        let public_key = unb64(&cstr_in(public_key_b64)?)?;
        let trusted_authorities_json = cstr_in_opt(trusted_authorities_json)?;
        let issuer_did = cstr_in_opt(issuer_did)?;
        let now_iso = cstr_in_opt(now_iso)?;
        crate::robotics_verify_decommission(
            credential_json,
            public_key,
            trusted_authorities_json,
            issuer_did,
            now_iso,
        )
        .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_report_digest` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_report_digest(
    report_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let report_json = cstr_in(report_json)?;
        crate::robotics_report_digest(report_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_is_pq` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_is_pq(
    credential_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let credential_json = cstr_in(credential_json)?;
        crate::robotics_is_pq(credential_json)
            .map(bool_str)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_pq` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_pq(
    credential_json: *const c_char,
    ed25519_public_b64: *const c_char,
    mldsa44_public_b64: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let credential_json = cstr_in(credential_json)?;
        let ed25519_public = unb64(&cstr_in(ed25519_public_b64)?)?;
        let mldsa44_public = unb64(&cstr_in(mldsa44_public_b64)?)?;
        crate::robotics_verify_pq(credential_json, ed25519_public, mldsa44_public)
            .map(bool_str)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_migrate_to_pq` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_migrate_to_pq(
    credential_json: *const c_char,
    ed25519_seed_b64: *const c_char,
    mldsa_secret_b64: *const c_char,
    mldsa_public_b64: *const c_char,
    created: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let credential_json = cstr_in(credential_json)?;
        let ed25519_seed = unb64(&cstr_in(ed25519_seed_b64)?)?;
        let mldsa_secret = unb64(&cstr_in(mldsa_secret_b64)?)?;
        let mldsa_public = unb64(&cstr_in(mldsa_public_b64)?)?;
        let created = cstr_in(created)?;
        crate::robotics_migrate_to_pq(
            credential_json,
            ed25519_seed,
            mldsa_secret,
            mldsa_public,
            created,
        )
        .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_embodiment` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_embodiment(
    agent_seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let agent_seed = unb64(&cstr_in(agent_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_embodiment(agent_seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_embodiment` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_embodiment(
    credential_json: *const c_char,
    agent_public_key_b64: *const c_char,
    issuer_did: *const c_char,
    now_iso: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let credential_json = cstr_in(credential_json)?;
        let agent_public_key = unb64(&cstr_in(agent_public_key_b64)?)?;
        let issuer_did = cstr_in_opt(issuer_did)?;
        let now_iso = cstr_in_opt(now_iso)?;
        crate::robotics_verify_embodiment(credential_json, agent_public_key, issuer_did, now_iso)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_check_no_fork` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_check_no_fork(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_check_no_fork(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_handoff` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_handoff(
    receiver_seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let receiver_seed = unb64(&cstr_in(receiver_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_handoff(receiver_seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_handoff` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_handoff(
    credential_json: *const c_char,
    receiver_public_key_b64: *const c_char,
    issuer_did: *const c_char,
    now_iso: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let credential_json = cstr_in(credential_json)?;
        let receiver_public_key = unb64(&cstr_in(receiver_public_key_b64)?)?;
        let issuer_did = cstr_in_opt(issuer_did)?;
        let now_iso = cstr_in_opt(now_iso)?;
        crate::robotics_verify_handoff(credential_json, receiver_public_key, issuer_did, now_iso)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_holder_at` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_holder_at(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_holder_at(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_locate_condition_change` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_locate_condition_change(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_locate_condition_change(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_access_grant` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_access_grant(
    operator_seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let operator_seed = unb64(&cstr_in(operator_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_access_grant(operator_seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_access_grant` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_access_grant(
    credential_json: *const c_char,
    operator_public_key_b64: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let credential_json = cstr_in(credential_json)?;
        let operator_public_key = unb64(&cstr_in(operator_public_key_b64)?)?;
        crate::robotics_verify_access_grant(credential_json, operator_public_key)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_access_request` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_access_request(
    robot_seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let robot_seed = unb64(&cstr_in(robot_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_access_request(robot_seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_attenuates_grant` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_attenuates_grant(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_attenuates_grant(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_fusion_inputs_digest` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_fusion_inputs_digest(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_fusion_inputs_digest(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_hash_fused_output` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_hash_fused_output(
    output_b64: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let output = unb64(&cstr_in(output_b64)?)?;
        Ok(crate::robotics_hash_fused_output(output))
    })
}

/// C entry point for `robotics_build_fused_attestation` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_fused_attestation(
    robot_seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let robot_seed = unb64(&cstr_in(robot_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_fused_attestation(robot_seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_fusion_inputs` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_fusion_inputs(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_verify_fusion_inputs(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_wear_attestation` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_wear_attestation(
    robot_seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let robot_seed = unb64(&cstr_in(robot_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_wear_attestation(robot_seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_wear_chain` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_wear_chain(
    params_json: *const c_char,
    public_key_b64: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let public_key = unb64(&cstr_in(public_key_b64)?)?;
        crate::robotics_verify_wear_chain(params_json, public_key).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_hash_capture` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_hash_capture(
    capture_b64: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let capture = unb64(&cstr_in(capture_b64)?)?;
        Ok(crate::robotics_hash_capture(capture))
    })
}

/// C entry point for `robotics_build_consent_token` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_consent_token(
    bystander_seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let bystander_seed = unb64(&cstr_in(bystander_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_consent_token(bystander_seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_consent_token` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_consent_token(
    params_json: *const c_char,
    bystander_public_key_b64: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let bystander_public_key = unb64(&cstr_in(bystander_public_key_b64)?)?;
        crate::robotics_verify_consent_token(params_json, bystander_public_key)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_consent_evidence` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_consent_evidence(
    robot_seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let robot_seed = unb64(&cstr_in(robot_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_consent_evidence(robot_seed, params_json).map_err(|e| e.to_string())
    })
}

/// Verify a decoded passport JSON object (the URI form is
/// `vouch_robotics_verify_passport`). `issuer_did` is NULL only for a did:key
/// robot. Returns the passport summary JSON.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_passport_json(
    passport_json: *const c_char,
    public_key_b64: *const c_char,
    now_iso: *const c_char,
    issuer_did: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let passport_json = cstr_in(passport_json)?;
        let public_key = unb64(&cstr_in(public_key_b64)?)?;
        let now_iso = cstr_in(now_iso)?;
        let issuer_did = cstr_in_opt(issuer_did)?;
        crate::robotics_verify_passport(passport_json, public_key, now_iso, issuer_did)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_revocation_accumulator_root` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_revocation_accumulator_root(
    seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_revocation_accumulator_root(seed, params_json)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_conditional_revocation` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_conditional_revocation(
    seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_conditional_revocation(seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_revocation_renewal` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_revocation_renewal(
    seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_revocation_renewal(seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_bind_credential_to_bundle` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_bind_credential_to_bundle(
    seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_bind_credential_to_bundle(seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_custody_transfer` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_custody_transfer(
    seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_custody_transfer(seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_time_quality_attestation` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_time_quality_attestation(
    seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_time_quality_attestation(seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_autonomy_schedule` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_autonomy_schedule(
    seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_autonomy_schedule(seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_integrity_risk_attestation` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_integrity_risk_attestation(
    seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_integrity_risk_attestation(seed, params_json)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_freshness_token` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_freshness_token(
    seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_freshness_token(seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_geoscoped_grant` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_geoscoped_grant(
    seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_geoscoped_grant(seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_range_observation` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_range_observation(
    seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_range_observation(seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_proof_of_location` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_proof_of_location(
    seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_proof_of_location(seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_beam_presence` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_beam_presence(
    seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_beam_presence(seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_perception_claim` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_perception_claim(
    seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_perception_claim(seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_interaction_attestation` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_interaction_attestation(
    seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_interaction_attestation(seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_presence_attestation` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_presence_attestation(
    seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_presence_attestation(seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_distress_attestation` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_distress_attestation(
    seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_distress_attestation(seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_trust_state_update` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_trust_state_update(
    seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_trust_state_update(seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_key_continuity_predelegation` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_key_continuity_predelegation(
    seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_key_continuity_predelegation(seed, params_json)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_continuity_approval` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_continuity_approval(
    seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_continuity_approval(seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_robot_identity` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_robot_identity(
    seed_b64: *const c_char,
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64(&cstr_in(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_robot_identity(seed, params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_sparse_merkle_root` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_sparse_merkle_root(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_sparse_merkle_root(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_build_non_revocation_proof` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_build_non_revocation_proof(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_non_revocation_proof(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_non_revocation_proof` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_non_revocation_proof(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_verify_non_revocation_proof(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_conditional_revocation` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_conditional_revocation(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_verify_conditional_revocation(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_conditional_revocation_active` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_conditional_revocation_active(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_conditional_revocation_active(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_non_revocation` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_non_revocation(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_verify_non_revocation(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_bundle_trust` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_bundle_trust(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_verify_bundle_trust(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_custody_transfer` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_custody_transfer(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_verify_custody_transfer(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_custody_chain_ok` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_custody_chain_ok(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_custody_chain_ok(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_time_quality_attestation` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_time_quality_attestation(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_verify_time_quality_attestation(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_time_quality_permits` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_time_quality_permits(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_time_quality_permits(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_schedule_problem` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_schedule_problem(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_schedule_problem(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_autonomy_schedule` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_autonomy_schedule(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_verify_autonomy_schedule(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_select_envelope` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_select_envelope(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_select_envelope(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_autonomy_permits` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_autonomy_permits(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_autonomy_permits(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_integrity_attestation_hash` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_integrity_attestation_hash(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_integrity_attestation_hash(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_integrity_risk_attestation` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_integrity_risk_attestation(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_verify_integrity_risk_attestation(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_integrity_chain` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_integrity_chain(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_verify_integrity_chain(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_integrity_authority_level` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_integrity_authority_level(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_integrity_authority_level(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_freshness_token` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_freshness_token(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_verify_freshness_token(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_epoch_gap_budget` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_epoch_gap_budget(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_epoch_gap_budget(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_epoch_acceptable` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_epoch_acceptable(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_epoch_acceptable(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_nonce_acceptable` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_nonce_acceptable(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_nonce_acceptable(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_decay_weight` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_decay_weight(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_decay_weight(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_decay_permits` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_decay_permits(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_decay_permits(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_region_contains` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_region_contains(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_region_contains(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_region_attenuates` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_region_attenuates(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_region_attenuates(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_geoscoped_grant` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_geoscoped_grant(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_verify_geoscoped_grant(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_geoscope_permits` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_geoscope_permits(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_geoscope_permits(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_range_observation` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_range_observation(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_verify_range_observation(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_count_consistent` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_count_consistent(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_count_consistent(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_location_confirmed` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_location_confirmed(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_location_confirmed(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_kinematically_reachable` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_kinematically_reachable(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_kinematically_reachable(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_within_beam` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_within_beam(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_within_beam(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_beam_presence` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_beam_presence(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_verify_beam_presence(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_propagate_two_body` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_propagate_two_body(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_propagate_two_body(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_reachable_two_body` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_reachable_two_body(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_reachable_two_body(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_perception_claim` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_perception_claim(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_verify_perception_claim(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_cross_check_perception` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_cross_check_perception(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_cross_check_perception(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_interaction_attestation` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_interaction_attestation(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_verify_interaction_attestation(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_node_standing` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_node_standing(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_node_standing(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_expected_range_m` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_expected_range_m(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_expected_range_m(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_radial_velocity_mps` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_radial_velocity_mps(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_radial_velocity_mps(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_expected_doppler_hz` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_expected_doppler_hz(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_expected_doppler_hz(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_check_presence` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_check_presence(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_check_presence(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_presence_attestation` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_presence_attestation(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_verify_presence_attestation(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_provenance_attestation_id` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_provenance_attestation_id(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_provenance_attestation_id(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_provenance_chain` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_provenance_chain(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_verify_provenance_chain(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_distress_attestation` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_distress_attestation(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_verify_distress_attestation(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_is_quarantined` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_is_quarantined(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_is_quarantined(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_trust_state_update` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_trust_state_update(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_verify_trust_state_update(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_accept_trust_state_update` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_accept_trust_state_update(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_accept_trust_state_update(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_key_continuity` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_key_continuity(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_verify_key_continuity(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_preserves_or_narrows` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_preserves_or_narrows(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_preserves_or_narrows(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_robot_identity_chain` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_robot_identity_chain(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_verify_robot_identity_chain(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_chain_against_head` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_chain_against_head(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_verify_chain_against_head(params_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_validate_safety_summary` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_validate_safety_summary(
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        crate::robotics_validate_safety_summary(params_json).map_err(|e| e.to_string())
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

    fn call2(
        f: extern "C" fn(*const c_char, *const c_char, *mut *mut c_char) -> *mut c_char,
        a: Option<&str>,
        b: &str,
    ) -> Result<String, String> {
        let a = a.map(|a| CString::new(a).unwrap());
        let b = CString::new(b).unwrap();
        let mut err: *mut c_char = ptr::null_mut();
        let out = f(
            a.as_ref().map_or(ptr::null(), |a| a.as_ptr()),
            b.as_ptr(),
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
            assert!(err.is_null());
            Ok(take(out))
        }
    }

    fn authority_vector() -> Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-vectors/authority-state/vector.json"
        );
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    fn robotics_vector() -> Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-vectors/robotics/vector.json"
        );
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    #[test]
    fn authority_state_by_reference_through_the_c_abi_matches_the_shared_cases() {
        let v = authority_vector();
        let group = &v["issuer_binding_cases"];
        let request = serde_json::json!({
            "trustedAuthorities": group["trusted_authorities"],
            "nowIso": group["now"],
            "clockSkewSeconds": group["skew"],
        })
        .to_string();
        for case in group["cases"].as_array().unwrap() {
            let text = case["credential_text"].as_str().unwrap();
            let got: Value = serde_json::from_str(
                &call2(vouch_verify_authority_state_bound, Some(text), &request).unwrap(),
            )
            .unwrap();
            assert_eq!(got["valid"], case["expected_valid"], "{}", case["name"]);
        }
        for case in v["digest_cases"]["cases"].as_array().unwrap() {
            let got = call(
                vouch_authority_state_digest,
                case["credential_text"].as_str().unwrap(),
            );
            if case["expected_error"] == true {
                assert!(got.is_err(), "{}", case["name"]);
            } else {
                assert_eq!(got.unwrap(), case["expected_digest"].as_str().unwrap());
            }
        }
        // The attached state against a voucher that records it.
        let good = group["cases"][0]["credential_text"].as_str().unwrap();
        let digest = call(vouch_authority_state_digest, good).unwrap();
        let voucher = serde_json::json!({"credentialSubject": {
            "id": "did:web:treasury.example.com",
            "authorityStateDigest": digest,
            "authorityEpoch": 5,
            "authorityStatus": "active",
            "authorityIssuer": "did:web:treasury.example.com",
        }});
        let req = |voucher: &Value| {
            serde_json::json!({
                "trustedAuthorities": group["trusted_authorities"],
                "voucher": voucher,
                "caller": "did:web:treasury.example.com",
                "nowIso": group["now"],
            })
            .to_string()
        };
        let check = |state: Option<&str>, voucher: &Value| -> Value {
            serde_json::from_str(
                &call2(vouch_check_attached_authority_state, state, &req(voucher)).unwrap(),
            )
            .unwrap()
        };
        assert_eq!(check(Some(good), &voucher)["ok"], true);
        assert_eq!(check(None, &voucher)["reason"], "authority_state_missing");
        let rogue = group["cases"][3]["credential_text"].as_str().unwrap();
        assert_eq!(
            check(Some(rogue), &voucher)["reason"],
            "authority_issuer_untrusted"
        );
        let lone = serde_json::json!({"credentialSubject": {"authorityEpoch": 5}});
        assert_eq!(
            check(Some(good), &lone)["reason"],
            "authority_state_digest_mismatch"
        );
        let got: Value =
            serde_json::from_str(&call(vouch_voucher_authority, &lone.to_string()).unwrap())
                .unwrap();
        assert_eq!(got, serde_json::json!({"authority": null, "problem": null}));
        let got: Value =
            serde_json::from_str(&call(vouch_voucher_authority, &voucher.to_string()).unwrap())
                .unwrap();
        assert_eq!(got["authority"]["epoch"], 5);
    }

    #[test]
    fn equivocation_proofs_through_the_c_abi_match_the_shared_cases() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-vectors/heartbeat-equivocation/vector.json"
        );
        let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        for case in v["cases"].as_array().unwrap() {
            for key in [&v["agent_did"], &v["ed25519"]["public_key_b64"]] {
                let got: Value = serde_json::from_str(
                    &call2(
                        vouch_verify_equivocation_proof,
                        Some(&case["proof"].to_string()),
                        key.as_str().unwrap(),
                    )
                    .unwrap(),
                )
                .unwrap();
                assert_eq!(got["valid"], case["expected_valid"], "{}", case["name"]);
                assert_eq!(got["reason"], case["expected_reason"], "{}", case["name"]);
            }
        }
        let got: Value = serde_json::from_str(
            &call2(
                vouch_verify_equivocation_proof,
                Some(&v["cases"][0]["proof"].to_string()),
                "not a key",
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(got["reason"], "proof_key_unusable");
    }

    // Without a `now`, the wrappers check windows against the host clock, so
    // an expired lease is refused rather than accepted for want of a clock.
    #[test]
    fn robotics_wrappers_default_to_the_host_clock() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        let v = robotics_vector();
        let key = URL_SAFE_NO_PAD
            .decode(v["robot_public_key_jwk"]["x"].as_str().unwrap())
            .unwrap();
        let expired = v["delegation_lease_expired_credential"].to_string();
        let robot_did = v["delegation_lease_expired_credential"]["issuer"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(
            crate::robotics_verify_lease(
                expired.clone(),
                key.clone(),
                None,
                None,
                Some(robot_did.clone()),
                robot_did.clone()
            )
            .unwrap(),
            "null"
        );
        assert!(crate::robotics_verify_lease(
            expired.clone(),
            key.clone(),
            Some(String::new()),
            None,
            Some(robot_did.clone()),
            robot_did.clone()
        )
        .is_err());
        assert_ne!(
            crate::robotics_verify_lease(
                expired,
                key,
                Some("2026-01-01T00:30:00Z".into()),
                None,
                Some(robot_did.clone()),
                robot_did.clone()
            )
            .unwrap(),
            "null"
        );
        let host = crate::host_now_iso();
        assert!(vouch_core::time::iso_to_epoch_seconds(&host).unwrap() > 1_767_225_600);

        // C ABI: the request is checked against its 60 s age limit, so the test
        // passes its `now`; an empty `now` is an error, and a bare key cannot
        // vouch for a did:web operator.
        let op = jwk_b64(&v["access_operator_key"]);
        let robot = jwk_b64(&v["access_robot_key"]);
        let call3 = |params: String| -> Result<String, String> {
            let p = CString::new(params).unwrap();
            let o = CString::new(op.clone()).unwrap();
            let r = CString::new(robot.clone()).unwrap();
            let mut err: *mut c_char = ptr::null_mut();
            let out = vouch_robotics_authorize_access(p.as_ptr(), o.as_ptr(), r.as_ptr(), &mut err);
            let take = |q: *mut c_char| {
                let s = unsafe { CStr::from_ptr(q) }.to_str().unwrap().to_owned();
                vouch_string_free(q);
                s
            };
            if out.is_null() {
                Err(take(err))
            } else {
                Ok(take(out))
            }
        };
        let grant = &v["access_grant_credential"];
        let request = &v["access_request_credential"];
        let dids =
            serde_json::json!({"operatorDid": grant["issuer"], "robotDid": request["issuer"]});
        let ok = call3(
            serde_json::json!({"grant": grant, "request": request, "now": "2026-01-01T00:00:30Z",
                "operatorDid": dids["operatorDid"], "robotDid": dids["robotDid"]})
            .to_string(),
        )
        .unwrap();
        assert!(ok.contains("\"ok\":true"), "{ok}");
        let bare = call3(
            serde_json::json!({"grant": grant, "request": request, "now": "2026-01-01T00:00:30Z"})
                .to_string(),
        )
        .unwrap();
        assert!(bare.contains("\"ok\":false"), "{bare}");
        assert!(call3(
            serde_json::json!({"grant": grant, "request": request, "now": ""}).to_string()
        )
        .is_err());
    }

    fn jwk_b64(jwk: &Value) -> String {
        use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
        use base64::Engine;
        STANDARD.encode(URL_SAFE_NO_PAD.decode(jwk["x"].as_str().unwrap()).unwrap())
    }
}

// ---------------------------------------------------------------------------
// The verifier decision, issuance, replay identity and default trusted roots
// (I/O-free: the caller fetches, the core decides)
// ---------------------------------------------------------------------------

/// Decide whether to accept a credential, as the reference verifier decides
/// it, with everything the caller fetched in one JSON request:
/// {"credential", "now", "clockSkewSeconds", "publicKey", "mldsa44PublicKey",
/// "trustedKeys", "resolvedKeys", "mldsa44Keys", "documents", "didLogs",
/// "didLogsB64", "seenVersionIds", "limits", "logNow", "trustedRoots",
/// "requirePostQuantum", "expectedResource", "checkStatus", "statusLists",
/// "maxDepth", "maxReplayWindowSeconds", "allowedIssuers"}. Returns JSON
/// {"valid", "reason", "passport", "replay": {"key", "expiresAt",
/// "singleUse"}, "didLogVersions", "didLogErrors"}. NULL (with *err_out set)
/// on a malformed request; an error starting "missing_mldsa44_key" when the
/// caller handed over the issuer's Ed25519 key for a post-quantum proof and
/// no ML-DSA-44 key is known. did:webvh logs are checked against the system
/// clock unless the request gives logNow.
#[no_mangle]
pub extern "C" fn vouch_verify_decision(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let request: serde_json::Value =
            serde_json::from_str(&cstr_in(request_json)?).map_err(|e| format!("json: {e}"))?;
        vouch_core::decision::decide_json(&request)
            .map(|v| v.to_string())
            .map_err(|e| e.to_string())
    })
}

/// What a caller has to fetch before vouch_verify_decision, from the same
/// request it will decide with plus "phase": "documents" (first: the DID
/// documents and did:webvh logs keys come from) or "statusLists" (after the
/// documents are in: named only once every signature verifies). Every check
/// that needs nothing fetched runs first, and a refusal means nothing is to
/// be fetched. Returns JSON {"refusal", "dids", "statusLists", "truncated"}.
/// The caller keeps one fetch time budget per verification, SSRF rules and
/// a response size cap. did:webvh logs are checked against the system clock
/// unless the request gives logNow.
#[no_mangle]
pub extern "C" fn vouch_verify_inputs_needed(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let request: serde_json::Value =
            serde_json::from_str(&cstr_in(request_json)?).map_err(|e| format!("json: {e}"))?;
        vouch_core::decision::fetch_plan_json(&request)
            .map(|v| v.to_string())
            .map_err(|e| e.to_string())
    })
}

/// The replay key and keep-until of a credential that has verified:
/// request {"credential", "now", "clockSkewSeconds", "maxReplayWindowSeconds"}
/// to JSON {"key", "expiresAt", "singleUse"}. NULL (with *err_out set) when
/// the credential's proofs are of a shape the verifier refuses.
#[no_mangle]
pub extern "C" fn vouch_replay_identity(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let request: serde_json::Value =
            serde_json::from_str(&cstr_in(request_json)?).map_err(|e| format!("json: {e}"))?;
        vouch_core::decision::replay_identity_json(&request)
            .map(|v| v.to_string())
            .map_err(|e| e.to_string())
    })
}

/// Issue a Vouch Credential as the reference Signer does: request {"issuer",
/// "intent", "now", "validFrom", "validSeconds", "reputationScore",
/// "delegationChain", "parentCredential", "credentialId",
/// "credentialStatus", "verificationMethod", "ed25519Seed" (base64),
/// "postQuantum", "mldsa44SecretKey", "mldsa44PublicKey" (base64)}. Returns
/// the signed credential (JSON). With "prepare": true and no key, returns
/// {"credential", "proof", "signingInput"} for a signer whose key lives
/// elsewhere. NULL (with *err_out set) with the reference's refusal.
#[no_mangle]
pub extern "C" fn vouch_issue_credential(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        // The request carries the signing keys: the core wipes its copies.
        vouch_core::issuance::issue_json_text(cstr_in(request_json)?)
            .map(|v| v.to_string())
            .map_err(|e| e.to_string())
    })
}

/// The trusted roots a verifier uses when the caller names none: request
/// {"env": VOUCH_TRUSTED_ROOTS or null, "saved": the saved list's text or
/// null} to JSON {"roots": [...] or null}.
#[no_mangle]
pub extern "C" fn vouch_default_trusted_roots(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let request: serde_json::Value =
            serde_json::from_str(&cstr_in(request_json)?).map_err(|e| format!("json: {e}"))?;
        vouch_core::trusted_roots::default_roots_json(&request)
            .map(|v| v.to_string())
            .map_err(|e| e.to_string())
    })
}

// --------------------------------------------------------------------------
// Rule entry points the Go sidecar calls through cgo (and the WASM build
// exports to the TypeScript SDK): JSON request in, JSON answer out. A host
// keeps only fetching, stores and keys; every rule is in the core.
// --------------------------------------------------------------------------

/// Read a JSON request and run one JSON entry point of the core.
fn json_entry(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
    f: fn(&serde_json::Value) -> vouch_core::error::Result<serde_json::Value>,
) -> *mut c_char {
    guard(err_out, move || {
        let request: serde_json::Value =
            serde_json::from_str(&cstr_in(request_json)?).map_err(|e| format!("json: {e}"))?;
        f(&request)
            .map(|v| v.to_string())
            .map_err(|e| e.to_string())
    })
}

/// A credential's shape, dates and proof fields, no signature checked:
/// {"credential", "now", "clockSkewSeconds", "expectedResource"} to
/// {"problem"} (null when nothing is wrong).
#[no_mangle]
pub extern "C" fn vouch_check_structure_only(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    json_entry(
        request_json,
        err_out,
        vouch_core::decision::structure_only_json,
    )
}

/// Only the embedded delegation chain of a decision request (see
/// vouch_verify_decision) to {"reason"} (null when the chain verifies).
/// did:webvh logs are checked against the system clock unless the request
/// gives logNow.
#[no_mangle]
pub extern "C" fn vouch_verify_delegation_chain_request(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    json_entry(request_json, err_out, |request| {
        vouch_core::decision::delegation_chain_json_with_clock(
            request,
            vouch_core::did_webvh::LogClock::System,
        )
    })
}

/// A trusted root as a DID: {"root"} to {"did"}. NULL (with *err_out set)
/// when it is neither a DID nor a domain name.
#[no_mangle]
pub extern "C" fn vouch_normalize_trusted_root(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    json_entry(
        request_json,
        err_out,
        vouch_core::decision::normalize_root_json,
    )
}

/// The guard's session check (see vouch_core::session_voucher).
#[no_mangle]
pub extern "C" fn vouch_guard_session_refusal(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    json_entry(
        request_json,
        err_out,
        vouch_core::session_voucher::session_refusal_json,
    )
}

/// The guard's authority check, after the host asked its authority source.
#[no_mangle]
pub extern "C" fn vouch_guard_authority_refusal(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    json_entry(
        request_json,
        err_out,
        vouch_core::session_voucher::authority_refusal_json,
    )
}

/// Verify a SessionVoucher (one validator, or M of N): {"ok", "reason"}.
#[no_mangle]
pub extern "C" fn vouch_verify_session_voucher(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    json_entry(
        request_json,
        err_out,
        vouch_core::session_voucher::verify_session_voucher_json,
    )
}

/// A SessionVoucher's decayed trust at a moment, against a threshold.
#[no_mangle]
pub extern "C" fn vouch_evaluate_trust(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    json_entry(
        request_json,
        err_out,
        vouch_core::session_voucher::evaluate_trust_json,
    )
}

/// Authority Freshness: {"tier", "voucherEpoch", "lastSeenEpoch",
/// "currentStatus", "liveCosignOk", "policy"} to {allow, tier, reason}.
/// "policy" ({tier: {enforceEpoch, requireLiveCosign}}) replaces the default
/// rules; without it the default rules apply. Null members are unknown.
#[no_mangle]
pub extern "C" fn vouch_evaluate_authority_freshness(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    json_entry(request_json, err_out, authority_freshness_json)
}

fn authority_freshness_json(
    req: &serde_json::Value,
) -> vouch_core::error::Result<serde_json::Value> {
    use vouch_core::authority_state as auth;
    use vouch_core::error::CoreError;
    let epoch = |name: &str| -> vouch_core::error::Result<Option<i64>> {
        match req.get(name).filter(|v| !v.is_null()) {
            None => Ok(None),
            Some(v) => v
                .as_i64()
                .filter(|e| (0..=auth::MAX_AUTHORITY_EPOCH).contains(e))
                .map(Some)
                .ok_or_else(|| {
                    CoreError::Json(format!("{name} must be a whole number from 0 to 2^53-1"))
                }),
        }
    };
    let tier = req
        .get("tier")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let status = req.get("currentStatus").and_then(serde_json::Value::as_str);
    let cosign = req.get("liveCosignOk").and_then(serde_json::Value::as_bool);
    let verdict = match req.get("policy").and_then(serde_json::Value::as_object) {
        None => auth::evaluate_authority_freshness(
            tier,
            epoch("voucherEpoch")?,
            epoch("lastSeenEpoch")?,
            status,
            cosign,
        )?,
        Some(map) => {
            let mut policy = BTreeMap::new();
            for (name, rule) in map {
                let flag = |k: &str| {
                    rule.get(k)
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false)
                };
                policy.insert(
                    name.clone(),
                    auth::FreshnessRule {
                        enforce_epoch: flag("enforceEpoch"),
                        require_live_cosign: flag("requireLiveCosign"),
                    },
                );
            }
            auth::evaluate_authority_freshness_with(
                tier,
                epoch("voucherEpoch")?,
                epoch("lastSeenEpoch")?,
                status,
                cosign,
                &policy,
            )?
        }
    };
    Ok(serde_json::json!({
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
/// - "freshnessRule" {tier} to {enforceEpoch, requireLiveCosign}.
///
/// NULL (with *err_out set) with the reference's error.
#[no_mangle]
pub extern "C" fn vouch_authority_state_rules(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    json_entry(request_json, err_out, authority_state_rules_json)
}

fn authority_state_rules_json(
    req: &serde_json::Value,
) -> vouch_core::error::Result<serde_json::Value> {
    use serde_json::{json, Value};
    use vouch_core::authority_state as auth;
    use vouch_core::error::CoreError;
    let text = |name: &str| {
        req.get(name)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let parse = |t: &str| -> vouch_core::error::Result<Value> {
        serde_json::from_str(t).map_err(|e| CoreError::Json(e.to_string()))
    };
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
            let opts = auth::BuildAuthorityStateOptions {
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
            auth::build_authority_state(&opts)
        }
        "verify" => {
            let cred_text = text("credential");
            auth::check_epoch_literal(&cred_text)?;
            let key = unb64(&text("publicKey")).map_err(CoreError::Json)?;
            let skew = match req.get("clockSkewSeconds") {
                None | Some(Value::Null) => 30,
                Some(v) => vouch_core::time::clock_skew_from_json(v)?,
            };
            let r = auth::verify(&parse(&cred_text)?, &key, &text("now"), skew)?;
            Ok(
                json!({"proofValid": r.proof_valid, "timeValid": r.time_valid, "valid": r.is_valid()}),
            )
        }
        "readEpoch" => {
            let cred_text = text("credential");
            auth::check_epoch_literal(&cred_text)?;
            Ok(json!(auth::read_authority_epoch(&parse(&cred_text)?)?))
        }
        "readStatus" => Ok(json!(auth::read_authority_status(&parse(&text(
            "credential"
        ))?)?)),
        "freshnessRule" => {
            let r = auth::freshness_rule(&text("tier"));
            Ok(json!({"enforceEpoch": r.enforce_epoch, "requireLiveCosign": r.require_live_cosign}))
        }
        other => Err(CoreError::Json(format!(
            "unknown authority state rule {:?}",
            other.chars().take(40).collect::<String>()
        ))),
    }
}

/// Throws (NULL with *err_out set) when the text is not JSON or names a key
/// twice in one object; otherwise returns "true". Keys are compared after
/// unescaping, as the reference compares them.
#[no_mangle]
pub extern "C" fn vouch_check_json_no_duplicates(
    text: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        vouch_core::authority_state::parse_json_no_duplicates(&cstr_in(text)?)
            .map(|_| "true".to_string())
            .map_err(|e| e.to_string())
    })
}

/// Heartbeat lineage rules (see vouch_core::lineage::rules_json):
/// {"fn", ...arguments} to {"ok"}.
#[no_mangle]
pub extern "C" fn vouch_lineage_rules(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    json_entry(request_json, err_out, vouch_core::lineage::rules_json)
}

/// The delegation links for signing an intent under a parent grant or grant
/// chain: {"parentCredential", "intent", "signerDid"} to the links. NULL
/// (with *err_out set) with the reference's refusal.
#[no_mangle]
pub extern "C" fn vouch_delegation_links(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    json_entry(
        request_json,
        err_out,
        vouch_core::issuance::delegation_links_json,
    )
}

/// The grant chain rules (see vouch_core::grant_chain::rules_json):
/// {"fn", ...arguments} to {"ok"} or {"error", "kind"}.
#[no_mangle]
pub extern "C" fn vouch_grant_chain_rules(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    json_entry(request_json, err_out, vouch_core::grant_chain::rules_json)
}

/// The capability rules (see vouch_core::attenuation::rules_json):
/// {"fn", ...arguments} to {"ok"}.
#[no_mangle]
pub extern "C" fn vouch_attenuation_rules(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    json_entry(request_json, err_out, vouch_core::attenuation::rules_json)
}

/// The v1.7 attenuation chain validation (see
/// vouch_core::attenuation::validate_chain_json): {"chain", "trustedRoots",
/// "revoked", "budget", "now", "skew"} to {"valid", "reason", ...}.
#[no_mangle]
pub extern "C" fn vouch_validate_delegation_chain(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        Ok(vouch_core::attenuation::validate_chain_json(&cstr_in(
            request_json,
        )?))
    })
}

#[cfg(test)]
mod decision_abi_tests {
    use super::*;

    fn call(
        f: extern "C" fn(*const c_char, *mut *mut c_char) -> *mut c_char,
        arg: &str,
    ) -> Result<String, String> {
        let arg = CString::new(arg).unwrap();
        let mut err: *mut c_char = ptr::null_mut();
        let out = f(arg.as_ptr(), &mut err);
        if out.is_null() {
            let msg = unsafe { CStr::from_ptr(err) }.to_str().unwrap().to_string();
            vouch_string_free(err);
            return Err(msg);
        }
        let s = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_string();
        vouch_string_free(out);
        Ok(s)
    }

    #[test]
    fn issue_then_decide() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let kp = vouch_core::keys::Ed25519KeyPair::from_seed(&[1u8; 32]);
        let request = serde_json::json!({
            "issuer": kp.did_key(),
            "intent": {"action": "read", "target": "t", "resource": "https://x/y"},
            "now": "2026-05-01T12:00:00Z",
            "credentialId": "urn:uuid:00000000-0000-4000-8000-000000000001",
            "ed25519Seed": STANDARD.encode([1u8; 32]),
        });
        let cred = call(vouch_issue_credential, &request.to_string()).unwrap();
        let decision = serde_json::json!({
            "credential": serde_json::from_str::<serde_json::Value>(&cred).unwrap(),
            "now": "2026-05-01T12:01:00Z",
        });
        let out: serde_json::Value =
            serde_json::from_str(&call(vouch_verify_decision, &decision.to_string()).unwrap())
                .unwrap();
        assert_eq!(out["valid"], true);
        assert!(out["replay"]["key"].is_string());
        let replay: serde_json::Value = serde_json::from_str(
            &call(
                vouch_replay_identity,
                &serde_json::json!({"credential": decision["credential"], "now": decision["now"]})
                    .to_string(),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(replay, out["replay"]);
        let mut plan_request = decision.clone();
        plan_request["phase"] = "statusLists".into();
        let plan: serde_json::Value = serde_json::from_str(
            &call(vouch_verify_inputs_needed, &plan_request.to_string()).unwrap(),
        )
        .unwrap();
        assert!(plan["refusal"].is_null());
        assert_eq!(plan["statusLists"], serde_json::json!([]));
        // A failed call always names its error, even one holding a NUL.
        let mut err: *mut c_char = ptr::null_mut();
        guard(&mut err, || Err("a\0b".to_string()));
        assert!(!err.is_null());
        assert_eq!(
            unsafe { CStr::from_ptr(err) }.to_str().unwrap(),
            "a\u{fffd}b"
        );
        vouch_string_free(err);
        let roots: serde_json::Value = serde_json::from_str(
            &call(
                vouch_default_trusted_roots,
                r#"{"env": "example.com", "saved": null}"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(roots["roots"], serde_json::json!(["did:web:example.com"]));
        assert!(call(vouch_verify_decision, "{\"now\": 1}").is_err());
        assert!(call(vouch_issue_credential, "not json").is_err());
    }
}
