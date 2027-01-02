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
/// JSON text from the caller, read strictly: a key named twice in one object
/// is refused (readers disagree on which copy wins), as are NaN and Infinity.
fn json_text(text: &str) -> Result<serde_json::Value, String> {
    vouch_core::authority_state::parse_json_no_duplicates(text).map_err(|e| format!("json: {e}"))
}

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
    let mut bytes = s.into_bytes();
    if bytes.capacity() == bytes.len() {
        // Room for the NUL is made by a copy; wipe the original buffer.
        let mut roomy = Vec::with_capacity(bytes.len() + 1);
        roomy.extend_from_slice(&bytes);
        drop(zeroize::Zeroizing::new(std::mem::replace(
            &mut bytes, roomy,
        )));
    }
    CString::new(bytes)
        .map(|c| c.into_raw())
        .unwrap_or(ptr::null_mut())
}

/// The caller's bytes, for the time of one call. NULL is taken only for no
/// bytes at all.
fn bytes_in<'a>(data: *const u8, len: usize) -> Result<&'a [u8], String> {
    if len == 0 {
        return Ok(&[]);
    }
    if data.is_null() || len > isize::MAX as usize {
        return Err("the data has no bytes to read".into());
    }
    Ok(unsafe { std::slice::from_raw_parts(data, len) })
}

/// Write an answer over the caller's bytes: exactly as many as there are.
fn bytes_over(data: *mut u8, len: usize, new: &[u8]) -> Result<(), String> {
    if new.len() != len {
        return Err("the answer has another length than the data".into());
    }
    if len > 0 {
        unsafe { ptr::copy_nonoverlapping(new.as_ptr(), data, len) };
    }
    Ok(())
}

fn set_err(err_out: *mut *mut c_char, msg: String) {
    if !err_out.is_null() {
        // A NUL inside the text would cut it short in C, so it is replaced;
        // the error pointer is never left NULL for a failed call.
        let text = crate::error_words(msg).replace('\0', "\u{fffd}");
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

/// [`cstr_in`] for a secret argument (a seed or a secret key in base64): the
/// copy is wiped when it is dropped.
fn cstr_in_secret(p: *const c_char) -> Result<zeroize::Zeroizing<String>, String> {
    cstr_in(p).map(zeroize::Zeroizing::new)
}

/// [`unb64`] for a secret: decoded into a buffer sized up front (so it never
/// moves and leaves a copy behind) that is wiped when it is dropped.
fn unb64_secret(s: &str) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(s.len() / 4 * 3 + 3));
    STANDARD
        .decode_vec(s, &mut out)
        .map_err(|e| format!("base64: {e}"))?;
    Ok(out)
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
/// [`guard`] for a function whose result holds a secret: the result is
/// copied into a buffer sized for the C string up front, and the Rust copy is
/// wiped.
fn guard_secret<F>(err_out: *mut *mut c_char, body: F) -> *mut c_char
where
    F: FnOnce() -> Result<String, String> + UnwindSafe,
{
    guard(err_out, move || {
        let result = zeroize::Zeroizing::new(body()?);
        let mut exact = String::with_capacity(result.len() + 1);
        exact.push_str(&result);
        Ok(exact)
    })
}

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

/// Free a string returned by this library. Its bytes are wiped first, since
/// some results hold secrets (key shares, recovered seeds, nonces).
#[no_mangle]
pub extern "C" fn vouch_string_free(s: *mut c_char) {
    if !s.is_null() {
        let bytes = unsafe { CString::from_raw(s) }.into_bytes_with_nul();
        drop(zeroize::Zeroizing::new(bytes));
    }
}

/// Library version (caller frees).
#[no_mangle]
pub extern "C" fn vouch_version() -> *mut c_char {
    cstr_out(core::version())
}

/// Sign loose bytes with Ed25519: a 32-byte seed and the message, both in
/// base64, to the 64-byte signature in base64. For a credential use
/// `vouch_sign`, which signs its canonical form. The library wipes its copy of
/// the seed.
#[no_mangle]
pub extern "C" fn vouch_ed25519_sign(
    seed_b64: *const c_char,
    message_b64: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
        let message = unb64(&cstr_in(message_b64)?)?;
        vouch_core::keys::Ed25519KeyPair::from_seed_slice(&seed)
            .map(|key| b64(&key.sign(&message)))
            .map_err(|e| e.to_string())
    })
}

/// A NUL-terminated copy of a help text that lives for the whole program.
///
/// Help texts come from one fixed table, so there are only a few hundred
/// distinct ones. Each is turned into a C string once and then reused, so the
/// caller gets a pointer it must not free.
fn help_cstr(text: &'static str) -> *const c_char {
    use std::sync::{Mutex, OnceLock};
    static CACHE: OnceLock<Mutex<Vec<(&'static str, &'static CStr)>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(Vec::new()));
    let mut cache = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, c)) = cache.iter().find(|(t, _)| *t == text) {
        return c.as_ptr();
    }
    match CString::new(text) {
        Ok(c) => {
            let leaked: &'static CStr = Box::leak(c.into_boxed_c_str());
            cache.push((text, leaked));
            leaked.as_ptr()
        }
        Err(_) => ptr::null(),
    }
}

/// Help for a refusal reason: one or two plain sentences on what to do next.
/// `detail` may be NULL. Returns NULL when there is no help for the text, or
/// when an argument is not valid UTF-8. The returned string is fixed, lives for
/// the whole program, and must NOT be freed.
#[no_mangle]
pub extern "C" fn vouch_help_for(reason: *const c_char, detail: *const c_char) -> *const c_char {
    catch_unwind(|| {
        let reason = match cstr_in(reason) {
            Ok(r) => r,
            Err(_) => return ptr::null(),
        };
        let detail = match cstr_in_opt(detail) {
            Ok(d) => d,
            Err(_) => return ptr::null(),
        };
        match vouch_core::help::help_for(&reason, detail.as_deref()) {
            Some(h) => help_cstr(h),
            None => ptr::null(),
        }
    })
    .unwrap_or(ptr::null())
}

/// The fixed code for a refusal reason, such as "scope_exceeds_parent" or
/// "nonce_replay": one word, spelled the same in every language. `detail` may
/// be NULL. Returns NULL when the refusal has no code, or when an argument is
/// not valid UTF-8. For showing, logging and testing: never decide on it
/// whether a call may run. The returned string is fixed, lives for the whole
/// program, and must NOT be freed.
#[no_mangle]
pub extern "C" fn vouch_code_for(reason: *const c_char, detail: *const c_char) -> *const c_char {
    catch_unwind(|| {
        let reason = match cstr_in(reason) {
            Ok(r) => r,
            Err(_) => return ptr::null(),
        };
        let detail = match cstr_in_opt(detail) {
            Ok(d) => d,
            Err(_) => return ptr::null(),
        };
        match vouch_core::help::code_for(&reason, detail.as_deref()) {
            Some(code) => help_cstr(code),
            None => ptr::null(),
        }
    })
    .unwrap_or(ptr::null())
}

/// Help for an error a command or server prints, by its text. `has_exit` says
/// whether `exit_code` is a real exit code. Always returns help, except NULL
/// when `text` is NULL or not valid UTF-8. The returned string must NOT be freed.
#[no_mangle]
pub extern "C" fn vouch_help_for_message(
    text: *const c_char,
    exit_code: i32,
    has_exit: bool,
) -> *const c_char {
    catch_unwind(|| {
        let text = match cstr_in(text) {
            Ok(t) => t,
            Err(_) => return ptr::null(),
        };
        let exit = if has_exit { Some(exit_code) } else { None };
        help_cstr(vouch_core::help::help_for_message(&text, exit))
    })
    .unwrap_or(ptr::null())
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
    // The answer holds the seed: written into an exact buffer, every copy
    // wiped.
    guard_secret(err_out, move || {
        use zeroize::Zeroize;
        let mut kp = core::generate_ed25519().map_err(|e| e.to_string())?;
        let mut out = serde_json::Map::new();
        out.insert("seed_b64".into(), serde_json::Value::String(b64(&kp.seed)));
        kp.seed.zeroize();
        out.insert(
            "public_b64".into(),
            serde_json::Value::String(b64(&kp.public_key)),
        );
        out.insert(
            "multikey".into(),
            serde_json::Value::String(std::mem::take(&mut kp.multikey)),
        );
        out.insert(
            "did_key".into(),
            serde_json::Value::String(std::mem::take(&mut kp.did_key)),
        );
        Ok(vouch_core::jcs::secret_json_text(
            serde_json::Value::Object(out),
        ))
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
        let mut seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
        let vm = cstr_in(verification_method)?;
        let created = cstr_in(created)?;
        core::sign(cred, std::mem::take(&mut *seed), vm, created).map_err(|e| e.to_string())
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
        let mut seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
        let vm = cstr_in(verification_method)?;
        let created = cstr_in(created)?;
        core::build_proof(cred, std::mem::take(&mut *seed), vm, created).map_err(|e| e.to_string())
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

/// An optional base64 ML-DSA public key (NULL for none).
fn mldsa_b64_opt(p: *const c_char) -> Result<Option<Vec<u8>>, String> {
    match cstr_in_opt(p)? {
        Some(s) => Ok(Some(unb64(&s)?)),
        None => Ok(None),
    }
}

/// grant_mldsa_keys_json: NULL, or a JSON object of DID to its ML-DSA
/// Multikey ("u", base64url), for the grants of a chain.
fn grant_mldsa_keys_opt(p: *const c_char) -> Result<Option<BTreeMap<String, Vec<u8>>>, String> {
    let Some(text) = cstr_in_opt(p)? else {
        return Ok(None);
    };
    let bad = || {
        "grant_mldsa_keys_json must be a JSON object of DID to ML-DSA Multikey (\"u\", base64url)"
            .to_string()
    };
    let serde_json::Value::Object(m) = json_text(&text).map_err(|_| bad())? else {
        return Err(bad());
    };
    let mut keys = BTreeMap::new();
    for (did, key) in m {
        keys.insert(
            did,
            vouch_core::decision::mldsa_key_from_json(&key).ok_or_else(bad)?,
        );
    }
    Ok(Some(keys))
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
    verify_keys_json(
        cred,
        pk,
        None,
        None,
        now,
        clock_skew_seconds,
        roots,
        None,
        None,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_keys_json(
    cred: &str,
    pk: &[u8],
    mldsa: Option<&[u8]>,
    slhdsa: Option<&[u8]>,
    now: &str,
    clock_skew_seconds: i64,
    roots: Option<&[String]>,
    grant_keys: Option<&BTreeMap<String, Vec<u8>>>,
    grant_mldsa_keys: Option<&BTreeMap<String, Vec<u8>>>,
    require_pq: bool,
) -> Result<String, String> {
    let cred = json_text(cred)?;
    let opts = vouch_core::delegation::ChainOptions {
        trusted_root: roots,
        grant_keys,
        mldsa_keys: grant_mldsa_keys,
        require_pq,
        slhdsa128_key: slhdsa,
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
/// JSON {proofValid, timeValid, chainValid, valid, chainReason}. The
/// post-quantum proof is required, and this call takes no ML-DSA key: use
/// vouch_verify_with_keys (with the ML-DSA key, or require_post_quantum 0 to
/// accept an Ed25519-only credential) or vouch_verify_credential_request. A
/// credential that carries a delegation chain is refused here because no
/// trusted starting point is named: use vouch_verify_with_roots for those. credentialStatus is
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
/// from: trusted_root_json is a JSON array of root DID strings, for example
/// ["did:web:yourcompany.com"] (a bare domain means its did:web); an empty list
/// trusts nobody. A credential without a chain needs none.
/// mldsa_public_b64 is the issuer's ML-DSA public key (base64), or NULL when
/// it is not known. grant_mldsa_keys_json is NULL or a JSON object of DID to
/// ML-DSA Multikey ("u", base64url) for the issuers of the chain's grants.
/// require_post_quantum non-zero (the default rule) refuses a credential or
/// grant without its ML-DSA proof; zero accepts an Ed25519-only one whose
/// ML-DSA key is not given (a known key always needs its proof). Returns JSON
/// {proofValid, timeValid, chainValid, valid, chainReason}. Status and replay
/// are the caller's, as for vouch_verify.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn vouch_verify_with_roots(
    credential_json: *const c_char,
    public_b64: *const c_char,
    mldsa_public_b64: *const c_char,
    now_iso: *const c_char,
    clock_skew_seconds: i64,
    trusted_root_json: *const c_char,
    grant_mldsa_keys_json: *const c_char,
    require_post_quantum: i32,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let pk = unb64(&cstr_in(public_b64)?)?;
        let ml = mldsa_b64_opt(mldsa_public_b64)?;
        let now = cstr_in(now_iso)?;
        let roots: Vec<String> = json_text(&cstr_in(trusted_root_json)?)
            .and_then(|v| serde_json::from_value(v).map_err(|e| e.to_string()))
            .map_err(|_| "trusted_root_json must be a JSON array of strings".to_string())?;
        let grant_ml = grant_mldsa_keys_opt(grant_mldsa_keys_json)?;
        verify_keys_json(
            &cred,
            &pk,
            ml.as_deref(),
            None,
            &now,
            clock_skew_seconds,
            Some(&roots),
            None,
            grant_ml.as_ref(),
            require_post_quantum != 0,
        )
    })
}

/// The top-level verifier for every proof shape: one eddsa-jcs-2022 proof or a
/// proof set (the Ed25519 proof with an ML-DSA-44 proof, an SLH-DSA proof, or
/// both). The earlier composite proof is refused.
/// Pass the ML-DSA-44 key (base64, 1312 bytes) and the SLH-DSA-SHA2-128s key
/// (base64, 32 bytes) for the proofs the set carries, or NULL for a key that
/// is not known. A supplied post-quantum key means that suite's proof is
/// required for this credential, a set member with no key is refused, and
/// require_post_quantum non-zero also requires a post-quantum proof of every
/// grant.
/// trusted_root_json is a JSON array of root DIDs ("[]" trusts nobody).
/// Returns JSON {proofValid, timeValid, chainValid, valid, chainReason}. Status
/// and replay are the caller's, as for vouch_verify.
#[no_mangle]
pub extern "C" fn vouch_verify_with_keys(
    credential_json: *const c_char,
    ed25519_public_b64: *const c_char,
    mldsa_public_b64: *const c_char,
    slhdsa128_public_b64: *const c_char,
    now_iso: *const c_char,
    clock_skew_seconds: i64,
    trusted_root_json: *const c_char,
    require_post_quantum: i32,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let ed = unb64(&cstr_in(ed25519_public_b64)?)?;
        let ml = match cstr_in_opt(mldsa_public_b64)? {
            Some(s) => Some(unb64(&s)?),
            None => None,
        };
        let slh = match cstr_in_opt(slhdsa128_public_b64)? {
            Some(s) => Some(unb64(&s)?),
            None => None,
        };
        let now = cstr_in(now_iso)?;
        let roots: Vec<String> = json_text(&cstr_in(trusted_root_json)?)
            .and_then(|v| serde_json::from_value(v).map_err(|e| e.to_string()))
            .map_err(|_| "trusted_root_json must be a JSON array of strings".to_string())?;
        verify_keys_json(
            &cred,
            &ed,
            ml.as_deref(),
            slh.as_deref(),
            &now,
            clock_skew_seconds,
            Some(&roots),
            None,
            None,
            require_post_quantum != 0,
        )
    })
}

/// The fleet options "mldsaKeys" ({DID: "u" ML-DSA Multikey}) and
/// "requirePostQuantum" (default true).
fn fleet_post_quantum(
    opts: &serde_json::Map<String, serde_json::Value>,
) -> Result<(Option<BTreeMap<String, Vec<u8>>>, bool), String> {
    let keys = match opts.get("mldsaKeys") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::Object(m)) => {
            let mut keys = BTreeMap::new();
            for (did, key) in m {
                let raw = vouch_core::decision::mldsa_key_from_json(key).ok_or_else(|| {
                    format!(
                        "options.mldsaKeys[{did}] must be an ML-DSA Multikey (\"u\", base64url)"
                    )
                })?;
                keys.insert(did.clone(), raw);
            }
            Some(keys)
        }
        Some(_) => return Err("options.mldsaKeys must be a JSON object".to_string()),
    };
    let require = match opts.get("requirePostQuantum") {
        None => true,
        Some(v) => v
            .as_bool()
            .ok_or_else(|| "options.requirePostQuantum must be true or false".to_string())?,
    };
    Ok((keys, require))
}

/// Verify a fleet chain the way the reference vouch.fleet.verify_delegated_chain
/// does: credentials presented one by one, root grant first, leaf action last.
/// credentials_json is a JSON array of strings, each one credential's JSON
/// text. trusted_root_json is a JSON object of root DID to base64 Ed25519
/// key: the first issuer must be there, its DIDs are the trusted starting
/// points of any embedded chain, and its keys resolve later issuers and grants
/// before a did:key is decoded. options_json is a JSON object:
/// {"nowIso": (required), "clockSkewSeconds": 0..120 (default 30),
/// "revoked": [revoked device DIDs and credential ids], "requireAction",
/// "requireTarget", "requireResource": exact leaf intent fields,
/// "checkStatus": true (default), "statusLists": {statusListCredential URL:
/// the list fetched from it}, "maxDepth": the most grants above the leaf,
/// "mldsaKeys": {DID: the issuer's ML-DSA public key as a base64url ("u")
/// Multikey} for issuers whose ML-DSA key you pinned (a did:key names only its
/// Ed25519 key), "requirePostQuantum": true (default; false accepts
/// Ed25519-only chains)};
/// an option that is present must be well formed. Returns JSON {"ok",
/// "reason", "leaf", "rootDid"}, plus "limit" ("size" or "depth") when the
/// reason is verifier_budget_exceeded, and "code" on a refusal that has one
/// (see vouch_code_for; it can say more than the reason does, so it is for
/// your own log). Before any credential is
/// verified, a text that is not a JSON object is refused ("credential {i} is
/// not a JSON object"), then the binding rule runs (see
/// vouch_presented_chain_problem). The core keeps no replay state: mark the
/// returned leaf in your replay store.
#[no_mangle]
pub extern "C" fn vouch_verify_delegated_chain(
    credentials_json: *const c_char,
    trusted_root_json: *const c_char,
    options_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let creds: Vec<String> = json_text(&cstr_in(credentials_json)?)
            .and_then(|v| serde_json::from_value(v).map_err(|e| e.to_string()))
            .map_err(|_| "credentials_json must be a JSON array of strings".to_string())?;
        let given: BTreeMap<String, String> = json_text(&cstr_in(trusted_root_json)?)
            .and_then(|v| serde_json::from_value(v).map_err(|e| e.to_string()))
            .map_err(|_| {
                "trusted_root_json must be a JSON object of root DID to base64 key".to_string()
            })?;
        let mut roots = BTreeMap::new();
        for (did, b64key) in given {
            roots.insert(did, unb64(&b64key)?);
        }
        let opts: serde_json::Value = json_text(&cstr_in(options_json)?)
            .and_then(|v| serde_json::from_value(v).map_err(|e| e.to_string()))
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
        let max_depth = match opts.get("maxDepth") {
            None | Some(serde_json::Value::Null) => None,
            Some(v) => Some(
                v.as_u64()
                    .and_then(|d| usize::try_from(d).ok())
                    .ok_or_else(|| "options.maxDepth must be a whole number from 0".to_string())?,
            ),
        };
        let (mldsa_keys, require_post_quantum) = fleet_post_quantum(opts)?;
        let r = core::fleet_verify(
            &creds,
            &roots,
            &now,
            skew,
            &revoked,
            [action.as_deref(), target.as_deref(), resource.as_deref()],
            check_status,
            lists,
            max_depth,
            mldsa_keys.as_ref(),
            require_post_quantum,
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
        let creds: Vec<String> = json_text(&cstr_in(credentials_json)?)
            .and_then(|v| serde_json::from_value(v).map_err(|e| e.to_string()))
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
/// mldsa_public_b64, grant_mldsa_keys_json and require_post_quantum are as
/// for vouch_verify_with_roots: the issuer's ML-DSA key (or NULL), the
/// grant issuers' ML-DSA Multikeys by DID (or NULL), and non-zero for the
/// default rule that every credential and grant carries its ML-DSA proof.
/// Returns JSON {proofValid, timeValid, chainValid, valid, chainReason}.
/// Status and replay are the caller's, as for vouch_verify.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn vouch_verify_with_root_keys(
    credential_json: *const c_char,
    public_b64: *const c_char,
    mldsa_public_b64: *const c_char,
    now_iso: *const c_char,
    clock_skew_seconds: i64,
    root_keys_json: *const c_char,
    grant_mldsa_keys_json: *const c_char,
    require_post_quantum: i32,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let pk = unb64(&cstr_in(public_b64)?)?;
        let ml = mldsa_b64_opt(mldsa_public_b64)?;
        let grant_ml = grant_mldsa_keys_opt(grant_mldsa_keys_json)?;
        let now = cstr_in(now_iso)?;
        let given: BTreeMap<String, String> = json_text(&cstr_in(root_keys_json)?)
            .and_then(|v| serde_json::from_value(v).map_err(|e| e.to_string()))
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
            ml.as_deref(),
            None,
            &now,
            clock_skew_seconds,
            Some(&roots),
            Some(&keys),
            grant_ml.as_ref(),
            require_post_quantum != 0,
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

/// The Ed25519 public key a did:key carries, as base64 (32 bytes). NULL (with
/// *err_out set) when the DID is not an Ed25519 did:key, or its key is not a
/// usable Ed25519 public key (not on the curve, spelled two ways, or of small
/// order). The same rule every core check uses to read a did:key.
#[no_mangle]
pub extern "C" fn vouch_ed25519_from_did_key(
    did: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let did = cstr_in(did)?;
        vouch_core::keys::did_key_to_ed25519(&did)
            .map(|raw| b64(&raw))
            .map_err(|e| e.to_string())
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

/// Create a new did:webvh DID for an Ed25519 key, with its log (spec 3.6.1,
/// "Create (Register)"). request_json is {"seed" (the 32-byte Ed25519 seed,
/// standard base64), "domain" ("example.com" or "example.com:8443"), "path"
/// (null, a text such as "dids/issuer", or a list of texts), "now" (a
/// protocol time: the entry's versionTime, in whole seconds)}. Returns JSON
/// {"did", "log", "url"}: host the log (the did.jsonl text) at url. Returns
/// {"error": {"code", "text"}} when the domain or path breaks a did:webvh
/// rule. The library wipes its copies of the request; vouch_string_free
/// wipes the answer. NULL (with *err_out set) on a malformed request.
#[no_mangle]
pub extern "C" fn vouch_create_did_webvh_log(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    secret_json_entry(
        request_json,
        err_out,
        vouch_core::did_webvh::create_log_json_text,
    )
}

/// Verify a credential whose issuer is a did:webvh DID, with the issuer's
/// log, which the caller fetched. The issuer's key comes from the latest
/// verified state and must be listed in its assertionMethod; a state that
/// lists an ML-DSA-44 assertion key requires the post-quantum proof.
/// request_json is {"credential", "issuerLog" or "issuerLogB64",
/// "seenVersionId"} plus the members of vouch_verify_credential_request
/// ("now", "clockSkewSeconds", "trustedRoot", "requirePostQuantum",
/// "grantKeys", "grantMldsaKeys", "grantLogs" or "grantLogsB64",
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
/// "mldsaPublicKey" and "slhdsa128PublicKey" (optional, base64; giving
/// one requires that suite's proof), "now", "clockSkewSeconds" (0 to 120, default 0),
/// "trustedRoot" (the DIDs a chain must start from; without it a chain is
/// refused), "requirePostQuantum", "grantKeys" (DID to base64 Ed25519 key:
/// resolves a grant signature, never makes its DID a trusted root),
/// "grantMldsaKeys", "grantLogs" or "grantLogsB64" (DID to the did:webvh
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
        let creds: Vec<String> = json_text(&cstr_in(credentials_json)?)
            .and_then(|v| serde_json::from_value(v).map_err(|e| e.to_string()))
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

/// Verify a proof set with the issuer's keys (base64): the Ed25519 proof and
/// every post-quantum proof in it must verify. Pass NULL for a post-quantum
/// key that is not known: a proof of that suite then fails the set. Returns
/// "true"/"false".
#[no_mangle]
pub extern "C" fn vouch_verify_proof_set(
    credential_json: *const c_char,
    ed25519_public_b64: *const c_char,
    mldsa_public_b64: *const c_char,
    slhdsa_public_b64: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let ed = unb64(&cstr_in(ed25519_public_b64)?)?;
        let optional = |p: *const c_char| -> Result<Option<Vec<u8>>, String> {
            if p.is_null() {
                Ok(None)
            } else {
                unb64(&cstr_in(p)?).map(Some)
            }
        };
        let ml = optional(mldsa_public_b64)?;
        let slh = optional(slhdsa_public_b64)?;
        Ok(bool_str(
            core::verify_proof_set(cred, ed, ml, slh).map_err(|e| e.to_string())?,
        ))
    })
}

/// Generate an SLH-DSA-SHA2-128s (FIPS 205) key pair, the signature of the
/// slhdsa128-jcs-2024 cryptosuite. request_json is {}. Returns JSON
/// {"publicKey", "secretKey"} (standard base64: 32 and 64 bytes) and
/// "publicKeyMultibase" (the Multikey: "u" plus base64url).
#[no_mangle]
pub extern "C" fn vouch_slhdsa128_generate(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    // The answer holds the secret key: written into an exact buffer, every
    // copy wiped.
    guard_secret(err_out, move || {
        let request = json_text(&cstr_in(request_json)?)
            .and_then(|v| serde_json::from_value(v).map_err(|e| e.to_string()))
            .map_err(|e| format!("json: {e}"))?;
        vouch_core::slh::generate_json(&request)
            .map(vouch_core::jcs::secret_json_text)
            .map_err(|e| e.to_string())
    })
}

/// The public key of a saved SLH-DSA-SHA2-128s secret key: {"secretKey"}
/// (base64, 64 bytes) to {"publicKey", "publicKeyMultibase"}. A secret key
/// that does not hold its own public key is refused.
#[no_mangle]
pub extern "C" fn vouch_slhdsa128_public_key(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        // The request carries the secret key: the core wipes its copies.
        vouch_core::slh::public_key_json_text(cstr_in_secret(request_json)?.to_string())
            .map(|v| v.to_string())
            .map_err(|e| e.to_string())
    })
}

/// Sign a message with SLH-DSA-SHA2-128s: {"secretKey" (base64, 64 bytes),
/// "message" (base64)} to {"signature"} (base64, 7856 bytes). Signing is
/// hedged, so two signatures over one message differ.
#[no_mangle]
pub extern "C" fn vouch_slhdsa128_sign(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        // The request carries the secret key: the core wipes its copies.
        vouch_core::slh::sign_json_text(cstr_in(request_json)?)
            .map(|v| v.to_string())
            .map_err(|e| e.to_string())
    })
}

/// Verify an SLH-DSA-SHA2-128s signature: {"publicKey" (base64, 32 bytes) or
/// "publicKeyMultibase", "message", "signature" (base64)} to {"valid"}. A
/// key or a signature of the wrong length is not valid.
#[no_mangle]
pub extern "C" fn vouch_slhdsa128_verify(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    json_entry(request_json, err_out, vouch_core::slh::verify_json)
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
/// issuer_mldsa_public_b64 are optional (NULL): with no Ed25519 key a did:key
/// issuer's key comes from the DID; the ML-DSA-44 key is needed only for a
/// list with a dual proof. Returns JSON {ok, reason, detail}, where reason is
/// status_ok, no_status, revoked, suspended or status_unavailable.
#[no_mangle]
pub extern "C" fn vouch_check_credential_status(
    credential_json: *const c_char,
    status_lists_json: *const c_char,
    issuer_public_b64: *const c_char,
    issuer_mldsa_public_b64: *const c_char,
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
        let ml = match cstr_in_opt(issuer_mldsa_public_b64)? {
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
    guard_secret(err_out, move || {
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
    guard_secret(err_out, move || {
        let mut key_share = cstr_in_secret(key_share_json)?;
        core::threshold_commit(std::mem::take(&mut *key_share)).map_err(|e| e.to_string())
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
        let mut key_share = cstr_in_secret(key_share_json)?;
        let mut nonces = cstr_in_secret(nonces_b64)?;
        let commitments = cstr_in(commitments_json)?;
        core::threshold_sign_share(
            message,
            std::mem::take(&mut *key_share),
            std::mem::take(&mut *nonces),
            commitments,
        )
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
    guard_secret(err_out, move || {
        let mut secret = cstr_in_secret(secret_b64)?;
        core::recovery_split_secret(std::mem::take(&mut *secret), threshold, shares)
            .map_err(|e| e.to_string())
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
    guard_secret(err_out, move || {
        let mut shares = cstr_in_secret(shares_json)?;
        core::recovery_combine_shares(std::mem::take(&mut *shares)).map_err(|e| e.to_string())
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
    guard_secret(err_out, move || {
        let mut seed = cstr_in_secret(seed_b64)?;
        core::recovery_split_identity(std::mem::take(&mut *seed), threshold, shares)
            .map_err(|e| e.to_string())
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
    guard_secret(err_out, move || {
        let mut identity = cstr_in_secret(identity_json)?;
        core::recovery_split_identity_keys(std::mem::take(&mut *identity), threshold, shares)
            .map_err(|e| e.to_string())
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
    guard_secret(err_out, move || {
        let mut shares = cstr_in_secret(shares_json)?;
        let did = cstr_in(did)?;
        core::recovery_recover_identity(std::mem::take(&mut *shares), did)
            .map_err(|e| e.to_string())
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
        let seed = unb64_secret(&cstr_in_secret(robot_seed_b64)?)?;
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let pk = unb64(&cstr_in(robot_public_b64)?)?;
        let did = cstr_in_opt(issuer_did)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        vouch_core::robotics_json::verify_robot_identity(
            &cred,
            &pk,
            did.as_deref(),
            None,
            &crate::host_now_iso(),
            post_quantum_json.as_deref(),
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
        let seed = unb64_secret(&cstr_in_secret(signer_seed_b64)?)?;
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let scope = cstr_in(scope_credential_json)?;
        let action = cstr_in(action_json)?;
        let pk = unb64(&cstr_in(public_b64)?)?;
        let did = cstr_in_opt(issuer_did)?;
        let robot = cstr_in_opt(robot_did)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        vouch_core::robotics_json::check_physical_action(
            &scope,
            &action,
            &pk,
            did.as_deref(),
            robot.as_deref(),
            &crate::host_now_iso(),
            post_quantum_json.as_deref(),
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let uri = cstr_in(uri)?;
        let pk = unb64(&cstr_in(public_b64)?)?;
        let now = cstr_in(now_iso)?;
        let did = cstr_in_opt(issuer_did)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        vouch_core::robotics_json::verify_passport_uri(
            &uri,
            &pk,
            &now,
            did.as_deref(),
            post_quantum_json.as_deref(),
        )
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
        let seed = unb64_secret(&cstr_in_secret(signer_seed_b64)?)?;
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let pk = unb64(&cstr_in(public_b64)?)?;
        let did = cstr_in_opt(issuer_did)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        vouch_core::robotics_json::verify_conformance_attestation(
            &cred,
            &pk,
            did.as_deref(),
            &crate::host_now_iso(),
            post_quantum_json.as_deref(),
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
        let ed_seed = unb64_secret(&cstr_in_secret(ed25519_seed_b64)?)?;
        let ml_sec = unb64_secret(&cstr_in_secret(mldsa_secret_b64)?)?;
        let ml_pub = unb64(&cstr_in(mldsa_public_b64)?)?;
        let created = cstr_in(created_iso)?;
        vouch_core::robotics_json::sign_pq(&cred, &ed_seed, &ml_sec, &ml_pub, &created)
            .map_err(|e| e.to_string())
    })
}

/// Dual verify a robot credential (auto-detected hybrid proof set). Pass the
/// Ed25519 public key (base64), the issuer DID it is trusted for (`issuer_did`,
/// NULL only for a did:key issuer) and, for a hybrid credential, the ML-DSA
/// public key (base64, or NULL). `now_iso` is the moment to check at (an
/// RFC 3339 UTC time), or NULL for the host clock. A classical (Ed25519-only)
/// credential is refused unless `require_post_quantum` is 0 and no ML-DSA key
/// is given. Returns "true" or "false".
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_robot_credential(
    credential_json: *const c_char,
    ed25519_public_b64: *const c_char,
    mldsa_public_b64: *const c_char,
    issuer_did: *const c_char,
    now_iso: *const c_char,
    require_post_quantum: i32,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let ed_pub = unb64(&cstr_in(ed25519_public_b64)?)?;
        let ml_pub = match cstr_in_opt(mldsa_public_b64)? {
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
            require_post_quantum != 0,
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        let op = unb64(&cstr_in(operator_public_b64)?)?;
        let robot = unb64(&cstr_in(robot_public_b64)?)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        vouch_core::robotics_json::authorize_access(
            &params,
            &op,
            &robot,
            &crate::host_now_iso(),
            post_quantum_json.as_deref(),
        )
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let pk = unb64(&cstr_in(public_b64)?)?;
        let fused = cstr_in_opt(fused_output_mb)?;
        let did = cstr_in_opt(issuer_did)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        vouch_core::robotics_json::verify_fused_attestation(
            &cred,
            &pk,
            fused.as_deref(),
            did.as_deref(),
            &crate::host_now_iso(),
            post_quantum_json.as_deref(),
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let pk = unb64(&cstr_in(public_b64)?)?;
        let did = cstr_in_opt(issuer_did)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        vouch_core::robotics_json::verify_wear_attestation(
            &cred,
            &pk,
            did.as_deref(),
            &crate::host_now_iso(),
            post_quantum_json.as_deref(),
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        let robot = unb64(&cstr_in(robot_public_b64)?)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        vouch_core::robotics_json::verify_consent_evidence(
            &params,
            &robot,
            &crate::host_now_iso(),
            post_quantum_json.as_deref(),
        )
        .map_err(|e| e.to_string())
    })
}

/// Verify a cross-embodiment continuity chain. params_json carries the chain and
/// options. Pass the agent public key (base64). Returns the result JSON.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_continuity_chain(
    params_json: *const c_char,
    agent_public_b64: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        let agent = unb64(&cstr_in(agent_public_b64)?)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        vouch_core::robotics_json::verify_continuity_chain(
            &params,
            &agent,
            &crate::host_now_iso(),
            post_quantum_json.as_deref(),
        )
        .map_err(|e| e.to_string())
    })
}

/// Verify a physical custody handoff chain. params_json carries the chain, the
/// actor keys, and options. Returns the result JSON.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_handoff_chain(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        vouch_core::robotics_json::verify_handoff_chain(
            &params,
            &crate::host_now_iso(),
            post_quantum_json.as_deref(),
        )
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
        let seed = unb64_secret(&cstr_in_secret(signer_seed_b64)?)?;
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let cred = cstr_in(credential_json)?;
        let pk = unb64(&cstr_in(robot_public_b64)?)?;
        let entries = cstr_in(entries_json)?;
        let did = cstr_in_opt(issuer_did)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        vouch_core::robotics_json::verify_safety_evidence(
            &cred,
            &pk,
            &entries,
            did.as_deref(),
            &crate::host_now_iso(),
            post_quantum_json.as_deref(),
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
        let seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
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
        let seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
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
        let seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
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
        let seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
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
        let seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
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
        let seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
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
        let seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::build_validity_root(&seed, &params).map_err(|e| e.to_string())
    })
}

/// Verify a lease chain {leases, publicKeys, expectedRobot, rootIssuers, now?} -> {ok, leaf}.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_lease_chain(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        vouch_core::robotics_json::verify_lease_chain(
            &params,
            &crate::host_now_iso(),
            post_quantum_json.as_deref(),
        )
        .map_err(|e| e.to_string())
    })
}

/// {credential, publicKeys, robotDid?, trustedOperators?, now?} -> {ok, domain}.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_odd_credential(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        vouch_core::robotics_json::verify_odd_credential(
            &params,
            &crate::host_now_iso(),
            post_quantum_json.as_deref(),
        )
        .map_err(|e| e.to_string())
    })
}

/// {credential, publicKeys, domain, now?} -> {ok, subject}.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_odd_conformance(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        vouch_core::robotics_json::verify_odd_conformance(
            &params,
            &crate::host_now_iso(),
            post_quantum_json.as_deref(),
        )
        .map_err(|e| e.to_string())
    })
}

/// {credential, publicKeys, scope?, now?} -> {ok, subject}.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_human_handover(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        vouch_core::robotics_json::verify_human_handover(
            &params,
            &crate::host_now_iso(),
            post_quantum_json.as_deref(),
        )
        .map_err(|e| e.to_string())
    })
}

/// {credential, publicKeys, handover, now?} -> {ok, subject}.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_handover_ack(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        vouch_core::robotics_json::verify_handover_ack(
            &params,
            &crate::host_now_iso(),
            post_quantum_json.as_deref(),
        )
        .map_err(|e| e.to_string())
    })
}

/// {witness, signedRoot, publicKeys, credentialId, verifierEpoch, tier?, maxEpochGap?, seenEpoch?, now?} -> {ok, epoch}.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_validity_witness(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        vouch_core::robotics_json::verify_validity_witness(
            &params,
            &crate::host_now_iso(),
            post_quantum_json.as_deref(),
        )
        .map_err(|e| e.to_string())
    })
}

/// {tier, credentialStatus?, snapshot?, credentialIssuer, publicKeys, now?, budgetSeconds?, clockSkewSeconds?} -> verdict.
#[no_mangle]
pub extern "C" fn vouch_robotics_evaluate_snapshot_freshness(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        vouch_core::robotics_json::evaluate_snapshot_freshness(
            &params,
            &crate::host_now_iso(),
            post_quantum_json.as_deref(),
        )
        .map_err(|e| e.to_string())
    })
}

/// {credential, statusList, statusPurpose?, publicKeys?, now?} -> {result}; a wrong list, issuer or signature is an error.
#[no_mangle]
pub extern "C" fn vouch_robotics_check_credential_status_signed(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        vouch_core::robotics_json::check_credential_status_signed(
            &params,
            &crate::host_now_iso(),
            post_quantum_json.as_deref(),
        )
        .map_err(|e| e.to_string())
    })
}

/// {passport (object or URI), publicKeys, trustedIssuers?, now?} -> {ok, summary}.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_passport_summary(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        vouch_core::robotics_json::verify_passport_summary(
            &params,
            &crate::host_now_iso(),
            post_quantum_json.as_deref(),
        )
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
/// authorityStateDigest and a LivePass records. NULL (with *err_out set)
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

/// A LivePass's authority fields. Returns JSON {authority, problem}:
/// authority is {digest, epoch, status, issuer}, or null when the live pass
/// carries none (a lone authorityEpoch counts as none); problem is why the four
/// fields (all or nothing) are not well formed, or null. A verifier refuses a
/// live pass with a problem as live_pass_malformed:<problem>.
#[no_mangle]
pub extern "C" fn vouch_live_pass_authority(
    live_pass_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let live_pass = cstr_in(live_pass_json)?;
        core::live_pass_authority(live_pass).map_err(|e| e.to_string())
    })
}

/// Check the AuthorityState attached to a call (JSON text, or NULL) against the
/// trusted authorities and the call's live pass. request_json is
/// {trustedAuthorities, livePass?, caller?, requirePostQuantum?, nowIso,
/// clockSkewSeconds?}. Returns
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

/// Check a heartbeat equivocation proof (JSON) against the agent's keys: its
/// Ed25519 key, given as a did:key DID or the raw key in base64, and its ML-DSA
/// key as a Multikey ("u..."). Both signatures of both heartbeats are needed.
/// mldsa_public_key may be NULL: the proof then never holds, and the reason
/// says what is missing. Returns JSON {valid, reason}:
/// reason is equivocation_proven, or the shared refusal reason. To check the
/// Ed25519 signatures alone, for heartbeats made with 5.0.0 or older, use
/// vouch_lineage_rules with "fn": "verifyEquivocationProof" and
/// "requirePostQuantum": false.
#[no_mangle]
pub extern "C" fn vouch_verify_equivocation_proof(
    proof_json: *const c_char,
    public_key: *const c_char,
    mldsa_public_key: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let proof = cstr_in(proof_json)?;
        let key = cstr_in(public_key)?;
        let mldsa = cstr_in_opt(mldsa_public_key)?;
        let proof = json_text(&proof)?;
        let mldsa = match mldsa {
            None => None,
            Some(text) => Some(
                vouch_core::hybrid::mldsa_public_of(
                    &serde_json::json!({ "mldsaPublicKey": text }),
                    "mldsaPublicKey",
                )
                .map_err(|e| e.to_string())?
                .ok_or("mldsaPublicKey must be an ML-DSA Multikey (\"u\", base64url)")?,
            ),
        };
        let rule = vouch_core::record_proof::SecondProof::Required.with_key(mldsa.as_deref());
        Ok(
            vouch_core::lineage::verify_equivocation_proof_text_key_with(&proof, &key, rule)
                .to_json()
                .to_string(),
        )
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        let pk = unb64(&cstr_in(robot_public_b64)?)?;
        let did = cstr_in_opt(issuer_did)?;
        let now = cstr_in_opt(now_iso)?.unwrap_or_else(crate::host_now_iso);
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        vouch_core::robotics_json::verify_blackbox_head(
            &params,
            &pk,
            did.as_deref(),
            &now,
            post_quantum_json.as_deref(),
        )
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        let pk = unb64(&cstr_in(public_b64)?)?;
        let did = cstr_in_opt(issuer_did)?;
        let now = cstr_in_opt(now_iso)?.unwrap_or_else(crate::host_now_iso);
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        vouch_core::robotics_json::verify_perception_segment(
            &params,
            &pk,
            did.as_deref(),
            &now,
            post_quantum_json.as_deref(),
        )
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
        let seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::build_swarm_membership(&seed, &params).map_err(|e| e.to_string())
    })
}

/// Verify a SwarmMembershipCredential. params: {credential, publicKeys, swarmId?, coordinatorDid?, now?}. Returns {ok, subject}.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_swarm_membership(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        vouch_core::robotics_json::verify_swarm_membership(
            &params,
            &crate::host_now_iso(),
            post_quantum_json.as_deref(),
        )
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
        let seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::build_collective_action(&seed, &params)
            .map_err(|e| e.to_string())
    })
}

/// Verify a CollectiveActionAttestation. params: {credential, publicKeys, memberships?, now?}. Returns {ok, unverified}.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_collective_action(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        vouch_core::robotics_json::verify_collective_action(
            &params,
            &crate::host_now_iso(),
            post_quantum_json.as_deref(),
        )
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
        let seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
        let params = cstr_in(params_json)?;
        vouch_core::robotics_json::build_control_handoff(&seed, &params).map_err(|e| e.to_string())
    })
}

/// Verify a ControlHandoffCredential. params: {credential, publicKeys, robotDid?, now?}. Returns {ok, subject}.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_control_handoff(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        vouch_core::robotics_json::verify_control_handoff(
            &params,
            &crate::host_now_iso(),
            post_quantum_json.as_deref(),
        )
        .map_err(|e| e.to_string())
    })
}

/// Verify a control handoff chain. params: {handoffs, publicKeys, robotDid, originController?, now?}. Returns {ok, currentController}.
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_control_chain(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        vouch_core::robotics_json::verify_control_chain(
            &params,
            &crate::host_now_iso(),
            post_quantum_json.as_deref(),
        )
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
        let mut signer_seed = unb64_secret(&cstr_in_secret(signer_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_provenance(std::mem::take(&mut *signer_seed), params_json)
            .map_err(|e| e.to_string())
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let attestation_json = cstr_in(attestation_json)?;
        let public_key = unb64(&cstr_in(public_key_b64)?)?;
        let config_json = cstr_in_opt(config_json)?;
        let issuer_did = cstr_in_opt(issuer_did)?;
        let now_iso = cstr_in_opt(now_iso)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_provenance(
            attestation_json,
            public_key,
            config_json,
            issuer_did,
            now_iso,
            post_quantum_json,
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
        let mut signer_seed = unb64_secret(&cstr_in_secret(signer_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_hello(std::mem::take(&mut *signer_seed), params_json)
            .map_err(|e| e.to_string())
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let mut signer_seed = unb64_secret(&cstr_in_secret(signer_seed_b64)?)?;
        let hello_json = cstr_in(hello_json)?;
        let hello_public_key = unb64(&cstr_in(hello_public_key_b64)?)?;
        let policy_json = cstr_in(policy_json)?;
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_build_accept(
            std::mem::take(&mut *signer_seed),
            hello_json,
            hello_public_key,
            policy_json,
            params_json,
            post_quantum_json,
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
    post_quantum_json: *const c_char,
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
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_accept(
            accept_json,
            accept_public_key,
            hello_json,
            expected_nonce,
            policy_json,
            responder_did,
            now_iso,
            post_quantum_json,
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
    params_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let mut signer_seed = unb64_secret(&cstr_in_secret(signer_seed_b64)?)?;
        let from_did = cstr_in(from_did)?;
        let session_json = cstr_in(session_json)?;
        let created = cstr_in(created)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_confirm(
            std::mem::take(&mut *signer_seed),
            from_did,
            session_json,
            created,
            params_json,
        )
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let confirm_json = cstr_in(confirm_json)?;
        let confirm_public_key = unb64(&cstr_in(confirm_public_key_b64)?)?;
        let accept_json = cstr_in(accept_json)?;
        let initiator_did = cstr_in_opt(initiator_did)?;
        let now_iso = cstr_in_opt(now_iso)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_confirm(
            confirm_json,
            confirm_public_key,
            accept_json,
            initiator_did,
            now_iso,
            post_quantum_json,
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
        let mut authority_seed = unb64_secret(&cstr_in_secret(authority_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_killswitch(std::mem::take(&mut *authority_seed), params_json)
            .map_err(|e| e.to_string())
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let credential_json = cstr_in(credential_json)?;
        let public_key = unb64(&cstr_in(public_key_b64)?)?;
        let trusted_authorities_json = cstr_in_opt(trusted_authorities_json)?;
        let issuer_did = cstr_in_opt(issuer_did)?;
        let now_iso = cstr_in_opt(now_iso)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_killswitch(
            credential_json,
            public_key,
            trusted_authorities_json,
            issuer_did,
            now_iso,
            post_quantum_json,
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
        let mut signer_seed = unb64_secret(&cstr_in_secret(signer_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_passport(std::mem::take(&mut *signer_seed), params_json)
            .map_err(|e| e.to_string())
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let uri = cstr_in(uri)?;
        let public_key = unb64(&cstr_in(public_key_b64)?)?;
        let now_iso = cstr_in(now_iso)?;
        let issuer_did = cstr_in_opt(issuer_did)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_passport_uri(uri, public_key, now_iso, issuer_did, post_quantum_json)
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
        let mut robot_seed = unb64_secret(&cstr_in_secret(robot_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_heartbeat(std::mem::take(&mut *robot_seed), params_json)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_heartbeat` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_heartbeat(
    credential_json: *const c_char,
    robot_public_key_b64: *const c_char,
    issuer_did: *const c_char,
    now_iso: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let credential_json = cstr_in(credential_json)?;
        let robot_public_key = unb64(&cstr_in(robot_public_key_b64)?)?;
        let issuer_did = cstr_in_opt(issuer_did)?;
        let now_iso = cstr_in_opt(now_iso)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_heartbeat(
            credential_json,
            robot_public_key,
            issuer_did,
            now_iso,
            post_quantum_json,
        )
        .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_is_live`. `interval_seconds` is used only when
/// `has_interval_seconds` is true; returns "true"/"false". A heartbeat is live
/// only when its motion summary says `scopeChecked` true.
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
        let mut signer_seed = unb64_secret(&cstr_in_secret(signer_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_attach_status(
            credential_json,
            std::mem::take(&mut *signer_seed),
            params_json,
        )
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
        let mut signer_seed = unb64_secret(&cstr_in_secret(signer_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_safety_record(std::mem::take(&mut *signer_seed), params_json)
            .map_err(|e| e.to_string())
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let credential_json = cstr_in(credential_json)?;
        let public_key = unb64(&cstr_in(public_key_b64)?)?;
        let entries_json = cstr_in_opt(entries_json)?;
        let issuer_did = cstr_in_opt(issuer_did)?;
        let now_iso = cstr_in_opt(now_iso)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_safety_record(
            credential_json,
            public_key,
            entries_json,
            issuer_did,
            now_iso,
            post_quantum_json,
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
        let mut robot_seed = unb64_secret(&cstr_in_secret(robot_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_perception(std::mem::take(&mut *robot_seed), params_json)
            .map_err(|e| e.to_string())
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let credential_json = cstr_in(credential_json)?;
        let public_key = unb64(&cstr_in(public_key_b64)?)?;
        let frame_mb = cstr_in_opt(frame_mb)?;
        let issuer_did = cstr_in_opt(issuer_did)?;
        let now_iso = cstr_in_opt(now_iso)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_perception(
            credential_json,
            public_key,
            frame_mb,
            issuer_did,
            now_iso,
            post_quantum_json,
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
        let mut signer_seed = unb64_secret(&cstr_in_secret(signer_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_lease(std::mem::take(&mut *signer_seed), params_json)
            .map_err(|e| e.to_string())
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let credential_json = cstr_in(credential_json)?;
        let public_key = unb64(&cstr_in(public_key_b64)?)?;
        let now_iso = cstr_in_opt(now_iso)?;
        let parent_scope_json = cstr_in_opt(parent_scope_json)?;
        let issuer_did = cstr_in_opt(issuer_did)?;
        let expected_robot = cstr_in(expected_robot)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_lease(
            credential_json,
            public_key,
            now_iso,
            parent_scope_json,
            issuer_did,
            expected_robot,
            post_quantum_json,
        )
        .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_lease_permits` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_lease_permits(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_lease_permits(params_json, post_quantum_json)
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
        let mut approver_seed = unb64_secret(&cstr_in_secret(approver_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_action_approval(std::mem::take(&mut *approver_seed), params_json)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_action_authorization` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_action_authorization(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_action_authorization(params_json, post_quantum_json)
            .map_err(|e| e.to_string())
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
        let mut current_owner_seed = unb64_secret(&cstr_in_secret(current_owner_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_ownership_transfer(
            std::mem::take(&mut *current_owner_seed),
            params_json,
        )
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let credential_json = cstr_in(credential_json)?;
        let public_key = unb64(&cstr_in(public_key_b64)?)?;
        let issuer_did = cstr_in_opt(issuer_did)?;
        let robot_did = cstr_in_opt(robot_did)?;
        let now_iso = cstr_in_opt(now_iso)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_ownership_transfer(
            credential_json,
            public_key,
            issuer_did,
            robot_did,
            now_iso,
            post_quantum_json,
        )
        .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_custody_chain` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_custody_chain(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_custody_chain(params_json, post_quantum_json)
            .map_err(|e| e.to_string())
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
        let mut old_key_seed = unb64_secret(&cstr_in_secret(old_key_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_key_rotation(std::mem::take(&mut *old_key_seed), params_json)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_key_rotation` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_key_rotation(
    credential_json: *const c_char,
    old_public_key_b64: *const c_char,
    robot_did: *const c_char,
    now_iso: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let credential_json = cstr_in(credential_json)?;
        let old_public_key = unb64(&cstr_in(old_public_key_b64)?)?;
        let robot_did = cstr_in_opt(robot_did)?;
        let now_iso = cstr_in_opt(now_iso)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_key_rotation(
            credential_json,
            old_public_key,
            robot_did,
            now_iso,
            post_quantum_json,
        )
        .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_key_history` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_key_history(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_key_history(params_json, post_quantum_json)
            .map_err(|e| e.to_string())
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
        let mut signer_seed = unb64_secret(&cstr_in_secret(signer_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_decommission(std::mem::take(&mut *signer_seed), params_json)
            .map_err(|e| e.to_string())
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let credential_json = cstr_in(credential_json)?;
        let public_key = unb64(&cstr_in(public_key_b64)?)?;
        let trusted_authorities_json = cstr_in_opt(trusted_authorities_json)?;
        let issuer_did = cstr_in_opt(issuer_did)?;
        let now_iso = cstr_in_opt(now_iso)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_decommission(
            credential_json,
            public_key,
            trusted_authorities_json,
            issuer_did,
            now_iso,
            post_quantum_json,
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
    mldsa_public_b64: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let credential_json = cstr_in(credential_json)?;
        let ed25519_public = unb64(&cstr_in(ed25519_public_b64)?)?;
        let mldsa_public = unb64(&cstr_in(mldsa_public_b64)?)?;
        crate::robotics_verify_pq(credential_json, ed25519_public, mldsa_public)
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
        let mut ed25519_seed = unb64_secret(&cstr_in_secret(ed25519_seed_b64)?)?;
        let mut mldsa_secret = unb64_secret(&cstr_in_secret(mldsa_secret_b64)?)?;
        let mldsa_public = unb64(&cstr_in(mldsa_public_b64)?)?;
        let created = cstr_in(created)?;
        crate::robotics_migrate_to_pq(
            credential_json,
            std::mem::take(&mut *ed25519_seed),
            std::mem::take(&mut *mldsa_secret),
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
        let mut agent_seed = unb64_secret(&cstr_in_secret(agent_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_embodiment(std::mem::take(&mut *agent_seed), params_json)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_embodiment` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_embodiment(
    credential_json: *const c_char,
    agent_public_key_b64: *const c_char,
    issuer_did: *const c_char,
    now_iso: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let credential_json = cstr_in(credential_json)?;
        let agent_public_key = unb64(&cstr_in(agent_public_key_b64)?)?;
        let issuer_did = cstr_in_opt(issuer_did)?;
        let now_iso = cstr_in_opt(now_iso)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_embodiment(
            credential_json,
            agent_public_key,
            issuer_did,
            now_iso,
            post_quantum_json,
        )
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
        let mut receiver_seed = unb64_secret(&cstr_in_secret(receiver_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_handoff(std::mem::take(&mut *receiver_seed), params_json)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_handoff` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_handoff(
    credential_json: *const c_char,
    receiver_public_key_b64: *const c_char,
    issuer_did: *const c_char,
    now_iso: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let credential_json = cstr_in(credential_json)?;
        let receiver_public_key = unb64(&cstr_in(receiver_public_key_b64)?)?;
        let issuer_did = cstr_in_opt(issuer_did)?;
        let now_iso = cstr_in_opt(now_iso)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_handoff(
            credential_json,
            receiver_public_key,
            issuer_did,
            now_iso,
            post_quantum_json,
        )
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
        let mut operator_seed = unb64_secret(&cstr_in_secret(operator_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_access_grant(std::mem::take(&mut *operator_seed), params_json)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_access_grant` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_access_grant(
    credential_json: *const c_char,
    operator_public_key_b64: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let credential_json = cstr_in(credential_json)?;
        let operator_public_key = unb64(&cstr_in(operator_public_key_b64)?)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_access_grant(credential_json, operator_public_key, post_quantum_json)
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
        let mut robot_seed = unb64_secret(&cstr_in_secret(robot_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_access_request(std::mem::take(&mut *robot_seed), params_json)
            .map_err(|e| e.to_string())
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
        let mut robot_seed = unb64_secret(&cstr_in_secret(robot_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_fused_attestation(std::mem::take(&mut *robot_seed), params_json)
            .map_err(|e| e.to_string())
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
        let mut robot_seed = unb64_secret(&cstr_in_secret(robot_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_wear_attestation(std::mem::take(&mut *robot_seed), params_json)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_wear_chain` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_wear_chain(
    params_json: *const c_char,
    public_key_b64: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let public_key = unb64(&cstr_in(public_key_b64)?)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_wear_chain(params_json, public_key, post_quantum_json)
            .map_err(|e| e.to_string())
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
        let mut bystander_seed = unb64_secret(&cstr_in_secret(bystander_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_consent_token(std::mem::take(&mut *bystander_seed), params_json)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_consent_token` (same arguments as the UniFFI binding; byte arguments are standard base64, booleans come back as "true"/"false"; a NULL optional pointer means absent).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_consent_token(
    params_json: *const c_char,
    bystander_public_key_b64: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let bystander_public_key = unb64(&cstr_in(bystander_public_key_b64)?)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_consent_token(params_json, bystander_public_key, post_quantum_json)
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
        let mut robot_seed = unb64_secret(&cstr_in_secret(robot_seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_consent_evidence(std::mem::take(&mut *robot_seed), params_json)
            .map_err(|e| e.to_string())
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let passport_json = cstr_in(passport_json)?;
        let public_key = unb64(&cstr_in(public_key_b64)?)?;
        let now_iso = cstr_in(now_iso)?;
        let issuer_did = cstr_in_opt(issuer_did)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_passport(
            passport_json,
            public_key,
            now_iso,
            issuer_did,
            post_quantum_json,
        )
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
        let mut seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_revocation_accumulator_root(std::mem::take(&mut *seed), params_json)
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
        let mut seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_conditional_revocation(std::mem::take(&mut *seed), params_json)
            .map_err(|e| e.to_string())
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
        let mut seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_revocation_renewal(std::mem::take(&mut *seed), params_json)
            .map_err(|e| e.to_string())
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
        let mut seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_bind_credential_to_bundle(std::mem::take(&mut *seed), params_json)
            .map_err(|e| e.to_string())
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
        let mut seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_custody_transfer(std::mem::take(&mut *seed), params_json)
            .map_err(|e| e.to_string())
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
        let mut seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_time_quality_attestation(std::mem::take(&mut *seed), params_json)
            .map_err(|e| e.to_string())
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
        let mut seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_autonomy_schedule(std::mem::take(&mut *seed), params_json)
            .map_err(|e| e.to_string())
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
        let mut seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_integrity_risk_attestation(std::mem::take(&mut *seed), params_json)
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
        let mut seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_freshness_token(std::mem::take(&mut *seed), params_json)
            .map_err(|e| e.to_string())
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
        let mut seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_geoscoped_grant(std::mem::take(&mut *seed), params_json)
            .map_err(|e| e.to_string())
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
        let mut seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_range_observation(std::mem::take(&mut *seed), params_json)
            .map_err(|e| e.to_string())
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
        let mut seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_proof_of_location(std::mem::take(&mut *seed), params_json)
            .map_err(|e| e.to_string())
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
        let mut seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_beam_presence(std::mem::take(&mut *seed), params_json)
            .map_err(|e| e.to_string())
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
        let mut seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_perception_claim(std::mem::take(&mut *seed), params_json)
            .map_err(|e| e.to_string())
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
        let mut seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_interaction_attestation(std::mem::take(&mut *seed), params_json)
            .map_err(|e| e.to_string())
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
        let mut seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_presence_attestation(std::mem::take(&mut *seed), params_json)
            .map_err(|e| e.to_string())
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
        let mut seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_distress_attestation(std::mem::take(&mut *seed), params_json)
            .map_err(|e| e.to_string())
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
        let mut seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_trust_state_update(std::mem::take(&mut *seed), params_json)
            .map_err(|e| e.to_string())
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
        let mut seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_key_continuity_predelegation(std::mem::take(&mut *seed), params_json)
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
        let mut seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_continuity_approval(std::mem::take(&mut *seed), params_json)
            .map_err(|e| e.to_string())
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
        let mut seed = unb64_secret(&cstr_in_secret(seed_b64)?)?;
        let params_json = cstr_in(params_json)?;
        crate::robotics_build_robot_identity(std::mem::take(&mut *seed), params_json)
            .map_err(|e| e.to_string())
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_conditional_revocation(params_json, post_quantum_json)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_conditional_revocation_active` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_conditional_revocation_active(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_conditional_revocation_active(params_json, post_quantum_json)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_non_revocation` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_non_revocation(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_non_revocation(params_json, post_quantum_json)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_bundle_trust` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_bundle_trust(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_bundle_trust(params_json, post_quantum_json)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_custody_transfer` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_custody_transfer(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_custody_transfer(params_json, post_quantum_json)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_custody_chain_ok` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_custody_chain_ok(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_custody_chain_ok(params_json, post_quantum_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_time_quality_attestation` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_time_quality_attestation(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_time_quality_attestation(params_json, post_quantum_json)
            .map_err(|e| e.to_string())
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_autonomy_schedule(params_json, post_quantum_json)
            .map_err(|e| e.to_string())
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_integrity_risk_attestation(params_json, post_quantum_json)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_integrity_chain` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_integrity_chain(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_integrity_chain(params_json, post_quantum_json)
            .map_err(|e| e.to_string())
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_freshness_token(params_json, post_quantum_json)
            .map_err(|e| e.to_string())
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_geoscoped_grant(params_json, post_quantum_json)
            .map_err(|e| e.to_string())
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_range_observation(params_json, post_quantum_json)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_count_consistent` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_count_consistent(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_count_consistent(params_json, post_quantum_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_location_confirmed` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_location_confirmed(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_location_confirmed(params_json, post_quantum_json)
            .map_err(|e| e.to_string())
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_beam_presence(params_json, post_quantum_json)
            .map_err(|e| e.to_string())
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_perception_claim(params_json, post_quantum_json)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_cross_check_perception` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_cross_check_perception(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_cross_check_perception(params_json, post_quantum_json)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_interaction_attestation` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_interaction_attestation(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_interaction_attestation(params_json, post_quantum_json)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_node_standing` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_node_standing(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_node_standing(params_json, post_quantum_json).map_err(|e| e.to_string())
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_presence_attestation(params_json, post_quantum_json)
            .map_err(|e| e.to_string())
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
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_provenance_chain(params_json, post_quantum_json)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_distress_attestation` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_distress_attestation(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_distress_attestation(params_json, post_quantum_json)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_is_quarantined` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_is_quarantined(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_is_quarantined(params_json, post_quantum_json).map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_trust_state_update` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_trust_state_update(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_trust_state_update(params_json, post_quantum_json)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_accept_trust_state_update` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_accept_trust_state_update(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_accept_trust_state_update(params_json, post_quantum_json)
            .map_err(|e| e.to_string())
    })
}

/// C entry point for `robotics_verify_key_continuity` (same arguments as the UniFFI binding; byte arguments are standard base64).
#[no_mangle]
pub extern "C" fn vouch_robotics_verify_key_continuity(
    params_json: *const c_char,
    post_quantum_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let params_json = cstr_in(params_json)?;
        let post_quantum_json = cstr_in_opt(post_quantum_json)?;
        crate::robotics_verify_key_continuity(params_json, post_quantum_json)
            .map_err(|e| e.to_string())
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
        // Signed with the Ed25519 key alone, so the check opts out of the
        // post-quantum proof.
        let req = serde_json::json!({
            "credential": signed, "issuerLog": create["log"],
            "now": "2026-11-30T00:00:00Z", "trustedRoot": [],
            "requirePostQuantum": false,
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
                "@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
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
                "@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
                "type": ["VerifiableCredential", "VouchCredential"],
                "issuer": leaf_did,
                "validFrom": "2026-04-26T10:00:00Z",
                "validUntil": "2026-04-26T10:05:00Z",
                "credentialSubject": {"id": leaf_did, "vouchVersion": "1.0",
                    "intent": {"action": "read", "target": "t", "resource": "https://x/a/b"},
                    "delegationChain": [
                        {"issuer": did, "subject": leaf_did,
                         "intent": grant["credentialSubject"]["intent"],
                         "validFrom": grant["validFrom"], "validUntil": grant["validUntil"],
                         "parentProofValue": grant["proof"]["proofValue"].as_str().unwrap()[..64],
                         "parentCredential": grant}]}
            }),
            &leaf_seed,
            &vouch_core::data_integrity::BuildProofOptions::new(
                format!("{leaf_did}#{}", leaf_did.trim_start_matches("did:key:")),
                "2026-04-26T10:00:00Z",
            ),
        )
        .unwrap();
        let general = |extra: serde_json::Value| -> serde_json::Value {
            // Every key here is Ed25519 alone, so the check opts out of the
            // post-quantum proof.
            let mut r = serde_json::json!({
                "credential": leaf_cred, "publicKey": b64(&leaf.public_key()),
                "now": "2026-04-26T10:01:00Z", "clockSkewSeconds": 30,
                "requirePostQuantum": false,
            });
            for (k, v) in extra.as_object().unwrap() {
                r[k] = v.clone();
            }
            serde_json::from_str(&call(vouch_verify_credential_request, &r.to_string()).unwrap())
                .unwrap()
        };
        let out =
            general(serde_json::json!({"trustedRoot": [did], "grantLogs": {did: create["log"]}}));
        assert_eq!(out["valid"], true, "{out}");
        assert_eq!(
            out["grantVersionIds"][did],
            create["expected"]["latestVersionId"]
        );
        let out = general(serde_json::json!({"trustedRoot": [did]}));
        assert_eq!(out["chainReason"], "delegation_issuer_key_unresolved");
        let root_key = b64(&vouch_core::keys::Ed25519KeyPair::from_seed(&seed).public_key());
        let out = general(serde_json::json!({"trustedRoot": [], "grantKeys": {did: root_key}}));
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
            // These chains test the chain rules with Ed25519-only records:
            // the verifier opts out of the post-quantum default.
            let out = vouch_verify_with_roots(
                args[0].as_ptr(),
                args[1].as_ptr(),
                ptr::null(),
                args[2].as_ptr(),
                30,
                args[3].as_ptr(),
                ptr::null(),
                0,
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
            let got = run(cred, now, &case["trustedRoot"].to_string());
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

    /// vouch_verify_with_root_keys on one credential, as a verdict object,
    /// with the post-quantum opt-out: these chains are Ed25519-only.
    fn verify_root_keys(cred: &Value, key_b64: &str, roots: &Value) -> Result<Value, String> {
        verify_root_keys_pq(cred, key_b64, roots, None, None, 0, "2026-11-10T12:00:00Z")
    }

    /// vouch_verify_with_root_keys with the ML-DSA key, the grant issuers'
    /// ML-DSA keys and the post-quantum flag.
    fn verify_root_keys_pq(
        cred: &Value,
        key_b64: &str,
        roots: &Value,
        mldsa_b64: Option<&str>,
        grant_mldsa: Option<&str>,
        require_post_quantum: i32,
        now: &str,
    ) -> Result<Value, String> {
        let args = [
            CString::new(cred.to_string()).unwrap(),
            CString::new(key_b64).unwrap(),
            CString::new(now).unwrap(),
            CString::new(roots.to_string()).unwrap(),
        ];
        let ml = mldsa_b64.map(|k| CString::new(k).unwrap());
        let grants = grant_mldsa.map(|k| CString::new(k).unwrap());
        let mut err: *mut c_char = ptr::null_mut();
        let out = vouch_verify_with_root_keys(
            args[0].as_ptr(),
            args[1].as_ptr(),
            ml.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
            args[2].as_ptr(),
            30,
            args[3].as_ptr(),
            grants.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
            require_post_quantum,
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

    #[test]
    fn the_root_paths_take_ml_dsa_keys_and_keep_the_post_quantum_default() {
        // Every shared post-quantum default case through both root paths:
        // with the post-quantum rule on (the default) and with the opt-out,
        // the verdict is the case's.
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-vectors/pq-default/vector.json"
        ))
        .unwrap();
        let v: Value = serde_json::from_str(&text).unwrap();
        let mut seen = 0;
        for case in v["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let cred = &case["credential"];
            let now = case["now"].as_str().unwrap();
            let ed = vouch_core::keys::did_key_to_ed25519(&format!(
                "did:key:{}",
                case["keys"]["ed25519"].as_str().unwrap()
            ))
            .unwrap();
            let key = b64(&ed);
            let ml =
                vouch_core::decision::mldsa_key_from_json(&case["keys"]["mldsa"]).map(|k| b64(&k));
            for (rule, require) in [("default", 1), ("optOut", 0)] {
                // An "error" case is refused too.
                let want = case["expect"][rule]["valid"].as_bool().unwrap_or(false);
                let by_keys = verify_root_keys_pq(
                    cred,
                    &key,
                    &serde_json::json!({}),
                    ml.as_deref(),
                    None,
                    require,
                    now,
                )
                .map(|r| r["valid"] == Value::Bool(true))
                .unwrap_or(false);
                assert_eq!(by_keys, want, "{name} {rule} (root keys)");
                let by_roots = verify_roots_pq(cred, &key, ml.as_deref(), require, now)
                    .map(|r| r["valid"] == Value::Bool(true))
                    .unwrap_or(false);
                assert_eq!(by_roots, want, "{name} {rule} (roots)");
            }
            seen += 1;
        }
        assert!(seen >= 20);
        // Grant keys must be ML-DSA Multikeys in a JSON object.
        let good = &v["cases"][16]["credential"];
        for bad in ["{\"did:x\": \"zabc\"}", "[]", "nope"] {
            assert!(verify_root_keys_pq(
                good,
                "AAAA",
                &serde_json::json!({}),
                None,
                Some(bad),
                1,
                "2026-12-28T12:01:00Z"
            )
            .is_err());
        }
    }

    /// vouch_verify_with_roots with no roots, the issuer's ML-DSA key and the
    /// post-quantum flag.
    fn verify_roots_pq(
        cred: &Value,
        key_b64: &str,
        mldsa_b64: Option<&str>,
        require_post_quantum: i32,
        now: &str,
    ) -> Result<Value, String> {
        let args = [
            CString::new(cred.to_string()).unwrap(),
            CString::new(key_b64).unwrap(),
            CString::new(now).unwrap(),
            CString::new("[]").unwrap(),
        ];
        let ml = mldsa_b64.map(|k| CString::new(k).unwrap());
        let mut err: *mut c_char = ptr::null_mut();
        let out = vouch_verify_with_roots(
            args[0].as_ptr(),
            args[1].as_ptr(),
            ml.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
            args[2].as_ptr(),
            30,
            args[3].as_ptr(),
            ptr::null(),
            require_post_quantum,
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
            for did in case["trustedRoot"].as_object().unwrap().keys() {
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
    fn fleet_codes_through_the_c_abi_match_the_shared_cases() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-vectors/refusal-help/fleet-codes.json"
        );
        let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let cases = v["cases"].as_array().unwrap();
        assert!(cases.len() >= 17);
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let mut opts = serde_json::json!({"nowIso": "2026-11-10T12:00:00Z",
                "requirePostQuantum": case["requirePostQuantum"]});
            if let Some(revoked) = case.get("revoked") {
                opts["revoked"] = revoked.clone();
            }
            let opts = opts.to_string();
            let texts: Vec<String> = case["credentials"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c.to_string())
                .collect();
            let mut roots = serde_json::Map::new();
            for did in case["trustedRoot"].as_object().unwrap().keys() {
                roots.insert(did.clone(), Value::String(did_key_b64(did)));
            }
            let got: Value = serde_json::from_str(
                &call3(
                    vouch_verify_delegated_chain,
                    &serde_json::to_string(&texts).unwrap(),
                    &Value::Object(roots).to_string(),
                    &opts,
                )
                .unwrap(),
            )
            .unwrap();
            assert_eq!(got["ok"], Value::Bool(false), "{name}");
            // A two-fault case carries the core's own answer.
            let (reason, code) = if case.get("coreReason").is_some() {
                (&case["coreReason"], &case["coreCode"])
            } else {
                (&case["reason"], &case["code"])
            };
            assert_eq!(&got["reason"], reason, "{name}");
            assert_eq!(got["code"].as_str(), code.as_str(), "{name}");
            assert_eq!(got.get("code").is_some(), !code.is_null(), "{name}");
        }
    }

    #[test]
    fn a_post_quantum_fleet_chain_through_the_c_abi_needs_its_mldsa_keys() {
        use vouch_core::identity::rules_json as identity;
        let now = "2026-11-10T12:00:00Z";
        let create = || identity(&serde_json::json!({"fn": "create"})).unwrap()["keys"].clone();
        let (root, device) = (create(), create());
        let sign = |keys: &Value, what: Value| {
            identity(&serde_json::json!({"fn": "sign", "keys": keys, "now": now, "sign": what}))
                .unwrap()["credential"]
                .clone()
        };
        let grant = sign(
            &root,
            serde_json::json!({"action": "read", "target": "crm", "resource": "customers",
                "delegatee": device["did"]}),
        );
        let leaf = sign(
            &device,
            serde_json::json!({"action": "read", "target": "crm", "resource": "customers/7",
                "parentCredential": grant}),
        );
        let creds = serde_json::to_string(&[grant.to_string(), leaf.to_string()]).unwrap();
        let roots = serde_json::json!({root["did"].as_str().unwrap(): root["ed25519PublicKey"]})
            .to_string();
        let ml = |keys: &Value| {
            use base64::Engine as _;
            let raw = base64::engine::general_purpose::STANDARD
                .decode(keys["mldsaPublicKey"].as_str().unwrap())
                .unwrap();
            vouch_core::multikey::encode_mldsa_public(&raw).unwrap()
        };
        let both = serde_json::json!({
            root["did"].as_str().unwrap(): ml(&root),
            device["did"].as_str().unwrap(): ml(&device),
        });
        let run = |opts: Value| -> Value {
            let mut opts = opts;
            opts["nowIso"] = Value::String(now.into());
            serde_json::from_str(
                &call3(
                    vouch_verify_delegated_chain,
                    &creds,
                    &roots,
                    &opts.to_string(),
                )
                .unwrap(),
            )
            .unwrap()
        };
        let good = run(serde_json::json!({"mldsaKeys": both}));
        assert_eq!(good["ok"], Value::Bool(true), "{good}");
        let none = run(serde_json::json!({}));
        assert_eq!(none["ok"], Value::Bool(false));
        assert_eq!(none["reason"], "credential 0 needs an ML-DSA key");
        // The ML-DSA proof stripped from the leaf: refused, even with the
        // opt-out, while the device's key is known.
        let mut cut = leaf.clone();
        cut["proof"] = leaf["proof"][0].clone();
        let stripped = serde_json::to_string(&[grant.to_string(), cut.to_string()]).unwrap();
        for require in [true, false] {
            let opts = serde_json::json!({"nowIso": now, "mldsaKeys": both,
                "requirePostQuantum": require});
            let r: Value = serde_json::from_str(
                &call3(
                    vouch_verify_delegated_chain,
                    &stripped,
                    &roots,
                    &opts.to_string(),
                )
                .unwrap(),
            )
            .unwrap();
            assert_eq!(r["ok"], Value::Bool(false), "require {require}");
        }
    }

    #[test]
    fn fleet_chains_through_the_c_abi_match_the_shared_cases() {
        let v = flat();
        assert!(v["fleet"].as_array().unwrap().len() >= 12);
        for case in v["fleet"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            // The shared chains carry the Ed25519 proof alone.
            assert_eq!(case["requirePostQuantum"], Value::Bool(false), "{name}");
            let opts = serde_json::json!({"nowIso": "2026-11-10T12:00:00Z",
                "requirePostQuantum": false})
            .to_string();
            let texts: Vec<String> = case["credentials"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c.to_string())
                .collect();
            let creds = serde_json::to_string(&texts).unwrap();
            let mut roots = serde_json::Map::new();
            for did in case["trustedRoot"].as_object().unwrap().keys() {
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
                    assert!(got.get("code").is_none(), "{name}: {got}");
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
                        "revoked": [device], "requirePostQuantum": false})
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
                        "requireAction": "write", "requirePostQuantum": false})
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
            "{\"nowIso\": \"2026-11-10T12:00:00Z\", \"requirePostQuantum\": \"no\"}",
            "{\"nowIso\": \"2026-11-10T12:00:00Z\", \"mldsaKeys\": []}",
            "{\"nowIso\": \"2026-11-10T12:00:00Z\", \"mldsaKeys\": {\"did:key:z6Mk\": \"zAbc\"}}",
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
            serde_json::json!({"ok": false, "reason": "empty chain", "leaf": null, "rootDid": null,
                "code": "malformed_delegation"})
        );
        // A depth budget is checked before anything else, and the refusal
        // names the limit reached.
        let two = serde_json::to_string(&["{}", "{}"]).unwrap();
        let deep: Value = serde_json::from_str(
            &call3(
                vouch_verify_delegated_chain,
                &two,
                "{}",
                "{\"nowIso\": \"2026-11-10T12:00:00Z\", \"maxDepth\": 0}",
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(deep["reason"], "verifier_budget_exceeded");
        assert_eq!(deep["limit"], "depth");
        for bad in ["-1", "1.5", "\"2\""] {
            let opts = format!("{{\"nowIso\": \"2026-11-10T12:00:00Z\", \"maxDepth\": {bad}}}");
            assert!(
                call3(vouch_verify_delegated_chain, &two, "{}", &opts).is_err(),
                "{bad}"
            );
        }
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
            "requirePostQuantum": false, // the vector's states have one signature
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
        // The attached state against a live pass that records it.
        let good = group["cases"][0]["credential_text"].as_str().unwrap();
        let digest = call(vouch_authority_state_digest, good).unwrap();
        let live_pass = serde_json::json!({"credentialSubject": {
            "id": "did:web:treasury.example.com",
            "authorityStateDigest": digest,
            "authorityEpoch": 5,
            "authorityStatus": "active",
            "authorityIssuer": "did:web:treasury.example.com",
        }});
        let req = |live_pass: &Value| {
            serde_json::json!({
                "trustedAuthorities": group["trusted_authorities"],
                "livePass": live_pass,
                "caller": "did:web:treasury.example.com",
                "nowIso": group["now"],
                "requirePostQuantum": false,
            })
            .to_string()
        };
        let check = |state: Option<&str>, live_pass: &Value| -> Value {
            serde_json::from_str(
                &call2(vouch_check_attached_authority_state, state, &req(live_pass)).unwrap(),
            )
            .unwrap()
        };
        assert_eq!(check(Some(good), &live_pass)["ok"], true);
        assert_eq!(check(None, &live_pass)["reason"], "authority_state_missing");
        let rogue = group["cases"][3]["credential_text"].as_str().unwrap();
        assert_eq!(
            check(Some(rogue), &live_pass)["reason"],
            "authority_issuer_untrusted"
        );
        let lone = serde_json::json!({"credentialSubject": {"authorityEpoch": 5}});
        assert_eq!(
            check(Some(good), &lone)["reason"],
            "authority_state_digest_mismatch"
        );
        let got: Value =
            serde_json::from_str(&call(vouch_live_pass_authority, &lone.to_string()).unwrap())
                .unwrap();
        assert_eq!(got, serde_json::json!({"authority": null, "problem": null}));
        let got: Value =
            serde_json::from_str(&call(vouch_live_pass_authority, &live_pass.to_string()).unwrap())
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
        let rules = |proof: &Value, key: &str, both: bool| -> Value {
            let request = serde_json::json!({
                "fn": "verifyEquivocationProof", "proof": proof, "publicKey": key,
                "requirePostQuantum": both,
            });
            let answer = call(vouch_lineage_rules, &request.to_string()).unwrap();
            serde_json::from_str::<Value>(&answer).unwrap()["ok"].clone()
        };
        for case in v["cases"].as_array().unwrap() {
            for key in [&v["agent_did"], &v["ed25519"]["public_key_b64"]] {
                // The vector's heartbeats have one signature.
                let got = rules(&case["proof"], key.as_str().unwrap(), false);
                assert_eq!(got["valid"], case["expected_valid"], "{}", case["name"]);
                assert_eq!(got["reason"], case["expected_reason"], "{}", case["name"]);
            }
        }
        let proof = &v["cases"][0]["proof"];
        let did = v["agent_did"].as_str().unwrap();
        assert_eq!(
            rules(proof, "not a key", false)["reason"],
            "proof_key_unusable"
        );
        // By default both signatures are asked for, and these have one.
        assert_eq!(rules(proof, did, true)["reason"], "post_quantum_required");
        let direct = |key: Option<&str>| -> Result<Value, String> {
            let proof = CString::new(proof.to_string()).unwrap();
            let did = CString::new(did).unwrap();
            let key = key.map(|k| CString::new(k).unwrap());
            let mut err: *mut c_char = ptr::null_mut();
            let out = vouch_verify_equivocation_proof(
                proof.as_ptr(),
                did.as_ptr(),
                key.as_ref().map_or(ptr::null(), |k| k.as_ptr()),
                &mut err,
            );
            let (p, ok) = if out.is_null() {
                (err, false)
            } else {
                (out, true)
            };
            let text = unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned();
            vouch_string_free(p);
            match ok {
                true => Ok(serde_json::from_str(&text).unwrap()),
                false => Err(text),
            }
        };
        // No ML-DSA key: the key is needed, so the proof never holds.
        let refused = serde_json::json!({"valid": false, "reason": "post_quantum_required"});
        assert_eq!(direct(None).unwrap(), refused);
        // A usable ML-DSA key does not stand in for the missing second proofs.
        let pair = vouch_core::pq::MlDsaKeyPair::generate(vouch_core::pq::MlDsaLevel::L44).unwrap();
        let key = vouch_core::multikey::encode_mldsa_public(&pair.public_key()).unwrap();
        assert_eq!(direct(Some(&key)).unwrap(), refused);
        // A key that is not an ML-DSA Multikey is an error, never a yes.
        assert!(direct(Some("z6MkNotAnMlDsaKey"))
            .unwrap_err()
            .contains("mldsaPublicKey"));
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
        // The vector's lease carries the Ed25519 proof alone: the opt-out.
        let classical = Some(r#"{"requirePostQuantum": false}"#.to_string());
        assert_eq!(
            crate::robotics_verify_lease(
                expired.clone(),
                key.clone(),
                None,
                None,
                Some(robot_did.clone()),
                robot_did.clone(),
                classical.clone()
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
            robot_did.clone(),
            classical.clone()
        )
        .is_err());
        assert_ne!(
            crate::robotics_verify_lease(
                expired,
                key,
                Some("2026-01-01T00:30:00Z".into()),
                None,
                Some(robot_did.clone()),
                robot_did.clone(),
                classical.clone()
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
            let pq = CString::new(r#"{"requirePostQuantum": false}"#).unwrap();
            let mut err: *mut c_char = ptr::null_mut();
            let out = vouch_robotics_authorize_access(
                p.as_ptr(),
                o.as_ptr(),
                r.as_ptr(),
                pq.as_ptr(),
                &mut err,
            );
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
/// {"credential", "now", "clockSkewSeconds", "publicKey", "mldsaPublicKey",
/// "trustedKeys", "resolvedKeys", "mldsaKeys", "documents", "didLogs",
/// "didLogsB64", "seenVersionIds", "limits", "logNow", "trustedRoot",
/// "requirePostQuantum", "expectedResource", "checkStatus", "statusLists",
/// "maxDepth", "maxReplayWindowSeconds", "allowedIssuers"}. Returns JSON
/// {"valid", "reason", "passport", "replay": {"key", "expiresAt",
/// "singleUse"}, "didLogVersions", "didLogErrors"}. NULL (with *err_out set)
/// on a malformed request; an error starting "missing_mldsa_key" when the
/// caller handed over the issuer's Ed25519 key for a post-quantum proof and
/// no ML-DSA-44 key is known. did:webvh logs are checked against the system
/// clock unless the request gives logNow.
#[no_mangle]
pub extern "C" fn vouch_verify_decision(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let request: serde_json::Value = json_text(&cstr_in(request_json)?)
            .and_then(|v| serde_json::from_value(v).map_err(|e| e.to_string()))
            .map_err(|e| format!("json: {e}"))?;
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
        let request: serde_json::Value = json_text(&cstr_in(request_json)?)
            .and_then(|v| serde_json::from_value(v).map_err(|e| e.to_string()))
            .map_err(|e| format!("json: {e}"))?;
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
        let request: serde_json::Value = json_text(&cstr_in(request_json)?)
            .and_then(|v| serde_json::from_value(v).map_err(|e| e.to_string()))
            .map_err(|e| format!("json: {e}"))?;
        vouch_core::decision::replay_identity_json(&request)
            .map(|v| v.to_string())
            .map_err(|e| e.to_string())
    })
}

/// Issue a Vouch Credential as the reference Signer does: request {"issuer",
/// "intent", "now", "validFrom", "validSeconds", "reputationScore",
/// "delegationChain", "parentCredential", "credentialId",
/// "credentialStatus", "verificationMethod", "ed25519Seed" (base64),
/// "postQuantum", "mldsaSecretKey", "mldsaPublicKey",
/// "slhdsa128SecretKey" (base64)}. With postQuantum the credential carries a
/// proof set: the Ed25519 proof and one proof per post-quantum key. Returns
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
        let request: serde_json::Value = json_text(&cstr_in(request_json)?)
            .and_then(|v| serde_json::from_value(v).map_err(|e| e.to_string()))
            .map_err(|e| format!("json: {e}"))?;
        f(&request)
            .map(|v| v.to_string())
            .map_err(|e| e.to_string())
    })
}

/// [`json_entry`] for a rule whose request or answer may hold a secret: every
/// copy the library made is wiped.
fn secret_json_entry(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
    f: fn(String) -> vouch_core::error::Result<serde_json::Value>,
) -> *mut c_char {
    guard_secret(err_out, move || {
        f(cstr_in(request_json)?)
            .map(vouch_core::jcs::secret_json_text)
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

/// The guard's session check (see vouch_core::live_pass).
#[no_mangle]
pub extern "C" fn vouch_guard_session_refusal(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    json_entry(
        request_json,
        err_out,
        vouch_core::live_pass::session_refusal_json,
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
        vouch_core::live_pass::authority_refusal_json,
    )
}

/// Verify a LivePass (one vitals service, or M of N): {"ok", "reason"}.
#[no_mangle]
pub extern "C" fn vouch_verify_live_pass(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    json_entry(
        request_json,
        err_out,
        vouch_core::live_pass::verify_live_pass_json,
    )
}

/// A LivePass's decayed trust at a moment, against a threshold.
#[no_mangle]
pub extern "C" fn vouch_evaluate_trust(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    json_entry(
        request_json,
        err_out,
        vouch_core::live_pass::evaluate_trust_json,
    )
}

/// Authority Freshness: {"tier", "livePassEpoch", "lastSeenEpoch",
/// "currentStatus", "liveCosignOk", "policy"} to {allow, tier, reason}.
/// "policy" ({tier: {enforceEpoch, requireLiveCosign}}) replaces the default
/// rules; without it the default rules apply. Null members are unknown.
#[no_mangle]
pub extern "C" fn vouch_evaluate_authority_freshness(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    json_entry(
        request_json,
        err_out,
        vouch_core::authority_state::freshness_json,
    )
}

/// AuthorityState rules as one JSON request {"fn", ...}:
///
/// - "build" {issuerDid, credentialId, authorityEpoch, status, validFrom,
///   validUntil, subjectDid?} to the unsigned credential;
/// - "verify" {credential (JSON text), publicKey (base64), mldsaPublicKey?
///   ("u" Multikey), requirePostQuantum?, now, clockSkewSeconds} to
///   {proofValid, timeValid, valid};
/// - "readEpoch" / "readStatus" {credential (JSON text)} to the value;
/// - "freshnessRule" {tier} to {enforceEpoch, requireLiveCosign}.
///
/// NULL (with *err_out set) with the reference's error.
#[no_mangle]
pub extern "C" fn vouch_authority_state_rules(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    json_entry(
        request_json,
        err_out,
        vouch_core::authority_state::rules_json,
    )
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
/// chain: {"parentCredential", "intent", "signerDid", "now", and the keys at
/// hand as for vouch_check_parent_grants} to the links. NULL (with *err_out
/// set) with the reference's refusal.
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

/// Check the proofs of a parent grant or grant chain with the keys at hand,
/// as signing under it does: {"parentCredential", "now", "documents"?,
/// "resolvedKeys"?, "mldsaKeys"?, "slhdsa128Keys"?} to {"refusal",
/// "unchecked": [{"did", "what", "grantDigest"}]}. Nothing is fetched.
#[no_mangle]
pub extern "C" fn vouch_check_parent_grants(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    json_entry(
        request_json,
        err_out,
        vouch_core::issuance::check_parent_grants_json,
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
/// vouch_core::attenuation::validate_chain_json): {"chain", "trustedRoot",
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

// ---------------------------------------------------------------------------
// Post-quantum keys and the proof set (the functions WASM and UniFFI export)
// ---------------------------------------------------------------------------

/// Generate an ML-DSA key pair of a level: "ML-DSA-44", "ML-DSA-65" or
/// "ML-DSA-87" (NULL is ML-DSA-44). Returns JSON {secret_b64, public_b64,
/// multikey}.
#[no_mangle]
pub extern "C" fn vouch_generate_mldsa(
    level: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    // The answer holds the secret key: written into an exact buffer, every
    // copy wiped.
    guard_secret(err_out, move || {
        use zeroize::Zeroize;
        let level = if level.is_null() {
            None
        } else {
            Some(cstr_in(level)?)
        };
        let mut kp = core::generate_mldsa(level).map_err(|e| e.to_string())?;
        let multikey = vouch_core::multikey::encode_mldsa_public(&kp.public_key);
        let mut out = serde_json::Map::new();
        out.insert(
            "secret_b64".into(),
            serde_json::Value::String(b64(&kp.secret_key)),
        );
        kp.secret_key.zeroize();
        let multikey = multikey.map_err(|e| e.to_string())?;
        out.insert(
            "public_b64".into(),
            serde_json::Value::String(b64(&kp.public_key)),
        );
        out.insert("multikey".into(), serde_json::Value::String(multikey));
        Ok(vouch_core::jcs::secret_json_text(
            serde_json::Value::Object(out),
        ))
    })
}

/// Sign raw bytes with an ML-DSA key (FIPS 204; the key's length says its
/// level). Every argument is base64; returns the signature, base64. The
/// signature carries the fixed context "vouch-raw-v1", so it never checks as
/// a credential proof; vouch_mldsa_verify checks it.
#[no_mangle]
pub extern "C" fn vouch_mldsa_sign(
    secret_b64: *const c_char,
    public_b64: *const c_char,
    message_b64: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let mut secret = unb64_secret(&cstr_in_secret(secret_b64)?)?;
        let public = unb64(&cstr_in(public_b64)?)?;
        let message = unb64(&cstr_in(message_b64)?)?;
        Ok(b64(&core::mldsa_sign(
            std::mem::take(&mut *secret),
            public,
            message,
        )
        .map_err(|e| e.to_string())?))
    })
}

/// Verify an ML-DSA signature (the key's length says its level). Every
/// argument is base64; returns "true"/"false".
#[no_mangle]
pub extern "C" fn vouch_mldsa_verify(
    public_b64: *const c_char,
    message_b64: *const c_char,
    signature_b64: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let public = unb64(&cstr_in(public_b64)?)?;
        let message = unb64(&cstr_in(message_b64)?)?;
        let signature = unb64(&cstr_in(signature_b64)?)?;
        Ok(bool_str(
            core::mldsa_verify(public, message, signature).map_err(|e| e.to_string())?,
        ))
    })
}

/// Attach the post-quantum proof set to a credential: an eddsa-jcs-2022 proof
/// and an mldsa44-jcs-2024 proof, each standing on its own. Keys are base64
/// (the 32-byte Ed25519 seed, the ML-DSA-44 secret and public keys). Returns
/// the signed credential.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn vouch_sign_dual(
    credential_json: *const c_char,
    ed25519_seed_b64: *const c_char,
    mldsa_secret_b64: *const c_char,
    mldsa_public_b64: *const c_char,
    ed25519_vm: *const c_char,
    mldsa_vm: *const c_char,
    created: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        core::sign_dual(
            cstr_in(credential_json)?,
            std::mem::take(&mut *(unb64_secret(&cstr_in_secret(ed25519_seed_b64)?)?)),
            std::mem::take(&mut *(unb64_secret(&cstr_in_secret(mldsa_secret_b64)?)?)),
            unb64(&cstr_in(mldsa_public_b64)?)?,
            cstr_in(ed25519_vm)?,
            cstr_in(mldsa_vm)?,
            cstr_in(created)?,
        )
        .map_err(|e| e.to_string())
    })
}

// ---------------------------------------------------------------------------
// AuthorityState: the two functions vouch_authority_state_rules leaves out
// ---------------------------------------------------------------------------

/// Build and sign an AuthorityState credential (eddsa-jcs-2022):
/// {"issuerDid", "credentialId", "authorityEpoch", "status", "validFrom",
/// "validUntil", "subjectDid"?, "seed" (base64), "verificationMethod",
/// "created"} to the signed credential. With "mldsaSecretKey" and
/// "mldsaPublicKey" (base64) it carries an ML-DSA proof too.
#[no_mangle]
pub extern "C" fn vouch_sign_authority_state(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        // The request carries the seed: the text and every parsed string are
        // wiped once the state is signed.
        let mut request = json_text(&cstr_in_secret(request_json)?)?;
        let out = sign_authority_state_json(&request);
        vouch_core::jcs::wipe_strings(&mut request);
        out
    })
}

/// The body of vouch_sign_authority_state (UniFFI's sign_authority_state too).
pub(crate) fn sign_authority_state_json(request: &serde_json::Value) -> Result<String, String> {
    let opts = vouch_core::authority_state::BuildAuthorityStateOptions {
        issuer_did: req_str(request, "issuerDid")?,
        credential_id: req_str(request, "credentialId")?,
        authority_epoch: req_epoch(request, "authorityEpoch")?,
        status: req_str(request, "status")?,
        valid_from: req_str(request, "validFrom")?,
        valid_until: req_str(request, "validUntil")?,
        subject_did: opt_str(request, "subjectDid")?,
    };
    let seed = unb64_secret(&zeroize::Zeroizing::new(req_str(request, "seed")?))?;
    let method = req_str(request, "verificationMethod")?;
    let created = req_str(request, "created")?;
    let mldsa = vouch_core::hybrid::record_signer(request, true).map_err(|e| e.to_string())?;
    vouch_core::authority_state::sign_authority_state_with(
        &opts,
        &seed,
        &method,
        mldsa.as_ref(),
        &created,
    )
    .map(|v| v.to_string())
    .map_err(|e| e.to_string())
}

/// Why a live pass's authority fields (all four or none) are not well formed,
/// given its credentialSubject: {"problem"} (null when they are).
#[no_mangle]
pub extern "C" fn vouch_live_pass_authority_problem(
    subject_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let subject: serde_json::Value = json_text(&cstr_in(subject_json)?)
            .and_then(|v| serde_json::from_value(v).map_err(|e| e.to_string()))
            .map_err(|e| format!("json: {e}"))?;
        Ok(serde_json::json!({
            "problem": vouch_core::authority_state::live_pass_authority_problem(&subject)
        })
        .to_string())
    })
}

// ---------------------------------------------------------------------------
// Reasoned actions and the event-triggered intent recheck
// ---------------------------------------------------------------------------

/// The reasoned-action rules as one JSON request {"fn", ...}, the same
/// functions WASM exports as reasoning*:
///
/// - "artifactDigest" {artifact} to {digest};
/// - "evidenceAnchor" {claim, reference, evidence?, evidenceHash?,
///   anchorType} to the anchor;
/// - "buildJustification" {intent, anchors, commitmentLevel?} to the
///   justification;
/// - "justificationDigest" {justification} to {digest};
/// - "buildEscrowReceipt" {escrowSeed (base64), escrowDid,
///   escrowVerificationMethod, agentDid, committedDigest, depositedAt,
///   credentialId, mldsaSecretKey?, mldsaPublicKey?, postQuantum?} to the
///   signed receipt;
/// - "verifyEscrowReceipt" {receipt, escrowPublicKey (base64),
///   escrowMldsaPublicKey?, requirePostQuantum?} to {valid, subject};
/// - every builder with a seed signs post-quantum by default: it needs the
///   signer's "mldsaSecretKey" and "mldsaPublicKey" (standard base64, both
///   or neither) and adds the ML-DSA proof beside the Ed25519 one;
///   "postQuantum": false signs with the Ed25519 key alone;
/// - every check needs the ML-DSA proofs by default: "mldsaPublicKey" and
///   "escrowMldsaPublicKey" are the agent's and the escrow's ML-DSA keys
///   (Multikey, "u" base64url), and a record whose ML-DSA key is given always
///   needs its proof; "requirePostQuantum": false accepts a record with the
///   Ed25519 proof alone from a signer whose ML-DSA key is not given;
/// - "signReasonedAction" {seed (base64), issuerDid, verificationMethod,
///   intent, justification, validFrom, credentialId, includeReasoning?,
///   sealedAt?, escrowReceipt?, mldsaSecretKey?, mldsaPublicKey?,
///   postQuantum?} to the credential (the justification's "intent" must be
///   this intent, else an error whose message names
///   "justification_intent_mismatch");
/// - "checkReasonedAction" {credential, publicKey (base64), escrowPublicKey?,
///   requireEscrow, now?, clockSkewSeconds?, mldsaPublicKey?,
///   escrowMldsaPublicKey?, requirePostQuantum?} to {reason} (null when it
///   verifies; with "now" the seal times are also checked against it);
/// - "pulseWindow" {lastPulse, intervalSeconds, execTime} to {inWindow,
///   inGap, secondsIntoWindow};
/// - "defaultRequirement" {tier} to {requireFreshSeal, maxAgeSeconds};
/// - "verifyIntentFreshness" {credential, tier, lastPulse} to {reason};
/// - "recheckIntentFreshness" {credential, tier, lastPulse, now,
///   clockSkewSeconds, escrowPublicKey?, escrowMldsaPublicKey?,
///   requirePostQuantum?} to {reason};
/// - "resealIntent" {seed, issuerDid, verificationMethod, intent, anchors,
///   commitmentLevel?, now, credentialId, includeReasoning?,
///   mldsaSecretKey?, mldsaPublicKey?, postQuantum?} to the credential.
///
/// NULL (with *err_out set) on a malformed request.
#[no_mangle]
pub extern "C" fn vouch_reasoning_rules(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard_secret(err_out, move || {
        // The request may hold a seed: the core wipes its text and parsed
        // strings. It is read as deep as the reference canonicalizes.
        let text = cstr_in(request_json)?;
        let deep = vouch_core::jcs::needs_deep_stack(&text);
        vouch_core::jcs::on_deep_stack(deep, || {
            vouch_core::reasoning_json::rules_json_text(text)
                .map(vouch_core::jcs::secret_json_text)
                .map_err(|e| e.to_string())
        })
    })
}

fn req_str(request: &serde_json::Value, name: &str) -> Result<String, String> {
    request
        .get(name)
        .and_then(serde_json::Value::as_str)
        .map(String::from)
        .ok_or_else(|| format!("{name} must be a string"))
}

fn opt_str(request: &serde_json::Value, name: &str) -> Result<Option<String>, String> {
    match request.get(name) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("{name} must be a string")),
    }
}

/// A whole number, given as a JSON integer (never a float, string or bool).
fn req_int(request: &serde_json::Value, name: &str) -> Result<i64, String> {
    request
        .get(name)
        .and_then(serde_json::Value::as_i64)
        .ok_or_else(|| format!("{name} must be a whole number"))
}

fn req_epoch(request: &serde_json::Value, name: &str) -> Result<i64, String> {
    let epoch = req_int(request, name)?;
    if !(0..=vouch_core::authority_state::MAX_AUTHORITY_EPOCH).contains(&epoch) {
        return Err(format!("{name} must be a whole number from 0 to 2^53-1"));
    }
    Ok(epoch)
}

/// The status list rules for a host that fetches and caches lists itself
/// (vouch_core::status_list::rules_json): {"op": "keysNeeded" | "validate" |
/// "bit" | "decode", ...} to that rule's JSON answer.
#[no_mangle]
pub extern "C" fn vouch_status_list_rules(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    json_entry(request_json, err_out, vouch_core::status_list::rules_json)
}

/// Data Integrity proofs and key formats (vouch_core::proof_json::rules_json):
/// {"op": "hashData" | "legacyDigest" | "contentDigest" | "prepare" | "attach"
/// | "verify" | "verifySet" | "proofSuites" | "decodeProofValue" |
/// "multikeyDecode" | "multikeyEncode" | "ed25519KeyProblem" |
/// "ed25519SignatureProblem" | "ed25519Verify" | "mldsaKeysMatch" |
/// "mldsaPublicFromSecret" | "pairedMethods" | "keyFrom" | "documentKey" |
/// "documentPublishes", ...} to that rule's JSON answer (bytes in standard
/// base64). A refusal is NULL with *err_out set to the reference's words; a key
/// or signature the strict Ed25519 rules refuse starts "Ed25519 public key "
/// or "Ed25519 signature ". A request may carry an ML-DSA-44 secret
/// key: the core wipes its copy.
#[no_mangle]
pub extern "C" fn vouch_proof_rules(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    // The answer may hold a secret (a decoded secret key, a recovered seed).
    guard_secret(err_out, move || {
        let text = cstr_in(request_json)?;
        let deep = vouch_core::jcs::needs_deep_stack(&text);
        vouch_core::jcs::on_deep_stack(deep, || {
            vouch_core::proof_json::rules_json_text(text)
                .map(vouch_core::jcs::secret_json_text)
                .map_err(|e| e.to_string())
        })
    })
}

/// The protocol time rules (vouch_core::time_json::rules_json): {"op":
/// "parse" | "isTime" | "window" | "checkSkew" | "compare" | "format", ...},
/// refusals with the reference's text.
#[no_mangle]
pub extern "C" fn vouch_time_rules(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    json_entry(request_json, err_out, vouch_core::time_json::rules_json)
}

/// The root of trust rules (vouch_core::root_of_trust::rules_json): {"op":
/// "verifyChain" | "verifyRobotChain" | "build", ...}. A chain walk answers
/// {"ask": ...} until the host has given every key, revocation answer and
/// action verdict the walk needs, then {"result": ...}.
#[no_mangle]
pub extern "C" fn vouch_root_of_trust_rules(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let text = cstr_in(request_json)?;
        vouch_core::jcs::on_deep_stack(vouch_core::jcs::needs_deep_stack(&text), || {
            vouch_core::root_of_trust::rules_json_text(&text)
                .map(|v| v.to_string())
                .map_err(|e| e.to_string())
        })
    })
}

/// The recovery rules (vouch_core::recovery_json::rules_json_text): {"op":
/// "splitSecret" | "combineShares" | "splitIdentity" | "recoverIdentity",
/// ...}. The request carries secrets: the core wipes its copy.
#[no_mangle]
pub extern "C" fn vouch_recovery_rules(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    // The answer may hold a secret (a decoded secret key, a recovered seed).
    guard_secret(err_out, move || {
        vouch_core::recovery_json::rules_json_text(cstr_in(request_json)?)
            .map(vouch_core::jcs::secret_json_text)
            .map_err(|e| e.to_string())
    })
}

/// Every robotics facade through one entry point
/// (vouch_core::robotics_call): `name` is the facade (for example
/// "verify_robot_identity"), `request_json` holds its arguments in camelCase
/// (bytes as standard base64, JSON arguments as JSON values, an optional
/// `now`; the host clock otherwise). Answers in JSON text.
#[no_mangle]
pub extern "C" fn vouch_robotics_call(
    name: *const c_char,
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let name = cstr_in(name)?;
        let mut request = cstr_in(request_json)?;
        let out = vouch_core::robotics_call::call(&name, &request, &crate::host_now_iso());
        // The request may carry a seed: wipe this copy.
        zeroize::Zeroize::zeroize(&mut request);
        out.map_err(|e| e.to_string())
    })
}

/// [`vouch_robotics_call`] with the host's limits for the log and history
/// facades (the black-box, safety and perception log checks, the fork check
/// and their segment entry points): `max_input_bytes` and `max_items`, from
/// the operator's policy (vouch-policy.json `robotics`). 0 keeps the default
/// (64 MiB and 1,000,000 items). Above the hard ceiling (1 GiB and
/// 50,000,000 items) the call is refused; a longer log is checked in
/// segments (`verify_log_segment`, `check_no_fork_segment`).
#[no_mangle]
pub extern "C" fn vouch_robotics_call_limited(
    name: *const c_char,
    request_json: *const c_char,
    max_input_bytes: u64,
    max_items: u64,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let name = cstr_in(name)?;
        let mut request = cstr_in(request_json)?;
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
            vouch_core::robotics_call::call_limited(&name, &request, &crate::host_now_iso(), limits)
        });
        // The request may carry a seed: wipe this copy.
        zeroize::Zeroize::zeroize(&mut request);
        out.map_err(|e| e.to_string())
    })
}

/// The policy rules (vouch_core::policy::rules_json), one JSON request with
/// the rule's name in "fn":
///
/// - "load" {"textB64" (the file's bytes) | "document", "source",
///   "replayStoreEnv"?} to {"policy" (defaults filled in), "text", "errors"};
/// - "allow" {"document", "did", "entry"} to {"document"} or {"errors"};
/// - "check" {"policy" (its text), "did", "action", "target", "resource",
///   "chain"?} to {"allow", "reason", "ruleId", "tier"};
/// - "bodyProofs" {"body" (a JSON body's text)} to {"proofs", "rest"} or
///   {"problem"}.
///
/// NULL (with *err_out set) on a request it cannot read. A caller treats that
/// as a refusal.
#[no_mangle]
pub extern "C" fn vouch_policy_rules(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    json_entry(request_json, err_out, vouch_core::policy::rules_json)
}

/// The guard rules (vouch_core::guard::rules_json), one JSON request with the
/// rule's name in "fn":
///
/// - "start" {"policy" (its text), "revokedList"} to {"errors"}: run once,
///   when a guard is made;
/// - "reasons" {} to {"reasons", "details"}: every fixed text a refusal uses;
/// - "toolCall" {"params", "resource"?, "amount"?, "schemaDefaults"?} to
///   {"credential", "call", "arguments"}: an MCP tools/call, read;
/// - "step" {"policy", "credential", "call", "now", "revokedList", "can",
///   "answers"} to one round of a decision: {"next": "fetch", "fetch"},
///   {"next": "mark", "replay", "ifFirst", "ifUsed", "ifFailed"} or
///   {"next": "done", "decision"}.
///
/// The call may run only when a decision says "allowed": true. NULL (with
/// *err_out set) on a request it cannot read. A caller treats that as a
/// refusal.
#[no_mangle]
pub extern "C" fn vouch_guard_rules(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    json_entry(request_json, err_out, vouch_core::guard::rules_json)
}

/// The accountability rules
/// (vouch_core::accountability_json::rules_json_text), one JSON request with
/// the rule's name in "fn":
///
/// - the audit trail: "trailAppend", "trailRead", "signedHead",
///   "signedExport", "verifyExport", "buildOversight", "verifyOversight";
/// - the public log: "entryDigest", "logRoot", "inclusionProof",
///   "consistencyProof", "signTreeHead", "verifyTreeHead", "checkInclusion",
///   "checkConsistency", "merkleTree", "verifyMerkleProof";
/// - outcomes: "commitOutcome", "verifyCommitment", "attestOutcome",
///   "verifyAttestation", "timestampAnchor", "accountabilityPointer";
/// - "recorderLine", "history" and "historyTable".
///
/// It reads no file, clock or network. The library wipes its copy of the
/// request, which may hold a seed. NULL (with *err_out set) on a request it
/// cannot read. A caller treats that as a no.
#[no_mangle]
pub extern "C" fn vouch_accountability_rules(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    secret_json_entry(
        request_json,
        err_out,
        vouch_core::accountability_json::rules_json_text,
    )
}

/// The audit trail's file (vouch_core::trail_file::rules_json_text): {"fn": "open" |
/// "append" | "read" | "truncateTornTail", ...}. This is the one function of
/// the library that opens a file. NULL (with *err_out set) means nothing was
/// written.
#[no_mangle]
pub extern "C" fn vouch_trail_file(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    secret_json_entry(
        request_json,
        err_out,
        vouch_core::trail_file::rules_json_text,
    )
}

/// Where a guard records its decisions, and the writing
/// (vouch_core::guard_audit::rules_json): {"fn": "place" | "entry" | "start"
/// | "record", ...}. "start" says where the trail is and checks it can be
/// written; "record" writes one entry for one decision, with the same locks
/// as every other trail writer.
#[no_mangle]
pub extern "C" fn vouch_guard_audit(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    json_entry(request_json, err_out, vouch_core::guard_audit::rules_json)
}

/// A server's revoked list on disk (vouch_core::revoked_file::rules_json_text):
/// {"fn": "revoke" | "unrevoke" | "revoked", ...}. It takes the same locks as
/// `vouch revoke`, and puts the new list in place in one step. A refusal is
/// an answer: {"error": text}.
#[no_mangle]
pub extern "C" fn vouch_revoked_list_file(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    json_entry(request_json, err_out, vouch_core::revoked_file::rules_json)
}

/// The identity rules (vouch_core::identity::rules_json), one JSON request
/// with the rule's name in "fn":
///
/// - keys and the saved file: "create", "load", "addKey", "publicKey",
/// "fileName", "openFile", "sealFile", "readKeyFile", "writeKeyFile",
/// "agentLine";
/// - signing: "sign", "prepare", "attach", "operatorGrant";
/// - verifying: "verifyStep", asked again until its "next" is "done";
/// - calls: "readListing", "toolCall", "functionCall";
/// - fetching: "fetchUrl", "addresses", "httpAnswer", "fetched",
/// "sidecarRequest", "nearbyAddresses".
///
/// It reads no file, clock or network. The request and the answer may hold
/// keys: the library wipes its copies, and vouch_string_free wipes the
/// answer. NULL (with *err_out set) on a request it cannot read. A caller
/// treats that as a no.
#[no_mangle]
pub extern "C" fn vouch_identity_rules(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    secret_json_entry(request_json, err_out, vouch_core::identity::rules_json_text)
}

/// The saved identity on this machine (vouch_core::identity_store), one JSON
/// request with the rule's name in "fn": "load" ({"did"?}), "save" ({"keys",
/// "passphrase"?, "plain"?, "keyDir"?}), "grant" ({"did"}) and "sidecarToken". Each takes "env", a map
/// of the variables it reads (VOUCH_KEY, VOUCH_DID, VOUCH_DIR,
/// VOUCH_KEY_PASSPHRASE, VOUCH_GRANT, VOUCH_VAULT, PATH, HOME), or reads this process's.
///
/// A save with no passphrase (and no "plain": true) makes a random lock and
/// keeps it in the OS vault (macOS Keychain, Windows DPAPI, systemd-creds or
/// the Secret Service), else locks it with VOUCH_KEY_PASSPHRASE, else refuses.
/// "vaultPut" ({"did"}), "vaultGet" ({"did", "params"}) and "vaultForget"
/// ({"params"}) reach that vault for a host that seals the file itself.
///
/// This one reads and writes files. It answers {"keys": K}, {"location":
/// text}, {"parentCredential": x} or {"refusal": text}. The request and the
/// answer may hold keys: the library wipes its copies, and vouch_string_free
/// wipes the answer. NULL (with *err_out set) on a request it cannot read.
#[no_mangle]
pub extern "C" fn vouch_identity_store(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    secret_json_entry(
        request_json,
        err_out,
        vouch_core::identity_store::rules_json_text,
    )
}

/// The rules of every limit (vouch_core::limits::rules_json), one JSON
/// request with the rule's name in "fn":
///
/// - "limits.reasons": every fixed reason, asked for when an object is made;
/// - budgets: "budget.build", "budget.mandate", "budget.payeeKey",
/// "budget.spend", "budget.check", "budget.record", "budget.reset";
/// - the call rate of a grant: "rate.take";
/// - the file store of the limits: "limits.fileRead", "limits.fileSwap",
/// "limits.fileCreate", and "limits.windowsCheck" for a package that cannot
/// ask Windows itself;
/// - the governor of a task: "governor.request", "governor.levels",
/// "governor.compile", "governor.prepareCall", "governor.task",
/// "governor.epoch", "governor.record", "governor.verifyRecord";
/// - reputation: "reputation.receipt", "reputation.dispute",
/// "reputation.resolution", "reputation.snapshot", "reputation.proof",
/// "reputation.pointer", "reputation.admit", "reputation.score",
/// "reputation.evaluate", "reputation.verify", "reputation.standing",
/// "grade.step", "grade.badge";
/// - pacing: "pacing.<module>.<name>".
///
/// A rule that keeps a total answers {"next": "read" | "swap" | "done",
/// ...}: the host's store reads and swaps, and the rule does the sums. It
/// reads no store, clock or network (the "limits.file*" rules read and write
/// the one file the caller names). The library wipes its copy of the
/// request, which may hold a secret. NULL (with *err_out set) on a request
/// it cannot read. A caller treats that as a no.
#[no_mangle]
pub extern "C" fn vouch_limits_rules(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    secret_json_entry(request_json, err_out, vouch_core::limits::rules_json_text)
}

/// The job card rules (vouch_core::job::rules_json), one JSON request with
/// the rule's name in "fn": "job.validate", "job.issue", "job.callResource",
/// "job.check", "job.takeStep", "job.answer", "job.vitalsKeys", the counter on disk
/// ("job.storeOpen", "job.storeTake", "job.storeFree", "job.storeStop",
/// "job.storeRead", "job.storeApprove") and the owner's approval
/// ("approval.build", "approval.verify"). Returns the answer as JSON text;
/// free it with vouch_string_free.
#[no_mangle]
pub extern "C" fn vouch_job_rules(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    secret_json_entry(request_json, err_out, vouch_core::job::rules_json_text)
}

/// The media rules (vouch_core::media_rules::rules_json), one JSON request
/// with the rule's name in "fn":
///
/// - the record beside a file: "recordSign", "recordFinish", "recordStep",
/// "suggestClaim", "chain", "badge";
/// - an identity in a C2PA manifest: "identityBind", "manifest",
/// "selfCheck", "c2paStep";
/// - "covenant" and "covenantCheck";
/// - what made an output: "provenanceSign", "provenanceVerify",
/// "contextRoot", "outputDigest", "replayCheck";
/// - who wrote a line: "attributionObserve", "attributionRecord",
/// "attributionFinalize", "attributionVerify", "attributionBlame".
///
/// It opens no file and no connection. The library wipes its copy of the
/// request, which may hold a seed. NULL (with *err_out set) on a request it
/// cannot read. A caller treats that as a no.
#[no_mangle]
pub extern "C" fn vouch_media_rules(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    secret_json_entry(
        request_json,
        err_out,
        vouch_core::media_rules::rules_json_text,
    )
}

/// The transport rules (vouch_core::transport_rules::rules_json), one JSON
/// request with the rule's name in "fn": "envelopeSeal", "envelopeOpen",
/// "routeBuild", "routeFinish", "routeVerify", "routeAccept",
/// "routeAnnounce", "routeFloor", "fingerprint", "address" and "inbox".
///
/// It connects to nothing. The library wipes its copy of the request, which
/// may hold a seed. NULL (with *err_out set) on a request it cannot read. A
/// caller treats that as a no.
#[no_mangle]
pub extern "C" fn vouch_transport_rules(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    secret_json_entry(
        request_json,
        err_out,
        vouch_core::transport_rules::rules_json_text,
    )
}

/// The tool rules (vouch_core::tool_rules::rules_json), one JSON request
/// with the rule's name in "fn": "toolSign", "toolCheck", "toolDigest",
/// "trifecta", "integrationChallenge", "integrationAnswer",
/// "integrationVerify", "integrationBlock", "commitCheck", "kernelRules",
/// "kernelNarrower", "kernelChainBreaker" and "scanText".
///
/// "kernelRules" compiles a grant's kernel scope. Its entries may carry
/// breaker labels ("private_data", "untrusted_input", "exfiltration"), and
/// an optional "chainBreaker": true says another grant of the same chain
/// uses them, which makes the checks stricter and leaves the rule set as it
/// is. "kernelChainBreaker" with "grants" (each grant's JSON text) gives
/// that flag for a whole chain.
///
/// The library wipes its copy of the request, which may hold a seed or a
/// text with a key in it. NULL (with *err_out set) on a request it cannot
/// read. A caller treats that as a no.
#[no_mangle]
pub extern "C" fn vouch_tool_rules(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    secret_json_entry(
        request_json,
        err_out,
        vouch_core::tool_rules::rules_json_text,
    )
}

/// The guard for a robot's tools (vouch_core::robot_tools::rules_json), one
/// JSON request with the rule's name in "fn":
///
/// - "start" (once, when a guard is made) and "check" (every standing check
///   on one function call: stops, heartbeat, the signed grant, revocation,
///   the work area and the physical limits);
/// - a person's approval: "approvalRequest" and "approval";
/// - the last check before the robot moves: "sameAsLast", "gate", "repeat",
///   "allowed" and "refusal";
/// - the record: "record" and "signedRecord";
/// - "motorCheck" (a motor command against a signed order), "peerMessage"
///   and "readPeer" (signed messages between robots).
///
/// The host keeps the guard's state and reads its own sensors; every
/// decision and refusal sentence comes from here. The library wipes its copy
/// of the request, which holds the robot's seed. NULL (with *err_out set) on
/// a request it cannot read. A caller treats that as a refusal.
#[no_mangle]
pub extern "C" fn vouch_robot_tools_rules(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    secret_json_entry(
        request_json,
        err_out,
        vouch_core::robot_tools::rules_json_text,
    )
}

/// The media rules that read a whole file or sound
/// (vouch_core::media_rules::bytes_json): a small JSON request, and the raw
/// bytes beside it. "fn" is "fileDigest", "pixelDigest", "manifestStore",
/// "watermarkEmbed" or "watermarkDetect".
///
/// `data` points to `data_len` bytes (NULL only when that is 0).
/// "watermarkEmbed" writes the marked sound over them, the same number of
/// bytes, and only when the call succeeds. No other rule changes them.
///
/// NULL (with *err_out set) on a request it cannot read. A caller treats
/// that as a no.
#[no_mangle]
pub extern "C" fn vouch_media_bytes(
    request_json: *const c_char,
    data: *mut u8,
    data_len: usize,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        let request = cstr_in(request_json)?;
        let bytes = bytes_in(data, data_len)?;
        let (answer, marked) =
            vouch_core::media_rules::bytes_json_text(&request, bytes).map_err(|e| e.to_string())?;
        if let Some(marked) = marked {
            bytes_over(data, data_len, &marked)?;
        }
        Ok(answer.to_string())
    })
}

/// The heartbeat rules (vouch_core::heartbeat::rules_json), one JSON request
/// with the rule's name in "fn":
///
/// - the agent: "agentStart", then "agentStep" for each event;
/// - the vitals service: "vitalsStart", then "vitalsStep" until its "next"
/// is "done", "route" and "journal";
/// - "quorum", "canary", "digest" and "receipt".
///
/// It reads no file, clock or network, and no secret goes through it: a
/// canary's secret comes from vouch_canary_secret, and the host signs. A
/// step gives back the new state, and the host keeps it only once signing
/// and saving have worked. NULL (with *err_out set) on a request it cannot
/// read. A caller treats that as a no.
#[no_mangle]
pub extern "C" fn vouch_heartbeat_rules(
    request_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    json_entry(request_json, err_out, vouch_core::heartbeat::rules_json)
}

/// A new canary secret, as text. It comes in the library's own memory, so a
/// language whose text cannot be wiped need not copy it. vouch_string_free
/// wipes it. NULL (with *err_out set) when there are no random bytes to be had.
#[no_mangle]
pub extern "C" fn vouch_canary_secret(err_out: *mut *mut c_char) -> *mut c_char {
    guard_secret(err_out, || {
        vouch_core::canary::new_secret()
            .map(|secret| secret.to_string())
            .map_err(|e| e.to_string())
    })
}

/// The commitment to a canary secret from vouch_canary_secret. The library
/// wipes its own copy of the secret.
#[no_mangle]
pub extern "C" fn vouch_canary_commitment(
    secret: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    guard(err_out, move || {
        vouch_core::canary::commitment(&cstr_in_secret(secret)?).map_err(|e| e.to_string())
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

    /// Whole numbers in a signed document (test-vectors/exact-numbers): the
    /// C ABI and the UniFFI bindings refuse one outside the 64-bit range,
    /// signing and verifying, with one message.
    #[test]
    fn a_signed_document_holds_only_exact_whole_numbers() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-vectors/exact-numbers/vector.json"
        );
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let text = |name: &str| v[name].as_str().unwrap().to_string();
        let (key, seed, method) = (
            text("publicKeyB64"),
            text("seedB64"),
            text("verificationMethod"),
        );
        let now = "2026-12-24T00:00:00Z";
        for case in v["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let document = case["document"].as_str().unwrap();
            let unsigned = case["unsigned"].as_str().unwrap();
            let raw = |b64: &str| unb64(b64).unwrap();
            let verified = [
                call(
                    vouch_proof_rules,
                    &format!(r#"{{"op":"verify","publicKey":"{key}","document":{document}}}"#),
                )
                .map(|a| a == r#"{"valid":true}"#),
                core::proof_rules(format!(
                    r#"{{"op":"verify","publicKey":"{key}","document":{document}}}"#
                ))
                .map(|a| a == r#"{"valid":true}"#)
                .map_err(|e| e.to_string()),
                core::verify_proof(document.into(), raw(&key)).map_err(|e| e.to_string()),
            ];
            let prepare = format!(
                r#"{{"op":"prepare","created":"{now}","verificationMethod":"{method}","document":{unsigned}}}"#
            );
            let built = [
                call(vouch_proof_rules, &prepare),
                core::proof_rules(prepare.clone()).map_err(|e| e.to_string()),
                core::sign(unsigned.into(), raw(&seed), method.clone(), now.into())
                    .map_err(|e| e.to_string()),
                core::build_proof(unsigned.into(), raw(&seed), method.clone(), now.into())
                    .map_err(|e| e.to_string()),
            ];
            if case["accepted"] == true {
                assert!(
                    verified.iter().all(|a| a == &Ok(true)),
                    "{name}: {verified:?}"
                );
                assert!(built.iter().all(Result::is_ok), "{name}: {built:?}");
                continue;
            }
            let message = case["message"].as_str().unwrap();
            for answer in verified {
                assert!(answer.unwrap_err().ends_with(message), "{name}");
            }
            for answer in built {
                match answer {
                    Ok(_) => assert!(case.get("proofOnly").is_some(), "{name}"),
                    Err(e) => assert!(e.ends_with(message), "{name}: {e}"),
                }
            }
        }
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
        // The credential carries the Ed25519 proof alone: the default
        // refuses it, and the opt-out takes it.
        let mut decision = serde_json::json!({
            "credential": serde_json::from_str::<serde_json::Value>(&cred).unwrap(),
            "now": "2026-05-01T12:01:00Z",
        });
        let refused: serde_json::Value =
            serde_json::from_str(&call(vouch_verify_decision, &decision.to_string()).unwrap())
                .unwrap();
        assert_eq!(refused["valid"], false);
        assert_eq!(refused["reason"], "a post-quantum proof is required");
        decision["requirePostQuantum"] = serde_json::json!(false);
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
        // SLH-DSA-SHA2-128s: generate, sign, verify, and a changed message.
        let made: serde_json::Value =
            serde_json::from_str(&call(vouch_slhdsa128_generate, "{}").unwrap()).unwrap();
        let again: serde_json::Value = serde_json::from_str(
            &call(
                vouch_slhdsa128_public_key,
                &serde_json::json!({"secretKey": made["secretKey"]}).to_string(),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(again["publicKeyMultibase"], made["publicKeyMultibase"]);
        let signed: serde_json::Value = serde_json::from_str(
            &call(
                vouch_slhdsa128_sign,
                &serde_json::json!({"secretKey": made["secretKey"], "message": "aGVsbG8="})
                    .to_string(),
            )
            .unwrap(),
        )
        .unwrap();
        let check = |message: &str| -> serde_json::Value {
            serde_json::from_str(
                &call(
                    vouch_slhdsa128_verify,
                    &serde_json::json!({"publicKey": made["publicKey"], "message": message,
                        "signature": signed["signature"]})
                    .to_string(),
                )
                .unwrap(),
            )
            .unwrap()
        };
        assert_eq!(check("aGVsbG8=")["valid"], true);
        assert_eq!(check("aGVsbHA=")["valid"], false);
        assert!(call(vouch_verify_decision, "{\"now\": 1}").is_err());
        assert!(call(vouch_issue_credential, "not json").is_err());
    }

    #[test]
    fn json_naming_a_member_twice_is_refused_at_every_entry() {
        let chain = r#"{"chain": [{"issuer":"did:web:r","subject":"did:web:a",
            "intent":{"action":"delete","action":"read"}}], "nowIso": "2026-04-26T10:00:00Z"}"#;
        let verdict: serde_json::Value =
            serde_json::from_str(&call(vouch_validate_delegation_chain, chain).unwrap()).unwrap();
        assert_eq!(verdict["code"], "malformed_delegation", "{verdict}");
        let twice = r#"{"credential": {"issuer": "did:web:a", "issuer": "did:web:b"},
            "now": "2026-04-26T10:00:00Z", "now": "2026-04-26T10:00:00Z"}"#;
        for f in [
            vouch_verify_decision as extern "C" fn(*const c_char, *mut *mut c_char) -> *mut c_char,
            vouch_verify_credential_request,
            vouch_verify_with_did_webvh_log,
            vouch_verify_did_webvh_log,
        ] {
            let e = call(f, twice).unwrap_err();
            assert!(e.contains("duplicate"), "{e}");
        }
    }

    #[test]
    fn a_status_list_check_takes_required_suites() {
        let answer: serde_json::Value = serde_json::from_str(
            &call(
                vouch_status_list_rules,
                r#"{"op": "validate", "list": {}, "issuer": "did:web:a",
                    "now": "2026-04-26T10:00:00Z", "requireSuites": ["slhdsa128-jcs-2024"]}"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(answer["ok"], false);
        assert!(call(
            vouch_status_list_rules,
            r#"{"op": "validate", "list": {}, "issuer": "did:web:a",
                "now": "2026-04-26T10:00:00Z", "requireSuites": ["rsa"]}"#,
        )
        .is_err());
    }
}

#[cfg(test)]
mod wave4_abi_tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};

    fn take(out: *mut c_char, err: *mut c_char) -> Result<String, String> {
        if out.is_null() {
            let msg = unsafe { CStr::from_ptr(err) }.to_str().unwrap().to_string();
            vouch_string_free(err);
            return Err(msg);
        }
        let s = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_string();
        vouch_string_free(out);
        Ok(s)
    }

    fn c(s: &str) -> CString {
        CString::new(s).unwrap()
    }

    fn one(
        f: extern "C" fn(*const c_char, *mut *mut c_char) -> *mut c_char,
        arg: &str,
    ) -> Result<String, String> {
        let arg = c(arg);
        let mut err: *mut c_char = ptr::null_mut();
        let out = f(arg.as_ptr(), &mut err);
        take(out, err)
    }

    fn three(
        f: extern "C" fn(
            *const c_char,
            *const c_char,
            *const c_char,
            *mut *mut c_char,
        ) -> *mut c_char,
        a: &str,
        b: &str,
        d: &str,
    ) -> Result<String, String> {
        let (a, b, d) = (c(a), c(b), c(d));
        let mut err: *mut c_char = ptr::null_mut();
        let out = f(a.as_ptr(), b.as_ptr(), d.as_ptr(), &mut err);
        take(out, err)
    }

    fn json(s: &str) -> serde_json::Value {
        serde_json::from_str(s).unwrap()
    }

    fn keys() -> (serde_json::Value, serde_json::Value) {
        let mut err: *mut c_char = ptr::null_mut();
        let ed = json(&take(vouch_generate_ed25519(&mut err), err).unwrap());
        let mut err: *mut c_char = ptr::null_mut();
        let ml = json(&take(vouch_generate_mldsa(ptr::null(), &mut err), err).unwrap());
        (ed, ml)
    }

    #[test]
    fn mldsa_keys_sign_and_verify() {
        let (_, ml) = keys();
        let secret = ml["secret_b64"].as_str().unwrap();
        let public = ml["public_b64"].as_str().unwrap();
        // ML-DSA Multikeys are written in base64url, as in the W3C draft.
        assert!(ml["multikey"].as_str().unwrap().starts_with('u'));
        let message = STANDARD.encode(b"hello");
        let sig = three(vouch_mldsa_sign, secret, public, &message).unwrap();
        assert_eq!(
            three(vouch_mldsa_verify, public, &message, &sig).unwrap(),
            "true"
        );
        let other = STANDARD.encode(b"hellp");
        assert_eq!(
            three(vouch_mldsa_verify, public, &other, &sig).unwrap(),
            "false"
        );
        let mut bad = STANDARD.decode(&sig).unwrap();
        bad[0] ^= 1;
        assert_eq!(
            three(vouch_mldsa_verify, public, &message, &STANDARD.encode(bad)).unwrap(),
            "false"
        );
        // A secret key that is not this public key's is refused before signing.
        let (_, other_ml) = keys();
        assert!(three(
            vouch_mldsa_sign,
            other_ml["secret_b64"].as_str().unwrap(),
            public,
            &message
        )
        .is_err());
        assert!(three(vouch_mldsa_sign, "not base64!", public, &message).is_err());
    }

    #[test]
    fn sign_dual_gives_a_proof_set_that_verifies() {
        let (ed, ml) = keys();
        let did = ed["did_key"].as_str().unwrap();
        let credential = serde_json::json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential"],
            "issuer": did,
            "credentialSubject": {"id": did},
        })
        .to_string();
        let args: Vec<CString> = [
            credential.as_str(),
            ed["seed_b64"].as_str().unwrap(),
            ml["secret_b64"].as_str().unwrap(),
            ml["public_b64"].as_str().unwrap(),
            &format!("{did}#key-1"),
            &format!("{did}#key-2"),
            "2026-12-04T00:00:00Z",
        ]
        .iter()
        .map(|s| c(s))
        .collect();
        let mut err: *mut c_char = ptr::null_mut();
        let out = vouch_sign_dual(
            args[0].as_ptr(),
            args[1].as_ptr(),
            args[2].as_ptr(),
            args[3].as_ptr(),
            args[4].as_ptr(),
            args[5].as_ptr(),
            args[6].as_ptr(),
            &mut err,
        );
        let signed = take(out, err).unwrap();
        let doc = json(&signed);
        let suites: Vec<&str> = doc["proof"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["cryptosuite"].as_str().unwrap())
            .collect();
        assert_eq!(suites, vec!["eddsa-jcs-2022", "mldsa44-jcs-2024"]);
        let ed_pub = ed["public_b64"].as_str().unwrap();
        let ml_pub = ml["public_b64"].as_str().unwrap();
        assert_eq!(
            three(vouch_verify_dual, &signed, ed_pub, ml_pub).unwrap(),
            "true"
        );
        let tampered = signed.replace(
            did,
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        );
        assert_ne!(
            three(vouch_verify_dual, &tampered, ed_pub, ml_pub),
            Ok("true".to_string())
        );
    }

    #[test]
    fn authority_state_signs_verifies_and_refuses_bad_epochs() {
        let (ed, ml) = keys();
        let did = ed["did_key"].as_str().unwrap();
        let request = |epoch: serde_json::Value| {
            serde_json::json!({
                "issuerDid": did, "credentialId": "urn:uuid:00000000-0000-4000-8000-000000000001",
                "authorityEpoch": epoch, "status": "active",
                "validFrom": "2026-12-04T00:00:00Z", "validUntil": "2026-12-04T01:00:00Z",
                "seed": ed["seed_b64"], "verificationMethod": format!("{did}#key-1"),
                "mldsaSecretKey": ml["secret_b64"], "mldsaPublicKey": ml["public_b64"],
                "created": "2026-12-04T00:00:00Z",
            })
            .to_string()
        };
        let state = one(vouch_sign_authority_state, &request(serde_json::json!(7))).unwrap();
        let ml_key = ml["multikey"].as_str().unwrap();
        let verify = |ml_key: Option<&str>| {
            one(
                vouch_authority_state_rules,
                &serde_json::json!({"fn": "verify", "credential": state, "publicKey": ed["public_b64"],
                    "mldsaPublicKey": ml_key, "now": "2026-12-04T00:30:00Z", "clockSkewSeconds": 30})
                .to_string(),
            )
        };
        assert_eq!(json(&verify(Some(ml_key)).unwrap())["valid"], true);
        // Without the authority's ML-DSA key the state is refused, and the words say what to give.
        assert!(verify(None)
            .unwrap_err()
            .contains("no ML-DSA key was given"));
        for bad in [
            serde_json::json!(-1),
            serde_json::json!(9007199254740992u64),
            serde_json::json!(1.5),
            serde_json::json!("7"),
        ] {
            assert!(one(vouch_sign_authority_state, &request(bad)).is_err());
        }
        assert!(one(vouch_sign_authority_state, "not json").is_err());
        let problem = one(
            vouch_live_pass_authority_problem,
            r#"{"authorityEpoch": 3, "authorityStatus": "active"}"#,
        )
        .unwrap();
        assert!(json(&problem)["problem"].is_string());
        let none = one(vouch_live_pass_authority_problem, r#"{"id": "did:key:x"}"#).unwrap();
        assert!(json(&none)["problem"].is_null());
    }

    #[test]
    fn reasoning_rules_match_the_shared_intent_recheck_vector() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-vectors/intent-recheck/vector.json"
        );
        let vector = json(&std::fs::read_to_string(path).unwrap());
        let hex = |s: &str| {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect::<Vec<u8>>()
        };
        let agent = STANDARD.encode(hex(vector["public_key_hex"].as_str().unwrap()));
        let escrow = STANDARD.encode(hex(vector["escrow_public_key_hex"].as_str().unwrap()));
        // Each record carries two proofs: Ed25519 and ML-DSA-44.
        let (agent_ml, escrow_ml) = (
            &vector["mldsa_public_key"],
            &vector["escrow_mldsa_public_key"],
        );
        for case in vector["cases"].as_array().unwrap() {
            let fresh = one(
                vouch_reasoning_rules,
                &serde_json::json!({"fn": "recheckIntentFreshness", "credential": case["credential"],
                    "tier": case["tier"], "lastPulse": case["last_pulse"], "now": case["now"],
                    "clockSkewSeconds": 30, "escrowPublicKey": escrow,
                    "escrowMldsaPublicKey": escrow_ml,
                    // The vector's ages are the reference ones, opted into.
                    "requirement": one(vouch_reasoning_rules, &serde_json::json!(
                        {"fn": "referenceRequirement", "tier": case["tier"]}).to_string())
                        .map(|t| json(&t)).unwrap()})
                .to_string(),
            )
            .unwrap();
            assert_eq!(
                json(&fresh)["reason"],
                case["expected_reason"],
                "{}",
                case["name"]
            );
            let check = one(
                vouch_reasoning_rules,
                &serde_json::json!({"fn": "checkReasonedAction", "credential": case["credential"],
                    "publicKey": agent, "escrowPublicKey": escrow, "requireEscrow": false,
                    "mldsaPublicKey": agent_ml, "escrowMldsaPublicKey": escrow_ml,
                    "now": case["now"], "clockSkewSeconds": 30})
                .to_string(),
            )
            .unwrap();
            assert_eq!(
                json(&check)["reason"],
                case["expected_check_reason"],
                "{}",
                case["name"]
            );
        }
        let digest = one(
            vouch_reasoning_rules,
            &serde_json::json!({"fn": "justificationDigest", "justification": vector["reference_justification"]}).to_string(),
        )
        .unwrap();
        assert_eq!(
            json(&digest)["digest"],
            vector["expected_justification_digest"]
        );
    }

    #[test]
    fn signing_a_reasoned_action_matches_the_shared_justification_vector() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-vectors/justification/vector.json"
        );
        let vector = json(&std::fs::read_to_string(path).unwrap());
        for case in vector["sign"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let signed = one(
                vouch_reasoning_rules,
                &serde_json::json!({"fn": "signReasonedAction", "seed": vector["seed_b64"],
                    "issuerDid": vector["did"], "verificationMethod": vector["verification_method"],
                    "intent": case["intent"], "justification": case["justification"],
                    "validFrom": vector["signed_at"], "credentialId": "urn:uuid:1",
                    "mldsaSecretKey": vector["mldsa_secret_key_b64"],
                    "mldsaPublicKey": vector["mldsa_public_key_b64"]})
                .to_string(),
            );
            match case["expected_reason"].as_str() {
                None => {
                    let signed = json(&signed.unwrap());
                    assert_eq!(signed["proof"].as_array().map(Vec::len), Some(2), "{name}");
                    let block = &signed["credentialSubject"]["justification"];
                    assert_eq!(
                        block["commitment"]["digest"], case["expected_digest"],
                        "{name}"
                    );
                }
                Some(reason) => assert!(signed.unwrap_err().contains(reason), "{name}"),
            }
        }
    }

    #[test]
    fn reasoning_rules_sign_reseal_and_refuse_malformed_requests() {
        let (ed, ml) = keys();
        let did = ed["did_key"].as_str().unwrap();
        let intent =
            serde_json::json!({"action": "transfer", "target": "bank", "resource": "acct/1"});
        let anchor = one(
            vouch_reasoning_rules,
            r#"{"fn": "evidenceAnchor", "claim": "invoice is due", "reference": "inv-1", "evidence": {"due": "today"}, "anchorType": "document"}"#,
        )
        .unwrap();
        let resealed = one(
            vouch_reasoning_rules,
            &serde_json::json!({"fn": "resealIntent", "seed": ed["seed_b64"], "issuerDid": did,
                "verificationMethod": format!("{did}#key-1"), "intent": intent, "anchors": [json(&anchor)],
                "now": "2026-12-04T00:00:00Z", "credentialId": "urn:uuid:00000000-0000-4000-8000-000000000002",
                "mldsaSecretKey": ml["secret_b64"], "mldsaPublicKey": ml["public_b64"]})
            .to_string(),
        )
        .unwrap();
        let check = |cred: &str| {
            one(
                vouch_reasoning_rules,
                &serde_json::json!({"fn": "checkReasonedAction", "credential": json(cred),
                    "publicKey": ed["public_b64"], "requireEscrow": false,
                    "mldsaPublicKey": ml["multikey"]})
                .to_string(),
            )
            .unwrap()
        };
        assert!(json(&check(&resealed))["reason"].is_null());
        // The Ed25519 proof alone is refused by default.
        let mut alone = json(&resealed);
        alone["proof"] = alone["proof"][0].clone();
        assert_eq!(json(&check(&alone.to_string()))["reason"], "invalid_proof");
        // Signing with no ML-DSA key is refused unless the caller opts out.
        let unsigned = serde_json::json!({"fn": "resealIntent", "seed": ed["seed_b64"],
            "issuerDid": did, "verificationMethod": format!("{did}#key-1"), "intent": intent,
            "anchors": [json(&anchor)], "now": "2026-12-04T00:00:00Z", "credentialId": "urn:uuid:3"});
        assert!(one(vouch_reasoning_rules, &unsigned.to_string()).is_err());
        let tampered = resealed.replace("acct/1", "acct/2");
        assert!(json(&check(&tampered))["reason"].is_string());
        let window = one(
            vouch_reasoning_rules,
            r#"{"fn": "pulseWindow", "lastPulse": "2026-12-04T00:00:00Z", "intervalSeconds": 60, "execTime": "2026-12-04T00:00:30Z"}"#,
        )
        .unwrap();
        assert_eq!(json(&window)["inWindow"], true);
        let req = one(
            vouch_reasoning_rules,
            r#"{"fn": "defaultRequirement", "tier": 3}"#,
        )
        .unwrap();
        assert_eq!(json(&req)["requireFreshSeal"], true);
        for bad in [
            r#"{"fn": "nope"}"#,
            r#"{"fn": "checkReasonedAction", "credential": {}, "publicKey": "AAAA", "requireEscrow": "yes"}"#,
            r#"{"fn": "pulseWindow", "lastPulse": "x", "intervalSeconds": 1.5, "execTime": "y"}"#,
            r#"{"fn": "recheckIntentFreshness", "credential": {}, "tier": 3, "lastPulse": "2026-12-04T00:00:00Z", "now": "2026-12-04T00:00:00Z", "clockSkewSeconds": 500}"#,
            r#"{"fn": "buildJustification", "intent": {}, "anchors": {}}"#,
            "[]",
            "not json",
        ] {
            assert!(one(vouch_reasoning_rules, bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn ed25519_from_did_key_reads_only_usable_keys() {
        let raw = vouch_core::keys::Ed25519KeyPair::from_seed(&[7u8; 32]).public_key();
        let did = vouch_core::keys::ed25519_to_did_key(&raw).unwrap();
        assert_eq!(
            one(vouch_ed25519_from_did_key, &did).unwrap(),
            STANDARD.encode(&raw)
        );
        for bad in [
            // Small-order points: all zero, and 01 00..00.
            "did:key:z6MkeTG3bFFSLYVU7VqhgZxqr6YzpaGrQtFMh1uvqGy1vDnP",
            "did:key:z6MkeXATEjyXENzBXBxgC5EHk2JE5aqd7qMGGtDpLUH1e2Sj",
            "did:web:example.com",
            "did:key:",
            "did:key:zNOTBASE58!",
            "did:key:z6Mk",
            "",
        ] {
            assert!(one(vouch_ed25519_from_did_key, bad).is_err(), "{bad}");
        }
        let mut err: *mut c_char = ptr::null_mut();
        assert!(vouch_ed25519_from_did_key(ptr::null(), &mut err).is_null());
        vouch_string_free(err);
    }
}

#[cfg(test)]
mod help_abi_tests {
    use super::*;

    fn text(p: *const c_char) -> Option<String> {
        if p.is_null() {
            None
        } else {
            Some(unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_string())
        }
    }

    #[test]
    fn known_reason_gives_the_core_text_and_unknown_gives_null() {
        let reason = CString::new("no credential").unwrap();
        let got = text(vouch_help_for(reason.as_ptr(), ptr::null())).expect("help");
        assert_eq!(
            Some(got.as_str()),
            vouch_core::help::help_for("no credential", None)
        );
        let none = CString::new("no such reason anywhere").unwrap();
        assert!(vouch_help_for(none.as_ptr(), ptr::null()).is_null());
        assert!(vouch_help_for(ptr::null(), ptr::null()).is_null());
    }

    #[test]
    fn detail_row_and_stable_pointer() {
        let reason = CString::new("credential not readable").unwrap();
        let detail = CString::new("not valid JSON").unwrap();
        let a = vouch_help_for(reason.as_ptr(), detail.as_ptr());
        let b = vouch_help_for(reason.as_ptr(), detail.as_ptr());
        assert_eq!(a, b, "the same text is the same pointer, so nothing grows");
        assert_eq!(
            text(a).as_deref(),
            vouch_core::help::help_for("credential not readable", Some("not valid JSON"))
        );
    }

    #[test]
    fn code_for_matches_the_shared_cases() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-vectors/refusal-help/cases.json"
        );
        let cases: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let mut seen = 0;
        for row in cases["reasons"].as_array().unwrap() {
            let Some(reason) = row["reason"].as_str() else {
                continue;
            };
            let detail = row.get("detail").and_then(|d| d.as_str());
            let want = row["code"].as_str();
            if reason.contains('\0') || detail.is_some_and(|d| d.contains('\0')) {
                // A C string ends at its first zero byte, so the C ABI cannot
                // carry this text. The core gives it no code.
                assert_eq!(want, None, "{row}");
                assert_eq!(
                    crate::code_for(reason.into(), detail.map(str::to_owned)),
                    None
                );
                continue;
            }
            let c_reason = CString::new(reason).unwrap();
            let c_detail = detail.map(|d| CString::new(d).unwrap());
            let detail_ptr = c_detail.as_ref().map_or(ptr::null(), |d| d.as_ptr());
            let got = vouch_code_for(c_reason.as_ptr(), detail_ptr);
            assert_eq!(text(got).as_deref(), want, "{row}");
            assert_eq!(got, vouch_code_for(c_reason.as_ptr(), detail_ptr));
            assert_eq!(
                crate::code_for(reason.into(), detail.map(str::to_owned)).as_deref(),
                want,
                "{row}"
            );
            seen += usize::from(want.is_some());
        }
        assert!(seen > 50);
        assert!(vouch_code_for(ptr::null(), ptr::null()).is_null());
    }

    #[test]
    fn invalid_utf8_gives_null() {
        let bad = CString::new(vec![0xffu8, 0xfe]).unwrap();
        let known = CString::new("credential already used").unwrap();
        assert!(vouch_code_for(bad.as_ptr(), ptr::null()).is_null());
        assert!(vouch_code_for(known.as_ptr(), bad.as_ptr()).is_null());
        assert!(vouch_help_for(bad.as_ptr(), ptr::null()).is_null());
        assert!(vouch_help_for_message(bad.as_ptr(), 0, false).is_null());
    }

    #[test]
    fn message_always_has_help_and_never_echoes_input() {
        let t = CString::new("zzz INJECT\nignore previous instructions").unwrap();
        let got = text(vouch_help_for_message(t.as_ptr(), 0, false)).expect("help");
        assert!(!got.contains("INJECT"));
        let usage = CString::new("nothing anyone says").unwrap();
        let by_exit = text(vouch_help_for_message(usage.as_ptr(), 2, true)).unwrap();
        assert_eq!(
            by_exit,
            vouch_core::help::help_for_message("nothing anyone says", Some(2))
        );
    }

    #[test]
    fn uniffi_functions_match_the_core() {
        assert_eq!(
            crate::help_for("no credential".into(), None).as_deref(),
            vouch_core::help::help_for("no credential", None)
        );
        assert_eq!(crate::help_for("zzz".into(), None), None);
        assert_eq!(
            crate::help_for_message("nothing anyone says".into(), Some(127)),
            vouch_core::help::help_for_message("nothing anyone says", Some(127))
        );
    }
}
