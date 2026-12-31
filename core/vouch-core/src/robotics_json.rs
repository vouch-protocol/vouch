//! JSON facades for the robotics primitives.
//!
//! The robotics core ([`crate::robotics`]) works in typed Rust. These facades
//! present every capability as JSON-in / JSON-out with keys passed as bytes and
//! binary fields carried as multibase strings, so the UniFFI, WASM, and C-ABI
//! wrappers expose robotics to Swift, Kotlin/JVM, .NET, C/C++, and the browser
//! with one shared implementation instead of re-deriving the plumbing per layer.
//!
//! Convention: a verifier that returns "no subject/session" yields the JSON
//! literal `null`; callers test for it.
//!
//! Input rules shared by every facade:
//!
//! * A field that is absent or JSON `null` means "not given". A field that is
//!   present with the wrong type (a number where a string belongs, a string
//!   where a number or a list belongs) is an error, never silently dropped.
//! * Every JSON input is at most [`MAX_INPUT_BYTES`] bytes and no list in it
//!   holds more than [`MAX_LIST_ITEMS`] items.
//! * Verifiers that check a validity window take the verifier's clock. A
//!   request's `now` must be a protocol time; without one, the facade uses the
//!   `host_now` (or `now_iso`) the wrapper passes, which the WASM, UniFFI and C
//!   ABI wrappers fill from the host clock. The core never treats a missing
//!   clock as "skip the window check".

#[allow(unused_imports)]
use crate::prelude::*;

use crate::collections::HashSet;
use serde_json::{json, Value};

use crate::error::{CoreError, Result};
use crate::robotics as r;
use crate::robotics_verify::Keys;

/// The largest JSON input any robotics facade accepts, in bytes (1 MiB).
pub const MAX_INPUT_BYTES: usize = 1024 * 1024;
/// The most items any one JSON list in a facade input may hold.
pub const MAX_LIST_ITEMS: usize = 10_000;

/// The most items one list may hold in a log or history facade (a black-box
/// log, a fork check over an agent's whole history).
pub const MAX_LONG_LIST_ITEMS: usize = 1_000_000;

fn check_lists(v: &Value) -> Result<()> {
    check_lists_capped(v, MAX_LIST_ITEMS)
}

fn check_lists_capped(v: &Value, cap: usize) -> Result<()> {
    match v {
        Value::Array(a) => {
            if a.len() > cap {
                return Err(CoreError::Json(format!(
                    "json: a list holds more than {cap} items"
                )));
            }
            a.iter().try_for_each(|x| check_lists_capped(x, cap))
        }
        Value::Object(o) => o.values().try_for_each(|x| check_lists_capped(x, cap)),
        _ => Ok(()),
    }
}

/// The hard ceiling a host may raise the log input limit to (1 GiB).
pub const LOG_CEILING_BYTES: usize = 1 << 30;
/// The hard ceiling a host may raise the log list limit to.
pub const LOG_CEILING_ITEMS: usize = 50_000_000;
/// The ceiling in WASM, where all memory is at most 4 GiB: a 1 GiB log
/// parsed there could exhaust it.
pub const WASM_LOG_CEILING_BYTES: usize = 256 << 20;
/// The list ceiling in WASM.
pub const WASM_LOG_CEILING_ITEMS: usize = 5_000_000;

/// The host's limits for the log and history facades (the black-box,
/// safety and perception log checks, the fork check, and their segment
/// entry points): the largest input in bytes and the most items in one
/// list. The default is 64 MiB and 1,000,000 items. An operator may raise
/// them (vouch-policy.json `robotics.maxInputBytes` and `robotics.maxItems`)
/// up to [`LOG_CEILING_BYTES`] and [`LOG_CEILING_ITEMS`]; a longer log is
/// checked in segments, whose memory does not grow with the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogLimits {
    pub max_bytes: usize,
    pub max_items: usize,
}

impl Default for LogLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl LogLimits {
    /// 64 MiB and 1,000,000 items.
    pub const DEFAULT: LogLimits = LogLimits {
        max_bytes: r::MAX_LOG_BYTES,
        max_items: MAX_LONG_LIST_ITEMS,
    };

    /// The host's limits, refused above the hard ceiling.
    pub fn new(max_bytes: u64, max_items: u64) -> Result<Self> {
        Self::within(
            max_bytes,
            max_items,
            LOG_CEILING_BYTES,
            LOG_CEILING_ITEMS,
            "hard",
        )
    }

    /// The host's limits in WASM, refused above the lower WASM ceiling.
    pub fn new_wasm(max_bytes: u64, max_items: u64) -> Result<Self> {
        Self::within(
            max_bytes,
            max_items,
            WASM_LOG_CEILING_BYTES,
            WASM_LOG_CEILING_ITEMS,
            "WASM",
        )
    }

    fn within(
        max_bytes: u64,
        max_items: u64,
        ceiling_bytes: usize,
        ceiling_items: usize,
        which: &str,
    ) -> Result<Self> {
        let why = if which == "WASM" {
            " (WASM memory is at most 4 GiB, so a larger log is not safe to load there)"
        } else {
            ""
        };
        if max_bytes == 0 {
            return Err(CoreError::Json("maxInputBytes must be at least 1".into()));
        }
        if max_items == 0 {
            return Err(CoreError::Json("maxItems must be at least 1".into()));
        }
        if max_bytes > ceiling_bytes as u64 {
            return Err(CoreError::Json(format!(
                "maxInputBytes is above the {which} ceiling of {ceiling_bytes} bytes{why}; check a longer log in segments"
            )));
        }
        if max_items > ceiling_items as u64 {
            return Err(CoreError::Json(format!(
                "maxItems is above the {which} ceiling of {ceiling_items} items{why}; check a longer log in segments"
            )));
        }
        Ok(Self {
            max_bytes: max_bytes as usize,
            max_items: max_items as usize,
        })
    }
}

/// Parse a log or history input: up to `limits.max_bytes` and lists of up
/// to `limits.max_items` items. The checks these facades run are linear or
/// n log n in the input.
fn parse_long_with(s: &str, limits: LogLimits) -> Result<Value> {
    if s.len() > limits.max_bytes {
        return Err(CoreError::Json(format!(
            "json: input is larger than {} bytes",
            limits.max_bytes
        )));
    }
    crate::nesting::check_text(s.as_bytes())?;
    let v: Value = crate::authority_state::parse_json_no_duplicates(s)
        .map_err(|e| CoreError::Json(format!("json: {e}")))?;
    check_lists_capped(&v, limits.max_items)?;
    Ok(v)
}

/// Parse a facade input. Inputs over [`MAX_INPUT_BYTES`], or holding a list
/// with more than [`MAX_LIST_ITEMS`] items, are refused before any work is done
/// on them, so a caller cannot make the WASM, C ABI or UniFFI layer spend
/// unbounded time or memory on one call.
fn parse(s: &str) -> Result<Value> {
    if s.len() > MAX_INPUT_BYTES {
        return Err(CoreError::Json(format!(
            "json: input is larger than {MAX_INPUT_BYTES} bytes"
        )));
    }
    crate::nesting::check_text(s.as_bytes())?;
    let v: Value = crate::authority_state::parse_json_no_duplicates(s)
        .map_err(|e| CoreError::Json(format!("json: {e}")))?;
    check_lists(&v)?;
    Ok(v)
}
// Field readers. A field that is absent or JSON null reads as "not given"; a
// field that is present with the wrong type is an error, never silently
// dropped (a dropped `forceN: "5000"` or `zone: 7` would skip a safety check).
fn wrong_type(k: &str, want: &str) -> CoreError {
    CoreError::Json(format!("{k} must be {want}"))
}
fn present<'a>(v: &'a Value, k: &str) -> Option<&'a Value> {
    v.get(k).filter(|x| !x.is_null())
}
/// Refuse a params object with a member outside `known`. A member the facade
/// does not read (a misspelt pin, limit or replay set) would otherwise be
/// skipped, and the check would run without it; a builder would leave it out
/// of the signed credential. Every params facade calls this first, and
/// `scripts/check_robotics_params.py` checks that each list names every
/// member its facade reads. A member set to JSON `null` means "not given"
/// (the input rule above), so it is never refused.
fn known_params(p: &Value, what: &str, known: &[&str]) -> Result<()> {
    let o = p
        .as_object()
        .ok_or_else(|| CoreError::Json(format!("{what} params must be an object")))?;
    let mut unknown: Vec<&String> = o
        .iter()
        .filter(|(k, v)| !v.is_null() && !known.contains(&k.as_str()))
        .map(|(k, _)| k)
        .collect();
    unknown.sort();
    match unknown.first() {
        None => Ok(()),
        Some(k) => Err(CoreError::Json(format!("{what}: unknown parameter {k:?}"))),
    }
}
fn gs(v: &Value, k: &str) -> Result<String> {
    Ok(gos(v, k)?.unwrap_or_default())
}
fn gos(v: &Value, k: &str) -> Result<Option<String>> {
    match present(v, k) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(wrong_type(k, "a string")),
    }
}
fn gof(v: &Value, k: &str) -> Result<Option<f64>> {
    match present(v, k) {
        None => Ok(None),
        Some(x) => match x.as_f64() {
            Some(n) if x.is_number() && n.is_finite() => Ok(Some(n)),
            _ => Err(wrong_type(k, "a number")),
        },
    }
}
fn gbool(v: &Value, k: &str) -> Result<bool> {
    match present(v, k) {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(wrong_type(k, "true or false")),
    }
}
/// An action's `nearHumans`: `None` when it is left out, which the check
/// counts as near, so the lower near-human speed cap applies. An action that
/// does not say whether a person is near is checked as if one were.
fn near_humans_of(v: &Value) -> Result<Option<bool>> {
    match present(v, "nearHumans") {
        None => Ok(None),
        Some(_) => gbool(v, "nearHumans").map(Some),
    }
}
fn goarr(v: &Value, k: &str) -> Result<Option<Vec<Value>>> {
    match present(v, k) {
        None => Ok(None),
        Some(Value::Array(a)) => Ok(Some(a.clone())),
        Some(_) => Err(wrong_type(k, "a list")),
    }
}
fn garr(v: &Value, k: &str) -> Result<Vec<Value>> {
    Ok(goarr(v, k)?.unwrap_or_default())
}
fn strs_of(a: &[Value], k: &str) -> Result<Vec<String>> {
    a.iter()
        .map(|e| {
            e.as_str()
                .map(String::from)
                .ok_or_else(|| wrong_type(k, "a list of strings"))
        })
        .collect()
}
fn gstrs(v: &Value, k: &str) -> Result<Vec<String>> {
    Ok(gostrs(v, k)?.unwrap_or_default())
}
fn gostrs(v: &Value, k: &str) -> Result<Option<Vec<String>>> {
    match goarr(v, k)? {
        None => Ok(None),
        Some(a) => Ok(Some(strs_of(&a, k)?)),
    }
}
fn gwindows(v: &Value, k: &str) -> Result<Option<Vec<r::ShiftWindow>>> {
    match goarr(v, k)? {
        None => Ok(None),
        Some(a) => a
            .iter()
            .map(|w| {
                if !w.is_object() {
                    return Err(wrong_type(k, "a list of {start, end} windows"));
                }
                Ok(r::ShiftWindow {
                    start: gs(w, "start")?,
                    end: gs(w, "end")?,
                })
            })
            .collect::<Result<Vec<_>>>()
            .map(Some),
    }
}
/// A physical action object: `{forceN?, speedMps?, nearHumans?, zone?,
/// timeHm?}`. A present field of the wrong type is an error. A left-out
/// `nearHumans` counts as near (see [`near_humans_of`]).
fn action_from(a: &Value) -> Result<r::PhysicalAction> {
    let o = a
        .as_object()
        .ok_or_else(|| CoreError::Json("action must be an object".into()))?;
    const ACTION_KEYS: [&str; 5] = ["forceN", "speedMps", "nearHumans", "zone", "timeHm"];
    if let Some(k) = o.keys().find(|k| !ACTION_KEYS.contains(&k.as_str())) {
        return Err(CoreError::Json(format!("unknown action field {k:?}")));
    }
    Ok(r::PhysicalAction {
        force_n: gof(a, "forceN")?,
        speed_mps: gof(a, "speedMps")?,
        near_humans: near_humans_of(a)?,
        zone: gos(a, "zone")?,
        time_hm: gos(a, "timeHm")?,
    })
}
/// The verifier's clock for a request: its `now` when the caller gives one (it
/// must be a string; the core refuses an empty or malformed time), else
/// `host_now`, the host clock the wrapper supplies.
fn now_or(p: &Value, host_now: &str) -> Result<String> {
    Ok(gos(p, "now")?.unwrap_or_else(|| host_now.to_string()))
}
fn opt_obj(s: Option<&str>) -> Result<Option<Value>> {
    match s {
        Some(t) if !t.is_empty() && t != "null" => Ok(Some(parse(t)?)),
        _ => Ok(None),
    }
}
/// The members of a builder's params that say how it signs: the signer's
/// ML-DSA key pair (standard base64, as an identity's keys hold it) and
/// `postQuantum` (true when absent).
const SIGNER_PARAMS: [&str; 3] = ["mldsaSecretKey", "mldsaPublicKey", "postQuantum"];

/// Run a builder and sign what it makes with both proofs: the builder signs
/// with the Ed25519 seed, and the ML-DSA proof of the key pair in `params`
/// goes beside that proof. A builder signs both by default, so a request
/// with no ML-DSA key pair is refused unless it says `postQuantum: false`,
/// which keeps the Ed25519 proof alone.
fn signed_both(params_json: &str, build: impl FnOnce(&str) -> Result<String>) -> Result<String> {
    let mut p = parse(params_json)?;
    let mut how = serde_json::Map::new();
    if let Some(o) = p.as_object_mut() {
        for k in SIGNER_PARAMS {
            if let Some(v) = o.remove(k) {
                how.insert(k.into(), v);
            }
        }
    }
    let mldsa = crate::hybrid::record_signer(&Value::Object(how.clone()), true)?;
    let made = if how.is_empty() {
        build(params_json)?
    } else {
        build(&p.to_string())?
    };
    match mldsa {
        None => Ok(made),
        Some(key) => Ok(with_mldsa_proof(&made, &key)?.to_string()),
    }
}

/// `made` (a credential with one eddsa-jcs-2022 proof) with the ML-DSA proof
/// of `key` beside that proof: a proof set over the same document, under
/// the `#key-2` method of the Ed25519 proof's DID and with its `created`.
pub(crate) fn with_mldsa_proof(made: &str, key: &crate::pq::MlDsaKeyPair) -> Result<Value> {
    let mut doc: Value = crate::authority_state::parse_json_no_duplicates(made)?;
    let obj = doc
        .as_object_mut()
        .ok_or_else(|| CoreError::Json("the builder did not answer a credential".into()))?;
    let proof = match obj.remove("proof") {
        Some(Value::Object(p)) => p,
        _ => {
            return Err(CoreError::Json(
                "the builder's answer has no single proof to sign beside".into(),
            ))
        }
    };
    let text = |k: &str| {
        proof
            .get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    if text("cryptosuite") != crate::data_integrity::CRYPTOSUITE_ID {
        return Err(CoreError::Json(
            "the builder's proof is not eddsa-jcs-2022".into(),
        ));
    }
    let method = crate::issuance::mldsa_verification_method(&text("verificationMethod"));
    let created = text("created");
    let base = Value::Object(obj.clone());
    let mldsa = crate::hybrid::mldsa_member(&base, key, &method, &created)?;
    obj.insert(
        "proof".into(),
        Value::Array(vec![Value::Object(proof), mldsa]),
    );
    Ok(doc)
}

/// The post-quantum rule of a check, from `{"mldsaKeys"?: {DID: ML-DSA
/// Multikey ("u", base64url)}, "requirePostQuantum"?: bool}`. None, or a
/// member left out, is the default: both proofs, with no ML-DSA key known.
/// A credential of an issuer whose ML-DSA key is given needs its proof.
fn rule_of(post_quantum_json: Option<&str>) -> Result<crate::root_of_trust::TrustPostQuantum> {
    match post_quantum_json {
        None => Ok(Default::default()),
        Some(text) => {
            let v = parse(text)?;
            known_params(
                &v,
                "the post-quantum rule",
                &["mldsaKeys", "requirePostQuantum"],
            )?;
            crate::root_of_trust::post_quantum_of(&v)
        }
    }
}

/// The key source for a facade call that checks an AUTHORITY credential (kill
/// switch, lease, grant, scope, ...): with `issuer_did`, the key is trusted for
/// that DID only; without it, the key is a bare key, which only a did:key
/// issuer (whose DID carries that same key) accepts. An empty key is no key
/// source at all: the credential then verifies only when its did:key issuer is
/// in the call's trusted-issuer list, never on its own say-so.
fn keys_for<'a>(key: &'a [u8], issuer_did: Option<&'a str>) -> Keys<'a> {
    match issuer_did {
        _ if key.is_empty() => Keys::Embedded,
        Some(d) if !d.is_empty() => Keys::One(d, key),
        _ => Keys::Bare(key),
    }
}

/// The key source for a facade call that checks a SELF-ATTESTATION (the robot,
/// agent or party describes itself). Like [`keys_for`], except that an empty
/// key with a DID pins that DID: the caller says which party must have
/// signed, so that party's did:key verifies under the key inside its DID.
fn keys_self<'a>(key: &'a [u8], issuer_did: Option<&'a str>) -> Keys<'a> {
    match issuer_did {
        Some(d) if key.is_empty() && !d.is_empty() => Keys::Pinned(d),
        _ => keys_for(key, issuer_did),
    }
}

fn trusted_set(json: Option<&str>, name: &str) -> Result<Option<HashSet<String>>> {
    match opt_obj(json)? {
        None => Ok(None),
        Some(Value::Array(a)) => Ok(Some(strs_of(&a, name)?.into_iter().collect())),
        Some(_) => Err(wrong_type(name, "a list of strings")),
    }
}

fn subj(opt: Option<Value>) -> String {
    opt.unwrap_or(Value::Null).to_string()
}

// ---- identity -------------------------------------------------------------

pub fn mint_robot_identity(robot_seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        mint_robot_identity_ed25519(robot_seed, params_json)
    })
}

fn mint_robot_identity_ed25519(robot_seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "mint_robot_identity",
        &[
            "attestation",
            "lifecycle",
            "make",
            "model",
            "owner",
            "robotDid",
            "rootKind",
            "rootPublicMultibase",
            "serial",
            "validFrom",
            "validUntil",
            "now",
        ],
    )?;
    let params = r::MintRobotIdentity {
        robot_did: gs(&p, "robotDid")?,
        make: gs(&p, "make")?,
        model: gs(&p, "model")?,
        serial: gs(&p, "serial")?,
        owner: gos(&p, "owner")?,
        root_kind: gs(&p, "rootKind")?,
        root_public_multibase: gs(&p, "rootPublicMultibase")?,
        attestation: r::unmb64(&gs(&p, "attestation")?)?,
        lifecycle: p.get("lifecycle").filter(|v| !v.is_null()).cloned(),
        valid_from: gs(&p, "validFrom")?,
        valid_until: gos(&p, "validUntil")?,
    };
    Ok(r::mint_robot_identity(robot_seed, &params)?.to_string())
}

/// Verify a robot identity credential. `robot_pub` is trusted for
/// `issuer_did` (or, without one, only for a did:key robot); `hardware_root_mb`,
/// when given, pins the hardware-root key (multikey). Windows are checked at
/// `now_iso`.
pub fn verify_robot_identity(
    credential_json: &str,
    robot_pub: &[u8],
    issuer_did: Option<&str>,
    hardware_root_mb: Option<&str>,
    now_iso: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let pin = match hardware_root_mb.filter(|m| !m.is_empty()) {
        Some(m) => {
            let decoded = crate::multikey::decode(m)?;
            if decoded.algorithm != "Ed25519" {
                return Err(CoreError::InvalidMultikey(
                    "the hardware root key must be an Ed25519 Multikey".into(),
                ));
            }
            Some(decoded.raw_key)
        }
        None => None,
    };
    Ok(subj(r::verify_robot_identity(
        &parse(credential_json)?,
        keys_self(robot_pub, issuer_did).with_rule(&rule),
        pin.as_deref(),
        now_iso,
    )?))
}
// ---- provenance -----------------------------------------------------------

pub fn config_hash(config_json: &str) -> Result<String> {
    Ok(r::config_hash(&parse(config_json)?))
}

pub fn build_provenance_attestation(signer_seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_provenance_attestation_ed25519(signer_seed, params_json)
    })
}

fn build_provenance_attestation_ed25519(signer_seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_provenance_attestation",
        &[
            "config",
            "issuerDid",
            "modelName",
            "robotDid",
            "safetyPolicy",
            "supersedes",
            "validFrom",
            "validUntil",
            "version",
            "weightsHash",
            "now",
        ],
    )?;
    let params = r::BuildProvenance {
        issuer_did: gs(&p, "issuerDid")?,
        robot_did: gs(&p, "robotDid")?,
        model_name: gs(&p, "modelName")?,
        weights_hash: gs(&p, "weightsHash")?,
        safety_policy: gs(&p, "safetyPolicy")?,
        config: p.get("config").filter(|v| !v.is_null()).cloned(),
        version: gos(&p, "version")?,
        supersedes: gos(&p, "supersedes")?,
        valid_from: gs(&p, "validFrom")?,
        valid_until: gos(&p, "validUntil")?,
    };
    Ok(r::build_provenance_attestation(signer_seed, &params)?.to_string())
}

pub fn verify_provenance_attestation(
    attestation_json: &str,
    public_key: &[u8],
    config_json: Option<&str>,
    issuer_did: Option<&str>,
    now_iso: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let config = opt_obj(config_json)?;
    Ok(subj(r::verify_provenance_attestation(
        &parse(attestation_json)?,
        keys_self(public_key, issuer_did).with_rule(&rule),
        config.as_ref(),
        now_iso,
    )?))
}
// ---- capability -----------------------------------------------------------

pub fn build_physical_scope_credential(signer_seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_physical_scope_credential_ed25519(signer_seed, params_json)
    })
}

fn build_physical_scope_credential_ed25519(
    signer_seed: &[u8],
    params_json: &str,
) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_physical_scope_credential",
        &[
            "issuerDid",
            "subjectDid",
            "maxForceN",
            "maxSpeedMps",
            "maxSpeedNearHumansMps",
            "allowedZones",
            "shiftWindows",
            "validFrom",
            "validUntil",
        ],
    )?;
    let params = r::BuildPhysicalScope {
        issuer_did: gs(&p, "issuerDid")?,
        subject_did: gs(&p, "subjectDid")?,
        max_force_n: gof(&p, "maxForceN")?,
        max_speed_mps: gof(&p, "maxSpeedMps")?,
        max_speed_near_humans_mps: gof(&p, "maxSpeedNearHumansMps")?,
        allowed_zones: gostrs(&p, "allowedZones")?,
        shift_windows: gwindows(&p, "shiftWindows")?,
        valid_from: gs(&p, "validFrom")?,
        valid_until: gos(&p, "validUntil")?,
    };
    Ok(r::build_physical_scope_credential(signer_seed, &params)?.to_string())
}

/// Check an action against a SIGNED `PhysicalCapabilityScope` credential: the
/// credential is verified first (bound to its issuer, `public_key` trusted for
/// `issuer_did` or, without one, only for a did:key issuer; in its window at
/// `now_iso`; well-formed scope with no unknown dimension; for `robot_did`
/// when given). The action may carry only forceN / speedMps / nearHumans /
/// zone / timeHm, with real types. Returns `{ok, reasons}`; a scope that does
/// not verify gives `{ok: false, reasons: ["scope credential does not verify"]}`.
pub fn check_physical_action(
    scope_credential_json: &str,
    action_json: &str,
    public_key: &[u8],
    issuer_did: Option<&str>,
    robot_did: Option<&str>,
    now_iso: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let action = action_from(&parse(action_json)?)?;
    let scope = match r::verify_physical_scope_credential(
        &parse(scope_credential_json)?,
        keys_for(public_key, issuer_did).with_rule(&rule),
        robot_did.filter(|d| !d.is_empty()),
        now_iso,
    )? {
        Some(sc) => sc,
        None => {
            return Ok(
                json!({"ok": false, "reasons": ["scope credential does not verify"]}).to_string(),
            )
        }
    };
    let res = r::check_physical_action(&scope, &action);
    Ok(json!({"ok": res.ok, "reasons": res.reasons}).to_string())
}

/// Verify a `PhysicalCapabilityScope` credential and answer its physicalScope,
/// or the JSON literal `null` when it does not verify (see
/// [`r::verify_physical_scope_credential`]). The key is trusted as
/// [`check_physical_action`] trusts it.
pub fn verify_physical_scope_credential(
    credential_json: &str,
    public_key: &[u8],
    issuer_did: Option<&str>,
    subject_did: Option<&str>,
    now_iso: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    Ok(subj(r::verify_physical_scope_credential(
        &parse(credential_json)?,
        keys_for(public_key, issuer_did).with_rule(&rule),
        subject_did.filter(|d| !d.is_empty()),
        now_iso,
    )?))
}

/// Check an action against an already-verified physicalScope object (no
/// credential check). Prefer [`check_physical_action`] at a trust boundary.
pub fn check_physical_action_scope(scope_json: &str, action_json: &str) -> Result<String> {
    let action = action_from(&parse(action_json)?)?;
    let res = r::check_physical_action(&parse(scope_json)?, &action);
    Ok(json!({"ok": res.ok, "reasons": res.reasons}).to_string())
}

pub fn attenuates(parent_json: &str, child_json: &str) -> Result<bool> {
    Ok(r::attenuates(&parse(parent_json)?, &parse(child_json)?))
}

// ---- handshake ------------------------------------------------------------

fn policy(policy_json: Option<&str>) -> Result<Option<r::TrustPolicy>> {
    match opt_obj(policy_json)? {
        Some(v) => Ok(Some(r::TrustPolicy::new(
            gstrs(&v, "trustedDomains")?,
            gbool(&v, "acceptUnknown")?,
        ))),
        None => Ok(None),
    }
}

fn session_to_json(s: &r::BoundedSession) -> Value {
    json!({
        "sessionId": s.session_id,
        "initiator": s.initiator,
        "responder": s.responder,
        "scope": s.scope,
        "nonce": s.nonce,
        "validUntil": s.valid_until,
    })
}

fn session_from_json(v: &Value) -> Result<r::BoundedSession> {
    Ok(r::BoundedSession {
        session_id: gs(v, "sessionId")?,
        initiator: gs(v, "initiator")?,
        responder: gs(v, "responder")?,
        scope: gstrs(v, "scope")?,
        nonce: gs(v, "nonce")?,
        valid_until: gos(v, "validUntil")?,
    })
}

pub fn build_hello(signer_seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_hello_ed25519(signer_seed, params_json)
    })
}

fn build_hello_ed25519(signer_seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_hello",
        &[
            "fromDid",
            "issuedAt",
            "nonce",
            "peerDid",
            "proposedScope",
            "now",
        ],
    )?;
    let params = r::BuildHello {
        from_did: gs(&p, "fromDid")?,
        proposed_scope: gstrs(&p, "proposedScope")?,
        nonce: gs(&p, "nonce")?,
        peer_did: gos(&p, "peerDid")?,
        issued_at: gs(&p, "issuedAt")?,
    };
    Ok(r::build_hello(signer_seed, &params)?.to_string())
}

/// B: verify A's HELLO and sign an ACCEPT. `params_json` is `{fromDid,
/// offeredScope, sessionId, validUntil, created, helloFromDid?}`;
/// `hello_public_key` is trusted for `helloFromDid` (without it, only for a
/// did:key initiator). `created` is the responder's clock.
pub fn build_accept(
    signer_seed: &[u8],
    hello_json: &str,
    hello_public_key: &[u8],
    policy_json: &str,
    params_json: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    // The hello is checked under the post-quantum rule before it is answered.
    let rule = rule_of(post_quantum_json)?;
    signed_both(params_json, |params_json| {
        build_accept_ed25519(
            signer_seed,
            hello_json,
            hello_public_key,
            policy_json,
            params_json,
            &rule,
        )
    })
}

fn build_accept_ed25519(
    signer_seed: &[u8],
    hello_json: &str,
    hello_public_key: &[u8],
    policy_json: &str,
    params_json: &str,
    rule: &crate::root_of_trust::TrustPostQuantum,
) -> Result<String> {
    let pol = policy(Some(policy_json))?.unwrap_or_default();
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_accept",
        &[
            "clockSkewSeconds",
            "created",
            "fromDid",
            "helloFromDid",
            "maxHelloAgeSeconds",
            "offeredScope",
            "sessionId",
            "validUntil",
            "now",
        ],
    )?;
    let params = r::BuildAccept {
        from_did: gs(&p, "fromDid")?,
        offered_scope: gstrs(&p, "offeredScope")?,
        session_id: gs(&p, "sessionId")?,
        valid_until: gs(&p, "validUntil")?,
        created: gs(&p, "created")?,
    };
    let hello_did = gos(&p, "helloFromDid")?;
    let limits = r::HandshakeLimits {
        clock_skew_seconds: oint(&p, "clockSkewSeconds")?
            .unwrap_or(r::DEFAULT_HANDSHAKE_SKEW_SECONDS),
        max_age_seconds: oint(&p, "maxHelloAgeSeconds")?
            .unwrap_or(r::DEFAULT_MAX_HELLO_AGE_SECONDS),
        ..r::HandshakeLimits::default()
    };
    Ok(r::build_accept_with(
        signer_seed,
        &parse(hello_json)?,
        keys_self(hello_public_key, hello_did.as_deref()).with_rule(rule),
        &pol,
        &params,
        limits,
    )?
    .to_string())
}

/// A: verify B's ACCEPT against the HELLO A sent, at `now_iso`.
/// `accept_public_key` is trusted for `responder_did` (without it, only for a
/// did:key responder). Returns the session JSON or `null`.
#[allow(clippy::too_many_arguments)]
pub fn verify_accept(
    accept_json: &str,
    accept_public_key: &[u8],
    hello_json: &str,
    expected_nonce: Option<&str>,
    policy_json: Option<&str>,
    responder_did: Option<&str>,
    now_iso: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let pol = policy(policy_json)?;
    let session = r::verify_accept(
        &parse(accept_json)?,
        keys_self(accept_public_key, responder_did).with_rule(&rule),
        &parse(hello_json)?,
        expected_nonce.filter(|n| !n.is_empty()),
        pol.as_ref(),
        now_iso,
    )?;
    Ok(session
        .map(|s| session_to_json(&s))
        .unwrap_or(Value::Null)
        .to_string())
}

/// A: answer B's ACCEPT with a CONFIRM for `session_json`. `params_json`
/// holds only the signer's ML-DSA key pair (`mldsaSecretKey`,
/// `mldsaPublicKey`) or `postQuantum: false`, the same members every builder
/// takes.
pub fn build_confirm(
    signer_seed: &[u8],
    from_did: &str,
    session_json: &str,
    created: &str,
    params_json: &str,
) -> Result<String> {
    signed_both(params_json, |rest| {
        known_params(&parse(rest)?, "build_confirm", &[])?;
        let session = session_from_json(&parse(session_json)?)?;
        Ok(r::build_confirm(signer_seed, from_did, &session, created)?.to_string())
    })
}

/// B: verify A's CONFIRM against the ACCEPT B sent, at `now_iso`.
/// `confirm_public_key` is trusted for `initiator_did` (without it, only for a
/// did:key initiator).
pub fn verify_confirm(
    confirm_json: &str,
    confirm_public_key: &[u8],
    accept_json: &str,
    initiator_did: Option<&str>,
    now_iso: &str,
    post_quantum_json: Option<&str>,
) -> Result<bool> {
    let rule = rule_of(post_quantum_json)?;
    r::verify_confirm(
        &parse(confirm_json)?,
        keys_self(confirm_public_key, initiator_did).with_rule(&rule),
        &parse(accept_json)?,
        now_iso,
    )
}

// ---- black box and kill switch -------------------------------------------

pub fn genesis_prev_hash() -> String {
    r::genesis_prev_hash()
}

pub fn blackbox_append_entry(
    key: &[u8],
    seq: u64,
    event: &str,
    payload_json: &str,
    timestamp: &str,
    prev_hash: &str,
) -> Result<String> {
    Ok(
        r::blackbox_append_entry(key, seq, event, &parse(payload_json)?, timestamp, prev_hash)?
            .to_string(),
    )
}

pub fn blackbox_open_entry(entry_json: &str, key: &[u8]) -> Result<String> {
    Ok(r::open_entry(&parse(entry_json)?, key)?.to_string())
}

pub fn verify_blackbox_chain(
    entries_json: &str,
    genesis_prev_hash: Option<&str>,
) -> Result<String> {
    verify_blackbox_chain_with(entries_json, genesis_prev_hash, LogLimits::DEFAULT)
}

pub(crate) fn verify_blackbox_chain_with(
    entries_json: &str,
    genesis_prev_hash: Option<&str>,
    limits: LogLimits,
) -> Result<String> {
    let entries = parse_long_with(entries_json, limits)?;
    let arr = entries
        .as_array()
        .ok_or_else(|| CoreError::Json("entries must be a JSON array".into()))?;
    let res = r::verify_blackbox_chain_capped(arr, genesis_prev_hash, limits.max_bytes);
    Ok(json!({"ok": res.ok, "reason": res.reason}).to_string())
}

pub fn build_killswitch_credential(authority_seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_killswitch_credential_ed25519(authority_seed, params_json)
    })
}

fn build_killswitch_credential_ed25519(authority_seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_killswitch_credential",
        &[
            "command",
            "issuerDid",
            "reason",
            "scope",
            "target",
            "validFrom",
            "validUntil",
            "now",
        ],
    )?;
    let params = r::BuildKillswitch {
        issuer_did: gs(&p, "issuerDid")?,
        target: gs(&p, "target")?,
        reason: gs(&p, "reason")?,
        command: gos(&p, "command")?,
        scope: gostrs(&p, "scope")?,
        valid_from: gs(&p, "validFrom")?,
        valid_until: gos(&p, "validUntil")?,
    };
    Ok(r::build_killswitch_credential(authority_seed, &params)?.to_string())
}

pub fn verify_killswitch_credential(
    credential_json: &str,
    public_key: &[u8],
    trusted_authorities_json: Option<&str>,
    issuer_did: Option<&str>,
    now_iso: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let trusted = trusted_set(trusted_authorities_json, "trustedAuthorities")?;
    Ok(subj(r::verify_killswitch_credential(
        &parse(credential_json)?,
        keys_for(public_key, issuer_did).with_rule(&rule),
        trusted.as_ref(),
        now_iso,
    )?))
}

/// Check a black-box log against a signed head. `params_json` is `{head:
/// {...}, entries: [...], genesisPrevHash?}`; `robot_pub` is trusted for
/// `issuer_did`. Returns `{ok, reason}`.
pub fn verify_blackbox_head(
    params_json: &str,
    robot_pub: &[u8],
    issuer_did: Option<&str>,
    now_iso: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    verify_blackbox_head_with(
        params_json,
        robot_pub,
        issuer_did,
        now_iso,
        post_quantum_json,
        LogLimits::DEFAULT,
    )
}

pub(crate) fn verify_blackbox_head_with(
    params_json: &str,
    robot_pub: &[u8],
    issuer_did: Option<&str>,
    now_iso: &str,
    post_quantum_json: Option<&str>,
    limits: LogLimits,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse_long_with(params_json, limits)?;
    known_params(
        &p,
        "verify_blackbox_head_with",
        &["entries", "genesisPrevHash", "head", "now"],
    )?;
    let head = p.get("head").cloned().unwrap_or(Value::Null);
    let entries = garr(&p, "entries")?;
    let genesis = gos(&p, "genesisPrevHash")?;
    let mut progress = r::ChainProgress::start(genesis.as_deref());
    r::verify_chain_segment(&mut progress, &entries, limits.max_bytes);
    let res = r::finish_chain_against_head_credential(
        &head,
        keys_self(robot_pub, issuer_did).with_rule(&rule),
        &progress,
        now_iso,
    )?;
    Ok(json!({"ok": res.ok, "reason": res.reason}).to_string())
}

/// Sign a black-box head. `params_json` is `{robotDid, logHead, entryCount,
/// validFrom, validUntil?}`.
pub fn build_blackbox_head(robot_seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_blackbox_head_ed25519(robot_seed, params_json)
    })
}

fn build_blackbox_head_ed25519(robot_seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_blackbox_head",
        &[
            "entryCount",
            "logHead",
            "robotDid",
            "validFrom",
            "validUntil",
            "now",
        ],
    )?;
    let count = match p.get("entryCount") {
        Some(v) if v.is_u64() => v.as_u64().unwrap_or(0),
        _ => return Err(wrong_type("entryCount", "a non-negative whole number")),
    };
    Ok(r::build_blackbox_head(
        robot_seed,
        &gs(&p, "robotDid")?,
        &gs(&p, "logHead")?,
        count,
        &gs(&p, "validFrom")?,
        gos(&p, "validUntil")?.as_deref(),
    )?
    .to_string())
}
// ---- halos safety evidence ------------------------------------------------

/// Seal a robot's Halos safety-event record into a signed
/// `HalosSafetyEvidenceCredential`. `params_json` carries `{halosStack, window:
/// {from, to}, blackboxHead, entryCount, robotIdentity?, validSeconds?, validFrom,
/// created}`. The robot DID is derived from `signer_seed`.
pub fn build_safety_evidence(signer_seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_safety_evidence_ed25519(signer_seed, params_json)
    })
}

fn build_safety_evidence_ed25519(signer_seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_safety_evidence",
        &[
            "blackboxHead",
            "created",
            "entryCount",
            "halosStack",
            "robotDid",
            "robotIdentity",
            "validFrom",
            "validSeconds",
            "window",
            "now",
        ],
    )?;
    let window = p.get("window").cloned().unwrap_or(Value::Null);
    let params = r::BuildSafetyEvidence {
        halos_stack: p.get("halosStack").cloned().unwrap_or(Value::Null),
        window_from: gs(&window, "from")?,
        window_to: gs(&window, "to")?,
        blackbox_head: gs(&p, "blackboxHead")?,
        entry_count: match present(&p, "entryCount") {
            None => 0,
            Some(v) => v
                .as_u64()
                .ok_or_else(|| wrong_type("entryCount", "a whole number"))?,
        },
        robot_identity: gos(&p, "robotIdentity")?,
        valid_seconds: match present(&p, "validSeconds") {
            None => None,
            Some(v) => Some(
                v.as_i64()
                    .ok_or_else(|| wrong_type("validSeconds", "a whole number"))?,
            ),
        },
        valid_from: gs(&p, "validFrom")?,
        created: gs(&p, "created")?,
        robot_did: gos(&p, "robotDid")?,
    };
    Ok(r::build_safety_evidence(signer_seed, &params)?.to_string())
}

/// Verify a Halos safety-evidence credential. `entries_json` is the black-box
/// entries as a JSON array, or `""`/`"null"` for none. Returns `{ok, subject}`
/// where `subject` is the credentialSubject or the JSON literal `null`.
pub fn verify_safety_evidence(
    credential_json: &str,
    robot_pub: &[u8],
    entries_json: &str,
    issuer_did: Option<&str>,
    now_iso: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let credential = parse(credential_json)?;
    let entries = opt_obj(Some(entries_json))?;
    let entries_slice = match &entries {
        Some(v) => Some(
            v.as_array()
                .ok_or_else(|| CoreError::Json("entries must be a JSON array".into()))?
                .as_slice(),
        ),
        None => None,
    };
    let (ok, subject) = r::verify_safety_evidence(
        &credential,
        keys_self(robot_pub, issuer_did).with_rule(&rule),
        entries_slice,
        now_iso,
    )?;
    Ok(json!({"ok": ok, "subject": subject.unwrap_or(Value::Null)}).to_string())
}
// ---- passport -------------------------------------------------------------

pub fn build_passport(signer_seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_passport_ed25519(signer_seed, params_json)
    })
}

fn build_passport_ed25519(signer_seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_passport",
        &[
            "authorizedActions",
            "certification",
            "issuerDid",
            "make",
            "model",
            "owner",
            "robotDid",
            "status",
            "validFrom",
            "validUntil",
            "now",
        ],
    )?;
    let params = r::BuildPassport {
        issuer_did: gs(&p, "issuerDid")?,
        robot_did: gs(&p, "robotDid")?,
        make: gs(&p, "make")?,
        model: gs(&p, "model")?,
        owner: gs(&p, "owner")?,
        authorized_actions: gstrs(&p, "authorizedActions")?,
        certification: gos(&p, "certification")?,
        status: gos(&p, "status")?,
        valid_from: gs(&p, "validFrom")?,
        valid_until: gos(&p, "validUntil")?,
    };
    Ok(r::build_passport(signer_seed, &params)?.to_string())
}

pub fn encode_passport(passport_json: &str) -> Result<String> {
    Ok(r::encode_passport(&parse(passport_json)?))
}

pub fn decode_passport(uri: &str) -> Result<String> {
    Ok(r::decode_passport(uri)?.to_string())
}

pub fn verify_passport(
    passport_json: &str,
    public_key: &[u8],
    now_iso: &str,
    issuer_did: Option<&str>,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    Ok(subj(r::verify_passport(
        &parse(passport_json)?,
        keys_for(public_key, issuer_did).with_rule(&rule),
        None,
        now_iso,
    )?))
}
pub fn verify_passport_uri(
    uri: &str,
    public_key: &[u8],
    now_iso: &str,
    issuer_did: Option<&str>,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    Ok(subj(r::verify_passport_uri(
        uri,
        keys_for(public_key, issuer_did).with_rule(&rule),
        None,
        now_iso,
    )?))
}
// ---- liveness -------------------------------------------------------------

fn gi(v: &Value, k: &str) -> Result<i64> {
    match present(v, k) {
        None => Ok(0),
        Some(x) => x.as_i64().ok_or_else(|| wrong_type(k, "a whole number")),
    }
}

/// Build a motionDigest from a JSON array of samples against an optional scope.
/// `params_json` is `{"scope": {...}|null, "samples": [{forceN, speedMps,
/// nearHumans, zone, timeHm}, ...]}`.
pub fn motion_digest(params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(&p, "motion_digest", &["scope", "samples", "now"])?;
    let scope = p.get("scope").filter(|v| !v.is_null()).cloned();
    let mut collector = r::MotionCollector::new(scope);
    for s in garr(&p, "samples")? {
        if !s.is_object() {
            return Err(wrong_type("samples", "a list of objects"));
        }
        collector.record(&r::MotionSample {
            force_n: gof(&s, "forceN")?,
            speed_mps: gof(&s, "speedMps")?,
            near_humans: near_humans_of(&s)?,
            zone: gos(&s, "zone")?,
            time_hm: gos(&s, "timeHm")?,
        })?;
    }
    Ok(collector.digest().to_string())
}

pub fn validate_motion_digest(digest_json: &str) -> Result<bool> {
    Ok(r::validate_motion_digest(&parse(digest_json)?).is_ok())
}

pub fn build_robot_heartbeat(robot_seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_robot_heartbeat_ed25519(robot_seed, params_json)
    })
}

fn build_robot_heartbeat_ed25519(robot_seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_robot_heartbeat",
        &[
            "intervalIndex",
            "intervalSeconds",
            "motionDigest",
            "robotDid",
            "sessionId",
            "validFrom",
            "now",
        ],
    )?;
    let params = r::BuildRobotHeartbeat {
        robot_did: gs(&p, "robotDid")?,
        session_id: gs(&p, "sessionId")?,
        interval_index: gi(&p, "intervalIndex")?,
        interval_seconds: gi(&p, "intervalSeconds")?,
        motion_digest: p.get("motionDigest").cloned().unwrap_or(Value::Null),
        valid_from: gs(&p, "validFrom")?,
    };
    Ok(r::build_robot_heartbeat(robot_seed, &params)?.to_string())
}

pub fn verify_robot_heartbeat(
    credential_json: &str,
    robot_public_key: &[u8],
    issuer_did: Option<&str>,
    now_iso: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    Ok(subj(r::verify_robot_heartbeat(
        &parse(credential_json)?,
        keys_self(robot_public_key, issuer_did).with_rule(&rule),
        now_iso,
    )?))
}
pub fn is_live(
    credential_json: &str,
    now_iso: &str,
    interval_seconds: Option<i64>,
    grace_intervals: i64,
) -> Result<bool> {
    r::is_live(
        &parse(credential_json)?,
        now_iso,
        interval_seconds,
        grace_intervals,
    )
}

// ---- revocation -----------------------------------------------------------

pub fn build_status_list_entry(
    status_list_credential: &str,
    status_list_index: i64,
    status_purpose: &str,
    entry_id: Option<&str>,
) -> Result<String> {
    Ok(r::build_status_list_entry(
        status_list_credential,
        status_list_index,
        status_purpose,
        entry_id,
    )?
    .to_string())
}

pub fn attach_credential_status(
    credential_json: &str,
    signer_seed: &[u8],
    params_json: &str,
) -> Result<String> {
    signed_both(params_json, |params_json| {
        attach_credential_status_ed25519(credential_json, signer_seed, params_json)
    })
}

fn attach_credential_status_ed25519(
    credential_json: &str,
    signer_seed: &[u8],
    params_json: &str,
) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "attach_credential_status",
        &[
            "created",
            "entryId",
            "statusListCredential",
            "statusListIndex",
            "statusPurpose",
            "now",
        ],
    )?;
    let params = r::AttachCredentialStatus {
        status_list_credential: gs(&p, "statusListCredential")?,
        status_list_index: gi(&p, "statusListIndex")?,
        status_purpose: gos(&p, "statusPurpose")?
            .unwrap_or_else(|| r::STATUS_PURPOSE_REVOCATION.to_string()),
        entry_id: gos(&p, "entryId")?,
        created: gs(&p, "created")?,
    };
    Ok(r::attach_credential_status(&parse(credential_json)?, signer_seed, &params)?.to_string())
}

pub fn check_credential_status(
    credential_json: &str,
    status_list_credential_json: &str,
    status_purpose: &str,
) -> Result<bool> {
    r::check_credential_status(
        &parse(credential_json)?,
        &parse(status_list_credential_json)?,
        status_purpose,
    )
}

// ---- safety record --------------------------------------------------------

/// Append one event to a ledger and return `{entry, head}`. The chain is
/// stateless across calls: pass the previous head as `prevHash` (or the genesis).
/// `params_json` is `{eventType, severity, details?, actor?, timestamp,
/// prevHash, seq}`.
pub fn safety_append_entry(params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "safety_append_entry",
        &[
            "actor",
            "details",
            "eventType",
            "prevHash",
            "seq",
            "severity",
            "timestamp",
            "now",
        ],
    )?;
    let prev = gs(&p, "prevHash")?;
    let mut log = r::SafetyEventLog::resume(&prev, gseq(&p)?);
    let entry = log.append(
        &gs(&p, "eventType")?,
        &gs(&p, "severity")?,
        p.get("details").filter(|v| !v.is_null()),
        gos(&p, "actor")?.as_deref(),
        &gs(&p, "timestamp")?,
    )?;
    Ok(json!({"entry": entry, "head": log.head()}).to_string())
}

pub fn verify_safety_log(entries_json: &str, genesis_prev_hash: Option<&str>) -> Result<String> {
    verify_safety_log_with(entries_json, genesis_prev_hash, LogLimits::DEFAULT)
}

pub(crate) fn verify_safety_log_with(
    entries_json: &str,
    genesis_prev_hash: Option<&str>,
    limits: LogLimits,
) -> Result<String> {
    verify_blackbox_chain_with(entries_json, genesis_prev_hash, limits)
}

pub fn summarize_entries(entries_json: &str, head: Option<&str>) -> Result<String> {
    let entries = parse(entries_json)?;
    let arr = entries
        .as_array()
        .ok_or_else(|| CoreError::Json("entries must be a JSON array".into()))?;
    Ok(r::summarize_entries(arr, head).to_string())
}

pub fn build_safety_record(signer_seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_safety_record_ed25519(signer_seed, params_json)
    })
}

fn build_safety_record_ed25519(signer_seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_safety_record",
        &[
            "issuerDid",
            "periodEnd",
            "periodStart",
            "robotDid",
            "summary",
            "validFrom",
            "validUntil",
            "now",
        ],
    )?;
    let params = r::BuildSafetyRecord {
        issuer_did: gs(&p, "issuerDid")?,
        robot_did: gs(&p, "robotDid")?,
        summary: p.get("summary").cloned().unwrap_or(Value::Null),
        period_start: gos(&p, "periodStart")?,
        period_end: gos(&p, "periodEnd")?,
        valid_from: gs(&p, "validFrom")?,
        valid_until: gos(&p, "validUntil")?,
    };
    Ok(r::build_safety_record(signer_seed, &params)?.to_string())
}

/// Verify a safety record. `entries_json`, when not empty or `null`, is the
/// ledger (a JSON array) checked against the record's head and counts.
pub fn verify_safety_record(
    credential_json: &str,
    public_key: &[u8],
    entries_json: Option<&str>,
    issuer_did: Option<&str>,
    now_iso: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let entries = opt_obj(entries_json)?;
    let slice = match &entries {
        Some(Value::Array(a)) => Some(a.as_slice()),
        Some(_) => return Err(wrong_type("entries", "a list")),
        None => None,
    };
    Ok(subj(r::verify_safety_record(
        &parse(credential_json)?,
        keys_for(public_key, issuer_did).with_rule(&rule),
        r::SafetyRecordCheck {
            entries: slice,
            robot_did: None,
            trusted_issuers: None,
        },
        now_iso,
    )?))
}
// ---- perception provenance ------------------------------------------------

/// Multibase SHA-256 of a raw sensor frame.
pub fn hash_frame(frame: &[u8]) -> String {
    r::hash_frame(frame)
}

/// Append one frame-provenance record to a log and return `{entry, head}`. The
/// chain is stateless across calls: pass the previous head as `prevHash` (or the
/// genesis). `params_json` is `{sensorId, modality, frameHash|frame_mb,
/// timestamp, prevHash}` where `frame_mb` is a multibase-encoded raw frame.
pub fn perception_record_entry(params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "perception_record_entry",
        &[
            "frameHash",
            "frameMb",
            "modality",
            "prevHash",
            "sensorId",
            "seq",
            "timestamp",
            "now",
        ],
    )?;
    let prev = gs(&p, "prevHash")?;
    let mut log = r::PerceptionLog::resume(&prev, gseq(&p)?);
    let frame = match gos(&p, "frameMb")? {
        Some(mb) => Some(r::unmb64(&mb)?),
        None => None,
    };
    let entry = log.record(
        &gs(&p, "sensorId")?,
        &gs(&p, "modality")?,
        frame.as_deref(),
        gos(&p, "frameHash")?.as_deref(),
        &gs(&p, "timestamp")?,
    )?;
    Ok(json!({"entry": entry, "head": log.head()}).to_string())
}

pub fn verify_perception_log(
    entries_json: &str,
    genesis_prev_hash: Option<&str>,
) -> Result<String> {
    verify_perception_log_with(entries_json, genesis_prev_hash, LogLimits::DEFAULT)
}

pub(crate) fn verify_perception_log_with(
    entries_json: &str,
    genesis_prev_hash: Option<&str>,
    limits: LogLimits,
) -> Result<String> {
    verify_blackbox_chain_with(entries_json, genesis_prev_hash, limits)
}

pub fn build_perception_attestation(robot_seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_perception_attestation_ed25519(robot_seed, params_json)
    })
}

fn build_perception_attestation_ed25519(robot_seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_perception_attestation",
        &[
            "capturedAt",
            "frameHash",
            "logCount",
            "logHead",
            "modality",
            "robotDid",
            "sensorId",
            "validFrom",
            "validUntil",
            "now",
        ],
    )?;
    let params = r::BuildPerception {
        robot_did: gs(&p, "robotDid")?,
        sensor_id: gs(&p, "sensorId")?,
        modality: gs(&p, "modality")?,
        frame_hash: gs(&p, "frameHash")?,
        captured_at: gos(&p, "capturedAt")?,
        log_head: gos(&p, "logHead")?,
        log_count: match p.get("logCount") {
            None | Some(Value::Null) => None,
            Some(v) if v.is_u64() => v.as_u64(),
            Some(_) => return Err(wrong_type("logCount", "a non-negative whole number")),
        },
        valid_from: gs(&p, "validFrom")?,
        valid_until: gos(&p, "validUntil")?,
    };
    Ok(r::build_perception_attestation(robot_seed, &params)?.to_string())
}

/// Verify a perception attestation. When `frame_mb` is a non-empty multibase
/// string, the raw frame is decoded and its hash compared to the attested value.
pub fn verify_perception_attestation(
    credential_json: &str,
    public_key: &[u8],
    frame_mb: Option<&str>,
    issuer_did: Option<&str>,
    now_iso: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let frame = match frame_mb {
        Some(mb) if !mb.is_empty() => Some(r::unmb64(mb)?),
        _ => None,
    };
    Ok(subj(r::verify_perception_attestation(
        &parse(credential_json)?,
        keys_self(public_key, issuer_did).with_rule(&rule),
        frame.as_deref(),
        now_iso,
    )?))
}

/// Verify a perception log segment against a signed attestation. `params_json`
/// is `{entries: [...], attestation: {...}, genesisPrevHash?}`. Returns `{ok,
/// reason}`.
pub fn verify_perception_segment(
    params_json: &str,
    public_key: &[u8],
    issuer_did: Option<&str>,
    now_iso: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_perception_segment",
        &["attestation", "entries", "genesisPrevHash", "now"],
    )?;
    let entries = garr(&p, "entries")?;
    let att = p.get("attestation").cloned().unwrap_or(Value::Null);
    let genesis = gos(&p, "genesisPrevHash")?;
    let res = r::verify_perception_segment(
        &entries,
        &att,
        keys_self(public_key, issuer_did).with_rule(&rule),
        genesis.as_deref(),
        now_iso,
    )?;
    Ok(json!({"ok": res.ok, "reason": res.reason}).to_string())
}
// ---- delegation lease -----------------------------------------------------

pub fn build_delegation_lease(signer_seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_delegation_lease_ed25519(signer_seed, params_json)
    })
}

fn build_delegation_lease_ed25519(signer_seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_delegation_lease",
        &[
            "issuerDid",
            "robotDid",
            "leaseId",
            "scope",
            "parentLeaseId",
            "validFrom",
            "validUntil",
        ],
    )?;
    let params = r::BuildDelegationLease {
        issuer_did: gs(&p, "issuerDid")?,
        robot_did: gs(&p, "robotDid")?,
        lease_id: gs(&p, "leaseId")?,
        scope: p.get("scope").cloned().unwrap_or(Value::Null),
        parent_lease_id: gos(&p, "parentLeaseId")?,
        valid_from: gs(&p, "validFrom")?,
        valid_until: gs(&p, "validUntil")?,
    };
    Ok(r::build_delegation_lease(signer_seed, &params)?.to_string())
}

/// Verify a delegation lease at `now_iso`, the verifier's clock (the wrappers
/// pass the host clock when their caller gives none; an empty or malformed
/// clock is an error). The lease must be for `expected_robot`; the key is
/// trusted for `issuer_did` (without one, only for a did:key issuer).
pub fn verify_delegation_lease(
    credential_json: &str,
    public_key: &[u8],
    now_iso: &str,
    parent_scope_json: Option<&str>,
    issuer_did: Option<&str>,
    expected_robot: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let parent = opt_obj(parent_scope_json)?;
    Ok(subj(r::verify_delegation_lease(
        &parse(credential_json)?,
        keys_for(public_key, issuer_did).with_rule(&rule),
        expected_robot,
        parent.as_ref(),
        None,
        now_iso,
    )?))
}

/// Verify a lease chain. `params_json` is `{leases: [...], publicKeys: {did:
/// keyB64url}, expectedRobot, rootIssuers: [...], now?}`. Returns `{ok, leaf}`.
pub fn verify_lease_chain(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_lease_chain",
        &[
            "expectedRobot",
            "leases",
            "publicKeys",
            "rootIssuers",
            "now",
        ],
    )?;
    let leases = garr(&p, "leases")?;
    let keys = owner_keys(p.get("publicKeys").unwrap_or(&Value::Null))?;
    let map = Keys::map_of(keys.into_iter().map(|k| (k.did, k.public_key)));
    let roots: HashSet<String> = gstrs(&p, "rootIssuers")?.into_iter().collect();
    let now = now_or(&p, host_now)?;
    let leaf = r::verify_lease_chain(
        &leases,
        Keys::Map(&map).with_rule(&rule),
        &gs(&p, "expectedRobot")?,
        &roots,
        &now,
    )?;
    Ok(json!({"ok": leaf.is_some(), "leaf": leaf}).to_string())
}

/// Decide whether a verified lease subject permits a proposed action.
/// `params_json` is `{subject, action, credential?, now?}` where `action` is the
/// same shape as [`check_physical_action`]'s action object. Without `now`, the
/// window is checked against `host_now`, the host clock the wrapper supplies.
/// Decide whether a lease permits an action. `params_json` is `{subject,
/// action, credential, publicKeys?: {did: keyB64url}, trustedIssuers?: [...],
/// now?}`. The lease credential is verified again under `publicKeys` (or, with
/// none, a did:key issuer named in `trustedIssuers`), so a re-dated copy fails.
pub fn lease_permits(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<bool> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "lease_permits",
        &[
            "subject",
            "action",
            "credential",
            "publicKeys",
            "trustedIssuers",
            "now",
        ],
    )?;
    let subject = p.get("subject").cloned().unwrap_or(Value::Null);
    let action = action_from(p.get("action").unwrap_or(&Value::Null))?;
    let credential = p.get("credential").filter(|v| !v.is_null()).cloned();
    let now = now_or(&p, host_now)?;
    let keys = KeyIn::from(&p, "publicKeys")?;
    let trusted = trusted_of(&p)?;
    r::lease_permits(
        &subject,
        &action,
        credential.as_ref(),
        keys.keys(&rule),
        trusted.as_ref(),
        &now,
    )
}

// ---- physical quorum ------------------------------------------------------

pub fn build_action_approval(approver_seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_action_approval_ed25519(approver_seed, params_json)
    })
}

fn build_action_approval_ed25519(approver_seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_action_approval",
        &[
            "actionId",
            "approverDid",
            "decision",
            "robotDid",
            "validFrom",
            "validUntil",
            "now",
        ],
    )?;
    let params = r::BuildActionApproval {
        approver_did: gs(&p, "approverDid")?,
        action_id: gs(&p, "actionId")?,
        robot_did: gs(&p, "robotDid")?,
        decision: gos(&p, "decision")?.unwrap_or_else(|| r::APPROVE.to_string()),
        valid_from: gs(&p, "validFrom")?,
        valid_until: gos(&p, "validUntil")?,
    };
    Ok(r::build_action_approval(approver_seed, &params)?.to_string())
}

/// Verify a quorum authorization. `params_json` is `{approvals: [...], actionId,
/// robotDid, approverKeys: {did: keyB64url, ...}, threshold, approverSet?: [...],
/// now?}`. Each `approverKeys` value is the approver's Ed25519 public key as a
/// base64url-no-pad string (the same encoding as a JWK `x`). Without `now`, the
/// approval windows are checked against `host_now`, the host clock the wrapper
/// supplies. A present field of the wrong type (a non-list `approvals` or
/// `approverSet`, a non-integer `threshold`) is an error. Returns
/// `{authorized, approvers: [...]}`.
pub fn verify_action_authorization(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;

    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_action_authorization",
        &[
            "actionId",
            "approvals",
            "approverKeys",
            "approverSet",
            "maxApprovalSeconds",
            "robotDid",
            "threshold",
            "now",
        ],
    )?;
    let approvals: Vec<Value> = garr(&p, "approvals")?;
    let action_id = gs(&p, "actionId")?;
    let robot_did = gs(&p, "robotDid")?;
    let threshold = gi(&p, "threshold")?;

    let mut keys: Vec<r::ApproverKey> = Vec::new();
    let key_map = match present(&p, "approverKeys") {
        None => None,
        Some(Value::Object(o)) => Some(o),
        Some(_) => return Err(wrong_type("approverKeys", "an object")),
    };
    if let Some(obj) = key_map {
        for (did, key) in obj {
            let b64 = key
                .as_str()
                .ok_or_else(|| CoreError::Json("approverKeys values must be base64url".into()))?;
            let public_key = URL_SAFE_NO_PAD
                .decode(b64)
                .map_err(|e| CoreError::Json(format!("bad base64url: {e}")))?;
            keys.push(r::ApproverKey {
                did: did.clone(),
                public_key,
            });
        }
    }

    let approver_set: Option<HashSet<String>> =
        gostrs(&p, "approverSet")?.map(|v| v.into_iter().collect());
    let now = now_or(&p, host_now)?;

    let (authorized, approvers) = r::verify_action_authorization_with(
        &approvals,
        &action_id,
        &robot_did,
        &keys,
        threshold,
        approver_set.as_ref(),
        oint(&p, "maxApprovalSeconds")?.unwrap_or(r::MAX_APPROVAL_SECONDS),
        &now,
        Some(&rule),
    )?;
    Ok(json!({"authorized": authorized, "approvers": approvers}).to_string())
}

// ---- robot lifecycle ------------------------------------------------------

fn owner_keys(v: &Value) -> Result<Vec<r::OwnerKey>> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    let mut keys: Vec<r::OwnerKey> = Vec::new();
    if !v.is_null() && !v.is_object() {
        return Err(wrong_type("publicKeys", "an object"));
    }
    if let Some(obj) = v.as_object() {
        for (did, key) in obj {
            let b64 = key
                .as_str()
                .ok_or_else(|| CoreError::Json("publicKeys values must be base64url".into()))?;
            let public_key = URL_SAFE_NO_PAD
                .decode(b64)
                .map_err(|e| CoreError::Json(format!("bad base64url: {e}")))?;
            keys.push(r::OwnerKey {
                did: did.clone(),
                public_key,
            });
        }
    }
    Ok(keys)
}

pub fn build_ownership_transfer(current_owner_seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_ownership_transfer_ed25519(current_owner_seed, params_json)
    })
}

fn build_ownership_transfer_ed25519(
    current_owner_seed: &[u8],
    params_json: &str,
) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_ownership_transfer",
        &[
            "credentialId",
            "fromOwner",
            "issuerDid",
            "prevTransferId",
            "robotDid",
            "toOwner",
            "validFrom",
            "now",
        ],
    )?;
    let params = r::BuildOwnershipTransfer {
        issuer_did: gs(&p, "issuerDid")?,
        robot_did: gs(&p, "robotDid")?,
        to_owner: gs(&p, "toOwner")?,
        from_owner: gos(&p, "fromOwner")?,
        prev_transfer_id: gos(&p, "prevTransferId")?,
        credential_id: gs(&p, "credentialId")?,
        valid_from: gs(&p, "validFrom")?,
    };
    Ok(r::build_ownership_transfer(current_owner_seed, &params)?.to_string())
}

pub fn verify_ownership_transfer(
    credential_json: &str,
    public_key: &[u8],
    issuer_did: Option<&str>,
    robot_did: Option<&str>,
    now_iso: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    Ok(subj(r::verify_ownership_transfer(
        &parse(credential_json)?,
        keys_self(public_key, issuer_did).with_rule(&rule),
        robot_did.filter(|r| !r.is_empty()),
        now_iso,
    )?))
}
/// Verify a chain of custody. `params_json` is `{transfers: [...], publicKeys:
/// {did: keyB64url, ...}, robotDid, originOwner?, custodyHead?, historyOnly?,
/// maxAgeSeconds?, challenge?, now?}` where each `publicKeys` value is an
/// Ed25519 public key as a base64url-no-pad string (the owners', and the
/// robot's unless it is a did:key). Returns `{ok, currentOwner, lastOwner}`:
/// `currentOwner` is set only when the robot's `custodyHead` confirmed it.
pub fn verify_custody_chain(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_custody_chain",
        &[
            "challenge",
            "custodyHead",
            "historyOnly",
            "maxAgeSeconds",
            "originOwner",
            "publicKeys",
            "robotDid",
            "transfers",
            "now",
        ],
    )?;
    let transfers: Vec<Value> = garr(&p, "transfers")?;
    let keys = owner_keys(p.get("publicKeys").unwrap_or(&Value::Null))?;
    let origin = gos(&p, "originOwner")?;
    let robot = gs(&p, "robotDid")?;
    let now = now_or(&p, host_now)?;
    let head = present(&p, "custodyHead");
    let challenge = gos(&p, "challenge")?;
    let history_only = match p.get("historyOnly") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(wrong_type("historyOnly", "true or false")),
    };
    let max_age =
        match p.get("maxAgeSeconds") {
            None | Some(Value::Null) => None,
            Some(v) => Some(v.as_i64().filter(|n| *n > 0).ok_or_else(|| {
                wrong_type("maxAgeSeconds", "a positive whole number of seconds")
            })?),
        };
    let check = r::CustodyCheck {
        head,
        history_only,
        max_age_seconds: max_age,
        challenge: challenge.as_deref(),
        rule: Some(&rule),
    };
    let res = r::verify_custody_chain(&transfers, &keys, &robot, origin.as_deref(), &now, &check)?;
    Ok(json!({
        "ok": res.ok,
        "currentOwner": res.current_owner,
        "lastOwner": res.last_owner,
    })
    .to_string())
}

/// Build a robot's custody head. `params_json` is `{robotDid, owner,
/// headTransferId?, attestedAt?, challenge?}`; `attestedAt` defaults to now.
pub fn build_custody_head(robot_seed: &[u8], params_json: &str, host_now: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_custody_head_ed25519(robot_seed, params_json, host_now)
    })
}

fn build_custody_head_ed25519(
    robot_seed: &[u8],
    params_json: &str,
    host_now: &str,
) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_custody_head",
        &[
            "attestedAt",
            "challenge",
            "headTransferId",
            "owner",
            "robotDid",
            "now",
        ],
    )?;
    let attested = match gos(&p, "attestedAt")? {
        Some(t) => t,
        None => host_now.to_string(),
    };
    let params = r::BuildCustodyHead {
        robot_did: gs(&p, "robotDid")?,
        owner: gs(&p, "owner")?,
        head_transfer_id: gos(&p, "headTransferId")?,
        attested_at: attested,
        challenge: gos(&p, "challenge")?,
    };
    Ok(r::build_custody_head(robot_seed, &params)?.to_string())
}
pub fn build_key_rotation(old_key_seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_key_rotation_ed25519(old_key_seed, params_json)
    })
}

fn build_key_rotation_ed25519(old_key_seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_key_rotation",
        &["newKey", "reason", "robotDid", "validFrom", "now"],
    )?;
    let params = r::BuildKeyRotation {
        robot_did: gs(&p, "robotDid")?,
        new_key_multibase: gs(&p, "newKey")?,
        reason: gos(&p, "reason")?,
        valid_from: gs(&p, "validFrom")?,
    };
    Ok(r::build_key_rotation(old_key_seed, &params)?.to_string())
}

/// Verify a key rotation. `old_public_key` is the key the caller trusts as the
/// robot's current key (bare); `robot_did`, when given, pins the robot.
pub fn verify_key_rotation(
    credential_json: &str,
    old_public_key: &[u8],
    robot_did: Option<&str>,
    now_iso: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    Ok(subj(r::verify_key_rotation(
        &parse(credential_json)?,
        Keys::Bare(old_public_key).with_rule(&rule),
        robot_did.filter(|r| !r.is_empty()),
        now_iso,
    )?))
}
/// Verify a key history. `params_json` is `{rotations: [...], originKey,
/// robotDid?, now?}`. Each rotation's key comes from its own multibase, so no
/// key map is taken. Returns `{ok, currentKey}`.
pub fn verify_key_history(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_key_history",
        &["originKey", "robotDid", "rotations", "now"],
    )?;
    let rotations: Vec<Value> = garr(&p, "rotations")?;
    let origin_key = gs(&p, "originKey")?;
    let robot = gos(&p, "robotDid")?;
    let now = now_or(&p, host_now)?;
    let (ok, current) =
        r::verify_key_history(&rotations, &origin_key, robot.as_deref(), &now, Some(&rule))?;
    Ok(json!({"ok": ok, "currentKey": current}).to_string())
}
pub fn build_decommission(signer_seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_decommission_ed25519(signer_seed, params_json)
    })
}

fn build_decommission_ed25519(signer_seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_decommission",
        &[
            "finalDisposition",
            "issuerDid",
            "reason",
            "robotDid",
            "validFrom",
            "validUntil",
            "now",
        ],
    )?;
    let params = r::BuildDecommission {
        issuer_did: gs(&p, "issuerDid")?,
        robot_did: gs(&p, "robotDid")?,
        reason: gs(&p, "reason")?,
        final_disposition: gos(&p, "finalDisposition")?,
        valid_from: gs(&p, "validFrom")?,
        valid_until: gos(&p, "validUntil")?,
    };
    Ok(r::build_decommission(signer_seed, &params)?.to_string())
}

pub fn verify_decommission(
    credential_json: &str,
    public_key: &[u8],
    trusted_authorities_json: Option<&str>,
    issuer_did: Option<&str>,
    now_iso: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let trusted = trusted_set(trusted_authorities_json, "trustedAuthorities")?;
    Ok(subj(r::verify_decommission(
        &parse(credential_json)?,
        keys_for(public_key, issuer_did).with_rule(&rule),
        trusted.as_ref(),
        None,
        now_iso,
    )?))
}
// ---- regulatory conformance -----------------------------------------------

/// Check a credential set against a named profile and return the report.
/// `credentials_json` is a JSON array of credentials, or an object
/// `{credentials: [...], robotDid}` that binds the report to one robot (only
/// credentials about that robot count, and the report carries `robotDid`).
pub fn check_conformance(credentials_json: &str, profile_id: &str) -> Result<String> {
    let input = parse(credentials_json)?;
    let (credentials, robot) = match &input {
        Value::Array(a) => (a.clone(), None),
        Value::Object(_) => {
            known_params(&input, "check_conformance", &["credentials", "robotDid"])?;
            (garr(&input, "credentials")?, gos(&input, "robotDid")?)
        }
        _ => {
            return Err(CoreError::Json(
                "credentials must be a JSON array or {credentials, robotDid}".into(),
            ))
        }
    };
    Ok(r::check_conformance_for(&credentials, profile_id, robot.as_deref())?.to_string())
}

/// Multibase SHA-256 of the JCS-canonical report.
pub fn report_digest(report_json: &str) -> Result<String> {
    Ok(r::report_digest(&parse(report_json)?))
}

/// Build a signed `RobotConformanceAttestation`. `params_json` is `{issuerDid,
/// robotDid, report, validFrom, validUntil?}` where `report` comes from
/// [`check_conformance`].
pub fn build_conformance_attestation(signer_seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_conformance_attestation_ed25519(signer_seed, params_json)
    })
}

fn build_conformance_attestation_ed25519(signer_seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_conformance_attestation",
        &[
            "issuerDid",
            "report",
            "robotDid",
            "validFrom",
            "validUntil",
            "now",
        ],
    )?;
    let params = r::BuildConformanceAttestation {
        issuer_did: gs(&p, "issuerDid")?,
        robot_did: gs(&p, "robotDid")?,
        report: p.get("report").cloned().unwrap_or(Value::Null),
        valid_from: gs(&p, "validFrom")?,
        valid_until: gos(&p, "validUntil")?,
    };
    Ok(r::build_conformance_attestation(signer_seed, &params)?.to_string())
}

pub fn verify_conformance_attestation(
    credential_json: &str,
    public_key: &[u8],
    issuer_did: Option<&str>,
    now_iso: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    Ok(subj(r::verify_conformance_attestation(
        &parse(credential_json)?,
        keys_for(public_key, issuer_did).with_rule(&rule),
        None,
        None,
        now_iso,
    )?))
}
// ---- post-quantum robot credentials --------------------------------------

pub fn sign_pq(
    credential_json: &str,
    ed25519_seed: &[u8],
    mldsa_secret: &[u8],
    mldsa_public: &[u8],
    created: &str,
) -> Result<String> {
    let ml = crate::pq::MlDsaKeyPair::from_bytes(mldsa_secret, mldsa_public)?;
    Ok(r::sign_pq(&parse(credential_json)?, ed25519_seed, &ml, created)?.to_string())
}

pub fn is_pq(credential_json: &str) -> Result<bool> {
    Ok(r::is_pq(&parse(credential_json)?))
}

/// Verify a hybrid robot credential. `mldsa_public` is raw 1312-byte bytes or
/// an ML-DSA-44 Multikey string carried as UTF-8 bytes.
pub fn verify_pq(
    credential_json: &str,
    ed25519_public: &[u8],
    mldsa_public: &[u8],
) -> Result<bool> {
    let resolved = r::resolve_mldsa_public(mldsa_public)?;
    r::verify_pq(&parse(credential_json)?, ed25519_public, &resolved)
}

/// Dual verify auto-detected from the proof. `mldsa_public`, when present, is
/// raw key bytes or an ML-DSA Multikey string carried as UTF-8 bytes; a
/// hybrid credential requires it. A classical credential is refused unless
/// `require_post_quantum` is false and no ML-DSA key is given.
pub fn verify_robot_credential(
    credential_json: &str,
    ed25519_public: &[u8],
    mldsa_public: Option<&[u8]>,
    issuer_did: Option<&str>,
    now_iso: &str,
    require_post_quantum: bool,
) -> Result<bool> {
    let cred = parse(credential_json)?;
    // An ML-DSA-44 source given as a JSON object is a {did: multikey} map.
    // Input of exactly the raw key length is always the raw key: a raw key
    // may begin with the byte `{`, and a map that names any key is longer
    // (one ML-DSA-44 Multikey alone is 1,796 characters).
    if let Some(raw) = mldsa_public.filter(|b| {
        crate::pq::MlDsaLevel::of_public_len(b.len()).is_none() && b.first() == Some(&b'{')
    }) {
        crate::nesting::check_text(raw)?;
        let m: Value = serde_json::from_slice(raw)
            .map_err(|e| CoreError::Json(format!("mldsa key map: {e}")))?;
        let mut map = alloc::collections::BTreeMap::new();
        for (d, k) in m.as_object().into_iter().flatten() {
            let k = k
                .as_str()
                .ok_or_else(|| CoreError::Json("mldsa key map values must be strings".into()))?;
            map.insert(d.clone(), k.as_bytes().to_vec());
        }
        return r::verify_robot_credential_keyed(
            &cred,
            keys_self(ed25519_public, issuer_did),
            Some(Keys::Map(&map)),
            None,
            now_iso,
            require_post_quantum,
        );
    }
    r::verify_robot_credential_with(
        &cred,
        keys_self(ed25519_public, issuer_did),
        mldsa_public,
        None,
        now_iso,
        require_post_quantum,
    )
}
pub fn migrate_to_pq(
    credential_json: &str,
    ed25519_seed: &[u8],
    mldsa_secret: &[u8],
    mldsa_public: &[u8],
    created: &str,
) -> Result<String> {
    let ml = crate::pq::MlDsaKeyPair::from_bytes(mldsa_secret, mldsa_public)?;
    Ok(r::migrate_to_pq(&parse(credential_json)?, ed25519_seed, &ml, created)?.to_string())
}

// ---- cross-embodiment identity continuity ---------------------------------

pub fn build_embodiment(agent_seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_embodiment_ed25519(agent_seed, params_json)
    })
}

fn build_embodiment_ed25519(agent_seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_embodiment",
        &[
            "agentDid",
            "body",
            "bodyHardwareRoot",
            "embodiedAt",
            "fromBody",
            "validUntil",
            "now",
        ],
    )?;
    let params = r::BuildEmbodiment {
        agent_did: gs(&p, "agentDid")?,
        body_did: gs(&p, "body")?,
        body_hardware_root: gs(&p, "bodyHardwareRoot")?,
        from_body: gos(&p, "fromBody")?,
        embodied_at: gs(&p, "embodiedAt")?,
        valid_until: gos(&p, "validUntil")?,
    };
    Ok(r::build_embodiment(agent_seed, &params)?.to_string())
}

pub fn verify_embodiment(
    credential_json: &str,
    agent_public_key: &[u8],
    issuer_did: Option<&str>,
    now_iso: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    Ok(subj(r::verify_embodiment(
        &parse(credential_json)?,
        keys_self(agent_public_key, issuer_did).with_rule(&rule),
        None,
        now_iso,
    )?))
}
/// Verify a continuity chain under one agent key. `params_json` is
/// `{embodiments: [...], originBody?, agentDid?, bodyHardwareRoots?: {body:
/// rootMb}, now?}`; `agent_public_key` is the agent's Ed25519 public key,
/// trusted for `agentDid` (or, without one, only for a did:key agent).
/// Returns `{ok, currentBody}`.
pub fn verify_continuity_chain(
    params_json: &str,
    agent_public_key: &[u8],
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_continuity_chain",
        &[
            "agentDid",
            "bodyHardwareRoots",
            "embodiments",
            "originBody",
            "now",
        ],
    )?;
    let embodiments: Vec<Value> = garr(&p, "embodiments")?;
    let origin = gos(&p, "originBody")?;
    let agent = gos(&p, "agentDid")?;
    let roots: Option<alloc::collections::BTreeMap<String, String>> =
        match p.get("bodyHardwareRoots") {
            None | Some(Value::Null) => None,
            Some(Value::Object(o)) => Some(
                o.iter()
                    .map(|(k, v)| {
                        v.as_str()
                            .map(|s| (k.clone(), s.to_string()))
                            .ok_or_else(|| wrong_type("bodyHardwareRoots", "an object of strings"))
                    })
                    .collect::<Result<_>>()?,
            ),
            Some(_) => return Err(wrong_type("bodyHardwareRoots", "an object")),
        };
    let now = now_or(&p, host_now)?;
    let (ok, current) = r::verify_continuity_chain(
        &embodiments,
        keys_self(agent_public_key, agent.as_deref()).with_rule(&rule),
        origin.as_deref(),
        roots.as_ref(),
        &now,
    )?;
    Ok(json!({"ok": ok, "currentBody": current}).to_string())
}
/// Check that no two embodiments place the agent in different bodies with
/// overlapping active windows. `params_json` is `{embodiments: [...]}`. Returns
/// `{ok, conflict}` where conflict, when present, is `{bodyA, bodyB}`.
pub fn check_no_fork(params_json: &str) -> Result<String> {
    check_no_fork_with(params_json, LogLimits::DEFAULT)
}

pub(crate) fn check_no_fork_with(params_json: &str, limits: LogLimits) -> Result<String> {
    let p = parse_long_with(params_json, limits)?;
    known_params(&p, "check_no_fork_with", &["embodiments", "now"])?;
    let embodiments: Vec<Value> = garr(&p, "embodiments")?;
    let (ok, conflict) = r::check_no_fork(&embodiments)?;
    let conflict_json = conflict
        .map(|c| json!({"bodyA": c.body_a, "bodyB": c.body_b}))
        .unwrap_or(Value::Null);
    Ok(json!({"ok": ok, "conflict": conflict_json}).to_string())
}

// ---- physical custody handoff ---------------------------------------------

fn actor_keys(v: &Value) -> Result<Vec<r::ActorKey>> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    let mut keys: Vec<r::ActorKey> = Vec::new();
    if !v.is_null() && !v.is_object() {
        return Err(wrong_type("publicKeys", "an object"));
    }
    if let Some(obj) = v.as_object() {
        for (did, key) in obj {
            let b64 = key
                .as_str()
                .ok_or_else(|| CoreError::Json("publicKeys values must be base64url".into()))?;
            let public_key = URL_SAFE_NO_PAD
                .decode(b64)
                .map_err(|e| CoreError::Json(format!("bad base64url: {e}")))?;
            keys.push(r::ActorKey {
                did: did.clone(),
                public_key,
            });
        }
    }
    Ok(keys)
}

pub fn build_handoff(receiver_seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_handoff_ed25519(receiver_seed, params_json)
    })
}

fn build_handoff_ed25519(receiver_seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_handoff",
        &[
            "condition",
            "credentialId",
            "fromActor",
            "handoffAt",
            "prevHandoffId",
            "release",
            "taskId",
            "toActor",
            "validUntil",
            "now",
        ],
    )?;
    let params = r::BuildHandoff {
        task_id: gs(&p, "taskId")?,
        from_actor: gs(&p, "fromActor")?,
        to_actor: gs(&p, "toActor")?,
        condition: gos(&p, "condition")?,
        handoff_at: gs(&p, "handoffAt")?,
        valid_until: gos(&p, "validUntil")?,
        release: p.get("release").filter(|v| !v.is_null()).cloned(),
        prev_handoff_id: gos(&p, "prevHandoffId")?,
        credential_id: gs(&p, "credentialId")?,
    };
    Ok(r::build_handoff(receiver_seed, &params)?.to_string())
}

/// Build a signed custody release. `params_json` is `{releaserDid, taskId,
/// toActor, releasedAt}`.
pub fn build_release(releaser_seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_release_ed25519(releaser_seed, params_json)
    })
}

fn build_release_ed25519(releaser_seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_release",
        &["releasedAt", "releaserDid", "taskId", "toActor", "now"],
    )?;
    Ok(r::build_release(
        releaser_seed,
        &gs(&p, "releaserDid")?,
        &gs(&p, "taskId")?,
        &gs(&p, "toActor")?,
        &gs(&p, "releasedAt")?,
    )?
    .to_string())
}

pub fn verify_handoff(
    credential_json: &str,
    receiver_public_key: &[u8],
    issuer_did: Option<&str>,
    now_iso: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    Ok(subj(r::verify_handoff(
        &parse(credential_json)?,
        keys_self(receiver_public_key, issuer_did).with_rule(&rule),
        r::HandoffCheck::default(),
        now_iso,
    )?))
}
/// Verify a custody chain. `params_json` is `{handoffs: [...], publicKeys: {did:
/// keyB64url, ...}, taskId, originActor?, requireRelease? (default true),
/// now?}` where each `publicKeys` value is an actor's Ed25519 public key as a
/// base64url-no-pad string. Returns `{ok, currentHolder}`.
pub fn verify_handoff_chain(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_handoff_chain",
        &[
            "handoffs",
            "originActor",
            "publicKeys",
            "requireRelease",
            "taskId",
            "now",
        ],
    )?;
    let handoffs: Vec<Value> = garr(&p, "handoffs")?;
    let keys = actor_keys(p.get("publicKeys").unwrap_or(&Value::Null))?;
    let origin = gos(&p, "originActor")?;
    let task = gs(&p, "taskId")?;
    let require_release = match p.get("requireRelease") {
        None | Some(Value::Null) => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(wrong_type("requireRelease", "true or false")),
    };
    let now = now_or(&p, host_now)?;
    let (ok, current) = r::verify_handoff_chain(
        &handoffs,
        &keys,
        &task,
        origin.as_deref(),
        require_release,
        &now,
        Some(&rule),
    )?;
    Ok(json!({"ok": ok, "currentHolder": current}).to_string())
}
/// Return the actor holding the task at ISO time `at`. `params_json` is
/// `{handoffs: [...], at}`. Returns `{holder}` where holder is the actor DID or
/// null.
pub fn holder_at(params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(&p, "holder_at", &["at", "handoffs", "now"])?;
    let handoffs: Vec<Value> = garr(&p, "handoffs")?;
    let at = gs(&p, "at")?;
    let holder = r::holder_at(&handoffs, &at);
    Ok(json!({"holder": holder}).to_string())
}

/// Localize the first attested condition change. `params_json` is `{handoffs:
/// [...]}`. Returns `{change}` where change, when present, is `{responsibleHolder,
/// fromCondition, toCondition}`, else null.
pub fn locate_condition_change(params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(&p, "locate_condition_change", &["handoffs", "now"])?;
    let handoffs: Vec<Value> = garr(&p, "handoffs")?;
    let change = r::locate_condition_change(&handoffs)
        .map(|c| {
            json!({
                "responsibleHolder": c.responsible_holder,
                "fromCondition": c.from_condition,
                "toCondition": c.to_condition,
            })
        })
        .unwrap_or(Value::Null);
    Ok(json!({"change": change}).to_string())
}

// ---- robot-to-infrastructure bounded access -------------------------------

pub fn build_access_grant(operator_seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_access_grant_ed25519(operator_seed, params_json)
    })
}

fn build_access_grant_ed25519(operator_seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_access_grant",
        &[
            "operatorDid",
            "robotDid",
            "resource",
            "operations",
            "zone",
            "grantedAt",
            "validUntil",
        ],
    )?;
    let params = r::BuildAccessGrant {
        operator_did: gs(&p, "operatorDid")?,
        robot_did: gs(&p, "robotDid")?,
        resource: gs(&p, "resource")?,
        operations: gstrs(&p, "operations")?,
        zone: gos(&p, "zone")?,
        granted_at: gs(&p, "grantedAt")?,
        valid_until: gos(&p, "validUntil")?,
    };
    Ok(r::build_access_grant(operator_seed, &params)?.to_string())
}

/// Verify an access grant. `params_json` is `{grant: {...}, operatorDid?, now?}`
/// (the key is trusted for `operatorDid`; without it, only for a did:key
/// operator) or the bare
/// grant). Without `now`, the window is checked against `host_now`, the host
/// clock the wrapper supplies. Returns the credentialSubject on success, the
/// JSON literal `null` if invalid.
pub fn verify_access_grant(
    credential_json: &str,
    operator_public_key: &[u8],
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(credential_json)?;
    let (grant, now, operator, trusted) = match p.get("grant") {
        Some(g) => (
            {
                known_params(
                    &p,
                    "verify_access_grant",
                    &["grant", "operatorDid", "trustedOperators", "now"],
                )?;
                g.clone()
            },
            now_or(&p, host_now)?,
            gos(&p, "operatorDid")?,
            gostrs(&p, "trustedOperators")?.map(|v| v.into_iter().collect::<HashSet<_>>()),
        ),
        None => (p.clone(), host_now.to_string(), None, None),
    };
    // An empty operator key is no key source: the grant then verifies only
    // when its did:key operator is in `trustedOperators`.
    Ok(subj(r::verify_access_grant(
        &grant,
        keys_for(operator_public_key, operator.as_deref()).with_rule(&rule),
        trusted.as_ref(),
        &now,
    )?))
}

pub fn build_access_request(robot_seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_access_request_ed25519(robot_seed, params_json)
    })
}

fn build_access_request_ed25519(robot_seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_access_request",
        &[
            "robotDid",
            "resource",
            "operation",
            "requestedAt",
            "nonce",
            "zone",
        ],
    )?;
    let params = r::BuildAccessRequest {
        robot_did: gs(&p, "robotDid")?,
        resource: gs(&p, "resource")?,
        operation: gs(&p, "operation")?,
        requested_at: gs(&p, "requestedAt")?,
        nonce: gs(&p, "nonce")?,
        zone: gos(&p, "zone")?,
    };
    Ok(r::build_access_request(robot_seed, &params)?.to_string())
}

/// Decide, offline, whether to allow the requested access. `params_json` is
/// `{grant: {...}, request: {...}, operatorDid?, robotDid?, seenNonces?: [...],
/// now?}` (each key is
/// trusted for the named DID; without one, only for a did:key party). Without
/// `now`, the grant window is
/// checked against `host_now`, the host clock the wrapper supplies. The request
/// must be at most 60 s old and its nonce not in `seenNonces`. Returns `{ok,
/// reasons, nonce}`; record `nonce` when `ok`.
pub fn authorize_access(
    params_json: &str,
    operator_public_key: &[u8],
    robot_public_key: &[u8],
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "authorize_access",
        &[
            "clockSkewSeconds",
            "grant",
            "maxRequestAgeSeconds",
            "operatorDid",
            "request",
            "robotDid",
            "seenNonces",
            "trustedOperators",
            "now",
        ],
    )?;
    let grant = p.get("grant").cloned().unwrap_or(Value::Null);
    let request = p.get("request").cloned().unwrap_or(Value::Null);
    let now = now_or(&p, host_now)?;
    let operator = gos(&p, "operatorDid")?;
    let robot = gos(&p, "robotDid")?;
    // The facade holds no state: the caller passes the nonces it has already
    // accepted and records the returned nonce when access is allowed.
    let mut seen: HashSet<String> = gstrs(&p, "seenNonces")?.into_iter().collect();
    let before = seen.clone();
    let trusted: Option<HashSet<String>> =
        gostrs(&p, "trustedOperators")?.map(|v| v.into_iter().collect());
    let mut replay = r::RequestReplay::new(&mut seen);
    replay.trusted_operators = trusted.as_ref();
    if let Some(age) = oint(&p, "maxRequestAgeSeconds")? {
        replay.max_age_seconds = age;
    }
    if let Some(skew) = oint(&p, "clockSkewSeconds")? {
        replay.clock_skew_seconds = skew;
    }
    let res = r::authorize_access(
        &grant,
        &request,
        keys_for(operator_public_key, operator.as_deref()).with_rule(&rule),
        keys_self(robot_public_key, robot.as_deref()).with_rule(&rule),
        replay,
        &now,
    )?;
    let nonce = seen.difference(&before).next().cloned();
    Ok(json!({"ok": res.ok, "reasons": res.reasons, "nonce": nonce}).to_string())
}

/// Return true if `child` is a valid attenuation of `parent`. `params_json` is
/// `{parent: {...}, child: {...}}`. Returns `{ok}`.
pub fn attenuates_grant(params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(&p, "attenuates_grant", &["child", "parent", "now"])?;
    let parent = p.get("parent").cloned().unwrap_or(Value::Null);
    let child = p.get("child").cloned().unwrap_or(Value::Null);
    let ok = r::attenuates_grant(&parent, &child);
    Ok(json!({"ok": ok}).to_string())
}

// ---- fused-sensor provenance ----------------------------------------------

/// Deterministic multibase digest over an ordered list of input frame hashes.
/// `params_json` is `{inputFrameHashes: [...], version?}` (version "2", the
/// JCS array digest, by default; "1" is the legacy newline join).
pub fn fusion_inputs_digest(params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "fusion_inputs_digest",
        &["inputFrameHashes", "version", "now"],
    )?;
    let version = gos(&p, "version")?.unwrap_or_else(|| r::INPUTS_DIGEST_V2.to_string());
    r::fusion_inputs_digest_version(&gstrs(&p, "inputFrameHashes")?, &version)
}

/// Multibase SHA-256 of a raw fused output.
pub fn hash_fused_output(output: &[u8]) -> String {
    r::hash_fused_output(output)
}

/// Build a signed fused-perception attestation. `params_json` is `{robotDid,
/// fusionMethod, inputFrameHashes, fusedOutputMb?|fusedOutputHash?, capturedAt?,
/// validFrom, validUntil?}` where `fusedOutputMb` is a multibase-encoded raw
/// output.
pub fn build_fused_attestation(robot_seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_fused_attestation_ed25519(robot_seed, params_json)
    })
}

fn build_fused_attestation_ed25519(robot_seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_fused_attestation",
        &[
            "capturedAt",
            "fusedOutputHash",
            "fusedOutputMb",
            "fusionMethod",
            "inputFrameHashes",
            "robotDid",
            "validFrom",
            "validUntil",
            "now",
        ],
    )?;
    let fused_output = match gos(&p, "fusedOutputMb")? {
        Some(mb) if !mb.is_empty() => Some(r::unmb64(&mb)?),
        _ => None,
    };
    let params = r::BuildFusedAttestation {
        robot_did: gs(&p, "robotDid")?,
        fusion_method: gs(&p, "fusionMethod")?,
        input_frame_hashes: gstrs(&p, "inputFrameHashes")?,
        fused_output,
        fused_output_hash: gos(&p, "fusedOutputHash")?,
        captured_at: gos(&p, "capturedAt")?,
        valid_from: gs(&p, "validFrom")?,
        valid_until: gos(&p, "validUntil")?,
    };
    Ok(r::build_fused_attestation(robot_seed, &params)?.to_string())
}

/// Verify a fused-perception attestation. When `fused_output_mb` is a non-empty
/// multibase string, the raw fused output is decoded and its hash compared to the
/// attested value. Returns the credentialSubject on success, `null` if invalid.
pub fn verify_fused_attestation(
    credential_json: &str,
    public_key: &[u8],
    fused_output_mb: Option<&str>,
    issuer_did: Option<&str>,
    now_iso: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let fused_output = match fused_output_mb {
        Some(mb) if !mb.is_empty() => Some(r::unmb64(mb)?),
        _ => None,
    };
    Ok(subj(r::verify_fused_attestation(
        &parse(credential_json)?,
        keys_self(public_key, issuer_did).with_rule(&rule),
        fused_output.as_deref(),
        now_iso,
    )?))
}

/// Confirm every input frame the attestation names was recorded in the robot's
/// perception log. `params_json` is `{credential: {...}, logEntries: [...]}`.
/// Returns `{ok, missing}`.
pub fn verify_fusion_inputs(params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_fusion_inputs",
        &["credential", "logEntries", "now"],
    )?;
    let credential = p.get("credential").cloned().unwrap_or(Value::Null);
    let entries = garr(&p, "logEntries")?;
    let res = r::verify_fusion_inputs(&credential, &entries);
    Ok(json!({"ok": res.ok, "missing": res.missing}).to_string())
}

// ---- wear and degradation attestation -------------------------------------

/// Build a signed wear attestation. `params_json` is `{robotDid, wearLevel,
/// metrics?, prevProof?, attestedAt?, validFrom, validUntil?}` where `metrics`, if
/// present, is an object carried through into the subject unchanged.
pub fn build_wear_attestation(robot_seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_wear_attestation_ed25519(robot_seed, params_json)
    })
}

fn build_wear_attestation_ed25519(robot_seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_wear_attestation",
        &[
            "attestedAt",
            "challenge",
            "metrics",
            "prevProof",
            "robotDid",
            "validFrom",
            "validUntil",
            "wearLevel",
            "now",
        ],
    )?;
    let params = r::BuildWearAttestation {
        robot_did: gs(&p, "robotDid")?,
        wear_level: gof(&p, "wearLevel")?.unwrap_or(0.0),
        metrics: p.get("metrics").filter(|v| !v.is_null()).cloned(),
        prev_proof: gos(&p, "prevProof")?,
        attested_at: gos(&p, "attestedAt")?,
        valid_from: gs(&p, "validFrom")?,
        valid_until: gos(&p, "validUntil")?,
        challenge: gos(&p, "challenge")?,
    };
    Ok(r::build_wear_attestation(robot_seed, &params)?.to_string())
}

/// Verify a wear attestation. Returns the credentialSubject on success, `null` if
/// invalid.
pub fn verify_wear_attestation(
    credential_json: &str,
    public_key: &[u8],
    issuer_did: Option<&str>,
    now_iso: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    Ok(subj(r::verify_wear_attestation(
        &parse(credential_json)?,
        keys_self(public_key, issuer_did).with_rule(&rule),
        now_iso,
    )?))
}

/// Verify an ordered wear history. `params_json` is `{attestations: [...],
/// robotDid?, maxAgeSeconds?, fromProof?, challenge?, now?}` (the key is trusted for `robotDid`; without it, only for a
/// did:key robot).
/// Returns `{ok, latest}` where `latest`, when `ok`, is the latest
/// credentialSubject.
pub fn verify_wear_chain(
    params_json: &str,
    public_key: &[u8],
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_wear_chain",
        &[
            "attestations",
            "challenge",
            "fromProof",
            "maxAgeSeconds",
            "robotDid",
            "now",
        ],
    )?;
    let attestations: Vec<Value> = garr(&p, "attestations")?;
    let robot = gos(&p, "robotDid")?;
    let now = now_or(&p, host_now)?;
    let from_proof = gos(&p, "fromProof")?;
    let challenge = gos(&p, "challenge")?;
    let max_age =
        match p.get("maxAgeSeconds") {
            None | Some(Value::Null) => None,
            Some(v) => Some(v.as_i64().filter(|n| *n > 0).ok_or_else(|| {
                wrong_type("maxAgeSeconds", "a positive whole number of seconds")
            })?),
        };
    let check = r::WearChainCheck {
        max_age_seconds: max_age,
        from_proof: from_proof.as_deref(),
        challenge: challenge.as_deref(),
    };
    let latest = r::verify_wear_chain(
        &attestations,
        keys_self(public_key, robot.as_deref()).with_rule(&rule),
        &now,
        &check,
    )?;
    Ok(json!({"ok": latest.is_some(), "latest": latest}).to_string())
}

/// Derive a physical scope narrowed for a wear level. `params_json` is `{scope:
/// {...}, wearLevel}`. Returns the narrowed scope JSON.
pub fn attenuate_for_wear(params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(&p, "attenuate_for_wear", &["scope", "wearLevel", "now"])?;
    let scope = p.get("scope").cloned().unwrap_or(Value::Null);
    let wear_level =
        gof(&p, "wearLevel")?.ok_or_else(|| wrong_type("wearLevel", "a number from 0.0 to 1.0"))?;
    Ok(r::attenuate_for_wear(&scope, wear_level)?.to_string())
}

// ---- bystander-consent evidence -------------------------------------------

/// Multibase SHA-256 of a raw capture.
pub fn hash_capture(capture: &[u8]) -> String {
    r::hash_capture(capture)
}

/// Build a signed bystander consent token. `params_json` is `{bystanderDid,
/// captureHash, robotDid, scope?, grantedAt, validUntil?}`.
pub fn build_consent_token(bystander_seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_consent_token_ed25519(bystander_seed, params_json)
    })
}

fn build_consent_token_ed25519(bystander_seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_consent_token",
        &[
            "bystanderDid",
            "captureHash",
            "grantedAt",
            "robotDid",
            "scope",
            "validUntil",
            "now",
        ],
    )?;
    let params = r::BuildConsentToken {
        bystander_did: gs(&p, "bystanderDid")?,
        capture_hash: gs(&p, "captureHash")?,
        robot_did: gs(&p, "robotDid")?,
        scope: gos(&p, "scope")?,
        granted_at: gs(&p, "grantedAt")?,
        valid_until: gos(&p, "validUntil")?,
    };
    Ok(r::build_consent_token(bystander_seed, &params)?.to_string())
}

/// Verify a bystander consent token bound to a capture and a robot. `params_json`
/// is `{token: {...}, captureHash, robotDid, bystanderDid?, now?}` (the key is
/// trusted for `bystanderDid`; without it, only for a did:key bystander). Returns the credentialSubject
/// on success, `null` if invalid. Without `now`, the window is checked against
/// `host_now`, the host clock the wrapper supplies.
pub fn verify_consent_token(
    params_json: &str,
    bystander_public_key: &[u8],
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_consent_token",
        &["bystanderDid", "captureHash", "robotDid", "token", "now"],
    )?;
    let token = p.get("token").cloned().unwrap_or(Value::Null);
    let bystander = gos(&p, "bystanderDid")?;
    Ok(subj(r::verify_consent_token(
        &token,
        keys_self(bystander_public_key, bystander.as_deref()).with_rule(&rule),
        &gs(&p, "captureHash")?,
        &gs(&p, "robotDid")?,
        &now_or(&p, host_now)?,
    )?))
}

/// Build a signed bystander-consent evidence credential. `params_json` is
/// `{robotDid, captureHash, basis, consentTokens?, redactionHash?, validFrom,
/// validUntil?}` where `consentTokens` is a list of signed token credentials.
pub fn build_consent_evidence(robot_seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_consent_evidence_ed25519(robot_seed, params_json)
    })
}

fn build_consent_evidence_ed25519(robot_seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_consent_evidence",
        &[
            "basis",
            "captureHash",
            "consentTokens",
            "redactionHash",
            "robotDid",
            "validFrom",
            "validUntil",
            "now",
        ],
    )?;
    let consent_tokens = garr(&p, "consentTokens")?;
    let params = r::BuildConsentEvidence {
        robot_did: gs(&p, "robotDid")?,
        capture_hash: gs(&p, "captureHash")?,
        basis: gs(&p, "basis")?,
        consent_tokens,
        redaction_hash: gos(&p, "redactionHash")?,
        valid_from: gs(&p, "validFrom")?,
        valid_until: gos(&p, "validUntil")?,
    };
    Ok(r::build_consent_evidence(robot_seed, &params)?.to_string())
}

/// Verify a bystander-consent evidence credential. `params_json` is `{evidence:
/// {...}, robotDid?, captureMb?, consentTokens?, bystanderKeys?, now?}` (the
/// robot key is trusted for `robotDid`; without it, only for a did:key robot) where `captureMb` is
/// the multibase-encoded raw capture and `bystanderKeys` maps a bystander DID to
/// its multibase public key. Returns the credentialSubject on success, `null` if
/// invalid. Without `now`, token windows are checked against `host_now`, the
/// host clock the wrapper supplies.
pub fn verify_consent_evidence(
    params_json: &str,
    robot_public_key: &[u8],
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_consent_evidence",
        &[
            "bystanderKeys",
            "captureMb",
            "consentTokens",
            "evidence",
            "robotDid",
            "now",
        ],
    )?;
    let evidence = p.get("evidence").cloned().unwrap_or(Value::Null);
    let capture = match gos(&p, "captureMb")? {
        Some(mb) if !mb.is_empty() => Some(r::unmb64(&mb)?),
        _ => None,
    };
    let consent_tokens = goarr(&p, "consentTokens")?;
    let bystander_keys = match present(&p, "bystanderKeys") {
        Some(Value::Object(map)) => {
            let mut keys = Vec::with_capacity(map.len());
            for (did, mb) in map {
                let mb = mb
                    .as_str()
                    .ok_or_else(|| wrong_type("bystanderKeys values", "multibase strings"))?;
                keys.push(r::BystanderKey {
                    did: did.clone(),
                    public_key: r::unmb64(mb)?,
                });
            }
            Some(keys)
        }
        Some(_) => return Err(wrong_type("bystanderKeys", "an object")),
        None => None,
    };
    let robot = gos(&p, "robotDid")?;
    Ok(subj(r::verify_consent_evidence(
        &evidence,
        keys_self(robot_public_key, robot.as_deref()).with_rule(&rule),
        capture.as_deref(),
        consent_tokens.as_deref(),
        bystander_keys.as_deref(),
        &now_or(&p, host_now)?,
    )?))
}

// ---- parity functions: ODD, handover, validity witness, snapshot freshness ----
//
// Each verify facade takes one params object carrying the credential(s), a
// `publicKeys` map `{did: base64url raw Ed25519 key}` and an optional `now`
// (else `host_now`, the wrapper's clock). Each builder takes the signer seed
// and a params object. Every result is a JSON object.

fn pk_map(p: &Value) -> Result<alloc::collections::BTreeMap<String, Vec<u8>>> {
    let keys = owner_keys(p.get("publicKeys").unwrap_or(&Value::Null))?;
    Ok(Keys::map_of(
        keys.into_iter().map(|k| (k.did, k.public_key)),
    ))
}

fn field(p: &Value, k: &str) -> Value {
    p.get(k).cloned().unwrap_or(Value::Null)
}

/// Build an `OperatingDomainCredential`. `{operatorDid, robotDid, domain,
/// validFrom, validUntil?}`.
pub fn build_odd_credential(operator_seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_odd_credential_ed25519(operator_seed, params_json)
    })
}

fn build_odd_credential_ed25519(operator_seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_odd_credential",
        &[
            "domain",
            "operatorDid",
            "robotDid",
            "validFrom",
            "validUntil",
            "now",
        ],
    )?;
    Ok(crate::robotics_domain::build_odd_credential(
        operator_seed,
        &gs(&p, "operatorDid")?,
        &gs(&p, "robotDid")?,
        &field(&p, "domain"),
        &gs(&p, "validFrom")?,
        gos(&p, "validUntil")?.as_deref(),
    )?
    .to_string())
}

/// `{credential, publicKeys, robotDid?, trustedOperators?, now?}` ->
/// `{ok, domain}`.
pub fn verify_odd_credential(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_odd_credential",
        &[
            "credential",
            "publicKeys",
            "robotDid",
            "trustedOperators",
            "now",
        ],
    )?;
    let map = pk_map(&p)?;
    let trusted: Option<HashSet<String>> =
        gostrs(&p, "trustedOperators")?.map(|v| v.into_iter().collect());
    let d = crate::robotics_domain::verify_odd_credential(
        &field(&p, "credential"),
        Keys::Map(&map).with_rule(&rule),
        gos(&p, "robotDid")?.as_deref(),
        trusted.as_ref(),
        &now_or(&p, host_now)?,
    )?;
    Ok(json!({"ok": d.is_some(), "domain": d}).to_string())
}

/// `{domain, observed}` -> `{ok, reasons}`.
pub fn check_in_domain(params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(&p, "check_in_domain", &["domain", "observed", "now"])?;
    let r = crate::robotics_domain::check_in_domain(&field(&p, "domain"), &field(&p, "observed"));
    Ok(json!({"ok": r.ok, "reasons": r.reasons}).to_string())
}

/// Build an `ODDConformanceAttestation`. `{robotDid, domain, observed,
/// intervalIndex, validFrom, validUntil?}`.
pub fn build_odd_conformance(robot_seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_odd_conformance_ed25519(robot_seed, params_json)
    })
}

fn build_odd_conformance_ed25519(robot_seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_odd_conformance",
        &[
            "domain",
            "intervalIndex",
            "observed",
            "robotDid",
            "validFrom",
            "validUntil",
            "now",
        ],
    )?;
    Ok(crate::robotics_domain::build_odd_conformance(
        robot_seed,
        &gs(&p, "robotDid")?,
        &field(&p, "domain"),
        &field(&p, "observed"),
        gi(&p, "intervalIndex")?,
        &gs(&p, "validFrom")?,
        gos(&p, "validUntil")?.as_deref(),
    )?
    .to_string())
}

/// `{credential, publicKeys, domain, now?}` -> `{ok, subject}`.
pub fn verify_odd_conformance(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_odd_conformance",
        &["credential", "domain", "publicKeys", "now"],
    )?;
    let map = pk_map(&p)?;
    let s = crate::robotics_domain::verify_odd_conformance(
        &field(&p, "credential"),
        Keys::Map(&map).with_rule(&rule),
        &field(&p, "domain"),
        &now_or(&p, host_now)?,
    )?;
    Ok(json!({"ok": s.is_some(), "subject": s}).to_string())
}

/// Build a `HumanHandoverCredential`. `{robotDid, recipient, objectId, forceN,
/// speedMps, scope?, validFrom, validUntil?}`.
pub fn build_human_handover(robot_seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_human_handover_ed25519(robot_seed, params_json)
    })
}

fn build_human_handover_ed25519(robot_seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_human_handover",
        &[
            "robotDid",
            "recipient",
            "objectId",
            "forceN",
            "speedMps",
            "scope",
            "validFrom",
            "validUntil",
            "now",
        ],
    )?;
    let params = crate::robotics_domain::BuildHumanHandover {
        robot_did: gs(&p, "robotDid")?,
        recipient: gs(&p, "recipient")?,
        object_id: gs(&p, "objectId")?,
        force_n: gof(&p, "forceN")?.ok_or_else(|| wrong_type("forceN", "a number"))?,
        speed_mps: gof(&p, "speedMps")?.ok_or_else(|| wrong_type("speedMps", "a number"))?,
        scope: p.get("scope").filter(|v| !v.is_null()).cloned(),
        valid_from: gs(&p, "validFrom")?,
        valid_until: gos(&p, "validUntil")?,
    };
    Ok(crate::robotics_domain::build_human_handover(robot_seed, &params)?.to_string())
}

/// `{credential, publicKeys, scope?, now?}` -> `{ok, subject}`.
pub fn verify_human_handover(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_human_handover",
        &["credential", "publicKeys", "scope", "now"],
    )?;
    let map = pk_map(&p)?;
    let scope = p.get("scope").filter(|v| !v.is_null()).cloned();
    let s = crate::robotics_domain::verify_human_handover(
        &field(&p, "credential"),
        Keys::Map(&map).with_rule(&rule),
        scope.as_ref(),
        &now_or(&p, host_now)?,
    )?;
    Ok(json!({"ok": s.is_some(), "subject": s}).to_string())
}

/// Build a `HandoverAcknowledgement`. `{recipientDid, handover, validFrom}`.
pub fn build_handover_ack(recipient_seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_handover_ack_ed25519(recipient_seed, params_json)
    })
}

fn build_handover_ack_ed25519(recipient_seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_handover_ack",
        &["handover", "recipientDid", "validFrom", "now"],
    )?;
    Ok(crate::robotics_domain::build_handover_ack(
        recipient_seed,
        &gs(&p, "recipientDid")?,
        &field(&p, "handover"),
        &gs(&p, "validFrom")?,
    )?
    .to_string())
}

/// `{credential, publicKeys, handover, now?}` -> `{ok, subject}`.
pub fn verify_handover_ack(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_handover_ack",
        &["credential", "handover", "publicKeys", "now"],
    )?;
    let map = pk_map(&p)?;
    let s = crate::robotics_domain::verify_handover_ack(
        &field(&p, "credential"),
        Keys::Map(&map).with_rule(&rule),
        &field(&p, "handover"),
        &now_or(&p, host_now)?,
    )?;
    Ok(json!({"ok": s.is_some(), "subject": s}).to_string())
}

/// Sign a PAD-120 valid-set root. `{authorityDid, validIds, epoch, created}`.
pub fn build_validity_root(authority_seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_validity_root_ed25519(authority_seed, params_json)
    })
}

fn build_validity_root_ed25519(authority_seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_validity_root",
        &["authorityDid", "created", "epoch", "validIds", "now"],
    )?;
    Ok(crate::robotics_dtn::build_validity_root(
        authority_seed,
        &gs(&p, "authorityDid")?,
        &gstrs(&p, "validIds")?,
        gi(&p, "epoch")?,
        &gs(&p, "created")?,
    )?
    .to_string())
}

/// `{validIds, credentialId}` -> the witness object.
pub fn build_validity_witness(params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_validity_witness",
        &["credentialId", "validIds", "now"],
    )?;
    Ok(crate::robotics_dtn::build_validity_witness(
        &gstrs(&p, "validIds")?,
        &gs(&p, "credentialId")?,
    )?
    .to_string())
}

/// `{witness, signedRoot, publicKeys, credentialId, verifierEpoch, tier?,
/// maxEpochGap?, seenEpoch?, now?}` -> `{ok, epoch}`.
pub fn verify_validity_witness(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_validity_witness",
        &[
            "credentialId",
            "maxEpochGap",
            "publicKeys",
            "seenEpoch",
            "signedRoot",
            "tier",
            "verifierEpoch",
            "witness",
            "now",
        ],
    )?;
    let map = pk_map(&p)?;
    let opt_i = |k: &str| -> Result<Option<i64>> {
        match present(&p, k) {
            None => Ok(None),
            Some(x) => x
                .as_i64()
                .map(Some)
                .ok_or_else(|| wrong_type(k, "a whole number")),
        }
    };
    let (ok, epoch) = crate::robotics_dtn::verify_validity_witness(
        &field(&p, "witness"),
        &field(&p, "signedRoot"),
        Keys::Map(&map).with_rule(&rule),
        &gs(&p, "credentialId")?,
        gi(&p, "verifierEpoch")?,
        &gos(&p, "tier")?.unwrap_or_else(|| "critical".into()),
        opt_i("maxEpochGap")?,
        opt_i("seenEpoch")?,
        &now_or(&p, host_now)?,
    )?;
    Ok(json!({"ok": ok, "epoch": epoch}).to_string())
}

/// `{tier, credentialStatus?, snapshot?, credentialIssuer, publicKeys, now?,
/// budgetSeconds?, clockSkewSeconds?}` -> `{allow, tier, reason,
/// stalenessSeconds, budgetSeconds}`.
pub fn evaluate_snapshot_freshness(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "evaluate_snapshot_freshness",
        &[
            "budgetSeconds",
            "clockSkewSeconds",
            "credentialIssuer",
            "credentialStatus",
            "publicKeys",
            "snapshot",
            "tier",
            "now",
        ],
    )?;
    let map = pk_map(&p)?;
    let budget = match present(&p, "budgetSeconds") {
        None => None,
        Some(x) => Some(
            x.as_i64()
                .ok_or_else(|| wrong_type("budgetSeconds", "a whole number"))?,
        ),
    };
    let skew = match present(&p, "clockSkewSeconds") {
        None => 30,
        Some(x) => x
            .as_i64()
            .ok_or_else(|| wrong_type("clockSkewSeconds", "a whole number"))?,
    };
    let status = p.get("credentialStatus").filter(|v| !v.is_null()).cloned();
    let snapshot = p.get("snapshot").filter(|v| !v.is_null()).cloned();
    let v = crate::robotics_dtn::evaluate_snapshot_freshness(
        &gs(&p, "tier")?,
        status.as_ref(),
        snapshot.as_ref(),
        &gs(&p, "credentialIssuer")?,
        Keys::Map(&map).with_rule(&rule),
        &now_or(&p, host_now)?,
        budget,
        skew,
    )?;
    Ok(json!({
        "allow": v.allow,
        "tier": v.tier,
        "reason": v.reason,
        "stalenessSeconds": v.staleness_seconds,
        "budgetSeconds": v.budget_seconds,
    })
    .to_string())
}

/// `{credential, statusList, statusPurpose?, publicKeys?, now?}` -> `{result}`.
/// With `publicKeys` the list's signature must verify; errors (wrong list,
/// wrong issuer, bad signature) are returned as errors.
pub fn check_credential_status_signed(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "check_credential_status_signed",
        &[
            "credential",
            "publicKeys",
            "statusList",
            "statusPurpose",
            "now",
        ],
    )?;
    let purpose = gos(&p, "statusPurpose")?.unwrap_or_else(|| "revocation".into());
    let res = if present(&p, "publicKeys").is_some() {
        let map = pk_map(&p)?;
        r::check_credential_status_signed(
            &field(&p, "credential"),
            &field(&p, "statusList"),
            &purpose,
            Keys::Map(&map).with_rule(&rule),
            &now_or(&p, host_now)?,
        )?
    } else {
        r::check_credential_status(&field(&p, "credential"), &field(&p, "statusList"), &purpose)?
    };
    Ok(json!({"result": res}).to_string())
}

/// `{passport (object or vouch-passport: URI), publicKeys, trustedIssuers?,
/// now?}` -> `{ok, summary}` with the summary carrying the verified `issuer`.
pub fn verify_passport_summary(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_passport_summary",
        &["passport", "publicKeys", "trustedIssuers", "now"],
    )?;
    let map = pk_map(&p)?;
    let trusted: Option<HashSet<String>> =
        gostrs(&p, "trustedIssuers")?.map(|v| v.into_iter().collect());
    let s = r::verify_passport_summary(
        &field(&p, "passport"),
        Keys::Map(&map).with_rule(&rule),
        trusted.as_ref(),
        &now_or(&p, host_now)?,
    )?;
    Ok(json!({"ok": s.is_some(), "summary": s}).to_string())
}

/// Build a `SwarmMembershipCredential`. `{coordinatorDid, swarmId, robotDid,
/// role?, validFrom, validUntil?}`.
pub fn build_swarm_membership(seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_swarm_membership_ed25519(seed, params_json)
    })
}

fn build_swarm_membership_ed25519(seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_swarm_membership",
        &[
            "coordinatorDid",
            "robotDid",
            "role",
            "swarmId",
            "validFrom",
            "validUntil",
            "now",
        ],
    )?;
    Ok(crate::robotics_domain::build_swarm_membership(
        seed,
        &gs(&p, "coordinatorDid")?,
        &gs(&p, "swarmId")?,
        &gs(&p, "robotDid")?,
        gos(&p, "role")?.as_deref(),
        &gs(&p, "validFrom")?,
        gos(&p, "validUntil")?.as_deref(),
    )?
    .to_string())
}

/// `{credential, publicKeys, swarmId?, coordinatorDid?, now?}` -> `{ok, subject}`.
pub fn verify_swarm_membership(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_swarm_membership",
        &[
            "coordinatorDid",
            "credential",
            "publicKeys",
            "swarmId",
            "now",
        ],
    )?;
    let map = pk_map(&p)?;
    let s = crate::robotics_domain::verify_swarm_membership(
        &field(&p, "credential"),
        Keys::Map(&map).with_rule(&rule),
        gos(&p, "swarmId")?.as_deref(),
        gos(&p, "coordinatorDid")?.as_deref(),
        &now_or(&p, host_now)?,
    )?;
    Ok(json!({"ok": s.is_some(), "subject": s}).to_string())
}

/// Build a `CollectiveActionAttestation`. `{coordinatorDid, swarmId, action,
/// participants, validFrom, validUntil?}`.
pub fn build_collective_action(seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_collective_action_ed25519(seed, params_json)
    })
}

fn build_collective_action_ed25519(seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_collective_action",
        &[
            "action",
            "coordinatorDid",
            "participants",
            "swarmId",
            "validFrom",
            "validUntil",
            "now",
        ],
    )?;
    Ok(crate::robotics_domain::build_collective_action(
        seed,
        &gs(&p, "coordinatorDid")?,
        &gs(&p, "swarmId")?,
        &gs(&p, "action")?,
        &gstrs(&p, "participants")?,
        &gs(&p, "validFrom")?,
        gos(&p, "validUntil")?.as_deref(),
    )?
    .to_string())
}

/// `{credential, publicKeys, memberships?, now?}` -> `{ok, unverified}`.
pub fn verify_collective_action(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_collective_action",
        &[
            "coordinatorDid",
            "credential",
            "memberships",
            "publicKeys",
            "now",
        ],
    )?;
    let map = pk_map(&p)?;
    let memberships = goarr(&p, "memberships")?;
    let now = now_or(&p, host_now)?;
    rvf::require_now(&now)?;
    let credential = field(&p, "credential");
    // With `coordinatorDid`, the action must come from that coordinator; with
    // no key for it, a did:key coordinator verifies under its own key.
    let coordinator = gos(&p, "coordinatorDid")?;
    if let Some(c) = &coordinator {
        if rvf::issuer_id(credential.get("issuer")) != Some(c.as_str()) {
            return Ok(json!({"ok": false, "unverified": []}).to_string());
        }
    }
    let keys = match &coordinator {
        Some(c) if !map.contains_key(c) => Keys::Pinned(c).with_rule(&rule),
        _ => Keys::Map(&map).with_rule(&rule),
    };
    let (ok, unverified) = crate::robotics_domain::verify_collective_action(
        &credential,
        keys,
        memberships.as_deref(),
        &now,
    )?;
    Ok(json!({"ok": ok, "unverified": unverified}).to_string())
}

/// Build a `ControlHandoffCredential`. `{robotDid, fromController,
/// toController, mode, validFrom, validUntil?, prevHandoffId?, credentialId}`.
pub fn build_control_handoff(seed: &[u8], params_json: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_control_handoff_ed25519(seed, params_json)
    })
}

fn build_control_handoff_ed25519(seed: &[u8], params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_control_handoff",
        &[
            "credentialId",
            "fromController",
            "mode",
            "prevHandoffId",
            "robotDid",
            "toController",
            "validFrom",
            "validUntil",
            "now",
        ],
    )?;
    let params = crate::robotics_domain::BuildControlHandoff {
        robot_did: gs(&p, "robotDid")?,
        from_controller: gs(&p, "fromController")?,
        to_controller: gs(&p, "toController")?,
        mode: gs(&p, "mode")?,
        valid_from: gs(&p, "validFrom")?,
        valid_until: gos(&p, "validUntil")?,
        prev_handoff_id: gos(&p, "prevHandoffId")?,
        credential_id: gs(&p, "credentialId")?,
    };
    Ok(crate::robotics_domain::build_control_handoff(seed, &params)?.to_string())
}

/// `{credential, publicKeys, robotDid?, now?}` -> `{ok, subject}`.
pub fn verify_control_handoff(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_control_handoff",
        &["credential", "publicKeys", "robotDid", "now"],
    )?;
    let map = pk_map(&p)?;
    let s = crate::robotics_domain::verify_control_handoff(
        &field(&p, "credential"),
        Keys::Map(&map).with_rule(&rule),
        gos(&p, "robotDid")?.as_deref(),
        &now_or(&p, host_now)?,
    )?;
    Ok(json!({"ok": s.is_some(), "subject": s}).to_string())
}

/// `{handoffs, publicKeys, robotDid, originController?, now?}` -> `{ok,
/// currentController}`.
pub fn verify_control_chain(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_control_chain",
        &[
            "handoffs",
            "originController",
            "publicKeys",
            "robotDid",
            "now",
        ],
    )?;
    let map = pk_map(&p)?;
    let (ok, cur) = crate::robotics_domain::verify_control_chain(
        &garr(&p, "handoffs")?,
        Keys::Map(&map).with_rule(&rule),
        &gs(&p, "robotDid")?,
        gos(&p, "originController")?.as_deref(),
        &now_or(&p, host_now)?,
    )?;
    Ok(json!({"ok": ok, "currentController": if ok { cur } else { None }}).to_string())
}

/// `{handoffs, at}` -> `{controller}`.
pub fn controller_at(params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(&p, "controller_at", &["at", "handoffs", "now"])?;
    let c = crate::robotics_domain::controller_at(&garr(&p, "handoffs")?, &gs(&p, "at")?);
    Ok(json!({"controller": c}).to_string())
}

/// `{handoffs}` -> `{ok, gaps, overlaps}`.
pub fn check_control_continuity(params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(&p, "check_control_continuity", &["handoffs", "now"])?;
    let (ok, seams) = crate::robotics_domain::check_control_continuity(&garr(&p, "handoffs")?);
    Ok(json!({"ok": ok, "gaps": seams, "overlaps": seams}).to_string())
}

// ---- disconnected edge, DTN and quorum trust (PAD-106 to PAD-124) ---------
//
// Every facade below follows one of three shapes so the WASM, C ABI and UniFFI
// layers can bind them the same way:
//
// * builders: `(seed, params_json, host_now)`. The signer's DID is a param;
//   `created` defaults to `host_now`.
// * checks: `(params_json, host_now)`. A signed input is verified against
//   `publicKeys` ({did: base64url raw key}; absent means only a did:key issuer
//   verifies, under the key inside its DID) at `now` (default `host_now`).
// * the result is JSON: a verified subject or `null`, a boolean, a number, a
//   string, or an object for a multi-part result.
//
// Threshold predicates take the signed credentials and verify them here, so a
// caller can never hand in "already verified" pairs it did not check.

use crate::robotics_dtn as dtn;
use crate::robotics_verify as rvf;

fn ri(v: &Value, k: &str) -> Result<i64> {
    oi(v, k)?.ok_or_else(|| CoreError::Json(format!("{k} is required")))
}
fn oi(v: &Value, k: &str) -> Result<Option<i64>> {
    match present(v, k) {
        None => Ok(None),
        Some(x) if rvf::is_strict_int(x) => Ok(x.as_i64()),
        Some(_) => Err(wrong_type(k, "a whole number")),
    }
}
fn rf(v: &Value, k: &str) -> Result<f64> {
    gof(v, k)?.ok_or_else(|| CoreError::Json(format!("{k} is required")))
}
fn rs(v: &Value, k: &str) -> Result<String> {
    gos(v, k)?.ok_or_else(|| CoreError::Json(format!("{k} is required")))
}
fn rv3(v: &Value, k: &str) -> Result<[f64; 3]> {
    ov3(v, k)?.ok_or_else(|| CoreError::Json(format!("{k} is required")))
}
fn ov3(v: &Value, k: &str) -> Result<Option<[f64; 3]>> {
    match present(v, k) {
        None => Ok(None),
        Some(Value::Array(a)) if a.len() == 3 => {
            let mut out = [0.0f64; 3];
            for (i, x) in a.iter().enumerate() {
                match x.as_f64() {
                    Some(n) if x.is_number() && n.is_finite() => out[i] = n,
                    _ => return Err(wrong_type(k, "three finite numbers")),
                }
            }
            Ok(Some(out))
        }
        Some(_) => Err(wrong_type(k, "three finite numbers")),
    }
}
fn rval(v: &Value, k: &str) -> Result<Value> {
    present(v, k)
        .cloned()
        .ok_or_else(|| CoreError::Json(format!("{k} is required")))
}
fn created_or(p: &Value, host_now: &str) -> Result<String> {
    Ok(gos(p, "created")?.unwrap_or_else(|| host_now.to_string()))
}
fn epoch_pair(v: &Value, k: &str) -> Result<(i64, i64)> {
    match present(v, k) {
        Some(Value::Array(a)) if a.len() == 2 && a.iter().all(rvf::is_strict_int) => {
            Ok((a[0].as_i64().unwrap_or(0), a[1].as_i64().unwrap_or(0)))
        }
        _ => Err(wrong_type(k, "two whole numbers")),
    }
}
fn str_set(v: &Value, k: &str) -> Result<HashSet<String>> {
    Ok(gstrs(v, k)?.into_iter().collect())
}
fn b(x: bool) -> String {
    Value::Bool(x).to_string()
}

/// The `publicKeys` map of a request (an empty map when absent).
struct KeyIn {
    map: alloc::collections::BTreeMap<String, Vec<u8>>,
    given: bool,
}
impl KeyIn {
    fn from(p: &Value, k: &str) -> Result<Self> {
        let raw = p.get(k).cloned().unwrap_or(Value::Null);
        let given = !raw.is_null();
        let keys = owner_keys(&raw)?;
        Ok(KeyIn {
            map: Keys::map_of(keys.into_iter().map(|k| (k.did, k.public_key))),
            given,
        })
    }
    fn keys<'a>(&'a self, rule: &'a crate::root_of_trust::TrustPostQuantum) -> Keys<'a> {
        let keys = if self.given {
            Keys::Map(&self.map)
        } else {
            Keys::Embedded
        };
        keys.with_rule(rule)
    }
}

/// The replay rules of a request: verifierEpoch, tier, maxEpochGap, seenEpoch,
/// expectedNonce and seenNonces. The facade is stateless: after an accepted
/// artifact the caller records its `credentialSubject.nonce` (and epoch).
struct ReplayIn {
    epoch: i64,
    tier: String,
    gap: Option<i64>,
    seen_epoch: Option<i64>,
    nonce: Option<String>,
    seen: Option<HashSet<String>>,
}
impl ReplayIn {
    fn from(p: &Value, default_tier: &str, epoch_required: bool) -> Result<Self> {
        Ok(ReplayIn {
            epoch: if epoch_required {
                ri(p, "verifierEpoch")?
            } else {
                oi(p, "verifierEpoch")?.unwrap_or(0)
            },
            tier: gos(p, "tier")?.unwrap_or_else(|| default_tier.to_string()),
            gap: oi(p, "maxEpochGap")?,
            seen_epoch: oi(p, "seenEpoch")?,
            nonce: gos(p, "expectedNonce")?,
            seen: gostrs(p, "seenNonces")?.map(|v| v.into_iter().collect()),
        })
    }
    fn replay(&mut self) -> dtn::Replay<'_> {
        dtn::Replay {
            verifier_epoch: self.epoch,
            tier: &self.tier,
            max_epoch_gap: self.gap,
            seen_epoch: self.seen_epoch,
            expected_nonce: self.nonce.as_deref(),
            seen_nonces: self.seen.as_mut(),
        }
    }
}

/// Verify `credentials` (field `k`) of `cred_type` and keep the good
/// `(issuer, subject)` pairs, the same as Python's `collect_verified`.
///
/// The caller says which parties exist: `publicKeys` (a key map) or
/// `trustedIssuers` (a member set). With neither, nothing is collected, so a
/// threshold can never be met by freshly minted did:key identities.
fn collect(
    p: &Value,
    k: &str,
    keys: &KeyIn,
    cred_type: &str,
    role: Option<&str>,
    now: &str,
    rule: &crate::root_of_trust::TrustPostQuantum,
) -> Result<Vec<rvf::VerifiedPair>> {
    let members = trusted_of(p)?;
    collect_with(p, k, keys, cred_type, role, now, members.as_ref(), rule)
}

/// `collect` with an explicit member set (used by the predicates whose own
/// member list doubles as the set when `trustedIssuers` is absent).
#[allow(clippy::too_many_arguments)]
fn collect_with(
    p: &Value,
    k: &str,
    keys: &KeyIn,
    cred_type: &str,
    role: Option<&str>,
    now: &str,
    members: Option<&HashSet<String>>,
    rule: &crate::root_of_trust::TrustPostQuantum,
) -> Result<Vec<rvf::VerifiedPair>> {
    let creds = garr(p, k)?;
    let now_ns = rvf::require_now(now)?;
    Ok(rvf::collect_verified(
        &creds,
        keys.keys(rule),
        cred_type,
        now_ns,
        rvf::Window::IfPresent,
        role,
        members,
    ))
}

/// The optional `trustedIssuers` member set of a request.
fn trusted_of(p: &Value) -> Result<Option<HashSet<String>>> {
    Ok(gostrs(p, "trustedIssuers")?.map(|v| v.into_iter().collect()))
}

// accumulator ---------------------------------------------------------------

fn tree_of(p: &Value) -> Result<dtn::SparseMerkleTree> {
    let mut t = dtn::SparseMerkleTree::new();
    for id in gstrs(p, "revokedIds")? {
        t.revoke(&id);
    }
    Ok(t)
}

/// `{revokedIds}` -> `{root}`: the sparse-Merkle revocation root (multibase).
pub fn sparse_merkle_root(params_json: &str, _host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(&p, "sparse_merkle_root", &["revokedIds", "now"])?;
    Ok(json!({"root": tree_of(&p)?.root_multibase()}).to_string())
}

/// `{revokedIds, credentialId}` -> the compressed non-revocation proof.
pub fn build_non_revocation_proof(params_json: &str, _host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_non_revocation_proof",
        &["credentialId", "revokedIds", "now"],
    )?;
    Ok(tree_of(&p)?
        .non_revocation_proof(&rs(&p, "credentialId")?)
        .to_string())
}

/// `{credentialId, proof, root}` (root as multibase) -> bool.
pub fn verify_non_revocation_proof(params_json: &str, _host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_non_revocation_proof",
        &["credentialId", "proof", "root", "now"],
    )?;
    let raw = r::unmb64(&rs(&p, "root")?)
        .map_err(|_| CoreError::Json("root must be a multibase 32-byte value".into()))?;
    let root: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| CoreError::Json("root must be a multibase 32-byte value".into()))?;
    Ok(b(dtn::verify_non_revocation_proof(
        &rs(&p, "credentialId")?,
        &rval(&p, "proof")?,
        &root,
    )))
}

// dtn_revocation ------------------------------------------------------------

/// `{authorityDid, revokedIds, epoch, created?}`.
pub fn build_revocation_accumulator_root(
    seed: &[u8],
    params_json: &str,
    host_now: &str,
) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_revocation_accumulator_root_ed25519(seed, params_json, host_now)
    })
}

fn build_revocation_accumulator_root_ed25519(
    seed: &[u8],
    params_json: &str,
    host_now: &str,
) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_revocation_accumulator_root",
        &["authorityDid", "created", "epoch", "revokedIds", "now"],
    )?;
    Ok(dtn::build_revocation_accumulator_root(
        seed,
        &rs(&p, "authorityDid")?,
        &tree_of(&p)?,
        ri(&p, "epoch")?,
        &created_or(&p, host_now)?,
    )?
    .to_string())
}

/// `{authorityDid, targetCredentialId, subjectDid, deadlineEpoch, created?}`.
pub fn build_conditional_revocation(
    seed: &[u8],
    params_json: &str,
    host_now: &str,
) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_conditional_revocation_ed25519(seed, params_json, host_now)
    })
}

fn build_conditional_revocation_ed25519(
    seed: &[u8],
    params_json: &str,
    host_now: &str,
) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_conditional_revocation",
        &[
            "authorityDid",
            "created",
            "deadlineEpoch",
            "subjectDid",
            "targetCredentialId",
            "now",
        ],
    )?;
    Ok(dtn::build_conditional_revocation(
        seed,
        &rs(&p, "authorityDid")?,
        &rs(&p, "targetCredentialId")?,
        &rs(&p, "subjectDid")?,
        ri(&p, "deadlineEpoch")?,
        &created_or(&p, host_now)?,
    )?
    .to_string())
}

/// `{authorityDid, targetCredentialId, subjectDid, renewalEpoch, created?}`.
pub fn build_revocation_renewal(seed: &[u8], params_json: &str, host_now: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_revocation_renewal_ed25519(seed, params_json, host_now)
    })
}

fn build_revocation_renewal_ed25519(
    seed: &[u8],
    params_json: &str,
    host_now: &str,
) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_revocation_renewal",
        &[
            "authorityDid",
            "created",
            "renewalEpoch",
            "subjectDid",
            "targetCredentialId",
            "now",
        ],
    )?;
    Ok(dtn::build_revocation_renewal(
        seed,
        &rs(&p, "authorityDid")?,
        &rs(&p, "targetCredentialId")?,
        &rs(&p, "subjectDid")?,
        ri(&p, "renewalEpoch")?,
        &created_or(&p, host_now)?,
    )?
    .to_string())
}

/// `{credential, publicKeys?, now?}` -> subject or null.
pub fn verify_conditional_revocation(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_conditional_revocation",
        &["credential", "publicKeys", "now"],
    )?;
    let k = KeyIn::from(&p, "publicKeys")?;
    Ok(subj(dtn::verify_conditional_revocation(
        &rval(&p, "credential")?,
        k.keys(&rule),
        &now_or(&p, host_now)?,
    )?))
}

/// `{subject, currentEpoch, authorityDid?, renewals?, publicKeys?, now?}` ->
/// bool. Renewals are signed `ConditionalRevocationRenewal` credentials,
/// verified here.
pub fn conditional_revocation_active(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "conditional_revocation_active",
        &[
            "authorityDid",
            "currentEpoch",
            "publicKeys",
            "renewals",
            "subject",
            "trustedIssuers",
            "now",
        ],
    )?;
    let k = KeyIn::from(&p, "publicKeys")?;
    let now = now_or(&p, host_now)?;
    let renewals = collect(
        &p,
        "renewals",
        &k,
        dtn::REVOCATION_RENEWAL_TYPE,
        None,
        &now,
        &rule,
    )?;
    Ok(b(dtn::conditional_revocation_active(
        &rval(&p, "subject")?,
        ri(&p, "currentEpoch")?,
        gos(&p, "authorityDid")?.as_deref(),
        &renewals,
    )?))
}

/// `{credentialId, proof, signedRoot, publicKeys?, verifierEpoch, tier?,
/// maxEpochGap?, seenEpoch?, now?}` -> `{ok, epoch}`.
pub fn verify_non_revocation(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_non_revocation",
        &[
            "credentialId",
            "maxEpochGap",
            "proof",
            "publicKeys",
            "seenEpoch",
            "signedRoot",
            "tier",
            "verifierEpoch",
            "now",
        ],
    )?;
    let k = KeyIn::from(&p, "publicKeys")?;
    let (ok, epoch) = dtn::verify_non_revocation(
        &rs(&p, "credentialId")?,
        &rval(&p, "proof")?,
        &rval(&p, "signedRoot")?,
        k.keys(&rule),
        ri(&p, "verifierEpoch")?,
        &gos(&p, "tier")?.unwrap_or_else(|| dtn::CONSEQUENCE_CRITICAL.into()),
        oi(&p, "maxEpochGap")?,
        oi(&p, "seenEpoch")?,
        &now_or(&p, host_now)?,
    )?;
    Ok(json!({"ok": ok, "epoch": epoch}).to_string())
}

// bundle ----------------------------------------------------------------------

/// `{originatorDid, bundleId, payloadHash, intent, epoch, nonce, validWindow?:
/// [from, until], created?}`.
pub fn bind_credential_to_bundle(seed: &[u8], params_json: &str, host_now: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        bind_credential_to_bundle_ed25519(seed, params_json, host_now)
    })
}

fn bind_credential_to_bundle_ed25519(
    seed: &[u8],
    params_json: &str,
    host_now: &str,
) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "bind_credential_to_bundle",
        &[
            "bundleId",
            "created",
            "epoch",
            "intent",
            "nonce",
            "originatorDid",
            "payloadHash",
            "validWindow",
            "now",
        ],
    )?;
    let window = match goarr(&p, "validWindow")? {
        None => None,
        Some(a) => {
            let s = strs_of(&a, "validWindow")?;
            if s.len() != 2 {
                return Err(wrong_type("validWindow", "two time strings"));
            }
            Some(s)
        }
    };
    Ok(dtn::bind_credential_to_bundle(
        seed,
        &rs(&p, "originatorDid")?,
        &rs(&p, "bundleId")?,
        &rs(&p, "payloadHash")?,
        &rval(&p, "intent")?,
        ri(&p, "epoch")?,
        &rs(&p, "nonce")?,
        window.as_ref().map(|w| (w[0].as_str(), w[1].as_str())),
        &created_or(&p, host_now)?,
    )?
    .to_string())
}

/// `{relayDid, bundleId, previousCustodian?, epoch, created?}`.
pub fn build_custody_transfer(seed: &[u8], params_json: &str, host_now: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_custody_transfer_ed25519(seed, params_json, host_now)
    })
}

fn build_custody_transfer_ed25519(
    seed: &[u8],
    params_json: &str,
    host_now: &str,
) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_custody_transfer",
        &[
            "bundleId",
            "created",
            "epoch",
            "previousCustodian",
            "relayDid",
            "now",
        ],
    )?;
    Ok(dtn::build_custody_transfer(
        seed,
        &rs(&p, "relayDid")?,
        &rs(&p, "bundleId")?,
        gos(&p, "previousCustodian")?.as_deref(),
        ri(&p, "epoch")?,
        &created_or(&p, host_now)?,
    )?
    .to_string())
}

/// `{credential, publicKeys?, payloadHash, verifierEpoch, expectedNonce?,
/// seenNonces?, tier? (routine), maxEpochGap?, seenEpoch?, now?}` -> subject or null.
pub fn verify_bundle_trust(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_bundle_trust",
        &[
            "credential",
            "expectedNonce",
            "maxEpochGap",
            "payloadHash",
            "publicKeys",
            "seenEpoch",
            "seenNonces",
            "tier",
            "verifierEpoch",
            "now",
        ],
    )?;
    let k = KeyIn::from(&p, "publicKeys")?;
    let mut rp = ReplayIn::from(&p, dtn::CONSEQUENCE_ROUTINE, true)?;
    Ok(subj(dtn::verify_bundle_trust(
        &rval(&p, "credential")?,
        k.keys(&rule),
        &rs(&p, "payloadHash")?,
        &mut rp.replay(),
        &now_or(&p, host_now)?,
    )?))
}

/// `{credential, publicKeys?, now?}` -> subject or null.
pub fn verify_custody_transfer(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_custody_transfer",
        &["credential", "publicKeys", "now"],
    )?;
    let k = KeyIn::from(&p, "publicKeys")?;
    Ok(subj(dtn::verify_custody_transfer(
        &rval(&p, "credential")?,
        k.keys(&rule),
        &now_or(&p, host_now)?,
    )?))
}

/// `{transfers, publicKeys?, bundleId, originator, now?}` -> bool.
pub fn custody_chain_ok(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "custody_chain_ok",
        &[
            "bundleId",
            "originator",
            "publicKeys",
            "transfers",
            "trustedIssuers",
            "now",
        ],
    )?;
    let k = KeyIn::from(&p, "publicKeys")?;
    let now = now_or(&p, host_now)?;
    let pairs = collect(
        &p,
        "transfers",
        &k,
        dtn::CUSTODY_TRANSFER_TYPE,
        None,
        &now,
        &rule,
    )?;
    Ok(b(dtn::custody_chain_ok(
        &pairs,
        &rs(&p, "bundleId")?,
        &rs(&p, "originator")?,
    )))
}

// edge_trust ----------------------------------------------------------------

/// `{signerDid, sourceClass, sinceDisciplineS, uncertaintyS, epoch, nonce, created?}`.
pub fn build_time_quality_attestation(
    seed: &[u8],
    params_json: &str,
    host_now: &str,
) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_time_quality_attestation_ed25519(seed, params_json, host_now)
    })
}

fn build_time_quality_attestation_ed25519(
    seed: &[u8],
    params_json: &str,
    host_now: &str,
) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_time_quality_attestation",
        &[
            "created",
            "epoch",
            "nonce",
            "signerDid",
            "sinceDisciplineS",
            "sourceClass",
            "uncertaintyS",
            "now",
        ],
    )?;
    Ok(dtn::build_time_quality_attestation(
        seed,
        &rs(&p, "signerDid")?,
        &rs(&p, "sourceClass")?,
        rf(&p, "sinceDisciplineS")?,
        rf(&p, "uncertaintyS")?,
        ri(&p, "epoch")?,
        &rs(&p, "nonce")?,
        &created_or(&p, host_now)?,
    )?
    .to_string())
}

/// `{credential, publicKeys?, verifierEpoch, expectedNonce?, seenNonces?, tier?,
/// maxEpochGap?, seenEpoch?, expectedSubject?, now?}` -> subject or null.
pub fn verify_time_quality_attestation(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_time_quality_attestation",
        &[
            "credential",
            "expectedNonce",
            "expectedSubject",
            "maxEpochGap",
            "publicKeys",
            "seenEpoch",
            "seenNonces",
            "tier",
            "verifierEpoch",
            "now",
        ],
    )?;
    let k = KeyIn::from(&p, "publicKeys")?;
    let mut rp = ReplayIn::from(&p, dtn::CONSEQUENCE_CRITICAL, true)?;
    Ok(subj(dtn::verify_time_quality_attestation(
        &rval(&p, "credential")?,
        k.keys(&rule),
        &mut rp.replay(),
        gos(&p, "expectedSubject")?.as_deref(),
        &now_or(&p, host_now)?,
    )?))
}

/// `{subject, tier?, budgetOverride?}` -> bool.
pub fn time_quality_permits(params_json: &str, _host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "time_quality_permits",
        &["budgetOverride", "subject", "tier", "now"],
    )?;
    Ok(b(dtn::time_quality_permits(
        &rval(&p, "subject")?,
        &gos(&p, "tier")?.unwrap_or_else(|| dtn::CONSEQUENCE_CRITICAL.into()),
        gof(&p, "budgetOverride")?,
    )))
}

/// `{steps}` -> the problem string, or null when the schedule is well formed.
pub fn schedule_problem(params_json: &str, _host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(&p, "schedule_problem", &["steps", "now"])?;
    Ok(match dtn::schedule_problem(present(&p, "steps")) {
        Some(s) => json!(s).to_string(),
        None => "null".into(),
    })
}

/// `{authorityDid, subjectDid, steps, created?}`.
pub fn build_autonomy_schedule(seed: &[u8], params_json: &str, host_now: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_autonomy_schedule_ed25519(seed, params_json, host_now)
    })
}

fn build_autonomy_schedule_ed25519(
    seed: &[u8],
    params_json: &str,
    host_now: &str,
) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_autonomy_schedule",
        &["authorityDid", "created", "steps", "subjectDid", "now"],
    )?;
    Ok(dtn::build_autonomy_schedule(
        seed,
        &rs(&p, "authorityDid")?,
        &rs(&p, "subjectDid")?,
        &rval(&p, "steps")?,
        &created_or(&p, host_now)?,
    )?
    .to_string())
}

/// `{credential, publicKeys?, expectedSubject, now?}` -> subject or null.
pub fn verify_autonomy_schedule(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_autonomy_schedule",
        &["credential", "expectedSubject", "publicKeys", "now"],
    )?;
    let k = KeyIn::from(&p, "publicKeys")?;
    Ok(subj(dtn::verify_autonomy_schedule(
        &rval(&p, "credential")?,
        k.keys(&rule),
        &rs(&p, "expectedSubject")?,
        &now_or(&p, host_now)?,
    )?))
}

/// `{subject, stalenessEpochs, holdLast?}` -> the envelope in force, or null.
pub fn select_envelope(params_json: &str, _host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "select_envelope",
        &["holdLast", "stalenessEpochs", "subject", "now"],
    )?;
    Ok(dtn::select_envelope(
        &rval(&p, "subject")?,
        ri(&p, "stalenessEpochs")?,
        gbool(&p, "holdLast")?,
    )
    .unwrap_or(Value::Null)
    .to_string())
}

/// `{subject, stalenessEpochs, action, holdLast?}` -> bool.
pub fn autonomy_permits(params_json: &str, _host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "autonomy_permits",
        &["action", "holdLast", "stalenessEpochs", "subject", "now"],
    )?;
    Ok(b(dtn::autonomy_permits(
        &rval(&p, "subject")?,
        ri(&p, "stalenessEpochs")?,
        &action_from(&rval(&p, "action")?)?,
        gbool(&p, "holdLast")?,
    )))
}

/// `{attestation}` -> the attestation's chain hash.
pub fn integrity_attestation_hash(params_json: &str, _host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(&p, "integrity_attestation_hash", &["attestation", "now"])?;
    Ok(json!(dtn::integrity_attestation_hash(&rval(&p, "attestation")?)).to_string())
}

/// `{signerDid, cumulativeRisk, epoch, nonce, metrics?, prevHash?, created?}`.
pub fn build_integrity_risk_attestation(
    seed: &[u8],
    params_json: &str,
    host_now: &str,
) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_integrity_risk_attestation_ed25519(seed, params_json, host_now)
    })
}

fn build_integrity_risk_attestation_ed25519(
    seed: &[u8],
    params_json: &str,
    host_now: &str,
) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_integrity_risk_attestation",
        &[
            "created",
            "cumulativeRisk",
            "epoch",
            "metrics",
            "nonce",
            "prevHash",
            "signerDid",
            "now",
        ],
    )?;
    Ok(dtn::build_integrity_risk_attestation(
        seed,
        &rs(&p, "signerDid")?,
        rf(&p, "cumulativeRisk")?,
        ri(&p, "epoch")?,
        &rs(&p, "nonce")?,
        present(&p, "metrics"),
        gos(&p, "prevHash")?.as_deref(),
        &created_or(&p, host_now)?,
    )?
    .to_string())
}

/// Same request as [`verify_time_quality_attestation`] -> subject or null.
pub fn verify_integrity_risk_attestation(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_integrity_risk_attestation",
        &[
            "credential",
            "expectedNonce",
            "expectedSubject",
            "maxEpochGap",
            "publicKeys",
            "seenEpoch",
            "seenNonces",
            "tier",
            "verifierEpoch",
            "now",
        ],
    )?;
    let k = KeyIn::from(&p, "publicKeys")?;
    let mut rp = ReplayIn::from(&p, dtn::CONSEQUENCE_CRITICAL, true)?;
    Ok(subj(dtn::verify_integrity_risk_attestation(
        &rval(&p, "credential")?,
        k.keys(&rule),
        &mut rp.replay(),
        gos(&p, "expectedSubject")?.as_deref(),
        &now_or(&p, host_now)?,
    )?))
}

/// `{attestations, publicKeys?, verifierEpoch, expectedSubject, tier?,
/// maxEpochGap?, now?}` -> the newest subject, or null.
pub fn verify_integrity_chain(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_integrity_chain",
        &[
            "attestations",
            "expectedSubject",
            "maxEpochGap",
            "priorHead",
            "publicKeys",
            "seenEpoch",
            "tier",
            "verifierEpoch",
            "now",
        ],
    )?;
    let k = KeyIn::from(&p, "publicKeys")?;
    // priorHead / seenEpoch: what the verifier remembers of this node (the
    // hash and epoch of the last link it accepted).
    Ok(subj(dtn::verify_integrity_chain_since(
        &garr(&p, "attestations")?,
        k.keys(&rule),
        ri(&p, "verifierEpoch")?,
        &rs(&p, "expectedSubject")?,
        &gos(&p, "tier")?.unwrap_or_else(|| dtn::CONSEQUENCE_CRITICAL.into()),
        oi(&p, "maxEpochGap")?,
        gos(&p, "priorHead")?.as_deref(),
        oi(&p, "seenEpoch")?,
        &now_or(&p, host_now)?,
    )?))
}

/// `{cumulativeRisk, narrowThreshold? (0.3), suspectThreshold? (0.7)}` -> level.
pub fn integrity_authority_level(params_json: &str, _host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "integrity_authority_level",
        &[
            "cumulativeRisk",
            "narrowThreshold",
            "suspectThreshold",
            "now",
        ],
    )?;
    let risk = match present(&p, "cumulativeRisk") {
        Some(x) if x.is_number() => x.as_f64().unwrap_or(f64::NAN),
        Some(_) => return Err(wrong_type("cumulativeRisk", "a number")),
        None => return Err(CoreError::Json("cumulativeRisk is required".into())),
    };
    Ok(json!(dtn::integrity_authority_level(
        risk,
        gof(&p, "narrowThreshold")?.unwrap_or(0.3),
        gof(&p, "suspectThreshold")?.unwrap_or(0.7),
    ))
    .to_string())
}

// freshness -----------------------------------------------------------------

/// `{relayDid, subjectDid, epoch, nonce, created?}`.
pub fn build_freshness_token(seed: &[u8], params_json: &str, host_now: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_freshness_token_ed25519(seed, params_json, host_now)
    })
}

fn build_freshness_token_ed25519(seed: &[u8], params_json: &str, host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_freshness_token",
        &["created", "epoch", "nonce", "relayDid", "subjectDid", "now"],
    )?;
    Ok(dtn::build_freshness_token(
        seed,
        &rs(&p, "relayDid")?,
        &rs(&p, "subjectDid")?,
        ri(&p, "epoch")?,
        &rs(&p, "nonce")?,
        &created_or(&p, host_now)?,
    )?
    .to_string())
}

/// `{credential, publicKeys?, expectedSubject, verifierEpoch, expectedNonce?,
/// seenNonces?, tier?, maxEpochGap?, seenEpoch?, now?}` -> subject or null.
pub fn verify_freshness_token(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_freshness_token",
        &[
            "credential",
            "expectedNonce",
            "expectedSubject",
            "maxEpochGap",
            "publicKeys",
            "seenEpoch",
            "seenNonces",
            "tier",
            "verifierEpoch",
            "now",
        ],
    )?;
    let k = KeyIn::from(&p, "publicKeys")?;
    let mut rp = ReplayIn::from(&p, dtn::CONSEQUENCE_CRITICAL, true)?;
    Ok(subj(dtn::verify_freshness_token(
        &rval(&p, "credential")?,
        k.keys(&rule),
        &rs(&p, "expectedSubject")?,
        &mut rp.replay(),
        &now_or(&p, host_now)?,
    )?))
}

/// `{tier, maxEpochGap?}` -> the epoch gap allowed.
pub fn epoch_gap_budget(params_json: &str, _host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(&p, "epoch_gap_budget", &["maxEpochGap", "tier", "now"])?;
    Ok(json!(dtn::epoch_gap_budget(
        &gos(&p, "tier")?.unwrap_or_else(|| dtn::CONSEQUENCE_CRITICAL.into()),
        oi(&p, "maxEpochGap")?,
    )?)
    .to_string())
}

/// `{epoch, verifierEpoch, tier?, maxEpochGap?, seenEpoch?}` -> bool.
pub fn epoch_acceptable(params_json: &str, _host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "epoch_acceptable",
        &[
            "epoch",
            "maxEpochGap",
            "seenEpoch",
            "tier",
            "verifierEpoch",
            "now",
        ],
    )?;
    Ok(b(dtn::epoch_acceptable(
        p.get("epoch"),
        ri(&p, "verifierEpoch")?,
        &gos(&p, "tier")?.unwrap_or_else(|| dtn::CONSEQUENCE_CRITICAL.into()),
        oi(&p, "maxEpochGap")?,
        oi(&p, "seenEpoch")?,
    )?))
}

/// `{nonce, expectedNonce?, seenNonces?}` -> bool.
pub fn nonce_acceptable(params_json: &str, _host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "nonce_acceptable",
        &["expectedNonce", "nonce", "seenNonces", "now"],
    )?;
    let seen = gostrs(&p, "seenNonces")?.map(|v| v.into_iter().collect::<HashSet<_>>());
    Ok(b(dtn::nonce_acceptable(
        p.get("nonce"),
        gos(&p, "expectedNonce")?.as_deref(),
        seen.as_ref(),
    )?))
}

/// `{elapsedEpochs, halfLifeEpochs, form? ("exponential")}` -> weight in [0, 1].
pub fn decay_weight(params_json: &str, _host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "decay_weight",
        &["elapsedEpochs", "form", "halfLifeEpochs", "now"],
    )?;
    Ok(json!(dtn::decay_weight(
        ri(&p, "elapsedEpochs")?,
        rf(&p, "halfLifeEpochs")?,
        &gos(&p, "form")?.unwrap_or_else(|| "exponential".into()),
    )?)
    .to_string())
}

/// `{elapsedEpochs, halfLifeEpochs, tier?, form?, thresholdOverride?}` -> bool.
pub fn decay_permits(params_json: &str, _host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "decay_permits",
        &[
            "elapsedEpochs",
            "form",
            "halfLifeEpochs",
            "thresholdOverride",
            "tier",
            "now",
        ],
    )?;
    Ok(b(dtn::decay_permits(
        ri(&p, "elapsedEpochs")?,
        rf(&p, "halfLifeEpochs")?,
        &gos(&p, "tier")?.unwrap_or_else(|| dtn::CONSEQUENCE_CRITICAL.into()),
        &gos(&p, "form")?.unwrap_or_else(|| "exponential".into()),
        gof(&p, "thresholdOverride")?,
    )?))
}

// geoscope ------------------------------------------------------------------

/// `{region, position}` -> bool.
pub fn region_contains(params_json: &str, _host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(&p, "region_contains", &["position", "region", "now"])?;
    Ok(b(dtn::region_contains(
        &rval(&p, "region")?,
        rv3(&p, "position")?,
    )?))
}

/// `{parent, child}` -> bool (the child region lies inside the parent).
pub fn region_attenuates(params_json: &str, _host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(&p, "region_attenuates", &["child", "parent", "now"])?;
    Ok(b(dtn::region_attenuates(
        &rval(&p, "parent")?,
        &rval(&p, "child")?,
    )?))
}

/// `{issuerDid, holderDid, grantId, region, physicalScope?, parentGrantId?,
/// created?, validSeconds}`. `validSeconds` is required: the grant ends that
/// many seconds after `created`.
pub fn build_geoscoped_grant(seed: &[u8], params_json: &str, host_now: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_geoscoped_grant_ed25519(seed, params_json, host_now)
    })
}

fn build_geoscoped_grant_ed25519(seed: &[u8], params_json: &str, host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_geoscoped_grant",
        &[
            "issuerDid",
            "holderDid",
            "grantId",
            "region",
            "physicalScope",
            "parentGrantId",
            "created",
            "validSeconds",
        ],
    )?;
    let created = created_or(&p, host_now)?;
    let seconds = p
        .get("validSeconds")
        .and_then(|v| v.as_i64())
        .filter(|n| *n > 0)
        .ok_or_else(|| wrong_type("validSeconds", "a positive whole number of seconds"))?;
    let start = crate::time::iso_to_epoch_seconds(&created)
        .map_err(|_| wrong_type("created", "an RFC 3339 time"))?;
    let until = crate::time::epoch_seconds_to_iso(
        start
            .checked_add(seconds)
            .ok_or_else(|| wrong_type("validSeconds", "a number of seconds that fits"))?,
    );
    Ok(dtn::build_geoscoped_grant(
        seed,
        &rs(&p, "issuerDid")?,
        &rs(&p, "holderDid")?,
        &rs(&p, "grantId")?,
        &rval(&p, "region")?,
        present(&p, "physicalScope"),
        gos(&p, "parentGrantId")?.as_deref(),
        &created,
        &until,
    )?
    .to_string())
}

/// `{credential, publicKeys?, parentRegion?, now?}` -> subject or null.
pub fn verify_geoscoped_grant(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_geoscoped_grant",
        &["credential", "publicKeys", "parentRegion", "now"],
    )?;
    let k = KeyIn::from(&p, "publicKeys")?;
    Ok(subj(dtn::verify_geoscoped_grant(
        &rval(&p, "credential")?,
        k.keys(&rule),
        present(&p, "parentRegion"),
        &now_or(&p, host_now)?,
    )?))
}

/// `{credential, parent, rootKeys, holderKeys?, now?}` -> the sub-grant's
/// subject or null. `parent` is the parent grant credential. `rootKeys` maps
/// the parties trusted to issue a root grant to their keys; `holderKeys`
/// maps a parent holder that is not a did:key to its key (see
/// [`dtn::verify_geoscoped_sub_grant`]).
pub fn verify_geoscoped_sub_grant(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_geoscoped_sub_grant",
        &["credential", "parent", "rootKeys", "holderKeys", "now"],
    )?;
    if present(&p, "rootKeys").is_none() {
        return Err(CoreError::Json(
            "verify_geoscoped_sub_grant: rootKeys is required (the parties trusted to issue a root grant)"
                .into(),
        ));
    }
    let roots = KeyIn::from(&p, "rootKeys")?;
    let holders = KeyIn::from(&p, "holderKeys")?;
    Ok(subj(dtn::verify_geoscoped_sub_grant(
        &rval(&p, "credential")?,
        &rval(&p, "parent")?,
        roots.keys(&rule),
        holders.keys(&rule),
        &now_or(&p, host_now)?,
    )?))
}

/// `{subject, position}` -> bool.
pub fn geoscope_permits(params_json: &str, _host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(&p, "geoscope_permits", &["subject", "position", "now"])?;
    Ok(b(dtn::geoscope_permits(
        &rval(&p, "subject")?,
        rv3(&p, "position")?,
    )))
}

// localization --------------------------------------------------------------

/// `{observerDid, targetDid, observerPosition, measuredRangeM, nonce, epoch, created?}`.
pub fn build_range_observation(seed: &[u8], params_json: &str, host_now: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_range_observation_ed25519(seed, params_json, host_now)
    })
}

fn build_range_observation_ed25519(
    seed: &[u8],
    params_json: &str,
    host_now: &str,
) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_range_observation",
        &[
            "created",
            "epoch",
            "measuredRangeM",
            "nonce",
            "observerDid",
            "observerPosition",
            "targetDid",
            "now",
        ],
    )?;
    Ok(dtn::build_range_observation(
        seed,
        &rs(&p, "observerDid")?,
        &rs(&p, "targetDid")?,
        rv3(&p, "observerPosition")?,
        rf(&p, "measuredRangeM")?,
        &rs(&p, "nonce")?,
        ri(&p, "epoch")?,
        &created_or(&p, host_now)?,
    )?
    .to_string())
}

/// `{credential, publicKeys?, now?}` -> subject or null.
pub fn verify_range_observation(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_range_observation",
        &["credential", "publicKeys", "now"],
    )?;
    let k = KeyIn::from(&p, "publicKeys")?;
    Ok(subj(dtn::verify_range_observation(
        &rval(&p, "credential")?,
        k.keys(&rule),
        &now_or(&p, host_now)?,
    )?))
}

fn range_pairs(
    p: &Value,
    host_now: &str,
    rule: &crate::root_of_trust::TrustPostQuantum,
) -> Result<Vec<rvf::VerifiedPair>> {
    let k = KeyIn::from(p, "publicKeys")?;
    let now = now_or(p, host_now)?;
    collect(
        p,
        "observations",
        &k,
        dtn::RANGE_OBSERVATION_TYPE,
        Some("observer"),
        &now,
        rule,
    )
}

/// `{observations, publicKeys?, claimedPosition, toleranceM, targetDid?, now?}`
/// -> the number of distinct consistent observers.
pub fn count_consistent(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "count_consistent",
        &[
            "claimedPosition",
            "observations",
            "publicKeys",
            "targetDid",
            "toleranceM",
            "trustedIssuers",
            "now",
        ],
    )?;
    let pairs = range_pairs(&p, host_now, &rule)?;
    Ok(json!(dtn::count_consistent(
        &pairs,
        rv3(&p, "claimedPosition")?,
        rf(&p, "toleranceM")?,
        gos(&p, "targetDid")?.as_deref(),
    )?)
    .to_string())
}

/// [`count_consistent`] plus `threshold` -> bool.
pub fn location_confirmed(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "location_confirmed",
        &[
            "claimedPosition",
            "observations",
            "publicKeys",
            "targetDid",
            "threshold",
            "toleranceM",
            "trustedIssuers",
            "now",
        ],
    )?;
    let pairs = range_pairs(&p, host_now, &rule)?;
    let threshold = usize::try_from(ri(&p, "threshold")?)
        .map_err(|_| wrong_type("threshold", "a non-negative whole number"))?;
    Ok(b(dtn::location_confirmed(
        &pairs,
        rv3(&p, "claimedPosition")?,
        rf(&p, "toleranceM")?,
        threshold,
        gos(&p, "targetDid")?.as_deref(),
    )?))
}

/// `{combinerDid, targetDid, position, observerDids, epoch, created?}`.
pub fn build_proof_of_location(seed: &[u8], params_json: &str, host_now: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_proof_of_location_ed25519(seed, params_json, host_now)
    })
}

fn build_proof_of_location_ed25519(
    seed: &[u8],
    params_json: &str,
    host_now: &str,
) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_proof_of_location",
        &[
            "combinerDid",
            "created",
            "epoch",
            "observerDids",
            "position",
            "targetDid",
            "now",
        ],
    )?;
    Ok(dtn::build_proof_of_location(
        seed,
        &rs(&p, "combinerDid")?,
        &rs(&p, "targetDid")?,
        rv3(&p, "position")?,
        &gstrs(&p, "observerDids")?,
        ri(&p, "epoch")?,
        &created_or(&p, host_now)?,
    )?
    .to_string())
}

/// `{priorPosition, claimedPosition, elapsedSeconds, envelope, priorVelocity?,
/// toleranceM? (0)}` -> bool.
pub fn kinematically_reachable(params_json: &str, _host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "kinematically_reachable",
        &[
            "priorPosition",
            "claimedPosition",
            "elapsedSeconds",
            "envelope",
            "priorVelocity",
            "toleranceM",
            "now",
        ],
    )?;
    Ok(b(dtn::kinematically_reachable(
        rv3(&p, "priorPosition")?,
        rv3(&p, "claimedPosition")?,
        rf(&p, "elapsedSeconds")?,
        &rval(&p, "envelope")?,
        ov3(&p, "priorVelocity")?,
        gof(&p, "toleranceM")?.unwrap_or(0.0),
    )?))
}

/// `{pointing, peerDirection, beamwidthRad}` -> bool.
pub fn within_beam(params_json: &str, _host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "within_beam",
        &["beamwidthRad", "peerDirection", "pointing", "now"],
    )?;
    #[cfg(not(feature = "std"))]
    {
        let _ = p;
        Err(CoreError::Json(
            "within_beam needs the std feature of vouch-core (transcendental math)".into(),
        ))
    }
    #[cfg(feature = "std")]
    Ok(b(dtn::within_beam(
        rv3(&p, "pointing")?,
        rv3(&p, "peerDirection")?,
        rf(&p, "beamwidthRad")?,
    )))
}

/// `{issuerDid, peerDid, nonce, pointing, beamwidthRad, created?}`.
pub fn build_beam_presence(seed: &[u8], params_json: &str, host_now: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_beam_presence_ed25519(seed, params_json, host_now)
    })
}

fn build_beam_presence_ed25519(seed: &[u8], params_json: &str, host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_beam_presence",
        &[
            "beamwidthRad",
            "created",
            "issuerDid",
            "nonce",
            "peerDid",
            "pointing",
            "now",
        ],
    )?;
    Ok(dtn::build_beam_presence(
        seed,
        &rs(&p, "issuerDid")?,
        &rs(&p, "peerDid")?,
        &rs(&p, "nonce")?,
        rv3(&p, "pointing")?,
        rf(&p, "beamwidthRad")?,
        &created_or(&p, host_now)?,
    )?
    .to_string())
}

/// `{credential, publicKeys?, peerDirection, maxBeamwidthRad?, expectedNonce?,
/// seenNonces?, now?}` -> subject or null.
pub fn verify_beam_presence(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_beam_presence",
        &[
            "credential",
            "expectedNonce",
            "maxBeamwidthRad",
            "maxEpochGap",
            "peerDirection",
            "publicKeys",
            "seenEpoch",
            "seenNonces",
            "tier",
            "verifierEpoch",
            "now",
        ],
    )?;
    let k = KeyIn::from(&p, "publicKeys")?;
    let mut rp = ReplayIn::from(&p, dtn::CONSEQUENCE_CRITICAL, false)?;
    Ok(subj(dtn::verify_beam_presence(
        &rval(&p, "credential")?,
        k.keys(&rule),
        rv3(&p, "peerDirection")?,
        gof(&p, "maxBeamwidthRad")?.unwrap_or(dtn::DEFAULT_MAX_BEAMWIDTH_RAD),
        &mut rp.replay(),
        &now_or(&p, host_now)?,
    )?))
}

// orbital -------------------------------------------------------------------

/// `{r0, v0, dt, mu?}` -> `{position, velocity}`.
pub fn propagate_two_body(params_json: &str, _host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(&p, "propagate_two_body", &["dt", "mu", "r0", "v0", "now"])?;
    let (r, v) = dtn::propagate_two_body(
        rv3(&p, "r0")?,
        rv3(&p, "v0")?,
        rf(&p, "dt")?,
        gof(&p, "mu")?.unwrap_or(dtn::MU_EARTH),
    )?;
    Ok(json!({"position": r, "velocity": v}).to_string())
}

/// `{priorPosition, priorVelocity, claimedPosition, elapsedSeconds, mu?,
/// maxDeltaVMps? (0), toleranceM? (0)}` -> bool.
pub fn reachable_two_body(params_json: &str, _host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "reachable_two_body",
        &[
            "claimedPosition",
            "elapsedSeconds",
            "maxDeltaVMps",
            "mu",
            "priorPosition",
            "priorVelocity",
            "toleranceM",
            "now",
        ],
    )?;
    Ok(b(dtn::reachable_two_body(
        rv3(&p, "priorPosition")?,
        rv3(&p, "priorVelocity")?,
        rv3(&p, "claimedPosition")?,
        rf(&p, "elapsedSeconds")?,
        gof(&p, "mu")?.unwrap_or(dtn::MU_EARTH),
        gof(&p, "maxDeltaVMps")?.unwrap_or(0.0),
        gof(&p, "toleranceM")?.unwrap_or(0.0),
    )?))
}

// perception_consensus ------------------------------------------------------

/// `{signerDid, sceneNonce, feature, value, epoch, created?}`.
pub fn build_perception_claim(seed: &[u8], params_json: &str, host_now: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_perception_claim_ed25519(seed, params_json, host_now)
    })
}

fn build_perception_claim_ed25519(
    seed: &[u8],
    params_json: &str,
    host_now: &str,
) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_perception_claim",
        &[
            "created",
            "epoch",
            "feature",
            "sceneNonce",
            "signerDid",
            "value",
            "now",
        ],
    )?;
    Ok(dtn::build_perception_claim(
        seed,
        &rs(&p, "signerDid")?,
        &rs(&p, "sceneNonce")?,
        &rs(&p, "feature")?,
        &rval(&p, "value")?,
        ri(&p, "epoch")?,
        &created_or(&p, host_now)?,
    )?
    .to_string())
}

/// `{credential, publicKeys?, now?}` -> subject or null.
pub fn verify_perception_claim(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_perception_claim",
        &["credential", "publicKeys", "now"],
    )?;
    let k = KeyIn::from(&p, "publicKeys")?;
    Ok(subj(dtn::verify_perception_claim(
        &rval(&p, "credential")?,
        k.keys(&rule),
        &now_or(&p, host_now)?,
    )?))
}

/// `{claims, publicKeys?, tolerance, threshold, sceneNonce?, feature?, now?}` ->
/// `{corroborated, flagged}`.
pub fn cross_check_perception(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "cross_check_perception",
        &[
            "claims",
            "feature",
            "publicKeys",
            "sceneNonce",
            "threshold",
            "tolerance",
            "trustedIssuers",
            "now",
        ],
    )?;
    let k = KeyIn::from(&p, "publicKeys")?;
    let now = now_or(&p, host_now)?;
    let pairs = collect(
        &p,
        "claims",
        &k,
        dtn::PERCEPTION_CLAIM_TYPE,
        Some("id"),
        &now,
        &rule,
    )?;
    let threshold = usize::try_from(ri(&p, "threshold")?)
        .map_err(|_| wrong_type("threshold", "a non-negative whole number"))?;
    let (c, f) = dtn::cross_check_perception(
        &pairs,
        rf(&p, "tolerance")?,
        threshold,
        gos(&p, "sceneNonce")?.as_deref(),
        gos(&p, "feature")?.as_deref(),
    )?;
    Ok(json!({"corroborated": c, "flagged": f}).to_string())
}

/// `{signerDid, peerDid, outcome, epoch, created?}`.
pub fn build_interaction_attestation(
    seed: &[u8],
    params_json: &str,
    host_now: &str,
) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_interaction_attestation_ed25519(seed, params_json, host_now)
    })
}

fn build_interaction_attestation_ed25519(
    seed: &[u8],
    params_json: &str,
    host_now: &str,
) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_interaction_attestation",
        &["created", "epoch", "outcome", "peerDid", "signerDid", "now"],
    )?;
    Ok(dtn::build_interaction_attestation(
        seed,
        &rs(&p, "signerDid")?,
        &rs(&p, "peerDid")?,
        &rs(&p, "outcome")?,
        ri(&p, "epoch")?,
        &created_or(&p, host_now)?,
    )?
    .to_string())
}

/// `{credential, publicKeys?, now?}` -> subject or null.
pub fn verify_interaction_attestation(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_interaction_attestation",
        &["credential", "publicKeys", "now"],
    )?;
    let k = KeyIn::from(&p, "publicKeys")?;
    Ok(subj(dtn::verify_interaction_attestation(
        &rval(&p, "credential")?,
        k.keys(&rule),
        &now_or(&p, host_now)?,
    )?))
}

/// `{attestations, publicKeys?, nodeDid, currentEpoch, halfLifeEpochs,
/// memberDids, positiveOutcomes? (ok, success, authenticated), now?}` -> standing.
pub fn node_standing(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "node_standing",
        &[
            "attestations",
            "currentEpoch",
            "halfLifeEpochs",
            "memberDids",
            "nodeDid",
            "positiveOutcomes",
            "publicKeys",
            "trustedIssuers",
            "now",
        ],
    )?;
    #[cfg(not(feature = "std"))]
    {
        let _ = (p, host_now, rule);
        Err(CoreError::Json(
            "node_standing needs the std feature of vouch-core (transcendental math)".into(),
        ))
    }
    #[cfg(feature = "std")]
    node_standing_std(p, host_now, &rule)
}

#[cfg(feature = "std")]
fn node_standing_std(
    p: Value,
    host_now: &str,
    rule: &crate::root_of_trust::TrustPostQuantum,
) -> Result<String> {
    let k = KeyIn::from(&p, "publicKeys")?;
    let now = now_or(&p, host_now)?;
    // Only a trustedIssuers set names issuers that verify without a key in
    // publicKeys. With none, nothing is trusted on the member list's say-so
    // (fail closed): an unkeyed did:key member counts for nobody.
    let trusted = trusted_of(&p)?;
    let pairs = collect_with(
        &p,
        "attestations",
        &k,
        dtn::INTERACTION_ATTESTATION_TYPE,
        None,
        &now,
        trusted.as_ref(),
        rule,
    )?;
    let outcomes = gostrs(&p, "positiveOutcomes")?
        .unwrap_or_else(|| vec!["ok".into(), "success".into(), "authenticated".into()]);
    let refs: Vec<&str> = outcomes.iter().map(String::as_str).collect();
    Ok(json!(dtn::node_standing(
        &pairs,
        &rs(&p, "nodeDid")?,
        ri(&p, "currentEpoch")?,
        rf(&p, "halfLifeEpochs")?,
        &str_set(&p, "memberDids")?,
        &refs,
    ))
    .to_string())
}

// presence ------------------------------------------------------------------

/// `{a, b}` -> metres.
pub fn expected_range_m(params_json: &str, _host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(&p, "expected_range_m", &["a", "b", "now"])?;
    Ok(json!(dtn::expected_range_m(rv3(&p, "a")?, rv3(&p, "b")?)).to_string())
}

/// `{verifier, peer, peerVel}` -> m/s.
pub fn radial_velocity_mps(params_json: &str, _host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "radial_velocity_mps",
        &["peer", "peerVel", "verifier", "now"],
    )?;
    Ok(json!(dtn::radial_velocity_mps(
        rv3(&p, "verifier")?,
        rv3(&p, "peer")?,
        rv3(&p, "peerVel")?,
    ))
    .to_string())
}

/// `{verifier, peer, peerVel, carrierHz, propagationMps? (c)}` -> Hz.
pub fn expected_doppler_hz(params_json: &str, _host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "expected_doppler_hz",
        &[
            "carrierHz",
            "peer",
            "peerVel",
            "propagationMps",
            "verifier",
            "now",
        ],
    )?;
    Ok(json!(dtn::expected_doppler_hz(
        rv3(&p, "verifier")?,
        rv3(&p, "peer")?,
        rv3(&p, "peerVel")?,
        rf(&p, "carrierHz")?,
        gof(&p, "propagationMps")?.unwrap_or(dtn::SPEED_OF_LIGHT_MPS),
    ))
    .to_string())
}

/// `{verifierPosition, claimedPeerPosition, measuredRangeM, toleranceM}` ->
/// `{ok, residualM}` (residualM is |measured - predicted|).
pub fn check_presence(params_json: &str, _host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "check_presence",
        &[
            "claimedPeerPosition",
            "measuredRangeM",
            "toleranceM",
            "verifierPosition",
            "now",
        ],
    )?;
    let tolerance = rf(&p, "toleranceM")?;
    if tolerance < 0.0 {
        return Err(CoreError::Json("toleranceM must be non-negative".into()));
    }
    let a = rv3(&p, "verifierPosition")?;
    let peer = rv3(&p, "claimedPeerPosition")?;
    let measured = rf(&p, "measuredRangeM")?;
    let residual = (measured - dtn::expected_range_m(a, peer)).abs();
    Ok(json!({
        "ok": dtn::check_presence(a, peer, measured, tolerance),
        "residualM": residual,
    })
    .to_string())
}

/// `{issuerDid, peerDid, nonce, claimedPosition, measuredRangeM, toleranceM,
/// claimedVelocity?, created?}`.
pub fn build_presence_attestation(
    seed: &[u8],
    params_json: &str,
    host_now: &str,
) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_presence_attestation_ed25519(seed, params_json, host_now)
    })
}

fn build_presence_attestation_ed25519(
    seed: &[u8],
    params_json: &str,
    host_now: &str,
) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_presence_attestation",
        &[
            "claimedPosition",
            "claimedVelocity",
            "created",
            "issuerDid",
            "measuredRangeM",
            "nonce",
            "peerDid",
            "toleranceM",
            "now",
        ],
    )?;
    Ok(dtn::build_presence_attestation(
        seed,
        &rs(&p, "issuerDid")?,
        &rs(&p, "peerDid")?,
        &rs(&p, "nonce")?,
        rv3(&p, "claimedPosition")?,
        rf(&p, "measuredRangeM")?,
        rf(&p, "toleranceM")?,
        ov3(&p, "claimedVelocity")?,
        &created_or(&p, host_now)?,
    )?
    .to_string())
}

/// `{credential, publicKeys?, verifierPosition, maxToleranceM?, expectedNonce?,
/// seenNonces?, now?}` -> subject or null.
pub fn verify_presence_attestation(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_presence_attestation",
        &[
            "credential",
            "expectedNonce",
            "maxEpochGap",
            "maxToleranceM",
            "publicKeys",
            "seenEpoch",
            "seenNonces",
            "tier",
            "verifierEpoch",
            "verifierPosition",
            "now",
        ],
    )?;
    let k = KeyIn::from(&p, "publicKeys")?;
    let mut rp = ReplayIn::from(&p, dtn::CONSEQUENCE_CRITICAL, false)?;
    Ok(subj(dtn::verify_presence_attestation(
        &rval(&p, "credential")?,
        k.keys(&rule),
        rv3(&p, "verifierPosition")?,
        gof(&p, "maxToleranceM")?.unwrap_or(dtn::DEFAULT_MAX_TOLERANCE_M),
        &mut rp.replay(),
        &now_or(&p, host_now)?,
    )?))
}

// provenance ----------------------------------------------------------------

/// `{attestation}` -> its chain id.
pub fn provenance_attestation_id(params_json: &str, _host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(&p, "provenance_attestation_id", &["attestation", "now"])?;
    Ok(json!(r::provenance_attestation_id(&rval(&p, "attestation")?)).to_string())
}

/// `{attestations, publicKeys?, robotDid, now?}` -> the newest subject, or null.
pub fn verify_provenance_chain(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_provenance_chain",
        &["attestations", "publicKeys", "robotDid", "now"],
    )?;
    let k = KeyIn::from(&p, "publicKeys")?;
    Ok(subj(r::verify_provenance_chain(
        &garr(&p, "attestations")?,
        k.keys(&rule),
        &rs(&p, "robotDid")?,
        &now_or(&p, host_now)?,
    )?))
}

// quorum_trust --------------------------------------------------------------

/// `{observerDid, targetDid, reason, evidenceRef, epoch, created?}`.
pub fn build_distress_attestation(
    seed: &[u8],
    params_json: &str,
    host_now: &str,
) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_distress_attestation_ed25519(seed, params_json, host_now)
    })
}

fn build_distress_attestation_ed25519(
    seed: &[u8],
    params_json: &str,
    host_now: &str,
) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_distress_attestation",
        &[
            "created",
            "epoch",
            "evidenceRef",
            "observerDid",
            "reason",
            "targetDid",
            "now",
        ],
    )?;
    Ok(dtn::build_distress_attestation(
        seed,
        &rs(&p, "observerDid")?,
        &rs(&p, "targetDid")?,
        &rs(&p, "reason")?,
        &rs(&p, "evidenceRef")?,
        ri(&p, "epoch")?,
        &created_or(&p, host_now)?,
    )?
    .to_string())
}

/// `{credential, publicKeys?, now?}` -> subject or null.
pub fn verify_distress_attestation(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_distress_attestation",
        &["credential", "publicKeys", "now"],
    )?;
    let k = KeyIn::from(&p, "publicKeys")?;
    Ok(subj(dtn::verify_distress_attestation(
        &rval(&p, "credential")?,
        k.keys(&rule),
        &now_or(&p, host_now)?,
    )?))
}

/// `{credentials, publicKeys?, targetDid, threshold, members, window: [from,
/// to], dedupeByKey?, now?}` -> bool. With `dedupeByKey`, member DIDs sharing
/// one key count once.
pub fn is_quarantined(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "is_quarantined",
        &[
            "credentials",
            "dedupeByKey",
            "members",
            "publicKeys",
            "targetDid",
            "threshold",
            "trustedIssuers",
            "window",
            "now",
        ],
    )?;
    let k = KeyIn::from(&p, "publicKeys")?;
    let now = now_or(&p, host_now)?;
    // Only a trustedIssuers set names issuers that verify without a key in
    // publicKeys. With none, nothing is trusted on the member list's say-so
    // (fail closed): an unkeyed did:key member counts for nobody.
    let trusted = trusted_of(&p)?;
    let pairs = collect_with(
        &p,
        "credentials",
        &k,
        dtn::DISTRESS_TYPE,
        Some("observer"),
        &now,
        trusted.as_ref(),
        &rule,
    )?;
    let threshold = usize::try_from(ri(&p, "threshold")?)
        .map_err(|_| wrong_type("threshold", "a non-negative whole number"))?;
    Ok(b(dtn::is_quarantined(
        &pairs,
        &rs(&p, "targetDid")?,
        threshold,
        &str_set(&p, "members")?,
        epoch_pair(&p, "window")?,
        gbool(&p, "dedupeByKey")?.then_some(&k.map),
    )?))
}

/// `{anchorDid, scope, change, epoch, failureDomain, created?}`.
pub fn build_trust_state_update(seed: &[u8], params_json: &str, host_now: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_trust_state_update_ed25519(seed, params_json, host_now)
    })
}

fn build_trust_state_update_ed25519(
    seed: &[u8],
    params_json: &str,
    host_now: &str,
) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_trust_state_update",
        &[
            "anchorDid",
            "change",
            "created",
            "epoch",
            "failureDomain",
            "scope",
            "now",
        ],
    )?;
    Ok(dtn::build_trust_state_update(
        seed,
        &rs(&p, "anchorDid")?,
        &rs(&p, "scope")?,
        &rval(&p, "change")?,
        ri(&p, "epoch")?,
        &rs(&p, "failureDomain")?,
        &created_or(&p, host_now)?,
    )?
    .to_string())
}

/// `{credential, publicKeys?, now?}` -> subject or null.
pub fn verify_trust_state_update(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_trust_state_update",
        &["credential", "publicKeys", "now"],
    )?;
    let k = KeyIn::from(&p, "publicKeys")?;
    Ok(subj(dtn::verify_trust_state_update(
        &rval(&p, "credential")?,
        k.keys(&rule),
        &now_or(&p, host_now)?,
    )?))
}

/// `{updates, anchors: {did: {x (base64url key), domain}}, currentEpoch,
/// threshold, accepted?: [[scope, epoch]], now?}` -> `{accepted, recorded}`,
/// where `recorded` is the updated accepted set to keep for the next call.
pub fn accept_trust_state_update(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    let p = parse(params_json)?;
    known_params(
        &p,
        "accept_trust_state_update",
        &[
            "accepted",
            "anchors",
            "currentEpoch",
            "threshold",
            "updates",
            "now",
        ],
    )?;
    let mut anchors = Vec::new();
    if let Some(obj) = present(&p, "anchors") {
        let obj = obj
            .as_object()
            .ok_or_else(|| wrong_type("anchors", "an object"))?;
        for (did, a) in obj {
            let x = a
                .get("x")
                .and_then(Value::as_str)
                .ok_or_else(|| wrong_type("anchors.x", "a base64url key"))?;
            let domain = a
                .get("domain")
                .and_then(Value::as_str)
                .ok_or_else(|| wrong_type("anchors.domain", "a string"))?;
            anchors.push(dtn::TrustAnchor {
                did: did.clone(),
                public_key: URL_SAFE_NO_PAD
                    .decode(x)
                    .map_err(|e| CoreError::Json(format!("bad base64url: {e}")))?,
                failure_domain: domain.to_string(),
            });
        }
    }
    let mut accepted: HashSet<(String, i64)> = HashSet::new();
    for e in garr(&p, "accepted")? {
        match e.as_array().map(Vec::as_slice) {
            Some([Value::String(s), n]) if rvf::is_strict_int(n) => {
                accepted.insert((s.clone(), n.as_i64().unwrap_or(0)));
            }
            _ => return Err(wrong_type("accepted", "a list of [scope, epoch] pairs")),
        }
    }
    let threshold = usize::try_from(ri(&p, "threshold")?)
        .map_err(|_| wrong_type("threshold", "a non-negative whole number"))?;
    let ok = dtn::accept_trust_state_update(
        &garr(&p, "updates")?,
        &anchors,
        ri(&p, "currentEpoch")?,
        threshold,
        Some(&mut accepted),
        &now_or(&p, host_now)?,
        Some(&rule),
    )?;
    let mut recorded: Vec<(String, i64)> = accepted.into_iter().collect();
    recorded.sort();
    Ok(json!({"accepted": ok, "recorded": recorded}).to_string())
}

/// `{authorityDid, missionCredentialId, memberDids, threshold, epochWindow:
/// [from, to], created?}`.
pub fn build_key_continuity_predelegation(
    seed: &[u8],
    params_json: &str,
    host_now: &str,
) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_key_continuity_predelegation_ed25519(seed, params_json, host_now)
    })
}

fn build_key_continuity_predelegation_ed25519(
    seed: &[u8],
    params_json: &str,
    host_now: &str,
) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_key_continuity_predelegation",
        &[
            "authorityDid",
            "created",
            "epochWindow",
            "memberDids",
            "missionCredentialId",
            "threshold",
            "now",
        ],
    )?;
    let threshold = usize::try_from(ri(&p, "threshold")?)
        .map_err(|_| wrong_type("threshold", "a non-negative whole number"))?;
    Ok(dtn::build_key_continuity_predelegation(
        seed,
        &rs(&p, "authorityDid")?,
        &rs(&p, "missionCredentialId")?,
        &gstrs(&p, "memberDids")?,
        threshold,
        epoch_pair(&p, "epochWindow")?,
        &created_or(&p, host_now)?,
    )?
    .to_string())
}

/// `{memberDid, reissuanceId, supersedes, epoch, created?}`.
pub fn build_continuity_approval(seed: &[u8], params_json: &str, host_now: &str) -> Result<String> {
    signed_both(params_json, |params_json| {
        build_continuity_approval_ed25519(seed, params_json, host_now)
    })
}

fn build_continuity_approval_ed25519(
    seed: &[u8],
    params_json: &str,
    host_now: &str,
) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_continuity_approval",
        &[
            "created",
            "epoch",
            "memberDid",
            "reissuanceId",
            "supersedes",
            "now",
        ],
    )?;
    Ok(dtn::build_continuity_approval(
        seed,
        &rs(&p, "memberDid")?,
        &rs(&p, "reissuanceId")?,
        &rs(&p, "supersedes")?,
        ri(&p, "epoch")?,
        &created_or(&p, host_now)?,
    )?
    .to_string())
}

/// `{predelegation, authorityKeys, reissuanceId, supersedes, approvals,
/// memberKeys, supersededCredential, reissuedCredential, now?}` -> bool.
pub fn verify_key_continuity(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_key_continuity",
        &[
            "approvals",
            "authorityKeys",
            "memberKeys",
            "predelegation",
            "reissuanceId",
            "reissuedCredential",
            "supersededCredential",
            "supersedes",
            "now",
        ],
    )?;
    let auth = KeyIn::from(&p, "authorityKeys")?;
    let members = KeyIn::from(&p, "memberKeys")?;
    Ok(b(dtn::verify_key_continuity(
        &rval(&p, "predelegation")?,
        auth.keys(&rule),
        &rs(&p, "reissuanceId")?,
        &rs(&p, "supersedes")?,
        &garr(&p, "approvals")?,
        &members.map,
        &rval(&p, "supersededCredential")?,
        &rval(&p, "reissuedCredential")?,
        &now_or(&p, host_now)?,
    )?))
}

/// `{original, reissued}` -> bool.
pub fn preserves_or_narrows(params_json: &str, _host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "preserves_or_narrows",
        &["original", "reissued", "authorityDid", "now"],
    )?;
    let authority = gos(&p, "authorityDid")?;
    Ok(b(dtn::preserves_or_narrows(
        &rval(&p, "original")?,
        &rval(&p, "reissued")?,
        authority.as_deref(),
    )))
}

// root_identity -------------------------------------------------------------

/// `{robotDid, hardwareKeyMultibase, attributes, validSeconds, validFrom?,
/// created?, credentialStatus?, credentialId, hardwareRootKeyMultibase?,
/// mldsaSecretKey?, mldsaPublicKey?, postQuantum?}`. `validFrom` and
/// `created` default to the host clock. The credential carries two proofs
/// by default, Ed25519 and ML-DSA, so the issuer's ML-DSA key pair (standard
/// base64, as in an identity's keys) is required; `postQuantum: false` signs
/// with the Ed25519 key alone.
pub fn build_robot_identity(seed: &[u8], params_json: &str, host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "build_robot_identity",
        &[
            "attributes",
            "created",
            "credentialId",
            "credentialStatus",
            "hardwareKeyMultibase",
            "hardwareRootKeyMultibase",
            "mldsaPublicKey",
            "mldsaSecretKey",
            "postQuantum",
            "robotDid",
            "validFrom",
            "validSeconds",
            "now",
        ],
    )?;
    let created = created_or(&p, host_now)?;
    let mldsa = crate::hybrid::record_signer(&p, true)?;
    Ok(r::build_robot_identity(
        seed,
        &rs(&p, "robotDid")?,
        &rs(&p, "hardwareKeyMultibase")?,
        &rval(&p, "attributes")?,
        ri(&p, "validSeconds")?,
        &gos(&p, "validFrom")?.unwrap_or_else(|| created.clone()),
        &created,
        present(&p, "credentialStatus").cloned(),
        &rs(&p, "credentialId")?,
        gos(&p, "hardwareRootKeyMultibase")?.as_deref(),
        mldsa.as_ref(),
    )?
    .to_string())
}

/// `{authorityIdentity, recognizedIssuerCredential, robotHardwareCredential,
/// trustedRoot, robotPublicKey (base64url raw), rootCredential?, now?,
/// clockSkewSeconds? (30), requirePostQuantum? (true), mldsaKeys? ({DID: ML-DSA
/// Multikey, "u" base64url})}` -> `{ok, reason, robotDid, issuerDid, rootDid,
/// attributes, hardwareRooted}`. The authority chain's credentials need their
/// ML-DSA proof by default (see [`crate::root_of_trust::walk_identity_chain`]).
pub fn verify_robot_identity_chain(params_json: &str, host_now: &str) -> Result<String> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_robot_identity_chain",
        &[
            "authorityIdentity",
            "clockSkewSeconds",
            "mldsaKeys",
            "recognizedIssuerCredential",
            "requirePostQuantum",
            "robotHardwareCredential",
            "robotPublicKey",
            "rootCredential",
            "trustedRoot",
            "now",
        ],
    )?;
    let post_quantum = crate::root_of_trust::post_quantum_of(&p)?;
    let pk = URL_SAFE_NO_PAD
        .decode(rs(&p, "robotPublicKey")?)
        .map_err(|e| CoreError::Json(format!("bad base64url: {e}")))?;
    let res = r::verify_robot_identity_chain(
        &rval(&p, "authorityIdentity")?,
        &rval(&p, "recognizedIssuerCredential")?,
        &rval(&p, "robotHardwareCredential")?,
        &rs(&p, "trustedRoot")?,
        &pk,
        present(&p, "rootCredential"),
        &now_or(&p, host_now)?,
        oi(&p, "clockSkewSeconds")?.unwrap_or(30),
        &post_quantum,
    );
    Ok(json!({
        "ok": res.ok,
        "reason": res.reason,
        "robotDid": res.robot_did,
        "issuerDid": res.issuer_did,
        "rootDid": res.root_did,
        "attributes": res.attributes,
        "hardwareRooted": res.hardware_rooted,
    })
    .to_string())
}

// black box and safety record -------------------------------------------------

/// `{entries, head?, count?, genesisPrevHash?}` -> `{ok, reason}`: the chain
/// checks out and ends at the signed head and count.
pub fn verify_chain_against_head(params_json: &str, host_now: &str) -> Result<String> {
    verify_chain_against_head_with(params_json, host_now, LogLimits::DEFAULT)
}

pub(crate) fn verify_chain_against_head_with(
    params_json: &str,
    _host_now: &str,
    limits: LogLimits,
) -> Result<String> {
    let p = parse_long_with(params_json, limits)?;
    known_params(
        &p,
        "verify_chain_against_head_with",
        &["count", "entries", "genesisPrevHash", "head", "now"],
    )?;
    let res = r::verify_chain_against_head_capped(
        &garr(&p, "entries")?,
        present(&p, "head"),
        present(&p, "count"),
        gos(&p, "genesisPrevHash")?.as_deref(),
        limits.max_bytes,
    );
    Ok(json!({"ok": res.ok, "reason": res.reason}).to_string())
}

/// A refusal's words, without the kind the error's display puts first.
fn refusal_words(error: CoreError) -> String {
    match error {
        CoreError::Json(words) => words,
        other => other.to_string(),
    }
}

/// `{summary}` -> `{ok, reason}`.
pub fn validate_safety_summary(params_json: &str, _host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(&p, "validate_safety_summary", &["summary", "now"])?;
    Ok(match r::validate_safety_summary(&rval(&p, "summary")?) {
        Ok(()) => json!({"ok": true, "reason": null}),
        Err(e) => json!({"ok": false, "reason": refusal_words(e)}),
    }
    .to_string())
}

// ---- options and host helpers ---------------------------------------------

/// An optional whole number.
fn oint(v: &Value, k: &str) -> Result<Option<i64>> {
    match present(v, k) {
        None => Ok(None),
        Some(x) => rvf::strict_int(Some(x))
            .map(Some)
            .ok_or_else(|| wrong_type(k, "a whole number")),
    }
}

/// The optional `seq` of a one-entry log append (the number of the entry
/// being appended; 0 when absent).
fn gseq(p: &Value) -> Result<u64> {
    match oint(p, "seq")? {
        None => Ok(0),
        Some(n) if n >= 0 => Ok(n as u64),
        Some(_) => Err(wrong_type("seq", "a whole number from 0")),
    }
}

fn opt_trusted(p: &Value, k: &str) -> Result<Option<HashSet<String>>> {
    Ok(gostrs(p, k)?.map(|v| v.into_iter().collect()))
}

/// The key source of a params-style verifier: `publicKeys` (a {did: key}
/// map, base64url), else the call's `public_key` for `issuerDid` (or a bare
/// key for a did:key issuer), else `pinnedIssuer` (a self-attestation whose
/// issuer the caller names), else no key from the caller.
struct ParamKeys {
    map: Option<alloc::collections::BTreeMap<String, Vec<u8>>>,
    issuer: Option<String>,
    pinned: Option<String>,
}
impl ParamKeys {
    fn from(p: &Value) -> Result<Self> {
        let map = match present(p, "publicKeys") {
            Some(_) => Some(pk_map(p)?),
            None => None,
        };
        Ok(Self {
            map,
            issuer: gos(p, "issuerDid")?,
            pinned: gos(p, "pinnedIssuer")?,
        })
    }
    fn keys<'a>(&'a self, key: &'a [u8]) -> Keys<'a> {
        if let Some(m) = &self.map {
            return Keys::Map(m);
        }
        if !key.is_empty() {
            return keys_for(key, self.issuer.as_deref());
        }
        match &self.pinned {
            Some(d) if !d.is_empty() => Keys::Pinned(d),
            _ => Keys::Embedded,
        }
    }
}

fn window_of(p: &Value) -> Result<rvf::Window> {
    Ok(match gos(p, "window")?.as_deref() {
        None | Some("required") => rvf::Window::Required,
        Some("fromRequired") => rvf::Window::FromRequired,
        Some("ifPresent") => rvf::Window::IfPresent,
        Some(_) => {
            return Err(wrong_type(
                "window",
                "\"required\", \"fromRequired\" or \"ifPresent\"",
            ))
        }
    })
}

/// The shared robotics verification kernel. `{credential, expectedType?,
/// window? ("required" | "fromRequired" | "ifPresent"), publicKeys? |
/// issuerDid? | pinnedIssuer?, trustedIssuers?, clockSkewSeconds?, maxBytes?,
/// now?}` plus the call's `public_key` -> `{ok, issuer, subject, reason}`.
pub fn verify_robotics_credential(
    params_json: &str,
    public_key: &[u8],
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_robotics_credential",
        &[
            "clockSkewSeconds",
            "credential",
            "expectedType",
            "issuerDid",
            "maxBytes",
            "pinnedIssuer",
            "publicKeys",
            "trustedIssuers",
            "window",
            "now",
        ],
    )?;
    let now = rvf::require_now(&now_or(&p, host_now)?)?;
    let pk = ParamKeys::from(&p)?;
    let trusted = opt_trusted(&p, "trustedIssuers")?;
    let mut opts = rvf::VerifyOptions::window(window_of(&p)?);
    opts.trusted_issuers = trusted.as_ref();
    if let Some(skew) = oint(&p, "clockSkewSeconds")? {
        if !(0..=120).contains(&skew) {
            return Err(CoreError::Json(
                "clock skew must be between 0 and 120 seconds".into(),
            ));
        }
        opts.clock_skew_seconds = skew;
    }
    if let Some(max) = oint(&p, "maxBytes")? {
        if max < 1 {
            return Err(wrong_type("maxBytes", "a positive whole number"));
        }
        opts.max_bytes = (max as usize).min(rvf::MAX_CREDENTIAL_BYTES);
    }
    let expected = gos(&p, "expectedType")?;
    Ok(match rvf::verify_robotics_credential(
        &field(&p, "credential"),
        pk.keys(public_key).with_rule(&rule),
        expected.as_deref(),
        now,
        opts,
    ) {
        Ok(v) => json!({"ok": true, "issuer": v.issuer, "subject": v.subject, "reason": null}),
        Err(why) => json!({"ok": false, "issuer": null, "subject": null, "reason": why}),
    }
    .to_string())
}

/// The credentials of `expectedType` that verify, as `[{issuer, subject}]`.
/// `{credentials, expectedType, window?, roleField?, publicKeys? |
/// issuerDid? | pinnedIssuer?, trustedIssuers?, now?}`.
pub fn collect_verified(
    params_json: &str,
    public_key: &[u8],
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "collect_verified",
        &[
            "credentials",
            "expectedType",
            "issuerDid",
            "pinnedIssuer",
            "publicKeys",
            "roleField",
            "trustedIssuers",
            "window",
            "now",
        ],
    )?;
    let now = rvf::require_now(&now_or(&p, host_now)?)?;
    let pk = ParamKeys::from(&p)?;
    let trusted = opt_trusted(&p, "trustedIssuers")?;
    let role = gos(&p, "roleField")?;
    let pairs = rvf::collect_verified(
        &garr(&p, "credentials")?,
        pk.keys(public_key).with_rule(&rule),
        &gs(&p, "expectedType")?,
        now,
        window_of(&p)?,
        role.as_deref(),
        trusted.as_ref(),
    );
    Ok(Value::Array(
        pairs
            .iter()
            .map(|v| json!({"issuer": v.issuer(), "subject": v.subject()}))
            .collect(),
    )
    .to_string())
}

/// A safety record with every check: `{credential, entries?, issuerDid?,
/// robotDid?, trustedIssuers?, publicKeys?, now?}` plus the call's key ->
/// the subject or `null`.
pub fn verify_safety_record_params(
    params_json: &str,
    public_key: &[u8],
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_safety_record_params",
        &[
            "credential",
            "entries",
            "issuerDid",
            "pinnedIssuer",
            "publicKeys",
            "robotDid",
            "trustedIssuers",
            "now",
        ],
    )?;
    let now = now_or(&p, host_now)?;
    let pk = ParamKeys::from(&p)?;
    let entries = goarr(&p, "entries")?;
    let robot = gos(&p, "robotDid")?;
    let trusted = opt_trusted(&p, "trustedIssuers")?;
    Ok(subj(r::verify_safety_record(
        &field(&p, "credential"),
        pk.keys(public_key).with_rule(&rule),
        r::SafetyRecordCheck {
            entries: entries.as_deref(),
            robot_did: robot.as_deref(),
            trusted_issuers: trusted.as_ref(),
        },
        &now,
    )?))
}

/// A conformance attestation with every check: `{credential, issuerDid?,
/// robotDid?, trustedIssuers?, publicKeys?, now?}` -> the subject or `null`.
pub fn verify_conformance_attestation_params(
    params_json: &str,
    public_key: &[u8],
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_conformance_attestation_params",
        &[
            "credential",
            "issuerDid",
            "pinnedIssuer",
            "publicKeys",
            "robotDid",
            "trustedIssuers",
            "now",
        ],
    )?;
    let now = now_or(&p, host_now)?;
    let pk = ParamKeys::from(&p)?;
    let robot = gos(&p, "robotDid")?;
    let trusted = opt_trusted(&p, "trustedIssuers")?;
    Ok(subj(r::verify_conformance_attestation(
        &field(&p, "credential"),
        pk.keys(public_key).with_rule(&rule),
        robot.as_deref(),
        trusted.as_ref(),
        &now,
    )?))
}

/// A delegation lease with every check: `{credential, expectedRobot,
/// parentScope?, issuerDid?, trustedIssuers?, publicKeys?, now?}` -> the
/// subject or `null`.
pub fn verify_delegation_lease_params(
    params_json: &str,
    public_key: &[u8],
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_delegation_lease_params",
        &[
            "credential",
            "expectedRobot",
            "issuerDid",
            "parentScope",
            "pinnedIssuer",
            "publicKeys",
            "trustedIssuers",
            "now",
        ],
    )?;
    let now = now_or(&p, host_now)?;
    let pk = ParamKeys::from(&p)?;
    let trusted = opt_trusted(&p, "trustedIssuers")?;
    let parent = present(&p, "parentScope").cloned();
    Ok(subj(r::verify_delegation_lease(
        &field(&p, "credential"),
        pk.keys(public_key).with_rule(&rule),
        &gs(&p, "expectedRobot")?,
        parent.as_ref(),
        trusted.as_ref(),
        &now,
    )?))
}

/// A decommission with every check: `{credential, trustedAuthorities?,
/// robotDid?, issuerDid?, publicKeys?, now?}` -> the subject or `null`.
pub fn verify_decommission_params(
    params_json: &str,
    public_key: &[u8],
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_decommission_params",
        &[
            "credential",
            "issuerDid",
            "pinnedIssuer",
            "publicKeys",
            "robotDid",
            "trustedAuthorities",
            "now",
        ],
    )?;
    let now = now_or(&p, host_now)?;
    let pk = ParamKeys::from(&p)?;
    let trusted = opt_trusted(&p, "trustedAuthorities")?;
    let robot = gos(&p, "robotDid")?;
    Ok(subj(r::verify_decommission(
        &field(&p, "credential"),
        pk.keys(public_key).with_rule(&rule),
        trusted.as_ref(),
        robot.as_deref(),
        &now,
    )?))
}

fn body_roots(p: &Value) -> Result<Option<alloc::collections::BTreeMap<String, String>>> {
    match present(p, "bodyHardwareRoots") {
        None => Ok(None),
        Some(Value::Object(o)) => Ok(Some(
            o.iter()
                .map(|(k, v)| {
                    v.as_str()
                        .map(|s| (k.clone(), s.to_string()))
                        .ok_or_else(|| wrong_type("bodyHardwareRoots", "an object of strings"))
                })
                .collect::<Result<_>>()?,
        )),
        Some(_) => Err(wrong_type("bodyHardwareRoots", "an object")),
    }
}

/// An embodiment with every check: `{credential, issuerDid?, pinnedIssuer?,
/// publicKeys?, bodyHardwareRoots?, now?}` -> the subject or `null`.
pub fn verify_embodiment_params(
    params_json: &str,
    public_key: &[u8],
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_embodiment_params",
        &[
            "bodyHardwareRoots",
            "credential",
            "issuerDid",
            "pinnedIssuer",
            "publicKeys",
            "now",
        ],
    )?;
    let now = now_or(&p, host_now)?;
    let pk = ParamKeys::from(&p)?;
    let roots = body_roots(&p)?;
    Ok(subj(r::verify_embodiment(
        &field(&p, "credential"),
        pk.keys(public_key).with_rule(&rule),
        roots.as_ref(),
        &now,
    )?))
}

/// A custody handoff with every check: `{credential, issuerDid?,
/// pinnedIssuer?, publicKeys?, taskId?, releaserKeys? ({did: key},
/// base64url), requireRelease?, fromActor?, now?}` -> the subject or `null`.
pub fn verify_handoff_params(
    params_json: &str,
    public_key: &[u8],
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_handoff_params",
        &[
            "credential",
            "fromActor",
            "issuerDid",
            "pinnedIssuer",
            "publicKeys",
            "releaserKeys",
            "requireRelease",
            "taskId",
            "now",
        ],
    )?;
    let now = now_or(&p, host_now)?;
    let pk = ParamKeys::from(&p)?;
    let task = gos(&p, "taskId")?;
    let from_actor = gos(&p, "fromActor")?;
    let releaser = match present(&p, "releaserKeys") {
        Some(v) => Some(Keys::map_of(
            owner_keys(v)?.into_iter().map(|k| (k.did, k.public_key)),
        )),
        None => None,
    };
    Ok(subj(r::verify_handoff(
        &field(&p, "credential"),
        pk.keys(public_key).with_rule(&rule),
        r::HandoffCheck {
            task_id: task.as_deref(),
            releaser_keys: releaser.as_ref().map(|m| Keys::Map(m).with_rule(&rule)),
            require_release: gbool(&p, "requireRelease")?,
            from_actor: from_actor.as_deref(),
        },
        &now,
    )?))
}

/// Verify an ACCEPT with the caller's limits: `{accept, hello,
/// expectedNonce?, policy?, responderDid?, clockSkewSeconds?,
/// maxAcceptAgeSeconds?, maxSessionSeconds?, now?}` plus the call's
/// `accept_public_key` -> the session or `null`.
pub fn verify_accept_params(
    params_json: &str,
    accept_public_key: &[u8],
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_accept_params",
        &[
            "accept",
            "clockSkewSeconds",
            "expectedNonce",
            "hello",
            "maxAcceptAgeSeconds",
            "maxSessionSeconds",
            "policy",
            "responderDid",
            "now",
        ],
    )?;
    let now = now_or(&p, host_now)?;
    let pol = match present(&p, "policy") {
        Some(v) => Some(r::TrustPolicy::new(
            gstrs(v, "trustedDomains")?,
            gbool(v, "acceptUnknown")?,
        )),
        None => None,
    };
    let responder = gos(&p, "responderDid")?;
    let nonce = gos(&p, "expectedNonce")?;
    let limits = r::HandshakeLimits {
        clock_skew_seconds: oint(&p, "clockSkewSeconds")?
            .unwrap_or(r::DEFAULT_HANDSHAKE_SKEW_SECONDS),
        max_age_seconds: oint(&p, "maxAcceptAgeSeconds")?
            .unwrap_or(r::DEFAULT_MAX_HELLO_AGE_SECONDS),
        max_session_seconds: oint(&p, "maxSessionSeconds")?
            .unwrap_or(r::DEFAULT_MAX_SESSION_SECONDS),
    };
    let session = r::verify_accept_with(
        &field(&p, "accept"),
        keys_self(accept_public_key, responder.as_deref()).with_rule(&rule),
        &field(&p, "hello"),
        nonce.as_deref().filter(|n| !n.is_empty()),
        pol.as_ref(),
        limits,
        &now,
    )?;
    Ok(session
        .map(|s| session_to_json(&s))
        .unwrap_or(Value::Null)
        .to_string())
}

/// `{policy: {trustedDomains, acceptUnknown}, did}` -> whether the trust
/// policy accepts that DID.
pub fn trust_policy_is_trusted(params_json: &str) -> Result<bool> {
    let p = parse(params_json)?;
    known_params(&p, "trust_policy_is_trusted", &["did", "policy", "now"])?;
    let v = field(&p, "policy");
    let pol = r::TrustPolicy::new(gstrs(&v, "trustedDomains")?, gbool(&v, "acceptUnknown")?);
    Ok(pol.is_trusted(&gs(&p, "did")?))
}

/// Liveness with every option: `{credential, intervalSeconds?,
/// graceIntervals?, maxIntervalSeconds?, now?}` -> true or false.
pub fn is_live_params(params_json: &str, host_now: &str) -> Result<bool> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "is_live_params",
        &[
            "credential",
            "graceIntervals",
            "intervalSeconds",
            "maxIntervalSeconds",
            "now",
        ],
    )?;
    let now = now_or(&p, host_now)?;
    r::is_live_capped(
        &field(&p, "credential"),
        &now,
        oint(&p, "intervalSeconds")?,
        oint(&p, "graceIntervals")?.unwrap_or(r::DEFAULT_GRACE_INTERVALS),
        oint(&p, "maxIntervalSeconds")?.unwrap_or(r::MAX_INTERVAL_SECONDS),
    )
}

/// `{digest}` -> `{ok, reason}`: why a motion digest is malformed.
pub fn motion_digest_problem(params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(&p, "motion_digest_problem", &["digest", "now"])?;
    Ok(match r::validate_motion_digest(&field(&p, "digest")) {
        Ok(()) => json!({"ok": true, "reason": null}),
        Err(e) => json!({"ok": false, "reason": refusal_words(e)}),
    }
    .to_string())
}

/// Append one black-box entry with an optional host nonce: `key` (32 bytes),
/// `nonce` (12 bytes, optional), `{seq, event, payload, timestamp,
/// prevHash}` -> the entry.
pub fn blackbox_append(key: &[u8], nonce: Option<&[u8]>, params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "blackbox_append",
        &["event", "payload", "prevHash", "seq", "timestamp", "now"],
    )?;
    let seq = match oint(&p, "seq")? {
        Some(n) if n >= 0 => n as u64,
        _ => return Err(wrong_type("seq", "a whole number from 0")),
    };
    Ok(r::blackbox_append_entry_with_nonce(
        key,
        seq,
        &gs(&p, "event")?,
        &field(&p, "payload"),
        &gs(&p, "timestamp")?,
        &gs(&p, "prevHash")?,
        nonce,
    )?
    .to_string())
}

/// `{scope}` -> the list of reasons the physical scope is malformed.
pub fn scope_problems(params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(&p, "scope_problems", &["scope", "now"])?;
    Ok(json!(r::scope_problems(&field(&p, "scope"))).to_string())
}

/// `{value}` -> minutes after midnight for an "HH:MM" time, or `null`.
pub fn parse_hm(params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(&p, "parse_hm", &["value", "now"])?;
    Ok(json!(r::parse_hm(&gs(&p, "value")?)).to_string())
}

/// `{forceN, speedMps, scope}` -> whether a human handover is inside the scope.
pub fn handover_in_envelope(params_json: &str) -> Result<bool> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "handover_in_envelope",
        &["forceN", "speedMps", "scope", "now"],
    )?;
    Ok(crate::robotics_domain::handover_in_envelope(
        &field(&p, "forceN"),
        &field(&p, "speedMps"),
        &field(&p, "scope"),
    ))
}

/// `{tier}` -> the tier's default budgets: `{tier, stalenessBudgetSeconds,
/// maxEpochGap, weightThreshold, timeUncertaintyBudget}`.
pub fn tier_defaults(params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(&p, "tier_defaults", &["tier", "now"])?;
    let tier = gs(&p, "tier")?;
    Ok(json!({
        "tier": tier,
        "stalenessBudgetSeconds": dtn::default_staleness_budget_seconds(&tier),
        "maxEpochGap": dtn::default_max_epoch_gap(&tier),
        "weightThreshold": dtn::default_weight_threshold(&tier),
        "timeUncertaintyBudget": dtn::default_time_uncertainty_budget(&tier),
    })
    .to_string())
}

/// Freshness of an unsigned snapshot: `{tier, snapshot?, budgetSeconds?,
/// now?}` -> `{allow, tier, reason, stalenessSeconds, budgetSeconds}`. The
/// caller has already checked the snapshot's proof and status bit.
pub fn evaluate_freshness(params_json: &str, host_now: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(
        &p,
        "evaluate_freshness",
        &["budgetSeconds", "snapshot", "tier", "now"],
    )?;
    let now = now_or(&p, host_now)?;
    let v = dtn::evaluate_freshness(
        &gs(&p, "tier")?,
        present(&p, "snapshot"),
        &now,
        oint(&p, "budgetSeconds")?,
    )?;
    Ok(json!({
        "allow": v.allow,
        "tier": v.tier,
        "reason": v.reason,
        "stalenessSeconds": v.staleness_seconds,
        "budgetSeconds": v.budget_seconds,
    })
    .to_string())
}

/// `{statusList, publicKeys, clockSkewSeconds?, now?}` -> whether the status
/// list is signed by the issuer it names (see
/// `robotics_dtn::verify_status_list_signature`).
pub fn verify_status_list_signature(
    params_json: &str,
    host_now: &str,
    post_quantum_json: Option<&str>,
) -> Result<bool> {
    let rule = rule_of(post_quantum_json)?;
    let p = parse(params_json)?;
    known_params(
        &p,
        "verify_status_list_signature",
        &["clockSkewSeconds", "publicKeys", "statusList", "now"],
    )?;
    let now = now_or(&p, host_now)?;
    let map = pk_map(&p)?;
    dtn::verify_status_list_signature(
        &field(&p, "statusList"),
        Keys::Map(&map).with_rule(&rule),
        &now,
        oint(&p, "clockSkewSeconds")?.unwrap_or(0),
    )
}

/// `{record}` -> the reference another record carries to this signed record
/// (a wear attestation's `prevProof`, a consent token ref, a handover ack's
/// `handoverRef`): its proof value for one proof, or for the Ed25519 and
/// ML-DSA proof set `u` + base64url SHA-256 of JCS `{cryptosuite: proofValue}`
/// over both. `null` when the record has no such proof.
pub fn proof_reference(params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(&p, "proof_reference", &["record"])?;
    Ok(
        match crate::robotics_verify::proof_reference(&field(&p, "record")) {
            Some(r) => Value::String(r).to_string(),
            None => "null".into(),
        },
    )
}

/// `{profileId}` -> the built-in conformance profile with every requirement,
/// or `null` for an unknown id.
pub fn conformance_profile(params_json: &str) -> Result<String> {
    let p = parse(params_json)?;
    known_params(&p, "conformance_profile", &["profileId", "now"])?;
    Ok(r::conformance_profile_json(&gs(&p, "profileId")?).to_string())
}

// ---- segmented verification -------------------------------------------------

fn opt_state(state_json: Option<&str>) -> Result<Option<Value>> {
    match state_json {
        None => Ok(None),
        Some(t) => {
            let v = parse(t)?;
            Ok(if v.is_null() { None } else { Some(v) })
        }
    }
}

/// Check the next segment of a hash-linked log (black box, safety ledger,
/// perception log). `state_json` is the state the previous segment
/// returned, or absent / `null` for the first segment, which starts at
/// `genesis_prev_hash` (the default genesis when absent). Returns `{ok,
/// reason, state}`: the verdict over every entry so far (the verdict the
/// whole-log check gives for the same entries) and the state to pass with
/// the next segment. A state that was changed answers `{ok: false, reason,
/// state: null}`.
pub fn verify_log_segment(
    entries_json: &str,
    state_json: Option<&str>,
    genesis_prev_hash: Option<&str>,
    state_key: Option<&[u8]>,
) -> Result<String> {
    verify_log_segment_with(
        entries_json,
        state_json,
        genesis_prev_hash,
        state_key,
        None,
        LogLimits::DEFAULT,
    )
}

fn refused_state(reason: String) -> String {
    json!({"ok": false, "reason": reason, "state": null}).to_string()
}

pub(crate) fn verify_log_segment_with(
    entries_json: &str,
    state_json: Option<&str>,
    genesis_prev_hash: Option<&str>,
    state_key: Option<&[u8]>,
    history: Option<&str>,
    limits: LogLimits,
) -> Result<String> {
    let key = crate::robotics_segment::key_for(state_key)?;
    let state = opt_state(state_json)?;
    let entries = parse_long_with(entries_json, limits)?;
    let arr = entries
        .as_array()
        .ok_or_else(|| CoreError::Json("entries must be a JSON array".into()))?;
    let mut progress = match &state {
        None => r::ChainProgress::start(genesis_prev_hash),
        Some(s) => match crate::robotics_segment::read_chain_state(s, &key)
            .and_then(|p| crate::robotics_segment::check_history(s, history).map(|()| p))
        {
            Ok(p) => p,
            Err(why) => return Ok(refused_state(why)),
        },
    };
    if state.is_some() {
        if let Some(g) = genesis_prev_hash {
            if g != progress.genesis {
                return Ok(refused_state(
                    "genesisPrevHash is not the genesis of this state".into(),
                ));
            }
        }
    }
    r::verify_chain_segment(&mut progress, arr, limits.max_bytes);
    let res = progress.result();
    Ok(json!({
        "ok": res.ok,
        "reason": res.reason,
        "state": crate::robotics_segment::chain_state_for(&progress, history, &key),
    })
    .to_string())
}

/// Finish a segmented log check against a signed `head` and `count` (from
/// a head credential, a safety-record summary, a perception attestation):
/// `{ok, reason}`, the verdict `verify_chain_against_head` gives for the
/// whole log.
pub fn finish_log_segments(
    state_json: &str,
    head_json: Option<&str>,
    count_json: Option<&str>,
    state_key: Option<&[u8]>,
) -> Result<String> {
    finish_log_segments_with(
        state_json,
        head_json,
        count_json,
        state_key,
        None,
        LogLimits::DEFAULT,
    )
}

pub(crate) fn finish_log_segments_with(
    state_json: &str,
    head_json: Option<&str>,
    count_json: Option<&str>,
    state_key: Option<&[u8]>,
    history: Option<&str>,
    _limits: LogLimits,
) -> Result<String> {
    let key = crate::robotics_segment::key_for(state_key)?;
    let state = parse(state_json)?;
    let progress = match crate::robotics_segment::read_chain_state(&state, &key)
        .and_then(|p| crate::robotics_segment::check_history(&state, history).map(|()| p))
    {
        Ok(p) => p,
        Err(why) => return Ok(json!({"ok": false, "reason": why}).to_string()),
    };
    let head = opt_obj(head_json)?;
    let count = opt_obj(count_json)?;
    let res = r::finish_chain_against_head(&progress, head.as_ref(), count.as_ref());
    Ok(json!({"ok": res.ok, "reason": res.reason}).to_string())
}

/// Finish a segmented black-box check against the robot's signed head
/// credential `head`: `{ok, reason}`, the verdict `verify_blackbox_head`
/// gives for the whole log.
pub fn finish_log_segments_head(
    state_json: &str,
    head_json: &str,
    robot_pub: &[u8],
    issuer_did: Option<&str>,
    state_key: Option<&[u8]>,
    now_iso: &str,
    post_quantum_json: Option<&str>,
) -> Result<String> {
    finish_log_segments_head_with(
        state_json,
        head_json,
        robot_pub,
        issuer_did,
        state_key,
        None,
        now_iso,
        post_quantum_json,
        LogLimits::DEFAULT,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn finish_log_segments_head_with(
    state_json: &str,
    head_json: &str,
    robot_pub: &[u8],
    issuer_did: Option<&str>,
    state_key: Option<&[u8]>,
    history: Option<&str>,
    now_iso: &str,
    post_quantum_json: Option<&str>,
    _limits: LogLimits,
) -> Result<String> {
    let rule = rule_of(post_quantum_json)?;
    let key = crate::robotics_segment::key_for(state_key)?;
    let state = parse(state_json)?;
    let head = parse(head_json)?;
    let progress = match crate::robotics_segment::read_chain_state(&state, &key)
        .and_then(|p| crate::robotics_segment::check_history(&state, history).map(|()| p))
    {
        Ok(p) => p,
        Err(why) => return Ok(json!({"ok": false, "reason": why}).to_string()),
    };
    let res = r::finish_chain_against_head_credential(
        &head,
        keys_self(robot_pub, issuer_did).with_rule(&rule),
        &progress,
        now_iso,
    )?;
    Ok(json!({"ok": res.ok, "reason": res.reason}).to_string())
}

/// Check the next segment of an embodiment history for forks. The history
/// must be in `validFrom` order. `state_json` is the state the previous
/// segment returned (absent / `null` for the first). Returns `{ok,
/// conflict, reason, state}`: the verdict over every embodiment so far (for
/// a history in `validFrom` order, the `{ok, conflict}` `check_no_fork`
/// gives for the same list) and the state for the next segment. The state
/// carries `count` and `digest` (a running hash of every embodiment), so a
/// host can confirm it checked the whole history. Through the JSON entry,
/// `historyId` names the history: it is sealed into the first state and a
/// later segment naming another one is refused.
pub fn check_no_fork_segment(
    embodiments_json: &str,
    state_json: Option<&str>,
    state_key: Option<&[u8]>,
) -> Result<String> {
    check_no_fork_segment_with(
        embodiments_json,
        state_json,
        state_key,
        None,
        LogLimits::DEFAULT,
    )
}

pub(crate) fn check_no_fork_segment_with(
    embodiments_json: &str,
    state_json: Option<&str>,
    state_key: Option<&[u8]>,
    history: Option<&str>,
    limits: LogLimits,
) -> Result<String> {
    use crate::robotics_segment as seg;
    let key = seg::key_for(state_key)?;
    let state = opt_state(state_json)?;
    let embodiments = parse_long_with(embodiments_json, limits)?;
    let arr = embodiments
        .as_array()
        .ok_or_else(|| CoreError::Json("embodiments must be a JSON array".into()))?;
    let (mut progress, digest) = match &state {
        None => (r::ForkProgress::start(), seg::fork_digest_start()),
        Some(s) => match seg::read_fork_state(s, &key)
            .and_then(|p| seg::check_history(s, history).map(|()| p))
        {
            Ok(p) => p,
            Err(why) => {
                return Ok(
                    json!({"ok": false, "conflict": null, "reason": why, "state": null})
                        .to_string(),
                )
            }
        },
    };
    let mut d = match r::unmb64(&digest) {
        Ok(d) if d.len() == 32 => d,
        _ => {
            return Ok(json!({
                "ok": false,
                "conflict": null,
                "reason": "the segment state is malformed",
                "state": null,
            })
            .to_string())
        }
    };
    for e in arr {
        d = seg::fork_digest_step(&d, e);
    }
    r::check_no_fork_segment(&mut progress, arr);
    let (ok, conflict, reason) = progress.result();
    Ok(json!({
        "ok": ok,
        "conflict": conflict.map(|c| json!({"bodyA": c.body_a, "bodyB": c.body_b})),
        "reason": reason,
        "state": seg::fork_state_for(&progress, &r::mb64(&d), history, &key),
    })
    .to_string())
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_digest_or_summary_refusal_is_its_words_alone() {
        for answer in [
            super::motion_digest_problem(r#"{"digest": {}}"#),
            super::validate_safety_summary(r#"{"summary": {}}"#, ""),
        ] {
            let answer: serde_json::Value = serde_json::from_str(&answer.unwrap()).unwrap();
            assert_eq!(answer["ok"], false);
            let reason = answer["reason"].as_str().unwrap();
            assert!(
                !reason.is_empty() && !reason.contains("json error"),
                "{reason}"
            );
        }
    }

    use super::*;

    const NOW: &str = "2026-06-01T00:00:00Z";
    /// The opt-out: these vectors are signed with the Ed25519 key alone.
    const CLASSICAL: Option<&str> = Some(r#"{"requirePostQuantum": false}"#);

    // The maker's robot identity follows the both-proofs default: no ML-DSA
    // key pair is refused, the pair signs both proofs, and postQuantum false
    // keeps the Ed25519 proof alone.
    #[test]
    fn the_robot_identity_builder_signs_both_proofs_by_default() {
        let params = |extra: &str| {
            format!(
                r#"{{"robotDid": "did:web:robot.example", "hardwareKeyMultibase": "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK", "attributes": {{"make": "Acme"}}, "validSeconds": 3600, "credentialId": "urn:uuid:1", "created": "{NOW}"{extra}}}"#
            )
        };
        let seed = [7u8; 32];
        let refused = build_robot_identity(&seed, &params(""), NOW).unwrap_err();
        assert!(
            refused.to_string().contains("postQuantum false"),
            "{refused}"
        );
        let alone = build_robot_identity(&seed, &params(r#", "postQuantum": false"#), NOW).unwrap();
        let alone: Value = serde_json::from_str(&alone).unwrap();
        assert!(alone["proof"].is_object(), "{alone}");
        // ML-DSA keys and signatures need fresh randomness, which a build
        // without std does not have.
        #[cfg(feature = "std")]
        {
            use base64::engine::general_purpose::STANDARD;
            use base64::Engine;
            let kp = crate::pq::MlDsaKeyPair::generate(crate::pq::MlDsaLevel::L44).unwrap();
            let keys = format!(
                r#", "mldsaSecretKey": "{}", "mldsaPublicKey": "{}""#,
                STANDARD.encode(&*kp.secret_key()),
                STANDARD.encode(kp.public_key())
            );
            let both = build_robot_identity(&seed, &params(&keys), NOW).unwrap();
            let both: Value = serde_json::from_str(&both).unwrap();
            assert_eq!(both["proof"].as_array().map(Vec::len), Some(2), "{both}");
        }
        let asked = build_robot_identity(&seed, &params(r#", "postQuantum": "yes""#), NOW);
        assert!(asked.is_err());
    }

    // A present action field of the wrong type is an error, never dropped.
    #[test]
    fn wrong_typed_action_fields_are_errors() {
        let scope = r#"{"maxForceN": 100, "allowedZones": ["A"], "shiftWindows": [{"start": "08:00", "end": "18:00"}]}"#;
        for action in [
            r#"{"forceN": "5000"}"#,
            r#"{"zone": 7}"#,
            r#"{"timeHm": 2300}"#,
            r#"{"nearHumans": "true", "speedMps": 1}"#,
            r#"[]"#,
            r#"{"forceN": 1, "extra": 2}"#,
        ] {
            assert!(
                check_physical_action_scope(scope, action).is_err(),
                "{action}"
            );
            let p = format!(r#"{{"subject": {{"physicalScope": {scope}}}, "action": {action}}}"#);
            assert!(lease_permits(&p, NOW, CLASSICAL).is_err(), "{action}");
        }
        // Null means "not given", and a value the scope limits that is not
        // given is refused.
        let out = check_physical_action_scope(
            scope,
            r#"{"forceN": null, "zone": "A", "timeHm": "09:00"}"#,
        )
        .unwrap();
        assert!(out.contains("\"ok\":false"), "{out}");
        assert!(out.contains("field_missing: force_n"), "{out}");
        let ok =
            check_physical_action_scope(scope, r#"{"forceN": 5, "zone": "A", "timeHm": "09:00"}"#)
                .unwrap();
        assert!(ok.contains("\"ok\":true"), "{ok}");
    }

    #[test]
    fn wear_level_must_be_a_number() {
        let scope = r#"{"maxForceN": 100}"#;
        for p in [
            format!(r#"{{"scope": {scope}}}"#),
            format!(r#"{{"scope": {scope}, "wearLevel": null}}"#),
            format!(r#"{{"scope": {scope}, "wearLevel": "0.5"}}"#),
            format!(r#"{{"scope": {scope}, "wearLevel": 1.5}}"#),
        ] {
            assert!(attenuate_for_wear(&p).is_err(), "{p}");
        }
        assert!(attenuate_for_wear(&format!(r#"{{"scope": {scope}, "wearLevel": 0.5}}"#)).is_ok());
    }

    #[test]
    fn approver_set_and_threshold_must_be_well_typed() {
        for p in [
            r#"{"approvals": [], "threshold": 1, "approverSet": "did:web:a"}"#,
            r#"{"approvals": [], "threshold": 1, "approverSet": {"did:web:a": true}}"#,
            r#"{"approvals": [], "threshold": "1"}"#,
            r#"{"approvals": {}, "threshold": 1}"#,
            r#"{"approvals": [], "threshold": 1, "now": 5}"#,
        ] {
            assert!(
                verify_action_authorization(p, NOW, CLASSICAL).is_err(),
                "{p}"
            );
        }
        assert!(verify_action_authorization(
            r#"{"approvals": [], "threshold": 1}"#,
            NOW,
            CLASSICAL
        )
        .is_ok());
    }

    // No `now` in the request uses the host clock the wrapper passes; an empty
    // or malformed one (in the request or from the wrapper) is an error.
    #[test]
    fn clock_comes_from_the_request_or_the_host() {
        let v: Value = serde_json::from_str(
            &std::fs::read_to_string(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../test-vectors/robotics/vector.json"
            ))
            .unwrap(),
        )
        .unwrap();
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        let key = URL_SAFE_NO_PAD
            .decode(v["robot_public_key_jwk"]["x"].as_str().unwrap())
            .unwrap();
        let expired = v["delegation_lease_expired_credential"].to_string();
        assert_eq!(
            verify_delegation_lease(
                &expired,
                &key,
                NOW,
                None,
                Some("did:web:robot.example.com"),
                "did:web:robot.example.com",
                CLASSICAL,
            )
            .unwrap(),
            "null"
        );
        assert_ne!(
            verify_delegation_lease(
                &expired,
                &key,
                "2026-01-01T00:30:00Z",
                None,
                Some("did:web:robot.example.com"),
                "did:web:robot.example.com",
                CLASSICAL,
            )
            .unwrap(),
            "null"
        );
        assert!(verify_delegation_lease(
            &expired,
            &key,
            "",
            None,
            Some("did:web:robot.example.com"),
            "did:web:robot.example.com",
            CLASSICAL,
        )
        .is_err());
        assert!(verify_delegation_lease(
            &expired,
            &key,
            "null",
            None,
            Some("did:web:robot.example.com"),
            "did:web:robot.example.com",
            CLASSICAL,
        )
        .is_err());

        let grant = v["access_grant_credential"].clone();
        let op = URL_SAFE_NO_PAD
            .decode(v["access_operator_key"]["x"].as_str().unwrap())
            .unwrap();
        let operator = grant["issuer"].as_str().unwrap().to_string();
        let p = json!({"grant": grant, "operatorDid": operator}).to_string();
        assert_ne!(
            verify_access_grant(&p, &op, NOW, CLASSICAL).unwrap(),
            "null"
        );
        assert!(verify_access_grant(&p, &op, "", CLASSICAL).is_err());
        let p = json!({"grant": grant, "operatorDid": operator, "now": ""}).to_string();
        assert!(verify_access_grant(&p, &op, NOW, CLASSICAL).is_err());
        let p = json!({"grant": grant, "operatorDid": operator, "now": "2036-01-01T00:00:00Z"})
            .to_string();
        assert_eq!(
            verify_access_grant(&p, &op, NOW, CLASSICAL).unwrap(),
            "null"
        );
    }

    #[test]
    fn oversized_inputs_are_refused() {
        let big = format!(r#"{{"pad": "{}"}}"#, "a".repeat(MAX_INPUT_BYTES));
        assert!(verify_robot_identity(&big, &[0u8; 32], None, None, NOW, None).is_err());
        let many = format!(
            r#"{{"inputFrameHashes": [{}]}}"#,
            vec!["\"uAAAA\""; MAX_LIST_ITEMS + 1].join(",")
        );
        let err = fusion_inputs_digest(&many).unwrap_err().to_string();
        assert!(err.contains("more than"), "{err}");
        let nested = format!(
            r#"{{"a": {{"b": [{}]}}}}"#,
            vec!["1"; MAX_LIST_ITEMS + 1].join(",")
        );
        assert!(config_hash(&nested).is_err());
    }
}
