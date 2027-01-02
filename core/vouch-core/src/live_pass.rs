//! LivePass verification and the guard's freshness checks, as the
//! Python reference decides them (`vouch.heartbeat.live_pass`,
//! `vouch.heartbeat.trust`, `vouch.guard._freshness`).
//!
//! A LivePass is a short-lived credential a heartbeat vitals service issues
//! to an agent that keeps proving it is live. A verifier checks it was issued
//! by a vitals service it trusts (one, or M of N), is inside its window, was not
//! issued by the agent to itself, and that its trust, which decays with time,
//! still reaches the threshold the action needs.
//!
//! Nothing here does I/O: the host passes the keys, the clock and what its
//! authority source said.

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::collections::BTreeMap;

use serde_json::{json, Map, Value};

use crate::authority_state::{self, FreshnessRule, MAX_AUTHORITY_EPOCH};
use crate::data_integrity;
use crate::error::{CoreError, Result};
use crate::grant_chain::{py_repr, py_repr_float};
use crate::record_proof::{SecondProof, MLDSA_KEY_MISSING, POST_QUANTUM_REQUIRED};
use crate::revoked_list::RevokedList;
use crate::time::{check_clock_skew, parse_protocol_time_ns, window_state_ns, WindowState};

/// The credential type every LivePass carries.
pub const LIVE_PASS_TYPE: &str = "LivePass";
/// At most this many proofs on a live pass, and copies in a quorum check.
pub const MAX_LIVE_PASS_PROOFS: usize = 64;
/// The guard's refusal when no live session backs the call.
pub const REASON_NO_SESSION: &str = "no live session";
/// The guard's refusal when the live pass's decayed trust is too low.
pub const REASON_LOW_TRUST: &str = "trust below threshold";
/// The guard's refusal when the caller's authority is not fresh.
pub const REASON_AUTHORITY: &str = "authority not fresh";
/// Its note when the authority is on this server's own revoked list.
pub const AUTHORITY_REVOKED: &str = "authority_revoked";

const MICROS: i128 = 1_000_000;

fn bad(msg: impl Into<String>) -> CoreError {
    CoreError::Json(msg.into())
}

/// Python `datetime` precision: microseconds, later digits dropped.
fn micros_of(text: &str) -> Result<i128> {
    Ok(parse_protocol_time_ns(text)?.div_euclid(1000))
}

/// `float(x)` as Python reads a JSON value: a number, a boolean, or text
/// that spells a number. None for anything else.
fn py_float(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        // Rust reads "inf", "infinity" and "nan" (any case, signed) as
        // Python's float() does.
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
}

fn float_member(subject: &Map<String, Value>, name: &str) -> Result<f64> {
    match subject.get(name) {
        None => Err(bad(format!(
            "credentialSubject.{name} must be a number: '{name}'"
        ))),
        Some(v) => py_float(v).ok_or_else(|| {
            bad(format!(
                "credentialSubject.{name} must be a number: could not convert {} to float",
                py_repr(Some(v))
            ))
        }),
    }
}

/// What [`compute_trust_at`] reads from a live pass.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TrustInputs {
    pub initial_trust: f64,
    pub decay_lambda: f64,
    /// `validFrom`, in microseconds since the epoch.
    pub issued_at_us: i128,
}

/// The trust parameters of a live pass, refused as the reference refuses them
/// (the error text is the reference's `TrustEntropyError`).
pub fn trust_inputs(live_pass: &Value) -> Result<TrustInputs> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); live_pass);
    let obj = live_pass
        .as_object()
        .ok_or_else(|| bad("live_pass must be a dict"))?;
    let types: Vec<Value> = match obj.get("type") {
        None => Vec::new(),
        Some(Value::String(s)) => vec![Value::String(s.clone())],
        Some(Value::Array(a)) => a.clone(),
        Some(other) => vec![other.clone()],
    };
    if !types.iter().any(|t| t.as_str() == Some(LIVE_PASS_TYPE)) {
        return Err(bad(format!(
            "credential type must include {LIVE_PASS_TYPE}, got {}",
            py_repr(Some(&Value::Array(types)))
        )));
    }
    let subject = obj
        .get("credentialSubject")
        .and_then(Value::as_object)
        .ok_or_else(|| bad("credentialSubject is required"))?;
    let initial_trust = float_member(subject, "initialTrust")?;
    let decay_lambda = float_member(subject, "decayLambda")?;
    for (name, value) in [
        ("initialTrust", initial_trust),
        ("decayLambda", decay_lambda),
    ] {
        if !value.is_finite() {
            return Err(bad(format!(
                "{name} must be a finite number, got {}",
                py_repr_float(value)
            )));
        }
    }
    if initial_trust < 0.0 {
        return Err(bad(format!(
            "initialTrust must be non-negative, got {}",
            py_repr_float(initial_trust)
        )));
    }
    if decay_lambda < 0.0 {
        return Err(bad(format!(
            "decayLambda must be non-negative, got {}",
            py_repr_float(decay_lambda)
        )));
    }
    let valid_from = obj.get("validFrom");
    let truthy = match valid_from {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Number(n)) => n.as_f64() != Some(0.0),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
        Some(Value::Bool(true)) => true,
    };
    if !truthy {
        return Err(bad("validFrom is required"));
    }
    let text = valid_from
        .and_then(Value::as_str)
        .ok_or_else(|| bad("malformed validFrom: not a protocol time"))?;
    let issued_at_us =
        micros_of(text).map_err(|_| bad(format!("malformed validFrom: {}", not_a_time(text))))?;
    Ok(TrustInputs {
        initial_trust,
        decay_lambda,
        issued_at_us,
    })
}

/// Elapsed seconds from `validFrom` to `at_us`, never below zero.
fn elapsed_seconds(inputs: &TrustInputs, at_us: i128) -> f64 {
    let elapsed = (at_us - inputs.issued_at_us) as f64 / MICROS as f64;
    if elapsed < 0.0 {
        0.0
    } else {
        elapsed
    }
}

fn trust_of(inputs: &TrustInputs, elapsed: f64) -> f64 {
    let exponent = -inputs.decay_lambda * elapsed;
    if exponent < -700.0 {
        return 0.0;
    }
    inputs.initial_trust * det_exp(exponent)
}

/// e^x computed the same way on every target.
///
/// `f64::exp` calls the platform's math library: the C library on native
/// builds, a different implementation on wasm32, and the two can differ in
/// the last bit. This is the FreeBSD / musl `exp` (fdlibm e_exp.c, under 1
/// ulp of error), written with only IEEE 754 addition, subtraction,
/// multiplication, division and exact bit operations, so every build of the
/// core (Python, Go, the C ABI and the WebAssembly the TypeScript SDK runs)
/// gets the same bits.
// The fdlibm constants stay digit for digit as fdlibm writes them.
#[allow(clippy::excessive_precision, clippy::approx_constant)]
fn det_exp(x: f64) -> f64 {
    const HALF: [f64; 2] = [0.5, -0.5];
    const LN2HI: f64 = 6.931_471_803_691_238e-1; // 0x3fe62e42 fee00000
    const LN2LO: f64 = 1.908_214_929_270_587_7e-10; // 0x3dea39ef 35793c76
    #[allow(clippy::approx_constant)] // fdlibm's constant, as its bits say
    const INVLN2: f64 = 1.442_695_040_888_963_4; // 0x3ff71547 652b82fe
    const P1: f64 = 1.666_666_666_666_660_2e-1; // 0x3FC55555 5555553E
    const P2: f64 = -2.777_777_777_701_559_3e-3; // 0xBF66C16C 16BEBD93
    const P3: f64 = 6.613_756_321_437_934e-5; // 0x3F11566A AF25DE2C
    const P4: f64 = -1.653_390_220_546_525_2e-6; // 0xBEBBBD41 C5D26BF1
    const P5: f64 = 4.138_136_797_057_238_5e-8; // 0x3E663769 72BEA4D0
    let x1p1023 = f64::from_bits(0x7fe0_0000_0000_0000);

    let mut x = x;
    let mut hx = (x.to_bits() >> 32) as u32;
    let sign = (hx >> 31) as i32;
    hx &= 0x7fff_ffff;

    // Special cases: NaN, overflow, underflow.
    if hx >= 0x4086_232b {
        if x.is_nan() {
            return x;
        }
        if x > 709.782_712_893_384 {
            return x * x1p1023;
        }
        if x < -745.133_219_101_941_1 {
            return 0.0;
        }
    }

    // Argument reduction: x = k*ln2 + r, |r| <= 0.5*ln2.
    let (hi, lo, k): (f64, f64, i32);
    if hx > 0x3fd6_2e42 {
        if hx >= 0x3ff0_a2b2 {
            k = (INVLN2 * x + HALF[sign as usize]) as i32;
        } else {
            k = 1 - sign - sign;
        }
        hi = x - k as f64 * LN2HI;
        lo = k as f64 * LN2LO;
        x = hi - lo;
    } else if hx > 0x3e30_0000 {
        k = 0;
        hi = x;
        lo = 0.0;
    } else {
        return 1.0 + x;
    }

    let xx = x * x;
    let c = x - xx * (P1 + xx * (P2 + xx * (P3 + xx * (P4 + xx * P5))));
    let y = 1.0 + (x * c / (2.0 - c) - lo + hi);
    if k == 0 {
        y
    } else {
        det_scalbn(y, k)
    }
}

/// x * 2^n, exactly as musl's scalbn does it.
fn det_scalbn(x: f64, mut n: i32) -> f64 {
    let x1p1023 = f64::from_bits(0x7fe0_0000_0000_0000);
    let x1p53 = f64::from_bits(0x4340_0000_0000_0000);
    let x1p_1022 = f64::from_bits(0x0010_0000_0000_0000);
    let mut y = x;
    if n > 1023 {
        y *= x1p1023;
        n -= 1023;
        if n > 1023 {
            y *= x1p1023;
            n -= 1023;
            if n > 1023 {
                n = 1023;
            }
        }
    } else if n < -1022 {
        // Keep the final n below -53, so the subnormal range is not rounded twice.
        y *= x1p_1022 * x1p53;
        n += 1022 - 53;
        if n < -1022 {
            y *= x1p_1022 * x1p53;
            n += 1022 - 53;
            if n < -1022 {
                n = -1022;
            }
        }
    }
    y * f64::from_bits(((0x3ff + n) as u64) << 52)
}

/// The live pass's trust at `at_us`: initialTrust * exp(-decayLambda *
/// seconds since validFrom) (Specification 11.5).
pub fn compute_trust_at(live_pass: &Value, at_us: i128) -> Result<f64> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); live_pass);
    let inputs = trust_inputs(live_pass)?;
    Ok(trust_of(&inputs, elapsed_seconds(&inputs, at_us)))
}

/// The trust a live pass has at a moment, and whether it reaches a threshold.
#[derive(Debug, Clone, PartialEq)]
pub struct TrustEvaluation {
    pub trust: f64,
    pub threshold: f64,
    pub passed: bool,
    pub elapsed_seconds: f64,
    pub initial_trust: f64,
    pub decay_lambda: f64,
    pub evaluated_at_us: i128,
}

/// [`compute_trust_at`] with the parameters that gave it.
pub fn evaluate_trust(live_pass: &Value, threshold: f64, at_us: i128) -> Result<TrustEvaluation> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); live_pass);
    if threshold < 0.0 {
        return Err(bad(format!(
            "threshold must be non-negative, got {}",
            py_repr_float(threshold)
        )));
    }
    let inputs = trust_inputs(live_pass)?;
    let elapsed = elapsed_seconds(&inputs, at_us);
    let trust = trust_of(&inputs, elapsed);
    Ok(TrustEvaluation {
        trust,
        threshold,
        passed: trust >= threshold,
        elapsed_seconds: elapsed,
        initial_trust: inputs.initial_trust,
        decay_lambda: inputs.decay_lambda,
        evaluated_at_us: at_us,
    })
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/// An Ed25519 key given as text or JSON: a `did:key` DID (fragment allowed),
/// a Multikey, or a JWK (object or text). Also returns the DID when the key
/// was given as a did:key. None when it is none of these.
pub fn key_from_json(v: &Value) -> Option<(Vec<u8>, Option<String>)> {
    crate::nesting::deep_guard!(None; v);
    if let Some(s) = v.as_str() {
        if s.starts_with("did:key:") {
            let did = s.split('#').next().unwrap_or(s).to_string();
            return authority_state::did_key_ed25519(&did).map(|k| (k, Some(did)));
        }
    }
    match crate::decision::key_entry_from_json(v) {
        crate::decision::KeyEntry::Ed25519(k) if k.len() == 32 => Some((k, None)),
        _ => None,
    }
}

/// The trusted vitals services, `{DID: key}` (a key may be null for a did:key,
/// whose key is read from the DID) or a list of did:key DIDs, as
/// `vitals_key_map` reads them: every entry is a DID with a usable key,
/// the key given for a did:key is the key it carries, and no two vitals services
/// share a key.
///
/// Only the Ed25519 keys: [`trusted_vitals`] gives the ML-DSA keys too.
pub fn vitals_key_map(value: &Value) -> Result<Vec<(String, Vec<u8>)>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); value);
    Ok(trusted_vitals(value)?
        .into_iter()
        .map(|v| (v.did, v.ed25519))
        .collect())
}

/// A trusted vitals service and its keys, as the guard pins them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedVitals {
    pub did: String,
    pub ed25519: Vec<u8>,
    /// Its ML-DSA public key (raw), which checks the second signature. No
    /// did:key carries it, so it is always pinned.
    pub mldsa: Option<Vec<u8>>,
}

impl TrustedVitals {
    /// The two keys as [`verify_live_pass_with`] takes them.
    fn pin(&self) -> Value {
        json!({
            "ed25519": crate::multikey::encode_ed25519_public(&self.ed25519).unwrap_or_default(),
            "mldsa": self
                .mldsa
                .as_ref()
                .and_then(|k| crate::multikey::encode_mldsa_public(k).ok()),
        })
    }
}

/// [`vitals_key_map`] with each service's ML-DSA key: a key may be written
/// `{"ed25519": key, "mldsa": "u" Multikey}`, as a policy's `trust.keys` has
/// it (for a did:key the `ed25519` part may be left out). No two services
/// share an ML-DSA key either.
pub fn trusted_vitals(value: &Value) -> Result<Vec<TrustedVitals>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); value);
    let items: Vec<(String, Option<&Value>)> = match value {
        Value::Object(m) => m.iter().map(|(d, k)| (d.clone(), Some(k))).collect(),
        Value::Array(a) => a
            .iter()
            .map(|d| match d.as_str() {
                Some(s) => Ok((s.to_string(), None)),
                None => Err(bad(format!(
                    "expected vitals service {} is not a DID",
                    py_repr(Some(d))
                ))),
            })
            .collect::<Result<_>>()?,
        _ => {
            return Err(bad(
                "expected vitals services must be a {DID: key} mapping or a list of did:keys",
            ))
        }
    };
    if items.is_empty() {
        return Err(bad(
            "expected vitals services must name at least one vitals service",
        ));
    }
    let mut out: Vec<TrustedVitals> = Vec::new();
    for (did, given) in items {
        if !did.starts_with("did:") {
            return Err(bad(format!(
                "expected vitals service {} is not a DID",
                crate::grant_chain::py_repr_str(&did)
            )));
        }
        let own = if did.starts_with("did:key:") {
            authority_state::did_key_ed25519(&did)
        } else {
            None
        };
        let (given, mldsa) = match given {
            None => (Value::Null, None),
            Some(g) => crate::record_proof::pin_keys(g).ok_or_else(|| {
                bad(format!(
                    "the ML-DSA key given for {did} must be a Multikey (\"u\", base64url)"
                ))
            })?,
        };
        let key = match &given {
            Value::Null => own.clone(),
            g => key_from_json(g).map(|(k, _)| k),
        };
        let Some(key) = key else {
            return Err(bad(format!(
                "no usable Ed25519 key for expected vitals service {did}"
            )));
        };
        if let Some(own) = &own {
            if own != &key {
                return Err(bad(format!(
                    "the key given for {did} is not the key that DID carries"
                )));
            }
        }
        if let Some(other) = out
            .iter()
            .find(|v| v.ed25519 == key || (mldsa.is_some() && v.mldsa == mldsa))
        {
            return Err(bad(format!("{did} and {} share one key", other.did)));
        }
        out.push(TrustedVitals {
            did,
            ed25519: key,
            mldsa,
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Verifying a live pass
// ---------------------------------------------------------------------------

fn issuer_list(live_pass: &Map<String, Value>) -> Vec<Value> {
    match live_pass.get("issuer") {
        Some(Value::Array(a)) => a.clone(),
        other => vec![other.cloned().unwrap_or(Value::Null)],
    }
}

fn proofs_of(live_pass: &Map<String, Value>) -> Vec<Value> {
    match live_pass.get("proof") {
        Some(Value::Array(a)) => a.clone(),
        other => vec![other.cloned().unwrap_or(Value::Null)],
    }
}

fn is_epoch(v: &Value) -> bool {
    v.as_u64().is_some_and(|e| e <= MAX_AUTHORITY_EPOCH as u64)
        || v.as_i64().is_some_and(|e| e == 0)
}

/// The shape checks both live pass checks share: Err(reason) or the window
/// in microseconds.
fn live_pass_basics(live_pass: &Value, at_us: i128) -> core::result::Result<(i128, i128), String> {
    let Some(obj) = live_pass.as_object() else {
        return Err("live_pass_malformed:not an object".into());
    };
    if let Err(e) = compute_trust_at(live_pass, at_us) {
        return Err(format!("live_pass_malformed:{}", short(&message(&e), 200)));
    }
    let until = match obj.get("validUntil") {
        Some(Value::String(s)) if !s.is_empty() => s,
        _ => return Err("live_pass_malformed:validUntil is required".into()),
    };
    let from = obj.get("validFrom").and_then(Value::as_str).unwrap_or("");
    let read = |t: &str| micros_of(t).map_err(|_| not_a_time(t));
    let (from, until) = match read(from).and_then(|f| Ok((f, read(until)?))) {
        Ok(w) => w,
        Err(e) => return Err(format!("live_pass_malformed:{}", short(&e, 200))),
    };
    if proofs_of(obj).len() > MAX_LIVE_PASS_PROOFS {
        return Err("live_pass_malformed:too many proofs".into());
    }
    let subject = obj.get("credentialSubject");
    if let Some(epoch) = subject.and_then(|s| s.get("authorityEpoch")) {
        if !is_epoch(epoch) {
            return Err("live_pass_malformed:authorityEpoch must be 0 to 2^53 - 1".into());
        }
    }
    if let Some(problem) = subject.and_then(authority_state::live_pass_authority_problem) {
        return Err(format!("live_pass_malformed:{problem}"));
    }
    Ok((from, until))
}

/// An error's own text, without the "json error: " prefix of its display.
fn message(e: &CoreError) -> String {
    match e {
        CoreError::Json(m) => m.clone(),
        other => other.to_string(),
    }
}

/// The reference's refusal for text that is not a protocol time.
fn not_a_time(text: &str) -> String {
    format!(
        "not a protocol time: {}",
        crate::grant_chain::py_repr_str(text)
    )
}

fn short(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

fn subject_id(live_pass: &Value) -> Option<&str> {
    live_pass.get("credentialSubject")?.get("id")?.as_str()
}

/// True when the live pass's subject is one of its own issuers.
fn self_issued(live_pass: &Map<String, Value>) -> bool {
    let subject = live_pass
        .get("credentialSubject")
        .and_then(|s| s.get("id"))
        .and_then(Value::as_str);
    subject.is_some_and(|id| {
        issuer_list(live_pass)
            .iter()
            .any(|i| i.as_str() == Some(id))
    })
}

/// The keys the live pass's subject (the agent) signs with: the one the
/// caller passed, and the key a did:key subject carries.
fn subject_keys(live_pass: Option<&Value>, subject_key: Option<&[u8]>) -> Vec<Vec<u8>> {
    let mut keys: Vec<Vec<u8>> = subject_key.map(|k| vec![k.to_vec()]).unwrap_or_default();
    if let Some(id) = live_pass.and_then(subject_id) {
        if id.starts_with("did:key:") {
            let did = id.split('#').next().unwrap_or(id);
            if let Some(k) = authority_state::did_key_ed25519(did) {
                keys.push(k);
            }
        }
    }
    keys
}

/// True when a proof's own times hold at `at_us`: a `created` or `expires`
/// that is present must be a protocol time, a proof must not expire before
/// it is created, and it must not have expired (beyond the skew). A live pass
/// is checked against its own validity window for when it starts, so its
/// proof's `created` is not compared with now.
fn proof_times_ok(p: &Map<String, Value>, at_us: i128, skew_ns: i128) -> bool {
    let time = |key: &str| -> core::result::Result<Option<i128>, ()> {
        match p.get(key) {
            None => Ok(None),
            Some(Value::String(t)) => parse_protocol_time_ns(t).map(Some).map_err(|_| ()),
            Some(_) => Err(()),
        }
    };
    let (Ok(created), Ok(expires)) = (time("created"), time("expires")) else {
        return false;
    };
    if let (Some(c), Some(e)) = (created, expires) {
        if c > e {
            return false;
        }
    }
    window_state_ns(at_us.saturating_mul(1000), None, expires, skew_ns) == WindowState::Ok
}

/// The first of `proofs` that is an assertionMethod Ed25519 proof by one of
/// the issuers (by `only_did` when given), verifies under `key`, and whose
/// own `created` and `expires` hold at `at_us`.
fn first_proof<'p>(
    unsigned: &Map<String, Value>,
    proofs: &'p [Value],
    issuers: &[Value],
    key: &[u8],
    only_did: Option<&str>,
    at_us: i128,
    skew_ns: i128,
) -> Option<&'p Value> {
    for proof in proofs {
        let Some(p) = proof.as_object() else { continue };
        if p.get("proofPurpose").and_then(Value::as_str) != Some("assertionMethod") {
            continue;
        }
        if !proof_times_ok(p, at_us, skew_ns) {
            continue;
        }
        let Some(vm) = p.get("verificationMethod").and_then(Value::as_str) else {
            continue;
        };
        let vm_did = crate::verification_method::method_did(vm);
        if !issuers.iter().any(|i| i.as_str() == Some(vm_did)) {
            continue;
        }
        // An Ed25519 proof by a did:key issuer names `#<mb>` or `#key-1`.
        if !crate::verification_method::ed25519_method_names(vm, vm_did) {
            continue;
        }
        if only_did.is_some_and(|d| d != vm_did) {
            continue;
        }
        let mut candidate = unsigned.clone();
        candidate.insert("proof".into(), proof.clone());
        if matches!(
            data_integrity::verify_proof(&Value::Object(candidate), key),
            Ok(true)
        ) {
            return Some(proof);
        }
    }
    None
}

/// Whether a vitals service signed the pass: None when it did, with both its
/// keys, or with its Ed25519 key alone under [`SecondProof::Skipped`]. The
/// rule of every signed record (`record_proof::signature_problem`), for each
/// service's own proofs in the pass:
///
/// - every ML-DSA proof names one of the pass's issuers;
/// - a service has one Ed25519 proof and at most one ML-DSA proof;
/// - a pass of one issuer whose `proof` is a list (`lone_set`) has the
///   ML-DSA proof;
/// - under the opt-out, an ML-DSA proof that is there must still hold when
///   `mldsa` is given.
///
/// Else `live_pass_signature_invalid`, `live_pass_malformed:proof set`, or
/// what its second signature lacks: `post_quantum_required` or
/// `mldsa_key_missing`. `mldsa` is the key the caller pinned, never one the
/// pass names.
#[allow(clippy::too_many_arguments)]
fn pass_problem(
    unsigned: &Map<String, Value>,
    proofs: &[Value],
    issuers: &[Value],
    (key, mldsa): (&[u8], Option<&[u8]>),
    only_did: Option<&str>,
    second: SecondProof,
    lone_set: bool,
    at_us: i128,
    skew_ns: i128,
) -> Option<&'static str> {
    let Some(first) = first_proof(unsigned, proofs, issuers, key, only_did, at_us, skew_ns) else {
        return Some(SIGNATURE_INVALID);
    };
    let method = first.get("verificationMethod").and_then(Value::as_str);
    let did = crate::verification_method::method_did(method.unwrap_or_default());
    let is_mldsa =
        |p: &Value| crate::hybrid::Suite::of_proof(p).is_some_and(|s| s.mldsa_level().is_some());
    let names_an_issuer = |p: &Value| {
        issuers
            .iter()
            .filter_map(Value::as_str)
            .any(|i| crate::credentials::proof_bound_to_issuer(p, i))
    };
    if proofs.iter().any(|p| is_mldsa(p) && !names_an_issuer(p)) {
        return Some(SET_MALFORMED);
    }
    // Copies of one pass may carry the same proofs: each counts once.
    let mut own: Vec<&Value> = Vec::new();
    for p in proofs {
        if crate::credentials::proof_bound_to_issuer(p, did) && !own.contains(&p) {
            own.push(p);
        }
    }
    let eddsa = own
        .iter()
        .filter(|p| crate::hybrid::Suite::of_proof(p) == Some(crate::hybrid::Suite::Eddsa))
        .count();
    let seconds: Vec<&Value> = own.iter().copied().filter(|p| is_mldsa(p)).collect();
    if eddsa != 1 || seconds.len() > 1 || eddsa + seconds.len() != own.len() {
        return Some(SET_MALFORMED);
    }
    let rule = second.with_key(mldsa);
    let Some(p) = seconds.first() else {
        return match (rule.needs_both(), lone_set) {
            (true, _) => Some(POST_QUANTUM_REQUIRED),
            (false, true) => Some(SET_MALFORMED),
            (false, false) => None,
        };
    };
    let Some(mldsa) = rule.mldsa_public else {
        return rule.needs_both().then_some(MLDSA_KEY_MISSING);
    };
    let timed = p
        .as_object()
        .is_some_and(|m| proof_times_ok(m, at_us, skew_ns));
    let mut pair = unsigned.clone();
    pair.insert("proof".into(), json!([first, p]));
    let holds = timed
        && matches!(
            crate::hybrid::verify_dual_signed_by(&Value::Object(pair), did, key, mldsa),
            Ok(true)
        );
    (!holds).then_some(SIGNATURE_INVALID)
}

/// A pass whose proofs are not one Ed25519 proof and at most one ML-DSA
/// proof per service, each naming an issuer.
const SET_MALFORMED: &str = "live_pass_malformed:proof set";

const SIGNATURE_INVALID: &str = "live_pass_signature_invalid";

/// The most clock drift a live pass is ever given, in seconds. A live pass
/// lasts 30 seconds, so a stopped or offline vitals service is honoured for
/// at most 35 seconds, whatever the guard's own `clockSkew` says: the
/// smaller of the two is used.
const LIVE_PASS_MAX_SKEW_SECONDS: i64 = 5;

/// The guard's clock allowance (already checked, in nanoseconds), held to
/// at most [`LIVE_PASS_MAX_SKEW_SECONDS`].
fn live_pass_skew(skew_ns: i128) -> i128 {
    skew_ns.min(i128::from(LIVE_PASS_MAX_SKEW_SECONDS) * 1_000_000_000)
}

fn window_reason(from: i128, until: i128, at_us: i128, skew: i128) -> Option<&'static str> {
    // `skew` is in nanoseconds (check_clock_skew).
    let skew_us = skew / 1000;
    if at_us - until > skew_us {
        return Some("live_pass_expired");
    }
    if from - at_us > skew_us {
        return Some("live_pass_not_yet_valid");
    }
    None
}

fn unsigned_of(live_pass: &Map<String, Value>) -> Map<String, Value> {
    let mut out = live_pass.clone();
    out.remove("proof");
    out
}

/// One vitals service's live pass: `Ok(Ok(()))`, `Ok(Err(reason))`, or an error
/// for a caller mistake (a skew outside 0..120). `vitals_key` is the
/// key as given (a did:key DID, a Multikey or a JWK); `subject_key` is the
/// agent's own key (the key its credential verified under). Both the
/// service's signatures are checked, so its key is given as
/// `{"ed25519": key, "mldsa": "u" Multikey}`.
pub fn verify_live_pass(
    live_pass: &Value,
    vitals_key: Option<&Value>,
    at_us: i128,
    clock_skew_seconds: i64,
    allow_self_issued: bool,
    subject_key: Option<&[u8]>,
) -> Result<core::result::Result<(), String>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); live_pass, vitals_key);
    verify_live_pass_with(
        live_pass,
        vitals_key,
        SecondProof::Required,
        at_us,
        clock_skew_seconds,
        allow_self_issued,
        subject_key,
    )
}

/// [`verify_live_pass`] with what is asked of the service's ML-DSA proof.
/// With [`SecondProof::Skipped`] its Ed25519 key alone is enough.
pub fn verify_live_pass_with(
    live_pass: &Value,
    vitals_key: Option<&Value>,
    second: SecondProof,
    at_us: i128,
    clock_skew_seconds: i64,
    allow_self_issued: bool,
    subject_key: Option<&[u8]>,
) -> Result<core::result::Result<(), String>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); live_pass, vitals_key);
    let skew = live_pass_skew(check_clock_skew(clock_skew_seconds)?);
    let agent_keys = subject_keys(Some(live_pass), subject_key);
    let (from, until) = match live_pass_basics(live_pass, at_us) {
        Ok(w) => w,
        Err(reason) => return Ok(Err(reason)),
    };
    let obj = live_pass.as_object().expect("checked by live_pass_basics");
    let Some(given) = vitals_key.filter(|k| !k.is_null()) else {
        return Ok(Err(
            "live_pass_unverified:no vitals service key supplied".into()
        ));
    };
    let Some((given, mldsa)) = crate::record_proof::pin_keys(given) else {
        return Ok(Err(
            "live_pass_unverified:vitals service key has an unusable ML-DSA key".into(),
        ));
    };
    let Some((key, key_did)) = key_from_json(&given) else {
        return Ok(Err(
            "live_pass_unverified:vitals service key is not an Ed25519 key".into(),
        ));
    };
    if let Some(why) = pass_problem(
        &unsigned_of(obj),
        &proofs_of(obj),
        &issuer_list(obj),
        (&key, mldsa.as_deref()),
        key_did.as_deref(),
        second,
        matches!(obj.get("proof"), Some(Value::Array(_))) && issuer_list(obj).len() == 1,
        at_us,
        skew,
    ) {
        return Ok(Err(why.into()));
    }
    if let Some(reason) = window_reason(from, until, at_us, skew) {
        return Ok(Err(reason.into()));
    }
    if !allow_self_issued && (self_issued(obj) || agent_keys.contains(&key)) {
        return Ok(Err("live_pass_self_issued".into()));
    }
    Ok(Ok(()))
}

/// At least `threshold` of the trusted vitals services signed the live pass (one
/// live pass with a proof set, or a list of copies of one live pass, each with
/// its own proofs). Errors for a caller mistake: a skew outside 0..120, a
/// vitals service map that cannot be read, a threshold outside 1..N.
///
/// Both signatures of each service count, and this has no place for the
/// ML-DSA keys that check the second: call [`verify_live_pass_quorum_with`].
pub fn verify_live_pass_quorum(
    live_pass: &Value,
    vitals_services: &[(String, Vec<u8>)],
    threshold: i64,
    at_us: i128,
    clock_skew_seconds: i64,
    subject_key: Option<&[u8]>,
) -> Result<core::result::Result<(), String>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); live_pass);
    verify_live_pass_quorum_with(
        live_pass,
        &no_mldsa_keys(vitals_services),
        SecondProof::Required,
        threshold,
        at_us,
        clock_skew_seconds,
        subject_key,
    )
}

fn no_mldsa_keys(vitals_services: &[(String, Vec<u8>)]) -> Vec<TrustedVitals> {
    vitals_services
        .iter()
        .map(|(did, key)| TrustedVitals {
            did: did.clone(),
            ed25519: key.clone(),
            mldsa: None,
        })
        .collect()
}

/// [`verify_live_pass_quorum`] with each service's ML-DSA key, and what is
/// asked of the second proof. When the services that signed with their
/// Ed25519 key would be enough, the refusal says what the second signature
/// lacks: `post_quantum_required` or `mldsa_key_missing`.
pub fn verify_live_pass_quorum_with(
    live_pass: &Value,
    vitals_services: &[TrustedVitals],
    second: SecondProof,
    threshold: i64,
    at_us: i128,
    clock_skew_seconds: i64,
    subject_key: Option<&[u8]>,
) -> Result<core::result::Result<(), String>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); live_pass);
    let skew = live_pass_skew(check_clock_skew(clock_skew_seconds)?);
    if threshold < 1 || threshold as usize > vitals_services.len() {
        return Err(bad(format!(
            "threshold must be a whole number from 1 to {}",
            vitals_services.len()
        )));
    }
    let copies: Vec<&Value> = match live_pass {
        Value::Object(_) => vec![live_pass],
        Value::Array(a) if !a.is_empty() => a.iter().collect(),
        _ => {
            return Ok(Err(
                "live_pass_malformed:not an object or a list of copies".into()
            ))
        }
    };
    if copies.len() > MAX_LIVE_PASS_PROOFS || !copies.iter().all(|c| c.is_object()) {
        return Ok(Err(
            "live_pass_malformed:copies must be 1 to 64 objects".into()
        ));
    }
    let base = copies[0];
    let (from, until) = match live_pass_basics(base, at_us) {
        Ok(w) => w,
        Err(reason) => return Ok(Err(reason)),
    };
    let base_obj = base.as_object().expect("checked above");
    let unsigned = unsigned_of(base_obj);
    let canonical = crate::jcs::canonicalize(&Value::Object(unsigned.clone()));
    for other in &copies[1..] {
        let other = unsigned_of(other.as_object().expect("checked above"));
        if crate::jcs::canonicalize(&Value::Object(other)) != canonical {
            return Ok(Err("live_pass_copies_differ".into()));
        }
    }
    if self_issued(base_obj) {
        return Ok(Err("live_pass_self_issued".into()));
    }
    let mut agent_keys = subject_keys(None, subject_key);
    agent_keys.extend(subject_keys(Some(base), None));
    let proofs: Vec<Value> = copies
        .iter()
        .flat_map(|c| proofs_of(c.as_object().expect("checked above")))
        .collect();
    if proofs.len() > MAX_LIVE_PASS_PROOFS {
        return Ok(Err("live_pass_malformed:too many proofs".into()));
    }
    let issuers = issuer_list(base_obj);
    // One service's pass, as a proof list: it carries the ML-DSA proof.
    let lone_set = issuers.len() == 1
        && copies.len() == 1
        && matches!(base_obj.get("proof"), Some(Value::Array(_)));
    let mut count = 0i64;
    let mut lacking: Vec<&'static str> = Vec::new();
    for service in vitals_services {
        if !issuers.iter().any(|i| i.as_str() == Some(&service.did)) {
            continue;
        }
        match pass_problem(
            &unsigned,
            &proofs,
            &issuers,
            (&service.ed25519, service.mldsa.as_deref()),
            Some(&service.did),
            second,
            lone_set,
            at_us,
            skew,
        ) {
            None if agent_keys.contains(&service.ed25519) => {
                return Ok(Err("live_pass_self_issued".into()));
            }
            None => count += 1,
            Some(SIGNATURE_INVALID) => {}
            Some(why) => lacking.push(why),
        }
    }
    if count < threshold {
        if let Some(why) = lacking.first() {
            if count + lacking.len() as i64 >= threshold {
                return Ok(Err((*why).into()));
            }
        }
        return Ok(Err(format!("live_pass_quorum_not_met:{count}<{threshold}")));
    }
    if let Some(reason) = window_reason(from, until, at_us, skew) {
        return Ok(Err(reason.into()));
    }
    Ok(Ok(()))
}

// ---------------------------------------------------------------------------
// The guard's freshness step
// ---------------------------------------------------------------------------

/// A refusal of the guard's freshness step: (reason, note for the log).
pub type Refusal = Option<(String, String)>;

fn note(text: &str) -> String {
    if text.chars().count() <= 120 {
        text.to_string()
    } else {
        format!("{}...", text.chars().take(117).collect::<String>())
    }
}

fn refuse(reason: &str, note_text: impl Into<String>) -> Refusal {
    Some((reason.to_string(), note_text.into()))
}

/// The session part of the guard's freshness step
/// (`vouch.guard._freshness._session_refusal`). `live_pass` is None when the
/// call came with none. `vitals` are the trusted vitals services' keys;
/// `issuer_key` is the key the caller's credential verified under.
#[allow(clippy::too_many_arguments)]
pub fn session_refusal(
    require_session: bool,
    trust_threshold: f64,
    live_pass: Option<&Value>,
    issuer: &str,
    issuer_key: Option<&[u8]>,
    vitals_services: &[(String, Vec<u8>)],
    quorum: i64,
    at_us: i128,
    clock_skew_seconds: i64,
) -> Refusal {
    crate::nesting::deep_guard!(refuse(REASON_NO_SESSION, crate::nesting::TOO_DEEP); live_pass);
    session_refusal_with(
        require_session,
        trust_threshold,
        live_pass,
        issuer,
        issuer_key,
        &no_mldsa_keys(vitals_services),
        SecondProof::Required,
        quorum,
        at_us,
        clock_skew_seconds,
    )
}

/// The words of a refusal for the guard's log: what a missing second
/// signature or key asks of the operator, with both ways to fix it.
fn second_signature_words(why: &str, vitals: &str) -> Option<String> {
    let vitals = crate::record_proof::shown(vitals);
    match why {
        MLDSA_KEY_MISSING => Some(format!(
            "{why}: this guard has no ML-DSA key for the vitals service {vitals}, so it cannot \
             check the second signature of its live passes. Add \"mldsa\": \"u...\" to its entry \
             in trust.keys (the service prints the key with vouch whoami --mldsa-key), or set \
             credential.requirePostQuantum to false"
        )),
        POST_QUANTUM_REQUIRED => Some(format!(
            "{why}: the live pass from {vitals} has one signature and needs two. Update the \
             vitals service, or set credential.requirePostQuantum to false on this side"
        )),
        _ => None,
    }
}

/// [`session_refusal`] with each service's ML-DSA key, and what is asked of
/// the second proof.
#[allow(clippy::too_many_arguments)]
pub fn session_refusal_with(
    require_session: bool,
    trust_threshold: f64,
    live_pass: Option<&Value>,
    issuer: &str,
    issuer_key: Option<&[u8]>,
    vitals_services: &[TrustedVitals],
    second: SecondProof,
    quorum: i64,
    at_us: i128,
    clock_skew_seconds: i64,
) -> Refusal {
    crate::nesting::deep_guard!(refuse(REASON_NO_SESSION, crate::nesting::TOO_DEEP); live_pass);
    let Some(live_pass) = live_pass else {
        return if require_session {
            refuse(REASON_NO_SESSION, "live_pass_missing")
        } else {
            None
        };
    };
    if vitals_services.is_empty() {
        return refuse(
            REASON_NO_SESSION,
            "live_pass_unverified:no vitals service key supplied",
        );
    }
    let one = match live_pass {
        Value::Array(a) if !a.is_empty() => &a[0],
        v => v,
    };
    let verdict = if vitals_services.len() == 1 && quorum <= 1 && !live_pass.is_array() {
        let service = &vitals_services[0];
        verify_live_pass_with(
            live_pass,
            Some(&service.pin()),
            second,
            at_us,
            clock_skew_seconds,
            false,
            issuer_key,
        )
        .map(|r| {
            r.and_then(|()| {
                let issuers = live_pass.as_object().map(issuer_ids).unwrap_or_default();
                if issuers.contains(&service.did) {
                    Ok(())
                } else {
                    Err("live_pass_signature_invalid".to_string())
                }
            })
        })
    } else {
        verify_live_pass_quorum_with(
            live_pass,
            vitals_services,
            second,
            quorum,
            at_us,
            clock_skew_seconds,
            issuer_key,
        )
    };
    match verdict {
        Err(_) => return refuse(REASON_NO_SESSION, "live_pass_malformed:ValueError"),
        Ok(Err(why)) => {
            let named = one.as_object().map(issuer_ids).unwrap_or_default();
            // The service whose key is missing, not one that has its key.
            let lacks = vitals_services
                .iter()
                .find(|v| named.contains(&v.did) && v.mldsa.is_none())
                .or_else(|| vitals_services.iter().find(|v| named.contains(&v.did)));
            let words = lacks.and_then(|v| second_signature_words(&why, &v.did));
            return refuse(REASON_NO_SESSION, words.unwrap_or_else(|| note(&why)));
        }
        Ok(Ok(())) => {}
    }
    subject_and_trust(one, issuer, trust_threshold, at_us)
}

/// The pass names the caller, and its trust is above the threshold.
fn subject_and_trust(one: &Value, issuer: &str, trust_threshold: f64, at_us: i128) -> Refusal {
    let subject = subject_id(one).filter(|s| !s.is_empty());
    let Some(subject) = subject else {
        return refuse(REASON_NO_SESSION, "live_pass_subject_missing");
    };
    if subject != issuer {
        return refuse(REASON_NO_SESSION, "live_pass_subject_mismatch");
    }
    match evaluate_trust(one, trust_threshold, at_us) {
        Err(_) => refuse(REASON_NO_SESSION, "live_pass_malformed:TrustEntropyError"),
        Ok(e) if !e.passed => refuse(
            REASON_LOW_TRUST,
            format!(
                "trust_below_threshold:{:.4}<{}",
                e.trust,
                py_repr_float(trust_threshold)
            ),
        ),
        Ok(_) => None,
    }
}

// ---------------------------------------------------------------------------
// The job pass
// ---------------------------------------------------------------------------

/// What a call under a card counted at a vitals service is checked against.
pub(crate) struct JobPassCheck<'a> {
    /// The card's vitals service (`countedAt.vitals`).
    pub vitals: &'a str,
    /// Its Ed25519 key: the guard's pin, or the did:key's own. None when the
    /// guard has no key for it, or revoked it.
    pub vitals_key: Option<Vec<u8>>,
    /// Its ML-DSA key, from the guard's pin.
    pub vitals_mldsa: Option<Vec<u8>>,
    /// What is asked of the pass's and the session proof's second signature.
    pub second: SecondProof,
    /// The digest of the card the call works under.
    pub card_digest: &'a str,
    /// When the card ends, in Unix seconds, when known.
    pub card_until_s: Option<i64>,
    /// The session proof that came beside the call.
    pub session_proof: Option<&'a Value>,
    /// The signed call credential, its proofs included.
    pub call: Option<&'a Value>,
}

/// A job refusal of the session step: (code, detail).
pub(crate) type JobRefusal = Option<(&'static str, String)>;

fn job_refuse(code: &'static str, detail: impl Into<String>) -> JobRefusal {
    Some((code, detail.into()))
}

fn seconds_of(live_pass: &Value, name: &str) -> Option<i64> {
    let text = live_pass.get(name).and_then(Value::as_str)?;
    parse_protocol_time_ns(text)
        .ok()
        .map(|ns| ns.div_euclid(1_000_000_000) as i64)
}

/// Why the live pass is not a job pass this call may use, or None. In order:
/// a pass is there; it names the card's vitals alone; it lasts at most 30
/// seconds, ends by the card's end, and its time is within 5 seconds of the
/// guard's clock whatever the guard's own skew setting; the vitals signed it;
/// it is for this card; it names a session key; and the session proof by that
/// key holds for this call.
pub(crate) fn job_pass_refusal(
    live_pass: Option<&Value>,
    job: &JobPassCheck,
    issuer_key: Option<&[u8]>,
    at_us: i128,
) -> JobRefusal {
    use crate::job::{
        CODE_PASS_MISSING, CODE_PASS_STALE, CODE_PASS_WRONG_VITALS, CODE_PROOF_INVALID,
        CODE_PROOF_MISSING, JOB_PASS_SECONDS, JOB_SKEW_SECONDS,
    };
    let Some(live_pass) = live_pass else {
        return job_refuse(
            CODE_PASS_MISSING,
            format!("the call came with no job pass from {}", job.vitals),
        );
    };
    let Some(obj) = live_pass.as_object() else {
        return job_refuse(
            CODE_PASS_WRONG_VITALS,
            "a job pass is one pass from the card's vitals, never a set of copies",
        );
    };
    if issuer_ids(obj) != [job.vitals] {
        return job_refuse(
            CODE_PASS_WRONG_VITALS,
            format!(
                "the pass is not from the card's vitals {} alone",
                job.vitals
            ),
        );
    }
    // The times first: a job pass lasts at most 30 seconds, ends by the
    // card's end, and is within 5 seconds of this clock, whatever the
    // guard's own skew setting.
    let (Some(from), Some(until)) = (
        seconds_of(live_pass, "validFrom"),
        seconds_of(live_pass, "validUntil"),
    ) else {
        return job_refuse(CODE_PASS_STALE, "a job pass names when it starts and ends");
    };
    if until - from > JOB_PASS_SECONDS {
        return job_refuse(CODE_PASS_STALE, "a job pass lasts at most 30 seconds");
    }
    if job.card_until_s.is_some_and(|end| until > end) {
        return job_refuse(CODE_PASS_STALE, "the pass runs past the end of the card");
    }
    let now = at_us.div_euclid(1_000_000) as i64;
    if from - now > JOB_SKEW_SECONDS {
        return job_refuse(CODE_PASS_STALE, "the pass starts in the future");
    }
    if now - from > JOB_PASS_SECONDS {
        return job_refuse(CODE_PASS_STALE, "the pass is more than 30 seconds old");
    }
    let Some(key) = job.vitals_key.clone() else {
        return job_refuse(
            CODE_PASS_WRONG_VITALS,
            format!(
                "this guard has no key it trusts for the card's vitals {}",
                job.vitals
            ),
        );
    };
    let service = TrustedVitals {
        did: job.vitals.into(),
        ed25519: key,
        mldsa: job.vitals_mldsa.clone(),
    };
    match verify_live_pass_with(
        live_pass,
        Some(&service.pin()),
        job.second,
        at_us,
        JOB_SKEW_SECONDS,
        false,
        issuer_key,
    ) {
        Err(_) => return job_refuse(CODE_PASS_MISSING, "the job pass cannot be read"),
        Ok(Err(why)) if why == "live_pass_expired" || why == "live_pass_not_yet_valid" => {
            return job_refuse(CODE_PASS_STALE, note(&why))
        }
        Ok(Err(why)) if why.starts_with("live_pass_malformed") => {
            return job_refuse(CODE_PASS_MISSING, note(&why))
        }
        Ok(Err(why)) => {
            let words = second_signature_words(&why, job.vitals);
            return job_refuse(CODE_PASS_WRONG_VITALS, words.unwrap_or_else(|| note(&why)));
        }
        Ok(Ok(())) => {}
    }
    let subject = obj.get("credentialSubject");
    let member = |name: &str| subject.and_then(|s| s.get(name)).and_then(Value::as_str);
    if member("job") != Some(job.card_digest) {
        return job_refuse(
            CODE_PASS_MISSING,
            "the pass is not a job pass for this card",
        );
    }
    let Some(session_key) = member("sessionKey") else {
        return job_refuse(CODE_PASS_MISSING, "the pass names no session key");
    };
    let Some(proof) = job.session_proof else {
        return job_refuse(
            CODE_PROOF_MISSING,
            "the call came with no proof by the session key its pass names",
        );
    };
    let Some(call) = job.call else {
        return job_refuse(
            CODE_PROOF_INVALID,
            "there is no signed call for the session proof",
        );
    };
    if let Some(why) = crate::session_proof::problem_with(
        proof,
        call,
        session_key,
        member("sessionMldsaKey"),
        job.second,
        now,
    ) {
        return job_refuse(CODE_PROOF_INVALID, why);
    }
    // The proof must be made while its pass held: a time before or after
    // the pass is one the agent wrote, and is never taken.
    let at = |text: Option<&str>| {
        text.and_then(|t| crate::time::parse_protocol_time_ns(t).ok())
            .map(|ns| (ns / 1_000_000_000) as i64)
    };
    // Both proofs name one time (session_proof checks that).
    let first = crate::record_proof::proofs_in(proof).first();
    let made = at(first.and_then(|p| p.get("created")).and_then(Value::as_str));
    let from = at(obj.get("validFrom").and_then(Value::as_str));
    let until = at(obj.get("validUntil").and_then(Value::as_str));
    match (made, from, until) {
        (Some(made), Some(from), Some(until))
            if made >= from - JOB_SKEW_SECONDS && made <= until + JOB_SKEW_SECONDS =>
        {
            None
        }
        _ => job_refuse(
            CODE_PROOF_INVALID,
            "the session proof was not made while its job pass held",
        ),
    }
}

/// The issuer DIDs of a live pass: strings, or the `id` of issuer objects.
fn issuer_ids(live_pass: &Map<String, Value>) -> Vec<String> {
    issuer_list(live_pass)
        .iter()
        .filter_map(|i| match i {
            Value::String(s) => Some(s.clone()),
            Value::Object(o) => o.get("id").and_then(Value::as_str).map(String::from),
            _ => None,
        })
        .collect()
}

/// What the host's authority source said about the caller (the reference's
/// `AuthorityFacts`), as JSON.
#[derive(Debug, Clone, Default)]
pub struct AuthorityFacts {
    pub last_seen_epoch: Option<Value>,
    pub current_status: Option<String>,
    pub live_cosign_ok: Option<bool>,
    pub state: Option<Value>,
    pub trusted_authorities: Option<Value>,
    pub live_pass_epoch: Option<Value>,
    pub equivocations: Option<Value>,
    pub equivocation_keys: BTreeMap<String, Value>,
}

fn equivocated(
    proofs: &Value,
    caller: &str,
    caller_key: Option<&[u8]>,
    chain: &[(String, String)],
    keys: &BTreeMap<String, Value>,
) -> Option<&'static str> {
    let key_of = |did: &str| keys.get(did).and_then(key_from_json).map(|(k, _)| k);
    let mut dids: Vec<(String, Option<Vec<u8>>)> = vec![(
        caller.to_string(),
        caller_key.map(<[u8]>::to_vec).or_else(|| key_of(caller)),
    )];
    for (issuer, subject) in chain {
        for did in [issuer, subject] {
            if !dids.iter().any(|(known, _)| known == did) {
                dids.push((did.clone(), key_of(did)));
            }
        }
    }
    let items: Vec<Value> = match proofs {
        Value::Array(a) => a.clone(),
        other => vec![other.clone()],
    };
    let named: Vec<&str> = items
        .iter()
        .filter_map(|p| p.get("agent").and_then(Value::as_str))
        .collect();
    let mut unknown = false;
    for (did, key) in dids {
        let key = key.or_else(|| {
            did.starts_with("did:key:")
                .then(|| authority_state::did_key_ed25519(&did))
                .flatten()
        });
        let Some(key) = key else {
            unknown = unknown || named.contains(&did.as_str());
            continue;
        };
        if crate::lineage::proof_applies_to(&items, &did, &key).is_some() {
            return Some("agent_equivocated");
        }
    }
    unknown.then_some("equivocation_key_unknown")
}

/// An attached AuthorityState as an object; it may come as its JSON text.
fn state_object(state: &Value) -> Option<Value> {
    match state {
        Value::String(text) => authority_state::parse_authority_state_text(text).ok(),
        v => Some(v.clone()),
    }
    .filter(Value::is_object)
}

/// The AuthorityState attached to a call, checked against the trusted
/// authorities and the live pass: Err(reason) or (epoch, status).
fn attached_authority(
    state: Option<&Value>,
    trusted: Option<&Value>,
    live_pass: Option<&Value>,
    caller: &str,
    second: SecondProof,
    now: &str,
    skew: i64,
) -> Result<core::result::Result<(i64, String), &'static str>> {
    let keys = match trusted {
        Some(t) if !t.is_null() => authority_state::trusted_authority_pins_from_json(t)?,
        _ => BTreeMap::new(),
    };
    let Some(parsed) = state.and_then(state_object) else {
        return Ok(Err(authority_state::AUTHORITY_STATE_MISSING));
    };
    if keys.is_empty() {
        return Ok(Err(authority_state::AUTHORITY_ISSUER_UNTRUSTED));
    }
    Ok(authority_state::check_attached_authority_state_with(
        Some(&parsed),
        &keys,
        live_pass,
        Some(caller),
        second,
        now,
        skew,
    )?
    .map(|p| (p.authority_epoch, p.status)))
}

/// The authority part of the guard's freshness step
/// (`vouch.guard._freshness._authority_refusal`), after the host asked its
/// authority source. `live_pass` is the call's live pass (the first copy of a
/// list); `chain` is the verified passport's delegation links (issuer,
/// subject). What an authority on the server's own `revoked` list signed, or
/// a live pass took from it, refuses the call on a tier that asks for an
/// authority. On another tier a state it signed counts as nothing.
#[allow(clippy::too_many_arguments)]
pub fn authority_refusal(
    tier: &str,
    rule: FreshnessRule,
    live_pass: Option<&Value>,
    issuer: &str,
    issuer_key: Option<&[u8]>,
    chain: &[(String, String)],
    facts: &AuthorityFacts,
    revoked: Option<&RevokedList>,
    now: &str,
    clock_skew_seconds: i64,
) -> Result<Refusal> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); live_pass, facts);
    authority_refusal_with(
        tier,
        rule,
        live_pass,
        issuer,
        issuer_key,
        chain,
        facts,
        SecondProof::Required,
        revoked,
        now,
        clock_skew_seconds,
    )
}

/// [`authority_refusal`] with what is asked of the state's ML-DSA proof.
#[allow(clippy::too_many_arguments)]
pub fn authority_refusal_with(
    tier: &str,
    rule: FreshnessRule,
    live_pass: Option<&Value>,
    issuer: &str,
    issuer_key: Option<&[u8]>,
    chain: &[(String, String)],
    facts: &AuthorityFacts,
    second: SecondProof,
    revoked: Option<&RevokedList>,
    now: &str,
    clock_skew_seconds: i64,
) -> Result<Refusal> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); live_pass, facts);
    if let Some(proofs) = facts.equivocations.as_ref().filter(|p| truthy(p)) {
        if let Some(problem) =
            equivocated(proofs, issuer, issuer_key, chain, &facts.equivocation_keys)
        {
            return Ok(refuse(REASON_AUTHORITY, problem));
        }
    }
    let state = facts.state.as_ref().filter(|s| !s.is_null());
    let asks = rule.enforce_epoch || rule.require_live_cosign;
    if !asks && state.is_none() {
        return Ok(None);
    }
    if let Some(list) = revoked {
        let stated = state
            .and_then(state_object)
            .and_then(|s| authority_state::authority_issuer(&s).map(String::from));
        let stated = stated.is_some_and(|did| list.names(&did));
        if !asks && stated {
            return Ok(None); // as if it said nothing
        }
        let vouched = live_pass.and_then(authority_state::live_pass_authority);
        if asks && (stated || vouched.is_some_and(|v| list.names(&v.issuer))) {
            return Ok(refuse(REASON_AUTHORITY, AUTHORITY_REVOKED));
        }
    }
    let mut last_seen: Option<i64> = None;
    if let Some(v) = facts.last_seen_epoch.as_ref().filter(|v| !v.is_null()) {
        if !is_epoch(v) {
            return Ok(refuse(
                REASON_AUTHORITY,
                "the last seen epoch is not a whole number",
            ));
        }
        last_seen = v.as_i64();
    }
    let mut status = facts.current_status.clone();
    let live_pass_epoch: Option<i64>;
    let trusted = facts.trusted_authorities.as_ref().filter(|t| !t.is_null());
    if trusted.is_some() || state.is_some() {
        match attached_authority(
            state,
            trusted,
            live_pass,
            issuer,
            second,
            now,
            clock_skew_seconds,
        )? {
            Err(problem) => {
                if tier != authority_state::CONSEQUENCE_ROUTINE || state.is_some() {
                    return Ok(refuse(REASON_AUTHORITY, problem));
                }
                return Ok(None);
            }
            Ok((epoch, stated_status)) => {
                live_pass_epoch = Some(epoch);
                if last_seen.is_none() {
                    last_seen = Some(epoch);
                }
                if status.as_deref().is_none_or(str::is_empty) {
                    status = Some(stated_status);
                }
            }
        }
    } else {
        match facts.live_pass_epoch.as_ref().filter(|v| !v.is_null()) {
            Some(v) if !is_epoch(v) => {
                let seen = last_seen.map_or("?".to_string(), |s| s.to_string());
                return Ok(refuse(
                    REASON_AUTHORITY,
                    format!("authority_epoch_unknown:live_pass=?,seen={seen}"),
                ));
            }
            Some(v) => live_pass_epoch = v.as_i64(),
            None => {
                live_pass_epoch = live_pass
                    .filter(|v| v.is_object())
                    .and_then(authority_state::live_pass_authority)
                    .map(|r| r.epoch);
            }
        }
    }
    if !asks {
        return Ok(None);
    }
    let mut policy = BTreeMap::new();
    policy.insert(tier.to_string(), rule);
    let verdict = authority_state::evaluate_authority_freshness_with(
        tier,
        live_pass_epoch,
        last_seen,
        status.as_deref(),
        facts.live_cosign_ok,
        &policy,
    )?;
    if verdict.allow {
        Ok(None)
    } else {
        Ok(refuse(REASON_AUTHORITY, note(&verdict.reason)))
    }
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        Value::String(s) => !s.is_empty(),
        Value::Number(n) => n.as_f64() != Some(0.0),
    }
}

// ---------------------------------------------------------------------------
// JSON in, JSON out (for the bindings)
// ---------------------------------------------------------------------------

fn now_us(obj: &Map<String, Value>) -> Result<(String, i128)> {
    let now = obj
        .get("now")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("now must be a protocol time"))?;
    Ok((now.to_string(), micros_of(now)?))
}

/// A member that must be a JSON boolean when present.
fn strict_bool(obj: &Map<String, Value>, name: &str) -> Result<Option<bool>> {
    match obj.get(name) {
        None => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(bad(format!("{name} must be true or false"))),
    }
}

/// A member that must be a finite JSON number when present.
fn strict_number(obj: &Map<String, Value>, name: &str) -> Result<Option<f64>> {
    match obj.get(name) {
        None => Ok(None),
        Some(Value::Number(n)) => match n.as_f64() {
            Some(x) if x.is_finite() => Ok(Some(x)),
            _ => Err(bad(format!("{name} must be a finite number"))),
        },
        Some(_) => Err(bad(format!("{name} must be a finite number"))),
    }
}

/// A member that must be a JSON whole number (no fraction, so 2.0 is
/// refused) when present.
fn strict_whole(obj: &Map<String, Value>, name: &str) -> Result<Option<i64>> {
    match obj.get(name) {
        None => Ok(None),
        Some(v) => v
            .as_i64()
            .map(Some)
            .ok_or_else(|| bad(format!("{name} must be a whole number"))),
    }
}

fn skew_of(obj: &Map<String, Value>) -> Result<i64> {
    match obj.get("clockSkewSeconds") {
        None => Ok(30),
        Some(v) => crate::time::clock_skew_from_json(v),
    }
}

fn opt_key(obj: &Map<String, Value>, name: &str) -> Result<Option<Vec<u8>>> {
    match obj.get(name).filter(|v| !v.is_null()) {
        None => Ok(None),
        Some(v) => key_from_json(v)
            .map(|(k, _)| Some(k))
            .ok_or_else(|| bad(format!("{name} is not an Ed25519 key"))),
    }
}

fn refusal_json(r: Refusal) -> Value {
    match r {
        None => json!({ "refusal": null }),
        Some((reason, note)) => match live_pass_detail(&reason, &note) {
            Some(detail) => {
                json!({ "refusal": { "reason": reason, "detail": detail, "note": note } })
            }
            None => json!({ "refusal": { "reason": reason, "note": note } }),
        },
    }
}

/// Details under "no live session", shown to the caller.
pub const DETAIL_PASS_MISSING: &str = "no live pass came with the call";
pub const DETAIL_PASS_EXPIRED: &str = "the live pass has expired";
pub const DETAIL_PASS_NOT_YET: &str = "the live pass is not valid yet";
pub const DETAIL_PASS_OTHER: &str = "the live pass is not for this identity";
pub const DETAIL_PASS_FAILED: &str = "the live pass did not verify";

/// The detail the caller is told for a "no live session" refusal with this
/// note, or None for any other reason.
///
/// A live pass is a public document the caller sent itself, so naming which
/// of its public facts failed tells the caller nothing it could not read off
/// the pass: that none came, that its window is over or not begun, or that it
/// names someone else. Every failure of its signatures (a bad signature, an
/// untrusted or revoked vitals service, too few signers, self-issued, copies
/// that differ, unreadable) is one sentence, "did not verify", so a caller
/// cannot probe which vitals keys this guard trusts, how many it needs, or
/// which one it refused. The note with the exact cause stays in the guard's
/// own log.
pub fn live_pass_detail(reason: &str, note: &str) -> Option<&'static str> {
    if reason != REASON_NO_SESSION {
        return None;
    }
    let code = note.split(':').next().unwrap_or_default();
    Some(match code {
        "live_pass_missing" => DETAIL_PASS_MISSING,
        "live_pass_expired" => DETAIL_PASS_EXPIRED,
        "live_pass_not_yet_valid" => DETAIL_PASS_NOT_YET,
        "live_pass_subject_mismatch" | "live_pass_subject_missing" => DETAIL_PASS_OTHER,
        _ => DETAIL_PASS_FAILED,
    })
}

/// [`session_refusal`] as JSON: `{"requireSession", "trustThreshold",
/// "livePass", "issuer", "issuerKey", "vitals services" ({DID: key} or a list of
/// did:keys), "revokedList" (the text of the server's own
/// [`crate::revoked_list`]: a vitals service it names does not count), "quorum",
/// "now", "clockSkewSeconds", "requirePostQuantum" (true when absent)}` to
/// `{"refusal": null or {"reason", "note"}}`. A key may be `{"ed25519",
/// "mldsa"}`: the ML-DSA key checks the second signature.
///
/// For a call under a card counted at a vitals service the request also
/// holds `"job": {vitals, cardDigest, cardUntil?}` (what `job.passContext`
/// says), the `"sessionProof"` that came beside the call, and the signed
/// `"call"` credential. Then the live pass must be that card's job pass
/// ([`job_pass_refusal`]), whatever `requireSession` says, and a refusal
/// carries the job `code` and its `detail` too.
pub fn session_refusal_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let obj = request
        .as_object()
        .ok_or_else(|| bad("the request must be a JSON object"))?;
    let (_, at) = now_us(obj)?;
    let skew = skew_of(obj)?;
    let vitals_services = match obj.get("vitals").filter(|v| !v.is_null()) {
        None => Vec::new(),
        Some(Value::Object(m)) if m.is_empty() => Vec::new(),
        Some(Value::Array(a)) if a.is_empty() => Vec::new(),
        Some(v) => trusted_vitals(v)?,
    };
    let second = SecondProof::from_json(obj.get("requirePostQuantum"))?;
    // With vitals services named, the threshold and the quorum decide whether a
    // live pass counts, so each must be given; a wrong type is never read as
    // a default.
    let required = |name: &str| bad(format!("{name} is required when vitals services are named"));
    let threshold = match strict_number(obj, "trustThreshold")? {
        Some(t) => t,
        None if vitals_services.is_empty() => 0.0,
        None => return Err(required("trustThreshold")),
    };
    let quorum = match strict_whole(obj, "quorum")? {
        Some(q) if q >= 1 => q,
        Some(_) => return Err(bad("quorum must be a whole number of at least 1")),
        None if vitals_services.is_empty() => 1,
        None => return Err(required("quorum")),
    };
    let revoked = RevokedList::of_request(obj.get("revokedList")).map_err(bad)?;
    let vitals_services: Vec<_> = vitals_services
        .into_iter()
        .filter(|v| !revoked.as_ref().is_some_and(|list| list.names(&v.did)))
        .collect();
    let require_session = strict_bool(obj, "requireSession")?.unwrap_or(false);
    let issuer = obj.get("issuer").and_then(Value::as_str).unwrap_or("");
    let live_pass = obj.get("livePass").filter(|v| !v.is_null());
    if let Some(job) = obj.get("job").filter(|v| !v.is_null()) {
        let job = crate::rule_request::object(job, &["vitals", "cardDigest", "cardUntil"])
            .map_err(|_| bad("job must be {vitals, cardDigest, cardUntil?}"))?;
        let text = |name: &str| {
            job.get(name)
                .and_then(Value::as_str)
                .filter(|t| !t.is_empty())
                .ok_or_else(|| bad(format!("job.{name} must be text")))
        };
        let vitals = text("vitals")?;
        let card_digest = text("cardDigest")?;
        let card_until_s = match job.get("cardUntil").filter(|v| !v.is_null()) {
            None => None,
            Some(v) => Some(
                v.as_str()
                    .and_then(|t| parse_protocol_time_ns(t).ok())
                    .map(|ns| ns.div_euclid(1_000_000_000) as i64)
                    .ok_or_else(|| bad("job.cardUntil must be a protocol time"))?,
            ),
        };
        // The card's vitals: the guard's own pin for it, or the did:key's key.
        // A vitals the server revoked has no key.
        let pinned = match obj.get("vitals") {
            Some(Value::Object(m)) => m.get(vitals).filter(|k| !k.is_null()).cloned(),
            _ => None,
        };
        let (pinned, vitals_mldsa) = match &pinned {
            Some(pin) => crate::record_proof::pin_keys(pin)
                .ok_or_else(|| bad(format!("the ML-DSA key for {vitals} is not a Multikey")))?,
            None => (Value::Null, None),
        };
        let vitals_key = match &pinned {
            Value::Null if vitals.starts_with("did:key:") => {
                authority_state::did_key_ed25519(vitals)
            }
            Value::Null => None,
            k => Some(
                key_from_json(k)
                    .map(|(k, _)| k)
                    .ok_or_else(|| bad(format!("the key for {vitals} is not an Ed25519 key")))?,
            ),
        }
        .filter(|_| !revoked.as_ref().is_some_and(|list| list.names(vitals)));
        let check = JobPassCheck {
            vitals,
            vitals_key,
            vitals_mldsa,
            second,
            card_digest,
            card_until_s,
            session_proof: obj.get("sessionProof").filter(|v| !v.is_null()),
            call: obj.get("call").filter(|v| !v.is_null()),
        };
        let issuer_key = opt_key(obj, "issuerKey")?;
        if let Some((code, detail)) = job_pass_refusal(live_pass, &check, issuer_key.as_deref(), at)
        {
            return Ok(json!({"refusal": {
                "reason": crate::job::reason_for(code),
                "note": detail,
                "code": code,
                "detail": detail,
            }}));
        }
        let one = live_pass.expect("a job pass was checked");
        return Ok(refusal_json(subject_and_trust(one, issuer, threshold, at)));
    }
    Ok(refusal_json(session_refusal_with(
        require_session,
        threshold,
        live_pass,
        issuer,
        opt_key(obj, "issuerKey")?.as_deref(),
        &vitals_services,
        second,
        quorum,
        at,
        skew,
    )))
}

/// [`authority_refusal`] as JSON: `{"tier", "enforceEpoch",
/// "requireLiveCosign", "livePass", "issuer", "issuerKey", "chain" ([{issuer,
/// subject}]), "facts" ({lastSeenEpoch, currentStatus, liveCosignOk, state,
/// trustedAuthorities, livePassEpoch, equivocations, equivocationKeys}),
/// "revokedList" (as for [`session_refusal_json`]: an authority it names does
/// not count), "now", "clockSkewSeconds"}` to `{"refusal"}`.
pub fn authority_refusal_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let obj = request
        .as_object()
        .ok_or_else(|| bad("the request must be a JSON object"))?;
    let (now, _) = now_us(obj)?;
    let skew = skew_of(obj)?;
    let rule = FreshnessRule {
        enforce_epoch: strict_bool(obj, "enforceEpoch")?.unwrap_or(false),
        require_live_cosign: strict_bool(obj, "requireLiveCosign")?.unwrap_or(false),
    };
    let chain: Vec<(String, String)> = obj
        .get("chain")
        .and_then(Value::as_array)
        .map(|links| {
            links
                .iter()
                .map(|l| {
                    let text = |k: &str| l.get(k).and_then(Value::as_str).unwrap_or("").to_string();
                    (text("issuer"), text("subject"))
                })
                .collect()
        })
        .unwrap_or_default();
    let f = obj.get("facts").and_then(Value::as_object);
    let member = |k: &str| f.and_then(|m| m.get(k)).filter(|v| !v.is_null()).cloned();
    let facts = AuthorityFacts {
        last_seen_epoch: member("lastSeenEpoch"),
        current_status: member("currentStatus").and_then(|v| v.as_str().map(String::from)),
        live_cosign_ok: member("liveCosignOk").and_then(|v| v.as_bool()),
        state: member("state"),
        trusted_authorities: member("trustedAuthorities"),
        live_pass_epoch: member("livePassEpoch"),
        equivocations: member("equivocations"),
        equivocation_keys: member("equivocationKeys")
            .and_then(|v| v.as_object().cloned())
            .map(|m| m.into_iter().collect())
            .unwrap_or_default(),
    };
    let live_pass = obj
        .get("livePass")
        .filter(|v| !v.is_null())
        .map(|v| match v {
            Value::Array(a) if !a.is_empty() => &a[0],
            v => v,
        });
    let tier = obj.get("tier").and_then(Value::as_str).unwrap_or("");
    let issuer = obj.get("issuer").and_then(Value::as_str).unwrap_or("");
    let revoked = RevokedList::of_request(obj.get("revokedList")).map_err(bad)?;
    Ok(refusal_json(authority_refusal_with(
        tier,
        rule,
        live_pass,
        issuer,
        opt_key(obj, "issuerKey")?.as_deref(),
        &chain,
        &facts,
        SecondProof::from_json(f.and_then(|m| m.get("requirePostQuantum")))?,
        revoked.as_ref(),
        &now,
        skew,
    )?))
}

/// A live pass on its own, for any verifier: `{"livePass", "vitals" ({DID:
/// key}, a list of did:keys, or one service's key), "threshold" (default 1), "subjectKey",
/// "now", "clockSkewSeconds", "allowSelfIssued", "requirePostQuantum" (true
/// when absent)}` to `{"ok", "reason"}`. A key may be `{"ed25519", "mldsa"}`.
/// With one vitals service, a threshold of 1 and a single live pass, the live pass's
/// one proof is checked (`verify_live_pass`); otherwise M of N.
pub fn verify_live_pass_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let obj = request
        .as_object()
        .ok_or_else(|| bad("the request must be a JSON object"))?;
    let (_, at) = now_us(obj)?;
    let skew = skew_of(obj)?;
    let live_pass = obj.get("livePass").cloned().unwrap_or(Value::Null);
    let subject = opt_key(obj, "subjectKey")?;
    let vitals_value = obj.get("vitals").cloned().unwrap_or(Value::Null);
    let threshold = strict_whole(obj, "threshold")?.unwrap_or(1);
    let allow_self_issued = strict_bool(obj, "allowSelfIssued")?.unwrap_or(false);
    let single = match &vitals_value {
        Value::String(_) => Some(vitals_value.clone()),
        // One service's two keys, and not a map of services by their DIDs.
        Value::Object(keys) if keys.contains_key("ed25519") => Some(vitals_value.clone()),
        _ => None,
    };
    let second = SecondProof::from_json(obj.get("requirePostQuantum"))?;
    let verdict = if let Some(key) = single {
        verify_live_pass_with(
            &live_pass,
            Some(&key),
            second,
            at,
            skew,
            allow_self_issued,
            subject.as_deref(),
        )?
    } else {
        let vitals_services = trusted_vitals(&vitals_value)?;
        verify_live_pass_quorum_with(
            &live_pass,
            &vitals_services,
            second,
            threshold,
            at,
            skew,
            subject.as_deref(),
        )?
    };
    Ok(match verdict {
        Ok(()) => json!({"ok": true, "reason": "live_pass_ok"}),
        Err(reason) => json!({"ok": false, "reason": reason}),
    })
}

/// [`evaluate_trust`] as JSON: `{"livePass", "threshold", "now"}` to
/// `{"trust", "threshold", "passed", "elapsedSeconds", "initialTrust",
/// "decayLambda"}`. Errors with the reference's `TrustEntropyError` text.
pub fn evaluate_trust_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let obj = request
        .as_object()
        .ok_or_else(|| bad("the request must be a JSON object"))?;
    let (_, at) = now_us(obj)?;
    let live_pass = obj.get("livePass").cloned().unwrap_or(Value::Null);
    let threshold = strict_number(obj, "threshold")?.ok_or_else(|| bad("threshold is required"))?;
    let e = evaluate_trust(&live_pass, threshold, at)?;
    Ok(json!({
        "trust": e.trust,
        "threshold": e.threshold,
        "passed": e.passed,
        "elapsedSeconds": e.elapsed_seconds,
        "initialTrust": e.initial_trust,
        "decayLambda": e.decay_lambda,
    }))
}

// What the no_std depth guard checks in the JSON these types carry.
crate::nesting::nested_fields!(AuthorityFacts; last_seen_epoch, state, trusted_authorities, live_pass_epoch, equivocations, equivocation_keys);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data_integrity::BuildProofOptions;
    use crate::pq::{MlDsaKeyPair, MlDsaLevel};

    // The live passes of these tests carry the Ed25519 proof alone, unless a
    // test says both.
    fn verify_live_pass(
        live_pass: &Value,
        key: Option<&Value>,
        at_us: i128,
        skew: i64,
        allow_self_issued: bool,
        subject_key: Option<&[u8]>,
    ) -> Result<core::result::Result<(), String>> {
        let one = SecondProof::Skipped;
        verify_live_pass_with(
            live_pass,
            key,
            one,
            at_us,
            skew,
            allow_self_issued,
            subject_key,
        )
    }

    fn verify_live_pass_quorum(
        live_pass: &Value,
        vitals: &[(String, Vec<u8>)],
        threshold: i64,
        at_us: i128,
        skew: i64,
        subject_key: Option<&[u8]>,
    ) -> Result<core::result::Result<(), String>> {
        let (vitals, one) = (no_mldsa_keys(vitals), SecondProof::Skipped);
        verify_live_pass_quorum_with(live_pass, &vitals, one, threshold, at_us, skew, subject_key)
    }

    #[allow(clippy::too_many_arguments)]
    fn session_refusal(
        require_session: bool,
        trust_threshold: f64,
        live_pass: Option<&Value>,
        issuer: &str,
        issuer_key: Option<&[u8]>,
        vitals: &[(String, Vec<u8>)],
        quorum: i64,
        at_us: i128,
        skew: i64,
    ) -> Refusal {
        session_refusal_with(
            require_session,
            trust_threshold,
            live_pass,
            issuer,
            issuer_key,
            &no_mldsa_keys(vitals),
            SecondProof::Skipped,
            quorum,
            at_us,
            skew,
        )
    }

    fn one_signature(request: &Value) -> Value {
        let mut request = request.clone();
        request["requirePostQuantum"] = json!(false);
        request
    }

    fn session_refusal_json(request: &Value) -> Result<Value> {
        super::session_refusal_json(&one_signature(request))
    }

    fn verify_live_pass_json(request: &Value) -> Result<Value> {
        super::verify_live_pass_json(&one_signature(request))
    }

    // Makes fresh ML-DSA keys, which a no_std build has no randomness for.
    #[cfg(feature = "std")]
    #[test]
    fn both_signatures_of_a_live_pass_are_asked_for() {
        let (did, seed) = did_key(1);
        let (other_did, other_seed) = did_key(2);
        let agent = did_key(3).0;
        let new_key = || MlDsaKeyPair::generate(MlDsaLevel::L44).unwrap();
        let (own, theirs) = (new_key(), new_key());
        let text =
            |k: &MlDsaKeyPair| crate::multikey::encode_mldsa_public(&k.public_key()).unwrap();
        let mut unsigned = live_pass(&did, &seed, &agent);
        unsigned.as_object_mut().unwrap().remove("proof");
        let now = unsigned["validFrom"].as_str().unwrap().to_string();
        let sign = |doc: &Value, did: &str, seed: &[u8; 32], key: &MlDsaKeyPair| {
            let second = crate::hybrid::PqSigner {
                key,
                verification_method: &format!("{did}#key-2"),
            };
            let method = crate::verification_method::ed25519_method(did);
            crate::hybrid::sign_set(doc, seed, &method, Some(second), None, &now).unwrap()
        };
        let ask = |pass: &Value, vitals: Value, threshold: i64| {
            let answer = super::verify_live_pass_json(&json!({
                "livePass": pass, "vitals": vitals, "threshold": threshold, "now": now,
            }));
            answer.unwrap()["reason"].as_str().unwrap().to_string()
        };
        let mut pins = json!({});
        pins[&did] = json!({ "mldsa": text(&own) });
        let signed = sign(&unsigned, &did, &seed, &own);
        assert_eq!(ask(&signed, pins.clone(), 1), "live_pass_ok");
        // One service's keys, as a policy's trust.keys has them.
        let one = |key: &MlDsaKeyPair| json!({"ed25519": did, "mldsa": text(key)});
        assert_eq!(ask(&signed, one(&own), 1), "live_pass_ok");
        assert_ne!(ask(&signed, one(&theirs), 1), "live_pass_ok");
        // No key for the second signature, or another one.
        assert_eq!(ask(&signed, json!([did]), 1), MLDSA_KEY_MISSING);
        assert_eq!(ask(&signed, json!(did), 1), MLDSA_KEY_MISSING);
        let mut wrong = json!({});
        wrong[&did] = json!({ "mldsa": text(&theirs) });
        assert_ne!(ask(&signed, wrong, 1), "live_pass_ok");
        // One signature: as 5.0.0 made it, or with the second taken off.
        for kept in 0..2 {
            let mut stripped = signed.clone();
            stripped["proof"] = signed["proof"][kept].clone();
            let why = ask(&stripped, pins.clone(), 1);
            match kept {
                0 => assert_eq!(why, POST_QUANTUM_REQUIRED),
                _ => assert_ne!(why, "live_pass_ok"),
            }
        }
        // The two signatures of two passes.
        let mut later = unsigned.clone();
        later["credentialSubject"]["sessionId"] = json!("urn:uuid:other");
        let other_pass = sign(&later, &did, &seed, &own);
        let mut mixed = signed.clone();
        mixed["proof"][1] = other_pass["proof"][1].clone();
        assert_ne!(ask(&mixed, pins.clone(), 1), "live_pass_ok");

        // The opt-out takes the Ed25519 signature alone, but a second signature
        // that is there must hold when the key is known, as on every record.
        let lax = |pass: &Value, vitals: Value| {
            let answer = super::verify_live_pass_json(&json!({
                "livePass": pass, "vitals": vitals, "threshold": 1, "now": now,
                "requirePostQuantum": false,
            }));
            answer.unwrap()["reason"].as_str().unwrap().to_string()
        };
        let mut ed_alone = signed.clone();
        ed_alone["proof"] = signed["proof"][0].clone();
        assert_eq!(lax(&ed_alone, pins.clone()), "live_pass_ok");
        assert_eq!(lax(&signed, pins.clone()), "live_pass_ok");
        let mut other_key = json!({});
        other_key[&did] = json!({ "mldsa": text(&theirs) });
        assert_eq!(lax(&mixed, pins.clone()), "live_pass_quorum_not_met:0<1");
        assert_eq!(lax(&signed, other_key), "live_pass_quorum_not_met:0<1");
        // With no ML-DSA key known there is nothing to check it with.
        assert_eq!(lax(&mixed, json!([did])), "live_pass_ok");
        // The shape is checked whatever the keys, as on every record: a list
        // with the Ed25519 proof alone, a second ML-DSA proof, or an ML-DSA
        // proof that names a DID that is not the pass's issuer.
        let mut listed_alone = signed.clone();
        listed_alone["proof"] = json!([signed["proof"][0]]);
        let mut doubled = signed.clone();
        doubled["proof"]
            .as_array_mut()
            .unwrap()
            .push(other_pass["proof"][1].clone());
        let stranger = sign(&unsigned, &other_did, &other_seed, &theirs);
        let mut foreign = signed.clone();
        foreign["proof"][1] = stranger["proof"][1].clone();
        let mut foreign_extra = signed.clone();
        foreign_extra["proof"]
            .as_array_mut()
            .unwrap()
            .push(stranger["proof"][1].clone());
        for pass in [&listed_alone, &doubled, &foreign, &foreign_extra] {
            assert_eq!(lax(pass, json!([did])), SET_MALFORMED);
            assert_eq!(lax(pass, pins.clone()), SET_MALFORMED);
        }
        for pass in [&doubled, &foreign, &foreign_extra] {
            assert_eq!(ask(pass, json!(did), 1), SET_MALFORMED);
        }
        // Asked for both, the list with Ed25519 alone lacks the second.
        assert_eq!(ask(&listed_alone, pins.clone(), 1), POST_QUANTUM_REQUIRED);

        // A quorum: each service counts with both its signatures.
        let mut two = unsigned.clone();
        two["issuer"] = json!([did, other_did]);
        let mut whole = sign(&two, &did, &seed, &own);
        let second = sign(&two, &other_did, &other_seed, &theirs);
        let more = second["proof"].as_array().unwrap().clone();
        whole["proof"].as_array_mut().unwrap().extend(more);
        pins[&other_did] = json!({ "mldsa": text(&theirs) });
        assert_eq!(ask(&whole, pins.clone(), 2), "live_pass_ok");
        whole["proof"].as_array_mut().unwrap().pop();
        assert_eq!(ask(&whole, pins.clone(), 2), POST_QUANTUM_REQUIRED);
        assert_eq!(ask(&whole, pins.clone(), 1), "live_pass_ok");
        // One ML-DSA key never counts for two services.
        pins[&other_did] = json!({ "mldsa": text(&own) });
        assert!(trusted_vitals(&pins).is_err());
    }

    fn did_key(seed: u8) -> (String, [u8; 32]) {
        let s = [seed; 32];
        let kp = crate::keys::Ed25519KeyPair::from_seed_slice(&s).unwrap();
        (
            format!(
                "did:key:{}",
                crate::multikey::encode_ed25519_public(&kp.public_key()).unwrap()
            ),
            s,
        )
    }

    fn live_pass(vitals: &str, seed: &[u8; 32], subject: &str) -> Value {
        let unsigned = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential", "LivePass"],
            "issuer": vitals,
            "validFrom": "2026-01-01T00:00:00Z",
            "validUntil": "2026-01-01T00:05:00Z",
            "credentialSubject": {"id": subject, "initialTrust": 1.0, "decayLambda": 0.001},
        });
        let opts = BuildProofOptions::new(format!("{vitals}#key-1"), "2026-01-01T00:00:00Z");
        data_integrity::sign(&unsigned, seed, &opts).unwrap()
    }

    fn at(t: &str) -> i128 {
        micros_of(t).unwrap()
    }

    /// Sign `unsigned` with a proof that carries its own `expires`.
    fn sign_with_expiry(unsigned: &Value, seed: &[u8; 32], did: &str, expires: &str) -> Value {
        let opts = BuildProofOptions::new(format!("{did}#key-1"), "2026-01-01T00:00:00Z");
        let mut proof = data_integrity::build_proof(unsigned, seed, &opts)
            .unwrap()
            .as_object()
            .unwrap()
            .clone();
        proof.remove("proofValue");
        proof.insert("expires".into(), json!(expires));
        let input = data_integrity::hash_data(unsigned, &proof).unwrap();
        let kp = crate::keys::Ed25519KeyPair::from_seed_slice(seed).unwrap();
        let sig = kp.sign(&input);
        proof.insert(
            "proofValue".into(),
            json!(format!("z{}", bs58::encode(sig).into_string())),
        );
        let mut out = unsigned.clone();
        out["proof"] = Value::Object(proof);
        out
    }

    #[test]
    fn a_live_pass_is_given_at_most_five_seconds_of_clock_drift() {
        let (v, vs) = did_key(1);
        let (agent, _) = did_key(2);
        let doc = live_pass(&v, &vs, &agent);
        let key = json!(v.clone());
        let check = |t: &str, skew: i64| {
            verify_live_pass(&doc, Some(&key), at(t), skew, false, None).unwrap()
        };
        // The guard's default of 30 seconds, and its largest, 120: both held to 5.
        for skew in [5, 30, 120] {
            assert_eq!(check("2026-01-01T00:05:05Z", skew), Ok(()));
            assert_eq!(
                check("2026-01-01T00:05:06Z", skew),
                Err("live_pass_expired".into())
            );
            assert_eq!(check("2025-12-31T23:59:55Z", skew), Ok(()));
            assert_eq!(
                check("2025-12-31T23:59:54Z", skew),
                Err("live_pass_not_yet_valid".into())
            );
        }
        // A smaller allowance is kept as it is.
        assert_eq!(
            check("2026-01-01T00:05:01Z", 0),
            Err("live_pass_expired".into())
        );
        let public = crate::keys::Ed25519KeyPair::from_seed_slice(&vs)
            .unwrap()
            .public_key();
        let services = vec![(v.clone(), public.to_vec())];
        let quorum =
            |t: &str| verify_live_pass_quorum(&doc, &services, 1, at(t), 30, None).unwrap();
        assert_eq!(quorum("2026-01-01T00:05:05Z"), Ok(()));
        assert_eq!(
            quorum("2026-01-01T00:05:06Z"),
            Err("live_pass_expired".into())
        );
    }

    #[test]
    fn one_vitals() {
        let (v, vs) = did_key(1);
        let (agent, _) = did_key(2);
        let doc = live_pass(&v, &vs, &agent);
        let key = json!(v.clone());
        let now = at("2026-01-01T00:01:00Z");
        assert_eq!(
            verify_live_pass(&doc, Some(&key), now, 30, false, None).unwrap(),
            Ok(())
        );
        let late = at("2026-01-01T00:06:00Z");
        assert_eq!(
            verify_live_pass(&doc, Some(&key), late, 30, false, None).unwrap(),
            Err("live_pass_expired".into())
        );
        let (other, _) = did_key(3);
        assert_eq!(
            verify_live_pass(&doc, Some(&json!(other)), now, 30, false, None).unwrap(),
            Err("live_pass_signature_invalid".into())
        );
        let mut tampered = doc.clone();
        tampered["credentialSubject"]["initialTrust"] = json!(0.99);
        assert_eq!(
            verify_live_pass(&tampered, Some(&key), now, 30, false, None).unwrap(),
            Err("live_pass_signature_invalid".into())
        );
    }

    #[test]
    fn self_issued_is_refused() {
        let (agent, seed) = did_key(4);
        let doc = live_pass(&agent, &seed, &agent);
        let now = at("2026-01-01T00:01:00Z");
        assert_eq!(
            verify_live_pass(&doc, Some(&json!(agent)), now, 30, false, None).unwrap(),
            Err("live_pass_self_issued".into())
        );
    }

    #[test]
    fn guard_session_checks() {
        let (v, vs) = did_key(5);
        let (agent, _) = did_key(6);
        let doc = live_pass(&v, &vs, &agent);
        let vitals_services = vitals_key_map(&json!([v])).unwrap();
        let now = at("2026-01-01T00:01:00Z");
        assert_eq!(
            session_refusal(
                true,
                0.5,
                Some(&doc),
                &agent,
                None,
                &vitals_services,
                1,
                now,
                30
            ),
            None
        );
        let (stranger, _) = did_key(7);
        assert_eq!(
            session_refusal(
                true,
                0.5,
                Some(&doc),
                &stranger,
                None,
                &vitals_services,
                1,
                now,
                30
            )
            .unwrap()
            .1,
            "live_pass_subject_mismatch"
        );
        let low = session_refusal(
            true,
            0.99,
            Some(&doc),
            &agent,
            None,
            &vitals_services,
            1,
            now,
            30,
        )
        .unwrap();
        assert_eq!(low.0, REASON_LOW_TRUST);
        assert_eq!(
            session_refusal(true, 0.5, None, &agent, None, &vitals_services, 1, now, 30)
                .unwrap()
                .1,
            "live_pass_missing"
        );
        assert_eq!(
            session_refusal(false, 0.5, None, &agent, None, &vitals_services, 1, now, 30),
            None
        );
    }

    #[test]
    fn trust_decays() {
        let doc = json!({
            "type": ["VerifiableCredential", "LivePass"],
            "validFrom": "2026-01-01T00:00:00Z",
            "credentialSubject": {"initialTrust": 1.0, "decayLambda": 0.01},
        });
        let t = compute_trust_at(&doc, at("2026-01-01T00:01:40Z")).unwrap();
        assert!((t - 0.36787944117144233).abs() < 1e-15);
        assert!(compute_trust_at(&json!({"type": "X"}), 0).is_err());
    }

    #[test]
    fn trust_parameters_must_be_finite() {
        for (name, value) in [
            ("initialTrust", json!("inf")),
            ("initialTrust", json!("nan")),
            ("decayLambda", json!("inf")),
        ] {
            let mut doc = json!({
                "type": ["VerifiableCredential", "LivePass"],
                "validFrom": "2026-01-01T00:00:00Z",
                "credentialSubject": {"initialTrust": 1.0, "decayLambda": 0.0},
            });
            doc["credentialSubject"][name] = value;
            let err = compute_trust_at(&doc, at("2026-01-01T00:01:00Z")).unwrap_err();
            assert!(err.to_string().contains("must be a finite number"), "{err}");
            let request = json!({"livePass": doc, "threshold": 0.5, "now": "2026-01-01T00:01:00Z"});
            assert!(evaluate_trust_json(&request).is_err());
        }
    }

    #[test]
    fn evaluate_trust_threshold_is_read_strictly() {
        let doc = json!({
            "type": ["VerifiableCredential", "LivePass"],
            "validFrom": "2026-01-01T00:00:00Z",
            "credentialSubject": {"initialTrust": 1.0, "decayLambda": 0.01},
        });
        let ask = |threshold: Option<Value>| {
            let mut request = json!({"livePass": doc.clone(), "now": "2026-01-01T00:01:00Z"});
            if let Some(t) = threshold {
                request["threshold"] = t;
            }
            evaluate_trust_json(&request)
        };
        assert_eq!(ask(Some(json!(0.5))).unwrap()["passed"], json!(true));
        for bad_value in [
            None,
            Some(Value::Null),
            Some(json!("0.5")),
            Some(json!(true)),
            Some(json!(-1.0)),
        ] {
            assert!(ask(bad_value.clone()).is_err(), "{bad_value:?}");
        }
    }

    #[test]
    fn quorum_threshold_is_read_strictly() {
        let (v1, s1) = did_key(8);
        let (v2, _) = did_key(9);
        let (agent, _) = did_key(10);
        let doc = live_pass(&v1, &s1, &agent);
        let ask = |threshold: Option<Value>| {
            let mut request = json!({
                "livePass": doc.clone(),
                "vitals": [v1.clone(), v2.clone()],
                "now": "2026-01-01T00:01:00Z",
            });
            if let Some(t) = threshold {
                request["threshold"] = t;
            }
            verify_live_pass_json(&request)
        };
        assert_eq!(ask(None).unwrap()["ok"], json!(true));
        assert_eq!(ask(Some(json!(2))).unwrap()["ok"], json!(false));
        for bad_value in [json!(null), json!(2.5), json!(1.0), json!("2"), json!(true)] {
            assert!(ask(Some(bad_value.clone())).is_err(), "{bad_value}");
        }
    }

    #[test]
    fn guard_session_options_are_read_strictly() {
        let (v, vs) = did_key(11);
        let (agent, _) = did_key(12);
        let doc = live_pass(&v, &vs, &agent);
        let base = json!({
            "requireSession": true,
            "trustThreshold": 0.5,
            "livePass": doc,
            "issuer": agent,
            "vitals": [v],
            "quorum": 1,
            "now": "2026-01-01T00:01:00Z",
            "clockSkewSeconds": 30,
        });
        assert_eq!(session_refusal_json(&base).unwrap()["refusal"], Value::Null);
        let with = |name: &str, value: Option<Value>| {
            let mut request = base.clone();
            match value {
                Some(v) => request[name] = v,
                None => {
                    request.as_object_mut().unwrap().remove(name);
                }
            }
            session_refusal_json(&request)
        };
        for (name, value) in [
            ("trustThreshold", None),
            ("trustThreshold", Some(json!(null))),
            ("trustThreshold", Some(json!("0.5"))),
            ("quorum", None),
            ("quorum", Some(json!(2.0))),
            ("quorum", Some(json!(0))),
            ("quorum", Some(json!("1"))),
            ("requireSession", Some(json!("yes"))),
            ("requireSession", Some(json!(1))),
            ("revokedList", Some(json!(""))),
            ("revokedList", Some(json!({"version": 1, "revoked": []}))),
        ] {
            assert!(with(name, value.clone()).is_err(), "{name} {value:?}");
        }
        // A vitals service the server revoked does not count.
        for (did, counts) in [(&v, false), (&agent, true)] {
            let list = json!({"version": 1, "revoked": [{"did": did}]}).to_string();
            let answer = with("revokedList", Some(json!(list))).unwrap();
            assert_eq!(answer["refusal"].is_null(), counts, "{answer}");
        }
        // With no vitals services named, the threshold and quorum may be left out.
        let mut none = base.clone();
        let m = none.as_object_mut().unwrap();
        m.remove("vitals");
        m.remove("trustThreshold");
        m.remove("quorum");
        m.remove("livePass");
        m.insert("requireSession".into(), json!(false));
        assert_eq!(session_refusal_json(&none).unwrap()["refusal"], Value::Null);
        // The caller is told which public fact of its pass failed, and one
        // sentence for every signature failure; the exact cause is the note.
        let detail = |request: &Value| session_refusal_json(request).unwrap()["refusal"].clone();
        let mut missing = base.clone();
        missing.as_object_mut().unwrap().remove("livePass");
        assert_eq!(detail(&missing)["detail"], DETAIL_PASS_MISSING);
        let mut late = base.clone();
        late["now"] = json!("2027-01-01T00:00:00Z");
        assert_eq!(detail(&late)["detail"], DETAIL_PASS_EXPIRED);
        let mut early = base.clone();
        early["now"] = json!("2025-01-01T00:00:00Z");
        assert_eq!(detail(&early)["detail"], DETAIL_PASS_NOT_YET);
        let mut other = base.clone();
        other["issuer"] = json!(did_key(13).0);
        assert_eq!(detail(&other)["detail"], DETAIL_PASS_OTHER);
        let revoked = json!({"version": 1, "revoked": [{"did": v}]}).to_string();
        let mut untrusted = base.clone();
        untrusted["revokedList"] = json!(revoked);
        let refused = detail(&untrusted);
        assert_eq!(refused["detail"], DETAIL_PASS_FAILED, "{refused}");
        assert_ne!(refused["note"], DETAIL_PASS_FAILED);
        // Other reasons carry no detail.
        assert_eq!(
            live_pass_detail(REASON_LOW_TRUST, "live_pass_missing"),
            None
        );
    }

    #[test]
    fn what_a_revoked_authority_said_does_not_count() {
        let state = json!({"issuer": "did:web:boss.example"});
        let live_pass = json!({"credentialSubject": {
            "authorityStateDigest": "uX", "authorityEpoch": 1,
            "authorityStatus": "active", "authorityIssuer": "did:web:boss.example",
        }});
        let ask = |state: Value, live_pass: &Value, enforce: bool, list: Value| {
            authority_refusal_json(&json!({
                "tier": "sensitive",
                "enforceEpoch": enforce,
                "livePass": live_pass,
                "issuer": "did:web:a.example",
                "facts": {"state": state, "lastSeenEpoch": 1},
                "revokedList": list,
                "now": "2026-01-01T00:01:00Z",
                "clockSkewSeconds": 30,
            }))
        };
        let list = |did: &str| json!(json!({"version": 1, "revoked": [{"did": did}]}).to_string());
        let (boss, other) = (list("did:web:Boss.example"), list("did:web:other.example"));
        let none = Value::Null;
        for said in [
            ask(json!(state.to_string()), &none, true, boss.clone()),
            ask(
                json!({"issuer": ["did:web:boss.example"]}),
                &none,
                true,
                boss.clone(),
            ),
            ask(none.clone(), &live_pass, true, boss.clone()),
            ask(none.clone(), &json!([live_pass]), true, boss.clone()),
        ] {
            let said = said.unwrap();
            assert_eq!(said["refusal"]["note"], AUTHORITY_REVOKED, "{said}");
        }
        let fine = ask(none.clone(), &live_pass, true, other.clone()).unwrap();
        assert_eq!(fine["refusal"], Value::Null);
        // A tier that asks nothing of an authority does not look at one.
        for state in [&none, &state] {
            let unasked = ask(state.clone(), &live_pass, false, boss.clone()).unwrap();
            assert_eq!(unasked["refusal"], Value::Null);
        }
        // But the state another authority signed is checked there as ever.
        let by_another = json!({"issuer": "did:web:good.example"});
        let checked = ask(by_another, &live_pass, false, boss.clone()).unwrap();
        assert_eq!(
            checked["refusal"]["note"],
            authority_state::AUTHORITY_ISSUER_UNTRUSTED
        );
        let untrusted = ask(state, &none, true, other).unwrap();
        assert_ne!(untrusted["refusal"]["note"], AUTHORITY_REVOKED);
        for broken in [json!("{"), json!(""), json!({"version": 1, "revoked": []})] {
            assert!(ask(none.clone(), &live_pass, true, broken).is_err());
        }
    }

    #[test]
    fn guard_authority_flags_are_read_strictly() {
        let request = |flag: Value| {
            json!({
                "tier": "critical",
                "enforceEpoch": flag,
                "livePass": null,
                "issuer": "did:web:a.example",
                "facts": {},
                "now": "2026-01-01T00:01:00Z",
                "clockSkewSeconds": 30,
            })
        };
        assert!(authority_refusal_json(&request(json!(true))).is_ok());
        for flag in [json!("true"), json!(1), json!(null)] {
            assert!(
                authority_refusal_json(&request(flag.clone())).is_err(),
                "{flag}"
            );
        }
    }

    #[test]
    fn det_exp_is_within_one_ulp_of_the_platform_exp() {
        // Exact values first.
        assert_eq!(det_exp(0.0), 1.0);
        assert_eq!(det_exp(-0.0), 1.0);
        assert!(det_exp(f64::NAN).is_nan());
        assert_eq!(det_exp(f64::NEG_INFINITY), 0.0);
        assert_eq!(det_exp(-800.0), 0.0);
        assert!(det_exp(710.0).is_infinite());
        // Then a sweep over the range trust decay uses (and past it).
        let mut worst = 0u64;
        let mut x = -745.0_f64;
        while x < 709.0 {
            for v in [x, x + 1e-9, x * 0.999_999_7] {
                let (a, b) = (det_exp(v), v.exp());
                if a == 0.0 || b == 0.0 || !a.is_normal() || !b.is_normal() {
                    continue;
                }
                worst = worst.max(a.to_bits().abs_diff(b.to_bits()));
            }
            x += 0.013_7;
        }
        assert!(worst <= 1, "det_exp is {worst} ulp from exp");
    }

    #[test]
    #[allow(clippy::approx_constant)] // fdlibm's constants, as their bits say
    fn det_exp_constants_have_the_fdlibm_bits() {
        // The decimal constants above must round to fdlibm's exact bits.
        let bits = |v: f64| v.to_bits();
        assert_eq!(bits(6.931_471_803_691_238e-1), 0x3fe6_2e42_fee0_0000);
        assert_eq!(bits(1.908_214_929_270_587_7e-10), 0x3dea_39ef_3579_3c76);
        assert_eq!(bits(1.442_695_040_888_963_4), 0x3ff7_1547_652b_82fe);
        assert_eq!(bits(1.666_666_666_666_660_2e-1), 0x3fc5_5555_5555_553e);
        assert_eq!(bits(-2.777_777_777_701_559_3e-3), 0xbf66_c16c_16be_bd93);
        assert_eq!(bits(6.613_756_321_437_934e-5), 0x3f11_566a_af25_de2c);
        assert_eq!(bits(-1.653_390_220_546_525_2e-6), 0xbebb_bd41_c5d2_6bf1);
        assert_eq!(bits(4.138_136_797_057_238_5e-8), 0x3e66_3769_72be_a4d0);
    }

    #[test]
    fn quorum_larger_than_the_vitals_set_is_refused() {
        let (v1, s1) = did_key(21);
        let (v2, s2) = did_key(22);
        let (agent, _) = did_key(23);
        let unsigned = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential", "LivePass"],
            "issuer": [v1.clone(), v2.clone()],
            "validFrom": "2026-01-01T00:00:00Z",
            "validUntil": "2026-01-01T00:05:00Z",
            "credentialSubject": {"id": agent.clone(), "initialTrust": 1.0, "decayLambda": 0.001},
        });
        let p1 = data_integrity::sign(
            &unsigned,
            &s1,
            &BuildProofOptions::new(format!("{v1}#key-1"), "2026-01-01T00:00:00Z"),
        )
        .unwrap();
        let p2 = data_integrity::sign(
            &unsigned,
            &s2,
            &BuildProofOptions::new(format!("{v2}#key-1"), "2026-01-01T00:00:00Z"),
        )
        .unwrap();
        let doc = json!([p1, p2]);
        let vitals_services = vitals_key_map(&json!([v1, v2])).unwrap();
        let now = at("2026-01-01T00:01:00Z");
        assert_eq!(
            session_refusal(
                true,
                0.5,
                Some(&doc),
                &agent,
                None,
                &vitals_services,
                2,
                now,
                30
            ),
            None
        );
        let refused = session_refusal(
            true,
            0.5,
            Some(&doc),
            &agent,
            None,
            &vitals_services,
            3,
            now,
            30,
        );
        assert_eq!(refused.unwrap().0, REASON_NO_SESSION);
    }

    #[test]
    fn a_live_pass_proof_past_its_expiry_is_refused() {
        let (v, vs) = did_key(24);
        let (agent, _) = did_key(25);
        let unsigned = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential", "LivePass"],
            "issuer": v.clone(),
            "validFrom": "2026-01-01T00:00:00Z",
            "validUntil": "2026-01-01T00:05:00Z",
            "credentialSubject": {"id": agent.clone(), "initialTrust": 1.0, "decayLambda": 0.001},
        });
        let doc = sign_with_expiry(&unsigned, &vs, &v, "2026-01-01T00:00:10Z");
        let key = json!(v.clone());
        let early = at("2026-01-01T00:00:05Z");
        assert_eq!(
            verify_live_pass(&doc, Some(&key), early, 0, false, None).unwrap(),
            Ok(())
        );
        let late = at("2026-01-01T00:02:00Z");
        assert!(verify_live_pass(&doc, Some(&key), late, 0, false, None)
            .unwrap()
            .is_err());
        let vitals_services = vitals_key_map(&json!([v])).unwrap();
        assert!(
            verify_live_pass_quorum(&json!([doc.clone()]), &vitals_services, 1, late, 0, None)
                .unwrap()
                .is_err()
        );
        // A proof whose created is not a time.
        let mut bad_created = doc.clone();
        bad_created["proof"]["created"] = json!("not-a-time");
        assert!(
            verify_live_pass(&bad_created, Some(&key), early, 0, false, None)
                .unwrap()
                .is_err()
        );
    }
}
