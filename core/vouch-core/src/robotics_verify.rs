//! Shared verification for robotics credentials, the port of the Python
//! reference `vouch/robotics/_verify.py`.
//!
//! Every robotics verifier goes through [`verify_robotics_credential`]. It
//! answers one question: did the party named as `issuer` really sign this
//! credential, and is the credential usable at `now`? It checks, in order:
//!
//! 1. The input is a JSON object no deeper than [`MAX_NESTING`] levels and no
//!    larger than [`MAX_CREDENTIAL_BYTES`] (both before canonicalization).
//! 2. `type` is a string or a list of strings and lists the expected type.
//! 3. `credentialSubject` is an object.
//! 4. `issuer` is a DID (a string, or an object with a string `id`).
//! 5. `proof.proofPurpose` is `assertionMethod` and the DID part of
//!    `proof.verificationMethod` (before the first `#`) is exactly the issuer.
//! 6. The key belongs to the issuer. A `did:key` issuer's key is the one inside
//!    the DID; any other key a caller passes for it is refused. Any other DID
//!    needs its key from a map keyed by DID (or a resolver): a bare key is
//!    never trusted for it, because nothing ties that key to the DID.
//! 7. The eddsa-jcs-2022 proof verifies under that key.
//! 8. The window: a present `validFrom` / `validUntil` must be a strict
//!    protocol-time string, the [`Window`] mode says which bounds must exist,
//!    and `now` must fall inside it (an inverted window is refused).
//! 9. When a trusted-issuer set is given, the bound issuer is in it.
//!
//! With no key source at all ([`Keys::Embedded`], or an empty [`Keys::Map`]),
//! nothing says which party the caller trusts, and a credential signed by any
//! freshly minted `did:key` would verify. So the key inside a `did:key` issuer
//! is used only when the caller named that issuer: [`Keys::Pinned`] with the
//! issuer's DID (a self-attestation whose subject the caller pins), or a
//! non-empty trusted-issuer set that contains it. Otherwise the credential is
//! refused.
//!
//! Malformed input never panics and never errors: the result is
//! `Err(reason)`. Only a malformed `now` (the caller's own clock) is a
//! [`CoreError`], raised by the verifiers before they look at the credential.

#[allow(unused_imports)]
use crate::prelude::*;

use crate::collections::HashSet;
use alloc::collections::BTreeMap;

use serde_json::Value;

use crate::attenuation::json_nesting_exceeds;
use crate::data_integrity;
use crate::error::{CoreError, Result};
use crate::root_of_trust::TrustPostQuantum;
use crate::time;

/// The deepest nesting a robotics credential may have.
pub const MAX_NESTING: usize = 128;
/// The largest robotics credential accepted, estimated before canonicalization.
pub const MAX_CREDENTIAL_BYTES: usize = 1024 * 1024;
/// The only proof purpose a robotics credential may carry.
pub const ASSERTION_METHOD: &str = "assertionMethod";

/// Which validity bounds a credential must carry. A present bound is always a
/// strict protocol-time string and is always enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Window {
    /// Both `validFrom` and `validUntil` must be present.
    Required,
    /// `validFrom` must be present; `validUntil` is optional.
    FromRequired,
    /// Both bounds are optional.
    IfPresent,
}

/// Where an issuer's Ed25519 key comes from, and the post-quantum rule a
/// check runs under ([`Keys::with_rule`]).
///
/// The forms are built like enum variants (`Keys::One(did, key)`,
/// `Keys::Embedded`); [`Keys::source`] is the form. A key source built that
/// way carries no rule: a credential with the Ed25519 proof alone passes, and
/// a proof set counts on its Ed25519 member. The facades every SDK calls
/// ([`crate::robotics_json`]) give every check the default rule instead,
/// which asks for both proofs.
#[derive(Clone, Copy)]
pub struct Keys<'a> {
    /// Where the Ed25519 key comes from.
    pub source: Source<'a>,
    /// The post-quantum rule, when the caller gives one.
    pub rule: Option<&'a TrustPostQuantum>,
}

#[allow(non_upper_case_globals, non_snake_case)]
impl<'a> Keys<'a> {
    /// No key from the caller. See [`Source::Embedded`].
    pub const Embedded: Keys<'static> = Keys {
        source: Source::Embedded,
        rule: None,
    };
    /// See [`Source::Pinned`].
    pub fn Pinned(did: &'a str) -> Self {
        Source::Pinned(did).into()
    }
    /// See [`Source::Bare`].
    pub fn Bare(key: &'a [u8]) -> Self {
        Source::Bare(key).into()
    }
    /// See [`Source::One`].
    pub fn One(did: &'a str, key: &'a [u8]) -> Self {
        Source::One(did, key).into()
    }
    /// See [`Source::Map`].
    pub fn Map(map: &'a BTreeMap<String, Vec<u8>>) -> Self {
        Source::Map(map).into()
    }
    /// See [`Source::Resolver`].
    pub fn Resolver(resolve: &'a dyn Fn(&str) -> Option<Vec<u8>>) -> Self {
        Source::Resolver(resolve).into()
    }
    /// These keys under `rule`.
    pub fn with_rule(self, rule: &'a TrustPostQuantum) -> Self {
        Keys {
            source: self.source,
            rule: Some(rule),
        }
    }
    /// Another key source under this one's rule (a check of a nested
    /// credential keeps the rule of the outer check).
    pub fn same_rule(self, source: Keys<'a>) -> Self {
        source.under(self.rule)
    }
    /// These keys under `rule`, when one is given.
    pub fn under(self, rule: Option<&'a TrustPostQuantum>) -> Self {
        Keys {
            source: self.source,
            rule: rule.or(self.rule),
        }
    }
}

impl<'a> From<Source<'a>> for Keys<'a> {
    fn from(source: Source<'a>) -> Self {
        Keys { source, rule: None }
    }
}

/// The forms of an Ed25519 key source.
#[derive(Clone, Copy)]
pub enum Source<'a> {
    /// No key from the caller. A `did:key` issuer verifies under the key
    /// inside its DID only when a non-empty trusted-issuer set names it.
    Embedded,
    /// No key from the caller, and the caller pins the issuer it expects (a
    /// self-attestation): a `did:key` issuer equal to this DID verifies under
    /// the key inside its DID. Any other issuer is refused.
    Pinned(&'a str),
    /// A bare 32-byte key. Accepted only for a `did:key` issuer, and only when
    /// it equals the key inside the DID.
    Bare(&'a [u8]),
    /// One `(did, key)` entry: the key is trusted for that DID only.
    One(&'a str, &'a [u8]),
    /// A map keyed by issuer DID.
    Map(&'a BTreeMap<String, Vec<u8>>),
    /// A resolver from DID to key (`None` means unknown).
    Resolver(&'a dyn Fn(&str) -> Option<Vec<u8>>),
}

impl<'a> Keys<'a> {
    /// The map form of a key list given as `(did, key)` pairs.
    pub fn map_of<I, S, K>(entries: I) -> BTreeMap<String, Vec<u8>>
    where
        I: IntoIterator<Item = (S, K)>,
        S: Into<String>,
        K: AsRef<[u8]>,
    {
        entries
            .into_iter()
            .map(|(d, k)| (d.into(), k.as_ref().to_vec()))
            .collect()
    }
}

/// A credential that passed [`verify_robotics_credential`]: the bound issuer
/// DID and the credentialSubject.
#[derive(Debug, Clone)]
pub struct Verified {
    pub issuer: String,
    pub subject: Value,
}

/// A verified `(issuer, subject)` pair, the input the threshold predicates
/// count. They count the verified issuer, never a name written in a subject.
///
/// Only [`collect_verified`] makes these (the private field keeps callers from
/// building one), so a hand-built `(did, subject)` pair, which proves nothing
/// about who signed, can never reach a predicate.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedPair {
    issuer: String,
    subject: Value,
    _sealed: (),
}

impl VerifiedPair {
    /// The verified issuer DID.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    /// The verified credentialSubject.
    pub fn subject(&self) -> &Value {
        &self.subject
    }
    #[cfg(test)]
    pub(crate) fn for_test(issuer: &str, subject: Value) -> Self {
        Self {
            issuer: issuer.to_string(),
            subject,
            _sealed: (),
        }
    }
}

/// Parse the verifier's clock. An empty or malformed `now` is an error.
pub fn require_now(now_iso: &str) -> Result<i128> {
    if now_iso.is_empty() {
        return Err(CoreError::Json(
            "now is required: pass the verifier's clock as a protocol time".into(),
        ));
    }
    time::parse_protocol_time_ns(now_iso).map_err(|_| {
        CoreError::Json("now must be a protocol time such as 2026-01-01T00:00:00Z".into())
    })
}

/// The issuer DID from an `issuer` field: a non-empty string, or an object
/// with a non-empty string `id`.
pub fn issuer_id(value: Option<&Value>) -> Option<&str> {
    match value {
        Some(Value::String(s)) if !s.is_empty() => Some(s),
        Some(Value::Object(o)) => match o.get("id") {
            Some(Value::String(s)) if !s.is_empty() => Some(s),
            _ => None,
        },
        _ => None,
    }
}

/// The largest integer every port reads exactly (JavaScript's
/// `Number.MAX_SAFE_INTEGER`, 2^53 - 1). A larger integer would round in a
/// port that reads JSON numbers as doubles, so every language refuses it.
pub const MAX_SAFE_INT: i64 = (1_i64 << 53) - 1;

/// True for a real JSON integer within +-(2^53 - 1). A boolean is refused, and
/// so is a number written with a fraction or exponent such as `5.0`.
pub fn is_strict_int(v: &Value) -> bool {
    strict_int(Some(v)).is_some()
}

/// The value as an `i64` when it is a real JSON integer within +-(2^53 - 1).
pub fn strict_int(v: Option<&Value>) -> Option<i64> {
    v.and_then(|x| {
        if x.is_i64() || x.is_u64() {
            x.as_i64()
        } else {
            None
        }
    })
    .filter(|n| (-MAX_SAFE_INT..=MAX_SAFE_INT).contains(n))
}

/// The value as a finite `f64` when it is a JSON number (never a boolean).
pub fn finite_number(v: Option<&Value>) -> Option<f64> {
    v.and_then(|x| if x.is_number() { x.as_f64() } else { None })
        .filter(|n| n.is_finite())
}

/// A strict protocol time in nanoseconds, or `None`.
pub fn time_ns(v: Option<&Value>) -> Option<i128> {
    v.and_then(|x| x.as_str())
        .and_then(|s| time::parse_protocol_time_ns(s).ok())
}

/// A cheap estimate of the JSON size of `value`, stopping once past `limit`.
/// Iterative, so it is safe on deep input. Mirrors the Python `approx_size`.
pub fn approx_size(value: &Value, limit: usize) -> usize {
    let mut total: usize = 0;
    let mut stack: Vec<&Value> = vec![value];
    while let Some(node) = stack.pop() {
        match node {
            Value::Object(o) => {
                total += 2 + o.len();
                for (k, v) in o {
                    total += k.chars().count() + 3;
                    stack.push(v);
                }
            }
            Value::Array(a) => {
                total += 2 + a.len();
                stack.extend(a.iter());
            }
            Value::String(s) => total += s.chars().count() + 2,
            _ => total += 24,
        }
        if total > limit {
            return total;
        }
    }
    total
}

/// A reason when `value` nests too deeply or is too large, else `None`.
pub fn input_too_large(value: &Value, max_bytes: usize) -> Option<String> {
    crate::nesting::deep_guard!(Some(crate::nesting::TOO_DEEP.into()); value);
    if json_nesting_exceeds(value, MAX_NESTING) {
        return Some(format!("input nests more than {MAX_NESTING} levels"));
    }
    if approx_size(value, max_bytes) > max_bytes {
        return Some(format!("input larger than {max_bytes} bytes"));
    }
    None
}

/// Why `proof` is not an assertion by `issuer`, or `None` when it is.
pub fn proof_unbound_reason(proof: &Value, issuer: &str) -> Option<&'static str> {
    crate::nesting::deep_guard!(Some(crate::nesting::TOO_DEEP); proof);
    let p = match proof.as_object() {
        Some(p) => p,
        None => return Some("proof is not an object"),
    };
    if p.get("proofPurpose").and_then(|v| v.as_str()) != Some(ASSERTION_METHOD) {
        return Some("proofPurpose is not assertionMethod");
    }
    if crate::verification_method::proof_method_names(p, issuer) {
        None
    } else {
        Some("proof verificationMethod is not a key of the issuer")
    }
}

/// True when `keys` names no key at all: [`Keys::Embedded`], [`Keys::Pinned`]
/// or an empty map.
pub fn no_key_source(keys: &Keys<'_>) -> bool {
    match keys.source {
        Source::Embedded | Source::Pinned(_) => true,
        Source::Map(m) => m.is_empty(),
        _ => false,
    }
}

/// `keys`, or, when it names no key and `did` is given, a pin on `did`: the
/// verifier knows which party must have signed (a self-attestation about a
/// subject the caller pinned, or a link whose signer a verified earlier link
/// named), so that party's did:key verifies under its own key.
pub fn pin_if_keyless<'a>(keys: Keys<'a>, did: Option<&'a str>) -> Keys<'a> {
    match did {
        Some(d) if !d.is_empty() && no_key_source(&keys) => keys.same_rule(Keys::Pinned(d)),
        _ => keys,
    }
}

/// The Ed25519 key that belongs to `issuer`, or the reason there is none.
/// With no key source this refuses every issuer; see
/// [`resolve_issuer_key_trusted`] for the trusted-set rule.
pub fn resolve_issuer_key(issuer: &str, keys: Keys<'_>) -> core::result::Result<Vec<u8>, String> {
    resolve_issuer_key_trusted(issuer, keys, None)
}

/// The Ed25519 key that belongs to `issuer`, or the reason there is none.
///
/// With no key source (see [`no_key_source`]), a `did:key` issuer verifies
/// under the key inside its DID only when [`Keys::Pinned`] names it or it is
/// in the non-empty `trusted` set.
pub fn resolve_issuer_key_trusted(
    issuer: &str,
    keys: Keys<'_>,
    trusted: Option<&HashSet<String>>,
) -> core::result::Result<Vec<u8>, String> {
    let is_did_key = issuer.starts_with("did:key:");
    let embedded = if is_did_key {
        match crate::keys::did_key_to_ed25519(issuer) {
            Ok(k) if k.len() == 32 => Some(k),
            _ => return Err("did:key issuer does not carry a usable Ed25519 key".into()),
        }
    } else {
        None
    };
    let short: String = issuer.chars().take(80).collect();
    if no_key_source(&keys) {
        let e = embedded.ok_or_else(|| format!("no key supplied for issuer {short}"))?;
        let pinned = matches!(keys.source, Source::Pinned(d) if d == issuer);
        let named = trusted.is_some_and(|t| !t.is_empty() && t.contains(issuer));
        if pinned || named {
            return Ok(e);
        }
        return Err(
            "no key source: pass keys, a non-empty trusted issuer set, or pin the \
                    expected issuer; any freshly minted did:key would verify otherwise"
                .into(),
        );
    }
    let candidate: Vec<u8> = match keys.source {
        Source::Embedded | Source::Pinned(_) => unreachable!("handled above"),
        Source::Bare(k) => {
            if embedded.is_none() {
                return Err(
                    "a bare key is accepted only for a did:key issuer; pass {issuer_did: key}"
                        .into(),
                );
            }
            k.to_vec()
        }
        Source::One(did, k) => {
            if !did.starts_with("did:") {
                return Err("key map must be keyed by DID".into());
            }
            if did != issuer {
                return Err(format!("issuer {short} is not in the key map"));
            }
            k.to_vec()
        }
        Source::Map(m) => {
            if m.is_empty() || !m.keys().all(|d| d.starts_with("did:")) {
                return Err("key map must be keyed by DID".into());
            }
            match m.get(issuer) {
                Some(k) => k.clone(),
                None => return Err(format!("issuer {short} is not in the key map")),
            }
        }
        Source::Resolver(f) => match f(issuer) {
            Some(k) => k,
            None => return Err(format!("resolver has no key for issuer {short}")),
        },
    };
    if candidate.len() != 32 {
        return Err("unusable public key".into());
    }
    if let Some(e) = embedded {
        if e != candidate {
            return Err("key does not match the key inside the did:key issuer".into());
        }
    }
    Ok(candidate)
}

/// Why `credential` is outside its window at `now_ns`, or `None`.
pub fn window_reason(
    credential: &Value,
    window: Window,
    now_ns: i128,
    skew_seconds: i64,
) -> Option<String> {
    crate::nesting::deep_guard!(Some(crate::nesting::TOO_DEEP.into()); credential);
    let obj = credential.as_object()?;
    let vf_present = obj.contains_key("validFrom");
    let vu_present = obj.contains_key("validUntil");
    if window == Window::Required && !(vf_present && vu_present) {
        return Some("validFrom and validUntil are required".into());
    }
    if window == Window::FromRequired && !vf_present {
        return Some("validFrom is required".into());
    }
    let vf = if vf_present {
        match time_ns(obj.get("validFrom")) {
            Some(t) => Some(t),
            None => return Some("validFrom is not a strict protocol time".into()),
        }
    } else {
        None
    };
    let vu = if vu_present {
        match time_ns(obj.get("validUntil")) {
            Some(t) => Some(t),
            None => return Some("validUntil is not a strict protocol time".into()),
        }
    } else {
        None
    };
    let skew = match time::check_clock_skew(skew_seconds) {
        Ok(s) => s,
        Err(_) => return Some("now or clock skew is not acceptable".into()),
    };
    match time::window_state_ns(now_ns, vf, vu, skew) {
        time::WindowState::Ok => None,
        s => Some(format!("credential window: {}", s.as_str())),
    }
}

/// Options for [`verify_robotics_credential`].
#[derive(Clone, Copy)]
pub struct VerifyOptions<'a> {
    pub window: Window,
    pub clock_skew_seconds: i64,
    pub trusted_issuers: Option<&'a HashSet<String>>,
    pub max_bytes: usize,
}

impl Default for VerifyOptions<'_> {
    fn default() -> Self {
        Self {
            window: Window::Required,
            clock_skew_seconds: 0,
            trusted_issuers: None,
            max_bytes: MAX_CREDENTIAL_BYTES,
        }
    }
}

impl VerifyOptions<'_> {
    /// Options with the given window mode and every other value at its default.
    pub fn window(window: Window) -> Self {
        Self {
            window,
            ..Self::default()
        }
    }
}

/// Verify a robotics credential and bind its proof to its issuer at `now_ns`.
/// See the module docs for the order of checks. Returns the bound issuer and
/// subject, or the reason it failed. Never panics.
pub fn verify_robotics_credential(
    credential: &Value,
    keys: Keys<'_>,
    expected_type: Option<&str>,
    now_ns: i128,
    opts: VerifyOptions<'_>,
) -> core::result::Result<Verified, String> {
    crate::nesting::deep_guard!(Err(crate::nesting::TOO_DEEP.into()); credential);
    let obj = credential
        .as_object()
        .ok_or_else(|| "credential is not an object".to_string())?;
    if let Some(big) = input_too_large(credential, opts.max_bytes) {
        return Err(big);
    }
    let types: Vec<&str> = match obj.get("type") {
        Some(Value::String(s)) => vec![s.as_str()],
        Some(Value::Array(a)) if a.iter().all(|t| t.is_string()) => {
            a.iter().filter_map(|t| t.as_str()).collect()
        }
        _ => return Err("type is not a string or list of strings".into()),
    };
    if let Some(want) = expected_type {
        if !types.contains(&want) {
            return Err(format!("not a {want}"));
        }
    }
    let subject = match obj.get("credentialSubject") {
        Some(s @ Value::Object(_)) => s,
        _ => return Err("credentialSubject is not an object".into()),
    };
    let issuer = match issuer_id(obj.get("issuer")) {
        Some(i) if i.starts_with("did:") => i,
        _ => return Err("issuer is not a DID".into()),
    };
    let set = proof_shape(credential, issuer)?;
    if let Source::Pinned(d) = keys.source {
        if d != issuer {
            return Err("issuer is not the expected issuer".into());
        }
    }
    let key = resolve_issuer_key_trusted(issuer, keys, opts.trusted_issuers)?;
    proofs_hold(credential, set, issuer, &key, keys.rule)?;
    if let Some(why) = window_reason(credential, opts.window, now_ns, opts.clock_skew_seconds) {
        return Err(why);
    }
    if let Some(trusted) = opts.trusted_issuers {
        if !trusted.contains(issuer) {
            return Err("issuer is not trusted".into());
        }
    }
    Ok(Verified {
        issuer: issuer.to_string(),
        subject: subject.clone(),
    })
}

/// The proof of `obj`: one Ed25519 proof (`None`), or a proof set of the
/// Ed25519 proof and one ML-DSA proof (its Ed25519 member). Every proof must
/// be an assertion by `issuer`.
pub(crate) fn proof_shape<'v>(
    obj: &'v Value,
    issuer: &str,
) -> core::result::Result<Option<&'v Value>, String> {
    match obj.get("proof") {
        Some(p @ Value::Object(_)) => match proof_unbound_reason(p, issuer) {
            Some(why) => Err(why.into()),
            None => Ok(None),
        },
        Some(Value::Array(items)) => {
            let members = match crate::hybrid::set_members(items) {
                Some(m) if m.mldsa.is_some() && m.slhdsa128.is_none() => m,
                _ => return Err(REASON_NOT_A_SET.into()),
            };
            for p in items {
                if let Some(why) = proof_unbound_reason(p, issuer) {
                    return Err(why.into());
                }
            }
            Ok(Some(members.eddsa))
        }
        _ => Err("no proof".into()),
    }
}

/// The reference to a signed record that another record carries (a wear
/// attestation's `prevProof`, a consent evidence's token list, a handover
/// acknowledgement's `handoverRef`).
///
/// - One proof: its `proofValue`, as before.
/// - A proof set of the Ed25519 proof and one ML-DSA proof: `u` and the
///   base64url (no padding) SHA-256 of the JCS form of
///   `{<cryptosuite>: <proofValue>}` over both members.
///
/// So changing or removing either proof of a set changes its reference, and a
/// set stripped to its Ed25519 proof gets that proof's own value, which never
/// equals the set's reference. Anything else (no proof, an empty proof value,
/// a list that is not that set) has no reference.
pub fn proof_reference(record: &Value) -> Option<String> {
    crate::nesting::deep_guard!(None; record);
    match record.get("proof")? {
        Value::Object(p) => p
            .get("proofValue")
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
            .map(String::from),
        Value::Array(items) => {
            let members = crate::hybrid::set_members(items)?;
            let mldsa = members.mldsa?;
            if members.slhdsa128.is_some() || items.len() != 2 {
                return None;
            }
            let mut by_suite = serde_json::Map::new();
            for p in [members.eddsa, mldsa] {
                let suite = p.get("cryptosuite").and_then(Value::as_str)?;
                let value = p
                    .get("proofValue")
                    .and_then(Value::as_str)
                    .filter(|v| !v.is_empty())?;
                by_suite.insert(suite.into(), Value::String(value.into()));
            }
            use sha2::{Digest, Sha256};
            let digest = Sha256::digest(crate::jcs::canonicalize(&Value::Object(by_suite)));
            Some(format!(
                "u{}",
                base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, digest)
            ))
        }
        _ => None,
    }
}

/// Whether `obj` is signed by `issuer` under `key`, following the
/// post-quantum rule `keys` carries: the shape of [`proof_shape`], then the
/// proofs it holds.
pub(crate) fn signed_by(
    obj: &Value,
    issuer: &str,
    key: &[u8],
    keys: Keys<'_>,
) -> core::result::Result<(), String> {
    let set = proof_shape(obj, issuer)?;
    proofs_hold(obj, set, issuer, key, keys.rule)
}

/// Why a `proof` array is refused: it is not the Ed25519 proof and one
/// ML-DSA proof.
pub const REASON_NOT_A_SET: &str = "proof is not a set of the Ed25519 proof and one ML-DSA proof";
/// Why a credential with the Ed25519 proof alone is refused under the rule.
pub const REASON_POST_QUANTUM_MISSING: &str = "a post-quantum proof is missing";
/// Why a proof set is refused when the checker knows no ML-DSA key.
pub const REASON_NO_MLDSA_KEY: &str =
    "no ML-DSA key for the issuer: pin it, or set requirePostQuantum to false";

/// The proofs of `credential` under `rule`. `set` is the Ed25519 member of a
/// proof set, or None for one Ed25519 proof. Under a rule that asks for the
/// post-quantum proof, or with the issuer's ML-DSA key known, a credential
/// needs both proofs, the ML-DSA one under that key. With no rule, or with
/// it off and no ML-DSA key known, one Ed25519 proof passes and a set counts
/// on its Ed25519 member.
fn proofs_hold(
    credential: &Value,
    set: Option<&Value>,
    issuer: &str,
    key: &[u8],
    rule: Option<&TrustPostQuantum>,
) -> core::result::Result<(), String> {
    let require = rule.is_some_and(|r| r.require);
    let mldsa = rule.and_then(|r| r.mldsa_keys.get(issuer));
    let held = match (set, mldsa) {
        (None, _) if require || mldsa.is_some() => {
            return Err(REASON_POST_QUANTUM_MISSING.into())
        }
        (None, _) => data_integrity::verify_proof(credential, key),
        (Some(_), Some(ml)) => crate::hybrid::verify_dual_signed_by(credential, issuer, key, ml),
        (Some(_), None) if require => return Err(REASON_NO_MLDSA_KEY.into()),
        (Some(eddsa), None) => {
            let mut alone = credential.clone();
            if let Some(o) = alone.as_object_mut() {
                o.insert("proof".into(), eddsa.clone());
            }
            data_integrity::verify_proof(&alone, key)
        }
    };
    match held {
        Ok(true) => Ok(()),
        Ok(false) => Err("proof does not verify".into()),
        Err(_) => Err("malformed proof".into()),
    }
}

/// Verify many credentials and keep the good ones as [`VerifiedPair`]s. With
/// `role_field`, a subject that names someone other than its issuer in that
/// field is dropped too.
///
/// A threshold counts distinct parties, so the caller must say which parties
/// exist: a key map (or resolver) in `keys`, or a non-empty member set in
/// `trusted`. With neither, nothing is collected, because any number of
/// freshly minted `did:key` identities would otherwise count. With a member
/// set, every issuer must be in it.
pub fn collect_verified(
    credentials: &[Value],
    keys: Keys<'_>,
    expected_type: &str,
    now_ns: i128,
    window: Window,
    role_field: Option<&str>,
    trusted: Option<&HashSet<String>>,
) -> Vec<VerifiedPair> {
    let mut out = Vec::new();
    if no_key_source(&keys) && !matches!(keys.source, Source::Pinned(_)) && trusted.is_none() {
        return out;
    }
    for c in credentials {
        // A credential nested past the no_std limit is skipped on its own,
        // like any other that does not verify; the rest of the batch counts.
        if crate::nesting::too_deep_here(c) {
            continue;
        }
        let v = match verify_robotics_credential(
            c,
            keys,
            Some(expected_type),
            now_ns,
            VerifyOptions {
                trusted_issuers: trusted,
                ..VerifyOptions::window(window)
            },
        ) {
            Ok(v) => v,
            Err(_) => continue,
        };
        if let Some(field) = role_field {
            if v.subject.get(field).and_then(|x| x.as_str()) != Some(v.issuer.as_str()) {
                continue;
            }
        }
        out.push(VerifiedPair {
            issuer: v.issuer,
            subject: v.subject,
            _sealed: (),
        });
    }
    out
}

/// The well-formed pairs (issuer starts with `did:`, subject an object).
pub fn iter_pairs(pairs: &[VerifiedPair]) -> impl Iterator<Item = (&str, &Value)> {
    pairs
        .iter()
        .filter(|p| p.issuer.starts_with("did:") && p.subject.is_object())
        .map(|p| (p.issuer.as_str(), &p.subject))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data_integrity::{sign, BuildProofOptions};
    use crate::keys::Ed25519KeyPair;
    use serde_json::json;

    const NOW: &str = "2026-06-01T00:00:00Z";

    fn signed(seed: &[u8], issuer: &str, vm: &str) -> Value {
        let cred = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential", "X"],
            "issuer": issuer,
            "validFrom": "2026-01-01T00:00:00Z",
            "credentialSubject": {"id": issuer},
        });
        sign(
            &cred,
            seed,
            &BuildProofOptions::new(vm.to_string(), "2026-01-01T00:00:00Z"),
        )
        .unwrap()
    }

    fn now() -> i128 {
        require_now(NOW).unwrap()
    }

    #[test]
    fn binds_did_web_issuer_to_its_map_key_only() {
        let seed = [3u8; 32];
        let pk = Ed25519KeyPair::from_seed(&seed).public_key().to_vec();
        let did = "did:web:a.example";
        let c = signed(&seed, did, "did:web:a.example#key-1");
        let opts = VerifyOptions::window(Window::FromRequired);
        assert!(
            verify_robotics_credential(&c, Keys::One(did, &pk), Some("X"), now(), opts).is_ok()
        );
        assert!(verify_robotics_credential(&c, Keys::Bare(&pk), Some("X"), now(), opts).is_err());
        assert!(verify_robotics_credential(
            &c,
            Keys::One("did:web:b", &pk),
            Some("X"),
            now(),
            opts
        )
        .is_err());
        let wrong_vm = signed(&seed, did, "did:web:evil.example#key-1");
        assert!(
            verify_robotics_credential(&wrong_vm, Keys::One(did, &pk), Some("X"), now(), opts)
                .is_err()
        );
    }

    #[test]
    fn did_key_issuer_uses_its_own_key() {
        let seed = [4u8; 32];
        let pk = Ed25519KeyPair::from_seed(&seed).public_key().to_vec();
        let did = crate::keys::ed25519_to_did_key(&pk).unwrap();
        let c = signed(
            &seed,
            &did,
            &crate::verification_method::ed25519_method(&did),
        );
        let opts = VerifyOptions::window(Window::FromRequired);
        // No key source: refused unless the caller names the issuer.
        assert!(verify_robotics_credential(&c, Keys::Embedded, Some("X"), now(), opts).is_err());
        assert!(verify_robotics_credential(&c, Keys::Pinned(&did), Some("X"), now(), opts).is_ok());
        assert!(verify_robotics_credential(
            &c,
            Keys::Pinned("did:key:z6MkOther"),
            Some("X"),
            now(),
            opts
        )
        .is_err());
        let named: HashSet<String> = [did.clone()].into_iter().collect();
        let empty: HashSet<String> = HashSet::new();
        let with = |t| VerifyOptions {
            trusted_issuers: Some(t),
            ..opts
        };
        assert!(
            verify_robotics_credential(&c, Keys::Embedded, Some("X"), now(), with(&named)).is_ok()
        );
        assert!(
            verify_robotics_credential(&c, Keys::Embedded, Some("X"), now(), with(&empty)).is_err()
        );
        let empty_map = BTreeMap::new();
        assert!(
            verify_robotics_credential(&c, Keys::Map(&empty_map), Some("X"), now(), opts).is_err()
        );
        assert!(verify_robotics_credential(&c, Keys::Bare(&pk), Some("X"), now(), opts).is_ok());
        let other = Ed25519KeyPair::from_seed(&[5u8; 32]).public_key().to_vec();
        assert!(
            verify_robotics_credential(&c, Keys::Bare(&other), Some("X"), now(), opts).is_err()
        );
    }

    #[test]
    fn did_key_proof_names_its_key_by_value_or_key_1_only() {
        let seed = [4u8; 32];
        let pk = Ed25519KeyPair::from_seed(&seed).public_key().to_vec();
        let did = crate::keys::ed25519_to_did_key(&pk).unwrap();
        let mb = did.strip_prefix("did:key:").unwrap().to_string();
        let other_mb =
            crate::keys::ed25519_to_did_key(&Ed25519KeyPair::from_seed(&[5u8; 32]).public_key())
                .unwrap()
                .strip_prefix("did:key:")
                .unwrap()
                .to_string();
        let opts = VerifyOptions::window(Window::FromRequired);
        let check = |vm: String| {
            verify_robotics_credential(
                &signed(&seed, &did, &vm),
                Keys::Pinned(&did),
                Some("X"),
                now(),
                opts,
            )
            .is_ok()
        };
        assert!(check(format!("{did}#{mb}")));
        assert!(check(format!("{did}#key-1")));
        assert!(!check(format!("{did}#{other_mb}")));
        assert!(!check(format!("{did}#k")));
        assert!(!check(did.clone()));
    }

    #[test]
    fn collect_needs_a_key_map_or_a_member_set() {
        let seed = [6u8; 32];
        let pk = Ed25519KeyPair::from_seed(&seed).public_key().to_vec();
        let did = crate::keys::ed25519_to_did_key(&pk).unwrap();
        let c = signed(
            &seed,
            &did,
            &crate::verification_method::ed25519_method(&did),
        );
        let creds = vec![c];
        let none = collect_verified(
            &creds,
            Keys::Embedded,
            "X",
            now(),
            Window::IfPresent,
            None,
            None,
        );
        assert!(none.is_empty());
        let members: HashSet<String> = [did.clone()].into_iter().collect();
        let some = collect_verified(
            &creds,
            Keys::Embedded,
            "X",
            now(),
            Window::IfPresent,
            None,
            Some(&members),
        );
        assert_eq!(some.len(), 1);
        assert_eq!(some[0].issuer(), did);
    }

    #[test]
    fn strict_ints_stop_at_two_to_the_53_minus_one() {
        assert!(is_strict_int(&serde_json::json!(9007199254740991_i64)));
        assert!(!is_strict_int(&serde_json::json!(9007199254740992_i64)));
        assert!(!is_strict_int(&serde_json::json!(-9007199254740992_i64)));
        assert!(!is_strict_int(
            &serde_json::from_str::<Value>("5.0").unwrap()
        ));
        assert!(!is_strict_int(&serde_json::json!(true)));
    }

    #[test]
    fn window_modes_and_strict_bounds() {
        let mut c = json!({"validFrom": "2026-01-01T00:00:00Z"});
        assert!(window_reason(&c, Window::Required, now(), 0).is_some());
        assert!(window_reason(&c, Window::FromRequired, now(), 0).is_none());
        c["validUntil"] = json!(5);
        assert!(window_reason(&c, Window::IfPresent, now(), 0).is_some());
        c["validUntil"] = json!("2025-01-01T00:00:00Z");
        assert!(window_reason(&c, Window::IfPresent, now(), 0).is_some());
        assert!(window_reason(&json!({}), Window::FromRequired, now(), 0).is_some());
        assert!(window_reason(&json!({}), Window::IfPresent, now(), 0).is_none());
    }
}

/// Test helpers shared by the robotics test modules.
#[cfg(test)]
pub(crate) mod test_keys {
    use super::*;

    /// A clock inside the windows the robotics tests build credentials with.
    pub const TNOW: &str = "2026-01-01T00:30:00Z";

    /// Trust `key` for the issuer the credential names (what a caller that
    /// already knows which party signed does with a `{did: key}` map).
    pub fn kd<'a>(credential: &'a Value, key: &'a [u8]) -> Keys<'a> {
        match issuer_id(credential.get("issuer")) {
            Some(i) => Keys::One(i, key),
            None => Keys::Bare(key),
        }
    }

    /// A resolver that returns `key` for any DID (a chain whose links share
    /// one signer, checked link by link).
    pub fn any_did(key: &[u8]) -> impl Fn(&str) -> Option<Vec<u8>> + '_ {
        move |_| Some(key.to_vec())
    }
}
