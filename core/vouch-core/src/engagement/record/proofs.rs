//! Signing a grant and checking its proofs (3.6), with the core's existing
//! Data Integrity code: `eddsa-jcs-2022`, or a proof set with ML-DSA-44
//! and/or SLH-DSA-SHA2-128s. Every key comes from the caller's own
//! configuration; nothing here reads a DID document or the network.

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{json, Map, Value};
use zeroize::Zeroize;

use super::codes;
use super::read::{self, refuse, R};
use crate::data_integrity::{self, BuildProofOptions};
use crate::engagement::names;
use crate::engagement::time;
use crate::hybrid::{self, PqSigner, Required, Suite};
use crate::pq::MlDsa44KeyPair;
use crate::slh::SlhDsa128KeyPair;

/// The keys a verifier pinned for a grant's issuer, and the suites it
/// requires (3.6, X5).
#[derive(Clone, Copy, Debug, Default)]
pub struct IssuerKeys<'a> {
    /// The issuer's Ed25519 key. For a `did:key` issuer, None means the
    /// DID's own key, and a pinned key must equal it (`key_mismatch`). Any
    /// other issuer needs it (`key_unavailable`).
    pub ed25519: Option<&'a [u8]>,
    /// The issuer's ML-DSA-44 key. Pinning it makes that proof required.
    pub mldsa44: Option<&'a [u8]>,
    /// The issuer's SLH-DSA-SHA2-128s key. Pinning it makes that proof
    /// required.
    pub slhdsa128: Option<&'a [u8]>,
    /// `requireSuites`: it only adds requirements.
    pub require: Required,
}

/// The members of a proof object, read only for their shape: strings, or
/// lists of strings (a proof's own `@context`).
fn proof_member_shape(v: &Value) -> bool {
    match v {
        Value::Object(m) => m.values().all(|x| match x {
            Value::String(_) => true,
            Value::Array(a) => a.iter().all(Value::is_string),
            _ => false,
        }),
        _ => false,
    }
}

/// The validator's check of `proof` (3.1): an object, or a non-empty list of
/// objects, whose members are strings or lists of strings. The proof checks
/// below read the rest. Bounding the shape bounds the work.
pub(super) fn check_shape(proof: &Value) -> R<()> {
    let ok = match proof {
        Value::Array(items) => {
            !items.is_empty() && items.len() <= 8 && items.iter().all(proof_member_shape)
        }
        other => proof_member_shape(other),
    };
    if ok {
        Ok(())
    } else {
        Err(refuse(
            codes::PROOF_INVALID,
            "/proof",
            "proof is one Data Integrity proof object, or a proof set: a list of them",
        ))
    }
}

fn members(proof: &Value) -> Vec<(String, &Map<String, Value>)> {
    match proof {
        Value::Array(items) => items
            .iter()
            .enumerate()
            .filter_map(|(i, v)| v.as_object().map(|m| (format!("/proof/{i}"), m)))
            .collect(),
        Value::Object(m) => vec![("/proof".into(), m)],
        _ => Vec::new(),
    }
}

/// Check a grant's proofs (3.6), in the record's order: present
/// (`proof_missing`); every `proofPurpose` is `assertionMethod`
/// (`proof_purpose_invalid`); every `verificationMethod` is a DID URL of
/// `issuer` (`proof_method_not_issuer`); every proof has `created`
/// (`proof_created_missing`), none after `now_ns` plus the skew
/// (`proof_created_in_future`); no `expires` (`proof_expires_not_allowed`);
/// no unknown or composite suite (`suite_refused`); a pinned post-quantum
/// key, or `require`, makes its proof required (`suite_required_missing`);
/// a key pinned for a `did:key` issuer's own suite equals the DID's key
/// (`key_mismatch`); every proof has a pinned key (`key_unavailable`) and
/// verifies with it (`proof_invalid`), through the core's grant proof check.
///
/// `skew_seconds` is the verification skew, 0 to 120
/// (`trust_input_invalid`). The grant is read as given: call
/// [`super::validate_grant`] first, as [`super::verify_grant`] does.
pub(super) fn check_grant_proofs(
    grant: &Value,
    keys: &IssuerKeys<'_>,
    now_ns: i128,
    skew_seconds: i64,
) -> Result<(), names::Refusal> {
    crate::nesting::deep_guard!(Err(super::too_deep_refusal()); grant);
    let skew = crate::time::check_clock_skew(skew_seconds).map_err(|e| {
        refuse(
            codes::TRUST_INPUT_INVALID,
            "",
            format!("verificationSkewSeconds: {e}"),
        )
    })?;
    let issuer = grant.get("issuer").and_then(Value::as_str).unwrap_or("");
    let Some(proof) = grant.get("proof") else {
        return Err(refuse(
            codes::PROOF_MISSING,
            "/proof",
            "the grant has no proof; sign it first",
        ));
    };
    let list = members(proof);
    let malformed = match proof {
        Value::Array(items) => items.is_empty() || list.len() != items.len(),
        Value::Object(_) => false,
        _ => true,
    };
    if malformed {
        return Err(refuse(
            codes::PROOF_INVALID,
            "/proof",
            "proof is one Data Integrity proof object, or a non-empty list of them",
        ));
    }
    for (path, m) in &list {
        if m.get("proofPurpose").and_then(Value::as_str) != Some("assertionMethod") {
            return Err(refuse(
                codes::PROOF_PURPOSE_INVALID,
                &format!("{path}/proofPurpose"),
                "every proof of a grant has proofPurpose assertionMethod",
            ));
        }
    }
    for (path, m) in &list {
        let named = m
            .get("verificationMethod")
            .and_then(Value::as_str)
            .is_some_and(|vm| !vm.is_empty())
            && crate::verification_method::proof_method_names(m, issuer);
        if !named {
            return Err(refuse(
                codes::PROOF_METHOD_NOT_ISSUER,
                &format!("{path}/verificationMethod"),
                format!("every proof's verificationMethod is a DID URL of the issuer, {issuer}"),
            ));
        }
    }
    for (path, m) in &list {
        if !m.contains_key("created") {
            return Err(refuse(
                codes::PROOF_CREATED_MISSING,
                &format!("{path}/created"),
                "every proof of a grant carries created, the time the client signed the scope",
            ));
        }
    }
    for (path, m) in &list {
        let cp = format!("{path}/created");
        let created = m
            .get("created")
            .and_then(Value::as_str)
            .map(crate::time::parse_protocol_time_ns);
        let Some(Ok(t)) = created else {
            return Err(refuse(
                codes::PROOF_INVALID,
                &cp,
                "created is a time such as 2026-04-17T12:00:00Z",
            ));
        };
        if t > now_ns.saturating_add(skew) {
            return Err(refuse(
                codes::PROOF_CREATED_IN_FUTURE,
                &cp,
                "this proof was created after the check time, beyond the allowed clock skew",
            ));
        }
    }
    for (path, m) in &list {
        if m.contains_key("expires") {
            return Err(refuse(
                codes::PROOF_EXPIRES_NOT_ALLOWED,
                &format!("{path}/expires"),
                "a grant's proof has no expires: validUntil bounds the grant",
            ));
        }
    }
    for (path, m) in &list {
        let suite = m
            .get("cryptosuite")
            .and_then(Value::as_str)
            .and_then(Suite::of);
        if suite.is_none() {
            return Err(refuse(
                codes::SUITE_REFUSED,
                &format!("{path}/cryptosuite"),
                format!(
                    "{}; a grant is signed with eddsa-jcs-2022, or a proof set of separate proofs",
                    hybrid::REASON_UNSUPPORTED_CRYPTOSUITE
                ),
            ));
        }
        if m.get("type").and_then(Value::as_str) != Some(data_integrity::PROOF_TYPE) {
            return Err(refuse(
                codes::PROOF_INVALID,
                &format!("{path}/type"),
                "every proof has type DataIntegrityProof",
            ));
        }
    }
    let suites: Vec<Suite> =
        match proof {
            Value::Object(_) => {
                if Suite::of_proof(proof) != Some(Suite::Eddsa) {
                    return Err(refuse(
                    codes::PROOF_INVALID,
                    "/proof",
                    "a single proof is eddsa-jcs-2022; post-quantum proofs come in a proof set \
                     beside it",
                ));
                }
                vec![Suite::Eddsa]
            }
            Value::Array(items) => match hybrid::set_members(items) {
                Some(s) => s.suites(),
                None => return Err(refuse(
                    codes::PROOF_INVALID,
                    "/proof",
                    "a proof set is one eddsa-jcs-2022 proof and at least one post-quantum proof, \
                     with one proof per suite",
                )),
            },
            _ => Vec::new(),
        };
    let mut required = keys.require;
    if keys.mldsa44.is_some() {
        required = required.with(Suite::Mldsa44);
    }
    if keys.slhdsa128.is_some() {
        required = required.with(Suite::Slhdsa128);
    }
    if !required.met_by(&suites) {
        return Err(refuse(
            codes::SUITE_REQUIRED_MISSING,
            "/proof",
            "the verifier requires a post-quantum proof this grant does not carry",
        ));
    }
    let did_key = if issuer.starts_with("did:key:") {
        crate::keys::did_key_to_ed25519(issuer).ok()
    } else {
        None
    };
    let ed25519: Vec<u8> =
        match (&did_key, keys.ed25519) {
            (Some(own), Some(pinned)) if own.as_slice() != pinned => {
                return Err(refuse(
                    codes::KEY_MISMATCH,
                    "/issuer",
                    "the Ed25519 key pinned for this did:key issuer is not the key the DID encodes",
                ))
            }
            (Some(own), _) => own.clone(),
            (None, Some(pinned)) => pinned.to_vec(),
            (None, None) => return Err(refuse(
                codes::KEY_UNAVAILABLE,
                "/issuer",
                "no Ed25519 key is pinned for this issuer; pin its keys at the enforcement point",
            )),
        };
    for (suite, key) in [
        (Suite::Mldsa44, keys.mldsa44),
        (Suite::Slhdsa128, keys.slhdsa128),
    ] {
        if suites.contains(&suite) && key.is_none() {
            return Err(refuse(
                codes::KEY_UNAVAILABLE,
                "/proof",
                format!(
                    "the grant carries a {} proof, but no key is pinned for it",
                    suite.id()
                ),
            ));
        }
    }
    let ok = crate::delegation::verify_grant_proof(
        grant,
        issuer,
        &ed25519,
        keys.mldsa44,
        keys.slhdsa128,
        required,
        now_ns,
        skew,
    );
    if !ok {
        return Err(refuse(
            codes::PROOF_INVALID,
            "/proof",
            "a proof does not verify with the issuer's pinned key",
        ));
    }
    Ok(())
}

/// What [`prepare_signing`] and [`sign_grant`] put in the proof.
#[derive(Clone, Copy)]
pub struct SignOptions<'a> {
    /// The proof's `verificationMethod`: a DID URL of the issuer.
    pub verification_method: &'a str,
    /// The proof's `created`, a canonical grant time.
    pub created: &'a str,
    /// An ML-DSA-44 key, for a proof set.
    pub mldsa44: Option<PqSigner<'a, MlDsa44KeyPair>>,
    /// An SLH-DSA-SHA2-128s key, for a proof set.
    pub slhdsa128: Option<PqSigner<'a, SlhDsa128KeyPair>>,
}

impl<'a> SignOptions<'a> {
    /// Options for one `eddsa-jcs-2022` proof.
    pub fn new(verification_method: &'a str, created: &'a str) -> SignOptions<'a> {
        SignOptions {
            verification_method,
            created,
            mldsa44: None,
            slhdsa128: None,
        }
    }
}

fn check_options(grant: &Value, verification_method: &str, created: &str) -> R<Value> {
    super::body::validate(grant)?;
    let mut unsigned = grant.clone();
    if let Some(m) = unsigned.as_object_mut() {
        m.remove("proof");
    }
    // The grant must validate (3.6), and the validator counts its size
    // (3.9). The proof it carries is replaced, so the form without it is
    // measured here; signing measures the signed form again.
    super::grant_size(&unsigned)?;
    let issuer = grant.get("issuer").and_then(Value::as_str).unwrap_or("");
    let mut probe = Map::new();
    probe.insert("verificationMethod".into(), json!(verification_method));
    probe.insert("cryptosuite".into(), json!(data_integrity::CRYPTOSUITE_ID));
    if verification_method.is_empty()
        || !crate::verification_method::proof_method_names(&probe, issuer)
    {
        return Err(refuse(
            codes::PROOF_METHOD_NOT_ISSUER,
            "/proof/verificationMethod",
            format!("the verificationMethod is a DID URL of the issuer, {issuer}"),
        ));
    }
    time::parse_grant_time(created, "/proof/created").map_err(read::from_time)?;
    Ok(unsigned)
}

/// The signing input of a grant's `eddsa-jcs-2022` proof, for a signer whose
/// key lives elsewhere (3.6): `{"grant", "proof", "signingInput"}`, where
/// `proof` has no `proofValue` and `signingInput` is the 64 bytes to sign,
/// in base64. The signer sets `proofValue` to "z" and the base58btc
/// signature, and attaches the proof to the grant. The grant must validate.
pub(super) fn prepare_signing(
    grant: &Value,
    verification_method: &str,
    created: &str,
) -> Result<Value, names::Refusal> {
    crate::nesting::deep_guard!(Err(super::too_deep_refusal()); grant);
    use base64::{engine::general_purpose::STANDARD, Engine};
    let unsigned = check_options(grant, verification_method, created)?;
    let mut proof = Map::new();
    proof.insert("type".into(), json!(data_integrity::PROOF_TYPE));
    proof.insert("cryptosuite".into(), json!(data_integrity::CRYPTOSUITE_ID));
    proof.insert("created".into(), json!(created));
    proof.insert("verificationMethod".into(), json!(verification_method));
    proof.insert("proofPurpose".into(), json!("assertionMethod"));
    data_integrity::add_document_context(&unsigned, &mut proof);
    let input = data_integrity::hash_data(&unsigned, &proof)
        .map_err(|e| refuse(codes::PROOF_INVALID, "/proof", format!("{e}")))?;
    Ok(json!({
        "grant": unsigned,
        "proof": Value::Object(proof),
        "signingInput": STANDARD.encode(input),
    }))
}

/// Sign a grant with an Ed25519 seed, and with the post-quantum keys the
/// options name (a proof set), replacing any proof. The grant must validate.
/// The seed is wiped before this returns, whatever the outcome.
pub(super) fn sign_grant(
    grant: &Value,
    seed: &mut [u8; 32],
    opts: &SignOptions<'_>,
) -> Result<Value, names::Refusal> {
    let out = sign_inner(grant, seed, opts);
    seed.zeroize();
    out
}

/// Round 12 F12-7: the 1 MiB limit counts the proofs (3.9), so a grant
/// built near the limit can be too large once signed. Signing refuses it
/// (`too_large`) rather than return a grant every validator refuses.
fn sign_inner(grant: &Value, seed: &[u8; 32], opts: &SignOptions<'_>) -> R<Value> {
    let signed = sign_unchecked(grant, seed, opts)?;
    super::grant_size(&signed).map_err(|mut e| {
        e.detail = format!(
            "once signed, {}; the limit counts the proofs, so make the grant smaller, for \
             example by merging entries or shortening text",
            e.detail
        );
        e
    })?;
    Ok(signed)
}

fn sign_unchecked(grant: &Value, seed: &[u8; 32], opts: &SignOptions<'_>) -> R<Value> {
    crate::nesting::deep_guard!(Err(super::too_deep_refusal()); grant);
    let unsigned = check_options(grant, opts.verification_method, opts.created)?;
    let crypto =
        |e: crate::error::CoreError| refuse(codes::PROOF_INVALID, "/proof", format!("{e}"));
    if opts.mldsa44.is_none() && opts.slhdsa128.is_none() {
        data_integrity::sign(
            &unsigned,
            seed,
            &BuildProofOptions::new(opts.verification_method, opts.created),
        )
        .map_err(crypto)
    } else {
        for pq in [
            opts.mldsa44.map(|p| p.verification_method),
            opts.slhdsa128.map(|p| p.verification_method),
        ]
        .into_iter()
        .flatten()
        {
            let mut probe = Map::new();
            probe.insert("verificationMethod".into(), json!(pq));
            probe.insert("cryptosuite".into(), json!(Suite::Mldsa44.id()));
            let issuer = grant.get("issuer").and_then(Value::as_str).unwrap_or("");
            if !crate::verification_method::proof_method_names(&probe, issuer) {
                return Err(refuse(
                    codes::PROOF_METHOD_NOT_ISSUER,
                    "/proof/verificationMethod",
                    format!("every verificationMethod is a DID URL of the issuer, {issuer}"),
                ));
            }
        }
        hybrid::sign_set(
            &unsigned,
            seed,
            opts.verification_method,
            opts.mldsa44,
            opts.slhdsa128,
            opts.created,
        )
        .map_err(crypto)
    }
}
