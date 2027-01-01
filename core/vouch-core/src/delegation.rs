//! Delegation links and time-bound chain validation.
//!
//! A delegation link carries an issuer, subject, intent, and an optional
//! validity window (Specification 9.2). Time-bound validation enforces that each
//! link's window is within its parent's (time attenuation, 9.3 step 6) and that
//! the current instant is within the narrowest link's window. The full v1.7
//! capability-attenuation rule across the other dimensions lives with the SDKs;
//! this core provides the link structure plus the deterministic temporal checks.

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::collections::BTreeMap;

use serde_json::{json, Map, Value};

use crate::attenuation;
use crate::data_integrity;
use crate::delegatee_keys::{self, ChainWalk, NamedKeys};
use crate::error::{CoreError, Result};
use crate::grant_chain;
use crate::hybrid;
use crate::multikey;
use crate::time::{check_clock_skew, parse_protocol_time_ns, window_state_ns, WindowState};

/// Inputs for one delegation link.
#[derive(Debug, Clone)]
pub struct DelegationLinkInput {
    pub issuer: String,
    pub subject: String,
    pub intent: Value,
    pub valid_from: Option<String>,
    pub valid_until: Option<String>,
    pub parent_proof_value: Option<String>,
}

/// Build a delegation link object (field order matches the SDK).
pub fn build_delegation_link(input: &DelegationLinkInput) -> Value {
    crate::nesting::deep_guard!(Value::Null; input);
    let mut link = Map::new();
    link.insert("issuer".into(), json!(input.issuer));
    link.insert("subject".into(), json!(input.subject));
    link.insert("intent".into(), input.intent.clone());
    if let Some(vf) = &input.valid_from {
        link.insert("validFrom".into(), json!(vf));
    }
    if let Some(vu) = &input.valid_until {
        link.insert("validUntil".into(), json!(vu));
    }
    if let Some(pp) = &input.parent_proof_value {
        link.insert("parentProofValue".into(), json!(pp));
    }
    Value::Object(link)
}

/// A link's window bound: absent is open, a protocol-time string is parsed,
/// and anything else (null, a number, an object) is an error.
fn link_bound(obj: &Map<String, Value>, key: &str) -> Result<Option<i128>> {
    match obj.get(key) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(parse_protocol_time_ns(s)?)),
        Some(_) => Err(CoreError::Json(format!(
            "delegation link {key} must be a time string"
        ))),
    }
}

fn link_window(link: &Value) -> Result<(Option<i128>, Option<i128>)> {
    let obj = link
        .as_object()
        .ok_or_else(|| CoreError::Json("delegation link must be an object".into()))?;
    Ok((
        link_bound(obj, "validFrom")?,
        link_bound(obj, "validUntil")?,
    ))
}

/// Validate the time-bound rule over a chain ordered root -> leaf. Every
/// link's window must sit inside the window of EVERY link above it (the
/// running intersection, so a middle link with no window does not detach the
/// leaf from the root's window), no window may be inverted, and `now_iso` must
/// fall inside the intersection of all the windows (allowing the skew).
/// Returns Ok(true) if the chain is time-valid. Errors on a bound that is not a
/// time string, a malformed time, or a skew outside 0..120 seconds.
pub fn verify_chain_time_bound(
    chain: &[Value],
    now_iso: &str,
    clock_skew_seconds: i64,
) -> Result<bool> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); chain);
    let skew = check_clock_skew(clock_skew_seconds)?;
    let now = parse_protocol_time_ns(now_iso)?;
    let mut eff_from: Option<i128> = None;
    let mut eff_until: Option<i128> = None;

    for link in chain {
        let (vf, vu) = link_window(link)?;
        if let (Some(f), Some(u)) = (vf, vu) {
            if f > u {
                return Ok(false); // inverted window
            }
        }
        if let (Some(f), Some(ef)) = (vf, eff_from) {
            if f < ef {
                return Ok(false); // starts before an ancestor
            }
        }
        if let (Some(u), Some(eu)) = (vu, eff_until) {
            if u > eu {
                return Ok(false); // ends after an ancestor
            }
        }
        if let Some(f) = vf {
            eff_from = Some(eff_from.map_or(f, |cur| cur.max(f)));
        }
        if let Some(u) = vu {
            eff_until = Some(eff_until.map_or(u, |cur| cur.min(u)));
        }
    }
    Ok(window_state_ns(now, eff_from, eff_until, skew) == WindowState::Ok)
}

// ---------------------------------------------------------------------------
// Delegation chain verification (Specification 9.3)
// ---------------------------------------------------------------------------
//
// A faithful port of `vouch.verifier.verify_delegation_chain` (Python is the
// reference). Every step and reason code matches it exactly; the shared vectors
// in `test-vectors/delegation-chain/vector.json` are the contract.

/// Map a signed Vouch credential onto the six-dimension link shape that
/// `attenuation::non_expansion` compares: action / target / resource, and the
/// amount and its currency, from `credentialSubject.intent`, time from
/// `validFrom` / `validUntil`, rate and policy from `intent.rate` /
/// `intent.policy`, subject from `intent.delegatee`.
pub fn capability_view(credential: &Value, include_time: bool) -> Value {
    crate::nesting::deep_guard!(Value::Null; credential);
    let intent = credential
        .get("credentialSubject")
        .and_then(|s| s.get("intent"))
        .and_then(|i| i.as_object())
        .cloned()
        .unwrap_or_default();
    let mut view = Map::new();
    view.insert(
        "issuer".into(),
        issuer_did(credential)
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    view.insert(
        "subject".into(),
        intent.get("delegatee").cloned().unwrap_or(Value::Null),
    );
    let mut dims = Map::new();
    for k in ["action", "target", "resource", "amount", "currency"] {
        if let Some(v) = intent.get(k) {
            dims.insert(k.into(), v.clone());
        }
    }
    view.insert("intent".into(), Value::Object(dims));
    if include_time {
        for k in ["validFrom", "validUntil"] {
            if let Some(v) = credential.get(k) {
                view.insert(k.into(), v.clone());
            }
        }
    }
    for k in ["rate", "policy"] {
        if let Some(v) = intent.get(k) {
            view.insert(k.into(), v.clone());
        }
    }
    Value::Object(view)
}

/// The issuer DID of a grant or credential: the `issuer` string, or the `id` of
/// an issuer object. An array or any other shape has no issuer.
fn issuer_did(credential: &Value) -> Option<String> {
    crate::credentials::issuer_did(credential).map(String::from)
}

/// The Ed25519 key of a grant issuer: from the caller's map, else (for a
/// `did:key`) the key the DID encodes. For a `did:key` issuer a key in the
/// caller's map must equal the DID's own key, and a `did:key` that does not
/// decode resolves to nothing.
fn resolve_chain_key(did: &str, root_keys: &BTreeMap<String, Vec<u8>>) -> Option<Vec<u8>> {
    let from_did = match did.strip_prefix("did:key:") {
        Some(mk) => {
            let decoded = multikey::decode(mk).ok()?;
            if decoded.algorithm != "Ed25519" {
                return None;
            }
            Some(decoded.raw_key)
        }
        None => None,
    };
    // A key the caller named that the strict Ed25519 rules refuse is no key
    // (it stays the only key named for that DID).
    let given = root_keys.get(did);
    if given.is_some_and(|k| crate::keys::strict_verifying_key(k).is_err()) {
        return None;
    }
    match (given, from_did) {
        (Some(k), Some(d)) => (k == &d).then_some(d),
        (Some(k), None) => Some(k.clone()),
        (None, d) => d,
    }
}

/// The keys a grant's signature is checked with.
struct GrantIssuerKeys {
    ed25519: Vec<u8>,
    mldsa: Option<Vec<u8>>,
    slhdsa128: Option<Vec<u8>>,
    /// The proofs the issuer's document requires on its grant: one for each
    /// post-quantum assertion key it publishes.
    requires: hybrid::Required,
    /// The ML-DSA key is the one a job card names for its own signer.
    mldsa_from_card: bool,
}

/// A grant issuer's keys, in the reference's order: the caller's key for the
/// DID (`grant_keys`) or its did:key first; else, for a did:webvh issuer
/// whose log the caller gave (`opts.grant_logs`), the keys the latest
/// verified state lists for the verificationMethods the grant's proof names.
/// A post-quantum key the caller gave (`opts.mldsa_keys`,
/// `opts.slhdsa_keys`, a pinned key or a key resolver's answer) comes before
/// the state's, and makes that suite's proof required on the grant, exactly
/// as a key the issuer's document publishes does. None when no Ed25519 key
/// is found.
fn grant_issuer_keys(
    issuer: &str,
    grant: &Value,
    grant_keys: &BTreeMap<String, Vec<u8>>,
    opts: &ChainOptions,
    named: &NamedKeys,
) -> Option<GrantIssuerKeys> {
    // The keys the grant above names for this issuer, after the caller's.
    let by_grant = named.get(issuer);
    let named_requires = delegatee_keys::required(named, issuer);
    // A post-quantum key known for the grant issuer is a key whose proof the
    // grant must carry: otherwise it could be stripped, and the grant would
    // stand on its Ed25519 proof alone. An unusable answer (an empty key)
    // keeps the requirement and checks nothing, so the grant is refused.
    let pinned_mldsa = opts.mldsa_keys.is_some_and(|m| m.contains_key(issuer));
    // A job card names its owner's ML-DSA key. With no key given for the
    // owner, that key checks the card's ML-DSA proof, and the proof is
    // required, so it cannot be stripped. A key the caller gives (a pin) or
    // the owner's DID document publishes comes first: a card made with
    // another key is then refused. A key the card names for itself is only
    // as strong as the Ed25519 proof over it, so with `require_pq` it counts
    // for nothing: only a pinned or published key does.
    let card_mldsa =
        crate::job::root_card_mldsa(grant).filter(|_| !pinned_mldsa && !opts.require_pq);
    let given_requires = hybrid::Required {
        post_quantum: false,
        mldsa: pinned_mldsa || card_mldsa.is_some() || named_requires.mldsa,
        mldsa_levels: 0,
        slhdsa128: opts.slhdsa_keys.is_some_and(|m| m.contains_key(issuer))
            || named_requires.slhdsa128,
    };
    let pinned = delegatee_keys::given_or_named(
        opts.mldsa_keys.and_then(|m| m.get(issuer)),
        by_grant.and_then(|k| k.mldsa.as_ref()),
    );
    let given_slhdsa = delegatee_keys::given_or_named(
        opts.slhdsa_keys.and_then(|m| m.get(issuer)),
        by_grant.and_then(|k| k.slhdsa128.as_ref()),
    );
    let has_document = issuer.starts_with("did:web:") || crate::did_webvh::is_did_webvh(issuer);
    let fetched = opts
        .grant_documents
        .filter(|_| has_document)
        .and_then(|docs| docs.get(issuer));
    let methods = crate::credentials::proof_methods(grant);
    if let Some(ed25519) = resolve_chain_key(issuer, grant_keys) {
        // A pinned Ed25519 key settles the Ed25519 key only. The post-quantum
        // keys the issuer's DID document or log publishes are still read and
        // their proofs still required, when the document or log is here.
        let state = match fetched {
            Some(document) => Some(document.clone()),
            None if crate::did_webvh::is_did_webvh(issuer) => match opts.grant_logs {
                Some(logs) => match logs.resolve(issuer) {
                    None => None,
                    Some(Ok(resolved)) => Some(resolved.document),
                    // A log handed over that does not verify: the issuer's
                    // keys cannot be read, so the grant is refused.
                    Some(Err(_)) => return None,
                },
                None => None,
            },
            None => None,
        };
        let Some(state) = state else {
            return Some(GrantIssuerKeys {
                ed25519,
                mldsa_from_card: pinned.is_none() && card_mldsa.is_some(),
                mldsa: pinned.or(card_mldsa),
                slhdsa128: given_slhdsa,
                requires: given_requires,
            });
        };
        // A document that is not the issuer's own says nothing about its
        // keys: refused rather than read as publishing none.
        if state.get("id").and_then(Value::as_str) != Some(issuer) {
            return None;
        }
        let keys = crate::did_document::proof_keys_for(
            &state,
            issuer,
            crate::did_document::ProofMethodRefs {
                ed25519: None,
                mldsa: methods.mldsa.as_deref(),
                slhdsa128: methods.slhdsa128.as_deref(),
            },
        );
        let published = keys.required();
        return Some(GrantIssuerKeys {
            ed25519,
            // A pin, then the key the document publishes, then the card's.
            mldsa_from_card: pinned.is_none() && keys.mldsa.is_none() && card_mldsa.is_some(),
            mldsa: pinned.or(keys.mldsa).or(card_mldsa),
            slhdsa128: given_slhdsa.or(keys.slhdsa128),
            requires: hybrid::Required {
                post_quantum: false,
                mldsa: published.mldsa || given_requires.mldsa,
                mldsa_levels: 0,
                slhdsa128: published.slhdsa128 || given_requires.slhdsa128,
            },
        });
    }
    if grant_keys.contains_key(issuer) {
        return None;
    }
    let state = match fetched {
        Some(document) => document.clone(),
        None if crate::did_webvh::is_did_webvh(issuer) => {
            opts.grant_logs?.resolve(issuer)?.ok()?.document
        }
        None => return None,
    };
    let keys = crate::did_document::proof_keys_for(
        &state,
        issuer,
        crate::did_document::ProofMethodRefs {
            ed25519: methods.ed25519.as_deref(),
            mldsa: methods.mldsa.as_deref(),
            slhdsa128: methods.slhdsa128.as_deref(),
        },
    );
    let published = keys.required();
    let requires = hybrid::Required {
        post_quantum: published.post_quantum,
        mldsa: published.mldsa || given_requires.mldsa,
        mldsa_levels: 0,
        slhdsa128: published.slhdsa128 || given_requires.slhdsa128,
    };
    Some(GrantIssuerKeys {
        ed25519: keys.ed25519?,
        // A pin, then the key the document publishes, then the card's.
        mldsa_from_card: pinned.is_none() && keys.mldsa.is_none() && card_mldsa.is_some(),
        mldsa: pinned.or(keys.mldsa).or(card_mldsa),
        slhdsa128: given_slhdsa.or(keys.slhdsa128),
        requires,
    })
}

/// The Ed25519 key a grant's signature is checked with, as the chain check
/// resolves it (see [`verify_delegation_chain_with`]), or None.
pub(crate) fn grant_ed25519_key(
    issuer: &str,
    grant: &Value,
    grant_keys: &BTreeMap<String, Vec<u8>>,
    opts: &ChainOptions,
) -> Option<Vec<u8>> {
    // The Ed25519 key never comes from a grant.
    grant_issuer_keys(issuer, grant, grant_keys, opts, &NamedKeys::new()).map(|k| k.ed25519)
}

/// Whether a grant that verified carries an ML-DSA proof with no key known
/// for its giver, neither here nor from the grant above it (`named`).
pub(crate) fn grant_mldsa_unkeyed(
    issuer: &str,
    grant: &Value,
    grant_keys: &BTreeMap<String, Vec<u8>>,
    opts: &ChainOptions,
    named: &NamedKeys,
) -> bool {
    let key = grant_issuer_keys(issuer, grant, grant_keys, opts, named).and_then(|k| k.mldsa);
    unkeyed_mldsa(&hybrid::proof_suites(grant), &key)
}

/// The proof value a link binds to its parent: the eddsa-jcs-2022 member of a
/// proof set, else the first proof value, else a single proof's value.
pub(crate) fn parent_proof_binding_value(grant: &Value) -> String {
    match grant.get("proof") {
        Some(Value::Array(items)) => {
            for p in items {
                if p.get("cryptosuite").and_then(|v| v.as_str())
                    == Some(data_integrity::CRYPTOSUITE_ID)
                {
                    return p
                        .get("proofValue")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                }
            }
            for p in items {
                if let Some(v) = p.get("proofValue").and_then(|v| v.as_str()) {
                    if !v.is_empty() {
                        return v.to_string();
                    }
                }
            }
            String::new()
        }
        Some(Value::Object(p)) => p
            .get("proofValue")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        _ => String::new(),
    }
}

/// Check a grant's proof with the top-level proof rules.
///
/// Every member is an object with type "DataIntegrityProof", a known
/// cryptosuite, proofPurpose "assertionMethod", a verificationMethod of the
/// grant issuer's DID, a proofValue, a valid `created` and an `expires` (when
/// present) that has not passed. The shape is one `eddsa-jcs-2022` proof, or
/// a set of exactly one `eddsa-jcs-2022` member and one member of each
/// post-quantum suite it carries ([`hybrid::set_members`]). The earlier
/// composite proof is refused. The Ed25519 proof always verifies with `key`,
/// and every post-quantum member needs its key and must verify with it (a
/// member whose key is not known fails the grant). When `required` asks for
/// anything post-quantum, a single classical proof fails and every suite it
/// names must be in the set.
#[allow(clippy::too_many_arguments)]
fn verify_grant_proof(
    grant: &Value,
    issuer: &str,
    key: &[u8],
    mldsa_key: Option<&[u8]>,
    slhdsa_key: Option<&[u8]>,
    required: hybrid::Required,
    now: i128,
    skew: i128,
) -> bool {
    if !grant_proof_well_formed(grant, issuer, now, skew) {
        return false;
    }
    match grant.get("proof") {
        Some(Value::Object(_)) => {
            !required.any() && matches!(data_integrity::verify_proof(grant, key), Ok(true))
        }
        Some(Value::Array(items)) => {
            let Some(members) = hybrid::set_members(items) else {
                return false;
            };
            if !required.met_by(&members.suites()) {
                return false;
            }
            // Every proof present names a key of the issuer's and verifies
            // with it: a post-quantum proof whose key is not known fails the
            // grant, required or not.
            matches!(
                hybrid::verify_set(grant, key, mldsa_key, slhdsa_key),
                Ok(true)
            )
        }
        _ => false,
    }
}

/// The checks of [`verify_grant_proof`] that need no key: every member passes
/// the top-level proof rules, and the shape is one `eddsa-jcs-2022` proof or
/// a proof set ([`hybrid::set_members`]). The earlier composite proof, like
/// every other single proof object, is refused.
fn grant_proof_well_formed(grant: &Value, issuer: &str, now: i128, skew: i128) -> bool {
    let Some(proof) = grant.get("proof") else {
        return false;
    };
    let members: Vec<&Value> = match proof {
        Value::Array(items) => items.iter().collect(),
        other => vec![other],
    };
    if members.is_empty()
        || !members.iter().all(|m| {
            crate::credentials::proof_member_ok(m, issuer, now, skew)
                && crate::credentials::proof_has_created(m)
        })
    {
        return false;
    }
    match proof {
        Value::Object(_) => hybrid::Suite::of_proof(proof) == Some(hybrid::Suite::Eddsa),
        Value::Array(items) => hybrid::set_members(items).is_some(),
        _ => false,
    }
}

/// What a signer holds to check the grants above it with: the keys and DID
/// documents of their issuers, by DID. A did:key issuer needs none for its
/// Ed25519 proof. Nothing here is looked up.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KnownGrantKeys {
    /// Ed25519 keys (32 raw bytes; empty: the caller named something that is
    /// not a usable key, so nothing that issuer signed is accepted).
    pub ed25519: BTreeMap<String, Vec<u8>>,
    /// ML-DSA-44 keys, with the same rule. A key here makes that proof
    /// required on the issuer's grants, as it does for a verifier.
    pub mldsa: BTreeMap<String, Vec<u8>>,
    /// SLH-DSA-SHA2-128s keys, with the same rules.
    pub slhdsa128: BTreeMap<String, Vec<u8>>,
    /// did:web and did:webvh DID documents.
    pub documents: BTreeMap<String, Value>,
}

/// What a signer could not check on a grant, because the issuer's key is not
/// at hand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unchecked {
    /// The issuer's Ed25519 key is not known, so its signature was not read.
    Signature,
    /// The Ed25519 proof verifies; a post-quantum proof has no key here.
    PostQuantumProof,
}

impl Unchecked {
    pub fn as_str(&self) -> &'static str {
        match self {
            Unchecked::Signature => "signature",
            Unchecked::PostQuantumProof => "post-quantum proof",
        }
    }
}

/// The part of the verifier's check of one grant that reads its envelope and
/// its proofs ([`verify_delegation_chain_with`]), for a signer about to sign
/// under it. The grant's window and status are left to the verifier: a grant
/// may start later.
///
/// `Ok(None)`: every proof verifies. `Ok(Some(what))`: nothing at hand speaks
/// against the grant, and `what` could not be checked. `Err(reason)`: the
/// verifier would refuse it with this reason.
pub fn check_grant_for_signing(
    grant: &Value,
    now: i128,
    skew: i128,
    known: &KnownGrantKeys,
) -> core::result::Result<Option<Unchecked>, &'static str> {
    crate::nesting::deep_guard!(Err(crate::nesting::TOO_DEEP); grant, known);
    check_grant_naming(grant, now, skew, known, &mut NamedKeys::new())
}

/// [`check_grant_for_signing`] for one grant of a chain read from the root
/// down: `named` holds the keys the grants above it name, and takes the ones
/// this grant names.
pub(crate) fn check_grant_naming(
    grant: &Value,
    now: i128,
    skew: i128,
    known: &KnownGrantKeys,
    named: &mut NamedKeys,
) -> core::result::Result<Option<Unchecked>, &'static str> {
    const INVALID: &str = "delegation_signature_invalid";
    const UNRESOLVED: &str = "delegation_issuer_key_unresolved";
    if crate::credentials::check_envelope_as(grant, crate::credentials::SubjectRole::Grant)
        .and_then(|()| crate::credentials::check_vouch_version(grant))
        .and_then(|()| crate::credentials::check_intent_resource(grant))
        .is_err()
    {
        return Err(crate::grant_chain::REASON_MALFORMED);
    }
    let Some(issuer) = issuer_did(grant) else {
        return Err(crate::grant_chain::REASON_MALFORMED);
    };
    let issuer = issuer.as_str();
    if !grant_proof_well_formed(grant, issuer, now, skew) {
        return Err(INVALID);
    }
    let carried = hybrid::proof_suites(grant);
    // A post-quantum key held for the issuer makes its proof required, also
    // when its Ed25519 key is not at hand.
    let held = hybrid::Required {
        post_quantum: false,
        mldsa: known.mldsa.contains_key(issuer),
        mldsa_levels: 0,
        slhdsa128: known.slhdsa128.contains_key(issuer),
    };
    if !held.met_by(&carried) {
        return Err(INVALID);
    }
    let opts = ChainOptions {
        grant_keys: Some(&known.ed25519),
        mldsa_keys: Some(&known.mldsa),
        slhdsa_keys: Some(&known.slhdsa128),
        grant_documents: Some(&known.documents),
        // The signer checks a job card with the owner's ML-DSA key the card
        // names, so a card whose ML-DSA proof was taken off is refused here
        // too. The guard still decides with pinned keys only.
        require_pq: false,
        ..Default::default()
    };
    let has_document = known.documents.contains_key(issuer);
    let Some(keys) = grant_issuer_keys(issuer, grant, &known.ed25519, &opts, named) else {
        // A did:key carries its key, and a key or a document at hand was
        // read: none of them has the key the proof names.
        if issuer.starts_with("did:key:") || known.ed25519.contains_key(issuer) || has_document {
            return Err(UNRESOLVED);
        }
        return Ok(Some(Unchecked::Signature));
    };
    let unkeyed = |suite, key: &Option<Vec<u8>>| carried.contains(&suite) && key.is_none();
    // A post-quantum proof with no key: the issuer's document would list it,
    // and a key held for the issuer that is not usable checks nothing.
    if unkeyed_mldsa(&carried, &keys.mldsa) || unkeyed(hybrid::Suite::Slhdsa128, &keys.slhdsa128) {
        if has_document
            || held.mldsa && keys.mldsa.is_none()
            || held.slhdsa128 && keys.slhdsa128.is_none()
            || !keys.requires.met_by(&carried)
        {
            return Err(INVALID);
        }
        return match hybrid::verify_set_known_keys(
            grant,
            &keys.ed25519,
            keys.mldsa.as_deref(),
            keys.slhdsa128.as_deref(),
        ) {
            Ok(true) => Ok(Some(Unchecked::PostQuantumProof)),
            _ => Err(INVALID),
        };
    }
    if verify_grant_proof(
        grant,
        issuer,
        &keys.ed25519,
        keys.mldsa.as_deref(),
        keys.slhdsa128.as_deref(),
        keys.requires,
        now,
        skew,
    ) {
        delegatee_keys::note(
            named,
            grant,
            trusted_post_quantum(&carried, &keys, hybrid::Required::default()),
            false,
            Some(&known.mldsa),
            Some(&known.slhdsa128),
        )?;
        Ok(None)
    } else {
        Err(INVALID)
    }
}

/// Whether a verified grant carries a post-quantum proof checked with a key
/// that did not come from the grant itself.
fn trusted_post_quantum(
    carried: &[hybrid::Suite],
    keys: &GrantIssuerKeys,
    only_asked: hybrid::Required,
) -> bool {
    carried.iter().any(|suite| match suite.mldsa_level() {
        Some(_) => keys.mldsa.is_some() && !keys.mldsa_from_card && !only_asked.mldsa,
        None => {
            *suite == hybrid::Suite::Slhdsa128 && keys.slhdsa128.is_some() && !only_asked.slhdsa128
        }
    })
}

fn first_64(s: &str) -> String {
    s.chars().take(64).collect()
}

/// The reason a chain is refused when the caller named no trusted starting
/// point (trusted roots) for it.
pub const REASON_TRUSTED_ROOTS_REQUIRED: &str =
    "the chain's starting point is not trusted: pass trusted roots";

/// The reason a chain is refused by the verifier's resource guard or an
/// explicit budget the caller set.
pub const REASON_BUDGET_EXCEEDED: &str = "verifier_budget_exceeded";

/// An encoded delegation chain (its JCS form) larger than this is refused
/// before any signature is checked. This is a resource guard only: there is no
/// fixed depth limit, since a chain is limited by narrowing scope, never by its
/// number of links.
pub const MAX_CHAIN_BYTES: usize = attenuation::MAX_CHAIN_BYTES;

/// A trusted root as the caller wrote it, as a DID, read exactly as the Python
/// reference reads it ([`crate::did_web::normalize_root`]): a bare domain such
/// as "yourcompany.com" means "did:web:yourcompany.com" ("host:8443" means
/// "did:web:host%3A8443"); a full DID is used as it is. None when the root is
/// neither (an IP literal, a URL, a trailing dot, a bad port, ...).
pub fn root_did(root: &str) -> Option<String> {
    crate::did_web::normalize_root(root).ok()
}

/// True when the caller's trusted root names `issuer` exactly (see
/// [`root_did`]); a root that does not parse names nobody.
pub fn root_matches(root: &str, issuer: &str) -> bool {
    root_did(root).as_deref() == Some(issuer)
}

/// How a verifier checks an embedded delegation chain.
///
/// The default requires the post-quantum profile (`require_pq` true), as
/// every verifier does since 5.0: a caller that accepts Ed25519-only
/// credentials and grants says so with `require_pq: false`.
#[derive(Debug, Clone, Copy)]
pub struct ChainOptions<'a> {
    /// The trusted starting points: the chain's first grant must be issued by
    /// one of them. A chain is refused when this is `None`
    /// ([`REASON_TRUSTED_ROOTS_REQUIRED`]); an empty list trusts nobody
    /// ("untrusted_principal"). A bare domain stands for its did:web
    /// ([`root_did`]).
    pub trusted_root: Option<&'a [String]>,
    /// Ed25519 keys for grant issuers that are not `did:key` (a `did:key`
    /// issuer always resolves offline from the DID itself). A key here only
    /// resolves a grant's signature: it never makes its DID a trusted root.
    pub grant_keys: Option<&'a BTreeMap<String, Vec<u8>>>,
    /// ML-DSA-44 public keys by grant issuer DID. A grant whose issuer has a
    /// key here has its ML-DSA-44 member checked.
    pub mldsa_keys: Option<&'a BTreeMap<String, Vec<u8>>>,
    /// SLH-DSA-SHA2-128s public keys by grant issuer DID. A grant whose
    /// issuer has a key here has its SLH-DSA member checked.
    pub slhdsa_keys: Option<&'a BTreeMap<String, Vec<u8>>>,
    /// The SLH-DSA-SHA2-128s public key of the credential's own issuer (not
    /// of a grant issuer), for [`crate::credentials::verify_with_keys`]:
    /// giving it requires the SLH-DSA proof on that credential. The chain
    /// check does not read it.
    pub slhdsa128_key: Option<&'a [u8]>,
    /// The role the credential itself is checked in, for
    /// [`crate::credentials::verify_with_keys`]: the credential presented
    /// ([`crate::credentials::SubjectRole::Leaf`], the default), or a grant
    /// (a fleet chain's grants), which may leave `intent.target` out. The
    /// chain check does not read it: every embedded grant is checked as a
    /// grant.
    pub credential_role: crate::credentials::SubjectRole,
    /// did:webvh logs of grant issuers, fetched by the caller. A did:webvh
    /// grant issuer with no key in `grant_keys` takes its keys from the
    /// latest verified state of its log here, with the rules of
    /// [`crate::did_document::assertion_key`] for the verificationMethods the
    /// grant's proof names; a state that publishes a post-quantum assertion
    /// key requires that suite's proof on that grant. A log that is missing,
    /// refused or deactivated gives no key ("delegation_issuer_key_unresolved").
    /// The log is verified only when the chain check reaches a grant it signs.
    pub grant_logs: Option<&'a crate::did_webvh::LogSet>,
    /// DID documents of did:web and did:webvh grant issuers, fetched by the
    /// caller (for did:webvh, the latest verified state of its log). A grant
    /// issuer with no key in `grant_keys` takes its keys from its document
    /// here, before `grant_logs`, with the same rules.
    pub grant_documents: Option<&'a BTreeMap<String, Value>>,
    /// Require the post-quantum profile on the credential and every grant:
    /// each must carry a valid proof set (Ed25519 and at least one
    /// post-quantum proof), with the key of every post-quantum member known.
    /// True by default.
    pub require_pq: bool,
    /// The cryptosuites every grant's proofs must include (the verifier's
    /// `requireSuites` setting, which covers the credential and every grant
    /// above it). A grant without one of them is refused before any key is
    /// looked up, and a post-quantum suite named here needs its key, as
    /// `require_pq` does.
    pub require_suites: &'a [hybrid::Suite],
    /// An explicit depth budget chosen by the caller. `None` means no depth
    /// limit (there is no default one).
    pub max_depth: Option<usize>,
    /// Check only the links before this index (their grants, keys,
    /// signatures, bindings and windows) and answer None when they pass. A
    /// host that looks keys up one grant at a time asks this before it
    /// looks up the next grant issuer's key, so a DID that no verified
    /// grant named is never looked up.
    pub through_link: Option<usize>,
    /// The chain starts with a job card whose owner's ML-DSA key the caller
    /// holds, and the caller asked for what
    /// [`crate::decision::DecisionInput::mldsa_may_be_unchecked_under_card`]
    /// says: a grant below the card whose giver has no ML-DSA key known here
    /// is checked on its Ed25519 proof. Never the card. False by default.
    pub mldsa_may_be_unchecked: bool,
}

impl Default for ChainOptions<'_> {
    fn default() -> Self {
        Self {
            trusted_root: None,
            grant_keys: None,
            mldsa_keys: None,
            slhdsa_keys: None,
            slhdsa128_key: None,
            credential_role: Default::default(),
            grant_logs: None,
            grant_documents: None,
            require_pq: true,
            require_suites: &[],
            max_depth: None,
            through_link: None,
            mldsa_may_be_unchecked: false,
        }
    }
}

/// The specific verifier budget limit behind a `verifier_budget_exceeded`
/// chain reason ("size" or "depth", Specification 9.4), or None for any other
/// reason. Hosts report it next to the reason, as the attenuation verdict's
/// `limit` does.
pub fn budget_limit(
    credential: &Value,
    reason: Option<&str>,
    opts: &ChainOptions,
) -> Option<&'static str> {
    crate::nesting::deep_guard!(None; credential, opts);
    if reason != Some(REASON_BUDGET_EXCEEDED) {
        return None;
    }
    crate::decision::budget_limit(credential, opts.max_depth)
}

/// Verify a credential's embedded `delegationChain`. Returns `None` when the
/// chain is valid (or absent), otherwise the reason code.
///
/// `root_keys` supplies Ed25519 keys for non-`did:key` grant issuers (for a
/// `did:key` issuer it must equal the DID's own key); `root_dids` is the set of
/// trusted root DIDs the chain must start from. A credential that carries a
/// chain is refused when `root_dids` is `None`, and an empty list trusts
/// nobody. See [`verify_delegation_chain_with`] for every option.
pub fn verify_delegation_chain(
    credential: &Value,
    now_iso: &str,
    clock_skew_seconds: i64,
    root_keys: &BTreeMap<String, Vec<u8>>,
    root_dids: Option<&[String]>,
) -> Option<String> {
    crate::nesting::deep_guard!(Some(crate::nesting::TOO_DEEP.into()); credential);
    let opts = ChainOptions {
        trusted_root: root_dids,
        grant_keys: Some(root_keys),
        ..Default::default()
    };
    verify_delegation_chain_with(credential, now_iso, clock_skew_seconds, &opts)
}

/// True when a delegation link carries its REQUIRED fields (Specification
/// 9.2): `issuer` and `subject` as text, an `intent` object whose `resource`
/// is a non-empty string, and `validFrom` and `validUntil` as protocol
/// times. A verifier reads the scope from the signed grant, never from these
/// fields, but a link without them is malformed.
pub fn link_fields_ok(link: &Value) -> bool {
    crate::nesting::deep_guard!(false; link);
    let text = |k: &str| link.get(k).is_some_and(Value::is_string);
    let time = |k: &str| {
        link.get(k)
            .and_then(Value::as_str)
            .is_some_and(|t| parse_protocol_time_ns(t).is_ok())
    };
    let resource_ok = link
        .get("intent")
        .filter(|i| i.is_object())
        .and_then(|i| i.get("resource"))
        .and_then(Value::as_str)
        .is_some_and(|r| !r.is_empty());
    text("issuer") && text("subject") && resource_ok && time("validFrom") && time("validUntil")
}

/// The chain checks that need no key, in the reference's order: the
/// credential's own binding fields, the size guard and any depth budget, the
/// trusted roots, and the link fields alone (every link carries its required
/// fields, [`link_fields_ok`]; each link continues the one before it, the
/// last names the credential's issuer, no principal comes twice
/// ("delegation_cycle"), the chain starts at a trusted root, and every grant
/// is bound to the grant before it). The
/// reason to refuse, or None (also for a credential with no chain). A host
/// runs this before it asks for any key or fetches any document.
pub fn chain_links_problem(
    credential: &Value,
    now_iso: &str,
    clock_skew_seconds: i64,
    opts: &ChainOptions,
) -> Option<String> {
    crate::nesting::deep_guard!(Some(crate::nesting::TOO_DEEP.into()); credential, opts);
    let malformed = || Some("malformed_delegation".to_string());
    if !credential.is_object() {
        return malformed();
    }
    // The credential's own binding fields: a present delegationChain must be
    // a list and a present parentGrantDigest a string (null, {}, "", 0 or
    // false is malformed, never absent, D29), never both a digest and a chain.
    if let Some(reason) = grant_chain::binding_fields_problem(&credential["credentialSubject"]) {
        return Some(reason.into());
    }
    let chain_value = match credential
        .get("credentialSubject")
        .and_then(|s| s.get("delegationChain"))
    {
        None => return None,
        Some(Value::Array(a)) if a.is_empty() => return None,
        Some(v @ Value::Array(_)) => v,
        // Refused above: a delegationChain that is not a list.
        Some(_) => return malformed(),
    };
    let chain = chain_value.as_array().expect("checked above");
    match attenuation::chain_budget_exceeded(chain_value, opts.max_depth) {
        Ok(None) => {}
        Ok(Some(_)) => return Some(REASON_BUDGET_EXCEEDED.into()),
        Err(_) => return malformed(),
    }
    let Some(roots) = opts.trusted_root else {
        return Some(REASON_TRUSTED_ROOTS_REQUIRED.into());
    };
    if check_clock_skew(clock_skew_seconds).is_err() || parse_protocol_time_ns(now_iso).is_err() {
        return malformed();
    }

    // Pre-filter from the link fields alone, before any key is resolved.
    if !chain.iter().all(link_fields_ok) {
        return malformed();
    }
    for i in 1..chain.len() {
        if chain[i - 1].get("subject") != chain[i].get("issuer") {
            return Some("delegation_subject_issuer_mismatch".into());
        }
    }
    let last_subject = chain[chain.len() - 1]
        .get("subject")
        .and_then(|v| v.as_str());
    if last_subject.map(String::from) != issuer_did(credential) {
        return Some("delegation_subject_issuer_mismatch".into());
    }
    if grant_chain::grants_to_itself(credential)
        || grant_chain::chain_loops(chain, grant_chain::delegatee_of(credential))
    {
        return Some(grant_chain::REASON_DELEGATION_CYCLE.into());
    }
    let root = chain[0]
        .get("issuer")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !roots.iter().any(|d| root_matches(d, root)) {
        return Some("untrusted_principal".into());
    }
    // Every grant is bound to the grant before it (flat chains name it by
    // digest, older nested ones embed the links above them). A link without
    // its grant is left to the per-link checks, which report it as
    // delegation_link_unsigned.
    if chain
        .iter()
        .all(|link| matches!(link.get("parentCredential"), Some(Value::Object(_))))
    {
        if let Some(reason) = grant_chain::chain_binding_problem(chain) {
            return Some(reason.into());
        }
    }

    None
}

/// Verify a credential's embedded `delegationChain` under `opts`. Returns
/// `None` when the chain is valid (or absent), otherwise the reason code.
///
/// Order: first the credential's own binding fields
/// ([`grant_chain::binding_fields_problem`]: a present `delegationChain` is a
/// list, so null, `{}`, `""`, 0 or false is malformed; a present
/// `parentGrantDigest` is a string; and the credential does not carry a digest
/// together with a non-empty `delegationChain`; else "malformed_delegation").
/// Every verify path ([`crate::credentials::verify_with_keys`] and the entry
/// points over it) runs this, so it is the credential shape check for those
/// fields everywhere. A sub-grant with a string digest and no chain passes
/// here; its grant chain is checked apart. Then the size guard (1 MiB of JCS)
/// and any explicit depth
/// budget, the trusted roots, then a pre-filter from the link fields alone
/// (every link carries `issuer`, `subject`, an `intent` with a `resource`,
/// `validFrom` and `validUntil`, else "malformed_delegation"; each link's
/// issuer is the previous link's subject; no principal comes twice; and the
/// first issuer is a trusted root), all before any key is resolved or
/// signature checked.
/// The pre-filter also checks that the last link's subject is the credential's
/// issuer and, when every link carries its grant as an object, that every
/// grant is bound to the grant before it
/// ([`grant_chain::chain_binding_problem`]: the first grant is a root grant,
/// and every later grant carries the digest of the grant before it in
/// `parentGrantDigest`, or embeds a chain equal to the links before it;
/// otherwise "delegation_parent_mismatch", or "malformed_delegation" for a
/// binding field of the wrong type or both bindings on one grant). Then each
/// link's signed grant: issuer, the grant's own shape checked as a grant
/// (envelope, vouchVersion, subject fields with `intent.target` optional,
/// and `intent.resource`; else "malformed_delegation"), the proof's own fields and
/// shape (before any key is looked up), the key, the signatures (post-quantum
/// required with no ML-DSA-44 key known is "delegation_signature_invalid"),
/// parent binding, delegatee and window; and non-expansion across every
/// dimension.
pub fn verify_delegation_chain_with(
    credential: &Value,
    now_iso: &str,
    clock_skew_seconds: i64,
    opts: &ChainOptions,
) -> Option<String> {
    crate::nesting::deep_guard!(Some(crate::nesting::TOO_DEEP.into()); credential, opts);
    verify_delegation_chain_noting(credential, now_iso, clock_skew_seconds, opts, &mut None)
}

/// [`verify_delegation_chain_with`], which also says in `cause` when a grant
/// was refused over which proofs it carries ([`hybrid::CAUSE_KEY_NOT_KNOWN`],
/// [`hybrid::CAUSE_PROOF_MISSING`]): for the host's log.
pub fn verify_delegation_chain_noting(
    credential: &Value,
    now_iso: &str,
    clock_skew_seconds: i64,
    opts: &ChainOptions,
    cause: &mut Option<&'static str>,
) -> Option<String> {
    crate::nesting::deep_guard!(Some(crate::nesting::TOO_DEEP.into()); credential, opts);
    let mut walk = ChainWalk::default();
    let reason = walk_delegation_chain(credential, now_iso, clock_skew_seconds, opts, &mut walk);
    if walk.cause.is_some() {
        *cause = walk.cause;
    }
    reason
}

/// [`verify_delegation_chain_with`], which also says in `walk` what it
/// learned on the way: why a grant's proofs were refused, and the
/// post-quantum keys the verified grants name for the agents they are for
/// ([`crate::delegatee_keys`]). Each grant is checked with the key the grant
/// above it names when its issuer has no other. After a refusal, `walk.named`
/// holds nothing.
pub fn walk_delegation_chain(
    credential: &Value,
    now_iso: &str,
    clock_skew_seconds: i64,
    opts: &ChainOptions,
    walk: &mut ChainWalk,
) -> Option<String> {
    crate::nesting::deep_guard!(Some(crate::nesting::TOO_DEEP.into()); credential, opts);
    *walk = ChainWalk::default();
    let reason = walk_links(credential, now_iso, clock_skew_seconds, opts, walk);
    if reason.is_some() {
        walk.named.clear();
    }
    reason
}

fn walk_links(
    credential: &Value,
    now_iso: &str,
    clock_skew_seconds: i64,
    opts: &ChainOptions,
    walk: &mut ChainWalk,
) -> Option<String> {
    let ChainWalk { cause, named } = walk;
    let malformed = || Some("malformed_delegation".to_string());
    if let Some(reason) = chain_links_problem(credential, now_iso, clock_skew_seconds, opts) {
        return Some(reason);
    }
    let chain = credential
        .get("credentialSubject")
        .and_then(|s| s.get("delegationChain"))
        .and_then(Value::as_array)
        .filter(|c| !c.is_empty())?;
    let (Ok(skew), Ok(now)) = (
        check_clock_skew(clock_skew_seconds),
        parse_protocol_time_ns(now_iso),
    ) else {
        return malformed();
    };

    let empty = BTreeMap::new();
    let grant_keys = opts.grant_keys.unwrap_or(&empty);

    let mut grants: Vec<&Value> = Vec::with_capacity(chain.len());
    for (index, link) in chain.iter().enumerate() {
        if opts.through_link == Some(index) {
            return None;
        }
        let link_issuer = link["issuer"].as_str().unwrap_or_default();
        let link_subject = link["subject"].as_str().unwrap_or_default();
        let Some(grant) = link.get("parentCredential").filter(|g| g.is_object()) else {
            return Some("delegation_link_unsigned".into());
        };
        if !matches!(
            grant.get("proof"),
            Some(Value::Object(_)) | Some(Value::Array(_))
        ) {
            return Some("delegation_link_unsigned".into());
        }
        let grant_issuer = issuer_did(grant);
        if grant_issuer.as_deref() != Some(link_issuer) {
            return Some("delegation_link_issuer_mismatch".into());
        }
        // The grant is a Vouch Credential checked as a grant: its envelope,
        // version, subject fields (it may leave intent.target out) and
        // resource, before any key is looked up.
        if crate::credentials::check_envelope_as(grant, crate::credentials::SubjectRole::Grant)
            .and_then(|()| crate::credentials::check_vouch_version(grant))
            .and_then(|()| crate::credentials::check_intent_resource(grant))
            .is_err()
        {
            return malformed();
        }
        // The proof's own fields and shape are checked before any key is
        // looked up, so a malformed proof reads the same in every language.
        if !grant_proof_well_formed(grant, link_issuer, now, skew) {
            return Some("delegation_signature_invalid".into());
        }
        // The verifier's requireSuites setting holds for every grant too:
        // the grants are where the authority comes from.
        let carried = hybrid::proof_suites(grant);
        if !opts.require_suites.is_empty()
            && opts.require_suites.iter().any(|s| !carried.contains(s))
        {
            *cause = Some(hybrid::CAUSE_PROOF_MISSING);
            return Some("delegation_signature_invalid".into());
        }
        let Some(keys) = grant_issuer_keys(link_issuer, grant, grant_keys, opts, named) else {
            let ended = crate::decision::document_refusal(link_issuer, opts.grant_documents)
                == Some(crate::decision::REASON_DEACTIVATED);
            *cause = Some(match ended {
                true => crate::decision::REASON_DEACTIVATED,
                false => hybrid::CAUSE_KEY_NOT_KNOWN,
            });
            return Some("delegation_issuer_key_unresolved".into());
        };
        let required = hybrid::Required {
            post_quantum: opts.require_pq
                || keys.requires.post_quantum
                || opts
                    .require_suites
                    .iter()
                    .any(|s| *s != hybrid::Suite::Eddsa),
            mldsa: keys.requires.mldsa,
            mldsa_levels: keys.requires.mldsa_levels,
            slhdsa128: keys.requires.slhdsa128,
        };
        let required = opts
            .require_suites
            .iter()
            .fold(required, |required, suite| required.with(*suite));
        // Post-quantum is required and the grant's ML-DSA proof has no key
        // to check it with: refused for that, in plain words, whatever its
        // signatures say.
        if required.any() && unkeyed_mldsa(&carried, &keys.mldsa) {
            *cause = Some(hybrid::CAUSE_KEY_NOT_KNOWN);
            return Some(crate::decision::MISSING_MLDSA_KEY.into());
        }
        // Where the Ed25519 proof may decide, the document that could name an
        // ML-DSA key has to be here: its absence is no word that there is none.
        if index > 0
            && opts.mldsa_may_be_unchecked
            && crate::decision::document_missing(link_issuer, opts.grant_documents, opts.mldsa_keys)
        {
            *cause = Some(crate::decision::REASON_NO_DOCUMENT);
            return Some("delegation_issuer_key_unresolved".into());
        }
        // Below a job card, an ML-DSA proof with no key known for its signer
        // is not checked: the Ed25519 proof decides.
        let alone = (index > 0
            && opts.mldsa_may_be_unchecked
            && !required.any()
            && unkeyed_mldsa(&carried, &keys.mldsa))
        .then(|| crate::decision::with_ed25519_proof_only(grant))
        .flatten();
        // With post-quantum required and a post-quantum member's key not
        // known, the grant's proof cannot meet it: verify_grant_proof refuses
        // it.
        if !verify_grant_proof(
            alone.as_ref().unwrap_or(grant),
            link_issuer,
            &keys.ed25519,
            keys.mldsa.as_deref(),
            keys.slhdsa128.as_deref(),
            required,
            now,
            skew,
        ) {
            let unkeyed = |suite, key: &Option<Vec<u8>>| carried.contains(&suite) && key.is_none();
            if !required.met_by(&carried) {
                *cause = Some(hybrid::CAUSE_PROOF_MISSING);
            } else if unkeyed_mldsa(&carried, &keys.mldsa)
                || unkeyed(hybrid::Suite::Slhdsa128, &keys.slhdsa128)
            {
                *cause = Some(hybrid::CAUSE_KEY_NOT_KNOWN);
            }
            return Some("delegation_signature_invalid".into());
        }
        // parentProofValue is REQUIRED on every link: absent, null or not
        // text is malformed.
        let Some(bound) = link.get("parentProofValue").and_then(Value::as_str) else {
            return malformed();
        };
        if bound != first_64(&parent_proof_binding_value(grant)) {
            return Some("delegation_link_tampered".into());
        }
        let delegatee = grant
            .get("credentialSubject")
            .and_then(|s| s.get("intent"))
            .and_then(|i| i.get("delegatee"))
            .and_then(|d| d.as_str())
            .filter(|d| !d.is_empty());
        let Some(delegatee) = delegatee else {
            return Some("delegation_no_delegatee".into());
        };
        if delegatee != link_subject {
            return Some("delegation_subject_mismatch".into());
        }
        let window = (
            grant
                .get("validFrom")
                .and_then(|v| v.as_str())
                .map(parse_protocol_time_ns),
            grant
                .get("validUntil")
                .and_then(|v| v.as_str())
                .map(parse_protocol_time_ns),
        );
        let (Some(Ok(from)), Some(Ok(until))) = window else {
            return malformed();
        };
        match window_state_ns(now, Some(from), Some(until), skew) {
            WindowState::Ok => {}
            WindowState::Expired => return Some("delegation_expired".into()),
            WindowState::NotYetValid => return Some("delegation_not_yet_valid".into()),
            WindowState::Inverted => return malformed(),
        }
        // The grant holds, so what it names for its delegatee counts for the
        // link below, or for the call.
        let only_asked =
            delegatee_keys::only_asked(named, link_issuer, opts.mldsa_keys, opts.slhdsa_keys);
        if let Err(reason) = delegatee_keys::note(
            named,
            grant,
            trusted_post_quantum(&carried, &keys, only_asked),
            opts.mldsa_may_be_unchecked,
            opts.mldsa_keys,
            opts.slhdsa_keys,
        ) {
            return Some(reason.into());
        }
        grants.push(grant);
    }

    let last_subject = chain[chain.len() - 1]
        .get("subject")
        .and_then(|v| v.as_str());
    if last_subject.map(String::from) != issuer_did(credential) {
        return Some("delegation_subject_issuer_mismatch".into());
    }

    let mut views: Vec<Value> = grants.iter().map(|g| capability_view(g, true)).collect();
    views.push(capability_view(credential, true));
    // A job card sits on the first grant only (a child may add a policy key
    // its parent lacks, so this is its own rule).
    if attenuation::job_misplaced(&views) {
        return Some(crate::grant_chain::REASON_JOB_CARD_MISPLACED.into());
    }
    if let Err(dim) = attenuation::first_broader_step(&views) {
        return Some(format!("scope_exceeds_parent:{}", dim.as_str()));
    }
    None
}

// What the no_std depth guard checks in the JSON these types carry.
crate::nesting::nested_fields!(DelegationLinkInput; intent);
crate::nesting::nested_fields!(ChainOptions<'_>; grant_documents);
crate::nesting::nested_fields!(KnownGrantKeys; documents);

/// Whether a proof carrying `carried` has an ML-DSA member (of any level)
/// and no ML-DSA key is known to check it.
fn unkeyed_mldsa(carried: &[hybrid::Suite], key: &Option<Vec<u8>>) -> bool {
    carried.iter().any(|s| s.mldsa_level().is_some()) && key.is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The options of a check about the classical proof's own rules: the
    /// post-quantum default (require_pq true) is opted out of. The default
    /// itself is checked in its own tests.
    fn classical<'a>() -> crate::delegation::ChainOptions<'a> {
        crate::delegation::ChainOptions {
            require_pq: false,
            ..Default::default()
        }
    }

    fn link(vf: &str, vu: &str) -> Value {
        build_delegation_link(&DelegationLinkInput {
            issuer: "did:web:a".into(),
            subject: "did:web:b".into(),
            intent: json!({"action":"read","target":"t","resource":"https://x/y"}),
            valid_from: Some(vf.into()),
            valid_until: Some(vu.into()),
            parent_proof_value: None,
        })
    }

    #[test]
    fn nested_windows_pass() {
        let chain = vec![
            link("2026-04-26T09:00:00Z", "2026-04-26T12:00:00Z"),
            link("2026-04-26T10:00:00Z", "2026-04-26T11:00:00Z"),
        ];
        assert!(verify_chain_time_bound(&chain, "2026-04-26T10:30:00Z", 30).unwrap());
    }

    #[test]
    fn child_wider_than_parent_fails() {
        let chain = vec![
            link("2026-04-26T10:00:00Z", "2026-04-26T11:00:00Z"),
            link("2026-04-26T09:00:00Z", "2026-04-26T12:00:00Z"), // wider
        ];
        assert!(!verify_chain_time_bound(&chain, "2026-04-26T10:30:00Z", 30).unwrap());
    }

    #[test]
    fn now_outside_leaf_window_fails() {
        let chain = vec![link("2026-04-26T10:00:00Z", "2026-04-26T11:00:00Z")];
        assert!(!verify_chain_time_bound(&chain, "2026-04-26T12:00:00Z", 30).unwrap());
    }

    #[test]
    fn a_window_less_middle_link_stays_bounded_by_the_root() {
        let root = json!({"issuer":"did:web:root","subject":"did:web:a","intent":{},
                          "validFrom":"2026-04-26T09:00:00Z","validUntil":"2026-04-26T11:00:00Z"});
        let mid = json!({"issuer":"did:web:a","subject":"did:web:b","intent":{}});
        let leaf = json!({"issuer":"did:web:b","subject":"did:web:c","intent":{},
                          "validFrom":"2026-04-26T09:00:00Z","validUntil":"2099-01-01T00:00:00Z"});
        let chain = vec![root.clone(), mid, leaf];
        assert!(!verify_chain_time_bound(&chain, "2030-01-01T00:00:00Z", 30).unwrap());
        assert!(!verify_chain_time_bound(&chain, "2026-04-26T10:00:00Z", 30).unwrap());
        // A bound that is not a time string is an error, not "no bound".
        let bad = json!({"issuer":"did:web:a","subject":"did:web:b","intent":{},
                         "validFrom":"2026-04-26T09:00:00Z","validUntil":0});
        assert!(verify_chain_time_bound(&[root.clone(), bad], "2026-04-26T10:00:00Z", 30).is_err());
        // Inverted, and skew out of range.
        let inv = link("2026-04-26T11:00:00Z", "2026-04-26T10:00:00Z");
        assert!(!verify_chain_time_bound(&[inv], "2026-04-26T10:30:00Z", 120).unwrap());
        assert!(verify_chain_time_bound(&[root], "2026-04-26T10:00:00Z", 121).is_err());
    }

    // --- Signed chains: roots, size guard, and the post-quantum profile ---

    struct Party {
        seed: [u8; 32],
        did: String,
    }

    fn party(n: u8) -> Party {
        let seed = [n; 32];
        let did = crate::keys::Ed25519KeyPair::from_seed(&seed).did_key();
        Party { seed, did }
    }

    fn vm(p: &Party) -> String {
        format!("{}#{}", p.did, p.did.trim_start_matches("did:key:"))
    }

    fn grant_body(from: &Party, to: &Party) -> Value {
        json!({
            "@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
            "type": ["VerifiableCredential", "VouchCredential"],
            "issuer": from.did,
            "validFrom": "2026-04-26T09:00:00Z",
            "validUntil": "2026-04-26T12:00:00Z",
            "credentialSubject": {"id": from.did, "vouchVersion": "1.0", "intent": {
                "action": "read", "target": "t", "resource": "https://x/a", "delegatee": to.did}}
        })
    }

    fn leaf_credential(leaf: &Party, link: Value) -> Value {
        json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential", "VouchCredential"],
            "issuer": leaf.did,
            "validFrom": "2026-04-26T10:00:00Z",
            "validUntil": "2026-04-26T10:05:00Z",
            "credentialSubject": {"id": leaf.did, "vouchVersion": "1.0",
                "intent": {"action": "read", "target": "t", "resource": "https://x/a/b"},
                "delegationChain": [link]}
        })
    }

    const NOW: &str = "2026-04-26T10:01:00Z";

    /// An unsigned grant with every field a grant carries and a bare proof.
    fn shaped_grant(iss: &str, sub: &str) -> Value {
        json!({
            "@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
            "type": ["VerifiableCredential", "VouchCredential"],
            "issuer": iss,
            "validFrom": "2026-04-26T09:00:00Z",
            "validUntil": "2026-04-26T12:00:00Z",
            "credentialSubject": {"id": iss, "vouchVersion": "1.0", "intent": {
                "action": "read", "resource": "https://x/a", "delegatee": sub}},
            "proof": {"type": "DataIntegrityProof"}
        })
    }

    /// A link for `grant`, with the link fields a signer writes.
    fn link_of(grant: &Value) -> Value {
        json!({"issuer": grant["issuer"],
               "subject": grant["credentialSubject"]["intent"]["delegatee"],
               "intent": grant["credentialSubject"]["intent"],
               "validFrom": grant["validFrom"], "validUntil": grant["validUntil"],
               "parentCredential": grant})
    }

    /// A link that carries its grant and the grant's parentProofValue.
    fn bound_link(issuer: &str, subject: &str, grant: &Value) -> Value {
        json!({"issuer": issuer, "subject": subject,
               "intent": grant["credentialSubject"]["intent"],
               "validFrom": grant["validFrom"], "validUntil": grant["validUntil"],
               "parentProofValue": first_64(&parent_proof_binding_value(grant)),
               "parentCredential": grant})
    }

    fn opts_with<'a>(roots: &'a [String]) -> ChainOptions<'a> {
        ChainOptions {
            trusted_root: Some(roots),
            ..classical()
        }
    }

    #[test]
    fn signed_chain_needs_roots_and_respects_the_size_guard() {
        let (root, leaf) = (party(1), party(2));
        let grant = data_integrity::sign(
            &grant_body(&root, &leaf),
            &root.seed,
            &data_integrity::BuildProofOptions::new(vm(&root), "2026-04-26T09:00:00Z"),
        )
        .unwrap();
        let link = bound_link(&root.did, &leaf.did, &grant);
        let cred = leaf_credential(&leaf, link.clone());
        let roots = vec![root.did.clone()];
        assert_eq!(
            verify_delegation_chain_with(&cred, NOW, 30, &opts_with(&roots)),
            None
        );
        assert_eq!(
            verify_delegation_chain_with(&cred, NOW, 30, &classical()),
            Some(REASON_TRUSTED_ROOTS_REQUIRED.into())
        );
        // An empty list trusts nobody.
        assert_eq!(
            verify_delegation_chain_with(&cred, NOW, 30, &opts_with(&[])),
            Some("untrusted_principal".into())
        );
        // A bare domain means its did:web; it never matches a did:key root.
        let bare = vec![root.did.trim_start_matches("did:key:").to_string()];
        assert_eq!(
            verify_delegation_chain_with(&cred, NOW, 30, &opts_with(&bare)),
            Some("untrusted_principal".into())
        );
        assert!(root_matches("yourcompany.com", "did:web:yourcompany.com"));
        assert!(!root_matches(
            "yourcompany.com",
            "did:web:yourcompany.com.evil"
        ));
        assert!(!root_matches("yourcompany.com", "did:key:yourcompany.com"));
        assert_eq!(
            root_did("yourcompany.com").as_deref(),
            Some("did:web:yourcompany.com")
        );
        assert_eq!(
            root_did("yourcompany.com:8443").as_deref(),
            Some("did:web:yourcompany.com%3A8443")
        );
        assert!(root_did("127.0.0.1").is_none());
        let other = vec!["did:web:someone-else".to_string()];
        assert_eq!(
            verify_delegation_chain_with(&cred, NOW, 30, &opts_with(&other)),
            Some("untrusted_principal".into())
        );
        // No fixed depth limit, but an explicit budget still applies.
        let budget = ChainOptions {
            max_depth: Some(0),
            ..opts_with(&roots)
        };
        assert_eq!(
            verify_delegation_chain_with(&cred, NOW, 30, &budget),
            Some(REASON_BUDGET_EXCEEDED.into())
        );
        // More than 1 MiB encoded is refused before any signature is checked.
        let mut big = link;
        big["note"] = json!("a".repeat(MAX_CHAIN_BYTES));
        let cred = leaf_credential(&leaf, big);
        assert_eq!(
            verify_delegation_chain_with(&cred, NOW, 30, &opts_with(&roots)),
            Some(REASON_BUDGET_EXCEEDED.into())
        );
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn post_quantum_profile_requires_a_valid_dual_proof_on_every_grant() {
        let (root, leaf) = (party(3), party(4));
        let ml = crate::pq::MlDsaKeyPair::generate(crate::pq::MlDsaLevel::L44).unwrap();
        let body = grant_body(&root, &leaf);
        let dual = hybrid::sign_dual(
            &body,
            &root.seed,
            &ml,
            &vm(&root),
            &format!("{}#mldsa", root.did),
            "2026-04-26T09:00:00Z",
        )
        .unwrap();
        let single = data_integrity::sign(
            &body,
            &root.seed,
            &data_integrity::BuildProofOptions::new(vm(&root), "2026-04-26T09:00:00Z"),
        )
        .unwrap();
        let roots = vec![root.did.clone()];
        let mut mldsa_keys = BTreeMap::new();
        mldsa_keys.insert(root.did.clone(), ml.public_key().to_vec());
        let pq = ChainOptions {
            trusted_root: Some(&roots),
            mldsa_keys: Some(&mldsa_keys),
            require_pq: true,
            ..Default::default()
        };
        let chain_of =
            |grant: &Value| leaf_credential(&leaf, bound_link(&root.did, &leaf.did, grant));
        assert_eq!(
            verify_delegation_chain_with(&chain_of(&dual), NOW, 30, &pq),
            None
        );
        // A classical-only grant does not meet the post-quantum profile.
        assert_eq!(
            verify_delegation_chain_with(&chain_of(&single), NOW, 30, &pq),
            Some("delegation_signature_invalid".into())
        );
        // A broken ML-DSA member fails it too.
        let mut broken = dual.clone();
        broken["proof"][1]["proofValue"] = dual["proof"][0]["proofValue"].clone();
        assert_eq!(
            verify_delegation_chain_with(&chain_of(&broken), NOW, 30, &pq),
            Some("delegation_signature_invalid".into())
        );
        // Post-quantum required and no ML-DSA key known: the proof cannot
        // meet it, and the reason says the key is missing.
        let none = ChainOptions {
            mldsa_keys: None,
            ..pq
        };
        assert_eq!(
            verify_delegation_chain_with(&chain_of(&dual), NOW, 30, &none),
            Some("missing_mldsa_key".into())
        );
        // Without the requirement the ML-DSA member still needs its key: a
        // member that cannot be checked fails the grant.
        assert_eq!(
            verify_delegation_chain_with(&chain_of(&dual), NOW, 30, &opts_with(&roots)),
            Some("delegation_signature_invalid".into())
        );
        // Every member must be the issuer's own: a member naming another DID fails.
        let mut foreign = dual.clone();
        foreign["proof"][1]["verificationMethod"] = json!("did:web:someone-else#k");
        assert_eq!(
            verify_delegation_chain_with(&chain_of(&foreign), NOW, 30, &opts_with(&roots)),
            Some("delegation_signature_invalid".into())
        );
    }

    /// A one-link chain whose grant carries `proof`, signed over the grant body.
    fn chain_with_proof(root: &Party, leaf: &Party, proof: Value) -> Value {
        let mut grant = grant_body(root, leaf);
        grant["proof"] = proof;
        leaf_credential(leaf, bound_link(&root.did, &leaf.did, &grant))
    }

    fn eddsa_proof(root: &Party, leaf: &Party, opts: data_integrity::BuildProofOptions) -> Value {
        data_integrity::build_proof(&grant_body(root, leaf), &root.seed, &opts).unwrap()
    }

    #[test]
    fn grant_proofs_follow_the_top_level_rules() {
        let (root, leaf) = (party(5), party(6));
        let roots = vec![root.did.clone()];
        let o = opts_with(&roots);
        let base = || data_integrity::BuildProofOptions::new(vm(&root), "2026-04-26T09:00:00Z");
        let good = eddsa_proof(&root, &leaf, base());
        let check = |proof: Value| {
            verify_delegation_chain_with(&chain_with_proof(&root, &leaf, proof), NOW, 30, &o)
        };
        assert_eq!(check(good.clone()), None);
        let invalid = Some("delegation_signature_invalid".to_string());
        // An expires that has passed, or is null (both inside the signed proof).
        for expires in [json!("2026-04-26T09:30:00Z"), Value::Null, json!(5)] {
            let mut p = good.clone();
            p["expires"] = expires.clone();
            let mut unsigned = p.clone();
            unsigned.as_object_mut().unwrap().remove("proofValue");
            let input =
                data_integrity::hash_data(&grant_body(&root, &leaf), unsigned.as_object().unwrap())
                    .unwrap();
            let sig = crate::keys::Ed25519KeyPair::from_seed(&root.seed).sign(&input);
            p["proofValue"] = json!(format!("z{}", bs58::encode(sig).into_string()));
            assert_eq!(check(p), invalid, "expires {expires}");
        }
        // A created that is not a time.
        let mut opts = base();
        opts.created = "yesterday".into();
        assert_eq!(check(eddsa_proof(&root, &leaf, opts)), invalid);
        // An unknown cryptosuite, a missing proofValue, a member that is not an object.
        let mut p = good.clone();
        p["cryptosuite"] = json!("some-unregistered-suite-2030");
        assert_eq!(check(p), invalid);
        let mut p = good.clone();
        p.as_object_mut().unwrap().remove("proofValue");
        assert_eq!(check(p), invalid);
        assert_eq!(check(json!([good.clone(), 7])), invalid);
        // A set is exactly one eddsa-jcs-2022 and one ML-DSA-44 member.
        assert_eq!(check(json!([good.clone()])), invalid);
        assert_eq!(check(json!([good.clone(), good.clone()])), invalid);
    }

    #[test]
    fn grant_issuer_is_a_did_string_or_id() {
        let (root, leaf) = (party(7), party(8));
        let roots = vec![root.did.clone()];
        let mut body = grant_body(&root, &leaf);
        body["issuer"] = json!([root.did.clone()]);
        let grant = data_integrity::sign(
            &body,
            &root.seed,
            &data_integrity::BuildProofOptions::new(vm(&root), "2026-04-26T09:00:00Z"),
        )
        .unwrap();
        let cred = leaf_credential(&leaf, bound_link(&root.did, &leaf.did, &grant));
        assert_eq!(
            verify_delegation_chain_with(&cred, NOW, 30, &opts_with(&roots)),
            Some("delegation_link_issuer_mismatch".into())
        );
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn a_known_mldsa_key_checks_the_grant_member() {
        let (root, leaf) = (party(9), party(10));
        let ml = crate::pq::MlDsaKeyPair::generate(crate::pq::MlDsaLevel::L44).unwrap();
        let body = grant_body(&root, &leaf);
        let dual = hybrid::sign_dual(
            &body,
            &root.seed,
            &ml,
            &vm(&root),
            &format!("{}#mldsa", root.did),
            "2026-04-26T09:00:00Z",
        )
        .unwrap();
        let roots = vec![root.did.clone()];
        let mut keys = BTreeMap::new();
        keys.insert(root.did.clone(), ml.public_key().to_vec());
        let known = ChainOptions {
            trusted_root: Some(&roots),
            mldsa_keys: Some(&keys),
            ..classical()
        };
        let link = |g: &Value| leaf_credential(&leaf, bound_link(&root.did, &leaf.did, g));
        assert_eq!(
            verify_delegation_chain_with(&link(&dual), NOW, 30, &known),
            None
        );
        // A broken ML-DSA-44 member fails once its key is known, PQ required or not.
        let mut broken = dual.clone();
        broken["proof"][1]["proofValue"] = dual["proof"][0]["proofValue"].clone();
        assert_eq!(
            verify_delegation_chain_with(&link(&broken), NOW, 30, &known),
            Some("delegation_signature_invalid".into())
        );
        // The earlier composite proof on a grant is refused, even with the
        // ML-DSA-44 key known: the post-quantum profile is the proof set only.
        let composite =
            hybrid::composite_for_tests(&body, &root.seed, &ml, &vm(&root), "2026-04-26T09:00:00Z");
        assert_eq!(
            verify_delegation_chain_with(&link(&composite), NOW, 30, &known),
            Some("delegation_signature_invalid".into())
        );
        assert_eq!(
            verify_delegation_chain_with(&link(&composite), NOW, 30, &opts_with(&roots)),
            Some("delegation_signature_invalid".into())
        );
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn a_grant_may_carry_an_slhdsa_proof() {
        let (root, leaf) = (party(21), party(22));
        let ml = crate::pq::MlDsaKeyPair::generate(crate::pq::MlDsaLevel::L44).unwrap();
        let slh = crate::slh::SlhDsa128KeyPair::generate().unwrap();
        let body = grant_body(&root, &leaf);
        let ed_vm = vm(&root);
        let sign = |with_ml: bool| {
            hybrid::sign_set(
                &body,
                &root.seed,
                &ed_vm,
                with_ml.then_some(hybrid::PqSigner {
                    key: &ml,
                    verification_method: &crate::issuance::mldsa_verification_method(&ed_vm),
                }),
                Some(hybrid::PqSigner {
                    key: &slh,
                    verification_method: &crate::issuance::slhdsa128_verification_method(&ed_vm),
                }),
                "2026-04-26T09:00:00Z",
            )
            .unwrap()
        };
        let roots = vec![root.did.clone()];
        let ml_keys = BTreeMap::from([(root.did.clone(), ml.public_key().to_vec())]);
        let slh_keys = BTreeMap::from([(root.did.clone(), slh.public_key().to_vec())]);
        let link = |g: &Value| leaf_credential(&leaf, bound_link(&root.did, &leaf.did, g));
        let all = ChainOptions {
            trusted_root: Some(&roots),
            mldsa_keys: Some(&ml_keys),
            slhdsa_keys: Some(&slh_keys),
            ..classical()
        };
        let slh_only = ChainOptions {
            mldsa_keys: None,
            ..all
        };
        let invalid = Some("delegation_signature_invalid".to_string());
        for with_ml in [true, false] {
            let grant = sign(with_ml);
            // A known ML-DSA-44 key makes that proof required: a grant
            // without it is refused, so the proof cannot be stripped.
            if !with_ml {
                assert_eq!(
                    verify_delegation_chain_with(&link(&grant), NOW, 30, &all),
                    invalid
                );
            }
            let all = if with_ml { all } else { slh_only };
            assert_eq!(
                verify_delegation_chain_with(&link(&grant), NOW, 30, &all),
                None
            );
            // Post-quantum required: every post-quantum member needs its key.
            let required = ChainOptions {
                require_pq: true,
                ..all
            };
            assert_eq!(
                verify_delegation_chain_with(&link(&grant), NOW, 30, &required),
                None
            );
            let no_slh = ChainOptions {
                slhdsa_keys: None,
                ..required
            };
            assert_eq!(
                verify_delegation_chain_with(&link(&grant), NOW, 30, &no_slh),
                invalid
            );
            // A broken SLH-DSA member fails once its key is known.
            let mut broken = grant.clone();
            let last = broken["proof"].as_array().unwrap().len() - 1;
            let value = broken["proof"][last]["proofValue"]
                .as_str()
                .unwrap()
                .to_string();
            let flipped = if value.ends_with('A') { "Q" } else { "A" };
            broken["proof"][last]["proofValue"] =
                json!(format!("{}{flipped}", &value[..value.len() - 1]));
            assert_eq!(
                verify_delegation_chain_with(&link(&broken), NOW, 30, &all),
                invalid
            );
        }
    }

    #[test]
    fn a_did_key_grant_issuer_keeps_its_own_key() {
        let (root, leaf, other) = (party(11), party(12), party(13));
        let grant = data_integrity::sign(
            &grant_body(&root, &leaf),
            &root.seed,
            &data_integrity::BuildProofOptions::new(vm(&root), "2026-04-26T09:00:00Z"),
        )
        .unwrap();
        let cred = leaf_credential(&leaf, bound_link(&root.did, &leaf.did, &grant));
        let roots = vec![root.did.clone()];
        let mut keys = BTreeMap::new();
        keys.insert(
            root.did.clone(),
            crate::keys::Ed25519KeyPair::from_seed(&other.seed)
                .public_key()
                .to_vec(),
        );
        let pinned = ChainOptions {
            trusted_root: Some(&roots),
            grant_keys: Some(&keys),
            ..classical()
        };
        assert_eq!(
            verify_delegation_chain_with(&cred, NOW, 30, &pinned),
            Some("delegation_issuer_key_unresolved".into())
        );
    }

    #[test]
    fn link_fields_are_checked_before_any_key() {
        // A chain from an untrusted start, or with a gap, is refused before the
        // (unresolvable) grant keys are looked at.
        let link = |iss: &str, sub: &str| link_of(&shaped_grant(iss, sub));
        let cred = |chain: Value| json!({"issuer": "did:web:c", "credentialSubject": {"delegationChain": chain}});
        let roots = vec!["did:web:root".to_string()];
        assert_eq!(
            verify_delegation_chain_with(
                &cred(json!([link("did:web:other", "did:web:c")])),
                NOW,
                30,
                &opts_with(&roots)
            ),
            Some("untrusted_principal".into())
        );
        assert_eq!(
            verify_delegation_chain_with(
                &cred(json!([
                    link("did:web:root", "did:web:a"),
                    link("did:web:b", "did:web:c")
                ])),
                NOW,
                30,
                &opts_with(&roots)
            ),
            Some("delegation_subject_issuer_mismatch".into())
        );
        // The last link must name the credential's issuer, before any key.
        assert_eq!(
            verify_delegation_chain_with(
                &cred(json!([link("did:web:root", "did:web:other")])),
                NOW,
                30,
                &opts_with(&roots)
            ),
            Some("delegation_subject_issuer_mismatch".into())
        );
        // With a trusted, continuous chain, a bare proof is refused by its own
        // fields before any key is looked up.
        assert_eq!(
            verify_delegation_chain_with(
                &cred(json!([link("did:web:root", "did:web:c")])),
                NOW,
                30,
                &opts_with(&roots)
            ),
            Some("delegation_signature_invalid".into())
        );
        // null and other non-array chains are malformed, never "absent".
        for chain in [Value::Null, json!({}), json!(""), json!(0), json!(false)] {
            assert_eq!(
                verify_delegation_chain_with(&cred(chain.clone()), NOW, 30, &opts_with(&roots)),
                Some("malformed_delegation".into()),
                "{chain}"
            );
        }
        // The size guard runs before the roots check.
        let big =
            cred(json!([{"issuer": "x", "subject": "y", "pad": "a".repeat(MAX_CHAIN_BYTES)}]));
        assert_eq!(
            verify_delegation_chain_with(&big, NOW, 30, &classical()),
            Some(REASON_BUDGET_EXCEEDED.into())
        );
    }

    #[test]
    fn grant_binding_is_checked_before_any_key() {
        // did:web grant issuers with no keys known: anything that reached a key
        // lookup would be delegation_signature_invalid or key_unresolved.
        let grant = |iss: &str, sub: &str, extra: Value| {
            let mut g = shaped_grant(iss, sub);
            for (k, v) in extra.as_object().unwrap() {
                g["credentialSubject"][k] = v.clone();
            }
            g
        };
        let link = link_of;
        let cred = |chain: Vec<Value>| json!({"issuer": "did:web:c", "credentialSubject": {"delegationChain": chain}});
        let roots = vec!["did:web:root".to_string()];
        let check = |chain: Vec<Value>| {
            verify_delegation_chain_with(&cred(chain), NOW, 30, &opts_with(&roots))
        };
        let g1 = grant("did:web:root", "did:web:a", json!({}));
        let digest = grant_chain::grant_digest(&g1).unwrap();
        let bound = grant(
            "did:web:a",
            "did:web:c",
            json!({ "parentGrantDigest": digest }),
        );
        let unbound = grant("did:web:a", "did:web:c", json!({}));
        // Bound: the per-link checks run and refuse the bare proof.
        assert_eq!(
            check(vec![link(&g1), link(&bound)]),
            Some("delegation_signature_invalid".into())
        );
        assert_eq!(
            check(vec![link(&g1), link(&unbound)]),
            Some("delegation_parent_mismatch".into())
        );
        // A root grant that names a parent (the chain above it cut off).
        let cut = grant(
            "did:web:root",
            "did:web:c",
            json!({ "parentGrantDigest": "uEiAAAA" }),
        );
        assert_eq!(
            check(vec![link(&cut)]),
            Some("delegation_parent_mismatch".into())
        );
        // A digest of the wrong type, or both bindings: malformed.
        for extra in [
            json!({ "parentGrantDigest": null }),
            json!({ "delegationChain": null }),
            json!({ "parentGrantDigest": digest, "delegationChain": [link(&g1)] }),
        ] {
            let g2 = grant("did:web:a", "did:web:c", extra.clone());
            assert_eq!(
                check(vec![link(&g1), link(&g2)]),
                Some("malformed_delegation".into()),
                "{extra}"
            );
        }
        // The pre-filter's earlier checks still come first.
        assert_eq!(
            verify_delegation_chain_with(
                &cred(vec![link(&g1), link(&unbound)]),
                NOW,
                30,
                &opts_with(&["did:web:other".to_string()])
            ),
            Some("untrusted_principal".into())
        );
        // A link without its grant skips the binding rule (which would call the
        // unbound second grant a mismatch) and is refused as unsigned.
        for missing in [None, Some(json!("grant")), Some(Value::Null)] {
            let mut first = link(&g1);
            match &missing {
                None => {
                    first.as_object_mut().unwrap().remove("parentCredential");
                }
                Some(v) => first["parentCredential"] = v.clone(),
            }
            assert_eq!(
                check(vec![first, link(&unbound)]),
                Some("delegation_link_unsigned".into()),
                "{missing:?}"
            );
        }
    }
}
