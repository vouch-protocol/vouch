//! Delegation links and time-bound chain validation.
//!
//! A delegation link carries an issuer, subject, intent, and an optional
//! validity window (Specification 9.2). Time-bound validation enforces that each
//! link's window is within its parent's (time attenuation, 9.3 step 6) and that
//! the current instant is within the narrowest link's window. The full v1.7
//! capability-attenuation rule across the other dimensions lives with the SDKs;
//! this core provides the link structure plus the deterministic temporal checks.

use std::collections::BTreeMap;

use serde_json::{json, Map, Value};

use crate::attenuation;
use crate::data_integrity;
use crate::error::{CoreError, Result};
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
/// `attenuation::non_expansion` compares: action / target / resource from
/// `credentialSubject.intent`, time from `validFrom` / `validUntil`, rate and
/// policy from `intent.rate` / `intent.policy`, subject from `intent.delegatee`.
pub fn capability_view(credential: &Value, include_time: bool) -> Value {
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
    for k in ["action", "target", "resource", "amount"] {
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

fn issuer_did(credential: &Value) -> Option<String> {
    match credential.get("issuer") {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Array(a)) => a.first().and_then(|v| v.as_str()).map(String::from),
        Some(Value::Object(o)) => o.get("id").and_then(|v| v.as_str()).map(String::from),
        _ => None,
    }
}

fn resolve_chain_key(did: &str, root_keys: &BTreeMap<String, Vec<u8>>) -> Option<Vec<u8>> {
    if let Some(k) = root_keys.get(did) {
        return Some(k.clone());
    }
    let mk = did.strip_prefix("did:key:")?;
    let decoded = multikey::decode(mk).ok()?;
    if decoded.algorithm == "Ed25519" {
        Some(decoded.raw_key)
    } else {
        None
    }
}

/// The proof value a link binds to its parent: the eddsa-jcs-2022 member of a
/// proof set, else the first proof value, else a single proof's value.
fn parent_proof_binding_value(grant: &Value) -> String {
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

/// Check a grant's signature. Every proof on the grant (each member of a proof
/// set) must be bound to the grant issuer (proofPurpose "assertionMethod" and
/// a verificationMethod of the issuer's DID); every `eddsa-jcs-2022` member
/// must verify with the issuer's key, and at least one must be present. When
/// `mldsa_key` is given (the caller requires the post-quantum profile) the
/// grant must carry a proof set whose Ed25519 and ML-DSA-44 members both verify.
fn verify_grant_proof(grant: &Value, issuer: &str, key: &[u8], mldsa_key: Option<&[u8]>) -> bool {
    let proofs: Vec<&Value> = match grant.get("proof") {
        Some(Value::Array(items)) => items.iter().collect(),
        Some(p) => vec![p],
        None => return false,
    };
    let body: Map<String, Value> = match grant.as_object() {
        Some(o) => o
            .iter()
            .filter(|(k, _)| k.as_str() != "proof")
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        None => return false,
    };
    if proofs.is_empty() {
        return false;
    }
    let mut eddsa_ok = 0usize;
    for proof in &proofs {
        if !crate::credentials::proof_bound_to_issuer(proof, issuer) {
            return false;
        }
        match proof.get("cryptosuite") {
            None => {}
            Some(Value::String(s)) if s == data_integrity::CRYPTOSUITE_ID => {}
            _ => continue,
        }
        let mut candidate = body.clone();
        candidate.insert("proof".into(), (*proof).clone());
        match data_integrity::verify_proof(&Value::Object(candidate), key) {
            Ok(true) => eddsa_ok += 1,
            _ => return false,
        }
    }
    if eddsa_ok == 0 {
        return false;
    }
    if let Some(ml) = mldsa_key {
        if !matches!(grant.get("proof"), Some(Value::Array(_))) {
            return false;
        }
        return matches!(hybrid::verify_dual(grant, key, ml), Ok(true));
    }
    true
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

/// An encoded delegation chain (compact JSON) larger than this is refused
/// before any signature is checked. This is a resource guard only: there is no
/// fixed depth limit, since a chain is limited by narrowing scope, never by its
/// number of links.
pub const MAX_CHAIN_BYTES: usize = attenuation::MAX_CHAIN_BYTES;

/// A trusted root as the caller wrote it, as a DID: a bare domain such as
/// "yourcompany.com" means "did:web:yourcompany.com"; a full DID (did:key,
/// did:web, ...) is used as it is.
pub fn root_did(root: &str) -> String {
    if root.starts_with("did:") {
        root.to_string()
    } else {
        format!("did:web:{root}")
    }
}

/// True when the caller's trusted root names `issuer` (see [`root_did`]).
pub fn root_matches(root: &str, issuer: &str) -> bool {
    if root.starts_with("did:") {
        root == issuer
    } else {
        issuer.strip_prefix("did:web:") == Some(root)
    }
}

/// How a verifier checks an embedded delegation chain.
#[derive(Debug, Clone, Copy, Default)]
pub struct ChainOptions<'a> {
    /// The trusted starting points: the chain's first grant must be issued by
    /// one of them. A chain is refused when this is `None` or empty
    /// ([`REASON_TRUSTED_ROOTS_REQUIRED`]). A bare domain stands for its
    /// did:web ([`root_did`]).
    pub trusted_roots: Option<&'a [String]>,
    /// Ed25519 keys for grant issuers that are not `did:key` (a `did:key`
    /// issuer always resolves offline from the DID itself).
    pub grant_keys: Option<&'a BTreeMap<String, Vec<u8>>>,
    /// ML-DSA-44 public keys by grant issuer DID, used when `require_pq` is set.
    pub mldsa_keys: Option<&'a BTreeMap<String, Vec<u8>>>,
    /// Require the post-quantum profile: every grant must carry a valid dual
    /// proof (Ed25519 and ML-DSA-44).
    pub require_pq: bool,
    /// An explicit depth budget chosen by the caller. `None` means no depth
    /// limit (there is no default one).
    pub max_depth: Option<usize>,
}

/// Verify a credential's embedded `delegationChain`. Returns `None` when the
/// chain is valid (or absent), otherwise the reason code.
///
/// `root_keys` supplies Ed25519 keys for non-`did:key` grant issuers;
/// `root_dids` is the set of trusted root DIDs the chain must start from. A
/// credential that carries a chain is refused when `root_dids` is `None` or
/// empty. See [`verify_delegation_chain_with`] for every option.
pub fn verify_delegation_chain(
    credential: &Value,
    now_iso: &str,
    clock_skew_seconds: i64,
    root_keys: &BTreeMap<String, Vec<u8>>,
    root_dids: Option<&[String]>,
) -> Option<String> {
    let opts = ChainOptions {
        trusted_roots: root_dids,
        grant_keys: Some(root_keys),
        ..Default::default()
    };
    verify_delegation_chain_with(credential, now_iso, clock_skew_seconds, &opts)
}

/// Verify a credential's embedded `delegationChain` under `opts`. Returns
/// `None` when the chain is valid (or absent), otherwise the reason code.
///
/// Order: the chain's shape, the trusted roots, the size guard and any
/// explicit depth budget (all before a signature is checked), then each link's
/// signed grant (issuer, signature, parent binding, delegatee, window),
/// linkage to the credential's issuer, the root pin, and non-expansion across
/// every dimension.
pub fn verify_delegation_chain_with(
    credential: &Value,
    now_iso: &str,
    clock_skew_seconds: i64,
    opts: &ChainOptions,
) -> Option<String> {
    let malformed = || Some("malformed_delegation".to_string());
    if !credential.is_object() {
        return malformed();
    }
    let chain_value = match credential
        .get("credentialSubject")
        .and_then(|s| s.get("delegationChain"))
    {
        None | Some(Value::Null) => return None,
        Some(Value::Array(a)) if a.is_empty() => return None,
        Some(v @ Value::Array(_)) => v,
        Some(_) => return malformed(),
    };
    let chain = chain_value.as_array().expect("checked above");
    let roots = match opts.trusted_roots {
        Some(r) if !r.is_empty() => r,
        _ => return Some(REASON_TRUSTED_ROOTS_REQUIRED.into()),
    };
    match attenuation::chain_budget_exceeded(chain_value, opts.max_depth) {
        Ok(None) => {}
        Ok(Some(_)) => return Some(REASON_BUDGET_EXCEEDED.into()),
        Err(_) => return malformed(),
    }
    let Ok(skew) = check_clock_skew(clock_skew_seconds) else {
        return malformed();
    };
    let Ok(now) = parse_protocol_time_ns(now_iso) else {
        return malformed();
    };
    let empty = BTreeMap::new();
    let grant_keys = opts.grant_keys.unwrap_or(&empty);

    let mut grants: Vec<&Value> = Vec::with_capacity(chain.len());
    for link in chain {
        let (Some(link_issuer), Some(link_subject)) = (
            link.get("issuer").and_then(|v| v.as_str()),
            link.get("subject").and_then(|v| v.as_str()),
        ) else {
            return malformed();
        };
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
        let Some(key) = resolve_chain_key(link_issuer, grant_keys) else {
            return Some("delegation_issuer_key_unresolved".into());
        };
        let mldsa_key = if opts.require_pq {
            match opts.mldsa_keys.and_then(|m| m.get(link_issuer)) {
                Some(k) => Some(k.as_slice()),
                None => return Some("delegation_issuer_key_unresolved".into()),
            }
        } else {
            None
        };
        if !verify_grant_proof(grant, link_issuer, &key, mldsa_key) {
            return Some("delegation_signature_invalid".into());
        }
        if let Some(bound) = link.get("parentProofValue") {
            if bound.as_str() != Some(first_64(&parent_proof_binding_value(grant)).as_str()) {
                return Some("delegation_link_tampered".into());
            }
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
        grants.push(grant);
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

    let root = chain[0]
        .get("issuer")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !roots.iter().any(|d| root_matches(d, root)) {
        return Some("untrusted_principal".into());
    }

    let mut views: Vec<Value> = grants.iter().map(|g| capability_view(g, true)).collect();
    views.push(capability_view(credential, true));
    if let Err(dim) = attenuation::first_broader_step(&views) {
        return Some(format!("scope_exceeds_parent:{}", dim.as_str()));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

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
            "@context": ["https://www.w3.org/ns/credentials/v2"],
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

    fn opts_with<'a>(roots: &'a [String]) -> ChainOptions<'a> {
        ChainOptions {
            trusted_roots: Some(roots),
            ..Default::default()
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
        let link = json!({"issuer": root.did, "subject": leaf.did, "parentCredential": grant});
        let cred = leaf_credential(&leaf, link.clone());
        let roots = vec![root.did.clone()];
        assert_eq!(
            verify_delegation_chain_with(&cred, NOW, 30, &opts_with(&roots)),
            None
        );
        assert_eq!(
            verify_delegation_chain_with(&cred, NOW, 30, &ChainOptions::default()),
            Some(REASON_TRUSTED_ROOTS_REQUIRED.into())
        );
        assert_eq!(
            verify_delegation_chain_with(&cred, NOW, 30, &opts_with(&[])),
            Some(REASON_TRUSTED_ROOTS_REQUIRED.into())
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
        assert_eq!(root_did("yourcompany.com"), "did:web:yourcompany.com");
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
    fn post_quantum_profile_requires_a_valid_dual_proof_on_every_grant() {
        let (root, leaf) = (party(3), party(4));
        let ml = crate::pq::MlDsa44KeyPair::generate().unwrap();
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
            trusted_roots: Some(&roots),
            mldsa_keys: Some(&mldsa_keys),
            require_pq: true,
            ..Default::default()
        };
        let chain_of = |grant: &Value| {
            leaf_credential(
                &leaf,
                json!({"issuer": root.did, "subject": leaf.did, "parentCredential": grant}),
            )
        };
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
        // No ML-DSA key for the issuer: unresolved.
        let none = ChainOptions {
            mldsa_keys: None,
            ..pq
        };
        assert_eq!(
            verify_delegation_chain_with(&chain_of(&dual), NOW, 30, &none),
            Some("delegation_issuer_key_unresolved".into())
        );
        // Without the requirement the classical member is what is checked.
        assert_eq!(
            verify_delegation_chain_with(&chain_of(&dual), NOW, 30, &opts_with(&roots)),
            None
        );
        // Every member must be the issuer's own: a member naming another DID fails.
        let mut foreign = dual.clone();
        foreign["proof"][1]["verificationMethod"] = json!("did:web:someone-else#k");
        assert_eq!(
            verify_delegation_chain_with(&chain_of(&foreign), NOW, 30, &opts_with(&roots)),
            Some("delegation_signature_invalid".into())
        );
    }
}
