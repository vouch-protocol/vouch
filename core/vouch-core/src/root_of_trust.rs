//! Root of Trust for Machine Identity (Vouch Protocol).
//!
//! Byte-exact port of the Python reference `vouch/root_of_trust.py`. Lets Vouch
//! Protocol act as the trust anchor for AI agent and robot identity. A verifier
//! pins ONE Vouch root, then verifies any agent offline by walking:
//!
//! ```text
//! agent identity credential  ->  recognized-issuer credential  ->  Vouch root
//! ```
//!
//! Three credential types compose this chain, all secured with the same
//! `eddsa-jcs-2022` Data Integrity proof used elsewhere in the core:
//!
//!   1. Root of Trust credential: self-issued by the root (issuer == subject).
//!   2. Recognized-issuer credential: issued by the root, naming an issuer that may attest agent or robot identity.
//!   3. Agent identity credential: issued by a recognized issuer, binding an agent key to real attributes (issuer != subject).
//!
//! The core is deterministic and clock-free: the caller supplies `valid_from`,
//! `created`, and the current instant used for verification. That keeps the
//! proofs reproducible and interoperable with the Python and TypeScript SDKs
//! (see `test-vectors/root-of-trust/vector.json`).

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::collections::BTreeMap;
use serde_json::{json, Map, Value};

use crate::credentials::{PROTOCOL_VERSION, VC_CONTEXT_V2, VC_TYPE, VOUCH_CONTEXT_V1};
use crate::data_integrity::{self, BuildProofOptions};
use crate::error::{CoreError, Result};
use crate::keys::{did_key_to_ed25519, ed25519_to_did_key, Ed25519KeyPair};
use crate::pq::MlDsaKeyPair;
use crate::time::{iso_to_epoch_seconds, parse_protocol_time_ns, seconds_to_ns};

/// Credential type identifiers (the second entry in each `type` array).
pub const ROOT_OF_TRUST_TYPE: &str = "VouchRootOfTrust";
pub const RECOGNIZED_ISSUER_TYPE: &str = "RecognizedIssuerCredential";
pub const AGENT_IDENTITY_TYPE: &str = "AgentIdentityCredential";

/// Actions an issuer can be recognized to perform.
pub const ACTION_ISSUE_AGENT_IDENTITY: &str = "issueAgentIdentity";
pub const ACTION_ISSUE_ROBOT_IDENTITY: &str = "issueRobotIdentity";

/// The three trust-layer credential types. A single credential must carry exactly
/// one of these, otherwise one signed object could be replayed into a different
/// slot of the chain (type confusion).
const TRUST_TYPES: [&str; 3] = [
    ROOT_OF_TRUST_TYPE,
    RECOGNIZED_ISSUER_TYPE,
    AGENT_IDENTITY_TYPE,
];

/// Default validity windows. Roots are long lived; issuer and identity
/// credentials rotate more often. All are overridable per call.
pub const ROOT_VALID_SECONDS: i64 = 10 * 365 * 24 * 3600;
pub const ISSUER_VALID_SECONDS: i64 = 365 * 24 * 3600;
pub const IDENTITY_VALID_SECONDS: i64 = 365 * 24 * 3600;

/// The Ed25519 proof verification method of a signer: `did:key:<mb>#<mb>` for a
/// did:key, `{did}#key-1` for any other DID.
fn verification_method_of(did: &str) -> String {
    crate::verification_method::ed25519_method(did)
}

/// Outcome of [`verify_identity_chain`].
///
/// `ok` is true only if every link verified and anchored to the pinned root.
/// On failure `reason` carries a structured code matching the Python reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityChainResult {
    pub ok: bool,
    pub reason: Option<String>,
    pub agent_did: Option<String>,
    pub issuer_did: Option<String>,
    pub root_did: Option<String>,
    pub attributes: Option<Value>,
}

impl IdentityChainResult {
    fn fail(reason: impl Into<String>) -> Self {
        Self {
            ok: false,
            reason: Some(reason.into()),
            agent_did: None,
            issuer_did: None,
            root_did: None,
            attributes: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Credential builders
// ---------------------------------------------------------------------------

/// Self-issue the Vouch Root of Trust credential.
///
/// Issuer and subject are both the root's own DID (derived from `root_seed`).
/// `scope` defaults to `["ai-agent", "robot"]` when None. `valid_from` and
/// `created` are ISO-8601 instants ("YYYY-MM-DDTHH:MM:SSZ"); the core does not
/// read a clock.
#[allow(clippy::too_many_arguments)]
pub fn build_root_of_trust(
    root_seed: &[u8],
    name: &str,
    scope: Option<&[&str]>,
    valid_seconds: i64,
    valid_from: &str,
    created: &str,
    credential_id: &str,
    mldsa: Option<&MlDsaKeyPair>,
) -> Result<Value> {
    let root_did = did_of_seed(root_seed)?;
    let scope_val: Vec<Value> = match scope {
        Some(s) => s.iter().map(|x| json!(x)).collect(),
        None => vec![json!("ai-agent"), json!("robot")],
    };
    let mut subject = Map::new();
    subject.insert("id".into(), json!(root_did));
    subject.insert("vouchVersion".into(), json!(PROTOCOL_VERSION));
    subject.insert(
        "rootOfTrust".into(),
        json!({ "name": name, "scope": scope_val }),
    );

    let credential = envelope(
        credential_id,
        &[VC_TYPE, ROOT_OF_TRUST_TYPE],
        &root_did,
        Value::Object(subject),
        valid_from,
        valid_seconds,
        None,
    )?;
    sign(&credential, root_seed, mldsa, &root_did, created)
}

/// Issue a recognized-issuer credential from the root.
///
/// The root attests that `issuer_did` may perform `recognized_actions`
/// (default `["issueAgentIdentity"]`). `recognizedIn` chains back to the root
/// DID so a verifier can trace the recognition to the anchor it pinned.
#[allow(clippy::too_many_arguments)]
pub fn build_recognized_issuer(
    root_seed: &[u8],
    issuer_did: &str,
    recognized_actions: Option<&[&str]>,
    valid_seconds: i64,
    valid_from: &str,
    created: &str,
    credential_status: Option<Value>,
    credential_id: &str,
    mldsa: Option<&MlDsaKeyPair>,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); drop credential_status);
    if issuer_did.is_empty() {
        return Err(CoreError::Json("issuer_did is required".into()));
    }
    let root_did = did_of_seed(root_seed)?;
    let actions: Vec<Value> = match recognized_actions {
        Some(a) => a.iter().map(|x| json!(x)).collect(),
        None => vec![json!(ACTION_ISSUE_AGENT_IDENTITY)],
    };
    let mut subject = Map::new();
    subject.insert("id".into(), json!(issuer_did));
    subject.insert("recognizedActions".into(), Value::Array(actions));
    subject.insert("recognizedIn".into(), json!(root_did));

    let credential = envelope(
        credential_id,
        &[VC_TYPE, RECOGNIZED_ISSUER_TYPE],
        &root_did,
        Value::Object(subject),
        valid_from,
        valid_seconds,
        credential_status,
    )?;
    sign(&credential, root_seed, mldsa, &root_did, created)
}

/// Issue a credential that says who an agent is (`AgentIdentityCredential`).
///
/// It carries the Ed25519 proof, and the ML-DSA proof too when `mldsa` (the
/// issuer's ML-DSA key) is given, as every SDK does by default. Here the
/// issuer (derived from `issuer_seed`) differs from the subject: a
/// recognized issuer binds `subject_did` to real `attributes` (owner, model,
/// capability class, and so on). `attributes` MUST be a non-empty JSON object.
#[allow(clippy::too_many_arguments)]
pub fn build_agent_identity_credential(
    issuer_seed: &[u8],
    subject_did: &str,
    attributes: &Value,
    valid_seconds: i64,
    valid_from: &str,
    created: &str,
    credential_status: Option<Value>,
    credential_id: &str,
    mldsa: Option<&MlDsaKeyPair>,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); attributes; drop credential_status);
    if subject_did.is_empty() {
        return Err(CoreError::Json("subject_did is required".into()));
    }
    match attributes.as_object() {
        Some(o) if !o.is_empty() => {}
        _ => {
            return Err(CoreError::Json(
                "attributes must be a non-empty object".into(),
            ))
        }
    }
    let issuer_did = did_of_seed(issuer_seed)?;
    if subject_did == issuer_did {
        return Err(CoreError::Json(
            "an agent identity's subject must not be its issuer".into(),
        ));
    }
    let mut subject = Map::new();
    subject.insert("id".into(), json!(subject_did));
    subject.insert("identity".into(), attributes.clone());

    let credential = envelope(
        credential_id,
        &[VC_TYPE, AGENT_IDENTITY_TYPE],
        &issuer_did,
        Value::Object(subject),
        valid_from,
        valid_seconds,
        credential_status,
    )?;
    sign(&credential, issuer_seed, mldsa, &issuer_did, created)
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

/// The verifier's post-quantum rule for the credentials of an identity chain.
#[derive(Debug, Clone)]
pub struct TrustPostQuantum {
    /// Refuse a credential of the chain (and the action credential) that
    /// carries no post-quantum proof. On by default; `false` accepts
    /// Ed25519-only credentials from issuers whose ML-DSA key is not known.
    pub require: bool,
    /// ML-DSA public keys by DID: the keys the verifier pinned. A did:key
    /// names only its Ed25519 key, so a post-quantum proof needs its issuer's
    /// key here. A DID listed here must carry a valid ML-DSA proof, even with
    /// `require` off.
    pub mldsa_keys: BTreeMap<String, Vec<u8>>,
}

impl Default for TrustPostQuantum {
    fn default() -> Self {
        TrustPostQuantum {
            require: true,
            mldsa_keys: BTreeMap::new(),
        }
    }
}

/// What a host is asked for while a chain is walked (see [`walk_identity_chain`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainAsk {
    /// The Ed25519 public key of `did` for the proof's verification method.
    Key { did: String, vm: String },
    /// Whether the recognized-issuer ("recognized") or the identity
    /// ("identity") credential is revoked.
    Revoked(&'static str),
    /// The action credential's verdict: does it verify (the host's verifier,
    /// which runs the core decision), and who issued it.
    Action,
}

/// A host's answers. Each method answers None when it has not been asked
/// before: the walk then stops with that [`ChainAsk`], the host finds the
/// answer, and the walk runs again from the start with it.
pub trait ChainHost {
    /// The issuer's key: Some(Some(key)), Some(None) when it cannot be
    /// resolved, None when not yet asked.
    fn key(&mut self, did: &str, vm: &str) -> Option<Option<Vec<u8>>>;
    /// Whether a credential is revoked; a host with no revocation check
    /// answers Some(false).
    fn revoked(&mut self, which: &'static str) -> Option<bool>;
    /// The action credential's (verifies, issuer).
    fn action(&mut self) -> Option<(bool, Option<String>)>;
    /// Whether the credential in a slot ("recognized", "identity", "root")
    /// has no JSON form the host could hand over (a NaN, an infinity, a lone
    /// surrogate, a number out of range, nesting too deep): the host sends a
    /// copy with those values as null, and its proof is malformed. The slot
    /// "requiredAction" names a required action with no JSON form, which no
    /// issuer holds.
    fn unreadable(&mut self, _slot: &'static str) -> bool {
        false
    }
    /// Why the host's verifier refused the action credential, when it did:
    /// its own refusal text. A refusal for a chain of grants that does not
    /// start at a trusted root becomes [`REASON_ACTION_UNTRUSTED_ROOT`];
    /// any other refusal is `action_proof_invalid`.
    fn action_refusal(&mut self) -> Option<String> {
        None
    }
}

/// The refusal when the action credential carries a chain of grants that
/// does not start at the trusted root. A key the caller pinned only finds a
/// DID's key: it never makes that DID a starting point.
pub const REASON_ACTION_UNTRUSTED_ROOT: &str = "action_chain_untrusted_root";

/// Whether a verifier's refusal says the chain's starting point is not
/// trusted (the decision's words, or the delegation check's code).
fn untrusted_start(reason: &str) -> bool {
    reason == "untrusted_principal"
        || reason.starts_with("the chain's starting point is not trusted")
}

/// The identity chain's refusal for an action its verifier refused.
fn action_refused(reason: Option<&str>) -> &'static str {
    if reason.is_some_and(untrusted_start) {
        REASON_ACTION_UNTRUSTED_ROOT
    } else {
        "action_proof_invalid"
    }
}

/// Where a walk stopped.
#[derive(Debug, Clone, PartialEq)]
pub enum ChainWalk {
    Done(IdentityChainResult),
    Ask(ChainAsk),
}

/// Why a trust credential check stopped: a reason code, or a question.
enum Stop {
    Reason(&'static str),
    Ask(ChainAsk),
}

/// Walk an agent identity to a pinned Vouch root, the reference's checks in
/// the reference's order:
///
/// 1. the recognized-issuer credential is a valid trust credential, issued
///    by `trusted_root`, with a subject that is recognized for
///    `required_action`, and not revoked;
/// 2. the identity credential is a valid trust credential issued by that
///    recognized issuer, not revoked, with a subject;
/// 3. when given, the root credential is a valid trust credential issued by
///    `trusted_root` about itself;
/// 4. when `has_action`, the action credential verifies and its issuer is the
///    agent the identity names.
///
/// Each trust credential carries the Ed25519 proof, and by default an ML-DSA
/// proof beside it. `post_quantum` says whether a credential without the
/// ML-DSA proof is refused ("<slot>post_quantum_required") and gives the
/// ML-DSA keys the verifier pinned. A proof set whose issuer has no pinned
/// ML-DSA key is refused ("<slot>mldsa_key_missing"): a post-quantum proof
/// nobody can check proves nothing.
///
/// Keys, revocation and the action verdict come from the host, one question
/// at a time, so it is asked only what the reference would ask, in the
/// reference's order. A replay check of the action credential stays with the
/// host (its store), after a result that is ok.
#[allow(clippy::too_many_arguments)]
pub fn walk_identity_chain(
    identity_credential: &Value,
    recognized_issuer_credential: &Value,
    trusted_root: &str,
    root_credential: Option<&Value>,
    has_action: bool,
    required_action: &Value,
    now_iso: &str,
    clock_skew_seconds: i64,
    post_quantum: &TrustPostQuantum,
    host: &mut dyn ChainHost,
) -> ChainWalk {
    crate::nesting::deep_guard!(ChainWalk::Done(IdentityChainResult::fail(crate::nesting::TOO_DEEP)); identity_credential, recognized_issuer_credential, root_credential, required_action);
    let fail = |r: &str| ChainWalk::Done(IdentityChainResult::fail(r));
    // A skew outside 0..120 is a caller error: the chain is refused.
    if crate::time::check_clock_skew(clock_skew_seconds).is_err() {
        return fail("invalid_clock_skew");
    }
    if trusted_root.is_empty() {
        return fail("no_trusted_root");
    }
    macro_rules! check {
        ($cred:expr, $ty:expr, $slot:expr, $prefix:expr) => {
            match verify_trust_credential(
                $cred,
                $ty,
                $slot,
                now_iso,
                clock_skew_seconds,
                post_quantum,
                host,
            ) {
                Ok(()) => {}
                Err(Stop::Ask(ask)) => return ChainWalk::Ask(ask),
                Err(Stop::Reason(r)) => return fail(&format!("{}{r}", $prefix)),
            }
        };
    }

    // 1. The recognition must be signed by the pinned root. A recognition
    // from another issuer is refused for that, even when its post-quantum
    // proof could not be checked for want of a key.
    let from_root = issuer_of(recognized_issuer_credential).as_deref() == Some(trusted_root);
    match verify_trust_credential(
        recognized_issuer_credential,
        RECOGNIZED_ISSUER_TYPE,
        "recognized",
        now_iso,
        clock_skew_seconds,
        post_quantum,
        host,
    ) {
        Ok(()) => {}
        Err(Stop::Ask(ask)) => return ChainWalk::Ask(ask),
        Err(Stop::Reason(r))
            if !from_root && (r == "post_quantum_required" || r == "mldsa_key_missing") =>
        {
            return fail("recognized_issuer_not_from_root");
        }
        Err(Stop::Reason(r)) => return fail(&format!("recognized_issuer_{r}")),
    }
    if !from_root {
        return fail("recognized_issuer_not_from_root");
    }
    let rec_subject = match recognized_issuer_credential.get("credentialSubject") {
        Some(Value::Object(o)) => o,
        _ => return fail("recognized_issuer_bad_subject"),
    };
    let recognized_did = match rec_subject.get("id").and_then(|v| v.as_str()) {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => return fail("recognized_issuer_no_subject"),
    };
    let actions_ok = rec_subject
        .get("recognizedActions")
        .and_then(|v| v.as_array())
        // Any JSON value the caller names, compared as the reference's `in`
        // compares it: a value that is not one of the actions matches none.
        .map(|a| a.iter().any(|x| x == required_action))
        .unwrap_or(false)
        // An action the host could not hand over (no JSON form) is one no
        // issuer holds.
        && !host.unreadable("requiredAction");
    if !actions_ok {
        return fail("issuer_not_recognized_for_action");
    }
    match host.revoked("recognized") {
        None => return ChainWalk::Ask(ChainAsk::Revoked("recognized")),
        Some(true) => return fail("recognized_issuer_revoked"),
        Some(false) => {}
    }

    // 2. The identity must be signed by the recognized issuer.
    check!(
        identity_credential,
        AGENT_IDENTITY_TYPE,
        "identity",
        "identity_"
    );
    if issuer_of(identity_credential).as_deref() != Some(recognized_did.as_str()) {
        return fail("identity_not_from_recognized_issuer");
    }
    match host.revoked("identity") {
        None => return ChainWalk::Ask(ChainAsk::Revoked("identity")),
        Some(true) => return fail("identity_revoked"),
        Some(false) => {}
    }
    let id_subject = match identity_credential.get("credentialSubject") {
        Some(Value::Object(o)) => o,
        _ => return fail("identity_bad_subject"),
    };
    let agent_did = match id_subject.get("id").and_then(|v| v.as_str()) {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => return fail("identity_no_subject"),
    };
    // An identity credential binds another DID: its subject MUST NOT be its
    // own issuer (Specification 18.1.3).
    if agent_did == recognized_did {
        return fail("identity_self_issued");
    }
    let attributes = id_subject.get("identity").cloned();

    // 3. Optional: confirm the root credential is genuinely self-issued.
    if let Some(root_cred) = root_credential {
        check!(root_cred, ROOT_OF_TRUST_TYPE, "root", "root_");
        let root_sub = match root_cred.get("credentialSubject") {
            Some(Value::Object(o)) => o,
            _ => return fail("root_bad_subject"),
        };
        if issuer_of(root_cred).as_deref() != Some(trusted_root)
            || root_sub.get("id").and_then(|v| v.as_str()) != Some(trusted_root)
        {
            return fail("root_not_self_issued");
        }
    }

    // 4. Optional: bind the agent's own action to this identity.
    if has_action {
        match host.action() {
            None => return ChainWalk::Ask(ChainAsk::Action),
            Some((false, _)) => return fail(action_refused(host.action_refusal().as_deref())),
            Some((true, issuer)) => {
                if issuer.as_deref() != Some(agent_did.as_str()) {
                    return fail("action_not_from_agent");
                }
            }
        }
    }

    ChainWalk::Done(IdentityChainResult {
        ok: true,
        reason: None,
        agent_did: Some(agent_did),
        issuer_did: Some(recognized_did),
        root_did: Some(trusted_root.to_string()),
        attributes,
    })
}

/// The offline host: did:key issuers only, no revocation check.
struct DidKeyHost;

impl ChainHost for DidKeyHost {
    fn key(&mut self, did: &str, _vm: &str) -> Option<Option<Vec<u8>>> {
        Some(resolve_key(did))
    }
    fn revoked(&mut self, _which: &'static str) -> Option<bool> {
        Some(false)
    }
    fn action(&mut self) -> Option<(bool, Option<String>)> {
        None
    }
}

/// Verify an agent identity against a pinned Vouch root, fully offline for
/// did:key issuers (see [`walk_identity_chain`] for a host that resolves
/// other DIDs, checks revocation, and verifies the action credential with its
/// verifier). `action_credential`, when given, must pass the full check
/// ([`crate::credentials::verify_with_keys_required`]) under its did:key
/// issuer and be issued by the agent. When it carries a delegation chain, the
/// chain must start at `trusted_root`: the pinned root is the one starting
/// point. `post_quantum` holds for every credential here, the action and its
/// grants included: by default each needs its ML-DSA proof, checked with the
/// ML-DSA key pinned for its issuer.
#[allow(clippy::too_many_arguments)]
pub fn verify_identity_chain(
    identity_credential: &Value,
    recognized_issuer_credential: &Value,
    trusted_root: &str,
    root_credential: Option<&Value>,
    action_credential: Option<&Value>,
    required_action: &str,
    now_iso: &str,
    clock_skew_seconds: i64,
    post_quantum: &TrustPostQuantum,
) -> IdentityChainResult {
    crate::nesting::deep_guard!(IdentityChainResult::fail(crate::nesting::TOO_DEEP); identity_credential, recognized_issuer_credential, root_credential, action_credential);
    let walked = walk_identity_chain(
        identity_credential,
        recognized_issuer_credential,
        trusted_root,
        root_credential,
        false,
        &Value::String(required_action.to_string()),
        now_iso,
        clock_skew_seconds,
        post_quantum,
        &mut DidKeyHost,
    );
    let result = match walked {
        ChainWalk::Done(r) => r,
        // The offline host answers every question.
        ChainWalk::Ask(_) => return IdentityChainResult::fail("unresolved_key"),
    };
    let Some(action_cred) = action_credential.filter(|_| result.ok) else {
        return result;
    };
    let action_issuer = match issuer_of(action_cred) {
        Some(i) => i,
        None => return IdentityChainResult::fail("action_proof_invalid"),
    };
    // The full check: the credential's own rules, a proof that names its
    // issuer, the signature, the window, and a delegation chain that starts at
    // the pinned root. Every SDK starts it there too: a key the caller pins
    // only finds a DID's key and never becomes a starting point.
    let roots = [trusted_root.to_string()];
    let chain = crate::delegation::ChainOptions {
        trusted_root: Some(&roots),
        mldsa_keys: Some(&post_quantum.mldsa_keys),
        require_pq: post_quantum.require,
        ..Default::default()
    };
    let verdict = resolve_key(&action_issuer).and_then(|key| {
        crate::credentials::verify_with_keys_required(
            action_cred,
            &key,
            post_quantum
                .mldsa_keys
                .get(&action_issuer)
                .map(Vec::as_slice),
            post_quantum.require,
            now_iso,
            clock_skew_seconds,
            &chain,
        )
        .ok()
    });
    match verdict {
        Some((v, _)) if v.is_valid() => {}
        Some((_, chain_reason)) => {
            return IdentityChainResult::fail(action_refused(chain_reason.as_deref()))
        }
        None => return IdentityChainResult::fail("action_proof_invalid"),
    }
    if Some(action_issuer.as_str()) != result.agent_did.as_deref() {
        return IdentityChainResult::fail("action_not_from_agent");
    }
    result
}

// ---------------------------------------------------------------------------
// Module-private helpers
// ---------------------------------------------------------------------------

/// Build the unsigned VC envelope shared by all three credential types.
#[allow(clippy::too_many_arguments)]
fn envelope(
    credential_id: &str,
    types: &[&str],
    issuer: &str,
    subject: Value,
    valid_from: &str,
    valid_seconds: i64,
    credential_status: Option<Value>,
) -> Result<Value> {
    let from = iso_to_epoch_seconds(valid_from)?;
    // The last instant a protocol time can name.
    const LAST_SECOND: i64 = 253_402_300_799; // 9999-12-31T23:59:59Z
    let until = from
        .checked_add(valid_seconds)
        .filter(|u| *u <= LAST_SECOND)
        .ok_or_else(|| {
            CoreError::Json("valid_seconds puts validUntil past 9999-12-31T23:59:59Z".into())
        })?;
    let valid_until = epoch_to_iso(until);
    let types_val: Vec<Value> = types.iter().map(|t| json!(t)).collect();

    let mut vc = Map::new();
    vc.insert("@context".into(), json!([VC_CONTEXT_V2, VOUCH_CONTEXT_V1]));
    vc.insert("id".into(), json!(credential_id));
    vc.insert("type".into(), Value::Array(types_val));
    vc.insert("issuer".into(), json!(issuer));
    vc.insert("validFrom".into(), json!(valid_from));
    vc.insert("validUntil".into(), json!(valid_until));
    vc.insert("credentialSubject".into(), subject);
    if let Some(status) = credential_status {
        vc.insert("credentialStatus".into(), status);
    }
    Ok(Value::Object(vc))
}

/// Attach an eddsa-jcs-2022 Data Integrity proof to `credential`, and with an
/// ML-DSA key the ML-DSA proof beside it (a proof set; the ML-DSA key's
/// verificationMethod is the issuer's `#key-2`).
fn sign(
    credential: &Value,
    seed: &[u8],
    mldsa: Option<&MlDsaKeyPair>,
    issuer_did: &str,
    created: &str,
) -> Result<Value> {
    let ed_vm = verification_method_of(issuer_did);
    let Some(mldsa) = mldsa else {
        let opts = BuildProofOptions::new(ed_vm, created);
        return data_integrity::sign(credential, seed, &opts);
    };
    let ml_vm = crate::issuance::mldsa_verification_method(&ed_vm);
    crate::hybrid::sign_set(
        credential,
        seed,
        &ed_vm,
        Some(crate::hybrid::PqSigner {
            key: mldsa,
            verification_method: &ml_vm,
        }),
        None,
        created,
    )
}

/// did:key DID for a raw 32-byte Ed25519 seed.
fn did_of_seed(seed: &[u8]) -> Result<String> {
    let kp = Ed25519KeyPair::from_seed_slice(seed)?;
    ed25519_to_did_key(&kp.public_key())
}

/// Verify a trust-layer credential (root, recognized-issuer, or identity).
///
/// Checks the type (exactly one trust type), the issuer, the proof purpose,
/// that the verification method belongs to the issuer, the issuer's key
/// (from the host), the proof, and the validity window. Returns the Python
/// reason code on failure.
fn verify_trust_credential(
    credential: &Value,
    expected_type: &str,
    slot: &'static str,
    now_iso: &str,
    clock_skew_seconds: i64,
    post_quantum: &TrustPostQuantum,
    host: &mut dyn ChainHost,
) -> core::result::Result<(), Stop> {
    let reason = |r: &'static str| Err(Stop::Reason(r));
    let Some(obj) = credential.as_object() else {
        return reason("not_a_credential");
    };
    let types = match obj.get("type").and_then(|v| v.as_array()) {
        Some(t) if t.iter().any(|t| t.as_str() == Some(expected_type)) => t,
        _ => return reason("wrong_type"),
    };
    // Exactly one trust-layer type, so the credential cannot double as another
    // link in the chain.
    let trust_count = TRUST_TYPES
        .iter()
        .filter(|tt| types.iter().any(|t| t.as_str() == Some(**tt)))
        .count();
    // A list or object inside `type` cannot be compared with the trust types
    // (the reference stops there): never one clear type.
    let nested = types.iter().any(|t| t.is_array() || t.is_object());
    if trust_count != 1 || nested {
        return reason("ambiguous_type");
    }
    let issuer = match issuer_of(credential) {
        Some(i) if !i.is_empty() => i,
        _ => return reason("no_issuer"),
    };
    // One Ed25519 proof, or a proof set: the Ed25519 proof and one ML-DSA
    // proof beside it.
    let (proof, set) = match obj.get("proof") {
        Some(Value::Object(p)) => (p, None),
        Some(Value::Array(items)) => match crate::hybrid::set_members(items) {
            Some(m) if m.slhdsa128.is_none() && m.mldsa.is_some() => match m.eddsa.as_object() {
                Some(p) => (p, Some(m)),
                None => return reason("proof_malformed"),
            },
            _ => return reason("proof_malformed"),
        },
        _ => return reason("no_proof"),
    };
    if proof.get("proofPurpose").and_then(|v| v.as_str()) != Some("assertionMethod") {
        return reason("bad_proof_purpose");
    }
    let vm = match proof.get("verificationMethod").and_then(|v| v.as_str()) {
        Some(vm) if crate::verification_method::proof_method_names(proof, &issuer) => vm,
        _ => return reason("vm_mismatch"),
    };
    let public_key = match host.key(&issuer, vm) {
        None => {
            return Err(Stop::Ask(ChainAsk::Key {
                did: issuer,
                vm: vm.to_string(),
            }))
        }
        Some(None) => return reason("unresolved_key"),
        Some(Some(k)) => k,
    };
    // A credential with no JSON form has no signing input: its proof is
    // malformed, as the reference finds when it cannot canonicalize it.
    if host.unreadable(slot) {
        return reason("proof_malformed");
    }
    let mldsa_key = post_quantum.mldsa_keys.get(&issuer);
    let checked = match set {
        // A single Ed25519 proof: refused when post-quantum is required, and
        // always when the issuer's ML-DSA key is known (its proof was
        // stripped).
        None if post_quantum.require || mldsa_key.is_some() => {
            return reason("post_quantum_required")
        }
        None => crate::proof_json::verify_eddsa(credential, &public_key),
        Some(_) => match mldsa_key {
            None => return reason("mldsa_key_missing"),
            Some(ml) => crate::hybrid::verify_set(credential, &public_key, Some(ml), None),
        },
    };
    match checked {
        Ok(true) => {}
        Ok(false) => return reason("proof_invalid"),
        Err(_) => return reason("proof_malformed"),
    }

    // Temporal window.
    let time = |name: &str| {
        obj.get(name)
            .and_then(|v| v.as_str())
            .and_then(|t| parse_protocol_time_ns(t).ok())
    };
    let (Some(valid_from), Some(valid_until)) = (time("validFrom"), time("validUntil")) else {
        return reason("no_validity_window");
    };
    let Ok(now) = parse_protocol_time_ns(now_iso) else {
        return reason("no_validity_window");
    };
    let skew = seconds_to_ns(clock_skew_seconds);
    if now - valid_until > skew {
        return reason("expired");
    }
    if valid_from - now > skew {
        return reason("not_yet_valid");
    }
    Ok(())
}

/// Resolve an issuer's Ed25519 public key. Offline for did:key issuers, which is
/// all the vector and the current core support.
fn resolve_key(did: &str) -> Option<Vec<u8>> {
    if did.starts_with("did:key:") {
        did_key_to_ed25519(did).ok()
    } else {
        None
    }
}

/// Return the issuer DID, tolerating the list form used by multi-issuer VCs.
fn issuer_of(credential: &Value) -> Option<String> {
    match credential.get("issuer") {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Array(a)) => a.first().and_then(|v| v.as_str()).map(|s| s.to_string()),
        _ => None,
    }
}

/// Format Unix epoch seconds as "YYYY-MM-DDTHH:MM:SSZ" (inverse of
/// [`iso_to_epoch_seconds`] for whole-second UTC instants).
fn epoch_to_iso(epoch: i64) -> String {
    let days = epoch.div_euclid(86400);
    let secs = epoch.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    let hh = secs / 3600;
    let mm = (secs % 3600) / 60;
    let ss = secs % 60;
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// Civil date (year, month, day) from days since the Unix epoch. Howard
/// Hinnant's algorithm; the inverse of `time::days_from_civil`.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

// ---------------------------------------------------------------------------
// JSON entry (for the language SDKs)
// ---------------------------------------------------------------------------

/// The answers a host has given so far, read from a JSON request.
struct JsonHost<'a> {
    unreadable: &'a [Value],
    keys: &'a [Value],
    check_revoked: bool,
    revoked: Option<&'a Map<String, Value>>,
    action: Option<&'a Value>,
}

impl ChainHost for JsonHost<'_> {
    fn key(&mut self, did: &str, vm: &str) -> Option<Option<Vec<u8>>> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let entry = self.keys.iter().find(|k| {
            k.get("did").and_then(Value::as_str) == Some(did)
                && k.get("vm").and_then(Value::as_str) == Some(vm)
        })?;
        Some(
            entry
                .get("publicKey")
                .and_then(Value::as_str)
                .and_then(|k| STANDARD.decode(k).ok()),
        )
    }
    fn revoked(&mut self, which: &'static str) -> Option<bool> {
        if !self.check_revoked {
            return Some(false);
        }
        self.revoked?.get(which).and_then(Value::as_bool)
    }
    fn unreadable(&mut self, slot: &'static str) -> bool {
        self.unreadable.iter().any(|v| v.as_str() == Some(slot))
    }
    fn action(&mut self) -> Option<(bool, Option<String>)> {
        let a = self.action.filter(|a| a.is_object())?;
        Some((
            a.get("valid").and_then(Value::as_bool) == Some(true),
            a.get("issuer").and_then(Value::as_str).map(String::from),
        ))
    }
    fn action_refusal(&mut self) -> Option<String> {
        self.action?
            .get("reason")
            .and_then(Value::as_str)
            .map(String::from)
    }
}

fn ask_json(ask: &ChainAsk) -> Value {
    match ask {
        ChainAsk::Key { did, vm } => json!({"kind": "key", "did": did, "vm": vm}),
        ChainAsk::Revoked(which) => json!({"kind": "revoked", "which": which}),
        ChainAsk::Action => json!({"kind": "action"}),
    }
}

fn chain_json(r: &IdentityChainResult) -> Value {
    json!({
        "ok": r.ok, "reason": r.reason, "agentDid": r.agent_did,
        "issuerDid": r.issuer_did, "rootDid": r.root_did, "attributes": r.attributes,
    })
}

/// `requirePostQuantum` (true when absent) and `mldsaKeys` ({DID: ML-DSA
/// Multikey, "u" base64url}) of a walk request.
pub(crate) fn post_quantum_of(request: &Value) -> Result<TrustPostQuantum> {
    let require = match request.get("requirePostQuantum") {
        None | Some(Value::Null) => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return Err(CoreError::Json(
                "requirePostQuantum must be true or false".into(),
            ))
        }
    };
    let mut mldsa_keys = BTreeMap::new();
    match request.get("mldsaKeys") {
        None | Some(Value::Null) => {}
        Some(Value::Object(keys)) => {
            for (did, key) in keys {
                let raw = crate::decision::mldsa_key_from_json(key).ok_or_else(|| {
                    CoreError::Json(format!(
                        "mldsaKeys must map {did} to an ML-DSA Multikey (\"u\", base64url)"
                    ))
                })?;
                mldsa_keys.insert(did.clone(), raw);
            }
        }
        Some(_) => return Err(CoreError::Json("mldsaKeys must be a JSON object".into())),
    }
    Ok(TrustPostQuantum {
        require,
        mldsa_keys,
    })
}

/// The pinned root as the reference reads it: a root that is not given (or
/// false, zero, empty) pins nothing; a value that is not text pins a root no
/// issuer can be.
fn trusted_root_of(request: &Value) -> String {
    match request.get("trustedRoot") {
        Some(Value::String(s)) => s.clone(),
        None | Some(Value::Null) | Some(Value::Bool(false)) => String::new(),
        Some(Value::Number(n)) if n.as_f64() == Some(0.0) => String::new(),
        Some(Value::Array(a)) if a.is_empty() => String::new(),
        Some(Value::Object(o)) if o.is_empty() => String::new(),
        // NUL never appears in a DID.
        Some(_) => "\u{0}not a DID".to_string(),
    }
}

/// A true-or-false member: absent or null is false; anything else that is
/// not a boolean is a malformed request.
fn optional_bool(request: &Value, name: &str) -> Result<bool> {
    match request.get(name) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(CoreError::Json(format!("{name} must be true or false"))),
    }
}

fn optional_array<'a>(request: &'a Value, name: &str) -> Result<Option<&'a Vec<Value>>> {
    match request.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(a)) => Ok(Some(a)),
        Some(_) => Err(CoreError::Json(format!("{name} must be a list"))),
    }
}

fn required_text<'a>(request: &'a Value, name: &str) -> Result<&'a str> {
    request
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::Json(format!("{name} must be text")))
}

fn optional_object<'a>(request: &'a Value, name: &str) -> Option<&'a Value> {
    request.get(name).filter(|v| !v.is_null())
}

/// The valid_seconds rule every builder applies, with the reference's text.
fn valid_seconds_of(request: &Value, default: i64) -> Result<i64> {
    let refused = || {
        CoreError::Json("valid_seconds must be a whole number of seconds greater than zero".into())
    };
    match request.get("validSeconds") {
        None => Ok(default),
        Some(v) => v
            .as_i64()
            .filter(|n| *n > 0 && !v.is_f64())
            .ok_or_else(refused),
    }
}

fn walk_json(
    request: &Value,
    identity: &Value,
    recognized: &Value,
    required_action: &Value,
    has_action: bool,
) -> Result<core::result::Result<IdentityChainResult, Value>> {
    let skew = match request.get("clockSkewSeconds") {
        None | Some(Value::Null) => 30,
        Some(v) => crate::time_json::check_skew(v)?,
    };
    let empty = Vec::new();
    let unreadable = optional_array(request, "unreadable")?.unwrap_or(&empty);
    // A root credential the host could not hand over is still a root
    // credential given: it is checked (and is not a credential when its
    // copy is not an object), never skipped as absent.
    let root = if unreadable.iter().any(|v| v.as_str() == Some("root")) {
        Some(request.get("root").unwrap_or(&Value::Null))
    } else {
        optional_object(request, "root")
    };
    let mut host = JsonHost {
        unreadable,
        keys: request
            .get("keys")
            .and_then(Value::as_array)
            .unwrap_or(&empty),
        check_revoked: optional_bool(request, "checkRevoked")?,
        revoked: request.get("revoked").and_then(Value::as_object),
        action: optional_object(request, "action"),
    };
    let post_quantum = post_quantum_of(request)?;
    let walked = walk_identity_chain(
        identity,
        recognized,
        &trusted_root_of(request),
        root,
        has_action,
        required_action,
        required_text(request, "now")?,
        skew,
        &post_quantum,
        &mut host,
    );
    Ok(match walked {
        ChainWalk::Done(r) => Ok(r),
        ChainWalk::Ask(ask) => Err(json!({ "ask": ask_json(&ask) })),
    })
}

/// The root of trust rules, `{"op": ...}` in:
///
/// * `verifyChain` `{identity, recognized, trustedRoot, root?, hasAction?,
///   requiredAction? (issueAgentIdentity), now, clockSkewSeconds? (30),
///   keys?: [{did, vm, publicKey (standard base64) or null}],
///   checkRevoked?, revoked?: {recognized?, identity?}, action?: {valid,
///   issuer, reason? (the verifier's refusal)}, requirePostQuantum? (true), mldsaKeys?: {DID: ML-DSA Multikey
///   ("u", base64url)}}` -> `{"ask": {kind: "key" (did, vm) | "revoked" (which) |
///   "action"}}` or `{"result": {ok, reason, agentDid, issuerDid, rootDid,
///   attributes}}`. `requiredAction`, when given, is compared as given (a
///   value that is not one of the issuer's actions matches none);
///   `checkRevoked` and `hasAction` must be true or false. `unreadable`
///   names the slots ("recognized", "identity", "root", and for a robot
///   chain "hardwareCredential") whose credential had no JSON form: the host
///   sends them with those values as null and their proof is malformed. An
///   unreadable "requiredAction" is one no issuer holds. The host answers the ask (adds the key, null when it
///   cannot resolve one; the revocation answer; the action verdict from its
///   verifier) and calls again with the same request plus the answer. A
///   replay check of the action stays with the host, after an ok result.
/// * `verifyRobotChain` `{authorityIdentity, recognized, hardwareCredential,
///   robotPublicKey (standard base64 raw Ed25519), trustedRoot, root?, now,
///   clockSkewSeconds?, keys?, checkRevoked?, revoked?, requirePostQuantum?,
///   mldsaKeys?}` -> an ask, or
///   `{"result": {ok, reason, robotDid, issuerDid, rootDid, attributes,
///   hardwareRooted}}`: the chain for `issueRobotIdentity`, then the robot's
///   own credential, its subject, its key and the hardware root.
/// * `build` `{kind: "root" | "recognizedIssuer" | "agentIdentity" |
///   "robotIdentity", issuerDid, credentialId, validFrom, validSeconds?,
///   credentialStatus?, ...}` -> `{credential}`: the unsigned credential, for
///   the host to sign with the issuer's key (proof rules `prepare` and
///   `attach`). `root`: `name`, `scope?`; `recognizedIssuer`:
///   `subjectDid`, `recognizedActions?`; `agentIdentity`: `subjectDid`,
///   `attributes`; `robotIdentity`: `robotDid`, `hardwareKeyMultibase`,
///   `attributes`, `hardwareRootKeyMultibase?`.
pub fn rules_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let op = required_text(request, "op")?;
    let field = |name: &str| request.get(name).unwrap_or(&Value::Null);
    match op {
        "verifyChain" => {
            // Absent: the default action. Present: compared as given, so a
            // value that is not an action the issuer holds matches none.
            let default_action = Value::String(ACTION_ISSUE_AGENT_IDENTITY.into());
            let required = request.get("requiredAction").unwrap_or(&default_action);
            let has_action = optional_bool(request, "hasAction")?;
            Ok(
                match walk_json(
                    request,
                    field("identity"),
                    field("recognized"),
                    required,
                    has_action,
                )? {
                    Ok(r) => json!({ "result": chain_json(&r) }),
                    Err(ask) => ask,
                },
            )
        }
        "verifyRobotChain" => {
            use base64::{engine::general_purpose::STANDARD, Engine};
            let root = request
                .get("trustedRoot")
                .and_then(Value::as_str)
                .unwrap_or("");
            let robot_action = Value::String(ACTION_ISSUE_ROBOT_IDENTITY.into());
            let chain = match walk_json(
                request,
                field("authorityIdentity"),
                field("recognized"),
                &robot_action,
                false,
            )? {
                Ok(r) => r,
                Err(ask) => return Ok(ask),
            };
            let key = request
                .get("robotPublicKey")
                .and_then(Value::as_str)
                .and_then(|k| STANDARD.decode(k).ok())
                .unwrap_or_default();
            let r = crate::robotics::robot_identity_chain_tail(
                chain,
                // A robot credential with no JSON form cannot verify.
                if optional_array(request, "unreadable")?
                    .is_some_and(|u| u.iter().any(|v| v.as_str() == Some("hardwareCredential")))
                {
                    &Value::Null
                } else {
                    field("hardwareCredential")
                },
                root,
                &key,
                required_text(request, "now")?,
                &post_quantum_of(request)?,
            );
            Ok(json!({"result": {
                "ok": r.ok, "reason": r.reason, "robotDid": r.robot_did,
                "issuerDid": r.issuer_did, "rootDid": r.root_did,
                "attributes": r.attributes, "hardwareRooted": r.hardware_rooted,
            }}))
        }
        "build" => {
            let issuer = required_text(request, "issuerDid")?;
            let status = optional_object(request, "credentialStatus").cloned();
            // The reference checks the lifetime first, except for a robot
            // identity, whose own checks come before it.
            if request.get("kind").and_then(Value::as_str) != Some("robotIdentity") {
                valid_seconds_of(request, 1)?;
            }
            let (types, subject, default_seconds, status) = match required_text(request, "kind")? {
                "root" => {
                    let scope = match list_or_default(request, "scope", "scope")? {
                        Some(a) => Value::Array(a.clone()),
                        None => json!(["ai-agent", "robot"]),
                    };
                    let mut subject = Map::new();
                    subject.insert("id".into(), json!(issuer));
                    subject.insert("vouchVersion".into(), json!(PROTOCOL_VERSION));
                    subject.insert(
                        "rootOfTrust".into(),
                        json!({"name": field("name"), "scope": scope}),
                    );
                    (ROOT_OF_TRUST_TYPE, subject, ROOT_VALID_SECONDS, None)
                }
                "recognizedIssuer" => {
                    let subject_did = request
                        .get("subjectDid")
                        .and_then(Value::as_str)
                        .filter(|d| !d.is_empty())
                        .ok_or_else(|| CoreError::Json("issuer_did is required".into()))?;
                    let actions = match list_or_default(
                        request,
                        "recognizedActions",
                        "recognized_actions",
                    )? {
                        Some(a) => Value::Array(a.clone()),
                        None => json!([ACTION_ISSUE_AGENT_IDENTITY]),
                    };
                    let mut subject = Map::new();
                    subject.insert("id".into(), json!(subject_did));
                    subject.insert("recognizedActions".into(), actions);
                    subject.insert("recognizedIn".into(), json!(issuer));
                    (
                        RECOGNIZED_ISSUER_TYPE,
                        subject,
                        ISSUER_VALID_SECONDS,
                        status,
                    )
                }
                kind @ ("agentIdentity" | "robotIdentity") => {
                    let robot = kind == "robotIdentity";
                    let name = if robot { "robotDid" } else { "subjectDid" };
                    let subject_did = request
                        .get(name)
                        .and_then(Value::as_str)
                        .filter(|d| !d.is_empty())
                        .ok_or_else(|| {
                            CoreError::Json(if robot {
                                "robot_did is required".into()
                            } else {
                                "subject_did is required".into()
                            })
                        })?;
                    if subject_did == issuer {
                        return Err(CoreError::Json(
                            "an agent identity's subject must not be its issuer".into(),
                        ));
                    }
                    let attributes = if robot {
                        let hw = request
                            .get("hardwareKeyMultibase")
                            .and_then(Value::as_str)
                            .filter(|k| !k.is_empty())
                            .ok_or_else(|| {
                                CoreError::Json("hardware_key_multibase is required".into())
                            })?;
                        let mut attributes = attribute_map(field("attributes"))?;
                        attributes.insert("kind".into(), json!("robot"));
                        attributes.insert("hardwareKey".into(), json!(hw));
                        match optional_object(request, "hardwareRootKeyMultibase") {
                            None => {}
                            Some(Value::String(k)) if !k.is_empty() => {
                                attributes.insert("hardwareRootKey".into(), json!(k));
                            }
                            Some(_) => {
                                return Err(CoreError::Json(
                                    "hardware_root_key_multibase must be a multikey string".into(),
                                ))
                            }
                        }
                        attributes
                    } else {
                        attribute_map(field("attributes"))?
                    };
                    let mut subject = Map::new();
                    subject.insert("id".into(), json!(subject_did));
                    subject.insert("identity".into(), Value::Object(attributes));
                    (AGENT_IDENTITY_TYPE, subject, IDENTITY_VALID_SECONDS, status)
                }
                other => {
                    return Err(CoreError::Json(format!(
                        "no root of trust credential of kind {other:?}"
                    )))
                }
            };
            let valid_seconds = valid_seconds_of(request, default_seconds)?;
            let credential = envelope(
                required_text(request, "credentialId")?,
                &[VC_TYPE, types],
                issuer,
                Value::Object(subject),
                required_text(request, "validFrom")?,
                valid_seconds,
                status,
            )?;
            Ok(json!({ "credential": credential }))
        }
        #[cfg(feature = "std")]
        "sign" => sign_json(request),
        other => Err(CoreError::Json(format!(
            "unknown root of trust op {other:?}"
        ))),
    }
}

/// `{"op": "sign", "credential", "keys": K, "created", "postQuantum"?}` to
/// `{credential}`: the trust credential `build` gave, signed by the identity
/// whose keys `K` are (the same `K` the identity rules take). Its issuer must
/// be that identity. By default it carries two proofs, Ed25519 and ML-DSA;
/// `"postQuantum": false` signs with the Ed25519 key alone. An identity with
/// no ML-DSA key is refused by default, and the refusal says how to fix it.
#[cfg(feature = "std")]
fn sign_json(request: &Value) -> Result<Value> {
    let keys = crate::identity::Keys::read(request.get("keys").unwrap_or(&Value::Null))?;
    let created = required_text(request, "created")?;
    parse_protocol_time_ns(created)?;
    let post_quantum = match request.get("postQuantum") {
        None | Some(Value::Null) => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(CoreError::Json("postQuantum must be true or false".into())),
    };
    let credential = match request.get("credential") {
        Some(c @ Value::Object(o)) if !o.contains_key("proof") => c,
        Some(Value::Object(_)) => {
            return Err(CoreError::Json("the credential is already signed".into()))
        }
        _ => return Err(CoreError::Json("credential must be an object".into())),
    };
    if issuer_of(credential).as_deref() != Some(keys.did.as_str()) {
        return Err(CoreError::Json(
            "the credential's issuer is not the identity that signs it".into(),
        ));
    }
    let seed = zeroize::Zeroizing::new(keys.ed25519.seed());
    let mldsa = match (post_quantum, keys.mldsa.as_ref()) {
        (false, _) => None,
        (true, Some(key)) => Some(key),
        (true, None) => {
            return Err(CoreError::Json(crate::identity::no_post_quantum_key(
                &keys.did,
            )))
        }
    };
    Ok(json!({ "credential": sign(credential, &seed[..], mldsa, &keys.did, created)? }))
}

/// [`rules_json`] on request text, read with the nesting the reference's
/// canonical form allows (see [`crate::jcs::parse_deep`]), so a credential
/// nested 130 levels is judged by its proof, not refused unread.
pub fn rules_json_text(text: &str) -> Result<Value> {
    rules_json(&crate::jcs::parse_deep(text)?)
}

/// A list member that falls back to its default when absent, null or empty
/// (as the reference's `x or default`); any other type is refused.
fn list_or_default<'a>(
    request: &'a Value,
    name: &str,
    text: &str,
) -> Result<Option<&'a Vec<Value>>> {
    match request.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(a)) if a.is_empty() => Ok(None),
        Some(Value::Array(a)) => Ok(Some(a)),
        Some(_) => Err(CoreError::Json(format!("{text} must be a list"))),
    }
}

fn attribute_map(v: &Value) -> Result<Map<String, Value>> {
    match v.as_object() {
        Some(o) if !o.is_empty() => Ok(o.clone()),
        _ => Err(CoreError::Json(
            "attributes must be a non-empty dict".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const ROOT_SEED: [u8; 32] = [0x01; 32];
    const ISSUER_SEED: [u8; 32] = [0x02; 32];
    const AGENT_SEED: [u8; 32] = [0x03; 32];

    const VALID_FROM: &str = "2026-01-01T00:00:00Z";
    const CREATED: &str = "2026-01-01T00:00:00Z";
    const VALID_SECONDS: i64 = 100 * 365 * 24 * 3600;
    const NOW: &str = "2026-07-01T00:00:00Z";

    /// The Ed25519-only rule, for the tests about other checks.
    fn classical() -> TrustPostQuantum {
        TrustPostQuantum {
            require: false,
            ..Default::default()
        }
    }

    const ROOT_ID: &str = "urn:uuid:11111111-1111-1111-1111-111111111111";
    const RECOGNITION_ID: &str = "urn:uuid:22222222-2222-2222-2222-222222222222";
    const IDENTITY_ID: &str = "urn:uuid:33333333-3333-3333-3333-333333333333";

    fn load_vector() -> Value {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/root-of-trust/vector.json");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read vector {}: {e}", path.display()));
        serde_json::from_str(&text).expect("vector is valid JSON")
    }

    fn agent_attributes() -> Value {
        json!({ "owner": "Acme", "model": "gpt-x", "capabilityClass": "shopping" })
    }

    fn build_all() -> (Value, Value, Value) {
        let issuer_did = did_of_seed(&ISSUER_SEED).unwrap();
        let agent_did = did_of_seed(&AGENT_SEED).unwrap();

        let root = build_root_of_trust(
            &ROOT_SEED,
            "Vouch Machine Identity Root",
            None,
            VALID_SECONDS,
            VALID_FROM,
            CREATED,
            ROOT_ID,
            None,
        )
        .unwrap();

        let recognition = build_recognized_issuer(
            &ROOT_SEED,
            &issuer_did,
            Some(&[ACTION_ISSUE_AGENT_IDENTITY]),
            VALID_SECONDS,
            VALID_FROM,
            CREATED,
            None,
            RECOGNITION_ID,
            None,
        )
        .unwrap();

        let identity = build_agent_identity_credential(
            &ISSUER_SEED,
            &agent_did,
            &agent_attributes(),
            VALID_SECONDS,
            VALID_FROM,
            CREATED,
            None,
            IDENTITY_ID,
            None,
        )
        .unwrap();

        (root, recognition, identity)
    }

    // (a) Verify Python-signed credentials from the committed interop vector.
    #[test]
    fn verifies_python_signed_vector() {
        let vector = load_vector();
        let trusted_root = vector["trustedRoot"].as_str().unwrap();
        let result = verify_identity_chain(
            &vector["agentIdentity"],
            &vector["recognizedIssuer"],
            trusted_root,
            Some(&vector["rootOfTrust"]),
            None,
            ACTION_ISSUE_AGENT_IDENTITY,
            NOW,
            30,
            &classical(),
        );
        assert!(result.ok, "chain must verify: {:?}", result.reason);
        assert_eq!(
            result.agent_did.as_deref(),
            vector["expected"]["agentDid"].as_str()
        );
        assert_eq!(
            result.issuer_did.as_deref(),
            vector["expected"]["issuerDid"].as_str()
        );
        assert_eq!(result.root_did.as_deref(), Some(trusted_root));
    }

    // (b) Reproduce every proofValue byte-for-byte from the same fixed inputs.
    #[test]
    fn reproduces_vector_byte_for_byte() {
        let vector = load_vector();
        let (root, recognition, identity) = build_all();

        assert_eq!(
            root["proof"]["proofValue"], vector["rootOfTrust"]["proof"]["proofValue"],
            "root of trust proofValue diverges from Python"
        );
        assert_eq!(
            recognition["proof"]["proofValue"], vector["recognizedIssuer"]["proof"]["proofValue"],
            "recognized issuer proofValue diverges from Python"
        );
        assert_eq!(
            identity["proof"]["proofValue"], vector["agentIdentity"]["proof"]["proofValue"],
            "agent identity proofValue diverges from Python"
        );

        // The derived DIDs and validity window must also match the vector.
        assert_eq!(root["issuer"], vector["trustedRoot"]);
        assert_eq!(root["validUntil"], vector["rootOfTrust"]["validUntil"]);
        assert_eq!(identity["issuer"], vector["agentIdentity"]["issuer"]);
    }

    #[test]
    fn an_identity_issued_to_its_own_issuer_is_refused() {
        let (_, recognition, _) = build_all();
        let root_did = did_of_seed(&ROOT_SEED).unwrap();
        let issuer_did = did_of_seed(&ISSUER_SEED).unwrap();
        // The builders refuse it.
        assert!(build_agent_identity_credential(
            &ISSUER_SEED,
            &issuer_did,
            &agent_attributes(),
            VALID_SECONDS,
            VALID_FROM,
            CREATED,
            None,
            IDENTITY_ID,
            None,
        )
        .is_err());
        // One signed by hand is refused by the chain walk.
        let mut subject = Map::new();
        subject.insert("id".into(), json!(issuer_did));
        subject.insert("identity".into(), agent_attributes());
        let unsigned = envelope(
            IDENTITY_ID,
            &[VC_TYPE, AGENT_IDENTITY_TYPE],
            &issuer_did,
            Value::Object(subject),
            VALID_FROM,
            VALID_SECONDS,
            None,
        )
        .unwrap();
        let identity = sign(&unsigned, &ISSUER_SEED, None, &issuer_did, CREATED).unwrap();
        let result = verify_identity_chain(
            &identity,
            &recognition,
            &root_did,
            None,
            None,
            ACTION_ISSUE_AGENT_IDENTITY,
            NOW,
            30,
            &classical(),
        );
        assert!(!result.ok);
        assert_eq!(result.reason.as_deref(), Some("identity_self_issued"));
    }

    // Round-trip: credentials we build verify through our own chain walker.
    #[test]
    fn self_built_chain_verifies() {
        let (root, recognition, identity) = build_all();
        let root_did = did_of_seed(&ROOT_SEED).unwrap();
        let agent_did = did_of_seed(&AGENT_SEED).unwrap();
        let issuer_did = did_of_seed(&ISSUER_SEED).unwrap();

        let result = verify_identity_chain(
            &identity,
            &recognition,
            &root_did,
            Some(&root),
            None,
            ACTION_ISSUE_AGENT_IDENTITY,
            NOW,
            30,
            &classical(),
        );
        assert!(
            result.ok,
            "self-built chain must verify: {:?}",
            result.reason
        );
        assert_eq!(result.agent_did.as_deref(), Some(agent_did.as_str()));
        assert_eq!(result.issuer_did.as_deref(), Some(issuer_did.as_str()));
        assert_eq!(result.attributes, Some(agent_attributes()));
    }

    #[test]
    fn skew_outside_zero_to_120_is_refused() {
        let (root, recognition, identity) = build_all();
        let root_did = did_of_seed(&ROOT_SEED).unwrap();
        for skew in [-1, 121, 300, 1_000_000_000] {
            let result = verify_identity_chain(
                &identity,
                &recognition,
                &root_did,
                Some(&root),
                None,
                ACTION_ISSUE_AGENT_IDENTITY,
                NOW,
                skew,
                &classical(),
            );
            assert!(!result.ok, "skew {skew} must be refused");
            assert_eq!(result.reason.as_deref(), Some("invalid_clock_skew"));
        }
    }

    // (c) Adversarial: a tampered identity proof must break the chain.
    #[test]
    fn tampered_identity_proof_is_rejected() {
        let vector = load_vector();
        let mut identity = vector["agentIdentity"].clone();
        // Edit a signed attribute: the proof no longer matches. (A changed
        // proofValue whose S is no longer below the group order is a
        // malformed proof instead, as in the reference.)
        identity["credentialSubject"]["identity"]["capabilityClass"] = json!("admin");
        let result = verify_identity_chain(
            &identity,
            &vector["recognizedIssuer"],
            vector["trustedRoot"].as_str().unwrap(),
            Some(&vector["rootOfTrust"]),
            None,
            ACTION_ISSUE_AGENT_IDENTITY,
            NOW,
            30,
            &classical(),
        );
        assert!(!result.ok, "tampered proof must be rejected");
        assert_eq!(
            result.reason.as_deref(),
            Some("identity_proof_invalid"),
            "unexpected reason for tampered proof"
        );
    }

    /// An action credential by the agent, its proof naming `method`.
    fn action_by_agent(method: &str) -> Value {
        let agent = did_of_seed(&AGENT_SEED).unwrap();
        let intent = json!({
            "action": "read",
            "target": "files",
            "resource": "https://api.example.com/reports/q3",
        });
        let unsigned = json!({
            "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
            "id": "urn:uuid:44444444-4444-4444-4444-444444444444",
            "type": [VC_TYPE, "VouchCredential"],
            "issuer": agent,
            "validFrom": "2026-06-30T23:59:00Z",
            "validUntil": "2026-07-01T00:04:00Z",
            "credentialSubject": {"id": agent, "vouchVersion": "1.0", "intent": intent},
        });
        let opts = BuildProofOptions::new(method, "2026-06-30T23:59:00Z");
        data_integrity::sign(&unsigned, &AGENT_SEED, &opts).unwrap()
    }

    // The action credential passes the full check: its proof names the agent,
    // it is inside its window, and it carries what a credential must.
    #[test]
    fn the_action_credential_passes_the_full_check() {
        let (root, recognition, identity) = build_all();
        let root_did = did_of_seed(&ROOT_SEED).unwrap();
        let agent = did_of_seed(&AGENT_SEED).unwrap();
        let other = did_of_seed(&ISSUER_SEED).unwrap();
        let walk = |action: &Value, now: &str| {
            verify_identity_chain(
                &identity,
                &recognition,
                &root_did,
                Some(&root),
                Some(action),
                ACTION_ISSUE_AGENT_IDENTITY,
                now,
                30,
                &classical(),
            )
        };
        let good = action_by_agent(&verification_method_of(&agent));
        let result = walk(&good, NOW);
        assert!(result.ok, "{:?}", result.reason);
        assert!(walk(&action_by_agent(&format!("{agent}#key-1")), NOW).ok);

        let mut refused = vec![
            (verification_method_of(&other), "names another DID"),
            (format!("{agent}#key-9"), "names no key of the agent's"),
            (agent.clone(), "has no fragment"),
        ]
        .into_iter()
        .map(|(method, why)| (action_by_agent(&method), why))
        .collect::<Vec<_>>();
        let mut tampered = good.clone();
        tampered["credentialSubject"]["intent"]["action"] = json!("delete");
        refused.push((tampered, "changed after signing"));
        let mut bare = good.clone();
        bare.as_object_mut().unwrap().remove("proof");
        refused.push((bare, "has no proof"));
        for (action, why) in refused {
            let result = walk(&action, NOW);
            assert!(!result.ok, "{why}");
            assert_eq!(
                result.reason.as_deref(),
                Some("action_proof_invalid"),
                "{why}"
            );
        }
        for now in ["2026-07-01T00:04:31Z", "2026-06-30T23:58:29Z"] {
            assert_eq!(
                walk(&good, now).reason.as_deref(),
                Some("action_proof_invalid"),
                "{now}"
            );
        }
    }

    /// An action credential by the agent that carries a one-link delegation
    /// chain: `grantor_seed` signs the grant that names the agent.
    fn delegated_action(grantor_seed: &[u8; 32]) -> Value {
        let agent = did_of_seed(&AGENT_SEED).unwrap();
        let grantor = did_of_seed(grantor_seed).unwrap();
        let (from, until) = ("2026-06-30T23:00:00Z", "2026-07-01T01:00:00Z");
        let grant_opts = crate::credentials::BuildCredentialOptions {
            issuer_did: grantor.clone(),
            credential_id: "urn:uuid:55555555-5555-5555-5555-555555555555".into(),
            intent: json!({
                "action": "read",
                "target": "files",
                "resource": "https://api.example.com/reports",
                "delegatee": agent,
            }),
            valid_from: from.into(),
            valid_until: until.into(),
            reputation_score: None,
            delegation_chain: None,
            credential_status: None,
        };
        let grant = crate::credentials::sign_vouch_credential(
            &grant_opts,
            grantor_seed,
            &BuildProofOptions::new(verification_method_of(&grantor), from),
        )
        .unwrap();
        let intent = json!({
            "action": "read",
            "target": "files",
            "resource": "https://api.example.com/reports/q3",
        });
        let link = json!({
            "issuer": grantor,
            "subject": agent,
            "intent": intent,
            "validFrom": from,
            "validUntil": until,
            "parentProofValue": grant["proof"]["proofValue"].as_str().unwrap()[..64],
            "parentCredential": grant,
        });
        let action_opts = crate::credentials::BuildCredentialOptions {
            issuer_did: agent.clone(),
            credential_id: "urn:uuid:66666666-6666-6666-6666-666666666666".into(),
            intent,
            valid_from: "2026-06-30T23:59:00Z".into(),
            valid_until: "2026-07-01T00:04:00Z".into(),
            reputation_score: None,
            delegation_chain: Some(json!([link])),
            credential_status: None,
        };
        crate::credentials::sign_vouch_credential(
            &action_opts,
            &AGENT_SEED,
            &BuildProofOptions::new(verification_method_of(&agent), "2026-06-30T23:59:00Z"),
        )
        .unwrap()
    }

    // An action credential that carries a delegation chain is taken when the
    // chain starts at the pinned root, and refused when it starts anywhere
    // else.
    #[test]
    fn a_delegated_action_starts_at_the_pinned_root() {
        let (root, recognition, identity) = build_all();
        let root_did = did_of_seed(&ROOT_SEED).unwrap();
        let walk = |action: &Value| {
            verify_identity_chain(
                &identity,
                &recognition,
                &root_did,
                Some(&root),
                Some(action),
                ACTION_ISSUE_AGENT_IDENTITY,
                NOW,
                30,
                &classical(),
            )
        };
        let from_root = delegated_action(&ROOT_SEED);
        let result = walk(&from_root);
        assert!(result.ok, "{:?}", result.reason);

        let from_other = delegated_action(&ISSUER_SEED);
        assert_eq!(
            walk(&from_other).reason.as_deref(),
            Some(REASON_ACTION_UNTRUSTED_ROOT)
        );
    }

    // The shared identity-chain pinned-keys vector, run as every host SDK
    // runs it: the chain walk (`verifyChain`) answered with the pinned keys,
    // and the action decided with the request the C ABI wrappers send
    // (`trustedRoot` the one root, `chainRequiredOutsideRoots` false, the
    // pinned keys as `trustedKeys`). A pinned key finds a DID's key and never
    // makes that DID a starting point for the action's chain of grants.
    #[test]
    fn identity_chain_pins_vector() {
        use base64::{
            engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
            Engine,
        };
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/identity-chain-pins/vector.json");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read vector {}: {e}", path.display()));
        let v: Value = serde_json::from_str(&text).expect("vector is valid JSON");
        let pins = v["pinnedKeysBase64"].as_object().unwrap();
        let trusted_keys: Map<String, Value> = pins
            .iter()
            .map(|(did, key)| {
                let raw = STANDARD.decode(key.as_str().unwrap()).unwrap();
                let jwk =
                    json!({"kty": "OKP", "crv": "Ed25519", "x": URL_SAFE_NO_PAD.encode(&raw)});
                (did.clone(), Value::String(jwk.to_string()))
            })
            .collect();
        let run = |case: &Value, pinned: &Map<String, Value>| -> Value {
            let root = case["trustedRoot"].as_str().unwrap();
            let mut req = json!({
                "op": "verifyChain",
                "identity": case["identity"],
                "recognized": case["recognized"],
                "trustedRoot": root,
                "hasAction": true,
                "now": NOW,
                "requirePostQuantum": false,
                "keys": [],
            });
            for _ in 0..16 {
                let out = rules_json(&req).unwrap();
                if let Some(result) = out.get("result") {
                    return result.clone();
                }
                let ask = &out["ask"];
                match ask["kind"].as_str().unwrap() {
                    "key" => {
                        let did = ask["did"].as_str().unwrap();
                        let key = match pinned.get(did) {
                            Some(k) => Value::String(k.as_str().unwrap().to_string()),
                            None => did_key_to_ed25519(did)
                                .map(|k| Value::String(STANDARD.encode(k)))
                                .unwrap_or(Value::Null),
                        };
                        req["keys"]
                            .as_array_mut()
                            .unwrap()
                            .push(json!({"did": did, "vm": ask["vm"], "publicKey": key}));
                    }
                    "action" => {
                        let keys: Map<String, Value> = trusted_keys
                            .iter()
                            .filter(|(did, _)| pinned.contains_key(*did))
                            .map(|(d, k)| (d.clone(), k.clone()))
                            .collect();
                        let decided = crate::decision::decide_json(&json!({
                            "credential": case["action"].to_string(),
                            "now": NOW,
                            "clockSkewSeconds": 30,
                            "statusLists": {},
                            "checkStatus": true,
                            "requirePostQuantum": false,
                            "mldsaKeys": {},
                            "trustedRoot": [root],
                            "chainRequiredOutsideRoots": false,
                            "trustedKeys": keys,
                        }))
                        .unwrap();
                        req["action"] = json!({
                            "valid": decided["valid"],
                            "issuer": decided["passport"]["issuer"],
                            "reason": decided["reason"],
                        });
                    }
                    other => panic!("unexpected ask {other}"),
                }
            }
            panic!("the walk did not finish");
        };
        let cases = v["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 5);
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let result = run(case, pins);
            assert_eq!(result["ok"], case["expected"]["ok"], "{name}: {result}");
            assert_eq!(result["reason"], case["expected"]["reason"], "{name}");
        }
        // Without its pin, a did:web root or agent is not found.
        for (name, did) in [
            (
                "pinned_did_web_root_named_as_trusted_root_passes",
                "did:web:root.example",
            ),
            (
                "did_web_agent_pinned_key_no_chain_passes",
                "did:web:agent.example",
            ),
        ] {
            let case = cases.iter().find(|c| c["name"] == name).unwrap();
            let mut fewer = pins.clone();
            fewer.remove(did);
            assert_eq!(run(case, &fewer)["ok"], false, "{name} without its pin");
        }
    }

    // The offline check (no pinned keys) gives the same refusals for the
    // did:key cases: the chain must start at the trusted root.
    #[test]
    fn identity_chain_pins_vector_offline() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/identity-chain-pins/vector.json");
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        for case in v["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            if !case["trustedRoot"]
                .as_str()
                .unwrap()
                .starts_with("did:key:")
                || !case["identity"]["credentialSubject"]["id"]
                    .as_str()
                    .unwrap()
                    .starts_with("did:key:")
            {
                continue;
            }
            let result = verify_identity_chain(
                &case["identity"],
                &case["recognized"],
                case["trustedRoot"].as_str().unwrap(),
                None,
                Some(&case["action"]),
                ACTION_ISSUE_AGENT_IDENTITY,
                NOW,
                30,
                &classical(),
            );
            assert_eq!(
                result.ok,
                case["expected"]["ok"].as_bool().unwrap(),
                "{name}"
            );
            assert_eq!(
                result.reason.as_deref(),
                case["expected"]["reason"].as_str(),
                "{name}"
            );
        }
    }

    // A recognition that does not grant the required action is rejected.
    #[test]
    fn wrong_action_is_rejected() {
        let (root, _recognition, identity) = build_all();
        let root_did = did_of_seed(&ROOT_SEED).unwrap();
        let issuer_did = did_of_seed(&ISSUER_SEED).unwrap();
        let recognition = build_recognized_issuer(
            &ROOT_SEED,
            &issuer_did,
            Some(&[ACTION_ISSUE_ROBOT_IDENTITY]),
            VALID_SECONDS,
            VALID_FROM,
            CREATED,
            None,
            RECOGNITION_ID,
            None,
        )
        .unwrap();
        let result = verify_identity_chain(
            &identity,
            &recognition,
            &root_did,
            Some(&root),
            None,
            ACTION_ISSUE_AGENT_IDENTITY,
            NOW,
            30,
            &classical(),
        );
        assert!(!result.ok);
        assert_eq!(
            result.reason.as_deref(),
            Some("issuer_not_recognized_for_action")
        );
    }

    // A credential carrying two trust types is ambiguous and rejected.
    #[test]
    fn ambiguous_type_is_rejected() {
        let (_root, recognition, mut identity) = build_all();
        identity["type"] = json!([VC_TYPE, AGENT_IDENTITY_TYPE, RECOGNIZED_ISSUER_TYPE]);
        let root_did = did_of_seed(&ROOT_SEED).unwrap();
        let result = verify_identity_chain(
            &identity,
            &recognition,
            &root_did,
            None,
            None,
            ACTION_ISSUE_AGENT_IDENTITY,
            NOW,
            30,
            &classical(),
        );
        assert!(!result.ok);
        assert_eq!(result.reason.as_deref(), Some("identity_ambiguous_type"));
    }

    #[test]
    fn epoch_iso_roundtrip() {
        assert_eq!(epoch_to_iso(0), "1970-01-01T00:00:00Z");
        let from = iso_to_epoch_seconds(VALID_FROM).unwrap();
        assert_eq!(epoch_to_iso(from + VALID_SECONDS), "2125-12-08T00:00:00Z");
    }

    fn walk_request(extra: Value) -> Value {
        let (root, recognition, identity) = build_all();
        let mut req = json!({
            "op": "verifyChain",
            "identity": identity,
            "recognized": recognition,
            "trustedRoot": did_of_seed(&ROOT_SEED).unwrap(),
            "root": root,
            "now": NOW,
            // The chain carries the Ed25519 proof alone.
            "requirePostQuantum": false,
        });
        for (k, v) in extra.as_object().unwrap() {
            req[k] = v.clone();
        }
        req
    }

    /// Walk with the offline keys: answer every key ask from the did:key.
    fn walk(mut req: Value) -> Value {
        use base64::{engine::general_purpose::STANDARD, Engine};
        for _ in 0..8 {
            let out = rules_json(&req).unwrap();
            let Some(ask) = out.get("ask") else {
                return out["result"].clone();
            };
            assert_eq!(ask["kind"], "key", "{out}");
            let did = ask["did"].as_str().unwrap();
            let key = did_key_to_ed25519(did).unwrap();
            let keys = req
                .as_object_mut()
                .unwrap()
                .entry("keys")
                .or_insert(json!([]));
            keys.as_array_mut()
                .unwrap()
                .push(json!({"did": did, "vm": ask["vm"], "publicKey": STANDARD.encode(key)}));
        }
        panic!("the walk did not finish");
    }

    #[test]
    fn a_required_action_is_compared_as_given() {
        assert_eq!(walk(walk_request(json!({})))["ok"], json!(true));
        for odd in [
            json!(null),
            json!(5),
            json!(["issueAgentIdentity"]),
            json!(""),
        ] {
            let got = walk(walk_request(json!({ "requiredAction": odd })));
            assert_eq!(
                got["reason"],
                json!("issuer_not_recognized_for_action"),
                "{odd}"
            );
        }
    }

    #[test]
    fn flags_that_are_not_true_or_false_are_refused() {
        for (name, value) in [("checkRevoked", json!(1)), ("hasAction", json!("true"))] {
            let err = rules_json(&walk_request(json!({ name: value }))).unwrap_err();
            assert_eq!(
                err,
                CoreError::Json(format!("{name} must be true or false"))
            );
        }
    }

    #[test]
    fn an_unreadable_credential_has_a_malformed_proof() {
        let got = walk(walk_request(json!({"unreadable": ["identity"]})));
        assert_eq!(got["reason"], json!("identity_proof_malformed"));
        let got = walk(walk_request(json!({"unreadable": ["recognized"]})));
        assert_eq!(got["reason"], json!("recognized_issuer_proof_malformed"));
    }

    #[test]
    fn an_unreadable_required_action_matches_no_action() {
        let got = walk(walk_request(json!({
            "requiredAction": null, "unreadable": ["requiredAction"]
        })));
        assert_eq!(got["reason"], json!("issuer_not_recognized_for_action"));
        let got = walk(walk_request(json!({
            "requiredAction": "issueAgentIdentity", "unreadable": ["requiredAction"]
        })));
        assert_eq!(got["reason"], json!("issuer_not_recognized_for_action"));
    }

    #[test]
    fn an_unreadable_root_that_is_not_an_object_is_not_a_credential() {
        // The host's copy of a root with no JSON form (a NaN, a lone
        // surrogate) is null: the root was still given, so it is checked.
        let got = walk(walk_request(json!({"root": null, "unreadable": ["root"]})));
        assert_eq!(got["reason"], json!("root_not_a_credential"));
        let got = walk(walk_request(json!({"root": null})));
        assert_eq!(got["ok"], json!(true));
    }

    #[test]
    fn a_trust_type_list_with_a_nested_list_is_ambiguous() {
        let (_, mut recognition, identity) = build_all();
        recognition["type"]
            .as_array_mut()
            .unwrap()
            .push(json!(["VouchRootOfTrust"]));
        let got = walk(walk_request(
            json!({"recognized": recognition, "identity": identity}),
        ));
        assert_eq!(got["reason"], json!("recognized_issuer_ambiguous_type"));
    }

    #[test]
    fn a_trusted_root_that_is_not_text_pins_nothing_an_issuer_can_be() {
        let got = walk(walk_request(json!({"trustedRoot": 5})));
        assert_eq!(got["reason"], json!("recognized_issuer_not_from_root"));
        let got = walk(walk_request(json!({"trustedRoot": ""})));
        assert_eq!(got["reason"], json!("no_trusted_root"));
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "the std build's 512-level allowance")]
    fn a_deep_credential_is_read_and_judged_by_its_proof() {
        let (_, recognition, mut identity) = build_all();
        let deep =
            crate::jcs::parse_deep(&format!("{}{}", "[".repeat(130), "]".repeat(130))).unwrap();
        identity["x"] = deep;
        let mut req = walk_request(json!({"recognized": recognition}));
        req["identity"] = identity;
        let text = req.to_string();
        assert!(
            serde_json::from_str::<Value>(&text).is_err(),
            "deeper than the default reader"
        );
        let out = rules_json_text(&text).unwrap();
        assert!(out.get("ask").is_some() || out.get("result").is_some());
    }

    #[test]
    #[cfg_attr(feature = "std", ignore = "checks the no_std build")]
    fn no_std_text_entry_refuses_past_the_cap_before_parsing() {
        let (_, recognition, _) = build_all();
        let req = walk_request(json!({"recognized": recognition})).to_string();
        for n in [32, 129, 600] {
            let deep = format!("{}{}", "[".repeat(n), "]".repeat(n));
            let text = format!("{{\"x\":{deep},{}", &req[1..]);
            assert_eq!(
                rules_json_text(&text).unwrap_err(),
                crate::nesting::too_deep(),
                "{n} levels"
            );
        }
    }

    #[test]
    fn build_refuses_wrong_types_and_a_window_past_year_9999() {
        let base = json!({"op": "build", "issuerDid": "did:web:a.example", "credentialId": "urn:x",
                          "validFrom": "2026-01-01T00:00:00Z"});
        let with = |k: &str, v: Value, kind: &str| {
            let mut r = base.clone();
            r["kind"] = json!(kind);
            r["name"] = json!("n");
            r["subjectDid"] = json!("did:web:b.example");
            r[k] = v;
            rules_json(&r)
        };
        assert_eq!(
            with("scope", json!("robot"), "root").unwrap_err(),
            CoreError::Json("scope must be a list".into())
        );
        assert_eq!(
            with("recognizedActions", json!({"a": 1}), "recognizedIssuer").unwrap_err(),
            CoreError::Json("recognized_actions must be a list".into())
        );
        assert!(with("validSeconds", json!(null), "root").is_err());
        let err = with("validSeconds", json!(i64::MAX), "root").unwrap_err();
        assert_eq!(
            err,
            CoreError::Json("valid_seconds puts validUntil past 9999-12-31T23:59:59Z".into())
        );
        let mut r = base.clone();
        r["kind"] = json!("root");
        r["validFrom"] = json!("9999-12-31T23:59:58Z");
        r["validSeconds"] = json!(1);
        assert_eq!(
            rules_json(&r).unwrap()["credential"]["validUntil"],
            json!("9999-12-31T23:59:59Z")
        );
    }

    // The agent identity credential: the vector's credential for a good
    // input, a refusal for each bad one.
    #[test]
    fn build_agent_identity_credential_makes_the_vector_credential() {
        let agent_did = did_of_seed(&AGENT_SEED).unwrap();
        let (root, recognition, built) = build_all();
        let shared = build_agent_identity_credential(
            &ISSUER_SEED,
            &agent_did,
            &agent_attributes(),
            VALID_SECONDS,
            VALID_FROM,
            CREATED,
            None,
            IDENTITY_ID,
            None,
        )
        .unwrap();
        assert_eq!(shared, built, "the same credential each time");
        assert_eq!(shared["type"], json!([VC_TYPE, AGENT_IDENTITY_TYPE]));
        // One signature, and it is the Ed25519 one.
        let proof = shared["proof"].as_object().expect("one proof, not a set");
        assert_eq!(proof["cryptosuite"], json!("eddsa-jcs-2022"));
        assert_eq!(
            shared["proof"]["proofValue"],
            load_vector()["agentIdentity"]["proof"]["proofValue"]
        );

        let root_did = did_of_seed(&ROOT_SEED).unwrap();
        let chain = |identity: &Value, trusted: &str| {
            verify_identity_chain(
                identity,
                &recognition,
                trusted,
                Some(&root),
                None,
                ACTION_ISSUE_AGENT_IDENTITY,
                NOW,
                30,
                &classical(),
            )
        };
        assert!(chain(&shared, &root_did).ok);

        // A changed attribute no longer matches the signature.
        let mut changed = shared.clone();
        changed["credentialSubject"]["identity"]["owner"] = json!("Someone Else");
        assert_eq!(
            chain(&changed, &root_did).reason.as_deref(),
            Some("identity_proof_invalid")
        );
        // Another root is not the one that recognized the issuer.
        let other_root = did_of_seed(&AGENT_SEED).unwrap();
        assert!(!chain(&shared, &other_root).ok);
        // An issuer the root never recognized signs with the wrong key.
        let stranger = build_agent_identity_credential(
            &[0x09; 32],
            &agent_did,
            &agent_attributes(),
            VALID_SECONDS,
            VALID_FROM,
            CREATED,
            None,
            IDENTITY_ID,
            None,
        )
        .unwrap();
        assert_eq!(
            chain(&stranger, &root_did),
            chain(
                &build_agent_identity_credential(
                    &[0x09; 32],
                    &agent_did,
                    &agent_attributes(),
                    VALID_SECONDS,
                    VALID_FROM,
                    CREATED,
                    None,
                    IDENTITY_ID,
                    None,
                )
                .unwrap(),
                &root_did
            )
        );
        assert!(!chain(&stranger, &root_did).ok);
    }

    #[test]
    fn build_agent_identity_credential_refuses_bad_input() {
        let agent_did = did_of_seed(&AGENT_SEED).unwrap();
        let issuer_did = did_of_seed(&ISSUER_SEED).unwrap();
        let good = agent_attributes();
        let status = json!({"type": "BitstringStatusListEntry"});
        // (seed, subject, attributes, lifetime, valid_from, status)
        #[allow(clippy::type_complexity)]
        let cases: [(&[u8], &str, Value, i64, &str, Option<Value>); 8] = [
            (&ISSUER_SEED, "", good.clone(), 60, VALID_FROM, None),
            (&ISSUER_SEED, &agent_did, json!({}), 60, VALID_FROM, None),
            (
                &ISSUER_SEED,
                &agent_did,
                json!(["owner"]),
                60,
                VALID_FROM,
                None,
            ),
            (&ISSUER_SEED, &agent_did, json!(null), 60, VALID_FROM, None),
            (
                &ISSUER_SEED,
                &issuer_did,
                good.clone(),
                60,
                VALID_FROM,
                None,
            ),
            (&[0x02; 31], &agent_did, good.clone(), 60, VALID_FROM, None),
            (
                &ISSUER_SEED,
                &agent_did,
                good.clone(),
                i64::MAX,
                VALID_FROM,
                None,
            ),
            (
                &ISSUER_SEED,
                &agent_did,
                good.clone(),
                60,
                "yesterday",
                Some(status),
            ),
        ];
        for (index, (seed, subject, attributes, seconds, from, status)) in
            cases.into_iter().enumerate()
        {
            let made = build_agent_identity_credential(
                seed,
                subject,
                &attributes,
                seconds,
                from,
                CREATED,
                status,
                IDENTITY_ID,
                None,
            );
            assert!(made.is_err(), "case {index} is a bad input");
        }
    }

    // test-vectors/names/names.json lists the names of this module that
    // every SDK shares. Each one is here and builds the credential.
    #[test]
    fn the_names_vector_lists_names_this_module_has() {
        type Build = fn(
            &[u8],
            &str,
            &Value,
            i64,
            &str,
            &str,
            Option<Value>,
            &str,
            Option<&MlDsaKeyPair>,
        ) -> Result<Value>;
        let declared: [(&str, Build); 1] = [(
            "build_agent_identity_credential",
            build_agent_identity_credential,
        )];
        let call = |name: &str| -> Result<Value> {
            let build = declared
                .iter()
                .find(|(declared_name, _)| *declared_name == name)
                .unwrap_or_else(|| panic!("names.json lists {name}, which is not declared here"))
                .1;
            build(
                &ISSUER_SEED,
                &did_of_seed(&AGENT_SEED).unwrap(),
                &agent_attributes(),
                VALID_SECONDS,
                VALID_FROM,
                CREATED,
                None,
                IDENTITY_ID,
                None,
            )
        };
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/names/names.json");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read names {}: {e}", path.display()));
        let names: Value = serde_json::from_str(&text).expect("names.json is valid JSON");
        let mut listed = 0;
        for row in names["linked"].as_array().expect("linked is a list") {
            let Some(entries) = row["rust"].as_array() else {
                continue;
            };
            for entry in entries {
                if entry["of"] != json!("vouch_core::root_of_trust") {
                    continue;
                }
                listed += 1;
                assert_eq!(entry["kind"], json!("call"), "{entry}");
                assert!(entry.get("old").is_none(), "one name only: {entry}");
                let made = call(entry["name"].as_str().expect("a name"));
                assert!(made.is_ok(), "{entry}");
            }
        }
        assert!(listed >= 1, "names.json lists no name of this module");
    }
}
