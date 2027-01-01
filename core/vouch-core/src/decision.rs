//! The verifier's decision, with no I/O: accept or refuse a Vouch Credential,
//! and why, exactly as the Python reference `vouch.verifier` decides it.
//!
//! The host language does every fetch (DID documents, did:webvh logs, status
//! lists) and keeps the replay store. It hands this module what it fetched,
//! the caller's trust settings and the clock; this module gives back the same
//! verdict and the same refusal text as `vouch.verifier.Verifier.verify`.
//!
//! The order of the checks is the reference's, the same on every path:
//!
//! 1. the credential's shape ([`structure_problem`]): contexts, types, issuer,
//!    vouchVersion, intent and its resource, the validity window, and the
//!    credential's own binding fields; then the trusted issuers (when the
//!    caller limits them); then every proof's own fields ([`read_proofs`])
//!    and the cryptosuites the verifier requires (`requireSuites`);
//! 2. for a delegation chain, before any key is looked up: the size guard
//!    and any depth budget, the trusted roots, and the link fields alone
//!    (each link continues the one before it, the chain starts at a trusted
//!    root, and every grant is bound to the grant before it);
//! 3. the issuer's keys, then the proof (or every proof of a proof set), with
//!    the post-quantum rule: a single classical proof is refused when the
//!    caller requires post-quantum, supplies a post-quantum key, or the
//!    issuer's DID document publishes one; and a proof set must carry the
//!    proof of every post-quantum suite whose key was supplied or published;
//! 4. the delegation chain's signed grants
//!    ([`crate::delegation::verify_delegation_chain_with`]);
//! 5. the server's own revoked list ([`crate::revoked_list`]), then the
//!    credential's status, then each grant's status;
//! 6. the replay key ([`ReplayIdentity`]): the host marks it in its store.

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::collections::BTreeMap;

use serde_json::{json, Map, Value};

use crate::data_integrity;
use crate::delegatee_keys::{self, ChainWalk, NamedKeys};
use crate::delegation::ChainOptions;
use crate::did_document;
use crate::error::{CoreError, Result};
use crate::grant_chain;
use crate::hybrid;
use crate::keys;
use crate::multikey;
use crate::pq;
use crate::revoked_list::{self, RevokedList};
use crate::status_list;
use crate::time::{
    check_clock_skew, parse_protocol_time_ns, window_state_ns, WindowState, MAX_CLOCK_SKEW_SECONDS,
};

/// The log of the signer's did:webvh DID says that the DID is deactivated.
pub const REASON_DEACTIVATED: &str = "did_deactivated";

/// The refusal when the issuer's key cannot be established.
pub const REASON_NO_KEY: &str = "no key to check the signature with";
/// Under a pinned owner's card: the signer publishes its keys in a DID
/// document, the server has no ML-DSA key for it, and the document is not here.
pub const REASON_NO_DOCUMENT: &str =
    "the signer's DID document could not be fetched, so its ML-DSA key is not known";
/// A proof set carries an ML-DSA proof, and no ML-DSA key was found for it.
/// It lives here so the no_std build has it too.
pub const REASON_NO_MLDSA_KEY: &str = "no ML-DSA key to check the post-quantum proof with";
/// The refusal when a chained credential arrives and no trusted roots are
/// known ("<root DID>" is replaced by the chain's starting point, see
/// [`untrusted_root_reason`]).
pub const REASON_UNTRUSTED_START: &str =
    "the chain's starting point is not trusted: run `vouch trust <root DID>`";
/// The refusal when the chain starts somewhere the trusted roots do not name.
pub const REASON_START_NOT_LISTED: &str = "the chain's starting point is not trusted: run \
     `vouch trust <root DID>` (it is not one of the trusted roots)";
/// The refusal when a chain is larger than the verifier's budget.
pub const REASON_BUDGET: &str = "verifier_budget_exceeded";
/// The refusal when the caller named trusted roots and a credential without
/// a delegation chain comes from an issuer that is not one of them.
pub const REASON_CHAIN_REQUIRED: &str = "delegation_chain_required";
/// The refusal a host gives when its replay store already holds the key.
pub const REASON_REPLAYED: &str = "this credential was already used";
/// The refusal when the credential's validity window has ended.
pub const REASON_EXPIRED: &str = "the credential expired";
/// The refusal when the credential's validity window has not started.
pub const REASON_NOT_YET_VALID: &str = "the credential is not yet valid";
/// The cause, for the host's log and its help text, of a refusal for the
/// validity window when the credential's Ed25519 signature holds under a key
/// already at hand: the window is the one its signer signed.
pub const CAUSE_SIGNATURE_HOLDS: &str = "the signature holds";
/// The cause of a refusal for the validity window when the credential's
/// Ed25519 signature does not hold under a key already at hand: the window may
/// not be the one its signer signed.
pub const CAUSE_SIGNATURE_DOES_NOT_HOLD: &str = "the signature does not hold";
/// Credentials valid this long or less (12 hours) are single use.
pub const DEFAULT_MAX_REPLAY_WINDOW_SECONDS: f64 = 12.0 * 60.0 * 60.0;
/// The clock skew the reference verifier allows by default, in seconds.
pub const DEFAULT_CLOCK_SKEW_SECONDS: i64 = 30;
/// The start of the error a caller gets when it handed over the issuer's
/// Ed25519 key, the credential carries a post-quantum proof, and no ML-DSA-44
/// key is known (the reference raises `MissingMLDSAKeyError`). Bindings
/// raise their own error type when an error starts with this text.
pub const MISSING_MLDSA_KEY: &str = "missing_mldsa_key";

const VC_CONTEXT_V2: &str = "https://www.w3.org/ns/credentials/v2";
const REQUIRED_TYPES: [&str; 2] = ["VerifiableCredential", "VouchCredential"];
const SUPPORTED_VOUCH_VERSIONS: [&str; 1] = ["1.0"];
const ASSERTION: &str = "assertionMethod";
pub(crate) const ROOT_PLACEHOLDER: &str = "<root DID>";
const VALUE_ERROR: &str = "ValueError";
const WEAK_KEY_ERROR: &str = "WeakKeyError";
const NS_PER_SECOND: i128 = 1_000_000_000;

/// The group order L of edwards25519, little-endian (an Ed25519 signature's S
/// must be below it).
const GROUP_ORDER_LE: [u8; 32] = [
    237, 211, 245, 92, 26, 99, 18, 88, 214, 156, 247, 162, 222, 249, 222, 20, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 16,
];

// ---------------------------------------------------------------------------
// Inputs and outputs
// ---------------------------------------------------------------------------

/// A key the caller named for a DID. A key that is present but cannot be
/// used is still the only key for that DID: the reference never falls back
/// to another source for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyEntry {
    /// A strict Ed25519 public key (32 raw bytes).
    Ed25519(Vec<u8>),
    /// The caller named something for the DID that is not a usable key.
    Unusable,
}

/// The trusted starting points for a delegation chain, normalized
/// ([`crate::did_web::normalize_root`]): the DIDs, and the keys a `{did: key}`
/// map gave for some of them (used for those issuers too).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedRoot {
    pub dids: Vec<String>,
    pub keys: BTreeMap<String, KeyEntry>,
}

/// Everything one verification decision needs. The host fetched every
/// document and status list; nothing here is fetched.
#[derive(Debug, Clone)]
pub struct DecisionInput {
    /// The credential as the host received it (an object; anything else is
    /// refused as "the credential is not a JSON object").
    pub credential: Value,
    /// The verifier's clock, a protocol time.
    pub now: String,
    /// Allowed clock drift, 0 to 120 seconds.
    pub clock_skew_seconds: i64,
    /// The issuer's key handed over by the caller (offline verification).
    pub public_key: Option<KeyEntry>,
    /// The issuer's ML-DSA-44 key handed over by the caller: `Some(None)` is
    /// a key that is not a 1312-byte ML-DSA-44 key. Supplying one requires
    /// the post-quantum proof.
    pub mldsa_public_key: Option<Option<Vec<u8>>>,
    /// The issuer's SLH-DSA-SHA2-128s key handed over by the caller:
    /// `Some(None)` is a key that is not a 32-byte SLH-DSA key. Supplying one
    /// requires the SLH-DSA proof.
    pub slhdsa128_public_key: Option<Option<Vec<u8>>>,
    /// The caller's trusted keys by DID (the reference's `trusted_keys`):
    /// for a DID listed here, this is the only key.
    pub trusted_keys: BTreeMap<String, KeyEntry>,
    /// The answers of the caller's key resolver, by DID (a resolver that
    /// answered nothing is left out). Asked after the trusted keys.
    pub resolved_keys: BTreeMap<String, KeyEntry>,
    /// ML-DSA-44 keys (1312 bytes) by DID, from the caller's ML-DSA-44 key
    /// resolver. Asked first for every signer.
    pub mldsa_keys: BTreeMap<String, Vec<u8>>,
    /// SLH-DSA-SHA2-128s keys (32 bytes) by DID, from the caller's SLH-DSA
    /// key resolver. Asked first for every signer.
    pub slhdsa128_keys: BTreeMap<String, Vec<u8>>,
    /// DID documents the host fetched, by DID: did:web documents, and the
    /// latest verified state of did:webvh logs. A DID whose fetch failed is
    /// left out.
    pub documents: BTreeMap<String, Value>,
    /// The trusted starting points for a delegation chain. None (or an empty
    /// list) means none are known, so a chained credential is refused.
    pub trusted_root: Option<TrustedRoot>,
    /// Require the post-quantum proof on the credential and every grant.
    pub require_post_quantum: bool,
    /// The cryptosuites the credential's proofs must include (the
    /// verifier's `credential.requireSuites` setting). Empty: no such rule.
    pub require_suites: Vec<hybrid::Suite>,
    /// When given, intent.resource must equal it.
    pub expected_resource: Option<String>,
    /// Check credentialStatus (the reference's default is true).
    pub check_status: bool,
    /// The status list credentials the host fetched, by URL. A URL missing
    /// here is a list that could not be fetched (status_unavailable).
    pub status_lists: Map<String, Value>,
    /// An explicit most links a delegation chain may have.
    pub max_depth: Option<usize>,
    /// Credentials valid this long or less are single use (seconds, > 0).
    pub max_replay_window_seconds: f64,
    /// When given, only these issuers are accepted (a verifier that requires
    /// a trusted issuer).
    pub allowed_issuers: Option<Vec<String>>,
    /// With trusted roots named, refuse a credential without a delegation
    /// chain unless a root issued it ([`REASON_CHAIN_REQUIRED`]), so leaving
    /// the chain off never steps outside a grant. A host that applies its
    /// own chain rule turns it off in the request.
    pub chain_required_outside_roots: bool,
    /// The host verified the grant chain handed over beside a sub-grant
    /// (one that names its parent by `parentGrantDigest`) on its own. Only
    /// then does a sub-grant from a non-root skip
    /// [`REASON_CHAIN_REQUIRED`]; a digest alone proves nothing, since it
    /// is not looked up here.
    pub grant_chain_checked_apart: bool,
    /// The callers this server names one by one
    /// ([`crate::policy::Policy::callers_by_name`]). What it says of such a
    /// DID holds for that one agent, so further down a chain than the agent
    /// the first grant was given to, its call must carry a post-quantum proof
    /// checked with a key this server got for that DID itself. That holds
    /// under a job card too. A server that asks for no post-quantum proof at
    /// all sends an empty list. JSON: `"callersByName"`.
    ///
    /// `None` says that nobody told the core whom the server names. A call
    /// that then rests on a key only an agent further down the chain vouches
    /// for is an error, never a yes ([`NAMES_NOT_SENT`]). With no policy, say
    /// so with an empty list.
    pub callers_by_name: Option<Vec<String>>,
    /// The role the credential is checked in: the credential presented to
    /// act on ([`crate::credentials::SubjectRole::Leaf`], the default), or a
    /// grant checked on its own (a root grant a host publishes), which may
    /// leave `intent.target` out. JSON: `"credentialRole": "grant"`.
    pub credential_role: crate::credentials::SubjectRole,
    /// A guard sets this for a call under a job card. When the card's owner
    /// is in `mldsa_keys` with the very key the card names, and nothing asks
    /// for a post-quantum proof of the signer, an ML-DSA proof below the card
    /// with no key known for its signer does not refuse: the Ed25519 proof is
    /// checked, and [`Decision::one_signature`] names the signer. A key that
    /// a grant names is asked for all the same, and so is the DID document of
    /// a signer that has one ([`REASON_NO_DOCUMENT`]). The card itself always
    /// needs both proofs. False by default.
    pub mldsa_may_be_unchecked_under_card: bool,
    /// The server's own revoked list, or the refusal of one it cannot use:
    /// then every credential is refused.
    pub revoked: Option<core::result::Result<RevokedList, String>>,
    /// True when an ML-DSA or SLH-DSA key in the request is written in the
    /// retired base58btc ("z") spelling: the credential is refused with
    /// [`multikey::REASON_PQ_KEY_NOT_BASE64URL`], whichever member held it.
    pub retired_pq_key: bool,
}

impl DecisionInput {
    /// A decision request with the reference's defaults: 30 seconds of skew,
    /// status checked, a 12-hour replay window, nothing trusted and nothing
    /// fetched.
    pub fn new(credential: Value, now: impl Into<String>) -> Self {
        Self {
            credential,
            now: now.into(),
            clock_skew_seconds: DEFAULT_CLOCK_SKEW_SECONDS,
            public_key: None,
            mldsa_public_key: None,
            slhdsa128_public_key: None,
            trusted_keys: BTreeMap::new(),
            resolved_keys: BTreeMap::new(),
            mldsa_keys: BTreeMap::new(),
            slhdsa128_keys: BTreeMap::new(),
            documents: BTreeMap::new(),
            trusted_root: None,
            require_post_quantum: true,
            require_suites: Vec::new(),
            expected_resource: None,
            check_status: true,
            status_lists: Map::new(),
            max_depth: None,
            max_replay_window_seconds: DEFAULT_MAX_REPLAY_WINDOW_SECONDS,
            allowed_issuers: None,
            chain_required_outside_roots: false,
            grant_chain_checked_apart: false,
            callers_by_name: None,
            credential_role: crate::credentials::SubjectRole::Leaf,
            mldsa_may_be_unchecked_under_card: false,
            revoked: None,
            retired_pq_key: false,
        }
    }
}

/// What a host keeps in its replay store for an accepted credential.
#[derive(Debug, Clone, PartialEq)]
pub struct ReplayIdentity {
    /// The replay key ([`crate::credentials::replay_key`]).
    pub key: String,
    /// Seconds since the epoch until which the key is kept: validUntil plus
    /// the largest clock skew any verifier may allow
    /// ([`MAX_CLOCK_SKEW_SECONDS`]), whatever skew this verifier uses. A
    /// store shared by verifiers with different skews then keeps the
    /// credential for as long as any of them could still accept it.
    pub expires_at: f64,
    /// False when the credential is valid longer than the replay window: it
    /// is meant to be shown many times, so the host neither refuses nor
    /// remembers it.
    pub single_use: bool,
}

/// The verdict.
#[derive(Debug, Clone, PartialEq)]
pub struct Decision {
    pub valid: bool,
    /// None when valid, else the reference's refusal text.
    pub reason: Option<String>,
    /// The verified passport (only when valid), in the JSON shape
    /// [`passport`] gives.
    pub passport: Option<Value>,
    /// The replay identity (only when valid).
    pub replay: Option<ReplayIdentity>,
    /// The Ed25519 key the credential verified under (only when valid), so
    /// a host can check what the issuer's key also signs (a live pass
    /// it must not have issued to itself, an equivocation proof).
    pub issuer_key: Option<Vec<u8>>,
    /// The ML-DSA key it verified under too, when its proofs held one (only
    /// when valid), so a host checks the issuer's other records with it.
    pub issuer_mldsa_key: Option<Vec<u8>>,
    /// The verifier budget limit the chain reached ("size" or "depth"),
    /// only when `reason` is [`REASON_BUDGET`] (Specification 9.4: the
    /// refusal names the specific limit).
    pub limit: Option<&'static str>,
    /// Why a grant's or a status list's proofs were refused, when it is which
    /// proofs it carries ([`hybrid::CAUSE_KEY_NOT_KNOWN`],
    /// [`hybrid::CAUSE_PROOF_MISSING`]). For the host's log: `reason` is the
    /// same with and without it.
    pub cause: Option<&'static str>,
    /// For a refusal over the validity window whose signature holds
    /// ([`CAUSE_SIGNATURE_HOLDS`]): the signed end time (the credential
    /// expired) or start time (it is not yet valid), as the verifier read it,
    /// in UTC ISO 8601 with `Z`. None on every other path, and always None
    /// when the signature does not hold or was not checked, since the times
    /// could have been changed too.
    pub window_time: Option<String>,
    /// Only when valid, and only under a job card with
    /// [`DecisionInput::mldsa_may_be_unchecked_under_card`]: the signers below
    /// the card (the givers of grants, then the caller) whose record was
    /// checked on its Ed25519 proof alone.
    pub one_signature: Vec<String>,
    /// Those of [`Decision::one_signature`] whose record also carries an
    /// ML-DSA proof, which was not checked: no key is known for them here.
    pub mldsa_not_checked: Vec<String>,
    /// The DID or the grant digest on the server's revoked list that refused
    /// the credential ([`crate::revoked_list`]), or what is wrong with the
    /// list. For the host's log.
    pub revoked_entry: Option<String>,
    /// The post-quantum keys the grants of the credential's chain name, by
    /// the DID each is for ([`crate::delegatee_keys`]). They are for this
    /// credential alone.
    pub named_keys: NamedKeys,
    /// The answer rests on a key that a grant further down the chain names,
    /// and the request did not say whom the server names
    /// ([`DecisionInput::callers_by_name`]). Such a request gets an answer
    /// only where no post-quantum proof is asked for. A
    /// guard always sends the names, so in its tests this is never true.
    pub names_not_sent: bool,
}

impl Decision {
    /// The fixed code of a refusal ([`crate::help::REFUSAL_CODES`]), the same
    /// in every language, such as `link_signature_invalid`. `None` when the
    /// credential is valid, or when the refusal has no code. It is for showing,
    /// logging and testing: read `valid` to decide. [`decide_json`] does not
    /// carry it.
    pub fn code(&self) -> Option<&'static str> {
        if self.valid {
            return None;
        }
        crate::help::code_for(self.reason.as_deref()?, None)
    }

    fn refuse(reason: impl Into<String>) -> Self {
        Self {
            valid: false,
            reason: Some(reason.into()),
            passport: None,
            replay: None,
            issuer_key: None,
            issuer_mldsa_key: None,
            limit: None,
            cause: None,
            window_time: None,
            one_signature: Vec::new(),
            mldsa_not_checked: Vec::new(),
            revoked_entry: None,
            named_keys: NamedKeys::new(),
            names_not_sent: false,
        }
    }

    /// A refusal from the checks before any key; a budget refusal names the
    /// limit the chain reached.
    fn refuse_early(reason: String, input: &DecisionInput) -> Self {
        let limit = if reason == REASON_BUDGET {
            budget_limit(&input.credential, input.max_depth)
        } else {
            None
        };
        Self {
            limit,
            ..Self::refuse(reason)
        }
    }
}

/// What a passport that still says `iss` is refused with.
pub(crate) const RENAMED_ISSUER: &str = "iss was renamed: use issuer";

/// Whether a passport handed in still names its issuer `iss`. It is refused,
/// never read.
pub(crate) fn has_old_issuer(passport: Option<&Value>) -> bool {
    passport.is_some_and(|p| p.get("iss").is_some())
}

/// The verifier budget limit a credential's delegation chain breaks ("depth"
/// when the caller set `max_depth` and the chain has more links, "size" when
/// its JCS form is over 1 MiB), or None.
pub fn budget_limit(credential: &Value, max_depth: Option<usize>) -> Option<&'static str> {
    crate::nesting::deep_guard!(None; credential);
    let chain = credential
        .get("credentialSubject")
        .and_then(|s| s.get("delegationChain"))
        .filter(|c| c.is_array())?;
    crate::attenuation::chain_budget_exceeded(chain, max_depth)
        .ok()
        .flatten()
}

// ---------------------------------------------------------------------------
// Small rules
// ---------------------------------------------------------------------------

/// The refusal for a delegation chain whose starting point is not trusted. It
/// names the chain's starting point in the `vouch trust` command when that is
/// a DID made of plain characters (`did:[a-z0-9]+:[A-Za-z0-9._:%-]{1,200}`),
/// otherwise it says "<root DID>".
pub fn untrusted_root_reason(root: Option<&str>, roots_given: bool) -> String {
    let template = if roots_given {
        REASON_START_NOT_LISTED
    } else {
        REASON_UNTRUSTED_START
    };
    match root {
        Some(r) if showable_did(r) => template.replace(ROOT_PLACEHOLDER, r),
        _ => template.to_string(),
    }
}

/// Whether a DID is plain enough to print: `did:[a-z0-9]+:` and then 1 to
/// 200 of `A-Za-z0-9._:%-`.
pub(crate) fn showable_did(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("did:") else {
        return false;
    };
    let Some((method, id)) = rest.split_once(':') else {
        return false;
    };
    !method.is_empty()
        && method
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && (1..=200).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:%-".contains(&b))
}

/// A DID read from a grant, for a refusal. One with characters no DID needs
/// is not repeated: a person, or a model, reads the refusal.
pub(crate) fn shown_did(did: Option<&Value>) -> String {
    match did.and_then(Value::as_str) {
        Some(s) if showable_did(s) => crate::grant_chain::py_repr_str(s),
        _ => DID_NOT_SHOWN.into(),
    }
}

/// What a refusal says in place of a DID it does not repeat.
pub(crate) const DID_NOT_SHOWN: &str = "a DID with unusual characters (not shown)";

/// The issuer DID the reference reads: a string, or the `id` of an issuer
/// object, that starts with "did:" and is longer than "did:".
pub fn issuer_did(credential: &Value) -> Option<&str> {
    let issuer = match credential.get("issuer") {
        Some(Value::Object(o)) => o.get("id"),
        other => other,
    };
    issuer
        .and_then(Value::as_str)
        .filter(|s| s.starts_with("did:") && s.len() > 4)
}

fn has_did_document(did: &str) -> bool {
    did.starts_with("did:web:") || did.starts_with("did:webvh:")
}

/// A protocol time, or None when the value is not one.
fn protocol_time(v: &Value) -> Option<i128> {
    v.as_str().and_then(|s| parse_protocol_time_ns(s).ok())
}

/// The first rule of a Vouch Credential's shape that `cred` breaks, in the
/// reference's words, or None, for the credential presented to act on.
pub fn structure_problem(
    credential: &Value,
    now: i128,
    skew: i128,
    expected_resource: Option<&str>,
) -> Option<String> {
    crate::nesting::deep_guard!(Some(crate::nesting::TOO_DEEP.into()); credential);
    structure_problem_as(
        credential,
        now,
        skew,
        expected_resource,
        crate::credentials::SubjectRole::Leaf,
    )
}

/// [`structure_problem`] for a credential checked in `role` (a grant may
/// leave `intent.target` out).
pub fn structure_problem_as(
    credential: &Value,
    now: i128,
    skew: i128,
    expected_resource: Option<&str>,
    role: crate::credentials::SubjectRole,
) -> Option<String> {
    crate::nesting::deep_guard!(Some(crate::nesting::TOO_DEEP.into()); credential);
    let Some(cred) = credential.as_object() else {
        return Some("the credential is not a JSON object".into());
    };
    let first_context = cred
        .get("@context")
        .and_then(Value::as_array)
        .and_then(|c| c.first());
    if first_context.and_then(Value::as_str) != Some(VC_CONTEXT_V2) {
        return Some("the credential's @context does not start with the VC 2.0 context".into());
    }
    if !crate::credentials::names_vouch_context(credential) {
        return Some(
            "the credential's @context does not include the Vouch Protocol context".into(),
        );
    }
    let types_ok = cred.get("type").and_then(Value::as_array).is_some_and(|t| {
        REQUIRED_TYPES
            .iter()
            .all(|want| t.iter().any(|x| x.as_str() == Some(want)))
    });
    if !types_ok {
        return Some(
            "the credential's type must include VerifiableCredential and VouchCredential".into(),
        );
    }
    if issuer_did(credential).is_none() {
        return Some("the credential's issuer is not a DID".into());
    }
    let Some(subject) = cred.get("credentialSubject").and_then(Value::as_object) else {
        return Some("credentialSubject is not an object".into());
    };
    let version_ok = subject
        .get("vouchVersion")
        .and_then(Value::as_str)
        .is_some_and(|v| SUPPORTED_VOUCH_VERSIONS.contains(&v));
    if !version_ok {
        return Some("credentialSubject.vouchVersion is missing or not supported".into());
    }
    let Some(intent) = subject.get("intent").and_then(Value::as_object) else {
        return Some("credentialSubject.intent is not an object".into());
    };
    let resource = match intent.get("resource").and_then(Value::as_str) {
        Some(r) if !r.is_empty() => r,
        _ => return Some("intent.resource is missing or is not a non-empty string".into()),
    };
    if let Some(problem) =
        crate::credentials::subject_fields_problem_as(&credential["credentialSubject"], role)
    {
        return Some(problem.into());
    }
    if expected_resource.is_some_and(|want| want != resource) {
        return Some("intent.resource is not the expected resource".into());
    }
    let (Some(Value::String(vf)), Some(Value::String(vu))) =
        (cred.get("validFrom"), cred.get("validUntil"))
    else {
        return Some("the credential has no validity window".into());
    };
    let (Ok(from), Ok(until)) = (parse_protocol_time_ns(vf), parse_protocol_time_ns(vu)) else {
        return Some("the credential's validity window is not valid times".into());
    };
    match window_state_ns(now, Some(from), Some(until), skew) {
        WindowState::Inverted => {
            return Some("the credential's validity window ends before it starts".into())
        }
        WindowState::Expired => return Some(REASON_EXPIRED.into()),
        WindowState::NotYetValid => return Some(REASON_NOT_YET_VALID.into()),
        WindowState::Ok => {}
    }
    grant_chain::binding_fields_problem(&credential["credentialSubject"]).map(String::from)
}

/// A credential's proofs, sorted by kind.
#[derive(Debug, Clone)]
pub struct Proofs {
    /// "single" or "set".
    pub kind: &'static str,
    pub eddsa: Option<Value>,
    pub mldsa: Option<Value>,
    pub slhdsa: Option<Value>,
}

impl Proofs {
    fn vm_of(p: Option<&Value>) -> Option<String> {
        p.and_then(|p| p.get("verificationMethod"))
            .and_then(Value::as_str)
            .map(String::from)
    }

    /// The verificationMethod of the Ed25519 proof.
    pub fn ed_vm(&self) -> Option<String> {
        crate::nesting::deep_guard!(None; self);
        Self::vm_of(self.eddsa.as_ref())
    }

    /// The verificationMethod of the ML-DSA-44 proof of a set.
    pub fn ml_vm(&self) -> Option<String> {
        crate::nesting::deep_guard!(None; self);
        Self::vm_of(self.mldsa.as_ref())
    }

    /// The verificationMethod of the SLH-DSA proof of a set.
    pub fn slh_vm(&self) -> Option<String> {
        crate::nesting::deep_guard!(None; self);
        Self::vm_of(self.slhdsa.as_ref())
    }

    /// The suites of the proofs, in a fixed order.
    pub fn suites(&self) -> Vec<hybrid::Suite> {
        crate::nesting::deep_guard!(Vec::new(); self);
        let mut out = Vec::new();
        if self.eddsa.is_some() {
            out.push(hybrid::Suite::Eddsa);
        }
        if let Some(suite) = self.mldsa.as_ref().and_then(hybrid::Suite::of_proof) {
            out.push(suite);
        }
        if self.slhdsa.is_some() {
            out.push(hybrid::Suite::Slhdsa128);
        }
        out
    }

    /// The proofValue the replay key is made from: the Ed25519 proof's.
    pub fn replay_proof_value(&self) -> String {
        crate::nesting::deep_guard!(String::new(); self);
        self.eddsa
            .as_ref()
            .and_then(|p| p.get("proofValue"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    }
}

fn proof_problem(proof: &Value, issuer: &str, now: i128, skew: i128) -> Option<&'static str> {
    let Some(p) = proof.as_object() else {
        return Some("a proof is not an object");
    };
    if p.get("type").and_then(Value::as_str) != Some(data_integrity::PROOF_TYPE) {
        return Some("a proof is not a DataIntegrityProof");
    }
    let suite = p.get("cryptosuite").and_then(Value::as_str).unwrap_or("");
    // The earlier composite proof is refused: the post-quantum profile is
    // a proof set of separate proofs only.
    if hybrid::Suite::of(suite).is_none() {
        return Some(hybrid::REASON_UNSUPPORTED_CRYPTOSUITE);
    }
    if p.get("proofPurpose").and_then(Value::as_str) != Some(ASSERTION) {
        return Some("a proof's purpose is not assertionMethod");
    }
    let bound = crate::verification_method::proof_method_names(p, issuer);
    if !bound {
        return Some("a proof's verificationMethod does not belong to the issuer");
    }
    if p.get("proofValue")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
    {
        return Some("a proof has no proofValue");
    }
    // `created` is REQUIRED (Specification §5.5).
    match p.get("created") {
        None => return Some("a proof has no created time"),
        Some(created) if protocol_time(created).is_none() => {
            return Some("a proof's created is not a valid time")
        }
        Some(_) => {}
    }
    if let Some(expires) = p.get("expires") {
        let Some(e) = protocol_time(expires) else {
            return Some("a proof's expires is not a valid time");
        };
        if window_state_ns(now, None, Some(e), skew) != WindowState::Ok {
            return Some("a proof expired");
        }
    }
    None
}

/// The reason a `proof` array that is not a proof set is refused.
pub const REASON_PROOF_SET_SHAPE: &str =
    "a proof set must be one eddsa-jcs-2022 proof and one proof of each post-quantum suite it carries";

/// The credential's proofs, sorted by kind, or the first rule a proof breaks
/// (every proof's type, cryptosuite, purpose, verificationMethod, proofValue,
/// created and expires; then the shape: one eddsa-jcs-2022 proof, or a set of
/// exactly one eddsa-jcs-2022 proof and one proof of each post-quantum suite
/// it carries, ML-DSA-44 and/or SLH-DSA-SHA2-128s).
pub fn read_proofs(
    cred: &Value,
    issuer: &str,
    now: i128,
    skew: i128,
) -> core::result::Result<Proofs, &'static str> {
    crate::nesting::deep_guard!(Err(crate::nesting::TOO_DEEP); cred);
    match cred.get("proof") {
        Some(raw @ Value::Object(_)) => {
            if let Some(problem) = proof_problem(raw, issuer, now, skew) {
                return Err(problem);
            }
            match hybrid::Suite::of_proof(raw) {
                Some(hybrid::Suite::Eddsa) => Ok(Proofs {
                    kind: "single",
                    eddsa: Some(raw.clone()),
                    mldsa: None,
                    slhdsa: None,
                }),
                Some(hybrid::Suite::Slhdsa128) => {
                    Err("an SLH-DSA proof needs its eddsa-jcs-2022 partner in a proof set")
                }
                _ => Err("an ML-DSA proof needs its eddsa-jcs-2022 partner in a proof set"),
            }
        }
        Some(Value::Array(items)) => {
            for p in items {
                if let Some(problem) = proof_problem(p, issuer, now, skew) {
                    return Err(problem);
                }
            }
            let Some(members) = hybrid::set_members(items) else {
                return Err(REASON_PROOF_SET_SHAPE);
            };
            Ok(Proofs {
                kind: "set",
                eddsa: Some(members.eddsa.clone()),
                mldsa: members.mldsa.cloned(),
                slhdsa: members.slhdsa128.cloned(),
            })
        }
        _ => Err("the credential has no proof"),
    }
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/// The keys found for one signer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignerKeys {
    pub ed25519: Option<Vec<u8>>,
    pub mldsa: Option<Vec<u8>>,
    pub slhdsa128: Option<Vec<u8>>,
    /// The signer's DID document publishes an ML-DSA-44 assertion key, so
    /// the ML-DSA-44 proof is required.
    pub publishes_mldsa: bool,
    /// The signer's DID document publishes an SLH-DSA-SHA2-128s assertion
    /// key, so the SLH-DSA proof is required.
    pub publishes_slhdsa128: bool,
}

/// A strict Ed25519 key, or None.
fn strict_ed25519(raw: &[u8]) -> Option<Vec<u8>> {
    keys::strict_verifying_key(raw).ok().map(|_| raw.to_vec())
}

/// The key a did:key DID encodes (strict Ed25519), or None.
fn did_key_key(did: &str) -> Option<Vec<u8>> {
    let mk = did.strip_prefix("did:key:")?;
    let decoded = multikey::decode(mk).ok()?;
    (decoded.algorithm == "Ed25519").then_some(decoded.raw_key)
}

/// The keys of every source in the reference's order, merged: the caller's
/// trusted keys, then the trusted roots' keys, then the key resolver's
/// answers. The first source that names a DID is the only one used for it.
fn effective_keys(input: &DecisionInput) -> BTreeMap<String, KeyEntry> {
    let mut merged = input.resolved_keys.clone();
    if let Some(roots) = &input.trusted_root {
        for (did, key) in &roots.keys {
            merged.insert(did.clone(), key.clone());
        }
    }
    for (did, key) in &input.trusted_keys {
        merged.insert(did.clone(), key.clone());
    }
    merged
}

struct KeySource<'a> {
    keys: BTreeMap<String, KeyEntry>,
    mldsa: &'a BTreeMap<String, Vec<u8>>,
    slhdsa128: &'a BTreeMap<String, Vec<u8>>,
    documents: &'a BTreeMap<String, Value>,
    /// What the grants of this one chain name for the agents they are for.
    named: NamedKeys,
}

impl KeySource<'_> {
    /// `keys` without what this server knows of `did` from a grant alone.
    fn not_from_a_grant(&self, did: &str, mut keys: SignerKeys) -> SignerKeys {
        if let Some(named) = self.named.get(did) {
            if named.mldsa.is_some() && !self.mldsa.contains_key(did) {
                keys.mldsa = None;
            }
            if named.slhdsa128.is_some() && !self.slhdsa128.contains_key(did) {
                keys.slhdsa128 = None;
            }
        }
        keys
    }

    /// A signer's keys: the post-quantum key resolvers first, else what its
    /// own grant names; then the
    /// caller's key for the DID (the only one used for it; for a did:key it
    /// must be the key the DID encodes); then the did:key itself; then the
    /// did:web or did:webvh document's assertionMethod keys the proof names.
    /// The document's post-quantum keys are read even when the Ed25519 key
    /// was pinned or comes from the did:key.
    fn keys(
        &self,
        did: &str,
        ed_vm: Option<&str>,
        ml_vm: Option<&str>,
        slh_vm: Option<&str>,
    ) -> SignerKeys {
        // An unusable answer (an empty key) is no key to check with; the
        // requirement it brings is read from the maps directly.
        let mut found = SignerKeys {
            mldsa: delegatee_keys::given_or_named(
                self.mldsa.get(did),
                self.named.get(did).and_then(|k| k.mldsa.as_ref()),
            ),
            slhdsa128: delegatee_keys::given_or_named(
                self.slhdsa128.get(did),
                self.named.get(did).and_then(|k| k.slhdsa128.as_ref()),
            ),
            ..Default::default()
        };
        let own = if did.starts_with("did:key:") {
            match did_key_key(did) {
                Some(k) => Some(k),
                None => return found, // a did:key that does not decode has no key
            }
        } else {
            None
        };
        // A pinned Ed25519 key (or the did:key's own) settles the Ed25519
        // key, but never hides the post-quantum keys the DID's document
        // publishes: those are read from the document whenever it is there.
        let mut pinned = false;
        if let Some(entry) = self.keys.get(did) {
            found.ed25519 = match entry {
                KeyEntry::Ed25519(k) => match &own {
                    Some(o) if o != k => None,
                    _ => strict_ed25519(k),
                },
                KeyEntry::Unusable => None,
            };
            pinned = true;
        } else if let Some(k) = own {
            found.ed25519 = Some(k);
            pinned = true;
        }
        if has_did_document(did) {
            let Some(doc) = own_document(self.documents, did) else {
                return found;
            };
            found.publishes_mldsa = did_document::publishes_mldsa_assertion_key(doc, did);
            if let (Some(vm), false) = (ed_vm, pinned) {
                found.ed25519 = did_document::assertion_key(doc, did, vm, did_document::ED25519)
                    .ok()
                    .and_then(|k| strict_ed25519(&k));
            }
            found.publishes_slhdsa128 = did_document::publishes_slhdsa128_assertion_key(doc, did);
            if let (Some(vm), None) = (ml_vm, &found.mldsa) {
                found.mldsa = did_document::assertion_key(doc, did, vm, did_document::MLDSA).ok();
            }
            if let (Some(vm), None) = (slh_vm, &found.slhdsa128) {
                found.slhdsa128 =
                    did_document::assertion_key(doc, did, vm, did_document::SLHDSA128).ok();
            }
        }
        found
    }
}

/// A JWK member decoded the way the reference's JWK reader decodes it: a
/// body that leaves one character over is refused, padding is optional but
/// when given is exactly the body's padding, and only trailing padding is
/// read.
fn jwk_base64url_decode(text: &str) -> Option<Vec<u8>> {
    use base64::engine::{
        general_purpose::GeneralPurpose, DecodePaddingMode, GeneralPurposeConfig,
    };
    use base64::{alphabet::URL_SAFE, Engine};
    let body = text.trim_end_matches('=');
    // Padding is optional, but when present it is exactly what the body
    // needs (the reference refuses "x===" padding on a 43-character body).
    let padding = text.len() - body.len();
    if body.len() % 4 == 1 || (padding != 0 && padding != (4 - body.len() % 4) % 4) {
        return None;
    }
    if body.contains('=') {
        return None;
    }
    let engine = GeneralPurpose::new(
        &URL_SAFE,
        GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(DecodePaddingMode::Indifferent),
    );
    engine.decode(body).ok()
}

/// A key the caller wrote as the reference reads it: a Multikey string
/// ("z..."), or a JWK (an object, or its JSON text) of an Ed25519 public key.
/// Every form is checked with the strict Ed25519 rules. Anything else is
/// [`KeyEntry::Unusable`].
pub fn key_entry_from_json(v: &Value) -> KeyEntry {
    crate::nesting::deep_guard!(KeyEntry::Unusable; v);
    let jwk = match v {
        Value::String(s) if s.starts_with('z') => {
            return match multikey::decode(s) {
                Ok(d) if d.algorithm == "Ed25519" => KeyEntry::Ed25519(d.raw_key),
                _ => KeyEntry::Unusable,
            };
        }
        Value::String(s) if crate::nesting::check_text(s.as_bytes()).is_err() => {
            return KeyEntry::Unusable
        }
        Value::String(s) => match crate::authority_state::parse_json_no_duplicates(s) {
            Ok(Value::Object(o)) => o,
            _ => return KeyEntry::Unusable,
        },
        Value::Object(o) => o.clone(),
        _ => return KeyEntry::Unusable,
    };
    if jwk.get("kty").and_then(Value::as_str) != Some("OKP")
        || jwk.get("crv").and_then(Value::as_str) != Some("Ed25519")
    {
        return KeyEntry::Unusable;
    }
    let Some(x) = jwk.get("x").and_then(Value::as_str) else {
        return KeyEntry::Unusable;
    };
    match jwk_base64url_decode(x).and_then(|raw| strict_ed25519(&raw)) {
        Some(k) => KeyEntry::Ed25519(k),
        None => KeyEntry::Unusable,
    }
}

/// True when `v` is a post-quantum (ML-DSA or SLH-DSA) public key written in
/// the retired base58btc ("z") spelling.
pub fn is_retired_pq_key(v: &Value) -> bool {
    crate::nesting::deep_guard!(false; v);
    matches!(
        v.as_str().map(multikey::decode),
        Some(Err(CoreError::InvalidMultikey(t))) if t == multikey::REASON_PQ_KEY_NOT_BASE64URL
    )
}

/// An ML-DSA key as the reference reads one in text: a Multikey string of an
/// ML-DSA codec, of any level, written as the W3C draft writes it ("u",
/// base64url). None for anything else.
pub fn mldsa_key_from_json(v: &Value) -> Option<Vec<u8>> {
    crate::nesting::deep_guard!(None; v);
    let s = v.as_str().filter(|s| s.starts_with('u'))?;
    let d = multikey::decode(s).ok()?;
    multikey::mldsa_level_of(&d.algorithm).map(|_| d.raw_key)
}

/// An SLH-DSA-SHA2-128s key in text: a Multikey string of the
/// SLH-DSA-SHA2-128s codec ("u", base64url). None for anything else.
pub fn slhdsa128_key_from_json(v: &Value) -> Option<Vec<u8>> {
    crate::nesting::deep_guard!(None; v);
    let s = v.as_str().filter(|s| s.starts_with('u'))?;
    let d = multikey::decode(s).ok()?;
    (d.algorithm == multikey::SLHDSA128).then_some(d.raw_key)
}

// ---------------------------------------------------------------------------
// Signatures, with the reference's malformed-input answers
// ---------------------------------------------------------------------------

/// The reference's strict Ed25519 signature rule: R is a canonical encoding
/// of a curve point that is not of small order, and S is below L.
fn strict_signature(sig: &[u8]) -> bool {
    if sig.len() != keys::ED25519_SIGNATURE_LEN {
        return false;
    }
    let mut r = [0u8; 32];
    r.copy_from_slice(&sig[..32]);
    if !keys::is_canonical_point_encoding(&r) {
        return false;
    }
    match ed25519_dalek::VerifyingKey::from_bytes(&r) {
        Ok(point) if !point.is_weak() => {}
        _ => return false,
    }
    // S < L, comparing little-endian from the most significant byte.
    for i in (0..32).rev() {
        let s = sig[32 + i];
        if s != GROUP_ORDER_LE[i] {
            return s < GROUP_ORDER_LE[i];
        }
    }
    false
}

/// `Err(exception name)` where the reference raises on a malformed proof
/// (the verifier then answers "the credential is malformed (<name>)").
type Checked = core::result::Result<bool, &'static str>;

fn context_matches(document: &Value, proof: &Value) -> bool {
    proof
        .as_object()
        .is_none_or(|p| data_integrity::proof_context_matches(document, p))
}

fn without_proof(cred: &Value) -> Value {
    let mut base = cred.clone();
    if let Some(o) = base.as_object_mut() {
        o.remove("proof");
    }
    base
}

/// One eddsa-jcs-2022 proof, as `vouch.data_integrity.verify_proof` checks it.
fn verify_ed25519_proof(cred: &Value, key: &[u8]) -> Checked {
    verify_ed25519_proof_with(cred, key, true)
}

/// [`verify_ed25519_proof`] for a proof set's Ed25519 member: only the Data
/// Integrity signing input, never the pre-alignment one.
fn verify_ed25519_member(cred: &Value, key: &[u8]) -> Checked {
    verify_ed25519_proof_with(cred, key, false)
}

fn verify_ed25519_proof_with(cred: &Value, key: &[u8], allow_legacy: bool) -> Checked {
    let pv = cred
        .get("proof")
        .and_then(|p| p.get("proofValue"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let Some(body) = pv.strip_prefix('z') else {
        return Err(VALUE_ERROR);
    };
    let sig = match multikey::decode_base58_bounded(body) {
        Ok(s) if s.len() == keys::ED25519_SIGNATURE_LEN => s,
        _ => return Err(VALUE_ERROR),
    };
    if !strict_signature(&sig) {
        return Err(WEAK_KEY_ERROR);
    }
    if !context_matches(&without_proof(cred), &cred["proof"]) {
        return Err(VALUE_ERROR);
    }
    if allow_legacy {
        data_integrity::verify_proof(cred, key).map_err(|_| VALUE_ERROR)
    } else {
        data_integrity::verify_proof_current(cred, key).map_err(|_| VALUE_ERROR)
    }
}

/// One post-quantum member of a set, as the reference checks it: a member
/// that is malformed (its type, its key's length, its proofValue, its
/// @context) is an error, a signature that does not verify is false.
fn verify_pq_member(base: &Value, obj: &Map<String, Value>, key: &[u8]) -> Checked {
    let id = obj.get("cryptosuite").and_then(Value::as_str).unwrap_or("");
    let Some(suite) = hybrid::Suite::of(id) else {
        return Err(VALUE_ERROR);
    };
    let level = suite.mldsa_level();
    let slh = level.is_none();
    // An ML-DSA proof is checked only with a key of its own level.
    let key_len = match level {
        Some(level) => level.public_len(),
        None => crate::slh::SLHDSA128_PUBLIC_LEN,
    };
    if obj.get("type").and_then(Value::as_str) != Some(data_integrity::PROOF_TYPE)
        || key.len() != key_len
    {
        return Err(VALUE_ERROR);
    }
    let pv = obj.get("proofValue").and_then(Value::as_str).unwrap_or("");
    let sig = match level {
        None => hybrid::decode_slhdsa128_proof_value(pv),
        Some(level) => hybrid::decode_mldsa_proof_value(level, pv),
    }
    .map_err(|_| VALUE_ERROR)?;
    if !data_integrity::proof_context_matches(base, obj) {
        return Err(VALUE_ERROR);
    }
    let mut unsigned = obj.clone();
    unsigned.remove("proofValue");
    let input =
        data_integrity::hash_data_with(base, &unsigned, suite.hash()).map_err(|_| VALUE_ERROR)?;
    let Some(level) = level.filter(|_| !slh) else {
        return crate::slh::verify(key, &input, &sig).map_err(|_| VALUE_ERROR);
    };
    pq::verify(level, key, &input, &sig).map_err(|_| VALUE_ERROR)
}

/// A proof set, as `vouch.data_integrity_hybrid.verify_dual` checks it: the
/// members in order, each one verified with its key, the Ed25519 member and
/// at least one post-quantum member present. A post-quantum member with no
/// key fails the set.
fn verify_proof_set(cred: &Value, ed: &[u8], ml: Option<&[u8]>, slh: Option<&[u8]>) -> Checked {
    let Some(items) = cred.get("proof").and_then(Value::as_array) else {
        return Err(VALUE_ERROR);
    };
    let base = without_proof(cred);
    let (mut ed_ok, mut pq_ok) = (false, false);
    for p in items {
        let Some(obj) = p.as_object() else { continue };
        match hybrid::Suite::of_proof(p) {
            Some(hybrid::Suite::Eddsa) => {
                let mut candidate = base.clone();
                candidate["proof"] = p.clone();
                if !verify_ed25519_member(&candidate, ed)? {
                    return Ok(false);
                }
                ed_ok = true;
            }
            Some(suite) => {
                let key = if suite.mldsa_level().is_some() {
                    ml
                } else {
                    slh
                };
                let Some(key) = key else {
                    return Ok(false);
                };
                if !verify_pq_member(&base, obj, key)? {
                    return Ok(false);
                }
                pq_ok = true;
            }
            None => {}
        }
    }
    Ok(ed_ok && pq_ok)
}

/// The member of a "yes" that names the signers whose record was checked on
/// its Ed25519 proof alone.
pub const ONE_SIGNATURE: &str = "oneSignature";

/// The member of a "yes" that names those of [`ONE_SIGNATURE`] whose record
/// carries an ML-DSA proof that was not checked.
pub const MLDSA_NOT_CHECKED: &str = "mldsaNotChecked";

/// The reason for a credential with one signature, where both are needed.
pub(crate) const REASON_NEEDS_PQ_PROOF: &str = "a post-quantum proof is required";

/// Whether an ML-DSA proof below the card may be left unchecked, as
/// [`DecisionInput::mldsa_may_be_unchecked_under_card`] says: the caller asked
/// for it, asks for no post-quantum proof, and holds the very key the card
/// names for its owner.
fn may_leave_mldsa_unchecked(input: &DecisionInput) -> bool {
    input.mldsa_may_be_unchecked_under_card
        && !input.require_post_quantum
        && crate::job::card_names_the_key_of(&input.credential, |owner| {
            input.mldsa_keys.get(owner).cloned()
        })
}

/// The DID document handed over for `did`, when it is its own: a JSON object
/// whose `id` is the DID.
fn own_document<'a>(documents: &'a BTreeMap<String, Value>, did: &str) -> Option<&'a Value> {
    documents
        .get(did)
        .filter(|doc| doc.get("id").and_then(Value::as_str) == Some(did))
}

/// What a host hands over as the document of a did:webvh DID whose log
/// verified and says that the DID is deactivated.
pub(crate) fn deactivated_document() -> Value {
    json!({ "deactivated": true })
}

/// What stands for the document of a did:webvh DID whose log was refused.
pub(crate) fn refused_log_document(problem: &crate::did_webvh::DidWebvhError) -> Value {
    match problem.code == crate::did_webvh::DEACTIVATED {
        true => deactivated_document(),
        false => json!({}),
    }
}

/// Why an answer that came for `did` refuses, whatever keys are held: its log
/// says that the DID is deactivated, or the answer is not the DID's own
/// document. None for the DID's own document, and when no answer came.
pub(crate) fn document_refusal(
    did: &str,
    documents: Option<&BTreeMap<String, Value>>,
) -> Option<&'static str> {
    let documents = documents.filter(|all| has_did_document(did) && all.contains_key(did))?;
    if own_document(documents, did).is_some() {
        return None;
    }
    let ended = crate::did_webvh::is_did_webvh(did) && documents[did]["deactivated"] == true;
    Some(if ended {
        REASON_DEACTIVATED
    } else {
        REASON_NO_KEY
    })
}

/// Whether `did` publishes its keys in a DID document that is not at hand, and
/// no ML-DSA key was given for it. Whoever stopped the fetch, or answered it
/// with something else, must not hide the ML-DSA key in it.
pub(crate) fn document_missing(
    did: &str,
    documents: Option<&BTreeMap<String, Value>>,
    mldsa_keys: Option<&BTreeMap<String, Vec<u8>>>,
) -> bool {
    has_did_document(did)
        && documents.and_then(|all| own_document(all, did)).is_none()
        && !mldsa_keys.is_some_and(|all| all.contains_key(did))
}

/// The credential with its Ed25519 proof only, when it carries that and an
/// ML-DSA proof and nothing else.
pub(crate) fn with_ed25519_proof_only(cred: &Value) -> Option<Value> {
    let members = hybrid::set_members(cred.get("proof")?.as_array()?)?;
    if members.mldsa.is_none() || members.slhdsa128.is_some() {
        return None;
    }
    let mut alone = without_proof(cred);
    alone["proof"] = members.eddsa.clone();
    Some(alone)
}

enum ProofCheck {
    Ok,
    Refused(String),
    MissingMldsaKey,
}

/// The credential's proof (or its proof set) with the signer's keys.
fn check_proofs(
    cred: &Value,
    proofs: &Proofs,
    keys: &SignerKeys,
    required: hybrid::Required,
    explicit: bool,
) -> ProofCheck {
    let ed = keys.ed25519.as_deref().unwrap_or_default();
    let verdict = if proofs.kind == "single" {
        if required.any() {
            return ProofCheck::Refused(REASON_NEEDS_PQ_PROOF.into());
        }
        verify_ed25519_proof(cred, ed)
    } else {
        if !required.met_by(&proofs.suites()) {
            return ProofCheck::Refused(hybrid::REASON_REQUIRED_SUITE_MISSING.into());
        }
        if proofs.mldsa.is_some() && keys.mldsa.is_none() {
            if explicit {
                return ProofCheck::MissingMldsaKey;
            }
            return ProofCheck::Refused(REASON_NO_MLDSA_KEY.into());
        }
        // An ML-DSA proof is checked only with a key of its own level: say
        // which two levels differ.
        if let (Some(proof), Some(key)) = (proofs.mldsa.as_ref(), keys.mldsa.as_deref()) {
            let claimed = proof
                .get("cryptosuite")
                .and_then(Value::as_str)
                .and_then(hybrid::Suite::of)
                .and_then(hybrid::Suite::mldsa_level);
            let held = crate::pq::MlDsaLevel::of_public_len(key.len());
            if let (Some(claimed), Some(held)) = (claimed, held) {
                if claimed != held {
                    return ProofCheck::Refused(format!(
                        "the ML-DSA proof is {} and the issuer's ML-DSA key is {}",
                        claimed.name(),
                        held.name()
                    ));
                }
            }
        }
        if proofs.slhdsa.is_some() && keys.slhdsa128.is_none() {
            return ProofCheck::Refused(
                "no SLH-DSA key to check the post-quantum proof with".into(),
            );
        }
        verify_proof_set(cred, ed, keys.mldsa.as_deref(), keys.slhdsa128.as_deref())
    };
    proof_check(verdict)
}

fn proof_check(verdict: Checked) -> ProofCheck {
    match verdict {
        Ok(true) => ProofCheck::Ok,
        Ok(false) => ProofCheck::Refused("the signature does not verify".into()),
        Err(name) => ProofCheck::Refused(format!("the credential is malformed ({name})")),
    }
}

/// The check of a credential that carries its Ed25519 proof alone.
fn ed25519_check(alone: &Value, key: &[u8]) -> ProofCheck {
    proof_check(verify_ed25519_proof(alone, key))
}

/// What a "yes" says of the signers checked on Ed25519 alone.
#[derive(Default)]
struct OneSignature {
    all: Vec<String>,
    mldsa_not_checked: Vec<String>,
}

/// Add the signer of `record`, when its Ed25519 proof was the only one
/// checked: the only one it carries, or its ML-DSA proof was left `unchecked`.
fn say_one_signature(said: &mut OneSignature, record: &Value, did: &str, unchecked: bool) {
    let alone = hybrid::proof_suites(record)
        .iter()
        .all(|s| *s == hybrid::Suite::Eddsa);
    if alone || unchecked {
        said.all.push(did.to_string());
    }
    if unchecked {
        said.mldsa_not_checked.push(did.to_string());
    }
}

// ---------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------

/// The verificationMethods a status list's proof names: (its eddsa-jcs-2022
/// proof's, its ML-DSA-44 proof's, its SLH-DSA proof's).
fn list_proof_methods(list: &Value) -> (Option<String>, Option<String>, Option<String>) {
    let vm = |p: &Value| {
        p.get("verificationMethod")
            .and_then(Value::as_str)
            .map(String::from)
    };
    match list.get("proof") {
        Some(p @ Value::Object(_)) => (vm(p), None, None),
        Some(Value::Array(items)) => {
            let of = |wanted: &dyn Fn(hybrid::Suite) -> bool| {
                items
                    .iter()
                    .find(|p| hybrid::Suite::of_proof(p).is_some_and(wanted))
                    .and_then(vm)
            };
            (
                of(&|s| s == hybrid::Suite::Eddsa),
                of(&|s| s.mldsa_level().is_some()),
                of(&|s| s == hybrid::Suite::Slhdsa128),
            )
        }
        _ => (None, None, None),
    }
}

/// A status list's keys: (Ed25519, ML-DSA-44, SLH-DSA).
type ListKeys = (Option<Vec<u8>>, Option<Vec<u8>>, Option<Vec<u8>>);

/// The keys for one status list's proofs, as the reference's resolver gives
/// them: for each proof, the verificationMethod it names is resolved on its
/// own (the issuer's key already found for the same method, else the
/// issuer's key from the same sources), and the answer must be a key of the
/// proof's kind.
fn list_keys(
    list: Option<&Value>,
    issuer: &str,
    known: Option<(&Proofs, &SignerKeys)>,
    source: &KeySource,
) -> ListKeys {
    let Some(list) = list else {
        return (None, None, None);
    };
    // Each proof's method is resolved for its own kind of key, so a
    // post-quantum method never answers with the issuer's Ed25519 key.
    let resolve_ed = |vm: &str| -> Option<Vec<u8>> {
        if let Some((proofs, keys)) = known {
            if Some(vm) == proofs.ed_vm().as_deref() && keys.ed25519.is_some() {
                return keys.ed25519.clone();
            }
        }
        source.keys(issuer, Some(vm), None, None).ed25519
    };
    let resolve_ml = |vm: &str| -> Option<Vec<u8>> {
        if let Some((proofs, keys)) = known {
            if Some(vm) == proofs.ml_vm().as_deref() && keys.mldsa.is_some() {
                return keys.mldsa.clone();
            }
        }
        source.keys(issuer, None, Some(vm), None).mldsa
    };
    let resolve_slh = |vm: &str| -> Option<Vec<u8>> {
        if let Some((proofs, keys)) = known {
            if Some(vm) == proofs.slh_vm().as_deref() && keys.slhdsa128.is_some() {
                return keys.slhdsa128.clone();
            }
        }
        source.keys(issuer, None, None, Some(vm)).slhdsa128
    };
    let (ed_vm, ml_vm, slh_vm) = list_proof_methods(list);
    // Only a method of the issuer's own DID resolves.
    let own =
        |vm: Option<String>| vm.filter(|v| crate::verification_method::method_did(v) == issuer);
    let ed = ed_vm
        .filter(|v| crate::verification_method::ed25519_method_names(v, issuer))
        .and_then(|vm| resolve_ed(&vm))
        .and_then(|k| strict_ed25519(&k));
    let ml = own(ml_vm)
        .and_then(|vm| resolve_ml(&vm))
        .filter(|k| pq::MlDsaLevel::of_public_len(k.len()).is_some());
    let slh = own(slh_vm)
        .and_then(|vm| resolve_slh(&vm))
        .filter(|k| k.len() == crate::slh::SLHDSA128_PUBLIC_LEN);
    (ed, ml, slh)
}

/// The post-quantum suites `did`'s DID document publishes for assertions.
/// A did:web or did:webvh signer whose document was handed over but is not
/// its own document object is `Err` (the requirement cannot be read, so the
/// caller fails closed). A DID with no document (did:key), or a document not
/// handed over, publishes nothing here.
fn pq_published(did: &str, input: &DecisionInput) -> core::result::Result<hybrid::Required, ()> {
    if !has_did_document(did) {
        return Ok(hybrid::Required::default());
    }
    let Some(doc) = input.documents.get(did) else {
        return Ok(hybrid::Required::default());
    };
    if !doc.is_object() || doc.get("id").and_then(Value::as_str) != Some(did) {
        return Err(());
    }
    Ok(hybrid::Required {
        post_quantum: false,
        mldsa: did_document::publishes_mldsa_assertion_key(doc, did),
        mldsa_levels: 0,
        slhdsa128: did_document::publishes_slhdsa128_assertion_key(doc, did),
    })
}

/// What a status list must carry: everything required of the list's issuer
/// (`issuer_requires`: a post-quantum key pinned, handed over, from a lookup
/// or published), plus `requirePostQuantum` and every suite in
/// `requireSuites`. A list that lacks a required suite does not decide
/// revocation.
fn list_requirement(input: &DecisionInput, issuer_requires: hybrid::Required) -> hybrid::Required {
    let mut required = issuer_requires;
    required.post_quantum |= input.require_post_quantum;
    for suite in &input.require_suites {
        required = required.with(*suite);
    }
    required
}

/// A status refusal: its reason, and the cause for the log when it is which
/// proofs the list carries.
type StatusRefusal = (&'static str, Option<&'static str>);

/// The status reason for one credential (the verifier's own credential, or
/// a grant), or None when its status is good. `known` carries the keys and
/// proofs already found for the verifier's own credential.
///
/// The entries are checked in order, as the reference checks them, and each
/// list is checked with the keys its own proofs name (two lists may be
/// signed with different keys of the issuer).
fn status_reason(
    checked: &Value,
    known: Option<(&Proofs, &SignerKeys)>,
    source: &KeySource,
    input: &DecisionInput,
    issuer_requires: hybrid::Required,
) -> Result<Option<StatusRefusal>> {
    let Some(raw) = checked.get("credentialStatus") else {
        return Ok(None);
    };
    let unavailable = || Ok(Some((status_list::STATUS_UNAVAILABLE, None)));
    let entries: Vec<&Value> = match raw {
        Value::Object(_) => vec![raw],
        Value::Array(items) => items.iter().collect(),
        _ => Vec::new(),
    };
    if entries.is_empty() || entries.len() > status_list::MAX_STATUS_ENTRIES {
        return unavailable();
    }
    let issuer = issuer_did(checked).unwrap_or_default().to_string();
    for entry in entries {
        let list = entry
            .get("statusListCredential")
            .and_then(Value::as_str)
            .and_then(|url| input.status_lists.get(url));
        let (ed_key, ml_key, slh_key) = list_keys(list, &issuer, known, source);
        let mut one = checked.clone();
        one["credentialStatus"] = entry.clone();
        let result = status_list::check_credential_status_required(
            &one,
            &input.status_lists,
            ed_key.as_deref(),
            ml_key.as_deref(),
            slh_key.as_deref(),
            &input.now,
            input.clock_skew_seconds,
            list_requirement(input, issuer_requires),
        )?;
        if !result.ok {
            return Ok(Some((result.reason, result.proof_cause())));
        }
    }
    Ok(None)
}

// ---------------------------------------------------------------------------
// Replay
// ---------------------------------------------------------------------------

fn check_replay_window(seconds: f64) -> Result<f64> {
    if !seconds.is_finite() || seconds <= 0.0 {
        return Err(CoreError::Json(
            "max_replay_window must be a positive, finite number of seconds".into(),
        ));
    }
    Ok(seconds)
}

fn window_seconds(cred: &Value) -> Result<f64> {
    let t = |k: &str| {
        cred.get(k)
            .and_then(Value::as_str)
            .ok_or_else(|| CoreError::Json(format!("credential missing {k}")))
            .and_then(parse_protocol_time_ns)
    };
    Ok((t("validUntil")? - t("validFrom")?) as f64 / NS_PER_SECOND as f64)
}

/// True when a credential's validity window is longer than the replay
/// window: it is meant to be shown many times, so it is not tracked.
pub fn replay_window_too_long(credential: &Value, max_replay_window_seconds: f64) -> Result<bool> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential);
    Ok(window_seconds(credential)? > check_replay_window(max_replay_window_seconds)?)
}

fn identity_from(cred: &Value, proofs: &Proofs, max_window: f64) -> Result<ReplayIdentity> {
    let issuer = issuer_did(cred).unwrap_or_default();
    let key = crate::credentials::replay_key(issuer, &proofs.replay_proof_value())?;
    let until = cred
        .get("validUntil")
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::Json("credential missing validUntil".into()))?;
    // validUntil read to the microsecond, as seconds (micros / 10^6, one
    // correctly rounded division), plus the largest skew any verifier may
    // allow. Verifiers that share a store may each allow a different skew,
    // and the one that marks a credential must keep it for all of them.
    let until_micros = parse_protocol_time_ns(until)?.div_euclid(1000);
    Ok(ReplayIdentity {
        key,
        expires_at: until_micros as f64 / 1e6 + MAX_CLOCK_SKEW_SECONDS as f64,
        single_use: !replay_window_too_long(cred, max_window)?,
    })
}

/// `(replay key, keep-until)` for a credential that has already verified
/// (the reference's `vouch.verifier.replay_identity`), with whether it is
/// single use under `max_replay_window_seconds`. The keep-until is
/// validUntil plus [`MAX_CLOCK_SKEW_SECONDS`] for every skew: the skew given
/// here is only how the proofs are read.
///
/// Errors: a skew outside 0..120, a malformed `now` or validity window, a
/// replay window that is not a positive number, or proofs of a shape the
/// verifier refuses (the error is that refusal).
pub fn replay_identity(
    credential: &Value,
    now_iso: &str,
    clock_skew_seconds: i64,
    max_replay_window_seconds: f64,
) -> Result<ReplayIdentity> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential);
    let skew = check_clock_skew(clock_skew_seconds)?;
    let now = parse_protocol_time_ns(now_iso)?.div_euclid(1000) * 1000;
    check_replay_window(max_replay_window_seconds)?;
    let issuer = issuer_did(credential).unwrap_or_default();
    let proofs =
        read_proofs(credential, issuer, now, skew).map_err(|p| CoreError::Json(p.into()))?;
    identity_from(credential, &proofs, max_replay_window_seconds)
}

// ---------------------------------------------------------------------------
// The passport
// ---------------------------------------------------------------------------

/// The verified passport: who signed what, for how long, and the grants of
/// its delegation chain, each read from the signed grant itself.
pub fn passport(cred: &Value, grants: &[&Value]) -> Value {
    crate::nesting::deep_guard!(Value::Null; cred, grants);
    let chain: Vec<Value> = grants
        .iter()
        .map(|g| {
            let intent = g["credentialSubject"]["intent"].clone();
            let bound: String = crate::delegation::parent_proof_binding_value(g)
                .chars()
                .take(64)
                .collect();
            json!({
                "issuer": issuer_did(g).unwrap_or_default(),
                "subject": intent.get("delegatee").cloned().unwrap_or(json!("")),
                "intent": intent,
                "validFrom": g.get("validFrom").cloned().unwrap_or(Value::Null),
                "validUntil": g.get("validUntil").cloned().unwrap_or(Value::Null),
                "parentProofValue": bound,
            })
        })
        .collect();
    let subject = &cred["credentialSubject"];
    let rep = subject
        .get("reputationScore")
        .and_then(|v| {
            if v.is_i64() || v.is_u64() {
                v.as_i64()
            } else {
                None
            }
        })
        .filter(|r| (0..=100).contains(r));
    let text = |v: Option<&Value>| v.and_then(Value::as_str).unwrap_or_default().to_string();
    json!({
        "sub": text(subject.get("id")),
        "issuer": issuer_did(cred).unwrap_or_default(),
        "validFrom": cred["validFrom"],
        "validUntil": cred["validUntil"],
        "credentialId": text(cred.get("id")),
        "intent": subject["intent"],
        "reputationScore": rep,
        "delegationChain": chain,
        "parentGrantDigest": subject.get(grant_chain::PARENT_GRANT_DIGEST).filter(|d| d.is_string()),
    })
}

// ---------------------------------------------------------------------------
// The decision
// ---------------------------------------------------------------------------

fn chain_root(chain: &[Value]) -> Option<&str> {
    chain.first()?.get("issuer")?.as_str()
}

/// What the link fields alone say about a chain, before any key or document
/// is looked up (the reference's `_chain_prefilter`).
fn chain_prefilter(cred: &Value, chain: &[Value], root_dids: &[String]) -> Option<&'static str> {
    if !chain.iter().all(crate::delegation::link_fields_ok) {
        return Some(grant_chain::REASON_MALFORMED);
    }
    for i in 1..chain.len() {
        if chain[i - 1]["subject"] != chain[i]["issuer"] {
            return Some("delegation_subject_issuer_mismatch");
        }
    }
    if chain[chain.len() - 1]["subject"].as_str() != issuer_did(cred) {
        return Some("delegation_subject_issuer_mismatch");
    }
    if grant_chain::chain_loops(chain, grant_chain::delegatee_of(cred)) {
        return Some(grant_chain::REASON_DELEGATION_CYCLE);
    }
    let root = chain[0]["issuer"].as_str().unwrap_or_default();
    if !root_dids.iter().any(|d| d == root) {
        return Some("untrusted_principal");
    }
    if chain
        .iter()
        .all(|l| matches!(l.get("parentCredential"), Some(Value::Object(_))))
    {
        return grant_chain::chain_binding_problem(chain);
    }
    None
}

/// The reference reads the verifier's clock as a Python `datetime`, which
/// holds microseconds: digits past the sixth are dropped (toward the past).
/// The validity bounds are still compared at full precision.
fn at_microseconds(input: &DecisionInput) -> Result<DecisionInput> {
    let ns = parse_protocol_time_ns(&input.now)?;
    let micros = ns.div_euclid(1000) * 1000;
    let mut out = input.clone();
    out.now = format_time_micros(micros)?;
    Ok(out)
}

/// A protocol time with exactly six fraction digits.
pub(crate) fn format_time_micros(ns: i128) -> Result<String> {
    let whole = crate::issuance::format_protocol_time(ns)?;
    let micros = ns.rem_euclid(NS_PER_SECOND) / 1000;
    Ok(format!("{}.{micros:06}Z", whole.trim_end_matches('Z')))
}

type Precheck<'a> = (Proofs, Option<&'a Vec<Value>>, Vec<String>);

/// For a credential refused for its validity window, which is checked before
/// any signature: whether its Ed25519 signature holds, so a host can say the
/// window is the one its signer signed ([`CAUSE_SIGNATURE_HOLDS`]) or that the
/// credential was changed or signed with another key
/// ([`CAUSE_SIGNATURE_DOES_NOT_HOLD`]). Only a key already at hand is used:
/// the key handed over, a pinned or resolved key, the did:key itself, or a
/// document the host already gave. Nothing is fetched for it, and a chain over
/// the verifier's budget is not read. None for any other refusal, or when no
/// such key is at hand. The refusal is the same either way.
///
/// When the decision would require a post-quantum proof too (`requireSuites`,
/// `requirePostQuantum`, or a post-quantum key handed over, resolved or
/// published), the signature holds only when every proof of the set holds
/// under a key at hand. A required proof that is missing, or whose key is not
/// at hand, gives None.
fn window_signature_cause(
    input: &DecisionInput,
    reason: &str,
) -> Option<(&'static str, Option<String>)> {
    if reason != REASON_EXPIRED && reason != REASON_NOT_YET_VALID {
        return None;
    }
    let cred = &input.credential;
    let issuer = issuer_did(cred)?;
    if let Some(chain) = cred["credentialSubject"].get("delegationChain") {
        if !matches!(
            crate::attenuation::chain_budget_exceeded(chain, input.max_depth),
            Ok(None)
        ) {
            return None;
        }
    }
    let eddsa = match cred.get("proof") {
        Some(p @ Value::Object(_)) => p.clone(),
        Some(Value::Array(items)) => hybrid::set_members(items)?.eddsa.clone(),
        _ => return None,
    };
    if hybrid::Suite::of_proof(&eddsa) != Some(hybrid::Suite::Eddsa) {
        return None;
    }
    let source = KeySource {
        keys: effective_keys(input),
        mldsa: &input.mldsa_keys,
        slhdsa128: &input.slhdsa128_keys,
        documents: &input.documents,
        // The chain is not read for this.
        named: NamedKeys::new(),
    };
    let key = match &input.public_key {
        Some(KeyEntry::Ed25519(k)) => {
            let pinned = strict_ed25519(k)?;
            if issuer.starts_with("did:key:") && did_key_key(issuer).as_ref() != Some(&pinned) {
                return None;
            }
            pinned
        }
        Some(KeyEntry::Unusable) => return None,
        None => {
            let vm = eddsa.get("verificationMethod").and_then(Value::as_str);
            source.keys(issuer, vm, None, None).ed25519?
        }
    };
    let mut candidate = without_proof(cred);
    candidate["proof"] = eddsa;
    if verify_ed25519_proof(&candidate, &key) != Ok(true) {
        return Some((CAUSE_SIGNATURE_DOES_NOT_HOLD, None));
    }
    if !window_post_quantum_holds(input, issuer, &source, &key)? {
        return Some((CAUSE_SIGNATURE_DOES_NOT_HOLD, None));
    }
    // The signature holds, so the times are the signed ones: the end of the
    // window for an expired credential, its start for one not yet valid.
    let field = if reason == REASON_EXPIRED {
        "validUntil"
    } else {
        "validFrom"
    };
    let time = cred
        .get(field)
        .and_then(Value::as_str)
        .and_then(|t| parse_protocol_time_ns(t).ok())
        .map(protocol_time_ns_to_iso);
    Some((CAUSE_SIGNATURE_HOLDS, time))
}

/// For [`window_signature_cause`]: whether the post-quantum proofs the
/// decision would require hold, under keys already at hand. `Some(true)` when
/// none is required. None when a required proof is missing, or a proof's key
/// is not at hand, so nothing is said about the signature.
fn window_post_quantum_holds(
    input: &DecisionInput,
    issuer: &str,
    source: &KeySource<'_>,
    ed25519: &[u8],
) -> Option<bool> {
    let cred = &input.credential;
    let set = match cred.get("proof") {
        Some(Value::Array(items)) => hybrid::set_members(items),
        _ => None,
    };
    let vm = |p: Option<&Value>| {
        p.and_then(|p| p.get("verificationMethod"))
            .and_then(Value::as_str)
            .map(String::from)
    };
    let (ml_vm, slh_vm) = match &set {
        Some(members) => (vm(members.mldsa), vm(members.slhdsa128)),
        None => (None, None),
    };
    let published = source.keys(issuer, None, ml_vm.as_deref(), slh_vm.as_deref());
    let mut required = hybrid::Required {
        post_quantum: input.require_post_quantum,
        mldsa: input.mldsa_public_key.is_some()
            || published.publishes_mldsa
            || input.mldsa_keys.contains_key(issuer),
        mldsa_levels: 0,
        slhdsa128: input.slhdsa128_public_key.is_some()
            || published.publishes_slhdsa128
            || input.slhdsa128_keys.contains_key(issuer),
    };
    for suite in &input.require_suites {
        required = required.with(*suite);
    }
    if !required.any() {
        return Some(true);
    }
    let members = set?;
    if !required.met_by(&hybrid::proof_suites(cred)) {
        return None;
    }
    // A key handed over that is not a key of its kind is refused by the
    // decision; nothing is said here.
    let mldsa = match &input.mldsa_public_key {
        Some(Some(k)) if pq::MlDsaLevel::of_public_len(k.len()).is_some() => Some(k.clone()),
        Some(_) => return None,
        None => published.mldsa,
    };
    let slhdsa128 = match &input.slhdsa128_public_key {
        Some(Some(k)) if k.len() == crate::slh::SLHDSA128_PUBLIC_LEN => Some(k.clone()),
        Some(_) => return None,
        None => published.slhdsa128,
    };
    if (members.mldsa.is_some() && mldsa.is_none())
        || (members.slhdsa128.is_some() && slhdsa128.is_none())
    {
        return None;
    }
    Some(verify_proof_set(cred, ed25519, mldsa.as_deref(), slhdsa128.as_deref()) == Ok(true))
}

/// A protocol time in nanoseconds as UTC ISO 8601 with `Z`: whole seconds,
/// and the fraction only when there is one, without trailing zeros.
fn protocol_time_ns_to_iso(ns: i128) -> String {
    let seconds = ns.div_euclid(1_000_000_000) as i64;
    let fraction = ns.rem_euclid(1_000_000_000);
    let whole = crate::time::epoch_seconds_to_iso(seconds);
    if fraction == 0 {
        return whole;
    }
    let digits = alloc::format!("{fraction:09}");
    alloc::format!(
        "{}.{}Z",
        whole.trim_end_matches('Z'),
        digits.trim_end_matches('0')
    )
}

/// The checks that need nothing fetched, in the reference's order: the
/// shape, the trusted issuers, every proof's own fields, and for a
/// delegation chain the size guard and depth budget, the trusted roots and
/// the link fields. `Ok(Err(reason))` is a refusal.
fn precheck(input: &DecisionInput) -> Result<core::result::Result<Precheck<'_>, String>> {
    let skew = check_clock_skew(input.clock_skew_seconds)?;
    let now = parse_protocol_time_ns(&input.now)?;
    if !input.credential.is_object() {
        return Ok(Err("the credential is not a JSON object".into()));
    }
    check_replay_window(input.max_replay_window_seconds)?;
    let cred = &input.credential;
    let root_dids: Vec<String> = input
        .trusted_root
        .as_ref()
        .map(|r| r.dids.clone())
        .unwrap_or_default();
    if let Some(problem) = structure_problem_as(
        cred,
        now,
        skew,
        input.expected_resource.as_deref(),
        input.credential_role,
    ) {
        return Ok(Err(problem));
    }
    // A credential that names its own issuer as the delegatee is a loop of
    // one, in any role.
    if grant_chain::grants_to_itself(cred) {
        return Ok(Err(grant_chain::REASON_DELEGATION_CYCLE.into()));
    }
    let issuer = issuer_did(cred).unwrap_or_default().to_string();
    if let Some(allowed) = &input.allowed_issuers {
        if !allowed.contains(&issuer) {
            return Ok(Err("the issuer is not one of the trusted keys".into()));
        }
    }
    let proofs = match read_proofs(cred, &issuer, now, skew) {
        Ok(p) => p,
        Err(problem) => return Ok(Err(problem.into())),
    };
    // The verifier's requireSuites setting: every suite it names must be
    // among the credential's proofs.
    let carried = proofs.suites();
    if input.require_suites.iter().any(|s| !carried.contains(s)) {
        return Ok(Err(hybrid::REASON_REQUIRED_SUITE_MISSING.into()));
    }
    let chain = cred["credentialSubject"]
        .get("delegationChain")
        .and_then(Value::as_array)
        .filter(|c| !c.is_empty());
    // A sub-grant names its parent grant by digest instead of carrying a
    // chain. The digest is not looked up here, so it excuses the missing
    // chain only when the host says it verified the grant chain handed over
    // beside the credential (grantChainCheckedApart).
    let names_parent = input.grant_chain_checked_apart
        && cred["credentialSubject"]
            .as_object()
            .is_some_and(|s| s.contains_key(grant_chain::PARENT_GRANT_DIGEST));
    if chain.is_none()
        && !names_parent
        && input.chain_required_outside_roots
        && input.trusted_root.is_some()
        && !root_dids.contains(&issuer)
    {
        return Ok(Err(REASON_CHAIN_REQUIRED.into()));
    }
    if let Some(chain) = chain {
        let as_value = Value::Array(chain.clone());
        match crate::attenuation::chain_budget_exceeded(&as_value, input.max_depth) {
            Ok(None) => {}
            Ok(Some(_)) => return Ok(Err(REASON_BUDGET.into())),
            Err(_) => return Ok(Err(grant_chain::REASON_MALFORMED.into())),
        }
        if root_dids.is_empty() {
            return Ok(Err(untrusted_root_reason(chain_root(chain), false)));
        }
        if let Some(early) = chain_prefilter(cred, chain, &root_dids) {
            if early == "untrusted_principal" {
                return Ok(Err(untrusted_root_reason(chain_root(chain), true)));
            }
            return Ok(Err(early.into()));
        }
    }
    Ok(Ok((proofs, chain, root_dids)))
}

/// Decide whether to accept a credential, as `vouch.verifier.Verifier.verify`
/// decides it, with everything the host fetched in `input`.
///
/// Errors (a caller mistake, never a verdict): a skew outside 0..120, a
/// malformed `now`, a replay window that is not a positive number, and
/// [`MISSING_MLDSA_KEY`] when the caller handed over the issuer's Ed25519
/// key, the credential carries a post-quantum proof, and no ML-DSA-44 key is
/// known.
pub fn decide(input: &DecisionInput) -> Result<Decision> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); input);
    let input = &at_microseconds(input)?;
    let (proofs, chain, root_dids) = match precheck(input)? {
        Ok(pre) => pre,
        Err(reason) => {
            let (cause, window_time) = match window_signature_cause(input, &reason) {
                Some((cause, time)) => (Some(cause), time),
                None => (None, None),
            };
            return Ok(Decision {
                cause,
                window_time,
                ..Decision::refuse_early(reason, input)
            });
        }
    };
    if input.retired_pq_key {
        return Ok(Decision::refuse(multikey::REASON_PQ_KEY_NOT_BASE64URL));
    }
    let cred = &input.credential;
    let issuer = issuer_did(cred).unwrap_or_default().to_string();

    let mut source = KeySource {
        keys: effective_keys(input),
        mldsa: &input.mldsa_keys,
        slhdsa128: &input.slhdsa128_keys,
        documents: &input.documents,
        named: NamedKeys::new(),
    };

    // The delegation chain's signed grants, from the trusted root down,
    // before the credential issuer's own key is looked up (as the reference
    // verifier does).
    let mldsa_may_be_unchecked = may_leave_mldsa_unchecked(input);
    let mut said = OneSignature::default();
    let mut grants: Vec<&Value> = Vec::new();
    // Each principal of the chain with the Ed25519 key its signature was
    // checked with: two different principals with one key are one signer.
    let mut principal_keys: Vec<(String, Option<Vec<u8>>)> = Vec::new();
    if let Some(chain) = chain {
        let grant_keys: BTreeMap<String, Vec<u8>> = source
            .keys
            .iter()
            .map(|(did, entry)| {
                let raw = match entry {
                    KeyEntry::Ed25519(k) => k.clone(),
                    // Present but unusable: the only key for the DID, and no key.
                    KeyEntry::Unusable => Vec::new(),
                };
                (did.clone(), raw)
            })
            .collect();
        let documents: BTreeMap<String, Value> = input
            .documents
            .iter()
            .filter(|(did, _)| has_did_document(did))
            .map(|(d, v)| (d.clone(), v.clone()))
            .collect();
        let opts = ChainOptions {
            trusted_root: Some(&root_dids),
            grant_keys: Some(&grant_keys),
            mldsa_keys: Some(&input.mldsa_keys),
            slhdsa_keys: Some(&input.slhdsa128_keys),
            grant_documents: Some(&documents),
            require_pq: input.require_post_quantum,
            require_suites: &input.require_suites,
            max_depth: input.max_depth,
            mldsa_may_be_unchecked,
            ..Default::default()
        };
        let mut walk = ChainWalk::default();
        if let Some(reason) = crate::delegation::walk_delegation_chain(
            cred,
            &input.now,
            input.clock_skew_seconds,
            &opts,
            &mut walk,
        ) {
            if reason == "untrusted_principal" {
                return Ok(Decision::refuse(untrusted_root_reason(
                    chain_root(chain),
                    true,
                )));
            }
            return Ok(Decision {
                cause: walk.cause,
                ..Decision::refuse(reason)
            });
        }
        source.named = walk.named;
        grants = chain.iter().map(|l| &l["parentCredential"]).collect();
        for grant in &grants {
            let did = issuer_did(grant).unwrap_or_default();
            principal_keys.push((
                did.to_string(),
                crate::delegation::grant_ed25519_key(did, grant, &grant_keys, &opts),
            ));
        }
        if mldsa_may_be_unchecked {
            for grant in grants.iter().skip(1) {
                let did = issuer_did(grant).unwrap_or_default();
                let unchecked = crate::delegation::grant_mldsa_unkeyed(
                    did,
                    grant,
                    &grant_keys,
                    &opts,
                    &source.named,
                );
                say_one_signature(&mut said, grant, did, unchecked);
            }
        }
    }

    // What the last grant names for the caller. A key handed over for the
    // caller stands first, and one that differs refuses the call.
    let named = source.named.get(&issuer).cloned().unwrap_or_default();
    let other = |given: &Option<Option<Vec<u8>>>, named: &Option<Vec<u8>>| matches!((given, named), (Some(Some(given)), Some(named)) if given != named);
    if other(&input.mldsa_public_key, &named.mldsa)
        || other(&input.slhdsa128_public_key, &named.slhdsa128)
    {
        return Ok(Decision::refuse(delegatee_keys::REASON_KEY_MISMATCH));
    }

    // An answer that is not the signer's own document is a sign that something
    // is wrong, whatever keys are held: refused, as it is for a grant.
    if let Some(reason) = document_refusal(&issuer, Some(&input.documents)) {
        return Ok(Decision {
            cause: (reason == REASON_DEACTIVATED).then_some(reason),
            ..Decision::refuse(reason)
        });
    }

    // The issuer's keys.
    let explicit = input.public_key.is_some();
    let mut keys = match &input.public_key {
        Some(KeyEntry::Unusable) => {
            return Ok(Decision::refuse(
                "the public key given is not a usable Ed25519 key",
            ))
        }
        Some(KeyEntry::Ed25519(k)) => {
            let Some(pinned) = strict_ed25519(k) else {
                return Ok(Decision::refuse(
                    "the public key given is not a usable Ed25519 key",
                ));
            };
            if issuer.starts_with("did:key:") && did_key_key(&issuer).as_ref() != Some(&pinned) {
                return Ok(Decision::refuse(
                    "the public key given is not the did:key issuer's key",
                ));
            }
            // A post-quantum key the caller's lookup answered for the issuer
            // still counts, and so does one the issuer's DID document
            // publishes: handing over the Ed25519 key does not turn the
            // post-quantum requirement off.
            let (ml_vm, slh_vm) = if proofs.kind != "single" {
                (proofs.ml_vm(), proofs.slh_vm())
            } else {
                (None, None)
            };
            let published = source.keys(&issuer, None, ml_vm.as_deref(), slh_vm.as_deref());
            SignerKeys {
                ed25519: Some(pinned),
                mldsa: published.mldsa,
                slhdsa128: published.slhdsa128,
                publishes_mldsa: published.publishes_mldsa,
                publishes_slhdsa128: published.publishes_slhdsa128,
            }
        }
        None => {
            let (ml_vm, slh_vm) = if proofs.kind != "single" {
                (proofs.ml_vm(), proofs.slh_vm())
            } else {
                (None, None)
            };
            let found = source.keys(
                &issuer,
                proofs.ed_vm().as_deref(),
                ml_vm.as_deref(),
                slh_vm.as_deref(),
            );
            if found.ed25519.is_none() {
                return Ok(Decision::refuse(REASON_NO_KEY));
            }
            found
        }
    };
    if let Some(given) = &input.mldsa_public_key {
        match given {
            Some(k) if pq::MlDsaLevel::of_public_len(k.len()).is_some() => {
                keys.mldsa = Some(k.clone())
            }
            _ => {
                return Ok(Decision::refuse(
                    "the ML-DSA public key given is not a usable ML-DSA key",
                ))
            }
        }
    }
    if let Some(given) = &input.slhdsa128_public_key {
        match given {
            Some(k) if k.len() == crate::slh::SLHDSA128_PUBLIC_LEN => {
                keys.slhdsa128 = Some(k.clone())
            }
            _ => {
                return Ok(Decision::refuse(
                    "the SLH-DSA public key given is not a 32-byte key",
                ))
            }
        }
    }
    // A post-quantum key the caller handed over, one its key resolver
    // answered for the issuer, or one the issuer's DID document publishes
    // for assertions, makes that suite's proof required, so it cannot be
    // dropped from a credential.
    let resolved_ml = input.mldsa_keys.contains_key(&issuer);
    let resolved_slh = input.slhdsa128_keys.contains_key(&issuer);
    let required = hybrid::Required {
        post_quantum: input.require_post_quantum,
        mldsa: input.mldsa_public_key.is_some()
            || keys.publishes_mldsa
            || resolved_ml
            || named.mldsa.is_some(),
        mldsa_levels: 0,
        slhdsa128: input.slhdsa128_public_key.is_some()
            || keys.publishes_slhdsa128
            || resolved_slh
            || named.slhdsa128.is_some(),
    };
    // Which of the keys are the server's own knowledge of this caller, and
    // which it has from a grant alone.
    let mut own = source.not_from_a_grant(&issuer, keys.clone());
    if input.mldsa_public_key.is_some() {
        own.mldsa = keys.mldsa.clone();
    }
    if input.slhdsa128_public_key.is_some() {
        own.slhdsa128 = keys.slhdsa128.clone();
    }
    if mldsa_may_be_unchecked
        && input.mldsa_public_key.is_none()
        && document_missing(&issuer, Some(&input.documents), Some(&input.mldsa_keys))
    {
        return Ok(Decision {
            cause: Some(REASON_NO_DOCUMENT),
            ..Decision::refuse(REASON_NO_DOCUMENT)
        });
    }
    let unchecked = mldsa_may_be_unchecked
        && !required.any()
        && input
            .require_suites
            .iter()
            .all(|s| *s == hybrid::Suite::Eddsa)
        && proofs.mldsa.is_some()
        && keys.mldsa.is_none();
    let alone = unchecked.then(|| with_ed25519_proof_only(cred)).flatten();
    let verdict = match &alone {
        // No key is known here for this signer's ML-DSA proof: the Ed25519
        // proof decides, as for a call that carries it alone.
        Some(alone) => ed25519_check(alone, keys.ed25519.as_deref().unwrap_or_default()),
        None => check_proofs(cred, &proofs, &keys, required, explicit),
    };
    if mldsa_may_be_unchecked {
        say_one_signature(&mut said, cred, &issuer, alone.is_some());
    }
    match verdict {
        ProofCheck::Ok => {}
        ProofCheck::Refused(reason) => return Ok(Decision::refuse(reason)),
        ProofCheck::MissingMldsaKey => {
            return Err(CoreError::Json(format!(
                "{MISSING_MLDSA_KEY}: this credential carries an ML-DSA post-quantum \
                 proof; pass the issuer's ML-DSA public key or publish it in the issuer's \
                 DID document. A did:key identifier encodes only the Ed25519 key."
            )))
        }
    }
    // The agent the first grant is for stands on the root's own word. Further
    // down, nobody but another agent of the chain spoke for a signer, and what
    // this server says of one DID holds for that one agent alone.
    let own_word = |did: &str, signed: &Value| {
        let methods = crate::credentials::proof_methods(signed);
        let (ml_vm, slh_vm) = (methods.mldsa.as_deref(), methods.slhdsa128.as_deref());
        let found = source.keys(did, None, ml_vm, slh_vm);
        own_post_quantum(signed, &source.not_from_a_grant(did, found))
    };
    let mut vouched_below: Vec<&str> = grants
        .iter()
        .skip(2)
        .map(|grant| (issuer_did(grant).unwrap_or_default(), *grant))
        .filter(|(signer, grant)| !own_word(signer, grant))
        .map(|(signer, _)| signer)
        .collect();
    let caller_below = grants.len() > 1 && !own_post_quantum(cred, &own);
    if caller_below {
        vouched_below.push(&issuer);
    }
    // Handing over the caller's Ed25519 key says who the caller must be.
    // A pinned owner's card changes nothing here: whom this server names must
    // sign with a key this server has for it.
    let post_quantum = input.require_post_quantum || mldsa_may_be_unchecked;
    let by_name = caller_below && explicit && post_quantum;
    if by_name || (vouched_below.iter()).any(|did| names_signer(input, post_quantum, did)) {
        return Ok(Decision {
            cause: Some(hybrid::CAUSE_KEY_NOT_KNOWN),
            ..Decision::refuse(MISSING_MLDSA_KEY)
        });
    }
    let asks_post_quantum =
        post_quantum || (input.require_suites.iter()).any(|suite| *suite != hybrid::Suite::Eddsa);
    let names_not_sent = input.callers_by_name.is_none() && !vouched_below.is_empty();
    if names_not_sent && asks_post_quantum {
        return Err(bad(NAMES_NOT_SENT));
    }
    principal_keys.push((issuer.clone(), keys.ed25519.clone()));
    if let Some(delegatee) = grant_chain::delegatee_of(cred) {
        let key = match source.keys.get(delegatee) {
            Some(KeyEntry::Ed25519(k)) => strict_ed25519(k),
            _ => did_key_key(delegatee),
        };
        principal_keys.push((delegatee.to_string(), key));
    }
    if grant_chain::principals_share_key(&principal_keys) {
        return Ok(Decision::refuse(grant_chain::REASON_DELEGATION_CYCLE));
    }

    // What this server revoked for itself: nothing to fetch, so it comes
    // before the status lists, and only the holder of a key it checked learns
    // of it.
    match &input.revoked {
        None => {}
        Some(Err(problem)) => {
            return Ok(Decision {
                revoked_entry: Some(problem.clone()),
                ..Decision::refuse(revoked_list::REASON_UNAVAILABLE)
            })
        }
        Some(Ok(list)) => {
            if let Some(found) = list.refuses(cred) {
                return Ok(Decision {
                    revoked_entry: Some(found.entry),
                    ..Decision::refuse(found.reason)
                });
            }
        }
    }

    // The credential's own status, then every grant's, each against a list
    // signed by that credential's issuer.
    if input.check_status {
        if let Some((reason, cause)) =
            status_reason(cred, Some((&proofs, &keys)), &source, input, required)?
        {
            return Ok(Decision {
                cause,
                ..Decision::refuse(reason)
            });
        }
        for grant in &grants {
            // A grant issuer whose post-quantum key is known (pinned, from
            // a lookup, or published in its DID document) needs that proof
            // on its lists too, as the credential's own issuer does.
            let grant_issuer = issuer_did(grant).unwrap_or_default();
            let grant_requires = match pq_published(grant_issuer, input) {
                Ok(published) => hybrid::Required {
                    post_quantum: false,
                    mldsa: input.mldsa_keys.contains_key(grant_issuer)
                        || published.mldsa
                        || delegatee_keys::required(&source.named, grant_issuer).mldsa,
                    mldsa_levels: 0,
                    slhdsa128: input.slhdsa128_keys.contains_key(grant_issuer)
                        || published.slhdsa128
                        || delegatee_keys::required(&source.named, grant_issuer).slhdsa128,
                },
                Err(()) => {
                    return Ok(Decision::refuse(format!(
                        "delegation_{}",
                        status_list::STATUS_UNAVAILABLE
                    )))
                }
            };
            if let Some((reason, cause)) =
                status_reason(grant, None, &source, input, grant_requires)?
            {
                return Ok(Decision {
                    cause,
                    ..Decision::refuse(format!("delegation_{reason}"))
                });
            }
        }
    }

    let mut passport = passport(cred, &grants);
    if !named.only_asked && !own_post_quantum(cred, &own) && own_post_quantum(cred, &keys) {
        // Whoever reads the passport can tell that this server has the
        // caller's post-quantum key from a grant, and whose grant it was.
        passport["keyNamedBy"] = json!(named.by);
    }
    Ok(Decision {
        valid: true,
        reason: None,
        passport: Some(passport),
        replay: Some(identity_from(
            cred,
            &proofs,
            input.max_replay_window_seconds,
        )?),
        issuer_key: keys.ed25519.clone(),
        issuer_mldsa_key: keys.mldsa.clone().filter(|_| {
            hybrid::proof_suites(cred)
                .iter()
                .any(|s| s.mldsa_level().is_some())
        }),
        limit: None,
        cause: None,
        window_time: None,
        one_signature: said.all,
        mldsa_not_checked: said.mldsa_not_checked,
        revoked_entry: None,
        named_keys: source.named,
        names_not_sent,
    })
}

/// The error for a request that does not say whom the server names, when the
/// answer depends on it.
pub const NAMES_NOT_SENT: &str = "callersByName must be sent for this chain: the DIDs the policy \
     names one by one (the policy rule \"callersByName\" lists them), or [] with no policy";

/// Whether the server names the signer `issuer` itself: in its policy
/// ([`DecisionInput::callers_by_name`]), or, where `post_quantum` is asked
/// for, among the issuers, keys and roots it trusts, or by a key its key
/// resolver gave.
fn names_signer(input: &DecisionInput, post_quantum: bool, issuer: &str) -> bool {
    let listed = |all: &[String]| all.iter().any(|did| did == issuer);
    input.callers_by_name.as_deref().is_some_and(listed)
        || post_quantum
            && (input.trusted_keys.contains_key(issuer)
                || input.resolved_keys.contains_key(issuer)
                || input.allowed_issuers.as_deref().is_some_and(listed)
                || input.trusted_root.as_ref().is_some_and(|r| listed(&r.dids)))
}

/// Whether the credential, whose proofs verified, carries a post-quantum
/// proof with a key in `keys`.
fn own_post_quantum(cred: &Value, keys: &SignerKeys) -> bool {
    hybrid::proof_suites(cred)
        .iter()
        .any(|suite| match suite.mldsa_level() {
            Some(_) => keys.mldsa.is_some(),
            None => *suite == hybrid::Suite::Slhdsa128 && keys.slhdsa128.is_some(),
        })
}

/// The most DIDs a fetch plan names (the issuer and the chain's grant
/// issuers whose keys come from a DID document or log).
pub const MAX_FETCH_DIDS: usize = 32;
/// The most status list URLs a fetch plan names (the credential's and its
/// verified grants').
pub const MAX_FETCH_STATUS_LISTS: usize = 32;

/// Which fetches a plan is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchPhase {
    /// Before anything is fetched: the DID documents and did:webvh logs the
    /// keys come from.
    Documents,
    /// After the documents are in: the status lists, named only once every
    /// signature has verified.
    StatusLists,
}

/// What a host fetches before [`decide`], and whether it needs to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FetchPlan {
    /// The verdict, when the checks that need nothing fetched already refuse
    /// the credential (or, for [`FetchPhase::StatusLists`], when the
    /// signatures or the chain refuse it). The host fetches nothing and
    /// gives this refusal.
    pub refusal: Option<String>,
    /// For the host's log: why a grant's proofs were refused, as [`decide`]
    /// gives it.
    pub cause: Option<&'static str>,
    /// The signed time of a window refusal whose signature holds, as
    /// [`decide`] gives it.
    pub window_time: Option<String>,
    /// DIDs whose DID document (did:web) or log (did:webvh) to fetch.
    pub dids: Vec<String>,
    /// Status list URLs to fetch.
    pub status_lists: Vec<String>,
    /// True when more were needed than the plan names (see
    /// [`MAX_FETCH_DIDS`], [`MAX_FETCH_STATUS_LISTS`]); what is left out is
    /// simply not there, as a failed fetch.
    pub truncated: bool,
    /// The post-quantum keys the verified grants name, by DID. They are for
    /// checking that agent's own status list before the host keeps it.
    pub named_keys: NamedKeys,
}

fn push_unique(
    list: &mut Vec<String>,
    seen: &mut alloc::collections::BTreeSet<String>,
    item: &str,
    cap: usize,
    truncated: &mut bool,
) {
    if item.is_empty() || seen.contains(item) {
        return;
    }
    if list.len() >= cap {
        *truncated = true;
        return;
    }
    seen.insert(item.to_string());
    list.push(item.to_string());
}

fn status_urls(c: &Value) -> Vec<&str> {
    let entries: Vec<&Value> = match c.get("credentialStatus") {
        Some(e @ Value::Object(_)) => vec![e],
        Some(Value::Array(a)) => a.iter().take(status_list::MAX_STATUS_ENTRIES).collect(),
        _ => Vec::new(),
    };
    entries
        .iter()
        .filter_map(|e| e.get("statusListCredential").and_then(Value::as_str))
        .collect()
}

/// What a host has to fetch for [`decide`], in two phases, from the same
/// input it will decide with (the trust settings included).
///
/// [`FetchPhase::Documents`] first runs every check that needs nothing
/// fetched (the shape, the trusted issuers, the proofs' own fields, and for a
/// delegation chain the 1 MiB size guard, the depth budget, the trusted roots
/// and the link fields). When they refuse, the plan is that refusal and
/// nothing to fetch. Otherwise it names the did:web and did:webvh DIDs whose
/// keys are not already known: the issuer (unless its key was handed over)
/// and each grant issuer of the chain.
///
/// [`FetchPhase::StatusLists`] runs [`decide`] with the documents the host
/// put in `input` and the status check off. When the credential is refused
/// (a signature, a key, or the chain), the plan is that refusal. Otherwise it
/// names the status lists of the credential and of its verified grants.
///
/// Every list is deduplicated and capped. The host stays in charge of its
/// own fetch budget, as the reference is: one time budget for every fetch of
/// a verification (the reference's default is 20 seconds, at most 10 per
/// fetch), SSRF rules for every URL, and a size cap on every response. A
/// fetch that fails or runs out of time is left out of the input, which the
/// decision reads as "no key" or "status_unavailable".
pub fn fetch_plan(input: &DecisionInput, phase: FetchPhase) -> Result<FetchPlan> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); input);
    let input = &at_microseconds(input)?;
    let mut plan = FetchPlan::default();
    match phase {
        FetchPhase::Documents => {
            let (_, chain, _) = match precheck(input)? {
                Ok(pre) => pre,
                Err(reason) => {
                    if let Some((cause, time)) = window_signature_cause(input, &reason) {
                        plan.cause = Some(cause);
                        plan.window_time = time;
                    }
                    plan.refusal = Some(reason);
                    return Ok(plan);
                }
            };
            let mut seen = alloc::collections::BTreeSet::new();
            // A pinned Ed25519 key settles only the Ed25519 key: the DID
            // document (or log) of a pinned did:web or did:webvh DID is
            // fetched too, for the post-quantum keys it publishes.
            let mut wanted: Vec<&str> = Vec::new();
            wanted.extend(issuer_did(&input.credential));
            for link in chain.into_iter().flatten() {
                wanted.extend(link.get("issuer").and_then(Value::as_str));
            }
            for did in wanted {
                if has_did_document(did) {
                    push_unique(
                        &mut plan.dids,
                        &mut seen,
                        did,
                        MAX_FETCH_DIDS,
                        &mut plan.truncated,
                    );
                }
            }
        }
        FetchPhase::StatusLists => {
            let mut without_status = input.clone();
            without_status.check_status = false;
            // A caller error (a post-quantum proof with no ML-DSA-44 key
            // handed over) is the same error decide gives.
            let decision = decide(&without_status)?;
            if !decision.valid {
                plan.refusal = decision.reason;
                plan.cause = decision.cause;
                plan.window_time = decision.window_time;
                return Ok(plan);
            }
            if !input.check_status {
                return Ok(plan);
            }
            plan.named_keys = decision.named_keys;
            let mut seen = alloc::collections::BTreeSet::new();
            let mut held = vec![&input.credential];
            if let Some(chain) = input.credential["credentialSubject"]
                .get("delegationChain")
                .and_then(Value::as_array)
            {
                held.extend(chain.iter().map(|link| &link["parentCredential"]));
            }
            for url in held.iter().flat_map(|c| status_urls(c)) {
                push_unique(
                    &mut plan.status_lists,
                    &mut seen,
                    url,
                    MAX_FETCH_STATUS_LISTS,
                    &mut plan.truncated,
                );
            }
            if plan.status_lists.is_empty()
                && held.iter().any(|c| c.get("credentialStatus").is_some())
            {
                // A status, but no list to look it up in: a host that only
                // decides again once it fetched a list would pass over it.
                let decision = decide(input)?;
                if !decision.valid {
                    plan.refusal = decision.reason;
                    plan.cause = decision.cause;
                    plan.window_time = decision.window_time;
                }
            }
        }
    }
    Ok(plan)
}

// ---------------------------------------------------------------------------
// JSON in, JSON out (for the bindings)
// ---------------------------------------------------------------------------

const REQUEST_MEMBERS: [&str; 31] = [
    "credential",
    "now",
    "clockSkewSeconds",
    "publicKey",
    "mldsaPublicKey",
    "slhdsa128PublicKey",
    "trustedKeys",
    "resolvedKeys",
    "mldsaKeys",
    "slhdsa128Keys",
    "documents",
    "didLogs",
    "didLogsB64",
    "seenVersionIds",
    "limits",
    "logNow",
    "trustedRoot",
    "requirePostQuantum",
    "requireSuites",
    "expectedResource",
    "checkStatus",
    "statusLists",
    "maxDepth",
    "maxReplayWindowSeconds",
    "requireTrustedIssuer",
    "chainRequiredOutsideRoots",
    "grantChainCheckedApart",
    "callersByName",
    "credentialRole",
    "mldsaMayBeUncheckedUnderCard",
    "revokedList",
];

/// `credentialRole`: "leaf" (the default) or "grant".
fn role_member(obj: &Map<String, Value>) -> Result<crate::credentials::SubjectRole> {
    match obj.get("credentialRole") {
        None => Ok(crate::credentials::SubjectRole::Leaf),
        Some(Value::String(r)) if r == "leaf" => Ok(crate::credentials::SubjectRole::Leaf),
        Some(Value::String(r)) if r == "grant" => Ok(crate::credentials::SubjectRole::Grant),
        Some(_) => Err(bad("credentialRole must be \"leaf\" or \"grant\"")),
    }
}

fn bad(msg: impl Into<String>) -> CoreError {
    CoreError::Json(msg.into())
}

fn present<'a>(obj: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    obj.get(name).filter(|v| !v.is_null())
}

/// The request members that tighten a check. Written as null they are an
/// error, never "not set": a host that serialized an unset or failed setting
/// as null must not get the permissive default. Leave a member out to mean
/// the default.
const TIGHTENING_MEMBERS: [&str; 17] = [
    "trustedRoot",
    "trustedKeys",
    "publicKey",
    "mldsaKeys",
    "slhdsa128Keys",
    "requirePostQuantum",
    "requireSuites",
    "requireTrustedIssuer",
    "expectedResource",
    "checkStatus",
    "chainRequiredOutsideRoots",
    "grantChainCheckedApart",
    "callersByName",
    "mldsaPublicKey",
    "slhdsa128PublicKey",
    "maxDepth",
    "revokedList",
];

fn refuse_null_tightening(obj: &Map<String, Value>) -> Result<()> {
    for name in TIGHTENING_MEMBERS {
        if matches!(obj.get(name), Some(Value::Null)) {
            return Err(bad(format!(
                "{name} must not be null: leave it out for the default"
            )));
        }
    }
    Ok(())
}

/// Read a credential handed over as JSON text with the one strict reader:
/// a member named twice, a number that is not finite or text that is not
/// JSON is no credential (null), so every SDK sees the same object.
fn credential_from_text(text: &str) -> Value {
    crate::authority_state::parse_json_no_duplicates(text).unwrap_or(Value::Null)
}

fn bool_member(obj: &Map<String, Value>, name: &str, default: bool) -> Result<bool> {
    match present(obj, name) {
        None => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(bad(format!("{name} must be true or false"))),
    }
}

fn object_member<'a>(
    obj: &'a Map<String, Value>,
    name: &str,
) -> Result<Option<&'a Map<String, Value>>> {
    match present(obj, name) {
        None => Ok(None),
        Some(Value::Object(m)) => Ok(Some(m)),
        Some(_) => Err(bad(format!("{name} must be a JSON object"))),
    }
}

fn string_list(v: &Value, name: &str) -> Result<Vec<String>> {
    v.as_array()
        .and_then(|a| {
            a.iter()
                .map(|x| x.as_str().map(String::from))
                .collect::<Option<Vec<_>>>()
        })
        .ok_or_else(|| bad(format!("{name} must be a list of strings")))
}

/// Trusted roots as the reference reads them: a DID or domain, a list of
/// them, or a `{did: key}` map (its keys are also used for those issuers).
/// Every root is normalized ([`crate::did_web::normalize_root`]).
pub fn trusted_root_from_json(v: &Value) -> Result<Option<TrustedRoot>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); v);
    let norm = crate::did_web::normalize_root;
    match v {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(TrustedRoot {
            dids: vec![norm(s)?],
            keys: BTreeMap::new(),
        })),
        Value::Array(_) => Ok(Some(TrustedRoot {
            dids: string_list(v, "trustedRoot")?
                .iter()
                .map(|s| norm(s))
                .collect::<Result<_>>()?,
            keys: BTreeMap::new(),
        })),
        Value::Object(m) => {
            let mut roots = TrustedRoot::default();
            for (did, key) in m {
                let did = norm(did)?;
                if !roots.dids.contains(&did) {
                    roots.dids.push(did.clone());
                }
                roots.keys.insert(did, key_entry_from_json(key));
            }
            Ok(Some(roots))
        }
        _ => Err(bad(
            "trustedRoot must be a {did: key} map or a list of DIDs",
        )),
    }
}

/// The caller's trusted keys as the reference's `Verifier(trusted_root=...)`
/// reads them: each DID (or bare domain) normalized, each key a Multikey or a
/// JWK. An entry whose name is neither a DID nor a domain refuses the request,
/// so a typo in a configured map never turns into a silent fallback. A key
/// that is not a usable Ed25519 key stays, as no key, and refuses that DID.
fn trusted_key_map(obj: &Map<String, Value>) -> Result<BTreeMap<String, KeyEntry>> {
    let mut out = BTreeMap::new();
    for (did, v) in object_member(obj, "trustedKeys")?.into_iter().flatten() {
        let did = crate::did_web::normalize_root(did)
            .map_err(|_| bad("trustedKeys names an entry that is neither a DID nor a domain"))?;
        // Every value is the DID's only key: a Multikey, a JWK (object or
        // text), or anything else as an unusable key, which refuses the DID
        // instead of falling back to the key a did:key carries.
        out.insert(did, key_entry_from_json(v));
    }
    Ok(out)
}

fn key_map(obj: &Map<String, Value>, name: &str) -> Result<BTreeMap<String, KeyEntry>> {
    Ok(object_member(obj, name)?
        .map(|m| {
            m.iter()
                // A resolver that answered nothing (null) is left out.
                .filter(|(_, v)| !v.is_null())
                .map(|(did, v)| (did.clone(), key_entry_from_json(v)))
                .collect()
        })
        .unwrap_or_default())
}

/// Post-quantum keys by DID. A lookup that answered nothing (null) is left
/// out. Any other answer that is not a Multikey of the suite is an unusable
/// key (an empty one): its proof is still required, and nothing checks it, so
/// what the DID signed is refused.
fn pq_key_map(
    obj: &Map<String, Value>,
    name: &str,
    read: fn(&Value) -> Option<Vec<u8>>,
) -> Result<BTreeMap<String, Vec<u8>>> {
    Ok(object_member(obj, name)?
        .into_iter()
        .flatten()
        .filter(|(_, v)| !v.is_null())
        .map(|(did, v)| (did.clone(), read(v).unwrap_or_default()))
        .collect())
}

/// `documents`: did:web and did:webvh DID documents by DID (null: none).
fn document_map(obj: &Map<String, Value>) -> Result<BTreeMap<String, Value>> {
    let mut out = BTreeMap::new();
    for (did, doc) in object_member(obj, "documents")?.into_iter().flatten() {
        if !has_did_document(did) {
            return Err(bad(
                "documents holds a DID that is not did:web or did:webvh",
            ));
        }
        if !doc.is_null() {
            out.insert(did.clone(), doc.clone());
        }
    }
    Ok(out)
}

/// The members a signing request checks its parent grants with.
pub(crate) const KNOWN_KEY_MEMBERS: [&str; 4] =
    ["documents", "resolvedKeys", "mldsaKeys", "slhdsa128Keys"];

/// Read [`KNOWN_KEY_MEMBERS`], with the meaning they have in a decision
/// request.
pub(crate) fn known_grant_keys(
    obj: &Map<String, Value>,
) -> Result<crate::delegation::KnownGrantKeys> {
    Ok(crate::delegation::KnownGrantKeys {
        ed25519: key_map(obj, "resolvedKeys")?
            .into_iter()
            .map(|(did, entry)| {
                let raw = match entry {
                    KeyEntry::Ed25519(k) => k,
                    KeyEntry::Unusable => Vec::new(),
                };
                (did, raw)
            })
            .collect(),
        mldsa: pq_key_map(obj, "mldsaKeys", mldsa_key_from_json)?,
        slhdsa128: pq_key_map(obj, "slhdsa128Keys", slhdsa128_key_from_json)?,
        documents: document_map(obj)?,
    })
}

/// [`decide`] as one JSON request, for the bindings. The did:webvh logs in
/// the request are checked against `clock` unless it gives `logNow`.
///
/// The request is an object with:
///
/// - `credential`: the credential (an object, or its JSON text);
/// - `now` (required): the verifier's clock; `clockSkewSeconds` (default 30);
/// - `publicKey`: the issuer's key handed over (a Multikey, or a JWK object
///   or text); `mldsaPublicKey`: the issuer's ML-DSA-44 Multikey;
///   `slhdsa128PublicKey`: the issuer's SLH-DSA-SHA2-128s Multikey (giving
///   a post-quantum key requires that suite's proof);
/// - `trustedKeys`, `resolvedKeys`: keys by DID (the caller's trusted keys,
///   and the key resolver's answers; null means "no answer");
///   `mldsaKeys`, `slhdsa128Keys`: post-quantum Multikeys by DID;
/// - `documents`: did:web (or did:webvh) DID documents by DID, as fetched. A
///   DID left out is one whose fetch failed. An answer that is not the DID's
///   own document (`{}` for a did:webvh log that fails its checks) refuses what
///   the DID signed, whatever keys are given, and so does
///   `{"deactivated": true}` for a did:webvh DID that is deactivated;
/// - `didLogs` / `didLogsB64`: did:webvh logs (`did.jsonl`) by DID, as text
///   or base64; `seenVersionIds`: the latest versionId seen before, by DID;
///   `limits`, `logNow`: as for the did:webvh requests;
/// - `trustedRoot`: a DID or domain, a list, or a `{did: key}` map;
/// - `requirePostQuantum`; `requireSuites` (a list of cryptosuite
///   identifiers the credential's proofs must include, from
///   `eddsa-jcs-2022`, `mldsa44-jcs-2024` and `slhdsa128-jcs-2024`; a
///   credential without one of them is refused with
///   [`hybrid::REASON_REQUIRED_SUITE_MISSING`]);
/// - `expectedResource`, `checkStatus` (default
///   true), `statusLists` (URL to the fetched list), `maxDepth`,
///   `maxReplayWindowSeconds` (default 43200), `requireTrustedIssuer`
///   (accept only issuers `trustedKeys` names; with no `trustedRoot`, the
///   `trustedKeys` DIDs are also the chain's trusted roots),
///   `chainRequiredOutsideRoots` (default true: with `trustedRoot` named,
///   a credential without a delegation chain is refused unless a root
///   issued it; false for a host that applies its own chain rule),
///   `credentialRole` ("leaf", the default, or "grant": a grant checked on
///   its own, which may leave `intent.target` out), `revokedList` (the text of
///   the server's own [`crate::revoked_list`]: a credential whose issuer,
///   chain or grants it names is refused, and so is every credential when the
///   text is not such a list).
///
/// Returns `{"valid", "reason", "passport", "replay": {"key", "expiresAt",
/// "singleUse"}, "didLogVersions", "didLogErrors"}`, plus `"limit"` ("size"
/// or "depth") when the reason is `verifier_budget_exceeded`, and `"cause"`
/// ([`Decision::cause`]) and `"revokedEntry"` ([`Decision::revoked_entry`])
/// when there is one, and `"namesNotSent": true` ([`Decision::names_not_sent`])
/// when `callersByName` was left out and matters. Errors on a
/// malformed request and as [`decide`] does.
pub fn decide_json_with_clock(request: &Value, clock: crate::did_webvh::LogClock) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let obj = request
        .as_object()
        .ok_or_else(|| bad("the request must be a JSON object"))?;
    let (input, logs) = read_request(obj, clock, &[])?;
    let decision = decide(&input)?;
    let (versions, errors) = match &logs {
        Some(set) => crate::did_webvh::grant_log_json(&set.outcomes()),
        None => (json!({}), json!({})),
    };
    let mut out = json!({
        "valid": decision.valid,
        "reason": decision.reason,
        "passport": decision.passport,
        "replay": decision.replay.map(|r| json!({
            "key": r.key,
            "expiresAt": r.expires_at,
            "singleUse": r.single_use,
        })),
        "issuerKey": decision
            .issuer_key
            .as_deref()
            .map(multikey::encode_ed25519_public)
            .transpose()?,
        "didLogVersions": versions,
        "didLogErrors": errors,
    });
    // A budget refusal names the limit reached, as the attenuation verdict
    // does ({"code": "verifier_budget_exceeded", "limit": ..}).
    if let Some(key) = &decision.issuer_mldsa_key {
        out["issuerMldsaKey"] = json!(multikey::encode_mldsa_public(key)?);
    }
    if !decision.one_signature.is_empty() {
        out[ONE_SIGNATURE] = json!(decision.one_signature);
    }
    if !decision.mldsa_not_checked.is_empty() {
        out[MLDSA_NOT_CHECKED] = json!(decision.mldsa_not_checked);
    }
    if let Some(limit) = decision.limit {
        out["limit"] = json!(limit);
    }
    if let Some(cause) = decision.cause {
        out["cause"] = json!(cause);
    }
    if let Some(time) = &decision.window_time {
        out["windowTime"] = json!(time);
    }
    if let Some(entry) = &decision.revoked_entry {
        out["revokedEntry"] = json!(entry);
    }
    if decision.names_not_sent {
        out["namesNotSent"] = json!(true);
    }
    Ok(out)
}

/// Read a decision request (see [`decide_json_with_clock`]); `extra` names
/// members another entry point reads itself.
fn read_request(
    obj: &Map<String, Value>,
    clock: crate::did_webvh::LogClock,
    extra: &[&str],
) -> Result<(DecisionInput, Option<crate::did_webvh::LogSet>)> {
    use crate::did_webvh::{base64_decode, is_did_webvh, LogClock, LogSet};

    if let Some(name) = obj
        .keys()
        .find(|k| !REQUEST_MEMBERS.contains(&k.as_str()) && !extra.contains(&k.as_str()))
    {
        return Err(bad(format!(
            "the request holds an unknown member {:?}",
            name.chars().take(40).collect::<String>()
        )));
    }
    refuse_null_tightening(obj)?;
    let credential = match obj.get("credential") {
        Some(Value::String(text)) => credential_from_text(text),
        Some(v) => v.clone(),
        None => return Err(bad("credential is required")),
    };
    let now = obj
        .get("now")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("now must be a protocol time"))?;
    let mut input = DecisionInput::new(credential, now);
    match obj.get("clockSkewSeconds") {
        None => {}
        // A skew written as null is not "the default": the reference refuses it.
        Some(Value::Null) => return Err(bad("clockSkewSeconds must be a whole number of seconds")),
        Some(v) => input.clock_skew_seconds = crate::time::clock_skew_from_json(v)?,
    }
    input.public_key = present(obj, "publicKey").map(key_entry_from_json);
    input.mldsa_public_key = present(obj, "mldsaPublicKey").map(mldsa_key_from_json);
    input.slhdsa128_public_key = present(obj, "slhdsa128PublicKey").map(slhdsa128_key_from_json);
    input.trusted_keys = trusted_key_map(obj)?;
    input.resolved_keys = key_map(obj, "resolvedKeys")?;
    input.mldsa_keys = pq_key_map(obj, "mldsaKeys", mldsa_key_from_json)?;
    input.slhdsa128_keys = pq_key_map(obj, "slhdsa128Keys", slhdsa128_key_from_json)?;
    // A post-quantum key in the retired "z" spelling is refused in plain
    // words, wherever the request holds it.
    input.retired_pq_key = ["mldsaPublicKey", "slhdsa128PublicKey"]
        .iter()
        .filter_map(|name| present(obj, name))
        .chain(
            ["mldsaKeys", "slhdsa128Keys"]
                .iter()
                .filter_map(|name| obj.get(*name).and_then(Value::as_object))
                .flat_map(|m| m.values()),
        )
        .any(is_retired_pq_key);
    input.documents = document_map(obj)?;
    // did:webvh logs: each is verified in full, and its latest state is the
    // DID's document.
    let clock = match present(obj, "logNow") {
        None => clock,
        Some(v) => LogClock::At(parse_protocol_time_ns(
            v.as_str()
                .ok_or_else(|| bad("logNow must be a protocol time"))?,
        )?),
    };
    let mut logs: Option<LogSet> = None;
    let texts = object_member(obj, "didLogs")?;
    let b64s = object_member(obj, "didLogsB64")?;
    if texts.is_some() || b64s.is_some() {
        let mut set = LogSet::new(clock)?;
        if let Some(limits) = present(obj, "limits") {
            set = set.with_limits(crate::did_webvh::Limits::from_json(limits)?);
        }
        let mut given: Vec<(String, Vec<u8>)> = Vec::new();
        for (did, v) in texts.into_iter().flatten() {
            let t = v
                .as_str()
                .ok_or_else(|| bad("didLogs must map DIDs to log text"))?;
            given.push((did.clone(), t.as_bytes().to_vec()));
        }
        for (did, v) in b64s.into_iter().flatten() {
            let t = v
                .as_str()
                .ok_or_else(|| bad("didLogsB64 must map DIDs to base64 logs"))?;
            given.push((did.clone(), base64_decode(t, "a didLogsB64 log")?));
        }
        for (did, log) in given {
            if !is_did_webvh(&did) {
                return Err(bad("didLogs holds a DID that is not a did:webvh DID"));
            }
            if set.contains(&did) || input.documents.contains_key(&did) {
                return Err(bad(
                    "give each DID's log once, in didLogs, didLogsB64 or documents",
                ));
            }
            set = set.with_log(&did, log);
        }
        if let Some(m) = object_member(obj, "seenVersionIds")? {
            for (did, v) in m {
                let seen = v
                    .as_str()
                    .ok_or_else(|| bad("seenVersionIds must map DIDs to versionIds"))?;
                set = set.with_seen_version_id(did, seen)?;
            }
        }
        logs = Some(set);
    }
    if let Some(v) = present(obj, "trustedRoot") {
        input.trusted_root = trusted_root_from_json(v)?;
    }
    input.require_post_quantum = bool_member(obj, "requirePostQuantum", true)?;
    if let Some(v) = present(obj, "requireSuites") {
        input.require_suites = hybrid::required_suites_from_json(v)?;
    }
    input.expected_resource = match present(obj, "expectedResource") {
        None => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(bad("expectedResource must be a string")),
    };
    input.check_status = bool_member(obj, "checkStatus", true)?;
    if let Some(m) = object_member(obj, "statusLists")? {
        input.status_lists = m.clone();
    }
    input.max_depth = match present(obj, "maxDepth") {
        None => None,
        Some(v) => Some(
            v.as_u64()
                .and_then(|d| usize::try_from(d).ok())
                .ok_or_else(|| bad("maxDepth must be a non-negative whole number"))?,
        ),
    };
    if let Some(v) = present(obj, "maxReplayWindowSeconds") {
        input.max_replay_window_seconds = match v {
            Value::Number(n) => n.as_f64().unwrap_or(f64::NAN),
            _ => return Err(bad("max_replay_window must be a number of seconds")),
        };
    }
    // A verifier that requires a trusted issuer accepts only the issuers its
    // trusted keys name; with no trusted roots given, those DIDs are also the
    // chain's trusted starting points (the reference's Verifier object).
    if bool_member(obj, "requireTrustedIssuer", false)? {
        input.allowed_issuers = Some(input.trusted_keys.keys().cloned().collect());
    }
    if present(obj, "trustedRoot").is_none() && !input.trusted_keys.is_empty() {
        input.trusted_root = Some(TrustedRoot {
            dids: input.trusted_keys.keys().cloned().collect(),
            keys: BTreeMap::new(),
        });
    }
    // Named roots require a chain from any other issuer, unless the host
    // applies its own chain rule and says so.
    input.chain_required_outside_roots =
        input.trusted_root.is_some() && bool_member(obj, "chainRequiredOutsideRoots", true)?;
    input.grant_chain_checked_apart = bool_member(obj, "grantChainCheckedApart", false)?;
    if let Some(v) = present(obj, "callersByName") {
        input.callers_by_name = Some(string_list(v, "callersByName")?);
    }
    input.mldsa_may_be_unchecked_under_card =
        bool_member(obj, "mldsaMayBeUncheckedUnderCard", false)?;
    input.credential_role = role_member(obj)?;
    input.revoked = match present(obj, "revokedList") {
        None => None,
        Some(Value::String(text)) => Some(RevokedList::from_text(text)),
        Some(_) => return Err(bad("revokedList must be the text of the list")),
    };

    if let Some(set) = &logs {
        for did in obj
            .get("didLogs")
            .and_then(Value::as_object)
            .into_iter()
            .chain(obj.get("didLogsB64").and_then(Value::as_object))
            .flat_map(|m| m.keys())
        {
            // A log that came and was refused is not one that is missing.
            let document = match set.resolve(did) {
                None => continue,
                Some(Ok(resolution)) => resolution.document,
                Some(Err(problem)) => refused_log_document(&problem),
            };
            input.documents.insert(did.clone(), document);
        }
    }

    // A job card names its owner's ML-DSA key under its Ed25519 proof.
    // With no other key for the owner (none handed over, resolved or in a
    // document) and no requirePostQuantum, that key checks the card's second
    // proof, which is then required, so it cannot be stripped. It is only as
    // strong as the Ed25519 proof over it: a pin or requirePostQuantum is
    // what protects against a forged Ed25519 signature.
    if input.mldsa_public_key.is_none() && !input.require_post_quantum {
        if let Some(owner) = issuer_did(&input.credential).map(String::from) {
            if !input.mldsa_keys.contains_key(&owner) && !input.documents.contains_key(&owner) {
                if let Some(key) = crate::job::root_card_mldsa(&input.credential) {
                    input.mldsa_keys.insert(owner, key);
                }
            }
        }
    }

    Ok((input, logs))
}

/// [`decide_json_with_clock`] with did:webvh logs checked against the system
/// clock.
pub fn decide_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    decide_json_with_clock(request, crate::did_webvh::LogClock::System)
}

/// [`fetch_plan`] as JSON: the request is a decision request (see
/// [`decide_json_with_clock`]) plus `"phase"`: `"documents"` (the default)
/// or `"statusLists"`. Returns `{"refusal", "dids", "statusLists",
/// "truncated"}`, plus `"limit"` when the refusal is
/// `verifier_budget_exceeded`, `"cause"` as in a decision, and `"namedKeys"`
/// (a DID to `{"mldsa"?, "slhdsa128"?}`) when the grants name keys: a host
/// checks that DID's own status list with them before it keeps the list.
pub fn fetch_plan_json_with_clock(
    request: &Value,
    clock: crate::did_webvh::LogClock,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let obj = request
        .as_object()
        .ok_or_else(|| bad("the request must be a JSON object"))?;
    let phase = match present(obj, "phase").map(|v| v.as_str()) {
        None | Some(Some("documents")) => FetchPhase::Documents,
        Some(Some("statusLists")) => FetchPhase::StatusLists,
        _ => return Err(bad("phase must be \"documents\" or \"statusLists\"")),
    };
    let (input, _logs) = read_request(obj, clock, &["phase"])?;
    let plan = fetch_plan(&input, phase)?;
    let mut out = json!({
        "refusal": plan.refusal,
        "dids": plan.dids,
        "statusLists": plan.status_lists,
        "truncated": plan.truncated,
    });
    if plan.refusal.as_deref() == Some(REASON_BUDGET) {
        if let Some(limit) = budget_limit(&input.credential, input.max_depth) {
            out["limit"] = json!(limit);
        }
    }
    if let Some(cause) = plan.cause {
        out["cause"] = json!(cause);
    }
    if let Some(time) = &plan.window_time {
        out["windowTime"] = json!(time);
    }
    if !plan.named_keys.is_empty() {
        out["namedKeys"] = delegatee_keys::named_to_json(&plan.named_keys)?;
    }
    Ok(out)
}

/// [`fetch_plan_json_with_clock`] with did:webvh logs checked against the
/// system clock.
pub fn fetch_plan_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    fetch_plan_json_with_clock(request, crate::did_webvh::LogClock::System)
}

/// [`replay_identity`] as JSON: `{"credential", "now", "clockSkewSeconds"
/// (default 30), "maxReplayWindowSeconds" (default 43200)}` to `{"key",
/// "expiresAt", "singleUse"}`.
pub fn replay_identity_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let obj = request
        .as_object()
        .ok_or_else(|| bad("the request must be a JSON object"))?;
    let credential = obj
        .get("credential")
        .filter(|c| c.is_object())
        .ok_or_else(|| bad("credential must be a JSON object"))?;
    let now = obj
        .get("now")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("now must be a protocol time"))?;
    let skew = match present(obj, "clockSkewSeconds") {
        None => DEFAULT_CLOCK_SKEW_SECONDS,
        Some(v) => crate::time::clock_skew_from_json(v)?,
    };
    let window = match present(obj, "maxReplayWindowSeconds") {
        None => DEFAULT_MAX_REPLAY_WINDOW_SECONDS,
        Some(v) => v
            .as_f64()
            .ok_or_else(|| bad("max_replay_window must be a number of seconds"))?,
    };
    let r = replay_identity(credential, now, skew, window)?;
    Ok(json!({"key": r.key, "expiresAt": r.expires_at, "singleUse": r.single_use}))
}

/// A credential's shape, dates and proof fields, with no signature checked:
/// `{"credential", "now", "clockSkewSeconds" (default 30),
/// "expectedResource", "credentialRole" ("leaf" or "grant")}` to
/// `{"problem"}` (null when nothing is wrong). This
/// never says who made the credential; it is for rejecting junk early or
/// showing a credential, never for trusting one.
pub fn structure_only_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let obj = request
        .as_object()
        .ok_or_else(|| bad("the request must be a JSON object"))?;
    let credential = match obj.get("credential") {
        Some(Value::String(text)) => credential_from_text(text),
        Some(v) => v.clone(),
        None => return Err(bad("credential is required")),
    };
    let now = obj
        .get("now")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("now must be a protocol time"))?;
    let now = parse_protocol_time_ns(now)?.div_euclid(1000) * 1000;
    let skew = match obj.get("clockSkewSeconds") {
        None => DEFAULT_CLOCK_SKEW_SECONDS,
        Some(v) => crate::time::clock_skew_from_json(v)?,
    };
    let skew = check_clock_skew(skew)?;
    let expected = match present(obj, "expectedResource") {
        None => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => return Err(bad("expectedResource must be a string")),
    };
    if !credential.is_object() {
        return Ok(json!({"problem": "the credential is not a JSON object"}));
    }
    if let Some(problem) = structure_problem_as(&credential, now, skew, expected, role_member(obj)?)
    {
        return Ok(json!({ "problem": problem }));
    }
    let issuer = issuer_did(&credential).unwrap_or_default().to_string();
    Ok(match read_proofs(&credential, &issuer, now, skew) {
        Ok(_) => json!({ "problem": null }),
        Err(problem) => json!({ "problem": problem }),
    })
}

/// Only the embedded delegation chain of a credential, as the reference's
/// `verify_delegation_chain` checks it. The request is a decision request
/// (see [`decide_json_with_clock`]); the keys, documents, ML-DSA-44 keys,
/// trusted roots, `requirePostQuantum` and `maxDepth` are read, and
/// `linksOnly: true` runs only the checks that need no key, and
/// `throughLink: n` checks only the links before index n (for a host that
/// looks grant issuers' keys up one at a time). The answer is
/// `{"reason"}`, null when the chain is valid or absent (plus `"limit"`,
/// "size" or "depth", when the reason is `verifier_budget_exceeded`, and
/// `"cause"` as in a decision). With no trusted
/// roots a chain is "untrusted_principal". The credential's own signature,
/// window and status are not checked.
pub fn delegation_chain_json_with_clock(
    request: &Value,
    clock: crate::did_webvh::LogClock,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let obj = request
        .as_object()
        .ok_or_else(|| bad("the request must be a JSON object"))?;
    let (input, _logs) = read_request(obj, clock, &["linksOnly", "throughLink"])?;
    let input = at_microseconds(&input)?;
    let cred = &input.credential;
    if !cred.is_object() {
        return Ok(json!({ "reason": grant_chain::REASON_MALFORMED }));
    }
    let links_only = bool_member(obj, "linksOnly", false)?;
    let through_link = match present(obj, "throughLink") {
        None => None,
        Some(v) => Some(
            v.as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .ok_or_else(|| bad("throughLink must be a non-negative whole number"))?,
        ),
    };
    let grant_keys: BTreeMap<String, Vec<u8>> = effective_keys(&input)
        .into_iter()
        .map(|(did, entry)| {
            let raw = match entry {
                KeyEntry::Ed25519(k) => k,
                // Present but unusable: the only key for the DID, and no key.
                KeyEntry::Unusable => Vec::new(),
            };
            (did, raw)
        })
        .collect();
    let documents: BTreeMap<String, Value> = input
        .documents
        .iter()
        .filter(|(did, _)| has_did_document(did))
        .map(|(d, v)| (d.clone(), v.clone()))
        .collect();
    let roots: Vec<String> = input
        .trusted_root
        .as_ref()
        .map(|r| r.dids.clone())
        .unwrap_or_default();
    let opts = ChainOptions {
        // No roots named trusts nobody: the chain's start is not trusted.
        trusted_root: Some(&roots),
        grant_keys: Some(&grant_keys),
        mldsa_keys: Some(&input.mldsa_keys),
        slhdsa_keys: Some(&input.slhdsa128_keys),
        grant_documents: Some(&documents),
        require_pq: input.require_post_quantum,
        require_suites: &input.require_suites,
        max_depth: input.max_depth,
        through_link,
        mldsa_may_be_unchecked: may_leave_mldsa_unchecked(&input),
        ..Default::default()
    };
    // `linksOnly`: only the checks that need no key, so a host asks for no
    // key and fetches nothing for a chain these refuse.
    let mut walk = ChainWalk::default();
    let reason = if links_only {
        crate::delegation::chain_links_problem(cred, &input.now, input.clock_skew_seconds, &opts)
    } else {
        crate::delegation::walk_delegation_chain(
            cred,
            &input.now,
            input.clock_skew_seconds,
            &opts,
            &mut walk,
        )
    };
    let mut out = json!({ "reason": reason });
    if let Some(cause) = walk.cause {
        out["cause"] = json!(cause);
    }
    if let Some(limit) = crate::delegation::budget_limit(cred, reason.as_deref(), &opts) {
        out["limit"] = json!(limit);
    }
    Ok(out)
}

/// A trusted root as a DID (`{"root"}` to `{"did"}`): a full DID as it is,
/// a bare domain as its did:web. Errors with the reference's refusal when it
/// is neither.
pub fn normalize_root_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let root = request
        .get("root")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("a trusted root is a DID or a domain name"))?;
    Ok(json!({ "did": crate::did_web::normalize_root(root)? }))
}

// What the no_std depth guard checks in the JSON these types carry.
crate::nesting::nested_fields!(DecisionInput; credential, documents, status_lists);
crate::nesting::nested_fields!(Proofs; eddsa, mldsa, slhdsa);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_passport_with_the_old_issuer_name_is_caught() {
        let p = |v: Value| has_old_issuer(Some(&v));
        assert!(p(json!({"iss": "did:web:a.example"})));
        assert!(p(
            json!({"iss": "did:web:a.example", "issuer": "did:web:a.example"})
        ));
        assert!(p(json!({"iss": null})));
        assert!(!p(json!({"issuer": "did:web:a.example"})));
        assert!(!p(json!({})));
        assert!(!p(Value::Null));
        assert!(!has_old_issuer(None));
        assert_eq!(RENAMED_ISSUER, "iss was renamed: use issuer");
    }

    #[test]
    fn a_window_time_is_utc_with_z() {
        let at = |t: &str| protocol_time_ns_to_iso(parse_protocol_time_ns(t).unwrap());
        assert_eq!(at("2026-05-01T12:04:00Z"), "2026-05-01T12:04:00Z");
        assert_eq!(at("2026-05-01T12:04:00.500Z"), "2026-05-01T12:04:00.5Z");
        assert_eq!(
            at("2026-05-01T12:04:00.000001Z"),
            "2026-05-01T12:04:00.000001Z"
        );
        assert_eq!(at("2026-05-01T14:04:00+02:00"), "2026-05-01T12:04:00Z");
    }

    #[test]
    fn showable_dids() {
        assert!(showable_did("did:web:example.com"));
        assert!(showable_did("did:key:z6Mk"));
        assert!(!showable_did("did:Web:example.com"));
        assert!(!showable_did("did:web:"));
        assert!(!showable_did("did:web:a b"));
        assert!(!showable_did(&format!("did:web:{}", "a".repeat(201))));
        assert!(showable_did(&format!("did:{}:x", "a".repeat(51))));
        // Any plain DID is named, however long its method. A reason past the
        // lookup limit has no code; the refusal stands.
        let long = format!("did:{}:x", "a".repeat(9000));
        assert!(showable_did(&long));
        let named = untrusted_root_reason(Some(&long), true);
        assert!(named.contains(&long));
        assert_eq!(crate::help::code_for(&named, None), None);
        let fits = format!("did:{}:x", "a".repeat(4000));
        assert!(untrusted_root_reason(Some(&fits), false).contains(&fits));
        assert_eq!(
            untrusted_root_reason(Some("did:web:root.example"), true),
            "the chain's starting point is not trusted: run `vouch trust did:web:root.example` \
             (it is not one of the trusted roots)"
        );
        assert_eq!(
            untrusted_root_reason(Some("did:web:a b"), false),
            REASON_UNTRUSTED_START
        );
    }

    #[test]
    fn group_order_matches_the_curve() {
        // S = L - 1 is accepted, S = L refused; R is the base point's
        // encoding (y = 4/5), a canonical point of large order.
        let mut sig = [0u8; 64];
        let base = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]).verifying_key();
        sig[..32].copy_from_slice(base.as_bytes());
        sig[32..].copy_from_slice(&GROUP_ORDER_LE);
        assert!(!strict_signature(&sig));
        sig[32] -= 1;
        assert!(strict_signature(&sig));
    }

    #[test]
    fn bad_requests_are_errors() {
        let cred = json!({});
        let mut input = DecisionInput::new(cred, "2026-01-01T00:00:00Z");
        input.max_replay_window_seconds = 0.0;
        assert!(decide(&input).is_err());
        input.max_replay_window_seconds = 10.0;
        input.clock_skew_seconds = 121;
        assert!(decide(&input).is_err());
        let not_object = DecisionInput::new(json!([1]), "2026-01-01T00:00:00Z");
        assert_eq!(
            decide(&not_object).unwrap().reason.as_deref(),
            Some("the credential is not a JSON object")
        );
    }

    #[test]
    fn jwk_x_padding_matches_the_reference() {
        // A 43-character x takes no padding or exactly one "="; any other
        // count of trailing "=" signs is refused, as the reference does.
        let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]).verifying_key();
        let body = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            key.as_bytes(),
        );
        assert_eq!(body.len(), 43);
        let entry =
            |x: String| key_entry_from_json(&json!({"kty": "OKP", "crv": "Ed25519", "x": x}));
        for (pad, usable) in [(0, true), (1, true), (2, false), (3, false), (4, false)] {
            let got = entry(format!("{body}{}", "=".repeat(pad)));
            assert_eq!(
                matches!(got, KeyEntry::Ed25519(_)),
                usable,
                "{pad} padding signs"
            );
        }
        assert!(matches!(entry(format!("={body}")), KeyEntry::Unusable));
        assert!(matches!(
            entry(format!("{}={}", &body[..20], &body[20..])),
            KeyEntry::Unusable
        ));
    }
}
