//! The engagement grant record (design record 3.1 to 3.6, 3.9): the grant
//! and its engagement body as typed values, the loose `buildGrant` request,
//! the canonical form and the builder's report, the validator, the
//! engagement digest, and signing and proof checks.
//!
//! - [`build_grant`] reads a request and returns the one canonical unsigned
//!   grant and a report of everything it changed. A request is grant-shaped
//!   (round 7 W16): the grant's own members in loose form, plus
//!   `timesAreUtc` at the top and `targets.services`. It may carry
//!   `@context`, `type` and `credentialSubject.engagementProfile` when each
//!   equals what the builder writes, and `proof`, `dataVersions` and
//!   `window.offsets`, which the builder drops, recomputes and reports. So a
//!   signed grant given as a request builds to itself.
//! - [`validate_grant`] runs the same readers and also refuses any value a
//!   builder would change (`not_canonical`). Every builder runs it on its own
//!   output (X23).
//! - [`engagement_digest`] is `revoked_list::content_digest` over the
//!   validated grant: proof removed, JCS, SHA-256, multihash, base64url.
//! - [`prepare_signing`], [`sign_grant`] and [`check_grant_proofs`] use the
//!   core's Data Integrity code.
//!
//! Every refusal names a stable code, an RFC 6901 path from the root of the
//! document given (a request pointer from a builder, a grant pointer from the
//! validator), plain-English detail, and the document's `id` when it is a
//! valid grant id.
//!
//! Sub-grants, chains, the decision and the RoE mapper (3.7, 3.8, 3.10) and
//! the language bindings (section 9) are later layers.

#[allow(unused_imports)]
use crate::prelude::*;

use core::fmt;

use serde_json::{json, Value};

mod body;
pub mod entries;
mod envelope;
mod proofs;
mod read;
mod report;
mod targets;

#[cfg(test)]
mod props;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub use body::{
    Authorization, AutonomyLevel, Contact, DataVersions, DelegationMatrix, EngagementBody,
    EngagementModel, Escalation, Grant, RateLimits, StopConditions, TimeoutBehavior, RISK_LEVELS,
};
pub use entries::{Actions, Classes, Entry, EntryKind, EntryTarget, Level};
pub use envelope::{check_did, is_canonical_did, CheckedDid, StatusEntry};
pub use proofs::{IssuerKeys, SignOptions};
pub use report::{CategoryLine, Note, Report, SE009_GROUPS};
pub use targets::Targets;

use crate::engagement::names;

/// The profile this core reads and writes.
pub const PROFILE: &str = "vouch-engagement-grant/1";

/// A grant's `@context`, in order.
pub const CONTEXTS: [&str; 3] = [
    "https://www.w3.org/ns/credentials/v2",
    "https://vouch-protocol.com/contexts/v1",
    "https://vouch-protocol.com/contexts/engagement/v1",
];

/// A grant's `type`, in order.
pub const TYPES: [&str; 2] = ["VerifiableCredential", "VouchEngagementGrant"];

/// The most bytes in a grant's JCS form, and in any request or record text
/// (3.9).
pub const MAX_RECORD_BYTES: usize = 1 << 20;

/// The most entries in `targets.assets`, `hardDeny` and
/// `assetCriticality.assets`, after canonicalization (3.9).
pub const MAX_ENTRIES: usize = 4096;

/// The most tokens in each token list (3.9).
pub const MAX_TOKENS: usize = 256;

/// The most entries in `escalation.contacts` and `authorization.approvers`
/// (3.9).
pub const MAX_CONTACTS: usize = 64;

/// The codes the grant record returns that the value and time rules do not
/// already define (design record section 4), the report's note codes, and
/// its rewrite kinds.
pub mod codes {
    pub use crate::engagement::names::codes::{
        DUPLICATE_ENTRY, LIST_TOO_LONG, MISSING_MEMBER, NOTE_METADATA_IN_SELECTOR,
        NOTE_SHARED_ADDRESS_DENY, NOTE_SPECIAL_RANGE_ACKNOWLEDGED, NOTE_THIRD_PARTY_SELECTOR,
        NOT_CANONICAL, REWRITE_DROPPED_REDUNDANT, REWRITE_LOWERED, REWRITE_MAX_DEPTH_CAPPED,
        REWRITE_MERGED, REWRITE_SERVICES_REDUCED, REWRITE_SPLIT_BY_SERVICES, REWRITE_WIDENED_DENY,
        UNKNOWN_MEMBER, WRONG_TYPE,
    };

    // Parsing and shape.
    pub const JSON_INVALID: &str = "json_invalid";
    pub const NOT_AN_OBJECT: &str = "not_an_object";
    pub const DUPLICATE_MEMBER: &str = "duplicate_member";
    pub const TOO_LARGE: &str = "too_large";
    pub const TOO_DEEP: &str = "too_deep";
    // Envelope.
    pub const MISSING_CONTEXT: &str = "missing_context";
    pub const CONTEXT_INVALID: &str = "context_invalid";
    pub const MISSING_TYPE: &str = "missing_type";
    pub const TYPE_INVALID: &str = "type_invalid";
    pub const MISSING_ID: &str = "missing_id";
    pub const ID_INVALID: &str = "id_invalid";
    pub const MISSING_ISSUER: &str = "missing_issuer";
    pub const DID_INVALID: &str = "did_invalid";
    pub const MISSING_VALID_FROM: &str = "missing_valid_from";
    pub const MISSING_VALID_UNTIL: &str = "missing_valid_until";
    pub const MISSING_CREDENTIAL_SUBJECT: &str = "missing_credential_subject";
    pub const MISSING_OPERATOR: &str = "missing_operator";
    pub const GRANT_TO_SELF: &str = "grant_to_self";
    pub const MISSING_ENGAGEMENT_PROFILE: &str = "missing_engagement_profile";
    pub const PROFILE_UNSUPPORTED: &str = "profile_unsupported";
    pub const MISSING_ENGAGEMENT: &str = "missing_engagement";
    // Required fields.
    pub const MISSING_ENGAGEMENT_ID: &str = "missing_engagement_id";
    pub const MISSING_ROE_VERSION: &str = "missing_roe_version";
    pub const MISSING_ENGAGEMENT_MODEL: &str = "missing_engagement_model";
    pub const MISSING_DATA_VERSIONS: &str = "missing_data_versions";
    pub const MISSING_AUTHORIZATION: &str = "missing_authorization";
    pub const MISSING_CUSTOMER: &str = "missing_customer";
    pub const MISSING_APPROVAL_REFERENCE: &str = "missing_approval_reference";
    pub const MISSING_DELEGATION_MATRIX_MEMBER: &str = "missing_delegation_matrix_member";
    pub const MISSING_WINDOW: &str = "missing_window";
    pub const MISSING_TARGETS: &str = "missing_targets";
    pub const MISSING_TARGET_ASSETS: &str = "missing_target_assets";
    pub const MISSING_HARD_DENY: &str = "missing_hard_deny";
    pub const MISSING_HARD_DENY_CATEGORIES: &str = "missing_hard_deny_categories";
    pub const MISSING_DENY_CATEGORY: &str = "missing_deny_category";
    pub const MISSING_ASSET_CRITICALITY: &str = "missing_asset_criticality";
    pub const MISSING_DEFAULT_CRITICALITY: &str = "missing_default_criticality";
    pub const MISSING_ACTIONS: &str = "missing_actions";
    pub const MISSING_ALLOWED_ACTIONS: &str = "missing_allowed_actions";
    pub const MISSING_PROHIBITED_ACTIONS: &str = "missing_prohibited_actions";
    pub const MISSING_ACTION_CLASSES: &str = "missing_action_classes";
    pub const MISSING_AUTONOMY_LEVEL: &str = "missing_autonomy_level";
    pub const MISSING_RATE_LIMITS: &str = "missing_rate_limits";
    pub const MISSING_PER_TARGET_RPS: &str = "missing_per_target_rps";
    pub const MISSING_GLOBAL_RPS: &str = "missing_global_rps";
    pub const MISSING_ESCALATION: &str = "missing_escalation";
    pub const MISSING_ESCALATION_CONTACTS: &str = "missing_escalation_contacts";
    pub const MISSING_TIMEOUT_BEHAVIOR: &str = "missing_timeout_behavior";
    pub const MISSING_STATUS_MAX_AGE: &str = "missing_status_max_age";
    // Values.
    pub const TEXT_INVALID: &str = "text_invalid";
    pub const TOKEN_INVALID: &str = "token_invalid";
    pub const DIGEST_INVALID: &str = "digest_invalid";
    pub const CRITICALITY_UNKNOWN: &str = "criticality_unknown";
    pub const DEFAULT_BELOW_PRODUCTION: &str = "default_below_production";
    pub const AUTONOMY_LEVEL_UNKNOWN: &str = "autonomy_level_unknown";
    pub const ACTION_LISTED_TWICE: &str = "action_listed_twice";
    pub const ACTION_CLASS_MISSING: &str = "action_class_missing";
    pub const ACTION_CLASS_LISTED_TWICE: &str = "action_class_listed_twice";
    pub const ENGAGEMENT_MODEL_UNKNOWN: &str = "engagement_model_unknown";
    pub const CONTACT_ROLE_UNKNOWN: &str = "contact_role_unknown";
    pub const TIMEOUT_VALUE_UNKNOWN: &str = "timeout_value_unknown";
    pub const DENY_CATEGORY_UNKNOWN: &str = "deny_category_unknown";
    pub const DENY_CATEGORY_VALUE_UNKNOWN: &str = "deny_category_value_unknown";
    pub const DENY_CATEGORY_MISMATCH: &str = "deny_category_mismatch";
    pub const ENTRY_ADDRESSES_INVALID: &str = "entry_addresses_invalid";
    pub const CREDENTIAL_STATUS_INVALID: &str = "credential_status_invalid";
    pub const EQUAL_ENTRIES_OVERLAP: &str = "equal_entries_overlap";
    pub const ACTION_CLASS_TOKEN_UNKNOWN: &str = "action_class_token_unknown";
    // Builders only.
    pub const ALLOW_INSIDE_DENY: &str = "allow_inside_deny";
    // The RoE mapping codes a grant member shares.
    pub const ROE_WAIVER_INVALID: &str = "roe_waiver_invalid";
    pub const MISSING_WILDCARD_POLICY: &str = "missing_wildcard_policy";
    // Proofs.
    pub const PROOF_MISSING: &str = "proof_missing";
    pub const PROOF_PURPOSE_INVALID: &str = "proof_purpose_invalid";
    pub const PROOF_METHOD_NOT_ISSUER: &str = "proof_method_not_issuer";
    pub const PROOF_CREATED_MISSING: &str = "proof_created_missing";
    pub const PROOF_CREATED_IN_FUTURE: &str = "proof_created_in_future";
    pub const PROOF_EXPIRES_NOT_ALLOWED: &str = "proof_expires_not_allowed";
    pub const SUITE_REFUSED: &str = "suite_refused";
    pub const SUITE_REQUIRED_MISSING: &str = "suite_required_missing";
    pub const PROOF_INVALID: &str = "proof_invalid";
    pub const KEY_UNAVAILABLE: &str = "key_unavailable";
    pub const KEY_MISMATCH: &str = "key_mismatch";
    // Trust inputs.
    pub const TRUST_INPUT_INVALID: &str = "trust_input_invalid";

    /// Every refusal code above.
    pub const ALL: &[&str] = &[
        JSON_INVALID,
        NOT_AN_OBJECT,
        DUPLICATE_MEMBER,
        TOO_LARGE,
        TOO_DEEP,
        MISSING_CONTEXT,
        CONTEXT_INVALID,
        MISSING_TYPE,
        TYPE_INVALID,
        MISSING_ID,
        ID_INVALID,
        MISSING_ISSUER,
        DID_INVALID,
        MISSING_VALID_FROM,
        MISSING_VALID_UNTIL,
        MISSING_CREDENTIAL_SUBJECT,
        MISSING_OPERATOR,
        GRANT_TO_SELF,
        MISSING_ENGAGEMENT_PROFILE,
        PROFILE_UNSUPPORTED,
        MISSING_ENGAGEMENT,
        MISSING_ENGAGEMENT_ID,
        MISSING_ROE_VERSION,
        MISSING_ENGAGEMENT_MODEL,
        MISSING_DATA_VERSIONS,
        MISSING_AUTHORIZATION,
        MISSING_CUSTOMER,
        MISSING_APPROVAL_REFERENCE,
        MISSING_DELEGATION_MATRIX_MEMBER,
        MISSING_WINDOW,
        MISSING_TARGETS,
        MISSING_TARGET_ASSETS,
        MISSING_HARD_DENY,
        MISSING_HARD_DENY_CATEGORIES,
        MISSING_DENY_CATEGORY,
        MISSING_ASSET_CRITICALITY,
        MISSING_DEFAULT_CRITICALITY,
        MISSING_ACTIONS,
        MISSING_ALLOWED_ACTIONS,
        MISSING_PROHIBITED_ACTIONS,
        MISSING_ACTION_CLASSES,
        MISSING_AUTONOMY_LEVEL,
        MISSING_RATE_LIMITS,
        MISSING_PER_TARGET_RPS,
        MISSING_GLOBAL_RPS,
        MISSING_ESCALATION,
        MISSING_ESCALATION_CONTACTS,
        MISSING_TIMEOUT_BEHAVIOR,
        MISSING_STATUS_MAX_AGE,
        TEXT_INVALID,
        TOKEN_INVALID,
        DIGEST_INVALID,
        CRITICALITY_UNKNOWN,
        DEFAULT_BELOW_PRODUCTION,
        AUTONOMY_LEVEL_UNKNOWN,
        ACTION_LISTED_TWICE,
        ACTION_CLASS_MISSING,
        ACTION_CLASS_LISTED_TWICE,
        ENGAGEMENT_MODEL_UNKNOWN,
        CONTACT_ROLE_UNKNOWN,
        TIMEOUT_VALUE_UNKNOWN,
        DENY_CATEGORY_UNKNOWN,
        DENY_CATEGORY_VALUE_UNKNOWN,
        DENY_CATEGORY_MISMATCH,
        ENTRY_ADDRESSES_INVALID,
        CREDENTIAL_STATUS_INVALID,
        EQUAL_ENTRIES_OVERLAP,
        ACTION_CLASS_TOKEN_UNKNOWN,
        ALLOW_INSIDE_DENY,
        ROE_WAIVER_INVALID,
        MISSING_WILDCARD_POLICY,
        PROOF_MISSING,
        PROOF_PURPOSE_INVALID,
        PROOF_METHOD_NOT_ISSUER,
        PROOF_CREATED_MISSING,
        PROOF_CREATED_IN_FUTURE,
        PROOF_EXPIRES_NOT_ALLOWED,
        SUITE_REFUSED,
        SUITE_REQUIRED_MISSING,
        PROOF_INVALID,
        KEY_UNAVAILABLE,
        KEY_MISMATCH,
        TRUST_INPUT_INVALID,
    ];

    // Report notes (never refusals).
    pub const NOTE_ISSUER_HOST_IN_SCOPE: &str = "issuer_host_in_scope";
    pub const NOTE_ADDRESSES_UNKNOWN: &str = "addresses_unknown";
    pub const NOTE_CRITICALITY_NEVER_EFFECTIVE: &str = "criticality_never_effective";
    pub const NOTE_ROOT_NEEDS_NEW_VERSION: &str = "root_needs_new_version";
    /// Allow prefixes and allow domain selectors without
    /// `requireAddressMatch` (round 9 R9-12).
    pub const NOTE_NAMES_WITHOUT_ADDRESS_MATCH: &str = "names_without_address_match";

    /// Every note code the report can carry.
    pub const NOTE_CODES: &[&str] = &[
        NOTE_SPECIAL_RANGE_ACKNOWLEDGED,
        NOTE_METADATA_IN_SELECTOR,
        NOTE_ISSUER_HOST_IN_SCOPE,
        NOTE_THIRD_PARTY_SELECTOR,
        NOTE_SHARED_ADDRESS_DENY,
        NOTE_ADDRESSES_UNKNOWN,
        NOTE_CRITICALITY_NEVER_EFFECTIVE,
        NOTE_ROOT_NEEDS_NEW_VERSION,
        NOTE_NAMES_WITHOUT_ADDRESS_MATCH,
    ];

    // Rewrite kinds the value and time rules do not define.
    pub const REWRITE_ABSORBED: &str = "absorbed";
    pub const REWRITE_DROPPED_DUPLICATE: &str = "dropped_duplicate";
    pub const REWRITE_DROPPED_EMPTY: &str = "dropped_empty";
    pub const REWRITE_MERGED_DUPLICATE_CONTACT: &str = "merged_duplicate_contact";
    pub const REWRITE_CONVERTED_TO_UTC: &str = "converted_to_utc";
    pub const REWRITE_ZONE_RENAMED: &str = "zone_renamed";

    /// Every rewrite kind of 3.4.
    pub const REWRITE_KINDS: &[&str] = &[
        REWRITE_MERGED,
        REWRITE_ABSORBED,
        REWRITE_SPLIT_BY_SERVICES,
        REWRITE_SERVICES_REDUCED,
        REWRITE_DROPPED_REDUNDANT,
        REWRITE_DROPPED_DUPLICATE,
        REWRITE_DROPPED_EMPTY,
        REWRITE_LOWERED,
        REWRITE_CONVERTED_TO_UTC,
        REWRITE_ZONE_RENAMED,
        REWRITE_WIDENED_DENY,
        REWRITE_MERGED_DUPLICATE_CONTACT,
        REWRITE_MAX_DEPTH_CAPPED,
    ];
}

/// A refused grant, request or proof (section 4): the stable `code`, an RFC
/// 6901 `path` from the document's root, a `detail` that says what to fix,
/// and the document's `id` when it is a valid grant id (read before any
/// other check).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantRefusal {
    pub code: &'static str,
    pub path: String,
    pub detail: String,
    pub document_id: Option<String>,
}

impl GrantRefusal {
    fn of(r: names::Refusal, document_id: Option<String>) -> GrantRefusal {
        GrantRefusal {
            code: r.code,
            path: r.path,
            detail: r.detail,
            document_id,
        }
    }

    /// `{"code", "path", "detail"}`, plus `documentId` when known.
    pub fn to_json(&self) -> Value {
        let mut v = json!({"code": self.code, "path": self.path, "detail": self.detail});
        if let (Some(id), Some(m)) = (&self.document_id, v.as_object_mut()) {
            m.insert("documentId".into(), json!(id));
        }
        v
    }
}

impl fmt::Display for GrantRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.path.is_empty() {
            write!(f, "{}: {}", self.code, self.detail)
        } else {
            write!(f, "{} at {}: {}", self.code, self.path, self.detail)
        }
    }
}

impl core::error::Error for GrantRefusal {}

/// What [`build_grant`] returns: the canonical unsigned grant and the
/// report.
#[derive(Clone, Debug)]
pub struct Built {
    pub grant: Value,
    pub report: Report,
}

impl Built {
    /// `{"grant", "report"}`.
    pub fn to_json(&self) -> Value {
        json!({"grant": self.grant, "report": self.report.to_json()})
    }
}

/// A grant that passed [`validate_grant`], typed, with its engagement
/// digest (3.5).
#[derive(Clone, Debug)]
pub struct ValidatedGrant {
    pub grant: Grant,
    pub engagement_digest: String,
}

/// The data versions this core writes into a grant (3.11).
pub fn data_versions() -> Value {
    DataVersions::current().to_json()
}

/// The document's `id`, when it is a valid grant id (section 4).
fn document_id(record: &Value) -> Option<String> {
    record
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| envelope::is_grant_id(s))
        .map(String::from)
}

#[cfg_attr(feature = "std", allow(dead_code))]
pub(crate) fn too_deep_refusal() -> names::Refusal {
    names::Refusal::new(codes::TOO_DEEP, crate::nesting::TOO_DEEP)
}

fn with_id<T>(r: Result<T, names::Refusal>, record: &Value) -> Result<T, GrantRefusal> {
    r.map_err(|e| GrantRefusal::of(e, document_id(record)))
}

fn grant_size(grant: &Value) -> Result<(), names::Refusal> {
    let bytes = crate::jcs::canonicalize(grant);
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(read::refuse(
            codes::TOO_LARGE,
            "",
            format!(
                "the grant's JCS form is {} bytes; a grant is at most {MAX_RECORD_BYTES} bytes \
                 (1 MiB)",
                bytes.len()
            ),
        ));
    }
    Ok(())
}

fn build_value(request: &Value) -> Result<Built, names::Refusal> {
    read::depth(request)?;
    let (grant, report) = body::build(request)?;
    grant_size(&grant)?;
    // X23: a builder never returns a grant the validator refuses.
    body::validate(&grant)?;
    Ok(Built { grant, report })
}

fn validate_value(grant: &Value) -> Result<ValidatedGrant, names::Refusal> {
    read::depth(grant)?;
    grant_size(grant)?;
    let typed = body::validate(grant)?;
    let engagement_digest = crate::revoked_list::content_digest(grant)
        .map_err(|e| read::refuse(codes::JSON_INVALID, "", format!("{e}")))?;
    Ok(ValidatedGrant {
        grant: typed,
        engagement_digest,
    })
}

/// Build the canonical grant from a `buildGrant` request (3.4), and report
/// every change. Pointers in a refusal and in the report's `inputPaths` start
/// at the request's root.
pub fn build_grant(request: &Value) -> Result<Built, GrantRefusal> {
    crate::nesting::deep_guard!(Err(GrantRefusal::of(too_deep_refusal(), None)); request);
    with_id(build_value(request), request)
}

/// [`build_grant`] from request text: at most 1 MiB, no member named twice,
/// no whole number outside 64 bits, no fraction, exponent or `-0` in an
/// integer member (3.9).
pub fn build_grant_text(text: &str) -> Result<Built, GrantRefusal> {
    let request = read::record_text(text).map_err(|e| GrantRefusal::of(e, None))?;
    with_id(build_value(&request), &request)
}

/// Validate a grant (3.4): every member's rule, and every value equal to
/// its canonical form (`not_canonical`). A proof, when present, is read
/// only for its shape; [`check_grant_proofs`] checks it.
pub fn validate_grant(grant: &Value) -> Result<ValidatedGrant, GrantRefusal> {
    crate::nesting::deep_guard!(Err(GrantRefusal::of(too_deep_refusal(), None)); grant);
    with_id(validate_value(grant), grant)
}

/// [`validate_grant`] from grant text (3.9).
pub fn validate_grant_text(text: &str) -> Result<ValidatedGrant, GrantRefusal> {
    let grant = read::record_text(text).map_err(|e| GrantRefusal::of(e, None))?;
    with_id(validate_value(&grant), &grant)
}

/// The engagement digest of a grant that validates (3.5): `"u"` and
/// base64url of `0x12 0x20` and SHA-256 of the JCS bytes of the grant
/// without its proof.
pub fn engagement_digest(grant: &Value) -> Result<String, GrantRefusal> {
    validate_grant(grant).map(|v| v.engagement_digest)
}

/// Validate a grant and check its proofs (3.6) with the issuer's pinned
/// keys, at `now_ns` (nanoseconds since 1970) with a verification skew of
/// `skew_seconds` (0 to 120).
pub fn verify_grant(
    grant: &Value,
    keys: &IssuerKeys<'_>,
    now_ns: i128,
    skew_seconds: i64,
) -> Result<ValidatedGrant, GrantRefusal> {
    crate::nesting::deep_guard!(Err(GrantRefusal::of(too_deep_refusal(), None)); grant);
    let v = with_id(validate_value(grant), grant)?;
    with_id(
        proofs::check_grant_proofs(grant, keys, now_ns, skew_seconds),
        grant,
    )?;
    Ok(v)
}

/// Check a grant's proofs only (3.6); see [`verify_grant`].
pub fn check_grant_proofs(
    grant: &Value,
    keys: &IssuerKeys<'_>,
    now_ns: i128,
    skew_seconds: i64,
) -> Result<(), GrantRefusal> {
    crate::nesting::deep_guard!(Err(GrantRefusal::of(too_deep_refusal(), None)); grant);
    with_id(
        read::depth(grant)
            .and_then(|()| proofs::check_grant_proofs(grant, keys, now_ns, skew_seconds)),
        grant,
    )
}

/// The signing input of a grant's `eddsa-jcs-2022` proof for a signer whose
/// key lives elsewhere (3.6): `{"grant", "proof", "signingInput"}`. The
/// grant must validate; any proof it carries is replaced.
pub fn prepare_signing(
    grant: &Value,
    verification_method: &str,
    created: &str,
) -> Result<Value, GrantRefusal> {
    crate::nesting::deep_guard!(Err(GrantRefusal::of(too_deep_refusal(), None)); grant);
    with_id(
        read::depth(grant)
            .and_then(|()| proofs::prepare_signing(grant, verification_method, created)),
        grant,
    )
}

/// Sign a grant that validates (3.6): one `eddsa-jcs-2022` proof, or a proof
/// set when the options carry post-quantum keys. The seed is wiped before
/// this returns.
pub fn sign_grant(
    grant: &Value,
    seed: &mut [u8; 32],
    opts: &SignOptions<'_>,
) -> Result<Value, GrantRefusal> {
    use zeroize::Zeroize;
    crate::nesting::deep_guard!(Err({ seed.zeroize(); GrantRefusal::of(too_deep_refusal(), None) }); grant);
    if let Err(e) = read::depth(grant) {
        seed.zeroize();
        return Err(GrantRefusal::of(e, document_id(grant)));
    }
    with_id(proofs::sign_grant(grant, seed, opts), grant)
}
