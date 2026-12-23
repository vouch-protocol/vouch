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
//! - [`prepare_signing`] and [`sign_grant`] use the core's Data Integrity
//!   code, and so does the crate's own proof check, `check_grant_proofs`.
//!   There is no public single-grant `verify_grant` (section 9): a grant's
//!   proofs are checked as part of its chain.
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
#[rustfmt::skip]
mod ignorable;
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

/// The most bytes in each record (3.9, round 13 F13-3): a grant, a
/// `buildGrant` request, an RoE, its extras, a trusted root, a keys input
/// or a status list credential. A record given as text is measured as its
/// UTF-8 bytes after one leading U+FEFF, as written; a record given as a
/// value is measured as its JCS form. Both are measured after the whole
/// request is parsed, so every language measures the same bytes.
pub const MAX_RECORD_BYTES: usize = 1 << 20;

/// The most bytes in a whole request text before it is parsed (3.9, round
/// 13 F13-3): 512 MiB. The whole request has no 1 MiB limit. The largest
/// request the caps allow is about 57 MiB in JCS form, and no wrapper
/// writes more than six bytes for one JCS byte, so a request within the caps
/// never meets this guard. The JSON entry applies it (stage 4).
pub const MAX_REQUEST_TEXT_BYTES: usize = 512 << 20;

/// The Unicode version of the Default_Ignorable_Code_Point range list a
/// text may not start or end with (3.3.16, round 13 F13-6): the core's one
/// recorded version, the separators' too.
pub const IGNORABLE_UNICODE_VERSION: &str = ignorable::UNICODE_VERSION;
/// The file that range list was taken from.
pub const IGNORABLE_SOURCE: &str = ignorable::SOURCE;
/// SHA-256 of that file.
pub const IGNORABLE_SOURCE_SHA256: &str = ignorable::SOURCE_SHA256;
/// How many code points the range list holds.
pub const IGNORABLE_COUNT: u32 = ignorable::COUNT;
/// SHA-256 of the range list's JSON form, as `versions.json` records it.
pub const IGNORABLE_SHA256: &str = ignorable::SHA256;

/// The most status list credentials in a `statusLists` input (3.9, round
/// 13 F13-3).
pub const MAX_STATUS_LISTS: usize = 128;

/// The most bytes the credentials of a `statusLists` input hold together,
/// each measured as a record (3.9, round 13 F13-3): 16 MiB.
pub const MAX_STATUS_LISTS_BYTES: usize = 16 << 20;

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
        REWRITE_MERGED, REWRITE_SERVICES_REDUCED, REWRITE_SPLIT_BY_SERVICES,
        REWRITE_WIDENED_CRITICALITY, REWRITE_WIDENED_DENY, UNKNOWN_MEMBER, WRONG_TYPE,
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
    /// `requireAddressMatch` with allow domain selectors and no allow block:
    /// the grant allows no host (round 10 R10-13).
    pub const NOTE_NO_HOST_ALLOWED: &str = "no_host_allowed";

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
        NOTE_NO_HOST_ALLOWED,
    ];

    // Rewrite kinds the value and time rules do not define.
    pub const REWRITE_ABSORBED: &str = "absorbed";
    pub const REWRITE_DROPPED_DUPLICATE: &str = "dropped_duplicate";
    pub const REWRITE_DROPPED_EMPTY: &str = "dropped_empty";
    pub const REWRITE_MERGED_DUPLICATE_CONTACT: &str = "merged_duplicate_contact";
    pub const REWRITE_CONVERTED_TO_UTC: &str = "converted_to_utc";
    pub const REWRITE_ZONE_RENAMED: &str = "zone_renamed";
    /// An allow block carved around a listed translator prefix (round 10
    /// R10-3).
    pub const REWRITE_TRANSLATOR_PREFIX_CARVED: &str = "translator_prefix_carved";
    /// A request pause cut to the window (round 10 R10-11).
    pub const REWRITE_CUT_TO_WINDOW: &str = "cut_to_window";
    /// An RoE integer cell written with a fraction of zeros only (`10.0`),
    /// read as its integer (round 16 F16-17). The RoE route alone gives it,
    /// and `grantFromRoe` is not built yet.
    pub const REWRITE_CONVERTED_TO_INTEGER: &str = "converted_to_integer";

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
        REWRITE_TRANSLATOR_PREFIX_CARVED,
        REWRITE_CUT_TO_WINDOW,
        REWRITE_WIDENED_CRITICALITY,
        REWRITE_CONVERTED_TO_INTEGER,
    ];
}

/// A refused grant, request or proof (section 4): the stable `code`, an RFC
/// 6901 `path` from the document's root, a `detail` that says what to fix,
/// the `index` of the grant in a chain that the refusal is about, and the
/// document's `id` when it is a valid grant id (read before any other
/// check).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantRefusal {
    pub code: &'static str,
    pub path: String,
    pub detail: String,
    /// Round 19 F19-3: which grant of a chain the refusal is about. `None`
    /// in this layer, which reads one record at a time; the chain layer sets
    /// it.
    pub index: Option<usize>,
    pub document_id: Option<String>,
}

impl GrantRefusal {
    fn of(r: names::Refusal, document_id: Option<String>) -> GrantRefusal {
        GrantRefusal {
            code: r.code,
            path: r.path,
            detail: r.detail,
            index: None,
            document_id,
        }
    }

    /// `{"code", "path", "detail"}`, plus `index` when set and `documentId`
    /// when known.
    pub fn to_json(&self) -> Value {
        let mut v = json!({"code": self.code, "path": self.path, "detail": self.detail});
        if let Some(m) = v.as_object_mut() {
            if let Some(i) = self.index {
                m.insert("index".into(), json!(i));
            }
            if let Some(id) = &self.document_id {
                m.insert("documentId".into(), json!(id));
            }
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

/// `instantText` (section 9, round 16 F16-4): a native instant's exact
/// stored value, unit and epoch, written as the target time a typed wrapper
/// passes on, floored once to the nanosecond toward the past and never
/// rounded. The rules are [`crate::engagement::time::instant_text`]'s; a
/// refusal's path starts at the request's root and carries no document id.
pub fn instant_text(request: &Value) -> Result<String, GrantRefusal> {
    crate::nesting::deep_guard!(Err(GrantRefusal::of(too_deep_refusal(), None)); request);
    crate::engagement::time::instant_text(request)
        .map_err(|e| GrantRefusal::of(read::from_time(e), None))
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

/// Round 13 F13-3: a record given as a value is measured as its JCS form,
/// before any other work on it (`too_large` at `""`). `what` names the
/// record in the detail. The value's depth is checked first, so the JCS
/// writer never meets a value nested past the core's limit.
fn record_value_size(record: &Value, what: &str) -> Result<(), names::Refusal> {
    let bytes = crate::jcs::canonicalize(record).len();
    if bytes > MAX_RECORD_BYTES {
        return Err(read::refuse(
            codes::TOO_LARGE,
            "",
            format!(
                "{what} given as a value is measured as its JCS form, which is {bytes} bytes; a \
                 record is at most {MAX_RECORD_BYTES} bytes (1 MiB)"
            ),
        ));
    }
    Ok(())
}

/// Where `statusLists` sits in a `verifyChain` request.
const STATUS_LISTS: &str = "/statusLists";

/// Check the size caps of a `statusLists` input (3.9, round 13 F13-3): the
/// status list credentials keyed by `id`, each given as a value. At most
/// [`MAX_STATUS_LISTS`] credentials (`list_too_long` at `/statusLists`),
/// each at most [`MAX_RECORD_BYTES`] in JCS form (`too_large` at its key,
/// `/statusLists/<id>`), and at most [`MAX_STATUS_LISTS_BYTES`] together
/// (`too_large` at `/statusLists`). A `statusLists` that is not an object is
/// `trust_input_invalid` at `/statusLists` (round 14 F14-11, section 4: a
/// malformed `statusLists` is a malformed trust input). Paths are the
/// request's, as 3.9 gives them. `verifyChain` runs this before it reads any
/// list; it and the JSON entry come in stage 4, which also measures
/// `statusListsText` the same way, each text after one leading U+FEFF.
pub fn check_status_lists_size(lists: &Value) -> Result<(), GrantRefusal> {
    let of = |r: names::Refusal| GrantRefusal::of(r, None);
    let Value::Object(obj) = lists else {
        return Err(of(read::refuse(
            codes::TRUST_INPUT_INVALID,
            STATUS_LISTS,
            format!(
                "statusLists is an object that maps each status list credential's id to the \
                 credential, not {}",
                read::type_name(lists)
            ),
        )));
    };
    if obj.len() > MAX_STATUS_LISTS {
        return Err(of(read::refuse(
            codes::LIST_TOO_LONG,
            STATUS_LISTS,
            format!(
                "statusLists holds {} credentials; at most {MAX_STATUS_LISTS}",
                obj.len()
            ),
        )));
    }
    let mut keys: Vec<&String> = obj.keys().collect();
    keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    let mut total = 0usize;
    for k in keys {
        let credential = &obj[k];
        let at = read::join(STATUS_LISTS, k);
        read::depth(credential).map_err(|e| of(e.at(&at)))?;
        record_value_size(credential, "a status list credential").map_err(|e| of(e.at(&at)))?;
        total += crate::jcs::canonicalize(credential).len();
    }
    if total > MAX_STATUS_LISTS_BYTES {
        return Err(of(read::refuse(
            codes::TOO_LARGE,
            STATUS_LISTS,
            format!(
                "the status list credentials hold {total} bytes together, each measured as a \
                 record; at most {MAX_STATUS_LISTS_BYTES} bytes (16 MiB)"
            ),
        )));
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
///
/// Round 13 F13-3: the request is a record, so its JCS form is at most
/// 1 MiB (`too_large` at `""`), checked before it is read.
pub fn build_grant(request: &Value) -> Result<Built, GrantRefusal> {
    crate::nesting::deep_guard!(Err(GrantRefusal::of(too_deep_refusal(), None)); request);
    with_id(
        read::depth(request)
            .and_then(|()| record_value_size(request, "a buildGrant request"))
            .and_then(|()| build_value(request)),
        request,
    )
}

/// [`build_grant`] from request text: at most 1 MiB, no member named twice,
/// no whole number outside 64 bits, no fraction, exponent or `-0` in an
/// integer member (3.9). One leading byte order mark is skipped (round 11
/// F11-9).
pub fn build_grant_text(text: &str) -> Result<Built, GrantRefusal> {
    let request = read::record_text(text).map_err(|e| GrantRefusal::of(e, None))?;
    with_id(build_value(&request), &request)
}

/// Validate a grant (3.4): every member's rule, and every value equal to
/// its canonical form (`not_canonical`). A proof, when present, is read
/// only for its shape; the chain check verifies it (3.6).
pub fn validate_grant(grant: &Value) -> Result<ValidatedGrant, GrantRefusal> {
    crate::nesting::deep_guard!(Err(GrantRefusal::of(too_deep_refusal(), None)); grant);
    with_id(validate_value(grant), grant)
}

/// [`validate_grant`] from grant text (3.9). One leading byte order mark is
/// skipped (round 11 F11-9), so the digest is the same with or without it.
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
///
/// Round 19 F19-3: inside the crate only. Section 9 has no single-grant
/// `verify_grant`, so a caller never skips the chain check; `verifyChain`
/// will call this for each grant.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn verify_grant(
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

/// Check a grant's proofs only (3.6); see [`verify_grant`]. Inside the
/// crate only (round 19 F19-3).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn check_grant_proofs(
    grant: &Value,
    keys: &IssuerKeys<'_>,
    now_ns: i128,
    skew_seconds: i64,
) -> Result<(), GrantRefusal> {
    crate::nesting::deep_guard!(Err(GrantRefusal::of(too_deep_refusal(), None)); grant);
    with_id(
        read::depth(grant)
            .and_then(|()| grant_size(grant))
            .and_then(|()| proofs::check_grant_proofs(grant, keys, now_ns, skew_seconds)),
        grant,
    )
}

/// The signing input of a grant's `eddsa-jcs-2022` proof for a signer whose
/// key lives elsewhere (3.6): `{"grant", "proof", "signingInput"}`. The
/// grant must validate, its size without a proof included; any proof it
/// carries is replaced. The proof's own size is not known here, so a grant
/// near the limit is refused (`too_large`) only when the signed grant is
/// validated.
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
///
/// Round 12 F12-7: the 1 MiB limit counts the proofs (3.9), so a grant
/// whose signed JCS form is over it is refused (`too_large`), even when it
/// built and validated without them.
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
