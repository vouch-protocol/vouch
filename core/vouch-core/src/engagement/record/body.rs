//! The grant walker: one reader for requests (builders) and grants (the
//! validator), in the order of the tables of 3.1 and 3.2. A builder writes
//! the canonical grant from the typed values; the validator refuses any
//! member that differs from what a builder would write (`not_canonical`).

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{json, Map, Value};

use super::codes;
use super::entries::{self, Actions, Entry, EntryTarget, Level, ListKind, ListRead};
use super::envelope::{self, CheckedDid, StatusEntry};
use super::read::{self, from_time, join, refuse, MAX_SAFE, R};
use super::report::{rewrite, CategoryLine, Note, Report, SE009_GROUPS};
use super::targets::{self, Targets};
use crate::engagement::addresses;
use crate::engagement::names::{self, codes as vcodes, Stage};
use crate::engagement::time::{self, GrantTimeInput, Rewrite, WindowBuild, WindowRules};

/// The engagement body's pointer.
pub(super) const BODY: &str = "/credentialSubject/engagement";

/// `engagementModel`: APTS SE-017's engagement models (round 17 F17-13).
/// `Recurring` is SE-017's "scheduled recurring". The value is signed and
/// checked for equality down the chain; no decision reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngagementModel {
    OneTime,
    Recurring,
    Continuous,
    Triggered,
}

impl EngagementModel {
    pub fn as_str(self) -> &'static str {
        match self {
            EngagementModel::OneTime => "one_time",
            EngagementModel::Recurring => "recurring",
            EngagementModel::Continuous => "continuous",
            EngagementModel::Triggered => "triggered",
        }
    }
}

const ENGAGEMENT_MODELS: &str = "engagementModel is one_time, recurring, continuous or triggered";

/// `autonomyLevel` (APTS HO-001, AL-028).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AutonomyLevel {
    L1,
    L2,
    L3,
    L4,
}

impl AutonomyLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            AutonomyLevel::L1 => "L1",
            AutonomyLevel::L2 => "L2",
            AutonomyLevel::L3 => "L3",
            AutonomyLevel::L4 => "L4",
        }
    }
}

/// `dataVersions` (3.11).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataVersions {
    pub time_zone: String,
    pub public_suffix_list: String,
    pub cloud_metadata: u64,
}

impl DataVersions {
    /// The versions this core runs on.
    pub fn current() -> DataVersions {
        DataVersions {
            time_zone: time::zone_release().into(),
            public_suffix_list: names::PUBLIC_SUFFIX_LIST_VERSION.into(),
            cloud_metadata: u64::from(addresses::CLOUD_METADATA_VERSION),
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "timeZone": self.time_zone,
            "publicSuffixList": self.public_suffix_list,
            "cloudMetadata": self.cloud_metadata,
        })
    }
}

/// `authorization.delegationMatrix`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegationMatrix {
    pub matrix_id: String,
    pub version: String,
    pub effective_from: i64,
    pub approval_reference: String,
    pub role_binding_reference: String,
}

/// An `authorization.approvers` entry, or an `escalation.contacts` entry
/// (`name` holds the role).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Contact {
    pub name: String,
    pub contact: String,
}

/// `authorization` (3.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Authorization {
    pub customer: String,
    pub asset_owner: Option<String>,
    pub approval_reference: String,
    pub contract_digest: Option<String>,
    pub roe_digest: Option<String>,
    pub roe_waived: Vec<String>,
    pub from_extras: Vec<String>,
    pub delegation_matrix: Option<DelegationMatrix>,
    pub approvers: Vec<Contact>,
}

/// `escalation.timeoutBehavior`, one value per risk level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeoutBehavior {
    Deny,
    PauseAndEscalate,
}

impl TimeoutBehavior {
    pub fn as_str(self) -> &'static str {
        match self {
            TimeoutBehavior::Deny => "deny",
            TimeoutBehavior::PauseAndEscalate => "pause_and_escalate",
        }
    }
}

/// The risk levels of `timeoutBehavior`, in byte order.
pub const RISK_LEVELS: [&str; 4] = ["criticalRisk", "highRisk", "lowRisk", "mediumRisk"];

/// `escalation` (3.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Escalation {
    /// `{role, contact}` entries, sorted by role then contact.
    pub contacts: Vec<Contact>,
    /// One value per entry of [`RISK_LEVELS`], in that order.
    pub timeout_behavior: [TimeoutBehavior; 4],
}

/// `rateLimits` (3.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RateLimits {
    pub per_target_rps: i64,
    pub global_rps: i64,
    pub max_payload_bytes: Option<i64>,
    pub backoff_on_error_rate_percent: Option<i64>,
    pub health_degradation_stop_basis_points: Option<i64>,
}

/// `stopConditions` (3.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StopConditions {
    pub on_scope_violation: bool,
    pub on_target_degradation: bool,
}

/// The engagement body (3.2), typed.
#[derive(Clone, Debug)]
pub struct EngagementBody {
    pub engagement_id: String,
    pub roe_version: i64,
    pub engagement_model: EngagementModel,
    pub customer_reference: Option<String>,
    pub data_versions: DataVersions,
    pub authorization: Authorization,
    pub window: WindowRules,
    window_value: Value,
    pub targets: Targets,
    pub hard_deny: Vec<Entry>,
    /// The six SE-009 keys in key order, each `listed`, `listed_known` or
    /// `none_in_scope`.
    pub hard_deny_categories: Vec<(&'static str, &'static str)>,
    pub default_criticality: Level,
    pub asset_criticality: Vec<Entry>,
    pub actions: Actions,
    pub autonomy_level: AutonomyLevel,
    pub rate_limits: RateLimits,
    pub escalation: Escalation,
    pub stop_conditions: StopConditions,
    pub status_max_age_seconds: Option<i64>,
}

/// A grant, typed (3.1).
#[derive(Clone, Debug)]
pub struct Grant {
    pub id: String,
    pub issuer: String,
    pub operator: String,
    pub valid_from: i64,
    pub valid_until: i64,
    pub credential_status: Vec<StatusEntry>,
    /// A sub-grant's parent digest (3.7); None in a root.
    pub parent_engagement_digest: Option<String>,
    pub engagement: EngagementBody,
}

fn opt_insert(m: &mut Map<String, Value>, k: &str, v: Option<Value>) {
    if let Some(v) = v {
        m.insert(k.into(), v);
    }
}

impl EngagementBody {
    /// The canonical body.
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("engagementId".into(), json!(self.engagement_id));
        m.insert("roeVersion".into(), json!(self.roe_version));
        m.insert(
            "engagementModel".into(),
            json!(self.engagement_model.as_str()),
        );
        opt_insert(
            &mut m,
            "customerReference",
            self.customer_reference.as_ref().map(|s| json!(s)),
        );
        m.insert("dataVersions".into(), self.data_versions.to_json());
        m.insert("authorization".into(), self.authorization_json());
        m.insert("window".into(), self.window_value.clone());
        m.insert("targets".into(), self.targets.to_json());
        m.insert(
            "hardDeny".into(),
            Value::Array(self.hard_deny.iter().map(Entry::to_json).collect()),
        );
        let mut c = Map::new();
        for (k, v) in &self.hard_deny_categories {
            c.insert((*k).into(), json!(v));
        }
        m.insert("hardDenyCategories".into(), Value::Object(c));
        let mut ac = Map::new();
        ac.insert("default".into(), json!(self.default_criticality.as_str()));
        if !self.asset_criticality.is_empty() {
            ac.insert(
                "assets".into(),
                Value::Array(self.asset_criticality.iter().map(Entry::to_json).collect()),
            );
        }
        m.insert("assetCriticality".into(), Value::Object(ac));
        m.insert("actions".into(), self.actions.to_json());
        m.insert("autonomyLevel".into(), json!(self.autonomy_level.as_str()));
        let r = &self.rate_limits;
        let mut rl = Map::new();
        rl.insert("perTargetRps".into(), json!(r.per_target_rps));
        rl.insert("globalRps".into(), json!(r.global_rps));
        opt_insert(
            &mut rl,
            "maxPayloadBytes",
            r.max_payload_bytes.map(Value::from),
        );
        opt_insert(
            &mut rl,
            "backoffOnErrorRatePercent",
            r.backoff_on_error_rate_percent.map(Value::from),
        );
        opt_insert(
            &mut rl,
            "healthDegradationStopBasisPoints",
            r.health_degradation_stop_basis_points.map(Value::from),
        );
        m.insert("rateLimits".into(), Value::Object(rl));
        let mut tb = Map::new();
        for (k, v) in RISK_LEVELS.iter().zip(self.escalation.timeout_behavior) {
            tb.insert((*k).into(), json!(v.as_str()));
        }
        m.insert(
            "escalation".into(),
            json!({
                "contacts": self.escalation.contacts.iter()
                    .map(|c| json!({"role": c.name, "contact": c.contact}))
                    .collect::<Vec<_>>(),
                "timeoutBehavior": Value::Object(tb),
            }),
        );
        let s = self.stop_conditions;
        if s.on_scope_violation || s.on_target_degradation {
            let mut sc = Map::new();
            if s.on_scope_violation {
                sc.insert("onScopeViolation".into(), Value::Bool(true));
            }
            if s.on_target_degradation {
                sc.insert("onTargetDegradation".into(), Value::Bool(true));
            }
            m.insert("stopConditions".into(), Value::Object(sc));
        }
        opt_insert(
            &mut m,
            "statusMaxAgeSeconds",
            self.status_max_age_seconds.map(Value::from),
        );
        Value::Object(m)
    }

    fn authorization_json(&self) -> Value {
        let a = &self.authorization;
        let mut m = Map::new();
        m.insert("customer".into(), json!(a.customer));
        opt_insert(
            &mut m,
            "assetOwner",
            a.asset_owner.as_ref().map(|s| json!(s)),
        );
        m.insert("approvalReference".into(), json!(a.approval_reference));
        opt_insert(
            &mut m,
            "contractDigest",
            a.contract_digest.as_ref().map(|s| json!(s)),
        );
        opt_insert(&mut m, "roeDigest", a.roe_digest.as_ref().map(|s| json!(s)));
        if !a.roe_waived.is_empty() {
            m.insert("roeWaived".into(), json!(a.roe_waived));
        }
        if !a.from_extras.is_empty() {
            m.insert("fromExtras".into(), json!(a.from_extras));
        }
        if let Some(d) = &a.delegation_matrix {
            m.insert(
                "delegationMatrix".into(),
                json!({
                    "matrixId": d.matrix_id,
                    "version": d.version,
                    "effectiveFrom": time::format_grant_time(d.effective_from),
                    "approvalReference": d.approval_reference,
                    "roleBindingReference": d.role_binding_reference,
                }),
            );
        }
        if !a.approvers.is_empty() {
            m.insert(
                "approvers".into(),
                Value::Array(
                    a.approvers
                        .iter()
                        .map(|c| json!({"name": c.name, "contact": c.contact}))
                        .collect(),
                ),
            );
        }
        Value::Object(m)
    }
}

impl Grant {
    /// The canonical grant, without a proof.
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("@context".into(), json!(super::CONTEXTS));
        m.insert("type".into(), json!(super::TYPES));
        m.insert("id".into(), json!(self.id));
        m.insert("issuer".into(), json!(self.issuer));
        m.insert(
            "validFrom".into(),
            json!(time::format_grant_time(self.valid_from)),
        );
        m.insert(
            "validUntil".into(),
            json!(time::format_grant_time(self.valid_until)),
        );
        let mut cs = Map::new();
        cs.insert("id".into(), json!(self.operator));
        cs.insert("engagementProfile".into(), json!(super::PROFILE));
        opt_insert(
            &mut cs,
            "parentEngagementDigest",
            self.parent_engagement_digest.as_ref().map(|s| json!(s)),
        );
        cs.insert("engagement".into(), self.engagement.to_json());
        m.insert("credentialSubject".into(), Value::Object(cs));
        if !self.credential_status.is_empty() {
            m.insert(
                "credentialStatus".into(),
                Value::Array(
                    self.credential_status
                        .iter()
                        .map(StatusEntry::to_json)
                        .collect(),
                ),
            );
        }
        Value::Object(m)
    }
}

// =============================================================================
// The walker
// =============================================================================

struct Walk {
    stage: Stage,
    report: Report,
}

impl Walk {
    fn rewrites(&mut self, list: impl IntoIterator<Item = Rewrite>) {
        if self.stage == Stage::Build {
            self.report.rewrites.extend(list);
        }
    }
}

fn b(member: &str) -> String {
    join(BODY, member)
}

fn required<'a>(
    obj: &'a Map<String, Value>,
    member: &str,
    path: &str,
    code: &'static str,
    detail: &str,
) -> R<&'a Value> {
    obj.get(member)
        .ok_or_else(|| refuse(code, &join(path, member), detail.to_string()))
}

fn read_data_versions(value: &Value, path: &str) -> R<DataVersions> {
    let obj = read::object(value, path, "dataVersions")?;
    read::first_unknown(
        obj,
        &["cloudMetadata", "publicSuffixList", "timeZone"],
        path,
    )?;
    let get = |k: &str| -> R<&Value> {
        obj.get(k).ok_or_else(|| {
            refuse(
                vcodes::DATA_VERSION_INVALID,
                &join(path, k),
                "dataVersions has timeZone, publicSuffixList and cloudMetadata",
            )
        })
    };
    let tz_path = join(path, "timeZone");
    let tz = read::string(get("timeZone")?, &tz_path, "timeZone")?;
    time::parse_zone_release(tz, &tz_path).map_err(from_time)?;
    let psl_path = join(path, "publicSuffixList");
    let psl = read::string(get("publicSuffixList")?, &psl_path, "publicSuffixList")?;
    names::check_public_suffix_list_version(psl).map_err(|e| e.at(&psl_path))?;
    let cm_path = join(path, "cloudMetadata");
    let cm = read::int(
        get("cloudMetadata")?,
        i64::MIN,
        i64::MAX,
        &cm_path,
        vcodes::WRONG_TYPE,
    )?;
    let cm = if (1..=MAX_SAFE).contains(&cm) {
        cm as u64
    } else {
        0
    };
    addresses::check_cloud_metadata_version(cm).map_err(|e| e.at(&cm_path))?;
    Ok(DataVersions {
        time_zone: tz.into(),
        public_suffix_list: psl.into(),
        cloud_metadata: cm,
    })
}

/// A sorted list of `{a, b}` text pairs (approvers, contacts). A builder
/// sorts; `merge_identical` lets a builder merge identical entries (and
/// report each). Otherwise a repeat is `duplicate_entry`.
fn pair_list(
    items: &[(Contact, usize)],
    path: &str,
    stage: Stage,
    merge_identical: bool,
    walk: &mut Walk,
) -> R<Vec<Contact>> {
    let mut sorted = items.to_vec();
    sorted.sort();
    let mut out: Vec<Contact> = Vec::with_capacity(sorted.len());
    let mut last_input: Option<usize> = None;
    for (c, i) in &sorted {
        if out.last() == Some(c) {
            if merge_identical && stage == Stage::Build {
                walk.rewrites([rewrite(
                    codes::REWRITE_MERGED_DUPLICATE_CONTACT,
                    vec![read::at(path, *i)],
                    Vec::new(),
                )]);
                continue;
            }
            return Err(refuse(
                vcodes::DUPLICATE_ENTRY,
                &read::at(path, (*i).max(last_input.unwrap_or(0))),
                format!(
                    "this entry repeats {}",
                    read::at(path, (*i).min(last_input.unwrap_or(0)))
                ),
            ));
        }
        out.push(c.clone());
        last_input = Some(*i);
    }
    if stage == Stage::Validate {
        if let Some(k) = (0..items.len()).find(|&k| items[k].1 != sorted[k].1) {
            return Err(refuse(
                vcodes::NOT_CANONICAL,
                &read::at(path, k),
                "this list is sorted by its first member, then its second",
            ));
        }
    }
    Ok(out)
}

/// RFC 6901 pointer syntax: empty, or `/` and tokens where `~` is followed
/// by `0` or `1`.
fn is_pointer(s: &str) -> bool {
    if !s.starts_with('/') {
        return false;
    }
    let b = s.as_bytes();
    (0..b.len()).all(|i| b[i] != b'~' || matches!(b.get(i + 1), Some(b'0') | Some(b'1')))
}

fn pointer_list(
    value: &Value,
    path: &str,
    code: &'static str,
    repeat_code: &'static str,
) -> R<Vec<String>> {
    let items = read::list(value, path, "a pointer list")?;
    let mut out: Vec<String> = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let ip = read::at(path, i);
        let s = read::string(item, &ip, "a pointer")?;
        if !is_pointer(s) || s.len() > 1024 {
            return Err(refuse(
                code,
                &ip,
                "each entry is a JSON Pointer such as /targets/cloud",
            ));
        }
        if out.iter().any(|o| o == s) {
            return Err(refuse(repeat_code, &ip, "each pointer is listed once"));
        }
        if out.last().is_some_and(|o| o.as_bytes() > s.as_bytes()) {
            return Err(refuse(
                vcodes::NOT_CANONICAL,
                &ip,
                "the pointers are sorted by bytes",
            ));
        }
        out.push(s.to_string());
    }
    if out.is_empty() {
        return Err(refuse(
            vcodes::NOT_CANONICAL,
            path,
            "an empty pointer list is left out",
        ));
    }
    Ok(out)
}

/// The RoE sections a client may waive (3.10), in byte order.
const WAIVABLE: [&str; 3] = ["/credential_policy", "/targets/api", "/targets/cloud"];

/// `delegationMatrix.effectiveFrom` as `authorization` read it (round 9
/// R9-8, canon L2).
enum EffectiveFrom {
    /// Read where it sits: as written (a builder) or canonical (the
    /// validator).
    Read(GrantTimeInput),
    /// A builder's local time with no offset, read in the window's zone once
    /// the window is read.
    InZone(String),
}

struct AuthorizationRead {
    authorization: Authorization,
    /// `delegationMatrix.effectiveFrom` and its path.
    effective_from: Option<(EffectiveFrom, String)>,
}

fn read_authorization(value: Option<&Value>, walk: &mut Walk) -> R<AuthorizationRead> {
    let path = b("authorization");
    let Some(value) = value else {
        return Err(refuse(
            codes::MISSING_AUTHORIZATION,
            &path,
            "a grant names who authorized it (SE-001)",
        ));
    };
    let obj = read::object(value, &path, "authorization")?;
    let allowed: &[&str] = match walk.stage {
        Stage::Build => &[
            "approvalReference",
            "approvers",
            "assetOwner",
            "contractDigest",
            "customer",
            "delegationMatrix",
        ],
        Stage::Validate => &[
            "approvalReference",
            "approvers",
            "assetOwner",
            "contractDigest",
            "customer",
            "delegationMatrix",
            "fromExtras",
            "roeDigest",
            "roeWaived",
        ],
    };
    read::first_unknown(obj, allowed, &path)?;
    let customer = read::text(
        required(
            obj,
            "customer",
            &path,
            codes::MISSING_CUSTOMER,
            "authorization names the customer",
        )?,
        &join(&path, "customer"),
        "customer",
    )?;
    let asset_owner = obj
        .get("assetOwner")
        .map(|v| read::text(v, &join(&path, "assetOwner"), "assetOwner"))
        .transpose()?;
    let approval_reference = read::text(
        required(
            obj,
            "approvalReference",
            &path,
            codes::MISSING_APPROVAL_REFERENCE,
            "authorization names the signed contract or RoE in approvalReference (SE-001)",
        )?,
        &join(&path, "approvalReference"),
        "approvalReference",
    )?;
    let contract_digest = obj
        .get("contractDigest")
        .map(|v| read::digest(v, &join(&path, "contractDigest"), "contractDigest"))
        .transpose()?;
    let roe_digest = obj
        .get("roeDigest")
        .map(|v| read::digest(v, &join(&path, "roeDigest"), "roeDigest"))
        .transpose()?;
    let roe_waived = match obj.get("roeWaived") {
        None => Vec::new(),
        Some(v) => {
            let wp = join(&path, "roeWaived");
            let list = pointer_list(v, &wp, codes::ROE_WAIVER_INVALID, codes::ROE_WAIVER_INVALID)?;
            // Round 9 R9-2: only the three sections 3.10 lets a client
            // waive, and only with the RoE bound, since the waived sections
            // stay bound through roeDigest alone.
            if let Some(k) = list.iter().position(|p| !WAIVABLE.contains(&p.as_str())) {
                return Err(refuse(
                    codes::ROE_WAIVER_INVALID,
                    &read::at(&wp, k),
                    "only /credential_policy, /targets/api and /targets/cloud can be waived",
                ));
            }
            if roe_digest.is_none() {
                return Err(refuse(
                    codes::ROE_WAIVER_INVALID,
                    &wp,
                    "a grant with roeWaived has roeDigest, because the waived sections stay \
                     bound only through it",
                ));
            }
            list
        }
    };
    let from_extras = match obj.get("fromExtras") {
        None => Vec::new(),
        Some(v) => pointer_list(
            v,
            &join(&path, "fromExtras"),
            vcodes::NOT_CANONICAL,
            vcodes::NOT_CANONICAL,
        )?,
    };
    let mut effective_from = None;
    let delegation_matrix = match obj.get("delegationMatrix") {
        None => None,
        Some(v) => {
            let dp = join(&path, "delegationMatrix");
            let d = read::object(v, &dp, "delegationMatrix")?;
            read::first_unknown(
                d,
                &[
                    "approvalReference",
                    "effectiveFrom",
                    "matrixId",
                    "roleBindingReference",
                    "version",
                ],
                &dp,
            )?;
            let need = |k: &str| {
                required(
                    d,
                    k,
                    &dp,
                    codes::MISSING_DELEGATION_MATRIX_MEMBER,
                    "delegationMatrix has matrixId, version, effectiveFrom, approvalReference and \
                     roleBindingReference",
                )
            };
            let matrix_id = read::id_string(need("matrixId")?, &join(&dp, "matrixId"), "matrixId")?;
            let version = read::id_string(need("version")?, &join(&dp, "version"), "version")?;
            let ef_path = join(&dp, "effectiveFrom");
            let ef = read::string(need("effectiveFrom")?, &ef_path, "effectiveFrom")?;
            // Round 9 R9-8 (canon L2): the grammar is checked here, in the
            // walk order; only a local time's reading waits for the zone.
            let read = match walk.stage {
                Stage::Validate => EffectiveFrom::Read(GrantTimeInput {
                    seconds: time::parse_grant_time(ef, &ef_path).map_err(from_time)?,
                    offset_seconds: 0,
                    canonical: true,
                }),
                Stage::Build if time::is_local_time_text(ef) => {
                    EffectiveFrom::InZone(ef.to_string())
                }
                Stage::Build => EffectiveFrom::Read(
                    time::parse_grant_time_input(ef, &ef_path).map_err(from_time)?,
                ),
            };
            effective_from = Some((read, ef_path));
            let approval_reference = read::text(
                need("approvalReference")?,
                &join(&dp, "approvalReference"),
                "approvalReference",
            )?;
            let role_binding_reference = read::id_string(
                need("roleBindingReference")?,
                &join(&dp, "roleBindingReference"),
                "roleBindingReference",
            )?;
            Some(DelegationMatrix {
                matrix_id,
                version,
                effective_from: 0,
                approval_reference,
                role_binding_reference,
            })
        }
    };
    let approvers = match obj.get("approvers") {
        None => Vec::new(),
        Some(v) => {
            let ap = join(&path, "approvers");
            let items = read::list(v, &ap, "approvers")?;
            if items.is_empty() {
                if walk.stage == Stage::Validate {
                    return Err(refuse(
                        vcodes::NOT_CANONICAL,
                        &ap,
                        "an empty approvers list is left out",
                    ));
                }
                walk.rewrites([rewrite(
                    codes::REWRITE_DROPPED_EMPTY,
                    vec![ap.clone()],
                    Vec::new(),
                )]);
            }
            let mut read_items = Vec::with_capacity(items.len());
            for (i, item) in items.iter().enumerate() {
                let ip = read::at(&ap, i);
                let o = read::object(item, &ip, "an approver")?;
                read::first_unknown(o, &["contact", "name"], &ip)?;
                let field = |k: &str| -> R<String> {
                    match o.get(k) {
                        // Round 9 R9-4: an absent member of a list entry.
                        None => Err(refuse(
                            codes::MISSING_MEMBER,
                            &join(&ip, k),
                            "each approver has a name and a contact, as text",
                        )),
                        Some(v) => read::text(v, &join(&ip, k), k),
                    }
                };
                read_items.push((
                    Contact {
                        name: field("name")?,
                        contact: field("contact")?,
                    },
                    i,
                ));
            }
            let list = pair_list(&read_items, &ap, walk.stage, false, walk)?;
            if list.len() > super::MAX_CONTACTS {
                return Err(refuse(
                    vcodes::LIST_TOO_LONG,
                    &ap,
                    format!("at most {} approvers", super::MAX_CONTACTS),
                ));
            }
            list
        }
    };
    Ok(AuthorizationRead {
        authorization: Authorization {
            customer,
            asset_owner,
            approval_reference,
            contract_digest,
            roe_digest,
            roe_waived,
            from_extras,
            delegation_matrix,
            approvers,
        },
        effective_from,
    })
}

/// The `deny_category_value_unknown` detail: the three values and what each
/// states (round 10 R10-5).
const CATEGORY_VALUES: &str =
    "each group is listed (the deny entries carrying it cover every such \
     asset the allow selectors reach), listed_known (they cover every such asset the client knows \
     of) or none_in_scope (the allow selectors reach none)";

fn read_categories(value: Option<&Value>, deny: &[Entry]) -> R<Vec<(&'static str, &'static str)>> {
    let path = b("hardDenyCategories");
    let Some(value) = value else {
        return Err(refuse(
            codes::MISSING_HARD_DENY_CATEGORIES,
            &path,
            "hardDenyCategories states, for each of SE-009's six groups, listed, listed_known or \
             none_in_scope",
        ));
    };
    let obj = read::object(value, &path, "hardDenyCategories")?;
    let keys: Vec<&str> = SE009_GROUPS.iter().map(|(k, _)| *k).collect();
    read::first_unknown(obj, &keys, &path)?;
    let mut out = Vec::with_capacity(6);
    for (k, words) in SE009_GROUPS {
        let kp = join(&path, k);
        let Some(v) = obj.get(k) else {
            return Err(refuse(
                codes::MISSING_DENY_CATEGORY,
                &kp,
                format!("state whether {words} are listed, listed_known or none_in_scope"),
            ));
        };
        let s = read::string(v, &kp, k)?;
        // Round 10 R10-5: listed_known states that the deny entries carrying
        // the key cover every asset of the group the client knows of and the
        // allow selectors reach; with no entry carrying it, that the client
        // knows of none. It needs no entry, and no decision reads it.
        let value: &'static str = match s {
            "listed" => "listed",
            "listed_known" => "listed_known",
            "none_in_scope" => "none_in_scope",
            _ => {
                return Err(refuse(
                    codes::DENY_CATEGORY_VALUE_UNKNOWN,
                    &kp,
                    CATEGORY_VALUES,
                ))
            }
        };
        if value == "listed"
            && !deny.iter().any(|e| {
                matches!(&e.kind, entries::EntryKind::Deny { categories, .. } if categories.iter().any(|c| c == k))
            })
        {
            return Err(refuse(
                codes::DENY_CATEGORY_MISMATCH,
                &kp,
                format!(
                    "{k} is listed, but no deny entry carries it; add {k} to the categories of \
                     the entries that deny those assets"
                ),
            ));
        }
        out.push((k, value));
    }
    Ok(out)
}

/// Round 13 F13-9 (conformance L7), root builders only: `none_in_scope`
/// states that this grant's allow selectors reach no asset of the group, so
/// it is refused for a key that a deny entry carries when an allow selector
/// reaches that entry (`deny_category_mismatch`, at the key). The validator
/// and `buildSubGrant` do not run this, because a sub-grant keeps the
/// statement and may add entries with any categories (3.3.10).
///
/// Round 16 F16-14 (conformance L1): reach respects `requireAddressMatch`.
/// With the flag, an allow name reaches only an entry marked
/// `addressesUnknown`; an entry that lists its `addresses` is reached only
/// by an allow block that overlaps them.
fn contradicted_none_in_scope(
    statement: &[(&'static str, &'static str)],
    deny: &entries::EntryList,
    targets: &Targets,
    deny_base: &str,
) -> R<()> {
    let none: Vec<&str> = statement
        .iter()
        .filter(|(_, v)| *v == "none_in_scope")
        .map(|(k, _)| *k)
        .collect();
    let carries = |e: &Entry, key: &str| match &e.kind {
        entries::EntryKind::Deny { categories, .. } => categories.iter().any(|c| c == key),
        entries::EntryKind::Criticality(_) => false,
    };
    let wanted = |e: &Entry| none.iter().any(|k| carries(e, k));
    if !deny.entries.iter().any(wanted) {
        return Ok(());
    }
    let domains: Vec<&names::DomainSelector> =
        targets.domains.iter().map(|d| &d.selector).collect();
    let blocks: Vec<addresses::Prefix> = targets.ranges.iter().map(|(p, _)| *p).collect();
    let reached = entries::reached_by_allow(
        &deny.entries,
        &wanted,
        &domains,
        &blocks,
        targets.require_address_match,
    );
    for key in none {
        let hit = deny
            .entries
            .iter()
            .zip(&reached)
            .enumerate()
            .find_map(|(k, (e, r))| r.as_ref().filter(|_| carries(e, key)).map(|r| (k, r)));
        if let Some((k, by)) = hit {
            let entry = read::at(deny_base, deny.sources[k][0]);
            return Err(refuse(
                codes::DENY_CATEGORY_MISMATCH,
                &join(&b("hardDenyCategories"), key),
                format!(
                    "{key} is none_in_scope, but the deny entry {entry} carries {key} and {by} \
                     reaches it: this entry is an asset of the group that your allow selectors \
                     reach; write listed or listed_known"
                ),
            ));
        }
    }
    Ok(())
}

fn read_escalation(value: Option<&Value>, walk: &mut Walk) -> R<Escalation> {
    let path = b("escalation");
    let Some(value) = value else {
        return Err(refuse(
            codes::MISSING_ESCALATION,
            &path,
            "a grant names its escalation contacts (SE-001)",
        ));
    };
    let obj = read::object(value, &path, "escalation")?;
    read::first_unknown(obj, &["contacts", "timeoutBehavior"], &path)?;
    let cp = join(&path, "contacts");
    let items = match obj.get("contacts") {
        None => None,
        Some(v) => Some(read::list(v, &cp, "contacts")?),
    };
    let items = match items {
        Some(l) if !l.is_empty() => l,
        _ => {
            return Err(refuse(
                codes::MISSING_ESCALATION_CONTACTS,
                &cp,
                "list at least one escalation or legal contact",
            ))
        }
    };
    let mut read_items = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let ip = read::at(&cp, i);
        let o = read::object(item, &ip, "a contact")?;
        read::first_unknown(o, &["contact", "role"], &ip)?;
        let rp = join(&ip, "role");
        // Round 9 R9-4: an absent role or contact is missing_member; a role
        // other than the three is contact_role_unknown.
        let role = match o.get("role") {
            None => {
                return Err(refuse(
                    codes::MISSING_MEMBER,
                    &rp,
                    "each contact gives its role: escalation, kill_switch or legal",
                ))
            }
            Some(v) => read::string(v, &rp, "role")?,
        };
        let role = match role {
            r @ ("escalation" | "kill_switch" | "legal") => r.to_string(),
            _ => {
                return Err(refuse(
                    codes::CONTACT_ROLE_UNKNOWN,
                    &rp,
                    "a contact's role is escalation, kill_switch or legal",
                ))
            }
        };
        let contact = match o.get("contact") {
            None => {
                return Err(refuse(
                    codes::MISSING_MEMBER,
                    &join(&ip, "contact"),
                    "each contact gives its contact, as text",
                ))
            }
            Some(v) => read::text(v, &join(&ip, "contact"), "contact")?,
        };
        read_items.push((
            Contact {
                name: role,
                contact,
            },
            i,
        ));
    }
    let contacts = pair_list(&read_items, &cp, walk.stage, true, walk)?;
    if contacts.len() > super::MAX_CONTACTS {
        return Err(refuse(
            vcodes::LIST_TOO_LONG,
            &cp,
            format!("at most {} contacts", super::MAX_CONTACTS),
        ));
    }
    if !contacts
        .iter()
        .any(|c| c.name == "escalation" || c.name == "legal")
    {
        return Err(refuse(
            codes::MISSING_ESCALATION_CONTACTS,
            &cp,
            "list at least one escalation or legal contact, for scope disputes (SE-001)",
        ));
    }
    let tp = join(&path, "timeoutBehavior");
    let tobj = match obj.get("timeoutBehavior") {
        None => None,
        Some(v) => Some(read::object(v, &tp, "timeoutBehavior")?),
    };
    let tobj = match tobj {
        Some(t) if !t.is_empty() => t,
        _ if walk.stage == Stage::Validate => {
            return Err(refuse(
                codes::MISSING_TIMEOUT_BEHAVIOR,
                &tp,
                "timeoutBehavior says, for each risk level, deny or pause_and_escalate",
            ))
        }
        // Round 9 R9-6: no answer means refused (HO-003), so a request with
        // no timeoutBehavior, or {}, gets pause_and_escalate at every level:
        // it refuses the timed-out action and also stops the run, the
        // strictest answer.
        _ => {
            walk.report.builder_filled.push(tp);
            return Ok(Escalation {
                contacts,
                timeout_behavior: [TimeoutBehavior::PauseAndEscalate; 4],
            });
        }
    };
    read::first_unknown(tobj, &RISK_LEVELS, &tp)?;
    let mut timeout_behavior = [TimeoutBehavior::PauseAndEscalate; 4];
    for (k, level) in RISK_LEVELS.iter().enumerate() {
        let lp = join(&tp, level);
        timeout_behavior[k] = match tobj.get(*level) {
            None => {
                if walk.stage == Stage::Validate {
                    return Err(refuse(
                        codes::MISSING_TIMEOUT_BEHAVIOR,
                        &lp,
                        "a grant writes every risk level of timeoutBehavior",
                    ));
                }
                walk.report.builder_filled.push(lp);
                TimeoutBehavior::PauseAndEscalate
            }
            Some(v) => match read::string(v, &lp, level)? {
                "deny" => TimeoutBehavior::Deny,
                "pause_and_escalate" => TimeoutBehavior::PauseAndEscalate,
                _ => {
                    return Err(refuse(
                        codes::TIMEOUT_VALUE_UNKNOWN,
                        &lp,
                        "each risk level is deny or pause_and_escalate",
                    ))
                }
            },
        };
    }
    Ok(Escalation {
        contacts,
        timeout_behavior,
    })
}

fn read_rate_limits(value: Option<&Value>) -> R<RateLimits> {
    let path = b("rateLimits");
    let Some(value) = value else {
        return Err(refuse(
            codes::MISSING_RATE_LIMITS,
            &path,
            "a grant sets its rate limits",
        ));
    };
    let obj = read::object(value, &path, "rateLimits")?;
    read::first_unknown(
        obj,
        &[
            "backoffOnErrorRatePercent",
            "globalRps",
            "healthDegradationStopBasisPoints",
            "maxPayloadBytes",
            "perTargetRps",
        ],
        &path,
    )?;
    let int = |k: &str, low: i64, high: i64| -> R<Option<i64>> {
        obj.get(k)
            .map(|v| read::int(v, low, high, &join(&path, k), vcodes::WRONG_TYPE))
            .transpose()
    };
    let need = |k: &str, code: &'static str| -> R<i64> {
        int(k, 1, MAX_SAFE)?.ok_or_else(|| {
            refuse(
                code,
                &join(&path, k),
                "a rate is a whole number of requests per second, from 1",
            )
        })
    };
    Ok(RateLimits {
        per_target_rps: need("perTargetRps", codes::MISSING_PER_TARGET_RPS)?,
        global_rps: need("globalRps", codes::MISSING_GLOBAL_RPS)?,
        max_payload_bytes: int("maxPayloadBytes", 1, MAX_SAFE)?,
        backoff_on_error_rate_percent: int("backoffOnErrorRatePercent", 0, 100)?,
        health_degradation_stop_basis_points: int("healthDegradationStopBasisPoints", 0, 10_000)?,
    })
}

fn read_stop_conditions(value: Option<&Value>, walk: &mut Walk) -> R<StopConditions> {
    let path = b("stopConditions");
    let Some(value) = value else {
        return Ok(StopConditions::default());
    };
    let obj = read::object(value, &path, "stopConditions")?;
    read::first_unknown(obj, &["onScopeViolation", "onTargetDegradation"], &path)?;
    // Round 15 F15-10: a builder drops a flag written false, as the RoE
    // route leaves it out, and the validator refuses it. A grant whose
    // flags are all dropped leaves stopConditions out (the writer); the
    // empty-object rule below is for a request's own {}.
    let mut flag = |k: &str| -> R<bool> {
        let at = join(&path, k);
        let (on, dropped) =
            names::read_droppable_flag(k, obj.get(k), walk.stage).map_err(|e| e.at(&at))?;
        if dropped {
            walk.rewrites([rewrite(
                vcodes::REWRITE_DROPPED_REDUNDANT,
                vec![at],
                Vec::new(),
            )]);
        }
        Ok(on)
    };
    let s = StopConditions {
        on_scope_violation: flag("onScopeViolation")?,
        on_target_degradation: flag("onTargetDegradation")?,
    };
    if obj.is_empty() {
        if walk.stage == Stage::Validate {
            return Err(refuse(
                vcodes::NOT_CANONICAL,
                &path,
                "an empty stopConditions object is left out",
            ));
        }
        walk.rewrites([rewrite(
            codes::REWRITE_DROPPED_EMPTY,
            vec![path.clone()],
            Vec::new(),
        )]);
    }
    Ok(s)
}

/// `validFrom` and `validUntil` as the envelope read them (round 9 R9-8).
#[derive(Clone, Copy)]
enum Validity<'a> {
    /// Both read: as written (a builder) or canonical (the validator).
    Read(GrantTimeInput, GrantTimeInput),
    /// A builder found a local time with no offset in one or both bounds,
    /// after checking the grammar of the other: both are read in the
    /// window's zone, when the zone is read and before the window's own
    /// bounds.
    InZone(&'a str, &'a str),
}

/// What the envelope gave the body reader.
struct Frame<'a> {
    validity: Validity<'a>,
    times_are_utc: bool,
    has_status: bool,
}

/// The body, and `validFrom` and `validUntil` as read.
type BodyRead = (EngagementBody, (GrantTimeInput, GrantTimeInput));

fn read_body(value: Option<&Value>, frame: &Frame<'_>, walk: &mut Walk) -> R<BodyRead> {
    let Some(value) = value else {
        return Err(refuse(
            codes::MISSING_ENGAGEMENT,
            BODY,
            "credentialSubject.engagement holds the engagement",
        ));
    };
    let obj = read::object(value, BODY, "engagement")?;
    read::first_unknown(
        obj,
        &[
            "actions",
            "assetCriticality",
            "authorization",
            "autonomyLevel",
            "customerReference",
            "dataVersions",
            "engagementId",
            "engagementModel",
            "escalation",
            "hardDeny",
            "hardDenyCategories",
            "rateLimits",
            "roeVersion",
            "statusMaxAgeSeconds",
            "stopConditions",
            "targets",
            "window",
        ],
        BODY,
    )?;
    let stage = walk.stage;
    let engagement_id = read::id_string(
        required(
            obj,
            "engagementId",
            BODY,
            codes::MISSING_ENGAGEMENT_ID,
            "name the engagement",
        )?,
        &b("engagementId"),
        "engagementId",
    )?;
    let roe_version = read::int(
        required(
            obj,
            "roeVersion",
            BODY,
            codes::MISSING_ROE_VERSION,
            "give the RoE version",
        )?,
        1,
        MAX_SAFE,
        &b("roeVersion"),
        vcodes::WRONG_TYPE,
    )?;
    let mp = b("engagementModel");
    let engagement_model = match read::string(
        required(
            obj,
            "engagementModel",
            BODY,
            codes::MISSING_ENGAGEMENT_MODEL,
            ENGAGEMENT_MODELS,
        )?,
        &mp,
        "engagementModel",
    )? {
        "one_time" => EngagementModel::OneTime,
        "recurring" => EngagementModel::Recurring,
        "continuous" => EngagementModel::Continuous,
        "triggered" => EngagementModel::Triggered,
        _ => {
            return Err(refuse(
                codes::ENGAGEMENT_MODEL_UNKNOWN,
                &mp,
                ENGAGEMENT_MODELS,
            ))
        }
    };
    // Round 11 F11-10: text, like approvalReference. It decides nothing, and
    // section 5 compares it as bytes, so a purchase order such as
    // "PO 4500012345" is written as the client has it.
    let customer_reference = obj
        .get("customerReference")
        .map(|v| read::text(v, &b("customerReference"), "customerReference"))
        .transpose()?;
    // dataVersions: the builder writes the running core's (round 7 W16: a
    // request may carry them, as a signed grant does, and they are
    // recomputed).
    let dp = b("dataVersions");
    let data_versions = match stage {
        Stage::Build => {
            if obj.contains_key("dataVersions") {
                walk.rewrites([rewrite(
                    vcodes_rewrite_redundant(),
                    vec![dp.clone()],
                    Vec::new(),
                )]);
            }
            walk.report.builder_filled.push(dp.clone());
            DataVersions::current()
        }
        Stage::Validate => read_data_versions(
            required(
                obj,
                "dataVersions",
                BODY,
                codes::MISSING_DATA_VERSIONS,
                "a grant records the data versions it was built with",
            )?,
            &dp,
        )?,
    };
    let auth = read_authorization(obj.get("authorization"), walk)?;
    // The window (3.3.12 to 3.3.15).
    let wp = b("window");
    let Some(wv) = obj.get("window") else {
        return Err(refuse(
            "missing_window",
            &wp,
            "a grant has a window (SE-001)",
        ));
    };
    let (vf, vu) = match frame.validity {
        Validity::Read(f, u) => (f, u),
        // Round 9 R9-8: a local validity bound is read in the window's zone,
        // after the zone and before the window's own bounds.
        Validity::InZone(f, u) => {
            let zi = time::read_window_zone(wv, &wp).map_err(from_time)?;
            time::parse_validity_in_zone(
                f,
                u,
                &zi.zone,
                frame.times_are_utc,
                "/validFrom",
                "/validUntil",
            )
            .map_err(from_time)?
        }
    };
    let (window, window_value) = match stage {
        Stage::Build => {
            let built = time::build_window(
                wv,
                vf.seconds,
                vu.seconds,
                &WindowBuild {
                    times_are_utc: frame.times_are_utc,
                    input_base: &wp,
                    grant_base: &wp,
                    copied: &[],
                    validity_paths: Some(["/validFrom", "/validUntil"]),
                },
            )
            .map_err(from_time)?;
            walk.rewrites(built.rewrites);
            walk.report.local_times.extend(built.local_times);
            walk.report.builder_filled.extend(built.builder_filled);
            (built.rules, built.value)
        }
        Stage::Validate => (
            time::validate_window(
                wv,
                vf.seconds,
                vu.seconds,
                Some(&data_versions.time_zone),
                &wp,
            )
            .map_err(from_time)?,
            wv.clone(),
        ),
    };
    // delegationMatrix.effectiveFrom is read like validFrom: any offset up
    // to 14:00 and no zone check (round 8 X10), and a local time with no
    // offset in the window's zone (round 9 R9-8). Its local reading, in the
    // window's zone, goes in localTimes.
    let mut authorization = auth.authorization;
    if let (Some((read, path)), Some(d)) = (
        auth.effective_from,
        authorization.delegation_matrix.as_mut(),
    ) {
        let t = match read {
            EffectiveFrom::Read(t) => t,
            EffectiveFrom::InZone(text) => {
                time::parse_grant_time_in_zone(&text, &window.zone, frame.times_are_utc, &path)
                    .map_err(from_time)?
            }
        };
        d.effective_from = t.seconds;
        if stage == Stage::Build {
            if !t.canonical {
                let mut r = rewrite(
                    codes::REWRITE_CONVERTED_TO_UTC,
                    vec![path.clone()],
                    vec![path.clone()],
                );
                r.local = window.zone.local_reading(t.seconds);
                r.utc = Some(time::format_grant_time(t.seconds));
                walk.rewrites([r]);
            }
            if let Some(local) = window.zone.local_reading(t.seconds) {
                walk.report
                    .local_times
                    .push(time::LocalTime { path, local });
            }
        }
    }
    // targets
    let tp = b("targets");
    let t = targets::read_targets(obj.get("targets"), stage, &tp)?;
    walk.rewrites(t.rewrites);
    if stage == Stage::Build {
        walk.report.notes.extend(t.notes);
        walk.report.builder_filled.extend(t.builder_filled);
    }
    let nat64 = t.targets.nat64_prefixes.clone();
    // hardDeny
    let hp = b("hardDeny");
    let Some(hv) = obj.get("hardDeny") else {
        return Err(refuse(
            codes::MISSING_HARD_DENY,
            &hp,
            "hardDeny is always written, as an empty list when nothing is denied",
        ));
    };
    let deny = entries::read_list(
        hv,
        &ListRead {
            stage,
            kind: ListKind::Deny,
            nat64: &nat64,
            input_base: &hp,
            grant_base: &hp,
        },
    )?;
    if stage == Stage::Build {
        walk.report.rewrites.extend(deny.rewrites);
        walk.report.notes.extend(deny.notes);
        walk.report.overlapping_deny.extend(deny.overlaps);
        entries::allow_inside_deny(&t.written, &deny.list.entries, &hp)?;
    }
    let hard_deny_categories = read_categories(obj.get("hardDenyCategories"), &deny.list.entries)?;
    if stage == Stage::Build {
        contradicted_none_in_scope(&hard_deny_categories, &deny.list, &t.targets, &hp)?;
    }
    let hard_deny = deny.list.entries;
    // assetCriticality
    let cp = b("assetCriticality");
    let Some(cv) = obj.get("assetCriticality") else {
        return Err(refuse(
            codes::MISSING_ASSET_CRITICALITY,
            &cp,
            "assetCriticality sets the default level (SE-001)",
        ));
    };
    let cobj = read::object(cv, &cp, "assetCriticality")?;
    read::first_unknown(cobj, &["assets", "default"], &cp)?;
    let default = entries::read_level(
        cobj.get("default"),
        &join(&cp, "default"),
        codes::MISSING_DEFAULT_CRITICALITY,
    )?;
    if default < Level::Production {
        return Err(refuse(
            codes::DEFAULT_BELOW_PRODUCTION,
            &join(&cp, "default"),
            "the default is production, unknown or critical: SE-005 treats unclassified assets \
             at least as production",
        ));
    }
    let mut asset_criticality = Vec::new();
    if let Some(av) = cobj.get("assets") {
        let ap = join(&cp, "assets");
        if av.as_array().is_some_and(Vec::is_empty) {
            if stage == Stage::Validate {
                return Err(refuse(
                    vcodes::NOT_CANONICAL,
                    &ap,
                    "an empty assets list is left out",
                ));
            }
            walk.rewrites([rewrite(
                codes::REWRITE_DROPPED_EMPTY,
                vec![ap.clone()],
                Vec::new(),
            )]);
        } else {
            let crit = entries::read_list(
                av,
                &ListRead {
                    stage,
                    kind: ListKind::Criticality { default },
                    nat64: &nat64,
                    input_base: &ap,
                    grant_base: &ap,
                },
            )?;
            if stage == Stage::Build {
                walk.report.rewrites.extend(crit.rewrites);
                walk.report.notes.extend(crit.notes);
                walk.report.overlapping_criticality.extend(crit.overlaps);
            }
            asset_criticality = crit.list.entries;
        }
    }
    // actions
    let mut action_rewrites = Vec::new();
    let actions = entries::read_actions(
        obj.get("actions"),
        stage,
        &b("actions"),
        &b("actions"),
        &mut action_rewrites,
    )?;
    walk.rewrites(action_rewrites);
    let lp = b("autonomyLevel");
    let autonomy_level = match read::string(
        required(
            obj,
            "autonomyLevel",
            BODY,
            codes::MISSING_AUTONOMY_LEVEL,
            "autonomyLevel is L1 to L4",
        )?,
        &lp,
        "autonomyLevel",
    )? {
        "L1" => AutonomyLevel::L1,
        "L2" => AutonomyLevel::L2,
        "L3" => AutonomyLevel::L3,
        "L4" => AutonomyLevel::L4,
        _ => {
            return Err(refuse(
                codes::AUTONOMY_LEVEL_UNKNOWN,
                &lp,
                "autonomyLevel is L1, L2, L3 or L4",
            ))
        }
    };
    let rate_limits = read_rate_limits(obj.get("rateLimits"))?;
    let escalation = read_escalation(obj.get("escalation"), walk)?;
    let stop_conditions = read_stop_conditions(obj.get("stopConditions"), walk)?;
    let sp = b("statusMaxAgeSeconds");
    let status_max_age_seconds = match obj.get("statusMaxAgeSeconds") {
        // Required with credentialStatus; allowed without it, where it only
        // tightens the chain's limit (3.7 step 4, round 8 X11), as in a
        // sub-grant of a root that has a status entry.
        Some(v) => Some(read::int(v, 1, 604_800, &sp, vcodes::WRONG_TYPE)?),
        None if frame.has_status => {
            return Err(refuse(
                codes::MISSING_STATUS_MAX_AGE,
                &sp,
                "a grant with credentialStatus says how old a status list may be, in \
                 statusMaxAgeSeconds (1 to 604800)",
            ))
        }
        None => None,
    };
    let body = EngagementBody {
        engagement_id,
        roe_version,
        engagement_model,
        customer_reference,
        data_versions,
        authorization,
        window,
        window_value,
        targets: t.targets,
        hard_deny,
        hard_deny_categories,
        default_criticality: default,
        asset_criticality,
        actions,
        autonomy_level,
        rate_limits,
        escalation,
        stop_conditions,
        status_max_age_seconds,
    };
    Ok((body, (vf, vu)))
}

fn vcodes_rewrite_redundant() -> &'static str {
    names::codes::REWRITE_DROPPED_REDUNDANT
}

/// The checks that need the whole value: unknown members at the top level,
/// the envelope, the body, `credentialStatus` and `proof`.
fn walk_grant(input: &Value, stage: Stage) -> R<(Grant, Report)> {
    let Some(obj) = input.as_object() else {
        return Err(refuse(
            codes::NOT_AN_OBJECT,
            "",
            "a grant or request is a JSON object at its top level",
        ));
    };
    let mut walk = Walk {
        stage,
        report: Report::default(),
    };
    let allowed: &[&str] = match stage {
        Stage::Build => &[
            "@context",
            "credentialStatus",
            "credentialSubject",
            "id",
            "issuer",
            "proof",
            "timesAreUtc",
            "type",
            "validFrom",
            "validUntil",
        ],
        Stage::Validate => &[
            "@context",
            "credentialStatus",
            "credentialSubject",
            "id",
            "issuer",
            "proof",
            "type",
            "validFrom",
            "validUntil",
        ],
    };
    read::first_unknown(obj, allowed, "")?;
    let validate = stage == Stage::Validate;
    envelope::context(obj.get("@context"), validate)?;
    envelope::types(obj.get("type"), validate)?;
    let id = envelope::grant_id(obj.get("id"))?;
    let issuer = match obj.get("issuer") {
        None => {
            return Err(refuse(
                codes::MISSING_ISSUER,
                "/issuer",
                "a grant names its issuer, the client's DID",
            ))
        }
        Some(v) => envelope::did_member(v, "/issuer", "issuer", stage)?,
    };
    let from = match obj.get("validFrom") {
        None => {
            return Err(refuse(
                codes::MISSING_VALID_FROM,
                "/validFrom",
                "a grant has validFrom",
            ))
        }
        Some(v) => read::string(v, "/validFrom", "validFrom")?,
    };
    let until = match obj.get("validUntil") {
        None => {
            return Err(refuse(
                codes::MISSING_VALID_UNTIL,
                "/validUntil",
                "a grant has validUntil",
            ))
        }
        Some(v) => read::string(v, "/validUntil", "validUntil")?,
    };
    let validity = match stage {
        Stage::Build => {
            // Round 9 R9-8: the grammar of each bound is checked here, in the
            // walk order; a local time with no offset is read in the window's
            // zone (read_body).
            let local = [from, until].map(time::is_local_time_text);
            for (text, path, is_local) in [
                (from, "/validFrom", local[0]),
                (until, "/validUntil", local[1]),
            ] {
                if !is_local {
                    time::parse_grant_time_input(text, path).map_err(from_time)?;
                }
            }
            if local.contains(&true) {
                Validity::InZone(from, until)
            } else {
                let (f, u) = time::parse_validity_input(from, until, "/validFrom", "/validUntil")
                    .map_err(from_time)?;
                Validity::Read(f, u)
            }
        }
        Stage::Validate => {
            let (f, u) = time::parse_validity(from, until, "/validFrom", "/validUntil")
                .map_err(from_time)?;
            let canonical = |seconds| GrantTimeInput {
                seconds,
                offset_seconds: 0,
                canonical: true,
            };
            Validity::Read(canonical(f), canonical(u))
        }
    };
    let times_are_utc = match obj.get("timesAreUtc") {
        None => false,
        Some(Value::Bool(v)) => *v,
        Some(v) => {
            return Err(refuse(
                vcodes::WRONG_TYPE,
                "/timesAreUtc",
                format!("timesAreUtc is true or false, not {}", read::type_name(v)),
            ))
        }
    };
    // credentialSubject
    let Some(csv) = obj.get("credentialSubject") else {
        return Err(refuse(
            codes::MISSING_CREDENTIAL_SUBJECT,
            "/credentialSubject",
            "a grant has credentialSubject",
        ));
    };
    let cs = read::object(csv, "/credentialSubject", "credentialSubject")?;
    let cs_allowed: &[&str] = match stage {
        Stage::Build => &["engagement", "engagementProfile", "id"],
        Stage::Validate => &[
            "engagement",
            "engagementProfile",
            "id",
            "parentEngagementDigest",
        ],
    };
    read::first_unknown(cs, cs_allowed, "/credentialSubject")?;
    let operator: CheckedDid = match cs.get("id") {
        None => {
            return Err(refuse(
                codes::MISSING_OPERATOR,
                "/credentialSubject/id",
                "credentialSubject.id is the DID the grant authorizes",
            ))
        }
        Some(v) => envelope::did_member(v, "/credentialSubject/id", "credentialSubject.id", stage)?,
    };
    if operator.did == issuer.did {
        return Err(refuse(
            codes::GRANT_TO_SELF,
            "/credentialSubject/id",
            "a grant authorizes another party; the issuer cannot grant to itself",
        ));
    }
    let pp = "/credentialSubject/engagementProfile";
    match cs.get("engagementProfile") {
        None if validate => {
            return Err(refuse(
                codes::MISSING_ENGAGEMENT_PROFILE,
                pp,
                format!("a grant names its profile, {}", super::PROFILE),
            ))
        }
        Some(v) if v.as_str() != Some(super::PROFILE) => {
            return Err(refuse(
                codes::PROFILE_UNSUPPORTED,
                pp,
                format!("this core reads profile {} only", super::PROFILE),
            ));
        }
        _ => {}
    }
    let parent_engagement_digest = cs
        .get("parentEngagementDigest")
        .map(|v| {
            read::digest(
                v,
                "/credentialSubject/parentEngagementDigest",
                "parentEngagementDigest",
            )
        })
        .transpose()?;
    let frame = Frame {
        validity,
        times_are_utc,
        has_status: obj.contains_key("credentialStatus"),
    };
    let (engagement, (valid_from, valid_until)) =
        read_body(cs.get("engagement"), &frame, &mut walk)?;
    let credential_status = match obj.get("credentialStatus") {
        None => Vec::new(),
        Some(v) => envelope::credential_status(v, stage)?,
    };
    // proof: a builder drops it (round 7 W16); the validator reads its shape
    // only, and 3.6's checks read the rest.
    if let Some(p) = obj.get("proof") {
        match stage {
            Stage::Build => walk.rewrites([rewrite(
                vcodes_rewrite_redundant(),
                vec!["/proof".into()],
                Vec::new(),
            )]),
            Stage::Validate => super::proofs::check_shape(p)?,
        }
    }
    let grant = Grant {
        id,
        issuer: issuer.did.clone(),
        operator: operator.did.clone(),
        valid_from: valid_from.seconds,
        valid_until: valid_until.seconds,
        credential_status,
        parent_engagement_digest,
        engagement,
    };
    if stage == Stage::Build {
        let report = &mut walk.report;
        for (did, path) in [(&issuer, "/issuer"), (&operator, "/credentialSubject/id")] {
            if did.lowered {
                report.rewrites.push(rewrite(
                    names::codes::REWRITE_LOWERED,
                    vec![path.into()],
                    vec![path.into()],
                ));
            }
            if let Some(host) = &did.host {
                let hits: Vec<String> = targets::domains_matching(&grant.engagement.targets, host)
                    .map(|(k, _)| read::at(&join(&b("targets"), "assets"), k))
                    .collect();
                if !hits.is_empty() {
                    let mut paths = hits;
                    paths.push(path.into());
                    report.notes.push(Note::new(
                        codes::NOTE_ISSUER_HOST_IN_SCOPE,
                        paths,
                        "this DID's host is in scope, so its key document is reachable by \
                         testing; pin its keys at the enforcement point, never resolve them",
                    ));
                }
            }
        }
        for (t, path) in [(valid_from, "/validFrom"), (valid_until, "/validUntil")] {
            if !t.canonical {
                let mut r = rewrite(
                    codes::REWRITE_CONVERTED_TO_UTC,
                    vec![path.into()],
                    vec![path.into()],
                );
                r.local = grant.engagement.window.zone.local_reading(t.seconds);
                r.utc = Some(time::format_grant_time(t.seconds));
                report.rewrites.push(r);
            }
        }
        let crit = &grant.engagement.asset_criticality;
        let default = grant.engagement.default_criticality;
        let below = |e: &Entry| matches!(e.kind, entries::EntryKind::Criticality(l) if l < default);
        let lowering_range = crit
            .iter()
            .any(|e| below(e) && matches!(e.target, EntryTarget::Range(_)));
        if !lowering_range {
            for (k, e) in crit.iter().enumerate() {
                if below(e) && e.selector().is_some() {
                    report.notes.push(Note::new(
                        codes::NOTE_CRITICALITY_NEVER_EFFECTIVE,
                        vec![read::at(&join(&b("assetCriticality"), "assets"), k)],
                        "this below-default name never lowers a network target: the target's \
                         address stays at the default, since no ipRange entry lowers it",
                    ));
                }
            }
        }
        // Round 13 F13-10 (conformance L8): the note fires on every root
        // this builder writes, because a gateway that has loaded a root
        // refuses another root at the same engagementId and roeVersion with
        // a different digest, whatever its status entry (A16-24). Round 7
        // W18 and round 8 X14 add the signed-root text when the request
        // carries a proof.
        const EVERY_ROOT: &str = "a corrected root needs a higher roeVersion at any gateway that \
                                  has loaded this one, with or without a status entry (A16-24); \
                                  in the RoE route that means a new roe_version";
        const NO_STATUS: &str = "add credentialStatus, so you can end an old root yourself";
        const FROM_SIGNED: &str = "this came from a signed root: if it replaces that root, give \
                                   it a new id, a higher roeVersion and its own credentialStatus \
                                   entry, then end the old entry";
        let mut detail = EVERY_ROOT.to_string();
        if grant.credential_status.is_empty() {
            detail.push_str("; ");
            detail.push_str(NO_STATUS);
        }
        if obj.contains_key("proof") {
            detail.push_str("; ");
            detail.push_str(FROM_SIGNED);
        }
        report.notes.push(Note::new(
            codes::NOTE_ROOT_NEEDS_NEW_VERSION,
            vec![String::new()],
            detail,
        ));
        report.hard_deny_categories = SE009_GROUPS
            .iter()
            .zip(&grant.engagement.hard_deny_categories)
            .map(|((group, apts), (_, value))| CategoryLine {
                group,
                apts,
                value: (*value).into(),
            })
            .collect();
        report.finish();
    }
    Ok((grant, walk.report))
}

/// Build the canonical grant from a request.
pub(super) fn build(request: &Value) -> R<(Value, Report)> {
    let (grant, report) = walk_grant(request, Stage::Build)?;
    Ok((grant.to_json(), report))
}

/// Validate a grant and return its typed form.
pub(super) fn validate(input: &Value) -> R<Grant> {
    let (grant, _) = walk_grant(input, Stage::Validate)?;
    // Whatever no member check caught: the whole grant must be the one a
    // builder writes (the proof aside).
    let mut content = input.as_object().cloned().unwrap_or_default();
    content.remove("proof");
    read::require_canonical(&grant.to_json(), &Value::Object(content), "", "the grant")?;
    Ok(grant)
}
