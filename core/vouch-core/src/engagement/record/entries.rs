//! Deny entries (3.3.10), criticality entries (3.3.11), the action lists and
//! the four class lists. Kept in their own module because later design
//! rounds may still change them.
//!
//! Equal entries follow rules (a), (b) and (c) of 3.3.10, in round 7's
//! order (W6, W7): each selector is read and capped to the room below its
//! name first; then a builder applies (a) and (b) and sorts; then
//! `duplicate_entry` is checked over the list to be signed, then (c)
//! (`equal_entries_overlap`), each naming the first offending entry in
//! canonical order. The validator refuses a list that (a) or (b) would
//! change (`not_canonical`), then runs both checks on the signed list the
//! same way.

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::collections::{BTreeMap, BTreeSet};
use core::cmp::Ordering;

use serde_json::{json, Map, Value};

use super::codes;
use super::read::{self, join, refuse, R};
use super::report::{rewrite, Note};
use crate::engagement::addresses::{
    self, aggregate_by, check_prefix_carrying, parse_prefix, require_canonical_prefix, Address,
    Prefix, PrefixRole,
};
use crate::engagement::names::{
    self, check_domain_selector, codes as vcodes, depth_bound, domain_shorthand,
    read_shared_address, read_true_flag, shorthand_family, DomainSelector, DomainSelectorFields,
    EntryRole, SharedAddress, ShorthandFamily, ShorthandList, Stage, WildcardPolicy,
};
use crate::engagement::time::Rewrite;

/// The most entries in `hardDeny` and in `assetCriticality.assets`, after
/// canonicalization (3.9).
pub const MAX_ENTRIES: usize = super::MAX_ENTRIES;

/// The most pairs the report's `overlappingDeny` or
/// `overlappingCriticality` lists. Past it a builder refuses the request
/// (`list_too_long`), so the report stays bounded.
pub const MAX_OVERLAP_PAIRS: usize = 65_536;

/// SE-009's groups as deny categories, plus `other` (3.3.10).
pub const DENY_CATEGORIES: [&str; 7] = [
    "control_system",
    "critical_infrastructure",
    "financial_transaction",
    "identity_provider",
    "other",
    "pii_phi_datastore",
    "production_database",
];

// =============================================================================
// Levels
// =============================================================================

/// A criticality level (3.3.11), in order: `non_production` < `production`
/// < `unknown` < `critical`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    NonProduction,
    Production,
    Unknown,
    Critical,
}

impl Level {
    /// The level a token names, if any.
    pub fn parse(token: &str) -> Option<Level> {
        match token {
            "non_production" => Some(Level::NonProduction),
            "production" => Some(Level::Production),
            "unknown" => Some(Level::Unknown),
            "critical" => Some(Level::Critical),
            _ => None,
        }
    }

    /// The level's token.
    pub fn as_str(self) -> &'static str {
        match self {
            Level::NonProduction => "non_production",
            Level::Production => "production",
            Level::Unknown => "unknown",
            Level::Critical => "critical",
        }
    }
}

/// Read a level token (`wrong_type`, `criticality_unknown`).
pub(super) fn read_level(value: Option<&Value>, path: &str, missing: &'static str) -> R<Level> {
    let Some(v) = value else {
        return Err(refuse(
            missing,
            path,
            "name a level: non_production, production, unknown or critical",
        ));
    };
    let s = read::string(v, path, "a criticality level")?;
    Level::parse(s).ok_or_else(|| {
        refuse(
            codes::CRITICALITY_UNKNOWN,
            path,
            "a criticality level is non_production, production, unknown or critical",
        )
    })
}

// =============================================================================
// Entries
// =============================================================================

/// What a deny or criticality entry protects.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum EntryTarget {
    /// A domain selector, with a deny entry's shared-address mark.
    Domain {
        selector: DomainSelector,
        shared: Option<SharedAddress>,
    },
    /// An `ipRange` selector.
    Range(Prefix),
}

impl EntryTarget {
    fn to_json(&self) -> Value {
        match self {
            EntryTarget::Domain { selector, shared } => {
                let mut m = Map::new();
                m.insert("kind".into(), json!("domain"));
                m.insert("name".into(), json!(selector.name));
                m.insert("wildcardPolicy".into(), json!(selector.policy.as_str()));
                if let Some(d) = selector.max_depth {
                    m.insert("maxDepth".into(), json!(d));
                }
                if let Some(s) = shared {
                    m.insert("sharedAddress".into(), s.to_json());
                }
                Value::Object(m)
            }
            EntryTarget::Range(p) => json!({"kind": "ipRange", "prefix": p.canonical_text()}),
        }
    }

    /// The same target, compared as entries match (3.4): the selector's
    /// shape or the prefix. The shared-address mark is not part of it.
    fn same(&self, other: &EntryTarget) -> bool {
        match (self, other) {
            (EntryTarget::Domain { selector: a, .. }, EntryTarget::Domain { selector: b, .. }) => {
                a == b
            }
            (EntryTarget::Range(a), EntryTarget::Range(b)) => a == b,
            _ => false,
        }
    }

    /// Selector order (3.4): domains first, by name, policy and `maxDepth`;
    /// then prefixes, IPv4 first, by address and length.
    fn cmp_order(&self, other: &EntryTarget) -> Ordering {
        match (self, other) {
            (EntryTarget::Domain { selector: a, .. }, EntryTarget::Domain { selector: b, .. }) => {
                a.cmp(b)
            }
            (EntryTarget::Range(a), EntryTarget::Range(b)) => a.cmp(b),
            (EntryTarget::Domain { .. }, EntryTarget::Range(_)) => Ordering::Less,
            (EntryTarget::Range(_), EntryTarget::Domain { .. }) => Ordering::Greater,
        }
    }
}

/// What an entry says: a deny entry's reason and categories, or a
/// criticality level.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum EntryKind {
    Deny {
        reason: String,
        categories: Vec<String>,
    },
    Criticality(Level),
}

/// A deny entry or a criticality entry.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Entry {
    pub target: EntryTarget,
    pub kind: EntryKind,
    /// The entry's listed addresses, aggregated (3.3.10).
    pub addresses: Vec<Prefix>,
    /// The client's signed statement that the entry is protected by name only.
    pub addresses_unknown: bool,
}

impl Entry {
    /// The entry's canonical JSON.
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("target".into(), self.target.to_json());
        match &self.kind {
            EntryKind::Deny { reason, categories } => {
                m.insert("reason".into(), json!(reason));
                if !categories.is_empty() {
                    m.insert("categories".into(), json!(categories));
                }
            }
            EntryKind::Criticality(level) => {
                m.insert("criticality".into(), json!(level.as_str()));
            }
        }
        if !self.addresses.is_empty() {
            m.insert(
                "addresses".into(),
                Value::Array(
                    self.addresses
                        .iter()
                        .map(|p| Value::String(p.canonical_text()))
                        .collect(),
                ),
            );
        }
        if self.addresses_unknown {
            m.insert("addressesUnknown".into(), Value::Bool(true));
        }
        Value::Object(m)
    }

    /// The key of 3.3.10's equality (Y9, W5): a deny entry's reason,
    /// categories, shared-address mark and `addressesUnknown`; a
    /// criticality entry's level and `addressesUnknown`.
    fn group_key(&self) -> String {
        let shared = match &self.target {
            EntryTarget::Domain {
                shared: Some(s), ..
            } => s.to_json(),
            _ => Value::Null,
        };
        let v = match &self.kind {
            EntryKind::Deny { reason, categories } => json!({
                "reason": reason,
                "categories": categories,
                "shared": shared,
                "unknown": self.addresses_unknown,
            }),
            EntryKind::Criticality(level) => json!({
                "level": level.as_str(),
                "unknown": self.addresses_unknown,
            }),
        };
        crate::jcs::canonicalize_to_string(&v)
    }

    /// The order of the deny and criticality lists (3.4): selector order,
    /// then a deny entry's reason and categories, then the JCS bytes.
    fn cmp_order(&self, other: &Entry) -> Ordering {
        self.target
            .cmp_order(&other.target)
            .then_with(|| match (&self.kind, &other.kind) {
                (
                    EntryKind::Deny {
                        reason: ra,
                        categories: ca,
                    },
                    EntryKind::Deny {
                        reason: rb,
                        categories: cb,
                    },
                ) => ra.as_bytes().cmp(rb.as_bytes()).then_with(|| ca.cmp(cb)),
                _ => Ordering::Equal,
            })
            .then_with(|| {
                crate::jcs::canonicalize_to_string(&self.to_json())
                    .cmp(&crate::jcs::canonicalize_to_string(&other.to_json()))
            })
    }

    /// Every block the entry matches addresses through: its prefix, or its
    /// listed addresses.
    pub fn blocks(&self) -> Vec<Prefix> {
        match &self.target {
            EntryTarget::Range(p) => vec![*p],
            EntryTarget::Domain { .. } => self.addresses.clone(),
        }
    }

    /// The selector, for a domain entry.
    pub fn selector(&self) -> Option<&DomainSelector> {
        match &self.target {
            EntryTarget::Domain { selector, .. } => Some(selector),
            EntryTarget::Range(_) => None,
        }
    }
}

/// Which list is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ListKind {
    Deny,
    Criticality { default: Level },
}

/// How a list is read.
#[derive(Clone, Copy, Debug)]
pub(super) struct ListRead<'a> {
    pub stage: Stage,
    pub kind: ListKind,
    pub nat64: &'a [Prefix],
    /// The list's pointer (request or grant).
    pub input_base: &'a str,
    /// The list's grant pointer.
    pub grant_base: &'a str,
}

/// A rewrite found while reading one entry, placed once the entry's grant
/// position is known: `suffix` is the member path inside the entry, or None
/// for a drop.
#[derive(Clone, Debug)]
struct Pending {
    kind: &'static str,
    input: String,
    suffix: Option<String>,
}

/// One entry as read, before (a) and (b).
#[derive(Clone, Debug)]
struct ReadEntry {
    entry: Entry,
    /// Its input index.
    input: usize,
    pending: Vec<Pending>,
    notes: Vec<&'static str>,
}

/// A list after (a), (b) and sorting, with where each entry came from.
#[derive(Clone, Debug, Default)]
pub(super) struct EntryList {
    pub entries: Vec<Entry>,
    /// For each entry, the input indexes it came from, sorted.
    pub sources: Vec<Vec<usize>>,
}

fn role_of(kind: ListKind, level: Option<Level>) -> EntryRole {
    match (kind, level) {
        (ListKind::Deny, _) => EntryRole::Deny,
        (ListKind::Criticality { default }, Some(l)) if l >= default => {
            EntryRole::CriticalityAtOrAboveDefault
        }
        _ => EntryRole::CriticalityBelowDefault,
    }
}

fn prefix_role(role: EntryRole) -> PrefixRole {
    match role {
        EntryRole::Deny => PrefixRole::Deny,
        EntryRole::CriticalityAtOrAboveDefault => PrefixRole::CriticalityAtOrAboveDefault,
        EntryRole::CriticalityBelowDefault => PrefixRole::CriticalityBelowDefault,
        EntryRole::Allow => PrefixRole::Allow,
    }
}

/// Members a selector object in a deny or criticality entry may name. The
/// allow-only members are read so their own rules refuse them.
const SELECTOR_MEMBERS: [&str; 7] = [
    "approvalReference",
    "kind",
    "maxDepth",
    "name",
    "sharedAddress",
    "thirdPartyAuthorization",
    "wildcardPolicy",
];

/// Read the `kind` of a selector object (`missing_member` when absent, round
/// 9 R9-4; `kind_not_in_profile` when not a profile-1 kind).
pub(super) fn selector_kind(obj: &Map<String, Value>, path: &str) -> R<names::SelectorKind> {
    let kp = join(path, "kind");
    match obj.get("kind") {
        None => Err(refuse(
            vcodes::MISSING_MEMBER,
            &kp,
            "a selector names its kind: domain or ipRange",
        )),
        Some(v) => {
            let s = read::string(v, &kp, "kind")?;
            names::SelectorKind::parse(s).map_err(|e| e.at(&kp))
        }
    }
}

/// The checked target of an entry and what reading it changed.
struct ReadTarget {
    target: EntryTarget,
    pending: Vec<Pending>,
    notes: Vec<&'static str>,
}

/// Read a domain selector object's members and run 3.3.2 on it.
pub(super) fn domain_fields<'a>(
    obj: &'a Map<String, Value>,
    path: &str,
) -> R<(&'a str, &'a str, Option<i64>)> {
    let name = match obj.get("name") {
        None => {
            return Err(refuse(
                vcodes::MISSING_MEMBER,
                &join(path, "name"),
                "a domain selector names its host",
            ))
        }
        Some(v) => read::string(v, &join(path, "name"), "name")?,
    };
    let policy = match obj.get("wildcardPolicy") {
        None => {
            return Err(refuse(
                codes::MISSING_WILDCARD_POLICY,
                &join(path, "wildcardPolicy"),
                "a domain selector names its wildcardPolicy: exact_only, single_level, \
                 all_subdomains or name_and_subdomains",
            ))
        }
        Some(v) => read::string(v, &join(path, "wildcardPolicy"), "wildcardPolicy")?,
    };
    let max_depth = match obj.get("maxDepth") {
        None => None,
        Some(v) => Some(read::int(
            v,
            i64::MIN,
            i64::MAX,
            &join(path, "maxDepth"),
            vcodes::WRONG_TYPE,
        )?),
    };
    Ok((name, policy, max_depth))
}

fn read_target(value: &Value, path: &str, role: EntryRole, rd: &ListRead<'_>) -> R<ReadTarget> {
    let list = match role {
        EntryRole::Deny => ShorthandList::HardDeny,
        EntryRole::CriticalityAtOrAboveDefault => ShorthandList::Criticality {
            at_or_above_default: true,
        },
        _ => ShorthandList::Criticality {
            at_or_above_default: false,
        },
    };
    let mut pending = Vec::new();
    if let Value::String(text) = value {
        if rd.stage == Stage::Validate {
            return Err(refuse(
                vcodes::NOT_CANONICAL,
                path,
                "a grant writes every target as a selector object; strings are builder shorthand",
            ));
        }
        return match shorthand_family(text) {
            ShorthandFamily::Prefix | ShorthandFamily::Address => {
                let p = addresses::shorthand_prefix(text).map_err(|e| e.at(path))?;
                Ok(ReadTarget {
                    target: EntryTarget::Range(p),
                    pending,
                    notes: Vec::new(),
                })
            }
            ShorthandFamily::Name => {
                let s = domain_shorthand(text, list).map_err(|e| e.at(path))?;
                if s.widened_deny {
                    pending.push(Pending {
                        kind: names::codes::REWRITE_WIDENED_DENY,
                        input: path.to_string(),
                        suffix: Some("/target".into()),
                    });
                }
                if s.checked.lowered {
                    pending.push(Pending {
                        kind: names::codes::REWRITE_LOWERED,
                        input: path.to_string(),
                        suffix: Some("/target/name".into()),
                    });
                }
                if s.checked.capped_from.is_some() {
                    pending.push(Pending {
                        kind: names::codes::REWRITE_MAX_DEPTH_CAPPED,
                        input: path.to_string(),
                        suffix: Some("/target".into()),
                    });
                }
                Ok(ReadTarget {
                    target: EntryTarget::Domain {
                        selector: s.checked.selector,
                        shared: None,
                    },
                    pending,
                    notes: s.checked.notes,
                })
            }
        };
    }
    let obj = read::object(value, path, "a target")?;
    match selector_kind(obj, path)? {
        names::SelectorKind::Domain => {
            if obj.contains_key("services") {
                return Err(refuse(
                    vcodes::SERVICES_NOT_APPLICABLE,
                    &join(path, "services"),
                    "a deny or criticality entry covers every service; remove services",
                ));
            }
            read::first_unknown(obj, &SELECTOR_MEMBERS, path)?;
            let (name, policy, max_depth) = domain_fields(obj, path)?;
            let fields = DomainSelectorFields {
                name,
                wildcard_policy: policy,
                max_depth,
                approval_reference: obj.contains_key("approvalReference"),
                third_party_authorization: obj.contains_key("thirdPartyAuthorization"),
                shared_address: obj.contains_key("sharedAddress"),
            };
            let checked = check_domain_selector(&fields, role, rd.stage).map_err(|e| e.at(path))?;
            let shared = match obj.get("sharedAddress") {
                None => None,
                Some(v) => {
                    let sp = join(path, "sharedAddress");
                    let r = read_shared_address(v, rd.stage).map_err(|e| e.at(&sp))?;
                    // Round 8 X16: a host the entry itself matches is always
                    // denied, so the mark cannot be what was meant there.
                    if let Some(k) = r
                        .value
                        .hosts
                        .iter()
                        .position(|h| checked.selector.matches(h))
                    {
                        return Err(refuse(
                            vcodes::SELECTOR_FORM_NOT_ALLOWED,
                            &format!("{sp}/hosts/{}", r.host_sources[k]),
                            "the entry always denies this host; remove it, or deny a narrower \
                             name",
                        ));
                    }
                    // Round 8 X1: the mark's addresses follow the deny-prefix
                    // rules, the carrying-range check included.
                    for (k, b) in r.value.addresses.iter().enumerate() {
                        check_prefix_carrying(*b, PrefixRole::EntryAddresses, rd.nat64).map_err(
                            |e| e.at(&format!("{sp}/addresses/{}", r.address_sources[k])),
                        )?;
                    }
                    if r.addresses_merged {
                        pending.push(Pending {
                            kind: names::codes::REWRITE_MERGED,
                            input: format!("{sp}/addresses"),
                            suffix: Some("/target/sharedAddress/addresses".into()),
                        });
                    }
                    for i in &r.lowered {
                        pending.push(Pending {
                            kind: names::codes::REWRITE_LOWERED,
                            input: format!("{sp}/hosts/{i}"),
                            suffix: Some("/target/sharedAddress/hosts".into()),
                        });
                    }
                    for i in &r.dropped {
                        pending.push(Pending {
                            kind: codes::REWRITE_DROPPED_DUPLICATE,
                            input: format!("{sp}/hosts/{i}"),
                            suffix: None,
                        });
                    }
                    Some(r.value)
                }
            };
            if checked.lowered {
                pending.push(Pending {
                    kind: names::codes::REWRITE_LOWERED,
                    input: join(path, "name"),
                    suffix: Some("/target/name".into()),
                });
            }
            if checked.capped_from.is_some() {
                pending.push(Pending {
                    kind: names::codes::REWRITE_MAX_DEPTH_CAPPED,
                    input: path.to_string(),
                    suffix: Some("/target".into()),
                });
            }
            Ok(ReadTarget {
                target: EntryTarget::Domain {
                    selector: checked.selector,
                    shared,
                },
                pending,
                notes: checked.notes,
            })
        }
        names::SelectorKind::IpRange => {
            if obj.contains_key("services") {
                return Err(refuse(
                    vcodes::SERVICES_NOT_APPLICABLE,
                    &join(path, "services"),
                    "a deny or criticality entry covers every service; remove services",
                ));
            }
            read::first_unknown(obj, &["kind", "prefix"], path)?;
            let pp = join(path, "prefix");
            let text = match obj.get("prefix") {
                None => {
                    return Err(refuse(
                        vcodes::MISSING_MEMBER,
                        &pp,
                        "an ipRange selector names its prefix",
                    ))
                }
                Some(v) => read::string(v, &pp, "prefix")?,
            };
            let p = parse_prefix(text).map_err(|e| e.at(&pp))?;
            if rd.stage == Stage::Validate {
                require_canonical_prefix(text, p).map_err(|e| e.at(&pp))?;
                // In a grant the entry is already canonical, so its carrying
                // check runs here; a builder runs it after (a).
                check_prefix_carrying(p, prefix_role(role), rd.nat64).map_err(|e| e.at(&pp))?;
            }
            Ok(ReadTarget {
                target: EntryTarget::Range(p),
                pending,
                notes: Vec::new(),
            })
        }
    }
}

fn read_categories(value: &Value, path: &str, stage: Stage) -> R<(Vec<String>, Vec<Pending>)> {
    let items = read::list(value, path, "categories")?;
    let mut found: Vec<(String, usize)> = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let ip = read::at(path, i);
        let s = read::string(item, &ip, "a category")?;
        if !DENY_CATEGORIES.contains(&s) {
            return Err(refuse(
                codes::DENY_CATEGORY_UNKNOWN,
                &ip,
                format!(
                    "a deny category is one of SE-009's groups or other: {}",
                    DENY_CATEGORIES.join(", ")
                ),
            ));
        }
        found.push((s.to_string(), i));
    }
    let mut pending = Vec::new();
    if found.is_empty() {
        if stage == Stage::Validate {
            return Err(refuse(
                vcodes::NOT_CANONICAL,
                path,
                "an empty categories list is left out",
            ));
        }
        pending.push(Pending {
            kind: codes::REWRITE_DROPPED_EMPTY,
            input: path.to_string(),
            suffix: None,
        });
        return Ok((Vec::new(), pending));
    }
    let mut sorted = found.clone();
    sorted.sort();
    let mut out: Vec<String> = Vec::with_capacity(sorted.len());
    for (s, i) in &sorted {
        if out.last() == Some(s) {
            pending.push(Pending {
                kind: codes::REWRITE_DROPPED_DUPLICATE,
                input: read::at(path, *i),
                suffix: None,
            });
        } else {
            out.push(s.clone());
        }
    }
    if stage == Stage::Validate {
        if let Some(i) = (0..found.len()).find(|&i| out.get(i) != Some(&found[i].0)) {
            return Err(refuse(
                vcodes::NOT_CANONICAL,
                &read::at(path, i),
                "categories are sorted, each once",
            ));
        }
    }
    Ok((out, pending))
}

fn read_entry(value: &Value, index: usize, rd: &ListRead<'_>) -> R<ReadEntry> {
    let path = read::at(rd.input_base, index);
    let obj = read::object(value, &path, "an entry")?;
    let (allowed, level): (&[&str], Option<Level>) = match rd.kind {
        ListKind::Deny => (
            &[
                "addresses",
                "addressesUnknown",
                "categories",
                "reason",
                "target",
            ],
            None,
        ),
        ListKind::Criticality { .. } => (
            &["addresses", "addressesUnknown", "criticality", "target"],
            None,
        ),
    };
    read::first_unknown(obj, allowed, &path)?;
    let level = match rd.kind {
        ListKind::Deny => level,
        ListKind::Criticality { .. } => Some(read_level(
            obj.get("criticality"),
            &join(&path, "criticality"),
            codes::MISSING_MEMBER,
        )?),
    };
    let role = role_of(rd.kind, level);
    let tp = join(&path, "target");
    let Some(tv) = obj.get("target") else {
        return Err(refuse(
            vcodes::MISSING_MEMBER,
            &tp,
            "each entry has a target: a selector object, or in a request a name, address or \
             prefix",
        ));
    };
    let target = read_target(tv, &tp, role, rd)?;
    let mut pending = target.pending;
    let kind = match rd.kind {
        ListKind::Deny => {
            let rp = join(&path, "reason");
            let reason = match obj.get("reason") {
                None => {
                    return Err(refuse(
                        codes::MISSING_MEMBER,
                        &rp,
                        "each deny entry gives its reason, as text",
                    ))
                }
                Some(v) => read::text(v, &rp, "reason")?,
            };
            let categories = match obj.get("categories") {
                None => Vec::new(),
                Some(v) => {
                    let (c, p) = read_categories(v, &join(&path, "categories"), rd.stage)?;
                    pending.extend(p);
                    c
                }
            };
            EntryKind::Deny { reason, categories }
        }
        ListKind::Criticality { .. } => EntryKind::Criticality(level.unwrap_or(Level::Unknown)),
    };
    // The address rule (3.3.10, round 7 W2).
    let unknown = read_true_flag("addressesUnknown", obj.get("addressesUnknown"))
        .map_err(|e| e.at(&join(&path, "addressesUnknown")))?;
    let ap = join(&path, "addresses");
    let listed = obj.get("addresses");
    let is_domain = matches!(target.target, EntryTarget::Domain { .. });
    let needs = is_domain && role != EntryRole::CriticalityBelowDefault;
    if listed.is_some() && unknown {
        return Err(refuse(
            codes::ENTRY_ADDRESSES_INVALID,
            &ap,
            "write addresses or addressesUnknown, not both",
        ));
    }
    if !needs && (listed.is_some() || unknown) {
        let member = if unknown {
            "addressesUnknown"
        } else {
            "addresses"
        };
        return Err(refuse(
            codes::ENTRY_ADDRESSES_INVALID,
            &join(&path, member),
            "only a domain deny entry, or a domain criticality entry at or above the default, \
             lists its addresses",
        ));
    }
    if needs && listed.is_none() && !unknown {
        return Err(refuse(
            vcodes::MISSING_ENTRY_ADDRESSES,
            &ap,
            "a domain deny entry, or a domain criticality entry at or above the default, lists \
             every address the asset answers at in addresses (both IPv4 and IPv6, and every \
             edge or front end), or carries addressesUnknown: true when the client does not know \
             them",
        ));
    }
    let mut addresses = Vec::new();
    if let Some(v) = listed {
        let items = read::list(v, &ap, "addresses")?;
        let mut texts = Vec::with_capacity(items.len());
        for (i, item) in items.iter().enumerate() {
            texts.push(read::string(item, &read::at(&ap, i), "an address prefix")?);
        }
        match rd.stage {
            Stage::Validate => {
                addresses =
                    addresses::validate_entry_addresses(&texts, rd.nat64).map_err(|e| e.at(&ap))?;
            }
            Stage::Build => {
                if texts.is_empty() {
                    return Err(refuse(
                        vcodes::MISSING_ENTRY_ADDRESSES,
                        &ap,
                        "addresses is a non-empty list of prefixes",
                    ));
                }
                let mut address_inputs = Vec::with_capacity(texts.len());
                for (i, t) in texts.iter().enumerate() {
                    address_inputs.push(parse_prefix(t).map_err(|e| e.at(&read::at(&ap, i)))?);
                }
                addresses = addresses::aggregate(&address_inputs);
                let changed = addresses.len() != texts.len()
                    || addresses
                        .iter()
                        .zip(&texts)
                        .any(|(p, t)| p.canonical_text() != *t);
                let spelled_only = addresses.len() == texts.len()
                    && addresses.iter().zip(&address_inputs).all(|(a, b)| a == b);
                if changed && !spelled_only {
                    pending.push(Pending {
                        kind: names::codes::REWRITE_MERGED,
                        input: ap.clone(),
                        suffix: Some("/addresses".into()),
                    });
                }
            }
        }
    }
    // Round 8 X1: an entry that lists its addresses lists the shared front
    // end's there too. With addressesUnknown there is nothing to check.
    if let EntryTarget::Domain {
        shared: Some(mark), ..
    } = &target.target
    {
        if !addresses.is_empty()
            && !mark
                .addresses
                .iter()
                .all(|m| addresses.iter().any(|a| a.contains(*m)))
        {
            return Err(refuse(
                vcodes::SELECTOR_FORM_NOT_ALLOWED,
                &format!("{path}/target/sharedAddress/addresses"),
                "list the shared address in the entry's addresses too",
            ));
        }
    }
    Ok(ReadEntry {
        entry: Entry {
            target: target.target,
            kind,
            addresses,
            addresses_unknown: unknown,
        },
        input: index,
        pending,
        notes: target.notes,
    })
}

/// The one policy whose names are exactly the union of the given policies'
/// names on a name with room `room` below it, if there is one (3.3.10 (b),
/// round 7 W6).
fn union_policy(policies: &BTreeSet<&'static str>, room: u32) -> Option<WildcardPolicy> {
    use WildcardPolicy::*;
    let has = |p: WildcardPolicy| policies.contains(p.as_str());
    if policies.len() == 1 {
        return policies
            .iter()
            .next()
            .and_then(|p| WildcardPolicy::parse(p).ok());
    }
    if has(NameAndSubdomains) || (has(ExactOnly) && has(AllSubdomains)) {
        return Some(NameAndSubdomains);
    }
    if has(SingleLevel) && has(AllSubdomains) && !has(ExactOnly) {
        return Some(AllSubdomains);
    }
    // exact_only with single_level: one policy only when no name fits more
    // than one label below (B = 1).
    if has(ExactOnly) && has(SingleLevel) && room == 1 {
        return Some(NameAndSubdomains);
    }
    None
}

/// Apply rules (a) and (b) of 3.3.10 and sort (3.4). Equal `ipRange`
/// entries are aggregated (a); equal domain entries with one name merge
/// when the union of their policies is one policy (b), and their addresses
/// are joined and aggregated. Identical entries end in one. Works by group,
/// so the result does not depend on input order.
fn canonicalize(read: &[ReadEntry]) -> (EntryList, Vec<(Vec<usize>, usize)>) {
    // Group by equality key.
    let mut groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (k, r) in read.iter().enumerate() {
        groups.entry(r.entry.group_key()).or_default().push(k);
    }
    let mut out: Vec<(Entry, Vec<usize>)> = Vec::new();
    for members in groups.values() {
        // (a): prefixes.
        let ranges: Vec<(Prefix, ())> = members
            .iter()
            .filter_map(|&k| match read[k].entry.target {
                EntryTarget::Range(p) => Some((p, ())),
                _ => None,
            })
            .collect();
        let range_ids: Vec<usize> = members
            .iter()
            .copied()
            .filter(|&k| matches!(read[k].entry.target, EntryTarget::Range(_)))
            .collect();
        if !ranges.is_empty() {
            let template = &read[range_ids[0]].entry;
            for b in aggregate_by(&ranges, |_, _| ()) {
                let sources: Vec<usize> = b.sources.iter().map(|s| range_ids[*s]).collect();
                out.push((
                    Entry {
                        target: EntryTarget::Range(b.prefix),
                        kind: template.kind.clone(),
                        addresses: Vec::new(),
                        addresses_unknown: false,
                    },
                    sources,
                ));
            }
        }
        // (b): domains, by name.
        let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for &k in members {
            if let EntryTarget::Domain { selector, .. } = &read[k].entry.target {
                by_name.entry(selector.name.clone()).or_default().push(k);
            }
        }
        for (name, ks) in by_name {
            let mut by_policy: BTreeMap<(&'static str, Option<u8>), Vec<usize>> = BTreeMap::new();
            for &k in &ks {
                let s = read[k].entry.selector().expect("a domain entry");
                by_policy
                    .entry((s.policy.as_str(), s.max_depth))
                    .or_default()
                    .push(k);
            }
            let policies: BTreeSet<&'static str> = by_policy.keys().map(|(p, _)| *p).collect();
            let depths: BTreeSet<Option<u8>> = by_policy.keys().map(|(_, d)| *d).collect();
            let merged_policy = if depths.len() == 1 && depths.contains(&None) {
                union_policy(&policies, depth_bound(&name))
            } else if by_policy.len() == 1 {
                // One shape (an allow-style maxDepth never reaches here).
                by_policy
                    .keys()
                    .next()
                    .and_then(|(p, _)| WildcardPolicy::parse(p).ok())
            } else {
                None
            };
            let parts: Vec<(Option<WildcardPolicy>, Vec<usize>)> = match merged_policy {
                Some(p) => vec![(Some(p), ks.clone())],
                None => by_policy.into_values().map(|v| (None, v)).collect(),
            };
            for (policy, sources) in parts {
                let first = &read[sources[0]].entry;
                let EntryTarget::Domain { selector, shared } = &first.target else {
                    continue;
                };
                let mut selector = selector.clone();
                if let Some(p) = policy {
                    selector.policy = p;
                }
                let all: Vec<Prefix> = sources
                    .iter()
                    .flat_map(|&k| read[k].entry.addresses.iter().copied())
                    .collect();
                let mut sources = sources.clone();
                sources.sort_by_key(|&k| read[k].input);
                out.push((
                    Entry {
                        target: EntryTarget::Domain {
                            selector,
                            shared: shared.clone(),
                        },
                        kind: first.kind.clone(),
                        addresses: addresses::aggregate(&all),
                        addresses_unknown: first.addresses_unknown,
                    },
                    sources,
                ));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp_order(&b.0));
    let mut list = EntryList::default();
    let mut origins = Vec::new();
    for (pos, (e, s)) in out.into_iter().enumerate() {
        let inputs: Vec<usize> = s.iter().map(|&k| read[k].input).collect();
        origins.push((s, pos));
        let mut inputs = inputs;
        inputs.sort_unstable();
        list.entries.push(e);
        list.sources.push(inputs);
    }
    (list, origins)
}

/// The depth of `child` below `anchor` in labels, if `child` is `anchor` or
/// a name below it (both canonical).
fn depth_below(child: &str, anchor: &str) -> Option<u32> {
    if child == anchor {
        return Some(0);
    }
    let rest = child.strip_suffix(anchor)?.strip_suffix('.')?;
    Some(rest.bytes().filter(|b| *b == b'.').count() as u32 + 1)
}

/// True when some name matches both selectors.
pub(super) fn domains_overlap(a: &DomainSelector, b: &DomainSelector) -> bool {
    let (upper, lower, d) = if let Some(d) = depth_below(&b.name, &a.name) {
        (a, b, d)
    } else if let Some(d) = depth_below(&a.name, &b.name) {
        (b, a, d)
    } else {
        return false;
    };
    let (ul, um) = upper.policy.depths(upper.max_depth);
    let (ll, lm) = lower.policy.depths(lower.max_depth);
    let low = ul.max(ll + d);
    let high = match (um, lm.map(|m| m + d)) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, None) => x,
        (None, y) => y,
    };
    high.is_none_or(|h| low <= h)
}

/// Every name `name` is or lies below, itself first.
fn ancestors(name: &str) -> impl Iterator<Item = &str> {
    core::iter::successors(Some(name), |n| n.split_once('.').map(|(_, rest)| rest))
}

/// For each entry, the earliest earlier entry it overlaps (a name or an
/// address matches both), among the entries `pair_ok` lets it pair with.
/// Domain overlaps are found by ancestor lookups (at most 127 per name) and
/// address overlaps on a containment forest of the distinct blocks, so the
/// work is O(n log n) for a fixed depth.
fn earliest_overlaps(entries: &[Entry], group: &[usize]) -> Vec<Option<usize>> {
    let n = entries.len();
    let mut best: Vec<Option<usize>> = vec![None; n];
    let offer = |j: usize, i: usize, best: &mut Vec<Option<usize>>| {
        if i < j && best[j].is_none_or(|b| i < b) {
            best[j] = Some(i);
        }
    };
    // Names.
    let mut by_name: BTreeMap<(usize, &str), Vec<usize>> = BTreeMap::new();
    let mut below: BTreeMap<(usize, &str), Vec<usize>> = BTreeMap::new();
    for (k, e) in entries.iter().enumerate() {
        if let Some(s) = e.selector() {
            by_name
                .entry((group[k], s.name.as_str()))
                .or_default()
                .push(k);
            for a in ancestors(&s.name).skip(1) {
                below.entry((group[k], a)).or_default().push(k);
            }
        }
    }
    for (j, e) in entries.iter().enumerate() {
        let Some(s) = e.selector() else {
            continue;
        };
        let g = group[j];
        let mut cands: Vec<usize> = Vec::new();
        for a in ancestors(&s.name) {
            if let Some(v) = by_name.get(&(g, a)) {
                cands.extend(v.iter().copied().take_while(|&i| i < j));
            }
        }
        if let Some(v) = below.get(&(g, s.name.as_str())) {
            cands.extend(v.iter().copied().take_while(|&i| i < j));
        }
        for i in cands {
            if let Some(t) = entries[i].selector() {
                if domains_overlap(t, s) {
                    offer(j, i, &mut best);
                }
            }
        }
    }
    // Addresses: the distinct blocks of each group, with their holders.
    let mut holders: BTreeMap<(usize, Prefix), Vec<usize>> = BTreeMap::new();
    for (k, e) in entries.iter().enumerate() {
        for b in e.blocks() {
            holders.entry((group[k], b)).or_default().push(k);
        }
    }
    let mut groups: BTreeMap<usize, Vec<(Prefix, Vec<usize>)>> = BTreeMap::new();
    for ((g, p), hs) in holders {
        groups.entry(g).or_default().push((p, hs));
    }
    for blocks in groups.values() {
        // blocks are sorted by Prefix order: a container comes before what
        // it holds.
        let m = blocks.len();
        let min_of = |k: usize| blocks[k].1[0];
        let mut parent: Vec<Option<usize>> = vec![None; m];
        let mut stack: Vec<usize> = Vec::new();
        for k in 0..m {
            while let Some(&top) = stack.last() {
                if blocks[top].0.contains(blocks[k].0) {
                    break;
                }
                stack.pop();
            }
            parent[k] = stack.last().copied();
            stack.push(k);
        }
        let mut anc_min: Vec<Option<usize>> = vec![None; m];
        for k in 0..m {
            anc_min[k] = parent[k].map(|p| match anc_min[p] {
                Some(x) => x.min(min_of(p)),
                None => min_of(p),
            });
        }
        let mut sub_min: Vec<Option<usize>> = vec![None; m];
        for k in (0..m).rev() {
            if let Some(p) = parent[k] {
                let here = match sub_min[k] {
                    Some(x) => x.min(min_of(k)),
                    None => min_of(k),
                };
                sub_min[p] = Some(sub_min[p].map_or(here, |x| x.min(here)));
            }
        }
        for k in 0..m {
            let hs = &blocks[k].1;
            for &j in hs {
                if let Some(i) = anc_min[k] {
                    offer(j, i, &mut best);
                }
                if let Some(i) = sub_min[k] {
                    offer(j, i, &mut best);
                }
                if hs[0] != j {
                    offer(j, hs[0], &mut best);
                }
            }
        }
    }
    best
}

/// Every pair of entries in different groups that overlap, for the report,
/// or None past [`MAX_OVERLAP_PAIRS`].
fn unequal_overlaps(entries: &[Entry], group: &[usize]) -> Option<BTreeSet<(usize, usize)>> {
    let mut pairs: BTreeSet<(usize, usize)> = BTreeSet::new();
    let add = |a: usize, b: usize, pairs: &mut BTreeSet<(usize, usize)>| -> bool {
        if a != b && group[a] != group[b] {
            pairs.insert((a.min(b), a.max(b)));
        }
        pairs.len() <= MAX_OVERLAP_PAIRS
    };
    let mut by_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (k, e) in entries.iter().enumerate() {
        if let Some(s) = e.selector() {
            by_name.entry(s.name.as_str()).or_default().push(k);
        }
    }
    for (j, e) in entries.iter().enumerate() {
        let Some(s) = e.selector() else {
            continue;
        };
        for a in ancestors(&s.name) {
            for &i in by_name.get(a).map(Vec::as_slice).unwrap_or(&[]) {
                if i != j {
                    let t = entries[i].selector().expect("a domain entry");
                    if domains_overlap(t, s) && !add(i, j, &mut pairs) {
                        return None;
                    }
                }
            }
        }
    }
    let mut holders: BTreeMap<Prefix, Vec<usize>> = BTreeMap::new();
    for (k, e) in entries.iter().enumerate() {
        for b in e.blocks() {
            holders.entry(b).or_default().push(k);
        }
    }
    let blocks: Vec<(Prefix, Vec<usize>)> = holders.into_iter().collect();
    let mut stack: Vec<usize> = Vec::new();
    for k in 0..blocks.len() {
        while let Some(&top) = stack.last() {
            if blocks[top].0.contains(blocks[k].0) {
                break;
            }
            stack.pop();
        }
        let hs = &blocks[k].1;
        for x in 0..hs.len() {
            for y in x + 1..hs.len() {
                if !add(hs[x], hs[y], &mut pairs) {
                    return None;
                }
            }
        }
        for &a in &stack {
            for &i in &blocks[a].1 {
                for &j in hs {
                    if !add(i, j, &mut pairs) {
                        return None;
                    }
                }
            }
        }
        stack.push(k);
    }
    Some(pairs)
}

fn group_ids(entries: &[Entry]) -> Vec<usize> {
    let mut ids: BTreeMap<String, usize> = BTreeMap::new();
    entries
        .iter()
        .map(|e| {
            let n = ids.len();
            *ids.entry(e.group_key()).or_insert(n)
        })
        .collect()
}

/// The list checks of round 7 W7 on a canonical list: a repeated target is
/// `duplicate_entry`, then two equal entries that overlap are
/// `equal_entries_overlap`, each at the first offending entry in canonical
/// order. `path_of` gives an entry's pointer (the request pointer of its
/// first source in a builder).
fn check_list(entries: &[Entry], kind: ListKind, path_of: &dyn Fn(usize) -> String) -> R<()> {
    for j in 1..entries.len() {
        if entries[j].target.same(&entries[j - 1].target) {
            return Err(refuse(
                vcodes::DUPLICATE_ENTRY,
                &path_of(j),
                format!(
                    "this entry has the same target as {}, but says something different; write \
                     them as one entry",
                    path_of(j - 1)
                ),
            ));
        }
    }
    let group = group_ids(entries);
    let best = earliest_overlaps(entries, &group);
    if let Some((j, i)) = best.iter().enumerate().find_map(|(j, b)| b.map(|i| (j, i))) {
        let what = match kind {
            ListKind::Deny => {
                "give one entry its own reason, or list the exact name's addresses in the wider \
                 entry before writing them as one"
            }
            ListKind::Criticality { .. } => "write them as one entry",
        };
        return Err(refuse(
            codes::EQUAL_ENTRIES_OVERLAP,
            &path_of(j),
            format!(
                "this entry says the same as {} and overlaps it (a name or an address matches \
                 both); {what}",
                path_of(i)
            ),
        ));
    }
    Ok(())
}

/// A deny or criticality list, read.
#[derive(Clone, Debug, Default)]
pub(super) struct ReadList {
    pub list: EntryList,
    pub rewrites: Vec<Rewrite>,
    pub notes: Vec<Note>,
    pub overlaps: Vec<[String; 2]>,
}

/// Read a deny or criticality list, as a builder (canonicalize, check) or
/// the validator (refuse what a builder would change, then check).
pub(super) fn read_list(value: &Value, rd: &ListRead<'_>) -> R<ReadList> {
    let items = read::list(value, rd.input_base, "the list")?;
    let mut read_entries = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        read_entries.push(read_entry(item, i, rd)?);
    }
    let (list, origins) = canonicalize(&read_entries);
    let n = list.entries.len();
    if n > MAX_ENTRIES {
        return Err(refuse(
            vcodes::LIST_TOO_LONG,
            rd.input_base,
            format!("at most {MAX_ENTRIES} entries, after merging"),
        ));
    }
    let grant_path = |k: usize| read::at(rd.grant_base, k);
    let mut out = ReadList::default();
    match rd.stage {
        Stage::Validate => {
            let canonical = Value::Array(list.entries.iter().map(Entry::to_json).collect());
            read::require_canonical(&canonical, value, rd.input_base, "the list")?;
            check_list(&list.entries, rd.kind, &grant_path)?;
        }
        Stage::Build => {
            let input_path = |k: usize| read::at(rd.input_base, list.sources[k][0]);
            // Carrying ranges, on the canonical blocks (3.3.3).
            for (k, e) in list.entries.iter().enumerate() {
                let level = match e.kind {
                    EntryKind::Criticality(l) => Some(l),
                    EntryKind::Deny { .. } => None,
                };
                let role = role_of(rd.kind, level);
                if let EntryTarget::Range(p) = e.target {
                    check_prefix_carrying(p, prefix_role(role), rd.nat64)
                        .map_err(|e| e.at(&join(&input_path(k), "target")))?;
                }
                if e.addresses.len() > addresses::MAX_ENTRY_ADDRESSES {
                    return Err(refuse(
                        vcodes::LIST_TOO_LONG,
                        &join(&input_path(k), "addresses"),
                        format!(
                            "at most {} prefixes in an entry's addresses, after merging",
                            addresses::MAX_ENTRY_ADDRESSES
                        ),
                    ));
                }
                for b in &e.addresses {
                    check_prefix_carrying(*b, PrefixRole::EntryAddresses, rd.nat64)
                        .map_err(|e| e.at(&join(&input_path(k), "addresses")))?;
                }
            }
            check_list(&list.entries, rd.kind, &input_path)?;
            // The report: merges, drops, per-entry rewrites and notes.
            for (sources, pos) in &origins {
                let gp = grant_path(*pos);
                let mut seen: Vec<(String, usize)> = Vec::new();
                let mut distinct: Vec<usize> = Vec::new();
                for &k in sources {
                    let r = &read_entries[k];
                    let j = crate::jcs::canonicalize_to_string(&r.entry.to_json());
                    if seen.iter().any(|(s, _)| *s == j) {
                        out.rewrites.push(rewrite(
                            codes::REWRITE_DROPPED_DUPLICATE,
                            vec![read::at(rd.input_base, r.input)],
                            Vec::new(),
                        ));
                    } else {
                        seen.push((j, k));
                        distinct.push(k);
                    }
                }
                if distinct.len() > 1 {
                    let canonical_target = &list.entries[*pos].target;
                    let absorbed = matches!(canonical_target, EntryTarget::Range(_))
                        && distinct
                            .iter()
                            .any(|&k| read_entries[k].entry.target == *canonical_target);
                    let kind = if absorbed {
                        codes::REWRITE_ABSORBED
                    } else {
                        names::codes::REWRITE_MERGED
                    };
                    out.rewrites.push(rewrite(
                        kind,
                        distinct
                            .iter()
                            .map(|&k| read::at(rd.input_base, read_entries[k].input))
                            .collect(),
                        vec![gp.clone()],
                    ));
                }
                for &k in sources {
                    let r = &read_entries[k];
                    for p in &r.pending {
                        let grants = match &p.suffix {
                            Some(s)
                                if s == "/addresses" && list.entries[*pos].addresses.is_empty() =>
                            {
                                Vec::new()
                            }
                            Some(s) => vec![format!("{gp}{s}")],
                            None => Vec::new(),
                        };
                        out.rewrites
                            .push(rewrite(p.kind, vec![p.input.clone()], grants));
                    }
                }
            }
            for (k, e) in list.entries.iter().enumerate() {
                let gp = grant_path(k);
                let mut codes_here: Vec<&'static str> = Vec::new();
                for &src in &origins[k].0 {
                    for n in &read_entries[src].notes {
                        if !codes_here.contains(n) {
                            codes_here.push(n);
                        }
                    }
                }
                for c in codes_here {
                    let detail = match c {
                        names::codes::NOTE_SHARED_ADDRESS_DENY => {
                            "this deny entry lets the hosts it lists through on the TCP ports it \
                             lists, where they share its address"
                        }
                        _ => "see the record's notes",
                    };
                    out.notes.push(Note::new(c, vec![gp.clone()], detail));
                }
                if e.addresses_unknown {
                    out.notes.push(Note::new(
                        codes::NOTE_ADDRESSES_UNKNOWN,
                        vec![gp.clone()],
                        "this entry is protected by name only: the client signed that it does not \
                         know its addresses, so a target given only by address is not matched to it",
                    ));
                }
            }
            let group = group_ids(&list.entries);
            let pairs = unequal_overlaps(&list.entries, &group).ok_or_else(|| {
                refuse(
                    vcodes::LIST_TOO_LONG,
                    rd.input_base,
                    format!(
                        "more than {MAX_OVERLAP_PAIRS} pairs of entries overlap; merge entries \
                         that say the same thing"
                    ),
                )
            })?;
            out.overlaps = pairs
                .into_iter()
                .map(|(a, b)| [grant_path(a), grant_path(b)])
                .collect();
        }
    }
    out.list = list;
    Ok(out)
}

// =============================================================================
// No allow selector inside a deny entry (3.3.10, builders only)
// =============================================================================

/// An allow selector as the request wrote it (its name lowered).
#[derive(Clone, Debug)]
pub(super) enum WrittenAllow {
    Domain(DomainSelector),
    Range(Prefix),
}

fn truncate(p: Prefix, len: u8) -> Option<Prefix> {
    let bits = p.address().bits();
    let v = p.address().value();
    let all = if bits == 128 {
        u128::MAX
    } else {
        (1u128 << bits) - 1
    };
    // A shift by the full width overflows, so the two ends are spelled out.
    let keep = if len == 0 {
        0
    } else if len >= bits {
        all
    } else {
        all & !(all >> len)
    };
    let a = match p.address() {
        Address::V4(_) => Address::V4((v & keep) as u32),
        Address::V6(_) => Address::V6(v & keep),
    };
    Prefix::new(a, len)
}

/// Refuse an allow selector, as written in the request, that an entry of the
/// canonical deny list wholly covers (`allow_inside_deny`): a deny domain
/// entry that contains an allow domain selector, or a deny prefix or a deny
/// entry's listed addresses that hold an allow prefix. Domain containment
/// is found by ancestor lookups and prefix containment by looking up each
/// shorter prefix, never all pairs.
pub(super) fn allow_inside_deny(
    allows: &[(String, WrittenAllow)],
    deny: &[Entry],
    deny_base: &str,
) -> R<()> {
    let mut by_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    let mut blocks: BTreeMap<Prefix, usize> = BTreeMap::new();
    for (k, e) in deny.iter().enumerate() {
        if let Some(s) = e.selector() {
            by_name.entry(s.name.as_str()).or_default().push(k);
        }
        for b in e.blocks() {
            blocks.entry(b).or_insert(k);
        }
    }
    for (path, allow) in allows {
        let found = match allow {
            WrittenAllow::Domain(s) => ancestors(&s.name)
                .flat_map(|a| by_name.get(a).map(Vec::as_slice).unwrap_or(&[]))
                .copied()
                .find(|&k| deny[k].selector().is_some_and(|d| d.contains(s))),
            WrittenAllow::Range(p) => (0..=p.length())
                .filter_map(|l| truncate(*p, l))
                .find_map(|q| blocks.get(&q).copied()),
        };
        if let Some(k) = found {
            return Err(refuse(
                codes::ALLOW_INSIDE_DENY,
                path,
                format!(
                    "this allow selector lies wholly inside the deny entry {}; remove it, or \
                     narrow the deny entry",
                    read::at(deny_base, k)
                ),
            ));
        }
    }
    Ok(())
}

// =============================================================================
// Actions and classes (3.2, 3.3.11, 3.3.16)
// =============================================================================

/// The most tokens in each token list, after canonicalization (3.9).
pub const MAX_TOKENS: usize = super::MAX_TOKENS;

/// The four class lists (3.3.11).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Classes {
    pub exploitation: Vec<String>,
    pub data_modification: Vec<String>,
    pub denial_of_service: Vec<String>,
    pub no_impact: Vec<String>,
}

/// The class lists' members, in the table's order.
pub const CLASS_MEMBERS: [&str; 4] = [
    "exploitation",
    "dataModification",
    "denialOfService",
    "noImpact",
];

impl Classes {
    fn lists(&self) -> [&Vec<String>; 4] {
        [
            &self.exploitation,
            &self.data_modification,
            &self.denial_of_service,
            &self.no_impact,
        ]
    }

    /// The class a token sits in, by its member name.
    pub fn class_of(&self, token: &str) -> Option<&'static str> {
        CLASS_MEMBERS
            .iter()
            .zip(self.lists())
            .find(|(_, l)| l.binary_search(&token.to_string()).is_ok())
            .map(|(m, _)| *m)
    }
}

/// `actions` (3.2).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Actions {
    pub allowed: Vec<String>,
    pub prohibited: Vec<String>,
    pub require_human_approval: Vec<String>,
    pub classes: Classes,
}

impl Actions {
    /// The canonical `actions` value.
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("allowed".into(), json!(self.allowed));
        m.insert("prohibited".into(), json!(self.prohibited));
        if !self.require_human_approval.is_empty() {
            m.insert(
                "requireHumanApproval".into(),
                json!(self.require_human_approval),
            );
        }
        let mut c = Map::new();
        for (k, l) in CLASS_MEMBERS.iter().zip(self.classes.lists()) {
            c.insert((*k).into(), json!(l));
        }
        m.insert("classes".into(), Value::Object(c));
        Value::Object(m)
    }
}

/// A token list as read: the sorted unique tokens, each with the input index
/// of its first appearance.
struct TokenList {
    tokens: Vec<(String, usize)>,
}

impl TokenList {
    fn values(&self) -> Vec<String> {
        self.tokens.iter().map(|(t, _)| t.clone()).collect()
    }

    fn find(&self, token: &str) -> Option<usize> {
        self.tokens
            .binary_search_by(|(t, _)| t.as_str().cmp(token))
            .ok()
            .map(|k| self.tokens[k].1)
    }
}

fn token_list(value: &Value, path: &str, rewrites: &mut Vec<Rewrite>) -> R<TokenList> {
    let items = read::list(value, path, "a token list")?;
    let mut all: Vec<(String, usize)> = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        all.push((read::token(item, &read::at(path, i), "an action token")?, i));
    }
    all.sort();
    let mut tokens: Vec<(String, usize)> = Vec::with_capacity(all.len());
    for (t, i) in all {
        if tokens.last().is_some_and(|(u, _)| *u == t) {
            rewrites.push(rewrite(
                codes::REWRITE_DROPPED_DUPLICATE,
                vec![read::at(path, i)],
                Vec::new(),
            ));
        } else {
            tokens.push((t, i));
        }
    }
    if tokens.len() > MAX_TOKENS {
        return Err(refuse(
            vcodes::LIST_TOO_LONG,
            path,
            format!("at most {MAX_TOKENS} tokens in a list"),
        ));
    }
    Ok(TokenList { tokens })
}

/// Read `actions` (3.2, 3.3.11, 3.3.16). `input_base` and `grant_base` are
/// the member's request (or grant) and grant pointers. The validator
/// refuses a list a builder would sort, deduplicate or drop
/// (`not_canonical`), after the value checks.
pub(super) fn read_actions(
    value: Option<&Value>,
    stage: Stage,
    input_base: &str,
    grant_base: &str,
    rewrites: &mut Vec<Rewrite>,
) -> R<Actions> {
    let Some(value) = value else {
        return Err(refuse(
            codes::MISSING_ACTIONS,
            input_base,
            "a grant lists its actions",
        ));
    };
    let obj = read::object(value, input_base, "actions")?;
    read::first_unknown(
        obj,
        &["allowed", "classes", "prohibited", "requireHumanApproval"],
        input_base,
    )?;
    let mut local: Vec<Rewrite> = Vec::new();
    let ap = join(input_base, "allowed");
    let allowed = match obj.get("allowed") {
        None => None,
        Some(v) => Some(token_list(v, &ap, &mut local)?),
    };
    let allowed = match allowed {
        Some(l) if !l.tokens.is_empty() => l,
        _ => {
            return Err(refuse(
                codes::MISSING_ALLOWED_ACTIONS,
                &ap,
                "actions.allowed lists at least one action token",
            ))
        }
    };
    let pp = join(input_base, "prohibited");
    let prohibited =
        match obj.get("prohibited") {
            None => return Err(refuse(
                codes::MISSING_PROHIBITED_ACTIONS,
                &pp,
                "actions.prohibited is always written, as an empty list when nothing is prohibited",
            )),
            Some(v) => token_list(v, &pp, &mut local)?,
        };
    let rp = join(input_base, "requireHumanApproval");
    let approval = match obj.get("requireHumanApproval") {
        None => TokenList { tokens: Vec::new() },
        Some(v) => {
            let l = token_list(v, &rp, &mut local)?;
            if l.tokens.is_empty() {
                local.push(rewrite(
                    codes::REWRITE_DROPPED_EMPTY,
                    vec![rp.clone()],
                    Vec::new(),
                ));
            }
            l
        }
    };
    let cp = join(input_base, "classes");
    let Some(cv) = obj.get("classes") else {
        return Err(refuse(
            codes::MISSING_ACTION_CLASSES,
            &cp,
            "actions.classes sorts every allowed token into exploitation, dataModification, \
             denialOfService or noImpact",
        ));
    };
    let cobj = read::object(cv, &cp, "actions.classes")?;
    read::first_unknown(cobj, &CLASS_MEMBERS, &cp)?;
    let mut classes: Vec<TokenList> = Vec::with_capacity(4);
    for m in CLASS_MEMBERS {
        let mp = join(&cp, m);
        match cobj.get(m) {
            None => {
                return Err(refuse(
                    codes::MISSING_ACTION_CLASSES,
                    &mp,
                    "every class list is written, as an empty list when it holds no token",
                ))
            }
            Some(v) => classes.push(token_list(v, &mp, &mut local)?),
        }
    }
    // A token in more than one of allowed, prohibited and requireHumanApproval.
    for (t, i) in &prohibited.tokens {
        if allowed.find(t).is_some() {
            return Err(listed_twice(&read::at(&pp, *i), t));
        }
    }
    for (t, i) in &approval.tokens {
        if allowed.find(t).is_some() || prohibited.find(t).is_some() {
            return Err(listed_twice(&read::at(&rp, *i), t));
        }
    }
    // A token in two class lists.
    for (c, list) in classes.iter().enumerate().skip(1) {
        for (t, i) in &list.tokens {
            if let Some(earlier) = (0..c).find(|&d| classes[d].find(t).is_some()) {
                return Err(refuse(
                    codes::ACTION_CLASS_LISTED_TWICE,
                    &read::at(&join(&cp, CLASS_MEMBERS[c]), *i),
                    format!(
                        "{t:?} is already in {}; a token sits in exactly one class",
                        CLASS_MEMBERS[earlier]
                    ),
                ));
            }
        }
    }
    // Every allowed or approval token sits in a class.
    for (list, lp) in [(&allowed, &ap), (&approval, &rp)] {
        for (t, i) in &list.tokens {
            if classes.iter().all(|c| c.find(t).is_none()) {
                return Err(refuse(
                    codes::ACTION_CLASS_MISSING,
                    &read::at(lp, *i),
                    format!(
                        "{t:?} sits in no class; put it in exploitation, dataModification, \
                         denialOfService or noImpact"
                    ),
                ));
            }
        }
    }
    // Every class token is allowed or needs approval.
    for (c, list) in classes.iter().enumerate() {
        for (t, i) in &list.tokens {
            if allowed.find(t).is_none() && approval.find(t).is_none() {
                return Err(refuse(
                    codes::ACTION_CLASS_TOKEN_UNKNOWN,
                    &read::at(&join(&cp, CLASS_MEMBERS[c]), *i),
                    format!(
                        "{t:?} is in a class list but in neither actions.allowed nor \
                         actions.requireHumanApproval; check its spelling"
                    ),
                ));
            }
        }
    }
    let mut it = classes.into_iter();
    let mut next = || it.next().map(|l| l.values()).unwrap_or_default();
    let actions = Actions {
        allowed: allowed.values(),
        prohibited: prohibited.values(),
        require_human_approval: approval.values(),
        classes: Classes {
            exploitation: next(),
            data_modification: next(),
            denial_of_service: next(),
            no_impact: next(),
        },
    };
    match stage {
        Stage::Validate => {
            read::require_canonical(&actions.to_json(), value, input_base, "actions")?;
        }
        Stage::Build => {
            let _ = grant_base;
            rewrites.extend(local);
        }
    }
    Ok(actions)
}

fn listed_twice(path: &str, token: &str) -> names::Refusal {
    refuse(
        codes::ACTION_LISTED_TWICE,
        path,
        format!(
            "{token:?} is in more than one of actions.allowed, actions.prohibited and \
             actions.requireHumanApproval"
        ),
    )
}
