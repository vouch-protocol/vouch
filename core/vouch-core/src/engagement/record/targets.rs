//! `targets` (3.2): the allow set (3.3.2, 3.3.4, 3.3.7), the client's NAT64
//! prefixes (3.3.3), the acknowledged special ranges (3.3.5) and
//! `requireAddressMatch`.

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{json, Map, Value};

use super::codes;
use super::entries::{domain_fields, selector_kind, WrittenAllow};
use super::read::{self, join, refuse, R};
use super::report::{rewrite, Note};
use crate::engagement::addresses::services::{build_services, validate_services, ServiceSet};
use crate::engagement::addresses::{
    self, aggregate_by, check_allow_blocks, parse_prefix, require_canonical_prefix,
    shorthand_prefix, unused_acknowledgements, Prefix, RangeClass,
};
use crate::engagement::names::{
    self, check_domain_selector, codes as vcodes, domain_shorthand, read_true_flag,
    reduce_domain_allow, shorthand_family, DomainAllow, DomainSelector, DomainSelectorFields,
    EntryRole, ShorthandFamily, ShorthandList, Stage,
};
use crate::engagement::time::Rewrite;

/// An allow domain selector of the canonical allow set.
pub type AllowDomain = DomainAllow;

/// `targets`, canonical.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Targets {
    /// The allow domain selectors, in selector order.
    pub domains: Vec<AllowDomain>,
    /// The allow blocks, split and merged by service set, sorted.
    pub ranges: Vec<(Prefix, ServiceSet)>,
    /// The client's translator prefixes; empty for `"none"`.
    pub nat64_prefixes: Vec<Prefix>,
    /// The acknowledged special ranges, sorted.
    pub acknowledged_ranges: Vec<RangeClass>,
    /// `requireAddressMatch` (3.8 step 6).
    pub require_address_match: bool,
}

/// An allow domain selector's canonical JSON.
pub(super) fn domain_json(d: &AllowDomain) -> Value {
    let mut m = Map::new();
    m.insert("kind".into(), json!("domain"));
    m.insert("name".into(), json!(d.selector.name));
    m.insert("wildcardPolicy".into(), json!(d.selector.policy.as_str()));
    if let Some(x) = d.selector.max_depth {
        m.insert("maxDepth".into(), json!(x));
    }
    if let Some(a) = &d.approval_reference {
        m.insert("approvalReference".into(), json!(a));
    }
    if let Some(t) = &d.third_party_authorization {
        m.insert("thirdPartyAuthorization".into(), json!(t));
    }
    m.insert("services".into(), d.services.to_json());
    Value::Object(m)
}

impl Targets {
    /// The canonical `targets` value.
    pub fn to_json(&self) -> Value {
        let mut assets: Vec<Value> = self.domains.iter().map(domain_json).collect();
        assets.extend(self.ranges.iter().map(|(p, s)| {
            json!({"kind": "ipRange", "prefix": p.canonical_text(), "services": s.to_json()})
        }));
        let mut m = Map::new();
        m.insert("assets".into(), Value::Array(assets));
        m.insert(
            "nat64Prefixes".into(),
            if self.nat64_prefixes.is_empty() {
                json!("none")
            } else {
                Value::Array(
                    self.nat64_prefixes
                        .iter()
                        .map(|p| Value::String(p.canonical_text()))
                        .collect(),
                )
            },
        );
        if !self.acknowledged_ranges.is_empty() {
            m.insert(
                "acknowledgedRanges".into(),
                Value::Array(
                    self.acknowledged_ranges
                        .iter()
                        .map(|c| json!(c.as_str()))
                        .collect(),
                ),
            );
        }
        if self.require_address_match {
            m.insert("requireAddressMatch".into(), Value::Bool(true));
        }
        Value::Object(m)
    }

    /// The number of allow selectors.
    pub fn len(&self) -> usize {
        self.domains.len() + self.ranges.len()
    }

    /// True when the allow set is empty (never, in a grant that validated).
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// `targets` as read, with what the builder did.
pub(super) struct ReadTargets {
    pub targets: Targets,
    /// The allow selectors as the request wrote them, by request pointer
    /// (for `allow_inside_deny`).
    pub written: Vec<(String, WrittenAllow)>,
    pub rewrites: Vec<Rewrite>,
    pub notes: Vec<Note>,
    pub builder_filled: Vec<String>,
}

/// One allow domain selector as read.
struct ReadDomain {
    input: usize,
    allow: DomainAllow,
    lowered_path: Option<String>,
    capped: bool,
    notes: Vec<&'static str>,
    filled: bool,
}

/// One allow `ipRange` selector as read.
struct ReadRange {
    input: usize,
    prefix: Prefix,
    services: ServiceSet,
    filled: bool,
}

fn missing_services(path: &str) -> names::Refusal {
    refuse(
        vcodes::MISSING_SERVICES,
        &join(path, "services"),
        "an allow selector lists its services (or a request gives targets.services for every \
         selector that has none)",
    )
}

fn services(
    obj: &Map<String, Value>,
    path: &str,
    stage: Stage,
    fill: Option<&ServiceSet>,
) -> R<(ServiceSet, bool)> {
    let sp = join(path, "services");
    match (obj.get("services"), stage) {
        (Some(v), Stage::Build) => Ok((build_services(v).map_err(|e| e.at(&sp))?.services, false)),
        (Some(v), Stage::Validate) => Ok((validate_services(v).map_err(|e| e.at(&sp))?, false)),
        (None, _) => match fill {
            Some(f) => Ok((f.clone(), true)),
            None => Err(missing_services(path)),
        },
    }
}

/// Remap a refusal whose path starts with a domain-list index (`/i...`) to
/// the asset's own pointer.
fn remap(mut e: names::Refusal, base: &str, inputs: &[usize]) -> names::Refusal {
    let rest = e.path.trim_start_matches('/');
    let (head, tail) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    if let Ok(i) = head.parse::<usize>() {
        if let Some(input) = inputs.get(i) {
            e.path = format!("{}{tail}", read::at(base, *input));
            return e;
        }
    }
    e.at(base)
}

const DOMAIN_MEMBERS: [&str; 10] = [
    "addresses",
    "addressesUnknown",
    "approvalReference",
    "kind",
    "maxDepth",
    "name",
    "services",
    "sharedAddress",
    "thirdPartyAuthorization",
    "wildcardPolicy",
];

const RANGE_MEMBERS: [&str; 5] = [
    "addresses",
    "addressesUnknown",
    "kind",
    "prefix",
    "services",
];

fn no_entry_addresses(obj: &Map<String, Value>, path: &str) -> R<()> {
    for m in ["addresses", "addressesUnknown"] {
        if obj.contains_key(m) {
            return Err(refuse(
                codes::ENTRY_ADDRESSES_INVALID,
                &join(path, m),
                "an allow selector lists no addresses; only deny and raising criticality entries \
                 do",
            ));
        }
    }
    Ok(())
}

/// Read `targets` (3.2). `base` is `/credentialSubject/engagement/targets`
/// in a request and in a grant alike.
pub(super) fn read_targets(value: Option<&Value>, stage: Stage, base: &str) -> R<ReadTargets> {
    let Some(value) = value else {
        return Err(refuse(
            codes::MISSING_TARGETS,
            base,
            "a grant names its targets",
        ));
    };
    let obj = read::object(value, base, "targets")?;
    let allowed: &[&str] = match stage {
        Stage::Build => &[
            "acknowledgedRanges",
            "assets",
            "nat64Prefixes",
            "requireAddressMatch",
            "services",
        ],
        Stage::Validate => &[
            "acknowledgedRanges",
            "assets",
            "nat64Prefixes",
            "requireAddressMatch",
        ],
    };
    read::first_unknown(obj, allowed, base)?;
    let mut rewrites: Vec<Rewrite> = Vec::new();
    let mut notes: Vec<Note> = Vec::new();
    let mut builder_filled: Vec<String> = Vec::new();

    // The request-wide services (3.3.7, builders only).
    let fill = match obj.get("services") {
        None => None,
        Some(v) => Some(
            build_services(v)
                .map_err(|e| e.at(&join(base, "services")))?
                .services,
        ),
    };

    // The assets, each read on its own.
    let ap = join(base, "assets");
    let items = match obj.get("assets") {
        None => None,
        Some(v) => Some(read::list(v, &ap, "targets.assets")?),
    };
    let items = match items {
        Some(l) if !l.is_empty() => l,
        _ => {
            return Err(refuse(
                codes::MISSING_TARGET_ASSETS,
                &ap,
                "targets.assets lists at least one allow selector",
            ))
        }
    };
    let mut domains: Vec<ReadDomain> = Vec::new();
    let mut ranges: Vec<ReadRange> = Vec::new();
    let mut written: Vec<(String, WrittenAllow)> = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let path = read::at(&ap, i);
        if let Value::String(text) = item {
            if stage == Stage::Validate {
                return Err(refuse(
                    vcodes::NOT_CANONICAL,
                    &path,
                    "a grant writes every allow selector as an object; strings are builder \
                     shorthand",
                ));
            }
            let Some(f) = fill.as_ref() else {
                return Err(missing_services(&path));
            };
            match shorthand_family(text) {
                ShorthandFamily::Prefix | ShorthandFamily::Address => {
                    let p = shorthand_prefix(text).map_err(|e| e.at(&path))?;
                    written.push((path.clone(), WrittenAllow::Range(p)));
                    ranges.push(ReadRange {
                        input: i,
                        prefix: p,
                        services: f.clone(),
                        filled: true,
                    });
                }
                ShorthandFamily::Name => {
                    let s =
                        domain_shorthand(text, ShorthandList::Assets).map_err(|e| e.at(&path))?;
                    let c = s.checked;
                    written.push((
                        path.clone(),
                        WrittenAllow::Domain(
                            c.capped_from.clone().unwrap_or_else(|| c.selector.clone()),
                        ),
                    ));
                    domains.push(ReadDomain {
                        input: i,
                        allow: DomainAllow {
                            selector: c.selector,
                            services: f.clone(),
                            approval_reference: None,
                            third_party_authorization: None,
                        },
                        lowered_path: c.lowered.then(|| path.clone()),
                        capped: c.capped_from.is_some(),
                        notes: c.notes,
                        filled: true,
                    });
                }
            }
            continue;
        }
        let o = read::object(item, &path, "an allow selector")?;
        match selector_kind(o, &path)? {
            names::SelectorKind::Domain => {
                read::first_unknown(o, &DOMAIN_MEMBERS, &path)?;
                no_entry_addresses(o, &path)?;
                let (name, policy, max_depth) = domain_fields(o, &path)?;
                let fields = DomainSelectorFields {
                    name,
                    wildcard_policy: policy,
                    max_depth,
                    approval_reference: o.contains_key("approvalReference"),
                    third_party_authorization: o.contains_key("thirdPartyAuthorization"),
                    shared_address: o.contains_key("sharedAddress"),
                };
                let c = check_domain_selector(&fields, EntryRole::Allow, stage)
                    .map_err(|e| e.at(&path))?;
                let approval = o
                    .get("approvalReference")
                    .map(|v| read::text(v, &join(&path, "approvalReference"), "approvalReference"))
                    .transpose()?;
                let third = o
                    .get("thirdPartyAuthorization")
                    .map(|v| {
                        read::digest(
                            v,
                            &join(&path, "thirdPartyAuthorization"),
                            "thirdPartyAuthorization",
                        )
                    })
                    .transpose()?;
                let (svc, filled) = services(o, &path, stage, fill.as_ref())?;
                written.push((
                    path.clone(),
                    WrittenAllow::Domain(
                        c.capped_from.clone().unwrap_or_else(|| c.selector.clone()),
                    ),
                ));
                domains.push(ReadDomain {
                    input: i,
                    allow: DomainAllow {
                        selector: c.selector,
                        services: svc,
                        approval_reference: approval,
                        third_party_authorization: third,
                    },
                    lowered_path: c.lowered.then(|| join(&path, "name")),
                    capped: c.capped_from.is_some(),
                    notes: c.notes,
                    filled,
                });
            }
            names::SelectorKind::IpRange => {
                read::first_unknown(o, &RANGE_MEMBERS, &path)?;
                no_entry_addresses(o, &path)?;
                let pp = join(&path, "prefix");
                let text = match o.get("prefix") {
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
                if stage == Stage::Validate {
                    require_canonical_prefix(text, p).map_err(|e| e.at(&pp))?;
                }
                let (svc, filled) = services(o, &path, stage, fill.as_ref())?;
                written.push((path.clone(), WrittenAllow::Range(p)));
                ranges.push(ReadRange {
                    input: i,
                    prefix: p,
                    services: svc,
                    filled,
                });
            }
        }
    }

    // The canonical allow set: domains reduced (3.3.7), blocks aggregated by
    // service set (3.3.4).
    let domain_inputs: Vec<usize> = domains.iter().map(|d| d.input).collect();
    let set = reduce_domain_allow(&domains.iter().map(|d| d.allow.clone()).collect::<Vec<_>>())
        .map_err(|e| remap(e, &ap, &domain_inputs))?;
    let pairs: Vec<(Prefix, ServiceSet)> = ranges
        .iter()
        .map(|r| (r.prefix, r.services.clone()))
        .collect();
    let blocks = aggregate_by(&pairs, |a, b| a.union(b));
    let nd = set.entries.len();
    if nd + blocks.len() > super::MAX_ENTRIES {
        return Err(refuse(
            vcodes::LIST_TOO_LONG,
            &ap,
            format!(
                "at most {} allow selectors, after merging and splitting",
                super::MAX_ENTRIES
            ),
        ));
    }

    // The client's translator prefixes (3.3.3, round 7 W4). Round 9 R9-5:
    // required in every request, since a listed prefix changes which
    // resolutions are accepted even in a grant that allows no IPv6 prefix and
    // no name (a denied name's resolution is read through it).
    let np = join(base, "nat64Prefixes");
    let nat64 =
        match obj.get("nat64Prefixes") {
            None => return Err(refuse(
                vcodes::MISSING_NAT64_PREFIXES,
                &np,
                "targets.nat64Prefixes is \"none\", or lists every prefix through which a network \
                 on the path, the client's or the tester's, translates IPv6 to IPv4",
            )),
            Some(v) => match stage {
                Stage::Build => {
                    let b = addresses::build_nat64_member(v).map_err(|e| e.at(&np))?;
                    for i in b.dropped {
                        rewrites.push(rewrite(
                            names::codes::REWRITE_DROPPED_REDUNDANT,
                            vec![read::at(&np, i)],
                            Vec::new(),
                        ));
                    }
                    b.prefixes
                }
                Stage::Validate => addresses::validate_nat64_member(v).map_err(|e| e.at(&np))?,
            },
        };

    // The acknowledged special ranges (3.3.5).
    let kp = join(base, "acknowledgedRanges");
    let mut acknowledged: Vec<RangeClass> = Vec::new();
    let mut ack_inputs: Vec<(RangeClass, usize)> = Vec::new();
    if let Some(v) = obj.get("acknowledgedRanges") {
        let items = read::list(v, &kp, "acknowledgedRanges")?;
        let mut tokens = Vec::with_capacity(items.len());
        for (i, item) in items.iter().enumerate() {
            tokens.push(read::string(item, &read::at(&kp, i), "a range class")?);
        }
        match stage {
            Stage::Build => {
                let b = addresses::build_acknowledged_ranges(&tokens).map_err(|e| e.at(&kp))?;
                acknowledged = b.classes;
                for (i, t) in tokens.iter().enumerate() {
                    let c = RangeClass::parse(t).map_err(|e| e.at(&read::at(&kp, i)))?;
                    if ack_inputs.iter().any(|(d, _)| *d == c) {
                        rewrites.push(rewrite(
                            codes::REWRITE_DROPPED_DUPLICATE,
                            vec![read::at(&kp, i)],
                            Vec::new(),
                        ));
                    } else {
                        ack_inputs.push((c, i));
                    }
                }
                if tokens.is_empty() {
                    rewrites.push(rewrite(
                        codes::REWRITE_DROPPED_EMPTY,
                        vec![kp.clone()],
                        Vec::new(),
                    ));
                }
            }
            Stage::Validate => {
                if tokens.is_empty() {
                    return Err(refuse(
                        vcodes::NOT_CANONICAL,
                        &kp,
                        "an empty acknowledgedRanges list is left out",
                    ));
                }
                acknowledged =
                    addresses::validate_acknowledged_ranges(&tokens).map_err(|e| e.at(&kp))?;
                ack_inputs = acknowledged.iter().copied().zip(0..).collect();
            }
        }
    }

    // requireAddressMatch: true only, and only where it can act (round 7
    // W14).
    let rp = join(base, "requireAddressMatch");
    let mut require = read_true_flag("requireAddressMatch", obj.get("requireAddressMatch"))
        .map_err(|e| e.at(&rp))?;
    if require && nd == 0 {
        match stage {
            Stage::Build => {
                rewrites.push(rewrite(
                    names::codes::REWRITE_DROPPED_REDUNDANT,
                    vec![rp.clone()],
                    Vec::new(),
                ));
                require = false;
            }
            Stage::Validate => return Err(refuse(
                vcodes::NOT_CANONICAL,
                &rp,
                "requireAddressMatch acts only on an allow domain selector, and this grant has \
                     none; a builder drops it",
            )),
        }
    }

    // The allow blocks' checks (3.3.4), on the canonical blocks.
    let block_prefixes: Vec<Prefix> = blocks.iter().map(|b| b.prefix).collect();
    // Round 8 X7: a block wholly inside one private block acknowledges its
    // class. A builder adds the class; a grant without it is not canonical.
    let written_classes = acknowledged.clone();
    let mut self_acknowledged: Vec<RangeClass> = block_prefixes
        .iter()
        .filter_map(|b| addresses::self_acknowledged_class(*b))
        .collect();
    self_acknowledged.sort();
    self_acknowledged.dedup();
    for c in &self_acknowledged {
        if acknowledged.contains(c) {
            continue;
        }
        match stage {
            Stage::Build => {
                acknowledged.push(*c);
                acknowledged.sort();
                if obj.get("acknowledgedRanges").is_none() && !builder_filled.contains(&kp) {
                    builder_filled.push(kp.clone());
                }
            }
            Stage::Validate => {
                return Err(refuse(
                    vcodes::NOT_CANONICAL,
                    &kp,
                    format!(
                        "an allow block lies inside a {} block and acknowledges it, so a builder \
                         lists {} here",
                        c.as_str(),
                        c.as_str()
                    ),
                ))
            }
        }
    }
    let block_path = |k: usize| match stage {
        Stage::Build => read::at(&ap, ranges[blocks[k].sources[0]].input),
        Stage::Validate => read::at(&ap, nd + k),
    };
    let block_notes = check_allow_blocks(&block_prefixes, &acknowledged, &nat64).map_err(|e| {
        let k: usize = e
            .path
            .trim_start_matches('/')
            .split('/')
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let mut detail = e.detail;
        if stage == Stage::Build && e.code == vcodes::SPECIAL_RANGE_UNACKNOWLEDGED {
            if let Some(b) = blocks.get(k) {
                detail.push_str(&written_blocks_detail(
                    b.prefix,
                    &b.sources,
                    &ranges,
                    &acknowledged,
                ));
            }
        }
        names::Refusal {
            code: e.code,
            path: block_path(k),
            detail,
        }
    })?;
    for c in unused_acknowledgements(&acknowledged, &block_prefixes) {
        let i = ack_inputs
            .iter()
            .find(|(d, _)| *d == c)
            .map(|(_, i)| *i)
            .unwrap_or(0);
        match stage {
            Stage::Build => rewrites.push(rewrite(
                names::codes::REWRITE_DROPPED_REDUNDANT,
                vec![read::at(&kp, i)],
                Vec::new(),
            )),
            Stage::Validate => {
                return Err(refuse(
                    vcodes::NOT_CANONICAL,
                    &read::at(&kp, i),
                    format!(
                        "no allow prefix overlaps the {} range, so a builder drops it",
                        c.as_str()
                    ),
                ))
            }
        }
    }
    let acknowledged: Vec<RangeClass> = {
        let unused = unused_acknowledgements(&acknowledged, &block_prefixes);
        acknowledged
            .into_iter()
            .filter(|c| !unused.contains(c))
            .collect()
    };

    let targets = Targets {
        domains: set.entries.iter().map(|r| r.entry.clone()).collect(),
        ranges: blocks.iter().map(|b| (b.prefix, b.value.clone())).collect(),
        nat64_prefixes: nat64,
        acknowledged_ranges: acknowledged,
        require_address_match: require,
    };
    if stage == Stage::Validate {
        read::require_canonical(&targets.to_json(), value, base, "targets")?;
        return Ok(ReadTargets {
            targets,
            written,
            rewrites,
            notes,
            builder_filled,
        });
    }

    // The report (builders).
    let in_path = |i: usize| read::at(&ap, i);
    let mut out_of: Vec<Option<usize>> = vec![None; domains.len()];
    for (k, r) in set.entries.iter().enumerate() {
        for &s in &r.sources {
            out_of[s] = Some(k);
        }
        let gp = read::at(&ap, k);
        // Identical inputs are drops; the rest merge.
        let mut seen: Vec<String> = Vec::new();
        let mut distinct: Vec<usize> = Vec::new();
        for &s in &r.sources {
            let j = crate::jcs::canonicalize_to_string(&domain_json(&domains[s].allow));
            if seen.contains(&j) {
                rewrites.push(rewrite(
                    codes::REWRITE_DROPPED_DUPLICATE,
                    vec![in_path(domains[s].input)],
                    Vec::new(),
                ));
            } else {
                seen.push(j);
                distinct.push(s);
            }
        }
        if distinct.len() > 1 {
            rewrites.push(rewrite(
                names::codes::REWRITE_MERGED,
                distinct
                    .iter()
                    .map(|&s| in_path(domains[s].input))
                    .collect(),
                vec![gp.clone()],
            ));
        }
        if r.reduced {
            rewrites.push(rewrite(
                names::codes::REWRITE_SERVICES_REDUCED,
                r.sources
                    .iter()
                    .map(|&s| in_path(domains[s].input))
                    .collect(),
                vec![join(&gp, "services")],
            ));
        }
        if r.sources.iter().all(|&s| domains[s].filled) {
            builder_filled.push(join(&gp, "services"));
        }
        let mut codes_here: Vec<&'static str> = Vec::new();
        for &s in &r.sources {
            for n in &domains[s].notes {
                if !codes_here.contains(n) {
                    codes_here.push(n);
                }
            }
        }
        for c in codes_here {
            let detail = match c {
                names::codes::NOTE_METADATA_IN_SELECTOR => {
                    "this allow selector holds a cloud metadata endpoint; the built-in deny still \
                     refuses it at decision time"
                }
                names::codes::NOTE_THIRD_PARTY_SELECTOR => {
                    "this name belongs to a third party: it skips the client's own domain proof, \
                     on the strength of the third party's written permission"
                }
                _ => "see the record's notes",
            };
            notes.push(Note::new(c, vec![gp.clone()], detail));
        }
    }
    for s in &set.dropped {
        rewrites.push(rewrite(
            names::codes::REWRITE_DROPPED_REDUNDANT,
            vec![in_path(domains[*s].input)],
            Vec::new(),
        ));
    }
    for (s, d) in domains.iter().enumerate() {
        let grant = out_of[s].map(|k| read::at(&ap, k));
        if let Some(lp) = &d.lowered_path {
            rewrites.push(rewrite(
                names::codes::REWRITE_LOWERED,
                vec![lp.clone()],
                grant.iter().map(|g| join(g, "name")).collect(),
            ));
        }
        if d.capped {
            rewrites.push(rewrite(
                names::codes::REWRITE_MAX_DEPTH_CAPPED,
                vec![in_path(d.input)],
                grant.into_iter().collect(),
            ));
        }
    }
    // Blocks: splits by service set, merges and absorptions.
    let mut blocks_of: Vec<Vec<usize>> = vec![Vec::new(); ranges.len()];
    for (k, b) in blocks.iter().enumerate() {
        for &s in &b.sources {
            blocks_of[s].push(k);
        }
    }
    let gpath = |k: usize| read::at(&ap, nd + k);
    for (s, ks) in blocks_of.iter().enumerate() {
        if ks.len() > 1 {
            rewrites.push(rewrite(
                names::codes::REWRITE_SPLIT_BY_SERVICES,
                vec![in_path(ranges[s].input)],
                ks.iter().map(|&k| gpath(k)).collect(),
            ));
        }
    }
    for (k, b) in blocks.iter().enumerate() {
        let mut seen: Vec<(Prefix, ServiceSet)> = Vec::new();
        let mut distinct: Vec<usize> = Vec::new();
        for &s in &b.sources {
            let key = (ranges[s].prefix, ranges[s].services.clone());
            if seen.contains(&key) {
                rewrites.push(rewrite(
                    codes::REWRITE_DROPPED_DUPLICATE,
                    vec![in_path(ranges[s].input)],
                    Vec::new(),
                ));
            } else {
                seen.push(key);
                distinct.push(s);
            }
        }
        if distinct.len() > 1 {
            let absorbed = distinct.iter().any(|&s| ranges[s].prefix == b.prefix)
                && distinct
                    .iter()
                    .all(|&s| ranges[s].services.is_subset(&b.value));
            let kind = if absorbed && distinct.iter().all(|&s| blocks_of[s].len() == 1) {
                codes::REWRITE_ABSORBED
            } else {
                names::codes::REWRITE_MERGED
            };
            rewrites.push(rewrite(
                kind,
                distinct.iter().map(|&s| in_path(ranges[s].input)).collect(),
                vec![gpath(k)],
            ));
        }
        if b.sources.iter().all(|&s| ranges[s].filled) {
            builder_filled.push(join(&gpath(k), "services"));
        }
        let n = &block_notes[k];
        if n.metadata_in_selector {
            notes.push(Note::new(
                names::codes::NOTE_METADATA_IN_SELECTOR,
                vec![gpath(k)],
                "this allow block holds a cloud metadata endpoint; the built-in deny still \
                 refuses it at decision time",
            ));
        }
        if !n.acknowledged.is_empty() {
            let own = addresses::self_acknowledged_class(b.prefix)
                .filter(|c| !written_classes.contains(c));
            let classes: Vec<String> = n
                .acknowledged
                .iter()
                .map(|c| {
                    if Some(*c) == own {
                        format!(
                            "{} (the block lies inside it, so it acknowledges it)",
                            c.as_str()
                        )
                    } else {
                        format!("{} (the client acknowledged it)", c.as_str())
                    }
                })
                .collect();
            notes.push(Note::new(
                names::codes::NOTE_SPECIAL_RANGE_ACKNOWLEDGED,
                vec![gpath(k)],
                format!(
                    "this allow block overlaps special ranges: {}",
                    classes.join(", ")
                ),
            ));
        }
    }
    // Round 9 R9-12: allow prefixes and allow domain selectors without
    // requireAddressMatch. Never a refusal.
    if nd > 0 && !blocks.is_empty() && !targets.require_address_match {
        notes.push(Note::new(
            codes::NOTE_NAMES_WITHOUT_ADDRESS_MATCH,
            (0..nd).map(|k| read::at(&ap, k)).collect(),
            "these name selectors reach every host they match, wherever it is, even outside \
             the allowed prefixes; set targets.requireAddressMatch to true to limit names to the \
             allowed prefixes",
        ));
    }
    Ok(ReadTargets {
        targets,
        written,
        rewrites,
        notes,
        builder_filled,
    })
}

/// Round 9 R9-16: when the allow block a builder refused for an
/// unacknowledged special range is not one block as written, say which
/// written blocks formed it and that acknowledging the class builds it.
/// Empty when the block is written as it is.
fn written_blocks_detail(
    block: Prefix,
    sources: &[usize],
    ranges: &[ReadRange],
    acknowledged: &[RangeClass],
) -> String {
    let mut written: Vec<Prefix> = sources.iter().map(|&s| ranges[s].prefix).collect();
    written.sort();
    written.dedup();
    if written == [block] {
        return String::new();
    }
    let classes: Vec<&str> = addresses::special_classes_overlapping(block)
        .into_iter()
        .filter(|c| !acknowledged.contains(c))
        .map(|c| c.as_str())
        .collect();
    if classes.is_empty() {
        return String::new();
    }
    let texts: Vec<String> = written.iter().map(|p| p.canonical_text()).collect();
    let formed = match texts.as_slice() {
        [one] => format!("the written block {one} gives"),
        [rest @ .., last] => format!("the written blocks {} and {last} form", rest.join(", ")),
        [] => return String::new(),
    };
    format!(
        "; {formed} {}, and acknowledging {} builds it",
        block.canonical_text(),
        classes.join(" and ")
    )
}

/// The allow domain selectors of a grant that match a host, for the
/// `issuer_host_in_scope` note.
pub(super) fn domains_matching<'a>(
    targets: &'a Targets,
    host: &'a str,
) -> impl Iterator<Item = (usize, &'a DomainSelector)> + 'a {
    targets
        .domains
        .iter()
        .enumerate()
        .filter(move |(_, d)| d.selector.matches(host))
        .map(|(k, d)| (k, &d.selector))
}
