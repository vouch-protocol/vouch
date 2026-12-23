//! Property tests for the grant record, with fixed seeds:
//!
//! - `build_grant` then `validate_grant` accepts the builder's own output,
//!   and the digest is the content digest of those bytes;
//! - rebuilding a built grant changes nothing;
//! - equivalent requests (lists in any order, names in any case, repeats)
//!   build to the same bytes and digest, or are refused with the same code
//!   (E2).

use std::collections::BTreeMap;

use proptest::prelude::*;
use proptest::test_runner::{Config, RngSeed};
use serde_json::{json, Value};

use super::tests::{domain, range, set, tcp, u1, with};
use super::*;

fn fixed(seed: u64, cases: u32) -> Config {
    Config {
        cases,
        rng_seed: RngSeed::Fixed(seed),
        failure_persistence: None,
        ..Config::default()
    }
}

fn p(rest: &str) -> String {
    super::tests::p(rest)
}

const ALLOW_NAMES: [&str; 4] = [
    "app.example.com",
    "api.example.com",
    "www.example.com",
    "shop.example.org",
];
const ALLOW_RANGES: [&str; 5] = [
    "10.1.0.0/16",
    "10.1.0.0/24",
    "10.1.2.0/23",
    "10.2.0.0/16",
    "10.2.0.0/17",
];
const DENY_RANGES: [&str; 5] = [
    "10.1.0.0/25",
    "10.1.0.128/25",
    "10.1.5.0/24",
    "10.3.0.0/16",
    "10.3.1.0/24",
];
const DENY_NAMES: [(&str, &str); 3] = [
    ("db.example.com", "name_and_subdomains"),
    ("db.example.com", "exact_only"),
    ("pay.example.net", "exact_only"),
];
const ENTRY_ADDRESSES: [&str; 3] = ["10.9.0.0/24", "10.9.1.0/24", "10.9.0.0/25"];
const CRIT: [(&str, &str); 5] = [
    ("10.1.0.0/24", "critical"),
    ("10.1.1.0/24", "non_production"),
    ("10.2.0.0/16", "unknown"),
    ("10.2.128.0/17", "unknown"),
    ("10.4.0.0/24", "critical"),
];
const CATEGORIES: [&str; 2] = ["production_database", "other"];

fn services(pick: u8) -> Value {
    match pick % 4 {
        0 => tcp(&["443"]),
        1 => tcp(&["22", "443"]),
        2 => json!([{"protocol": "udp", "ports": ["53"]}]),
        _ => json!([{"protocol": "icmp"}, {"protocol": "tcp", "ports": ["8443"]}]),
    }
}

/// A request picked from the pools. Every pick is (index, extra bits).
#[derive(Clone, Debug)]
struct Picks {
    allow_names: Vec<(u8, u8)>,
    allow_ranges: Vec<(u8, u8)>,
    deny_ranges: Vec<(u8, u8)>,
    deny_names: Vec<(u8, u8)>,
    crit: Vec<u8>,
    repeat_tokens: bool,
}

fn picks() -> impl Strategy<Value = Picks> {
    (
        prop::collection::vec((any::<u8>(), any::<u8>()), 0..4),
        prop::collection::vec((any::<u8>(), any::<u8>()), 0..4),
        prop::collection::vec((any::<u8>(), any::<u8>()), 0..5),
        prop::collection::vec((any::<u8>(), any::<u8>()), 0..3),
        prop::collection::vec(any::<u8>(), 0..4),
        any::<bool>(),
    )
        .prop_map(
            |(allow_names, allow_ranges, deny_ranges, deny_names, crit, repeat_tokens)| Picks {
                allow_names,
                allow_ranges,
                deny_ranges,
                deny_names,
                crit,
                repeat_tokens,
            },
        )
}

fn upper_some(name: &str, bits: u8) -> String {
    name.chars()
        .enumerate()
        .map(|(i, c)| {
            if bits & (1 << (i % 8)) != 0 {
                c.to_ascii_uppercase()
            } else {
                c
            }
        })
        .collect()
}

/// A deterministic shuffle (a small linear congruential generator), so the
/// same seed gives the same order.
fn shuffle<T>(items: &mut [T], seed: u64) {
    let mut state = seed | 1;
    for i in (1..items.len()).rev() {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let j = (state >> 33) as usize % (i + 1);
        items.swap(i, j);
    }
}

/// Build the request. With `order` set, every list is shuffled and names
/// change case: an equivalent request.
fn request(k: &Picks, order: Option<u64>) -> Value {
    let mut r = u1();
    let spell = |name: &str, bits: u8| match order {
        Some(_) => upper_some(name, bits),
        None => name.to_string(),
    };
    let mut assets: Vec<Value> = Vec::new();
    for (i, bits) in &k.allow_names {
        let name = ALLOW_NAMES[*i as usize % ALLOW_NAMES.len()];
        assets.push(with(
            domain(&spell(name, *bits), "exact_only"),
            "services",
            services(*bits),
        ));
    }
    for (i, bits) in &k.allow_ranges {
        let prefix = ALLOW_RANGES[*i as usize % ALLOW_RANGES.len()];
        assets.push(with(range(prefix), "services", services(*bits)));
    }
    if assets.is_empty() {
        assets.push(with(
            domain("app.example.com", "exact_only"),
            "services",
            tcp(&["443"]),
        ));
    }
    let mut deny: Vec<Value> = Vec::new();
    let mut used = std::collections::BTreeSet::new();
    for (i, bits) in &k.deny_ranges {
        let prefix = DENY_RANGES[*i as usize % DENY_RANGES.len()];
        let reason = if bits & 1 == 0 { "db" } else { "app" };
        let mut e = json!({"target": prefix, "reason": reason});
        if bits & 2 != 0 {
            let c = CATEGORIES[(*bits as usize >> 2) % 2];
            used.insert(c);
            e = with(e, "categories", json!([c]));
        }
        deny.push(e);
    }
    for (i, bits) in &k.deny_names {
        let (name, policy) = DENY_NAMES[*i as usize % DENY_NAMES.len()];
        let mut e = json!({"target": domain(&spell(name, *bits), policy), "reason": "names"});
        if bits & 1 == 0 {
            e = with(e, "addressesUnknown", json!(true));
        } else {
            let a = ENTRY_ADDRESSES[(*bits as usize >> 1) % ENTRY_ADDRESSES.len()];
            e = with(e, "addresses", json!([a]));
        }
        deny.push(e);
    }
    let mut crit: Vec<Value> = k
        .crit
        .iter()
        .map(|i| {
            let (t, level) = CRIT[*i as usize % CRIT.len()];
            json!({"target": t, "criticality": level})
        })
        .collect();
    let mut allowed = vec![
        "passive_reconnaissance",
        "bounded_exploitation_attempts",
        "authenticated_read_only_checks",
    ];
    let mut no_impact = vec!["passive_reconnaissance", "authenticated_read_only_checks"];
    if k.repeat_tokens {
        allowed.push("passive_reconnaissance");
        no_impact.push("authenticated_read_only_checks");
    }
    let mut contacts = vec![
        json!({"role": "escalation", "contact": "soc@example.com"}),
        json!({"role": "legal", "contact": "legal@example.com"}),
    ];
    if let Some(seed) = order {
        shuffle(&mut assets, seed);
        shuffle(&mut deny, seed.rotate_left(7));
        shuffle(&mut crit, seed.rotate_left(13));
        shuffle(&mut allowed, seed.rotate_left(19));
        shuffle(&mut no_impact, seed.rotate_left(23));
        shuffle(&mut contacts, seed.rotate_left(29));
    }
    let statement = |key: &str| {
        if used.contains(key) {
            "listed"
        } else {
            "none_in_scope"
        }
    };
    set(&mut r, &p("/targets/assets"), json!(assets));
    set(
        &mut r,
        &p("/targets/acknowledgedRanges"),
        json!(["private_use"]),
    );
    set(&mut r, &p("/hardDeny"), json!(deny));
    set(
        &mut r,
        &p("/hardDenyCategories"),
        json!({
            "control_system": "none_in_scope",
            "critical_infrastructure": "none_in_scope",
            "financial_transaction": "none_in_scope",
            "identity_provider": "none_in_scope",
            "pii_phi_datastore": "none_in_scope",
            "production_database": statement("production_database"),
        }),
    );
    if !crit.is_empty() {
        set(&mut r, &p("/assetCriticality/assets"), json!(crit));
    }
    set(&mut r, &p("/actions/allowed"), json!(allowed));
    set(&mut r, &p("/actions/classes/noImpact"), json!(no_impact));
    set(&mut r, &p("/escalation/contacts"), json!(contacts));
    r
}

proptest! {
    #![proptest_config(fixed(0x6772_616e, 400))]

    /// The validator accepts every grant a builder returns, and the
    /// digest is the content digest of those bytes.
    #[test]
    fn built_grants_validate(k in picks()) {
        let r = request(&k, None);
        if let Ok(b) = build_grant(&r) {
            let v = validate_grant(&b.grant).unwrap();
            prop_assert_eq!(
                v.engagement_digest,
                crate::revoked_list::content_digest(&b.grant).unwrap()
            );
            // The report is sorted, and its overlap pairs name entries that
            // exist.
            let rj = b.report.to_json();
            for list in ["rewrites", "overlappingDeny", "overlappingCriticality", "localTimes", "builderFilled", "notes"] {
                let items = rj[list].as_array().unwrap();
                let keys: Vec<String> = items.iter().map(crate::jcs::canonicalize_to_string).collect();
                let mut sorted = keys.clone();
                sorted.sort();
                prop_assert_eq!(keys, sorted, "{} is not sorted", list);
            }
            for pair in b.report.overlapping_deny.iter().chain(&b.report.overlapping_criticality) {
                for path in pair {
                    prop_assert!(b.grant.pointer(path).is_some(), "{}", path);
                }
            }
        }
    }

    /// Rebuilding a built grant changes nothing. A split block that lies
    /// inside a deny entry stops the rebuild (allow_inside_deny reads the
    /// selectors as written), and nothing else does.
    #[test]
    fn rebuilding_changes_nothing(k in picks()) {
        let r = request(&k, None);
        if let Ok(b) = build_grant(&r) {
            let again = with(b.grant.clone(), "timesAreUtc", json!(true));
            match build_grant(&again) {
                Ok(b2) => prop_assert_eq!(b2.grant, b.grant),
                Err(e) => prop_assert_eq!(e.code, "allow_inside_deny", "{}", e),
            }
        }
    }

    /// Equivalent requests build to the same bytes and digest (E2).
    #[test]
    fn equivalent_requests_agree(k in picks(), seed in any::<u64>()) {
        let a = build_grant(&request(&k, None));
        let b = build_grant(&request(&k, Some(seed)));
        match (a, b) {
            (Ok(a), Ok(b)) => {
                prop_assert_eq!(
                    crate::jcs::canonicalize(&a.grant),
                    crate::jcs::canonicalize(&b.grant)
                );
                prop_assert_eq!(
                    engagement_digest(&a.grant).unwrap(),
                    engagement_digest(&b.grant).unwrap()
                );
            }
            (Err(a), Err(b)) => prop_assert_eq!(a.code, b.code),
            (a, b) => prop_assert!(false, "one built, one refused: {:?} / {:?}", a.err(), b.err()),
        }
    }
}

/// The share of picks that build, so the properties are not vacuous.
#[test]
fn most_picks_build() {
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;
    let mut runner = TestRunner::new(fixed(0x6772_616e, 400));
    let mut ok = 0;
    for _ in 0..400 {
        let k = picks().new_tree(&mut runner).unwrap().current();
        if build_grant(&request(&k, None)).is_ok() {
            ok += 1;
        }
    }
    assert!(ok > 120, "only {ok} of 400 picks build");
}

// Round 11 F11-5: the carve comes before the union by services. The builder
// aggregates, then carves and drops; a plain carve-first model must give
// the same blocks for any request, and refuse the same written selectors.

const V6_BLOCKS: [&str; 12] = [
    "2001:db8:a::/48",
    "2001:db8:a::/47",
    "2001:db8:a::/56",
    "2001:db8:a:64::/95",
    "2001:db8:a:64::/64",
    "2001:db8:a:64:0:1::/96",
    "2001:db8:a:64:0:1:0:5/128",
    "2001:db8:a:64:8000::/65",
    "2001:db8:a:65::/64",
    "2001:db8:a:65::10/128",
    "2001:db8:b::/48",
    "2001:db8:a:64::/96",
];
const V6_LISTED: [&[&str]; 4] = [
    &["2001:db8:a:64::/96"],
    &["2001:db8:a:64::/64"],
    &["2001:db8:a:64::/96", "2001:db8:a:64:0:1::/96"],
    &["2001:db8:a:64::/96", "2001:db8:b:64::/96"],
];

fn carve_request(
    blocks: &[(u8, u8)],
    listed: u8,
) -> (Value, Vec<(String, Value)>, &'static [&'static str]) {
    let listed = V6_LISTED[listed as usize % V6_LISTED.len()];
    let written: Vec<(String, Value)> = blocks
        .iter()
        .map(|(i, bits)| {
            (
                V6_BLOCKS[*i as usize % V6_BLOCKS.len()].to_string(),
                services(*bits),
            )
        })
        .collect();
    let mut r = u1();
    let assets: Vec<Value> = written
        .iter()
        .map(|(b, s)| with(range(b), "services", s.clone()))
        .collect();
    set(
        &mut r,
        &p("/targets"),
        json!({"assets": assets, "nat64Prefixes": listed}),
    );
    (r, written, listed)
}

proptest! {
    #![proptest_config(fixed(0x7231_315f, 300))]

    #[test]
    fn carve_first_model_agrees(
        blocks in prop::collection::vec((any::<u8>(), any::<u8>()), 1..6),
        listed in any::<u8>(),
    ) {
        use crate::engagement::addresses::{
            aggregate_by, carve_translator_prefixes, check_allow_blocks, parse_prefix,
            services::build_services, ServiceSet,
        };
        let (r, written, listed) = carve_request(&blocks, listed);
        let nat64: Vec<_> = listed.iter().map(|t| parse_prefix(t).unwrap()).collect();
        let got = build_grant(&r);
        // The model: a written selector inside, equal to, or covered whole by
        // the listed prefixes is refused at its own path; the rest are carved
        // one by one, then aggregated.
        let mut fed: Vec<(crate::engagement::addresses::Prefix, ServiceSet)> = Vec::new();
        let mut refused_at: Option<usize> = None;
        for (i, (t, s)) in written.iter().enumerate() {
            let b = parse_prefix(t).unwrap();
            let svc = build_services(s).unwrap().services;
            match carve_translator_prefixes(b, &nat64) {
                Some(c) if c.pieces.is_empty() => {
                    refused_at.get_or_insert(i);
                }
                Some(c) => fed.extend(c.pieces.into_iter().map(|p| (p, svc.clone()))),
                None if nat64.iter().any(|n| n.contains(b)) => {
                    refused_at.get_or_insert(i);
                }
                None => fed.push((b, svc)),
            }
        }
        if let Some(i) = refused_at {
            let e = got.expect_err("the model refuses");
            prop_assert_eq!(e.code, "address_embeds_ipv4");
            prop_assert_eq!(e.path, p(&format!("/targets/assets/{i}")));
        } else {
            let model = aggregate_by(&fed, |a, b| a.union(b));
            let prefixes: Vec<_> = model.iter().map(|m| m.prefix).collect();
            match got {
                Ok(b) => {
                    let assets = b.grant.pointer(&p("/targets/assets")).unwrap().as_array().unwrap().clone();
                    let want: Vec<Value> = model
                        .iter()
                        .map(|m| json!({"kind": "ipRange", "prefix": m.prefix.canonical_text(), "services": m.value.to_json()}))
                        .collect();
                    prop_assert_eq!(assets, want);
                    validate_grant(&b.grant).unwrap();
                    // A split names exactly the selectors whose carved
                    // addresses carry more than one set of services, and a
                    // carve exactly those that strictly hold a listed prefix.
                    for (i, (t, _)) in written.iter().enumerate() {
                        let w = parse_prefix(t).unwrap();
                        let sets: Vec<&ServiceSet> = model
                            .iter()
                            .filter(|m| w.overlaps(m.prefix))
                            .map(|m| &m.value)
                            .collect();
                        let split = sets.iter().any(|s| *s != sets[0]);
                        let at = p(&format!("/targets/assets/{i}"));
                        let named = |kind: &str| {
                            b.report
                                .rewrites
                                .iter()
                                .any(|r| r.kind == kind && r.input_paths.contains(&at))
                        };
                        prop_assert_eq!(named("split_by_services"), split, "{}", t);
                        let holds = nat64.iter().any(|n| w.contains(*n) && *n != w);
                        prop_assert_eq!(named("translator_prefix_carved"), holds, "{}", t);
                    }
                }
                Err(e) => {
                    // Refused for another reason: the model's blocks are
                    // refused by the same check.
                    let m = check_allow_blocks(&prefixes, &[], &nat64).unwrap_err();
                    prop_assert_eq!(e.code, m.code);
                }
            }
        }
    }
}

/// The carve-first picks both build and refuse often, so the model test is
/// not vacuous.
#[test]
fn carve_picks_build_and_refuse() {
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;
    let mut runner = TestRunner::new(fixed(0x7231_315f, 300));
    let strategy = (
        prop::collection::vec((any::<u8>(), any::<u8>()), 1..6),
        any::<u8>(),
    );
    let (mut ok, mut written_refused, mut other) = (0, 0, 0);
    for _ in 0..300 {
        let (blocks, listed) = strategy.new_tree(&mut runner).unwrap().current();
        match build_grant(&carve_request(&blocks, listed).0) {
            Ok(_) => ok += 1,
            Err(e) if e.code == "address_embeds_ipv4" => written_refused += 1,
            Err(_) => other += 1,
        }
    }
    eprintln!("carve picks: {ok} built, {written_refused} address_embeds_ipv4, {other} other");
    assert!(
        ok > 60 && written_refused > 30,
        "{ok} built, {written_refused} refused"
    );
}

// Round 12 F12-11: a criticality entry below the default is carved like an
// allow block. The builder aggregates each level's blocks, then carves; a
// plain carve-first model must give the same entries for any request, and
// refuse the same written entries.

const LOWER_LEVELS: [&str; 3] = ["non_production", "production", "unknown"];

fn lowering_request(
    blocks: &[(u8, u8)],
    listed: u8,
) -> (Value, Vec<(String, &'static str)>, &'static [&'static str]) {
    let listed = V6_LISTED[listed as usize % V6_LISTED.len()];
    let written: Vec<(String, &'static str)> = blocks
        .iter()
        .map(|(i, l)| {
            (
                V6_BLOCKS[*i as usize % V6_BLOCKS.len()].to_string(),
                LOWER_LEVELS[*l as usize % LOWER_LEVELS.len()],
            )
        })
        .collect();
    let mut r = u1();
    set(&mut r, &p("/targets/nat64Prefixes"), json!(listed));
    let assets: Vec<Value> = written
        .iter()
        .map(|(b, l)| json!({"target": b, "criticality": l}))
        .collect();
    // With the default at critical, all three levels lower.
    set(
        &mut r,
        &p("/assetCriticality"),
        json!({"default": "critical", "assets": assets}),
    );
    (r, written, listed)
}

proptest! {
    #![proptest_config(fixed(0x7231_325f, 300))]

    #[test]
    fn lowering_carve_first_model_agrees(
        blocks in prop::collection::vec((any::<u8>(), any::<u8>()), 1..6),
        listed in any::<u8>(),
    ) {
        use crate::engagement::addresses::{
            aggregate_by, carve_translator_prefixes, check_lowering_blocks, parse_prefix, Prefix,
        };
        let (r, written, listed) = lowering_request(&blocks, listed);
        let nat64: Vec<_> = listed.iter().map(|t| parse_prefix(t).unwrap()).collect();
        let got = build_grant(&r);
        // The model: a written entry inside, equal to, or covered whole by
        // the listed prefixes is refused at its own path; the rest are carved
        // one by one, then aggregated level by level.
        let mut fed: Vec<(Prefix, &str)> = Vec::new();
        let mut refused_at: Option<usize> = None;
        for (i, (t, level)) in written.iter().enumerate() {
            let b = parse_prefix(t).unwrap();
            match carve_translator_prefixes(b, &nat64) {
                Some(c) if c.pieces.is_empty() => {
                    refused_at.get_or_insert(i);
                }
                Some(c) => fed.extend(c.pieces.into_iter().map(|q| (q, *level))),
                None if nat64.iter().any(|n| n.contains(b)) => {
                    refused_at.get_or_insert(i);
                }
                None => fed.push((b, *level)),
            }
        }
        if let Some(i) = refused_at {
            let e = got.expect_err("the model refuses");
            prop_assert_eq!(e.code, "address_embeds_ipv4");
            prop_assert_eq!(e.path, p(&format!("/assetCriticality/assets/{i}/target")));
            return Ok(());
        }
        let mut model: Vec<(Prefix, &str)> = Vec::new();
        for level in LOWER_LEVELS {
            let mine: Vec<(Prefix, ())> =
                fed.iter().filter(|(_, l)| *l == level).map(|(q, _)| (*q, ())).collect();
            model.extend(aggregate_by(&mine, |_, _| ()).into_iter().map(|b| (b.prefix, level)));
        }
        let mut want: Vec<String> = model
            .iter()
            .map(|(q, l)| {
                crate::jcs::canonicalize_to_string(&json!({
                    "target": {"kind": "ipRange", "prefix": q.canonical_text()},
                    "criticality": l,
                }))
            })
            .collect();
        want.sort();
        match got {
            Ok(b) => {
                let mut have: Vec<String> = b
                    .grant
                    .pointer(&p("/assetCriticality/assets"))
                    .unwrap()
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(crate::jcs::canonicalize_to_string)
                    .collect();
                have.sort();
                prop_assert_eq!(have, want);
                validate_grant(&b.grant).unwrap();
                let mut again = b.grant.clone();
                again["timesAreUtc"] = json!(true);
                prop_assert_eq!(build_grant(&again).unwrap().grant, b.grant.clone());
                // A carve names exactly the written entries that strictly
                // hold a listed prefix.
                for (i, (t, _)) in written.iter().enumerate() {
                    let w = parse_prefix(t).unwrap();
                    let at = p(&format!("/assetCriticality/assets/{i}"));
                    let named = b.report.rewrites.iter().any(|r| {
                        r.kind == "translator_prefix_carved" && r.input_paths.contains(&at)
                    });
                    let holds = nat64.iter().any(|n| w.contains(*n) && *n != w);
                    prop_assert_eq!(named, holds, "{}", t);
                }
            }
            Err(e) if e.code == "duplicate_entry" => {
                // Two levels for one block.
                let mut blocks: Vec<Prefix> = model.iter().map(|(q, _)| *q).collect();
                blocks.sort();
                prop_assert!(blocks.windows(2).any(|w| w[0] == w[1]), "{}", e);
            }
            Err(e) => {
                // Refused for another reason: the model's blocks are refused
                // by the same check.
                let blocks: Vec<Prefix> = model.iter().map(|(q, _)| *q).collect();
                let m = check_lowering_blocks(&blocks, &nat64).unwrap_err();
                prop_assert_eq!(e.code, m.code, "{}", e);
            }
        }
    }
}

/// The lowering picks both build and refuse often, so the model test is not
/// vacuous.
#[test]
fn lowering_picks_build_and_refuse() {
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;
    let mut runner = TestRunner::new(fixed(0x7231_325f, 300));
    let strategy = (
        prop::collection::vec((any::<u8>(), any::<u8>()), 1..6),
        any::<u8>(),
    );
    let (mut ok, mut carved, mut refused) = (0, 0, 0);
    let mut codes: BTreeMap<&str, usize> = BTreeMap::new();
    for _ in 0..300 {
        let (blocks, listed) = strategy.new_tree(&mut runner).unwrap().current();
        let got = build_grant(&lowering_request(&blocks, listed).0);
        if let Err(e) = &got {
            *codes.entry(e.code).or_default() += 1;
        }
        match got {
            Ok(b) => {
                ok += 1;
                if b.report
                    .rewrites
                    .iter()
                    .any(|r| r.kind == "translator_prefix_carved")
                {
                    carved += 1;
                }
            }
            Err(_) => refused += 1,
        }
    }
    eprintln!("lowering picks: {ok} built ({carved} carved), {refused} refused: {codes:?}");
    assert!(
        ok > 60 && carved > 30 && refused > 30,
        "{ok} {carved} {refused}"
    );
}
