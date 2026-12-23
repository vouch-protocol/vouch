// A cargo-fuzz target for the engagement grant's DNS name rules (design
// record 3.3.1) and domain selector matching (3.3.2): any input must give an
// answer or a refusal, never a panic, and the answers must agree with each
// other. Round 6: names in resolutions (strict or loose, matched label by
// label) and the room below a wildcard's name (a built selector always fits
// in 253 bytes, and the validator refuses what a builder caps). Seed corpus:
// fuzz/seed_corpus.py.
#![no_main]

use libfuzzer_sys::fuzz_target;
use vouch_core::engagement::names::{
    build_name, check_domain_selector, check_target_alias, check_target_host, codes, depth_bound,
    domain_shorthand, is_loose_name, parse_resolution_name, validate_name, DomainSelector,
    DomainSelectorFields, EntryRole, ResolutionName, ShorthandList, Stage, WildcardPolicy,
    MAX_NAME_BYTES,
};

/// The slow reference: compare label lists without ASCII case.
fn slow_matches(s: &DomainSelector, host: &str) -> bool {
    let anchor: Vec<&str> = s.name.split('.').collect();
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < anchor.len() {
        return false;
    }
    let depth = labels.len() - anchor.len();
    let same = labels[depth..]
        .iter()
        .zip(&anchor)
        .all(|(h, a)| h.eq_ignore_ascii_case(a));
    same && match s.policy {
        WildcardPolicy::ExactOnly => depth == 0,
        WildcardPolicy::SingleLevel => depth == 1,
        WildcardPolicy::AllSubdomains => {
            depth >= 1 && s.max_depth.map_or(true, |m| depth <= usize::from(m))
        }
        WildcardPolicy::NameAndSubdomains => true,
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    // "anchor\nhost": the anchor as a name, then matching against the host.
    let (first, host) = text.split_once('\n').unwrap_or((text, ""));
    match build_name(first) {
        Ok(b) => {
            let again = build_name(&b.name).expect("a canonical name builds again");
            assert_eq!(again.name, b.name);
            assert!(!again.lowered);
            assert!(validate_name(&b.name).is_ok());
            assert!(
                check_target_host(first).is_ok(),
                "a target reads what an entry reads"
            );
            assert_eq!(b.name.len(), first.len());
            assert_eq!(b.lowered, validate_name(first).is_err());
            if check_target_host(host).is_ok() {
                for policy in WildcardPolicy::ALL {
                    for max_depth in [None, Some(2u8), Some(127)] {
                        let s = DomainSelector {
                            name: b.name.clone(),
                            policy,
                            max_depth,
                        };
                        assert_eq!(s.matches(host), slow_matches(&s, host), "{policy:?} {host}");
                    }
                }
            }
        }
        Err(e) => {
            let v = validate_name(first).expect_err("the validator refuses what the builder does");
            assert_eq!(v.code, e.code);
            assert_eq!(check_target_host(first).map_err(|t| t.code), Err(e.code));
        }
    }
    let _ = check_target_alias(first);
    // Names in resolutions: strict, loose or resolutions_invalid, and the
    // loose form matches like the slow reference, deny and raising only.
    match parse_resolution_name(first) {
        Ok(ResolutionName::Name(n)) => {
            assert_eq!(n, first);
            assert!(validate_name(first).is_ok());
        }
        Ok(r @ ResolutionName::Loose { .. }) => {
            assert!(validate_name(first).is_err() && is_loose_name(first));
            assert!(r.may_match(EntryRole::Deny) && !r.may_match(EntryRole::Allow));
            if let Ok(b) = build_name(host) {
                for policy in WildcardPolicy::ALL {
                    let s = DomainSelector {
                        name: b.name.clone(),
                        policy,
                        max_depth: Some(2),
                    };
                    assert_eq!(r.matches(&s), slow_matches(&s, first), "{policy:?}");
                }
            }
        }
        Err(e) => {
            assert_eq!(e.code, codes::RESOLUTIONS_INVALID);
            assert!(validate_name(first).is_err() && !is_loose_name(first));
        }
    }
    // The room below a name: whatever maxDepth a request asks for, a
    // builder's selector fits, and validates as written.
    if let Ok(b) = build_name(first) {
        let room = depth_bound(&b.name);
        let depth = i64::from(data.len() as u8 % 130);
        for (policy, role) in [
            ("all_subdomains", EntryRole::Allow),
            ("all_subdomains", EntryRole::CriticalityBelowDefault),
            ("single_level", EntryRole::Allow),
            ("name_and_subdomains", EntryRole::Deny),
        ] {
            let allow_all = policy == "all_subdomains" && role == EntryRole::Allow;
            let fields = DomainSelectorFields {
                name: &b.name,
                wildcard_policy: policy,
                max_depth: allow_all.then_some(depth),
                approval_reference: allow_all,
                third_party_authorization: false,
                shared_address: false,
            };
            match check_domain_selector(&fields, role, Stage::Build) {
                Ok(c) => {
                    let deepest = match c.selector.max_depth {
                        Some(d) => u32::from(d),
                        None if c.selector.policy == WildcardPolicy::AllSubdomains => room,
                        None => 1,
                    };
                    assert!(room >= 1 && deepest <= room);
                    let below = "a.".repeat(deepest as usize);
                    assert!(below.len() + b.name.len() <= MAX_NAME_BYTES);
                    let checked = check_domain_selector(&fields, role, Stage::Validate);
                    assert_eq!(checked.is_ok(), c.capped_from.is_none());
                }
                // Only a name with no room is refused for its form.
                Err(e) => assert!(
                    room == 0 || e.code != codes::SELECTOR_FORM_NOT_ALLOWED,
                    "{e}"
                ),
            }
        }
    }
    // Round 19 F19-1: one order for a selector's checks, so a value both
    // stages refuse gets the same code and path in each (the builder-only
    // third_party_unapproved aside), and the validator refuses a value the
    // builder accepts only when the builder capped it (not_canonical).
    if let Ok(b) = build_name(first) {
        let depth = i64::from(data.len() as u8 % 130);
        for policy in [
            "exact_only",
            "single_level",
            "all_subdomains",
            "name_and_subdomains",
        ] {
            for role in [
                EntryRole::Allow,
                EntryRole::Deny,
                EntryRole::CriticalityBelowDefault,
                EntryRole::CriticalityAtOrAboveDefault,
            ] {
                for (with_depth, with_approval) in
                    [(false, false), (true, false), (false, true), (true, true)]
                {
                    let fields = DomainSelectorFields {
                        name: &b.name,
                        wildcard_policy: policy,
                        max_depth: with_depth.then_some(depth),
                        approval_reference: with_approval,
                        third_party_authorization: false,
                        shared_address: false,
                    };
                    let built = check_domain_selector(&fields, role, Stage::Build);
                    let validated = check_domain_selector(&fields, role, Stage::Validate);
                    match (built, validated) {
                        (Ok(c), Ok(_)) => assert!(c.capped_from.is_none()),
                        (Ok(c), Err(v)) => assert!(
                            c.capped_from.is_some() && v.code == codes::NOT_CANONICAL,
                            "{v}"
                        ),
                        (Err(e), Ok(_)) => {
                            assert_eq!(e.code, codes::THIRD_PARTY_UNAPPROVED, "{e}")
                        }
                        (Err(e), Err(v)) => assert!(
                            e.code == codes::THIRD_PARTY_UNAPPROVED
                                || (e.code, &e.path) == (v.code, &v.path),
                            "{e} / {v}"
                        ),
                    }
                }
            }
        }
    }
    for list in [
        ShorthandList::Assets,
        ShorthandList::HardDeny,
        ShorthandList::Criticality {
            at_or_above_default: true,
        },
        ShorthandList::Criticality {
            at_or_above_default: false,
        },
    ] {
        if let Ok(s) = domain_shorthand(first, list) {
            assert!(validate_name(&s.checked.selector.name).is_ok());
        }
    }
});
