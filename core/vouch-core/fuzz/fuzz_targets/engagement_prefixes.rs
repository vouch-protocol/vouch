// A cargo-fuzz target for the engagement grant's prefix rules (design record
// 3.3.3 to 3.3.5): any input must give an answer or a refusal, never a
// panic. Aggregation must keep every address, write disjoint sorted blocks
// and be idempotent; overlap pairs must agree with checking every pair.
// Round 6: raising criticality prefixes follow the deny rule, and the allow
// blocks of a grant are checked as a set, the ISATAP test on their union.
// Seed corpus: fuzz/seed_corpus.py.
#![no_main]

use libfuzzer_sys::fuzz_target;
use vouch_core::engagement::addresses::{
    aggregate, build_entry_addresses, build_nat64_prefixes, check_allow_block, check_allow_blocks,
    check_prefix_carrying, overlapping_pairs, parse_prefix, shorthand_prefix, Address, Prefix,
    PrefixRole, RangeClass,
};
use vouch_core::engagement::names::codes;

fn at(p: Prefix, value: u128) -> Address {
    if p.is_ipv4() {
        Address::V4(value as u32)
    } else {
        Address::V6(value)
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let items: Vec<&str> = text
        .split(|c: char| c == ',' || c == '\n' || c == ' ')
        .filter(|s| !s.is_empty())
        .take(64)
        .collect();
    let mut prefixes = Vec::new();
    for item in &items {
        if let Ok(p) = parse_prefix(item) {
            assert_eq!(parse_prefix(&p.canonical_text()), Ok(p));
            prefixes.push(p);
        }
        let _ = shorthand_prefix(item);
    }
    let blocks = aggregate(&prefixes);
    assert!(blocks.windows(2).all(|w| w[0] < w[1]), "sorted");
    assert!(overlapping_pairs(&blocks).is_empty(), "disjoint");
    assert_eq!(aggregate(&blocks), blocks, "idempotent");
    // Never narrows: every input's first and last address is in a block.
    for p in &prefixes {
        for v in [p.first(), p.last()] {
            assert!(
                blocks.iter().any(|b| b.contains_address(at(*p, v))),
                "{p} lost"
            );
        }
    }
    // Never widens: every block's first and last address is in an input.
    for b in &blocks {
        for v in [b.first(), b.last()] {
            assert!(
                prefixes.iter().any(|p| p.contains_address(at(*b, v))),
                "{b} added"
            );
        }
    }
    let pairs = overlapping_pairs(&prefixes);
    let mut slow = Vec::new();
    for i in 0..prefixes.len() {
        for j in i + 1..prefixes.len() {
            if prefixes[i].overlaps(prefixes[j]) {
                slow.push((i, j));
            }
        }
    }
    assert_eq!(pairs, slow);
    let nat64: Vec<Prefix> = prefixes
        .iter()
        .copied()
        .filter(|p| !p.is_ipv4())
        .take(4)
        .collect();
    let all: Vec<RangeClass> = RangeClass::all().collect();
    for p in &blocks {
        let _ = check_allow_block(*p, &all, &nat64);
        let _ = check_allow_block(*p, &[], &[]);
        for role in [
            PrefixRole::Allow,
            PrefixRole::Deny,
            PrefixRole::CriticalityBelowDefault,
            PrefixRole::CriticalityAtOrAboveDefault,
            PrefixRole::EntryAddresses,
            PrefixRole::Nat64,
        ] {
            let _ = check_prefix_carrying(*p, role, &nat64);
        }
        // Raising criticality prefixes follow the deny rule; the others
        // follow the allow rule.
        assert_eq!(
            check_prefix_carrying(*p, PrefixRole::CriticalityAtOrAboveDefault, &nat64).is_ok(),
            check_prefix_carrying(*p, PrefixRole::Deny, &nat64).is_ok()
        );
        assert_eq!(
            check_prefix_carrying(*p, PrefixRole::CriticalityBelowDefault, &nat64).is_ok(),
            check_prefix_carrying(*p, PrefixRole::Allow, &nat64).is_ok()
        );
    }
    // The allow blocks of a grant as a set (round 6 L1), from the parsed
    // prefixes before aggregation, so blocks can be split or nested. A block
    // that passes alone passes inside any set: its union block only holds
    // more, and the ISATAP test only relaxes at /64.
    let set: Vec<Prefix> = prefixes.iter().copied().take(16).collect();
    let union = aggregate(&set);
    match check_allow_blocks(&set, &all, &nat64) {
        Ok(notes) => assert_eq!(notes.len(), set.len()),
        Err(e) => {
            let i: usize = e.path[1..].parse().unwrap();
            assert!(set[..i]
                .iter()
                .all(|b| check_allow_block(*b, &all, &nat64).is_ok()
                    || union.iter().any(|u| u.contains(*b) && u.length() <= 64)));
            assert!(check_allow_block(set[i], &all, &nat64).is_err());
            let holder = union.iter().find(|u| u.contains(set[i])).unwrap();
            if e.code == codes::ADDRESS_EMBEDS_IPV4 && holder.length() <= 64 {
                // Not the ISATAP test: the block overlaps another range.
                assert!(check_prefix_carrying(*holder, PrefixRole::Allow, &nat64).is_err());
            }
        }
    }
    let _ = build_nat64_prefixes(&items);
    let _ = build_entry_addresses(&items, &nat64);
});
