//! Tests for addresses, prefixes, special ranges, the metadata table,
//! aggregation and services.

use std::net::{Ipv4Addr, Ipv6Addr};

use proptest::prelude::*;
use proptest::test_runner::{Config, RngSeed};
use serde_json::{json, Value};

use super::services::{build_services, validate_services, MAX_PORT_RANGES};
use super::*;

fn code_of<T: core::fmt::Debug>(r: Result<T, Refusal>) -> &'static str {
    match r {
        Ok(v) => panic!("expected a refusal, got {v:?}"),
        Err(e) => e.code,
    }
}

fn fixed(seed: u64, cases: u32) -> Config {
    Config {
        cases,
        rng_seed: RngSeed::Fixed(seed),
        failure_persistence: None,
        ..Config::default()
    }
}

fn p(text: &str) -> Prefix {
    parse_prefix(text).unwrap_or_else(|e| panic!("{text}: {e}"))
}

fn a(text: &str) -> Address {
    parse_address(text).unwrap_or_else(|e| panic!("{text}: {e}"))
}

fn texts(ps: &[Prefix]) -> Vec<String> {
    ps.iter().map(|p| p.canonical_text()).collect()
}

// -----------------------------------------------------------------------------
// Addresses (3.3.3)
// -----------------------------------------------------------------------------

#[test]
fn ipv4_is_strict_dotted_decimal() {
    assert_eq!(a("192.0.2.1"), Address::V4(0xc000_0201));
    assert_eq!(a("0.0.0.0"), Address::V4(0));
    assert_eq!(a("255.255.255.255"), Address::V4(u32::MAX));
    let nonstandard = [
        ("192.0.2.01", "192.0.2.1"),
        ("0300.0.2.1", "192.0.2.1"),
        ("0xc0.0.2.1", "192.0.2.1"),
        ("0XC0.0.2.1", "192.0.2.1"),
        ("0xc0000201", "192.0.2.1"),
        ("3221225985", "192.0.2.1"),
        ("192.0.2", "192.0.0.2"),
        ("192.513", "192.0.2.1"),
        ("127.1", "127.0.0.1"),
        ("00", "0.0.0.0"),
    ];
    for (text, value) in nonstandard {
        let e = parse_address(text).unwrap_err();
        assert_eq!(e.code, codes::ADDRESS_IPV4_NONSTANDARD, "{text}");
        assert!(
            e.detail.contains(&format!("write {value}")),
            "{text}: {}",
            e.detail
        );
    }
    for text in [
        "",
        "192.0.2.256",
        "1.2.3.4.5",
        "a.b.c.d",
        " 192.0.2.1",
        "192.0.2.1 ",
        "+1.2.3.4",
        "-1.2.3.4",
        "1..2.3",
        "1.2.3.",
        ".1.2.3",
        "0x",
        "0x.0.0.1",
        "08.0.0.1",
        "1.2.3.4/32",
        "1e3.0.0.1",
        "１.2.3.4",
    ] {
        assert_eq!(
            code_of(parse_address(text)),
            codes::ADDRESS_INVALID,
            "{text:?}"
        );
    }
}

#[test]
fn ipv6_reads_rfc_4291_and_writes_rfc_5952() {
    let cases = [
        ("2001:db8::1", "2001:db8::1"),
        ("2001:DB8::1", "2001:db8::1"),
        (
            "2001:0db8:0000:0000:0000:ff00:0042:8329",
            "2001:db8::ff00:42:8329",
        ),
        ("2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"),
        ("2001:db8:0:1:1:1:1:1", "2001:db8:0:1:1:1:1:1"),
        ("0:0:1:0:0:0:1:0", "0:0:1::1:0"),
        ("::", "::"),
        ("::1", "::1"),
        ("1::", "1::"),
        ("1:2:3:4:5:6:7::", "1:2:3:4:5:6:7:0"),
        ("::2:3:4:5:6:7:8", "0:2:3:4:5:6:7:8"),
        ("fe80::1", "fe80::1"),
        ("2001:db8::192.0.2.1", "2001:db8::c000:201"),
        ("1:2:3:4:5:6:1.2.3.4", "1:2:3:4:5:6:102:304"),
        ("FD00:EC2::254", "fd00:ec2::254"),
    ];
    for (text, canonical) in cases {
        let addr = a(text);
        assert_eq!(addr.canonical_text(), canonical, "{text}");
        assert_eq!(a(canonical), addr);
        if text == canonical {
            require_canonical_address(text, addr).unwrap();
        } else {
            assert_eq!(
                code_of(require_canonical_address(text, addr)),
                codes::NOT_CANONICAL
            );
        }
    }
    for text in [
        ":::",
        "1::2::3",
        "1:2:3:4:5:6:7:8:9",
        "1:2:3:4:5:6:7::8",
        "12345::",
        "g::",
        ":1::",
        "1:",
        ":",
        "1.2.3.4::",
        "::1.2.3.4:5",
        "1:2:3:4:5:6:7:1.2.3.4",
        "::1.2.3",
        "::ffff:1.2.3.256",
        "2001:db8::/32",
        "2001:db8:::1",
    ] {
        let code = code_of(parse_address(text));
        assert!(
            code == codes::ADDRESS_INVALID
                || (text == "::1.2.3" && code == codes::ADDRESS_IPV4_NONSTANDARD),
            "{text}: {code}"
        );
    }
    // A dotted tail follows the IPv4 rule.
    let e = parse_address("2001:db8::010.0.0.1").unwrap_err();
    assert_eq!(e.code, codes::ADDRESS_IPV4_NONSTANDARD);
    assert!(e.detail.contains("write 8.0.0.1"), "{}", e.detail);
}

#[test]
fn zone_ids_brackets_and_ports() {
    for text in ["fe80::1%eth0", "fe80::1%25eth0", "fe80::1%", "192.0.2.1%1"] {
        assert_eq!(
            code_of(parse_address(text)),
            codes::ADDRESS_ZONE_ID,
            "{text}"
        );
    }
    for text in [
        "[2001:db8::1]",
        "[2001:db8::1]:443",
        "[fe80::1%eth0]",
        "2001:db8::1]",
    ] {
        assert_eq!(
            code_of(parse_address(text)),
            codes::ADDRESS_BRACKETED,
            "{text}"
        );
    }
    let e = parse_address("192.0.2.1:443").unwrap_err();
    assert_eq!(e.code, codes::ADDRESS_INVALID);
    assert!(e.detail.contains("port"), "{}", e.detail);
}

#[test]
fn carrying_ranges_are_refused_with_the_ipv4_address() {
    let cases = [
        ("::ffff:192.0.2.1", codes::ADDRESS_IPV4_MAPPED, "192.0.2.1"),
        ("::ffff:c000:201", codes::ADDRESS_IPV4_MAPPED, "192.0.2.1"),
        ("::192.0.2.1", codes::ADDRESS_EMBEDS_IPV4, "192.0.2.1"),
        ("::2", codes::ADDRESS_EMBEDS_IPV4, "0.0.0.2"),
        (
            "::ffff:0:192.0.2.1",
            codes::ADDRESS_EMBEDS_IPV4,
            "192.0.2.1",
        ),
        (
            "64:ff9b::192.0.2.1",
            codes::ADDRESS_EMBEDS_IPV4,
            "192.0.2.1",
        ),
        // RFC 8215's local-use prefix is a /48: the address sits in bits
        // 48 to 87, around the u octet.
        (
            "64:ff9b:1:c000:2:100::",
            codes::ADDRESS_EMBEDS_IPV4,
            "192.0.2.1",
        ),
        ("2002:c000:201::1", codes::ADDRESS_EMBEDS_IPV4, "192.0.2.1"),
        // RFC 4380 section 4's example.
        (
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            codes::ADDRESS_EMBEDS_IPV4,
            "192.0.2.45 (server 65.54.227.120)",
        ),
        // ISATAP, every identifier value.
        (
            "2001:db8:1:2:0:5efe:a14:2",
            codes::ADDRESS_EMBEDS_IPV4,
            "10.20.0.2",
        ),
        (
            "2001:db8:1:2:100:5efe:a14:2",
            codes::ADDRESS_EMBEDS_IPV4,
            "10.20.0.2",
        ),
        (
            "2001:db8:1:2:200:5efe:a14:2",
            codes::ADDRESS_EMBEDS_IPV4,
            "10.20.0.2",
        ),
        (
            "fe80::300:5efe:c000:201",
            codes::ADDRESS_EMBEDS_IPV4,
            "192.0.2.1",
        ),
    ];
    for (text, code, v4) in cases {
        let e = check_address(text, &[]).unwrap_err();
        assert_eq!(e.code, code, "{text}");
        assert!(
            e.detail.contains(v4) && e.detail.contains("write the IPv4 form"),
            "{text}: {}",
            e.detail
        );
    }
    // :: and ::1 are not in the IPv4-compatible range.
    check_address("::", &[]).unwrap();
    check_address("::1", &[]).unwrap();
    // Neighbours pass.
    for text in [
        "::1:0:0:0",
        "::fffe:c000:201",
        "64:ff9b:0:1::1",
        "2003::1",
        "2001:1::1",
        "2001:db8:1:2:400:5efe:a14:2",
        "2001:db8:1:2:0:5eff:a14:2",
        "fd00:ec2::254",
    ] {
        check_address(text, &[]).unwrap_or_else(|e| panic!("{text}: {e}"));
    }
}

#[test]
fn listed_nat64_prefixes_join_the_table() {
    // RFC 6052 section 2.4's examples, 192.0.2.33 under each length.
    let cases = [
        ("2001:db8::/32", "2001:db8:c000:221::"),
        ("2001:db8:100::/40", "2001:db8:1c0:2:21::"),
        ("2001:db8:122::/48", "2001:db8:122:c000:2:2100::"),
        ("2001:db8:122:300::/56", "2001:db8:122:3c0:0:221::"),
        ("2001:db8:122:344::/64", "2001:db8:122:344:c0:2:2100:0"),
        ("2001:db8:122:344::/96", "2001:db8:122:344::192.0.2.33"),
    ];
    for (prefix, addr) in cases {
        check_address(addr, &[]).unwrap_or_else(|e| panic!("{addr}: {e}"));
        let e = check_address(addr, &[p(prefix)]).unwrap_err();
        assert_eq!(e.code, codes::ADDRESS_EMBEDS_IPV4);
        assert!(e.detail.contains("192.0.2.33"), "{prefix}: {}", e.detail);
    }
    // The record's vector case: 198.51.100.7 under a listed /96.
    let e = check_address("2001:db8:64::c633:6407", &[p("2001:db8:64::/96")]).unwrap_err();
    assert!(
        e.code == codes::ADDRESS_EMBEDS_IPV4 && e.detail.contains("198.51.100.7"),
        "{}",
        e.detail
    );
    let e = validate_address_text("2001:db8:64::c000:201", &[p("2001:db8:64::/96")]).unwrap_err();
    assert_eq!(e.code, codes::ADDRESS_EMBEDS_IPV4);
    validate_address_text("2001:db8:64::c000:201", &[]).unwrap();
    assert_eq!(
        code_of(validate_address_text("2001:DB8::1", &[])),
        codes::NOT_CANONICAL
    );
}

// -----------------------------------------------------------------------------
// Prefixes (3.3.4)
// -----------------------------------------------------------------------------

#[test]
fn prefix_grammar_and_order_of_codes() {
    assert_eq!(p("203.0.113.0/24").canonical_text(), "203.0.113.0/24");
    assert_eq!(p("2001:DB8::/32").canonical_text(), "2001:db8::/32");
    assert_eq!(p("0.0.0.0/0").canonical_text(), "0.0.0.0/0");
    assert_eq!(p("::/0").canonical_text(), "::/0");
    assert_eq!(p("192.0.2.7/32").canonical_text(), "192.0.2.7/32");
    let cases = [
        ("203.0.113.0", codes::PREFIX_INVALID),
        ("203.0.113.0/24/1", codes::PREFIX_INVALID),
        ("/24", codes::ADDRESS_INVALID),
        ("0300.0.113.0/24", codes::ADDRESS_IPV4_NONSTANDARD),
        ("[2001:db8::]/32", codes::ADDRESS_BRACKETED),
        ("fe80::%eth0/64", codes::ADDRESS_ZONE_ID),
        ("203.0.113.0/33", codes::PREFIX_LENGTH_INVALID),
        ("203.0.113.0/024", codes::PREFIX_LENGTH_INVALID),
        ("203.0.113.0/", codes::PREFIX_LENGTH_INVALID),
        ("203.0.113.0/+24", codes::PREFIX_LENGTH_INVALID),
        ("203.0.113.0/ 24", codes::PREFIX_LENGTH_INVALID),
        ("2001:db8::/129", codes::PREFIX_LENGTH_INVALID),
        ("2001:db8::/1000", codes::PREFIX_LENGTH_INVALID),
        ("192.0.2.1/24", codes::PREFIX_HOST_BITS_SET),
        ("2001:db8::1/32", codes::PREFIX_HOST_BITS_SET),
        ("::ffff:0:0/95", codes::PREFIX_HOST_BITS_SET),
    ];
    for (text, code) in cases {
        assert_eq!(code_of(parse_prefix(text)), code, "{text}");
    }
    let e = parse_prefix("192.0.2.1/24").unwrap_err();
    assert!(
        e.detail.contains("192.0.2.0/24") && e.detail.contains("/32"),
        "{}",
        e.detail
    );
    assert_eq!(
        code_of(require_canonical_prefix(
            "2001:DB8::/32",
            p("2001:db8::/32")
        )),
        codes::NOT_CANONICAL
    );
    // Shorthand.
    assert_eq!(
        shorthand_prefix("192.0.2.7").unwrap().canonical_text(),
        "192.0.2.7/32"
    );
    assert_eq!(
        shorthand_prefix("2001:db8::7").unwrap().canonical_text(),
        "2001:db8::7/128"
    );
    assert_eq!(
        code_of(shorthand_prefix("127.1")),
        codes::ADDRESS_IPV4_NONSTANDARD
    );
    assert_eq!(
        code_of(shorthand_prefix("192.0.2.7/33")),
        codes::PREFIX_LENGTH_INVALID
    );
}

#[test]
fn every_address_of_a_block_counts() {
    let b = p("192.0.2.4/30");
    assert_eq!((b.first(), b.last()), (0xc000_0204, 0xc000_0207));
    for last in 4..=7u32 {
        assert!(b.contains_address(Address::V4(0xc000_0200 | last)));
    }
    assert!(!b.contains_address(Address::V4(0xc000_0208)));
    let b = p("2001:db8::/127");
    assert!(b.contains_address(a("2001:db8::")) && b.contains_address(a("2001:db8::1")));
    assert!(!b.contains_address(a("2001:db8::2")));
    assert_eq!(p("::/0").last(), u128::MAX);
    assert_eq!(p("0.0.0.0/0").last(), u128::from(u32::MAX));
    // Families never mix.
    assert!(!p("::/0").contains(p("0.0.0.0/0")) && !p("::/0").contains_address(Address::V4(0)));
}

#[test]
fn address_order_is_numeric_ipv4_first() {
    let mut list = vec![
        p("::/0"),
        p("10.0.0.0/16"),
        p("9.0.0.0/8"),
        p("10.0.0.0/8"),
        p("2001:db8::/32"),
        p("100.0.0.0/8"),
    ];
    list.sort();
    assert_eq!(
        texts(&list),
        [
            "9.0.0.0/8",
            "10.0.0.0/8",
            "10.0.0.0/16",
            "100.0.0.0/8",
            "::/0",
            "2001:db8::/32"
        ]
    );
    // List-valued keys compare element by element, the shorter first.
    let short = vec![p("10.0.0.0/8")];
    let long = vec![p("10.0.0.0/8"), p("11.0.0.0/8")];
    assert!(short < long);
    assert!(Address::V4(u32::MAX) < Address::V6(0));
}

#[test]
fn carrying_rules_for_prefixes_by_role() {
    use PrefixRole::*;
    let refused = |t: &str, role: PrefixRole| code_of(check_prefix_carrying(p(t), role, &[]));
    let kept = |t: &str, role: PrefixRole| {
        check_prefix_carrying(p(t), role, &[]).unwrap_or_else(|e| panic!("{t} {role:?}: {e}"))
    };
    for role in [
        Allow,
        Deny,
        CriticalityBelowDefault,
        CriticalityAtOrAboveDefault,
        EntryAddresses,
    ] {
        assert_eq!(refused("::ffff:0:0/96", role), codes::ADDRESS_IPV4_MAPPED);
        assert_eq!(
            refused("::ffff:c000:200/120", role),
            codes::ADDRESS_IPV4_MAPPED
        );
        assert_eq!(refused("64:ff9b::/96", role), codes::ADDRESS_EMBEDS_IPV4);
        assert_eq!(refused("64:ff9b::/97", role), codes::ADDRESS_EMBEDS_IPV4);
        assert_eq!(refused("2002::/16", role), codes::ADDRESS_EMBEDS_IPV4);
        assert_eq!(refused("2001::/32", role), codes::ADDRESS_EMBEDS_IPV4);
        kept("2001:db8::/32", role);
        kept("192.0.2.0/24", role);
        kept("::1/128", role);
        kept("::/127", role);
    }
    // A deny prefix that strictly contains a whole range is kept, and so is
    // a raising criticality prefix (round 6 V18). The widening roles are not.
    for t in [
        "2000::/3",
        "::/0",
        "2002::/15",
        "64:ff9b::/95",
        "::fffe:0:0/95",
        "::/64",
    ] {
        kept(t, Deny);
        kept(t, EntryAddresses);
        kept(t, CriticalityAtOrAboveDefault);
        assert!(check_prefix_carrying(p(t), Allow, &[]).is_err(), "{t}");
        assert!(
            check_prefix_carrying(p(t), CriticalityBelowDefault, &[]).is_err(),
            "{t}"
        );
    }
    // Kept only when every carrying range it overlaps lies inside it: a
    // prefix inside 6to4 that strictly holds an ISATAP block is refused.
    for role in [Deny, EntryAddresses, CriticalityAtOrAboveDefault] {
        assert_eq!(
            refused("2002:c000:201:1::/80", role),
            codes::ADDRESS_EMBEDS_IPV4
        );
        assert_eq!(
            refused("2001:0:4136:e378::/80", role),
            codes::ADDRESS_EMBEDS_IPV4
        );
        kept("2001:db8:1:2::/80", role);
    }
    // ::/96 holds :: and ::1 besides the range, so a deny of it is kept.
    kept("::/96", Deny);
    assert_eq!(refused("::/96", Allow), codes::ADDRESS_EMBEDS_IPV4);
    // Listed NAT64 prefixes. Round 10 R10-3: the strict-superset exception
    // skips them, so every role refuses a block over one.
    let nat64 = [p("2001:db8:64::/96")];
    assert!(check_prefix_carrying(p("2001:db8::/32"), Allow, &nat64).is_err());
    for role in [Deny, EntryAddresses, CriticalityAtOrAboveDefault] {
        let e = check_prefix_carrying(p("2001:db8::/32"), role, &nat64).unwrap_err();
        assert_eq!(e.code, codes::ADDRESS_EMBEDS_IPV4, "{role:?}");
        assert!(
            e.detail
                .contains("carve the translator prefix out of this block")
                && e.detail.contains("2001:db8:64::/96"),
            "{}",
            e.detail
        );
        // Wider still: 2000::/3 keeps the table's ranges, but not a listed
        // prefix inside it.
        check_prefix_carrying(p("2000::/3"), role, &[]).unwrap();
        assert_eq!(
            code_of(check_prefix_carrying(p("2000::/3"), role, &nat64)),
            codes::ADDRESS_EMBEDS_IPV4
        );
    }
    assert!(check_prefix_carrying(p("2001:db8:64::/96"), Deny, &nat64).is_err());
    assert!(check_prefix_carrying(p("2001:db8:64::/100"), Deny, &nat64).is_err());
    check_prefix_carrying(p("2001:db8::/32"), Allow, &[]).unwrap();
    check_prefix_carrying(p("2001:db8:65::/48"), Deny, &nat64).unwrap();
    // Bypass M2: the client's SIIT-DC prefix inside a denied /64.
    let siit = [p("2001:db8:a:64::/96")];
    for role in [Deny, EntryAddresses, CriticalityAtOrAboveDefault] {
        assert_eq!(
            code_of(check_prefix_carrying(p("2001:db8:a:64::/64"), role, &siit)),
            codes::ADDRESS_EMBEDS_IPV4,
            "{role:?}"
        );
    }
}

#[test]
fn r10_3_allow_blocks_are_carved_around_listed_prefixes() {
    // The /48 around the listed /96: 48 pieces, /49 to /96, none of them
    // siblings, so aggregating them again gives them back.
    let listed = [p("2001:db8:a:64::/96")];
    let c = carve_translator_prefixes(p("2001:db8:a::/48"), &listed).unwrap();
    assert_eq!(c.pieces.len(), 48);
    assert_eq!(texts(&c.carved), ["2001:db8:a:64::/96"]);
    let lengths: std::collections::BTreeSet<u8> = c.pieces.iter().map(|b| b.length()).collect();
    assert_eq!(lengths, (49..=96).collect());
    assert_eq!(aggregate(&c.pieces), c.pieces);
    assert!(c.pieces.iter().all(|b| !b.overlaps(listed[0])));
    let mut back = c.pieces.clone();
    back.push(listed[0]);
    assert_eq!(aggregate(&back), [p("2001:db8:a::/48")]);
    // The other shapes the verified list counts.
    let count = |block: &str, listed: &str| {
        carve_translator_prefixes(p(block), &[p(listed)])
            .unwrap()
            .pieces
            .len()
    };
    assert_eq!(count("2001:db8::/32", "2001:db8:64::/96"), 64);
    assert_eq!(count("2001:db8:a:64::/64", "2001:db8:a:64::/96"), 32);
    assert_eq!(count("2000::/3", "2001:db8:64::/96"), 93);
    // No carve for a block inside, equal to, or beside a listed prefix.
    assert!(carve_translator_prefixes(p("2001:db8:a:64::/96"), &listed).is_none());
    assert!(carve_translator_prefixes(p("2001:db8:a:64::/100"), &listed).is_none());
    assert!(carve_translator_prefixes(p("2001:db8:b::/48"), &listed).is_none());
    assert!(carve_translator_prefixes(p("192.0.2.0/24"), &listed).is_none());
    // Two listed prefixes in one block, one of them at its end.
    let two = [p("2001:db8::/96"), p("2001:db8:ffff:ffff:ffff:ffff::/96")];
    let c = carve_translator_prefixes(p("2001:db8::/32"), &two).unwrap();
    assert_eq!(c.carved, two.to_vec());
    let mut back = c.pieces.clone();
    back.extend(two);
    assert_eq!(aggregate(&back), [p("2001:db8::/32")]);
    assert!(c.pieces.iter().all(|b| two.iter().all(|t| !b.overlaps(*t))));
    // Carving ::/0 around a /96 at the very top of the space.
    let top = [p("ffff:ffff:ffff:ffff:ffff:ffff::/96")];
    let c = carve_translator_prefixes(p("::/0"), &top).unwrap();
    assert_eq!(c.pieces.len(), 96);
    // The carved blocks pass check_allow_blocks with the listed prefix in
    // the union: 3 of the 48 overlap the four ISATAP /96s of the listed
    // prefix's /64 (the /71 holds two), and pass because the union is the
    // /48 again.
    let uni = [p("2001:db8:5000:64::/96")];
    let pieces = carve_translator_prefixes(p("2001:db8:5000::/48"), &uni)
        .unwrap()
        .pieces;
    assert_eq!(pieces.len(), 48);
    let alone = check_allow_blocks(&pieces, &[], &[]).unwrap_err();
    assert_eq!(alone.code, codes::ADDRESS_EMBEDS_IPV4);
    assert_eq!(alone.path, "/17");
    assert_eq!(pieces[17], p("2001:db8:5000:64:0:4000::/82"));
    assert_eq!(check_allow_blocks(&pieces, &[], &uni).unwrap().len(), 48);
    let isatap: Vec<&Prefix> = pieces
        .iter()
        .filter(|b| {
            b.length() > 64
                && (0..4u128).any(|u| {
                    let id = ((u << 24) | 0x5efe) << 32;
                    b.overlaps(
                        Prefix::new(Address::V6(b.first() & !((1u128 << 64) - 1) | id), 96)
                            .unwrap(),
                    )
                })
        })
        .collect();
    assert_eq!(isatap.len(), 3);
    // An allow block equal to or inside the listed prefix is still refused.
    for t in ["2001:db8:5000:64::/96", "2001:db8:5000:64::/112"] {
        assert_eq!(
            code_of(check_allow_blocks(&[p(t)], &[], &uni)),
            codes::ADDRESS_EMBEDS_IPV4
        );
    }
}

#[test]
fn isatap_blocks_count_for_prefixes_longer_than_64() {
    use PrefixRole::*;
    let check = |t: &str, role: PrefixRole| check_prefix_carrying(p(t), role, &[]);
    for role in [
        Allow,
        Deny,
        CriticalityBelowDefault,
        CriticalityAtOrAboveDefault,
        EntryAddresses,
    ] {
        check("2001:db8:1:2::/64", role).unwrap();
        check("2001:db8::/32", role).unwrap();
        check("2001:db8:1:2:1::/80", role).unwrap();
        check("2001:db8:1:2:400:5efe::/96", role).unwrap();
        for t in [
            "2001:db8:1:2:0:5efe::/96",
            "2001:db8:1:2:0:5efe:a14:0/112",
            "2001:db8:1:2:300:5efe:a14:2/128",
        ] {
            assert_eq!(
                code_of(check(t, role)),
                codes::ADDRESS_EMBEDS_IPV4,
                "{t} {role:?}"
            );
        }
    }
    // Between /65 and /95: the stricter reading counts any overlap.
    assert_eq!(
        code_of(check("2001:db8:1:2:100::/80", Allow)),
        codes::ADDRESS_EMBEDS_IPV4
    );
    assert_eq!(
        code_of(check("2001:db8:1:2::/80", Allow)),
        codes::ADDRESS_EMBEDS_IPV4
    );
    // A deny prefix that strictly holds a whole ISATAP block is kept.
    check("2001:db8:1:2::/80", Deny).unwrap();
    check("2001:db8:1:2::/72", Deny).unwrap();
    assert!(is_isatap(a("2001:db8::200:5efe:0:1")) && !is_isatap(a("192.0.2.1")));
}

// -----------------------------------------------------------------------------
// Special ranges, allow blocks and the metadata table (3.3.5, 3.3.6)
// -----------------------------------------------------------------------------

fn class(t: &str) -> RangeClass {
    RangeClass::parse(t).unwrap()
}

#[test]
fn special_classes_and_forbidden_ranges() {
    let tokens: Vec<&str> = RangeClass::all().map(RangeClass::as_str).collect();
    assert_eq!(
        tokens,
        [
            "private_use",
            "shared_address",
            "link_local",
            "ietf_protocol",
            "relay_anycast",
            "benchmarking",
            "unique_local",
            "site_local",
            "discard_only",
            "segment_routing"
        ]
    );
    assert_eq!(
        code_of(RangeClass::parse("multicast")),
        codes::RANGE_CLASS_UNKNOWN
    );
    assert_eq!(
        code_of(RangeClass::parse("Private_use")),
        codes::RANGE_CLASS_UNKNOWN
    );
    // Round 21 F21-2: loopback is a forbidden range, not a class, and its
    // token's detail says so.
    let e = RangeClass::parse("loopback").unwrap_err();
    assert_eq!(e.code, codes::RANGE_CLASS_UNKNOWN);
    assert!(e.detail.contains("never allowed"), "{}", e.detail);
    assert_eq!(special_classes_of(a("10.1.2.3")), [class("private_use")]);
    assert_eq!(special_classes_of(a("::1")), []);
    assert_eq!(special_classes_of(a("127.0.0.1")), []);
    assert_eq!(special_classes_of(a("100::1")), [class("discard_only")]);
    assert_eq!(special_classes_of(a("8.8.8.8")), []);
    // Round 6: the two IANA entries the table lacked.
    assert_eq!(
        special_classes_of(a("100:0:0:1::1")),
        [class("discard_only")]
    );
    assert_eq!(special_classes_of(a("100:0:0:2::1")), []);
    assert_eq!(
        special_classes_of(a("2001:20::1")),
        [class("ietf_protocol")]
    );
    assert_eq!(
        special_classes_of(a("2001:1ff::1")),
        [class("ietf_protocol")]
    );
    assert_eq!(special_classes_of(a("2001:200::1")), []);
    // Classes nest: benchmarking lies inside ietf_protocol.
    assert_eq!(
        special_classes_of(a("2001:2::1")),
        [class("ietf_protocol"), class("benchmarking")]
    );
    assert!(class("benchmarking") < class("link_local"), "token order");
    for t in [
        "0.1.2.3",
        "224.0.0.1",
        "239.255.255.255",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "ff02::1",
        "127.0.0.1",
        "127.255.255.255",
        "::1",
    ] {
        assert!(is_forbidden(a(t)), "{t}");
    }
    for t in [
        "1.0.0.0",
        "126.255.255.255",
        "128.0.0.0",
        "223.255.255.255",
        "::2",
        "fe80::1",
        "fec0::1",
    ] {
        assert!(!is_forbidden(a(t)), "{t}");
    }
    assert_eq!(
        texts(&documentation_ranges()),
        [
            "192.0.2.0/24",
            "198.51.100.0/24",
            "203.0.113.0/24",
            "2001:db8::/32",
            "3fff::/20"
        ]
    );
    assert_eq!(TABLES_PROFILE, "vouch-engagement-grant/1");
}

#[test]
fn allow_blocks_pass_the_checks_in_order() {
    let check = |t: &str, ack: &[&str]| {
        let acks: Vec<RangeClass> = ack.iter().map(|c| class(c)).collect();
        check_allow_block(p(t), &acks, &[])
    };
    for t in [
        "0.0.0.0/0",
        "::/0",
        "224.0.0.0/4",
        "255.255.255.255/32",
        "ff02::/16",
        "0.0.0.0/8",
        "::/96",
        "::/128",
        "127.0.0.0/8",
        "::1/128",
        "127.0.0.1/32",
    ] {
        assert_eq!(
            code_of(check(t, &[])),
            codes::ADDRESS_RANGE_FORBIDDEN,
            "{t}"
        );
    }
    // Round 21 F21-2: no acknowledgement lifts loopback.
    let every: Vec<&str> = RangeClass::all().map(RangeClass::as_str).collect();
    for t in ["127.0.0.0/8", "::1/128", "127.0.0.1/32", "126.0.0.0/7"] {
        assert_eq!(
            code_of(check(t, &every)),
            codes::ADDRESS_RANGE_FORBIDDEN,
            "{t}"
        );
    }
    assert_eq!(
        code_of(check("::ffff:0:0/96", &[])),
        codes::ADDRESS_IPV4_MAPPED
    );
    assert_eq!(code_of(check("2000::/3", &[])), codes::ADDRESS_EMBEDS_IPV4);
    // A metadata address comes before its special class.
    for t in [
        "169.254.169.254/32",
        "169.254.170.2/32",
        "fd00:ec2::254/128",
        "100.100.100.200/32",
        "168.63.129.16/32",
    ] {
        assert_eq!(
            code_of(check(t, &[])),
            codes::METADATA_ENDPOINT_IN_SCOPE,
            "{t}"
        );
        assert_eq!(
            code_of(check(t, &["link_local", "shared_address", "unique_local"])),
            codes::METADATA_ENDPOINT_IN_SCOPE,
            "{t}"
        );
    }
    let e = check("169.254.0.0/16", &[]).unwrap_err();
    assert_eq!(e.code, codes::SPECIAL_RANGE_UNACKNOWLEDGED);
    assert!(e.detail.contains("link_local"));
    let notes = check("169.254.0.0/16", &["link_local"]).unwrap();
    assert!(notes.metadata_in_selector);
    assert_eq!(notes.acknowledged, vec![class("link_local")]);
    let notes = check("169.254.169.254/31", &["link_local"]).unwrap();
    assert!(notes.metadata_in_selector);
    let notes = check("fd00::/8", &["unique_local"]).unwrap();
    assert!(notes.metadata_in_selector);
    let notes = check("10.0.0.0/8", &["private_use"]).unwrap();
    assert!(!notes.metadata_in_selector);
    // One block over several classes needs each, named in the record's order.
    let e = check("192.0.0.0/8", &["ietf_protocol", "relay_anycast"]).unwrap_err();
    assert_eq!(e.code, codes::SPECIAL_RANGE_UNACKNOWLEDGED);
    assert!(e.detail.contains("private_use"), "{}", e.detail);
    let notes = check(
        "192.0.0.0/8",
        &["ietf_protocol", "relay_anycast", "private_use"],
    )
    .unwrap();
    assert_eq!(
        notes.acknowledged,
        vec![
            class("private_use"),
            class("ietf_protocol"),
            class("relay_anycast")
        ]
    );
    for t in ["192.0.2.0/24", "2001:db8::/32", "3fff::/20", "8.8.8.0/24"] {
        assert_eq!(check(t, &[]).unwrap(), AllowBlockNotes::default(), "{t}");
    }
}

#[test]
fn acknowledgements_no_allow_block_uses_are_dropped() {
    let acks = [class("benchmarking"), class("private_use")];
    assert_eq!(
        unused_acknowledgements(&acks, &[p("10.0.0.0/8")]),
        vec![class("benchmarking")]
    );
    assert_eq!(
        unused_acknowledgements(&acks, &[p("10.0.0.0/8"), p("198.18.0.0/15")]),
        vec![]
    );
    assert_eq!(unused_acknowledgements(&acks, &[]), acks.to_vec());
    let b = build_acknowledged_ranges(&["private_use", "benchmarking", "private_use"]).unwrap();
    assert_eq!(b.classes, vec![class("benchmarking"), class("private_use")]);
    assert!(b.changed);
    assert!(
        !build_acknowledged_ranges(&["benchmarking", "private_use"])
            .unwrap()
            .changed
    );
    let e = build_acknowledged_ranges(&["benchmarking", "multicast"]).unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        (codes::RANGE_CLASS_UNKNOWN, "/1")
    );
    assert_eq!(
        code_of(validate_acknowledged_ranges(&[
            "private_use",
            "benchmarking"
        ])),
        codes::NOT_CANONICAL
    );
    assert_eq!(
        code_of(validate_acknowledged_ranges(&[
            "benchmarking",
            "benchmarking"
        ])),
        codes::NOT_CANONICAL
    );
    validate_acknowledged_ranges(&["benchmarking", "private_use"]).unwrap();
    // Round 21 F21-2: `loopback` is no longer a class token.
    let e = build_acknowledged_ranges(&["link_local", "loopback"]).unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        (codes::RANGE_CLASS_UNKNOWN, "/1")
    );
    assert_eq!(
        code_of(validate_acknowledged_ranges(&["loopback"])),
        codes::RANGE_CLASS_UNKNOWN
    );
}

#[test]
fn recorded_table_versions() {
    check_cloud_metadata_version(1).unwrap();
    assert_eq!(
        code_of(check_cloud_metadata_version(0)),
        codes::DATA_VERSION_INVALID
    );
    assert_eq!(
        code_of(check_cloud_metadata_version(2)),
        codes::CLOUD_METADATA_OUTDATED
    );
    assert_eq!(
        code_of(check_cloud_metadata_version(u64::MAX)),
        codes::CLOUD_METADATA_OUTDATED
    );
}

#[test]
fn the_metadata_table() {
    let entries: Vec<MetadataEntry> = cloud_metadata().collect();
    assert_eq!(entries.len(), 8);
    assert_eq!(CLOUD_METADATA_VERSION, 1);
    for e in &entries {
        assert!(!e.source.is_empty());
        match e.kind {
            MetadataKind::Address => {
                let addr = check_address(e.value, &[]).unwrap();
                assert_eq!(addr.canonical_text(), e.value);
                assert!(e.addresses.is_empty());
            }
            MetadataKind::Name => {
                assert_eq!(
                    crate::engagement::names::build_name(e.value).unwrap().name,
                    e.value
                );
                assert!(!e.addresses.is_empty());
                for t in e.addresses {
                    assert_eq!(check_address(t, &[]).unwrap().canonical_text(), *t);
                }
            }
        }
    }
    for t in [
        "169.254.169.254",
        "fd00:ec2::254",
        "169.254.170.2",
        "169.254.170.23",
        "fd00:ec2::23",
        "100.100.100.200",
        "168.63.129.16",
    ] {
        assert!(metadata_for_address(a(t)).is_some(), "{t}");
        assert!(metadata_addresses().contains(&a(t)));
    }
    assert_eq!(metadata_addresses().len(), 7);
    assert!(metadata_for_address(a("169.254.169.253")).is_none());
    assert_eq!(
        metadata_for_name("Metadata.Google.Internal").unwrap().value,
        "metadata.google.internal"
    );
    assert!(metadata_for_name("google.internal").is_none());
}

#[test]
fn versions_record_the_tables() {
    use sha2::{Digest, Sha256};
    let text = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/engagement-grant/versions.json"
    ));
    let v: Value = serde_json::from_str(text).unwrap();
    assert_eq!(v["profile"], TABLES_PROFILE);
    // The special-range table's JSON form, rebuilt from the compiled table.
    let classes: Vec<Value> = RangeClass::all()
        .map(|c| json!({"class": c.as_str(), "ranges": texts(&c.ranges())}))
        .collect();
    let carrying: Vec<Value> = carrying_table()
        .iter()
        .zip(tables::CARRYING)
        .map(|(r, raw)| json!({"name": r.name, "prefix": r.prefix.canonical_text(), "code": r.code, "embedding": raw.3}))
        .collect();
    let special = json!({
        "profile": TABLES_PROFILE,
        "classes": classes,
        "forbidden": texts(&forbidden_ranges()),
        "documentation": texts(&documentation_ranges()),
        "carrying": carrying,
        "carryingExcept": ["::/128", "::1/128"],
    });
    let digest = hex::encode(Sha256::digest(crate::jcs::canonicalize(&special)));
    assert_eq!(digest, SPECIAL_RANGES_SHA256);
    assert_eq!(v["specialRanges"]["sha256"], SPECIAL_RANGES_SHA256);
    // The metadata table's JSON form.
    let entries: Vec<Value> = cloud_metadata()
        .map(|e| match e.kind {
            MetadataKind::Address => json!({"kind": "address", "value": e.value, "source": e.source}),
            MetadataKind::Name => json!({"kind": "name", "value": e.value, "addresses": e.addresses, "source": e.source}),
        })
        .collect();
    let metadata = json!({"version": CLOUD_METADATA_VERSION, "entries": entries});
    let digest = hex::encode(Sha256::digest(crate::jcs::canonicalize(&metadata)));
    assert_eq!(digest, CLOUD_METADATA_SHA256);
    assert_eq!(v["cloudMetadata"]["sha256"], CLOUD_METADATA_SHA256);
    assert_eq!(
        v["cloudMetadata"]["version"],
        u64::from(CLOUD_METADATA_VERSION)
    );
    assert_eq!(v["cloudMetadata"]["entries"], 8);
}

// -----------------------------------------------------------------------------
// NAT64 prefixes and entry addresses (Z2, Z3)
// -----------------------------------------------------------------------------

#[test]
fn nat64_prefixes() {
    for t in [
        "2001:db8::/32",
        "2001:db8:100::/40",
        "2001:db8:122::/48",
        "2001:db8:122:300::/56",
        "2001:db8:122:344::/64",
        "2001:db8:64::/96",
    ] {
        check_nat64_prefix(t).unwrap();
    }
    for (t, code) in [
        ("192.0.2.0/24", codes::NAT64_PREFIX_INVALID),
        ("2001:db8::/33", codes::NAT64_PREFIX_INVALID),
        ("2001:db8::/128", codes::NAT64_PREFIX_INVALID),
        ("2001:db8::1/96", codes::PREFIX_HOST_BITS_SET),
        ("64:ff9b:1:5::/96", codes::NAT64_PREFIX_INVALID),
        ("64:ff9b::/64", codes::NAT64_PREFIX_INVALID),
        ("64:ff9b:1::/56", codes::NAT64_PREFIX_INVALID),
        ("2002::/32", codes::NAT64_PREFIX_INVALID),
        ("::/96", codes::NAT64_PREFIX_INVALID),
        ("::ffff:0:0/96", codes::NAT64_PREFIX_INVALID),
        ("2001:db8:1:2:0:5efe::/96", codes::NAT64_PREFIX_INVALID),
        ("2001:db8::/1", codes::PREFIX_HOST_BITS_SET),
    ] {
        assert_eq!(code_of(check_nat64_prefix(t)), code, "{t}");
    }
    let e = check_nat64_prefix("64:ff9b::/64").unwrap_err();
    assert!(
        e.detail.contains("64:ff9b::/96") && e.detail.contains("nat64_well_known"),
        "{}",
        e.detail
    );
    // Round 10 R10-3: a prefix equal to one of the table's translator
    // ranges is read, then dropped; when nothing remains the list is
    // "none". A sub-prefix of the local-use /48 stays refused above.
    for t in ["64:ff9b::/96", "64:ff9b:1::/48"] {
        assert_eq!(check_nat64_prefix(t).unwrap(), p(t));
        let b = build_nat64_prefixes(&[t]).unwrap();
        assert!(b.prefixes.is_empty(), "{t}");
        assert_eq!(b.dropped, vec![0]);
        assert_eq!(code_of(validate_nat64_prefixes(&[t])), codes::NOT_CANONICAL);
    }
    let b = build_nat64_prefixes(&["2001:db8::/32", "64:ff9b::/96", "64:ff9b:1::/48"]).unwrap();
    assert_eq!(texts(&b.prefixes), ["2001:db8::/32"]);
    assert_eq!(b.dropped, vec![1, 2]);
    assert!(build_nat64_member(&json!(["64:ff9b::/96"]))
        .unwrap()
        .prefixes
        .is_empty());
    assert!(build_nat64_member(&json!([]))
        .unwrap_err()
        .detail
        .contains("no translator prefix beyond the well-known ones"));
    let b = build_nat64_prefixes(&[
        "2001:db8:64::/96",
        "2001:db8::/32",
        "2001:db9::/32",
        "2001:db8::/32",
    ])
    .unwrap();
    assert_eq!(texts(&b.prefixes), ["2001:db8::/32", "2001:db9::/32"]);
    assert_eq!(b.dropped, vec![0, 3]);
    assert_eq!(
        code_of(validate_nat64_prefixes(&[
            "2001:db8:64::/96",
            "2001:db8::/32"
        ])),
        codes::NOT_CANONICAL
    );
    assert_eq!(
        code_of(validate_nat64_prefixes(&["2001:db9::/32", "2001:db8::/32"])),
        codes::NOT_CANONICAL
    );
    assert_eq!(
        code_of(validate_nat64_prefixes(&["2001:DB8::/32"])),
        codes::NOT_CANONICAL
    );
    validate_nat64_prefixes(&["2001:db8::/32", "2001:db9::/32"]).unwrap();
    let e = build_nat64_prefixes(&["2001:db8::/32", "10.0.0.0/8"]).unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        (codes::NAT64_PREFIX_INVALID, "/1")
    );
    // The cap counts the canonical list (Z5).
    let many: Vec<String> = (0..65).map(|i| format!("2001:db8:{i:x}::/48")).collect();
    let many_refs: Vec<&str> = many.iter().map(String::as_str).collect();
    assert_eq!(
        code_of(build_nat64_prefixes(&many_refs)),
        codes::LIST_TOO_LONG
    );
    let mut nested = many_refs.clone();
    nested.push("2001:db8::/32");
    assert_eq!(build_nat64_prefixes(&nested).unwrap().prefixes.len(), 1);
    // The member.
    assert!(build_nat64_member(&json!("none"))
        .unwrap()
        .prefixes
        .is_empty());
    assert_eq!(
        code_of(build_nat64_member(&json!("None"))),
        codes::NAT64_PREFIX_INVALID
    );
    assert_eq!(
        code_of(build_nat64_member(&json!([]))),
        codes::MISSING_NAT64_PREFIXES
    );
    assert_eq!(code_of(build_nat64_member(&json!(5))), codes::WRONG_TYPE);
    let e = build_nat64_member(&json!(["2001:db8::/32", 1])).unwrap_err();
    assert_eq!((e.code, e.path.as_str()), (codes::WRONG_TYPE, "/1"));
    assert_eq!(
        validate_nat64_member(&json!(["2001:db8::/32"])).unwrap(),
        vec![p("2001:db8::/32")]
    );
    assert!(validate_nat64_member(&json!("none")).unwrap().is_empty());
    assert_eq!(
        code_of(validate_nat64_member(&json!([
            "2001:db9::/32",
            "2001:db8::/32"
        ]))),
        codes::NOT_CANONICAL
    );
}

#[test]
fn entry_addresses_are_aggregated_then_checked() {
    let b = build_entry_addresses(&["192.0.2.128/25", "192.0.2.0/25"], &[]).unwrap();
    assert_eq!(texts(&b.blocks), ["192.0.2.0/24"]);
    assert!(b.changed);
    assert_eq!(
        code_of(validate_entry_addresses(
            &["192.0.2.128/25", "192.0.2.0/25"],
            &[]
        )),
        codes::NOT_CANONICAL
    );
    validate_entry_addresses(&["192.0.2.0/24", "2001:db8::/32"], &[]).unwrap();
    // Z3: two halves that aggregate to exactly a carrying range are refused.
    let e = build_entry_addresses(&["2002:8000::/17", "2002::/17"], &[]).unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        (codes::ADDRESS_EMBEDS_IPV4, "/0")
    );
    build_entry_addresses(&["2000::/3"], &[]).unwrap();
    // The record's example: judged as 2002::/15, which strictly holds the
    // 6to4 range, so a deny entry keeps it.
    let b = build_entry_addresses(&["2002::/16", "2003::/16"], &[]).unwrap();
    assert_eq!(texts(&b.blocks), ["2002::/15"]);
    assert_eq!(
        code_of(build_entry_addresses(&[], &[])),
        codes::MISSING_ENTRY_ADDRESSES
    );
    let e = build_entry_addresses(&["192.0.2.0/24", "192.0.2.1/24"], &[]).unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        (codes::PREFIX_HOST_BITS_SET, "/1")
    );
    // Round 10 R10-3: a deny-side superset of a listed prefix is refused.
    let e = build_entry_addresses(&["2001:db8::/32"], &[p("2001:db8:64::/96")]).unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        (codes::ADDRESS_EMBEDS_IPV4, "/0")
    );
    // Round 15 F15-13: 4096 blocks after merging; the 4097th is refused.
    let blocks = |n: usize| -> Vec<String> {
        (0..n)
            .map(|i| format!("10.{}.{}.0/24", i / 128, (i % 128) * 2))
            .collect()
    };
    assert_eq!(MAX_ENTRY_ADDRESSES, 4096);
    let many = blocks(MAX_ENTRY_ADDRESSES + 1);
    let refs: Vec<&str> = many.iter().map(String::as_str).collect();
    assert_eq!(
        code_of(build_entry_addresses(&refs, &[])),
        codes::LIST_TOO_LONG
    );
    let most = blocks(MAX_ENTRY_ADDRESSES);
    let refs: Vec<&str> = most.iter().map(String::as_str).collect();
    let built = build_entry_addresses(&refs, &[]).unwrap();
    assert_eq!(built.blocks.len(), MAX_ENTRY_ADDRESSES);
    assert!(!built.changed);
}

// -----------------------------------------------------------------------------
// Aggregation and overlaps
// -----------------------------------------------------------------------------

fn ports(list: &[&str]) -> ServiceSet {
    build_services(&json!([{"protocol": "tcp", "ports": list}]))
        .unwrap()
        .services
}

#[test]
fn aggregation_examples() {
    assert_eq!(
        texts(&aggregate(&[p("10.0.0.0/8"), p("10.1.0.0/16")])),
        ["10.0.0.0/8"]
    );
    assert_eq!(
        texts(&aggregate(&[p("192.0.2.128/25"), p("192.0.2.0/25")])),
        ["192.0.2.0/24"]
    );
    assert_eq!(
        texts(&aggregate(&[p("0.0.0.0/1"), p("128.0.0.0/1")])),
        ["0.0.0.0/0"]
    );
    assert_eq!(texts(&aggregate(&[p("8000::/1"), p("::/1")])), ["::/0"]);
    assert_eq!(
        texts(&aggregate(&[p("::/0"), p("0.0.0.0/0")])),
        ["0.0.0.0/0", "::/0"]
    );
    assert_eq!(
        texts(&aggregate(&[p("192.0.2.1/32"), p("192.0.2.2/32")])),
        ["192.0.2.1/32", "192.0.2.2/32"]
    );
    assert_eq!(
        texts(&aggregate(&[
            p("192.0.2.1/32"),
            p("192.0.2.2/31"),
            p("192.0.2.4/30"),
            p("192.0.2.0/32")
        ])),
        ["192.0.2.0/29"]
    );
    assert_eq!(
        texts(&range_to_blocks(true, 1, 6)),
        ["0.0.0.1/32", "0.0.0.2/31", "0.0.0.4/31", "0.0.0.6/32"]
    );
    assert_eq!(texts(&range_to_blocks(false, 0, u128::MAX)), ["::/0"]);
    assert!(aggregate(&[]).is_empty());
    // Sorted by number, not by text.
    assert_eq!(
        texts(&aggregate(&[p("10.0.0.128/25"), p("10.0.0.64/26")])),
        ["10.0.0.64/26", "10.0.0.128/25"]
    );
    // Unaligned neighbours stay two blocks.
    assert_eq!(
        texts(&aggregate(&[p("10.0.1.0/24"), p("10.0.2.0/24")])),
        ["10.0.1.0/24", "10.0.2.0/24"]
    );
    // The record's metadata case: a /31 and its upper /32 on other services
    // leave the metadata address alone in a /32, which the build refuses.
    let out = aggregate_by(
        &[
            (p("169.254.169.254/31"), ports(&["80"])),
            (p("169.254.169.255/32"), ports(&["443"])),
        ],
        ServiceSet::union,
    );
    let got: Vec<String> = out.iter().map(|b| b.prefix.canonical_text()).collect();
    assert_eq!(got, ["169.254.169.254/32", "169.254.169.255/32"]);
    assert_eq!(
        code_of(check_allow_block(
            out[0].prefix,
            &[class("link_local")],
            &[]
        )),
        codes::METADATA_ENDPOINT_IN_SCOPE
    );

    // When the inner block adds a service, the outer one is split around it.
    let out = aggregate_by(
        &[
            (p("10.0.0.0/8"), ports(&["443"])),
            (p("10.1.0.0/16"), ports(&["22"])),
        ],
        ServiceSet::union,
    );
    let got: Vec<(String, Value)> = out
        .iter()
        .map(|b| (b.prefix.canonical_text(), b.value.to_json()))
        .collect();
    let both = ports(&["22", "443"]).to_json();
    let outer = ports(&["443"]).to_json();
    assert_eq!(
        got,
        vec![
            ("10.0.0.0/16".to_string(), outer.clone()),
            ("10.1.0.0/16".to_string(), both),
            ("10.2.0.0/15".to_string(), outer.clone()),
            ("10.4.0.0/14".to_string(), outer.clone()),
            ("10.8.0.0/13".to_string(), outer.clone()),
            ("10.16.0.0/12".to_string(), outer.clone()),
            ("10.32.0.0/11".to_string(), outer.clone()),
            ("10.64.0.0/10".to_string(), outer.clone()),
            ("10.128.0.0/9".to_string(), outer),
        ]
    );
    assert_eq!(out[1].sources, vec![0, 1]);
    assert_eq!(out[0].sources, vec![0]);
    // The same services merge.
    let out = aggregate_by(
        &[
            (p("10.0.0.0/8"), ports(&["443"])),
            (p("10.1.0.0/16"), ports(&["443"])),
        ],
        ServiceSet::union,
    );
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].sources, vec![0, 1]);
    // A metadata address merged into a larger block is no longer exact (X23).
    let out = aggregate_by(
        &[
            (p("169.254.169.254/32"), ports(&["80"])),
            (p("169.254.169.255/32"), ports(&["80"])),
        ],
        ServiceSet::union,
    );
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].prefix, p("169.254.169.254/31"));
    let out = aggregate_by(
        &[
            (p("169.254.169.254/32"), ports(&["80"])),
            (p("169.254.169.255/32"), ports(&["443"])),
        ],
        ServiceSet::union,
    );
    assert_eq!(out.len(), 2);
    assert_eq!(
        code_of(check_allow_block(
            out[0].prefix,
            &[class("link_local")],
            &[]
        )),
        codes::METADATA_ENDPOINT_IN_SCOPE
    );
}

#[test]
fn overlapping_pairs_examples() {
    let list = [
        p("10.0.0.0/8"),
        p("10.1.0.0/16"),
        p("192.0.2.0/24"),
        p("10.1.2.0/24"),
        p("10.0.0.0/8"),
        p("::/0"),
        p("2001:db8::/32"),
    ];
    assert_eq!(
        overlapping_pairs(&list),
        vec![(0, 1), (0, 3), (0, 4), (1, 3), (1, 4), (3, 4), (5, 6)]
    );
    assert!(overlapping_pairs(&[p("10.0.0.0/8"), p("11.0.0.0/8")]).is_empty());
}

fn small_v4() -> impl Strategy<Value = Prefix> {
    (0u32..256, 24u8..=32).prop_map(|(low, len)| {
        let v = 0x0a00_0000 | low;
        let masked = v & !((1u64 << (32 - len)) - 1) as u32;
        Prefix::new(Address::V4(masked), len).unwrap()
    })
}

fn small_v6() -> impl Strategy<Value = Prefix> {
    (0u128..256, 120u8..=128).prop_map(|(low, len)| {
        let v = 0x2001_0db8_0000_0000_0000_0000_0000_0000u128 | low;
        let masked = v & !((1u128 << (128 - len)) - 1);
        Prefix::new(Address::V6(masked), len).unwrap()
    })
}

fn small_prefix() -> impl Strategy<Value = Prefix> {
    prop_oneof![small_v4(), small_v6()]
}

fn small_services() -> impl Strategy<Value = ServiceSet> {
    (
        any::<bool>(),
        prop::collection::vec(
            prop::sample::select(vec!["22", "80", "443", "8000-8080"]),
            1..3,
        ),
    )
        .prop_map(|(icmp, list)| {
            let mut s = ports(&list);
            s.icmp = icmp;
            s
        })
}

/// The value each address of the two small universes has, from a list of
/// blocks with values.
fn per_address(blocks: &[(Prefix, ServiceSet)]) -> Vec<Option<ServiceSet>> {
    let mut out = Vec::with_capacity(512);
    for v6 in [false, true] {
        for low in 0u128..256 {
            let addr = if v6 {
                Address::V6(0x2001_0db8u128 << 96 | low)
            } else {
                Address::V4(0x0a00_0000 | low as u32)
            };
            let mut acc: Option<ServiceSet> = None;
            for (p, s) in blocks {
                if p.contains_address(addr) {
                    acc = Some(match acc {
                        None => s.clone(),
                        Some(a) => a.union(s),
                    });
                }
            }
            out.push(acc);
        }
    }
    out
}

proptest! {
    #![proptest_config(fixed(0x6164_6472, 600))]

    /// Aggregation never widens or narrows, writes disjoint sorted blocks,
    /// leaves no two mergeable blocks, and is idempotent.
    #[test]
    fn aggregation_keeps_every_address_and_value(input in prop::collection::vec((small_prefix(), small_services()), 0..12)) {
        let out = aggregate_by(&input, ServiceSet::union);
        let out_pairs: Vec<(Prefix, ServiceSet)> = out.iter().map(|b| (b.prefix, b.value.clone())).collect();
        prop_assert_eq!(per_address(&input), per_address(&out_pairs));
        let prefixes: Vec<Prefix> = out.iter().map(|b| b.prefix).collect();
        prop_assert!(overlapping_pairs(&prefixes).is_empty());
        prop_assert!(prefixes.windows(2).all(|w| w[0] < w[1]));
        // No two blocks with one value are the halves of one parent.
        for (i, x) in out.iter().enumerate() {
            for y in &out[i + 1..] {
                if x.value == y.value && x.prefix.length() == y.prefix.length() && x.prefix.length() > 0 && x.prefix.is_ipv4() == y.prefix.is_ipv4() {
                    let parent = Prefix::new(x.prefix.address().with_value(x.prefix.first() & !(1u128 << (x.prefix.address().bits() - x.prefix.length()))), x.prefix.length() - 1);
                    if let Some(parent) = parent {
                        prop_assert!(!(parent.contains(x.prefix) && parent.contains(y.prefix)), "{} and {} merge", x.prefix, y.prefix);
                    }
                }
            }
        }
        // Sources: every input that shares an address with a block.
        for b in &out {
            let expect: Vec<usize> = (0..input.len()).filter(|i| input[*i].0.overlaps(b.prefix)).collect();
            prop_assert_eq!(&b.sources, &expect);
        }
        let again = aggregate_by(&out_pairs, ServiceSet::union);
        let again_pairs: Vec<(Prefix, ServiceSet)> = again.iter().map(|b| (b.prefix, b.value.clone())).collect();
        prop_assert_eq!(again_pairs, out_pairs.clone());
        // Input order does not matter.
        let mut reversed = input.clone();
        reversed.reverse();
        let rev: Vec<(Prefix, ServiceSet)> = aggregate_by(&reversed, ServiceSet::union).into_iter().map(|b| (b.prefix, b.value)).collect();
        prop_assert_eq!(rev, out_pairs);
    }

    /// Overlap pairs agree with checking every pair.
    #[test]
    fn overlapping_pairs_agree_with_all_pairs(list in prop::collection::vec(small_prefix(), 0..16)) {
        let mut slow = Vec::new();
        for i in 0..list.len() {
            for j in i + 1..list.len() {
                if list[i].overlaps(list[j]) {
                    slow.push((i, j));
                }
            }
        }
        prop_assert_eq!(overlapping_pairs(&list), slow);
    }

    /// Canonical address text is idempotent, and every spelling of one
    /// IPv6 address gives the same bytes.
    #[test]
    fn ipv6_spellings_give_one_canonical_text(groups in prop::array::uniform8(prop_oneof![Just(0u16), Just(1u16), any::<u16>()]), upper in any::<bool>(), pad in any::<bool>()) {
        let v = groups.iter().fold(0u128, |acc, g| (acc << 16) | u128::from(*g));
        let canonical = Address::V6(v).canonical_text();
        prop_assert_eq!(a(&canonical), Address::V6(v));
        prop_assert_eq!(a(&canonical).canonical_text(), canonical.clone());
        // Full form, maybe padded and in upper case.
        let full: Vec<String> = groups.iter().map(|g| if pad { format!("{g:04x}") } else { format!("{g:x}") }).collect();
        let mut full = full.join(":");
        if upper {
            full = full.to_ascii_uppercase();
        }
        prop_assert_eq!(a(&full), Address::V6(v));
        // std agrees, outside the ranges std writes with a dotted tail.
        let std_text = Ipv6Addr::from(v).to_string();
        if !std_text.contains('.') {
            prop_assert_eq!(&std_text, &canonical);
        }
        let parsed: Ipv6Addr = canonical.parse().unwrap();
        prop_assert_eq!(u128::from(parsed), v);
    }

    /// Our IPv6 reader agrees with std's wherever std reads a text and the
    /// text has no IPv4 tail with leading zeros.
    #[test]
    fn ipv6_reader_agrees_with_std(text in "[0-9a-fA-F:.]{0,41}") {
        let ours = parse_address(&text);
        let theirs = text.parse::<Ipv6Addr>();
        match (&ours, &theirs) {
            (Ok(Address::V6(v)), Ok(t)) => prop_assert_eq!(*v, u128::from(*t)),
            (Ok(Address::V4(v)), _) => prop_assert_eq!(text.parse::<Ipv4Addr>().map(u32::from), Ok(*v)),
            (Err(e), Ok(_)) => prop_assert!(false, "std reads {} but we refuse: {}", text, e),
            (Ok(_), Err(_)) => prop_assert!(false, "we read {} but std refuses", text),
            (Err(_), Err(_)) => {}
        }
    }

    /// Strict IPv4 agrees with std, and inet_aton agrees with did_web.
    #[test]
    fn ipv4_readers_agree(text in "(0[xX])?[0-9a-fA-F]{0,4}(\\.(0[xX])?[0-9a-fA-F]{0,4}){0,4}") {
        let ours = parse_address(&text);
        let std_reads = text.parse::<Ipv4Addr>().ok().map(u32::from);
        match ours {
            Ok(Address::V4(v)) => prop_assert_eq!(std_reads, Some(v)),
            Ok(Address::V6(_)) => prop_assert!(false),
            Err(_) => prop_assert_eq!(std_reads, None),
        }
        prop_assert_eq!(inet_aton_value(&text).is_some(), crate::did_web::is_inet_aton_address(&text));
        if let Some(v) = inet_aton_value(&text) {
            if std_reads.is_none() {
                let e = parse_address(&text).unwrap_err();
                prop_assert_eq!(e.code, codes::ADDRESS_IPV4_NONSTANDARD);
                prop_assert!(e.detail.contains(&Ipv4Addr::from(v).to_string()));
            }
        }
    }

    /// A prefix's canonical text reads back to itself.
    #[test]
    fn prefix_text_round_trips(v4 in any::<u32>(), v6 in any::<u128>(), l4 in 0u8..=32, l6 in 0u8..=128) {
        for (addr, len) in [(Address::V4(v4), l4), (Address::V6(v6), l6)] {
            let masked = addr.with_value(addr.value() & mask(addr.bits(), len));
            let prefix = Prefix::new(masked, len).unwrap();
            let text = prefix.canonical_text();
            prop_assert_eq!(parse_prefix(&text).unwrap(), prefix);
            if masked != addr {
                let raw = format!("{}/{}", addr.canonical_text(), len);
                prop_assert_eq!(parse_prefix(&raw).unwrap_err().code, codes::PREFIX_HOST_BITS_SET);
            }
        }
    }
}

// -----------------------------------------------------------------------------
// Services (3.3.7, 3.3.8)
// -----------------------------------------------------------------------------

#[test]
fn ports_and_protocols() {
    for (t, first, last) in [
        ("443", 443, 443),
        ("1", 1, 1),
        ("65535", 65535, 65535),
        ("8000-8080", 8000, 8080),
        ("1-65535", 1, 65535),
    ] {
        let r = PortRange::parse(t).unwrap();
        assert_eq!((r.first, r.last), (first, last));
        assert_eq!(r.text(), t);
    }
    for t in [
        "0", "65536", "08", "443 ", " 443", "-1", "1-1", "10-5", "a", "", "1--2", "1-", "-5", "+1",
        "1-65536", "00", "1-08", "0-5", "4e2", "１",
    ] {
        assert_eq!(code_of(PortRange::parse(t)), codes::PORT_INVALID, "{t:?}");
    }
    for t in ["icmp", "tcp", "udp"] {
        assert_eq!(Protocol::parse(t).unwrap().as_str(), t);
    }
    for t in ["TCP", "sctp", "icmpv6", ""] {
        assert_eq!(code_of(Protocol::parse(t)), codes::PROTOCOL_UNKNOWN);
    }
}

#[test]
fn services_build_to_one_canonical_form() {
    let input = json!([
        {"protocol": "udp", "ports": ["53"]},
        {"protocol": "tcp", "ports": ["8080", "22", "8000-8079"]},
        {"protocol": "icmp"},
        {"protocol": "tcp", "ports": ["443", "23"]},
        {"protocol": "icmp"}
    ]);
    let b = build_services(&input).unwrap();
    assert!(b.changed);
    let canonical = json!([
        {"protocol": "icmp"},
        {"protocol": "tcp", "ports": ["22-23", "443", "8000-8080"]},
        {"protocol": "udp", "ports": ["53"]}
    ]);
    assert_eq!(b.services.to_json(), canonical);
    assert!(!build_services(&canonical).unwrap().changed);
    assert_eq!(validate_services(&canonical).unwrap(), b.services);
    assert_eq!(code_of(validate_services(&input)), codes::NOT_CANONICAL);
    assert_eq!(
        code_of(validate_services(
            &json!([{"protocol": "tcp", "ports": ["443-443"]}])
        )),
        codes::PORT_INVALID
    );
    assert_eq!(
        code_of(validate_services(
            &json!([{"protocol": "tcp", "ports": ["22", "23"]}])
        )),
        codes::NOT_CANONICAL
    );
    let s = &b.services;
    assert!(
        s.allows(Protocol::Tcp, Some(8040))
            && s.allows(Protocol::Icmp, None)
            && s.allows(Protocol::Udp, Some(53))
    );
    assert!(
        !s.allows(Protocol::Tcp, Some(24))
            && !s.allows(Protocol::Tcp, None)
            && !s.allows(Protocol::Icmp, Some(1))
    );
}

#[test]
fn services_codes_and_paths() {
    let cases = [
        (json!([]), codes::MISSING_SERVICES, ""),
        (json!({}), codes::WRONG_TYPE, ""),
        (json!(["tcp"]), codes::WRONG_TYPE, "/0"),
        (
            json!([{"protocol": "tcp", "ports": ["443"], "port": 1}]),
            codes::UNKNOWN_MEMBER,
            "/0/port",
        ),
        (
            json!([{"ports": ["443"]}]),
            codes::MISSING_MEMBER,
            "/0/protocol",
        ),
        (
            json!([{"protocol": "sctp"}]),
            codes::PROTOCOL_UNKNOWN,
            "/0/protocol",
        ),
        (json!([{"protocol": 6}]), codes::WRONG_TYPE, "/0/protocol"),
        (
            json!([{"protocol": "icmp"}, {"protocol": "tcp"}]),
            codes::MISSING_PORTS,
            "/1/ports",
        ),
        (
            json!([{"protocol": "udp", "ports": []}]),
            codes::MISSING_PORTS,
            "/0/ports",
        ),
        (
            json!([{"protocol": "icmp", "ports": ["1"]}]),
            codes::PORTS_NOT_APPLICABLE,
            "/0/ports",
        ),
        (
            json!([{"protocol": "tcp", "ports": "443"}]),
            codes::WRONG_TYPE,
            "/0/ports",
        ),
        (
            json!([{"protocol": "tcp", "ports": ["443", 22]}]),
            codes::WRONG_TYPE,
            "/0/ports/1",
        ),
        (
            json!([{"protocol": "tcp", "ports": ["443", "0"]}]),
            codes::PORT_INVALID,
            "/0/ports/1",
        ),
        (
            json!([{"protocol": "tcp", "ports": ["a/b"], "x/y": 1}]),
            codes::UNKNOWN_MEMBER,
            "/0/x~1y",
        ),
    ];
    for (value, code, path) in cases {
        let e = build_services(&value).unwrap_err();
        assert_eq!((e.code, e.path.as_str()), (code, path), "{value}");
    }
    // Caps count the canonical form (Z5).
    let spread: Vec<String> = (1..=257).map(|i| format!("{}", 2 * i)).collect();
    let e = build_services(&json!([{"protocol": "udp", "ports": spread}])).unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        (codes::LIST_TOO_LONG, "/0/ports")
    );
    let run: Vec<String> = (1..=300).map(|i| format!("{i}")).collect();
    let b = build_services(&json!([{"protocol": "udp", "ports": run}])).unwrap();
    assert_eq!(
        b.services.to_json(),
        json!([{"protocol": "udp", "ports": ["1-300"]}])
    );
    assert_eq!(MAX_PORT_RANGES, 256);
}

fn port_set_from_bits(bits: u64) -> PortSet {
    PortSet::from_ranges(
        (1u16..=64)
            .filter(|p| bits >> (p - 1) & 1 == 1)
            .map(|p| PortRange { first: p, last: p }),
    )
}

fn port_bits(set: &PortSet) -> u64 {
    (1u16..=64)
        .filter(|p| set.contains(*p))
        .fold(0, |acc, p| acc | 1 << (p - 1))
}

proptest! {
    #![proptest_config(fixed(0x7365_7276, 2000))]

    /// Port-set operations agree with bit sets, and stay canonical.
    #[test]
    fn port_sets_agree_with_bit_sets(x in any::<u64>(), y in any::<u64>()) {
        let (a, b) = (port_set_from_bits(x), port_set_from_bits(y));
        prop_assert_eq!(port_bits(&a), x);
        prop_assert_eq!(port_bits(&a.union(&b)), x | y);
        prop_assert_eq!(port_bits(&a.difference(&b)), x & !y);
        prop_assert_eq!(a.is_subset(&b), x & !y == 0);
        for set in [a.union(&b), a.difference(&b)] {
            let r = set.ranges();
            prop_assert!(r.windows(2).all(|w| u32::from(w[0].last) + 1 < u32::from(w[1].first)));
            prop_assert!(r.iter().all(|x| x.first <= x.last));
        }
    }

    /// Any order and split of the same services builds to the same bytes.
    #[test]
    fn services_canonical_form_is_unique(ports_a in prop::collection::vec((1u16..200, 0u16..5), 1..10), icmp in any::<bool>(), seed in any::<u64>()) {
        let texts: Vec<String> = ports_a.iter().map(|(p, w)| if *w == 0 { format!("{p}") } else { format!("{}-{}", p, p + w) }).collect();
        let mut entries: Vec<Value> = texts.iter().map(|t| json!({"protocol": "tcp", "ports": [t]})).collect();
        if icmp {
            entries.push(json!({"protocol": "icmp"}));
        }
        let one = build_services(&Value::Array(entries.clone())).unwrap();
        // A different order, with all TCP ports in one entry.
        let mut shuffled = texts.clone();
        let k = (seed as usize) % shuffled.len();
        shuffled.rotate_left(k);
        shuffled.reverse();
        let mut other = vec![json!({"protocol": "tcp", "ports": shuffled})];
        if icmp {
            other.insert(0, json!({"protocol": "icmp"}));
        }
        let two = build_services(&Value::Array(other)).unwrap();
        prop_assert_eq!(one.services.to_json(), two.services.to_json());
        // The canonical form is a fixed point.
        let canonical = one.services.to_json();
        let again = build_services(&canonical).unwrap();
        prop_assert!(!again.changed);
        prop_assert!(validate_services(&canonical).is_ok());
    }
}

#[test]
fn service_sets_add_up() {
    let x = ports(&["22", "443"]);
    let mut y = ports(&["443", "8000-8080"]);
    y.icmp = true;
    let u = x.union(&y);
    assert_eq!(
        u.to_json(),
        json!([{"protocol": "icmp"}, {"protocol": "tcp", "ports": ["22", "443", "8000-8080"]}])
    );
    assert_eq!(
        u.difference(&y).to_json(),
        json!([{"protocol": "tcp", "ports": ["22"]}])
    );
    assert!(x.difference(&u).is_empty() && x.is_subset(&u) && !u.is_subset(&x));
    assert!(
        u.has_protocol(Protocol::Icmp)
            && u.has_protocol(Protocol::Tcp)
            && !u.has_protocol(Protocol::Udp)
    );
}

// -----------------------------------------------------------------------------
// Round 6: one IPv6 text, router anycast, resolutions, allow-block unions
// -----------------------------------------------------------------------------

#[test]
fn ipv6_text_never_has_a_dotted_tail() {
    // V9: RFC 5952 section 4 only. Section 5 suggests a dotted tail for
    // ranges that carry IPv4 (refused anyway) and allows it elsewhere; the
    // core writes hex everywhere, the formatter included.
    for (v, text) in [
        (0xffff_c000_0201u128, "::ffff:c000:201"),
        (0xc000_0201, "::c000:201"),
        (
            0x0064_ff9b_0000_0000_0000_0000_c000_0201,
            "64:ff9b::c000:201",
        ),
        (0xffff_0000_c000_0201, "::ffff:0:c000:201"),
        (
            0x2001_0db8_0000_0000_0000_0000_c000_0201,
            "2001:db8::c000:201",
        ),
    ] {
        assert_eq!(Address::V6(v).canonical_text(), text);
        assert!(!text.contains('.'));
    }
    // A dotted tail is read on input, and the validator wants hex.
    let addr = a("2001:db8::192.0.2.1");
    assert_eq!(
        code_of(require_canonical_address("2001:db8::192.0.2.1", addr)),
        codes::NOT_CANONICAL
    );
    assert_eq!(
        p("2001:db8::192.0.2.0/120").canonical_text(),
        "2001:db8::c000:200/120"
    );
}

proptest! {
    #![proptest_config(fixed(0x5952_0006, 512))]
    #[test]
    fn ipv6_canonical_text_is_hex_and_reads_back(v in any::<u128>(), low in any::<u32>(), high_zero in any::<bool>()) {
        // Bias towards addresses whose top 96 bits are mostly zero, where a
        // dotted tail is most tempting.
        let v = if high_zero { u128::from(low) | (v & 0xffff_ffff_0000_0000) } else { v };
        let text = Address::V6(v).canonical_text();
        prop_assert!(!text.contains('.'));
        prop_assert!(text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b) || b == b':'));
        prop_assert_eq!(parse_address(&text), Ok(Address::V6(v)));
        // The standard library writes a dotted tail for `::ffff:a.b.c.d`;
        // every other address it writes by RFC 5952 section 4, like the core.
        let theirs = Ipv6Addr::from(v).to_string();
        if !theirs.contains('.') {
            prop_assert_eq!(text, theirs);
        }
    }
}

#[test]
fn router_anycast_addresses() {
    // V7: the Subnet-Router anycast address (all-zero interface identifier)
    // and RFC 2526's reserved range.
    assert_eq!(
        reserved_anycast(a("2001:db8:1:2::")),
        Some(ReservedAnycast::SubnetRouter)
    );
    assert_eq!(
        reserved_anycast(a("2001:db8:1:2:fdff:ffff:ffff:ff80")),
        Some(ReservedAnycast::Reserved { id: 0 })
    );
    assert_eq!(
        reserved_anycast(a("2001:db8:1:2:fdff:ffff:ffff:fffe")),
        Some(ReservedAnycast::Reserved { id: 126 })
    );
    assert_eq!(
        reserved_anycast(a("2001:db8:1:2:fdff:ffff:ffff:ffff")),
        Some(ReservedAnycast::Reserved { id: 127 })
    );
    for t in [
        "2001:db8:1:2::1",
        "2001:db8:1:2:fdff:ffff:ffff:ff7f",
        "2001:db8:1:2:fe00::",
        "2001:db8:1:2:fdff:ffff:fffe:ffff",
        "2001:db8:1:2:1::",
        "192.0.2.0",
        "0.0.0.0",
    ] {
        assert_eq!(reserved_anycast(a(t)), None, "{t}");
    }
    // The decision helper (round 7 W1): always denied, whatever the grant
    // allows. Nothing lifts it, an allow /128 naming the address included,
    // and the detail no longer advises one.
    let target = a("2001:db8:1:2::");
    let e = check_reserved_anycast(target).unwrap_err();
    assert_eq!(e.code, codes::REASON_ADDRESS_RESERVED_ANYCAST);
    assert!(e.detail.contains("never a target"), "{}", e.detail);
    assert!(!e.detail.contains("/128"), "{}", e.detail);
    assert!(
        !codes::ALL.contains(&e.code),
        "a decision reason, not a refusal"
    );
    let rfc2526 = a("2001:db8:1:2:fdff:ffff:ffff:fffe");
    let e = check_reserved_anycast(rfc2526).unwrap_err();
    assert!(e.detail.contains("RFC 2526"), "{}", e.detail);
    assert_eq!(e.code, codes::REASON_ADDRESS_RESERVED_ANYCAST);
    // Other addresses pass whatever the blocks.
    check_reserved_anycast(a("2001:db8:1:2::1")).unwrap();
    check_reserved_anycast(a("192.0.2.0")).unwrap();
}

#[test]
fn resolution_addresses_refuse_carrying_ranges() {
    // V8: never accepted and ignored.
    let nat64 = [p("2001:db8:64::/96")];
    for t in [
        "::ffff:c000:201",
        "::c000:201",
        "::ffff:0:c000:201",
        "64:ff9b::c000:201",
        "64:ff9b:1:c000:2:100::",
        "2002:c000:201::1",
        "2001:0:4136:e378:8000:63bf:3fff:fdd2",
        "2001:db8:64::c633:6407",
        "2001:db8:1:2:0:5efe:a14:2",
        "2001:db8:1:2:200:5efe:a14:2",
    ] {
        let e = check_resolution_address(t, &nat64).unwrap_err();
        assert_eq!(e.code, codes::RESOLUTIONS_INVALID, "{t}");
        assert!(
            e.detail.contains(codes::ADDRESS_EMBEDS_IPV4)
                || e.detail.contains(codes::ADDRESS_IPV4_MAPPED),
            "{t}: {}",
            e.detail
        );
    }
    // Grammar and canonical text are resolutions_invalid too.
    for t in [
        "::FFFF:c000:201",
        "2001:DB8::1",
        "2001:db8::192.0.2.1",
        "0300.0.2.1",
        "",
        "[2001:db8::1]",
    ] {
        assert_eq!(
            code_of(check_resolution_address(t, &nat64)),
            codes::RESOLUTIONS_INVALID,
            "{t}"
        );
    }
    // Ordinary addresses, router anycast addresses included, are kept.
    for t in [
        "203.0.113.30",
        "2001:db8::1",
        "2001:db8:1:2::",
        "2001:db8:64::1:c633:6407",
    ] {
        assert_eq!(check_resolution_address(t, &nat64).unwrap(), a(t), "{t}");
    }
    // Without the listed prefix, an address under it is ordinary IPv6.
    check_resolution_address("2001:db8:64::c633:6407", &[]).unwrap();
}

#[test]
fn allow_blocks_test_isatap_on_their_union() {
    // V18 (canon L1): a split by services never creates an ISATAP refusal.
    let halves = [p("2001:db8:1:2::/65"), p("2001:db8:1:2:8000::/65")];
    assert_eq!(
        code_of(check_allow_block(halves[0], &[], &[])),
        codes::ADDRESS_EMBEDS_IPV4,
        "alone, the /65 holds an ISATAP block"
    );
    let notes = check_allow_blocks(&halves, &[], &[]).unwrap();
    assert_eq!(notes.len(), 2);
    // Four /66 blocks and a lone /80 that is its own union.
    let quarters = [
        p("2001:db8:1:2::/66"),
        p("2001:db8:1:2:4000::/66"),
        p("2001:db8:1:2:8000::/66"),
        p("2001:db8:1:2:c000::/66"),
    ];
    check_allow_blocks(&quarters, &[], &[]).unwrap();
    let e = check_allow_blocks(&[p("2001:db8:1:3::/64"), p("2001:db8:1:2::/80")], &[], &[])
        .unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        (codes::ADDRESS_EMBEDS_IPV4, "/1")
    );
    // A union longer than /64 that holds an ISATAP block is still refused, at
    // the block that overlaps it.
    let e = check_allow_blocks(
        &[p("2001:db8:1:2:100::/81"), p("2001:db8:1:2:100:8000::/81")],
        &[],
        &[],
    )
    .unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        (codes::ADDRESS_EMBEDS_IPV4, "/0")
    );
    // The other checks still run per block, in order, with their paths.
    let e = check_allow_blocks(&[p("192.0.2.0/24"), p("10.0.0.0/8")], &[], &[]).unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        (codes::SPECIAL_RANGE_UNACKNOWLEDGED, "/1")
    );
    let e = check_allow_blocks(
        &[p("169.254.169.254/32"), p("169.254.169.255/32")],
        &[class("link_local")],
        &[],
    )
    .unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        (codes::METADATA_ENDPOINT_IN_SCOPE, "/0")
    );
    assert_eq!(check_allow_blocks(&[], &[], &[]).unwrap(), []);
}

proptest! {
    #![proptest_config(fixed(0x1518_0018, 256))]
    #[test]
    fn allow_blocks_agree_with_their_union(
        cuts in prop::collection::vec((0u8..4, 65u8..=100), 1..6),
    ) {
        // Split 2001:db8:1:2::/64 into pieces around its ISATAP blocks: the
        // set always passes as a whole, since its union is the /64 or less.
        let base: u128 = 0x2001_0db8_0001_0002 << 64;
        let mut pieces: Vec<Prefix> = Vec::new();
        for (which, len) in cuts {
            let id = u128::from([0x0000_5efe_u32, 0x0100_5efe, 0x0200_5efe, 0x0300_5efe][usize::from(which)]);
            let v = base | (id << 32);
            let masked = v & !((1u128 << (128 - u32::from(len))) - 1);
            pieces.push(Prefix::new(Address::V6(masked), len).unwrap());
        }
        let union = aggregate(&pieces);
        let whole = check_allow_blocks(&union, &[], &[]);
        let split = check_allow_blocks(&pieces, &[], &[]);
        // Per block or as their union, the ISATAP answer is the same.
        prop_assert_eq!(whole.is_ok(), split.is_ok(), "{:?}", pieces);
        // And it is the single-block answer of each union block.
        prop_assert_eq!(whole.is_ok(), union.iter().all(|u| check_allow_block(*u, &[], &[]).is_ok()));
    }
}

// =============================================================================
// Value-level vectors (scripts/gen_engagement_value_vectors.py)
// =============================================================================

fn expect_refusal<T: core::fmt::Debug>(r: Result<T, Refusal>, expected: &Value, what: &str) {
    let e = r.expect_err(what);
    assert_eq!(e.code, expected["code"].as_str().unwrap(), "{what}: {e}");
    if let Some(path) = expected.get("path") {
        assert_eq!(e.path, path.as_str().unwrap(), "{what}: {e}");
    }
}

fn strings(v: &Value) -> Vec<&str> {
    v.as_array()
        .map(|l| l.iter().map(|x| x.as_str().unwrap()).collect())
        .unwrap_or_default()
}

fn nat64_of(v: &Value) -> Vec<Prefix> {
    strings(v)
        .into_iter()
        .map(|t| check_nat64_prefix(t).unwrap())
        .collect()
}

macro_rules! vectors {
    ($file:literal) => {
        serde_json::from_str::<Value>(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-vectors/engagement-grant/",
            $file
        )))
        .unwrap()
    };
}

#[test]
fn address_vectors_agree() {
    let doc = vectors!("addresses.json");
    for c in doc["cases"].as_array().unwrap() {
        let input = c["input"].as_str().unwrap();
        let nat64 = nat64_of(&c["nat64Prefixes"]);
        let what = c.to_string();
        let expected = &c["expected"];
        match expected.get("address") {
            Some(canonical) => {
                let got = check_address(input, &nat64).unwrap_or_else(|e| panic!("{what}: {e}"));
                assert_eq!(got.canonical_text(), canonical.as_str().unwrap(), "{what}");
                let v = validate_address_text(input, &nat64);
                if input == canonical {
                    v.unwrap();
                } else {
                    assert_eq!(code_of(v), codes::NOT_CANONICAL, "{what}");
                }
            }
            None => {
                let e = check_address(input, &nat64).expect_err(&what);
                assert_eq!(e.code, expected["code"].as_str().unwrap(), "{what}: {e}");
                if let Some(ipv4) = expected.get("ipv4") {
                    let ipv4 = ipv4.as_str().unwrap();
                    assert!(e.detail.contains(ipv4), "{what}: {}", e.detail);
                }
                assert_eq!(code_of(validate_address_text(input, &nat64)), e.code);
            }
        }
    }
}

#[test]
fn prefix_vectors_agree() {
    let doc = vectors!("prefixes.json");
    for c in doc["parse"].as_array().unwrap() {
        let got = parse_prefix(c["input"].as_str().unwrap());
        match c["expected"].get("prefix") {
            Some(t) => assert_eq!(got.unwrap().canonical_text(), t.as_str().unwrap(), "{c}"),
            None => expect_refusal(got, &c["expected"], &c.to_string()),
        }
    }
    for c in doc["roles"].as_array().unwrap() {
        let role = match c["role"].as_str().unwrap() {
            "allow" => PrefixRole::Allow,
            "deny" => PrefixRole::Deny,
            "criticalityBelowDefault" => PrefixRole::CriticalityBelowDefault,
            "criticalityAtOrAboveDefault" => PrefixRole::CriticalityAtOrAboveDefault,
            "entryAddresses" => PrefixRole::EntryAddresses,
            other => panic!("unknown role {other}"),
        };
        let got = check_prefix_carrying(
            p(c["prefix"].as_str().unwrap()),
            role,
            &nat64_of(&c["nat64Prefixes"]),
        );
        if c["expected"].get("ok").is_some() {
            got.unwrap_or_else(|e| panic!("{c}: {e}"));
        } else {
            expect_refusal(got, &c["expected"], &c.to_string());
        }
    }
    for c in doc["allowBlocks"].as_array().unwrap() {
        let ack: Vec<RangeClass> = strings(&c["acknowledgedRanges"])
            .into_iter()
            .map(class)
            .collect();
        let got = check_allow_block(p(c["prefix"].as_str().unwrap()), &ack, &[]);
        match c["expected"].get("notes") {
            Some(notes) => {
                let got = got.unwrap_or_else(|e| panic!("{c}: {e}"));
                let tokens: Vec<&str> = got.acknowledged.iter().map(|k| k.as_str()).collect();
                assert_eq!(
                    json!({"metadataInSelector": got.metadata_in_selector, "acknowledged": tokens}),
                    *notes,
                    "{c}"
                );
            }
            None => expect_refusal(got, &c["expected"], &c.to_string()),
        }
    }
    let sets = doc["allowBlockSets"].as_array().unwrap();
    assert!(sets.len() >= 10);
    for c in sets {
        let ack: Vec<RangeClass> = strings(&c["acknowledgedRanges"])
            .into_iter()
            .map(class)
            .collect();
        let blocks: Vec<Prefix> = strings(&c["prefixes"]).into_iter().map(p).collect();
        let got = check_allow_blocks(&blocks, &ack, &nat64_of(&c["nat64Prefixes"]));
        if c["expected"].get("ok").is_some() {
            assert_eq!(
                got.unwrap_or_else(|e| panic!("{c}: {e}")).len(),
                blocks.len()
            );
        } else {
            expect_refusal(got, &c["expected"], &c.to_string());
        }
    }
    for c in doc["aggregation"].as_array().unwrap() {
        let entries: Vec<(Prefix, ServiceSet)> = c["input"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                (
                    p(e[0].as_str().unwrap()),
                    build_services(&e[1]).unwrap().services,
                )
            })
            .collect();
        let got: Vec<Value> = aggregate_by(&entries, ServiceSet::union)
            .iter()
            .map(|b| json!({"prefix": b.prefix.canonical_text(), "services": b.value.to_json(), "sources": b.sources}))
            .collect();
        assert_eq!(Value::from(got), c["expected"], "{c}");
    }
    for c in doc["overlaps"].as_array().unwrap() {
        let prefixes: Vec<Prefix> = strings(&c["input"]).into_iter().map(p).collect();
        let pairs: Vec<Value> = overlapping_pairs(&prefixes)
            .iter()
            .map(|(i, j)| json!([i, j]))
            .collect();
        assert_eq!(Value::from(pairs), c["pairs"], "{c}");
    }
    for c in doc["nat64Lists"].as_array().unwrap() {
        let got = build_nat64_member(&c["input"]);
        if c["expected"].get("code").is_some() {
            expect_refusal(got, &c["expected"], &c.to_string());
        } else {
            let got = got.unwrap_or_else(|e| panic!("{c}: {e}"));
            assert_eq!(
                json!({"prefixes": texts(&got.prefixes), "dropped": got.dropped}),
                c["expected"],
                "{c}"
            );
        }
    }
    // Round 10 R10-3: carves computed by ipaddress.address_exclude.
    let carves = doc["carves"].as_array().unwrap();
    assert!(carves.len() >= 8);
    for c in carves {
        let got = carve_translator_prefixes(
            p(c["prefix"].as_str().unwrap()),
            &nat64_of(&c["nat64Prefixes"]),
        );
        let got = got.map(|k| json!({"pieces": texts(&k.pieces), "count": k.pieces.len()}));
        assert_eq!(got.unwrap_or(Value::Null), c["expected"], "{c}");
    }
    // Round 11 F11-5: an allow selector as written, inside, equal to or
    // covered whole by listed translator prefixes.
    let written = doc["writtenAllowBlocks"].as_array().unwrap();
    assert!(written.len() >= 8);
    for c in written {
        let got = check_written_allow_block(
            p(c["prefix"].as_str().unwrap()),
            &nat64_of(&c["nat64Prefixes"]),
        );
        if c["expected"].get("ok").is_some() {
            got.unwrap_or_else(|e| panic!("{c}: {e}"));
        } else {
            expect_refusal(got, &c["expected"], &c.to_string());
        }
    }
    for c in doc["entryAddresses"].as_array().unwrap() {
        let c = &crate::engagement::expand_generated(c);
        let got = build_entry_addresses(&strings(&c["input"]), &nat64_of(&c["nat64Prefixes"]));
        if c["expected"].get("code").is_some() {
            expect_refusal(got, &c["expected"], &c.to_string());
        } else {
            let got = got.unwrap_or_else(|e| panic!("{c}: {e}"));
            assert_eq!(
                json!({"blocks": texts(&got.blocks), "changed": got.changed}),
                c["expected"],
                "{c}"
            );
        }
    }
}

#[test]
fn services_vectors_agree() {
    let doc = vectors!("services.json");
    for c in doc["cases"].as_array().unwrap() {
        let got = build_services(&c["input"]);
        if c["expected"].get("code").is_some() {
            expect_refusal(got, &c["expected"], &c.to_string());
            assert!(validate_services(&c["input"]).is_err());
        } else {
            let got = got.unwrap_or_else(|e| panic!("{c}: {e}"));
            assert_eq!(
                json!({"services": got.services.to_json(), "changed": got.changed}),
                c["expected"],
                "{c}"
            );
            assert_eq!(validate_services(&c["input"]).is_ok(), !got.changed, "{c}");
        }
    }
}

#[test]
fn class_and_containment_vectors_agree() {
    let doc = vectors!("addresses.json");
    for c in doc["classes"].as_array().unwrap() {
        let addr = a(c["address"].as_str().unwrap());
        assert_eq!(addr.canonical_text(), c["address"].as_str().unwrap());
        assert_eq!(is_forbidden(addr), c["forbidden"].as_bool().unwrap(), "{c}");
        let classes: Vec<&str> = special_classes_of(addr)
            .into_iter()
            .map(RangeClass::as_str)
            .collect();
        assert_eq!(classes, strings(&c["classes"]), "{c}");
        assert_eq!(
            metadata_for_address(addr).is_some(),
            c["metadata"].as_bool().unwrap(),
            "{c}"
        );
    }
    for c in doc["anycast"].as_array().unwrap() {
        let got = reserved_anycast(a(c["address"].as_str().unwrap()));
        let want = match c["expected"].get("kind").and_then(Value::as_str) {
            None => None,
            Some("subnetRouter") => Some(ReservedAnycast::SubnetRouter),
            Some(_) => Some(ReservedAnycast::Reserved {
                id: c["expected"]["id"].as_u64().unwrap() as u8,
            }),
        };
        assert_eq!(got, want, "{c}");
    }
    for c in doc["anycastDecisions"].as_array().unwrap() {
        let blocks: Vec<Prefix> = strings(&c["allowBlocks"]).into_iter().map(p).collect();
        let written: Vec<Prefix> = strings(&c["allowPrefixes"]).into_iter().map(p).collect();
        assert_eq!(aggregate(&written), blocks, "{c}");
        // Round 7 W1: the allow blocks never lift the denial.
        let got = check_reserved_anycast(a(c["target"].as_str().unwrap()));
        match c["expected"].get("code") {
            Some(code) => assert_eq!(got.unwrap_err().code, code.as_str().unwrap(), "{c}"),
            None => got.unwrap_or_else(|e| panic!("{c}: {e}")),
        }
    }
    let resolutions = doc["resolutionAddresses"].as_array().unwrap();
    assert!(resolutions.len() > 15);
    for c in resolutions {
        let nat64: Vec<Prefix> = strings(&c["nat64Prefixes"]).into_iter().map(p).collect();
        let got = check_resolution_address(c["input"].as_str().unwrap(), &nat64);
        match c["expected"].get("address") {
            Some(want) => assert_eq!(got.unwrap().canonical_text(), want.as_str().unwrap(), "{c}"),
            None => {
                let e = got.unwrap_err();
                expect_refusal(Err::<(), _>(e.clone()), &c["expected"], &c.to_string());
                let cause = c["expected"]["cause"].as_str().unwrap();
                assert!(
                    e.detail.contains(&format!("({cause})")),
                    "{c}: {}",
                    e.detail
                );
            }
        }
    }
    let doc = vectors!("prefixes.json");
    for c in doc["contains"].as_array().unwrap() {
        let got =
            p(c["prefix"].as_str().unwrap()).contains_address(a(c["address"].as_str().unwrap()));
        assert_eq!(got, c["contains"].as_bool().unwrap(), "{c}");
    }
}

#[test]
fn r12_detail_texts_follow_the_role() {
    use PrefixRole::*;
    // Round 12 F12-11 (conformance L1): a lowering prefix around a listed
    // translator prefix gets its own text, never the allow block's.
    let nat64 = [p("2001:db8:5a:64::/96")];
    let detail = |t: &str, role: PrefixRole, listed: &[Prefix]| {
        let e = check_prefix_carrying(p(t), role, listed).unwrap_err();
        assert_eq!(e.code, codes::ADDRESS_EMBEDS_IPV4, "{t} {role:?}");
        e.detail
    };
    let d = detail("2001:db8:5a::/48", CriticalityBelowDefault, &nat64);
    assert!(
        d.contains("lowering cannot reach these addresses")
            && d.contains("out of a criticality entry below the default")
            && d.contains("write the blocks around the listed prefix")
            && !d.contains("out of an allow block"),
        "{d}"
    );
    let d = detail("2001:db8:5a:64::/112", CriticalityBelowDefault, &nat64);
    assert!(
        d.contains("lowering cannot reach these addresses")
            && d.contains("lower the IPv4 addresses")
            && !d.contains("a builder carves"),
        "{d}"
    );
    for t in ["2001:db8:5a:64::/96", "2001:db8:5a:64::/112"] {
        let e = check_written_block(p(t), CriticalityBelowDefault, &nat64).unwrap_err();
        assert_eq!(e.code, codes::ADDRESS_EMBEDS_IPV4);
        assert!(e.detail.contains("lowering cannot reach"), "{}", e.detail);
    }
    let pair = [p("2001:db8:5a:64::/96"), p("2001:db8:5a:64:0:1::/96")];
    let e =
        check_written_block(p("2001:db8:5a:64::/95"), CriticalityBelowDefault, &pair).unwrap_err();
    assert!(
        e.detail.contains("covered whole") && e.detail.contains("lowering cannot reach"),
        "{}",
        e.detail
    );
    check_written_block(p("2001:db8:5a::/48"), CriticalityBelowDefault, &nat64).unwrap();
    let d = detail("2001:db8:5a::/48", Allow, &nat64);
    assert!(d.contains("a builder carves the translator prefix"), "{d}");
    let d = detail("2001:db8:5a:64::/112", Allow, &nat64);
    assert!(
        d.contains("write the IPv4 addresses or prefixes instead"),
        "{d}"
    );
    for role in [Deny, CriticalityAtOrAboveDefault, EntryAddresses] {
        let d = detail("2001:db8:5a::/48", role, &nat64);
        assert!(d.contains("deny or raise the IPv4 addresses"), "{d}");
    }
    // Round 12 F12-11 (conformance L2): a block longer than /64 that holds
    // an ISATAP block names the /96 and the way out. The three pieces of
    // the hand-carved /48 that hold one, as a lowering entry, say the same.
    for (t, isatap, net64) in [
        (
            "2001:db8:5a:200::/80",
            "2001:db8:5a:200:0:5efe::/96",
            "2001:db8:5a:200::/64",
        ),
        (
            "2001:db8:5a:64:0:4000::/82",
            "2001:db8:5a:64:0:5efe::/96",
            "2001:db8:5a:64::/64",
        ),
        (
            "2001:db8:5a:64:100::/72",
            "2001:db8:5a:64:100:5efe::/96",
            "2001:db8:5a:64::/64",
        ),
    ] {
        for role in [Allow, CriticalityBelowDefault] {
            let d = detail(t, role, &[]);
            assert!(
                d.contains(&format!("holds the ISATAP block {isatap}"))
                    && d.contains(&format!("or the /64 that holds it ({net64})"))
                    && d.contains("write the blocks around it"),
                "{t} {role:?}: {d}"
            );
        }
    }
    // A block inside an ISATAP /96, or equal to it, is all ISATAP addresses:
    // the IPv4 form is the way out.
    for t in [
        "2001:db8:5a:200:0:5efe::/96",
        "2001:db8:5a:200:0:5efe:a14:0/112",
    ] {
        let d = detail(t, Allow, &[]);
        assert!(
            d.contains("write the IPv4 addresses or prefixes instead"),
            "{t}: {d}"
        );
    }
    // The deny rule's partial overlap keeps the generic text.
    let d = detail("2001:db8:5a:200:0:5efe:a14:0/112", Deny, &[]);
    assert!(
        d.contains("write the IPv4 addresses or prefixes instead"),
        "{d}"
    );
}

#[test]
fn r12_lowering_blocks_take_the_isatap_test_on_their_union() {
    // Round 12 F12-11 (conformance L1): the carve of a lowering /48 around
    // a listed /96 gives 48 blocks; three hold an ISATAP block, and pass on
    // the union, as the allow blocks do.
    let listed = [p("2001:db8:5a:64::/96")];
    let pieces = carve_translator_prefixes(p("2001:db8:5a::/48"), &listed)
        .unwrap()
        .pieces;
    assert_eq!(pieces.len(), 48);
    check_lowering_blocks(&pieces, &listed).unwrap();
    let isatap = [
        "2001:db8:5a:64:0:4000::/82",
        "2001:db8:5a:64:100::/72",
        "2001:db8:5a:64:200::/71",
    ];
    for t in isatap {
        assert!(pieces.contains(&p(t)), "{t}");
        // Alone, or without the listed prefix in the union, each is refused.
        let e = check_lowering_blocks(&[p(t)], &listed).unwrap_err();
        assert_eq!(
            (e.code, e.path.as_str()),
            (codes::ADDRESS_EMBEDS_IPV4, "/0")
        );
        assert!(e.detail.contains("holds the ISATAP block"), "{}", e.detail);
    }
    let e = check_lowering_blocks(&pieces, &[]).unwrap_err();
    assert_eq!(e.code, codes::ADDRESS_EMBEDS_IPV4);
    let i: usize = e.path[1..].parse().unwrap();
    assert!(
        isatap.contains(&pieces[i].canonical_text().as_str()),
        "{}",
        pieces[i]
    );
    // The other carrying ranges still refuse: a lowering block over a
    // listed prefix, or inside 6to4.
    assert_eq!(
        code_of(check_lowering_blocks(&[p("2001:db8:5a::/48")], &listed)),
        codes::ADDRESS_EMBEDS_IPV4
    );
    assert_eq!(
        code_of(check_lowering_blocks(&[p("2002:c000:201::/48")], &[])),
        codes::ADDRESS_EMBEDS_IPV4
    );
}

/// Round 19 F19-6: a service entry with several unknown members names the
/// byte-smallest, in every member order. With `std` the map keeps the
/// input's order; without it the map is a B-tree in byte order. Every order
/// of the four members is built here, which covers both: the input order
/// (`zz` before `aa`) and byte order.
#[test]
fn r19_6_unknown_service_member_by_byte_order() {
    let members: [(&str, Value); 4] = [
        ("protocol", json!("tcp")),
        ("ports", json!(["443"])),
        ("zz", json!(1)),
        ("aa", json!(1)),
    ];
    let mut orders = 0;
    for a in 0..4 {
        for b in 0..4 {
            for c in 0..4 {
                for d in 0..4 {
                    let order = [a, b, c, d];
                    if (0..4).any(|i| !order.contains(&i)) {
                        continue;
                    }
                    let mut entry = serde_json::Map::new();
                    for &i in &order {
                        entry.insert(members[i].0.to_string(), members[i].1.clone());
                    }
                    let list = Value::Array(vec![Value::Object(entry)]);
                    for got in [
                        build_services(&list).map(|_| ()),
                        validate_services(&list).map(|_| ()),
                    ] {
                        let e = got.unwrap_err();
                        assert_eq!(
                            (e.code, e.path.as_str()),
                            (codes::UNKNOWN_MEMBER, "/0/aa"),
                            "{list}"
                        );
                    }
                    orders += 1;
                }
            }
        }
    }
    assert_eq!(orders, 24);
    // The input as text, zz written first.
    let text = r#"[{"protocol": "tcp", "ports": ["443"], "zz": 1, "aa": 1}]"#;
    let list: Value = serde_json::from_str(text).unwrap();
    let e = build_services(&list).unwrap_err();
    assert_eq!(e.path, "/0/aa");
    // A name that sorts before "aa" by bytes, though not as text in every
    // locale: upper-case letters come before lower-case ones.
    let list = json!([{"protocol": "tcp", "ports": ["443"], "aa": 1, "Zz": 1}]);
    assert_eq!(build_services(&list).unwrap_err().path, "/0/Zz");
}
