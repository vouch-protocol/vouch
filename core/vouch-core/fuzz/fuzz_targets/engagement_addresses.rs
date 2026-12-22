// A cargo-fuzz target for the engagement grant's address rules (design
// record 3.3.3): any input must give an answer or a refusal, never a panic;
// the canonical text must read back, and the reader must agree with the
// standard library's strict one. Round 6: the canonical text is hex only;
// an address in resolutions is kept exactly when it is canonical and carries
// no IPv4 address; router anycast addresses are denied unless an allow /128
// names them. Seed corpus: fuzz/seed_corpus.py.
#![no_main]

use std::net::IpAddr;

use libfuzzer_sys::fuzz_target;
use vouch_core::engagement::addresses::{
    carrying_refusal, check_address, check_reserved_anycast, check_resolution_address,
    inet_aton_value, parse_address, parse_prefix, require_canonical_address, reserved_anycast,
    Address, Prefix, ReservedAnycast,
};
use vouch_core::engagement::names::codes;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    // "address\nnat64 prefix": the second line, when it reads, is listed.
    let (first, rest) = text.split_once('\n').unwrap_or((text, ""));
    let nat64: Vec<Prefix> = parse_prefix(rest)
        .into_iter()
        .filter(|p| !p.is_ipv4())
        .collect();
    let ours = parse_address(first);
    match (&ours, first.parse::<IpAddr>()) {
        (Ok(Address::V4(v)), Ok(IpAddr::V4(s))) => assert_eq!(*v, u32::from(s)),
        (Ok(Address::V6(v)), Ok(IpAddr::V6(s))) => assert_eq!(*v, u128::from(s)),
        (Ok(a), theirs) => panic!("we read {a:?}, the standard library {theirs:?}"),
        (Err(e), Ok(s)) => panic!("the standard library reads {s}, we refuse: {e}"),
        (Err(_), Err(_)) => {}
    }
    if let Ok(a) = ours {
        let canonical = a.canonical_text();
        assert_eq!(parse_address(&canonical), Ok(a));
        assert!(require_canonical_address(&canonical, a).is_ok());
        assert_eq!(
            check_address(first, &nat64).is_ok(),
            carrying_refusal(a, &nat64).is_none()
        );
        if let Address::V6(v) = a {
            assert!(!canonical.contains('.'), "RFC 5952 section 4 only");
            // Router anycast: the last 64 bits all zero, or in RFC 2526's
            // reserved range.
            let iid = v as u64;
            let want = match iid {
                0 => Some(ReservedAnycast::SubnetRouter),
                0xfdff_ffff_ffff_ff80..=0xfdff_ffff_ffff_ffff => Some(ReservedAnycast::Reserved {
                    id: (iid - 0xfdff_ffff_ffff_ff80) as u8,
                }),
                _ => None,
            };
            assert_eq!(reserved_anycast(a), want);
        } else {
            assert_eq!(reserved_anycast(a), None);
        }
        // Round 7 W1: never a target, whatever the grant allows.
        assert_eq!(
            check_reserved_anycast(a).is_ok(),
            reserved_anycast(a).is_none()
        );
    }
    // In resolutions: kept exactly when canonical and not carrying.
    match check_resolution_address(first, &nat64) {
        Ok(a) => {
            assert_eq!(a.canonical_text(), first);
            assert!(carrying_refusal(a, &nat64).is_none());
        }
        Err(e) => {
            assert_eq!(e.code, codes::RESOLUTIONS_INVALID);
            assert!(match parse_address(first) {
                Ok(a) => a.canonical_text() != first || carrying_refusal(a, &nat64).is_some(),
                Err(_) => true,
            });
        }
    }
    if ours.is_err() {
        if let Some(v) = inet_aton_value(first) {
            let e = ours.unwrap_err();
            assert_eq!(e.code, "address_ipv4_nonstandard");
            assert!(e.detail.contains(&std::net::Ipv4Addr::from(v).to_string()));
        }
    }
});
