// A cargo-fuzz target for the engagement grant's time text: grant times,
// target times, offsets, validity and zoned bounds. Any input must give an
// answer or a refusal with a short detail, never a panic. Seed corpus:
// fuzz/seed_corpus.py.
#![no_main]

use libfuzzer_sys::fuzz_target;
use vouch_core::engagement::time as t;

const NS: i128 = 1_000_000_000;

fn short(e: &t::TimeError) {
    assert!(e.detail.len() < 1024, "detail too long: {}", e.detail.len());
    assert!(
        t::REFUSAL_CODES.contains(&e.code),
        "unknown code {}",
        e.code
    );
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    // Properties: a grant time converts to the canonical form, which reads
    // back to the same instant and is written the same way again.
    match t::parse_grant_time_input(text, "/t") {
        Ok(g) => {
            let canonical = t::format_grant_time(g.seconds);
            assert_eq!(t::parse_grant_time(&canonical, "/t").unwrap(), g.seconds);
            assert_eq!(g.canonical, canonical == text);
            assert_eq!(
                t::parse_target_time(text, "/t").unwrap(),
                i128::from(g.seconds) * NS
            );
        }
        Err(e) => short(&e),
    }
    match t::parse_grant_time(text, "/t") {
        Ok(s) => assert_eq!(t::format_grant_time(s), text),
        Err(e) => short(&e),
    }
    if let Err(e) = t::parse_target_time(text, "/t") {
        short(&e);
    }
    match t::parse_offset(text, "/o") {
        Ok(o) => assert_eq!(t::format_offset(o), text),
        Err(e) => short(&e),
    }
    if let Some((a, b)) = text.split_once('|') {
        if let Ok((from, until)) = t::parse_validity_input(a, b, "/validFrom", "/validUntil") {
            assert!(from.seconds < until.seconds);
        }
    }
    for name in [
        "UTC",
        "America/New_York",
        "Australia/Lord_Howe",
        "Pacific/Chatham",
    ] {
        let zone = t::parse_zone(name, "/z", None).unwrap();
        for utc in [false, true] {
            match t::parse_zoned_bound_input(text, &zone, utc, "/s") {
                Ok(b) => {
                    let canonical = t::format_grant_time(b.seconds);
                    assert_eq!(
                        t::parse_zoned_bound(&canonical, &zone, "/s").unwrap(),
                        b.seconds
                    );
                }
                Err(e) => short(&e),
            }
        }
        if let Err(e) = t::parse_zoned_bound(text, &zone, "/s") {
            short(&e);
        }
        let _ = zone.local_time_hint(text);
    }
});
