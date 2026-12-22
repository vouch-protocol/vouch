// A cargo-fuzz target for a grant's recorded offset schedule
// (`window.offsets`): read it, then check it against the zone data. Any
// JSON must give an answer or a refusal, never a panic. Seed corpus:
// fuzz/seed_corpus.py.
#![no_main]

use libfuzzer_sys::fuzz_target;
use serde_json::Value;
use vouch_core::engagement::time as t;

const ZONES: [&str; 6] = [
    "America/New_York",
    "Europe/London",
    "Australia/Lord_Howe",
    "America/Vancouver",
    "America/Havana",
    "Asia/Kolkata",
];

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return;
    };
    let schedule = match t::parse_schedule(&value, "/o") {
        Ok(s) => s,
        Err(e) => {
            assert!(t::REFUSAL_CODES.contains(&e.code));
            return;
        }
    };
    // Sorted, no two neighbours alike, and the JSON form reads back.
    assert!(schedule
        .entries
        .windows(2)
        .all(|w| w[0].from < w[1].from && w[0].offset != w[1].offset));
    assert_eq!(
        t::parse_schedule(&schedule.to_json(), "/o").unwrap(),
        schedule
    );
    let start = schedule.entries[0].from;
    let end = schedule
        .entries
        .last()
        .unwrap()
        .from
        .saturating_add(7 * 86_400);
    let zone = t::parse_zone(ZONES[data.len() % ZONES.len()], "/z", None).unwrap();
    for release in [None, Some("2025b"), Some("2026f"), Some("2027a")] {
        match t::check_schedule(&schedule, &zone, start, end, release, "/o") {
            Ok(()) => assert_eq!(zone.schedule(start, end, "/o").unwrap(), schedule),
            Err(e) => assert!(t::REFUSAL_CODES.contains(&e.code)),
        }
    }
    // Reading through the schedule never panics, at any instant.
    let _ = schedule.offset_at_ns(i128::MIN);
    let _ = schedule.offset_at_ns(i128::MAX);
    let _ = schedule.offset_at_ns(i128::from(start) * 1_000_000_000);
});
