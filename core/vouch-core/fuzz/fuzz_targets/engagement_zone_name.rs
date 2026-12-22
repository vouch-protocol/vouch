// A cargo-fuzz target for the engagement grant's time zone names, as a
// builder and as a validator reads them. Any input must give an answer or a
// refusal, never a panic. Seed corpus: fuzz/seed_corpus.py.
#![no_main]

use libfuzzer_sys::fuzz_target;
use vouch_core::engagement::time as t;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    match t::parse_zone_input(text, "/z") {
        Ok(z) => {
            // The name a grant writes is accepted as it is, and only a
            // changed name is reported as renamed.
            let name = z.zone.name();
            assert!(t::accepted_zone_names().contains(&name));
            assert_eq!(z.renamed, name != text);
            assert_eq!(t::parse_zone(name, "/z", None).unwrap().name(), name);
            // Every accepted zone reads its 2026 and 2027 data.
            let start = 1_767_225_600; // 2026-01-01T00:00:00Z
            let s = z
                .zone
                .schedule(start, start + 2 * 365 * 86_400, "/o")
                .unwrap();
            assert_eq!(s.entries.is_empty(), z.zone.is_utc());
            assert!(s.entries.first().map_or(true, |e| e.from == start));
            assert!(z.zone.local_reading(start).is_some());
        }
        Err(e) => {
            assert!(e.detail.len() < 1024);
            assert!(t::REFUSAL_CODES.contains(&e.code));
        }
    }
    for release in [None, Some("2025b"), Some("2026f"), Some("2027a")] {
        match t::parse_zone(text, "/z", release) {
            Ok(z) => assert_eq!(z.name(), text),
            Err(e) => assert!(e.detail.len() < 1024),
        }
    }
    let _ = t::parse_zone_release(text, "/d");
});
