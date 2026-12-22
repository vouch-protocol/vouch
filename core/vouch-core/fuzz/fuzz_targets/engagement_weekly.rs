// A cargo-fuzz target for the engagement grant's weekly hours. Any JSON must
// give an answer or a refusal, never a panic or a hang, and the canonical
// form must read back to itself. Seed corpus: fuzz/seed_corpus.py.
#![no_main]

use libfuzzer_sys::fuzz_target;
use serde_json::Value;
use vouch_core::engagement::time as t;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return;
    };
    match t::parse_weekly_input(&value, "/w") {
        Ok(read) => match read.weekly {
            None => assert!(read.changed),
            Some(w) => {
                let json = w.to_json();
                let again = t::parse_weekly_input(&json, "/w").unwrap();
                assert!(!again.changed);
                assert_eq!(again.weekly.as_ref(), Some(&w));
                assert_eq!(t::parse_weekly(&json, "/w").unwrap(), w);
                assert!(w.minutes() > 0 && w.minutes() < t::MINUTES_PER_WEEK);
                assert!(w.is_subset_of(Some(&w)) && w.is_subset_of(None));
                let first = data.len() as u32 * 7919;
                let _ = w.contains_run(first, u64::from(first % 20_000));
            }
        },
        Err(e) => assert!(t::REFUSAL_CODES.contains(&e.code)),
    }
    if let Ok(w) = t::parse_weekly(&value, "/w") {
        assert_eq!(w.to_json(), value);
    }
});
