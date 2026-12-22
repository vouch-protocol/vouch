// A cargo-fuzz target for the engagement grant's services rules (design
// record 3.3.7 and 3.3.8): any input must give an answer or a refusal, never
// a panic, and the canonical form must be a fixed point the validator
// accepts. Seed corpus: fuzz/seed_corpus.py.
#![no_main]

use libfuzzer_sys::fuzz_target;
use serde_json::Value;
use vouch_core::engagement::addresses::services::{build_services, validate_services};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return;
    };
    match build_services(&value) {
        Ok(built) => {
            let canonical = built.services.to_json();
            let again = build_services(&canonical).expect("the canonical form builds");
            assert!(!again.changed);
            assert_eq!(again.services, built.services);
            assert_eq!(
                validate_services(&canonical).ok(),
                Some(built.services.clone())
            );
            assert_eq!(validate_services(&value).is_ok(), !built.changed);
        }
        Err(e) => {
            assert_eq!(validate_services(&value).map_err(|v| v.code), Err(e.code));
        }
    }
});
