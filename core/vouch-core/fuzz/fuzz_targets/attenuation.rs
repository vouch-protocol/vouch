// A cargo-fuzz target: any input must give an answer or an error, never a
// panic, a hang or an out-of-memory. Seed corpus: fuzz/seed_corpus.py.
#![no_main]

use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    // The chain validation reads the text itself and never fails.
    let verdict = vouch_core::attenuation::validate_chain_json(text);
    assert!(
        serde_json::from_str::<Value>(&verdict).is_ok(),
        "the verdict is not JSON"
    );
    if let Ok(request) = serde_json::from_str::<Value>(text) {
        let _ = vouch_core::attenuation::rules_json(&request);
    }
});
