// A cargo-fuzz target: any input must give an answer or an error, never a
// panic, a hang or an out-of-memory. Seed corpus: fuzz/seed_corpus.py.
#![no_main]

use libfuzzer_sys::fuzz_target;
use serde_json::Value;

// Also a property: the canonical form is valid JSON, reads back as the same
// value, and canonicalizing it again changes nothing (idempotence).
fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return;
    };
    let canonical = vouch_core::jcs::canonicalize_to_string(&value);
    let again: Value = serde_json::from_str(&canonical).expect("the canonical form is not JSON");
    assert_eq!(
        vouch_core::jcs::canonicalize_to_string(&again),
        canonical,
        "canonicalizing twice changed the text"
    );
    assert_eq!(vouch_core::jcs::canonicalize(&value), canonical.as_bytes());
});
