// A cargo-fuzz target: any input must give an answer or an error, never a
// panic, a hang or an out-of-memory. Seed corpus: fuzz/seed_corpus.py.
#![no_main]

use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(request) = serde_json::from_str::<Value>(text) else {
        return;
    };
    let _ = vouch_core::issuance::issue_json(&request);
    let _ = vouch_core::issuance::delegation_links_json(&request);
    let _ = vouch_core::issuance::check_parent_grants_json(&request);
});
