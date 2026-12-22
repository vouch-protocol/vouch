// A cargo-fuzz target for the engagement grant's Punycode (RFC 3492) and
// A-label rule (design record 3.3.1, rule 11): any input must give an answer
// or a refusal, never a panic, and decoding and encoding must round-trip.
// Seed corpus: fuzz/seed_corpus.py.
#![no_main]

use libfuzzer_sys::fuzz_target;
use vouch_core::engagement::names::{check_a_label, holds_separator, punycode};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    // The text as Punycode: whatever decodes encodes, and decodes again the
    // same.
    if let Some(decoded) = punycode::decode(text) {
        let encoded = punycode::encode(&decoded).expect("a decoded label encodes");
        assert_eq!(punycode::decode(&encoded), Some(decoded));
    }
    // The text as code points: every label encodes and decodes back.
    let chars: Vec<char> = text.chars().take(256).collect();
    if let Some(encoded) = punycode::encode(&chars) {
        assert_eq!(punycode::decode(&encoded).as_deref(), Some(&chars[..]));
        if chars.iter().any(|c| !c.is_ascii()) {
            let label = format!("xn--{encoded}");
            match check_a_label(&label, false) {
                Ok(back) => {
                    assert_eq!(back, chars);
                    assert!(!chars.iter().any(|c| holds_separator(*c)));
                }
                Err(_) => assert!(chars.iter().any(|c| holds_separator(*c))),
            }
        }
    }
    // The text as a label.
    let strict = check_a_label(text, false);
    let loose = check_a_label(text, true);
    if strict.is_ok() {
        assert_eq!(strict.ok(), loose.ok(), "ignoring case never refuses more");
    }
});
