// A cargo-fuzz target: any input must give an answer or an error, never a
// panic, a hang or an out-of-memory. Seed corpus: fuzz/seed_corpus.py.
#![no_main]

use libfuzzer_sys::fuzz_target;

const NOW: &str = "2026-05-01T12:00:00Z";
// The Ed25519 public key of the seed [1; 32], the key the vector robots use.
fn key() -> Vec<u8> {
    vouch_core::keys::Ed25519KeyPair::from_seed_slice(&[1u8; 32])
        .expect("a fixed seed")
        .public_key()
        .to_vec()
}

// Each check runs under the post-quantum default (`None`) and under the
// opt-out, and once with the input itself as the post-quantum rule.
const OPT_OUT: &str = r#"{"requirePostQuantum": false}"#;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let k = key();
    for rule in [None, Some(OPT_OUT), Some(text)] {
        let _ = vouch_core::robotics_json::verify_robot_identity(text, &k, None, None, NOW, rule);
        let _ = vouch_core::robotics_json::verify_passport(text, &k, NOW, None, rule);
        let _ = vouch_core::robotics_json::verify_robot_heartbeat(text, &k, None, NOW, rule);
        let _ = vouch_core::robotics_json::verify_lease_chain(text, NOW, rule);
        let _ = vouch_core::robotics_json::verify_custody_chain(text, NOW, rule);
    }
    for require_post_quantum in [true, false] {
        let _ = vouch_core::robotics_json::verify_robot_credential(
            text,
            &k,
            None,
            None,
            NOW,
            require_post_quantum,
        );
    }
    let _ = vouch_core::robotics_json::verify_robot_identity_chain(text, NOW);
});
