//! The handshake trust-policy vector: a did:web or did:webvh peer is trusted
//! when its domain plus path is a trusted name, the same verdict as the Python
//! reference. A bare-domain entry never covers a path under it.

use serde_json::Value;
use vouch_core::robotics::TrustPolicy;

#[test]
fn trust_policy_matches_python() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/robotics/trust_policy_vector.json"
    );
    let doc: Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("vector")).expect("json");
    let cases = doc["cases"].as_array().expect("cases");
    assert!(cases.len() >= 15);
    for c in cases {
        let domains = c["trustedDomains"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d.as_str().unwrap().to_string());
        let policy = TrustPolicy::new(domains, false);
        let did = c["did"].as_str().unwrap();
        assert_eq!(
            policy.is_trusted(did),
            c["trusted"].as_bool().unwrap(),
            "{}",
            c["name"]
        );
    }
}
