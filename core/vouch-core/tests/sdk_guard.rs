//! The Rust SDK as a program uses it.
#![cfg(feature = "sdk")]

use vouch_core::sdk::{Guard, Policy, Rules};

/// A build whose core cannot read a policy makes no guard at all.
#[test]
fn a_core_without_the_rules_makes_no_guard() {
    let rules = Rules::new("crm").trusted_root("did:web:boss.example.com");
    assert!(rules.clone().allow("read", "customers/**").is_err());
    assert!(Guard::new(rules).is_err());
    assert!(Policy::from_json("{\"version\": 1}").is_err());
}
