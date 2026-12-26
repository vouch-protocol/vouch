//! `credential.maxGrantLifetime`: the shared cases in
//! `test-vectors/grant-lifetime/cases.json`, which Python, TypeScript and Go
//! run too. Each names the first grant that breaks the limit, or none.

#![cfg(feature = "std")]

use serde_json::Value;
use std::path::PathBuf;

use vouch_core::policy::grant_too_long;

/// A limit as a policy file writes it, such as "7d", in seconds.
fn seconds(limit: &str) -> u64 {
    let (number, unit) = limit.split_at(limit.len() - 1);
    let number: u64 = number.parse().expect("a limit is a number and a unit");
    number
        * match unit {
            "s" => 1,
            "m" => 60,
            "h" => 3600,
            "d" => 86_400,
            other => panic!("unit {other}"),
        }
}

#[test]
fn every_case_names_the_same_grant() {
    let file = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/grant-lifetime/cases.json");
    let text = std::fs::read_to_string(&file).expect("the grant lifetime vectors are there");
    let vectors: Value = serde_json::from_str(&text).unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    assert!(cases.len() >= 18);
    for case in cases {
        let limit = case["limit"].as_str().map(seconds);
        let windows: Vec<(Option<&str>, Option<&str>)> = case["windows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|pair| (pair[0].as_str(), pair[1].as_str()))
            .collect();
        let want = case["expect"].as_u64().map(|at| at as usize);
        assert_eq!(grant_too_long(&windows, limit), want, "{}", case["name"]);
    }
}
