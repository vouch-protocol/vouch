// A cargo-fuzz target for buildGrant (design record 3.4): any request must
// give a grant and a report, or a refusal, never a panic. A built grant must
// validate, rebuild to itself (the request said to be UTC), and its report
// must name only known rewrite kinds and notes, sorted. Seed corpus:
// fuzz/seed_corpus.py.
#![no_main]

use libfuzzer_sys::fuzz_target;
use serde_json::{json, Value};
use vouch_core::engagement::record::{self, codes};
use vouch_core::engagement::{names, time};

/// A code from the record's own list, the value rules' list or the time
/// rules' list.
fn known(code: &str) -> bool {
    codes::ALL.contains(&code)
        || names::codes::ALL.contains(&code)
        || time::REFUSAL_CODES.contains(&code)
}

fn sorted(list: &Value) -> bool {
    let keys: Vec<String> = list
        .as_array()
        .unwrap()
        .iter()
        .map(vouch_core::jcs::canonicalize_to_string)
        .collect();
    keys.windows(2).all(|w| w[0] <= w[1])
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    match record::build_grant_text(text) {
        Ok(b) => {
            let v = record::validate_grant(&b.grant).unwrap();
            assert_eq!(
                v.engagement_digest,
                vouch_core::revoked_list::content_digest(&b.grant).unwrap()
            );
            let report = b.report.to_json();
            for r in report["rewrites"].as_array().unwrap() {
                let kind = r["kind"].as_str().unwrap();
                assert!(codes::REWRITE_KINDS.contains(&kind), "{kind}");
            }
            for n in report["notes"].as_array().unwrap() {
                let code = n["code"].as_str().unwrap();
                assert!(codes::NOTE_CODES.contains(&code), "{code}");
            }
            for list in [
                "rewrites",
                "overlappingDeny",
                "overlappingCriticality",
                "localTimes",
                "builderFilled",
                "notes",
            ] {
                assert!(sorted(&report[list]), "{list} is not sorted");
            }
            let mut again = b.grant.clone();
            again["timesAreUtc"] = json!(true);
            match record::build_grant(&again) {
                Ok(b2) => assert_eq!(b2.grant, b.grant),
                // A canonical block the builder split may lie inside a deny
                // entry; given back as written, that is refused.
                Err(e) => assert_eq!(e.code, "allow_inside_deny", "{e}"),
            }
        }
        Err(e) => {
            assert!(known(e.code), "unknown code {e}");
            assert!(!e.detail.is_empty());
        }
    }
});
