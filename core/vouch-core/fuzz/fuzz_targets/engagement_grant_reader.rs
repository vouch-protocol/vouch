// A cargo-fuzz target for the engagement grant's reader (design record 3.1,
// 3.2, 3.4, 3.5 and 3.9): any text, read as a grant, must give a validated
// grant or a refusal, never a panic. What validates must also build to
// itself, its digest must be the content digest of its bytes, and it must
// validate again after a round trip through its JCS bytes. Every refusal
// carries a known code. Seed corpus: fuzz/seed_corpus.py.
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

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    match record::validate_grant_text(text) {
        Ok(v) => {
            // Round 11 F11-9: the reader skips one leading byte order mark.
            let grant: Value =
                serde_json::from_str(text.strip_prefix('\u{feff}').unwrap_or(text)).unwrap();
            let again = record::validate_grant(&grant).unwrap();
            assert_eq!(again.engagement_digest, v.engagement_digest);
            assert_eq!(
                v.engagement_digest,
                vouch_core::revoked_list::content_digest(&grant).unwrap()
            );
            let bytes = vouch_core::jcs::canonicalize(&grant);
            let read: Value = serde_json::from_slice(&bytes).unwrap();
            record::validate_grant(&read).unwrap();
            // A validated grant, said to be UTC, builds to itself, with the
            // data versions of this core (a grant may name older ones).
            let mut request = grant.clone();
            request["timesAreUtc"] = json!(true);
            match record::build_grant(&request) {
                Ok(b) => {
                    let mut unsigned = grant.clone();
                    unsigned.as_object_mut().unwrap().remove("proof");
                    unsigned["credentialSubject"]["engagement"]["dataVersions"] =
                        record::data_versions();
                    assert_eq!(b.grant, unsigned);
                }
                // The members only grantFromRoe writes are unknown_member in
                // a request (3.4).
                Err(e) if e.code == "unknown_member" => assert!(
                    ["roeDigest", "roeWaived", "fromExtras"]
                        .iter()
                        .any(|m| e.path
                            == format!("/credentialSubject/engagement/authorization/{m}")),
                    "{e}"
                ),
                // Only the builder-only checks may refuse what the
                // validator accepts: a split block inside a deny entry, a
                // third party's name, and (round 13 F13-9) none_in_scope
                // beside a deny entry an allow selector reaches.
                Err(e) => assert!(
                    [
                        "allow_inside_deny",
                        "third_party_unapproved",
                        "deny_category_mismatch"
                    ]
                    .contains(&e.code),
                    "{e}"
                ),
            }
        }
        Err(e) => {
            assert!(known(e.code), "unknown code {e}");
            assert!(!e.detail.is_empty());
        }
    }
});
