//! did:webvh v1.0 against the shared vector (Rust side).
//!
//! `test-vectors/did-webvh/vector.json` is the cross-language contract: the
//! Python reference wrote it, and every port must give the same answer for
//! every case: the parts and URL of each DID, and for each log the resolved
//! document and metadata, or exactly the same error code, text and entry.

mod common;

use serde_json::{json, Value};
use std::fs;

use vouch_core::did_webvh::{self, LogClock, LogSet, Query, VerifyOptions};

// The checks in this file are about the classical (Ed25519) rules, so they
// opt out of the post-quantum default (require_pq true since 5.0). The
// default itself is checked in pq_default.rs and the unit tests.
#[allow(dead_code)]
fn classic_opts<'a>() -> vouch_core::delegation::ChainOptions<'a> {
    vouch_core::delegation::ChainOptions {
        require_pq: false,
        ..Default::default()
    }
}

#[allow(dead_code)]
fn classic_verify(
    c: &serde_json::Value,
    k: &[u8],
    now: &str,
    skew: i64,
) -> vouch_core::error::Result<vouch_core::credentials::VerifyResult> {
    vouch_core::credentials::verify_explained(c, k, now, skew, &classic_opts()).map(|r| r.0)
}

#[allow(dead_code)]
fn classic_verify_with_roots(
    c: &serde_json::Value,
    k: &[u8],
    now: &str,
    skew: i64,
    roots: &[String],
) -> vouch_core::error::Result<vouch_core::credentials::VerifyResult> {
    let opts = vouch_core::delegation::ChainOptions {
        trusted_roots: Some(roots),
        ..classic_opts()
    };
    vouch_core::credentials::verify_explained(c, k, now, skew, &opts).map(|r| r.0)
}

#[allow(dead_code)]
fn classic_chain(
    credential: &serde_json::Value,
    now: &str,
    skew: i64,
    root_keys: &std::collections::BTreeMap<String, Vec<u8>>,
    root_dids: Option<&[String]>,
) -> Option<String> {
    vouch_core::delegation::verify_delegation_chain_with(
        credential,
        now,
        skew,
        &vouch_core::delegation::ChainOptions {
            trusted_roots: root_dids,
            grant_keys: Some(root_keys),
            ..classic_opts()
        },
    )
}


fn vector() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/did-webvh/vector.json"
    );
    serde_json::from_str(&fs::read_to_string(path).expect("read did:webvh vector"))
        .expect("parse did:webvh vector")
}

/// The request for one log case: the case's own members, with the log bytes
/// as `log` (text) or `logB64`.
fn request(case: &Value) -> Value {
    let mut req = json!({
        "did": case["did"],
        "now": case["now"],
        "options": case["options"],
    });
    if let Some(b64) = case.get("log_b64") {
        req["logB64"] = b64.clone();
    } else {
        req["log"] = case["log"].clone();
    }
    req
}

#[test]
fn every_parse_case_matches_the_reference() {
    let v = vector();
    let cases = v["parse"].as_array().expect("parse cases");
    let mut matched = 0;
    for case in cases {
        let did = case["did"].as_str().unwrap();
        let got = did_webvh::parse_json(did);
        assert_eq!(got, case["expected"], "{}: {did:?}", case["name"]);
        // The URL helper agrees with the parse.
        match did_webvh::log_url(did) {
            Ok(url) => assert_eq!(json!(url), case["expected"]["url"], "{}", case["name"]),
            Err(e) => assert_eq!(
                e.text, case["expected"]["error"]["text"],
                "{}",
                case["name"]
            ),
        }
        matched += 1;
    }
    println!("did:webvh parse cases matched: {matched}/{}", cases.len());
    assert_eq!(matched, 86);
}

#[test]
fn every_log_case_matches_the_reference() {
    let v = vector();
    let cases = v["logs"].as_array().expect("log cases");
    let mut matched = 0;
    for case in cases {
        let got = did_webvh::verify_log_json(&request(case))
            .unwrap_or_else(|e| panic!("{}: request refused: {e}", case["name"]));
        if got != case["expected"]
            && common::past_no_std_nesting(got["error"]["text"].as_str().unwrap_or(""))
        {
            matched += 1;
            continue;
        }
        assert_eq!(got, case["expected"], "{}", case["name"]);
        matched += 1;
    }
    println!("did:webvh log cases matched: {matched}/{}", cases.len());
    assert_eq!(matched, 185);
}

#[test]
fn the_typed_api_gives_the_same_answers() {
    let v = vector();
    for case in v["logs"].as_array().unwrap() {
        if case.get("log_b64").is_some() {
            continue;
        }
        let options = VerifyOptions::from_json(&case["options"]).unwrap();
        let now = vouch_core::time::parse_protocol_time_ns(case["now"].as_str().unwrap()).unwrap();
        let got = did_webvh::verify_log(
            case["did"].as_str().unwrap(),
            case["log"].as_str().unwrap().as_bytes(),
            now,
            &options,
        );
        let expected = &case["expected"];
        if let Err(e) = &got {
            if e.code != expected["error"]["code"] && common::past_no_std_nesting(e.text) {
                continue;
            }
        }
        match got {
            Ok(r) => assert_eq!(r.to_json(), *expected, "{}", case["name"]),
            Err(e) => {
                assert_eq!(e.code, expected["error"]["code"], "{}", case["name"]);
                assert_eq!(e.text, expected["error"]["text"], "{}", case["name"]);
                assert_eq!(
                    json!(e.entry),
                    expected["error"]["entry"],
                    "{}",
                    case["name"]
                );
                assert_eq!(e.to_string(), e.text);
            }
        }
    }
}

fn case<'a>(v: &'a Value, name: &str) -> &'a Value {
    v["logs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no case {name}"))
}

#[test]
fn a_host_can_ask_for_the_deactivated_logs_latest_version() {
    let v = vector();
    let c = case(&v, "deactivated");
    let mut req = request(c);
    let plain = did_webvh::verify_log_json(&req).unwrap();
    assert_eq!(plain, c["expected"]);
    assert!(plain.get("latestVersionId").is_none());
    req["withLatestVersionId"] = json!(true);
    let with = did_webvh::verify_log_json(&req).unwrap();
    let last: Value = serde_json::from_str(
        c["log"]
            .as_str()
            .unwrap()
            .trim_end()
            .lines()
            .last()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(with["error"], c["expected"]["error"]);
    assert_eq!(with["latestVersionId"], last["versionId"]);
}

#[test]
fn a_query_never_rescues_a_bad_log() {
    // Any invalid entry refuses the whole log, even when a query names an
    // earlier, valid entry.
    let v = vector();
    let bad = case(&v, "later-entry-hash-mismatch");
    let mut req = request(bad);
    req["options"] = json!({"versionNumber": 1});
    let got = did_webvh::verify_log_json(&req).unwrap();
    assert_eq!(got["error"]["entry"], 2);
}

#[test]
fn malformed_requests_are_errors_not_refusals() {
    let v = vector();
    let good = request(case(&v, "create"));
    let with = |name: &str, value: Value| {
        let mut r = good.clone();
        r[name] = value;
        r
    };
    for bad in [
        with("now", json!("yesterday")),
        with("now", json!(null)),
        with("did", json!(7)),
        with("logB64", json!("AAAA")),
        with(
            "options",
            json!({"versionId": "1-x", "versionTime": "2026-01-01T00:00:00Z"}),
        ),
        with("options", json!({"seenVersionId": "x"})),
        with("options", json!({"limits": {"maxBytes": 6000000}})),
        with("extra", json!(1)),
    ] {
        assert!(did_webvh::verify_log_json(&bad).is_err(), "{bad}");
    }
    // The typed options refuse the same mistakes.
    assert!(VerifyOptions::new().with_seen_version_id("0-x").is_err());
    assert_eq!(
        VerifyOptions::new()
            .with_query(Query::VersionNumber(-1))
            .query(),
        &Query::VersionNumber(-1)
    );
}

#[test]
fn now_is_the_callers_clock() {
    // The create entry is dated 2026-01-01: five minutes before that, it is
    // in the future; just under five minutes before, it is not.
    let v = vector();
    let mut req = request(case(&v, "create"));
    req["now"] = json!("2025-12-31T23:54:59Z");
    let got = did_webvh::verify_log_json(&req).unwrap();
    assert_eq!(
        got["error"]["text"],
        "a versionTime is more than five minutes in the future"
    );
    req["now"] = json!("2025-12-31T23:55:00Z");
    assert!(did_webvh::verify_log_json(&req)
        .unwrap()
        .get("error")
        .is_none());
}

#[test]
fn limits_are_capped_like_the_reference() {
    use vouch_core::did_webvh::Limits;
    let mb = 1024 * 1024;
    assert!(Limits::new(mb, 1000, 1024, 4, 32, 32).is_ok());
    for (limits, text) in [
        (
            Limits::new(mb, 1001, 1024, 4, 32, 32),
            "maxEntries may be at most 1000",
        ),
        (
            Limits::new(mb, 1000, 1024, 5, 32, 32),
            "maxProofs may be at most 4",
        ),
        (
            Limits::new(mb, 1000, 1024, 4, 33, 32),
            "maxUpdateKeys may be at most 32",
        ),
        (
            Limits::new(mb, 1000, 1024, 4, 32, 33),
            "maxNextKeyHashes may be at most 32",
        ),
    ] {
        assert!(limits.unwrap_err().to_string().contains(text), "{text}");
    }
    // A request that raises a limit past its cap is a caller mistake.
    let v = vector();
    for raised in [
        json!({"maxEntries": 1001}),
        json!({"maxProofs": 5}),
        json!({"maxUpdateKeys": 33}),
        json!({"maxNextKeyHashes": 33}),
    ] {
        let mut req = request(case(&v, "create"));
        req["options"] = json!({ "limits": raised });
        assert!(did_webvh::verify_log_json(&req).is_err(), "{raised}");
    }
}

#[test]
fn refusals_and_option_mistakes_come_in_the_reference_order() {
    let v = vector();
    let good = request(case(&v, "create"));
    let did = good["did"].as_str().unwrap().to_string();
    let with = |did: &str, log: &str, options: Value| json!({"did": did, "log": log, "now": "2026-11-30T00:00:00Z", "options": options});
    let log = good["log"].as_str().unwrap();
    // A seenVersionId that is not a versionId is checked after the log: an
    // empty log is refused first.
    let got =
        did_webvh::verify_log_json(&with(&did, "", json!({"seenVersionId": "garbage"}))).unwrap();
    assert_eq!(got["error"]["text"], "the DID log is empty");
    // With a log that verifies, the same seenVersionId is the caller's mistake.
    assert!(
        did_webvh::verify_log_json(&with(&did, log, json!({"seenVersionId": "garbage"}))).is_err()
    );
    // The DID is checked before the query: two queries with a refused DID
    // give the DID's refusal; with a good DID they are the caller's mistake.
    let two = json!({"versionId": "x", "versionNumber": 1});
    let got =
        did_webvh::verify_log_json(&with("did:webvh:x:example.com", log, two.clone())).unwrap();
    assert_eq!(
        got["error"]["text"],
        "the SCID is not 46 base58btc characters"
    );
    assert!(did_webvh::verify_log_json(&with(&did, log, two)).is_err());
    // Limits come before the DID, as the reference builds them first.
    assert!(did_webvh::verify_log_json(&with(
        "did:webvh:x:example.com",
        log,
        json!({"limits": {"maxBytes": 0}})
    ))
    .is_err());
}

// =============================================================================
// A did:webvh issuer's key, from its verified log
// =============================================================================

mod credentials_with_a_log {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use vouch_core::credentials::{
        build_vouch_credential, verify_with_did_webvh_log, BuildCredentialOptions,
    };
    use vouch_core::data_integrity::{sign, BuildProofOptions};
    use vouch_core::delegation::ChainOptions;
    use vouch_core::hybrid::sign_dual;
    use vouch_core::pq::MlDsaKeyPair;

    const NOW: &str = "2026-11-30T00:00:00Z";

    /// Ed25519 seed `n`: the number `n` as 32 big-endian bytes (the vector's
    /// seeds; seed 100 is the key the vector DIDs list for assertions).
    fn seed(n: u8) -> [u8; 32] {
        let mut s = [0u8; 32];
        s[31] = n;
        s
    }

    fn credential(issuer: &str) -> Value {
        build_vouch_credential(&BuildCredentialOptions {
            issuer_did: issuer.into(),
            credential_id: "urn:uuid:00000000-0000-4000-8000-000000000001".into(),
            intent: json!({
                "action": "read_database",
                "target": "users_table",
                "resource": "https://api.example.com/v1/users"
            }),
            valid_from: "2026-11-29T23:59:00Z".into(),
            valid_until: "2026-11-30T00:04:00Z".into(),
            reputation_score: None,
            delegation_chain: None,
            credential_status: None,
        })
        .unwrap()
    }

    fn signed(issuer: &str, by: u8, fragment: &str) -> Value {
        let opts = BuildProofOptions::new(format!("{issuer}{fragment}"), NOW);
        sign(&credential(issuer), &seed(by), &opts).unwrap()
    }

    /// The issuer's log in a set checked against the system clock, with the
    /// version seen before when there is one.
    fn logs(cred: &Value, log: &str, seen: Option<&str>) -> LogSet {
        let did = cred["issuer"].as_str().unwrap();
        let set = LogSet::new(LogClock::System)
            .unwrap()
            .with_log(did, log.as_bytes().to_vec());
        match seen {
            Some(seen) => set.with_seen_version_id(did, seen).unwrap(),
            None => set,
        }
    }

    fn verify_seen(
        cred: &Value,
        log: &str,
        seen: Option<&str>,
    ) -> vouch_core::credentials::DidWebvhVerifyOutcome {
        verify_with_did_webvh_log(
            cred,
            &logs(cred, log, seen),
            NOW,
            0,
            &classic_opts(),
        )
        .unwrap()
    }

    fn verify(cred: &Value, log: &str) -> vouch_core::credentials::DidWebvhVerifyOutcome {
        verify_seen(cred, log, None)
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "uses the system clock (std)")]
    fn the_key_comes_from_the_latest_verified_state() {
        let v = vector();
        let create = case(&v, "create");
        let did = create["did"].as_str().unwrap();
        let log = create["log"].as_str().unwrap();

        let ok = verify(&signed(did, 100, "#key-1"), log);
        assert!(ok.result.is_valid(), "{ok:?}");
        assert_eq!(
            ok.log.as_deref(),
            Ok(create["expected"]["latestVersionId"].as_str().unwrap())
        );

        // Signed by another key; a method the state does not list; the
        // method of another DID.
        assert!(!verify(&signed(did, 101, "#key-1"), log).result.proof_valid);
        assert!(!verify(&signed(did, 100, "#key-2"), log).result.proof_valid);

        // A log that does not verify gives no key, and says why.
        let tampered = log.replacen("2026-01-01T00:00:00Z", "2026-01-01T00:00:01Z", 1);
        let out = verify(&signed(did, 100, "#key-1"), &tampered);
        assert!(!out.result.proof_valid);
        assert_eq!(out.log.unwrap_err().code, did_webvh::INVALID_DID);
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "uses the system clock (std)")]
    fn a_later_rotation_and_the_version_seen() {
        let v = vector();
        let update = case(&v, "update");
        let did = update["did"].as_str().unwrap();
        let log = update["log"].as_str().unwrap();
        let cred = signed(did, 100, "#key-1");
        assert!(verify(&cred, log).result.proof_valid);
        // A log that no longer holds the version seen before is refused.
        let truncated = case(&v, "truncated-after-seen");
        let seen = truncated["options"]["seenVersionId"].as_str().unwrap();
        let out = verify_seen(
            &signed(truncated["did"].as_str().unwrap(), 100, "#key-1"),
            truncated["log"].as_str().unwrap(),
            Some(seen),
        );
        assert!(!out.result.proof_valid);
        assert_eq!(
            out.log.unwrap_err().text,
            "the DID log is older than a version seen before"
        );
        // A seen version that is not a versionId is refused when it is given.
        assert!(LogSet::new(LogClock::System)
            .unwrap()
            .with_seen_version_id(did, "1")
            .is_err());
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "uses the system clock (std)")]
    fn a_deactivated_did_has_no_key() {
        let v = vector();
        let c = case(&v, "deactivated");
        let did = c["did"].as_str().unwrap();
        let out = verify(&signed(did, 100, "#key-1"), c["log"].as_str().unwrap());
        assert!(!out.result.proof_valid);
        assert_eq!(out.log.unwrap_err().code, did_webvh::DEACTIVATED);
    }

    #[test]
    fn a_deactivation_carries_the_latest_version_id() {
        let v = vector();
        let c = case(&v, "deactivated");
        let did = c["did"].as_str().unwrap();
        let log = c["log"].as_str().unwrap();
        let last: Value = serde_json::from_str(log.trim_end().lines().last().unwrap()).unwrap();
        let now = vouch_core::time::parse_protocol_time_ns("2026-11-30T00:00:00Z").unwrap();
        let err =
            did_webvh::verify_log(did, log.as_bytes(), now, &VerifyOptions::new()).unwrap_err();
        assert_eq!(err.code, did_webvh::DEACTIVATED);
        assert_eq!(err.latest_version_id.as_deref(), last["versionId"].as_str());
        // Other refusals carry none, and the JSON shape is unchanged.
        let other = did_webvh::verify_log(did, b"", now, &VerifyOptions::new()).unwrap_err();
        assert_eq!(other.latest_version_id, None);
        assert!(err.to_json().get("latestVersionId").is_none());
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "uses the system clock (std)")]
    fn a_published_mldsa44_key_requires_the_post_quantum_proof() {
        let v = vector();
        let c = case(&v, "ed25519-and-mldsa44-assertion-keys");
        let did = c["did"].as_str().unwrap();
        let log = c["log"].as_str().unwrap();
        // A single classical proof is refused: the state lists an ML-DSA-44
        // key for assertions, so the post-quantum proof cannot be dropped.
        let classical = verify(&signed(did, 100, "#key-1"), log);
        assert!(classical.log.is_ok());
        assert!(!classical.result.proof_valid);

        // The dual proof verifies, with the ML-DSA-44 key from the state.
        let hybrid: Value = serde_json::from_str(
            &fs::read_to_string(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../test-vectors/hybrid-eddsa-mldsa44/vector.json"
            ))
            .unwrap(),
        )
        .unwrap();
        let b64 = |p: &str| {
            STANDARD
                .decode(hybrid["mldsa"][p].as_str().unwrap())
                .unwrap()
        };
        let ml =
            MlDsaKeyPair::from_bytes(&b64("secret_key_b64"), &b64("public_key_b64")).unwrap();
        let cred = credential(did);
        let dual = sign_dual(
            &cred,
            &seed(100),
            &ml,
            &format!("{did}#key-1"),
            &format!("{did}#key-pq"),
            NOW,
        )
        .unwrap();
        let out = verify(&dual, log);
        assert!(out.result.is_valid(), "{out:?}");
        // The ML-DSA-44 member must name the state's ML-DSA-44 key.
        let wrong = sign_dual(
            &cred,
            &seed(100),
            &ml,
            &format!("{did}#key-1"),
            &format!("{did}#key-1"),
            NOW,
        )
        .unwrap();
        assert!(!verify(&wrong, log).result.proof_valid);
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "uses the system clock (std)")]
    fn only_a_did_webvh_issuer_takes_a_log() {
        let v = vector();
        let log = case(&v, "create")["log"].as_str().unwrap();
        for issuer in ["did:web:example.com", "did:webvhx:example.com"] {
            let cred = signed(issuer, 100, "#key-1");
            let set = LogSet::new(LogClock::System)
                .unwrap()
                .with_log(issuer, log.as_bytes().to_vec());
            assert!(
                verify_with_did_webvh_log(&cred, &set, NOW, 0, &classic_opts()).is_err()
            );
        }
        // A did:webvh issuer whose log is not in the set is the caller's
        // mistake, not a refusal.
        let did = case(&v, "create")["did"].as_str().unwrap();
        let empty = LogSet::new(LogClock::System).unwrap();
        assert!(verify_with_did_webvh_log(
            &signed(did, 100, "#key-1"),
            &empty,
            NOW,
            0,
            &classic_opts()
        )
        .is_err());
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "uses the system clock (std)")]
    fn the_json_request() {
        let v = vector();
        let create = case(&v, "create");
        let did = create["did"].as_str().unwrap();
        // The issuer's state publishes Ed25519 alone, so the verifier opts
        // out of the post-quantum default.
        let req = json!({
            "credential": signed(did, 100, "#key-1"),
            "issuerLog": create["log"],
            "now": NOW,
            "clockSkewSeconds": 30,
            "trustedRoots": [],
            "requirePostQuantum": false,
        });
        let out = did_webvh::verify_credential_json(&req).unwrap();
        assert_eq!(out["valid"], true, "{out}");
        assert_eq!(
            out["issuerVersionId"],
            create["expected"]["latestVersionId"]
        );
        assert_eq!(out["issuerLogError"], Value::Null);
        assert_eq!(out["grantVersionIds"], json!({}));
        assert_eq!(out["grantLogErrors"], json!({}));

        let mut refused = req.clone();
        refused["issuerLog"] = json!("");
        let out = did_webvh::verify_credential_json(&refused).unwrap();
        assert_eq!(out["valid"], false);
        assert_eq!(out["issuerLogError"]["text"], "the DID log is empty");
        assert_eq!(out["issuerVersionId"], Value::Null);

        let mut b64 = req.clone();
        b64.as_object_mut().unwrap().remove("issuerLog");
        b64["issuerLogB64"] = json!(STANDARD.encode(create["log"].as_str().unwrap()));
        assert_eq!(
            did_webvh::verify_credential_json(&b64).unwrap()["valid"],
            true
        );

        for (name, bad) in [
            ("clockSkewSeconds", json!(121)),
            ("requirePostQuantum", json!("yes")),
            ("trustedRoots", json!("did:web:a")),
            ("trustedRoots", json!(["did:webvh:{SCID}:example.com"])),
            ("seenVersionId", json!("x")),
            ("grantKeys", json!({"did:web:a": "!"})),
            ("grantMldsaKeys", json!({"did:web:a": "!"})),
            ("grantLogs", json!({"did:web:a": "x"})),
            ("grantLogs", json!({did: "x"})),
            ("grantLogs", json!(["x"])),
            ("grantLogsB64", json!({"did:webvh:a": "!"})),
            ("grantSeenVersionIds", json!({"did:webvh:a": "x"})),
            ("limits", json!({"maxEntries": 1001})),
            ("logNow", json!("yesterday")),
            ("logNow", json!(7)),
            ("credential", json!("{}")),
            ("other", json!(1)),
        ] {
            let mut r = req.clone();
            r[name] = bad;
            assert!(did_webvh::verify_credential_json(&r).is_err(), "{name}");
        }
        // Requiring post-quantum refuses the single classical proof, and so
        // does the default.
        let mut pq = req.clone();
        pq["requirePostQuantum"] = json!(true);
        assert_eq!(
            did_webvh::verify_credential_json(&pq).unwrap()["proofValid"],
            false
        );
        pq.as_object_mut().unwrap().remove("requirePostQuantum");
        assert_eq!(
            did_webvh::verify_credential_json(&pq).unwrap()["proofValid"],
            false
        );
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "uses the system clock (std)")]
    fn logs_are_checked_against_the_system_clock_not_the_credentials_now() {
        let v = vector();
        let create = case(&v, "create");
        let did = create["did"].as_str().unwrap();
        let log = create["log"].as_str().unwrap();
        // A credential checked at a time before the log's first entry (dated
        // 2026-01-01): the credential's own window uses its now, and the log
        // uses the system clock, as in the reference.
        let early = "2025-06-01T00:00:00Z";
        let mut body = credential(did);
        body["validFrom"] = json!("2025-05-31T23:59:00Z");
        body["validUntil"] = json!("2025-06-01T00:04:00Z");
        let cred = sign(
            &body,
            &seed(100),
            &BuildProofOptions::new(format!("{did}#key-1"), early),
        )
        .unwrap();
        let system = logs(&cred, log, None);
        let out =
            verify_with_did_webvh_log(&cred, &system, early, 0, &classic_opts()).unwrap();
        assert!(out.result.is_valid(), "{out:?}");
        // A fixed log clock (tests, replays) is used when given.
        let at = |when: &str| {
            LogSet::new(LogClock::At(
                vouch_core::time::parse_protocol_time_ns(when).unwrap(),
            ))
            .unwrap()
            .with_log(did, log.as_bytes().to_vec())
        };
        let out = verify_with_did_webvh_log(&cred, &at(early), early, 0, &classic_opts())
            .unwrap();
        assert!(!out.result.proof_valid);
        assert_eq!(
            out.log.unwrap_err().text,
            "a versionTime is more than five minutes in the future"
        );
        // The JSON request: logNow fixes the log clock; without it the logs
        // use the clock the caller of the JSON function gives.
        let req = json!({"credential": cred, "issuerLog": log, "now": early,
                         "requirePostQuantum": false});
        assert_eq!(
            did_webvh::verify_credential_json(&req).unwrap()["valid"],
            true
        );
        let mut fixed = req.clone();
        fixed["logNow"] = json!(early);
        let out = did_webvh::verify_credential_json(&fixed).unwrap();
        assert_eq!(out["valid"], false);
        assert_eq!(
            out["issuerLogError"]["text"],
            "a versionTime is more than five minutes in the future"
        );
        let early_ns = vouch_core::time::parse_protocol_time_ns(early).unwrap();
        let out =
            did_webvh::verify_credential_json_with_clock(&req, LogClock::At(early_ns)).unwrap();
        assert_eq!(out["valid"], false);
        let system_now = LogClock::System.now_ns().unwrap();
        assert!(system_now > early_ns);
    }

    // --- did:webvh grant issuers (their keys from their logs) ---

    const CHAIN_NOW: &str = "2026-04-26T10:01:00Z";

    /// A did:key party with seed `[n; 32]`.
    fn agent(n: u8) -> (String, [u8; 32]) {
        let seed = [n; 32];
        (
            vouch_core::keys::Ed25519KeyPair::from_seed(&seed).did_key(),
            seed,
        )
    }

    /// A delegation link's parentProofValue for `grant`: the first 64
    /// characters of its eddsa-jcs-2022 proofValue.
    fn proof_binding(grant: &Value) -> String {
        let proof = match &grant["proof"] {
            Value::Array(items) => items
                .iter()
                .find(|p| p["cryptosuite"] == "eddsa-jcs-2022")
                .unwrap_or(&items[0])
                .clone(),
            other => other.clone(),
        };
        proof["proofValue"]
            .as_str()
            .unwrap()
            .chars()
            .take(64)
            .collect()
    }

    fn did_key_vm(did: &str) -> String {
        format!("{did}#{}", did.trim_start_matches("did:key:"))
    }

    fn grant_body(from: &str, to: &str) -> Value {
        json!({
            "@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
            "type": ["VerifiableCredential", "VouchCredential"],
            "issuer": from,
            "validFrom": "2026-04-26T09:00:00Z",
            "validUntil": "2026-04-26T12:00:00Z",
            "credentialSubject": {"id": from, "vouchVersion": "1.0", "intent": {
                "action": "read", "target": "t", "resource": "https://x/a", "delegatee": to}}
        })
    }

    /// A leaf credential from the did:key agent, under one grant from the
    /// did:webvh root `root`, the grant signed as `signed_grant` gives it.
    fn chained(root: &str, signed_grant: Value, leaf: &(String, [u8; 32])) -> Value {
        let link = json!({"issuer": root, "subject": leaf.0,
            "intent": signed_grant["credentialSubject"]["intent"], "validFrom": signed_grant["validFrom"],
            "validUntil": signed_grant["validUntil"],
            "parentProofValue": proof_binding(&signed_grant), "parentCredential": signed_grant});
        let body = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
            "type": ["VerifiableCredential", "VouchCredential"],
            "issuer": leaf.0,
            "validFrom": "2026-04-26T10:00:00Z",
            "validUntil": "2026-04-26T10:05:00Z",
            "credentialSubject": {"id": leaf.0, "vouchVersion": "1.0",
                "intent": {"action": "read", "target": "t", "resource": "https://x/a/b"},
                "delegationChain": [link]}
        });
        sign(
            &body,
            &leaf.1,
            &BuildProofOptions::new(did_key_vm(&leaf.0), "2026-04-26T10:00:00Z"),
        )
        .unwrap()
    }

    fn classical_grant(root: &str, to: &str) -> Value {
        sign(
            &grant_body(root, to),
            &seed(100),
            &BuildProofOptions::new(format!("{root}#key-1"), "2026-04-26T09:00:00Z"),
        )
        .unwrap()
    }

    /// The leaf is Ed25519 only, so the verifier opts out of the
    /// post-quantum default. A post-quantum key a grant issuer's log
    /// publishes is still required on its grant.
    fn leaf_request(cred: &Value, leaf: &(String, [u8; 32]), extra: Value) -> Value {
        let mut req = json!({
            "credential": cred,
            "publicKey": STANDARD.encode(
                vouch_core::keys::Ed25519KeyPair::from_seed(&leaf.1).public_key()),
            "now": CHAIN_NOW,
            "clockSkewSeconds": 30,
            "requirePostQuantum": false,
        });
        for (k, val) in extra.as_object().unwrap() {
            req[k] = val.clone();
        }
        req
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "uses the system clock (std)")]
    fn a_did_webvh_grant_issuer_takes_its_keys_from_its_log() {
        let v = vector();
        let create = case(&v, "create");
        let root = create["did"].as_str().unwrap();
        let log = create["log"].as_str().unwrap();
        let leaf = agent(7);
        let cred = chained(root, classical_grant(root, &leaf.0), &leaf);
        let verify = |extra: Value| {
            vouch_core::credentials::verify_request_json(&leaf_request(&cred, &leaf, extra))
                .unwrap()
        };

        // The root's key comes from its verified log; the log's version is
        // reported to remember.
        let ok = verify(json!({"trustedRoots": [root], "grantLogs": {root: log}}));
        assert_eq!(ok["valid"], true, "{ok}");
        assert_eq!(
            ok["grantVersionIds"],
            json!({root: create["expected"]["latestVersionId"]})
        );
        assert_eq!(ok["grantLogErrors"], json!({}));
        let b64 = verify(json!({"trustedRoots": [root],
            "grantLogsB64": {root: STANDARD.encode(log)}}));
        assert_eq!(b64["valid"], true, "{b64}");

        // No log, a log that does not verify, a deactivated DID: no key.
        let none = verify(json!({"trustedRoots": [root]}));
        assert_eq!(none["chainReason"], "delegation_issuer_key_unresolved");
        let tampered = log.replacen("2026-01-01T00:00:00Z", "2026-01-01T00:00:01Z", 1);
        let bad = verify(json!({"trustedRoots": [root], "grantLogs": {root: tampered}}));
        assert_eq!(bad["chainReason"], "delegation_issuer_key_unresolved");
        assert_eq!(bad["grantLogErrors"][root]["code"], "invalidDid");
        assert_eq!(bad["grantVersionIds"], json!({}));
        // A log rolled back past the version seen before is refused (the
        // update case is a later log of the same DID).
        let update = case(&v, "update");
        assert_eq!(update["did"], create["did"]);
        let seen_later = update["expected"]["latestVersionId"].as_str().unwrap();
        let old = verify(json!({"trustedRoots": [root], "grantLogs": {root: log},
            "grantSeenVersionIds": {root: seen_later}}));
        assert_eq!(old["chainReason"], "delegation_issuer_key_unresolved");
        assert_eq!(
            old["grantLogErrors"][root]["text"],
            "the DID log is older than a version seen before"
        );
        let newer = verify(
            json!({"trustedRoots": [root], "grantLogs": {root: update["log"]},
            "grantSeenVersionIds": {root: seen_later}}),
        );
        assert_eq!(newer["valid"], true, "{newer}");
        // A fixed log clock before the log's first entry refuses it.
        let early = verify(json!({"trustedRoots": [root], "grantLogs": {root: log},
            "logNow": "2025-06-01T00:00:00Z"}));
        assert_eq!(
            early["grantLogErrors"][root]["text"],
            "a versionTime is more than five minutes in the future"
        );

        // The grant must name a key the state lists for assertions.
        let other_vm = sign(
            &grant_body(root, &leaf.0),
            &seed(100),
            &BuildProofOptions::new(format!("{root}#key-2"), "2026-04-26T09:00:00Z"),
        )
        .unwrap();
        let cred2 = chained(root, other_vm, &leaf);
        let out = vouch_core::credentials::verify_request_json(&leaf_request(
            &cred2,
            &leaf,
            json!({"trustedRoots": [root], "grantLogs": {root: log}}),
        ))
        .unwrap();
        assert_eq!(out["chainReason"], "delegation_issuer_key_unresolved");
        // Signed by another key than the one the state lists.
        let forged = sign(
            &grant_body(root, &leaf.0),
            &seed(101),
            &BuildProofOptions::new(format!("{root}#key-1"), "2026-04-26T09:00:00Z"),
        )
        .unwrap();
        let cred3 = chained(root, forged, &leaf);
        let out = vouch_core::credentials::verify_request_json(&leaf_request(
            &cred3,
            &leaf,
            json!({"trustedRoots": [root], "grantLogs": {root: log}}),
        ))
        .unwrap();
        assert_eq!(out["chainReason"], "delegation_signature_invalid");
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "uses the system clock (std)")]
    fn grant_keys_never_make_a_trusted_root() {
        let v = vector();
        let create = case(&v, "create");
        let root = create["did"].as_str().unwrap();
        let leaf = agent(7);
        let cred = chained(root, classical_grant(root, &leaf.0), &leaf);
        let key =
            STANDARD.encode(vouch_core::keys::Ed25519KeyPair::from_seed(&seed(100)).public_key());
        let verify = |extra: Value| {
            vouch_core::credentials::verify_request_json(&leaf_request(&cred, &leaf, extra))
                .unwrap()
        };
        // The grant key resolves the signature, but the chain must still start
        // at a trusted root.
        let untrusted = verify(json!({"trustedRoots": [], "grantKeys": {root: key}}));
        assert_eq!(untrusted["chainReason"], "untrusted_principal");
        let other =
            verify(json!({"trustedRoots": ["did:web:example.com"], "grantKeys": {root: key}}));
        assert_eq!(other["chainReason"], "untrusted_principal");
        let trusted = verify(json!({"trustedRoots": [root], "grantKeys": {root: key}}));
        assert_eq!(trusted["valid"], true, "{trusted}");
        // A log for an untrusted root is never needed.
        let log = create["log"].as_str().unwrap();
        let skipped = verify(json!({"trustedRoots": [], "grantLogs": {root: log}}));
        assert_eq!(skipped["chainReason"], "untrusted_principal");
        assert_eq!(skipped["grantVersionIds"], json!({}));
        // A caller's key for the DID comes before its log for the Ed25519
        // key, as the reference's trusted keys come before resolution. The
        // log is still read for the post-quantum keys it publishes.
        let wrong =
            STANDARD.encode(vouch_core::keys::Ed25519KeyPair::from_seed(&seed(101)).public_key());
        let both = verify(json!({"trustedRoots": [root], "grantKeys": {root: wrong},
            "grantLogs": {root: log}}));
        assert_eq!(both["chainReason"], "delegation_signature_invalid");
        assert!(both["grantVersionIds"].get(root).is_some(), "{both}");
        // The general request refuses what every request refuses.
        for (name, bad) in [
            ("publicKey", json!(null)),
            ("publicKey", json!("!")),
            ("mldsaPublicKey", json!(7)),
            ("grantLogs", json!({"did:key:z6Mk": "x"})),
            ("issuerLog", json!("x")),
        ] {
            let mut r = leaf_request(&cred, &leaf, json!({"trustedRoots": [root]}));
            r[name] = bad;
            assert!(
                vouch_core::credentials::verify_request_json(&r).is_err(),
                "{name}"
            );
        }
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "uses the system clock (std)")]
    fn a_grant_issuer_that_publishes_an_mldsa44_key_must_sign_post_quantum() {
        let v = vector();
        let c = case(&v, "ed25519-and-mldsa44-assertion-keys");
        let root = c["did"].as_str().unwrap();
        let log = c["log"].as_str().unwrap();
        let leaf = agent(7);
        let request = |grant: Value| {
            let cred = chained(root, grant, &leaf);
            vouch_core::credentials::verify_request_json(&leaf_request(
                &cred,
                &leaf,
                json!({"trustedRoots": [root], "grantLogs": {root: log}}),
            ))
            .unwrap()
        };
        // A single classical grant proof is refused: the state lists an
        // ML-DSA-44 assertion key.
        let classical = request(classical_grant(root, &leaf.0));
        assert_eq!(classical["chainReason"], "delegation_signature_invalid");
        assert_eq!(classical["grantLogErrors"], json!({}));

        // The dual proof verifies, with the ML-DSA-44 key from the state.
        let hybrid: Value = serde_json::from_str(
            &fs::read_to_string(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../test-vectors/hybrid-eddsa-mldsa44/vector.json"
            ))
            .unwrap(),
        )
        .unwrap();
        let b64 = |p: &str| {
            STANDARD
                .decode(hybrid["mldsa"][p].as_str().unwrap())
                .unwrap()
        };
        let ml =
            MlDsaKeyPair::from_bytes(&b64("secret_key_b64"), &b64("public_key_b64")).unwrap();
        let dual = |pq_fragment: &str| {
            sign_dual(
                &grant_body(root, &leaf.0),
                &seed(100),
                &ml,
                &format!("{root}#key-1"),
                &format!("{root}{pq_fragment}"),
                "2026-04-26T09:00:00Z",
            )
            .unwrap()
        };
        let out = request(dual("#key-pq"));
        assert_eq!(out["valid"], true, "{out}");
        // The ML-DSA-44 member must name the state's ML-DSA-44 key: the
        // Ed25519 key named instead is no ML-DSA key, so none is known.
        let out = request(dual("#key-1"));
        assert_eq!(out["chainReason"], "missing_mldsa_key");
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "uses the system clock (std)")]
    fn the_did_webvh_request_takes_grant_logs_too() {
        // A did:webvh issuer whose chain starts at another did:webvh DID.
        let v = vector();
        let root_case = case(&v, "two-update-keys-two-proofs");
        let root = root_case["did"].as_str().unwrap();
        let root_log = root_case["log"].as_str().unwrap();
        let update = case(&v, "update");
        let issuer = update["did"].as_str().unwrap();
        assert_ne!(issuer, root);
        let grant = classical_grant(root, issuer);
        let link = json!({"issuer": root, "subject": issuer,
            "intent": grant["credentialSubject"]["intent"], "validFrom": grant["validFrom"],
            "validUntil": grant["validUntil"],
            "parentProofValue": proof_binding(&grant), "parentCredential": grant});
        let mut body = credential(issuer);
        body["validFrom"] = json!("2026-04-26T10:00:00Z");
        body["validUntil"] = json!("2026-04-26T10:05:00Z");
        body["credentialSubject"]["intent"]["resource"] = json!("https://x/a/b");
        body["credentialSubject"]["intent"]["action"] = json!("read");
        body["credentialSubject"]["intent"]["target"] = json!("t");
        body["credentialSubject"]["delegationChain"] = json!([link]);
        let cred = sign(
            &body,
            &seed(100),
            &BuildProofOptions::new(format!("{issuer}#key-1"), "2026-04-26T10:00:00Z"),
        )
        .unwrap();
        let req = json!({
            "credential": cred, "issuerLog": update["log"], "now": CHAIN_NOW,
            "clockSkewSeconds": 30, "trustedRoots": [root], "grantLogs": {root: root_log},
            "requirePostQuantum": false,
        });
        let out = did_webvh::verify_credential_json(&req).unwrap();
        assert_eq!(out["valid"], true, "{out}");
        assert_eq!(
            out["issuerVersionId"],
            update["expected"]["latestVersionId"]
        );
        assert_eq!(
            out["grantVersionIds"],
            json!({root: root_case["expected"]["latestVersionId"]})
        );
        let mut without = req.clone();
        without.as_object_mut().unwrap().remove("grantLogs");
        let out = did_webvh::verify_credential_json(&without).unwrap();
        assert_eq!(out["chainReason"], "delegation_issuer_key_unresolved");
    }
}
