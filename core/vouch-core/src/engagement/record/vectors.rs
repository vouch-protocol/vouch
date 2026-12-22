//! The record vectors in `test-vectors/engagement-grant/grants.json`,
//! written by `scripts/gen_engagement_grant_vectors.py`. Every grant there
//! was written by hand from the design record, and every digest and proof
//! was computed by that script, never by this code.

use serde_json::Value;

use super::*;

fn load() -> Value {
    let path = format!(
        "{}/../../test-vectors/engagement-grant/grants.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn list<'a>(v: &'a Value, key: &str) -> &'a Vec<Value> {
    v[key]
        .as_array()
        .unwrap_or_else(|| panic!("{key} is not a list"))
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("{v} is not a string"))
}

fn seed(v: &Value) -> [u8; 32] {
    hex::decode(s(&v["seedHex"])).unwrap().try_into().unwrap()
}

fn now_ns(text: &str) -> i128 {
    i128::from(crate::engagement::time::parse_grant_time(text, "").unwrap()) * 1_000_000_000
}

#[test]
fn versions_and_keys_agree() {
    let v = load();
    assert_eq!(s(&v["profile"]), PROFILE);
    assert_eq!(v["dataVersions"], data_versions());
    for who in ["client", "operator"] {
        let k = &v["keys"][who];
        let public = crate::hybrid::ed25519_public_from_seed(&seed(k)).unwrap();
        assert_eq!(hex::encode(public), s(&k["publicKeyHex"]), "{who}");
        assert_eq!(
            crate::keys::ed25519_to_did_key(&public).unwrap(),
            s(&k["did"]),
            "{who}"
        );
    }
}

#[test]
fn builds_agree() {
    let v = load();
    let cases = list(&v, "builds");
    assert!(cases.len() >= 5);
    for c in cases {
        let name = s(&c["name"]);
        let b = build_grant(&c["request"]).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(b.grant, c["grant"], "{name}");
        let digest = s(&c["engagementDigest"]);
        assert_eq!(engagement_digest(&b.grant).unwrap(), digest, "{name}");
        assert_eq!(
            engagement_digest(&c["grant"]).unwrap(),
            digest,
            "{name}: the hand-written grant"
        );
        let report = b.report.to_json();
        let kinds: Vec<&str> = report["rewrites"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| s(&r["kind"]))
            .collect();
        let notes: Vec<&str> = report["notes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| s(&n["code"]))
            .collect();
        if let Some(want) = c.get("rewriteKinds") {
            for k in want.as_array().unwrap() {
                assert!(kinds.contains(&s(k)), "{name}: no {k} in {kinds:?}");
            }
        }
        if let Some(want) = c.get("notes") {
            for n in want.as_array().unwrap() {
                assert!(notes.contains(&s(n)), "{name}: no {n} in {notes:?}");
            }
        }
        if let Some(want) = c.get("builderFilled") {
            for f in want.as_array().unwrap() {
                assert!(
                    report["builderFilled"].as_array().unwrap().contains(f),
                    "{name}: {f} not filled"
                );
            }
        }
        if let Some(want) = c.get("overlappingDeny") {
            assert_eq!(&report["overlappingDeny"], want, "{name}");
        }
        if let Some(want) = c.get("rewrites") {
            for w in want.as_array().unwrap() {
                let found = report["rewrites"].as_array().unwrap().iter().any(|r| {
                    r["kind"] == w["kind"]
                        && r["inputPaths"]
                            .as_array()
                            .unwrap()
                            .contains(&w["inputPath"])
                });
                assert!(found, "{name}: no {w} in {}", report["rewrites"]);
            }
        }
    }
}

#[test]
fn equivalent_requests_agree() {
    let v = load();
    for c in list(&v, "equivalents") {
        let name = s(&c["name"]);
        for (i, r) in list(c, "requests").iter().enumerate() {
            let b = build_grant(r).unwrap_or_else(|e| panic!("{name} [{i}]: {e}"));
            assert_eq!(b.grant, c["grant"], "{name} [{i}]");
            assert_eq!(
                engagement_digest(&b.grant).unwrap(),
                s(&c["engagementDigest"]),
                "{name} [{i}]"
            );
        }
    }
}

#[test]
fn refusals_agree() {
    let v = load();
    let cases = list(&v, "refusals");
    assert!(cases.len() >= 20);
    for c in cases {
        let name = s(&c["name"]);
        let got = match s(&c["stage"]) {
            "build" => build_grant(&c["input"]).map(|_| ()),
            "validate" => validate_grant(&c["input"]).map(|_| ()),
            other => panic!("{name}: stage {other}"),
        };
        let e = got
            .err()
            .unwrap_or_else(|| panic!("{name}: accepted, expected {}", c["code"]));
        assert_eq!(e.code, s(&c["code"]), "{name}: {e}");
        if let Some(p) = c.get("path") {
            assert_eq!(e.path, s(p), "{name}: {e}");
        }
        assert!(!e.detail.is_empty(), "{name}");
        assert!(
            !e.detail.contains('\u{2014}'),
            "{name}: the detail holds an em-dash"
        );
    }
}

#[test]
fn signed_grants_agree() {
    let v = load();
    let cases = list(&v, "signed");
    assert!(cases.len() >= 6);
    for c in cases {
        let name = s(&c["name"]);
        let pinned: Option<[u8; 32]> = c["pinnedEd25519Hex"]
            .as_str()
            .map(|h| hex::decode(h).unwrap().try_into().unwrap());
        let keys = IssuerKeys {
            ed25519: pinned.as_ref().map(|k| k.as_slice()),
            ..IssuerKeys::default()
        };
        let now = now_ns(s(&c["now"]));
        let skew = c["skewSeconds"].as_i64().unwrap();
        let got = verify_grant(&c["grant"], &keys, now, skew);
        match &c["result"] {
            Value::String(ok) if ok == "ok" => {
                let g = got.unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(
                    g.engagement_digest,
                    crate::revoked_list::content_digest(&c["grant"]).unwrap()
                );
            }
            want => {
                let e = got
                    .err()
                    .unwrap_or_else(|| panic!("{name}: verified, expected {want}"));
                assert_eq!(e.code, s(&want["code"]), "{name}: {e}");
                assert_eq!(e.path, s(&want["path"]), "{name}: {e}");
            }
        }
        if let Some(w) = c.get("signWith") {
            let mut key = seed(&v["keys"][s(&w["key"])]);
            let mut unsigned = c["grant"].clone();
            unsigned.as_object_mut().unwrap().remove("proof");
            let opts = SignOptions::new(s(&w["verificationMethod"]), s(&w["created"]));
            let again = sign_grant(&unsigned, &mut key, &opts).unwrap();
            assert_eq!(again, c["grant"], "{name}: the core signs the same bytes");
        }
    }
}
