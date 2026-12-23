//! The record vectors in `test-vectors/engagement-grant/grants.json`,
//! written by `scripts/gen_engagement_grant_vectors.py`. Every grant there
//! was written by hand from the design record, and every digest and proof
//! was computed by that script, never by this code.

use serde_json::Value;

use super::*;

/// grants.json with every case's `generated` lists expanded (round 15).
fn load() -> Value {
    let mut doc = load_file("grants.json");
    for group in doc.as_object_mut().unwrap().values_mut() {
        if let Value::Array(cases) = group {
            for c in cases.iter_mut() {
                *c = crate::engagement::expand_generated(c);
            }
        }
    }
    doc
}

fn load_file(name: &str) -> Value {
    let path = format!(
        "{}/../../test-vectors/engagement-grant/{name}",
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
                // Round 12: a case may also give the rewrite's grantPaths.
                let found = report["rewrites"].as_array().unwrap().iter().any(|r| {
                    r["kind"] == w["kind"]
                        && r["inputPaths"]
                            .as_array()
                            .unwrap()
                            .contains(&w["inputPath"])
                        && w.get("grantPaths").is_none_or(|g| &r["grantPaths"] == g)
                });
                assert!(found, "{name}: no {w} in {}", report["rewrites"]);
            }
        }
        // Round 12: paths no rewrite may name.
        if let Some(none) = c.get("noRewriteAt") {
            for path in none.as_array().unwrap() {
                for r in report["rewrites"].as_array().unwrap() {
                    assert!(
                        !r["inputPaths"].as_array().unwrap().contains(path),
                        "{name}: {r} names {path}"
                    );
                }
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

#[test]
fn texts_agree() {
    let v = load();
    let cases = list(&v, "texts");
    assert!(cases.len() >= 4);
    for c in cases {
        let name = s(&c["name"]);
        let stages: &[&str] = match s(&c["stage"]) {
            "both" => &["build", "validate"],
            "build" => &["build"],
            "validate" => &["validate"],
            other => panic!("{name}: stage {other}"),
        };
        for (i, t) in list(c, "texts").iter().enumerate() {
            let text = s(t);
            for stage in stages {
                let got = match *stage {
                    "build" => build_grant_text(text).map(|b| {
                        let d = engagement_digest(&b.grant).unwrap();
                        (Some(b.grant), d)
                    }),
                    _ => validate_grant_text(text).map(|g| (None, g.engagement_digest)),
                };
                match c.get("code") {
                    Some(code) => {
                        let e = got.err().unwrap_or_else(|| {
                            panic!("{name} [{i}] {stage}: accepted, expected {code}")
                        });
                        assert_eq!(e.code, s(code), "{name} [{i}] {stage}: {e}");
                        assert_eq!(e.path, s(&c["path"]), "{name} [{i}] {stage}: {e}");
                    }
                    None => {
                        let (grant, digest) =
                            got.unwrap_or_else(|e| panic!("{name} [{i}] {stage}: {e}"));
                        assert_eq!(digest, s(&c["engagementDigest"]), "{name} [{i}]");
                        if let (Some(g), Some(want)) = (grant, c.get("grant")) {
                            assert_eq!(&g, want, "{name} [{i}]");
                        }
                    }
                }
            }
        }
    }
}

/// Round 13 F13-3: `sizes.json`. Each record is measured on its own: the
/// grant of about 640 KB validates as a value, its chain request is over
/// 1 MiB, the same grant as a text with 420,000 leading spaces is
/// `too_large`, and 129 status list credentials are `list_too_long`.
/// `checkChain` itself comes with the chain layer (stage 4); until then this
/// checks each grant and the two links the chain rules read.
#[test]
fn sizes_agree() {
    let v = load_file("sizes.json");
    let grant = &v["grant"];
    let sub = &v["subGrant"];
    let jcs = crate::jcs::canonicalize(grant);
    assert_eq!(jcs.len() as u64, v["grantJcsBytes"].as_u64().unwrap());
    assert!(jcs.len() <= MAX_RECORD_BYTES);
    assert!(v["validateRequestPythonBytes"].as_u64().unwrap() > MAX_RECORD_BYTES as u64);
    let g = validate_grant(grant).unwrap_or_else(|e| panic!("grant: {e}"));
    assert_eq!(g.engagement_digest, s(&v["engagementDigest"]));
    assert_eq!(g.grant.engagement.hard_deny.len(), 1202);
    // The chain: both grants validate, the sub-grant is bound to the root,
    // and the request is over 1 MiB though each record is within it.
    let c = &v["chain"];
    assert_eq!(c["grants"], serde_json::json!(["grant", "subGrant"]));
    assert_eq!(s(&c["result"]), "ok");
    let child = validate_grant(sub).unwrap_or_else(|e| panic!("subGrant: {e}"));
    assert_eq!(child.engagement_digest, s(&v["subGrantEngagementDigest"]));
    assert_eq!(
        child.grant.parent_engagement_digest.as_deref(),
        Some(g.engagement_digest.as_str())
    );
    assert_eq!(child.grant.issuer, g.grant.operator);
    assert_eq!(child.grant.operator, s(&v["subAgent"]));
    assert!(crate::jcs::canonicalize(sub).len() <= MAX_RECORD_BYTES);
    let request = serde_json::json!({"fn": "checkChain", "grants": [grant, sub]});
    let request_bytes = crate::jcs::canonicalize(&request).len();
    assert_eq!(request_bytes as u64, c["requestJcsBytes"].as_u64().unwrap());
    assert!(request_bytes > MAX_RECORD_BYTES);
    // The same grant as text, measured as written.
    let t = &v["indentedText"];
    let spaces = t["leadingSpaces"].as_u64().unwrap() as usize;
    let text = format!(
        "{}{}",
        " ".repeat(spaces),
        core::str::from_utf8(&jcs).unwrap()
    );
    assert_eq!(text.len() as u64, t["textBytes"].as_u64().unwrap());
    let e = validate_grant_text(&text).unwrap_err();
    assert_eq!(e.code, s(&t["code"]));
    assert_eq!(e.path, s(&t["path"]));
    // Without the spaces, the text validates to the same digest.
    let same = validate_grant_text(core::str::from_utf8(&jcs).unwrap()).unwrap();
    assert_eq!(same.engagement_digest, g.engagement_digest);
    // statusLists: 129 credentials.
    let st = &v["statusLists"];
    assert_eq!(st["credentials"].as_object().unwrap().len(), 129);
    let e = check_status_lists_size(&st["credentials"]).unwrap_err();
    assert_eq!(e.code, s(&st["code"]));
    assert_eq!(e.path, s(&st["path"]));
    // Round 14 F14-11: a statusLists that is not an object.
    let shapes = list(&v, "statusListsShapes");
    assert_eq!(shapes.len(), 2);
    for c in shapes {
        let e = check_status_lists_size(&c["statusLists"]).unwrap_err();
        assert_eq!(e.code, s(&c["code"]), "{}", c["statusLists"]);
        assert_eq!(e.path, s(&c["path"]), "{}", c["statusLists"]);
    }
}
