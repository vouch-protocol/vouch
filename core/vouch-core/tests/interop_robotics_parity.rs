//! Cross-language interop for the robotics parity functions.
//!
//! Runs every case of `test-vectors/robotics/parity_vector.json` (Python-signed,
//! with the Python reference's verdicts) through the Rust core: ODD credentials,
//! the in-domain check and conformance, human handover and its acknowledgement,
//! the PAD-120 validity witness, the verified snapshot freshness gate, the
//! signed status-list check, ML-DSA-44 key maps and the passport issuer.

use std::collections::BTreeMap;
use vouch_core::collections::HashSet;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Value};

use vouch_core::robotics as r;
use vouch_core::robotics_domain as dom;
use vouch_core::robotics_dtn as dtn;
use vouch_core::robotics_verify::Keys;

fn vector() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/robotics/parity_vector.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn key_map(v: &Value) -> BTreeMap<String, Vec<u8>> {
    v.as_object()
        .map(|o| {
            o.iter()
                .map(|(d, x)| {
                    (
                        d.clone(),
                        URL_SAFE_NO_PAD.decode(x.as_str().unwrap()).unwrap(),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

fn opt(v: &Value) -> Option<&Value> {
    (!v.is_null()).then_some(v)
}

fn run(c: &Value) -> Value {
    let now = c["now"].as_str().unwrap_or("2026-01-01T00:02:00Z");
    match c["kind"].as_str().unwrap() {
        "odd_credential" => {
            let keys = key_map(&c["keys"]);
            let trusted: Option<HashSet<String>> = c["trustedOperators"]
                .as_array()
                .map(|a| a.iter().map(|x| x.as_str().unwrap().to_string()).collect());
            let d = dom::verify_odd_credential(
                &c["credential"],
                Keys::Map(&keys),
                c["robotDid"].as_str(),
                trusted.as_ref(),
                now,
            )
            .unwrap();
            json!({"ok": d.is_some(), "domain": d})
        }
        "check_in_domain" => {
            let res = dom::check_in_domain(&c["domain"], &c["observed"]);
            let codes: Vec<String> = res
                .reasons
                .iter()
                .map(|r| r.split(':').next().unwrap().to_string())
                .collect();
            json!({"ok": res.ok, "codes": codes})
        }
        "odd_conformance" => {
            let keys = key_map(&c["keys"]);
            let s =
                dom::verify_odd_conformance(&c["credential"], Keys::Map(&keys), &c["domain"], now)
                    .unwrap();
            json!({"ok": s.is_some(), "inDomain": s.map(|s| s["inDomain"].clone())})
        }
        "human_handover" => {
            let keys = key_map(&c["keys"]);
            let s = dom::verify_human_handover(
                &c["credential"],
                Keys::Map(&keys),
                opt(&c["scope"]),
                now,
            )
            .unwrap();
            json!({"ok": s.is_some()})
        }
        "handover_ack" => {
            let keys = key_map(&c["keys"]);
            let s =
                dom::verify_handover_ack(&c["credential"], Keys::Map(&keys), &c["handover"], now)
                    .unwrap();
            json!({"ok": s.is_some()})
        }
        "validity_witness" => {
            let keys = key_map(&c["keys"]);
            let (ok, epoch) = dtn::verify_validity_witness(
                &c["witness"],
                &c["signedRoot"],
                Keys::Map(&keys),
                c["credentialId"].as_str().unwrap(),
                c["verifierEpoch"].as_i64().unwrap(),
                c["tier"].as_str().unwrap(),
                c["maxEpochGap"].as_i64(),
                c["seenEpoch"].as_i64(),
                "2026-01-01T00:02:00Z",
            )
            .unwrap();
            json!({"ok": ok, "epoch": epoch})
        }
        "snapshot_freshness" => {
            let keys = key_map(&c["keys"]);
            let v = dtn::evaluate_snapshot_freshness(
                c["tier"].as_str().unwrap(),
                opt(&c["credentialStatus"]),
                opt(&c["snapshot"]),
                c["credentialIssuer"].as_str().unwrap(),
                Keys::Map(&keys),
                now,
                None,
                30,
            )
            .unwrap();
            json!({"allow": v.allow, "tier": v.tier, "stalenessSeconds": v.staleness_seconds})
        }
        "status_check" => {
            let res = match opt(&c["keys"]) {
                Some(k) => {
                    let keys = key_map(k);
                    r::check_credential_status_signed(
                        &c["credential"],
                        &c["statusList"],
                        "revocation",
                        Keys::Map(&keys),
                        now,
                    )
                }
                None => {
                    r::check_credential_status(&c["credential"], &c["statusList"], "revocation")
                }
            };
            match res {
                Ok(b) => json!({"result": b, "error": false}),
                Err(_) => json!({"result": null, "error": true}),
            }
        }
        "pq_mldsa_map" => {
            let ed = key_map(&c["edKeys"]);
            let ok = match &c["mldsaKeys"] {
                Value::String(s) => r::verify_robot_credential_keyed(
                    &c["credential"],
                    Keys::Map(&ed),
                    Some(Keys::Bare(s.as_bytes())),
                    None,
                    now,
                    true,
                ),
                m => {
                    let map: BTreeMap<String, Vec<u8>> = m
                        .as_object()
                        .unwrap()
                        .iter()
                        .map(|(d, k)| (d.clone(), k.as_str().unwrap().as_bytes().to_vec()))
                        .collect();
                    r::verify_robot_credential_keyed(
                        &c["credential"],
                        Keys::Map(&ed),
                        Some(Keys::Map(&map)),
                        None,
                        now,
                        true,
                    )
                }
            }
            .unwrap();
            json!({"ok": ok})
        }
        "passport_issuer" => {
            let keys = key_map(&c["keys"]);
            let s =
                r::verify_passport_summary(&c["credential"], Keys::Map(&keys), None, now).unwrap();
            json!({"ok": s.is_some(), "issuer": s.map(|s| s["issuer"].clone())})
        }
        "swarm_membership" => {
            let keys = key_map(&c["keys"]);
            let s = dom::verify_swarm_membership(
                &c["credential"],
                Keys::Map(&keys),
                c["swarmId"].as_str(),
                c["coordinatorDid"].as_str(),
                now,
            )
            .unwrap();
            json!({"ok": s.is_some()})
        }
        "collective_action" => {
            let keys = key_map(&c["keys"]);
            let m = c["memberships"].as_array().cloned();
            let (ok, unverified) = dom::verify_collective_action(
                &c["credential"],
                Keys::Map(&keys),
                m.as_deref(),
                now,
            )
            .unwrap();
            json!({"ok": ok, "unverified": unverified})
        }
        "control_chain" => {
            let keys = key_map(&c["keys"]);
            let h = c["handoffs"].as_array().unwrap().clone();
            let (ok, cur) = dom::verify_control_chain(
                &h,
                Keys::Map(&keys),
                c["robotDid"].as_str().unwrap(),
                c["originController"].as_str(),
                now,
            )
            .unwrap();
            json!({"ok": ok, "currentController": if ok { cur } else { None },
                   "controllerAt": dom::controller_at(&h, "2026-01-01T00:00:10Z"),
                   "continuous": dom::check_control_continuity(&h).0})
        }
        other => panic!("unknown case kind {other}"),
    }
}

/// Status lists are gzip-compressed, and gzip is in the std build only.
/// Without std a case that reads one may differ from Python, but only by
/// failing closed.
fn reads_a_status_list(case: &Value) -> bool {
    !cfg!(feature = "std")
        && matches!(
            case["kind"].as_str(),
            Some("snapshot_freshness") | Some("status_check")
        )
}

/// A status-list case that differs from Python in the no_std build must have
/// failed closed: a status check reports an error, a snapshot denies.
fn assert_fails_closed(case: &Value, got: &Value) {
    let name = &case["name"];
    match case["kind"].as_str() {
        Some("status_check") => {
            assert_eq!(got["error"], json!(true), "{name}: must be an error: {got}")
        }
        Some("snapshot_freshness") => {
            assert_eq!(got["allow"], json!(false), "{name}: must deny: {got}")
        }
        other => panic!("{name}: kind {other:?} reads no status list"),
    }
}

#[test]
fn every_parity_case_matches_python() {
    let v = vector();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 60);
    let mut bad = Vec::new();
    for case in cases {
        let got = run(case);
        let matches = case["expect"]
            .as_object()
            .unwrap()
            .iter()
            .all(|(k, w)| &got[k] == w);
        if !matches && reads_a_status_list(case) {
            assert_fails_closed(case, &got);
            continue;
        }
        for (k, w) in case["expect"].as_object().unwrap() {
            if &got[k] != w {
                bad.push(format!("{}: {k} = {} (python {w})", case["name"], got[k]));
            }
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// The same cases through the JSON facades the WASM, C ABI and UniFFI layers
/// wrap, so every binding reaches the Python verdict.
fn run_facade(c: &Value) -> Value {
    // The vectors are signed with the Ed25519 key alone: the opt-out.
    let classical = Some(r#"{"requirePostQuantum": false}"#);
    use vouch_core::robotics_json as rj;
    let now = c["now"].as_str().unwrap_or("2026-01-01T00:02:00Z");
    let host = "2026-01-01T00:02:00Z";
    let parse = |s: String| -> Value { serde_json::from_str(&s).unwrap() };
    match c["kind"].as_str().unwrap() {
        "odd_credential" => parse(
            rj::verify_odd_credential(
                &json!({"credential": c["credential"], "publicKeys": c["keys"], "robotDid": c["robotDid"],
                        "trustedOperators": c["trustedOperators"], "now": now})
                .to_string(),
                host,
                classical,
            )
            .unwrap(),
        ),
        "check_in_domain" => {
            let r = parse(rj::check_in_domain(&json!({"domain": c["domain"], "observed": c["observed"]}).to_string()).unwrap());
            let codes: Vec<String> = r["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_str().unwrap().split(':').next().unwrap().to_string())
                .collect();
            json!({"ok": r["ok"], "codes": codes})
        }
        "odd_conformance" => {
            let r = parse(
                rj::verify_odd_conformance(
                    &json!({"credential": c["credential"], "publicKeys": c["keys"], "domain": c["domain"], "now": now})
                        .to_string(),
                    host,
                    classical,
                )
                .unwrap(),
            );
            json!({"ok": r["ok"], "inDomain": r["subject"].get("inDomain").cloned().unwrap_or(Value::Null)})
        }
        "human_handover" => parse(
            rj::verify_human_handover(
                &json!({"credential": c["credential"], "publicKeys": c["keys"], "scope": c["scope"], "now": now})
                    .to_string(),
                host,
                classical,
            )
            .unwrap(),
        ),
        "handover_ack" => parse(
            rj::verify_handover_ack(
                &json!({"credential": c["credential"], "publicKeys": c["keys"], "handover": c["handover"], "now": now})
                    .to_string(),
                host,
                classical,
            )
            .unwrap(),
        ),
        "validity_witness" => parse(
            rj::verify_validity_witness(
                &json!({"witness": c["witness"], "signedRoot": c["signedRoot"], "publicKeys": c["keys"],
                        "credentialId": c["credentialId"], "verifierEpoch": c["verifierEpoch"], "tier": c["tier"],
                        "maxEpochGap": c["maxEpochGap"], "seenEpoch": c["seenEpoch"]})
                .to_string(),
                host,
                classical,
            )
            .unwrap(),
        ),
        "snapshot_freshness" => parse(
            rj::evaluate_snapshot_freshness(
                &json!({"tier": c["tier"], "credentialStatus": c["credentialStatus"], "snapshot": c["snapshot"],
                        "credentialIssuer": c["credentialIssuer"], "publicKeys": c["keys"], "now": now})
                .to_string(),
                host,
                classical,
            )
            .unwrap(),
        ),
        "status_check" => {
            let mut p = json!({"credential": c["credential"], "statusList": c["statusList"], "now": now});
            if !c["keys"].is_null() {
                p["publicKeys"] = c["keys"].clone();
            }
            match rj::check_credential_status_signed(&p.to_string(), host, classical) {
                Ok(s) => json!({"result": parse(s)["result"], "error": false}),
                Err(_) => json!({"result": null, "error": true}),
            }
        }
        "pq_mldsa_map" => {
            let (did, x) = c["edKeys"].as_object().unwrap().iter().next().unwrap();
            let ed = URL_SAFE_NO_PAD.decode(x.as_str().unwrap()).unwrap();
            let ml = match &c["mldsaKeys"] {
                Value::String(s) => s.as_bytes().to_vec(),
                m => m.to_string().into_bytes(),
            };
            json!({"ok": rj::verify_robot_credential(&c["credential"].to_string(), &ed, Some(&ml), Some(did), now, true).unwrap()})
        }
        "passport_issuer" => {
            let r = parse(
                rj::verify_passport_summary(
                    &json!({"passport": c["credential"], "publicKeys": c["keys"], "now": now}).to_string(),
                    host,
                    classical,
                )
                .unwrap(),
            );
            json!({"ok": r["ok"], "issuer": r["summary"].get("issuer").cloned().unwrap_or(Value::Null)})
        }
        "swarm_membership" => parse(
            rj::verify_swarm_membership(
                &json!({"credential": c["credential"], "publicKeys": c["keys"], "swarmId": c["swarmId"],
                        "coordinatorDid": c["coordinatorDid"], "now": now})
                .to_string(),
                host,
                classical,
            )
            .unwrap(),
        ),
        "collective_action" => parse(
            rj::verify_collective_action(
                &json!({"credential": c["credential"], "publicKeys": c["keys"], "memberships": c["memberships"], "now": now})
                    .to_string(),
                host,
                classical,
            )
            .unwrap(),
        ),
        "control_chain" => {
            let mut r = parse(
                rj::verify_control_chain(
                    &json!({"handoffs": c["handoffs"], "publicKeys": c["keys"], "robotDid": c["robotDid"],
                            "originController": c["originController"], "now": now})
                    .to_string(),
                    host,
                    classical,
                )
                .unwrap(),
            );
            r["controllerAt"] = parse(rj::controller_at(&json!({"handoffs": c["handoffs"], "at": "2026-01-01T00:00:10Z"}).to_string()).unwrap())["controller"].clone();
            r["continuous"] = parse(rj::check_control_continuity(&json!({"handoffs": c["handoffs"]}).to_string()).unwrap())["ok"].clone();
            r
        }
        other => panic!("unknown case kind {other}"),
    }
}

#[test]
fn every_parity_case_matches_python_through_the_facades() {
    let v = vector();
    let mut bad = Vec::new();
    for case in v["cases"].as_array().unwrap() {
        let got = run_facade(case);
        let matches = case["expect"]
            .as_object()
            .unwrap()
            .iter()
            .all(|(k, w)| &got[k] == w);
        if !matches && reads_a_status_list(case) {
            assert_fails_closed(case, &got);
            continue;
        }
        for (k, w) in case["expect"].as_object().unwrap() {
            if &got[k] != w {
                bad.push(format!("{}: {k} = {} (python {w})", case["name"], got[k]));
            }
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}
