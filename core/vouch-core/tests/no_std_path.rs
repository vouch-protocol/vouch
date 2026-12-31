//! The verifying subset a microcontroller runs, end to end on the host.
//!
//! CI runs this file twice: with the default `std` feature, and with
//! `--no-default-features --features alloc`, where the library is compiled
//! `no_std` (the same code the Pico and ESP32-C3 builds compile). Everything
//! here takes its key seed and its time from the caller, as firmware would.
//! Near the end, one test checks what only the `no_std` build does: it
//! refuses, with a clear message, anything that would need an OS random
//! source, the system clock or a gzip reader.

use serde_json::{json, Value};

use vouch_core::attenuation;
use vouch_core::credentials::{self, BuildCredentialOptions};
use vouch_core::data_integrity::{verify_proof, BuildProofOptions};
use vouch_core::jcs;
use vouch_core::keys::{self, Ed25519KeyPair};
use vouch_core::robotics::{check_physical_action, PhysicalAction};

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
        trusted_root: Some(roots),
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
            trusted_root: root_dids,
            grant_keys: Some(root_keys),
            ..classic_opts()
        },
    )
}

const NOW: &str = "2026-05-01T12:01:00Z";

fn vector(rel: &str) -> Value {
    let path = format!("{}/../../test-vectors/{rel}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

fn intent(action: &str, resource: &str) -> Value {
    json!({"action": action, "target": "did:web:files.example", "resource": resource})
}

#[test]
fn reports_which_build_this_is() {
    // A one-line marker in the test output, so a CI log shows which build ran.
    println!(
        "vouch-core built with std = {}, map type = {}",
        cfg!(feature = "std"),
        core::any::type_name::<vouch_core::collections::HashSet<u8>>()
    );
    if !cfg!(feature = "std") {
        assert!(
            core::any::type_name::<vouch_core::collections::HashSet<u8>>().contains("BTreeSet")
        );
    }
}

#[test]
fn shared_eddsa_vector_verifies() {
    let v = vector("data-integrity-eddsa-jcs-2022/vector.json");
    let public = base64_decode(v["ed25519"]["public_key_b64"].as_str().unwrap());
    assert!(verify_proof(&v["signed_credential"], &public).unwrap());
    let mut tampered = v["signed_credential"].clone();
    tampered["credentialSubject"]["intent"]["action"] = json!("delete");
    assert!(!verify_proof(&tampered, &public).unwrap());
}

#[test]
fn jcs_vectors_are_byte_identical() {
    let v = vector("jcs/vectors.json");
    let cases = v.as_array().or_else(|| v["vectors"].as_array()).unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let want = case["canonical"]
            .as_str()
            .or_else(|| case["expected"].as_str())
            .unwrap();
        assert_eq!(jcs::canonicalize_to_string(&case["input"]), want, "{case}");
    }
}

#[test]
fn sign_and_verify_with_a_caller_seed_and_caller_time() {
    let pair = Ed25519KeyPair::from_seed(&[7u8; 32]);
    let did = pair.did_key();
    // did:key resolution goes both ways without any network.
    assert_eq!(
        keys::did_key_to_ed25519(&did).unwrap(),
        pair.public_key().to_vec()
    );

    let opts = BuildCredentialOptions {
        issuer_did: did.clone(),
        credential_id: "urn:uuid:00000000-0000-4000-8000-000000000001".into(),
        intent: intent("read", "https://files.example/q3"),
        valid_from: "2026-05-01T12:00:00Z".into(),
        valid_until: "2026-05-01T12:05:00Z".into(),
        reputation_score: None,
        delegation_chain: None,
        credential_status: None,
    };
    let proof = BuildProofOptions::new(format!("{did}#key-1"), "2026-05-01T12:00:00Z");
    let cred = credentials::sign_vouch_credential(&opts, &pair.seed(), &proof).unwrap();

    let ok = classic_verify(&cred, &pair.public_key(), NOW, 30).unwrap();
    assert!(ok.proof_valid && ok.time_valid && ok.chain_valid);

    // The caller's clock decides the window: an hour later it has expired.
    let late = classic_verify(&cred, &pair.public_key(), "2026-05-01T13:00:00Z", 30).unwrap();
    assert!(late.proof_valid && !late.time_valid);

    // Another key never verifies it.
    let other = Ed25519KeyPair::from_seed(&[8u8; 32]);
    assert!(
        !classic_verify(&cred, &other.public_key(), NOW, 30)
            .unwrap()
            .proof_valid
    );
}

#[test]
fn grant_narrowing_is_checked() {
    let parent = json!({"intent": intent("read", "https://files.example/")});
    let narrower = json!({"intent": intent("read", "https://files.example/q3")});
    let wider = json!({"intent": intent("read", "https://other.example/")});
    assert!(attenuation::non_expansion(&parent, &narrower).is_ok());
    assert!(attenuation::non_expansion(&parent, &wider).is_err());
}

#[test]
fn robot_command_is_checked_against_its_scope() {
    let scope = json!({"maxForceN": 50.0, "maxSpeedMps": 1.5, "maxSpeedNearHumansMps": 0.5});
    let mut action = PhysicalAction {
        force_n: Some(20.0),
        speed_mps: Some(1.0),
        near_humans: Some(false),
        zone: None,
        time_hm: None,
    };
    assert!(check_physical_action(&scope, &action).ok);
    action.near_humans = Some(true);
    let near = check_physical_action(&scope, &action);
    assert!(!near.ok && !near.reasons.is_empty());
    // Not saying whether a person is near counts as near.
    action.near_humans = None;
    let unsaid = check_physical_action(&scope, &action);
    assert!(!unsaid.ok && !unsaid.reasons.is_empty());
}

#[test]
#[cfg_attr(feature = "std", ignore = "checks the no_std build")]
fn no_std_build_refuses_what_needs_std() {
    let e = Ed25519KeyPair::generate().err().expect("no random source");
    assert!(e.to_string().contains("no random source"), "{e}");

    let e = vouch_core::status_list::decode_bitstring("uH4sIAAAAAAAA_wMAAAAAAAAAAAA")
        .expect_err("no gzip");
    assert!(e.to_string().contains("std feature"), "{e}");
    // Writing a status list is plain Rust and works in both builds.
    let bits = vec![0u8; vouch_core::status_list::DEFAULT_BITSTRING_LENGTH / 8];
    let encoded = vouch_core::status_list::encode_bitstring(&bits).unwrap();
    assert!(encoded.starts_with("uH4sI"), "{encoded}");

    let e = vouch_core::did_webvh::LogClock::System
        .now_ns()
        .expect_err("no clock");
    assert!(e.to_string().contains("no system clock"), "{e}");
}

/// A fading trust weight is worked out with plain arithmetic, so both builds
/// give the same bits, and the same yes or no at a threshold. The bits are
/// the nearest double to the true value (Python's `decimal`, 80 digits).
#[test]
fn decay_is_the_same_in_both_builds() {
    use vouch_core::robotics_dtn::{decay_permits, decay_weight};
    for (elapsed, half_life, bits) in [
        (1, 10.0, 0x3fed_db68_0117_ab12_u64),
        (3, 4.0, 0x3fe3_06fe_0a31_b715),
        (7, 3.0, 0x3fc9_65fe_a53d_6e3c),
        (1000, 37.5, 0x3e44_28a2_f98d_7286),
        (10, 10.0, 0x3fe0_0000_0000_0000),
    ] {
        let w = decay_weight(elapsed, half_life, "exponential").unwrap();
        assert_eq!(w.to_bits(), bits, "decay_weight({elapsed}, {half_life})");
    }
    // A weight exactly on the critical threshold (0.9), and one step below.
    assert!(decay_permits(1, 6.578813478960582, "critical", "exponential", None).unwrap());
    assert!(!decay_permits(1, 6.578813478960575, "critical", "exponential", None).unwrap());
    // The linear form is plain arithmetic too.
    assert_eq!(decay_weight(10, 10.0, "linear").unwrap(), 0.5);
}

/// An orbit and a narrow beam are worked out with plain arithmetic too (an
/// exact sin, cos, sinh, cosh and acos), so both builds give the bits
/// Python's reference gives (test-vectors/robotics/edge_vector.json).
#[test]
fn orbits_and_beams_are_the_same_in_both_builds() {
    use vouch_core::robotics_dtn::{propagate_two_body, within_beam, MU_EARTH};
    for (v0, dt, want) in [
        // A quarter turn: the angle is close to pi/2.
        (
            [0.0, 7546.053290107542, 0.0],
            1457.1291594215038,
            [0x3e1a_b3f0_0000_0000_u64, 0x415a_b3f0_0000_0002, 0],
        ),
        // A thousand turns: an angle of thousands of radians.
        (
            [0.0, 7923.35595461292, 0.0],
            5828516.637686015,
            [0xc13f_88f1_0fd7_f519, 0x415d_33da_2c2c_b709, 0],
        ),
        // An escape path: sinh and cosh.
        (
            [0.0, 12000.0, 1500.0],
            86400.0,
            [
                0xc1b3_6d28_c85e_1ca8,
                0x41b8_a787_a7b9_5c24,
                0x4188_a787_a7b9_5c24,
            ],
        ),
    ] {
        let (r, _) = propagate_two_body([7.0e6, 0.0, 0.0], v0, dt, MU_EARTH).unwrap();
        assert_eq!(r.map(f64::to_bits), want, "dt {dt}");
    }
    // A peer just past a right angle, right on the beam's edge, then one
    // step of the last digit inside it.
    let (pointing, peer) = ([0.0, 0.0, 1.0], [0.3, -0.4, -1e-12]);
    assert!(within_beam(pointing, peer, 3.141592653593793));
    assert!(!within_beam(pointing, peer, 3.1415926535937926));
}

/// JSON nested past the no_std limit is refused before serde_json or any
/// other recursive code reads it. Reading 127 levels would need hundreds of
/// KiB of stack in this debug build; the refusals all run on a 32 KiB one.
#[test]
#[cfg_attr(feature = "std", ignore = "checks the no_std build")]
#[allow(clippy::vec_init_then_push)] // one line for each entry point
fn no_std_build_refuses_deep_json_on_a_small_stack() {
    use vouch_core::nesting::{self, NO_STD_MAX_NESTING};
    let deep = |n: usize| format!("{}1{}", "{\"a\":".repeat(n), "}".repeat(n));
    // The limit itself is accepted (on the test's own, larger stack).
    assert!(nesting::parse(&deep(NO_STD_MAX_NESTING)).is_ok());

    let refusals = std::thread::Builder::new()
        .stack_size(32 * 1024)
        .spawn(move || {
            let mut out = Vec::new();
            // Text entry points.
            out.push(vouch_core::robotics_json::decay_weight(&deep(127), NOW).err());
            out.push(nesting::parse(&deep(NO_STD_MAX_NESTING + 1)).err());
            out.push(vouch_core::authority_state::parse_json_no_duplicates(&deep(127)).err());
            out.push(vouch_core::issuance::issue_json_text(deep(127)).err());
            // A value the caller built itself, such as a long nested chain,
            // built here without recursion.
            let mut inner = json!(1);
            for _ in 0..127 {
                let mut m = serde_json::Map::new();
                m.insert("a".into(), inner);
                inner = Value::Object(m);
            }
            let mut subject = serde_json::Map::new();
            subject.insert("intent".into(), inner);
            let mut cred = serde_json::Map::new();
            cred.insert("issuer".into(), json!("did:example:x"));
            cred.insert("credentialSubject".into(), Value::Object(subject));
            let cred = Value::Object(cred);
            out.push(classic_verify(&cred, &[0u8; 32], NOW, 30).err());
            out.push(verify_proof(&cred, &[0u8; 32]).err());
            // Dropping it recurses (serde_json); the test leaves it.
            std::mem::forget(cred);
            out.into_iter()
                .map(|e| e.map(|e| e.to_string()))
                .collect::<Vec<_>>()
        })
        .unwrap()
        .join()
        .unwrap();
    let limit = "levels deep, the limit of the no_std build";
    for r in &refusals {
        assert!(r.as_deref().unwrap_or("").contains(limit), "{refusals:?}");
    }
}

/// The revocation tree is 256 levels deep. Its root and its non-revocation
/// proofs are built without recursion, so a device with a small stack can
/// build them: here on a 32 KiB thread, with several revoked ids.
#[test]
fn revocation_tree_builds_on_a_small_stack() {
    use vouch_core::robotics_dtn::{verify_non_revocation_proof, SparseMerkleTree};
    let ok = std::thread::Builder::new()
        .stack_size(32 * 1024)
        .spawn(|| {
            let mut smt = SparseMerkleTree::new();
            for i in 0..8 {
                smt.revoke(&format!("urn:uuid:{i}"));
            }
            let root = smt.root();
            let proof = smt.non_revocation_proof("urn:uuid:not-revoked");
            let revoked = smt.non_revocation_proof("urn:uuid:3");
            verify_non_revocation_proof("urn:uuid:not-revoked", &proof, &root)
                && !verify_non_revocation_proof("urn:uuid:3", &revoked, &root)
        })
        .unwrap()
        .join()
        .unwrap();
    assert!(ok);
}

fn base64_decode(s: &str) -> Vec<u8> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    STANDARD.decode(s).unwrap()
}

// --- Job cards on a device that counts on its own ----------------------------

/// The shared edge vector, played on the in-memory counter a chip uses: the
/// card check, the take, the device's share of a limit, a yes that came as a
/// file, and the owner's signed stop.
#[test]
fn a_device_plays_the_edge_vector_with_no_os() {
    use vouch_core::job::{answer, check};
    use vouch_core::job_counter::Counter;
    let v = vector("job/edge.json");
    let card = &v["card"];
    let mut counters: Vec<Counter> = Vec::new();
    fn at<'a>(counters: &'a mut Vec<Counter>, store: &str) -> &'a mut Counter {
        if let Some(i) = counters.iter().position(|c| c.store_id() == store) {
            return &mut counters[i];
        }
        counters.push(Counter::new(store, "").unwrap());
        counters.last_mut().unwrap()
    }
    for (i, step) in v["steps"].as_array().unwrap().iter().enumerate() {
        for event in v["events"].as_array().unwrap() {
            if event["after"] != json!(i) {
                continue;
            }
            let counter = at(&mut counters, event["store"].as_str().unwrap());
            let now = event["now"].as_str().unwrap();
            match event["kind"].as_str().unwrap() {
                "approve" => counter
                    .approve(event["n"].as_u64().unwrap(), &event["approval"], card, now)
                    .unwrap(),
                _ => counter
                    .stop_with(&event["stop"], event.get("card").unwrap_or(card), now)
                    .unwrap(),
            }
        }
        let store = step["store"].as_str().unwrap();
        let checked = check(&step["credential"], None, &step["call"], Some(store)).unwrap();
        assert_eq!(checked, step["check"], "step {i}");
        let counter = at(&mut counters, store);
        let taken = if checked.get("refusal").is_some() {
            json!({"answer": "unavailable"})
        } else if checked["kind"] == "free" {
            counter.free(&checked)
        } else {
            counter
                .take(
                    &checked,
                    &step["call"]["arguments"],
                    step["now"].as_str().unwrap(),
                )
                .unwrap()
        };
        assert_eq!(taken, step["taken"], "step {i}");
        assert_eq!(
            answer(&checked, &taken).unwrap(),
            step["answer"],
            "step {i}"
        );
    }
    for counter in &counters {
        assert_eq!(counter.read(), v["end"][counter.store_id()]);
    }
}

/// The one-computer counter vector, played on the same in-memory counter,
/// with the owner's yes signed from the test seed. The yes carries an
/// ML-DSA proof, which needs randomness: without std there is none, so a
/// device signs no yes (the owner's computer does), and says so. Without
/// std the vector is played up to the first yes.
#[test]
fn a_device_plays_the_counter_vector_with_no_os() {
    use vouch_core::job::{answer, rules_json};
    use vouch_core::job_counter::Counter;
    let v = vector("job/counter.json");
    let mut counter = Counter::new(v["storeId"].as_str().unwrap(), "").unwrap();
    for (i, step) in v["steps"].as_array().unwrap().iter().enumerate() {
        for event in v["events"].as_array().unwrap() {
            if event["after"] != json!(i) {
                continue;
            }
            if event["kind"] == "stop" {
                counter.stop();
                continue;
            }
            let n = event["n"].as_u64().unwrap();
            let request = counter.read()["requests"][n as usize - 1].clone();
            // The card names the owner's ML-DSA key, so a yes carries both proofs.
            let built = rules_json(&json!({"fn": "approval.build", "card": v["card"],
                "request": request, "now": event["now"], "seconds": event["seconds"],
                "seed": event["seed"], "mldsaSecretKey": event["mldsaSecretKey"]}));
            if cfg!(not(feature = "std")) {
                let refused = built.unwrap_err().to_string();
                assert!(
                    refused.contains("this build signs no ML-DSA proof"),
                    "{refused}"
                );
                return;
            }
            let approval = built.unwrap()["approval"].clone();
            counter
                .approve(n, &approval, &v["card"], event["now"].as_str().unwrap())
                .unwrap();
        }
        let checked = &step["check"];
        let taken = if checked["kind"] == "free" {
            counter.free(checked)
        } else {
            counter
                .take(checked, &step["arguments"], step["now"].as_str().unwrap())
                .unwrap()
        };
        assert_eq!(taken, step["taken"], "step {i}: {}", step["what"]);
        assert_eq!(answer(checked, &taken).unwrap(), step["answer"], "step {i}");
    }
    let end = counter.read();
    assert_eq!(end["lines"], v["end"]["lines"]);
}
