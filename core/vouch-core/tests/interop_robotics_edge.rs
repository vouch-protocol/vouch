//! The robotics edge vector: every disconnected-edge, DTN and quorum-trust
//! facade, called by name with the Python reference's inputs, must return the
//! Python reference's result (signed credentials byte for byte).

mod common;

use serde_json::Value;
use vouch_core::robotics_json as rj;

fn vector() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/robotics/edge_vector.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).expect("edge vector")).expect("json")
}

fn call(
    name: &str,
    seed: Option<&[u8]>,
    params: &str,
    now: &str,
) -> vouch_core::error::Result<String> {
    // The vector's credentials carry the Ed25519 proof alone: its builders
    // say postQuantum false, and its checks run with the opt-out.
    let classical = Some(r#"{"requirePostQuantum": false}"#);
    if let Some(seed) = seed {
        return match name {
            "build_revocation_accumulator_root" => {
                rj::build_revocation_accumulator_root(seed, params, now)
            }
            "build_conditional_revocation" => rj::build_conditional_revocation(seed, params, now),
            "build_revocation_renewal" => rj::build_revocation_renewal(seed, params, now),
            "bind_credential_to_bundle" => rj::bind_credential_to_bundle(seed, params, now),
            "build_custody_transfer" => rj::build_custody_transfer(seed, params, now),
            "build_time_quality_attestation" => {
                rj::build_time_quality_attestation(seed, params, now)
            }
            "build_autonomy_schedule" => rj::build_autonomy_schedule(seed, params, now),
            "build_integrity_risk_attestation" => {
                rj::build_integrity_risk_attestation(seed, params, now)
            }
            "build_freshness_token" => rj::build_freshness_token(seed, params, now),
            "build_geoscoped_grant" => rj::build_geoscoped_grant(seed, params, now),
            "build_range_observation" => rj::build_range_observation(seed, params, now),
            "build_proof_of_location" => rj::build_proof_of_location(seed, params, now),
            "build_beam_presence" => rj::build_beam_presence(seed, params, now),
            "build_perception_claim" => rj::build_perception_claim(seed, params, now),
            "build_interaction_attestation" => rj::build_interaction_attestation(seed, params, now),
            "build_presence_attestation" => rj::build_presence_attestation(seed, params, now),
            "build_distress_attestation" => rj::build_distress_attestation(seed, params, now),
            "build_trust_state_update" => rj::build_trust_state_update(seed, params, now),
            "build_key_continuity_predelegation" => {
                rj::build_key_continuity_predelegation(seed, params, now)
            }
            "build_continuity_approval" => rj::build_continuity_approval(seed, params, now),
            "build_robot_identity" => rj::build_robot_identity(seed, params, now),
            other => panic!("unknown builder {other}"),
        };
    }
    match name {
        "sparse_merkle_root" => rj::sparse_merkle_root(params, now),
        "build_non_revocation_proof" => rj::build_non_revocation_proof(params, now),
        "verify_non_revocation_proof" => rj::verify_non_revocation_proof(params, now),
        "verify_conditional_revocation" => {
            rj::verify_conditional_revocation(params, now, classical)
        }
        "conditional_revocation_active" => {
            rj::conditional_revocation_active(params, now, classical)
        }
        "verify_non_revocation" => rj::verify_non_revocation(params, now, classical),
        "verify_bundle_trust" => rj::verify_bundle_trust(params, now, classical),
        "verify_custody_transfer" => rj::verify_custody_transfer(params, now, classical),
        "custody_chain_ok" => rj::custody_chain_ok(params, now, classical),
        "verify_time_quality_attestation" => {
            rj::verify_time_quality_attestation(params, now, classical)
        }
        "time_quality_permits" => rj::time_quality_permits(params, now),
        "schedule_problem" => rj::schedule_problem(params, now),
        "verify_autonomy_schedule" => rj::verify_autonomy_schedule(params, now, classical),
        "select_envelope" => rj::select_envelope(params, now),
        "autonomy_permits" => rj::autonomy_permits(params, now),
        "integrity_attestation_hash" => rj::integrity_attestation_hash(params, now),
        "verify_integrity_risk_attestation" => {
            rj::verify_integrity_risk_attestation(params, now, classical)
        }
        "verify_integrity_chain" => rj::verify_integrity_chain(params, now, classical),
        "integrity_authority_level" => rj::integrity_authority_level(params, now),
        "verify_freshness_token" => rj::verify_freshness_token(params, now, classical),
        "epoch_gap_budget" => rj::epoch_gap_budget(params, now),
        "epoch_acceptable" => rj::epoch_acceptable(params, now),
        "nonce_acceptable" => rj::nonce_acceptable(params, now),
        "decay_weight" => rj::decay_weight(params, now),
        "decay_permits" => rj::decay_permits(params, now),
        "region_contains" => rj::region_contains(params, now),
        "region_attenuates" => rj::region_attenuates(params, now),
        "verify_geoscoped_grant" => rj::verify_geoscoped_grant(params, now, classical),
        "geoscope_permits" => rj::geoscope_permits(params, now),
        "verify_range_observation" => rj::verify_range_observation(params, now, classical),
        "count_consistent" => rj::count_consistent(params, now, classical),
        "location_confirmed" => rj::location_confirmed(params, now, classical),
        "kinematically_reachable" => rj::kinematically_reachable(params, now),
        "within_beam" => rj::within_beam(params, now),
        "verify_beam_presence" => rj::verify_beam_presence(params, now, classical),
        "propagate_two_body" => rj::propagate_two_body(params, now),
        "reachable_two_body" => rj::reachable_two_body(params, now),
        "verify_perception_claim" => rj::verify_perception_claim(params, now, classical),
        "cross_check_perception" => rj::cross_check_perception(params, now, classical),
        "verify_interaction_attestation" => {
            rj::verify_interaction_attestation(params, now, classical)
        }
        "node_standing" => rj::node_standing(params, now, classical),
        "expected_range_m" => rj::expected_range_m(params, now),
        "radial_velocity_mps" => rj::radial_velocity_mps(params, now),
        "expected_doppler_hz" => rj::expected_doppler_hz(params, now),
        "check_presence" => rj::check_presence(params, now),
        "verify_presence_attestation" => rj::verify_presence_attestation(params, now, classical),
        "provenance_attestation_id" => rj::provenance_attestation_id(params, now),
        "verify_provenance_chain" => rj::verify_provenance_chain(params, now, classical),
        "verify_distress_attestation" => rj::verify_distress_attestation(params, now, classical),
        "is_quarantined" => rj::is_quarantined(params, now, classical),
        "verify_trust_state_update" => rj::verify_trust_state_update(params, now, classical),
        "accept_trust_state_update" => rj::accept_trust_state_update(params, now, classical),
        "verify_key_continuity" => rj::verify_key_continuity(params, now, classical),
        "preserves_or_narrows" => rj::preserves_or_narrows(params, now),
        "verify_robot_identity_chain" => rj::verify_robot_identity_chain(params, now),
        "verify_chain_against_head" => rj::verify_chain_against_head(params, now),
        "validate_safety_summary" => rj::validate_safety_summary(params, now),
        other => panic!("unknown facade {other}"),
    }
}

fn same(a: &Value, b: &Value, tol: f64) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => {
            let (x, y) = (x.as_f64().unwrap(), y.as_f64().unwrap());
            (x - y).abs() <= tol * x.abs().max(y.abs()).max(1.0)
        }
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(p, q)| same(p, q, tol))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, v)| y.get(k).is_some_and(|w| same(v, w, tol)))
        }
        _ => a == b,
    }
}

#[test]
fn edge_vector_matches_python() {
    let doc = vector();
    let now = doc["now"].as_str().unwrap();
    let tol = doc["floatTolerance"].as_f64().unwrap();
    let mut failures = Vec::new();
    let cases = doc["cases"].as_array().unwrap();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let func = case["fn"].as_str().unwrap();
        let seed = case
            .get("seed")
            .and_then(Value::as_u64)
            .map(|b| [b as u8; 32]);
        let got = call(
            func,
            seed.as_ref().map(|s| &s[..]),
            &case["params"].to_string(),
            now,
        );
        let got: Value = match got {
            Ok(s) => serde_json::from_str(&s).unwrap(),
            Err(e) if common::needs_std(&e.to_string()) => continue,
            Err(e) => {
                failures.push(format!("{name}: error {e}"));
                continue;
            }
        };
        let want = &case["expect"];
        // Reason texts are language-specific; the verdict is what must agree.
        let ok = if func == "validate_safety_summary" || func == "verify_chain_against_head" {
            got["ok"] == want["ok"]
        } else if case["exact"] == true {
            // The number decides something: it must match to the last bit.
            same(&got, want, 0.0)
        } else {
            same(&got, want, tol)
        };
        if !ok {
            failures.push(format!("{name}: got {got} want {want}"));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} cases differ:\n{}",
        failures.len(),
        cases.len(),
        failures.join("\n")
    );
}
