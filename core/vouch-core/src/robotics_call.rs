//! One JSON entry point for every robotics facade.
//!
//! The robotics facades in [`crate::robotics_json`] take positional
//! arguments (seeds and keys as bytes, credentials as JSON text). Python,
//! TypeScript and Go reach all of them through [`call`]: the facade's name
//! and one JSON request whose members are the facade's arguments in
//! camelCase, with the `_json` suffix dropped. Bytes (seeds, keys, frames)
//! are standard base64 text; JSON arguments are JSON values; `now` is the
//! verifier's clock (a protocol time) and defaults to the host clock the
//! binding passes. The answer is JSON text: the facade's JSON answer as it
//! is, a boolean answer as `true` / `false`, and a text answer (a hash, a
//! passport URI) as a JSON string.
//!
//! Every credential carries two proofs by default: the Ed25519 proof and the
//! ML-DSA proof beside it. A builder's `params` give the signer's ML-DSA key
//! pair as `mldsaSecretKey` and `mldsaPublicKey` (standard base64), or
//! `postQuantum: false` for the Ed25519 proof alone. A check reads
//! `mldsaKeys` (the ML-DSA keys it knows: {DID: ML-DSA Multikey}) and
//! `requirePostQuantum` (true when absent): it asks for both proofs, the
//! ML-DSA one under the issuer's key from `mldsaKeys`.
//!
//! Generated from the facade signatures; edit `robotics_json.rs` and
//! regenerate (scripts/gen_robotics_call.py) rather than editing the table
//! by hand.

#[allow(unused_imports)]
use crate::prelude::*;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};
use crate::robotics_json as rj;

/// The largest request [`call`] accepts, in bytes (the facades' own limit
/// plus room for keys and the envelope).
pub const MAX_REQUEST_BYTES: usize = rj::MAX_INPUT_BYTES + 64 * 1024;
/// The room a log or history request has beyond the log itself (keys, a
/// head credential, a segment state, the envelope).
pub const LONG_REQUEST_ROOM: usize = rj::MAX_INPUT_BYTES;
/// The request limit for the log and history facades in [`LONG_FACADES`]
/// under the default limits.
pub const MAX_LONG_REQUEST_BYTES: usize = crate::robotics::MAX_LOG_BYTES + LONG_REQUEST_ROOM;

fn field<'a>(req: &'a Value, k: &str) -> Option<&'a Value> {
    req.get(k).filter(|v| !v.is_null())
}
fn missing(k: &str) -> CoreError {
    CoreError::Json(format!("{k} is required"))
}
fn json_arg(req: &Value, k: &str) -> Result<String> {
    field(req, k)
        .map(Value::to_string)
        .ok_or_else(|| missing(k))
}
fn opt_json_arg(req: &Value, k: &str) -> Result<Option<String>> {
    Ok(field(req, k).map(Value::to_string))
}
fn str_arg(req: &Value, k: &str) -> Result<String> {
    opt_str_arg(req, k)?.ok_or_else(|| missing(k))
}
/// `historyId`: absent is none; null or anything but a non-empty string is
/// an error, never "no history".
fn history_arg(req: &Value) -> Result<Option<String>> {
    match req.get("historyId") {
        None => Ok(None),
        Some(Value::String(s)) if !s.is_empty() => Ok(Some(s.clone())),
        Some(_) => Err(CoreError::Json(
            "historyId must be a non-empty string; leave it out for no history".into(),
        )),
    }
}
/// Refuse a request member the facade does not read (`now` is read by every
/// facade). A misspelt optional member, such as a pin on the robot or the
/// issuer, would otherwise be skipped and the check would run without it.
fn only_keys(req: &Value, known: &[&str]) -> Result<()> {
    let o = match req.as_object() {
        Some(o) => o,
        None => return Ok(()),
    };
    let mut unknown: Vec<&String> = o
        .keys()
        .filter(|k| k.as_str() != "now" && !known.contains(&k.as_str()))
        .collect();
    unknown.sort();
    match unknown.first() {
        None => Ok(()),
        Some(k) => Err(CoreError::Json(format!(
            "unknown request member {k:?}; this call reads {}",
            if known.is_empty() {
                "only now".to_string()
            } else {
                format!("{} and now", known.join(", "))
            }
        ))),
    }
}
/// The post-quantum rule of a check, from the request members `mldsaKeys`
/// ({DID: ML-DSA Multikey}) and `requirePostQuantum` (true when absent), as
/// the facade reads it. None when neither is given: the default rule.
fn rule_arg(req: &Value) -> Result<Option<String>> {
    let keys = field(req, "mldsaKeys");
    let require = field(req, "requirePostQuantum");
    if keys.is_none() && require.is_none() {
        return Ok(None);
    }
    let mut rule = serde_json::Map::new();
    if let Some(k) = keys {
        rule.insert("mldsaKeys".into(), k.clone());
    }
    if let Some(r) = require {
        rule.insert("requirePostQuantum".into(), r.clone());
    }
    Ok(Some(Value::Object(rule).to_string()))
}
fn opt_str_arg(req: &Value, k: &str) -> Result<Option<String>> {
    match field(req, k) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(CoreError::Json(format!("{k} must be a string"))),
    }
}
/// Bytes from standard base64 text. Absent is empty (a facade reads an
/// empty key as "no key from the caller"). The decoded copy is wiped when
/// dropped, since it may be a seed.
fn bytes_arg(req: &Value, k: &str) -> Result<Zeroizing<Vec<u8>>> {
    Ok(opt_bytes_arg(req, k)?.unwrap_or_else(|| Zeroizing::new(Vec::new())))
}
fn opt_bytes_arg(req: &Value, k: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
    match field(req, k) {
        None => Ok(None),
        Some(Value::String(s)) => STANDARD
            .decode(s)
            .map(|b| Some(Zeroizing::new(b)))
            .map_err(|_| CoreError::Json(format!("{k} must be standard base64"))),
        Some(_) => Err(CoreError::Json(format!("{k} must be a base64 string"))),
    }
}
fn u64_arg(req: &Value, k: &str) -> Result<u64> {
    field(req, k)
        .ok_or_else(|| missing(k))?
        .as_u64()
        .ok_or_else(|| CoreError::Json(format!("{k} must be a whole number from 0")))
}
fn i64_arg(req: &Value, k: &str) -> Result<i64> {
    opt_i64_arg(req, k)?.ok_or_else(|| missing(k))
}
fn opt_i64_arg(req: &Value, k: &str) -> Result<Option<i64>> {
    match field(req, k) {
        None => Ok(None),
        Some(v) => v
            .as_i64()
            .map(Some)
            .ok_or_else(|| CoreError::Json(format!("{k} must be a whole number"))),
    }
}

/// The names [`call`] answers to.
pub const NAMES: &[&str] = &[
    "mint_robot_identity",
    "verify_robot_identity",
    "config_hash",
    "build_provenance_attestation",
    "verify_provenance_attestation",
    "build_physical_scope_credential",
    "check_physical_action",
    "verify_physical_scope_credential",
    "check_physical_action_scope",
    "attenuates",
    "build_hello",
    "build_accept",
    "verify_accept",
    "build_confirm",
    "verify_confirm",
    "genesis_prev_hash",
    "blackbox_append_entry",
    "blackbox_open_entry",
    "verify_blackbox_chain",
    "build_killswitch_credential",
    "verify_killswitch_credential",
    "verify_blackbox_head",
    "build_blackbox_head",
    "build_safety_evidence",
    "verify_safety_evidence",
    "build_passport",
    "encode_passport",
    "decode_passport",
    "verify_passport",
    "verify_passport_uri",
    "motion_digest",
    "validate_motion_digest",
    "build_robot_heartbeat",
    "verify_robot_heartbeat",
    "is_live",
    "build_status_list_entry",
    "attach_credential_status",
    "check_credential_status",
    "safety_append_entry",
    "verify_safety_log",
    "summarize_entries",
    "build_safety_record",
    "verify_safety_record",
    "hash_frame",
    "perception_record_entry",
    "verify_perception_log",
    "build_perception_attestation",
    "verify_perception_attestation",
    "verify_perception_segment",
    "build_delegation_lease",
    "verify_delegation_lease",
    "verify_lease_chain",
    "lease_permits",
    "build_action_approval",
    "verify_action_authorization",
    "build_ownership_transfer",
    "verify_ownership_transfer",
    "verify_custody_chain",
    "build_custody_head",
    "build_key_rotation",
    "verify_key_rotation",
    "verify_key_history",
    "build_decommission",
    "verify_decommission",
    "check_conformance",
    "report_digest",
    "build_conformance_attestation",
    "verify_conformance_attestation",
    "sign_pq",
    "is_pq",
    "verify_pq",
    "verify_robot_credential",
    "migrate_to_pq",
    "build_embodiment",
    "verify_embodiment",
    "verify_continuity_chain",
    "check_no_fork",
    "build_handoff",
    "build_release",
    "verify_handoff",
    "verify_handoff_chain",
    "holder_at",
    "locate_condition_change",
    "build_access_grant",
    "verify_access_grant",
    "build_access_request",
    "authorize_access",
    "attenuates_grant",
    "fusion_inputs_digest",
    "hash_fused_output",
    "build_fused_attestation",
    "verify_fused_attestation",
    "verify_fusion_inputs",
    "build_wear_attestation",
    "verify_wear_attestation",
    "verify_wear_chain",
    "attenuate_for_wear",
    "hash_capture",
    "build_consent_token",
    "verify_consent_token",
    "build_consent_evidence",
    "verify_consent_evidence",
    "build_odd_credential",
    "verify_odd_credential",
    "check_in_domain",
    "build_odd_conformance",
    "verify_odd_conformance",
    "build_human_handover",
    "verify_human_handover",
    "build_handover_ack",
    "verify_handover_ack",
    "build_validity_root",
    "build_validity_witness",
    "verify_validity_witness",
    "evaluate_snapshot_freshness",
    "check_credential_status_signed",
    "verify_passport_summary",
    "build_swarm_membership",
    "verify_swarm_membership",
    "build_collective_action",
    "verify_collective_action",
    "build_control_handoff",
    "verify_control_handoff",
    "verify_control_chain",
    "controller_at",
    "check_control_continuity",
    "sparse_merkle_root",
    "build_non_revocation_proof",
    "verify_non_revocation_proof",
    "build_revocation_accumulator_root",
    "build_conditional_revocation",
    "build_revocation_renewal",
    "verify_conditional_revocation",
    "conditional_revocation_active",
    "verify_non_revocation",
    "bind_credential_to_bundle",
    "build_custody_transfer",
    "verify_bundle_trust",
    "verify_custody_transfer",
    "custody_chain_ok",
    "build_time_quality_attestation",
    "verify_time_quality_attestation",
    "time_quality_permits",
    "schedule_problem",
    "build_autonomy_schedule",
    "verify_autonomy_schedule",
    "select_envelope",
    "autonomy_permits",
    "integrity_attestation_hash",
    "build_integrity_risk_attestation",
    "verify_integrity_risk_attestation",
    "verify_integrity_chain",
    "integrity_authority_level",
    "build_freshness_token",
    "verify_freshness_token",
    "epoch_gap_budget",
    "epoch_acceptable",
    "nonce_acceptable",
    "decay_weight",
    "decay_permits",
    "region_contains",
    "region_attenuates",
    "build_geoscoped_grant",
    "verify_geoscoped_grant",
    "verify_geoscoped_sub_grant",
    "geoscope_permits",
    "build_range_observation",
    "verify_range_observation",
    "count_consistent",
    "location_confirmed",
    "build_proof_of_location",
    "kinematically_reachable",
    "within_beam",
    "build_beam_presence",
    "verify_beam_presence",
    "propagate_two_body",
    "reachable_two_body",
    "build_perception_claim",
    "verify_perception_claim",
    "cross_check_perception",
    "build_interaction_attestation",
    "verify_interaction_attestation",
    "node_standing",
    "expected_range_m",
    "radial_velocity_mps",
    "expected_doppler_hz",
    "check_presence",
    "build_presence_attestation",
    "verify_presence_attestation",
    "provenance_attestation_id",
    "verify_provenance_chain",
    "build_distress_attestation",
    "verify_distress_attestation",
    "is_quarantined",
    "build_trust_state_update",
    "verify_trust_state_update",
    "accept_trust_state_update",
    "build_key_continuity_predelegation",
    "build_continuity_approval",
    "verify_key_continuity",
    "preserves_or_narrows",
    "build_robot_identity",
    "verify_robot_identity_chain",
    "verify_chain_against_head",
    "validate_safety_summary",
    "verify_robotics_credential",
    "collect_verified",
    "verify_safety_record_params",
    "verify_conformance_attestation_params",
    "verify_delegation_lease_params",
    "verify_decommission_params",
    "verify_embodiment_params",
    "verify_handoff_params",
    "verify_accept_params",
    "trust_policy_is_trusted",
    "is_live_params",
    "motion_digest_problem",
    "blackbox_append",
    "scope_problems",
    "parse_hm",
    "handover_in_envelope",
    "tier_defaults",
    "evaluate_freshness",
    "verify_status_list_signature",
    "proof_reference",
    "conformance_profile",
    "verify_log_segment",
    "finish_log_segments",
    "finish_log_segments_head",
    "check_no_fork_segment",
];

/// Run the robotics facade `name` on a JSON request. `host_now` is the
/// clock used when the request has no `now`. Two more names reach
/// [`crate::robotics_prepare`]: `prepare:<builder>` (a builder for a signer
/// the core does not hold) and `finish` (attach that signer's signature).
pub fn call(name: &str, request_json: &str, host_now: &str) -> Result<String> {
    call_limited(name, request_json, host_now, rj::LogLimits::DEFAULT)
}

/// [`call`] with the host's limits for the log and history facades in
/// [`LONG_FACADES`] (from the operator's policy; see
/// [`rj::LogLimits::new`]). Every other facade keeps its own limit.
pub fn call_limited(
    name: &str,
    request_json: &str,
    host_now: &str,
    limits: rj::LogLimits,
) -> Result<String> {
    if let Some(builder) = name.strip_prefix("prepare:") {
        return crate::robotics_prepare::prepare(builder, request_json, host_now);
    }
    if name == "finish" {
        return crate::robotics_prepare::finish(request_json);
    }
    facade(name, request_json, host_now, limits)
}

fn facade(name: &str, request_json: &str, host_now: &str, limits: rj::LogLimits) -> Result<String> {
    let limit = if LONG_FACADES.contains(&name) {
        limits.max_bytes.saturating_add(LONG_REQUEST_ROOM)
    } else {
        MAX_REQUEST_BYTES
    };
    if request_json.len() > limit {
        return Err(CoreError::Json(format!(
            "json: input is larger than {limit} bytes"
        )));
    }
    crate::nesting::check_text(request_json.as_bytes())?;
    let req_value: Value = crate::authority_state::parse_json_no_duplicates(request_json)
        .map_err(|e| CoreError::Json(format!("json: {e}")))?;
    if !req_value.is_object() {
        return Err(CoreError::Json("the request must be a JSON object".into()));
    }
    let now = match field(&req_value, "now") {
        None => host_now.to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(_) => return Err(CoreError::Json("now must be a string".into())),
    };
    let req = &req_value;
    let _ = (&now, &limits);
    match name {
        "mint_robot_identity" => {
            only_keys(req, &["robotSeed", "params"])?;
            let robot_seed = bytes_arg(req, "robotSeed")?;
            let params_json = json_arg(req, "params")?;
            rj::mint_robot_identity(&robot_seed, &params_json)
        }
        "verify_robot_identity" => {
            only_keys(
                req,
                &[
                    "credential",
                    "robotPub",
                    "issuerDid",
                    "hardwareRootMb",
                    "mldsaKeys",
                    "requirePostQuantum",
                ],
            )?;
            let credential_json = json_arg(req, "credential")?;
            let robot_pub = bytes_arg(req, "robotPub")?;
            let issuer_did = opt_str_arg(req, "issuerDid")?;
            let hardware_root_mb = opt_str_arg(req, "hardwareRootMb")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_robot_identity(
                &credential_json,
                &robot_pub,
                issuer_did.as_deref(),
                hardware_root_mb.as_deref(),
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "config_hash" => {
            only_keys(req, &["config"])?;
            let config_json = json_arg(req, "config")?;
            Ok(Value::String(rj::config_hash(&config_json)?).to_string())
        }
        "build_provenance_attestation" => {
            only_keys(req, &["signerSeed", "params"])?;
            let signer_seed = bytes_arg(req, "signerSeed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_provenance_attestation(&signer_seed, &params_json)
        }
        "verify_provenance_attestation" => {
            only_keys(
                req,
                &[
                    "attestation",
                    "publicKey",
                    "config",
                    "issuerDid",
                    "mldsaKeys",
                    "requirePostQuantum",
                ],
            )?;
            let attestation_json = json_arg(req, "attestation")?;
            let public_key = bytes_arg(req, "publicKey")?;
            let config_json = opt_json_arg(req, "config")?;
            let issuer_did = opt_str_arg(req, "issuerDid")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_provenance_attestation(
                &attestation_json,
                &public_key,
                config_json.as_deref(),
                issuer_did.as_deref(),
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "build_physical_scope_credential" => {
            only_keys(req, &["signerSeed", "params"])?;
            let signer_seed = bytes_arg(req, "signerSeed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_physical_scope_credential(&signer_seed, &params_json)
        }
        "check_physical_action" => {
            only_keys(
                req,
                &[
                    "scopeCredential",
                    "action",
                    "publicKey",
                    "issuerDid",
                    "robotDid",
                    "mldsaKeys",
                    "requirePostQuantum",
                ],
            )?;
            let scope_credential_json = json_arg(req, "scopeCredential")?;
            let action_json = json_arg(req, "action")?;
            let public_key = bytes_arg(req, "publicKey")?;
            let issuer_did = opt_str_arg(req, "issuerDid")?;
            let robot_did = opt_str_arg(req, "robotDid")?;
            let post_quantum_json = rule_arg(req)?;
            rj::check_physical_action(
                &scope_credential_json,
                &action_json,
                &public_key,
                issuer_did.as_deref(),
                robot_did.as_deref(),
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "verify_physical_scope_credential" => {
            only_keys(
                req,
                &[
                    "credential",
                    "publicKey",
                    "issuerDid",
                    "subjectDid",
                    "mldsaKeys",
                    "requirePostQuantum",
                ],
            )?;
            let credential_json = json_arg(req, "credential")?;
            let public_key = bytes_arg(req, "publicKey")?;
            let issuer_did = opt_str_arg(req, "issuerDid")?;
            let subject_did = opt_str_arg(req, "subjectDid")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_physical_scope_credential(
                &credential_json,
                &public_key,
                issuer_did.as_deref(),
                subject_did.as_deref(),
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "check_physical_action_scope" => {
            only_keys(req, &["scope", "action"])?;
            let scope_json = json_arg(req, "scope")?;
            let action_json = json_arg(req, "action")?;
            rj::check_physical_action_scope(&scope_json, &action_json)
        }
        "attenuates" => {
            only_keys(req, &["parent", "child"])?;
            let parent_json = json_arg(req, "parent")?;
            let child_json = json_arg(req, "child")?;
            Ok(Value::Bool(rj::attenuates(&parent_json, &child_json)?).to_string())
        }
        "build_hello" => {
            only_keys(req, &["signerSeed", "params"])?;
            let signer_seed = bytes_arg(req, "signerSeed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_hello(&signer_seed, &params_json)
        }
        "build_accept" => {
            only_keys(
                req,
                &[
                    "signerSeed",
                    "hello",
                    "helloPublicKey",
                    "policy",
                    "params",
                    "mldsaKeys",
                    "requirePostQuantum",
                ],
            )?;
            let signer_seed = bytes_arg(req, "signerSeed")?;
            let hello_json = json_arg(req, "hello")?;
            let hello_public_key = bytes_arg(req, "helloPublicKey")?;
            let policy_json = json_arg(req, "policy")?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::build_accept(
                &signer_seed,
                &hello_json,
                &hello_public_key,
                &policy_json,
                &params_json,
                post_quantum_json.as_deref(),
            )
        }
        "verify_accept" => {
            only_keys(
                req,
                &[
                    "accept",
                    "acceptPublicKey",
                    "hello",
                    "expectedNonce",
                    "policy",
                    "responderDid",
                    "mldsaKeys",
                    "requirePostQuantum",
                ],
            )?;
            let accept_json = json_arg(req, "accept")?;
            let accept_public_key = bytes_arg(req, "acceptPublicKey")?;
            let hello_json = json_arg(req, "hello")?;
            let expected_nonce = opt_str_arg(req, "expectedNonce")?;
            let policy_json = opt_json_arg(req, "policy")?;
            let responder_did = opt_str_arg(req, "responderDid")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_accept(
                &accept_json,
                &accept_public_key,
                &hello_json,
                expected_nonce.as_deref(),
                policy_json.as_deref(),
                responder_did.as_deref(),
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "build_confirm" => {
            only_keys(
                req,
                &["signerSeed", "fromDid", "session", "created", "params"],
            )?;
            let signer_seed = bytes_arg(req, "signerSeed")?;
            let from_did = str_arg(req, "fromDid")?;
            let session_json = json_arg(req, "session")?;
            let created = str_arg(req, "created")?;
            let params_json = json_arg(req, "params")?;
            rj::build_confirm(
                &signer_seed,
                &from_did,
                &session_json,
                &created,
                &params_json,
            )
        }
        "verify_confirm" => {
            only_keys(
                req,
                &[
                    "confirm",
                    "confirmPublicKey",
                    "accept",
                    "initiatorDid",
                    "mldsaKeys",
                    "requirePostQuantum",
                ],
            )?;
            let confirm_json = json_arg(req, "confirm")?;
            let confirm_public_key = bytes_arg(req, "confirmPublicKey")?;
            let accept_json = json_arg(req, "accept")?;
            let initiator_did = opt_str_arg(req, "initiatorDid")?;
            let post_quantum_json = rule_arg(req)?;
            Ok(Value::Bool(rj::verify_confirm(
                &confirm_json,
                &confirm_public_key,
                &accept_json,
                initiator_did.as_deref(),
                &now,
                post_quantum_json.as_deref(),
            )?)
            .to_string())
        }
        "genesis_prev_hash" => {
            only_keys(req, &[])?;
            Ok(Value::String(rj::genesis_prev_hash()).to_string())
        }
        "blackbox_append_entry" => {
            only_keys(
                req,
                &["key", "seq", "event", "payload", "timestamp", "prevHash"],
            )?;
            let key = bytes_arg(req, "key")?;
            let seq = u64_arg(req, "seq")?;
            let event = str_arg(req, "event")?;
            let payload_json = json_arg(req, "payload")?;
            let timestamp = str_arg(req, "timestamp")?;
            let prev_hash = str_arg(req, "prevHash")?;
            rj::blackbox_append_entry(&key, seq, &event, &payload_json, &timestamp, &prev_hash)
        }
        "blackbox_open_entry" => {
            only_keys(req, &["entry", "key"])?;
            let entry_json = json_arg(req, "entry")?;
            let key = bytes_arg(req, "key")?;
            rj::blackbox_open_entry(&entry_json, &key)
        }
        "verify_blackbox_chain" => {
            only_keys(req, &["entries", "genesisPrevHash"])?;
            let entries_json = json_arg(req, "entries")?;
            let genesis_prev_hash = opt_str_arg(req, "genesisPrevHash")?;
            drop(req_value);
            rj::verify_blackbox_chain_with(&entries_json, genesis_prev_hash.as_deref(), limits)
        }
        "build_killswitch_credential" => {
            only_keys(req, &["authoritySeed", "params"])?;
            let authority_seed = bytes_arg(req, "authoritySeed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_killswitch_credential(&authority_seed, &params_json)
        }
        "verify_killswitch_credential" => {
            only_keys(
                req,
                &[
                    "credential",
                    "publicKey",
                    "trustedAuthorities",
                    "issuerDid",
                    "mldsaKeys",
                    "requirePostQuantum",
                ],
            )?;
            let credential_json = json_arg(req, "credential")?;
            let public_key = bytes_arg(req, "publicKey")?;
            let trusted_authorities_json = opt_json_arg(req, "trustedAuthorities")?;
            let issuer_did = opt_str_arg(req, "issuerDid")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_killswitch_credential(
                &credential_json,
                &public_key,
                trusted_authorities_json.as_deref(),
                issuer_did.as_deref(),
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "verify_blackbox_head" => {
            only_keys(
                req,
                &[
                    "params",
                    "robotPub",
                    "issuerDid",
                    "mldsaKeys",
                    "requirePostQuantum",
                ],
            )?;
            let params_json = json_arg(req, "params")?;
            let robot_pub = bytes_arg(req, "robotPub")?;
            let issuer_did = opt_str_arg(req, "issuerDid")?;
            let post_quantum_json = rule_arg(req)?;
            drop(req_value);
            rj::verify_blackbox_head_with(
                &params_json,
                &robot_pub,
                issuer_did.as_deref(),
                &now,
                post_quantum_json.as_deref(),
                limits,
            )
        }
        "build_blackbox_head" => {
            only_keys(req, &["robotSeed", "params"])?;
            let robot_seed = bytes_arg(req, "robotSeed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_blackbox_head(&robot_seed, &params_json)
        }
        "build_safety_evidence" => {
            only_keys(req, &["signerSeed", "params"])?;
            let signer_seed = bytes_arg(req, "signerSeed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_safety_evidence(&signer_seed, &params_json)
        }
        "verify_safety_evidence" => {
            only_keys(
                req,
                &[
                    "credential",
                    "robotPub",
                    "entries",
                    "issuerDid",
                    "mldsaKeys",
                    "requirePostQuantum",
                ],
            )?;
            let credential_json = json_arg(req, "credential")?;
            let robot_pub = bytes_arg(req, "robotPub")?;
            let entries_json = opt_json_arg(req, "entries")?.unwrap_or_else(|| "null".into());
            let issuer_did = opt_str_arg(req, "issuerDid")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_safety_evidence(
                &credential_json,
                &robot_pub,
                &entries_json,
                issuer_did.as_deref(),
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "build_passport" => {
            only_keys(req, &["signerSeed", "params"])?;
            let signer_seed = bytes_arg(req, "signerSeed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_passport(&signer_seed, &params_json)
        }
        "encode_passport" => {
            only_keys(req, &["passport"])?;
            let passport_json = json_arg(req, "passport")?;
            Ok(Value::String(rj::encode_passport(&passport_json)?).to_string())
        }
        "decode_passport" => {
            only_keys(req, &["uri"])?;
            let uri = str_arg(req, "uri")?;
            rj::decode_passport(&uri)
        }
        "verify_passport" => {
            only_keys(
                req,
                &[
                    "passport",
                    "publicKey",
                    "issuerDid",
                    "mldsaKeys",
                    "requirePostQuantum",
                ],
            )?;
            let passport_json = json_arg(req, "passport")?;
            let public_key = bytes_arg(req, "publicKey")?;
            let issuer_did = opt_str_arg(req, "issuerDid")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_passport(
                &passport_json,
                &public_key,
                &now,
                issuer_did.as_deref(),
                post_quantum_json.as_deref(),
            )
        }
        "verify_passport_uri" => {
            only_keys(
                req,
                &[
                    "uri",
                    "publicKey",
                    "issuerDid",
                    "mldsaKeys",
                    "requirePostQuantum",
                ],
            )?;
            let uri = str_arg(req, "uri")?;
            let public_key = bytes_arg(req, "publicKey")?;
            let issuer_did = opt_str_arg(req, "issuerDid")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_passport_uri(
                &uri,
                &public_key,
                &now,
                issuer_did.as_deref(),
                post_quantum_json.as_deref(),
            )
        }
        "motion_digest" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::motion_digest(&params_json)
        }
        "validate_motion_digest" => {
            only_keys(req, &["digest"])?;
            let digest_json = json_arg(req, "digest")?;
            Ok(Value::Bool(rj::validate_motion_digest(&digest_json)?).to_string())
        }
        "build_robot_heartbeat" => {
            only_keys(req, &["robotSeed", "params"])?;
            let robot_seed = bytes_arg(req, "robotSeed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_robot_heartbeat(&robot_seed, &params_json)
        }
        "verify_robot_heartbeat" => {
            only_keys(
                req,
                &[
                    "credential",
                    "robotPublicKey",
                    "issuerDid",
                    "mldsaKeys",
                    "requirePostQuantum",
                ],
            )?;
            let credential_json = json_arg(req, "credential")?;
            let robot_public_key = bytes_arg(req, "robotPublicKey")?;
            let issuer_did = opt_str_arg(req, "issuerDid")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_robot_heartbeat(
                &credential_json,
                &robot_public_key,
                issuer_did.as_deref(),
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "is_live" => {
            only_keys(req, &["credential", "intervalSeconds", "graceIntervals"])?;
            let credential_json = json_arg(req, "credential")?;
            let interval_seconds = opt_i64_arg(req, "intervalSeconds")?;
            let grace_intervals = i64_arg(req, "graceIntervals")?;
            Ok(Value::Bool(rj::is_live(
                &credential_json,
                &now,
                interval_seconds,
                grace_intervals,
            )?)
            .to_string())
        }
        "build_status_list_entry" => {
            only_keys(
                req,
                &[
                    "statusListCredential",
                    "statusListIndex",
                    "statusPurpose",
                    "entryId",
                ],
            )?;
            let status_list_credential = str_arg(req, "statusListCredential")?;
            let status_list_index = i64_arg(req, "statusListIndex")?;
            let status_purpose = str_arg(req, "statusPurpose")?;
            let entry_id = opt_str_arg(req, "entryId")?;
            rj::build_status_list_entry(
                &status_list_credential,
                status_list_index,
                &status_purpose,
                entry_id.as_deref(),
            )
        }
        "attach_credential_status" => {
            only_keys(req, &["credential", "signerSeed", "params"])?;
            let credential_json = json_arg(req, "credential")?;
            let signer_seed = bytes_arg(req, "signerSeed")?;
            let params_json = json_arg(req, "params")?;
            rj::attach_credential_status(&credential_json, &signer_seed, &params_json)
        }
        "check_credential_status" => {
            only_keys(
                req,
                &["credential", "statusListCredential", "statusPurpose"],
            )?;
            let credential_json = json_arg(req, "credential")?;
            let status_list_credential_json = json_arg(req, "statusListCredential")?;
            let status_purpose = str_arg(req, "statusPurpose")?;
            Ok(Value::Bool(rj::check_credential_status(
                &credential_json,
                &status_list_credential_json,
                &status_purpose,
            )?)
            .to_string())
        }
        "safety_append_entry" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::safety_append_entry(&params_json)
        }
        "verify_safety_log" => {
            only_keys(req, &["entries", "genesisPrevHash"])?;
            let entries_json = json_arg(req, "entries")?;
            let genesis_prev_hash = opt_str_arg(req, "genesisPrevHash")?;
            drop(req_value);
            rj::verify_safety_log_with(&entries_json, genesis_prev_hash.as_deref(), limits)
        }
        "summarize_entries" => {
            only_keys(req, &["entries", "head"])?;
            let entries_json = json_arg(req, "entries")?;
            let head = opt_str_arg(req, "head")?;
            rj::summarize_entries(&entries_json, head.as_deref())
        }
        "build_safety_record" => {
            only_keys(req, &["signerSeed", "params"])?;
            let signer_seed = bytes_arg(req, "signerSeed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_safety_record(&signer_seed, &params_json)
        }
        "verify_safety_record" => {
            only_keys(
                req,
                &[
                    "credential",
                    "publicKey",
                    "entries",
                    "issuerDid",
                    "mldsaKeys",
                    "requirePostQuantum",
                ],
            )?;
            let credential_json = json_arg(req, "credential")?;
            let public_key = bytes_arg(req, "publicKey")?;
            let entries_json = opt_json_arg(req, "entries")?;
            let issuer_did = opt_str_arg(req, "issuerDid")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_safety_record(
                &credential_json,
                &public_key,
                entries_json.as_deref(),
                issuer_did.as_deref(),
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "hash_frame" => {
            only_keys(req, &["frame"])?;
            let frame = bytes_arg(req, "frame")?;
            Ok(Value::String(rj::hash_frame(&frame)).to_string())
        }
        "perception_record_entry" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::perception_record_entry(&params_json)
        }
        "verify_perception_log" => {
            only_keys(req, &["entries", "genesisPrevHash"])?;
            let entries_json = json_arg(req, "entries")?;
            let genesis_prev_hash = opt_str_arg(req, "genesisPrevHash")?;
            drop(req_value);
            rj::verify_perception_log_with(&entries_json, genesis_prev_hash.as_deref(), limits)
        }
        "build_perception_attestation" => {
            only_keys(req, &["robotSeed", "params"])?;
            let robot_seed = bytes_arg(req, "robotSeed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_perception_attestation(&robot_seed, &params_json)
        }
        "verify_perception_attestation" => {
            only_keys(
                req,
                &[
                    "credential",
                    "publicKey",
                    "frameMb",
                    "issuerDid",
                    "mldsaKeys",
                    "requirePostQuantum",
                ],
            )?;
            let credential_json = json_arg(req, "credential")?;
            let public_key = bytes_arg(req, "publicKey")?;
            let frame_mb = opt_str_arg(req, "frameMb")?;
            let issuer_did = opt_str_arg(req, "issuerDid")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_perception_attestation(
                &credential_json,
                &public_key,
                frame_mb.as_deref(),
                issuer_did.as_deref(),
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "verify_perception_segment" => {
            only_keys(
                req,
                &[
                    "params",
                    "publicKey",
                    "issuerDid",
                    "mldsaKeys",
                    "requirePostQuantum",
                ],
            )?;
            let params_json = json_arg(req, "params")?;
            let public_key = bytes_arg(req, "publicKey")?;
            let issuer_did = opt_str_arg(req, "issuerDid")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_perception_segment(
                &params_json,
                &public_key,
                issuer_did.as_deref(),
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "build_delegation_lease" => {
            only_keys(req, &["signerSeed", "params"])?;
            let signer_seed = bytes_arg(req, "signerSeed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_delegation_lease(&signer_seed, &params_json)
        }
        "verify_delegation_lease" => {
            only_keys(
                req,
                &[
                    "credential",
                    "publicKey",
                    "parentScope",
                    "issuerDid",
                    "expectedRobot",
                    "mldsaKeys",
                    "requirePostQuantum",
                ],
            )?;
            let credential_json = json_arg(req, "credential")?;
            let public_key = bytes_arg(req, "publicKey")?;
            let parent_scope_json = opt_json_arg(req, "parentScope")?;
            let issuer_did = opt_str_arg(req, "issuerDid")?;
            let expected_robot = str_arg(req, "expectedRobot")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_delegation_lease(
                &credential_json,
                &public_key,
                &now,
                parent_scope_json.as_deref(),
                issuer_did.as_deref(),
                &expected_robot,
                post_quantum_json.as_deref(),
            )
        }
        "verify_lease_chain" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_lease_chain(&params_json, &now, post_quantum_json.as_deref())
        }
        "lease_permits" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            Ok(Value::Bool(rj::lease_permits(
                &params_json,
                &now,
                post_quantum_json.as_deref(),
            )?)
            .to_string())
        }
        "build_action_approval" => {
            only_keys(req, &["approverSeed", "params"])?;
            let approver_seed = bytes_arg(req, "approverSeed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_action_approval(&approver_seed, &params_json)
        }
        "verify_action_authorization" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_action_authorization(&params_json, &now, post_quantum_json.as_deref())
        }
        "build_ownership_transfer" => {
            only_keys(req, &["currentOwnerSeed", "params"])?;
            let current_owner_seed = bytes_arg(req, "currentOwnerSeed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_ownership_transfer(&current_owner_seed, &params_json)
        }
        "verify_ownership_transfer" => {
            only_keys(
                req,
                &[
                    "credential",
                    "publicKey",
                    "issuerDid",
                    "robotDid",
                    "mldsaKeys",
                    "requirePostQuantum",
                ],
            )?;
            let credential_json = json_arg(req, "credential")?;
            let public_key = bytes_arg(req, "publicKey")?;
            let issuer_did = opt_str_arg(req, "issuerDid")?;
            let robot_did = opt_str_arg(req, "robotDid")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_ownership_transfer(
                &credential_json,
                &public_key,
                issuer_did.as_deref(),
                robot_did.as_deref(),
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "verify_custody_chain" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_custody_chain(&params_json, &now, post_quantum_json.as_deref())
        }
        "build_custody_head" => {
            only_keys(req, &["robotSeed", "params"])?;
            let robot_seed = bytes_arg(req, "robotSeed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_custody_head(&robot_seed, &params_json, &now)
        }
        "build_key_rotation" => {
            only_keys(req, &["oldKeySeed", "params"])?;
            let old_key_seed = bytes_arg(req, "oldKeySeed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_key_rotation(&old_key_seed, &params_json)
        }
        "verify_key_rotation" => {
            only_keys(
                req,
                &[
                    "credential",
                    "oldPublicKey",
                    "robotDid",
                    "mldsaKeys",
                    "requirePostQuantum",
                ],
            )?;
            let credential_json = json_arg(req, "credential")?;
            let old_public_key = bytes_arg(req, "oldPublicKey")?;
            let robot_did = opt_str_arg(req, "robotDid")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_key_rotation(
                &credential_json,
                &old_public_key,
                robot_did.as_deref(),
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "verify_key_history" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_key_history(&params_json, &now, post_quantum_json.as_deref())
        }
        "build_decommission" => {
            only_keys(req, &["signerSeed", "params"])?;
            let signer_seed = bytes_arg(req, "signerSeed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_decommission(&signer_seed, &params_json)
        }
        "verify_decommission" => {
            only_keys(
                req,
                &[
                    "credential",
                    "publicKey",
                    "trustedAuthorities",
                    "issuerDid",
                    "mldsaKeys",
                    "requirePostQuantum",
                ],
            )?;
            let credential_json = json_arg(req, "credential")?;
            let public_key = bytes_arg(req, "publicKey")?;
            let trusted_authorities_json = opt_json_arg(req, "trustedAuthorities")?;
            let issuer_did = opt_str_arg(req, "issuerDid")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_decommission(
                &credential_json,
                &public_key,
                trusted_authorities_json.as_deref(),
                issuer_did.as_deref(),
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "check_conformance" => {
            only_keys(req, &["credentials", "profileId"])?;
            let credentials_json = json_arg(req, "credentials")?;
            let profile_id = str_arg(req, "profileId")?;
            rj::check_conformance(&credentials_json, &profile_id)
        }
        "report_digest" => {
            only_keys(req, &["report"])?;
            let report_json = json_arg(req, "report")?;
            Ok(Value::String(rj::report_digest(&report_json)?).to_string())
        }
        "build_conformance_attestation" => {
            only_keys(req, &["signerSeed", "params"])?;
            let signer_seed = bytes_arg(req, "signerSeed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_conformance_attestation(&signer_seed, &params_json)
        }
        "verify_conformance_attestation" => {
            only_keys(
                req,
                &[
                    "credential",
                    "publicKey",
                    "issuerDid",
                    "mldsaKeys",
                    "requirePostQuantum",
                ],
            )?;
            let credential_json = json_arg(req, "credential")?;
            let public_key = bytes_arg(req, "publicKey")?;
            let issuer_did = opt_str_arg(req, "issuerDid")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_conformance_attestation(
                &credential_json,
                &public_key,
                issuer_did.as_deref(),
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "sign_pq" => {
            only_keys(
                req,
                &[
                    "credential",
                    "ed25519Seed",
                    "mldsaSecret",
                    "mldsaPublic",
                    "created",
                ],
            )?;
            let credential_json = json_arg(req, "credential")?;
            let ed25519_seed = bytes_arg(req, "ed25519Seed")?;
            let mldsa_secret = bytes_arg(req, "mldsaSecret")?;
            let mldsa_public = bytes_arg(req, "mldsaPublic")?;
            let created = str_arg(req, "created")?;
            rj::sign_pq(
                &credential_json,
                &ed25519_seed,
                &mldsa_secret,
                &mldsa_public,
                &created,
            )
        }
        "is_pq" => {
            only_keys(req, &["credential"])?;
            let credential_json = json_arg(req, "credential")?;
            Ok(Value::Bool(rj::is_pq(&credential_json)?).to_string())
        }
        "verify_pq" => {
            only_keys(req, &["credential", "ed25519Public", "mldsaPublic"])?;
            let credential_json = json_arg(req, "credential")?;
            let ed25519_public = bytes_arg(req, "ed25519Public")?;
            let mldsa_public = bytes_arg(req, "mldsaPublic")?;
            Ok(Value::Bool(rj::verify_pq(
                &credential_json,
                &ed25519_public,
                &mldsa_public,
            )?)
            .to_string())
        }
        "verify_robot_credential" => {
            only_keys(
                req,
                &[
                    "credential",
                    "ed25519Public",
                    "mldsaPublic",
                    "issuerDid",
                    "requirePostQuantum",
                ],
            )?;
            let credential_json = json_arg(req, "credential")?;
            let ed25519_public = bytes_arg(req, "ed25519Public")?;
            let mldsa_public = opt_bytes_arg(req, "mldsaPublic")?;
            let issuer_did = opt_str_arg(req, "issuerDid")?;
            let require_post_quantum = match req.get("requirePostQuantum") {
                None | Some(Value::Null) => true,
                Some(Value::Bool(b)) => *b,
                Some(_) => {
                    return Err(CoreError::Json(
                        "requirePostQuantum must be true or false".into(),
                    ))
                }
            };
            Ok(Value::Bool(rj::verify_robot_credential(
                &credential_json,
                &ed25519_public,
                mldsa_public.as_deref().map(|b| &b[..]),
                issuer_did.as_deref(),
                &now,
                require_post_quantum,
            )?)
            .to_string())
        }
        "migrate_to_pq" => {
            only_keys(
                req,
                &[
                    "credential",
                    "ed25519Seed",
                    "mldsaSecret",
                    "mldsaPublic",
                    "created",
                ],
            )?;
            let credential_json = json_arg(req, "credential")?;
            let ed25519_seed = bytes_arg(req, "ed25519Seed")?;
            let mldsa_secret = bytes_arg(req, "mldsaSecret")?;
            let mldsa_public = bytes_arg(req, "mldsaPublic")?;
            let created = str_arg(req, "created")?;
            rj::migrate_to_pq(
                &credential_json,
                &ed25519_seed,
                &mldsa_secret,
                &mldsa_public,
                &created,
            )
        }
        "build_embodiment" => {
            only_keys(req, &["agentSeed", "params"])?;
            let agent_seed = bytes_arg(req, "agentSeed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_embodiment(&agent_seed, &params_json)
        }
        "verify_embodiment" => {
            only_keys(
                req,
                &[
                    "credential",
                    "agentPublicKey",
                    "issuerDid",
                    "mldsaKeys",
                    "requirePostQuantum",
                ],
            )?;
            let credential_json = json_arg(req, "credential")?;
            let agent_public_key = bytes_arg(req, "agentPublicKey")?;
            let issuer_did = opt_str_arg(req, "issuerDid")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_embodiment(
                &credential_json,
                &agent_public_key,
                issuer_did.as_deref(),
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "verify_continuity_chain" => {
            only_keys(
                req,
                &[
                    "params",
                    "agentPublicKey",
                    "mldsaKeys",
                    "requirePostQuantum",
                ],
            )?;
            let params_json = json_arg(req, "params")?;
            let agent_public_key = bytes_arg(req, "agentPublicKey")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_continuity_chain(
                &params_json,
                &agent_public_key,
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "check_no_fork" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            drop(req_value);
            rj::check_no_fork_with(&params_json, limits)
        }
        "build_handoff" => {
            only_keys(req, &["receiverSeed", "params"])?;
            let receiver_seed = bytes_arg(req, "receiverSeed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_handoff(&receiver_seed, &params_json)
        }
        "build_release" => {
            only_keys(req, &["releaserSeed", "params"])?;
            let releaser_seed = bytes_arg(req, "releaserSeed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_release(&releaser_seed, &params_json)
        }
        "verify_handoff" => {
            only_keys(
                req,
                &[
                    "credential",
                    "receiverPublicKey",
                    "issuerDid",
                    "mldsaKeys",
                    "requirePostQuantum",
                ],
            )?;
            let credential_json = json_arg(req, "credential")?;
            let receiver_public_key = bytes_arg(req, "receiverPublicKey")?;
            let issuer_did = opt_str_arg(req, "issuerDid")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_handoff(
                &credential_json,
                &receiver_public_key,
                issuer_did.as_deref(),
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "verify_handoff_chain" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_handoff_chain(&params_json, &now, post_quantum_json.as_deref())
        }
        "holder_at" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::holder_at(&params_json)
        }
        "locate_condition_change" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::locate_condition_change(&params_json)
        }
        "build_access_grant" => {
            only_keys(req, &["operatorSeed", "params"])?;
            let operator_seed = bytes_arg(req, "operatorSeed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_access_grant(&operator_seed, &params_json)
        }
        "verify_access_grant" => {
            only_keys(
                req,
                &[
                    "credential",
                    "operatorPublicKey",
                    "mldsaKeys",
                    "requirePostQuantum",
                ],
            )?;
            let credential_json = json_arg(req, "credential")?;
            let operator_public_key = bytes_arg(req, "operatorPublicKey")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_access_grant(
                &credential_json,
                &operator_public_key,
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "build_access_request" => {
            only_keys(req, &["robotSeed", "params"])?;
            let robot_seed = bytes_arg(req, "robotSeed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_access_request(&robot_seed, &params_json)
        }
        "authorize_access" => {
            only_keys(
                req,
                &[
                    "params",
                    "operatorPublicKey",
                    "robotPublicKey",
                    "mldsaKeys",
                    "requirePostQuantum",
                ],
            )?;
            let params_json = json_arg(req, "params")?;
            let operator_public_key = bytes_arg(req, "operatorPublicKey")?;
            let robot_public_key = bytes_arg(req, "robotPublicKey")?;
            let post_quantum_json = rule_arg(req)?;
            rj::authorize_access(
                &params_json,
                &operator_public_key,
                &robot_public_key,
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "attenuates_grant" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::attenuates_grant(&params_json)
        }
        "fusion_inputs_digest" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            Ok(Value::String(rj::fusion_inputs_digest(&params_json)?).to_string())
        }
        "hash_fused_output" => {
            only_keys(req, &["output"])?;
            let output = bytes_arg(req, "output")?;
            Ok(Value::String(rj::hash_fused_output(&output)).to_string())
        }
        "build_fused_attestation" => {
            only_keys(req, &["robotSeed", "params"])?;
            let robot_seed = bytes_arg(req, "robotSeed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_fused_attestation(&robot_seed, &params_json)
        }
        "verify_fused_attestation" => {
            only_keys(
                req,
                &[
                    "credential",
                    "publicKey",
                    "fusedOutputMb",
                    "issuerDid",
                    "mldsaKeys",
                    "requirePostQuantum",
                ],
            )?;
            let credential_json = json_arg(req, "credential")?;
            let public_key = bytes_arg(req, "publicKey")?;
            let fused_output_mb = opt_str_arg(req, "fusedOutputMb")?;
            let issuer_did = opt_str_arg(req, "issuerDid")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_fused_attestation(
                &credential_json,
                &public_key,
                fused_output_mb.as_deref(),
                issuer_did.as_deref(),
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "verify_fusion_inputs" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::verify_fusion_inputs(&params_json)
        }
        "build_wear_attestation" => {
            only_keys(req, &["robotSeed", "params"])?;
            let robot_seed = bytes_arg(req, "robotSeed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_wear_attestation(&robot_seed, &params_json)
        }
        "verify_wear_attestation" => {
            only_keys(
                req,
                &[
                    "credential",
                    "publicKey",
                    "issuerDid",
                    "mldsaKeys",
                    "requirePostQuantum",
                ],
            )?;
            let credential_json = json_arg(req, "credential")?;
            let public_key = bytes_arg(req, "publicKey")?;
            let issuer_did = opt_str_arg(req, "issuerDid")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_wear_attestation(
                &credential_json,
                &public_key,
                issuer_did.as_deref(),
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "verify_wear_chain" => {
            only_keys(
                req,
                &["params", "publicKey", "mldsaKeys", "requirePostQuantum"],
            )?;
            let params_json = json_arg(req, "params")?;
            let public_key = bytes_arg(req, "publicKey")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_wear_chain(
                &params_json,
                &public_key,
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "attenuate_for_wear" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::attenuate_for_wear(&params_json)
        }
        "hash_capture" => {
            only_keys(req, &["capture"])?;
            let capture = bytes_arg(req, "capture")?;
            Ok(Value::String(rj::hash_capture(&capture)).to_string())
        }
        "build_consent_token" => {
            only_keys(req, &["bystanderSeed", "params"])?;
            let bystander_seed = bytes_arg(req, "bystanderSeed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_consent_token(&bystander_seed, &params_json)
        }
        "verify_consent_token" => {
            only_keys(
                req,
                &[
                    "params",
                    "bystanderPublicKey",
                    "mldsaKeys",
                    "requirePostQuantum",
                ],
            )?;
            let params_json = json_arg(req, "params")?;
            let bystander_public_key = bytes_arg(req, "bystanderPublicKey")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_consent_token(
                &params_json,
                &bystander_public_key,
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "build_consent_evidence" => {
            only_keys(req, &["robotSeed", "params"])?;
            let robot_seed = bytes_arg(req, "robotSeed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_consent_evidence(&robot_seed, &params_json)
        }
        "verify_consent_evidence" => {
            only_keys(
                req,
                &[
                    "params",
                    "robotPublicKey",
                    "mldsaKeys",
                    "requirePostQuantum",
                ],
            )?;
            let params_json = json_arg(req, "params")?;
            let robot_public_key = bytes_arg(req, "robotPublicKey")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_consent_evidence(
                &params_json,
                &robot_public_key,
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "build_odd_credential" => {
            only_keys(req, &["operatorSeed", "params"])?;
            let operator_seed = bytes_arg(req, "operatorSeed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_odd_credential(&operator_seed, &params_json)
        }
        "verify_odd_credential" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_odd_credential(&params_json, &now, post_quantum_json.as_deref())
        }
        "check_in_domain" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::check_in_domain(&params_json)
        }
        "build_odd_conformance" => {
            only_keys(req, &["robotSeed", "params"])?;
            let robot_seed = bytes_arg(req, "robotSeed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_odd_conformance(&robot_seed, &params_json)
        }
        "verify_odd_conformance" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_odd_conformance(&params_json, &now, post_quantum_json.as_deref())
        }
        "build_human_handover" => {
            only_keys(req, &["robotSeed", "params"])?;
            let robot_seed = bytes_arg(req, "robotSeed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_human_handover(&robot_seed, &params_json)
        }
        "verify_human_handover" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_human_handover(&params_json, &now, post_quantum_json.as_deref())
        }
        "build_handover_ack" => {
            only_keys(req, &["recipientSeed", "params"])?;
            let recipient_seed = bytes_arg(req, "recipientSeed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_handover_ack(&recipient_seed, &params_json)
        }
        "verify_handover_ack" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_handover_ack(&params_json, &now, post_quantum_json.as_deref())
        }
        "build_validity_root" => {
            only_keys(req, &["authoritySeed", "params"])?;
            let authority_seed = bytes_arg(req, "authoritySeed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_validity_root(&authority_seed, &params_json)
        }
        "build_validity_witness" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::build_validity_witness(&params_json)
        }
        "verify_validity_witness" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_validity_witness(&params_json, &now, post_quantum_json.as_deref())
        }
        "evaluate_snapshot_freshness" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::evaluate_snapshot_freshness(&params_json, &now, post_quantum_json.as_deref())
        }
        "check_credential_status_signed" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::check_credential_status_signed(&params_json, &now, post_quantum_json.as_deref())
        }
        "verify_passport_summary" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_passport_summary(&params_json, &now, post_quantum_json.as_deref())
        }
        "build_swarm_membership" => {
            only_keys(req, &["seed", "params"])?;
            let seed = bytes_arg(req, "seed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_swarm_membership(&seed, &params_json)
        }
        "verify_swarm_membership" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_swarm_membership(&params_json, &now, post_quantum_json.as_deref())
        }
        "build_collective_action" => {
            only_keys(req, &["seed", "params"])?;
            let seed = bytes_arg(req, "seed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_collective_action(&seed, &params_json)
        }
        "verify_collective_action" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_collective_action(&params_json, &now, post_quantum_json.as_deref())
        }
        "build_control_handoff" => {
            only_keys(req, &["seed", "params"])?;
            let seed = bytes_arg(req, "seed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_control_handoff(&seed, &params_json)
        }
        "verify_control_handoff" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_control_handoff(&params_json, &now, post_quantum_json.as_deref())
        }
        "verify_control_chain" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_control_chain(&params_json, &now, post_quantum_json.as_deref())
        }
        "controller_at" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::controller_at(&params_json)
        }
        "check_control_continuity" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::check_control_continuity(&params_json)
        }
        "sparse_merkle_root" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::sparse_merkle_root(&params_json, &now)
        }
        "build_non_revocation_proof" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::build_non_revocation_proof(&params_json, &now)
        }
        "verify_non_revocation_proof" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::verify_non_revocation_proof(&params_json, &now)
        }
        "build_revocation_accumulator_root" => {
            only_keys(req, &["seed", "params"])?;
            let seed = bytes_arg(req, "seed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_revocation_accumulator_root(&seed, &params_json, &now)
        }
        "build_conditional_revocation" => {
            only_keys(req, &["seed", "params"])?;
            let seed = bytes_arg(req, "seed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_conditional_revocation(&seed, &params_json, &now)
        }
        "build_revocation_renewal" => {
            only_keys(req, &["seed", "params"])?;
            let seed = bytes_arg(req, "seed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_revocation_renewal(&seed, &params_json, &now)
        }
        "verify_conditional_revocation" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_conditional_revocation(&params_json, &now, post_quantum_json.as_deref())
        }
        "conditional_revocation_active" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::conditional_revocation_active(&params_json, &now, post_quantum_json.as_deref())
        }
        "verify_non_revocation" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_non_revocation(&params_json, &now, post_quantum_json.as_deref())
        }
        "bind_credential_to_bundle" => {
            only_keys(req, &["seed", "params"])?;
            let seed = bytes_arg(req, "seed")?;
            let params_json = json_arg(req, "params")?;
            rj::bind_credential_to_bundle(&seed, &params_json, &now)
        }
        "build_custody_transfer" => {
            only_keys(req, &["seed", "params"])?;
            let seed = bytes_arg(req, "seed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_custody_transfer(&seed, &params_json, &now)
        }
        "verify_bundle_trust" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_bundle_trust(&params_json, &now, post_quantum_json.as_deref())
        }
        "verify_custody_transfer" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_custody_transfer(&params_json, &now, post_quantum_json.as_deref())
        }
        "custody_chain_ok" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::custody_chain_ok(&params_json, &now, post_quantum_json.as_deref())
        }
        "build_time_quality_attestation" => {
            only_keys(req, &["seed", "params"])?;
            let seed = bytes_arg(req, "seed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_time_quality_attestation(&seed, &params_json, &now)
        }
        "verify_time_quality_attestation" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_time_quality_attestation(&params_json, &now, post_quantum_json.as_deref())
        }
        "time_quality_permits" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::time_quality_permits(&params_json, &now)
        }
        "schedule_problem" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::schedule_problem(&params_json, &now)
        }
        "build_autonomy_schedule" => {
            only_keys(req, &["seed", "params"])?;
            let seed = bytes_arg(req, "seed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_autonomy_schedule(&seed, &params_json, &now)
        }
        "verify_autonomy_schedule" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_autonomy_schedule(&params_json, &now, post_quantum_json.as_deref())
        }
        "select_envelope" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::select_envelope(&params_json, &now)
        }
        "autonomy_permits" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::autonomy_permits(&params_json, &now)
        }
        "integrity_attestation_hash" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::integrity_attestation_hash(&params_json, &now)
        }
        "build_integrity_risk_attestation" => {
            only_keys(req, &["seed", "params"])?;
            let seed = bytes_arg(req, "seed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_integrity_risk_attestation(&seed, &params_json, &now)
        }
        "verify_integrity_risk_attestation" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_integrity_risk_attestation(&params_json, &now, post_quantum_json.as_deref())
        }
        "verify_integrity_chain" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_integrity_chain(&params_json, &now, post_quantum_json.as_deref())
        }
        "integrity_authority_level" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::integrity_authority_level(&params_json, &now)
        }
        "build_freshness_token" => {
            only_keys(req, &["seed", "params"])?;
            let seed = bytes_arg(req, "seed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_freshness_token(&seed, &params_json, &now)
        }
        "verify_freshness_token" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_freshness_token(&params_json, &now, post_quantum_json.as_deref())
        }
        "epoch_gap_budget" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::epoch_gap_budget(&params_json, &now)
        }
        "epoch_acceptable" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::epoch_acceptable(&params_json, &now)
        }
        "nonce_acceptable" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::nonce_acceptable(&params_json, &now)
        }
        "decay_weight" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::decay_weight(&params_json, &now)
        }
        "decay_permits" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::decay_permits(&params_json, &now)
        }
        "region_contains" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::region_contains(&params_json, &now)
        }
        "region_attenuates" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::region_attenuates(&params_json, &now)
        }
        "build_geoscoped_grant" => {
            only_keys(req, &["seed", "params"])?;
            let seed = bytes_arg(req, "seed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_geoscoped_grant(&seed, &params_json, &now)
        }
        "verify_geoscoped_grant" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_geoscoped_grant(&params_json, &now, post_quantum_json.as_deref())
        }
        "verify_geoscoped_sub_grant" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_geoscoped_sub_grant(&params_json, &now, post_quantum_json.as_deref())
        }
        "geoscope_permits" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::geoscope_permits(&params_json, &now)
        }
        "build_range_observation" => {
            only_keys(req, &["seed", "params"])?;
            let seed = bytes_arg(req, "seed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_range_observation(&seed, &params_json, &now)
        }
        "verify_range_observation" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_range_observation(&params_json, &now, post_quantum_json.as_deref())
        }
        "count_consistent" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::count_consistent(&params_json, &now, post_quantum_json.as_deref())
        }
        "location_confirmed" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::location_confirmed(&params_json, &now, post_quantum_json.as_deref())
        }
        "build_proof_of_location" => {
            only_keys(req, &["seed", "params"])?;
            let seed = bytes_arg(req, "seed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_proof_of_location(&seed, &params_json, &now)
        }
        "kinematically_reachable" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::kinematically_reachable(&params_json, &now)
        }
        "within_beam" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::within_beam(&params_json, &now)
        }
        "build_beam_presence" => {
            only_keys(req, &["seed", "params"])?;
            let seed = bytes_arg(req, "seed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_beam_presence(&seed, &params_json, &now)
        }
        "verify_beam_presence" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_beam_presence(&params_json, &now, post_quantum_json.as_deref())
        }
        "propagate_two_body" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::propagate_two_body(&params_json, &now)
        }
        "reachable_two_body" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::reachable_two_body(&params_json, &now)
        }
        "build_perception_claim" => {
            only_keys(req, &["seed", "params"])?;
            let seed = bytes_arg(req, "seed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_perception_claim(&seed, &params_json, &now)
        }
        "verify_perception_claim" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_perception_claim(&params_json, &now, post_quantum_json.as_deref())
        }
        "cross_check_perception" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::cross_check_perception(&params_json, &now, post_quantum_json.as_deref())
        }
        "build_interaction_attestation" => {
            only_keys(req, &["seed", "params"])?;
            let seed = bytes_arg(req, "seed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_interaction_attestation(&seed, &params_json, &now)
        }
        "verify_interaction_attestation" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_interaction_attestation(&params_json, &now, post_quantum_json.as_deref())
        }
        "node_standing" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::node_standing(&params_json, &now, post_quantum_json.as_deref())
        }
        "expected_range_m" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::expected_range_m(&params_json, &now)
        }
        "radial_velocity_mps" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::radial_velocity_mps(&params_json, &now)
        }
        "expected_doppler_hz" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::expected_doppler_hz(&params_json, &now)
        }
        "check_presence" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::check_presence(&params_json, &now)
        }
        "build_presence_attestation" => {
            only_keys(req, &["seed", "params"])?;
            let seed = bytes_arg(req, "seed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_presence_attestation(&seed, &params_json, &now)
        }
        "verify_presence_attestation" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_presence_attestation(&params_json, &now, post_quantum_json.as_deref())
        }
        "provenance_attestation_id" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::provenance_attestation_id(&params_json, &now)
        }
        "verify_provenance_chain" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_provenance_chain(&params_json, &now, post_quantum_json.as_deref())
        }
        "build_distress_attestation" => {
            only_keys(req, &["seed", "params"])?;
            let seed = bytes_arg(req, "seed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_distress_attestation(&seed, &params_json, &now)
        }
        "verify_distress_attestation" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_distress_attestation(&params_json, &now, post_quantum_json.as_deref())
        }
        "is_quarantined" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::is_quarantined(&params_json, &now, post_quantum_json.as_deref())
        }
        "build_trust_state_update" => {
            only_keys(req, &["seed", "params"])?;
            let seed = bytes_arg(req, "seed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_trust_state_update(&seed, &params_json, &now)
        }
        "verify_trust_state_update" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_trust_state_update(&params_json, &now, post_quantum_json.as_deref())
        }
        "accept_trust_state_update" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::accept_trust_state_update(&params_json, &now, post_quantum_json.as_deref())
        }
        "build_key_continuity_predelegation" => {
            only_keys(req, &["seed", "params"])?;
            let seed = bytes_arg(req, "seed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_key_continuity_predelegation(&seed, &params_json, &now)
        }
        "build_continuity_approval" => {
            only_keys(req, &["seed", "params"])?;
            let seed = bytes_arg(req, "seed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_continuity_approval(&seed, &params_json, &now)
        }
        "verify_key_continuity" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_key_continuity(&params_json, &now, post_quantum_json.as_deref())
        }
        "preserves_or_narrows" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::preserves_or_narrows(&params_json, &now)
        }
        "build_robot_identity" => {
            only_keys(req, &["seed", "params"])?;
            let seed = bytes_arg(req, "seed")?;
            let params_json = json_arg(req, "params")?;
            rj::build_robot_identity(&seed, &params_json, &now)
        }
        "verify_robot_identity_chain" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::verify_robot_identity_chain(&params_json, &now)
        }
        "verify_chain_against_head" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            drop(req_value);
            rj::verify_chain_against_head_with(&params_json, &now, limits)
        }
        "validate_safety_summary" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::validate_safety_summary(&params_json, &now)
        }
        "verify_robotics_credential" => {
            only_keys(
                req,
                &["params", "publicKey", "mldsaKeys", "requirePostQuantum"],
            )?;
            let params_json = json_arg(req, "params")?;
            let public_key = bytes_arg(req, "publicKey")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_robotics_credential(
                &params_json,
                &public_key,
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "collect_verified" => {
            only_keys(
                req,
                &["params", "publicKey", "mldsaKeys", "requirePostQuantum"],
            )?;
            let params_json = json_arg(req, "params")?;
            let public_key = bytes_arg(req, "publicKey")?;
            let post_quantum_json = rule_arg(req)?;
            rj::collect_verified(
                &params_json,
                &public_key,
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "verify_safety_record_params" => {
            only_keys(
                req,
                &["params", "publicKey", "mldsaKeys", "requirePostQuantum"],
            )?;
            let params_json = json_arg(req, "params")?;
            let public_key = bytes_arg(req, "publicKey")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_safety_record_params(
                &params_json,
                &public_key,
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "verify_conformance_attestation_params" => {
            only_keys(
                req,
                &["params", "publicKey", "mldsaKeys", "requirePostQuantum"],
            )?;
            let params_json = json_arg(req, "params")?;
            let public_key = bytes_arg(req, "publicKey")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_conformance_attestation_params(
                &params_json,
                &public_key,
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "verify_delegation_lease_params" => {
            only_keys(
                req,
                &["params", "publicKey", "mldsaKeys", "requirePostQuantum"],
            )?;
            let params_json = json_arg(req, "params")?;
            let public_key = bytes_arg(req, "publicKey")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_delegation_lease_params(
                &params_json,
                &public_key,
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "verify_decommission_params" => {
            only_keys(
                req,
                &["params", "publicKey", "mldsaKeys", "requirePostQuantum"],
            )?;
            let params_json = json_arg(req, "params")?;
            let public_key = bytes_arg(req, "publicKey")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_decommission_params(
                &params_json,
                &public_key,
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "verify_embodiment_params" => {
            only_keys(
                req,
                &["params", "publicKey", "mldsaKeys", "requirePostQuantum"],
            )?;
            let params_json = json_arg(req, "params")?;
            let public_key = bytes_arg(req, "publicKey")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_embodiment_params(
                &params_json,
                &public_key,
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "verify_handoff_params" => {
            only_keys(
                req,
                &["params", "publicKey", "mldsaKeys", "requirePostQuantum"],
            )?;
            let params_json = json_arg(req, "params")?;
            let public_key = bytes_arg(req, "publicKey")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_handoff_params(
                &params_json,
                &public_key,
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "verify_accept_params" => {
            only_keys(
                req,
                &[
                    "params",
                    "acceptPublicKey",
                    "mldsaKeys",
                    "requirePostQuantum",
                ],
            )?;
            let params_json = json_arg(req, "params")?;
            let accept_public_key = bytes_arg(req, "acceptPublicKey")?;
            let post_quantum_json = rule_arg(req)?;
            rj::verify_accept_params(
                &params_json,
                &accept_public_key,
                &now,
                post_quantum_json.as_deref(),
            )
        }
        "trust_policy_is_trusted" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            Ok(Value::Bool(rj::trust_policy_is_trusted(&params_json)?).to_string())
        }
        "is_live_params" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            Ok(Value::Bool(rj::is_live_params(&params_json, &now)?).to_string())
        }
        "motion_digest_problem" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::motion_digest_problem(&params_json)
        }
        "blackbox_append" => {
            only_keys(req, &["key", "nonce", "params"])?;
            let key = bytes_arg(req, "key")?;
            let nonce = opt_bytes_arg(req, "nonce")?;
            let params_json = json_arg(req, "params")?;
            rj::blackbox_append(&key, nonce.as_deref().map(|b| &b[..]), &params_json)
        }
        "scope_problems" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::scope_problems(&params_json)
        }
        "parse_hm" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::parse_hm(&params_json)
        }
        "handover_in_envelope" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            Ok(Value::Bool(rj::handover_in_envelope(&params_json)?).to_string())
        }
        "tier_defaults" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::tier_defaults(&params_json)
        }
        "evaluate_freshness" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::evaluate_freshness(&params_json, &now)
        }
        "verify_status_list_signature" => {
            only_keys(req, &["params", "mldsaKeys", "requirePostQuantum"])?;
            let params_json = json_arg(req, "params")?;
            let post_quantum_json = rule_arg(req)?;
            Ok(Value::Bool(rj::verify_status_list_signature(
                &params_json,
                &now,
                post_quantum_json.as_deref(),
            )?)
            .to_string())
        }
        "proof_reference" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::proof_reference(&params_json)
        }
        "conformance_profile" => {
            only_keys(req, &["params"])?;
            let params_json = json_arg(req, "params")?;
            rj::conformance_profile(&params_json)
        }
        "verify_log_segment" => {
            only_keys(
                req,
                &[
                    "entries",
                    "state",
                    "genesisPrevHash",
                    "stateKey",
                    "historyId",
                ],
            )?;
            let entries_json = json_arg(req, "entries")?;
            let state_json = opt_json_arg(req, "state")?;
            let genesis_prev_hash = opt_str_arg(req, "genesisPrevHash")?;
            let state_key = opt_bytes_arg(req, "stateKey")?;
            let history = history_arg(req)?;
            drop(req_value);
            rj::verify_log_segment_with(
                &entries_json,
                state_json.as_deref(),
                genesis_prev_hash.as_deref(),
                state_key.as_deref().map(|b| &b[..]),
                history.as_deref(),
                limits,
            )
        }
        "finish_log_segments" => {
            only_keys(req, &["state", "head", "count", "stateKey", "historyId"])?;
            let state_json = json_arg(req, "state")?;
            let head_json = opt_json_arg(req, "head")?;
            let count_json = opt_json_arg(req, "count")?;
            let state_key = opt_bytes_arg(req, "stateKey")?;
            let history = history_arg(req)?;
            drop(req_value);
            rj::finish_log_segments_with(
                &state_json,
                head_json.as_deref(),
                count_json.as_deref(),
                state_key.as_deref().map(|b| &b[..]),
                history.as_deref(),
                limits,
            )
        }
        "finish_log_segments_head" => {
            only_keys(
                req,
                &[
                    "state",
                    "head",
                    "robotPub",
                    "issuerDid",
                    "stateKey",
                    "mldsaKeys",
                    "requirePostQuantum",
                    "historyId",
                ],
            )?;
            let state_json = json_arg(req, "state")?;
            let head_json = json_arg(req, "head")?;
            let robot_pub = bytes_arg(req, "robotPub")?;
            let issuer_did = opt_str_arg(req, "issuerDid")?;
            let state_key = opt_bytes_arg(req, "stateKey")?;
            let post_quantum_json = rule_arg(req)?;
            let history = history_arg(req)?;
            drop(req_value);
            rj::finish_log_segments_head_with(
                &state_json,
                &head_json,
                &robot_pub,
                issuer_did.as_deref(),
                state_key.as_deref().map(|b| &b[..]),
                history.as_deref(),
                &now,
                post_quantum_json.as_deref(),
                limits,
            )
        }
        "check_no_fork_segment" => {
            only_keys(req, &["embodiments", "state", "stateKey", "historyId"])?;
            let embodiments_json = json_arg(req, "embodiments")?;
            let state_json = opt_json_arg(req, "state")?;
            let state_key = opt_bytes_arg(req, "stateKey")?;
            let history = history_arg(req)?;
            drop(req_value);
            rj::check_no_fork_segment_with(
                &embodiments_json,
                state_json.as_deref(),
                state_key.as_deref().map(|b| &b[..]),
                history.as_deref(),
                limits,
            )
        }
        _ => Err(CoreError::Json(format!(
            "no robotics entry point named {name:?}"
        ))),
    }
}

/// The facades that read a whole log or history.
pub const LONG_FACADES: &[&str] = &[
    "check_no_fork",
    "verify_blackbox_chain",
    "verify_blackbox_head",
    "verify_chain_against_head",
    "verify_perception_log",
    "verify_safety_log",
    "verify_log_segment",
    "finish_log_segments",
    "finish_log_segments_head",
    "check_no_fork_segment",
];

/// The builders and the request member that carries their seed.
pub const SEED_FIELDS: &[(&str, &str)] = &[
    ("mint_robot_identity", "robotSeed"),
    ("build_provenance_attestation", "signerSeed"),
    ("build_physical_scope_credential", "signerSeed"),
    ("build_hello", "signerSeed"),
    ("build_accept", "signerSeed"),
    ("build_confirm", "signerSeed"),
    ("build_killswitch_credential", "authoritySeed"),
    ("build_blackbox_head", "robotSeed"),
    ("build_safety_evidence", "signerSeed"),
    ("build_passport", "signerSeed"),
    ("build_robot_heartbeat", "robotSeed"),
    ("attach_credential_status", "signerSeed"),
    ("build_safety_record", "signerSeed"),
    ("build_perception_attestation", "robotSeed"),
    ("build_delegation_lease", "signerSeed"),
    ("build_action_approval", "approverSeed"),
    ("build_ownership_transfer", "currentOwnerSeed"),
    ("build_custody_head", "robotSeed"),
    ("build_key_rotation", "oldKeySeed"),
    ("build_decommission", "signerSeed"),
    ("build_conformance_attestation", "signerSeed"),
    ("build_embodiment", "agentSeed"),
    ("build_handoff", "receiverSeed"),
    ("build_release", "releaserSeed"),
    ("build_access_grant", "operatorSeed"),
    ("build_access_request", "robotSeed"),
    ("build_fused_attestation", "robotSeed"),
    ("build_wear_attestation", "robotSeed"),
    ("build_consent_token", "bystanderSeed"),
    ("build_consent_evidence", "robotSeed"),
    ("build_odd_credential", "operatorSeed"),
    ("build_odd_conformance", "robotSeed"),
    ("build_human_handover", "robotSeed"),
    ("build_handover_ack", "recipientSeed"),
    ("build_validity_root", "authoritySeed"),
    ("build_swarm_membership", "seed"),
    ("build_collective_action", "seed"),
    ("build_control_handoff", "seed"),
    ("build_revocation_accumulator_root", "seed"),
    ("build_conditional_revocation", "seed"),
    ("build_revocation_renewal", "seed"),
    ("bind_credential_to_bundle", "seed"),
    ("build_custody_transfer", "seed"),
    ("build_time_quality_attestation", "seed"),
    ("build_autonomy_schedule", "seed"),
    ("build_integrity_risk_attestation", "seed"),
    ("build_freshness_token", "seed"),
    ("build_geoscoped_grant", "seed"),
    ("build_range_observation", "seed"),
    ("build_proof_of_location", "seed"),
    ("build_beam_presence", "seed"),
    ("build_perception_claim", "seed"),
    ("build_interaction_attestation", "seed"),
    ("build_presence_attestation", "seed"),
    ("build_distress_attestation", "seed"),
    ("build_trust_state_update", "seed"),
    ("build_key_continuity_predelegation", "seed"),
    ("build_continuity_approval", "seed"),
    ("build_robot_identity", "seed"),
];
