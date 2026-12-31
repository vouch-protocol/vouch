//! What the public functions and structs of 5.0.0 looked like to a program that
//! uses them, for the modules that sign and check records. A program written
//! for 5.0.0 compiles with this version: each function is named here with the
//! arguments and the answer it had, and each struct is taken apart and built
//! with the fields it had.
#![cfg(feature = "sdk")]
#![allow(unused_imports)]

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use serde_json::{Map, Value};
use vouch_core::data_integrity::BuildProofOptions;
use vouch_core::error::Result;

#[test]
fn audit_trail() {
    use vouch_core::audit_trail::*;
    let _: fn(&ChainState, NewEntry) -> Result<(String, ChainState)> = append;
    let _: fn(&str, &[u8]) -> core::result::Result<ChainState, Vec<String>> = check_head;
    let _: fn(
        &str,
        Option<&ChainState>,
        &[ChainState],
        Option<&HeadToCheck<'_>>,
    ) -> Result<TrailCheck> = check_text;
    let _: fn(
        &ChainState,
        &str,
    ) -> core::result::Result<(ChainState, Map<String, Value>), LineProblem> = read_entry;
    let _: fn(&ChainState, &str) -> core::result::Result<ChainState, LineProblem> = read_line;
    let _: fn(&str, Option<&[u8; 32]>) -> ExportCheck = verify_export;
    let _: fn(&str, Option<&[u8; 32]>) -> OversightCheck = verify_oversight;
    let _ = |held: ChainState| {
        let ChainState { count, head } = held;
        ChainState { count, head }
    };
    let _ = |held: ExportCheck| {
        let ExportCheck {
            reasons,
            state,
            exported_by,
        } = held;
        ExportCheck {
            reasons,
            state,
            exported_by,
        }
    };
    fn _head_to_check<'a>(held: HeadToCheck<'a>) -> HeadToCheck<'a> {
        let HeadToCheck { document, key } = held;
        HeadToCheck { document, key }
    }
    let _ = |held: NewEntry| {
        let NewEntry {
            timestamp,
            action,
            actor,
            resource,
            decision,
            metadata,
        } = held;
        NewEntry {
            timestamp,
            action,
            actor,
            resource,
            decision,
            metadata,
        }
    };
    let _ = |held: OversightCheck| {
        let OversightCheck {
            reasons,
            issuer_is_reviewer,
            subject,
        } = held;
        OversightCheck {
            reasons,
            issuer_is_reviewer,
            subject,
        }
    };
    let _ = |held: TrailCheck| {
        let TrailCheck {
            ok,
            reasons,
            broken_at,
            malformed_line,
            state,
            proven_count,
            signed_by,
        } = held;
        TrailCheck {
            ok,
            reasons,
            broken_at,
            malformed_line,
            state,
            proven_count,
            signed_by,
        }
    };
    let _: fn() -> ChainState = ChainState::genesis;
}

#[test]
fn authority_state() {
    use vouch_core::authority_state::*;
    use vouch_core::credentials::VerifyResult;
    let _: fn(&Value) -> Result<String> = authority_state_digest;
    let _: fn(&str) -> Result<String> = authority_state_digest_text;
    let _: fn(&BuildAuthorityStateOptions) -> Result<Value> = build_authority_state;
    let _: fn(
        Option<&Value>,
        &BTreeMap<String, Vec<u8>>,
        Option<&Value>,
        Option<&str>,
        &str,
        i64,
    ) -> Result<core::result::Result<AuthorityStatePassport, &'static str>> =
        check_attached_authority_state;
    let _: fn(
        Option<&str>,
        &BTreeMap<String, Vec<u8>>,
        Option<&Value>,
        Option<&str>,
        &str,
        i64,
    ) -> Result<core::result::Result<AuthorityStatePassport, &'static str>> =
        check_attached_authority_state_text;
    let _: fn(&str) -> Result<()> = check_epoch_literal;
    let _: fn(&Value, i64, &str, &str, i128) -> Vec<u8> = cosign_signing_input;
    let _: fn(&str) -> Option<Vec<u8>> = did_key_ed25519;
    let _: fn(
        &str,
        Option<i64>,
        Option<i64>,
        Option<&str>,
        Option<bool>,
    ) -> Result<AuthorityFreshnessVerdict> = evaluate_authority_freshness;
    let _: fn(
        &str,
        Option<i64>,
        Option<i64>,
        Option<&str>,
        Option<bool>,
        &BTreeMap<String, FreshnessRule>,
    ) -> Result<AuthorityFreshnessVerdict> = evaluate_authority_freshness_with;
    let _: fn(&Value) -> Result<Value> = freshness_json;
    let _: fn(&str) -> FreshnessRule = freshness_rule;
    let _: fn(&Value) -> Option<LivePassAuthority> = live_pass_authority;
    let _: fn(&Value) -> Option<i64> = live_pass_authority_epoch;
    let _: fn(&Value) -> Value = live_pass_authority_json;
    let _: fn(&Value) -> Option<String> = live_pass_authority_problem;
    let _: fn(&str) -> Result<Value> = parse_authority_state_text;
    let _: fn(&str) -> Result<Value> = parse_json_no_duplicates;
    let _: fn(&Value) -> Result<i64> = read_authority_epoch;
    let _: fn(&Value) -> Result<String> = read_authority_status;
    let _: fn(&Value) -> Result<Value> = rules_json;
    let _: fn(&BuildAuthorityStateOptions, &[u8], &BuildProofOptions) -> Result<Value> =
        sign_authority_state;
    let _: fn(&Value) -> Result<BTreeMap<String, Vec<u8>>> = trusted_authorities_from_json;
    let _: fn(&[(String, Option<Vec<u8>>)]) -> Result<BTreeMap<String, Vec<u8>>> =
        trusted_authority_keys;
    let _: fn(&Value, &[u8], &str, i64) -> Result<VerifyResult> = verify;
    let _: fn(
        &Value,
        Option<&[u8]>,
        Option<&BTreeMap<String, Vec<u8>>>,
        Option<&str>,
        &str,
        i64,
    ) -> Result<Option<AuthorityStatePassport>> = verify_authority_state_bound;
    let _: fn(
        &str,
        Option<&[u8]>,
        Option<&BTreeMap<String, Vec<u8>>>,
        Option<&str>,
        &str,
        i64,
    ) -> Result<Option<AuthorityStatePassport>> = verify_authority_state_bound_text;
    let _ = |held: AuthorityFreshnessVerdict| {
        let AuthorityFreshnessVerdict {
            allow,
            tier,
            reason,
        } = held;
        AuthorityFreshnessVerdict {
            allow,
            tier,
            reason,
        }
    };
    let _ = |held: AuthorityStatePassport| {
        let AuthorityStatePassport {
            issuer_did,
            subject_did,
            authority_epoch,
            status,
            valid_from,
            valid_until,
        } = held;
        AuthorityStatePassport {
            issuer_did,
            subject_did,
            authority_epoch,
            status,
            valid_from,
            valid_until,
        }
    };
    let _ = |held: BuildAuthorityStateOptions| {
        let BuildAuthorityStateOptions {
            issuer_did,
            credential_id,
            authority_epoch,
            status,
            valid_from,
            valid_until,
            subject_did,
        } = held;
        BuildAuthorityStateOptions {
            issuer_did,
            credential_id,
            authority_epoch,
            status,
            valid_from,
            valid_until,
            subject_did,
        }
    };
    let _ = |held: FreshnessRule| {
        let FreshnessRule {
            enforce_epoch,
            require_live_cosign,
        } = held;
        FreshnessRule {
            enforce_epoch,
            require_live_cosign,
        }
    };
    let _ = |held: LivePassAuthority| {
        let LivePassAuthority {
            digest,
            epoch,
            status,
            issuer,
        } = held;
        LivePassAuthority {
            digest,
            epoch,
            status,
            issuer,
        }
    };
    let _: fn(&AuthorityStatePassport) -> bool = AuthorityStatePassport::is_active;
    let _: fn(&AuthorityStatePassport) -> Value = AuthorityStatePassport::to_json;
}

#[test]
fn capability() {
    use vouch_core::capability::*;
    let _: fn(&LinkSigner, &NewLink) -> Result<Value> = build_capability;
    let _: fn(&Value) -> bool = caveat_well_formed;
    let _: fn(&[Value]) -> Result<Vec<Value>> = chain_caveats;
    let _: fn(&Value, &Value) -> Option<String> = evaluate_caveat;
    let _: fn(&CapabilityCheck, Answers) -> Result<Verdict> = verify_capability;
    fn _answers<'a>(held: Answers<'a>) -> Answers<'a> {
        let Answers { keys, revoked } = held;
        Answers { keys, revoked }
    }
    let _ = |held: Ask| {
        let Ask { keys, revoked } = held;
        Ask { keys, revoked }
    };
    fn _capability_check<'a>(held: CapabilityCheck<'a>) -> CapabilityCheck<'a> {
        let CapabilityCheck {
            chain,
            context,
            trusted_root,
            max_caveats,
            now,
            clock_skew_seconds,
        } = held;
        CapabilityCheck {
            chain,
            context,
            trusted_root,
            max_caveats,
            now,
            clock_skew_seconds,
        }
    }
    fn _link_signer<'a>(held: LinkSigner<'a>) -> LinkSigner<'a> {
        let LinkSigner {
            did,
            verification_method,
            seed,
        } = held;
        LinkSigner {
            did,
            verification_method,
            seed,
        }
    }
    let _ = |held: NewLink| {
        let NewLink {
            to,
            attenuation,
            caveats,
            parent,
            credential_id,
            valid_seconds,
            valid_from,
            now,
        } = held;
        NewLink {
            to,
            attenuation,
            caveats,
            parent,
            credential_id,
            valid_seconds,
            valid_from,
            now,
        }
    };
}

#[test]
fn deliberation() {
    use vouch_core::deliberation::*;
    let _: fn(&Value) -> Result<String> = action_digest;
    let _: fn(&Value) -> Result<String> = announcement_digest;
    let _: fn(Option<&Value>) -> bool = requires_window;
}

#[test]
fn heartbeat_vitals() {
    use vouch_core::heartbeat_vitals::*;
    let _: fn(
        &Map<String, Value>,
        &Map<String, Value>,
        &[u8],
        &[u8],
    ) -> Result<Map<String, Value>> = attach_live_pass_signature;
    let _: fn(&Map<String, Value>) -> bool = is_latched;
    let _: fn(&Map<String, Value>, &str, &str) -> Result<(Map<String, Value>, [u8; 64])> =
        live_pass_to_sign;
    let _: fn(&str, usize) -> String = plain;
    let _: fn(&[String]) -> String = refusal_words;
    let _: fn(&str, &str) -> String = session_key;
    let _ = |held: Verdict| {
        let Verdict {
            ok,
            reasons,
            warnings,
            evidence,
            equivocation,
            lineage_head,
            live_pass,
        } = held;
        Verdict {
            ok,
            reasons,
            warnings,
            evidence,
            equivocation,
            lineage_head,
            live_pass,
        }
    };
    let _ = |held: VitalsSettings| {
        let VitalsSettings {
            did,
            interval,
            max_missed,
            live_pass_validity,
            require_audience,
            quorum_members,
            initial_trust,
            decay_lambda,
            max_ttl,
            scope,
            max_request_age,
            require_action_leaf_hashes,
            clock_skew,
            session_lineage,
            trusted,
            max_authority_state_seconds,
            lapse_requires_reset,
            max_sessions,
            agents,
            accept_any_did_key,
            agent_keys,
            revoked,
            refuse_own,
            own_key,
            verification_method,
            given,
        } = held;
        VitalsSettings {
            did,
            interval,
            max_missed,
            live_pass_validity,
            require_audience,
            quorum_members,
            initial_trust,
            decay_lambda,
            max_ttl,
            scope,
            max_request_age,
            require_action_leaf_hashes,
            clock_skew,
            session_lineage,
            trusted,
            max_authority_state_seconds,
            lapse_requires_reset,
            max_sessions,
            agents,
            accept_any_did_key,
            agent_keys,
            revoked,
            refuse_own,
            own_key,
            verification_method,
            given,
        }
    };
    let _: fn(&mut SessionStore, &str) = SessionStore::delete;
    let _: fn(&mut SessionStore, &str, f64) -> Option<Map<String, Value>> = SessionStore::get;
    let _: fn(&mut SessionStore, f64) -> Vec<String> = SessionStore::known_sessions;
    let _: fn(
        &mut SessionStore,
        &str,
        &Map<String, Value>,
        f64,
    ) -> core::result::Result<(), &'static str> = SessionStore::put;
    let _: fn(&Verdict) -> Value = Verdict::to_json;
    let _: fn(&mut VitalsService, &Value, i128) -> Verdict = VitalsService::check;
    let _: fn(&mut VitalsService, &str, i128) -> Verdict = VitalsService::check_text;
    let _: fn(&VitalsService) -> &str = VitalsService::did;
    let _: fn(&Value) -> Result<VitalsService> = VitalsService::from_json;
    let _: fn(&mut VitalsService, i128) -> Vec<String> = VitalsService::known_sessions;
    let _: fn(&VitalsService, &str) -> Value = VitalsService::lineage_view;
    let _: fn(&mut VitalsService, &str) -> Result<()> = VitalsService::load_journal;
    let _: fn(VitalsSettings, i128) -> VitalsService = VitalsService::new;
    let _: fn(&mut VitalsService, &Value, i128) -> (bool, String) =
        VitalsService::push_authority_state;
    let _: fn(&mut VitalsService, &str, Option<&str>) -> usize = VitalsService::reset_authority;
    let _: fn(&mut VitalsService, &str, &str, i128) -> bool = VitalsService::reset_session;
    let _: fn(&mut VitalsService, &str, &str) -> Result<bool> = VitalsService::rotate_agent_key;
    let _: fn(&mut VitalsService, &str, &str, i128) -> Option<Map<String, Value>> =
        VitalsService::session_state;
    let _: fn(&mut VitalsService) -> Vec<String> = VitalsService::take_journal;
    let _: fn(&VitalsService) -> Value = VitalsService::to_json;
    let _: fn(&Value) -> Result<VitalsSettings> = VitalsSettings::from_json;
    let _: fn(&VitalsSettings) -> f64 = VitalsSettings::session_evict_seconds;
    let _: fn(&VitalsSettings) -> f64 = VitalsSettings::session_idle_seconds;
}

#[test]
fn hybrid() {
    use vouch_core::data_integrity::DiHash;
    use vouch_core::hybrid::*;
    use vouch_core::pq::{MlDsaKeyPair, MlDsaLevel};
    use vouch_core::slh::SlhDsa128KeyPair;
    let _: fn(&Value, &[u8], &MlDsaKeyPair, &str, &str, &str) -> Result<Value> = build_dual_proof;
    let _: fn(
        &Value,
        &[u8],
        &str,
        Option<PqSigner<'_, MlDsaKeyPair>>,
        Option<PqSigner<'_, SlhDsa128KeyPair>>,
        &str,
    ) -> Result<Value> = build_proof_set;
    let _: fn(MlDsaLevel, &str) -> Result<Vec<u8>> = decode_mldsa_proof_value;
    let _: fn(&str) -> Result<Vec<u8>> = decode_slhdsa128_proof_value;
    let _: fn(&[u8]) -> Result<[u8; 32]> = ed25519_public_from_seed;
    let _: fn(&Value, &str) -> Result<Option<Vec<u8>>> = mldsa_public_of;
    let _: fn(&Value) -> bool = names_undefined_suite;
    let _: fn(&Value) -> Vec<Suite> = proof_suites;
    let _: fn(&Value, bool) -> Result<Option<MlDsaKeyPair>> = record_signer;
    let _: fn(&Value) -> Result<bool> = require_post_quantum_of;
    let _: fn(&Value) -> Result<Vec<Suite>> = required_suites_from_json;
    let _: fn(&[Value]) -> Option<SetMembers<'_>> = set_members;
    let _: fn(&Value, &[u8], &MlDsaKeyPair, &str, &str, &str) -> Result<Value> = sign_dual;
    let _: fn(&Value, &[u8], &str, Option<&MlDsaKeyPair>, &str) -> Result<Value> = sign_record;
    let _: fn(
        &Value,
        &[u8],
        &str,
        Option<PqSigner<'_, MlDsaKeyPair>>,
        Option<PqSigner<'_, SlhDsa128KeyPair>>,
        &str,
    ) -> Result<Value> = sign_set;
    let _: fn(&Value, &[u8], &[u8]) -> Result<bool> = verify_dual;
    let _: fn(&Value, &str, &[u8], &[u8]) -> Result<bool> = verify_dual_signed_by;
    let _: fn(&Value, &[u8], RecordRule<'_>) -> Result<bool> = verify_record;
    let _: fn(&Value, &[u8], Option<&[u8]>, Option<&[u8]>) -> Result<bool> = verify_set;
    let _: fn(&Value, &[u8], Option<&[u8]>, Option<&[u8]>) -> Result<bool> = verify_set_known_keys;
    fn _record_rule<'a>(held: RecordRule<'a>) -> RecordRule<'a> {
        let RecordRule {
            require_post_quantum,
            mldsa_public,
        } = held;
        RecordRule {
            require_post_quantum,
            mldsa_public,
        }
    }
    let _ = |held: Required| {
        let Required {
            post_quantum,
            mldsa,
            mldsa_levels,
            slhdsa128,
        } = held;
        Required {
            post_quantum,
            mldsa,
            mldsa_levels,
            slhdsa128,
        }
    };
    fn _set_members<'a>(held: SetMembers<'a>) -> SetMembers<'a> {
        let SetMembers {
            eddsa,
            mldsa,
            slhdsa128,
        } = held;
        SetMembers {
            eddsa,
            mldsa,
            slhdsa128,
        }
    }
    let _: fn(&Required) -> bool = Required::any;
    let _: fn(&Required, &[Suite]) -> bool = Required::met_by;
    let _: fn(Required, Suite) -> Required = Required::with;
    let _: fn(&SetMembers<'_>) -> Vec<Suite> = |set| set.suites();
    let _: fn(Suite) -> DiHash = Suite::hash;
    let _: fn(Suite) -> &'static str = Suite::id;
    let _: fn(Suite) -> Option<MlDsaLevel> = Suite::mldsa_level;
    let _: fn(&str) -> Option<Suite> = Suite::of;
    let _: fn(MlDsaLevel) -> Suite = Suite::of_mldsa_level;
    let _: fn(&Value) -> Option<Suite> = Suite::of_proof;
}

#[test]
fn integration_proof() {
    use vouch_core::integration_proof::*;
    let _: fn(
        &Map<String, Value>,
        &[u8],
        &str,
        Option<&Map<String, Value>>,
        &str,
    ) -> Result<Value> = answer_challenge;
    let _: fn(Option<&Map<String, Value>>) -> String = artifact_digest;
    let _: fn(&str, &str, Option<&str>) -> Result<Value> = build_challenge;
    let _: fn(
        &Value,
        &Map<String, Value>,
        &Value,
        Option<&Map<String, Value>>,
        &str,
    ) -> Result<Value> = proof_block;
    let _: fn(
        &Value,
        &Map<String, Value>,
        &Value,
        Option<&Map<String, Value>>,
    ) -> IntegrationCheck = verify_response;
    let _ = |held: IntegrationCheck| {
        let IntegrationCheck {
            valid,
            reason,
            details,
        } = held;
        IntegrationCheck {
            valid,
            reason,
            details,
        }
    };
}

#[test]
fn live_pass() {
    use vouch_core::authority_state::FreshnessRule;
    use vouch_core::live_pass::*;
    use vouch_core::revoked_list::RevokedList;
    let _: fn(
        &str,
        FreshnessRule,
        Option<&Value>,
        &str,
        Option<&[u8]>,
        &[(String, String)],
        &AuthorityFacts,
        Option<&RevokedList>,
        &str,
        i64,
    ) -> Result<Refusal> = authority_refusal;
    let _: fn(&Value) -> Result<Value> = authority_refusal_json;
    let _: fn(&Value, i128) -> Result<f64> = compute_trust_at;
    let _: fn(&Value, f64, i128) -> Result<TrustEvaluation> = evaluate_trust;
    let _: fn(&Value) -> Result<Value> = evaluate_trust_json;
    let _: fn(&Value) -> Option<(Vec<u8>, Option<String>)> = key_from_json;
    let _: fn(&str, &str) -> Option<&'static str> = live_pass_detail;
    let _: fn(
        bool,
        f64,
        Option<&Value>,
        &str,
        Option<&[u8]>,
        &[(String, Vec<u8>)],
        i64,
        i128,
        i64,
    ) -> Refusal = session_refusal;
    let _: fn(&Value) -> Result<Value> = session_refusal_json;
    let _: fn(&Value) -> Result<TrustInputs> = trust_inputs;
    let _: fn(
        &Value,
        Option<&Value>,
        i128,
        i64,
        bool,
        Option<&[u8]>,
    ) -> Result<core::result::Result<(), String>> = verify_live_pass;
    let _: fn(&Value) -> Result<Value> = verify_live_pass_json;
    let _: fn(
        &Value,
        &[(String, Vec<u8>)],
        i64,
        i128,
        i64,
        Option<&[u8]>,
    ) -> Result<core::result::Result<(), String>> = verify_live_pass_quorum;
    let _: fn(&Value) -> Result<Vec<(String, Vec<u8>)>> = vitals_key_map;
    let _ = |held: AuthorityFacts| {
        let AuthorityFacts {
            last_seen_epoch,
            current_status,
            live_cosign_ok,
            state,
            trusted_authorities,
            live_pass_epoch,
            equivocations,
            equivocation_keys,
        } = held;
        AuthorityFacts {
            last_seen_epoch,
            current_status,
            live_cosign_ok,
            state,
            trusted_authorities,
            live_pass_epoch,
            equivocations,
            equivocation_keys,
        }
    };
    let _ = |held: TrustEvaluation| {
        let TrustEvaluation {
            trust,
            threshold,
            passed,
            elapsed_seconds,
            initial_trust,
            decay_lambda,
            evaluated_at_us,
        } = held;
        TrustEvaluation {
            trust,
            threshold,
            passed,
            elapsed_seconds,
            initial_trust,
            decay_lambda,
            evaluated_at_us,
        }
    };
    let _ = |held: TrustInputs| {
        let TrustInputs {
            initial_trust,
            decay_lambda,
            issued_at_us,
        } = held;
        TrustInputs {
            initial_trust,
            decay_lambda,
            issued_at_us,
        }
    };
}

#[test]
fn outcomes() {
    use vouch_core::outcomes::*;
    let _: fn(&Value) -> bool = claims_precedence;
    let _: fn(&Value, &[u8]) -> Result<[u8; 32]> = commitment_digest;
}

#[test]
fn sdk() {
    use vouch_core::sdk::*;
    let _: fn(&AuthorityEpochs, &str) -> Option<i64> = AuthorityEpochs::epoch;
    let _: fn(&Value) -> std::result::Result<AuthorityEpochs, BoxError> = AuthorityEpochs::new;
    let _: fn(&AuthorityEpochs, &str) -> std::result::Result<i64, BoxError> =
        AuthorityEpochs::publish;
}

#[test]
fn sdk_audit_trail() {
    use vouch_core::sdk::audit_trail::*;
    let _: fn(&Value) -> Result<Value> = build_history;
    let _: fn(&Value) -> Result<Value> = render_table;
    let _ = |held: AuditEntry| {
        let AuditEntry {
            action,
            actor,
            resource,
            decision,
            metadata,
            timestamp,
        } = held;
        AuditEntry {
            action,
            actor,
            resource,
            decision,
            metadata,
            timestamp,
        }
    };
    let _: fn(&mut AuditTrail, AuditEntry) -> Result<Value> = AuditTrail::append;
    let _: fn(&str, Option<(&str, &str)>) -> Result<AuditTrail> = AuditTrail::open;
    let _: fn(&AuditTrail) -> u64 = AuditTrail::proven_count;
    let _: fn(&str, Option<(&str, &str)>) -> Result<Value> = AuditTrail::read;
    let _: fn(&AuditTrail, &Value) -> Result<Value> = AuditTrail::signed_export;
    let _: fn(&AuditTrail, &Value) -> Result<Value> = AuditTrail::signed_head;
    let _: fn(&AuditTrail) -> &Value = AuditTrail::state;
    let _: fn(&str) -> Result<Value> = AuditTrail::truncate_torn_tail;
    let _: fn(&AuditTrail, Option<(&str, &str)>) -> Result<Value> = AuditTrail::verify;
}

#[test]
fn sdk_budget() {
    use vouch_core::sdk::budget::*;
    use vouch_core::sdk::RecordSigner;
    let _: fn(&dyn RecordSigner, &NewBudget, Option<SystemTime>) -> Result<String> =
        build_budget_credential;
    let _: fn(&str, &Value, &str, &str, Option<SystemTime>, Option<&str>) -> Result<BudgetVerdict> =
        verify_mandate_within_budget;
    let _ = |held: BudgetVerdict| {
        let BudgetVerdict {
            allowed,
            reasons,
            numbers,
        } = held;
        BudgetVerdict {
            allowed,
            reasons,
            numbers,
        }
    };
    fn _new_budget<'a>(held: NewBudget<'a>) -> NewBudget<'a> {
        let NewBudget {
            subject_did,
            currency,
            per_transaction,
            daily,
            monthly,
            per_counterparty,
            scope,
            valid_seconds,
        } = held;
        NewBudget {
            subject_did,
            currency,
            per_transaction,
            daily,
            monthly,
            per_counterparty,
            scope,
            valid_seconds,
        }
    }
    fn _payment<'a>(held: Payment<'a>) -> Payment<'a> {
        let Payment {
            amount,
            counterparty,
            currency,
            scope,
            now,
        } = held;
        Payment {
            amount,
            counterparty,
            currency,
            scope,
            now,
        }
    }
    let _: fn(&BudgetVerifier, &Payment) -> Result<BudgetVerdict> =
        BudgetVerifier::check_and_record;
    let _: fn(&BudgetVerifier, &Payment) -> Result<BudgetVerdict> = BudgetVerifier::check_payment;
    let _: fn(BudgetVerifier, &str) -> BudgetVerifier = BudgetVerifier::issuer_did;
    let _: fn(&str, &str, &str) -> BudgetVerifier = BudgetVerifier::new;
    let _: fn(&BudgetVerifier, &Payment) -> Result<()> = BudgetVerifier::record_payment;
    let _: fn(&BudgetVerifier, Option<SystemTime>) -> Result<()> = BudgetVerifier::reset_totals;
    let _: for<'a> fn(&'a str, &'a str) -> NewBudget<'a> = |a, b| NewBudget::new(a, b);
    let _: for<'a> fn(&'a str, &'a str) -> Payment<'a> = |a, b| Payment::new(a, b);
}

#[test]
fn sdk_capability() {
    use vouch_core::sdk::capability::*;
    let _: fn(&Value) -> Result<Value> = build_capability;
    let _: fn(&Value) -> Result<Value> = chain_caveats;
    let _: fn(&Value) -> Result<Value> = evaluate_caveat;
}

#[test]
fn sdk_deliberation() {
    use vouch_core::sdk::deliberation::*;
    let _: fn(&Value) -> Result<Value> = check_execution;
    let _: fn(&Value) -> Result<Value> = commit_intent;
    let _: fn(&Value) -> Result<Value> = execute;
    let _: fn(&Value) -> Result<Value> = verify_intent;
    let _: fn(&Value) -> Result<Value> = veto_intent;
}

#[test]
fn sdk_governor() {
    use vouch_core::sdk::governor::*;
    use vouch_core::sdk::{AuditTrail, Decision, Guard, Policy, PolicyError, RecordSigner};
    let _: fn(&mut AuditTrail, &Value) -> Result<Value> = append_decision_record;
    let _: fn(&Value) -> Result<Value> = build_decision_record;
    let _: fn(&dyn RecordSigner, &Value, Option<SystemTime>) -> Result<TaskPlan> = compile_task;
    let _: fn(&Value) -> Result<String> = content_hash;
    let _: fn(&(dyn RecordSigner + Sync), &str, u64, u32, Option<SystemTime>) -> Result<Value> =
        end_worker_authority;
    let _: fn(
        &str,
        &str,
        Option<&str>,
        Option<&Value>,
    ) -> std::result::Result<Policy, PolicyError> = input_policy;
    let _: fn(&Value) -> Result<String> = input_resource;
    let _: fn(&dyn RecordSigner, &str, &[&str], &str, i64, Option<SystemTime>) -> Result<Value> =
        peer_grant;
    let _: fn(&Value, &dyn RecordSigner) -> Result<Value> = sign_decision_record;
    let _: fn(
        &dyn RecordSigner,
        &Value,
        &str,
        &str,
        &str,
        &Value,
        CallOptions,
    ) -> Result<GovernedCall> = sign_governed_call;
    let _: fn(&dyn RecordSigner, &Value, &str, i64, Option<SystemTime>) -> Result<Value> =
        sign_owner_request;
    let _: fn(
        &dyn RecordSigner,
        &Value,
        &str,
        &str,
        &Value,
        Option<&Value>,
        i64,
        Option<SystemTime>,
    ) -> Result<Value> = sign_peer_message;
    let _: fn(&Value) -> std::result::Result<Policy, PolicyError> = tool_policy;
    let _: fn(&Value, &str, Option<&str>) -> Result<(bool, Option<String>)> =
        verify_decision_record;
    fn _call_options<'a>(held: CallOptions<'a>) -> CallOptions<'a> {
        let CallOptions {
            escrow,
            valid_seconds,
            now,
        } = held;
        CallOptions {
            escrow,
            valid_seconds,
            now,
        }
    }
    let _ = |held: GovernedCall| {
        let GovernedCall {
            credential,
            reasoned_action,
        } = held;
        GovernedCall {
            credential,
            reasoned_action,
        }
    };
    let _ = |held: TaskPlan| {
        let TaskPlan {
            grants,
            sources,
            policy_hash,
            valid_seconds,
        } = held;
        TaskPlan {
            grants,
            sources,
            policy_hash,
            valid_seconds,
        }
    };
    let _: fn(TaskGrantGuard, &str, &str) -> TaskGrantGuard = TaskGrantGuard::amount;
    let _: fn(&TaskGrantGuard, &str, &str, &str) -> Decision = TaskGrantGuard::check;
    let _: fn(TaskGrantGuard, i64) -> TaskGrantGuard = TaskGrantGuard::max_task_seconds;
    let _: fn(&InputLevels, &Value) -> Result<Value> = |a, b| InputLevels::assign(a, b);
    let _: for<'a> fn(InputLevels<'a>, u64) -> InputLevels<'a> =
        |a, b| InputLevels::level1_budget_bytes(a, b);
    let _: for<'a> fn(&'a Guard, &str) -> InputLevels<'a> = |a, b| InputLevels::new(a, b);
    let _: for<'a> fn(InputLevels<'a>, &str) -> InputLevels<'a> =
        |a, b| InputLevels::owner_mode(a, b);
    let _: for<'a> fn(InputLevels<'a>, &str) -> InputLevels<'a> =
        |a, b| InputLevels::worker_did(a, b);
    let _: fn(&IssuingEpochs, &str) -> Result<u64> = |a, b| IssuingEpochs::cancel(a, b);
    let _: fn(&IssuingEpochs, &str) -> Result<u64> = |a, b| IssuingEpochs::read(a, b);
    let _: fn(&IssuingEpochs, &str) -> Result<u64> = |a, b| IssuingEpochs::start(a, b);
    let _: for<'a> fn(IssuingEpochs<'a>, i64) -> IssuingEpochs<'a> =
        |a, b| IssuingEpochs::valid_seconds(a, b);
}

#[test]
fn sdk_limits() {
    use vouch_core::sdk::limits::*;
    let _: fn() -> Arc<MemoryLimitStore> = default_limit_store;
    let _: fn() -> MemoryLimitStore = MemoryLimitStore::new;
    let _: fn(usize) -> MemoryLimitStore = MemoryLimitStore::with_capacity;
}

#[test]
fn sdk_media() {
    use vouch_core::sdk::media::*;
    let _: fn(Value) -> Result<Value> = bind_media_identity;
    let _: fn(Value) -> Result<Value> = blame_attribution;
    let _: fn(Value) -> Result<Value> = c2pa_step;
    let _: fn(Value) -> Result<Value> = check_covenant_compliance;
    let _: fn(Value) -> Result<Value> = check_replay;
    let _: fn(Value) -> Result<Value> = check_signed_media;
    let _: fn(&[u8]) -> Result<String> = compute_file_digest;
    let _: fn(Value) -> Result<Value> = context_root;
    let _: fn(Value) -> Result<Value> = covenant;
    let _: fn(&[u8], Value) -> Result<Value> = detect_watermark;
    let _: fn(&[u8], Value) -> Result<(Value, Vec<u8>)> = embed_watermark;
    let _: fn(Value) -> Result<Value> = finalize_attribution;
    let _: fn(Value) -> Result<Value> = finish_image_native;
    let _: fn(Value) -> Result<Value> = generate_verify_shortlink;
    let _: fn(&[u8], &str) -> Result<Value> = manifest_store;
    let _: fn(Value) -> Result<Value> = media_manifest;
    let _: fn(Value) -> Result<Value> = observe_attribution;
    let _: fn(Value) -> Result<Value> = output_digest;
    let _: fn(Value) -> Result<Value> = record_attribution_edit;
    let _: fn(&[u8], &[u8], Value) -> Result<Value> = sign_image_native;
    let _: fn(Value) -> Result<Value> = sign_inference_provenance;
    let _: fn(Value) -> Result<Value> = suggest_claim;
    let _: fn(Value) -> Result<Value> = verify_attribution_manifest;
    let _: fn(&[u8], &str, Value, &MediaHost<'_>) -> Result<Value> = verify_image_native;
    let _: fn(Value) -> Result<Value> = verify_inference_provenance;
    let _: fn(Value) -> Result<Value> = verify_media_chain;
    fn _media_host<'a>(held: MediaHost<'a>) -> MediaHost<'a> {
        let MediaHost {
            pixel_digest,
            fetch_document,
        } = held;
        MediaHost {
            pixel_digest,
            fetch_document,
        }
    }
}

#[test]
fn sdk_outcomes() {
    use vouch_core::sdk::outcomes::*;
    let _: fn(&Value) -> Result<Value> = accountability_pointer;
    let _: fn(&Value) -> Result<Value> = attest_outcome;
    let _: fn(&Value) -> Result<Value> = build_oversight;
    let _: fn(&Value) -> Result<Value> = commit_outcome;
    let _: fn(&Value) -> Result<Value> = timestamp_anchor;
    let _: fn(&Value) -> Result<Value> = verify_attestation;
    let _: fn(&Value) -> Result<Value> = verify_commitment;
    let _: fn(&Value) -> Result<Value> = verify_export;
    let _: fn(&Value) -> Result<Value> = verify_oversight;
}

#[test]
fn sdk_reputation() {
    use vouch_core::sdk::reputation::*;
    use vouch_core::sdk::RecordSigner;
    let _: fn(&dyn RecordSigner, &Value, &str, Option<SystemTime>) -> Result<Value> = build_dispute;
    let _: fn(&dyn RecordSigner, &Value, bool, Option<&str>, Option<SystemTime>) -> Result<Value> =
        build_dispute_resolution;
    let _: fn(&dyn RecordSigner, &Value, Option<SystemTime>) -> Result<Value> =
        build_penalty_receipt;
    let _: fn(&dyn RecordSigner, &Value, Option<SystemTime>) -> Result<Value> =
        build_reputation_credential;
    let _: fn(&dyn RecordSigner, &Value, Option<SystemTime>) -> Result<Value> =
        build_reputation_proof;
    let _: fn(&dyn RecordSigner, &Value, Option<SystemTime>) -> Result<Value> = build_state_receipt;
    let _: fn(
        ReputationValue,
        &ReputationPolicy,
        &str,
        Option<SystemTime>,
    ) -> Result<ReputationDecision> = evaluate_reputation;
    let _: fn(&str) -> ReputationPolicy = policy_for_stakes;
    let _: fn(&Value) -> Result<String> = receipt_digest;
    let _: fn(&str, Option<&str>, Option<&str>, Option<&str>) -> Result<Value> = reputation_pointer;
    let _: fn(&Value, &str) -> Result<RecordCheck> = verify_dispute;
    let _: fn(&Value, &str) -> Result<RecordCheck> = verify_dispute_resolution;
    let _: fn(&Value, &str) -> Result<RecordCheck> = verify_penalty_receipt;
    let _: fn(&Value, &str, Option<&str>, Option<SystemTime>) -> Result<RecordCheck> =
        verify_reputation_credential;
    let _: fn(
        &Value,
        &str,
        Option<&str>,
        Option<&Value>,
        Option<&str>,
        Option<SystemTime>,
    ) -> Result<RecordCheck> = verify_reputation_proof;
    let _: fn(&Value, &str) -> Result<RecordCheck> = verify_state_receipt;
    let _ = |held: RecordCheck| {
        let RecordCheck {
            allowed,
            reasons,
            subject,
            assertions,
        } = held;
        RecordCheck {
            allowed,
            reasons,
            subject,
            assertions,
        }
    };
    let _ = |held: ReputationDecision| {
        let ReputationDecision {
            allowed,
            reasons,
            composite,
            below,
        } = held;
        ReputationDecision {
            allowed,
            reasons,
            composite,
            below,
        }
    };
    let _ = |held: ReputationScore| {
        let ReputationScore {
            score,
            total_actions,
            success_rate,
            last_action_at,
            decay_applied,
            tier,
        } = held;
        ReputationScore {
            score,
            total_actions,
            success_rate,
            last_action_at,
            decay_applied,
            tier,
        }
    };
    let _: fn(&ReputationEngine, &str, f64) -> Result<ReputationScore> = ReputationEngine::boost;
    let _: fn(ReputationEngine, Value) -> ReputationEngine = ReputationEngine::config;
    let _: fn(&ReputationEngine, &str) -> Result<ReputationScore> = ReputationEngine::get_score;
    let _: fn() -> ReputationEngine = ReputationEngine::new;
    let _: fn(&ReputationEngine, &str) -> Result<ReputationScore> =
        ReputationEngine::record_failure;
    let _: fn(&ReputationEngine, &str) -> Result<ReputationScore> =
        ReputationEngine::record_success;
    let _: fn(&ReputationEngine, &str) -> Result<ReputationScore> = ReputationEngine::reset;
    let _: fn(&ReputationEngine, &str, f64) -> Result<ReputationScore> = ReputationEngine::slash;
    let _: fn(&mut ReputationLedger, &str) -> Result<bool> = ReputationLedger::append;
    let _: fn(&mut ReputationLedger, &Value, &str) -> Result<bool> =
        ReputationLedger::apply_resolution;
    let _: fn(&ReputationLedger, &str) -> Result<usize> = ReputationLedger::count;
    let _: fn(&mut ReputationLedger, &str) = ReputationLedger::exclude;
    let _: fn(&mut ReputationLedger, &str) = ReputationLedger::exclude_digest;
    let _: fn(&ReputationLedger, &str) -> Result<Option<String>> = ReputationLedger::root;
    let _: fn(&ReputationLedger, &str, Option<SystemTime>) -> Result<Value> =
        ReputationLedger::score;
    let _: fn(
        &ReputationLedger,
        &dyn RecordSigner,
        &str,
        Option<SystemTime>,
        Option<i64>,
    ) -> Result<Value> = ReputationLedger::snapshot;
}

#[test]
fn sdk_tools() {
    use vouch_core::sdk::tools::*;
    let _: fn(Value) -> Result<Value> = analyze_trifecta;
    let _: fn(Value) -> Result<Value> = approve_tool;
    let _: fn(Value) -> Result<Value> = check_tool;
    let _: fn(&str) -> Result<Value> = scan_text;
    let _: fn(Value) -> Result<Value> = sign_tool;
    let _: fn(Value) -> Result<Value> = tool_digest;
}

#[test]
fn signed_tool() {
    use vouch_core::signed_tool::*;
    let _: fn(&Map<String, Value>, &Map<String, Value>, bool) -> ToolVerdict = approve_tool;
    let _: fn(&Map<String, Value>, &Map<String, Value>, bool, &Map<String, Value>) -> ToolVerdict =
        check_tool;
    let _: fn(&Value) -> Option<Vec<u8>> = publisher_key;
    let _: fn(&Map<String, Value>, &[u8], &str, &str) -> Result<Map<String, Value>> = sign_tool;
    let _: fn(&Map<String, Value>) -> Map<String, Value> = signable_view;
    let _: fn(&Map<String, Value>) -> String = tool_digest;
    let _: fn(&Map<String, Value>, &Value) -> bool = verify_tool;
    let _ = |held: ToolVerdict| {
        let ToolVerdict { allowed, reasons } = held;
        ToolVerdict { allowed, reasons }
    };
}

#[test]
fn trail_file() {
    use vouch_core::trail_file::*;
    let _: fn(&Value) -> Result<Value> = rules_json;
    let _: fn(String) -> Result<Value> = rules_json_text;
}

#[test]
fn transparency() {
    use vouch_core::transparency::*;
    let _: fn(&Value, &Value, &Value, &[u8], Option<&str>) -> Option<&'static str> =
        check_consistency;
    let _: fn(&[u8; 32], u64, &Value, &Value, &[u8], Option<&str>) -> Option<&'static str> =
        check_inclusion;
    let _: fn(&TreeHead, &TreeHead, &Value) -> Option<&'static str> = consistency_between;
    let _: fn(&[u8]) -> [u8; 32] = entry_digest;
    let _: fn(&TreeHead, &[u8; 32], u64, &Value) -> bool = inclusion_holds;
    let _: fn(&Value) -> Result<[u8; 32]> = record_digest;
    let _: fn(&Value, &[u8], &str, &str) -> Result<Value> = sign_tree_head;
    let _: fn(&str, &str, u64, &[u8; 32], &str, &str) -> Value = unsigned_tree_head;
    let _: fn(&Value, &[u8], Option<&str>) -> core::result::Result<TreeHead, &'static str> =
        verify_tree_head;
    let _: fn(&str, &[u8], Option<&str>) -> core::result::Result<TreeHead, &'static str> =
        verify_tree_head_text;
    let _ = |held: TreeHead| {
        let TreeHead {
            issuer,
            log_id,
            tree_size,
            root,
        } = held;
        TreeHead {
            issuer,
            log_id,
            tree_size,
            root,
        }
    };
}

/// A signer as a 5.0.0 program writes one, with and without an ML-DSA key.
struct Ed25519Only;
struct WithBoth;

impl vouch_core::sdk::RecordSigner for Ed25519Only {
    fn did(&self) -> &str {
        "did:web:signer.example.com"
    }
    fn public_key(&self) -> [u8; 32] {
        [0; 32]
    }
    fn sign_bytes(&self, _: &[u8]) -> std::result::Result<Vec<u8>, vouch_core::sdk::BoxError> {
        Ok(vec![0; 64])
    }
}

impl vouch_core::sdk::RecordSigner for WithBoth {
    fn did(&self) -> &str {
        Ed25519Only.did()
    }
    fn public_key(&self) -> [u8; 32] {
        Ed25519Only.public_key()
    }
    fn sign_bytes(&self, input: &[u8]) -> std::result::Result<Vec<u8>, vouch_core::sdk::BoxError> {
        Ed25519Only.sign_bytes(input)
    }
    fn mldsa_keys(&self) -> Option<(String, String)> {
        None
    }
}

/// The functions that take a closure or a type of the caller's.
#[test]
fn functions_with_a_type_of_the_caller() {
    use vouch_core::sdk::*;
    let store = || MemoryLimitStore::new();
    let _ = |held: BudgetVerifier| -> BudgetVerifier { held.store(store()) };
    let _ = |params: &Value| -> Result<Value> {
        verify_capability(params, |_| Ok(None), |_| Ok(false))
    };
    let _ = |tools: Vec<Arc<AuthorityEpochs>>, signer: &Ed25519Only| {
        let publish = publish_to(tools);
        let _: IssuingEpochs = IssuingEpochs::new(signer, publish).store(store());
    };
    let _ = |held: Guard| -> TaskGrantGuard {
        TaskGrantGuard::new(held, "did:web:g.example.com").epochs(|_| Ok(None))
    };
    let _: FileLimitStore = FileLimitStore::new("limits.json");
    let _: ReputationEngine = ReputationEngine::new()
        .clock(|| SystemTime::UNIX_EPOCH)
        .store(store());
    let _: ReputationLedger = ReputationLedger::new(|_| None);
    let _: [&dyn RecordSigner; 2] = [&Ed25519Only, &WithBoth];
}
