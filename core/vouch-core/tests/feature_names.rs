//! Made from sdks/features.json by scripts/reference/check_features.py --write.
//! It compiles only when every name exists.

#![cfg(feature = "std")]
#![allow(unused_imports)]

use vouch_core::attenuation::validate_chain as _;
use vouch_core::authority_state::build_live_cosign as _;
use vouch_core::authority_state::verify as _;
use vouch_core::canary::CanaryChain as _;
use vouch_core::credentials::sign_sub_grant as _;
use vouch_core::credentials::sign_vouch_credential as _;
use vouch_core::data_integrity::build_proof as _;
use vouch_core::decision::passport as _;
use vouch_core::decision::structure_only_json as _;
use vouch_core::did_webvh::create_log as _;
use vouch_core::did_webvh::verify_log as _;
use vouch_core::fleet::verify_delegated_chain as _;
use vouch_core::help::help_for as _;
use vouch_core::hybrid::sign_dual as _;
use vouch_core::issuance::issue_credential as _;
use vouch_core::jcs::canonicalize as _;
use vouch_core::job::issue as _;
use vouch_core::keys::ed25519_to_did_key as _;
use vouch_core::lineage::verify_equivocation_proof as _;
use vouch_core::live_pass::verify_live_pass as _;
use vouch_core::multikey::encode_ed25519_public as _;
use vouch_core::reasoning::sign_reasoned_action as _;
use vouch_core::recovery::split_identity as _;
use vouch_core::robotics::mint_robot_identity as _;
use vouch_core::root_of_trust::verify_identity_chain as _;
use vouch_core::rules::RuleSet as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::admit_workload as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::attest_restraint as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::authorize_oversight_step as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::build_census as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::call_resource as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::check_advancement as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::check_pipeline_step as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::check_redline_ordering as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::collect_disclosure_round as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::commit_intent as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::commit_outcome as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::compile_task as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::decide_step_admission as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::pace_epoch as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::prove_position as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::register_concern as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::safe_fetch_json as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::sign_image_native as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::sign_tools as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::verify_capability as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::AgentIdentity as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::AgentIdentity as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::AgentIdentity as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::Audit as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::AuditTrail as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::AuthorityEpochs as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::BudgetVerifier as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::Guard as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::Guard as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::Guard as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::Guard as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::GuardOptions as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::GuardOptions as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::GuardOptions as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::GuardReason as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::HasuraWebhook as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::HeartbeatSession as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::HttpGuard as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::MemoryReplayStore as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::ReputationEngine as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::RevocationRegistry as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::SidecarClient as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::SpiffeBindings as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::StatusList as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::TransportManager as _;
#[cfg(feature = "sdk")]
use vouch_core::sdk::Vitals as _;
use vouch_core::status_list::check_credential_status as _;
use vouch_core::threshold::sign_share as _;
use vouch_core::time::parse_protocol_time_ns as _;

#[test]
fn every_name_in_the_feature_list_exists() {
    #[cfg(feature = "sdk")]
    let _ = vouch_core::sdk::AgentIdentity::agent_line;
    #[cfg(feature = "sdk")]
    let _ = vouch_core::sdk::AgentIdentity::call;
    #[cfg(feature = "sdk")]
    let _ = vouch_core::sdk::AgentIdentity::helper;
    #[cfg(feature = "sdk")]
    let _ = vouch_core::sdk::AgentIdentity::issue_replica;
    #[cfg(feature = "sdk")]
    let _ = vouch_core::sdk::AgentIdentity::load_saved;
    #[cfg(feature = "sdk")]
    let _ = vouch_core::sdk::AgentIdentity::save;
    #[cfg(feature = "sdk")]
    let _ = vouch_core::sdk::AgentIdentity::sign_agent_card;
    #[cfg(feature = "sdk")]
    let _ = vouch_core::sdk::AgentIdentity::verify;
    #[cfg(feature = "sdk")]
    let _ = vouch_core::sdk::Guard::check_agent_card;
    #[cfg(feature = "sdk")]
    let _ = vouch_core::sdk::Guard::check_openai_tool_call;
    #[cfg(feature = "sdk")]
    let _ = vouch_core::sdk::Guard::check_tool_call;
    #[cfg(feature = "sdk")]
    let _ = vouch_core::sdk::Policy::load;
    #[cfg(feature = "sdk")]
    let _ = vouch_core::sdk::Rules::allow;
    #[cfg(feature = "sdk")]
    let _ = vouch_core::sdk::Rules::trust_key;
    let _ = vouch_core::slh::SlhDsa128KeyPair::sign;
}
