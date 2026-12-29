// Made from sdks/features.json by scripts/reference/check_features.py --write.
// It compiles only when every name exists.

#include "vouch.hpp"
#include "vouch_audit.hpp"
#include "vouch_call.hpp"
#include "vouch_did_webvh.hpp"
#include "vouch_fetch.hpp"
#include "vouch_governor.hpp"
#include "vouch_guard.hpp"
#include "vouch_heartbeat.hpp"
#include "vouch_job.hpp"
#include "vouch_job_vitals.hpp"
#include "vouch_json.hpp"
#include "vouch_limits.hpp"
#include "vouch_live_cosign.hpp"
#include "vouch_media.hpp"
#include "vouch_pacing.hpp"
#include "vouch_pacing_custody.hpp"
#include "vouch_pacing_disclosure.hpp"
#include "vouch_pacing_dissent.hpp"
#include "vouch_pacing_fuse.hpp"
#include "vouch_pacing_ordering.hpp"
#include "vouch_pacing_oversight.hpp"
#include "vouch_pacing_prereg.hpp"
#include "vouch_pacing_recursion.hpp"
#include "vouch_pacing_redline.hpp"
#include "vouch_pacing_restraint.hpp"
#include "vouch_replay.hpp"
#include "vouch_reputation.hpp"
#include "vouch_robot_tools.hpp"
#include "vouch_sidecar.hpp"
#include "vouch_trust.hpp"

namespace name0 { using vouch::AgentIdentity; }
struct Name1 : vouch::AgentIdentity { using vouch::AgentIdentity::call; };
struct Name2 : vouch::AgentIdentity { using vouch::AgentIdentity::delegate; };
struct Name3 : vouch::AgentIdentity { using vouch::AgentIdentity::from_backend; };
struct Name4 : vouch::AgentIdentity { using vouch::AgentIdentity::issue_replica; };
struct Name5 : vouch::AgentIdentity { using vouch::AgentIdentity::job_card; };
struct Name6 : vouch::AgentIdentity { using vouch::AgentIdentity::load; };
struct Name7 : vouch::AgentIdentity { using vouch::AgentIdentity::save; };
struct Name8 : vouch::AgentIdentity { using vouch::AgentIdentity::sign; };
struct Name9 : vouch::AgentIdentity { using vouch::AgentIdentity::verify; };
namespace name10 { using vouch::Audit; }
namespace name11 { using vouch::AuditTrail; }
namespace name12 { using vouch::AuthorityEpochs; }
namespace name13 { using vouch::BudgetVerifier; }
namespace name14 { using vouch::CanaryChain; }
namespace name15 { using vouch::Credential; }
namespace name16 { using vouch::Guard; }
struct Name17 : vouch::Guard { using vouch::Guard::check; };
struct Name18 : vouch::Guard { using vouch::Guard::check_agent_card; };
struct Name19 : vouch::Guard { using vouch::Guard::check_openai_tool_call; };
struct Name20 : vouch::Guard { using vouch::Guard::check_tool_call; };
struct Name21 : vouch::Guard { using vouch::Guard::revoke; };
struct Name22 : vouch::Guard { using vouch::Guard::run; };
namespace name23 { using vouch::GuardOptions; }
namespace name24 { using vouch::GuardReason; }
namespace name25 { using vouch::HasuraWebhook; }
namespace name26 { using vouch::HeartbeatSession; }
namespace name27 { using vouch::MemoryReplayStore; }
struct Name28 : vouch::Policy { using vouch::Policy::check; };
struct Name29 : vouch::Policy { using vouch::Policy::load; };
namespace name30 { using vouch::RevocationRegistry; }
struct Name31 : vouch::Rules { using vouch::Rules::allow; };
namespace name32 { using vouch::SidecarClient; }
namespace name33 { using vouch::SpiffeBindings; }
namespace name34 { using vouch::StatusList; }
namespace name35 { using vouch::Vitals; }
namespace name36 { using vouch::VouchFleet; }
namespace name37 { using vouch::attenuation::validate_chain; }
namespace name38 { using vouch::build_live_authority_cosign; }
namespace name39 { using vouch::build_proof; }
namespace name40 { using vouch::call_resource; }
namespace name41 { using vouch::canonicalize; }
namespace name42 { using vouch::check_credential_status; }
namespace name43 { using vouch::check_structure_only; }
namespace name44 { using vouch::commit_intent; }
namespace name45 { using vouch::commit_outcome; }
namespace name46 { using vouch::create_did_webvh_log; }
namespace name47 { using vouch::did_key_from_ed25519_public; }
namespace name48 { using vouch::governor::compile_task; }
namespace name49 { using vouch::help_for; }
namespace name50 { using vouch::media::sign_image_native; }
namespace name51 { using vouch::multikey::encode_ed25519_public; }
namespace name52 { using vouch::pacing::admit_workload; }
namespace name53 { using vouch::pacing::attest_restraint; }
namespace name54 { using vouch::pacing::authorize_oversight_step; }
namespace name55 { using vouch::pacing::build_census; }
namespace name56 { using vouch::pacing::check_advancement; }
namespace name57 { using vouch::pacing::check_pipeline_step; }
namespace name58 { using vouch::pacing::check_redline_ordering; }
namespace name59 { using vouch::pacing::collect_disclosure_round; }
namespace name60 { using vouch::pacing::decide_step_admission; }
namespace name61 { using vouch::pacing::pace_epoch; }
namespace name62 { using vouch::pacing::prove_position; }
namespace name63 { using vouch::pacing::register_concern; }
namespace name64 { using vouch::parse_protocol_time; }
namespace name65 { using vouch::recovery_split_identity; }
namespace name66 { using vouch::reputation::ReputationEngine; }
namespace name67 { using vouch::robotics::mint_identity; }
namespace name68 { using vouch::root_of_trust::verify_identity_chain; }
namespace name69 { using vouch::safe_fetch_json; }
namespace name70 { using vouch::sign_dual; }
namespace name71 { using vouch::sign_reasoned_action; }
namespace name72 { using vouch::sign_tools; }
namespace name73 { using vouch::slhdsa128_sign; }
namespace name74 { using vouch::threshold_sign_share; }
namespace name75 { using vouch::transport::TransportManager; }
namespace name76 { using vouch::verify_authority_state_bound; }
namespace name77 { using vouch::verify_capability; }
namespace name78 { using vouch::verify_did_webvh_log; }
namespace name79 { using vouch::verify_equivocation_proof; }
namespace name80 { using vouch::verify_live_pass; }

int main() { return 0; }
