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
#include "vouch_http_guard.hpp"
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
struct Name1 : vouch::AgentIdentity { using vouch::AgentIdentity::agent_line; };
struct Name2 : vouch::AgentIdentity { using vouch::AgentIdentity::call; };
struct Name3 : vouch::AgentIdentity { using vouch::AgentIdentity::delegate; };
struct Name4 : vouch::AgentIdentity { using vouch::AgentIdentity::from_backend; };
struct Name5 : vouch::AgentIdentity { using vouch::AgentIdentity::helper; };
struct Name6 : vouch::AgentIdentity { using vouch::AgentIdentity::issue_replica; };
struct Name7 : vouch::AgentIdentity { using vouch::AgentIdentity::job_card; };
struct Name8 : vouch::AgentIdentity { using vouch::AgentIdentity::load; };
struct Name9 : vouch::AgentIdentity { using vouch::AgentIdentity::save; };
struct Name10 : vouch::AgentIdentity { using vouch::AgentIdentity::sign; };
struct Name11 : vouch::AgentIdentity { using vouch::AgentIdentity::sign_agent_card; };
struct Name12 : vouch::AgentIdentity { using vouch::AgentIdentity::verify; };
namespace name13 { using vouch::Audit; }
namespace name14 { using vouch::AuditTrail; }
namespace name15 { using vouch::AuthorityEpochs; }
namespace name16 { using vouch::BudgetVerifier; }
namespace name17 { using vouch::CanaryChain; }
namespace name18 { using vouch::Credential; }
namespace name19 { using vouch::Guard; }
struct Name20 : vouch::Guard { using vouch::Guard::check; };
struct Name21 : vouch::Guard { using vouch::Guard::check_agent_card; };
struct Name22 : vouch::Guard { using vouch::Guard::check_openai_tool_call; };
struct Name23 : vouch::Guard { using vouch::Guard::check_tool_call; };
struct Name24 : vouch::Guard { using vouch::Guard::revoke; };
struct Name25 : vouch::Guard { using vouch::Guard::run; };
namespace name26 { using vouch::GuardOptions; }
namespace name27 { using vouch::GuardReason; }
namespace name28 { using vouch::HasuraWebhook; }
namespace name29 { using vouch::HeartbeatSession; }
struct Name30 : vouch::HttpGuard { using vouch::HttpGuard::check; };
namespace name31 { using vouch::MemoryReplayStore; }
struct Name32 : vouch::Policy { using vouch::Policy::check; };
struct Name33 : vouch::Policy { using vouch::Policy::load; };
namespace name34 { using vouch::RevocationRegistry; }
struct Name35 : vouch::Rules { using vouch::Rules::allow; };
struct Name36 : vouch::Rules { using vouch::Rules::trust_key; };
namespace name37 { using vouch::SidecarClient; }
namespace name38 { using vouch::SpiffeBindings; }
namespace name39 { using vouch::StatusList; }
namespace name40 { using vouch::Vitals; }
namespace name41 { using vouch::VouchFleet; }
namespace name42 { using vouch::attenuation::validate_chain; }
namespace name43 { using vouch::build_live_authority_cosign; }
namespace name44 { using vouch::build_proof; }
namespace name45 { using vouch::call_resource; }
namespace name46 { using vouch::canonicalize; }
namespace name47 { using vouch::check_credential_status; }
namespace name48 { using vouch::check_structure_only; }
namespace name49 { using vouch::commit_intent; }
namespace name50 { using vouch::commit_outcome; }
namespace name51 { using vouch::create_did_webvh_log; }
namespace name52 { using vouch::did_key_from_ed25519_public; }
namespace name53 { using vouch::governor::compile_task; }
namespace name54 { using vouch::help_for; }
namespace name55 { using vouch::media::sign_image_native; }
namespace name56 { using vouch::multikey::encode_ed25519_public; }
namespace name57 { using vouch::pacing::admit_workload; }
namespace name58 { using vouch::pacing::attest_restraint; }
namespace name59 { using vouch::pacing::authorize_oversight_step; }
namespace name60 { using vouch::pacing::build_census; }
namespace name61 { using vouch::pacing::check_advancement; }
namespace name62 { using vouch::pacing::check_pipeline_step; }
namespace name63 { using vouch::pacing::check_redline_ordering; }
namespace name64 { using vouch::pacing::collect_disclosure_round; }
namespace name65 { using vouch::pacing::decide_step_admission; }
namespace name66 { using vouch::pacing::pace_epoch; }
namespace name67 { using vouch::pacing::prove_position; }
namespace name68 { using vouch::pacing::register_concern; }
namespace name69 { using vouch::parse_protocol_time; }
namespace name70 { using vouch::recovery_split_identity; }
namespace name71 { using vouch::reputation::ReputationEngine; }
namespace name72 { using vouch::robotics::mint_robot_identity; }
namespace name73 { using vouch::root_of_trust::verify_identity_chain; }
namespace name74 { using vouch::safe_fetch_json; }
namespace name75 { using vouch::sign_dual; }
namespace name76 { using vouch::sign_reasoned_action; }
namespace name77 { using vouch::sign_tools; }
namespace name78 { using vouch::slhdsa128_sign; }
namespace name79 { using vouch::threshold_sign_share; }
namespace name80 { using vouch::transport::TransportManager; }
namespace name81 { using vouch::verify_authority_state_bound; }
namespace name82 { using vouch::verify_capability; }
namespace name83 { using vouch::verify_did_webvh_log; }
namespace name84 { using vouch::verify_equivocation_proof; }
namespace name85 { using vouch::verify_live_pass; }

int main() { return 0; }
