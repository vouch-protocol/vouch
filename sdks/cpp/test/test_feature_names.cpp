// Made from sdks/features.json by scripts/reference/check_features.py --write.
// It compiles only when every name exists.

#include "vouch.hpp"
#include "vouch_audit.hpp"
#include "vouch_call.hpp"
#include "vouch_did_webvh.hpp"
#include "vouch_fetch.hpp"
#include "vouch_governor.hpp"
#include "vouch_guard.hpp"
#include "vouch_job.hpp"
#include "vouch_json.hpp"
#include "vouch_limits.hpp"
#include "vouch_live_cosign.hpp"
#include "vouch_media.hpp"
#include "vouch_pacing.hpp"
#include "vouch_replay.hpp"
#include "vouch_reputation.hpp"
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
namespace name14 { using vouch::Credential; }
namespace name15 { using vouch::Guard; }
struct Name16 : vouch::Guard { using vouch::Guard::check; };
struct Name17 : vouch::Guard { using vouch::Guard::check_agent_card; };
struct Name18 : vouch::Guard { using vouch::Guard::check_openai_tool_call; };
struct Name19 : vouch::Guard { using vouch::Guard::check_tool_call; };
struct Name20 : vouch::Guard { using vouch::Guard::revoke; };
struct Name21 : vouch::Guard { using vouch::Guard::run; };
namespace name22 { using vouch::GuardOptions; }
namespace name23 { using vouch::HasuraWebhook; }
namespace name24 { using vouch::MemoryReplayStore; }
struct Name25 : vouch::Policy { using vouch::Policy::check; };
struct Name26 : vouch::Policy { using vouch::Policy::load; };
namespace name27 { using vouch::RevocationRegistry; }
struct Name28 : vouch::Rules { using vouch::Rules::allow; };
namespace name29 { using vouch::SidecarClient; }
namespace name30 { using vouch::SpiffeBindings; }
namespace name31 { using vouch::StatusList; }
namespace name32 { using vouch::VouchFleet; }
namespace name33 { using vouch::attenuation::validate_chain; }
namespace name34 { using vouch::build_live_authority_cosign; }
namespace name35 { using vouch::build_proof; }
namespace name36 { using vouch::canonicalize; }
namespace name37 { using vouch::check_credential_status; }
namespace name38 { using vouch::check_structure_only; }
namespace name39 { using vouch::commit_intent; }
namespace name40 { using vouch::commit_outcome; }
namespace name41 { using vouch::create_did_webvh_log; }
namespace name42 { using vouch::did_key_from_ed25519_public; }
namespace name43 { using vouch::governor::compile_task; }
namespace name44 { using vouch::help_for; }
namespace name45 { using vouch::media::sign_image_native; }
namespace name46 { using vouch::multikey::encode_ed25519_public; }
namespace name47 { using vouch::pacing::build_census; }
namespace name48 { using vouch::pacing::pace_epoch; }
namespace name49 { using vouch::parse_protocol_time; }
namespace name50 { using vouch::recovery_split_identity; }
namespace name51 { using vouch::reputation::ReputationEngine; }
namespace name52 { using vouch::robotics::mint_identity; }
namespace name53 { using vouch::root_of_trust::verify_identity_chain; }
namespace name54 { using vouch::safe_fetch_json; }
namespace name55 { using vouch::sign_dual; }
namespace name56 { using vouch::sign_reasoned_action; }
namespace name57 { using vouch::sign_tools; }
namespace name58 { using vouch::slhdsa128_sign; }
namespace name59 { using vouch::threshold_sign_share; }
namespace name60 { using vouch::transport::TransportManager; }
namespace name61 { using vouch::verify_authority_state_bound; }
namespace name62 { using vouch::verify_capability; }
namespace name63 { using vouch::verify_did_webvh_log; }
namespace name64 { using vouch::verify_equivocation_proof; }
namespace name65 { using vouch::verify_live_pass; }

int main() { return 0; }
