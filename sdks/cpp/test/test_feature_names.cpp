// Made from sdks/features.json by scripts/reference/check_features.py --write.
// It compiles only when every name exists.

#include "vouch.hpp"
#include "vouch_audit.hpp"
#include "vouch_call.hpp"
#include "vouch_did_webvh.hpp"
#include "vouch_fetch.hpp"
#include "vouch_governor.hpp"
#include "vouch_guard.hpp"
#include "vouch_http_guard.hpp"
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
struct Name5 : vouch::AgentIdentity { using vouch::AgentIdentity::load; };
struct Name6 : vouch::AgentIdentity { using vouch::AgentIdentity::save; };
struct Name7 : vouch::AgentIdentity { using vouch::AgentIdentity::sign; };
struct Name8 : vouch::AgentIdentity { using vouch::AgentIdentity::verify; };
namespace name9 { using vouch::Audit; }
namespace name10 { using vouch::AuditTrail; }
namespace name11 { using vouch::AuthorityEpochs; }
namespace name12 { using vouch::BudgetVerifier; }
namespace name13 { using vouch::Credential; }
namespace name14 { using vouch::Guard; }
struct Name15 : vouch::Guard { using vouch::Guard::check; };
struct Name16 : vouch::Guard { using vouch::Guard::check_agent_card; };
struct Name17 : vouch::Guard { using vouch::Guard::check_openai_tool_call; };
struct Name18 : vouch::Guard { using vouch::Guard::check_tool_call; };
struct Name19 : vouch::Guard { using vouch::Guard::revoke; };
struct Name20 : vouch::Guard { using vouch::Guard::run; };
namespace name21 { using vouch::GuardOptions; }
namespace name22 { using vouch::GuardReason; }
namespace name23 { using vouch::HasuraWebhook; }
struct Name24 : vouch::HttpGuard { using vouch::HttpGuard::check; };
namespace name25 { using vouch::MemoryReplayStore; }
struct Name26 : vouch::Policy { using vouch::Policy::check; };
struct Name27 : vouch::Policy { using vouch::Policy::load; };
namespace name28 { using vouch::RevocationRegistry; }
struct Name29 : vouch::Rules { using vouch::Rules::allow; };
namespace name30 { using vouch::SidecarClient; }
namespace name31 { using vouch::SpiffeBindings; }
namespace name32 { using vouch::StatusList; }
namespace name33 { using vouch::VouchFleet; }
namespace name34 { using vouch::attenuation::validate_chain; }
namespace name35 { using vouch::build_live_authority_cosign; }
namespace name36 { using vouch::build_proof; }
namespace name37 { using vouch::call_resource; }
namespace name38 { using vouch::canonicalize; }
namespace name39 { using vouch::check_credential_status; }
namespace name40 { using vouch::check_structure_only; }
namespace name41 { using vouch::commit_intent; }
namespace name42 { using vouch::commit_outcome; }
namespace name43 { using vouch::create_did_webvh_log; }
namespace name44 { using vouch::did_key_from_ed25519_public; }
namespace name45 { using vouch::governor::compile_task; }
namespace name46 { using vouch::help_for; }
namespace name47 { using vouch::media::sign_image_native; }
namespace name48 { using vouch::multikey::encode_ed25519_public; }
namespace name49 { using vouch::pacing::build_census; }
namespace name50 { using vouch::pacing::pace_epoch; }
namespace name51 { using vouch::parse_protocol_time; }
namespace name52 { using vouch::recovery_split_identity; }
namespace name53 { using vouch::reputation::ReputationEngine; }
namespace name54 { using vouch::robotics::mint_identity; }
namespace name55 { using vouch::root_of_trust::verify_identity_chain; }
namespace name56 { using vouch::safe_fetch_json; }
namespace name57 { using vouch::sign_dual; }
namespace name58 { using vouch::sign_reasoned_action; }
namespace name59 { using vouch::sign_tools; }
namespace name60 { using vouch::slhdsa128_sign; }
namespace name61 { using vouch::threshold_sign_share; }
namespace name62 { using vouch::transport::TransportManager; }
namespace name63 { using vouch::verify_authority_state_bound; }
namespace name64 { using vouch::verify_capability; }
namespace name65 { using vouch::verify_did_webvh_log; }
namespace name66 { using vouch::verify_equivocation_proof; }
namespace name67 { using vouch::verify_live_pass; }

int main() { return 0; }
