// Made from sdks/features.json by scripts/reference/check_features.py --write.
// It compiles only when every name exists.

#include "vouch.hpp"
#include "vouch_audit.hpp"
#include "vouch_call.hpp"
#include "vouch_did_webvh.hpp"
#include "vouch_fetch.hpp"
#include "vouch_guard.hpp"
#include "vouch_json.hpp"
#include "vouch_live_cosign.hpp"
#include "vouch_media.hpp"
#include "vouch_replay.hpp"
#include "vouch_robot_tools.hpp"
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
namespace name12 { using vouch::Credential; }
namespace name13 { using vouch::Guard; }
struct Name14 : vouch::Guard { using vouch::Guard::check; };
struct Name15 : vouch::Guard { using vouch::Guard::check_agent_card; };
struct Name16 : vouch::Guard { using vouch::Guard::check_openai_tool_call; };
struct Name17 : vouch::Guard { using vouch::Guard::check_tool_call; };
struct Name18 : vouch::Guard { using vouch::Guard::revoke; };
struct Name19 : vouch::Guard { using vouch::Guard::run; };
namespace name20 { using vouch::GuardOptions; }
namespace name21 { using vouch::HasuraWebhook; }
namespace name22 { using vouch::MemoryReplayStore; }
struct Name23 : vouch::Policy { using vouch::Policy::check; };
struct Name24 : vouch::Policy { using vouch::Policy::load; };
namespace name25 { using vouch::RevocationRegistry; }
struct Name26 : vouch::Rules { using vouch::Rules::allow; };
namespace name27 { using vouch::SidecarClient; }
namespace name28 { using vouch::SpiffeBindings; }
namespace name29 { using vouch::StatusList; }
namespace name30 { using vouch::VouchFleet; }
namespace name31 { using vouch::attenuation::validate_chain; }
namespace name32 { using vouch::build_live_authority_cosign; }
namespace name33 { using vouch::build_proof; }
namespace name34 { using vouch::canonicalize; }
namespace name35 { using vouch::check_credential_status; }
namespace name36 { using vouch::check_structure_only; }
namespace name37 { using vouch::commit_intent; }
namespace name38 { using vouch::commit_outcome; }
namespace name39 { using vouch::create_did_webvh_log; }
namespace name40 { using vouch::did_key_from_ed25519_public; }
namespace name41 { using vouch::help_for; }
namespace name42 { using vouch::media::sign_image_native; }
namespace name43 { using vouch::multikey::encode_ed25519_public; }
namespace name44 { using vouch::parse_protocol_time; }
namespace name45 { using vouch::recovery_split_identity; }
namespace name46 { using vouch::robotics::mint_identity; }
namespace name47 { using vouch::root_of_trust::verify_identity_chain; }
namespace name48 { using vouch::safe_fetch_json; }
namespace name49 { using vouch::sign_dual; }
namespace name50 { using vouch::sign_reasoned_action; }
namespace name51 { using vouch::sign_tools; }
namespace name52 { using vouch::slhdsa128_sign; }
namespace name53 { using vouch::threshold_sign_share; }
namespace name54 { using vouch::transport::TransportManager; }
namespace name55 { using vouch::verify_authority_state_bound; }
namespace name56 { using vouch::verify_capability; }
namespace name57 { using vouch::verify_did_webvh_log; }
namespace name58 { using vouch::verify_equivocation_proof; }
namespace name59 { using vouch::verify_live_pass; }

int main() { return 0; }
