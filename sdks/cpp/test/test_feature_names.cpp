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
namespace name9 { using vouch::AuditTrail; }
namespace name10 { using vouch::AuthorityEpochs; }
namespace name11 { using vouch::Credential; }
namespace name12 { using vouch::Guard; }
struct Name13 : vouch::Guard { using vouch::Guard::check; };
struct Name14 : vouch::Guard { using vouch::Guard::check_agent_card; };
struct Name15 : vouch::Guard { using vouch::Guard::check_openai_tool_call; };
struct Name16 : vouch::Guard { using vouch::Guard::check_tool_call; };
struct Name17 : vouch::Guard { using vouch::Guard::revoke; };
namespace name18 { using vouch::GuardOptions; }
namespace name19 { using vouch::HasuraWebhook; }
namespace name20 { using vouch::MemoryReplayStore; }
struct Name21 : vouch::Policy { using vouch::Policy::check; };
struct Name22 : vouch::Policy { using vouch::Policy::load; };
namespace name23 { using vouch::RevocationRegistry; }
struct Name24 : vouch::Rules { using vouch::Rules::allow; };
namespace name25 { using vouch::SidecarClient; }
namespace name26 { using vouch::SpiffeBindings; }
namespace name27 { using vouch::StatusList; }
namespace name28 { using vouch::VouchFleet; }
namespace name29 { using vouch::attenuation::validate_chain; }
namespace name30 { using vouch::build_live_authority_cosign; }
namespace name31 { using vouch::build_proof; }
namespace name32 { using vouch::canonicalize; }
namespace name33 { using vouch::check_credential_status; }
namespace name34 { using vouch::check_structure_only; }
namespace name35 { using vouch::commit_intent; }
namespace name36 { using vouch::commit_outcome; }
namespace name37 { using vouch::create_did_webvh_log; }
namespace name38 { using vouch::did_key_from_ed25519_public; }
namespace name39 { using vouch::help_for; }
namespace name40 { using vouch::media::sign_image_native; }
namespace name41 { using vouch::multikey::encode_ed25519_public; }
namespace name42 { using vouch::parse_protocol_time; }
namespace name43 { using vouch::recovery_split_identity; }
namespace name44 { using vouch::robotics::mint_identity; }
namespace name45 { using vouch::root_of_trust::verify_identity_chain; }
namespace name46 { using vouch::safe_fetch_json; }
namespace name47 { using vouch::sign_dual; }
namespace name48 { using vouch::sign_reasoned_action; }
namespace name49 { using vouch::sign_tools; }
namespace name50 { using vouch::slhdsa128_sign; }
namespace name51 { using vouch::threshold_sign_share; }
namespace name52 { using vouch::transport::TransportManager; }
namespace name53 { using vouch::verify_authority_state_bound; }
namespace name54 { using vouch::verify_capability; }
namespace name55 { using vouch::verify_did_webvh_log; }
namespace name56 { using vouch::verify_equivocation_proof; }
namespace name57 { using vouch::verify_session_voucher; }

int main() { return 0; }
