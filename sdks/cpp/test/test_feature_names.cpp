// Made from sdks/features.json by scripts/reference/check_features.py --write.
// It compiles only when every name exists.

#include "vouch.hpp"
#include "vouch_audit.hpp"
#include "vouch_guard.hpp"
#include "vouch_json.hpp"
#include "vouch_replay.hpp"
#include "vouch_trust.hpp"

namespace name0 { using vouch::AgentIdentity; }
struct Name1 : vouch::AgentIdentity { using vouch::AgentIdentity::delegate; };
struct Name2 : vouch::AgentIdentity { using vouch::AgentIdentity::from_backend; };
struct Name3 : vouch::AgentIdentity { using vouch::AgentIdentity::load; };
struct Name4 : vouch::AgentIdentity { using vouch::AgentIdentity::save; };
struct Name5 : vouch::AgentIdentity { using vouch::AgentIdentity::sign; };
struct Name6 : vouch::AgentIdentity { using vouch::AgentIdentity::verify; };
namespace name7 { using vouch::AuditTrail; }
namespace name8 { using vouch::Credential; }
namespace name9 { using vouch::Guard; }
struct Name10 : vouch::Guard { using vouch::Guard::check; };
struct Name11 : vouch::Guard { using vouch::Guard::check_tool_call; };
namespace name12 { using vouch::GuardOptions; }
namespace name13 { using vouch::MemoryReplayStore; }
struct Name14 : vouch::Policy { using vouch::Policy::check; };
struct Name15 : vouch::Policy { using vouch::Policy::load; };
struct Name16 : vouch::Rules { using vouch::Rules::allow; };
namespace name17 { using vouch::StatusList; }
namespace name18 { using vouch::VouchFleet; }
namespace name19 { using vouch::attenuation::validate_chain; }
namespace name20 { using vouch::build_proof; }
namespace name21 { using vouch::canonicalize; }
namespace name22 { using vouch::check_credential_status; }
namespace name23 { using vouch::check_structure_only; }
namespace name24 { using vouch::commit_intent; }
namespace name25 { using vouch::commit_outcome; }
namespace name26 { using vouch::did_key_from_ed25519_public; }
namespace name27 { using vouch::help_for; }
namespace name28 { using vouch::multikey::encode_ed25519_public; }
namespace name29 { using vouch::parse_protocol_time; }
namespace name30 { using vouch::recovery_split_identity; }
namespace name31 { using vouch::robotics::mint_identity; }
namespace name32 { using vouch::root_of_trust::verify_identity_chain; }
namespace name33 { using vouch::sign_dual; }
namespace name34 { using vouch::sign_reasoned_action; }
namespace name35 { using vouch::slhdsa128_sign; }
namespace name36 { using vouch::threshold_sign_share; }
namespace name37 { using vouch::verify_authority_state_bound; }
namespace name38 { using vouch::verify_capability; }
namespace name39 { using vouch::verify_did_webvh_log; }
namespace name40 { using vouch::verify_equivocation_proof; }
namespace name41 { using vouch::verify_session_voucher; }

int main() { return 0; }
