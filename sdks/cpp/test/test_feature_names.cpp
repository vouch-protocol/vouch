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
namespace name7 { using vouch::Audit; }
namespace name8 { using vouch::AuditTrail; }
namespace name9 { using vouch::Credential; }
namespace name10 { using vouch::Guard; }
struct Name11 : vouch::Guard { using vouch::Guard::check; };
struct Name12 : vouch::Guard { using vouch::Guard::check_tool_call; };
struct Name13 : vouch::Guard { using vouch::Guard::revoke; };
namespace name14 { using vouch::GuardOptions; }
namespace name15 { using vouch::MemoryReplayStore; }
struct Name16 : vouch::Policy { using vouch::Policy::check; };
struct Name17 : vouch::Policy { using vouch::Policy::load; };
struct Name18 : vouch::Rules { using vouch::Rules::allow; };
namespace name19 { using vouch::StatusList; }
namespace name20 { using vouch::VouchFleet; }
namespace name21 { using vouch::attenuation::validate_chain; }
namespace name22 { using vouch::build_proof; }
namespace name23 { using vouch::canonicalize; }
namespace name24 { using vouch::check_credential_status; }
namespace name25 { using vouch::check_structure_only; }
namespace name26 { using vouch::commit_intent; }
namespace name27 { using vouch::commit_outcome; }
namespace name28 { using vouch::did_key_from_ed25519_public; }
namespace name29 { using vouch::help_for; }
namespace name30 { using vouch::multikey::encode_ed25519_public; }
namespace name31 { using vouch::parse_protocol_time; }
namespace name32 { using vouch::recovery_split_identity; }
namespace name33 { using vouch::robotics::mint_identity; }
namespace name34 { using vouch::root_of_trust::verify_identity_chain; }
namespace name35 { using vouch::sign_dual; }
namespace name36 { using vouch::sign_reasoned_action; }
namespace name37 { using vouch::slhdsa128_sign; }
namespace name38 { using vouch::threshold_sign_share; }
namespace name39 { using vouch::verify_authority_state_bound; }
namespace name40 { using vouch::verify_capability; }
namespace name41 { using vouch::verify_did_webvh_log; }
namespace name42 { using vouch::verify_equivocation_proof; }
namespace name43 { using vouch::verify_session_voucher; }

int main() { return 0; }
