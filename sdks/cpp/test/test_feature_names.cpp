// Made from sdks/features.json by scripts/reference/check_features.py --write.
// It compiles only when every name exists.

#include "vouch.hpp"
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
namespace name7 { using vouch::Credential; }
namespace name8 { using vouch::Guard; }
struct Name9 : vouch::Guard { using vouch::Guard::check; };
struct Name10 : vouch::Guard { using vouch::Guard::check_tool_call; };
namespace name11 { using vouch::GuardOptions; }
namespace name12 { using vouch::MemoryReplayStore; }
struct Name13 : vouch::Policy { using vouch::Policy::check; };
struct Name14 : vouch::Policy { using vouch::Policy::load; };
struct Name15 : vouch::Rules { using vouch::Rules::allow; };
namespace name16 { using vouch::StatusList; }
namespace name17 { using vouch::VouchFleet; }
namespace name18 { using vouch::attenuation::validate_chain; }
namespace name19 { using vouch::build_proof; }
namespace name20 { using vouch::canonicalize; }
namespace name21 { using vouch::check_credential_status; }
namespace name22 { using vouch::check_structure_only; }
namespace name23 { using vouch::did_key_from_ed25519_public; }
namespace name24 { using vouch::help_for; }
namespace name25 { using vouch::multikey::encode_ed25519_public; }
namespace name26 { using vouch::parse_protocol_time; }
namespace name27 { using vouch::reasoning_rules; }
namespace name28 { using vouch::recovery_split_identity; }
namespace name29 { using vouch::robotics::mint_identity; }
namespace name30 { using vouch::root_of_trust::verify_identity_chain; }
namespace name31 { using vouch::sign_dual; }
namespace name32 { using vouch::slhdsa128_sign; }
namespace name33 { using vouch::threshold_sign_share; }
namespace name34 { using vouch::verify_authority_state_bound; }
namespace name35 { using vouch::verify_did_webvh_log; }
namespace name36 { using vouch::verify_equivocation_proof; }
namespace name37 { using vouch::verify_session_voucher; }

int main() { return 0; }
