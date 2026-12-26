// Made from sdks/features.json by scripts/reference/check_features.py --write.
// It compiles only when every name exists.

#include "vouch.hpp"
#include "vouch_guard.hpp"
#include "vouch_json.hpp"
#include "vouch_replay.hpp"
#include "vouch_trust.hpp"

namespace name0 { using vouch::AgentIdentity; }
struct Name1 : vouch::AgentIdentity { using vouch::AgentIdentity::sign; };
struct Name2 : vouch::AgentIdentity { using vouch::AgentIdentity::verify; };
namespace name3 { using vouch::Credential; }
namespace name4 { using vouch::Guard; }
struct Name5 : vouch::Guard { using vouch::Guard::check; };
struct Name6 : vouch::Guard { using vouch::Guard::check_tool_call; };
namespace name7 { using vouch::GuardOptions; }
namespace name8 { using vouch::MemoryReplayStore; }
struct Name9 : vouch::Policy { using vouch::Policy::check; };
struct Name10 : vouch::Policy { using vouch::Policy::load; };
struct Name11 : vouch::Rules { using vouch::Rules::allow; };
namespace name12 { using vouch::StatusList; }
namespace name13 { using vouch::VouchFleet; }
namespace name14 { using vouch::attenuation::validate_chain; }
namespace name15 { using vouch::build_proof; }
namespace name16 { using vouch::canonicalize; }
namespace name17 { using vouch::check_credential_status; }
namespace name18 { using vouch::check_structure_only; }
namespace name19 { using vouch::did_key_from_ed25519_public; }
namespace name20 { using vouch::help_for; }
namespace name21 { using vouch::issue_credential; }
namespace name22 { using vouch::multikey::encode_ed25519_public; }
namespace name23 { using vouch::parse_protocol_time; }
namespace name24 { using vouch::reasoning_rules; }
namespace name25 { using vouch::recovery_split_identity; }
namespace name26 { using vouch::robotics::mint_identity; }
namespace name27 { using vouch::root_of_trust::verify_identity_chain; }
namespace name28 { using vouch::sign_dual; }
namespace name29 { using vouch::slhdsa128_sign; }
namespace name30 { using vouch::threshold_sign_share; }
namespace name31 { using vouch::verify_authority_state_bound; }
namespace name32 { using vouch::verify_decision; }
namespace name33 { using vouch::verify_did_webvh_log; }
namespace name34 { using vouch::verify_equivocation_proof; }
namespace name35 { using vouch::verify_session_voucher; }

int main() { return 0; }
