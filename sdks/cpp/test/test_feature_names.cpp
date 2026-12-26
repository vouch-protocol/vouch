// Made from sdks/features.json by scripts/reference/check_features.py --write.
// It compiles only when every name exists.

#include "vouch.hpp"
#include "vouch_call.hpp"
#include "vouch_guard.hpp"
#include "vouch_json.hpp"
#include "vouch_replay.hpp"

namespace name0 { using vouch::AgentIdentity; }
struct Name1 : vouch::AgentIdentity { using vouch::AgentIdentity::call; };
struct Name2 : vouch::AgentIdentity { using vouch::AgentIdentity::delegate; };
struct Name3 : vouch::AgentIdentity { using vouch::AgentIdentity::from_backend; };
struct Name4 : vouch::AgentIdentity { using vouch::AgentIdentity::load; };
struct Name5 : vouch::AgentIdentity { using vouch::AgentIdentity::save; };
struct Name6 : vouch::AgentIdentity { using vouch::AgentIdentity::sign; };
struct Name7 : vouch::AgentIdentity { using vouch::AgentIdentity::verify; };
namespace name8 { using vouch::Credential; }
namespace name9 { using vouch::Guard; }
struct Name10 : vouch::Guard { using vouch::Guard::check; };
struct Name11 : vouch::Guard { using vouch::Guard::check_tool_call; };
namespace name12 { using vouch::GuardOptions; }
namespace name13 { using vouch::MemoryReplayStore; }
struct Name14 : vouch::Policy { using vouch::Policy::check; };
struct Name15 : vouch::Policy { using vouch::Policy::load; };
struct Name16 : vouch::Rules { using vouch::Rules::allow; };
namespace name17 { using vouch::attenuation_rules; }
namespace name18 { using vouch::build_proof; }
namespace name19 { using vouch::canonicalize; }
namespace name20 { using vouch::check_credential_status; }
namespace name21 { using vouch::check_structure_only; }
namespace name22 { using vouch::help_for; }
namespace name23 { using vouch::reasoning_rules; }
namespace name24 { using vouch::recovery_split_identity; }
namespace name25 { using vouch::robotics::mint_identity; }
namespace name26 { using vouch::sign_dual; }
namespace name27 { using vouch::sign_tools; }
namespace name28 { using vouch::slhdsa128_sign; }
namespace name29 { using vouch::threshold_sign_share; }
namespace name30 { using vouch::verify_authority_state_bound; }
namespace name31 { using vouch::verify_delegated_chain; }
namespace name32 { using vouch::verify_did_webvh_log; }
namespace name33 { using vouch::verify_equivocation_proof; }
namespace name34 { using vouch::verify_session_voucher; }

int main() { return 0; }
