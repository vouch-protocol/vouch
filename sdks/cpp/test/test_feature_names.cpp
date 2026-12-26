// Made from sdks/features.json by scripts/reference/check_features.py --write.
// It compiles only when every name exists.

#include "vouch.hpp"
#include "vouch_audit.hpp"
#include "vouch_guard.hpp"
#include "vouch_json.hpp"
#include "vouch_replay.hpp"

namespace name0 { using vouch::AgentIdentity; }
struct Name1 : vouch::AgentIdentity { using vouch::AgentIdentity::sign; };
struct Name2 : vouch::AgentIdentity { using vouch::AgentIdentity::verify; };
namespace name3 { using vouch::AuditTrail; }
namespace name4 { using vouch::Credential; }
namespace name5 { using vouch::Guard; }
struct Name6 : vouch::Guard { using vouch::Guard::check; };
struct Name7 : vouch::Guard { using vouch::Guard::check_tool_call; };
namespace name8 { using vouch::GuardOptions; }
namespace name9 { using vouch::MemoryReplayStore; }
struct Name10 : vouch::Policy { using vouch::Policy::check; };
struct Name11 : vouch::Policy { using vouch::Policy::load; };
struct Name12 : vouch::Rules { using vouch::Rules::allow; };
namespace name13 { using vouch::attenuation_rules; }
namespace name14 { using vouch::build_proof; }
namespace name15 { using vouch::canonicalize; }
namespace name16 { using vouch::check_credential_status; }
namespace name17 { using vouch::check_structure_only; }
namespace name18 { using vouch::commit_intent; }
namespace name19 { using vouch::commit_outcome; }
namespace name20 { using vouch::help_for; }
namespace name21 { using vouch::issue_credential; }
namespace name22 { using vouch::recovery_split_identity; }
namespace name23 { using vouch::robotics::mint_identity; }
namespace name24 { using vouch::sign_dual; }
namespace name25 { using vouch::sign_reasoned_action; }
namespace name26 { using vouch::slhdsa128_sign; }
namespace name27 { using vouch::threshold_sign_share; }
namespace name28 { using vouch::verify_authority_state_bound; }
namespace name29 { using vouch::verify_capability; }
namespace name30 { using vouch::verify_decision; }
namespace name31 { using vouch::verify_delegated_chain; }
namespace name32 { using vouch::verify_did_webvh_log; }
namespace name33 { using vouch::verify_equivocation_proof; }
namespace name34 { using vouch::verify_session_voucher; }

int main() { return 0; }
