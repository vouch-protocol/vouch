// Made from sdks/features.json by scripts/reference/check_features.py --write.
// It compiles only when every name exists.

#include "vouch.hpp"
#include "vouch_guard.hpp"
#include "vouch_json.hpp"
#include "vouch_replay.hpp"

namespace name0 { using vouch::AgentIdentity; }
struct Name1 : vouch::AgentIdentity { using vouch::AgentIdentity::sign; };
struct Name2 : vouch::AgentIdentity { using vouch::AgentIdentity::verify; };
namespace name3 { using vouch::Credential; }
struct Name4 : vouch::Guard { using vouch::Guard::check; };
struct Name5 : vouch::Guard { using vouch::Guard::check_tool_call; };
namespace name6 { using vouch::MemoryReplayStore; }
struct Name7 : vouch::Policy { using vouch::Policy::check; };
struct Name8 : vouch::Policy { using vouch::Policy::load; };
struct Name9 : vouch::Rules { using vouch::Rules::allow; };
namespace name10 { using vouch::attenuation_rules; }
namespace name11 { using vouch::build_proof; }
namespace name12 { using vouch::canonicalize; }
namespace name13 { using vouch::check_credential_status; }
namespace name14 { using vouch::check_structure_only; }
namespace name15 { using vouch::guard_authority_refusal; }
namespace name16 { using vouch::guard_session_refusal; }
namespace name17 { using vouch::help_for; }
namespace name18 { using vouch::issue_credential; }
namespace name19 { using vouch::reasoning_rules; }
namespace name20 { using vouch::recovery_split_identity; }
namespace name21 { using vouch::robotics::mint_identity; }
namespace name22 { using vouch::sign_dual; }
namespace name23 { using vouch::slhdsa128_sign; }
namespace name24 { using vouch::threshold_sign_share; }
namespace name25 { using vouch::verify_authority_state_bound; }
namespace name26 { using vouch::verify_decision; }
namespace name27 { using vouch::verify_delegated_chain; }
namespace name28 { using vouch::verify_did_webvh_log; }
namespace name29 { using vouch::verify_equivocation_proof; }
namespace name30 { using vouch::verify_session_voucher; }

int main() { return 0; }
