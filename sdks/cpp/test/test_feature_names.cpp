// Made from sdks/features.json by scripts/reference/check_features.py --write.
// It compiles only when every name exists.

#include "vouch.hpp"
#include "vouch_guard.hpp"
#include "vouch_json.hpp"
#include "vouch_replay.hpp"

namespace name0 { using vouch::AgentIdentity; }
struct Name1 : vouch::AgentIdentity { using vouch::AgentIdentity::sign; };
struct Name2 : vouch::AgentIdentity { using vouch::AgentIdentity::verify; };
namespace name3 { using vouch::AuthorityEpochs; }
namespace name4 { using vouch::Credential; }
namespace name5 { using vouch::Guard; }
struct Name6 : vouch::Guard { using vouch::Guard::check; };
struct Name7 : vouch::Guard { using vouch::Guard::check_agent_card; };
struct Name8 : vouch::Guard { using vouch::Guard::check_openai_tool_call; };
struct Name9 : vouch::Guard { using vouch::Guard::check_tool_call; };
namespace name10 { using vouch::GuardOptions; }
namespace name11 { using vouch::HasuraWebhook; }
namespace name12 { using vouch::MemoryReplayStore; }
struct Name13 : vouch::Policy { using vouch::Policy::check; };
struct Name14 : vouch::Policy { using vouch::Policy::load; };
namespace name15 { using vouch::RevocationRegistry; }
struct Name16 : vouch::Rules { using vouch::Rules::allow; };
namespace name17 { using vouch::SpiffeBindings; }
namespace name18 { using vouch::attenuation_rules; }
namespace name19 { using vouch::build_proof; }
namespace name20 { using vouch::canonicalize; }
namespace name21 { using vouch::check_credential_status; }
namespace name22 { using vouch::check_structure_only; }
namespace name23 { using vouch::help_for; }
namespace name24 { using vouch::issue_credential; }
namespace name25 { using vouch::reasoning_rules; }
namespace name26 { using vouch::recovery_split_identity; }
namespace name27 { using vouch::robotics::mint_identity; }
namespace name28 { using vouch::sign_dual; }
namespace name29 { using vouch::slhdsa128_sign; }
namespace name30 { using vouch::threshold_sign_share; }
namespace name31 { using vouch::verify_authority_state_bound; }
namespace name32 { using vouch::verify_decision; }
namespace name33 { using vouch::verify_delegated_chain; }
namespace name34 { using vouch::verify_did_webvh_log; }
namespace name35 { using vouch::verify_equivocation_proof; }
namespace name36 { using vouch::verify_session_voucher; }

int main() { return 0; }
