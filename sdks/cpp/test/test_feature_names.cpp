// Made from sdks/features.json by scripts/reference/check_features.py --write.
// It compiles only when every name exists.

#include "vouch.hpp"

namespace name0 { using vouch::AgentIdentity; }
struct Name1 : vouch::AgentIdentity { using vouch::AgentIdentity::sign; };
struct Name2 : vouch::AgentIdentity { using vouch::AgentIdentity::verify; };
namespace name3 { using vouch::Credential; }
namespace name4 { using vouch::attenuation_rules; }
namespace name5 { using vouch::build_proof; }
namespace name6 { using vouch::canonicalize; }
namespace name7 { using vouch::check_credential_status; }
namespace name8 { using vouch::check_structure_only; }
namespace name9 { using vouch::guard_authority_refusal; }
namespace name10 { using vouch::guard_session_refusal; }
namespace name11 { using vouch::help_for; }
namespace name12 { using vouch::issue_credential; }
namespace name13 { using vouch::reasoning_rules; }
namespace name14 { using vouch::recovery_split_identity; }
namespace name15 { using vouch::robotics::mint_identity; }
namespace name16 { using vouch::sign_dual; }
namespace name17 { using vouch::slhdsa128_sign; }
namespace name18 { using vouch::threshold_sign_share; }
namespace name19 { using vouch::verify_authority_state_bound; }
namespace name20 { using vouch::verify_decision; }
namespace name21 { using vouch::verify_delegated_chain; }
namespace name22 { using vouch::verify_did_webvh_log; }
namespace name23 { using vouch::verify_equivocation_proof; }
namespace name24 { using vouch::verify_session_voucher; }

int main() { return 0; }
