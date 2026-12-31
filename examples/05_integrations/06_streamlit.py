#!/usr/bin/env python3
"""
06_streamlit.py - Why Streamlit AI Dashboards Need Vouch Protocol

See what happens when AI dashboard actions are unsigned vs signed.
Then watch a falsified AI response get caught.

Run: pip install vouch-protocol && python 06_streamlit.py
"""

import copy
import json

import vouch

# =============================================================================
# PART 1: Without Vouch Protocol - Dashboard actions have no verifiable record
# =============================================================================

print("=" * 60)
print("PART 1: Streamlit Dashboard WITHOUT Vouch Protocol")
print("=" * 60)

# A typical AI-powered dashboard session
session_log = [
    {"action": "query", "user": "alice@corp.com", "input": "What's our Q3 revenue forecast?"},
    {"action": "ai_response", "model": "gpt-4", "output": "Q3 forecast: $12.5M based on pipeline"},
    {"action": "export", "user": "alice@corp.com", "format": "csv", "rows": 1250},
]

print("\nDashboard session with AI:\n")
for entry in session_log:
    if entry["action"] == "query":
        print(f'   [User Query] "{entry["input"]}"')
    elif entry["action"] == "ai_response":
        print(f'   [AI Response] "{entry["output"]}"')
    elif entry["action"] == "export":
        print(f"   [Data Export] {entry['rows']} rows as {entry['format']}")

print("""
   Problem: The session log is just an array of dicts.
   - If the AI said "$12.5M" but someone later claims it said "$20M", who's right?
   - The export could be modified after download - no integrity proof
   - Session logs are mutable - anyone with DB access can edit them
   - For regulated industries (finance, healthcare), this is a compliance gap
""")

# =============================================================================
# PART 2: The Risk - AI response is falsified after the fact
# =============================================================================

print("=" * 60)
print("PART 2: The Risk - Falsified AI Response")
print("=" * 60)

print("""
   Scenario: The AI forecast said "$12.5M". A trader makes decisions
   based on this. The trade goes wrong. The trader edits the session
   log to make it look like the AI said "$20M" - shifting blame to
   the AI system.

   Original log entry:
     {"action": "ai_response", "output": "Q3 forecast: $12.5M"}

   Falsified log entry:
     {"action": "ai_response", "output": "Q3 forecast: $20M"}
""")

original = {"action": "ai_response", "output": "Q3 forecast: $12.5M based on pipeline"}
falsified = {"action": "ai_response", "output": "Q3 forecast: $20M based on pipeline"}
print(f"   Original: {json.dumps(original)}")
print(f"   Falsified: {json.dumps(falsified)}")
print("\n   Both are plain JSON. In a dispute, there's no way to prove")
print("   which version is authentic. The AI can't defend itself.")

# =============================================================================
# PART 3: With Vouch Protocol - Every dashboard action is signed
# =============================================================================

print(f"\n{'=' * 60}")
print("PART 3: Streamlit Dashboard WITH Vouch Protocol")
print("=" * 60)

# A did:key identity kept in memory (nothing is hosted).
dashboard = vouch.AgentIdentity(persist=False)
print(f"\n   Dashboard Identity: {dashboard.did[:50]}...")
# A did:key names only the Ed25519 key, so a verifier is also given the
# dashboard's ML-DSA key, for the post-quantum proof each credential carries.
dashboard_mldsa_key = dashboard.signer.public_key_mldsa_multikey()

SESSION = "https://dashboard.example.com/sessions/q3-forecast"


def sign_action(signer, action, target, **details):
    """Sign one dashboard action: what happened, to what, with its details."""
    return signer.sign({"action": action, "target": target, "resource": SESSION, **details})


audit_log = []
print("\n   Signing all session actions:\n")

# Sign user query
query_credential = sign_action(
    dashboard,
    "query",
    "alice@corp.com",
    input="What's our Q3 revenue forecast?",
)
audit_log.append(("User Query", query_credential))
print("   [Query] signed")

# Sign AI response
response_credential = sign_action(
    dashboard,
    "ai_response",
    "gpt-4",
    output="Q3 forecast: $12.5M based on pipeline",
    confidence=0.87,
)
audit_log.append(("AI Response", response_credential))
print("   [AI Response] signed")

# Sign data export
export_credential = sign_action(dashboard, "export", "alice@corp.com", format="csv", rows=1250)
audit_log.append(("Data Export", export_credential))
print("   [Export] signed")

print("\n   Verify session audit log:\n")
for label, credential in audit_log:
    is_valid, passport = vouch.verify(
        credential, public_key=dashboard.public_key_jwk, mldsa_public_key=dashboard_mldsa_key
    )
    if is_valid and passport:
        print(f"   OK {label}: action={passport.action} | DID={passport.issuer[:30]}...")

# =============================================================================
# PART 4: Try the Attack Again - Falsified response is caught
# =============================================================================

print(f"\n{'=' * 60}")
print("PART 4: Attack Defeated - Falsification Detected")
print("=" * 60)

# The signed AI response contains the ORIGINAL output
# (replay_store=False: it was accepted above already)
is_valid, passport = vouch.verify(
    response_credential,
    public_key=dashboard.public_key_jwk,
    mldsa_public_key=dashboard_mldsa_key,
    replay_store=False,
)
if is_valid and passport:
    signed_output = passport.intent.get("output")
    print(f'\n   Signed AI response: "{signed_output}"')
    print('   Trader claims AI said: "Q3 forecast: $20M based on pipeline"')
    print("\n   The cryptographic record proves the AI said $12.5M, not $20M.")

# The trader edits the signed record to say $20M. The signature no longer fits.
edited = copy.deepcopy(response_credential)
edited["credentialSubject"]["intent"]["output"] = "Q3 forecast: $20M based on pipeline"
outcome = vouch.verify(
    edited,
    public_key=dashboard.public_key_jwk,
    mldsa_public_key=dashboard_mldsa_key,
    replay_store=False,
)
print(f"\n   Edited record still valid? {outcome[0]} ({outcome.reason})")
print("   The credential cannot be edited without invalidating the signature.")

# Can the trader forge a new credential with $20M?
trader = vouch.AgentIdentity(persist=False)
forged = sign_action(trader, "ai_response", "gpt-4", output="Q3 forecast: $20M based on pipeline")

print("\n   Trader forges a new credential with $20M...")
is_valid, _ = vouch.verify(
    forged, public_key=dashboard.public_key_jwk, mldsa_public_key=dashboard_mldsa_key
)
print(f"   Valid against dashboard's trusted key? {is_valid}")
if not is_valid:
    print("   REJECTED - not signed by the dashboard's identity")
    print("   The original $12.5M response stands as the authentic record.")

print("""
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
TAKEAWAY: AI dashboards generate advice that drives decisions.
Without Vouch Protocol, session logs can be edited to shift blame.
With Vouch Protocol, every query, response, and export carries an
immutable cryptographic signature. What the AI actually said
is provable - protecting both users and the AI system.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
""")
