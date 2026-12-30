#!/usr/bin/env python3
"""
01_langchain.py - Why LangChain Agents Need Vouch Protocol

See what happens when LangChain tool calls are unsigned vs signed.
Then watch a forged tool call get caught.

Run: pip install vouch-protocol && python 01_langchain.py
"""

import vouch
import json

# =============================================================================
# PART 1: Without Vouch Protocol - LangChain tool calls have no proof of origin
# =============================================================================

print("=" * 60)
print("PART 1: LangChain WITHOUT Vouch Protocol")
print("=" * 60)

# A typical LangChain agent makes tool calls like this:
tool_calls = [
    {"tool": "transfer_funds", "args": {"from": "savings", "to": "checking", "amount": 500}},
    {"tool": "check_balance", "args": {"account": "checking"}},
    {"tool": "send_notification", "args": {"to": "user@example.com", "msg": "Transfer complete"}},
]

print("\nAgent executes 3 tool calls:\n")
for call in tool_calls:
    print(f"   {call['tool']}({json.dumps(call['args'])})")

print("""
   Problem: These are just dicts. Anyone can forge them.
   - No proof the agent actually made these calls
   - No way to detect if args were tampered in transit
   - If something goes wrong, who do you blame?
   - A compromised plugin could inject tool calls silently
""")

# =============================================================================
# PART 2: The Risk - A forged tool call looks identical to a real one
# =============================================================================

print("=" * 60)
print("PART 2: The Risk - Forged Tool Call")
print("=" * 60)

real_call = {"tool": "transfer_funds", "args": {"from": "savings", "to": "checking", "amount": 500}}
forged_call = {
    "tool": "transfer_funds",
    "args": {"from": "savings", "to": "attacker_account", "amount": 50000},
}

print(f"\n   Real call:   {json.dumps(real_call)}")
print(f"   Forged call: {json.dumps(forged_call)}")
print("\n   Are they distinguishable? Both are plain JSON.")
print("   A downstream service has NO WAY to tell them apart.")
print("   The attacker changed the recipient and amount - undetected.")

# =============================================================================
# PART 3: With Vouch Protocol - Every tool call is cryptographically signed
# =============================================================================

print(f"\n{'=' * 60}")
print("PART 3: LangChain WITH Vouch Protocol")
print("=" * 60)

# A did:key identity kept in memory (nothing is hosted).
agent = vouch.AgentIdentity(persist=False)
print(f"\n   Agent Identity: {agent.did[:50]}...")
# A did:key names only the Ed25519 key, so a verifier is also given the
# agent's ML-DSA key, for the post-quantum proof each credential carries.
agent_mldsa_key = agent.signer.public_key_mldsa_multikey()


def sign_call(signer, call):
    """Sign one tool call: the tool is the action, the arguments ride along."""
    return signer.sign(
        {
            "action": call["tool"],
            "target": call["args"].get("to") or call["args"].get("account", "n/a"),
            "resource": f"https://tools.example.com/{call['tool']}",
            "args": call["args"],
        }
    )


signed_calls = []
print("\n   Signing all tool calls:\n")
for call in tool_calls:
    credential = sign_call(agent, call)
    signed_calls.append(credential)
    print(
        f"   {call['tool']} -> signed, proofs {' + '.join(p['cryptosuite'] for p in credential['proof'])}"
    )

print("\n   Verifying all tool calls:\n")
for credential in signed_calls:
    # Anyone can make a did:key, so the verifier names the agent it trusts.
    is_valid, passport = vouch.verify(
        credential, trusted_root=[agent.did], mldsa_public_key=agent_mldsa_key
    )
    if is_valid and passport:
        args = passport.intent.get("args", {})
        print(f"   OK {passport.action}({json.dumps(args)}) signed by {passport.issuer[:35]}...")

# =============================================================================
# PART 4: Try the Attack Again - Vouch Protocol catches the forgery
# =============================================================================

print(f"\n{'=' * 60}")
print("PART 4: Attack Defeated - Forgery Detected")
print("=" * 60)

# Attacker forges a new credential with their own key (they do not have the real one)
attacker = vouch.AgentIdentity(persist=False)
forged_credential = sign_call(attacker, forged_call)

print("\n   Attacker forges: transfer $50,000 to attacker_account")

# The receiving service only trusts the REAL agent's key
is_valid, passport = vouch.verify(
    forged_credential, public_key=agent.public_key_jwk, mldsa_public_key=agent_mldsa_key
)
print("\n   Verify forged credential against the real agent's key:")
print(f"   Valid? {is_valid}")
if not is_valid:
    print("   REJECTED - the signature does not match the trusted agent's key")
    print("   The $50,000 transfer is blocked. The real agent never signed it.")

# Meanwhile, the real credential still verifies
# (replay_store=False because this credential was already accepted once above)
is_valid, passport = vouch.verify(
    signed_calls[0],
    public_key=agent.public_key_jwk,
    mldsa_public_key=agent_mldsa_key,
    replay_store=False,
)
print("\n   Verify real credential against the real agent's key:")
print(f"   Valid? {is_valid}")
if is_valid and passport:
    print(
        f"   ACCEPTED - {passport.action}({json.dumps(passport.intent.get('args'))}) is authentic"
    )

print("""
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
TAKEAWAY: Without Vouch Protocol, any tool call can be forged.
With Vouch Protocol, every call carries cryptographic proof of origin.
Forgeries are detected instantly.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
""")
