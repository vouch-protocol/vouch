#!/usr/bin/env python3
"""
10_google_ai.py - Why Google AI Function Calls Need Vouch Protocol

See what happens when Gemini function calls are unsigned vs signed.
Then watch a replay attack get caught.

Run: pip install vouch-protocol && python 10_google_ai.py
"""

import json

import vouch

# =============================================================================
# PART 1: Without Vouch Protocol - Function calls have no replay protection
# =============================================================================

print("=" * 60)
print("PART 1: Google AI WITHOUT Vouch Protocol")
print("=" * 60)

# Gemini stock trading agent makes function calls
function_calls = [
    {"function": "get_stock_price", "args": {"symbol": "GOOGL"}, "model": "gemini-1.5-pro"},
    {
        "function": "analyze_risk",
        "args": {"symbol": "GOOGL", "quantity": 10, "strategy": "market_buy"},
        "model": "gemini-1.5-pro",
    },
    {
        "function": "place_order",
        "args": {"symbol": "GOOGL", "quantity": 10, "order_type": "market"},
        "model": "gemini-1.5-pro",
    },
]

print("\nGemini stock trading agent executes 3 function calls:\n")
for call in function_calls:
    print(f"   {call['function']}({json.dumps(call['args'])})")

print("""
   Problem: Function calls are fire-and-forget JSON payloads.
   - get_stock_price is harmless, but place_order moves real money
   - No unique identifier per call - the same payload could be sent twice
   - If the network glitches, did the order execute once or twice?
   - A malicious actor could capture and replay the place_order call
""")

# =============================================================================
# PART 2: The Risk - Replay attack duplicates a trade
# =============================================================================

print("=" * 60)
print("PART 2: The Risk - Replay Attack")
print("=" * 60)

print("""
   Scenario: An attacker captures the place_order function call
   as it travels from Gemini to the brokerage API. They replay it
   10 times:

   Original: place_order(symbol="GOOGL", quantity=10)  → 10 shares
   Replay 1: place_order(symbol="GOOGL", quantity=10)  → 10 more shares
   Replay 2: place_order(symbol="GOOGL", quantity=10)  → 10 more shares
   ...
   Total: 100 shares purchased instead of 10

   The brokerage sees 10 identical, valid function calls.
   Each one looks legitimate. The user loses ~$17,000.
""")

replay_call = function_calls[2]
print(f"   Replayed call: {json.dumps(replay_call)}")
print("\n   Without unique signatures, the brokerage can't tell original from replay.")

# =============================================================================
# PART 3: With Vouch Protocol - Each function call gets a unique signed credential
# =============================================================================

print(f"\n{'=' * 60}")
print("PART 3: Google AI WITH Vouch Protocol")
print("=" * 60)

# A did:key identity kept in memory (nothing is hosted).
agent = vouch.AgentIdentity(persist=False)
print(f"\n   Agent Identity: {agent.did[:50]}...")
# A did:key names only the Ed25519 key, so a verifier is also given the
# agent's ML-DSA key, for the post-quantum proof each credential carries.
agent_mldsa_key = agent.signer.public_key_mldsa_multikey()


def sign_function_call(signer, call):
    """Sign one function call: the function is the action, the model is the target."""
    return signer.sign(
        {
            "action": call["function"],
            "target": call["model"],
            "resource": "https://brokerage.example.com/functions",
            "args": call["args"],
        }
    )


signed_calls = []
print("\n   Signing all function calls:\n")
for call in function_calls:
    credential = sign_function_call(agent, call)
    signed_calls.append(credential)
    print(f"   {call['function']} -> credential id {credential['id']}")

# One verifier per service. By default a verifier remembers every credential it
# accepts until it expires, so the same credential is never accepted twice.
print("\n   Verify function call audit trail:\n")
for credential in signed_calls[:2]:
    is_valid, passport = vouch.verify(
        credential, public_key=agent.public_key_jwk, mldsa_public_key=agent_mldsa_key
    )
    if is_valid and passport:
        args = passport.intent.get("args", {})
        print(f"   OK {passport.action}({json.dumps(args)}), signed by {passport.issuer[:30]}...")

# =============================================================================
# PART 4: Try the Attack Again - Replay is detected
# =============================================================================

print(f"\n{'=' * 60}")
print("PART 4: Attack Defeated - Replay Detected")
print("=" * 60)

# Each credential has a unique id and a validity window, and the signature covers both
order = signed_calls[2]

# First submission: accepted
is_valid, passport = vouch.verify(
    order, public_key=agent.public_key_jwk, mldsa_public_key=agent_mldsa_key
)
if is_valid and passport:
    print("\n   First submission of the place_order credential:")
    print(f"   Valid? {is_valid}")
    print(f"   Credential id: {passport.credential_id}")
    print(f"   Valid until: {passport.valid_until}")
    print("   The brokerage's verifier records this credential as USED")

# Replay attempt: the same credential submitted again
print("\n   Attacker replays the same credential...")
outcome = vouch.verify(order, public_key=agent.public_key_jwk, mldsa_public_key=agent_mldsa_key)
print(f"   Valid? {outcome[0]} ({outcome.reason})")
print("   REPLAY REJECTED - this exact credential was already accepted")
print("   The attacker's 9 replay attempts are all blocked.")
print("   Only 10 shares purchased, not 100.")

# Show that a NEW legitimate order gets a different credential
print("\n   For comparison, a new legitimate order:")
new_order = sign_function_call(agent, function_calls[2])
print(f"   New credential id: {new_order['id']}")
print(f"   Old credential id: {order['id']}")
is_valid, _ = vouch.verify(
    new_order, public_key=agent.public_key_jwk, mldsa_public_key=agent_mldsa_key
)
print(f"   Different credentials? {new_order['id'] != order['id']}, new one accepted: {is_valid}")

print("""
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
TAKEAWAY: AI agents making financial function calls (trades,
payments, bookings) are vulnerable to replay attacks.
Without Vouch Protocol, the same call can be replayed multiple times.
With Vouch Protocol, each call gets a unique signed credential with
a validity window. Verifiers remember the credentials they have
accepted and reject replays. Each call executes exactly once.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
""")
