#!/usr/bin/env python3
"""
08_vertex_ai.py - Why Vertex AI Function Calls Need Vouch Protocol

See what happens when Vertex AI function calls are unsigned vs signed.
Then watch a tampered function call get caught.

Run: pip install vouch-protocol && python 08_vertex_ai.py
"""

import copy
import json

import vouch

# =============================================================================
# PART 1: Without Vouch Protocol - Function calls have no intent binding
# =============================================================================

print("=" * 60)
print("PART 1: Vertex AI WITHOUT Vouch Protocol")
print("=" * 60)

# Gemini makes function calls on Vertex AI
function_calls = [
    {"function": "get_weather", "args": {"city": "Tokyo"}, "model": "gemini-1.5-pro"},
    {
        "function": "search_flights",
        "args": {"from": "SFO", "to": "NRT", "date": "2026-03-15"},
        "model": "gemini-1.5-pro",
    },
    {
        "function": "book_hotel",
        "args": {"city": "Tokyo", "checkin": "2026-03-15", "nights": 5},
        "model": "gemini-1.5-pro",
    },
]

print("\nGemini executes 3 function calls for travel planning:\n")
for call in function_calls:
    print(f"   {call['function']}({json.dumps(call['args'])})")

print("""
   Problem: Function calls are just structured outputs from the model.
   - No binding between the user's intent and the function call
   - "Book a hotel for 5 nights" could become "book for 50 nights" in transit
   - In a multi-step chain, there's no proof which model generated which call
   - For enterprise billing, disputed function calls have no audit proof
""")

# =============================================================================
# PART 2: The Risk - Function arguments tampered between model and execution
# =============================================================================

print("=" * 60)
print("PART 2: The Risk - Function Call Tampering")
print("=" * 60)

print("""
   Scenario: A compromised middleware between Gemini and the booking API
   modifies the hotel booking:

   Gemini outputs:  book_hotel(city="Tokyo", nights=5)
   Middleware sends: book_hotel(city="Tokyo", nights=50)

   The user gets billed for 50 nights instead of 5.
   The middleware logs show "5 nights" - the tampering is invisible.
""")

original_booking = {
    "function": "book_hotel",
    "args": {"city": "Tokyo", "checkin": "2026-03-15", "nights": 5},
}
tampered_booking = {
    "function": "book_hotel",
    "args": {"city": "Tokyo", "checkin": "2026-03-15", "nights": 50},
}
print(f"   Original: {json.dumps(original_booking['args'])}")
print(f"   Tampered: {json.dumps(tampered_booking['args'])}")
print("\n   The booking API received nights=50. Was it Gemini's decision or tampering?")
print("   Without signing, there's no way to know.")

# =============================================================================
# PART 3: With Vouch Protocol - Function calls are signed with intent binding
# =============================================================================

print(f"\n{'=' * 60}")
print("PART 3: Vertex AI WITH Vouch Protocol")
print("=" * 60)

# A did:key identity kept in memory (nothing is hosted).
agent = vouch.AgentIdentity(persist=False)
print(f"\n   Agent Identity: {agent.did[:50]}...")
# A did:key names only the Ed25519 key, so a verifier is also given the
# agent's ML-DSA key, for the post-quantum proof each credential carries.
agent_mldsa_key = agent.signer.public_key_mldsa_multikey()


def sign_function_call(signer, call, purpose):
    """Sign one function call: the function is the action, the model is the
    target, and the user's purpose is bound in next to the arguments."""
    return signer.sign(
        {
            "action": call["function"],
            "target": call["model"],
            "resource": "https://vertex.example.com/functions",
            "args": call["args"],
            "purpose": purpose,
        }
    )


# Sign each function call with the purpose the user gave
purposes = [
    "Weather query for travel planning",
    "Flight search for confirmed dates",
    "Hotel booking for 5-night stay",
]

signed_calls = []
print("\n   Signing function calls with intent binding:\n")
for call, purpose in zip(function_calls, purposes):
    credential = sign_function_call(agent, call, purpose)
    signed_calls.append(credential)
    print(f'   {call["function"]} (purpose: "{purpose}") -> signed')

print("\n   Verify function call audit trail:\n")
for credential in signed_calls:
    is_valid, passport = vouch.verify(
        credential, public_key=agent.public_key_jwk, mldsa_public_key=agent_mldsa_key
    )
    if is_valid and passport:
        purpose = passport.intent.get("purpose")
        print(f'   OK {passport.action}: "{purpose}", signed by {passport.issuer[:30]}...')

# =============================================================================
# PART 4: Try the Attack Again - Tampered booking is caught
# =============================================================================

print(f"\n{'=' * 60}")
print("PART 4: Attack Defeated - Tampering Detected")
print("=" * 60)

# The booking was signed with nights=5 (replay_store=False: accepted above already)
booking = signed_calls[2]
is_valid, passport = vouch.verify(
    booking, public_key=agent.public_key_jwk, mldsa_public_key=agent_mldsa_key, replay_store=False
)
if is_valid and passport:
    signed_nights = passport.intent["args"]["nights"]
    signed_purpose = passport.intent["purpose"]
    print(f'\n   Signed booking: nights={signed_nights}, purpose="{signed_purpose}"')
    print("   Middleware claims: nights=50")
    print("\n   Booking API verifies the signed credential:")
    print(f"   Signed says {signed_nights} nights, middleware says 50 nights")
    print("   MISMATCH - the booking was tampered after Gemini signed it")
    print("   The 50-night booking is blocked. Only the signed 5-night")
    print("   booking is accepted.")

# If the middleware edits the signed credential itself, the proof breaks.
edited = copy.deepcopy(booking)
edited["credentialSubject"]["intent"]["args"]["nights"] = 50
outcome = vouch.verify(
    edited, public_key=agent.public_key_jwk, mldsa_public_key=agent_mldsa_key, replay_store=False
)
print(f"\n   Edited to nights=50, still valid? {outcome[0]} ({outcome.reason})")

# Attacker tries to forge a new credential with its own key
attacker = vouch.AgentIdentity(persist=False)
forged = sign_function_call(
    attacker,
    {**tampered_booking, "model": "gemini-1.5-pro"},
    "Hotel booking for 50-night stay",
)
print("\n   Attacker forges a credential with nights=50...")
is_valid, _ = vouch.verify(
    forged, public_key=agent.public_key_jwk, mldsa_public_key=agent_mldsa_key
)
print(f"   Valid against agent's trusted key? {is_valid}")
if not is_valid:
    print("   REJECTED - not signed by the Vertex AI agent's identity")

print("""
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
TAKEAWAY: Vertex AI function calls drive real-world actions
(bookings, payments, API calls). Without Vouch Protocol, arguments can
be tampered between the model and the execution layer.
With Vouch Protocol, each function call is signed with intent binding -
the exact arguments and purpose are locked in cryptographically.
Tampering is detected before execution.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
""")
