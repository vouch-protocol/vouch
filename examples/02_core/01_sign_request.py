#!/usr/bin/env python3
"""
01_sign_request.py - Sign HTTP Requests

Attach a signed Vouch Protocol credential to an outgoing API call.

Run: python 01_sign_request.py
"""

import json

import vouch

print("Sign HTTP Requests")
print("=" * 50)

# =============================================================================
# Create an Identity
# =============================================================================

# A did:key identity kept in memory (nothing is hosted or saved).
agent = vouch.AgentIdentity(persist=False)

print(f"Agent DID: {agent.did}")

# =============================================================================
# Sign a Request
# =============================================================================

# Every credential binds an action to a target and a resource. Here the action
# is the HTTP method, the target is the account, and the resource is the URL.
credential = agent.sign(
    action="POST",
    target="account_456",
    resource="https://api.bank.example.com/transfer",
)

print("\nSigned Request:")
print(f"   Action:   {credential['credentialSubject']['intent']['action']}")
print(f"   Resource: {credential['credentialSubject']['intent']['resource']}")
# Two proofs: Ed25519 and the post-quantum ML-DSA one.
print(f"   Proofs:   {', '.join(p['cryptosuite'] for p in credential['proof'])}")

# =============================================================================
# Attach to HTTP Request
# =============================================================================

print("\nAttaching to HTTP Request:")

# The credential is plain JSON, so it travels as a header value or a body.
header_value = json.dumps(credential, separators=(",", ":"))

print("""
import requests

response = requests.post(
    "https://api.bank.example.com/transfer",
    json={"from": "account_123", "to": "account_456", "amount": 100},
    headers={
        "Authorization": "Bearer your-api-key",
        "X-Vouch-Credential": header_value,  # Add the Vouch Protocol signature
    },
)
""")

headers = {
    "Authorization": "Bearer your-api-key",
    "X-Vouch-Credential": header_value,
    "Content-Type": "application/json",
}

print("   Headers:")
for k, v in headers.items():
    if k == "X-Vouch-Credential":
        print(f"     {k}: {v[:40]}...")
    else:
        print(f"     {k}: {v}")

print("""
The API server can now:
   1. Authenticate with the API key (who can access)
   2. Verify the Vouch Protocol credential (who did this action)
   3. Log the signed intent (audit trail)
""")
