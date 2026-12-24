#!/usr/bin/env python3
"""
02_verify_token.py - Verify Incoming Credentials

Verify Vouch Protocol credentials on your API server.

Run: python 02_verify_token.py
"""

import copy

import vouch
from vouch import Verifier

print("Verify Credentials")
print("=" * 50)

# =============================================================================
# Setup
# =============================================================================

# Create an identity (simulating a client) and have it sign a request.
client = vouch.AgentIdentity(persist=False)

credential = client.sign(
    action="POST",
    target="account_456",
    resource="https://api.bank.example.com/transfer",
)

# =============================================================================
# Basic Verification
# =============================================================================

print("Received credential from:")
print(f"   {credential['issuer']}")

# A did:key issuer carries its own public key, but anyone can make one, so a
# verifier names the did:key issuers it trusts: here in trusted_roots (or pass
# the issuer's key, below). An issuer nobody named is refused.
# verify returns an (is_valid, passport) pair. A credential is accepted once
# per verifier (replay protection), so each check below uses a fresh credential
# or a fresh verifier.
unnamed = vouch.verify(credential, replay_store=False)
print(f"\nWithout naming the issuer: valid {unnamed.valid} ({unnamed.reason})")

is_valid, passport = vouch.verify(credential, trusted_roots=[client.did])

print("\nVerification Result:")
print(f"   Valid: {is_valid}")
if passport:
    print(f"   Signer DID: {passport.issuer}")
    print(f"   Action / target: {passport.action} / {passport.target}")
    print(f"   Resource: {passport.resource}")
    print(f"   Valid until: {passport.valid_until}")

# =============================================================================
# Verify With the Key You Already Hold
# =============================================================================

print("\nUsing a key you hold (offline):")

# If you already know the issuer's public key, pass it. This works for any
# DID, hosted or not.
second = client.sign(
    action="POST", target="account_456", resource="https://api.bank.example.com/transfer"
)
is_valid, passport = Verifier.verify(second, public_key=client.public_key_jwk)
print(f"   Valid with the issuer's key: {is_valid}")

# =============================================================================
# Access Control Pattern
# =============================================================================

print("\nAccess Control Pattern:")


def verify_and_authorize(credential: dict, allowed_dids: list) -> dict:
    """Verify a credential from an agent on the allowlist."""
    is_valid, passport = vouch.verify(credential, trusted_roots=allowed_dids)

    if not is_valid or not passport:
        return {"allowed": False, "error": "Invalid credential"}

    if passport.issuer not in allowed_dids:
        return {"allowed": False, "error": "Agent not authorized"}

    return {"allowed": True, "agent_did": passport.issuer, "action": passport.action}


allowed_dids = [client.did]  # Allowlist this agent
fresh = client.sign(
    action="POST", target="account_456", resource="https://api.bank.example.com/transfer"
)
auth_result = verify_and_authorize(fresh, allowed_dids)

print(f"   Allowed: {auth_result['allowed']}")
print(f"   Agent DID: {auth_result.get('agent_did', 'N/A')}")

stranger = vouch.AgentIdentity(persist=False)
stranger_cred = stranger.sign(
    action="POST", target="account_456", resource="https://api.bank.example.com/transfer"
)
print(f"   A stranger is allowed: {verify_and_authorize(stranger_cred, allowed_dids)['allowed']}")

# =============================================================================
# Handle Errors
# =============================================================================

print("\nError Handling:")

# verify never raises on bad input. It returns (False, None) and explains why
# in `.reason`.

# Not a credential
outcome = vouch.verify("not a credential")
print(f"   Bad input valid: {outcome[0]} (reason: {outcome.reason})")

# Tampered credential: change the resource after signing.
tampered = copy.deepcopy(
    client.sign(
        action="POST", target="account_456", resource="https://api.bank.example.com/transfer"
    )
)
tampered["credentialSubject"]["intent"]["resource"] = "https://attacker.example.com/transfer"
outcome = vouch.verify(tampered, trusted_roots=[client.did])
print(f"   Tampered credential valid: {outcome[0]} (reason: {outcome.reason})")

# Replay: the same credential a second time.
outcome = vouch.verify(credential, trusted_roots=[client.did])
print(f"   Same credential again valid: {outcome[0]} (reason: {outcome.reason})")

print("""
Verification Steps:
   1. Parse the credential and check its shape
   2. Find the issuer's key (did:key, did:web, or one you pass in)
   3. Verify the Data Integrity proof
   4. Check the validity window
   5. Check revocation status and replay
""")
