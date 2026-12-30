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
# The client's ML-DSA public key, which it shares with the server ahead of time.
client_mldsa_key = client.signer.public_key_mldsa_multikey()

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

# A did:key issuer carries its own Ed25519 public key, but anyone can make one,
# so a verifier names the did:key issuers it trusts: here in trusted_root (or
# pass the issuer's key, below). An issuer nobody named is refused.
# The credential also carries a post-quantum ML-DSA proof, and a did:key does
# not name that key, so the verifier is handed it too (mldsa_public_key).
# verify returns an (is_valid, passport) pair. A credential is accepted once
# per verifier (replay protection), so each check below uses a fresh credential
# or a fresh verifier.
unnamed = vouch.verify(credential, replay_store=False, mldsa_public_key=client_mldsa_key)
print(f"\nWithout naming the issuer: valid {unnamed.valid} ({unnamed.reason})")

is_valid, passport = vouch.verify(
    credential, trusted_root=[client.did], mldsa_public_key=client_mldsa_key
)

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
second = client.sign(
    action="POST", target="account_456", resource="https://api.bank.example.com/transfer"
)
# DID, hosted or not. Pass the ML-DSA key too, for the post-quantum proof.
is_valid, passport = Verifier.verify(
    second, public_key=client.public_key_jwk, mldsa_public_key=client_mldsa_key
)
print(f"   Valid with the issuer's key: {is_valid}")

# =============================================================================
# Access Control Pattern
# =============================================================================

print("\nAccess Control Pattern:")


def verify_and_authorize(credential: dict, allowed: dict) -> dict:
    """Verify a credential from an agent on the allowlist.

    The allowlist maps each trusted agent's DID to its ML-DSA public key.
    """
    is_valid, passport = vouch.verify(
        credential, trusted_root=list(allowed), mldsa_key_resolver=allowed.get
    )

    if not is_valid or not passport:
        return {"allowed": False, "error": "Invalid credential"}

    if passport.issuer not in allowed:
        return {"allowed": False, "error": "Agent not authorized"}

    return {"allowed": True, "agent_did": passport.issuer, "action": passport.action}


allowed = {client.did: client_mldsa_key}  # Allowlist this agent
fresh = client.sign(
    action="POST", target="account_456", resource="https://api.bank.example.com/transfer"
)
auth_result = verify_and_authorize(fresh, allowed)

print(f"   Allowed: {auth_result['allowed']}")
print(f"   Agent DID: {auth_result.get('agent_did', 'N/A')}")

stranger = vouch.AgentIdentity(persist=False)
stranger_cred = stranger.sign(
    action="POST", target="account_456", resource="https://api.bank.example.com/transfer"
)
print(f"   A stranger is allowed: {verify_and_authorize(stranger_cred, allowed)['allowed']}")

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
outcome = vouch.verify(tampered, trusted_root=[client.did], mldsa_public_key=client_mldsa_key)
print(f"   Tampered credential valid: {outcome[0]} (reason: {outcome.reason})")

# Replay: the same credential a second time.
outcome = vouch.verify(credential, trusted_root=[client.did], mldsa_public_key=client_mldsa_key)
print(f"   Same credential again valid: {outcome[0]} (reason: {outcome.reason})")

print("""
Verification Steps:
   1. Parse the credential and check its shape
   2. Find the issuer's key (did:key, did:web, or one you pass in)
   3. Verify both Data Integrity proofs (Ed25519 and ML-DSA)
   4. Check the validity window
   5. Check revocation status and replay
""")
