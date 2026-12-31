#!/usr/bin/env python3
"""
03_revocation.py - Key and Token Revocation

Revoke compromised keys or specific tokens.

Run: python 03_revocation.py
"""

import vouch
from vouch.status.registry import RevocationRecord, MemoryRevocationStore
import asyncio
import time

print("🚫 Revocation")
print("=" * 50)


async def main():
    # =============================================================================
    # Setup
    # =============================================================================

    # Create revocation store
    store = MemoryRevocationStore()

    # Create an agent
    # A did:key identity in memory (nothing is hosted).
    agent = vouch.AgentIdentity(persist=False)

    print(f"Agent DID: {agent.did}")

    # =============================================================================
    # Sign Some Tokens
    # =============================================================================

    print("\nSigning credentials...")

    def sign(name: str) -> dict:
        return agent.sign(action=name, target="demo", resource="https://example.org/demo")

    token1 = sign("action_1")
    token2 = sign("action_2")
    token3 = sign("action_3")

    print(f"  Credential 1: {token1['id']}")
    print(f"  Credential 2: {token2['id']}")
    print(f"  Credential 3: {token3['id']}")

    # Verify one while the key is still good.
    is_valid, passport = agent.verify(token1)
    print(f"\n  Credential 1 valid: {is_valid}")

    # =============================================================================
    # Revoke the Agent's Key
    # =============================================================================

    print("\n🚫 Revoking agent's key...")

    # Create revocation record
    record = RevocationRecord(
        did=agent.did,
        revoked_at=int(time.time()),
        reason="Key compromised - security incident",
    )

    await store.add_revocation(record)
    print(f"   Revoked: {agent.did}")
    print(f"   Reason: {record.reason}")

    # =============================================================================
    # Check Revocation Status
    # =============================================================================

    print("\n🔍 Checking revocation status:")

    is_revoked = await store.is_revoked(agent.did)
    print(f"   Is {agent.did} revoked? {is_revoked}")

    # Get revocation details
    revocation = await store.get_revocation(agent.did)
    if revocation:
        print(f"   Revoked at: {revocation.revoked_at}")
        print(f"   Reason: {revocation.reason}")

    # =============================================================================
    # Verification with Revocation Check
    # =============================================================================

    print("\n🔒 Verification with revocation check:")

    async def verify_with_revocation(credential: dict, store: MemoryRevocationStore):
        """Verify a credential and check if the signer is revoked."""
        # First verify the signature (replay_store=False so we can re-check).
        # Anyone can make a did:key, so the verifier names the agent it trusts.
        # A did:key names only its Ed25519 key, so the verifier is also given
        # the agent's ML-DSA key, for the post-quantum proof.
        is_valid, passport = vouch.verify(
            credential,
            trusted_root=[agent.did],
            mldsa_public_key=agent.signer.public_key_mldsa_multikey(),
            replay_store=False,
        )

        if not is_valid or not passport:
            return {"valid": False, "reason": "Invalid signature"}

        # Then check if the signer is revoked
        is_revoked = await store.is_revoked(passport.issuer)

        if is_revoked:
            return {"valid": False, "reason": "Signer key has been revoked"}

        return {"valid": True, "action": passport.action}

    # Try to verify credentials from the revoked agent
    result = await verify_with_revocation(token1, store)
    print(f"   Credential 1: {result}")

    result = await verify_with_revocation(token3, store)
    print(f"   Credential 3: {result}")

    # =============================================================================
    # Remove Revocation (Reinstate)
    # =============================================================================

    print("\n♻️ Reinstating key:")

    removed = await store.remove_revocation(agent.did)
    print(f"   Removed revocation: {removed}")

    is_revoked = await store.is_revoked(agent.did)
    print(f"   Is revoked after reinstatement? {is_revoked}")

    # =============================================================================
    # List All Revocations
    # =============================================================================

    print("\n📋 All Revocations:")

    # Add some more revocations for demo
    await store.add_revocation(
        RevocationRecord(
            did="did:web:bad-actor.com", revoked_at=int(time.time()), reason="Malicious behavior"
        )
    )

    revocations = await store.list_revocations()
    for rev in revocations:
        print(f"   {rev.did}: {rev.reason}")

    print("""
REVOCATION TYPES:

Key Revocation:
  - Revoke all credentials from a DID
  - Use case: Key compromised, employee terminated

Storage Options:
  - MemoryRevocationStore - Dev/testing
  - RedisRevocationStore - Production (fast lookups)

Best Practices:
  - Always check revocation on verify
  - Include reason for audit trail
  - Use short token expiry + revocation together
""")


if __name__ == "__main__":
    asyncio.run(main())
