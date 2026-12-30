"""
Vouch Protocol: Hands-On Tutorial

This script demonstrates the core lifecycle of a "Vouched" interaction:
1. Identity Generation (The birth of an agent)
2. Signing (The agent expressing intent)
3. Verification (The receiver trusting the agent)
4. Reputation (Building trust over time)

Run this script to see the protocol in action!
"""

import asyncio
import logging
import sys

# Setup improved logging
logging.basicConfig(level=logging.INFO, format="%(message)s")
logger = logging.getLogger("tutorial")

# Import the protocol
try:
    import vouch
    from vouch.profiles.reputation.engine import ReputationEngine, MemoryReputationStore
except ImportError:
    print("❌ Vouch Protocol not found. Please install it:")
    print("   pip install vouch-protocol")
    sys.exit(1)


async def main():
    print("\n🚀 Welcome to the Vouch Protocol Interactive Tutorial\n")
    print("=======================================================")

    # ---------------------------------------------------------
    # STEP 1: IDENTITY
    # ---------------------------------------------------------
    print("\n[STEP 1] Generating Digital Identity...")
    print("---------------------------------------")

    # Create a fresh identity. With no domain it is a did:key: the DID holds the
    # public key, so anyone can verify it offline and nothing has to be hosted.
    # persist=False keeps it in memory. In production you would save it once
    # (agent.save(...)) or load it from env vars or a KMS.
    agent = vouch.AgentIdentity(persist=False)

    print("✅ Identity Created!")
    print(f"   DID (ID Card):    {agent.did}")
    print(f"   Public Key (Face): {agent.public_key_jwk[:40]}... (Safe to share)")
    print("   Private Key:      [HIDDEN] (Never share this!)")

    # ---------------------------------------------------------
    # STEP 2: SIGNING
    # ---------------------------------------------------------
    print("\n\n[STEP 2] Agent Actions (Signing)...")
    print("-----------------------------------")

    # The agent wants to perform an action. Every credential binds the action to
    # a target and a resource.
    action = "read_database"
    target = "users_table"
    resource = "https://db.example.com/users"
    print(f"🤖 Agent wants to: {action} on {target}")

    # Sign the intent
    print("✍️  Signing the intent...")
    credential = agent.sign(
        {
            "action": action,
            "target": target,
            "resource": resource,
            "query": "SELECT * FROM users LIMIT 5",
        }
    )

    print("✅ Vouch Protocol Credential Generated!")
    print(f"   Issuer: {credential['issuer'][:30]}...")
    # Two proofs: Ed25519 and the post-quantum ML-DSA one.
    print(f"   Proofs: {', '.join(p['cryptosuite'] for p in credential['proof'])}")
    print("   (This credential is a signed passport stamped with the action)")

    # ---------------------------------------------------------
    # STEP 3: VERIFICATION
    # ---------------------------------------------------------
    print("\n\n[STEP 3] The Gatekeeper (Verification)...")
    print("-----------------------------------------")

    print("🔒 Gatekeeper received the credential. Verifying...")

    # The Gatekeeper needs the agent's two public keys to verify the two
    # signatures. A did:key carries only the Ed25519 key inside the DID, so the
    # ML-DSA key is handed over too. For a did:web identity verify would fetch
    # both from https://<domain>/.well-known/did.json. Here we pass them directly.
    is_valid, passport = vouch.verify(
        credential,
        public_key=agent.public_key_jwk,
        mldsa_public_key=agent.signer.public_key_mldsa_multikey(),
    )

    if is_valid:
        print("✅ VERIFIED! The signature is authentic.")
        print(f"   Who signed it? {passport.issuer}")
        print(f"   What did they sign? {passport.intent}")
        print("   Checking for tampering... None detected.")
    else:
        print("❌ Verification Failed! Do not trust this request.")
        return

    # ---------------------------------------------------------
    # STEP 4: REPUTATION
    # ---------------------------------------------------------
    print("\n\n[STEP 4] Reputation (The Trust Score)...")
    print("----------------------------------------")

    # Initialize Reputation Engine (using in-memory store for tutorial)
    reputation = ReputationEngine(store=MemoryReputationStore())

    # Check initial score
    score = await reputation.get_score(agent.did)
    print(f"📊 Initial Reputation for {agent.did}:")
    print(f"   Score: {score.score}/100")
    print(f"   Tier:  {score.tier.upper()}")

    print("\nCompleting successful task...")
    await reputation.record_success(agent.did, "Successfully executed SQL query")

    score = await reputation.get_score(agent.did)
    print(f"📈 Updated Score: {score.score}/100 (+1)")

    print("\nOops! Agent made a mistake (failed task)...")
    await reputation.record_failure(agent.did, "Database timeout")

    score = await reputation.get_score(agent.did)
    print(f"📉 Updated Score: {score.score}/100 (-2)")

    print("\n\n✅ TUTORIAL COMPLETE!")
    print("You have successfully:")
    print("1. Created a cryptographic identity")
    print("2. Signed an intent (action, target, resource) as a credential")
    print("3. Verified the signature")
    print("4. Tracked reputation over time")
    print("\nNext step: Try integrating Vouch Protocol into your own agent!")


if __name__ == "__main__":
    asyncio.run(main())
