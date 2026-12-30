#!/usr/bin/env python3
"""
01_hello_world.py - Your First Vouch Protocol Credential

The simplest possible example of Vouch Protocol v1.0: sign an action as a W3C
Verifiable Credential with two Data Integrity proofs (Ed25519 and post-quantum
ML-DSA), then verify it. This is the modern credential path; new code should use it.

Run: python 01_hello_world.py
"""

import vouch

# An AgentIdentity bundles a fresh identity with its signer, so there is one
# object to pass around. With no domain the identity is a did:key, so nothing needs
# to be hosted, and persist=False keeps it in memory. The intent binds the action
# to a concrete resource; every Vouch Protocol credential requires action, target,
# and resource.
agent = vouch.AgentIdentity(persist=False)
print(f"🔑 Generated identity with DID: {agent.did}")

signed = agent.sign(
    action="greet",
    target="world",
    resource="https://example.com/greetings",
)
# The credential carries two proofs, one per key: Ed25519 (eddsa-jcs-2022) and
# ML-DSA (mldsa44-jcs-2024), which holds up against quantum computers.
suites = ", ".join(proof["cryptosuite"] for proof in signed["proof"])
print(f"\n✅ Signed a Verifiable Credential (cryptosuites: {suites})")

# The agent knows its own key, so verifying its own credential needs no key
# argument. verify returns (is_valid, passport).
is_valid, passport = agent.verify(signed)

print("\n🔍 Verification result:")
print(f"   Valid: {is_valid}")
if passport:
    print(f"   Issuer DID: {passport.issuer}")
    print(
        f"   Action / target / resource: "
        f"{passport.action} / {passport.target} / {passport.resource}"
    )

# No-class path: the same flow with module-level one-liners and a plain keypair.
# A verifier needs both public keys: the Ed25519 one and the ML-DSA one.
keys = vouch.generate_identity("example.com")
mldsa_key = keys.key_for("ML-DSA").public_key
signed2 = vouch.sign(keys, action="greet", target="world", resource="https://example.com/greetings")
ok2, who2 = vouch.verify(signed2, keys.public_key_jwk, mldsa_public_key=mldsa_key)
print(f"\n🔁 One-liner path valid: {ok2} (issuer {who2.issuer})")

print("""
That's it! You've:
✅ Generated a cryptographic identity (an Ed25519 key and an ML-DSA key)
✅ Signed an action as a W3C Verifiable Credential with two Data Integrity proofs
✅ Verified the credential is authentic
""")
