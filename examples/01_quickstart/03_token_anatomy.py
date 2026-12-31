#!/usr/bin/env python3
"""
03_token_anatomy.py - What Is Inside a Vouch Protocol Credential?

A Vouch Protocol credential is a W3C Verifiable Credential: plain JSON with two
Data Integrity proofs next to it. There is nothing to decode. This example prints
each part and says what it is for.

Run: python 03_token_anatomy.py
"""

import json

import vouch

# An in-memory did:key identity (nothing is hosted or saved).
agent = vouch.AgentIdentity(persist=False)

credential = agent.sign(
    action="transfer",
    target="account:12345",
    resource="https://bank.example.com/transfers",
    valid_seconds=300,
)

print("VOUCH CREDENTIAL ANATOMY")
print("=" * 60)

print("\nThe whole credential (it is just JSON):")
print(json.dumps(credential, indent=2))

print("\nWho signed it")
print(f"   issuer: {credential['issuer']}")

print("\nWhat was signed (the intent)")
subject = credential["credentialSubject"]
intent = subject.get("intent", subject)
print(json.dumps(intent, indent=2))

print("\nWhen it is valid")
print(f"   validFrom:  {credential['validFrom']}")
print(f"   validUntil: {credential['validUntil']}")

# "proof" is a list of two proofs over the same JSON, one per key.
print("\nThe proofs")
for proof in credential["proof"]:
    print(f"   type:               {proof['type']}")
    print(f"   cryptosuite:        {proof['cryptosuite']}")
    print(f"   verificationMethod: {proof['verificationMethod']}")
    print(
        f"   proofValue:         {proof['proofValue'][:40]}... ({len(proof['proofValue'])} chars)"
    )
    print()

print("\n" + "=" * 60)
print("KEY POINTS:")
print("  - issuer: the DID of the signer")
print("  - credentialSubject: the signed intent (action, target, resource)")
print("  - validFrom and validUntil: the short window the credential is good for")
print("  - proof: an Ed25519 signature over the canonical JSON (eddsa-jcs-2022)")
print("    and an ML-DSA one (mldsa44-jcs-2024), safe against quantum computers")
print("  - Together they give non-repudiation for AI agents")
