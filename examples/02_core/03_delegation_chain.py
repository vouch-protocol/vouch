#!/usr/bin/env python3
"""
03_delegation_chain.py - Agent-to-Agent Delegation

A person gives an orchestrator some authority, the orchestrator passes a
narrower piece of it to a worker, and the worker acts under it. Each hand-off
is a signed "grant". The verifier walks the chain back to a root it trusts.

Run: python 03_delegation_chain.py
"""

import vouch

print("Delegation Chain")
print("=" * 50)

# =============================================================================
# Scenario: Human -> Orchestrator -> Worker
# =============================================================================

# Three did:key identities, kept in memory. Nothing is hosted.
human = vouch.AgentIdentity(persist=False)
orchestrator = vouch.AgentIdentity(persist=False)
worker = vouch.AgentIdentity(persist=False)

# A did:key names only its Ed25519 key, so the verifier also keeps the human's
# ML-DSA key, to check the post-quantum proofs. Each grant below names the keys
# of the agent it is for, so the verifier needs no key of the other two.
mldsa_keys = {human.did: human.signer.public_key_mldsa_multikey()}

print("Chain Participants:")
print(f"   Human:        {human.did}")
print(f"   Orchestrator: {orchestrator.did}")
print(f"   Worker:       {worker.did}")

# =============================================================================
# Create the Delegation Chain
# =============================================================================

print("\nCreating the delegation chain:")

# Step 1: the human grants the orchestrator authority over the whole database.
root_grant = human.delegate(
    action="read",
    target="database",
    resource="https://db.example.com/",
    to=orchestrator,
    valid_seconds=3600,
)
print("   1. Human -> Orchestrator: read on https://db.example.com/")

# Step 2: the orchestrator passes on a narrower piece, one table. A grant can
# only shrink: asking for a wider resource than the parent grant is refused.
sub_grant = orchestrator.delegate(
    action="read",
    target="database",
    resource="https://db.example.com/users",
    to=worker,
    valid_seconds=600,
    parent_credential=root_grant,
)
print("   2. Orchestrator -> Worker: read on https://db.example.com/users")

# The worker is handed the grant chain: the grants above it, root first.
handoff = vouch.grant_chain(root_grant, sub_grant)

# =============================================================================
# Worker Acts Under the Delegation
# =============================================================================

print("\nWorker acts under the delegation:")

credential = worker.sign(
    action="read",
    target="database",
    resource="https://db.example.com/users",
    parent_credential=handoff,
)
print("   Worker signed: read the users table")

# =============================================================================
# Verify the Chain
# =============================================================================

print("\nVerifying the credential:")

# trusted_root names who the verifier trusts to start a chain. Here it is the
# human. The signature of every link is checked, and the verifier checks that
# each link only narrows the one above it.
is_valid, passport = vouch.verify(
    credential, trusted_root=[human.did], mldsa_key_resolver=mldsa_keys.get
)

print(f"   Valid: {is_valid}")
if passport:
    print(f"   Actor DID: {passport.issuer}")
    print(f"   Action: {passport.action} on {passport.resource}")
    print(f"   Delegation depth: {len(passport.delegation_chain)}")
    for i, link in enumerate(passport.delegation_chain):
        print(f"     Link {i + 1}: {link.issuer} -> {link.subject}")

# =============================================================================
# What the chain refuses
# =============================================================================

print("\nWhat the chain refuses:")

# The worker was only given /users. Signing for another table is refused when
# the worker signs.
try:
    worker.sign(
        action="read",
        target="database",
        resource="https://db.example.com/payroll",
        parent_credential=handoff,
    )
except ValueError as e:
    print(f"   Wider resource refused: {e}")

# A root nobody trusts: the same credential with a different trusted root.
outsider = vouch.AgentIdentity(persist=False)
second = worker.sign(
    action="read",
    target="database",
    resource="https://db.example.com/users",
    parent_credential=handoff,
)
outcome = vouch.verify(second, trusted_root=[outsider.did], mldsa_key_resolver=mldsa_keys.get)
print(f"   Untrusted root valid: {outcome[0]} (reason: {outcome.reason})")

print("""
DELEGATION CHAIN BENEFITS:

Chain of authority:
   Human -> Orchestrator -> Worker

Scope limiting:
   Each grant can only narrow the one above it (here, all of the database
   down to one table)

Auditability:
   Every grant in the chain is signed and travels with the credential
""")
