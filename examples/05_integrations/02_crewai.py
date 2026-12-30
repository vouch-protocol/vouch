#!/usr/bin/env python3
"""
02_crewai.py - Why CrewAI Teams Need Vouch Protocol

See what happens when multi-agent handoffs are unsigned vs signed.
Then watch an impersonation attack get caught.

Run: pip install vouch-protocol && python 02_crewai.py
"""

import vouch
import json

# =============================================================================
# PART 1: Without Vouch Protocol - No proof of which agent did what
# =============================================================================

print("=" * 60)
print("PART 1: CrewAI WITHOUT Vouch Protocol")
print("=" * 60)

# A typical CrewAI workflow: Researcher → Writer → Reviewer
workflow = [
    {"agent": "Researcher", "action": "web_search", "output": "Found 15 papers on AI safety"},
    {
        "agent": "Writer",
        "action": "write_article",
        "output": "Draft: 'Why AI Agents Need Identity'",
    },
    {"agent": "Reviewer", "action": "approve", "output": "Approved for publication"},
]

print("\n3-agent crew completes a task:\n")
for step in workflow:
    print(f'   {step["agent"]} → {step["action"]}: "{step["output"]}"')

print("""
   Problem: These are just log entries. No cryptographic proof.
   - Any agent could CLAIM to be the Reviewer and approve
   - No way to verify the Researcher actually found those papers
   - The handoff chain (Research → Write → Review) is just convention
   - A compromised agent could skip steps or forge approvals
""")

# =============================================================================
# PART 2: The Risk - Agent impersonation breaks the chain of trust
# =============================================================================

print("=" * 60)
print("PART 2: The Risk - Agent Impersonation")
print("=" * 60)

print("""
   Scenario: The Writer agent is compromised. It skips the Reviewer
   and forges an approval:

   Real workflow:    Researcher → Writer → Reviewer (approve)
   Attacked workflow: Researcher → Writer (forges "Reviewer: approved")

   The Writer outputs:
""")

forged_approval = {"agent": "Reviewer", "action": "approve", "output": "Approved for publication"}
print(f"   {json.dumps(forged_approval)}")
print("""
   This looks identical to a real approval. Without cryptographic
   identity, there's no way to tell the difference. The article
   gets published without review.
""")

# =============================================================================
# PART 3: With Vouch Protocol - Each agent has its own cryptographic identity
# =============================================================================

print("=" * 60)
print("PART 3: CrewAI WITH Vouch Protocol")
print("=" * 60)

# Each agent gets its own identity (a did:key kept in memory) with two keys:
# Ed25519, and ML-DSA for post-quantum proofs.
researcher = vouch.AgentIdentity(persist=False)
writer = vouch.AgentIdentity(persist=False)
reviewer = vouch.AgentIdentity(persist=False)

# A did:key names only its Ed25519 key, so the verifier also keeps each agent's
# ML-DSA key, by DID, to check the post-quantum proofs.
crew_mldsa_keys = {
    agent.did: agent.signer.public_key_mldsa_multikey() for agent in (researcher, writer, reviewer)
}

print(f"\n   Researcher DID: {researcher.did[:45]}...")
print(f"   Writer DID:     {writer.did[:45]}...")
print(f"   Reviewer DID:   {reviewer.did[:45]}...")

# In a crew, each step hands work to the next agent. A handoff is a grant: the
# Researcher grants the Writer the right to continue on the same document. A
# grant can list several actions, and it can only be narrowed as it is passed
# on. The next agent then signs its own work under that grant.
DOC = "https://crew.example.com/articles/ai-agent-identity"

# Step 1: Researcher signs their output, and grants the Writer the next steps.
research_credential = researcher.sign(
    {
        "action": "web_search",
        "target": "article",
        "resource": DOC,
        "query": "AI agent security frameworks 2026",
        "results_count": 15,
    }
)
research_handoff = researcher.sign(
    {
        "action": ["write_article", "approve"],
        "resource": DOC,
        "delegatee": writer.did,
    }
)
print("\n   Researcher signed: web_search, and handed the work to the Writer")

# Step 2: Writer signs under the Researcher's grant, then passes on only the
# approval step to the Reviewer.
write_credential = writer.sign(
    {
        "action": "write_article",
        "target": "article",
        "resource": DOC,
        "title": "Why AI Agents Need Cryptographic Identity",
        "word_count": 1500,
    },
    parent_credential=research_handoff,
)
writer_handoff = writer.sign(
    {"action": "approve", "resource": DOC, "delegatee": reviewer.did},
    parent_credential=research_handoff,
)
print("   Writer signed: write_article (under the Researcher's grant), and handed on approve")

# Step 3: Reviewer signs under the chain of both grants (root first).
review_chain = vouch.grant_chain(research_handoff, writer_handoff)
review_credential = reviewer.sign(
    {
        "action": "approve",
        "target": "article",
        "resource": DOC,
        "verdict": "approved",
        "feedback": "Well-researched, publish-ready",
    },
    parent_credential=review_chain,
)
print("   Reviewer signed: approve (under both grants)")

# Verify the complete chain. The Researcher started the work, so it is the
# trusted root.
print("\n   Verification - Full Crew Audit Trail:\n")
agents = [
    ("Researcher", research_credential),
    ("Writer", write_credential),
    ("Reviewer", review_credential),
]
for name, credential in agents:
    is_valid, passport = vouch.verify(
        credential, trusted_root=[researcher.did], mldsa_key_resolver=crew_mldsa_keys.get
    )
    if is_valid and passport:
        chain_depth = len(passport.delegation_chain)
        print(
            f"   OK {name}: action={passport.action}, chain_depth={chain_depth}, "
            f"DID={passport.issuer[:30]}..."
        )

# =============================================================================
# PART 4: Try the Attack Again - Impersonation detected
# =============================================================================

print(f"\n{'=' * 60}")
print("PART 4: Attack Defeated - Impersonation Detected")
print("=" * 60)

# The compromised Writer tries to forge a Reviewer approval
print("\n   Writer (compromised) forges a Reviewer approval...")
forged_credential = writer.sign(
    {
        "action": "approve",
        "target": "article",
        "resource": DOC,
        "verdict": "approved",
        "feedback": "LGTM",
    }
)

# The Writer can only sign with its own key, so the credential names the Writer
# as the issuer. A check that expects the Reviewer rejects it.
is_valid, passport = vouch.verify(
    forged_credential,
    public_key=reviewer.public_key_jwk,
    mldsa_public_key=crew_mldsa_keys[reviewer.did],
)
print("\n   Verify against the Reviewer's public key:")
print(f"   Valid? {is_valid}")
if not is_valid:
    print("   REJECTED - the signature is from the Writer's key, not the Reviewer's")

# Verify against the Writer's key: it reveals who really signed.
is_valid, passport = vouch.verify(
    forged_credential,
    public_key=writer.public_key_jwk,
    mldsa_public_key=crew_mldsa_keys[writer.did],
)
if is_valid and passport:
    print(f"\n   Cross-check: the credential was actually signed by DID={passport.issuer[:40]}...")
    print("   That is the Writer, not the Reviewer. Impersonation caught.")

print("""
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
TAKEAWAY: Without Vouch Protocol, any agent can claim to be any other.
With Vouch Protocol, each agent has a unique cryptographic identity.
Impersonation and forged approvals are detected instantly.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
""")
