#!/usr/bin/env python3
"""
04_audit_trail.py - Create Audit Trails with Auditor

Issue a certificate for an agent and log its actions as signed credentials.

Run: python 04_audit_trail.py
"""

import json

import vouch
from vouch.profiles.reputation.auditor import Auditor
from vouch.keys import generate_identity, keyfile

print("Audit Trail with Verifiable Credentials")
print("=" * 50)

# =============================================================================
# Setup Auditor (Certificate Authority)
# =============================================================================

# The auditor is the authority that issues certificates. Its keys go to the
# Auditor class as key file text, which holds both its keys, so certificates
# carry both signatures. Both identities are did:key, in memory.
auditor_keys = generate_identity()
auditor_identity = vouch.AgentIdentity.from_keypair(auditor_keys)
auditor = Auditor(
    private_key_json=keyfile.dumps(keyfile.from_key_pair(auditor_keys)),
    issuer_did=auditor_identity.did,
)

# The agent whose actions we log. A did:key names only its Ed25519 key, so the
# auditor also keeps its ML-DSA key, to check the post-quantum proofs.
agent = vouch.AgentIdentity(persist=False)
agent_mldsa_key = agent.signer.public_key_mldsa_multikey()

print(f"Auditor DID: {auditor.get_issuer_did()}")
print(f"Agent DID:   {agent.did}")

# =============================================================================
# Issue a Verifiable Credential
# =============================================================================

print("\nIssuing a certificate:")

cert_result = auditor.issue_vouch(
    {
        "did": agent.did,
        "integrity_hash": "sha256:abc123def456",  # Hash of the agent code or model
        "reputation_score": 85,  # The agent's trust score
    }
)

certificate = cert_result["certificate"]
print(f"   Certificate id: {certificate['id']}")
print(f"   Issued by: {certificate['issuer']}")
print(f"   For agent: {agent.did}")

# The certificate is an ordinary credential, so anyone who trusts the auditor
# can verify it. Anyone can make a did:key, so a verifier names the ones it
# trusts (here in trusted_root).
ok, _ = vouch.verify(
    certificate,
    trusted_root=[auditor_identity.did],
    mldsa_public_key=auditor_identity.signer.public_key_mldsa_multikey(),
)
print(f"   Certificate verifies: {ok}")

# =============================================================================
# Log Actions as Signed Credentials
# =============================================================================

print("\nLogging actions (audit trail):")

audit_log = []

# Action 1: query balance
cred1 = agent.sign(
    action="get_balance", target="account:12345", resource="https://bank.example.com/accounts/12345"
)
audit_log.append({"credential": cred1, "metadata": {"ip": "10.0.0.1", "department": "treasury"}})
print("   get_balance logged")

# Action 2: transfer funds
cred2 = agent.sign(
    action="transfer", target="account:67890", resource="https://bank.example.com/transfers"
)
audit_log.append(
    {"credential": cred2, "metadata": {"ip": "10.0.0.1", "approved_by": "manager@example.com"}}
)
print("   transfer logged")

# Action 3: generate report
cred3 = agent.sign(
    action="generate_report",
    target="monthly_summary",
    resource="https://bank.example.com/reports",
)
audit_log.append({"credential": cred3, "metadata": {"ip": "10.0.0.1"}})
print("   generate_report logged")

# =============================================================================
# Query the Audit Log
# =============================================================================

print("\nQuery the audit log:")
print(f"\n   Total logged events: {len(audit_log)}")

# Verifying marks a credential as used (replay protection), so we verify a
# copy of the log with replay_store=False, which is right for re-reading an
# archive.
export_data = []
for i, entry in enumerate(audit_log):
    is_valid, passport = vouch.verify(
        entry["credential"],
        trusted_root=[agent.did],
        mldsa_public_key=agent_mldsa_key,
        replay_store=False,
    )

    if is_valid and passport:
        print(f"   [{i + 1}] Action: {passport.action}")
        print(f"       Signer: {passport.issuer}")
        print(f"       IP: {entry['metadata'].get('ip', 'N/A')}")
        export_data.append(
            {
                "action": passport.intent,
                "agent_did": passport.issuer,
                "timestamp": passport.valid_from,
                "metadata": entry["metadata"],
            }
        )

# =============================================================================
# Export for Compliance
# =============================================================================

print("\nExport for compliance:")
print(f"   Exported {len(export_data)} events as JSON")
print(f"   Sample: {json.dumps(export_data[0], indent=2)[:200]}...")

print("""
AUDIT TRAIL FEATURES:

What is logged:
  - The full signed credential (tamper-evident)
  - Agent DID (identity)
  - Action, target and resource
  - Custom metadata (IP, user, etc.)

Certificates:
  - The auditor issues a certificate for an agent
  - Includes a reputation score
  - Includes an integrity hash of the agent code

Compliance:
  - SOC2 audit trail
  - GDPR action logging
  - Financial regulations
""")
